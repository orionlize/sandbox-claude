use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use url::Url;

/// Lock-free-friendly atomic swap holder for the active `UpstreamDialer`,
/// enabling zero-downtime Sidecar hot-restart/hot-reload without touching `tun0`.
#[derive(Clone)]
pub struct SharedDialer {
    inner: Arc<RwLock<Arc<UpstreamDialer>>>,
}

impl SharedDialer {
    pub fn new(dialer: Arc<UpstreamDialer>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(dialer)),
        }
    }

    pub fn current(&self) -> Arc<UpstreamDialer> {
        self.inner.read().unwrap().clone()
    }

    pub fn swap(&self, new_dialer: Arc<UpstreamDialer>) {
        *self.inner.write().unwrap() = new_dialer;
    }
}

#[derive(Debug, Clone)]
pub enum UpstreamKind {
    /// Direct independent socket (ignores host HTTP_PROXY env vars; optional interface bind).
    Direct,
    /// Dedicated SOCKS5 proxy. `remote_dns = true` for `socks5h://` (zero host DNS leak).
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        remote_dns: bool,
    },
    /// Dedicated HTTP CONNECT proxy.
    Http {
        host: String,
        port: u16,
        auth_header: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct UpstreamDialer {
    pub kind: UpstreamKind,
    pub bind_interface: String,
    pub block_private_ips: bool,
    pub connect_timeout: Duration,
    pub raw_label: String,
}

impl UpstreamDialer {
    pub fn from_config(
        upstream: &str,
        bind_interface: &str,
        block_private_ips: bool,
    ) -> Result<Self> {
        let trimmed = upstream.trim();
        let (kind, raw_label) = if trimmed.is_empty() {
            (
                UpstreamKind::Direct,
                if bind_interface.is_empty() {
                    "independent-direct".to_string()
                } else {
                    format!("interface:{}", bind_interface)
                },
            )
        } else {
            let parsed = Url::parse(trimmed)
                .with_context(|| format!("invalid network.upstream URL: {}", trimmed))?;
            let host = parsed
                .host_str()
                .context("network.upstream URL missing host")?
                .to_string();
            let scheme = parsed.scheme();
            match scheme {
                "socks5h" | "socks5" => {
                    let port = parsed.port().unwrap_or(1080);
                    let username = if parsed.username().is_empty() {
                        None
                    } else {
                        Some(parsed.username().to_string())
                    };
                    let password = parsed.password().map(|p| p.to_string());
                    let label = format!("{}://{}:{}", scheme, host, port);
                    (
                        UpstreamKind::Socks5 {
                            host,
                            port,
                            username,
                            password,
                            remote_dns: scheme == "socks5h",
                        },
                        label,
                    )
                }
                "http" => {
                    let port = parsed.port().unwrap_or(8080);
                    let auth_header = if !parsed.username().is_empty() {
                        let creds = format!(
                            "{}:{}",
                            parsed.username(),
                            parsed.password().unwrap_or("")
                        );
                        Some(format!("Basic {}", base64_encode(creds.as_bytes())))
                    } else {
                        None
                    };
                    let label = format!("http://{}:{}", host, port);
                    (
                        UpstreamKind::Http {
                            host,
                            port,
                            auth_header,
                        },
                        label,
                    )
                }
                other => bail!(
                    "unsupported network.upstream scheme `{}` (supported: socks5h://, socks5://, http://)",
                    other
                ),
            }
        };

        Ok(Self {
            kind,
            bind_interface: bind_interface.trim().to_string(),
            block_private_ips,
            connect_timeout: Duration::from_secs(10),
            raw_label,
        })
    }

    /// Connects to `target_host:target_port` strictly via the configured independent upstream.
    /// NEVER reads host proxy env vars and NEVER falls back to host direct when upstream is set.
    pub async fn connect(&self, target_host: &str, target_port: u16) -> Result<TcpStream> {
        if self.block_private_ips {
            if let Ok(ip) = target_host.parse::<IpAddr>() {
                if is_private_or_special_ip(ip) {
                    bail!("blocked private/special IP target: {}", ip);
                }
            }
        }

        match &self.kind {
            UpstreamKind::Direct => {
                self.connect_direct(target_host, target_port).await
            }
            UpstreamKind::Socks5 {
                host,
                port,
                username,
                password,
                remote_dns,
            } => {
                self.connect_via_socks5(
                    host,
                    *port,
                    username.as_deref(),
                    password.as_deref(),
                    *remote_dns,
                    target_host,
                    target_port,
                )
                .await
            }
            UpstreamKind::Http {
                host,
                port,
                auth_header,
            } => {
                self.connect_via_http_proxy(
                    host,
                    *port,
                    auth_header.as_deref(),
                    target_host,
                    target_port,
                )
                .await
            }
        }
    }

    async fn connect_direct(&self, target_host: &str, target_port: u16) -> Result<TcpStream> {
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            self.connect_timeout,
            tokio::net::lookup_host((target_host, target_port)),
        )
        .await
        .context("DNS lookup timeout")??
        .collect();

        if addrs.is_empty() {
            bail!("DNS resolution returned no addresses for {}", target_host);
        }

        let mut last_err = None;
        for addr in addrs {
            if self.block_private_ips && is_private_or_special_ip(addr.ip()) {
                bail!(
                    "blocked resolved private/special IP {} for host {}",
                    addr.ip(),
                    target_host
                );
            }
            match self.dial_socket_addr(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to connect to {}", target_host)))
    }

    async fn dial_proxy_host(&self, proxy_host: &str, proxy_port: u16) -> Result<TcpStream> {
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            self.connect_timeout,
            tokio::net::lookup_host((proxy_host, proxy_port)),
        )
        .await
        .context("upstream proxy DNS timeout")??
        .collect();

        let mut last_err = None;
        for addr in addrs {
            match self.dial_socket_addr(addr).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("failed to connect to upstream {}:{}", proxy_host, proxy_port)
        }))
    }

    async fn dial_socket_addr(&self, addr: SocketAddr) -> Result<TcpStream> {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if !self.bind_interface.is_empty() {
            bind_socket_to_interface(&socket, &self.bind_interface, addr.is_ipv6())?;
        }
        let stream = tokio::time::timeout(self.connect_timeout, socket.connect(addr))
            .await
            .context("TCP connect timeout")??;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_via_socks5(
        &self,
        proxy_host: &str,
        proxy_port: u16,
        username: Option<&str>,
        password: Option<&str>,
        remote_dns: bool,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream> {
        let mut stream = self.dial_proxy_host(proxy_host, proxy_port).await?;

        // 1. Greeting
        let has_auth = username.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }

        let mut resp = [0u8; 2];
        tokio::time::timeout(self.connect_timeout, stream.read_exact(&mut resp))
            .await
            .context("SOCKS5 greeting timeout")??;
        if resp[0] != 0x05 {
            bail!("invalid SOCKS5 server version: {}", resp[0]);
        }

        match resp[1] {
            0x00 => {}
            0x02 => {
                let u = username.unwrap_or("").as_bytes();
                let p = password.unwrap_or("").as_bytes();
                if u.len() > 255 || p.len() > 255 {
                    bail!("SOCKS5 credentials too long");
                }
                let mut buf = Vec::with_capacity(3 + u.len() + p.len());
                buf.push(0x01);
                buf.push(u.len() as u8);
                buf.extend_from_slice(u);
                buf.push(p.len() as u8);
                buf.extend_from_slice(p);
                stream.write_all(&buf).await?;
                let mut auth_resp = [0u8; 2];
                tokio::time::timeout(self.connect_timeout, stream.read_exact(&mut auth_resp))
                    .await
                    .context("SOCKS5 auth timeout")??;
                if auth_resp[1] != 0x00 {
                    bail!("SOCKS5 authentication failed");
                }
            }
            0xff => bail!("SOCKS5 server rejected all authentication methods"),
            m => bail!("unsupported SOCKS5 auth method: {}", m),
        }

        // 2. CONNECT request
        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER, CMD=CONNECT, RSV

        if let Ok(ip) = target_host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else if remote_dns {
            let domain = target_host.as_bytes();
            if domain.len() > 255 {
                bail!("target hostname too long for SOCKS5h");
            }
            req.push(0x03); // ATYP=DOMAINNAME (remote DNS resolution!)
            req.push(domain.len() as u8);
            req.extend_from_slice(domain);
        } else {
            // socks5:// local resolution
            let mut resolved = tokio::net::lookup_host((target_host, target_port)).await?;
            let addr = resolved
                .next()
                .context("DNS lookup returned empty for socks5 target")?;
            if self.block_private_ips && is_private_or_special_ip(addr.ip()) {
                bail!("blocked private IP {} for {}", addr.ip(), target_host);
            }
            match addr.ip() {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).await?;

        // 3. CONNECT response
        let mut hdr = [0u8; 4];
        tokio::time::timeout(self.connect_timeout, stream.read_exact(&mut hdr))
            .await
            .context("SOCKS5 connect response timeout")??;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            bail!("SOCKS5 CONNECT failed with reply code 0x{:02x}", hdr[1]);
        }
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            atyp => bail!("invalid SOCKS5 reply ATYP: {}", atyp),
        }

        Ok(stream)
    }

    async fn connect_via_http_proxy(
        &self,
        proxy_host: &str,
        proxy_port: u16,
        auth_header: Option<&str>,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream> {
        let mut stream = self.dial_proxy_host(proxy_host, proxy_port).await?;
        let authority = format_host_port(target_host, target_port);
        let mut req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
            authority, authority
        );
        if let Some(auth) = auth_header {
            req.push_str(&format!("Proxy-Authorization: {}\r\n", auth));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        tokio::time::timeout(self.connect_timeout, reader.read_line(&mut status_line))
            .await
            .context("HTTP upstream CONNECT timeout")??;
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        if parts.len() < 2 || !parts[1].starts_with('2') {
            bail!("HTTP upstream CONNECT rejected: {}", status_line.trim());
        }
        // Drain response headers
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        Ok(reader.into_inner())
    }

    /// Lightweight health probe dialed strictly through the independent upstream.
    pub async fn probe_target(&self, target: &str) -> Result<()> {
        let (host, port) = split_host_port(target, 443)?;
        let mut stream = self.connect(&host, port).await?;
        let _ = stream.shutdown().await;
        Ok(())
    }

    /// Fetches the current public egress IP through the dedicated upstream via plain HTTP.
    pub async fn fetch_egress_ip(&self, check_url: &str) -> Result<String> {
        let parsed = Url::parse(check_url)
            .with_context(|| format!("invalid egress_check_url: {}", check_url))?;
        if parsed.scheme() != "http" {
            bail!("egress_check_url must use http:// in MVP (got {})", parsed.scheme());
        }
        let host = parsed.host_str().context("egress_check_url missing host")?;
        let port = parsed.port().unwrap_or(80);
        let path = if let Some(q) = parsed.query() {
            format!("{}?{}", parsed.path(), q)
        } else {
            parsed.path().to_string()
        };

        let mut stream = self.connect(host, port).await?;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: sandbox-claude\r\nConnection: close\r\n\r\n",
            path, host
        );
        stream.write_all(req.as_bytes()).await?;

        let mut raw = Vec::new();
        tokio::time::timeout(self.connect_timeout, stream.read_to_end(&mut raw))
            .await
            .context("egress IP check timeout")??;
        let text = String::from_utf8_lossy(&raw);
        let body = text
            .split("\r\n\r\n")
            .nth(1)
            .or_else(|| text.split("\n\n").nth(1))
            .context("malformed HTTP response from egress IP service")?
            .trim();
        let ip: IpAddr = body
            .parse()
            .with_context(|| format!("egress IP service returned non-IP payload: {:?}", body))?;
        Ok(ip.to_string())
    }
}

pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

pub fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']').context("unclosed IPv6 bracket")?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid port")?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some(idx) = trimmed.rfind(':') {
        let host = &trimmed[..idx];
        let port = trimmed[idx + 1..].parse::<u16>().context("invalid port")?;
        Ok((host.to_string(), port))
    } else {
        Ok((trimmed.to_string(), default_port))
    }
}

pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat_v4(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local_v6(v6)
                || is_link_local_v6(v6)
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| is_private_or_special_ip(IpAddr::V4(v4)))
                    .unwrap_or(false)
        }
    }
}

fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_unique_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_link_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(target_os = "linux")]
fn bind_socket_to_interface(socket: &TcpSocket, iface: &str, _is_v6: bool) -> Result<()> {
    socket
        .bind_device(Some(iface.as_bytes()))
        .with_context(|| format!("failed to bind socket to Linux interface `{}` (may require CAP_NET_RAW or root)", iface))
}

#[cfg(target_os = "macos")]
fn bind_socket_to_interface(socket: &TcpSocket, iface: &str, is_v6: bool) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::io::AsRawFd;

    let cname = CString::new(iface).context("invalid interface name")?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        bail!("macOS network interface `{}` not found", iface);
    }
    let fd = socket.as_raw_fd();
    let (level, optname) = if is_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            &idx as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        bail!(
            "failed to bind socket to macOS interface `{}`: {}",
            iface,
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn bind_socket_to_interface(_socket: &TcpSocket, _iface: &str, _is_v6: bool) -> Result<()> {
    bail!("bind_interface is only supported on Linux and macOS");
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_and_metadata_ips() {
        assert!(is_private_or_special_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("10.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("192.168.1.10".parse().unwrap()));
        assert!(is_private_or_special_ip("169.254.169.254".parse().unwrap()));
        assert!(is_private_or_special_ip("::1".parse().unwrap()));
        assert!(!is_private_or_special_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_special_ip("160.79.104.10".parse().unwrap()));
    }
}
