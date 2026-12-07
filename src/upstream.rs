use anyhow::{Context, Result, anyhow, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

/// Which part of the egress path a failed dial points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFailure {
    /// Refused by local policy (private / special-purpose address).
    Blocked,
    /// The configured upstream itself is unusable (proxy unreachable, greeting or authentication
    /// failed, socket or interface binding failed): every target is affected.
    Upstream,
    /// Only this target failed: refused, unreachable, unresolvable, timed out or rejected by the
    /// proxy. Sandboxed code chooses the targets, so these say nothing about the egress path and
    /// must not count toward the kill-switch.
    Target,
}

#[derive(Debug)]
pub struct DialError {
    pub failure: DialFailure,
    pub error: anyhow::Error,
}

impl DialError {
    fn blocked(error: anyhow::Error) -> Self {
        Self {
            failure: DialFailure::Blocked,
            error,
        }
    }

    fn upstream(error: anyhow::Error) -> Self {
        Self {
            failure: DialFailure::Upstream,
            error,
        }
    }

    fn target(error: anyhow::Error) -> Self {
        Self {
            failure: DialFailure::Target,
            error,
        }
    }
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for DialError {}

trait ClassifyDial<T> {
    fn upstream_err(self) -> Result<T, DialError>;
    fn target_err(self) -> Result<T, DialError>;
}

impl<T, E: Into<anyhow::Error>> ClassifyDial<T> for std::result::Result<T, E> {
    fn upstream_err(self) -> Result<T, DialError> {
        self.map_err(|e| DialError::upstream(e.into()))
    }

    fn target_err(self) -> Result<T, DialError> {
        self.map_err(|e| DialError::target(e.into()))
    }
}

fn push_socks5_ip(req: &mut Vec<u8>, ip: IpAddr) {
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
                        Some(percent_decode(parsed.username()))
                    };
                    let password = parsed.password().map(percent_decode);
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
                            percent_decode(parsed.username()),
                            parsed.password().map(percent_decode).unwrap_or_default()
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
        self.connect_classified(target_host, target_port)
            .await
            .map_err(|e| e.error)
    }

    /// [`connect`](Self::connect) that also says which part of the path failed, so callers can
    /// tell a broken upstream apart from one unreachable target (see [`DialFailure`]).
    pub async fn connect_classified(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, DialError> {
        // Strip IPv6 brackets (`[::1]` from `Url::host_str()`) so bracketed literals cannot bypass
        // private-IP blocking.
        let bare_host = strip_ipv6_brackets(target_host);
        if self.block_private_ips {
            if let Ok(ip) = bare_host.parse::<IpAddr>()
                && is_private_or_special_ip(ip)
            {
                return Err(DialError::blocked(anyhow!(
                    "blocked private/special IP target: {}",
                    ip
                )));
            }
            if is_localhost_name(bare_host) {
                return Err(DialError::blocked(anyhow!(
                    "blocked loopback hostname target: {}",
                    bare_host
                )));
            }
        }

        match &self.kind {
            UpstreamKind::Direct => self.connect_direct(bare_host, target_port).await,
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
                    bare_host,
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
                    bare_host,
                    target_port,
                )
                .await
            }
        }
    }

    async fn connect_direct(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, DialError> {
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            self.connect_timeout,
            tokio::net::lookup_host((target_host, target_port)),
        )
        .await
        .context("DNS lookup timeout")
        .target_err()?
        .target_err()?
        .collect();

        if addrs.is_empty() {
            return Err(DialError::target(anyhow!(
                "DNS resolution returned no addresses for {}",
                target_host
            )));
        }

        let mut last_err = None;
        for addr in addrs {
            if self.block_private_ips && is_private_or_special_ip(addr.ip()) {
                return Err(DialError::blocked(anyhow!(
                    "blocked resolved private/special IP {} for host {}",
                    addr.ip(),
                    target_host
                )));
            }
            let socket = self.new_socket(addr)?;
            match self.connect_socket(socket, addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(DialError::target(last_err.unwrap_or_else(|| {
            anyhow!("failed to connect to {}", target_host)
        })))
    }

    async fn dial_proxy_host(
        &self,
        proxy_host: &str,
        proxy_port: u16,
    ) -> Result<TcpStream, DialError> {
        let clean_host = strip_ipv6_brackets(proxy_host);
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            self.connect_timeout,
            tokio::net::lookup_host((clean_host, proxy_port)),
        )
        .await
        .context("upstream proxy DNS timeout")
        .upstream_err()?
        .upstream_err()?
        .collect();

        let mut last_err = None;
        for addr in addrs {
            let socket = self.new_socket(addr)?;
            match self.connect_socket(socket, addr).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
        Err(DialError::upstream(last_err.unwrap_or_else(|| {
            anyhow!("failed to connect to upstream {}:{}", proxy_host, proxy_port)
        })))
    }

    /// A socket for `addr`, bound to the configured interface. Failing here breaks every dial.
    fn new_socket(&self, addr: SocketAddr) -> Result<TcpSocket, DialError> {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .upstream_err()?;
        if !self.bind_interface.is_empty() {
            bind_socket_to_interface(&socket, &self.bind_interface, addr.is_ipv6())
                .upstream_err()?;
        }
        Ok(socket)
    }

    async fn connect_socket(&self, socket: TcpSocket, addr: SocketAddr) -> Result<TcpStream> {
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
    ) -> Result<TcpStream, DialError> {
        let mut stream = self.dial_proxy_host(proxy_host, proxy_port).await?;
        // Greeting and authentication involve no target: a failure means the proxy is unusable.
        self.socks5_handshake(&mut stream, username, password)
            .await
            .upstream_err()?;
        let req = self
            .socks5_connect_request(remote_dns, target_host, target_port)
            .await?;
        stream.write_all(&req).await.upstream_err()?;
        // Everything from here on answers for this one target (refused, unreachable, timed out).
        self.socks5_connect_reply(&mut stream).await.target_err()?;
        Ok(stream)
    }

    async fn socks5_handshake(
        &self,
        stream: &mut TcpStream,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Result<()> {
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
        Ok(())
    }

    async fn socks5_connect_request(
        &self,
        remote_dns: bool,
        target_host: &str,
        target_port: u16,
    ) -> Result<Vec<u8>, DialError> {
        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER, CMD=CONNECT, RSV

        if let Ok(ip) = target_host.parse::<IpAddr>() {
            push_socks5_ip(&mut req, ip);
        } else if remote_dns {
            let domain = target_host.as_bytes();
            if domain.len() > 255 {
                return Err(DialError::target(anyhow!(
                    "target hostname too long for SOCKS5h"
                )));
            }
            req.push(0x03); // ATYP=DOMAINNAME (remote DNS resolution!)
            req.push(domain.len() as u8);
            req.extend_from_slice(domain);
        } else {
            // socks5:// local resolution
            let mut resolved = tokio::time::timeout(
                self.connect_timeout,
                tokio::net::lookup_host((target_host, target_port)),
            )
            .await
            .context("DNS lookup timeout for socks5 target")
            .target_err()?
            .target_err()?;
            let addr = resolved
                .next()
                .context("DNS lookup returned empty for socks5 target")
                .target_err()?;
            if self.block_private_ips && is_private_or_special_ip(addr.ip()) {
                return Err(DialError::blocked(anyhow!(
                    "blocked private IP {} for {}",
                    addr.ip(),
                    target_host
                )));
            }
            push_socks5_ip(&mut req, addr.ip());
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        Ok(req)
    }

    async fn socks5_connect_reply(&self, stream: &mut TcpStream) -> Result<()> {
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
                tokio::time::timeout(self.connect_timeout, stream.read_exact(&mut skip))
                    .await
                    .context("SOCKS5 reply body timeout")??;
            }
            0x03 => {
                let mut len = [0u8; 1];
                tokio::time::timeout(self.connect_timeout, stream.read_exact(&mut len))
                    .await
                    .context("SOCKS5 reply domain length timeout")??;
                let mut skip = vec![0u8; len[0] as usize + 2];
                tokio::time::timeout(self.connect_timeout, stream.read_exact(&mut skip))
                    .await
                    .context("SOCKS5 reply domain body timeout")??;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                tokio::time::timeout(self.connect_timeout, stream.read_exact(&mut skip))
                    .await
                    .context("SOCKS5 reply IPv6 body timeout")??;
            }
            atyp => bail!("invalid SOCKS5 reply ATYP: {}", atyp),
        }
        Ok(())
    }

    async fn connect_via_http_proxy(
        &self,
        proxy_host: &str,
        proxy_port: u16,
        auth_header: Option<&str>,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream, DialError> {
        // Block explicit localhost names before forwarding to an HTTP proxy (never call host
        // `lookup_host` here, which would break on hosts running Fake-IP DNS in 198.18.0.0/15
        // and leak sandboxed domain lookups to the host resolver).
        if self.block_private_ips && is_localhost_name(target_host) {
            return Err(DialError::blocked(anyhow!(
                "blocked loopback hostname target: {}",
                target_host
            )));
        }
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
        stream.write_all(req.as_bytes()).await.upstream_err()?;

        // The proxy answers after dialing the target, so the answer concerns this one target —
        // except for a rejection of our own credentials.
        // Read response headers directly from `stream` without a `BufReader` so we never
        // over-read and drop server-speaks-first bytes (e.g. SSH banners) arriving right after `\r\n\r\n`.
        let status_line = read_http_line_exact(&mut stream, self.connect_timeout, 8192)
            .await
            .context("HTTP upstream CONNECT status line failed")
            .target_err()?;
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        if parts.get(1) == Some(&"407") {
            return Err(DialError::upstream(anyhow!(
                "HTTP upstream rejected the proxy credentials: {}",
                status_line.trim()
            )));
        }
        if parts.len() < 2 || !parts[1].starts_with('2') {
            return Err(DialError::target(anyhow!(
                "HTTP upstream CONNECT rejected: {}",
                status_line.trim()
            )));
        }
        // Drain response headers with timeout and line/size caps
        let mut header_count = 0usize;
        loop {
            header_count += 1;
            if header_count > 128 {
                return Err(DialError::target(anyhow!(
                    "HTTP upstream CONNECT returned too many headers"
                )));
            }
            let line = read_http_line_exact(&mut stream, self.connect_timeout, 8192)
                .await
                .context("HTTP upstream CONNECT header failed")
                .target_err()?;
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        Ok(stream)
    }

    /// End-to-end health probe: dials `target` (`host:port` of a TLS server) through the
    /// upstream, sends a TLS ClientHello and requires a ServerHello back.
    ///
    /// A bare TCP connect proves nothing behind a local proxy sidecar: xray and most tunnel
    /// protocols (vless / trojan / shadowsocks) report the SOCKS CONNECT as successful before the
    /// remote side has even been reached. Only an answer from the target itself shows that the
    /// whole path works.
    pub async fn probe_target(&self, target: &str) -> Result<()> {
        let (host, port) = split_host_port(target, 443)?;
        let budget = self.connect_timeout * 3;
        let probe = async {
            let mut stream = self.connect(&host, port).await?;
            crate::probe::verify_tls_server_hello(&mut stream, &host, self.connect_timeout)
                .await?;
            let _ = stream.shutdown().await;
            Ok(())
        };
        tokio::time::timeout(budget, probe)
            .await
            .with_context(|| format!("end-to-end probe to {} timed out", target))?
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
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            path, host
        );
        stream.write_all(req.as_bytes()).await?;

        let mut raw = Vec::new();
        tokio::time::timeout(
            self.connect_timeout,
            tokio::io::AsyncReadExt::take(&mut stream, 64 * 1024).read_to_end(&mut raw),
        )
        .await
        .context("egress IP check timeout")??;
        let (hdr_end, body_start) = find_http_header_end(&raw)
            .context("malformed HTTP response from egress IP service")?;
        let hdrs = String::from_utf8_lossy(&raw[..hdr_end]);
        let raw_body = &raw[body_start..];
        let is_chunked = hdrs
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
        let decoded = if is_chunked {
            decode_http_chunked_bytes(raw_body)
        } else {
            String::from_utf8_lossy(raw_body).into_owned()
        };
        let body = decoded.trim();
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

pub fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_localhost_name(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h == "ip6-localhost"
        || h == "ip6-loopback"
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(val) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_http_line_exact(
    stream: &mut TcpStream,
    timeout: Duration,
    max_len: usize,
) -> Result<String> {
    let read_fut = async {
        let mut buf = Vec::with_capacity(128);
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                break;
            }
            buf.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
            if buf.len() > max_len {
                anyhow::bail!("HTTP response line exceeds {} bytes", max_len);
            }
        }
        Ok::<String, anyhow::Error>(String::from_utf8_lossy(&buf).into_owned())
    };
    tokio::time::timeout(timeout, read_fut)
        .await
        .context("HTTP response timeout")?
}

fn find_http_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, pos + 4));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, pos + 2));
    }
    None
}

fn decode_http_chunked_bytes(body: &[u8]) -> String {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let Some((line_end, after_idx)) = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| (p, p + 2))
            .or_else(|| rest.iter().position(|&b| b == b'\n').map(|p| (p, p + 1)))
        else {
            break;
        };
        let size_line = String::from_utf8_lossy(&rest[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        let after = &rest[after_idx..];
        if size == 0 || after.len() < size {
            break;
        }
        out.extend_from_slice(&after[..size]);
        let rem = &after[size..];
        rest = rem
            .strip_prefix(b"\r\n")
            .or_else(|| rem.strip_prefix(b"\n"))
            .unwrap_or(rem);
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat_v4(v4)
                || o[0] == 0 // 0.0.0.0/8 ("this network")
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 (benchmarking / Fake-IP)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol)
                || o[0] >= 240 // 240.0.0.0/4 (reserved)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // IPv4-compatible `::/96` (non-zero, non-::1)
            let is_v4_compat = s[0..6] == [0, 0, 0, 0, 0, 0] && !(s[6] == 0 && s[7] <= 1);
            // NAT64 well-known `64:ff9b::/96` and local-use `64:ff9b:1::/48`
            let is_nat64 = (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001);
            // 6to4 `2002::/16` (check embedded IPv4)
            let is_private_6to4 = s[0] == 0x2002 && {
                let embedded = Ipv4Addr::new(
                    (s[1] >> 8) as u8,
                    s[1] as u8,
                    (s[2] >> 8) as u8,
                    s[2] as u8,
                );
                is_private_or_special_ip(IpAddr::V4(embedded))
            };
            // Teredo `2001:0000::/32`, documentation `2001:db8::/32`, deprecated site-local `fec0::/10`
            let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
            let is_doc_v6 = s[0] == 0x2001 && s[1] == 0x0db8;
            let is_site_local = (s[0] & 0xffc0) == 0xfec0;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local_v6(v6)
                || is_link_local_v6(v6)
                || is_v4_compat
                || is_nat64
                || is_private_6to4
                || is_teredo
                || is_doc_v6
                || is_site_local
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
        assert!(is_private_or_special_ip("0.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("198.18.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("240.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("::1".parse().unwrap()));
        assert!(is_private_or_special_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(is_private_or_special_ip("fec0::1".parse().unwrap()));
        assert!(!is_private_or_special_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_special_ip("160.79.104.10".parse().unwrap()));
        assert!(!is_private_or_special_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn blocks_bracketed_ipv6_private_literals_and_decodes_upstream_creds() {
        let mut d = dialer("");
        d.block_private_ips = true;
        assert_eq!(failure_of(&d, "[::1]", 8080).await, DialFailure::Blocked);
        assert_eq!(
            failure_of(&d, "[::ffff:127.0.0.1]", 8080).await,
            DialFailure::Blocked
        );

        let parsed =
            UpstreamDialer::from_config("socks5h://user%40x:p%3Ass%2F1@127.0.0.1:1080", "", true)
                .unwrap();
        match parsed.kind {
            UpstreamKind::Socks5 {
                username, password, ..
            } => {
                assert_eq!(username.as_deref(), Some("user@x"));
                assert_eq!(password.as_deref(), Some("p:ss/1"));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }
    #[derive(Clone, Copy)]
    enum AfterConnect {
        /// Close right after acknowledging CONNECT, like xray whose remote end is down.
        Close,
        /// Answer the ClientHello with a ServerHello, like a reachable TLS server.
        ServerHello,
    }

    /// Minimal SOCKS5 server answering every CONNECT with `reply`; it accepts the credentials
    /// `u` / `p` only when `accept_auth` is set.
    async fn fake_socks5(reply: u8, accept_auth: bool, after: AfterConnect) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    s.read_exact(&mut head).await?;
                    let mut methods = vec![0u8; head[1] as usize];
                    s.read_exact(&mut methods).await?;
                    if methods.contains(&0x02) {
                        s.write_all(&[0x05, 0x02]).await?;
                        let mut v = [0u8; 2];
                        s.read_exact(&mut v).await?;
                        let mut user = vec![0u8; v[1] as usize + 1];
                        s.read_exact(&mut user).await?;
                        let mut pass = vec![0u8; user[v[1] as usize] as usize];
                        s.read_exact(&mut pass).await?;
                        let ok = accept_auth && &user[..v[1] as usize] == b"u" && pass == b"p";
                        s.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await?;
                        if !ok {
                            return Ok(());
                        }
                    } else {
                        s.write_all(&[0x05, 0x00]).await?;
                    }
                    let mut req = [0u8; 4];
                    s.read_exact(&mut req).await?;
                    let rest = match req[3] {
                        0x01 => 6,
                        0x04 => 18,
                        _ => {
                            let mut len = [0u8; 1];
                            s.read_exact(&mut len).await?;
                            len[0] as usize + 2
                        }
                    };
                    let mut skip = vec![0u8; rest];
                    s.read_exact(&mut skip).await?;
                    s.write_all(&[0x05, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await?;
                    if reply == 0x00 && matches!(after, AfterConnect::ServerHello) {
                        let mut hdr = [0u8; 5];
                        s.read_exact(&mut hdr).await?;
                        let mut hello = vec![0u8; u16::from_be_bytes([hdr[3], hdr[4]]) as usize];
                        s.read_exact(&mut hello).await?;
                        s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                            .await?;
                        let mut sink = [0u8; 64];
                        let _ = s.read(&mut sink).await;
                    }
                    Ok::<(), std::io::Error>(())
                });
            }
        });
        port
    }

    async fn fake_http_proxy(status_line: &'static str) -> u16 {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(s);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    let reply = format!("{status_line}\r\nContent-Length: 0\r\n\r\n");
                    let _ = reader.get_mut().write_all(reply.as_bytes()).await;
                });
            }
        });
        port
    }

    async fn closed_port() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    fn dialer(upstream: &str) -> UpstreamDialer {
        let mut d = UpstreamDialer::from_config(upstream, "", false).unwrap();
        d.connect_timeout = Duration::from_secs(3);
        d
    }

    async fn failure_of(d: &UpstreamDialer, host: &str, port: u16) -> DialFailure {
        d.connect_classified(host, port).await.unwrap_err().failure
    }

    #[tokio::test]
    async fn dial_failures_are_attributed_to_the_upstream_or_to_the_target() {
        let refusing = fake_socks5(0x05, true, AfterConnect::Close).await;
        let d = dialer(&format!("socks5h://127.0.0.1:{refusing}"));
        assert_eq!(failure_of(&d, "claude.ai", 81).await, DialFailure::Target);

        let picky = fake_socks5(0x00, false, AfterConnect::Close).await;
        let d = dialer(&format!("socks5h://u:p@127.0.0.1:{picky}"));
        assert_eq!(failure_of(&d, "claude.ai", 443).await, DialFailure::Upstream);

        let gone = closed_port().await;
        let d = dialer(&format!("socks5h://127.0.0.1:{gone}"));
        assert_eq!(failure_of(&d, "claude.ai", 443).await, DialFailure::Upstream);

        let bad_gateway = fake_http_proxy("HTTP/1.1 502 Bad Gateway").await;
        let d = dialer(&format!("http://127.0.0.1:{bad_gateway}"));
        assert_eq!(failure_of(&d, "claude.ai", 81).await, DialFailure::Target);

        let auth_required = fake_http_proxy("HTTP/1.1 407 Proxy Authentication Required").await;
        let d = dialer(&format!("http://127.0.0.1:{auth_required}"));
        assert_eq!(failure_of(&d, "claude.ai", 443).await, DialFailure::Upstream);

        let d = dialer("");
        assert_eq!(failure_of(&d, "127.0.0.1", gone).await, DialFailure::Target);

        let mut d = dialer("");
        d.block_private_ips = true;
        assert_eq!(failure_of(&d, "10.0.0.1", 443).await, DialFailure::Blocked);
    }

    #[tokio::test]
    async fn probe_requires_an_answer_from_the_far_side() {
        let remote_down = fake_socks5(0x00, true, AfterConnect::Close).await;
        let d = dialer(&format!("socks5h://127.0.0.1:{remote_down}"));
        assert!(
            d.connect("api.anthropic.com", 443).await.is_ok(),
            "a bare dial through such a sidecar looks healthy"
        );
        assert!(d.probe_target("api.anthropic.com:443").await.is_err());

        let healthy = fake_socks5(0x00, true, AfterConnect::ServerHello).await;
        let d = dialer(&format!("socks5h://u:p@127.0.0.1:{healthy}"));
        d.probe_target("api.anthropic.com:443").await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_preserves_server_speaks_first_banner() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(s);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            // Send 200 headers AND the remote server's SSH banner in the exact same write!
            let payload = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\nSSH-2.0-OpenSSH_9.9\r\n";
            reader.get_mut().write_all(payload).await.unwrap();
        });

        let d = dialer(&format!("http://127.0.0.1:{port}"));
        let mut stream = d.connect("github.com", 22).await.unwrap();
        let mut banner = [0u8; 21];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-OpenSSH_9.9\r\n");
    }

    #[test]
    fn decode_chunked_handles_multibyte_utf8_without_panicking() {
        // Multi-byte UTF-8 character split mid-codepoint across two chunks (2 + 1 bytes).
        let raw = b"2\r\n\xe4\xb8\r\n1\r\n\xad\r\n0\r\n\r\n";
        assert_eq!(decode_http_chunked_bytes(raw), "中");
        let ip_chunked = b"7\r\n1.2.3.4\r\n0\r\n\r\n";
        assert_eq!(decode_http_chunked_bytes(ip_chunked), "1.2.3.4");
    }
}
