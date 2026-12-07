use crate::config::NetworkMode;
use crate::killswitch::KillSwitch;
use crate::upstream::{DialFailure, SharedDialer, split_host_port};
use anyhow::{Context, Result};
use chrono::Local;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tokio::task::JoinHandle;
use url::Url;

const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_HEADER_LINE_BYTES: usize = 8192;
const MAX_HTTP_HEADERS: usize = 128;

#[derive(Clone)]
pub struct ProxyPolicy {
    pub mode: NetworkMode,
    pub allow_domains: Vec<String>,
    pub allow_ip_literals: bool,
    pub required_auth_token: Option<String>,
    /// Raw session token for RFC 1929 SOCKS5 username/password auth (`username = "gate"`).
    pub required_socks_password: Option<String>,
    pub egress_log_path: PathBuf,
    /// Omit `X-Sandbox-Claude` headers and `sandbox-claude` wording from proxy error responses.
    pub hide_sandbox_markers: bool,
}

/// Hot-swappable wrapper for `ProxyPolicy` so `sc net reload` updates mode/allowlist live.
#[derive(Clone)]
pub struct SharedPolicy {
    inner: Arc<RwLock<Arc<ProxyPolicy>>>,
}

impl SharedPolicy {
    pub fn new(policy: Arc<ProxyPolicy>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(policy)),
        }
    }

    pub fn current(&self) -> Arc<ProxyPolicy> {
        self.inner.read().unwrap().clone()
    }

    pub fn swap(&self, new_policy: Arc<ProxyPolicy>) {
        *self.inner.write().unwrap() = new_policy;
    }
}

impl ProxyPolicy {
    pub fn is_host_allowed(&self, host: &str) -> Result<(), String> {
        if host.is_empty() {
            return Err("empty target host".into());
        }
        // A bracketed IPv6 literal (from an absolute URL) is still an IP literal.
        let bare = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(inner) if inner.parse::<Ipv6Addr>().is_ok() => inner,
            _ => host,
        };
        if !is_valid_hostname(bare) {
            return Err(format!(
                "invalid target host name: {}",
                sanitize_log_text(host)
            ));
        }
        let h = bare.trim_end_matches('.').to_ascii_lowercase();
        if h.parse::<IpAddr>().is_ok() && !self.allow_ip_literals {
            return Err(format!("direct IP literal blocked: {}", h));
        }
        if self.mode == NetworkMode::Open {
            return Ok(());
        }
        for pat in &self.allow_domains {
            if domain_matches(&h, pat) {
                return Ok(());
            }
        }
        Err(format!("domain not in {} allowlist: {}", self.mode, h))
    }

    fn log_decision(&self, action: &str, method: &str, target: &str, detail: &str) {
        let path = crate::paths::resolve_daily_log_path(&self.egress_log_path);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = writeln!(
                f,
                "{} [{}] {} {} ({})",
                ts,
                action,
                sanitize_log_text(method),
                sanitize_log_text(target),
                sanitize_log_text(detail)
            );
        }
    }
}

/// Syntax check for a target host: an IP literal, or a DNS name of letter / digit / `-` / `_`
/// labels (1–63 bytes each, 253 in total, optional trailing dot). Names arrive from sandboxed
/// code (SOCKS5 domains, CONNECT targets, DNS questions), so anything else — control characters,
/// spaces, `%`, `/`, non-ASCII — is refused before it reaches the allowlist, the upstream or a log.
pub fn is_valid_hostname(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Makes text that may come from sandboxed code safe for a log line that is later printed to a
/// terminal: control characters (ESC, CR, LF, the C1 range, …), Unicode line separators and
/// bidirectional overrides become `\u{..}` escapes, so nothing can forge log lines or emit
/// terminal escape sequences when the log is viewed.
pub fn sanitize_log_text(text: &str) -> std::borrow::Cow<'_, str> {
    fn needs_escape(c: char) -> bool {
        c.is_control()
            || matches!(
                c,
                '\u{2028}' | '\u{2029}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
    }
    if !text.chars().any(needs_escape) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if needs_escape(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

pub fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{}", suffix))
    } else {
        h == p
    }
}

pub struct GateProxyHandle {
    pub unix_socket: Option<PathBuf>,
    pub tcp_port: Option<u16>,
    task: JoinHandle<()>,
}

impl GateProxyHandle {
    pub fn shutdown(self) {
        self.task.abort();
        if let Some(sock) = self.unix_socket {
            let _ = std::fs::remove_file(sock);
        }
    }
}

/// Starts the host Gate proxy on a Unix Domain Socket (used on Linux with `bwrap --unshare-net`).
pub async fn start_unix_proxy(
    socket_path: PathBuf,
    dialer: SharedDialer,
    policy: SharedPolicy,
    killswitch: Arc<KillSwitch>,
) -> Result<GateProxyHandle> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("failed to bind Gate Unix socket at {}", socket_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
    }

    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let dialer = dialer.current();
                    let policy = policy.current();
                    let ks = Arc::clone(&killswitch);
                    tokio::spawn(async move {
                        let _ = handle_client(stream, dialer, policy, ks).await;
                    });
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    });

    Ok(GateProxyHandle {
        unix_socket: Some(socket_path),
        tcp_port: None,
        task,
    })
}

/// Starts the host Gate proxy on `127.0.0.1:0` (used on macOS with `sandbox-exec`).
pub async fn start_tcp_proxy(
    dialer: SharedDialer,
    policy: SharedPolicy,
    killswitch: Arc<KillSwitch>,
) -> Result<GateProxyHandle> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed to bind Gate local TCP proxy")?;
    let port = listener.local_addr()?.port();

    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    let dialer = dialer.current();
                    let policy = policy.current();
                    let ks = Arc::clone(&killswitch);
                    tokio::spawn(async move {
                        let _ = handle_client(stream, dialer, policy, ks).await;
                    });
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    });

    Ok(GateProxyHandle {
        unix_socket: None,
        tcp_port: Some(port),
        task,
    })
}

async fn handle_client<S>(
    stream: S,
    dialer: Arc<crate::upstream::UpstreamDialer>,
    policy: Arc<ProxyPolicy>,
    killswitch: Arc<KillSwitch>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = BufReader::new(stream);
    let peek = match tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.fill_buf()).await {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Ok(()),
    };
    if peek.is_empty() {
        return Ok(());
    }
    if peek[0] == 0x05 {
        return handle_socks5(reader, dialer, policy, killswitch).await;
    }

    let mut request_line = String::new();
    let n = match tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_line(&mut request_line)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Ok(()),
    };
    if n == 0 {
        return Ok(());
    }
    if request_line.len() > MAX_HTTP_HEADER_LINE_BYTES {
        let mut client = reader.into_inner();
        let _ = send_error(&mut client, "414 URI Too Long", "request line too long", None).await;
        return Ok(());
    }

    let mut headers = Vec::new();
    let mut proxy_auth_header: Option<String> = None;
    loop {
        if headers.len() >= MAX_HTTP_HEADERS {
            let mut client = reader.into_inner();
            let _ = send_error(&mut client, "431 Request Header Fields Too Large", "too many headers", None).await;
            return Ok(());
        }
        let mut line = String::new();
        let read = match tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_line(&mut line)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(()),
        };
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line.len() > MAX_HTTP_HEADER_LINE_BYTES {
            let mut client = reader.into_inner();
            let _ = send_error(&mut client, "431 Request Header Fields Too Large", "header line too long", None).await;
            return Ok(());
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth_header = Some(v.trim().to_string());
                continue; // Strip Proxy-Authorization before forwarding upstream
            }
        }
        headers.push(line);
    }

    // Preserve any body / pipelined bytes already buffered in `BufReader`!
    let buffered = reader.buffer().to_vec();
    let mut client = reader.into_inner();

    // 1. Optional session token check (used on macOS localhost TCP listener)
    if let Some(expected) = &policy.required_auth_token {
        let ok = proxy_auth_header
            .as_deref()
            .map(|h| h == expected)
            .unwrap_or(false);
        if !ok {
            let msg = if policy.hide_sandbox_markers {
                "proxy authentication required"
            } else {
                "missing or invalid sandbox-claude session token"
            };
            let _ = send_error(&mut client, "407 Proxy Authentication Required", msg, None).await;
            return Ok(());
        }
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        let _ = send_error(&mut client, "400 Bad Request", "malformed HTTP request", None).await;
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    // 2. EMERGENCY KILL-SWITCH CHECK (Fail-Closed)
    if killswitch.is_tripped() {
        killswitch.record_blocked();
        let reason = killswitch
            .trip_reason()
            .unwrap_or_else(|| "emergency kill-switch engaged".into());
        policy.log_decision("KILLSWITCH", method, target, &reason);
        let _ = send_killswitch_error(
            &mut client,
            &policy,
            &format!("sandbox-claude emergency kill-switch engaged: {}", reason),
        )
        .await;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, buffered, target, dialer, policy, killswitch).await
    } else {
        handle_plain_http(
            client, buffered, method, target, version, headers, dialer, policy, killswitch,
        )
        .await
    }
}

async fn handle_connect<S>(
    mut client: S,
    buffered: Vec<u8>,
    target: &str,
    dialer: Arc<crate::upstream::UpstreamDialer>,
    policy: Arc<ProxyPolicy>,
    killswitch: Arc<KillSwitch>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (host, port) = match split_host_port(target, 443) {
        Ok(hp) => hp,
        Err(e) => {
            let _ = send_error(&mut client, "400 Bad Request", &e.to_string(), None).await;
            return Ok(());
        }
    };

    if let Err(reason) = policy.is_host_allowed(&host) {
        killswitch.record_blocked();
        policy.log_decision("BLOCKED", "CONNECT", target, &reason);
        let _ = send_error(&mut client, "403 Forbidden", &reason, None).await;
        return Ok(());
    }

    let Some((_conn_guard, mut kill_rx)) = killswitch.register_conn() else {
        killswitch.record_blocked();
        policy.log_decision("KILLSWITCH", "CONNECT", target, "tripped during registration");
        let _ = send_killswitch_error(
            &mut client,
            &policy,
            "sandbox-claude sandbox network disconnected (kill-switch engaged)",
        )
        .await;
        return Ok(());
    };

    let mut upstream = tokio::select! {
        biased;
        _ = &mut kill_rx => {
            killswitch.record_blocked();
            policy.log_decision("KILLSWITCH", "CONNECT", target, "tripped during upstream dial");
            let _ = send_killswitch_error(
                &mut client,
                &policy,
                "sandbox-claude sandbox network disconnected (kill-switch engaged)",
            )
            .await;
            return Ok(());
        }
        res = dialer.connect_classified(&host, port) => match res {
            Ok(s) => {
                if killswitch.is_tripped() {
                    drop(s);
                    killswitch.record_blocked();
                    policy.log_decision("KILLSWITCH", "CONNECT", target, "tripped after upstream dial");
                    let _ = send_killswitch_error(
                        &mut client,
                        &policy,
                        "sandbox-claude sandbox network disconnected (kill-switch engaged)",
                    )
                    .await;
                    return Ok(());
                }
                killswitch.record_upstream_success();
                s
            }
            Err(e) => {
                let err_str = e.to_string();
                if e.failure == DialFailure::Blocked {
                    killswitch.record_blocked();
                    policy.log_decision("BLOCKED", "CONNECT", target, &err_str);
                    let _ = send_error(&mut client, "403 Forbidden", &err_str, None).await;
                } else {
                    record_dial_failure(&killswitch, &policy, e.failure, "CONNECT", target, &err_str);
                    let _ = send_error(&mut client, "502 Bad Gateway", &err_str, None).await;
                }
                return Ok(());
            }
        }
    };

    killswitch.record_allowed();
    policy.log_decision("ALLOWED", "CONNECT", target, &dialer.raw_label);

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if !buffered.is_empty() {
        upstream.write_all(&buffered).await?;
    }

    tokio::select! {
        biased;
        _ = &mut kill_rx => {
            // Sandbox network cut: immediately sever both halves (Claude Code process stays alive)
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_plain_http<S>(
    mut client: S,
    buffered: Vec<u8>,
    method: &str,
    target: &str,
    version: &str,
    headers: Vec<String>,
    dialer: Arc<crate::upstream::UpstreamDialer>,
    policy: Arc<ProxyPolicy>,
    killswitch: Arc<KillSwitch>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let parsed = match Url::parse(target) {
        Ok(u) => u,
        Err(_) => {
            let _ = send_error(
                &mut client,
                "400 Bad Request",
                "expected absolute URI for HTTP proxy request",
                None,
            )
            .await;
            return Ok(());
        }
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        let _ = send_error(
            &mut client,
            "400 Bad Request",
            "unsupported URL scheme for HTTP proxy request",
            None,
        )
        .await;
        return Ok(());
    }
    let Some(raw_host) = parsed.host_str() else {
        let _ = send_error(&mut client, "400 Bad Request", "missing host in URL", None).await;
        return Ok(());
    };
    let host = crate::upstream::strip_ipv6_brackets(raw_host);
    let port = parsed.port_or_known_default().unwrap_or(80);

    // Prevent plain-HTTP domain fronting (`GET http://allowed/ + Host: blocked`).
    for h in &headers {
        if let Some((k, v)) = h.split_once(':')
            && k.eq_ignore_ascii_case("host")
        {
            let Ok((hdr_host, _)) = split_host_port(v.trim(), port) else {
                let _ = send_error(&mut client, "400 Bad Request", "malformed Host header", None)
                    .await;
                return Ok(());
            };
            if !hdr_host.eq_ignore_ascii_case(host) {
                killswitch.record_blocked();
                policy.log_decision("BLOCKED", method, target, "Host header mismatch");
                let _ = send_error(
                    &mut client,
                    "400 Bad Request",
                    "Host header does not match request URI",
                    None,
                )
                .await;
                return Ok(());
            }
        }
    }

    if let Err(reason) = policy.is_host_allowed(host) {
        killswitch.record_blocked();
        policy.log_decision("BLOCKED", method, target, &reason);
        let _ = send_error(&mut client, "403 Forbidden", &reason, None).await;
        return Ok(());
    }

    let Some((_conn_guard, mut kill_rx)) = killswitch.register_conn() else {
        killswitch.record_blocked();
        policy.log_decision("KILLSWITCH", method, target, "tripped during registration");
        let _ = send_killswitch_error(
            &mut client,
            &policy,
            "sandbox-claude sandbox network disconnected (kill-switch engaged)",
        )
        .await;
        return Ok(());
    };

    let mut upstream = tokio::select! {
        biased;
        _ = &mut kill_rx => {
            killswitch.record_blocked();
            policy.log_decision("KILLSWITCH", method, target, "tripped during upstream dial");
            let _ = send_killswitch_error(
                &mut client,
                &policy,
                "sandbox-claude sandbox network disconnected (kill-switch engaged)",
            )
            .await;
            return Ok(());
        }
        res = dialer.connect_classified(host, port) => match res {
            Ok(s) => {
                if killswitch.is_tripped() {
                    drop(s);
                    killswitch.record_blocked();
                    policy.log_decision("KILLSWITCH", method, target, "tripped after upstream dial");
                    let _ = send_killswitch_error(
                        &mut client,
                        &policy,
                        "sandbox-claude sandbox network disconnected (kill-switch engaged)",
                    )
                    .await;
                    return Ok(());
                }
                killswitch.record_upstream_success();
                s
            }
            Err(e) => {
                let err_str = e.to_string();
                if e.failure == DialFailure::Blocked {
                    killswitch.record_blocked();
                    policy.log_decision("BLOCKED", method, target, &err_str);
                    let _ = send_error(&mut client, "403 Forbidden", &err_str, None).await;
                } else {
                    record_dial_failure(&killswitch, &policy, e.failure, method, target, &err_str);
                    let _ = send_error(&mut client, "502 Bad Gateway", &err_str, None).await;
                }
                return Ok(());
            }
        }
    };

    killswitch.record_allowed();
    policy.log_decision("ALLOWED", method, target, &dialer.raw_label);

    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => parsed.path().to_string(),
    };

    let mut out = format!("{} {} {}\r\n", method, path_and_query, version);
    for h in headers {
        let lower = h.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("connection:") {
            continue;
        }
        out.push_str(&h);
    }
    // Force Connection: close so subsequent HTTP keep-alive requests cannot bypass policy/logging.
    out.push_str("Connection: close\r\n\r\n");
    upstream.write_all(out.as_bytes()).await?;
    if !buffered.is_empty() {
        upstream.write_all(&buffered).await?;
    }

    tokio::select! {
        biased;
        _ = &mut kill_rx => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
    }

    Ok(())
}

/// Logs a failed dial and counts it toward the kill-switch only when the upstream itself broke.
/// A target that refuses, times out or does not resolve is chosen by sandboxed code: counting it
/// would let any sandbox cut the shared egress for every session by dialing a closed port twice,
/// and it says nothing about the egress path anyway (the watchdog's end-to-end probe does).
fn record_dial_failure(
    killswitch: &KillSwitch,
    policy: &ProxyPolicy,
    failure: DialFailure,
    method: &str,
    target: &str,
    err: &str,
) {
    if failure == DialFailure::Upstream {
        killswitch.record_upstream_failure(err);
        policy.log_decision("UPSTREAM_ERR", method, target, err);
    } else {
        policy.log_decision("DIAL_ERR", method, target, err);
    }
}

async fn send_socks5_reply<S: AsyncWrite + Unpin>(stream: &mut S, rep: u8) -> Result<()> {
    // VER=0x05, REP, RSV=0x00, ATYP=0x01 (IPv4), BND.ADDR=0.0.0.0, BND.PORT=0
    stream
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}

async fn handle_socks5<S>(
    mut reader: BufReader<S>,
    dialer: Arc<crate::upstream::UpstreamDialer>,
    policy: Arc<ProxyPolicy>,
    killswitch: Arc<KillSwitch>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // 1. Greeting: [VER, NMETHODS, METHODS...] (with handshake timeout)
    let mut hdr = [0u8; 2];
    tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut hdr))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 greeting timeout"))??;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut methods))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 methods timeout"))??;

    if let Some(expected_pw) = &policy.required_socks_password {
        if !methods.contains(&0x02) {
            let _ = reader.get_mut().write_all(&[0x05, 0xff]).await;
            return Ok(());
        }
        reader.get_mut().write_all(&[0x05, 0x02]).await?;

        // RFC 1929 Username/Password authentication
        let mut auth_hdr = [0u8; 2];
        tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut auth_hdr))
            .await
            .map_err(|_| anyhow::anyhow!("SOCKS5 auth header timeout"))??;
        if auth_hdr[0] != 0x01 {
            let _ = reader.get_mut().write_all(&[0x01, 0x01]).await;
            return Ok(());
        }
        let ulen = auth_hdr[1] as usize;
        let mut uname = vec![0u8; ulen];
        tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut uname))
            .await
            .map_err(|_| anyhow::anyhow!("SOCKS5 auth username timeout"))??;
        let mut plen_buf = [0u8; 1];
        tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut plen_buf))
            .await
            .map_err(|_| anyhow::anyhow!("SOCKS5 auth password length timeout"))??;
        let mut passwd = vec![0u8; plen_buf[0] as usize];
        tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut passwd))
            .await
            .map_err(|_| anyhow::anyhow!("SOCKS5 auth password timeout"))??;

        let ok = uname == b"gate" && passwd == expected_pw.as_bytes();
        if !ok {
            let _ = reader.get_mut().write_all(&[0x01, 0x01]).await;
            return Ok(());
        }
        reader.get_mut().write_all(&[0x01, 0x00]).await?;
    } else if methods.contains(&0x00) {
        reader.get_mut().write_all(&[0x05, 0x00]).await?;
    } else {
        let _ = reader.get_mut().write_all(&[0x05, 0xff]).await;
        return Ok(());
    }

    // 2. Request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
    let mut req_hdr = [0u8; 4];
    tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut req_hdr))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 request header timeout"))??;
    if req_hdr[0] != 0x05 {
        return Ok(());
    }
    if req_hdr[1] != 0x01 {
        let _ = send_socks5_reply(reader.get_mut(), 0x07).await;
        return Ok(());
    }

    let host = match req_hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut b))
                .await
                .map_err(|_| anyhow::anyhow!("SOCKS5 IPv4 timeout"))??;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut len))
                .await
                .map_err(|_| anyhow::anyhow!("SOCKS5 domain len timeout"))??;
            let mut domain = vec![0u8; len[0] as usize];
            tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut domain))
                .await
                .map_err(|_| anyhow::anyhow!("SOCKS5 domain timeout"))??;
            String::from_utf8_lossy(&domain).into_owned()
        }
        0x04 => {
            let mut b = [0u8; 16];
            tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut b))
                .await
                .map_err(|_| anyhow::anyhow!("SOCKS5 IPv6 timeout"))??;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            let _ = send_socks5_reply(reader.get_mut(), 0x08).await;
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, reader.read_exact(&mut port_buf))
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 port timeout"))??;
    let port = u16::from_be_bytes(port_buf);
    let target = format!("{}:{}", host, port);

    // 3. Emergency kill-switch check (fail-closed)
    if killswitch.is_tripped() {
        killswitch.record_blocked();
        let reason = killswitch
            .trip_reason()
            .unwrap_or_else(|| "sandbox network disconnected".into());
        policy.log_decision("KILLSWITCH", "SOCKS5", &target, &reason);
        let _ = send_socks5_reply(reader.get_mut(), 0x03).await;
        return Ok(());
    }

    // 4. Domain / IP policy check
    if let Err(reason) = policy.is_host_allowed(&host) {
        killswitch.record_blocked();
        policy.log_decision("BLOCKED", "SOCKS5", &target, &reason);
        let _ = send_socks5_reply(reader.get_mut(), 0x02).await;
        return Ok(());
    }

    let Some((_conn_guard, mut kill_rx)) = killswitch.register_conn() else {
        killswitch.record_blocked();
        policy.log_decision("KILLSWITCH", "SOCKS5", &target, "tripped during registration");
        let _ = send_socks5_reply(reader.get_mut(), 0x03).await;
        return Ok(());
    };

    let mut upstream = tokio::select! {
        biased;
        _ = &mut kill_rx => {
            killswitch.record_blocked();
            policy.log_decision("KILLSWITCH", "SOCKS5", &target, "tripped during upstream dial");
            let _ = send_socks5_reply(reader.get_mut(), 0x03).await;
            return Ok(());
        }
        res = dialer.connect_classified(&host, port) => match res {
            Ok(s) => {
                if killswitch.is_tripped() {
                    drop(s);
                    killswitch.record_blocked();
                    policy.log_decision("KILLSWITCH", "SOCKS5", &target, "tripped after upstream dial");
                    let _ = send_socks5_reply(reader.get_mut(), 0x03).await;
                    return Ok(());
                }
                killswitch.record_upstream_success();
                s
            }
            Err(e) => {
                let err_str = e.to_string();
                if e.failure == DialFailure::Blocked {
                    killswitch.record_blocked();
                    policy.log_decision("BLOCKED", "SOCKS5", &target, &err_str);
                    let _ = send_socks5_reply(reader.get_mut(), 0x02).await;
                } else {
                    record_dial_failure(&killswitch, &policy, e.failure, "SOCKS5", &target, &err_str);
                    let _ = send_socks5_reply(reader.get_mut(), 0x04).await;
                }
                return Ok(());
            }
        }
    };

    killswitch.record_allowed();
    policy.log_decision("ALLOWED", "SOCKS5", &target, &dialer.raw_label);

    send_socks5_reply(reader.get_mut(), 0x00).await?;

    // Flush any pipelined client payload already buffered in BufReader
    let buffered = reader.buffer().to_vec();
    let mut client = reader.into_inner();
    if !buffered.is_empty() {
        upstream.write_all(&buffered).await?;
    }

    tokio::select! {
        biased;
        _ = &mut kill_rx => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
    }

    Ok(())
}

async fn send_killswitch_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    policy: &ProxyPolicy,
    verbose_message: &str,
) -> Result<()> {
    if policy.hide_sandbox_markers {
        send_error(
            stream,
            "503 Service Unavailable",
            "upstream network unavailable",
            None,
        )
        .await
    } else {
        send_error(
            stream,
            "503 Service Unavailable",
            verbose_message,
            Some("X-Sandbox-Claude: emergency-cutoff"),
        )
        .await
    }
}

async fn send_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    message: &str,
    extra_header: Option<&str>,
) -> Result<()> {
    let extra = extra_header
        .map(|h| format!("{}\r\n", h))
        .unwrap_or_default();
    let body = format!("{}\n", message);
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{}",
        status,
        body.len(),
        extra,
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_domain_matching() {
        assert!(domain_matches("api.anthropic.com", "api.anthropic.com"));
        assert!(domain_matches("API.ANTHROPIC.COM.", "api.anthropic.com"));
        assert!(domain_matches("sub.claude.ai", "*.claude.ai"));
        assert!(domain_matches("claude.ai", "*.claude.ai"));
        assert!(!domain_matches("evilclaude.ai", "*.claude.ai"));
        assert!(!domain_matches("evil.com", "api.anthropic.com"));
    }

    #[test]
    fn policy_blocks_ip_literals_and_unlisted_domains() {
        let policy = ProxyPolicy {
            mode: NetworkMode::Strict,
            allow_domains: vec!["api.anthropic.com".into(), "*.github.com".into()],
            allow_ip_literals: false,
            required_auth_token: None,
            required_socks_password: None,
            egress_log_path: PathBuf::from("/tmp/sandbox-claude-test-egress.log"),
            hide_sandbox_markers: false,
        };
        assert!(policy.is_host_allowed("api.anthropic.com").is_ok());
        assert!(policy.is_host_allowed("raw.github.com").is_ok());
        assert!(policy.is_host_allowed("evil.example.com").is_err());
        assert!(policy.is_host_allowed("1.1.1.1").is_err());
        assert!(policy.is_host_allowed("169.254.169.254").is_err());
    }

    #[test]
    fn host_names_from_the_sandbox_are_validated() {
        for ok in [
            "claude.ai",
            "API.Anthropic.com.",
            "_dmarc.example.com",
            "xn--bcher-kva.example",
            "160.79.104.10",
            "::1",
        ] {
            assert!(is_valid_hostname(ok), "{ok}");
        }
        let long_label = "a".repeat(64);
        for bad in [
            "",
            ".",
            "a..b",
            "claude.ai\x1b[2J",
            "claude.ai\n2026-01-01 00:00:00 [ALLOWED] CONNECT forged",
            "claude.ai\0.evil",
            "a b.com",
            "claude.ai%00",
            "bücher.de",
            "x/y",
            "[::1]",
            long_label.as_str(),
        ] {
            assert!(!is_valid_hostname(bad), "{bad:?}");
        }

        let policy = ProxyPolicy {
            mode: NetworkMode::Open,
            allow_domains: vec![],
            allow_ip_literals: false,
            required_auth_token: None,
            required_socks_password: None,
            egress_log_path: PathBuf::from("/tmp/sandbox-claude-test-egress.log"),
            hide_sandbox_markers: false,
        };
        assert!(policy.is_host_allowed("claude.ai").is_ok());
        let err = policy
            .is_host_allowed("claude.ai\x1b]52;c;cHduZWQ=\x07")
            .unwrap_err();
        assert!(!err.contains('\x1b'), "{err:?}");
        assert!(
            policy.is_host_allowed("[::1]").is_err(),
            "a bracketed IPv6 literal is an IP literal too"
        );
    }

    #[test]
    fn egress_log_lines_never_carry_control_characters() {
        assert_eq!(sanitize_log_text("claude.ai:443"), "claude.ai:443");
        assert_eq!(
            sanitize_log_text("a\x1b[2Jb\nc\u{202e}d"),
            "a\\u{1b}[2Jb\\u{a}c\\u{202e}d"
        );

        let dir = std::env::temp_dir().join(format!("sc-egress-esc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let policy = ProxyPolicy {
            mode: NetworkMode::Strict,
            allow_domains: vec![],
            allow_ip_literals: false,
            required_auth_token: None,
            required_socks_password: None,
            egress_log_path: dir.join("egress.log"),
            hide_sandbox_markers: false,
        };
        policy.log_decision(
            "BLOCKED",
            "GET\x1b[31m",
            "evil\n2026-01-01 00:00:00 [ALLOWED] CONNECT forged:443",
            "detail\r\x1b]0;title\x07",
        );
        let written = std::fs::read_to_string(dir.join("egress.log")).unwrap();
        assert_eq!(written.lines().count(), 1, "{written:?}");
        assert!(!written.trim_end_matches('\n').chars().any(|c| c.is_control()), "{written:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn host_fluctuation_cuts_sandbox_net_and_resumes_without_restarting_proxy() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;

        // Dummy target server that echoes bytes back until closed
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let dialer = SharedDialer::new(Arc::new(
            crate::upstream::UpstreamDialer::from_config("", "", false).unwrap(),
        ));
        let policy = SharedPolicy::new(Arc::new(ProxyPolicy {
            mode: NetworkMode::Open,
            allow_domains: vec![],
            allow_ip_literals: true,
            required_auth_token: None,
            required_socks_password: None,
            egress_log_path: std::env::temp_dir().join("sandbox-claude-test-egress-cut.log"),
            hide_sandbox_markers: false,
        }));
        let ks = KillSwitch::new(
            true,
            2,
            std::env::temp_dir().join("sandbox-claude-test-ks-cut.log"),
        );
        ks.arm_ok(None);

        let proxy = start_tcp_proxy(dialer.clone(), policy.clone(), Arc::clone(&ks))
            .await
            .unwrap();
        let proxy_port = proxy.tcp_port.unwrap();

        // 1. Active state: CONNECT tunnel succeeds and echoes traffic
        let mut c1 = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_port, target_port
        );
        c1.write_all(connect_req.as_bytes()).await.unwrap();
        let mut hdr_buf = [0u8; 128];
        let n = c1.read(&mut hdr_buf).await.unwrap();
        let hdr = String::from_utf8_lossy(&hdr_buf[..n]);
        assert!(hdr.starts_with("HTTP/1.1 200"), "unexpected CONNECT resp: {}", hdr);

        c1.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        c1.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        // 2. Host network fluctuates -> active tunnel is severed, proxy stays alive and returns 503
        ks.record_host_fluctuation("simulated route change");
        let mut eof_buf = [0u8; 16];
        let after_cut = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            c1.read(&mut eof_buf),
        )
        .await
        .expect("active tunnel should be severed immediately");
        assert!(matches!(after_cut, Ok(0) | Err(_)));

        let mut c2 = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        c2.write_all(connect_req.as_bytes()).await.unwrap();
        let mut cut_resp = Vec::new();
        c2.read_to_end(&mut cut_resp).await.unwrap();
        let cut_str = String::from_utf8_lossy(&cut_resp);
        assert!(cut_str.contains("503 Service Unavailable"), "got: {}", cut_str);
        assert!(cut_str.contains("X-Sandbox-Claude: emergency-cutoff"), "got: {}", cut_str);

        // 3. Resume network -> same running proxy serves new requests seamlessly
        ks.resume("network stabilized");
        let mut c3 = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        c3.write_all(connect_req.as_bytes()).await.unwrap();
        let n3 = c3.read(&mut hdr_buf).await.unwrap();
        let hdr3 = String::from_utf8_lossy(&hdr_buf[..n3]);
        assert!(hdr3.starts_with("HTTP/1.1 200"), "failed to resume: {}", hdr3);

        c3.write_all(b"pong").await.unwrap();
        c3.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");

        proxy.shutdown();
        target_task.abort();
    }

    #[tokio::test]
    async fn dual_protocol_socks5_supports_auth_and_killswitch() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let dialer = SharedDialer::new(Arc::new(
            crate::upstream::UpstreamDialer::from_config("", "", false).unwrap(),
        ));
        let policy = SharedPolicy::new(Arc::new(ProxyPolicy {
            mode: NetworkMode::Open,
            allow_domains: vec![],
            allow_ip_literals: true,
            required_auth_token: None,
            required_socks_password: Some("secTok99".into()),
            egress_log_path: std::env::temp_dir().join("sandbox-claude-test-socks5-egress.log"),
            hide_sandbox_markers: false,
        }));
        let ks = KillSwitch::new(
            true,
            2,
            std::env::temp_dir().join("sandbox-claude-test-socks5-ks.log"),
        );
        ks.arm_ok(None);

        let proxy = start_tcp_proxy(dialer.clone(), policy.clone(), Arc::clone(&ks))
            .await
            .unwrap();
        let proxy_port = proxy.tcp_port.unwrap();

        // 1. Unauthenticated greeting must be rejected when password required
        let mut bad = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        bad.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        bad.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0xff]);

        // 2. Authenticated SOCKS5 CONNECT works
        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x02]);

        let mut auth = vec![0x01, 4];
        auth.extend_from_slice(b"gate");
        auth.push(8);
        auth.extend_from_slice(b"secTok99");
        c.write_all(&auth).await.unwrap();
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&target_port.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        c.write_all(b"hi55").await.unwrap();
        let mut echo = [0u8; 4];
        c.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hi55");

        // 3. Kill-switch severs active SOCKS5 tunnel immediately
        ks.record_host_fluctuation("wifi switched");
        let mut eof = [0u8; 8];
        let cut = tokio::time::timeout(std::time::Duration::from_secs(2), c.read(&mut eof))
            .await
            .expect("SOCKS5 tunnel should close immediately on killswitch");
        assert!(matches!(cut, Ok(0) | Err(_)));

        proxy.shutdown();
        target_task.abort();
    }
    /// Sandboxed code picks the targets: dialing closed ports must not trip the shared
    /// kill-switch, while an unreachable upstream proxy still does.
    #[tokio::test]
    async fn only_upstream_failures_count_toward_the_killswitch() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;

        // Upstream SOCKS5 proxy that refuses every target (REP=0x05 connection refused).
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    s.read_exact(&mut greet).await?;
                    s.write_all(&[0x05, 0x00]).await?;
                    let mut req = [0u8; 10];
                    s.read_exact(&mut req).await?;
                    s.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
                    Ok::<(), std::io::Error>(())
                });
            }
        });

        let dialer = SharedDialer::new(Arc::new(
            crate::upstream::UpstreamDialer::from_config(
                &format!("socks5h://127.0.0.1:{upstream_port}"),
                "",
                false,
            )
            .unwrap(),
        ));
        let policy = SharedPolicy::new(Arc::new(ProxyPolicy {
            mode: NetworkMode::Open,
            allow_domains: vec![],
            allow_ip_literals: true,
            required_auth_token: None,
            required_socks_password: None,
            egress_log_path: std::env::temp_dir().join("sandbox-claude-test-egress-dial.log"),
            hide_sandbox_markers: false,
        }));
        let ks = KillSwitch::new(
            true,
            2,
            std::env::temp_dir().join("sandbox-claude-test-ks-dial.log"),
        );
        ks.arm_ok(None);
        let proxy = start_tcp_proxy(dialer.clone(), policy.clone(), Arc::clone(&ks))
            .await
            .unwrap();
        let proxy_port = proxy.tcp_port.unwrap();

        async fn connect_through(proxy_port: u16) -> String {
            let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
            c.write_all(b"CONNECT 203.0.113.7:81 HTTP/1.1\r\nHost: 203.0.113.7:81\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp).await;
            String::from_utf8_lossy(&resp).into_owned()
        }

        for _ in 0..4 {
            let resp = connect_through(proxy_port).await;
            assert!(resp.starts_with("HTTP/1.1 502"), "got: {resp}");
        }
        assert!(!ks.is_tripped(), "refused targets must not trip the kill-switch");

        // The upstream proxy itself goes away: that is an egress failure.
        upstream_task.abort();
        let _ = upstream_task.await;
        for _ in 0..2 {
            let _ = connect_through(proxy_port).await;
        }
        assert!(ks.is_tripped(), "an unreachable upstream must trip the kill-switch");

        proxy.shutdown();
    }

    #[tokio::test]
    async fn killswitch_hides_sandbox_markers_when_configured() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;

        let dialer = SharedDialer::new(Arc::new(
            crate::upstream::UpstreamDialer::from_config("", "", false).unwrap(),
        ));
        let policy = SharedPolicy::new(Arc::new(ProxyPolicy {
            mode: NetworkMode::Open,
            allow_domains: vec![],
            allow_ip_literals: true,
            required_auth_token: Some("Basic expected".into()),
            required_socks_password: None,
            egress_log_path: std::env::temp_dir().join("sandbox-claude-test-egress-markers.log"),
            hide_sandbox_markers: true,
        }));
        let ks = KillSwitch::new(
            true,
            2,
            std::env::temp_dir().join("sandbox-claude-test-ks-markers.log"),
        );
        ks.record_host_fluctuation("manual cut");

        let proxy = start_tcp_proxy(dialer, policy, Arc::clone(&ks))
            .await
            .unwrap();
        let port = proxy.tcp_port.unwrap();

        // 1. 407 response omits `sandbox-claude` wording
        let mut unauth = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        unauth
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = unauth.read_to_end(&mut buf).await;
        let s407 = String::from_utf8_lossy(&buf);
        assert!(s407.starts_with("HTTP/1.1 407"), "got: {s407}");
        assert!(
            !s407.to_ascii_lowercase().contains("sandbox-claude"),
            "407 leaked sandbox marker: {s407}"
        );

        // 2. 503 kill-switch response omits `X-Sandbox-Claude` header and `sandbox-claude` text
        let mut authed = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        authed
            .write_all(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic expected\r\n\r\n",
            )
            .await
            .unwrap();
        buf.clear();
        let _ = authed.read_to_end(&mut buf).await;
        let s503 = String::from_utf8_lossy(&buf);
        assert!(s503.starts_with("HTTP/1.1 503"), "got: {s503}");
        assert!(
            !s503.to_ascii_lowercase().contains("sandbox-claude"),
            "503 leaked sandbox marker: {s503}"
        );

        proxy.shutdown();
    }

    #[tokio::test]
    async fn plain_http_preserves_body_blocks_host_mismatch_and_bracketed_ipv6() {
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut req = vec![0u8; 4096];
                    let n = s.read(&mut req).await.unwrap_or(0);
                    let body = String::from_utf8_lossy(&req[..n]).into_owned();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dialer = SharedDialer::new(Arc::new(
            crate::upstream::UpstreamDialer::from_config("", "", false).unwrap(),
        ));
        let policy = SharedPolicy::new(Arc::new(ProxyPolicy {
            mode: NetworkMode::Open,
            allow_domains: vec![],
            allow_ip_literals: true,
            required_auth_token: None,
            required_socks_password: None,
            egress_log_path: std::env::temp_dir().join("sandbox-claude-test-egress-plain.log"),
            hide_sandbox_markers: false,
        }));
        let ks = KillSwitch::new(
            false,
            2,
            std::env::temp_dir().join("sandbox-claude-test-ks-plain.log"),
        );
        let proxy = start_tcp_proxy(dialer, policy.clone(), Arc::clone(&ks))
            .await
            .unwrap();
        let port = proxy.tcp_port.unwrap();

        // 1. Plain HTTP POST body arriving in the same packet as headers must not be dropped.
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let payload = "hello=world&ok=1";
        let req = format!(
            "POST http://127.0.0.1:{echo_port}/submit HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200"), "got: {text}");
        assert!(text.contains(payload), "POST body was lost: {text}");
        assert!(
            text.contains("Connection: close"),
            "missing forced Connection: close: {text}"
        );

        // 2. Host header mismatch must be rejected with 400.
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(
            format!(
                "GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\nHost: evil.example.com\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"),
            "got: {}",
            String::from_utf8_lossy(&resp)
        );

        proxy.shutdown();

        // 3. Bracketed IPv6 loopback must be blocked when block_private_ips = true.
        let priv_dialer = SharedDialer::new(Arc::new(
            crate::upstream::UpstreamDialer::from_config("", "", true).unwrap(),
        ));
        let priv_proxy = start_tcp_proxy(priv_dialer, policy, ks).await.unwrap();
        let priv_port = priv_proxy.tcp_port.unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", priv_port)).await.unwrap();
        c.write_all(b"GET http://[::1]:8080/ HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"),
            "bracketed IPv6 bypassed block_private_ips: {}",
            String::from_utf8_lossy(&resp)
        );
        priv_proxy.shutdown();
    }
}
