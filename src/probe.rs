use anyhow::{Context, Result, bail};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

/// Builds a standards-compliant TLS 1.2 ClientHello with SNI (`server_name`) for `host`.
/// Used for lightweight zero-dependency end-to-end TLS reachability verification (e.g. `claude.ai:443`).
pub fn build_tls_client_hello(host: &str) -> Vec<u8> {
    let mut exts = Vec::new();

    // 1. Extension 0x0000: server_name (SNI)
    let host_bytes = host.as_bytes();
    let sni_list_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + sni_list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name type
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    // 2. Extension 0x000a: supported_groups (x25519, secp256r1, secp384r1)
    exts.extend_from_slice(&[
        0x00, 0x0a, // type
        0x00, 0x08, // ext len
        0x00, 0x06, // list len
        0x00, 0x1d, // x25519
        0x00, 0x17, // secp256r1
        0x00, 0x18, // secp384r1
    ]);

    // 3. Extension 0x000b: ec_point_formats (uncompressed)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 4. Extension 0x000d: signature_algorithms
    exts.extend_from_slice(&[
        0x00, 0x0d, // type
        0x00, 0x0e, // ext len
        0x00, 0x0c, // list len
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
        0x05, 0x03, // ecdsa_secp384r1_sha384
        0x08, 0x05, // rsa_pss_rsae_sha384
        0x05, 0x01, // rsa_pkcs1_sha384
    ]);

    // 5. Extension 0x0017: extended_master_secret
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);

    // 6. Extension 0xff01: renegotiation_info (empty)
    exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    let cipher_suites: &[u16] = &[
        0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    ];

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    // 32-byte client random
    let random: [u8; 32] = rand::random();
    body.extend_from_slice(&random);
    body.push(0x00); // session_id len = 0
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for cs in cipher_suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake message: type=0x01 (ClientHello) + 24-bit length
    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header: Handshake (0x16), TLS 1.0 record version (0x03, 0x01), 16-bit length
    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// Sends a TLS ClientHello for `host` over an established stream and verifies a TLS ServerHello response.
pub async fn verify_tls_server_hello<S>(stream: &mut S, host: &str, timeout: Duration) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ch = build_tls_client_hello(host);
    tokio::time::timeout(timeout, stream.write_all(&ch))
        .await
        .context("TLS ClientHello write timed out")??;

    let mut rec_hdr = [0u8; 5];
    tokio::time::timeout(timeout, stream.read_exact(&mut rec_hdr))
        .await
        .context("timed out waiting for TLS ServerHello")?
        .context("connection closed before TLS ServerHello")?;

    let content_type = rec_hdr[0];
    let ver_major = rec_hdr[1];
    let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;

    if content_type == 0x15 {
        let mut alert = vec![0u8; rec_len.min(8)];
        let _ = stream.read_exact(&mut alert).await;
        bail!("remote server returned TLS alert ({:02x?}) for {}", alert, host);
    }
    if content_type != 0x16 || ver_major != 0x03 || rec_len < 4 {
        bail!(
            "unexpected non-TLS response from {} (record header {:02x?})",
            host,
            rec_hdr
        );
    }

    let mut hs_hdr = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut hs_hdr))
        .await
        .context("timed out reading TLS handshake header")??;
    if hs_hdr[0] != 0x02 {
        bail!(
            "expected TLS ServerHello (0x02) from {}, got handshake type 0x{:02x}",
            host,
            hs_hdr[0]
        );
    }
    Ok(())
}

/// Verifies connectivity to `host:port` through the Gate Unix socket using SOCKS5 (`ATYP=DOMAINNAME`)
/// plus TLS ServerHello handshake.
pub async fn probe_via_unix_gate(
    gate_sock: &Path,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<()> {
    let mut unix = tokio::time::timeout(timeout, UnixStream::connect(gate_sock))
        .await
        .context("timed out connecting to Gate Unix socket")?
        .with_context(|| format!("failed to connect to Gate Unix socket {}", gate_sock.display()))?;

    // SOCKS5 No-Auth greeting
    unix.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    tokio::time::timeout(timeout, unix.read_exact(&mut greet))
        .await
        .context("Gate SOCKS5 greeting timed out")??;
    if greet != [0x05, 0x00] {
        bail!("Gate SOCKS5 greeting rejected: {:02x?}", greet);
    }

    // SOCKS5 CONNECT with DOMAINNAME
    let domain = host.as_bytes();
    let mut req = Vec::with_capacity(7 + domain.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
    req.extend_from_slice(domain);
    req.extend_from_slice(&port.to_be_bytes());
    unix.write_all(&req).await?;

    let mut rep = [0u8; 4];
    tokio::time::timeout(timeout, unix.read_exact(&mut rep))
        .await
        .context("Gate SOCKS5 CONNECT timed out")??;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        bail!(
            "Gate proxy rejected connection to {}:{} (SOCKS5 reply 0x{:02x}; check kill-switch or proxy upstream)",
            host,
            port,
            rep[1]
        );
    }
    drain_socks5_bnd(&mut unix, rep[3]).await?;
    verify_tls_server_hello(&mut unix, host, timeout).await
}

/// Verifies connectivity to `host:port` through the macOS authenticated Gate TCP proxy
/// using SOCKS5 RFC 1929 auth + `ATYP=DOMAINNAME` + TLS ServerHello handshake.
#[allow(dead_code)]
pub async fn probe_via_tcp_gate(
    port_gate: u16,
    proxy_token: Option<&str>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<()> {
    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(("127.0.0.1", port_gate)))
        .await
        .context("timed out connecting to local Gate TCP proxy")?
        .context("failed to connect to local Gate TCP proxy")?;

    if let Some(tok) = proxy_token {
        tcp.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut greet = [0u8; 2];
        tokio::time::timeout(timeout, tcp.read_exact(&mut greet))
            .await
            .context("Gate SOCKS5 auth greeting timed out")??;
        if greet != [0x05, 0x02] {
            bail!("Gate SOCKS5 auth method rejected: {:02x?}", greet);
        }
        let mut auth = Vec::with_capacity(3 + 4 + tok.len());
        auth.push(0x01);
        auth.push(4);
        auth.extend_from_slice(b"gate");
        auth.push(tok.len() as u8);
        auth.extend_from_slice(tok.as_bytes());
        tcp.write_all(&auth).await?;
        let mut aresp = [0u8; 2];
        tokio::time::timeout(timeout, tcp.read_exact(&mut aresp))
            .await
            .context("Gate SOCKS5 auth response timed out")??;
        if aresp != [0x01, 0x00] {
            bail!("Gate SOCKS5 authentication failed");
        }
    } else {
        tcp.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet = [0u8; 2];
        tokio::time::timeout(timeout, tcp.read_exact(&mut greet))
            .await
            .context("Gate SOCKS5 greeting timed out")??;
        if greet != [0x05, 0x00] {
            bail!("Gate SOCKS5 greeting rejected");
        }
    }

    let domain = host.as_bytes();
    let mut req = Vec::with_capacity(7 + domain.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
    req.extend_from_slice(domain);
    req.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&req).await?;

    let mut rep = [0u8; 4];
    tokio::time::timeout(timeout, tcp.read_exact(&mut rep))
        .await
        .context("Gate SOCKS5 CONNECT timed out")??;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        bail!(
            "Gate proxy rejected connection to {}:{} (SOCKS5 reply 0x{:02x}; check kill-switch or proxy upstream)",
            host,
            port,
            rep[1]
        );
    }
    drain_socks5_bnd(&mut tcp, rep[3]).await?;
    verify_tls_server_hello(&mut tcp, host, timeout).await
}

async fn drain_socks5_bnd<S: AsyncRead + Unpin>(stream: &mut S, atyp: u8) -> Result<()> {
    match atyp {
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
        other => bail!("invalid SOCKS5 BND ATYP: {}", other),
    }
    Ok(())
}

/// Builds a minimal RFC 1035 DNS A query for `host`.
pub fn build_dns_a_query(host: &str, tx_id: u16) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32 + host.len());
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&[0x01, 0x00]); // RD=1
    buf.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QDCOUNT=1
    for label in host.trim().trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            bail!("invalid DNS label in `{}`", host);
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0x00);
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(buf)
}

/// Parses the first IPv4 A record from a standard DNS response.
pub fn parse_dns_a_response(resp: &[u8], expected_tx_id: u16) -> Result<Ipv4Addr> {
    if resp.len() < 12 {
        bail!("DNS response too short ({} bytes)", resp.len());
    }
    let tx_id = u16::from_be_bytes([resp[0], resp[1]]);
    if tx_id != expected_tx_id {
        bail!("DNS transaction ID mismatch");
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        bail!("DNS response contained 0 answer records");
    }

    // Skip Question section
    let mut idx = 12usize;
    while idx < resp.len() {
        let len = resp[idx] as usize;
        if len == 0 {
            idx += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            idx += 2;
            break;
        }
        idx += 1 + len;
    }
    idx += 4; // QTYPE + QCLASS

    // Parse first Answer RR
    if idx >= resp.len() {
        bail!("truncated DNS answer");
    }
    if (resp[idx] & 0xC0) == 0xC0 {
        idx += 2;
    } else {
        while idx < resp.len() {
            let len = resp[idx] as usize;
            idx += 1;
            if len == 0 {
                break;
            }
            idx += len;
        }
    }
    if idx + 10 > resp.len() {
        bail!("truncated DNS answer header");
    }
    let rtype = u16::from_be_bytes([resp[idx], resp[idx + 1]]);
    let rdlen = u16::from_be_bytes([resp[idx + 8], resp[idx + 9]]) as usize;
    idx += 10;
    if rtype != 1 || rdlen != 4 || idx + 4 > resp.len() {
        bail!("DNS answer is not an IPv4 A record (type={}, len={})", rtype, rdlen);
    }
    Ok(Ipv4Addr::new(
        resp[idx],
        resp[idx + 1],
        resp[idx + 2],
        resp[idx + 3],
    ))
}

/// Linux-only: enters the shared `tun0` netns via `setns()` (MUST be called while single-threaded!)
/// and performs a real end-to-end Fake-DNS (UDP 53) -> `tun0` TCP -> TLS ServerHello check to `host:port`.
#[cfg(target_os = "linux")]
pub fn enter_shared_tun_ns_for_probe(holder_pid: u32) -> Result<()> {
    use std::ffi::CString;

    let user_ns = CString::new(format!("/proc/{}/ns/user", holder_pid))?;
    let net_ns = CString::new(format!("/proc/{}/ns/net", holder_pid))?;

    unsafe {
        let ufd = libc::open(user_ns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if ufd < 0 {
            bail!(
                "failed to open shared TUN userns /proc/{}/ns/user: {}",
                holder_pid,
                std::io::Error::last_os_error()
            );
        }
        let nfd = libc::open(net_ns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if nfd < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(ufd);
            bail!(
                "failed to open shared TUN netns /proc/{}/ns/net: {}",
                holder_pid,
                err
            );
        }
        if libc::setns(ufd, libc::CLONE_NEWUSER) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(ufd);
            libc::close(nfd);
            bail!("setns(CLONE_NEWUSER) failed: {}", err);
        }
        if libc::setns(nfd, libc::CLONE_NEWNET) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(ufd);
            libc::close(nfd);
            bail!("setns(CLONE_NEWNET) failed: {}", err);
        }
        libc::close(ufd);
        libc::close(nfd);
    }
    Ok(())
}

/// Runs inside the shared `tun0` netns: sends UDP DNS A query to `tun_gw:53` (Fake-DNS),
/// opens TCP to `<fake_ip>:port` through `tun0`, and verifies TLS ServerHello from `host`.
#[cfg(target_os = "linux")]
pub async fn run_in_tun_netns_probe(
    tun_gw: &str,
    host: &str,
    port: u16,
    timeout_sec: u64,
) -> Result<()> {
    use tokio::net::UdpSocket;

    let timeout = Duration::from_secs(timeout_sec.max(2));
    let gw_ip: Ipv4Addr = tun_gw
        .parse()
        .with_context(|| format!("invalid tun gateway IP `{}`", tun_gw))?;

    // 1. Real UDP DNS query via tun0 -> Fake-DNS
    let udp = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("failed to bind UDP socket inside tun0 netns")?;
    let tx_id: u16 = rand::random();
    let query = build_dns_a_query(host, tx_id)?;
    udp.send_to(&query, (gw_ip, 53))
        .await
        .context("failed to send DNS query over tun0")?;

    let mut dns_buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(timeout, udp.recv_from(&mut dns_buf))
        .await
        .context("timed out waiting for Fake-DNS response over tun0")?
        .context("failed receiving Fake-DNS response over tun0")?;
    let fake_ip = parse_dns_a_response(&dns_buf[..n], tx_id)
        .context("Fake-DNS returned invalid A record")?;

    // 2. Real TCP connect via tun0 -> smoltcp -> shared-proxy.sock -> Gate -> Sidecar -> host:port
    let mut tcp = tokio::time::timeout(timeout, TcpStream::connect((fake_ip, port)))
        .await
        .with_context(|| {
            format!(
                "timed out connecting to {}:{} ({}) through tun0",
                host, port, fake_ip
            )
        })?
        .with_context(|| {
            format!(
                "failed to connect to {}:{} ({}) through tun0",
                host, port, fake_ip
            )
        })?;

    // 3. Real TLS ClientHello -> ServerHello verification
    verify_tls_server_hello(&mut tcp, host, timeout)
        .await
        .with_context(|| format!("TLS handshake verification to {}:{} via tun0 failed", host, port))?;

    Ok(())
}

/// Spawns `sandbox-claude __tun-probe` in a child process to test the shared Linux `tun0` netns end-to-end.
#[cfg(target_os = "linux")]
pub async fn probe_shared_tun_subprocess(
    holder_pid: u32,
    tun_gw: &str,
    host: &str,
    port: u16,
    timeout_sec: u64,
) -> Result<()> {
    let self_exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context("failed to resolve sandbox-claude binary path")?;

    let output = tokio::time::timeout(
        Duration::from_secs(timeout_sec.max(2) + 3),
        tokio::process::Command::new(&self_exe)
            .arg("__tun-probe")
            .arg("--holder-pid")
            .arg(holder_pid.to_string())
            .arg("--tun-gw")
            .arg(tun_gw)
            .arg("--host")
            .arg(host)
            .arg("--port")
            .arg(port.to_string())
            .arg("--timeout-sec")
            .arg(timeout_sec.to_string())
            .output(),
    )
    .await
    .context("TUN connectivity preflight check timed out")?
    .context("failed to spawn __tun-probe")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("probe exited with {}", output.status)
        } else {
            stderr
        };
        bail!(
            "TUN connectivity check to {}:{} failed: {}",
            host,
            port,
            detail
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_tls_client_hello_with_sni() {
        let ch = build_tls_client_hello("claude.ai");
        assert_eq!(ch[0], 0x16); // Handshake record
        assert_eq!(ch[1], 0x03);
        assert_eq!(ch[5], 0x01); // ClientHello
        let rec_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
        assert_eq!(rec_len + 5, ch.len());
        assert!(ch.windows(9).any(|w| w == b"claude.ai"));
    }

    #[test]
    fn dns_query_and_parse_roundtrip() {
        let q = build_dns_a_query("claude.ai", 0x4242).unwrap();
        // Simulate a Fake-DNS reply with 198.18.0.7
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[198, 18, 0, 7]);

        let ip = parse_dns_a_response(&resp, 0x4242).unwrap();
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 7));
    }
}
