//! Host → sandbox TCP port forwarding (Linux TUN netns).
//!
//! Sandboxes run inside a private network namespace (the shared `__tun-holder` netns or a
//! per-session `__tun-exec` netns), so a dev server listening on `127.0.0.1:3000` inside the
//! sandbox is invisible to the host. The process that owns the netns (and therefore already runs
//! a Tokio runtime *inside* it) serves a 0600 Unix socket in the host `run/` directory:
//!
//! ```text
//! request : [op: u8] [port: u16 BE]
//!   op 1 = CONNECT  → reply [status: u8] (0 = connected, 1 = refused), then raw byte stream
//!   op 2 = LIST     → reply UTF-8 text, one listening TCP port per line, then EOF
//! ```
//!
//! On the host side `sc` binds `127.0.0.1:<host_port>` (configurable) and pipes every accepted
//! connection through that socket to `127.0.0.1:<guest_port>` (falling back to `[::1]`) inside the
//! sandbox netns. The socket lives in `run/` (0700), which is never mounted into a TUN sandbox, so
//! sandboxed code cannot use it; the direction is strictly host → sandbox.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::task::JoinHandle;

const OP_CONNECT: u8 = 1;
const OP_LIST: u8 = 2;
const STATUS_OK: u8 = 0;
const STATUS_REFUSED: u8 = 1;

/// One `host_port -> guest_port` mapping (`"3000"` or `"8080:3000"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortSpec {
    pub host_port: u16,
    pub guest_port: u16,
}

impl std::str::FromStr for PortSpec {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let parse = |p: &str| -> Result<u16> {
            let v: u16 = p
                .trim()
                .parse()
                .with_context(|| format!("invalid port `{p}` in `{s}`"))?;
            if v == 0 {
                bail!("port 0 is not allowed in `{s}`");
            }
            Ok(v)
        };
        match s.split_once(':') {
            Some((h, g)) => Ok(Self {
                host_port: parse(h)?,
                guest_port: parse(g)?,
            }),
            None => {
                let p = parse(s)?;
                Ok(Self {
                    host_port: p,
                    guest_port: p,
                })
            }
        }
    }
}

impl std::fmt::Display for PortSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host_port == self.guest_port {
            write!(f, "{}", self.host_port)
        } else {
            write!(f, "{}:{}", self.host_port, self.guest_port)
        }
    }
}

pub fn parse_specs(items: &[String]) -> Result<Vec<PortSpec>> {
    items.iter().map(|s| s.parse()).collect()
}

/// Forward socket of the shared egress netns (one per daemon).
pub fn shared_forward_socket(run_dir: &Path) -> PathBuf {
    run_dir.join("port-forward.sock")
}

/// Forward socket of a standalone (`shared_egress = false`) session netns.
pub fn session_forward_socket(run_dir: &Path, session_pid: u32) -> PathBuf {
    run_dir.join(format!("port-forward-{session_pid}.sock"))
}

// ---------------------------------------------------------------------------------------------
// In-netns side
// ---------------------------------------------------------------------------------------------

/// Binds the forward Unix socket in the **host** network namespace BEFORE `unshare(CLONE_NEWNET)`.
///
/// Linux tags every Unix socket with the netns active at `socket(2)` time. Binding here keeps
/// `port-forward.sock` out of the sandbox's `/proc/net/unix` (so neither the host home path nor
/// the `sandbox-claude` marker is ever visible inside the sandbox), while connections accepted on
/// the returned listener from inside the sandbox netns still dial sandbox loopback sockets.
pub fn bind_host_forward_listener(sock_path: &Path) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = std::os::unix::net::UnixListener::bind(sock_path)
        .with_context(|| format!("failed to bind port-forward socket {}", sock_path.display()))?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Serves a pre-bound forward listener from inside the sandbox netns runtime.
pub fn spawn_netns_forward_server_from_std(
    std_listener: std::os::unix::net::UnixListener,
) -> Result<JoinHandle<()>> {
    let listener = UnixListener::from_std(std_listener)
        .context("failed to adopt pre-bound port-forward listener")?;
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    tokio::spawn(async move {
                        let _ = handle_netns_request(stream).await;
                    });
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    }))
}

/// Serves the forward socket from inside the sandbox netns.
#[allow(dead_code)]
pub fn spawn_netns_forward_server(sock_path: &Path) -> Result<JoinHandle<()>> {
    let std_listener = bind_host_forward_listener(sock_path)?;
    spawn_netns_forward_server_from_std(std_listener)
}

async fn handle_netns_request(mut client: UnixStream) -> Result<()> {
    let mut req = [0u8; 3];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read_exact(&mut req),
    )
    .await
    .context("port-forward request read timeout")??;
    let port = u16::from_be_bytes([req[1], req[2]]);
    match req[0] {
        OP_CONNECT => {
            let mut target = match connect_loopback(port).await {
                Some(t) => t,
                None => {
                    client.write_all(&[STATUS_REFUSED]).await?;
                    return Ok(());
                }
            };
            client.write_all(&[STATUS_OK]).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
        }
        OP_LIST => {
            let ports = listening_ports_in_current_netns();
            let mut text = String::new();
            for p in ports {
                text.push_str(&p.to_string());
                text.push('\n');
            }
            client.write_all(text.as_bytes()).await?;
            client.shutdown().await?;
        }
        _ => {}
    }
    Ok(())
}

async fn connect_loopback(port: u16) -> Option<TcpStream> {
    let addrs: [SocketAddr; 2] = [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
    ];
    for addr in addrs {
        if let Ok(Ok(s)) =
            tokio::time::timeout(std::time::Duration::from_secs(3), TcpStream::connect(addr)).await
        {
            let _ = s.set_nodelay(true);
            return Some(s);
        }
    }
    None
}

/// TCP ports in LISTEN state in the calling thread's netns (`/proc/self/net/tcp{,6}`).
fn listening_ports_in_current_netns() -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    for file in ["/proc/thread-self/net/tcp", "/proc/thread-self/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(file) {
            out.extend(parse_proc_net_tcp_listeners(&text));
        }
    }
    out
}

/// Listening ports from a `/proc/net/tcp`-format table (state `0A` = LISTEN).
pub fn parse_proc_net_tcp_listeners(text: &str) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
            continue;
        }
        if let Some((_, port_hex)) = cols[1].rsplit_once(':')
            && let Ok(p) = u16::from_str_radix(port_hex, 16)
        {
            out.insert(p);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Host side
// ---------------------------------------------------------------------------------------------

/// Host listeners forwarding into one sandbox netns; aborted on drop.
pub struct HostForwards {
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for HostForwards {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Binds every spec on `bind_ip` and forwards into the netns behind `sock_path`. Ports that cannot
/// be bound (already in use, privileged, …) are reported and skipped; returns the specs that are
/// live.
pub async fn start_host_forwards(
    sock_path: &Path,
    bind_ip: &str,
    specs: &[PortSpec],
) -> (HostForwards, Vec<PortSpec>) {
    let mut tasks = Vec::new();
    let mut live = Vec::new();
    for spec in specs {
        match bind_host_listener(bind_ip, spec.host_port).await {
            Ok(listener) => {
                tasks.push(spawn_host_listener(listener, sock_path.to_path_buf(), spec.guest_port));
                live.push(*spec);
            }
            Err(e) => eprintln!(
                "[sandbox-claude] port forward {} skipped: cannot listen on {}:{} ({:#})",
                spec, bind_ip, spec.host_port, e
            ),
        }
    }
    (HostForwards { tasks }, live)
}

async fn bind_host_listener(bind_ip: &str, port: u16) -> Result<TcpListener> {
    let ip: std::net::IpAddr = bind_ip
        .trim()
        .parse()
        .with_context(|| format!("invalid forward bind address `{bind_ip}`"))?;
    Ok(TcpListener::bind(SocketAddr::new(ip, port)).await?)
}

fn spawn_host_listener(listener: TcpListener, sock_path: PathBuf, guest_port: u16) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut tcp, _)) => {
                    let sock_path = sock_path.clone();
                    tokio::spawn(async move {
                        let _ = tcp.set_nodelay(true);
                        if let Ok(mut unix) = open_netns_connection(&sock_path, guest_port).await {
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                        }
                    });
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    })
}

async fn open_netns_connection(sock_path: &Path, guest_port: u16) -> Result<UnixStream> {
    let mut unix = UnixStream::connect(sock_path)
        .await
        .with_context(|| format!("sandbox netns forward socket {} unreachable", sock_path.display()))?;
    let p = guest_port.to_be_bytes();
    unix.write_all(&[OP_CONNECT, p[0], p[1]]).await?;
    let mut status = [0u8; 1];
    unix.read_exact(&mut status).await?;
    if status[0] != STATUS_OK {
        bail!("nothing is listening on port {guest_port} inside the sandbox");
    }
    Ok(unix)
}

/// Asks the netns behind `sock_path` which TCP ports are listening.
pub async fn list_listening_ports(sock_path: &Path) -> Result<Vec<u16>> {
    let mut unix = UnixStream::connect(sock_path)
        .await
        .with_context(|| format!("sandbox netns forward socket {} unreachable", sock_path.display()))?;
    unix.write_all(&[OP_LIST, 0, 0]).await?;
    let mut text = String::new();
    unix.read_to_string(&mut text).await?;
    Ok(text.lines().filter_map(|l| l.trim().parse().ok()).collect())
}

/// Forward sockets of every live sandbox netns: the shared one first, then standalone sessions.
pub fn discover_forward_sockets(run_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let shared = shared_forward_socket(run_dir);
    if shared.exists() {
        // Verify the shared daemon / socket is actually alive so a stale socket after SIGKILL
        // does not shadow live standalone sessions.
        let daemon_alive = std::fs::read_to_string(run_dir.join("daemon.pid"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some_and(crate::control::pid_is_alive);
        if daemon_alive {
            out.push(("shared".to_string(), shared));
        } else {
            let _ = std::fs::remove_file(&shared);
        }
    }
    if let Ok(rd) = std::fs::read_dir(run_dir) {
        let mut sessions: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let pid = name.strip_prefix("port-forward-")?.strip_suffix(".sock")?;
                let pid: u32 = pid.parse().ok()?;
                // Skip sockets left behind by a session that was SIGKILLed or whose PID was reused.
                if !crate::control::pid_is_alive(pid) {
                    let _ = std::fs::remove_file(e.path());
                    return None;
                }
                Some((format!("session {pid}"), e.path()))
            })
            .collect();
        sessions.sort();
        out.extend(sessions);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_specs_parse() {
        assert_eq!(
            "3000".parse::<PortSpec>().unwrap(),
            PortSpec { host_port: 3000, guest_port: 3000 }
        );
        assert_eq!(
            " 8080:80 ".parse::<PortSpec>().unwrap(),
            PortSpec { host_port: 8080, guest_port: 80 }
        );
        assert!("0".parse::<PortSpec>().is_err());
        assert!("70000".parse::<PortSpec>().is_err());
        assert!("a:1".parse::<PortSpec>().is_err());
    }

    #[test]
    fn proc_net_tcp_listeners() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue\n\
           0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n\
           1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n\
           2: 0200C80A:D2F0 1200C6C6:01BB 01 00000000:00000000 00:00000000 00000000\n";
        let ports: Vec<u16> = parse_proc_net_tcp_listeners(text).into_iter().collect();
        assert_eq!(ports, vec![3000, 8080]);
    }

    #[tokio::test]
    async fn forwards_host_port_through_unix_socket() {
        // A "sandbox" service on loopback (same netns in this test).
        let svc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let svc_port = svc.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = svc.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&buf).await;
                    }
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("sc-pf-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("pf.sock");
        let _server = spawn_netns_forward_server(&sock).unwrap();

        // Pick a free host port.
        let host_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (_fwd, live) = start_host_forwards(
            &sock,
            "127.0.0.1",
            &[PortSpec { host_port, guest_port: svc_port }],
        )
        .await;
        assert_eq!(live.len(), 1);

        let mut c = TcpStream::connect(("127.0.0.1", host_port)).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        c.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        assert!(list_listening_ports(&sock).await.unwrap().contains(&svc_port));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
