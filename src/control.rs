use crate::config::{KillSwitchConfig, NetworkMode, SandboxNetStack};
use crate::daemon::EgressManager;
use crate::killswitch::{KillSwitch, KillSwitchSnapshot};
use crate::upstream::SharedDialer;
use crate::watchdog::verify_upstream_and_ip;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_FAST_RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Long enough for `Resume` (two up-to-30s TLS probes + sidecar hot-restart) or `Reload`.
const CONTROL_SLOW_RPC_TIMEOUT: Duration = Duration::from_secs(75);
const MAX_CONTROL_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlRequest {
    Status,
    Endpoint,
    Cut { reason: String },
    Resume { force: bool },
    Reload,
    /// Records that a host client completed a full end-to-end preflight probe against the active
    /// egress matching `config_fingerprint`, refreshing the daemon's cached verification timestamp.
    RecordVerified { config_fingerprint: String },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonEndpoint {
    pub daemon_pid: u32,
    pub config_fingerprint: String,
    pub network_stack: SandboxNetStack,
    pub proxy_unix_sock: Option<String>,
    pub proxy_tcp_port: Option<u16>,
    pub proxy_token: Option<String>,
    pub tun_holder_pid: Option<u32>,
    pub resolv_conf_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStatus {
    pub pid: u32,
    pub is_shared_daemon: bool,
    pub attached_sandboxes: usize,
    pub tun_holder_pid: Option<u32>,
    pub workspace: String,
    pub claude_scope: String,
    pub shared_claude: bool,
    pub network_mode: NetworkMode,
    pub network_stack: SandboxNetStack,
    pub upstream: String,
    pub killswitch: KillSwitchSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    pub message: String,
    pub status: Option<SessionStatus>,
    pub endpoint: Option<DaemonEndpoint>,
}

#[derive(Clone)]
pub struct SessionMeta {
    pub pid: u32,
    pub is_shared_daemon: bool,
    pub run_dir: PathBuf,
    pub workspace: String,
    pub claude_scope: String,
    pub shared_claude: bool,
    pub network_mode: NetworkMode,
    pub network_stack: SandboxNetStack,
    pub killswitch_cfg: KillSwitchConfig,
    pub endpoint: Option<DaemonEndpoint>,
}

pub struct ControlServerHandle {
    sock_path: PathBuf,
    task: JoinHandle<()>,
}

impl ControlServerHandle {
    pub fn shutdown(self) {
        self.task.abort();
        let _ = std::fs::remove_file(self.sock_path);
    }
}

pub async fn start_control_server(
    sock_path: PathBuf,
    meta: SessionMeta,
    killswitch: Arc<KillSwitch>,
    dialer: SharedDialer,
    egress_mgr: Option<Arc<EgressManager>>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
) -> Result<ControlServerHandle> {
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind control socket {}", sock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
    }

    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let meta = meta.clone();
                    let ks = Arc::clone(&killswitch);
                    let dialer = dialer.clone();
                    let egress_mgr = egress_mgr.clone();
                    let shutdown_tx = shutdown_tx.clone();
                    tokio::spawn(async move {
                        let _ = handle_control_conn(
                            stream,
                            meta,
                            ks,
                            dialer,
                            egress_mgr,
                            shutdown_tx,
                        )
                        .await;
                    });
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    });

    Ok(ControlServerHandle { sock_path, task })
}

async fn handle_control_conn(
    stream: UnixStream,
    meta: SessionMeta,
    ks: Arc<KillSwitch>,
    dialer: SharedDialer,
    egress_mgr: Option<Arc<EgressManager>>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = match tokio::time::timeout(CONTROL_READ_TIMEOUT, reader.read_line(&mut line)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Ok(()),
    };
    if n == 0 || line.len() > MAX_CONTROL_LINE_BYTES {
        return Ok(());
    }
    let mut stream = reader.into_inner();
    let req: ControlRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let resp = ControlResponse {
                ok: false,
                message: format!("invalid control request: {}", e),
                status: None,
                endpoint: None,
            };
            let _ = write_json_line(&mut stream, &resp).await;
            return Ok(());
        }
    };

    let resp = match req {
        ControlRequest::Status => ControlResponse {
            ok: true,
            message: "ok".into(),
            status: Some(build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await),
            endpoint: None,
        },
        ControlRequest::Endpoint => {
            let mut ep = meta.endpoint.clone();
            if let (Some(e), Some(mgr)) = (ep.as_mut(), egress_mgr.as_deref()) {
                e.config_fingerprint = mgr.current_fingerprint().await;
            }
            ControlResponse {
                ok: ep.is_some(),
                message: if ep.is_some() {
                    "ok".into()
                } else {
                    "not a shared daemon".into()
                },
                status: Some(build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await),
                endpoint: ep,
            }
        }
        ControlRequest::Cut { reason } => {
            let killed = ks.trip_manual(&reason);
            ControlResponse {
                ok: true,
                message: format!(
                    "sandbox network disconnected (severed {} active connection(s))",
                    killed
                ),
                status: Some(build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await),
                endpoint: None,
            }
        }
        ControlRequest::Resume { force } => {
            let ks_cfg = if let Some(mgr) = egress_mgr.as_deref() {
                mgr.current_killswitch_cfg().await
            } else {
                meta.killswitch_cfg.clone()
            };

            let mut sidecar_restarted = false;
            if let Some(mgr) = egress_mgr.as_deref() {
                match mgr.ensure_sidecar_healthy_or_restart(false).await {
                    Ok(restarted) => sidecar_restarted = restarted,
                    Err(e) if !force => {
                        let resp = ControlResponse {
                            ok: false,
                            message: format!(
                                "refused to resume: failed to revive sidecar ({}); use --force to override",
                                e
                            ),
                            status: Some(
                                build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await,
                            ),
                            endpoint: None,
                        };
                        let _ = write_json_line(&mut stream, &resp).await;
                        return Ok(());
                    }
                    Err(_) => {}
                }
            }

            if !force {
                let cur_dialer = dialer.current();
                if let Err(first_err) = verify_upstream_and_ip(&ks_cfg, &cur_dialer, &ks).await {
                    // After a host Wi-Fi/VPN switch, the sidecar may hold stale QUIC/Mux/DNS sockets.
                    // Automatically hot-restart ONLY the sidecar (keeping tun0 alive!) and retry once.
                    let mut recovered = false;
                    let mut final_err = first_err;
                    if !sidecar_restarted {
                        if let Some(mgr) = egress_mgr.as_deref() {
                            if mgr.has_sidecar().await {
                                match mgr.ensure_sidecar_healthy_or_restart(true).await {
                                    Ok(_) => {
                                        sidecar_restarted = true;
                                        let refreshed = dialer.current();
                                        match verify_upstream_and_ip(&ks_cfg, &refreshed, &ks).await
                                        {
                                            Ok(()) => recovered = true,
                                            Err(e2) => final_err = e2,
                                        }
                                    }
                                    Err(e2) => final_err = e2,
                                }
                            }
                        }
                    }

                    if !recovered {
                        let resp = ControlResponse {
                            ok: false,
                            message: format!(
                                "refused to resume: upstream/egress check failed ({}); use --force to override",
                                final_err
                            ),
                            status: Some(
                                build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await,
                            ),
                            endpoint: None,
                        };
                        let _ = write_json_line(&mut stream, &resp).await;
                        return Ok(());
                    }
                }
            }

            let note = match (force, sidecar_restarted) {
                (true, true) => "manual forced resume (sidecar revived, tun0 untouched)",
                (true, false) => "manual forced resume",
                (false, true) => "manual verified resume (sidecar hot-restarted, tun0 untouched)",
                (false, false) => "manual verified resume",
            };
            ks.resume(note);
            if !force && (ks_cfg.pin_egress_ip || !ks_cfg.probe_target.trim().is_empty()) {
                ks.record_e2e_verified();
            } else {
                ks.clear_e2e_verified();
            }
            ControlResponse {
                ok: true,
                message: if sidecar_restarted {
                    "network resumed (sidecar hot-restarted; tun0 kept alive)".into()
                } else {
                    "network resumed".into()
                },
                status: Some(build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await),
                endpoint: None,
            }
        }
        ControlRequest::Reload => {
            if let Some(mgr) = egress_mgr.as_deref() {
                match mgr.reload_from_disk().await {
                    Ok(msg) => ControlResponse {
                        ok: true,
                        message: msg,
                        status: Some(
                            build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await,
                        ),
                        endpoint: None,
                    },
                    Err(e) => ControlResponse {
                        ok: false,
                        message: format!("reload failed: {:#}", e),
                        status: Some(
                            build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await,
                        ),
                        endpoint: None,
                    },
                }
            } else {
                ControlResponse {
                    ok: false,
                    message: "hot-reload is only supported on the shared egress daemon".into(),
                    status: Some(build_status(&meta, &ks, &dialer, None).await),
                    endpoint: None,
                }
            }
        }
        ControlRequest::RecordVerified { config_fingerprint } => {
            let fp_matches = match egress_mgr.as_deref() {
                Some(mgr) => mgr.current_fingerprint().await == config_fingerprint,
                None => true,
            };
            let accepted = fp_matches && !ks.is_tripped();
            if accepted {
                ks.record_e2e_verified();
            }
            ControlResponse {
                ok: accepted,
                message: if accepted {
                    "recorded".into()
                } else {
                    "ignored".into()
                },
                status: None,
                endpoint: None,
            }
        }
        ControlRequest::Shutdown => {
            let triggered = if let Some(tx) = shutdown_tx {
                let _ = tx.send(true);
                true
            } else {
                false
            };
            ControlResponse {
                ok: triggered,
                message: if triggered {
                    "shared egress daemon shutting down".into()
                } else {
                    "shutdown only supported on shared egress daemon".into()
                },
                status: Some(build_status(&meta, &ks, &dialer, egress_mgr.as_deref()).await),
                endpoint: None,
            }
        }
    };

    write_json_line(&mut stream, &resp).await?;
    Ok(())
}

async fn build_status(
    meta: &SessionMeta,
    ks: &KillSwitch,
    dialer: &SharedDialer,
    egress_mgr: Option<&EgressManager>,
) -> SessionStatus {
    let attached = if meta.is_shared_daemon {
        count_active_shared_clients(&meta.run_dir)
    } else {
        1
    };
    let live_mode = if let Some(mgr) = egress_mgr {
        mgr.current_mode().await
    } else {
        meta.network_mode
    };
    let live_upstream = dialer.current().raw_label.clone();
    SessionStatus {
        pid: meta.pid,
        is_shared_daemon: meta.is_shared_daemon,
        attached_sandboxes: attached,
        tun_holder_pid: meta.endpoint.as_ref().and_then(|e| e.tun_holder_pid),
        workspace: meta.workspace.clone(),
        claude_scope: meta.claude_scope.clone(),
        shared_claude: meta.shared_claude,
        network_mode: live_mode,
        network_stack: meta.network_stack,
        upstream: live_upstream,
        killswitch: ks.snapshot(),
    }
}

/// Counts live sandbox processes currently attached to the shared egress daemon (cleans up stale PIDs).
pub fn count_active_shared_clients(run_dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(pid_str) = name
            .strip_prefix("client-")
            .and_then(|s| s.strip_suffix(".pid"))
        else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid_is_alive(pid) {
            count += 1;
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
    count
}

async fn write_json_line(stream: &mut UnixStream, resp: &ControlResponse) -> Result<()> {
    let mut bytes = serde_json::to_vec(resp)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.shutdown().await?;
    Ok(())
}

pub async fn send_control_request(
    sock_path: &Path,
    req: &ControlRequest,
) -> Result<ControlResponse> {
    let io = async {
        let mut stream = UnixStream::connect(sock_path).await?;
        let mut bytes = serde_json::to_vec(req)?;
        bytes.push(b'\n');
        stream.write_all(&bytes).await?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let resp: ControlResponse = serde_json::from_str(line.trim())?;
        Ok::<ControlResponse, anyhow::Error>(resp)
    };
    let timeout = match req {
        ControlRequest::Status
        | ControlRequest::Endpoint
        | ControlRequest::RecordVerified { .. } => CONTROL_FAST_RPC_TIMEOUT,
        ControlRequest::Cut { .. }
        | ControlRequest::Resume { .. }
        | ControlRequest::Reload
        | ControlRequest::Shutdown => CONTROL_SLOW_RPC_TIMEOUT,
    };
    tokio::time::timeout(timeout, io)
        .await
        .with_context(|| format!("control RPC to {} timed out", sock_path.display()))?
}

/// Discovers all active control sockets in `run_dir` (including the shared daemon socket),
/// automatically cleaning up stale sockets.
pub fn list_active_session_sockets(run_dir: &Path, filter_pid: Option<u32>) -> Vec<(u32, PathBuf)> {
    let mut out = Vec::new();

    // Check shared daemon socket first
    let daemon_sock = run_dir.join("daemon-ctl.sock");
    let daemon_pid_file = run_dir.join("daemon.pid");
    if daemon_sock.exists() {
        let dpid = std::fs::read_to_string(&daemon_pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        if let Some(pid) = dpid {
            if pid_is_alive(pid) {
                if filter_pid.is_none() || filter_pid == Some(pid) {
                    out.push((pid, daemon_sock));
                }
            } else {
                let _ = std::fs::remove_file(&daemon_sock);
                let _ = std::fs::remove_file(&daemon_pid_file);
            }
        }
    }

    let Ok(entries) = std::fs::read_dir(run_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(pid_str) = name
            .strip_prefix("session-")
            .and_then(|s| s.strip_suffix(".sock"))
        else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if !pid_is_alive(pid) {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        if let Some(target) = filter_pid {
            if pid != target {
                continue;
            }
        }
        out.push((pid, path));
    }
    out.sort_by_key(|(pid, _)| *pid);
    out
}

/// Returns true when `pid` is alive and (on Linux) still refers to a `sandbox-claude` process
/// rather than an unrelated process that reused the PID after a crash or reboot.
pub fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if pid == std::process::id() {
            return true;
        }
        // Reject zombie processes (state 'Z' in `/proc/<pid>/stat`)
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(after_comm) = stat.rsplit_once(')') {
                if after_comm.1.trim_start().starts_with('Z') {
                    return false;
                }
            }
        }
        let matches_self_name = |name: &str| {
            name == "sc"
                || name.contains("sandbox-claude")
                || name.contains("sandbox_claude")
        };
        if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            if let Ok(cur) = std::env::current_exe() {
                if exe == cur {
                    return true;
                }
            }
            if let Some(fname) = exe.file_name().and_then(|s| s.to_str()) {
                // `read_link` may append " (deleted)" if the binary was replaced in place
                let clean = fname.strip_suffix(" (deleted)").unwrap_or(fname);
                if matches_self_name(clean) {
                    return true;
                }
            }
            return false;
        }
        if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
            let argv0 = cmdline
                .split(|&b| b == 0)
                .next()
                .map(|s| String::from_utf8_lossy(s))
                .unwrap_or_default();
            let base = Path::new(argv0.as_ref())
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            return matches_self_name(base);
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}
