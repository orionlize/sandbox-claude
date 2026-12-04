use crate::config::{Config, KillSwitchConfig, NetworkMode, SandboxNetStack, load_config};
use crate::control::{
    ControlRequest, DaemonEndpoint, SessionMeta, count_active_shared_clients, pid_is_alive,
    send_control_request, start_control_server,
};
use crate::killswitch::KillSwitch;
use crate::paths::GatePaths;
use crate::proxy::{ProxyPolicy, SharedPolicy, start_tcp_proxy, start_unix_proxy};
use crate::sidecar::{SidecarHandle, start_sidecar_tagged};
use crate::upstream::{SharedDialer, UpstreamDialer, base64_encode};
use crate::watchdog::start_watchdog;
use anyhow::{Context, Result, bail};
use rand::Rng;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn daemon_ctl_socket(run_dir: &Path) -> PathBuf {
    run_dir.join("daemon-ctl.sock")
}

pub fn daemon_pid_file(run_dir: &Path) -> PathBuf {
    run_dir.join("daemon.pid")
}

pub fn daemon_lock_file(run_dir: &Path) -> PathBuf {
    run_dir.join("daemon.lock")
}

pub fn daemon_log_file(logs_dir: &Path) -> PathBuf {
    logs_dir.join("daemon.log")
}

/// Deterministic FNV-1a fingerprint of the effective `[network]` configuration.
pub fn network_config_fingerprint(cfg: &Config) -> String {
    let serialized = serde_json::to_string(&cfg.network).unwrap_or_default();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in serialized.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

/// RAII marker recording an active sandbox attached to the shared egress daemon.
pub struct SharedClientGuard {
    path: PathBuf,
}

impl SharedClientGuard {
    pub fn register(run_dir: &Path, pid: u32) -> Result<Self> {
        fs::create_dir_all(run_dir)?;
        let path = run_dir.join(format!("client-{}.pid", pid));
        fs::write(&path, format!("{}\n", pid))?;
        Ok(Self { path })
    }
}

impl Drop for SharedClientGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct FlockGuard {
    _file: File,
}

impl FlockGuard {
    fn acquire(run_dir: &Path) -> Result<Self> {
        fs::create_dir_all(run_dir)?;
        let lock_path = daemon_lock_file(run_dir);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("failed to open daemon lock {}", lock_path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            bail!(
                "failed to lock {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(Self { _file: file })
    }
}

/// Ensures the single shared egress daemon is running and returns its endpoint
/// (one shared `tun0` netns on Linux + one shared Gate + one shared Sidecar + one Watchdog).
pub async fn ensure_shared_daemon(
    cfg: &Config,
    cfg_path: &Path,
    run_dir: &Path,
    logs_dir: &Path,
) -> Result<DaemonEndpoint> {
    let _lock = FlockGuard::acquire(run_dir)?;
    let ctl_sock = daemon_ctl_socket(run_dir);
    let expected_fp = network_config_fingerprint(cfg);

    if let Some(ep) = query_live_daemon_endpoint(run_dir).await {
        if ep.config_fingerprint == expected_fp {
            return Ok(ep);
        }
        let active_clients = count_active_shared_clients(run_dir);
        if active_clients == 0 {
            let _ = stop_shared_daemon_unlocked(run_dir).await;
        } else {
            eprintln!(
                "[sandbox-claude] note: reusing active shared egress daemon ({} running sandbox(es)); run `sc net restart` after closing them to apply updated network config.",
                active_clients
            );
            return Ok(ep);
        }
    }

    // Spawn detached `sandbox-claude --config <cfg_path> __net-daemon`
    fs::create_dir_all(run_dir)?;
    fs::create_dir_all(logs_dir)?;
    let log_path = daemon_log_file(logs_dir);
    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed to open daemon log {}", log_path.display()))?;
    let log_err = log_out.try_clone()?;

    let self_exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .context("failed to resolve sandbox-claude binary path")?;

    let mut cmd = tokio::process::Command::new(&self_exe);
    cmd.arg("--config")
        .arg(cfg_path)
        .arg("__net-daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .context("failed to spawn shared egress daemon (`__net-daemon`)")?;

    let timeout_ms = if cfg.network.sidecar.enabled {
        cfg.network.sidecar.startup_timeout_ms.max(2000) + 5000
    } else {
        8000
    };
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    loop {
        if let Ok(resp) = send_control_request(&ctl_sock, &ControlRequest::Endpoint).await {
            if resp.ok {
                if let Some(ep) = resp.endpoint {
                    return Ok(ep);
                }
            }
        }
        if let Some(status) = child.try_wait()? {
            let tail = read_log_tail(&log_path, 25);
            bail!(
                "shared egress daemon exited prematurely ({}).\nLog ({}):\n{}",
                status,
                log_path.display(),
                tail
            );
        }
        if Instant::now() >= deadline {
            let tail = read_log_tail(&log_path, 25);
            bail!(
                "timed out waiting for shared egress daemon to become ready.\nLog ({}):\n{}",
                log_path.display(),
                tail
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn query_live_daemon_endpoint(run_dir: &Path) -> Option<DaemonEndpoint> {
    let ctl_sock = daemon_ctl_socket(run_dir);
    if !ctl_sock.exists() {
        return None;
    }
    let resp = send_control_request(&ctl_sock, &ControlRequest::Endpoint)
        .await
        .ok()?;
    if resp.ok {
        let ep = resp.endpoint?;
        if pid_is_alive(ep.daemon_pid) {
            if let Some(hpid) = ep.tun_holder_pid {
                if !pid_is_alive(hpid) {
                    return None;
                }
            }
            return Some(ep);
        }
    }
    None
}

pub async fn stop_shared_daemon(run_dir: &Path) -> Result<bool> {
    let _lock = FlockGuard::acquire(run_dir)?;
    stop_shared_daemon_unlocked(run_dir).await
}

async fn stop_shared_daemon_unlocked(run_dir: &Path) -> Result<bool> {
    let ctl_sock = daemon_ctl_socket(run_dir);
    let pid_path = daemon_pid_file(run_dir);

    let pid = fs::read_to_string(&pid_path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    let mut existed = false;
    if ctl_sock.exists() {
        existed = true;
        let _ = send_control_request(&ctl_sock, &ControlRequest::Shutdown).await;
    }

    if let Some(p) = pid {
        if pid_is_alive(p) {
            existed = true;
            let deadline = Instant::now() + Duration::from_secs(2);
            while pid_is_alive(p) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if pid_is_alive(p) {
                unsafe {
                    libc::kill(p as libc::pid_t, libc::SIGTERM);
                }
                let deadline2 = Instant::now() + Duration::from_secs(1);
                while pid_is_alive(p) && Instant::now() < deadline2 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    let _ = fs::remove_file(&ctl_sock);
    let _ = fs::remove_file(&pid_path);
    Ok(existed)
}

struct ManagedEgressState {
    cfg: Config,
    sidecar: Option<SidecarHandle>,
    reload_seq: u64,
    config_fingerprint: String,
    active_stack: SandboxNetStack,
}

/// Manages live hot-restart and hot-reload of the shared Sidecar / UpstreamDialer / ProxyPolicy
/// WITHOUT ever restarting `__tun-holder` or interrupting running sandboxes' `tun0` interface.
pub struct EgressManager {
    cfg_path: PathBuf,
    run_dir: PathBuf,
    logs_dir: PathBuf,
    daemon_pid: u32,
    shared_dialer: SharedDialer,
    shared_policy: SharedPolicy,
    state: tokio::sync::Mutex<ManagedEgressState>,
}

impl EgressManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg_path: PathBuf,
        run_dir: PathBuf,
        logs_dir: PathBuf,
        daemon_pid: u32,
        cfg: Config,
        sidecar: Option<SidecarHandle>,
        shared_dialer: SharedDialer,
        shared_policy: SharedPolicy,
        active_stack: SandboxNetStack,
    ) -> Arc<Self> {
        let fp = network_config_fingerprint(&cfg);
        Arc::new(Self {
            cfg_path,
            run_dir,
            logs_dir,
            daemon_pid,
            shared_dialer,
            shared_policy,
            state: tokio::sync::Mutex::new(ManagedEgressState {
                cfg,
                sidecar,
                reload_seq: 1,
                config_fingerprint: fp,
                active_stack,
            }),
        })
    }

    /// Returns true if a configured sidecar process has unexpectedly exited.
    pub async fn is_sidecar_dead(&self) -> bool {
        let mut st = self.state.lock().await;
        if !st.cfg.network.sidecar.enabled {
            return false;
        }
        match st.sidecar.as_mut() {
            Some(h) => !h.is_alive(),
            None => true,
        }
    }

    pub async fn has_sidecar(&self) -> bool {
        let st = self.state.lock().await;
        st.cfg.network.sidecar.enabled
    }

    pub async fn current_fingerprint(&self) -> String {
        self.state.lock().await.config_fingerprint.clone()
    }

    pub async fn current_mode(&self) -> NetworkMode {
        self.state.lock().await.cfg.network.mode
    }

    pub async fn current_killswitch_cfg(&self) -> KillSwitchConfig {
        self.state.lock().await.cfg.network.killswitch.clone()
    }

    /// Ensures the configured sidecar is alive; if dead or `force_restart == true`,
    /// starts a fresh sidecar on a new ephemeral loopback port, atomically swaps Gate's
    /// `SharedDialer`, and then tears down the old sidecar — leaving `tun0` 100% untouched.
    pub async fn ensure_sidecar_healthy_or_restart(&self, force_restart: bool) -> Result<bool> {
        let mut st = self.state.lock().await;
        if !st.cfg.network.sidecar.enabled {
            return Ok(false);
        }
        let alive = st.sidecar.as_mut().map(|h| h.is_alive()).unwrap_or(false);
        if alive && !force_restart {
            return Ok(false);
        }

        let next_seq = st.reload_seq.saturating_add(1);
        let tag = format!("{}-{}", self.daemon_pid, next_seq);
        let new_handle = start_sidecar_tagged(
            &st.cfg.network.sidecar,
            &self.run_dir,
            &self.logs_dir,
            &tag,
        )
        .await
        .context("failed to hot-restart isolated sidecar")?;

        let mut dialer_val = UpstreamDialer::from_config(
            &new_handle.upstream_url,
            &st.cfg.network.bind_interface,
            st.cfg.network.block_private_ips,
        )?;
        dialer_val.raw_label = format!("sidecar:{}({})", new_handle.engine, new_handle.upstream_url);

        self.shared_dialer.swap(Arc::new(dialer_val));
        st.reload_seq = next_seq;
        let old_handle = st.sidecar.replace(new_handle);

        eprintln!(
            "[sandbox-claude-daemon] hot-restarted sidecar `{}` -> {} (tun0 untouched)",
            st.cfg.network.sidecar.engine,
            st.sidecar
                .as_ref()
                .map(|h| h.upstream_url.as_str())
                .unwrap_or("")
        );

        drop(st);
        if let Some(old) = old_handle {
            old.shutdown().await;
        }
        Ok(true)
    }

    /// Hot-reloads `config.toml` from disk: starts new sidecar (if enabled), atomically swaps
    /// `SharedDialer` and `SharedPolicy`, and shuts down old sidecar — keeping `tun0` alive for all sandboxes!
    pub async fn reload_from_disk(&self) -> Result<String> {
        let (new_cfg, _) = load_config(Some(&self.cfg_path))?;
        let mut st = self.state.lock().await;

        let next_seq = st.reload_seq.saturating_add(1);
        let new_sidecar = if new_cfg.network.sidecar.enabled {
            let tag = format!("{}-{}", self.daemon_pid, next_seq);
            let h = start_sidecar_tagged(
                &new_cfg.network.sidecar,
                &self.run_dir,
                &self.logs_dir,
                &tag,
            )
            .await
            .context("hot-reload failed to start new sidecar (previous egress kept active)")?;
            Some(h)
        } else {
            None
        };

        let effective_upstream = new_sidecar
            .as_ref()
            .map(|h| h.upstream_url.as_str())
            .unwrap_or(new_cfg.network.upstream.as_str());

        let mut dialer_val = UpstreamDialer::from_config(
            effective_upstream,
            &new_cfg.network.bind_interface,
            new_cfg.network.block_private_ips,
        )?;
        if let Some(h) = &new_sidecar {
            dialer_val.raw_label = format!("sidecar:{}({})", h.engine, h.upstream_url);
        }
        let new_label = dialer_val.raw_label.clone();

        let prev_policy = self.shared_policy.current();
        let new_policy = Arc::new(ProxyPolicy {
            mode: new_cfg.network.mode,
            allow_domains: new_cfg.network.effective_allow_domains(),
            allow_ip_literals: new_cfg.network.allow_ip_literals,
            required_auth_token: prev_policy.required_auth_token.clone(),
            required_socks_password: prev_policy.required_socks_password.clone(),
            egress_log_path: prev_policy.egress_log_path.clone(),
        });

        let stack_note = if new_cfg.network.stack != st.active_stack && cfg!(target_os = "linux") {
            format!(
                " (note: stack changed {} -> {}; run `sc net restart` when ready to switch stack)",
                st.active_stack, new_cfg.network.stack
            )
        } else {
            String::new()
        };

        self.shared_dialer.swap(Arc::new(dialer_val));
        self.shared_policy.swap(new_policy);

        st.reload_seq = next_seq;
        st.config_fingerprint = network_config_fingerprint(&new_cfg);
        st.cfg = new_cfg;
        let old_sidecar = std::mem::replace(&mut st.sidecar, new_sidecar);

        eprintln!(
            "[sandbox-claude-daemon] hot-reloaded egress -> {} (tun0 untouched)",
            new_label
        );

        drop(st);
        if let Some(old) = old_sidecar {
            old.shutdown().await;
        }

        Ok(format!(
            "hot-reloaded egress -> {} (tun0 kept alive){}",
            new_label, stack_note
        ))
    }

    pub async fn shutdown_sidecar(&self) {
        let old = {
            let mut st = self.state.lock().await;
            st.sidecar.take()
        };
        if let Some(sc) = old {
            sc.shutdown().await;
        }
    }
}

/// Runs the long-lived shared egress network daemon (`sandbox-claude __net-daemon`).
pub async fn run_net_daemon_forever(
    mut cfg: Config,
    cfg_path: PathBuf,
    paths: GatePaths,
) -> Result<i32> {
    let pid = std::process::id();
    let fp = network_config_fingerprint(&cfg);

    fs::create_dir_all(&paths.run_dir)?;
    fs::create_dir_all(&paths.logs_dir)?;

    if cfg.network.stack == SandboxNetStack::Tun && !cfg!(target_os = "linux") {
        eprintln!(
            "[sandbox-claude-daemon] rootless shared tun0 requires Linux; using macOS shared dual-protocol Gate proxy (HTTP + SOCKS5)."
        );
        cfg.network.stack = SandboxNetStack::Proxy;
    }

    // 1. Start shared Sidecar proxy core (sing-box / mihomo / clash / xray) if enabled
    let sidecar_handle = if cfg.network.sidecar.enabled {
        let handle = start_sidecar_tagged(
            &cfg.network.sidecar,
            &paths.run_dir,
            &paths.logs_dir,
            &format!("{}-1", pid),
        )
        .await
        .context("shared daemon failed to start isolated proxy sidecar")?;
        eprintln!(
            "[sandbox-claude-daemon] sidecar `{}` active -> {}",
            handle.engine, handle.upstream_url
        );
        Some(handle)
    } else {
        None
    };

    let effective_upstream = sidecar_handle
        .as_ref()
        .map(|h| h.upstream_url.as_str())
        .unwrap_or(cfg.network.upstream.as_str());

    let mut dialer_val = UpstreamDialer::from_config(
        effective_upstream,
        &cfg.network.bind_interface,
        cfg.network.block_private_ips,
    )?;
    if let Some(h) = &sidecar_handle {
        dialer_val.raw_label = format!("sidecar:{}({})", h.engine, h.upstream_url);
    }
    let shared_dialer = SharedDialer::new(Arc::new(dialer_val));

    let killswitch = KillSwitch::new(
        cfg.network.killswitch.enabled,
        cfg.network.killswitch.max_consecutive_failures,
        paths.killswitch_log_path(),
    );

    let (raw_proxy_token, required_auth_header) = if cfg!(target_os = "macos") {
        let tok: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(24)
            .map(char::from)
            .collect();
        let hdr = format!("Basic {}", base64_encode(format!("gate:{}", tok).as_bytes()));
        (Some(tok), Some(hdr))
    } else {
        (None, None)
    };

    let shared_policy = SharedPolicy::new(Arc::new(ProxyPolicy {
        mode: cfg.network.mode,
        allow_domains: cfg.network.effective_allow_domains(),
        allow_ip_literals: cfg.network.allow_ip_literals,
        required_auth_token: required_auth_header,
        required_socks_password: raw_proxy_token.clone(),
        egress_log_path: paths.egress_log_path(),
    }));

    let egress_mgr = EgressManager::new(
        cfg_path,
        paths.run_dir.clone(),
        paths.logs_dir.clone(),
        pid,
        cfg.clone(),
        sidecar_handle,
        shared_dialer.clone(),
        shared_policy.clone(),
        cfg.network.stack,
    );

    let watchdog_handle = start_watchdog(
        cfg.network.killswitch.clone(),
        shared_dialer.clone(),
        Arc::clone(&killswitch),
        Some(Arc::clone(&egress_mgr)),
    )
    .await;

    // 2. Start ONE shared Gate proxy
    let proxy_handle = if cfg!(target_os = "linux") {
        let sock_path = paths.run_dir.join("shared-proxy.sock");
        start_unix_proxy(
            sock_path,
            shared_dialer.clone(),
            shared_policy.clone(),
            Arc::clone(&killswitch),
        )
        .await?
    } else {
        start_tcp_proxy(
            shared_dialer.clone(),
            shared_policy.clone(),
            Arc::clone(&killswitch),
        )
        .await?
    };

    // 3. On Linux TUN mode: spawn ONE persistent `__tun-holder` owning the shared `tun0` netns
    let mut tun_holder_child: Option<tokio::process::Child> = None;
    let mut tun_holder_pid: Option<u32> = None;
    let mut resolv_conf_path: Option<PathBuf> = None;

    #[cfg(target_os = "linux")]
    if cfg.network.stack == SandboxNetStack::Tun {
        use std::os::unix::fs::PermissionsExt;

        let gate_sock = proxy_handle
            .unix_socket
            .as_ref()
            .context("shared TUN daemon requires Gate Unix socket")?;
        let self_exe = std::env::current_exe()
            .and_then(fs::canonicalize)
            .context("failed to resolve sandbox-claude binary path")?;
        let real_uid = unsafe { libc::geteuid() };
        let real_gid = unsafe { libc::getegid() };
        let tun = &cfg.network.tun;

        let rpath = paths.run_dir.join("resolv-shared.conf");
        fs::write(&rpath, format!("nameserver {}\n", tun.gateway))?;
        let _ = fs::set_permissions(&rpath, fs::Permissions::from_mode(0o644));
        resolv_conf_path = Some(rpath);

        let ready_file = paths.run_dir.join(format!("tun-ready-{}.flag", pid));
        let _ = fs::remove_file(&ready_file);

        let mut holder = tokio::process::Command::new(&self_exe)
            .arg("__tun-holder")
            .arg("--gate-sock")
            .arg(gate_sock)
            .arg("--tun-name")
            .arg(&tun.interface)
            .arg("--tun-addr")
            .arg(&tun.address)
            .arg("--tun-prefix")
            .arg(tun.prefix_len.to_string())
            .arg("--tun-mtu")
            .arg(tun.mtu.to_string())
            .arg("--fake-ip-cidr")
            .arg(&tun.fake_ip_cidr)
            .arg("--real-uid")
            .arg(real_uid.to_string())
            .arg("--real-gid")
            .arg(real_gid.to_string())
            .arg("--ready-file")
            .arg(&ready_file)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .context("failed to spawn shared `__tun-holder`")?;

        let hpid = holder.id().context("failed to read `__tun-holder` PID")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready_file.exists() {
            if let Some(st) = holder.try_wait()? {
                bail!("shared `__tun-holder` exited prematurely ({})", st);
            }
            if Instant::now() >= deadline {
                let _ = holder.start_kill();
                bail!("timed out waiting for shared `tun0` holder to become ready");
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        eprintln!(
            "[sandbox-claude-daemon] shared `{}` netns active (holder PID={})",
            tun.interface, hpid
        );
        tun_holder_pid = Some(hpid);
        tun_holder_child = Some(holder);
    }

    let endpoint = DaemonEndpoint {
        daemon_pid: pid,
        config_fingerprint: fp,
        network_stack: cfg.network.stack,
        proxy_unix_sock: proxy_handle
            .unix_socket
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        proxy_tcp_port: proxy_handle.tcp_port,
        proxy_token: raw_proxy_token,
        tun_holder_pid,
        resolv_conf_path: resolv_conf_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    };

    let meta = SessionMeta {
        pid,
        is_shared_daemon: true,
        run_dir: paths.run_dir.clone(),
        workspace: "(shared-egress-daemon)".into(),
        claude_scope: "shared-net".into(),
        shared_claude: cfg.claude.shared,
        network_mode: cfg.network.mode,
        network_stack: cfg.network.stack,
        killswitch_cfg: cfg.network.killswitch.clone(),
        endpoint: Some(endpoint),
    };

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let pid_path = daemon_pid_file(&paths.run_dir);
    fs::write(&pid_path, format!("{}\n", pid))?;

    let control_handle = start_control_server(
        daemon_ctl_socket(&paths.run_dir),
        meta,
        Arc::clone(&killswitch),
        shared_dialer.clone(),
        Some(Arc::clone(&egress_mgr)),
        Some(shutdown_tx),
    )
    .await?;

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    // Run until shutdown RPC, signal, or unexpected tun-holder exit
    loop {
        if let Some(holder) = tun_holder_child.as_mut() {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
                _ = holder.wait() => {
                    eprintln!("[sandbox-claude-daemon] shared `__tun-holder` exited; stopping daemon");
                    break;
                }
            }
        } else {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() { break; }
                }
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
            }
        }
    }

    // Clean teardown
    control_handle.shutdown();
    watchdog_handle.shutdown();
    if let Some(mut holder) = tun_holder_child {
        if let Some(hpid) = holder.id() {
            unsafe {
                libc::kill(hpid as libc::pid_t, libc::SIGTERM);
            }
        }
        let _ = tokio::time::timeout(Duration::from_millis(500), holder.wait()).await;
        let _ = holder.start_kill();
    }
    proxy_handle.shutdown();
    egress_mgr.shutdown_sidecar().await;
    if let Some(rpath) = resolv_conf_path {
        let _ = fs::remove_file(rpath);
    }
    let _ = fs::remove_file(&pid_path);

    Ok(0)
}

fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(content) = fs::read_to_string(path) else {
        return "(no log output)".to_string();
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}
