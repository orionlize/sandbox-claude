use crate::config::SandboxNetStack;
use crate::sandbox::{SandboxSpec, SandboxTarget};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub const GUEST_SANDBOX_HOME: &str = "/home/sandbox";
pub const GUEST_GATE_BIN: &str = "/run/sandbox-claude/gate";
pub const GUEST_CLAUDE_BIN: &str = "/run/sandbox-claude/claude";
pub const GUEST_PROXY_SOCK: &str = "/run/sandbox-claude/proxy.sock";

/// Builds the complete `bwrap` argument list for Linux namespace isolation.
pub fn build_bwrap_args(spec: &SandboxSpec, self_exe: &Path) -> Result<Vec<String>> {
    let mut args: Vec<String> = Vec::new();

    // 1. Namespace isolation (PID / IPC / UTS / Mount / User + Network)
    args.push("--unshare-all".into());
    if spec.allow_host_loopback_login {
        // Only for `sandbox-claude login --browser-callback` so host browser can hit localhost callback
        args.push("--share-net".into());
    }
    args.push("--die-with-parent".into());
    args.push("--clearenv".into());

    // 2. Read-only host OS system paths
    for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt"] {
        if Path::new(sys_dir).exists() {
            args.push("--ro-bind".into());
            args.push(sys_dir.into());
            args.push(sys_dir.into());
        }
    }

    // Selective /etc read-only mount (keeps SSL certs, resolv.conf, hosts, nsswitch; hides shadow)
    if Path::new("/etc").exists() {
        args.push("--ro-bind".into());
        args.push("/etc".into());
        args.push("/etc".into());
    }

    // 3. Minimal virtual filesystems
    args.extend(["--proc".into(), "/proc".into()]);
    args.extend(["--dev".into(), "/dev".into()]);
    args.extend(["--tmpfs".into(), "/tmp".into()]);
    args.extend(["--tmpfs".into(), "/run".into()]);

    // 4. Completely hide host /home (blocks ~/.ssh, ~/.aws, ~/.claude, other repos)
    args.extend(["--tmpfs".into(), "/home".into()]);

    // 5. Bind isolated sandbox home (shared pool OR per-sandbox isolated home)
    let sandbox_home_str = spec.paths.sandbox_home.to_string_lossy().into_owned();
    args.extend([
        "--bind".into(),
        sandbox_home_str,
        GUEST_SANDBOX_HOME.into(),
    ]);

    // 6. Bind-mount read-only user toolchains (excluding credentials)
    for tc in &spec.toolchains {
        let p = tc.host_path.to_string_lossy().into_owned();
        args.extend(["--ro-bind".into(), p.clone(), p]);
    }

    // Extra user-configured read-only binds
    for extra in &spec.config.filesystem.extra_ro_binds {
        let expanded = expand_tilde(extra, &spec.host_home);
        if expanded.exists() {
            let s = expanded.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), s.clone(), s]);
        }
    }

    // 7. Directly mount current workspace read-write at its exact host path
    let ws_str = spec.workspace.to_string_lossy().into_owned();
    args.extend(["--bind".into(), ws_str.clone(), ws_str.clone()]);

    // 8. Protect `.git/hooks` against sandbox-to-host escape via malicious Git hooks
    if spec.config.filesystem.protect_git_hooks {
        let git_hooks = spec.workspace.join(".git").join("hooks");
        if git_hooks.exists() {
            let h = git_hooks.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), h.clone(), h]);
        }
    }

    // 9. Mask any configured denied paths inside workspace
    for rel in &spec.config.filesystem.deny_workspace_paths {
        let full = spec.workspace.join(rel);
        if full.is_file() {
            args.extend([
                "--ro-bind".into(),
                "/dev/null".into(),
                full.to_string_lossy().into_owned(),
            ]);
        } else if full.is_dir() {
            args.extend([
                "--tmpfs".into(),
                full.to_string_lossy().into_owned(),
            ]);
        }
    }

    // 10. Mount self binary (for built-in TCP->Unix relay) and resolved Claude binary
    args.extend([
        "--ro-bind".into(),
        self_exe.to_string_lossy().into_owned(),
        GUEST_GATE_BIN.into(),
    ]);

    let (guest_target, target_args): (PathBuf, Vec<String>) = match &spec.target {
        SandboxTarget::Claude { resolved, args: cargs } => {
            for dir in &resolved.extra_ro_dirs {
                let d = dir.to_string_lossy().into_owned();
                args.extend(["--ro-bind".into(), d.clone(), d]);
            }
            args.extend([
                "--ro-bind".into(),
                resolved.real_path.to_string_lossy().into_owned(),
                GUEST_CLAUDE_BIN.into(),
            ]);
            (PathBuf::from(GUEST_CLAUDE_BIN), cargs.clone())
        }
        SandboxTarget::Shell { args: sargs } => {
            let shell = if Path::new("/bin/bash").exists() {
                "/bin/bash"
            } else {
                "/bin/sh"
            };
            (PathBuf::from(shell), sargs.clone())
        }
    };

    // 11. Bind host Gate Unix socket into sandbox
    let has_sock = if let Some(sock) = &spec.proxy_unix_sock {
        args.extend([
            "--bind".into(),
            sock.to_string_lossy().into_owned(),
            GUEST_PROXY_SOCK.into(),
        ]);
        true
    } else {
        false
    };

    // 12. Sanitized environment variables
    let envs = spec.build_sanitized_env(Path::new(GUEST_SANDBOX_HOME));
    for (k, v) in envs {
        args.extend(["--setenv".into(), k, v]);
    }

    args.extend(["--chdir".into(), ws_str]);
    args.push("--".into());

    // 13. Launch via built-in `__sandbox-exec` wrapper (runs local loopback->Unix relay, zero socat!)
    args.push(GUEST_GATE_BIN.into());
    args.push("__sandbox-exec".into());
    if has_sock {
        args.push("--sock".into());
        args.push(GUEST_PROXY_SOCK.into());
    }
    if let Some(tok) = &spec.proxy_token {
        args.push("--proxy-token".into());
        args.push(tok.clone());
    }
    args.push("--target".into());
    args.push(guest_target.to_string_lossy().into_owned());
    if !target_args.is_empty() {
        args.push("--".into());
        args.extend(target_args);
    }

    Ok(args)
}

/// Builds `bwrap` args for Linux rootless TUN mode:
/// - Inherits the isolated `tun0` netns via `--share-net`
/// - Drops to non-root real UID/GID and drops ALL capabilities (`--cap-drop ALL`)
/// - Overrides `/etc/resolv.conf` with sandbox Fake-DNS (`10.200.0.1`)
/// - Runs target command directly with transparent L3 `tun0` networking (no HTTP_PROXY needed).
pub fn build_bwrap_args_for_tun(
    spec: &SandboxSpec,
    resolv_conf_path: &Path,
    real_uid: u32,
    real_gid: u32,
) -> Result<Vec<String>> {
    let mut args: Vec<String> = Vec::new();

    // 1. Isolate mount/PID/IPC/UTS/user while sharing our private tun0 netns; drop all caps & run non-root
    args.push("--unshare-all".into());
    args.push("--share-net".into());
    args.extend(["--uid".into(), real_uid.to_string()]);
    args.extend(["--gid".into(), real_gid.to_string()]);
    args.extend(["--cap-drop".into(), "ALL".into()]);
    args.push("--die-with-parent".into());
    args.push("--clearenv".into());

    // 2. Read-only host OS system paths
    for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt"] {
        if Path::new(sys_dir).exists() {
            args.push("--ro-bind".into());
            args.push(sys_dir.into());
            args.push(sys_dir.into());
        }
    }

    if Path::new("/etc").exists() {
        args.push("--ro-bind".into());
        args.push("/etc".into());
        args.push("/etc".into());
    }

    // 3. Minimal virtual filesystems
    args.extend(["--proc".into(), "/proc".into()]);
    args.extend(["--dev".into(), "/dev".into()]);
    args.extend(["--tmpfs".into(), "/tmp".into()]);
    args.extend(["--tmpfs".into(), "/run".into()]);

    // Override /etc/resolv.conf with sandbox Fake-DNS (handle both regular file and systemd-resolved symlink)
    let resolv_str = resolv_conf_path.to_string_lossy().into_owned();
    let host_resolv = Path::new("/etc/resolv.conf");
    if let Ok(meta) = std::fs::symlink_metadata(host_resolv) {
        if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(host_resolv) {
                let resolved_target = if target.is_absolute() {
                    target
                } else {
                    Path::new("/etc").join(target)
                };
                args.extend([
                    "--ro-bind".into(),
                    resolv_str.clone(),
                    resolved_target.to_string_lossy().into_owned(),
                ]);
            }
        } else {
            args.extend(["--ro-bind".into(), resolv_str.clone(), "/etc/resolv.conf".into()]);
        }
    } else {
        args.extend(["--ro-bind".into(), resolv_str, "/etc/resolv.conf".into()]);
    }

    // 4. Completely hide host /home
    args.extend(["--tmpfs".into(), "/home".into()]);

    // 5. Bind isolated sandbox home
    let sandbox_home_str = spec.paths.sandbox_home.to_string_lossy().into_owned();
    args.extend([
        "--bind".into(),
        sandbox_home_str,
        GUEST_SANDBOX_HOME.into(),
    ]);

    // 6. Read-only user toolchains & extra binds
    for tc in &spec.toolchains {
        let p = tc.host_path.to_string_lossy().into_owned();
        args.extend(["--ro-bind".into(), p.clone(), p]);
    }
    for extra in &spec.config.filesystem.extra_ro_binds {
        let expanded = expand_tilde(extra, &spec.host_home);
        if expanded.exists() {
            let s = expanded.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), s.clone(), s]);
        }
    }

    // 7. Directly mount current workspace read-write at its exact host path
    let ws_str = spec.workspace.to_string_lossy().into_owned();
    args.extend(["--bind".into(), ws_str.clone(), ws_str.clone()]);

    // 8. Protect `.git/hooks`
    if spec.config.filesystem.protect_git_hooks {
        let git_hooks = spec.workspace.join(".git").join("hooks");
        if git_hooks.exists() {
            let h = git_hooks.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), h.clone(), h]);
        }
    }

    // 9. Mask configured denied workspace paths
    for rel in &spec.config.filesystem.deny_workspace_paths {
        let full = spec.workspace.join(rel);
        if full.is_file() {
            args.extend([
                "--ro-bind".into(),
                "/dev/null".into(),
                full.to_string_lossy().into_owned(),
            ]);
        } else if full.is_dir() {
            args.extend(["--tmpfs".into(), full.to_string_lossy().into_owned()]);
        }
    }

    // 10. Mount resolved Claude binary (or pick shell)
    let (guest_target, target_args): (PathBuf, Vec<String>) = match &spec.target {
        SandboxTarget::Claude {
            resolved,
            args: cargs,
        } => {
            for dir in &resolved.extra_ro_dirs {
                let d = dir.to_string_lossy().into_owned();
                args.extend(["--ro-bind".into(), d.clone(), d]);
            }
            args.extend([
                "--ro-bind".into(),
                resolved.real_path.to_string_lossy().into_owned(),
                GUEST_CLAUDE_BIN.into(),
            ]);
            (PathBuf::from(GUEST_CLAUDE_BIN), cargs.clone())
        }
        SandboxTarget::Shell { args: sargs } => {
            let shell = if Path::new("/bin/bash").exists() {
                "/bin/bash"
            } else {
                "/bin/sh"
            };
            (PathBuf::from(shell), sargs.clone())
        }
    };

    // 11. Sanitized environment variables (NO HTTP_PROXY needed: tun0 captures all TCP/DNS at L3!)
    let mut envs = spec.build_sanitized_env(Path::new(GUEST_SANDBOX_HOME));
    envs.insert("SANDBOX_CLAUDE_NET_STACK".to_string(), "tun".to_string());
    for (k, v) in envs {
        args.extend(["--setenv".into(), k, v]);
    }

    args.extend(["--chdir".into(), ws_str]);
    args.push("--".into());
    args.push(guest_target.to_string_lossy().into_owned());
    args.extend(target_args);

    Ok(args)
}

#[cfg(target_os = "linux")]
pub async fn run_bwrap_sandbox(spec: &SandboxSpec) -> Result<i32> {
    let self_exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context("failed to resolve current sandbox-claude executable path")?;

    if spec.config.network.stack == SandboxNetStack::Tun && !spec.allow_host_loopback_login {
        if let Some(holder_pid) = spec.shared_tun_holder_pid {
            return run_bwrap_joining_shared_tun(spec, holder_pid).await;
        }
        return run_bwrap_in_tun_netns(spec, &self_exe).await;
    }

    let bwrap_args = build_bwrap_args(spec, &self_exe)?;

    let mut child = tokio::process::Command::new("bwrap")
        .args(&bwrap_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to launch `bwrap` (install bubblewrap package on Linux)")?;

    let status = child.wait().await?;
    Ok(status.code().unwrap_or(1))
}

/// Joins the shared persistent `__tun-holder`'s `userns + netns` via `setns()` in `pre_exec`,
/// then launches `bwrap --unshare-all --share-net --uid <real_uid> --gid <real_gid> --cap-drop ALL`.
/// All sandboxes thus share ONE single `tun0` egress while keeping isolated PID/Mount/IPC/UTS namespaces.
#[cfg(target_os = "linux")]
async fn run_bwrap_joining_shared_tun(spec: &SandboxSpec, holder_pid: u32) -> Result<i32> {
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;

    let real_uid = unsafe { libc::geteuid() };
    let real_gid = unsafe { libc::getegid() };

    let (resolv_path, owns_resolv) = if let Some(shared) = &spec.shared_resolv_conf {
        (shared.clone(), false)
    } else {
        let p = spec
            .paths
            .run_dir
            .join(format!("resolv-{}.conf", std::process::id()));
        std::fs::write(&p, format!("nameserver {}\n", spec.config.network.tun.gateway))?;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644));
        (p, true)
    };

    let bwrap_args = build_bwrap_args_for_tun(spec, &resolv_path, real_uid, real_gid)?;

    let user_ns = CString::new(format!("/proc/{}/ns/user", holder_pid))?;
    let net_ns = CString::new(format!("/proc/{}/ns/net", holder_pid))?;

    let mut cmd = tokio::process::Command::new("bwrap");
    cmd.args(&bwrap_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // SAFETY: `pre_exec` runs after `fork()` in a single-threaded child process.
    // `user_ns` and `net_ns` are pre-allocated CStrings so zero heap allocation occurs here.
    unsafe {
        cmd.pre_exec(move || {
            let ufd = libc::open(user_ns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if ufd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let nfd = libc::open(net_ns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if nfd < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(ufd);
                return Err(err);
            }
            if libc::setns(ufd, libc::CLONE_NEWUSER) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(ufd);
                libc::close(nfd);
                return Err(err);
            }
            if libc::setns(nfd, libc::CLONE_NEWNET) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(ufd);
                libc::close(nfd);
                return Err(err);
            }
            libc::close(ufd);
            libc::close(nfd);
            Ok(())
        });
    }

    let mut child = cmd.spawn().with_context(|| {
        format!(
            "failed to launch `bwrap` inside shared TUN netns (holder PID {})",
            holder_pid
        )
    })?;

    let status = child.wait().await;
    if owns_resolv {
        let _ = std::fs::remove_file(&resolv_path);
    }
    Ok(status?.code().unwrap_or(1))
}

#[cfg(target_os = "linux")]
async fn run_bwrap_in_tun_netns(spec: &SandboxSpec, self_exe: &Path) -> Result<i32> {
    use std::os::unix::fs::PermissionsExt;

    let gate_sock = spec
        .proxy_unix_sock
        .as_ref()
        .context("TUN mode requires host Gate Unix socket")?;
    let pid = std::process::id();
    let real_uid = unsafe { libc::geteuid() };
    let real_gid = unsafe { libc::getegid() };

    let tun = &spec.config.network.tun;
    let resolv_path = spec.paths.run_dir.join(format!("resolv-{}.conf", pid));
    std::fs::write(&resolv_path, format!("nameserver {}\n", tun.gateway))
        .with_context(|| format!("failed to write sandbox resolv.conf {}", resolv_path.display()))?;
    let _ = std::fs::set_permissions(&resolv_path, std::fs::Permissions::from_mode(0o644));

    let bwrap_args = build_bwrap_args_for_tun(spec, &resolv_path, real_uid, real_gid)?;
    let args_file = spec.paths.run_dir.join(format!("bwrap-args-{}.json", pid));
    std::fs::write(&args_file, serde_json::to_string(&bwrap_args)?)
        .with_context(|| format!("failed to write bwrap args file {}", args_file.display()))?;
    let _ = std::fs::set_permissions(&args_file, std::fs::Permissions::from_mode(0o600));

    let mut child = tokio::process::Command::new(self_exe)
        .arg("__tun-exec")
        .arg("--gate-sock")
        .arg(gate_sock)
        .arg("--tun-name")
        .arg(&tun.interface)
        .arg("--tun-addr")
        .arg(&tun.address)
        .arg("--tun-gw")
        .arg(&tun.gateway)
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
        .arg("--bwrap-args-file")
        .arg(&args_file)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to launch isolated TUN netns helper")?;

    let status = child.wait().await;
    let _ = std::fs::remove_file(&resolv_path);
    let _ = std::fs::remove_file(&args_file);

    Ok(status?.code().unwrap_or(1))
}

fn expand_tilde(path: &str, host_home: &Path) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        host_home.join(rest)
    } else {
        PathBuf::from(path)
    }
}
