use crate::config::{MountMode, SandboxNetStack};
use crate::paths::sanitize_name;
use crate::sandbox::{SandboxSpec, SandboxTarget};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub const DEFAULT_GUEST_SANDBOX_HOME: &str = "/home/sandbox";
pub const DEFAULT_GUEST_GATE_BIN: &str = "/run/sandbox-claude/gate";
pub const DEFAULT_GUEST_CLAUDE_BIN: &str = "/run/sandbox-claude/claude";
pub const DEFAULT_GUEST_PROXY_SOCK: &str = "/run/sandbox-claude/proxy.sock";

pub const NEUTRAL_GUEST_GATE_BIN: &str = "/run/bin/relay";
pub const NEUTRAL_GUEST_CLAUDE_BIN: &str = "/run/bin/claude";
pub const NEUTRAL_GUEST_PROXY_SOCK: &str = "/run/proxy.sock";

/// Serializable launch plan for `bwrap`.
///
/// Separating `ro_bind_data` lets all three Linux launch modes (direct proxy, shared TUN via
/// `setns`, and standalone `__tun-exec`) inject synthetic `/etc/*` and `/proc/*` files via
/// anonymous in-memory file descriptors (`bwrap --perms 0444 --ro-bind-data <fd> <dest>`),
/// leaving zero temporary files on host disk and zero host paths in `/proc/self/mountinfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BwrapLaunchPlan {
    pub pre_args: Vec<String>,
    /// `(guest_dest_path, content)` pairs injected right before `post_args` via `--ro-bind-data`.
    pub ro_bind_data: Vec<(String, String)>,
    pub post_args: Vec<String>,
}

struct GuestPaths {
    user: String,
    home: PathBuf,
    /// System shell of every session: exported as `$SHELL`, written into the spoofed
    /// `/etc/passwd`, started directly by `sc shell`, and used to launch `claude`.
    shell: String,
    workspace: PathBuf,
    gate_bin: &'static str,
    claude_bin: &'static str,
    proxy_sock: &'static str,
}

fn resolve_guest_paths(spec: &SandboxSpec) -> GuestPaths {
    let privacy = &spec.config.privacy;
    let mask_os = privacy.enabled && privacy.mask_os_identity;
    let hide_markers = privacy.enabled && privacy.hide_sandbox_markers;
    let virtual_ws = privacy.enabled && privacy.virtual_workspace;

    let (user, home) = match (mask_os, &spec.device_profile) {
        (true, Some(profile)) => (profile.username.clone(), PathBuf::from(profile.guest_home())),
        _ => ("sandbox".to_string(), PathBuf::from(DEFAULT_GUEST_SANDBOX_HOME)),
    };

    // Every session should feel exactly like the host: use the host user's login shell (fish,
    // zsh, …) whenever the sandbox can actually reach it, and degrade to bash/sh otherwise.
    // `/opt` is deliberately NOT exposed while masking the host OS identity, so a login shell
    // living there is unreachable and must not be picked.
    let shell = if mask_os {
        let roots: Vec<&str> = crate::sandbox::SANDBOX_VISIBLE_ROOTS
            .iter()
            .copied()
            .filter(|root| *root != "/opt")
            .collect();
        crate::sandbox::resolve_system_shell(&spec.config.sandbox.shell, &roots)
    } else {
        crate::sandbox::resolve_interactive_shell(&spec.config.sandbox.shell)
    };

    let workspace = if virtual_ws {
        let leaf = spec
            .workspace
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "project".to_string());
        PathBuf::from("/workspace").join(leaf)
    } else {
        spec.workspace.clone()
    };

    let (gate_bin, claude_bin, proxy_sock) = if hide_markers {
        (
            NEUTRAL_GUEST_GATE_BIN,
            NEUTRAL_GUEST_CLAUDE_BIN,
            NEUTRAL_GUEST_PROXY_SOCK,
        )
    } else {
        (
            DEFAULT_GUEST_GATE_BIN,
            DEFAULT_GUEST_CLAUDE_BIN,
            DEFAULT_GUEST_PROXY_SOCK,
        )
    };

    GuestPaths {
        user,
        home,
        shell,
        workspace,
        gate_bin,
        claude_bin,
        proxy_sock,
    }
}

/// Resolves a destination path in `/etc` or `/proc` for `bwrap` bind-mounting.
///
/// `bwrap` refuses to mount onto a symlink destination (e.g. `/etc/localtime -> ../usr/share/zoneinfo/...`).
/// If `guest_path` is a symlink on the host, this returns its canonical target path so `bwrap`
/// cleanly replaces the target file; if `guest_path` does not exist on the host, returns `None`.
fn resolve_existing_bind_dest(guest_path: &str) -> Option<String> {
    let p = Path::new(guest_path);
    let meta = std::fs::symlink_metadata(p).ok()?;
    if meta.file_type().is_symlink() {
        let target = std::fs::canonicalize(p).ok()?;
        if target.is_file() {
            Some(target.to_string_lossy().into_owned())
        } else {
            None
        }
    } else {
        Some(guest_path.to_string())
    }
}

/// Minimal NSS config forcing pure local file lookup for users/groups (blocks systemd-userdb/NIS/mDNS)
/// and standard `files dns` for host resolution.
const SYNTHETIC_NSSWITCH_CONF: &str = "\
passwd:         files\n\
group:          files\n\
shadow:         files\n\
gshadow:        files\n\
hosts:          files dns\n\
networks:       files\n\
protocols:      files\n\
services:       files\n\
ethers:         files\n\
rpc:            files\n";

/// Mounts a strict, privacy-hardened `/etc` backed by `--tmpfs /etc` containing ONLY safe,
/// non-identifying system metadata (TLS CA bundles, dynamic linker cache, protocol/service tables,
/// os-release, and timezone data) — completely blocking host `/etc/passwd-`, `/etc/group-`,
/// `/etc/systemd`, `/etc/ssh`, `/etc/NetworkManager`, VPN/proxy configs, and other host leaks.
fn mount_whitelisted_etc(
    spec: &SandboxSpec,
    resolv_conf_content: Option<String>,
    pre_args: &mut Vec<String>,
    ro_bind_data: &mut Vec<(String, String)>,
) {
    pre_args.extend(["--tmpfs".into(), "/etc".into()]);

    // Safe read-only directories (TLS CAs, linker configs, terminfo, distro alternatives)
    for dir in [
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/pki",
        "/etc/crypto-policies",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
        "/etc/terminfo",
    ] {
        if Path::new(dir).is_dir() {
            pre_args.extend(["--ro-bind".into(), dir.into(), dir.into()]);
        }
    }

    // Safe read-only files (resolve symlinks like `/etc/os-release -> ../usr/lib/os-release`)
    for file in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/protocols",
        "/etc/services",
        "/etc/gai.conf",
        "/etc/rpc",
        "/etc/os-release",
    ] {
        let p = Path::new(file);
        if let Ok(canon) = std::fs::canonicalize(p) {
            if canon.is_file() {
                pre_args.extend([
                    "--ro-bind".into(),
                    canon.to_string_lossy().into_owned(),
                    file.into(),
                ]);
            }
        }
    }

    // Timezone (`/etc/localtime` bound directly as a regular file, zero host symlink leak!)
    let tz = spec.config.effective_sandbox_timezone_for_backend();
    if !tz.is_empty() {
        if let Some(zone_file) = crate::sandbox::host_zoneinfo_file(&tz) {
            pre_args.extend([
                "--ro-bind".into(),
                zone_file.to_string_lossy().into_owned(),
                "/etc/localtime".into(),
            ]);
        }
        ro_bind_data.push(("/etc/timezone".to_string(), format!("{}\n", tz)));
    } else if let Ok(canon) = std::fs::canonicalize("/etc/localtime") {
        if canon.is_file() {
            pre_args.extend([
                "--ro-bind".into(),
                canon.to_string_lossy().into_owned(),
                "/etc/localtime".into(),
            ]);
        }
    }

    // Synthetic NSS config & DNS resolv.conf (zero host path in mountinfo)
    ro_bind_data.push((
        "/etc/nsswitch.conf".to_string(),
        SYNTHETIC_NSSWITCH_CONF.to_string(),
    ));
    if let Some(resolv) = resolv_conf_content {
        ro_bind_data.push(("/etc/resolv.conf".to_string(), resolv));
    }
}

/// Appends all Plan-A Linux device fingerprint masking & injection mounts (`ro_bind_data` overrides
/// for `/etc/*`, `/var/lib/dbus/machine-id`, and `/proc/*`).
fn append_privacy_mounts(
    spec: &SandboxSpec,
    guest_shell: &str,
    using_whitelisted_etc: bool,
    pre_args: &mut Vec<String>,
    ro_bind_data: &mut Vec<(String, String)>,
) {
    let privacy = &spec.config.privacy;
    if !privacy.enabled {
        return;
    }

    // 1. OS identity files
    if privacy.mask_os_identity {
        if let Some(profile) = &spec.device_profile {
            if using_whitelisted_etc {
                // `/etc` is a fresh writable tmpfs, so every synthetic file can be injected cleanly
                // without needing a pre-existing host file (and no host `/etc/passwd-`, `/etc/systemd`,
                // `/etc/ssh`, etc. exist at all!).
                ro_bind_data.push(("/etc/machine-id".into(), profile.render_machine_id()));
                ro_bind_data.push(("/etc/hostname".into(), profile.render_hostname()));
                ro_bind_data.push(("/etc/hosts".into(), profile.render_hosts()));
                ro_bind_data.push(("/etc/passwd".into(), profile.render_passwd(guest_shell)));
                ro_bind_data.push(("/etc/group".into(), profile.render_group()));
                ro_bind_data.push(("/etc/subuid".into(), profile.render_subid()));
                ro_bind_data.push(("/etc/subgid".into(), profile.render_subid()));
                ro_bind_data.push(("/etc/fstab".into(), profile.render_fstab()));
                ro_bind_data.push(("/etc/crypttab".into(), "# /etc/crypttab\n".into()));
            } else {
                if Path::new("/etc/ssh").is_dir() {
                    pre_args.extend(["--tmpfs".into(), "/etc/ssh".into()]);
                }
                let etc_overrides: [(&str, String); 11] = [
                    ("/etc/machine-id", profile.render_machine_id()),
                    ("/etc/hostname", profile.render_hostname()),
                    ("/etc/hosts", profile.render_hosts()),
                    ("/etc/passwd", profile.render_passwd(guest_shell)),
                    ("/etc/group", profile.render_group()),
                    ("/etc/subuid", profile.render_subid()),
                    ("/etc/subgid", profile.render_subid()),
                    ("/etc/fstab", profile.render_fstab()),
                    ("/etc/crypttab", "# /etc/crypttab\n".to_string()),
                    ("/etc/machine-info", String::new()),
                    ("/etc/mailname", profile.render_hostname()),
                ];
                for (path, content) in etc_overrides {
                    if let Some(dest) = resolve_existing_bind_dest(path) {
                        ro_bind_data.push((dest, content));
                    }
                }
            }

            // `/var` is on bwrap's writable root tmpfs, so `/var/lib/dbus/machine-id` can always
            // be populated cleanly with the exact same synthetic machine-id.
            ro_bind_data.push((
                "/var/lib/dbus/machine-id".to_string(),
                profile.render_machine_id(),
            ));

            let proc_identity_overrides: [(&str, String); 3] = [
                ("/proc/sys/kernel/random/boot_id", profile.render_boot_id()),
                ("/proc/cmdline", profile.render_cmdline()),
                ("/proc/version", profile.render_proc_version()),
            ];
            for (path, content) in proc_identity_overrides {
                if Path::new(path).exists() {
                    ro_bind_data.push((path.to_string(), content));
                }
            }
        }
    }

    // 2. Hardware / runtime proc specs (`/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`)
    if privacy.mask_hardware_info {
        if let Some(profile) = &spec.device_profile {
            let proc_hw_overrides: [(&str, String); 3] = [
                ("/proc/cpuinfo", profile.render_cpuinfo()),
                ("/proc/meminfo", profile.render_meminfo()),
                ("/proc/uptime", profile.render_uptime()),
            ];
            for (path, content) in proc_hw_overrides {
                if Path::new(path).exists() {
                    ro_bind_data.push((path.to_string(), content));
                }
            }
        }
    }
}

/// Applies the configured sandbox timezone when the whole host `/etc` is mounted read-only
/// (the whitelisted-`/etc` path injects it in [`mount_whitelisted_etc`] instead).
///
/// Runs regardless of `[privacy] enabled`: language/timezone are sandbox settings, not part of
/// device fingerprint masking.
fn append_timezone_mounts(
    spec: &SandboxSpec,
    pre_args: &mut Vec<String>,
    ro_bind_data: &mut Vec<(String, String)>,
) {
    let tz = spec.config.effective_sandbox_timezone_for_backend();
    if tz.is_empty() {
        return;
    }
    if let Some(zone_file) = crate::sandbox::host_zoneinfo_file(&tz) {
        if let Some(dest) = resolve_existing_bind_dest("/etc/localtime") {
            pre_args.extend([
                "--ro-bind".into(),
                zone_file.to_string_lossy().into_owned(),
                dest,
            ]);
        }
    }
    if let Some(dest) = resolve_existing_bind_dest("/etc/timezone") {
        ro_bind_data.push((dest, format!("{}\n", tz)));
    }
}

fn push_identity_namespace_args(
    args: &mut Vec<String>,
    spec: &SandboxSpec,
    fallback_uid_gid: Option<(u32, u32)>,
) {
    let mask_os = spec.config.privacy.enabled && spec.config.privacy.mask_os_identity;
    if mask_os {
        if let Some(profile) = &spec.device_profile {
            args.extend(["--uid".into(), profile.uid.to_string()]);
            args.extend(["--gid".into(), profile.gid.to_string()]);
            args.extend(["--hostname".into(), profile.hostname.clone()]);
            return;
        }
    }
    if let Some((uid, gid)) = fallback_uid_gid {
        args.extend(["--uid".into(), uid.to_string()]);
        args.extend(["--gid".into(), gid.to_string()]);
    }
}

/// Read-only roots this plan really exposes, used to decide which host `$PATH` entries exist
/// inside the sandbox: `/opt` is left out while the host OS identity is masked.
fn linux_visible_roots(spec: &SandboxSpec) -> Vec<&'static str> {
    let mask_os = spec.config.privacy.enabled && spec.config.privacy.mask_os_identity;
    crate::sandbox::SANDBOX_VISIBLE_ROOTS
        .iter()
        .copied()
        .filter(|root| !(mask_os && *root == "/opt"))
        .collect()
}

/// Appends `--ro-bind` / `--bind` arguments for every resolved `[[filesystem.mounts]]` entry.
fn append_configured_mounts(
    spec: &SandboxSpec,
    guest_home: &Path,
    guest_workspace: &Path,
    pre_args: &mut Vec<String>,
) -> Result<()> {
    let mounts = spec.resolve_mounts(guest_home)?;
    crate::sandbox::reject_shadowed_guest_path(&mounts, guest_workspace, "the sandbox workspace")?;
    for m in &mounts {
        let flag = match m.mode {
            MountMode::Ro => "--ro-bind",
            MountMode::Rw => "--bind",
        };
        pre_args.extend([
            flag.into(),
            m.host_path.to_string_lossy().into_owned(),
            m.guest_path.to_string_lossy().into_owned(),
        ]);
    }
    Ok(())
}

/// Builds the complete `bwrap` launch plan for Linux proxy/loopback namespace isolation.
pub fn build_bwrap_plan(spec: &SandboxSpec, self_exe: &Path) -> Result<BwrapLaunchPlan> {
    let mut pre_args: Vec<String> = Vec::new();
    let mut ro_bind_data: Vec<(String, String)> = Vec::new();
    let mut post_args: Vec<String> = Vec::new();

    let guest = resolve_guest_paths(spec);
    let remap_toolchains = spec.config.privacy.enabled && spec.config.privacy.virtual_workspace;
    let mut resolved_toolchains = spec.resolve_toolchain_mounts(remap_toolchains);
    // The sandbox PATH mirrors the host `$PATH`: entries under the host home / runtime dir that no
    // toolchain covers get their own read-only mount here.
    let host_path = spec.resolve_host_path(
        &resolved_toolchains,
        &guest.home,
        &linux_visible_roots(spec),
        remap_toolchains,
    );
    resolved_toolchains.extend(host_path.mounts.iter().cloned());

    // 1. Namespace isolation (PID / IPC / UTS / Mount / User + Network)
    pre_args.push("--unshare-all".into());
    if spec.allow_host_loopback_login {
        // Only for `sandbox-claude login --browser-callback` so host browser can hit localhost callback
        pre_args.push("--share-net".into());
    }
    push_identity_namespace_args(&mut pre_args, spec, None);
    pre_args.push("--die-with-parent".into());
    pre_args.push("--clearenv".into());

    // 2. Read-only host OS system paths (omit `/opt` when masking OS identity so host desktop apps stay hidden)
    let use_whitelisted_etc =
        spec.config.privacy.enabled && spec.config.privacy.mask_os_identity;
    let sys_dirs: &[&str] = if use_whitelisted_etc {
        &["/usr", "/bin", "/sbin", "/lib", "/lib64"]
    } else {
        &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt"]
    };
    for sys_dir in sys_dirs {
        if Path::new(sys_dir).exists() {
            pre_args.extend(["--ro-bind".into(), (*sys_dir).into(), (*sys_dir).into()]);
        }
    }

    if use_whitelisted_etc {
        let host_resolv = std::fs::read_to_string("/etc/resolv.conf").ok();
        mount_whitelisted_etc(spec, host_resolv, &mut pre_args, &mut ro_bind_data);
    } else if Path::new("/etc").exists() {
        pre_args.extend(["--ro-bind".into(), "/etc".into(), "/etc".into()]);
    }

    // 3. Minimal virtual filesystems
    pre_args.extend(["--proc".into(), "/proc".into()]);
    pre_args.extend(["--dev".into(), "/dev".into()]);
    pre_args.extend(["--tmpfs".into(), "/tmp".into()]);
    pre_args.extend(["--tmpfs".into(), "/run".into()]);

    // 4. Completely hide host /home (blocks ~/.ssh, ~/.aws, ~/.claude, other repos)
    pre_args.extend(["--tmpfs".into(), "/home".into()]);

    // 5. Bind isolated sandbox home (shared pool OR per-sandbox isolated home)
    let sandbox_home_str = spec.paths.sandbox_home.to_string_lossy().into_owned();
    let guest_home_str = guest.home.to_string_lossy().into_owned();
    pre_args.extend(["--bind".into(), sandbox_home_str, guest_home_str]);

    // 6. Bind-mount read-only user toolchains (remapped under /var/local/toolchains when virtual_workspace is on)
    for tc in &resolved_toolchains {
        pre_args.extend([
            "--ro-bind".into(),
            tc.host_path.to_string_lossy().into_owned(),
            tc.guest_path.to_string_lossy().into_owned(),
        ]);
    }

    // Extra user-configured read-only binds
    for extra in &spec.config.filesystem.extra_ro_binds {
        let expanded = expand_tilde(extra, &spec.host_home);
        if expanded.exists() {
            let s = expanded.to_string_lossy().into_owned();
            pre_args.extend(["--ro-bind".into(), s.clone(), s]);
        }
    }

    // 7. Mount current workspace read-write (at neutral `/workspace/<name>` or host path)
    let host_ws_str = spec.workspace.to_string_lossy().into_owned();
    let guest_ws_str = guest.workspace.to_string_lossy().into_owned();
    pre_args.extend(["--bind".into(), host_ws_str, guest_ws_str.clone()]);

    // 7b. User-configured directory mounts (`[[filesystem.mounts]]`), after the sandbox home and
    // workspace so they can expose host paths inside either, but before the protective masks below.
    append_configured_mounts(spec, &guest.home, &guest.workspace, &mut pre_args)?;

    // 8. Protect `.git/hooks` against sandbox-to-host escape via malicious Git hooks
    if spec.config.filesystem.protect_git_hooks {
        let host_hooks = spec.workspace.join(".git").join("hooks");
        if host_hooks.exists() {
            let guest_hooks = guest.workspace.join(".git").join("hooks");
            pre_args.extend([
                "--ro-bind".into(),
                host_hooks.to_string_lossy().into_owned(),
                guest_hooks.to_string_lossy().into_owned(),
            ]);
        }
    }

    // 9. Mask any configured denied paths inside workspace
    for rel in &spec.config.filesystem.deny_workspace_paths {
        let host_full = spec.workspace.join(rel);
        let guest_full = guest.workspace.join(rel);
        if host_full.is_file() {
            ro_bind_data.push((guest_full.to_string_lossy().into_owned(), String::new()));
        } else if host_full.is_dir() {
            pre_args.extend(["--tmpfs".into(), guest_full.to_string_lossy().into_owned()]);
        }
    }

    // 10. Mount self binary (for built-in TCP->Unix relay) and resolved Claude binary
    pre_args.extend([
        "--ro-bind".into(),
        self_exe.to_string_lossy().into_owned(),
        guest.gate_bin.into(),
    ]);

    let (guest_target, target_args): (PathBuf, Vec<String>) = match &spec.target {
        SandboxTarget::Claude { resolved, args: cargs } => {
            for dir in &resolved.extra_ro_dirs {
                let d = dir.to_string_lossy().into_owned();
                pre_args.extend(["--ro-bind".into(), d.clone(), d]);
            }
            pre_args.extend([
                "--ro-bind".into(),
                resolved.real_path.to_string_lossy().into_owned(),
                guest.claude_bin.into(),
            ]);
            // `claude` starts through the session's system shell (as a login shell) instead of
            // being exec'd directly, so the user's shell profile is loaded first.
            let argv =
                crate::sandbox::login_shell_claude_argv(&guest.shell, guest.claude_bin, cargs);
            (PathBuf::from(&argv[0]), argv[1..].to_vec())
        }
        SandboxTarget::Shell { args: sargs } => (PathBuf::from(&guest.shell), sargs.clone()),
    };

    // 11. Bind host Gate Unix socket into sandbox
    let has_sock = if let Some(sock) = &spec.proxy_unix_sock {
        pre_args.extend([
            "--bind".into(),
            sock.to_string_lossy().into_owned(),
            guest.proxy_sock.into(),
        ]);
        true
    } else {
        false
    };

    // The shell this session presents: `sc shell` runs it directly and a Claude Code session
    // starts `claude` through it, both advertising it through `$SHELL` and the spoofed
    // `/etc/passwd`.
    let session_shell = guest.shell.clone();

    // 12. Device fingerprint masking & synthetic OS/hardware injection
    append_privacy_mounts(
        spec,
        &session_shell,
        use_whitelisted_etc,
        &mut pre_args,
        &mut ro_bind_data,
    );
    if !use_whitelisted_etc {
        append_timezone_mounts(spec, &mut pre_args, &mut ro_bind_data);
    }

    // 13. Sanitized environment variables
    let mut envs = spec.build_sanitized_env(
        &guest.home,
        &guest.user,
        &session_shell,
        &resolved_toolchains,
        true,
    );
    envs.insert("PATH".to_string(), host_path.entries.join(":"));
    for (k, v) in envs {
        pre_args.extend(["--setenv".into(), k, v]);
    }

    pre_args.extend(["--chdir".into(), guest_ws_str]);

    // 14. Launch via built-in `__sandbox-exec` wrapper (runs local loopback->Unix relay, zero socat!)
    post_args.push("--".into());
    post_args.push(guest.gate_bin.into());
    post_args.push("__sandbox-exec".into());
    if has_sock {
        post_args.push("--sock".into());
        post_args.push(guest.proxy_sock.into());
    }
    if let Some(tok) = &spec.proxy_token {
        post_args.push("--proxy-token".into());
        post_args.push(tok.clone());
    }
    post_args.push("--target".into());
    post_args.push(guest_target.to_string_lossy().into_owned());
    if !target_args.is_empty() {
        post_args.push("--".into());
        post_args.extend(target_args);
    }

    Ok(BwrapLaunchPlan {
        pre_args,
        ro_bind_data,
        post_args,
    })
}

/// Builds `bwrap` launch plan for Linux rootless TUN mode:
/// - Inherits the isolated `tun0` netns via `--share-net`
/// - Drops to non-root UID/GID (virtual 1000 when privacy is enabled) and drops ALL capabilities (`--cap-drop ALL`)
/// - Overrides `/etc/resolv.conf` with sandbox Fake-DNS (`10.200.0.1`)
/// - Injects synthetic device identity & hardware proc overrides via `--ro-bind-data`
/// - Runs target command directly with transparent L3 `tun0` networking (no HTTP_PROXY needed).
pub fn build_bwrap_plan_for_tun(
    spec: &SandboxSpec,
    resolv_conf_path: &Path,
    real_uid: u32,
    real_gid: u32,
) -> Result<BwrapLaunchPlan> {
    let mut pre_args: Vec<String> = Vec::new();
    let mut ro_bind_data: Vec<(String, String)> = Vec::new();
    let mut post_args: Vec<String> = Vec::new();

    let guest = resolve_guest_paths(spec);
    let remap_toolchains = spec.config.privacy.enabled && spec.config.privacy.virtual_workspace;
    let mut resolved_toolchains = spec.resolve_toolchain_mounts(remap_toolchains);
    // The sandbox PATH mirrors the host `$PATH`: entries under the host home / runtime dir that no
    // toolchain covers get their own read-only mount here.
    let host_path = spec.resolve_host_path(
        &resolved_toolchains,
        &guest.home,
        &linux_visible_roots(spec),
        remap_toolchains,
    );
    resolved_toolchains.extend(host_path.mounts.iter().cloned());

    // 1. Isolate mount/PID/IPC/UTS/user while sharing our private tun0 netns; drop all caps & run non-root
    pre_args.push("--unshare-all".into());
    pre_args.push("--share-net".into());
    push_identity_namespace_args(&mut pre_args, spec, Some((real_uid, real_gid)));
    pre_args.extend(["--cap-drop".into(), "ALL".into()]);
    pre_args.push("--die-with-parent".into());
    pre_args.push("--clearenv".into());

    // 2. Read-only host OS system paths (omit `/opt` when masking OS identity so host desktop apps stay hidden)
    let use_whitelisted_etc =
        spec.config.privacy.enabled && spec.config.privacy.mask_os_identity;
    let sys_dirs: &[&str] = if use_whitelisted_etc {
        &["/usr", "/bin", "/sbin", "/lib", "/lib64"]
    } else {
        &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt"]
    };
    for sys_dir in sys_dirs {
        if Path::new(sys_dir).exists() {
            pre_args.extend(["--ro-bind".into(), (*sys_dir).into(), (*sys_dir).into()]);
        }
    }

    if use_whitelisted_etc {
        let tun_resolv = format!("nameserver {}\n", spec.config.network.tun.gateway);
        mount_whitelisted_etc(spec, Some(tun_resolv), &mut pre_args, &mut ro_bind_data);
    } else if Path::new("/etc").exists() {
        pre_args.extend(["--ro-bind".into(), "/etc".into(), "/etc".into()]);
    }

    // 3. Minimal virtual filesystems
    pre_args.extend(["--proc".into(), "/proc".into()]);
    pre_args.extend(["--dev".into(), "/dev".into()]);
    pre_args.extend(["--tmpfs".into(), "/tmp".into()]);
    pre_args.extend(["--tmpfs".into(), "/run".into()]);

    // Override /etc/resolv.conf when mounting whole host `/etc` (whitelisted `/etc` already injects it in memory)
    if !use_whitelisted_etc {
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
                    pre_args.extend([
                        "--ro-bind".into(),
                        resolv_str.clone(),
                        resolved_target.to_string_lossy().into_owned(),
                    ]);
                }
            } else {
                pre_args.extend([
                    "--ro-bind".into(),
                    resolv_str.clone(),
                    "/etc/resolv.conf".into(),
                ]);
            }
        } else {
            pre_args.extend(["--ro-bind".into(), resolv_str, "/etc/resolv.conf".into()]);
        }
    }

    // 4. Completely hide host /home
    pre_args.extend(["--tmpfs".into(), "/home".into()]);

    // 5. Bind isolated sandbox home
    let sandbox_home_str = spec.paths.sandbox_home.to_string_lossy().into_owned();
    let guest_home_str = guest.home.to_string_lossy().into_owned();
    pre_args.extend(["--bind".into(), sandbox_home_str, guest_home_str]);

    // 6. Read-only user toolchains & extra binds
    for tc in &resolved_toolchains {
        pre_args.extend([
            "--ro-bind".into(),
            tc.host_path.to_string_lossy().into_owned(),
            tc.guest_path.to_string_lossy().into_owned(),
        ]);
    }
    for extra in &spec.config.filesystem.extra_ro_binds {
        let expanded = expand_tilde(extra, &spec.host_home);
        if expanded.exists() {
            let s = expanded.to_string_lossy().into_owned();
            pre_args.extend(["--ro-bind".into(), s.clone(), s]);
        }
    }

    // 7. Mount current workspace read-write (at neutral `/workspace/<name>` or host path)
    let host_ws_str = spec.workspace.to_string_lossy().into_owned();
    let guest_ws_str = guest.workspace.to_string_lossy().into_owned();
    pre_args.extend(["--bind".into(), host_ws_str, guest_ws_str.clone()]);

    // 7b. User-configured directory mounts (`[[filesystem.mounts]]`)
    append_configured_mounts(spec, &guest.home, &guest.workspace, &mut pre_args)?;

    // 8. Protect `.git/hooks`
    if spec.config.filesystem.protect_git_hooks {
        let host_hooks = spec.workspace.join(".git").join("hooks");
        if host_hooks.exists() {
            let guest_hooks = guest.workspace.join(".git").join("hooks");
            pre_args.extend([
                "--ro-bind".into(),
                host_hooks.to_string_lossy().into_owned(),
                guest_hooks.to_string_lossy().into_owned(),
            ]);
        }
    }

    // 9. Mask configured denied workspace paths
    for rel in &spec.config.filesystem.deny_workspace_paths {
        let host_full = spec.workspace.join(rel);
        let guest_full = guest.workspace.join(rel);
        if host_full.is_file() {
            ro_bind_data.push((guest_full.to_string_lossy().into_owned(), String::new()));
        } else if host_full.is_dir() {
            pre_args.extend(["--tmpfs".into(), guest_full.to_string_lossy().into_owned()]);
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
                pre_args.extend(["--ro-bind".into(), d.clone(), d]);
            }
            pre_args.extend([
                "--ro-bind".into(),
                resolved.real_path.to_string_lossy().into_owned(),
                guest.claude_bin.into(),
            ]);
            // `claude` starts through the session's system shell (as a login shell) instead of
            // being exec'd directly, so the user's shell profile is loaded first.
            let argv =
                crate::sandbox::login_shell_claude_argv(&guest.shell, guest.claude_bin, cargs);
            (PathBuf::from(&argv[0]), argv[1..].to_vec())
        }
        SandboxTarget::Shell { args: sargs } => (PathBuf::from(&guest.shell), sargs.clone()),
    };

    // The shell this session presents: `sc shell` runs it directly and a Claude Code session
    // starts `claude` through it, both advertising it through `$SHELL` and the spoofed
    // `/etc/passwd`.
    let session_shell = guest.shell.clone();

    // 11. Device fingerprint masking & synthetic OS/hardware injection
    append_privacy_mounts(
        spec,
        &session_shell,
        use_whitelisted_etc,
        &mut pre_args,
        &mut ro_bind_data,
    );
    if !use_whitelisted_etc {
        append_timezone_mounts(spec, &mut pre_args, &mut ro_bind_data);
    }

    // 12. Sanitized environment variables (NO HTTP_PROXY needed: tun0 captures all TCP/DNS at L3!)
    let mut envs = spec.build_sanitized_env(
        &guest.home,
        &guest.user,
        &session_shell,
        &resolved_toolchains,
        true,
    );
    envs.insert("PATH".to_string(), host_path.entries.join(":"));
    if !(spec.config.privacy.enabled && spec.config.privacy.hide_sandbox_markers) {
        envs.insert("SANDBOX_CLAUDE_NET_STACK".to_string(), "tun".to_string());
    }
    for (k, v) in envs {
        pre_args.extend(["--setenv".into(), k, v]);
    }

    pre_args.extend(["--chdir".into(), guest_ws_str]);

    post_args.push("--".into());
    post_args.push(guest_target.to_string_lossy().into_owned());
    post_args.extend(target_args);

    Ok(BwrapLaunchPlan {
        pre_args,
        ro_bind_data,
        post_args,
    })
}

/// Creates a readable, seeked-to-0 in-memory file descriptor (`memfd_create` with `pipe2` fallback)
/// tagged with `CLOEXEC` in the parent process so concurrent threads never leak it.
#[cfg(target_os = "linux")]
fn create_readable_data_fd(data: &[u8]) -> Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};

    let name = CString::new("sc-bind-data").unwrap();
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            libc::MFD_CLOEXEC as libc::c_uint,
        ) as libc::c_int
    };
    if fd >= 0 {
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        write_all_fd(fd, data).context("failed to write memfd bind data")?;
        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to seek memfd bind data to 0");
        }
        return Ok(owned);
    }

    // Fallback for kernels without memfd_create: pipe2(O_CLOEXEC) for small payloads
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error()).context("pipe2 fallback failed");
    }
    let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    write_all_fd(fds[1], data).context("failed to write pipe bind data")?;
    drop(write_end);
    Ok(read_end)
}

#[cfg(target_os = "linux")]
fn write_all_fd(fd: std::os::fd::RawFd, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// Spawns `bwrap` from a `BwrapLaunchPlan`, materializing `ro_bind_data` entries as in-memory
/// file descriptors passed via `--perms 0444 --ro-bind-data <fd> <dest>` and optionally entering
/// a shared TUN holder's `userns + netns` via `setns()` inside `pre_exec`.
#[cfg(target_os = "linux")]
pub fn spawn_bwrap_plan(
    plan: &BwrapLaunchPlan,
    shared_tun_holder_pid: Option<u32>,
) -> Result<tokio::process::Child> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};

    let mut owned_fds: Vec<OwnedFd> = Vec::with_capacity(plan.ro_bind_data.len());
    let mut raw_fds: Vec<RawFd> = Vec::with_capacity(plan.ro_bind_data.len());

    let mut argv = Vec::with_capacity(
        plan.pre_args.len() + plan.ro_bind_data.len() * 5 + plan.post_args.len(),
    );
    argv.extend(plan.pre_args.iter().cloned());

    for (dest, content) in &plan.ro_bind_data {
        let fd = create_readable_data_fd(content.as_bytes())
            .with_context(|| format!("failed to prepare in-memory bind data for {}", dest))?;
        let raw = fd.as_raw_fd();
        argv.extend([
            "--perms".into(),
            "0444".into(),
            "--ro-bind-data".into(),
            raw.to_string(),
            dest.clone(),
        ]);
        raw_fds.push(raw);
        owned_fds.push(fd);
    }

    // Pass all bwrap mount/env options via `--args <fd>` (NUL-delimited memfd) so `/proc/1/cmdline`
    // inside the sandbox never leaks host mount paths, usernames, or spoofed mount options!
    // `bwrap` expects `[--] COMMAND [ARGS...]` (`post_args`) directly on argv after `--args <fd>`.
    let mut args_blob = Vec::new();
    for arg in &argv {
        args_blob.extend_from_slice(arg.as_bytes());
        args_blob.push(0);
    }
    let args_fd = create_readable_data_fd(&args_blob)
        .context("failed to prepare in-memory bwrap --args buffer")?;
    let args_raw_fd = args_fd.as_raw_fd();
    raw_fds.push(args_raw_fd);
    owned_fds.push(args_fd);

    let ns_paths = match shared_tun_holder_pid {
        Some(pid) => Some((
            CString::new(format!("/proc/{}/ns/user", pid))?,
            CString::new(format!("/proc/{}/ns/net", pid))?,
        )),
        None => None,
    };

    let mut cmd = tokio::process::Command::new("bwrap");
    cmd.arg("--args")
        .arg(args_raw_fd.to_string())
        .args(&plan.post_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // SAFETY: Runs after `fork()` in a single-threaded child process.
    // All vectors and CStrings are pre-allocated; only async-signal-safe syscalls
    // (`fcntl`, `open`, `setns`, `close`) are invoked here.
    if !raw_fds.is_empty() || ns_paths.is_some() {
        unsafe {
            cmd.pre_exec(move || {
                for &fd in &raw_fds {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if let Some((ref user_ns, ref net_ns)) = ns_paths {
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
                }
                Ok(())
            });
        }
    }

    let child = cmd.spawn().with_context(|| match shared_tun_holder_pid {
        Some(pid) => format!(
            "failed to launch `bwrap` inside shared TUN netns (holder PID {})",
            pid
        ),
        None => "failed to launch `bwrap` (install bubblewrap package on Linux)".to_string(),
    })?;

    // Parent closes its memfd handles now that child has inherited them.
    drop(owned_fds);
    Ok(child)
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

    let plan = build_bwrap_plan(spec, &self_exe)?;
    let mut child = spawn_bwrap_plan(&plan, None)?;
    let status = child.wait().await?;
    Ok(status.code().unwrap_or(1))
}

/// Joins the shared persistent `__tun-holder`'s `userns + netns` via `setns()` in `pre_exec`,
/// then launches `bwrap --unshare-all --share-net --uid <uid> --gid <gid> --cap-drop ALL`.
/// All sandboxes thus share ONE single `tun0` egress while keeping isolated PID/Mount/IPC/UTS namespaces.
#[cfg(target_os = "linux")]
async fn run_bwrap_joining_shared_tun(spec: &SandboxSpec, holder_pid: u32) -> Result<i32> {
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

    let plan = build_bwrap_plan_for_tun(spec, &resolv_path, real_uid, real_gid)?;
    let mut child = spawn_bwrap_plan(&plan, Some(holder_pid))?;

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

    let plan = build_bwrap_plan_for_tun(spec, &resolv_path, real_uid, real_gid)?;
    let args_file = spec.paths.run_dir.join(format!("bwrap-args-{}.json", pid));
    std::fs::write(&args_file, serde_json::to_string(&plan)?)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claude_bin::ToolchainMount;
    use crate::config::Config;
    use crate::device_identity::DeviceProfile;
    use crate::paths::GatePaths;

    fn sample_spec(privacy_enabled: bool) -> SandboxSpec {
        let mut cfg = Config::default();
        cfg.privacy.enabled = privacy_enabled;
        // Keep plans deterministic: individual tests opt into `[[filesystem.mounts]]` explicitly,
        // and pin the sandbox language/timezone instead of inheriting the test machine's.
        cfg.filesystem.mounts.clear();
        cfg.sandbox.locale = Some("C.UTF-8".into());
        cfg.sandbox.timezone = Some("UTC".into());
        let profile = if privacy_enabled {
            Some(DeviceProfile {
                version: 1,
                hostname: "devbox-a1b2".into(),
                username: "alex".into(),
                uid: 1000,
                gid: 1000,
                machine_id: "0123456789abcdef0123456789abcdef".into(),
                boot_id: "11111111-2222-4333-8444-555555555555".into(),
                root_fs_uuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
                hardware_uuid: "99999999-8888-4777-8666-555555555555".into(),
                mac_address: "52:54:00:11:22:33".into(),
                cpu_model: "ARM Neoverse-N1".into(),
                cpu_cores: 8,
                mem_total_kb: 32_458_624,
                uptime_base_sec: 12_345,
                kernel_cmdline: "BOOT_IMAGE=/boot/vmlinuz-6.8.0-49-generic root=UUID=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee ro quiet".into(),
                proc_version: "Linux version 6.8.0-49-generic".into(),
            })
        } else {
            None
        };

        SandboxSpec {
            workspace: PathBuf::from("/home/realuser/projects/my-app"),
            host_home: PathBuf::from("/home/realuser"),
            paths: GatePaths {
                data_root: PathBuf::from("/home/realuser/.local/share/sandbox-claude"),
                sandbox_home: PathBuf::from(
                    "/home/realuser/.local/share/sandbox-claude/pools/default/home",
                ),
                claude_config_dir: PathBuf::from(
                    "/home/realuser/.local/share/sandbox-claude/pools/default/home/.claude",
                ),
                run_dir: PathBuf::from("/home/realuser/.local/share/sandbox-claude/run"),
                logs_dir: PathBuf::from("/home/realuser/.local/share/sandbox-claude/logs"),
                shared_claude: true,
                scope_label: "shared:default".into(),
            },
            target: SandboxTarget::Shell { args: vec![] },
            config: cfg,
            proxy_unix_sock: Some(PathBuf::from("/tmp/gate.sock")),
            proxy_tcp_port: None,
            proxy_token: Some("tok".into()),
            shared_tun_holder_pid: None,
            shared_resolv_conf: None,
            allow_host_loopback_login: false,
            toolchains: vec![
                ToolchainMount {
                    host_path: PathBuf::from("/home/realuser/.cargo/bin"),
                    add_to_path: true,
                },
                ToolchainMount {
                    host_path: PathBuf::from("/home/realuser/.rustup"),
                    add_to_path: false,
                },
            ],
            device_profile: profile,
        }
    }

    #[test]
    fn tun_plan_with_privacy_spoofs_identity_workspace_and_hides_markers() {
        let spec = sample_spec(true);
        let plan = build_bwrap_plan_for_tun(&spec, Path::new("/tmp/resolv.conf"), 1001, 1001)
            .unwrap();

        // Virtual UID/GID 1000 and spoofed UTS hostname
        assert!(plan.pre_args.windows(2).any(|w| w == ["--uid", "1000"]));
        assert!(plan.pre_args.windows(2).any(|w| w == ["--gid", "1000"]));
        assert!(plan
            .pre_args
            .windows(2)
            .any(|w| w == ["--hostname", "devbox-a1b2"]));

        // Guest home & virtual workspace & remapped toolchains hide `realuser`
        assert!(plan.pre_args.windows(2).any(|w| w == ["--chdir", "/workspace/my-app"]));
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "HOME", "/home/alex"]
        }));
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "USER", "alex"]
        }));
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "TZ", "UTC"]
        }));
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "LANG", "C.UTF-8"]
        }));
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "RUSTUP_HOME", "/var/local/toolchains/rustup"]
        }));
        let path_val = plan
            .pre_args
            .windows(3)
            .find(|w| w[0] == "--setenv" && w[1] == "PATH")
            .map(|w| w[2].as_str())
            .unwrap();
        assert!(!path_val.contains("realuser"), "PATH leaked realuser: {}", path_val);
        assert!(path_val.contains("/var/local/toolchains/cargo/bin"));

        // Sandbox markers omitted
        assert!(!plan.pre_args.iter().any(|a| a.starts_with("SANDBOX_CLAUDE_")));

        // In-memory ro_bind_data contains dbus machine-id and (on Linux) /etc & /proc overrides
        assert!(plan
            .ro_bind_data
            .iter()
            .any(|(d, c)| d == "/var/lib/dbus/machine-id"
                && c.trim() == "0123456789abcdef0123456789abcdef"));

        if Path::new("/etc/machine-id").exists() {
            assert!(plan
                .ro_bind_data
                .iter()
                .any(|(d, c)| d == "/etc/machine-id"
                    && c.trim() == "0123456789abcdef0123456789abcdef"));
        }
        if Path::new("/proc/sys/kernel/random/boot_id").exists() {
            assert!(plan
                .ro_bind_data
                .iter()
                .any(|(d, c)| d == "/proc/sys/kernel/random/boot_id"
                    && c.trim() == "11111111-2222-4333-8444-555555555555"));
        }
        if Path::new("/proc/cpuinfo").exists() {
            assert!(plan.ro_bind_data.iter().any(|(d, _)| d == "/proc/cpuinfo"));
        }
        if Path::new("/proc/meminfo").exists() {
            assert!(plan.ro_bind_data.iter().any(|(d, _)| d == "/proc/meminfo"));
        }
    }

    #[test]
    fn tun_plan_with_privacy_disabled_preserves_legacy_behavior() {
        let spec = sample_spec(false);
        let plan = build_bwrap_plan_for_tun(&spec, Path::new("/tmp/resolv.conf"), 1001, 1001)
            .unwrap();

        assert!(plan.pre_args.windows(2).any(|w| w == ["--uid", "1001"]));
        assert!(!plan.pre_args.iter().any(|a| a == "--hostname"));
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "SANDBOX_CLAUDE_ACTIVE", "1"]
        }));
        assert!(plan.pre_args.windows(2).any(|w| {
            w == ["--chdir", "/home/realuser/projects/my-app"]
        }));
        // No OS/hardware identity spoofing is injected ...
        assert!(
            !plan.ro_bind_data.iter().any(|(dest, _)| dest.starts_with("/proc/")
                || dest == "/etc/machine-id"
                || dest == "/etc/passwd"
                || dest == "/var/lib/dbus/machine-id"),
            "unexpected identity overrides: {:?}",
            plan.ro_bind_data
        );
        // ... but language & timezone are sandbox settings, not privacy features
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "TZ", "UTC"]
        }));
        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "LANG", "C.UTF-8"]
        }));
    }

    #[test]
    fn tun_plan_applies_custom_sandbox_locale_and_timezone() {
        let mut spec = sample_spec(false);
        spec.config.sandbox.locale = Some("zh-CN".into());
        spec.config.sandbox.timezone = Some("Asia/Shanghai".into());

        let plan = build_bwrap_plan_for_tun(&spec, Path::new("/tmp/resolv.conf"), 1001, 1001)
            .unwrap();

        assert!(plan.pre_args.windows(3).any(|w| {
            w == ["--setenv", "TZ", "Asia/Shanghai"]
        }));
        for key in ["LANG", "LC_ALL", "LC_CTYPE"] {
            assert!(
                plan.pre_args
                    .windows(3)
                    .any(|w| w == ["--setenv", key, "zh_CN.UTF-8"]),
                "missing {key}"
            );
        }

        // `/etc/localtime` is rebound to the requested zone whenever the host ships it
        if let Some(zone) = crate::sandbox::host_zoneinfo_file("Asia/Shanghai") {
            let zone = zone.to_string_lossy().into_owned();
            assert!(
                plan.pre_args
                    .windows(3)
                    .any(|w| w[0] == "--ro-bind" && w[1] == zone),
                "zoneinfo file {zone} not bound; args: {:?}",
                plan.pre_args
            );
        }
        // `/etc/timezone` carries the zone name when the host has such a file
        if Path::new("/etc/timezone").exists() {
            assert!(
                plan.ro_bind_data
                    .iter()
                    .any(|(dest, content)| dest.ends_with("/etc/timezone")
                        && content.trim() == "Asia/Shanghai"),
                "ro_bind_data: {:?}",
                plan.ro_bind_data
            );
        }
    }

    #[test]
    fn tun_plan_inherits_host_locale_and_timezone_when_unset() {
        let mut spec = sample_spec(true);
        spec.config.sandbox.locale = None;
        spec.config.sandbox.timezone = None;

        let plan = build_bwrap_plan_for_tun(&spec, Path::new("/tmp/resolv.conf"), 1001, 1001)
            .unwrap();

        // Nothing is forced: every locale/timezone var is only present when the host exports it,
        // and then with the host's own value.
        for key in ["TZ", "LANG", "LC_ALL", "LC_CTYPE"] {
            let injected = plan
                .pre_args
                .windows(3)
                .find(|w| w[0] == "--setenv" && w[1] == key)
                .map(|w| w[2].clone());
            assert_eq!(injected, std::env::var(key).ok(), "{key}");
        }
        // No synthetic `/etc/timezone` content is injected, and `/etc/localtime` may only mirror
        // the host's own zone (canonicalized), never a zone chosen by the sandbox.
        assert!(
            !plan
                .ro_bind_data
                .iter()
                .any(|(dest, _)| dest.ends_with("/etc/timezone")),
            "unexpected /etc/timezone override in {:?}",
            plan.ro_bind_data
        );
        if let Ok(host_localtime) = std::fs::canonicalize("/etc/localtime") {
            let host_localtime = host_localtime.to_string_lossy().into_owned();
            for w in plan
                .pre_args
                .windows(3)
                .filter(|w| w[0] == "--ro-bind" && w[2].ends_with("/etc/localtime"))
            {
                assert_eq!(
                    w[1], host_localtime,
                    "/etc/localtime must mirror the host zone when nothing is configured"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_bwrap_exec_applies_all_privacy_overrides() {
        if crate::claude_bin::which_in_path("bwrap").is_none() {
            return;
        }
        let tmp_root = std::env::temp_dir().join(format!(
            "sandbox-claude-live-privacy-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_root);
        let ws = tmp_root.join("my-secret-repo");
        let sandbox_home = tmp_root.join("pools/default/home");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(sandbox_home.join(".claude")).unwrap();
        std::fs::write(ws.join(".env"), "TOP_SECRET=123\n").unwrap();

        let mut cfg = Config::default();
        cfg.filesystem.deny_workspace_paths = vec![".env".into()];
        // This test targets privacy masking only; don't mount the real host ~/.config
        cfg.filesystem.mounts.clear();
        // Pin language/timezone so the assertions do not depend on the test machine's environment
        cfg.sandbox.locale = Some("C.UTF-8".into());
        cfg.sandbox.timezone = Some("UTC".into());
        let profile = crate::device_identity::load_or_create_profile(&sandbox_home).unwrap();

        let mut spec = SandboxSpec::build(
            ws.clone(),
            GatePaths {
                data_root: tmp_root.clone(),
                sandbox_home: sandbox_home.clone(),
                claude_config_dir: sandbox_home.join(".claude"),
                run_dir: tmp_root.join("run"),
                logs_dir: tmp_root.join("logs"),
                shared_claude: true,
                scope_label: "shared:default".into(),
            },
            SandboxTarget::Shell {
                args: vec![
                    "-c".into(),
                    "printf 'HOST=%s\\nUID=%s\\nUSER=%s\\nPWD=%s\\nHOME=%s\\nMID=%s\\nDMID=%s\\nBOOT=%s\\nENV_SC=%s\\nTZ=%s\\nLANG=%s\\nPASSWDBAK=%s\\nOPT=%s\\nPID1LEAK=%s\\nENVFILE=%s\\nCPU=%s\\nMEM=%s\\n' \
                     \"$(uname -n)\" \"$(id -u)\" \"$(id -un)\" \"$PWD\" \"$HOME\" \
                     \"$(cat /etc/machine-id)\" \"$(cat /var/lib/dbus/machine-id)\" \
                     \"$(cat /proc/sys/kernel/random/boot_id)\" \
                     \"$(env | grep -c '^SANDBOX_CLAUDE_' || true)\" \
                     \"$(date +%Z)\" \"$LANG\" \
                     \"$(test -e /etc/passwd- && echo yes || echo no)\" \
                     \"$(test -e /opt && echo yes || echo no)\" \
                     \"$(tr '\\0' ' ' < /proc/1/cmdline | grep -c '[p]ools/default' || true)\" \
                     \"$(wc -c < .env)\" \
                     \"$(grep -c '^processor' /proc/cpuinfo)\" \
                     \"$(awk '/^MemTotal:/{print $2}' /proc/meminfo)\""
                        .into(),
                ],
            },
            cfg,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        spec.device_profile = Some(profile.clone());

        let resolv = tmp_root.join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.200.0.1\n").unwrap();

        // Build TUN-style plan (direct shell execution without needing relay binary)
        let mut plan = build_bwrap_plan_for_tun(&spec, &resolv, 1001, 1001).unwrap();
        // Remove `--share-net` so this unit test runs in a self-contained unshared netns
        plan.pre_args.retain(|a| a != "--share-net");

        // Spawn bwrap via our real `spawn_bwrap_plan` and capture stdout
        let out_file = sandbox_home.join("probe.out");
        // Redirect inside the command itself (not with a POSIX `( ... )` subshell) so the test
        // also works when the guest shell is not a POSIX shell (e.g. fish).
        let redirect_cmd = format!("{} > ~/probe.out", plan.post_args.last().unwrap());
        *plan.post_args.last_mut().unwrap() = redirect_cmd;

        let mut child = spawn_bwrap_plan(&plan, None).unwrap();
        let status = child.wait().await.unwrap();
        assert!(status.success(), "bwrap exited with {:?}", status);

        let output = std::fs::read_to_string(&out_file).unwrap();
        assert!(output.contains(&format!("HOST={}\n", profile.hostname)), "output:\n{}", output);
        assert!(output.contains("UID=1000\n"), "output:\n{}", output);
        assert!(output.contains(&format!("USER={}\n", profile.username)), "output:\n{}", output);
        assert!(output.contains("PWD=/workspace/my-secret-repo\n"), "output:\n{}", output);
        assert!(output.contains(&format!("HOME=/home/{}\n", profile.username)), "output:\n{}", output);
        assert!(output.contains(&format!("MID={}\n", profile.machine_id)), "output:\n{}", output);
        assert!(output.contains(&format!("DMID={}\n", profile.machine_id)), "output:\n{}", output);
        assert!(output.contains(&format!("BOOT={}\n", profile.boot_id)), "output:\n{}", output);
        assert!(output.contains("ENV_SC=0\n"), "output:\n{}", output);
        assert!(output.contains("TZ=UTC\n"), "output:\n{}", output);
        assert!(output.contains("LANG=C.UTF-8\n"), "output:\n{}", output);
        assert!(output.contains("PASSWDBAK=no\n"), "output:\n{}", output);
        assert!(output.contains("OPT=no\n"), "output:\n{}", output);
        assert!(output.contains("PID1LEAK=0\n"), "output:\n{}", output);
        assert!(output.contains("ENVFILE=0\n"), "output:\n{}", output);
        assert!(output.contains(&format!("CPU={}\n", profile.cpu_cores)), "output:\n{}", output);
        assert!(output.contains(&format!("MEM={}\n", profile.mem_total_kb)), "output:\n{}", output);

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_bwrap_exec_applies_custom_sandbox_locale_and_timezone() {
        if crate::claude_bin::which_in_path("bwrap").is_none() {
            return;
        }
        // Needs the real zone file; skip on hosts without a zoneinfo database.
        if crate::sandbox::host_zoneinfo_file("Asia/Shanghai").is_none() {
            return;
        }
        let tmp_root = std::env::temp_dir().join(format!(
            "sandbox-claude-live-locale-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_root);
        let ws = tmp_root.join("locale-repo");
        let sandbox_home = tmp_root.join("pools/default/home");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(sandbox_home.join(".claude")).unwrap();

        let mut cfg = Config::default();
        // Don't mount the real host ~/.config
        cfg.filesystem.mounts.clear();
        cfg.sandbox.locale = Some("zh-CN".into());
        cfg.sandbox.timezone = Some("Asia/Shanghai".into());
        let profile = crate::device_identity::load_or_create_profile(&sandbox_home).unwrap();

        let mut spec = SandboxSpec::build(
            ws.clone(),
            GatePaths {
                data_root: tmp_root.clone(),
                sandbox_home: sandbox_home.clone(),
                claude_config_dir: sandbox_home.join(".claude"),
                run_dir: tmp_root.join("run"),
                logs_dir: tmp_root.join("logs"),
                shared_claude: true,
                scope_label: "shared:default".into(),
            },
            SandboxTarget::Shell {
                args: vec![
                    "-c".into(),
                    "printf 'TZ=%s\\nLANG=%s\\nLC_ALL=%s\\nLC_CTYPE=%s\\nZONE=%s\\nETCTZ=%s\\n' \
                     \"$TZ\" \"$LANG\" \"$LC_ALL\" \"$LC_CTYPE\" \
                     \"$(date +%Z)\" \"$(cat /etc/timezone 2>/dev/null)\""
                        .into(),
                ],
            },
            cfg,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        spec.device_profile = Some(profile);

        let resolv = tmp_root.join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.200.0.1\n").unwrap();

        let mut plan = build_bwrap_plan_for_tun(&spec, &resolv, 1001, 1001).unwrap();
        // Remove `--share-net` so this unit test runs in a self-contained unshared netns
        plan.pre_args.retain(|a| a != "--share-net");

        let out_file = sandbox_home.join("probe.out");
        let redirect_cmd = format!("{} > ~/probe.out", plan.post_args.last().unwrap());
        *plan.post_args.last_mut().unwrap() = redirect_cmd;

        let mut child = spawn_bwrap_plan(&plan, None).unwrap();
        let status = child.wait().await.unwrap();
        assert!(status.success(), "bwrap exited with {:?}", status);

        let output = std::fs::read_to_string(&out_file).unwrap();
        assert!(output.contains("TZ=Asia/Shanghai\n"), "output:\n{}", output);
        assert!(output.contains("LANG=zh_CN.UTF-8\n"), "output:\n{}", output);
        assert!(output.contains("LC_ALL=zh_CN.UTF-8\n"), "output:\n{}", output);
        assert!(output.contains("LC_CTYPE=zh_CN.UTF-8\n"), "output:\n{}", output);
        // `/etc/localtime` really points at the requested zone (China Standard Time)
        assert!(output.contains("ZONE=CST\n"), "output:\n{}", output);
        assert!(output.contains("ETCTZ=Asia/Shanghai\n"), "output:\n{}", output);

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn plan_path_entries_are_all_reachable_inside_the_sandbox() {
        let spec = sample_spec(false);
        let plan =
            build_bwrap_plan_for_tun(&spec, Path::new("/tmp/resolv.conf"), 1001, 1001).unwrap();

        let path = plan
            .pre_args
            .windows(3)
            .find(|w| w[0] == "--setenv" && w[1] == "PATH")
            .map(|w| w[2].clone())
            .expect("PATH is not set");
        let mut bind_dests: Vec<String> = Vec::new();
        let mut i = 0;
        while i + 2 < plan.pre_args.len() {
            if plan.pre_args[i] == "--ro-bind" || plan.pre_args[i] == "--bind" {
                bind_dests.push(plan.pre_args[i + 2].clone());
                i += 3;
            } else {
                i += 1;
            }
        }

        for entry in path.split(':') {
            // Writable sandbox-home bin dirs need no mount.
            if entry.starts_with("/home/sandbox/") {
                continue;
            }
            let bound = bind_dests
                .iter()
                .any(|d| entry == d || entry.starts_with(&format!("{d}/")));
            let system = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/opt"]
                .iter()
                .any(|root| entry.starts_with(root));
            assert!(
                bound || system,
                "PATH entry `{entry}` is not reachable inside the sandbox (PATH={path})"
            );
        }

        // The base system dirs and the sandbox-home bin dirs are always present.
        for must in ["/usr/bin", "/bin", "/home/sandbox/.local/bin"] {
            assert!(
                path.split(':').any(|e| e == must),
                "PATH is missing {must}: {path}"
            );
        }
    }

    #[test]
    fn plans_bind_configured_mounts_with_their_mode_under_the_guest_home() {
        let tmp_root = std::env::temp_dir().join(format!("sc-mount-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_root);
        let host_ro = tmp_root.join("host/ro-data");
        let host_rw = tmp_root.join("host/rw-data");
        std::fs::create_dir_all(&host_ro).unwrap();
        std::fs::create_dir_all(&host_rw).unwrap();

        let mut spec = sample_spec(true);
        spec.paths.sandbox_home = tmp_root.join("pool/home");
        spec.paths.data_root = tmp_root.join("data");
        spec.config.filesystem.mounts = vec![
            crate::config::MountConfig {
                enabled: true,
                host: host_ro.to_string_lossy().into_owned(),
                guest: "~/.config".into(),
                mode: crate::config::MountMode::Ro,
            },
            crate::config::MountConfig {
                enabled: true,
                host: host_rw.to_string_lossy().into_owned(),
                guest: "/mnt/shared".into(),
                mode: crate::config::MountMode::Rw,
            },
        ];

        let plan =
            build_bwrap_plan_for_tun(&spec, Path::new("/tmp/resolv.conf"), 1001, 1001).unwrap();
        assert!(
            plan.pre_args
                .windows(3)
                .any(|w| w == ["--ro-bind", host_ro.to_str().unwrap(), "/home/alex/.config"])
        );
        assert!(
            plan.pre_args
                .windows(3)
                .any(|w| w == ["--bind", host_rw.to_str().unwrap(), "/mnt/shared"])
        );
        // The sandbox home bind must precede any mount nested inside it
        let home_idx = plan
            .pre_args
            .iter()
            .position(|a| a == "/home/alex")
            .unwrap();
        let cfg_idx = plan
            .pre_args
            .iter()
            .position(|a| a == "/home/alex/.config")
            .unwrap();
        assert!(home_idx < cfg_idx);

        let proxy_plan = build_bwrap_plan(&spec, Path::new("/usr/bin/true")).unwrap();
        assert!(
            proxy_plan
                .pre_args
                .windows(3)
                .any(|w| w == ["--ro-bind", host_ro.to_str().unwrap(), "/home/alex/.config"])
        );
        assert!(
            proxy_plan
                .pre_args
                .windows(3)
                .any(|w| w == ["--bind", host_rw.to_str().unwrap(), "/mnt/shared"])
        );
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_bwrap_configured_mounts_honor_ro_and_rw_modes() {
        if crate::claude_bin::which_in_path("bwrap").is_none() {
            return;
        }
        let tmp_root = std::env::temp_dir().join(format!(
            "sandbox-claude-live-mount-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_root);
        let ws = tmp_root.join("ws");
        let sandbox_home = tmp_root.join("pools/default/home");
        let host_ro = tmp_root.join("host/ro-data");
        let host_rw = tmp_root.join("host/rw-data");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(sandbox_home.join(".claude")).unwrap();
        std::fs::create_dir_all(sandbox_home.join(".config")).unwrap();
        std::fs::create_dir_all(&host_ro).unwrap();
        std::fs::create_dir_all(&host_rw).unwrap();
        std::fs::write(host_ro.join("config"), "host-ro").unwrap();
        std::fs::write(host_rw.join("data"), "host-rw").unwrap();

        let mut spec = sample_spec(false);
        spec.workspace = ws.clone();
        spec.paths.sandbox_home = sandbox_home.clone();
        spec.paths.data_root = tmp_root.join("data");
        spec.toolchains.clear();
        spec.config.filesystem.mounts = vec![
            crate::config::MountConfig {
                enabled: true,
                host: host_ro.to_string_lossy().into_owned(),
                guest: "~/.config".into(),
                mode: crate::config::MountMode::Ro,
            },
            crate::config::MountConfig {
                enabled: true,
                host: host_rw.to_string_lossy().into_owned(),
                guest: "/mnt/shared".into(),
                mode: crate::config::MountMode::Rw,
            },
        ];
        spec.target = SandboxTarget::Shell {
            args: vec![
                "-c".into(),
                // POSIX-only script: pin the guest shell to /bin/sh (the host login shell may be fish)
                "cat $HOME/.config/config > $HOME/out.txt; \
                 if echo nope > $HOME/.config/config 2>/dev/null; then echo RO_WRITE=yes >> $HOME/out.txt; else echo RO_WRITE=no >> $HOME/out.txt; fi; \
                 cat /mnt/shared/data >> $HOME/out.txt; \
                 if echo sandbox > /mnt/shared/data; then echo RW_WRITE=yes >> $HOME/out.txt; else echo RW_WRITE=no >> $HOME/out.txt; fi"
                    .into(),
            ],
        };
        spec.config.sandbox.shell = "/bin/sh".into();

        let resolv = tmp_root.join("resolv.conf");
        std::fs::write(&resolv, "nameserver 10.200.0.1\n").unwrap();
        let mut plan = build_bwrap_plan_for_tun(&spec, &resolv, 1001, 1001).unwrap();
        plan.pre_args.retain(|a| a != "--share-net");
        // Use the real uid so the sandbox home stays writable in an unprivileged userns
        let uid = unsafe { libc::geteuid() }.to_string();
        let gid = unsafe { libc::getegid() }.to_string();
        for i in 0..plan.pre_args.len().saturating_sub(1) {
            if plan.pre_args[i] == "--uid" {
                plan.pre_args[i + 1] = uid.clone();
            } else if plan.pre_args[i] == "--gid" {
                plan.pre_args[i + 1] = gid.clone();
            }
        }

        let mut child = spawn_bwrap_plan(&plan, None).unwrap();
        assert!(child.wait().await.unwrap().success());
        let out = std::fs::read_to_string(sandbox_home.join("out.txt")).unwrap();
        assert!(out.contains("host-ro"), "out:\n{}", out);
        assert!(out.contains("RO_WRITE=no"), "out:\n{}", out);
        assert!(out.contains("host-rw"), "out:\n{}", out);
        assert!(out.contains("RW_WRITE=yes"), "out:\n{}", out);
        // Read-only mount never leaks sandbox writes back to the host
        assert_eq!(
            std::fs::read_to_string(host_ro.join("config")).unwrap(),
            "host-ro"
        );
        // Read-write mount writes straight through to the host
        assert_eq!(
            std::fs::read_to_string(host_rw.join("data"))
                .unwrap()
                .trim(),
            "sandbox"
        );
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn claude_sessions_start_through_the_system_login_shell() {
        let mut spec = sample_spec(true);
        // Pin the shell so the assertions do not depend on the test machine's login shell.
        spec.config.sandbox.shell = "/bin/sh".into();
        spec.target = SandboxTarget::Claude {
            resolved: crate::claude_bin::ResolvedClaude {
                original_path: PathBuf::from("/home/realuser/.local/bin/claude"),
                real_path: PathBuf::from("/home/realuser/.local/share/claude/versions/2.1.0"),
                extra_ro_dirs: vec![],
            },
            args: vec!["--resume".into(), "it's here".into()],
        };

        let shell = crate::sandbox::resolve_interactive_shell(&spec.config.sandbox.shell);
        // `hide_sandbox_markers` is on in this spec, so claude lives at the neutral guest path.
        let expected_script = "exec '/run/bin/claude' '--resume' 'it'\\''s here'";

        let proxy_plan = build_bwrap_plan(&spec, Path::new("/usr/bin/true")).unwrap();
        let tun_plan =
            build_bwrap_plan_for_tun(&spec, Path::new("/tmp/resolv.conf"), 1001, 1001).unwrap();

        for plan in [&proxy_plan, &tun_plan] {
            // `$SHELL` and the spoofed `/etc/passwd` advertise the system shell, never a
            // hardcoded `/bin/bash`.
            assert!(
                plan.pre_args
                    .windows(3)
                    .any(|w| w == ["--setenv", "SHELL", shell.as_str()]),
                "SHELL is not {shell}: {:?}",
                plan.pre_args
            );
            let passwd = plan
                .ro_bind_data
                .iter()
                .find(|(dest, _)| dest == "/etc/passwd")
                .map(|(_, content)| content.as_str())
                .expect("spoofed /etc/passwd missing");
            assert!(passwd.ends_with(&format!(":{shell}\n")), "{passwd}");
        }

        // Proxy mode hands the shell (not claude) to `__sandbox-exec --target`.
        let target_idx = proxy_plan
            .post_args
            .iter()
            .position(|a| a == "--target")
            .expect("--target missing");
        let proxy_tail: Vec<&str> = proxy_plan.post_args[target_idx + 1..]
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            proxy_tail,
            vec![shell.as_str(), "--", "-l", "-c", expected_script]
        );

        // TUN mode execs the shell directly (`bwrap -- <shell> …`); `exec` then replaces it with
        // claude, so the TTY, signals and exit code all belong to claude.
        let tun_args: Vec<&str> = tun_plan.post_args.iter().map(String::as_str).collect();
        assert_eq!(
            tun_args,
            vec!["--", shell.as_str(), "-l", "-c", expected_script]
        );
    }
}
