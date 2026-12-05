#![allow(dead_code)]

use crate::config::MountMode;
use crate::sandbox::{ResolvedMount, SandboxSpec, SandboxTarget};
use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Roots the generated SBPL profile grants read access to. A login shell must live inside one of
/// them to be usable inside the Seatbelt sandbox (see [`generate_seatbelt_profile_with_mounts`]).
const SEATBELT_SHELL_ROOTS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/opt/homebrew",
    "/usr/local",
];

/// Every root the generated SBPL profile grants read access to; a host `$PATH` entry outside them
/// (and outside the mounts) does not exist inside the Seatbelt sandbox.
const SEATBELT_READ_ROOTS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/opt/homebrew",
    "/usr/local",
    "/Applications",
    "/private/etc",
    "/private/var/select",
    "/private/var/db/timezone",
    "/dev",
];

/// Resolves what `sandbox-exec` actually launches.
///
/// `sc shell` starts the session's system shell directly, while a Claude Code session starts
/// `claude` through it as a login shell (same as the Linux `bwrap` backend): the user's shell
/// profile is loaded first and `exec` then hands the TTY, signals and exit code to `claude`.
fn resolve_launch_target(spec: &SandboxSpec, shell: &str) -> (PathBuf, Vec<String>) {
    match &spec.target {
        SandboxTarget::Claude { resolved, args } => {
            let argv = crate::sandbox::login_shell_claude_argv(
                shell,
                &resolved.real_path.to_string_lossy(),
                args,
            );
            (PathBuf::from(&argv[0]), argv[1..].to_vec())
        }
        SandboxTarget::Shell { args } => (PathBuf::from(shell), args.clone()),
    }
}

/// Generates a dynamic macOS Seatbelt (SBPL) profile enforcing:
/// - Full denial of host `$HOME` (hides ~/.ssh, ~/.aws, ~/Library/Keychains, host ~/.claude, Documents)
/// - Read/write access ONLY to `<sandbox_home>` (shared pool or isolated sandbox) and `<workspace>`
/// - Write protection for `<workspace>/.git/hooks`
/// - Read (or read/write) access to every configured `[[filesystem.mounts]]` host path
/// - Zero direct outbound network; ONLY allows connecting to host Gate proxy on `localhost:<port>`
/// Mach services whose reachability lets sandboxed code start, script, or message processes that
/// run outside the Seatbelt sandbox.
const SEATBELT_DENIED_MACH_SERVICES: &[&str] = &[
    "com.apple.coreservices.launchservicesd",
    "com.apple.lsd.mapdb",
    "com.apple.lsd.modifydb",
    "com.apple.lsd.open",
    "com.apple.coreservices.quarantine-resolver",
    "com.apple.coreservices.appleevents",
    "com.apple.ae.coreservices.appleevents",
    "com.apple.pasteboard.1",
    "com.apple.dock.server",
    "com.apple.SystemEvents",
    "com.apple.ScriptingAdditions",
    "com.apple.xpc.smd",
    "com.apple.xpc.loginitemregistrationd",
    "com.apple.backgroundtaskmanagementagent",
];

/// Path of the controlling terminal attached to stdin (e.g. `/dev/ttys003`), if any.
fn controlling_tty() -> Option<String> {
    // SAFETY: `ttyname` returns a pointer to static storage or NULL; copied out immediately.
    let ptr = unsafe { libc::ttyname(0) };
    if ptr.is_null() {
        return None;
    }
    let name = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    name.starts_with("/dev/").then_some(name)
}

pub fn generate_seatbelt_profile(spec: &SandboxSpec) -> Result<String> {
    // Seatbelt has no mount namespace: a mount is exposed at its host path, and a differing guest
    // path is reached through a symlink created inside the writable sandbox home.
    let mounts = spec.resolve_mounts(&spec.paths.sandbox_home)?;
    generate_seatbelt_profile_with_mounts(spec, &mounts)
}

/// Same as [`generate_seatbelt_profile`], but with the mounts already resolved by the caller
/// (avoids resolving — and re-warning about — `[[filesystem.mounts]]` twice per launch).
pub fn generate_seatbelt_profile_with_mounts(
    spec: &SandboxSpec,
    mounts: &[ResolvedMount],
) -> Result<String> {
    let host_home = canonical_or_raw(&spec.host_home);
    let sandbox_home = canonical_or_raw(&spec.paths.sandbox_home);
    let workspace = canonical_or_raw(&spec.workspace);

    let mut sb = String::new();
    sb.push_str("(version 1)\n");
    sb.push_str("(deny default)\n\n");

    // Basic process execution, IPC, and system metadata
    sb.push_str("(allow process-exec* process-fork process-info*)\n");
    // Signals only within this sandbox: an unrestricted `signal` lets sandboxed code kill or
    // stop any host process of the same user.
    sb.push_str("(allow signal (target same-sandbox))\n");
    sb.push_str("(allow sysctl-read mach-lookup)\n");
    sb.push_str("(allow ipc-posix-shm* ipc-posix-sem*)\n");
    sb.push_str("(allow file-ioctl)\n\n");

    // Block sensitive macOS Keychain & privacy daemons so host login keychain cannot be read
    sb.push_str(";; Block host macOS Keychain daemon (forces Claude Code to use isolated .credentials.json)\n");
    sb.push_str("(deny mach-lookup (global-name \"com.apple.SecurityServer\"))\n");
    sb.push_str("(deny mach-lookup (global-name \"com.apple.securityd.xpc\"))\n\n");

    // Block Mach services that start or drive processes OUTSIDE the sandbox: LaunchServices
    // (`open -a Terminal`, `open x.command`), Apple Events (`osascript`), launchd job submission,
    // and the shared pasteboard (clipboard read/write). With these reachable, the Seatbelt profile
    // would be escapable in one command.
    sb.push_str(";; Block Mach services that launch or script processes outside the sandbox\n");
    for service in SEATBELT_DENIED_MACH_SERVICES {
        sb.push_str(&format!(
            "(deny mach-lookup (global-name \"{}\"))\n",
            escape_sbpl(service)
        ));
    }
    sb.push('\n');

    // Read-only system directories
    sb.push_str(";; Read-only OS & system toolchain roots\n");
    sb.push_str("(allow file-read*\n");
    for sys in SEATBELT_READ_ROOTS {
        sb.push_str(&format!("  (subpath \"{}\")\n", escape_sbpl(sys)));
    }
    sb.push_str("  (literal \"/\")\n");
    sb.push_str("  (literal \"/etc\")\n");
    sb.push_str("  (literal \"/var\")\n");
    sb.push_str("  (literal \"/tmp\")\n");
    sb.push_str("  (literal \"/private\")\n");
    sb.push_str("  (literal \"/private/var\")\n");
    sb.push_str(")\n\n");

    // Allow writing to standard pseudo-devices & isolated tmp
    sb.push_str("(allow file-write*\n");
    sb.push_str("  (literal \"/dev/null\")\n");
    sb.push_str("  (literal \"/dev/zero\")\n");
    sb.push_str("  (literal \"/dev/tty\")\n");
    sb.push_str("  (literal \"/dev/dtracehelper\")\n");
    // Only this session's own terminal, never the user's other terminal windows.
    if let Some(tty) = controlling_tty() {
        sb.push_str(&format!("  (literal \"{}\")\n", escape_sbpl(&tty)));
    }
    sb.push_str(")\n\n");

    // 1. Deny entire host $HOME (hides ~/.ssh, ~/.aws, ~/Library/Keychains, host ~/.claude, Desktop)
    sb.push_str(";; Deny entire host $HOME\n");
    sb.push_str(&format!(
        "(deny file-read* file-write* (subpath \"{}\"))\n\n",
        escape_sbpl(&host_home)
    ));

    // 2. Allow stat/metadata traversal ONLY on ancestor dirs of allowed paths (no directory listing)
    let mut ancestors: BTreeSet<String> = BTreeSet::new();
    collect_ancestors(&workspace, &mut ancestors);
    collect_ancestors(&sandbox_home, &mut ancestors);
    if let SandboxTarget::Claude { resolved, .. } = &spec.target {
        collect_ancestors(&canonical_or_raw(&resolved.real_path), &mut ancestors);
    }
    for m in mounts {
        collect_ancestors(&canonical_or_raw(&m.host_path), &mut ancestors);
    }
    if !ancestors.is_empty() {
        sb.push_str(";; Allow stat traversal on parent directories only\n");
        sb.push_str("(allow file-read-metadata\n");
        for anc in &ancestors {
            sb.push_str(&format!("  (literal \"{}\")\n", escape_sbpl(anc)));
        }
        sb.push_str(")\n\n");
    }

    // 3. Explicitly allow read/write on isolated sandbox home & directly mounted workspace
    sb.push_str(";; Allow read/write on isolated sandbox home and current workspace\n");
    sb.push_str(&format!(
        "(allow file-read* file-write*\n  (subpath \"{}\")\n  (subpath \"{}\")\n)\n\n",
        escape_sbpl(&sandbox_home),
        escape_sbpl(&workspace)
    ));

    // 4. Protect `.git/hooks` and configured denied workspace paths (later rules override earlier!)
    if spec.config.filesystem.protect_git_hooks {
        // Seatbelt matches paths, so the `.git` entry itself (rename / unlink / replacement by a
        // gitlink file), its config and hooks, and the not-yet-existing redirect files that would
        // point Git at sandbox-written config are all denied by name.
        let git = Path::new(&workspace).join(".git");
        sb.push_str(&format!(
            "(deny file-write* (literal \"{}\"))\n",
            escape_sbpl(&git.to_string_lossy())
        ));
        for name in ["config", "commondir", "config.worktree"] {
            sb.push_str(&format!(
                "(deny file-write* (literal \"{}\"))\n",
                escape_sbpl(&git.join(name).to_string_lossy())
            ));
        }
        sb.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            escape_sbpl(&git.join("hooks").to_string_lossy())
        ));
    }
    for rel in &spec.config.filesystem.deny_workspace_paths {
        crate::sandbox::workspace_guard::resolve_deny_path(Path::new(&workspace), rel)?;
        let full = Path::new(&workspace).join(rel);
        sb.push_str(&format!(
            "(deny file-read* file-write* (subpath \"{}\"))\n",
            escape_sbpl(&full.to_string_lossy())
        ));
    }
    sb.push('\n');

    // 5. Read-only access for resolved Claude binary & user toolchains
    sb.push_str(";; Read-only access for Claude binary and user toolchains\n");
    sb.push_str("(allow file-read*\n");
    if let SandboxTarget::Claude { resolved, .. } = &spec.target {
        let real = canonical_or_raw(&resolved.real_path);
        sb.push_str(&format!("  (literal \"{}\")\n", escape_sbpl(&real)));
        for dir in &resolved.extra_ro_dirs {
            sb.push_str(&format!(
                "  (subpath \"{}\")\n",
                escape_sbpl(&canonical_or_raw(dir))
            ));
        }
    }
    for tc in &spec.toolchains {
        sb.push_str(&format!(
            "  (subpath \"{}\")\n",
            escape_sbpl(&canonical_or_raw(&tc.host_path))
        ));
    }
    for extra in &spec.config.filesystem.extra_ro_binds {
        let p = if let Some(rest) = extra.strip_prefix("~/") {
            spec.host_home.join(rest)
        } else {
            PathBuf::from(extra)
        };
        sb.push_str(&format!(
            "  (subpath \"{}\")\n",
            escape_sbpl(&canonical_or_raw(&p))
        ));
    }
    sb.push_str(")\n\n");

    // 5b. Configured directory mounts (`[[filesystem.mounts]]`): read-only or read/write
    if !mounts.is_empty() {
        sb.push_str(";; Configured mounts (`[[filesystem.mounts]]`)\n");
        for m in mounts {
            let host = canonical_or_raw(&m.host_path);
            let node = if m.host_path.is_dir() {
                format!("(subpath \"{}\")", escape_sbpl(&host))
            } else {
                format!("(literal \"{}\")", escape_sbpl(&host))
            };
            match m.mode {
                MountMode::Ro => sb.push_str(&format!("(allow file-read* {node})\n")),
                MountMode::Rw => sb.push_str(&format!("(allow file-read* file-write* {node})\n")),
            }
        }
        sb.push('\n');
    }

    // 6. Strict Network Isolation: ZERO direct internet, ONLY Gate localhost proxy port
    sb.push_str(";; Independent network isolation: block all direct traffic, allow ONLY Gate proxy\n");
    sb.push_str("(deny network*)\n");
    if let Some(port) = spec.proxy_tcp_port {
        sb.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{}\"))\n",
            port
        ));
    }

    Ok(sb)
}

/// Seatbelt cannot remap paths (there is no mount namespace), so a mount whose guest path differs
/// from its host path is bridged with a symlink inside the writable sandbox home.
///
/// Guest paths outside the sandbox home cannot be created without root; those mounts stay reachable
/// at their original host path only (warned on stderr).
fn link_mounts_into_sandbox_home(
    sandbox_home: &Path,
    mounts: &[ResolvedMount],
) -> Result<()> {
    for m in mounts {
        if m.guest_path == m.host_path {
            continue;
        }
        if !m.guest_path.starts_with(sandbox_home) {
            eprintln!(
                "[sandbox-claude] warning: mount `{}` -> `{}` cannot be remapped by the macOS Seatbelt backend; it stays reachable at its host path only",
                m.host_path.display(),
                m.guest_path.display()
            );
            continue;
        }

        if let Some(parent) = m.guest_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create guest mount parent {}", parent.display())
            })?;
        }

        match std::fs::symlink_metadata(&m.guest_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if std::fs::read_link(&m.guest_path).ok().as_deref() == Some(&m.host_path) {
                    continue;
                }
                std::fs::remove_file(&m.guest_path)?;
            }
            Ok(_) => {
                // Never destroy sandbox-owned data: move it aside once, then reuse the backup path.
                let backup = m.guest_path.with_file_name(format!(
                    "{}.sc-local",
                    m.guest_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("entry")
                ));
                if backup.exists() {
                    eprintln!(
                        "[sandbox-claude] warning: `{}` already exists and `{}` is taken; leaving the existing entry in place (mount stays at its host path only)",
                        m.guest_path.display(),
                        backup.display()
                    );
                    continue;
                }
                std::fs::rename(&m.guest_path, &backup).with_context(|| {
                    format!(
                        "failed to move existing sandbox entry {} aside",
                        m.guest_path.display()
                    )
                })?;
                eprintln!(
                    "[sandbox-claude] note: moved existing sandbox entry `{}` to `{}` to make room for the configured mount",
                    m.guest_path.display(),
                    backup.display()
                );
            }
            Err(_) => {}
        }

        std::os::unix::fs::symlink(&m.host_path, &m.guest_path).with_context(|| {
            format!(
                "failed to link mount {} -> {}",
                m.guest_path.display(),
                m.host_path.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub async fn run_seatbelt_sandbox(spec: &SandboxSpec) -> Result<i32> {
    use std::process::Stdio;

    // Seatbelt has no mount namespace: bridge differing guest paths with symlinks inside the
    // writable sandbox home, then grant read(/write) access to the host paths in the profile.
    let toolchains = spec.resolve_toolchain_mounts(false);
    // The sandbox PATH mirrors the host `$PATH`: entries under the host home that the profile does
    // not expose yet become extra read-only mounts.
    let host_path = spec.resolve_host_path(
        &toolchains,
        &spec.paths.sandbox_home,
        SEATBELT_READ_ROOTS,
        false,
    );
    let mut mounts = spec.resolve_mounts(&spec.paths.sandbox_home)?;
    mounts.extend(host_path.mounts.iter().map(|m| ResolvedMount {
        host_path: m.host_path.clone(),
        guest_path: m.guest_path.clone(),
        mode: MountMode::Ro,
    }));
    link_mounts_into_sandbox_home(&spec.paths.sandbox_home, &mounts)?;

    let profile = generate_seatbelt_profile_with_mounts(spec, &mounts)?;
    let profile_path = spec
        .paths
        .run_dir
        .join(format!("seatbelt-{}.sb", std::process::id()));
    std::fs::write(&profile_path, &profile)
        .with_context(|| format!("failed to write seatbelt profile {}", profile_path.display()))?;

    // Every session follows the host: the host user's login shell (fish, zsh, …) whenever the
    // Seatbelt profile can reach it, and degrade to bash/sh otherwise.
    let interactive_shell =
        crate::sandbox::resolve_system_shell(&spec.config.sandbox.shell, SEATBELT_SHELL_ROOTS);

    let (target_bin, target_args) = resolve_launch_target(spec, &interactive_shell);

    let mut envs = spec.build_sanitized_env(
        &spec.paths.sandbox_home,
        "sandbox",
        &interactive_shell,
        &toolchains,
        false,
    );
    envs.insert("PATH".to_string(), host_path.entries.join(":"));
    if let Some(port) = spec.proxy_tcp_port {
        let (http_url, socks_url) = match &spec.proxy_token {
            Some(tok) => (
                format!("http://gate:{}@127.0.0.1:{}", tok, port),
                format!("socks5h://gate:{}@127.0.0.1:{}", tok, port),
            ),
            None => (
                format!("http://127.0.0.1:{}", port),
                format!("socks5h://127.0.0.1:{}", port),
            ),
        };
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            envs.insert(k.to_string(), http_url.clone());
        }
        for k in ["ALL_PROXY", "all_proxy"] {
            envs.insert(k.to_string(), socks_url.clone());
        }
        envs.insert("NO_PROXY".into(), "localhost,127.0.0.1".into());
        envs.insert("no_proxy".into(), "localhost,127.0.0.1".into());
    }

    let mut cmd = tokio::process::Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f")
        .arg(&profile_path)
        .arg(&target_bin)
        .args(&target_args)
        .current_dir(&spec.workspace)
        .env_clear()
        .envs(envs)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = cmd
        .spawn()
        .context("failed to launch macOS /usr/bin/sandbox-exec")?;
    let status = child.wait().await?;
    let _ = std::fs::remove_file(&profile_path);
    Ok(status.code().unwrap_or(1))
}

fn canonical_or_raw(p: &Path) -> String {
    std::fs::canonicalize(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn collect_ancestors(path_str: &str, out: &mut BTreeSet<String>) {
    let mut cur = Path::new(path_str).parent();
    while let Some(p) = cur {
        let s = p.to_string_lossy().into_owned();
        if s.is_empty() || s == "/" {
            break;
        }
        out.insert(s);
        cur = p.parent();
    }
}

fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, MountConfig};
    use crate::paths::GatePaths;

    fn sample_seatbelt_spec(mounts: Vec<MountConfig>) -> SandboxSpec {
        let paths = GatePaths {
            data_root: PathBuf::from("/Users/alice/.local/share/sandbox-claude"),
            sandbox_home: PathBuf::from(
                "/Users/alice/.local/share/sandbox-claude/pools/default/home",
            ),
            claude_config_dir: PathBuf::from(
                "/Users/alice/.local/share/sandbox-claude/pools/default/home/.claude",
            ),
            run_dir: PathBuf::from("/Users/alice/.local/share/sandbox-claude/run"),
            logs_dir: PathBuf::from("/Users/alice/.local/share/sandbox-claude/logs"),
            shared_claude: true,
            scope_label: "shared:default".into(),
        };
        let mut config = Config::default();
        config.filesystem.mounts = mounts;
        SandboxSpec {
            workspace: PathBuf::from("/Users/alice/projects/demo"),
            host_home: PathBuf::from("/Users/alice"),
            paths,
            target: SandboxTarget::Shell { args: vec![] },
            config,
            proxy_unix_sock: None,
            proxy_tcp_port: Some(43210),
            proxy_token: Some("tok123".into()),
            shared_tun_holder_pid: None,
            shared_resolv_conf: None,
            toolchains: vec![],
            device_profile: None,
            workspace_guard: None,
        }
    }

    #[test]
    fn seatbelt_profile_blocks_home_and_allows_only_gate_port() {
        let spec = sample_seatbelt_spec(Vec::new());

        let sb = generate_seatbelt_profile(&spec).unwrap();
        assert!(sb.contains("(deny file-read* file-write* (subpath \"/Users/alice\"))"));
        assert!(sb.contains("(subpath \"/Users/alice/projects/demo\")"));
        assert!(sb.contains("(deny file-write* (subpath \"/Users/alice/projects/demo/.git/hooks\"))"));
        // `.git` itself and Git redirect/config files are denied by name (rename-proof).
        for literal in [".git", ".git/config", ".git/commondir", ".git/config.worktree"] {
            let rule = format!("(deny file-write* (literal \"/Users/alice/projects/demo/{literal}\"))");
            assert!(sb.contains(&rule), "missing {rule}");
        }
        assert!(sb.contains("(allow signal (target same-sandbox))"));
        assert!(!sb.contains("process-info* signal)"));
        assert!(sb.contains("(deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\"))"));
        assert!(sb.contains("(deny mach-lookup (global-name \"com.apple.coreservices.appleevents\"))"));
        assert!(!sb.contains("ttys[0-9]"));
        assert!(sb.contains("(deny network*)"));
        assert!(sb.contains("(allow network-outbound (remote ip \"localhost:43210\"))"));
        assert!(sb.contains("com.apple.SecurityServer"));
    }

    #[test]
    fn seatbelt_profile_grants_configured_mounts_with_their_mode() {
        let root = std::env::temp_dir().join(format!("sc-seatbelt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ro = root.join("ro-data");
        let rw = root.join("rw-data");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&rw).unwrap();

        let spec = sample_seatbelt_spec(vec![
            MountConfig {
                enabled: true,
                host: ro.to_string_lossy().into_owned(),
                guest: "~/.config".into(),
                mode: MountMode::Ro,
            },
            MountConfig {
                enabled: true,
                host: rw.to_string_lossy().into_owned(),
                guest: String::new(),
                mode: MountMode::Rw,
            },
        ]);

        let sb = generate_seatbelt_profile(&spec).unwrap();
        let ro_canon = canonical_or_raw(&ro);
        let rw_canon = canonical_or_raw(&rw);
        assert!(
            sb.contains(&format!("(allow file-read* (subpath \"{}\"))", ro_canon)),
            "profile:\n{sb}"
        );
        assert!(
            sb.contains(&format!(
                "(allow file-read* file-write* (subpath \"{}\"))",
                rw_canon
            )),
            "profile:\n{sb}"
        );
        // Mount rules must come after the blanket host-home deny so they take effect
        let deny_idx = sb
            .find("(deny file-read* file-write* (subpath \"/Users/alice\"))")
            .unwrap();
        let mount_idx = sb.find(";; Configured mounts").unwrap();
        assert!(deny_idx < mount_idx);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claude_sessions_start_through_the_system_login_shell() {
        let mut spec = sample_seatbelt_spec(Vec::new());
        spec.target = SandboxTarget::Claude {
            resolved: crate::claude_bin::ResolvedClaude {
                original_path: PathBuf::from("/Users/alice/.local/bin/claude"),
                real_path: PathBuf::from("/Users/alice/.local/share/claude/versions/2.1.0"),
                extra_ro_dirs: vec![],
            },
            args: vec!["--resume".into(), "it's here".into()],
        };

        // The shell — not claude — is what `sandbox-exec` launches; `exec` then replaces it.
        let (bin, args) = resolve_launch_target(&spec, "/bin/zsh");
        assert_eq!(bin, PathBuf::from("/bin/zsh"));
        assert_eq!(
            args,
            vec![
                "-l".to_string(),
                "-c".to_string(),
                "exec '/Users/alice/.local/share/claude/versions/2.1.0' '--resume' 'it'\\''s here'"
                    .to_string(),
            ]
        );

        // `sc shell` still starts the system shell directly with its own arguments.
        let mut shell_spec = sample_seatbelt_spec(Vec::new());
        shell_spec.target = SandboxTarget::Shell {
            args: vec!["-c".into(), "ls".into()],
        };
        let (bin, args) = resolve_launch_target(&shell_spec, "/bin/zsh");
        assert_eq!(bin, PathBuf::from("/bin/zsh"));
        assert_eq!(args, vec!["-c".to_string(), "ls".to_string()]);
    }

    #[test]
    fn shell_roots_are_readable_in_the_generated_profile() {
        let spec = sample_seatbelt_spec(Vec::new());
        let sb = generate_seatbelt_profile(&spec).unwrap();
        for root in SEATBELT_READ_ROOTS {
            assert!(
                sb.contains(&format!("(subpath \"{root}\")")),
                "profile does not grant read on {root}:\n{sb}"
            );
        }
        // A login shell must live inside a root the profile actually exposes.
        for root in SEATBELT_SHELL_ROOTS {
            assert!(SEATBELT_READ_ROOTS.contains(root), "{root}");
        }
    }
}
