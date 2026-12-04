#![allow(dead_code)]

use crate::sandbox::{SandboxSpec, SandboxTarget};
use anyhow::Result;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Generates a dynamic macOS Seatbelt (SBPL) profile enforcing:
/// - Full denial of host `$HOME` (hides ~/.ssh, ~/.aws, ~/Library/Keychains, host ~/.claude, Documents)
/// - Read/write access ONLY to `<sandbox_home>` (shared pool or isolated sandbox) and `<workspace>`
/// - Write protection for `<workspace>/.git/hooks`
/// - Zero direct outbound network; ONLY allows connecting to host Gate proxy on `localhost:<port>`
pub fn generate_seatbelt_profile(spec: &SandboxSpec) -> Result<String> {
    let host_home = canonical_or_raw(&spec.host_home);
    let sandbox_home = canonical_or_raw(&spec.paths.sandbox_home);
    let workspace = canonical_or_raw(&spec.workspace);

    let mut sb = String::new();
    sb.push_str("(version 1)\n");
    sb.push_str("(deny default)\n\n");

    // Basic process execution, IPC, and system metadata
    sb.push_str("(allow process-exec* process-fork process-info* signal)\n");
    sb.push_str("(allow sysctl-read mach-lookup)\n");
    sb.push_str("(allow ipc-posix-shm* ipc-posix-sem*)\n");
    sb.push_str("(allow file-ioctl)\n\n");

    // Block sensitive macOS Keychain & privacy daemons so host login keychain cannot be read
    sb.push_str(";; Block host macOS Keychain daemon (forces Claude Code to use isolated .credentials.json)\n");
    sb.push_str("(deny mach-lookup (global-name \"com.apple.SecurityServer\"))\n");
    sb.push_str("(deny mach-lookup (global-name \"com.apple.securityd.xpc\"))\n\n");

    // Read-only system directories
    sb.push_str(";; Read-only OS & system toolchain roots\n");
    sb.push_str("(allow file-read*\n");
    for sys in [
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
    ] {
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
    sb.push_str("  (regex #\"^/dev/ttys[0-9]+$\")\n");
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
        let hooks = Path::new(&workspace).join(".git").join("hooks");
        sb.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            escape_sbpl(&hooks.to_string_lossy())
        ));
    }
    for rel in &spec.config.filesystem.deny_workspace_paths {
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

    // 6. Strict Network Isolation: ZERO direct internet, ONLY Gate localhost proxy port
    sb.push_str(";; Independent network isolation: block all direct traffic, allow ONLY Gate proxy\n");
    sb.push_str("(deny network*)\n");
    if let Some(port) = spec.proxy_tcp_port {
        sb.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{}\"))\n",
            port
        ));
    }
    if spec.allow_host_loopback_login {
        sb.push_str(";; Temporary loopback listener for OAuth browser callback\n");
        sb.push_str("(allow network-inbound (local ip \"localhost:*\"))\n");
        sb.push_str("(allow network-bind (local ip \"localhost:*\"))\n");
    }

    Ok(sb)
}

#[cfg(target_os = "macos")]
pub async fn run_seatbelt_sandbox(spec: &SandboxSpec) -> Result<i32> {
    use anyhow::Context;
    use std::process::Stdio;

    let profile = generate_seatbelt_profile(spec)?;
    let profile_path = spec
        .paths
        .run_dir
        .join(format!("seatbelt-{}.sb", std::process::id()));
    std::fs::write(&profile_path, &profile)
        .with_context(|| format!("failed to write seatbelt profile {}", profile_path.display()))?;

    let (target_bin, target_args): (PathBuf, Vec<String>) = match &spec.target {
        SandboxTarget::Claude { resolved, args } => (resolved.real_path.clone(), args.clone()),
        SandboxTarget::Shell { args } => (PathBuf::from("/bin/zsh"), args.clone()),
    };

    let toolchains = spec.resolve_toolchain_mounts(false);
    let mut envs = spec.build_sanitized_env(
        &spec.paths.sandbox_home,
        "sandbox",
        "/bin/zsh",
        &toolchains,
        false,
    );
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
    use crate::config::Config;
    use crate::paths::GatePaths;

    #[test]
    fn seatbelt_profile_blocks_home_and_allows_only_gate_port() {
        let paths = GatePaths {
            data_root: PathBuf::from("/Users/alice/.local/share/sandbox-claude"),
            sandbox_home: PathBuf::from("/Users/alice/.local/share/sandbox-claude/pools/default/home"),
            claude_config_dir: PathBuf::from(
                "/Users/alice/.local/share/sandbox-claude/pools/default/home/.claude",
            ),
            run_dir: PathBuf::from("/Users/alice/.local/share/sandbox-claude/run"),
            logs_dir: PathBuf::from("/Users/alice/.local/share/sandbox-claude/logs"),
            shared_claude: true,
            scope_label: "shared:default".into(),
        };
        let spec = SandboxSpec {
            workspace: PathBuf::from("/Users/alice/projects/demo"),
            host_home: PathBuf::from("/Users/alice"),
            paths,
            target: SandboxTarget::Shell { args: vec![] },
            config: Config::default(),
            proxy_unix_sock: None,
            proxy_tcp_port: Some(43210),
            proxy_token: Some("tok123".into()),
            shared_tun_holder_pid: None,
            shared_resolv_conf: None,
            allow_host_loopback_login: false,
            toolchains: vec![],
            device_profile: None,
        };

        let sb = generate_seatbelt_profile(&spec).unwrap();
        assert!(sb.contains("(deny file-read* file-write* (subpath \"/Users/alice\"))"));
        assert!(sb.contains("(subpath \"/Users/alice/projects/demo\")"));
        assert!(sb.contains("(deny file-write* (subpath \"/Users/alice/projects/demo/.git/hooks\"))"));
        assert!(sb.contains("(deny network*)"));
        assert!(sb.contains("(allow network-outbound (remote ip \"localhost:43210\"))"));
        assert!(sb.contains("com.apple.SecurityServer"));
    }
}
