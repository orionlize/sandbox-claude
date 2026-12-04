pub mod linux;
pub mod macos;

use crate::claude_bin::{ResolvedClaude, ToolchainMount, discover_user_toolchains};
use crate::config::Config;
use crate::device_identity::{DeviceProfile, load_or_create_profile};
use crate::paths::GatePaths;
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum SandboxTarget {
    Claude {
        resolved: ResolvedClaude,
        args: Vec<String>,
    },
    Shell {
        args: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ResolvedToolchainMount {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub add_to_path: bool,
    pub env_hint: Option<(&'static str, String)>,
}

#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub workspace: PathBuf,
    pub host_home: PathBuf,
    pub paths: GatePaths,
    pub target: SandboxTarget,
    pub config: Config,
    pub proxy_unix_sock: Option<PathBuf>,
    #[allow(dead_code)]
    pub proxy_tcp_port: Option<u16>,
    pub proxy_token: Option<String>,
    /// Optional PID of the shared persistent Linux `__tun-holder` process whose `tun0` netns
    /// this sandbox joins via `setns()` so all sandboxes share one TUN egress.
    pub shared_tun_holder_pid: Option<u32>,
    /// Optional shared resolv.conf path managed by the shared egress daemon.
    pub shared_resolv_conf: Option<PathBuf>,
    /// True only for `sandbox-claude login --browser-callback` so host browser can reach localhost callback.
    pub allow_host_loopback_login: bool,
    pub toolchains: Vec<ToolchainMount>,
    /// Persistent virtual device identity used on Linux when `config.privacy.enabled` is true.
    pub device_profile: Option<DeviceProfile>,
}

impl SandboxSpec {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        workspace: PathBuf,
        paths: GatePaths,
        target: SandboxTarget,
        config: Config,
        proxy_unix_sock: Option<PathBuf>,
        proxy_tcp_port: Option<u16>,
        proxy_token: Option<String>,
        shared_tun_holder_pid: Option<u32>,
        shared_resolv_conf: Option<PathBuf>,
        allow_host_loopback_login: bool,
    ) -> Result<Self> {
        let workspace = std::fs::canonicalize(&workspace).with_context(|| {
            format!(
                "failed to canonicalize workspace directory {}",
                workspace.display()
            )
        })?;
        let host_home = dirs::home_dir()
            .and_then(|h| std::fs::canonicalize(&h).ok().or(Some(h)))
            .context("unable to determine host home directory")?;

        let toolchains = if config.filesystem.auto_mount_toolchains {
            discover_user_toolchains(&host_home)
        } else {
            Vec::new()
        };

        let device_profile = if cfg!(target_os = "linux") && config.privacy.enabled {
            Some(load_or_create_profile(&paths.sandbox_home)?)
        } else {
            None
        };

        Ok(Self {
            workspace,
            host_home,
            paths,
            target,
            config,
            proxy_unix_sock,
            proxy_tcp_port,
            proxy_token,
            shared_tun_holder_pid,
            shared_resolv_conf,
            allow_host_loopback_login,
            toolchains,
            device_profile,
        })
    }

    /// Resolves host toolchain directories to guest paths.
    /// When `remap_paths` is true, any toolchain under `host_home` or `/run/user/` is mounted under
    /// `/var/local/toolchains/...` so the real host username/UID never leaks into `PATH` or mount paths.
    pub fn resolve_toolchain_mounts(&self, remap_paths: bool) -> Vec<ResolvedToolchainMount> {
        let mut out = Vec::with_capacity(self.toolchains.len());
        for (idx, tc) in self.toolchains.iter().enumerate() {
            if !remap_paths {
                out.push(ResolvedToolchainMount {
                    host_path: tc.host_path.clone(),
                    guest_path: tc.host_path.clone(),
                    add_to_path: tc.add_to_path,
                    env_hint: None,
                });
                continue;
            }

            let (guest_path, env_hint) = if let Ok(rel) = tc.host_path.strip_prefix(&self.host_home) {
                let mut guest = PathBuf::from("/var/local/toolchains");
                for comp in rel.components() {
                    let seg = comp.as_os_str().to_string_lossy();
                    let cleaned = seg.trim_start_matches('.');
                    let part = if cleaned.is_empty() { "dot" } else { cleaned };
                    guest.push(part);
                }
                let rel_str = rel.to_string_lossy();
                let guest_str = guest.to_string_lossy().into_owned();
                let hint = if rel_str == ".rustup" {
                    Some(("RUSTUP_HOME", guest_str))
                } else if rel_str == ".nvm" {
                    Some(("NVM_DIR", guest_str))
                } else if rel_str == ".pyenv" {
                    Some(("PYENV_ROOT", guest_str))
                } else if rel_str == ".volta" {
                    Some(("VOLTA_HOME", guest_str))
                } else if rel_str == ".local/share/fnm" {
                    Some(("FNM_DIR", guest_str))
                } else {
                    None
                };
                (guest, hint)
            } else if tc.host_path.starts_with("/run/user") {
                let leaf = tc
                    .host_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("shim");
                (
                    PathBuf::from(format!("/var/local/toolchains/runtime-{}-{}", idx, leaf)),
                    None,
                )
            } else {
                (tc.host_path.clone(), None)
            };

            out.push(ResolvedToolchainMount {
                host_path: tc.host_path.clone(),
                guest_path,
                add_to_path: tc.add_to_path,
                env_hint,
            });
        }
        out
    }

    /// Builds a scrubbed environment map containing ONLY safe terminal/locale vars,
    /// sandboxed HOME/CLAUDE_CONFIG_DIR/XDG caches, and explicit config passthrough vars.
    pub fn build_sanitized_env(
        &self,
        sandbox_home_in_guest: &Path,
        guest_user: &str,
        guest_shell: &str,
        toolchains: &[ResolvedToolchainMount],
        apply_linux_privacy: bool,
    ) -> BTreeMap<String, String> {
        let mut envs = BTreeMap::new();
        let privacy = &self.config.privacy;
        let privacy_active = apply_linux_privacy && privacy.enabled;

        // 1. Safe terminal vars
        for key in ["TERM", "COLORTERM", "NO_COLOR", "FORCE_COLOR"] {
            if let Ok(val) = env::var(key) {
                envs.insert(key.to_string(), val);
            }
        }
        envs.entry("TERM".to_string())
            .or_insert_with(|| "xterm-256color".to_string());

        // Timezone: override with privacy.timezone when configured, otherwise inherit host TZ
        if privacy_active && !privacy.timezone.trim().is_empty() {
            envs.insert("TZ".to_string(), privacy.timezone.trim().to_string());
        } else if let Ok(val) = env::var("TZ") {
            envs.insert("TZ".to_string(), val);
        }

        // Locale: override with privacy.locale when configured, otherwise inherit host locale vars
        if privacy_active && !privacy.locale.trim().is_empty() {
            let loc = privacy.locale.trim().to_string();
            envs.insert("LANG".to_string(), loc.clone());
            envs.insert("LC_ALL".to_string(), loc.clone());
            envs.insert("LC_CTYPE".to_string(), loc);
        } else {
            for key in ["LANG", "LC_ALL", "LC_CTYPE"] {
                if let Ok(val) = env::var(key) {
                    envs.insert(key.to_string(), val);
                }
            }
        }

        // 2. Clean PATH (discovered read-only user toolchains at guest paths + system dirs)
        let mut path_entries: Vec<String> = Vec::new();
        for tc in toolchains {
            if tc.add_to_path {
                let s = tc.guest_path.to_string_lossy().into_owned();
                if !path_entries.iter().any(|e| e == &s) {
                    path_entries.push(s);
                }
            }
            if let Some((k, v)) = &tc.env_hint {
                envs.insert((*k).to_string(), v.clone());
            }
        }
        #[cfg(target_os = "macos")]
        {
            for p in ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"] {
                if Path::new(p).exists() {
                    path_entries.push(p.to_string());
                }
            }
        }
        for p in ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            if !path_entries.iter().any(|e| e == p) {
                path_entries.push(p.to_string());
            }
        }
        envs.insert("PATH".to_string(), path_entries.join(":"));

        // 3. Explicit user-approved passthrough env vars
        for key in &self.config.env.passthrough {
            if let Ok(val) = env::var(key) {
                envs.insert(key.clone(), val);
            }
        }

        // 4. Mandatory isolation overrides (ALWAYS overwrite anything above)
        let home_str = sandbox_home_in_guest.to_string_lossy().into_owned();
        let claude_dir = sandbox_home_in_guest
            .join(".claude")
            .to_string_lossy()
            .into_owned();
        let cache_dir = sandbox_home_in_guest
            .join(".cache")
            .to_string_lossy()
            .into_owned();
        let config_dir = sandbox_home_in_guest
            .join(".config")
            .to_string_lossy()
            .into_owned();
        let data_dir = sandbox_home_in_guest
            .join(".local/share")
            .to_string_lossy()
            .into_owned();
        let tmp_dir = sandbox_home_in_guest
            .join("tmp")
            .to_string_lossy()
            .into_owned();

        envs.insert("HOME".to_string(), home_str.clone());
        envs.insert("USER".to_string(), guest_user.to_string());
        envs.insert("LOGNAME".to_string(), guest_user.to_string());
        envs.insert("SHELL".to_string(), guest_shell.to_string());
        envs.insert("CLAUDE_CONFIG_DIR".to_string(), claude_dir);
        envs.insert("XDG_CACHE_HOME".to_string(), cache_dir.clone());
        envs.insert("XDG_CONFIG_HOME".to_string(), config_dir);
        envs.insert("XDG_DATA_HOME".to_string(), data_dir);
        envs.insert("TMPDIR".to_string(), tmp_dir);

        // Redirect language package caches into sandbox home (never touching host home)
        envs.insert("NPM_CONFIG_CACHE".to_string(), format!("{}/npm", cache_dir));
        envs.insert("PIP_CACHE_DIR".to_string(), format!("{}/pip", cache_dir));
        envs.insert("UV_CACHE_DIR".to_string(), format!("{}/uv", cache_dir));
        envs.insert("GOCACHE".to_string(), format!("{}/go-build", cache_dir));
        envs.insert("GOPATH".to_string(), format!("{}/go", cache_dir));

        // Prevent Claude Code from attempting to self-overwrite the read-only host binary
        envs.insert("DISABLE_AUTOUPDATER".to_string(), "1".to_string());

        if !(privacy_active && privacy.hide_sandbox_markers) {
            envs.insert("SANDBOX_CLAUDE_ACTIVE".to_string(), "1".to_string());
            envs.insert(
                "SANDBOX_CLAUDE_SCOPE".to_string(),
                self.paths.scope_label.clone(),
            );
        }

        if !self.allow_host_loopback_login {
            // Trigger native URL + paste-code OAuth flow if user runs `/login` inside sandbox
            envs.insert("BROWSER".to_string(), "none".to_string());
        }

        // Clear any host proxy vars that might have snuck in via passthrough
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            envs.remove(k);
        }

        envs
    }
}

pub async fn run_sandbox(spec: &SandboxSpec) -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        linux::run_bwrap_sandbox(spec).await
    }
    #[cfg(target_os = "macos")]
    {
        macos::run_seatbelt_sandbox(spec).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = spec;
        anyhow::bail!("sandbox-claude sandbox only supports Linux and macOS");
    }
}
