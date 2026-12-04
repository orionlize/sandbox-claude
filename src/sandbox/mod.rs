pub mod linux;
pub mod macos;

use crate::claude_bin::{ResolvedClaude, ToolchainMount, discover_user_toolchains};
use crate::config::Config;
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
        })
    }

    /// Builds a scrubbed environment map containing ONLY safe terminal/locale vars,
    /// sandboxed HOME/CLAUDE_CONFIG_DIR/XDG caches, and explicit config passthrough vars.
    pub fn build_sanitized_env(&self, sandbox_home_in_guest: &Path) -> BTreeMap<String, String> {
        let mut envs = BTreeMap::new();

        // 1. Safe terminal & locale vars
        for key in [
            "TERM",
            "COLORTERM",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TZ",
            "NO_COLOR",
            "FORCE_COLOR",
        ] {
            if let Ok(val) = env::var(key) {
                envs.insert(key.to_string(), val);
            }
        }
        envs.entry("TERM".to_string())
            .or_insert_with(|| "xterm-256color".to_string());

        // 2. Clean PATH (system dirs + discovered read-only user toolchains)
        let mut path_entries: Vec<String> = Vec::new();
        for tc in &self.toolchains {
            if tc.add_to_path {
                path_entries.push(tc.host_path.to_string_lossy().into_owned());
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
        envs.insert("USER".to_string(), "sandbox".to_string());
        envs.insert("LOGNAME".to_string(), "sandbox".to_string());
        envs.insert("SHELL".to_string(), "/bin/sh".to_string());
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
        envs.insert("SANDBOX_CLAUDE_ACTIVE".to_string(), "1".to_string());
        envs.insert(
            "SANDBOX_CLAUDE_SCOPE".to_string(),
            self.paths.scope_label.clone(),
        );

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
