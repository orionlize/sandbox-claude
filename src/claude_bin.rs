use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ResolvedClaude {
    /// Original path discovered via PATH or config.
    pub original_path: PathBuf,
    /// Canonicalized target after resolving symlinks (e.g. ~/.local/share/claude/versions/x.y.z).
    pub real_path: PathBuf,
    /// Additional host directories needed read-only if claude is a script/package (e.g. node_modules).
    pub extra_ro_dirs: Vec<PathBuf>,
}

pub fn resolve_claude_binary(explicit: Option<&str>) -> Result<ResolvedClaude> {
    let original_path = if let Some(p) = explicit {
        PathBuf::from(p)
    } else {
        which_in_path("claude").context(
            "could not find `claude` in PATH; install Claude Code or set `claude.binary` in config.toml",
        )?
    };

    let real_path = fs::canonicalize(&original_path).with_context(|| {
        format!(
            "failed to canonicalize claude binary at {}",
            original_path.display()
        )
    })?;

    let mut extra_ro_dirs = Vec::new();
    // If installed under node_modules (npm/pnpm global), expose the package tree read-only
    if let Some(parent) = real_path.parent() {
        let s = parent.to_string_lossy();
        if s.contains("node_modules") {
            let mut cur = Some(parent);
            while let Some(d) = cur {
                if d.file_name().and_then(|n| n.to_str()) == Some("node_modules") {
                    extra_ro_dirs.push(d.to_path_buf());
                    break;
                }
                cur = d.parent();
            }
        }
    }

    Ok(ResolvedClaude {
        original_path,
        real_path,
        extra_ro_dirs,
    })
}

pub fn which_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Discovers common user-level toolchain directories under host `$HOME` so they can be
/// bind-mounted READ-ONLY while explicitly excluding credential files (`~/.npmrc`, `~/.cargo/credentials.toml`, etc.).
pub fn discover_user_toolchains(host_home: &Path) -> Vec<ToolchainMount> {
    let candidates = [
        (".cargo/bin", true),
        (".rustup", false),
        (".local/share/pnpm", true),
        (".local/share/fnm", false),
        (".nvm", false),
        (".pyenv", false),
        (".local/share/uv", false),
        (".volta", false),
        ("go/bin", true),
    ];

    let mut mounts = Vec::new();
    for (rel, add_to_path) in candidates {
        let full = host_home.join(rel);
        if full.exists() {
            if let Ok(real) = fs::canonicalize(&full) {
                mounts.push(ToolchainMount {
                    host_path: real,
                    add_to_path,
                });
            }
        }
    }

    // Also inspect active PATH entries under host_home that look like version-manager shims
    // (e.g., fnm multishells in /run/user or ~/.local/share/mise)
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let s = dir.to_string_lossy();
            let looks_safe_runtime = s.contains("fnm")
                || s.contains("nvm")
                || s.contains("mise")
                || s.contains("asdf")
                || s.contains("pyenv")
                || s.contains("conda")
                || s.contains("rbenv");
            if looks_safe_runtime && dir.exists() {
                if let Ok(real) = fs::canonicalize(&dir) {
                    if !mounts.iter().any(|m| m.host_path == real) {
                        mounts.push(ToolchainMount {
                            host_path: real,
                            add_to_path: true,
                        });
                    }
                }
            }
        }
    }

    mounts
}

#[derive(Debug, Clone)]
pub struct ToolchainMount {
    pub host_path: PathBuf,
    pub add_to_path: bool,
}
