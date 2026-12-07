use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct GatePaths {
    pub data_root: PathBuf,
    pub sandbox_home: PathBuf,
    pub claude_config_dir: PathBuf,
    pub run_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub shared_claude: bool,
    pub scope_label: String,
}

pub fn data_root() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("SANDBOX_CLAUDE_DATA_DIR") {
        if !override_dir.trim().is_empty() {
            return Ok(PathBuf::from(override_dir));
        }
    }
    let base = dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".local").join("share")))
        .context("unable to determine local data directory")?;
    Ok(base.join("sandbox-claude"))
}

pub fn sanitize_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

/// Derives a deterministic short sandbox ID from the workspace path.
pub fn derive_sandbox_id(workspace: &Path) -> String {
    let base_name = workspace
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace");
    let canonical = workspace.to_string_lossy();
    // FNV-1a 64-bit hash for deterministic short suffix
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in canonical.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{}-{:08x}", sanitize_name(base_name), (hash & 0xffff_ffff) as u32)
}

impl GatePaths {
    pub fn resolve(
        shared_claude: bool,
        pool: &str,
        sandbox_id: Option<&str>,
        workspace: &Path,
    ) -> Result<Self> {
        let root = data_root()?;
        let (sandbox_home, scope_label) = if shared_claude {
            let pool_name = sanitize_name(pool);
            (
                root.join("pools").join(&pool_name).join("home"),
                format!("shared:{}", pool_name),
            )
        } else {
            let id = match sandbox_id {
                Some(s) if !s.trim().is_empty() => sanitize_name(s),
                _ => derive_sandbox_id(workspace),
            };
            (
                root.join("sandboxes").join(&id).join("home"),
                format!("isolated:{}", id),
            )
        };

        let claude_config_dir = sandbox_home.join(".claude");
        let run_dir = root.join("run");
        let logs_dir = root.join("logs");

        Ok(Self {
            data_root: root,
            sandbox_home,
            claude_config_dir,
            run_dir,
            logs_dir,
            shared_claude,
            scope_label,
        })
    }

    /// Creates a hidden temporary staging directory under `pools/.login-staging-<pid>`
    /// so `sc login` can authenticate a fresh account without overwriting an already-logged-in default account.
    pub fn for_staging_login(pid: u32) -> Result<(Self, PathBuf)> {
        let root = data_root()?;
        let staging_root = root.join("pools").join(format!(".login-staging-{}", pid));
        let sandbox_home = staging_root.join("home");
        let claude_config_dir = sandbox_home.join(".claude");
        let run_dir = root.join("run");
        let logs_dir = root.join("logs");

        Ok((
            Self {
                data_root: root,
                sandbox_home,
                claude_config_dir,
                run_dir,
                logs_dir,
                shared_claude: true,
                scope_label: "staging-login".to_string(),
            },
            staging_root,
        ))
    }

    /// Creates isolated directories with strict 0700 permissions and initializes isolated Claude settings.
    pub fn ensure_layout(&self, disable_nested_sandbox: bool) -> Result<()> {
        for dir in [
            &self.data_root,
            &self.sandbox_home,
            &self.claude_config_dir,
            &self.sandbox_home.join(".cache"),
            &self.sandbox_home.join(".config"),
            &self.sandbox_home.join(".local").join("share"),
            &self.sandbox_home.join(".local").join("state"),
            &self.sandbox_home.join("tmp"),
            &self.run_dir,
            &self.logs_dir,
        ] {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create directory {}", dir.display()))?;
        }

        for private_dir in [
            &self.data_root,
            &self.sandbox_home,
            &self.claude_config_dir,
            &self.run_dir,
            &self.logs_dir,
        ] {
            let _ = fs::set_permissions(private_dir, fs::Permissions::from_mode(0o700));
        }

        if disable_nested_sandbox {
            ensure_nested_sandbox_disabled(&self.claude_config_dir)?;
        }

        Ok(())
    }

    pub fn session_control_socket(&self, pid: u32) -> PathBuf {
        self.run_dir.join(format!("session-{}.sock", pid))
    }

    pub fn egress_log_path(&self) -> PathBuf {
        let day = chrono::Local::now().format("%Y%m%d");
        self.logs_dir.join(format!("egress-{}.log", day))
    }

    pub fn killswitch_log_path(&self) -> PathBuf {
        let day = chrono::Local::now().format("%Y%m%d");
        self.logs_dir.join(format!("killswitch-{}.log", day))
    }
}

/// Resolves a daily log filename (`egress-YYYYMMDD.log` or `killswitch-YYYYMMDD.log`)
/// to the current local date so long-running daemons roll over cleanly at midnight.
/// Non-dated paths (such as test temp files) are returned unchanged.
pub fn resolve_daily_log_path(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return path.to_path_buf();
    };
    let Some(stem) = name.strip_suffix(".log") else {
        return path.to_path_buf();
    };
    for prefix in ["egress-", "killswitch-"] {
        if let Some(date_part) = stem.strip_prefix(prefix) {
            if date_part.len() == 8 && date_part.bytes().all(|b| b.is_ascii_digit()) {
                let today = chrono::Local::now().format("%Y%m%d");
                let file_name = format!("{}{}.log", prefix, today);
                return match path.parent() {
                    Some(parent) => parent.join(file_name),
                    None => PathBuf::from(file_name),
                };
            }
        }
    }
    path.to_path_buf()
}

/// Ensures `sandbox.enabled = false` in the isolated `.claude/settings.json` only if not already set,
/// preventing nested `bwrap` inside `bwrap` failures while sandbox-claude provides outer isolation.
fn ensure_nested_sandbox_disabled(claude_config_dir: &Path) -> Result<()> {
    let settings_path = claude_config_dir.join("settings.json");
    if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path).unwrap_or_default();
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(obj) = val.as_object_mut() {
                if !obj.contains_key("sandbox") {
                    obj.insert(
                        "sandbox".to_string(),
                        serde_json::json!({ "enabled": false }),
                    );
                    let formatted = serde_json::to_string_pretty(&val)?;
                    fs::write(&settings_path, formatted)?;
                }
            }
        }
        return Ok(());
    }

    let initial = serde_json::json!({
        "sandbox": {
            "enabled": false
        }
    });
    fs::write(&settings_path, serde_json::to_string_pretty(&initial)?)?;
    Ok(())
}

/// `fs::remove_dir_all` that also deletes trees containing directories the owner cannot write
/// or list: overlayfs `work/work` dirs (created mode `000`), read-only dirs a sandboxed program
/// unpacked, Go module caches, ... On a permission error it adds `u+rwx` to every directory in
/// the tree (never following symlinks, so nothing outside `path` is touched) and retries.
pub fn remove_dir_all_force(path: &Path) -> std::io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            make_tree_owner_writable(path);
            fs::remove_dir_all(path)
        }
        other => other,
    }
}

fn make_tree_owner_writable(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    let mode = meta.permissions().mode();
    if mode & 0o700 != 0o700 {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700));
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                make_tree_owner_writable(&entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_and_isolated_paths_differ() {
        let ws = Path::new("/tmp/my-repo");
        let p_shared_a = GatePaths::resolve(true, "default", None, ws).unwrap();
        let p_shared_b = GatePaths::resolve(true, "default", None, Path::new("/tmp/other")).unwrap();
        assert_eq!(p_shared_a.claude_config_dir, p_shared_b.claude_config_dir);

        let p_iso_a = GatePaths::resolve(false, "default", None, ws).unwrap();
        let p_iso_b = GatePaths::resolve(false, "default", None, Path::new("/tmp/other")).unwrap();
        assert_ne!(p_iso_a.claude_config_dir, p_iso_b.claude_config_dir);
        assert_ne!(p_shared_a.claude_config_dir, p_iso_a.claude_config_dir);
    }

    #[test]
    fn resolve_daily_log_path_rotates_dated_files_only() {
        let today = chrono::Local::now().format("%Y%m%d").to_string();
        let rotated = resolve_daily_log_path(Path::new("/tmp/logs/egress-20200101.log"));
        assert_eq!(
            rotated,
            PathBuf::from(format!("/tmp/logs/egress-{}.log", today))
        );

        let ks_rotated = resolve_daily_log_path(Path::new("/tmp/logs/killswitch-20200101.log"));
        assert_eq!(
            ks_rotated,
            PathBuf::from(format!("/tmp/logs/killswitch-{}.log", today))
        );

        let custom = resolve_daily_log_path(Path::new("/tmp/sandbox-claude-test-egress.log"));
        assert_eq!(
            custom,
            PathBuf::from("/tmp/sandbox-claude-test-egress.log")
        );
    }

    #[test]
    fn remove_dir_all_force_deletes_unwritable_directories() {
        let root = std::env::temp_dir().join(format!("sc-rmforce-{}", std::process::id()));
        let locked = root.join("overlay/work/work");
        let ro = root.join("home/tmp/pkg");
        fs::create_dir_all(locked.join("inner")).unwrap();
        fs::create_dir_all(&ro).unwrap();
        fs::write(ro.join("file"), "x").unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        // A symlink to an outside directory must not get its permissions changed.
        let outside = std::env::temp_dir().join(format!("sc-rmforce-out-{}", std::process::id()));
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o555)).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

        remove_dir_all_force(&root).unwrap();
        assert!(!root.exists());
        let mode = fs::metadata(&outside).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o555);
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_dir_all(&outside);
    }
}
