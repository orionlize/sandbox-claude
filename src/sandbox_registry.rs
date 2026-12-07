//! Discovery and management of sandbox scopes.
//!
//! A *scope* is one persistent sandbox home on the host:
//!
//! | scope label     | directory                        | created by                          |
//! |-----------------|----------------------------------|-------------------------------------|
//! | `shared:<pool>` | `<data_root>/pools/<pool>/home`  | `[claude] shared = true` (default)  |
//! | `isolated:<id>` | `<data_root>/sandboxes/<id>/home`| `[claude] shared = false`           |
//!
//! Besides discovery, this module records
//! - which workspace a scope belongs to (`<scope>/sandbox.json`, refreshed on every launch), and
//! - which live sessions currently use a scope (`<run_dir>/session-<pid>.json`, removed on exit),
//!
//! which is what `sc sandbox list|info|rm` needs to report usage and to refuse deleting a
//! scope that is still in use.

use crate::control::pid_is_alive;
use crate::device_identity::DeviceProfile;
use crate::guest_home_migration::applied_guest_home;
use crate::paths::{derive_sandbox_id, sanitize_name};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Scope metadata file written next to the sandbox home (`<scope>/sandbox.json`).
pub const SANDBOX_META_FILENAME: &str = "sandbox.json";
pub const SANDBOX_META_VERSION: u32 = 1;

/// Live-session registration files in `<run_dir>` (`session-<pid>.json`).
pub const SESSION_FILE_PREFIX: &str = "session-";
pub const SESSION_FILE_SUFFIX: &str = ".json";

/// Prefix of the hidden `sc login` staging directories under `pools/`.
pub const STAGING_DIR_PREFIX: &str = ".login-staging-";
/// Prefix of the hidden `sc login` scratch workspace directories under `pools/`.
pub const LOGIN_WS_DIR_PREFIX: &str = ".login-ws-";

/// Hidden per-process directories under `pools/` left behind when their process died:
/// `sc login` staging/scratch workspaces and `sc sandbox rm` account-pool resets.
const TRANSIENT_DIR_PREFIXES: &[&str] = &[
    STAGING_DIR_PREFIX,
    LOGIN_WS_DIR_PREFIX,
    crate::account::RESET_FRESH_PREFIX,
    crate::account::RESET_TRASH_PREFIX,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    /// Shared account pool: every sandbox of one Claude account uses the same home.
    Shared,
    /// One isolated sandbox per workspace.
    Isolated,
}

impl ScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ScopeKind::Shared => "shared",
            ScopeKind::Isolated => "isolated",
        }
    }

    pub fn label_prefix(self) -> &'static str {
        match self {
            ScopeKind::Shared => "shared:",
            ScopeKind::Isolated => "isolated:",
        }
    }

    fn root_dir(self) -> &'static str {
        match self {
            ScopeKind::Shared => "pools",
            ScopeKind::Isolated => "sandboxes",
        }
    }
}

/// One persistent sandbox scope on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxScope {
    pub kind: ScopeKind,
    /// Pool name (`shared`) or derived sandbox id (`isolated`).
    pub name: String,
    /// `<data_root>/pools/<name>` or `<data_root>/sandboxes/<id>`.
    pub dir: PathBuf,
}

impl SandboxScope {
    pub fn label(&self) -> String {
        format!("{}{}", self.kind.label_prefix(), self.name)
    }

    pub fn home(&self) -> PathBuf {
        self.dir.join("home")
    }

    pub fn claude_config_dir(&self) -> PathBuf {
        self.home().join(".claude")
    }

    pub fn meta_path(&self) -> PathBuf {
        self.dir.join(SANDBOX_META_FILENAME)
    }

    /// Persistent virtual device identity of this scope, if one was generated yet.
    pub fn profile(&self) -> Option<DeviceProfile> {
        crate::device_identity::load_existing_profile(&self.home())
    }

    /// Guest `$HOME` the sandbox home content was last verified against.
    pub fn applied_guest_home(&self) -> Option<String> {
        applied_guest_home(&self.home())
    }

    pub fn meta(&self) -> Option<SandboxMeta> {
        read_meta(&self.meta_path())
    }

    pub fn usage(&self) -> Usage {
        dir_usage(&self.dir)
    }

    /// Fallback "last used" for scopes created before metadata was recorded.
    pub fn dir_mtime(&self) -> Option<std::time::SystemTime> {
        fs::metadata(&self.dir).and_then(|m| m.modified()).ok()
    }
}

/// Which workspace a scope belongs to, refreshed on every launch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxMeta {
    pub version: u32,
    pub scope: String,
    pub workspace: String,
    pub first_seen: String,
    pub last_used: String,
}

/// A live sandbox session currently using a scope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveSession {
    pub pid: u32,
    pub scope: String,
    pub workspace: String,
    pub started: String,
}

/// Removes the session registration file when the session ends.
#[derive(Debug)]
pub struct SessionRegistration {
    path: PathBuf,
}

impl SessionRegistration {
    pub fn register(run_dir: &Path, pid: u32, scope: &str, workspace: &Path) -> Result<Self> {
        fs::create_dir_all(run_dir)
            .with_context(|| format!("failed to create run directory {}", run_dir.display()))?;
        let path = run_dir.join(format!("{SESSION_FILE_PREFIX}{pid}{SESSION_FILE_SUFFIX}"));
        let session = ActiveSession {
            pid,
            scope: scope.to_string(),
            workspace: workspace.to_string_lossy().into_owned(),
            started: now_rfc3339(),
        };
        write_private_json(&path, &session)?;
        Ok(Self { path })
    }
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Live sessions registered in `run_dir`; registrations of dead processes are cleaned up.
pub fn active_sessions(run_dir: &Path) -> Vec<ActiveSession> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(run_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(SESSION_FILE_PREFIX) || !name.ends_with(SESSION_FILE_SUFFIX) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(session) = serde_json::from_str::<ActiveSession>(&raw) else {
            continue;
        };
        if pid_is_alive(session.pid) {
            out.push(session);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    out.sort_by_key(|s| s.pid);
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub bytes: u64,
    pub files: usize,
}

/// Disk usage of a directory tree (symlinks are counted, never followed).
pub fn dir_usage(path: &Path) -> Usage {
    let mut usage = Usage::default();
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                usage.bytes = usage.bytes.saturating_add(meta.len());
                usage.files += 1;
            }
        }
    }
    usage
}

pub fn scope_dir(data_root: &Path, kind: ScopeKind, name: &str) -> PathBuf {
    data_root.join(kind.root_dir()).join(name)
}

/// Every sandbox scope under `data_root`: shared pools first, then isolated sandboxes, each
/// sorted by name. Hidden directories (e.g. `sc login` staging) are not scopes.
pub fn discover_scopes(data_root: &Path) -> Result<Vec<SandboxScope>> {
    let mut out = Vec::new();
    for kind in [ScopeKind::Shared, ScopeKind::Isolated] {
        let root = data_root.join(kind.root_dir());
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut scopes: Vec<SandboxScope> = Vec::new();
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            scopes.push(SandboxScope {
                kind,
                dir: entry.path(),
                name,
            });
        }
        scopes.sort_by(|a, b| a.name.cmp(&b.name));
        out.extend(scopes);
    }
    Ok(out)
}

/// Resolves a user-supplied scope reference:
/// - `shared:<pool>` / `isolated:<id>` (explicit),
/// - a bare pool / sandbox name (pool wins; ambiguous names must be qualified),
/// - a workspace path (maps to the isolated sandbox derived from it).
pub fn resolve_scope(data_root: &Path, arg: &str) -> Result<SandboxScope> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        bail!("scope must not be empty");
    }

    if let Some(name) = trimmed.strip_prefix(ScopeKind::Shared.label_prefix()) {
        return existing_scope(data_root, ScopeKind::Shared, name);
    }
    if let Some(name) = trimmed.strip_prefix(ScopeKind::Isolated.label_prefix()) {
        return existing_scope(data_root, ScopeKind::Isolated, name);
    }

    if trimmed == "." || trimmed == ".." || trimmed == "~" || trimmed.contains('/') {
        let expanded = if trimmed == "~" {
            dirs::home_dir().unwrap_or_else(|| PathBuf::from(trimmed))
        } else if let Some(rest) = trimmed.strip_prefix("~/") {
            dirs::home_dir()
                .map(|h| h.join(rest))
                .unwrap_or_else(|| PathBuf::from(trimmed))
        } else {
            PathBuf::from(trimmed)
        };
        let workspace = fs::canonicalize(&expanded)
            .with_context(|| format!("workspace `{}` does not exist", trimmed))?;
        let id = derive_sandbox_id(&workspace);
        let scope = SandboxScope {
            kind: ScopeKind::Isolated,
            dir: scope_dir(data_root, ScopeKind::Isolated, &id),
            name: id,
        };
        if !scope.dir.is_dir() {
            bail!(
                "no isolated sandbox exists for workspace `{}` (expected {})",
                workspace.display(),
                scope.dir.display()
            );
        }
        return Ok(scope);
    }

    let name = sanitize_name(trimmed);
    let shared = existing_scope(data_root, ScopeKind::Shared, &name);
    let isolated = existing_scope(data_root, ScopeKind::Isolated, &name);
    match (shared, isolated) {
        (Ok(s), Err(_)) => Ok(s),
        (Err(_), Ok(i)) => Ok(i),
        (Ok(_), Ok(_)) => bail!(
            "`{name}` matches both a shared pool and an isolated sandbox; qualify it as `shared:{name}` or `isolated:{name}`"
        ),
        (Err(_), Err(_)) => bail!(
            "no sandbox scope `{name}` (looked for {} and {})",
            scope_dir(data_root, ScopeKind::Shared, &name).display(),
            scope_dir(data_root, ScopeKind::Isolated, &name).display()
        ),
    }
}

fn existing_scope(data_root: &Path, kind: ScopeKind, name: &str) -> Result<SandboxScope> {
    let name = sanitize_name(name);
    if name.is_empty() {
        bail!("scope name must not be empty");
    }
    let dir = scope_dir(data_root, kind, &name);
    if !dir.is_dir() {
        bail!(
            "sandbox scope `{}{}` does not exist ({})",
            kind.label_prefix(),
            name,
            dir.display()
        );
    }
    Ok(SandboxScope { kind, name, dir })
}

/// Records (or refreshes) the scope metadata written next to the sandbox home on every launch.
pub fn record_scope_launch(sandbox_home: &Path, scope_label: &str, workspace: &Path) -> Result<()> {
    let dir = sandbox_home.parent().unwrap_or(sandbox_home);
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create directory {}", dir.display()))?;
    let path = dir.join(SANDBOX_META_FILENAME);
    let now = now_rfc3339();
    let first_seen = read_meta(&path)
        .map(|m| m.first_seen)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| now.clone());
    let meta = SandboxMeta {
        version: SANDBOX_META_VERSION,
        scope: scope_label.to_string(),
        workspace: workspace.to_string_lossy().into_owned(),
        first_seen,
        last_used: now,
    };
    write_private_json(&path, &meta)
}

pub fn read_meta(path: &Path) -> Option<SandboxMeta> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<SandboxMeta>(&raw).ok()
}

/// Best-effort removal of the hidden per-process directories under `pools/` whose process died
/// mid-way (`sc login` staging, `sc sandbox rm` account-pool resets). Run automatically by the
/// commands that create them; directories of live processes are never touched.
pub fn clean_stale_transient_dirs(data_root: &Path) {
    for dir in stale_staging_dirs(data_root) {
        let _ = crate::paths::remove_dir_all_force(&dir);
    }
}

/// Hidden per-process directories under `pools/` whose owning process is gone.
pub fn stale_staging_dirs(data_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(data_root.join(ScopeKind::Shared.root_dir())) else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let Some(pid) = TRANSIENT_DIR_PREFIXES
            .iter()
            .find_map(|prefix| name.strip_prefix(prefix))
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if !pid_is_alive(pid) {
            out.push(entry.path());
        }
    }
    out.sort();
    out
}

/// Guards `rm`: a scope directory must be a real directory that is a direct child of
/// `<data_root>/pools` or `<data_root>/sandboxes`, so nothing outside the data root (and no
/// symlink / hidden staging directory) can ever be deleted through `sc sandbox rm`.
pub fn ensure_removable(data_root: &Path, scope: &SandboxScope) -> Result<()> {
    let root = data_root.join(scope.kind.root_dir());
    let parent = scope.dir.parent().unwrap_or(Path::new(""));
    let root_canon = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let parent_canon = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    if parent_canon != root_canon {
        bail!(
            "refusing to remove `{}`: it is not a direct child of {}",
            scope.dir.display(),
            root.display()
        );
    }
    if scope.name.is_empty() || scope.name.contains('/') || scope.name.starts_with('.') {
        bail!(
            "refusing to remove scope `{}`: invalid scope name",
            scope.label()
        );
    }
    let meta = fs::symlink_metadata(&scope.dir)
        .with_context(|| format!("{} does not exist", scope.dir.display()))?;
    if !meta.file_type().is_dir() {
        bail!(
            "refusing to remove `{}`: it is not a real directory",
            scope.dir.display()
        );
    }
    Ok(())
}

/// Human-readable size (`0 B`, `1.2 KiB`, `701.2 MiB`, …).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// RFC 3339 timestamp in local time, or the raw value when it cannot be parsed.
pub fn format_timestamp(raw: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| raw.to_string())
}

pub fn now_rfc3339() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sandbox-claude-registry-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_scope(root: &Path, kind: ScopeKind, name: &str) -> SandboxScope {
        let dir = scope_dir(root, kind, name);
        fs::create_dir_all(dir.join("home/.claude")).unwrap();
        SandboxScope {
            kind,
            name: name.to_string(),
            dir,
        }
    }

    /// A PID that is guaranteed to be gone (a reaped child process). `u32::MAX` cannot be used:
    /// `kill(-1, 0)` succeeds, so `pid_is_alive` reports it as alive.
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(!pid_is_alive(pid));
        pid
    }

    #[test]
    fn discovers_pools_and_isolated_sandboxes_but_skips_hidden_dirs() {
        let root = temp_root("discover");
        make_scope(&root, ScopeKind::Shared, "default");
        make_scope(&root, ScopeKind::Shared, "work");
        make_scope(&root, ScopeKind::Isolated, "demo-1a2b3c4d");
        fs::create_dir_all(scope_dir(&root, ScopeKind::Shared, ".login-staging-4242")).unwrap();

        let scopes = discover_scopes(&root).unwrap();
        let labels: Vec<String> = scopes.iter().map(SandboxScope::label).collect();
        assert_eq!(
            labels,
            vec![
                "shared:default".to_string(),
                "shared:work".to_string(),
                "isolated:demo-1a2b3c4d".to_string(),
            ]
        );
        assert_eq!(
            scopes[0].claude_config_dir(),
            root.join("pools/default/home/.claude")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_explicit_bare_and_workspace_references() {
        let root = temp_root("resolve");
        make_scope(&root, ScopeKind::Shared, "work");
        make_scope(&root, ScopeKind::Isolated, "solo-00000000");

        assert_eq!(
            resolve_scope(&root, "shared:work").unwrap().label(),
            "shared:work"
        );
        assert_eq!(resolve_scope(&root, "work").unwrap().label(), "shared:work");
        assert_eq!(
            resolve_scope(&root, "solo-00000000").unwrap().label(),
            "isolated:solo-00000000"
        );
        assert!(resolve_scope(&root, "missing").is_err());

        // A workspace path maps to the isolated sandbox derived from it.
        let ws = root.join("project");
        fs::create_dir_all(&ws).unwrap();
        let id = derive_sandbox_id(&fs::canonicalize(&ws).unwrap());
        make_scope(&root, ScopeKind::Isolated, &id);
        assert_eq!(
            resolve_scope(&root, ws.to_str().unwrap()).unwrap().label(),
            format!("isolated:{id}")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ambiguous_bare_names_must_be_qualified() {
        let root = temp_root("ambiguous");
        make_scope(&root, ScopeKind::Shared, "dup");
        make_scope(&root, ScopeKind::Isolated, "dup");

        let err = resolve_scope(&root, "dup").unwrap_err().to_string();
        assert!(err.contains("shared:dup"), "{err}");
        assert!(err.contains("isolated:dup"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scope_metadata_keeps_first_seen_and_tracks_the_workspace() {
        let root = temp_root("meta");
        let scope = make_scope(&root, ScopeKind::Isolated, "demo-1a2b3c4d");

        record_scope_launch(&scope.home(), &scope.label(), Path::new("/tmp/one")).unwrap();
        let first = scope.meta().unwrap();
        assert_eq!(first.workspace, "/tmp/one");
        assert_eq!(first.scope, "isolated:demo-1a2b3c4d");

        record_scope_launch(&scope.home(), &scope.label(), Path::new("/tmp/two")).unwrap();
        let second = scope.meta().unwrap();
        assert_eq!(second.workspace, "/tmp/two");
        assert_eq!(second.first_seen, first.first_seen);
        assert!(second.last_used >= first.last_used);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn session_registration_tracks_live_sessions_and_cleans_dead_ones() {
        let root = temp_root("sessions");
        let run_dir = root.join("run");
        fs::create_dir_all(&run_dir).unwrap();

        {
            let _reg = SessionRegistration::register(
                &run_dir,
                std::process::id(),
                "shared:default",
                Path::new("/tmp/ws"),
            )
            .unwrap();
            let live = active_sessions(&run_dir);
            assert_eq!(live.len(), 1);
            assert_eq!(live[0].scope, "shared:default");
            assert_eq!(live[0].workspace, "/tmp/ws");
        }
        // Dropping the registration removes the file.
        assert!(active_sessions(&run_dir).is_empty());

        // A registration left behind by a dead process is pruned.
        let dead = ActiveSession {
            pid: dead_pid(),
            scope: "shared:default".into(),
            workspace: "/tmp/ws".into(),
            started: now_rfc3339(),
        };
        fs::write(
            run_dir.join(format!("{SESSION_FILE_PREFIX}{}.json", dead.pid)),
            serde_json::to_vec(&dead).unwrap(),
        )
        .unwrap();
        assert!(active_sessions(&run_dir).is_empty());
        assert!(
            !run_dir
                .join(format!("{SESSION_FILE_PREFIX}{}.json", dead.pid))
                .exists()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_staging_dirs_are_detected_by_dead_pid() {
        let root = temp_root("staging");
        let live = scope_dir(
            &root,
            ScopeKind::Shared,
            &format!("{STAGING_DIR_PREFIX}{}", std::process::id()),
        );
        let dead = scope_dir(
            &root,
            ScopeKind::Shared,
            &format!("{STAGING_DIR_PREFIX}{}", dead_pid()),
        );
        fs::create_dir_all(&live).unwrap();
        fs::create_dir_all(&dead).unwrap();

        assert_eq!(stale_staging_dirs(&root), vec![dead]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_removable_only_accepts_direct_scope_directories() {
        let root = temp_root("removable");
        let scope = make_scope(&root, ScopeKind::Shared, "work");
        ensure_removable(&root, &scope).unwrap();

        // Outside the data root.
        let outside = SandboxScope {
            kind: ScopeKind::Shared,
            name: "elsewhere".into(),
            dir: root.join("elsewhere"),
        };
        fs::create_dir_all(&outside.dir).unwrap();
        assert!(ensure_removable(&root, &outside).is_err());

        // A symlink is never removable, even inside `pools/`.
        let link = root.join("pools/linked");
        std::os::unix::fs::symlink(&outside.dir, &link).unwrap();
        let linked = SandboxScope {
            kind: ScopeKind::Shared,
            name: "linked".into(),
            dir: link,
        };
        assert!(ensure_removable(&root, &linked).is_err());

        // Hidden staging directories are not removable scopes.
        let staging = SandboxScope {
            kind: ScopeKind::Shared,
            name: ".login-staging-1".into(),
            dir: scope_dir(&root, ScopeKind::Shared, ".login-staging-1"),
        };
        fs::create_dir_all(&staging.dir).unwrap();
        assert!(ensure_removable(&root, &staging).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn usage_counts_files_without_following_symlinks() {
        let root = temp_root("usage");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.txt"), vec![0u8; 10]).unwrap();
        fs::write(root.join("sub/b.txt"), vec![0u8; 5]).unwrap();
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("link")).unwrap();

        let usage = dir_usage(&root);
        assert_eq!(usage.files, 3);
        assert!(usage.bytes >= 15);
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");

        let _ = fs::remove_dir_all(&root);
    }
}
