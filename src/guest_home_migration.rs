//! Keeps absolute guest-`$HOME` references inside a sandbox home in sync with the guest home the
//! backends currently mount it at.
//!
//! The sandbox home is a persistent host directory that the backends bind-mount at the guest
//! `$HOME`: `/home/<virtual user>` while device-fingerprint masking is on, `/home/sandbox`
//! otherwise. Rotating the device fingerprint (`sc account identity --rotate`) or toggling
//! `[privacy]` changes that guest path, while everything that was installed *inside* the sandbox
//! keeps pointing at the old one — most visibly the absolute symlink the Claude Code installer
//! leaves behind:
//!
//! ```text
//! ~/.local/bin/claude -> /home/adam/.local/share/claude/versions/2.1.337
//! ```
//!
//! Once the sandbox home is mounted at `/home/ryan` instead, that link dangles and the freshly
//! generated user can no longer reach anything the previous one installed, even though the payload
//! is still sitting in the sandbox home on the host. This module rewrites those stale references
//! (absolute symlink targets plus plain-text config/state files) so a rotated identity keeps
//! working, and records the applied guest home so the rewrite happens exactly once.
//!
//! Deliberately *not* touched: binaries and files larger than [`MAX_TEXT_FILE_BYTES`], anything
//! under a `.git` directory or more than [`MAX_WALK_DEPTH`] levels deep, and cache entries whose
//! *file name* embeds the old path (e.g. nvim's `%2fhome%2fadam%2f…luac`) — those are stale caches
//! that regenerate themselves.
//!
//! The sandbox home is written by sandboxed code — possibly by another session of the same account
//! while this runs — so every read and write goes through directory descriptors and never follows
//! a symlink (see [`walk_entries`]).

use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// File (next to `device-profile.json`) recording the guest `$HOME` the sandbox home content was
/// last verified against.
pub const GUEST_HOME_STATE_FILENAME: &str = "guest-home.state";

/// Largest file whose content is scanned / rewritten. Binaries such as the ~400 MB `claude`
/// payload are never read.
const MAX_TEXT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Upper bound for the one-off content scan performed when a sandbox home has to be migrated.
const MAX_SCAN_BYTES: u64 = 1024 * 1024 * 1024;

/// Deepest directory level below the sandbox home that is walked (one open descriptor per level).
const MAX_WALK_DEPTH: usize = 128;

/// Guest user of the fallback guest home used when the host OS identity is not masked.
const FALLBACK_GUEST_USER: &str = "sandbox";

/// What a guest-home migration changed inside a sandbox home.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestHomeSync {
    /// Guest home the sandbox home is now consistent with.
    pub guest_home: String,
    /// Previous guest homes whose references were rewritten.
    pub migrated_homes: Vec<String>,
    /// Absolute symlinks re-pointed at the new guest home.
    pub symlinks_rewritten: usize,
    /// Plain-text files whose stale references were rewritten.
    pub files_rewritten: usize,
    /// Entries that could not be read / rewritten (migration is best effort).
    pub failures: usize,
}

impl GuestHomeSync {
    fn new(guest_home: &str) -> Self {
        Self {
            guest_home: guest_home.to_string(),
            ..Default::default()
        }
    }

    /// True when nothing inside the sandbox home had to change.
    pub fn is_noop(&self) -> bool {
        self.symlinks_rewritten == 0 && self.files_rewritten == 0
    }

    /// One-line human summary, or `None` when nothing had to change.
    pub fn summary(&self) -> Option<String> {
        if self.is_noop() {
            return None;
        }
        let from = if self.migrated_homes.is_empty() {
            "a previous guest home".to_string()
        } else {
            self.migrated_homes
                .iter()
                .map(|h| format!("`{h}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        Some(format!(
            "rewrote {} symlink(s) and {} file(s) inside the sandbox home from {} to `{}`",
            self.symlinks_rewritten, self.files_rewritten, from, self.guest_home
        ))
    }

    fn record(&mut self, old_guest_home: &str, other: GuestHomeSync) {
        if !other.is_noop() && !self.migrated_homes.iter().any(|h| h == old_guest_home) {
            self.migrated_homes.push(old_guest_home.to_string());
        }
        self.symlinks_rewritten += other.symlinks_rewritten;
        self.files_rewritten += other.files_rewritten;
        self.failures += other.failures;
    }
}

/// Path of the state file that records the applied guest home for `<sandbox_home>`.
pub fn state_path_for_sandbox_home(sandbox_home: &Path) -> PathBuf {
    sandbox_home
        .parent()
        .unwrap_or(sandbox_home)
        .join(GUEST_HOME_STATE_FILENAME)
}

/// Guest home the sandbox home content was last verified against, if recorded.
pub fn applied_guest_home(sandbox_home: &Path) -> Option<String> {
    let raw = fs::read_to_string(state_path_for_sandbox_home(sandbox_home)).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn write_applied_guest_home(sandbox_home: &Path, guest_home: &str) -> Result<()> {
    let path = state_path_for_sandbox_home(sandbox_home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    fs::write(&path, format!("{guest_home}\n"))
        .with_context(|| format!("failed to write guest home state {}", path.display()))?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Brings every stale guest-home reference inside `sandbox_home` up to date with `new_guest_home`.
///
/// `known_previous_guest_home` is the authoritative previous guest home when the caller knows it
/// (a rotation reads the old profile before overwriting it). Otherwise stale homes are recovered
/// heuristically from the sandbox home itself, which is what repairs homes that were rotated
/// before this migration existed.
///
/// Returns quickly (no filesystem walk) when the recorded guest home already matches.
pub fn sync_guest_home_references(
    sandbox_home: &Path,
    new_guest_home: &str,
    known_previous_guest_home: Option<&str>,
) -> Result<GuestHomeSync> {
    let mut sync = GuestHomeSync::new(new_guest_home);
    if !sandbox_home.is_dir() {
        return Ok(sync);
    }

    let applied = applied_guest_home(sandbox_home);
    let up_to_date = applied.as_deref() == Some(new_guest_home);
    if up_to_date && known_previous_guest_home.is_none() {
        // Fast path: nothing changed since the last sync, so skip the walk entirely.
        return Ok(sync);
    }

    let mut stale: BTreeSet<String> = BTreeSet::new();
    for candidate in [known_previous_guest_home, applied.as_deref()]
        .into_iter()
        .flatten()
    {
        if candidate != new_guest_home {
            stale.insert(candidate.to_string());
        }
    }
    stale.extend(collect_stale_guest_homes(
        sandbox_home,
        new_guest_home,
        true,
    ));

    for old in &stale {
        let result = migrate_guest_home(sandbox_home, old, new_guest_home);
        sync.record(old, result);
    }

    // Only advance `guest-home.state` when every entry succeeded, so partial failures retry next launch.
    if sync.failures == 0 {
        write_applied_guest_home(sandbox_home, new_guest_home)?;
    }
    Ok(sync)
}

/// Rewrites every absolute symlink and plain-text reference to `old_guest_home` inside
/// `sandbox_home` so it points at `new_guest_home`.
///
/// Symlinks are only re-pointed when the relative remainder actually exists inside the sandbox
/// home, so links to real guest paths outside it (configured `[[filesystem.mounts]]` targets) are
/// left alone.
pub fn migrate_guest_home(
    sandbox_home: &Path,
    old_guest_home: &str,
    new_guest_home: &str,
) -> GuestHomeSync {
    let mut sync = GuestHomeSync::new(new_guest_home);
    let (Some(old_user), Some(new_user)) = (
        guest_home_user(old_guest_home),
        guest_home_user(new_guest_home),
    ) else {
        return sync;
    };
    if old_user == new_user {
        return sync;
    }

    let root = match Dir::open_root(sandbox_home) {
        Ok(root) => root,
        Err(err) => {
            if err.kind() != std::io::ErrorKind::NotFound {
                sync.failures += 1;
            }
            return sync;
        }
    };
    walk_entries(&root, &mut |dir, name, kind| match kind {
        Kind::Symlink => {
            match rewrite_stale_symlink(&root, dir, name, old_guest_home, new_guest_home) {
                Ok(true) => sync.symlinks_rewritten += 1,
                Ok(false) => {}
                Err(_) => sync.failures += 1,
            }
        }
        Kind::File => match rewrite_stale_text_file(dir, name, old_user, new_user) {
            Ok(true) => sync.files_rewritten += 1,
            Ok(false) => {}
            Err(_) => sync.failures += 1,
        },
        Kind::Dir | Kind::Other => {}
    });

    sync
}

/// Collects guest homes other than `current_guest_home` that the sandbox home still references.
///
/// Only names that look like a virtual guest user are considered, and only when the referenced
/// remainder exists inside the sandbox home — that keeps plugin test fixtures (`/home/alice/...`)
/// and host paths out of the result.
///
/// With `deep = false` only symlink targets are inspected (cheap); with `deep = true` plain-text
/// file contents are scanned as well.
pub fn collect_stale_guest_homes(
    sandbox_home: &Path,
    current_guest_home: &str,
    deep: bool,
) -> BTreeSet<String> {
    let current_user = guest_home_user(current_guest_home).unwrap_or_default();
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut budget = MAX_SCAN_BYTES;
    let Ok(root) = Dir::open_root(sandbox_home) else {
        return found;
    };

    walk_entries(&root, &mut |dir, name, kind| {
        if kind == Kind::Symlink {
            let Ok(target) = dir.read_link(name) else {
                return;
            };
            let Some(target) = target.to_str() else {
                return;
            };
            if let Some((user, rest)) = split_guest_home_ref(target)
                && user != current_user
                && is_plausible_guest_user(user)
                && sandbox_home_has(&root, rest)
            {
                found.insert(format!("/home/{user}"));
            }
        } else if deep && kind == Kind::File && !is_history_or_transcript_file(name) {
            let Ok(Some((bytes, _))) = dir.read_file(name, MAX_TEXT_FILE_BYTES.min(budget)) else {
                return;
            };
            budget = budget.saturating_sub(bytes.len() as u64);
            if !looks_like_text(&bytes) {
                return;
            }
            let Ok(text) = String::from_utf8(bytes) else {
                return;
            };
            collect_stale_from_text(&text, &root, current_user, &mut found);
        }
    });

    found
}

fn collect_stale_from_text(
    text: &str,
    sandbox_home: &Dir,
    current_user: &str,
    out: &mut BTreeSet<String>,
) {
    const PREFIX: &str = "/home/";
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while let Some(pos) = text[idx..].find(PREFIX) {
        let start = idx + pos;
        let user_start = start + PREFIX.len();
        if user_start >= text.len() {
            break;
        }
        let user_end = scan_user_segment(bytes, user_start);
        idx = next_char_boundary(
            text,
            if user_end > user_start {
                user_end
            } else {
                (user_start + 1).min(text.len())
            },
        );

        let user = &text[user_start..user_end];
        if user.is_empty() || user == current_user || !is_plausible_guest_user(user) {
            continue;
        }
        if start > 0 && is_path_word_byte(bytes[start - 1]) {
            // Part of a longer path / URL (e.g. `https://example.com/home/adam`), not a guest home.
            continue;
        }
        let rest = &text[user_end..scan_path_bytes(bytes, user_end)];
        if sandbox_home_has(sandbox_home, rest) {
            out.insert(format!("/home/{user}"));
        }
    }
}

fn rewrite_stale_symlink(
    root: &Dir,
    dir: &Dir,
    name: &OsStr,
    old_guest_home: &str,
    new_guest_home: &str,
) -> Result<bool> {
    let target = dir.read_link(name)?;
    let Some(target) = target.to_str() else {
        return Ok(false);
    };
    let Some(rest) = strip_guest_home_prefix(target, old_guest_home) else {
        return Ok(false);
    };
    if !sandbox_home_has(root, rest) {
        return Ok(false);
    }
    let new_target = format!("{new_guest_home}{rest}");
    if new_target == target {
        return Ok(false);
    }
    dir.replace_symlink(name, OsStr::new(&new_target))
        .with_context(|| format!("failed to replace symlink {}", name.to_string_lossy()))?;
    Ok(true)
}

fn rewrite_stale_text_file(dir: &Dir, name: &OsStr, old_user: &str, new_user: &str) -> Result<bool> {
    // Never blindly rewrite chat transcripts or shell command histories (which may legitimately
    // quote `/home/dev` or `/home/sandbox` in prose/code).
    if is_history_or_transcript_file(name) {
        return Ok(false);
    }
    let Some((bytes, mode)) = dir.read_file(name, MAX_TEXT_FILE_BYTES)? else {
        return Ok(false);
    };
    if !looks_like_text(&bytes) {
        return Ok(false);
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(false);
    };
    let Some(updated) = replace_guest_home_refs(&text, old_user, new_user) else {
        return Ok(false);
    };
    dir.replace_file(name, updated.as_bytes(), mode)
        .with_context(|| format!("failed to rewrite {}", name.to_string_lossy()))?;
    Ok(true)
}

/// Plain-text guard: only tab / newline / carriage return / form feed may appear as control bytes.
/// Binaries (Lua bytecode, object files, databases, …) carry other control bytes and are never
/// rewritten — a length-changing substitution would corrupt them.
fn looks_like_text(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| {
        matches!(b, b'\t' | b'\n' | b'\r' | 0x0c) || (0x20..0x7f).contains(&b) || b >= 0x80
    })
}

/// Replaces every `/home/<old_user>` reference (with a path boundary on both sides) by
/// `/home/<new_user>`. Returns `None` when the text contains no such reference.
fn replace_guest_home_refs(text: &str, old_user: &str, new_user: &str) -> Option<String> {
    let needle = format!("/home/{old_user}");
    if !text.contains(&needle) {
        return None;
    }
    let replacement = format!("/home/{new_user}");
    let bytes = text.as_bytes();

    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;
    let mut changed = false;
    while let Some(pos) = text[idx..].find(&needle) {
        let start = idx + pos;
        let end = start + needle.len();
        out.push_str(&text[idx..start]);

        let prev_ok = start == 0 || !is_path_word_byte(bytes[start - 1]);
        let next_ok = end == bytes.len() || !is_path_word_byte(bytes[end]);
        if prev_ok && next_ok {
            out.push_str(&replacement);
            changed = true;
        } else {
            out.push_str(&needle);
        }
        idx = end;
    }
    out.push_str(&text[idx..]);

    changed.then_some(out)
}

fn is_history_or_transcript_file(name: &OsStr) -> bool {
    let s = name.to_string_lossy();
    matches!(
        s.as_ref(),
        "history.jsonl" | ".bash_history" | ".zsh_history" | "fish_history"
    ) || s.ends_with(".jsonl")
}

/// Walks every entry below `root` without following symlinks; `.git` directories, `.claude/projects`
/// chat transcripts, and anything deeper than [`MAX_WALK_DEPTH`] directories are skipped.
///
/// Every operation is relative to a directory descriptor opened with `O_NOFOLLOW` from its
/// parent's descriptor. The sandbox home stays writable for every running session of the same
/// account, so a session may rename a directory or swap it for a symlink to a host path while the
/// walk runs; a path-based walk would then read and rewrite host files through that symlink. With
/// descriptors, a swapped-in symlink is never opened, and a directory that was already opened is
/// worked on wherever it was moved to — always inside the sandbox home. One descriptor is open
/// per directory level, so the depth limit also bounds the descriptors in use.
fn walk_entries(root: &Dir, visit: &mut dyn FnMut(&Dir, &OsStr, Kind)) {
    fn walk(dir: &Dir, depth: usize, in_claude_dir: bool, visit: &mut dyn FnMut(&Dir, &OsStr, Kind)) {
        let Ok(entries) = dir.entries() else {
            return;
        };
        for (name, kind) in entries {
            visit(dir, &name, kind);
            let skip_dir = name == ".git" || (in_claude_dir && name == "projects");
            if kind == Kind::Dir
                && !skip_dir
                && depth < MAX_WALK_DEPTH
                && let Ok(sub) = dir.open_dir(&name)
            {
                let child_in_claude = depth == 0 && name == ".claude";
                walk(&sub, depth + 1, child_in_claude, visit);
            }
        }
    }
    walk(root, 0, false, visit);
}

/// Entry kinds as reported by `readdir` (symlinks are never followed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    Symlink,
    Other,
}

/// An open directory; every operation on it is relative to its descriptor and never follows a
/// symlink in the final path component.
struct Dir {
    fd: OwnedFd,
}

fn c_name(name: &OsStr) -> std::io::Result<CString> {
    if name.is_empty() || name.as_bytes().contains(&b'/') {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    CString::new(name.as_bytes()).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
}

fn cvt(ret: libc::c_int) -> std::io::Result<libc::c_int> {
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn kind_of_mode(mode: u32) -> Kind {
    match mode & (libc::S_IFMT as u32) {
        m if m == libc::S_IFDIR as u32 => Kind::Dir,
        m if m == libc::S_IFREG as u32 => Kind::File,
        m if m == libc::S_IFLNK as u32 => Kind::Symlink,
        _ => Kind::Other,
    }
}

impl Dir {
    /// Opens the sandbox home itself. Its path is chosen by the host and sandboxed code cannot
    /// replace it (it is the mount point of the guest `$HOME`), so it may be reached via symlinks.
    fn open_root(path: &Path) -> std::io::Result<Dir> {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = cvt(unsafe { libc::open(c.as_ptr(), flags) })?;
        Ok(Dir {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    fn open_dir(&self, name: &OsStr) -> std::io::Result<Dir> {
        let c = c_name(name)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = cvt(unsafe { libc::openat(self.fd.as_raw_fd(), c.as_ptr(), flags) })?;
        Ok(Dir {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    /// Entries other than `.` / `..`, with their `readdir` type (`lstat` when unknown).
    fn entries(&self) -> std::io::Result<Vec<(OsString, Kind)>> {
        let dup = cvt(unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
        let dirp = unsafe { libc::fdopendir(dup) };
        if dirp.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(dup) };
            return Err(err);
        }
        unsafe { libc::rewinddir(dirp) };
        let mut out = Vec::new();
        loop {
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            let (name, d_type) = unsafe {
                (
                    CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes().to_vec(),
                    (*ent).d_type,
                )
            };
            if name == b"." || name == b".." {
                continue;
            }
            let name = OsString::from_vec(name);
            let kind = match d_type {
                libc::DT_DIR => Kind::Dir,
                libc::DT_REG => Kind::File,
                libc::DT_LNK => Kind::Symlink,
                libc::DT_UNKNOWN => self.kind_of(&name).unwrap_or(Kind::Other),
                _ => Kind::Other,
            };
            out.push((name, kind));
        }
        unsafe { libc::closedir(dirp) };
        Ok(out)
    }

    fn kind_of(&self, name: &OsStr) -> std::io::Result<Kind> {
        let c = c_name(name)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        cvt(unsafe {
            libc::fstatat(self.fd.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
        })?;
        Ok(kind_of_mode(st.st_mode as u32))
    }

    fn read_link(&self, name: &OsStr) -> std::io::Result<PathBuf> {
        let c = c_name(name)?;
        let mut buf = vec![0u8; 256];
        loop {
            let n = unsafe {
                libc::readlinkat(
                    self.fd.as_raw_fd(),
                    c.as_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let n = n as usize;
            if n < buf.len() {
                buf.truncate(n);
                return Ok(PathBuf::from(OsString::from_vec(buf)));
            }
            if buf.len() >= 1 << 16 {
                return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
            }
            buf.resize(buf.len() * 2, 0);
        }
    }

    /// Content and permission bits of a regular file no larger than `limit`; `None` for anything
    /// else (symlinks, FIFOs, devices, directories, larger files). Never blocks on special files.
    fn read_file(&self, name: &OsStr, limit: u64) -> std::io::Result<Option<(Vec<u8>, u32)>> {
        let c = c_name(name)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = match cvt(unsafe { libc::openat(self.fd.as_raw_fd(), c.as_ptr(), flags) }) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.file_type().is_file() || meta.len() > limit {
            return Ok(None);
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Ok(None);
        }
        Ok(Some((bytes, meta.permissions().mode() & 0o777)))
    }

    /// Fresh, unpredictable sibling name for an atomic replace.
    fn temp_name(name: &OsStr) -> OsString {
        let mut tmp = OsString::from(".");
        tmp.push(name);
        tmp.push(format!(".sc-guest-home-{:016x}.tmp", rand::random::<u64>()));
        tmp
    }

    /// Atomically replaces `name` with `content`: the data goes to a new file created with
    /// `O_EXCL | O_NOFOLLOW` in this directory, which is then renamed over `name`.
    fn replace_file(&self, name: &OsStr, content: &[u8], mode: u32) -> std::io::Result<()> {
        let tmp = Self::temp_name(name);
        let c_tmp = c_name(&tmp)?;
        let c_dst = c_name(name)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = cvt(unsafe {
            libc::openat(self.fd.as_raw_fd(), c_tmp.as_ptr(), flags, 0o600 as libc::c_uint)
        })?;
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        let written = file
            .write_all(content)
            .and_then(|_| file.set_permissions(fs::Permissions::from_mode(mode & 0o777)));
        drop(file);
        let renamed = written.and_then(|_| {
            cvt(unsafe {
                libc::renameat(
                    self.fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    self.fd.as_raw_fd(),
                    c_dst.as_ptr(),
                )
            })
            .map(|_| ())
        });
        if renamed.is_err() {
            unsafe { libc::unlinkat(self.fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
        }
        renamed
    }

    /// Atomically replaces `name` with a symlink to `target`.
    fn replace_symlink(&self, name: &OsStr, target: &OsStr) -> std::io::Result<()> {
        let tmp = Self::temp_name(name);
        let c_tmp = c_name(&tmp)?;
        let c_dst = c_name(name)?;
        let c_target = CString::new(target.as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        cvt(unsafe { libc::symlinkat(c_target.as_ptr(), self.fd.as_raw_fd(), c_tmp.as_ptr()) })?;
        let renamed = cvt(unsafe {
            libc::renameat(
                self.fd.as_raw_fd(),
                c_tmp.as_ptr(),
                self.fd.as_raw_fd(),
                c_dst.as_ptr(),
            )
        });
        if renamed.is_err() {
            unsafe { libc::unlinkat(self.fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
        }
        renamed.map(|_| ())
    }

    /// True when `rel` exists below this directory without passing through any symlink.
    fn has(&self, rel: &Path) -> bool {
        let comps: Vec<&OsStr> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n),
                _ => None,
            })
            .collect();
        let Some((last, parents)) = comps.split_last() else {
            return true;
        };
        let mut owned: Option<Dir> = None;
        for name in parents {
            let next = match owned.as_ref().unwrap_or(self).open_dir(name) {
                Ok(d) => d,
                Err(_) => return false,
            };
            owned = Some(next);
        }
        owned.as_ref().unwrap_or(self).kind_of(last).is_ok()
    }
}

/// `/home/<user>` -> `<user>`.
fn guest_home_user(guest_home: &str) -> Option<&str> {
    let user = guest_home.trim_end_matches('/').strip_prefix("/home/")?;
    (!user.is_empty() && !user.contains('/')).then_some(user)
}

/// Splits an absolute path starting with `/home/<user>` into `(user, rest)`.
fn split_guest_home_ref(path: &str) -> Option<(&str, &str)> {
    let after = path.strip_prefix("/home/")?;
    let (user, rest) = match after.find('/') {
        Some(idx) => (&after[..idx], &after[idx..]),
        None => (after, ""),
    };
    if user.is_empty() || user == "." || user == ".." {
        return None;
    }
    Some((user, rest))
}

/// `target` == `guest_home` -> `""`, `target` under `guest_home` -> `/relative/rest`.
fn strip_guest_home_prefix<'a>(target: &'a str, guest_home: &str) -> Option<&'a str> {
    let guest_home = guest_home.trim_end_matches('/');
    if target == guest_home {
        return Some("");
    }
    target
        .strip_prefix(guest_home)
        .filter(|rest| rest.starts_with('/'))
}

/// True when the sandbox home really contains the path a guest-home reference points at. Symlinks
/// along the way are not followed, so the answer never depends on host paths outside it.
fn sandbox_home_has(sandbox_home: &Dir, rest: &str) -> bool {
    let rel = rest.trim_start_matches('/');
    if rel.is_empty() {
        return true;
    }
    let rel = Path::new(rel);
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return false;
    }
    sandbox_home.has(rel)
}

fn is_plausible_guest_user(user: &str) -> bool {
    user == FALLBACK_GUEST_USER || crate::device_identity::is_known_virtual_username(user)
}

/// Bytes that may appear inside a path reference; stops at quotes, whitespace and shell/URL
/// delimiters so a reference can be extracted from surrounding text.
fn is_path_byte(b: u8) -> bool {
    b > 0x20
        && b < 0x7f
        && !matches!(
            b,
            b'"' | b'\''
                | b':'
                | b','
                | b';'
                | b')'
                | b']'
                | b'}'
                | b'>'
                | b'|'
                | b'='
                | b'\\'
                | b'('
                | b'['
                | b'{'
                | b'<'
                | b'?'
                | b'#'
                | b'*'
                | b'!'
                | b'`'
        )
}

fn scan_path_bytes(bytes: &[u8], from: usize) -> usize {
    let mut idx = from;
    while idx < bytes.len() && is_path_byte(bytes[idx]) {
        idx += 1;
    }
    idx
}

/// Like [`scan_path_bytes`] but stops at the `/` that ends the `<user>` segment.
fn scan_user_segment(bytes: &[u8], from: usize) -> usize {
    let mut idx = from;
    while idx < bytes.len() && bytes[idx] != b'/' && is_path_byte(bytes[idx]) {
        idx += 1;
    }
    idx
}

fn next_char_boundary(text: &str, idx: usize) -> usize {
    let mut idx = idx.min(text.len());
    while idx < text.len() && !text.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// A byte that would make `/home/<user>` part of a longer path or URL segment.
fn is_path_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'%')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_identity::DeviceProfile;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sandbox-claude-guest-home-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("home")).unwrap();
        dir
    }

    fn write_file(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Reproduces the reported breakage: `~/.local/bin/claude` installed by the previous virtual
    /// user `adam` while the profile now says `ryan`.
    fn seed_stale_claude_install(home: &Path) {
        write_file(
            &home.join(".local/share/claude/versions/2.1.337"),
            "#!/bin/sh\necho claude\n",
        );
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink(
            "/home/adam/.local/share/claude/versions/2.1.337",
            home.join(".local/bin/claude"),
        )
        .unwrap();
    }

    #[test]
    fn migrate_repoints_stale_local_bin_symlink_to_the_new_user() {
        let dir = temp_home("symlink");
        let home = dir.join("home");
        seed_stale_claude_install(&home);

        let sync = migrate_guest_home(&home, "/home/adam", "/home/ryan");

        assert_eq!(sync.symlinks_rewritten, 1);
        assert_eq!(sync.files_rewritten, 0);
        assert_eq!(sync.failures, 0);
        assert_eq!(
            fs::read_link(home.join(".local/bin/claude")).unwrap(),
            PathBuf::from("/home/ryan/.local/share/claude/versions/2.1.337")
        );
        // The payload is untouched; the link resolves once the sandbox home is mounted at
        // `/home/ryan` inside the sandbox.
        assert!(home.join(".local/share/claude/versions/2.1.337").is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_rewrites_text_refs_but_skips_binaries_lookalikes_and_git() {
        let dir = temp_home("text");
        let home = dir.join("home");

        write_file(
            &home.join(".local/state/nvim/lazy/pkg-cache.lua"),
            "return {pkgs={{dir=\"/home/adam/.local/share/nvim/lazy/noice.nvim\"}}}",
        );
        write_file(
            &home.join(".local/share/nvim/lazy/noice.nvim/init.lua"),
            "-- noice\n",
        );
        write_file(
            &home.join("notes.txt"),
            "home=/home/adam\nlookalike=/home/adamfoo/x\nurl=https://example.com/home/adam\nbare /home/adam\n",
        );
        write_file(&home.join("blob.bin"), "prefix\x01\x02/home/adam/x\n");
        write_file(
            &home.join("repo/.git/config"),
            "[core]\nworktree = /home/adam/repo\n",
        );

        let sync = migrate_guest_home(&home, "/home/adam", "/home/ryan");

        assert_eq!(sync.symlinks_rewritten, 0);
        assert_eq!(sync.files_rewritten, 2, "pkg-cache.lua + notes.txt");
        assert!(
            fs::read_to_string(home.join(".local/state/nvim/lazy/pkg-cache.lua"))
                .unwrap()
                .contains("/home/ryan/.local/share/nvim/lazy/noice.nvim")
        );
        let notes = fs::read_to_string(home.join("notes.txt")).unwrap();
        assert!(notes.contains("home=/home/ryan\n"));
        assert!(notes.contains("lookalike=/home/adamfoo/x"));
        assert!(notes.contains("https://example.com/home/adam"));
        assert!(notes.contains("bare /home/ryan\n"));
        assert!(
            fs::read_to_string(home.join("blob.bin"))
                .unwrap()
                .contains("/home/adam/x")
        );
        assert!(
            fs::read_to_string(home.join("repo/.git/config"))
                .unwrap()
                .contains("/home/adam/repo")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_leaves_symlinks_pointing_outside_the_sandbox_home_alone() {
        let dir = temp_home("outside");
        let home = dir.join("home");
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink("/home/adam/mnt/data", home.join(".local/bin/data")).unwrap();

        let sync = migrate_guest_home(&home, "/home/adam", "/home/ryan");

        assert!(sync.is_noop());
        assert_eq!(
            fs::read_link(home.join(".local/bin/data")).unwrap(),
            PathBuf::from("/home/adam/mnt/data")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_repairs_a_legacy_home_without_recorded_state() {
        let dir = temp_home("legacy");
        let home = dir.join("home");
        seed_stale_claude_install(&home);

        let sync = sync_guest_home_references(&home, "/home/ryan", None).unwrap();

        assert_eq!(sync.migrated_homes, vec!["/home/adam".to_string()]);
        assert_eq!(sync.symlinks_rewritten, 1);
        assert_eq!(
            fs::read_link(home.join(".local/bin/claude")).unwrap(),
            PathBuf::from("/home/ryan/.local/share/claude/versions/2.1.337")
        );
        assert_eq!(applied_guest_home(&home).as_deref(), Some("/home/ryan"));

        // Second run is a no-op fast path (no walk, nothing rewritten).
        let again = sync_guest_home_references(&home, "/home/ryan", None).unwrap();
        assert!(again.is_noop());
        assert!(again.summary().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_migrates_the_known_previous_home_even_without_stale_symlinks() {
        let dir = temp_home("known");
        let home = dir.join("home");
        write_file(
            &home.join(".config/tool.conf"),
            "bin=/home/adam/.local/bin/tool\n",
        );
        write_file(&home.join(".local/bin/tool"), "#!/bin/sh\n");

        let sync = sync_guest_home_references(&home, "/home/ryan", Some("/home/adam")).unwrap();

        assert_eq!(sync.files_rewritten, 1);
        assert_eq!(sync.migrated_homes, vec!["/home/adam".to_string()]);
        assert!(
            fs::read_to_string(home.join(".config/tool.conf"))
                .unwrap()
                .contains("/home/ryan/.local/bin/tool")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_also_migrates_back_to_the_fallback_guest_home() {
        let dir = temp_home("fallback");
        let home = dir.join("home");
        write_file(
            &home.join(".local/share/claude/versions/2.1.337"),
            "#!/bin/sh\n",
        );
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink(
            "/home/ryan/.local/share/claude/versions/2.1.337",
            home.join(".local/bin/claude"),
        )
        .unwrap();
        write_applied_guest_home(&home, "/home/ryan").unwrap();

        let sync = sync_guest_home_references(&home, "/home/sandbox", None).unwrap();

        assert_eq!(sync.migrated_homes, vec!["/home/ryan".to_string()]);
        assert_eq!(
            fs::read_link(home.join(".local/bin/claude")).unwrap(),
            PathBuf::from("/home/sandbox/.local/share/claude/versions/2.1.337")
        );
        assert_eq!(applied_guest_home(&home).as_deref(), Some("/home/sandbox"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_detection_ignores_unknown_users_and_missing_targets() {
        let dir = temp_home("detect");
        let home = dir.join("home");
        write_file(&home.join(".local/share/claude/versions/2.1.337"), "x");
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink(
            "/home/adam/.local/share/claude/versions/2.1.337",
            home.join(".local/bin/claude"),
        )
        .unwrap();
        // Unknown user + a virtual-looking user whose remainder does not exist in the sandbox home.
        std::os::unix::fs::symlink("/home/alice/.local/bin/tool", home.join(".local/bin/alice"))
            .unwrap();
        std::os::unix::fs::symlink("/home/emma/nowhere", home.join(".local/bin/emma")).unwrap();

        let shallow = collect_stale_guest_homes(&home, "/home/ryan", false);
        assert_eq!(shallow.into_iter().collect::<Vec<_>>(), vec!["/home/adam"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_the_profile_migrates_the_sandbox_home() {
        let dir = temp_home("rotate");
        let home = dir.join("home");
        let old = DeviceProfile::generate();
        crate::device_identity::save_profile(
            &crate::device_identity::profile_path_for_sandbox_home(&home),
            &old,
        )
        .unwrap();
        write_file(
            &home.join(".local/share/claude/versions/2.1.337"),
            "#!/bin/sh\n",
        );
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink(
            format!("{}/.local/share/claude/versions/2.1.337", old.guest_home()),
            home.join(".local/bin/claude"),
        )
        .unwrap();

        let outcome = crate::device_identity::rotate_profile(&home).unwrap();

        // `generate()` may pick the same virtual username again; the migration then has nothing to
        // rewrite. Either way the link must end up under the profile's guest home.
        let rotated = outcome.profile.username != old.username;
        assert_eq!(
            outcome.guest_home_sync.symlinks_rewritten,
            usize::from(rotated)
        );
        assert_eq!(
            fs::read_link(home.join(".local/bin/claude")).unwrap(),
            PathBuf::from(format!(
                "{}/.local/share/claude/versions/2.1.337",
                outcome.profile.guest_home()
            ))
        );
        assert_eq!(
            applied_guest_home(&home).as_deref(),
            Some(outcome.profile.guest_home().as_str())
        );

        let _ = fs::remove_dir_all(&dir);
    }
    fn tmp_leftovers(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in fs::read_dir(&d).unwrap().flatten() {
                let path = entry.path();
                if entry.file_name().to_string_lossy().contains(".sc-guest-home-") {
                    out.push(path.clone());
                }
                if entry.file_type().unwrap().is_dir() {
                    stack.push(path);
                }
            }
        }
        out
    }

    /// Another session of the same account can rename directories of the shared sandbox home and
    /// put symlinks to host paths in their place while the host walks it. Neither a directory
    /// swapped before it is entered nor one swapped after it was opened may redirect the rewrite.
    #[test]
    fn walk_never_follows_a_directory_swapped_for_a_symlink_mid_walk() {
        let dir = temp_home("swap");
        let home = dir.join("home");
        let outside = dir.join("outside");
        write_file(&outside.join("notes.txt"), "HOST /home/adam/secret\n");
        write_file(&home.join("a/b/notes.txt"), "a /home/adam/x\n");
        write_file(&home.join("c/d/notes.txt"), "c /home/adam/y\n");

        let root = Dir::open_root(&home).unwrap();
        let mut rewritten = 0;
        walk_entries(&root, &mut |dir, name, kind| {
            if name == "b" && kind == Kind::Dir {
                // Swapped after the parent was listed, before the walk enters it.
                fs::rename(home.join("a/b"), home.join("a/b-moved")).unwrap();
                std::os::unix::fs::symlink(&outside, home.join("a/b")).unwrap();
            }
            if name == "notes.txt" && kind == Kind::File {
                // Only `c/d/notes.txt` is reachable; swap its directory after it was opened.
                fs::rename(home.join("c/d"), home.join("c/d-moved")).unwrap();
                std::os::unix::fs::symlink(&outside, home.join("c/d")).unwrap();
                if rewrite_stale_text_file(dir, name, "adam", "ryan").unwrap() {
                    rewritten += 1;
                }
            }
        });

        assert_eq!(rewritten, 1);
        assert_eq!(
            fs::read_to_string(outside.join("notes.txt")).unwrap(),
            "HOST /home/adam/secret\n"
        );
        assert_eq!(
            fs::read_to_string(home.join("c/d-moved/notes.txt")).unwrap(),
            "c /home/ryan/y\n"
        );
        assert_eq!(
            fs::read_to_string(home.join("a/b-moved/notes.txt")).unwrap(),
            "a /home/adam/x\n"
        );

        // A later full migration walks the moved directory and still leaves the host alone.
        let sync = migrate_guest_home(&home, "/home/adam", "/home/ryan");
        assert_eq!(sync.files_rewritten, 1);
        assert_eq!(sync.failures, 0);
        assert_eq!(
            fs::read_to_string(home.join("a/b-moved/notes.txt")).unwrap(),
            "a /home/ryan/x\n"
        );
        assert_eq!(
            fs::read_to_string(outside.join("notes.txt")).unwrap(),
            "HOST /home/adam/secret\n"
        );
        assert!(tmp_leftovers(&dir).is_empty(), "{:?}", tmp_leftovers(&dir));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replacements_land_in_the_opened_directory_with_the_original_mode() {
        let dir = temp_home("opened");
        let home = dir.join("home");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        write_file(&home.join("sub/f"), "old\n");
        fs::set_permissions(home.join("sub/f"), fs::Permissions::from_mode(0o751)).unwrap();

        let root = Dir::open_root(&home).unwrap();
        let sub = root.open_dir(OsStr::new("sub")).unwrap();
        let (_, mode) = sub.read_file(OsStr::new("f"), 1024).unwrap().unwrap();
        fs::rename(home.join("sub"), home.join("sub-moved")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("sub")).unwrap();

        sub.replace_file(OsStr::new("f"), b"new\n", mode).unwrap();
        sub.replace_symlink(OsStr::new("l"), OsStr::new("/home/ryan/x"))
            .unwrap();

        assert_eq!(fs::read_to_string(home.join("sub-moved/f")).unwrap(), "new\n");
        let meta = fs::symlink_metadata(home.join("sub-moved/f")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o751);
        assert_eq!(
            fs::read_link(home.join("sub-moved/l")).unwrap(),
            PathBuf::from("/home/ryan/x")
        );
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        assert!(tmp_leftovers(&dir).is_empty(), "{:?}", tmp_leftovers(&dir));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_file_only_returns_small_regular_files_and_never_blocks() {
        let dir = temp_home("read");
        let home = dir.join("home");
        write_file(&home.join("small"), "/home/adam\n");
        write_file(&home.join("big"), &"x".repeat(64));
        fs::create_dir_all(home.join("dir")).unwrap();
        std::os::unix::fs::symlink(home.join("small"), home.join("link")).unwrap();
        let fifo = CString::new(home.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let (tx, rx) = std::sync::mpsc::channel();
        let home_for_thread = home.clone();
        std::thread::spawn(move || {
            let root = Dir::open_root(&home_for_thread).unwrap();
            let read = |name: &str| root.read_file(OsStr::new(name), 32).unwrap();
            let _ = tx.send((
                read("small"),
                read("big").is_none(),
                read("dir").is_none(),
                read("link").is_none(),
                read("fifo").is_none(),
            ));
        });
        let (small, big, dir_none, link, fifo_none) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("read_file blocked");
        assert_eq!(small.map(|(b, _)| b), Some(b"/home/adam\n".to_vec()));
        assert!(big && dir_none && link && fifo_none);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Existence checks never resolve symlinks inside the sandbox home, so sandboxed code cannot
    /// use them to probe host paths (or to get references rewritten based on host state).
    #[test]
    fn existence_checks_do_not_follow_symlinks_inside_the_sandbox_home() {
        let dir = temp_home("exists");
        let home = dir.join("home");
        let outside = dir.join("outside");
        write_file(&outside.join("secret"), "s\n");
        write_file(&home.join("real/x"), "x\n");
        std::os::unix::fs::symlink(&outside, home.join("link")).unwrap();
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink("/home/adam/link/secret", home.join(".local/bin/tool"))
            .unwrap();
        write_file(&home.join(".config/tool.conf"), "path=/home/sandbox/link/secret\n");

        let root = Dir::open_root(&home).unwrap();
        assert!(sandbox_home_has(&root, "/real/x"));
        assert!(sandbox_home_has(&root, "/link"));
        assert!(!sandbox_home_has(&root, "/link/secret"));
        assert!(!sandbox_home_has(&root, "/real/../link"));
        assert!(collect_stale_guest_homes(&home, "/home/ryan", true).is_empty());

        let sync = migrate_guest_home(&home, "/home/adam", "/home/ryan");
        assert_eq!(sync.symlinks_rewritten, 0);
        assert_eq!(
            fs::read_link(home.join(".local/bin/tool")).unwrap(),
            PathBuf::from("/home/adam/link/secret")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn walk_stops_at_the_depth_limit() {
        let dir = temp_home("depth");
        let home = dir.join("home");
        let mut deepest_walked = home.clone();
        for _ in 0..MAX_WALK_DEPTH {
            deepest_walked.push("d");
        }
        write_file(&deepest_walked.join("f"), "/home/adam\n");
        write_file(&deepest_walked.join("d/f"), "/home/adam\n");

        let sync = migrate_guest_home(&home, "/home/adam", "/home/ryan");
        assert_eq!(sync.files_rewritten, 1);
        assert_eq!(fs::read_to_string(deepest_walked.join("f")).unwrap(), "/home/ryan\n");
        assert_eq!(fs::read_to_string(deepest_walked.join("d/f")).unwrap(), "/home/adam\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_stale_handles_trailing_home_prefix_without_panicking() {
        let dir = temp_home("trailing-prefix");
        let home = dir.join("home");
        write_file(&home.join("end-slash.txt"), "prefix /home/");
        write_file(&home.join("utf8-after.txt"), "/home/中文/home/");
        write_file(&home.join("only-prefix.txt"), "/home/");

        let stale = collect_stale_guest_homes(&home, "/home/ryan", true);
        assert!(stale.is_empty(), "unexpected stale entries: {stale:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
