pub mod linux;
pub mod linux_host;
pub mod macos;
pub mod macos_vm;
#[cfg(target_os = "linux")]
pub mod seccomp;
pub mod workspace_guard;

use crate::claude_bin::{ResolvedClaude, ToolchainMount, discover_user_toolchains};
use crate::config::{Config, MacOsBackend, MountConfig, MountMode};
use crate::device_identity::{DeviceProfile, load_or_create_profile};
use crate::guest_home_migration;
use crate::paths::GatePaths;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::env;
use std::fs;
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

/// A single `[[filesystem.mounts]]` entry resolved to concrete host and guest paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMount {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub mode: MountMode,
}

/// The host `$PATH` translated into the sandbox.
#[derive(Debug, Clone, Default)]
pub struct HostPathPlan {
    /// Extra read-only mounts (host → guest) needed by host `PATH` entries that no toolchain
    /// mount covers yet.
    pub mounts: Vec<ResolvedToolchainMount>,
    /// Final guest `PATH` entries: host order first, de-duplicated.
    pub entries: Vec<String>,
}

/// Guest path for a host-home-relative toolchain directory: `/var/local/toolchains/<rel>` with
/// leading dots stripped from every component, so neither the host username nor dotfile names
/// leak into `PATH` or mount paths.
fn toolchain_guest_path(rel: &Path) -> PathBuf {
    let mut guest = PathBuf::from("/var/local/toolchains");
    for comp in rel.components() {
        let seg = comp.as_os_str().to_string_lossy();
        let cleaned = seg.trim_start_matches('.');
        guest.push(if cleaned.is_empty() { "dot" } else { cleaned });
    }
    guest
}

/// Home-relative locations holding credentials or isolation-critical state. A directory that
/// contains one of them is never mounted automatically.
const SENSITIVE_HOME_DIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".claude",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    ".mozilla",
    ".config/sandbox-claude",
    ".config/gcloud",
    ".config/gh",
    ".config/google-chrome",
    ".config/chromium",
    ".local/share/keyrings",
];

/// Walks `dir` (without following symlinks, bounded by depth and entry count) looking for any
/// Unix socket. A socket inside a subdirectory stays just as connectable through a read-only bind
/// mount as a top-level one.
fn find_unix_socket_recursive(dir: &Path) -> Option<PathBuf> {
    use std::collections::VecDeque;
    use std::os::unix::fs::FileTypeExt;

    const MAX_DEPTH: usize = 4;
    const MAX_ENTRIES: usize = 4096;

    let mut queue = VecDeque::new();
    queue.push_back((dir.to_path_buf(), 0usize));
    let mut visited = 0usize;

    while let Some((cur, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_ENTRIES {
                return None;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_socket() {
                return Some(entry.path());
            }
            if ft.is_dir() && depth < MAX_DEPTH {
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
    None
}

/// Why a toolchain / host `PATH` directory must not be mounted automatically, if so.
///
/// These mounts happen without the user asking for them, so instead of a warning (as for
/// explicit `[[filesystem.mounts]]`) anything that would hand the sandbox credentials or host
/// services is skipped: the host home or a directory containing it (a `PATH` with `$HOME` in it
/// would expose `~/.ssh` and every other account's credentials), a directory containing the data
/// root or another sensitive location, the user runtime directory, and any directory holding a
/// Unix socket — a socket stays connectable through a read-only bind mount (session bus,
/// ssh-agent, gpg-agent, …), which would be a way out of the sandbox.
pub(crate) fn auto_mount_refusal(dir: &Path, host_home: &Path, data_root: &Path) -> Option<String> {
    let canon_of = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let dir = canon_of(dir);
    let home = canon_of(host_home);
    if home.starts_with(&dir) {
        return Some("it is the host home directory or contains it".into());
    }
    let data = canon_of(data_root);
    if data.starts_with(&dir) || dir.starts_with(&data) {
        return Some(
            "it overlaps sandbox-claude's data root (isolated Claude accounts, proxy state)".into(),
        );
    }
    if let Some(rel) = SENSITIVE_HOME_DIRS.iter().find(|rel| {
        let sens = canon_of(&home.join(rel));
        sens.starts_with(&dir) || dir.starts_with(&sens)
    }) {
        return Some(format!("it overlaps `~/{rel}`"));
    }
    if dir.starts_with("/run/user") && dir.components().count() <= 4 {
        return Some(
            "it is the user runtime directory (session bus, agent and display sockets)".into(),
        );
    }
    if let Some(socket) = find_unix_socket_recursive(&dir) {
        let shown = socket
            .strip_prefix(&dir)
            .unwrap_or(&socket)
            .display()
            .to_string();
        return Some(format!(
            "it contains the Unix socket `{shown}`, which stays connectable through a read-only mount"
        ));
    }
    None
}

fn push_unique(entries: &mut Vec<String>, path: PathBuf) {
    let s = path.to_string_lossy().into_owned();
    if !entries.iter().any(|e| e == &s) {
        entries.push(s);
    }
}

/// Where [`PathLinkFarm`] directories are created inside the guest.
const PATH_LINK_FARM_ROOT: &str = "/var/local/toolchains/links";
/// Upper bound on repaired symlinks per launch, so a huge bin directory cannot balloon the
/// `bwrap` argument list.
const MAX_PATH_LINK_FIXES: usize = 512;

/// Symlinks of a mounted `PATH` directory that would dangle inside the sandbox (their target is
/// under the host home, which the guest only sees as a tmpfs, or at a remapped location), re-made
/// in a small read-only directory placed right before that `PATH` entry.
///
/// Typical case: `~/.local/bin/claude -> /home/<user>/.local/share/claude/versions/<v>` or
/// `~/.local/bin/sc -> /home/<user>/.local/bin/sandbox-claude`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathLinkFarm {
    pub guest_dir: PathBuf,
    /// `(file name, how to recreate it)`, sorted by name.
    pub links: Vec<(String, LinkFix)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkFix {
    /// The target is mounted elsewhere in the guest: symlink to that guest path.
    Symlink(PathBuf),
    /// The target is an executable file no mount exposes: bind just that file read-only.
    BindFile(PathBuf),
}

/// True when `path` (or its canonical target) is `sandbox-claude` itself (e.g. `~/.local/bin/sc`
/// or `~/.local/bin/sandbox-claude`), which must not be exposed when `hide_sandbox_markers` is on.
fn is_sandbox_marker_path(path: &Path, self_exe: Option<&Path>) -> bool {
    let file_name_is_marker = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "sandbox-claude")
    };
    if file_name_is_marker(path) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(path) {
        if file_name_is_marker(&canon) {
            return true;
        }
        if let Some(exe) = self_exe {
            if canon == exe {
                return true;
            }
        }
    }
    false
}

/// Why the host file behind a broken `PATH` symlink must not be bound into the sandbox, if so.
/// Only regular executables under the host home, outside credential stores and the data root,
/// qualify.
fn link_target_refusal(target: &Path, host_home: &Path, data_root: &Path) -> Option<&'static str> {
    let canon_of = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let home = canon_of(host_home);
    if !target.starts_with(&home) {
        return Some("it is outside the host home");
    }
    if target.starts_with(canon_of(data_root)) {
        return Some("it is inside sandbox-claude's data root");
    }
    if SENSITIVE_HOME_DIRS
        .iter()
        .any(|rel| target.starts_with(home.join(rel)))
    {
        return Some("it is inside a credential directory");
    }
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(target) {
        Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o111 != 0 => None,
        _ => Some("it is not an executable regular file"),
    }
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
    pub toolchains: Vec<ToolchainMount>,
    /// Persistent virtual device identity used on Linux when `config.privacy.enabled` is true.
    pub device_profile: Option<DeviceProfile>,
    /// Git metadata guard prepared by [`run_sandbox`] right before launch; plan builders inspect
    /// the workspace themselves when it is absent (diagnostics, tests).
    pub workspace_guard: Option<std::sync::Arc<workspace_guard::WorkspaceGuard>>,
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
    ) -> Result<Self> {
        let workspace = std::fs::canonicalize(&workspace).with_context(|| {
            format!(
                "failed to canonicalize workspace directory {}",
                workspace.display()
            )
        })?;
        // Defense in depth: every launch path validates the sandbox locale/timezone names before
        // they reach `bwrap --setenv`, a bind mount, or a guest provisioning script.
        config.validate_sandbox_locale_timezone()?;
        let host_home = dirs::home_dir()
            .and_then(|h| std::fs::canonicalize(&h).ok().or(Some(h)))
            .context("unable to determine host home directory")?;

        let toolchains = if config.filesystem.auto_mount_toolchains {
            discover_user_toolchains(&host_home)
        } else {
            Vec::new()
        };

        let device_profile = if uses_device_profile(&config) {
            let profile = load_or_create_profile(&paths.sandbox_home)?;
            sync_sandbox_home_guest_home(&paths.sandbox_home, &config, &profile);
            Some(profile)
        } else {
            // If privacy was toggled off on Linux, guest `$HOME` reverts to `/home/sandbox`;
            // still migrate stale `/home/<virtual_user>` symlinks/configs so nothing dangles.
            #[cfg(target_os = "linux")]
            {
                let target = linux::DEFAULT_GUEST_SANDBOX_HOME;
                if guest_home_migration::applied_guest_home(&paths.sandbox_home)
                    .as_deref()
                    .is_some_and(|prev| prev != target)
                {
                    if let Ok(sync) = guest_home_migration::sync_guest_home_references(
                        &paths.sandbox_home,
                        target,
                        None,
                    ) {
                        if let Some(summary) = sync.summary() {
                            eprintln!("[sandbox-claude] note: {summary}");
                        }
                    }
                }
            }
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
            toolchains,
            device_profile,
            workspace_guard: None,
        })
    }

    /// Like [`SandboxSpec::build`] but free of side effects (no device profile is created or
    /// migrated), for diagnostics such as `sc doctor` that only inspect the launch plan's bind
    /// sources. Guest destinations fall back to the non-masked defaults.
    pub fn build_for_inspection(
        workspace: PathBuf,
        paths: GatePaths,
        target: SandboxTarget,
        config: Config,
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
            proxy_unix_sock: None,
            proxy_tcp_port: None,
            proxy_token: None,
            shared_tun_holder_pid: None,
            shared_resolv_conf: None,
            toolchains,
            device_profile: None,
            workspace_guard: None,
        })
    }

    /// Resolves `[filesystem.mounts]` for a sandbox whose guest `$HOME` is `guest_home`.
    ///
    /// Fails fast on malformed entries (relative paths, `..`, protected guest paths) and
    /// skips entries whose host path does not exist (with a warning on stderr).
    pub fn resolve_mounts(&self, guest_home: &Path) -> Result<Vec<ResolvedMount>> {
        resolve_mounts_for(
            &self.config.filesystem.mounts,
            &self.host_home,
            guest_home,
            &self.paths.data_root,
        )
    }

    /// Resolves host toolchain directories to guest paths.
    /// When `remap_paths` is true, any toolchain under `host_home` or `/run/user/` is mounted under
    /// `/var/local/toolchains/...` so the real host username/UID never leaks into `PATH` or mount paths.
    pub fn resolve_toolchain_mounts(&self, remap_paths: bool) -> Vec<ResolvedToolchainMount> {
        let mut out = Vec::with_capacity(self.toolchains.len());
        for (idx, tc) in self.toolchains.iter().enumerate() {
            if let Some(reason) =
                auto_mount_refusal(&tc.host_path, &self.host_home, &self.paths.data_root)
            {
                eprintln!(
                    "[sandbox-claude] warning: not mounting toolchain directory `{}`: {reason}",
                    tc.host_path.display()
                );
                continue;
            }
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
                let guest = toolchain_guest_path(rel);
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

    /// Translates the host `$PATH` into the sandbox (see [`Self::map_host_path`]).
    pub fn resolve_host_path(
        &self,
        resolved_toolchains: &[ResolvedToolchainMount],
        guest_home: &Path,
        visible_roots: &[&str],
        remap_paths: bool,
    ) -> HostPathPlan {
        let host_path = env::var("PATH").unwrap_or_default();
        self.map_host_path(
            &host_path,
            resolved_toolchains,
            guest_home,
            visible_roots,
            remap_paths,
        )
    }

    /// Maps every host `$PATH` entry into the sandbox, preserving host order.
    ///
    /// - An entry already exposed by a toolchain mount reuses that mount's guest path.
    /// - An entry under the host home or `/run/user` gets its own read-only mount (remapped under
    ///   `/var/local/toolchains/...` when `remap_paths` is set, so the host username never leaks).
    /// - An entry under a root the backend exposes (`visible_roots`) is kept verbatim.
    /// - Anything else is unreachable inside the sandbox and therefore dropped.
    ///
    /// The result is completed with toolchain `PATH` entries, the writable sandbox-home bin dirs
    /// (so whatever gets installed inside the sandbox is callable) and the base system dirs.
    pub fn map_host_path(
        &self,
        host_path: &str,
        resolved_toolchains: &[ResolvedToolchainMount],
        guest_home: &Path,
        visible_roots: &[&str],
        remap_paths: bool,
    ) -> HostPathPlan {
        let mut plan = HostPathPlan::default();

        for raw in host_path.split(':').map(str::trim).filter(|s| !s.is_empty()) {
            let raw_path = Path::new(raw);
            if !raw_path.is_absolute() {
                continue;
            }
            let Some(canon) = fs::canonicalize(raw_path).ok() else {
                continue;
            };
            if !canon.is_dir() {
                continue;
            }

            // 1. Already exposed by a toolchain or earlier PATH mount: reuse its guest path (longest match wins).
            if let Some(mount) = resolved_toolchains
                .iter()
                .chain(plan.mounts.iter())
                .filter(|m| canon.starts_with(&m.host_path))
                .max_by_key(|m| m.host_path.components().count())
            {
                // `join("")` would append a trailing separator, so handle the mount root itself.
                let guest = match canon.strip_prefix(&mount.host_path) {
                    Ok(rel) if !rel.as_os_str().is_empty() => mount.guest_path.join(rel),
                    _ => mount.guest_path.clone(),
                };
                push_unique(&mut plan.entries, guest);
                continue;
            }

            // 2. Under the host home / runtime dir: expose it read-only.
            let raw_rel = raw_path.strip_prefix(&self.host_home).ok();
            let canon_rel = canon.strip_prefix(&self.host_home).ok();
            let under_run_user =
                raw_path.starts_with("/run/user") || canon.starts_with("/run/user");
            if raw_rel.is_some() || canon_rel.is_some() || under_run_user {
                if !self.config.filesystem.auto_mount_toolchains {
                    continue;
                }
                if let Some(reason) =
                    auto_mount_refusal(&canon, &self.host_home, &self.paths.data_root)
                {
                    eprintln!(
                        "[sandbox-claude] warning: not mounting host PATH entry `{raw}`: {reason}"
                    );
                    continue;
                }
                let guest_path = if !remap_paths {
                    raw_path.to_path_buf()
                } else if let Some(rel) = raw_rel.or(canon_rel) {
                    toolchain_guest_path(rel)
                } else {
                    let leaf = canon
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("shim")
                        .to_string();
                    let idx = resolved_toolchains.len() + plan.mounts.len();
                    PathBuf::from(format!("/var/local/toolchains/runtime-{}-{}", idx, leaf))
                };
                plan.mounts.push(ResolvedToolchainMount {
                    host_path: canon,
                    guest_path: guest_path.clone(),
                    add_to_path: false,
                    env_hint: None,
                });
                push_unique(&mut plan.entries, guest_path);
                continue;
            }

            // 3. Plain system directory the backend already exposes: keep it verbatim.
            let visible = |p: &Path| visible_roots.iter().any(|root| p.starts_with(root));
            if visible(raw_path) && visible(&canon) {
                push_unique(&mut plan.entries, PathBuf::from(raw));
            }
            // Otherwise the entry does not exist inside the sandbox (e.g. `/etc/...` behind a
            // synthetic `/etc`): drop it instead of leaving a dangling PATH entry.
        }

        // Toolchains that are not on the host PATH keep their historical PATH entry.
        for tc in resolved_toolchains.iter().filter(|tc| tc.add_to_path) {
            push_unique(&mut plan.entries, tc.guest_path.clone());
        }
        // Writable sandbox-home bin dirs: whatever is installed inside the sandbox is callable.
        for rel in [".local/bin", ".cargo/bin", ".bun/bin", ".cache/go/bin", "bin"] {
            push_unique(&mut plan.entries, guest_home.join(rel));
        }
        // Base system dirs, so even a minimal host PATH resolves the system.
        for sys in ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            push_unique(&mut plan.entries, PathBuf::from(sys));
        }
        plan
    }

    /// Replaces remapped host `PATH` directories (such as `~/.local/bin`) that contain raw
    /// symlinks pointing into the host home or `sandbox-claude` binaries with clean read-only
    /// materialized directories at the exact same guest path.
    ///
    /// Without this, `plan_path_link_farms` fixes command lookup via a preceding directory while
    /// the raw host directory stays mounted behind it — leaving `readlink /var/local/toolchains/local/bin/*`
    /// exposing `/home/<real_user>/...` targets and the host's `sandbox-claude` / `sc` binary.
    ///
    /// Materialized mounts are removed from `mounts` and returned as [`PathLinkFarm`] directories
    /// created directly at each mount's `guest_path`. Huge directories (> [`MAX_PATH_LINK_FIXES`])
    /// and toolchain trees with `env_hint` stay raw mounts and fall back to [`Self::plan_path_link_farms`].
    pub fn materialize_sanitized_path_mounts(
        &self,
        mounts: &mut Vec<ResolvedToolchainMount>,
        path_entries: &[String],
        visible_roots: &[&str],
        self_exe: Option<&Path>,
    ) -> Vec<PathLinkFarm> {
        let privacy = &self.config.privacy;
        let hide_markers = privacy.enabled && privacy.hide_sandbox_markers;
        let hide_host_links = privacy.enabled && privacy.virtual_workspace;
        if !(hide_markers || hide_host_links) {
            return Vec::new();
        }

        let self_exe_canon = self_exe.map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
        let snapshot = mounts.clone();
        let host_home = &self.host_home;
        let hidden = |p: &Path| p.starts_with(host_home) || p.starts_with("/run/user");
        let guest_of = |canon: &Path| -> Option<PathBuf> {
            if let Some(m) = snapshot
                .iter()
                .filter(|m| canon.starts_with(&m.host_path))
                .max_by_key(|m| m.host_path.components().count())
            {
                return Some(match canon.strip_prefix(&m.host_path) {
                    Ok(rel) if !rel.as_os_str().is_empty() => m.guest_path.join(rel),
                    _ => m.guest_path.clone(),
                });
            }
            (!hidden(canon) && visible_roots.iter().any(|r| canon.starts_with(r)))
                .then(|| canon.to_path_buf())
        };

        let mut materialized = Vec::new();
        let mut materialized_indices = Vec::new();

        for (idx, mount) in snapshot.iter().enumerate() {
            if mount.env_hint.is_some()
                || !mount.guest_path.starts_with("/var/local/toolchains")
            {
                continue;
            }
            let guest_str = mount.guest_path.to_string_lossy();
            if !path_entries.iter().any(|e| e == guest_str.as_ref()) {
                continue;
            }
            // Don't replace a mount that another mount nests under.
            if snapshot.iter().enumerate().any(|(j, other)| {
                j != idx && other.guest_path.starts_with(&mount.guest_path)
            }) {
                continue;
            }
            let Ok(read) = fs::read_dir(&mount.host_path) else {
                continue;
            };
            let mut dirents: Vec<_> = read
                .flatten()
                .take(MAX_PATH_LINK_FIXES + 1)
                .collect();
            if dirents.len() > MAX_PATH_LINK_FIXES {
                continue;
            }
            dirents.sort_by_key(|e| e.file_name());

            let needs_sanitize = dirents.iter().any(|d| {
                let p = d.path();
                let is_marker = hide_markers
                    && is_sandbox_marker_path(&p, self_exe_canon.as_deref());
                let leaks_host_link = hide_host_links
                    && d.file_type().is_ok_and(|t| t.is_symlink())
                    && fs::read_link(&p).is_ok_and(|raw| hidden(&raw));
                is_marker || leaks_host_link
            });
            if !needs_sanitize {
                continue;
            }

            let mut links = Vec::new();
            for dirent in dirents {
                let Some(name) = dirent.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let entry_path = dirent.path();
                if hide_markers && is_sandbox_marker_path(&entry_path, self_exe_canon.as_deref()) {
                    continue;
                }
                let Ok(ft) = dirent.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    let (Ok(raw), Ok(canon)) = (fs::read_link(&entry_path), fs::canonicalize(&entry_path)) else {
                        // Dangling symlink: omit so raw host paths never leak into the guest.
                        continue;
                    };
                    if hide_markers && is_sandbox_marker_path(&canon, self_exe_canon.as_deref()) {
                        continue;
                    }
                    if raw.is_relative() && canon.starts_with(&mount.host_path) {
                        links.push((name, LinkFix::Symlink(raw)));
                    } else if !raw.is_relative()
                        && !hidden(&raw)
                        && guest_of(&canon).as_deref() == Some(canon.as_path())
                    {
                        links.push((name, LinkFix::Symlink(raw)));
                    } else if let Some(guest) = guest_of(&canon) {
                        links.push((name, LinkFix::Symlink(guest)));
                    } else if link_target_refusal(&canon, host_home, &self.paths.data_root).is_none()
                    {
                        links.push((name, LinkFix::BindFile(canon)));
                    }
                } else if ft.is_file() {
                    links.push((name, LinkFix::BindFile(entry_path)));
                } else if ft.is_dir()
                    && auto_mount_refusal(&entry_path, host_home, &self.paths.data_root).is_none()
                {
                    links.push((name, LinkFix::BindFile(entry_path)));
                }
            }

            materialized_indices.push(idx);
            materialized.push(PathLinkFarm {
                guest_dir: mount.guest_path.clone(),
                links,
            });
        }

        for idx in materialized_indices.into_iter().rev() {
            mounts.remove(idx);
        }
        materialized
    }

    /// Repairs symlinks in mounted `PATH` directories that would dangle inside the guest (see
    /// [`PathLinkFarm`]). Each affected entry of `path_entries` gets its farm directory inserted
    /// right before it, so command lookup order is unchanged; the farm only holds names that are
    /// broken in the original directory anyway.
    ///
    /// `mounts` must be every read-only directory mount of the launch (toolchains + host `PATH`).
    pub fn plan_path_link_farms(
        &self,
        mounts: &[ResolvedToolchainMount],
        path_entries: &mut Vec<String>,
        visible_roots: &[&str],
    ) -> Vec<PathLinkFarm> {
        let host_home = &self.host_home;
        let hide_markers =
            self.config.privacy.enabled && self.config.privacy.hide_sandbox_markers;
        let self_exe_canon = if hide_markers {
            std::env::current_exe()
                .ok()
                .map(|p| fs::canonicalize(&p).unwrap_or(p))
        } else {
            None
        };
        let hidden = |p: &Path| p.starts_with(host_home) || p.starts_with("/run/user");
        // Guest path at which a canonical host path is reachable, if any.
        let guest_of = |canon: &Path| -> Option<PathBuf> {
            if let Some(m) = mounts
                .iter()
                .filter(|m| canon.starts_with(&m.host_path))
                .max_by_key(|m| m.host_path.components().count())
            {
                return Some(match canon.strip_prefix(&m.host_path) {
                    Ok(rel) if !rel.as_os_str().is_empty() => m.guest_path.join(rel),
                    _ => m.guest_path.clone(),
                });
            }
            (!hidden(canon) && visible_roots.iter().any(|r| canon.starts_with(r)))
                .then(|| canon.to_path_buf())
        };

        let mut farms: Vec<(usize, PathLinkFarm)> = Vec::new();
        let mut budget = MAX_PATH_LINK_FIXES;
        for (pos, entry) in path_entries.iter().enumerate() {
            let entry_path = Path::new(entry);
            // Host directory behind this PATH entry (longest guest-path match).
            let Some(mount) = mounts
                .iter()
                .filter(|m| entry_path.starts_with(&m.guest_path))
                .max_by_key(|m| m.guest_path.components().count())
            else {
                continue;
            };
            let host_dir = match entry_path.strip_prefix(&mount.guest_path) {
                Ok(rel) if !rel.as_os_str().is_empty() => mount.host_path.join(rel),
                _ => mount.host_path.clone(),
            };
            let Ok(read) = fs::read_dir(&host_dir) else {
                continue;
            };
            let mut dirents: Vec<_> = read
                .flatten()
                .take(4096)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_symlink()))
                .collect();
            dirents.sort_by_key(|e| e.file_name());

            let mut links = Vec::new();
            for dirent in dirents {
                if budget == 0 {
                    break;
                }
                let Some(name) = dirent.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let link = dirent.path();
                let (Ok(raw), Ok(canon)) = (fs::read_link(&link), fs::canonicalize(&link)) else {
                    continue; // dangling on the host as well: nothing to repair
                };
                if hide_markers
                    && (is_sandbox_marker_path(&link, self_exe_canon.as_deref())
                        || is_sandbox_marker_path(&canon, self_exe_canon.as_deref()))
                {
                    continue;
                }
                // Already resolves inside the guest: a relative link staying inside its mount,
                // or an absolute link whose target is visible at the very same path.
                let works = if raw.is_relative() {
                    canon.starts_with(&mount.host_path)
                } else {
                    !hidden(&raw) && guest_of(&canon).as_deref() == Some(canon.as_path())
                };
                if works {
                    continue;
                }
                let fix = if let Some(guest) = guest_of(&canon) {
                    LinkFix::Symlink(guest)
                } else if link_target_refusal(&canon, host_home, &self.paths.data_root).is_none() {
                    LinkFix::BindFile(canon)
                } else {
                    // e.g. a target the backend hides on purpose (`/opt` while masking the OS).
                    continue;
                };
                budget -= 1;
                links.push((name, fix));
            }
            if !links.is_empty() {
                let guest_dir = PathBuf::from(format!("{PATH_LINK_FARM_ROOT}/{}", farms.len()));
                farms.push((pos, PathLinkFarm { guest_dir, links }));
            }
        }

        // Insert each farm right before its PATH entry (back to front keeps indices valid).
        for (pos, farm) in farms.iter().rev() {
            path_entries.insert(*pos, farm.guest_dir.to_string_lossy().into_owned());
        }
        farms.into_iter().map(|(_, farm)| farm).collect()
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

        // Sandbox language/timezone: `[sandbox] locale|timezone` wins on every backend and
        // regardless of `[privacy] enabled`; an empty value inherits
        // the host. Applied after the passthrough step so a passthrough var can never silently
        // override the configured value.
        let sandbox_timezone = self.config.effective_sandbox_timezone_for_backend();
        let sandbox_locale = self.config.effective_sandbox_locale_for_backend();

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

        // 3b. Language & timezone (always wins over passthrough; empty = inherit host)
        if !sandbox_timezone.is_empty() {
            if host_timezone_available(&sandbox_timezone) == Some(false) {
                eprintln!(
                    "[sandbox-claude] warning: sandbox timezone `{}` was not found in the host zoneinfo database; only `TZ` is set and `/etc/localtime` keeps the host zone",
                    sandbox_timezone
                );
            }
            envs.insert("TZ".to_string(), sandbox_timezone);
        } else if let Ok(val) = env::var("TZ") {
            envs.insert("TZ".to_string(), val);
        }

        if !sandbox_locale.is_empty() {
            if host_locale_available(&sandbox_locale) == Some(false) {
                eprintln!(
                    "[sandbox-claude] warning: sandbox locale `{}` is not available on the host; programs inside the sandbox will fall back to `C`/`POSIX` (on Linux generate it with `locale-gen {}`; on macOS pick a name from `locale -a`)",
                    sandbox_locale, sandbox_locale
                );
            }
            envs.insert("LANG".to_string(), sandbox_locale.clone());
            envs.insert("LC_ALL".to_string(), sandbox_locale.clone());
            envs.insert("LC_CTYPE".to_string(), sandbox_locale);
        } else {
            for key in HOST_LOCALE_VARS {
                if let Ok(val) = env::var(key) {
                    envs.insert(key.to_string(), val);
                }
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
        let state_dir = sandbox_home_in_guest
            .join(".local/state")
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
        envs.insert("XDG_STATE_HOME".to_string(), state_dir);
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

        // Native URL + paste-code OAuth flow (`/login` inside the sandbox): the host browser can
        // never reach a localhost callback inside the sandbox's network namespace.
        envs.insert("BROWSER".to_string(), "none".to_string());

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

/// True when this configuration actually uses a persistent virtual device identity, i.e. when the
/// backends mount the sandbox home at a synthetic guest `$HOME` (`/home/<virtual user>`).
///
/// The macOS Seatbelt backend has no mount namespace and never loads a device profile, so it has
/// no guest home to keep in sync.
pub fn uses_device_profile(config: &Config) -> bool {
    (cfg!(target_os = "linux") && config.privacy.enabled)
        || (cfg!(target_os = "macos") && config.macos.backend == MacOsBackend::Microvm)
}

/// Guest `$HOME` the backends mount the sandbox home at for this configuration.
///
/// Mirrors [`linux::resolve_guest_paths`] (Linux) and `macos_vm::resolve_vm_hardware` (macOS
/// MicroVM).
pub fn effective_guest_home(config: &Config, profile: &DeviceProfile) -> String {
    if cfg!(target_os = "macos") || (config.privacy.enabled && config.privacy.mask_os_identity) {
        profile.guest_home()
    } else {
        linux::DEFAULT_GUEST_SANDBOX_HOME.to_string()
    }
}

/// Re-points stale absolute guest-`$HOME` references inside the sandbox home (e.g. the
/// `~/.local/bin/claude` symlink a previous virtual user installed) at the guest home this launch
/// actually uses, so a rotated device fingerprint does not orphan them. Never fatal: problems only
/// warn on stderr.
fn sync_sandbox_home_guest_home(sandbox_home: &Path, config: &Config, profile: &DeviceProfile) {
    let guest_home = effective_guest_home(config, profile);
    match guest_home_migration::sync_guest_home_references(sandbox_home, &guest_home, None) {
        Ok(sync) => {
            if let Some(summary) = sync.summary() {
                eprintln!("[sandbox-claude] note: {summary}");
            }
            if sync.failures > 0 {
                eprintln!(
                    "[sandbox-claude] warning: {} sandbox home entr(y/ies) could not be migrated to `{guest_home}`",
                    sync.failures
                );
            }
        }
        Err(err) => eprintln!(
            "[sandbox-claude] warning: failed to migrate sandbox home references to `{guest_home}`: {err:#}"
        ),
    }
}

/// Locale environment variables inherited from the host when the sandbox locale is not fixed.
const HOST_LOCALE_VARS: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_COLLATE",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_ADDRESS",
    "LC_IDENTIFICATION",
    "LC_MEASUREMENT",
    "LC_NAME",
    "LC_PAPER",
    "LC_TELEPHONE",
];

/// Host timezone databases, in lookup order (Linux + macOS).
const ZONEINFO_ROOTS: &[&str] = &[
    "/usr/share/zoneinfo",
    "/var/db/timezone/zoneinfo",
    "/usr/share/lib/zoneinfo",
];

/// Normalizes a locale name for comparison: `zh_CN.UTF-8` and `zh_CN.utf8` are the same locale.
fn locale_key(locale: &str) -> String {
    locale.trim().to_ascii_lowercase().replace('-', "")
}

/// Best-effort check whether the host provides `locale` (via `locale -a`).
///
/// Returns `None` when it cannot be determined (no `locale` binary, unsupported host, ...), so
/// callers must treat `None` as "no opinion" instead of "missing".
pub fn host_locale_available(locale: &str) -> Option<bool> {
    let wanted = locale_key(locale);
    if wanted.is_empty() {
        return None;
    }
    // `C` / `POSIX` exist in every libc, and `C.UTF-8` is built into glibc >= 2.35 while other
    // libcs (notably macOS) silently fall back to `C` — never report them as missing.
    if matches!(wanted.as_str(), "c" | "posix" | "c.utf8") {
        return Some(true);
    }
    let out = std::process::Command::new("locale").arg("-a").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let list = String::from_utf8_lossy(&out.stdout);
    Some(list.lines().any(|line| locale_key(line) == wanted))
}

/// Resolves the host zoneinfo file backing an IANA timezone name (`Asia/Shanghai`, `UTC`, ...).
///
/// Returns `None` for malformed names (`..`, absolute paths) and for zones the host does not ship.
pub fn host_zoneinfo_file(timezone: &str) -> Option<PathBuf> {
    let tz = timezone.trim();
    if tz.is_empty() || tz.contains("..") || tz.starts_with('/') {
        return None;
    }
    ZONEINFO_ROOTS
        .iter()
        .map(Path::new)
        .filter(|root| root.is_dir())
        .find_map(|root| {
            let candidate = root.join(tz);
            candidate.is_file().then_some(candidate)
        })
}

/// Best-effort check whether the host zoneinfo database contains `timezone`; `None` when no
/// zoneinfo database was found at all.
pub fn host_timezone_available(timezone: &str) -> Option<bool> {
    if timezone.trim().is_empty() {
        return None;
    }
    if !ZONEINFO_ROOTS.iter().any(|root| Path::new(root).is_dir()) {
        return None;
    }
    Some(host_zoneinfo_file(timezone).is_some())
}

/// Read-only roots the sandbox exposes to the guest. A shell outside these roots does not exist
/// inside the sandbox, so it must never be used as the guest shell.
pub const SANDBOX_VISIBLE_ROOTS: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/opt", "/System", "/usr/local",
];

/// Returns the host user's login shell as recorded in the passwd database (e.g. `/usr/bin/fish`),
/// falling back to `$SHELL` and finally `/bin/sh`.
pub fn host_login_shell() -> String {
    if let Some(shell) = passwd_login_shell() {
        return shell;
    }
    if let Ok(shell) = env::var("SHELL") {
        let trimmed = shell.trim();
        if trimmed.starts_with('/') {
            return trimmed.to_string();
        }
    }
    "/bin/sh".to_string()
}

/// Looks up the login shell of the current user in `/etc/passwd`.
fn passwd_login_shell() -> Option<String> {
    let uid = current_uid();
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let (_name, _pass, uid_field, _gid, _gecos, _home, shell) = match (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) {
            (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f), Some(g)) => (a, b, c, d, e, f, g),
            _ => continue,
        };
        if uid_field.parse::<u32>().ok() != Some(uid) {
            continue;
        }
        let shell = shell.trim();
        if shell.is_empty() || shell.ends_with("nologin") || shell.ends_with("/false") {
            return None;
        }
        return Some(shell.to_string());
    }
    None
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` is always safe to call and has no preconditions.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Returns the canonicalized path of a shell that the sandbox can actually reach, or `None` when
/// the candidate is missing, not executable, or lives outside the exposed system roots.
fn usable_guest_shell_in(candidate: &str, visible_roots: &[&str]) -> Option<String> {
    let trimmed = candidate.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let path = Path::new(trimmed);
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !canonical.is_file() {
        return None;
    }
    if !visible_roots
        .iter()
        .any(|root| canonical.starts_with(root))
    {
        return None;
    }
    Some(canonical.to_string_lossy().into_owned())
}

/// Resolves the system shell every sandbox session runs under: `sc shell` starts it directly and
/// a Claude Code session starts `claude` through it (see [`login_shell_claude_argv`]).
///
/// `"auto"` prefers the host user's login shell so the sandbox session feels native; anything
/// else is treated as an explicit absolute path. Whenever the preferred shell cannot be reached
/// from inside the sandbox, the resolution degrades to `/bin/bash` and then `/bin/sh` instead of
/// failing the whole session.
///
/// `visible_roots` lets a backend narrow the reachable roots: Linux omits `/opt` while the host OS
/// identity is masked, so a login shell living there must never be picked.
pub fn resolve_system_shell(preference: &str, visible_roots: &[&str]) -> String {
    let pref = preference.trim();
    if !pref.is_empty() && !pref.eq_ignore_ascii_case("auto") {
        if let Some(shell) = usable_guest_shell_in(pref, visible_roots) {
            return shell;
        }
    }
    if let Some(shell) = usable_guest_shell_in(&host_login_shell(), visible_roots) {
        return shell;
    }
    for fallback in ["/bin/bash", "/bin/sh"] {
        if let Some(shell) = usable_guest_shell_in(fallback, visible_roots) {
            return shell;
        }
    }
    "/bin/sh".to_string()
}

/// [`resolve_system_shell`] against every root a sandbox may expose.
pub fn resolve_interactive_shell(preference: &str) -> String {
    resolve_system_shell(preference, SANDBOX_VISIBLE_ROOTS)
}

/// Quotes `s` as a single shell word. POSIX single-quote escaping, which `fish` accepts as well.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Builds the argv that starts `claude` through the session's system shell as a login shell:
/// `<shell> -l -c "exec '<claude>' '<arg>' …"`.
///
/// The login shell loads the user's shell profile first (`fish`, `zsh`, `bash`, …), then `exec`
/// replaces it with `claude`, so the TTY, signal handling and exit code all belong to `claude`.
/// `claude` is referenced by absolute path because a login profile may rewrite `PATH`.
pub fn login_shell_claude_argv(shell: &str, claude_bin: &str, args: &[String]) -> Vec<String> {
    let mut script = format!("exec {}", shell_quote(claude_bin));
    for arg in args {
        script.push(' ');
        script.push_str(&shell_quote(arg));
    }
    vec![
        shell.to_string(),
        "-l".to_string(),
        "-c".to_string(),
        script,
    ]
}

/// Expands `$VAR` / `${VAR}` references in a host mount path using the host environment.
/// Unknown variables abort the launch instead of silently producing a bogus path.
fn expand_env_vars(raw: &str) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('$') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let (name, consumed) = if let Some(stripped) = after.strip_prefix('{') {
            match stripped.find('}') {
                Some(end) => (&stripped[..end], end + 2),
                None => bail!("unterminated `${{` in path `{}`", raw),
            }
        } else {
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            (&after[..end], end)
        };
        if name.is_empty() {
            bail!("empty environment variable reference in path `{}`", raw);
        }
        let value = env::var(name).with_context(|| {
            format!("unknown environment variable `${}` in path `{}`", name, raw)
        })?;
        out.push_str(&value);
        rest = &after[consumed..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Expands a configured `host` mount path: `$VAR` / `${VAR}` first, then a leading `~` / `~/`.
pub fn expand_host_mount_path(raw: &str, host_home: &Path) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("`host` must not be empty");
    }
    let expanded = expand_env_vars(trimmed)?;
    let path = if expanded == "~" {
        host_home.to_path_buf()
    } else if let Some(rest) = expanded.strip_prefix("~/") {
        host_home.join(rest)
    } else {
        PathBuf::from(&expanded)
    };
    if !path.is_absolute() {
        bail!(
            "`host` must be an absolute path or start with `~/` (got `{}`)",
            raw
        );
    }
    Ok(path)
}

/// Resolves a configured `guest` mount path. An empty value means "same path as the host";
/// `~` / `~/` always refer to the *sandbox* home, never the host home.
fn resolve_guest_mount_path(raw: &str, host_path: &Path, guest_home: &Path) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(host_path.to_path_buf());
    }
    let path = if trimmed == "~" {
        guest_home.to_path_buf()
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        guest_home.join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    if !path.is_absolute() {
        bail!(
            "`guest` must be an absolute path or start with `~/` (got `{}`)",
            raw
        );
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("`guest` must not contain `..` components (got `{}`)", raw);
    }
    Ok(path)
}

/// Guest paths a user mount may never shadow: they either carry the sandbox's own isolation
/// guarantees or are required by the sandbox runtime itself.
const PROTECTED_GUEST_PATHS: &[&str] = &[
    "/",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib32",
    "/lib64",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var",
    "/home",
    "/workspace",
    // sandbox-claude internals (see `sandbox::linux`)
    "/run/sandbox-claude",
    "/run/sandbox-claude/gate",
    "/run/sandbox-claude/claude",
    "/run/sandbox-claude/proxy.sock",
    "/run/bin",
    "/run/bin/relay",
    "/run/bin/claude",
    "/run/proxy.sock",
];

fn protected_guest_path_reason(guest: &Path, guest_home: &Path) -> Option<&'static str> {
    // Compare as normalized `Path` values so trailing/duplicate slashes (e.g. `/etc/`, `/usr//`)
    // cannot bypass the protected-path check.
    if PROTECTED_GUEST_PATHS.iter().any(|p| Path::new(p) == guest) {
        return Some("it is required by the sandbox runtime");
    }
    if guest == guest_home {
        return Some("it would shadow the isolated sandbox home");
    }
    if guest == guest_home.join(".claude") {
        return Some("it would shadow the isolated Claude account state");
    }
    None
}

/// Warns (on stderr) when a mount would expose isolation-critical host state. Mounts stay generic
/// and are never blocked here — the warning makes the exposure explicit.
fn warn_on_risky_mount_source(host: &Path, host_home: &Path, data_root: &Path, label: &str) {
    let canon = fs::canonicalize(host).unwrap_or_else(|_| host.to_path_buf());
    let canon_of = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());

    let data = canon_of(data_root);
    if canon == data || data.starts_with(&canon) || canon.starts_with(&data) {
        eprintln!(
            "[sandbox-claude] warning: {label} mounts `{}`, which exposes sandbox-claude's own data root (`{}`: isolated Claude accounts, proxy state) inside the sandbox",
            host.display(),
            data_root.display()
        );
    }

    let host_claude = canon_of(&host_home.join(".claude"));
    if canon == host_claude || host_claude.starts_with(&canon) {
        eprintln!(
            "[sandbox-claude] warning: {label} mounts `{}`, which exposes the host `~/.claude` login state inside the sandbox",
            host.display()
        );
    }

    let home = canon_of(host_home);
    if canon == home || home.starts_with(&canon) {
        eprintln!(
            "[sandbox-claude] warning: {label} mounts `{}`, which exposes the entire host home directory (SSH keys, cloud credentials, ...) inside the sandbox",
            host.display()
        );
    }
}

/// Warns about mounts that keep their host path inside the sandbox while the rest of the host home
/// is remapped (`[privacy] virtual_workspace`): such a path shows the real home directory, and with
/// it the host username, to everything running in the sandbox. Also applies the usual risky-source
/// warnings to the legacy `extra_ro_binds`.
pub(crate) fn warn_on_same_path_mounts(spec: &SandboxSpec, remap_paths: bool) {
    let home = fs::canonicalize(&spec.host_home).unwrap_or_else(|_| spec.host_home.clone());
    let under_home = |p: &Path| {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .starts_with(&home)
    };
    for extra in &spec.config.filesystem.extra_ro_binds {
        let expanded = match extra.strip_prefix("~/") {
            Some(rest) => spec.host_home.join(rest),
            None => PathBuf::from(extra),
        };
        if !expanded.exists() {
            continue;
        }
        warn_on_risky_mount_source(
            &expanded,
            &spec.host_home,
            &spec.paths.data_root,
            "filesystem.extra_ro_binds",
        );
        if remap_paths && under_home(&expanded) {
            eprintln!(
                "[sandbox-claude] warning: filesystem.extra_ro_binds mounts `{}` at its host path, so the real home directory (and username) is visible inside the sandbox; use a [[filesystem.mounts]] entry with a `guest` path instead",
                expanded.display()
            );
        }
    }
    // Linux's `append_claude_target_mounts` remaps host-home `extra_ro_dirs` under
    // `/var/local/toolchains/claude-pkg-*`, so only warn on platforms that bind them in place.
    #[cfg(not(target_os = "linux"))]
    if let SandboxTarget::Claude { resolved, .. } = &spec.target {
        for dir in &resolved.extra_ro_dirs {
            if remap_paths && under_home(dir) {
                eprintln!(
                    "[sandbox-claude] warning: the npm-installed Claude Code package (`{}`) is mounted at its host path, so the real home directory (and username) is visible inside the sandbox; the native installer avoids this",
                    dir.display()
                );
            }
        }
    }
}

/// Resolves `[filesystem.mounts]` entries into concrete host/guest path pairs.
///
/// - `enabled = false` entries are skipped silently.
/// - Malformed entries (relative paths, `..`, unknown env vars, protected guest paths) abort the
///   launch with a clear error instead of being silently ignored.
/// - Entries whose host path does not exist are skipped with a warning.
pub fn resolve_mounts_for(
    mounts: &[MountConfig],
    host_home: &Path,
    guest_home: &Path,
    data_root: &Path,
) -> Result<Vec<ResolvedMount>> {
    let mut out: Vec<ResolvedMount> = Vec::new();

    for (idx, m) in mounts.iter().enumerate() {
        let label = format!("[[filesystem.mounts]] entry #{}", idx + 1);
        if !m.enabled {
            continue;
        }

        let host_path = expand_host_mount_path(&m.host, host_home)
            .with_context(|| format!("invalid `host` in {label}"))?;
        let guest_path = resolve_guest_mount_path(&m.guest, &host_path, guest_home)
            .with_context(|| format!("invalid `guest` in {label}"))?;

        if let Some(reason) = protected_guest_path_reason(&guest_path, guest_home) {
            bail!(
                "{label}: refusing to mount onto guest path `{}` ({reason})",
                guest_path.display()
            );
        }

        if !host_path.exists() {
            eprintln!(
                "[sandbox-claude] warning: {label}: host path `{}` does not exist; skipping this mount",
                host_path.display()
            );
            continue;
        }

        warn_on_risky_mount_source(&host_path, host_home, data_root, &label);

        if let Some(prev) = out.iter().find(|r| r.guest_path == guest_path) {
            eprintln!(
                "[sandbox-claude] warning: {label}: guest path `{}` is already mounted from `{}`; the later entry wins",
                guest_path.display(),
                prev.host_path.display()
            );
            out.retain(|r| r.guest_path != guest_path);
        }

        out.push(ResolvedMount {
            host_path,
            guest_path,
            mode: m.mode,
        });
    }

    Ok(out)
}

/// Rejects a mount that would shadow a guest path the sandbox itself relies on (e.g. the guest
/// workspace), which `resolve_mounts_for` cannot know about on its own.
pub fn reject_shadowed_guest_path(
    mounts: &[ResolvedMount],
    protected: &Path,
    what: &str,
) -> Result<()> {
    if let Some(m) = mounts.iter().find(|m| m.guest_path == protected) {
        bail!(
            "[[filesystem.mounts]]: refusing to mount `{}` onto guest path `{}` (it is {what})",
            m.host_path.display(),
            protected.display()
        );
    }
    Ok(())
}

pub fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

/// Waits for a sandbox child process while handling host signals cleanly:
/// - `SIGINT` is absorbed in the wrapper (the terminal foreground process group already delivers
///   `SIGINT` to the sandboxed shell / `claude`, and using a Tokio handler ensures children inherit
///   `SIG_DFL` across `exec`), preventing Ctrl-C from killing `sc` and triggering
///   `bwrap --die-with-parent` or skipping post-session Git audit / auth reconciliation.
/// - `SIGTERM` and `SIGHUP` are forwarded to the child so it can exit gracefully before our
///   post-session cleanup runs.
pub async fn wait_child_forwarding_signals(child: &mut tokio::process::Child) -> Result<i32> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;

    let mut forwarded_term = false;
    loop {
        tokio::select! {
            status = child.wait() => {
                return Ok(exit_code_from_status(status?));
            }
            _ = sigint.recv() => {
                // Interactive TTY delivers SIGINT to the foreground process group directly.
                // Keep waiting so `sc shell` Ctrl-C works and post-session hooks always run.
            }
            _ = sigterm.recv() => {
                if !forwarded_term {
                    forwarded_term = true;
                    if let Some(pid) = child.id() {
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM); }
                    }
                    if let Ok(status) = tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await {
                        return Ok(exit_code_from_status(status?));
                    }
                    let _ = child.start_kill();
                }
            }
            _ = sighup.recv() => {
                if !forwarded_term {
                    forwarded_term = true;
                    if let Some(pid) = child.id() {
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP); }
                    }
                    if let Ok(status) = tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await {
                        return Ok(exit_code_from_status(status?));
                    }
                    let _ = child.start_kill();
                }
            }
        }
    }
}

pub async fn run_sandbox(spec: &SandboxSpec) -> Result<i32> {
    // Snapshot the workspace's Git metadata before launch (creating a missing `hooks` / `config`
    // so it can be mounted read-only, refusing symlinked metadata) and audit what the sandbox left
    // behind afterwards, on every backend: new repositories, gitlinks and redirect files cannot be
    // pre-mounted without creating them on the host.
    let guard = if spec.config.filesystem.protect_git_hooks {
        Some(std::sync::Arc::new(workspace_guard::prepare(&spec.workspace)?))
    } else {
        None
    };
    let mut spec = spec.clone();
    spec.workspace_guard = guard.clone();
    let result = run_sandbox_backend(&spec).await;
    if let Some(guard) = guard {
        guard.audit_after_session();
    }
    result
}

async fn run_sandbox_backend(spec: &SandboxSpec) -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        linux::run_bwrap_sandbox(spec).await
    }
    #[cfg(target_os = "macos")]
    {
        match spec.config.macos.backend {
            MacOsBackend::Seatbelt => macos::run_seatbelt_sandbox(spec).await,
            MacOsBackend::Microvm => macos_vm::run_macos_microvm_sandbox(spec).await,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = spec;
        anyhow::bail!("sandbox-claude sandbox only supports Linux and macOS");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn env_spec(locale: Option<&str>, timezone: Option<&str>, privacy_enabled: bool) -> SandboxSpec {
        let mut config = Config::default();
        config.privacy.enabled = privacy_enabled;
        config.sandbox.locale = locale.map(str::to_string);
        config.sandbox.timezone = timezone.map(str::to_string);
        SandboxSpec {
            workspace: PathBuf::from("/home/alice/projects/demo"),
            host_home: PathBuf::from("/home/alice"),
            paths: GatePaths {
                data_root: PathBuf::from("/home/alice/.local/share/sandbox-claude"),
                sandbox_home: PathBuf::from(
                    "/home/alice/.local/share/sandbox-claude/pools/default/home",
                ),
                claude_config_dir: PathBuf::from(
                    "/home/alice/.local/share/sandbox-claude/pools/default/home/.claude",
                ),
                run_dir: PathBuf::from("/home/alice/.local/share/sandbox-claude/run"),
                logs_dir: PathBuf::from("/home/alice/.local/share/sandbox-claude/logs"),
                shared_claude: true,
                scope_label: "shared:default".into(),
            },
            target: SandboxTarget::Shell { args: vec![] },
            config,
            proxy_unix_sock: None,
            proxy_tcp_port: None,
            proxy_token: None,
            shared_tun_holder_pid: None,
            shared_resolv_conf: None,
            toolchains: vec![],
            device_profile: None,
            workspace_guard: None,
        }
    }

    fn build_env(spec: &SandboxSpec, apply_linux_privacy: bool) -> BTreeMap<String, String> {
        spec.build_sanitized_env(
            Path::new("/home/sandbox"),
            "sandbox",
            "/bin/bash",
            &[],
            apply_linux_privacy,
        )
    }

    #[test]
    fn configured_locale_and_timezone_apply_on_every_backend() {
        for (privacy_enabled, apply_linux_privacy) in [(true, true), (false, true), (false, false)] {
            let spec = env_spec(Some("zh-CN"), Some("Asia/Shanghai"), privacy_enabled);
            let envs = build_env(&spec, apply_linux_privacy);
            assert_eq!(envs.get("TZ").map(String::as_str), Some("Asia/Shanghai"));
            for key in ["LANG", "LC_ALL", "LC_CTYPE"] {
                assert_eq!(
                    envs.get(key).map(String::as_str),
                    Some("zh_CN.UTF-8"),
                    "{key} (privacy={privacy_enabled}, linux_privacy={apply_linux_privacy})"
                );
            }
        }
    }

    #[test]
    fn explicit_empty_locale_and_timezone_inherit_the_host() {
        let spec = env_spec(Some(""), Some(""), true);
        let envs = build_env(&spec, true);
        for key in ["TZ", "LANG", "LC_ALL", "LC_CTYPE"] {
            assert_eq!(
                envs.get(key).cloned(),
                env::var(key).ok(),
                "{key} should be inherited verbatim from the host"
            );
        }
    }

    #[test]
    fn unconfigured_locale_and_timezone_inherit_the_host() {
        for (privacy_enabled, apply_linux_privacy) in [(true, true), (false, true), (false, false)] {
            let spec = env_spec(None, None, privacy_enabled);
            let envs = build_env(&spec, apply_linux_privacy);
            for key in ["TZ", "LANG", "LC_ALL", "LC_CTYPE"] {
                assert_eq!(
                    envs.get(key).cloned(),
                    env::var(key).ok(),
                    "{key} (privacy={privacy_enabled}, linux_privacy={apply_linux_privacy})"
                );
            }
        }
    }

    #[test]
    fn host_availability_checks_are_best_effort() {
        assert_eq!(host_timezone_available(""), None);
        assert_eq!(host_timezone_available("../etc/passwd"), Some(false));
        assert_eq!(host_timezone_available("/etc/localtime"), Some(false));
        // Only assert real zoneinfo lookups when the host ships a zoneinfo database at all.
        if host_timezone_available("UTC").is_some() {
            assert_eq!(host_timezone_available("UTC"), Some(true));
            assert_eq!(host_timezone_available("Not/AZone"), Some(false));
        }
        assert_eq!(host_locale_available(""), None);
        assert_ne!(host_locale_available("C"), Some(false));
        // `C` / `POSIX` / `C.UTF-8` are always treated as available (macOS has no `C.UTF-8`)
        assert_eq!(host_locale_available("C"), Some(true));
        assert_eq!(host_locale_available("POSIX"), Some(true));
        assert_eq!(host_locale_available("C.UTF-8"), Some(true));
        // `zh_CN.UTF-8` and `zh_CN.utf8` must compare equal
        assert_eq!(locale_key("zh_CN.UTF-8"), locale_key(" zh_cn.utf8 "));
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sc-mount-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn entry(host: &str, guest: &str, mode: MountMode) -> MountConfig {
        MountConfig {
            enabled: true,
            host: host.to_string(),
            guest: guest.to_string(),
            mode,
        }
    }

    #[test]
    fn default_config_mounts_nothing_until_entries_are_configured() {
        let root = tmp("default");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(&data).unwrap();

        // Nothing is exposed by default: mounts only exist once `config.toml` declares them.
        let mounts = resolve_mounts_for(
            &crate::config::default_mounts(),
            &home,
            Path::new("/home/sandbox"),
            &data,
        )
        .unwrap();
        assert!(mounts.is_empty(), "unexpected default mounts: {mounts:?}");

        // The `~/.config` example `sc init` writes into `config.toml` resolves as documented.
        let mounts = resolve_mounts_for(
            &[entry("~/.config", "~/.config", MountMode::Ro)],
            &home,
            Path::new("/home/sandbox"),
            &data,
        )
        .unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].host_path, home.join(".config"));
        assert_eq!(mounts[0].guest_path, PathBuf::from("/home/sandbox/.config"));
        assert_eq!(mounts[0].mode, MountMode::Ro);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mounts_expand_tilde_and_env_and_default_guest_to_host_path() {
        let root = tmp("expand");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(home.join("data")).unwrap();
        fs::create_dir_all(root.join("envdir")).unwrap();
        fs::create_dir_all(&data).unwrap();

        // SAFETY: single-threaded test setup; the variable name is unique to this test.
        unsafe { env::set_var("SC_TEST_MOUNT_DIR", root.join("envdir")) };

        let mounts = resolve_mounts_for(
            &[
                entry("~/data", "", MountMode::Ro),
                entry("${SC_TEST_MOUNT_DIR}/", "/mnt/cache", MountMode::Rw),
                entry("$SC_TEST_MOUNT_DIR", "/mnt/unbraced", MountMode::Ro),
            ],
            &home,
            Path::new("/home/sandbox"),
            &data,
        )
        .unwrap();

        // Empty `guest` keeps the host path; `~` resolves against the *host* home
        assert_eq!(mounts[0].host_path, home.join("data"));
        assert_eq!(mounts[0].guest_path, home.join("data"));
        assert_eq!(mounts[0].mode, MountMode::Ro);

        // `$VAR` and `${VAR}` expand from the host environment without consuming trailing chars or panicking
        assert_eq!(mounts[1].host_path, root.join("envdir"));
        assert_eq!(mounts[1].guest_path, PathBuf::from("/mnt/cache"));
        assert_eq!(mounts[1].mode, MountMode::Rw);
        assert_eq!(mounts[2].host_path, root.join("envdir"));
        assert_eq!(mounts[2].guest_path, PathBuf::from("/mnt/unbraced"));
        assert_eq!(mounts[2].mode, MountMode::Ro);

        unsafe { env::remove_var("SC_TEST_MOUNT_DIR") };
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn disabled_and_missing_entries_are_skipped() {
        let root = tmp("skip");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(home.join("real")).unwrap();
        fs::create_dir_all(&data).unwrap();

        let mut off = entry("~/real", "/mnt/real", MountMode::Ro);
        off.enabled = false;

        let mounts = resolve_mounts_for(
            &[off, entry("~/missing", "/mnt/missing", MountMode::Ro)],
            &home,
            Path::new("/home/sandbox"),
            &data,
        )
        .unwrap();
        assert!(mounts.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_and_protected_entries_are_rejected() {
        let root = tmp("invalid");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(home.join("data")).unwrap();
        fs::create_dir_all(&data).unwrap();
        let guest_home = Path::new("/home/sandbox");

        for (host, guest) in [
            ("relative/path", ""),
            ("~/data", "relative/guest"),
            ("~/data", "/mnt/../etc"),
            ("$SC_TEST_UNDEFINED_VAR", "/mnt/x"),
        ] {
            let err = resolve_mounts_for(
                &[entry(host, guest, MountMode::Ro)],
                &home,
                guest_home,
                &data,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("[[filesystem.mounts]] entry #1"),
                "unexpected error for {host:?} -> {guest:?}: {err:#}"
            );
        }

        // Shadowing sandbox-critical guest paths must be refused (including trailing/duplicate slashes)
        for guest in [
            "/",
            "/usr",
            "/usr/",
            "/usr//",
            "/etc",
            "/etc/",
            "/proc",
            "/run",
            "/run/bin/claude",
            "/run//bin/claude",
            "~",
            "~/.claude",
        ] {
            let err = resolve_mounts_for(
                &[entry("~/data", guest, MountMode::Ro)],
                &home,
                guest_home,
                &data,
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("refusing to mount onto guest path"),
                "protected guest path {guest:?} was accepted: {err:#}"
            );
        }

        // A sibling path under the sandbox home is fine
        let ok = resolve_mounts_for(
            &[entry("~/data", "~/.config", MountMode::Ro)],
            &home,
            guest_home,
            &data,
        )
        .unwrap();
        assert_eq!(ok[0].guest_path, PathBuf::from("/home/sandbox/.config"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn later_entry_wins_for_duplicate_guest_paths() {
        let root = tmp("dup");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(home.join("a")).unwrap();
        fs::create_dir_all(home.join("b")).unwrap();
        fs::create_dir_all(&data).unwrap();

        let mounts = resolve_mounts_for(
            &[
                entry("~/a", "/mnt/shared", MountMode::Ro),
                entry("~/b", "/mnt/shared", MountMode::Rw),
            ],
            &home,
            Path::new("/home/sandbox"),
            &data,
        )
        .unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].host_path, home.join("b"));
        assert_eq!(mounts[0].mode, MountMode::Rw);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn interactive_shell_always_resolves_to_a_usable_absolute_path() {
        for pref in ["auto", "", "   ", "/bin/bash", "/definitely/not/here"] {
            let shell = resolve_interactive_shell(pref);
            assert!(shell.starts_with('/'), "pref {pref:?} -> {shell}");
            assert!(Path::new(&shell).is_file(), "pref {pref:?} -> {shell}");
        }
    }

    #[test]
    fn shells_outside_the_exposed_system_roots_are_rejected() {
        // Inside the exposed roots -> usable.
        assert!(usable_guest_shell_in("/usr/bin/env", SANDBOX_VISIBLE_ROOTS).is_some());
        // Outside them (the sandbox cannot reach it) -> rejected.
        assert!(usable_guest_shell_in("/etc/passwd", SANDBOX_VISIBLE_ROOTS).is_none());
        assert!(
            usable_guest_shell_in("/home/someone/.local/bin/fish", SANDBOX_VISIBLE_ROOTS).is_none()
        );
        // Missing / relative -> rejected.
        assert!(usable_guest_shell_in("/nonexistent/shell", SANDBOX_VISIBLE_ROOTS).is_none());
        assert!(usable_guest_shell_in("bash", SANDBOX_VISIBLE_ROOTS).is_none());
    }

    #[test]
    fn narrowed_roots_reject_shells_the_backend_does_not_expose() {
        // A shell outside the roots the backend exposes must never be picked, even when it exists
        // on the host (Linux hides `/opt` while masking the host OS identity).
        assert!(usable_guest_shell_in("/usr/bin/env", &["/bin", "/sbin"]).is_none());
        assert!(usable_guest_shell_in("/usr/bin/env", &["/usr", "/bin"]).is_some());
        // With no reachable root at all the resolution still degrades to a plain `/bin/sh` path
        // instead of failing the session.
        assert_eq!(
            resolve_system_shell("auto", &["/definitely/not/here"]),
            "/bin/sh"
        );
    }

    #[test]
    fn claude_is_launched_through_the_login_shell_with_quoted_arguments() {
        let argv = login_shell_claude_argv(
            "/usr/bin/fish",
            "/run/sandbox-claude/claude",
            &["--resume".to_string(), "it's here".to_string()],
        );
        assert_eq!(argv[0], "/usr/bin/fish");
        assert_eq!(argv[1], "-l");
        assert_eq!(argv[2], "-c");
        // `exec` keeps the TTY/exit code on `claude`; every argument stays one shell word.
        assert_eq!(
            argv[3],
            "exec '/run/sandbox-claude/claude' '--resume' 'it'\\''s here'"
        );

        // No arguments still yields a valid `-c` script.
        let bare = login_shell_claude_argv("/bin/sh", "/run/bin/claude", &[]);
        assert_eq!(bare[3], "exec '/run/bin/claude'");
    }

    #[test]
    fn host_path_is_mapped_into_the_sandbox_in_host_order() {
        let root = tmp("hostpath");
        let home = root.join("home");
        let data = root.join("data");
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        fs::create_dir_all(&data).unwrap();
        let host_home = fs::canonicalize(&home).unwrap();

        let mut spec = env_spec(None, None, false);
        spec.host_home = host_home.clone();
        spec.paths.data_root = data;

        let toolchains = vec![ResolvedToolchainMount {
            host_path: host_home.join(".cargo/bin"),
            guest_path: PathBuf::from("/var/local/toolchains/cargo/bin"),
            add_to_path: true,
            env_hint: None,
        }];
        let host_path = [
            host_home.join(".local/bin").to_string_lossy().into_owned(),
            host_home.join(".cargo/bin").to_string_lossy().into_owned(),
            "/usr/bin".to_string(),
            "/definitely/not/here".to_string(),
            host_home.join("missing").to_string_lossy().into_owned(),
        ]
        .join(":");
        let guest_home = Path::new("/home/sandbox");
        let roots = &["/usr", "/bin"];

        let plan = spec.map_host_path(&host_path, &toolchains, guest_home, roots, true);
        // Host order is preserved; an entry already covered by a toolchain reuses its guest path.
        assert_eq!(plan.entries[0], "/var/local/toolchains/local/bin");
        assert_eq!(plan.entries[1], "/var/local/toolchains/cargo/bin");
        assert!(plan.entries.contains(&"/usr/bin".to_string()));
        // Unreachable or missing entries are dropped instead of dangling.
        assert!(
            !plan
                .entries
                .iter()
                .any(|e| e.contains("definitely") || e.contains("missing")),
            "{:?}",
            plan.entries
        );
        // Writable sandbox-home bin dirs come before the base system dirs.
        let local_bin = plan
            .entries
            .iter()
            .position(|e| e == "/home/sandbox/.local/bin")
            .unwrap();
        let sys_bin = plan.entries.iter().position(|e| e == "/bin").unwrap();
        assert!(local_bin < sys_bin);
        // Exactly one extra mount: `~/.local/bin`, remapped so the host username never leaks.
        assert_eq!(plan.mounts.len(), 1);
        assert_eq!(plan.mounts[0].host_path, host_home.join(".local/bin"));
        assert_eq!(
            plan.mounts[0].guest_path,
            PathBuf::from("/var/local/toolchains/local/bin")
        );

        // Without remapping (macOS Seatbelt) the entry stays at its host path.
        let plan = spec.map_host_path(&host_path, &toolchains, guest_home, roots, false);
        assert_eq!(plan.mounts[0].guest_path, host_home.join(".local/bin"));

        // `auto_mount_toolchains = false` adds no mounts and drops those entries.
        spec.config.filesystem.auto_mount_toolchains = false;
        let plan = spec.map_host_path(&host_path, &toolchains, guest_home, roots, true);
        assert!(plan.mounts.is_empty());
        assert!(!plan.entries.iter().any(|e| e == "/var/local/toolchains/local/bin"));

        let _ = fs::remove_dir_all(&root);
    }

    /// `~/.local/bin` symlinks pointing back into the host home (native `claude` install, `sc`,
    /// links into other toolchains) would dangle under the remapped mount: they are re-made in a
    /// link farm placed right before that `PATH` entry.
    #[test]
    fn dangling_path_symlinks_are_repaired_in_a_link_farm() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tmp("linkfarm");
        let home = root.join("home");
        let data = home.join(".local/share/sandbox-claude");
        for d in [".local/bin", ".local/share/claude/versions", ".cargo/bin", ".ssh", "notes"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::create_dir_all(&data).unwrap();
        let host_home = fs::canonicalize(&home).unwrap();
        let exe = |p: PathBuf| {
            fs::write(&p, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let claude = exe(host_home.join(".local/share/claude/versions/2.1.0"));
        exe(host_home.join(".local/bin/sandbox-claude"));
        exe(host_home.join(".local/bin/herdr-core"));
        exe(host_home.join(".cargo/bin/matugen"));
        let key = exe(host_home.join(".ssh/helper"));
        fs::write(host_home.join("notes/todo.txt"), "x").unwrap();
        let bin = host_home.join(".local/bin");
        symlink(&claude, bin.join("claude")).unwrap();
        symlink(bin.join("sandbox-claude"), bin.join("sc")).unwrap();
        symlink(host_home.join(".cargo/bin/matugen"), bin.join("matugen")).unwrap();
        symlink("herdr-core", bin.join("hc")).unwrap(); // relative, inside the mount: fine
        symlink("/usr/bin/env", bin.join("sysenv")).unwrap(); // visible system path: fine
        symlink(&key, bin.join("secret")).unwrap(); // credential dir: never bound
        symlink(host_home.join("notes/todo.txt"), bin.join("todo")).unwrap(); // not executable
        symlink(host_home.join("gone"), bin.join("stale")).unwrap(); // dangling on host too

        let mut spec = env_spec(None, None, false);
        spec.host_home = host_home.clone();
        spec.paths.data_root = data;
        let mounts = vec![
            ResolvedToolchainMount {
                host_path: host_home.join(".cargo/bin"),
                guest_path: PathBuf::from("/var/local/toolchains/cargo/bin"),
                add_to_path: true,
                env_hint: None,
            },
            ResolvedToolchainMount {
                host_path: bin.clone(),
                guest_path: PathBuf::from("/var/local/toolchains/local/bin"),
                add_to_path: false,
                env_hint: None,
            },
        ];
        let mut entries = vec![
            "/var/local/toolchains/cargo/bin".to_string(),
            "/var/local/toolchains/local/bin".to_string(),
            "/usr/bin".to_string(),
        ];
        let farms = spec.plan_path_link_farms(&mounts, &mut entries, &["/usr", "/bin"]);

        assert_eq!(farms.len(), 1);
        let farm = &farms[0];
        assert_eq!(farm.guest_dir, PathBuf::from("/var/local/toolchains/links/0"));
        assert_eq!(
            farm.links,
            vec![
                ("claude".to_string(), LinkFix::BindFile(claude.clone())),
                (
                    "matugen".to_string(),
                    LinkFix::Symlink(PathBuf::from("/var/local/toolchains/cargo/bin/matugen"))
                ),
                (
                    "sc".to_string(),
                    LinkFix::Symlink(PathBuf::from("/var/local/toolchains/local/bin/sandbox-claude"))
                ),
            ]
        );
        // The farm sits right before the directory it repairs; lookup order is otherwise kept.
        assert_eq!(
            entries,
            [
                "/var/local/toolchains/cargo/bin",
                "/var/local/toolchains/links/0",
                "/var/local/toolchains/local/bin",
                "/usr/bin",
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }

    /// Automatic mounts never expose the home itself, credential stores, the data root or host
    /// sockets, whatever the host `PATH` or toolchain discovery comes up with.
    #[test]
    fn automatic_mounts_skip_credentials_data_root_and_sockets() {
        let root = tmp("refuse");
        let home = root.join("home");
        let data = home.join(".local/share/sandbox-claude");
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join("tools/bin")).unwrap();
        fs::create_dir_all(home.join("agent")).unwrap();
        fs::create_dir_all(home.join("nested/sub")).unwrap();
        fs::create_dir_all(&data).unwrap();
        let _agent = std::os::unix::net::UnixListener::bind(home.join("agent/s.sock")).unwrap();
        let _nested =
            std::os::unix::net::UnixListener::bind(home.join("nested/sub/inner.sock")).unwrap();
        let host_home = fs::canonicalize(&home).unwrap();
        let data = fs::canonicalize(&data).unwrap();

        let mut spec = env_spec(None, None, false);
        spec.host_home = host_home.clone();
        spec.paths.data_root = data.clone();

        let host_path = [
            host_home.clone(),
            host_home.join(".local"),
            host_home.join("agent"),
            host_home.join("nested"),
            host_home.join(".local/bin"),
            host_home.join("tools/bin"),
        ]
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(":");
        let plan = spec.map_host_path(&host_path, &[], Path::new("/home/sandbox"), &["/usr"], true);
        let mounted: Vec<PathBuf> = plan.mounts.iter().map(|m| m.host_path.clone()).collect();
        assert_eq!(
            mounted,
            [host_home.join(".local/bin"), host_home.join("tools/bin")],
            "only directories without credentials, data root or sockets are mounted"
        );
        assert!(!plan.entries.iter().any(|e| e == "/var/local/toolchains"));

        spec.toolchains = vec![
            ToolchainMount {
                host_path: host_home.clone(),
                add_to_path: true,
            },
            ToolchainMount {
                host_path: host_home.join(".local/bin"),
                add_to_path: true,
            },
        ];
        let resolved = spec.resolve_toolchain_mounts(true);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].host_path, host_home.join(".local/bin"));

        for runtime in ["/run/user", "/run/user/1000"] {
            assert!(auto_mount_refusal(Path::new(runtime), &host_home, &data).is_some());
        }
        assert!(auto_mount_refusal(&host_home.join(".local/bin"), &host_home, &data).is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sanitized_path_mounts_strip_host_symlinks_and_sandbox_markers() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tmp("sanitize-bin");
        let home = root.join("home");
        let data = home.join(".local/share/sandbox-claude");
        for d in [".local/bin", ".local/share/claude/versions", ".cargo/bin", ".ssh"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::create_dir_all(&data).unwrap();
        let host_home = fs::canonicalize(&home).unwrap();
        let exe = |p: PathBuf| {
            fs::write(&p, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let claude = exe(host_home.join(".local/share/claude/versions/2.1.0"));
        let sc_bin = exe(host_home.join(".local/bin/sandbox-claude"));
        let regular = exe(host_home.join(".local/bin/mytool"));
        exe(host_home.join(".cargo/bin/matugen"));
        let key = exe(host_home.join(".ssh/helper"));
        let bin = host_home.join(".local/bin");
        symlink(&claude, bin.join("claude")).unwrap();
        symlink(&sc_bin, bin.join("sc")).unwrap();
        symlink(host_home.join(".cargo/bin/matugen"), bin.join("matugen")).unwrap();
        symlink("mytool", bin.join("mt")).unwrap();
        symlink("/usr/bin/env", bin.join("sysenv")).unwrap();
        symlink(&key, bin.join("secret")).unwrap();
        symlink(host_home.join("gone"), bin.join("stale")).unwrap();

        let mut spec = env_spec(None, None, true);
        spec.host_home = host_home.clone();
        spec.paths.data_root = data;
        let mut mounts = vec![
            ResolvedToolchainMount {
                host_path: host_home.join(".cargo/bin"),
                guest_path: PathBuf::from("/var/local/toolchains/cargo/bin"),
                add_to_path: true,
                env_hint: None,
            },
            ResolvedToolchainMount {
                host_path: bin.clone(),
                guest_path: PathBuf::from("/var/local/toolchains/local/bin"),
                add_to_path: false,
                env_hint: None,
            },
        ];
        let entries = vec![
            "/var/local/toolchains/cargo/bin".to_string(),
            "/var/local/toolchains/local/bin".to_string(),
            "/usr/bin".to_string(),
        ];

        let materialized = spec.materialize_sanitized_path_mounts(
            &mut mounts,
            &entries,
            &["/usr", "/bin"],
            Some(&sc_bin),
        );
        // `~/.local/bin` was replaced in place; `~/.cargo/bin` (clean) stayed a raw mount.
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].guest_path, PathBuf::from("/var/local/toolchains/cargo/bin"));
        assert_eq!(materialized.len(), 1);
        assert_eq!(
            materialized[0].guest_dir,
            PathBuf::from("/var/local/toolchains/local/bin")
        );
        assert_eq!(
            materialized[0].links,
            vec![
                ("claude".to_string(), LinkFix::BindFile(claude)),
                (
                    "matugen".to_string(),
                    LinkFix::Symlink(PathBuf::from("/var/local/toolchains/cargo/bin/matugen"))
                ),
                ("mt".to_string(), LinkFix::Symlink(PathBuf::from("mytool"))),
                ("mytool".to_string(), LinkFix::BindFile(regular)),
                (
                    "sysenv".to_string(),
                    LinkFix::Symlink(PathBuf::from("/usr/bin/env"))
                ),
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn passwd_lookup_returns_an_absolute_login_shell() {
        if let Some(shell) = passwd_login_shell() {
            assert!(shell.starts_with('/'), "{shell}");
            assert!(!shell.ends_with("nologin"), "{shell}");
        }
    }

    #[test]
    fn auto_mount_refusal_blocks_subdirectories_inside_sensitive_dirs_and_data_root() {
        let root = std::env::temp_dir().join(format!("sc-automount-refuse-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home/alice");
        let data_root = home.join(".local/share/sandbox-claude");
        let ssh_sub = home.join(".ssh/sub");
        let claude_sub = home.join(".claude/local");
        let data_sub = data_root.join("pools/other/home/.local/bin");
        let safe_dir = home.join(".cargo/bin");
        for d in [&ssh_sub, &claude_sub, &data_sub, &safe_dir] {
            fs::create_dir_all(d).unwrap();
        }
        assert!(auto_mount_refusal(&ssh_sub, &home, &data_root).is_some());
        assert!(auto_mount_refusal(&claude_sub, &home, &data_root).is_some());
        assert!(auto_mount_refusal(&data_sub, &home, &data_root).is_some());
        assert!(auto_mount_refusal(&safe_dir, &home, &data_root).is_none());
        let _ = fs::remove_dir_all(&root);
    }
}
