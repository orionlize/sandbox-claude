use crate::paths::sanitize_name;
use anyhow::{Context, Result};
use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub name: String,
    pub dir: PathBuf,
    pub claude_config_dir: PathBuf,
    pub logged_in: bool,
    pub account_uuid: Option<String>,
    pub email: Option<String>,
    pub organization: Option<String>,
    pub is_default: bool,
}

impl AccountInfo {
    pub fn status_summary(&self) -> String {
        if self.logged_in {
            match (&self.email, &self.organization) {
                (Some(email), Some(org)) => format!("logged in ({}, {})", email, org),
                (Some(email), None) => format!("logged in ({})", email),
                (None, Some(org)) => format!("logged in ({})", org),
                (None, None) => "logged in".to_string(),
            }
        } else {
            "not logged in".to_string()
        }
    }

    pub fn display_identity(&self) -> String {
        match (&self.email, &self.organization) {
            (Some(email), Some(org)) => format!("{}, {}", email, org),
            (Some(email), None) => email.clone(),
            (None, Some(org)) => org.clone(),
            (None, None) => self
                .account_uuid
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
        }
    }

    /// Returns true when both accounts carry identity metadata and match by UUID or email.
    pub fn matches_identity(&self, other: &AccountInfo) -> bool {
        if let (Some(a), Some(b)) = (&self.account_uuid, &other.account_uuid) {
            return a.eq_ignore_ascii_case(b);
        }
        if let (Some(a), Some(b)) = (&self.email, &other.email) {
            return a.eq_ignore_ascii_case(b);
        }
        false
    }

    /// Returns true only when both accounts carry verifiable identity metadata that proves
    /// they belong to two distinct Claude accounts (avoids false positives on token refreshes).
    pub fn is_definitely_different_account(&self, other: &AccountInfo) -> bool {
        if !self.logged_in || !other.logged_in {
            return false;
        }
        if let (Some(a), Some(b)) = (&self.account_uuid, &other.account_uuid) {
            return !a.eq_ignore_ascii_case(b);
        }
        if let (Some(a), Some(b)) = (&self.email, &other.email) {
            return !a.eq_ignore_ascii_case(b);
        }
        false
    }
}

/// In-memory backup of an account's auth state captured right before a sandbox session starts.
/// Never written to temporary files or logs.
#[derive(Debug, Clone)]
pub struct AuthSnapshot {
    pub info: AccountInfo,
    pub credentials_json: Option<Vec<u8>>,
    pub claude_dir_oauth_account: Option<serde_json::Value>,
    pub home_dir_oauth_account: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostSessionAuthOutcome {
    Unchanged,
    FirstLogin {
        account_name: String,
        identity: String,
    },
    AddedNewAccount {
        new_account: String,
        new_identity: String,
        preserved_account: String,
        preserved_identity: String,
    },
    UpdatedExistingAccount {
        existing_account: String,
        existing_identity: String,
        preserved_account: String,
        preserved_identity: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedLoginOutcome {
    NotLoggedIn,
    AddedNewAccount {
        account_name: String,
        identity: String,
    },
    RefreshedExistingAccount {
        account_name: String,
        identity: String,
    },
}

pub fn pools_root(data_root: &Path) -> PathBuf {
    data_root.join("pools")
}

pub fn account_dir(data_root: &Path, name: &str) -> PathBuf {
    pools_root(data_root).join(sanitize_name(name))
}

pub fn account_exists(data_root: &Path, name: &str) -> bool {
    account_dir(data_root, name).is_dir()
}

/// Inspects any pool directory (`<pool_dir>/home/.claude`) without ever exposing secret tokens.
pub fn inspect_pool_dir(pool_dir: &Path, name: &str, is_default: bool) -> AccountInfo {
    let home_dir = pool_dir.join("home");
    let claude_config_dir = home_dir.join(".claude");

    let mut logged_in = false;
    let mut account_uuid: Option<String> = None;
    let mut email: Option<String> = None;
    let mut organization: Option<String> = None;

    // 1. Check Claude metadata files for non-secret account profile info (`oauthAccount`).
    for meta_path in [
        claude_config_dir.join(".claude.json"),
        home_dir.join(".claude.json"),
    ] {
        if let Ok(raw) = fs::read_to_string(&meta_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(acct) = val.get("oauthAccount").and_then(|v| v.as_object()) {
                    if account_uuid.is_none() {
                        account_uuid = acct
                            .get("accountUuid")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                    }
                    if email.is_none() {
                        email = acct
                            .get("emailAddress")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                    }
                    if organization.is_none() {
                        organization = acct
                            .get("organizationName")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                    }
                    if email.is_some() || account_uuid.is_some() {
                        logged_in = true;
                    }
                }
            }
        }
    }

    // 2. Check `.credentials.json` presence (boolean check only; never expose tokens).
    let cred_path = claude_config_dir.join(".credentials.json");
    if let Ok(raw) = fs::read_to_string(&cred_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(oauth) = val.get("claudeAiOauth").and_then(|v| v.as_object()) {
                let has_token = ["accessToken", "refreshToken"].iter().any(|k| {
                    oauth
                        .get(*k)
                        .and_then(|v| v.as_str())
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false)
                });
                if has_token {
                    logged_in = true;
                }
            }
        }
    }

    AccountInfo {
        name: name.to_string(),
        dir: pool_dir.to_path_buf(),
        claude_config_dir,
        logged_in,
        account_uuid,
        email,
        organization,
        is_default,
    }
}

/// Inspects an isolated account pool directory without ever exposing secret tokens.
pub fn inspect_account(data_root: &Path, name: &str, default_account: &str) -> AccountInfo {
    let clean = sanitize_name(name);
    let default_clean = sanitize_name(default_account);
    let dir = pools_root(data_root).join(&clean);
    inspect_pool_dir(&dir, &clean, clean == default_clean)
}

/// Lists all isolated accounts under `<data_root>/pools/`, placing the default account first
/// and sorting remaining accounts alphabetically.
pub fn list_accounts(data_root: &Path, default_account: &str) -> Result<Vec<AccountInfo>> {
    let dir = pools_root(data_root);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut accounts = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("failed to read accounts directory {}", dir.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        accounts.push(inspect_account(data_root, &name, default_account));
    }

    accounts.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(accounts)
}

pub fn remove_account(data_root: &Path, name: &str) -> Result<PathBuf> {
    let clean = sanitize_name(name);
    let dir = pools_root(data_root).join(&clean);
    if !dir.is_dir() {
        anyhow::bail!("account `{}` does not exist", clean);
    }
    crate::paths::remove_dir_all_force(&dir)
        .with_context(|| format!("failed to remove account directory {}", dir.display()))?;
    Ok(dir)
}

/// Prefixes of the transient directories [`reset_pool_sandbox`] creates under `pools/`.
pub const RESET_FRESH_PREFIX: &str = ".reset-fresh-";
pub const RESET_TRASH_PREFIX: &str = ".reset-trash-";

/// Files under a sandbox home that belong to the Claude account rather than to the sandbox
/// environment: the login, Claude Code settings and prompt history. Kept when a sandbox is deleted.
const ACCOUNT_FILES: &[&str] = &[
    ".claude/.credentials.json",
    ".claude/settings.json",
    ".claude/history.jsonl",
];
/// Directories under a sandbox home that belong to the account: Claude Code session history
/// (`claude --resume`).
const ACCOUNT_DIRS: &[&str] = &[".claude/projects"];

/// Top-level keys of Claude Code's `.claude.json` that belong to the account (who is logged in,
/// onboarding done) rather than to the sandbox environment, kept when the sandbox is reset.
const ACCOUNT_CLAUDE_JSON_KEYS: &[&str] = &[
    "oauthAccount",
    "hasCompletedOnboarding",
    "lastOnboardingVersion",
];

/// Result of [`reset_pool_sandbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolResetOutcome {
    /// The pool still holds a Claude login after the reset.
    pub kept_login: bool,
    /// Old sandbox contents that could not be deleted (moved aside under `pools/`, retried by the
    /// next `sc login` / `sc sandbox` command), with the reason.
    pub leftover: Option<(PathBuf, String)>,
}

/// Deletes the sandbox environment of an account pool while keeping the account itself.
///
/// Everything in `<pool_dir>` goes (home files, caches, shell config, the virtual device
/// identity, workspace metadata) except the account state: the Claude login, settings and
/// session history ([`ACCOUNT_FILES`], [`ACCOUNT_DIRS`]) and the account keys of `.claude.json`
/// ([`ACCOUNT_CLAUDE_JSON_KEYS`]). The next launch on this pool builds a fresh sandbox already
/// logged in to the same account.
///
/// Crash-safe: the kept state is written to a fresh directory first, which then replaces the pool
/// by rename, so an interrupted reset never loses the login.
pub fn reset_pool_sandbox(pool_dir: &Path) -> Result<PoolResetOutcome> {
    let meta = fs::symlink_metadata(pool_dir)
        .with_context(|| format!("{} does not exist", pool_dir.display()))?;
    anyhow::ensure!(
        meta.file_type().is_dir(),
        "refusing to reset `{}`: it is not a real directory",
        pool_dir.display()
    );
    let parent = pool_dir
        .parent()
        .context("account pool directory has no parent")?;
    let pid = std::process::id();
    let fresh = parent.join(format!("{RESET_FRESH_PREFIX}{pid}"));
    let trash = parent.join(format!("{RESET_TRASH_PREFIX}{pid}"));
    for stale in [&fresh, &trash] {
        if fs::symlink_metadata(stale).is_ok() {
            crate::paths::remove_dir_all_force(stale)
                .with_context(|| format!("failed to clear {}", stale.display()))?;
        }
    }

    // 1. Copy the account state into the fresh pool.
    let old_home = pool_dir.join("home");
    let new_home = fresh.join("home");
    if let Err(err) = copy_account_state(&old_home, &new_home) {
        let _ = crate::paths::remove_dir_all_force(&fresh);
        return Err(err.context("failed to preserve the account; nothing was deleted"));
    }
    let _ = fs::set_permissions(&fresh, fs::Permissions::from_mode(0o700));

    // 2. Swap the fresh pool in.
    fs::rename(pool_dir, &trash).with_context(|| {
        let _ = crate::paths::remove_dir_all_force(&fresh);
        format!("failed to move {} aside; nothing was deleted", pool_dir.display())
    })?;
    if let Err(err) = fs::rename(&fresh, pool_dir) {
        // Put the original pool back so the account stays usable.
        let _ = fs::rename(&trash, pool_dir);
        let _ = crate::paths::remove_dir_all_force(&fresh);
        return Err(anyhow::Error::new(err).context(format!(
            "failed to install the reset pool at {}; the original was restored",
            pool_dir.display()
        )));
    }

    // 3. Drop the old sandbox contents.
    let leftover = crate::paths::remove_dir_all_force(&trash)
        .err()
        .map(|err| (trash, err.to_string()));
    let pool_name = pool_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("account");
    Ok(PoolResetOutcome {
        kept_login: inspect_pool_dir(pool_dir, pool_name, false).logged_in,
        leftover,
    })
}

/// Copies the account state of `src_home` ([`ACCOUNT_FILES`], [`ACCOUNT_DIRS`], the account keys
/// of `.claude.json`) into a new sandbox home `dst_home`.
fn copy_account_state(src_home: &Path, dst_home: &Path) -> Result<()> {
    let dst_claude_dir = dst_home.join(".claude");
    fs::create_dir_all(&dst_claude_dir)
        .with_context(|| format!("failed to create {}", dst_claude_dir.display()))?;
    let _ = fs::set_permissions(&dst_claude_dir, fs::Permissions::from_mode(0o700));
    for rel in ACCOUNT_FILES {
        let src = src_home.join(rel);
        if fs::symlink_metadata(&src).is_ok_and(|m| m.is_file()) {
            let bytes =
                fs::read(&src).with_context(|| format!("failed to read {}", src.display()))?;
            write_private_file(&dst_home.join(rel), &bytes)?;
        }
    }
    for rel in ACCOUNT_DIRS {
        copy_tree(&src_home.join(rel), &dst_home.join(rel), true)?;
    }
    for rel in [".claude/.claude.json", ".claude.json"] {
        if let Some(kept) = account_keys_of_claude_json(&src_home.join(rel)) {
            let rendered = serde_json::to_string_pretty(&kept)?;
            write_private_file(&dst_home.join(rel), rendered.as_bytes())?;
        }
    }
    Ok(())
}

/// Recursively copies regular files and directories from `src` into `dst` (symlinks and special
/// files are skipped, so nothing outside `src` is read). Existing files are replaced only when
/// `overwrite` is set. Returns the number of files copied; a missing `src` copies nothing.
fn copy_tree(src: &Path, dst: &Path, overwrite: bool) -> Result<usize> {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return Ok(0);
    };
    if !meta.is_dir() {
        return Ok(0);
    }
    fs::create_dir_all(dst).with_context(|| format!("failed to create {}", dst.display()))?;
    let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.permissions().mode() | 0o700));
    let mut copied = 0;
    for entry in fs::read_dir(src).with_context(|| format!("failed to read {}", src.display()))? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copied += copy_tree(&entry.path(), &to, overwrite)?;
        } else if file_type.is_file() && (overwrite || fs::symlink_metadata(&to).is_err()) {
            fs::copy(entry.path(), &to).with_context(|| {
                format!("failed to copy {} to {}", entry.path().display(), to.display())
            })?;
            copied += 1;
        }
    }
    Ok(copied)
}

/// What happened to the Claude login of an isolated sandbox about to be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolatedLoginOutcome {
    /// The sandbox was not logged in: nothing to keep.
    NotLoggedIn,
    /// Saved as a new account pool (login, settings and session history).
    SavedAsNewAccount { account: String, identity: String },
    /// An account for the same identity already exists: its own login is left alone (it may be
    /// newer) and only the sandbox's session history is merged into it.
    MergedIntoExistingAccount {
        account: String,
        identity: String,
        merged_files: usize,
    },
}

/// Keeps the Claude account of an isolated sandbox (`<data_root>/sandboxes/<id>`) before the
/// sandbox is deleted, so deleting a sandbox never deletes an account.
pub fn save_isolated_login(
    data_root: &Path,
    scope_dir: &Path,
    default_account: &str,
) -> Result<IsolatedLoginOutcome> {
    let info = inspect_pool_dir(scope_dir, "isolated", false);
    if !info.logged_in {
        return Ok(IsolatedLoginOutcome::NotLoggedIn);
    }
    let src_home = scope_dir.join("home");
    let existing = list_accounts(data_root, default_account)?;
    if let Some(matched) = existing.iter().find(|acc| acc.matches_identity(&info)) {
        let dst_home = matched.dir.join("home");
        let mut merged_files = 0;
        for rel in ACCOUNT_DIRS {
            merged_files += copy_tree(&src_home.join(rel), &dst_home.join(rel), false)?;
        }
        return Ok(IsolatedLoginOutcome::MergedIntoExistingAccount {
            account: matched.name.clone(),
            identity: info.display_identity(),
            merged_files,
        });
    }

    let pools = pools_root(data_root);
    fs::create_dir_all(&pools)
        .with_context(|| format!("failed to create {}", pools.display()))?;
    let fresh = pools.join(format!("{RESET_FRESH_PREFIX}{}", std::process::id()));
    if fs::symlink_metadata(&fresh).is_ok() {
        crate::paths::remove_dir_all_force(&fresh)?;
    }
    if let Err(err) = copy_account_state(&src_home, &fresh.join("home")) {
        let _ = crate::paths::remove_dir_all_force(&fresh);
        return Err(err.context("failed to save the sandbox's Claude account"));
    }
    let _ = fs::set_permissions(&fresh, fs::Permissions::from_mode(0o700));
    let account = derive_account_name(&existing, &info);
    let target = pools.join(&account);
    if let Err(err) = fs::rename(&fresh, &target) {
        let _ = crate::paths::remove_dir_all_force(&fresh);
        return Err(anyhow::Error::new(err)
            .context(format!("failed to create account directory {}", target.display())));
    }
    Ok(IsolatedLoginOutcome::SavedAsNewAccount {
        account,
        identity: info.display_identity(),
    })
}

/// The account keys of a `.claude.json`, or `None` when it has none.
fn account_keys_of_claude_json(path: &Path) -> Option<serde_json::Value> {
    let raw = fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let obj = val.as_object()?;
    let kept: serde_json::Map<String, serde_json::Value> = ACCOUNT_CLAUDE_JSON_KEYS
        .iter()
        .filter_map(|k| obj.get(*k).map(|v| ((*k).to_string(), v.clone())))
        .collect();
    (!kept.is_empty()).then_some(serde_json::Value::Object(kept))
}

pub fn rename_account(data_root: &Path, old_name: &str, new_name: &str) -> Result<(String, String)> {
    let old_clean = sanitize_name(old_name);
    let new_clean = sanitize_name(new_name);
    if old_clean == new_clean {
        anyhow::bail!("old and new account names are identical (`{}`)", old_clean);
    }
    let old_dir = pools_root(data_root).join(&old_clean);
    let new_dir = pools_root(data_root).join(&new_clean);
    if !old_dir.is_dir() {
        anyhow::bail!("account `{}` does not exist", old_clean);
    }
    if new_dir.exists() {
        anyhow::bail!("target account `{}` already exists", new_clean);
    }
    fs::rename(&old_dir, &new_dir).with_context(|| {
        format!(
            "failed to rename account `{}` to `{}`",
            old_clean, new_clean
        )
    })?;
    Ok((old_clean, new_clean))
}

fn read_oauth_account_value(path: &Path) -> Option<serde_json::Value> {
    let raw = fs::read_to_string(path).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    let acct = val.get("oauthAccount")?;
    if acct.is_object() {
        Some(acct.clone())
    } else {
        None
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)
        .with_context(|| format!("failed to write {}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn patch_oauth_account_json(path: &Path, oauth_val: Option<&serde_json::Value>) -> Result<()> {
    match oauth_val {
        Some(v) => {
            let mut root = fs::read_to_string(path)
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .filter(|val| val.is_object())
                .unwrap_or_else(|| serde_json::json!({}));
            if let Some(obj) = root.as_object_mut() {
                obj.insert("oauthAccount".to_string(), v.clone());
            }
            let rendered = serde_json::to_string_pretty(&root)?;
            write_private_file(path, rendered.as_bytes())?;
        }
        None => {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(obj) = root.as_object_mut() {
                        if obj.remove("oauthAccount").is_some() {
                            let rendered = serde_json::to_string_pretty(&root)?;
                            write_private_file(path, rendered.as_bytes())?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn apply_auth_snapshot_to_pool(pool_dir: &Path, snap: &AuthSnapshot) -> Result<()> {
    let home_dir = pool_dir.join("home");
    let claude_dir = home_dir.join(".claude");
    fs::create_dir_all(&claude_dir)?;
    let _ = fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o700));

    let cred_path = claude_dir.join(".credentials.json");
    match &snap.credentials_json {
        Some(bytes) => write_private_file(&cred_path, bytes)?,
        None => {
            if cred_path.exists() {
                let _ = fs::remove_file(&cred_path);
            }
        }
    }

    patch_oauth_account_json(
        &claude_dir.join(".claude.json"),
        snap.claude_dir_oauth_account.as_ref(),
    )?;
    if snap.home_dir_oauth_account.is_some() || home_dir.join(".claude.json").exists() {
        patch_oauth_account_json(
            &home_dir.join(".claude.json"),
            snap.home_dir_oauth_account.as_ref(),
        )?;
    }
    Ok(())
}

fn ensure_pool_home_layout(pool_dir: &Path, disable_nested_sandbox: bool) -> Result<()> {
    let home = pool_dir.join("home");
    let claude_dir = home.join(".claude");
    for d in [
        &home,
        &claude_dir,
        &home.join(".cache"),
        &home.join(".config"),
        &home.join(".local").join("share"),
        &home.join(".local").join("state"),
        &home.join("tmp"),
    ] {
        fs::create_dir_all(d)?;
    }
    let _ = fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o700));

    if disable_nested_sandbox {
        let settings_path = claude_dir.join("settings.json");
        if !settings_path.exists() {
            let initial = serde_json::json!({ "sandbox": { "enabled": false } });
            fs::write(&settings_path, serde_json::to_string_pretty(&initial)?)?;
        }
    }
    Ok(())
}

/// Captures an in-memory snapshot of the auth state in `<pool_dir>/home`.
pub fn capture_pool_auth_snapshot(pool_dir: &Path, name: &str, is_default: bool) -> AuthSnapshot {
    let info = inspect_pool_dir(pool_dir, name, is_default);
    let home_dir = pool_dir.join("home");
    let claude_dir = home_dir.join(".claude");

    let credentials_json = fs::read(claude_dir.join(".credentials.json")).ok();
    let claude_dir_oauth_account = read_oauth_account_value(&claude_dir.join(".claude.json"));
    let home_dir_oauth_account = read_oauth_account_value(&home_dir.join(".claude.json"));

    AuthSnapshot {
        info,
        credentials_json,
        claude_dir_oauth_account,
        home_dir_oauth_account,
    }
}

/// Captures an in-memory snapshot of an isolated account's auth state before starting a session.
pub fn capture_auth_snapshot(
    data_root: &Path,
    account_name: &str,
    default_account: &str,
) -> AuthSnapshot {
    let clean = sanitize_name(account_name);
    let default_clean = sanitize_name(default_account);
    let dir = pools_root(data_root).join(&clean);
    capture_pool_auth_snapshot(&dir, &clean, clean == default_clean)
}

/// Derives a readable, unique account name from an account's email/identity.
pub fn derive_account_name(existing: &[AccountInfo], new_info: &AccountInfo) -> String {
    let is_taken = |cand: &str| -> bool {
        cand.is_empty()
            || cand.eq_ignore_ascii_case("default")
            || existing.iter().any(|a| a.name.eq_ignore_ascii_case(cand))
    };

    if let Some(email) = &new_info.email {
        let trimmed = email.trim();
        let mut parts = trimmed.splitn(2, '@');
        let local_raw = parts.next().unwrap_or("").trim();
        let domain_raw = parts.next().unwrap_or("").trim();
        let domain_label = domain_raw.split('.').next().unwrap_or("").trim();

        let local_clean = sanitize_name(&local_raw.to_ascii_lowercase());
        let local_domain_clean = if !domain_label.is_empty() {
            sanitize_name(&format!(
                "{}-{}",
                local_raw.to_ascii_lowercase(),
                domain_label.to_ascii_lowercase()
            ))
        } else {
            local_clean.clone()
        };

        // If any existing account already shares the same email local-part (e.g. `alice@gmail.com`
        // vs `alice@company.com`), prefer `alice-company` immediately for clarity.
        let shares_local_part = existing.iter().any(|a| {
            a.email
                .as_deref()
                .and_then(|e| e.split('@').next())
                .map(|l| l.eq_ignore_ascii_case(local_raw))
                .unwrap_or(false)
        });

        let primary_candidates = if shares_local_part {
            vec![local_domain_clean.clone(), local_clean.clone()]
        } else {
            vec![local_clean.clone(), local_domain_clean.clone()]
        };

        for cand in &primary_candidates {
            if !is_taken(cand) {
                return cand.clone();
            }
        }

        let base = if !local_domain_clean.is_empty() {
            local_domain_clean
        } else {
            local_clean
        };
        for i in 2..=999 {
            let cand = format!("{}-{}", base, i);
            if !is_taken(&cand) {
                return cand;
            }
        }
    }

    for i in 2..=999 {
        let cand = format!("account-{}", i);
        if !is_taken(&cand) {
            return cand;
        }
    }
    format!("account-{}", std::process::id())
}

/// Reconciles auth state after a normal `sc` / `sc shell` session exits.
/// If the user ran `/login` inside Claude Code and logged into a *different* Claude account,
/// this automatically saves the new account into `sc account` (or updates it if already known)
/// and restores the original account's credentials so nothing is overwritten!
pub fn reconcile_post_session_auth(
    data_root: &Path,
    active_account: &str,
    default_account: &str,
    before: &AuthSnapshot,
    disable_nested_sandbox: bool,
) -> Result<PostSessionAuthOutcome> {
    let active_clean = sanitize_name(active_account);
    let active_dir = pools_root(data_root).join(&active_clean);
    let after = capture_pool_auth_snapshot(
        &active_dir,
        &active_clean,
        active_clean == sanitize_name(default_account),
    );

    if !before.info.logged_in {
        if after.info.logged_in {
            return Ok(PostSessionAuthOutcome::FirstLogin {
                account_name: active_clean,
                identity: after.info.display_identity(),
            });
        }
        return Ok(PostSessionAuthOutcome::Unchanged);
    }

    // Respect `/logout` inside Claude Code; also do nothing when identity is unchanged.
    if !before.info.is_definitely_different_account(&after.info) {
        return Ok(PostSessionAuthOutcome::Unchanged);
    }

    let existing = list_accounts(data_root, default_account)?;
    let matching_other = existing
        .iter()
        .find(|acc| acc.name != active_clean && acc.matches_identity(&after.info));

    if let Some(target) = matching_other {
        apply_auth_snapshot_to_pool(&target.dir, &after)?;
        apply_auth_snapshot_to_pool(&active_dir, before)?;
        return Ok(PostSessionAuthOutcome::UpdatedExistingAccount {
            existing_account: target.name.clone(),
            existing_identity: after.info.display_identity(),
            preserved_account: active_clean,
            preserved_identity: before.info.display_identity(),
        });
    }

    let new_name = derive_account_name(&existing, &after.info);
    let new_dir = pools_root(data_root).join(&new_name);
    ensure_pool_home_layout(&new_dir, disable_nested_sandbox)?;
    apply_auth_snapshot_to_pool(&new_dir, &after)?;
    apply_auth_snapshot_to_pool(&active_dir, before)?;

    Ok(PostSessionAuthOutcome::AddedNewAccount {
        new_account: new_name,
        new_identity: after.info.display_identity(),
        preserved_account: active_clean,
        preserved_identity: before.info.display_identity(),
    })
}

/// Finalizes a staged `sc login` (used when `sc login` is run without an account name while the
/// default account is already logged in). Automatically adds a new account for new identities,
/// refreshes an existing account if the user logged into an already-saved one, or cleans up on cancel.
pub fn finalize_staged_login(
    data_root: &Path,
    staging_root: &Path,
    default_account: &str,
) -> Result<StagedLoginOutcome> {
    let staged = capture_pool_auth_snapshot(staging_root, "staging", false);
    if !staged.info.logged_in {
        let _ = fs::remove_dir_all(staging_root);
        return Ok(StagedLoginOutcome::NotLoggedIn);
    }

    let existing = list_accounts(data_root, default_account)?;
    if let Some(matched) = existing.iter().find(|acc| acc.matches_identity(&staged.info)) {
        apply_auth_snapshot_to_pool(&matched.dir, &staged)?;
        let _ = fs::remove_dir_all(staging_root);
        return Ok(StagedLoginOutcome::RefreshedExistingAccount {
            account_name: matched.name.clone(),
            identity: staged.info.display_identity(),
        });
    }

    let new_name = derive_account_name(&existing, &staged.info);
    let target_dir = pools_root(data_root).join(&new_name);
    fs::rename(staging_root, &target_dir).with_context(|| {
        format!(
            "failed to move staged login {} to {}",
            staging_root.display(),
            target_dir.display()
        )
    })?;

    Ok(StagedLoginOutcome::AddedNewAccount {
        account_name: new_name,
        identity: staged.info.display_identity(),
    })
}

/// Returns true if both stdin and stderr are attached to an interactive terminal.
pub fn is_interactive_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDERR_FILENO) == 1 }
}

/// Detects non-interactive `claude` invocations (such as `-p`, `--version`, `auth`, etc.)
/// where an interactive account selector would disrupt scripts/automation.
pub fn is_non_interactive_claude_args(args: &[String]) -> bool {
    for arg in args {
        if matches!(
            arg.as_str(),
            "-p" | "--print" | "-v" | "--version" | "-h" | "--help"
        ) {
            return true;
        }
    }
    if let Some(first) = args.first() {
        if matches!(
            first.as_str(),
            "auth"
                | "doctor"
                | "install"
                | "update"
                | "upgrade"
                | "mcp"
                | "plugin"
                | "plugins"
                | "agents"
                | "logs"
                | "stop"
                | "kill"
                | "rm"
                | "purge"
        ) {
            return true;
        }
    }
    false
}

/// Interactive account picker backed by arbitrary `BufRead`/`Write` streams (for unit testing).
/// Returns `Ok(Some(account_name))` on selection, or `Ok(None)` if the user cancelled.
pub fn prompt_account_choice_io<R: BufRead, W: Write>(
    accounts: &[AccountInfo],
    default_account: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<Option<String>> {
    if accounts.is_empty() {
        anyhow::bail!("no Claude accounts found; run `sc login` first");
    }

    let default_idx = accounts
        .iter()
        .position(|a| a.is_default || a.name == sanitize_name(default_account))
        .unwrap_or(0);
    let default_name = &accounts[default_idx].name;
    let max_name_len = accounts.iter().map(|a| a.name.len()).max().unwrap_or(7);

    writeln!(writer, "[sandbox-claude] Select Claude account:")?;
    for (idx, acc) in accounts.iter().enumerate() {
        let marker = if idx == default_idx {
            " [default]"
        } else {
            "          "
        };
        writeln!(
            writer,
            "  {}) {:<width$}{}  {}",
            idx + 1,
            acc.name,
            marker,
            acc.status_summary(),
            width = max_name_len
        )?;
    }

    let mut line = String::new();
    loop {
        write!(
            writer,
            "Choose [1-{} / name / q] (Enter = {}): ",
            accounts.len(),
            default_name
        )?;
        writer.flush()?;

        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            writeln!(writer)?;
            return Ok(None);
        }

        let input = line.trim();
        if input.is_empty() {
            return Ok(Some(default_name.clone()));
        }
        if input.eq_ignore_ascii_case("q") || input.eq_ignore_ascii_case("quit") {
            return Ok(None);
        }
        if let Ok(num) = input.parse::<usize>() {
            if num >= 1 && num <= accounts.len() {
                return Ok(Some(accounts[num - 1].name.clone()));
            }
        }
        let clean = sanitize_name(input);
        if let Some(found) = accounts.iter().find(|a| a.name == input || a.name == clean) {
            return Ok(Some(found.name.clone()));
        }

        writeln!(
            writer,
            "Invalid selection `{}`. Enter 1-{}, an account name, or `q` to cancel.",
            input,
            accounts.len()
        )?;
    }
}

/// Interactive account picker reading from stdin and prompting on stderr.
pub fn prompt_account_choice_tty(
    accounts: &[AccountInfo],
    default_account: &str,
) -> Result<Option<String>> {
    let stdin = std::io::stdin();
    let stderr = std::io::stderr();
    let mut reader = stdin.lock();
    let mut writer = stderr.lock();
    prompt_account_choice_io(accounts, default_account, &mut reader, &mut writer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sandbox-claude-account-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_logged_in_pool(pool_dir: &Path, uuid: &str, email: &str, org: &str, token: &str) {
        let claude_dir = pool_dir.join("home/.claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(
            claude_dir.join(".claude.json"),
            serde_json::json!({
                "userID": "local-id",
                "oauthAccount": {
                    "accountUuid": uuid,
                    "emailAddress": email,
                    "organizationName": org
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            claude_dir.join(".credentials.json"),
            serde_json::json!({
                "claudeAiOauth": {
                    "accessToken": token,
                    "refreshToken": format!("refresh-{}", token)
                }
            })
            .to_string(),
        )
        .unwrap();
    }

    #[test]
    fn list_and_inspect_accounts_orders_default_first_and_reads_metadata() {
        let root = temp_root("inspect");

        let def_claude = root.join("pools/default/home/.claude");
        fs::create_dir_all(&def_claude).unwrap();
        fs::write(
            def_claude.join(".claude.json"),
            r#"{"oauthAccount":{"emailAddress":"personal@example.com","organizationName":"Personal","accountUuid":"u1"}}"#,
        )
        .unwrap();

        let work_claude = root.join("pools/work/home/.claude");
        fs::create_dir_all(&work_claude).unwrap();
        fs::write(
            work_claude.join(".credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"secret-tok"}}"#,
        )
        .unwrap();

        let alpha_claude = root.join("pools/alpha/home/.claude");
        fs::create_dir_all(&alpha_claude).unwrap();

        // Hidden staging dir should not appear in list_accounts.
        fs::create_dir_all(root.join("pools/.login-staging-999/home/.claude")).unwrap();

        let list = list_accounts(&root, "work").unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].name, "work");
        assert!(list[0].is_default);
        assert!(list[0].logged_in);
        assert_eq!(list[0].email, None);

        assert_eq!(list[1].name, "alpha");
        assert!(!list[1].is_default);
        assert!(!list[1].logged_in);

        assert_eq!(list[2].name, "default");
        assert!(!list[2].is_default);
        assert!(list[2].logged_in);
        assert_eq!(list[2].account_uuid.as_deref(), Some("u1"));
        assert_eq!(list[2].email.as_deref(), Some("personal@example.com"));
        assert_eq!(list[2].organization.as_deref(), Some("Personal"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn post_session_reconcile_auto_adds_second_account_and_preserves_original() {
        let root = temp_root("reconcile-new");
        let default_dir = root.join("pools/default");
        seed_logged_in_pool(
            &default_dir,
            "uuid-alice",
            "alice@gmail.com",
            "Personal",
            "tok-alice",
        );

        let before = capture_auth_snapshot(&root, "default", "default");

        // Simulate user running `/login` inside `sc` and authenticating as a second account
        // with the same local part (`alice@company.com`).
        seed_logged_in_pool(
            &default_dir,
            "uuid-alice-work",
            "alice@company.com",
            "Company",
            "tok-work",
        );

        let outcome =
            reconcile_post_session_auth(&root, "default", "default", &before, true).unwrap();
        assert_eq!(
            outcome,
            PostSessionAuthOutcome::AddedNewAccount {
                new_account: "alice-company".into(),
                new_identity: "alice@company.com, Company".into(),
                preserved_account: "default".into(),
                preserved_identity: "alice@gmail.com, Personal".into(),
            }
        );

        // Verify original `default` account was restored intact.
        let def_after = inspect_account(&root, "default", "default");
        assert_eq!(def_after.email.as_deref(), Some("alice@gmail.com"));
        let def_cred = fs::read_to_string(default_dir.join("home/.claude/.credentials.json")).unwrap();
        assert!(def_cred.contains("tok-alice"));

        // Verify new `alice-company` account received the new credentials and settings.json.
        let new_after = inspect_account(&root, "alice-company", "default");
        assert_eq!(new_after.email.as_deref(), Some("alice@company.com"));
        let new_cred =
            fs::read_to_string(root.join("pools/alice-company/home/.claude/.credentials.json"))
                .unwrap();
        assert!(new_cred.contains("tok-work"));
        assert!(root.join("pools/alice-company/home/.claude/settings.json").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn post_session_reconcile_updates_existing_account_when_relogging_into_known_second_account() {
        let root = temp_root("reconcile-existing");
        let default_dir = root.join("pools/default");
        let work_dir = root.join("pools/work");
        seed_logged_in_pool(&default_dir, "uuid-1", "a@home.dev", "Home", "tok-1");
        seed_logged_in_pool(&work_dir, "uuid-2", "b@corp.dev", "Corp", "tok-2-old");

        let before = capture_auth_snapshot(&root, "default", "default");

        // User runs `/login` inside `default` and logs into `b@corp.dev` (already stored in `work`).
        seed_logged_in_pool(&default_dir, "uuid-2", "b@corp.dev", "Corp", "tok-2-fresh");

        let outcome =
            reconcile_post_session_auth(&root, "default", "default", &before, true).unwrap();
        assert_eq!(
            outcome,
            PostSessionAuthOutcome::UpdatedExistingAccount {
                existing_account: "work".into(),
                existing_identity: "b@corp.dev, Corp".into(),
                preserved_account: "default".into(),
                preserved_identity: "a@home.dev, Home".into(),
            }
        );

        let work_cred = fs::read_to_string(work_dir.join("home/.claude/.credentials.json")).unwrap();
        assert!(work_cred.contains("tok-2-fresh"));
        let def_cred = fs::read_to_string(default_dir.join("home/.claude/.credentials.json")).unwrap();
        assert!(def_cred.contains("tok-1"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finalize_staged_login_adds_new_or_refreshes_existing_account() {
        let root = temp_root("staged-login");
        let default_dir = root.join("pools/default");
        seed_logged_in_pool(&default_dir, "uuid-1", "alice@home.dev", "Home", "tok-1");

        // 1. Staged login for a brand-new user -> auto-creates `bob`.
        let staging1 = root.join("pools/.login-staging-101");
        seed_logged_in_pool(&staging1, "uuid-2", "bob@work.dev", "Work", "tok-bob");
        let res1 = finalize_staged_login(&root, &staging1, "default").unwrap();
        assert_eq!(
            res1,
            StagedLoginOutcome::AddedNewAccount {
                account_name: "bob".into(),
                identity: "bob@work.dev, Work".into(),
            }
        );
        assert!(!staging1.exists());
        assert!(account_exists(&root, "bob"));

        // 2. Staged login for an already-known user -> refreshes `default` and cleans staging.
        let staging2 = root.join("pools/.login-staging-102");
        seed_logged_in_pool(&staging2, "uuid-1", "alice@home.dev", "Home", "tok-1-new");
        let res2 = finalize_staged_login(&root, &staging2, "default").unwrap();
        assert_eq!(
            res2,
            StagedLoginOutcome::RefreshedExistingAccount {
                account_name: "default".into(),
                identity: "alice@home.dev, Home".into(),
            }
        );
        assert!(!staging2.exists());
        let def_cred = fs::read_to_string(default_dir.join("home/.claude/.credentials.json")).unwrap();
        assert!(def_cred.contains("tok-1-new"));

        // 3. Rename `bob` -> `work`.
        let (old, new) = rename_account(&root, "bob", "work").unwrap();
        assert_eq!((old.as_str(), new.as_str()), ("bob", "work"));
        assert!(!account_exists(&root, "bob"));
        assert!(account_exists(&root, "work"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prompt_account_choice_supports_enter_number_name_and_cancel() {
        let accounts = vec![
            AccountInfo {
                name: "default".into(),
                dir: PathBuf::from("/tmp/default"),
                claude_config_dir: PathBuf::from("/tmp/default/home/.claude"),
                logged_in: true,
                account_uuid: Some("u1".into()),
                email: Some("me@home.dev".into()),
                organization: None,
                is_default: true,
            },
            AccountInfo {
                name: "work".into(),
                dir: PathBuf::from("/tmp/work"),
                claude_config_dir: PathBuf::from("/tmp/work/home/.claude"),
                logged_in: true,
                account_uuid: Some("u2".into()),
                email: Some("me@corp.dev".into()),
                organization: Some("Corp".into()),
                is_default: false,
            },
        ];

        let mut out = Vec::new();
        let mut input = Cursor::new("\n");
        let picked = prompt_account_choice_io(&accounts, "default", &mut input, &mut out).unwrap();
        assert_eq!(picked.as_deref(), Some("default"));

        out.clear();
        let mut input = Cursor::new("2\n");
        let picked = prompt_account_choice_io(&accounts, "default", &mut input, &mut out).unwrap();
        assert_eq!(picked.as_deref(), Some("work"));

        out.clear();
        let mut input = Cursor::new("99\nwork\n");
        let picked = prompt_account_choice_io(&accounts, "default", &mut input, &mut out).unwrap();
        assert_eq!(picked.as_deref(), Some("work"));
        assert!(String::from_utf8(out.clone()).unwrap().contains("Invalid selection"));

        out.clear();
        let mut input = Cursor::new("q\n");
        let picked = prompt_account_choice_io(&accounts, "default", &mut input, &mut out).unwrap();
        assert_eq!(picked, None);
    }

    #[test]
    fn non_interactive_claude_args_detection() {
        assert!(is_non_interactive_claude_args(&["-p".into(), "hi".into()]));
        assert!(is_non_interactive_claude_args(&["--version".into()]));
        assert!(is_non_interactive_claude_args(&["auth".into(), "status".into()]));
        assert!(!is_non_interactive_claude_args(&[]));
        assert!(!is_non_interactive_claude_args(&[
            "--dangerously-skip-permissions".into()
        ]));
    }

    #[test]
    fn reset_pool_sandbox_keeps_the_login_and_drops_the_sandbox() {
        let root = temp_root("reset");
        let pool = root.join("pools/work");
        seed_logged_in_pool(&pool, "uuid-1", "a@example.com", "Org", "tok-1");
        let home = pool.join("home");
        // Sandbox environment: home files, caches, project history, device identity, metadata,
        // plus a directory the owner cannot write (overlayfs work dir).
        fs::create_dir_all(home.join(".cache/go/pkg")).unwrap();
        fs::create_dir_all(home.join(".claude/projects/demo")).unwrap();
        fs::write(home.join(".bash_history"), "ls").unwrap();
        fs::write(home.join(".claude/projects/demo/log.jsonl"), "{}").unwrap();
        fs::write(home.join(".claude/settings.json"), r#"{"model":"opus"}"#).unwrap();
        fs::write(home.join(".claude/history.jsonl"), "{}\n").unwrap();
        fs::create_dir_all(home.join(".claude/shell-snapshots")).unwrap();
        fs::write(pool.join("device-profile.json"), "{}").unwrap();
        fs::write(pool.join("sandbox.json"), "{}").unwrap();
        fs::write(
            home.join(".claude.json"),
            serde_json::json!({
                "hasCompletedOnboarding": true,
                "projects": { "/workspace/demo": {} },
                "oauthAccount": { "accountUuid": "uuid-1" }
            })
            .to_string(),
        )
        .unwrap();
        let locked = pool.join("config-overlay/fish/work/work");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let outcome = reset_pool_sandbox(&pool).unwrap();
        assert!(outcome.kept_login);
        assert_eq!(outcome.leftover, None);

        // Login and account keys survive ...
        let cred = fs::read_to_string(home.join(".claude/.credentials.json")).unwrap();
        assert!(cred.contains("tok-1"));
        let info = inspect_pool_dir(&pool, "work", false);
        assert!(info.logged_in);
        assert_eq!(info.email.as_deref(), Some("a@example.com"));
        let home_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(home_json["hasCompletedOnboarding"], true);
        assert!(home_json.get("projects").is_none());
        let claude_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(home.join(".claude/.claude.json")).unwrap(),
        )
        .unwrap();
        assert!(claude_json.get("userID").is_none());
        // Settings and session / prompt history belong to the account as well.
        assert_eq!(
            fs::read_to_string(home.join(".claude/projects/demo/log.jsonl")).unwrap(),
            "{}"
        );
        assert!(fs::read_to_string(home.join(".claude/settings.json")).unwrap().contains("opus"));
        assert!(home.join(".claude/history.jsonl").is_file());
        // ... everything else is gone, and no transient directory is left behind.
        for gone in [
            home.join(".cache"),
            home.join(".bash_history"),
            home.join(".claude/shell-snapshots"),
            pool.join("device-profile.json"),
            pool.join("sandbox.json"),
            pool.join("config-overlay"),
        ] {
            assert!(!gone.exists(), "{} survived", gone.display());
        }
        let leftovers: Vec<_> = fs::read_dir(root.join("pools"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("work")]);
        // The account is still listed.
        let accounts = list_accounts(&root, "work").unwrap();
        assert_eq!(accounts.len(), 1);
        assert!(accounts[0].logged_in);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn isolated_login_is_saved_as_a_new_account_before_deletion() {
        let root = temp_root("isolated-save");
        seed_logged_in_pool(&root.join("pools/default"), "uuid-1", "a@example.com", "Org", "tok-1");
        let sandbox = root.join("sandboxes/app-1234abcd");
        seed_logged_in_pool(&sandbox, "uuid-2", "bob@corp.com", "Corp", "tok-2");
        let home = sandbox.join("home");
        fs::create_dir_all(home.join(".claude/projects/app")).unwrap();
        fs::write(home.join(".claude/projects/app/s1.jsonl"), "{}").unwrap();
        fs::write(home.join(".bash_history"), "ls").unwrap();

        let outcome = save_isolated_login(&root, &sandbox, "default").unwrap();
        let IsolatedLoginOutcome::SavedAsNewAccount { account, identity } = outcome else {
            panic!("unexpected {outcome:?}");
        };
        assert_eq!(identity, "bob@corp.com, Corp");
        let saved = root.join("pools").join(&account);
        let info = inspect_pool_dir(&saved, &account, false);
        assert!(info.logged_in);
        assert_eq!(info.account_uuid.as_deref(), Some("uuid-2"));
        assert!(fs::read_to_string(saved.join("home/.claude/.credentials.json"))
            .unwrap()
            .contains("tok-2"));
        assert!(saved.join("home/.claude/projects/app/s1.jsonl").is_file());
        assert!(!saved.join("home/.bash_history").exists());
        // The default account is untouched and no transient directory is left.
        assert!(fs::read_to_string(root.join("pools/default/home/.claude/.credentials.json"))
            .unwrap()
            .contains("tok-1"));
        let mut names: Vec<_> = fs::read_dir(root.join("pools"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, vec![account, "default".to_string()]);

        // Not logged in: nothing is created.
        let empty = root.join("sandboxes/empty-00000000");
        fs::create_dir_all(empty.join("home")).unwrap();
        assert_eq!(
            save_isolated_login(&root, &empty, "default").unwrap(),
            IsolatedLoginOutcome::NotLoggedIn
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn isolated_login_of_a_known_account_only_merges_history() {
        let root = temp_root("isolated-merge");
        let pool = root.join("pools/default");
        seed_logged_in_pool(&pool, "uuid-1", "a@example.com", "Org", "tok-pool");
        fs::create_dir_all(pool.join("home/.claude/projects/app")).unwrap();
        fs::write(pool.join("home/.claude/projects/app/s1.jsonl"), "pool").unwrap();
        let sandbox = root.join("sandboxes/app-1234abcd");
        seed_logged_in_pool(&sandbox, "uuid-1", "a@example.com", "Org", "tok-old");
        fs::create_dir_all(sandbox.join("home/.claude/projects/app")).unwrap();
        fs::write(sandbox.join("home/.claude/projects/app/s1.jsonl"), "sandbox").unwrap();
        fs::write(sandbox.join("home/.claude/projects/app/s2.jsonl"), "sandbox").unwrap();

        let outcome = save_isolated_login(&root, &sandbox, "default").unwrap();
        assert_eq!(
            outcome,
            IsolatedLoginOutcome::MergedIntoExistingAccount {
                account: "default".into(),
                identity: "a@example.com, Org".into(),
                merged_files: 1,
            }
        );
        // The account's own login and existing history win; new sessions are added.
        assert!(fs::read_to_string(pool.join("home/.claude/.credentials.json"))
            .unwrap()
            .contains("tok-pool"));
        assert_eq!(
            fs::read_to_string(pool.join("home/.claude/projects/app/s1.jsonl")).unwrap(),
            "pool"
        );
        assert!(pool.join("home/.claude/projects/app/s2.jsonl").is_file());

        let _ = fs::remove_dir_all(&root);
    }
}
