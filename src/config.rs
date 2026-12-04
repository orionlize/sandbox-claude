use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub claude: ClaudeConfig,
    pub network: NetworkConfig,
    pub filesystem: FilesystemConfig,
    pub privacy: PrivacyConfig,
    pub env: EnvConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountPromptMode {
    /// Prompt interactively on TTY startup when 2+ isolated accounts exist and no `-a/--account` is passed.
    Auto,
    /// Always prompt interactively on TTY startup when no `-a/--account` is passed.
    Always,
    /// Never prompt on startup; always use the default account unless `-a/--account` or `--pick-account` is passed.
    Never,
}

impl std::fmt::Display for AccountPromptMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountPromptMode::Auto => write!(f, "auto"),
            AccountPromptMode::Always => write!(f, "always"),
            AccountPromptMode::Never => write!(f, "never"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClaudeConfig {
    /// Always isolated from host ~/.claude.
    /// true (default): shared across sandbox-claude sandboxes using `pool`.
    /// false: each sandbox gets its own isolated .claude directory.
    pub shared: bool,
    /// Default account / shared pool name when `shared = true`.
    pub pool: String,
    /// Startup interactive account picker mode: auto | always | never.
    pub account_prompt: AccountPromptMode,
    /// Optional explicit path to the host `claude` binary.
    pub binary: Option<String>,
    /// Disable nested Claude Code built-in /sandbox inside sandbox-claude.
    pub disable_nested_sandbox: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Strict,
    Dev,
    Open,
}

impl std::fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetworkMode::Strict => write!(f, "strict"),
            NetworkMode::Dev => write!(f, "dev"),
            NetworkMode::Open => write!(f, "open"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecoveryMode {
    Manual,
    Auto,
}

impl std::fmt::Display for RecoveryMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecoveryMode::Manual => write!(f, "manual"),
            RecoveryMode::Auto => write!(f, "auto"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxNetStack {
    /// L7 dual-protocol Gate proxy (HTTP/CONNECT + SOCKS5). Supported on both Linux and macOS.
    Proxy,
    /// L3 rootless in-sandbox dedicated `tun0` virtual NIC + Fake-DNS (Linux netns).
    Tun,
}

impl std::fmt::Display for SandboxNetStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SandboxNetStack::Proxy => write!(f, "proxy"),
            SandboxNetStack::Tun => write!(f, "tun"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SidecarEngine {
    SingBox,
    Mihomo,
    Clash,
    Xray,
}

impl SidecarEngine {
    pub fn default_binary_names(self) -> &'static [&'static str] {
        match self {
            SidecarEngine::SingBox => &["sing-box"],
            SidecarEngine::Mihomo => &["mihomo", "clash-meta", "clash"],
            SidecarEngine::Clash => &["clash", "mihomo"],
            SidecarEngine::Xray => &["xray"],
        }
    }
}

impl std::fmt::Display for SidecarEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SidecarEngine::SingBox => write!(f, "sing-box"),
            SidecarEngine::Mihomo => write!(f, "mihomo"),
            SidecarEngine::Clash => write!(f, "clash"),
            SidecarEngine::Xray => write!(f, "xray"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunConfig {
    /// Virtual interface name inside sandbox netns (default: "tun0").
    pub interface: String,
    /// Sandbox TUN IPv4 address (default: "10.200.0.2").
    pub address: String,
    /// Virtual gateway / Fake-DNS IPv4 address (default: "10.200.0.1").
    pub gateway: String,
    /// Subnet prefix length (default: 24).
    pub prefix_len: u8,
    /// Virtual interface MTU (default: 1500).
    pub mtu: u16,
    /// Fake-DNS IPv4 pool CIDR (default: "198.18.0.0/15").
    pub fake_ip_cidr: String,
    /// Hostname verified through TUN on every launch before starting Claude Code (default: "claude.ai").
    pub check_host: String,
    /// Port verified through TUN on every launch (default: 443).
    pub check_port: u16,
    /// Timeout in seconds for the startup TUN connectivity check (default: 8).
    pub check_timeout_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SidecarConfig {
    /// Enable sandbox-dedicated proxy core sidecar (completely isolated from host proxy/TUN).
    pub enabled: bool,
    /// Engine type: sing-box | mihomo | clash | xray.
    pub engine: SidecarEngine,
    /// Optional explicit binary path (searches PATH when empty).
    pub binary: String,
    /// Path to sandbox-dedicated proxy config file (JSON for sing-box/xray, YAML/JSON for mihomo/clash).
    pub config: String,
    /// Optional explicit local proxy URL when `sanitize_config = false` (e.g. "socks5h://127.0.0.1:10808").
    pub inbound_url: String,
    /// Sanitize a temporary copy of config: disable host TUN / system proxy / external-controller
    /// and inject an ephemeral 127.0.0.1:<free_port> SOCKS5 inbound so host networking is never touched.
    pub sanitize_config: bool,
    /// Automatically bind the sidecar's root outbound to the host's physical NIC IPv4 (`sendThrough` /
    /// `inet4_bind_address`, zero root) so host global TUN (e.g. singbox_tun / Clash TUN) cannot hijack sidecar traffic.
    pub bypass_host_tun: bool,
    /// Startup readiness timeout in milliseconds.
    pub startup_timeout_ms: u64,
    /// Optional extra CLI arguments for the sidecar engine.
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    /// Share a single background network egress daemon (one `tun0` netns + one sidecar + one kill-switch)
    /// across all sandbox-claude instances (default: true).
    pub shared_egress: bool,
    /// Sandbox-side network stack: "proxy" (HTTP+SOCKS5, Linux+macOS) or "tun" (rootless tun0, Linux).
    pub stack: SandboxNetStack,
    /// Dedicated upstream proxy URL independent of host system proxy.
    /// Supports: socks5h://host:port, socks5://host:port, http://host:port, or empty.
    pub upstream: String,
    /// Optional dedicated outbound network interface (e.g. wg0, utun4).
    pub bind_interface: String,
    /// Must remain false to guarantee fail-closed behavior (never fall back to host direct).
    pub allow_host_fallback: bool,
    /// Additional allowed domains in strict/dev mode (supports `*.example.com`).
    pub allow_domains: Vec<String>,
    /// Block connections to RFC1918 / loopback / link-local / cloud metadata IPs.
    pub block_private_ips: bool,
    /// Allow direct IP literal targets (default false to prevent whitelist bypass).
    pub allow_ip_literals: bool,
    pub tun: TunConfig,
    pub sidecar: SidecarConfig,
    pub killswitch: KillSwitchConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KillSwitchConfig {
    pub enabled: bool,
    /// Watch host OS link/address/route events (Netlink on Linux, PF_ROUTE on macOS).
    pub watch_host_network: bool,
    /// Periodic upstream health probe interval in seconds (0 = disable periodic probe).
    pub probe_interval_sec: u64,
    /// Number of consecutive probe/request failures before tripping the kill-switch.
    pub max_consecutive_failures: u32,
    /// Optional TCP probe target (host:port) dialed through upstream when probing.
    pub probe_target: String,
    /// Lock initial egress IP on startup and trip if it drifts (uses egress_check_url).
    pub pin_egress_ip: bool,
    /// HTTP URL returning plain-text client IP (only used when `pin_egress_ip = true`).
    pub egress_check_url: String,
    /// Recovery policy after tripping: manual (default) or auto.
    pub recovery: RecoveryMode,
    /// Stability cooldown seconds required before auto-recovery (when recovery = auto).
    pub cooldown_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FilesystemConfig {
    pub protect_git_hooks: bool,
    pub extra_ro_binds: Vec<String>,
    pub deny_workspace_paths: Vec<String>,
    pub auto_mount_toolchains: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    /// Enable Linux device fingerprint masking & persistent per-account virtual device identity.
    pub enabled: bool,
    /// Spoof UTS hostname, virtual UID/GID (1000), `/etc/machine-id`, `/var/lib/dbus/machine-id`,
    /// `/etc/hostname`, `/etc/hosts`, `/etc/passwd`, `/etc/group`, `/etc/subuid`, `/etc/subgid`,
    /// `/etc/fstab`, `/etc/crypttab`, `/etc/machine-info`, `/etc/mailname`, `/etc/ssh`,
    /// `/proc/sys/kernel/random/boot_id`, `/proc/cmdline`, and `/proc/version`.
    pub mask_os_identity: bool,
    /// Spoof `/proc/cpuinfo`, `/proc/meminfo`, and `/proc/uptime` using the account's virtual profile.
    pub mask_hardware_info: bool,
    /// Omit `SANDBOX_CLAUDE_*` marker env vars and mount internal binaries at neutral guest paths.
    pub hide_sandbox_markers: bool,
    /// Map current workspace to `/workspace/<repo_name>` and remap `$HOME` toolchains under
    /// `/var/local/toolchains/` so real host username never appears in `PWD` or `PATH`.
    pub virtual_workspace: bool,
    /// Fixed timezone injected inside Linux sandbox (`TZ` + `/etc/localtime` override, e.g. "UTC").
    /// Set to `""` to inherit host timezone.
    pub timezone: String,
    /// Fixed locale injected inside Linux sandbox (`LANG` / `LC_ALL` / `LC_CTYPE`, e.g. "C.UTF-8").
    /// Set to `""` to inherit host locale.
    pub locale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvConfig {
    pub passthrough: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            claude: ClaudeConfig::default(),
            network: NetworkConfig::default(),
            filesystem: FilesystemConfig::default(),
            privacy: PrivacyConfig::default(),
            env: EnvConfig::default(),
        }
    }
}

impl Default for ClaudeConfig {
    fn default() -> Self {
        Self {
            shared: true,
            pool: "default".to_string(),
            account_prompt: AccountPromptMode::Auto,
            binary: None,
            disable_nested_sandbox: true,
        }
    }
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            interface: "tun0".to_string(),
            address: "10.200.0.2".to_string(),
            gateway: "10.200.0.1".to_string(),
            prefix_len: 24,
            mtu: 1500,
            fake_ip_cidr: "198.18.0.0/15".to_string(),
            check_host: "claude.ai".to_string(),
            check_port: 443,
            check_timeout_sec: 8,
        }
    }
}

impl Default for SidecarConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            engine: SidecarEngine::SingBox,
            binary: String::new(),
            config: String::new(),
            inbound_url: String::new(),
            sanitize_config: true,
            bypass_host_tun: true,
            startup_timeout_ms: 5000,
            extra_args: Vec::new(),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            mode: NetworkMode::Strict,
            shared_egress: true,
            stack: SandboxNetStack::Proxy,
            upstream: String::new(),
            bind_interface: String::new(),
            allow_host_fallback: false,
            allow_domains: vec![
                "github.com".to_string(),
                "api.github.com".to_string(),
                "registry.npmjs.org".to_string(),
                "pypi.org".to_string(),
                "files.pythonhosted.org".to_string(),
                "crates.io".to_string(),
                "index.crates.io".to_string(),
                "static.crates.io".to_string(),
            ],
            block_private_ips: true,
            allow_ip_literals: false,
            tun: TunConfig::default(),
            sidecar: SidecarConfig::default(),
            killswitch: KillSwitchConfig::default(),
        }
    }
}

impl Default for KillSwitchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            watch_host_network: true,
            probe_interval_sec: 5,
            max_consecutive_failures: 2,
            probe_target: "api.anthropic.com:443".to_string(),
            pin_egress_ip: false,
            egress_check_url: "http://api.ipify.org".to_string(),
            recovery: RecoveryMode::Auto,
            cooldown_sec: 5,
        }
    }
}

impl Default for FilesystemConfig {
    fn default() -> Self {
        Self {
            protect_git_hooks: true,
            extra_ro_binds: Vec::new(),
            deny_workspace_paths: Vec::new(),
            auto_mount_toolchains: true,
        }
    }
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mask_os_identity: true,
            mask_hardware_info: true,
            hide_sandbox_markers: true,
            virtual_workspace: true,
            timezone: "UTC".to_string(),
            locale: "C.UTF-8".to_string(),
        }
    }
}

impl Default for EnvConfig {
    fn default() -> Self {
        Self {
            passthrough: Vec::new(),
        }
    }
}

/// Built-in Anthropic API & OAuth domains always allowed in strict/dev mode.
pub const ANTHROPIC_DOMAINS: &[&str] = &[
    "api.anthropic.com",
    "claude.ai",
    "claude.com",
    "*.claude.ai",
    "*.claude.com",
    "console.anthropic.com",
    "platform.claude.com",
    "auth.anthropic.com",
    "statsig.anthropic.com",
    "sentry.io",
];

/// Additional developer package registry / VCS domains enabled in `dev` mode.
pub const DEV_DOMAINS: &[&str] = &[
    "github.com",
    "*.github.com",
    "*.githubusercontent.com",
    "gitlab.com",
    "registry.npmjs.org",
    "*.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "*.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "rubygems.org",
    "deb.debian.org",
    "security.debian.org",
    "archive.ubuntu.com",
];

impl NetworkConfig {
    /// Returns true if an independent TUN/proxy egress backend is configured
    /// (sidecar engine, dedicated upstream proxy URL, or dedicated outbound network interface).
    pub fn has_configured_egress(&self) -> bool {
        (self.sidecar.enabled && !self.sidecar.config.trim().is_empty())
            || !self.upstream.trim().is_empty()
            || !self.bind_interface.trim().is_empty()
    }

    /// Enforces fail-closed startup policy: TUN stack and an independent egress MUST be configured.
    pub fn validate_tun_configured(&self) -> Result<()> {
        if self.stack != SandboxNetStack::Tun {
            anyhow::bail!(
                "TUN is not configured (`network.stack` is `{}`). Refusing to start sandbox.\n\
                 Configure TUN first, e.g.:\n  \
                 sc use ~/sing-box.json\n  \
                 sc use ~/mihomo.yaml\n  \
                 sc use socks5h://127.0.0.1:10808",
                self.stack
            );
        }
        if !self.has_configured_egress() {
            anyhow::bail!(
                "No independent proxy/TUN egress is configured (`sidecar`, `upstream`, and `bind_interface` are all empty). Refusing to start sandbox.\n\
                 Configure one first, e.g.:\n  \
                 sc use ~/sing-box.json --tun\n  \
                 sc use ~/mihomo.yaml --tun\n  \
                 sc use socks5h://127.0.0.1:10808 --tun"
            );
        }
        Ok(())
    }

    /// Returns the effective domain allowlist for the current network mode.
    pub fn effective_allow_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = ANTHROPIC_DOMAINS.iter().map(|s| s.to_string()).collect();
        if self.mode == NetworkMode::Dev {
            domains.extend(DEV_DOMAINS.iter().map(|s| s.to_string()));
        }
        domains.extend(self.allow_domains.iter().cloned());
        if self.killswitch.pin_egress_ip {
            if let Ok(parsed) = url::Url::parse(&self.killswitch.egress_check_url) {
                if let Some(host) = parsed.host_str() {
                    domains.push(host.to_string());
                }
            }
        }
        domains
    }
}

/// Returns `~/.config/sandbox-claude` (respects `XDG_CONFIG_HOME` when set, consistent on Linux & macOS).
pub fn config_dir() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return Ok(PathBuf::from(xdg).join("sandbox-claude"));
        }
    }
    let home = dirs::home_dir().context("unable to determine user home directory")?;
    Ok(home.join(".config").join("sandbox-claude"))
}

/// Returns `~/.config/sandbox-claude/proxies` where sandbox-dedicated proxy configs live.
pub fn proxies_dir() -> Result<PathBuf> {
    Ok(config_dir()?.join("proxies"))
}

pub fn default_config_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("config.toml"))
}

pub fn load_config(path: Option<&Path>) -> Result<(Config, PathBuf)> {
    let cfg_path = match path {
        Some(p) => p.to_path_buf(),
        None => default_config_path()?,
    };
    if !cfg_path.exists() {
        return Ok((Config::default(), cfg_path));
    }
    let raw = fs::read_to_string(&cfg_path)
        .with_context(|| format!("failed to read config file {}", cfg_path.display()))?;
    let cfg: Config = toml::from_str(&raw)
        .with_context(|| format!("failed to parse config file {}", cfg_path.display()))?;
    Ok((cfg, cfg_path))
}

pub const PROXY_EXAMPLE_FILES: &[(&str, &str)] = &[
    (
        "sing-box.example.json",
        include_str!("../examples/proxies/sing-box.example.json"),
    ),
    (
        "sing-box-wireguard.example.json",
        include_str!("../examples/proxies/sing-box-wireguard.example.json"),
    ),
    (
        "mihomo.example.yaml",
        include_str!("../examples/proxies/mihomo.example.yaml"),
    ),
    (
        "xray.example.json",
        include_str!("../examples/proxies/xray.example.json"),
    ),
];

/// Writes all built-in annotated proxy engine templates into `<proxies_dir>`.
/// Returns the list of files written (skips existing files unless `force` is true).
pub fn write_proxy_examples(proxies_dir: &Path, force: bool) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(proxies_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(proxies_dir, fs::Permissions::from_mode(0o700));
    }

    let mut written = Vec::new();
    for (name, content) in PROXY_EXAMPLE_FILES {
        let dest = proxies_dir.join(name);
        if dest.exists() && !force {
            continue;
        }
        fs::write(&dest, content)
            .with_context(|| format!("failed to write proxy example {}", dest.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }
        written.push(dest);
    }
    Ok(written)
}

pub fn write_default_config(path: &Path, force: bool) -> Result<Vec<PathBuf>> {
    if path.exists() && !force {
        anyhow::bail!(
            "config file already exists at {} (use --force to overwrite)",
            path.display()
        );
    }
    save_config(path, &Config::default())?;
    let written_examples = if let Some(parent) = path.parent() {
        write_proxy_examples(&parent.join("proxies"), force)?
    } else {
        Vec::new()
    };
    Ok(written_examples)
}

pub fn save_config(path: &Path, cfg: &Config) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let content = render_annotated_config(cfg);
    fs::write(path, content)?;
    Ok(())
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn toml_str_array(items: &[String]) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::from("[\n");
    for item in items {
        out.push_str("  ");
        out.push_str(&toml_str(item));
        out.push_str(",\n");
    }
    out.push(']');
    out
}

/// Renders `Config` as a clean, valid TOML document with detailed comments explaining every field.
/// Used by both `sc init` and `sc use` so comments are always preserved when updating config.
pub fn render_annotated_config(cfg: &Config) -> String {
    let binary_line = match &cfg.claude.binary {
        Some(b) => format!("binary = {}", toml_str(b)),
        None => "# binary = \"/path/to/claude\"".to_string(),
    };

    format!(
        r#"# ==============================================================================
# sandbox-claude (`sc`) 配置文件
# 路径：~/.config/sandbox-claude/config.toml（Linux 与 macOS 统一路径）
# 代理示例目录：~/.config/sandbox-claude/proxies/
# ==============================================================================

[claude]
# 是否在多个 sandbox-claude 沙盒间共享隔离的 .claude 登录态/配置（始终与宿主机 ~/.claude 彻底隔离）
# true：共享同一隔离池（登录一次全沙盒复用）；false：每个项目目录独立一份 .claude
shared = {shared}

# 当 shared = true 时默认使用的账号（共享池）名称（数据存放在 ~/.local/share/sandbox-claude/pools/<pool>/home）
# 可通过 `sc login <账号名>` 登录多个账号，通过 `sc -a <账号名>` 或 `sc account use <账号名>` 切换
pool = {pool}

# 启动时多账号交互选择行为：
# - "auto"  （默认）：已存在 2 个及以上账号且在交互终端启动（未传 `-a` / `-p`）时弹出账号选择菜单（回车即用默认账号）
# - "always"：每次交互启动未传 `-a` 时都弹出账号选择菜单
# - "never" ：启动时不弹窗，始终使用默认账号（仍可用 `sc -a <账号名>` 或 `sc --pick-account` 临时切换）
account_prompt = {account_prompt}

# 可选：显式指定宿主机 `claude` 可执行文件路径；注释掉则自动从 PATH 查找
{binary_line}

# 是否在隔离 .claude/settings.json 中关闭 Claude Code 内置嵌套 /sandbox（推荐 true，避免 bwrap 嵌套冲突）
disable_nested_sandbox = {disable_nested_sandbox}


[network]
# 域名放行模式：
# - "strict"：仅放行 Anthropic/Claude 官方域名 + 下方 allow_domains（最安全，推荐）
# - "dev"   ：在 strict 基础上额外放行常见开发源（GitHub/npm/PyPI/crates.io/Go/Debian 等）
# - "open"  ：放行所有域名（仍强制走独立出口、拦截私网 IP，并受 Kill-Switch 管控）
mode = {mode}

# 所有 sandbox-claude 实例是否共用同一个后台出口守护进程（单份 tun0 + 单份 Sidecar + 单份 Kill-Switch）
# true（推荐）：多开 Claude Code 窗口共用一个 tun0 出口，省资源、秒启动、一键统一断网/热重载
shared_egress = {shared_egress}

# 沙盒网络栈（启动强门禁要求必须配置为 "tun" 才允许启动）：
# - "tun"  ：Linux 启用免 root 沙盒专属共享 tun0 虚拟网卡 + Fake-DNS；macOS 自动走隔离双协议 Gate（HTTP+SOCKS5）
# - "proxy"：未启用 TUN 状态（默认禁止直接启动，请先运行 `sc use <代理配置或URL>` 完成配置）
stack = {stack}

# 独立上游代理 URL（不使用 sidecar 时可填，完全忽略宿主机系统代理）
# 支持：socks5h://127.0.0.1:10808（推荐，远端解析无 DNS 泄漏）、socks5://...、http://...
upstream = {upstream}

# 可选：硬绑定宿主机独立出口网卡（如 Linux "wg0" / macOS "utun4"），严禁回落宿主机默认网卡
bind_interface = {bind_interface}

# 是否允许回落宿主机直连（必须保持 false 以确保 Fail-Closed 不泄漏）
allow_host_fallback = {allow_host_fallback}

# 在 strict/dev 模式下额外放行的域名列表（支持泛域名 `*.example.com`）
allow_domains = {allow_domains}

# 是否封禁内网/回环/链路本地/云元数据 IP（RFC1918、127.0.0.0/8、169.254.169.254 等，防 SSRF 访问宿主机内网）
block_private_ips = {block_private_ips}

# 是否允许直接访问 IP 字面量（默认 false，防止绕过域名白名单）
allow_ip_literals = {allow_ip_literals}


[network.tun]
# Linux 沙盒独立 Network Namespace 内创建的虚拟网卡名称（宿主机完全不可见）
interface = {tun_interface}

# 沙盒内 tun 虚拟网卡的 IPv4 地址
address = {tun_address}

# 沙盒内虚拟网关 / 内置 Fake-DNS 监听地址（写入沙盒 /etc/resolv.conf）
gateway = {tun_gateway}

# 沙盒 tun 子网掩码前缀长度（默认 24 即 /24）
prefix_len = {tun_prefix_len}

# 沙盒 tun 虚拟网卡 MTU
mtu = {tun_mtu}

# 内置 Fake-DNS 分配的虚拟 IPv4 地址段（RFC 2544 保留段，默认 198.18.0.0/15）
fake_ip_cidr = {fake_ip_cidr}

# 每次启动沙盒前真实经由 TUN 探测连通性的目标域名（不通则拒绝启动 Claude Code）
check_host = {check_host}

# 启动前连通性探测的目标端口（默认 443，验证真实 TLS ServerHello 握手）
check_port = {check_port}

# 启动前连通性探测超时时间（秒）
check_timeout_sec = {check_timeout_sec}


[network.sidecar]
# 是否由 sandbox-claude 自动托管独立的代理内核子进程（与宿主机代理完全隔离）
# 推荐使用 `sc use <配置文件或短名>` 自动配置，无需手改
enabled = {sidecar_enabled}

# 代理内核类型："sing-box" | "mihomo" | "clash" | "xray"
engine = {sidecar_engine}

# 可选：显式指定代理内核二进制路径；留空则自动从 PATH 搜索
binary = {sidecar_binary}

# 沙盒专属代理配置文件路径（建议放在 ~/.config/sandbox-claude/proxies/ 下，内含各引擎示例文件）
config = {sidecar_config}

# 仅当 sanitize_config = false 时需要手动指定 Sidecar 暴露的本地代理地址（如 "socks5h://127.0.0.1:10808"）
inbound_url = {sidecar_inbound_url}

# 自动净化代理配置副本（强烈推荐 true）：
# 自动移除宿主机 TUN / 局域网端口 / 控制面板，改写为临时随机 127.0.0.1 SOCKS5 入站，绝不与宿主机冲突
sanitize_config = {sidecar_sanitize}

# 是否自动将 Sidecar 底层出站绑定到宿主机物理网卡 IP（零 root，绕过宿主机全局 TUN 如 singbox_tun/Clash TUN 的流量劫持）
bypass_host_tun = {sidecar_bypass_host_tun}

# 等待 Sidecar 本地端口就绪的启动超时时间（毫秒）
startup_timeout_ms = {sidecar_timeout_ms}

# 传递给代理内核的额外命令行参数
extra_args = {sidecar_extra_args}


[network.killswitch]
# 是否开启紧急断网保护（触发时只切断沙盒网络，绝不强行退出 Claude Code 进程）
enabled = {ks_enabled}

# 是否监听宿主机 OS 网卡/IP/路由变动事件（Linux Netlink / macOS PF_ROUTE），波动时毫秒级切断沙盒网
watch_host_network = {ks_watch_host}

# 后台上游健康探活与 Sidecar 存活巡检间隔（秒；0 表示关闭定时探活）
probe_interval_sec = {ks_probe_interval}

# 连续探活或代理拨号失败多少次后触发断网熔断
max_consecutive_failures = {ks_max_failures}

# 定时探活测试目标（host:port，严格经由独立上游拨号）
probe_target = {ks_probe_target}

# 是否锁定启动时的公网出口 IP；若出口 IP 漂移则立刻熔断（需配合 egress_check_url）
pin_egress_ip = {ks_pin_ip}

# 当 pin_egress_ip = true 时用于查询当前出口 IP 的纯文本 HTTP URL
egress_check_url = {ks_egress_url}

# 熔断后的恢复策略：
# - "auto"  （默认）：网络稳定超过 cooldown_sec 秒且探活通过后自动恢复（必要时自动热重启 Sidecar 适配新网卡 IP）
# - "manual"：需网络稳定后手动执行 `sc net resume` 恢复（若 Sidecar 僵死会自动热重启自愈）
recovery = {ks_recovery}

# 当 recovery = "auto" 时，距离最后一次宿主机网络波动需静默等待的冷却时间（秒）
cooldown_sec = {ks_cooldown}


[filesystem]
# 是否将工作区 `.git/hooks` 强制设为只读，防止沙盒内写入恶意 Git Hook 逃逸到宿主机
protect_git_hooks = {protect_git_hooks}

# 额外只读挂载到沙盒内的宿主机路径列表（支持 `~/...`）
extra_ro_binds = {extra_ro_binds}

# 工作区内需要屏蔽隐藏的相对路径（文件映射为 /dev/null，目录覆盖为空 tmpfs，例如 [".env", "secrets/"]）
deny_workspace_paths = {deny_workspace_paths}

# 是否自动只读挂载宿主机常见用户级开发工具链（.cargo/bin、.rustup、nvm/fnm、go/bin 等，自动排除凭据文件）
auto_mount_toolchains = {auto_mount_toolchains}


[privacy]
# Linux 设备指纹屏蔽与按账号持久化虚拟设备画像（总开关，推荐 true）
# 每个账号池会自动生成一份固定、逼真且自洽的虚拟设备身份（pools/<account>/device-profile.json）
enabled = {privacy_enabled}

# 屏蔽并伪造 OS 身份文件：UTS hostname、虚拟 UID/GID(1000)、/etc/machine-id、/var/lib/dbus/machine-id、
# /etc/hostname、/etc/hosts、/etc/passwd、/etc/group、/etc/subuid、/etc/subgid、/etc/fstab、
# /etc/crypttab、/etc/ssh(空 tmpfs)、/proc/sys/kernel/random/boot_id、/proc/cmdline、/proc/version
mask_os_identity = {privacy_mask_os_identity}

# 伪造硬件与运行态 proc 信息：/proc/cpuinfo（与当前架构一致）、/proc/meminfo、/proc/uptime
mask_hardware_info = {privacy_mask_hardware_info}

# 隐藏沙盒特征：不注入 SANDBOX_CLAUDE_* 环境变量，并将内部入口挂载到中性路径（/run/bin/...）
hide_sandbox_markers = {privacy_hide_sandbox_markers}

# 虚拟工作区与工具链路径重映射：将当前项目映射到 /workspace/<目录名>，宿主机 $HOME 工具链映射到 /var/local/toolchains/，
# 彻底避免宿主机真实用户名出现在 PWD 与 PATH 中（如需按宿主机原绝对路径挂载可设为 false）
virtual_workspace = {privacy_virtual_workspace}

# 沙盒内固定时区（同步注入 TZ 并覆写 /etc/localtime，如 "UTC" 或 "America/New_York"；留空 "" 则继承宿主机）
timezone = {privacy_timezone}

# 沙盒内固定语言环境（如 "C.UTF-8" 或 "en_US.UTF-8"；留空 "" 则继承宿主机）
locale = {privacy_locale}


[env]
# 允许从宿主机透传进沙盒的环境变量白名单（代理相关变量始终被强制屏蔽，不可透传）
passthrough = {env_passthrough}
"#,
        shared = cfg.claude.shared,
        pool = toml_str(&cfg.claude.pool),
        account_prompt = toml_str(&cfg.claude.account_prompt.to_string()),
        binary_line = binary_line,
        disable_nested_sandbox = cfg.claude.disable_nested_sandbox,
        mode = toml_str(&cfg.network.mode.to_string()),
        shared_egress = cfg.network.shared_egress,
        stack = toml_str(&cfg.network.stack.to_string()),
        upstream = toml_str(&cfg.network.upstream),
        bind_interface = toml_str(&cfg.network.bind_interface),
        allow_host_fallback = cfg.network.allow_host_fallback,
        allow_domains = toml_str_array(&cfg.network.allow_domains),
        block_private_ips = cfg.network.block_private_ips,
        allow_ip_literals = cfg.network.allow_ip_literals,
        tun_interface = toml_str(&cfg.network.tun.interface),
        tun_address = toml_str(&cfg.network.tun.address),
        tun_gateway = toml_str(&cfg.network.tun.gateway),
        tun_prefix_len = cfg.network.tun.prefix_len,
        tun_mtu = cfg.network.tun.mtu,
        fake_ip_cidr = toml_str(&cfg.network.tun.fake_ip_cidr),
        check_host = toml_str(&cfg.network.tun.check_host),
        check_port = cfg.network.tun.check_port,
        check_timeout_sec = cfg.network.tun.check_timeout_sec,
        sidecar_enabled = cfg.network.sidecar.enabled,
        sidecar_engine = toml_str(&cfg.network.sidecar.engine.to_string()),
        sidecar_binary = toml_str(&cfg.network.sidecar.binary),
        sidecar_config = toml_str(&cfg.network.sidecar.config),
        sidecar_inbound_url = toml_str(&cfg.network.sidecar.inbound_url),
        sidecar_sanitize = cfg.network.sidecar.sanitize_config,
        sidecar_bypass_host_tun = cfg.network.sidecar.bypass_host_tun,
        sidecar_timeout_ms = cfg.network.sidecar.startup_timeout_ms,
        sidecar_extra_args = toml_str_array(&cfg.network.sidecar.extra_args),
        ks_enabled = cfg.network.killswitch.enabled,
        ks_watch_host = cfg.network.killswitch.watch_host_network,
        ks_probe_interval = cfg.network.killswitch.probe_interval_sec,
        ks_max_failures = cfg.network.killswitch.max_consecutive_failures,
        ks_probe_target = toml_str(&cfg.network.killswitch.probe_target),
        ks_pin_ip = cfg.network.killswitch.pin_egress_ip,
        ks_egress_url = toml_str(&cfg.network.killswitch.egress_check_url),
        ks_recovery = toml_str(&cfg.network.killswitch.recovery.to_string()),
        ks_cooldown = cfg.network.killswitch.cooldown_sec,
        protect_git_hooks = cfg.filesystem.protect_git_hooks,
        extra_ro_binds = toml_str_array(&cfg.filesystem.extra_ro_binds),
        deny_workspace_paths = toml_str_array(&cfg.filesystem.deny_workspace_paths),
        auto_mount_toolchains = cfg.filesystem.auto_mount_toolchains,
        privacy_enabled = cfg.privacy.enabled,
        privacy_mask_os_identity = cfg.privacy.mask_os_identity,
        privacy_mask_hardware_info = cfg.privacy.mask_hardware_info,
        privacy_hide_sandbox_markers = cfg.privacy.hide_sandbox_markers,
        privacy_virtual_workspace = cfg.privacy.virtual_workspace,
        privacy_timezone = toml_str(&cfg.privacy.timezone),
        privacy_locale = toml_str(&cfg.privacy.locale),
        env_passthrough = toml_str_array(&cfg.env.passthrough),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrip() {
        let cfg = Config::default();
        assert!(cfg.claude.shared);
        assert_eq!(cfg.claude.pool, "default");
        assert!(!cfg.network.allow_host_fallback);
        assert!(cfg.network.killswitch.enabled);
        assert!(cfg.network.killswitch.watch_host_network);
        assert_eq!(cfg.network.killswitch.recovery, RecoveryMode::Auto);

        let annotated = render_annotated_config(&cfg);
        assert!(annotated.contains("# 是否在多个 sandbox-claude 沙盒间共享"));
        assert!(annotated.contains("check_host = \"claude.ai\""));
        let parsed: Config = toml::from_str(&annotated).unwrap();
        assert_eq!(parsed.claude.shared, cfg.claude.shared);
        assert_eq!(parsed.network.mode, cfg.network.mode);
        assert_eq!(parsed.network.tun.check_host, "claude.ai");
        assert_eq!(parsed.network.tun.check_port, 443);
        assert_eq!(parsed.network.allow_domains, cfg.network.allow_domains);
        assert!(parsed.privacy.enabled);
        assert!(parsed.privacy.mask_os_identity);
        assert!(parsed.privacy.mask_hardware_info);
        assert!(parsed.privacy.hide_sandbox_markers);
        assert!(parsed.privacy.virtual_workspace);
        assert_eq!(parsed.privacy.timezone, "UTC");
        assert_eq!(parsed.privacy.locale, "C.UTF-8");
    }

    #[test]
    fn bundled_proxy_examples_are_valid_and_detectable() {
        use crate::sidecar::{detect_sidecar_engine, sanitize_engine_config};

        let expected = [
            ("sing-box.example.json", SidecarEngine::SingBox),
            ("sing-box-wireguard.example.json", SidecarEngine::SingBox),
            ("mihomo.example.yaml", SidecarEngine::Mihomo),
            ("xray.example.json", SidecarEngine::Xray),
        ];
        for (name, exp_engine) in expected {
            let content = PROXY_EXAMPLE_FILES
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, c)| *c)
                .expect("example file missing");
            let detected = detect_sidecar_engine(Path::new(name), content).unwrap();
            if exp_engine == SidecarEngine::Mihomo {
                assert!(matches!(detected, SidecarEngine::Mihomo | SidecarEngine::Clash));
            } else {
                assert_eq!(detected, exp_engine, "wrong engine for {}", name);
            }
            let (sanitized, _) = sanitize_engine_config(detected, content, 24567)
                .unwrap_or_else(|e| panic!("failed to sanitize {}: {:#}", name, e));
            assert!(sanitized.contains("24567"));
        }
    }

    #[test]
    fn validate_tun_configured_enforces_tun_and_egress() {
        let mut cfg = Config::default();
        // Default config (proxy stack, no egress) must be rejected
        assert!(cfg.network.validate_tun_configured().is_err());

        // TUN stack without any sidecar/upstream/bind_interface must be rejected
        cfg.network.stack = SandboxNetStack::Tun;
        assert!(cfg.network.validate_tun_configured().is_err());

        // TUN stack + upstream URL -> valid
        cfg.network.upstream = "socks5h://127.0.0.1:10808".into();
        assert!(cfg.network.validate_tun_configured().is_ok());

        // TUN stack + sidecar config -> valid
        cfg.network.upstream.clear();
        cfg.network.sidecar.enabled = true;
        cfg.network.sidecar.config = "/tmp/sing-box.json".into();
        assert!(cfg.network.validate_tun_configured().is_ok());
    }
}
