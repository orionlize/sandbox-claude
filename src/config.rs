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
    pub sandbox: SandboxConfig,
    pub ui: UiConfig,
    pub privacy: PrivacyConfig,
    /// macOS-only settings (ignored on Linux).
    pub macos: MacOsConfig,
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

/// Host -> sandbox TCP port forwarding (`[network.port_forward]`, Linux TUN).
///
/// The Gate always refuses loopback / private targets (sandbox -> host). Host -> sandbox
/// forwarding is available by default (`enabled = true`) but forwards nothing until ports are
/// listed in `ports` or requested with `sc port forward`; `enabled = false` removes the
/// capability entirely (no forward socket exists, the sandbox netns is unreachable from the host).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PortForwardConfig {
    /// Serve the netns forward socket so the host can reach sandbox ports (default true).
    pub enabled: bool,
    /// Forwards started with every session: `"3000"` or `"8080:3000"` (host:sandbox).
    pub ports: Vec<String>,
    /// Host address the forwards listen on (default `127.0.0.1`; `0.0.0.0` exposes them to the LAN).
    pub bind: String,
}

impl Default for PortForwardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ports: Vec::new(),
            bind: "127.0.0.1".to_string(),
        }
    }
}

/// Startup TUN connectivity preflight mode (`[network.tun] preflight`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunPreflightMode {
    /// Reuse the shared egress daemon's recent verified end-to-end health and run only a fast
    /// local TUN/Gate liveness check (~3 ms); fall back to a full remote TLS probe when stale or
    /// unverified (default).
    Auto,
    /// Always run a full remote TLS handshake to `check_host:check_port` on every launch.
    Always,
}

impl Default for TunPreflightMode {
    fn default() -> Self {
        TunPreflightMode::Auto
    }
}

impl std::fmt::Display for TunPreflightMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TunPreflightMode::Auto => write!(f, "auto"),
            TunPreflightMode::Always => write!(f, "always"),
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
    /// Startup preflight mode: "auto" (reuse recent daemon health + fast local check) or "always".
    pub preflight: TunPreflightMode,
    /// Hostname verified through TUN before starting Claude Code (default: "claude.ai").
    pub check_host: String,
    /// Port verified through TUN (default: 443).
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
    ///
    /// Sharing the egress also shares the network namespace: every sandbox (across accounts) can
    /// reach the others' loopback listeners and abstract Unix sockets. `false` gives each session
    /// its own `tun0` netns.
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
    /// Allow direct IP literal targets (default true in `open` mode; set false in strict/dev to prevent whitelist bypass).
    pub allow_ip_literals: bool,
    pub tun: TunConfig,
    pub port_forward: PortForwardConfig,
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
    /// Consecutive failures before tripping the kill-switch: either of the upstream hop (proxy
    /// unreachable, handshake or authentication failed) or of the end-to-end probe. A single
    /// target refusing or timing out never counts.
    pub max_consecutive_failures: u32,
    /// TLS endpoint (host:port) for the end-to-end probe: a ClientHello goes out through the
    /// upstream and a ServerHello must come back. Runs every max(probe_interval_sec, 30) seconds.
    pub probe_target: String,
    /// Lock initial egress IP on startup and trip if it drifts (uses egress_check_url).
    pub pin_egress_ip: bool,
    /// HTTP URL returning plain-text client IP (only used when `pin_egress_ip = true`).
    pub egress_check_url: String,
    /// Recovery policy after tripping: auto (default) or manual.
    pub recovery: RecoveryMode,
    /// Stability cooldown seconds required before auto-recovery (when recovery = auto).
    pub cooldown_sec: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MountMode {
    /// Read-only bind: the sandbox can read the host path but never modify it.
    Ro,
    /// Read-write bind: sandbox writes land directly on the host path (escape risk, opt-in only).
    Rw,
}

impl std::fmt::Display for MountMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MountMode::Ro => write!(f, "ro"),
            MountMode::Rw => write!(f, "rw"),
        }
    }
}

/// One `[[filesystem.mounts]]` entry: a host path exposed inside the sandbox at a chosen guest path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MountConfig {
    /// Keep the entry in the config but skip it on launch (`false`).
    pub enabled: bool,
    /// Host path. Supports `~` (host home) and `$VAR` / `${VAR}` (host environment).
    pub host: String,
    /// Guest path inside the sandbox. Supports `~` (sandbox home); empty = same path as `host`.
    pub guest: String,
    /// `ro` (default) or `rw`.
    pub mode: MountMode,
}

impl Default for MountConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            host: String::new(),
            guest: String::new(),
            mode: MountMode::Ro,
        }
    }
}

/// Default mounts: none. The sandbox exposes no host directory until the user adds
/// `[[filesystem.mounts]]` entries; `sc init` / `sc use` write commented examples into
/// `config.toml`.
pub fn default_mounts() -> Vec<MountConfig> {
    Vec::new()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FilesystemConfig {
    pub protect_git_hooks: bool,
    /// Legacy: extra read-only host paths mounted at the identical guest path.
    /// Superseded by `mounts`, which can also pick a guest path and `rw` mode.
    pub extra_ro_binds: Vec<String>,
    pub deny_workspace_paths: Vec<String>,
    pub auto_mount_toolchains: bool,
    /// Host directories/files mounted into the sandbox (`[[filesystem.mounts]]`).
    /// Empty by default: nothing is exposed until the user adds entries (commented examples are
    /// written into `config.toml` by `sc init`).
    pub mounts: Vec<MountConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    /// System shell every sandbox session runs under.
    ///
    /// `"auto"` (default) uses the host user's login shell (e.g. `/usr/bin/fish`) so the
    /// sandbox session behaves exactly like the host. When that shell is not reachable inside
    /// the sandbox (it lives outside the read-only system roots the sandbox exposes), the
    /// sandbox falls back to `/bin/bash` and then `/bin/sh`.
    /// Set an explicit absolute path (e.g. `"/bin/zsh"`) to force a specific shell.
    ///
    /// `sc shell` starts it directly; a Claude Code session starts `claude` through it as a
    /// login shell and advertises it through `$SHELL` and the spoofed `/etc/passwd`.
    pub shell: String,

    /// Locale injected inside the sandbox (`LANG` / `LC_ALL` / `LC_CTYPE`).
    ///
    /// - `None` (key absent from `config.toml`): inherit the host locale (macOS MicroVM guests,
    ///   which have no host to inherit from, use `C.UTF-8`).
    /// - `Some("")`: inherit the host locale (same as absent).
    /// - `Some("zh_CN.UTF-8")`: full locale name; shorthands such as `zh-CN`, `zh_CN` or `en`
    ///   are normalized (`zh_CN.UTF-8`, `en_US.UTF-8`).
    ///
    /// Independent of `[privacy] enabled` and applied on every backend (Linux bwrap, macOS
    /// Seatbelt, macOS MicroVM).
    pub locale: Option<String>,

    /// Timezone injected inside the sandbox (`TZ`, plus `/etc/localtime` + `/etc/timezone` on Linux).
    ///
    /// - `None` (key absent from `config.toml`): inherit the host timezone (macOS MicroVM guests
    ///   use `UTC`).
    /// - `Some("")`: inherit the host timezone (same as absent).
    /// - `Some("Asia/Shanghai")`: any IANA zone name available in the host zoneinfo database.
    ///
    /// Independent of `[privacy] enabled` and applied on every backend.
    pub timezone: Option<String>,
}

/// In-sandbox virtual desktop (`Xvfb`) and built-in Computer Use MCP configuration (Linux).
///
/// Never exposes the host X11/Wayland display or D-Bus session into the sandbox: an isolated
/// in-memory `Xvfb` display (with per-session random MIT-MAGIC-COOKIE auth and `-displayfd`)
/// runs inside the sandbox, paired with `sc __computer-use-mcp` for screenshot verification
/// and mouse/keyboard control.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    /// Enable the in-sandbox virtual desktop (`Xvfb`) and built-in Computer Use MCP (default: false).
    pub enabled: bool,
    /// Virtual screen width in pixels (default: 1280; range 320..=3840).
    pub width: u16,
    /// Virtual screen height in pixels (default: 800; range 240..=2160).
    pub height: u16,
    /// Dedicated private `/dev/shm` tmpfs size in MiB inside the sandbox (default: 256; 0 = disabled).
    pub shm_size_mb: u32,
    /// Window manager launched inside `Xvfb`: `"auto"` (prefers `openbox`, then `fluxbox`),
    /// `"none"`, or an explicit binary name/path.
    pub window_manager: String,
    /// Launch an isolated in-sandbox session D-Bus (`dbus-launch`) when available (default: true).
    pub dbus: bool,
    /// Force Mesa software OpenGL (`LIBGL_ALWAYS_SOFTWARE=1`, `GALLIUM_DRIVER=llvmpipe`) (default: true).
    pub software_gl: bool,
    /// Automatically inject the built-in Computer Use MCP server into Claude Code via `--mcp-config` (default: true).
    pub auto_register_mcp: bool,
    /// Append concise virtual-desktop routing guidance to Claude Code via `--append-system-prompt`
    /// so GUI debugging, browser inspection, and computer-use tasks automatically route to `virtual-desktop` (default: true).
    pub inject_system_prompt: bool,
    /// Draw a subtle crosshair cursor overlay onto screenshots so vision models see exact pointer coordinates (default: true).
    pub draw_cursor: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            width: 1280,
            height: 800,
            shm_size_mb: 256,
            window_manager: "auto".to_string(),
            dbus: true,
            software_gl: true,
            auto_register_mcp: true,
            inject_system_prompt: true,
            draw_cursor: true,
        }
    }
}

impl UiConfig {
    pub fn validate(&self) -> Result<()> {
        if !(320..=3840).contains(&self.width) {
            anyhow::bail!(
                "invalid `[ui] width` {}: expected 320..=3840",
                self.width
            );
        }
        if !(240..=2160).contains(&self.height) {
            anyhow::bail!(
                "invalid `[ui] height` {}: expected 240..=2160",
                self.height
            );
        }
        if self.shm_size_mb > 4096 {
            anyhow::bail!(
                "invalid `[ui] shm_size_mb` {}: expected 0..=4096 MiB",
                self.shm_size_mb
            );
        }
        Ok(())
    }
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
    /// Hide hardware inventories in `/proc` (input devices, sound cards, PCI/SCSI buses, IRQs,
    /// modules, kallsyms, iomem, kernel config) and trim `/proc/partitions` / `/proc/diskstats`
    /// to the devices backing visible mounts. CPU / RAM / uptime stay real: syscalls reveal them.
    pub mask_hardware_info: bool,
    /// Omit `SANDBOX_CLAUDE_*` marker env vars and mount internal binaries at neutral guest paths.
    pub hide_sandbox_markers: bool,
    /// Map current workspace to `/workspace/<repo_name>` and remap `$HOME` toolchains under
    /// `/var/local/toolchains/` so real host username never appears in `PWD` or `PATH`.
    pub virtual_workspace: bool,
    /// Deprecated no-op: superseded by `[sandbox] timezone`. Kept only so old
    /// config files keep parsing; it no longer affects any backend.
    pub timezone: String,
    /// Deprecated no-op: superseded by `[sandbox] locale`. Kept only so old
    /// config files keep parsing; it no longer affects any backend.
    pub locale: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MacOsBackend {
    /// Lightweight native macOS `/usr/bin/sandbox-exec` (Seatbelt SBPL).
    Seatbelt,
    /// Apple `Virtualization.framework` Linux MicroVM for hardware-level fingerprint customization.
    Microvm,
}

impl std::fmt::Display for MacOsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MacOsBackend::Seatbelt => write!(f, "seatbelt"),
            MacOsBackend::Microvm => write!(f, "microvm"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MacOsMicroVmEngine {
    /// Lima (`limactl`) configured with Apple Virtualization.framework (`vmType: "vz"` + `virtiofs`).
    Lima,
    /// Direct `vfkit` CLI wrapping Apple Virtualization.framework (custom kernel/initrd/rootfs + vsock).
    Vfkit,
}

impl std::fmt::Display for MacOsMicroVmEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MacOsMicroVmEngine::Lima => write!(f, "lima"),
            MacOsMicroVmEngine::Vfkit => write!(f, "vfkit"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MacOsConfig {
    /// macOS sandbox backend (`seatbelt` | `microvm`). Only takes effect on macOS; ignored on Linux.
    pub backend: MacOsBackend,
    pub microvm: MacOsMicroVmConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MacOsMicroVmConfig {
    /// Apple Virtualization.framework runner engine: "lima" (vmType: vz) | "vfkit".
    pub engine: MacOsMicroVmEngine,
    /// Optional explicit binary path (`limactl` or `vfkit`; searches PATH when empty).
    pub binary: String,
    /// Virtual CPU core count (0 = derive from per-account `device-profile.json`, clamped 2..=8).
    pub cpus: u32,
    /// Virtual memory size in MiB (0 = derive from per-account `device-profile.json`, clamped 2048..=8192).
    pub memory_mib: u64,
    /// Virtual root disk size in GiB (Lima `vz` engine).
    pub disk_gib: u32,
    /// Custom virtual NIC MAC address (e.g. "52:54:00:aa:bb:cc").
    /// Empty = auto-generated & persisted per account in `device-profile.json`.
    pub mac_address: String,
    /// Custom guest hostname override (empty = use per-account `device-profile.json`).
    pub hostname: String,
    /// Custom 32-hex `/etc/machine-id` override (empty = use per-account `device-profile.json`).
    pub machine_id: String,
    /// Optional custom guest Linux cloud image URL or local path (Lima `vz`; empty = Ubuntu 24.04 LTS).
    pub image: String,
    /// Enforce strict Fail-Closed firewall inside MicroVM so guest user UID 1000 cannot bypass Gate via vzNAT.
    pub isolate_network: bool,
    /// Enable Apple Rosetta 2 x86_64 translation inside arm64 Linux MicroVM (Lima `vz` on Apple Silicon).
    pub rosetta: bool,
    /// `vfkit`-only: path to Linux kernel image (`vmlinuz`) for direct boot (empty = EFI boot).
    pub kernel: String,
    /// `vfkit`-only: path to Linux initrd image (`initrd.img`).
    pub initrd: String,
    /// `vfkit`-only: path to Linux rootfs disk image (`.img` / `.raw`).
    pub rootfs: String,
    /// `vfkit`-only: `virtio-vsock` port bridged to host Gate Unix socket.
    pub vsock_port: u32,
    /// `vfkit`-only: attach `virtio-net,nat,mac=...` (false = air-gapped vsock-only mode).
    pub attach_virtio_net: bool,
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
            sandbox: SandboxConfig::default(),
            ui: UiConfig::default(),
            privacy: PrivacyConfig::default(),
            macos: MacOsConfig::default(),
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
            preflight: TunPreflightMode::Auto,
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
            mode: NetworkMode::Open,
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
            allow_ip_literals: true,
            tun: TunConfig::default(),
            sidecar: SidecarConfig::default(),
            killswitch: KillSwitchConfig::default(),
            port_forward: PortForwardConfig::default(),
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
            mounts: default_mounts(),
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

impl Default for MacOsConfig {
    fn default() -> Self {
        Self {
            backend: MacOsBackend::Seatbelt,
            microvm: MacOsMicroVmConfig::default(),
        }
    }
}

impl Default for MacOsMicroVmConfig {
    fn default() -> Self {
        Self {
            engine: MacOsMicroVmEngine::Lima,
            binary: String::new(),
            cpus: 0,
            memory_mib: 0,
            disk_gib: 20,
            mac_address: String::new(),
            hostname: String::new(),
            machine_id: String::new(),
            image: String::new(),
            isolate_network: true,
            rosetta: false,
            kernel: String::new(),
            initrd: String::new(),
            rootfs: String::new(),
            vsock_port: 5000,
            attach_virtio_net: false,
        }
    }
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            shell: "auto".to_string(),
            // Absent from `config.toml` -> the sandbox inherits the host language/timezone.
            locale: None,
            timezone: None,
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

/// Neutral sandbox locale used inside a macOS MicroVM guest (the only backend without a host to
/// inherit from) when `[sandbox] locale` is not configured.
pub const DEFAULT_SANDBOX_LOCALE: &str = "C.UTF-8";
/// Neutral sandbox timezone used inside a macOS MicroVM guest when `[sandbox] timezone` is not
/// configured.
pub const DEFAULT_SANDBOX_TIMEZONE: &str = "UTC";

/// Bare language codes expanded to a full `language_TERRITORY` pair before the charset is
/// appended (`en` -> `en_US.UTF-8`). Codes that are already complete are never touched.
const BARE_LANGUAGE_TERRITORY: &[(&str, &str)] = &[
    ("en", "en_US"),
    ("zh", "zh_CN"),
    ("ja", "ja_JP"),
    ("ko", "ko_KR"),
    ("ru", "ru_RU"),
    ("de", "de_DE"),
    ("fr", "fr_FR"),
    ("es", "es_ES"),
    ("it", "it_IT"),
    ("pt", "pt_BR"),
    ("nl", "nl_NL"),
    ("pl", "pl_PL"),
    ("tr", "tr_TR"),
    ("sv", "sv_SE"),
    ("uk", "uk_UA"),
    ("vi", "vi_VN"),
    ("th", "th_TH"),
    ("id", "id_ID"),
    ("cs", "cs_CZ"),
    ("hu", "hu_HU"),
];

/// Normalizes a user-supplied locale into a canonical `language_TERRITORY.CHARSET[@modifier]`
/// name. Shorthands are completed instead of rejected:
///
/// - `zh-CN` / `zh_cn` -> `zh_CN.UTF-8`
/// - `zh_CN` -> `zh_CN.UTF-8`
/// - `en` -> `en_US.UTF-8`
/// - `C` / `POSIX` -> kept as-is (they carry no charset)
/// - `sr_RS@latin` -> `sr_RS.UTF-8@latin`
///
/// An empty input stays empty, which means "inherit the host locale".
pub fn normalize_locale(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.eq_ignore_ascii_case("c") || trimmed.eq_ignore_ascii_case("posix") {
        return trimmed.to_ascii_uppercase();
    }

    let (base_and_charset, modifier) = match trimmed.split_once('@') {
        Some((base, modifier)) => (base, Some(modifier)),
        None => (trimmed, None),
    };
    let (base, charset) = match base_and_charset.split_once('.') {
        Some((base, charset)) => (base, Some(charset)),
        None => (base_and_charset, None),
    };

    let base = base.replace('-', "_");
    let base = if base.eq_ignore_ascii_case("c") || base.eq_ignore_ascii_case("posix") {
        // `C` / `POSIX` are special-cased before the bare-language expansion below.
        base.to_ascii_uppercase()
    } else if base.contains('_') {
        canonicalize_locale_base(&base)
    } else {
        let lower = base.to_ascii_lowercase();
        match BARE_LANGUAGE_TERRITORY.iter().find(|(lang, _)| *lang == lower) {
            Some((_, full)) => (*full).to_string(),
            None => lower,
        }
    };

    let charset = match charset {
        Some(c) if c.eq_ignore_ascii_case("utf8") || c.eq_ignore_ascii_case("utf-8") => {
            "UTF-8".to_string()
        }
        Some(c) => c.to_string(),
        None => "UTF-8".to_string(),
    };

    let mut out = format!("{}.{}", base, charset);
    if let Some(modifier) = modifier {
        out.push('@');
        out.push_str(modifier);
    }
    out
}

/// Lowercases the language subtag and uppercases a 2-letter / 3-digit territory subtag, leaving
/// any script or variant subtag untouched (`zh_cn` -> `zh_CN`, `zh_Hans_CN` -> `zh_Hans_CN`).
fn canonicalize_locale_base(base: &str) -> String {
    let mut parts = base.splitn(3, '_');
    let lang = parts.next().unwrap_or_default().to_ascii_lowercase();
    let territory = parts.next().map(|t| {
        let is_territory = (t.len() == 2 && t.bytes().all(|b| b.is_ascii_alphabetic()))
            || (t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit()));
        if is_territory {
            t.to_ascii_uppercase()
        } else {
            t.to_string()
        }
    });
    let variant = parts.next();

    let mut out = lang;
    if let Some(territory) = territory {
        out.push('_');
        out.push_str(&territory);
    }
    if let Some(variant) = variant {
        out.push('_');
        out.push_str(variant);
    }
    out
}

/// Normalizes a user-supplied timezone: trims it and reduces a full zoneinfo path
/// (`/usr/share/zoneinfo/Asia/Shanghai`) to the plain IANA name. Empty stays empty
/// ("inherit the host timezone").
pub fn normalize_timezone(raw: &str) -> String {
    let mut tz = raw.trim().to_string();
    for prefix in [
        "/usr/share/zoneinfo/",
        "/var/db/timezone/zoneinfo/",
        "/usr/share/lib/zoneinfo/",
    ] {
        if let Some(rest) = tz.strip_prefix(prefix) {
            tz = rest.to_string();
        }
    }
    tz
}

/// Rejects locale names that could never be a valid `LANG` / `LC_ALL` value (whitespace, path
/// separators, shell metacharacters, ...). Empty means "inherit host" and is accepted.
pub fn validate_locale_name(locale: &str) -> Result<()> {
    if locale.is_empty() {
        return Ok(());
    }
    if !locale
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
    {
        anyhow::bail!(
            "invalid sandbox locale `{}` (only ASCII letters, digits and `_ - . @` are allowed, e.g. `zh_CN.UTF-8` or `zh-CN`)",
            locale
        );
    }
    Ok(())
}

/// Rejects timezone names that are not plain IANA zone names — absolute paths and `..` would let
/// a config value escape the zoneinfo database. Empty means "inherit host" and is accepted.
pub fn validate_timezone_name(timezone: &str) -> Result<()> {
    if timezone.is_empty() {
        return Ok(());
    }
    if timezone.contains("..") || timezone.starts_with('/') || timezone.ends_with('/') {
        anyhow::bail!(
            "invalid sandbox timezone `{}` (expected an IANA zone name such as `UTC` or `Asia/Shanghai`, not a path)",
            timezone
        );
    }
    if !timezone
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.' | '/'))
    {
        anyhow::bail!(
            "invalid sandbox timezone `{}` (only ASCII letters, digits and `_ - + . /` are allowed, e.g. `Asia/Shanghai`)",
            timezone
        );
    }
    Ok(())
}

impl Config {
    /// Effective sandbox locale for `LANG` / `LC_ALL` / `LC_CTYPE`; empty = inherit host locale.
    ///
    /// Only `[sandbox] locale` forces a value; the legacy `[privacy] locale` is a
    /// deprecated no-op. For a macOS MicroVM guest use
    /// [`Config::effective_sandbox_locale_for_backend`] instead (it has no host to inherit from).
    pub fn effective_sandbox_locale(&self) -> String {
        normalize_locale(self.sandbox.locale.as_deref().unwrap_or_default())
    }

    /// Effective sandbox timezone for `TZ` (and `/etc/localtime` on Linux); empty = inherit host.
    ///
    /// Only `[sandbox] timezone` forces a value; the legacy `[privacy] timezone` is a
    /// deprecated no-op. For a macOS MicroVM guest use
    /// [`Config::effective_sandbox_timezone_for_backend`] instead.
    pub fn effective_sandbox_timezone(&self) -> String {
        normalize_timezone(self.sandbox.timezone.as_deref().unwrap_or_default())
    }

    /// Whether an unconfigured sandbox locale/timezone falls back to the neutral built-in defaults
    /// instead of inheriting the host: a macOS MicroVM guest has no host to inherit from.
    ///
    /// `is_macos` is a parameter instead of `cfg!` so both branches stay unit-testable.
    fn uses_neutral_defaults_on(&self, is_macos: bool) -> bool {
        is_macos && self.macos.backend == MacOsBackend::Microvm
    }

    pub fn uses_neutral_locale_timezone_defaults(&self) -> bool {
        self.uses_neutral_defaults_on(cfg!(target_os = "macos"))
    }

    fn resolve_locale_for(&self, is_macos: bool) -> String {
        if self.sandbox.locale.is_none() && self.uses_neutral_defaults_on(is_macos) {
            return DEFAULT_SANDBOX_LOCALE.to_string();
        }
        self.effective_sandbox_locale()
    }

    fn resolve_timezone_for(&self, is_macos: bool) -> String {
        if self.sandbox.timezone.is_none() && self.uses_neutral_defaults_on(is_macos) {
            return DEFAULT_SANDBOX_TIMEZONE.to_string();
        }
        self.effective_sandbox_timezone()
    }

    /// Effective sandbox locale for the backend selected on the current platform; empty = inherit
    /// host locale.
    pub fn effective_sandbox_locale_for_backend(&self) -> String {
        self.resolve_locale_for(cfg!(target_os = "macos"))
    }

    /// Effective sandbox timezone for the backend selected on the current platform; empty =
    /// inherit host timezone.
    pub fn effective_sandbox_timezone_for_backend(&self) -> String {
        self.resolve_timezone_for(cfg!(target_os = "macos"))
    }

    /// Where the effective locale/timezone came from, for diagnostics (`sc doctor`).
    pub fn sandbox_locale_source(&self) -> &'static str {
        if self.sandbox.locale.is_some() {
            "[sandbox] locale"
        } else if self.uses_neutral_locale_timezone_defaults() {
            "unset (macOS MicroVM guest default)"
        } else {
            "unset (inherits the host locale)"
        }
    }

    pub fn sandbox_timezone_source(&self) -> &'static str {
        if self.sandbox.timezone.is_some() {
            "[sandbox] timezone"
        } else if self.uses_neutral_locale_timezone_defaults() {
            "unset (macOS MicroVM guest default)"
        } else {
            "unset (inherits the host timezone)"
        }
    }

    /// Fails the launch when the locale/timezone names that will actually be used are malformed,
    /// instead of silently injecting a broken `TZ` / `LANG` into the sandbox.
    pub fn validate_sandbox_locale_timezone(&self) -> Result<()> {
        validate_locale_name(&self.effective_sandbox_locale_for_backend())
            .context("invalid sandbox locale (`[sandbox] locale`)")?;
        validate_timezone_name(&self.effective_sandbox_timezone_for_backend())
            .context("invalid sandbox timezone (`[sandbox] timezone`)")?;
        Ok(())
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
                 sc use ~/sing-box.json\n  \
                 sc use ~/mihomo.yaml\n  \
                 sc use socks5h://127.0.0.1:10808"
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let content = render_annotated_config(cfg);
    // Atomic write with strict 0600 permissions (config.toml may contain upstream proxy credentials).
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.toml");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, &content)?;
    }
    fs::rename(&tmp_path, path)?;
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

/// Renders every `[[filesystem.mounts]]` entry as an annotated TOML array-of-tables block.
fn render_mounts(mounts: &[MountConfig]) -> String {
    if mounts.is_empty() {
        return "# （当前没有任何目录挂载：沙盒默认不暴露任何宿主机目录。按需取消下面的注释，或照此格式自行添加）\n\
                #\n\
                # 例 1：宿主机 ~/.config 只读暴露到沙盒 HOME 的 .config（git、gh、nvim、starship 等配置开箱即用）\n\
                # [[filesystem.mounts]]\n\
                # enabled = true\n\
                # host = \"~/.config\"      # 宿主机路径（支持 ~/ 与 $VAR / ${VAR}）\n\
                # guest = \"~/.config\"     # 沙盒内挂载点（~/ 表示沙盒 HOME；留空 \"\" = 与 host 同路径）\n\
                # mode = \"ro\"             # \"ro\"（只读）| \"rw\"（可写，沙盒会直接修改宿主机文件）\n\
                #\n\
                # 例 2：fish 需要写入 ~/.config/fish/fish_variables（universal variables，原子写临时文件 + rename）；\n\
                #       只读挂 ~/.config 时必须把这一条也加上，否则 fish 会报 Read-only file system。\n\
                #       注意 mode = \"rw\" 意味着沙盒可以改写宿主机自己的 fish 配置。\n\
                # [[filesystem.mounts]]\n\
                # enabled = true\n\
                # host = \"~/.config/fish\"\n\
                # guest = \"~/.config/fish\"\n\
                # mode = \"rw\"\n\
                #\n\
                # 例 3：把宿主机某个目录以读写方式挂到沙盒内的固定路径\n\
                # [[filesystem.mounts]]\n\
                # enabled = true\n\
                # host = \"/srv/shared-cache\"\n\
                # guest = \"/mnt/cache\"\n\
                # mode = \"rw\"\n"
            .to_string();
    }

    let mut out = String::new();
    for (idx, m) in mounts.iter().enumerate() {
        out.push_str(&format!(
            "\n# ---- 挂载项 #{} ----\n\
             [[filesystem.mounts]]\n\
             # 是否启用该条挂载（false = 临时跳过，无需删除本段）\n\
             enabled = {enabled}\n\
             \n\
             # 宿主机路径（支持 `~/` 与 `$VAR` / `${{VAR}}` 环境变量展开；不存在则启动时告警并跳过）\n\
             host = {host}\n\
             \n\
             # 沙盒内挂载点（`~/` 表示沙盒 HOME；留空 \"\" 表示与 host 完全相同的路径）\n\
             guest = {guest}\n\
             \n\
             # 权限：\"ro\"（默认，只读，推荐）| \"rw\"（可写，沙盒会直接修改宿主机文件，请谨慎开启）\n\
             mode = {mode}\n",
            idx + 1,
            enabled = m.enabled,
            host = toml_str(&m.host),
            guest = toml_str(&m.guest),
            mode = toml_str(&m.mode.to_string()),
        ));
    }
    out
}

/// Renders `Config` as a clean, valid TOML document with detailed comments explaining every field.
/// Used by both `sc init` and `sc use` so comments are always preserved when updating config.
pub fn render_annotated_config(cfg: &Config) -> String {
    let binary_line = match &cfg.claude.binary {
        Some(b) => format!("binary = {}", toml_str(b)),
        None => "# binary = \"/path/to/claude\"".to_string(),
    };
    // Absent `[sandbox]` keys must stay absent so the sandbox keeps inheriting the host; an
    // explicitly configured value (including `""` = inherit host) is written out verbatim.
    let sandbox_locale_line = match &cfg.sandbox.locale {
        Some(v) => format!("locale = {}", toml_str(v)),
        None => "# locale = \"zh_CN.UTF-8\"".to_string(),
    };
    let sandbox_timezone_line = match &cfg.sandbox.timezone {
        Some(v) => format!("timezone = {}", toml_str(v)),
        None => "# timezone = \"Asia/Shanghai\"".to_string(),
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
# - "open"  （默认）：放行所有外部网站（仍强制走独立出口、拦截私网 IP，并受 Kill-Switch 管控）
# - "dev"   ：仅放行 Anthropic/Claude 官方域名 + 常见开发源（GitHub/npm/PyPI/crates.io/Go/Debian 等）+ allow_domains
# - "strict"：仅放行 Anthropic/Claude 官方域名 + 下方 allow_domains（最严格）
mode = {mode}

# 所有 sandbox-claude 实例是否共用同一个后台出口守护进程（单份 tun0 + 单份 Sidecar + 单份 Kill-Switch）
# true（推荐）：多开 Claude Code 窗口共用一个 tun0 出口，省资源、秒启动、一键统一断网/热重载
# ⚠️ 共用出口 = 共用同一个网络命名空间：所有沙盒（含不同账号）的 127.0.0.1 监听端口与
#    abstract Unix socket 互相可达。需要账号/项目间网络隔离时设为 false（每个会话独立 tun0）。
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

# 是否允许直接访问 IP 字面量（默认 true；strict/dev 模式下设为 false 可防止绕过域名白名单）
# 私网 / 回环 / 云元数据 IP 仍由 block_private_ips 拦截
allow_ip_literals = {allow_ip_literals}


[network.port_forward]
# 宿主机 -> 沙盒端口转发（Linux tun 模式）。沙盒在独立网络命名空间里，内部监听的端口只有被转发后宿主机才能访问；
# 沙盒 -> 宿主机方向始终由 Gate 拦截回环 / 私网地址（block_private_ips）。
# - true（默认）：提供转发能力，但默认不转发任何端口（见下方 ports 与 `sc port forward`）
# - false：彻底关闭转发能力，宿主机无法访问沙盒内任何端口
# 修改 enabled 后需关闭所有会话再 `sc net restart`
enabled = {pf_enabled}

# 每次 `sc` / `sc shell` 会话期间自动转发的端口（默认为空，即不转发；需 enabled = true）：
# - "3000"      ：宿主机 127.0.0.1:3000 -> 沙盒 127.0.0.1:3000
# - "8080:3000" ：宿主机 127.0.0.1:8080 -> 沙盒 127.0.0.1:3000
# 临时转发可用 `sc port forward 3000`，查看沙盒内监听端口用 `sc port ls`
ports = {pf_ports}

# 转发在宿主机上监听的地址（默认 "127.0.0.1"；"0.0.0.0" 会暴露给局域网）
bind = {pf_bind}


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

# 启动前连通性探测策略：
# - "auto"  （默认）：共享守护进程处于 Active 且近期已通过端到端探活时，仅做本地 tun0/Gate 毫秒级存活检查（秒启动）；过期或未验证时自动执行完整远端 TLS 探活
# - "always"：每次启动 `sc` / `sc shell` 都强制经 TUN 对下方 check_host:check_port 执行完整远端 TLS 握手
preflight = {tun_preflight}

# 启动前经由 TUN 探测连通性的目标域名（不通则拒绝启动）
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

# 仅当 sanitize_config = false 时需要手动指定 Sidecar 暴露的本地代理地址（如 "socks5h://127.0.0.1:10808"）。
# 本机任何进程都能连 127.0.0.1：请在 Sidecar 入站上开启认证，并把凭据写进 URL（socks5h://用户名:密码@127.0.0.1:10808）
inbound_url = {sidecar_inbound_url}

# 自动净化代理配置副本（强烈推荐 true）：
# 自动移除宿主机 TUN / 局域网端口 / 控制面板，改写为临时随机 127.0.0.1 SOCKS5 入站（每次启动随机用户名 / 密码），绝不与宿主机冲突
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

# Sidecar 存活巡检间隔（秒；0 表示关闭定时巡检与探活）。端到端 TLS 探活取 max(本值, 30) 秒，
# 失败后按本值加密重试；开启 pin_egress_ip 时每个间隔查询一次出口 IP
probe_interval_sec = {ks_probe_interval}

# 连续失败多少次后触发断网熔断：Gate 连不上上游代理 / 握手或认证失败，或端到端探活失败。
# 单个目标被拒绝、超时、解析失败不计入（目标由沙盒决定，且说明不了出口是否健康）
max_consecutive_failures = {ks_max_failures}

# 端到端探活目标（host:port，须为 TLS 服务）：经独立上游发送 TLS ClientHello，必须收到 ServerHello。
# 只连通 TCP 不算数——xray 等 Sidecar 在远端还没连上时就会回复 SOCKS CONNECT 成功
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
# Git 逃逸防护：`.git`（含子模块 / 工作树）的 config / hooks 只读挂载，退出后审计并隔离沙盒新建的
# 嵌套仓库、gitlink 与重定向文件，防止宿主机下一次 `git status` 执行沙盒写入的命令
protect_git_hooks = {protect_git_hooks}

# 旧版：额外只读挂载到沙盒内的宿主机路径列表（支持 `~/...`），按宿主机原路径挂载，
# 会让沙盒看到真实家目录路径；新配置请改用下方可指定 guest 路径的 [[filesystem.mounts]]
extra_ro_binds = {extra_ro_binds}

# 工作区内需要屏蔽隐藏的相对路径（文件映射为 /dev/null，目录覆盖为空 tmpfs，例如 [".env", "secrets/"]）
deny_workspace_paths = {deny_workspace_paths}

# 是否自动只读挂载宿主机常见用户级开发工具链（.cargo/bin、.rustup、nvm/fnm、go/bin 等，自动排除凭据文件）
auto_mount_toolchains = {auto_mount_toolchains}

# 挂载到沙盒内的宿主机目录/文件列表（数组表，可配置任意多条；默认不挂载任何宿主机目录，示例见下方注释）
# - host ：宿主机路径，支持 `~/` 与 `$VAR` / `${{VAR}}`；路径不存在时启动告警并跳过该条
# - guest：沙盒内挂载点，支持 `~/`（= 沙盒 HOME）；留空 "" 表示与 host 完全相同路径
# - mode ："ro"（默认，只读）| "rw"（可写，沙盒会直接修改宿主机文件）
# - enabled：false 可临时跳过某一条而无需删除
# 注意：整目录挂载不做任何过滤，宿主机该目录下的全部内容（含浏览器配置、密钥、~/.config/sandbox-claude 代理配置等）
#       都会暴露给沙盒；请只挂载你确认可以暴露的目录，敏感目录请拆分成多条更精确的挂载。
{mounts_block}

[sandbox]
# 沙盒会话使用的系统 shell（`sc shell` 直接启动它；`sc` 用它以登录 shell 启动 claude）：
# - "auto"（默认）：使用宿主机当前用户的默认登录 shell（取 /etc/passwd，例如 /usr/bin/fish），
#   沙盒内无法访问该 shell 时自动回退 /bin/bash → /bin/sh
# - 绝对路径：强制指定某个 shell（例如 "/bin/zsh"）
shell = {sandbox_shell}

# 沙盒内语言环境（注入 LANG / LC_ALL / LC_CTYPE；与 [privacy] 无关，Linux / macOS 全部后端生效）：
# - 完整 locale："zh_CN.UTF-8" / "en_US.UTF-8" / "C.UTF-8"
# - 简写："zh-CN" / "zh_CN" / "en"（自动补全为 UTF-8，即 "zh_CN.UTF-8" / "en_US.UTF-8"）
# - 留空 "" 或删除本行：继承宿主机语言环境（macOS MicroVM guest 无宿主机可继承，默认 "C.UTF-8"）
{sandbox_locale_line}

# 沙盒内时区（注入 TZ；Linux 同时覆写 /etc/localtime 与 /etc/timezone）：
# - IANA 时区名："Asia/Shanghai" / "America/New_York" / "UTC"
# - 留空 "" 或删除本行：继承宿主机时区（macOS MicroVM guest 默认 "UTC"）
{sandbox_timezone_line}


[ui]
# 【Linux】沙盒内虚拟桌面（Xvfb）与内置 Computer Use MCP（截屏验证 + 键鼠交互，零宿主机桌面透传）
# 也可在单次启动时通过 `sc --ui` / `sc shell --ui` 临时开启
enabled = {ui_enabled}

# 虚拟屏幕逻辑分辨率（建议 1280x800 或 1024x768，1:1 像素坐标更利于视觉模型精准点击）
width = {ui_width}
height = {ui_height}

# 沙盒私有 /dev/shm 大小（MiB，默认 256；供 Chromium / Electron / X11 MIT-SHM 使用，0 表示不挂载）
shm_size_mb = {ui_shm_size_mb}

# 虚拟桌面窗口管理器："auto"（优先 openbox，其次 fluxbox）、"none" 或指定命令路径
window_manager = {ui_window_manager}

# 是否在沙盒内启动独立私有 D-Bus（dbus-launch），避免 GTK / Qt / Electron 报错
dbus = {ui_dbus}

# 是否强制启用 Mesa 软件 OpenGL（LIBGL_ALWAYS_SOFTWARE=1，无 /dev/dri 时渲染 WebGL / GUI）
software_gl = {ui_software_gl}

# 启动 Claude Code 时自动通过 --mcp-config 注入内置 `virtual-desktop` MCP（不修改 ~/.claude.json）
auto_register_mcp = {ui_auto_register_mcp}

# 启动 Claude Code 时附加简短能力路由提示（--append-system-prompt），让 GUI 调试 / 截屏 / computer-use 自动使用 virtual-desktop MCP
inject_system_prompt = {ui_inject_system_prompt}

# 截屏时在当前光标位置叠加十字准星，帮助视觉模型对齐点击坐标
draw_cursor = {ui_draw_cursor}


[privacy]
# Linux 设备指纹屏蔽与按账号持久化虚拟设备画像（总开关，推荐 true）
# 每个账号池会自动生成一份固定、逼真且自洽的虚拟设备身份（pools/<account>/device-profile.json）
enabled = {privacy_enabled}

# 屏蔽并伪造 OS 身份文件：UTS hostname、虚拟 UID/GID(1000)、/etc/machine-id、/var/lib/dbus/machine-id、
# /etc/hostname、/etc/hosts、/etc/passwd、/etc/group、/etc/subuid、/etc/subgid、/etc/fstab、
# /etc/crypttab、/etc/ssh(空 tmpfs)、/proc/sys/kernel/random/boot_id、/proc/cmdline、/proc/version
mask_os_identity = {privacy_mask_os_identity}

# 隐藏硬件清单：/proc 下的输入设备、声卡、PCI/SCSI、中断、内核模块、kallsyms、iomem、内核配置；
# /proc/partitions 与 diskstats 只保留可见挂载背后的设备。CPU / 内存 / uptime 保持真实（系统调用本来就能读到，伪造只会自相矛盾）
mask_hardware_info = {privacy_mask_hardware_info}

# 隐藏沙盒特征：不注入 SANDBOX_CLAUDE_* 环境变量，并将内部入口挂载到中性路径（/run/bin/...）
hide_sandbox_markers = {privacy_hide_sandbox_markers}

# 虚拟工作区与工具链路径重映射：将当前项目映射到 /workspace/<目录名>，宿主机 $HOME 工具链映射到 /var/local/toolchains/，
# 彻底避免宿主机真实用户名出现在 PWD 与 PATH 中（如需按宿主机原绝对路径挂载可设为 false）
virtual_workspace = {privacy_virtual_workspace}

# 【已废弃】旧版 [privacy] timezone / locale 不再影响任何后端，沙盒默认继承宿主机；
# 需要固定语言/时区请改用 [sandbox] timezone / locale。下面两项仅保留原值备查
# timezone = {privacy_timezone}
# locale = {privacy_locale}


[macos]
# 【仅 macOS 生效，Linux 下自动忽略】macOS 沙盒后端选择：
# - "seatbelt"（默认）：原生 /usr/bin/sandbox-exec 轻量沙盒，毫秒启动，但无法伪造 macOS 硬件指纹
# - "microvm" ：基于 Apple Virtualization.framework 的轻量 Linux MicroVM，彻底隔离并定制硬件级设备指纹
backend = {macos_backend}


[macos.microvm]
# 【仅 macOS 且 macos.backend = "microvm" 生效】Apple Virtualization.framework 驱动引擎：
# - "lima"（推荐）：使用 `limactl` + `vmType: "vz"`（Apple Virtualization.framework + 原生 virtiofs），自动拉取镜像与管理每账号独立 VM
# - "vfkit"：直接调用 `vfkit`（Apple Virtualization.framework 极简 CLI），支持自定义内核/rootfs 与纯 virtio-vsock 无网卡隔离
engine = {macos_vm_engine}

# 可选：显式指定 `limactl` 或 `vfkit` 可执行文件路径；留空则自动从 PATH 查找
binary = {macos_vm_binary}

# MicroVM 虚拟 CPU 核数（0 表示自动沿用账号 device-profile.json 并安全限幅在 2~8 核）
cpus = {macos_vm_cpus}

# MicroVM 虚拟内存大小（MiB；0 表示自动沿用账号画像并安全限幅在 2048~8192 MiB）
memory_mib = {macos_vm_memory_mib}

# MicroVM 虚拟根磁盘容量（GiB，仅 lima 引擎生效）
disk_gib = {macos_vm_disk_gib}

# 定制虚拟网卡 MAC 地址（如 "52:54:00:aa:bb:cc"；留空则按账号自动生成并持久化在 device-profile.json）
mac_address = {macos_vm_mac_address}

# 定制 VM 内主机名（留空则沿用账号 device-profile.json 的 hostname）
hostname = {macos_vm_hostname}

# 定制 VM 内 32 位十六进制 /etc/machine-id（留空则沿用账号 device-profile.json 的 machine_id）
machine_id = {macos_vm_machine_id}

# 可选：自定义 Linux 云镜像 URL 或本地路径（仅 lima 引擎；留空默认使用官方 Ubuntu 24.04 LTS）
image = {macos_vm_image}

# 是否在 MicroVM 内启用内核级 Fail-Closed 防火墙，禁止沙盒用户绕过宿主机 Gate 代理直接走 vzNAT 上网（强烈推荐 true）
isolate_network = {macos_vm_isolate_network}

# Apple Silicon 上是否在 arm64 Linux MicroVM 内启用 Apple Rosetta 2 x86_64 转译（仅 lima 引擎）
rosetta = {macos_vm_rosetta}

# 以下 5 项仅 `engine = "vfkit"` 生效：自定义内核 / initrd / rootfs 镜像与 virtio-vsock 代理桥接
kernel = {macos_vm_kernel}
initrd = {macos_vm_initrd}
rootfs = {macos_vm_rootfs}
vsock_port = {macos_vm_vsock_port}
attach_virtio_net = {macos_vm_attach_virtio_net}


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
        tun_preflight = toml_str(&cfg.network.tun.preflight.to_string()),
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
        mounts_block = render_mounts(&cfg.filesystem.mounts),
        sandbox_shell = toml_str(&cfg.sandbox.shell),
        sandbox_locale_line = sandbox_locale_line,
        sandbox_timezone_line = sandbox_timezone_line,
        ui_enabled = cfg.ui.enabled,
        ui_width = cfg.ui.width,
        ui_height = cfg.ui.height,
        ui_shm_size_mb = cfg.ui.shm_size_mb,
        ui_window_manager = toml_str(&cfg.ui.window_manager),
        ui_dbus = cfg.ui.dbus,
        ui_software_gl = cfg.ui.software_gl,
        ui_auto_register_mcp = cfg.ui.auto_register_mcp,
        ui_inject_system_prompt = cfg.ui.inject_system_prompt,
        ui_draw_cursor = cfg.ui.draw_cursor,
        pf_enabled = cfg.network.port_forward.enabled,
        pf_ports = toml_str_array(&cfg.network.port_forward.ports),
        pf_bind = toml_str(&cfg.network.port_forward.bind),
        privacy_enabled = cfg.privacy.enabled,
        privacy_mask_os_identity = cfg.privacy.mask_os_identity,
        privacy_mask_hardware_info = cfg.privacy.mask_hardware_info,
        privacy_hide_sandbox_markers = cfg.privacy.hide_sandbox_markers,
        privacy_virtual_workspace = cfg.privacy.virtual_workspace,
        privacy_timezone = toml_str(&cfg.privacy.timezone),
        privacy_locale = toml_str(&cfg.privacy.locale),
        macos_backend = toml_str(&cfg.macos.backend.to_string()),
        macos_vm_engine = toml_str(&cfg.macos.microvm.engine.to_string()),
        macos_vm_binary = toml_str(&cfg.macos.microvm.binary),
        macos_vm_cpus = cfg.macos.microvm.cpus,
        macos_vm_memory_mib = cfg.macos.microvm.memory_mib,
        macos_vm_disk_gib = cfg.macos.microvm.disk_gib,
        macos_vm_mac_address = toml_str(&cfg.macos.microvm.mac_address),
        macos_vm_hostname = toml_str(&cfg.macos.microvm.hostname),
        macos_vm_machine_id = toml_str(&cfg.macos.microvm.machine_id),
        macos_vm_image = toml_str(&cfg.macos.microvm.image),
        macos_vm_isolate_network = cfg.macos.microvm.isolate_network,
        macos_vm_rosetta = cfg.macos.microvm.rosetta,
        macos_vm_kernel = toml_str(&cfg.macos.microvm.kernel),
        macos_vm_initrd = toml_str(&cfg.macos.microvm.initrd),
        macos_vm_rootfs = toml_str(&cfg.macos.microvm.rootfs),
        macos_vm_vsock_port = cfg.macos.microvm.vsock_port,
        macos_vm_attach_virtio_net = cfg.macos.microvm.attach_virtio_net,
        env_passthrough = toml_str_array(&cfg.env.passthrough),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn port_forward_is_available_but_empty_by_default_and_round_trips() {
        let cfg = super::Config::default();
        assert!(cfg.network.port_forward.enabled, "forwarding capability is on by default");
        assert!(cfg.network.port_forward.ports.is_empty(), "but nothing is forwarded by default");
        assert_eq!(cfg.network.port_forward.bind, "127.0.0.1");

        let mut cfg = cfg;
        cfg.network.port_forward.ports = vec!["3000".into(), "8080:5173".into()];
        let parsed: super::Config =
            toml::from_str(&super::render_annotated_config(&cfg)).unwrap();
        assert!(parsed.network.port_forward.enabled);
        assert_eq!(parsed.network.port_forward.ports, cfg.network.port_forward.ports);

        // Only `enabled` changes the shared daemon; ports / bind are per-session host listeners.
        let base = crate::daemon::network_config_fingerprint(&cfg);
        let mut other = cfg.clone();
        other.network.port_forward.ports = vec!["9999".into()];
        other.network.port_forward.bind = "0.0.0.0".into();
        assert_eq!(crate::daemon::network_config_fingerprint(&other), base);
        other.network.port_forward.enabled = false;
        assert_ne!(crate::daemon::network_config_fingerprint(&other), base);
    }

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
        assert!(annotated.contains("[sandbox]"));
        assert!(annotated.contains("shell = \"auto\""));
        assert!(annotated.contains("[[filesystem.mounts]]"));
        // No mounts by default: the template only carries commented examples.
        assert!(annotated.contains("# host = \"~/.config\""));
        assert!(annotated.contains("# host = \"~/.config/fish\""));
        let parsed: Config = toml::from_str(&annotated).unwrap();
        assert_eq!(parsed.sandbox.shell, "auto");
        assert_eq!(parsed.claude.shared, cfg.claude.shared);
        assert_eq!(parsed.network.mode, cfg.network.mode);
        assert_eq!(parsed.network.tun.check_host, "claude.ai");
        assert_eq!(parsed.network.tun.check_port, 443);
        assert_eq!(parsed.network.allow_domains, cfg.network.allow_domains);
        assert_eq!(parsed.filesystem.mounts, cfg.filesystem.mounts);
        assert!(parsed.filesystem.mounts.is_empty());
        assert!(parsed.privacy.enabled);
        assert!(parsed.privacy.mask_os_identity);
        assert!(parsed.privacy.mask_hardware_info);
        assert!(parsed.privacy.hide_sandbox_markers);
        assert!(parsed.privacy.virtual_workspace);
        assert_eq!(parsed.privacy.timezone, "UTC");
        assert_eq!(parsed.privacy.locale, "C.UTF-8");
        // `[sandbox] locale/timezone` stay absent (commented out): the sandbox then inherits the
        // host language/timezone, and the deprecated `[privacy]` values are ignored.
        assert_eq!(parsed.sandbox.locale, None);
        assert_eq!(parsed.sandbox.timezone, None);
        assert_eq!(parsed.effective_sandbox_locale(), "");
        assert_eq!(parsed.effective_sandbox_timezone(), "");
        assert_eq!(parsed.macos.backend, MacOsBackend::Seatbelt);
        assert_eq!(parsed.macos.microvm.engine, MacOsMicroVmEngine::Lima);
        assert!(parsed.macos.microvm.isolate_network);
        assert_eq!(parsed.macos.microvm.vsock_port, 5000);
        assert!(!parsed.macos.microvm.attach_virtio_net);
    }

    #[test]
    fn mounts_parse_with_defaults_and_explicit_empty_list() {
        // Missing `mounts` key -> nothing is mounted by default
        let cfg: Config = toml::from_str("[filesystem]\n").unwrap();
        assert_eq!(cfg.filesystem.mounts, default_mounts());
        assert!(cfg.filesystem.mounts.is_empty());

        // Explicit empty list turns every mount off
        let cfg: Config = toml::from_str("[filesystem]\nmounts = []\n").unwrap();
        assert!(cfg.filesystem.mounts.is_empty());

        // Per-entry defaults: enabled = true, mode = ro, guest = same path as host
        let cfg: Config = toml::from_str(
            "[[filesystem.mounts]]\n\
             host = \"~/data\"\n\
             \n\
             [[filesystem.mounts]]\n\
             host = \"/srv/cache\"\n\
             guest = \"/mnt/cache\"\n\
             mode = \"rw\"\n\
             enabled = false\n",
        )
        .unwrap();
        assert_eq!(cfg.filesystem.mounts.len(), 2);
        assert_eq!(
            cfg.filesystem.mounts[0],
            MountConfig {
                enabled: true,
                host: "~/data".to_string(),
                guest: String::new(),
                mode: MountMode::Ro,
            }
        );
        assert_eq!(cfg.filesystem.mounts[1].guest, "/mnt/cache");
        assert_eq!(cfg.filesystem.mounts[1].mode, MountMode::Rw);
        assert!(!cfg.filesystem.mounts[1].enabled);

        // Legacy `~/.config` inheritance keys are ignored (superseded by `mounts`)
        let cfg: Config = toml::from_str(
            "[filesystem]\n\
             inherit_user_config = false\n\
             exclude_user_config = [\"gh\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.filesystem.mounts, default_mounts());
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
    fn sandbox_locale_and_timezone_precedence_and_normalization() {
        // 1. Nothing configured -> inherit the host; the deprecated `[privacy]` values are ignored
        let mut cfg = Config::default();
        assert_eq!(cfg.effective_sandbox_locale(), "");
        assert_eq!(cfg.effective_sandbox_timezone(), "");
        cfg.privacy.locale = "en_US.UTF-8".into();
        cfg.privacy.timezone = "America/New_York".into();
        assert_eq!(cfg.effective_sandbox_locale(), "");
        assert_eq!(cfg.effective_sandbox_timezone(), "");

        // 2. `[sandbox]` (or a CLI override) is the only thing that forces a value
        cfg.sandbox.locale = Some("zh-CN".into());
        cfg.sandbox.timezone = Some("Asia/Shanghai".into());
        assert_eq!(cfg.effective_sandbox_locale(), "zh_CN.UTF-8");
        assert_eq!(cfg.effective_sandbox_timezone(), "Asia/Shanghai");

        // 3. Explicit empty string means "inherit host" as well
        cfg.sandbox.locale = Some(String::new());
        cfg.sandbox.timezone = Some("  ".into());
        assert_eq!(cfg.effective_sandbox_locale(), "");
        assert_eq!(cfg.effective_sandbox_timezone(), "");

        // 4. Independent of `[privacy] enabled`
        cfg.privacy.enabled = false;
        cfg.sandbox.locale = Some("ja".into());
        assert_eq!(cfg.effective_sandbox_locale(), "ja_JP.UTF-8");

        // 5. Full zoneinfo paths are reduced to the plain IANA name
        cfg.sandbox.timezone = Some("/usr/share/zoneinfo/Europe/Berlin".into());
        assert_eq!(cfg.effective_sandbox_timezone(), "Europe/Berlin");
    }

    #[test]
    fn locale_shorthands_are_normalized_to_utf8() {
        for (raw, expected) in [
            ("", ""),
            ("   ", ""),
            ("C", "C"),
            ("posix", "POSIX"),
            ("C.UTF-8", "C.UTF-8"),
            ("zh-CN", "zh_CN.UTF-8"),
            ("zh_cn", "zh_CN.UTF-8"),
            ("zh_CN", "zh_CN.UTF-8"),
            ("zh_CN.utf8", "zh_CN.UTF-8"),
            ("zh-CN.UTF-8", "zh_CN.UTF-8"),
            ("en", "en_US.UTF-8"),
            ("en-US", "en_US.UTF-8"),
            ("ko", "ko_KR.UTF-8"),
            ("sr_RS@latin", "sr_RS.UTF-8@latin"),
            ("zh_Hans_CN", "zh_Hans_CN.UTF-8"),
            ("  fr_FR.UTF-8  ", "fr_FR.UTF-8"),
            // Unknown bare language: keep it and let the availability check warn
            ("xx", "xx.UTF-8"),
        ] {
            assert_eq!(normalize_locale(raw), expected, "input {raw:?}");
        }

        assert_eq!(normalize_timezone("  Asia/Tokyo "), "Asia/Tokyo");
        assert_eq!(normalize_timezone("UTC"), "UTC");
        assert_eq!(normalize_timezone(""), "");
    }

    #[test]
    fn malformed_locale_and_timezone_names_are_rejected() {
        for ok in ["", "zh_CN.UTF-8", "C", "POSIX", "sr_RS.UTF-8@latin", "zh-CN"] {
            assert!(validate_locale_name(ok).is_ok(), "locale {ok:?}");
        }
        for ok in ["", "Asia/Shanghai", "UTC", "Etc/GMT+8", "America/Port-au-Prince"] {
            assert!(validate_timezone_name(ok).is_ok(), "timezone {ok:?}");
        }
        for bad in ["zh CN.UTF-8", "zh_CN;rm -rf /", "/etc/localtime", "en/US", "zh_CN$(id)"] {
            assert!(validate_locale_name(bad).is_err(), "locale {bad:?}");
        }
        for bad in [
            "../../etc/shadow",
            "/usr/share/zoneinfo/UTC",
            "Asia/../../etc/passwd",
            "Asia/Shanghai;id",
            "Asia/Shanghai ",
        ] {
            assert!(validate_timezone_name(bad).is_err(), "timezone {bad:?}");
        }

        let mut cfg = Config::default();
        cfg.sandbox.timezone = Some("../etc/passwd".into());
        assert!(cfg.validate_sandbox_locale_timezone().is_err());
        cfg.sandbox.timezone = Some("UTC".into());
        cfg.sandbox.locale = Some("bad locale".into());
        assert!(cfg.validate_sandbox_locale_timezone().is_err());
        cfg.sandbox.locale = Some("zh-CN".into());
        assert!(cfg.validate_sandbox_locale_timezone().is_ok());
    }

    #[test]
    fn configured_sandbox_locale_and_timezone_survive_config_roundtrip() {
        let mut cfg = Config::default();
        cfg.sandbox.locale = Some("zh-CN".into());
        cfg.sandbox.timezone = Some("Asia/Shanghai".into());

        let annotated = render_annotated_config(&cfg);
        assert!(annotated.contains("locale = \"zh-CN\""));
        assert!(annotated.contains("timezone = \"Asia/Shanghai\""));

        let parsed: Config = toml::from_str(&annotated).unwrap();
        assert_eq!(parsed.sandbox.locale.as_deref(), Some("zh-CN"));
        assert_eq!(parsed.sandbox.timezone.as_deref(), Some("Asia/Shanghai"));
        assert_eq!(parsed.effective_sandbox_locale(), "zh_CN.UTF-8");
        assert_eq!(parsed.effective_sandbox_timezone(), "Asia/Shanghai");

        // An explicit `""` (= inherit host) must round-trip as `Some("")`, not as "absent"
        let mut inherit = Config::default();
        inherit.sandbox.locale = Some(String::new());
        inherit.sandbox.timezone = Some(String::new());
        let parsed: Config = toml::from_str(&render_annotated_config(&inherit)).unwrap();
        assert_eq!(parsed.sandbox.locale.as_deref(), Some(""));
        assert_eq!(parsed.effective_sandbox_locale(), "");
        assert_eq!(parsed.effective_sandbox_timezone(), "");
    }

    #[test]
    fn every_backend_inherits_the_host_unless_sandbox_locale_timezone_is_set() {
        let mut cfg = Config::default();
        // The deprecated `[privacy]` values must never leak into any backend
        cfg.privacy.locale = "en_US.UTF-8".into();
        cfg.privacy.timezone = "America/New_York".into();

        // Linux and macOS Seatbelt: nothing configured -> inherit the host
        assert!(!cfg.uses_neutral_defaults_on(false));
        assert_eq!(cfg.resolve_locale_for(false), "");
        assert_eq!(cfg.resolve_timezone_for(false), "");
        assert_eq!(cfg.resolve_locale_for(true), "");
        assert_eq!(cfg.resolve_timezone_for(true), "");
        assert_eq!(cfg.sandbox_locale_source(), "unset (inherits the host locale)");
        assert_eq!(
            cfg.sandbox_timezone_source(),
            "unset (inherits the host timezone)"
        );

        // `[sandbox]` (or a CLI override) forces the value on every backend
        cfg.sandbox.locale = Some("zh-CN".into());
        cfg.sandbox.timezone = Some("Asia/Shanghai".into());
        assert_eq!(cfg.resolve_locale_for(false), "zh_CN.UTF-8");
        assert_eq!(cfg.resolve_timezone_for(false), "Asia/Shanghai");
        assert_eq!(cfg.resolve_locale_for(true), "zh_CN.UTF-8");
        assert_eq!(cfg.resolve_timezone_for(true), "Asia/Shanghai");
        assert_eq!(cfg.sandbox_locale_source(), "[sandbox] locale");

        // macOS MicroVM: no host to inherit from -> neutral guest defaults when unset
        cfg.macos.backend = MacOsBackend::Microvm;
        cfg.sandbox.locale = None;
        cfg.sandbox.timezone = None;
        assert!(cfg.uses_neutral_defaults_on(true));
        assert_eq!(cfg.resolve_locale_for(true), DEFAULT_SANDBOX_LOCALE);
        assert_eq!(cfg.resolve_timezone_for(true), DEFAULT_SANDBOX_TIMEZONE);
        // ... and still honours an explicit value
        cfg.sandbox.locale = Some("zh-CN".into());
        assert_eq!(cfg.resolve_locale_for(true), "zh_CN.UTF-8");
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

    #[test]
    fn ui_config_roundtrip_and_validation() {
        let mut cfg = Config::default();
        assert!(!cfg.ui.enabled);
        assert_eq!(cfg.ui.width, 1280);
        assert_eq!(cfg.ui.height, 800);
        assert_eq!(cfg.ui.shm_size_mb, 256);
        assert!(cfg.ui.auto_register_mcp);
        assert!(cfg.ui.validate().is_ok());

        cfg.ui.enabled = true;
        cfg.ui.width = 1440;
        cfg.ui.height = 900;
        cfg.ui.shm_size_mb = 512;
        cfg.ui.window_manager = "fluxbox".to_string();
        cfg.ui.draw_cursor = false;

        let annotated = render_annotated_config(&cfg);
        assert!(annotated.contains("[ui]"));
        let parsed: Config =
            toml::from_str(&annotated).expect("annotated config with [ui] must parse");
        assert!(parsed.ui.enabled);
        assert_eq!(parsed.ui.width, 1440);
        assert_eq!(parsed.ui.height, 900);
        assert_eq!(parsed.ui.shm_size_mb, 512);
        assert_eq!(parsed.ui.window_manager, "fluxbox");
        assert!(!parsed.ui.draw_cursor);

        let mut bad = Config::default();
        bad.ui.width = 100;
        assert!(bad.ui.validate().is_err());

        bad = Config::default();
        bad.ui.height = 9999;
        assert!(bad.ui.validate().is_err());

        bad = Config::default();
        bad.ui.shm_size_mb = 8192;
        assert!(bad.ui.validate().is_err());
    }
}
