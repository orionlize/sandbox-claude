use crate::config::{NetworkMode, SidecarEngine};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "sandbox-claude",
    version,
    about = "Lightweight Linux/macOS sandbox & independent network proxy/TUN wrapper for Claude Code (alias: sc)",
    subcommand_precedence_over_arg = true
)]
pub struct Cli {
    /// Path to config.toml (defaults to ~/.config/sandbox-claude/config.toml)
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    #[command(flatten)]
    pub run_opts: RunOpts,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Args)]
pub struct RunOpts {
    /// Override network mode: strict | dev | open
    #[arg(long, value_enum)]
    pub net: Option<NetModeArg>,

    /// Smart proxy shortcut: config path, profile name in ~/.config/sandbox-claude/proxies/, or socks5h:// / http:// URL
    #[arg(long, value_name = "NAME_FILE_OR_URL")]
    pub proxy: Option<String>,

    /// Override dedicated upstream proxy (e.g. socks5h://127.0.0.1:10808 or http://...)
    #[arg(long)]
    pub upstream: Option<String>,

    /// Override dedicated outbound network interface (e.g. wg0, utun4)
    #[arg(long)]
    pub bind_interface: Option<String>,

    /// Enable rootless in-sandbox dedicated `tun0` virtual NIC + Fake-DNS (Linux)
    #[arg(long, conflicts_with = "no_tun")]
    pub tun: bool,

    /// Force L7 dual-protocol proxy stack instead of `tun0` for this session
    #[arg(long, conflicts_with = "tun")]
    pub no_tun: bool,

    /// Launch an isolated sandbox-dedicated proxy core sidecar (sing-box | mihomo | clash | xray)
    #[arg(long, value_enum)]
    pub sidecar_engine: Option<SidecarEngineArg>,

    /// Path to sandbox-dedicated sidecar proxy config file (implies sidecar enabled)
    #[arg(long)]
    pub sidecar_config: Option<PathBuf>,

    /// Optional explicit binary path for the sidecar proxy core
    #[arg(long)]
    pub sidecar_bin: Option<PathBuf>,

    /// Share isolated .claude across sandbox-claude sandboxes (always isolated from host ~/.claude)
    #[arg(long, conflicts_with = "no_shared_claude")]
    pub shared_claude: bool,

    /// Do not share .claude with other sandboxes; use a dedicated per-sandbox .claude directory
    #[arg(long, alias = "isolated-claude", conflicts_with = "shared_claude")]
    pub no_shared_claude: bool,

    /// Claude account name to use for this session (e.g. `-a work`; alias: `--claude-pool`)
    #[arg(
        short = 'a',
        long = "account",
        alias = "claude-pool",
        value_name = "NAME",
        conflicts_with = "no_shared_claude"
    )]
    pub account: Option<String>,

    /// Interactively select which Claude account to use before launching
    #[arg(long, conflicts_with_all = ["account", "no_shared_claude"])]
    pub pick_account: bool,

    /// Explicit sandbox ID (used when --no-shared-claude is active)
    #[arg(long)]
    pub sandbox: Option<String>,

    /// Disable emergency host-network kill-switch for this session
    #[arg(long)]
    pub no_killswitch: bool,

    /// Workspace directory to mount read-write (defaults to current working directory)
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Arguments passed directly through to `claude`
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub claude_args: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum NetModeArg {
    Strict,
    Dev,
    Open,
}

impl From<NetModeArg> for NetworkMode {
    fn from(v: NetModeArg) -> Self {
        match v {
            NetModeArg::Strict => NetworkMode::Strict,
            NetModeArg::Dev => NetworkMode::Dev,
            NetModeArg::Open => NetworkMode::Open,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SidecarEngineArg {
    SingBox,
    Mihomo,
    Clash,
    Xray,
}

impl From<SidecarEngineArg> for SidecarEngine {
    fn from(v: SidecarEngineArg) -> Self {
        match v {
            SidecarEngineArg::SingBox => SidecarEngine::SingBox,
            SidecarEngineArg::Mihomo => SidecarEngine::Mihomo,
            SidecarEngineArg::Clash => SidecarEngine::Clash,
            SidecarEngineArg::Xray => SidecarEngine::Xray,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Save default sandbox proxy/TUN setup into ~/.config/sandbox-claude/ (imports proxy file into proxies/); then just run `sc`
    Use {
        /// Profile name in ~/.config/sandbox-claude/proxies/, config file path (sing-box/mihomo/xray), proxy URL, or `off`
        target: Option<String>,
        /// Enable Linux rootless in-sandbox `tun0` virtual NIC as default
        #[arg(long, conflicts_with = "no_tun")]
        tun: bool,
        /// Use L7 dual-protocol proxy stack as default
        #[arg(long, conflicts_with = "tun")]
        no_tun: bool,
        /// Optional explicit engine override (normally auto-detected from config file)
        #[arg(long, value_enum)]
        engine: Option<SidecarEngineArg>,
        /// Optional explicit binary path for the sidecar proxy core
        #[arg(long)]
        bin: Option<PathBuf>,
    },

    /// Install `sandbox-claude` and short alias `sc` into ~/.local/bin so you can launch with just `sc`
    Install {
        /// Target bin directory (defaults to ~/.local/bin)
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Authenticate a Claude Code account via OAuth inside an isolated .claude directory
    Login {
        /// Account name to log into (e.g. `sc login work`; defaults to current default account)
        #[arg(value_name = "ACCOUNT")]
        account: Option<String>,
        /// Account name flag (alternative to positional ACCOUNT; alias: --claude-pool)
        #[arg(
            short = 'a',
            long = "account",
            alias = "claude-pool",
            value_name = "NAME",
            conflicts_with_all = ["account", "no_shared_claude"]
        )]
        account_flag: Option<String>,
        /// Set this account as the default account after logging in
        #[arg(long = "default", conflicts_with = "no_shared_claude")]
        set_default: bool,
        #[arg(long, conflicts_with = "no_shared_claude")]
        shared_claude: bool,
        #[arg(long, alias = "isolated-claude", conflicts_with = "shared_claude")]
        no_shared_claude: bool,
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(long, value_name = "FILE_OR_URL")]
        proxy: Option<String>,
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long)]
        bind_interface: Option<String>,
        #[arg(long, conflicts_with = "no_tun")]
        tun: bool,
        #[arg(long, conflicts_with = "tun")]
        no_tun: bool,
        #[arg(long, value_enum)]
        sidecar_engine: Option<SidecarEngineArg>,
        #[arg(long)]
        sidecar_config: Option<PathBuf>,
        #[arg(long)]
        sidecar_bin: Option<PathBuf>,
        /// Allow host localhost browser callback during login (otherwise uses native code-paste flow)
        #[arg(long)]
        browser_callback: bool,
    },

    /// Manage multiple isolated Claude accounts (list, login, switch default, remove)
    #[command(alias = "accounts", alias = "acc")]
    Account {
        #[command(subcommand)]
        action: Option<AccountAction>,
    },

    /// Open an interactive shell inside the exact same sandbox environment
    Shell {
        #[command(flatten)]
        opts: RunOpts,
    },

    /// Inspect or control the independent network & emergency kill-switch of running sandboxes
    Net {
        #[command(subcommand)]
        action: NetAction,
    },

    /// Stream egress proxy and kill-switch audit logs in real time
    Logs {
        /// Show only blocked requests
        #[arg(long)]
        blocked: bool,
        /// Show kill-switch / host fluctuation events
        #[arg(long)]
        killswitch: bool,
        /// Number of recent lines to display before following new logs
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Print recent matching lines and exit without following new logs
        #[arg(long)]
        no_follow: bool,
        /// Follow log output in real time (enabled by default)
        #[arg(short = 'f', long, conflicts_with = "no_follow")]
        follow: bool,
    },

    /// Check host environment dependencies (bwrap/sandbox-exec, claude binary, upstream health)
    Doctor,

    /// Write default ~/.config/sandbox-claude/config.toml and create ~/.config/sandbox-claude/proxies/
    Init {
        #[arg(long)]
        force: bool,
    },

    /// Internal sandbox entrypoint (starts local TCP->Unix proxy relay and runs target command)
    #[command(name = "__sandbox-exec", hide = true)]
    InternalSandboxExec {
        #[arg(long)]
        sock: Option<PathBuf>,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        proxy_token: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Internal Linux rootless TUN netns entrypoint (creates tun0 + Fake-DNS and launches bwrap)
    #[command(name = "__tun-exec", hide = true)]
    InternalTunExec {
        #[arg(long)]
        gate_sock: PathBuf,
        #[arg(long)]
        tun_name: String,
        #[arg(long)]
        tun_addr: String,
        #[arg(long)]
        tun_gw: String,
        #[arg(long)]
        tun_prefix: u8,
        #[arg(long)]
        tun_mtu: u16,
        #[arg(long)]
        fake_ip_cidr: String,
        #[arg(long)]
        real_uid: u32,
        #[arg(long)]
        real_gid: u32,
        #[arg(long)]
        bwrap_args_file: PathBuf,
    },

    /// Internal Linux persistent shared TUN holder (owns the single shared `tun0` netns for all sandboxes)
    #[command(name = "__tun-holder", hide = true)]
    InternalTunHolder {
        #[arg(long)]
        gate_sock: PathBuf,
        #[arg(long)]
        tun_name: String,
        #[arg(long)]
        tun_addr: String,
        #[arg(long)]
        tun_prefix: u8,
        #[arg(long)]
        tun_mtu: u16,
        #[arg(long)]
        fake_ip_cidr: String,
        #[arg(long)]
        real_uid: u32,
        #[arg(long)]
        real_gid: u32,
        #[arg(long)]
        ready_file: PathBuf,
    },

    /// Internal shared egress network daemon (one Gate + one Sidecar + one Watchdog + one shared TUN)
    #[command(name = "__net-daemon", hide = true)]
    InternalNetDaemon,

    /// Internal Linux TUN connectivity probe (joins shared tun0 netns via setns and verifies TLS to claude.ai)
    #[command(name = "__tun-probe", hide = true)]
    InternalTunProbe {
        #[arg(long)]
        holder_pid: u32,
        #[arg(long)]
        tun_gw: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        timeout_sec: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetAction {
    /// Show status of the shared egress daemon and any standalone sessions
    Status,
    /// Start the shared egress daemon in the background (also auto-started by `sc`)
    Up,
    /// Stop the shared egress daemon (closes shared TUN / sidecar)
    #[command(alias = "stop")]
    Down,
    /// Hot-reload proxy/sidecar/allowlist config (hot-restarts Sidecar WITHOUT touching shared `tun0`!)
    Reload,
    /// Restart the shared egress daemon completely (recreates `tun0`; close running sandboxes first)
    Restart,
    /// Emergency cut: immediately disconnect sandbox network (Claude Code stays running)
    Cut {
        /// Optional target PID (defaults to shared daemon + all active sessions)
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value = "manual emergency cut")]
        reason: String,
    },
    /// Re-verify independent upstream health and resume sandbox networking
    Resume {
        /// Optional target PID (defaults to shared daemon + all active sessions)
        #[arg(long)]
        pid: Option<u32>,
        /// Skip upstream re-verification check when resuming
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum AccountAction {
    /// List all isolated Claude accounts and their login status
    #[command(alias = "ls")]
    List,
    /// Switch the default Claude account stored in config.toml
    #[command(alias = "switch", alias = "default")]
    Use {
        /// Account name to set as default
        name: String,
    },
    /// Show the currently configured default Claude account
    Current,
    /// Log into a new or existing Claude account via OAuth
    #[command(alias = "add")]
    Login {
        /// Account name (e.g. `work`, `personal`; defaults to current default account)
        name: Option<String>,
        /// Set this account as the default account after logging in
        #[arg(long = "default")]
        set_default: bool,
        /// Allow host localhost browser callback during login
        #[arg(long)]
        browser_callback: bool,
    },
    /// Rename an isolated Claude account (updates default account if renamed)
    #[command(alias = "mv")]
    Rename {
        /// Existing account name
        old_name: String,
        /// New account name
        new_name: String,
    },
    /// Delete an isolated Claude account directory and its saved credentials
    #[command(alias = "rm", alias = "delete")]
    Remove {
        /// Account name to remove
        name: String,
        /// Allow removing the currently configured default account
        #[arg(long)]
        force: bool,
    },
    /// Show or rotate the persistent Linux virtual device identity for an account
    #[command(alias = "id", alias = "device")]
    Identity {
        /// Account name (defaults to the current default account)
        name: Option<String>,
        /// Generate and save a brand-new virtual device identity (hostname, machine-id, boot_id, hardware specs)
        #[arg(long)]
        rotate: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_subcommands_and_passthrough_flags_cleanly() {
        // 1. Subcommand with global --config before it
        let c1 = Cli::try_parse_from([
            "sc",
            "--config",
            "/tmp/test.toml",
            "use",
            "/tmp/sb.json",
            "--tun",
        ])
        .unwrap();
        assert_eq!(c1.config, Some(PathBuf::from("/tmp/test.toml")));
        assert!(matches!(
            c1.command,
            Some(Command::Use {
                target: Some(_),
                tun: true,
                ..
            })
        ));

        // 2. Claude `-p` flag passes straight through without colliding
        let c2 = Cli::try_parse_from(["sc", "-p", "explain this repo"]).unwrap();
        assert!(c2.command.is_none());
        assert_eq!(c2.run_opts.claude_args, vec!["-p", "explain this repo"]);

        // 3. One-off --proxy + claude flags
        let c3 = Cli::try_parse_from([
            "sc",
            "--proxy",
            "mihomo",
            "--tun",
            "--dangerously-skip-permissions",
        ])
        .unwrap();
        assert!(c3.command.is_none());
        assert_eq!(c3.run_opts.proxy.as_deref(), Some("mihomo"));
        assert!(c3.run_opts.tun);
        assert_eq!(
            c3.run_opts.claude_args,
            vec!["--dangerously-skip-permissions"]
        );

        // 4. `logs` defaults to follow mode; supports `-f` and `--no-follow`
        let c4 = Cli::try_parse_from(["sc", "logs"]).unwrap();
        assert!(matches!(
            c4.command,
            Some(Command::Logs {
                blocked: false,
                killswitch: false,
                lines: 50,
                no_follow: false,
                follow: false,
            })
        ));

        let c5 = Cli::try_parse_from(["sc", "logs", "--no-follow", "-n", "10", "--blocked"])
            .unwrap();
        assert!(matches!(
            c5.command,
            Some(Command::Logs {
                blocked: true,
                killswitch: false,
                lines: 10,
                no_follow: true,
                follow: false,
            })
        ));

        let c6 = Cli::try_parse_from(["sc", "logs", "-f", "--killswitch"]).unwrap();
        assert!(matches!(
            c6.command,
            Some(Command::Logs {
                blocked: false,
                killswitch: true,
                lines: 50,
                no_follow: false,
                follow: true,
            })
        ));

        // 5. Multi-account flags & subcommands
        let c7 = Cli::try_parse_from(["sc", "-a", "work", "-p", "hello"]).unwrap();
        assert!(c7.command.is_none());
        assert_eq!(c7.run_opts.account.as_deref(), Some("work"));
        assert_eq!(c7.run_opts.claude_args, vec!["-p", "hello"]);

        // Legacy `--claude-pool` alias still works
        let c8 = Cli::try_parse_from(["sc", "--claude-pool", "personal"]).unwrap();
        assert_eq!(c8.run_opts.account.as_deref(), Some("personal"));

        // Interactive account picker flag
        let c9 = Cli::try_parse_from(["sc", "--pick-account"]).unwrap();
        assert!(c9.run_opts.pick_account);

        // `sc login work --default`
        let c10 = Cli::try_parse_from(["sc", "login", "work", "--default"]).unwrap();
        assert!(matches!(
            c10.command,
            Some(Command::Login {
                account: Some(ref name),
                set_default: true,
                ..
            }) if name == "work"
        ));

        // `sc account use work` and alias `sc accounts`
        let c11 = Cli::try_parse_from(["sc", "account", "use", "work"]).unwrap();
        assert!(matches!(
            c11.command,
            Some(Command::Account {
                action: Some(AccountAction::Use { ref name })
            }) if name == "work"
        ));
        let c12 = Cli::try_parse_from(["sc", "accounts"]).unwrap();
        assert!(matches!(c12.command, Some(Command::Account { action: None })));

        let c13 = Cli::try_parse_from(["sc", "account", "mv", "alice-company", "work"]).unwrap();
        assert!(matches!(
            c13.command,
            Some(Command::Account {
                action: Some(AccountAction::Rename {
                    ref old_name,
                    ref new_name
                })
            }) if old_name == "alice-company" && new_name == "work"
        ));

        let c14 = Cli::try_parse_from(["sc", "account", "identity", "work", "--rotate"]).unwrap();
        assert!(matches!(
            c14.command,
            Some(Command::Account {
                action: Some(AccountAction::Identity {
                    name: Some(ref n),
                    rotate: true,
                })
            }) if n == "work"
        ));
    }
}
