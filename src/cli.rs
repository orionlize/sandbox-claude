use crate::config::SidecarEngine;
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

/// Per-session launch options.
///
/// Everything that is a plain `config.toml` setting (network mode, upstream/sidecar, TUN stack,
/// kill-switch, macOS backend, `[claude] shared`, `[sandbox] locale` / `timezone`, ...) is
/// configured in `~/.config/sandbox-claude/config.toml` only and deliberately has no CLI flag.
#[derive(Debug, Clone, Args)]
pub struct RunOpts {
    /// One-off proxy for this session: config path, profile name in ~/.config/sandbox-claude/proxies/, or socks5h:// / http:// URL
    #[arg(long, value_name = "NAME_FILE_OR_URL")]
    pub proxy: Option<String>,

    /// Claude account name to use for this session (e.g. `-a work`)
    #[arg(short = 'a', long = "account", value_name = "NAME")]
    pub account: Option<String>,

    /// Interactively select which Claude account to use before launching
    #[arg(long, conflicts_with = "account")]
    pub pick_account: bool,

    /// Enable in-sandbox virtual desktop (Xvfb) and built-in Computer Use MCP for this session (Linux)
    #[arg(long)]
    pub ui: bool,

    /// Arguments passed directly through to `claude`
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub claude_args: Vec<String>,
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
        /// Set this account as the default account after logging in
        #[arg(long = "default")]
        set_default: bool,
    },

    /// Manage multiple isolated Claude accounts (list, login, switch default, remove)
    #[command(alias = "accounts", alias = "acc")]
    Account {
        #[command(subcommand)]
        action: Option<AccountAction>,
    },

    /// Manage sandbox scopes: shared account pools (`shared:<pool>`) and isolated per-workspace
    /// sandboxes (`isolated:<id>`)
    #[command(alias = "sandboxes", alias = "sb")]
    Sandbox {
        #[command(subcommand)]
        action: Option<SandboxAction>,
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

    /// Reach TCP ports of running sandboxes from the host (Linux TUN): list listeners, forward ports
    #[command(alias = "ports")]
    Port {
        #[command(subcommand)]
        action: PortAction,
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
    },

    /// Check host environment dependencies (bwrap/sandbox-exec, claude binary, upstream health)
    Doctor,

    /// Write default ~/.config/sandbox-claude/config.toml and create ~/.config/sandbox-claude/proxies/
    Init {
        #[arg(long)]
        force: bool,
    },

    /// Internal sandbox entrypoint (starts local TCP->Unix proxy relay / virtual desktop and runs target command)
    #[command(name = "__sandbox-exec", hide = true)]
    InternalSandboxExec {
        #[arg(long)]
        sock: Option<PathBuf>,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        proxy_token: Option<String>,
        /// Start an isolated in-sandbox Xvfb virtual desktop before launching the target
        #[arg(long, default_value_t = false)]
        ui: bool,
        #[arg(long, default_value_t = 1280)]
        ui_width: u16,
        #[arg(long, default_value_t = 800)]
        ui_height: u16,
        #[arg(long, default_value = "auto")]
        ui_wm: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        ui_dbus: bool,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        ui_software_gl: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Internal built-in Computer Use stdio MCP server (runs inside the sandbox against its virtual X11 display)
    #[command(name = "__computer-use-mcp", hide = true)]
    InternalComputerUseMcp {
        /// Overlay a crosshair cursor indicator on captured screenshots
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        draw_cursor: bool,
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
        /// Unix socket serving host -> sandbox port forwards from inside this netns
        #[arg(long)]
        forward_sock: Option<PathBuf>,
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
        /// Unix socket serving host -> sandbox port forwards from inside this netns
        #[arg(long)]
        forward_sock: Option<PathBuf>,
    },

    /// Internal shared egress network daemon (one Gate + one Sidecar + one Watchdog + one shared TUN)
    #[command(name = "__net-daemon", hide = true)]
    InternalNetDaemon,

    /// Internal Linux TUN connectivity probe (joins shared tun0 netns via setns and verifies TUN reachability)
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
        /// Only verify local tun0 + Fake-DNS responsiveness without dialing the remote TLS endpoint
        #[arg(long, default_value_t = false)]
        local_only: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SandboxAction {
    /// List every sandbox scope with disk usage, virtual identity, workspace and live sessions
    #[command(alias = "ls")]
    List {
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Show everything known about one sandbox scope
    #[command(alias = "show")]
    Info {
        /// `shared:<pool>` / `isolated:<id>`, a bare pool/sandbox name, or a workspace path
        scope: String,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Delete a sandbox scope (refuses while a session is using it unless --force). The Claude
    /// account is never deleted: a `shared:<account>` pool keeps its login, settings and history,
    /// an isolated sandbox's login is saved as an account first (`sc account rm` deletes accounts)
    #[command(alias = "remove", alias = "delete")]
    Rm {
        /// `shared:<pool>` / `isolated:<id>`, a bare pool/sandbox name, or a workspace path
        scope: String,
        /// Delete even when sessions are running
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum PortAction {
    /// List TCP ports listening inside every running sandbox network namespace
    #[command(alias = "list")]
    Ls,
    /// Forward host ports into a sandbox until Ctrl-C (`3000` or `8080:3000` = host:sandbox)
    #[command(alias = "fwd")]
    Forward {
        /// `PORT` or `HOST_PORT:SANDBOX_PORT`
        #[arg(required = true, value_name = "PORT[:SANDBOX_PORT]")]
        ports: Vec<String>,
        /// Host address to listen on (defaults to `[network.port_forward] bind`, normally 127.0.0.1)
        #[arg(long)]
        bind: Option<String>,
        /// Target a standalone (`shared_egress = false`) session by its `sc` PID instead of the
        /// shared egress namespace
        #[arg(long, value_name = "PID")]
        session: Option<u32>,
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
            "--engine",
            "sing-box",
        ])
        .unwrap();
        assert_eq!(c1.config, Some(PathBuf::from("/tmp/test.toml")));
        assert!(matches!(
            c1.command,
            Some(Command::Use {
                target: Some(_),
                engine: Some(SidecarEngineArg::SingBox),
                bin: None,
            })
        ));

        // 2. Claude `-p` flag passes straight through without colliding
        let c2 = Cli::try_parse_from(["sc", "-p", "explain this repo"]).unwrap();
        assert!(c2.command.is_none());
        assert_eq!(c2.run_opts.claude_args, vec!["-p", "explain this repo"]);

        // 3. One-off --proxy + claude flags
        let c3 = Cli::try_parse_from(["sc", "--proxy", "mihomo", "--dangerously-skip-permissions"])
            .unwrap();
        assert!(c3.command.is_none());
        assert_eq!(c3.run_opts.proxy.as_deref(), Some("mihomo"));
        assert_eq!(
            c3.run_opts.claude_args,
            vec!["--dangerously-skip-permissions"]
        );

        // 4. `logs` follows by default; `--no-follow` prints and exits
        let c4 = Cli::try_parse_from(["sc", "logs"]).unwrap();
        assert!(matches!(
            c4.command,
            Some(Command::Logs {
                blocked: false,
                killswitch: false,
                lines: 50,
                no_follow: false,
            })
        ));

        let c5 =
            Cli::try_parse_from(["sc", "logs", "--no-follow", "-n", "10", "--blocked"]).unwrap();
        assert!(matches!(
            c5.command,
            Some(Command::Logs {
                blocked: true,
                killswitch: false,
                lines: 10,
                no_follow: true,
            })
        ));

        let c6 = Cli::try_parse_from(["sc", "logs", "--killswitch"]).unwrap();
        assert!(matches!(
            c6.command,
            Some(Command::Logs {
                blocked: false,
                killswitch: true,
                lines: 50,
                no_follow: false,
            })
        ));

        // 5. Account selection
        let c7 = Cli::try_parse_from(["sc", "-a", "work", "-p", "hello"]).unwrap();
        assert!(c7.command.is_none());
        assert_eq!(c7.run_opts.account.as_deref(), Some("work"));
        assert_eq!(c7.run_opts.claude_args, vec!["-p", "hello"]);

        // Interactive account picker flag (and it conflicts with `-a`)
        let c9 = Cli::try_parse_from(["sc", "--pick-account"]).unwrap();
        assert!(c9.run_opts.pick_account);
        assert!(Cli::try_parse_from(["sc", "-a", "work", "--pick-account"]).is_err());

        // `sc shell` takes the same per-session options
        let c10 = Cli::try_parse_from(["sc", "shell", "-a", "work"]).unwrap();
        assert!(matches!(
            c10.command,
            Some(Command::Shell { ref opts }) if opts.account.as_deref() == Some("work")
        ));

        // `sc login work --default`
        let c11 = Cli::try_parse_from(["sc", "login", "work", "--default"]).unwrap();
        assert!(matches!(
            c11.command,
            Some(Command::Login {
                account: Some(ref name),
                set_default: true,
            }) if name == "work"
        ));

        // `sc account use work` and alias `sc accounts`
        let c12 = Cli::try_parse_from(["sc", "account", "use", "work"]).unwrap();
        assert!(matches!(
            c12.command,
            Some(Command::Account {
                action: Some(AccountAction::Use { ref name })
            }) if name == "work"
        ));
        let c13 = Cli::try_parse_from(["sc", "accounts"]).unwrap();
        assert!(matches!(
            c13.command,
            Some(Command::Account { action: None })
        ));

        let c14 = Cli::try_parse_from(["sc", "account", "mv", "alice-company", "work"]).unwrap();
        assert!(matches!(
            c14.command,
            Some(Command::Account {
                action: Some(AccountAction::Rename {
                    ref old_name,
                    ref new_name,
                })
            }) if old_name == "alice-company" && new_name == "work"
        ));

        let c15 = Cli::try_parse_from(["sc", "account", "identity", "work", "--rotate"]).unwrap();
        assert!(matches!(
            c15.command,
            Some(Command::Account {
                action: Some(AccountAction::Identity {
                    name: Some(ref n),
                    rotate: true,
                })
            }) if n == "work"
        ));
    }

    /// Options that only duplicate a `config.toml` setting were removed from the CLI: they must
    /// no longer be parsed into any sandbox-claude field.
    #[test]
    fn config_only_options_are_no_longer_cli_flags() {
        // On the launch path unknown flags are forwarded verbatim to `claude` (passthrough), so
        // they must never land in a sandbox-claude option.
        for args in [
            vec!["sc", "--tun"],
            vec!["sc", "--no-tun"],
            vec!["sc", "--net", "dev"],
            vec!["sc", "--upstream", "socks5h://127.0.0.1:10808"],
            vec!["sc", "--bind-interface", "wg0"],
            vec!["sc", "--sidecar-engine", "xray"],
            vec!["sc", "--sidecar-config", "/tmp/x.json"],
            vec!["sc", "--sidecar-bin", "/usr/bin/sing-box"],
            vec!["sc", "--no-shared-claude"],
            vec!["sc", "--shared-claude"],
            vec!["sc", "--no-killswitch"],
            vec!["sc", "--macos-backend", "microvm"],
            vec!["sc", "--locale", "zh-CN"],
            vec!["sc", "--lang", "en"],
            vec!["sc", "--timezone", "UTC"],
            vec!["sc", "--tz", "UTC"],
            vec!["sc", "--sandbox", "abc"],
            vec!["sc", "--workspace", "/tmp"],
            vec!["sc", "--claude-pool", "work"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
            assert!(
                cli.command.is_none(),
                "{args:?} must not select a subcommand"
            );
            assert_eq!(cli.run_opts.proxy, None, "{args:?}");
            assert_eq!(cli.run_opts.account, None, "{args:?}");
            assert!(!cli.run_opts.pick_account, "{args:?}");
            assert_eq!(
                cli.run_opts.claude_args,
                args[1..].to_vec(),
                "{args:?} must be forwarded to claude untouched"
            );
        }

        // Subcommands have no passthrough, so the removed flags are hard errors there.
        for args in [
            vec!["sc", "use", "sing-box", "--tun"],
            vec!["sc", "use", "sing-box", "--no-tun"],
            vec!["sc", "login", "work", "--proxy", "mihomo"],
            vec!["sc", "login", "work", "--locale", "zh-CN"],
            vec!["sc", "login", "work", "-a", "other"],
            vec!["sc", "logs", "-f"],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_err(),
                "{args:?} must be rejected"
            );
        }
    }
}
