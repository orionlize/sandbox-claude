mod account;
mod claude_bin;
mod cli;
mod computer_use;
mod config;
mod control;
mod daemon;
mod device_identity;
mod guest_home_migration;
mod killswitch;
mod paths;
mod port_forward;
mod probe;
mod proxy;
mod relay;
mod sandbox;
mod sandbox_registry;
mod sidecar;
mod tun_net;
mod ui_desktop;
mod upstream;
mod watchdog;

use anyhow::{Context, Result};
use clap::Parser;
use claude_bin::{resolve_claude_binary, which_in_path};
use cli::{AccountAction, Cli, Command, NetAction, RunOpts, SandboxAction};
use config::{
    AccountPromptMode, Config, MacOsBackend, MacOsMicroVmEngine, SandboxNetStack, SidecarEngine,
    TunPreflightMode, load_config, proxies_dir, save_config, write_default_config,
};
use control::{
    ControlRequest, SessionMeta, count_active_shared_clients, list_active_session_sockets,
    send_control_request, start_control_server,
};
use daemon::{
    SharedClientGuard, daemon_ctl_socket, ensure_shared_daemon, ensure_shared_daemon_with_status,
    query_live_daemon_endpoint, run_net_daemon_forever, stop_shared_daemon,
};
use killswitch::{GateNetState, KillSwitch};
use paths::{GatePaths, data_root};
use proxy::{ProxyPolicy, SharedPolicy, start_tcp_proxy, start_unix_proxy};
use rand::Rng;
use sandbox::{SandboxSpec, SandboxTarget, run_sandbox};
use sidecar::{
    detect_sidecar_engine, discover_installed_engines, import_proxy_config_to_config_dir,
    list_stored_proxy_configs, resolve_proxy_config_file, resolve_sidecar_binary, start_sidecar,
};
use std::path::PathBuf;
use std::sync::Arc;
use upstream::{SharedDialer, UpstreamDialer, base64_encode};
use watchdog::start_watchdog;

fn main() {
    let cli = Cli::parse();

    // Fast path for built-in Computer Use stdio MCP server (pure sync X11 + stdio JSON-RPC;
    // runs inside the Linux sandbox without needing a Tokio multi-thread runtime).
    if let Some(Command::InternalComputerUseMcp { draw_cursor }) = cli.command {
        match computer_use::run_computer_use_mcp(draw_cursor) {
            Ok(code) => std::process::exit(code),
            Err(e) => {
                eprintln!("sandbox-claude computer-use-mcp error: {:#}", e);
                std::process::exit(1);
            }
        }
    }

    // Critical Linux fast paths: `__tun-exec` and `__tun-holder` MUST call
    // `unshare(CLONE_NEWUSER | CLONE_NEWNET)` while strictly SINGLE-THREADED
    // (before Tokio spawns worker threads).
    if let Some(Command::InternalTunProbe {
        holder_pid,
        tun_gw,
        host,
        port,
        timeout_sec,
        local_only,
    }) = cli.command
    {
        #[cfg(target_os = "linux")]
        {
            let res: Result<()> = (|| {
                probe::enter_shared_tun_ns_for_probe(holder_pid)?;
                if local_only {
                    return probe::run_in_tun_netns_local_probe(&tun_gw, &host, timeout_sec);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context("failed to build Tokio runtime for TUN probe")?;
                rt.block_on(probe::run_in_tun_netns_probe(&tun_gw, &host, port, timeout_sec))
            })();
            match res {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    eprintln!("{:#}", e);
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (holder_pid, tun_gw, host, port, timeout_sec, local_only);
            eprintln!("__tun-probe is only supported on Linux");
            std::process::exit(1);
        }
    }

    if let Some(Command::InternalTunHolder {
        gate_sock,
        tun_name,
        tun_addr,
        tun_prefix,
        tun_mtu,
        fake_ip_cidr,
        real_uid,
        real_gid,
        ready_file,
        forward_sock,
    }) = cli.command
    {
        #[cfg(target_os = "linux")]
        {
            let res: Result<i32> = (|| {
                let ip: std::net::Ipv4Addr = tun_addr
                    .parse()
                    .with_context(|| format!("invalid --tun-addr {}", tun_addr))?;
                // Bind port-forward socket BEFORE entering the sandbox netns so it lives in the
                // host netns and never leaks host paths or `sandbox-claude` into `/proc/net/unix`.
                let forward_listener = match forward_sock {
                    Some(p) => Some((p.clone(), port_forward::bind_host_forward_listener(&p)?)),
                    None => None,
                };
                let setup = tun_net::enter_rootless_tun_netns(
                    real_uid, real_gid, &tun_name, ip, tun_prefix, tun_mtu,
                )?;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .context("failed to build Tokio runtime inside shared TUN holder")?;
                rt.block_on(tun_net::run_tun_holder_forever(
                    setup,
                    &gate_sock,
                    &fake_ip_cidr,
                    &ready_file,
                    forward_listener,
                ))
            })();
            match res {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("sandbox-claude tun-holder error: {:#}", e);
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                gate_sock,
                tun_name,
                tun_addr,
                tun_prefix,
                tun_mtu,
                fake_ip_cidr,
                real_uid,
                real_gid,
                ready_file,
                forward_sock,
            );
            eprintln!("sandbox-claude tun-holder error: only supported on Linux");
            std::process::exit(1);
        }
    }

    if let Some(Command::InternalTunExec {
        gate_sock,
        tun_name,
        tun_addr,
        tun_gw: _,
        tun_prefix,
        tun_mtu,
        fake_ip_cidr,
        real_uid,
        real_gid,
        bwrap_args_file,
        forward_sock,
    }) = cli.command
    {
        #[cfg(target_os = "linux")]
        {
            let res: Result<i32> = (|| {
                let ip: std::net::Ipv4Addr = tun_addr
                    .parse()
                    .with_context(|| format!("invalid --tun-addr {}", tun_addr))?;
                // Bind port-forward socket BEFORE entering the sandbox netns so it stays invisible
                // in `/proc/net/unix` inside the sandbox.
                let forward_listener = match forward_sock {
                    Some(p) => Some((p.clone(), port_forward::bind_host_forward_listener(&p)?)),
                    None => None,
                };
                let setup = tun_net::enter_rootless_tun_netns(
                    real_uid, real_gid, &tun_name, ip, tun_prefix, tun_mtu,
                )?;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .context("failed to build Tokio runtime inside TUN netns")?;
                rt.block_on(tun_net::run_tun_bridge_and_bwrap(
                    setup,
                    &gate_sock,
                    &fake_ip_cidr,
                    &bwrap_args_file,
                    forward_listener,
                ))
            })();
            match res {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("sandbox-claude tun error: {:#}", e);
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                gate_sock,
                tun_name,
                tun_addr,
                tun_prefix,
                tun_mtu,
                fake_ip_cidr,
                real_uid,
                real_gid,
                bwrap_args_file,
                forward_sock,
            );
            eprintln!("sandbox-claude tun error: rootless tun0 netns is only supported on Linux");
            std::process::exit(1);
        }
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sandbox-claude error: failed to start async runtime: {}", e);
            std::process::exit(1);
        }
    };

    match rt.block_on(real_main(cli)) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("sandbox-claude error: {:#}", e);
            std::process::exit(1);
        }
    }
}

async fn real_main(cli: Cli) -> Result<i32> {

    // Fast path for internal sandbox relay / virtual desktop entrypoint (runs inside Linux bwrap)
    if let Some(Command::InternalSandboxExec {
        sock,
        target,
        proxy_token,
        ui,
        ui_width,
        ui_height,
        ui_wm,
        ui_dbus,
        ui_software_gl,
        args,
    }) = cli.command
    {
        let ui_opts = if ui {
            Some(ui_desktop::UiDesktopOptions {
                width: ui_width,
                height: ui_height,
                window_manager: ui_wm,
                dbus: ui_dbus,
                software_gl: ui_software_gl,
            })
        } else {
            None
        };
        return relay::run_internal_sandbox_exec(
            sock.as_deref(),
            &target,
            proxy_token.as_deref(),
            ui_opts,
            &args,
        )
        .await;
    }

    let (mut cfg, cfg_path) = load_config(cli.config.as_deref())?;

    match cli.command {
        Some(Command::Use {
            target,
            engine,
            bin,
        }) => run_use_command(&mut cfg, &cfg_path, target, engine.map(Into::into), bin).await,
        Some(Command::Install { dir }) => run_install_command(dir),
        Some(Command::Init { force }) => {
            let written_examples = write_default_config(&cfg_path, force)?;
            println!("Wrote annotated config to {}", cfg_path.display());
            if let Some(parent) = cfg_path.parent() {
                let pdir = parent.join("proxies");
                println!("Proxy configs dir:        {}", pdir.display());
                if !written_examples.is_empty() {
                    println!("Example templates written:");
                    for ex in &written_examples {
                        println!("  - {}", ex.display());
                    }
                }
                println!(
                    "\nNext: copy & fill an example (e.g. `cp {p}/sing-box.example.json {p}/sing-box.json`) then run `sc use sing-box`.",
                    p = pdir.display()
                );
            }
            Ok(0)
        }
        Some(Command::Doctor) => run_doctor(&cfg, &cfg_path).await,
        Some(Command::Logs {
            blocked,
            killswitch,
            lines,
            no_follow,
        }) => run_logs(blocked, killswitch, lines, !no_follow).await,
        Some(Command::Net { action }) => run_net_command(&cfg, &cfg_path, action).await,
        Some(Command::Port { action }) => run_port_command(&cfg, action).await,
        Some(Command::InternalNetDaemon) => {
            let workspace = resolve_workspace().unwrap_or_else(|_| PathBuf::from("/"));
            let paths = GatePaths::resolve(cfg.claude.shared, &cfg.claude.pool, None, &workspace)?;
            // Only create daemon runtime/log dirs — NEVER call `paths.ensure_layout` here,
            // because the shared daemon does not own any account/sandbox home and creating
            // `pools/default` or `sandboxes/<cwd>` would spawn phantom accounts/sandboxes.
            std::fs::create_dir_all(&paths.data_root)?;
            std::fs::create_dir_all(&paths.run_dir)?;
            std::fs::create_dir_all(&paths.logs_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&paths.data_root, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::set_permissions(&paths.run_dir, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::set_permissions(&paths.logs_dir, std::fs::Permissions::from_mode(0o700));
            }
            run_net_daemon_forever(cfg, cfg_path, paths).await
        }
        Some(Command::Login {
            account,
            set_default,
        }) => {
            let opts = RunOpts {
                proxy: None,
                account,
                pick_account: false,
                ui: false,
                claude_args: vec!["auth".into(), "login".into()],
            };
            run_login_command(cfg, &cfg_path, opts, set_default).await
        }
        Some(Command::Account { action }) => run_account_command(cfg, &cfg_path, action).await,
        Some(Command::Sandbox { action }) => run_sandbox_command(&cfg, action).await,
        Some(Command::Shell { opts }) => {
            let has_net_override = has_session_net_override(&opts);
            let default_account = cfg.claude.pool.clone();
            apply_run_overrides(&mut cfg, &cfg_path, &opts)?;
            cfg.network.validate_tun_configured()?;
            if !resolve_startup_account(&mut cfg, &opts, &default_account, true)? {
                return Ok(0);
            }
            let workspace = resolve_workspace()?;
            warn_on_risky_workspace(&workspace);
            let paths = resolve_gate_paths(&cfg, &workspace)?;
            paths.ensure_layout(cfg.claude.disable_nested_sandbox)?;

            let active_account = cfg.claude.pool.clone();
            let shared_mode = cfg.claude.shared;
            let disable_nested = cfg.claude.disable_nested_sandbox;
            let auth_before = if shared_mode {
                data_root()
                    .ok()
                    .map(|r| account::capture_auth_snapshot(&r, &active_account, &default_account))
            } else {
                None
            };

            let code = run_sandboxed_session(
                cfg,
                &cfg_path,
                paths,
                workspace,
                SandboxTarget::Shell {
                    args: opts.claude_args,
                },
                has_net_override,
            )
            .await?;

            if let Some(before) = auth_before {
                reconcile_and_report_post_session_auth(
                    &active_account,
                    &default_account,
                    &before,
                    disable_nested,
                );
            }
            Ok(code)
        }
        Some(Command::InternalSandboxExec { .. })
        | Some(Command::InternalComputerUseMcp { .. })
        | Some(Command::InternalTunExec { .. })
        | Some(Command::InternalTunHolder { .. })
        | Some(Command::InternalTunProbe { .. }) => {
            unreachable!()
        }
        None => {
            let opts = cli.run_opts;
            let has_net_override = has_session_net_override(&opts);
            let default_account = cfg.claude.pool.clone();
            apply_run_overrides(&mut cfg, &cfg_path, &opts)?;
            // Validate egress and claude binary before creating pool/sandbox directories so a
            // failed launch never leaves empty scopes behind.
            cfg.network.validate_tun_configured()?;
            let resolved = resolve_claude_for_session(&cfg)?;
            if !resolve_startup_account(&mut cfg, &opts, &default_account, false)? {
                return Ok(0);
            }
            let workspace = resolve_workspace()?;
            warn_on_risky_workspace(&workspace);
            let paths = resolve_gate_paths(&cfg, &workspace)?;
            paths.ensure_layout(cfg.claude.disable_nested_sandbox)?;

            let active_account = cfg.claude.pool.clone();
            let shared_mode = cfg.claude.shared;
            let disable_nested = cfg.claude.disable_nested_sandbox;
            let auth_before = if shared_mode {
                data_root()
                    .ok()
                    .map(|r| account::capture_auth_snapshot(&r, &active_account, &default_account))
            } else {
                None
            };

            let code = run_sandboxed_session(
                cfg,
                &cfg_path,
                paths,
                workspace,
                SandboxTarget::Claude {
                    resolved,
                    args: opts.claude_args,
                },
                has_net_override,
            )
            .await?;

            if let Some(before) = auth_before {
                reconcile_and_report_post_session_auth(
                    &active_account,
                    &default_account,
                    &before,
                    disable_nested,
                );
            }
            Ok(code)
        }
    }
}

async fn run_port_command(cfg: &Config, action: cli::PortAction) -> Result<i32> {
    if !cfg!(target_os = "linux") {
        anyhow::bail!(
            "`sc port` is only needed on Linux (TUN sandboxes run in a private network namespace)"
        );
    }
    if !cfg.network.port_forward.enabled {
        anyhow::bail!(
            "host -> sandbox port forwarding is disabled (`[network.port_forward] enabled = false`).\n\
             Set `enabled = true` in config.toml, then close running sessions and run `sc net restart`."
        );
    }
    let run_dir = data_root()?.join("run");
    let targets = port_forward::discover_forward_sockets(&run_dir);
    match action {
        cli::PortAction::Ls => {
            if targets.is_empty() {
                println!("No running sandbox network namespace found.");
                return Ok(0);
            }
            for (label, sock) in &targets {
                match port_forward::list_listening_ports(sock).await {
                    Ok(ports) if ports.is_empty() => println!("{label}: (no listening TCP ports)"),
                    Ok(ports) => {
                        let list: Vec<String> = ports.iter().map(u16::to_string).collect();
                        println!("{label}: {}", list.join(" "));
                    }
                    Err(e) => println!("{label}: unreachable ({e:#})"),
                }
            }
            Ok(0)
        }
        cli::PortAction::Forward {
            ports,
            bind,
            session,
        } => {
            let specs = port_forward::parse_specs(&ports)?;
            let sock = match session {
                Some(pid) => {
                    let p = port_forward::session_forward_socket(&run_dir, pid);
                    if !p.exists() {
                        anyhow::bail!("no running standalone sandbox session with PID {pid}");
                    }
                    p
                }
                None => match targets.as_slice() {
                    [] => anyhow::bail!(
                        "no sandbox network namespace serves port forwarding (start `sc` / `sc shell` \
                         first; a shared egress daemon started before `enabled = true` needs `sc net restart`)"
                    ),
                    [(_, only)] => only.clone(),
                    [(label, first), ..] if label == "shared" => first.clone(),
                    many => {
                        let labels: Vec<&str> = many.iter().map(|(l, _)| l.as_str()).collect();
                        anyhow::bail!(
                            "several sandbox sessions are running ({}); pick one with --session <PID>",
                            labels.join(", ")
                        );
                    }
                },
            };
            let bind = bind.unwrap_or_else(|| cfg.network.port_forward.bind.clone());
            let (_handle, live) = port_forward::start_host_forwards(&sock, &bind, &specs).await;
            if live.is_empty() {
                anyhow::bail!("no port could be forwarded");
            }
            for p in &live {
                println!(
                    "Forwarding {bind}:{} -> sandbox 127.0.0.1:{}",
                    p.host_port, p.guest_port
                );
            }
            println!("Press Ctrl-C to stop.");
            tokio::signal::ctrl_c().await?;
            Ok(0)
        }
    }
}

fn has_session_net_override(opts: &RunOpts) -> bool {
    opts.proxy.is_some()
}

/// Flags that used to exist but are now `config.toml`-only. They are no longer parsed, so on the
/// launch path they fall through to `claude` verbatim; warn so it is obvious where to configure
/// them instead of wondering why `claude` rejects the option.
const REMOVED_CONFIG_ONLY_FLAGS: &[&str] = &[
    "--net",
    "--upstream",
    "--bind-interface",
    "--tun",
    "--no-tun",
    "--sidecar-engine",
    "--sidecar-config",
    "--sidecar-bin",
    "--shared-claude",
    "--no-shared-claude",
    "--isolated-claude",
    "--no-killswitch",
    "--macos-backend",
    "--locale",
    "--lang",
    "--timezone",
    "--tz",
    "--sandbox",
    "--workspace",
    "--claude-pool",
];

fn warn_removed_flags_forwarded_to_claude(claude_args: &[String]) {
    for arg in claude_args {
        let name = arg.split('=').next().unwrap_or(arg.as_str());
        if REMOVED_CONFIG_ONLY_FLAGS.contains(&name) {
            eprintln!(
                "[sandbox-claude] Warning: `{name}` is no longer a sandbox-claude flag; configure it in ~/.config/sandbox-claude/config.toml instead (forwarding it to `claude` as-is)."
            );
        }
    }
}

fn apply_run_overrides(cfg: &mut Config, cfg_path: &std::path::Path, opts: &RunOpts) -> Result<()> {
    let cfg_dir = cfg_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    warn_removed_flags_forwarded_to_claude(&opts.claude_args);

    if let Some(p) = &opts.proxy {
        apply_proxy_shortcut(cfg, &cfg_dir, p, None, None, false)?;
        if cfg.network.has_configured_egress() {
            cfg.network.stack = SandboxNetStack::Tun;
        }
    }
    if let Some(account_name) = &opts.account {
        cfg.claude.shared = true;
        cfg.claude.pool = paths::sanitize_name(account_name);
    }
    if opts.ui {
        cfg.ui.enabled = true;
    }
    cfg.ui.validate()?;
    cfg.validate_sandbox_locale_timezone()?;
    Ok(())
}

fn resolve_claude_for_session(cfg: &Config) -> Result<claude_bin::ResolvedClaude> {
    if cfg!(target_os = "macos") && cfg.macos.backend == MacOsBackend::Microvm {
        return Ok(claude_bin::ResolvedClaude {
            original_path: PathBuf::from("claude"),
            real_path: PathBuf::from("claude"),
            extra_ro_dirs: Vec::new(),
        });
    }
    resolve_claude_binary(cfg.claude.binary.as_deref())
}

fn reconcile_and_report_post_session_auth(
    active_account: &str,
    default_account: &str,
    before: &account::AuthSnapshot,
    disable_nested_sandbox: bool,
) {
    let Ok(root) = data_root() else {
        return;
    };
    match account::reconcile_post_session_auth(
        &root,
        active_account,
        default_account,
        before,
        disable_nested_sandbox,
    ) {
        Ok(account::PostSessionAuthOutcome::Unchanged) => {}
        Ok(account::PostSessionAuthOutcome::FirstLogin {
            account_name,
            identity,
        }) => {
            eprintln!(
                "[sandbox-claude] Saved login to account `{}` ({}).",
                account_name, identity
            );
        }
        Ok(account::PostSessionAuthOutcome::AddedNewAccount {
            new_account,
            new_identity,
            preserved_account,
            preserved_identity,
        }) => {
            eprintln!(
                "[sandbox-claude] Detected login to a new Claude account ({})!",
                new_identity
            );
            eprintln!(
                "[sandbox-claude] Automatically added account `{}` (original account `{}` [{}] preserved).",
                new_account, preserved_account, preserved_identity
            );
            eprintln!(
                "[sandbox-claude] Next time run `sc` to pick accounts on startup, `sc -a {}`, or `sc account rename {} <alias>`.",
                new_account, new_account
            );
        }
        Ok(account::PostSessionAuthOutcome::UpdatedExistingAccount {
            existing_account,
            existing_identity,
            preserved_account,
            preserved_identity,
        }) => {
            eprintln!(
                "[sandbox-claude] Detected login to existing account `{}` ({}); updated `{}` and preserved `{}` ({}).",
                existing_account,
                existing_identity,
                existing_account,
                preserved_account,
                preserved_identity
            );
        }
        Err(e) => {
            eprintln!(
                "[sandbox-claude] Warning: failed to reconcile post-session account login: {}",
                e
            );
        }
    }
}

async fn run_login_command(
    mut cfg: Config,
    cfg_path: &std::path::Path,
    opts: RunOpts,
    set_default: bool,
) -> Result<i32> {
    let has_net_override = has_session_net_override(&opts);
    let explicit_account_given = opts.account.is_some();
    apply_run_overrides(&mut cfg, cfg_path, &opts)?;
    // OAuth login is terminal-only; never spawn Xvfb/Computer Use during `sc login`.
    cfg.ui.enabled = false;
    cfg.network.validate_tun_configured()?;
    let resolved = resolve_claude_for_session(&cfg)?;
    let chosen_account = paths::sanitize_name(&cfg.claude.pool);
    let cwd_workspace = resolve_workspace()?;
    let root = data_root()?;

    // When `sc login` is invoked WITHOUT an explicit account name and the current default
    // account is ALREADY logged in, run a clean staged OAuth login so a new account is
    // automatically added without overwriting the existing default account (and re-logging
    // into an already-saved account refreshes it in place).
    let use_staging = !explicit_account_given
        && cfg.claude.shared
        && account::inspect_account(&root, &chosen_account, &chosen_account).logged_in;

    sandbox_registry::clean_stale_transient_dirs(&root);
    let (paths, staging_root) = if use_staging {
        let current_info = account::inspect_account(&root, &chosen_account, &chosen_account);
        eprintln!(
            "[sandbox-claude] Account `{}` is already logged in ({}).",
            current_info.name,
            current_info.display_identity()
        );
        eprintln!(
            "[sandbox-claude] Starting a clean OAuth login to automatically add a new account (or refresh an existing one if you log into the same account)."
        );
        let (p, sroot) = GatePaths::for_staging_login(std::process::id())?;
        (p, Some(sroot))
    } else {
        let p = resolve_gate_paths(&cfg, &cwd_workspace)?;
        (p, None)
    };
    paths.ensure_layout(cfg.claude.disable_nested_sandbox)?;

    // Never expose the user's current working directory (often `$HOME` during first-time setup!)
    // read-write during `sc login`; use a dedicated empty scratch workspace outside `sandbox_home`
    // with a neutral leaf name (`project`) so neither host PID nor `.login-ws` leaks into `$PWD`.
    let login_scratch_root = root
        .join("pools")
        .join(format!("{}{}", sandbox_registry::LOGIN_WS_DIR_PREFIX, std::process::id()));
    let login_scratch_ws = login_scratch_root.join("project");
    std::fs::create_dir_all(&login_scratch_ws)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&login_scratch_root, std::fs::Permissions::from_mode(0o700));
    }
    let workspace = login_scratch_ws.clone();

    if staging_root.is_none() {
        if cfg.claude.shared {
            eprintln!(
                "[sandbox-claude] OAuth login account `{}` -> {} (host ~/.claude untouched)",
                chosen_account,
                paths.claude_config_dir.display()
            );
        } else {
            eprintln!(
                "[sandbox-claude] OAuth login target: {} (host ~/.claude untouched)",
                paths.claude_config_dir.display()
            );
        }
    }
    eprintln!(
        "[sandbox-claude] Using native code-paste OAuth flow inside the {} network sandbox: open the printed URL in your browser and paste the code back here.",
        cfg.network.mode
    );
    let is_shared = cfg.claude.shared;
    let code_res = run_sandboxed_session(
        cfg,
        cfg_path,
        paths,
        workspace,
        SandboxTarget::Claude {
            resolved,
            args: opts.claude_args,
        },
        has_net_override,
    )
    .await;
    let _ = paths::remove_dir_all_force(&login_scratch_root);
    let code = code_res?;

    if let Some(sroot) = staging_root {
        if code != 0 {
            let _ = paths::remove_dir_all_force(&sroot);
            return Ok(code);
        }
        match account::finalize_staged_login(&root, &sroot, &chosen_account)? {
            account::StagedLoginOutcome::NotLoggedIn => {
                eprintln!("[sandbox-claude] No new login credentials detected; existing accounts untouched.");
            }
            account::StagedLoginOutcome::AddedNewAccount {
                account_name,
                identity,
            } => {
                if set_default {
                    let (mut persisted, _) = load_config(Some(cfg_path))?;
                    persisted.claude.shared = true;
                    persisted.claude.pool = account_name.clone();
                    save_config(cfg_path, &persisted)?;
                    eprintln!(
                        "[sandbox-claude] Default Claude account switched to `{}`.",
                        account_name
                    );
                }
                eprintln!(
                    "[sandbox-claude] Automatically added new Claude account `{}` ({})!",
                    account_name, identity
                );
                eprintln!(
                    "[sandbox-claude] Run `sc` to choose accounts on startup, `sc -a {}`, or `sc account rename {} <alias>`.",
                    account_name, account_name
                );
            }
            account::StagedLoginOutcome::RefreshedExistingAccount {
                account_name,
                identity,
            } => {
                if set_default {
                    let (mut persisted, _) = load_config(Some(cfg_path))?;
                    persisted.claude.shared = true;
                    persisted.claude.pool = account_name.clone();
                    save_config(cfg_path, &persisted)?;
                    eprintln!(
                        "[sandbox-claude] Default Claude account switched to `{}`.",
                        account_name
                    );
                }
                eprintln!(
                    "[sandbox-claude] Refreshed existing account `{}` ({}).",
                    account_name, identity
                );
            }
        }
        return Ok(code);
    }

    if code == 0 && is_shared {
        if set_default {
            let (mut persisted, _) = load_config(Some(cfg_path))?;
            persisted.claude.shared = true;
            persisted.claude.pool = chosen_account.clone();
            save_config(cfg_path, &persisted)?;
            eprintln!(
                "[sandbox-claude] Default Claude account switched to `{}`.",
                chosen_account
            );
        }
        let info = account::inspect_account(&root, &chosen_account, &chosen_account);
        eprintln!(
            "[sandbox-claude] Account `{}`: {}. Launch with `sc -a {}` or set default via `sc account use {}`.",
            info.name,
            info.status_summary(),
            info.name,
            info.name
        );
    }

    Ok(code)
}

/// Resolves which isolated Claude account to launch with, validating explicit `-a/--account`
/// switches or displaying the interactive account picker when multiple accounts exist.
/// Returns `Ok(true)` to proceed with launch, or `Ok(false)` if the user cancelled.
fn resolve_startup_account(
    cfg: &mut Config,
    opts: &RunOpts,
    configured_default: &str,
    is_shell: bool,
) -> Result<bool> {
    if !cfg.claude.shared {
        return Ok(true);
    }

    let root = data_root()?;
    let default_name = paths::sanitize_name(configured_default);
    let non_interactive_shell = is_shell
        && opts.claude_args.iter().any(|a| {
            a == "-c"
                || a == "--command"
                || a.starts_with("--command=")
                || (a.starts_with('-') && !a.starts_with("--") && a.chars().skip(1).any(|c| c == 'c'))
        });
    let interactive = account::is_interactive_tty()
        && ((is_shell && !non_interactive_shell)
            || (!is_shell && !account::is_non_interactive_claude_args(&opts.claude_args)));

    if let Some(raw_name) = &opts.account {
        let name = paths::sanitize_name(raw_name);
        let existing = account::list_accounts(&root, &default_name)?;
        if !account::account_exists(&root, &name) && !(name == "default" && existing.is_empty()) {
            let avail = if existing.is_empty() {
                "(none yet)".to_string()
            } else {
                existing
                    .iter()
                    .map(|a| a.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            anyhow::bail!(
                "Claude account `{}` does not exist yet (available: {}). Run `sc login {}` first.",
                name,
                avail,
                name
            );
        }
        cfg.claude.pool = name.clone();
        let info = account::inspect_account(&root, &name, &default_name);
        eprintln!(
            "[sandbox-claude] Account: {} ({})",
            info.name,
            info.status_summary()
        );
        return Ok(true);
    }

    let accounts = account::list_accounts(&root, &default_name)?;
    let should_prompt = if opts.pick_account {
        if !account::is_interactive_tty() {
            anyhow::bail!(
                "--pick-account requires an interactive terminal; pass `-a <NAME>` instead"
            );
        }
        if accounts.is_empty() {
            anyhow::bail!("no Claude accounts found yet; run `sc login [NAME]` first");
        }
        true
    } else if interactive {
        match cfg.claude.account_prompt {
            AccountPromptMode::Auto => accounts.len() >= 2,
            AccountPromptMode::Always => !accounts.is_empty(),
            AccountPromptMode::Never => false,
        }
    } else {
        false
    };

    if should_prompt {
        match account::prompt_account_choice_tty(&accounts, &default_name)? {
            Some(chosen) => {
                cfg.claude.pool = chosen;
            }
            None => {
                eprintln!("[sandbox-claude] Cancelled.");
                return Ok(false);
            }
        }
    }

    if interactive && (accounts.len() >= 2 || opts.pick_account) {
        let info = account::inspect_account(&root, &cfg.claude.pool, &default_name);
        eprintln!(
            "[sandbox-claude] Account: {} ({})",
            info.name,
            info.status_summary()
        );
    }

    Ok(true)
}

async fn run_account_command(
    mut cfg: Config,
    cfg_path: &std::path::Path,
    action: Option<AccountAction>,
) -> Result<i32> {
    let root = data_root()?;
    let default_name = paths::sanitize_name(&cfg.claude.pool);

    match action.unwrap_or(AccountAction::List) {
        AccountAction::List => {
            let accounts = account::list_accounts(&root, &default_name)?;
            if accounts.is_empty() {
                println!(
                    "No isolated Claude accounts yet (configured default: `{}`).",
                    default_name
                );
                println!("Run `sc login` or `sc login <name>` to add an account.");
                return Ok(0);
            }
            let max_name = accounts.iter().map(|a| a.name.len()).max().unwrap_or(7);
            println!("Isolated Claude accounts (always separate from host ~/.claude):");
            for acc in &accounts {
                let star = if acc.is_default { "*" } else { " " };
                println!(
                    "  {} {:<width$}  {:<36}  {}",
                    star,
                    acc.name,
                    acc.status_summary(),
                    acc.claude_config_dir.display(),
                    width = max_name
                );
            }
            println!(
                "\nDefault account: `{}` | Startup picker: `{}`",
                default_name, cfg.claude.account_prompt
            );
            println!("Usage: `sc login <name>` | `sc -a <name>` | `sc account use <name>` | `sc --pick-account`");
            Ok(0)
        }
        AccountAction::Current => {
            if !cfg.claude.shared {
                println!("isolated per-sandbox mode (shared = false)");
                return Ok(0);
            }
            let info = account::inspect_account(&root, &default_name, &default_name);
            println!("{} ({})", info.name, info.status_summary());
            Ok(0)
        }
        AccountAction::Use { name } => {
            let clean = paths::sanitize_name(&name);
            let accounts = account::list_accounts(&root, &default_name)?;
            if !account::account_exists(&root, &clean) {
                let avail = if accounts.is_empty() {
                    "(none yet)".to_string()
                } else {
                    accounts
                        .iter()
                        .map(|a| a.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                anyhow::bail!(
                    "account `{}` does not exist yet (available: {}). Run `sc login {}` first.",
                    clean,
                    avail,
                    clean
                );
            }
            cfg.claude.shared = true;
            cfg.claude.pool = clean.clone();
            save_config(cfg_path, &cfg)?;
            let info = account::inspect_account(&root, &clean, &clean);
            println!(
                "Default Claude account set to `{}` ({}).",
                info.name,
                info.status_summary()
            );
            if !info.logged_in {
                println!("Hint: run `sc login {}` to complete OAuth login.", info.name);
            }
            Ok(0)
        }
        AccountAction::Login { name, set_default } => {
            // `sc account` always manages the shared account pool, regardless of `[claude] shared`.
            cfg.claude.shared = true;
            let opts = RunOpts {
                proxy: None,
                account: name,
                pick_account: false,
                ui: false,
                claude_args: vec!["auth".into(), "login".into()],
            };
            run_login_command(cfg, cfg_path, opts, set_default).await
        }
        AccountAction::Rename { old_name, new_name } => {
            let old_clean_check = paths::sanitize_name(&old_name);
            let scope_label = format!("shared:{old_clean_check}");
            let live: Vec<_> = sandbox_registry::active_sessions(&root.join("run"))
                .into_iter()
                .filter(|s| s.scope == scope_label)
                .collect();
            if !live.is_empty() {
                anyhow::bail!(
                    "refusing to rename account `{}` while {} active sandbox session(s) are using it",
                    old_clean_check,
                    live.len()
                );
            }
            let (old_clean, new_clean) = account::rename_account(&root, &old_name, &new_name)?;
            if old_clean == default_name {
                cfg.claude.pool = new_clean.clone();
                save_config(cfg_path, &cfg)?;
                println!(
                    "Renamed Claude account `{}` -> `{}` (default account updated).",
                    old_clean, new_clean
                );
            } else {
                println!("Renamed Claude account `{}` -> `{}`.", old_clean, new_clean);
            }
            Ok(0)
        }
        AccountAction::Remove { name, force } => {
            let clean = paths::sanitize_name(&name);
            let scope_label = format!("shared:{clean}");
            let live: Vec<_> = sandbox_registry::active_sessions(&root.join("run"))
                .into_iter()
                .filter(|s| s.scope == scope_label)
                .collect();
            if !live.is_empty() && !force {
                anyhow::bail!(
                    "refusing to remove account `{}` while {} active sandbox session(s) are using it (close them or pass `--force`)",
                    clean,
                    live.len()
                );
            }
            if clean == default_name && !force {
                anyhow::bail!(
                    "refusing to remove current default account `{}` (switch default via `sc account use <other>` first, or pass `--force`)",
                    clean
                );
            }
            let removed = account::remove_account(&root, &clean)?;
            println!("Removed Claude account `{}` ({}).", clean, removed.display());
            if clean == default_name {
                println!(
                    "Hint: `{}` was your default account; run `sc account use <other>` or `sc login`.",
                    clean
                );
            }
            Ok(0)
        }
        AccountAction::Identity { name, rotate } => {
            let target_name = paths::sanitize_name(name.as_deref().unwrap_or(&default_name));
            if !account::account_exists(&root, &target_name) {
                anyhow::bail!(
                    "Claude account `{}` does not exist (run `sc login` first or `sc account` to list accounts)",
                    target_name
                );
            }
            if rotate {
                let scope_label = format!("shared:{target_name}");
                let live: Vec<_> = sandbox_registry::active_sessions(&root.join("run"))
                    .into_iter()
                    .filter(|s| s.scope == scope_label)
                    .collect();
                if !live.is_empty() {
                    anyhow::bail!(
                        "refusing to rotate virtual device identity for account `{}` while {} active sandbox session(s) are using it (close them first)",
                        target_name,
                        live.len()
                    );
                }
            }
            let home_dir = account::account_dir(&root, &target_name).join("home");
            let profile_path = device_identity::profile_path_for_sandbox_home(&home_dir);
            let profile = if rotate {
                let outcome = device_identity::rotate_profile(&home_dir)?;
                println!("Rotated Linux virtual device identity for account `{}`:", target_name);
                if let Some(summary) = outcome.guest_home_sync.summary() {
                    println!("  sandbox home:  {summary}");
                }
                outcome.profile
            } else {
                let existed = device_identity::load_existing_profile(&home_dir).is_some();
                let p = device_identity::load_or_create_profile(&home_dir)?;
                if existed {
                    println!("Linux virtual device identity for account `{}`:", target_name);
                } else {
                    println!(
                        "Initialized Linux virtual device identity for account `{}`:",
                        target_name
                    );
                }
                let stale = guest_home_migration::collect_stale_guest_homes(
                    &home_dir,
                    &sandbox::effective_guest_home(&cfg, &p),
                    false,
                );
                if !stale.is_empty() {
                    println!(
                        "  note:          the sandbox home still references {}; they are rewritten to `{}` on the next sandbox launch",
                        stale
                            .iter()
                            .map(|h| format!("`{h}`"))
                            .collect::<Vec<_>>()
                            .join(", "),
                        sandbox::effective_guest_home(&cfg, &p),
                    );
                }
                p
            };
            println!("  profile file:  {}", profile_path.display());
            println!("  hostname:      {}", profile.hostname);
            println!(
                "  user / uid:    {} ({}:{})",
                profile.username, profile.uid, profile.gid
            );
            println!("  machine-id:    {}", profile.machine_id);
            println!("  boot-id:       {}", profile.boot_id);
            println!("  hardware uuid: {}", profile.hardware_uuid);
            println!("  mac address:   {}", profile.mac_address);
            println!("  rootfs uuid:   {}", profile.root_fs_uuid);
            println!(
                "  cpu (MicroVM): {} ({} cores)",
                profile.cpu_model, profile.cpu_cores
            );
            println!(
                "  memory (MicroVM): {} KiB (~{} GiB)",
                profile.mem_total_kb,
                (profile.mem_total_kb + 524_288) / 1_048_576
            );
            Ok(0)
        }
    }
}

/// Live sessions per scope: registration files written by every launch, plus any standalone
/// session that still only exposes a control socket (started before registrations existed).
async fn collect_active_sessions(run_dir: &std::path::Path) -> Vec<sandbox_registry::ActiveSession> {
    let mut sessions = sandbox_registry::active_sessions(run_dir);
    let known: std::collections::HashSet<u32> = sessions.iter().map(|s| s.pid).collect();
    for (_pid, sock) in list_active_session_sockets(run_dir, None) {
        let Ok(resp) = send_control_request(&sock, &ControlRequest::Status).await else {
            continue;
        };
        let Some(st) = resp.status else {
            continue;
        };
        // The shared egress daemon is not a sandbox session and owns no scope home.
        if st.is_shared_daemon || known.contains(&st.pid) {
            continue;
        }
        sessions.push(sandbox_registry::ActiveSession {
            pid: st.pid,
            scope: st.claude_scope,
            workspace: st.workspace,
            started: String::new(),
        });
    }
    sessions.sort_by_key(|s| s.pid);
    sessions
}

fn sessions_of<'a>(
    sessions: &'a [sandbox_registry::ActiveSession],
    label: &str,
) -> Vec<&'a sandbox_registry::ActiveSession> {
    sessions.iter().filter(|s| s.scope == label).collect()
}

fn scope_last_used(scope: &sandbox_registry::SandboxScope) -> String {
    if let Some(meta) = scope.meta() {
        return sandbox_registry::format_timestamp(&meta.last_used);
    }
    scope
        .dir_mtime()
        .map(|ts| {
            chrono::DateTime::<chrono::Local>::from(ts)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "-".to_string())
}

fn scope_json(
    scope: &sandbox_registry::SandboxScope,
    sessions: &[sandbox_registry::ActiveSession],
    default_pool: &str,
) -> serde_json::Value {
    let usage = scope.usage();
    let profile = scope.profile();
    let meta = scope.meta();
    let live = sessions_of(sessions, &scope.label());
    serde_json::json!({
        "scope": scope.label(),
        "kind": scope.kind.as_str(),
        "name": scope.name,
        "is_default_pool": scope.kind == sandbox_registry::ScopeKind::Shared
            && scope.name == default_pool,
        "dir": scope.dir,
        "home": scope.home(),
        "claude_config_dir": scope.claude_config_dir(),
        "usage": {
            "bytes": usage.bytes,
            "files": usage.files,
            "human": sandbox_registry::format_bytes(usage.bytes),
        },
        "workspace": meta.as_ref().map(|m| m.workspace.clone()),
        "first_seen": meta.as_ref().map(|m| m.first_seen.clone()),
        "last_used": meta.as_ref().map(|m| m.last_used.clone()),
        "device_profile": profile.as_ref().map(|p| serde_json::json!({
            "hostname": p.hostname,
            "username": p.username,
            "uid": p.uid,
            "gid": p.gid,
            "machine_id": p.machine_id,
            "mac_address": p.mac_address,
            "cpu_model": p.cpu_model,
            "cpu_cores": p.cpu_cores,
            "mem_total_kb": p.mem_total_kb,
        })),
        "applied_guest_home": scope.applied_guest_home(),
        "sessions": live
            .iter()
            .map(|s| serde_json::json!({
                "pid": s.pid,
                "workspace": s.workspace,
                "started": s.started,
            }))
            .collect::<Vec<_>>(),
    })
}

/// Best-effort cleanup of the macOS Lima MicroVM instance backing a scope, so `sc sandbox rm`
/// does not leak a VM under `~/.lima`.
fn remove_lima_instance_best_effort(cfg: &Config, scope: &sandbox_registry::SandboxScope) {
    if !cfg!(target_os = "macos")
        || cfg.macos.backend != MacOsBackend::Microvm
        || cfg.macos.microvm.engine != MacOsMicroVmEngine::Lima
    {
        return;
    }
    let instance = format!(
        "sc-{}",
        sandbox::macos_vm::sanitize_vm_instance_slug(&scope.label())
    );
    let Ok(limactl) = sandbox::macos_vm::resolve_microvm_binary(&cfg.macos.microvm) else {
        return;
    };
    match std::process::Command::new(&limactl)
        .args(["delete", "--force", &instance])
        .status()
    {
        Ok(status) if status.success() => {
            println!("Deleted Lima MicroVM instance `{instance}`.");
        }
        Ok(status) => eprintln!(
            "[sandbox-claude] warning: `limactl delete --force {instance}` exited with {status}; delete it manually if it still exists"
        ),
        Err(err) => eprintln!(
            "[sandbox-claude] warning: failed to run `limactl delete --force {instance}`: {err}"
        ),
    }
}

async fn run_sandbox_command(cfg: &Config, action: Option<SandboxAction>) -> Result<i32> {
    let root = data_root()?;
    let run_dir = root.join("run");
    let default_pool = paths::sanitize_name(&cfg.claude.pool);
    let sessions = collect_active_sessions(&run_dir).await;
    sandbox_registry::clean_stale_transient_dirs(&root);

    match action.unwrap_or(SandboxAction::List { json: false }) {
        SandboxAction::List { json } => {
            let scopes = sandbox_registry::discover_scopes(&root)?;
            if scopes.is_empty() {
                println!(
                    "No sandbox scopes under {} yet (launch `sc` or `sc shell` once to create one).",
                    root.display()
                );
                return Ok(0);
            }

            if json {
                let items: Vec<serde_json::Value> = scopes
                    .iter()
                    .map(|s| scope_json(s, &sessions, &default_pool))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(0);
            }

            let mut rows: Vec<[String; 7]> = Vec::with_capacity(scopes.len());
            let mut total_bytes = 0u64;
            let mut total_files = 0usize;
            for scope in &scopes {
                let usage = scope.usage();
                total_bytes += usage.bytes;
                total_files += usage.files;
                let is_default = scope.kind == sandbox_registry::ScopeKind::Shared
                    && scope.name == default_pool;
                let live = sessions_of(&sessions, &scope.label());
                let user = scope
                    .profile()
                    .map(|p| p.username)
                    .unwrap_or_else(|| "-".to_string());
                let workspace = scope
                    .meta()
                    .map(|m| {
                        if std::path::Path::new(&m.workspace).exists() {
                            m.workspace
                        } else {
                            format!("{} (gone)", m.workspace)
                        }
                    })
                    .unwrap_or_else(|| "-".to_string());
                rows.push([
                    format!("{}{}", if is_default { "*" } else { " " }, scope.label()),
                    scope.kind.as_str().to_string(),
                    user,
                    sandbox_registry::format_bytes(usage.bytes),
                    scope_last_used(scope),
                    if live.is_empty() {
                        "idle".to_string()
                    } else {
                        format!("running({})", live.len())
                    },
                    workspace,
                ]);
            }

            let headers = [
                "SCOPE",
                "KIND",
                "USER",
                "SIZE",
                "LAST USED",
                "STATE",
                "WORKSPACE",
            ];
            let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
            for row in &rows {
                for (idx, cell) in row.iter().enumerate() {
                    widths[idx] = widths[idx].max(cell.chars().count());
                }
            }
            let render = |cells: &[String; 7]| {
                cells
                    .iter()
                    .enumerate()
                    .map(|(idx, cell)| {
                        if idx + 1 == cells.len() {
                            cell.clone()
                        } else {
                            format!("{cell:<width$}", width = widths[idx])
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("  ")
            };
            println!("{}", render(&headers.map(str::to_string)));
            for row in &rows {
                println!("{}", render(row));
            }
            println!(
                "\n{} scope(s), {} in {} file(s) under {}",
                scopes.len(),
                sandbox_registry::format_bytes(total_bytes),
                total_files,
                root.display()
            );
            println!("* = default account pool (`[claude] pool`)");
            println!(
                "Details: `sc sandbox info <scope>` · delete: `sc sandbox rm <scope>`"
            );
            Ok(0)
        }

        SandboxAction::Info { scope: target, json } => {
            let scope = sandbox_registry::resolve_scope(&root, &target)?;
            let label = scope.label();
            let is_default = scope.kind == sandbox_registry::ScopeKind::Shared
                && scope.name == default_pool;
            let usage = scope.usage();
            let profile = scope.profile();
            let meta = scope.meta();
            let live = sessions_of(&sessions, &label);
            let account = account::inspect_pool_dir(&scope.dir, &scope.name, is_default);

            // Stale `/home/<previous virtual user>` references are only meaningful when this
            // configuration really mounts the sandbox home at a synthetic guest `$HOME`.
            let guest_home = profile.as_ref().and_then(|p| {
                sandbox::uses_device_profile(cfg).then(|| sandbox::effective_guest_home(cfg, p))
            });
            let stale = guest_home
                .as_deref()
                .map(|home| guest_home_migration::collect_stale_guest_homes(&scope.home(), home, false))
                .unwrap_or_default();

            if json {
                let mut value = scope_json(&scope, &sessions, &default_pool);
                if let Some(obj) = value.as_object_mut() {
                    obj.insert(
                        "claude_account".into(),
                        serde_json::json!({
                            "logged_in": account.logged_in,
                            "email": account.email,
                            "organization": account.organization,
                            "account_uuid": account.account_uuid,
                        }),
                    );
                    obj.insert(
                        "guest_home".into(),
                        guest_home
                            .clone()
                            .map(serde_json::Value::String)
                            .unwrap_or(serde_json::Value::Null),
                    );
                    obj.insert(
                        "stale_guest_home_refs".into(),
                        serde_json::to_value(&stale)?,
                    );
                }
                println!("{}", serde_json::to_string_pretty(&value)?);
                return Ok(0);
            }

            println!(
                "Scope:             {label} ({}{})",
                match scope.kind {
                    sandbox_registry::ScopeKind::Shared => "shared account pool",
                    sandbox_registry::ScopeKind::Isolated => "isolated per-workspace sandbox",
                },
                if is_default { ", default" } else { "" }
            );
            println!("Directory:         {}", scope.dir.display());
            println!("Sandbox HOME:      {}", scope.home().display());
            println!("Claude config dir: {}", scope.claude_config_dir().display());
            println!(
                "Disk usage:        {} in {} file(s)",
                sandbox_registry::format_bytes(usage.bytes),
                usage.files
            );
            match &meta {
                Some(m) => {
                    println!("Workspace:         {}", m.workspace);
                    println!(
                        "First seen:        {}",
                        sandbox_registry::format_timestamp(&m.first_seen)
                    );
                    println!("Last used:         {}", sandbox_registry::format_timestamp(&m.last_used));
                }
                None => println!(
                    "Workspace:         unknown (launched before scope metadata was recorded); last touched {}",
                    scope_last_used(&scope)
                ),
            }

            match &profile {
                Some(p) => {
                    println!(
                        "Device identity:   {} (uid {}, gid {}) on {}",
                        p.username, p.uid, p.gid, p.hostname
                    );
                    println!("  machine-id:      {}", p.machine_id);
                    println!("  mac address:     {}", p.mac_address);
                    println!(
                        "  MicroVM cpu/mem: {} ({} cores) / {} KiB",
                        p.cpu_model, p.cpu_cores, p.mem_total_kb
                    );
                    if let Some(home) = &guest_home {
                        println!(
                            "  guest HOME:      {home} (applied: {})",
                            scope.applied_guest_home().unwrap_or_else(|| "not recorded".into())
                        );
                        if stale.is_empty() {
                            println!("  stale refs:      none");
                        } else {
                            println!(
                                "  stale refs:      {} (rewritten automatically on the next sandbox launch)",
                                stale
                                    .iter()
                                    .map(|h| format!("`{h}`"))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                        }
                    }
                }
                None => println!("Device identity:   none generated yet"),
            }

            println!("Claude account:    {}", account.status_summary());
            if live.is_empty() {
                println!("Live sessions:     none");
            } else {
                println!("Live sessions:     {}", live.len());
                for s in &live {
                    println!(
                        "  PID {:<8} workspace {}{}",
                        s.pid,
                        s.workspace,
                        if s.started.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " (started {})",
                                sandbox_registry::format_timestamp(&s.started)
                            )
                        }
                    );
                }
            }
            Ok(0)
        }

        SandboxAction::Rm {
            scope: target,
            force,
        } => {
            let scope = sandbox_registry::resolve_scope(&root, &target)?;
            let label = scope.label();
            sandbox_registry::ensure_removable(&root, &scope)?;

            let live = sessions_of(&sessions, &label);
            if !live.is_empty() && !force {
                anyhow::bail!(
                    "scope `{label}` is in use by {} live session(s) (PID {}); close them first or pass --force",
                    live.len(),
                    live.iter()
                        .map(|s| s.pid.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            let usage = scope.usage();
            remove_lima_instance_best_effort(cfg, &scope);

            // A shared pool is also a Claude account: only its sandbox environment goes, the
            // login stays (`sc account rm` deletes the account itself).
            if scope.kind == sandbox_registry::ScopeKind::Shared {
                let outcome = account::reset_pool_sandbox(&scope.dir)?;
                let after = sandbox_registry::dir_usage(&scope.dir);
                println!(
                    "Removed sandbox {label} ({} freed) -> {}",
                    sandbox_registry::format_bytes(usage.bytes.saturating_sub(after.bytes)),
                    scope.dir.display()
                );
                if outcome.kept_login {
                    println!(
                        "Kept Claude account `{}` ({}): the next session starts a fresh sandbox already logged in.",
                        scope.name,
                        account::inspect_pool_dir(&scope.dir, &scope.name, false).display_identity()
                    );
                } else {
                    println!(
                        "Account `{}` has no Claude login; it stays registered (delete it with `sc account rm {}`).",
                        scope.name, scope.name
                    );
                }
                if let Some((dir, err)) = outcome.leftover {
                    eprintln!(
                        "[sandbox-claude] warning: could not delete the old sandbox files at {} ({err}); the next `sc sandbox` command retries",
                        dir.display()
                    );
                }
                return Ok(0);
            }

            // An isolated sandbox holds its own login: keep it as an account first.
            let saved = account::save_isolated_login(&root, &scope.dir, &cfg.claude.pool)
                .context("kept the sandbox: its Claude account could not be saved")?;
            crate::paths::remove_dir_all_force(&scope.dir).with_context(|| {
                format!("failed to remove sandbox scope directory {}", scope.dir.display())
            })?;
            report_isolated_login(&saved);
            println!(
                "Removed {label} ({}, {} file(s)) -> {}",
                sandbox_registry::format_bytes(usage.bytes),
                usage.files,
                scope.dir.display()
            );
            Ok(0)
        }

    }
}

/// Tells the user where the Claude account of a deleted isolated sandbox went.
fn report_isolated_login(outcome: &account::IsolatedLoginOutcome) {
    match outcome {
        account::IsolatedLoginOutcome::NotLoggedIn => {}
        account::IsolatedLoginOutcome::SavedAsNewAccount { account, identity } => println!(
            "Saved the sandbox's Claude login as account `{account}` ({identity}); use it with `sc --account {account}` or `sc account use {account}`."
        ),
        account::IsolatedLoginOutcome::MergedIntoExistingAccount {
            account,
            identity,
            merged_files,
        } => println!(
            "Claude account ({identity}) is already saved as `{account}`; kept it and merged {merged_files} session history file(s) into it."
        ),
    }
}

fn apply_proxy_shortcut(
    cfg: &mut Config,
    cfg_dir: &std::path::Path,
    target: &str,
    explicit_engine: Option<SidecarEngine>,
    explicit_bin: Option<&std::path::Path>,
    import_to_config_dir: bool,
) -> Result<()> {
    let trimmed = target.trim();
    if trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("direct")
    {
        cfg.network.sidecar.enabled = false;
        cfg.network.upstream.clear();
        cfg.network.bind_interface.clear();
        cfg.network.stack = SandboxNetStack::Proxy;
        return Ok(());
    }

    if trimmed.starts_with("socks5h://")
        || trimmed.starts_with("socks5://")
        || trimmed.starts_with("http://")
    {
        UpstreamDialer::from_config(trimmed, "", cfg.network.block_private_ips)?;
        cfg.network.sidecar.enabled = false;
        cfg.network.upstream = trimmed.to_string();
        return Ok(());
    }

    let Some(resolved) = resolve_proxy_config_file(trimmed, cfg_dir) else {
        anyhow::bail!(
            "proxy target `{}` not found (expected a proxy URL, file path, or profile name in {})",
            trimmed,
            cfg_dir.join("proxies").display()
        );
    };

    let raw = std::fs::read_to_string(&resolved)
        .with_context(|| format!("failed to read proxy config {}", resolved.display()))?;
    let engine = match explicit_engine {
        Some(e) => e,
        None => detect_sidecar_engine(&resolved, &raw)?,
    };

    let final_path = if import_to_config_dir {
        import_proxy_config_to_config_dir(&resolved, cfg_dir)?
    } else {
        resolved
    };

    cfg.network.sidecar.enabled = true;
    cfg.network.sidecar.engine = engine;
    cfg.network.sidecar.config = final_path.to_string_lossy().into_owned();
    cfg.network.sidecar.sanitize_config = true;
    // Clear any previously configured standalone upstream so stale credentials are not kept.
    cfg.network.upstream.clear();
    if let Some(b) = explicit_bin {
        cfg.network.sidecar.binary = b.to_string_lossy().into_owned();
    }
    Ok(())
}

async fn run_use_command(
    cfg: &mut Config,
    cfg_path: &std::path::Path,
    target: Option<String>,
    engine: Option<SidecarEngine>,
    bin: Option<PathBuf>,
) -> Result<i32> {
    let cfg_dir = cfg_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let is_read_only = target.is_none() && engine.is_none() && bin.is_none();

    if !is_read_only {
        if let Some(t) = &target {
            apply_proxy_shortcut(cfg, &cfg_dir, t, engine, bin.as_deref(), true)?;
        } else {
            if let Some(e) = engine {
                cfg.network.sidecar.enabled = true;
                cfg.network.sidecar.engine = e;
            }
            if let Some(b) = &bin {
                cfg.network.sidecar.binary = b.to_string_lossy().into_owned();
            }
        }
        if cfg.network.has_configured_egress() {
            // `sc use` always provisions the TUN stack: launching is fail-closed on `stack = "tun"`.
            cfg.network.stack = SandboxNetStack::Tun;
        }
        save_config(cfg_path, cfg)?;
        println!("Saved default sandbox network config to {}", cfg_path.display());

        // If the shared egress daemon is running:
        // - If stack changed and idle -> recycle daemon so new stack takes effect on next `sc`
        // - Otherwise hot-reload proxy/sidecar/allowlist LIVE without touching `tun0`!
        if let Ok(root) = data_root() {
            let run_dir = root.join("run");
            if let Some(ep) = query_live_daemon_endpoint(&run_dir).await {
                let active = count_active_shared_clients(&run_dir);
                if !cfg.network.has_configured_egress() {
                    if active == 0 {
                        let _ = stop_shared_daemon(&run_dir).await;
                        println!("  daemon:  idle shared egress daemon stopped (proxy disabled)");
                    } else {
                        // Fail-closed: never downgrade active sandboxes to host direct; cut network instead.
                        match send_control_request(
                            &daemon_ctl_socket(&run_dir),
                            &ControlRequest::Cut {
                                reason: "proxy disabled via `sc use off`".into(),
                            },
                        )
                        .await
                        {
                            Ok(resp) if resp.ok => {
                                println!(
                                    "  daemon:  kill-switch engaged for {} active sandbox(es) (fail-closed; run `sc use <proxy>` + `sc net resume` to reconnect)",
                                    active
                                );
                            }
                            Ok(resp) => {
                                println!("  daemon:  kill-switch warning: {}", resp.message);
                            }
                            Err(e) => {
                                println!("  daemon:  could not notify daemon ({})", e);
                            }
                        }
                    }
                } else if ep.network_stack != cfg.network.stack && cfg!(target_os = "linux") && active == 0 {
                    let _ = stop_shared_daemon(&run_dir).await;
                    println!(
                        "  daemon:  idle shared egress daemon stopped (will auto-start with stack={})",
                        cfg.network.stack
                    );
                } else {
                    match send_control_request(&daemon_ctl_socket(&run_dir), &ControlRequest::Reload)
                        .await
                    {
                        Ok(resp) if resp.ok => {
                            println!("  daemon:  {}", resp.message);
                        }
                        Ok(resp) => {
                            println!("  daemon:  live hot-reload warning: {}", resp.message);
                        }
                        Err(e) => {
                            println!("  daemon:  live hot-reload skipped ({})", e);
                        }
                    }
                }
            }
        }
    }

    let egress_desc = if cfg.network.sidecar.enabled {
        format!(
            "sidecar {} ({})",
            cfg.network.sidecar.engine, cfg.network.sidecar.config
        )
    } else if !cfg.network.upstream.is_empty() {
        format!(
            "upstream {}",
            crate::sidecar::redact_url_credentials(&cfg.network.upstream)
        )
    } else if !cfg.network.bind_interface.is_empty() {
        format!("interface {}", cfg.network.bind_interface)
    } else {
        "disabled (no proxy configured; `sc` will refuse to start until `sc use <proxy>`)".to_string()
    };

    println!("  stack:   {}", cfg.network.stack);
    println!("  egress:  {}", egress_desc);
    println!("  mode:    {}", cfg.network.mode);
    println!("  proxies: {}", cfg_dir.join("proxies").display());

    let stored = list_stored_proxy_configs(&cfg_dir);
    if !stored.is_empty() {
        let names: Vec<String> = stored
            .iter()
            .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(String::from))
            .collect();
        println!("  stored:  {}", names.join(", "));
    }

    if !is_read_only {
        if cfg.network.has_configured_egress() {
            println!("\nNext time, just run: `sc` (or `sandbox-claude`)");
        } else {
            println!("\nProxy disabled. Run `sc use <proxy>` before starting `sc`.");
        }
    }
    Ok(0)
}

fn run_install_command(custom_dir: Option<PathBuf>) -> Result<i32> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let raw_target_dir = match custom_dir {
        Some(d) => d,
        None => dirs::home_dir()
            .context("unable to determine home directory")?
            .join(".local")
            .join("bin"),
    };
    std::fs::create_dir_all(&raw_target_dir)
        .with_context(|| format!("failed to create {}", raw_target_dir.display()))?;
    let target_dir = std::fs::canonicalize(&raw_target_dir).unwrap_or(raw_target_dir);

    let self_exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context("failed to resolve current binary path")?;
    let dest_bin = target_dir.join("sandbox-claude");
    let alias_bin = target_dir.join("sc");

    if self_exe != dest_bin {
        let tmp_bin = target_dir.join(format!(".sandbox-claude.tmp.{}", std::process::id()));
        std::fs::copy(&self_exe, &tmp_bin).with_context(|| {
            format!(
                "failed to copy {} to {}",
                self_exe.display(),
                tmp_bin.display()
            )
        })?;
        std::fs::set_permissions(&tmp_bin, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&tmp_bin, &dest_bin)?;
    }

    if alias_bin.exists() || std::fs::symlink_metadata(&alias_bin).is_ok() {
        let _ = std::fs::remove_file(&alias_bin);
    }
    // Use a relative sibling link so `sc install --dir ./bin` does not produce a broken symlink.
    symlink("sandbox-claude", &alias_bin)
        .with_context(|| format!("failed to create symlink {}", alias_bin.display()))?;

    println!("Installed:");
    println!("  {}", dest_bin.display());
    println!("  {} -> sandbox-claude", alias_bin.display());

    let in_path = std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p).any(|d| {
                std::fs::canonicalize(&d)
                    .map(|c| c == target_dir)
                    .unwrap_or(d == target_dir)
            })
        })
        .unwrap_or(false);
    if !in_path {
        println!(
            "\nNote: {} is not in your PATH. Add this to ~/.zshrc or ~/.bashrc:",
            target_dir.display()
        );
        println!("  export PATH=\"{}:$PATH\"", target_dir.display());
    }
    Ok(0)
}

fn resolve_workspace() -> Result<PathBuf> {
    std::env::current_dir().context("failed to get current working directory")
}

/// Warns loudly when the current directory being mounted read-write as the workspace is the
/// host `$HOME`, `/`, an ancestor of sensitive host directories, or inside `~/.ssh`, `~/.claude`,
/// `~/.config/sandbox-claude`, or `sandbox-claude`'s data root.
fn warn_on_risky_workspace(workspace: &std::path::Path) {
    let canon_ws = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let home = dirs::home_dir().and_then(|h| std::fs::canonicalize(&h).ok().or(Some(h)));
    let data = data_root()
        .ok()
        .map(|d| std::fs::canonicalize(&d).unwrap_or(d));

    let exposes_home = home
        .as_deref()
        .is_some_and(|h| canon_ws == h || h.starts_with(&canon_ws));
    let exposes_data = data
        .as_deref()
        .is_some_and(|d| canon_ws == d || d.starts_with(&canon_ws) || canon_ws.starts_with(d));
    let inside_sensitive = home.as_deref().is_some_and(|h| {
        [".ssh", ".gnupg", ".claude", ".aws", ".kube", ".config/sandbox-claude"]
            .iter()
            .any(|rel| {
                let target = h.join(rel);
                canon_ws == target || canon_ws.starts_with(&target)
            })
    });

    if exposes_home || exposes_data || inside_sensitive {
        eprintln!(
            "[sandbox-claude] WARNING: current directory `{}` exposes host sensitive \
             directories (~/.ssh, ~/.claude, sandbox-claude data) READ-WRITE inside the sandbox! \
             `cd` into a specific project directory before running `sc`.",
            canon_ws.display()
        );
    }
}

fn shared_preflight_freshness_secs(cfg: &Config) -> u64 {
    let probe_spacing =
        if cfg.network.killswitch.enabled && cfg.network.killswitch.probe_interval_sec > 0 {
            cfg.network.killswitch.probe_interval_sec.max(30)
        } else {
            60
        };
    probe_spacing.saturating_add(20).max(60)
}

fn shared_daemon_e2e_is_fresh(cfg: &Config, status: Option<&control::SessionStatus>) -> bool {
    if cfg.network.tun.preflight != TunPreflightMode::Auto {
        return false;
    }
    let Some(st) = status else {
        return false;
    };
    if st.killswitch.state != GateNetState::Active {
        return false;
    }
    let Some(age) = st.killswitch.last_verified_age_sec else {
        return false;
    };
    age <= shared_preflight_freshness_secs(cfg)
}

fn resolve_gate_paths(cfg: &Config, workspace: &std::path::Path) -> Result<GatePaths> {
    GatePaths::resolve(cfg.claude.shared, &cfg.claude.pool, None, workspace)
}

async fn run_sandboxed_session(
    mut cfg: Config,
    cfg_path: &std::path::Path,
    paths: GatePaths,
    workspace: PathBuf,
    target: SandboxTarget,
    has_net_override: bool,
) -> Result<i32> {
    let pid = std::process::id();

    // `sc sandbox list|info|rm` needs to know which scope a live session uses and which
    // workspace a scope belongs to; both are refreshed here and cleaned up when the session ends.
    let _session_registration = sandbox_registry::SessionRegistration::register(
        &paths.run_dir,
        pid,
        &paths.scope_label,
        &workspace,
    )?;
    // Skip overwriting `sandbox.json`'s workspace with temporary `sc login` scratch directories.
    let is_login_scratch = workspace
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(sandbox_registry::LOGIN_WS_DIR_PREFIX));
    if !is_login_scratch {
        if let Err(err) = sandbox_registry::record_scope_launch(
            &paths.sandbox_home,
            &paths.scope_label,
            &workspace,
        ) {
            eprintln!(
                "[sandbox-claude] warning: failed to record sandbox scope metadata: {err:#}"
            );
        }
    }

    // 1. Mandatory fail-closed gate: refuse to start if TUN + independent egress is not configured
    cfg.network.validate_tun_configured()?;

    #[cfg(target_os = "linux")]
    if !std::path::Path::new("/dev/net/tun").exists() {
        anyhow::bail!(
            "/dev/net/tun is not available on this Linux host; refusing to start sandbox without TUN"
        );
    }

    let check_host = if cfg.network.tun.check_host.trim().is_empty() {
        "claude.ai".to_string()
    } else {
        cfg.network.tun.check_host.trim().to_string()
    };
    let check_port = cfg.network.tun.check_port;
    let check_timeout_sec = cfg.network.tun.check_timeout_sec.max(2);

    // Shared Egress Fast Path: all sandboxes share ONE `tun0` netns (Linux) + ONE Gate + ONE Sidecar + ONE Kill-Switch!
    if cfg.network.shared_egress && !has_net_override {
        let (ep, mut daemon_status) =
            ensure_shared_daemon_with_status(&cfg, cfg_path, &paths.run_dir, &paths.logs_dir)
                .await?;

        // The shared egress is one network namespace: other scopes' loopback listeners and
        // abstract Unix sockets are reachable from this session (and vice versa).
        let mut other_scopes: Vec<String> = sandbox_registry::active_sessions(&paths.run_dir)
            .into_iter()
            .filter(|s| s.pid != pid && s.scope != paths.scope_label)
            .map(|s| s.scope)
            .collect();
        other_scopes.sort();
        other_scopes.dedup();
        if !other_scopes.is_empty() {
            eprintln!(
                "[sandbox-claude] note: shared egress = shared network namespace; sessions of {} \
                 can reach this session's 127.0.0.1 listeners if they also use the shared egress. \
                 Set `[network] shared_egress = false` for per-session network isolation.",
                other_scopes.join(", ")
            );
        }

        // If Kill-Switch is currently tripped on the shared egress:
        // - Respect `recovery = "manual"` or an explicit `sc use off` / manual cut (refuse to
        //   silently re-enable networking behind the user's back).
        // - In `recovery = "auto"`, attempt verified auto-resume (hot-restarting Sidecar with
        //   updated physical NIC IP if needed) before checking reachability.
        let ctl_sock = daemon_ctl_socket(&paths.run_dir);
        if daemon_status.is_none() {
            if let Ok(st_resp) = send_control_request(&ctl_sock, &ControlRequest::Status).await {
                daemon_status = st_resp.status;
            }
        }
        if let Some(st) = daemon_status.as_ref() {
            if st.killswitch.state == GateNetState::Tripped {
                let prev_reason = st
                    .killswitch
                    .reason
                    .clone()
                    .unwrap_or_else(|| "kill-switch engaged".into());
                if cfg.network.killswitch.recovery == crate::config::RecoveryMode::Manual
                    || st.killswitch.manual_cut
                {
                    anyhow::bail!(
                        "Shared TUN egress is disconnected ({}). Run `sc net resume` when ready to reconnect.",
                        prev_reason
                    );
                }
                match send_control_request(
                    &ctl_sock,
                    &ControlRequest::Resume { force: false },
                )
                .await
                {
                    Ok(res) if res.ok => {
                        daemon_status = res.status;
                        eprintln!(
                            "[sandbox-claude] Shared TUN egress auto-resumed (previous disconnect: {})",
                            prev_reason
                        );
                    }
                    Ok(res) => {
                        anyhow::bail!(
                            "Shared TUN egress is disconnected ({}) and auto-resume failed: {}",
                            prev_reason,
                            res.message
                        );
                    }
                    Err(e) => {
                        anyhow::bail!(
                            "Shared TUN egress is disconnected ({}) and auto-resume request failed: {}",
                            prev_reason,
                            e
                        );
                    }
                }
            }
        }

        let use_fast_preflight = shared_daemon_e2e_is_fresh(&cfg, daemon_status.as_ref());

        // Preflight check BEFORE launching sandbox:
        // - In `preflight = "auto"` (default), when the shared daemon is Active and its end-to-end
        //   TLS/IP probe succeeded recently, verify local `tun0` + Fake-DNS + Gate liveness (~3 ms)
        //   instead of blocking every launch on another remote TLS round-trip.
        // - Otherwise (stale/unverified daemon, after reload, or `preflight = "always"`), run the
        //   full remote TLS probe to `check_host:check_port` and refresh daemon verification state.
        #[cfg(target_os = "linux")]
        {
            let hpid = ep.tun_holder_pid.context(
                "Shared egress daemon is running without an active Linux `tun0` holder; run `sc net restart`",
            )?;
            if use_fast_preflight {
                let local_timeout = check_timeout_sec.min(3).max(2);
                let tun_check = probe::probe_shared_tun_local_subprocess(
                    hpid,
                    &cfg.network.tun.gateway,
                    &check_host,
                    local_timeout,
                );
                let gate_check = async {
                    if let Some(sock) = ep.proxy_unix_sock.as_deref() {
                        probe::probe_unix_gate_alive(
                            std::path::Path::new(sock),
                            std::time::Duration::from_secs(local_timeout),
                        )
                        .await
                    } else {
                        Ok(())
                    }
                };
                tokio::try_join!(tun_check, gate_check).with_context(|| {
                    "Refusing to start sandbox: shared TUN or Gate is unresponsive (run `sc net status` or `sc net restart`)"
                })?;
            } else {
                probe::probe_shared_tun_subprocess(
                    hpid,
                    &cfg.network.tun.gateway,
                    &check_host,
                    check_port,
                    check_timeout_sec,
                )
                .await
                .with_context(|| {
                    format!(
                        "Refusing to start sandbox: TUN cannot reach {}:{} (check proxy config or run `sc net reload` / `sc net status`)",
                        check_host, check_port
                    )
                })?;
                let _ = send_control_request(
                    &ctl_sock,
                    &ControlRequest::RecordVerified {
                        config_fingerprint: ep.config_fingerprint.clone(),
                    },
                )
                .await;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let port = ep
                .proxy_tcp_port
                .context("Shared egress daemon is missing Gate TCP port")?;
            if use_fast_preflight {
                let local_timeout = std::time::Duration::from_secs(check_timeout_sec.min(3).max(2));
                probe::probe_tcp_gate_alive(port, ep.proxy_token.as_deref(), local_timeout)
                    .await
                    .context(
                        "Refusing to start sandbox: shared Gate TCP proxy is unresponsive (run `sc net status` or `sc net restart`)",
                    )?;
            } else {
                probe::probe_via_tcp_gate(
                    port,
                    ep.proxy_token.as_deref(),
                    &check_host,
                    check_port,
                    std::time::Duration::from_secs(check_timeout_sec),
                )
                .await
                .with_context(|| {
                    format!(
                        "Refusing to start sandbox: isolated egress cannot reach {}:{} (check proxy config or run `sc net reload` / `sc net status`)",
                        check_host, check_port
                    )
                })?;
                let _ = send_control_request(
                    &ctl_sock,
                    &ControlRequest::RecordVerified {
                        config_fingerprint: ep.config_fingerprint.clone(),
                    },
                )
                .await;
            }
        }

        let _client_guard = SharedClientGuard::register(&paths.run_dir, pid)?;
        cfg.network.stack = ep.network_stack;

        let spec = SandboxSpec::build(
            workspace,
            paths,
            target,
            cfg,
            ep.proxy_unix_sock.map(PathBuf::from),
            ep.proxy_tcp_port,
            ep.proxy_token,
            ep.tun_holder_pid,
            ep.resolv_conf_path.map(PathBuf::from),
        )?;

        return run_sandbox(&spec).await;
    }

    // Standalone per-session path (used when a one-off `--proxy` override is passed or `shared_egress = false`)
    if cfg.network.stack == SandboxNetStack::Tun && !cfg!(target_os = "linux") {
        eprintln!(
            "[sandbox-claude] note: rootless in-sandbox tun0 requires Linux network namespaces; using macOS isolated dual-protocol Gate proxy (HTTP + SOCKS5) with independent egress."
        );
        cfg.network.stack = SandboxNetStack::Proxy;
    }

    let sidecar_handle = if cfg.network.sidecar.enabled {
        let handle = start_sidecar(&cfg.network.sidecar, &paths.run_dir, &paths.logs_dir, pid)
            .await
            .context("failed to start isolated proxy sidecar")?;
        eprintln!(
            "[sandbox-claude] Isolated sidecar `{}` ({}) active -> {} (host proxy/TUN untouched; log: {})",
            handle.engine,
            handle.binary_path.display(),
            handle.display_url,
            handle.log_path.display()
        );
        Some(handle)
    } else {
        None
    };

    let effective_upstream = sidecar_handle
        .as_ref()
        .map(|h| h.upstream_url.as_str())
        .unwrap_or(cfg.network.upstream.as_str());

    let mut dialer_val = UpstreamDialer::from_config(
        effective_upstream,
        &cfg.network.bind_interface,
        cfg.network.block_private_ips,
    )?;
    if let Some(h) = &sidecar_handle {
        dialer_val.raw_label = h.label();
    }
    let shared_dialer = SharedDialer::new(Arc::new(dialer_val));

    let killswitch = KillSwitch::new(
        cfg.network.killswitch.enabled,
        cfg.network.killswitch.max_consecutive_failures,
        paths.killswitch_log_path(),
    );

    let watchdog_handle = start_watchdog(
        cfg.network.killswitch.clone(),
        shared_dialer.clone(),
        Arc::clone(&killswitch),
        None,
    )
    .await;

    let (raw_proxy_token, required_auth_header) = if cfg!(target_os = "macos") {
        let tok: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(24)
            .map(char::from)
            .collect();
        let hdr = format!("Basic {}", base64_encode(format!("gate:{}", tok).as_bytes()));
        (Some(tok), Some(hdr))
    } else {
        (None, None)
    };

    let shared_policy = SharedPolicy::new(Arc::new(ProxyPolicy {
        mode: cfg.network.mode,
        allow_domains: cfg.network.effective_allow_domains(),
        allow_ip_literals: cfg.network.allow_ip_literals,
        required_auth_token: required_auth_header,
        required_socks_password: raw_proxy_token.clone(),
        egress_log_path: paths.egress_log_path(),
        hide_sandbox_markers: cfg.privacy.enabled && cfg.privacy.hide_sandbox_markers,
    }));

    let proxy_handle = if cfg!(target_os = "linux") {
        let sock_path = paths.run_dir.join(format!("proxy-{}.sock", pid));
        start_unix_proxy(
            sock_path,
            shared_dialer.clone(),
            shared_policy.clone(),
            Arc::clone(&killswitch),
        )
        .await?
    } else {
        start_tcp_proxy(
            shared_dialer.clone(),
            shared_policy.clone(),
            Arc::clone(&killswitch),
        )
        .await?
    };

    let meta = SessionMeta {
        pid,
        is_shared_daemon: false,
        run_dir: paths.run_dir.clone(),
        workspace: workspace.to_string_lossy().into_owned(),
        claude_scope: paths.scope_label.clone(),
        shared_claude: paths.shared_claude,
        network_mode: cfg.network.mode,
        network_stack: cfg.network.stack,
        killswitch_cfg: cfg.network.killswitch.clone(),
        endpoint: None,
    };
    let control_handle = start_control_server(
        paths.session_control_socket(pid),
        meta,
        Arc::clone(&killswitch),
        shared_dialer.clone(),
        None,
        None,
    )
    .await?;

    // Preflight check for standalone session: verify egress reaches `claude.ai:443` before launching sandbox!
    let preflight_res = if killswitch.is_tripped() {
        let reason = killswitch
            .trip_reason()
            .unwrap_or_else(|| "kill-switch engaged".into());
        Err(anyhow::anyhow!(
            "TUN egress kill-switch tripped on startup ({})",
            reason
        ))
    } else if let Some(sock) = &proxy_handle.unix_socket {
        probe::probe_via_unix_gate(
            sock,
            &check_host,
            check_port,
            std::time::Duration::from_secs(check_timeout_sec),
        )
        .await
    } else if let Some(port) = proxy_handle.tcp_port {
        probe::probe_via_tcp_gate(
            port,
            raw_proxy_token.as_deref(),
            &check_host,
            check_port,
            std::time::Duration::from_secs(check_timeout_sec),
        )
        .await
    } else {
        Err(anyhow::anyhow!("missing Gate proxy endpoint for preflight check"))
    };

    if let Err(e) = preflight_res {
        control_handle.shutdown();
        watchdog_handle.shutdown();
        proxy_handle.shutdown();
        if let Some(sc) = sidecar_handle {
            sc.shutdown().await;
        }
        return Err(e).with_context(|| {
            format!(
                "Refusing to start sandbox: TUN cannot reach {}:{}",
                check_host, check_port
            )
        });
    }

    let spec = SandboxSpec::build(
        workspace,
        paths,
        target,
        cfg,
        proxy_handle.unix_socket.clone(),
        proxy_handle.tcp_port,
        raw_proxy_token,
        None,
        None,
    )?;

    let exit_code = run_sandbox(&spec).await;

    control_handle.shutdown();
    watchdog_handle.shutdown();
    proxy_handle.shutdown();
    if let Some(sc) = sidecar_handle {
        sc.shutdown().await;
    }

    exit_code
}

async fn run_net_command(cfg: &Config, cfg_path: &std::path::Path, action: NetAction) -> Result<i32> {
    let root = data_root()?;
    let run_dir = root.join("run");
    let logs_dir = root.join("logs");

    match action {
        NetAction::Up => {
            cfg.network.validate_tun_configured()?;
            let ep = ensure_shared_daemon(cfg, cfg_path, &run_dir, &logs_dir).await?;
            println!(
                "Shared egress daemon is running (PID={}, stack={}, tun_holder={:?})",
                ep.daemon_pid, ep.network_stack, ep.tun_holder_pid
            );
            return Ok(0);
        }
        NetAction::Down => {
            let stopped = stop_shared_daemon(&run_dir).await?;
            if stopped {
                println!("Shared egress daemon stopped.");
            } else {
                println!("Shared egress daemon was not running.");
            }
            return Ok(0);
        }
        NetAction::Reload => {
            cfg.network.validate_tun_configured()?;
            let ctl_sock = daemon_ctl_socket(&run_dir);
            if query_live_daemon_endpoint(&run_dir).await.is_none() {
                println!("Shared egress daemon is not running; starting it now...");
                let ep = ensure_shared_daemon(cfg, cfg_path, &run_dir, &logs_dir).await?;
                println!(
                    "Shared egress daemon started (PID={}, stack={}, tun_holder={:?})",
                    ep.daemon_pid, ep.network_stack, ep.tun_holder_pid
                );
                return Ok(0);
            }
            let resp = send_control_request(&ctl_sock, &ControlRequest::Reload).await?;
            println!("{}", resp.message);
            return Ok(if resp.ok { 0 } else { 1 });
        }
        NetAction::Restart => {
            cfg.network.validate_tun_configured()?;
            let active = count_active_shared_clients(&run_dir);
            if active > 0 {
                eprintln!(
                    "[sandbox-claude] warning: {} sandbox(es) are attached to the shared egress daemon; recreating `tun0` will interrupt their existing TUN namespace (use `sc net reload` to hot-reload proxy/sidecar without breaking `tun0`).",
                    active
                );
            }
            let _ = stop_shared_daemon(&run_dir).await?;
            let ep = ensure_shared_daemon(cfg, cfg_path, &run_dir, &logs_dir).await?;
            println!(
                "Shared egress daemon restarted (PID={}, stack={}, tun_holder={:?})",
                ep.daemon_pid, ep.network_stack, ep.tun_holder_pid
            );
            return Ok(0);
        }
        _ => {}
    }

    let filter_pid = match &action {
        NetAction::Status => None,
        NetAction::Cut { pid, .. } | NetAction::Resume { pid, .. } => *pid,
        NetAction::Up | NetAction::Down | NetAction::Reload | NetAction::Restart => unreachable!(),
    };
    let sessions = list_active_session_sockets(&run_dir, filter_pid);
    if sessions.is_empty() {
        println!("No active sandbox-claude egress daemon or sessions found.");
        return Ok(0);
    }

    let req = match action {
        NetAction::Status => ControlRequest::Status,
        NetAction::Cut { reason, .. } => ControlRequest::Cut { reason },
        NetAction::Resume { force, .. } => ControlRequest::Resume { force },
        NetAction::Up | NetAction::Down | NetAction::Reload | NetAction::Restart => unreachable!(),
    };

    let mut all_ok = true;
    for (pid, sock) in sessions {
        match send_control_request(&sock, &req).await {
            Ok(resp) => {
                if !resp.ok {
                    all_ok = false;
                }
                if let Some(st) = resp.status {
                    let role = if st.is_shared_daemon {
                        format!("[SHARED EGRESS sandboxes={}]", st.attached_sandboxes)
                    } else {
                        "[STANDALONE]".to_string()
                    };
                    println!(
                        "{} PID={} state={:?} stack={} mode={} upstream={} active_conns={} allowed={} blocked={}",
                        role,
                        st.pid,
                        st.killswitch.state,
                        st.network_stack,
                        st.network_mode,
                        st.upstream,
                        st.killswitch.active_connections,
                        st.killswitch.allowed_requests,
                        st.killswitch.blocked_requests,
                    );
                    if let Some(hpid) = st.tun_holder_pid {
                        println!("  shared_tun_holder: PID {}", hpid);
                    }
                    if let Some(reason) = st.killswitch.reason {
                        println!("  killswitch_reason: {}", reason);
                    }
                    if let Some(ip) = st.killswitch.pinned_egress_ip {
                        println!("  pinned_egress_ip:  {}", ip);
                    }
                    if !st.is_shared_daemon {
                        println!("  claude_scope:      {}", st.claude_scope);
                        println!("  workspace:         {}", st.workspace);
                    }
                    if !matches!(req, ControlRequest::Status) {
                        println!("  result:            {}", resp.message);
                    }
                } else {
                    println!("PID={}: {}", pid, resp.message);
                }
            }
            Err(e) => {
                all_ok = false;
                eprintln!("PID={}: failed to contact control socket: {}", pid, e);
            }
        }
    }

    Ok(if all_ok { 0 } else { 1 })
}

fn current_day_log_path(logs_dir: &std::path::Path, killswitch_only: bool) -> PathBuf {
    let day = chrono::Local::now().format("%Y%m%d");
    if killswitch_only {
        logs_dir.join(format!("killswitch-{}.log", day))
    } else {
        logs_dir.join(format!("egress-{}.log", day))
    }
}

fn stdout_use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("FORCE_COLOR")
        .map(|v| !v.is_empty() && v != "0")
        .unwrap_or(false)
    {
        return true;
    }
    unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
}

fn stderr_use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("FORCE_COLOR")
        .map(|v| !v.is_empty() && v != "0")
        .unwrap_or(false)
    {
        return true;
    }
    unsafe { libc::isatty(libc::STDERR_FILENO) == 1 }
}

fn is_ymd_hms_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 19 {
        return false;
    }
    b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b' '
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
}

/// Splits a log line into normalized `YYYY-MM-DD HH:MM:SS` timestamp and remaining body.
/// Supports both new `YYYY-MM-DD HH:MM:SS ...` lines and legacy RFC3339 timestamps.
fn split_log_timestamp(line: &str) -> Option<(String, &str)> {
    if is_ymd_hms_prefix(line) {
        let rest = line[19..].strip_prefix(' ')?;
        return Some((line[..19].to_string(), rest.trim_start()));
    }
    let (ts_tok, rest) = line.split_once(' ')?;
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts_tok) {
        return Some((dt.format("%Y-%m-%d %H:%M:%S").to_string(), rest.trim_start()));
    }
    None
}

fn simplify_egress_detail(action: &str, target: &str, detail: &str) -> String {
    let trimmed = detail.trim();
    if matches!(action, "ALLOWED" | "ALLOW") {
        if let Some(after_sidecar) = trimmed.strip_prefix("sidecar:") {
            if let Some((engine, _)) = after_sidecar.split_once('(') {
                let eng = engine.trim();
                if !eng.is_empty() {
                    return format!("via {}", eng);
                }
            }
        }
        if trimmed.starts_with("socks5")
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("direct")
        {
            return format!("via {}", trimmed);
        }
        return trimmed.to_string();
    }

    if action == "BLOCKED" {
        let host = target.split(':').next().unwrap_or(target);
        let suffix = format!(": {}", host);
        if let Some(stripped) = trimmed.strip_suffix(&suffix) {
            return stripped.to_string();
        }
    }

    trimmed.to_string()
}

fn format_log_line(raw_line: &str, use_color: bool) -> String {
    // Logs written by older versions may still carry raw control characters from the sandbox.
    let raw_line = proxy::sanitize_log_text(raw_line);
    let raw_line = raw_line.as_ref();
    let Some((ts, rest)) = split_log_timestamp(raw_line) else {
        return raw_line.to_string();
    };

    let Some(after_open) = rest.strip_prefix('[') else {
        return if use_color {
            format!("\x1b[90m{}\x1b[0m  {}", ts, rest)
        } else {
            format!("{}  {}", ts, rest)
        };
    };
    let Some((tag, after_tag)) = after_open.split_once(']') else {
        return if use_color {
            format!("\x1b[90m{}\x1b[0m  {}", ts, rest)
        } else {
            format!("{}  {}", ts, rest)
        };
    };
    let body = after_tag.trim_start();

    // 1. Kill-switch event line: `killed=<N> reason=<R>`
    if let Some(after_killed) = body.strip_prefix("killed=") {
        if let Some((killed_str, reason)) = after_killed.split_once(" reason=") {
            let killed_num: usize = killed_str.trim().parse().unwrap_or(0);
            let killed_col = format!("killed={:<2}", killed_str.trim());
            let (badge_plain, badge_color) = match tag {
                "TRIPPED" => ("! TRIPPED", "\x1b[1;31m"),
                "RESUMED" => ("✓ RESUMED", "\x1b[1;32m"),
                _ => ("• EVENT  ", "\x1b[1;33m"),
            };
            if use_color {
                let killed_ansi = if killed_num > 0 { "\x1b[1;33m" } else { "\x1b[90m" };
                return format!(
                    "\x1b[90m{}\x1b[0m  {}{}\x1b[0m  {}{}\x1b[0m  {}",
                    ts, badge_color, badge_plain, killed_ansi, killed_col, reason
                );
            } else {
                return format!("{}  {}  {}  {}", ts, badge_plain, killed_col, reason);
            }
        }
    }

    // 2. Egress decision line: `<METHOD> <TARGET> (<DETAIL>)`
    if let Some((method, after_method)) = body.split_once(' ') {
        let after_method = after_method.trim_start();
        let (target, detail_opt) = if let Some(no_close) = after_method.strip_suffix(')') {
            if let Some((t, d)) = no_close.split_once(" (") {
                (t.trim(), Some(d))
            } else {
                (after_method, None)
            }
        } else {
            (after_method, None)
        };

        let (badge_plain, badge_color, detail_color, bold_target) = match tag {
            "ALLOWED" | "ALLOW" => ("✓ ALLOWED", "\x1b[32m", "\x1b[90m", false),
            "BLOCKED" => ("✗ BLOCKED", "\x1b[1;31m", "\x1b[31m", true),
            "KILLSWITCH" => ("! KILLSW ", "\x1b[1;35m", "\x1b[35m", true),
            "UPSTREAM_ERR" => ("! UPSTRM ", "\x1b[1;33m", "\x1b[33m", true),
            "DIAL_ERR" => ("• DIAL   ", "\x1b[33m", "\x1b[90m", false),
            _ => ("• OTHER  ", "\x1b[36m", "\x1b[90m", false),
        };

        let detail = detail_opt
            .map(|d| simplify_egress_detail(tag, target, d))
            .unwrap_or_default();

        if use_color {
            let target_part = if bold_target {
                format!("\x1b[1m{:<30}\x1b[0m", target)
            } else {
                format!("{:<30}", target)
            };
            if detail.is_empty() {
                return format!(
                    "\x1b[90m{}\x1b[0m  {}{}\x1b[0m  \x1b[36m{:<7}\x1b[0m  {}",
                    ts, badge_color, badge_plain, method, target_part
                );
            }
            return format!(
                "\x1b[90m{}\x1b[0m  {}{}\x1b[0m  \x1b[36m{:<7}\x1b[0m  {}  {}{}\x1b[0m",
                ts, badge_color, badge_plain, method, target_part, detail_color, detail
            );
        } else {
            if detail.is_empty() {
                return format!("{}  {}  {:<7}  {}", ts, badge_plain, method, target);
            }
            return format!(
                "{}  {}  {:<7}  {:<30}  {}",
                ts, badge_plain, method, target, detail
            );
        }
    }

    if use_color {
        format!("\x1b[90m{}\x1b[0m  [{}] {}", ts, tag, body)
    } else {
        format!("{}  [{}] {}", ts, tag, body)
    }
}

struct LogTailer {
    current_path: PathBuf,
    file: Option<std::fs::File>,
    file_id: Option<(u64, u64)>,
    offset: u64,
    pending_buf: Vec<u8>,
    blocked_only: bool,
    killswitch_only: bool,
    max_initial_lines: usize,
    use_color: bool,
}

impl LogTailer {
    fn new(
        initial_path: PathBuf,
        blocked_only: bool,
        killswitch_only: bool,
        max_initial_lines: usize,
        use_color: bool,
    ) -> Self {
        Self {
            current_path: initial_path,
            file: None,
            file_id: None,
            offset: 0,
            pending_buf: Vec::new(),
            blocked_only,
            killswitch_only,
            max_initial_lines,
            use_color,
        }
    }

    fn matches_filter(&self, line: &str) -> bool {
        if self.blocked_only && !self.killswitch_only {
            line.contains("[BLOCKED]") || line.contains("[KILLSWITCH]")
        } else {
            true
        }
    }

    fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }

    fn open_file(&mut self, path: &std::path::Path) -> std::io::Result<bool> {
        match std::fs::File::open(path) {
            Ok(f) => {
                let meta = f.metadata()?;
                self.current_path = path.to_path_buf();
                self.file_id = Some(Self::file_identity(&meta));
                self.file = Some(f);
                self.offset = 0;
                self.pending_buf.clear();
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Reads the existing file (if present), prints up to `max_initial_lines` matching lines,
    /// and positions the tailer at EOF for subsequent `poll_once` calls.
    fn initial_read(
        &mut self,
        out: &mut impl std::io::Write,
        follow: bool,
    ) -> std::io::Result<bool> {
        use std::io::Read;

        let path = self.current_path.clone();
        if !self.open_file(&path)? {
            return Ok(false);
        }

        let mut raw = Vec::new();
        if let Some(f) = self.file.as_mut() {
            f.read_to_end(&mut raw)?;
        }
        self.offset = raw.len() as u64;

        let complete_slice = if follow {
            match raw.iter().rposition(|&b| b == b'\n') {
                Some(pos) => {
                    self.pending_buf.extend_from_slice(&raw[pos + 1..]);
                    &raw[..=pos]
                }
                None => {
                    self.pending_buf.extend_from_slice(&raw);
                    &[][..]
                }
            }
        } else {
            &raw[..]
        };

        if self.max_initial_lines > 0 && !complete_slice.is_empty() {
            let text = String::from_utf8_lossy(complete_slice);
            let filtered: Vec<&str> = text
                .lines()
                .filter(|line| self.matches_filter(line))
                .collect();
            let start = filtered.len().saturating_sub(self.max_initial_lines);
            for line in &filtered[start..] {
                writeln!(out, "{}", format_log_line(line, self.use_color))?;
            }
            out.flush()?;
        }

        Ok(true)
    }

    fn emit_complete_pending(&mut self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        let Some(last_nl) = self.pending_buf.iter().rposition(|&b| b == b'\n') else {
            return Ok(());
        };
        let mut wrote_any = false;
        {
            let slice = &self.pending_buf[..last_nl];
            for raw_line in slice.split(|&b| b == b'\n') {
                let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                let line = String::from_utf8_lossy(trimmed);
                if self.matches_filter(&line) {
                    writeln!(out, "{}", format_log_line(&line, self.use_color))?;
                    wrote_any = true;
                }
            }
        }
        self.pending_buf.drain(..=last_nl);
        if wrote_any {
            out.flush()?;
        }
        Ok(())
    }

    fn flush_partial_pending(&mut self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        if self.pending_buf.is_empty() {
            return Ok(());
        }
        let trimmed = self
            .pending_buf
            .strip_suffix(b"\r")
            .unwrap_or(&self.pending_buf);
        let line = String::from_utf8_lossy(trimmed).into_owned();
        self.pending_buf.clear();
        if self.matches_filter(&line) {
            writeln!(out, "{}", format_log_line(&line, self.use_color))?;
            out.flush()?;
        }
        Ok(())
    }

    fn drain_open_file(&mut self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        use std::io::{Read, Seek, SeekFrom};

        let mut chunk = Vec::new();
        if let Some(f) = self.file.as_mut() {
            f.seek(SeekFrom::Start(self.offset))?;
            f.read_to_end(&mut chunk)?;
        }
        if !chunk.is_empty() {
            self.offset += chunk.len() as u64;
            self.pending_buf.extend_from_slice(&chunk);
            self.emit_complete_pending(out)?;
        }
        Ok(())
    }

    /// Checks for new log data, file creation, truncation, inode replacement, or daily rollover.
    /// Returns `Ok(Some(new_path))` when switched to a new daily log file.
    fn poll_once(
        &mut self,
        target_path: &std::path::Path,
        out: &mut impl std::io::Write,
    ) -> std::io::Result<Option<PathBuf>> {
        let mut switched_to = None;

        // 1. Handle daily rollover when date changes.
        if target_path != self.current_path {
            if self.file.is_some() {
                let _ = self.drain_open_file(out);
            }
            if target_path.exists() {
                let _ = self.flush_partial_pending(out);
                if self.open_file(target_path)? {
                    switched_to = Some(target_path.to_path_buf());
                    self.drain_open_file(out)?;
                    return Ok(switched_to);
                }
            } else if self.file.is_none() {
                self.current_path = target_path.to_path_buf();
            }
        }

        // 2. If waiting for the file to appear, try opening it from offset 0.
        if self.file.is_none() {
            let path = self.current_path.clone();
            if self.open_file(&path)? {
                self.drain_open_file(out)?;
            }
            return Ok(switched_to);
        }

        // 3. Detect replacement (inode change), deletion, or truncation.
        match std::fs::metadata(&self.current_path) {
            Ok(meta) => {
                if Some(Self::file_identity(&meta)) != self.file_id {
                    self.drain_open_file(out)?;
                    self.flush_partial_pending(out)?;
                    let path = self.current_path.clone();
                    if self.open_file(&path)? {
                        self.drain_open_file(out)?;
                    }
                    return Ok(switched_to);
                }
                if meta.len() < self.offset {
                    self.offset = 0;
                    self.pending_buf.clear();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _ = self.drain_open_file(out);
                let _ = self.flush_partial_pending(out);
                self.file = None;
                self.file_id = None;
                self.offset = 0;
                return Ok(switched_to);
            }
            Err(e) => return Err(e),
        }

        // 4. Read and emit any appended lines.
        self.drain_open_file(out)?;
        Ok(switched_to)
    }
}

fn stdout_peer_closed() -> bool {
    let mut pfd = libc::pollfd {
        fd: libc::STDOUT_FILENO,
        events: 0,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
}

async fn run_logs(
    blocked_only: bool,
    killswitch_only: bool,
    max_lines: usize,
    follow: bool,
) -> Result<i32> {
    let logs_dir = data_root()?.join("logs");
    let initial_path = current_day_log_path(&logs_dir, killswitch_only);
    let use_color = stdout_use_color();
    let err_color = stderr_use_color();
    let log_kind = if killswitch_only {
        "kill-switch logs"
    } else if blocked_only {
        "blocked egress logs"
    } else {
        "egress logs"
    };
    let mut tailer = LogTailer::new(
        initial_path.clone(),
        blocked_only,
        killswitch_only,
        max_lines,
        use_color,
    );

    if follow {
        if initial_path.exists() {
            if err_color {
                eprintln!(
                    "\x1b[90m── Following {} ({}) · Ctrl+C to exit ──\x1b[0m",
                    log_kind,
                    initial_path.display()
                );
            } else {
                eprintln!(
                    "Following {} ({}) (Ctrl+C to exit)...",
                    log_kind,
                    initial_path.display()
                );
            }
        } else if err_color {
            eprintln!(
                "\x1b[90m── Waiting for {} ({}) · Ctrl+C to exit ──\x1b[0m",
                log_kind,
                initial_path.display()
            );
        } else {
            eprintln!(
                "Waiting for {} ({}) (Ctrl+C to exit)...",
                log_kind,
                initial_path.display()
            );
        }
    }

    let existed = {
        let mut stdout = std::io::stdout().lock();
        match tailer.initial_read(&mut stdout, follow) {
            Ok(found) => found,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(0),
            Err(e) => return Err(e.into()),
        }
    };

    if !follow {
        if !existed {
            println!("No log file yet at {}", initial_path.display());
        }
        return Ok(0);
    }

    let mut sigint =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut ticker = tokio::time::interval(std::time::Duration::from_millis(150));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so we wait one interval before polling again.
    ticker.tick().await;

    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            _ = ticker.tick() => {
                if stdout_peer_closed() {
                    break;
                }
                let target_path = current_day_log_path(&logs_dir, killswitch_only);
                let switched = {
                    let mut stdout = std::io::stdout().lock();
                    match tailer.poll_once(&target_path, &mut stdout) {
                        Ok(sw) => sw,
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(0),
                        Err(e) => return Err(e.into()),
                    }
                };
                if let Some(new_path) = switched {
                    eprintln!("Switched to new log file {}", new_path.display());
                }
            }
        }
    }

    Ok(0)
}

/// `sc doctor`: lists bind-mount sources of the current directory's launch plan that reveal the
/// host user through the sandbox's `/proc/self/mountinfo` (informational, never fails doctor).
#[cfg(target_os = "linux")]
fn doctor_mountinfo_exposure(cfg: &Config) {
    let inspect = || -> Result<Vec<sandbox::linux::ExposedBindSource>> {
        let workspace = std::env::current_dir()?;
        let paths = GatePaths::resolve(cfg.claude.shared, &cfg.claude.pool, None, &workspace)?;
        let target = match resolve_claude_binary(cfg.claude.binary.as_deref()) {
            Ok(resolved) => SandboxTarget::Claude {
                resolved,
                args: Vec::new(),
            },
            Err(_) => SandboxTarget::Shell { args: Vec::new() },
        };
        let spec = SandboxSpec::build_for_inspection(workspace, paths, target, cfg.clone())?;
        sandbox::linux::inspect_mountinfo_exposure(&spec)
    };
    match inspect() {
        Ok(exposed) if exposed.is_empty() => {
            println!("Mountinfo paths:   OK (no bind source reveals the host user)");
        }
        Ok(exposed) => {
            println!(
                "Mountinfo paths:   {} bind source(s) reveal the host user in the sandbox's /proc/self/mountinfo:",
                exposed.len()
            );
            for e in &exposed {
                println!("                   {} -> {}", e.host_path, e.guest_path);
            }
            println!(
                "                   (kernel behaviour, cannot be hidden inside the sandbox; only sources whose resolved \
                 path is outside $HOME and free of the username stay neutral)"
            );
        }
        Err(e) => println!("Mountinfo paths:   not checked ({:#})", e),
    }
}

async fn run_doctor(cfg: &Config, cfg_path: &std::path::Path) -> Result<i32> {
    println!("sandbox-claude doctor");
    println!("---------------------");
    println!("OS / Arch:         {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    println!(
        "Config file:       {} ({})",
        cfg_path.display(),
        if cfg_path.exists() {
            "loaded"
        } else {
            "using defaults; run `sc init` to create"
        }
    );
    let effective_pdir = cfg_path
        .parent()
        .map(|p| p.join("proxies"))
        .or_else(|| proxies_dir().ok());
    if let Some(pdir) = effective_pdir {
        println!("Proxy configs dir: {}", pdir.display());
    }
    println!(
        ".claude scope:     {} (always isolated from host ~/.claude)",
        if cfg.claude.shared {
            format!(
                "account `{}` (startup picker: {})",
                cfg.claude.pool, cfg.claude.account_prompt
            )
        } else {
            "isolated per-sandbox".into()
        }
    );
    let mut ok = true;

    // Sandbox language & timezone (independent of `[privacy]`; resolved for the active backend)
    let locale = cfg.effective_sandbox_locale_for_backend();
    let timezone = cfg.effective_sandbox_timezone_for_backend();
    match cfg.validate_sandbox_locale_timezone() {
        Ok(()) => {
            let locale_note = match sandbox::host_locale_available(&locale) {
                Some(true) => " (available on host)",
                Some(false) => {
                    " (NOT available on host: programs fall back to C/POSIX; on Linux run `locale-gen <locale>`, on macOS pick a name from `locale -a`)"
                }
                None => "",
            };
            println!(
                "Sandbox locale:    {} (source: {})",
                if locale.is_empty() {
                    "inherit host".to_string()
                } else {
                    format!("{}{}", locale, locale_note)
                },
                cfg.sandbox_locale_source(),
            );
            let tz_note = match sandbox::host_timezone_available(&timezone) {
                Some(true) => " (zoneinfo found on host)",
                Some(false) => {
                    " (NOT found in host zoneinfo: only the `TZ` env var is set, `/etc/localtime` is left untouched)"
                }
                None => "",
            };
            println!(
                "Sandbox timezone:  {} (source: {})",
                if timezone.is_empty() {
                    "inherit host".to_string()
                } else {
                    format!("{}{}", timezone, tz_note)
                },
                cfg.sandbox_timezone_source(),
            );
        }
        Err(e) => {
            ok = false;
            println!("Sandbox locale/tz: INVALID ({:#})", e);
        }
    }

    if let Ok(root) = data_root() {
        if let Ok(accounts) = account::list_accounts(&root, &cfg.claude.pool) {
            if !accounts.is_empty() {
                let summary: Vec<String> = accounts
                    .iter()
                    .map(|a| {
                        let mark = if a.is_default { "*" } else { "" };
                        format!("{}{} [{}]", mark, a.name, a.status_summary())
                    })
                    .collect();
                println!("Claude accounts:   {}", summary.join(", "));
            }
        }
        if let Some(home) = dirs::home_dir() {
            // Guest paths are only shown for diagnostics here, so a placeholder guest home is enough.
            match sandbox::resolve_mounts_for(
                &cfg.filesystem.mounts,
                &home,
                std::path::Path::new("/home/sandbox"),
                &root,
            ) {
                Ok(mounts) if mounts.is_empty() => {
                    println!("Dir mounts:        none (`[[filesystem.mounts]]` is empty or all disabled)");
                }
                Ok(mounts) => {
                    println!("Dir mounts:        {} active", mounts.len());
                    for m in &mounts {
                        println!(
                            "                   [{}] {} -> {}",
                            m.mode,
                            m.host_path.display(),
                            m.guest_path.display()
                        );
                    }
                }
                Err(e) => {
                    println!("Dir mounts:        INVALID ({:#})", e);
                    ok = false;
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        match which_in_path("bwrap") {
            Some(p) => println!("Sandbox backend:   OK (bubblewrap at {})", p.display()),
            None => {
                ok = false;
                println!("Sandbox backend:   MISSING (`bwrap` not found; install bubblewrap)");
            }
        }
        for line in sandbox::linux::kernel_hardening_report() {
            if line.contains("launches are refused") {
                ok = false;
            }
            println!("{line}");
        }
        // Check unprivileged user namespace availability (Ubuntu 24.04+ AppArmor / hardened kernels)
        let apparmor_restrict = std::fs::read_to_string(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
        )
        .ok()
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
        let unpriv_clone = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            .ok()
            .map(|s| s.trim() == "0")
            .unwrap_or(false);
        if unpriv_clone {
            ok = false;
            println!(
                "Unprivileged userns: DISABLED (kernel.unprivileged_userns_clone=0; rootless bwrap & tun0 will fail)"
            );
        } else if apparmor_restrict {
            println!(
                "Unprivileged userns: RESTRICTED by AppArmor (kernel.apparmor_restrict_unprivileged_userns=1; \
                 if `__tun-holder` fails with EPERM, add an AppArmor profile for `sandbox-claude` or set the sysctl to 0)"
            );
        } else {
            println!("Unprivileged userns: OK");
        }
        println!(
            "Device privacy:    {} (os_id={}, hw_proc={}, hide_markers={}, virtual_ws={})",
            if cfg.privacy.enabled { "ENABLED" } else { "disabled" },
            cfg.privacy.mask_os_identity,
            cfg.privacy.mask_hardware_info,
            cfg.privacy.hide_sandbox_markers,
            cfg.privacy.virtual_workspace,
        );
        doctor_mountinfo_exposure(cfg);
        if cfg.privacy.enabled {
            let custom_cas = sandbox::linux::inspect_local_ca_anchors();
            if !custom_cas.is_empty() {
                println!(
                    "Host CA anchors:   {} local CA file(s) visible via /etc/ssl & /etc/ca-certificates (e.g. {}; mkcert/corporate CAs may embed username/hostname)",
                    custom_cas.len(),
                    custom_cas[0].display(),
                );
            }
            if locale.is_empty() || timezone.is_empty() {
                println!(
                    "Privacy notice:    locale/timezone currently inherit host; set `[sandbox] locale` & `timezone` in config.toml if you want neutral values"
                );
            }
        }
        let tun_dev = std::path::Path::new("/dev/net/tun");
        match std::fs::OpenOptions::new().read(true).write(true).open(tun_dev) {
            Ok(_) => {
                println!("Rootless TUN dev:  OK (/dev/net/tun readable & writable)");
            }
            Err(e) => {
                ok = false;
                println!(
                    "Rootless TUN dev:  UNAVAILABLE (/dev/net/tun cannot be opened O_RDWR: {}; launches require TUN)",
                    e
                );
            }
        }
        let xvfb = which_in_path("Xvfb");
        let wm = ["openbox", "fluxbox"]
            .iter()
            .find_map(|c| which_in_path(c));
        let browser = ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"]
            .iter()
            .find_map(|c| which_in_path(c));
        let fonts_ok = std::path::Path::new("/etc/fonts").is_dir();
        if cfg.ui.enabled && xvfb.is_none() {
            ok = false;
        }
        println!(
            "UI / Computer Use: {} ({}x{}, shm={}MiB, mcp={}; Xvfb={}, wm={}, browser={}, /etc/fonts={})",
            if cfg.ui.enabled { "ENABLED" } else { "disabled (use `sc --ui` or `[ui] enabled = true`)" },
            cfg.ui.width,
            cfg.ui.height,
            cfg.ui.shm_size_mb,
            if cfg.ui.auto_register_mcp { "auto" } else { "manual" },
            xvfb.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "MISSING".to_string()),
            wm.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "none".to_string()),
            browser.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "none".to_string()),
            if fonts_ok { "OK" } else { "missing" },
        );
    }

    #[cfg(target_os = "macos")]
    {
        match cfg.macos.backend {
            MacOsBackend::Seatbelt => {
                let sb = std::path::Path::new("/usr/bin/sandbox-exec");
                if sb.exists() {
                    println!("Sandbox backend:   OK (macOS Seatbelt /usr/bin/sandbox-exec)");
                } else {
                    ok = false;
                    println!("Sandbox backend:   MISSING (/usr/bin/sandbox-exec not found)");
                }
            }
            MacOsBackend::Microvm => {
                match sandbox::macos_vm::resolve_microvm_binary(&cfg.macos.microvm) {
                    Ok(bin) => println!(
                        "Sandbox backend:   OK (macOS Apple Virtualization.framework MicroVM via `{}` at {})",
                        cfg.macos.microvm.engine,
                        bin.display()
                    ),
                    Err(e) => {
                        ok = false;
                        println!("Sandbox backend:   MISSING ({})", e);
                    }
                }
                println!(
                    "MicroVM hardware:  cpus={}, mem={}MiB, disk={}GiB, mac={}, isolate_net={}, rosetta={}",
                    if cfg.macos.microvm.cpus == 0 {
                        "auto".to_string()
                    } else {
                        cfg.macos.microvm.cpus.to_string()
                    },
                    if cfg.macos.microvm.memory_mib == 0 {
                        "auto".to_string()
                    } else {
                        cfg.macos.microvm.memory_mib.to_string()
                    },
                    cfg.macos.microvm.disk_gib,
                    if cfg.macos.microvm.mac_address.trim().is_empty() {
                        "auto(per-account)"
                    } else {
                        cfg.macos.microvm.mac_address.trim()
                    },
                    cfg.macos.microvm.isolate_network,
                    cfg.macos.microvm.rosetta,
                );
            }
        }
    }

    if cfg!(target_os = "macos") && cfg.macos.backend == MacOsBackend::Microvm {
        println!(
            "Claude binary:     GUEST-MANAGED (runs Linux `claude` inside Apple Virtualization.framework MicroVM)"
        );
    } else {
        match resolve_claude_binary(cfg.claude.binary.as_deref()) {
            Ok(res) => {
                println!(
                    "Claude binary:     OK ({} -> {})",
                    res.original_path.display(),
                    res.real_path.display()
                );
            }
            Err(e) => {
                ok = false;
                println!("Claude binary:     MISSING ({})", e);
            }
        }
    }

    match UpstreamDialer::from_config(
        &cfg.network.upstream,
        &cfg.network.bind_interface,
        cfg.network.block_private_ips,
    ) {
        Ok(dialer) => {
            let egress_label = if cfg.network.sidecar.enabled {
                format!("sidecar:{}", cfg.network.sidecar.engine)
            } else if cfg.network.upstream.trim().is_empty()
                && cfg.network.bind_interface.trim().is_empty()
            {
                "unconfigured".to_string()
            } else {
                dialer.raw_label.clone()
            };
            println!(
                "Independent net:   shared_egress={}, stack={}, mode={}, egress={}, bind_if={:?}, killswitch={} (watch_host={}, recovery={})",
                cfg.network.shared_egress,
                cfg.network.stack,
                cfg.network.mode,
                egress_label,
                cfg.network.bind_interface,
                cfg.network.killswitch.enabled,
                cfg.network.killswitch.watch_host_network,
                cfg.network.killswitch.recovery,
            );
        }
        Err(e) => {
            ok = false;
            println!("Independent net:   INVALID CONFIG ({})", e);
        }
    }

    match cfg.network.validate_tun_configured() {
        Ok(()) => println!("Launch gate:       OK (TUN stack + dedicated egress configured)"),
        Err(e) => {
            ok = false;
            println!("Launch gate:       NOT READY ({:#})", e);
        }
    }

    let engines = discover_installed_engines();
    if engines.is_empty() {
        println!("Sidecar engines:   none found in PATH (supported: sing-box, mihomo, clash, xray)");
    } else {
        let list: Vec<String> = engines
            .iter()
            .map(|(e, p)| format!("{} ({})", e, p.display()))
            .collect();
        println!("Sidecar engines:   {}", list.join(", "));
    }
    if cfg.network.sidecar.enabled {
        match resolve_sidecar_binary(&cfg.network.sidecar) {
            Ok(bin) => {
                println!(
                    "Sidecar binary:    OK (engine={}, bin={})",
                    cfg.network.sidecar.engine,
                    bin.display()
                );
            }
            Err(e) => {
                ok = false;
                println!("Sidecar binary:    INVALID ({})", e);
            }
        }
        let sc_cfg_raw = cfg.network.sidecar.config.trim();
        if sc_cfg_raw.is_empty() {
            ok = false;
            println!("Sidecar config:    MISSING (`network.sidecar.config` is empty)");
        } else {
            let sc_path = sidecar::expand_tilde(sc_cfg_raw);
            match std::fs::read_to_string(&sc_path) {
                Ok(raw) => {
                    if cfg.network.sidecar.sanitize_config {
                        match sidecar::sanitize_engine_config(
                            cfg.network.sidecar.engine,
                            &raw,
                            18080,
                        ) {
                            Ok(_) => println!(
                                "Sidecar config:    OK ({}, sanitize=true)",
                                sc_path.display()
                            ),
                            Err(e) => {
                                ok = false;
                                println!(
                                    "Sidecar config:    INVALID ({}: {:#})",
                                    sc_path.display(),
                                    e
                                );
                            }
                        }
                    } else {
                        let inbound = cfg.network.sidecar.inbound_url.trim();
                        if inbound.is_empty() {
                            ok = false;
                            println!(
                                "Sidecar config:    INVALID ({}: `inbound_url` must be set when `sanitize_config = false`)",
                                sc_path.display()
                            );
                        } else if let Err(e) = UpstreamDialer::from_config(
                            inbound,
                            &cfg.network.bind_interface,
                            cfg.network.block_private_ips,
                        ) {
                            ok = false;
                            println!(
                                "Sidecar config:    INVALID (`inbound_url` invalid: {:#})",
                                e
                            );
                        } else {
                            println!(
                                "Sidecar config:    OK ({}, sanitize=false, inbound={})",
                                sc_path.display(),
                                sidecar::redact_url_credentials(inbound)
                            );
                        }
                    }
                }
                Err(e) => {
                    ok = false;
                    println!(
                        "Sidecar config:    UNREADABLE ({}: {})",
                        sc_path.display(),
                        e
                    );
                }
            }
        }
    }

    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_log_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sandbox-claude-log-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn log_tailer_streams_appended_and_partial_lines_with_filter() {
        let dir = temp_log_dir("stream");
        let path = dir.join("egress-20261204.log");
        std::fs::write(
            &path,
            "2026-12-04T00:00:01Z [ALLOW] CONNECT a.com:443 (ok)\n\
             2026-12-04T00:00:02Z [BLOCKED] CONNECT bad1.com:443 (denied)\n\
             2026-12-04T00:00:03Z [BLOCKED] CONNECT bad2.com:443 (denied)\n\
             2026-12-04T00:00:04Z [KILLSWITCH] CONNECT bad3.com:443 (cut)\n",
        )
        .unwrap();

        let mut tailer = LogTailer::new(path.clone(), true, false, 2, false);
        let mut out = Vec::new();
        assert!(tailer.initial_read(&mut out, true).unwrap());
        let initial = String::from_utf8(out.clone()).unwrap();
        assert_eq!(
            initial,
            format!(
                "{}\n{}\n",
                format_log_line(
                    "2026-12-04T00:00:03Z [BLOCKED] CONNECT bad2.com:443 (denied)",
                    false
                ),
                format_log_line(
                    "2026-12-04T00:00:04Z [KILLSWITCH] CONNECT bad3.com:443 (cut)",
                    false
                ),
            )
        );

        // Append an allowed line (filtered out) and a partial blocked line.
        out.clear();
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            write!(
                f,
                "2026-12-04T00:00:05Z [ALLOW] CONNECT ok.com:443 (ok)\n\
                 2026-12-04T00:00:06Z [BLOCKED] CONNECT partial"
            )
            .unwrap();
        }
        assert!(tailer.poll_once(&path, &mut out).unwrap().is_none());
        assert!(out.is_empty(), "partial line should wait until newline");

        // Finish the partial line.
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            writeln!(f, ".com:443 (denied)").unwrap();
        }
        assert!(tailer.poll_once(&path, &mut out).unwrap().is_none());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "{}\n",
                format_log_line(
                    "2026-12-04T00:00:06Z [BLOCKED] CONNECT partial.com:443 (denied)",
                    false
                )
            )
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_log_line_beautifies_timestamps_egress_and_killswitch() {
        let allowed = format_log_line(
            "2026-12-04T05:06:41.014888472-07:00 [ALLOWED] SOCKS5 api.anthropic.com:443 (sidecar:xray(socks5h://127.0.0.1:45417))",
            false,
        );
        assert_eq!(
            allowed,
            "2026-12-04 05:06:41  ✓ ALLOWED  SOCKS5   api.anthropic.com:443           via xray"
        );

        let blocked = format_log_line(
            "2026-12-04 05:06:41 [BLOCKED] SOCKS5 raw.githubusercontent.com:443 (domain not in strict allowlist: raw.githubusercontent.com)",
            false,
        );
        assert_eq!(
            blocked,
            "2026-12-04 05:06:41  ✗ BLOCKED  SOCKS5   raw.githubusercontent.com:443   domain not in strict allowlist"
        );

        let tripped = format_log_line(
            "2026-12-04T05:07:12.169251609-07:00 [TRIPPED] killed=4 reason=host network fluctuation: Linux link state changed",
            false,
        );
        assert_eq!(
            tripped,
            "2026-12-04 05:07:12  ! TRIPPED  killed=4   host network fluctuation: Linux link state changed"
        );

        let colored = format_log_line(
            "2026-12-04 05:07:17 [RESUMED] killed=0 reason=auto-recovery verified",
            true,
        );
        assert!(colored.contains("\x1b[1;32m✓ RESUMED\x1b[0m"));
        assert!(colored.contains("2026-12-04 05:07:17"));
    }

    #[test]
    fn log_tailer_waits_for_creation_handles_truncation_and_day_rollover() {
        let dir = temp_log_dir("lifecycle");
        let day1 = dir.join("egress-20261204.log");
        let day2 = dir.join("egress-20261205.log");

        let mut tailer = LogTailer::new(day1.clone(), false, false, 50, false);
        let mut out = Vec::new();

        // File does not exist yet.
        assert!(!tailer.initial_read(&mut out, true).unwrap());
        assert!(tailer.poll_once(&day1, &mut out).unwrap().is_none());
        assert!(out.is_empty());

        // File gets created -> streams from byte 0.
        std::fs::write(&day1, "line-1\nline-2\n").unwrap();
        assert!(tailer.poll_once(&day1, &mut out).unwrap().is_none());
        assert_eq!(String::from_utf8(out.clone()).unwrap(), "line-1\nline-2\n");

        // File gets truncated in-place -> resets to offset 0.
        out.clear();
        std::fs::write(&day1, "after-trunc\n").unwrap();
        assert!(tailer.poll_once(&day1, &mut out).unwrap().is_none());
        assert_eq!(String::from_utf8(out.clone()).unwrap(), "after-trunc\n");

        // Midnight rollover: day2 appears while a final line is appended to day1.
        out.clear();
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&day1).unwrap();
            writeln!(f, "day1-final").unwrap();
        }
        std::fs::write(&day2, "day2-first\n").unwrap();
        let switched = tailer.poll_once(&day2, &mut out).unwrap();
        assert_eq!(switched, Some(day2.clone()));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "day1-final\nday2-first\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_daemon_e2e_freshness_respects_mode_state_and_age() {
        let mut cfg = Config::default();
        let make_status = |state: GateNetState, age: Option<u64>| control::SessionStatus {
            pid: 1,
            is_shared_daemon: true,
            attached_sandboxes: 0,
            tun_holder_pid: Some(2),
            workspace: "(shared-egress-daemon)".into(),
            claude_scope: "shared-net".into(),
            shared_claude: true,
            network_mode: config::NetworkMode::Open,
            network_stack: SandboxNetStack::Tun,
            upstream: "sidecar:xray".into(),
            killswitch: killswitch::KillSwitchSnapshot {
                state,
                reason: None,
                manual_cut: false,
                triggered_at: None,
                trip_count: 0,
                active_connections: 0,
                allowed_requests: 0,
                blocked_requests: 0,
                pinned_egress_ip: None,
                last_egress_ip: None,
                last_verified_age_sec: age,
            },
        };

        assert!(!shared_daemon_e2e_is_fresh(&cfg, None));
        assert!(!shared_daemon_e2e_is_fresh(
            &cfg,
            Some(&make_status(GateNetState::Active, None))
        ));
        assert!(!shared_daemon_e2e_is_fresh(
            &cfg,
            Some(&make_status(GateNetState::Tripped, Some(0)))
        ));
        assert!(!shared_daemon_e2e_is_fresh(
            &cfg,
            Some(&make_status(GateNetState::Arming, Some(0)))
        ));
        assert!(shared_daemon_e2e_is_fresh(
            &cfg,
            Some(&make_status(GateNetState::Active, Some(0)))
        ));
        assert!(shared_daemon_e2e_is_fresh(
            &cfg,
            Some(&make_status(GateNetState::Active, Some(60)))
        ));
        assert!(!shared_daemon_e2e_is_fresh(
            &cfg,
            Some(&make_status(GateNetState::Active, Some(61)))
        ));

        // Explicit `preflight = "always"` disables fast-path reuse.
        cfg.network.tun.preflight = TunPreflightMode::Always;
        assert!(!shared_daemon_e2e_is_fresh(
            &cfg,
            Some(&make_status(GateNetState::Active, Some(0)))
        ));

        // Changing client-only `preflight` must not alter daemon fingerprint.
        let mut cfg_auto = Config::default();
        cfg_auto.network.tun.preflight = TunPreflightMode::Auto;
        let mut cfg_always = Config::default();
        cfg_always.network.tun.preflight = TunPreflightMode::Always;
        assert_eq!(
            daemon::network_config_fingerprint(&cfg_auto),
            daemon::network_config_fingerprint(&cfg_always)
        );
    }
}
