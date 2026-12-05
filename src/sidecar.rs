use crate::claude_bin::which_in_path;
use crate::config::{SidecarConfig, SidecarEngine};
use anyhow::{Context, Result, bail};
use std::fs::{self, OpenOptions};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use url::Url;

/// Running sandbox-dedicated proxy core sidecar (sing-box / mihomo / clash / xray).
/// Automatically isolated from host TUN / system proxy and cleaned up on drop/shutdown.
pub struct SidecarHandle {
    pub engine: SidecarEngine,
    pub binary_path: PathBuf,
    pub upstream_url: String,
    pub log_path: PathBuf,
    temp_config_path: Option<PathBuf>,
    child: Option<Child>,
}

impl SidecarHandle {
    /// Returns true if the sidecar process is still running.
    pub fn is_alive(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(mut child) = self.child.take() {
            terminate_child(&mut child).await;
        }
        if let Some(p) = self.temp_config_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for SidecarHandle {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        if let Some(p) = self.temp_config_path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn resolve_sidecar_binary(cfg: &SidecarConfig) -> Result<PathBuf> {
    if !cfg.binary.trim().is_empty() {
        let p = expand_tilde(cfg.binary.trim());
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "configured network.sidecar.binary not found at {}",
            p.display()
        );
    }
    for name in cfg.engine.default_binary_names() {
        if let Some(found) = which_in_path(name) {
            return Ok(found);
        }
    }
    bail!(
        "sidecar engine `{}` binary not found in PATH (tried {:?}); install it or set `network.sidecar.binary`",
        cfg.engine,
        cfg.engine.default_binary_names()
    )
}

pub fn discover_installed_engines() -> Vec<(SidecarEngine, PathBuf)> {
    let mut found = Vec::new();
    for engine in [
        SidecarEngine::SingBox,
        SidecarEngine::Mihomo,
        SidecarEngine::Clash,
        SidecarEngine::Xray,
    ] {
        for name in engine.default_binary_names() {
            if let Some(p) = which_in_path(name) {
                found.push((engine, p));
                break;
            }
        }
    }
    found
}

/// Launches a sandbox-dedicated proxy core sidecar and waits until its local loopback inbound is ready.
pub async fn start_sidecar(
    cfg: &SidecarConfig,
    run_dir: &Path,
    logs_dir: &Path,
    session_pid: u32,
) -> Result<SidecarHandle> {
    start_sidecar_tagged(cfg, run_dir, logs_dir, &session_pid.to_string()).await
}

/// Same as `start_sidecar`, with a custom unique instance tag (used during hot-restart so the
/// new sidecar starts cleanly on a new config/port before the old sidecar is stopped).
pub async fn start_sidecar_tagged(
    cfg: &SidecarConfig,
    run_dir: &Path,
    logs_dir: &Path,
    instance_tag: &str,
) -> Result<SidecarHandle> {
    let binary_path = resolve_sidecar_binary(cfg)?;
    if cfg.config.trim().is_empty() {
        bail!(
            "network.sidecar.enabled is true, but `network.sidecar.config` is empty (set it in config.toml, or run `sc use <proxy config>`)"
        );
    }
    let orig_config_path = expand_tilde(cfg.config.trim());
    if !orig_config_path.is_file() {
        bail!(
            "sidecar config file not found: {}",
            orig_config_path.display()
        );
    }
    let orig_config_path = fs::canonicalize(&orig_config_path).unwrap_or(orig_config_path);

    fs::create_dir_all(run_dir)?;
    fs::create_dir_all(logs_dir)?;

    let (effective_config_path, temp_config_path, upstream_url, probe_addr) =
        if cfg.sanitize_config {
            let port = allocate_ephemeral_port()?;
            let raw = fs::read_to_string(&orig_config_path).with_context(|| {
                format!(
                    "failed to read sidecar config {}",
                    orig_config_path.display()
                )
            })?;
            let bind_phys = if cfg.bypass_host_tun {
                detect_host_physical_ipv4()
            } else {
                None
            };
            if let Some((ref iface, ip)) = bind_phys {
                eprintln!(
                    "[sandbox-claude] sidecar `{}` bypassing host TUN via physical interface {} ({})",
                    cfg.engine, iface, ip
                );
            }
            let (sanitized, ext) = sanitize_engine_config_with_bind(
                cfg.engine,
                &raw,
                port,
                bind_phys.as_ref().map(|(i, ip)| (i.as_str(), *ip)),
            )?;
            let temp_path = run_dir.join(format!("sidecar-{}.{}", instance_tag, ext));
            fs::write(&temp_path, sanitized).with_context(|| {
                format!(
                    "failed to write sanitized sidecar config to {}",
                    temp_path.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o600));
            }
            let url = format!("socks5h://127.0.0.1:{}", port);
            (
                temp_path.clone(),
                Some(temp_path),
                url,
                format!("127.0.0.1:{}", port),
            )
        } else {
            let url_str = cfg.inbound_url.trim();
            if url_str.is_empty() {
                bail!(
                    "network.sidecar.inbound_url must be set when `network.sidecar.sanitize_config = false`"
                );
            }
            let parsed = Url::parse(url_str)
                .with_context(|| format!("invalid network.sidecar.inbound_url: {}", url_str))?;
            let host = parsed
                .host_str()
                .context("sidecar inbound_url missing host")?;
            let port = parsed
                .port_or_known_default()
                .context("sidecar inbound_url missing port")?;
            (
                orig_config_path.clone(),
                None,
                url_str.to_string(),
                format!("{}:{}", host, port),
            )
        };

    let args = build_engine_args(
        cfg.engine,
        &orig_config_path,
        &effective_config_path,
        &cfg.extra_args,
    );

    let log_path = logs_dir.join(format!("sidecar-{}.log", instance_tag));
    let log_file_out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)
        .with_context(|| format!("failed to open sidecar log {}", log_path.display()))?;
    let log_file_err = log_file_out.try_clone()?;

    let mut cmd = Command::new(&binary_path);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file_out))
        .stderr(Stdio::from(log_file_err));

    // Prevent the sidecar from inheriting host proxy env vars (avoids proxy loops!)
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        cmd.env_remove(k);
    }

    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }

    let mut child = cmd.spawn().with_context(|| {
        format!(
            "failed to launch sidecar `{}` ({})",
            cfg.engine,
            binary_path.display()
        )
    })?;

    // Wait for the sidecar's local loopback inbound port to accept connections
    let deadline = Instant::now() + Duration::from_millis(cfg.startup_timeout_ms.max(500));
    loop {
        if let Some(status) = child.try_wait()? {
            if let Some(p) = &temp_config_path {
                let _ = fs::remove_file(p);
            }
            let tail = read_log_tail(&log_path, 20);
            bail!(
                "sidecar `{}` exited prematurely with status {}.\nLog ({}):\n{}",
                cfg.engine,
                status,
                log_path.display(),
                tail
            );
        }

        if TcpStream::connect(&probe_addr).await.is_ok() {
            break;
        }

        if Instant::now() >= deadline {
            terminate_child(&mut child).await;
            if let Some(p) = &temp_config_path {
                let _ = fs::remove_file(p);
            }
            let tail = read_log_tail(&log_path, 20);
            bail!(
                "sidecar `{}` did not open {} within {}ms.\nLog ({}):\n{}",
                cfg.engine,
                probe_addr,
                cfg.startup_timeout_ms,
                log_path.display(),
                tail
            );
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    Ok(SidecarHandle {
        engine: cfg.engine,
        binary_path,
        upstream_url,
        log_path,
        temp_config_path,
        child: Some(child),
    })
}

fn build_engine_args(
    engine: SidecarEngine,
    orig_config: &Path,
    effective_config: &Path,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = match engine {
        SidecarEngine::SingBox => vec![
            "run".to_string(),
            "-c".to_string(),
            effective_config.to_string_lossy().into_owned(),
        ],
        SidecarEngine::Mihomo | SidecarEngine::Clash => {
            let workdir = orig_config
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_string_lossy()
                .into_owned();
            vec![
                "-d".to_string(),
                workdir,
                "-f".to_string(),
                effective_config.to_string_lossy().into_owned(),
            ]
        }
        SidecarEngine::Xray => vec![
            "run".to_string(),
            "-c".to_string(),
            effective_config.to_string_lossy().into_owned(),
        ],
    };
    args.extend(extra_args.iter().cloned());
    args
}

/// Minimal-extraction sanitizer for all supported proxy cores (`sing-box`, `mihomo`/`clash`, `xray`).
///
/// Instead of blindly forwarding bloated GUI-exported configs (from v2rayN, Clash Verge, Hiddify,
/// NekoBox, etc.) that fail on host port conflicts, `cache.db` locks, host TUN, or missing
/// `geosite`/`geoip` files, this extracts ONLY the outbound proxy definitions and synthesizes a
/// clean, isolated ephemeral config bound strictly to `127.0.0.1:<ephemeral_port>` (SOCKS5).
#[allow(dead_code)]
pub fn sanitize_engine_config(
    engine: SidecarEngine,
    raw: &str,
    ephemeral_port: u16,
) -> Result<(String, &'static str)> {
    sanitize_engine_config_with_bind(engine, raw, ephemeral_port, None)
}

pub fn sanitize_engine_config_with_bind(
    engine: SidecarEngine,
    raw: &str,
    ephemeral_port: u16,
    physical_bind: Option<(&str, std::net::Ipv4Addr)>,
) -> Result<(String, &'static str)> {
    match engine {
        SidecarEngine::SingBox => {
            sanitize_sing_box_minimal(raw, ephemeral_port, physical_bind.map(|(_, ip)| ip))
        }
        SidecarEngine::Mihomo | SidecarEngine::Clash => {
            sanitize_mihomo_minimal(raw, ephemeral_port, physical_bind.map(|(iface, _)| iface))
        }
        SidecarEngine::Xray => {
            sanitize_xray_minimal(raw, ephemeral_port, physical_bind.map(|(_, ip)| ip))
        }
    }
}

fn sanitize_sing_box_minimal(
    raw: &str,
    ephemeral_port: u16,
    bind_ipv4: Option<std::net::Ipv4Addr>,
) -> Result<(String, &'static str)> {
    let cleaned = strip_jsonc_comments(raw);
    let val: serde_json::Value =
        serde_json::from_str(&cleaned).context("failed to parse sing-box JSON config")?;
    let obj = val
        .as_object()
        .context("sing-box config root must be a JSON object")?;

    // Extract outbounds (drop legacy `dns` pseudo-outbound that requires dns routing rules)
    let mut outbounds: Vec<serde_json::Value> = obj
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|ob| ob.get("type").and_then(|t| t.as_str()) != Some("dns"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    // Also preserve sing-box 1.11+ `endpoints` (e.g. wireguard/tailscale endpoints) if present
    let endpoints: Vec<serde_json::Value> = obj
        .get("endpoints")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    if outbounds.is_empty() && endpoints.is_empty() {
        bail!("sing-box config contains no `outbounds` or `endpoints`");
    }

    // Ensure first outbound has a tag if omitted
    if let Some(first) = outbounds.first_mut().and_then(|v| v.as_object_mut()) {
        if first.get("tag").and_then(|t| t.as_str()).unwrap_or("").is_empty() {
            first.insert("tag".to_string(), serde_json::json!("proxy"));
        }
    }

    // Collect all valid tags across outbounds + endpoints
    let valid_tags: Vec<(String, String)> = outbounds
        .iter()
        .chain(endpoints.iter())
        .filter_map(|item| {
            let tag = item.get("tag").and_then(|t| t.as_str())?.to_string();
            let typ = item
                .get("type")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
            Some((tag, typ))
        })
        .collect();

    // Pick primary egress tag:
    // 1. Original `route.final` if it points to a real non-direct/non-block tag
    // 2. First `selector` / `urltest` group
    // 3. Chained proxy terminal/landing node (has `detour` and is not referenced as another node's `detour`)
    // 4. First non-direct / non-block outbound or endpoint
    // 5. First available tag
    let orig_final = obj
        .get("route")
        .and_then(|r| r.get("final"))
        .and_then(|f| f.as_str());

    let sb_hops: std::collections::HashSet<String> = outbounds
        .iter()
        .chain(endpoints.iter())
        .filter_map(|item| item.get("detour").and_then(|d| d.as_str()).map(String::from))
        .collect();
    let sb_chain_landing = outbounds
        .iter()
        .chain(endpoints.iter())
        .find_map(|item| {
            let tag = item.get("tag").and_then(|t| t.as_str())?;
            let has_detour = item
                .get("detour")
                .and_then(|d| d.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if has_detour && !sb_hops.contains(tag) {
                Some(tag.to_string())
            } else {
                None
            }
        });

    let final_tag = orig_final
        .and_then(|f| {
            valid_tags
                .iter()
                .find(|(tag, typ)| tag == f && !matches!(typ.as_str(), "direct" | "block"))
                .map(|(tag, _)| tag.clone())
        })
        .or_else(|| {
            valid_tags
                .iter()
                .find(|(_, typ)| matches!(typ.as_str(), "selector" | "urltest"))
                .map(|(tag, _)| tag.clone())
        })
        .or(sb_chain_landing)
        .or_else(|| {
            valid_tags
                .iter()
                .find(|(_, typ)| !matches!(typ.as_str(), "direct" | "block" | ""))
                .map(|(tag, _)| tag.clone())
        })
        .or_else(|| valid_tags.first().map(|(tag, _)| tag.clone()))
        .context("sing-box config outbounds/endpoints are missing `tag`")?;

    // If bypassing host TUN, bind root dialer outbounds (those without `detour`) to the physical NIC IPv4
    if let Some(ip) = bind_ipv4 {
        let ip_str = ip.to_string();
        for ob in outbounds.iter_mut() {
            if let Some(m) = ob.as_object_mut() {
                let typ = m.get("type").and_then(|t| t.as_str()).unwrap_or("");
                let has_detour = m
                    .get("detour")
                    .and_then(|d| d.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                if !has_detour
                    && !matches!(typ, "selector" | "urltest" | "block" | "dns" | "")
                    && !m.contains_key("inet4_bind_address")
                {
                    m.insert("inet4_bind_address".to_string(), serde_json::json!(ip_str));
                }
            }
        }
    }

    let mut minimal = serde_json::Map::new();
    minimal.insert(
        "log".to_string(),
        serde_json::json!({ "level": "warn", "timestamp": true }),
    );
    minimal.insert(
        "inbounds".to_string(),
        serde_json::json!([
            {
                "type": "socks",
                "tag": "sandbox-claude-in",
                "listen": "127.0.0.1",
                "listen_port": ephemeral_port
            }
        ]),
    );
    if !outbounds.is_empty() {
        minimal.insert("outbounds".to_string(), serde_json::Value::Array(outbounds));
    }
    if !endpoints.is_empty() {
        minimal.insert("endpoints".to_string(), serde_json::Value::Array(endpoints));
    }
    minimal.insert(
        "route".to_string(),
        serde_json::json!({
            "final": final_tag,
            "auto_detect_interface": true
        }),
    );

    let out = serde_json::to_string_pretty(&serde_json::Value::Object(minimal))?;
    Ok((out, "json"))
}

fn sanitize_mihomo_minimal(
    raw: &str,
    ephemeral_port: u16,
    bind_iface: Option<&str>,
) -> Result<(String, &'static str)> {
    let val: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(raw).context("failed to parse mihomo/clash YAML config")?;
    let src = val
        .as_mapping()
        .context("mihomo/clash config root must be a YAML mapping")?;

    let k = |s: &str| serde_yaml_ng::Value::String(s.to_string());

    let proxies = src.get(&k("proxies")).cloned();
    let proxy_groups = src.get(&k("proxy-groups")).cloned();
    let proxy_providers = src.get(&k("proxy-providers")).cloned();

    let has_proxies = proxies
        .as_ref()
        .and_then(|v| v.as_sequence())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let has_providers = proxy_providers
        .as_ref()
        .and_then(|v| v.as_mapping())
        .map(|m| !m.is_empty())
        .unwrap_or(false);
    if !has_proxies && !has_providers {
        bail!("mihomo/clash config contains neither `proxies` nor `proxy-providers`");
    }

    // Determine primary egress group/proxy name:
    // 1. Target of `MATCH,<target>` or `FINAL,<target>` in original `rules` (if not DIRECT/REJECT)
    // 2. First group name in `proxy-groups`
    // 3. First proxy name in `proxies`
    let match_from_rules = src
        .get(&k("rules"))
        .and_then(|v| v.as_sequence())
        .and_then(|rules| {
            rules.iter().rev().find_map(|r| {
                let s = r.as_str()?.trim();
                let mut parts = s.split(',');
                let kind = parts.next()?.trim().to_ascii_uppercase();
                let target = parts.next()?.trim();
                if (kind == "MATCH" || kind == "FINAL")
                    && !target.eq_ignore_ascii_case("DIRECT")
                    && !target.eq_ignore_ascii_case("REJECT")
                    && !target.is_empty()
                {
                    Some(target.to_string())
                } else {
                    None
                }
            })
        });

    let first_group = proxy_groups
        .as_ref()
        .and_then(|v| v.as_sequence())
        .and_then(|seq| {
            seq.iter()
                .find_map(|g| g.get("name").and_then(|n| n.as_str()).map(String::from))
        });

    // If proxies form a `dialer-proxy` chain without proxy-groups, pick the landing node
    let mh_chain_landing = proxies.as_ref().and_then(|v| v.as_sequence()).and_then(|seq| {
        let hops: std::collections::HashSet<String> = seq
            .iter()
            .filter_map(|p| {
                p.get("dialer-proxy")
                    .and_then(|d| d.as_str())
                    .map(String::from)
            })
            .collect();
        seq.iter().find_map(|p| {
            let name = p.get("name").and_then(|n| n.as_str())?;
            let has_dialer = p
                .get("dialer-proxy")
                .and_then(|d| d.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if has_dialer && !hops.contains(name) {
                Some(name.to_string())
            } else {
                None
            }
        })
    });

    let first_proxy = proxies
        .as_ref()
        .and_then(|v| v.as_sequence())
        .and_then(|seq| {
            seq.iter()
                .find_map(|p| p.get("name").and_then(|n| n.as_str()).map(String::from))
        });

    let match_target = match_from_rules
        .or(first_group)
        .or(mh_chain_landing)
        .or(first_proxy)
        .context("could not determine a proxy or proxy-group name from mihomo/clash config")?;

    let mut minimal = serde_yaml_ng::Mapping::new();
    minimal.insert(k("mode"), k("rule"));
    minimal.insert(k("log-level"), k("warning"));
    minimal.insert(k("ipv6"), serde_yaml_ng::Value::Bool(false));
    minimal.insert(k("allow-lan"), serde_yaml_ng::Value::Bool(false));
    minimal.insert(k("bind-address"), k("127.0.0.1"));
    // On macOS, `interface-name` uses IP_BOUND_IF (rootless) and bypasses host utun;
    // on Linux SO_BINDTODEVICE requires CAP_NET_RAW so we only set it on macOS.
    #[cfg(target_os = "macos")]
    if let Some(iface) = bind_iface {
        minimal.insert(k("interface-name"), k(iface));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = bind_iface;
    minimal.insert(
        k("socks-port"),
        serde_yaml_ng::Value::Number((ephemeral_port as u64).into()),
    );

    let mut tun_map = serde_yaml_ng::Mapping::new();
    tun_map.insert(k("enable"), serde_yaml_ng::Value::Bool(false));
    minimal.insert(k("tun"), serde_yaml_ng::Value::Mapping(tun_map));

    if let Some(p) = proxies {
        minimal.insert(k("proxies"), p);
    }
    if let Some(pg) = proxy_groups {
        minimal.insert(k("proxy-groups"), pg);
    }
    if let Some(pp) = proxy_providers {
        minimal.insert(k("proxy-providers"), pp);
    }

    minimal.insert(
        k("rules"),
        serde_yaml_ng::Value::Sequence(vec![k(&format!("MATCH,{}", match_target))]),
    );

    let out = serde_yaml_ng::to_string(&serde_yaml_ng::Value::Mapping(minimal))?;
    Ok((out, "yaml"))
}

fn sanitize_xray_minimal(
    raw: &str,
    ephemeral_port: u16,
    bind_ipv4: Option<std::net::Ipv4Addr>,
) -> Result<(String, &'static str)> {
    let cleaned = strip_jsonc_comments(raw);
    let val: serde_json::Value =
        serde_json::from_str(&cleaned).context("failed to parse xray JSON config")?;
    let obj = val
        .as_object()
        .context("xray config root must be a JSON object")?;

    let mut outbounds: Vec<serde_json::Value> = obj
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|ob| ob.get("protocol").and_then(|p| p.as_str()) != Some("dns"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    if outbounds.is_empty() {
        bail!("xray config contains no `outbounds`");
    }

    // Helper to read Xray chained-proxy hop tag (`streamSettings.sockopt.dialerProxy` or legacy `proxySettings.tag`)
    let xray_hop_of = |ob: &serde_json::Value| -> Option<String> {
        ob.get("streamSettings")
            .and_then(|s| s.get("sockopt"))
            .and_then(|so| so.get("dialerProxy"))
            .and_then(|d| d.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ob.get("proxySettings")
                    .and_then(|ps| ps.get("tag"))
                    .and_then(|t| t.as_str())
                    .filter(|s| !s.is_empty())
            })
            .map(String::from)
    };

    // Ensure every outbound has a tag if missing (preserving existing tags for chain references)
    for (idx, ob) in outbounds.iter_mut().enumerate() {
        if let Some(m) = ob.as_object_mut() {
            if m.get("tag").and_then(|t| t.as_str()).unwrap_or("").is_empty() {
                m.insert(
                    "tag".to_string(),
                    serde_json::json!(if idx == 0 {
                        "proxy".to_string()
                    } else {
                        format!("outbound-{}", idx)
                    }),
                );
            }
        }
    }

    // Collect tags referenced as intermediate hops in a proxy chain
    let referenced_hops: std::collections::HashSet<String> =
        outbounds.iter().filter_map(&xray_hop_of).collect();

    // If bypassing host TUN, set `sendThrough` = physical NIC IPv4 on root dialer outbounds
    // (outbounds WITHOUT `dialerProxy`/`proxySettings.tag`) so the host's global TUN
    // (e.g. Linux `from 0.0.0.0 iif lo lookup 2022 -> singbox_tun`) does NOT hijack sidecar traffic!
    if let Some(ip) = bind_ipv4 {
        let ip_str = ip.to_string();
        for ob in outbounds.iter_mut() {
            let is_chained = xray_hop_of(ob).is_some();
            if let Some(m) = ob.as_object_mut() {
                let proto = m.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
                if !is_chained
                    && !matches!(proto, "blackhole" | "dns" | "")
                    && !m.contains_key("sendThrough")
                {
                    m.insert("sendThrough".to_string(), serde_json::json!(ip_str));
                }
            }
        }
    }

    // Pick primary egress outbound:
    // 1. Terminal/landing node of a chained proxy (has `dialerProxy`/`proxySettings.tag` AND is not itself a hop)
    //    -> works regardless of whether `[relay, landing]` or `[landing, relay]` or 3-hop `[hop1, hop2, landing]`!
    // 2. Otherwise first non-freedom/non-blackhole/non-dns outbound
    // 3. Fallback to outbounds[0]
    let proxy_idx = outbounds
        .iter()
        .position(|ob| {
            let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            let proto = ob.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
            !matches!(proto, "freedom" | "blackhole" | "dns" | "")
                && xray_hop_of(ob).is_some()
                && !referenced_hops.contains(tag)
        })
        .or_else(|| {
            outbounds.iter().position(|ob| {
                let proto = ob.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
                !matches!(proto, "freedom" | "blackhole" | "dns" | "")
            })
        })
        .unwrap_or(0);

    let proxy_tag = outbounds[proxy_idx]
        .get("tag")
        .and_then(|t| t.as_str())
        .unwrap_or("proxy")
        .to_string();

    let minimal = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "sandbox-claude-in",
                "listen": "127.0.0.1",
                "port": ephemeral_port,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": false
                }
            }
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["sandbox-claude-in"],
                    "outboundTag": proxy_tag
                }
            ]
        }
    });

    let out = serde_json::to_string_pretty(&minimal)?;
    Ok((out, "json"))
}

/// Detects the host's primary physical outbound interface and IPv4 address from the `main`
/// routing table, skipping virtual TUN/VPN/Docker interfaces (`singbox_tun`, `tun*`, `utun*`,
/// `mihomo*`, `clash*`, `docker*`, `br-*`, `veth*`, `tailscale*`, `wg*`, `lo`).
/// Binding rootless sockets to this IPv4 cleanly bypasses Linux policy-routing TUN rules
/// (`from 0.0.0.0 iif lo lookup <table>`) with ZERO root privileges.
pub fn detect_host_physical_ipv4() -> Option<(String, std::net::Ipv4Addr)> {
    let iface_ips = list_interface_ipv4s();

    #[cfg(target_os = "linux")]
    {
        // `/proc/net/route` always reflects the kernel `main` routing table (bypassing host TUN policy tables!)
        if let Ok(raw) = fs::read_to_string("/proc/net/route") {
            let mut candidates: Vec<(u32, String)> = Vec::new();
            for line in raw.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 8 {
                    continue;
                }
                let iface = cols[0];
                let dest = cols[1];
                let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
                let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
                // Default route (dest == 00000000) and RTF_UP (0x1) on a physical interface
                if dest == "00000000" && (flags & 0x1) != 0 && !is_virtual_or_tun_iface(iface) {
                    candidates.push((metric, iface.to_string()));
                }
            }
            candidates.sort_by_key(|(metric, _)| *metric);
            for (_, iface) in candidates {
                if let Some(&ip) = iface_ips.get(&iface) {
                    return Some((iface, ip));
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Prefer standard macOS physical interfaces en0..en9
        for i in 0..10 {
            let name = format!("en{}", i);
            if let Some(&ip) = iface_ips.get(&name) {
                return Some((name, ip));
            }
        }
    }

    // Fallback: first non-virtual interface with a non-loopback IPv4
    for (iface, ip) in iface_ips {
        if !is_virtual_or_tun_iface(&iface) && !ip.is_loopback() && !ip.is_link_local() {
            return Some((iface, ip));
        }
    }
    None
}

fn is_virtual_or_tun_iface(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "lo"
        || n.starts_with("lo")
        || n.contains("tun")
        || n.contains("tap")
        || n.contains("singbox")
        || n.contains("mihomo")
        || n.contains("clash")
        || n.starts_with("wg")
        || n.starts_with("tailscale")
        || n.starts_with("docker")
        || n.starts_with("br-")
        || n.starts_with("veth")
        || n.starts_with("virbr")
        || n.starts_with("cni")
        || n.starts_with("flannel")
        || n.starts_with("podman")
}

fn list_interface_ipv4s() -> std::collections::BTreeMap<String, std::net::Ipv4Addr> {
    let mut out = std::collections::BTreeMap::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            let flags = ifa.ifa_flags as i32;
            let is_up = (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
            if is_up && !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET
            {
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name)
                    .to_string_lossy()
                    .into_owned();
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                    out.entry(name).or_insert(ip);
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

fn allocate_ephemeral_port() -> Result<u16> {
    let listener = StdTcpListener::bind("127.0.0.1:0")
        .context("failed to allocate free loopback port for sidecar")?;
    Ok(listener.local_addr()?.port())
}

/// Auto-detects the sidecar engine (`sing-box`, `mihomo`/`clash`, or `xray`) from config content
/// and filename so users don't have to set `network.sidecar.engine` manually.
pub fn detect_sidecar_engine(path: &Path, raw: &str) -> Result<SidecarEngine> {
    let cleaned = strip_jsonc_comments(raw);
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&cleaned) {
        if let Some(obj) = json.as_object() {
            if let Some(outbounds) = obj.get("outbounds").and_then(|v| v.as_array()) {
                for ob in outbounds {
                    if ob.get("protocol").is_some() {
                        return Ok(SidecarEngine::Xray);
                    }
                    if ob.get("type").is_some() {
                        return Ok(SidecarEngine::SingBox);
                    }
                }
            }
            if let Some(inbounds) = obj.get("inbounds").and_then(|v| v.as_array()) {
                for ib in inbounds {
                    if ib.get("protocol").is_some() {
                        return Ok(SidecarEngine::Xray);
                    }
                    if ib.get("type").is_some() {
                        return Ok(SidecarEngine::SingBox);
                    }
                }
            }
            if obj.contains_key("routing") {
                return Ok(SidecarEngine::Xray);
            }
            if obj.contains_key("route") {
                return Ok(SidecarEngine::SingBox);
            }
            if obj.contains_key("proxies") || obj.contains_key("proxy-groups") {
                return Ok(preferred_clash_engine());
            }
        }
    }

    if let Ok(yaml) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(raw) {
        if let Some(map) = yaml.as_mapping() {
            for k in [
                "proxies",
                "proxy-groups",
                "proxy-providers",
                "mixed-port",
                "socks-port",
                "rules",
                "tun",
            ] {
                if map.contains_key(serde_yaml_ng::Value::String(k.to_string())) {
                    return Ok(preferred_clash_engine());
                }
            }
        }
    }

    // Fallback to filename / extension hint
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if fname.contains("xray") || fname.contains("v2ray") {
        return Ok(SidecarEngine::Xray);
    }
    if fname.contains("sing") {
        return Ok(SidecarEngine::SingBox);
    }
    if fname.contains("mihomo") || fname.contains("clash") || fname.ends_with(".yaml") || fname.ends_with(".yml") {
        return Ok(preferred_clash_engine());
    }

    bail!(
        "could not auto-detect proxy engine for {}; specify --engine <sing-box|mihomo|clash|xray>",
        path.display()
    )
}

fn preferred_clash_engine() -> SidecarEngine {
    if which_in_path("mihomo").is_some() || which_in_path("clash-meta").is_some() {
        SidecarEngine::Mihomo
    } else if which_in_path("clash").is_some() {
        SidecarEngine::Clash
    } else {
        SidecarEngine::Mihomo
    }
}

/// Resolves a proxy config target:
/// 1. Direct file path (including `~/...`), OR
/// 2. Short profile name under `<config_dir>/proxies/` or `<config_dir>/`
///    (matches `<name>`, `<name>.json`, `<name>.yaml`, `<name>.yml`).
pub fn resolve_proxy_config_file(target: &str, cfg_dir: &Path) -> Option<PathBuf> {
    let direct = expand_tilde(target);
    if direct.is_file() {
        return Some(fs::canonicalize(&direct).unwrap_or(direct));
    }

    let search_dirs = [cfg_dir.join("proxies"), cfg_dir.to_path_buf()];
    let candidates = [
        target.to_string(),
        format!("{}.json", target),
        format!("{}.yaml", target),
        format!("{}.yml", target),
    ];
    for dir in &search_dirs {
        for cand in &candidates {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(fs::canonicalize(&p).unwrap_or(p));
            }
        }
    }
    None
}

/// Copies an external proxy config file into `<config_dir>/proxies/<filename>` (mode 0600)
/// so all sandbox proxy configs live cleanly inside `~/.config/sandbox-claude/proxies/`.
/// If the file is already inside `<config_dir>`, returns its path unchanged.
pub fn import_proxy_config_to_config_dir(src: &Path, cfg_dir: &Path) -> Result<PathBuf> {
    let canonical_src = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
    let canonical_cfg_dir = fs::canonicalize(cfg_dir).unwrap_or_else(|_| cfg_dir.to_path_buf());
    if canonical_src.starts_with(&canonical_cfg_dir) {
        return Ok(canonical_src);
    }

    let proxies_dir = cfg_dir.join("proxies");
    fs::create_dir_all(&proxies_dir)
        .with_context(|| format!("failed to create {}", proxies_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&proxies_dir, fs::Permissions::from_mode(0o700));
    }

    let file_name = canonical_src
        .file_name()
        .context("proxy config path missing file name")?;
    let dest = proxies_dir.join(file_name);
    fs::copy(&canonical_src, &dest).with_context(|| {
        format!(
            "failed to copy proxy config {} to {}",
            canonical_src.display(),
            dest.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
    }
    Ok(fs::canonicalize(&dest).unwrap_or(dest))
}

/// Lists user proxy config files stored in `<config_dir>/proxies/` (excluding `*.example.*` templates).
pub fn list_stored_proxy_configs(cfg_dir: &Path) -> Vec<PathBuf> {
    let proxies_dir = cfg_dir.join("proxies");
    let Ok(entries) = fs::read_dir(&proxies_dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let fname = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            p.is_file()
                && !fname.contains(".example.")
                && matches!(
                    p.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
                    Some("json" | "yaml" | "yml")
                )
        })
        .collect();
    out.sort();
    out
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

async fn terminate_child(child: &mut Child) {
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_millis(200), child.wait()).await;
}

fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(content) = fs::read_to_string(path) else {
        return "(no log output)".to_string();
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// Strips `//` line comments and `/* ... */` block comments outside JSON string literals
/// so sing-box and xray JSONC configs parse cleanly with `serde_json`.
pub fn strip_jsonc_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
        }

        // Handle UTF-8 safely when not ASCII
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_sing_box_config_strips_tun_and_injects_socks() {
        let raw = r#"
        {
          // host tun inbound + clash_api + cache_file + missing rule_set must all be dropped
          "inbounds": [
            { "type": "tun", "tag": "tun-in", "auto_route": true }
          ],
          "outbounds": [
            { "type": "vless", "tag": "香港节点-vless", "server": "1.2.3.4", "server_port": 443 },
            { "type": "direct", "tag": "direct" },
            { "type": "dns", "tag": "dns-out" }
          ],
          "route": {
            "final": "香港节点-vless",
            "rule_set": [{ "tag": "geosite-cn", "type": "local", "path": "/nonexistent/geosite-cn.srs" }],
            "rules": [{ "protocol": "dns", "outbound": "dns-out" }]
          },
          "experimental": {
            "cache_file": { "enabled": true, "path": "/host/cache.db" },
            "clash_api": { "external_controller": "127.0.0.1:9090" }
          }
        }
        "#;
        let (out, ext) = sanitize_engine_config(SidecarEngine::SingBox, raw, 23456).unwrap();
        assert_eq!(ext, "json");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        let inbounds = parsed["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["type"], "socks");
        assert_eq!(inbounds[0]["listen"], "127.0.0.1");
        assert_eq!(inbounds[0]["listen_port"], 23456);
        assert!(parsed.get("experimental").is_none());
        assert!(parsed.get("dns").is_none());
        assert!(parsed["route"].get("rule_set").is_none());
        assert_eq!(parsed["route"]["final"], "香港节点-vless");
        assert_eq!(parsed["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["outbounds"][0]["tag"], "香港节点-vless");
    }

    #[test]
    fn sanitizes_mihomo_yaml_disables_tun_and_injects_ephemeral_socks() {
        let raw = r#"
mixed-port: 7890
allow-lan: true
external-controller: 0.0.0.0:9090
geodata-mode: true
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
profile:
  store-selected: true
tun:
  enable: true
  stack: system
  auto-route: true
proxies:
  - name: demo-hk
    type: socks5
    server: 1.2.3.4
    port: 1080
proxy-groups:
  - name: SELECT-NODE
    type: select
    proxies:
      - demo-hk
rule-providers:
  reject:
    type: http
    path: /nonexistent/reject.yaml
rules:
  - GEOIP,CN,DIRECT
  - RULE-SET,reject,REJECT
  - MATCH,SELECT-NODE
"#;
        let (out, ext) = sanitize_engine_config(SidecarEngine::Mihomo, raw, 34567).unwrap();
        assert_eq!(ext, "yaml");
        let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&out).unwrap();
        assert_eq!(parsed["allow-lan"].as_bool(), Some(false));
        assert_eq!(parsed["bind-address"].as_str(), Some("127.0.0.1"));
        assert_eq!(parsed["socks-port"].as_u64(), Some(34567));
        assert_eq!(parsed["tun"]["enable"].as_bool(), Some(false));
        assert!(parsed.get("mixed-port").is_none());
        assert!(parsed.get("external-controller").is_none());
        assert!(parsed.get("dns").is_none());
        assert!(parsed.get("profile").is_none());
        assert!(parsed.get("rule-providers").is_none());
        assert_eq!(parsed["proxies"][0]["name"].as_str(), Some("demo-hk"));
        let rules = parsed["rules"].as_sequence().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].as_str(), Some("MATCH,SELECT-NODE"));
    }

    #[test]
    fn sanitizes_xray_jsonc_config() {
        let raw = r#"
        {
          /* transparent proxy inbound */
          "inbounds": [
            { "protocol": "dokodemo-door", "port": 12345 }
          ],
          "outbounds": [
            { "protocol": "freedom", "tag": "direct" }
          ],
          "api": { "tag": "api" }
        }
        "#;
        let (out, ext) = sanitize_engine_config(SidecarEngine::Xray, raw, 45678).unwrap();
        assert_eq!(ext, "json");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["inbounds"][0]["protocol"], "socks");
        assert_eq!(parsed["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(parsed["inbounds"][0]["port"], 45678);
        assert!(parsed.get("api").is_none());
        assert_eq!(parsed["outbounds"][0]["protocol"], "freedom");
    }

    #[test]
    fn auto_detects_sing_box_mihomo_and_xray_configs() {
        let sb = r#"{ "outbounds": [{ "type": "vless", "tag": "proxy" }] }"#;
        assert_eq!(
            detect_sidecar_engine(Path::new("cfg.json"), sb).unwrap(),
            SidecarEngine::SingBox
        );

        let xr = r#"{ "outbounds": [{ "protocol": "vless", "tag": "proxy" }] }"#;
        assert_eq!(
            detect_sidecar_engine(Path::new("cfg.json"), xr).unwrap(),
            SidecarEngine::Xray
        );

        let mh = "proxies:\n  - name: hk\n    type: ss\n";
        let detected = detect_sidecar_engine(Path::new("profile.yaml"), mh).unwrap();
        assert!(matches!(detected, SidecarEngine::Mihomo | SidecarEngine::Clash));
    }

    #[test]
    fn sanitizes_v2rayn_exported_xray_json() {
        let v2rayn = r#"
        {
          "log": { "loglevel": "warning" },
          "api": { "tag": "api", "services": ["StatsService"] },
          "stats": {},
          "inbounds": [
            { "tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks" },
            { "tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http" },
            { "tag": "api", "port": 10810, "listen": "127.0.0.1", "protocol": "dokodemo-door" }
          ],
          "outbounds": [
            { "tag": "proxy", "protocol": "vless", "settings": {} },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
          ],
          "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
              { "type": "field", "inboundTag": ["api"], "outboundTag": "api" },
              { "type": "field", "outboundTag": "direct", "domain": ["geosite:cn"] },
              { "type": "field", "outboundTag": "direct", "ip": ["geoip:private", "geoip:cn"] }
            ]
          }
        }
        "#;
        assert_eq!(
            detect_sidecar_engine(Path::new("v2rayn.json"), v2rayn).unwrap(),
            SidecarEngine::Xray
        );
        let (out, ext) = sanitize_engine_config(SidecarEngine::Xray, v2rayn, 41234).unwrap();
        assert_eq!(ext, "json");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(parsed.get("api").is_none());
        assert!(parsed.get("stats").is_none());
        assert_eq!(parsed["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["inbounds"][0]["port"], 41234);
        let rules = parsed["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["inboundTag"][0], "sandbox-claude-in");
        assert_eq!(rules[0]["outboundTag"], "proxy");
    }

    #[test]
    fn supports_xray_chained_proxy_in_any_order_and_multi_hop() {
        // 3-hop chain where relay/mid appear BEFORE landing (`relay -> mid -> landing`)
        let chained = r#"
        {
          "inbounds": [{ "port": 10808, "protocol": "socks" }],
          "outbounds": [
            { "tag": "relay", "protocol": "vless", "settings": {} },
            {
              "tag": "mid",
              "protocol": "trojan",
              "streamSettings": { "sockopt": { "dialerProxy": "relay" } }
            },
            {
              "tag": "landing",
              "protocol": "socks",
              "streamSettings": { "sockopt": { "dialerProxy": "mid" } }
            },
            { "tag": "direct", "protocol": "freedom" }
          ]
        }
        "#;
        let (out, _) = sanitize_engine_config(SidecarEngine::Xray, chained, 42222).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        // All outbounds preserved so Xray can dial landing -> mid -> relay
        assert_eq!(parsed["outbounds"].as_array().unwrap().len(), 4);
        // Must route sandbox traffic to the terminal landing node, NOT relay!
        assert_eq!(parsed["routing"]["rules"][0]["outboundTag"], "landing");

        // Legacy `proxySettings.tag` style chain (`relay` first, `landing` second)
        let legacy_chain = r#"
        {
          "outbounds": [
            { "tag": "relay", "protocol": "vless" },
            { "tag": "landing-socks", "protocol": "socks", "proxySettings": { "tag": "relay" } }
          ]
        }
        "#;
        let (out2, _) = sanitize_engine_config(SidecarEngine::Xray, legacy_chain, 42223).unwrap();
        let parsed2: serde_json::Value = serde_json::from_str(&out2).unwrap();
        assert_eq!(parsed2["routing"]["rules"][0]["outboundTag"], "landing-socks");

        // Physical NIC bypass binds `sendThrough` on root relay ONLY (not chained landing!)
        let phys_ip: std::net::Ipv4Addr = "192.168.3.12".parse().unwrap();
        let (out3, _) = sanitize_engine_config_with_bind(
            SidecarEngine::Xray,
            chained,
            42224,
            Some(("wld0", phys_ip)),
        )
        .unwrap();
        let parsed3: serde_json::Value = serde_json::from_str(&out3).unwrap();
        let obs = parsed3["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "relay");
        assert_eq!(obs[0]["sendThrough"], "192.168.3.12");
        assert_eq!(obs[2]["tag"], "landing");
        assert!(obs[2].get("sendThrough").is_none());
    }
}
