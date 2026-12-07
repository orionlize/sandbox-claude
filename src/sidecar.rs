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
    /// URL the Gate dials, including the inbound's per-start credentials. Never print it: use
    /// [`display_url`](Self::display_url) for logs, labels and status output.
    pub upstream_url: String,
    /// `upstream_url` without credentials.
    pub display_url: String,
    pub log_path: PathBuf,
    temp_config_path: Option<PathBuf>,
    child: Option<Child>,
}

impl SidecarHandle {
    /// Dialer label shown in egress logs and status output (never contains credentials).
    pub fn label(&self) -> String {
        format!("sidecar:{}({})", self.engine, self.display_url)
    }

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
            // The inbound listens on host loopback, reachable by every local process and user:
            // without credentials anyone on this machine could borrow the sandbox egress.
            let auth = SocksAuth::random();
            let mut notes = Vec::new();
            let (sanitized, ext) = sanitize_engine_config_with_bind(
                cfg.engine,
                &raw,
                port,
                bind_phys.as_ref().map(|(i, ip)| (i.as_str(), *ip)),
                &auth,
                &mut notes,
            )?;
            for note in notes {
                eprintln!("[sandbox-claude] sidecar `{}`: {}", cfg.engine, note);
            }
            let temp_path = run_dir.join(format!("sidecar-{}.{}", instance_tag, ext));
            write_private_file(&temp_path, sanitized.as_bytes()).with_context(|| {
                format!(
                    "failed to write sanitized sidecar config to {}",
                    temp_path.display()
                )
            })?;
            let url = format!(
                "socks5h://{}:{}@127.0.0.1:{}",
                auth.username, auth.password, port
            );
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
                .or_else(|| match parsed.scheme() {
                    "socks5" | "socks5h" => Some(1080),
                    _ => None,
                })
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
    let mut poll_ms: u64 = 10;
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

        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
        poll_ms = (poll_ms * 2).min(50);
    }

    Ok(SidecarHandle {
        engine: cfg.engine,
        binary_path,
        display_url: redact_url_credentials(&upstream_url),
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

/// Credentials of the sanitized sidecar's SOCKS5 inbound, fresh for every start.
#[derive(Debug, Clone)]
pub struct SocksAuth {
    pub username: String,
    pub password: String,
}

impl SocksAuth {
    pub fn random() -> Self {
        Self {
            username: format!("sc-{:08x}", rand::random::<u32>()),
            password: format!("{:032x}", rand::random::<u128>()),
        }
    }
}

/// `url` without user info, for logs, labels and status output.
pub fn redact_url_credentials(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.to_string()
        }
        Err(_) => "<invalid url>".to_string(),
    }
}

/// Creates (or truncates) `path` with mode 0600 before any secret is written into it.
fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(content)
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
    let mut notes = Vec::new();
    sanitize_engine_config_with_bind(
        engine,
        raw,
        ephemeral_port,
        None,
        &SocksAuth::random(),
        &mut notes,
    )
}

/// Sanitizes `raw` for `engine`. Besides the isolation described on [`sanitize_engine_config`],
/// the result never routes traffic directly: a direct final route is refused and direct members
/// are dropped from the groups it can reach. `notes` collects what was changed or cannot be
/// guaranteed, for the user.
pub fn sanitize_engine_config_with_bind(
    engine: SidecarEngine,
    raw: &str,
    ephemeral_port: u16,
    physical_bind: Option<(&str, std::net::Ipv4Addr)>,
    auth: &SocksAuth,
    notes: &mut Vec<String>,
) -> Result<(String, &'static str)> {
    match engine {
        SidecarEngine::SingBox => sanitize_sing_box_minimal(
            raw,
            ephemeral_port,
            physical_bind.map(|(_, ip)| ip),
            auth,
            notes,
        ),
        SidecarEngine::Mihomo | SidecarEngine::Clash => sanitize_mihomo_minimal(
            raw,
            ephemeral_port,
            physical_bind.map(|(iface, _)| iface),
            auth,
            notes,
        ),
        SidecarEngine::Xray => {
            sanitize_xray_minimal(raw, ephemeral_port, physical_bind.map(|(_, ip)| ip), auth)
        }
    }
}

fn sanitize_sing_box_minimal(
    raw: &str,
    ephemeral_port: u16,
    bind_ipv4: Option<std::net::Ipv4Addr>,
    auth: &SocksAuth,
    notes: &mut Vec<String>,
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
    let mut endpoints: Vec<serde_json::Value> = obj
        .get("endpoints")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    // Drop any dangling per-outbound/endpoint `domain_resolver` references since top-level `dns`
    // is stripped (avoids sing-box 1.12+ startup failures on missing resolver tags).
    for item in outbounds.iter_mut().chain(endpoints.iter_mut()) {
        if let Some(m) = item.as_object_mut() {
            m.remove("domain_resolver");
        }
    }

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
            // Skip selector/urltest groups that only contain direct/block members (e.g. ad-block groups).
            let non_proxy_tags: std::collections::HashSet<&str> = valid_tags
                .iter()
                .filter(|(_, typ)| matches!(typ.as_str(), "direct" | "block"))
                .map(|(tag, _)| tag.as_str())
                .collect();
            outbounds
                .iter()
                .find_map(|ob| {
                    let typ = ob.get("type").and_then(|t| t.as_str())?;
                    if !matches!(typ, "selector" | "urltest") {
                        return None;
                    }
                    let tag = ob.get("tag").and_then(|t| t.as_str())?;
                    let has_proxy_member = ob
                        .get("outbounds")
                        .and_then(|m| m.as_array())
                        .is_some_and(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str())
                                .any(|m| !non_proxy_tags.contains(m))
                        });
                    has_proxy_member.then(|| tag.to_string())
                })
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
    sing_box_forbid_direct(&mut outbounds, &endpoints, &final_tag, notes)?;

    // If bypassing host TUN, bind root dialer outbounds AND endpoints (those without `detour`)
    // to the physical NIC IPv4.
    if let Some(ip) = bind_ipv4 {
        let ip_str = ip.to_string();
        for ob in outbounds.iter_mut().chain(endpoints.iter_mut()) {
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
                "listen_port": ephemeral_port,
                "users": [{ "username": auth.username, "password": auth.password }]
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
    auth: &SocksAuth,
    notes: &mut Vec<String>,
) -> Result<(String, &'static str)> {
    let val: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(raw).context("failed to parse mihomo/clash YAML config")?;
    let src = val
        .as_mapping()
        .context("mihomo/clash config root must be a YAML mapping")?;

    let k = |s: &str| serde_yaml_ng::Value::String(s.to_string());

    let proxies = src.get(&k("proxies")).cloned();
    let mut proxy_groups = src.get(&k("proxy-groups")).cloned();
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
            // Prefer a group that has at least one non-DIRECT/REJECT/COMPATIBLE/PASS member (or dynamic providers).
            seq.iter()
                .find_map(|g| {
                    let name = g.get("name").and_then(|n| n.as_str())?;
                    let has_dynamic = g.get("use").is_some()
                        || g.get("include-all").and_then(|v| v.as_bool()).unwrap_or(false)
                        || g.get("include-all-proxies").and_then(|v| v.as_bool()).unwrap_or(false);
                    let has_proxy = g
                        .get("proxies")
                        .and_then(|p| p.as_sequence())
                        .is_some_and(|arr| {
                            arr.iter().filter_map(|v| v.as_str()).any(|m| {
                                !m.eq_ignore_ascii_case("DIRECT")
                                    && !m.eq_ignore_ascii_case("REJECT")
                                    && !m.eq_ignore_ascii_case("COMPATIBLE")
                                    && !m.eq_ignore_ascii_case("PASS")
                            })
                        });
                    (has_dynamic || has_proxy).then(|| name.to_string())
                })
                .or_else(|| {
                    seq.iter()
                        .find_map(|g| g.get("name").and_then(|n| n.as_str()).map(String::from))
                })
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
    mihomo_forbid_direct(&mut proxy_groups, proxies.as_ref(), &match_target, notes)?;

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
    minimal.insert(
        k("authentication"),
        serde_yaml_ng::Value::Sequence(vec![k(&format!(
            "{}:{}",
            auth.username, auth.password
        ))]),
    );
    // mihomo can exempt source prefixes from authentication; make sure loopback is not one.
    minimal.insert(k("skip-auth-prefixes"), serde_yaml_ng::Value::Sequence(vec![]));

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
    auth: &SocksAuth,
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
    // 3. No proxy outbound at all: refuse. Routing to `freedom` would send traffic directly, and
    //    `loopback` re-enters routing where no rule matches, ending at xray's default outbound.
    let is_proxy = |ob: &serde_json::Value| {
        let proto = ob.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
        !matches!(proto, "freedom" | "blackhole" | "dns" | "loopback" | "")
    };
    let proxy_idx = outbounds
        .iter()
        .position(|ob| {
            let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            is_proxy(ob) && xray_hop_of(ob).is_some() && !referenced_hops.contains(tag)
        })
        .or_else(|| outbounds.iter().position(is_proxy))
        .context(
            "xray config has no proxy outbound (only freedom / blackhole / dns / loopback); \
             refusing to start a sidecar that would send sandbox traffic directly",
        )?;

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
                    "auth": "password",
                    "accounts": [{ "user": auth.username, "pass": auth.password }],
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

/// sing-box: nothing reachable from `final_tag` may egress without the proxy. Direct members are
/// dropped from the selector / urltest groups on the way (a selector falls back to its first
/// member once the cached choice is gone, a urltest prefers whatever answers fastest — usually
/// direct); a direct final outbound or a group left with nothing else is refused.
fn sing_box_forbid_direct(
    outbounds: &mut [serde_json::Value],
    endpoints: &[serde_json::Value],
    final_tag: &str,
    notes: &mut Vec<String>,
) -> Result<()> {
    let types: std::collections::HashMap<String, String> = outbounds
        .iter()
        .chain(endpoints.iter())
        .filter_map(|o| {
            let tag = o.get("tag")?.as_str()?.to_string();
            let typ = o.get("type").and_then(|t| t.as_str()).unwrap_or("").to_string();
            Some((tag, typ))
        })
        .collect();
    let is_direct = |tag: &str| types.get(tag).is_some_and(|t| t == "direct");
    if is_direct(final_tag) {
        bail!(
            "sing-box config routes everything to the direct outbound `{}`; refusing to start a \
             sidecar that would send sandbox traffic directly",
            final_tag
        );
    }

    let mut queue = vec![final_tag.to_string()];
    let mut seen = std::collections::HashSet::new();
    while let Some(tag) = queue.pop() {
        if !seen.insert(tag.clone()) {
            continue;
        }
        let Some(group) = outbounds.iter_mut().find(|o| {
            o.get("tag").and_then(|t| t.as_str()) == Some(tag.as_str())
                && matches!(
                    o.get("type").and_then(|t| t.as_str()),
                    Some("selector" | "urltest")
                )
        }) else {
            continue;
        };
        let members: Vec<String> = group
            .get("outbounds")
            .and_then(|m| m.as_array())
            .map(|m| m.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let (direct, kept): (Vec<String>, Vec<String>) =
            members.into_iter().partition(|m| is_direct(m));
        if !direct.is_empty() {
            let obj = group.as_object_mut().expect("group outbound is an object");
            obj.insert("outbounds".to_string(), serde_json::json!(kept));
            if obj
                .get("default")
                .and_then(|d| d.as_str())
                .is_some_and(|d| direct.iter().any(|m| m == d))
            {
                obj.remove("default");
            }
            notes.push(format!(
                "dropped direct outbound(s) {} from group `{}` so sandbox traffic never leaves without the proxy",
                direct.join(", "),
                tag
            ));
        }
        if kept.is_empty() {
            bail!(
                "sing-box group `{}` contains nothing but direct outbounds; refusing to start a \
                 sidecar that would send sandbox traffic directly",
                tag
            );
        }
        queue.extend(kept);
    }
    Ok(())
}

/// mihomo / clash: the same guarantee as [`sing_box_forbid_direct`] for `DIRECT` and proxies of
/// `type: direct`. Group members that come from proxy providers, `include-all*` or filters are
/// only known at runtime, and mihomo routes a group that ends up empty to `COMPATIBLE`, which is
/// DIRECT — that cannot be ruled out here, so it is reported in `notes`.
fn mihomo_forbid_direct(
    proxy_groups: &mut Option<serde_yaml_ng::Value>,
    proxies: Option<&serde_yaml_ng::Value>,
    target: &str,
    notes: &mut Vec<String>,
) -> Result<()> {
    let direct_proxies: std::collections::HashSet<String> = proxies
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter(|p| {
                    p.get("type")
                        .and_then(|t| t.as_str())
                        .is_some_and(|t| t.eq_ignore_ascii_case("direct"))
                })
                .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let is_direct = |name: &str| {
        name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("COMPATIBLE")
            || name.eq_ignore_ascii_case("PASS")
            || direct_proxies.contains(name)
    };
    if is_direct(target) {
        bail!(
            "mihomo/clash config routes everything to `{}`, which connects directly; refusing to \
             start a sidecar that would send sandbox traffic directly",
            target
        );
    }

    let Some(groups) = proxy_groups.as_mut().and_then(|v| v.as_sequence_mut()) else {
        return Ok(());
    };
    let mut queue = vec![target.to_string()];
    let mut seen = std::collections::HashSet::new();
    while let Some(name) = queue.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(group) = groups
            .iter_mut()
            .find(|g| g.get("name").and_then(|n| n.as_str()) == Some(name.as_str()))
        else {
            continue;
        };
        let flag = |key: &str| group.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
        let includes_all = flag("include-all") || flag("include-all-proxies");
        let dynamic = includes_all
            || flag("include-all-providers")
            || group
                .get("use")
                .and_then(|u| u.as_sequence())
                .is_some_and(|u| !u.is_empty())
            || ["filter", "exclude-filter", "exclude-type"]
                .iter()
                .any(|key| group.get(*key).is_some());
        if includes_all && !direct_proxies.is_empty() {
            let mut names: Vec<&String> = direct_proxies.iter().collect();
            names.sort();
            bail!(
                "mihomo/clash group `{}` includes every proxy, among them direct proxies ({}); \
                 remove those from the sidecar config",
                name,
                names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ")
            );
        }
        let members: Vec<String> = group
            .get("proxies")
            .and_then(|m| m.as_sequence())
            .map(|m| m.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let (direct, kept): (Vec<String>, Vec<String>) =
            members.into_iter().partition(|m| is_direct(m));
        if !direct.is_empty() {
            if let Some(map) = group.as_mapping_mut() {
                map.insert(
                    serde_yaml_ng::Value::String("proxies".into()),
                    serde_yaml_ng::Value::Sequence(
                        kept.iter().map(|m| serde_yaml_ng::Value::String(m.clone())).collect(),
                    ),
                );
            }
            notes.push(format!(
                "dropped {} from group `{}` so sandbox traffic never leaves without the proxy",
                direct.join(", "),
                name
            ));
        }
        if dynamic {
            notes.push(format!(
                "group `{}` takes members from proxy providers / include-all / filters; if it \
                 ends up empty at runtime (provider failed to load, filter matches nothing), \
                 mihomo sends its traffic DIRECT (COMPATIBLE) — keep at least one fixed proxy in it",
                name
            ));
        } else if kept.is_empty() {
            bail!(
                "mihomo/clash group `{}` contains nothing but direct members; refusing to start \
                 a sidecar that would send sandbox traffic directly",
                name
            );
        }
        queue.extend(kept);
    }
    Ok(())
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
        || n.starts_with("vnet")
        || n.starts_with("cni")
        || n.starts_with("flannel")
        || n.starts_with("podman")
        || n.starts_with("lxc")
        || n.starts_with("incus")
        || n.starts_with("cali")
        || n.starts_with("cilium")
        || n.starts_with("vboxnet")
        || n.starts_with("vmnet")
        || n.starts_with("zt")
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
            { "protocol": "freedom", "tag": "direct" },
            { "protocol": "vless", "tag": "hk",
              "settings": { "vnext": [{ "address": "192.0.2.1", "port": 443, "users": [{ "id": "00000000-0000-0000-0000-000000000000" }] }] } }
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
        assert_eq!(parsed["routing"]["rules"][0]["outboundTag"], "hk");
    }

    /// Whatever the original config routes, the sanitized one never leaves without a proxy.
    #[test]
    fn sanitized_configs_never_route_directly() {
        let only_freedom = r#"{ "outbounds": [
            { "protocol": "freedom", "tag": "direct" },
            { "protocol": "blackhole", "tag": "block" } ] }"#;
        let err = sanitize_engine_config(SidecarEngine::Xray, only_freedom, 1).unwrap_err();
        assert!(err.to_string().contains("no proxy outbound"), "{err}");

        // sing-box: `final` points at a selector whose first member is direct, plus a urltest
        // that would pick direct whenever it answers fastest.
        let sb = r#"{
          "outbounds": [
            { "type": "selector", "tag": "select", "outbounds": ["direct", "auto", "hk"], "default": "direct" },
            { "type": "urltest", "tag": "auto", "outbounds": ["hk", "direct"] },
            { "type": "socks", "tag": "hk", "server": "192.0.2.1", "server_port": 1080 },
            { "type": "direct", "tag": "direct" }
          ],
          "route": { "final": "select" }
        }"#;
        let mut notes = Vec::new();
        let (out, _) = sanitize_engine_config_with_bind(
            SidecarEngine::SingBox, sb, 1, None, &SocksAuth::random(), &mut notes,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["route"]["final"], "select");
        assert_eq!(v["outbounds"][0]["outbounds"], serde_json::json!(["auto", "hk"]));
        assert!(v["outbounds"][0].get("default").is_none());
        assert_eq!(v["outbounds"][1]["outbounds"], serde_json::json!(["hk"]));
        assert_eq!(notes.len(), 2, "{notes:?}");

        let sb_direct_only = r#"{
          "outbounds": [
            { "type": "selector", "tag": "select", "outbounds": ["direct"] },
            { "type": "direct", "tag": "direct" }
          ],
          "route": { "final": "select" }
        }"#;
        assert!(sanitize_engine_config(SidecarEngine::SingBox, sb_direct_only, 1).is_err());
        let sb_only_direct_outbound = r#"{ "outbounds": [ { "type": "direct", "tag": "direct" } ] }"#;
        assert!(sanitize_engine_config(SidecarEngine::SingBox, sb_only_direct_outbound, 1).is_err());

        // mihomo: DIRECT and `type: direct` proxies are dropped from the groups MATCH reaches;
        // provider-based groups are flagged because mihomo turns an empty group into DIRECT.
        let mh = r#"
proxies:
  - { name: hk, type: socks5, server: 192.0.2.1, port: 1080 }
  - { name: my-direct, type: direct }
proxy-providers:
  sub: { type: http, url: "http://192.0.2.1/sub", path: ./sub.yaml }
proxy-groups:
  - { name: main, type: select, proxies: [DIRECT, auto, my-direct, hk] }
  - { name: auto, type: url-test, proxies: [DIRECT], use: [sub], url: "http://www.gstatic.com/generate_204" }
  - { name: unused, type: select, proxies: [DIRECT] }
rules:
  - MATCH,main
"#;
        let mut notes = Vec::new();
        let (out, _) = sanitize_engine_config_with_bind(
            SidecarEngine::Mihomo, mh, 1, None, &SocksAuth::random(), &mut notes,
        )
        .unwrap();
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&out).unwrap();
        let members = |i: usize| -> Vec<String> {
            v["proxy-groups"][i]["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .map(|m| m.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(members(0), ["auto", "hk"]);
        assert!(members(1).is_empty());
        assert_eq!(members(2), ["DIRECT"], "groups MATCH cannot reach are left alone");
        assert!(notes.iter().any(|n| n.contains("COMPATIBLE") && n.contains("`auto`")), "{notes:?}");

        let mh_direct_target = "proxies:
  - { name: hk, type: socks5, server: 192.0.2.1, port: 1080 }
proxy-groups:
  - { name: main, type: select, proxies: [DIRECT] }
rules:
  - MATCH,main
";
        assert!(sanitize_engine_config(SidecarEngine::Mihomo, mh_direct_target, 1).is_err());
        let mh_direct_proxy = "proxies:
  - { name: d, type: direct }
rules:
  - MATCH,d
";
        assert!(sanitize_engine_config(SidecarEngine::Mihomo, mh_direct_proxy, 1).is_err());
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
            &SocksAuth::random(),
            &mut Vec::new(),
        )
        .unwrap();
        let parsed3: serde_json::Value = serde_json::from_str(&out3).unwrap();
        let obs = parsed3["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "relay");
        assert_eq!(obs[0]["sendThrough"], "192.168.3.12");
        assert_eq!(obs[2]["tag"], "landing");
        assert!(obs[2].get("sendThrough").is_none());
    }
    #[test]
    fn sanitized_inbounds_require_the_per_start_credentials() {
        let auth = SocksAuth {
            username: "sc-0badc0de".into(),
            password: "f".repeat(32),
        };

        let sb = r#"{"outbounds":[{"type":"socks","tag":"up","server":"192.0.2.1","server_port":1080}]}"#;
        let (out, _) =
            sanitize_engine_config_with_bind(SidecarEngine::SingBox, sb, 1, None, &auth, &mut Vec::new()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["inbounds"][0]["users"],
            serde_json::json!([{ "username": auth.username, "password": auth.password }])
        );

        let mh = "proxies:\n  - {name: up, type: socks5, server: 192.0.2.1, port: 1080}\nrules:\n  - MATCH,up\n";
        let (out, _) =
            sanitize_engine_config_with_bind(SidecarEngine::Mihomo, mh, 1, None, &auth, &mut Vec::new()).unwrap();
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&out).unwrap();
        let expected = format!("{}:{}", auth.username, auth.password);
        assert_eq!(v["authentication"][0].as_str(), Some(expected.as_str()));
        assert_eq!(v["skip-auth-prefixes"].as_sequence().map(|s| s.len()), Some(0));

        let xr = r#"{"outbounds":[{"tag":"up","protocol":"socks","settings":{"servers":[{"address":"192.0.2.1","port":1080}]}}]}"#;
        let (out, _) =
            sanitize_engine_config_with_bind(SidecarEngine::Xray, xr, 1, None, &auth, &mut Vec::new()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["inbounds"][0]["settings"]["auth"], "password");
        assert_eq!(
            v["inbounds"][0]["settings"]["accounts"],
            serde_json::json!([{ "user": auth.username, "pass": auth.password }])
        );

        let (a, b) = (SocksAuth::random(), SocksAuth::random());
        assert_ne!(a.password, b.password);
        assert!(
            a.username
                .chars()
                .chain(a.password.chars())
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        );
        let url = format!("socks5h://{}:{}@127.0.0.1:1080", a.username, a.password);
        assert_eq!(redact_url_credentials(&url), "socks5h://127.0.0.1:1080");
    }
    /// Starts the real engines found in PATH and checks their inbound refuses clients without the
    /// per-start credentials. Run with `cargo test live_sidecar -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn live_sidecar_inbound_rejects_clients_without_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn greet(addr: &str, methods: &[u8]) -> [u8; 2] {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mut hello = vec![0x05, methods.len() as u8];
            hello.extend_from_slice(methods);
            s.write_all(&hello).await.unwrap();
            let mut resp = [0u8; 2];
            s.read_exact(&mut resp).await.unwrap();
            resp
        }

        async fn login(addr: &str, user: &str, pass: &str) -> Option<u8> {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut resp = [0u8; 2];
            s.read_exact(&mut resp).await.ok()?;
            if resp != [0x05, 0x02] {
                return None;
            }
            let mut req = vec![0x01, user.len() as u8];
            req.extend_from_slice(user.as_bytes());
            req.push(pass.len() as u8);
            req.extend_from_slice(pass.as_bytes());
            s.write_all(&req).await.unwrap();
            let mut status = [0u8; 2];
            s.read_exact(&mut status).await.ok()?;
            Some(status[1])
        }

        let dir = std::env::temp_dir().join(format!("sc-live-sidecar-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let configs = [
            (
                SidecarEngine::Xray,
                r#"{"outbounds":[{"tag":"up","protocol":"socks","settings":{"servers":[{"address":"192.0.2.1","port":1080}]}}]}"#,
            ),
            (
                SidecarEngine::SingBox,
                r#"{"outbounds":[{"type":"socks","tag":"up","server":"192.0.2.1","server_port":1080}]}"#,
            ),
            (
                SidecarEngine::Mihomo,
                "proxies:\n  - {name: up, type: socks5, server: 192.0.2.1, port: 1080}\nrules:\n  - MATCH,up\n",
            ),
        ];
        let mut tested = 0;
        for (engine, raw) in configs {
            let cfg_path = dir.join(format!("{engine}.conf"));
            fs::write(&cfg_path, raw).unwrap();
            let cfg = SidecarConfig {
                enabled: true,
                engine,
                config: cfg_path.to_string_lossy().into_owned(),
                bypass_host_tun: false,
                ..Default::default()
            };
            if resolve_sidecar_binary(&cfg).is_err() {
                eprintln!("{engine}: not installed, skipped");
                continue;
            }
            let handle = start_sidecar_tagged(&cfg, &dir, &dir, &format!("live-{engine}"))
                .await
                .unwrap();
            let url = Url::parse(&handle.upstream_url).unwrap();
            let addr = format!("127.0.0.1:{}", url.port().unwrap());
            let (user, pass) = (url.username().to_string(), url.password().unwrap().to_string());

            let no_auth = greet(&addr, &[0x00]).await;
            let wrong = login(&addr, &user, "wrong-password").await;
            let right = login(&addr, &user, &pass).await;
            eprintln!("{engine}: no-auth greeting -> {no_auth:02x?}, wrong password -> {wrong:?}, right -> {right:?}, label {}", handle.label());
            assert_eq!(no_auth, [0x05, 0xff], "{engine} accepted a client without credentials");
            assert_ne!(wrong, Some(0x00), "{engine} accepted a wrong password");
            assert_eq!(right, Some(0x00), "{engine} rejected the real credentials");
            assert!(!handle.label().contains(&pass));
            handle.shutdown().await;
            tested += 1;
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(tested > 0, "no sidecar engine installed");
    }
}
