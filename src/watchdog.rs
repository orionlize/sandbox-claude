use crate::config::{KillSwitchConfig, RecoveryMode};
use crate::daemon::EgressManager;
use crate::killswitch::KillSwitch;
use crate::upstream::{SharedDialer, UpstreamDialer};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

pub struct WatchdogHandle {
    stop: Arc<AtomicBool>,
    probe_task: Option<JoinHandle<()>>,
}

impl WatchdogHandle {
    pub fn shutdown(self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.probe_task {
            t.abort();
        }
    }
}

/// Performs initial arming verification (Fail-Closed if dedicated upstream or egress pin fails)
/// and spawns both the OS host-network fluctuation monitor and periodic upstream/IP probe.
pub async fn start_watchdog(
    cfg: KillSwitchConfig,
    dialer: SharedDialer,
    killswitch: Arc<KillSwitch>,
    egress_mgr: Option<Arc<EgressManager>>,
) -> WatchdogHandle {
    let stop = Arc::new(AtomicBool::new(false));

    if !cfg.enabled {
        killswitch.arm_ok(None);
        return WatchdogHandle {
            stop,
            probe_task: None,
        };
    }

    // 1. Initial arming check
    let mut initial_ok = true;
    let mut pinned_ip: Option<String> = None;
    let init_dialer = dialer.current();

    if cfg.pin_egress_ip {
        match init_dialer.fetch_egress_ip(&cfg.egress_check_url).await {
            Ok(ip) => {
                pinned_ip = Some(ip);
            }
            Err(e) => {
                initial_ok = false;
                killswitch.trip(&format!("initial egress IP pin failed: {}", e));
            }
        }
    } else if !matches!(init_dialer.kind, crate::upstream::UpstreamKind::Direct)
        && !cfg.probe_target.trim().is_empty()
    {
        if let Err(e) = init_dialer.probe_target(&cfg.probe_target).await {
            initial_ok = false;
            killswitch.trip(&format!("initial dedicated upstream probe failed: {}", e));
        }
    }

    if initial_ok {
        killswitch.arm_ok(pinned_ip);
    }

    // 2. Host OS network fluctuation watcher thread (Linux Netlink / macOS PF_ROUTE)
    if cfg.watch_host_network {
        let ks_clone = Arc::clone(&killswitch);
        let stop_clone = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("sandbox-claude-netwatch".into())
            .spawn(move || {
                watch_host_network_loop(ks_clone, stop_clone);
            })
            .ok();
    }

    // 3. Periodic sidecar liveness + upstream health probe + egress IP drift guard + auto-recovery
    let probe_task = if cfg.probe_interval_sec > 0 {
        let stop_clone = Arc::clone(&stop);
        let ks_clone = Arc::clone(&killswitch);
        let dialer_clone = dialer.clone();
        let mgr_clone = egress_mgr.clone();
        Some(tokio::spawn(async move {
            let active_interval = Duration::from_secs(cfg.probe_interval_sec.max(1));
            let tripped_interval = Duration::from_secs(cfg.probe_interval_sec.min(2).max(1));
            let mut e2e_failures: u32 = 0;
            let mut last_e2e_probe: Option<Instant> = None;
            loop {
                let sleep_dur = if ks_clone.is_tripped() {
                    tripped_interval
                } else {
                    active_interval
                };
                tokio::time::sleep(sleep_dur).await;
                if stop_clone.load(Ordering::Acquire) {
                    break;
                }

                let eff_cfg = if let Some(m) = &mgr_clone {
                    m.current_killswitch_cfg().await
                } else {
                    cfg.clone()
                };

                if ks_clone.is_tripped() {
                    e2e_failures = 0;
                    last_e2e_probe = None;
                    if eff_cfg.recovery == RecoveryMode::Auto {
                        let cooled = ks_clone
                            .seconds_since_last_event()
                            .map(|s| s >= eff_cfg.cooldown_sec)
                            .unwrap_or(false);
                        if cooled {
                            let mut restarted = false;
                            if let Some(m) = &mgr_clone {
                                if let Ok(did) = m.ensure_sidecar_healthy_or_restart(false).await {
                                    restarted = did;
                                }
                            }
                            let cur_d = dialer_clone.current();
                            let ok = if verify_upstream_and_ip(&eff_cfg, &cur_d, &ks_clone)
                                .await
                                .is_ok()
                            {
                                true
                            } else if !restarted {
                                // Sidecar might hold stale QUIC/Mux/DNS sockets after host network switch;
                                // hot-restart sidecar WITHOUT touching tun0 and retry once.
                                if let Some(m) = &mgr_clone {
                                    if m.has_sidecar().await
                                        && m.ensure_sidecar_healthy_or_restart(true).await.is_ok()
                                    {
                                        restarted = true;
                                        let refreshed = dialer_clone.current();
                                        verify_upstream_and_ip(&eff_cfg, &refreshed, &ks_clone)
                                            .await
                                            .is_ok()
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if ok {
                                ks_clone.resume(if restarted {
                                    "auto-recovery verified after sidecar hot-restart"
                                } else {
                                    "auto-recovery verified after cooldown"
                                });
                            }
                        }
                    }
                    continue;
                }

                // Active state: detect unexpected sidecar crash immediately
                if let Some(m) = &mgr_clone {
                    if m.is_sidecar_dead().await {
                        ks_clone.trip("isolated sidecar process exited unexpectedly");
                        continue;
                    }
                }

                let cur_dialer = dialer_clone.current();

                // Active state: end-to-end health of the egress path / egress IP drift. Both
                // probes need an answer from the far side; a successful dial alone proves nothing
                // behind a sidecar that acknowledges CONNECT before reaching the remote end.
                let outcome = if eff_cfg.pin_egress_ip {
                    match cur_dialer.fetch_egress_ip(&eff_cfg.egress_check_url).await {
                        Ok(current_ip) => {
                            ks_clone.set_last_egress_ip(current_ip.clone());
                            if let Some(pinned) = ks_clone.pinned_egress_ip() {
                                if current_ip != pinned {
                                    ks_clone.trip(&format!(
                                        "egress IP drifted from {} to {}",
                                        pinned, current_ip
                                    ));
                                    continue;
                                }
                            }
                            Some(Ok(()))
                        }
                        Err(e) => Some(Err(format!("egress IP probe: {:#}", e))),
                    }
                } else if !matches!(cur_dialer.kind, crate::upstream::UpstreamKind::Direct)
                    && !eff_cfg.probe_target.trim().is_empty()
                    && e2e_probe_due(&eff_cfg, last_e2e_probe, e2e_failures)
                {
                    last_e2e_probe = Some(Instant::now());
                    Some(
                        cur_dialer
                            .probe_target(&eff_cfg.probe_target)
                            .await
                            .map_err(|e| format!("end-to-end probe: {:#}", e)),
                    )
                } else {
                    None
                };

                // Counted here rather than in the kill-switch's shared counter: every successful
                // Gate dial resets that one, so far-side failures would never add up under load.
                match outcome {
                    Some(Ok(())) => {
                        e2e_failures = 0;
                        ks_clone.record_upstream_success();
                    }
                    Some(Err(detail)) => {
                        e2e_failures = e2e_failures.saturating_add(1);
                        if e2e_failures >= eff_cfg.max_consecutive_failures.max(1) {
                            ks_clone.trip(&format!(
                                "{} consecutive end-to-end probe failures: {}",
                                e2e_failures, detail
                            ));
                            e2e_failures = 0;
                        }
                    }
                    None => {}
                }
            }
        }))
    } else {
        None
    };

    WatchdogHandle { stop, probe_task }
}

/// Shortest spacing of the end-to-end TLS probe while the path is healthy. Each probe costs a
/// TLS handshake with `probe_target` (a few KB), so it does not follow `probe_interval_sec` down
/// to a few seconds; after a failure it does, to confirm or clear the failure quickly.
const E2E_PROBE_MIN_INTERVAL: Duration = Duration::from_secs(30);

fn e2e_probe_due(cfg: &KillSwitchConfig, last: Option<Instant>, failures: u32) -> bool {
    let spacing = if failures > 0 {
        Duration::from_secs(cfg.probe_interval_sec.max(1))
    } else {
        Duration::from_secs(cfg.probe_interval_sec).max(E2E_PROBE_MIN_INTERVAL)
    };
    last.is_none_or(|t| t.elapsed() + Duration::from_millis(250) >= spacing)
}

pub async fn verify_upstream_and_ip(
    cfg: &KillSwitchConfig,
    dialer: &UpstreamDialer,
    ks: &KillSwitch,
) -> anyhow::Result<()> {
    if cfg.pin_egress_ip {
        let current_ip = dialer.fetch_egress_ip(&cfg.egress_check_url).await?;
        ks.set_last_egress_ip(current_ip.clone());
        if let Some(pinned) = ks.pinned_egress_ip() {
            if current_ip != pinned {
                anyhow::bail!(
                    "egress IP mismatch (expected {}, got {})",
                    pinned,
                    current_ip
                );
            }
        }
        return Ok(());
    }
    if !cfg.probe_target.trim().is_empty() {
        dialer.probe_target(&cfg.probe_target).await?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn watch_host_network_loop(ks: Arc<KillSwitch>, stop: Arc<AtomicBool>) {
    use std::mem;

    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return;
        }

        let mut addr: libc::sockaddr_nl = mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE) as u32;

        if libc::bind(
            fd,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        ) < 0
        {
            libc::close(fd);
            return;
        }

        let mut buf = [0u8; 8192];
        while !stop.load(Ordering::Acquire) {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ret = libc::poll(&mut pfd, 1, 500);
            if ret <= 0 {
                continue;
            }
            if (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n <= 0 {
                continue;
            }
            let len = n as usize;
            let mut offset = 0usize;
            while offset + mem::size_of::<libc::nlmsghdr>() <= len {
                let hdr = &*(buf.as_ptr().add(offset) as *const libc::nlmsghdr);
                if hdr.nlmsg_len < mem::size_of::<libc::nlmsghdr>() as u32 {
                    break;
                }
                let event_label = match hdr.nlmsg_type {
                    libc::RTM_NEWLINK => {
                        let ifname = extract_linux_link_ifname(&buf, offset, hdr.nlmsg_len as usize);
                        if ifname.as_deref().map(is_noisy_container_iface).unwrap_or(false) {
                            None
                        } else {
                            Some(match ifname {
                                Some(n) => format!("Linux link state changed ({} / RTM_NEWLINK)", n),
                                None => "Linux link state changed (RTM_NEWLINK)".to_string(),
                            })
                        }
                    }
                    libc::RTM_DELLINK => {
                        let ifname = extract_linux_link_ifname(&buf, offset, hdr.nlmsg_len as usize);
                        if ifname.as_deref().map(is_noisy_container_iface).unwrap_or(false) {
                            None
                        } else {
                            Some(match ifname {
                                Some(n) => format!("Linux link removed ({} / RTM_DELLINK)", n),
                                None => "Linux link removed (RTM_DELLINK)".to_string(),
                            })
                        }
                    }
                    libc::RTM_NEWADDR => {
                        Some("Linux IP address added/changed (RTM_NEWADDR)".to_string())
                    }
                    libc::RTM_DELADDR => {
                        Some("Linux IP address removed (RTM_DELADDR)".to_string())
                    }
                    libc::RTM_NEWROUTE => {
                        Some("Linux routing table changed (RTM_NEWROUTE)".to_string())
                    }
                    libc::RTM_DELROUTE => {
                        Some("Linux route deleted (RTM_DELROUTE)".to_string())
                    }
                    _ => None,
                };
                if let Some(label) = event_label {
                    ks.record_host_fluctuation(&label);
                }
                let aligned = ((hdr.nlmsg_len as usize) + 3) & !3;
                if aligned == 0 {
                    break;
                }
                offset = offset.saturating_add(aligned);
            }
        }

        libc::close(fd);
    }
}

/// Extracts `IFLA_IFNAME` (attribute type 3) from a Linux `RTM_NEWLINK`/`RTM_DELLINK` Netlink message.
#[cfg(target_os = "linux")]
unsafe fn extract_linux_link_ifname(buf: &[u8], msg_offset: usize, msg_len: usize) -> Option<String> {
    use std::mem;
    let hdr_len = (mem::size_of::<libc::nlmsghdr>() + 3) & !3;
    let ifi_len = (mem::size_of::<libc::ifinfomsg>() + 3) & !3;
    let msg_end = (msg_offset + msg_len).min(buf.len());
    let mut pos = msg_offset + hdr_len + ifi_len;

    while pos + 4 <= msg_end {
        let rta_len = u16::from_ne_bytes([buf[pos], buf[pos + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([buf[pos + 2], buf[pos + 3]]) & 0x3fff;
        if rta_len < 4 || pos + rta_len > msg_end {
            break;
        }
        // IFLA_IFNAME = 3
        if rta_type == 3 {
            let val = &buf[pos + 4..pos + rta_len];
            let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
            if end > 0 {
                return Some(String::from_utf8_lossy(&val[..end]).into_owned());
            }
        }
        let aligned = (rta_len + 3) & !3;
        if aligned == 0 {
            break;
        }
        pos += aligned;
    }
    None
}

/// Ignores ephemeral container / virtual bridge link churn (Docker `veth*`, etc.) so it does not
/// spuriously trip the host network kill-switch.
#[cfg(target_os = "linux")]
fn is_noisy_container_iface(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "lo"
        || n.starts_with("veth")
        || n.starts_with("docker")
        || n.starts_with("br-")
        || n.starts_with("cni")
        || n.starts_with("podman")
        || n.starts_with("virbr")
}

#[cfg(target_os = "macos")]
fn watch_host_network_loop(ks: Arc<KillSwitch>, stop: Arc<AtomicBool>) {
    unsafe {
        let fd = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0);
        if fd < 0 {
            return;
        }
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        let mut buf = [0u8; 4096];
        while !stop.load(Ordering::Acquire) {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ret = libc::poll(&mut pfd, 1, 500);
            if ret <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n < 4 {
                continue;
            }
            // BSD rt_msghdr layout: u16 rtm_msglen, u8 rtm_version, u8 rtm_type
            let rtm_type = buf[3] as libc::c_int;
            let event_label = match rtm_type {
                libc::RTM_ADD => Some("macOS route added (RTM_ADD)"),
                libc::RTM_DELETE => Some("macOS route deleted (RTM_DELETE)"),
                libc::RTM_CHANGE => Some("macOS route changed (RTM_CHANGE)"),
                libc::RTM_NEWADDR => Some("macOS interface address added (RTM_NEWADDR)"),
                libc::RTM_DELADDR => Some("macOS interface address removed (RTM_DELADDR)"),
                libc::RTM_IFINFO => Some("macOS interface state changed (RTM_IFINFO)"),
                _ => None,
            };
            if let Some(label) = event_label {
                ks.record_host_fluctuation(label);
            }
        }

        libc::close(fd);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn watch_host_network_loop(_ks: Arc<KillSwitch>, _stop: Arc<AtomicBool>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_to_end_probe_is_spaced_out_while_healthy_and_retried_quickly_after_a_failure() {
        let cfg = KillSwitchConfig {
            probe_interval_sec: 5,
            ..Default::default()
        };
        let now = Instant::now();
        assert!(e2e_probe_due(&cfg, None, 0));
        let ten_ago = now.checked_sub(Duration::from_secs(10)).unwrap();
        assert!(!e2e_probe_due(&cfg, Some(ten_ago), 0));
        assert!(e2e_probe_due(&cfg, Some(ten_ago), 1));
        let half_minute_ago = now.checked_sub(Duration::from_secs(30)).unwrap();
        assert!(e2e_probe_due(&cfg, Some(half_minute_ago), 0));

        let slow = KillSwitchConfig {
            probe_interval_sec: 120,
            ..Default::default()
        };
        assert!(!e2e_probe_due(&slow, Some(half_minute_ago), 0));
    }
}
