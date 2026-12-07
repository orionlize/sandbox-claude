use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::oneshot;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateNetState {
    Arming,
    Active,
    Tripped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchSnapshot {
    pub state: GateNetState,
    pub reason: Option<String>,
    #[serde(default)]
    pub manual_cut: bool,
    pub triggered_at: Option<String>,
    pub trip_count: u64,
    pub active_connections: usize,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub pinned_egress_ip: Option<String>,
    pub last_egress_ip: Option<String>,
    /// Seconds elapsed since the last verified end-to-end egress probe (TLS ServerHello or egress IP
    /// fetch) succeeded against the current upstream without a subsequent trip or reload.
    #[serde(default)]
    pub last_verified_age_sec: Option<u64>,
}

struct InnerState {
    state: GateNetState,
    reason: Option<String>,
    /// True when tripped explicitly by the user (`sc net cut` / `sc use off`); watchdog
    /// auto-recovery and new-session auto-resume must never silently clear a manual cut.
    manual_cut: bool,
    triggered_at: Option<DateTime<Local>>,
    /// Monotonic timestamp of the most recent trip or host network fluctuation event
    /// (immune to NTP / wall-clock jumps during cooldown calculation).
    last_event_mono: Option<Instant>,
    /// Monotonic timestamp of the most recent verified end-to-end probe against the current egress.
    last_verified_mono: Option<Instant>,
    trip_count: u64,
    consecutive_failures: u32,
    pinned_egress_ip: Option<String>,
    last_egress_ip: Option<String>,
    conns: HashMap<u64, oneshot::Sender<()>>,
}

/// Thread-safe, fail-closed network kill-switch that tracks and immediately severs
/// all active proxy connections upon host network fluctuation or upstream failure.
pub struct KillSwitch {
    tripped: AtomicBool,
    enabled: bool,
    max_consecutive_failures: u32,
    next_conn_id: AtomicU64,
    allowed_requests: AtomicU64,
    blocked_requests: AtomicU64,
    log_path: PathBuf,
    inner: Mutex<InnerState>,
}

pub struct ConnGuard {
    id: u64,
    ks: Arc<KillSwitch>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.ks.inner.lock() {
            guard.conns.remove(&self.id);
        }
    }
}

impl KillSwitch {
    pub fn new(enabled: bool, max_consecutive_failures: u32, log_path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            tripped: AtomicBool::new(false),
            enabled,
            max_consecutive_failures: max_consecutive_failures.max(1),
            next_conn_id: AtomicU64::new(1),
            allowed_requests: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            log_path,
            inner: Mutex::new(InnerState {
                state: if enabled {
                    GateNetState::Arming
                } else {
                    GateNetState::Active
                },
                reason: None,
                manual_cut: false,
                triggered_at: None,
                last_event_mono: None,
                last_verified_mono: None,
                trip_count: 0,
                consecutive_failures: 0,
                pinned_egress_ip: None,
                last_egress_ip: None,
                conns: HashMap::new(),
            }),
        })
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }

    pub fn arm_ok(&self, pinned_ip: Option<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.state = GateNetState::Active;
            guard.reason = None;
            guard.consecutive_failures = 0;
            if let Some(ip) = pinned_ip {
                guard.pinned_egress_ip = Some(ip.clone());
                guard.last_egress_ip = Some(ip);
            }
            self.tripped.store(false, Ordering::Release);
        }
    }

    pub fn set_last_egress_ip(&self, ip: String) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_egress_ip = Some(ip);
        }
    }

    /// Updates or clears the pinned egress IP (used after a deliberate hot-reload to a new proxy).
    pub fn set_pinned_egress_ip(&self, ip: Option<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.pinned_egress_ip = ip.clone();
            if let Some(ip) = ip {
                guard.last_egress_ip = Some(ip);
            }
        }
    }

    pub fn pinned_egress_ip(&self) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.pinned_egress_ip.clone())
    }

    pub fn record_allowed(&self) {
        self.allowed_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_blocked(&self) {
        self.blocked_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that a real end-to-end egress probe (TLS ServerHello or egress IP fetch) just
    /// succeeded against the active upstream. Ignored while tripped.
    pub fn record_e2e_verified(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.state != GateNetState::Tripped {
                guard.last_verified_mono = Some(Instant::now());
            }
        }
    }

    /// Clears the cached end-to-end verification timestamp (e.g. after hot-reloading to an
    /// unprobed upstream or after a forced resume).
    pub fn clear_e2e_verified(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_verified_mono = None;
        }
    }

    pub fn record_upstream_success(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.consecutive_failures = 0;
        }
    }

    /// Counts a failure of the upstream hop itself (proxy unreachable, greeting or authentication
    /// failed). Never feed per-target dial results in here: sandboxed code chooses the targets, so
    /// a closed port would let any sandbox cut the shared egress for everyone.
    pub fn record_upstream_failure(&self, detail: &str) {
        if !self.enabled {
            return;
        }
        let should_trip = if let Ok(mut guard) = self.inner.lock() {
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            guard.consecutive_failures >= self.max_consecutive_failures
        } else {
            false
        };
        if should_trip {
            self.trip(&format!(
                "upstream consecutive failures ({}): {}",
                self.max_consecutive_failures, detail
            ));
        }
    }

    /// Records a host network fluctuation timestamp (used by auto-recovery cooldown).
    pub fn record_host_fluctuation(&self, detail: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_event_mono = Some(Instant::now());
        }
        self.trip(&format!("host network fluctuation: {}", detail));
    }

    pub fn seconds_since_last_event(&self) -> Option<u64> {
        let guard = self.inner.lock().ok()?;
        let latest = guard.last_event_mono?;
        Some(latest.elapsed().as_secs())
    }

    pub fn last_event_mono(&self) -> Option<Instant> {
        self.inner.lock().ok()?.last_event_mono
    }

    pub fn is_manual_cut(&self) -> bool {
        self.inner.lock().map(|g| g.manual_cut).unwrap_or(false)
    }

    /// Immediately engages emergency kill-switch due to an explicit operator command
    /// (`sc net cut` / `sc use off`). Watchdog auto-recovery will not clear this cut, and
    /// explicit manual cuts always fail closed even if automatic `killswitch.enabled = false`.
    pub fn trip_manual(&self, reason: &str) -> usize {
        self.trip_inner(reason, true)
    }

    /// Immediately engages emergency kill-switch and terminates EVERY active tunnel.
    pub fn trip(&self, reason: &str) -> usize {
        if !self.enabled {
            return 0;
        }
        self.trip_inner(reason, false)
    }

    fn trip_inner(&self, reason: &str, manual: bool) -> usize {
        // Reasons can quote names or errors that originate in the sandbox; they end up in the
        // log, in status output and on the terminal.
        let reason = crate::proxy::sanitize_log_text(reason);
        let reason = reason.as_ref();

        let (killed, was_already_tripped) = if let Ok(mut guard) = self.inner.lock() {
            let already = guard.state == GateNetState::Tripped;
            guard.state = GateNetState::Tripped;
            if manual {
                guard.manual_cut = true;
            }
            guard.reason = Some(reason.to_string());
            guard.triggered_at = Some(Local::now());
            guard.last_event_mono = Some(Instant::now());
            guard.last_verified_mono = None;
            guard.trip_count = guard.trip_count.saturating_add(1);
            // Update the atomic under the same mutex as `guard.state` so concurrent `trip`
            // and `resume` calls can never leave `tripped` and `state` out of sync.
            self.tripped.store(true, Ordering::Release);

            let drained: Vec<(u64, oneshot::Sender<()>)> = guard.conns.drain().collect();
            let count = drained.len();
            for (_, tx) in drained {
                let _ = tx.send(());
            }
            (count, already)
        } else {
            self.tripped.store(true, Ordering::Release);
            (0, false)
        };

        self.write_log("TRIPPED", reason, killed);

        if !was_already_tripped || killed > 0 {
            eprintln!(
                "\r\n[sandbox-claude] SANDBOX NETWORK DISCONNECTED: {} (severed {} active conn(s); Claude Code remains running; run `sc net resume` after network stabilizes)\r\n",
                reason, killed
            );
        }
        killed
    }

    /// Resumes sandbox networking (called after manual confirmation or verified auto-recovery).
    pub fn resume(&self, note: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.state = GateNetState::Active;
            guard.reason = None;
            guard.manual_cut = false;
            guard.consecutive_failures = 0;
            self.tripped.store(false, Ordering::Release);
        }
        self.write_log("RESUMED", note, 0);
    }

    /// Registers a live proxy tunnel; returns None if already tripped (fail-closed).
    pub fn register_conn(self: &Arc<Self>) -> Option<(ConnGuard, oneshot::Receiver<()>)> {
        if self.is_tripped() {
            return None;
        }
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut guard) = self.inner.lock() {
            if guard.state == GateNetState::Tripped {
                return None;
            }
            guard.conns.insert(id, tx);
        } else {
            return None;
        }
        Some((
            ConnGuard {
                id,
                ks: Arc::clone(self),
            },
            rx,
        ))
    }

    pub fn snapshot(&self) -> KillSwitchSnapshot {
        let guard = self.inner.lock().unwrap();
        KillSwitchSnapshot {
            state: guard.state.clone(),
            reason: guard.reason.clone(),
            manual_cut: guard.manual_cut,
            triggered_at: guard.triggered_at.map(|t| t.to_rfc3339()),
            trip_count: guard.trip_count,
            active_connections: guard.conns.len(),
            allowed_requests: self.allowed_requests.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            pinned_egress_ip: guard.pinned_egress_ip.clone(),
            last_egress_ip: guard.last_egress_ip.clone(),
            last_verified_age_sec: guard.last_verified_mono.map(|t| t.elapsed().as_secs()),
        }
    }

    pub fn trip_reason(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|g| g.reason.clone())
    }

    fn write_log(&self, event: &str, reason: &str, killed: usize) {
        let path = crate::paths::resolve_daily_log_path(&self.log_path);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = writeln!(
                f,
                "{} [{}] killed={} reason={}",
                ts,
                event,
                killed,
                crate::proxy::sanitize_log_text(reason)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn trip_immediately_severs_active_connections() {
        let log_path = std::env::temp_dir().join("sandbox-claude-test-ks.log");
        let ks = KillSwitch::new(true, 2, log_path);
        ks.arm_ok(Some("1.2.3.4".into()));
        assert!(!ks.is_tripped());

        let (_g1, rx1) = ks.register_conn().expect("should register while active");
        let (_g2, rx2) = ks.register_conn().expect("should register while active");
        assert_eq!(ks.snapshot().active_connections, 2);

        let killed = ks.trip("wifi route changed");
        assert_eq!(killed, 2);
        assert!(ks.is_tripped());
        assert!(ks.register_conn().is_none(), "fail-closed when tripped");

        // Both cancellation receivers must fire immediately
        rx1.await.expect("conn 1 should receive kill signal");
        rx2.await.expect("conn 2 should receive kill signal");

        ks.resume("manual resume");
        assert!(!ks.is_tripped());
        assert!(ks.register_conn().is_some());
    }

    #[tokio::test]
    async fn manual_cut_flag_distinguishes_manual_from_automatic_trip() {
        let log_path = std::env::temp_dir().join("sandbox-claude-test-ks-manual.log");
        let ks = KillSwitch::new(true, 0, log_path);
        ks.arm_ok(Some("1.2.3.4".into()));
        assert!(!ks.is_manual_cut());
        assert!(!ks.snapshot().manual_cut);

        ks.trip("probe failed");
        assert!(ks.is_tripped());
        assert!(!ks.is_manual_cut());
        assert!(!ks.snapshot().manual_cut);

        ks.trip_manual("manual cut by user");
        assert!(ks.is_tripped());
        assert!(ks.is_manual_cut());
        assert!(ks.snapshot().manual_cut);

        // Subsequent automatic trips while already manually cut must not clear the manual flag.
        ks.trip("route changed");
        assert!(ks.is_manual_cut());

        ks.resume("manual resume");
        assert!(!ks.is_tripped());
        assert!(!ks.is_manual_cut());
        assert!(!ks.snapshot().manual_cut);
    }

    #[tokio::test]
    async fn manual_cut_disconnects_even_when_auto_killswitch_disabled() {
        let log_path = std::env::temp_dir().join("sandbox-claude-test-ks-disabled-manual.log");
        let ks = KillSwitch::new(false, 2, log_path);
        ks.arm_ok(None);
        assert!(!ks.is_tripped());

        // Automatic trips are no-ops when killswitch.enabled = false.
        assert_eq!(ks.trip("auto probe failed"), 0);
        assert!(!ks.is_tripped());

        let (_g, rx) = ks.register_conn().expect("should register while active");
        let killed = ks.trip_manual("operator sc net cut");
        assert_eq!(killed, 1);
        assert!(ks.is_tripped());
        assert!(ks.is_manual_cut());
        assert!(ks.register_conn().is_none(), "manual cut must fail closed");
        rx.await.expect("active tunnel must be severed");

        ks.resume("operator resume");
        assert!(!ks.is_tripped());
        assert!(!ks.is_manual_cut());
        assert!(ks.register_conn().is_some());
    }

    #[tokio::test]
    async fn e2e_verified_timestamp_tracks_active_health_and_clears_on_trip() {
        let log_path = std::env::temp_dir().join("sandbox-claude-test-ks-e2e.log");
        let ks = KillSwitch::new(true, 2, log_path);
        assert_eq!(ks.snapshot().last_verified_age_sec, None);

        ks.arm_ok(None);
        assert_eq!(ks.snapshot().last_verified_age_sec, None);

        ks.record_e2e_verified();
        assert!(ks.snapshot().last_verified_age_sec.is_some_and(|age| age <= 2));

        // Clearing resets cached verification (e.g. after hot-reload).
        ks.clear_e2e_verified();
        assert_eq!(ks.snapshot().last_verified_age_sec, None);

        ks.record_e2e_verified();
        assert!(ks.snapshot().last_verified_age_sec.is_some());

        // Tripping clears cached verification and ignores writes while tripped.
        ks.trip("route changed");
        assert_eq!(ks.snapshot().last_verified_age_sec, None);
        ks.record_e2e_verified();
        assert_eq!(ks.snapshot().last_verified_age_sec, None);
    }
}
