use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
    pub triggered_at: Option<String>,
    pub trip_count: u64,
    pub active_connections: usize,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub pinned_egress_ip: Option<String>,
    pub last_egress_ip: Option<String>,
}

struct InnerState {
    state: GateNetState,
    reason: Option<String>,
    triggered_at: Option<DateTime<Local>>,
    last_host_event_at: Option<DateTime<Local>>,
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
                triggered_at: None,
                last_host_event_at: None,
                trip_count: 0,
                consecutive_failures: 0,
                pinned_egress_ip: None,
                last_egress_ip: None,
                conns: HashMap::new(),
            }),
        })
    }

    pub fn is_tripped(&self) -> bool {
        self.enabled && self.tripped.load(Ordering::Acquire)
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
        }
        self.tripped.store(false, Ordering::Release);
    }

    pub fn set_last_egress_ip(&self, ip: String) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_egress_ip = Some(ip);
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
            guard.last_host_event_at = Some(Local::now());
        }
        self.trip(&format!("host network fluctuation: {}", detail));
    }

    pub fn seconds_since_last_event(&self) -> Option<u64> {
        let guard = self.inner.lock().ok()?;
        let latest = match (guard.triggered_at, guard.last_host_event_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }?;
        let elapsed = Local::now().signed_duration_since(latest).num_seconds();
        Some(elapsed.max(0) as u64)
    }

    /// Immediately engages emergency kill-switch and terminates EVERY active tunnel.
    pub fn trip(&self, reason: &str) -> usize {
        if !self.enabled {
            return 0;
        }
        // Reasons can quote names or errors that originate in the sandbox; they end up in the
        // log, in status output and on the terminal.
        let reason = crate::proxy::sanitize_log_text(reason);
        let reason = reason.as_ref();
        self.tripped.store(true, Ordering::Release);

        let (killed, was_already_tripped) = if let Ok(mut guard) = self.inner.lock() {
            let already = guard.state == GateNetState::Tripped;
            guard.state = GateNetState::Tripped;
            guard.reason = Some(reason.to_string());
            guard.triggered_at = Some(Local::now());
            guard.trip_count = guard.trip_count.saturating_add(1);

            let drained: Vec<(u64, oneshot::Sender<()>)> = guard.conns.drain().collect();
            let count = drained.len();
            for (_, tx) in drained {
                let _ = tx.send(());
            }
            (count, already)
        } else {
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
            guard.consecutive_failures = 0;
        }
        self.tripped.store(false, Ordering::Release);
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
            if self.enabled && guard.state == GateNetState::Tripped {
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
            triggered_at: guard.triggered_at.map(|t| t.to_rfc3339()),
            trip_count: guard.trip_count,
            active_connections: guard.conns.len(),
            allowed_requests: self.allowed_requests.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            pinned_egress_ip: guard.pinned_egress_ip.clone(),
            last_egress_ip: guard.last_egress_ip.clone(),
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
}
