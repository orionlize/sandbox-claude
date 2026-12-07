//! Isolated in-sandbox virtual desktop (`Xvfb` + lightweight WM + private D-Bus) supervisor.
//!
//! Runs strictly INSIDE the Linux `bwrap` sandbox (launched by `__sandbox-exec --ui`):
//! - Never connects to or exposes the host's X11 / Wayland / D-Bus session.
//! - Uses `Xvfb -displayfd` so concurrent sandboxes sharing a netns (`shared_egress = true`)
//!   never collide on display numbers or abstract `@/tmp/.X11-unix/X<N>` sockets.
//! - Generates a per-session random 128-bit `MIT-MAGIC-COOKIE-1` Xauthority file (`0600`)
//!   so other sandboxes in a shared netns cannot connect to this session's Xvfb display.

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct UiDesktopOptions {
    pub width: u16,
    pub height: u16,
    pub window_manager: String,
    pub dbus: bool,
    pub software_gl: bool,
}

impl Default for UiDesktopOptions {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 800,
            window_manager: "auto".to_string(),
            dbus: true,
            software_gl: true,
        }
    }
}

/// Encodes one or two `MIT-MAGIC-COOKIE-1` records in standard big-endian `.Xauthority` format.
///
/// Always includes a `FamilyWild` (`0xFFFF`, empty address & display) entry so `Xvfb -auth` and
/// `x11rb` authenticate before/after `-displayfd` allocates a display number. When
/// `local_host_and_display` is supplied, also prepends a `FamilyLocal` (`256`) record for maximum
/// compatibility with legacy `libX11` / GTK / Qt / Chromium clients.
pub fn encode_xauthority_entries(
    cookie: &[u8; 16],
    local_host_and_display: Option<(&str, &str)>,
) -> Vec<u8> {
    fn push_record(buf: &mut Vec<u8>, family: u16, addr: &[u8], number: &[u8], cookie: &[u8; 16]) {
        const PROTO: &[u8] = b"MIT-MAGIC-COOKIE-1";
        buf.extend_from_slice(&family.to_be_bytes());
        buf.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        buf.extend_from_slice(addr);
        buf.extend_from_slice(&(number.len() as u16).to_be_bytes());
        buf.extend_from_slice(number);
        buf.extend_from_slice(&(PROTO.len() as u16).to_be_bytes());
        buf.extend_from_slice(PROTO);
        buf.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
        buf.extend_from_slice(cookie);
    }

    let mut out = Vec::with_capacity(128);
    if let Some((host, display_num)) = local_host_and_display {
        const FAMILY_LOCAL: u16 = 256;
        push_record(
            &mut out,
            FAMILY_LOCAL,
            host.as_bytes(),
            display_num.as_bytes(),
            cookie,
        );
    }
    const FAMILY_WILD: u16 = 0xFFFF;
    push_record(&mut out, FAMILY_WILD, b"", b"", cookie);
    out
}

/// Parses `DBUS_SESSION_BUS_ADDRESS` and `DBUS_SESSION_BUS_PID` from `dbus-launch --sh-syntax`.
pub fn parse_dbus_launch_output(stdout: &str) -> (Option<String>, Option<u32>) {
    let mut addr = None;
    let mut pid = None;
    for raw_line in stdout.lines() {
        let line = raw_line.trim().trim_end_matches(';');
        if let Some(rest) = line.strip_prefix("DBUS_SESSION_BUS_ADDRESS=") {
            let unquoted = rest
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_string();
            if !unquoted.is_empty() {
                addr = Some(unquoted);
            }
        } else if let Some(rest) = line.strip_prefix("DBUS_SESSION_BUS_PID=") {
            if let Ok(parsed) = rest.trim().trim_matches('\'').trim_matches('"').parse::<u32>() {
                pid = Some(parsed);
            }
        }
    }
    (addr, pid)
}

#[cfg(target_os = "linux")]
pub struct VirtualDesktop {
    xauthority: PathBuf,
    pub envs: BTreeMap<String, String>,
    xvfb_child: std::process::Child,
    wm_child: Option<std::process::Child>,
    dbus_pid: Option<u32>,
    xvfb_log: PathBuf,
}

#[cfg(target_os = "linux")]
impl VirtualDesktop {
    pub fn start(opts: &UiDesktopOptions) -> Result<Self> {
        use rand::RngCore;
        use std::fs::OpenOptions;
        use std::io::Read;
        use std::os::fd::{FromRawFd, RawFd};
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let xvfb_bin = crate::claude_bin::which_in_path("Xvfb").ok_or_else(|| {
            anyhow::anyhow!(
                "`Xvfb` not found in PATH inside sandbox. Install it on the host (e.g. `sudo pacman -S xorg-server-xvfb` or `sudo apt install xvfb`) to use `[ui]` / `--ui`."
            )
        })?;

        let pid = std::process::id();
        let mut cookie = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut cookie);

        let xauthority = PathBuf::from(format!("/tmp/.sc-xauth-{}", pid));
        write_private_file(&xauthority, &encode_xauthority_entries(&cookie, None))
            .with_context(|| format!("failed to write Xauthority file {}", xauthority.display()))?;

        let xvfb_log = PathBuf::from(format!("/tmp/.sc-xvfb-{}.log", pid));
        let log_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&xvfb_log)
            .with_context(|| format!("failed to create Xvfb log {}", xvfb_log.display()))?;

        // Create pipe for `Xvfb -displayfd <fd>`: keep read end CLOEXEC, keep write end inheritable.
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            let _ = std::fs::remove_file(&xauthority);
            anyhow::bail!("failed to create pipe for Xvfb -displayfd: {}", err);
        }
        let read_fd: RawFd = fds[0];
        let write_fd: RawFd = fds[1];
        unsafe {
            libc::fcntl(read_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(read_fd, libc::F_SETFL, libc::O_NONBLOCK);
            // Ensure write_fd is NOT CLOEXEC so Xvfb inherits it.
            let flags = libc::fcntl(write_fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(write_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
        }

        let screen_spec = format!("{}x{}x24", opts.width, opts.height);
        let mut cmd = Command::new(&xvfb_bin);
        cmd.arg("-displayfd")
            .arg(write_fd.to_string())
            .arg("-screen")
            .arg("0")
            .arg(&screen_spec)
            .arg("-nolisten")
            .arg("tcp")
            .arg("-auth")
            .arg(&xauthority)
            .arg("+extension")
            .arg("XTEST")
            .arg("+extension")
            .arg("RANDR")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file));

        // Ensure Xvfb dies automatically if our wrapper process dies unexpectedly.
        unsafe {
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }

        let spawn_res = cmd.spawn();
        // Close write end in parent immediately so EOF is observed if Xvfb exits early.
        unsafe {
            libc::close(write_fd);
        }

        let mut xvfb_child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    libc::close(read_fd);
                }
                let _ = std::fs::remove_file(&xauthority);
                let _ = std::fs::remove_file(&xvfb_log);
                return Err(e)
                    .with_context(|| format!("failed to spawn Xvfb ({})", xvfb_bin.display()));
            }
        };

        // Read display number written by Xvfb (`"<num>\n"`) with a 10-second timeout.
        let mut reader = unsafe { std::fs::File::from_raw_fd(read_fd) };
        let mut raw_buf = Vec::new();
        let mut chunk = [0u8; 64];
        let deadline = Instant::now() + Duration::from_secs(10);
        let display_num: String = loop {
            match reader.read(&mut chunk) {
                Ok(0) => {
                    let log_tail = std::fs::read_to_string(&xvfb_log).unwrap_or_default();
                    let _ = xvfb_child.kill();
                    let _ = xvfb_child.wait();
                    let _ = std::fs::remove_file(&xauthority);
                    let _ = std::fs::remove_file(&xvfb_log);
                    anyhow::bail!(
                        "Xvfb exited before reporting a display number{}",
                        if log_tail.trim().is_empty() {
                            String::new()
                        } else {
                            format!(": {}", log_tail.trim())
                        }
                    );
                }
                Ok(n) => {
                    raw_buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw_buf.iter().position(|&b| b == b'\n') {
                        let s = String::from_utf8_lossy(&raw_buf[..pos]).trim().to_string();
                        if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
                            break s;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Ok(Some(status)) = xvfb_child.try_wait() {
                        let log_tail = std::fs::read_to_string(&xvfb_log).unwrap_or_default();
                        let _ = std::fs::remove_file(&xauthority);
                        let _ = std::fs::remove_file(&xvfb_log);
                        anyhow::bail!(
                            "Xvfb exited prematurely ({}){}",
                            status,
                            if log_tail.trim().is_empty() {
                                String::new()
                            } else {
                                format!(": {}", log_tail.trim())
                            }
                        );
                    }
                    if Instant::now() >= deadline {
                        let log_tail = std::fs::read_to_string(&xvfb_log).unwrap_or_default();
                        let _ = xvfb_child.kill();
                        let _ = xvfb_child.wait();
                        let _ = std::fs::remove_file(&xauthority);
                        let _ = std::fs::remove_file(&xvfb_log);
                        anyhow::bail!(
                            "timed out waiting for Xvfb -displayfd readiness{}",
                            if log_tail.trim().is_empty() {
                                String::new()
                            } else {
                                format!(": {}", log_tail.trim())
                            }
                        );
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    let _ = xvfb_child.kill();
                    let _ = xvfb_child.wait();
                    let _ = std::fs::remove_file(&xauthority);
                    let _ = std::fs::remove_file(&xvfb_log);
                    return Err(e).context("error reading Xvfb -displayfd pipe");
                }
            }
        };
        drop(reader);

        // Rewrite Xauthority with both FamilyLocal(<hostname>, <display_num>) and FamilyWild.
        let hostname = current_hostname().unwrap_or_else(|| "localhost".to_string());
        let _ = write_private_file(
            &xauthority,
            &encode_xauthority_entries(&cookie, Some((&hostname, &display_num))),
        );

        let display = format!(":{}", display_num);
        let mut envs = BTreeMap::new();
        envs.insert("DISPLAY".to_string(), display.clone());
        envs.insert(
            "XAUTHORITY".to_string(),
            xauthority.to_string_lossy().into_owned(),
        );

        // Ensure a writable private XDG_RUNTIME_DIR exists inside the sandbox.
        let xdg_runtime = PathBuf::from(format!("/tmp/xdg-runtime-{}", pid));
        if std::fs::create_dir_all(&xdg_runtime).is_ok() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&xdg_runtime, std::fs::Permissions::from_mode(0o700));
            envs.insert(
                "XDG_RUNTIME_DIR".to_string(),
                xdg_runtime.to_string_lossy().into_owned(),
            );
        }

        if opts.software_gl {
            envs.insert("LIBGL_ALWAYS_SOFTWARE".to_string(), "1".to_string());
            envs.insert("GALLIUM_DRIVER".to_string(), "llvmpipe".to_string());
        }

        // Start isolated in-sandbox session D-Bus if requested and available.
        let mut dbus_pid = None;
        if opts.dbus {
            if let Some(dbus_launch) = crate::claude_bin::which_in_path("dbus-launch") {
                if let Ok(out) = Command::new(dbus_launch)
                    .arg("--sh-syntax")
                    .envs(&envs)
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()
                {
                    if out.status.success() {
                        let text = String::from_utf8_lossy(&out.stdout);
                        let (addr, dpid) = parse_dbus_launch_output(&text);
                        if let Some(a) = addr {
                            envs.insert("DBUS_SESSION_BUS_ADDRESS".to_string(), a);
                        }
                        dbus_pid = dpid;
                    }
                }
            }
        }

        // Start optional lightweight window manager (openbox / fluxbox / custom).
        let wm_child = resolve_wm_binary(&opts.window_manager).and_then(|wm_path| {
            let mut wcmd = Command::new(wm_path);
            wcmd.envs(&envs)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                wcmd.pre_exec(|| {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                    Ok(())
                });
            }
            wcmd.spawn().ok()
        });

        Ok(Self {
            xauthority,
            envs,
            xvfb_child,
            wm_child,
            dbus_pid,
            xvfb_log,
        })
    }

    pub fn apply_env(&self, cmd: &mut tokio::process::Command) {
        for (k, v) in &self.envs {
            cmd.env(k, v);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for VirtualDesktop {
    fn drop(&mut self) {
        if let Some(mut wm) = self.wm_child.take() {
            let _ = wm.kill();
            let _ = wm.wait();
        }
        if let Some(dpid) = self.dbus_pid.take() {
            unsafe {
                libc::kill(dpid as libc::pid_t, libc::SIGTERM);
            }
        }
        let _ = self.xvfb_child.kill();
        let _ = self.xvfb_child.wait();
        let _ = std::fs::remove_file(&self.xauthority);
        let _ = std::fs::remove_file(&self.xvfb_log);
    }
}

#[cfg(target_os = "linux")]
fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn current_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..end]).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(target_os = "linux")]
fn resolve_wm_binary(setting: &str) -> Option<PathBuf> {
    let trimmed = setting.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("off") {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("auto") {
        for cand in ["openbox", "fluxbox", "metacity"] {
            if let Some(p) = crate::claude_bin::which_in_path(cand) {
                return Some(p);
            }
        }
        return None;
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        if p.is_file() { Some(p) } else { None }
    } else {
        crate::claude_bin::which_in_path(trimmed)
    }
}

#[cfg(not(target_os = "linux"))]
pub struct VirtualDesktop {
    pub envs: BTreeMap<String, String>,
}

#[cfg(not(target_os = "linux"))]
impl VirtualDesktop {
    pub fn start(_opts: &UiDesktopOptions) -> Result<Self> {
        anyhow::bail!("in-sandbox Xvfb virtual desktop is only supported on Linux");
    }

    pub fn apply_env(&self, _cmd: &mut tokio::process::Command) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xauthority_encodes_wild_and_local_entries() {
        let cookie = [0xABu8; 16];
        let wild_only = encode_xauthority_entries(&cookie, None);
        // family(2) + addr_len(2) + num_len(2) + proto_len(2) + 18 + data_len(2) + 16 = 44 bytes
        assert_eq!(wild_only.len(), 44);
        assert_eq!(&wild_only[0..2], &0xFFFFu16.to_be_bytes());
        assert_eq!(&wild_only[28..44], &cookie);

        let with_local = encode_xauthority_entries(&cookie, Some(("sandbox", "99")));
        // local entry: 2 + 2 + 7 + 2 + 2 + 2 + 18 + 2 + 16 = 53 bytes; plus wild 44 = 97 bytes
        assert_eq!(with_local.len(), 97);
        assert_eq!(&with_local[0..2], &256u16.to_be_bytes());
        assert_eq!(&with_local[4..11], b"sandbox");
        assert_eq!(&with_local[13..15], b"99");
        assert_eq!(&with_local[53..55], &0xFFFFu16.to_be_bytes());
    }

    #[test]
    fn parse_dbus_launch_sh_syntax() {
        let sample = "\
DBUS_SESSION_BUS_ADDRESS='unix:path=/tmp/dbus-abc123,guid=deadbeef';
export DBUS_SESSION_BUS_ADDRESS;
DBUS_SESSION_BUS_PID=4242;
";
        let (addr, pid) = parse_dbus_launch_output(sample);
        assert_eq!(
            addr.as_deref(),
            Some("unix:path=/tmp/dbus-abc123,guid=deadbeef")
        );
        assert_eq!(pid, Some(4242));
    }
}
