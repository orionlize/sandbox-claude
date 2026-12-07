use anyhow::{Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::guest_home_migration::{GuestHomeSync, sync_guest_home_references};
use crate::sandbox::linux_host::{MountEntry, host_boot_time};

pub const DEVICE_PROFILE_FILENAME: &str = "device-profile.json";
pub const DEVICE_PROFILE_VERSION: u32 = 1;
pub const VIRTUAL_UID: u32 = 1000;
pub const VIRTUAL_GID: u32 = 1000;

const HOSTNAME_PREFIXES: &[&str] = &[
    "ubuntu-ws",
    "devbox",
    "workstation",
    "linux-dev",
    "desktop",
    "laptop",
    "studio-linux",
    "buildbox",
];

const VIRTUAL_USERNAMES: &[&str] = &[
    "dev", "alex", "ryan", "liam", "noah", "eric", "owen", "mark", "paul", "adam", "nina",
    "emma", "maya", "sara", "kate", "cole", "luke", "evan",
];

const X86_CPU_MODELS: &[&str] = &[
    "Intel(R) Core(TM) i7-13700K",
    "Intel(R) Core(TM) i5-12600K",
    "Intel(R) Core(TM) Ultra 7 155H",
    "AMD Ryzen 7 7700X 8-Core Processor",
    "AMD Ryzen 9 7900 12-Core Processor",
];

const ARM_CPU_MODELS: &[&str] = &["ARM Neoverse-N1", "ARM Cortex-A76", "ARM Cortex-A78"];

const CPU_CORE_CHOICES: &[u32] = &[4, 8, 12, 16];

// Realistic Linux MemTotal values in KiB (slightly under 16 / 32 / 64 GiB due to kernel reservation)
const MEM_TOTAL_KB_CHOICES: &[u64] = &[16_192_448, 32_458_624, 65_128_704];

/// Persistent per-account / per-sandbox synthetic Linux device identity.
///
/// Stored at `<pool_or_sandbox_dir>/device-profile.json` (mode 0600) so:
/// 1. Real host identifiers (hostname, `/etc/machine-id`, `boot_id`, username, UID, SSH host keys,
///    disk UUIDs) are never exposed inside the bwrap sandbox.
/// 2. Each isolated account keeps a stable, realistic, internally consistent virtual device
///    identity across sessions instead of empty or erratic per-launch random values.
/// 3. Separate accounts (`sc account`) each receive distinct, non-correlated device identities.
///
/// `cpu_model`, `cpu_cores` and `mem_total_kb` size the macOS MicroVM only. The Linux bwrap
/// sandbox no longer fakes CPU / RAM / uptime / kernel version: `sysinfo(2)`, `sched_getaffinity`,
/// `MIDR_EL1` / `CPUID`, `CLOCK_BOOTTIME` and `uname(2)` reveal the real values anyway, and a
/// `/proc` file contradicting them is a stronger fingerprint than the value itself (see
/// [`crate::sandbox::linux_host`]). `kernel_cmdline` / `proc_version` are kept for profile
/// compatibility; the bwrap sandbox renders both from the running kernel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceProfile {
    pub version: u32,
    pub hostname: String,
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub machine_id: String,
    pub boot_id: String,
    /// Host boot time (`btime`) `boot_id` belongs to: a new host boot gets a new `boot_id`, as on
    /// a real machine, instead of one `boot_id` that survives every reboot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id_btime: Option<u64>,
    pub root_fs_uuid: String,
    #[serde(default = "default_hardware_uuid")]
    pub hardware_uuid: String,
    #[serde(default = "default_mac_address")]
    pub mac_address: String,
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub mem_total_kb: u64,
    pub uptime_base_sec: u64,
    pub kernel_cmdline: String,
    pub proc_version: String,
}

fn default_hardware_uuid() -> String {
    let mut rng = rand::thread_rng();
    random_uuid_v4(&mut rng)
}

fn default_mac_address() -> String {
    let mut rng = rand::thread_rng();
    random_local_mac(&mut rng)
}

impl DeviceProfile {
    /// Generates a fresh, realistic, architecture-consistent virtual Linux device profile.
    pub fn generate() -> Self {
        let mut rng = rand::thread_rng();

        let prefix = HOSTNAME_PREFIXES[rng.gen_range(0..HOSTNAME_PREFIXES.len())];
        let suffix: u16 = rng.r#gen();
        let hostname = format!("{}-{:04x}", prefix, suffix);

        let host_user = std::env::var("USER").ok();
        let candidates: Vec<&str> = VIRTUAL_USERNAMES
            .iter()
            .copied()
            .filter(|u| host_user.as_deref() != Some(*u))
            .collect();
        let username = if candidates.is_empty() {
            VIRTUAL_USERNAMES[rng.gen_range(0..VIRTUAL_USERNAMES.len())].to_string()
        } else {
            candidates[rng.gen_range(0..candidates.len())].to_string()
        };

        let machine_id = random_hex_bytes(&mut rng, 16);
        let boot_id = random_uuid_v4(&mut rng);
        let root_fs_uuid = random_uuid_v4(&mut rng);
        let hardware_uuid = random_uuid_v4(&mut rng);
        let mac_address = random_local_mac(&mut rng);

        let cpu_cores = CPU_CORE_CHOICES[rng.gen_range(0..CPU_CORE_CHOICES.len())];
        let mem_total_kb = MEM_TOTAL_KB_CHOICES[rng.gen_range(0..MEM_TOTAL_KB_CHOICES.len())];
        let uptime_base_sec = rng.gen_range(3_600..172_800);

        let (cpu_model, proc_version) = if cfg!(target_arch = "aarch64") {
            let label = ARM_CPU_MODELS[rng.gen_range(0..ARM_CPU_MODELS.len())];
            (
                label.to_string(),
                "Linux version 6.8.0-49-generic (buildd@bos03-arm64-018) \
                 (aarch64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42) \
                 #49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024"
                    .to_string(),
            )
        } else {
            let model = X86_CPU_MODELS[rng.gen_range(0..X86_CPU_MODELS.len())];
            (
                model.to_string(),
                "Linux version 6.8.0-49-generic (buildd@lcy02-amd64-042) \
                 (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42) \
                 #49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024"
                    .to_string(),
            )
        };

        let kernel_cmdline = format!(
            "BOOT_IMAGE=/boot/vmlinuz-6.8.0-49-generic root=UUID={} ro quiet splash",
            root_fs_uuid
        );

        Self {
            version: DEVICE_PROFILE_VERSION,
            hostname,
            username,
            uid: VIRTUAL_UID,
            gid: VIRTUAL_GID,
            machine_id,
            boot_id,
            boot_id_btime: None,
            root_fs_uuid,
            hardware_uuid,
            mac_address,
            cpu_model,
            cpu_cores,
            mem_total_kb,
            uptime_base_sec,
            kernel_cmdline,
            proc_version,
        }
    }

    pub fn guest_home(&self) -> String {
        format!("/home/{}", self.username)
    }

    pub fn is_valid(&self) -> bool {
        !self.hostname.trim().is_empty()
            && !self.username.trim().is_empty()
            && self.machine_id.len() == 32
            && self.machine_id.bytes().all(|b| b.is_ascii_hexdigit())
            && self.boot_id.len() == 36
            && self.hardware_uuid.len() == 36
            && is_valid_mac_address(&self.mac_address)
            && self.cpu_cores >= 1
            && self.mem_total_kb >= 1_048_576
    }

    pub fn render_machine_id(&self) -> String {
        format!("{}\n", self.machine_id)
    }

    pub fn render_hostname(&self) -> String {
        format!("{}\n", self.hostname)
    }

    pub fn render_hosts(&self) -> String {
        format!(
            "127.0.0.1\tlocalhost\n\
             127.0.1.1\t{host}\n\
             ::1\t\tlocalhost ip6-localhost ip6-loopback\n",
            host = self.hostname
        )
    }

    pub fn render_passwd(&self, shell: &str) -> String {
        format!(
            "root:x:0:0:root:/root:/bin/sh\n\
             daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
             nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
             {user}:x:{uid}:{gid}:{user}:/home/{user}:{shell}\n",
            user = self.username,
            uid = self.uid,
            gid = self.gid,
            shell = shell
        )
    }

    pub fn render_group(&self) -> String {
        format!(
            "root:x:0:\n\
             tty:x:5:\n\
             nogroup:x:65534:\n\
             {user}:x:{gid}:\n",
            user = self.username,
            gid = self.gid
        )
    }

    pub fn render_subid(&self) -> String {
        format!("{}:100000:65536\n", self.username)
    }

    /// `/etc/fstab` whose root entry uses the file system type (and btrfs subvolume) that
    /// `/proc/self/mountinfo` shows for the host root, so the two agree.
    pub fn render_fstab(&self, root: Option<&MountEntry>) -> String {
        let fstype = root.map(|r| r.fstype.as_str()).unwrap_or("ext4");
        let (opts, pass) = match (fstype, root.and_then(|r| r.btrfs_subvol())) {
            ("btrfs", Some(subvol)) => (format!("rw,relatime,subvol=/{subvol}"), 0),
            ("btrfs", None) => ("rw,relatime".to_string(), 0),
            ("ext4", _) => ("errors=remount-ro".to_string(), 1),
            _ => ("defaults".to_string(), 1),
        };
        format!(
            "# /etc/fstab: static file system information.\n\
             UUID={uuid} / {fstype} {opts} 0 {pass}\n",
            uuid = self.root_fs_uuid
        )
    }

    pub fn render_boot_id(&self) -> String {
        format!("{}\n", self.boot_id)
    }

    /// `/proc/cmdline` for the kernel that is really running (`uname -r`), booting the
    /// synthetic root UUID with the host root's file system options.
    pub fn render_cmdline(&self, kernel_release: &str, root: Option<&MountEntry>) -> String {
        let mut out = format!(
            "BOOT_IMAGE=/boot/vmlinuz-{kernel_release} root=UUID={} rw",
            self.root_fs_uuid
        );
        if let Some(subvol) = root.and_then(|r| r.btrfs_subvol()) {
            out.push_str(&format!(" rootflags=subvol={subvol}"));
        }
        out.push_str(" quiet\n");
        out
    }

    /// Ties `boot_id` to the host boot it was issued for: a different host boot time (beyond
    /// clock-adjustment jitter) issues a fresh random `boot_id`. Returns true when changed.
    pub fn sync_boot_id_with_host_boot(&mut self, host_btime: u64) -> bool {
        const JITTER_SECS: u64 = 300;
        match self.boot_id_btime {
            Some(prev) if prev.abs_diff(host_btime) <= JITTER_SECS => false,
            Some(_) => {
                self.boot_id = random_uuid_v4(&mut rand::thread_rng());
                self.boot_id_btime = Some(host_btime);
                true
            }
            // Profiles from before this field: adopt the current boot, keep the boot_id.
            None => {
                self.boot_id_btime = Some(host_btime);
                true
            }
        }
    }
}

/// Returns the profile file path adjacent to `<sandbox_home>` (`<scope_dir>/device-profile.json`).
pub fn profile_path_for_sandbox_home(sandbox_home: &Path) -> PathBuf {
    sandbox_home
        .parent()
        .unwrap_or(sandbox_home)
        .join(DEVICE_PROFILE_FILENAME)
}

/// True when `name` is one of the virtual usernames [`DeviceProfile::generate`] can pick.
pub fn is_known_virtual_username(name: &str) -> bool {
    VIRTUAL_USERNAMES.contains(&name)
}

/// Loads an existing persisted `DeviceProfile`, or generates and persists a new one (0600).
pub fn load_or_create_profile(sandbox_home: &Path) -> Result<DeviceProfile> {
    let path = profile_path_for_sandbox_home(sandbox_home);
    if path.is_file() {
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(mut profile) = serde_json::from_str::<DeviceProfile>(&raw) {
                if profile.is_valid() {
                    let boot_changed = host_boot_time()
                        .is_some_and(|bt| profile.sync_boot_id_with_host_boot(bt));
                    if boot_changed
                        || !raw.contains("\"mac_address\"")
                        || !raw.contains("\"hardware_uuid\"")
                    {
                        let _ = save_profile(&path, &profile);
                    }
                    return Ok(profile);
                }
            }
        }
    }

    let mut profile = DeviceProfile::generate();
    profile.boot_id_btime = host_boot_time();
    save_profile(&path, &profile)?;
    Ok(profile)
}

/// A rotated device profile together with what had to be rewritten inside the sandbox home.
#[derive(Debug, Clone)]
pub struct RotationOutcome {
    pub profile: DeviceProfile,
    /// Stale `/home/<previous user>` references re-pointed at the new virtual user's home.
    pub guest_home_sync: GuestHomeSync,
}

/// Generates a fresh `DeviceProfile`, overwrites the stored profile for `<sandbox_home>` and
/// migrates the sandbox home so everything the previous virtual user installed (e.g. the absolute
/// `~/.local/bin/claude` symlink) stays reachable under the new guest `$HOME`.
pub fn rotate_profile(sandbox_home: &Path) -> Result<RotationOutcome> {
    let path = profile_path_for_sandbox_home(sandbox_home);
    // Read the previous profile first: it is the authoritative "old guest home" for the migration.
    let previous = load_existing_profile(sandbox_home);
    let previous_home = previous.as_ref().map(|p| p.guest_home());
    let mut profile = DeviceProfile::generate();
    if let Some(prev) = &previous {
        for _ in 0..8 {
            if profile.username != prev.username {
                break;
            }
            profile = DeviceProfile::generate();
        }
    }
    profile.boot_id_btime = host_boot_time();
    save_profile(&path, &profile)?;
    let guest_home_sync = sync_guest_home_references(
        sandbox_home,
        &profile.guest_home(),
        previous_home.as_deref(),
    )?;
    Ok(RotationOutcome {
        profile,
        guest_home_sync,
    })
}

/// Loads an existing `DeviceProfile` if present without creating one.
pub fn load_existing_profile(sandbox_home: &Path) -> Option<DeviceProfile> {
    let path = profile_path_for_sandbox_home(sandbox_home);
    let raw = fs::read_to_string(&path).ok()?;
    let profile: DeviceProfile = serde_json::from_str(&raw).ok()?;
    if profile.is_valid() {
        Some(profile)
    } else {
        None
    }
}

pub(crate) fn save_profile(path: &Path, profile: &DeviceProfile) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let rendered = serde_json::to_string_pretty(profile)?;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to write device profile {}", path.display()))?;
    f.write_all(rendered.as_bytes())
        .with_context(|| format!("failed to write device profile {}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn random_hex_bytes<R: Rng>(rng: &mut R, len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rng.fill(&mut bytes[..]);
    // Guarantee non-zero machine-id
    if bytes.iter().all(|&b| b == 0) {
        bytes[0] = 0x42;
    }
    let mut s = String::with_capacity(len * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Generates a locally-administered unicast MAC address (bit 1 set, bit 0 clear: `52:54:00:xx:xx:xx`).
fn random_local_mac<R: Rng>(rng: &mut R) -> String {
    let b3: u8 = rng.r#gen();
    let b4: u8 = rng.r#gen();
    let b5: u8 = rng.r#gen();
    format!("52:54:00:{:02x}:{:02x}:{:02x}", b3, b4, b5)
}

/// Validates a 6-octet colon-separated unicast MAC address (e.g. `52:54:00:12:34:56`).
pub fn is_valid_mac_address(mac: &str) -> bool {
    let parts: Vec<&str> = mac.trim().split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    let mut octets = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return false;
        }
        let Ok(v) = u8::from_str_radix(part, 16) else {
            return false;
        };
        octets[idx] = v;
    }
    // Reject multicast (LSB of first octet == 1), all-zero, or broadcast MACs
    (octets[0] & 0x01) == 0 && !octets.iter().all(|&b| b == 0) && !octets.iter().all(|&b| b == 0xff)
}

fn random_uuid_v4<R: Rng>(rng: &mut R) -> String {
    let mut b = [0u8; 16];
    rng.fill(&mut b);
    // RFC 4122 version 4 & variant 10xx
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_profile_is_valid_and_renders_consistent_files() {
        let p = DeviceProfile::generate();
        assert!(p.is_valid());
        assert_eq!(p.machine_id.len(), 32);
        assert_eq!(p.boot_id.len(), 36);
        assert_eq!(&p.boot_id[14..15], "4");
        assert_eq!(p.hardware_uuid.len(), 36);
        assert!(is_valid_mac_address(&p.mac_address));
        assert!(p.mac_address.starts_with("52:54:00:"));
        assert_eq!(p.uid, 1000);
        assert_eq!(p.gid, 1000);

        assert_eq!(p.render_machine_id().trim(), p.machine_id);
        assert_eq!(p.render_hostname().trim(), p.hostname);
        assert!(p.render_hosts().contains(&p.hostname));
        assert!(p.render_passwd("/bin/bash").contains(&format!(
            "{}:x:1000:1000:{}:/home/{}:/bin/bash",
            p.username, p.username, p.username
        )));
        assert!(p.render_group().contains(&format!("{}:x:1000:", p.username)));
        assert!(p.render_fstab(None).contains(&format!("UUID={} / ext4", p.root_fs_uuid)));
        let cmdline = p.render_cmdline("6.12.4-arch1-1", None);
        assert_eq!(
            cmdline,
            format!("BOOT_IMAGE=/boot/vmlinuz-6.12.4-arch1-1 root=UUID={} rw quiet\n", p.root_fs_uuid)
        );
    }

    #[test]
    fn fstab_and_cmdline_follow_host_root_filesystem() {
        let p = DeviceProfile::generate();
        let root = MountEntry {
            mount_point: "/".into(),
            fstype: "btrfs".into(),
            source: "/dev/nvme0n1p5".into(),
            super_opts: "rw,compress=zstd:1,ssd,subvolid=256,subvol=/@".into(),
        };
        let fstab = p.render_fstab(Some(&root));
        assert!(
            fstab.contains(&format!("UUID={} / btrfs rw,relatime,subvol=/@ 0 0", p.root_fs_uuid)),
            "{fstab}"
        );
        let cmdline = p.render_cmdline("7.2.13-2-3-fairydust-ARCH+", Some(&root));
        assert!(cmdline.contains("vmlinuz-7.2.13-2-3-fairydust-ARCH+ "), "{cmdline}");
        assert!(cmdline.contains(" rootflags=subvol=@ "), "{cmdline}");
        assert!(!cmdline.contains("splash") && !cmdline.contains("generic"), "{cmdline}");
    }

    #[test]
    fn boot_id_changes_only_on_new_host_boot() {
        let mut p = DeviceProfile::generate();
        let original = p.boot_id.clone();
        // Legacy profile without a recorded boot: adopt it, keep boot_id
        assert!(p.sync_boot_id_with_host_boot(1_000_000));
        assert_eq!(p.boot_id, original);
        // Same boot, small clock adjustment
        assert!(!p.sync_boot_id_with_host_boot(1_000_007));
        assert_eq!(p.boot_id, original);
        // Host rebooted
        assert!(p.sync_boot_id_with_host_boot(1_090_000));
        assert_ne!(p.boot_id, original);
        assert_eq!(p.boot_id_btime, Some(1_090_000));
        assert_eq!(&p.boot_id[14..15], "4");
    }

    #[test]
    fn load_or_create_persists_and_regenerate_rotates() {
        let dir = std::env::temp_dir().join(format!(
            "sandbox-claude-devprof-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let home = dir.join("home");
        fs::create_dir_all(&home).unwrap();

        let p1 = load_or_create_profile(&home).unwrap();
        let p2 = load_or_create_profile(&home).unwrap();
        assert_eq!(p1, p2);

        let p3 = rotate_profile(&home).unwrap().profile;
        assert_ne!(p1.machine_id, p3.machine_id);
        assert_ne!(p1.boot_id, p3.boot_id);

        let p4 = load_or_create_profile(&home).unwrap();
        assert_eq!(p3, p4);

        let _ = fs::remove_dir_all(&dir);
    }
}
