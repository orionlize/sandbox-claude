use anyhow::{Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::guest_home_migration::{GuestHomeSync, sync_guest_home_references};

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

const ARM_CPU_MODELS: &[(&str, &str, &str)] = &[
    // (display label, CPU implementer, CPU part)
    ("ARM Neoverse-N1", "0x41", "0xd0c"),
    ("ARM Cortex-A76", "0x41", "0xd0b"),
    ("ARM Cortex-A78", "0x41", "0xd41"),
];

const CPU_CORE_CHOICES: &[u32] = &[4, 8, 12, 16];

// Realistic Linux MemTotal values in KiB (slightly under 16 / 32 / 64 GiB due to kernel reservation)
const MEM_TOTAL_KB_CHOICES: &[u64] = &[16_192_448, 32_458_624, 65_128_704];

/// Persistent per-account / per-sandbox synthetic Linux device identity.
///
/// Stored at `<pool_or_sandbox_dir>/device-profile.json` (mode 0600) so:
/// 1. Real host identifiers (hostname, `/etc/machine-id`, `boot_id`, username, UID, SSH host keys,
///    disk UUIDs, CPU/RAM specs) are never exposed inside the sandbox.
/// 2. Each isolated account keeps a stable, realistic, internally consistent virtual device
///    identity across sessions instead of empty or erratic per-launch random values.
/// 3. Separate accounts (`sc account`) each receive distinct, non-correlated device identities.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceProfile {
    pub version: u32,
    pub hostname: String,
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub machine_id: String,
    pub boot_id: String,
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

        let username = VIRTUAL_USERNAMES[rng.gen_range(0..VIRTUAL_USERNAMES.len())].to_string();

        let machine_id = random_hex_bytes(&mut rng, 16);
        let boot_id = random_uuid_v4(&mut rng);
        let root_fs_uuid = random_uuid_v4(&mut rng);
        let hardware_uuid = random_uuid_v4(&mut rng);
        let mac_address = random_local_mac(&mut rng);

        let cpu_cores = CPU_CORE_CHOICES[rng.gen_range(0..CPU_CORE_CHOICES.len())];
        let mem_total_kb = MEM_TOTAL_KB_CHOICES[rng.gen_range(0..MEM_TOTAL_KB_CHOICES.len())];
        let uptime_base_sec = rng.gen_range(3_600..172_800);

        let (cpu_model, proc_version) = if cfg!(target_arch = "aarch64") {
            let (label, _, _) = ARM_CPU_MODELS[rng.gen_range(0..ARM_CPU_MODELS.len())];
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

    pub fn render_fstab(&self) -> String {
        format!(
            "# /etc/fstab: static file system information.\n\
             UUID={uuid} / ext4 errors=remount-ro 0 1\n",
            uuid = self.root_fs_uuid
        )
    }

    pub fn render_boot_id(&self) -> String {
        format!("{}\n", self.boot_id)
    }

    pub fn render_cmdline(&self) -> String {
        format!("{}\n", self.kernel_cmdline)
    }

    pub fn render_proc_version(&self) -> String {
        format!("{}\n", self.proc_version)
    }

    pub fn render_uptime(&self) -> String {
        // Add a small deterministic-looking fraction and realistic multi-core idle total
        let up = self.uptime_base_sec as f64 + 17.42;
        let idle = up * (self.cpu_cores.max(1) as f64) * 0.87;
        format!("{:.2} {:.2}\n", up, idle)
    }

    pub fn render_cpuinfo(&self) -> String {
        let cores = self.cpu_cores.clamp(1, 64);
        let mut out = String::new();
        if cfg!(target_arch = "aarch64") {
            let (implementer, part) = ARM_CPU_MODELS
                .iter()
                .find(|(label, _, _)| *label == self.cpu_model)
                .map(|(_, imp, p)| (*imp, *p))
                .unwrap_or(("0x41", "0xd0c"));
            for i in 0..cores {
                out.push_str(&format!(
                    "processor\t: {i}\n\
                     BogoMIPS\t: 48.00\n\
                     Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n\
                     CPU implementer\t: {implementer}\n\
                     CPU architecture: 8\n\
                     CPU variant\t: 0x0\n\
                     CPU part\t: {part}\n\
                     CPU revision\t: 1\n\n"
                ));
            }
        } else {
            let is_amd = self.cpu_model.contains("AMD");
            let vendor = if is_amd { "AuthenticAMD" } else { "GenuineIntel" };
            let family = if is_amd { 25 } else { 6 };
            let model = if is_amd { 97 } else { 183 };
            let flags = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 \
                         clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc \
                         rep_good nopl xtopology tsc_reliable nonstop_tsc cpuid pni pclmulqdq ssse3 \
                         fma cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand \
                         lahf_lm abm bmi1 avx2 smep bmi2 erms rdseed adx sha_ni";
            for i in 0..cores {
                out.push_str(&format!(
                    "processor\t: {i}\n\
                     vendor_id\t: {vendor}\n\
                     cpu family\t: {family}\n\
                     model\t\t: {model}\n\
                     model name\t: {name}\n\
                     stepping\t: 1\n\
                     microcode\t: 0x1000065\n\
                     cpu MHz\t\t: 3400.000\n\
                     cache size\t: 24576 KB\n\
                     physical id\t: 0\n\
                     siblings\t: {cores}\n\
                     core id\t\t: {i}\n\
                     cpu cores\t: {cores}\n\
                     apicid\t\t: {i}\n\
                     initial apicid\t: {i}\n\
                     fpu\t\t: yes\n\
                     fpu_exception\t: yes\n\
                     cpuid level\t: 22\n\
                     wp\t\t: yes\n\
                     flags\t\t: {flags}\n\
                     bogomips\t: 6800.00\n\
                     clflush size\t: 64\n\
                     cache_alignment\t: 64\n\
                     address sizes\t: 46 bits physical, 48 bits virtual\n\
                     power management:\n\n",
                    name = self.cpu_model
                ));
            }
        }
        out
    }

    pub fn render_meminfo(&self) -> String {
        let total = self.mem_total_kb.max(4_194_304);
        let mem_free = total / 4;
        let buffers = total / 32;
        let cached = total / 3;
        let mem_avail = mem_free + buffers + (cached * 3 / 4);
        let active = total / 3;
        let inactive = total / 4;
        let anon_pages = total / 5;
        let mapped = total / 16;
        let shmem = total / 64;
        let slab = total / 20;
        let s_reclaimable = slab * 2 / 3;
        let s_unreclaim = slab - s_reclaimable;
        let swap_total = 4_194_304u64;
        let swap_free = swap_total;

        format!(
            "MemTotal:       {total:>8} kB\n\
             MemFree:        {mem_free:>8} kB\n\
             MemAvailable:   {mem_avail:>8} kB\n\
             Buffers:        {buffers:>8} kB\n\
             Cached:         {cached:>8} kB\n\
             SwapCached:            0 kB\n\
             Active:         {active:>8} kB\n\
             Inactive:       {inactive:>8} kB\n\
             Active(anon):   {anon_pages:>8} kB\n\
             Inactive(anon):    32768 kB\n\
             Active(file):   {cached:>8} kB\n\
             Inactive(file): {buffers:>8} kB\n\
             Unevictable:           0 kB\n\
             Mlocked:               0 kB\n\
             SwapTotal:      {swap_total:>8} kB\n\
             SwapFree:       {swap_free:>8} kB\n\
             Dirty:               128 kB\n\
             Writeback:             0 kB\n\
             AnonPages:      {anon_pages:>8} kB\n\
             Mapped:         {mapped:>8} kB\n\
             Shmem:          {shmem:>8} kB\n\
             KReclaimable:   {s_reclaimable:>8} kB\n\
             Slab:           {slab:>8} kB\n\
             SReclaimable:   {s_reclaimable:>8} kB\n\
             SUnreclaim:     {s_unreclaim:>8} kB\n\
             KernelStack:       12288 kB\n\
             PageTables:        24576 kB\n"
        )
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
            if let Ok(profile) = serde_json::from_str::<DeviceProfile>(&raw) {
                if profile.is_valid() {
                    if !raw.contains("\"mac_address\"") || !raw.contains("\"hardware_uuid\"") {
                        let _ = save_profile(&path, &profile);
                    }
                    return Ok(profile);
                }
            }
        }
    }

    let profile = DeviceProfile::generate();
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
    let previous_home = load_existing_profile(sandbox_home).map(|p| p.guest_home());
    let profile = DeviceProfile::generate();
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
    }
    let rendered = serde_json::to_string_pretty(profile)?;
    fs::write(path, rendered)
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
        assert!(p.render_fstab().contains(&p.root_fs_uuid));
        assert!(p.render_cmdline().contains(&p.root_fs_uuid));

        let cpu = p.render_cpuinfo();
        let proc_count = cpu.lines().filter(|l| l.starts_with("processor\t:")).count();
        assert_eq!(proc_count, p.cpu_cores as usize);

        let mem = p.render_meminfo();
        assert!(mem.contains(&format!("MemTotal:")));
        assert!(mem.contains(&p.mem_total_kb.to_string()));
        assert!(mem.contains("MemAvailable:"));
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
