//! Host facts the Linux sandbox has to stay consistent with.
//!
//! Some values can be read inside the sandbox without going through any file we can override:
//! `uname(2)` (kernel release / version), `sysinfo(2)` and `sysconf(_SC_PHYS_PAGES)` (RAM),
//! `sched_getaffinity(2)` (CPU count), `mrs MIDR_EL1` / `CPUID` (CPU model), `CLOCK_BOOTTIME`
//! (uptime) and `/proc/self/mountinfo` (mount sources). A synthetic `/proc` file that disagrees
//! with one of these is easy to detect, and that mismatch is itself a fingerprint. So the
//! synthetic files built here are derived from what the host really exposes, and only the parts
//! nothing else reveals (build user@host, root UUID, the partition layout, device inventories)
//! are replaced or dropped.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Kernel identity as `uname(2)` reports it inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKernel {
    /// `uname -r`, e.g. `6.12.4-arch1-1`.
    pub release: String,
    /// `uname -v`, e.g. `#1 SMP PREEMPT_DYNAMIC Mon, 09 Dec 2024 14:31:57 +0000`.
    pub version: String,
    /// Toolchain part of `/proc/version`, parentheses included, e.g. `(gcc (GCC) 14.2.1, GNU ld 2.43)`.
    pub compiler: Option<String>,
}

impl HostKernel {
    pub fn read() -> Option<Self> {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
        let version = std::fs::read_to_string("/proc/sys/kernel/version").ok()?;
        let proc_version = std::fs::read_to_string("/proc/version").unwrap_or_default();
        Some(Self::from_parts(release.trim(), version.trim(), &proc_version))
    }

    pub fn from_parts(release: &str, version: &str, proc_version: &str) -> Self {
        Self {
            release: release.to_string(),
            version: version.to_string(),
            compiler: parse_compiler(proc_version, release, version),
        }
    }

    /// `/proc/version` matching `uname`, with the build `user@host` (often the owner's real
    /// login and machine name on self-built kernels) replaced by a neutral one.
    pub fn render_proc_version(&self) -> String {
        match &self.compiler {
            Some(compiler) => format!(
                "Linux version {} (builder@localhost) {} {}\n",
                self.release, compiler, self.version
            ),
            None => format!(
                "Linux version {} (builder@localhost) {}\n",
                self.release, self.version
            ),
        }
    }
}

/// Extracts the `(compiler…)` group of `Linux version R (user@host) (compiler…) V`.
fn parse_compiler(proc_version: &str, release: &str, version: &str) -> Option<String> {
    let rest = proc_version
        .trim()
        .strip_prefix("Linux version ")?
        .strip_prefix(release)?
        .trim_start();
    let middle = rest.strip_suffix(version)?.trim();
    // Skip the `(user@host)` group, then the remainder must be a single parenthesized group.
    let (_, after_builder) = split_paren_group(middle)?;
    let (compiler, tail) = split_paren_group(after_builder.trim_start())?;
    tail.trim().is_empty().then(|| compiler.to_string())
}

/// Splits a leading balanced `( … )` group off `s`: returns `(group_with_parens, rest)`.
fn split_paren_group(s: &str) -> Option<(&str, &str)> {
    if !s.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&s[..=i], &s[i + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// Host boot time (`btime` of `/proc/stat`, seconds since the epoch).
pub fn host_boot_time() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    parse_boot_time(&stat)
}

fn parse_boot_time(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

/// Number of online CPUs as `/proc/stat` (real inside the sandbox) lists them.
pub fn online_cpu_count() -> usize {
    std::fs::read_to_string("/proc/stat")
        .map(|s| count_stat_cpus(&s))
        .ok()
        .filter(|&n| n > 0)
        .or_else(|| std::thread::available_parallelism().ok().map(|n| n.get()))
        .unwrap_or(1)
}

fn count_stat_cpus(stat: &str) -> usize {
    stat.lines()
        .filter(|l| {
            // `cpuN …` lines only, not the aggregate `cpu  …` line.
            l.strip_prefix("cpu")
                .and_then(|r| r.split(' ').next())
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .count()
}

/// `/proc/interrupts` with the per-CPU header only: keeps the CPU count consistent with
/// `/proc/stat` while dropping every IRQ line (they name the platform's interrupt controller and
/// each driver: `apple-dart`, `brcmfmac`, `i915`, …).
pub fn render_interrupts_header(cpus: usize) -> String {
    let mut out = String::from("    ");
    for i in 0..cpus.max(1) {
        out.push_str(&format!("{:>11}", format!("CPU{i}")));
    }
    out.push('\n');
    out
}

/// One `/proc/self/mountinfo` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_point: PathBuf,
    pub fstype: String,
    pub source: String,
    pub super_opts: String,
}

impl MountEntry {
    /// Btrfs subvolume this mount comes from (`subvol=/@` → `@`).
    pub fn btrfs_subvol(&self) -> Option<String> {
        if self.fstype != "btrfs" {
            return None;
        }
        self.super_opts
            .split(',')
            .find_map(|o| o.strip_prefix("subvol="))
            .map(|s| s.trim_start_matches('/').to_string())
            .filter(|s| !s.is_empty())
    }
}

pub fn read_host_mountinfo() -> Vec<MountEntry> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|s| parse_mountinfo(&s))
        .unwrap_or_default()
}

pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|line| {
            let (pre, post) = line.split_once(" - ")?;
            let mount_point = pre.split(' ').nth(4)?;
            let mut post = post.split(' ');
            let fstype = post.next()?;
            let source = post.next()?;
            let super_opts = post.next().unwrap_or("");
            Some(MountEntry {
                mount_point: PathBuf::from(unescape_mountinfo(mount_point)),
                fstype: fstype.to_string(),
                source: unescape_mountinfo(source),
                super_opts: super_opts.to_string(),
            })
        })
        .collect()
}

/// Undoes the kernel's octal escaping (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
fn unescape_mountinfo(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mount `path` lives on: the last-mounted entry with the longest matching mount point.
pub fn covering_mount<'a>(entries: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut best: Option<&MountEntry> = None;
    for e in entries {
        if path.starts_with(&e.mount_point)
            && best.is_none_or(|b| {
                e.mount_point.components().count() >= b.mount_point.components().count()
            })
        {
            best = Some(e);
        }
    }
    best
}

/// Kernel block device names (as `/proc/partitions` spells them) backing the mounts the sandbox
/// can see, plus their parent disks and, for device-mapper / md devices, the devices under them.
///
/// These are exactly what `/proc/self/mountinfo` (unmaskable) and `statfs` already reveal, so
/// listing them keeps `/proc/partitions` consistent; every other partition (on Apple Silicon:
/// iBoot system container, macOS, recovery, Asahi stub, …) is dropped.
pub fn visible_block_devices(entries: &[MountEntry], paths: &[&Path]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in paths {
        let Some(m) = covering_mount(entries, p) else {
            continue;
        };
        if !m.source.starts_with("/dev/") {
            continue;
        }
        let dev = std::fs::canonicalize(&m.source).unwrap_or_else(|_| PathBuf::from(&m.source));
        if let Some(name) = dev.file_name().and_then(|n| n.to_str()) {
            add_block_device_with_relatives(name, &mut out, 0);
        }
    }
    out
}

fn add_block_device_with_relatives(name: &str, out: &mut BTreeSet<String>, depth: usize) {
    if depth > 8 || !out.insert(name.to_string()) {
        return;
    }
    let sys = Path::new("/sys/class/block").join(name);
    // A partition's sysfs dir sits inside its disk's dir.
    if sys.join("partition").exists() {
        if let Some(parent) = std::fs::canonicalize(&sys)
            .ok()
            .and_then(|p| p.parent().and_then(|d| d.file_name()).map(|n| n.to_owned()))
            .and_then(|n| n.into_string().ok())
        {
            add_block_device_with_relatives(&parent, out, depth + 1);
        }
    }
    // dm-crypt / LVM / md: include the devices underneath.
    if let Ok(slaves) = std::fs::read_dir(sys.join("slaves")) {
        for s in slaves.flatten() {
            if let Some(n) = s.file_name().to_str() {
                add_block_device_with_relatives(n, out, depth + 1);
            }
        }
    }
}

/// Keeps the header lines plus every row whose `name_col`-th field is in `keep`.
pub fn filter_block_table(text: &str, name_col: usize, keep: &BTreeSet<String>) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let is_row = fields.len() > name_col && fields[0].bytes().all(|b| b.is_ascii_digit());
        if !is_row || keep.contains(fields[name_col]) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_version_keeps_toolchain_and_drops_build_user_host() {
        let k = HostKernel::from_parts(
            "7.2.13-2-3-fairydust-ARCH+",
            "#3 SMP PREEMPT_DYNAMIC Fri, 04 Dec 2026 09:53:40 +0000",
            "Linux version 7.2.13-2-3-fairydust-ARCH+ (ryan@fairydust) (gcc (GCC) 15.2.1 20260101, \
             GNU ld (GNU Binutils) 2.45) #3 SMP PREEMPT_DYNAMIC Fri, 04 Dec 2026 09:53:40 +0000\n",
        );
        assert_eq!(
            k.render_proc_version(),
            "Linux version 7.2.13-2-3-fairydust-ARCH+ (builder@localhost) (gcc (GCC) 15.2.1 \
             20260101, GNU ld (GNU Binutils) 2.45) #3 SMP PREEMPT_DYNAMIC Fri, 04 Dec 2026 \
             09:53:40 +0000\n"
        );
        assert!(!k.render_proc_version().contains("ryan"));

        // Unparseable /proc/version (or already-masked one for another kernel): no compiler part
        let k = HostKernel::from_parts("6.1.0", "#1 SMP", "Linux version 6.8.0-49-generic (x@y) (gcc) #49");
        assert_eq!(k.render_proc_version(), "Linux version 6.1.0 (builder@localhost) #1 SMP\n");
    }

    #[test]
    fn stat_parsing() {
        let stat = "cpu  1 2 3\ncpu0 1 2 3\ncpu1 1 2 3\ncpu10 1\nintr 5\nbtime 1796527812\n";
        assert_eq!(count_stat_cpus(stat), 3);
        assert_eq!(parse_boot_time(stat), Some(1796527812));
        let hdr = render_interrupts_header(2);
        assert_eq!(hdr, "           CPU0       CPU1\n");
    }

    #[test]
    fn mountinfo_parsing_and_covering_mount() {
        let text = "\
22 1 0:30 /@ / rw,relatime shared:1 - btrfs /dev/nvme0n1p5 rw,ssd,subvolid=256,subvol=/@
23 22 0:31 /@home /home rw,relatime shared:2 - btrfs /dev/nvme0n1p5 rw,subvol=/@home
24 22 259:4 / /boot rw - vfat /dev/nvme0n1p4 rw
25 23 0:40 / /home/a\\040b rw - tmpfs tmpfs rw
";
        let e = parse_mountinfo(text);
        assert_eq!(e.len(), 4);
        assert_eq!(e[3].mount_point, PathBuf::from("/home/a b"));
        assert_eq!(e[0].btrfs_subvol().as_deref(), Some("@"));
        assert_eq!(e[2].btrfs_subvol(), None);

        let m = covering_mount(&e, Path::new("/nonexistent-zz/usr/lib")).unwrap();
        assert_eq!(m.mount_point, PathBuf::from("/"));
        let m = covering_mount(&e, Path::new("/home/a b/x")).unwrap();
        assert_eq!(m.fstype, "tmpfs");
        let m = covering_mount(&e, Path::new("/home/ab")).unwrap();
        assert_eq!(m.mount_point, PathBuf::from("/home"));
    }

    #[test]
    fn block_tables_keep_only_visible_devices() {
        let keep: BTreeSet<String> = ["nvme0n1", "nvme0n1p5"].iter().map(|s| s.to_string()).collect();
        let parts = "major minor  #blocks  name\n\n 259        0  977105060 nvme0n1\n \
                     259        1     512000 nvme0n1p1\n 259        5  579856384 nvme0n1p5\n \
                     259        7       3072 nvme0n2\n";
        let out = filter_block_table(parts, 3, &keep);
        assert_eq!(
            out,
            "major minor  #blocks  name\n\n 259        0  977105060 nvme0n1\n 259        5  579856384 nvme0n1p5\n"
        );
        let stats = " 259       0 nvme0n1 1 2 3\n 259       1 nvme0n1p1 1 2 3\n 259       5 nvme0n1p5 4 5 6\n";
        let out = filter_block_table(stats, 2, &keep);
        assert_eq!(out, " 259       0 nvme0n1 1 2 3\n 259       5 nvme0n1p5 4 5 6\n");
    }
}
