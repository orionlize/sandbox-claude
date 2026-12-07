//! Minimal classic-BPF seccomp filter handed to `bwrap --seccomp <fd>`.
//!
//! The filter allows everything except:
//!
//! - **Terminal injection.** The sandbox shares the host's controlling terminal (no
//!   `--new-session`, which would break interactive job control). Without a filter, any sandboxed
//!   process could `ioctl(TIOCSTI)` to push bytes into the terminal's input queue — they are then
//!   read and executed by the host shell once `sc` exits (CVE-2017-5226 class escape).
//!   `TIOCLINUX` offers similar injection on Linux VTs. Both fail with `EPERM`.
//! - **Host information and kernel attack surface not covered by namespaces** (`EPERM`):
//!   - `keyctl` / `add_key` / `request_key`: kernel keyrings are not namespaced, so the sandbox
//!     would share the host login session's keyring (Kerberos tickets, fscrypt / ecryptfs keys,
//!     credentials cached by other tools);
//!   - `syslog`: the kernel log (`dmesg`) exposes the real hostname, disk and filesystem UUIDs,
//!     hardware and USB devices when `kernel.dmesg_restrict = 0`;
//!   - `bpf`, `perf_event_open`, `userfaultfd`: large, frequently exploited kernel interfaces
//!     (and performance-counter side channels) that coding tools do not need.
//! - **io_uring** (`ENOSYS`, so runtimes such as libuv fall back to classic syscalls): its
//!   operations bypass syscall filtering and it has a long record of privilege escalations.
//!   `--disable-userns` does not reach it.
//!
//! Every rule covers both the native ABI and the 32-bit compat ABI of the host architecture (a
//! 64-bit process can still issue compat syscalls, with different numbers); on x86_64 the whole
//! x32 syscall range is rejected, whose numbers differ again and would otherwise bypass the rules.
//!
//! Further user namespaces are blocked separately with `bwrap --disable-userns`.

// `struct seccomp_data` offsets.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
/// Low 32 bits of `args[1]` (the ioctl request) on little-endian targets. The kernel truncates the
/// request to `unsigned int`, so comparing only the low word also catches high-bit-padded values.
const OFF_ARG1_LO: u32 = 16 + 8;

// Classic BPF opcodes.
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD (0x00) | BPF_W (0x00) | BPF_ABS (0x20)
const BPF_JEQ_K: u16 = 0x15; // BPF_JMP (0x05) | BPF_JEQ (0x10) | BPF_K (0x00)
const BPF_JGE_K: u16 = 0x35; // BPF_JMP (0x05) | BPF_JGE (0x30) | BPF_K (0x00)
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const EPERM: u32 = 1;
const ENOSYS: u32 = 38;

#[allow(dead_code)]
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
#[allow(dead_code)]
const AUDIT_ARCH_I386: u32 = 0x4000_0003;
#[allow(dead_code)]
const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
#[allow(dead_code)]
const AUDIT_ARCH_ARM: u32 = 0x4000_0028;

const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Generic ioctl numbers shared by x86, x86_64, arm and aarch64.
pub const TIOCSTI: u32 = 0x5412;
pub const TIOCLINUX: u32 = 0x541c;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// Syscall numbers of one ABI (`asm/unistd*.h`; io_uring shares 425–427 everywhere).
#[derive(Clone, Copy, Debug)]
struct ArchRule {
    audit_arch: u32,
    ioctl: u32,
    deny_x32: bool,
    /// keyctl, add_key, request_key, syslog, bpf, perf_event_open, userfaultfd.
    eperm: [u32; 7],
    /// io_uring_setup, io_uring_enter, io_uring_register.
    enosys: [u32; 3],
}

const IO_URING: [u32; 3] = [425, 426, 427];

#[allow(dead_code)]
const X86_64: ArchRule = ArchRule {
    audit_arch: AUDIT_ARCH_X86_64,
    ioctl: 16,
    deny_x32: true,
    eperm: [250, 248, 249, 103, 321, 298, 323],
    enosys: IO_URING,
};
#[allow(dead_code)]
const I386: ArchRule = ArchRule {
    audit_arch: AUDIT_ARCH_I386,
    ioctl: 54,
    deny_x32: false,
    eperm: [288, 286, 287, 103, 357, 336, 374],
    enosys: IO_URING,
};
#[allow(dead_code)]
const AARCH64: ArchRule = ArchRule {
    audit_arch: AUDIT_ARCH_AARCH64,
    ioctl: 29,
    deny_x32: false,
    eperm: [219, 217, 218, 116, 280, 241, 282],
    enosys: IO_URING,
};
#[allow(dead_code)]
const ARM: ArchRule = ArchRule {
    audit_arch: AUDIT_ARCH_ARM,
    ioctl: 54,
    deny_x32: false,
    eperm: [311, 309, 310, 103, 386, 364, 388],
    enosys: IO_URING,
};

/// ABIs the host kernel may accept from a process of this build's architecture.
fn arch_rules() -> &'static [ArchRule] {
    #[cfg(target_arch = "x86_64")]
    {
        &[X86_64, I386]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &[AARCH64, ARM]
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        &[]
    }
}

/// True when this build knows how to filter on the host architecture.
pub fn supported() -> bool {
    !arch_rules().is_empty()
}

/// Host-architecture syscall numbers of the kernel-surface rules, for live tests and diagnostics:
/// `(name, nr, errno)`.
#[allow(dead_code)]
pub fn native_denied_syscalls() -> Vec<(&'static str, u32, u32)> {
    let Some(rule) = arch_rules().first() else {
        return Vec::new();
    };
    let names = [
        "keyctl",
        "add_key",
        "request_key",
        "syslog",
        "bpf",
        "perf_event_open",
        "userfaultfd",
    ];
    let mut out: Vec<_> = names
        .iter()
        .zip(rule.eperm)
        .map(|(n, nr)| (*n, nr, EPERM))
        .collect();
    out.extend(
        ["io_uring_setup", "io_uring_enter", "io_uring_register"]
            .iter()
            .zip(rule.enosys)
            .map(|(n, nr)| (*n, nr, ENOSYS)),
    );
    out
}

/// Jump target: a label or the next instruction.
#[derive(Clone, Copy)]
enum To {
    Next,
    L(usize),
}

/// Tiny classic-BPF assembler with symbolic labels; jumps are resolved (and range-checked) in
/// [`Asm::finish`].
#[derive(Default)]
struct Asm {
    code: Vec<(u16, u32, To, To)>,
    labels: Vec<Option<usize>>,
}

impl Asm {
    fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn bind(&mut self, label: usize) {
        assert!(self.labels[label].is_none(), "label bound twice");
        self.labels[label] = Some(self.code.len());
    }

    fn load(&mut self, offset: u32) {
        self.code.push((BPF_LD_W_ABS, offset, To::Next, To::Next));
    }

    fn ret(&mut self, value: u32) {
        self.code.push((BPF_RET_K, value, To::Next, To::Next));
    }

    fn jeq(&mut self, k: u32, jt: To, jf: To) {
        self.code.push((BPF_JEQ_K, k, jt, jf));
    }

    fn jge(&mut self, k: u32, jt: To, jf: To) {
        self.code.push((BPF_JGE_K, k, jt, jf));
    }

    fn finish(self) -> Vec<SockFilter> {
        let offset = |pc: usize, to: To| -> u8 {
            match to {
                To::Next => 0,
                To::L(l) => {
                    let target = self.labels[l].expect("unbound label");
                    let off = target
                        .checked_sub(pc + 1)
                        .expect("seccomp jumps must go forward");
                    u8::try_from(off).expect("seccomp program too large for a short jump")
                }
            }
        };
        self.code
            .iter()
            .enumerate()
            .map(|(pc, &(code, k, jt, jf))| SockFilter {
                code,
                jt: offset(pc, jt),
                jf: offset(pc, jf),
                k,
            })
            .collect()
    }
}

/// Builds the filter program for the given ABI rules.
///
/// ```text
///   ld arch
///   jeq arch_i → block_i              (for every ABI)
///   ret ERRNO(EPERM)                  (ABI we do not know about: fail-closed)
/// block_i:
///   ld nr
///   [jge X32_BIT → EPERM]             (x86_64 only)
///   jeq ioctl → ioctl_i
///   jeq <denied nr> → EPERM / ENOSYS  (for every denied syscall)
///   ret ALLOW
/// ioctl_i:
///   ld args[1].lo
///   jeq TIOCSTI → EPERM ; jeq TIOCLINUX → EPERM
///   ret ALLOW
/// EPERM: ret ERRNO(EPERM)
/// ENOSYS: ret ERRNO(ENOSYS)
/// ```
fn build_program(rules: &[ArchRule]) -> Vec<SockFilter> {
    let mut a = Asm::default();
    let eperm = a.label();
    let enosys = a.label();
    let blocks: Vec<usize> = rules.iter().map(|_| a.label()).collect();

    a.load(OFF_ARCH);
    for (rule, &block) in rules.iter().zip(&blocks) {
        a.jeq(rule.audit_arch, To::L(block), To::Next);
    }
    // Fail-closed on unknown/unexpected ABIs so an unmodeled ABI cannot bypass syscall filtering.
    a.ret(SECCOMP_RET_ERRNO | EPERM);

    for (rule, &block) in rules.iter().zip(&blocks) {
        let ioctl = a.label();
        a.bind(block);
        a.load(OFF_NR);
        if rule.deny_x32 {
            a.jge(X32_SYSCALL_BIT, To::L(eperm), To::Next);
        }
        a.jeq(rule.ioctl, To::L(ioctl), To::Next);
        for nr in rule.eperm {
            a.jeq(nr, To::L(eperm), To::Next);
        }
        for nr in rule.enosys {
            a.jeq(nr, To::L(enosys), To::Next);
        }
        a.ret(SECCOMP_RET_ALLOW);
        a.bind(ioctl);
        a.load(OFF_ARG1_LO);
        a.jeq(TIOCSTI, To::L(eperm), To::Next);
        a.jeq(TIOCLINUX, To::L(eperm), To::Next);
        a.ret(SECCOMP_RET_ALLOW);
    }

    a.bind(eperm);
    a.ret(SECCOMP_RET_ERRNO | EPERM);
    a.bind(enosys);
    a.ret(SECCOMP_RET_ERRNO | ENOSYS);
    a.finish()
}

/// Serialized `struct sock_filter[]` in native byte order, as `bwrap --seccomp` expects.
/// Returns `None` on architectures this build cannot filter.
pub fn sandbox_filter() -> Option<Vec<u8>> {
    if !supported() || cfg!(target_endian = "big") {
        return None;
    }
    let prog = build_program(arch_rules());
    let mut out = Vec::with_capacity(prog.len() * 8);
    for ins in prog {
        out.extend_from_slice(&ins.code.to_ne_bytes());
        out.push(ins.jt);
        out.push(ins.jf);
        out.extend_from_slice(&ins.k.to_ne_bytes());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tiny classic-BPF interpreter covering exactly the opcodes [`build_program`] emits.
    fn run(prog: &[SockFilter], arch: u32, nr: u32, arg1: u64) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        data[24..32].copy_from_slice(&arg1.to_le_bytes());
        let mut acc = 0u32;
        let mut pc = 0usize;
        loop {
            let ins = prog[pc];
            pc += 1;
            match ins.code {
                BPF_LD_W_ABS => {
                    let o = ins.k as usize;
                    acc = u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
                }
                BPF_JEQ_K => pc += if acc == ins.k { ins.jt } else { ins.jf } as usize,
                BPF_JGE_K => pc += if acc >= ins.k { ins.jt } else { ins.jf } as usize,
                BPF_RET_K => return ins.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    const DENY: u32 = SECCOMP_RET_ERRNO | EPERM;
    const NOSYS: u32 = SECCOMP_RET_ERRNO | ENOSYS;
    const ALL: [ArchRule; 4] = [X86_64, I386, AARCH64, ARM];

    #[test]
    fn blocks_terminal_injection_on_every_abi() {
        let prog = build_program(&ALL);
        for r in &ALL {
            assert_eq!(run(&prog, r.audit_arch, r.ioctl, TIOCSTI as u64), DENY);
            assert_eq!(run(&prog, r.audit_arch, r.ioctl, TIOCLINUX as u64), DENY);
            // High bits are discarded by the kernel, so they must not bypass the filter.
            let padded = (0xdead_beef_u64 << 32) | TIOCSTI as u64;
            assert_eq!(run(&prog, r.audit_arch, r.ioctl, padded), DENY);
        }
    }

    #[test]
    fn denies_kernel_surface_syscalls_on_every_abi() {
        let prog = build_program(&ALL);
        for r in &ALL {
            for nr in r.eperm {
                assert_eq!(run(&prog, r.audit_arch, nr, 0), DENY, "{:#x} nr {nr}", r.audit_arch);
            }
            for nr in r.enosys {
                assert_eq!(run(&prog, r.audit_arch, nr, 0), NOSYS, "{:#x} nr {nr}", r.audit_arch);
            }
        }
    }

    #[test]
    fn allows_other_ioctls_and_syscalls() {
        let prog = build_program(&ALL);
        const TIOCGWINSZ: u64 = 0x5413;
        for r in &ALL {
            assert_eq!(
                run(&prog, r.audit_arch, r.ioctl, TIOCGWINSZ),
                SECCOMP_RET_ALLOW
            );
            // Every syscall number that is not denied passes, whatever its argument.
            for nr in 0..450 {
                if nr == r.ioctl || r.eperm.contains(&nr) || r.enosys.contains(&nr) {
                    continue;
                }
                assert_eq!(
                    run(&prog, r.audit_arch, nr, TIOCSTI as u64),
                    SECCOMP_RET_ALLOW,
                    "{:#x} nr {nr}",
                    r.audit_arch
                );
            }
        }
        // An ABI the filter does not know is rejected fail-closed.
        assert_eq!(run(&prog, 0x1234, 16, TIOCSTI as u64), DENY);
    }

    #[test]
    fn x86_64_rejects_x32_syscalls() {
        let prog = build_program(&ALL);
        assert_eq!(
            run(&prog, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 514, TIOCSTI as u64),
            DENY
        );
        assert_eq!(run(&prog, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 1, 0), DENY);
    }

    #[test]
    fn rule_tables_match_the_libc_syscall_numbers() {
        // The host ABI's table must agree with the C library this binary is built against.
        let host = native_denied_syscalls();
        if host.is_empty() {
            return;
        }
        let expect: [(&str, libc::c_long); 10] = [
            ("keyctl", libc::SYS_keyctl),
            ("add_key", libc::SYS_add_key),
            ("request_key", libc::SYS_request_key),
            ("syslog", libc::SYS_syslog),
            ("bpf", libc::SYS_bpf),
            ("perf_event_open", libc::SYS_perf_event_open),
            ("userfaultfd", libc::SYS_userfaultfd),
            ("io_uring_setup", libc::SYS_io_uring_setup),
            ("io_uring_enter", libc::SYS_io_uring_enter),
            ("io_uring_register", libc::SYS_io_uring_register),
        ];
        for (name, nr) in expect {
            let got = host.iter().find(|(n, _, _)| *n == name).unwrap().1;
            assert_eq!(i64::from(got), nr as i64, "{name}");
        }
        assert_eq!(i64::from(arch_rules()[0].ioctl), libc::SYS_ioctl as i64);
    }

    #[test]
    fn host_filter_serializes() {
        if let Some(bytes) = sandbox_filter() {
            assert_eq!(bytes.len() % 8, 0);
            assert!(!bytes.is_empty());
        }
    }
}
