//! System call filtering with seccomp.
//!
//! Each preset denies a list of system calls and allows the rest. The
//! filter is a classic BPF program assembled here rather than by a library,
//! so that it can cover every way into the kernel. On x86_64:
//!
//! - 64-bit calls get the preset's rules.
//! - x32 calls (64-bit ABI, numbers with bit 30 set) get ENOSYS. They report
//!   the same architecture as 64-bit calls but use other numbers, so without
//!   this check they would skip every rule.
//! - 32-bit (i386) calls, from 32-bit programs or `int 0x80`, get the same
//!   rules under their own numbers. The `strict` preset kills them instead,
//!   because its socket rule can't see the arguments of i386 `socketcall`.
//! - Calls newer than the newest one this filter knows get ENOSYS, so a
//!   kernel that adds another way to mount or chroot doesn't open a hole.
//!   Programs treat ENOSYS as "not supported here" and fall back.
//!
//! On aarch64, 64-bit calls get the preset's rules, and newer ones ENOSYS,
//! the same way. 32-bit ARM programs are killed: their calls have numbers
//! of their own, which the filter doesn't know.
//!
//! Any other architecture kills the process. Built for one that has no
//! table here, tupper runs without a filter.

// the tables of other architectures are built for the tests only, and on
// an architecture without one nothing here is used
#![cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code)
)]

use std::io;

use serde::{Deserialize, Serialize};

/// A syscall filter, chosen per profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// No filter.
    Off,
    /// Blocks kernel attack surface ordinary apps never need, including
    /// creating nested user namespaces and mounting.
    Default,
    /// `default`, and also blocks debugging other processes, unusual socket
    /// families and 32-bit programs. Meant for command-line tools.
    Strict,
    /// `default`, but allows nested sandboxes (user namespaces, mounts,
    /// chroot), which web browsers and Steam build for themselves.
    #[serde(alias = "browser")]
    #[value(alias = "browser")]
    Nested,
}

/// Whether there is a filter for the architecture tupper is built for.
pub const SUPPORTED: bool = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));

/// The program for the architecture tupper is built for, if it has one.
fn native(preset: Preset) -> Option<Result<Vec<libc::sock_filter>, String>> {
    #[cfg(target_arch = "x86_64")]
    {
        Some(x86::program(preset))
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(arm::program(preset))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = preset;
        None
    }
}

/// The filter for a preset, ready to install in a child before it runs the
/// app.
pub struct Filter(Vec<libc::sock_filter>);

impl Filter {
    /// Builds the filter for `preset`. Returns `None` for `off`, and on
    /// architectures there is no filter for.
    pub fn new(preset: Preset) -> Result<Option<Filter>, String> {
        if preset == Preset::Off {
            return Ok(None);
        }
        match native(preset) {
            Some(program) => program
                .map(|p| Some(Filter(p)))
                .map_err(|err| format!("building the seccomp filter: {err}")),
            None => {
                crate::host::warn(
                    "seccomp filtering is only supported on x86_64 and aarch64; running without it",
                );
                Ok(None)
            }
        }
    }

    /// Sets no_new_privs and installs the filter on the calling thread.
    /// Allocates nothing, so it is safe to call between fork and exec.
    pub fn install(&self) -> io::Result<()> {
        let prog = libc::sock_fprog {
            len: self.0.len() as u16,
            filter: self.0.as_ptr().cast_mut(),
        };
        // SAFETY: `prog` points at a valid program that outlives the calls;
        // the kernel copies it.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            let flags: libc::c_ulong = 0;
            if libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                flags,
                &prog,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

// Classic BPF opcodes (linux/bpf_common.h): class | size | mode, and so on.
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_ALU_AND_K: u16 = 0x04 | 0x50;
const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x05 | 0x10;
const BPF_JMP_JGT_K: u16 = 0x05 | 0x20;
const BPF_JMP_JGE_K: u16 = 0x05 | 0x30;
const BPF_RET_K: u16 = 0x06;

// Offsets into `struct seccomp_data`.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn off_arg_low(arg: u8) -> u32 {
    16 + 8 * arg as u32 // little-endian: the low half comes first
}

const RET_ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const RET_KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const fn ret_errno(errno: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | (errno as u32 & 0xffff)
}

/// A comparison against the low 32 bits of a system call argument. Every
/// argument compared here is an `int`, so the high half doesn't matter.
#[derive(Clone, Copy, Debug)]
enum Cmp {
    Eq(u32),
    Ne(u32),
    /// `arg & mask == value`
    Masked(u32, u32),
}

/// Deny `name` with `errno` when every condition holds (always, if there
/// are none). Names are looked up in each ABI's table.
#[derive(Clone, Debug)]
struct Rule {
    name: &'static str,
    when: Vec<(u8, Cmp)>,
    errno: i32,
}

fn always(errno: i32, names: &[&'static str]) -> impl Iterator<Item = Rule> {
    names.iter().map(move |&name| Rule {
        name,
        when: Vec::new(),
        errno,
    })
}

fn when(errno: i32, name: &'static str, when: Vec<(u8, Cmp)>) -> Rule {
    Rule { name, when, errno }
}

/// The rules of a preset, independent of the ABI.
fn rules(preset: Preset) -> Vec<Rule> {
    use libc::{EAFNOSUPPORT, ENOSYS, EPERM};
    let nesting = preset != Preset::Nested;
    let strict = preset == Preset::Strict;

    // Privileged anyway, or a frequent source of exploitable bugs.
    let mut out: Vec<Rule> = always(
        EPERM,
        &[
            "acct",
            "add_key",
            "bpf",
            "clock_settime",
            "clock_settime64",
            "delete_module",
            "finit_module",
            "init_module",
            "ioperm",
            "iopl",
            "kexec_file_load",
            "kexec_load",
            "keyctl",
            "lookup_dcookie",
            "nfsservctl",
            "open_by_handle_at",
            "perf_event_open",
            "quotactl",
            "quotactl_fd",
            "reboot",
            "request_key",
            "settimeofday",
            "stime",
            "swapoff",
            "swapon",
            "syslog",
            "userfaultfd",
            "uselib",
            "vhangup",
        ],
    )
    .collect();

    // Pushing input into the terminal would let the app type commands into
    // the shell that started it.
    const TIOCSTI: u32 = 0x5412;
    const TIOCLINUX: u32 = 0x541c;
    out.push(when(EPERM, "ioctl", vec![(1, Cmp::Eq(TIOCSTI))]));
    out.push(when(EPERM, "ioctl", vec![(1, Cmp::Eq(TIOCLINUX))]));

    // Callers fall back to ordinary I/O on ENOSYS.
    out.extend(always(
        ENOSYS,
        &["io_uring_setup", "io_uring_enter", "io_uring_register"],
    ));

    if nesting {
        let newuser = libc::CLONE_NEWUSER as u32;
        out.push(when(
            EPERM,
            "clone",
            vec![(0, Cmp::Masked(newuser, newuser))],
        ));
        out.push(when(
            EPERM,
            "unshare",
            vec![(0, Cmp::Masked(newuser, newuser))],
        ));
        out.extend(always(
            EPERM,
            &[
                "setns",
                "chroot",
                "fchroot",
                "pivot_root",
                "mount",
                "umount",
                "umount2",
                "open_tree",
                "open_tree_attr",
                "move_mount",
                "fsopen",
                "fsconfig",
                "fsmount",
                "fspick",
                "mount_setattr",
            ],
        ));
        // clone3 passes its flags in memory, where the filter can't see
        // them. On ENOSYS, libc falls back to clone, checked above.
        out.extend(always(ENOSYS, &["clone3"]));
    }

    if strict {
        out.extend(always(
            EPERM,
            &["ptrace", "process_vm_readv", "process_vm_writev"],
        ));
        let allowed = [
            libc::AF_UNIX,
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_NETLINK,
        ];
        let other_family = allowed.iter().map(|&f| (0, Cmp::Ne(f as u32))).collect();
        out.push(when(EAFNOSUPPORT, "socket", other_family));
    }
    out
}

/// One instruction, with jumps to labels that `assemble` resolves.
#[derive(Clone, Copy, Debug)]
enum Ins {
    Stmt(u16, u32),
    /// Conditional jump: `code k`, to `yes` if true and `no` if false.
    Jump(u16, u32, Label, Label),
    Goto(Label),
    Mark(Label),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Label(usize);

#[derive(Default)]
struct Asm {
    code: Vec<Ins>,
    labels: usize,
}

impl Asm {
    fn label(&mut self) -> Label {
        self.labels += 1;
        Label(self.labels)
    }
    fn load(&mut self, offset: u32) {
        self.code.push(Ins::Stmt(BPF_LD_W_ABS, offset));
    }
    fn ret(&mut self, value: u32) {
        self.code.push(Ins::Stmt(BPF_RET_K, value));
    }
    /// A conditional jump; `None` means the next instruction.
    fn jump(&mut self, code: u16, k: u32, yes: Option<Label>, no: Option<Label>) {
        let next = self.label();
        self.code
            .push(Ins::Jump(code, k, yes.unwrap_or(next), no.unwrap_or(next)));
        self.code.push(Ins::Mark(next));
    }
    /// A conditional jump that may go further than 255 instructions, by
    /// way of an unconditional one.
    fn jump_far(&mut self, code: u16, k: u32, yes: Label) {
        let skip = self.label();
        self.jump(code, k, None, Some(skip));
        self.code.push(Ins::Goto(yes));
        self.mark(skip);
    }
    fn mark(&mut self, label: Label) {
        self.code.push(Ins::Mark(label));
    }

    fn assemble(self) -> Result<Vec<libc::sock_filter>, String> {
        let mut at = vec![usize::MAX; self.labels + 1];
        let mut pos = 0;
        for ins in &self.code {
            match ins {
                Ins::Mark(Label(l)) => at[*l] = pos,
                _ => pos += 1,
            }
        }
        if pos > libc::BPF_MAXINSNS as usize {
            return Err(format!("seccomp filter is too long ({pos} instructions)"));
        }
        let mut out = Vec::with_capacity(pos);
        let offset = |from: usize, Label(l): Label| -> Result<usize, String> {
            at[l]
                .checked_sub(from + 1)
                .ok_or_else(|| "seccomp filter jumps backwards".to_string())
        };
        for ins in self.code {
            let here = out.len();
            let (code, jt, jf, k) = match ins {
                Ins::Mark(_) => continue,
                Ins::Stmt(code, k) => (code, 0, 0, k),
                Ins::Goto(to) => (BPF_JMP_JA, 0, 0, offset(here, to)? as u32),
                Ins::Jump(code, k, yes, no) => {
                    let short =
                        |o: usize| u8::try_from(o).map_err(|_| "seccomp jump too far".to_string());
                    (
                        code,
                        short(offset(here, yes)?)?,
                        short(offset(here, no)?)?,
                        k,
                    )
                }
            };
            out.push(libc::sock_filter { code, jt, jf, k });
        }
        Ok(out)
    }
}

/// One system call ABI the filter handles.
struct Abi {
    audit_arch: u32,
    /// Number of the newest call in `table`; anything above gets ENOSYS.
    newest: u32,
    table: &'static [(&'static str, u32)],
}

/// Emits the checks for `rules` on one ABI, ending in "allow".
fn emit_rules(asm: &mut Asm, abi: &Abi, rules: &[Rule]) {
    // group the rules by call, keeping their order
    let mut calls: Vec<(u32, Vec<&Rule>)> = Vec::new();
    for rule in rules {
        let Some(&(_, nr)) = abi.table.iter().find(|(n, _)| *n == rule.name) else {
            continue; // the call doesn't exist on this ABI
        };
        match calls.iter_mut().find(|(n, _)| *n == nr) {
            Some((_, list)) => list.push(rule),
            None => calls.push((nr, vec![rule])),
        }
    }

    for (nr, rules) in calls {
        let next_call = asm.label();
        asm.load(OFF_NR); // conditions below overwrite the accumulator
        asm.jump(BPF_JMP_JEQ_K, nr, None, Some(next_call));
        for rule in rules {
            let next_rule = asm.label();
            for &(arg, cmp) in &rule.when {
                asm.load(off_arg_low(arg));
                match cmp {
                    Cmp::Eq(v) => asm.jump(BPF_JMP_JEQ_K, v, None, Some(next_rule)),
                    Cmp::Ne(v) => asm.jump(BPF_JMP_JEQ_K, v, Some(next_rule), None),
                    Cmp::Masked(mask, v) => {
                        asm.code.push(Ins::Stmt(BPF_ALU_AND_K, mask));
                        asm.jump(BPF_JMP_JEQ_K, v, None, Some(next_rule));
                    }
                }
            }
            asm.ret(ret_errno(rule.errno));
            asm.mark(next_rule);
        }
        asm.ret(RET_ALLOW);
        asm.mark(next_call);
    }
    asm.ret(RET_ALLOW);
}

/// Builds the program for `abis`; the first is the native one, the only
/// one checked for x32 numbers, which no other architecture has but which
/// are far above any real call everywhere. ABIs marked `false` are killed.
fn build(preset: Preset, abis: &[(&Abi, bool)]) -> Result<Vec<libc::sock_filter>, String> {
    const X32_BIT: u32 = 0x4000_0000;
    let rules = rules(preset);
    let mut asm = Asm::default();
    let enosys = asm.label();
    let sections: Vec<Label> = abis.iter().map(|_| asm.label()).collect();

    asm.load(OFF_ARCH);
    for ((abi, _), &section) in abis.iter().zip(&sections) {
        asm.jump_far(BPF_JMP_JEQ_K, abi.audit_arch, section);
    }
    asm.ret(RET_KILL);

    for (i, ((abi, filtered), &section)) in abis.iter().zip(&sections).enumerate() {
        asm.mark(section);
        if !filtered {
            asm.ret(RET_KILL);
            continue;
        }
        asm.load(OFF_NR);
        if i == 0 {
            asm.jump_far(BPF_JMP_JGE_K, X32_BIT, enosys);
        }
        asm.jump_far(BPF_JMP_JGT_K, abi.newest, enosys);
        emit_rules(&mut asm, abi, &rules);
    }

    asm.mark(enosys);
    asm.ret(ret_errno(libc::ENOSYS));
    asm.assemble()
}

#[cfg(any(target_arch = "x86_64", test))]
mod x86 {
    use super::*;

    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const AUDIT_ARCH_I386: u32 = 0x4000_0003;

    pub fn program(preset: Preset) -> Result<Vec<libc::sock_filter>, String> {
        let i386_allowed = preset != Preset::Strict;
        build(preset, &[(&X86_64, true), (&I386, i386_allowed)])
    }

    /// From arch/x86/entry/syscalls/syscall_64.tbl.
    pub(super) static X86_64: Abi = Abi {
        audit_arch: AUDIT_ARCH_X86_64,
        newest: 472,
        table: &[
            ("acct", 163),
            ("add_key", 248),
            ("bpf", 321),
            ("chroot", 161),
            ("clock_settime", 227),
            ("clone", 56),
            ("clone3", 435),
            ("delete_module", 176),
            ("fchroot", 472),
            ("finit_module", 313),
            ("fsconfig", 431),
            ("fsmount", 432),
            ("fsopen", 430),
            ("fspick", 433),
            ("init_module", 175),
            ("io_uring_enter", 426),
            ("io_uring_register", 427),
            ("io_uring_setup", 425),
            ("ioctl", 16),
            ("ioperm", 173),
            ("iopl", 172),
            ("kexec_file_load", 320),
            ("kexec_load", 246),
            ("keyctl", 250),
            ("lookup_dcookie", 212),
            ("mount", 165),
            ("mount_setattr", 442),
            ("move_mount", 429),
            ("nfsservctl", 180),
            ("open_by_handle_at", 304),
            ("open_tree", 428),
            ("open_tree_attr", 467),
            ("perf_event_open", 298),
            ("pivot_root", 155),
            ("process_vm_readv", 310),
            ("process_vm_writev", 311),
            ("ptrace", 101),
            ("quotactl", 179),
            ("quotactl_fd", 443),
            ("reboot", 169),
            ("request_key", 249),
            ("setns", 308),
            ("settimeofday", 164),
            ("socket", 41),
            ("swapoff", 168),
            ("swapon", 167),
            ("syslog", 103),
            ("umount2", 166),
            ("unshare", 272),
            ("uselib", 134),
            ("userfaultfd", 323),
            ("vhangup", 153),
        ],
    };

    /// From arch/x86/entry/syscalls/syscall_32.tbl.
    pub(super) static I386: Abi = Abi {
        audit_arch: AUDIT_ARCH_I386,
        newest: 472,
        table: &[
            ("acct", 51),
            ("add_key", 286),
            ("bpf", 357),
            ("chroot", 61),
            ("clock_settime", 264),
            ("clock_settime64", 404),
            ("clone", 120),
            ("clone3", 435),
            ("delete_module", 129),
            ("fchroot", 472),
            ("finit_module", 350),
            ("fsconfig", 431),
            ("fsmount", 432),
            ("fsopen", 430),
            ("fspick", 433),
            ("init_module", 128),
            ("io_uring_enter", 426),
            ("io_uring_register", 427),
            ("io_uring_setup", 425),
            ("ioctl", 54),
            ("ioperm", 101),
            ("iopl", 110),
            ("kexec_load", 283),
            ("keyctl", 288),
            ("lookup_dcookie", 253),
            ("mount", 21),
            ("mount_setattr", 442),
            ("move_mount", 429),
            ("nfsservctl", 169),
            ("open_by_handle_at", 342),
            ("open_tree", 428),
            ("open_tree_attr", 467),
            ("perf_event_open", 336),
            ("pivot_root", 217),
            ("process_vm_readv", 347),
            ("process_vm_writev", 348),
            ("ptrace", 26),
            ("quotactl", 131),
            ("quotactl_fd", 443),
            ("reboot", 88),
            ("request_key", 287),
            ("setns", 346),
            ("settimeofday", 79),
            ("socket", 359),
            ("stime", 25),
            ("swapoff", 115),
            ("swapon", 87),
            ("syslog", 103),
            ("umount", 22),
            ("umount2", 52),
            ("unshare", 310),
            ("uselib", 86),
            ("userfaultfd", 374),
            ("vhangup", 111),
        ],
    };
}

#[cfg(any(target_arch = "aarch64", test))]
mod arm {
    use super::*;

    const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

    pub fn program(preset: Preset) -> Result<Vec<libc::sock_filter>, String> {
        build(preset, &[(&AARCH64, true)])
    }

    /// From include/uapi/asm-generic/unistd.h.
    pub(super) static AARCH64: Abi = Abi {
        audit_arch: AUDIT_ARCH_AARCH64,
        newest: 472,
        table: &[
            ("acct", 89),
            ("add_key", 217),
            ("bpf", 280),
            ("chroot", 51),
            ("clock_settime", 112),
            ("clone", 220),
            ("clone3", 435),
            ("delete_module", 106),
            ("fchroot", 472),
            ("finit_module", 273),
            ("fsconfig", 431),
            ("fsmount", 432),
            ("fsopen", 430),
            ("fspick", 433),
            ("init_module", 105),
            ("io_uring_enter", 426),
            ("io_uring_register", 427),
            ("io_uring_setup", 425),
            ("ioctl", 29),
            ("kexec_file_load", 294),
            ("kexec_load", 104),
            ("keyctl", 219),
            ("lookup_dcookie", 18),
            ("mount", 40),
            ("mount_setattr", 442),
            ("move_mount", 429),
            ("nfsservctl", 42),
            ("open_by_handle_at", 265),
            ("open_tree", 428),
            ("open_tree_attr", 467),
            ("perf_event_open", 241),
            ("pivot_root", 41),
            ("process_vm_readv", 270),
            ("process_vm_writev", 271),
            ("ptrace", 117),
            ("quotactl", 60),
            ("quotactl_fd", 443),
            ("reboot", 142),
            ("request_key", 218),
            ("setns", 268),
            ("settimeofday", 170),
            ("socket", 198),
            ("swapoff", 225),
            ("swapon", 224),
            ("syslog", 116),
            ("umount2", 39),
            ("unshare", 97),
            ("userfaultfd", 282),
            ("vhangup", 58),
        ],
    };
}

#[cfg(test)]
mod tests {
    use super::arm::AARCH64;
    use super::x86::{I386, X86_64};
    use super::*;

    const ARCH_X86_64: u32 = 0xc000_003e;
    const ARCH_I386: u32 = 0x4000_0003;
    const ARCH_AARCH64: u32 = 0xc000_00b7;
    const ARCH_ARM: u32 = 0x4000_0028;

    /// Runs `prog` the way the kernel would, on made-up seccomp data.
    fn eval(prog: &[libc::sock_filter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = Vec::new();
        data.extend(nr.to_le_bytes());
        data.extend(arch.to_le_bytes());
        data.extend(0u64.to_le_bytes()); // instruction pointer
        for arg in args {
            data.extend(arg.to_le_bytes());
        }
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let ins = prog[pc];
            pc += 1;
            match ins.code {
                BPF_LD_W_ABS => {
                    let k = ins.k as usize;
                    acc = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
                }
                BPF_ALU_AND_K => acc &= ins.k,
                BPF_JMP_JA => pc += ins.k as usize,
                BPF_JMP_JEQ_K | BPF_JMP_JGT_K | BPF_JMP_JGE_K => {
                    let taken = match ins.code {
                        BPF_JMP_JEQ_K => acc == ins.k,
                        BPF_JMP_JGT_K => acc > ins.k,
                        _ => acc >= ins.k,
                    };
                    pc += if taken { ins.jt } else { ins.jf } as usize;
                }
                BPF_RET_K => return ins.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    /// The x86_64 program, which the tests below run on any architecture.
    fn program(preset: Preset) -> Vec<libc::sock_filter> {
        x86::program(preset).unwrap()
    }

    const ALL: [Preset; 3] = [Preset::Default, Preset::Strict, Preset::Nested];
    const EPERM: u32 = ret_errno(libc::EPERM);
    const ENOSYS: u32 = ret_errno(libc::ENOSYS);

    #[test]
    fn every_rule_names_a_known_call() {
        for preset in [Preset::Strict, Preset::Nested] {
            for rule in rules(preset) {
                let known = |abi: &Abi| abi.table.iter().any(|(n, _)| *n == rule.name);
                assert!(known(&X86_64) || known(&I386), "unknown call {}", rule.name);
                // 64-bit ARM has every call x86_64 has, but for a few old ones
                let x86_only = ["ioperm", "iopl", "uselib"];
                assert!(
                    known(&AARCH64) || !known(&X86_64) || x86_only.contains(&rule.name),
                    "{} is missing from the aarch64 table",
                    rule.name
                );
            }
        }
    }

    #[test]
    fn tables_match_kernel_headers() {
        for (abi, header) in [
            (&X86_64, "asm/unistd_64.h"),
            (&I386, "asm/unistd_32.h"),
            (&AARCH64, "asm-generic/unistd.h"),
        ] {
            let text = ["/usr/include/", "/usr/include/x86_64-linux-gnu/"]
                .iter()
                .find_map(|dir| std::fs::read_to_string(format!("{dir}{header}")).ok());
            let Some(text) = text else {
                eprintln!("skipping: {header} not installed");
                continue;
            };
            for (name, nr) in abi.table {
                let define = format!("__NR_{name}");
                let listed = text.lines().find_map(|line| {
                    let mut words = line.split_whitespace();
                    (words.next() == Some("#define") && words.next() == Some(&define))
                        .then(|| words.next())
                        .flatten()
                });
                // headers older than the call don't list it
                if let Some(listed) = listed {
                    assert_eq!(listed, nr.to_string(), "{header}: {name}");
                }
            }
        }
    }

    #[test]
    fn aarch64_gets_the_same_rules() {
        let newuser = libc::CLONE_NEWUSER as u64;
        let on = |preset, nr, args| eval(&arm::program(preset).unwrap(), ARCH_AARCH64, nr, args);
        for preset in ALL {
            assert_eq!(on(preset, 219, [0; 6]), EPERM, "keyctl");
            assert_eq!(on(preset, 280, [0; 6]), EPERM, "bpf");
            assert_eq!(on(preset, 29, [0, 0x5412, 0, 0, 0, 0]), EPERM, "TIOCSTI");
            assert_eq!(on(preset, 29, [0, 0x5401, 0, 0, 0, 0]), RET_ALLOW, "TCGETS");
            assert_eq!(on(preset, 172, [0; 6]), RET_ALLOW, "getpid");
            assert_eq!(on(preset, 425, [0; 6]), ENOSYS, "io_uring_setup");
            assert_eq!(on(preset, 473, [0; 6]), ENOSYS, "newer than the filter");
            assert_eq!(on(preset, 97, [0; 6]), RET_ALLOW, "unshare of nothing");
        }
        for preset in [Preset::Default, Preset::Strict] {
            assert_eq!(on(preset, 97, [newuser, 0, 0, 0, 0, 0]), EPERM, "unshare");
            assert_eq!(on(preset, 220, [newuser, 0, 0, 0, 0, 0]), EPERM, "clone");
            assert_eq!(on(preset, 435, [0; 6]), ENOSYS, "clone3");
            assert_eq!(on(preset, 40, [0; 6]), EPERM, "mount");
            assert_eq!(on(preset, 39, [0; 6]), EPERM, "umount2");
            assert_eq!(on(preset, 472, [0; 6]), EPERM, "fchroot");
        }
        assert_eq!(on(Preset::Nested, 40, [0; 6]), RET_ALLOW, "mount");
        assert_eq!(on(Preset::Nested, 435, [0; 6]), RET_ALLOW, "clone3");
        assert_eq!(on(Preset::Default, 117, [0; 6]), RET_ALLOW, "ptrace");
        assert_eq!(on(Preset::Strict, 117, [0; 6]), EPERM, "ptrace");
        let socket = |family: i32| on(Preset::Strict, 198, [family as u64, 0, 0, 0, 0, 0]);
        assert_eq!(socket(libc::AF_UNIX), RET_ALLOW);
        assert_eq!(socket(libc::AF_PACKET), ret_errno(libc::EAFNOSUPPORT));
    }

    #[test]
    fn aarch64_kills_other_architectures() {
        // 32-bit ARM programs have numbers of their own, which the filter
        // doesn't know
        for preset in ALL {
            let prog = arm::program(preset).unwrap();
            assert_eq!(eval(&prog, ARCH_ARM, 20, [0; 6]), RET_KILL);
            assert_eq!(eval(&prog, ARCH_X86_64, 39, [0; 6]), RET_KILL);
        }
    }

    #[test]
    fn x32_numbers_get_enosys() {
        for preset in ALL {
            let prog = program(preset);
            let keyctl_x32 = 250 | 0x4000_0000;
            assert_eq!(eval(&prog, ARCH_X86_64, keyctl_x32, [0; 6]), ENOSYS);
            assert_eq!(eval(&prog, ARCH_X86_64, 0x4000_0000, [0; 6]), ENOSYS);
            assert_eq!(eval(&prog, ARCH_X86_64, u32::MAX, [0; 6]), ENOSYS);
        }
    }

    #[test]
    fn calls_newer_than_the_filter_get_enosys() {
        for preset in ALL {
            let prog = program(preset);
            assert_eq!(eval(&prog, ARCH_X86_64, 473, [0; 6]), ENOSYS);
            assert_eq!(eval(&prog, ARCH_X86_64, 471, [0; 6]), RET_ALLOW);
        }
        for preset in [Preset::Default, Preset::Nested] {
            assert_eq!(eval(&program(preset), ARCH_I386, 473, [0; 6]), ENOSYS);
        }
        // the newest one is known and still filtered
        assert_eq!(
            eval(&program(Preset::Default), ARCH_X86_64, 472, [0; 6]),
            EPERM
        );
        assert_eq!(
            eval(&program(Preset::Nested), ARCH_X86_64, 472, [0; 6]),
            RET_ALLOW
        );
    }

    #[test]
    fn i386_gets_the_same_rules() {
        for preset in [Preset::Default, Preset::Nested] {
            let prog = program(preset);
            assert_eq!(eval(&prog, ARCH_I386, 288, [0; 6]), EPERM, "keyctl");
            assert_eq!(
                eval(&prog, ARCH_I386, 54, [0, 0x5412, 0, 0, 0, 0]),
                EPERM,
                "TIOCSTI"
            );
            assert_eq!(
                eval(&prog, ARCH_I386, 54, [0, 0x5401, 0, 0, 0, 0]),
                RET_ALLOW,
                "TCGETS"
            );
            assert_eq!(eval(&prog, ARCH_I386, 20, [0; 6]), RET_ALLOW, "getpid");
        }
        let newuser = libc::CLONE_NEWUSER as u64;
        let default = program(Preset::Default);
        assert_eq!(
            eval(&default, ARCH_I386, 310, [newuser, 0, 0, 0, 0, 0]),
            EPERM
        );
        assert_eq!(eval(&default, ARCH_I386, 21, [0; 6]), EPERM, "mount");
        assert_eq!(eval(&default, ARCH_I386, 22, [0; 6]), EPERM, "umount");
        assert_eq!(
            eval(&program(Preset::Nested), ARCH_I386, 21, [0; 6]),
            RET_ALLOW
        );
        assert_eq!(
            eval(&program(Preset::Strict), ARCH_I386, 20, [0; 6]),
            RET_KILL
        );
    }

    #[test]
    fn other_architectures_are_killed() {
        let aarch64 = 0xc000_00b7;
        assert_eq!(
            eval(&program(Preset::Default), aarch64, 172, [0; 6]),
            RET_KILL
        );
    }

    #[test]
    fn arguments_compare_low_half_only() {
        let prog = program(Preset::Default);
        let tiocsti_high_bits = 0xffff_ffff_0000_5412;
        assert_eq!(
            eval(&prog, ARCH_X86_64, 16, [0, tiocsti_high_bits, 0, 0, 0, 0]),
            EPERM
        );
        let strict = program(Preset::Strict);
        let unix_high_bits = 0x1_0000_0000 | libc::AF_UNIX as u64;
        assert_eq!(
            eval(&strict, ARCH_X86_64, 41, [unix_high_bits, 0, 0, 0, 0, 0]),
            RET_ALLOW
        );
        assert_eq!(
            eval(
                &strict,
                ARCH_X86_64,
                41,
                [libc::AF_PACKET as u64, 0, 0, 0, 0, 0]
            ),
            ret_errno(libc::EAFNOSUPPORT)
        );
    }

    /// Installs the filter in a forked child, makes one system call there
    /// and returns its errno (0 for success).
    fn errno_with(preset: Preset, call: impl Fn() -> libc::c_long) -> i32 {
        let filter = Filter::new(preset).unwrap();
        // SAFETY: the child only installs the filter, makes a system call
        // and exits, without returning into the test harness.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if let Some(filter) = &filter
                    && filter.install().is_err()
                {
                    libc::_exit(255);
                }
                let errno = if call() == -1 {
                    *libc::__errno_location()
                } else {
                    0
                };
                libc::_exit(errno);
            }
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(libc::WIFEXITED(status), "child died: {status:#x}");
            libc::WEXITSTATUS(status)
        }
    }

    fn sys(nr: libc::c_long, args: [libc::c_long; 3]) -> impl Fn() -> libc::c_long {
        // SAFETY: only calls whose arguments the kernel validates.
        move || unsafe { libc::syscall(nr, args[0], args[1], args[2]) }
    }

    #[cfg(target_arch = "x86_64")]
    /// A 32-bit system call through `int 0x80`, which the kernel runs on
    /// the i386 table. Returns the raw result (-errno on failure).
    fn int80(nr: u32, a: u32, b: u32, c: u32) -> libc::c_long {
        let ret: i32;
        // SAFETY: the calls tested take integers only. ebx is reserved by
        // LLVM, so the first argument goes through a scratch register.
        unsafe {
            std::arch::asm!(
                "xchg {a:e}, ebx",
                "int 0x80",
                "xchg {a:e}, ebx",
                a = inout(reg) a => _,
                inlateout("eax") nr as i32 => ret,
                in("ecx") b,
                in("edx") c,
            );
        }
        if ret < 0 {
            // SAFETY: setting errno for errno_with
            unsafe { *libc::__errno_location() = -ret };
            -1
        } else {
            ret.into()
        }
    }

    #[test]
    fn every_preset_builds() {
        assert!(Filter::new(Preset::Off).unwrap().is_none());
        for preset in ALL {
            assert!(!program(preset).is_empty());
        }
    }

    #[test]
    fn ordinary_calls_pass() {
        if !SUPPORTED {
            return;
        }
        for preset in ALL {
            assert_eq!(errno_with(preset, sys(libc::SYS_getpid, [0; 3])), 0);
            // an ordinary ioctl on a bad fd reaches the kernel
            assert_eq!(
                errno_with(preset, sys(libc::SYS_ioctl, [-1, 0x5401, 0])),
                libc::EBADF
            );
        }
    }

    #[test]
    fn dangerous_calls_are_denied() {
        if !SUPPORTED {
            return;
        }
        for preset in ALL {
            assert_eq!(
                errno_with(preset, sys(libc::SYS_keyctl, [0; 3])),
                libc::EPERM
            );
            assert_eq!(errno_with(preset, sys(libc::SYS_bpf, [0; 3])), libc::EPERM);
            assert_eq!(
                errno_with(preset, sys(libc::SYS_io_uring_setup, [0; 3])),
                libc::ENOSYS
            );
            assert_eq!(
                errno_with(preset, sys(libc::SYS_ioctl, [-1, 0x5412, 0])),
                libc::EPERM
            );
            assert_eq!(
                errno_with(preset, sys(libc::SYS_ioctl, [-1, 0x541c, 0])),
                libc::EPERM
            );
            // the same call through the x32 numbering; elsewhere, a number
            // far above any real call
            let keyctl_x32 = libc::SYS_keyctl | 0x4000_0000;
            assert_eq!(errno_with(preset, sys(keyctl_x32, [0; 3])), libc::ENOSYS);
        }
        // without a filter the kernel answers
        assert_eq!(
            errno_with(Preset::Off, sys(libc::SYS_ioctl, [-1, 0x5412, 0])),
            libc::EBADF
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_calls_are_filtered_by_the_kernel_too() {
        // kernels without 32-bit support answer ENOSYS (or kill the child)
        if errno_with(Preset::Off, || int80(20, 0, 0, 0)) != 0 {
            eprintln!("skipping: no 32-bit system calls on this kernel");
            return;
        }
        for preset in [Preset::Default, Preset::Nested] {
            assert_eq!(errno_with(preset, || int80(20, 0, 0, 0)), 0, "getpid");
            assert_eq!(
                errno_with(preset, || int80(288, 0, 0, 0)),
                libc::EPERM,
                "keyctl"
            );
            let tiocsti = || int80(54, u32::MAX, 0x5412, 0);
            assert_eq!(errno_with(preset, tiocsti), libc::EPERM);
            assert_eq!(errno_with(Preset::Off, tiocsti), libc::EBADF);
        }
    }

    #[test]
    fn nesting() {
        if !SUPPORTED {
            return;
        }
        let newuser = libc::CLONE_NEWUSER as libc::c_long;
        for preset in [Preset::Default, Preset::Strict] {
            assert_eq!(
                errno_with(preset, sys(libc::SYS_unshare, [newuser, 0, 0])),
                libc::EPERM
            );
            assert_eq!(
                errno_with(preset, sys(libc::SYS_clone3, [0; 3])),
                libc::ENOSYS
            );
            assert_eq!(
                errno_with(preset, sys(libc::SYS_chroot, [0; 3])),
                libc::EPERM
            );
            assert_eq!(
                errno_with(preset, sys(libc::SYS_mount, [0; 3])),
                libc::EPERM
            );
            assert_eq!(errno_with(preset, sys(472, [0; 3])), libc::EPERM, "fchroot");
        }
        // nested lets them through to the kernel, which rejects the bad arguments
        assert_eq!(
            errno_with(Preset::Nested, sys(libc::SYS_clone3, [0; 3])),
            libc::EINVAL
        );
        assert_eq!(
            errno_with(Preset::Nested, sys(libc::SYS_chroot, [0; 3])),
            libc::EFAULT
        );
    }

    #[test]
    fn strict_extras() {
        if !SUPPORTED {
            return;
        }
        let ptrace = sys(
            libc::SYS_ptrace,
            [libc::PTRACE_PEEKDATA as libc::c_long, 1, 0],
        );
        assert_ne!(errno_with(Preset::Default, &ptrace), libc::EPERM);
        assert_eq!(errno_with(Preset::Strict, &ptrace), libc::EPERM);

        let packet = sys(
            libc::SYS_socket,
            [libc::AF_PACKET.into(), libc::SOCK_RAW.into(), 0],
        );
        assert_eq!(errno_with(Preset::Strict, &packet), libc::EAFNOSUPPORT);
        assert_ne!(errno_with(Preset::Default, &packet), libc::EAFNOSUPPORT);
        let unix = sys(
            libc::SYS_socket,
            [libc::AF_UNIX.into(), libc::SOCK_STREAM.into(), 0],
        );
        assert_eq!(errno_with(Preset::Strict, unix), 0);
    }
}
