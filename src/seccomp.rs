//! System call filtering with seccomp, built with the `seccompiler` crate.
//!
//! Each preset denies a list of system calls and allows everything else.
//! seccompiler gives every filter a single action for the calls it matches,
//! so a preset is installed as up to three filters, one per error code.
//!
//! The filters are built for x86_64. Calls from any other ABI, including
//! 32-bit code on a 64-bit kernel, kill the process.

use std::collections::BTreeMap;
use std::io;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op,
    SeccompCondition as Cond, SeccompFilter, SeccompRule, TargetArch,
};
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
    /// `default`, and also blocks debugging other processes and unusual
    /// socket families. Meant for command-line tools.
    Strict,
    /// `default`, but allows nested sandboxes (user namespaces, mounts,
    /// chroot), which web browsers build for themselves.
    #[serde(alias = "browser")]
    #[value(alias = "browser")]
    Nested,
}

/// Syscall number and the rules that must match for it to be denied; no
/// rules means always.
type Rules = Vec<(i64, Vec<SeccompRule>)>;

/// The filters for a preset, ready to install in a child before it runs
/// the app.
pub struct Filter(Vec<BpfProgram>);

impl Filter {
    /// Builds the filters for `preset`. Returns `None` for `off` and on
    /// architectures other than x86_64.
    pub fn new(preset: Preset) -> Result<Option<Filter>, String> {
        if preset == Preset::Off {
            return Ok(None);
        }
        #[cfg(target_arch = "x86_64")]
        {
            let programs = x86_64::rules(preset)
                .into_iter()
                .filter(|(_, rules)| !rules.is_empty())
                .map(|(errno, rules)| compile(rules, errno))
                .collect::<Result<_, _>>()
                .map_err(|err| format!("building the seccomp filter: {err}"))?;
            Ok(Some(Filter(programs)))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            crate::host::warn("seccomp filtering is only supported on x86_64; running without it");
            Ok(None)
        }
    }

    /// Installs the filters on the calling thread (and sets no_new_privs).
    pub fn install(&self) -> io::Result<()> {
        for program in &self.0 {
            seccompiler::apply_filter(program).map_err(io::Error::other)?;
        }
        Ok(())
    }
}

fn compile(rules: Rules, errno: u32) -> Result<BpfProgram, seccompiler::BackendError> {
    let filter = SeccompFilter::new(
        rules.into_iter().collect::<BTreeMap<_, _>>(),
        SeccompAction::Allow,
        SeccompAction::Errno(errno),
        TargetArch::x86_64,
    )?;
    filter.try_into()
}

/// A rule matching when 32-bit argument `arg` compares to `value`.
fn when(arg: u8, op: Op, value: u64) -> SeccompRule {
    let condition = Cond::new(arg, Len::Dword, op, value).expect("valid condition");
    SeccompRule::new(vec![condition]).expect("valid rule")
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use super::*;
    use libc::*;

    const TIOCSTI: u64 = 0x5412;
    const TIOCLINUX: u64 = 0x541c;

    fn always(calls: &[c_long]) -> Rules {
        calls.iter().map(|&nr| (nr, Vec::new())).collect()
    }

    /// The rules of a preset, grouped by the error code denied calls get.
    pub fn rules(preset: Preset) -> Vec<(u32, Rules)> {
        let nesting = preset != Preset::Nested;
        let strict = preset == Preset::Strict;

        // Privileged anyway, or a frequent source of exploitable bugs.
        let mut eperm = always(&[
            SYS_acct,
            SYS_add_key,
            SYS_bpf,
            SYS_clock_settime,
            SYS_delete_module,
            SYS_finit_module,
            SYS_init_module,
            SYS_ioperm,
            SYS_iopl,
            SYS_kexec_file_load,
            SYS_kexec_load,
            SYS_keyctl,
            SYS_lookup_dcookie,
            SYS_nfsservctl,
            SYS_open_by_handle_at,
            SYS_perf_event_open,
            SYS_quotactl,
            SYS_quotactl_fd,
            SYS_reboot,
            SYS_request_key,
            SYS_settimeofday,
            SYS_swapoff,
            SYS_swapon,
            SYS_syslog,
            SYS_userfaultfd,
            SYS_uselib,
            SYS_vhangup,
        ]);
        // Pushing input into the terminal would let the app type commands
        // into the shell that started it.
        eperm.push((
            SYS_ioctl,
            vec![when(1, Op::Eq, TIOCSTI), when(1, Op::Eq, TIOCLINUX)],
        ));

        // Callers fall back to ordinary I/O on ENOSYS.
        let mut enosys = always(&[
            SYS_io_uring_setup,
            SYS_io_uring_enter,
            SYS_io_uring_register,
        ]);

        if nesting {
            let newuser = CLONE_NEWUSER as u64;
            eperm.push((SYS_clone, vec![when(0, Op::MaskedEq(newuser), newuser)]));
            eperm.push((SYS_unshare, vec![when(0, Op::MaskedEq(newuser), newuser)]));
            eperm.extend(always(&[
                SYS_setns,
                SYS_chroot,
                SYS_pivot_root,
                SYS_mount,
                SYS_umount2,
                SYS_open_tree,
                SYS_move_mount,
                SYS_fsopen,
                SYS_fsconfig,
                SYS_fsmount,
                SYS_fspick,
                SYS_mount_setattr,
            ]));
            // clone3 passes its flags in memory, where the filter can't
            // see them. On ENOSYS, libc falls back to clone, checked above.
            enosys.extend(always(&[SYS_clone3]));
        }

        let mut eafnosupport = Rules::new();
        if strict {
            eperm.extend(always(&[
                SYS_ptrace,
                SYS_process_vm_readv,
                SYS_process_vm_writev,
            ]));
            let allowed = [AF_UNIX, AF_INET, AF_INET6, AF_NETLINK];
            let conditions = allowed
                .iter()
                .map(|&family| {
                    Cond::new(0, Len::Dword, Op::Ne, family as u64).expect("valid condition")
                })
                .collect();
            eafnosupport.push((
                SYS_socket,
                vec![SeccompRule::new(conditions).expect("valid rule")],
            ));
        }

        vec![
            (EPERM as u32, eperm),
            (ENOSYS as u32, enosys),
            (EAFNOSUPPORT as u32, eafnosupport),
        ]
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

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

    const ALL: [Preset; 3] = [Preset::Default, Preset::Strict, Preset::Nested];

    #[test]
    fn every_preset_builds() {
        assert!(Filter::new(Preset::Off).unwrap().is_none());
        for preset in ALL {
            assert!(!Filter::new(preset).unwrap().unwrap().0.is_empty());
        }
    }

    #[test]
    fn ordinary_calls_pass() {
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
        }
        // without a filter the kernel answers
        assert_eq!(
            errno_with(Preset::Off, sys(libc::SYS_ioctl, [-1, 0x5412, 0])),
            libc::EBADF
        );
    }

    #[test]
    fn nesting() {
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
