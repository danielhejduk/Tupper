//! Landlock, as a second layer under the mount setup.
//!
//! The sandbox's mounts already make everything outside a few places
//! read-only; Landlock enforces the same thing again from inside the
//! kernel's access checks, so a mistake in the mount setup doesn't become
//! a hole. Only writing is restricted: the app may read and run whatever
//! its mounts show it. On kernels that support it, Landlock also keeps the
//! app away from abstract Unix sockets and processes outside the sandbox.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use rustix::fs::{Mode, OFlags, open};

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;

const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_FS_REFER: u64 = 1 << 13; // ABI 2
const ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI 3

const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0; // ABI 6
const SCOPE_SIGNAL: u64 = 1 << 1; // ABI 6

/// Rights that only make sense on files, as opposed to directories.
const FILE_RIGHTS: u64 = ACCESS_FS_WRITE_FILE | ACCESS_FS_TRUNCATE;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// A ruleset ready to apply to the app.
pub struct Ruleset(OwnedFd);

/// The Landlock ABI version the kernel supports; 0 if none.
pub fn abi() -> u32 {
    // SAFETY: the version query takes no pointer.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(ret).unwrap_or(0)
}

impl Ruleset {
    /// A ruleset allowing writes beneath `writable` only. Paths that don't
    /// exist are skipped. Returns `None` when the kernel has no Landlock.
    pub fn new<P: AsRef<Path>>(writable: &[P]) -> io::Result<Option<Ruleset>> {
        let abi = abi();
        if abi == 0 {
            return Ok(None);
        }
        let mut write = ACCESS_FS_WRITE_FILE
            | ACCESS_FS_REMOVE_DIR
            | ACCESS_FS_REMOVE_FILE
            | ACCESS_FS_MAKE_CHAR
            | ACCESS_FS_MAKE_DIR
            | ACCESS_FS_MAKE_REG
            | ACCESS_FS_MAKE_SOCK
            | ACCESS_FS_MAKE_FIFO
            | ACCESS_FS_MAKE_BLOCK
            | ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            write |= ACCESS_FS_REFER;
        }
        if abi >= 3 {
            write |= ACCESS_FS_TRUNCATE;
        }
        let attr = RulesetAttr {
            handled_access_fs: write,
            handled_access_net: 0,
            scoped: if abi >= 6 {
                SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
            } else {
                0
            },
        };
        // older kernels reject the fields they don't know, even if zero
        let size = match abi {
            1..=3 => 8,
            4 | 5 => 16,
            _ => size_of::<RulesetAttr>(),
        };
        // SAFETY: `attr` is valid for `size` bytes.
        let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &attr, size, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just gave us this descriptor.
        let ruleset = Ruleset(unsafe { OwnedFd::from_raw_fd(fd as i32) });

        for path in writable {
            let path = path.as_ref();
            let dir = match open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::ACCESS) => continue,
                Err(err) => return Err(io::Error::other(format!("{}: {err}", path.display()))),
            };
            let allowed = if path.is_dir() {
                write
            } else {
                write & FILE_RIGHTS
            };
            let rule = PathBeneathAttr {
                allowed_access: allowed,
                parent_fd: dir.as_raw_fd(),
            };
            // SAFETY: `rule` is a valid path-beneath rule.
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset.0.as_raw_fd(),
                    RULE_PATH_BENEATH,
                    &rule,
                    0,
                )
            };
            if ret != 0 {
                let err = io::Error::last_os_error();
                return Err(io::Error::other(format!("{}: {err}", path.display())));
            }
        }
        Ok(Some(ruleset))
    }

    /// Restricts the calling thread. Needs no_new_privs; allocates nothing,
    /// so it is safe between fork and exec.
    pub fn restrict_self(&self) -> io::Result<()> {
        // SAFETY: plain system call on a descriptor we own.
        let ret = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.0.as_raw_fd(), 0) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_are_confined() {
        if abi() == 0 {
            eprintln!("skipping: no Landlock in this kernel");
            return;
        }
        let base = std::env::temp_dir().join(format!("tupper-landlock-{}", std::process::id()));
        let (open_dir, closed_dir) = (base.join("open"), base.join("closed"));
        std::fs::create_dir_all(&open_dir).unwrap();
        std::fs::create_dir_all(&closed_dir).unwrap();
        let ruleset = Ruleset::new(&[&open_dir, &base.join("missing")])
            .unwrap()
            .unwrap();

        // SAFETY: the child only makes system calls and exits.
        let status = unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                let ok = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                    && ruleset.restrict_self().is_ok()
                    && std::fs::write(open_dir.join("f"), "x").is_ok()
                    && std::fs::write(closed_dir.join("f"), "x").is_err()
                    && std::fs::read_dir(&closed_dir).is_ok();
                libc::_exit(if ok { 0 } else { 1 });
            }
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            status
        };
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "{status:#x}"
        );
    }
}
