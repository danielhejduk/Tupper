//! `tupper check`: which protections work on this system.
//!
//! Some of them depend on the kernel, the compositor or helper programs,
//! and a sandbox started without one runs with less protection rather
//! than not at all. This shows which ones are there.

use std::env;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::mount::{MountPropagationFlags, mount_change};
use rustix::process::{getgid, getuid};
use rustix::thread::{UnshareFlags, unshare_unsafe};

use crate::host::{self, find_program};
use crate::{Context, init, landlock, seccomp, spec, wayland};

pub const PROBE_FLAG: &str = "--x-probe";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Works as well as it can.
    Ok,
    /// Works, with less protection than on other systems.
    Weaker,
    /// Not there; what depends on it is off.
    None,
}

struct Row {
    name: &'static str,
    state: State,
    note: String,
}

fn row(name: &'static str, state: State, note: impl Into<String>) -> Row {
    Row {
        name,
        state,
        note: note.into(),
    }
}

pub fn run() -> Result<i32, String> {
    let namespaces = user_namespaces();
    let usable = namespaces.state == State::Ok;
    let rows = [
        namespaces,
        system_calls(),
        landlock(landlock::abi()),
        wayland(spec::wayland_socket_path().as_deref()),
        dbus(),
        pasta(),
        terminal(init::tiocsti_allowed()),
    ];
    let mut text = String::new();
    for row in rows {
        let state = match row.state {
            State::Ok => "ok",
            State::Weaker => "weaker",
            State::None => "none",
        };
        text += &format!("{:16} {state:7} {}\n", row.name, row.note);
    }
    crate::print_out(&text)?;
    Ok(if usable { 0 } else { 1 })
}

/// Whether a sandbox can be made at all, by making the start of one.
fn user_namespaces() -> Row {
    let name = "user namespaces";
    let probe = Command::new("/proc/self/exe")
        .arg0("tupper")
        .arg(PROBE_FLAG)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output();
    match probe {
        Ok(output) if output.status.success() => row(name, State::Ok, "sandboxes can be made"),
        Ok(output) => {
            let why = String::from_utf8_lossy(&output.stderr);
            let why = why.trim().trim_start_matches("tupper: ");
            row(name, State::None, format!("no sandboxes: {why}"))
        }
        Err(err) => row(name, State::None, format!("could not be checked: {err}")),
    }
}

/// `tupper --x-probe`: the first steps of a sandbox, to see whether the
/// system allows them.
pub fn probe_main(_args: impl Iterator<Item = OsString>) -> Result<i32, String> {
    host::enter_namespaces(getuid().as_raw(), getgid().as_raw())?;
    // SAFETY: this process is single-threaded
    unsafe { unshare_unsafe(UnshareFlags::NEWNS) }.context(|| "creating mount namespace")?;
    // where AppArmor restricts user namespaces, they can be created but
    // hold no privileges
    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    )
    .context(|| {
        "mounting in a user namespace (AppArmor may restrict them: see the sysctl \
         kernel.apparmor_restrict_unprivileged_userns)"
    })?;
    Ok(0)
}

fn system_calls() -> Row {
    let name = "system calls";
    if seccomp::SUPPORTED {
        row(name, State::Ok, "filtered with seccomp")
    } else {
        row(
            name,
            State::None,
            format!(
                "no filter: seccomp is not supported on {}",
                env::consts::ARCH
            ),
        )
    }
}

fn landlock(abi: u32) -> Row {
    let name = "Landlock";
    match abi {
        0 => row(
            name,
            State::None,
            "not in this kernel; the mounts alone keep files read-only",
        ),
        1..=5 => row(
            name,
            State::Weaker,
            format!(
                "version {abi}: guards writes, but not abstract sockets or signals (Linux 6.12)"
            ),
        ),
        _ => row(
            name,
            State::Ok,
            format!("version {abi}: guards writes, abstract sockets and signals"),
        ),
    }
}

fn wayland(compositor: Option<&Path>) -> Row {
    let name = "Wayland";
    let Some(compositor) = compositor else {
        return row(name, State::None, "no compositor found");
    };
    match wayland::supports_security_context(compositor) {
        Ok(true) => row(
            name,
            State::Ok,
            "the compositor gives sandboxes a restricted socket",
        ),
        Ok(false) => row(
            name,
            State::Weaker,
            "the compositor can't tell sandboxes apart (no wp_security_context_v1); \
             apps get its ordinary socket",
        ),
        Err(err) => row(
            name,
            State::Weaker,
            format!("the compositor did not answer ({err}); apps get its ordinary socket"),
        ),
    }
}

fn dbus() -> Row {
    let name = "D-Bus";
    let bus = env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|a| !a.is_empty())
        || env::var_os("XDG_RUNTIME_DIR")
            .is_some_and(|dir| PathBuf::from(dir).join("bus").exists());
    if !bus {
        row(name, State::None, "no session bus found")
    } else if find_program("xdg-dbus-proxy").is_none() {
        row(
            name,
            State::None,
            "xdg-dbus-proxy is not installed; sandboxes get no D-Bus",
        )
    } else {
        row(name, State::Ok, "filtered by xdg-dbus-proxy")
    }
}

fn pasta() -> Row {
    let name = "pasta";
    match find_program("pasta") {
        Some(_) => row(name, State::Ok, "network = \"pasta\" is available"),
        None => row(
            name,
            State::None,
            "not installed (the passt package); network = \"pasta\" won't work",
        ),
    }
}

fn terminal(tiocsti_allowed: bool) -> Row {
    let name = "terminal";
    if !tiocsti_allowed {
        row(name, State::Ok, "the kernel refuses input pushed into it")
    } else if seccomp::SUPPORTED {
        row(name, State::Ok, "the filter refuses input pushed into it")
    } else {
        row(
            name,
            State::Weaker,
            "apps run in a session of their own, without job control, so that they can't \
             push input into it",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_versions() {
        assert_eq!(landlock(0).state, State::None);
        assert_eq!(landlock(1).state, State::Weaker);
        assert_eq!(landlock(5).state, State::Weaker);
        assert_eq!(landlock(6).state, State::Ok);
        assert_eq!(landlock(9).state, State::Ok);
    }

    #[test]
    fn no_compositor() {
        assert_eq!(wayland(None).state, State::None);
        // a socket nobody listens on
        let gone = env::temp_dir().join(format!("tupper-check-{}", std::process::id()));
        assert_eq!(wayland(Some(&gone)).state, State::Weaker);
    }
}
