use std::env;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread::sleep;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Signal, getgid, getuid, set_parent_process_death_signal};
use rustix::thread::{UnshareFlags, unshare_unsafe};

use crate::spec::{DbusRules, SPEC_FILE, Spec};
use crate::xdg;
use crate::{Context, exit_code};

pub const DBUS_SOCKET: &str = "bus";
pub const INIT_FLAG: &str = "--x-init";

pub fn run(spec: &Spec) -> Result<i32, String> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();

    if let Some(name) = &spec.state {
        let home = state_home(name)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&home)
            .context(|| format!("creating {}", home.display()))?;
    }

    let rundir = RunDir::create(uid)?;
    spec.save(&rundir.path)?;
    let _proxy = spec
        .dbus
        .as_ref()
        .and_then(|rules| DbusProxy::start(&rundir.path.join(DBUS_SOCKET), rules));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGQUIT] {
        signal_hook::flag::register(sig, Arc::new(AtomicBool::new(false)))
            .context(|| "installing signal handler")?;
    }

    enter_namespaces(uid, gid)?;

    let mut init = Command::new("/proc/self/exe");
    init.arg0("tupper")
        .arg(INIT_FLAG)
        .arg(&rundir.path)
        .arg(uid.to_string())
        .arg(gid.to_string());

    // prctl is async-safe and allocates nothing
    unsafe {
        init.pre_exec(|| {
            set_parent_process_death_signal(Some(Signal::KILL))?;
            Ok(())
        });
    }

    let status = init.status().context(|| "starting sandbox init process")?;
    Ok(exit_code(status.code(), status.signal()))
}

fn enter_namespaces(uid: u32, gid: u32) -> Result<(), String> {
    // we are single-threaded
    unsafe { unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWPID) }.map_err(|err| {
        let hint = if matches!(err, Errno::PERM | Errno::NOSPC | Errno::INVAL) {
            " (unprivileged user namespaces seem to be disabled; check the sysctls \
              user.max_user_namespaces and kernel.unprivileged_userns_clone)"
        } else {
            ""
        };
        format!("creating user namespace: {err}{hint}")
    })?;

    fs::write("/proc/self/setgroups", "deny").context(|| "writing /proc/self/setgroups")?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))
        .context(|| "writing /proc/self/uid_map")?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))
        .context(|| "writing /proc/self/gid_map")?;
    Ok(())
}

pub fn state_root() -> Result<PathBuf, String> {
    Ok(xdg::data_home()?.join("tupper"))
}

pub fn state_home(name: &str) -> Result<PathBuf, String> {
    Ok(state_root()?.join(name).join("home"))
}

pub fn list() -> Result<i32, String> {
    let root = state_root()?;
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(format!("reading {}: {err}", root.display())),
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    crate::print_out(&names.iter().map(|n| format!("{n}\n")).collect::<String>())?;
    Ok(0)
}

pub fn rm_state(name: &str) -> Result<i32, String> {
    let dir = state_root()?.join(name);
    if !dir.exists() {
        return Err(format!("no sandbox named '{name}'"));
    }
    fs::remove_dir_all(&dir).context(|| format!("removing {}", dir.display()))?;
    Ok(0)
}

struct RunDir {
    path: PathBuf,
}

impl RunDir {
    fn create(uid: u32) -> Result<Self, String> {
        let base = match env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
            Some(dir) => PathBuf::from(dir).join("tupper"),
            None => env::temp_dir().join(format!("tupper-{uid}")),
        };
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)
            .context(|| format!("creating {}", base.display()))?;
        let owner = fs::metadata(&base)
            .context(|| format!("checking {}", base.display()))?
            .uid();
        if owner != uid {
            return Err(format!("{} is owned by another user", base.display()));
        }

        let rundir = RunDir {
            path: base.join(std::process::id().to_string()),
        };

        rundir.remove();
        for dir in [rundir.path.clone(), rundir.path.join("root")] {
            DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .context(|| format!("creating {}", dir.display()))?;
        }
        Ok(rundir)
    }

    fn remove(&self) {
        let _ = fs::remove_file(self.path.join(DBUS_SOCKET));
        let _ = fs::remove_file(self.path.join(SPEC_FILE));
        let _ = fs::remove_dir(self.path.join("root"));
        let _ = fs::remove_dir(&self.path);
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        self.remove();
    }
}

struct DbusProxy(Child);

impl DbusProxy {
    fn start(socket: &Path, rules: &DbusRules) -> Option<Self> {
        let address = match env::var("DBUS_SESSION_BUS_ADDRESS") {
            Ok(addr) if !addr.is_empty() => addr,
            _ => {
                let Some(runtime) = env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) else {
                    warn(
                        "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR is set; D-Bus disabled",
                    );
                    return None;
                };
                let bus = PathBuf::from(runtime).join("bus");
                if !bus.exists() {
                    warn("no session D-Bus found; D-Bus disabled");
                    return None;
                }
                format!("unix:path={}", bus.display())
            }
        };

        let child = Command::new("xdg-dbus-proxy")
            .arg(&address)
            .arg(socket)
            .arg("--filter")
            .args(rules.talk.iter().map(|name| format!("--talk={name}")))
            .args(rules.own.iter().map(|name| format!("--own={name}")))
            .stdin(Stdio::null())
            .spawn();
        let mut proxy = match child {
            Ok(child) => DbusProxy(child),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                warn("xdg-dbus-proxy not found; D-Bus disabled (install it, or pass --no-dbus)");
                return None;
            }
            Err(err) => {
                warn(&format!("starting xdg-dbus-proxy: {err}; D-Bus disabled"));
                return None;
            }
        };

        let deadline = Instant::now() + Duration::from_secs(3);
        while !socket.exists() {
            if !matches!(proxy.0.try_wait(), Ok(None)) || Instant::now() > deadline {
                warn("xdg-dbus-proxy did not start; D-Bus disabled");
                return None;
            }
            sleep(Duration::from_millis(10));
        }
        Some(proxy)
    }
}

impl Drop for DbusProxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn warn(msg: &str) {
    eprintln!("tupper: warning: {msg}");
}
