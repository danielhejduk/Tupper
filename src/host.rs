//! The host side: everything tupper does outside the sandbox, before
//! starting it and while it runs.

use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind_recursive, mount_change,
    mount_remount, unmount,
};
use rustix::process::{Signal, getgid, getuid, pivot_root, set_parent_process_death_signal};
use rustix::thread::{UnshareFlags, unshare_unsafe};

use crate::instance::{Instance, flatpak_info};
use crate::profile::Network;
use crate::spec::{DbusRules, Spec};
use crate::wayland::SecurityContext;
use crate::xdg;
use crate::{Context, exit_code};

pub const DBUS_SOCKET: &str = "bus";
pub const WAYLAND_SOCKET: &str = "wayland";
pub const RESOLV_CONF: &str = "resolv.conf";
pub const INIT_FLAG: &str = "--x-init";
pub const PROXY_FLAG: &str = "--x-dbus-proxy";
/// The address the sandbox sends DNS queries to under pasta, which passes
/// them on to the host's resolver.
pub const PASTA_DNS: &str = "169.254.1.1";
/// Where the sandbox's init gets the end of its socket to the host.
const SYNC_FD: i32 = 3;
const PROXY_ROOT: &str = "proxy-root";

/// The init process, for the signal handler; 0 until it is started.
static INIT_PID: AtomicI32 = AtomicI32::new(0);
/// A signal that arrived before init was started.
static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Marks every descriptor above stderr close-on-exec. Whatever started
/// tupper may have left some open, and a directory among them would give
/// the app a way out of the sandbox.
fn seal_inherited_descriptors() {
    // SAFETY: plain system calls on descriptor numbers
    unsafe {
        if libc::syscall(
            libc::SYS_close_range,
            3,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        ) == 0
        {
            return;
        }
    }
    // kernels older than 5.11
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return;
    };
    let open: Vec<i32> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > 2)
        .collect();
    for fd in open {
        // SAFETY: as above
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
}

pub fn run(spec: &Spec) -> Result<i32, String> {
    seal_inherited_descriptors();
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

    let pasta = match spec.network {
        Network::Pasta => Some(find_program("pasta").ok_or(
            "network = \"pasta\" needs pasta, from the passt package; install it, or use \
             --network=host",
        )?),
        _ => None,
    };

    let rundir = RunDir::create(uid)?;
    spec.save(&rundir.path)?;
    // portals need an instance to recognise the sandbox; without one they
    // treat it as an ordinary app
    let flatpak = spec.dbus.as_ref().and_then(|_| {
        let runtime = env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty())?;
        Instance::create(Path::new(&runtime), std::process::id(), |id| {
            flatpak_info(&spec.app_id, id, spec.network != Network::None)
        })
        .map_err(|err| warn(&format!("creating a Flatpak instance for portals: {err}")))
        .ok()
    });
    let instance = match &flatpak {
        Some(flatpak) => flatpak.id.clone(),
        None => std::process::id().to_string(),
    };
    let _proxy = spec
        .dbus
        .as_ref()
        .and_then(|rules| DbusProxy::start(&rundir.path, flatpak.as_ref(), rules));
    let _wayland = spec.wayland.as_ref().and_then(|compositor| {
        let socket = rundir.path.join(WAYLAND_SOCKET);
        match SecurityContext::create(compositor, &socket, &spec.app_id, &instance) {
            Ok(context) => context,
            Err(err) => {
                warn(&format!(
                    "restricted Wayland socket: {err}; sharing the compositor's own"
                ));
                let _ = fs::remove_file(&socket);
                None
            }
        }
    });
    if pasta.is_some() {
        let resolv = pasta_resolv_conf(&fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
        let path = rundir.path.join(RESOLV_CONF);
        fs::write(&path, resolv).context(|| format!("writing {}", path.display()))?;
    }

    // Ctrl-C and Ctrl-\ reach the app straight from the terminal; tupper
    // waits for it to exit instead of dying first.
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGQUIT] {
        signal_hook::flag::register(sig, Arc::new(AtomicBool::new(false)))
            .context(|| "installing signal handler")?;
    }
    // A closed terminal or `kill` is passed on, so the app can shut down
    // cleanly and tupper can clean up after it.
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGHUP] {
        // SAFETY: the handler only touches atomics and calls kill, both
        // async-signal-safe.
        unsafe {
            signal_hook::low_level::register(sig, move || {
                let pid = INIT_PID.load(Ordering::SeqCst);
                if pid > 0 {
                    libc::kill(pid, sig);
                } else {
                    PENDING_SIGNAL.store(sig, Ordering::SeqCst);
                }
            })
        }
        .context(|| "installing signal handler")?;
    }

    enter_namespaces(uid, gid)?;

    // init waits on this until the host has set things up around it
    let (mut sync, init_end) = UnixStream::pair().context(|| "creating a socket pair")?;
    let init_end = OwnedFd::from(init_end);

    let mut init = Command::new("/proc/self/exe");
    init.arg0("tupper")
        .arg(INIT_FLAG)
        .arg(&rundir.path)
        .arg(uid.to_string())
        .arg(gid.to_string())
        .arg(SYNC_FD.to_string());
    let init_fd = init_end.as_raw_fd();
    // SAFETY: prctl, dup2 and fcntl are async-signal-safe and allocate
    // nothing.
    unsafe {
        init.pre_exec(move || {
            set_parent_process_death_signal(Some(Signal::KILL))?;
            // dup2 clears close-on-exec, except onto itself
            let ret = if init_fd == SYNC_FD {
                libc::fcntl(init_fd, libc::F_SETFD, 0)
            } else {
                libc::dup2(init_fd, SYNC_FD)
            };
            if ret < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = init.spawn().context(|| "starting sandbox init process")?;
    drop(init_end);
    INIT_PID.store(child.id() as i32, Ordering::SeqCst);
    let pending = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
    if pending != 0 {
        // SAFETY: plain system call
        unsafe { libc::kill(child.id() as i32, pending) };
    }

    if let Err(err) = prepare(&mut sync, child.id(), pasta.as_deref(), flatpak.as_ref()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    let status = child.wait().context(|| "waiting for the sandbox")?;
    Ok(exit_code(status.code(), status.signal()))
}

pub fn enter_namespaces(uid: u32, gid: u32) -> Result<(), String> {
    // SAFETY: we are single-threaded; signal-hook's low-level handlers
    // start no thread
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

/// Waits for init to create its namespaces, sets up what needs them from
/// outside, and lets init go on to start the app.
fn prepare(
    sync: &mut UnixStream,
    init_pid: u32,
    pasta: Option<&Path>,
    flatpak: Option<&Instance>,
) -> Result<(), String> {
    let mut byte = [0u8];
    if sync.read_exact(&mut byte).is_err() {
        // init failed and said why
        return Ok(());
    }
    if let Some(pasta) = pasta {
        connect_pasta(pasta, init_pid)?;
    }
    if let Some(flatpak) = flatpak
        && let Err(err) = flatpak.set_child_pid(init_pid)
    {
        warn(&format!(
            "writing bwrapinfo.json: {err}; portals may refuse the app"
        ));
    }
    sync.write_all(b"g").context(|| "starting the sandbox")
}

/// Connects pasta to the network namespace of init.
fn connect_pasta(pasta: &Path, init_pid: u32) -> Result<(), String> {
    let host_dns = fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|text| nameservers(&text).into_iter().next());
    let mut cmd = Command::new(pasta);
    cmd.args(["--config-net", "--netns-only", "--quiet"])
        .arg("--netns")
        .arg(format!("/proc/{init_pid}/ns/net"))
        // nothing from the sandbox reaches the host's own addresses...
        .args(["--no-map-gw", "-T", "none", "-U", "none"])
        // ...and nothing from outside reaches the sandbox
        .args(["-t", "none", "-u", "none"])
        .args(["--dns-forward", PASTA_DNS]);
    // Older versions of pasta, such as Ubuntu 24.04's, don't have this
    // option and always use the first nameserver, which is the one named
    // here.
    if let Some(dns) = host_dns
        && pasta_has(pasta, "--dns-host")
    {
        cmd.args(["--dns-host", &dns]);
    }
    let status = cmd
        .stdin(Stdio::null())
        .status()
        .context(|| format!("starting {}", pasta.display()))?;
    if !status.success() {
        return Err(format!("pasta failed ({status}); try --network=host"));
    }
    Ok(())
}

/// Whether this pasta knows `option`, going by its help. It stops at an
/// option it doesn't know.
fn pasta_has(pasta: &Path, option: &str) -> bool {
    Command::new(pasta)
        .arg("--help")
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|help| {
            [help.stdout, help.stderr].iter().any(|text| {
                String::from_utf8_lossy(text)
                    .split_whitespace()
                    .any(|word| word == option)
            })
        })
}

fn nameservers(resolv_conf: &str) -> Vec<String> {
    resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(|rest| rest.trim().to_owned())
        .filter(|addr| !addr.is_empty())
        .collect()
}

/// The sandbox's resolv.conf under pasta: the host's, pointing at pasta.
fn pasta_resolv_conf(host: &str) -> String {
    let mut out = format!("nameserver {PASTA_DNS}\n");
    for line in host.lines() {
        let line = line.trim();
        if ["search", "domain", "options"]
            .iter()
            .any(|k| line.starts_with(k))
        {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

pub fn find_program(name: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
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
    let home = dir.join("home");
    let in_use = running(getuid().as_raw()).into_iter().find(|(_, rundir)| {
        Spec::load(rundir).is_ok_and(|spec| {
            spec.state
                .as_deref()
                .and_then(|state| state_home(state).ok())
                .is_some_and(|used| used == home)
        })
    });
    if let Some((pid, _)) = in_use {
        return Err(format!(
            "'{name}' is in use by a running sandbox (process {pid}, see `tupper ps`); stop it first"
        ));
    }
    fs::remove_dir_all(&dir).context(|| format!("removing {}", dir.display()))?;
    Ok(0)
}

/// The directory holding run directories, one per running sandbox.
fn run_base(uid: u32) -> PathBuf {
    match env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(dir) => PathBuf::from(dir).join("tupper"),
        None => env::temp_dir().join(format!("tupper-{uid}")),
    }
}

/// Whether `pid` is a running tupper; run directories are named after the
/// process that made them.
fn is_tupper(pid: u32) -> bool {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|exe| {
            exe.file_name()
                .map(|n| n.to_string_lossy().starts_with("tupper"))
        })
        .unwrap_or(false)
}

/// The running sandboxes: the host process ID and its run directory.
fn running(uid: u32) -> Vec<(u32, PathBuf)> {
    let Ok(entries) = fs::read_dir(run_base(uid)) else {
        return Vec::new();
    };
    let mut found: Vec<(u32, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, e.path())))
        .filter(|(pid, _)| *pid != std::process::id() && is_tupper(*pid))
        .collect();
    found.sort();
    found
}

pub fn ps() -> Result<i32, String> {
    let mut text = format!("{:>8}  {:16}  COMMAND\n", "PID", "PROFILE");
    for (pid, dir) in running(getuid().as_raw()) {
        let Ok(spec) = Spec::load(&dir) else { continue };
        let profile = spec.profile.as_deref().unwrap_or("-");
        text += &format!("{pid:>8}  {profile:16}  {}\n", spec.command.join(" "));
    }
    crate::print_out(&text)?;
    Ok(0)
}

fn children(pid: u32) -> Vec<u32> {
    fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// Runs `cmd` inside the sandbox started by tupper process `pid`, with the
/// app's namespaces, environment and restrictions.
pub fn enter(pid: u32, cmd: Vec<String>) -> Result<i32, String> {
    seal_inherited_descriptors();
    let uid = getuid().as_raw();
    let dir = running(uid)
        .into_iter()
        .find(|(p, _)| *p == pid)
        .map(|(_, dir)| dir)
        .ok_or_else(|| format!("no running sandbox with process ID {pid} (see `tupper ps`)"))?;
    let spec = Spec::load(&dir)?;

    // the app is the child of init that has its own user namespace
    let is_init = |p: &u32| {
        fs::read(format!("/proc/{p}/cmdline"))
            .is_ok_and(|c| c.split(|&b| b == 0).any(|arg| arg == INIT_FLAG.as_bytes()))
    };
    let init = children(pid)
        .into_iter()
        .find(is_init)
        .ok_or("the sandbox has not started yet")?;
    let ns = |p: u32| fs::read_link(format!("/proc/{p}/ns/user")).ok();
    let app = children(init)
        .into_iter()
        .find(|&c| ns(c).is_some() && ns(c) != ns(init))
        .ok_or("the sandbox's app has exited")?;

    let environ =
        fs::read(format!("/proc/{app}/environ")).context(|| "reading the app's environment")?;
    let envs: Vec<(OsString, OsString)> = environ
        .split(|&b| b == 0)
        .filter_map(|kv| {
            let kv = std::str::from_utf8(kv).ok()?;
            let (k, v) = kv.split_once('=')?;
            Some((k.into(), v.into()))
        })
        .collect();
    let var = |name: &str| {
        envs.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| PathBuf::from(v))
    };
    let home = var("HOME").unwrap_or_else(|| PathBuf::from("/"));
    let runtime_dir = var("XDG_RUNTIME_DIR");
    let cmd = if cmd.is_empty() {
        let shell = var("SHELL").filter(|s| !s.as_os_str().is_empty());
        vec![shell.map_or("/bin/sh".into(), |s| s.display().to_string())]
    } else {
        cmd
    };

    // setns needs privilege in our own user namespace as well as in the
    // one owning the target, so walk down: init's user namespace, the
    // namespaces it owns, then the app's user namespace and its mounts.
    // Namespaces that are the host's, such as the host network, are skipped.
    let namespaces = [
        (init, "user", libc::CLONE_NEWUSER),
        (init, "net", libc::CLONE_NEWNET),
        (init, "ipc", libc::CLONE_NEWIPC),
        (init, "pid", libc::CLONE_NEWPID),
        (app, "user", libc::CLONE_NEWUSER),
        (app, "mnt", libc::CLONE_NEWNS),
    ];
    let mut files = Vec::new();
    for (pid, kind, flag) in namespaces {
        let theirs = format!("/proc/{pid}/ns/{kind}");
        if fs::read_link(&theirs).ok() == fs::read_link(format!("/proc/self/ns/{kind}")).ok() {
            continue;
        }
        let file = fs::File::open(&theirs)
            .context(|| format!("opening the sandbox's {kind} namespace"))?;
        files.push((kind, file, flag));
    }
    for (kind, file, flag) in &files {
        // SAFETY: plain system call on an open namespace file
        if unsafe { libc::setns(file.as_raw_fd(), *flag) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("joining the sandbox's {kind} namespace: {err}"));
        }
    }

    let filter = crate::seccomp::Filter::new(spec.seccomp)?;
    let ruleset = if spec.landlock {
        let paths = crate::init::writable_paths(&spec, &home, runtime_dir.as_deref());
        crate::landlock::Ruleset::new(&paths).context(|| "setting up Landlock")?
    } else {
        None
    };

    let mut command = Command::new(&cmd[0]);
    command
        .args(&cmd[1..])
        .env_clear()
        .envs(envs)
        .current_dir(if home.is_dir() { &home } else { Path::new("/") });
    // SAFETY: these calls allocate nothing
    unsafe {
        command.pre_exec(move || {
            rustix::thread::set_no_new_privs(true)?;
            if let Some(ruleset) = &ruleset {
                ruleset.restrict_self()?;
            }
            if let Some(filter) = &filter {
                filter.install()?;
            }
            Ok(())
        });
    }
    // joining a PID namespace takes effect in children, so spawn and wait
    let status = match command.status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("tupper: running {}: {err}", cmd[0]);
            return Ok(if err.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            });
        }
    };
    Ok(exit_code(status.code(), status.signal()))
}

struct RunDir {
    path: PathBuf,
}

impl RunDir {
    fn create(uid: u32) -> Result<Self, String> {
        let base = run_base(uid);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)
            .context(|| format!("creating {}", base.display()))?;
        check_private_dir(&base, uid)?;

        // run directories of sandboxes that were killed
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.filter_map(Result::ok) {
                let pid = entry
                    .file_name()
                    .to_str()
                    .and_then(|n| n.parse::<u32>().ok());
                if let Some(pid) = pid
                    && !is_tupper(pid)
                {
                    remove_run_dir(&entry.path());
                }
            }
        }

        let rundir = RunDir {
            path: base.join(std::process::id().to_string()),
        };
        remove_run_dir(&rundir.path);
        for dir in [rundir.path.clone(), rundir.path.join("root")] {
            DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .context(|| format!("creating {}", dir.display()))?;
        }
        Ok(rundir)
    }
}

/// Checks that `dir` is a directory of this user's, and closes it to
/// everyone else. Without `XDG_RUNTIME_DIR` it is in /tmp, where anyone could
/// have made it first.
fn check_private_dir(dir: &Path, uid: u32) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir).context(|| format!("checking {}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if meta.uid() != uid {
        return Err(format!("{} is owned by another user", dir.display()));
    }
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .context(|| format!("closing {} to other users", dir.display()))?;
    }
    Ok(())
}

/// Removes a run directory: the files in it and the empty directories
/// mounts were made on. Never recurses, so it can't reach into a mount.
fn remove_run_dir(path: &Path) {
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        let _ = if is_dir {
            fs::remove_dir(entry.path())
        } else {
            fs::remove_file(entry.path())
        };
    }
    let _ = fs::remove_dir(path);
}

impl Drop for RunDir {
    fn drop(&mut self) {
        remove_run_dir(&self.path);
    }
}

/// xdg-dbus-proxy, filtering the session bus for the sandbox.
///
/// It runs in a small sandbox of its own whose root holds a
/// `/.flatpak-info`. Portals look at the root of the process on the other
/// end of the connection, which is the proxy, and that file tells them
/// it's a sandboxed app: they ask the user before handing out the camera
/// or the screen, and give files through the document portal.
struct DbusProxy {
    child: Child,
    _sync: OwnedFd,
}

impl DbusProxy {
    /// Starts the proxy; with an instance, portals will know the app by it.
    fn start(rundir: &Path, instance: Option<&Instance>, rules: &DbusRules) -> Option<Self> {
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
        let Some(program) = find_program("xdg-dbus-proxy") else {
            warn("xdg-dbus-proxy not found; D-Bus disabled (install it, or pass --no-dbus)");
            return None;
        };

        // The proxy writes a byte to this pipe when it is ready, and exits
        // when the other end closes, which is when tupper exits.
        let (ready, proxy_end) = match rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC) {
            Ok(pair) => pair,
            Err(err) => {
                warn(&format!("creating a pipe: {err}; D-Bus disabled"));
                return None;
            }
        };
        let socket = rundir.join(DBUS_SOCKET);
        let proxy_fd = proxy_end.as_raw_fd();
        let mut cmd = Command::new("/proc/self/exe");
        cmd.arg0("tupper")
            .arg(PROXY_FLAG)
            .arg(rundir.join(PROXY_ROOT))
            .arg(instance.map_or("-".into(), |i| i.join("info")))
            .arg("--")
            .arg(program)
            .arg(format!("--fd={proxy_fd}"))
            .arg(&address)
            .arg(&socket)
            .arg("--filter")
            .args(rules.talk.iter().map(|name| format!("--talk={name}")))
            .args(rules.own.iter().map(|name| format!("--own={name}")))
            .stdin(Stdio::null());
        // SAFETY: prctl and fcntl allocate nothing
        unsafe {
            cmd.pre_exec(move || {
                set_parent_process_death_signal(Some(Signal::KILL))?;
                if libc::fcntl(proxy_fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                warn(&format!("starting xdg-dbus-proxy: {err}; D-Bus disabled"));
                return None;
            }
        };
        drop(proxy_end);
        let mut proxy = DbusProxy {
            child,
            _sync: ready,
        };

        let mut fds = [PollFd::new(&proxy._sync, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        let mut byte = [0u8];
        let ready = matches!(poll(&mut fds, Some(&timeout)), Ok(1))
            && matches!(rustix::io::read(proxy._sync.as_fd(), &mut byte), Ok(1));
        if !ready || !socket.exists() {
            warn("xdg-dbus-proxy did not start; D-Bus disabled");
            let _ = proxy.child.kill();
            return None;
        }
        Some(proxy)
    }
}

impl Drop for DbusProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The proxy's sandbox: `tupper --x-dbus-proxy ROOT INFO -- PROGRAM
/// ARGS...`. Mounts a root that shows the host's top-level directories
/// plus a copy of INFO as `/.flatpak-info`, and runs the proxy in it. An
/// INFO of `-` runs the proxy as it is.
pub fn proxy_main(mut args: impl Iterator<Item = OsString>) -> Result<i32, String> {
    let mut next = |what: &str| args.next().ok_or(format!("{PROXY_FLAG}: missing {what}"));
    let root = PathBuf::from(next("root")?);
    let info = next("info")?;
    if next("--")? != "--" {
        return Err(format!("{PROXY_FLAG}: expected --"));
    }
    let program = next("program")?;
    let rest: Vec<OsString> = args.collect();
    if info == "-" {
        let err = Command::new(&program).args(rest).exec();
        return Err(format!("running {}: {err}", program.to_string_lossy()));
    }

    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    // SAFETY: this process is single-threaded
    unsafe { unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNS) }
        .context(|| "creating the D-Bus proxy's namespaces")?;
    fs::write("/proc/self/setgroups", "deny").context(|| "writing /proc/self/setgroups")?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"))
        .context(|| "writing /proc/self/uid_map")?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"))
        .context(|| "writing /proc/self/gid_map")?;

    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    )
    .context(|| "making mounts private")?;
    DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .context(|| format!("creating {}", root.display()))?;
    mount(
        "tmpfs",
        &root,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        c"mode=755",
    )
    .context(|| "mounting the D-Bus proxy's root")?;

    for entry in fs::read_dir("/")
        .context(|| "reading /")?
        .filter_map(Result::ok)
    {
        let (src, dst) = (entry.path(), root.join(entry.file_name()));
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            if let Ok(target) = fs::read_link(&src) {
                let _ = std::os::unix::fs::symlink(target, &dst);
            }
        } else if kind.is_dir() {
            // what we can't reach, the proxy doesn't need
            if fs::create_dir(&dst).is_ok() && mount_bind_recursive(&src, &dst).is_err() {
                let _ = fs::remove_dir(&dst);
            }
        }
    }
    fs::copy(&info, root.join(".flatpak-info")).context(|| "writing .flatpak-info")?;
    // portals refuse a .flatpak-info the app could change
    mount_remount(
        &root,
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        "",
    )
    .context(|| "making the D-Bus proxy's root read-only")?;

    env::set_current_dir(&root).context(|| "entering the D-Bus proxy's root")?;
    pivot_root(".", ".").context(|| "pivot_root")?;
    unmount(".", UnmountFlags::DETACH).context(|| "detaching the old root")?;
    env::set_current_dir("/").context(|| "entering the new root")?;

    let err = Command::new(&program).args(rest).exec();
    Err(format!("running {}: {err}", program.to_string_lossy()))
}

pub fn warn(msg: &str) {
    eprintln!("tupper: warning: {msg}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_for_pasta() {
        let host = "# comment\nnameserver 127.0.0.53\nnameserver ::1\noptions edns0 trust-ad\nsearch lan .\n";
        assert_eq!(nameservers(host), ["127.0.0.53", "::1"]);
        assert_eq!(
            pasta_resolv_conf(host),
            format!("nameserver {PASTA_DNS}\noptions edns0 trust-ad\nsearch lan .\n")
        );
    }

    #[test]
    fn stale_run_dirs_are_removed_without_recursing() {
        let base = env::temp_dir().join(format!("tupper-rundir-{}", std::process::id()));
        let dir = base.join("123");
        fs::create_dir_all(dir.join("root")).unwrap();
        fs::create_dir_all(dir.join("nonempty/inner")).unwrap();
        fs::write(dir.join("spec.toml"), "").unwrap();
        remove_run_dir(&dir);
        // a non-empty directory stops it: that would be a leaked mount
        assert!(dir.join("nonempty/inner").exists());
        assert!(!dir.join("root").exists() && !dir.join("spec.toml").exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn pasta_options_are_looked_up_in_its_help() {
        use std::os::unix::fs::PermissionsExt;
        // an older pasta, which stops at an option it doesn't know
        let dir = env::temp_dir().join(format!("tupper-pasta-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let old = dir.join("pasta");
        fs::write(
            &old,
            "#!/bin/sh\necho '  --dns-forward ADDR\tForward DNS queries sent to ADDR'\n",
        )
        .unwrap();
        fs::set_permissions(&old, PermissionsExt::from_mode(0o755)).unwrap();
        assert!(pasta_has(&old, "--dns-forward"));
        assert!(!pasta_has(&old, "--dns-host"));
        assert!(!pasta_has(&dir.join("missing"), "--dns-forward"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_run_directory_base_must_be_ours_alone() {
        use std::os::unix::fs::symlink;
        let base = env::temp_dir().join(format!("tupper-base-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("real")).unwrap();
        let uid = getuid().as_raw();
        let mode = |mode| fs::set_permissions(base.join("real"), PermissionsExt::from_mode(mode));

        mode(0o700).unwrap();
        assert_eq!(check_private_dir(&base.join("real"), uid), Ok(()));
        // someone else could have put a symlink where the directory goes
        symlink(base.join("real"), base.join("link")).unwrap();
        assert!(check_private_dir(&base.join("link"), uid).is_err());
        assert!(check_private_dir(&base.join("real"), uid + 1).is_err());
        // one of ours that others can get into is closed to them
        mode(0o755).unwrap();
        assert_eq!(check_private_dir(&base.join("real"), uid), Ok(()));
        let closed = fs::metadata(base.join("real")).unwrap().mode() & 0o777;
        assert_eq!(closed, 0o700);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn this_process_is_not_tupper() {
        // the test binary is named tupper-<hash>, which counts; a process
        // that doesn't exist doesn't
        assert!(!is_tupper(u32::MAX));
    }
}
