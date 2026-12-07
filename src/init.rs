//! The sandbox's init process: builds the sandbox's filesystem, starts the
//! app in it, passes signals on to it and reaps its children.

use std::env;
use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

use rustix::io::Errno;
use rustix::ioctl::{Opcode, Updater, ioctl};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_bind_recursive,
    mount_change, mount_remount, unmount,
};
use rustix::net::{AddressFamily, SocketType, socket};
use rustix::process::{Pid, WaitOptions, pivot_root, wait};
use rustix::thread::{UnshareFlags, set_no_new_privs, unshare_unsafe};

use crate::host::{DBUS_SOCKET, RESOLV_CONF, WAYLAND_SOCKET, state_home, warn};
use crate::landlock::Ruleset;
use crate::profile::Network;
use crate::seccomp::Filter;
use crate::spec::{Bind, Spec};
use crate::{Context, exit_code};

const PRIVATE_DIRS: &[(&str, u32)] = &[
    ("/home", 0o755),
    ("/tmp", 0o1777),
    ("/var/tmp", 0o1777),
    ("/run", 0o755),
    ("/mnt", 0o755),
    ("/media", 0o755),
];

const KEEP_PATHS: &[&str] = &[
    "/etc/resolv.conf",
    "/run/current-system",
    "/run/opengl-driver",
];

const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom", "tty"];

/// The app, for the signal handlers; 0 until it is started.
static APP_PID: AtomicI32 = AtomicI32::new(0);

pub fn run(spec: &Spec, rundir: &Path, uid: u32, gid: u32, sync: OwnedFd) -> Result<i32, String> {
    let mut sandbox = Sandbox::new(spec, rundir, uid)?;
    let filter = Filter::new(spec.seccomp)?;

    let mut flags = UnshareFlags::NEWNS | UnshareFlags::NEWIPC;
    if spec.network != Network::Host {
        flags |= UnshareFlags::NEWNET;
    }
    // SAFETY: init is single-threaded
    unsafe { unshare_unsafe(flags) }.context(|| "creating mount namespace")?;
    if spec.network != Network::Host {
        loopback_up().context(|| "bringing up loopback interface")?;
    }
    // the host connects pasta to our network namespace and tells portals
    // about us meanwhile
    let mut sync = UnixStream::from(sync);
    let mut byte = [0u8];
    sync.write_all(b"r")
        .and_then(|()| sync.read_exact(&mut byte))
        .context(|| "waiting for the host")?;
    drop(sync);

    sandbox.build(spec)?;
    let ruleset = if spec.landlock {
        let paths = writable_paths(spec, &sandbox.home, Some(&sandbox.runtime_dir));
        let ruleset = Ruleset::new(&paths.iter().map(|p| sandbox.inside(p)).collect::<Vec<_>>())
            .context(|| "setting up Landlock")?;
        if ruleset.is_none() {
            warn("this kernel has no Landlock; relying on mounts alone");
        }
        ruleset
    } else {
        None
    };
    sandbox.enter()?;

    // Without a filter nothing stops TIOCSTI, which pushes input into the
    // terminal; in a session of its own the app has no terminal to push to.
    let new_session = filter.is_none() && tiocsti_allowed() && has_terminal();
    let mut forwarded = vec![libc::SIGTERM, libc::SIGHUP];
    if new_session {
        // the terminal's Ctrl-C no longer reaches the app directly
        forwarded.extend([libc::SIGINT, libc::SIGQUIT]);
    }
    for sig in forwarded {
        // SAFETY: the handler only reads an atomic and calls kill, both
        // async-signal-safe. Init is PID 1 of its namespace, so signals
        // without a handler would be dropped.
        unsafe {
            signal_hook::low_level::register(sig, move || {
                let pid = APP_PID.load(Ordering::SeqCst);
                if pid > 0 {
                    libc::kill(pid, sig);
                }
            })
        }
        .context(|| "installing signal handler")?;
    }

    match sandbox.spawn(spec, filter, ruleset, new_session, uid, gid) {
        Ok(app) => {
            APP_PID.store(app.as_raw_nonzero().get(), Ordering::SeqCst);
            reap_until(app)
        }
        Err(err) => {
            let program = &spec.command[0];
            eprintln!("tupper: running {program}: {err}");
            if err.kind() == std::io::ErrorKind::NotFound && program.contains('/') {
                eprintln!(
                    "tupper: {program} is not inside the sandbox; share its directory with \
                     --ro-bind, or use a profile that shares the current directory (-p cli)"
                );
            }
            Ok(if err.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            })
        }
    }
}

/// Where the app may write; Landlock denies writes anywhere else.
pub fn writable_paths(spec: &Spec, home: &Path, runtime_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = PRIVATE_DIRS
        .iter()
        .filter_map(|(dir, _)| fs::canonicalize(dir).ok())
        .collect();
    paths.extend(["/dev", "/proc"].map(PathBuf::from));
    paths.push(home.to_path_buf());
    paths.extend(runtime_dir.map(Path::to_path_buf));
    // these are mounted where they resolve to, not where a symlink says
    let resolved = |path: &PathBuf| fs::canonicalize(path).unwrap_or_else(|_| path.clone());
    paths.extend(
        spec.binds
            .iter()
            .filter(|b| !b.ro)
            .map(|b| resolved(&b.path)),
    );
    // hidden directories are empty private ones
    paths.extend(spec.hide.iter().map(resolved));
    paths
}

/// Whether the kernel still lets programs push input with TIOCSTI;
/// `dev.tty.legacy_tiocsti = 0` turns that off for everyone.
pub fn tiocsti_allowed() -> bool {
    fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti").map_or(true, |v| v.trim() != "0")
}

fn has_terminal() -> bool {
    std::io::stdin().is_terminal()
        || std::io::stdout().is_terminal()
        || std::io::stderr().is_terminal()
}

/// Something to do to the sandbox's filesystem, at a host path.
enum Step<'a> {
    Share(PathBuf, &'a Bind),
    Hide(PathBuf),
}

struct Sandbox {
    root: PathBuf,
    rundir: PathBuf,
    private: Vec<PathBuf>,
    home: PathBuf,
    runtime_dir: PathBuf,
    host_runtime_dir: Option<PathBuf>,
    dbus_socket: Option<PathBuf>,
    cwd: PathBuf,
    env: Vec<(&'static str, Option<String>)>,
}

impl Sandbox {
    fn new(spec: &Spec, rundir: &Path, uid: u32) -> Result<Self, String> {
        let root = rundir.join("root");
        let root = fs::canonicalize(&root).context(|| format!("resolving {}", root.display()))?;

        let mut private: Vec<PathBuf> = PRIVATE_DIRS
            .iter()
            .filter_map(|(dir, _)| fs::canonicalize(dir).ok())
            .collect();
        private.sort();
        private.dedup();

        let home = env::var_os("HOME").ok_or("HOME is not set")?;
        let home = fs::canonicalize(&home).unwrap_or_else(|_| PathBuf::from(home));

        let host_runtime_dir = env::var_os("XDG_RUNTIME_DIR")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from);
        let runtime_dir = host_runtime_dir
            .as_ref()
            .and_then(|d| fs::canonicalize(d).ok())
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));

        let dbus_socket =
            Some(rundir.join(DBUS_SOCKET)).filter(|s| spec.dbus.is_some() && s.exists());

        Ok(Sandbox {
            root,
            rundir: rundir.to_path_buf(),
            private,
            home,
            runtime_dir,
            host_runtime_dir,
            dbus_socket,
            cwd: env::current_dir().unwrap_or_default(),
            env: Vec::new(),
        })
    }

    /// Where a path of the sandbox is while it is being built. Symlinks
    /// on the way are followed as the app will see them: a saved home may
    /// hold some that point anywhere, and following those from here would
    /// lead to the host's files.
    fn inside(&self, path: &Path) -> PathBuf {
        resolve_in(&self.root, path).0
    }

    fn is_private(&self, path: &Path) -> bool {
        self.private.iter().any(|dir| path.starts_with(dir))
    }

    fn build(&mut self, spec: &Spec) -> Result<(), String> {
        mount_change(
            "/",
            MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
        )
        .context(|| "making mounts private")?;

        mount_bind_recursive("/", &self.root).map_err(|err| {
            let hint = if err == Errno::PERM {
                " (user namespaces may be restricted, e.g. by AppArmor's \
                    kernel.apparmor_restrict_unprivileged_userns)"
            } else {
                ""
            };
            format!("binding host root: {err}{hint}")
        })?;
        let mut skip = self.private.clone();
        skip.extend([PathBuf::from("/proc"), PathBuf::from("/dev")]);
        make_readonly(&self.root, &self.root, &skip)?;

        let proc_dir = self.inside(Path::new("/proc"));
        mount(
            "proc",
            &proc_dir,
            "proc",
            nosuid_nodev() | MountFlags::NOEXEC,
            None,
        )
        .context(|| "mounting /proc")?;
        self.build_dev(spec)?;

        for (dir, mode) in PRIVATE_DIRS {
            if let Ok(dir) = fs::canonicalize(dir) {
                tmpfs(&self.inside(&dir), *mode)?;
            }
        }

        // Hidden directories become empty and private, so paths shared
        // below can still be created in them. What is hidden inside a
        // shared path waits until that path is there.
        let shared: Vec<PathBuf> = spec
            .binds
            .iter()
            .filter_map(|bind| fs::canonicalize(&bind.path).ok())
            .collect();
        let mut steps = Vec::new();
        for path in &spec.hide {
            let Ok(path) = fs::canonicalize(path) else {
                continue;
            };
            if path == Path::new("/") {
                continue;
            }
            if shared.iter().any(|dir| path.starts_with(dir)) {
                steps.push(Step::Hide(path));
            } else if !self.is_private(&path) {
                self.hide(&path)?;
            }
        }

        let home = self.home.clone();
        self.private_dir(&home, 0o700)?;
        if let Some(name) = &spec.state {
            bind(&state_home(name)?, &self.inside(&home), false)?;
        }
        self.env.push(("HOME", Some(home.display().to_string())));

        let runtime_dir = self.runtime_dir.clone();
        self.private_dir(&runtime_dir, 0o700)?;
        self.env
            .push(("XDG_RUNTIME_DIR", Some(runtime_dir.display().to_string())));

        let pasta = spec.network == Network::Pasta;
        for path in KEEP_PATHS {
            if let Ok(src) = fs::canonicalize(path)
                && self.is_private(&src)
                && !(pasta && *path == "/etc/resolv.conf")
            {
                self.share(&src, true)?;
            }
        }
        if pasta {
            // the host's resolver may be on its localhost, which pasta
            // keeps out; point the app at pasta's DNS forwarder instead
            let target = fs::canonicalize("/etc/resolv.conf").unwrap_or("/etc/resolv.conf".into());
            let inside = self.inside(&target);
            if self.is_private(&target) || inside.exists() {
                bind_file(&self.rundir.join(RESOLV_CONF), &inside)?;
                make_readonly(&self.root, &inside, &[])?;
            } else {
                warn("can't replace /etc/resolv.conf; DNS may not work");
            }
        }

        self.share_desktop(spec)?;
        for bind in &spec.binds {
            match fs::canonicalize(&bind.path) {
                Ok(src) => steps.push(Step::Share(src, bind)),
                Err(_) if bind.optional => {}
                Err(err) => return Err(format!("sharing {}: {err}", bind.path.display())),
            }
        }
        // Outer paths first, so that a path inside another lands on top of
        // it; where a path is both shared and hidden, it stays hidden.
        steps.sort_by_key(|step| match step {
            Step::Share(src, _) => (src.components().count(), false),
            Step::Hide(path) => (path.components().count(), true),
        });
        for step in steps {
            match step {
                Step::Share(src, bind) => {
                    self.share(&src, bind.ro)?;
                    self.keep_name(&bind.path, &src, bind.ro);
                }
                Step::Hide(path) => self.hide(&path)?,
            }
        }

        // The app starts in the home directory when the current one isn't
        // shared, which matters when it was given files relative to it.
        let relative_file = spec
            .command
            .iter()
            .any(|arg| !arg.starts_with(['/', '-']) && self.cwd.join(arg).exists());
        if relative_file && !same_file(&self.cwd, &self.inside(&self.cwd)) {
            warn(&format!(
                "{} is not shared with the sandbox, so relative paths won't find your files \
                 (share it with --bind . or --ro-bind .)",
                self.cwd.display()
            ));
        }
        Ok(())
    }

    fn build_dev(&self, spec: &Spec) -> Result<(), String> {
        let dev = self.inside(Path::new("/dev"));
        tmpfs(&dev, 0o755)?;

        for name in DEVICES {
            let src = Path::new("/dev").join(name);
            if src.exists() {
                bind_file(&src, &dev.join(name))?;
            }
        }

        let pts = dev.join("pts");
        mkdir(&pts, 0o755)?;
        mount(
            "devpts",
            &pts,
            "devpts",
            MountFlags::NOSUID | MountFlags::NOEXEC,
            c"newinstance,ptmxmode=0666,mode=620",
        )
        .context(|| "mounting /dev/pts")?;

        let shm = dev.join("shm");
        mkdir(&shm, 0o755)?;
        tmpfs(&shm, 0o1777)?;

        for (link, target) in [
            ("ptmx", "pts/ptmx"),
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ] {
            symlink(target, dev.join(link)).context(|| format!("creating /dev/{link}"))?;
        }

        for src in &spec.devices {
            let target = dev.join(src.strip_prefix("/dev").unwrap_or(src));
            if src.is_dir() {
                mkdir(&target, 0o755)?;
                bind(src, &target, false)?;
            } else {
                bind_file(src, &target)?;
            }
        }

        if spec.gpu {
            let dri = Path::new("/dev/dri");
            if dri.is_dir() {
                mkdir(&dev.join("dri"), 0o755)?;
                bind(dri, &dev.join("dri"), false)?;
            }
            let entries = fs::read_dir("/dev").context(|| "reading /dev")?;
            for entry in entries.filter_map(Result::ok) {
                let name = entry.file_name();
                if !name.to_string_lossy().starts_with("nvidia") {
                    continue;
                }
                let target = dev.join(&name);
                if entry.path().is_dir() {
                    mkdir(&target, 0o755)?;
                    bind(&entry.path(), &target, false)?;
                } else {
                    bind_file(&entry.path(), &target)?;
                }
            }
        }
        Ok(())
    }

    fn share_desktop(&mut self, spec: &Spec) -> Result<(), String> {
        for var in ["DISPLAY", "XAUTHORITY", "SSH_AUTH_SOCK", "PULSE_SERVER"] {
            self.env.push((var, None));
        }

        let runtime_dir = self.runtime_dir.clone();
        let host_runtime = self.host_runtime_dir.clone();
        let in_runtime = |name: &str| host_runtime.as_ref().map(|d| d.join(name));

        if let Some(x11) = &spec.x11 {
            match &x11.socket {
                Some(socket) => self.share(socket, false)?,
                None => warn("no X11 socket found in /tmp/.X11-unix; X11 may not work"),
            }
            self.env.push(("DISPLAY", Some(x11.display.clone())));
            if let Some(auth) = &x11.xauthority {
                self.share(auth, true)?;
                self.env
                    .push(("XAUTHORITY", Some(auth.display().to_string())));
            }
        }

        self.env.push(("WAYLAND_DISPLAY", None));
        if let Some(compositor) = &spec.wayland {
            // the restricted socket from the compositor, if it gave one
            let restricted = self.rundir.join(WAYLAND_SOCKET);
            let src = if restricted.exists() {
                restricted
            } else {
                compositor.clone()
            };
            let name = compositor.file_name().unwrap_or_default().to_owned();
            bind_file(&src, &self.inside(&runtime_dir.join(&name)))?;
            self.env
                .push(("WAYLAND_DISPLAY", Some(name.to_string_lossy().into())));
        }

        if spec.audio {
            let mut names = vec!["pulse/native"];
            if spec.pipewire {
                names.push("pipewire-0");
            }
            let mut found = false;
            for name in names {
                if let Some(src) = in_runtime(name).filter(|s| s.exists()) {
                    bind_file(&src, &self.inside(&runtime_dir.join(name)))?;
                    found = true;
                }
            }
            if !found {
                warn(if spec.pipewire {
                    "no PulseAudio or PipeWire socket found; audio disabled"
                } else {
                    "no PulseAudio socket found; audio disabled (with PipeWire, install \
                     pipewire-pulse, or allow --pipewire)"
                });
            }
        }

        self.env.push(("DBUS_SESSION_BUS_ADDRESS", None));
        if let Some(src) = self.dbus_socket.clone() {
            let dst = runtime_dir.join("bus");
            bind_file(&src, &self.inside(&dst))?;
            let address = format!("unix:path={}", dst.display());
            self.env.push(("DBUS_SESSION_BUS_ADDRESS", Some(address)));

            // files the app gets from the file chooser portal
            let documents = in_runtime("doc/by-app").map(|d| d.join(&spec.app_id));
            if let Some(documents) = documents.filter(|d| d.is_dir()) {
                let target = self.inside(&runtime_dir.join("doc"));
                mkdir(&target, 0o700)?;
                bind(&documents, &target, false)?;
            }
        }
        Ok(())
    }

    fn private_dir(&self, path: &Path, mode: u32) -> Result<(), String> {
        let target = self.inside(path);
        if self.is_private(path) {
            mkdir(&target, mode)
        } else if target.is_dir() {
            tmpfs(&target, mode)
        } else {
            Err(format!(
                "can't create {} in the read-only root",
                path.display()
            ))
        }
    }

    /// Covers a host path with an empty directory or file.
    fn hide(&mut self, path: &Path) -> Result<(), String> {
        let target = self.inside(path);
        if path.is_dir() {
            tmpfs(&target, 0o755)?;
            self.private.push(path.to_path_buf());
        } else {
            let empty = self.rundir.join("empty");
            touch(&empty)?;
            bind_file(&empty, &target)?;
            make_readonly(&self.root, &target, &[])?;
        }
        Ok(())
    }

    /// Makes a shared path reachable under the name it was given by, when
    /// that name leads to `src` through symlinks the sandbox doesn't have:
    /// a `~/Downloads` that points at another drive, say.
    fn keep_name(&self, given: &Path, src: &Path, ro: bool) {
        for (link, target) in resolve_in(Path::new("/"), given).1 {
            // the name itself, not what a symlink there leads to
            let (Some(parent), Some(name)) = (link.parent(), link.file_name()) else {
                continue;
            };
            let inside = self.inside(parent).join(name);
            let result = match inside.symlink_metadata() {
                Ok(meta) if meta.file_type().is_symlink() => Ok(()),
                // something saved in the sandbox's home is in the way;
                // the shared path goes on top of it
                Ok(_) if fs::canonicalize(&link).is_ok_and(|to| to == src) => {
                    bind(src, &inside, ro)
                }
                Ok(_) => Err(format!("{} is in the way", link.display())),
                Err(_) => inside
                    .parent()
                    .map_or(Ok(()), |parent| mkdir(parent, 0o755))
                    .and_then(|()| {
                        symlink(&target, &inside).context(|| format!("creating {}", link.display()))
                    }),
            };
            if let Err(err) = result {
                warn(&format!(
                    "{err}; {} is shared as {} only",
                    given.display(),
                    src.display()
                ));
                return;
            }
        }
    }

    fn share(&self, src: &Path, ro: bool) -> Result<(), String> {
        let target = self.inside(src);
        if src.is_dir() {
            mkdir(&target, 0o755)?;
        } else {
            touch(&target)?;
        }
        bind(src, &target, ro)
    }

    fn enter(&self) -> Result<(), String> {
        env::set_current_dir(&self.root).context(|| "entering new root")?;
        pivot_root(".", ".").context(|| "pivot_root")?;
        unmount(".", UnmountFlags::DETACH).context(|| "detaching host root")?;
        env::set_current_dir("/").context(|| "entering new root")?;
        Ok(())
    }

    fn spawn(
        &self,
        spec: &Spec,
        filter: Option<Filter>,
        ruleset: Option<Ruleset>,
        new_session: bool,
        uid: u32,
        gid: u32,
    ) -> std::io::Result<Pid> {
        let (program, program_args) = spec.command.split_first().expect("spec has a command");
        let mut cmd = Command::new(program);
        cmd.args(program_args);
        cmd.env_clear();
        cmd.envs(spec.env.iter().map(|(k, v)| (k, v)));
        cmd.env("TUPPER_SANDBOX", "1");
        match &spec.profile {
            Some(profile) => cmd.env("TUPPER_PROFILE", profile),
            None => cmd.env_remove("TUPPER_PROFILE"),
        };
        for (key, value) in &self.env {
            match value {
                Some(value) => cmd.env(key, value),
                None => cmd.env_remove(key),
            };
        }
        let cwd = if self.cwd.is_dir() {
            &self.cwd
        } else {
            &self.home
        };
        cmd.current_dir(cwd);

        let uid_map = format!("{uid} 0 1\n");
        let gid_map = format!("{gid} 0 1\n");

        // SAFETY: between fork and exec this only makes system calls; the
        // map strings were formatted beforehand.
        unsafe {
            cmd.pre_exec(move || {
                if new_session {
                    rustix::process::setsid()?;
                }
                unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)?;
                let _ = fs::write("/proc/self/setgroups", "deny");
                fs::write("/proc/self/uid_map", &uid_map)?;
                fs::write("/proc/self/gid_map", &gid_map)?;
                set_no_new_privs(true)?;
                if let Some(ruleset) = &ruleset {
                    ruleset.restrict_self()?;
                }
                if let Some(filter) = &filter {
                    filter.install()?;
                }
                Ok(())
            });
        }

        Ok(Pid::from_child(&cmd.spawn()?))
    }
}

fn reap_until(app: Pid) -> Result<i32, String> {
    loop {
        match wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if pid == app => {
                return Ok(exit_code(status.exit_status(), status.terminating_signal()));
            }
            Ok(_) | Err(Errno::INTR) => {}
            Err(err) => return Err(format!("waiting for app: {err}")),
        }
    }
}

/// Resolves `path` as a process whose root is `root` would, without ever
/// following a symlink out of `root`. Returns where it ends up, and the
/// symlinks met on the way: where each one is, and what it points at.
/// Parts that don't exist are kept as they are.
fn resolve_in(root: &Path, path: &Path) -> (PathBuf, Vec<(PathBuf, PathBuf)>) {
    const MAX_LINKS: usize = 40;
    let mut links = Vec::new();
    let mut todo: Vec<OsString> = path.iter().rev().map(OsString::from).collect();
    let mut at = root.to_path_buf();
    while let Some(part) = todo.pop() {
        if part == "/" || part == "." {
            continue;
        }
        if part == ".." {
            if at != root {
                at.pop();
            }
            continue;
        }
        let next = at.join(&part);
        match fs::read_link(&next) {
            Ok(target) if links.len() < MAX_LINKS => {
                if target.is_absolute() {
                    at = root.to_path_buf();
                }
                todo.extend(target.iter().rev().map(OsString::from));
                links.push((next, target));
            }
            _ => at = next,
        }
    }
    (at, links)
}

/// Whether two paths are the same directory, as a bind mount shows it.
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

fn nosuid_nodev() -> MountFlags {
    MountFlags::NOSUID | MountFlags::NODEV
}

fn mkdir(path: &Path, mode: u32) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .context(|| format!("creating {}", path.display()))
}

fn touch(path: &Path) -> Result<(), String> {
    if path.symlink_metadata().is_ok() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        mkdir(parent, 0o755)?;
    }
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map(drop)
        .context(|| format!("creating {}", path.display()))
}

fn tmpfs(target: &Path, mode: u32) -> Result<(), String> {
    let options = CString::new(format!("mode={mode:o}")).expect("no NUL bytes");
    mount("tmpfs", target, "tmpfs", nosuid_nodev(), options.as_c_str())
        .context(|| format!("mounting tmpfs on {}", target.display()))
}

fn bind(src: &Path, target: &Path, ro: bool) -> Result<(), String> {
    mount_bind_recursive(src, target)
        .context(|| format!("binding {} to {}", src.display(), target.display()))?;
    if ro {
        make_readonly(target, target, &[])?;
    }
    Ok(())
}

fn bind_file(src: &Path, target: &Path) -> Result<(), String> {
    touch(target)?;
    mount_bind(src, target).context(|| format!("binding {} to {}", src.display(), target.display()))
}

fn make_readonly(root: &Path, target: &Path, skip: &[PathBuf]) -> Result<(), String> {
    for (point, options) in read_mountinfo()? {
        if !point.starts_with(target) {
            continue;
        }
        let relative = Path::new("/").join(point.strip_prefix(root).unwrap_or(&point));
        if skip.iter().any(|dir| relative.starts_with(dir)) {
            continue;
        }
        let flags = MountFlags::BIND | MountFlags::RDONLY | locked_flags(&options);
        match mount_remount(&point, flags, "") {
            // A mount under a directory only root can enter, such as
            // Docker's: if tupper can't reach it, neither can the app.
            Ok(()) | Err(Errno::ACCESS | Errno::NOENT) => {}
            Err(err) => return Err(format!("making {} read-only: {err}", relative.display())),
        }
    }
    Ok(())
}

fn locked_flags(options: &str) -> MountFlags {
    let mut flags = MountFlags::empty();
    let mut atime_set = false;
    for option in options.split(',') {
        flags |= match option {
            "nosuid" => MountFlags::NOSUID,
            "nodev" => MountFlags::NODEV,
            "noexec" => MountFlags::NOEXEC,
            "nodiratime" => MountFlags::NODIRATIME,
            "nosymfollow" => MountFlags::NOSYMFOLLOW,
            "noatime" => {
                atime_set = true;
                MountFlags::NOATIME
            }
            "relatime" => {
                atime_set = true;
                MountFlags::RELATIME
            }
            _ => MountFlags::empty(),
        };
    }
    if !atime_set {
        flags |= MountFlags::STRICTATIME;
    }
    flags
}

fn read_mountinfo() -> Result<Vec<(PathBuf, String)>, String> {
    let info =
        fs::read_to_string("/proc/self/mountinfo").context(|| "reading /proc/self/mountinfo")?;
    Ok(info
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let point = fields.nth(4)?;
            let options = fields.next()?;
            Some((PathBuf::from(unescape(point)), options.to_owned()))
        })
        .collect())
}

fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && let Some(code) = s.get(i + 1..i + 4)
            && let Ok(byte) = u8::from_str_radix(code, 8)
        {
            out.push(byte);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: i16,
    _pad: [u8; 22],
}

const SIOCGIFFLAGS: Opcode = 0x8913;
const SIOCSIFFLAGS: Opcode = 0x8914;
const IFF_UP: i16 = 0x1;

fn loopback_up() -> rustix::io::Result<()> {
    let sock = socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    let mut req = IfReq {
        name: [0; 16],
        flags: 0,
        _pad: [0; 22],
    };
    req.name[..2].copy_from_slice(b"lo");

    // SAFETY: both ioctls take `struct ifreq`, which `IfReq` matches in
    // layout for the fields the kernel uses here.
    unsafe {
        ioctl(&sock, Updater::<SIOCGIFFLAGS, IfReq>::new(&mut req))?;
        req.flags |= IFF_UP;
        ioctl(&sock, Updater::<SIOCSIFFLAGS, IfReq>::new(&mut req))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profile;

    /// A directory with `real/sub`, `abs -> real` (absolute) and
    /// `rel -> abs` (relative).
    fn tree(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("tupper-init-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real/sub")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        symlink(dir.join("real"), dir.join("abs")).unwrap();
        symlink("abs", dir.join("rel")).unwrap();
        dir
    }

    #[test]
    fn symlinks_on_the_way_to_a_path() {
        let dir = tree("links");
        let root = Path::new("/");
        assert_eq!(
            resolve_in(root, &dir.join("real/sub")),
            (dir.join("real/sub"), vec![])
        );
        assert_eq!(
            resolve_in(root, &dir.join("rel/sub")),
            (
                dir.join("real/sub"),
                vec![
                    (dir.join("rel"), PathBuf::from("abs")),
                    (dir.join("abs"), dir.join("real")),
                ]
            )
        );
        assert_eq!(
            resolve_in(root, &dir.join("real/../abs/./sub/new/file")),
            (
                dir.join("real/sub/new/file"),
                vec![(dir.join("abs"), dir.join("real"))]
            )
        );
        // a loop ends
        symlink("loop", dir.join("loop")).unwrap();
        assert!(!resolve_in(root, &dir.join("loop/x")).1.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlinks_stay_inside_the_root() {
        let dir = tree("root");
        let root = dir.join("real");
        symlink("/sub", root.join("absolute")).unwrap();
        symlink("../../../../sub", root.join("upwards")).unwrap();
        for name in ["absolute", "upwards", "../../sub", "/sub"] {
            assert_eq!(
                resolve_in(&root, Path::new(name)).0,
                root.join("sub"),
                "{name}"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn landlock_gets_shared_paths_resolved() {
        let dir = tree("landlock");
        let mut profile = Profile::default();
        profile.filesystem.bind = vec![dir.join("rel/sub").display().to_string()];
        profile.filesystem.hide = vec![dir.join("abs").display().to_string()];
        let spec = Spec::build(None, &profile, vec!["x".into()]).unwrap();
        let paths = writable_paths(&spec, Path::new("/home/u"), None);
        assert!(paths.contains(&dir.join("real/sub")), "{paths:?}");
        assert!(paths.contains(&dir.join("real")), "{paths:?}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
