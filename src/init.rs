use std::env;
use std::ffi::CString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustix::io::Errno;
use rustix::ioctl::{Opcode, Updater, ioctl};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_bind_recursive,
    mount_change, mount_remount, unmount,
};
use rustix::net::{AddressFamily, SocketType, socket};
use rustix::process::{Pid, WaitOptions, pivot_root, wait};
use rustix::thread::{UnshareFlags, set_no_new_privs, unshare_unsafe};

use crate::host::{DBUS_SOCKET, state_home, warn};
use crate::seccomp::Filter;
use crate::spec::Spec;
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

pub fn run(spec: &Spec, rundir: &Path, uid: u32, gid: u32) -> Result<i32, String> {
    let mut sandbox = Sandbox::new(spec, rundir, uid)?;
    let filter = Filter::new(spec.seccomp)?;

    let mut flags = UnshareFlags::NEWNS | UnshareFlags::NEWIPC;
    if !spec.network {
        flags |= UnshareFlags::NEWNET;
    }

    unsafe { unshare_unsafe(flags) }.context(|| "creating mount namespace")?;
    if !spec.network {
        loopback_up().context(|| "bringing up loopback interface")?;
    }

    sandbox.build(spec)?;
    sandbox.enter()?;

    match sandbox.spawn(spec, filter, uid, gid) {
        Ok(app) => reap_until(app),
        Err(err) => {
            eprintln!("tupper: running {}: {err}", spec.command[0]);
            Ok(if err.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            })
        }
    }
}

struct Sandbox {
    root: PathBuf,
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
            private,
            home,
            runtime_dir,
            host_runtime_dir,
            dbus_socket,
            cwd: env::current_dir().unwrap_or_default(),
            env: Vec::new(),
        })
    }

    fn inside(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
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

        for path in KEEP_PATHS {
            if let Ok(src) = fs::canonicalize(path)
                && self.is_private(&src)
            {
                self.share(&src, true)?;
            }
        }

        self.share_desktop(spec)?;
        for bind in &spec.binds {
            let src = match fs::canonicalize(&bind.path) {
                Ok(src) => src,
                Err(_) if bind.optional => continue,
                Err(err) => return Err(format!("sharing {}: {err}", bind.path.display())),
            };
            self.share(&src, bind.ro)?;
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
        if spec.wayland {
            let display = env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into());
            let src = if display.starts_with('/') {
                Some(PathBuf::from(&display))
            } else {
                in_runtime(&display)
            };
            match src.filter(|s| s.exists()) {
                Some(src) => {
                    let name = src.file_name().unwrap_or_default().to_owned();
                    bind_file(&src, &self.inside(&runtime_dir.join(&name)))?;
                    self.env
                        .push(("WAYLAND_DISPLAY", Some(name.to_string_lossy().into())));
                }
                None => warn("Wayland socket not found; Wayland disabled"),
            }
        }

        if spec.audio {
            let mut found = false;
            for name in ["pipewire-0", "pulse/native"] {
                if let Some(src) = in_runtime(name).filter(|s| s.exists()) {
                    bind_file(&src, &self.inside(&runtime_dir.join(name)))?;
                    found = true;
                }
            }
            if !found {
                warn("no PipeWire or PulseAudio socket found; audio disabled");
            }
        }

        self.env.push(("DBUS_SESSION_BUS_ADDRESS", None));
        if let Some(src) = self.dbus_socket.clone() {
            let dst = runtime_dir.join("bus");
            bind_file(&src, &self.inside(&dst))?;
            let address = format!("unix:path={}", dst.display());
            self.env.push(("DBUS_SESSION_BUS_ADDRESS", Some(address)));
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

        unsafe {
            cmd.pre_exec(move || {
                unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)?;
                let _ = fs::write("/proc/self/setgroups", "deny");
                fs::write("/proc/self/uid_map", &uid_map)?;
                fs::write("/proc/self/gid_map", &gid_map)?;
                set_no_new_privs(true)?;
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

    // both ioctls take `struct ifreq` which `IfReq` matches in
    // layout for the fields the kernel uses here.
    unsafe {
        ioctl(&sock, Updater::<SIOCGIFFLAGS, IfReq>::new(&mut req))?;
        req.flags |= IFF_UP;
        ioctl(&sock, Updater::<SIOCSIFFLAGS, IfReq>::new(&mut req))?;
    }
    Ok(())
}
