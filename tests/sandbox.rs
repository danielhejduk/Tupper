//! Runs real sandboxes and checks what they block.
//!
//! These need unprivileged user namespaces. Where they are turned off (on
//! Ubuntu 24.04, by `kernel.apparmor_restrict_unprivileged_userns=1`) the
//! tests print why and pass without checking anything, unless
//! `TUPPER_REQUIRE_SANDBOX` is set, as in CI.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Options that keep a test from depending on the desktop it runs on.
const QUIET: &[&str] = &[
    "--no-dbus",
    "--no-wayland",
    "--no-x11",
    "--no-audio",
    "--no-gpu",
];

fn tupper(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tupper"));
    cmd.args(QUIET).args(args).stdin(Stdio::null());
    cmd
}

fn run(args: &[&str]) -> Output {
    tupper(args).output().expect("running tupper")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// Whether sandboxes work here at all; prints why not, once.
fn usable() -> bool {
    static USABLE: OnceLock<bool> = OnceLock::new();
    *USABLE.get_or_init(|| {
        let output = run(&["true"]);
        if !output.status.success() {
            let why = String::from_utf8_lossy(&output.stderr);
            assert!(
                std::env::var_os("TUPPER_REQUIRE_SANDBOX").is_none(),
                "sandboxes don't work here: {why}"
            );
            eprintln!("skipping sandbox tests: {}", why.trim());
        }
        output.status.success()
    })
}

fn have(program: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {program}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A directory for one test, removed afterwards.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!("tupper-it-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
    fn str(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn exit_codes_pass_through() {
    if !usable() {
        return;
    }
    assert_eq!(run(&["sh", "-c", "exit 7"]).status.code(), Some(7));
    assert_eq!(run(&["surely-not-a-program"]).status.code(), Some(127));
    assert_eq!(
        run(&["sh", "-c", "kill -TERM $$"]).status.code(),
        Some(128 + 15)
    );
}

#[test]
fn home_is_private() {
    if !usable() {
        return;
    }
    let home = TempDir::new("home");
    fs::write(home.path().join("secret"), "x").unwrap();
    let output = tupper(&[
        "sh",
        "-c",
        "ls -A \"$HOME\"; touch \"$HOME/new\" && echo writable",
    ])
    .env("HOME", home.path())
    .output()
    .unwrap();
    assert_eq!(stdout(&output), "writable", "{output:?}");
    assert!(
        !home.path().join("new").exists(),
        "the sandbox wrote to the real home"
    );
}

#[test]
fn root_is_read_only() {
    if !usable() {
        return;
    }
    let output = run(&[
        "sh",
        "-c",
        "touch /usr/tupper-test 2>&1; touch /etc/tupper-test 2>&1",
    ]);
    let text = stdout(&output);
    assert_eq!(text.matches("Read-only file system").count(), 2, "{text}");
}

#[test]
fn shared_paths() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("share");
    let (rw, ro) = (dir.path().join("rw"), dir.path().join("ro"));
    for d in [&rw, &ro] {
        fs::create_dir(d).unwrap();
        fs::write(d.join("file"), "content").unwrap();
    }
    let script = format!(
        "touch {rw}/new && echo rw-ok; touch {ro}/new 2>/dev/null || echo ro-ok; cat {ro}/file",
        rw = rw.display(),
        ro = ro.display(),
    );
    let output = run(&[
        "--bind",
        rw.to_str().unwrap(),
        "--ro-bind",
        ro.to_str().unwrap(),
        "sh",
        "-c",
        &script,
    ]);
    assert_eq!(stdout(&output), "rw-ok\nro-ok\ncontent", "{output:?}");
    assert!(rw.join("new").exists());
}

#[test]
fn hidden_paths() {
    if !usable() {
        return;
    }
    // a directory and a file every Linux system has
    let output = run(&[
        "--hide",
        "/usr/share",
        "--hide",
        "/etc/passwd",
        "sh",
        "-c",
        "ls -A /usr/share | wc -l; wc -c < /etc/passwd; ls /usr/bin/sh",
    ]);
    assert_eq!(stdout(&output), "0\n0\n/usr/bin/sh", "{output:?}");
}

/// Starts a listener on the host's localhost; returns its port.
fn host_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn reaches(network: &str, port: u16) -> bool {
    let probe = format!("exec 3<>/dev/tcp/127.0.0.1/{port} && echo connected");
    let output = run(&[network, "bash", "-c", &probe]);
    stdout(&output) == "connected"
}

#[test]
fn network_modes() {
    if !usable() || !have("bash") {
        return;
    }
    let (_listener, port) = host_listener();
    assert!(
        reaches("--network=host", port),
        "the host network should reach localhost"
    );
    assert!(!reaches("--no-network", port));

    let output = run(&[
        "--no-network",
        "sh",
        "-c",
        "tail -n +3 /proc/net/dev | cut -d: -f1",
    ]);
    assert_eq!(stdout(&output), "lo", "only the loopback interface");

    if have("pasta") {
        // a sandbox that failed to start reaches nothing either, so check
        // that it has a network of its own first
        let output = run(&[
            "--network=pasta",
            "sh",
            "-c",
            "tail -n +3 /proc/net/dev | cut -d: -f1",
        ]);
        assert!(output.status.success(), "{output:?}");
        assert!(
            stdout(&output).lines().any(|name| name.trim() != "lo"),
            "pasta gave the sandbox no interface: {output:?}"
        );
        assert!(
            !reaches("--network=pasta", port),
            "pasta must not reach the host's localhost"
        );
    } else {
        eprintln!("skipping the pasta check: pasta is not installed");
    }
}

#[test]
fn blocked_calls_fail() {
    if !usable() || !have("perl") {
        return;
    }
    // keyctl, and the same call through the x32 numbering
    let script = format!(
        "for my $nr ({keyctl}, {keyctl} | 0x40000000) {{ syscall($nr, 0, 0, 0, 0, 0); print $! + 0, \"\\n\"; }}",
        keyctl = libc::SYS_keyctl
    );
    let script = script.as_str();
    let output = run(&["perl", "-e", script]);
    let errno: Vec<i32> = stdout(&output)
        .lines()
        .map(|e| e.parse().unwrap())
        .collect();
    assert_eq!(errno, [libc::EPERM, libc::ENOSYS], "{output:?}");

    let output = run(&["--seccomp", "off", "perl", "-e", script]);
    assert_ne!(
        stdout(&output).lines().next(),
        Some("1"),
        "without a filter keyctl reaches the kernel"
    );
}

#[test]
fn sigterm_reaches_the_app() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("sigterm");
    let script = format!(
        "trap 'echo term > {d}/got; exit 0' TERM; touch {d}/ready; sleep 30 & wait",
        d = dir.str()
    );
    let mut child = tupper(&["--bind", dir.str(), "sh", "-c", &script])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !dir.path().join("ready").exists() {
        assert!(Instant::now() < deadline, "the sandbox did not start");
        sleep(Duration::from_millis(20));
    }
    // SAFETY: plain system call
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(dir.path().join("got")).unwrap(),
        "term\n"
    );
}

#[test]
fn stale_run_dirs_are_cleaned_up() {
    if !usable() {
        return;
    }
    let runtime = TempDir::new("runtime");
    // no process can have this ID: it is above the kernel's limit
    let stale = runtime.path().join("tupper/999999999");
    fs::create_dir_all(stale.join("root")).unwrap();
    fs::write(stale.join("spec.toml"), "").unwrap();
    let output = tupper(&["true"])
        .env("XDG_RUNTIME_DIR", runtime.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!stale.exists());
    assert_eq!(
        fs::read_dir(runtime.path().join("tupper")).unwrap().count(),
        0
    );
}

#[test]
fn ps_and_enter() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("enter");
    let script = format!(
        "echo inside > {d}/marker; touch {d}/ready; sleep 30",
        d = dir.str()
    );
    let mut child = tupper(&["--bind", dir.str(), "sh", "-c", &script])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !dir.path().join("ready").exists() {
        assert!(Instant::now() < deadline, "the sandbox did not start");
        sleep(Duration::from_millis(20));
    }
    let pid = child.id().to_string();

    let ps = Command::new(env!("CARGO_BIN_EXE_tupper"))
        .arg("ps")
        .output()
        .unwrap();
    assert!(
        stdout(&ps)
            .lines()
            .any(|l| l.split_whitespace().next() == Some(&pid)),
        "{ps:?}"
    );

    let probe = format!(
        "cat {}/marker; touch /usr/x 2>/dev/null || echo read-only",
        dir.str()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_tupper"))
        .args(["enter", &pid, "sh", "-c", &probe])
        .output()
        .unwrap();
    assert_eq!(stdout(&output), "inside\nread-only", "{output:?}");

    let mut enter = Command::new(env!("CARGO_BIN_EXE_tupper"));
    enter.args(["enter", &pid, "sh", "-c", LEAK_PROBE]);
    let _leaked = leak_directory(&mut enter, dir.path());
    assert_eq!(stdout(&enter.output().unwrap()), "closed");

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn hide_applies_inside_a_shared_folder() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("hide-in-bind");
    fs::create_dir(dir.path().join("secret")).unwrap();
    fs::write(dir.path().join("secret/key"), "hunter2").unwrap();
    fs::write(dir.path().join(".env"), "TOKEN=hunter2").unwrap();
    fs::write(dir.path().join("kept"), "kept").unwrap();
    let script = format!(
        "ls -A {d}/secret | wc -l; wc -c < {d}/.env; cat {d}/kept",
        d = dir.str()
    );
    let output = run(&[
        "--bind",
        dir.str(),
        "--hide",
        &format!("{}/secret", dir.str()),
        "--hide",
        &format!("{}/.env", dir.str()),
        "sh",
        "-c",
        &script,
    ]);
    assert_eq!(stdout(&output), "0\n0\nkept", "{output:?}");
}

#[test]
fn a_share_inside_a_hidden_folder_inside_a_share_stays() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("share-in-hide");
    fs::create_dir_all(dir.path().join("secret/public")).unwrap();
    fs::write(dir.path().join("secret/key"), "hunter2").unwrap();
    fs::write(dir.path().join("secret/public/readme"), "hello").unwrap();
    let script = format!(
        "ls -A {d}/secret; cat {d}/secret/public/readme",
        d = dir.str()
    );
    let output = run(&[
        "--bind",
        dir.str(),
        "--hide",
        &format!("{}/secret", dir.str()),
        "--ro-bind",
        &format!("{}/secret/public", dir.str()),
        "sh",
        "-c",
        &script,
    ]);
    assert_eq!(stdout(&output), "public\nhello", "{output:?}");
}

#[test]
fn a_share_through_a_symlink_appears_at_the_path_given() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("symlink");
    let (real, link) = (dir.path().join("real"), dir.path().join("link"));
    fs::create_dir(&real).unwrap();
    fs::write(real.join("file"), "content").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let script = format!(
        "cat {l}/file && touch {l}/new && echo written",
        l = link.display()
    );
    let output = run(&["--bind", link.to_str().unwrap(), "sh", "-c", &script]);
    assert_eq!(stdout(&output), "contentwritten", "{output:?}");
    assert!(real.join("new").exists());
}

#[test]
fn a_share_through_a_symlink_covers_a_folder_saved_in_its_place() {
    if !usable() {
        return;
    }
    // The saved home already has a real ~/Downloads, while the host's is a
    // symlink to another place.
    let dir = TempDir::new("symlink-state");
    let (home, data) = (dir.path().join("home"), dir.path().join("data"));
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("file"), "shared").unwrap();
    fs::create_dir_all(&home).unwrap();
    std::os::unix::fs::symlink(&elsewhere, home.join("Downloads")).unwrap();
    let saved = data.join("tupper/app/home/Downloads");
    fs::create_dir_all(&saved).unwrap();
    fs::write(saved.join("file"), "saved").unwrap();

    let output = tupper(&[
        "--name",
        "app",
        "--bind",
        "~/Downloads",
        "sh",
        "-c",
        "cat ~/Downloads/file",
    ])
    .env("HOME", &home)
    .env("XDG_DATA_HOME", &data)
    .output()
    .unwrap();
    assert_eq!(stdout(&output), "shared", "{output:?}");
}

/// Prints `closed` unless descriptor 9 is a directory holding `marker`.
const LEAK_PROBE: &str = "cat /proc/self/fd/9/marker 2>/dev/null || echo closed";

/// Has `cmd` start with `dir` open as descriptor 9, the way a careless
/// parent would leave it. The file returned must outlive the command.
fn leak_directory(cmd: &mut Command, dir: &Path) -> fs::File {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let leaked = fs::File::open(dir).unwrap();
    let fd = leaked.as_raw_fd();
    // SAFETY: dup2 is async-signal-safe; it clears close-on-exec
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 9) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    leaked
}

#[test]
fn inherited_descriptors_stay_outside() {
    if !usable() {
        return;
    }
    // a directory that isn't shared, left open by whatever started tupper
    let dir = TempDir::new("fd");
    fs::write(dir.path().join("marker"), "outside").unwrap();
    let mut cmd = tupper(&["sh", "-c", LEAK_PROBE]);
    let _leaked = leak_directory(&mut cmd, dir.path());
    let output = cmd.output().unwrap();
    assert_eq!(stdout(&output), "closed", "{output:?}");
}

#[test]
fn a_symlink_in_the_saved_home_leads_nowhere_outside() {
    if !usable() {
        return;
    }
    // An app left `~/cfg -> VICTIM` in its saved home. On the next run a
    // share at ~/cfg/settings must not be set up through that symlink as
    // the host sees it, which would create files in VICTIM.
    let dir = TempDir::new("planted");
    let (home, data) = (dir.path().join("home"), dir.path().join("data"));
    let victim = dir.path().join("victim");
    fs::create_dir_all(home.join("cfg")).unwrap();
    fs::write(home.join("cfg/settings"), "shared").unwrap();
    fs::create_dir_all(&victim).unwrap();
    let saved = data.join("tupper/app/home");
    fs::create_dir_all(&saved).unwrap();
    std::os::unix::fs::symlink(&victim, saved.join("cfg")).unwrap();

    let output = tupper(&[
        "--name",
        "app",
        "--ro-bind",
        "~/cfg/settings",
        "sh",
        "-c",
        "cat ~/cfg/settings",
    ])
    .env("HOME", &home)
    .env("XDG_DATA_HOME", &data)
    .output()
    .unwrap();
    assert_eq!(
        fs::read_dir(&victim).unwrap().count(),
        0,
        "the host directory was written to: {output:?}"
    );
    // inside, the symlink leads to the sandbox's own files
    assert_eq!(stdout(&output), "shared", "{output:?}");
}

/// The Landlock version of this kernel; 0 without Landlock.
fn landlock_abi() -> i64 {
    const VERSION: libc::c_uint = 1;
    // SAFETY: the version query takes no pointer
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            VERSION,
        )
    };
    abi.max(0)
}

#[test]
fn landlock_is_applied_to_the_app() {
    if !usable() {
        return;
    }
    // The mounts refuse every write Landlock would, and answer first, so
    // its file rules don't show from inside. Its signal rule does: the
    // app can't signal the sandbox's init, which is outside its domain.
    if landlock_abi() < 6 {
        eprintln!("skipping: Landlock here has no signal scoping");
        return;
    }
    let probe = "kill -0 1 2>/dev/null && echo allowed || echo refused";
    assert_eq!(stdout(&run(&["sh", "-c", probe])), "refused");
    assert_eq!(
        stdout(&run(&["--no-landlock", "sh", "-c", probe])),
        "allowed"
    );
    assert_eq!(
        stdout(&run(&["--seccomp", "nested", "sh", "-c", probe])),
        "allowed",
        "nested sandboxes go without Landlock"
    );
}

#[test]
fn a_named_home_is_kept_and_a_throwaway_one_is_not() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("state");
    let (home, data) = (dir.path().join("home"), dir.path().join("data"));
    fs::create_dir_all(&home).unwrap();
    let sandbox = |args: &[&str]| {
        let output = tupper(args)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", &data)
            .output()
            .unwrap();
        stdout(&output)
    };
    let write = "echo kept > ~/note";
    let read = "cat ~/note 2>/dev/null || echo gone";

    sandbox(&["--name", "app", "sh", "-c", write]);
    assert_eq!(sandbox(&["--name", "app", "sh", "-c", read]), "kept");
    assert_eq!(
        fs::read_to_string(data.join("tupper/app/home/note")).unwrap(),
        "kept\n"
    );
    // another name, and no name, each get a home of their own
    assert_eq!(sandbox(&["--name", "other", "sh", "-c", read]), "gone");
    sandbox(&["sh", "-c", write]);
    assert_eq!(sandbox(&["sh", "-c", read]), "gone");
    assert!(!home.join("note").exists());

    let list = Command::new(env!("CARGO_BIN_EXE_tupper"))
        .arg("list")
        .env("XDG_DATA_HOME", &data)
        .output()
        .unwrap();
    assert_eq!(stdout(&list), "app\nother");
    let removed = Command::new(env!("CARGO_BIN_EXE_tupper"))
        .args(["rm-state", "app"])
        .env("XDG_DATA_HOME", &data)
        .output()
        .unwrap();
    assert!(removed.status.success(), "{removed:?}");
    assert!(!data.join("tupper/app").exists());
}

#[test]
fn a_home_in_use_is_not_deleted() {
    if !usable() {
        return;
    }
    let dir = TempDir::new("rm-running");
    let data = dir.path().join("data");
    let script = format!("touch {d}/ready; sleep 30", d = dir.str());
    let mut child = tupper(&["--name", "busy", "--bind", dir.str(), "sh", "-c", &script])
        .env("XDG_DATA_HOME", &data)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !dir.path().join("ready").exists() {
        assert!(Instant::now() < deadline, "the sandbox did not start");
        sleep(Duration::from_millis(20));
    }
    let rm_state = || {
        Command::new(env!("CARGO_BIN_EXE_tupper"))
            .args(["rm-state", "busy"])
            .env("XDG_DATA_HOME", &data)
            .output()
            .unwrap()
    };

    let refused = rm_state();
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains(&child.id().to_string()),
        "the message names the process to stop: {refused:?}"
    );
    assert!(data.join("tupper/busy/home").is_dir());

    let _ = child.kill();
    let _ = child.wait();
    assert!(rm_state().status.success());
    assert!(!data.join("tupper/busy").exists());
}

#[test]
fn check_agrees_with_whether_sandboxes_work() {
    let output = Command::new(env!("CARGO_BIN_EXE_tupper"))
        .arg("check")
        .output()
        .unwrap();
    assert_eq!(output.status.success(), usable(), "{output:?}");
    let text = stdout(&output);
    for row in [
        "user namespaces",
        "system calls",
        "Landlock",
        "Wayland",
        "D-Bus",
        "pasta",
        "terminal",
    ] {
        assert!(
            text.lines().any(|line| line.starts_with(row)),
            "no row for {row}: {text}"
        );
    }
}

#[test]
fn check_sees_a_missing_compositor() {
    let dir = TempDir::new("check");
    let output = Command::new(env!("CARGO_BIN_EXE_tupper"))
        .arg("check")
        .env("XDG_RUNTIME_DIR", dir.path())
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    let text = stdout(&output);
    let state = |row: &str| {
        let line = text.lines().find(|line| line.starts_with(row));
        line.and_then(|line| line[row.len()..].split_whitespace().next())
            .unwrap_or_else(|| panic!("no row for {row}: {text}"))
            .to_owned()
    };
    assert_eq!(state("Wayland"), "none");
    assert_eq!(state("D-Bus"), "none");
}

#[test]
fn check_reports_when_sandboxes_cannot_be_made() {
    if !usable() {
        return;
    }
    // inside a sandbox the filter refuses new user namespaces, which is
    // what a system without them looks like
    let exe = Path::new(env!("CARGO_BIN_EXE_tupper"));
    let output = run(&[
        "--ro-bind",
        exe.parent().unwrap().to_str().unwrap(),
        exe.to_str().unwrap(),
        "check",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = stdout(&output);
    let row = text.lines().find(|l| l.starts_with("user namespaces"));
    assert_eq!(
        row.and_then(|l| l["user namespaces".len()..].split_whitespace().next()),
        Some("none"),
        "{text}"
    );
}

#[test]
fn hiding_a_missing_path_is_reported() {
    if !usable() {
        return;
    }
    // a path that went missing may be one the app moved out of the way
    let stderr = |args: &[&str]| String::from_utf8_lossy(&run(args).stderr).into_owned();
    let warning = stderr(&["--hide", "/surely/not/there", "true"]);
    assert!(warning.contains("/surely/not/there"), "{warning}");
    assert_eq!(stderr(&["--hide", "?/surely/not/there", "true"]), "");
    assert_eq!(stderr(&["--hide", "/usr/share", "true"]), "");
}
