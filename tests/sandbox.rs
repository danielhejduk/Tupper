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
    let script = "for my $nr (250, 250 | 0x40000000) { syscall($nr, 0, 0, 0, 0, 0); print $! + 0, \"\\n\"; }";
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

    let _ = child.kill();
    let _ = child.wait();
}
