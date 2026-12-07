//! A Flatpak-style instance directory, `$XDG_RUNTIME_DIR/.flatpak/ID`.
//!
//! Portals treat a sandbox whose root has a `/.flatpak-info` as a Flatpak
//! app, and then look up its instance here: `bwrapinfo.json` names the
//! sandbox's first process, which they use to map process IDs. Flatpak
//! removes instance directories whose `.ref` file nobody holds a lock on,
//! so tupper keeps one for as long as the sandbox runs.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// Marks the instance directories tupper made.
const MARKER: &str = "sandbox-engine=tupper";

pub struct Instance {
    pub id: String,
    dir: PathBuf,
    _lock: File,
}

impl Instance {
    /// A file in the instance directory, such as `info`.
    pub fn join(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Allocates an instance in `runtime_dir`, preferring `preferred` as
    /// its ID, and writes `info` (the .flatpak-info) into it.
    pub fn create(
        runtime_dir: &Path,
        preferred: u32,
        info: impl Fn(&str) -> String,
    ) -> io::Result<Instance> {
        let base = runtime_dir.join(".flatpak");
        fs::create_dir_all(&base)?;
        collect_garbage(&base);

        let mut candidate = preferred;
        for _ in 0..100 {
            let id = candidate.to_string();
            let dir = base.join(&id);
            match fs::create_dir(&dir) {
                Ok(()) => {
                    let lock = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(dir.join(".ref"))?;
                    lock_shared(&lock)?;
                    fs::write(dir.join("info"), info(&id))?;
                    return Ok(Instance {
                        id,
                        dir,
                        _lock: lock,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    candidate =
                        candidate.wrapping_mul(2_654_435_761).wrapping_add(1) % 1_000_000_000;
                }
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::other("no free Flatpak instance ID"))
    }

    /// Records the sandbox's first process, as bwrap's `--info-fd` would.
    pub fn set_child_pid(&self, pid: u32) -> io::Result<()> {
        let tmp = self.dir.join("bwrapinfo.json.tmp");
        fs::write(&tmp, format!("{{\n    \"child-pid\": {pid}\n}}\n"))?;
        fs::rename(tmp, self.dir.join("bwrapinfo.json"))
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        remove(&self.dir);
    }
}

fn lock(file: &File, kind: libc::c_int) -> io::Result<()> {
    // SAFETY: a plain fcntl lock on an open file
    let mut flock: libc::flock = unsafe { std::mem::zeroed() };
    flock.l_type = kind as libc::c_short;
    flock.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: as above
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &flock) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn lock_shared(file: &File) -> io::Result<()> {
    lock(file, libc::F_RDLCK)
}

/// Removes tupper's instance directories whose sandbox has exited: no
/// one holds the lock on their `.ref`. Flatpak's own are left alone.
fn collect_garbage(base: &Path) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let dir = entry.path();
        let ours = fs::read_to_string(dir.join("info"))
            .is_ok_and(|i| i.lines().any(|l| l.trim() == MARKER));
        if !ours {
            continue;
        }
        let unused = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(".ref"))
            .is_ok_and(|f| lock(&f, libc::F_WRLCK).is_ok());
        if unused {
            remove(&dir);
        }
    }
}

fn remove(dir: &Path) {
    for name in ["bwrapinfo.json", "bwrapinfo.json.tmp", "info", ".ref"] {
        let _ = fs::remove_file(dir.join(name));
    }
    let _ = fs::remove_dir(dir);
}

/// What portals read to identify a sandboxed app, and to learn whether it
/// may use the network.
pub fn flatpak_info(app_id: &str, instance: &str, network: bool) -> String {
    let shared = if network { "network;" } else { "" };
    format!(
        "[Application]\n\
         name={app_id}\n\
         runtime=runtime/org.freedesktop.Platform/{arch}/tupper\n\
         \n\
         [Instance]\n\
         instance-id={instance}\n\
         {MARKER}\n\
         \n\
         [Context]\n\
         shared={shared}\n",
        arch = std::env::consts::ARCH,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instances_are_allocated_and_collected() {
        let runtime = std::env::temp_dir().join(format!("tupper-instance-{}", std::process::id()));
        let base = runtime.join(".flatpak");
        // one of Flatpak's instances, and one a killed sandbox left behind
        let flatpak = base.join("8");
        fs::create_dir_all(&flatpak).unwrap();
        fs::write(
            flatpak.join("info"),
            "[Application]\nname=org.example.App\n",
        )
        .unwrap();
        fs::write(flatpak.join(".ref"), "").unwrap();
        let stale = base.join("7");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("info"), flatpak_info("x.y.z", "7", false)).unwrap();
        fs::write(stale.join(".ref"), "").unwrap();

        // asking for Flatpak's ID gets another one
        let instance = Instance::create(&runtime, 8, |id| flatpak_info("x.y.z", id, true)).unwrap();
        assert_ne!(instance.id, "8");
        assert!(flatpak.exists(), "Flatpak's instance is left alone");
        assert!(!stale.exists(), "the stale instance is collected");

        let dir = base.join(&instance.id);
        let info = fs::read_to_string(dir.join("info")).unwrap();
        assert!(info.contains("name=x.y.z") && info.contains("shared=network;"));
        instance.set_child_pid(42).unwrap();
        let bwrapinfo = fs::read_to_string(dir.join("bwrapinfo.json")).unwrap();
        assert!(bwrapinfo.contains("\"child-pid\": 42"));

        drop(instance);
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(&runtime);
    }
}
