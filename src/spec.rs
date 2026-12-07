use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::host::warn;
use crate::profile::{Network, Profile};
use crate::seccomp::Preset;
use crate::xdg;

pub const SPEC_FILE: &str = "spec.toml";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    pub profile: Option<String>,
    pub command: Vec<String>,
    /// Persistent home to use, by name; a throwaway one when `None`.
    pub state: Option<String>,
    /// Identifies the app to portals and the compositor.
    pub app_id: String,
    /// The compositor's socket, when Wayland is allowed and running.
    pub wayland: Option<PathBuf>,
    pub audio: bool,
    pub pipewire: bool,
    pub gpu: bool,
    pub network: Network,
    pub seccomp: Preset,
    pub landlock: bool,
    /// Device nodes and directories under /dev to share.
    pub devices: Vec<PathBuf>,
    /// The app's complete environment, before the sandbox's own variables.
    pub env: Vec<(String, String)>,
    pub x11: Option<X11>,
    pub dbus: Option<DbusRules>,
    pub binds: Vec<Bind>,
    /// Host paths to cover with something empty; missing ones are skipped.
    pub hide: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bind {
    pub path: PathBuf,
    pub ro: bool,
    /// Skip, rather than fail
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct X11 {
    pub display: String,
    pub socket: Option<PathBuf>,
    pub xauthority: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbusRules {
    pub talk: Vec<String>,
    pub own: Vec<String>,
}

impl Spec {
    pub fn build(
        profile_name: Option<&str>,
        profile: &Profile,
        command: Vec<String>,
    ) -> Result<Spec, String> {
        if command.is_empty() {
            return Err("no command to run".into());
        }
        let cwd =
            env::current_dir().map_err(|err| format!("finding the current directory: {err}"))?;
        let home = xdg::home()?;
        let perms = &profile.permissions;
        let on = |flag: Option<bool>| flag.unwrap_or(false);

        let mut binds = Vec::new();
        for (list, ro) in [
            (&profile.filesystem.bind, false),
            (&profile.filesystem.ro_bind, true),
        ] {
            for raw in list {
                let (optional, raw) = split_optional(raw);
                let path = match expand(raw, &cwd) {
                    Ok(path) => path,
                    Err(_) if optional => continue,
                    Err(err) => return Err(format!("filesystem: {err}")),
                };
                if !ro && (path == home || path == Path::new("/")) {
                    warn(&format!(
                        "sharing {} read-write; the sandbox can change all of it",
                        path.display()
                    ));
                }
                binds.push(Bind { path, ro, optional });
            }
        }

        let mut hide = Vec::new();
        for raw in &profile.filesystem.hide {
            let (optional, raw) = split_optional(raw);
            match expand(raw, &cwd) {
                Ok(path) => {
                    // worth knowing: the app may have moved what was here
                    if !optional && path.symlink_metadata().is_err() {
                        warn(&format!(
                            "nothing to hide at {}: it does not exist ('?{raw}' if that is expected)",
                            path.display()
                        ));
                    }
                    hide.push(path);
                }
                Err(_) if optional => {}
                Err(err) => return Err(format!("filesystem.hide: {err}")),
            }
        }

        let seccomp = perms.seccomp.unwrap_or(Preset::Default);
        let landlock = match perms.landlock {
            Some(true) if seccomp == Preset::Nested => {
                warn(
                    "Landlock can't be combined with nested sandboxes (seccomp = \"nested\"); Landlock disabled",
                );
                false
            }
            Some(on) => on,
            None => seccomp != Preset::Nested,
        };
        let wayland = if on(perms.wayland) {
            wayland_socket(on(perms.x11))
        } else {
            None
        };

        Ok(Spec {
            profile: profile_name.map(str::to_owned),
            command,
            state: profile.state.clone().filter(|s| !s.is_empty()),
            app_id: app_id(profile_name),
            wayland,
            audio: on(perms.audio),
            pipewire: on(perms.audio) && on(perms.pipewire),
            gpu: on(perms.gpu),
            network: perms.network.unwrap_or(Network::None),
            seccomp,
            landlock,
            devices: devices(profile, &cwd)?,
            env: environment(profile, env::vars_os()),
            x11: if on(perms.x11) { x11(&home) } else { None },
            dbus: on(perms.dbus).then(|| DbusRules {
                talk: profile.dbus.talk.clone(),
                own: profile.dbus.own.clone(),
            }),
            binds,
            hide,
        })
    }

    pub fn save(&self, rundir: &Path) -> Result<(), String> {
        let text = toml::to_string(self).map_err(|err| format!("encoding sandbox spec: {err}"))?;
        let path = rundir.join(SPEC_FILE);
        fs::write(&path, text).map_err(|err| format!("writing {}: {err}", path.display()))
    }

    pub fn load(rundir: &Path) -> Result<Spec, String> {
        let path = rundir.join(SPEC_FILE);
        let text = fs::read_to_string(&path)
            .map_err(|err| format!("reading {}: {err}", path.display()))?;
        toml::from_str(&text).map_err(|err| format!("decoding {}: {err}", path.display()))
    }
}

/// The app ID portals and the compositor know the sandbox by, from the
/// profile name: `io.github.danielhejduk.tupper.firefox`.
pub fn app_id(profile: Option<&str>) -> String {
    let name = profile.unwrap_or("default");
    let name = name
        .strip_prefix(crate::profile::BUILTIN_PREFIX)
        .unwrap_or(name);
    // app IDs allow letters, digits and '_' in each dot-separated element,
    // which mustn't start with a digit
    let mut element: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if !element.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        element.insert(0, '_');
    }
    format!("io.github.danielhejduk.tupper.{element}")
}

/// Where the compositor's socket is, if there is one.
pub fn wayland_socket_path() -> Option<PathBuf> {
    let display = env::var("WAYLAND_DISPLAY").unwrap_or_default();
    let display = if display.is_empty() {
        "wayland-0".to_owned()
    } else {
        display
    };
    let socket = if display.starts_with('/') {
        Some(PathBuf::from(display))
    } else {
        env::var_os("XDG_RUNTIME_DIR")
            .filter(|d| !d.is_empty())
            .map(|d| PathBuf::from(d).join(display))
    };
    socket.filter(|s| s.exists())
}

/// Finds the compositor's socket. Warns when it is missing on a desktop,
/// which on an X11 session is the usual reason graphical apps fail.
fn wayland_socket(x11: bool) -> Option<PathBuf> {
    let socket = wayland_socket_path();
    let x11_session = env::var("XDG_SESSION_TYPE").is_ok_and(|t| t == "x11")
        || env::var_os("DISPLAY").is_some_and(|d| !d.is_empty());
    if socket.is_none() && x11_session && !x11 {
        warn("no Wayland socket found; on an X11 session, graphical apps need --x11");
    }
    socket
}

pub fn split_optional(raw: &str) -> (bool, &str) {
    match raw.strip_prefix('?') {
        Some(rest) => (true, rest),
        None => (false, raw),
    }
}

pub fn expand(raw: &str, cwd: &Path) -> Result<PathBuf, String> {
    let mut out = String::new();
    let mut rest = raw;
    if rest == "~" || rest.starts_with("~/") {
        out.push_str(&xdg::home()?.to_string_lossy());
        rest = &rest[1..];
    }
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .ok_or_else(|| format!("'{raw}': missing '}}'"))?;
        let value = lookup(&after[..end], cwd).map_err(|err| format!("'{raw}': {err}"))?;
        out.push_str(&value.to_string_lossy());
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    let path = PathBuf::from(out);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(format!("'{raw}' is not an absolute path"))
    }
}

fn lookup(name: &str, cwd: &Path) -> Result<PathBuf, String> {
    let user_dir = name
        .strip_prefix("XDG_")
        .and_then(|n| n.strip_suffix("_DIR"))
        .filter(|kind| xdg::USER_DIRS.iter().any(|(k, _)| k == kind));
    if let Some(kind) = user_dir {
        return xdg::user_dir(kind)?
            .ok_or_else(|| format!("{name} is turned off (it points at your home directory)"));
    }
    match name {
        "CWD" => Ok(cwd.to_path_buf()),
        "HOME" => xdg::home(),
        "XDG_CONFIG_HOME" => xdg::config_home(),
        "XDG_DATA_HOME" => xdg::data_home(),
        "XDG_CACHE_HOME" => xdg::cache_home(),
        "XDG_STATE_HOME" => xdg::state_home(),
        _ => env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| format!("${{{name}}} is not set")),
    }
}

fn pattern_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    }
}

fn environment(
    profile: &Profile,
    host: impl Iterator<Item = (OsString, OsString)>,
) -> Vec<(String, String)> {
    let mut env = BTreeMap::new();
    for (name, value) in host {
        let (Ok(name), Ok(value)) = (name.into_string(), value.into_string()) else {
            continue;
        };
        if profile.env.pass.iter().any(|p| pattern_matches(p, &name)) {
            env.insert(name, value);
        }
    }
    env.extend(profile.env.set.clone());
    env.into_iter().collect()
}

fn numbered_devices(prefixes: &[&str]) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir("/dev") else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            prefixes.iter().any(|p| {
                name.strip_prefix(p)
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

fn devices(profile: &Profile, cwd: &Path) -> Result<Vec<PathBuf>, String> {
    let d = &profile.devices;
    let on = |flag: Option<bool>| flag.unwrap_or(false);
    let mut out = Vec::new();
    if on(d.webcam) {
        out.extend(numbered_devices(&["video", "media"]));
    }
    if on(d.hidraw) {
        out.extend(numbered_devices(&["hidraw"]));
    }
    for (flag, dir) in [(d.input, "/dev/input"), (d.usb, "/dev/bus/usb")] {
        if on(flag) && Path::new(dir).exists() {
            out.push(PathBuf::from(dir));
        }
    }
    for raw in &d.paths {
        let (optional, raw) = split_optional(raw);
        let path = match expand(raw, cwd) {
            Ok(path) if path.exists() => path,
            _ if optional => continue,
            Ok(path) => return Err(format!("device {} does not exist", path.display())),
            Err(err) => return Err(format!("devices: {err}")),
        };
        if !path.starts_with("/dev") || path.components().any(|c| c.as_os_str() == "..") {
            return Err(format!("device {} is not under /dev", path.display()));
        }
        out.push(path);
    }
    out.dedup();
    Ok(out)
}

fn x11(home: &Path) -> Option<X11> {
    let Some(display) = env::var("DISPLAY").ok().filter(|d| !d.is_empty()) else {
        warn("X11 requested but DISPLAY is not set; X11 disabled");
        return None;
    };
    let socket = local_display(&display)
        .map(|n| PathBuf::from(format!("/tmp/.X11-unix/X{n}")))
        .filter(|s| s.exists());
    let xauthority = env::var_os("XAUTHORITY")
        .filter(|a| !a.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".Xauthority"));
    Some(X11 {
        display,
        socket,
        xauthority: Some(xauthority).filter(|a| a.is_file()),
    })
}

fn local_display(display: &str) -> Option<u32> {
    let (host, rest) = display.rsplit_once(':')?;
    if !host.is_empty() && host != "unix" {
        return None;
    }
    rest.split('.').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn expansion() {
        let cwd = Path::new("/work/dir");
        let home = xdg::home().unwrap();
        assert_eq!(expand("~", cwd).unwrap(), home);
        assert_eq!(expand("~/a/b", cwd).unwrap(), home.join("a/b"));
        assert_eq!(expand("${CWD}", cwd).unwrap(), PathBuf::from("/work/dir"));
        assert_eq!(
            expand("${CWD}/x", cwd).unwrap(),
            PathBuf::from("/work/dir/x")
        );
        assert_eq!(expand("/plain", cwd).unwrap(), PathBuf::from("/plain"));
        assert!(expand("relative", cwd).is_err());
        assert!(expand("~user/x", cwd).is_err());
        assert!(expand("${CWD", cwd).is_err());
        assert!(expand("${TUPPER_SURELY_UNSET_VARIABLE}/x", cwd).is_err());
    }

    #[test]
    fn env_allowlist() {
        let mut profile = Profile::default();
        profile.env.pass = vec!["PATH".into(), "LC_*".into()];
        profile.env.set.insert("FOO".into(), "bar".into());
        profile.env.set.insert("PATH".into(), "/override".into());
        let host = [
            ("PATH", "/usr/bin"),
            ("LC_ALL", "C"),
            ("LCX", "no"),
            ("SECRET_TOKEN", "hunter2"),
            ("SSH_AUTH_SOCK", "/run/ssh"),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let env = environment(&profile, host);
        assert_eq!(
            env,
            vec![
                ("FOO".into(), "bar".into()),
                ("LC_ALL".into(), "C".into()),
                ("PATH".into(), "/override".into()),
            ]
        );
    }

    #[test]
    fn displays() {
        assert_eq!(local_display(":0"), Some(0));
        assert_eq!(local_display(":1.0"), Some(1));
        assert_eq!(local_display("unix:2"), Some(2));
        assert_eq!(local_display("localhost:10.0"), None);
        assert_eq!(local_display("garbage"), None);
    }

    #[test]
    fn app_ids() {
        assert_eq!(app_id(None), "io.github.danielhejduk.tupper.default");
        assert_eq!(
            app_id(Some("builtin:firefox")),
            "io.github.danielhejduk.tupper.firefox"
        );
        assert_eq!(
            app_id(Some("my-app.v2")),
            "io.github.danielhejduk.tupper.my_app_v2"
        );
        assert_eq!(app_id(Some("2048")), "io.github.danielhejduk.tupper._2048");
    }

    #[test]
    fn landlock_and_nesting() {
        let mut profile = Profile::default();
        profile.permissions.seccomp = Some(Preset::Nested);
        let spec = Spec::build(None, &profile, vec!["x".into()]).unwrap();
        assert!(!spec.landlock);
        profile.permissions.seccomp = Some(Preset::Default);
        profile.permissions.landlock = Some(false);
        assert!(
            !Spec::build(None, &profile, vec!["x".into()])
                .unwrap()
                .landlock
        );
    }

    #[test]
    fn spec_round_trips() {
        let mut profile = Profile::default();
        profile.permissions.wayland = Some(true);
        profile.permissions.dbus = Some(true);
        profile.permissions.seccomp = Some(Preset::Strict);
        profile.dbus.talk = vec!["org.freedesktop.portal.*".into()];
        profile.filesystem.ro_bind = vec!["?/nonexistent".into(), "/usr".into()];
        profile.devices.paths = vec!["?/dev/surely-not-a-device".into()];
        profile.filesystem.hide = vec!["/srv".into(), "?${TUPPER_SURELY_UNSET}".into()];
        profile
            .env
            .set
            .insert("A".into(), "line\nbreak \"quoted\"".into());
        let spec = Spec::build(Some("x"), &profile, vec!["app".into(), "--flag".into()]).unwrap();
        assert!(!spec.audio && !spec.pipewire && spec.network == Network::None);
        assert!(spec.landlock);
        assert_eq!(spec.hide, [PathBuf::from("/srv")]);
        assert_eq!(spec.app_id, "io.github.danielhejduk.tupper.x");
        assert_eq!(spec.seccomp, Preset::Strict);
        assert_eq!(spec.binds.len(), 2);
        assert!(spec.binds[0].optional && spec.binds[0].ro);
        assert!(spec.devices.is_empty());

        let dir = env::temp_dir().join(format!("tupper-spec-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        spec.save(&dir).unwrap();
        assert_eq!(Spec::load(&dir).unwrap(), spec);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn devices_must_live_in_dev() {
        let mut profile = Profile::default();
        profile.devices.paths = vec!["/etc/passwd".into()];
        assert!(
            devices(&profile, Path::new("/"))
                .unwrap_err()
                .contains("not under /dev")
        );
        profile.devices.paths = vec!["/dev/../etc/passwd".into()];
        assert!(devices(&profile, Path::new("/")).is_err());
        profile.devices.paths = vec!["/dev/null".into()];
        assert_eq!(
            devices(&profile, Path::new("/")).unwrap(),
            vec![PathBuf::from("/dev/null")]
        );
    }
}
