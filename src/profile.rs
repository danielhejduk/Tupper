use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::seccomp::Preset;
use crate::xdg;

pub const SYSTEM_DIR: &str = "/etc/tupper/profiles";
pub const BUILTIN_PREFIX: &str = "builtin:";

macro_rules! builtins {
    ($($name:literal),* $(,)?) => {
        const BUILTINS: &[(&str, &str)] = &[
            $(($name, include_str!(concat!("../profiles/", $name, ".toml")))),*
        ];
    };
}

builtins![
    "default", "gui", "cli", "offline", "browser", "firefox", "chromium", "brave", "games",
    "steam",
];

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing)]
    pub extends: Option<String>,
    /// A template to build other profiles on; it can't be run by itself.
    #[serde(rename = "abstract", default, skip_serializing_if = "is_default")]
    pub is_abstract: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// Name of the persistent home. Empty means a throwaway home.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub permissions: Permissions,
    #[serde(default, skip_serializing_if = "is_default")]
    pub devices: Devices,
    #[serde(default, skip_serializing_if = "is_default")]
    pub dbus: Dbus,
    #[serde(default, skip_serializing_if = "is_default")]
    pub filesystem: Filesystem,
    #[serde(default, skip_serializing_if = "is_default")]
    pub env: Env,
    #[serde(default, skip_serializing_if = "is_default")]
    pub desktop: Desktop,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wayland: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x11: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu: Option<bool>,
    /// Share the PipeWire socket as well as PulseAudio's
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pipewire: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dbus: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seccomp: Option<Preset>,
    /// Restrict writes with Landlock as well as with mounts
    #[serde(skip_serializing_if = "Option::is_none")]
    pub landlock: Option<bool>,
}

/// How the app reaches the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// No network, only a private loopback interface.
    None,
    /// The host's network, including services on its localhost.
    Host,
    /// Its own network namespace connected through pasta: the internet,
    /// but not the host's localhost or abstract sockets.
    Pasta,
}

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bool(bool),
            Name(String),
        }
        match Raw::deserialize(d)? {
            Raw::Bool(true) => Ok(Network::Host),
            Raw::Bool(false) => Ok(Network::None),
            Raw::Name(name) => match name.as_str() {
                "none" => Ok(Network::None),
                "host" => Ok(Network::Host),
                "pasta" => Ok(Network::Pasta),
                _ => Err(serde::de::Error::custom(format!(
                    "unknown network '{name}': use true, false, \"none\", \"host\" or \"pasta\""
                ))),
            },
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Devices {
    /// /dev/video* and /dev/media*
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webcam: Option<bool>,
    /// /dev/input: game controllers, joysticks
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<bool>,
    /// /dev/hidraw*: raw HID, for controllers and security keys
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidraw: Option<bool>,
    /// /dev/bus/usb
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usb: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dbus {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub talk: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filesystem {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bind: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ro_bind: Vec<String>,
    /// Host paths to replace with something empty
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hide: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Env {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desktop {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source: Vec<String>,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn merge_list(mut base: Vec<String>, over: Vec<String>) -> Vec<String> {
    let bare = |s: &str| s.trim_start_matches('?').to_owned();
    for item in over {
        if let Some(removed) = item.strip_prefix('!') {
            let removed = bare(removed);
            base.retain(|x| bare(x) != removed);
        } else if !base.contains(&item) {
            base.push(item);
        }
    }
    base
}

impl Profile {
    /// Layers `over` on top of `self`.
    pub fn merge(self, over: Profile) -> Profile {
        let (b, o) = (self, over);
        Profile {
            description: o.description.or(b.description),
            extends: None,
            is_abstract: o.is_abstract,
            command: o.command.or(b.command),
            state: o.state.or(b.state),
            permissions: Permissions {
                wayland: o.permissions.wayland.or(b.permissions.wayland),
                x11: o.permissions.x11.or(b.permissions.x11),
                audio: o.permissions.audio.or(b.permissions.audio),
                gpu: o.permissions.gpu.or(b.permissions.gpu),
                pipewire: o.permissions.pipewire.or(b.permissions.pipewire),
                network: o.permissions.network.or(b.permissions.network),
                dbus: o.permissions.dbus.or(b.permissions.dbus),
                seccomp: o.permissions.seccomp.or(b.permissions.seccomp),
                landlock: o.permissions.landlock.or(b.permissions.landlock),
            },
            devices: Devices {
                webcam: o.devices.webcam.or(b.devices.webcam),
                input: o.devices.input.or(b.devices.input),
                hidraw: o.devices.hidraw.or(b.devices.hidraw),
                usb: o.devices.usb.or(b.devices.usb),
                paths: merge_list(b.devices.paths, o.devices.paths),
            },
            dbus: Dbus {
                talk: merge_list(b.dbus.talk, o.dbus.talk),
                own: merge_list(b.dbus.own, o.dbus.own),
            },
            filesystem: Filesystem {
                bind: merge_list(b.filesystem.bind, o.filesystem.bind),
                ro_bind: merge_list(b.filesystem.ro_bind, o.filesystem.ro_bind),
                hide: merge_list(b.filesystem.hide, o.filesystem.hide),
            },
            env: Env {
                pass: merge_list(b.env.pass, o.env.pass),
                set: b.env.set.into_iter().chain(o.env.set).collect(),
            },
            desktop: Desktop {
                name: o.desktop.name.or(b.desktop.name),
                comment: o.desktop.comment.or(b.desktop.comment),
                icon: o.desktop.icon.or(b.desktop.icon),
                source: merge_list(b.desktop.source, o.desktop.source),
            },
        }
    }
    pub fn parse(text: &str, origin: &str) -> Result<Profile, String> {
        let profile: Profile = toml::from_str(text).map_err(|err| format!("{origin}: {err}"))?;
        if profile.command.as_ref().is_some_and(Vec::is_empty) {
            return Err(format!("{origin}: command must not be empty"));
        }
        if let Some(state) = profile.state.as_deref().filter(|s| !s.is_empty()) {
            validate_name(state).map_err(|err| format!("{origin}: state: {err}"))?;
        }
        for name in profile.env.set.keys() {
            validate_env_name(name).map_err(|err| format!("{origin}: env.set: {err}"))?;
        }
        Ok(profile)
    }

    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|err| format!("printing profile: {err}"))
    }
}

pub fn validate_name(s: &str) -> Result<(), String> {
    let valid = !s.is_empty()
        && !s.starts_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid name '{s}': use only letters, digits, '-', '_' and '.', not starting with '.'"
        ))
    }
}

pub fn validate_reference(s: &str) -> Result<(), String> {
    validate_name(s.strip_prefix(BUILTIN_PREFIX).unwrap_or(s))
}

pub fn validate_env_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(['=', '\0']) {
        Err(format!("invalid environment variable name '{name}'"))
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    User,
    System,
    Builtin,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Source::User => "user",
            Source::System => "system",
            Source::Builtin => "builtin",
        })
    }
}

struct Found {
    name: String,
    source: Source,
    origin: String,
    text: String,
}

pub struct Library {
    dirs: Vec<(Source, PathBuf)>,
}

#[derive(Debug)]
pub struct Resolved {
    pub profile: Profile,
    pub is_abstract: bool,
    pub chain: Vec<String>,
}

pub struct Entry {
    pub name: String,
    pub source: Source,
    pub summary: Result<(bool, Option<String>), String>,
}

impl Library {
    pub fn new() -> Library {
        let mut dirs = Vec::new();
        if let Ok(config) = xdg::config_home() {
            dirs.push((Source::User, config.join("tupper/profiles")));
        }
        dirs.push((Source::System, PathBuf::from(SYSTEM_DIR)));
        Library { dirs }
    }

    #[cfg(test)]
    fn with_dirs(dirs: Vec<(Source, PathBuf)>) -> Library {
        Library { dirs }
    }

    /// Finds a profile, skipping sources at or above `below`.
    fn find(&self, reference: &str, below: Option<Source>) -> Result<Found, String> {
        let (name, builtin_only) = match reference.strip_prefix(BUILTIN_PREFIX) {
            Some(name) => (name, true),
            None => (reference, false),
        };
        validate_name(name)?;
        let usable = |source: Source| below.is_none_or(|b| source > b);

        if !builtin_only {
            for (source, dir) in &self.dirs {
                if !usable(*source) {
                    continue;
                }
                let path = dir.join(format!("{name}.toml"));
                match fs::read_to_string(&path) {
                    Ok(text) => {
                        return Ok(Found {
                            name: name.to_owned(),
                            source: *source,
                            origin: path.display().to_string(),
                            text,
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(format!("reading {}: {err}", path.display())),
                }
            }
        }
        if usable(Source::Builtin)
            && let Some((_, text)) = BUILTINS.iter().find(|(n, _)| *n == name)
        {
            return Ok(Found {
                name: name.to_owned(),
                source: Source::Builtin,
                origin: format!("{BUILTIN_PREFIX}{name}"),
                text: (*text).to_owned(),
            });
        }
        Err(match below {
            Some(_) => format!("no profile named '{name}' below the {name} that extends it"),
            None => format!("no profile named '{name}' (see `tupper profiles`)"),
        })
    }

    pub fn resolve(&self, reference: &str) -> Result<Resolved, String> {
        self.resolve_from(reference, None, &mut Vec::new())
    }

    fn resolve_from(
        &self,
        reference: &str,
        below: Option<Source>,
        stack: &mut Vec<(String, Source)>,
    ) -> Result<Resolved, String> {
        let found = self.find(reference, below)?;
        let key = (found.name.clone(), found.source);
        if stack.contains(&key) {
            let mut cycle: Vec<String> = stack.iter().map(|(n, _)| n.clone()).collect();
            cycle.push(found.name);
            return Err(format!(
                "profiles extend each other in a loop: {}",
                cycle.join(" -> ")
            ));
        }
        let own = Profile::parse(&found.text, &found.origin)?;

        stack.push(key);
        let base = match own.extends.as_deref() {
            // a profile extending its own name means the one it shadows
            Some(parent) if parent == found.name => {
                Some(self.resolve_from(parent, Some(found.source), stack)?)
            }
            Some(parent) => Some(self.resolve_from(parent, None, stack)?),
            None if found.name == "default" => None,
            None => Some(self.resolve_from("default", None, stack)?),
        };
        stack.pop();

        let label = format!("{} ({})", found.name, found.origin);
        let is_abstract = own.is_abstract;
        Ok(match base {
            Some(base) => {
                let mut chain = base.chain;
                chain.insert(0, label);
                Resolved {
                    profile: base.profile.merge(own),
                    is_abstract,
                    chain,
                }
            }
            None => Resolved {
                profile: Profile::default().merge(own),
                is_abstract,
                chain: vec![label],
            },
        })
    }

    /// All profiles by name, each from the source that wins the lookup.
    pub fn list(&self) -> Vec<Entry> {
        let mut found: BTreeMap<String, Source> = BTreeMap::new();
        for (name, _) in BUILTINS {
            found.insert((*name).to_owned(), Source::Builtin);
        }
        for (source, dir) in self.dirs.iter().rev() {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.extension().is_none_or(|e| e != "toml") {
                    continue;
                }
                let Some(name) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if validate_name(name).is_ok() {
                    found.insert(name.to_owned(), *source);
                }
            }
        }
        found
            .into_iter()
            .map(|(name, source)| {
                let summary = self
                    .find(&name, None)
                    .and_then(|f| Profile::parse(&f.text, &f.origin))
                    .map(|p| (p.is_abstract, p.description));
                Entry {
                    name,
                    source,
                    summary,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_dir() -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tupper-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn library(user: &[(&str, &str)], system: &[(&str, &str)]) -> Library {
        let root = temp_dir();
        let mut dirs = Vec::new();
        for (source, files, sub) in [
            (Source::User, user, "user"),
            (Source::System, system, "sys"),
        ] {
            let dir = root.join(sub);
            fs::create_dir_all(&dir).unwrap();
            for (name, text) in files {
                fs::write(dir.join(format!("{name}.toml")), text).unwrap();
            }
            dirs.push((source, dir));
        }
        Library::with_dirs(dirs)
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn builtins_parse_and_resolve() {
        let lib = library(&[], &[]);
        for (name, _) in BUILTINS {
            let resolved = lib.resolve(name).unwrap_or_else(|e| panic!("{name}: {e}"));
            let p = &resolved.profile;
            assert!(p.description.is_some(), "{name} has no description");
            if resolved.is_abstract {
                assert!(p.command.is_none() || *name == "default", "{name}");
            } else {
                assert!(p.command.is_some(), "{name} has no command");
                assert!(p.state.is_some(), "{name} keeps no state");
            }
            assert!(p.permissions.seccomp.is_some(), "{name}");
            assert!(p.env.pass.contains(&"PATH".to_owned()), "{name}");
            assert_eq!(resolved.chain.last().unwrap(), "default (builtin:default)");
            // printing must work too
            let printed = p.to_toml().unwrap();
            let reparsed: Profile = toml::from_str(&printed).unwrap();
            assert_eq!(&reparsed, p, "{name}");
        }
    }

    #[test]
    fn firefox_inherits_from_browser() {
        let lib = library(&[], &[]);
        let r = lib.resolve("firefox").unwrap();
        assert!(!r.is_abstract);
        assert_eq!(r.profile.permissions.seccomp, Some(Preset::Nested));
        assert_eq!(r.profile.permissions.network, Some(Network::Host));
        assert!(
            r.profile
                .dbus
                .talk
                .contains(&"org.freedesktop.portal.*".to_owned())
        );
        assert!(
            r.profile
                .dbus
                .own
                .contains(&"org.mozilla.firefox.*".to_owned())
        );
        let names: Vec<&str> = r
            .chain
            .iter()
            .map(|c| c.split(' ').next().unwrap())
            .collect();
        assert_eq!(names, ["firefox", "browser", "gui", "default"]);
    }

    #[test]
    fn lists_append_and_remove() {
        let base = strings(&["a", "?b", "c"]);
        let merged = merge_list(base, strings(&["d", "!b", "a", "!zzz"]));
        assert_eq!(merged, strings(&["a", "c", "d"]));
        assert_eq!(merge_list(vec![], strings(&["!x", "y"])), strings(&["y"]));
    }

    #[test]
    fn scalars_override_and_maps_merge() {
        let base = Profile::parse(
            "state = \"a\"\n[permissions]\nnetwork = true\naudio = true\n\
             [env.set]\nA = \"1\"\nB = \"2\"\n",
            "base",
        )
        .unwrap();
        let over = Profile::parse(
            "[permissions]\nnetwork = false\n[env.set]\nB = \"3\"\n",
            "over",
        )
        .unwrap();
        let p = base.merge(over);
        assert_eq!(p.state.as_deref(), Some("a"));
        assert_eq!(p.permissions.network, Some(Network::None));
        assert_eq!(p.permissions.audio, Some(true));
        assert_eq!(p.env.set["A"], "1");
        assert_eq!(p.env.set["B"], "3");
    }

    #[test]
    fn user_shadows_builtin_and_extends_it() {
        let lib = library(
            &[(
                "firefox",
                "extends = \"firefox\"\n[filesystem]\nbind = [\"!?${XDG_DOWNLOAD_DIR}\", \"/srv/web\"]\n",
            )],
            &[],
        );
        let r = lib.resolve("firefox").unwrap();
        assert_eq!(r.profile.filesystem.bind, strings(&["/srv/web"]));
        assert_eq!(r.profile.command, Some(strings(&["firefox"])));
        assert!(r.chain[0].starts_with("firefox ("));
        assert_eq!(r.chain[1], "firefox (builtin:firefox)");

        // explicit builtin reference skips the user's file
        let builtin = lib.resolve("builtin:firefox").unwrap();
        assert!(
            builtin
                .profile
                .filesystem
                .bind
                .iter()
                .any(|b| b.contains("XDG_DOWNLOAD_DIR"))
        );
    }

    #[test]
    fn network_values() {
        let parse = |v: &str| {
            Profile::parse(&format!("[permissions]\nnetwork = {v}\n"), "t")
                .map(|p| p.permissions.network)
        };
        assert_eq!(parse("true"), Ok(Some(Network::Host)));
        assert_eq!(parse("false"), Ok(Some(Network::None)));
        assert_eq!(parse("\"pasta\""), Ok(Some(Network::Pasta)));
        assert_eq!(parse("\"none\""), Ok(Some(Network::None)));
        assert!(parse("\"slirp\"").is_err());
        assert!(parse("1").is_err());
    }

    #[test]
    fn system_sits_between_user_and_builtin() {
        let lib = library(
            &[("app", "extends = \"app\"\nstate = \"user\"\n")],
            &[(
                "app",
                "command = [\"app\"]\nstate = \"system\"\n[permissions]\naudio = false\n",
            )],
        );
        let r = lib.resolve("app").unwrap();
        assert_eq!(r.profile.state.as_deref(), Some("user"));
        assert_eq!(r.profile.permissions.audio, Some(false));
        assert_eq!(r.chain.len(), 3);
    }

    #[test]
    fn user_default_changes_everything() {
        let lib = library(
            &[(
                "default",
                "extends = \"default\"\n[permissions]\nnetwork = false\n",
            )],
            &[],
        );
        let r = lib.resolve("firefox").unwrap();
        assert_eq!(
            r.profile.permissions.network,
            Some(Network::Host),
            "browser turns it back on"
        );
        let r = lib.resolve("gui").unwrap();
        assert_eq!(r.profile.permissions.network, Some(Network::None));
    }

    #[test]
    fn loops_are_reported() {
        let lib = library(
            &[("a", "extends = \"b\"\n"), ("b", "extends = \"a\"\n")],
            &[],
        );
        let err = lib.resolve("a").unwrap_err();
        assert!(err.contains("a -> b -> a"), "{err}");
    }

    #[test]
    fn bad_profiles_are_rejected() {
        let lib = library(
            &[
                ("typo", "[permissions]\nnetwrok = true\n"),
                ("empty", "command = []\n"),
                ("env", "[env.set]\n\"A=B\" = \"x\"\n"),
            ],
            &[],
        );
        assert!(lib.resolve("typo").unwrap_err().contains("netwrok"));
        assert!(
            lib.resolve("empty")
                .unwrap_err()
                .contains("must not be empty")
        );
        assert!(lib.resolve("env").unwrap_err().contains("A=B"));
        assert!(lib.resolve("missing").unwrap_err().contains("no profile"));
        assert!(lib.resolve("../etc").is_err());
    }

    #[test]
    fn listing() {
        let lib = library(
            &[("mine", "description = \"Mine\"\ncommand = [\"x\"]\n")],
            &[],
        );
        let entries = lib.list();
        let mine = entries.iter().find(|e| e.name == "mine").unwrap();
        assert_eq!(mine.source, Source::User);
        assert_eq!(
            mine.summary.as_ref().unwrap(),
            &(false, Some("Mine".into()))
        );
        let browser = entries.iter().find(|e| e.name == "browser").unwrap();
        assert_eq!(browser.source, Source::Builtin);
        assert!(browser.summary.as_ref().unwrap().0);
    }
}
