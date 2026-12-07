mod check;
mod desktop;
mod host;
mod init;
mod instance;
mod landlock;
mod profile;
mod seccomp;
mod spec;
mod wayland;
mod xdg;

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::exit;

use clap::builder::Styles;
use clap::builder::styling::{AnsiColor, Effects};
use clap::{Args, CommandFactory, Parser, Subcommand};

use crate::profile::{Library, Network, Profile};
use crate::seccomp::Preset;
use crate::spec::Spec;

const STYLES: Styles = Styles::styled()
    .header(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::Cyan.on_default())
    .valid(AnsiColor::Cyan.on_default())
    .invalid(AnsiColor::Yellow.on_default())
    .error(AnsiColor::Red.on_default().effects(Effects::BOLD));

const EXAMPLES: &str = "\
Examples:
    tupper firefox                      Run a command with the default profile
    tupper run firefox                  Run an app from its profile
    tupper -p cli --no-network ./tool   Apply a profile to a command of your choice
    tupper -n work run firefox          Keep the app's home across runs, as 'work'
    tuppoer --network=pasta some-app    Internet, but not the host's localhost
    tupper ps                           List running sandboxes";

const SHORT_FOOTER: &str = "\
Every permission and device flag has a --no-* form that denies it.
Use --help for details and more examples, `tupper help <COMMAND>` for a command.";

const LONG_FOOTER: &str = "\
More examples:
    tupper --bind ~/Data --ro-bind ~/Music app  Share host paths with the sandbox
    tupper --env EDITOR --env LANG=C app        Pass or set enviromnent variables
    tupper show firefox --no-gpu                Preview a profile with an override
    tupper install-desktop firefox --replace    Sandbox the app from your menu
    tupper enter 1234                           Open a shell inside a sandbox

A flag on the command line overrides what the profile says. Profiles are looked up by name in ~/.config/tupper/profiles, then the system and built-in ones; `tupper profiles` lists them. Run `tupper check` to see which protections this system supports.";

#[derive(Parser, Debug)]
#[command(
    name = "tupper",
    version,
    styles = STYLES,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    disable_help_subcommand = true,
    after_help = format!("{EXAMPLES}\n\n{SHORT_FOOTER}"),
    after_long_help = format!("{EXAMPLES}\n\n{LONG_FOOTER}"),
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Apply this profile; CMD then defaults to the profile's command
    #[arg(short, long, value_name = "PROFILE", value_parser = parse_reference)]
    profile: Option<String>,

    #[command(flatten)]
    opts: SandboxOpts,

    /// The command to run, with its arguments
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        required_unless_present = "profile",
        value_name = "CMD"
    )]
    cmd: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run an app from its profile
    Run {
        #[arg(value_parser = parse_reference)]
        profile: String,
        #[command(flatten)]
        opts: SandboxOpts,
        /// Arguments added to the profile's command
        #[arg(last = true, value_name = "ARGS")]
        args: Vec<String>,
    },
    /// List the available profiles
    Profiles,
    /// Print a profile with everything it inherits, and any overrides, applied
    Show {
        #[arg(value_parser = parse_reference)]
        profile: String,
        #[command(flatten)]
        opts: SandboxOpts,
    },
    /// Add an app menu entry that runs a profile sandboxed
    InstallDesktop {
        #[arg(value_parser = parse_reference)]
        profile: String,
        /// Take over the app's own menu entry, so that it is also used to
        /// open files and links
        #[arg(long, conflicts_with = "remove")]
        replace: bool,
        /// Remove the entry instead
        #[arg(long)]
        remove: bool,
    },
    /// Add a command that runs a profile sandboxed, such as ~/.local/bin/firefox
    Shim {
        #[arg(value_parser = parse_reference)]
        profile: String,
        /// Name of the command [default: the profile's program]
        #[arg(long = "as", value_name = "NAME")]
        name: Option<String>,
        /// Directory to put it in [default: ~/.local/bin]
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Remove the command instead
        #[arg(long)]
        remove: bool,
    },
    /// Show which protections work on this system
    Check,
    /// List the running sandboxes
    Ps,
    /// Run a command inside a running sandbox [default: a shell]
    Enter {
        /// Process ID of the sandbox, from `tupper ps`
        pid: u32,
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// List sandboxes with saved state
    List,
    /// Delete a sandbox's saved state
    RmState {
        #[arg(value_parser = parse_name)]
        name: String,
    },
    /// Print a shell completion script
    Completions { shell: clap_complete::Shell },
    /// Print the man page
    Man,
}

/// Options that override what a profile says.
#[derive(Args, Debug, Clone, Default)]
struct SandboxOpts {
    /// Keep the sandbox's home under this name, across runs
    #[arg(short, long, value_parser = parse_name)]
    name: Option<String>,

    /// Use a throwaway home, even if the profile keeps one
    #[arg(long, conflicts_with = "name")]
    ephemeral: bool,

    /// Share a host path read-write ('?PATH': only if it exists, '!PATH':
    /// undo a profile's bind)
    #[arg(long, value_name = "PATH")]
    bind: Vec<String>,

    /// Share a host path read-only
    #[arg(long, value_name = "PATH")]
    ro_bind: Vec<String>,

    /// Cover a host path with an empty directory or file
    #[arg(long, value_name = "PATH")]
    hide: Vec<String>,

    /// Share a device node or directory under /dev
    #[arg(long, value_name = "PATH")]
    device: Vec<String>,

    /// Let VAR through from the host, or set VAR=VALUE
    #[arg(long, value_name = "VAR[=VALUE]")]
    env: Vec<String>,

    /// System call filter
    #[arg(long, value_name = "PRESET")]
    seccomp: Option<Preset>,

    /// Allow Wayland
    #[arg(long, overrides_with = "no_wayland")]
    wayland: bool,
    /// Deny Wayland
    #[arg(long, overrides_with = "wayland")]
    no_wayland: bool,

    /// Allow X11 (weak isolation: X11 lets apps spy on each other)
    #[arg(long, overrides_with = "no_x11")]
    x11: bool,
    /// Deny X11
    #[arg(long, overrides_with = "x11")]
    no_x11: bool,

    /// Allow audio through PulseAudio (speakers and microphone)
    #[arg(long, overrides_with = "no_audio")]
    audio: bool,
    /// Deny audio
    #[arg(long, overrides_with = "audio")]
    no_audio: bool,

    /// With audio, also share PipeWire, which reaches cameras and screen
    /// capture streams too
    #[arg(long, overrides_with = "no_pipewire")]
    pipewire: bool,
    /// Share only PulseAudio for audio
    #[arg(long, overrides_with = "pipewire")]
    no_pipewire: bool,

    /// Allow GPU acceleration
    #[arg(long, overrides_with = "no_gpu")]
    gpu: bool,
    /// Deny GPU acceleration
    #[arg(long, overrides_with = "gpu")]
    no_gpu: bool,

    /// Allow the filtered session D-Bus
    #[arg(long, overrides_with = "no_dbus")]
    dbus: bool,
    /// Deny D-Bus
    #[arg(long, overrides_with = "dbus")]
    no_dbus: bool,

    /// Allow network access: 'host' shares the host's network, 'pasta'
    /// gives the sandbox its own, without the host's localhost
    #[arg(
        long,
        value_name = "MODE",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "host",
        overrides_with = "no_network"
    )]
    network: Option<Network>,
    /// Deny network access (loopback only)
    #[arg(long, overrides_with = "network")]
    no_network: bool,

    /// Also restrict writes with Landlock
    #[arg(long, overrides_with = "no_landlock")]
    landlock: bool,
    /// Don't use Landlock
    #[arg(long, overrides_with = "landlock")]
    no_landlock: bool,

    /// Allow webcams (/dev/video*)
    #[arg(long, overrides_with = "no_webcam")]
    webcam: bool,
    /// Deny webcams
    #[arg(long, overrides_with = "webcam")]
    no_webcam: bool,

    /// Allow input devices such as game controllers (/dev/input)
    #[arg(long, overrides_with = "no_input")]
    input: bool,
    /// Deny input devices
    #[arg(long, overrides_with = "input")]
    no_input: bool,

    /// Allow raw HID devices (/dev/hidraw*)
    #[arg(long, overrides_with = "no_hidraw")]
    hidraw: bool,
    /// Deny raw HID devices
    #[arg(long, overrides_with = "hidraw")]
    no_hidraw: bool,

    /// Allow raw USB access (/dev/bus/usb)
    #[arg(long, overrides_with = "no_usb")]
    usb: bool,
    /// Deny raw USB access
    #[arg(long, overrides_with = "usb")]
    no_usb: bool,
}

fn toggle(yes: bool, no: bool) -> Option<bool> {
    if yes {
        Some(true)
    } else if no {
        Some(false)
    } else {
        None
    }
}

/// Makes a relative path from the command line absolute, keeping the
/// `!` and `?` markers in front.
fn absolutize(raw: &str, cwd: &Path) -> String {
    let marker_len = raw.len() - raw.trim_start_matches(['!', '?']).len();
    let (marker, path) = raw.split_at(marker_len);
    if path.starts_with(['/', '~', '$']) {
        raw.to_owned()
    } else {
        format!("{marker}{}", cwd.join(path).display())
    }
}

impl SandboxOpts {
    /// The options as a profile layer, to merge on top of a profile.
    fn layer(&self) -> Result<Profile, String> {
        let cwd =
            env::current_dir().map_err(|err| format!("finding the current directory: {err}"))?;
        let paths = |list: &[String]| list.iter().map(|p| absolutize(p, &cwd)).collect();

        let mut p = Profile {
            state: if self.ephemeral {
                Some(String::new())
            } else {
                self.name.clone()
            },
            ..Profile::default()
        };

        let perms = &mut p.permissions;
        perms.wayland = toggle(self.wayland, self.no_wayland);
        perms.x11 = toggle(self.x11, self.no_x11);
        perms.audio = toggle(self.audio, self.no_audio);
        perms.gpu = toggle(self.gpu, self.no_gpu);
        perms.dbus = toggle(self.dbus, self.no_dbus);
        perms.pipewire = toggle(self.pipewire, self.no_pipewire);
        perms.network = if self.no_network {
            Some(Network::None)
        } else {
            self.network
        };
        perms.seccomp = self.seccomp;
        perms.landlock = toggle(self.landlock, self.no_landlock);

        p.devices.webcam = toggle(self.webcam, self.no_webcam);
        p.devices.input = toggle(self.input, self.no_input);
        p.devices.hidraw = toggle(self.hidraw, self.no_hidraw);
        p.devices.usb = toggle(self.usb, self.no_usb);
        p.devices.paths = paths(&self.device);

        p.filesystem.bind = paths(&self.bind);
        p.filesystem.ro_bind = paths(&self.ro_bind);
        p.filesystem.hide = paths(&self.hide);

        for var in &self.env {
            match var.split_once('=') {
                Some((name, value)) => {
                    profile::validate_env_name(name)?;
                    p.env.set.insert(name.to_owned(), value.to_owned());
                }
                None => {
                    profile::validate_env_name(var.trim_start_matches('!'))?;
                    p.env.pass.push(var.clone());
                }
            }
        }
        Ok(p)
    }
}

fn parse_name(s: &str) -> Result<String, String> {
    profile::validate_name(s).map(|()| s.to_owned())
}

fn parse_reference(s: &str) -> Result<String, String> {
    profile::validate_reference(s).map(|()| s.to_owned())
}

pub trait Context<T> {
    fn context<S: Into<String>>(self, what: impl FnOnce() -> S) -> Result<T, String>;
}

impl<T, E: std::fmt::Display> Context<T> for Result<T, E> {
    fn context<S: Into<String>>(self, what: impl FnOnce() -> S) -> Result<T, String> {
        self.map_err(|err| format!("{}: {err}", what().into()))
    }
}

/// Prints to stdout; a reader that went away (`tupper show x | head`) is
/// not an error.
pub fn print_out(text: &str) -> Result<(), String> {
    use std::io::Write;
    match std::io::stdout().lock().write_all(text.as_bytes()) {
        Err(err) if err.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(format!("writing output: {err}"))
        }
        _ => Ok(()),
    }
}

pub fn exit_code(code: Option<i32>, signal: Option<i32>) -> i32 {
    match (code, signal) {
        (Some(code), _) => code,
        (None, Some(sig)) => 128 + sig,
        _ => 1,
    }
}

fn run_profile(reference: &str, opts: &SandboxOpts, args: Vec<String>) -> Result<i32, String> {
    let resolved = Library::new().resolve(reference)?;
    if resolved.is_abstract {
        return Err(format!(
            "'{reference}' is a template; apply it to a command with `tupper -p {reference} CMD...`"
        ));
    }
    let profile = resolved.profile.merge(opts.layer()?);
    let mut command = profile
        .command
        .clone()
        .ok_or_else(|| format!("profile '{reference}' has no command"))?;
    command.extend(args);
    host::run(&Spec::build(Some(reference), &profile, command)?)
}

fn run_adhoc(reference: Option<&str>, opts: &SandboxOpts, cmd: Vec<String>) -> Result<i32, String> {
    let resolved = Library::new().resolve(reference.unwrap_or("default"))?;
    let profile = resolved.profile.merge(opts.layer()?);
    let command = if cmd.is_empty() {
        let name = reference.unwrap_or("default");
        profile
            .command
            .clone()
            .ok_or_else(|| format!("profile '{name}' has no command; give one after the options"))?
    } else {
        cmd
    };
    host::run(&Spec::build(reference, &profile, command)?)
}

fn show(reference: &str, opts: &SandboxOpts) -> Result<i32, String> {
    let resolved = Library::new().resolve(reference)?;
    let mut profile = resolved.profile.merge(opts.layer()?);
    profile.is_abstract = resolved.is_abstract;
    let header = format!("# {}\n", resolved.chain.join("\n#   extends "));
    print_out(&(header + &profile.to_toml()?))?;
    Ok(0)
}

fn list_profiles() -> Result<i32, String> {
    let entries = Library::new().list();
    let width = entries
        .iter()
        .map(|e| e.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    let mut text = format!("{:width$}  {:7}  DESCRIPTION\n", "NAME", "SOURCE");
    for entry in entries {
        let summary = match entry.summary {
            Ok((true, description)) => format!("[template] {}", description.unwrap_or_default()),
            Ok((false, description)) => description.unwrap_or_default(),
            Err(err) => format!("(broken: {err})"),
        };
        let line = format!(
            "{:width$}  {:7}  {summary}",
            entry.name,
            entry.source.to_string()
        );
        text += line.trim_end();
        text.push('\n');
    }
    print_out(&text)?;
    Ok(0)
}

fn dispatch(cli: Cli) -> Result<i32, String> {
    match cli.command {
        Some(Command::Run {
            profile,
            opts,
            args,
        }) => run_profile(&profile, &opts, args),
        Some(Command::Profiles) => list_profiles(),
        Some(Command::Show { profile, opts }) => show(&profile, &opts),
        Some(Command::InstallDesktop {
            profile,
            replace,
            remove,
        }) => desktop::install_desktop(&profile, replace, remove),
        Some(Command::Shim {
            profile,
            name,
            dir,
            remove,
        }) => desktop::shim(&profile, name.as_deref(), dir.as_deref(), remove),
        Some(Command::Check) => check::run(),
        Some(Command::Ps) => host::ps(),
        Some(Command::Enter { pid, cmd }) => host::enter(pid, cmd),
        Some(Command::List) => host::list(),
        Some(Command::RmState { name }) => host::rm_state(&name),
        Some(Command::Completions { shell }) => {
            let mut out = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "tupper", &mut out);
            print_out(&String::from_utf8_lossy(&out))?;
            Ok(0)
        }
        Some(Command::Man) => {
            let mut out = Vec::new();
            clap_mangen::Man::new(Cli::command())
                .render(&mut out)
                .map_err(|err| format!("rendering the man page: {err}"))?;
            print_out(&String::from_utf8_lossy(&out))?;
            Ok(0)
        }
        None => run_adhoc(cli.profile.as_deref(), &cli.opts, cli.cmd),
    }
}

/// The sandbox's init process: `tupper --x-init RUNDIR UID GID SYNC_FD`,
/// started by the host side once the namespaces exist.
fn init_main(mut args: impl Iterator<Item = OsString>) -> Result<i32, String> {
    let rundir = PathBuf::from(args.next().ok_or("--x-init: missing run directory")?);
    let mut id = |what: &str| -> Result<u32, String> {
        args.next()
            .and_then(|s| s.into_string().ok())
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("--x-init: missing or bad {what}"))
    };
    let (uid, gid) = (id("uid")?, id("gid")?);
    let sync = id("sync fd")? as i32;
    // SAFETY: the host passes this descriptor to us and nothing else uses it
    let sync = unsafe { std::os::fd::FromRawFd::from_raw_fd(sync) };
    let spec = Spec::load(&rundir)?;
    init::run(&spec, &rundir, uid, gid, sync)
}

fn main() {
    let mut args = env::args_os().skip(1).peekable();
    let result = if args.peek().is_some_and(|a| a == host::INIT_FLAG) {
        args.next();
        init_main(args)
    } else if args.peek().is_some_and(|a| a == host::PROXY_FLAG) {
        args.next();
        host::proxy_main(args)
    } else if args.peek().is_some_and(|a| a == check::PROBE_FLAG) {
        args.next();
        check::probe_main(args)
    } else {
        dispatch(Cli::parse())
    };

    match result {
        Ok(code) => exit(code),
        Err(err) => {
            eprintln!("tupper: {err}");
            exit(125);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("tupper").chain(args.iter().copied()))
    }

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn adhoc_commands() {
        let cli = parse(&["--no-network", "ls", "-la", "--no-audio"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.cmd, ["ls", "-la", "--no-audio"]);
        assert_eq!(
            cli.opts.layer().unwrap().permissions.network,
            Some(Network::None)
        );
        assert_eq!(cli.opts.layer().unwrap().permissions.audio, None);

        let cli = parse(&["-p", "offline", "./tool"]).unwrap();
        assert_eq!(cli.profile.as_deref(), Some("offline"));
        assert_eq!(cli.cmd, ["./tool"]);

        let cli = parse(&["-p", "builtin:firefox"]).unwrap();
        assert!(cli.cmd.is_empty());

        // a program that happens to share a subcommand's name
        let cli = parse(&["--", "run", "x"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.cmd, ["run", "x"]);

        assert!(parse(&[]).is_err());
        assert!(parse(&["-p", "../x", "ls"]).is_err());
    }

    #[test]
    fn subcommands() {
        let cli = parse(&[
            "run",
            "firefox",
            "--no-audio",
            "--",
            "--private-window",
            "%u",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Run {
                profile,
                opts,
                args,
            }) => {
                assert_eq!(profile, "firefox");
                assert!(opts.no_audio);
                assert_eq!(args, ["--private-window", "%u"]);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse(&["profiles"]).unwrap().command,
            Some(Command::Profiles)
        ));
        assert!(matches!(
            parse(&["shim", "firefox", "--as", "ff"]).unwrap().command,
            Some(Command::Shim { name: Some(_), .. })
        ));
        assert!(parse(&["install-desktop", "x", "--replace", "--remove"]).is_err());
    }

    #[test]
    fn network_modes() {
        let network = |args: &[&str]| {
            parse(args)
                .unwrap()
                .opts
                .layer()
                .unwrap()
                .permissions
                .network
        };
        assert_eq!(network(&["--network", "x"]), Some(Network::Host));
        assert_eq!(network(&["--network=pasta", "x"]), Some(Network::Pasta));
        assert_eq!(
            network(&["--network=pasta", "--no-network", "x"]),
            Some(Network::None)
        );
        assert_eq!(network(&["x"]), None);
        // the command isn't taken as the mode
        let cli = parse(&["--network", "pasta"]).unwrap();
        assert_eq!(cli.cmd, ["pasta"]);
        assert!(parse(&["--network=bogus", "x"]).is_err());
    }

    #[test]
    fn toggles_and_overrides() {
        let cli = parse(&["--no-network", "--network", "--webcam", "x"]).unwrap();
        let layer = cli.opts.layer().unwrap();
        assert_eq!(layer.permissions.network, Some(Network::Host));
        assert_eq!(layer.devices.webcam, Some(true));
        assert_eq!(layer.devices.usb, None);

        let cli = parse(&["--ephemeral", "--env", "FOO", "--env", "BAR=1=2", "x"]).unwrap();
        let layer = cli.opts.layer().unwrap();
        assert_eq!(layer.state.as_deref(), Some(""));
        assert_eq!(layer.env.pass, ["FOO"]);
        assert_eq!(layer.env.set["BAR"], "1=2");

        assert!(parse(&["--ephemeral", "--name", "a", "x"]).is_err());
        assert!(
            parse(&["--seccomp", "browser", "x"]).unwrap().opts.seccomp == Some(Preset::Nested)
        );
    }

    #[test]
    fn relative_paths() {
        let cwd = Path::new("/work");
        assert_eq!(absolutize("data", cwd), "/work/data");
        assert_eq!(absolutize("?data", cwd), "?/work/data");
        assert_eq!(absolutize("!/abs", cwd), "!/abs");
        assert_eq!(absolutize("~/x", cwd), "~/x");
        assert_eq!(
            absolutize("${XDG_DOWNLOAD_DIR}", cwd),
            "${XDG_DOWNLOAD_DIR}"
        );
    }
}
