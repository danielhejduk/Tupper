# Tupper

Tupper runs apps in a sandbox on Linux. It needs no root and no daemon.

The app sees your system read-only and gets its own private home directory.
It gets only what you allow it: audio, the GPU, the network, folders you
share, and so on.

## Install

Tupper needs Linux with unprivileged user namespaces, and Rust 1.88 or newer
to build:

```
cargo install --git https://github.com/danielhejduk/Tupper
```

Or take the x86_64 binary from the
[releases](https://github.com/danielhejduk/Tupper/releases): unpack the
archive and put `tupper` somewhere on your `PATH`.

Optional helpers, found on `PATH` when needed:

- `xdg-dbus-proxy` filters the session D-Bus. Without it, sandboxes get no
  D-Bus.
- `pasta`, from the `passt` package, provides `network = "pasta"`.

On Ubuntu 23.10 and newer, AppArmor stops unprivileged programs from creating
user namespaces. Either allow it for everyone with
`sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`, or write an
AppArmor profile for the tupper binary that grants `userns`.

Shell completions and a man page:

```
tupper completions bash > ~/.local/share/bash-completion/completions/tupper
tupper completions zsh > ~/.local/share/zsh/site-functions/_tupper
tupper completions fish > ~/.config/fish/completions/tupper.fish
tupper man > ~/.local/share/man/man1/tupper.1
```

## Usage

```
tupper firefox                      # run any command in a sandbox
tupper run firefox                  # run an app using its profile
tupper -p cli --no-network ./tool   # a tool from the current directory, offline
tupper --network=pasta some-app     # internet, but not the host's localhost
tupper --no-network --bind ~/Data some-app
tupper ps                           # list running sandboxes
tupper enter PID                    # open a shell inside one
tupper check                        # which protections work on this system
tupper --help                       # all commands and options
```

The current directory is shared only by profiles that ask for it (`cli`
does). Without it, a command such as `./tool` doesn't exist inside the
sandbox, and relative paths don't find your files. Use `--bind .` or
`--ro-bind .` to share it.

Command-line options override the profile. Most permissions come in pairs,
such as `--audio` and `--no-audio`.

Some protections depend on the kernel, the compositor or the optional
helpers. A sandbox started without one of them runs with less protection
rather than not at all, and `tupper check` shows which ones you have.

## Profiles

A profile is a small TOML file that says what an app may do. Tupper ships
profiles for Firefox, Chromium, Brave and Steam, plus a few templates to
build on:

| Profile   | What it is |
|-----------|------------|
| `default` | Inherited by every profile |
| `gui`     | Your fonts and themes, read-only |
| `cli`     | Command-line tools: the current directory, no desktop access, strict filter |
| `offline` | No network |
| `browser` | Network, downloads folder, nested sandboxes |
| `games`   | Controllers, GPU, nested sandboxes for Steam and Proton |

`tupper profiles` lists them, and `tupper show NAME` prints a profile with
everything it inherits.

### Where profiles live

Tupper looks for `NAME.toml` in these places, first match wins:

1. `$XDG_CONFIG_HOME/tupper/profiles/` (usually `~/.config/tupper/profiles/`)
2. `/etc/tupper/profiles/`
3. The built-in profiles. `builtin:NAME` always means the built-in one.

### Inheritance

A profile extends `default` unless it says `extends = "other"`. A profile
that extends its own name builds on the one it shadows, so this
`~/.config/tupper/profiles/firefox.toml` changes the built-in Firefox
profile without copying it:

```toml
extends = "firefox"

[filesystem]
bind = ["!?${XDG_DOWNLOAD_DIR}", "~/Firefox-downloads"]
```

When profiles are layered:

- Single values (`command`, `state`, permissions) come from the most specific
  profile that sets them.
- Lists are combined. An entry starting with `!` removes a matching entry
  inherited from below.
- `env.set` tables are merged key by key.
- `abstract = true` marks a template that can be applied with `-p` but not run
  by itself.

### Reference

```toml
description = "Shown by `tupper profiles`"
extends = "gui"                 # default: "default"
abstract = false
command = ["app", "--flag"]     # what `tupper run` starts
state = "app"                   # keep the home in ~/.local/share/tupper/app/home;
                                # unset or "" for a throwaway home

[permissions]
wayland = true      # a restricted Wayland socket, see below
x11 = false         # X11 lets apps watch each other's keyboard and screen
audio = true        # PulseAudio: speakers and microphone
pipewire = false    # with audio, PipeWire too, which also reaches cameras
                    # and screen capture streams
gpu = true          # /dev/dri and NVIDIA devices
network = true      # true or "host", false or "none", or "pasta"
dbus = true         # the session bus, filtered by [dbus]
seccomp = "default" # "off", "default", "strict" or "nested"
landlock = true     # default: on, except with seccomp = "nested"

[devices]
webcam = false      # /dev/video*, /dev/media*
input = false       # /dev/input: game controllers
hidraw = false      # /dev/hidraw*: controllers, security keys
usb = false         # /dev/bus/usb
paths = ["?/dev/uinput"]

[dbus]
talk = ["org.freedesktop.Notifications"]  # names the app may call
own = ["org.mpris.MediaPlayer2.*"]        # names the app may take

[filesystem]
bind = ["~/Projects"]          # read-write
ro_bind = ["~/.config/app"]    # read-only
hide = ["/srv", "?/mnt/data"]  # replaced with an empty directory or file

[env]
pass = ["LANG", "LC_*"]        # host variables let through; '*' only at the end
set = { APP_MODE = "sandbox" }

[desktop]                      # for `tupper install-desktop`
source = ["app.desktop"]       # the app's own menu entry, to copy
name = "App"
comment = "Does things"
icon = "app"
```

Paths in `filesystem` and `devices` take these prefixes and variables:

- `?PATH` skips a path that doesn't exist instead of failing.
- `!PATH` removes an inherited entry.
- `~` is your home directory.
- `${CWD}` is the current directory, and `${HOME}` your home.
- `${XDG_CONFIG_HOME}`, `${XDG_DATA_HOME}`, `${XDG_CACHE_HOME}` and
  `${XDG_STATE_HOME}` have their usual defaults.
- `${XDG_DOWNLOAD_DIR}` and the other user directories (`DESKTOP`,
  `DOCUMENTS`, `MUSIC`, `PICTURES`, `VIDEOS`, `TEMPLATES`, `PUBLICSHARE`) come
  from `user-dirs.dirs`. They are an error if the directory is your home
  itself, so write `?${XDG_DOWNLOAD_DIR}` to skip it instead.
- Any other `${VAR}` is taken from the environment.

Only the environment variables a profile lists get into the sandbox.

## What the sandbox allows

**Files.** The app sees the host's filesystem read-only, except `/home`,
`/tmp`, `/var/tmp`, `/run`, `/mnt` and `/media`. Those are empty, private
and in memory. Its home directory is private too, and kept across runs only
with `state` or `--name`. `filesystem.hide` or `--hide` covers more paths,
such as extra drives or `/srv`. With Landlock, the kernel enforces the
read-only rule a second time.

Shared and hidden paths can sit inside each other, and the inner one wins:
`--bind ~/Projects --hide ~/Projects/.env` shares the folder without the
file. A path that is both shared and hidden stays hidden. A shared path
that is a symlink, such as a `~/Downloads` pointing at another drive, is
there under both names.

Files that whatever started tupper left open are closed for the app, apart
from standard input, output and error.

**Wayland.** Where the compositor supports `wp_security_context_v1` (Sway
and other wlroots-based ones, Hyprland, KDE), the app gets a socket marked as
sandboxed. Those compositors withhold privileged protocols from it, such as
screen capture, clipboard managers and virtual keyboards. Elsewhere the app
gets the compositor's ordinary socket.

**X11.** The X server lets any client read other windows' contents and
keystrokes. `x11 = true` gives that ability to the app. Use Wayland when you
can.

**Audio.** `audio` shares PulseAudio's socket, which covers playback *and
recording*: an app with audio can use your microphone. `pipewire` also
shares PipeWire's socket, which reaches cameras and screen capture streams
as well. Apps using the camera or screen sharing through portals don't need
it.

**Network.**

- `network = true` (or `"host"`) shares the host's network, including
  everything listening on its localhost and its abstract Unix sockets. That
  means databases and development servers, some D-Bus and input method
  setups, and the X server's abstract socket, even with `x11 = false`.
  Landlock keeps the app away from abstract sockets where the kernel
  supports it (6.12 and newer), but not from localhost.
- `network = "pasta"` gives the sandbox a network of its own, connected to
  the internet through [pasta](https://passt.top). The host's localhost, its
  own addresses and its abstract sockets stay out of reach.
- `network = false` leaves only a private loopback interface.

**D-Bus.** The app talks to the session bus through `xdg-dbus-proxy`, which
lets through only the names in `[dbus]`. The proxy runs with a
`/.flatpak-info`, so portals treat the app as a sandboxed app named
`io.github.danielhejduk.tupper.PROFILE`. They ask before handing out the
camera, the screen or your location, and files picked in the file chooser
arrive through the document portal. Tupper also creates a matching instance
under `$XDG_RUNTIME_DIR/.flatpak/` for as long as the sandbox runs, which the
portals need. The system bus isn't shared.

**System calls.** A seccomp filter blocks kernel interfaces apps don't need:

- `default` blocks loading kernel modules, keyrings, BPF, `perf`, io_uring,
  user namespaces and mounting, and pushing input into the terminal
  (TIOCSTI).
- `strict` also blocks debugging other processes, socket families other than
  Unix, IP and netlink, and 32-bit programs. It's meant for command-line
  tools.
- `nested` is `default` without the namespace and mount rules, for browsers
  and Steam, which build sandboxes of their own. Landlock is off with it,
  because it would stop those sandboxes from mounting.
- `off` turns the filter off. When started from a terminal, the app then
  runs in a session of its own, so it can't push input into the terminal.
  This is skipped if the kernel already forbids that
  (`dev.tty.legacy_tiocsti = 0`). In its own session, the app also has no
  job control.

The filter answers system calls newer than it knows with ENOSYS. On x86_64
it covers 64-bit and 32-bit programs and rejects the x32 ABI. On 64-bit ARM
it covers 64-bit programs, and 32-bit ones can't run in a sandbox. On other
architectures, tupper runs without a filter and warns.

**Signals.** Closing the terminal or `kill` passes the signal to the app, so
it can shut down cleanly before tupper cleans up.

## Threat model

Tupper is meant to contain an app you run but don't fully trust: a browser
that might be exploited, a game, or a tool from the internet. It assumes the
kernel is trustworthy. Inside the sandbox, the app can't read your files,
change the system, or reach the rest of your session beyond what its
profile allows.

What it doesn't protect against:

- **Kernel bugs.** Unprivileged user namespaces expose kernel code to the
  app. The seccomp filter and Landlock reduce that exposure but don't remove
  it.
- **What you share.** A read-write bind, the host network, X11, PipeWire or
  a broad `[dbus]` list is as dangerous as the thing it reaches. So are
  devices: with `/dev/uinput`, which the `games` profile shares for Steam
  Input, an app can type and click in your session.
- **Hiding inside a read-write share.** The app can't open what is hidden,
  but it can move the folders around it, so that on the next run the path
  that is hidden is no longer the one holding your file. Tupper warns when
  a path to hide is missing, but keep secrets out of folders you share
  read-write.
- **Reading system files.** Everything outside the private directories is
  readable unless hidden, including `/etc` and other users' world-readable
  files.
- **Using up resources.** There are no limits on CPU, memory or disk.
- **A malicious profile.** A profile can allow anything, so treat profiles
  like code.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
