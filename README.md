# Tupper
Tupper runs app in a sandbox on Linux. It needs no root and no daemon.

The app sees your system read-only and gets its own private home directory. It only gets what you allow it. Audio, GPU, network, folders you share and so on.

## Usage
```
tupper firefox                  # run any command in a sandbox
tupper run firefox              # run an app using its profile
tupper -p offline ./some-tool   # run a command with a profile applied
tupper --no-network --bind ~/Data some-app
tupper --help                   # Get all commands
```

## Profiles
A profile is a small TOML file that says what an app is allowed to do. Tupper ships with profiles for Firefox, Chromium, Brave and Steam, plus a few templates to build on.

## Good to know

- Tupper blocks risky system calls by default, on x86_64 only. The filter
  kills 32-bit programs, so the game profiles turn it off.
- Only the environment variables a profile lists get into the sandbox.
- X11 (`--x11`) lets apps watch each other's keyboard and screen. Use
  Wayland when you can.
