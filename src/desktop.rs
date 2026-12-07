use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::profile::{Library, Resolved};
use crate::xdg;

/// Marks files tupper wrote, so it only ever replaces or removes its own.
const MARKER: &str = "X-Tupper-Profile";
const SUFFIX: &str = " (sandboxed)";

fn runnable(reference: &str) -> Result<Resolved, String> {
    let resolved = Library::new().resolve(reference)?;
    if resolved.is_abstract {
        return Err(format!(
            "'{reference}' is a template and can't be launched by itself"
        ));
    }
    if resolved.profile.command.is_none() {
        return Err(format!("profile '{reference}' has no command"));
    }
    Ok(resolved)
}

fn tupper_exe() -> Result<PathBuf, String> {
    env::current_exe().map_err(|err| format!("finding the tupper binary: {err}"))
}

fn marker(path: &Path) -> Option<String> {
    let prefix = format!("{MARKER}=");
    let text = fs::read_to_string(path).ok()?;
    text.lines()
        .map(|l| l.trim().trim_start_matches('#').trim_start())
        .find_map(|l| l.strip_prefix(&prefix).map(str::to_owned))
}

fn is_ours(path: &Path, reference: &str) -> bool {
    marker(path).is_some_and(|m| m == reference)
}

fn written_by_tupper(path: &Path) -> bool {
    marker(path).is_some()
}

fn check_target(path: &Path) -> Result<(), String> {
    if path.exists() && !written_by_tupper(path) {
        return Err(format!(
            "{} exists and was not written by tupper; move it away first",
            path.display()
        ));
    }
    Ok(())
}

fn write_file(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|err| format!("creating {}: {err}", dir.display()))?;
    }
    let tmp = path.with_extension("tupper-tmp");
    let result = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.set_permissions(fs::Permissions::from_mode(mode))
        })
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp);
        return Err(format!("writing {}: {err}", path.display()));
    }
    Ok(())
}

pub fn install_desktop(reference: &str, replace: bool, remove: bool) -> Result<i32, String> {
    let apps = xdg::data_home()?.join("applications");
    let resolved = Library::new().resolve(reference)?;
    let sources = &resolved.profile.desktop.source;

    if remove {
        let mut candidates = vec![apps.join(launcher_name(reference))];
        candidates.extend(sources.iter().map(|s| apps.join(s)));
        let mut removed = false;
        for path in candidates.iter().filter(|p| is_ours(p, reference)) {
            fs::remove_file(path).map_err(|err| format!("removing {}: {err}", path.display()))?;
            println!("removed {}", path.display());
            removed = true;
        }
        if !removed {
            return Err(format!("no launcher for '{reference}' is installed"));
        }
        return Ok(0);
    }

    let resolved = runnable(reference)?;
    let source = find_source(&resolved.profile.desktop.source);
    let exe = tupper_exe()?;
    let ctx = Launcher {
        reference,
        resolved: &resolved,
        exe: &exe,
    };

    let (target, text) = match &source {
        Some((id, path)) => {
            let original = fs::read_to_string(path)
                .map_err(|err| format!("reading {}: {err}", path.display()))?;
            let target = if replace {
                apps.join(id)
            } else {
                apps.join(launcher_name(reference))
            };
            (
                target,
                ctx.rewrite(&original)
                    .map_err(|err| format!("{}: {err}", path.display()))?,
            )
        }
        None if replace => {
            return Err(format!(
                "--replace needs the app's own desktop file, but none of [{}] was found",
                sources.join(", ")
            ));
        }
        None => (apps.join(launcher_name(reference)), ctx.minimal()),
    };
    check_target(&target)?;
    write_file(&target, &text, 0o644)?;
    match &source {
        Some((_, path)) => println!("installed {} (from {})", target.display(), path.display()),
        None => println!("installed {}", target.display()),
    }
    if replace {
        println!("it now stands in for the original, including as a default handler");
    }
    Ok(0)
}

fn launcher_name(reference: &str) -> String {
    let name = reference.replace(':', "~");
    format!("tupper-{name}.desktop")
}

fn find_source(sources: &[String]) -> Option<(String, PathBuf)> {
    let mut dirs: Vec<PathBuf> = xdg::data_home().into_iter().collect();
    dirs.extend(xdg::data_dirs());
    for id in sources {
        for dir in &dirs {
            let path = dir.join("applications").join(id);
            if path.is_file() && !written_by_tupper(&path) {
                return Some((id.clone(), path));
            }
        }
    }
    None
}

struct Launcher<'a> {
    reference: &'a str,
    resolved: &'a Resolved,
    exe: &'a Path,
}

impl Launcher<'_> {
    fn command(&self) -> &[String] {
        self.resolved.profile.command.as_deref().unwrap_or_default()
    }

    fn exec(&self, args: &[String]) -> String {
        let mut words = vec![
            quote_exec_arg(&self.exe.to_string_lossy()),
            "run".into(),
            quote_exec_arg(self.reference),
        ];
        if !args.is_empty() {
            words.push("--".into());
            words.extend(args.iter().map(|a| quote_exec_arg(a)));
        }
        escape_value(&words.join(" "))
    }

    fn minimal(&self) -> String {
        let p = &self.resolved.profile;
        let name = p
            .desktop
            .name
            .clone()
            .unwrap_or_else(|| format!("{}{SUFFIX}", self.reference));
        let mut text = format!(
            "[Desktop Entry]\nType=Application\nName={}\n",
            escape_value(&name)
        );
        if let Some(comment) = p.desktop.comment.as_ref().or(p.description.as_ref()) {
            text += &format!("Comment={}\n", escape_value(comment));
        }
        if let Some(icon) = &p.desktop.icon {
            text += &format!("Icon={}\n", escape_value(icon));
        }
        text += &format!(
            "Exec={}\nTryExec={}\nTerminal=false\n{MARKER}={}\n",
            self.exec(&[]),
            escape_value(&self.exe.to_string_lossy()),
            self.reference
        );
        text
    }

    /// The arguments to keep from an Exec line: those after the program.
    /// Returns `None` if the line doesn't run the profile's program.
    fn args_from(&self, exec: &str) -> Option<Vec<String>> {
        let words = split_exec(&unescape_value(exec))?;
        let program = basename(self.command().first()?);
        let at = words.iter().position(|w| basename(w) == program)?;
        Some(words[at + 1..].to_vec())
    }

    /// Rewrites the app's own desktop file to launch through tupper.
    fn rewrite(&self, original: &str) -> Result<String, String> {
        let desktop = &self.resolved.profile.desktop;
        let sections = parse_sections(original);
        let main = sections
            .iter()
            .find(|s| s.header.as_deref() == Some("Desktop Entry"))
            .ok_or("no [Desktop Entry] section")?;

        let main_exec = main.get("Exec").ok_or("no Exec line")?;
        let main_args = self.args_from(main_exec).unwrap_or_else(|| {
            // keep the field codes, so files and URLs still get through
            split_exec(&unescape_value(main_exec))
                .unwrap_or_default()
                .into_iter()
                .filter(|w| is_field_code(w))
                .collect()
        });

        // actions that run the same program carry over; others are dropped
        let mut actions: Vec<(String, Vec<String>)> = Vec::new();
        for id in main
            .get("Actions")
            .unwrap_or("")
            .split(';')
            .filter(|a| !a.is_empty())
        {
            let header = format!("Desktop Action {id}");
            let args = sections
                .iter()
                .find(|s| s.header.as_deref() == Some(header.as_str()))
                .and_then(|s| s.get("Exec"))
                .and_then(|exec| self.args_from(exec));
            if let Some(args) = args {
                actions.push((id.to_owned(), args));
            }
        }

        let mut out = String::new();
        for section in &sections {
            let action = section
                .header
                .as_deref()
                .and_then(|h| h.strip_prefix("Desktop Action "));
            let is_main = section.header.as_deref() == Some("Desktop Entry");
            let action_args = match action {
                Some(id) => match actions.iter().find(|(a, _)| a == id) {
                    Some((_, args)) => Some(args),
                    None => continue,
                },
                None => None,
            };
            if let Some(header) = &section.header {
                out += &format!("[{header}]\n");
            }
            for line in &section.lines {
                let Some((key, value)) = split_key(line) else {
                    out += line;
                    out.push('\n');
                    continue;
                };
                let base_key = key.split('[').next().unwrap_or(key);
                let new_line = if is_main {
                    match base_key {
                        "Exec" => Some(format!("Exec={}", self.exec(&main_args))),
                        "TryExec" => Some(format!(
                            "TryExec={}",
                            escape_value(&self.exe.to_string_lossy())
                        )),
                        // D-Bus activation would start the app unsandboxed
                        "DBusActivatable" | "Implements" | MARKER => None,
                        "Name" => match &desktop.name {
                            Some(name) if key == "Name" => {
                                Some(format!("Name={}", escape_value(name)))
                            }
                            Some(_) => None,
                            None => Some(format!("{key}={value}{SUFFIX}")),
                        },
                        "Icon" if key == "Icon" && desktop.icon.is_some() => Some(format!(
                            "Icon={}",
                            escape_value(desktop.icon.as_deref().unwrap_or_default())
                        )),
                        "Comment" if key == "Comment" && desktop.comment.is_some() => {
                            Some(format!(
                                "Comment={}",
                                escape_value(desktop.comment.as_deref().unwrap_or_default())
                            ))
                        }
                        "Actions" => {
                            let ids: Vec<&str> = actions.iter().map(|(a, _)| a.as_str()).collect();
                            (!ids.is_empty()).then(|| format!("Actions={};", ids.join(";")))
                        }
                        _ => Some(line.clone()),
                    }
                } else if let Some(args) = action_args.filter(|_| base_key == "Exec") {
                    Some(format!("Exec={}", self.exec(args)))
                } else {
                    Some(line.clone())
                };
                if let Some(new_line) = new_line {
                    out += &new_line;
                    out.push('\n');
                }
            }
            if is_main {
                if main.get("TryExec").is_none() {
                    out += &format!("TryExec={}\n", escape_value(&self.exe.to_string_lossy()));
                }
                out += &format!("{MARKER}={}\n", self.reference);
            }
            out.push('\n');
        }
        while out.ends_with("\n\n") {
            out.pop();
        }
        Ok(out)
    }
}

struct Section {
    header: Option<String>,
    lines: Vec<String>,
}

impl Section {
    fn get(&self, wanted: &str) -> Option<&str> {
        self.lines
            .iter()
            .filter_map(|l| split_key(l))
            .find(|(k, _)| *k == wanted)
            .map(|(_, v)| v)
    }
}

fn parse_sections(text: &str) -> Vec<Section> {
    let mut sections = vec![Section {
        header: None,
        lines: Vec::new(),
    }];
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(header) = trimmed.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            sections.push(Section {
                header: Some(header.to_owned()),
                lines: Vec::new(),
            });
        } else if let Some(section) = sections.last_mut() {
            section.lines.push(line.to_owned());
        }
    }
    // drop trailing blank lines so sections stay neatly separated
    for section in &mut sections {
        while section.lines.last().is_some_and(|l| l.trim().is_empty()) {
            section.lines.pop();
        }
    }
    sections.retain(|s| s.header.is_some() || !s.lines.is_empty());
    sections
}

fn split_key(line: &str) -> Option<(&str, &str)> {
    if line.trim_start().starts_with('#') {
        return None;
    }
    let (key, value) = line.split_once('=')?;
    Some((key.trim(), value.trim_start()))
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_field_code(word: &str) -> bool {
    word.len() == 2 && word.starts_with('%') && "fFuUick".contains(&word[1..])
}

fn unescape_value(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

fn escape_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
}

fn split_exec(exec: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => word.push(chars.next()?),
                        other => word.push(other),
                    }
                }
            }
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            other => {
                word.push(other);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

fn quote_exec_arg(arg: &str) -> String {
    if is_field_code(arg) {
        return arg.to_owned();
    }
    let safe = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+=:,@%".contains(c));
    if safe {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    for c in arg.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

pub fn shim(
    reference: &str,
    name: Option<&str>,
    dir: Option<&Path>,
    remove: bool,
) -> Result<i32, String> {
    let dir = match dir {
        Some(dir) => dir.to_path_buf(),
        None => xdg::home()?.join(".local/bin"),
    };
    let resolved = if remove {
        None
    } else {
        Some(runnable(reference)?)
    };
    let name = match (name, &resolved) {
        (Some(name), _) => name.to_owned(),
        (None, Some(r)) => basename(&r.profile.command.as_ref().expect("checked")[0]).to_owned(),
        (None, None) => {
            let r = Library::new().resolve(reference)?;
            let command = r
                .profile
                .command
                .ok_or_else(|| format!("profile '{reference}' has no command"))?;
            basename(&command[0]).to_owned()
        }
    };
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return Err(format!("invalid shim name '{name}'"));
    }
    let path = dir.join(&name);

    if remove {
        if !is_ours(&path, reference) {
            return Err(format!(
                "{} is not a tupper shim for '{reference}'",
                path.display()
            ));
        }
        fs::remove_file(&path).map_err(|err| format!("removing {}: {err}", path.display()))?;
        println!("removed {}", path.display());
        return Ok(0);
    }

    check_target(&path)?;
    let exe = tupper_exe()?;
    write_file(&path, &shim_script(&exe, reference, &name), 0o755)?;
    println!("installed {}", path.display());
    warn_about_path(&dir, &name);
    Ok(0)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn shim_script(exe: &Path, reference: &str, name: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # Runs {name} sandboxed. Generated by `tupper shim`; remove with\n\
         # `tupper shim --remove {reference}`.\n\
         # {MARKER}={reference}\n\
         if [ -n \"$TUPPER_SANDBOX\" ]; then\n    \
             echo {msg} >&2\n    \
             exit 126\n\
         fi\n\
         exec {exe} run {reference_q} -- \"$@\"\n",
        msg = shell_quote(&format!(
            "{name}: tupper shim called inside a sandbox; not nesting"
        )),
        exe = shell_quote(&exe.to_string_lossy()),
        reference_q = shell_quote(reference),
    )
}

fn warn_about_path(dir: &Path, name: &str) {
    let path = env::var_os("PATH").unwrap_or_default();
    let entries: Vec<PathBuf> = env::split_paths(&path).collect();
    let same = |p: &Path| fs::canonicalize(p).ok() == fs::canonicalize(dir).ok();
    let Some(position) = entries.iter().position(|p| same(p)) else {
        crate::host::warn(&format!("{} is not in your PATH", dir.display()));
        return;
    };
    if let Some(earlier) = entries[..position].iter().find(|p| p.join(name).is_file()) {
        crate::host::warn(&format!(
            "{} comes first in your PATH, so `{name}` will still run unsandboxed",
            earlier.join(name).display()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profile;

    fn resolved(command: &[&str]) -> Resolved {
        Resolved {
            profile: Profile {
                command: Some(command.iter().map(|s| s.to_string()).collect()),
                ..Profile::default()
            },
            is_abstract: false,
            chain: Vec::new(),
        }
    }

    const FIREFOX: &str = "\
[Desktop Entry]
Version=1.0
Name=Firefox
Name[de]=Firefox Webbrowser
GenericName=Web Browser
Exec=/usr/lib/firefox/firefox %u
Icon=firefox
Terminal=false
Type=Application
MimeType=text/html;x-scheme-handler/http;
DBusActivatable=false
StartupWMClass=firefox
Actions=new-window;new-private-window;profile-manager;

[Desktop Action new-window]
Name=New Window
Exec=firefox --new-window %u

[Desktop Action new-private-window]
Name=New Private Window
Exec=env MOZ_X=1 firefox --private-window %u

[Desktop Action profile-manager]
Name=Profile Manager
Exec=other-tool --profile-manager
";

    #[test]
    fn rewrites_desktop_file() {
        let r = resolved(&["firefox"]);
        let exe = Path::new("/opt/my tools/tupper");
        let ctx = Launcher {
            reference: "firefox",
            resolved: &r,
            exe,
        };
        let out = ctx.rewrite(FIREFOX).unwrap();
        let exe_q = "\"/opt/my tools/tupper\"";
        assert!(
            out.contains(&format!("\nExec={exe_q} run firefox -- %u\n")),
            "{out}"
        );
        assert!(out.contains(&format!("Exec={exe_q} run firefox -- --new-window %u\n")));
        assert!(out.contains(&format!(
            "Exec={exe_q} run firefox -- --private-window %u\n"
        )));
        assert!(!out.contains("profile-manager"));
        assert!(out.contains("Actions=new-window;new-private-window;\n"));
        assert!(out.contains("Name=Firefox (sandboxed)\n"));
        assert!(out.contains("Name[de]=Firefox Webbrowser (sandboxed)\n"));
        assert!(out.contains("Name=New Window\n"), "action names stay");
        assert!(!out.contains("DBusActivatable"));
        assert!(out.contains("MimeType=text/html;x-scheme-handler/http;\n"));
        assert!(
            out.contains("TryExec=/opt/my tools/tupper\n"),
            "TryExec is a plain string"
        );
        assert!(out.contains("X-Tupper-Profile=firefox\n"));
        // the marker belongs to the main section
        let main_end = out.find("[Desktop Action").unwrap();
        assert!(out[..main_end].contains("X-Tupper-Profile=firefox"));
    }

    #[test]
    fn unknown_program_keeps_field_codes() {
        let r = resolved(&["chromium"]);
        let ctx = Launcher {
            reference: "chromium",
            resolved: &r,
            exe: Path::new("/usr/bin/tupper"),
        };
        let out = ctx
            .rewrite("[Desktop Entry]\nName=C\nExec=flatpak run org.chromium.Chromium %U\n")
            .unwrap();
        assert!(
            out.contains("Exec=/usr/bin/tupper run chromium -- %U\n"),
            "{out}"
        );
    }

    #[test]
    fn exec_quoting() {
        assert_eq!(
            split_exec(r#"a "b c" "d\"e" f"#).unwrap(),
            ["a", "b c", "d\"e", "f"]
        );
        assert_eq!(split_exec("  a   b ").unwrap(), ["a", "b"]);
        assert!(split_exec("\"open").is_none());
        assert_eq!(quote_exec_arg("--flag=1"), "--flag=1");
        assert_eq!(quote_exec_arg("%u"), "%u");
        assert_eq!(quote_exec_arg("a b"), "\"a b\"");
        assert_eq!(quote_exec_arg("$HOME"), "\"\\$HOME\"");
        assert_eq!(escape_value("a\\b"), "a\\\\b");
        assert_eq!(unescape_value("a\\sb\\\\c"), "a b\\c");
        for word in ["plain", "with space", "q\"uote", "back\\slash", "$var"] {
            let line = escape_value(&quote_exec_arg(word));
            assert_eq!(split_exec(&unescape_value(&line)).unwrap(), [word]);
        }
    }

    #[test]
    fn markers() {
        let dir = std::env::temp_dir().join(format!("tupper-marker-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let shim = dir.join("shim");
        fs::write(
            &shim,
            shim_script(Path::new("/bin/tupper"), "firefox", "firefox"),
        )
        .unwrap();
        assert!(is_ours(&shim, "firefox"));
        assert!(!is_ours(&shim, "fire"));
        let entry = dir.join("x.desktop");
        fs::write(&entry, "[Desktop Entry]\nX-Tupper-Profile=steam\n").unwrap();
        assert!(is_ours(&entry, "steam"));
        let foreign = dir.join("y.desktop");
        fs::write(&foreign, "[Desktop Entry]\nName=Y\n").unwrap();
        assert!(!written_by_tupper(&foreign));
        assert!(!written_by_tupper(&dir.join("missing")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shim_quoting() {
        let script = shim_script(Path::new("/it's/tupper"), "firefox", "firefox");
        assert!(script.contains("exec '/it'\\''s/tupper' run 'firefox' -- \"$@\"\n"));
        assert!(script.contains("X-Tupper-Profile=firefox\n"));
        assert!(script.starts_with("#!/bin/sh\n"));
    }
}
