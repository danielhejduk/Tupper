use std::env;
use std::fs;
use std::path::PathBuf;

pub const USER_DIRS: &[(&str, &str)] = &[
    ("DESKTOP", "Desktop"),
    ("DOWNLOAD", "Downloads"),
    ("TEMPLATES", "Templates"),
    ("PUBLICSHARE", "Public"),
    ("DOCUMENTS", "Documents"),
    ("MUSIC", "Music"),
    ("PICTURES", "Pictures"),
    ("VIDEOS", "Videos"),
];

pub fn home() -> Result<PathBuf, String> {
    env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".into())
}

fn base_dir(var: &str, fallback: &str) -> Result<PathBuf, String> {
    match env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        Some(dir) => Ok(dir),
        None => Ok(home()?.join(fallback)),
    }
}

pub fn config_home() -> Result<PathBuf, String> {
    base_dir("XDG_CONFIG_HOME", ".config")
}

pub fn data_home() -> Result<PathBuf, String> {
    base_dir("XDG_DATA_HOME", ".local/share")
}

pub fn cache_home() -> Result<PathBuf, String> {
    base_dir("XDG_CACHE_HOME", ".cache")
}

pub fn state_home() -> Result<PathBuf, String> {
    base_dir("XDG_STATE_HOME", ".local/state")
}

pub fn data_dirs() -> Vec<PathBuf> {
    let dirs = env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    dirs.split(':')
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .collect()
}

pub fn user_dir(kind: &str) -> Result<Option<PathBuf>, String> {
    let fallback = USER_DIRS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, dir)| *dir)
        .ok_or_else(|| format!("unknown user directory XDG_{kind}_DIR"))?;
    let home = home()?;
    let key = format!("XDG_{kind}_DIR");

    let configured = fs::read_to_string(config_home()?.join("user-dirs.dirs"))
        .ok()
        .and_then(|text| parse_user_dir(&text, &key, &home));
    let dir = configured.unwrap_or_else(|| home.join(fallback));
    Ok(Some(dir).filter(|d| d != &home))
}

fn parse_user_dir(text: &str, key: &str, home: &std::path::Path) -> Option<PathBuf> {
    text.lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(k, _)| k.trim() == key)
        .filter_map(|(_, value)| {
            let value = value.trim().trim_matches('"');
            if value == "$HOME" {
                Some(home.to_path_buf())
            } else if let Some(rest) = value.strip_prefix("$HOME/") {
                Some(home.join(rest))
            } else if value.starts_with('/') {
                Some(PathBuf::from(value))
            } else {
                None
            }
        })
        .next_back()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn user_dirs_file() {
        let text = "# comment\nXDG_DOWNLOAD_DIR=\"$HOME/Stuff\"\nXDG_MUSIC_DIR=\"$HOME\"\n\
                    XDG_VIDEOS_DIR=\"/srv/videos\"\nXDG_PICTURES_DIR=\"relative\"\n";
        let home = Path::new("/home/u");
        assert_eq!(
            parse_user_dir(text, "XDG_DOWNLOAD_DIR", home),
            Some(PathBuf::from("/home/u/Stuff"))
        );
        assert_eq!(
            parse_user_dir(text, "XDG_MUSIC_DIR", home),
            Some(PathBuf::from("/home/u"))
        );
        assert_eq!(
            parse_user_dir(text, "XDG_VIDEOS_DIR", home),
            Some(PathBuf::from("/srv/videos"))
        );
        assert_eq!(parse_user_dir(text, "XDG_PICTURES_DIR", home), None);
        assert_eq!(parse_user_dir(text, "XDG_DESKTOP_DIR", home), None);
    }
}
