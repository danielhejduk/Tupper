mod host;
mod init;

use std::{path::PathBuf, process::exit};

use clap::Parser;

#[derive(Parser, Debug, Clone)]
struct Args {
    #[arg(short, long, value_parser = parse_name)]
    pub name: Option<String>,

    #[arg(long, exclusive = true)]
    pub list: bool,

    #[arg(long, requires = "name", conflicts_with = "cmd")]
    pub rm_state: bool,

    #[arg(long, value_name = "PATH")]
    pub bind: Vec<PathBuf>,

    #[arg(long, value_name = "PATH")]
    pub ro_bind: Vec<PathBuf>,

    #[arg(long)]
    pub no_wayland: bool,

    #[arg(long)]
    pub no_audio: bool,

    #[arg(long)]
    pub no_gpu: bool,

    #[arg(long)]
    pub no_dbus: bool,

    #[arg(long)]
    pub no_network: bool,

    #[arg(long, hide = true, requires_all = ["x_uid", "x_gid"])]
    pub x_init: Option<PathBuf>,

    #[arg(long, hide = true)]
    pub x_uid: Option<u32>,

    #[arg(long, hide = true)]
    pub x_gid: Option<u32>,

    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        required_unless_present_any = ["list", "rm_state"],
        value_name = "CMD",
    )]
    pub cmd: Vec<String>,
}

fn parse_name(s: &str) -> Result<String, String> {
    let valid = !s.is_empty()
        && !s.starts_with('.')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    if valid {
        Ok(s.to_owned())
    } else {
        Err("use only letters, digits, '-', '_' and '.', not starting with '.'".into())
    }
}

pub trait Context<T> {
    fn context<S: Into<String>>(self, what: impl FnOnce() -> S) -> Result<T, String>;
}

impl<T, E: std::fmt::Display> Context<T> for Result<T, E> {
    fn context<S: Into<String>>(self, what: impl FnOnce() -> S) -> Result<T, String> {
        self.map_err(|err| format!("{}: {err}", what().into()))
    }
}

pub fn exit_code(code: Option<i32>, signal: Option<i32>) -> i32 {
    match (code, signal) {
        (Some(code), _) => code,
        (None, Some(sig)) => 128 + sig,
        _ => 1,
    }
}

fn main() {
    let args = Args::parse();

    let result = match (&args.x_init, args.x_uid, args.x_gid) {
        (Some(rundir), Some(uid), Some(gid)) => init::run(&args, rundir, uid, gid), _ => host::run(&args)
    };

    match result {
        Ok(code) => exit(code),
        Err(err) => {
            eprintln!("tupper: {err}");
            exit(125);
        }
    }
}
