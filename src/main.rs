use unshare::{Command, ExitStatus};
use std::process::exit;

use clap::Parser;

#[derive(Parser, Debug)]
struct Args {
    cmd: String,
}

fn main() {
    let args = Args::parse();
    let mut cmd = Command::new(args.cmd.as_str());

    match cmd.status().unwrap() {
        ExitStatus::Exited(x) => exit(x as i32),
        ExitStatus::Signaled(x, _) => exit(128 + x as i32),
    }
}
