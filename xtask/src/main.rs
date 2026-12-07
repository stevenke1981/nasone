//! Workspace automation. `cargo xtask gen [--check]` regenerates the
//! reference docs and the generated command blocks of every skill from the
//! capability registry (ADR-001 §7, G10).

mod accept;
mod approve;
mod gen_docs;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask gen [--check]
       cargo xtask accept [--release] [-- <test args>]
       cargo xtask approve-for-test --state-dir <dir> [--profile <name>] <token>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    match args.first().map(String::as_str) {
        Some("accept") => {
            return match accept::parse(&args[1..]) {
                Ok(opts) => accept::run(&root, &opts),
                Err(e) => {
                    eprintln!("xtask accept: {e}\n{}", accept::USAGE);
                    ExitCode::from(2)
                }
            };
        }
        Some("approve-for-test") => return approve::run(&root, &args[1..]),
        _ => {}
    }
    let check = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["gen"] => false,
        ["gen", "--check"] => true,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match gen_docs::run(&root, check) {
        Ok(stale) if check && !stale.is_empty() => {
            eprintln!("generated files are stale; run `cargo xtask gen`:");
            for path in stale {
                eprintln!("  {path}");
            }
            ExitCode::FAILURE
        }
        Ok(stale) => {
            if check {
                println!("generated files are up to date");
            } else {
                for path in stale {
                    println!("wrote {path}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xtask gen: {e}");
            ExitCode::FAILURE
        }
    }
}
