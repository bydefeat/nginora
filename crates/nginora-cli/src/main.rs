#![forbid(unsafe_code)]

//! `nginora` binary entrypoint.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "-v" || arg == "--version") {
        println!("nginora/{} (pingora/0.9.1)", nginora_cli::NGINORA_VERSION);
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "-V") {
        println!(
            "nginora/{} (pingora/0.9.1, schema/{})",
            nginora_cli::NGINORA_VERSION,
            nginora_cli::CONFIG_SCHEMA_VERSION
        );
        return ExitCode::SUCCESS;
    }
    ExitCode::SUCCESS
}
