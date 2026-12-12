#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! `nginora` binary entrypoint.

use std::io::Write;
use std::process::ExitCode;

use clap::error::ErrorKind;
use nginora_cli::{Cli, dispatch_cli};

fn main() -> ExitCode {
    let cli = match Cli::try_parse_iter(std::env::args_os()) {
        Ok(parsed) => parsed,
        Err(clap_err) => {
            let kind = clap_err.kind();
            let _ = clap_err.print();
            return if matches!(kind, ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    };

    match dispatch_cli(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let msg = err.to_string();
            if !msg.is_empty() {
                let mut stderr = std::io::stderr().lock();
                if msg.ends_with('\n') {
                    let _ = write!(stderr, "{msg}");
                } else {
                    let _ = writeln!(stderr, "nginora: {msg}");
                }
            }
            ExitCode::FAILURE
        }
    }
}
