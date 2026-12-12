#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Nginora CLI library surface exposing `clap` argument parsing, Nginx-compatible flag dispatch,
//! `SignalOrchestrator`, `NginoraSignalWatch` (`impl pingora_core::server::ShutdownSignalWatch`),
//! pre-Tokio daemonization (`ServerConf::daemon`), PID file ownership, `sd_notify`, and Dual-Tier
//! Zero-Downtime Reload/Upgrade entrypoints.

pub mod admin_client;
pub mod args;
pub mod commands;
pub mod diagnostics;
pub mod lifecycle;
pub mod runtime;
pub mod signal;

use std::ffi::OsString;

pub use nginora_config::{CONFIG_SCHEMA_VERSION, NginoraConfig};

pub use admin_client::{AdminClient, AdminClientError, AdminEndpoint, AdminHttpResponse};
pub use args::{
    AcmeAction, AcmeArgs, ApiAction, ApiArgs, AuditArgs, Cli, Command, DiffArgs, DumpArgs,
    DumpFormat, ExplainRouteArgs, FmtArgs, OutputFormat, ReloadArgs, SignalAction, UpgradeArgs,
    active_tls_backend, enabled_features, format_version_short, format_version_verbose,
};
pub use commands::{CliError, dispatch_cli};
pub use lifecycle::{
    EpochHistoryEntry, EpochMeta, LifecycleError, OverlayHandoff, PidFileGuard, PrivilegeOutcome,
    RollbackRingBuffer, SdNotify, apply_global_directives, build_pingora_opt,
    build_pingora_server_conf, posix_signal_for_action, process_is_alive, read_pid_file,
    resolve_prefix_path, send_posix_signal, verify_or_drop_privileges, write_pid_file_atomic,
};
pub use signal::{
    DefaultLogReopenHandler, DefaultSnapshotBuilder, LogReopenHandler, NginoraSignalWatch,
    OrchestratorOptions, ReloadCoordinator, ReloadError, ReloadOutcome, SignalEvent,
    SignalOrchestrator, SnapshotBuilder, load_and_validate_blocking,
};

/// Canonical package version string reported by `nginora -v` / `nginora -V`.
pub const NGINORA_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Parses arguments from `args` and executes the corresponding Nginora CLI command or server
/// runtime.
pub fn run_from_args<I, T>(args: I) -> Result<(), CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_iter(args).map_err(|clap_err| {
        let _ = clap_err.print();
        if matches!(
            clap_err.kind(),
            clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
        ) {
            // Handled cleanly as help output
            CliError::Io(String::new())
        } else {
            CliError::Validation(String::new())
        }
    })?;
    dispatch_cli(cli)
}
