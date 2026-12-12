//! Process lifecycle management: Pingora `ServerConf` pre-Tokio daemonization mapping, atomic PID
//! file ownership (`PidFileGuard`), `0600` `RuntimeOverlay` upgrade handoff, pure-Rust `sd_notify`
//! (`NOTIFY_SOCKET`), safe privilege dropping, and compact IR `RollbackRingBuffer`.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nginora_config::{
    Diagnostic, DiagnosticCode, NginoraConfig, ReloadTier, RuntimeOverlay, ShutdownSignalMode,
    WorkerProcesses,
};
use nix::sys::signal::{self, Signal};
use nix::unistd::{Gid, Pid, User, getegid, geteuid, setgid, setuid};
use pingora_core::server::configuration::{Opt, ServerConf};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::args::SignalAction;

/// Errors emitted by process lifecycle primitives (PID files, POSIX signals, overlay handoff,
/// privilege management, and rollback buffer).
#[derive(Debug, Error)]
pub enum LifecycleError {
    /// Filesystem I/O failure on PID, socket, or overlay state file.
    #[error("I/O error on '{path}': {source}")]
    Io {
        /// Affected filesystem path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Malformed or stale PID file content.
    #[error("invalid PID content in '{path}': '{raw}'")]
    InvalidPid {
        /// PID file path.
        path: PathBuf,
        /// Raw string found inside PID file.
        raw: String,
    },

    /// Failed to deliver POSIX signal to target daemon process.
    #[error("failed to send {signal} to PID {pid}: {source}")]
    SignalFailed {
        /// Target process ID.
        pid: i32,
        /// POSIX signal name.
        signal: &'static str,
        /// Underlying `nix` errno.
        #[source]
        source: nix::errno::Errno,
    },

    /// Failed to serialize or deserialize `RuntimeOverlay` handoff JSON.
    #[error("overlay handoff serialization error at '{path}': {source}")]
    OverlayJson {
        /// Overlay JSON path.
        path: PathBuf,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// Configured OS user or group could not be resolved or dropped to when running as root.
    #[error("privilege drop error: {0}")]
    PrivilegeDrop(String),

    /// Requested rollback target epoch was not found in the bounded history ring.
    #[error("rollback unavailable: {0}")]
    RollbackUnavailable(String),
}

/// Resolves `raw` against `prefix` when `raw` is a relative path.
#[must_use]
pub fn resolve_prefix_path(prefix: &Path, raw: &str) -> PathBuf {
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        prefix.join(candidate)
    }
}

/// Applies CLI `-g "<directives>"` global (`main` context) directive overrides onto `cfg`.
///
/// Supports standard Nginx/Nginora `main`-context operational overrides (`daemon`, `pid`,
/// `error_log`, `worker_processes`, `user`, `upgrade_sock`, `grace_period_seconds`,
/// `graceful_shutdown_timeout_seconds`, `auto_upgrade_on_listener_change`,
/// `shutdown_on_sigterm`).
pub fn apply_global_directives(
    cfg: &mut NginoraConfig,
    directives: &str,
) -> Result<(), Vec<Diagnostic>> {
    for raw_clause in directives.split(';') {
        let clause = raw_clause.trim();
        if clause.is_empty() || clause.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = clause.split_whitespace().collect();
        let Some(&name) = tokens.first() else {
            continue;
        };
        let args = tokens.get(1..).unwrap_or(&[]);

        match name {
            "daemon" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("daemon", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("daemon", 1)]);
                }
                cfg.main.daemon = parse_on_off("daemon", val)?;
            }
            "pid" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("pid", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("pid", 1)]);
                }
                cfg.main.pid = unquote(val).to_owned();
            }
            "error_log" => {
                let Some(&target) = args.first() else {
                    return Err(vec![arity_err("error_log", 1)]);
                };
                if args.len() > 2 {
                    return Err(vec![arity_err("error_log", 2)]);
                }
                cfg.main.error_log.target = unquote(target).to_owned();
                if let Some(&lvl) = args.get(1) {
                    cfg.main.error_log.level = unquote(lvl).to_owned();
                }
            }
            "worker_processes" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("worker_processes", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("worker_processes", 1)]);
                }
                if val == "auto" {
                    cfg.main.worker_processes = WorkerProcesses::Auto;
                } else {
                    let count = val.parse::<usize>().map_err(|_| {
                        vec![Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!("invalid worker_processes value '{val}' in -g"),
                            None,
                            Some("use 'auto' or a positive integer".to_owned()),
                        )]
                    })?;
                    if count == 0 {
                        return Err(vec![Diagnostic::error(
                            DiagnosticCode::E0103,
                            "worker_processes must be >= 1".to_owned(),
                            None,
                            None,
                        )]);
                    }
                    cfg.main.worker_processes = WorkerProcesses::Count(count);
                }
            }
            "user" => {
                let Some(&u) = args.first() else {
                    return Err(vec![arity_err("user", 1)]);
                };
                if args.len() > 2 {
                    return Err(vec![arity_err("user", 2)]);
                }
                cfg.main.user = Some(unquote(u).to_owned());
                cfg.main.group = args.get(1).map(|g| unquote(g).to_owned());
            }
            "upgrade_sock" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("upgrade_sock", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("upgrade_sock", 1)]);
                }
                cfg.main.upgrade_sock = unquote(val).to_owned();
            }
            "grace_period_seconds" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("grace_period_seconds", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("grace_period_seconds", 1)]);
                }
                cfg.main.grace_period_seconds = parse_u64("grace_period_seconds", val)?;
            }
            "graceful_shutdown_timeout_seconds" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("graceful_shutdown_timeout_seconds", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("graceful_shutdown_timeout_seconds", 1)]);
                }
                cfg.main.graceful_shutdown_timeout_seconds =
                    parse_u64("graceful_shutdown_timeout_seconds", val)?;
            }
            "auto_upgrade_on_listener_change" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("auto_upgrade_on_listener_change", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("auto_upgrade_on_listener_change", 1)]);
                }
                cfg.main.auto_upgrade_on_listener_change =
                    parse_on_off("auto_upgrade_on_listener_change", val)?;
            }
            "shutdown_on_sigterm" => {
                let Some(&val) = args.first() else {
                    return Err(vec![arity_err("shutdown_on_sigterm", 1)]);
                };
                if args.len() != 1 {
                    return Err(vec![arity_err("shutdown_on_sigterm", 1)]);
                }
                cfg.main.shutdown_on_sigterm = match unquote(val) {
                    "fast" => ShutdownSignalMode::Fast,
                    "graceful" => ShutdownSignalMode::Graceful,
                    other => {
                        return Err(vec![Diagnostic::error(
                            DiagnosticCode::E0103,
                            format!(
                                "invalid shutdown_on_sigterm mode '{other}' (expected 'fast' or 'graceful')"
                            ),
                            None,
                            None,
                        )]);
                    }
                };
            }
            unknown => {
                return Err(vec![Diagnostic::error(
                    DiagnosticCode::E0104,
                    format!("unknown or non-main global directive '{unknown}' in -g"),
                    None,
                    Some("only main-context directives are permitted in -g".to_owned()),
                )]);
            }
        }
    }
    Ok(())
}

fn unquote(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(raw)
}

fn arity_err(directive: &str, expected: usize) -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::E0102,
        format!("invalid number of arguments for '{directive}' in -g (expected {expected})"),
        None,
        None,
    )
}

fn parse_on_off(directive: &str, raw: &str) -> Result<bool, Vec<Diagnostic>> {
    match unquote(raw) {
        "on" => Ok(true),
        "off" => Ok(false),
        other => Err(vec![Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid value '{other}' for '{directive}' (expected 'on' or 'off')"),
            None,
            None,
        )]),
    }
}

fn parse_u64(directive: &str, raw: &str) -> Result<u64, Vec<Diagnostic>> {
    let trimmed = unquote(raw)
        .strip_suffix('s')
        .unwrap_or_else(|| unquote(raw));
    trimmed.parse::<u64>().map_err(|_| {
        vec![Diagnostic::error(
            DiagnosticCode::E0103,
            format!("invalid integer duration '{raw}' for '{directive}'"),
            None,
            None,
        )]
    })
}

/// Translates [`NginoraConfig`] `main` settings into Pingora's [`ServerConf`].
///
/// Crucially, `ServerConf::daemon` drives Pingora's pre-Tokio daemonization inside
/// `Server::run(RunArgs)` so `fork()` NEVER executes after any Tokio runtime or thread pool has
/// been created (`AGENTS.md` §7, `docs/HOT_RELOAD_AND_LIFECYCLE.md` §5).
#[must_use]
pub fn build_pingora_server_conf(cfg: &NginoraConfig, prefix: &Path) -> ServerConf {
    let threads = match cfg.main.worker_processes {
        WorkerProcesses::Auto => std::thread::available_parallelism().map_or(1, usize::from),
        WorkerProcesses::Count(n) => n.max(1),
    };

    let pid_file = resolve_prefix_path(prefix, &cfg.main.pid)
        .to_string_lossy()
        .into_owned();
    let upgrade_sock = resolve_prefix_path(prefix, &cfg.main.upgrade_sock)
        .to_string_lossy()
        .into_owned();

    let error_log = if cfg.main.error_log.target == "stderr"
        || cfg.main.error_log.target == "off"
        || cfg.main.error_log.target.starts_with("syslog:")
    {
        None
    } else {
        Some(
            resolve_prefix_path(prefix, &cfg.main.error_log.target)
                .to_string_lossy()
                .into_owned(),
        )
    };

    // Only pass user/group to Pingora's daemonizer when running as root (`euid == 0`) so
    // unprivileged invocations (e.g. systemd `User=nginora` + `NoNewPrivileges=true` or local dev)
    // do not fail with `EPERM` inside `daemonix`.
    let is_root = geteuid().is_root();
    let (user, group) = if is_root {
        (cfg.main.user.clone(), cfg.main.group.clone())
    } else {
        (None, None)
    };

    ServerConf {
        version: 1,
        daemon: cfg.main.daemon,
        error_log,
        pid_file,
        upgrade_sock,
        user,
        group,
        threads,
        work_stealing: true,
        grace_period_seconds: Some(cfg.main.grace_period_seconds),
        graceful_shutdown_timeout_seconds: Some(cfg.main.graceful_shutdown_timeout_seconds),
        ..ServerConf::default()
    }
}

/// Builds Pingora [`Opt`] for [`pingora_core::server::Server::new_with_opt_and_conf`].
///
/// Note on cross-platform Tier-2 upgrade mechanics:
/// - On Linux (`target_os = "linux"`), `Opt::upgrade = true` enables Pingora's native `SCM_RIGHTS`
///   FD handoff over `ServerConf::upgrade_sock`.
/// - On non-Linux Unix platforms (e.g., macOS), `pingora-core 0.9.1`'s `transfer_fd::get_fds_from`
///   returns `ECONNREFUSED` and exits; Tier-2 upgrades instead bind replacement listeners in
///   parallel via `SO_REUSEPORT` while `Opt::upgrade` stays `false` for Pingora bootstrap.
#[must_use]
pub fn build_pingora_opt(upgrade_mode: bool, daemon_override: bool) -> Opt {
    let pingora_fd_upgrade = cfg!(target_os = "linux") && upgrade_mode;
    Opt {
        upgrade: pingora_fd_upgrade,
        daemon: daemon_override,
        nocapture: false,
        test: false,
        conf: None,
    }
}

// ============================================================================
// Atomic PID File Management & POSIX Signal Sender
// ============================================================================

/// Writes `pid` atomically to `path` via `<path>.tmp.<pid>` + `sync_all` + `rename` (`0644`).
pub fn write_pid_file_atomic(path: &Path, pid: u32) -> Result<(), LifecycleError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| LifecycleError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let tmp_name = format!(
        "{}.tmp.{pid}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("nginora.pid")
    );
    let tmp_path = path.with_file_name(tmp_name);

    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp_path)
            .map_err(|source| LifecycleError::Io {
                path: tmp_path.clone(),
                source,
            })?;
        writeln!(file, "{pid}").map_err(|source| LifecycleError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| LifecycleError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    }

    fs::rename(&tmp_path, path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        LifecycleError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// Reads and parses a positive process ID from `path`.
pub fn read_pid_file(path: &Path) -> Result<i32, LifecycleError> {
    let raw = fs::read_to_string(path).map_err(|source| LifecycleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let trimmed = raw.trim();
    let pid = trimmed
        .parse::<i32>()
        .map_err(|_| LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: trimmed.to_owned(),
        })?;
    if pid <= 0 {
        return Err(LifecycleError::InvalidPid {
            path: path.to_path_buf(),
            raw: trimmed.to_owned(),
        });
    }
    Ok(pid)
}

/// Checks whether a process with `pid` currently exists (`kill(pid, 0)`).
#[must_use]
pub fn process_is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    match signal::kill(Pid::from_raw(pid), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::EPERM) => true,
        Err(_) => false,
    }
}

/// Maps a CLI [`SignalAction`] to its Nginx-compatible POSIX [`Signal`].
#[must_use]
pub const fn posix_signal_for_action(action: SignalAction) -> (Signal, &'static str) {
    match action {
        SignalAction::Reload => (Signal::SIGHUP, "SIGHUP"),
        SignalAction::Stop => (Signal::SIGTERM, "SIGTERM"),
        SignalAction::Quit => (Signal::SIGQUIT, "SIGQUIT"),
        SignalAction::Reopen => (Signal::SIGUSR1, "SIGUSR1"),
        SignalAction::Upgrade => (Signal::SIGUSR2, "SIGUSR2"),
    }
}

/// Delivers the POSIX signal corresponding to `action` to `pid`.
pub fn send_posix_signal(pid: i32, action: SignalAction) -> Result<(), LifecycleError> {
    let (sig, sig_name) = posix_signal_for_action(action);
    signal::kill(Pid::from_raw(pid), sig).map_err(|source| LifecycleError::SignalFailed {
        pid,
        signal: sig_name,
        source,
    })
}

/// RAII PID file guard ensuring the PID file is removed on clean shutdown ONLY if it still belongs
/// to this process and has not been handed off to a Tier-2 upgrade successor.
#[derive(Debug)]
pub struct PidFileGuard {
    path: PathBuf,
    pid: u32,
    handed_off: Arc<AtomicBool>,
}

impl PidFileGuard {
    /// Atomically writes `pid` to `path` and returns a [`PidFileGuard`].
    pub fn create(path: PathBuf, pid: u32) -> Result<Self, LifecycleError> {
        write_pid_file_atomic(&path, pid)?;
        Ok(Self {
            path,
            pid,
            handed_off: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns a shareable handle allowing `SignalOrchestrator` to mark PID ownership handed off
    /// during Tier-2 upgrades.
    #[must_use]
    pub fn handoff_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.handed_off)
    }

    /// Marks the PID file as transferred to a newly spawned Tier-2 upgrade process.
    pub fn mark_handed_off(&self) {
        self.handed_off.store(true, Ordering::Release);
    }

    /// Returns the managed PID file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if self.handed_off.load(Ordering::Acquire) {
            return;
        }
        // Only unlink if the PID file still points to our own PID!
        if let Ok(recorded_pid) = read_pid_file(&self.path)
            && u32::try_from(recorded_pid).ok() == Some(self.pid)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// ============================================================================
// Atomic `0600` RuntimeOverlay Tier-2 Upgrade Handoff
// ============================================================================

/// Atomic `0600` persistence and Tier-2 upgrade handoff helper for [`RuntimeOverlay`].
pub struct OverlayHandoff;

impl OverlayHandoff {
    /// Resolves the canonical handoff path for `RuntimeOverlay` across Tier-2 upgrades.
    ///
    /// Uses `admin_api.overlay_state_file` if configured; otherwise places `upgrade-overlay.json`
    /// next to `main.upgrade_sock`.
    #[must_use]
    pub fn resolve_handoff_path(cfg: &NginoraConfig, prefix: &Path) -> PathBuf {
        if let Some(admin) = &cfg.admin_api
            && let Some(state_file) = &admin.overlay_state_file
        {
            return resolve_prefix_path(prefix, state_file);
        }
        let sock_path = resolve_prefix_path(prefix, &cfg.main.upgrade_sock);
        sock_path.with_file_name("upgrade-overlay.json")
    }

    /// Atomically writes `overlay` to `path` with strict `0600` permissions (`tmp` + `fsync` + `rename`).
    pub fn write_atomic_0600(path: &Path, overlay: &RuntimeOverlay) -> Result<(), LifecycleError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| LifecycleError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let payload =
            serde_json::to_vec_pretty(overlay).map_err(|source| LifecycleError::OverlayJson {
                path: path.to_path_buf(),
                source,
            })?;

        let pid = std::process::id();
        let tmp_name = format!(
            "{}.tmp.{pid}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("upgrade-overlay.json")
        );
        let tmp_path = path.with_file_name(tmp_name);

        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|source| LifecycleError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(
                |source| LifecycleError::Io {
                    path: tmp_path.clone(),
                    source,
                },
            )?;
            file.write_all(&payload)
                .map_err(|source| LifecycleError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
            file.sync_all().map_err(|source| LifecycleError::Io {
                path: tmp_path.clone(),
                source,
            })?;
        }

        fs::rename(&tmp_path, path).map_err(|source| {
            let _ = fs::remove_file(&tmp_path);
            LifecycleError::Io {
                path: path.to_path_buf(),
                source,
            }
        })
    }

    /// Loads [`RuntimeOverlay`] from `path` if the file exists, optionally unlinking transient
    /// upgrade handoff files once consumed.
    pub fn load_optional(
        path: &Path,
        unlink_after_read: bool,
    ) -> Result<Option<RuntimeOverlay>, LifecycleError> {
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(path).map_err(|source| LifecycleError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let overlay: RuntimeOverlay =
            serde_json::from_slice(&bytes).map_err(|source| LifecycleError::OverlayJson {
                path: path.to_path_buf(),
                source,
            })?;
        if unlink_after_read {
            let _ = fs::remove_file(path);
        }
        Ok(Some(overlay))
    }
}

// ============================================================================
// Pure-Rust `systemd` `sd_notify` Integration (`NOTIFY_SOCKET`)
// ============================================================================

/// Pure-Rust `systemd` `sd_notify` notifier communicating over `NOTIFY_SOCKET` (`Type=notify` +
/// `NotifyAccess=all`).
#[derive(Debug, Clone, Default)]
pub struct SdNotify {
    socket_target: Option<String>,
}

impl SdNotify {
    /// Reads `NOTIFY_SOCKET` from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            socket_target: std::env::var("NOTIFY_SOCKET")
                .ok()
                .filter(|s| !s.is_empty()),
        }
    }

    /// Creates an [`SdNotify`] targeting an explicit Unix datagram socket path (for testing).
    #[must_use]
    pub fn with_socket(path: impl Into<String>) -> Self {
        Self {
            socket_target: Some(path.into()),
        }
    }

    /// Sends raw `state` payload (e.g. `"READY=1\n"`) over `NOTIFY_SOCKET` if configured.
    ///
    /// Returns `Ok(true)` if delivered, `Ok(false)` if `NOTIFY_SOCKET` is unset.
    pub fn send_state(&self, state: &str) -> Result<bool, std::io::Error> {
        let Some(target) = &self.socket_target else {
            return Ok(false);
        };
        let sock = UnixDatagram::unbound()?;

        #[cfg(target_os = "linux")]
        if let Some(abstract_name) = target.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name)?;
            sock.send_to_addr(state.as_bytes(), &addr)?;
            return Ok(true);
        }

        sock.send_to(state.as_bytes(), target)?;
        Ok(true)
    }

    /// Formats the `RELOADING=1` payload with `MONOTONIC_USEC`.
    #[must_use]
    pub fn format_reloading_payload() -> String {
        let usec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_micros());
        format!("RELOADING=1\nMONOTONIC_USEC={usec}\n")
    }

    /// Formats the `MAINPID=<pid>\nREADY=1` payload for Tier-2 upgrade readiness handoff.
    #[must_use]
    pub fn format_mainpid_ready_payload(pid: u32) -> String {
        format!("MAINPID={pid}\nREADY=1\n")
    }

    /// Emits `READY=1`.
    pub fn notify_ready(&self) -> Result<bool, std::io::Error> {
        self.send_state("READY=1\n")
    }

    /// Emits `RELOADING=1` with `MONOTONIC_USEC` timestamp.
    pub fn notify_reloading(&self) -> Result<bool, std::io::Error> {
        let payload = Self::format_reloading_payload();
        self.send_state(&payload)
    }

    /// Emits `STOPPING=1`.
    pub fn notify_stopping(&self) -> Result<bool, std::io::Error> {
        self.send_state("STOPPING=1\n")
    }

    /// Emits `MAINPID=<pid>\nREADY=1` during Tier-2 binary upgrade handoff.
    pub fn notify_mainpid_ready(&self, pid: u32) -> Result<bool, std::io::Error> {
        let payload = Self::format_mainpid_ready_payload(pid);
        self.send_state(&payload)
    }
}

// ============================================================================
// Safe Privilege Drop & Non-Root Verification
// ============================================================================

/// Outcome of evaluating `user <name> [group];` privilege state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeOutcome {
    /// No `user` directive configured in `main`.
    Unconfigured,
    /// Already running as the configured non-root UID (`systemd` `User=nginora` safe no-op).
    AlreadyTargetUid(u32),
    /// Successfully dropped root privileges to `(uid, gid)`.
    DroppedTo {
        /// New effective UID.
        uid: u32,
        /// New effective GID.
        gid: u32,
    },
    /// Running as an unprivileged non-root developer account; skipped `setuid` safely.
    SkippedUnprivileged {
        /// Current effective UID.
        current_uid: u32,
        /// Requested username in config.
        requested_user: String,
    },
}

/// Evaluates `cfg.main.user` / `cfg.main.group` safely using `nix::unistd` (zero `unsafe`).
///
/// - When started as `root` (`euid == 0`), resolves `user`/`group` and drops `gid` then `uid`.
/// - When already running as the target UID (`systemd` `User=nginora`), returns
///   [`PrivilegeOutcome::AlreadyTargetUid`] without failing with `EPERM`.
/// - When running unprivileged under a different developer UID, logs and returns
///   [`PrivilegeOutcome::SkippedUnprivileged`].
pub fn verify_or_drop_privileges(cfg: &NginoraConfig) -> Result<PrivilegeOutcome, LifecycleError> {
    let Some(user_name) = &cfg.main.user else {
        return Ok(PrivilegeOutcome::Unconfigured);
    };

    let current_euid = geteuid();
    let resolved_user = User::from_name(user_name).map_err(|err| {
        LifecycleError::PrivilegeDrop(format!("failed to query user '{user_name}': {err}"))
    })?;

    if !current_euid.is_root() {
        if let Some(target) = resolved_user
            && target.uid == current_euid
        {
            return Ok(PrivilegeOutcome::AlreadyTargetUid(current_euid.as_raw()));
        }
        return Ok(PrivilegeOutcome::SkippedUnprivileged {
            current_uid: current_euid.as_raw(),
            requested_user: user_name.clone(),
        });
    }

    let target_user = resolved_user.ok_or_else(|| {
        LifecycleError::PrivilegeDrop(format!("configured user '{user_name}' does not exist"))
    })?;

    let target_gid: Gid = if let Some(group_name) = &cfg.main.group {
        let group = nix::unistd::Group::from_name(group_name)
            .map_err(|err| {
                LifecycleError::PrivilegeDrop(format!(
                    "failed to query group '{group_name}': {err}"
                ))
            })?
            .ok_or_else(|| {
                LifecycleError::PrivilegeDrop(format!(
                    "configured group '{group_name}' does not exist"
                ))
            })?;
        group.gid
    } else {
        target_user.gid
    };

    if getegid() != target_gid {
        setgid(target_gid).map_err(|err| {
            LifecycleError::PrivilegeDrop(format!(
                "setgid({}) failed for user '{user_name}': {err}",
                target_gid.as_raw()
            ))
        })?;
    }
    setuid(target_user.uid).map_err(|err| {
        LifecycleError::PrivilegeDrop(format!(
            "setuid({}) failed for user '{user_name}': {err}",
            target_user.uid.as_raw()
        ))
    })?;

    Ok(PrivilegeOutcome::DroppedTo {
        uid: target_user.uid.as_raw(),
        gid: target_gid.as_raw(),
    })
}

// ============================================================================
// Compact IR Rollback Ring Buffer (1x Steady-State RAM Invariant)
// ============================================================================

/// Metadata describing a committed configuration epoch inside [`RollbackRingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochMeta {
    /// Monotonic configuration epoch identifier (`>= 1`).
    pub epoch: u64,
    /// Unix timestamp (seconds) when this epoch was committed.
    pub committed_at_unix: u64,
    /// Reload mechanism that published this epoch.
    pub tier: ReloadTier,
}

/// Compact IR history entry stored in [`RollbackRingBuffer`].
///
/// Retains ONLY validated IR (`Arc<NginoraConfig>`) and `RuntimeOverlay`—never pinning old
/// compiled `RuntimeSnapshot` DFAs, TLS contexts, or upstream socket pools (`docs/ARCHITECTURE.md` §5).
#[derive(Debug, Clone, PartialEq)]
pub struct EpochHistoryEntry {
    /// Epoch metadata.
    pub meta: EpochMeta,
    /// Base `.conf` Intermediate Representation for this epoch.
    pub base_config: Arc<NginoraConfig>,
    /// Active runtime overlay merged at the time of commit.
    pub overlay: RuntimeOverlay,
}

/// Bounded ring buffer of validated `(EpochMeta, Arc<NginoraConfig>, RuntimeOverlay)` snapshots
/// supporting deterministic `< 50 ms` rollback (`POST /v1/config/rollback`).
#[derive(Debug, Clone)]
pub struct RollbackRingBuffer {
    capacity: usize,
    entries: VecDeque<EpochHistoryEntry>,
}

impl Default for RollbackRingBuffer {
    fn default() -> Self {
        Self::new(10)
    }
}

impl RollbackRingBuffer {
    /// Creates a new [`RollbackRingBuffer`] with `capacity` (clamped to `>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap),
        }
    }

    /// Returns the maximum number of retained epochs.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently stored epochs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no epochs have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records a newly committed epoch, evicting the oldest entry if at capacity.
    pub fn push(
        &mut self,
        epoch: u64,
        tier: ReloadTier,
        base_config: Arc<NginoraConfig>,
        overlay: RuntimeOverlay,
    ) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        let committed_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.entries.push_back(EpochHistoryEntry {
            meta: EpochMeta {
                epoch,
                committed_at_unix,
                tier,
            },
            base_config,
            overlay,
        });
    }

    /// Returns the most recently committed epoch entry.
    #[must_use]
    pub fn current(&self) -> Option<&EpochHistoryEntry> {
        self.entries.back()
    }

    /// Returns the epoch immediately preceding the active epoch (`N - 1`), if available.
    #[must_use]
    pub fn previous(&self) -> Option<&EpochHistoryEntry> {
        let len = self.entries.len();
        if len < 2 {
            return None;
        }
        self.entries.get(len.saturating_sub(2))
    }

    /// Looks up a specific historical epoch by number.
    #[must_use]
    pub fn find_epoch(&self, target_epoch: u64) -> Option<&EpochHistoryEntry> {
        self.entries.iter().find(|e| e.meta.epoch == target_epoch)
    }

    /// Resolves a rollback target (`None` selects the immediately preceding epoch; `Some(id)`
    /// selects that specific epoch and rejects rolling back to the already-active epoch if none
    /// older matches).
    pub fn resolve_rollback_target(
        &self,
        target_epoch: Option<u64>,
    ) -> Result<EpochHistoryEntry, LifecycleError> {
        match target_epoch {
            Some(epoch) => self.find_epoch(epoch).cloned().ok_or_else(|| {
                LifecycleError::RollbackUnavailable(format!(
                    "target epoch {epoch} is not present in rollback ring buffer"
                ))
            }),
            None => self.previous().cloned().ok_or_else(|| {
                LifecycleError::RollbackUnavailable(
                    "at least 2 committed epochs are required to roll back".to_owned(),
                )
            }),
        }
    }
}
