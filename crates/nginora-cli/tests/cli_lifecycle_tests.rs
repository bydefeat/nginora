#![forbid(unsafe_code)]

//! Comprehensive unit and integration tests for `nginora-cli`:
//! - All Nginx drop-in flags (`-c`, `-p`, `-t`, `-T`, `-q`, `-s reload|stop|quit|reopen|upgrade`,
//!   `-g`, `-v`, `-V`, `-u`, `-d`, `--strict`)
//! - All Nginora subcommands (`fmt`, `lint`, `audit`, `diff`, `dump`, `reload`, `upgrade`, `acme`,
//!   `explain-route`, `api`)
//! - `NginoraSignalWatch` (`impl pingora_core::server::ShutdownSignalWatch`) signal translations
//!   (`SIGHUP` Tier-1 `ArcSwap` reload, `SIGHUP` `NGN-E0401` safe listener-change guard,
//!   `SIGUSR1` log reopen, `SIGUSR2` `NGN-E0402` early-exit rollback preservation, `SIGQUIT`
//!   graceful drain, `SIGTERM` `fast` vs `graceful`)
//! - Pre-Tokio `ServerConf::daemon` mapping, atomic `PidFileGuard` handoff safety, `0600`
//!   `OverlayHandoff`, pure-Rust `SdNotify` (`NOTIFY_SOCKET`), and `RollbackRingBuffer`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nginora_cli::commands::{
    execute_acme, execute_api, execute_audit, execute_diff, execute_dump, execute_explain_route,
    execute_fmt, execute_reload, execute_test_config, execute_version,
};
use nginora_cli::{
    AcmeAction, AcmeArgs, ApiAction, ApiArgs, AuditArgs, Cli, Command, DefaultSnapshotBuilder,
    DiffArgs, DumpArgs, DumpFormat, ExplainRouteArgs, FmtArgs, LogReopenHandler,
    NginoraSignalWatch, OrchestratorOptions, OutputFormat, OverlayHandoff, PidFileGuard,
    ReloadArgs, ReloadError, RollbackRingBuffer, SdNotify, SignalAction, SignalEvent,
    SignalOrchestrator, apply_global_directives, build_pingora_opt, build_pingora_server_conf,
    posix_signal_for_action, process_is_alive, read_pid_file, verify_or_drop_privileges,
};
use nginora_config::{
    HeaderDirective, ListenConfig, LocationConfig, LocationModifier, NginoraConfig, ReloadTier,
    RuntimeOverlay, SecretString, ServerConfig, ShutdownSignalMode, WorkerProcesses,
};
use nix::sys::signal::Signal;
use pingora_core::server::{ShutdownSignal, ShutdownSignalWatch};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// 1. CLI Flag & Subcommand Parsing (`clap` 4.6)
// ============================================================================

#[test]
fn parses_all_nginx_dropin_flags() -> TestResult {
    let cli_v = Cli::try_parse_iter(["nginora", "-v"])?;
    assert!(cli_v.show_version);
    assert!(!cli_v.show_build_info);

    let cli_cap_v = Cli::try_parse_iter(["nginora", "-V"])?;
    assert!(cli_cap_v.show_build_info);

    let cli_test = Cli::try_parse_iter([
        "nginora",
        "-t",
        "-q",
        "--strict",
        "-p",
        "/var/nginora",
        "-c",
        "conf/edge.conf",
        "-g",
        "daemon off; worker_processes 4;",
    ])?;
    assert!(cli_test.test_config);
    assert!(cli_test.quiet);
    assert!(cli_test.strict);
    assert_eq!(
        cli_test.resolved_config_path(),
        std::path::Path::new("/var/nginora/conf/edge.conf")
    );
    assert_eq!(
        cli_test.global_directives.as_deref(),
        Some("daemon off; worker_processes 4;")
    );

    let cli_dump_t = Cli::try_parse_iter(["nginora", "-T", "-c", "/etc/nginora/nginora.conf"])?;
    assert!(cli_dump_t.test_and_dump);

    for (raw, expected) in [
        ("reload", SignalAction::Reload),
        ("stop", SignalAction::Stop),
        ("quit", SignalAction::Quit),
        ("reopen", SignalAction::Reopen),
        ("upgrade", SignalAction::Upgrade),
    ] {
        let parsed = Cli::try_parse_iter(["nginora", "-s", raw])?;
        assert_eq!(parsed.signal, Some(expected));
    }

    Ok(())
}

#[test]
fn parses_all_nginora_subcommands() -> TestResult {
    let fmt_cli = Cli::try_parse_iter(["nginora", "fmt", "--check", "a.conf"])?;
    assert!(matches!(fmt_cli.command, Some(Command::Fmt(ref a)) if a.check && a.files.len() == 1));

    let lint_cli = Cli::try_parse_iter(["nginora", "lint", "--strict", "--format", "json"])?;
    assert!(lint_cli.strict);
    assert!(
        matches!(lint_cli.command, Some(Command::Lint(ref a)) if a.format == OutputFormat::Json)
    );

    let audit_cli = Cli::try_parse_iter(["nginora", "audit", "-c", "edge.conf"])?;
    assert!(matches!(audit_cli.command, Some(Command::Audit(_))));

    let diff_cli = Cli::try_parse_iter([
        "nginora", "diff", "old.conf", "new.conf", "--format", "json",
    ])?;
    assert!(
        matches!(diff_cli.command, Some(Command::Diff(ref a)) if a.format == OutputFormat::Json)
    );

    // Verify `nginora dump` works both WITHOUT `--format` (defaults to json) and WITH `--format`.
    let dump_default = Cli::try_parse_iter(["nginora", "dump"])?;
    assert!(
        matches!(dump_default.command, Some(Command::Dump(ref a)) if a.format == DumpFormat::Json)
    );

    let dump_yaml = Cli::try_parse_iter(["nginora", "dump", "--format", "yaml"])?;
    assert!(
        matches!(dump_yaml.command, Some(Command::Dump(ref a)) if a.format == DumpFormat::Yaml)
    );

    let reload_cli = Cli::try_parse_iter(["nginora", "reload", "--reset-overlay"])?;
    assert!(matches!(reload_cli.command, Some(Command::Reload(ref a)) if a.reset_overlay));

    let upgrade_cli = Cli::try_parse_iter(["nginora", "upgrade"])?;
    assert!(matches!(upgrade_cli.command, Some(Command::Upgrade(_))));

    let acme_cli =
        Cli::try_parse_iter(["nginora", "acme", "renew", "--domain", "api.example.com"])?;
    assert!(matches!(
        acme_cli.command,
        Some(Command::Acme(AcmeArgs {
            action: AcmeAction::Renew {
                domain: Some(ref d),
                ..
            }
        })) if d == "api.example.com"
    ));

    let explain_cli = Cli::try_parse_iter([
        "nginora",
        "explain-route",
        "--host",
        "api.example.com",
        "--path",
        "/v1/items",
    ])?;
    assert!(matches!(
        explain_cli.command,
        Some(Command::ExplainRoute(_))
    ));

    let api_cli = Cli::try_parse_iter(["nginora", "api", "status"])?;
    assert!(matches!(
        api_cli.command,
        Some(Command::Api(ApiArgs {
            action: ApiAction::Status
        }))
    ));

    Ok(())
}

#[test]
fn version_flags_render_expected_metadata() -> TestResult {
    let cli_short = Cli::try_parse_iter(["nginora", "-v"])?;
    let mut out = Vec::new();
    execute_version(&cli_short, &mut out)?;
    let short_str = String::from_utf8(out)?;
    let expected_ver = format!("nginora/{} (pingora/0.9.1)", env!("CARGO_PKG_VERSION"));
    assert!(short_str.contains(&expected_ver));

    let cli_verbose = Cli::try_parse_iter(["nginora", "-V"])?;
    let mut v_out = Vec::new();
    execute_version(&cli_verbose, &mut v_out)?;
    let verbose_str = String::from_utf8(v_out)?;
    assert!(verbose_str.contains("pingora/0.9.1"));
    assert!(verbose_str.contains("TLS SNI support enabled"));
    assert!(verbose_str.contains("--prefix=/etc/nginora"));
    assert!(verbose_str.contains("--upgrade-sock=/run/nginora/upgrade.sock"));

    Ok(())
}

// ============================================================================
// 2. `-g` Global Directives, Pre-Tokio `ServerConf::daemon`, PID & `sd_notify`
// ============================================================================

#[test]
fn global_directives_and_pingora_server_conf_mapping() -> TestResult {
    let mut cfg = NginoraConfig::default();
    apply_global_directives(
        &mut cfg,
        "daemon on; worker_processes 6; pid run/test.pid; error_log logs/err.log info; \
         upgrade_sock run/up.sock; grace_period_seconds 15; graceful_shutdown_timeout_seconds 120; \
         shutdown_on_sigterm graceful; auto_upgrade_on_listener_change on;",
    )
    .map_err(|e| format!("{e:?}"))?;

    assert!(cfg.main.daemon);
    assert_eq!(cfg.main.worker_processes, WorkerProcesses::Count(6));
    assert_eq!(cfg.main.pid, "run/test.pid");
    assert_eq!(cfg.main.error_log.target, "logs/err.log");
    assert_eq!(cfg.main.error_log.level, "info");
    assert_eq!(cfg.main.grace_period_seconds, 15);
    assert_eq!(cfg.main.graceful_shutdown_timeout_seconds, 120);
    assert_eq!(cfg.main.shutdown_on_sigterm, ShutdownSignalMode::Graceful);
    assert!(cfg.main.auto_upgrade_on_listener_change);

    let prefix = std::path::Path::new("/srv/nginora");
    let server_conf = build_pingora_server_conf(&cfg, prefix);
    assert!(server_conf.daemon);
    assert_eq!(server_conf.threads, 6);
    assert_eq!(server_conf.pid_file, "/srv/nginora/run/test.pid");
    assert_eq!(server_conf.upgrade_sock, "/srv/nginora/run/up.sock");
    assert_eq!(
        server_conf.error_log.as_deref(),
        Some("/srv/nginora/logs/err.log")
    );
    assert_eq!(server_conf.grace_period_seconds, Some(15));
    assert_eq!(server_conf.graceful_shutdown_timeout_seconds, Some(120));

    let opt = build_pingora_opt(true, false);
    if cfg!(target_os = "linux") {
        assert!(opt.upgrade);
    } else {
        // Non-Linux platforms use SO_REUSEPORT parallel bind rather than Linux-only transfer_fd
        assert!(!opt.upgrade);
    }

    Ok(())
}

#[test]
fn pid_file_guard_respects_tier2_handoff_and_ownership() -> TestResult {
    let dir = TempDir::new()?;
    let pid_path = dir.path().join("nginora.pid");

    // Normal lifecycle: guard creates PID file and removes it on drop
    {
        let _guard = PidFileGuard::create(pid_path.clone(), 12345)?;
        assert_eq!(read_pid_file(&pid_path)?, 12345);
    }
    assert!(!pid_path.exists());

    // Tier-2 handoff: if new process overwrote PID file with PID 22222, old process dropping guard
    // MUST NOT delete the new process's PID file even without mark_handed_off!
    {
        let _old_guard = PidFileGuard::create(pid_path.clone(), 11111)?;
        nginora_cli::write_pid_file_atomic(&pid_path, 22222)?;
    }
    assert!(pid_path.exists());
    assert_eq!(read_pid_file(&pid_path)?, 22222);

    // Explicit mark_handed_off preserves PID file even if PID matches
    let _ = fs::remove_file(&pid_path);
    {
        let guard = PidFileGuard::create(pid_path.clone(), 33333)?;
        guard.mark_handed_off();
    }
    assert!(pid_path.exists());
    assert!(process_is_alive(i32::try_from(std::process::id())?));

    Ok(())
}

#[test]
fn overlay_handoff_enforces_0600_permissions_and_roundtrips() -> TestResult {
    let dir = TempDir::new()?;
    let handoff_path = dir.path().join("upgrade-overlay.json");

    let mut overlay = RuntimeOverlay::default();
    overlay.waf_mode_overrides.insert(
        "server:api.example.com".to_owned(),
        nginora_config::WafMode::Challenge,
    );

    OverlayHandoff::write_atomic_0600(&handoff_path, &overlay)?;
    let meta = fs::metadata(&handoff_path)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let loaded = OverlayHandoff::load_optional(&handoff_path, true)?;
    assert_eq!(loaded, Some(overlay));
    assert!(!handoff_path.exists());

    Ok(())
}

#[test]
fn sd_notify_delivers_ready_reloading_stopping_and_mainpid() -> TestResult {
    // Always verify exact wire payload formatting and unset-env no-op behavior
    assert!(SdNotify::format_reloading_payload().starts_with("RELOADING=1\nMONOTONIC_USEC="));
    assert_eq!(
        SdNotify::format_mainpid_ready_payload(4242),
        "MAINPID=4242\nREADY=1\n"
    );
    assert!(!SdNotify::default().notify_ready()?);

    let dir = TempDir::new()?;
    let sock_path = dir.path().join("notify.sock");
    let receiver = match UnixDatagram::bind(&sock_path) {
        Ok(sock) => sock,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            // Sandboxed test runner blocks raw AF_UNIX socket syscalls; payload & no-op assertions passed.
            return Ok(());
        }
        Err(err) => return Err(Box::new(err)),
    };
    receiver.set_read_timeout(Some(Duration::from_secs(2)))?;

    let notifier = SdNotify::with_socket(sock_path.to_string_lossy().into_owned());

    match notifier.notify_ready() {
        Ok(sent) => assert!(sent),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => return Err(Box::new(err)),
    }
    let mut buf = [0_u8; 256];
    let n1 = receiver.recv(&mut buf)?;
    let msg1 = std::str::from_utf8(buf.get(..n1).ok_or("slice")?)?;
    assert_eq!(msg1, "READY=1\n");

    assert!(notifier.notify_reloading()?);
    let n2 = receiver.recv(&mut buf)?;
    let msg2 = std::str::from_utf8(buf.get(..n2).ok_or("slice")?)?;
    assert!(msg2.starts_with("RELOADING=1\nMONOTONIC_USEC="));

    assert!(notifier.notify_mainpid_ready(4242)?);
    let n3 = receiver.recv(&mut buf)?;
    let msg3 = std::str::from_utf8(buf.get(..n3).ok_or("slice")?)?;
    assert_eq!(msg3, "MAINPID=4242\nREADY=1\n");

    assert!(notifier.notify_stopping()?);
    let n4 = receiver.recv(&mut buf)?;
    let msg4 = std::str::from_utf8(buf.get(..n4).ok_or("slice")?)?;
    assert_eq!(msg4, "STOPPING=1\n");

    Ok(())
}

#[test]
fn rollback_ring_buffer_bounds_capacity_and_resolves_targets() -> TestResult {
    let mut ring = RollbackRingBuffer::new(3);
    for epoch in 1_u64..=5 {
        let mut cfg = NginoraConfig::default();
        cfg.main.grace_period_seconds = epoch * 10;
        ring.push(
            epoch,
            ReloadTier::Tier1Soft,
            Arc::new(cfg),
            RuntimeOverlay::default(),
        );
    }

    assert_eq!(ring.len(), 3);
    assert!(ring.find_epoch(1).is_none());
    assert!(ring.find_epoch(2).is_none());
    assert_eq!(
        ring.current().map(|e| e.meta.epoch),
        Some(5),
        "latest epoch should be 5"
    );
    assert_eq!(
        ring.previous().map(|e| e.meta.epoch),
        Some(4),
        "previous epoch should be 4"
    );

    let prev = ring.resolve_rollback_target(None)?;
    assert_eq!(prev.meta.epoch, 4);
    assert_eq!(prev.base_config.main.grace_period_seconds, 40);

    let specific = ring.resolve_rollback_target(Some(3))?;
    assert_eq!(specific.meta.epoch, 3);
    assert_eq!(specific.base_config.main.grace_period_seconds, 30);

    assert!(ring.resolve_rollback_target(Some(1)).is_err());
    Ok(())
}

#[test]
fn posix_signal_mapping_and_privilege_noop_check() -> TestResult {
    assert_eq!(
        posix_signal_for_action(SignalAction::Reload).0,
        Signal::SIGHUP
    );
    assert_eq!(
        posix_signal_for_action(SignalAction::Stop).0,
        Signal::SIGTERM
    );
    assert_eq!(
        posix_signal_for_action(SignalAction::Quit).0,
        Signal::SIGQUIT
    );
    assert_eq!(
        posix_signal_for_action(SignalAction::Reopen).0,
        Signal::SIGUSR1
    );
    assert_eq!(
        posix_signal_for_action(SignalAction::Upgrade).0,
        Signal::SIGUSR2
    );

    let mut cfg = NginoraConfig::default();
    cfg.main.user = Some("nonexistent_nginora_test_user".to_owned());
    if nix::unistd::Uid::effective().is_root() || nix::unistd::Uid::current().is_root() {
        // When running as root (e.g. root container CI), resolve_privilege_target rejects unknown
        // users cleanly with PrivilegeDrop without mutating the test runner's real UID.
        assert!(matches!(
            verify_or_drop_privileges(&cfg),
            Err(nginora_cli::LifecycleError::PrivilegeDrop(_))
        ));
    } else {
        // When running unprivileged inside cargo test, verify_or_drop_privileges safely skips setuid.
        let outcome = verify_or_drop_privileges(&cfg)?;
        assert!(matches!(
            outcome,
            nginora_cli::PrivilegeOutcome::SkippedUnprivileged { .. }
        ));
    }

    Ok(())
}

// ============================================================================
// 3. `NginoraSignalWatch` (`ShutdownSignalWatch`) & `SignalOrchestrator`
// ============================================================================

struct CountingLogReopen(Arc<AtomicUsize>);

impl LogReopenHandler for CountingLogReopen {
    fn reopen_logs(&self, _config: &NginoraConfig) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

#[tokio::test]
async fn signal_watch_handles_sighup_sigusr1_rollback_and_sigquit_graceful() -> TestResult {
    let dir = TempDir::new()?;
    let conf_path = dir.path().join("nginora.conf");
    // Empty config parses cleanly under both Stage-0 stub and full nginora-config compiler
    fs::write(&conf_path, "")?;

    let notify_sock_path = dir.path().join("notify.sock");
    let sd_notify = if let Ok(notify_rx) = UnixDatagram::bind(&notify_sock_path) {
        let _ = notify_rx.set_nonblocking(true);
        SdNotify::with_socket(notify_sock_path.to_string_lossy().into_owned())
    } else {
        SdNotify::default()
    };

    let reopen_counter = Arc::new(AtomicUsize::new(0));
    let pid_handoff = Arc::new(AtomicBool::new(false));
    let opts = OrchestratorOptions::new(conf_path.clone(), dir.path().to_path_buf());

    let orchestrator = SignalOrchestrator::with_hooks(
        opts,
        NginoraConfig::default(),
        RuntimeOverlay::default(),
        sd_notify,
        pid_handoff,
        Arc::new(DefaultSnapshotBuilder),
        Arc::new(CountingLogReopen(Arc::clone(&reopen_counter))),
    )?;

    assert_eq!(orchestrator.active_snapshot().epoch, 1);

    let (watch, sig_tx) = NginoraSignalWatch::with_channel(Arc::clone(&orchestrator), false);

    // Spawn `ShutdownSignalWatch::recv()` just like Pingora's `Server::main_loop` does!
    let watch_task = tokio::spawn(async move { watch.recv().await });

    // 1. Send SIGHUP -> Tier-1 ArcSwap soft reload (advances Epoch 1 -> Epoch 2 without exiting!)
    sig_tx.send(SignalEvent::Hangup).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while orchestrator.active_snapshot().epoch < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(orchestrator.active_snapshot().epoch, 2);
    assert!(!watch_task.is_finished());

    // 2. Write malformed syntax to disk and send SIGHUP -> reload must fail and preserve Epoch 2!
    fs::write(&conf_path, "http { unclosed_block ")?;
    sig_tx.send(SignalEvent::Hangup).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while orchestrator.reload_counters().1 < 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        orchestrator.active_snapshot().epoch,
        2,
        "broken config on SIGHUP must leave Epoch 2 completely untouched"
    );
    assert_eq!(orchestrator.reload_counters(), (1, 1));

    // 3. Deterministic rollback from Epoch 2 back to Epoch 1's IR (commits as Epoch 3)
    let rb_outcome = orchestrator.rollback(Some(1)).await?;
    assert_eq!(rb_outcome.epoch, 3);
    assert_eq!(rb_outcome.previous_epoch, 2);
    assert_eq!(orchestrator.active_snapshot().epoch, 3);

    // 4. Send SIGUSR1 -> log reopen executes in-place without terminating Pingora loop
    sig_tx.send(SignalEvent::User1ReopenLogs).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while orchestrator.reopen_count() < 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(reopen_counter.load(Ordering::Acquire), 1);
    assert_eq!(orchestrator.reopen_count(), 1);
    assert!(!watch_task.is_finished());

    // 5. Send SIGQUIT -> Nginx graceful shutdown (`ShutdownSignal::GracefulTerminate`, NOT upgrade!)
    sig_tx.send(SignalEvent::QuitGraceful).await?;
    let shutdown_sig = watch_task.await?;
    assert!(matches!(shutdown_sig, ShutdownSignal::GracefulTerminate));

    Ok(())
}

#[tokio::test]
async fn sigterm_respects_fast_vs_graceful_mode_and_tier2_guards_work() -> TestResult {
    let dir = TempDir::new()?;
    let conf_path = dir.path().join("nginora.conf");
    fs::write(&conf_path, "")?;

    // Case A: Default `shutdown_on_sigterm fast;` -> FastShutdown
    let orch_fast = SignalOrchestrator::bootstrap(
        OrchestratorOptions::new(conf_path.clone(), dir.path().to_path_buf()),
        NginoraConfig::default(),
        RuntimeOverlay::default(),
        SdNotify::default(),
        Arc::new(AtomicBool::new(false)),
    )?;
    let sig_fast = orch_fast.process_signal_event(SignalEvent::Terminate).await;
    assert!(matches!(sig_fast, Some(ShutdownSignal::FastShutdown)));

    // Case B: `shutdown_on_sigterm graceful;` -> GracefulTerminate
    let mut graceful_cfg = NginoraConfig::default();
    graceful_cfg.main.shutdown_on_sigterm = ShutdownSignalMode::Graceful;
    let orch_graceful = SignalOrchestrator::bootstrap(
        OrchestratorOptions::new(conf_path.clone(), dir.path().to_path_buf()),
        graceful_cfg,
        RuntimeOverlay::default(),
        SdNotify::default(),
        Arc::new(AtomicBool::new(false)),
    )?;
    let sig_graceful = orch_graceful
        .process_signal_event(SignalEvent::Terminate)
        .await;
    assert!(matches!(
        sig_graceful,
        Some(ShutdownSignal::GracefulTerminate)
    ));

    // Case C: Tier-2 listener change on SIGHUP returns NGN-E0401 without dropping Epoch 1
    let mut initial_with_8080 = NginoraConfig::default();
    initial_with_8080.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:8080".to_owned(),
            ..ListenConfig::default()
        }],
        ..ServerConfig::default()
    });
    let orch_tier2 = SignalOrchestrator::bootstrap(
        OrchestratorOptions::new(conf_path.clone(), dir.path().to_path_buf()),
        initial_with_8080,
        RuntimeOverlay::default(),
        SdNotify::default(),
        Arc::new(AtomicBool::new(false)),
    )?;
    // Disk config is empty (no 8080 listener) -> listener binding changed -> Tier2Required (E0401)
    let err = orch_tier2.reload_from_disk(false).await;
    assert!(matches!(
        err,
        Err(ReloadError::Tier2Required {
            code: nginora_config::DiagnosticCode::E0401,
            ..
        })
    ));
    assert_eq!(orch_tier2.active_snapshot().epoch, 1);

    // Case D: SIGUSR2 upgrade when replacement binary fails immediately (`/usr/bin/false`) emits
    // NGN-E0402 and preserves old process (`process_signal_event` returns `None`)!
    let mut bad_upgrade_opts =
        OrchestratorOptions::new(conf_path.clone(), dir.path().to_path_buf());
    bad_upgrade_opts.binary_path = Some(std::path::PathBuf::from("/usr/bin/false"));
    bad_upgrade_opts.upgrade_child_check_delay = Duration::from_millis(80);
    let pid_handoff_flag = Arc::new(AtomicBool::new(false));
    let orch_bad_up = SignalOrchestrator::bootstrap(
        bad_upgrade_opts,
        NginoraConfig::default(),
        RuntimeOverlay::default(),
        SdNotify::default(),
        Arc::clone(&pid_handoff_flag),
    )?;
    let upgrade_res = orch_bad_up.initiate_tier2_upgrade().await;
    assert!(matches!(
        upgrade_res,
        Err(ReloadError::UpgradeFailed {
            code: nginora_config::DiagnosticCode::E0402,
            ..
        })
    ));
    assert!(!pid_handoff_flag.load(Ordering::Acquire));
    assert!(
        orch_bad_up
            .process_signal_event(SignalEvent::User2Upgrade)
            .await
            .is_none()
    );

    Ok(())
}

// ============================================================================
// 4. Subcommands: `fmt`, `-t`, `-T`, `audit`, `diff`, `dump`, `explain-route`, `api`, `acme`
// ============================================================================

#[test]
fn fmt_test_dump_diff_and_secret_redaction() -> TestResult {
    let dir = TempDir::new()?;

    // 1. `nginora fmt` formats messy `.conf` via `nginora-ast`
    let messy_path = dir.path().join("messy.conf");
    fs::write(
        &messy_path,
        "worker_processes   auto;\nevents{worker_connections 1024;}\n",
    )?;
    let fmt_cli = Cli::try_parse_iter(["nginora", "fmt", &messy_path.to_string_lossy()])?;
    let mut fmt_out = Vec::new();
    execute_fmt(
        &fmt_cli,
        &FmtArgs {
            files: vec![messy_path.clone()],
            check: false,
            write: false,
        },
        &mut fmt_out,
    )?;
    let formatted_str = String::from_utf8(fmt_out)?;
    assert!(formatted_str.contains("worker_processes auto;"));
    assert!(formatted_str.contains("worker_connections 1024;"));

    // 2. `-T` include expansion + secret redaction
    let inc_dir = dir.path().join("conf.d");
    fs::create_dir_all(&inc_dir)?;
    fs::write(
        inc_dir.join("secret.conf"),
        "    ssl_certificate_key /etc/ssl/private/super-secret.key;\n    dns_token cf_live_token_123;\n",
    )?;
    let root_conf = dir.path().join("root.conf");
    fs::write(&root_conf, "include conf.d/*.conf;\n")?;

    let expanded = nginora_cli::diagnostics::expand_and_redact_conf_file(&root_conf, dir.path())
        .map_err(|e| format!("{e:?}"))?;
    assert!(expanded.contains("ssl_certificate_key \"[REDACTED]\";"));
    assert!(expanded.contains("dns_token \"[REDACTED]\";"));
    assert!(!expanded.contains("super-secret.key"));
    assert!(!expanded.contains("cf_live_token_123"));

    // 3. `-t` & `dump` with `-g` overrides
    let empty_conf = dir.path().join("clean.conf");
    fs::write(&empty_conf, "")?;
    let t_cli = Cli::try_parse_iter([
        "nginora",
        "-t",
        "-c",
        &empty_conf.to_string_lossy(),
        "-g",
        "worker_processes 2;",
    ])?;
    let mut t_stdout = Vec::new();
    let mut t_stderr = Vec::new();
    execute_test_config(&t_cli, false, &mut t_stdout, &mut t_stderr)?;
    let stderr_str = String::from_utf8(t_stderr)?;
    assert!(stderr_str.contains("syntax is ok"));
    assert!(stderr_str.contains("test is successful"));

    let mut dump_out = Vec::new();
    execute_dump(
        &t_cli,
        &DumpArgs {
            format: DumpFormat::Json,
        },
        &mut dump_out,
    )?;
    let dumped_json = String::from_utf8(dump_out)?;
    assert!(dumped_json.contains("\"schema_version\": \"1.0\""));

    // Verify SecretString redaction in JSON dump
    let cfg_with_secret = NginoraConfig {
        acme: Some(nginora_config::AcmeConfig {
            dns_token: Some(SecretString::new("top-secret-token")),
            ..nginora_config::AcmeConfig::default()
        }),
        ..NginoraConfig::default()
    };
    let serialized = serde_json::to_string(&cfg_with_secret)?;
    assert!(serialized.contains("[REDACTED]"));
    assert!(!serialized.contains("top-secret-token"));

    // 4. `nginora diff`
    let conf_b = dir.path().join("clean_b.conf");
    fs::write(&conf_b, "")?;
    let mut diff_out = Vec::new();
    execute_diff(
        &t_cli,
        &DiffArgs {
            old_config: empty_conf.clone(),
            new_config: conf_b,
            format: OutputFormat::Json,
        },
        &mut diff_out,
    )?;
    let diff_json = String::from_utf8(diff_out)?;
    assert!(diff_json.contains("\"tier\": \"tier1_soft\""));

    // 5. `nginora audit`
    let mut audit_out = Vec::new();
    let mut audit_err = Vec::new();
    execute_audit(
        &t_cli,
        &AuditArgs {
            format: OutputFormat::Json,
        },
        true,
        &mut audit_out,
        &mut audit_err,
    )?;
    assert!(String::from_utf8(audit_out)?.contains("\"valid\": true"));

    Ok(())
}

#[test]
fn supplementary_audit_catches_add_header_wipe_and_trailing_slash_trap() {
    let mut cfg = NginoraConfig::default();
    cfg.http.add_headers.push(HeaderDirective {
        name: "X-Frame-Options".to_owned(),
        value: "DENY".to_owned(),
        always: true,
        inherit: false,
    });
    cfg.http.servers.push(ServerConfig {
        server_names: vec!["api.example.com".to_owned()],
        locations: vec![LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/api/".to_owned(),
            proxy_pass: Some("http://backend/v1".to_owned()),
            add_headers: vec![HeaderDirective {
                name: "X-Local".to_owned(),
                value: "1".to_owned(),
                always: false,
                inherit: false,
            }],
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });

    let diags =
        nginora_cli::diagnostics::collect_audit_diagnostics(&nginora_config::CompileOutput {
            config: cfg,
            diagnostics: Vec::new(),
        });
    assert!(
        diags
            .iter()
            .any(|d| d.code == nginora_config::DiagnosticCode::W0201)
    );
    assert!(
        diags
            .iter()
            .any(|d| d.code == nginora_config::DiagnosticCode::W0205)
    );
}

#[test]
fn explain_route_integrates_with_nginora_router() -> TestResult {
    let dir = TempDir::new()?;
    let conf_path = dir.path().join("empty.conf");
    fs::write(&conf_path, "")?;

    let cli = Cli::try_parse_iter(["nginora", "-c", &conf_path.to_string_lossy()])?;
    let mut out = Vec::new();
    execute_explain_route(
        &cli,
        &ExplainRouteArgs {
            host: "api.example.com".to_owned(),
            path: "/v1/orders?limit=5".to_owned(),
            method: "GET".to_owned(),
            scheme: "https".to_owned(),
            port: Some(443),
            format: OutputFormat::Json,
        },
        &mut out,
    )?;
    let json = String::from_utf8(out)?;
    assert!(json.contains("\"normalized_host\": \"api.example.com\""));
    assert!(json.contains("\"normalized_uri\": \"/v1/orders\""));
    assert!(json.contains("\"args\": \"limit=5\""));
    Ok(())
}

#[tokio::test]
async fn admin_uds_client_powers_reload_acme_and_api_subcommands() -> TestResult {
    // Part A: Always verify HTTP/1.1 framing, Bearer auth, ETag, Content-Length, and chunked body
    // decoding over an in-memory DuplexStream (works even in strict socket-blocking sandboxes!).
    {
        let client = nginora_cli::AdminClient::new(nginora_cli::AdminEndpoint::Unix(
            std::path::PathBuf::from("/run/nginora/admin.sock"),
        ))
        .with_bearer_token(Some("test-token-123".to_owned()));

        let (mut client_io, mut server_io) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move {
            let mut buf = vec![0_u8; 1024];
            let n = server_io.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
            assert!(req.contains("POST /v1/config/reload HTTP/1.1"));
            assert!(req.contains("Authorization: Bearer test-token-123"));
            let chunked = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n",
                "ETag: \"7\"\r\n\r\n",
                "19\r\n",
                "{\"epoch\":7,\"status\":\"ok\"}\r\n",
                "0\r\n\r\n"
            );
            let _ = server_io.write_all(chunked.as_bytes()).await;
            let _ = server_io.shutdown().await;
        });

        let resp = client
            .request_over_io(&mut client_io, "POST", "/v1/config/reload", Some("{}"))
            .await?;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.etag.as_deref(), Some("\"7\""));
        assert_eq!(resp.body, "{\"epoch\":7,\"status\":\"ok\"}");
        srv.await?;
    }

    // Part B: Full Unix Domain Socket end-to-end subcommand test when AF_UNIX bind is permitted
    let dir = tempfile::Builder::new()
        .prefix("ngn-uds-")
        .tempdir_in("/tmp")?;
    let sock_path = dir.path().join("admin.sock");
    let conf_path = dir.path().join("nginora.conf");
    fs::write(&conf_path, "")?;

    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => return Err(err.into()),
    };

    let server_task = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = vec![0_u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
            let body = if req_text.contains("POST /v1/config/reload") {
                "{\"epoch\":2,\"tier\":\"tier1_soft\",\"duration_ms\":1.2}"
            } else if req_text.contains("POST /v1/certs/api.example.com/renew") {
                "{\"domain\":\"api.example.com\",\"status\":\"completed\"}"
            } else {
                "{\"status\":\"ok\",\"epoch\":2}"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"2\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let endpoint_arg = format!("unix:{}", sock_path.display());
    let cli = Cli::try_parse_iter([
        "nginora",
        "-c",
        &conf_path.to_string_lossy(),
        "--admin-endpoint",
        &endpoint_arg,
    ])?;

    // 1. Synchronous `reload` over UDS
    let mut reload_out = Vec::new();
    let mut reload_err = Vec::new();
    match execute_reload(
        &cli,
        &ReloadArgs {
            reset_overlay: false,
            format: OutputFormat::Json,
        },
        &mut reload_out,
        &mut reload_err,
    )
    .await
    {
        Ok(()) => {}
        Err(nginora_cli::CliError::AdminApi(ref msg))
            if msg.contains("Operation not permitted") =>
        {
            server_task.abort();
            return Ok(());
        }
        Err(err) => {
            server_task.abort();
            return Err(err.into());
        }
    }
    assert!(String::from_utf8(reload_out)?.contains("\"epoch\":2"));

    // 2. `acme renew --domain api.example.com` over UDS
    let mut acme_out = Vec::new();
    execute_acme(
        &cli,
        &AcmeArgs {
            action: AcmeAction::Renew {
                domain: Some("api.example.com".to_owned()),
                format: OutputFormat::Json,
            },
        },
        &mut acme_out,
    )
    .await?;
    assert!(String::from_utf8(acme_out)?.contains("\"domain\":\"api.example.com\""));

    // 3. `api health` over UDS
    let mut api_out = Vec::new();
    execute_api(
        &cli,
        &ApiArgs {
            action: ApiAction::Health,
        },
        &mut api_out,
    )
    .await?;
    assert!(String::from_utf8(api_out)?.contains("\"status\":\"ok\""));

    server_task.await?;
    Ok(())
}
