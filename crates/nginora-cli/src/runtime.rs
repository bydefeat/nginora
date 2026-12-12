//! Pingora `Server` bootstrap, pre-Tokio daemonization, post-bind `sd_notify` readiness, and full
//! Data Plane (`nginora-proxy` `ProxyRuntimeEngine` + `SnapshotCompiler`) + Control Plane
//! (`nginora-admin`) + Observability (`nginora-telemetry`) + ACME wiring.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use nginora_acme::Http01ChallengeMap;
use nginora_admin::{
    AcmeRenewResponse, AdminApiConfig, AdminError, CachePurgeRequest,
    CertSummary as AdminCertSummary, CertUploadRequest, ControlPlaneCoordinator,
    DefaultRuntimeHooks, IsolatedAdminRuntime, RuntimeHooks, spawn_isolated_admin_runtime,
};
use nginora_config::{Diagnostic, DiagnosticCode, NginoraConfig, ReloadTier, RuntimeOverlay};
use nginora_proxy::{
    CertSource, CertStore, CompiledCert, ProxyRuntimeEngine, RuntimeSnapshot, SnapshotCompiler,
};
use nginora_telemetry::{MetricsServer, TelemetryHandle};
use pingora_core::prelude::background_service;
use pingora_core::server::{RunArgs, Server, ShutdownWatch};
use pingora_core::services::{ServiceReadyNotifier, background::BackgroundService};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

use crate::args::{Cli, active_tls_backend};
use crate::commands::CliError;
use crate::lifecycle::{
    OverlayHandoff, PidFileGuard, SdNotify, build_pingora_opt, build_pingora_server_conf,
    resolve_prefix_path, verify_or_drop_privileges,
};
use crate::signal::{
    LogReopenHandler, NginoraSignalWatch, OrchestratorOptions, SignalOrchestrator, SnapshotBuilder,
    load_and_validate_blocking,
};

/// Non-blocking bridge forwarding `SIGUSR1` (`LogReopenHandler::reopen_logs`) to the async
/// [`TelemetryHandle::reopen_logs`] writer task.
struct TelemetryLogReopenBridge {
    reopen_tx: mpsc::Sender<()>,
}

impl LogReopenHandler for TelemetryLogReopenBridge {
    fn reopen_logs(&self, _config: &NginoraConfig) -> Result<(), String> {
        match self.reopen_tx.try_send(()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(())) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(())) => {
                Err("telemetry access_log reopen channel is closed".to_owned())
            }
        }
    }
}

/// Synchronously compiles all file-backed `ssl_certificate` / `ssl_certificate_key` pairs in
/// `config` (resolving relative paths against `prefix`) and atomically updates
/// `compiler.cert_store`.
///
/// Must only be called before Tokio runtime startup or inside `tokio::task::spawn_blocking`.
fn reload_file_certificates_sync(
    compiler: &SnapshotCompiler,
    config: &NginoraConfig,
    prefix: &Path,
) -> Result<usize, Diagnostic> {
    let reject_any = config.http.servers.iter().any(|s| s.ssl.reject_handshake);
    let mut next_store = CertStore::new(reject_any);
    let mut loaded_count = 0_usize;

    for srv in &config.http.servers {
        if let (Some(cert_raw), Some(key_secret)) = (&srv.ssl.certificate, &srv.ssl.certificate_key)
        {
            let cert_path = resolve_prefix_path(prefix, cert_raw);
            let key_path = resolve_prefix_path(prefix, key_secret.expose());

            let cert_bytes = std::fs::read(&cert_path).map_err(|err| {
                Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "failed to read ssl_certificate '{}': {err}",
                        cert_path.display()
                    ),
                    None,
                    Some("verify certificate path and permissions".to_owned()),
                )
            })?;
            let key_bytes = std::fs::read(&key_path).map_err(|err| {
                Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "failed to read ssl_certificate_key '{}': {err}",
                        key_path.display()
                    ),
                    None,
                    Some("verify private key path and permissions".to_owned()),
                )
            })?;

            let is_default = srv.listens.iter().any(|l| l.default_server);
            let compiled = CompiledCert::from_pem_bytes(
                &cert_bytes,
                &key_bytes,
                CertSource::File,
                &srv.server_names,
                srv.ssl.verify_client.clone(),
            )
            .map_err(|err| {
                Diagnostic::error(
                    DiagnosticCode::E0103,
                    format!(
                        "invalid TLS PEM material in '{}': {err}",
                        cert_path.display()
                    ),
                    None,
                    None,
                )
            })?;

            next_store.insert(Arc::new(compiled), is_default);
            loaded_count = loaded_count.saturating_add(1);
        }
    }

    compiler.cert_store.store(Arc::new(next_store));
    Ok(loaded_count)
}

/// [`SnapshotBuilder`] wired to `nginora_proxy::SnapshotCompiler` so Tier-1 `SIGHUP` reloads and
/// rollbacks reconcile warm `UpstreamPool`s, `CacheManager` zones, `FastCgiClient` keepalives,
/// WAF GCRA rate-limit shards, and TLS `CertStore` atomically on `spawn_blocking`.
struct ProxySnapshotBuilder {
    compiler: SnapshotCompiler,
    telemetry: Arc<TelemetryHandle>,
    prefix: PathBuf,
}

impl SnapshotBuilder for ProxySnapshotBuilder {
    fn build_snapshot(
        &self,
        epoch: u64,
        base_config: &NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: Option<&RuntimeSnapshot>,
    ) -> Result<RuntimeSnapshot, Vec<Diagnostic>> {
        if let Err(diag) = reload_file_certificates_sync(&self.compiler, base_config, &self.prefix)
        {
            self.telemetry
                .metrics
                .record_config_reload(ReloadTier::Tier1Soft, false);
            return Err(vec![diag]);
        }

        match self
            .compiler
            .compile_sync(epoch, base_config, overlay, previous)
        {
            Ok(snap) => {
                self.telemetry.metrics.set_snapshot_epoch(epoch);
                self.telemetry
                    .metrics
                    .record_config_reload(ReloadTier::Tier1Soft, true);
                Ok(snap)
            }
            Err(err) => {
                self.telemetry
                    .metrics
                    .record_config_reload(ReloadTier::Tier1Soft, false);
                Err(vec![Diagnostic::error(
                    DiagnosticCode::E0103,
                    err.to_string(),
                    None,
                    None,
                )])
            }
        }
    }
}

/// [`RuntimeHooks`] bridging `nginora-admin` Control Plane endpoints (`/v1/config/reload`,
/// `/v1/metrics`, `/v1/status`, `/v1/certs`, `/v1/cache/purge`) directly to `ProxyRuntimeEngine`.
struct ProxyAdminRuntimeHooks {
    compiler: SnapshotCompiler,
    telemetry: Arc<TelemetryHandle>,
    active_requests: Arc<AtomicU64>,
    prefix: PathBuf,
    fallback: DefaultRuntimeHooks,
}

impl RuntimeHooks for ProxyAdminRuntimeHooks {
    fn compile_snapshot(
        &self,
        epoch: u64,
        effective_config: NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, AdminError> {
        reload_file_certificates_sync(&self.compiler, &effective_config, &self.prefix)
            .map_err(|diag| AdminError::validation(diag.code.as_str(), diag.message, Vec::new()))?;

        let snap = self
            .compiler
            .compile_sync(epoch, &effective_config, overlay, Some(previous))
            .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))?;

        self.telemetry.metrics.set_snapshot_epoch(epoch);
        self.telemetry
            .metrics
            .record_config_reload(ReloadTier::Tier1Soft, true);
        Ok(snap)
    }

    fn active_connections(&self) -> u64 {
        self.active_requests.load(Ordering::Relaxed)
    }

    fn tls_backend(&self) -> &'static str {
        active_tls_backend()
    }

    fn metrics_text(&self, _snapshot: &RuntimeSnapshot) -> String {
        self.telemetry
            .encode_prometheus_metrics()
            .unwrap_or_default()
    }

    fn list_certs(&self) -> Vec<AdminCertSummary> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.compiler
            .cert_store
            .load()
            .summaries(now_unix)
            .into_iter()
            .map(convert_cert_summary)
            .collect()
    }

    fn upload_cert(&self, req: &CertUploadRequest) -> Result<AdminCertSummary, AdminError> {
        let compiled = CompiledCert::from_pem_bytes(
            req.fullchain_pem.as_bytes(),
            req.privkey_pem.expose().as_bytes(),
            CertSource::Api,
            &req.domains,
            None,
        )
        .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))?;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let summary = convert_cert_summary(compiled.summary(now_unix));
        let next_store = self
            .compiler
            .cert_store
            .load()
            .with_upserted_cert(Arc::new(compiled), false);
        self.compiler.cert_store.store(Arc::new(next_store));
        Ok(summary)
    }

    fn trigger_acme_renew(
        &self,
        snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        self.fallback.trigger_acme_renew(snapshot, domain)
    }

    fn purge_cache(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &CachePurgeRequest,
    ) -> Result<u64, AdminError> {
        if !snapshot.config.http.cache_zones.contains_key(&req.zone) {
            return Err(AdminError::not_found(format!(
                "cache zone '{}' not found",
                req.zone
            )));
        }
        if req.key.is_none() && req.prefix.is_none() {
            return Err(AdminError::bad_request(
                "cache purge requires either 'key' or 'prefix'",
            ));
        }
        Ok(self
            .compiler
            .cache_manager
            .purge(&req.zone, req.key.as_deref(), req.prefix.as_deref())
            .unwrap_or(0))
    }
}

fn convert_cert_summary(src: nginora_proxy::CertSummary) -> AdminCertSummary {
    let source_label = match src.source {
        CertSource::File => "file",
        CertSource::Acme => "acme",
        CertSource::Api => "api",
    };
    AdminCertSummary {
        domains: src.domains,
        issuer: src.issuer,
        not_after: src.not_after,
        source: source_label.to_owned(),
        days_remaining: src.days_remaining,
    }
}

/// Loads optional pre-seeded ACME HTTP-01 challenges from `NGINORA_ACME_HTTP01_SEED_FILE` (used by
/// declarative conformance tests and offline staging suites).
pub fn load_acme_http01_seed_from_env() -> Result<Http01ChallengeMap, CliError> {
    let map = Http01ChallengeMap::new();
    let Some(seed_path) = std::env::var_os("NGINORA_ACME_HTTP01_SEED_FILE") else {
        return Ok(map);
    };
    let path = PathBuf::from(seed_path);
    if !path.exists() {
        return Ok(map);
    }
    let raw = std::fs::read(&path).map_err(|e| {
        CliError::Io(format!(
            "failed to read NGINORA_ACME_HTTP01_SEED_FILE '{}': {e}",
            path.display()
        ))
    })?;
    let pairs: BTreeMap<String, String> = serde_json::from_slice(&raw).map_err(|e| {
        CliError::Validation(format!(
            "invalid JSON in NGINORA_ACME_HTTP01_SEED_FILE '{}': {e}",
            path.display()
        ))
    })?;
    for (token, auth) in pairs {
        map.insert(token, auth);
    }
    Ok(map)
}

fn resolve_admin_config_paths(admin: &AdminApiConfig, prefix: &Path) -> AdminApiConfig {
    let mut resolved = admin.clone();
    if let Some(uds_rel) = resolved.listen.strip_prefix("unix:") {
        let full = resolve_prefix_path(prefix, uds_rel.trim());
        resolved.listen = format!("unix:{}", full.display());
    }
    if let Some(overlay) = &resolved.overlay_state_file {
        resolved.overlay_state_file = Some(
            resolve_prefix_path(prefix, overlay)
                .to_string_lossy()
                .into_owned(),
        );
    }
    if let Some(audit) = &resolved.audit_log {
        resolved.audit_log = Some(
            resolve_prefix_path(prefix, audit)
                .to_string_lossy()
                .into_owned(),
        );
    }
    resolved
}

/// Post-bootstrap Pingora [`BackgroundService`] executing strictly AFTER `Server::run` has
/// completed pre-Tokio `daemonize()` and listener socket inheritance/binding.
struct PostBootstrapLifecycleService {
    config: NginoraConfig,
    config_path: PathBuf,
    prefix: PathBuf,
    pid_path: PathBuf,
    upgrade_mode: bool,
    sd_notify: SdNotify,
    orchestrator: Arc<SignalOrchestrator>,
    compiler: SnapshotCompiler,
    telemetry: Arc<TelemetryHandle>,
    active_requests: Arc<AtomicU64>,
    reopen_rx: Mutex<Option<mpsc::Receiver<()>>>,
    pid_guard_slot: Arc<Mutex<Option<PidFileGuard>>>,
    pid_handoff_flag: Arc<AtomicBool>,
}

#[async_trait]
impl BackgroundService for PostBootstrapLifecycleService {
    async fn start_with_ready_notifier(
        &self,
        mut shutdown: ShutdownWatch,
        notifier: ServiceReadyNotifier,
    ) {
        let current_pid = std::process::id();

        self.telemetry
            .metrics
            .set_snapshot_epoch(self.orchestrator.active_snapshot().epoch);

        // 1. Bind Prometheus `/metrics` scrape listener if `metrics {}` is configured
        if let Some(ref metrics_cfg) = self.config.metrics {
            match MetricsServer::bind(metrics_cfg, Arc::clone(&self.telemetry.metrics)).await {
                Ok(metrics_srv) => {
                    let metrics_shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        let _ = metrics_srv.serve(metrics_shutdown).await;
                    });
                }
                Err(err) => {
                    tracing::error!(
                        listen = %metrics_cfg.listen,
                        error = %err,
                        "failed to bind Prometheus metrics scrape listener"
                    );
                }
            }
        }

        // 2. Launch isolated 2-thread Control Plane Admin API runtime if `admin_api {}` is present
        let isolated_admin: Option<IsolatedAdminRuntime> =
            if let Some(ref admin_cfg) = self.config.admin_api {
                let resolved_admin = resolve_admin_config_paths(admin_cfg, &self.prefix);
                let hooks = Arc::new(ProxyAdminRuntimeHooks {
                    compiler: self.compiler.clone(),
                    telemetry: Arc::clone(&self.telemetry),
                    active_requests: Arc::clone(&self.active_requests),
                    prefix: self.prefix.clone(),
                    fallback: DefaultRuntimeHooks::new(),
                });
                let coordinator = Arc::new(ControlPlaneCoordinator::with_hooks(
                    self.orchestrator.snapshot_handle(),
                    resolved_admin,
                    Some(self.config_path.clone()),
                    hooks,
                ));
                match spawn_isolated_admin_runtime(coordinator) {
                    Ok(rt) => Some(rt),
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            "failed to start isolated nginora-admin runtime"
                        );
                        None
                    }
                }
            } else {
                None
            };

        // 3. Write/claim PID file atomically in foreground or Tier-2 upgrade mode
        if !self.config.main.daemon || self.upgrade_mode {
            match PidFileGuard::create(self.pid_path.clone(), current_pid) {
                Ok(guard) => {
                    if let Ok(mut slot) = self.pid_guard_slot.lock() {
                        *slot = Some(guard);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        pid_file = %self.pid_path.display(),
                        error = %err,
                        "could not write PID file (continuing in unprivileged/foreground mode)"
                    );
                }
            }
        }

        // 4. Drop or verify non-root OS privileges after sockets are bound
        if !self.config.main.daemon {
            match verify_or_drop_privileges(&self.config) {
                Ok(outcome) => {
                    tracing::debug!(?outcome, "verified process privilege configuration");
                }
                Err(err) => {
                    tracing::error!(error = %err, "privilege drop failed");
                }
            }
        }

        // 5. Notify systemd (`READY=1` or `MAINPID=<pid>\nREADY=1`)
        if self.upgrade_mode {
            let _ = self.sd_notify.notify_mainpid_ready(current_pid);
        } else {
            let _ = self.sd_notify.notify_ready();
        }

        notifier.notify_ready();

        // 6. Serve SIGUSR1 log-reopen events until Pingora broadcasts server shutdown
        let maybe_rx = self.reopen_rx.lock().ok().and_then(|mut g| g.take());
        if let Some(mut rx) = maybe_rx {
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_reopen = rx.recv() => {
                        match maybe_reopen {
                            Some(()) => {
                                if let Err(err) = self.telemetry.reopen_logs().await {
                                    tracing::error!(error = %err, "failed to reopen telemetry access_log files");
                                }
                            }
                            None => {
                                let _ = shutdown.changed().await;
                                break;
                            }
                        }
                    }
                }
            }
        } else {
            let _ = shutdown.changed().await;
        }

        // 7. Cleanly flush access logs, stop isolated Admin API, and preserve PID on Tier-2 handoff
        let _ = self.telemetry.shutdown_logs().await;

        if let Some(admin_rt) = isolated_admin {
            let _ = tokio::task::spawn_blocking(move || admin_rt.shutdown_and_join()).await;
        }

        if self.pid_handoff_flag.load(Ordering::Acquire)
            && let Ok(slot) = self.pid_guard_slot.lock()
            && let Some(guard) = slot.as_ref()
        {
            guard.mark_handed_off();
        }
    }
}

/// Initializes structured `tracing` subscriber once per process.
pub fn init_tracing(cfg: &NginoraConfig) {
    let default_level = match cfg.main.error_log.level.as_str() {
        "debug" => "debug",
        "info" | "notice" => "info",
        "warn" => "warn",
        "error" | "crit" | "alert" | "emerg" => "error",
        _ => "info",
    };

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

/// Bootstraps and runs the Pingora Data Plane + Control Plane server process using
/// [`NginoraSignalWatch`].
///
/// Strictly preserves POSIX fork-safety: NO Tokio runtime or worker thread pool is spawned prior
/// to `Server::run(RunArgs)`, allowing Pingora's `ServerConf::daemon` to daemonize cleanly before
/// service runtimes start (`AGENTS.md` §7, `docs/HOT_RELOAD_AND_LIFECYCLE.md` §5).
pub fn run_server_process(cli: &Cli) -> Result<(), CliError> {
    let conf_path = cli.resolved_config_path();
    let mut validated = load_and_validate_blocking(
        &conf_path,
        &cli.prefix,
        cli.global_directives.as_deref(),
        cli.strict,
    )?;

    if cli.daemon_mode {
        validated.config.main.daemon = true;
    }

    init_tracing(&validated.config);

    // 1. Load optional ACME HTTP-01 challenge seed map and persisted/handoff RuntimeOverlay
    let acme_http01_map = load_acme_http01_seed_from_env()?;

    let overlay_path = OverlayHandoff::resolve_handoff_path(&validated.config, &cli.prefix);
    let is_ephemeral_upgrade_file = validated
        .config
        .admin_api
        .as_ref()
        .and_then(|a| a.overlay_state_file.as_ref())
        .is_none();
    let initial_overlay = OverlayHandoff::load_optional(
        &overlay_path,
        cli.upgrade_mode && is_ephemeral_upgrade_file,
    )?
    .unwrap_or_default();

    // 2. Construct shared lock-free TelemetryHandle + ProxyRuntimeEngine (pre-Tokio synchronous!)
    let telemetry = Arc::new(
        TelemetryHandle::minimal()
            .map_err(|e| CliError::Io(format!("failed to initialize telemetry metrics: {e}")))?,
    );

    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &validated.config,
        &initial_overlay,
        Arc::clone(&telemetry),
        acme_http01_map,
    )
    .map_err(|e| CliError::Validation(format!("failed to compile initial proxy snapshot: {e}")))?;

    reload_file_certificates_sync(&engine.compiler, &validated.config, &cli.prefix)
        .map_err(|diag| CliError::Validation(diag.to_string()))?;

    // 3. Wire SignalOrchestrator onto the EXACT SAME `Arc<ArcSwap<RuntimeSnapshot>>` & `SnapshotCompiler`!
    let sd_notify = SdNotify::from_env();
    let pid_handoff_flag = Arc::new(AtomicBool::new(false));
    let pid_guard_slot: Arc<Mutex<Option<PidFileGuard>>> = Arc::new(Mutex::new(None));
    let (reopen_tx, reopen_rx) = mpsc::channel(8);

    let mut orch_opts = OrchestratorOptions::new(conf_path.clone(), cli.prefix.clone());
    orch_opts.global_directives = cli.global_directives.clone();
    orch_opts.strict = cli.strict;

    let snapshot_builder = Arc::new(ProxySnapshotBuilder {
        compiler: engine.compiler.clone(),
        telemetry: Arc::clone(&telemetry),
        prefix: cli.prefix.clone(),
    });

    let orchestrator = SignalOrchestrator::from_existing_snapshot(
        orch_opts,
        Arc::clone(&engine.snapshot),
        initial_overlay,
        sd_notify.clone(),
        Arc::clone(&pid_handoff_flag),
        snapshot_builder,
        Arc::new(TelemetryLogReopenBridge { reopen_tx }),
    );

    // 4. Construct Pingora Server, register Bootstrap + Proxy Listeners + Health/DNS + Lifecycle
    let pingora_opt = build_pingora_opt(cli.upgrade_mode, cli.daemon_mode);
    let pingora_conf = build_pingora_server_conf(&validated.config, &cli.prefix);
    let pid_path = resolve_prefix_path(&cli.prefix, &validated.config.main.pid);

    let mut server = Server::new_with_opt_and_conf(Some(pingora_opt), pingora_conf);
    let bootstrap_handle = server.bootstrap_as_a_service();

    engine
        .attach_to_pingora_server(&mut server)
        .map_err(|e| CliError::Io(format!("failed to attach proxy listeners: {e}")))?;

    let lifecycle_svc = background_service(
        "Nginora Post-Bootstrap Lifecycle",
        PostBootstrapLifecycleService {
            config: validated.config,
            config_path: conf_path,
            prefix: cli.prefix.clone(),
            pid_path,
            upgrade_mode: cli.upgrade_mode,
            sd_notify,
            orchestrator: Arc::clone(&orchestrator),
            compiler: engine.compiler.clone(),
            telemetry,
            active_requests: Arc::clone(&engine.active_requests),
            reopen_rx: Mutex::new(Some(reopen_rx)),
            pid_guard_slot: Arc::clone(&pid_guard_slot),
            pid_handoff_flag,
        },
    );
    let lifecycle_handle = server.add_service(lifecycle_svc);
    lifecycle_handle.add_dependency(&bootstrap_handle);

    let signal_watch = NginoraSignalWatch::new(orchestrator);
    let run_args = RunArgs {
        shutdown_signal: Box::new(signal_watch),
    };

    // Enters Pingora's pre-Tokio daemonize (if `daemon on;`) -> service runtimes -> signal loop ->
    // graceful connection drain!
    server.run(run_args);

    // Explicitly drop PID guard after Pingora finishes draining all runtimes.
    if let Ok(mut slot) = pid_guard_slot.lock() {
        let _ = slot.take();
    }

    Ok(())
}
