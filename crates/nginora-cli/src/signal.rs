//! POSIX signal orchestration and Pingora `ShutdownSignalWatch` bridge (`NginoraSignalWatch`).
//!
//! Translates Nginx-standard POSIX signals (`SIGHUP`, `SIGUSR1`, `SIGUSR2`, `SIGQUIT`, `SIGTERM`,
//! `SIGINT`) into Nginora's Dual-Tier Zero-Downtime Reload state machine and Pingora's
//! [`ShutdownSignal`] variants—preventing Pingora's default `UnixShutdownSignalWatch` (`SIGQUIT` =
//! upgrade) collision (`docs/HOT_RELOAD_AND_LIFECYCLE.md` §5) while sharing a single unified
//! Control Plane state with `nginora-admin`'s [`ControlPlaneCoordinator`] (`NGN-SEC-015`).

use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use nginora_admin::{ActorIdentity, AdminError, ControlPlaneCoordinator, DiagnosticItem};
use nginora_config::{
    CompileOptions, CompileOutput, CompileReport, ConfigDiff, Diagnostic, DiagnosticCode,
    NginoraConfig, ReloadTier, RuntimeOverlay, Severity, ShutdownSignalMode, render_diagnostics,
    validate_file_with_options,
};
use nginora_proxy::RuntimeSnapshot;
use pingora_core::server::{ShutdownSignal, ShutdownSignalWatch};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::diagnostics::{
    apply_strict_mode, has_fatal_diagnostics, render_diagnostics_graphical,
    verify_configured_cert_files,
};
use crate::lifecycle::{
    LifecycleError, OverlayHandoff, RollbackRingBuffer, SdNotify, apply_global_directives,
    resolve_prefix_path, validate_runtime_security_paths,
};

/// POSIX and synthetic lifecycle events handled by [`SignalOrchestrator`] and
/// [`NginoraSignalWatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalEvent {
    /// `SIGHUP`: Tier-1 soft configuration reload via `ArcSwap`.
    Hangup,
    /// `SIGUSR1`: Reopen access and error log file descriptors (`logrotate`).
    User1ReopenLogs,
    /// `SIGUSR2`: Tier-2 graceful binary/listener upgrade (`upgrade_sock` / `SO_REUSEPORT`).
    User2Upgrade,
    /// `SIGQUIT`: Graceful shutdown draining active connections.
    QuitGraceful,
    /// `SIGTERM`: Fast shutdown (default) or graceful drain (`shutdown_on_sigterm graceful;`).
    Terminate,
    /// `SIGINT`: Interactive Ctrl+C shutdown.
    Interrupt,
}

/// Pluggable compiler building an immutable [`RuntimeSnapshot`] from validated IR and overlay.
pub trait SnapshotBuilder: Send + Sync {
    /// Compiles `(epoch, effective_config, overlay)` into a new [`RuntimeSnapshot`], optionally
    /// reusing warm upstream pools and rate-limit tables from `previous`.
    fn build_snapshot(
        &self,
        epoch: u64,
        base_config: &NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: Option<&RuntimeSnapshot>,
    ) -> Result<RuntimeSnapshot, Vec<Diagnostic>>;
}

/// Default [`SnapshotBuilder`] constructing `nginora_proxy::RuntimeSnapshot`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSnapshotBuilder;

impl SnapshotBuilder for DefaultSnapshotBuilder {
    fn build_snapshot(
        &self,
        epoch: u64,
        base_config: &NginoraConfig,
        overlay: &RuntimeOverlay,
        _previous: Option<&RuntimeSnapshot>,
    ) -> Result<RuntimeSnapshot, Vec<Diagnostic>> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let effective = overlay.apply(base_config, now_unix);
        let mut snap = RuntimeSnapshot::bootstrap(epoch, effective);
        snap.overlay = Arc::new(overlay.clone());
        Ok(snap)
    }
}

/// Pluggable callback invoked on `SIGUSR1` (`nginora -s reopen`) to reopen log file descriptors.
pub trait LogReopenHandler: Send + Sync {
    /// Reopens `access_log` and `error_log` file descriptors atomically.
    fn reopen_logs(&self, config: &NginoraConfig) -> Result<(), String>;
}

/// Default no-op/tracing [`LogReopenHandler`] used when no external file writer is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultLogReopenHandler;

impl LogReopenHandler for DefaultLogReopenHandler {
    fn reopen_logs(&self, _config: &NginoraConfig) -> Result<(), String> {
        Ok(())
    }
}

/// Structured outcome of a configuration reload or rollback operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReloadOutcome {
    /// Newly active monotonic snapshot epoch.
    pub epoch: u64,
    /// Previous monotonic snapshot epoch.
    pub previous_epoch: u64,
    /// Reload tier executed (`tier1_soft` or `tier2_upgrade`).
    pub tier: ReloadTier,
    /// Wall-clock compilation + swap latency in milliseconds.
    pub duration_ms: f64,
    /// Non-fatal warnings emitted during compilation.
    pub warnings: Vec<Diagnostic>,
}

/// Errors returned by [`ReloadCoordinator`] and [`SignalOrchestrator`].
#[derive(Debug, Error)]
pub enum ReloadError {
    /// Configuration failed syntax, semantic, or certificate validation (active epoch untouched).
    #[error("configuration validation failed ({count} diagnostic(s))", count = diagnostics.len())]
    ValidationFailed {
        /// Structured diagnostics describing all errors/warnings.
        diagnostics: Vec<Diagnostic>,
        /// Pre-rendered `miette` graphical text.
        rendered: String,
    },

    /// `SIGHUP` detected a Tier-2 listener/process binding change (`NGN-E0401`) while
    /// `auto_upgrade_on_listener_change` is disabled.
    #[error("[NGN-E0401] listener or process bindings changed ({}); run 'nginora -s upgrade'", reasons.join(", "))]
    Tier2Required {
        /// Diagnostic code (`NGN-E0401`).
        code: DiagnosticCode,
        /// Specific reasons requiring Tier-2 upgrade.
        reasons: Vec<String>,
    },

    /// Tier-2 binary/listener upgrade spawn or socket handoff failed (`NGN-E0402`; old process
    /// preserved).
    #[error("[NGN-E0402] Tier-2 graceful upgrade failed ({reason}); active process preserved")]
    UpgradeFailed {
        /// Diagnostic code (`NGN-E0402`).
        code: DiagnosticCode,
        /// Human-readable failure reason.
        reason: String,
    },

    /// Rollback ring buffer could not satisfy the requested rollback epoch.
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),

    /// Background `spawn_blocking` compiler task failed unexpectedly.
    #[error("background config compiler task failed: {0}")]
    JoinError(String),
}

/// Local Control Plane state used when [`SignalOrchestrator`] runs standalone without an attached
/// [`ControlPlaneCoordinator`].
struct LocalControlPlaneState {
    next_epoch: u64,
    current_base_config: Arc<NginoraConfig>,
    current_overlay: RuntimeOverlay,
    rollback_ring: RollbackRingBuffer,
}

enum OrchestratorBackend {
    /// Unified single-flight state shared 1-for-1 with `nginora-admin` (`NGN-SEC-015`).
    SharedCoordinator(Arc<ControlPlaneCoordinator>),
    /// Standalone in-memory state used in isolated unit tests.
    Local {
        state: AsyncMutex<LocalControlPlaneState>,
        builder: Arc<dyn SnapshotBuilder>,
    },
}

/// Options configuring [`SignalOrchestrator`].
#[derive(Debug, Clone)]
pub struct OrchestratorOptions {
    /// Path to root `.conf` file on disk.
    pub config_path: PathBuf,
    /// Prefix directory (`-p`).
    pub prefix: PathBuf,
    /// Optional `-g` global directive overrides preserved across reloads and upgrades.
    pub global_directives: Option<String>,
    /// Promote warnings to errors during reload validation.
    pub strict: bool,
    /// Path to `nginora` executable spawned on `SIGUSR2` Tier-2 upgrades.
    pub binary_path: Option<PathBuf>,
    /// Startup readiness window used to verify a spawned `-u` child did not immediately crash.
    pub upgrade_child_check_delay: Duration,
}

impl OrchestratorOptions {
    /// Constructs [`OrchestratorOptions`] for `config_path` and `prefix`.
    #[must_use]
    pub fn new(config_path: PathBuf, prefix: PathBuf) -> Self {
        Self {
            config_path,
            prefix,
            global_directives: None,
            strict: false,
            binary_path: None,
            upgrade_child_check_delay: Duration::from_millis(150),
        }
    }
}

/// Central Control Plane lifecycle & reload coordinator shared between [`NginoraSignalWatch`] and
/// the Admin API (`NGN-SEC-015`).
pub struct SignalOrchestrator {
    options: OrchestratorOptions,
    snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    backend: OrchestratorBackend,
    log_reopen: Arc<dyn LogReopenHandler>,
    sd_notify: SdNotify,
    pid_handoff_flag: Arc<AtomicBool>,
    reopen_count: AtomicU64,
    reload_ok_count: AtomicU64,
    reload_err_count: AtomicU64,
}

/// Alias emphasizing the single-flight `ArcSwap` reload role when shared with Admin API handlers.
pub type ReloadCoordinator = SignalOrchestrator;

impl SignalOrchestrator {
    /// Bootstraps a [`SignalOrchestrator`] backed by a shared [`ControlPlaneCoordinator`] so
    /// `SIGHUP`, `SIGUSR2`, and all `/v1/*` Admin API mutations share one serialized
    /// `ControlPlaneState` (`NGN-SEC-015`).
    #[must_use]
    pub fn with_admin_coordinator(
        options: OrchestratorOptions,
        coordinator: Arc<ControlPlaneCoordinator>,
        sd_notify: SdNotify,
        pid_handoff_flag: Arc<AtomicBool>,
        log_reopen: Arc<dyn LogReopenHandler>,
    ) -> Arc<Self> {
        let snapshot = coordinator.snapshot_handle();
        Arc::new(Self {
            options,
            snapshot,
            backend: OrchestratorBackend::SharedCoordinator(coordinator),
            log_reopen,
            sd_notify,
            pid_handoff_flag,
            reopen_count: AtomicU64::new(0),
            reload_ok_count: AtomicU64::new(0),
            reload_err_count: AtomicU64::new(0),
        })
    }

    /// Bootstraps a [`SignalOrchestrator`] from an already-validated initial `(config, overlay)`
    /// pair at Epoch `1`.
    pub fn bootstrap(
        options: OrchestratorOptions,
        initial_config: NginoraConfig,
        initial_overlay: RuntimeOverlay,
        sd_notify: SdNotify,
        pid_handoff_flag: Arc<AtomicBool>,
    ) -> Result<Arc<Self>, ReloadError> {
        Self::with_hooks(
            options,
            initial_config,
            initial_overlay,
            sd_notify,
            pid_handoff_flag,
            Arc::new(DefaultSnapshotBuilder),
            Arc::new(DefaultLogReopenHandler),
        )
    }

    /// Bootstraps a [`SignalOrchestrator`] with custom [`SnapshotBuilder`] and
    /// [`LogReopenHandler`] hooks.
    pub fn with_hooks(
        options: OrchestratorOptions,
        initial_config: NginoraConfig,
        initial_overlay: RuntimeOverlay,
        sd_notify: SdNotify,
        pid_handoff_flag: Arc<AtomicBool>,
        builder: Arc<dyn SnapshotBuilder>,
        log_reopen: Arc<dyn LogReopenHandler>,
    ) -> Result<Arc<Self>, ReloadError> {
        let initial_epoch = 1_u64;
        let snap = builder
            .build_snapshot(initial_epoch, &initial_config, &initial_overlay, None)
            .map_err(|diagnostics| ReloadError::ValidationFailed {
                rendered: render_diagnostics_graphical(
                    &options.config_path.to_string_lossy(),
                    None,
                    &diagnostics,
                ),
                diagnostics,
            })?;

        let history_cap = initial_config
            .admin_api
            .as_ref()
            .map_or(10, |a| a.rollback_history_size.max(1));
        let base_arc = Arc::new(initial_config);
        let mut rollback_ring = RollbackRingBuffer::new(history_cap);
        rollback_ring.push(
            initial_epoch,
            ReloadTier::Tier1Soft,
            Arc::clone(&base_arc),
            initial_overlay.clone(),
        );

        let cp_state = LocalControlPlaneState {
            next_epoch: initial_epoch.saturating_add(1),
            current_base_config: base_arc,
            current_overlay: initial_overlay,
            rollback_ring,
        };

        Ok(Arc::new(Self {
            options,
            snapshot: snap.into_shared(),
            backend: OrchestratorBackend::Local {
                state: AsyncMutex::new(cp_state),
                builder,
            },
            log_reopen,
            sd_notify,
            pid_handoff_flag,
            reopen_count: AtomicU64::new(0),
            reload_ok_count: AtomicU64::new(0),
            reload_err_count: AtomicU64::new(0),
        }))
    }

    /// Bootstraps a [`SignalOrchestrator`] wrapping an externally created
    /// `Arc<ArcSwap<RuntimeSnapshot>>`.
    pub fn from_existing_snapshot(
        options: OrchestratorOptions,
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        initial_overlay: RuntimeOverlay,
        sd_notify: SdNotify,
        pid_handoff_flag: Arc<AtomicBool>,
        builder: Arc<dyn SnapshotBuilder>,
        log_reopen: Arc<dyn LogReopenHandler>,
    ) -> Arc<Self> {
        let loaded = snapshot.load_full();
        let initial_epoch = loaded.epoch.max(1);
        let history_cap = loaded
            .config
            .admin_api
            .as_ref()
            .map_or(10, |a| a.rollback_history_size.max(1));
        let mut rollback_ring = RollbackRingBuffer::new(history_cap);
        rollback_ring.push(
            initial_epoch,
            ReloadTier::Tier1Soft,
            Arc::clone(&loaded.config),
            initial_overlay.clone(),
        );

        let cp_state = LocalControlPlaneState {
            next_epoch: initial_epoch.saturating_add(1),
            current_base_config: Arc::clone(&loaded.config),
            current_overlay: initial_overlay,
            rollback_ring,
        };

        Arc::new(Self {
            options,
            snapshot,
            backend: OrchestratorBackend::Local {
                state: AsyncMutex::new(cp_state),
                builder,
            },
            log_reopen,
            sd_notify,
            pid_handoff_flag,
            reopen_count: AtomicU64::new(0),
            reload_ok_count: AtomicU64::new(0),
            reload_err_count: AtomicU64::new(0),
        })
    }

    /// Returns the attached shared [`ControlPlaneCoordinator`], if configured (`NGN-SEC-015`).
    #[must_use]
    pub fn admin_coordinator(&self) -> Option<&Arc<ControlPlaneCoordinator>> {
        match &self.backend {
            OrchestratorBackend::SharedCoordinator(coord) => Some(coord),
            OrchestratorBackend::Local { .. } => None,
        }
    }

    /// Returns a clone of the shared lock-free `Arc<ArcSwap<RuntimeSnapshot>>` handle read by
    /// Pingora Data Plane workers.
    #[must_use]
    pub fn snapshot_handle(&self) -> Arc<ArcSwap<RuntimeSnapshot>> {
        Arc::clone(&self.snapshot)
    }

    /// Loads the active [`RuntimeSnapshot`] atomically (`ArcSwap::load_full`).
    #[must_use]
    pub fn active_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.snapshot.load_full()
    }

    /// Returns the active [`RuntimeOverlay`] from the unified Control Plane state.
    pub async fn current_overlay(&self) -> RuntimeOverlay {
        match &self.backend {
            OrchestratorBackend::SharedCoordinator(coord) => coord.current_overlay().await,
            OrchestratorBackend::Local { state, .. } => state.lock().await.current_overlay.clone(),
        }
    }

    /// Returns the number of times `SIGUSR1` log reopen has executed.
    #[must_use]
    pub fn reopen_count(&self) -> u64 {
        self.reopen_count.load(Ordering::Acquire)
    }

    /// Returns `(successful_reloads, failed_reloads)` counters.
    #[must_use]
    pub fn reload_counters(&self) -> (u64, u64) {
        (
            self.reload_ok_count.load(Ordering::Acquire),
            self.reload_err_count.load(Ordering::Acquire),
        )
    }

    /// Formats the replacement child CLI argument vector for a Tier-2 graceful upgrade
    /// (`-u -c <conf> -p <prefix> [-g <globals>] [--strict]`, preserving `--strict` per `NGN-SEC-032`).
    #[must_use]
    pub fn build_tier2_upgrade_args(&self) -> Vec<std::ffi::OsString> {
        let mut args = vec![
            std::ffi::OsString::from("-u"),
            std::ffi::OsString::from("-c"),
            self.options.config_path.as_os_str().to_owned(),
            std::ffi::OsString::from("-p"),
            self.options.prefix.as_os_str().to_owned(),
        ];
        if let Some(g) = &self.options.global_directives {
            args.push(std::ffi::OsString::from("-g"));
            args.push(std::ffi::OsString::from(g));
        }
        if self.options.strict {
            args.push(std::ffi::OsString::from("--strict"));
        }
        args
    }

    /// Updates the in-memory [`RuntimeOverlay`] and recompiles a new Tier-1 epoch atomically.
    pub async fn apply_overlay(
        &self,
        overlay: RuntimeOverlay,
    ) -> Result<ReloadOutcome, ReloadError> {
        match &self.backend {
            OrchestratorBackend::SharedCoordinator(coord) => {
                // Synchronize overlay changes directly through the unified coordinator when used
                // programmatically, preserving monotonic epochs and audit history.
                let prev_epoch = coord.current_snapshot().epoch;
                let actor = ActorIdentity::local_signal("OVERLAY");
                let mut last_epoch = prev_epoch;
                let mut total_ms = 0.0_f64;
                let started = Instant::now();
                for (scope, mode) in &overlay.waf_mode_overrides {
                    let ack = coord
                        .patch_waf_mode(
                            &actor,
                            None,
                            nginora_admin::PatchWafModeRequest {
                                scope: scope.clone(),
                                mode: *mode,
                            },
                        )
                        .await
                        .map_err(|err| {
                            self.reload_err_count.fetch_add(1, Ordering::AcqRel);
                            map_admin_error_to_reload(err)
                        })?;
                    last_epoch = ack.epoch;
                }
                for entry in overlay.ip_bans.values() {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let ttl_seconds = entry
                        .expires_at_unix
                        .map(|exp| exp.saturating_sub(now).max(1));
                    let ack = coord
                        .create_waf_ban(
                            &actor,
                            None,
                            nginora_admin::CreateWafBanRequest {
                                cidr: entry.cidr.to_string(),
                                ttl_seconds,
                                reason: entry.reason.clone(),
                            },
                        )
                        .await
                        .map_err(|err| {
                            self.reload_err_count.fetch_add(1, Ordering::AcqRel);
                            map_admin_error_to_reload(err)
                        })?;
                    last_epoch = ack.epoch;
                }
                total_ms += started.elapsed().as_secs_f64() * 1000.0;
                self.reload_ok_count.fetch_add(1, Ordering::AcqRel);
                Ok(ReloadOutcome {
                    epoch: last_epoch,
                    previous_epoch: prev_epoch,
                    tier: ReloadTier::Tier1Soft,
                    duration_ms: total_ms,
                    warnings: Vec::new(),
                })
            }
            OrchestratorBackend::Local { state, builder } => {
                let started = Instant::now();
                let mut guard = state.lock().await;
                let prev_snap = self.snapshot.load_full();
                let prev_epoch = prev_snap.epoch;
                let target_epoch = guard.next_epoch;
                let base_cfg = Arc::clone(&guard.current_base_config);
                let builder = Arc::clone(builder);
                let overlay_clone = overlay.clone();
                let config_name = self.options.config_path.to_string_lossy().into_owned();

                let new_snap = tokio::task::spawn_blocking(move || {
                    builder.build_snapshot(
                        target_epoch,
                        &base_cfg,
                        &overlay_clone,
                        Some(&prev_snap),
                    )
                })
                .await
                .map_err(|e| ReloadError::JoinError(e.to_string()))?
                .map_err(|diagnostics| {
                    self.reload_err_count.fetch_add(1, Ordering::AcqRel);
                    ReloadError::ValidationFailed {
                        rendered: render_diagnostics_graphical(&config_name, None, &diagnostics),
                        diagnostics,
                    }
                })?;

                self.snapshot.store(Arc::new(new_snap));
                guard.next_epoch = target_epoch.saturating_add(1);
                guard.current_overlay = overlay.clone();
                let base_for_ring = Arc::clone(&guard.current_base_config);
                guard.rollback_ring.push(
                    target_epoch,
                    ReloadTier::Tier1Soft,
                    base_for_ring,
                    overlay,
                );
                self.reload_ok_count.fetch_add(1, Ordering::AcqRel);

                Ok(ReloadOutcome {
                    epoch: target_epoch,
                    previous_epoch: prev_epoch,
                    tier: ReloadTier::Tier1Soft,
                    duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                    warnings: Vec::new(),
                })
            }
        }
    }

    /// Executes a single-flight Tier-1 Soft Reload from disk (`SIGHUP` or `POST /v1/config/reload`).
    ///
    /// - When wired to [`ControlPlaneCoordinator`], executes inside the shared `MutationQueue` so
    ///   active Admin API WAF IP bans, emergency WAF mode overrides, and upstream server drains
    ///   are never wiped (`NGN-SEC-015`).
    /// - Emits `sd_notify("RELOADING=1")` before compilation and `sd_notify("READY=1")` upon
    ///   completion.
    pub async fn reload_from_disk(
        &self,
        reset_overlay: bool,
    ) -> Result<ReloadOutcome, ReloadError> {
        let _ = self.sd_notify.notify_reloading();

        let result = match &self.backend {
            OrchestratorBackend::SharedCoordinator(coord) => {
                let prev_epoch = coord.current_snapshot().epoch;
                let admin_res = if reset_overlay {
                    let actor = ActorIdentity::local_signal("SIGHUP");
                    coord.reload_config(&actor, None, true, None).await
                } else {
                    coord
                        .reload_from_disk_signal()
                        .await
                        .map(|(resp, _diff)| resp)
                };
                match admin_res {
                    Ok(resp) => Ok(ReloadOutcome {
                        epoch: resp.epoch,
                        previous_epoch: prev_epoch,
                        tier: resp.tier,
                        duration_ms: resp.duration_ms,
                        warnings: Vec::new(),
                    }),
                    Err(err) => Err(map_admin_error_to_reload(err)),
                }
            }
            OrchestratorBackend::Local { state, builder } => {
                let started = Instant::now();
                let mut guard = state.lock().await;
                self.reload_from_disk_local_locked(&mut guard, builder, reset_overlay, started)
                    .await
            }
        };

        let _ = self.sd_notify.notify_ready();

        match &result {
            Ok(_) => {
                self.reload_ok_count.fetch_add(1, Ordering::AcqRel);
            }
            Err(_) => {
                self.reload_err_count.fetch_add(1, Ordering::AcqRel);
            }
        }
        result
    }

    async fn reload_from_disk_local_locked(
        &self,
        guard: &mut LocalControlPlaneState,
        builder: &Arc<dyn SnapshotBuilder>,
        reset_overlay: bool,
        started: Instant,
    ) -> Result<ReloadOutcome, ReloadError> {
        let config_path = self.options.config_path.clone();
        let prefix = self.options.prefix.clone();
        let globals = self.options.global_directives.clone();
        let strict = self.options.strict;

        let compile_output = tokio::task::spawn_blocking(move || {
            load_and_validate_blocking(&config_path, &prefix, globals.as_deref(), strict)
        })
        .await
        .map_err(|e| ReloadError::JoinError(e.to_string()))??;

        let diff = ConfigDiff::classify(&guard.current_base_config, &compile_output.config);
        if diff.tier == ReloadTier::Tier2Upgrade {
            return Err(ReloadError::Tier2Required {
                code: DiagnosticCode::E0401,
                reasons: diff.tier2_reasons,
            });
        }

        let effective_overlay = if reset_overlay {
            RuntimeOverlay::default()
        } else {
            guard.current_overlay.clone()
        };

        let prev_snap = self.snapshot.load_full();
        let prev_epoch = prev_snap.epoch;
        let target_epoch = guard.next_epoch;
        let new_base = Arc::new(compile_output.config);
        let new_base_for_build = Arc::clone(&new_base);
        let overlay_for_build = effective_overlay.clone();
        let builder = Arc::clone(builder);
        let config_label = self.options.config_path.to_string_lossy().into_owned();

        let compiled_snapshot = tokio::task::spawn_blocking(move || {
            builder.build_snapshot(
                target_epoch,
                &new_base_for_build,
                &overlay_for_build,
                Some(&prev_snap),
            )
        })
        .await
        .map_err(|e| ReloadError::JoinError(e.to_string()))?
        .map_err(|diagnostics| ReloadError::ValidationFailed {
            rendered: render_diagnostics_graphical(&config_label, None, &diagnostics),
            diagnostics,
        })?;

        self.snapshot.store(Arc::new(compiled_snapshot));

        guard.next_epoch = target_epoch.saturating_add(1);
        guard.current_base_config = Arc::clone(&new_base);
        guard.current_overlay = effective_overlay.clone();
        guard.rollback_ring.push(
            target_epoch,
            ReloadTier::Tier1Soft,
            new_base,
            effective_overlay,
        );

        let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        tracing::info!(
            epoch = target_epoch,
            previous_epoch = prev_epoch,
            tier = "tier1_soft",
            duration_ms,
            "committed Tier-1 ArcSwap configuration reload"
        );

        Ok(ReloadOutcome {
            epoch: target_epoch,
            previous_epoch: prev_epoch,
            tier: ReloadTier::Tier1Soft,
            duration_ms,
            warnings: compile_output.diagnostics,
        })
    }

    /// Deterministically rolls back to the previous (or explicit `target_epoch`) compact IR entry
    /// in the unified rollback history, recompiling on `spawn_blocking` and swapping via `ArcSwap`.
    pub async fn rollback(&self, target_epoch: Option<u64>) -> Result<ReloadOutcome, ReloadError> {
        match &self.backend {
            OrchestratorBackend::SharedCoordinator(coord) => {
                let prev_epoch = coord.current_snapshot().epoch;
                let resp = coord
                    .rollback_signal(target_epoch)
                    .await
                    .map_err(map_admin_rollback_error)?;
                self.reload_ok_count.fetch_add(1, Ordering::AcqRel);
                Ok(ReloadOutcome {
                    epoch: resp.epoch,
                    previous_epoch: prev_epoch,
                    tier: resp.tier,
                    duration_ms: resp.duration_ms,
                    warnings: Vec::new(),
                })
            }
            OrchestratorBackend::Local { state, builder } => {
                let started = Instant::now();
                let mut guard = state.lock().await;
                let target_entry = guard.rollback_ring.resolve_rollback_target(target_epoch)?;

                let prev_snap = self.snapshot.load_full();
                let prev_epoch = prev_snap.epoch;
                let new_epoch = guard.next_epoch;
                let restored_base = Arc::clone(&target_entry.base_config);
                let restored_overlay = target_entry.overlay.clone();
                let builder = Arc::clone(builder);
                let config_label = self.options.config_path.to_string_lossy().into_owned();

                let base_for_build = Arc::clone(&restored_base);
                let overlay_for_build = restored_overlay.clone();
                let compiled_snapshot = tokio::task::spawn_blocking(move || {
                    builder.build_snapshot(
                        new_epoch,
                        &base_for_build,
                        &overlay_for_build,
                        Some(&prev_snap),
                    )
                })
                .await
                .map_err(|e| ReloadError::JoinError(e.to_string()))?
                .map_err(|diagnostics| ReloadError::ValidationFailed {
                    rendered: render_diagnostics_graphical(&config_label, None, &diagnostics),
                    diagnostics,
                })?;

                self.snapshot.store(Arc::new(compiled_snapshot));
                guard.next_epoch = new_epoch.saturating_add(1);
                guard.current_base_config = Arc::clone(&restored_base);
                guard.current_overlay = restored_overlay.clone();
                guard.rollback_ring.push(
                    new_epoch,
                    ReloadTier::Tier1Soft,
                    restored_base,
                    restored_overlay,
                );
                self.reload_ok_count.fetch_add(1, Ordering::AcqRel);

                let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
                tracing::info!(
                    new_epoch,
                    rolled_back_from = prev_epoch,
                    restored_source_epoch = target_entry.meta.epoch,
                    duration_ms,
                    "committed deterministic configuration rollback"
                );

                Ok(ReloadOutcome {
                    epoch: new_epoch,
                    previous_epoch: prev_epoch,
                    tier: ReloadTier::Tier1Soft,
                    duration_ms,
                    warnings: Vec::new(),
                })
            }
        }
    }

    /// Handles `SIGUSR1` (`nginora -s reopen`) to reopen log file descriptors atomically.
    pub fn handle_reopen_logs(&self) -> Result<(), String> {
        let snap = self.snapshot.load_full();
        self.log_reopen.reopen_logs(&snap.config)?;
        self.reopen_count.fetch_add(1, Ordering::AcqRel);
        tracing::info!(
            epoch = snap.epoch,
            "reopened access_log and error_log file descriptors (SIGUSR1)"
        );
        Ok(())
    }

    /// Pre-validates configuration, atomically snapshots the unified `RuntimeOverlay` (`0600`),
    /// spawns the replacement `nginora -u` binary (preserving `--strict` per `NGN-SEC-032`),
    /// verifies the new child does not fail immediately, and returns the Pingora [`ShutdownSignal`]
    /// to transfer FDs and drain old traffic.
    pub async fn initiate_tier2_upgrade(&self) -> Result<ShutdownSignal, ReloadError> {
        let (validated_cfg, active_overlay) = match &self.backend {
            OrchestratorBackend::SharedCoordinator(coord) => {
                let (cfg, ov, _diff) = coord.prepare_tier2_upgrade().await.map_err(|err| {
                    ReloadError::UpgradeFailed {
                        code: DiagnosticCode::E0402,
                        reason: format!("pre-upgrade configuration validation failed: {err}"),
                    }
                })?;
                (cfg, ov)
            }
            OrchestratorBackend::Local { state, .. } => {
                let guard = state.lock().await;
                let config_path = self.options.config_path.clone();
                let prefix = self.options.prefix.clone();
                let globals = self.options.global_directives.clone();
                let strict = self.options.strict;

                let validated = tokio::task::spawn_blocking(move || {
                    load_and_validate_blocking(&config_path, &prefix, globals.as_deref(), strict)
                })
                .await
                .map_err(|e| ReloadError::JoinError(e.to_string()))?
                .map_err(|err| ReloadError::UpgradeFailed {
                    code: DiagnosticCode::E0402,
                    reason: format!("pre-upgrade configuration validation failed: {err}"),
                })?;
                (validated.config, guard.current_overlay.clone())
            }
        };

        // 2. Atomically snapshot RuntimeOverlay (`0600`, CSPRNG `O_EXCL | O_NOFOLLOW`)
        let handoff_path =
            OverlayHandoff::resolve_handoff_path(&validated_cfg, &self.options.prefix);
        let handoff_for_write = handoff_path.clone();
        tokio::task::spawn_blocking(move || {
            OverlayHandoff::write_atomic_0600(&handoff_for_write, &active_overlay)
        })
        .await
        .map_err(|e| ReloadError::JoinError(e.to_string()))?
        .map_err(|err| ReloadError::UpgradeFailed {
            code: DiagnosticCode::E0402,
            reason: format!("failed to write upgrade overlay snapshot: {err}"),
        })?;

        // 3. Resolve replacement binary executable and spawn with `-u` (+ `--strict` per NGN-SEC-032)
        let upgrade_sock_path =
            resolve_prefix_path(&self.options.prefix, &validated_cfg.main.upgrade_sock);
        if cfg!(target_os = "linux")
            && let Ok(meta) = std::fs::symlink_metadata(&upgrade_sock_path)
            && !meta.file_type().is_symlink()
        {
            let _ = std::fs::remove_file(&upgrade_sock_path);
        }

        let exe = match &self.options.binary_path {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|err| ReloadError::UpgradeFailed {
                code: DiagnosticCode::E0402,
                reason: format!("failed to resolve current executable path: {err}"),
            })?,
        };

        let mut cmd = ProcessCommand::new(&exe);
        cmd.args(self.build_tier2_upgrade_args())
            .stdin(Stdio::null());

        let mut child: Child = cmd.spawn().map_err(|err| ReloadError::UpgradeFailed {
            code: DiagnosticCode::E0402,
            reason: format!(
                "failed to spawn replacement binary '{}': {err}",
                exe.display()
            ),
        })?;

        // 4. Poll early child status + Linux `upgrade_sock` bind readiness in 5ms steps up to
        // `upgrade_child_check_delay`: catches immediate boot failures cleanly while avoiding
        // Pingora's 1s `No incoming socket transfer` stall once `upgrade_sock` is bound.
        let check_delay = self.options.upgrade_child_check_delay;
        if !check_delay.is_zero() {
            let poll_step = Duration::from_millis(5);
            let deadline = Instant::now() + check_delay;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let _ = std::fs::remove_file(&handoff_path);
                        return Err(ReloadError::UpgradeFailed {
                            code: DiagnosticCode::E0402,
                            reason: format!(
                                "replacement process (PID {}) exited prematurely with status {status}",
                                child.id()
                            ),
                        });
                    }
                    Ok(None) => {}
                    Err(err) => {
                        return Err(ReloadError::UpgradeFailed {
                            code: DiagnosticCode::E0402,
                            reason: format!("failed to inspect replacement process status: {err}"),
                        });
                    }
                }

                if cfg!(target_os = "linux")
                    && std::fs::symlink_metadata(&upgrade_sock_path).is_ok()
                {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    break;
                }

                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                tokio::time::sleep((deadline - now).min(poll_step)).await;
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = std::fs::remove_file(&handoff_path);
                return Err(ReloadError::UpgradeFailed {
                    code: DiagnosticCode::E0402,
                    reason: format!(
                        "replacement process (PID {}) exited prematurely with status {status}",
                        child.id()
                    ),
                });
            }
            Ok(None) => {}
            Err(err) => {
                return Err(ReloadError::UpgradeFailed {
                    code: DiagnosticCode::E0402,
                    reason: format!("failed to inspect replacement process status: {err}"),
                });
            }
        }

        // 5. Mark PID file ownership handed off so old process will not unlink new PID on exit
        self.pid_handoff_flag.store(true, Ordering::Release);
        tracing::info!(
            new_pid = child.id(),
            handoff_overlay = %handoff_path.display(),
            "spawned Tier-2 upgrade successor; initiating socket transfer and graceful drain"
        );

        if cfg!(target_os = "linux") {
            Ok(ShutdownSignal::GracefulUpgrade)
        } else {
            Ok(ShutdownSignal::GracefulTerminate)
        }
    }

    /// Evaluates a single [`SignalEvent`]:
    /// - Returns `None` for in-place Control Plane operations (`SIGHUP` Tier-1 swap, `SIGUSR1` log
    ///   reopen, or failed `SIGUSR2` rollback preservation) so Pingora's event loop keeps running!
    /// - Returns `Some(ShutdownSignal)` when Pingora should execute `GracefulUpgrade`,
    ///   `GracefulTerminate`, or `FastShutdown`.
    pub async fn process_signal_event(&self, event: SignalEvent) -> Option<ShutdownSignal> {
        match event {
            SignalEvent::Hangup => match self.reload_from_disk(false).await {
                Ok(_) => None,
                Err(ReloadError::Tier2Required { reasons, .. }) => {
                    let auto_upgrade = self
                        .active_snapshot()
                        .config
                        .main
                        .auto_upgrade_on_listener_change;
                    if auto_upgrade {
                        tracing::warn!(
                            reasons = ?reasons,
                            "[NGN-E0401] listener bindings changed on SIGHUP; auto_upgrade_on_listener_change is enabled, escalating to Tier-2 upgrade"
                        );
                        match self.initiate_tier2_upgrade().await {
                            Ok(sig) => Some(sig),
                            Err(err) => {
                                tracing::error!(error = %err, "auto-escalated Tier-2 upgrade failed; preserving current process");
                                let _ = self.sd_notify.notify_ready();
                                None
                            }
                        }
                    } else {
                        tracing::error!(
                            reasons = ?reasons,
                            "[NGN-E0401] listener or process bindings changed during SIGHUP; active connections preserved on current epoch — run 'nginora -s upgrade' to apply listener changes"
                        );
                        None
                    }
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "SIGHUP configuration reload aborted; active snapshot epoch preserved"
                    );
                    None
                }
            },

            SignalEvent::User1ReopenLogs => {
                if let Err(err) = self.handle_reopen_logs() {
                    tracing::error!(error = %err, "SIGUSR1 log reopen failed");
                }
                None
            }

            SignalEvent::User2Upgrade => match self.initiate_tier2_upgrade().await {
                Ok(shutdown_sig) => Some(shutdown_sig),
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "SIGUSR2 Tier-2 upgrade aborted; preserving active process and PID ownership"
                    );
                    None
                }
            },

            SignalEvent::QuitGraceful => {
                let _ = self.sd_notify.notify_stopping();
                tracing::info!("SIGQUIT received; initiating Nginx-compatible graceful shutdown");
                Some(ShutdownSignal::GracefulTerminate)
            }

            SignalEvent::Terminate => {
                let _ = self.sd_notify.notify_stopping();
                let mode = self.active_snapshot().config.main.shutdown_on_sigterm;
                match mode {
                    ShutdownSignalMode::Fast => {
                        tracing::info!(
                            "SIGTERM received (shutdown_on_sigterm=fast); initiating fast shutdown"
                        );
                        Some(ShutdownSignal::FastShutdown)
                    }
                    ShutdownSignalMode::Graceful => {
                        tracing::info!(
                            "SIGTERM received (shutdown_on_sigterm=graceful); draining active connections"
                        );
                        Some(ShutdownSignal::GracefulTerminate)
                    }
                }
            }

            SignalEvent::Interrupt => {
                let _ = self.sd_notify.notify_stopping();
                let mode = self.active_snapshot().config.main.shutdown_on_sigterm;
                match mode {
                    ShutdownSignalMode::Fast => {
                        tracing::info!("SIGINT received; initiating fast shutdown");
                        Some(ShutdownSignal::FastShutdown)
                    }
                    ShutdownSignalMode::Graceful => {
                        tracing::info!("SIGINT received; initiating graceful drain");
                        Some(ShutdownSignal::GracefulTerminate)
                    }
                }
            }
        }
    }
}

fn map_admin_error_to_reload(err: AdminError) -> ReloadError {
    match err {
        AdminError::Validation {
            code,
            message,
            diagnostics,
        } => {
            if code == "NGN-E0401" {
                return ReloadError::Tier2Required {
                    code: DiagnosticCode::E0401,
                    reasons: vec![message],
                };
            }
            let converted: Vec<Diagnostic> = diagnostics
                .into_iter()
                .map(diagnostic_from_admin_item)
                .collect();
            let diags = if converted.is_empty() {
                vec![Diagnostic::error(
                    DiagnosticCode::E0103,
                    message.clone(),
                    None,
                    None,
                )]
            } else {
                converted
            };
            ReloadError::ValidationFailed {
                diagnostics: diags,
                rendered: message,
            }
        }
        other => ReloadError::JoinError(other.to_string()),
    }
}

fn map_admin_rollback_error(err: AdminError) -> ReloadError {
    match err {
        AdminError::NotFound { message, .. } | AdminError::Validation { message, .. } => {
            ReloadError::Lifecycle(LifecycleError::RollbackUnavailable(message))
        }
        other => map_admin_error_to_reload(other),
    }
}

fn diagnostic_from_admin_item(item: DiagnosticItem) -> Diagnostic {
    let severity = match item.severity.as_str() {
        "warning" => Severity::Warning,
        "info" => Severity::Info,
        _ => Severity::Error,
    };
    Diagnostic {
        code: DiagnosticCode::E0103,
        severity,
        message: item.message,
        span: None,
        help: item.hint,
    }
}

/// Blocking configuration loader + `-g` guard + `0600` certificate/secret-key verifier + runtime
/// directory verifier returning the full [`CompileReport`] (`NGN-SEC-032`, `NGN-SEC-054`).
pub fn load_and_validate_report_blocking(
    config_path: &Path,
    prefix: &Path,
    global_directives: Option<&str>,
    strict: bool,
) -> Result<CompileReport, ReloadError> {
    // NGN-SEC-032: Pre-verify that `-g` contains only simple main-context directives (no blocks
    // or `include` statements) before invoking `validate_file_with_options`.
    if let Some(g) = global_directives {
        let mut scratch_cfg = NginoraConfig::default();
        if let Err(diags) = apply_global_directives(&mut scratch_cfg, g) {
            let rendered =
                render_diagnostics_graphical(&config_path.to_string_lossy(), None, &diags);
            return Err(ReloadError::ValidationFailed {
                diagnostics: diags,
                rendered,
            });
        }
    }

    let opts = CompileOptions {
        strict,
        ignore_unknown_directives: false,
        prefix_dir: Some(prefix.to_path_buf()),
        global_directives: global_directives.map(str::to_owned),
        base_dir: config_path.parent().map(Path::to_path_buf),
        ..CompileOptions::default()
    };

    let mut report = validate_file_with_options(config_path, &opts).map_err(|failure| {
        let rendered = failure.render_miette();
        ReloadError::ValidationFailed {
            diagnostics: failure.diagnostics,
            rendered,
        }
    })?;

    let cert_errors = verify_configured_cert_files(&report.output.config, prefix);
    report.output.diagnostics.extend(cert_errors);

    let runtime_path_errors = validate_runtime_security_paths(&report.output.config, prefix);
    report.output.diagnostics.extend(runtime_path_errors);

    apply_strict_mode(&mut report.output.diagnostics, strict);

    if has_fatal_diagnostics(&report.output.diagnostics, strict) {
        let rendered = render_diagnostics(&report.output.diagnostics, &report.sources);
        return Err(ReloadError::ValidationFailed {
            diagnostics: report.output.diagnostics,
            rendered,
        });
    }

    Ok(report)
}

/// Blocking configuration loader + `-g` applier + certificate/runtime verifier used by startup,
/// `-t`, Tier-1 reload, Admin API `validate_disk_config`, and pre-upgrade validation.
pub fn load_and_validate_blocking(
    config_path: &Path,
    prefix: &Path,
    global_directives: Option<&str>,
    strict: bool,
) -> Result<CompileOutput, ReloadError> {
    load_and_validate_report_blocking(config_path, prefix, global_directives, strict)
        .map(|rep| rep.output)
}

// ============================================================================
// Pingora `ShutdownSignalWatch` Implementation (`NginoraSignalWatch`)
// ============================================================================

/// Custom [`ShutdownSignalWatch`] passed to `pingora_core::server::Server::run(RunArgs)` so
/// Nginx-standard POSIX signals (`SIGHUP`, `SIGUSR1`, `SIGUSR2`, `SIGQUIT`, `SIGTERM`, `SIGINT`)
/// drive Nginora's Dual-Tier lifecycle cleanly instead of Pingora's inverted default signal map.
pub struct NginoraSignalWatch {
    orchestrator: Arc<SignalOrchestrator>,
    synthetic_rx: AsyncMutex<Option<mpsc::Receiver<SignalEvent>>>,
    listen_os_signals: bool,
}

impl NginoraSignalWatch {
    /// Creates a production [`NginoraSignalWatch`] listening to OS POSIX signals.
    #[must_use]
    pub fn new(orchestrator: Arc<SignalOrchestrator>) -> Self {
        Self {
            orchestrator,
            synthetic_rx: AsyncMutex::new(None),
            listen_os_signals: true,
        }
    }

    /// Creates a [`NginoraSignalWatch`] paired with a synthetic [`SignalEvent`] channel sender
    /// (for Admin API programmatic triggers or deterministic signal-loop testing).
    #[must_use]
    pub fn with_channel(
        orchestrator: Arc<SignalOrchestrator>,
        listen_os_signals: bool,
    ) -> (Self, mpsc::Sender<SignalEvent>) {
        let (tx, rx) = mpsc::channel(32);
        (
            Self {
                orchestrator,
                synthetic_rx: AsyncMutex::new(Some(rx)),
                listen_os_signals,
            },
            tx,
        )
    }

    /// Returns a reference to the underlying [`SignalOrchestrator`].
    #[must_use]
    pub fn orchestrator(&self) -> &Arc<SignalOrchestrator> {
        &self.orchestrator
    }
}

#[async_trait]
impl ShutdownSignalWatch for NginoraSignalWatch {
    async fn recv(&self) -> ShutdownSignal {
        let mut rx_guard = self.synthetic_rx.lock().await;

        if !self.listen_os_signals {
            if let Some(rx) = rx_guard.as_mut() {
                while let Some(ev) = rx.recv().await {
                    if let Some(shutdown) = self.orchestrator.process_signal_event(ev).await {
                        return shutdown;
                    }
                }
            }
            return ShutdownSignal::GracefulTerminate;
        }

        let Ok(mut sighup) = signal(SignalKind::hangup()) else {
            tracing::error!("failed to register SIGHUP handler; initiating graceful terminate");
            return ShutdownSignal::GracefulTerminate;
        };
        let Ok(mut sigusr1) = signal(SignalKind::user_defined1()) else {
            tracing::error!("failed to register SIGUSR1 handler; initiating graceful terminate");
            return ShutdownSignal::GracefulTerminate;
        };
        let Ok(mut sigusr2) = signal(SignalKind::user_defined2()) else {
            tracing::error!("failed to register SIGUSR2 handler; initiating graceful terminate");
            return ShutdownSignal::GracefulTerminate;
        };
        let Ok(mut sigquit) = signal(SignalKind::quit()) else {
            tracing::error!("failed to register SIGQUIT handler; initiating graceful terminate");
            return ShutdownSignal::GracefulTerminate;
        };
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            tracing::error!("failed to register SIGTERM handler; initiating graceful terminate");
            return ShutdownSignal::GracefulTerminate;
        };
        let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
            tracing::error!("failed to register SIGINT handler; initiating graceful terminate");
            return ShutdownSignal::GracefulTerminate;
        };

        loop {
            let next_event = if let Some(rx) = rx_guard.as_mut() {
                tokio::select! {
                    _ = sighup.recv() => SignalEvent::Hangup,
                    _ = sigusr1.recv() => SignalEvent::User1ReopenLogs,
                    _ = sigusr2.recv() => SignalEvent::User2Upgrade,
                    _ = sigquit.recv() => SignalEvent::QuitGraceful,
                    _ = sigterm.recv() => SignalEvent::Terminate,
                    _ = sigint.recv() => SignalEvent::Interrupt,
                    maybe_ev = rx.recv() => {
                        match maybe_ev {
                            Some(ev) => ev,
                            None => SignalEvent::QuitGraceful,
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = sighup.recv() => SignalEvent::Hangup,
                    _ = sigusr1.recv() => SignalEvent::User1ReopenLogs,
                    _ = sigusr2.recv() => SignalEvent::User2Upgrade,
                    _ = sigquit.recv() => SignalEvent::QuitGraceful,
                    _ = sigterm.recv() => SignalEvent::Terminate,
                    _ = sigint.recv() => SignalEvent::Interrupt,
                }
            };

            if let Some(shutdown_signal) = self.orchestrator.process_signal_event(next_event).await
            {
                return shutdown_signal;
            }
        }
    }
}
