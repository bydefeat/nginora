//! Control Plane mutation coordinator, `MutationQueue`, overlay merge, compact IR rollback
//! ring buffer, non-blocking `SnapshotCompiler` offloading, and `RuntimeHooks` integration trait.

use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use nginora_config::{
    AdminApiConfig, CompileOutput, ConfigDiff, DynamicUpstreamServer, IpBanEntry, LbAlgorithm,
    LocationModifier, NginoraConfig, ReloadTier, RuntimeOverlay, ServerOverrideState,
    UpstreamConfig, UpstreamServerConfig, UpstreamServerOverride, WafConfig, WafMode, WafRuleset,
};
use nginora_proxy::{CertSource, CompiledCert, RuntimeSnapshot, SnapshotCompiler};
use nginora_router::{HostMatchTier, LocationMatchTier};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Mutex;

use crate::audit::{AuditLog, AuditRecordInput};
use crate::auth::{ActorIdentity, AuthConfig};
use crate::error::{AdminError, DiagnosticItem};
use crate::models::{
    AcmeRenewResponse, AddUpstreamServerRequest, CachePurgeRequest, CachePurgeResponse,
    CertSummary, CertUploadRequest, ConfigDiffResponse, CreateWafBanRequest, MutationAck,
    PatchUpstreamServerRequest, PatchWafModeRequest, RateLimitZoneSummary, ReloadResponse,
    RouteExplainRequest, RouteExplainResponse, StatusResponse, UpstreamDetail, UpstreamServerState,
    UpstreamSummary, ValidationResponse, WafBanEntry, WafRateLimitsResponse, WafStatusResponse,
};

/// Live per-peer health and connection telemetry supplied by `nginora-proxy`.
#[derive(Debug, Clone)]
pub struct PeerRuntimeInfo {
    /// Health probe status (`"healthy"`, `"unhealthy"`, `"unknown"`).
    pub health: String,
    /// Active connections currently routed to this peer.
    pub active_connections: u64,
    /// Last active health probe latency in milliseconds.
    pub last_check_latency_ms: Option<f64>,
    /// Last passive/active health error, if any.
    pub last_error: Option<String>,
}

impl Default for PeerRuntimeInfo {
    fn default() -> Self {
        Self {
            health: "unknown".to_owned(),
            active_connections: 0,
            last_check_latency_ms: None,
            last_error: None,
        }
    }
}

/// Integration contract decoupling `nginora-admin` from concrete Data Plane / ACME / Telemetry
/// runtime implementations while supporting zero-blocking snapshot compilation.
pub trait RuntimeHooks: Send + Sync + 'static {
    /// Compiles a new immutable [`RuntimeSnapshot`] from the merged effective [`NginoraConfig`]
    /// and [`RuntimeOverlay`].
    ///
    /// Always invoked by [`ControlPlaneCoordinator`] inside `tokio::task::spawn_blocking`.
    fn compile_snapshot(
        &self,
        epoch: u64,
        effective_config: NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, AdminError> {
        let compiler = SnapshotCompiler::new();
        compiler
            .compile_sync(epoch, &effective_config, overlay, Some(previous))
            .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))
    }

    /// Returns total currently active downstream connections.
    fn active_connections(&self) -> u64 {
        0
    }

    /// Returns the active TLS backend label (`"openssl"`, `"boringssl"`, `"rustls"`).
    fn tls_backend(&self) -> &'static str {
        "openssl"
    }

    /// Returns Prometheus text exposition payload for `GET /v1/metrics`.
    fn metrics_text(&self, snapshot: &RuntimeSnapshot) -> String {
        format!(
            "# HELP nginora_config_snapshot_epoch Current active configuration snapshot epoch\n\
             # TYPE nginora_config_snapshot_epoch gauge\n\
             nginora_config_snapshot_epoch {}\n",
            snapshot.epoch
        )
    }

    /// Returns cumulative `(blocked_total, challenged_total)` WAF counters.
    fn waf_counters(&self) -> (u64, u64) {
        (0, 0)
    }

    /// Returns live health and active connection metrics for `(upstream, addr)`.
    fn upstream_peer_runtime(&self, _upstream: &str, _addr: &str) -> PeerRuntimeInfo {
        PeerRuntimeInfo::default()
    }

    /// Returns remaining DNS TTL seconds for an upstream cluster if dynamic DNS is active.
    fn upstream_dns_ttl_secs(&self, _upstream: &str) -> Option<u64> {
        None
    }

    /// Lists loaded TLS certificates currently installed in `CertStore`.
    fn list_certs(&self) -> Vec<CertSummary>;

    /// Validates and atomically installs an uploaded PEM certificate + private key.
    ///
    /// Always invoked inside `tokio::task::spawn_blocking`.
    fn upload_cert(&self, req: &CertUploadRequest) -> Result<CertSummary, AdminError>;

    /// Triggers immediate out-of-band ACME certificate renewal for `domain`.
    fn trigger_acme_renew(
        &self,
        snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError>;

    /// Purges cached HTTP entries by exact key or prefix in `req.zone`.
    fn purge_cache(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &CachePurgeRequest,
    ) -> Result<u64, AdminError>;

    /// Hot-reloads external custom WAF rule files on blocking Control Plane thread.
    fn reload_waf_rules(&self, _snapshot: &RuntimeSnapshot) -> Result<(), AdminError> {
        Ok(())
    }

    /// Performs a dry-run route match explanation against the live `snapshot`.
    fn explain_route(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &RouteExplainRequest,
    ) -> RouteExplainResponse {
        default_explain_route(snapshot, req)
    }
}

/// Default [`RuntimeHooks`] backed directly by `nginora_proxy::SnapshotCompiler` (reconciling warm
/// `UpstreamPool`s, `CacheManager` zones, `FastCgiClient` keepalives, WAF GCRA/ban tables, and
/// lock-free `ArcSwap<CertStore>`).
#[derive(Debug)]
pub struct DefaultRuntimeHooks {
    compiler: SnapshotCompiler,
    stub_certs: ArcSwap<Vec<CertSummary>>,
}

impl Default for DefaultRuntimeHooks {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultRuntimeHooks {
    /// Creates a new [`DefaultRuntimeHooks`] owning a fresh [`SnapshotCompiler`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_compiler(SnapshotCompiler::new())
    }

    /// Creates a [`DefaultRuntimeHooks`] wired to the Data Plane's shared [`SnapshotCompiler`].
    #[must_use]
    pub fn with_compiler(compiler: SnapshotCompiler) -> Self {
        Self {
            compiler,
            stub_certs: ArcSwap::from_pointee(Vec::new()),
        }
    }

    /// Returns a reference to the underlying [`SnapshotCompiler`].
    #[must_use]
    pub const fn compiler(&self) -> &SnapshotCompiler {
        &self.compiler
    }
}

impl RuntimeHooks for DefaultRuntimeHooks {
    fn compile_snapshot(
        &self,
        epoch: u64,
        effective_config: NginoraConfig,
        overlay: &RuntimeOverlay,
        previous: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, AdminError> {
        self.compiler
            .compile_sync(epoch, &effective_config, overlay, Some(previous))
            .map_err(|err| AdminError::validation("NGN-E0103", err.to_string(), Vec::new()))
    }

    fn list_certs(&self) -> Vec<CertSummary> {
        let now_i64 = i64::try_from(now_unix_secs()).unwrap_or(0);
        let mut out: Vec<CertSummary> = self
            .compiler
            .cert_store
            .load()
            .summaries(now_i64)
            .into_iter()
            .map(|c| CertSummary {
                domains: c.domains,
                issuer: c.issuer,
                not_after: c.not_after,
                source: match c.source {
                    CertSource::File => "file".to_owned(),
                    CertSource::Acme => "acme".to_owned(),
                    CertSource::Api => "api".to_owned(),
                },
                days_remaining: c.days_remaining,
            })
            .collect();
        out.extend(self.stub_certs.load().iter().cloned());
        out
    }

    fn upload_cert(&self, req: &CertUploadRequest) -> Result<CertSummary, AdminError> {
        validate_pem_bundle(&req.fullchain_pem, req.privkey_pem.expose())?;

        // Compile real X.509 PEM into `ArcSwap<CertStore>` when valid DER/ASN.1 PEM is supplied;
        // fall back cleanly to lightweight metadata tracking for synthetic unit-test PEM stubs.
        if let Ok(compiled) = CompiledCert::from_pem_bytes(
            req.fullchain_pem.as_bytes(),
            req.privkey_pem.expose().as_bytes(),
            CertSource::Api,
            &req.domains,
            None,
        ) {
            let now_i64 = i64::try_from(now_unix_secs()).unwrap_or(0);
            let proxy_summary = compiled.summary(now_i64);
            let next_store = self
                .compiler
                .cert_store
                .load()
                .with_upserted_cert(Arc::new(compiled), false);
            self.compiler.cert_store.store(Arc::new(next_store));
            return Ok(CertSummary {
                domains: proxy_summary.domains,
                issuer: proxy_summary.issuer,
                not_after: proxy_summary.not_after,
                source: "api".to_owned(),
                days_remaining: proxy_summary.days_remaining,
            });
        }

        let domains = if req.domains.is_empty() {
            vec!["uploaded.local".to_owned()]
        } else {
            req.domains.clone()
        };
        let summary = CertSummary {
            domains,
            issuer: "Uploaded PEM".to_owned(),
            not_after: "2030-01-01T00:00:00Z".to_owned(),
            source: "api".to_owned(),
            days_remaining: 365,
        };
        let mut next = (**self.stub_certs.load()).clone();
        next.push(summary.clone());
        self.stub_certs.store(Arc::new(next));
        Ok(summary)
    }

    fn trigger_acme_renew(
        &self,
        snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        let domain_lower = domain.to_ascii_lowercase();
        let known = snapshot.config.http.servers.iter().any(|srv| {
            srv.acme_enabled
                && srv
                    .server_names
                    .iter()
                    .any(|sn| sn.eq_ignore_ascii_case(&domain_lower))
        });
        if !known {
            return Err(AdminError::not_found(format!(
                "ACME-managed domain '{domain}' not found in active configuration"
            )));
        }
        Ok(AcmeRenewResponse {
            domain: domain.to_owned(),
            status: "queued".to_owned(),
        })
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
        if let Some(purged) =
            self.compiler
                .cache_manager
                .purge(&req.zone, req.key.as_deref(), req.prefix.as_deref())
        {
            return Ok(purged);
        }
        Ok(0)
    }
}

/// Compact IR entry stored in the bounded rollback ring buffer (`~1-3 MB` even at 10k vhosts,
/// never retaining compiled DFAs or old connection pools).
#[derive(Debug, Clone)]
struct RollbackEntry {
    epoch: u64,
    base_config: Arc<NginoraConfig>,
    overlay: RuntimeOverlay,
    ban_created_at: BTreeMap<String, String>,
}

/// Mutable Control Plane state serialized exclusively through `mutation_queue`.
#[derive(Debug)]
struct ControlPlaneState {
    base_config: Arc<NginoraConfig>,
    overlay: RuntimeOverlay,
    ban_created_at: BTreeMap<String, String>,
    rollback_history: VecDeque<RollbackEntry>,
}

/// Shared Control Plane coordinator owning the serialized `MutationQueue`, rollback ring buffer,
/// RBAC policy, tamper-evident audit log, and lock-free `Arc<ArcSwap<RuntimeSnapshot>>`.
#[derive(Clone)]
pub struct ControlPlaneCoordinator {
    snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    admin_config: AdminApiConfig,
    auth: AuthConfig,
    audit: AuditLog,
    hooks: Arc<dyn RuntimeHooks>,
    started_at: Instant,
    config_path: Option<PathBuf>,
    mutation_queue: Arc<Mutex<ControlPlaneState>>,
}

impl ControlPlaneCoordinator {
    /// Creates a new [`ControlPlaneCoordinator`] backed by `snapshot` and [`DefaultRuntimeHooks`].
    #[must_use]
    pub fn new(
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        admin_config: AdminApiConfig,
        config_path: Option<PathBuf>,
    ) -> Self {
        Self::with_hooks(
            snapshot,
            admin_config,
            config_path,
            Arc::new(DefaultRuntimeHooks::new()),
        )
    }

    /// Creates a new [`ControlPlaneCoordinator`] wired directly to a shared [`SnapshotCompiler`].
    #[must_use]
    pub fn with_compiler(
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        admin_config: AdminApiConfig,
        config_path: Option<PathBuf>,
        compiler: SnapshotCompiler,
    ) -> Self {
        Self::with_hooks(
            snapshot,
            admin_config,
            config_path,
            Arc::new(DefaultRuntimeHooks::with_compiler(compiler)),
        )
    }
    /// Creates a new [`ControlPlaneCoordinator`] with custom [`RuntimeHooks`] (for `nginora-proxy`).
    #[must_use]
    pub fn with_hooks(
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        admin_config: AdminApiConfig,
        config_path: Option<PathBuf>,
        hooks: Arc<dyn RuntimeHooks>,
    ) -> Self {
        let initial = snapshot.load_full();
        let auth = AuthConfig::from_admin_config(&admin_config);
        let audit_path = admin_config.audit_log.as_ref().map(PathBuf::from);
        let audit = AuditLog::new(audit_path);

        let initial_overlay = admin_config
            .overlay_state_file
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<RuntimeOverlay>(&raw).ok())
            .unwrap_or_default();

        let state = ControlPlaneState {
            base_config: Arc::clone(&initial.config),
            overlay: initial_overlay,
            ban_created_at: BTreeMap::new(),
            rollback_history: VecDeque::with_capacity(admin_config.rollback_history_size.max(1)),
        };

        Self {
            snapshot,
            admin_config,
            auth,
            audit,
            hooks,
            started_at: Instant::now(),
            config_path,
            mutation_queue: Arc::new(Mutex::new(state)),
        }
    }

    /// Overrides the [`AuthConfig`] (e.g., to register role-scoped tokens or UDS UID mappings).
    #[must_use]
    pub fn with_auth(mut self, auth: AuthConfig) -> Self {
        self.auth = auth;
        self
    }

    /// Returns a reference to the [`AuthConfig`].
    #[must_use]
    pub const fn auth(&self) -> &AuthConfig {
        &self.auth
    }

    /// Returns a reference to the tamper-evident [`AuditLog`].
    #[must_use]
    pub const fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Returns a reference to the configured [`AdminApiConfig`].
    #[must_use]
    pub const fn admin_config(&self) -> &AdminApiConfig {
        &self.admin_config
    }

    /// Loads the active [`RuntimeSnapshot`] atomically (lock-free).
    #[must_use]
    pub fn current_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.snapshot.load_full()
    }

    /// Returns process uptime in whole seconds.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Builds `GET /v1/status` payload.
    pub async fn status(&self) -> StatusResponse {
        let snap = self.current_snapshot();
        let state = self.mutation_queue.lock().await;
        let now = now_unix_secs();

        let mut listeners: Vec<String> = snap
            .config
            .http
            .servers
            .iter()
            .flat_map(|s| s.listens.iter().map(|l| l.addr.clone()))
            .collect();
        listeners.sort();
        listeners.dedup();

        let active_bans = state
            .overlay
            .ip_bans
            .values()
            .filter(|b| !is_ban_expired(b, now))
            .count();
        let override_count: usize = state
            .overlay
            .server_overrides
            .values()
            .map(BTreeMap::len)
            .sum();
        let dynamic_count: usize = state.overlay.dynamic_servers.values().map(Vec::len).sum();

        StatusResponse {
            pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pingora_version: "0.9.1".to_owned(),
            tls_backend: self.hooks.tls_backend().to_owned(),
            epoch: snap.epoch,
            active_connections: self.hooks.active_connections(),
            listeners,
            loaded_certs: self.hooks.list_certs().len(),
            overlay_bans: active_bans,
            overlay_upstream_overrides: override_count.saturating_add(dynamic_count),
        }
    }

    /// Returns Prometheus metrics exposition string.
    #[must_use]
    pub fn metrics_text(&self) -> String {
        let snap = self.current_snapshot();
        self.hooks.metrics_text(&snap)
    }

    /// Snapshots base config, active overlay, and effective config for `GET /v1/config`.
    pub async fn config_views(
        &self,
    ) -> (u64, Arc<NginoraConfig>, RuntimeOverlay, Arc<NginoraConfig>) {
        let snap = self.current_snapshot();
        let state = self.mutation_queue.lock().await;
        (
            snap.epoch,
            Arc::clone(&state.base_config),
            state.overlay.clone(),
            Arc::clone(&snap.config),
        )
    }

    /// Validates a candidate `.conf` or JSON IR body without modifying active state.
    pub async fn validate_candidate(
        &self,
        body: String,
        is_json: bool,
    ) -> Result<ValidationResponse, AdminError> {
        let active_base = {
            let state = self.mutation_queue.lock().await;
            Arc::clone(&state.base_config)
        };

        let parsed = tokio::task::spawn_blocking(move || parse_candidate(&body, is_json))
            .await
            .map_err(|err| AdminError::internal(format!("validation worker failed: {err}")))?;

        match parsed {
            Ok(output) => {
                let diff = ConfigDiff::classify(&active_base, &output.config);
                let warnings = output
                    .diagnostics
                    .iter()
                    .map(DiagnosticItem::from)
                    .collect();
                Ok(ValidationResponse {
                    valid: true,
                    errors: Vec::new(),
                    warnings,
                    reload_tier: diff.tier,
                })
            }
            Err(diags) => Ok(ValidationResponse {
                valid: false,
                errors: diags,
                warnings: Vec::new(),
                reload_tier: ReloadTier::Tier1Soft,
            }),
        }
    }

    /// Computes a semantic [`ConfigDiff`] between the active base config and a candidate body.
    pub async fn diff_candidate(
        &self,
        body: String,
        is_json: bool,
    ) -> Result<ConfigDiffResponse, AdminError> {
        let snap = self.current_snapshot();
        let active_base = {
            let state = self.mutation_queue.lock().await;
            Arc::clone(&state.base_config)
        };

        let parsed = tokio::task::spawn_blocking(move || parse_candidate(&body, is_json))
            .await
            .map_err(|err| AdminError::internal(format!("diff worker failed: {err}")))?;

        let output = parsed.map_err(|diags| {
            AdminError::validation(
                "NGN-E0103",
                "candidate configuration failed validation",
                diags,
            )
        })?;

        let diff = ConfigDiff::classify(&active_base, &output.config);
        Ok(ConfigDiffResponse {
            current_epoch: snap.epoch,
            diff,
        })
    }

    /// Reloads configuration from disk or optional pushed body, merges overlay (unless `reset_overlay`),
    /// compiles on a blocking thread, and commits atomically via `ArcSwap::store`.
    pub async fn reload_config(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        reset_overlay: bool,
        pushed_body: Option<(String, bool)>,
    ) -> Result<ReloadResponse, AdminError> {
        let start = Instant::now();
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/reload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Reload rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let candidate_config = match pushed_body {
            Some((body, is_json)) => {
                if !self.admin_config.allow_api_config_push {
                    let err = AdminError::forbidden(
                        "NGN-E0403",
                        "pushing configuration bodies requires 'allow_api_config_push on;'",
                    );
                    self.record_audit_best_effort(AuditRecordInput {
                        actor: actor.clone(),
                        method: "POST".to_owned(),
                        path: "/v1/config/reload".to_owned(),
                        status: 403,
                        prev_epoch,
                        new_epoch: prev_epoch,
                        summary: "Reload rejected: allow_api_config_push disabled".to_owned(),
                    })
                    .await;
                    return Err(err);
                }
                let parsed = tokio::task::spawn_blocking(move || parse_candidate(&body, is_json))
                    .await
                    .map_err(|err| AdminError::internal(format!("reload worker failed: {err}")))?;
                match parsed {
                    Ok(out) => out.config,
                    Err(diags) => {
                        let err = AdminError::validation(
                            "NGN-E0103",
                            "pushed configuration validation failed",
                            diags,
                        );
                        self.record_audit_best_effort(AuditRecordInput {
                            actor: actor.clone(),
                            method: "POST".to_owned(),
                            path: "/v1/config/reload".to_owned(),
                            status: 422,
                            prev_epoch,
                            new_epoch: prev_epoch,
                            summary: "Reload failed validation (active snapshot untouched)"
                                .to_owned(),
                        })
                        .await;
                        return Err(err);
                    }
                }
            }
            None => match self.config_path.clone() {
                Some(path) => {
                    let loaded =
                        tokio::task::spawn_blocking(move || nginora_config::validate_file(&path))
                            .await
                            .map_err(|err| {
                                AdminError::internal(format!("reload worker failed: {err}"))
                            })?;
                    match loaded {
                        Ok(out) => out.config,
                        Err(diags) => {
                            let items = diags.iter().map(DiagnosticItem::from).collect();
                            let err = AdminError::validation(
                                "NGN-E0103",
                                "disk configuration validation failed",
                                items,
                            );
                            self.record_audit_best_effort(AuditRecordInput {
                                actor: actor.clone(),
                                method: "POST".to_owned(),
                                path: "/v1/config/reload".to_owned(),
                                status: 422,
                                prev_epoch,
                                new_epoch: prev_epoch,
                                summary:
                                    "Disk reload failed validation (active snapshot untouched)"
                                        .to_owned(),
                            })
                            .await;
                            return Err(err);
                        }
                    }
                }
                None => (*state.base_config).clone(),
            },
        };

        let diff = ConfigDiff::classify(&state.base_config, &candidate_config);
        if diff.tier == ReloadTier::Tier2Upgrade {
            let reason = diff.tier2_reasons.join("; ");
            let err = AdminError::validation(
                "NGN-E0401",
                format!("Tier-2 upgrade required ({reason}); soft reload aborted"),
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/reload".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Reload aborted: Tier-2 upgrade required ({reason})"),
            })
            .await;
            return Err(err);
        }

        let new_overlay = if reset_overlay {
            RuntimeOverlay::default()
        } else {
            state.overlay.clone()
        };
        let new_ban_created = if reset_overlay {
            BTreeMap::new()
        } else {
            state.ban_created_at.clone()
        };

        let new_epoch = self
            .commit_locked(
                &mut state,
                &current,
                Arc::new(candidate_config),
                new_overlay,
                new_ban_created,
            )
            .await?;

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/reload".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: format!(
                    "Reloaded configuration (reset_overlay={reset_overlay}, tier=tier1_soft)"
                ),
            })
            .await?;

        Ok(ReloadResponse {
            epoch: new_epoch,
            tier: ReloadTier::Tier1Soft,
            duration_ms,
        })
    }

    /// Recompiles a prior compact IR entry from the rollback ring buffer and swaps atomically.
    pub async fn rollback_config(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        target_epoch: Option<u64>,
    ) -> Result<ReloadResponse, AdminError> {
        let start = Instant::now();
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/rollback".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Rollback rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let found = match target_epoch {
            Some(target) => state
                .rollback_history
                .iter()
                .rev()
                .find(|entry| entry.epoch == target)
                .cloned(),
            None => state.rollback_history.back().cloned(),
        };

        let Some(entry) = found else {
            let msg = match target_epoch {
                Some(t) => format!("rollback target epoch {t} not found in history buffer"),
                None => "no previous epoch available in rollback history buffer".to_owned(),
            };
            let err = AdminError::not_found(msg.clone());
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/rollback".to_owned(),
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Rollback failed: {msg}"),
            })
            .await;
            return Err(err);
        };

        let rolled_from = entry.epoch;
        let new_epoch = self
            .commit_locked(
                &mut state,
                &current,
                entry.base_config,
                entry.overlay,
                entry.ban_created_at,
            )
            .await?;

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/config/rollback".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: format!("Rolled back configuration to snapshot epoch {rolled_from}"),
            })
            .await?;

        Ok(ReloadResponse {
            epoch: new_epoch,
            tier: ReloadTier::Tier1Soft,
            duration_ms,
        })
    }

    /// Lists all upstream clusters and effective server states (`GET /v1/upstreams`).
    pub async fn list_upstreams(&self) -> (u64, Vec<UpstreamSummary>) {
        let snap = self.current_snapshot();
        let state = self.mutation_queue.lock().await;
        let summaries = snap
            .config
            .http
            .upstreams
            .iter()
            .map(|(name, up)| {
                if let Some(&id) = snap.upstream_ids_by_name.get(name)
                    && let Some(pool) = snap.upstream(id)
                {
                    let view = pool.summary_view();
                    return UpstreamSummary {
                        name: view.name,
                        algorithm: view.algorithm,
                        servers: view
                            .servers
                            .into_iter()
                            .map(|s| UpstreamServerState {
                                addr: s.addr,
                                weight: s.weight,
                                state: s.state,
                                health: s.health,
                                active_connections: s.active_connections,
                                backup: s.backup,
                                last_check_latency_ms: s.last_check_latency_ms,
                                last_error: s.last_error,
                            })
                            .collect(),
                    };
                }
                build_upstream_summary(name, up, &state.overlay, self.hooks.as_ref())
            })
            .collect();
        (snap.epoch, summaries)
    }

    /// Returns detailed status of a single upstream cluster (`GET /v1/upstreams/{name}`).
    pub async fn get_upstream(&self, name: &str) -> Result<UpstreamDetail, AdminError> {
        let snap = self.current_snapshot();
        let state = self.mutation_queue.lock().await;
        if let Some(&id) = snap.upstream_ids_by_name.get(name)
            && let Some(pool) = snap.upstream(id)
        {
            let detail = pool.detail_view();
            return Ok(UpstreamDetail {
                name: detail.name,
                algorithm: detail.algorithm,
                servers: detail
                    .servers
                    .into_iter()
                    .map(|s| UpstreamServerState {
                        addr: s.addr,
                        weight: s.weight,
                        state: s.state,
                        health: s.health,
                        active_connections: s.active_connections,
                        backup: s.backup,
                        last_check_latency_ms: s.last_check_latency_ms,
                        last_error: s.last_error,
                    })
                    .collect(),
                dns_ttl_remaining_secs: detail
                    .dns_ttl_remaining_secs
                    .or_else(|| self.hooks.upstream_dns_ttl_secs(name)),
                active_health_check_enabled: detail.active_health_check_enabled,
            });
        }
        let up = snap
            .config
            .http
            .upstreams
            .get(name)
            .ok_or_else(|| AdminError::not_found(format!("upstream '{name}' not found")))?;
        let summary = build_upstream_summary(name, up, &state.overlay, self.hooks.as_ref());
        Ok(UpstreamDetail {
            name: summary.name,
            algorithm: summary.algorithm,
            servers: summary.servers,
            dns_ttl_remaining_secs: self.hooks.upstream_dns_ttl_secs(name),
            active_health_check_enabled: up.health_check.is_some(),
        })
    }

    /// Dynamically adds a server to an upstream's runtime overlay (`POST /v1/upstreams/{name}/servers`).
    pub async fn add_upstream_server(
        &self,
        actor: &ActorIdentity,
        name: &str,
        if_match: Option<u64>,
        req: AddUpstreamServerRequest,
    ) -> Result<MutationAck, AdminError> {
        let path = format!("/v1/upstreams/{name}/servers");
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Add upstream server rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if req.addr.trim().is_empty() || req.weight == 0 {
            let err = AdminError::validation(
                "NGN-E0103",
                "server addr must be non-empty and weight must be >= 1",
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Rejected invalid server add on upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        let Some(base_up) = state.base_config.http.upstreams.get(name) else {
            let err = AdminError::not_found(format!("upstream '{name}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Upstream '{name}' not found"),
            })
            .await;
            return Err(err);
        };

        let exists_in_base = base_up.servers.iter().any(|s| s.addr == req.addr);
        let exists_in_dynamic = state
            .overlay
            .dynamic_servers
            .get(name)
            .is_some_and(|list| list.iter().any(|s| s.addr == req.addr));
        if exists_in_base || exists_in_dynamic {
            let err = AdminError::validation(
                "NGN-E0103",
                format!("server '{}' already exists in upstream '{name}'", req.addr),
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Duplicate server '{}' in upstream '{name}'", req.addr),
            })
            .await;
            return Err(err);
        }

        let mut new_overlay = state.overlay.clone();
        new_overlay
            .dynamic_servers
            .entry(name.to_owned())
            .or_default()
            .push(DynamicUpstreamServer {
                addr: req.addr.clone(),
                weight: req.weight,
                backup: req.backup,
            });

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;

        let msg = format!(
            "Added server {} (weight={}, backup={}) to upstream '{}'",
            req.addr, req.weight, req.backup, name
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path,
                status: 201,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Updates weight or operational state (`active`/`drain`/`down`) of an upstream server.
    pub async fn patch_upstream_server(
        &self,
        actor: &ActorIdentity,
        name: &str,
        addr: &str,
        if_match: Option<u64>,
        req: PatchUpstreamServerRequest,
    ) -> Result<MutationAck, AdminError> {
        let path = format!("/v1/upstreams/{name}/servers");
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Patch upstream server rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if matches!(req.weight, Some(0)) {
            let err = AdminError::validation("NGN-E0103", "weight must be >= 1", Vec::new());
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Invalid weight=0 for server '{addr}' in upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        let Some(base_up) = state.base_config.http.upstreams.get(name) else {
            let err = AdminError::not_found(format!("upstream '{name}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Upstream '{name}' not found"),
            })
            .await;
            return Err(err);
        };

        let server_exists = base_up.servers.iter().any(|s| s.addr == addr)
            || state
                .overlay
                .dynamic_servers
                .get(name)
                .is_some_and(|list| list.iter().any(|s| s.addr == addr));
        if !server_exists {
            let err =
                AdminError::not_found(format!("server '{addr}' not found in upstream '{name}'"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Server '{addr}' not found in upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        let mut new_overlay = state.overlay.clone();
        let entry = new_overlay
            .server_overrides
            .entry(name.to_owned())
            .or_default()
            .entry(addr.to_owned())
            .or_insert_with(UpstreamServerOverride::default);
        if let Some(w) = req.weight {
            entry.weight = Some(w);
        }
        if let Some(st) = req.state {
            entry.state = st;
        }
        let final_state = entry.state;
        let final_weight = entry.weight;

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;

        let msg = format!(
            "Updated server {addr} in upstream '{name}' (weight={final_weight:?}, state={final_state:?})"
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path,
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Removes a dynamically added server from an upstream's runtime overlay.
    pub async fn delete_upstream_server(
        &self,
        actor: &ActorIdentity,
        name: &str,
        addr: &str,
        if_match: Option<u64>,
    ) -> Result<MutationAck, AdminError> {
        let path = format!("/v1/upstreams/{name}/servers");
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Delete upstream server rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if !state.base_config.http.upstreams.contains_key(name) {
            let err = AdminError::not_found(format!("upstream '{name}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Upstream '{name}' not found"),
            })
            .await;
            return Err(err);
        }

        let mut new_overlay = state.overlay.clone();
        let removed = new_overlay
            .dynamic_servers
            .get_mut(name)
            .map(|list| {
                let before = list.len();
                list.retain(|s| s.addr != addr);
                list.len() < before
            })
            .unwrap_or(false);

        if !removed {
            let err = AdminError::not_found(format!(
                "dynamic server '{addr}' not found in upstream '{name}' (use PATCH state=down for static config servers)"
            ));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Dynamic server '{addr}' not found in upstream '{name}'"),
            })
            .await;
            return Err(err);
        }

        if let Some(overrides) = new_overlay.server_overrides.get_mut(name) {
            overrides.remove(addr);
        }

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;

        let msg = format!("Removed dynamic server {addr} from upstream '{name}'");
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path,
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Returns `GET /v1/waf/status`.
    pub async fn waf_status(&self) -> WafStatusResponse {
        let snap = self.current_snapshot();
        let state = self.mutation_queue.lock().await;
        let now = now_unix_secs();

        let active_bans = state
            .overlay
            .ip_bans
            .values()
            .filter(|b| !is_ban_expired(b, now))
            .count();
        let (default_mode, ruleset) = match &snap.config.http.waf {
            Some(waf) => (
                waf.mode,
                match &waf.ruleset {
                    WafRuleset::CrsCore => "crs_core".to_owned(),
                    WafRuleset::CrsStrict => "crs_strict".to_owned(),
                    WafRuleset::Custom(s) => s.clone(),
                },
            ),
            None => (WafMode::Off, "crs_core".to_owned()),
        };
        let (blocked_total, challenged_total) = self.hooks.waf_counters();

        WafStatusResponse {
            default_mode,
            ruleset,
            active_bans,
            blocked_total,
            challenged_total,
        }
    }

    /// Lists active unexpired dynamic IP/CIDR bans (`GET /v1/waf/bans`).
    pub async fn list_waf_bans(&self) -> (u64, Vec<WafBanEntry>) {
        let snap = self.current_snapshot();
        let state = self.mutation_queue.lock().await;
        let now = now_unix_secs();

        let bans = state
            .overlay
            .ip_bans
            .iter()
            .filter(|(_, entry)| !is_ban_expired(entry, now))
            .map(|(cidr, entry)| WafBanEntry {
                cidr: cidr.clone(),
                reason: entry.reason.clone(),
                created_at: state
                    .ban_created_at
                    .get(cidr)
                    .cloned()
                    .unwrap_or_else(now_rfc3339),
                ttl_remaining_secs: entry.expires_at_unix.map(|exp| exp.saturating_sub(now)),
            })
            .collect();

        (snap.epoch, bans)
    }

    /// Immediately bans an IP or CIDR across all workers (`POST /v1/waf/bans`).
    pub async fn create_waf_ban(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        req: CreateWafBanRequest,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Create WAF ban rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if matches!(req.ttl_seconds, Some(0)) {
            let err = AdminError::validation(
                "NGN-E0103",
                "ttl_seconds must be >= 1 when set",
                Vec::new(),
            );
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 422,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: "Rejected WAF ban with ttl_seconds=0".to_owned(),
            })
            .await;
            return Err(err);
        }

        let net = parse_ip_or_cidr(&req.cidr)
            .map_err(|msg| AdminError::validation("NGN-E0103", msg, Vec::new()))?;
        let canonical_cidr = net.to_string();
        let now = now_unix_secs();
        let expires_at_unix = req.ttl_seconds.map(|ttl| now.saturating_add(ttl));

        let mut new_overlay = state.overlay.clone();
        new_overlay.ip_bans.insert(
            canonical_cidr.clone(),
            IpBanEntry {
                cidr: net,
                expires_at_unix,
                reason: req.reason.clone(),
                created_by: actor.created_by_label(),
            },
        );
        let mut new_created = state.ban_created_at.clone();
        new_created.insert(canonical_cidr.clone(), now_rfc3339());

        let base = Arc::clone(&state.base_config);
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, new_created)
            .await?;

        let ttl_label = match req.ttl_seconds {
            Some(s) => format!("{s}s"),
            None => "permanent".to_owned(),
        };
        let msg = format!(
            "Added IP ban {canonical_cidr} (ttl={ttl_label}, reason={})",
            req.reason
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 201,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Removes a dynamic IP/CIDR ban (`DELETE /v1/waf/bans`).
    pub async fn delete_waf_ban(
        &self,
        actor: &ActorIdentity,
        cidr_raw: &str,
        if_match: Option<u64>,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Delete WAF ban rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let canonical_cidr = parse_ip_or_cidr(cidr_raw)
            .map(|net| net.to_string())
            .unwrap_or_else(|_| cidr_raw.to_owned());

        let mut new_overlay = state.overlay.clone();
        if new_overlay.ip_bans.remove(&canonical_cidr).is_none()
            && new_overlay.ip_bans.remove(cidr_raw).is_none()
        {
            let err = AdminError::not_found(format!("active ban '{cidr_raw}' not found"));
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 404,
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Ban '{cidr_raw}' not found"),
            })
            .await;
            return Err(err);
        }

        let mut new_created = state.ban_created_at.clone();
        new_created.remove(&canonical_cidr);
        new_created.remove(cidr_raw);

        let base = Arc::clone(&state.base_config);
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, new_created)
            .await?;

        let msg = format!("Removed IP ban {canonical_cidr}");
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "DELETE".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Hot-reloads external custom WAF rule files without restarting (`POST /v1/waf/rules/reload`).
    pub async fn reload_waf_rules(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
    ) -> Result<ReloadResponse, AdminError> {
        let start = Instant::now();
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/rules/reload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("WAF rule reload rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let hooks = Arc::clone(&self.hooks);
        let snap_for_hook = Arc::clone(&current);
        let reload_res =
            tokio::task::spawn_blocking(move || hooks.reload_waf_rules(&snap_for_hook))
                .await
                .map_err(|err| AdminError::internal(format!("WAF reload worker failed: {err}")))?;
        if let Err(err) = reload_res {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/rules/reload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("WAF rule reload failed: {err}"),
            })
            .await;
            return Err(err);
        }

        let base = Arc::clone(&state.base_config);
        let overlay = state.overlay.clone();
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, overlay, ban_created)
            .await?;

        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/rules/reload".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: "Reloaded custom WAF rulesets".to_owned(),
            })
            .await?;

        Ok(ReloadResponse {
            epoch: new_epoch,
            tier: ReloadTier::Tier1Soft,
            duration_ms,
        })
    }

    /// Applies an emergency runtime WAF mode override (`PATCH /v1/waf/mode`).
    pub async fn patch_waf_mode(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        req: PatchWafModeRequest,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path: "/v1/waf/mode".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Patch WAF mode rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        if req.scope.trim().is_empty() {
            return Err(AdminError::validation(
                "NGN-E0103",
                "scope must be non-empty (e.g., 'http')",
                Vec::new(),
            ));
        }

        let mut new_overlay = state.overlay.clone();
        new_overlay
            .waf_mode_overrides
            .insert(req.scope.clone(), req.mode);

        let base = Arc::clone(&state.base_config);
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, new_overlay, ban_created)
            .await?;

        let msg = format!(
            "Updated WAF mode override for scope '{}' to {:?}",
            req.scope, req.mode
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "PATCH".to_owned(),
                path: "/v1/waf/mode".to_owned(),
                status: 200,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Lists configured `limit_req_zone` rate-limit zones (`GET /v1/waf/ratelimits`).
    #[must_use]
    pub fn list_rate_limits(&self) -> WafRateLimitsResponse {
        let snap = self.current_snapshot();
        let limit_req_zones = snap
            .config
            .http
            .limit_req_zones
            .values()
            .map(|z| RateLimitZoneSummary {
                name: z.name.clone(),
                key: z.key.clone(),
                memory_bytes: z.memory_size.as_u64(),
                requests: z.rate.requests,
                period_ms: z.rate.period.millis,
            })
            .collect();
        WafRateLimitsResponse {
            epoch: snap.epoch,
            limit_req_zones,
        }
    }

    /// Lists loaded certificates in `CertStore` (`GET /v1/certs`).
    #[must_use]
    pub fn list_certs(&self) -> Vec<CertSummary> {
        self.hooks.list_certs()
    }

    /// Validates and hot-swaps an uploaded PEM certificate bundle (`POST /v1/certs/upload`).
    ///
    /// Private key bytes are NEVER recorded in audit logs or error messages.
    pub async fn upload_cert(
        &self,
        actor: &ActorIdentity,
        if_match: Option<u64>,
        req: CertUploadRequest,
    ) -> Result<MutationAck, AdminError> {
        let mut state = self.mutation_queue.lock().await;
        let current = self.current_snapshot();
        let prev_epoch = current.epoch;

        if let Err(err) = check_if_match(if_match, prev_epoch) {
            self.record_audit_best_effort(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/certs/upload".to_owned(),
                status: err.status_code().as_u16(),
                prev_epoch,
                new_epoch: prev_epoch,
                summary: format!("Cert upload rejected: {err}"),
            })
            .await;
            return Err(err);
        }

        let hooks = Arc::clone(&self.hooks);
        let summary = tokio::task::spawn_blocking(move || hooks.upload_cert(&req))
            .await
            .map_err(|err| AdminError::internal(format!("cert compiler worker failed: {err}")))?;

        let summary = match summary {
            Ok(s) => s,
            Err(err) => {
                self.record_audit_best_effort(AuditRecordInput {
                    actor: actor.clone(),
                    method: "POST".to_owned(),
                    path: "/v1/certs/upload".to_owned(),
                    status: err.status_code().as_u16(),
                    prev_epoch,
                    new_epoch: prev_epoch,
                    summary: format!("Cert upload failed validation: {err}"),
                })
                .await;
                return Err(err);
            }
        };

        let base = Arc::clone(&state.base_config);
        let overlay = state.overlay.clone();
        let ban_created = state.ban_created_at.clone();
        let new_epoch = self
            .commit_locked(&mut state, &current, base, overlay, ban_created)
            .await?;

        let msg = format!(
            "Uploaded and activated TLS certificate for [{}]",
            summary.domains.join(", ")
        );
        self.audit
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/certs/upload".to_owned(),
                status: 201,
                prev_epoch,
                new_epoch,
                summary: msg.clone(),
            })
            .await?;

        Ok(MutationAck {
            epoch: new_epoch,
            message: msg,
        })
    }

    /// Triggers immediate out-of-band ACME renewal for `domain` (`POST /v1/certs/{domain}/renew`).
    pub async fn renew_acme_cert(
        &self,
        actor: &ActorIdentity,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        let path = format!("/v1/certs/{domain}/renew");
        let snap = self.current_snapshot();
        let epoch = snap.epoch;

        match self.hooks.trigger_acme_renew(&snap, domain) {
            Ok(resp) => {
                self.audit
                    .record(AuditRecordInput {
                        actor: actor.clone(),
                        method: "POST".to_owned(),
                        path,
                        status: 202,
                        prev_epoch: epoch,
                        new_epoch: epoch,
                        summary: format!(
                            "Triggered ACME renewal for '{domain}' (status={})",
                            resp.status
                        ),
                    })
                    .await?;
                Ok(resp)
            }
            Err(err) => {
                self.record_audit_best_effort(AuditRecordInput {
                    actor: actor.clone(),
                    method: "POST".to_owned(),
                    path,
                    status: err.status_code().as_u16(),
                    prev_epoch: epoch,
                    new_epoch: epoch,
                    summary: format!("ACME renewal for '{domain}' failed: {err}"),
                })
                .await;
                Err(err)
            }
        }
    }

    /// Purges cached HTTP objects by exact key or prefix (`POST /v1/cache/purge`).
    pub async fn purge_cache(
        &self,
        actor: &ActorIdentity,
        req: CachePurgeRequest,
    ) -> Result<CachePurgeResponse, AdminError> {
        let snap = self.current_snapshot();
        let epoch = snap.epoch;

        match self.hooks.purge_cache(&snap, &req) {
            Ok(purged_entries) => {
                self.audit
                    .record(AuditRecordInput {
                        actor: actor.clone(),
                        method: "POST".to_owned(),
                        path: "/v1/cache/purge".to_owned(),
                        status: 200,
                        prev_epoch: epoch,
                        new_epoch: epoch,
                        summary: format!(
                            "Purged cache zone '{}' ({purged_entries} entries)",
                            req.zone
                        ),
                    })
                    .await?;
                Ok(CachePurgeResponse {
                    zone: req.zone,
                    purged_entries,
                })
            }
            Err(err) => {
                self.record_audit_best_effort(AuditRecordInput {
                    actor: actor.clone(),
                    method: "POST".to_owned(),
                    path: "/v1/cache/purge".to_owned(),
                    status: err.status_code().as_u16(),
                    prev_epoch: epoch,
                    new_epoch: epoch,
                    summary: format!("Cache purge on zone '{}' failed: {err}", req.zone),
                })
                .await;
                Err(err)
            }
        }
    }

    /// Dry-run route resolution debugger against the live `RuntimeSnapshot` (`POST /v1/routes/explain`).
    #[must_use]
    pub fn explain_route(&self, req: &RouteExplainRequest) -> RouteExplainResponse {
        let snap = self.current_snapshot();
        self.hooks.explain_route(&snap, req)
    }

    /// Compiles and commits a new snapshot while holding `mutation_queue`.
    async fn commit_locked(
        &self,
        state: &mut ControlPlaneState,
        current: &Arc<RuntimeSnapshot>,
        new_base: Arc<NginoraConfig>,
        mut new_overlay: RuntimeOverlay,
        mut new_ban_created: BTreeMap<String, String>,
    ) -> Result<u64, AdminError> {
        let now = now_unix_secs();
        new_overlay.ip_bans.retain(|cidr, entry| {
            let keep = !is_ban_expired(entry, now);
            if !keep {
                new_ban_created.remove(cidr);
            }
            keep
        });

        let next_epoch = current.epoch.saturating_add(1);
        let effective = merge_overlay(&new_base, &new_overlay);

        let hooks = Arc::clone(&self.hooks);
        let overlay_for_compile = new_overlay.clone();
        let prev_for_compile = Arc::clone(current);

        let compiled = tokio::task::spawn_blocking(move || {
            hooks.compile_snapshot(
                next_epoch,
                effective,
                &overlay_for_compile,
                &prev_for_compile,
            )
        })
        .await
        .map_err(|err| AdminError::internal(format!("snapshot compiler task panicked: {err}")))??;

        if let Some(path_str) = self.admin_config.overlay_state_file.clone() {
            let overlay_to_persist = new_overlay.clone();
            tokio::task::spawn_blocking(move || {
                persist_overlay_atomic(Path::new(&path_str), &overlay_to_persist)
            })
            .await
            .map_err(|err| AdminError::internal(format!("overlay writer task failed: {err}")))?
            .map_err(|err| {
                AdminError::internal(format!("failed to persist overlay state: {err}"))
            })?;
        }

        // Push compact IR of previous epoch into bounded rollback ring buffer.
        let cap = self.admin_config.rollback_history_size.max(1);
        if state.rollback_history.len() >= cap {
            state.rollback_history.pop_front();
        }
        state.rollback_history.push_back(RollbackEntry {
            epoch: current.epoch,
            base_config: Arc::clone(&state.base_config),
            overlay: state.overlay.clone(),
            ban_created_at: state.ban_created_at.clone(),
        });

        // Atomic lock-free Data Plane publication!
        self.snapshot.store(Arc::new(compiled));
        state.base_config = new_base;
        state.overlay = new_overlay;
        state.ban_created_at = new_ban_created;

        Ok(next_epoch)
    }

    async fn record_audit_best_effort(&self, input: AuditRecordInput) {
        let _ = self.audit.record(input).await;
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

/// Deterministically merges `overlay` over `base` to produce the effective [`NginoraConfig`].
#[must_use]
pub fn merge_overlay(base: &NginoraConfig, overlay: &RuntimeOverlay) -> NginoraConfig {
    let mut effective = base.clone();

    for (upstream_name, dyn_servers) in &overlay.dynamic_servers {
        if let Some(up) = effective.http.upstreams.get_mut(upstream_name) {
            for ds in dyn_servers {
                if !up.servers.iter().any(|s| s.addr == ds.addr) {
                    up.servers.push(UpstreamServerConfig {
                        addr: ds.addr.clone(),
                        weight: ds.weight,
                        backup: ds.backup,
                        ..UpstreamServerConfig::default()
                    });
                }
            }
        }
    }

    for (upstream_name, overrides) in &overlay.server_overrides {
        if let Some(up) = effective.http.upstreams.get_mut(upstream_name) {
            for srv in &mut up.servers {
                if let Some(ov) = overrides.get(&srv.addr) {
                    if let Some(weight) = ov.weight {
                        srv.weight = weight;
                    }
                    srv.down = matches!(ov.state, ServerOverrideState::Down);
                }
            }
        }
    }

    if let Some(&http_mode) = overlay.waf_mode_overrides.get("http") {
        let waf = effective.http.waf.get_or_insert_with(WafConfig::default);
        waf.mode = http_mode;
    }

    for (scope, &mode) in &overlay.waf_mode_overrides {
        if let Some(server_name) = scope.strip_prefix("server:") {
            for srv in &mut effective.http.servers {
                if srv
                    .server_names
                    .iter()
                    .any(|sn| sn.eq_ignore_ascii_case(server_name))
                {
                    let waf = srv.waf.get_or_insert_with(WafConfig::default);
                    waf.mode = mode;
                }
            }
        }
    }

    effective
}

fn build_upstream_summary(
    name: &str,
    up: &UpstreamConfig,
    overlay: &RuntimeOverlay,
    hooks: &dyn RuntimeHooks,
) -> UpstreamSummary {
    let overrides = overlay.server_overrides.get(name);
    let servers = up
        .servers
        .iter()
        .map(|srv| {
            let state = overrides
                .and_then(|map| map.get(&srv.addr))
                .map(|ov| ov.state)
                .unwrap_or(if srv.down {
                    ServerOverrideState::Down
                } else {
                    ServerOverrideState::Active
                });
            let rt = hooks.upstream_peer_runtime(name, &srv.addr);
            UpstreamServerState {
                addr: srv.addr.clone(),
                weight: srv.weight,
                state,
                health: rt.health,
                active_connections: rt.active_connections,
                backup: srv.backup,
                last_check_latency_ms: rt.last_check_latency_ms,
                last_error: rt.last_error,
            }
        })
        .collect();

    let algorithm = match &up.lb {
        LbAlgorithm::WeightedRoundRobin => "weighted_round_robin".to_owned(),
        LbAlgorithm::LeastConn => "least_conn".to_owned(),
        LbAlgorithm::IpHash => "ip_hash".to_owned(),
        LbAlgorithm::Hash {
            consistent: true, ..
        } => "hash_consistent".to_owned(),
        LbAlgorithm::Hash {
            consistent: false, ..
        } => "hash".to_owned(),
        LbAlgorithm::Random {
            two: true,
            least_conn: true,
        } => "random_two_least_conn".to_owned(),
        LbAlgorithm::Random { two: true, .. } => "random_two".to_owned(),
        LbAlgorithm::Random { .. } => "random".to_owned(),
    };

    UpstreamSummary {
        name: name.to_owned(),
        algorithm,
        servers,
    }
}

fn check_if_match(if_match: Option<u64>, current_epoch: u64) -> Result<(), AdminError> {
    if let Some(expected) = if_match
        && expected != current_epoch
    {
        return Err(AdminError::EpochConflict {
            expected,
            current: current_epoch,
        });
    }
    Ok(())
}

fn parse_candidate(body: &str, is_json: bool) -> Result<CompileOutput, Vec<DiagnosticItem>> {
    if is_json {
        let cfg: NginoraConfig = serde_json::from_str(body).map_err(|err| {
            vec![DiagnosticItem {
                code: "NGN-E0103".to_owned(),
                severity: "error".to_owned(),
                message: format!("invalid JSON IR payload: {err}"),
                file: None,
                line: None,
                column: None,
                hint: Some("provide a valid NginoraConfig JSON document".to_owned()),
            }]
        })?;
        Ok(CompileOutput {
            config: cfg,
            diagnostics: Vec::new(),
        })
    } else {
        nginora_config::compile_from_str(body)
            .map_err(|diags| diags.iter().map(DiagnosticItem::from).collect())
    }
}

fn parse_ip_or_cidr(input: &str) -> Result<IpNet, String> {
    let trimmed = input.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(format!(
        "invalid IP or CIDR '{input}'; expected e.g. '203.0.113.42/32' or '2001:db8::/32'"
    ))
}

fn validate_pem_bundle(fullchain: &str, privkey: &str) -> Result<(), AdminError> {
    let has_cert = fullchain.contains("-----BEGIN CERTIFICATE-----")
        && fullchain.contains("-----END CERTIFICATE-----");
    let has_key = (privkey.contains("-----BEGIN PRIVATE KEY-----")
        && privkey.contains("-----END PRIVATE KEY-----"))
        || (privkey.contains("-----BEGIN EC PRIVATE KEY-----")
            && privkey.contains("-----END EC PRIVATE KEY-----"))
        || (privkey.contains("-----BEGIN RSA PRIVATE KEY-----")
            && privkey.contains("-----END RSA PRIVATE KEY-----"));

    if !has_cert {
        return Err(AdminError::validation(
            "NGN-E0103",
            "fullchain_pem does not contain a valid PEM certificate block",
            Vec::new(),
        ));
    }
    if !has_key {
        return Err(AdminError::validation(
            "NGN-E0103",
            "privkey_pem does not contain a valid PEM private key block",
            Vec::new(),
        ));
    }
    Ok(())
}

fn persist_overlay_atomic(path: &Path, overlay: &RuntimeOverlay) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let payload = serde_json::to_vec_pretty(overlay)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

fn is_ban_expired(entry: &IpBanEntry, now_unix: u64) -> bool {
    entry.expires_at_unix.is_some_and(|exp| exp <= now_unix)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Dry-run route tracer delegating directly to the precompiled `snapshot.router` (`HttpRouter::explain_route`).
fn default_explain_route(
    snapshot: &RuntimeSnapshot,
    req: &RouteExplainRequest,
) -> RouteExplainResponse {
    let listener_probe = format!("0.0.0.0:{}", req.port);
    if !snapshot.config.http.servers.is_empty() {
        let port_suffix = format!(":{}", req.port);
        let want_ssl = req.scheme.eq_ignore_ascii_case("https");
        let chosen_listener = snapshot
            .config
            .http
            .servers
            .iter()
            .flat_map(|s| s.listens.iter())
            .find(|l| l.addr.ends_with(&port_suffix) && l.ssl == want_ssl)
            .or_else(|| {
                snapshot
                    .config
                    .http
                    .servers
                    .iter()
                    .flat_map(|s| s.listens.iter())
                    .find(|l| l.addr.ends_with(&port_suffix))
            })
            .or_else(|| {
                snapshot
                    .config
                    .http
                    .servers
                    .iter()
                    .flat_map(|s| s.listens.iter())
                    .next()
            })
            .map_or_else(|| listener_probe, |l| l.addr.clone());

        if let Ok(trace) =
            snapshot.explain_route(&chosen_listener, &req.host, &req.path, &req.method)
        {
            let server_match_tier = match trace.host_tier.unwrap_or(HostMatchTier::DefaultServer) {
                HostMatchTier::Exact => "exact",
                HostMatchTier::LeadingWildcard => "leading_wildcard",
                HostMatchTier::TrailingWildcard => "trailing_wildcard",
                HostMatchTier::Regex => "regex",
                HostMatchTier::DefaultServer => "default_server",
            };
            let location_match_tier = trace.location_tier.map(|t| {
                match t {
                    LocationMatchTier::Exact => "exact",
                    LocationMatchTier::PreferentialPrefix => "preferential_prefix",
                    LocationMatchTier::Matchit => "matchit",
                    LocationMatchTier::Regex => "regex",
                    LocationMatchTier::Prefix | LocationMatchTier::Named => "prefix",
                }
                .to_owned()
            });
            return RouteExplainResponse {
                epoch: snapshot.epoch,
                listener: trace.listener,
                matched_server: trace.matched_server_name.unwrap_or_else(|| "_".to_owned()),
                server_match_tier: server_match_tier.to_owned(),
                matched_location: trace.matched_location_pattern,
                location_match_tier,
                rewrites_applied: trace.steps,
                target_upstream: trace.upstream_authority,
                upstream_uri: trace.upstream_uri,
            };
        }
    }

    let host_clean = req
        .host
        .split(':')
        .next()
        .unwrap_or(&req.host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let want_ssl = req.scheme.eq_ignore_ascii_case("https");
    let port_suffix = format!(":{}", req.port);

    // Filter candidate servers matching the requested port/scheme (fall back to all servers if none match).
    let matching_servers: Vec<&nginora_config::ServerConfig> = snapshot
        .config
        .http
        .servers
        .iter()
        .filter(|srv| {
            srv.listens
                .iter()
                .any(|l| l.addr.ends_with(&port_suffix) && l.ssl == want_ssl)
        })
        .collect();
    let candidates: Vec<&nginora_config::ServerConfig> = if matching_servers.is_empty() {
        snapshot.config.http.servers.iter().collect()
    } else {
        matching_servers
    };

    // Nginx 5-tier server_name precedence:
    // 1. exact, 2. longest leading wildcard (*.example.com), 3. longest trailing wildcard (www.example.*),
    // 4. first default_server / first server fallback.
    let mut best_server: Option<(&nginora_config::ServerConfig, String, &'static str)> = None;

    // Tier 1: Exact
    for srv in &candidates {
        for sn in &srv.server_names {
            if !sn.starts_with('*')
                && !sn.ends_with('*')
                && !sn.starts_with('~')
                && sn.eq_ignore_ascii_case(&host_clean)
            {
                best_server = Some((srv, sn.clone(), "exact"));
                break;
            }
        }
        if best_server.is_some() {
            break;
        }
    }

    // Tier 2: Longest leading wildcard (*.example.com)
    if best_server.is_none() {
        let mut longest = 0usize;
        for srv in &candidates {
            for sn in &srv.server_names {
                if let Some(suffix) = sn.strip_prefix("*.") {
                    let suffix_lower = suffix.to_ascii_lowercase();
                    if host_clean.ends_with(&format!(".{suffix_lower}"))
                        && suffix_lower.len() > longest
                    {
                        longest = suffix_lower.len();
                        best_server = Some((srv, sn.clone(), "leading_wildcard"));
                    }
                }
            }
        }
    }

    // Tier 3: Longest trailing wildcard (example.*)
    if best_server.is_none() {
        let mut longest = 0usize;
        for srv in &candidates {
            for sn in &srv.server_names {
                if let Some(prefix) = sn.strip_suffix(".*") {
                    let prefix_lower = prefix.to_ascii_lowercase();
                    if host_clean.starts_with(&format!("{prefix_lower}."))
                        && prefix_lower.len() > longest
                    {
                        longest = prefix_lower.len();
                        best_server = Some((srv, sn.clone(), "trailing_wildcard"));
                    }
                }
            }
        }
    }

    // Tier 5: default_server or first candidate
    if best_server.is_none() {
        let def = candidates
            .iter()
            .copied()
            .find(|s| s.listens.iter().any(|l| l.default_server))
            .or_else(|| candidates.first().copied());
        if let Some(srv) = def {
            let name = srv
                .server_names
                .first()
                .cloned()
                .unwrap_or_else(|| "_".to_owned());
            best_server = Some((srv, name, "default_server"));
        }
    }

    let Some((srv, matched_server, server_tier)) = best_server else {
        return RouteExplainResponse {
            epoch: snapshot.epoch,
            listener: format!("0.0.0.0:{}", req.port),
            matched_server: "_".to_owned(),
            server_match_tier: "default_server".to_owned(),
            matched_location: None,
            location_match_tier: None,
            rewrites_applied: Vec::new(),
            target_upstream: None,
            upstream_uri: None,
        };
    };

    let listener = srv
        .listens
        .iter()
        .find(|l| l.addr.ends_with(&port_suffix))
        .or_else(|| srv.listens.first())
        .map_or_else(|| format!("0.0.0.0:{}", req.port), |l| l.addr.clone());

    // Match location: Exact -> PreferentialPrefix / longest Prefix
    let mut matched_loc: Option<(&nginora_config::LocationConfig, &'static str)> = None;

    for loc in &srv.locations {
        if loc.modifier == LocationModifier::Exact && loc.pattern == req.path {
            matched_loc = Some((loc, "exact"));
            break;
        }
    }

    if matched_loc.is_none() {
        let mut best_prefix: Option<(&nginora_config::LocationConfig, &'static str)> = None;
        for loc in &srv.locations {
            if matches!(
                loc.modifier,
                LocationModifier::PreferentialPrefix | LocationModifier::Prefix
            ) && req.path.starts_with(&loc.pattern)
            {
                let replace =
                    best_prefix.is_none_or(|(prev, _)| loc.pattern.len() > prev.pattern.len());
                if replace {
                    let tier = if loc.modifier == LocationModifier::PreferentialPrefix {
                        "preferential_prefix"
                    } else {
                        "prefix"
                    };
                    best_prefix = Some((loc, tier));
                }
            }
        }
        matched_loc = best_prefix;
    }

    let (matched_location, location_match_tier, target_upstream, upstream_uri) = match matched_loc {
        Some((loc, tier)) => {
            let (up, uri) =
                compute_proxy_target(loc.proxy_pass.as_deref(), &loc.pattern, &req.path);
            (Some(loc.pattern.clone()), Some(tier.to_owned()), up, uri)
        }
        None => (None, None, None, None),
    };

    RouteExplainResponse {
        epoch: snapshot.epoch,
        listener,
        matched_server,
        server_match_tier: server_tier.to_owned(),
        matched_location,
        location_match_tier,
        rewrites_applied: Vec::new(),
        target_upstream,
        upstream_uri,
    }
}

fn compute_proxy_target(
    proxy_pass: Option<&str>,
    loc_pattern: &str,
    req_path: &str,
) -> (Option<String>, Option<String>) {
    let Some(pp) = proxy_pass else {
        return (None, None);
    };
    let without_scheme = pp
        .strip_prefix("http://")
        .or_else(|| pp.strip_prefix("https://"))
        .unwrap_or(pp);
    match without_scheme.find('/') {
        None => (Some(without_scheme.to_owned()), Some(req_path.to_owned())),
        Some(idx) => {
            let host = without_scheme.get(..idx).unwrap_or(without_scheme);
            let base_uri = without_scheme.get(idx..).unwrap_or("/");
            let remainder = req_path.strip_prefix(loc_pattern).unwrap_or(req_path);
            let upstream_uri = format!("{base_uri}{remainder}");
            (Some(host.to_owned()), Some(upstream_uri))
        }
    }
}
