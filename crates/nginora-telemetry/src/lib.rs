#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Layer 2 Observability & Telemetry Engine for **Nginora**:
//!
//! - **Prometheus Metrics (`metrics`)**: All 17 production `nginora_*` counters, histograms,
//!   and gauges (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1), HTTP method & series-cardinality
//!   bounds (`NGN-SEC-018`), `/metrics` text exposition encoder, and semaphore-gated async scrape
//!   server (`NGN-SEC-066`).
//! - **Distributed Tracing (`trace`)**: W3C `traceparent` / `tracestate` strict parser (`4,096`B /
//!   `32`-entry cap), untrusted sampling protection (`trust_incoming_sampling = false` default,
//!   `64`-attribute cap, `NGN-SEC-060`), zero-allocation 55-byte header injector, `OtelTracer`
//!   span builder, OTLP/HTTP `v1/traces` JSON encoder, and bounded-timeout background exporter
//!   task (`NGN-SEC-061`).
//! - **Non-Blocking Access Logs (`access_log`)**: Structured JSON (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.3)
//!   and classic Nginx `log_format` (`combined`, `main`, custom `$var` templates with C0/C1/line-sep
//!   `\xHH` log-injection escaping) backed by an entry- and byte-bounded MPSC queue, `O_NOFOLLOW` +
//!   `0640` async buffered writer (`NGN-SEC-061`), backpressure drop metric
//!   (`nginora_access_log_dropped_total`), and `SIGUSR1` atomic file reopen.
//! - **Request IDs (`request_id`)**: Lock-free, zero-heap-allocation RFC 9562 UUIDv7 and 128-bit
//!   hex `$request_id` generator with safe trusted `X-Request-ID` header preservation.

pub mod access_log;
pub mod error;
pub mod error_log;
pub mod metrics;
pub mod request_id;
pub mod syslog;
pub mod trace;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

pub use access_log::{
    AccessLogFormatter, AccessLogPipeline, AccessLogRecord, AccessLogRegistry, AccessLogSinkId,
    CompiledNginxTemplate, DEFAULT_ACCESS_LOG_BUFFER_BYTES, DEFAULT_ACCESS_LOG_CHANNEL_CAPACITY,
    DEFAULT_ACCESS_LOG_FLUSH_INTERVAL, DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES, NGINX_COMBINED_FORMAT,
    NGINX_MAIN_FORMAT, SharedLogWriter, escape_nginx_log_str, format_iso8601_millis_utc,
    format_nginx_time_iso8601, format_nginx_time_local,
};
pub use error::{TelemetryError, TraceContextError};
pub use error_log::{
    ErrorLogHandle, ErrorLogMakeWriter, ErrorLogWriter, nginx_error_level_to_filter_str,
};
pub use metrics::{
    DEFAULT_LATENCY_BUCKETS, DEFAULT_MAX_CONCURRENT_SCRAPES, DEFAULT_MAX_METRIC_SERIES,
    ListenerMetricsHandle, METRIC_NAMES, METRIC_OVERFLOW_LABEL, MetricsRegistry, MetricsServer,
    PROMETHEUS_CONTENT_TYPE, RouteMetricsHandle, UpstreamHealthState, http_status_class,
    normalize_http_method,
};
pub use nginora_config::{
    AccessLogConfig, ErrorLogConfig, MetricsConfig, NginoraConfig, TracingConfig,
};
pub use request_id::{
    MAX_REQUEST_ID_LEN, RequestId, RequestIdFormat, RequestIdGenerator, generate_uuid_v7_bytes,
};
pub use syslog::{
    AsyncSyslogSender, DEFAULT_SYSLOG_PORT, DEFAULT_SYSLOG_TAG, MAX_SYSLOG_DATAGRAM_BYTES,
    SyncSyslogSender, SyslogFacility, SyslogServer, SyslogSeverity, SyslogTargetConfig,
    format_rfc3164_timestamp, resolve_local_hostname,
};
pub use trace::{
    BoxExportFuture, DEFAULT_OTLP_BATCH_SIZE, DEFAULT_OTLP_EXPORT_TIMEOUT,
    DEFAULT_OTLP_FLUSH_INTERVAL, DEFAULT_SPAN_QUEUE_CAPACITY, ExtractedTraceContext, FinishedSpan,
    MAX_SPAN_ATTRIBUTES, MAX_TRACESTATE_ENTRIES, MAX_TRACESTATE_HEADER_BYTES,
    OTLP_GRPC_EXPORT_PATH, OtelSpanReceiver, OtelTracer, OtlpExporterOptions, OtlpProtocol,
    OtlpTransport, ReqwestOtlpTransport, ResolvedOtlpEndpoint, SpanAttribute, SpanAttributeValue,
    SpanBuilder, SpanId, SpanKind, SpanStatus, TRACEPARENT_HEADER, TRACESTATE_HEADER, TraceFlags,
    TraceId, TraceParent, TraceParentHeader, TraceSpanHandle, TraceState, W3cTracePropagator,
    encode_protobuf_varint, normalize_otlp_traces_url, resolve_otlp_endpoint, wrap_grpc_frame,
};

/// Deferred post-fork / post-privilege-drop runtime activator returned by
/// [`TelemetryHandle::prepare_pre_runtime`] (`NGN-SEC-061`).
///
/// Holds the `OtelSpanReceiver` and validated `NginoraConfig` without spawning threads or
/// opening files as `root` prior to Pingora daemonization and privilege dropping.
pub struct TelemetryRuntimeActivator {
    config: NginoraConfig,
    span_receiver: Option<OtelSpanReceiver>,
    exporter_options: OtlpExporterOptions,
}

impl std::fmt::Debug for TelemetryRuntimeActivator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryRuntimeActivator")
            .field("access_log_count", &self.config.http.access_logs.len())
            .field("has_span_receiver", &self.span_receiver.is_some())
            .field("exporter_options", &self.exporter_options)
            .finish()
    }
}

impl TelemetryRuntimeActivator {
    /// Overrides the OTLP background exporter batch/timeout options prior to activation.
    #[must_use]
    pub const fn with_exporter_options(mut self, options: OtlpExporterOptions) -> Self {
        self.exporter_options = options;
        self
    }

    /// Opens configured `access_log` targets (with `O_NOFOLLOW` + `0640` + byte caps, deduplicated
    /// by canonical target across `http` / `server` / `location` scopes) and spawns the
    /// bounded-timeout OTLP background exporter task inside an active Tokio runtime after root
    /// privileges have been dropped (`NGN-SEC-061`).
    ///
    /// Relative `access_log` file paths are resolved against `prefix_dir` when provided.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if compiling a `log_format`, parsing `syslog:`, or opening an
    /// `access_log` target fails.
    pub async fn activate(
        self,
        handle: &TelemetryHandle,
        prefix_dir: Option<&Path>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Option<JoinHandle<()>>, TelemetryError> {
        handle
            .reconfigure_access_logs(&self.config, prefix_dir)
            .await?;

        let exporter_handle = if let Some(rx) = self.span_receiver {
            handle
                .tracer
                .spawn_otlp_exporter(rx, self.exporter_options, shutdown)
        } else {
            None
        };

        Ok(exporter_handle)
    }
}

/// Resolves relative file-based `access_log` paths against `prefix_dir`, leaving `off`,
/// `stdout`/`stderr`, and `syslog:` targets untouched.
#[must_use]
pub fn resolve_access_log_path(
    cfg: &AccessLogConfig,
    prefix_dir: Option<&Path>,
) -> AccessLogConfig {
    if cfg.off
        || cfg.target.is_empty()
        || SyslogTargetConfig::is_syslog_target(&cfg.target)
        || matches!(
            cfg.target.as_str(),
            "off" | "/dev/null" | "stdout" | "/dev/stdout" | "stderr" | "/dev/stderr"
        )
    {
        return cfg.clone();
    }
    let path = Path::new(&cfg.target);
    if path.is_absolute() {
        return cfg.clone();
    }
    if let Some(prefix) = prefix_dir {
        let joined: PathBuf = prefix.join(path);
        let mut updated = cfg.clone();
        updated.target = joined.to_string_lossy().into_owned();
        return updated;
    }
    cfg.clone()
}

/// Unified shared observability handle carried by `NginoraProxy` (`docs/ARCHITECTURE.md` §4.1),
/// `nginora-admin` (`GET /v1/metrics`), and `nginora-cli` (`SIGUSR1` reopen & `SIGHUP` reload).
#[derive(Debug, Clone)]
pub struct TelemetryHandle {
    /// Shared lock-free Prometheus registry containing all 17 `nginora_*` metrics.
    pub metrics: Arc<MetricsRegistry>,
    /// Legacy pre-built access log pipelines supplied via [`TelemetryHandle::from_parts`].
    pub access_logs: Vec<AccessLogPipeline>,
    /// Lock-free scoped & deduplicated `access_log` sink registry (`ArcSwap`).
    scoped_access_logs: Arc<ArcSwap<AccessLogRegistry>>,
    /// Control-plane mutex serializing `SIGHUP` `reconfigure()` transitions (never touched on Data Plane).
    reconfigure_lock: Arc<Mutex<()>>,
    /// Optional reopenable & filter-reloadable `error_log` handle.
    error_log: Arc<ArcSwap<Option<ErrorLogHandle>>>,
    /// Non-blocking W3C / OpenTelemetry tracer.
    pub tracer: OtelTracer,
    /// Lock-free `$request_id` generator.
    pub request_ids: RequestIdGenerator,
    /// Optional internal OTLP background exporter shutdown signal for [`TelemetryHandle::from_config`].
    exporter_shutdown: Option<Arc<watch::Sender<bool>>>,
}

impl TelemetryHandle {
    /// Constructs a [`TelemetryHandle`] from explicit pre-initialized components.
    #[must_use]
    pub fn from_parts(
        metrics: Arc<MetricsRegistry>,
        access_logs: Vec<AccessLogPipeline>,
        tracer: OtelTracer,
        request_ids: RequestIdGenerator,
    ) -> Self {
        let empty_registry = AccessLogRegistry::empty(Arc::clone(&metrics));
        Self {
            metrics,
            access_logs,
            scoped_access_logs: Arc::new(ArcSwap::from_pointee(empty_registry)),
            reconfigure_lock: Arc::new(Mutex::new(())),
            error_log: Arc::new(ArcSwap::from_pointee(None)),
            tracer,
            request_ids,
            exporter_shutdown: None,
        }
    }

    /// Attaches an [`ErrorLogHandle`] so `SIGUSR1` `reopen_logs()` and `SIGHUP` `reconfigure()`
    /// manage both `access_log` and `error_log` sinks together.
    #[must_use]
    pub fn with_error_log(self, handle: ErrorLogHandle) -> Self {
        self.attach_error_log(handle);
        self
    }

    /// Atomically attaches or replaces the associated [`ErrorLogHandle`].
    pub fn attach_error_log(&self, handle: ErrorLogHandle) {
        self.error_log.store(Arc::new(Some(handle)));
    }

    /// Returns a clone of the attached [`ErrorLogHandle`], if configured.
    #[must_use]
    pub fn error_log(&self) -> Option<ErrorLogHandle> {
        (**self.error_log.load()).clone()
    }

    /// Constructs a synchronous in-memory [`TelemetryHandle`] with all 17 Prometheus metrics
    /// initialized, W3C trace propagation active (OTLP disabled), UUIDv7 request IDs, and
    /// disk access logging disabled (ideal for unit tests and bootstrap).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Prometheus`] only if metric collector registration fails.
    pub fn minimal() -> Result<Self, TelemetryError> {
        let metrics = Arc::new(MetricsRegistry::new()?);
        Ok(Self::from_parts(
            metrics,
            Vec::new(),
            OtelTracer::disabled(),
            RequestIdGenerator::default(),
        ))
    }

    /// Synchronously prepares a fork-safe [`TelemetryHandle`] and a deferred
    /// [`TelemetryRuntimeActivator`] prior to starting any Tokio runtime (`NGN-SEC-061`).
    ///
    /// Call [`TelemetryRuntimeActivator::activate`] inside the runtime after dropping privileges
    /// to open `access_log` files (`O_NOFOLLOW` + `0640`) / `syslog:` sockets and start the
    /// bounded-timeout OTLP exporter task.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if metric registration, `log_format` validation, or `syslog:`
    /// validation fails.
    pub fn prepare_pre_runtime(
        config: &NginoraConfig,
    ) -> Result<(Self, TelemetryRuntimeActivator), TelemetryError> {
        let metrics = Arc::new(MetricsRegistry::new()?);
        AccessLogRegistry::validate_config(config)?;

        let (tracer, span_receiver) = if config.tracing.is_some() {
            let (t, rx) =
                OtelTracer::pipeline(config.tracing.as_ref(), DEFAULT_SPAN_QUEUE_CAPACITY);
            (t, Some(rx))
        } else {
            (OtelTracer::disabled(), None)
        };

        let handle = Self::from_parts(metrics, Vec::new(), tracer, RequestIdGenerator::default());
        let activator = TelemetryRuntimeActivator {
            config: config.clone(),
            span_receiver,
            exporter_options: OtlpExporterOptions::default(),
        };
        Ok((handle, activator))
    }

    /// Constructs a full [`TelemetryHandle`] from a validated [`NginoraConfig`], opening and
    /// deduplicating all configured `access_log` scopes asynchronously and starting the
    /// bounded-timeout background OTLP exporter task when `config.tracing` is configured
    /// (`NGN-SEC-061`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if metric initialization, `log_format` compilation, `syslog:`
    /// parsing, or initial log file/socket opening fails.
    pub async fn from_config(config: &NginoraConfig) -> Result<Self, TelemetryError> {
        Self::from_config_with_prefix(config, None).await
    }

    /// Constructs a full [`TelemetryHandle`] resolving relative `access_log` paths against `prefix_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if metric initialization, `log_format` compilation, `syslog:`
    /// parsing, or initial log file/socket opening fails.
    pub async fn from_config_with_prefix(
        config: &NginoraConfig,
        prefix_dir: Option<&Path>,
    ) -> Result<Self, TelemetryError> {
        let metrics = Arc::new(MetricsRegistry::new()?);
        let registry = AccessLogRegistry::open(config, prefix_dir, Arc::clone(&metrics)).await?;

        let (tracer, exporter_shutdown) = if config.tracing.is_some() {
            let (t, rx) =
                OtelTracer::pipeline(config.tracing.as_ref(), DEFAULT_SPAN_QUEUE_CAPACITY);
            let (shut_tx, shut_rx) = watch::channel(false);
            let _ = t.spawn_otlp_exporter(rx, OtlpExporterOptions::default(), shut_rx);
            (t, Some(Arc::new(shut_tx)))
        } else {
            (OtelTracer::disabled(), None)
        };

        Ok(Self {
            metrics,
            access_logs: Vec::new(),
            scoped_access_logs: Arc::new(ArcSwap::from_pointee(registry)),
            reconfigure_lock: Arc::new(Mutex::new(())),
            error_log: Arc::new(ArcSwap::from_pointee(None)),
            tracer,
            request_ids: RequestIdGenerator::default(),
            exporter_shutdown,
        })
    }

    /// Returns a lock-free snapshot of the current [`AccessLogRegistry`].
    #[inline]
    #[must_use]
    pub fn access_log_registry(&self) -> Arc<AccessLogRegistry> {
        self.scoped_access_logs.load_full()
    }

    /// Returns the total number of active deduplicated `access_log` sinks.
    #[must_use]
    pub fn active_access_log_count(&self) -> usize {
        self.access_logs.len() + self.scoped_access_logs.load().sink_count()
    }

    /// Returns `true` if any active `access_log` sink references `$ssl_ja3_string` or `$ssl_ja4_r`.
    #[must_use]
    pub fn logs_raw_tls_fingerprint(&self) -> bool {
        self.access_logs
            .iter()
            .any(AccessLogPipeline::uses_raw_tls_fingerprint)
            || self
                .scoped_access_logs
                .load()
                .any_uses_raw_tls_fingerprint()
    }

    /// Generates or resolves the per-request `$request_id`.
    #[inline]
    #[must_use]
    pub fn next_request_id(&self, incoming_x_request_id: Option<&str>) -> RequestId {
        self.request_ids.next_id(incoming_x_request_id)
    }

    /// Legacy unscoped access log dispatch kept for backwards compatibility with callers not yet
    /// passing scope [`AccessLogSinkId`] slices.
    pub fn log_access(&self, record: AccessLogRecord) {
        if !self.access_logs.is_empty() {
            let mut iter = self.access_logs.iter().peekable();
            let mut current = Some(record);
            while let Some(pipeline) = iter.next() {
                if iter.peek().is_some() {
                    if let Some(ref rec) = current {
                        let _ = pipeline.try_log(rec.clone());
                    }
                } else if let Some(rec) = current.take() {
                    let _ = pipeline.try_log(rec);
                }
            }
            return;
        }
        let reg = self.scoped_access_logs.load();
        let sinks = reg.legacy_unscoped_sinks();
        let _ = reg.try_log_sinks(sinks, record);
    }

    /// Dispatches an [`AccessLogRecord`] non-blockingly ONLY to the specified `sinks`
    /// (`access_log off;` passes `&[]` and returns immediately with zero work).
    #[inline]
    pub fn log_access_for_sinks(&self, sinks: &[AccessLogSinkId], record: AccessLogRecord) {
        if sinks.is_empty() {
            return;
        }
        let reg = self.scoped_access_logs.load();
        let _ = reg.try_log_sinks(sinks, record);
    }

    /// Dispatches an [`AccessLogRecord`] non-blockingly ONLY to the effective `access_log` sinks
    /// of `(server_idx, location_idx)` (honoring `http` -> `server` -> `location` inheritance and
    /// `access_log off;`).
    #[inline]
    pub fn log_access_for_scope(
        &self,
        server_idx: Option<usize>,
        location_idx: Option<usize>,
        record: AccessLogRecord,
    ) {
        let reg = self.scoped_access_logs.load();
        let _ = reg.try_log_scope(server_idx, location_idx, record);
    }

    /// Control Plane `SIGHUP` hot-reload of scoped `access_log` sinks and deduplicated writers.
    ///
    /// Reuses unchanged writers seamlessly, opens newly added targets, atomically swaps the
    /// [`AccessLogRegistry`] via `ArcSwap`, and gracefully drains retired writers. On error, the
    /// previous registry remains untouched.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if compiling a `log_format`, parsing `syslog:`, or opening a new
    /// target fails.
    pub async fn reconfigure_access_logs(
        &self,
        config: &NginoraConfig,
        prefix_dir: Option<&Path>,
    ) -> Result<(), TelemetryError> {
        let _guard = self.reconfigure_lock.lock().await;
        let current = self.scoped_access_logs.load_full();
        let (next_registry, retired) = current.reconfigure(config, prefix_dir).await?;
        self.scoped_access_logs.store(Arc::new(next_registry));
        for old_writer in retired {
            let _ = old_writer.shutdown().await;
        }
        Ok(())
    }

    /// Control Plane `SIGHUP` hot-reload of both scoped `access_log` sinks and the attached
    /// `error_log` handle (target + dynamic level filter).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if reconfiguring `access_log` or `error_log` fails.
    pub async fn reconfigure(
        &self,
        config: &NginoraConfig,
        prefix_dir: Option<&Path>,
    ) -> Result<(), TelemetryError> {
        self.reconfigure_access_logs(config, prefix_dir).await?;
        if let Some(err_log) = self.error_log() {
            err_log.reconfigure(&config.main.error_log, prefix_dir)?;
        }
        Ok(())
    }

    /// Encodes all 17 Prometheus metrics in `0.0.4` text format (`GET /metrics` & `GET /v1/metrics`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if Prometheus text encoding fails.
    pub fn encode_prometheus_metrics(&self) -> Result<String, TelemetryError> {
        self.metrics.encode_text()
    }

    /// Flushes all active buffered `access_log` pipelines and deduplicated scoped writers.
    ///
    /// # Errors
    ///
    /// Returns the first encountered [`TelemetryError`], if any.
    pub async fn flush_logs(&self) -> Result<(), TelemetryError> {
        for pipeline in &self.access_logs {
            pipeline.flush().await?;
        }
        let reg = self.scoped_access_logs.load_full();
        reg.flush_all().await?;
        Ok(())
    }

    /// Atomically reopens all file-backed `access_log` and attached `error_log` targets on
    /// `SIGUSR1` (`nginora -s reopen`).
    ///
    /// # Errors
    ///
    /// Returns the first encountered [`TelemetryError`], if any.
    pub async fn reopen_logs(&self) -> Result<(), TelemetryError> {
        for pipeline in &self.access_logs {
            pipeline.reopen().await?;
        }
        let reg = self.scoped_access_logs.load_full();
        reg.reopen_all().await?;
        if let Some(err_log) = self.error_log() {
            err_log.reopen()?;
        }
        Ok(())
    }

    /// Drains and flushes all active `access_log` writer tasks and signals background OTLP
    /// exporter shutdown during graceful process termination.
    ///
    /// # Errors
    ///
    /// Returns the first encountered [`TelemetryError`], if any.
    pub async fn shutdown_logs(&self) -> Result<(), TelemetryError> {
        if let Some(ref shut_tx) = self.exporter_shutdown {
            let _ = shut_tx.send(true);
        }
        for pipeline in &self.access_logs {
            pipeline.shutdown().await?;
        }
        let reg = self.scoped_access_logs.load_full();
        reg.shutdown_all().await?;
        Ok(())
    }
}
