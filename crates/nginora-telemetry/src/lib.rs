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
pub mod metrics;
pub mod request_id;
pub mod trace;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio::sync::watch;
use tokio::task::JoinHandle;

pub use access_log::{
    AccessLogFormatter, AccessLogPipeline, AccessLogRecord, CompiledNginxTemplate,
    DEFAULT_ACCESS_LOG_BUFFER_BYTES, DEFAULT_ACCESS_LOG_CHANNEL_CAPACITY,
    DEFAULT_ACCESS_LOG_FLUSH_INTERVAL, DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES, NGINX_COMBINED_FORMAT,
    NGINX_MAIN_FORMAT, escape_nginx_log_str, format_iso8601_millis_utc, format_nginx_time_iso8601,
    format_nginx_time_local,
};
pub use error::{TelemetryError, TraceContextError};
pub use metrics::{
    DEFAULT_LATENCY_BUCKETS, DEFAULT_MAX_CONCURRENT_SCRAPES, DEFAULT_MAX_METRIC_SERIES,
    ListenerMetricsHandle, METRIC_NAMES, METRIC_OVERFLOW_LABEL, MetricsRegistry, MetricsServer,
    PROMETHEUS_CONTENT_TYPE, RouteMetricsHandle, UpstreamHealthState, http_status_class,
    normalize_http_method,
};
pub use nginora_config::{AccessLogConfig, MetricsConfig, NginoraConfig, TracingConfig};
pub use request_id::{
    MAX_REQUEST_ID_LEN, RequestId, RequestIdFormat, RequestIdGenerator, generate_uuid_v7_bytes,
};
pub use trace::{
    BoxExportFuture, DEFAULT_OTLP_BATCH_SIZE, DEFAULT_OTLP_EXPORT_TIMEOUT,
    DEFAULT_OTLP_FLUSH_INTERVAL, DEFAULT_SPAN_QUEUE_CAPACITY, ExtractedTraceContext, FinishedSpan,
    MAX_SPAN_ATTRIBUTES, MAX_TRACESTATE_ENTRIES, MAX_TRACESTATE_HEADER_BYTES, OtelSpanReceiver,
    OtelTracer, OtlpExporterOptions, OtlpTransport, ReqwestOtlpTransport, SpanAttribute,
    SpanAttributeValue, SpanBuilder, SpanId, SpanKind, SpanStatus, TRACEPARENT_HEADER,
    TRACESTATE_HEADER, TraceFlags, TraceId, TraceParent, TraceParentHeader, TraceSpanHandle,
    TraceState, W3cTracePropagator, normalize_otlp_traces_url,
};

/// Deferred post-fork / post-privilege-drop runtime activator returned by
/// [`TelemetryHandle::prepare_pre_runtime`] (`NGN-SEC-061`).
///
/// Holds the `OtelSpanReceiver` and configured `access_log` specs without spawning threads or
/// opening files as `root` prior to Pingora daemonization and privilege dropping.
pub struct TelemetryRuntimeActivator {
    access_log_configs: Vec<AccessLogConfig>,
    log_formats: BTreeMap<String, String>,
    span_receiver: Option<OtelSpanReceiver>,
    exporter_options: OtlpExporterOptions,
}

impl std::fmt::Debug for TelemetryRuntimeActivator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryRuntimeActivator")
            .field("access_log_count", &self.access_log_configs.len())
            .field("has_span_receiver", &self.span_receiver.is_some())
            .field("exporter_options", &self.exporter_options)
            .finish()
    }
}

impl TelemetryRuntimeActivator {
    /// Overrides the OTLP/HTTP background exporter batch/timeout options prior to activation.
    #[must_use]
    pub const fn with_exporter_options(mut self, options: OtlpExporterOptions) -> Self {
        self.exporter_options = options;
        self
    }

    /// Opens configured `access_log` targets (with `O_NOFOLLOW` + `0640` + byte caps) and spawns
    /// the bounded-timeout OTLP/HTTP background exporter task inside an active Tokio runtime
    /// after root privileges have been dropped (`NGN-SEC-061`).
    ///
    /// Relative `access_log` file paths are resolved against `prefix_dir` when provided.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if compiling a `log_format` or opening an `access_log` file fails.
    pub async fn activate(
        self,
        handle: &TelemetryHandle,
        prefix_dir: Option<&Path>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Option<JoinHandle<()>>, TelemetryError> {
        let mut opened = Vec::with_capacity(self.access_log_configs.len());
        for raw_cfg in &self.access_log_configs {
            let resolved_cfg = resolve_access_log_path(raw_cfg, prefix_dir);
            let pipeline = AccessLogPipeline::open(
                &resolved_cfg,
                &self.log_formats,
                Arc::clone(&handle.metrics),
            )
            .await?;
            if pipeline.is_enabled() {
                opened.push(pipeline);
            }
        }
        let _ = handle.deferred_access_logs.set(opened);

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

fn resolve_access_log_path(cfg: &AccessLogConfig, prefix_dir: Option<&Path>) -> AccessLogConfig {
    if cfg.off
        || cfg.target.is_empty()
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

fn collect_configured_access_logs(config: &NginoraConfig) -> Vec<AccessLogConfig> {
    let mut out = config.http.access_logs.clone();
    for srv in &config.http.servers {
        for log_cfg in &srv.access_logs {
            if !out.contains(log_cfg) {
                out.push(log_cfg.clone());
            }
        }
    }
    out
}

/// Unified shared observability handle carried by `NginoraProxy` (`docs/ARCHITECTURE.md` §4.1),
/// `nginora-admin` (`GET /v1/metrics`), and `nginora-cli` (`SIGUSR1` reopen & graceful shutdown).
#[derive(Debug, Clone)]
pub struct TelemetryHandle {
    /// Shared lock-free Prometheus registry containing all 17 `nginora_*` metrics.
    pub metrics: Arc<MetricsRegistry>,
    /// Active non-blocking access log pipelines initialized at construction.
    pub access_logs: Vec<AccessLogPipeline>,
    /// Lock-free post-fork / post-privilege-drop activated access log pipelines (`NGN-SEC-061`).
    deferred_access_logs: Arc<OnceLock<Vec<AccessLogPipeline>>>,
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
        Self {
            metrics,
            access_logs,
            deferred_access_logs: Arc::new(OnceLock::new()),
            tracer,
            request_ids,
            exporter_shutdown: None,
        }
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
    /// to open `access_log` files (`O_NOFOLLOW` + `0640`) and start the bounded-timeout OTLP/HTTP
    /// exporter task.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if metric registration or `log_format` validation fails.
    pub fn prepare_pre_runtime(
        config: &NginoraConfig,
    ) -> Result<(Self, TelemetryRuntimeActivator), TelemetryError> {
        let metrics = Arc::new(MetricsRegistry::new()?);
        let access_log_configs = collect_configured_access_logs(config);
        for log_cfg in &access_log_configs {
            if !log_cfg.off && log_cfg.target != "off" && !log_cfg.target.is_empty() {
                let _ = AccessLogFormatter::compile(&log_cfg.format, &config.http.log_formats)?;
            }
        }

        let (tracer, span_receiver) = if config.tracing.is_some() {
            let (t, rx) =
                OtelTracer::pipeline(config.tracing.as_ref(), DEFAULT_SPAN_QUEUE_CAPACITY);
            (t, Some(rx))
        } else {
            (OtelTracer::disabled(), None)
        };

        let handle = Self::from_parts(metrics, Vec::new(), tracer, RequestIdGenerator::default());
        let activator = TelemetryRuntimeActivator {
            access_log_configs,
            log_formats: config.http.log_formats.clone(),
            span_receiver,
            exporter_options: OtlpExporterOptions::default(),
        };
        Ok((handle, activator))
    }

    /// Constructs a full [`TelemetryHandle`] from a validated [`NginoraConfig`], opening any
    /// configured `http.access_logs` targets asynchronously and starting the bounded-timeout
    /// background OTLP/HTTP exporter task when `config.tracing` is configured (`NGN-SEC-061`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if metric initialization, `log_format` compilation, or initial
    /// log file opening fails.
    pub async fn from_config(config: &NginoraConfig) -> Result<Self, TelemetryError> {
        let metrics = Arc::new(MetricsRegistry::new()?);
        let all_log_cfgs = collect_configured_access_logs(config);
        let mut access_logs = Vec::with_capacity(all_log_cfgs.len());
        for log_cfg in &all_log_cfgs {
            let pipeline =
                AccessLogPipeline::open(log_cfg, &config.http.log_formats, Arc::clone(&metrics))
                    .await?;
            if pipeline.is_enabled() {
                access_logs.push(pipeline);
            }
        }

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
            access_logs,
            deferred_access_logs: Arc::new(OnceLock::new()),
            tracer,
            request_ids: RequestIdGenerator::default(),
            exporter_shutdown,
        })
    }

    fn all_pipelines(&self) -> impl Iterator<Item = &AccessLogPipeline> {
        self.access_logs
            .iter()
            .chain(self.deferred_access_logs.get().into_iter().flatten())
    }

    /// Returns the total number of active `access_log` pipelines (eager + post-fork activated).
    #[must_use]
    pub fn active_access_log_count(&self) -> usize {
        self.access_logs.len() + self.deferred_access_logs.get().map_or(0, Vec::len)
    }

    /// Returns `true` if any active `access_log` pipeline references `$ssl_ja3_string` or `$ssl_ja4_r`.
    #[must_use]
    pub fn logs_raw_tls_fingerprint(&self) -> bool {
        self.all_pipelines()
            .any(AccessLogPipeline::uses_raw_tls_fingerprint)
    }

    /// Generates or resolves the per-request `$request_id`.
    #[inline]
    #[must_use]
    pub fn next_request_id(&self, incoming_x_request_id: Option<&str>) -> RequestId {
        self.request_ids.next_id(incoming_x_request_id)
    }

    /// Dispatches an [`AccessLogRecord`] non-blockingly across all active `access_log` pipelines.
    ///
    /// Performs zero `AccessLogRecord` clones in the common single-target case.
    pub fn log_access(&self, record: AccessLogRecord) {
        let mut iter = self.all_pipelines().peekable();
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
    }

    /// Encodes all 17 Prometheus metrics in `0.0.4` text format (`GET /metrics` & `GET /v1/metrics`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if Prometheus text encoding fails.
    pub fn encode_prometheus_metrics(&self) -> Result<String, TelemetryError> {
        self.metrics.encode_text()
    }

    /// Flushes all active buffered `access_log` pipelines.
    ///
    /// # Errors
    ///
    /// Returns the first encountered [`TelemetryError`], if any.
    pub async fn flush_logs(&self) -> Result<(), TelemetryError> {
        for pipeline in self.all_pipelines() {
            pipeline.flush().await?;
        }
        Ok(())
    }

    /// Atomically reopens all file-backed `access_log` targets on `SIGUSR1` (`nginora -s reopen`).
    ///
    /// # Errors
    ///
    /// Returns the first encountered [`TelemetryError`], if any.
    pub async fn reopen_logs(&self) -> Result<(), TelemetryError> {
        for pipeline in self.all_pipelines() {
            pipeline.reopen().await?;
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
        for pipeline in self.all_pipelines() {
            pipeline.shutdown().await?;
        }
        Ok(())
    }
}
