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
//!   and gauges (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1), `/metrics` text exposition encoder,
//!   and lightweight async scrape server.
//! - **Distributed Tracing (`trace`)**: W3C `traceparent` / `tracestate` strict parser, validator,
//!   and zero-allocation 55-byte header injector, plus `OtelTracer` span builder and OTLP/HTTP
//!   `v1/traces` JSON batch encoder.
//! - **Non-Blocking Access Logs (`access_log`)**: Structured JSON (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.3)
//!   and classic Nginx `log_format` (`combined`, `main`, custom `$var` templates with `\xHH`
//!   log-injection escaping) backed by a bounded MPSC channel, async buffered writer, backpressure
//!   drop metric (`nginora_access_log_dropped_total`), and `SIGUSR1` atomic file reopen.
//! - **Request IDs (`request_id`)**: Lock-free, zero-heap-allocation RFC 9562 UUIDv7 and 128-bit
//!   hex `$request_id` generator with safe trusted `X-Request-ID` header preservation.

pub mod access_log;
pub mod error;
pub mod metrics;
pub mod request_id;
pub mod trace;

use std::sync::Arc;

pub use access_log::{
    AccessLogFormatter, AccessLogPipeline, AccessLogRecord, CompiledNginxTemplate,
    DEFAULT_ACCESS_LOG_BUFFER_BYTES, DEFAULT_ACCESS_LOG_CHANNEL_CAPACITY,
    DEFAULT_ACCESS_LOG_FLUSH_INTERVAL, NGINX_COMBINED_FORMAT, NGINX_MAIN_FORMAT,
    format_iso8601_millis_utc, format_nginx_time_iso8601, format_nginx_time_local,
};
pub use error::{TelemetryError, TraceContextError};
pub use metrics::{
    DEFAULT_LATENCY_BUCKETS, METRIC_NAMES, MetricsRegistry, MetricsServer, PROMETHEUS_CONTENT_TYPE,
    UpstreamHealthState, http_status_class,
};
pub use nginora_config::{AccessLogConfig, MetricsConfig, NginoraConfig, TracingConfig};
pub use request_id::{
    MAX_REQUEST_ID_LEN, RequestId, RequestIdFormat, RequestIdGenerator, generate_uuid_v7_bytes,
};
pub use trace::{
    DEFAULT_SPAN_QUEUE_CAPACITY, ExtractedTraceContext, FinishedSpan, MAX_TRACESTATE_ENTRIES,
    OtelSpanReceiver, OtelTracer, SpanAttribute, SpanAttributeValue, SpanBuilder, SpanId, SpanKind,
    SpanStatus, TRACEPARENT_HEADER, TRACESTATE_HEADER, TraceFlags, TraceId, TraceParent,
    TraceParentHeader, TraceSpanHandle, TraceState, W3cTracePropagator,
};

/// Unified shared observability handle carried by `NginoraProxy` (`docs/ARCHITECTURE.md` §4.1),
/// `nginora-admin` (`GET /v1/metrics`), and `nginora-cli` (`SIGUSR1` reopen & graceful shutdown).
#[derive(Debug, Clone)]
pub struct TelemetryHandle {
    /// Shared lock-free Prometheus registry containing all 17 `nginora_*` metrics.
    pub metrics: Arc<MetricsRegistry>,
    /// Active non-blocking access log pipelines (supports zero, one, or multiple `access_log` targets).
    pub access_logs: Vec<AccessLogPipeline>,
    /// Non-blocking W3C / OpenTelemetry tracer.
    pub tracer: OtelTracer,
    /// Lock-free `$request_id` generator.
    pub request_ids: RequestIdGenerator,
}

impl TelemetryHandle {
    /// Constructs a synchronous in-memory [`TelemetryHandle`] with all 17 Prometheus metrics
    /// initialized, W3C trace propagation active (OTLP disabled), UUIDv7 request IDs, and
    /// disk access logging disabled (ideal for unit tests and bootstrap).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Prometheus`] only if metric collector registration fails.
    pub fn minimal() -> Result<Self, TelemetryError> {
        let metrics = Arc::new(MetricsRegistry::new()?);
        Ok(Self {
            metrics,
            access_logs: Vec::new(),
            tracer: OtelTracer::disabled(),
            request_ids: RequestIdGenerator::default(),
        })
    }

    /// Constructs a full [`TelemetryHandle`] from a validated [`NginoraConfig`], opening any
    /// configured `http.access_logs` targets asynchronously and initializing `OtelTracer` from
    /// `config.tracing`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if metric initialization, `log_format` compilation, or initial
    /// log file opening fails.
    pub async fn from_config(config: &NginoraConfig) -> Result<Self, TelemetryError> {
        let metrics = Arc::new(MetricsRegistry::new()?);
        let mut access_logs = Vec::with_capacity(config.http.access_logs.len());
        for log_cfg in &config.http.access_logs {
            let pipeline =
                AccessLogPipeline::open(log_cfg, &config.http.log_formats, Arc::clone(&metrics))
                    .await?;
            if pipeline.is_enabled() {
                access_logs.push(pipeline);
            }
        }
        let tracer = OtelTracer::from_config(config.tracing.as_ref());
        Ok(Self {
            metrics,
            access_logs,
            tracer,
            request_ids: RequestIdGenerator::default(),
        })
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
        for pipeline in &self.access_logs {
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
        for pipeline in &self.access_logs {
            pipeline.reopen().await?;
        }
        Ok(())
    }

    /// Drains and flushes all active `access_log` writer tasks during graceful process shutdown.
    ///
    /// # Errors
    ///
    /// Returns the first encountered [`TelemetryError`], if any.
    pub async fn shutdown_logs(&self) -> Result<(), TelemetryError> {
        for pipeline in &self.access_logs {
            pipeline.shutdown().await?;
        }
        Ok(())
    }
}
