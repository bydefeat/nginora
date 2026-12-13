//! Error types for `nginora-telemetry`.

use thiserror::Error;

/// Errors emitted by `nginora-telemetry` subsystems during initialization, formatting,
/// encoding, or lifecycle operations.
///
/// Note: Data Plane hot-path operations (`MetricsRegistry::record_*`, `AccessLogPipeline::try_log`,
/// `OtelTracer::start_span`) are strictly infallible and non-blocking.
#[derive(Debug, Error)]
pub enum TelemetryError {
    /// Prometheus metric registration or text exposition encoding failed.
    #[error("prometheus metrics error: {0}")]
    Prometheus(#[from] prometheus::Error),

    /// Prometheus text output contained invalid UTF-8 bytes.
    #[error("prometheus exposition output was not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    /// Unknown `log_format` name referenced by `access_log`.
    #[error("unknown access_log format `{0}`")]
    UnknownLogFormat(String),

    /// Invalid W3C `traceparent` or `tracestate` header syntax.
    #[error("invalid W3C trace context: {0}")]
    TraceContext(#[from] TraceContextError),

    /// JSON serialization error when rendering structured logs or OTLP batches.
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem or socket I/O error on Control Plane initialization, reopen, or scrape listener.
    #[error("telemetry I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Background writer task channel closed before completing a Control Plane command.
    #[error("access log background writer task is no longer running: {0}")]
    WriterClosed(String),

    /// Invalid Nginx `syslog:server=...` target specification.
    #[error("invalid syslog target specification: {0}")]
    InvalidSyslogSpec(String),

    /// Dynamic `error_log` filter or sink reload failed.
    #[error("error_log reload failed: {0}")]
    ErrorLogReload(String),

    /// Compact OTLP/gRPC protobuf wire serialization failed.
    #[error("OTLP protobuf encoding failed: {0}")]
    ProtobufEncode(String),
}

/// Specific validation errors when parsing W3C `traceparent` or `tracestate` headers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TraceContextError {
    /// `traceparent` header did not have the required `-`-delimited fields.
    #[error("invalid traceparent segment count")]
    InvalidSegmentCount,

    /// Version field was not 2 lowercase hex digits, or was forbidden `ff`.
    #[error("invalid or unsupported traceparent version")]
    InvalidVersion,

    /// Version `00` included extra trailing fields not permitted by W3C Trace Context v00.
    #[error("trailing segments are not permitted for traceparent version 00")]
    TrailingSegmentsForV00,

    /// `trace-id` was not 32 lowercase hex characters or was all zeros.
    #[error("invalid trace-id (must be 32 lowercase hex digits and non-zero)")]
    InvalidTraceId,

    /// `parent-id` / `span-id` was not 16 lowercase hex characters or was all zeros.
    #[error("invalid parent-id/span-id (must be 16 lowercase hex digits and non-zero)")]
    InvalidSpanId,

    /// `trace-flags` was not 2 lowercase hex characters.
    #[error("invalid trace-flags (must be 2 lowercase hex digits)")]
    InvalidTraceFlags,

    /// `tracestate` contained illegal control/CR/LF characters or malformed `key=value` members.
    #[error("invalid tracestate header: {0}")]
    InvalidTraceState(&'static str),
}
