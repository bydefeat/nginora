#![forbid(unsafe_code)]

//! Prometheus metrics registry, non-blocking structured JSON/Nginx access log pipeline,
//! and W3C OpenTelemetry tracing integration.

pub use nginora_config::{AccessLogConfig, MetricsConfig, TracingConfig};
