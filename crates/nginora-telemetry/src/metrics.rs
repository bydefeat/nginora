//! Prometheus metrics catalog (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1), `/metrics` text
//! exposition encoder, and lightweight async scrape endpoint listener.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nginora_config::{MetricsConfig, ReloadTier};
use prometheus::{
    Encoder, GaugeVec, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry, TextEncoder,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::error::TelemetryError;

/// Standard Prometheus text exposition `Content-Type` header value.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Default latency histogram buckets (`0.001..=10.0` seconds) specified in
/// `docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1.
pub const DEFAULT_LATENCY_BUCKETS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Canonical list of all 17 Nginora Prometheus metric names (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.1).
pub const METRIC_NAMES: [&str; 17] = [
    "nginora_http_requests_total",
    "nginora_http_request_duration_seconds",
    "nginora_upstream_request_duration_seconds",
    "nginora_upstream_health_status",
    "nginora_upstream_active_connections",
    "nginora_connections_active",
    "nginora_config_reload_total",
    "nginora_config_snapshot_epoch",
    "nginora_waf_events_total",
    "nginora_waf_body_truncated_total",
    "nginora_ratelimit_rejections_total",
    "nginora_tls_cert_expiry_timestamp_seconds",
    "nginora_acme_renewal_errors_total",
    "nginora_cache_requests_total",
    "nginora_dns_lookup_errors_total",
    "nginora_access_log_dropped_total",
    "nginora_mirror_dropped_total",
];

struct MetricDescriptor {
    name: &'static str,
    kind: &'static str,
    help: &'static str,
}

const METRIC_DESCRIPTORS: [MetricDescriptor; 17] = [
    MetricDescriptor {
        name: "nginora_http_requests_total",
        kind: "counter",
        help: "Request volume and error rates partitioned by server, location, method, and status_class",
    },
    MetricDescriptor {
        name: "nginora_http_request_duration_seconds",
        kind: "histogram",
        help: "End-to-end HTTP request processing latency in seconds",
    },
    MetricDescriptor {
        name: "nginora_upstream_request_duration_seconds",
        kind: "histogram",
        help: "Backend origin response latency in seconds",
    },
    MetricDescriptor {
        name: "nginora_upstream_health_status",
        kind: "gauge",
        help: "Backend upstream server health status (1 = healthy, 0.5 = draining, 0 = unhealthy)",
    },
    MetricDescriptor {
        name: "nginora_upstream_active_connections",
        kind: "gauge",
        help: "Live pooled or active backend upstream connections",
    },
    MetricDescriptor {
        name: "nginora_connections_active",
        kind: "gauge",
        help: "Current downstream concurrent connections per listener",
    },
    MetricDescriptor {
        name: "nginora_config_reload_total",
        kind: "counter",
        help: "Configuration reload attempts partitioned by tier and result",
    },
    MetricDescriptor {
        name: "nginora_config_snapshot_epoch",
        kind: "gauge",
        help: "Monotonic current active configuration snapshot epoch",
    },
    MetricDescriptor {
        name: "nginora_waf_events_total",
        kind: "counter",
        help: "WAF blocks, detections, and challenges partitioned by action, rule_id, and category",
    },
    MetricDescriptor {
        name: "nginora_waf_body_truncated_total",
        kind: "counter",
        help: "Inspectable request bodies truncated at inspect_body_limit",
    },
    MetricDescriptor {
        name: "nginora_ratelimit_rejections_total",
        kind: "counter",
        help: "Rate-limit rejections per limit_req or limit_conn zone",
    },
    MetricDescriptor {
        name: "nginora_tls_cert_expiry_timestamp_seconds",
        kind: "gauge",
        help: "Unix timestamp in seconds of TLS certificate not_after expiry",
    },
    MetricDescriptor {
        name: "nginora_acme_renewal_errors_total",
        kind: "counter",
        help: "Failed ACME certificate issuance or renewal attempts",
    },
    MetricDescriptor {
        name: "nginora_cache_requests_total",
        kind: "counter",
        help: "HTTP cache lookup counts partitioned by zone and cache status",
    },
    MetricDescriptor {
        name: "nginora_dns_lookup_errors_total",
        kind: "counter",
        help: "Dynamic upstream DNS lookup refresh error count",
    },
    MetricDescriptor {
        name: "nginora_access_log_dropped_total",
        kind: "counter",
        help: "Access log lines dropped due to slow disk backpressure",
    },
    MetricDescriptor {
        name: "nginora_mirror_dropped_total",
        kind: "counter",
        help: "Shadow mirror requests dropped due to shadow backend congestion",
    },
];

/// Maps an HTTP numeric status code into a bounded-cardinality `status_class` label value.
#[inline]
#[must_use]
pub const fn http_status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

/// Backend upstream peer health state mapped to `nginora_upstream_health_status` gauge values
/// (`1` healthy, `0.5` draining, `0` unhealthy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamHealthState {
    /// Healthy and receiving new traffic (`1.0`).
    Healthy,
    /// Administratively draining in-flight requests (`0.5`).
    Draining,
    /// Failed active or passive health checks or marked `down` (`0.0`).
    Unhealthy,
}

impl UpstreamHealthState {
    /// Returns the canonical Prometheus gauge value (`1.0`, `0.5`, or `0.0`).
    #[inline]
    #[must_use]
    pub const fn as_gauge_value(self) -> f64 {
        match self {
            Self::Healthy => 1.0,
            Self::Draining => 0.5,
            Self::Unhealthy => 0.0,
        }
    }
}

/// Isolated, lock-free Prometheus metrics registry containing all 17 Nginora metrics.
///
/// All Data Plane recording helpers use `get_metric_with_label_values` and ignore impossible
/// arity mismatches rather than panicking, upholding the Zero-Panic Data Plane invariant.
#[derive(Clone)]
pub struct MetricsRegistry {
    registry: Registry,
    /// `nginora_http_requests_total{server, location, method, status_class}`
    pub http_requests_total: IntCounterVec,
    /// `nginora_http_request_duration_seconds{server, location}`
    pub http_request_duration_seconds: HistogramVec,
    /// `nginora_upstream_request_duration_seconds{upstream, server}`
    pub upstream_request_duration_seconds: HistogramVec,
    /// `nginora_upstream_health_status{upstream, server}`
    pub upstream_health_status: GaugeVec,
    /// `nginora_upstream_active_connections{upstream}`
    pub upstream_active_connections: IntGaugeVec,
    /// `nginora_connections_active{listener}`
    pub connections_active: IntGaugeVec,
    /// `nginora_config_reload_total{tier, result}`
    pub config_reload_total: IntCounterVec,
    /// `nginora_config_snapshot_epoch`
    pub config_snapshot_epoch: IntGauge,
    /// `nginora_waf_events_total{action, rule_id, category}`
    pub waf_events_total: IntCounterVec,
    /// `nginora_waf_body_truncated_total{server, location}`
    pub waf_body_truncated_total: IntCounterVec,
    /// `nginora_ratelimit_rejections_total{zone}`
    pub ratelimit_rejections_total: IntCounterVec,
    /// `nginora_tls_cert_expiry_timestamp_seconds{domain}`
    pub tls_cert_expiry_timestamp_seconds: IntGaugeVec,
    /// `nginora_acme_renewal_errors_total{domain, challenge}`
    pub acme_renewal_errors_total: IntCounterVec,
    /// `nginora_cache_requests_total{zone, status}`
    pub cache_requests_total: IntCounterVec,
    /// `nginora_dns_lookup_errors_total{upstream}`
    pub dns_lookup_errors_total: IntCounterVec,
    /// `nginora_access_log_dropped_total`
    pub access_log_dropped_total: IntCounter,
    /// `nginora_mirror_dropped_total{mirror}`
    pub mirror_dropped_total: IntCounterVec,
}

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry")
            .field("snapshot_epoch", &self.config_snapshot_epoch.get())
            .field("access_log_dropped", &self.access_log_dropped_total.get())
            .finish()
    }
}

impl MetricsRegistry {
    /// Constructs a new isolated [`MetricsRegistry`] with all 17 Nginora collectors registered.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Prometheus`] only if collector registration fails.
    pub fn new() -> Result<Self, TelemetryError> {
        let registry = Registry::new();

        let http_requests_total = IntCounterVec::new(
            Opts::new(
                "nginora_http_requests_total",
                "Request volume and error rates partitioned by server, location, method, and status_class",
            ),
            &["server", "location", "method", "status_class"],
        )?;
        registry.register(Box::new(http_requests_total.clone()))?;

        let http_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "nginora_http_request_duration_seconds",
                "End-to-end HTTP request processing latency in seconds",
            )
            .buckets(DEFAULT_LATENCY_BUCKETS.to_vec()),
            &["server", "location"],
        )?;
        registry.register(Box::new(http_request_duration_seconds.clone()))?;

        let upstream_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "nginora_upstream_request_duration_seconds",
                "Backend origin response latency in seconds",
            )
            .buckets(DEFAULT_LATENCY_BUCKETS.to_vec()),
            &["upstream", "server"],
        )?;
        registry.register(Box::new(upstream_request_duration_seconds.clone()))?;

        let upstream_health_status = GaugeVec::new(
            Opts::new(
                "nginora_upstream_health_status",
                "Backend upstream server health status (1 = healthy, 0.5 = draining, 0 = unhealthy)",
            ),
            &["upstream", "server"],
        )?;
        registry.register(Box::new(upstream_health_status.clone()))?;

        let upstream_active_connections = IntGaugeVec::new(
            Opts::new(
                "nginora_upstream_active_connections",
                "Live pooled or active backend upstream connections",
            ),
            &["upstream"],
        )?;
        registry.register(Box::new(upstream_active_connections.clone()))?;

        let connections_active = IntGaugeVec::new(
            Opts::new(
                "nginora_connections_active",
                "Current downstream concurrent connections per listener",
            ),
            &["listener"],
        )?;
        registry.register(Box::new(connections_active.clone()))?;

        let config_reload_total = IntCounterVec::new(
            Opts::new(
                "nginora_config_reload_total",
                "Configuration reload attempts partitioned by tier and result",
            ),
            &["tier", "result"],
        )?;
        registry.register(Box::new(config_reload_total.clone()))?;

        let config_snapshot_epoch = IntGauge::with_opts(Opts::new(
            "nginora_config_snapshot_epoch",
            "Monotonic current active configuration snapshot epoch",
        ))?;
        registry.register(Box::new(config_snapshot_epoch.clone()))?;

        let waf_events_total = IntCounterVec::new(
            Opts::new(
                "nginora_waf_events_total",
                "WAF blocks, detections, and challenges partitioned by action, rule_id, and category",
            ),
            &["action", "rule_id", "category"],
        )?;
        registry.register(Box::new(waf_events_total.clone()))?;

        let waf_body_truncated_total = IntCounterVec::new(
            Opts::new(
                "nginora_waf_body_truncated_total",
                "Inspectable request bodies truncated at inspect_body_limit",
            ),
            &["server", "location"],
        )?;
        registry.register(Box::new(waf_body_truncated_total.clone()))?;

        let ratelimit_rejections_total = IntCounterVec::new(
            Opts::new(
                "nginora_ratelimit_rejections_total",
                "Rate-limit rejections per limit_req or limit_conn zone",
            ),
            &["zone"],
        )?;
        registry.register(Box::new(ratelimit_rejections_total.clone()))?;

        let tls_cert_expiry_timestamp_seconds = IntGaugeVec::new(
            Opts::new(
                "nginora_tls_cert_expiry_timestamp_seconds",
                "Unix timestamp in seconds of TLS certificate not_after expiry",
            ),
            &["domain"],
        )?;
        registry.register(Box::new(tls_cert_expiry_timestamp_seconds.clone()))?;

        let acme_renewal_errors_total = IntCounterVec::new(
            Opts::new(
                "nginora_acme_renewal_errors_total",
                "Failed ACME certificate issuance or renewal attempts",
            ),
            &["domain", "challenge"],
        )?;
        registry.register(Box::new(acme_renewal_errors_total.clone()))?;

        let cache_requests_total = IntCounterVec::new(
            Opts::new(
                "nginora_cache_requests_total",
                "HTTP cache lookup counts partitioned by zone and cache status",
            ),
            &["zone", "status"],
        )?;
        registry.register(Box::new(cache_requests_total.clone()))?;

        let dns_lookup_errors_total = IntCounterVec::new(
            Opts::new(
                "nginora_dns_lookup_errors_total",
                "Dynamic upstream DNS lookup refresh error count",
            ),
            &["upstream"],
        )?;
        registry.register(Box::new(dns_lookup_errors_total.clone()))?;

        let access_log_dropped_total = IntCounter::with_opts(Opts::new(
            "nginora_access_log_dropped_total",
            "Access log lines dropped due to slow disk backpressure",
        ))?;
        registry.register(Box::new(access_log_dropped_total.clone()))?;

        let mirror_dropped_total = IntCounterVec::new(
            Opts::new(
                "nginora_mirror_dropped_total",
                "Shadow mirror requests dropped due to shadow backend congestion",
            ),
            &["mirror"],
        )?;
        registry.register(Box::new(mirror_dropped_total.clone()))?;

        Ok(Self {
            registry,
            http_requests_total,
            http_request_duration_seconds,
            upstream_request_duration_seconds,
            upstream_health_status,
            upstream_active_connections,
            connections_active,
            config_reload_total,
            config_snapshot_epoch,
            waf_events_total,
            waf_body_truncated_total,
            ratelimit_rejections_total,
            tls_cert_expiry_timestamp_seconds,
            acme_renewal_errors_total,
            cache_requests_total,
            dns_lookup_errors_total,
            access_log_dropped_total,
            mirror_dropped_total,
        })
    }

    /// Returns a reference to the underlying [`prometheus::Registry`].
    #[inline]
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Records a completed downstream HTTP request (`nginora_http_requests_total` and
    /// `nginora_http_request_duration_seconds`).
    #[inline]
    pub fn record_http_request(
        &self,
        server: &str,
        location: &str,
        method: &str,
        status: u16,
        duration: Duration,
    ) {
        let status_class = http_status_class(status);
        if let Ok(counter) = self.http_requests_total.get_metric_with_label_values(&[
            server,
            location,
            method,
            status_class,
        ]) {
            counter.inc();
        }
        if let Ok(histogram) = self
            .http_request_duration_seconds
            .get_metric_with_label_values(&[server, location])
        {
            histogram.observe(duration.as_secs_f64());
        }
    }

    /// Records an upstream backend response latency (`nginora_upstream_request_duration_seconds`).
    #[inline]
    pub fn record_upstream_request(&self, upstream: &str, server: &str, duration: Duration) {
        if let Ok(histogram) = self
            .upstream_request_duration_seconds
            .get_metric_with_label_values(&[upstream, server])
        {
            histogram.observe(duration.as_secs_f64());
        }
    }

    /// Updates an upstream server's health status gauge (`1` healthy, `0.5` draining, `0` unhealthy).
    #[inline]
    pub fn set_upstream_health(&self, upstream: &str, server: &str, state: UpstreamHealthState) {
        if let Ok(gauge) = self
            .upstream_health_status
            .get_metric_with_label_values(&[upstream, server])
        {
            gauge.set(state.as_gauge_value());
        }
    }

    /// Sets the active connection count for an upstream cluster (`nginora_upstream_active_connections`).
    #[inline]
    pub fn set_upstream_active_connections(&self, upstream: &str, count: i64) {
        if let Ok(gauge) = self
            .upstream_active_connections
            .get_metric_with_label_values(&[upstream])
        {
            gauge.set(count);
        }
    }

    /// Increments the active connection gauge for an upstream cluster by 1.
    #[inline]
    pub fn inc_upstream_active_connections(&self, upstream: &str) {
        if let Ok(gauge) = self
            .upstream_active_connections
            .get_metric_with_label_values(&[upstream])
        {
            gauge.inc();
        }
    }

    /// Decrements the active connection gauge for an upstream cluster by 1.
    #[inline]
    pub fn dec_upstream_active_connections(&self, upstream: &str) {
        if let Ok(gauge) = self
            .upstream_active_connections
            .get_metric_with_label_values(&[upstream])
        {
            gauge.dec();
        }
    }

    /// Sets the active downstream concurrent connection count for a listener (`nginora_connections_active`).
    #[inline]
    pub fn set_connections_active(&self, listener: &str, count: i64) {
        if let Ok(gauge) = self
            .connections_active
            .get_metric_with_label_values(&[listener])
        {
            gauge.set(count);
        }
    }

    /// Increments the active downstream connection gauge for a listener by 1.
    #[inline]
    pub fn inc_connections_active(&self, listener: &str) {
        if let Ok(gauge) = self
            .connections_active
            .get_metric_with_label_values(&[listener])
        {
            gauge.inc();
        }
    }

    /// Decrements the active downstream connection gauge for a listener by 1.
    #[inline]
    pub fn dec_connections_active(&self, listener: &str) {
        if let Ok(gauge) = self
            .connections_active
            .get_metric_with_label_values(&[listener])
        {
            gauge.dec();
        }
    }

    /// Records a configuration reload attempt (`nginora_config_reload_total`).
    #[inline]
    pub fn record_config_reload(&self, tier: ReloadTier, ok: bool) {
        let tier_str = match tier {
            ReloadTier::Tier1Soft => "tier1_soft",
            ReloadTier::Tier2Upgrade => "tier2_upgrade",
        };
        let result_str = if ok { "ok" } else { "err" };
        self.record_config_reload_raw(tier_str, result_str);
    }

    /// Records a configuration reload attempt with explicit label strings.
    #[inline]
    pub fn record_config_reload_raw(&self, tier: &str, result: &str) {
        if let Ok(counter) = self
            .config_reload_total
            .get_metric_with_label_values(&[tier, result])
        {
            counter.inc();
        }
    }

    /// Updates the monotonic active snapshot epoch gauge (`nginora_config_snapshot_epoch`).
    #[inline]
    pub fn set_snapshot_epoch(&self, epoch: u64) {
        let signed = i64::try_from(epoch).unwrap_or(i64::MAX);
        self.config_snapshot_epoch.set(signed);
    }

    /// Returns the current value of `nginora_config_snapshot_epoch`.
    #[inline]
    #[must_use]
    pub fn snapshot_epoch(&self) -> u64 {
        u64::try_from(self.config_snapshot_epoch.get()).unwrap_or(0)
    }

    /// Records a WAF security event (`nginora_waf_events_total`).
    #[inline]
    pub fn record_waf_event(&self, action: &str, rule_id: &str, category: &str) {
        if let Ok(counter) = self
            .waf_events_total
            .get_metric_with_label_values(&[action, rule_id, category])
        {
            counter.inc();
        }
    }

    /// Records a truncated WAF request body event (`nginora_waf_body_truncated_total`).
    #[inline]
    pub fn record_waf_body_truncated(&self, server: &str, location: &str) {
        if let Ok(counter) = self
            .waf_body_truncated_total
            .get_metric_with_label_values(&[server, location])
        {
            counter.inc();
        }
    }

    /// Records a rate-limit rejection (`nginora_ratelimit_rejections_total`).
    #[inline]
    pub fn record_ratelimit_rejection(&self, zone: &str) {
        if let Ok(counter) = self
            .ratelimit_rejections_total
            .get_metric_with_label_values(&[zone])
        {
            counter.inc();
        }
    }

    /// Sets a domain's TLS certificate expiry Unix timestamp (`nginora_tls_cert_expiry_timestamp_seconds`).
    #[inline]
    pub fn set_tls_cert_expiry(&self, domain: &str, not_after_unix_seconds: i64) {
        if let Ok(gauge) = self
            .tls_cert_expiry_timestamp_seconds
            .get_metric_with_label_values(&[domain])
        {
            gauge.set(not_after_unix_seconds);
        }
    }

    /// Records an ACME issuance or renewal failure (`nginora_acme_renewal_errors_total`).
    #[inline]
    pub fn record_acme_renewal_error(&self, domain: &str, challenge: &str) {
        if let Ok(counter) = self
            .acme_renewal_errors_total
            .get_metric_with_label_values(&[domain, challenge])
        {
            counter.inc();
        }
    }

    /// Records an HTTP cache lookup outcome (`nginora_cache_requests_total`, e.g. `HIT`/`MISS`/`STALE`/`BYPASS`).
    #[inline]
    pub fn record_cache_request(&self, zone: &str, status: &str) {
        if let Ok(counter) = self
            .cache_requests_total
            .get_metric_with_label_values(&[zone, status])
        {
            counter.inc();
        }
    }

    /// Records a dynamic upstream DNS lookup error (`nginora_dns_lookup_errors_total`).
    #[inline]
    pub fn record_dns_lookup_error(&self, upstream: &str) {
        if let Ok(counter) = self
            .dns_lookup_errors_total
            .get_metric_with_label_values(&[upstream])
        {
            counter.inc();
        }
    }

    /// Increments the access log backpressure drop counter (`nginora_access_log_dropped_total`).
    #[inline]
    pub fn inc_access_log_dropped(&self) {
        self.access_log_dropped_total.inc();
    }

    /// Returns the total count of dropped access log lines.
    #[inline]
    #[must_use]
    pub fn access_log_dropped_count(&self) -> u64 {
        self.access_log_dropped_total.get()
    }

    /// Records a dropped shadow traffic mirror request (`nginora_mirror_dropped_total`).
    #[inline]
    pub fn record_mirror_dropped(&self, mirror: &str) {
        if let Ok(counter) = self
            .mirror_dropped_total
            .get_metric_with_label_values(&[mirror])
        {
            counter.inc();
        }
    }

    /// Encodes all 17 registered metrics into Prometheus `0.0.4` text exposition bytes.
    ///
    /// Metric vector families that have not yet recorded any samples still emit their canonical
    /// `# HELP` and `# TYPE` metadata headers without synthetic zero-value label series,
    /// guaranteeing complete schema visibility on cold scrape while preserving exact cardinality.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Prometheus`] if the Prometheus text encoder fails.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, TelemetryError> {
        let families = self.registry.gather();
        let encoder = TextEncoder::new();
        let mut buffer = Vec::with_capacity(4096);
        encoder.encode(&families, &mut buffer)?;

        for desc in &METRIC_DESCRIPTORS {
            let present = families.iter().any(|mf| mf.get_name() == desc.name);
            if !present {
                buffer.extend_from_slice(b"# HELP ");
                buffer.extend_from_slice(desc.name.as_bytes());
                buffer.push(b' ');
                buffer.extend_from_slice(desc.help.as_bytes());
                buffer.extend_from_slice(b"\n# TYPE ");
                buffer.extend_from_slice(desc.name.as_bytes());
                buffer.push(b' ');
                buffer.extend_from_slice(desc.kind.as_bytes());
                buffer.push(b'\n');
            }
        }

        Ok(buffer)
    }

    /// Encodes all 17 registered metrics into a Prometheus `0.0.4` UTF-8 exposition string.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if encoding or UTF-8 validation fails.
    pub fn encode_text(&self) -> Result<String, TelemetryError> {
        let bytes = self.encode_bytes()?;
        Ok(String::from_utf8(bytes)?)
    }
}

/// Lightweight dedicated async HTTP/1.1 scrape endpoint server for `metrics { listen ...; path ...; }`.
pub struct MetricsServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    path: String,
    registry: Arc<MetricsRegistry>,
}

impl MetricsServer {
    /// Binds the Prometheus scrape listener specified by [`MetricsConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Io`] if binding the TCP socket fails.
    pub async fn bind(
        config: &MetricsConfig,
        registry: Arc<MetricsRegistry>,
    ) -> Result<Self, TelemetryError> {
        let listener = TcpListener::bind(&config.listen).await?;
        let local_addr = listener.local_addr()?;
        let path = if config.path.is_empty() {
            "/metrics".to_owned()
        } else {
            config.path.clone()
        };
        Ok(Self {
            listener,
            local_addr,
            path,
            registry,
        })
    }

    /// Returns the bound local [`SocketAddr`] (useful when binding to ephemeral port `:0` in tests).
    #[inline]
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves a single HTTP/1.1 scrape connection over any async bidirectional byte stream
    /// (such as a `TcpStream` or `tokio::io::DuplexStream`).
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if writing the HTTP response fails.
    pub async fn serve_stream<S>(
        stream: S,
        expected_path: &str,
        registry: &MetricsRegistry,
    ) -> Result<(), std::io::Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        handle_scrape_connection(stream, expected_path, registry).await
    }

    /// Serves `GET <path>` (and `HEAD <path>`) until `shutdown` transitions to `true`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Io`] only on unrecoverable accept loop failure.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), TelemetryError> {
        let path = Arc::new(self.path);
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let registry = Arc::clone(&self.registry);
                            let expected_path = Arc::clone(&path);
                            tokio::spawn(async move {
                                let _ = handle_scrape_connection(stream, &expected_path, &registry).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "metrics scrape accept error");
                        }
                    }
                }
            }
        }
    }
}

async fn handle_scrape_connection<S>(
    mut stream: S,
    expected_path: &str,
    registry: &MetricsRegistry,
) -> Result<(), std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0_u8; 4096];
    let mut filled = 0_usize;

    // Bounded 4 KiB header read with strict 5-second timeout against Slowloris scrapers.
    let read_result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let dst = match buf.get_mut(filled..) {
                Some(slice) if !slice.is_empty() => slice,
                _ => return Ok::<usize, std::io::Error>(filled),
            };
            let n = stream.read(dst).await?;
            if n == 0 {
                return Ok(filled);
            }
            filled = filled.saturating_add(n);
            if let Some(window) = buf.get(..filled) {
                if window.windows(4).any(|w| w == b"\r\n\r\n")
                    || window.windows(2).any(|w| w == b"\n\n")
                {
                    return Ok(filled);
                }
            }
        }
    })
    .await;

    let total = match read_result {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Ok(()),
    };

    let req_bytes = buf.get(..total).unwrap_or(&[]);
    let req_str = match std::str::from_utf8(req_bytes) {
        Ok(s) => s,
        Err(_) => {
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    };

    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let target_path = raw_target.split('?').next().unwrap_or("");

    if method != "GET" && method != "HEAD" {
        stream
            .write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        return Ok(());
    }

    if target_path != expected_path {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }

    match registry.encode_bytes() {
        Ok(body) => {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {PROMETHEUS_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                stream.write_all(header.as_bytes()).await?;
                if method == "GET" {
                    stream.write_all(&body).await?;
                }
                stream.flush().await
            })
            .await;
        }
        Err(_) => {
            stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
        }
    }

    Ok(())
}
