//! Comprehensive unit and integration tests for `nginora-telemetry`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use nginora_config::{
    AccessLogConfig, DurationSpec, MetricsConfig, NginoraConfig, ReloadTier, SizeBytes,
    TracingConfig,
};
use nginora_telemetry::{
    AccessLogFormatter, AccessLogPipeline, AccessLogRecord, ListenerMetricsHandle, METRIC_NAMES,
    MetricsRegistry, MetricsServer, OtelTracer, PROMETHEUS_CONTENT_TYPE, RequestId,
    RequestIdFormat, RequestIdGenerator, RouteMetricsHandle, SpanId, SpanKind, TelemetryHandle,
    TraceContextError, TraceId, TraceParent, TraceState, UpstreamHealthState, W3cTracePropagator,
    http_status_class,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn all_17_prometheus_metrics_present_and_encoded() -> TestResult {
    let registry = MetricsRegistry::new()?;

    // Even on cold boot with 0 samples, all 17 metric families expose # HELP and # TYPE metadata.
    let cold_text = registry.encode_text()?;
    for metric_name in METRIC_NAMES {
        assert!(
            cold_text.contains(&format!("# HELP {metric_name} ")),
            "missing cold # HELP for {metric_name}"
        );
        assert!(
            cold_text.contains(&format!("# TYPE {metric_name} ")),
            "missing cold # TYPE for {metric_name}"
        );
    }

    // Exercise all 17 documented Prometheus metrics.
    registry.record_http_request(
        "api.example.com",
        "/v1/orders",
        "GET",
        200,
        Duration::from_micros(14_320),
    );
    registry.record_http_request(
        "api.example.com",
        "/v1/orders",
        "POST",
        503,
        Duration::from_millis(120),
    );
    registry.record_upstream_request(
        "api_cluster",
        "10.0.1.12:8080",
        Duration::from_micros(13_910),
    );

    registry.set_upstream_health(
        "api_cluster",
        "10.0.1.11:8080",
        UpstreamHealthState::Healthy,
    );
    registry.set_upstream_health(
        "api_cluster",
        "10.0.1.12:8080",
        UpstreamHealthState::Draining,
    );
    registry.set_upstream_health(
        "api_cluster",
        "10.0.1.13:8080",
        UpstreamHealthState::Unhealthy,
    );

    registry.set_upstream_active_connections("api_cluster", 18);
    registry.inc_upstream_active_connections("api_cluster");
    registry.dec_upstream_active_connections("api_cluster");

    registry.set_connections_active("0.0.0.0:443", 250);
    registry.inc_connections_active("0.0.0.0:443");

    registry.record_config_reload(ReloadTier::Tier1Soft, true);
    registry.record_config_reload(ReloadTier::Tier2Upgrade, false);
    registry.set_snapshot_epoch(15);
    assert_eq!(registry.snapshot_epoch(), 15);

    registry.record_waf_event("block", "942100", "sqli");
    registry.record_waf_body_truncated("api.example.com", "/v1/upload");
    registry.record_ratelimit_rejection("per_ip_api");
    registry.set_tls_cert_expiry("api.example.com", 1_797_120_000);
    registry.record_acme_renewal_error("api.example.com", "http-01");
    registry.record_cache_request("api_cache", "HIT");
    registry.record_cache_request("api_cache", "MISS");
    registry.record_dns_lookup_error("dynamic_cluster");
    registry.inc_access_log_dropped();
    registry.record_mirror_dropped("shadow_canary");

    assert_eq!(http_status_class(101), "1xx");
    assert_eq!(http_status_class(204), "2xx");
    assert_eq!(http_status_class(302), "3xx");
    assert_eq!(http_status_class(429), "4xx");
    assert_eq!(http_status_class(502), "5xx");
    assert_eq!(http_status_class(999), "other");

    let text = registry.encode_text()?;

    assert!(text.contains(
        r#"nginora_http_requests_total{location="/v1/orders",method="GET",server="api.example.com",status_class="2xx"} 1"#
    ));
    assert!(text.contains(
        r#"nginora_http_requests_total{location="/v1/orders",method="POST",server="api.example.com",status_class="5xx"} 1"#
    ));
    assert!(text.contains(
        r#"nginora_http_request_duration_seconds_count{location="/v1/orders",server="api.example.com"} 2"#
    ));
    assert!(text.contains(
        r#"nginora_upstream_request_duration_seconds_count{server="10.0.1.12:8080",upstream="api_cluster"} 1"#
    ));
    assert!(text.contains(
        r#"nginora_upstream_health_status{server="10.0.1.11:8080",upstream="api_cluster"} 1"#
    ));
    assert!(text.contains(
        r#"nginora_upstream_health_status{server="10.0.1.12:8080",upstream="api_cluster"} 0.5"#
    ));
    assert!(text.contains(
        r#"nginora_upstream_health_status{server="10.0.1.13:8080",upstream="api_cluster"} 0"#
    ));
    assert!(text.contains(r#"nginora_upstream_active_connections{upstream="api_cluster"} 18"#));
    assert!(text.contains(r#"nginora_connections_active{listener="0.0.0.0:443"} 251"#));
    assert!(text.contains(r#"nginora_config_reload_total{result="ok",tier="tier1_soft"} 1"#));
    assert!(text.contains(r#"nginora_config_reload_total{result="err",tier="tier2_upgrade"} 1"#));
    assert!(text.contains("nginora_config_snapshot_epoch 15"));
    assert!(text.contains(
        r#"nginora_waf_events_total{action="block",category="sqli",rule_id="942100"} 1"#
    ));
    assert!(text.contains(
        r#"nginora_waf_body_truncated_total{location="/v1/upload",server="api.example.com"} 1"#
    ));
    assert!(text.contains(r#"nginora_ratelimit_rejections_total{zone="per_ip_api"} 1"#));
    assert!(text.contains(
        r#"nginora_tls_cert_expiry_timestamp_seconds{domain="api.example.com"} 1797120000"#
    ));
    assert!(text.contains(
        r#"nginora_acme_renewal_errors_total{challenge="http-01",domain="api.example.com"} 1"#
    ));
    assert!(text.contains(r#"nginora_cache_requests_total{status="HIT",zone="api_cache"} 1"#));
    assert!(text.contains(r#"nginora_cache_requests_total{status="MISS",zone="api_cache"} 1"#));
    assert!(text.contains(r#"nginora_dns_lookup_errors_total{upstream="dynamic_cluster"} 1"#));
    assert!(text.contains("nginora_access_log_dropped_total 1"));
    assert!(text.contains(r#"nginora_mirror_dropped_total{mirror="shadow_canary"} 1"#));

    Ok(())
}

#[tokio::test]
async fn metrics_http_server_serves_scrape_and_rejects_bad_methods_or_paths() -> TestResult {
    let registry = Arc::new(MetricsRegistry::new()?);
    registry.set_snapshot_epoch(42);

    // Always verify full HTTP/1.1 scrape protocol handling (`GET`, `HEAD`, `404`, `405`) over
    // in-memory duplex streams so sandboxed environments exercise 100% of the HTTP wire parser.
    for (raw_req, expected_prefix, expect_body) in [
        (
            "GET /metrics?format=prom HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",
            true,
        ),
        (
            "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",
            false,
        ),
        (
            "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\n",
            false,
        ),
        (
            "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "HTTP/1.1 405 Method Not Allowed\r\n",
            false,
        ),
    ] {
        let (mut client, server_io) = tokio::io::duplex(16 * 1024);
        let reg_clone = Arc::clone(&registry);
        let srv_task = tokio::spawn(async move {
            MetricsServer::serve_stream(server_io, "/metrics", &reg_clone).await
        });

        client.write_all(raw_req.as_bytes()).await?;
        let mut resp = String::new();
        client.read_to_string(&mut resp).await?;
        srv_task.await??;

        assert!(
            resp.starts_with(expected_prefix),
            "unexpected status line in response: {resp}"
        );
        if expect_body {
            assert!(resp.contains(PROMETHEUS_CONTENT_TYPE));
            assert!(resp.contains("nginora_config_snapshot_epoch 42"));
        } else if expected_prefix.contains("200 OK") {
            let body_after_headers = resp.split("\r\n\r\n").nth(1).unwrap_or("");
            assert!(
                body_after_headers.is_empty(),
                "HEAD response must have empty body"
            );
        }
    }

    // Also exercise live loopback TCP listener accept/shutdown when socket bind is permitted.
    let cfg = MetricsConfig {
        listen: "127.0.0.1:0".to_owned(),
        path: "/metrics".to_owned(),
    };
    let server = match MetricsServer::bind(&cfg, Arc::clone(&registry)).await {
        Ok(srv) => srv,
        Err(nginora_telemetry::TelemetryError::Io(err))
            if err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            return Ok(());
        }
        Err(other) => return Err(other.into()),
    };
    let addr = server.local_addr();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let join = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let mut stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = shutdown_tx.send(true);
            join.await??;
            return Ok(());
        }
        Err(other) => {
            let _ = shutdown_tx.send(true);
            let _ = join.await;
            return Err(other.into());
        }
    };
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await?;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp.contains(PROMETHEUS_CONTENT_TYPE));
    assert!(resp.contains("nginora_config_snapshot_epoch 42"));

    let _ = shutdown_tx.send(true);
    join.await??;

    Ok(())
}

#[test]
fn request_id_uuid_v7_rfc9562_uniqueness_and_header_sanitization() {
    let mut seen = HashSet::with_capacity(4096);
    for _ in 0..4096 {
        let id = RequestId::generate();
        let s = id.as_str();
        assert_eq!(s.len(), 36);
        let bytes = s.as_bytes();
        assert_eq!(bytes.get(8).copied(), Some(b'-'));
        assert_eq!(bytes.get(13).copied(), Some(b'-'));
        assert_eq!(bytes.get(18).copied(), Some(b'-'));
        assert_eq!(bytes.get(23).copied(), Some(b'-'));
        // RFC 9562 UUIDv7 version nibble == '7'
        assert_eq!(bytes.get(14).copied(), Some(b'7'));
        // RFC 9562 variant nibble in {'8', '9', 'a', 'b'}
        assert!(matches!(
            bytes.get(19).copied(),
            Some(b'8' | b'9' | b'a' | b'b')
        ));
        assert!(seen.insert(id), "duplicate UUIDv7 RequestId generated");
    }

    let hex_id = RequestId::generate_hex32();
    assert_eq!(hex_id.len(), 32);
    assert!(
        hex_id
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    // Trusted header preservation vs untrusted / malicious CR/LF header rejection
    let trusted_gen = RequestIdGenerator::new(RequestIdFormat::UuidV7, true);
    let preserved = trusted_gen.next_id(Some("  edge-req_019:42.7  "));
    assert_eq!(preserved.as_str(), "edge-req_019:42.7");

    // Smuggling / log injection attempt is rejected and replaced by generated UUIDv7
    let rejected_crlf = trusted_gen.next_id(Some("bad\r\nX-Smuggled: true"));
    assert_eq!(rejected_crlf.len(), 36);
    assert_ne!(rejected_crlf.as_str(), "bad\r\nX-Smuggled: true");

    let oversized = "a".repeat(65);
    let rejected_oversized = trusted_gen.next_id(Some(&oversized));
    assert_eq!(rejected_oversized.len(), 36);

    // Untrusted mode always ignores incoming header
    let untrusted_gen = RequestIdGenerator::new(RequestIdFormat::Hex32, false);
    let fresh = untrusted_gen.next_id(Some("client-supplied-id"));
    assert_eq!(fresh.len(), 32);
    assert_ne!(fresh.as_str(), "client-supplied-id");
}

#[test]
fn w3c_traceparent_and_tracestate_strict_conformance() -> TestResult {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let parsed = TraceParent::parse(valid)?;
    assert_eq!(
        parsed.trace_id.to_hex_string(),
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(parsed.parent_id.to_hex_string(), "00f067aa0ba902b7");
    assert!(parsed.is_sampled());
    assert_eq!(parsed.encode_header().as_str(), valid);

    // Future version 02 with trailing segments must parse and normalize outbound to v00
    let future_v02 = "02-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-vendor-future";
    let parsed_v02 = TraceParent::parse(future_v02)?;
    assert_eq!(parsed_v02.encode_header().as_str(), valid);

    // Invalid vectors per W3C Trace Context Level 1
    assert_eq!(
        TraceParent::parse("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        Err(TraceContextError::InvalidVersion)
    );
    assert_eq!(
        TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"),
        Err(TraceContextError::TrailingSegmentsForV00)
    );
    assert_eq!(
        TraceParent::parse("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"),
        Err(TraceContextError::InvalidTraceId)
    );
    assert_eq!(
        TraceParent::parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
        Err(TraceContextError::InvalidTraceId)
    );
    assert_eq!(
        TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
        Err(TraceContextError::InvalidSpanId)
    );
    assert!(
        TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nEvil: 1")
            .is_err()
    );

    // Tracestate parsing, multi-tenant keys, mutation, and malformed tracestate fallback
    let mut ts = TraceState::parse("rojo=00f067aa0ba902b7, tenant1@congo=t61rcWkgMzE")?;
    assert_eq!(ts.len(), 2);
    assert_eq!(ts.get("rojo"), Some("00f067aa0ba902b7"));
    assert_eq!(ts.get("tenant1@congo"), Some("t61rcWkgMzE"));
    ts.upsert("nginora", "edge1")?;
    assert_eq!(
        ts.to_header_value(),
        "nginora=edge1,rojo=00f067aa0ba902b7,tenant1@congo=t61rcWkgMzE"
    );

    // Malformed tracestate must NOT discard a valid traceparent
    let extracted = W3cTracePropagator::extract(Some(valid), Some("BAD_KEY=val"))
        .ok_or("expected valid traceparent extraction")?;
    assert_eq!(extracted.traceparent, parsed);
    assert!(extracted.tracestate.is_none());

    // Valid tracestate WITHOUT valid traceparent MUST be ignored
    assert!(W3cTracePropagator::extract(None, Some("rojo=1")).is_none());
    assert_eq!(SpanId::generate().to_hex_string().len(), 16);

    Ok(())
}

#[test]
fn otel_span_hierarchy_sampling_backpressure_and_otlp_json_export() -> TestResult {
    let cfg = TracingConfig {
        otlp_endpoint: "http://127.0.0.1:4318/v1/traces".to_owned(),
        service_name: "nginora-edge".to_owned(),
        sample_ratio: 1.0,
    };
    let (tracer, mut receiver) = OtelTracer::pipeline(Some(&cfg), 2);

    let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let mut ingress = tracer.start_ingress_span("http.ingress", Some(incoming_tp), Some("rojo=1"));
    ingress.set_attribute("http.request.method", "GET");
    ingress.set_attribute("url.path", "/v1/orders");

    let mut waf_span = ingress.start_child("nginora.waf", SpanKind::Internal);
    waf_span.set_attribute("waf.action", "allow");

    let mut upstream_span = ingress.start_child("http.upstream", SpanKind::Client);
    let outbound_tp = upstream_span.upstream_traceparent();
    // Outbound traceparent preserves incoming trace_id and uses upstream_span's span_id as parent-id
    let reparsed_outbound = TraceParent::parse(outbound_tp.as_str())?;
    assert_eq!(reparsed_outbound.trace_id, ingress.trace_id());
    assert_eq!(reparsed_outbound.parent_id, upstream_span.span_id());

    upstream_span.set_http_status(200);
    ingress.set_http_status(502);

    // Queue capacity is 2: finishing 3 spans enqueues 2 and drops 1 non-blockingly!
    let _ = waf_span.finish(&tracer);
    let _ = upstream_span.finish(&tracer);
    let _ = ingress.finish(&tracer);

    assert_eq!(tracer.enqueued_spans_count(), 2);
    assert_eq!(tracer.dropped_spans_count(), 1);

    let drained = receiver.drain_batch(10);
    assert_eq!(drained.len(), 2);

    let otlp_json = tracer.encode_otlp_json_batch(&drained)?;
    let parsed_json: serde_json::Value = serde_json::from_str(&otlp_json)?;
    let spans_arr = parsed_json
        .get("resourceSpans")
        .and_then(|v| v.get(0))
        .and_then(|v| v.get("scopeSpans"))
        .and_then(|v| v.get(0))
        .and_then(|v| v.get("spans"))
        .and_then(serde_json::Value::as_array)
        .ok_or("missing spans array in OTLP JSON")?;
    assert_eq!(spans_arr.len(), 2);
    assert!(otlp_json.contains("nginora-edge"));
    assert!(otlp_json.contains("4bf92f3577b34da6a3ce929d0e0e4736"));

    // Zero sample ratio produces 0 sampled root spans
    let zero_cfg = TracingConfig {
        sample_ratio: 0.0,
        ..cfg
    };
    let zero_tracer = OtelTracer::from_config(Some(&zero_cfg));
    let unsampled = zero_tracer.start_ingress_span("http.ingress", None, None);
    assert!(!unsampled.is_sampled());
    assert!(unsampled.finish(&zero_tracer).is_none());
    assert_eq!(zero_tracer.enqueued_spans_count(), 0);

    Ok(())
}

#[test]
fn structured_json_and_nginx_access_log_formatting_and_escaping() -> TestResult {
    let fixed_ts = UNIX_EPOCH + Duration::from_millis(1_797_133_801_124); // 2026-12-13T03:50:01.124Z
    let req_id = RequestId::from_trusted_header("019b1420-8a11-7c30-a1f2-001122334455")
        .ok_or("expected valid UUIDv7 string")?;
    let trace_id = TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736")?;

    let mut extra = BTreeMap::new();
    extra.insert("tenant_id".to_owned(), "acme-corp".to_owned());

    let record = AccessLogRecord {
        timestamp: fixed_ts,
        request_id: req_id,
        trace_id: Some(trace_id),
        epoch: 15,
        client_ip: "198.51.100.14".to_owned(),
        remote_port: Some(54321),
        remote_user: None,
        host: "api.example.com".to_owned(),
        server_name: "api.example.com".to_owned(),
        server_port: 443,
        scheme: "https".to_owned(),
        method: "GET".to_owned(),
        uri: "/v1/orders".to_owned(),
        normalized_uri: Some("/v1/orders".to_owned()),
        proto: "HTTP/2.0".to_owned(),
        status: 200,
        bytes_sent: 4821,
        body_bytes_sent: 4500,
        request_length: 312,
        request_time: Duration::from_micros(14_320),
        upstream: Some("api_cluster".to_owned()),
        upstream_addr: Some("10.0.1.12:8080".to_owned()),
        upstream_status: Some(200),
        upstream_time: Some(Duration::from_micros(13_910)),
        cache_status: Some("MISS".to_owned()),
        waf_action: "allow".to_owned(),
        waf_score: 0,
        tls_proto: Some("TLSv1.3".to_owned()),
        ssl_cipher: Some("TLS_AES_256_GCM_SHA384".to_owned()),
        ssl_ja3: Some("ada70206e40642a3e4461f35503241d5".to_owned()),
        ssl_ja3_string: Some("771,4865,0-10,29,0".to_owned()),
        ssl_ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned()),
        ssl_ja4_r: Some("t13d1516h2_1301_000a".to_owned()),
        referer: Some("https://app.example.com/".to_owned()),
        user_agent: Some("Mozilla/5.0".to_owned()),
        x_forwarded_for: None,
        extra_vars: Some(extra),
    };

    // 1. Structured JSON schema verification (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.3)
    let json_fmt = AccessLogFormatter::compile("json", &BTreeMap::new())?;
    let json_line = json_fmt.format_line(&record)?;
    assert!(json_line.ends_with('\n'));
    let val: serde_json::Value = serde_json::from_str(&json_line)?;

    assert_eq!(
        val.get("ts").and_then(serde_json::Value::as_str),
        Some("2026-12-13T03:50:01.124Z")
    );
    assert_eq!(
        val.get("request_id").and_then(serde_json::Value::as_str),
        Some("019b1420-8a11-7c30-a1f2-001122334455")
    );
    assert_eq!(
        val.get("trace_id").and_then(serde_json::Value::as_str),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(
        val.get("epoch").and_then(serde_json::Value::as_u64),
        Some(15)
    );
    assert_eq!(
        val.get("client_ip").and_then(serde_json::Value::as_str),
        Some("198.51.100.14")
    );
    assert_eq!(
        val.get("host").and_then(serde_json::Value::as_str),
        Some("api.example.com")
    );
    assert_eq!(
        val.get("method").and_then(serde_json::Value::as_str),
        Some("GET")
    );
    assert_eq!(
        val.get("uri").and_then(serde_json::Value::as_str),
        Some("/v1/orders")
    );
    assert_eq!(
        val.get("proto").and_then(serde_json::Value::as_str),
        Some("HTTP/2.0")
    );
    assert_eq!(
        val.get("status").and_then(serde_json::Value::as_u64),
        Some(200)
    );
    assert_eq!(
        val.get("bytes_sent").and_then(serde_json::Value::as_u64),
        Some(4821)
    );
    assert_eq!(
        val.get("request_time_ms")
            .and_then(serde_json::Value::as_f64),
        Some(14.32)
    );
    assert_eq!(
        val.get("upstream").and_then(serde_json::Value::as_str),
        Some("api_cluster")
    );
    assert_eq!(
        val.get("upstream_addr").and_then(serde_json::Value::as_str),
        Some("10.0.1.12:8080")
    );
    assert_eq!(
        val.get("upstream_status")
            .and_then(serde_json::Value::as_u64),
        Some(200)
    );
    assert_eq!(
        val.get("upstream_time_ms")
            .and_then(serde_json::Value::as_f64),
        Some(13.91)
    );
    assert_eq!(
        val.get("cache_status").and_then(serde_json::Value::as_str),
        Some("MISS")
    );
    assert_eq!(
        val.get("waf_action").and_then(serde_json::Value::as_str),
        Some("allow")
    );
    assert_eq!(
        val.get("waf_score").and_then(serde_json::Value::as_u64),
        Some(0)
    );
    assert_eq!(
        val.get("tls_proto").and_then(serde_json::Value::as_str),
        Some("TLSv1.3")
    );
    assert_eq!(
        val.get("ja4").and_then(serde_json::Value::as_str),
        Some("t13d1516h2_8daaf6152771_e5627efa2ab1")
    );
    assert_eq!(
        val.get("ja3").and_then(serde_json::Value::as_str),
        Some("ada70206e40642a3e4461f35503241d5")
    );
    let mut fp_map = BTreeMap::new();
    fp_map.insert(
        "fp".to_owned(),
        "$ssl_ja4 $ssl_ja4_r $ssl_ja3 $ssl_ja3_string".to_owned(),
    );
    let fp_fmt = AccessLogFormatter::compile("fp", &fp_map)?;
    assert!(fp_fmt.uses_raw_tls_fingerprint());
    assert!(!json_fmt.uses_raw_tls_fingerprint());
    assert_eq!(
        fp_fmt.format_line(&record)?,
        "t13d1516h2_8daaf6152771_e5627efa2ab1 t13d1516h2_1301_000a ada70206e40642a3e4461f35503241d5 771,4865,0-10,29,0\n"
    );

    // 2. Classic Nginx `combined` format verification
    let combined_fmt = AccessLogFormatter::compile("combined", &BTreeMap::new())?;
    let combined_line = combined_fmt.format_line(&record)?;
    assert_eq!(
        combined_line,
        "198.51.100.14 - - [13/Dec/2026:03:50:01 +0000] \"GET /v1/orders HTTP/2.0\" 200 4500 \"https://app.example.com/\" \"Mozilla/5.0\"\n"
    );

    // 3. Custom `log_format` with `${var}`, `$var`, `\$`, and log-injection `\xHH` escaping
    let mut custom_map = BTreeMap::new();
    custom_map.insert(
        "edge_custom".to_owned(),
        "${request_id} tenant=$tenant_id rt=$request_time urt=$upstream_response_time cost=\\$5 ua=\"$http_user_agent\"".to_owned(),
    );
    let custom_fmt = AccessLogFormatter::compile("edge_custom", &custom_map)?;
    let mut injected = record;
    injected.user_agent = Some("evil\"\nFORGED_LINE\r\\end".to_owned());
    let custom_line = custom_fmt.format_line(&injected)?;
    assert_eq!(
        custom_line.lines().count(),
        1,
        "log injection must never split lines"
    );
    assert!(custom_line.contains("tenant=acme-corp rt=0.014 urt=0.014 cost=$5"));
    assert!(custom_line.contains(r#"ua="evil\x22\x0AFORGED_LINE\x0D\x5Cend""#));

    // Unknown format name is rejected cleanly
    assert!(AccessLogFormatter::compile("nonexistent_fmt", &custom_map).is_err());

    Ok(())
}

#[tokio::test]
async fn access_log_non_blocking_backpressure_and_sigusr1_atomic_reopen() -> TestResult {
    // Part A: Deterministic backpressure drop counter test over a stalled 32-byte duplex pipe.
    let metrics = Arc::new(MetricsRegistry::new()?);
    let (writer_end, mut reader_end) = tokio::io::duplex(32);

    let pipeline = AccessLogPipeline::with_custom_writer(
        AccessLogFormatter::Json,
        writer_end,
        Arc::clone(&metrics),
        2,
        1,
        Duration::from_secs(60),
    );

    // Flood 40 entries while reader_end is NOT reading -> duplex buffer & bounded queue fill up,
    // causing `try_log` to drop non-blockingly and increment `nginora_access_log_dropped_total`.
    for i in 0..40_u64 {
        let rec = AccessLogRecord {
            epoch: i,
            uri: "/backpressure-flood-test-payload-padding-0123456789".to_owned(),
            ..AccessLogRecord::default()
        };
        let _ = pipeline.try_log(rec);
        tokio::task::yield_now().await;
    }

    assert!(
        metrics.access_log_dropped_count() > 0,
        "expected dropped access log counter > 0 under stalled sink backpressure"
    );

    // Drain reader_end in background so clean shutdown completes without hanging.
    let drain_handle = tokio::spawn(async move {
        let mut sink_trash = Vec::new();
        let _ = reader_end.read_to_end(&mut sink_trash).await;
    });
    pipeline.shutdown().await?;
    drop(pipeline);
    let _ = drain_handle.await;

    // Part B: Real file buffered logging + `logrotate` rename + `SIGUSR1` atomic `reopen_logs()`.
    let test_dir =
        std::env::temp_dir().join(format!("nginora-telemetry-{}", RequestId::generate()));
    tokio::fs::create_dir_all(&test_dir).await?;
    let active_path = test_dir.join("access.jsonl");
    let rotated_path = test_dir.join("access.jsonl.1");

    let mut cfg = NginoraConfig::default();
    cfg.http.access_logs.push(AccessLogConfig {
        target: active_path.to_string_lossy().into_owned(),
        format: "json".to_owned(),
        buffer: Some(SizeBytes(64 * 1024)),
        flush: Some(DurationSpec::from_secs(30)),
        off: false,
    });

    let telemetry = TelemetryHandle::from_config(&cfg).await?;

    for seq in 1..=2_u64 {
        telemetry.log_access(AccessLogRecord {
            epoch: seq,
            uri: format!("/before-rotate/{seq}"),
            ..AccessLogRecord::default()
        });
    }
    telemetry.flush_logs().await?;

    // Simulate external `logrotate` moving `access.jsonl` -> `access.jsonl.1`, followed by `SIGUSR1`.
    tokio::fs::rename(&active_path, &rotated_path).await?;
    telemetry.reopen_logs().await?;

    for seq in 3..=4_u64 {
        telemetry.log_access(AccessLogRecord {
            epoch: seq,
            uri: format!("/after-rotate/{seq}"),
            ..AccessLogRecord::default()
        });
    }
    telemetry.shutdown_logs().await?;

    let rotated_contents = tokio::fs::read_to_string(&rotated_path).await?;
    let active_contents = tokio::fs::read_to_string(&active_path).await?;

    assert_eq!(rotated_contents.lines().count(), 2);
    assert!(rotated_contents.contains("/before-rotate/1"));
    assert!(rotated_contents.contains("/before-rotate/2"));

    assert_eq!(active_contents.lines().count(), 2);
    assert!(active_contents.contains("/after-rotate/3"));
    assert!(active_contents.contains("/after-rotate/4"));

    let _ = tokio::fs::remove_dir_all(&test_dir).await;
    Ok(())
}

#[test]
fn round3_thread_local_request_id_uniqueness_and_cached_metrics_parity() -> TestResult {
    // 1. Multi-threaded `RequestId::generate()` produces 100% unique 36-char RFC 9562 UUIDv7 IDs
    // with zero cross-thread collisions and preserved single-thread monotonicity.
    let mut handles = Vec::new();
    for _ in 0..6 {
        handles.push(std::thread::spawn(|| {
            let mut batch = Vec::with_capacity(2000);
            for _ in 0..2000 {
                batch.push(RequestId::generate());
            }
            batch
        }));
    }

    let mut all_ids = HashSet::with_capacity(12_000);
    for handle in handles {
        let batch = handle.join().map_err(|_| "worker thread panicked")?;
        for id in batch {
            assert_eq!(id.len(), 36);
            assert!(all_ids.insert(id), "duplicate UUIDv7 generated: {id}");
        }
    }
    assert_eq!(all_ids.len(), 12_000);

    // 2. Cached `ListenerMetricsHandle` & `RouteMetricsHandle` preserve exact Prometheus exposition
    // parity and lazily populate ONLY visited status classes / cache states.
    let reg = MetricsRegistry::new()?;
    let listener = ListenerMetricsHandle::new("0.0.0.0:8443");
    listener.inc_active(&reg);
    listener.inc_active(&reg);
    listener.dec_active(&reg);

    let route = RouteMetricsHandle::new("nginora.com", "/api/bench");
    route.record_http_request(&reg, "GET", 200, Duration::from_millis(2));
    route.record_http_request(&reg, "GET", 204, Duration::from_millis(3));
    route.record_cache_request(&reg, "edge_cache", "HIT");
    route.record_upstream_request(
        &reg,
        "demo_backend",
        "127.0.0.1:19080",
        Duration::from_millis(1),
    );

    // Only visited series were admitted: 1 (conn_active) + 1 (GET/2xx) + 1 (http_dur) +
    // 1 (cache HIT) + 1 (upstream_dur) = 5 series (unvisited POST / 4xx / 5xx NOT pre-allocated).
    assert_eq!(reg.active_series_count(), 5);

    let text = reg.encode_text()?;
    assert!(text.contains(r#"nginora_connections_active{listener="0.0.0.0:8443"} 1"#));
    assert!(text.contains(
        r#"nginora_http_requests_total{location="/api/bench",method="GET",server="nginora.com",status_class="2xx"} 2"#
    ));
    assert!(text.contains(r#"nginora_cache_requests_total{status="HIT",zone="edge_cache"} 1"#));
    assert!(text.contains(
        r#"nginora_upstream_request_duration_seconds_count{server="127.0.0.1:19080",upstream="demo_backend"} 1"#
    ));

    Ok(())
}
