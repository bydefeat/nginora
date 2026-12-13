//! Comprehensive unit and integration tests for Wave 1 `nginora-telemetry` deliverables:
//! 1. Scoped `access_log` sinks, canonical target deduplication, `SIGHUP` `reconfigure()`, and
//!    `SIGUSR1` `reopen()`
//! 2. Async `syslog:` transport (UDP & `UnixDatagram`) + RFC 3164 formatting
//! 3. Reopenable file & syslog `error_log` `tracing_subscriber` layer (`O_CREAT|O_APPEND`,
//!    atomic FD swap on `reopen()`, and dynamic level filter reload)
//! 4. OTLP/gRPC (`:4317`, `grpc://`, `otlp_grpc`) pure-Rust Protobuf wire encoding, 5-byte
//!    gRPC length-prefixed framing, and HTTP/2 transport dispatch.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use nginora_config::{
    AccessLogConfig, DurationSpec, ErrorLogConfig, LocationConfig, LocationModifier, NginoraConfig,
    ServerConfig, SizeBytes, TracingConfig,
};
use nginora_telemetry::{
    AccessLogRecord, BoxExportFuture, ErrorLogHandle, OTLP_GRPC_EXPORT_PATH, OtelTracer,
    OtlpExporterOptions, OtlpProtocol, OtlpTransport, RequestId, ReqwestOtlpTransport, SpanId,
    SpanKind, SpanStatus, SyslogFacility, SyslogServer, SyslogSeverity, SyslogTargetConfig,
    TelemetryHandle, TraceId, encode_protobuf_varint, resolve_otlp_endpoint, wrap_grpc_frame,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket, UnixDatagram};
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_file_access_log(target: String, format: &str) -> AccessLogConfig {
    AccessLogConfig {
        target,
        format: format.to_owned(),
        buffer: Some(SizeBytes(4096)),
        flush: Some(DurationSpec::from_secs(30)),
        off: false,
    }
}

fn make_off_access_log() -> AccessLogConfig {
    AccessLogConfig {
        target: "off".to_owned(),
        format: "combined".to_owned(),
        buffer: None,
        flush: None,
        off: true,
    }
}

#[tokio::test]
async fn scoped_access_logs_isolation_dedup_reopen_and_sighup_reconfigure() -> TestResult {
    let tmp_dir =
        std::env::temp_dir().join(format!("nginora-scoped-logs-{}", RequestId::generate()));
    tokio::fs::create_dir_all(&tmp_dir).await?;

    let http_log = tmp_dir.join("http.log");
    let vhost_b_log = tmp_dir.join("vhost_b.log");
    let vhost_b_rotated = tmp_dir.join("vhost_b.log.1");
    let special_log = tmp_dir.join("special.log");

    // Relative duplicate path that canonicalizes to `http.log`
    let dup_http_target = format!("{}/./http.log", tmp_dir.to_string_lossy());

    let mut cfg = NginoraConfig::default();
    cfg.http.access_logs.push(make_file_access_log(
        http_log.to_string_lossy().into_owned(),
        "json",
    ));

    // Server 0: inherits `http` (`http.log`)
    let srv0 = ServerConfig::default();

    // Server 1: overrides to `vhost_b.log` (`combined`), with 3 locations:
    //   loc 0 (`/api`): inherits `vhost_b.log`
    //   loc 1 (`/healthz`): `access_log off;`
    //   loc 2 (`/shared`): explicitly logs to `./http.log` (deduplicated writer with `http`!)
    let mut srv1 = ServerConfig::default();
    srv1.access_logs.push(make_file_access_log(
        vhost_b_log.to_string_lossy().into_owned(),
        "combined",
    ));
    srv1.locations.push(LocationConfig {
        modifier: LocationModifier::Prefix,
        pattern: "/api".to_owned(),
        ..LocationConfig::default()
    });
    srv1.locations.push(LocationConfig {
        modifier: LocationModifier::Exact,
        pattern: "/healthz".to_owned(),
        access_logs: vec![make_off_access_log()],
        ..LocationConfig::default()
    });
    srv1.locations.push(LocationConfig {
        modifier: LocationModifier::Prefix,
        pattern: "/shared".to_owned(),
        access_logs: vec![make_file_access_log(dup_http_target, "json")],
        ..LocationConfig::default()
    });

    // Server 2: `access_log off;`, with 1 location overriding back on to `special.log`.
    let mut srv2 = ServerConfig::default();
    srv2.access_logs.push(make_off_access_log());
    srv2.locations.push(LocationConfig {
        modifier: LocationModifier::Prefix,
        pattern: "/special".to_owned(),
        access_logs: vec![make_file_access_log(
            special_log.to_string_lossy().into_owned(),
            "json",
        )],
        ..LocationConfig::default()
    });

    cfg.http.servers = vec![srv0, srv1, srv2];

    let telemetry = TelemetryHandle::from_config_with_prefix(&cfg, Some(&tmp_dir)).await?;
    let reg = telemetry.access_log_registry();

    // Canonical deduplication: 3 unique files (`http.log`, `vhost_b.log`, `special.log`) -> 3 writers & 3 sinks.
    assert_eq!(reg.writer_count(), 3);
    assert_eq!(reg.sink_count(), 3);
    assert_eq!(reg.http_sinks().len(), 1);
    assert_eq!(reg.server_sinks(0), reg.http_sinks());
    assert_eq!(reg.server_sinks(1).len(), 1);
    assert_ne!(reg.server_sinks(1), reg.http_sinks());
    assert_eq!(reg.location_sinks(1, 0), reg.server_sinks(1));
    assert!(reg.location_sinks(1, 1).is_empty());
    assert_eq!(reg.location_sinks(1, 2), reg.http_sinks());
    assert!(reg.server_sinks(2).is_empty());
    assert_eq!(reg.location_sinks(2, 0).len(), 1);

    // Log scoped requests and verify strict per-vhost / per-location isolation.
    telemetry.log_access_for_scope(
        Some(0),
        None,
        AccessLogRecord {
            uri: "/srv0-inherited".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.log_access_for_scope(
        Some(1),
        Some(0),
        AccessLogRecord {
            uri: "/srv1-api-before-rotate".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.log_access_for_scope(
        Some(1),
        Some(1),
        AccessLogRecord {
            uri: "/srv1-healthz-must-not-log".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.log_access_for_scope(
        Some(1),
        Some(2),
        AccessLogRecord {
            uri: "/srv1-shared-http".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.log_access_for_scope(
        Some(2),
        None,
        AccessLogRecord {
            uri: "/srv2-off-must-not-log".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.log_access_for_scope(
        Some(2),
        Some(0),
        AccessLogRecord {
            uri: "/srv2-special-only".to_owned(),
            ..AccessLogRecord::default()
        },
    );

    telemetry.flush_logs().await?;

    // SIGUSR1 `reopen_logs()` on rotated `vhost_b.log`
    tokio::fs::rename(&vhost_b_log, &vhost_b_rotated).await?;
    telemetry.reopen_logs().await?;

    telemetry.log_access_for_scope(
        Some(1),
        Some(0),
        AccessLogRecord {
            uri: "/srv1-api-after-rotate".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.flush_logs().await?;

    // SIGHUP `reconfigure()`: switch Server 0 to `vhost_a_new.log`, keep `vhost_b.log`, disable `special.log`.
    let vhost_a_new_log = tmp_dir.join("vhost_a_new.log");
    let mut new_cfg = cfg.clone();
    if let Some(s0) = new_cfg.http.servers.get_mut(0) {
        s0.access_logs.push(make_file_access_log(
            vhost_a_new_log.to_string_lossy().into_owned(),
            "json",
        ));
    }
    if let Some(s2) = new_cfg.http.servers.get_mut(2)
        && let Some(l0) = s2.locations.get_mut(0)
    {
        l0.access_logs = vec![make_off_access_log()];
    }

    telemetry.reconfigure(&new_cfg, Some(&tmp_dir)).await?;
    let new_reg = telemetry.access_log_registry();
    assert_eq!(new_reg.writer_count(), 3); // http.log, vhost_b.log, vhost_a_new.log
    assert!(new_reg.location_sinks(2, 0).is_empty());

    telemetry.log_access_for_scope(
        Some(0),
        None,
        AccessLogRecord {
            uri: "/srv0-after-sighup".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.log_access_for_scope(
        Some(1),
        Some(0),
        AccessLogRecord {
            uri: "/srv1-after-sighup".to_owned(),
            ..AccessLogRecord::default()
        },
    );
    telemetry.log_access_for_scope(
        Some(2),
        Some(0),
        AccessLogRecord {
            uri: "/srv2-after-sighup-off".to_owned(),
            ..AccessLogRecord::default()
        },
    );

    telemetry.shutdown_logs().await?;

    let http_contents = tokio::fs::read_to_string(&http_log).await?;
    assert!(http_contents.contains("/srv0-inherited"));
    assert!(http_contents.contains("/srv1-shared-http"));
    assert!(!http_contents.contains("/srv1-api-before-rotate"));
    assert!(!http_contents.contains("/srv1-healthz-must-not-log"));
    assert!(!http_contents.contains("/srv2-off-must-not-log"));
    assert!(!http_contents.contains("/srv0-after-sighup"));

    let vhost_b_old = tokio::fs::read_to_string(&vhost_b_rotated).await?;
    assert!(vhost_b_old.contains("/srv1-api-before-rotate"));
    assert!(!vhost_b_old.contains("/srv1-api-after-rotate"));

    let vhost_b_new = tokio::fs::read_to_string(&vhost_b_log).await?;
    assert!(vhost_b_new.contains("/srv1-api-after-rotate"));
    assert!(vhost_b_new.contains("/srv1-after-sighup"));
    assert!(!vhost_b_new.contains("/srv1-healthz-must-not-log"));

    let special_contents = tokio::fs::read_to_string(&special_log).await?;
    assert!(special_contents.contains("/srv2-special-only"));
    assert!(!special_contents.contains("/srv2-after-sighup-off"));

    let vhost_a_new_contents = tokio::fs::read_to_string(&vhost_a_new_log).await?;
    assert!(vhost_a_new_contents.contains("/srv0-after-sighup"));

    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    Ok(())
}

#[tokio::test]
async fn syslog_parser_and_async_udp_and_unix_datagram_transports() -> TestResult {
    // 1. Parser coverage
    let udp_parsed = SyslogTargetConfig::parse(
        "syslog:server=127.0.0.1:5140,facility=local7,tag=nginora_edge,severity=info",
    )?;
    assert_eq!(
        udp_parsed.server,
        SyslogServer::Udp {
            host: "127.0.0.1".to_owned(),
            port: 5140
        }
    );
    assert_eq!(udp_parsed.facility, SyslogFacility::Local7);
    assert_eq!(udp_parsed.severity, SyslogSeverity::Info);
    assert_eq!(udp_parsed.tag, "nginora_edge");
    assert!(!udp_parsed.nohostname);
    assert_eq!(udp_parsed.priority_code(None), 190); // 23*8 + 6

    let unix_parsed = SyslogTargetConfig::parse(
        "syslog:server=unix:/var/run/syslog.sock,facility=local0,tag=nginora,severity=notice,nohostname",
    )?;
    assert!(matches!(unix_parsed.server, SyslogServer::Unix(_)));
    assert_eq!(unix_parsed.facility, SyslogFacility::Local0);
    assert_eq!(unix_parsed.severity, SyslogSeverity::Notice);
    assert!(unix_parsed.nohostname);
    assert_eq!(unix_parsed.priority_code(None), 133); // 16*8 + 5

    // Invalid specs rejected cleanly
    assert!(SyslogTargetConfig::parse("syslog:").is_err());
    assert!(SyslogTargetConfig::parse("syslog:facility=local7").is_err());
    assert!(SyslogTargetConfig::parse("syslog:server=127.0.0.1:0").is_err());
    assert!(SyslogTargetConfig::parse("syslog:server=127.0.0.1,tag=bad tag").is_err());
    assert!(SyslogTargetConfig::parse("syslog:server=127.0.0.1,unknown=1").is_err());

    let tmp_dir = std::path::PathBuf::from(format!("/tmp/ngn-sys-{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    tokio::fs::create_dir_all(&tmp_dir).await?;

    // 2. Real UDP syslog receiver
    let udp_rx = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_rx.local_addr()?;
    let udp_target =
        format!("syslog:server={udp_addr},facility=local7,tag=nginora_udp,severity=info");

    // 3. Real UnixDatagram syslog receiver
    let unix_sock_path = tmp_dir.join("syslog.sock");
    let unix_rx = UnixDatagram::bind(&unix_sock_path)?;
    let unix_target = format!(
        "syslog:server=unix:{},facility=local0,tag=nginora_unix,severity=warn,nohostname",
        unix_sock_path.display()
    );

    let mut cfg = NginoraConfig::default();
    cfg.http.access_logs.push(AccessLogConfig {
        target: udp_target.clone(),
        format: "combined".to_owned(),
        buffer: None,
        flush: Some(DurationSpec::from_millis(20)),
        off: false,
    });
    cfg.http.access_logs.push(AccessLogConfig {
        target: unix_target.clone(),
        format: "json".to_owned(),
        buffer: None,
        flush: Some(DurationSpec::from_millis(20)),
        off: false,
    });

    let telemetry = TelemetryHandle::from_config_with_prefix(&cfg, Some(&tmp_dir)).await?;
    let fixed_ts = UNIX_EPOCH + Duration::from_secs(1_797_133_801);
    telemetry.log_access(AccessLogRecord {
        timestamp: fixed_ts,
        uri: "/syslog-probe".to_owned(),
        status: 201,
        ..AccessLogRecord::default()
    });
    telemetry.flush_logs().await?;

    let mut udp_buf = [0_u8; 4096];
    let (udp_len, _) =
        tokio::time::timeout(Duration::from_secs(2), udp_rx.recv_from(&mut udp_buf)).await??;
    let udp_msg = std::str::from_utf8(udp_buf.get(..udp_len).unwrap_or(&[]))?;
    assert!(udp_msg.starts_with("<190>"), "unexpected PRI in {udp_msg}");
    assert!(
        udp_msg.contains("nginora_udp: "),
        "missing tag in {udp_msg}"
    );
    assert!(udp_msg.contains("/syslog-probe"));

    let mut unix_buf = [0_u8; 4096];
    let (unix_len, _) =
        tokio::time::timeout(Duration::from_secs(2), unix_rx.recv_from(&mut unix_buf)).await??;
    let unix_msg = std::str::from_utf8(unix_buf.get(..unix_len).unwrap_or(&[]))?;
    // local0 (16) * 8 + warn (4) = 132
    assert!(
        unix_msg.starts_with("<132>"),
        "unexpected PRI in {unix_msg}"
    );
    assert!(
        unix_msg
            .get(20..)
            .is_some_and(|rest| rest.starts_with(" nginora_unix: ")),
        "expected nohostname RFC 3164 header in {unix_msg}"
    );
    assert!(unix_msg.contains("\"/syslog-probe\""));

    // Verify NO file literally named `"syslog:..."` was ever created on disk!
    assert!(!tokio::fs::try_exists(tmp_dir.join(&udp_target)).await?);
    assert!(!tokio::fs::try_exists(tmp_dir.join(&unix_target)).await?);
    assert!(!tokio::fs::try_exists(&udp_target).await?);
    assert!(!tokio::fs::try_exists(&unix_target).await?);

    telemetry.shutdown_logs().await?;
    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    Ok(())
}

#[test]
fn error_log_file_rotation_dynamic_level_reload_and_syslog() -> TestResult {
    let tmp_dir = std::env::temp_dir().join(format!("nginora-errlog-{}", RequestId::generate()));
    std::fs::create_dir_all(&tmp_dir)?;
    let err_path = tmp_dir.join("error.log");
    let rotated_path = tmp_dir.join("error.log.1");

    // 1. File-backed error_log with `warn` filter -> reload to `debug` -> rotate -> reopen()
    let cfg = ErrorLogConfig {
        target: "error.log".to_owned(),
        level: "warn".to_owned(),
    };
    let (subscriber, handle) = ErrorLogHandle::build_subscriber(&cfg, Some(&tmp_dir), false)?;

    tracing::subscriber::with_default(subscriber, || -> Result<(), Box<dyn std::error::Error>> {
        tracing::warn!("before-rotate-warn");
        tracing::debug!("filtered-out-debug");

        // Dynamically reload level filter to debug
        handle.set_level("debug")?;
        tracing::debug!("after-reload-debug");

        // Simulate logrotate renaming error.log -> error.log.1 while daemon off
        std::fs::rename(&err_path, &rotated_path)?;
        handle.reopen()?;

        tracing::error!("after-reopen-error");
        Ok(())
    })?;

    let mode = std::fs::metadata(&err_path)?.permissions().mode() & 0o777;
    assert_eq!(
        mode & 0o137,
        0,
        "error_log permissions {mode:#o} must be <= 0640"
    );

    let old_log = std::fs::read_to_string(&rotated_path)?;
    assert!(old_log.contains("before-rotate-warn"));
    assert!(!old_log.contains("filtered-out-debug"));
    assert!(old_log.contains("after-reload-debug"));
    assert!(!old_log.contains("after-reopen-error"));

    let new_log = std::fs::read_to_string(&err_path)?;
    assert!(new_log.contains("after-reopen-error"));
    assert!(!new_log.contains("before-rotate-warn"));

    // 2. Syslog-backed error_log (UDP) mapping tracing::Level -> RFC 3164 severity
    let udp_rx = std::net::UdpSocket::bind("127.0.0.1:0")?;
    udp_rx.set_read_timeout(Some(Duration::from_secs(2)))?;
    let udp_addr = udp_rx.local_addr()?;
    let syslog_target = format!("syslog:server={udp_addr},facility=daemon,tag=nginora_err");
    let syslog_cfg = ErrorLogConfig {
        target: syslog_target.clone(),
        level: "warn".to_owned(),
    };
    let (syslog_sub, _syslog_handle) =
        ErrorLogHandle::build_subscriber(&syslog_cfg, Some(&tmp_dir), false)?;

    tracing::subscriber::with_default(syslog_sub, || {
        tracing::error!("upstream connect timeout");
        tracing::warn!("upstream slow response");
    });

    let mut buf = [0_u8; 4096];
    let (n1, _) = udp_rx.recv_from(&mut buf)?;
    let msg1 = std::str::from_utf8(buf.get(..n1).unwrap_or(&[]))?;
    // daemon (3) * 8 + error (3) = 27
    assert!(msg1.starts_with("<27>"), "expected <27> in {msg1}");
    assert!(msg1.contains("nginora_err: "));
    assert!(msg1.contains("upstream connect timeout"));

    let (n2, _) = udp_rx.recv_from(&mut buf)?;
    let msg2 = std::str::from_utf8(buf.get(..n2).unwrap_or(&[]))?;
    // daemon (3) * 8 + warn (4) = 28
    assert!(msg2.starts_with("<28>"), "expected <28> in {msg2}");
    assert!(msg2.contains("upstream slow response"));

    assert!(!tmp_dir.join(&syslog_target).exists());
    assert!(!std::path::Path::new(&syslog_target).exists());

    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}

struct CapturedCall {
    kind: &'static str,
    url: String,
    payload: Vec<u8>,
}

struct MockDualProtocolTransport {
    calls: Mutex<Vec<CapturedCall>>,
}

impl MockDualProtocolTransport {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl OtlpTransport for MockDualProtocolTransport {
    fn export_json<'a>(&'a self, endpoint_url: &'a str, json_body: String) -> BoxExportFuture<'a> {
        Box::pin(async move {
            if let Ok(mut guard) = self.calls.lock() {
                guard.push(CapturedCall {
                    kind: "http_json",
                    url: endpoint_url.to_owned(),
                    payload: json_body.into_bytes(),
                });
            }
            Ok(())
        })
    }

    fn export_grpc<'a>(
        &'a self,
        endpoint_url: &'a str,
        grpc_frame: Vec<u8>,
    ) -> BoxExportFuture<'a> {
        Box::pin(async move {
            if let Ok(mut guard) = self.calls.lock() {
                guard.push(CapturedCall {
                    kind: "grpc_protobuf",
                    url: endpoint_url.to_owned(),
                    payload: grpc_frame,
                });
            }
            Ok(())
        })
    }
}

fn read_pb_varint(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut result = 0_u64;
    let mut shift = 0_u32;
    loop {
        let byte = *data
            .get(*pos)
            .ok_or_else(|| "unexpected EOF in varint".to_owned())?;
        *pos += 1;
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint overflow".to_owned());
        }
    }
}

type PbField<'a> = (u32, u8, &'a [u8], u64);

fn read_pb_fields<'a>(mut buf: &'a [u8]) -> Result<Vec<PbField<'a>>, String> {
    let mut out: Vec<PbField<'a>> = Vec::new();
    let mut pos = 0_usize;
    while pos < buf.len() {
        let tag = read_pb_varint(buf, &mut pos)?;
        let field_num = u32::try_from(tag >> 3).map_err(|_| "field number overflow".to_owned())?;
        let wire_type = (tag & 0x07) as u8;
        match wire_type {
            0 => {
                let v = read_pb_varint(buf, &mut pos)?;
                out.push((field_num, wire_type, &[], v));
            }
            1 => {
                let end = pos + 8;
                let slice = buf
                    .get(pos..end)
                    .ok_or_else(|| "unexpected EOF in fixed64".to_owned())?;
                let mut arr = [0_u8; 8];
                arr.copy_from_slice(slice);
                pos = end;
                out.push((field_num, wire_type, slice, u64::from_le_bytes(arr)));
            }
            2 => {
                let len_u64 = read_pb_varint(buf, &mut pos)?;
                let len = usize::try_from(len_u64).map_err(|_| "len overflow".to_owned())?;
                let end = pos + len;
                let slice = buf
                    .get(pos..end)
                    .ok_or_else(|| "unexpected EOF in bytes field".to_owned())?;
                pos = end;
                out.push((field_num, wire_type, slice, len_u64));
            }
            other => return Err(format!("unexpected wire type {other}")),
        }
    }
    let _ = &mut buf;
    Ok(out)
}

#[tokio::test]
async fn otlp_grpc_endpoint_resolution_varint_protobuf_framing_and_dispatch() -> TestResult {
    // 1. Endpoint protocol routing (`:4317` / `grpc://` / `otlp_grpc` vs `:4318` / `/v1/traces`)
    let ep_4317 = resolve_otlp_endpoint("http://127.0.0.1:4317").ok_or("4317 must resolve")?;
    assert_eq!(ep_4317.protocol, OtlpProtocol::GrpcProtobuf);
    assert_eq!(
        ep_4317.url,
        format!("http://127.0.0.1:4317{OTLP_GRPC_EXPORT_PATH}")
    );

    let ep_grpc = resolve_otlp_endpoint("grpc://otel-collector").ok_or("grpc:// must resolve")?;
    assert_eq!(ep_grpc.protocol, OtlpProtocol::GrpcProtobuf);
    assert_eq!(
        ep_grpc.url,
        format!("http://otel-collector:4317{OTLP_GRPC_EXPORT_PATH}")
    );

    let ep_otlp_grpc =
        resolve_otlp_endpoint("otlp_grpc://127.0.0.1:14317").ok_or("otlp_grpc:// must resolve")?;
    assert_eq!(ep_otlp_grpc.protocol, OtlpProtocol::GrpcProtobuf);
    assert_eq!(
        ep_otlp_grpc.url,
        format!("http://127.0.0.1:14317{OTLP_GRPC_EXPORT_PATH}")
    );

    let ep_4318 = resolve_otlp_endpoint("http://127.0.0.1:4318").ok_or("4318 must resolve")?;
    assert_eq!(ep_4318.protocol, OtlpProtocol::HttpJson);
    assert_eq!(ep_4318.url, "http://127.0.0.1:4318/v1/traces");

    // 2. Protobuf base-128 varint encoding
    let mut varint_buf = Vec::new();
    encode_protobuf_varint(0, &mut varint_buf);
    assert_eq!(varint_buf, [0x00]);
    varint_buf.clear();
    encode_protobuf_varint(127, &mut varint_buf);
    assert_eq!(varint_buf, [0x7F]);
    varint_buf.clear();
    encode_protobuf_varint(300, &mut varint_buf);
    assert_eq!(varint_buf, [0xAC, 0x02]);
    varint_buf.clear();
    encode_protobuf_varint(u64::MAX, &mut varint_buf);
    assert_eq!(varint_buf.len(), 10);

    // 3. Encode span -> 5-byte gRPC frame -> decode and verify every Protobuf field!
    let grpc_cfg = TracingConfig {
        otlp_endpoint: "http://127.0.0.1:4317".to_owned(),
        service_name: "nginora-grpc-test".to_owned(),
        sample_ratio: 1.0,
    };
    let (tracer, mut receiver) = OtelTracer::pipeline(Some(&grpc_cfg), 16);

    let trace_id = TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736")?;
    let parent_span_id = SpanId::from_hex("00f067aa0ba902b7")?;
    let mut span = tracer
        .span_builder("http.ingress", SpanKind::Server)
        .with_incoming_headers(
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            None,
        )
        .with_sampled(true)
        .with_attribute("http.method", "POST")
        .with_attribute("http.status", 502_i64)
        .with_attribute("error.offset", -42_i64)
        .with_attribute("tls.handshake_ms", 1.25_f64)
        .with_attribute("waf.blocked", true)
        .start();
    span.set_status(SpanStatus::Error {
        message: "HTTP 502".to_owned(),
    });
    let span_id = span.span_id();
    let finished = span.finish(&tracer).ok_or("expected finished span")?;

    let frame = tracer.encode_otlp_grpc_frame(std::slice::from_ref(&finished))?;
    assert!(frame.len() > 5);
    assert_eq!(frame.first().copied(), Some(0x00));
    let len_bytes: [u8; 4] = frame
        .get(1..5)
        .ok_or("missing gRPC frame header")?
        .try_into()?;
    let pb_len = u32::from_be_bytes(len_bytes) as usize;
    let pb_payload = frame.get(5..).ok_or("missing protobuf payload")?;
    assert_eq!(pb_len, pb_payload.len());

    // Standalone `wrap_grpc_frame` parity
    assert_eq!(wrap_grpc_frame(pb_payload)?, frame);

    // Decode ExportTraceServiceRequest -> ResourceSpans -> ScopeSpans -> Span
    let req_fields = read_pb_fields(pb_payload)?;
    assert_eq!(req_fields.len(), 1);
    let (f_rs, wt_rs, rs_bytes, _) = req_fields
        .first()
        .copied()
        .ok_or("missing resource_spans")?;
    assert_eq!((f_rs, wt_rs), (1, 2));

    let rs_fields = read_pb_fields(rs_bytes)?;
    let (_, _, res_bytes, _) = rs_fields
        .iter()
        .find(|(f, _, _, _)| *f == 1)
        .copied()
        .ok_or("missing resource")?;
    let (_, _, ss_bytes, _) = rs_fields
        .iter()
        .find(|(f, _, _, _)| *f == 2)
        .copied()
        .ok_or("missing scope_spans")?;

    // Check service.name inside Resource
    let res_attrs = read_pb_fields(res_bytes)?;
    assert!(res_attrs.iter().any(|(f, wt, kv_b, _)| {
        *f == 1
            && *wt == 2
            && read_pb_fields(kv_b).is_ok_and(|kvs| {
                kvs.iter()
                    .any(|(kf, _, kb, _)| *kf == 1 && *kb == b"service.name")
                    && kvs.iter().any(|(vf, _, vb, _)| {
                        *vf == 2
                            && read_pb_fields(vb).is_ok_and(|av| {
                                av.iter()
                                    .any(|(af, _, ab, _)| *af == 1 && *ab == b"nginora-grpc-test")
                            })
                    })
            })
    }));

    // Check Span fields inside ScopeSpans
    let ss_fields = read_pb_fields(ss_bytes)?;
    let (_, _, span_bytes, _) = ss_fields
        .iter()
        .find(|(f, _, _, _)| *f == 2)
        .copied()
        .ok_or("missing span")?;
    let span_fields = read_pb_fields(span_bytes)?;

    assert!(
        span_fields
            .iter()
            .any(|(f, wt, b, _)| *f == 1 && *wt == 2 && *b == trace_id.as_bytes())
    );
    assert!(
        span_fields
            .iter()
            .any(|(f, wt, b, _)| *f == 2 && *wt == 2 && *b == span_id.as_bytes())
    );
    assert!(
        span_fields
            .iter()
            .any(|(f, wt, b, _)| *f == 4 && *wt == 2 && *b == parent_span_id.as_bytes())
    );
    assert!(
        span_fields
            .iter()
            .any(|(f, wt, b, _)| *f == 5 && *wt == 2 && *b == b"http.ingress")
    );
    assert!(
        span_fields
            .iter()
            .any(|(f, wt, _, v)| *f == 6 && *wt == 0 && *v == 2)
    ); // SERVER
    assert!(
        span_fields
            .iter()
            .any(|(f, wt, _, v)| *f == 7 && *wt == 1 && *v == finished.start_unix_nano)
    );
    assert!(
        span_fields
            .iter()
            .any(|(f, wt, _, v)| *f == 8 && *wt == 1 && *v == finished.end_unix_nano)
    );

    let attr_count = span_fields
        .iter()
        .filter(|(f, wt, _, _)| *f == 9 && *wt == 2)
        .count();
    assert_eq!(attr_count, 5);

    let (_, _, status_bytes, _) = span_fields
        .iter()
        .find(|(f, wt, _, _)| *f == 15 && *wt == 2)
        .copied()
        .ok_or("missing status")?;
    let status_fields = read_pb_fields(status_bytes)?;
    assert!(
        status_fields
            .iter()
            .any(|(f, wt, b, _)| *f == 2 && *wt == 2 && *b == b"HTTP 502")
    );
    assert!(
        status_fields
            .iter()
            .any(|(f, wt, _, v)| *f == 3 && *wt == 0 && *v == 2)
    );

    // Drain unused receiver from direct encode test
    let _ = receiver.drain_batch(10);

    // 4. Exporter pipeline dispatch: :4317 uses export_grpc, :4318 uses export_json
    let (grpc_tracer, grpc_rx) = OtelTracer::pipeline(Some(&grpc_cfg), 16);
    let mock_transport = Arc::new(MockDualProtocolTransport::new());
    let (shut_tx, shut_rx) = watch::channel(false);
    let join = grpc_tracer
        .spawn_otlp_exporter_with_transport(
            grpc_rx,
            OtlpExporterOptions {
                batch_size: 1,
                flush_interval: Duration::from_millis(20),
                export_timeout: Duration::from_millis(200),
            },
            mock_transport.clone(),
            shut_rx,
        )
        .ok_or("expected exporter task")?;

    let s = grpc_tracer.start_ingress_span("http.ingress", None, None);
    let _ = s.finish(&grpc_tracer);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = shut_tx.send(true);
    join.await?;

    {
        let calls = mock_transport.calls.lock().map_err(|_| "lock poisoned")?;
        assert_eq!(calls.len(), 1);
        let first = calls.first().ok_or("missing call")?;
        assert_eq!(first.kind, "grpc_protobuf");
        assert_eq!(
            first.url,
            format!("http://127.0.0.1:4317{OTLP_GRPC_EXPORT_PATH}")
        );
        assert_eq!(first.payload.first().copied(), Some(0x00));
    }

    // 4b. :4318 keeps OTLP/HTTP JSON (`export_json`)
    let http_cfg = TracingConfig {
        otlp_endpoint: "http://127.0.0.1:4318".to_owned(),
        service_name: "nginora-http-test".to_owned(),
        sample_ratio: 1.0,
    };
    let (http_tracer, http_rx) = OtelTracer::pipeline(Some(&http_cfg), 16);
    let http_mock = Arc::new(MockDualProtocolTransport::new());
    let (h_shut_tx, h_shut_rx) = watch::channel(false);
    let h_join = http_tracer
        .spawn_otlp_exporter_with_transport(
            http_rx,
            OtlpExporterOptions {
                batch_size: 1,
                flush_interval: Duration::from_millis(20),
                export_timeout: Duration::from_millis(200),
            },
            http_mock.clone(),
            h_shut_rx,
        )
        .ok_or("expected http exporter task")?;
    let hs = http_tracer.start_ingress_span("http.ingress", None, None);
    let _ = hs.finish(&http_tracer);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = h_shut_tx.send(true);
    h_join.await?;
    {
        let calls = http_mock.calls.lock().map_err(|_| "lock poisoned")?;
        assert_eq!(calls.len(), 1);
        let first = calls.first().ok_or("missing call")?;
        assert_eq!(first.kind, "http_json");
        assert_eq!(first.url, "http://127.0.0.1:4318/v1/traces");
    }

    // 5. Real ReqwestOtlpTransport over loopback TCP sends HTTP/2 prior-knowledge preface (`h2c`)
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut preface = [0_u8; 24];
            let _ = sock.read_exact(&mut preface).await;
            return Ok::<[u8; 24], std::io::Error>(preface);
        }
        Ok([0_u8; 24])
    });

    let transport = ReqwestOtlpTransport::new(Duration::from_millis(300))?;
    let url = format!("http://{addr}{OTLP_GRPC_EXPORT_PATH}");
    let _ = transport.export_grpc(&url, frame).await;
    let received_preface = srv.await??;
    assert_eq!(&received_preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

    let _ = BTreeMap::<String, String>::new();
    Ok(())
}
