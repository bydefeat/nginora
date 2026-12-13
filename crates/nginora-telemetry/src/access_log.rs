//! Structured JSON (`docs/OPERATIONS_AND_DEPLOYMENT.md` §3.3) and classic Nginx `log_format`
//! access log precompiler, formatter, and non-blocking async buffered writer pipeline.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nginora_config::AccessLogConfig;
use serde::Serialize;
use time::{Month, OffsetDateTime};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::error::TelemetryError;
use crate::metrics::MetricsRegistry;
use crate::request_id::RequestId;
use crate::trace::TraceId;

/// Default bounded MPSC queue capacity for Data Plane → Access Log Writer (`docs/ARCHITECTURE.md` §7).
pub const DEFAULT_ACCESS_LOG_CHANNEL_CAPACITY: usize = 16_384;

/// Default write buffer size before flushing to disk (`64 KiB`, `SPECS.md` FR-087).
pub const DEFAULT_ACCESS_LOG_BUFFER_BYTES: usize = 64 * 1024;

/// Default periodic flush interval (`5s`, `SPECS.md` FR-087).
pub const DEFAULT_ACCESS_LOG_FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Default maximum total in-flight heap bytes buffered inside [`AccessLogPipeline`]'s MPSC queue
/// (`16 MiB`, `NGN-SEC-061`).
pub const DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;

/// Canonical Nginx `combined` `log_format` template.
pub const NGINX_COMBINED_FORMAT: &str = "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";

/// Stock Linux distribution `main` `log_format` template (`/etc/nginx/nginx.conf`).
pub const NGINX_MAIN_FORMAT: &str = "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" \"$http_x_forwarded_for\"";

const UPPER_HEX: [u8; 16] = *b"0123456789ABCDEF";

/// Per-request telemetry record captured at the `ProxyHttp::logging` hook.
#[derive(Debug, Clone)]
pub struct AccessLogRecord {
    /// Completion wall-clock timestamp.
    pub timestamp: SystemTime,
    /// Unique `$request_id` (UUIDv7 or 128-bit hex / preserved header).
    pub request_id: RequestId,
    /// Optional 128-bit W3C `trace_id` (`32` lowercase hex chars).
    pub trace_id: Option<TraceId>,
    /// Pinned configuration snapshot epoch (`nginora_config_snapshot_epoch`).
    pub epoch: u64,
    /// Resolved client IP (`$remote_addr` after trusted `real_ip` evaluation).
    pub client_ip: String,
    /// Optional client TCP source port (`$remote_port`).
    pub remote_port: Option<u16>,
    /// Optional HTTP Basic Auth username (`$remote_user`).
    pub remote_user: Option<String>,
    /// Normalized `Host` / `:authority` (`$host`).
    pub host: String,
    /// Matched `server_name` (`$server_name`).
    pub server_name: String,
    /// Listener port (`$server_port`).
    pub server_port: u16,
    /// Request scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// HTTP method (`"GET"`, `"POST"`, etc.).
    pub method: String,
    /// Raw request URI (`$request_uri`, e.g. `"/v1/orders?limit=10"`).
    pub uri: String,
    /// Normalized path without query string (`$uri`, defaults to `uri` if unset).
    pub normalized_uri: Option<String>,
    /// HTTP protocol version string (`"HTTP/1.1"`, `"HTTP/2.0"`).
    pub proto: String,
    /// Final downstream HTTP response status code (`$status`).
    pub status: u16,
    /// Total response bytes sent including headers (`$bytes_sent`).
    pub bytes_sent: u64,
    /// Response body payload bytes sent (`$body_bytes_sent`).
    pub body_bytes_sent: u64,
    /// Total incoming request bytes received (`$request_length`).
    pub request_length: u64,
    /// End-to-end request processing duration (`$request_time`).
    pub request_time: Duration,
    /// Logical upstream cluster name (`"api_cluster"`).
    pub upstream: Option<String>,
    /// Selected upstream backend socket address (`$upstream_addr`, e.g. `"10.0.1.12:8080"`).
    pub upstream_addr: Option<String>,
    /// Upstream HTTP response status code (`$upstream_status`).
    pub upstream_status: Option<u16>,
    /// Upstream backend response time (`$upstream_response_time`).
    pub upstream_time: Option<Duration>,
    /// HTTP cache outcome (`"HIT"`, `"MISS"`, `"STALE"`, `"BYPASS"`, `"EXPIRED"`, `"REVALIDATED"`).
    pub cache_status: Option<String>,
    /// WAF decision (`"allow"`, `"block"`, `"detect"`, `"challenge"`).
    pub waf_action: String,
    /// WAF cumulative anomaly score.
    pub waf_score: u32,
    /// Negotiated TLS protocol version (`$ssl_protocol`, e.g. `"TLSv1.3"`).
    pub tls_proto: Option<String>,
    /// Negotiated TLS cipher suite (`$ssl_cipher`).
    pub ssl_cipher: Option<String>,
    /// JA3 TLS client fingerprint, MD5 hex (`$ssl_ja3`).
    pub ssl_ja3: Option<String>,
    /// Raw JA3 TLS client fingerprint string (`$ssl_ja3_string`), populated when logged.
    pub ssl_ja3_string: Option<String>,
    /// JA4 TLS client fingerprint (`$ssl_ja4`).
    pub ssl_ja4: Option<String>,
    /// Raw JA4 TLS client fingerprint string (`$ssl_ja4_r`), populated when logged.
    pub ssl_ja4_r: Option<String>,
    /// Incoming `Referer` header (`$http_referer`).
    pub referer: Option<String>,
    /// Incoming `User-Agent` header (`$http_user_agent`).
    pub user_agent: Option<String>,
    /// Incoming `X-Forwarded-For` header (`$http_x_forwarded_for`).
    pub x_forwarded_for: Option<String>,
    /// Optional lazily-allocated custom variables referenced by user-defined `log_format` templates
    /// (`None` on the standard fast path for zero map allocation).
    pub extra_vars: Option<BTreeMap<String, String>>,
}

impl AccessLogRecord {
    /// Estimates the total in-memory footprint (struct + dynamic heap strings) of this record
    /// for bounded queue byte-budget enforcement (`NGN-SEC-061`).
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>()
            .saturating_add(self.client_ip.len())
            .saturating_add(self.host.len())
            .saturating_add(self.server_name.len())
            .saturating_add(self.scheme.len())
            .saturating_add(self.method.len())
            .saturating_add(self.uri.len())
            .saturating_add(self.proto.len())
            .saturating_add(self.waf_action.len())
            .saturating_add(self.remote_user.as_ref().map_or(0, String::len))
            .saturating_add(self.normalized_uri.as_ref().map_or(0, String::len))
            .saturating_add(self.upstream.as_ref().map_or(0, String::len))
            .saturating_add(self.upstream_addr.as_ref().map_or(0, String::len))
            .saturating_add(self.cache_status.as_ref().map_or(0, String::len))
            .saturating_add(self.tls_proto.as_ref().map_or(0, String::len))
            .saturating_add(self.ssl_cipher.as_ref().map_or(0, String::len))
            .saturating_add(self.ssl_ja3.as_ref().map_or(0, String::len))
            .saturating_add(self.ssl_ja3_string.as_ref().map_or(0, String::len))
            .saturating_add(self.ssl_ja4.as_ref().map_or(0, String::len))
            .saturating_add(self.ssl_ja4_r.as_ref().map_or(0, String::len))
            .saturating_add(self.referer.as_ref().map_or(0, String::len))
            .saturating_add(self.user_agent.as_ref().map_or(0, String::len))
            .saturating_add(self.x_forwarded_for.as_ref().map_or(0, String::len));
        if let Some(ref extra) = self.extra_vars {
            for (k, v) in extra {
                total = total.saturating_add(k.len()).saturating_add(v.len());
            }
        }
        total.max(64)
    }
}

impl Default for AccessLogRecord {
    fn default() -> Self {
        Self {
            timestamp: SystemTime::now(),
            request_id: RequestId::generate(),
            trace_id: None,
            epoch: 0,
            client_ip: "0.0.0.0".to_owned(),
            remote_port: None,
            remote_user: None,
            host: String::new(),
            server_name: String::new(),
            server_port: 80,
            scheme: "http".to_owned(),
            method: "GET".to_owned(),
            uri: "/".to_owned(),
            normalized_uri: None,
            proto: "HTTP/1.1".to_owned(),
            status: 200,
            bytes_sent: 0,
            body_bytes_sent: 0,
            request_length: 0,
            request_time: Duration::ZERO,
            upstream: None,
            upstream_addr: None,
            upstream_status: None,
            upstream_time: None,
            cache_status: None,
            waf_action: "allow".to_owned(),
            waf_score: 0,
            tls_proto: None,
            ssl_cipher: None,
            ssl_ja3: None,
            ssl_ja3_string: None,
            ssl_ja4: None,
            ssl_ja4_r: None,
            referer: None,
            user_agent: None,
            x_forwarded_for: None,
            extra_vars: None,
        }
    }
}

#[derive(Serialize)]
struct JsonAccessLogView<'a> {
    ts: String,
    request_id: &'a str,
    trace_id: Option<String>,
    epoch: u64,
    client_ip: &'a str,
    host: &'a str,
    method: &'a str,
    uri: &'a str,
    proto: &'a str,
    status: u16,
    bytes_sent: u64,
    request_time_ms: f64,
    upstream: Option<&'a str>,
    upstream_addr: Option<&'a str>,
    upstream_status: Option<u16>,
    upstream_time_ms: Option<f64>,
    cache_status: Option<&'a str>,
    waf_action: &'a str,
    waf_score: u32,
    tls_proto: Option<&'a str>,
    ja3: Option<&'a str>,
    ja4: Option<&'a str>,
}

#[inline]
fn duration_to_ms_2dp(dur: Duration) -> f64 {
    let ms = dur.as_secs_f64() * 1000.0;
    (ms * 100.0).round() / 100.0
}

#[inline]
fn duration_to_nginx_secs(dur: Duration) -> String {
    format!("{:.3}", dur.as_secs_f64())
}

#[inline]
fn to_offset_datetime(ts: SystemTime) -> OffsetDateTime {
    let dur = ts.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let nanos = i128::try_from(dur.as_nanos()).unwrap_or(0);
    OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Formats a [`SystemTime`] into UTC ISO-8601 millisecond precision (`"2026-12-13T03:50:01.124Z"`).
#[must_use]
pub fn format_iso8601_millis_utc(ts: SystemTime) -> String {
    let dt = to_offset_datetime(ts);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.millisecond(),
    )
}

/// Formats a [`SystemTime`] into Nginx `$time_local` UTC format (`"13/Dec/2026:03:50:01 +0000"`).
#[must_use]
pub fn format_nginx_time_local(ts: SystemTime) -> String {
    let dt = to_offset_datetime(ts);
    let month_abbr = match dt.month() {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    };
    format!(
        "{:02}/{}/{:04}:{:02}:{:02}:{:02} +0000",
        dt.day(),
        month_abbr,
        dt.year(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

/// Formats a [`SystemTime`] into Nginx `$time_iso8601` format (`"2026-12-13T03:50:01+00:00"`).
#[must_use]
pub fn format_nginx_time_iso8601(ts: SystemTime) -> String {
    let dt = to_offset_datetime(ts);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledLogVar {
    RemoteAddr,
    RemotePort,
    RemoteUser,
    TimeLocal,
    TimeIso8601,
    Request,
    RequestMethod,
    RequestUri,
    Uri,
    ServerProtocol,
    Scheme,
    Host,
    HttpHost,
    ServerName,
    ServerPort,
    Status,
    BodyBytesSent,
    BytesSent,
    RequestLength,
    RequestTime,
    RequestId,
    TraceId,
    HttpReferer,
    HttpUserAgent,
    HttpXForwardedFor,
    UpstreamName,
    UpstreamAddr,
    UpstreamStatus,
    UpstreamResponseTime,
    UpstreamCacheStatus,
    SslProtocol,
    SslCipher,
    SslJa3,
    SslJa3String,
    SslJa4,
    SslJa4R,
    WafAction,
    WafScore,
    SnapshotEpoch,
    Custom(String),
}

impl CompiledLogVar {
    fn from_name(name: &str) -> Self {
        match name {
            "remote_addr" => Self::RemoteAddr,
            "remote_port" => Self::RemotePort,
            "remote_user" => Self::RemoteUser,
            "time_local" => Self::TimeLocal,
            "time_iso8601" => Self::TimeIso8601,
            "request" => Self::Request,
            "request_method" => Self::RequestMethod,
            "request_uri" => Self::RequestUri,
            "uri" => Self::Uri,
            "server_protocol" => Self::ServerProtocol,
            "scheme" => Self::Scheme,
            "host" => Self::Host,
            "http_host" => Self::HttpHost,
            "server_name" => Self::ServerName,
            "server_port" => Self::ServerPort,
            "status" => Self::Status,
            "body_bytes_sent" => Self::BodyBytesSent,
            "bytes_sent" => Self::BytesSent,
            "request_length" => Self::RequestLength,
            "request_time" => Self::RequestTime,
            "request_id" => Self::RequestId,
            "trace_id" => Self::TraceId,
            "http_referer" => Self::HttpReferer,
            "http_user_agent" => Self::HttpUserAgent,
            "http_x_forwarded_for" => Self::HttpXForwardedFor,
            "upstream" => Self::UpstreamName,
            "upstream_addr" => Self::UpstreamAddr,
            "upstream_status" => Self::UpstreamStatus,
            "upstream_response_time" => Self::UpstreamResponseTime,
            "upstream_cache_status" => Self::UpstreamCacheStatus,
            "ssl_protocol" => Self::SslProtocol,
            "ssl_cipher" => Self::SslCipher,
            "ssl_ja3" => Self::SslJa3,
            "ssl_ja3_string" => Self::SslJa3String,
            "ssl_ja4" => Self::SslJa4,
            "ssl_ja4_r" => Self::SslJa4R,
            "nginora_waf_action" => Self::WafAction,
            "nginora_waf_score" => Self::WafScore,
            "nginora_epoch" => Self::SnapshotEpoch,
            other => Self::Custom(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledLogSegment {
    Literal(Vec<u8>),
    Var(CompiledLogVar),
}

/// Opaque precompiled Nginx `log_format` template representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNginxTemplate {
    segments: Vec<CompiledLogSegment>,
}

/// Precompiled access log formatter supporting native structured JSON (`format=json`) and
/// classic Nginx `log_format` templates (`combined`, `main`, and custom `$var` / `${var}` templates).
///
/// Format templates are compiled once at config load time — never re-parsed per request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AccessLogFormatter {
    /// Structured JSON schema defined in `docs/OPERATIONS_AND_DEPLOYMENT.md` §3.3.
    #[default]
    Json,
    /// Precompiled Nginx `log_format` template with `\xHH` control-character escaping.
    NginxTemplate(CompiledNginxTemplate),
}

impl AccessLogFormatter {
    /// Compiles an [`AccessLogFormatter`] by format name (`"json"`, `"combined"`, `"main"`, or a
    /// named entry from `http.log_formats`).
    ///
    /// An empty `format_name` defaults to `"combined"`, matching Nginx's `access_log <path>;` default.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownLogFormat`] if `format_name` is not built-in and does not
    /// exist in `custom_formats`.
    pub fn compile(
        format_name: &str,
        custom_formats: &BTreeMap<String, String>,
    ) -> Result<Self, TelemetryError> {
        let effective = if format_name.is_empty() {
            "combined"
        } else {
            format_name
        };

        if effective == "json" {
            return Ok(Self::Json);
        }

        if let Some(template) = custom_formats.get(effective) {
            return Ok(Self::compile_template(template));
        }

        match effective {
            "combined" => Ok(Self::compile_template(NGINX_COMBINED_FORMAT)),
            "main" => Ok(Self::compile_template(NGINX_MAIN_FORMAT)),
            unknown => Err(TelemetryError::UnknownLogFormat(unknown.to_owned())),
        }
    }

    /// Precompiles a raw Nginx `log_format` template string (`$var`, `${var}`, and `\$` escapes).
    #[must_use]
    pub fn compile_template(template: &str) -> Self {
        let bytes = template.as_bytes();
        let len = bytes.len();
        let mut idx = 0_usize;
        let mut literal_acc = Vec::new();
        let mut segments = Vec::new();

        while idx < len {
            let ch = bytes.get(idx).copied().unwrap_or(0);
            // Escaped `\$` -> literal `$`
            if ch == b'\\' && bytes.get(idx + 1).copied() == Some(b'$') {
                literal_acc.push(b'$');
                idx += 2;
                continue;
            }

            if ch == b'$' {
                // Braced `${var_name}`
                if bytes.get(idx + 1).copied() == Some(b'{') {
                    let start = idx + 2;
                    let mut end = start;
                    while let Some(&b) = bytes.get(end) {
                        if b == b'}' {
                            break;
                        }
                        end += 1;
                    }
                    if bytes.get(end).copied() == Some(b'}') && end > start {
                        if let Some(var_slice) = bytes.get(start..end) {
                            if var_slice.iter().all(|&b| is_var_ident_char(b)) {
                                if !literal_acc.is_empty() {
                                    segments.push(CompiledLogSegment::Literal(std::mem::take(
                                        &mut literal_acc,
                                    )));
                                }
                                let var_name = std::str::from_utf8(var_slice).unwrap_or("");
                                segments.push(CompiledLogSegment::Var(CompiledLogVar::from_name(
                                    var_name,
                                )));
                                idx = end + 1;
                                continue;
                            }
                        }
                    }
                }

                // Unbraced `$var_name`
                let start = idx + 1;
                let mut end = start;
                while let Some(&b) = bytes.get(end) {
                    if !is_var_ident_char(b) {
                        break;
                    }
                    end += 1;
                }
                if end > start {
                    if let Some(var_slice) = bytes.get(start..end) {
                        if !literal_acc.is_empty() {
                            segments.push(CompiledLogSegment::Literal(std::mem::take(
                                &mut literal_acc,
                            )));
                        }
                        let var_name = std::str::from_utf8(var_slice).unwrap_or("");
                        segments.push(CompiledLogSegment::Var(CompiledLogVar::from_name(var_name)));
                        idx = end;
                        continue;
                    }
                }
            }

            literal_acc.push(ch);
            idx += 1;
        }

        if !literal_acc.is_empty() {
            segments.push(CompiledLogSegment::Literal(literal_acc));
        }

        Self::NginxTemplate(CompiledNginxTemplate { segments })
    }

    /// Formats a single [`AccessLogRecord`] and appends a trailing newline (`\n`) into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::Json`] only if JSON serialization fails.
    pub fn format_into(
        &self,
        record: &AccessLogRecord,
        out: &mut Vec<u8>,
    ) -> Result<(), TelemetryError> {
        match self {
            Self::Json => {
                let view = JsonAccessLogView {
                    ts: format_iso8601_millis_utc(record.timestamp),
                    request_id: record.request_id.as_str(),
                    trace_id: record.trace_id.map(|t| t.to_hex_string()),
                    epoch: record.epoch,
                    client_ip: &record.client_ip,
                    host: &record.host,
                    method: &record.method,
                    uri: &record.uri,
                    proto: &record.proto,
                    status: record.status,
                    bytes_sent: record.bytes_sent,
                    request_time_ms: duration_to_ms_2dp(record.request_time),
                    upstream: record.upstream.as_deref(),
                    upstream_addr: record.upstream_addr.as_deref(),
                    upstream_status: record.upstream_status,
                    upstream_time_ms: record.upstream_time.map(duration_to_ms_2dp),
                    cache_status: record.cache_status.as_deref(),
                    waf_action: &record.waf_action,
                    waf_score: record.waf_score,
                    tls_proto: record.tls_proto.as_deref(),
                    ja3: record.ssl_ja3.as_deref(),
                    ja4: record.ssl_ja4.as_deref(),
                };
                serde_json::to_writer(&mut *out, &view)?;
                out.push(b'\n');
                Ok(())
            }
            Self::NginxTemplate(tpl) => {
                for seg in &tpl.segments {
                    match seg {
                        CompiledLogSegment::Literal(lit) => out.extend_from_slice(lit),
                        CompiledLogSegment::Var(var) => render_nginx_var(var, record, out),
                    }
                }
                out.push(b'\n');
                Ok(())
            }
        }
    }

    /// Formats a single [`AccessLogRecord`] as a newline-terminated UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if JSON formatting or UTF-8 conversion fails.
    pub fn format_line(&self, record: &AccessLogRecord) -> Result<String, TelemetryError> {
        let mut buf = Vec::with_capacity(256);
        self.format_into(record, &mut buf)?;
        Ok(String::from_utf8(buf)?)
    }

    /// Returns `true` when this formatter references `$ssl_ja3_string` or `$ssl_ja4_r`.
    #[must_use]
    pub fn uses_raw_tls_fingerprint(&self) -> bool {
        match self {
            Self::Json => false,
            Self::NginxTemplate(tpl) => tpl.segments.iter().any(|seg| {
                matches!(
                    seg,
                    CompiledLogSegment::Var(CompiledLogVar::SslJa3String | CompiledLogVar::SslJa4R)
                )
            }),
        }
    }
}

#[inline]
const fn is_var_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Escapes a string using Nginx `escape=default` (`\xHH`) rules, neutralizing ASCII C0/DEL
/// controls, Unicode C1 controls (`U+0080..=U+009F`, e.g. `U+009B` CSI), Unicode line/paragraph
/// separators (`U+2028`, `U+2029`), double quotes (`"`), and backslashes (`\`) (`NGN-SEC-061`).
#[must_use]
pub fn escape_nginx_log_str(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    write_nginx_escaped(&mut out, value);
    String::from_utf8(out).unwrap_or_default()
}

/// Appends `value` to `out` using Nginx's `escape=default` (`\xHH`) escaping for control
/// characters (`ch.is_control()` covering ASCII C0/DEL and Unicode C1 `U+0080..=U+009F`),
/// `U+2028`/`U+2029`, quotes (`"`), and backslashes (`\`) (`NGN-SEC-061`).
#[inline]
fn write_nginx_escaped(out: &mut Vec<u8>, value: &str) {
    let mut utf8_buf = [0_u8; 4];
    for ch in value.chars() {
        if ch == '"' || ch == '\\' || ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            let encoded = ch.encode_utf8(&mut utf8_buf);
            for &b in encoded.as_bytes() {
                let hi = UPPER_HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
                let lo = UPPER_HEX
                    .get(usize::from(b & 0x0F))
                    .copied()
                    .unwrap_or(b'0');
                out.extend_from_slice(&[b'\\', b'x', hi, lo]);
            }
        } else {
            let encoded = ch.encode_utf8(&mut utf8_buf);
            out.extend_from_slice(encoded.as_bytes());
        }
    }
}

#[inline]
fn write_opt_nginx_escaped(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) if !s.is_empty() => write_nginx_escaped(out, s),
        _ => out.push(b'-'),
    }
}

fn render_nginx_var(var: &CompiledLogVar, record: &AccessLogRecord, out: &mut Vec<u8>) {
    match var {
        CompiledLogVar::RemoteAddr => write_nginx_escaped(out, &record.client_ip),
        CompiledLogVar::RemotePort => match record.remote_port {
            Some(p) => out.extend_from_slice(p.to_string().as_bytes()),
            None => out.push(b'-'),
        },
        CompiledLogVar::RemoteUser => write_opt_nginx_escaped(out, record.remote_user.as_deref()),
        CompiledLogVar::TimeLocal => {
            out.extend_from_slice(format_nginx_time_local(record.timestamp).as_bytes());
        }
        CompiledLogVar::TimeIso8601 => {
            out.extend_from_slice(format_nginx_time_iso8601(record.timestamp).as_bytes());
        }
        CompiledLogVar::Request => {
            write_nginx_escaped(out, &record.method);
            out.push(b' ');
            write_nginx_escaped(out, &record.uri);
            out.push(b' ');
            write_nginx_escaped(out, &record.proto);
        }
        CompiledLogVar::RequestMethod => write_nginx_escaped(out, &record.method),
        CompiledLogVar::RequestUri => write_nginx_escaped(out, &record.uri),
        CompiledLogVar::Uri => {
            let path = record
                .normalized_uri
                .as_deref()
                .unwrap_or_else(|| record.uri.split('?').next().unwrap_or(&record.uri));
            write_nginx_escaped(out, path);
        }
        CompiledLogVar::ServerProtocol => write_nginx_escaped(out, &record.proto),
        CompiledLogVar::Scheme => write_nginx_escaped(out, &record.scheme),
        CompiledLogVar::Host | CompiledLogVar::HttpHost => {
            write_opt_nginx_escaped(out, Some(record.host.as_str()));
        }
        CompiledLogVar::ServerName => {
            write_opt_nginx_escaped(out, Some(record.server_name.as_str()));
        }
        CompiledLogVar::ServerPort => {
            out.extend_from_slice(record.server_port.to_string().as_bytes());
        }
        CompiledLogVar::Status => {
            out.extend_from_slice(record.status.to_string().as_bytes());
        }
        CompiledLogVar::BodyBytesSent => {
            out.extend_from_slice(record.body_bytes_sent.to_string().as_bytes());
        }
        CompiledLogVar::BytesSent => {
            out.extend_from_slice(record.bytes_sent.to_string().as_bytes());
        }
        CompiledLogVar::RequestLength => {
            out.extend_from_slice(record.request_length.to_string().as_bytes());
        }
        CompiledLogVar::RequestTime => {
            out.extend_from_slice(duration_to_nginx_secs(record.request_time).as_bytes());
        }
        CompiledLogVar::RequestId => out.extend_from_slice(record.request_id.as_bytes()),
        CompiledLogVar::TraceId => match record.trace_id {
            Some(tid) => out.extend_from_slice(&tid.to_hex_bytes()),
            None => out.push(b'-'),
        },
        CompiledLogVar::HttpReferer => write_opt_nginx_escaped(out, record.referer.as_deref()),
        CompiledLogVar::HttpUserAgent => write_opt_nginx_escaped(out, record.user_agent.as_deref()),
        CompiledLogVar::HttpXForwardedFor => {
            write_opt_nginx_escaped(out, record.x_forwarded_for.as_deref());
        }
        CompiledLogVar::UpstreamName => write_opt_nginx_escaped(out, record.upstream.as_deref()),
        CompiledLogVar::UpstreamAddr => {
            write_opt_nginx_escaped(out, record.upstream_addr.as_deref());
        }
        CompiledLogVar::UpstreamStatus => match record.upstream_status {
            Some(code) => out.extend_from_slice(code.to_string().as_bytes()),
            None => out.push(b'-'),
        },
        CompiledLogVar::UpstreamResponseTime => match record.upstream_time {
            Some(dur) => out.extend_from_slice(duration_to_nginx_secs(dur).as_bytes()),
            None => out.push(b'-'),
        },
        CompiledLogVar::UpstreamCacheStatus => {
            write_opt_nginx_escaped(out, record.cache_status.as_deref());
        }
        CompiledLogVar::SslProtocol => write_opt_nginx_escaped(out, record.tls_proto.as_deref()),
        CompiledLogVar::SslCipher => write_opt_nginx_escaped(out, record.ssl_cipher.as_deref()),
        CompiledLogVar::SslJa3 => write_opt_nginx_escaped(out, record.ssl_ja3.as_deref()),
        CompiledLogVar::SslJa3String => {
            write_opt_nginx_escaped(out, record.ssl_ja3_string.as_deref());
        }
        CompiledLogVar::SslJa4 => write_opt_nginx_escaped(out, record.ssl_ja4.as_deref()),
        CompiledLogVar::SslJa4R => write_opt_nginx_escaped(out, record.ssl_ja4_r.as_deref()),
        CompiledLogVar::WafAction => write_nginx_escaped(out, &record.waf_action),
        CompiledLogVar::WafScore => {
            out.extend_from_slice(record.waf_score.to_string().as_bytes());
        }
        CompiledLogVar::SnapshotEpoch => {
            out.extend_from_slice(record.epoch.to_string().as_bytes());
        }
        CompiledLogVar::Custom(name) => {
            let val = record
                .extra_vars
                .as_ref()
                .and_then(|map| map.get(name))
                .map(String::as_str);
            write_opt_nginx_escaped(out, val);
        }
    }
}

struct QueuedRecord {
    record: Box<AccessLogRecord>,
    reserved_bytes: usize,
    queued_bytes: Arc<AtomicUsize>,
}

impl Drop for QueuedRecord {
    fn drop(&mut self) {
        self.queued_bytes
            .fetch_sub(self.reserved_bytes, Ordering::Release);
    }
}

enum WriterCommand {
    Record(QueuedRecord),
    Flush(oneshot::Sender<Result<(), String>>),
    Reopen(oneshot::Sender<Result<(), String>>),
    Shutdown(oneshot::Sender<Result<(), String>>),
}

enum SinkBackend {
    File {
        path: PathBuf,
        file: tokio::fs::File,
    },
    Stdout(tokio::io::Stdout),
    Stderr(tokio::io::Stderr),
    Custom(Pin<Box<dyn AsyncWrite + Send>>),
}

impl SinkBackend {
    async fn write_all_and_flush(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        if bytes.is_empty() {
            return self.flush_only().await;
        }
        match self {
            Self::File { file, .. } => {
                file.write_all(bytes).await?;
                file.flush().await
            }
            Self::Stdout(stdout) => {
                stdout.write_all(bytes).await?;
                stdout.flush().await
            }
            Self::Stderr(stderr) => {
                stderr.write_all(bytes).await?;
                stderr.flush().await
            }
            Self::Custom(writer) => {
                writer.write_all(bytes).await?;
                writer.flush().await
            }
        }
    }

    async fn flush_only(&mut self) -> Result<(), std::io::Error> {
        match self {
            Self::File { file, .. } => file.flush().await,
            Self::Stdout(stdout) => stdout.flush().await,
            Self::Stderr(stderr) => stderr.flush().await,
            Self::Custom(writer) => writer.flush().await,
        }
    }

    async fn reopen(&mut self) -> Result<(), std::io::Error> {
        if let Self::File { path, file } = self {
            file.flush().await?;
            let new_file = open_append_file(path).await?;
            *file = new_file;
        }
        Ok(())
    }
}

async fn open_append_file(path: &Path) -> Result<tokio::fs::File, std::io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match tokio::fs::symlink_metadata(parent).await {
            Ok(parent_meta) => {
                if parent_meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "refusing to open access_log inside symlink directory",
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                tokio::fs::create_dir_all(parent).await?;
            }
            Err(err) => return Err(err),
        }
    }

    match tokio::fs::symlink_metadata(path).await {
        Ok(existing_meta) => {
            if existing_meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to open symlink access_log target",
                ));
            }
            if !existing_meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "access_log target must be a regular file",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        opts.mode(0o640);
        opts.custom_flags(nix::libc::O_NOFOLLOW);
    }
    let file = opts.open(path).await?;
    let opened_meta = file.metadata().await?;
    if !opened_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened access_log descriptor is not a regular file",
        ));
    }
    Ok(file)
}

/// Non-blocking Data Plane access log pipeline backed by a bounded MPSC channel and a single
/// dedicated async buffered writer task (`docs/ARCHITECTURE.md` §7).
///
/// - Data Plane worker threads call [`AccessLogPipeline::try_log`], which executes an $O(1)$
///   lock-free `try_send` and NEVER awaits or blocks on disk I/O.
/// - If disk backpressure fills the bounded channel, entries are dropped cleanly while incrementing
///   `nginora_access_log_dropped_total`.
/// - Supports `SIGUSR1` (`nginora -s reopen`) atomic file handle reopen via [`AccessLogPipeline::reopen`]
///   without losing a single buffered or queued log line.
#[derive(Clone)]
pub struct AccessLogPipeline {
    enabled: bool,
    formatter: Arc<AccessLogFormatter>,
    tx: Option<mpsc::Sender<WriterCommand>>,
    metrics: Arc<MetricsRegistry>,
    queued_bytes: Arc<AtomicUsize>,
    max_queued_bytes: usize,
}

impl std::fmt::Debug for AccessLogPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessLogPipeline")
            .field("enabled", &self.enabled)
            .field("formatter", &self.formatter)
            .field("queued_bytes", &self.queued_bytes())
            .field("max_queued_bytes", &self.max_queued_bytes)
            .finish()
    }
}

impl AccessLogPipeline {
    /// Constructs a disabled no-op [`AccessLogPipeline`] (`access_log off;`).
    #[must_use]
    pub fn disabled(metrics: Arc<MetricsRegistry>) -> Self {
        Self {
            enabled: false,
            formatter: Arc::new(AccessLogFormatter::Json),
            tx: None,
            metrics,
            queued_bytes: Arc::new(AtomicUsize::new(0)),
            max_queued_bytes: DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES,
        }
    }

    /// Opens an [`AccessLogPipeline`] from an [`AccessLogConfig`] and `http.log_formats` table
    /// using the default bounded queue capacity (`16,384`) and byte limit (`16 MiB`).
    ///
    /// Must be called from an active Tokio runtime context (spawns the dedicated async writer task).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if the referenced `log_format` does not exist or if opening the
    /// target log file fails (including rejecting symlinks via `O_NOFOLLOW`).
    pub async fn open(
        config: &AccessLogConfig,
        custom_formats: &BTreeMap<String, String>,
        metrics: Arc<MetricsRegistry>,
    ) -> Result<Self, TelemetryError> {
        Self::open_with_limits(
            config,
            custom_formats,
            metrics,
            DEFAULT_ACCESS_LOG_CHANNEL_CAPACITY,
            DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES,
        )
        .await
    }

    /// Opens an [`AccessLogPipeline`] with an explicit bounded MPSC queue capacity and the
    /// default [`DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES`] (`16 MiB`) byte ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if compiling the format or opening the target log file fails.
    pub async fn open_with_capacity(
        config: &AccessLogConfig,
        custom_formats: &BTreeMap<String, String>,
        metrics: Arc<MetricsRegistry>,
        channel_capacity: usize,
    ) -> Result<Self, TelemetryError> {
        Self::open_with_limits(
            config,
            custom_formats,
            metrics,
            channel_capacity,
            DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES,
        )
        .await
    }

    /// Opens an [`AccessLogPipeline`] with explicit entry-count and total-byte queue caps
    /// (`NGN-SEC-061`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if compiling the format or opening the target log file fails.
    pub async fn open_with_limits(
        config: &AccessLogConfig,
        custom_formats: &BTreeMap<String, String>,
        metrics: Arc<MetricsRegistry>,
        channel_capacity: usize,
        max_queued_bytes: usize,
    ) -> Result<Self, TelemetryError> {
        if config.off
            || config.target == "off"
            || config.target == "/dev/null"
            || config.target.is_empty()
        {
            return Ok(Self::disabled(metrics));
        }

        let formatter = AccessLogFormatter::compile(&config.format, custom_formats)?;
        let buffer_bytes = config
            .buffer
            .map_or(DEFAULT_ACCESS_LOG_BUFFER_BYTES, |b| b.as_usize());
        let flush_interval = config
            .flush
            .map_or(DEFAULT_ACCESS_LOG_FLUSH_INTERVAL, |d| d.as_duration())
            .max(Duration::from_millis(10));

        let sink = match config.target.as_str() {
            "stdout" | "/dev/stdout" => SinkBackend::Stdout(tokio::io::stdout()),
            "stderr" | "/dev/stderr" => SinkBackend::Stderr(tokio::io::stderr()),
            file_path => {
                let path = PathBuf::from(file_path);
                let file = open_append_file(&path).await?;
                SinkBackend::File { path, file }
            }
        };

        Ok(Self::spawn_writer_task(
            formatter,
            sink,
            metrics,
            channel_capacity,
            max_queued_bytes,
            buffer_bytes,
            flush_interval,
        ))
    }

    /// Creates an [`AccessLogPipeline`] writing to an arbitrary async sink (e.g., `tokio::io::DuplexStream`
    /// for deterministic backpressure and formatting tests).
    #[must_use]
    pub fn with_custom_writer<W>(
        formatter: AccessLogFormatter,
        writer: W,
        metrics: Arc<MetricsRegistry>,
        channel_capacity: usize,
        buffer_bytes: usize,
        flush_interval: Duration,
    ) -> Self
    where
        W: AsyncWrite + Send + 'static,
    {
        Self::with_custom_writer_and_limits(
            formatter,
            writer,
            metrics,
            channel_capacity,
            DEFAULT_ACCESS_LOG_MAX_QUEUED_BYTES,
            buffer_bytes,
            flush_interval,
        )
    }

    /// Creates an [`AccessLogPipeline`] writing to an arbitrary async sink with both entry-count
    /// and total-byte queue limits (`NGN-SEC-061`).
    #[must_use]
    pub fn with_custom_writer_and_limits<W>(
        formatter: AccessLogFormatter,
        writer: W,
        metrics: Arc<MetricsRegistry>,
        channel_capacity: usize,
        max_queued_bytes: usize,
        buffer_bytes: usize,
        flush_interval: Duration,
    ) -> Self
    where
        W: AsyncWrite + Send + 'static,
    {
        Self::spawn_writer_task(
            formatter,
            SinkBackend::Custom(Box::pin(writer)),
            metrics,
            channel_capacity,
            max_queued_bytes,
            buffer_bytes,
            flush_interval.max(Duration::from_millis(5)),
        )
    }

    fn spawn_writer_task(
        formatter: AccessLogFormatter,
        mut sink: SinkBackend,
        metrics: Arc<MetricsRegistry>,
        channel_capacity: usize,
        max_queued_bytes: usize,
        buffer_bytes: usize,
        flush_interval: Duration,
    ) -> Self {
        let cap = channel_capacity.max(1);
        let byte_cap = max_queued_bytes.max(64);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let (tx, mut rx) = mpsc::channel::<WriterCommand>(cap);
        let shared_formatter = Arc::new(formatter);
        let writer_formatter = Arc::clone(&shared_formatter);

        tokio::spawn(async move {
            let alloc_cap = buffer_bytes.max(1024);
            let mut write_buf = Vec::with_capacity(alloc_cap);
            let mut ticker = tokio::time::interval(flush_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    maybe_cmd = rx.recv() => {
                        match maybe_cmd {
                            Some(WriterCommand::Record(queued)) => {
                                let formatted_ok = writer_formatter
                                    .format_into(&queued.record, &mut write_buf)
                                    .is_ok();
                                drop(queued);
                                if formatted_ok && write_buf.len() >= buffer_bytes {
                                    if let Err(err) = sink.write_all_and_flush(&write_buf).await {
                                        tracing::warn!(error = %err, "access_log write error");
                                    }
                                    write_buf.clear();
                                }
                            }
                            Some(WriterCommand::Flush(ack)) => {
                                let res = sink
                                    .write_all_and_flush(&write_buf)
                                    .await
                                    .map_err(|e| e.to_string());
                                write_buf.clear();
                                let _ = ack.send(res);
                            }
                            Some(WriterCommand::Reopen(ack)) => {
                                // Flush buffered bytes to the old rotated file before reopening!
                                let flush_res = sink.write_all_and_flush(&write_buf).await;
                                write_buf.clear();
                                let res = match flush_res {
                                    Ok(()) => sink.reopen().await.map_err(|e| e.to_string()),
                                    Err(err) => Err(err.to_string()),
                                };
                                let _ = ack.send(res);
                            }
                            Some(WriterCommand::Shutdown(ack)) => {
                                // Drain any records already enqueued before Shutdown.
                                while let Ok(queued_cmd) = rx.try_recv() {
                                    if let WriterCommand::Record(queued) = queued_cmd {
                                        let _ = writer_formatter.format_into(&queued.record, &mut write_buf);
                                    }
                                }
                                let res = sink
                                    .write_all_and_flush(&write_buf)
                                    .await
                                    .map_err(|e| e.to_string());
                                write_buf.clear();
                                let _ = ack.send(res);
                                return;
                            }
                            None => {
                                let _ = sink.write_all_and_flush(&write_buf).await;
                                write_buf.clear();
                                return;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !write_buf.is_empty() {
                            if let Err(err) = sink.write_all_and_flush(&write_buf).await {
                                tracing::warn!(error = %err, "periodic access_log flush error");
                            }
                            write_buf.clear();
                        }
                    }
                }
            }
        });

        Self {
            enabled: true,
            formatter: shared_formatter,
            tx: Some(tx),
            metrics,
            queued_bytes,
            max_queued_bytes: byte_cap,
        }
    }

    /// Returns `true` if this pipeline actively emits access logs.
    #[inline]
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the currently reserved in-flight queue bytes waiting for the writer task.
    #[inline]
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Returns the configured maximum in-flight queue byte ceiling (`NGN-SEC-061`).
    #[inline]
    #[must_use]
    pub const fn max_queued_bytes(&self) -> usize {
        self.max_queued_bytes
    }

    /// Returns a reference to the precompiled [`AccessLogFormatter`].
    #[inline]
    #[must_use]
    pub fn formatter(&self) -> &AccessLogFormatter {
        &self.formatter
    }

    /// Returns `true` if this active pipeline logs raw `$ssl_ja3_string` or `$ssl_ja4_r` variables.
    #[inline]
    #[must_use]
    pub fn uses_raw_tls_fingerprint(&self) -> bool {
        self.enabled && self.formatter.uses_raw_tls_fingerprint()
    }

    /// Enqueues an [`AccessLogRecord`] non-blockingly from the Data Plane (`ProxyHttp::logging`).
    ///
    /// Enforces BOTH the bounded channel entry capacity AND [`AccessLogPipeline::max_queued_bytes`]
    /// (`NGN-SEC-061`). Returns `true` if enqueued (or if logging is disabled), and `false` if
    /// dropped due to disk/memory backpressure (incrementing `nginora_access_log_dropped_total`).
    #[inline]
    pub fn try_log(&self, record: AccessLogRecord) -> bool {
        if !self.enabled {
            return true;
        }
        let Some(tx) = &self.tx else {
            return true;
        };

        let needed = record.estimated_bytes();
        let mut cur = self.queued_bytes.load(Ordering::Acquire);
        let reserved = loop {
            let Some(next) = cur.checked_add(needed) else {
                break false;
            };
            if next > self.max_queued_bytes {
                break false;
            }
            match self.queued_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break true,
                Err(actual) => cur = actual,
            }
        };
        if !reserved {
            self.metrics.inc_access_log_dropped();
            return false;
        }

        let guard = QueuedRecord {
            record: Box::new(record),
            reserved_bytes: needed,
            queued_bytes: Arc::clone(&self.queued_bytes),
        };
        match tx.try_send(WriterCommand::Record(guard)) {
            Ok(()) => true,
            Err(_) => {
                // `guard` dropped here, automatically refunding `reserved_bytes`.
                self.metrics.inc_access_log_dropped();
                false
            }
        }
    }

    /// Control Plane operation: flushes all currently buffered log bytes to the underlying sink.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if the writer task exited or reported an I/O error.
    pub async fn flush(&self) -> Result<(), TelemetryError> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        tx.send(WriterCommand::Flush(ack_tx))
            .await
            .map_err(|e| TelemetryError::WriterClosed(e.to_string()))?;
        match ack_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(io_msg)) => Err(TelemetryError::Io(std::io::Error::other(io_msg))),
            Err(e) => Err(TelemetryError::WriterClosed(e.to_string())),
        }
    }

    /// Control Plane `SIGUSR1` (`nginora -s reopen`) operation: flushes buffered bytes to the old
    /// file descriptor and atomically reopens the configured log path for `logrotate` compatibility
    /// without dropping any queued log lines (`SPECS.md` FR-064).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if flushing or reopening the target file fails.
    pub async fn reopen(&self) -> Result<(), TelemetryError> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        tx.send(WriterCommand::Reopen(ack_tx))
            .await
            .map_err(|e| TelemetryError::WriterClosed(e.to_string()))?;
        match ack_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(io_msg)) => Err(TelemetryError::Io(std::io::Error::other(io_msg))),
            Err(e) => Err(TelemetryError::WriterClosed(e.to_string())),
        }
    }

    /// Control Plane graceful shutdown: drains remaining queued records, flushes the write buffer,
    /// and terminates the background writer task cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] if the final disk flush fails.
    pub async fn shutdown(&self) -> Result<(), TelemetryError> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = oneshot::channel();
        tx.send(WriterCommand::Shutdown(ack_tx))
            .await
            .map_err(|e| TelemetryError::WriterClosed(e.to_string()))?;
        match ack_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(io_msg)) => Err(TelemetryError::Io(std::io::Error::other(io_msg))),
            Err(e) => Err(TelemetryError::WriterClosed(e.to_string())),
        }
    }
}
