//! Declarative YAML schema and deterministic fixture discovery for `nginora-conformance`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ConformanceError;

/// Top-level declarative YAML conformance suite (`examples/conformance/*.yaml`,
/// `tests/conformance/*.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceSuite {
    /// Unique suite identifier.
    pub suite: String,
    /// Human-readable description of the behaviors covered.
    #[serde(default)]
    pub description: Option<String>,
    /// Traceability requirement IDs (`FR-xxx`).
    #[serde(default)]
    pub requirements: Vec<String>,
    /// Whether this suite must also execute against the `nginx` differential oracle when
    /// `NGINORA_DIFF_NGINX=1` is enabled.
    #[serde(default)]
    pub diff_nginx: bool,
    /// Optional suite-wide documented divergence rationale (skips differential failure if set).
    #[serde(default, alias = "divergence_reason", alias = "allowlist_reason")]
    pub allow_nginx_divergence: Option<String>,
    /// Named built-in mock upstreams dynamically bound to loopback ports.
    #[serde(default)]
    pub upstreams: BTreeMap<String, MockUpstreamSpec>,
    /// Pre-seeded ACME HTTP-01 `(token -> key_authorization)` entries for pre-routing tests.
    #[serde(default)]
    pub acme_http01_challenges: BTreeMap<String, String>,
    /// Static files `(relative_path -> utf8_contents)` materialized under `{{tempdir}}` before startup.
    #[serde(default)]
    pub static_files: BTreeMap<String, String>,
    /// Symbolic links `(relative_link_path -> target_path)` materialized under `{{tempdir}}` before startup.
    #[serde(default)]
    pub static_symlinks: BTreeMap<String, String>,
    /// Negative configuration compile test cases verifying exact `NGN-Exxxx` diagnostic codes.
    #[serde(default)]
    pub compile_error_cases: Vec<CompileErrorCase>,
    /// `.conf` template containing `{{listener.http.addr}}` and `{{upstream.<name>.addr}}` tokens.
    #[serde(default)]
    pub nginx_conf: String,
    /// Ordered runtime request/expectation test cases.
    #[serde(default)]
    pub cases: Vec<ConformanceCase>,
}

/// Wire protocol spoken by a mock upstream server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    /// HTTP/1.1 loopback server (also supports WebSocket `Upgrade: websocket` echo).
    #[default]
    #[serde(alias = "http", alias = "http/1.1")]
    Http1,
    /// HTTP/2 cleartext or TLS upstream.
    #[serde(alias = "h2", alias = "http/2")]
    Http2,
    /// Pure-Rust FastCGI v1 responder (`PHP-FPM` mock).
    #[serde(alias = "fcgi", alias = "php-fpm")]
    Fastcgi,
    /// Dedicated WebSocket echo responder.
    #[serde(alias = "ws")]
    Websocket,
}

/// Behavioral mode of a mock upstream server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMode {
    /// Echoes received method, raw URI, HTTP version, headers, and body as JSON (`200 OK`).
    #[default]
    #[serde(alias = "echo")]
    EchoJson,
    /// Echoes received FastCGI params and `FCGI_STDIN` body as CGI headers + JSON (`200 OK`).
    #[serde(alias = "fastcgi_echo", alias = "fcgi_echo")]
    EchoFastcgi,
    /// Returns a fixed HTTP status code and optional static body.
    #[serde(alias = "static")]
    StaticStatus,
    /// Accepts WebSocket upgrades and echoes text/binary frames back to the client.
    WsEcho,
    /// Streams Server-Sent Events (`text/event-stream`) heartbeat chunks.
    SseHeartbeat,
}

/// Declarative configuration for a single mock upstream entry in `upstreams:`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MockUpstreamSpec {
    /// Transport/application protocol.
    #[serde(default)]
    pub protocol: UpstreamProtocol,
    /// Responder behavior mode.
    #[serde(default)]
    pub mode: UpstreamMode,
    /// Optional status code override for `static_status` / error injection.
    #[serde(default)]
    pub status: Option<u16>,
    /// Optional static response body for `static_status`.
    #[serde(default)]
    pub body: Option<String>,
    /// Optional artificial response latency in milliseconds (for timeout / drain tests).
    #[serde(default)]
    pub delay_ms: Option<u64>,
    /// Optional custom response headers emitted on `static_status` / `echo_json` responses.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// Negative compile-time validation test case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileErrorCase {
    /// Case identifier.
    pub id: String,
    /// Expected diagnostic code substring (e.g., `"NGN-E0120"`).
    pub expected_code: String,
    /// If `true` and `NGINORA_DIFF_NGINX=1`, asserts `nginx -t` also rejects this config.
    #[serde(default)]
    pub diff_nginx_also_fails: bool,
    /// Invalid `.conf` snippet under test.
    pub nginx_conf: String,
}

/// Single HTTP request/response test case within a [`ConformanceSuite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceCase {
    /// Unique case identifier within the suite.
    pub id: String,
    /// Optional per-case override for `diff_nginx`.
    #[serde(default)]
    pub diff_nginx: Option<bool>,
    /// Optional documented intentional divergence rationale from `SPECS.md` / `TESTING_STRATEGY.md`.
    #[serde(default, alias = "divergence_reason", alias = "allowlist_reason")]
    pub allow_nginx_divergence: Option<String>,
    /// Outbound client HTTP request specification.
    pub request: CaseRequest,
    /// Expected HTTP response and upstream capture assertions.
    pub expect: CaseExpectation,
}

fn default_http_method() -> String {
    "GET".to_owned()
}

/// Declarative HTTP request sent by the conformance client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseRequest {
    /// HTTP method (`GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`).
    #[serde(default = "default_http_method")]
    pub method: String,
    /// `Host` header value (sent verbatim on the wire).
    #[serde(default)]
    pub host: Option<String>,
    /// Exact raw request-target sent on the HTTP/1.1 request line (never client-normalized).
    #[serde(alias = "uri", alias = "path")]
    pub raw_uri: String,
    /// Optional HTTP version string (`"1.1"`, `"1.0"`, `"2"`).
    #[serde(default)]
    pub http_version: Option<String>,
    /// Optional remote client IP simulation hint (e.g., for `X-Forwarded-For` / real-IP tests).
    #[serde(default)]
    pub client_ip: Option<String>,
    /// Additional request headers in deterministic key order.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional UTF-8 request body payload.
    #[serde(default)]
    pub body: Option<String>,
    /// Optional TLS SNI hostname when connecting to an HTTPS listener.
    #[serde(default)]
    pub tls_sni: Option<String>,
}

/// Assertions verified against the proxy response and mock upstream capture log.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CaseExpectation {
    /// Exact expected HTTP status code.
    #[serde(default)]
    pub status: Option<u16>,
    /// Permitted set of HTTP status codes when multiple codes are acceptable.
    #[serde(default, alias = "status_in")]
    pub status_one_of: Vec<u16>,
    /// Expected response headers (matched case-insensitively on header name, exact value).
    #[serde(default, alias = "headers")]
    pub headers_exact: BTreeMap<String, String>,
    /// Response headers whose value must contain the given substring (case-insensitive key).
    #[serde(default, alias = "headers_contain")]
    pub headers_contains: BTreeMap<String, String>,
    /// Response header names that MUST be present with any value (case-insensitive).
    #[serde(default)]
    pub headers_present: Vec<String>,
    /// Response header names that MUST NOT be present (case-insensitive).
    #[serde(default)]
    pub headers_absent: Vec<String>,
    /// Exact response body text.
    #[serde(default, alias = "body")]
    pub body_exact: Option<String>,
    /// Substring that MUST appear in the response body.
    #[serde(default)]
    pub body_contains: Option<String>,
    /// Asserts that zero mock upstreams received any request during this case (e.g., WAF `403`).
    #[serde(default)]
    pub upstream_not_called: bool,
    /// Expected request observed by a mock upstream server.
    #[serde(default)]
    pub upstream_received: Option<ExpectedUpstreamCall>,
}

/// Assertions on the request received by the target mock upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedUpstreamCall {
    /// Logical mock upstream name from `upstreams:`.
    pub upstream: String,
    /// Expected forwarded HTTP method.
    #[serde(default)]
    pub method: Option<String>,
    /// Expected exact raw request-target received by the upstream.
    #[serde(default, alias = "uri", alias = "path")]
    pub raw_uri: Option<String>,
    /// Expected forwarded headers (case-insensitive key match).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Expected FastCGI parameters (case-insensitive key match; merged cleanly with `headers`).
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// Header or param names that MUST NOT have been forwarded to the upstream.
    #[serde(default)]
    pub headers_absent: Vec<String>,
    /// Exact request body bytes received by the upstream.
    #[serde(default, alias = "body")]
    pub body_exact: Option<String>,
    /// Substring expected inside the request body received by the upstream.
    #[serde(default)]
    pub body_contains: Option<String>,
}

/// Parses a [`ConformanceSuite`] from a YAML string.
///
/// # Errors
///
/// Returns [`ConformanceError::Yaml`] if the YAML fails schema deserialization.
pub fn load_suite_from_str(
    yaml: &str,
    origin: &Path,
) -> Result<ConformanceSuite, ConformanceError> {
    serde_yaml::from_str(yaml).map_err(|source| ConformanceError::Yaml {
        path: origin.to_path_buf(),
        source,
    })
}

/// Loads a [`ConformanceSuite`] from a YAML file on disk.
///
/// # Errors
///
/// Returns [`ConformanceError::Io`] or [`ConformanceError::Yaml`] on read/parse failure.
pub fn load_suite_from_path(path: &Path) -> Result<ConformanceSuite, ConformanceError> {
    let raw = std::fs::read_to_string(path)?;
    load_suite_from_str(&raw, path)
}

/// Discovers and loads all `.yaml` / `.yml` conformance suites across `dirs` in deterministic
/// lexicographical path order.
///
/// # Errors
///
/// Returns an error if reading a directory or parsing any `.yaml` fixture fails.
pub fn discover_suites(
    dirs: &[&Path],
) -> Result<Vec<(PathBuf, ConformanceSuite)>, ConformanceError> {
    let mut paths = Vec::new();
    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        collect_yaml_files(dir, &mut paths)?;
    }
    paths.sort();
    paths.dedup();

    let mut suites = Vec::with_capacity(paths.len());
    for path in paths {
        let suite = load_suite_from_path(&path)?;
        suites.push((path, suite));
    }
    Ok(suites)
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ConformanceError> {
    for entry_res in std::fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_files(&path, out)?;
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml") {
                out.push(path);
            }
        }
    }
    Ok(())
}
