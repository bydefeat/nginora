//! Differential testing oracle runner against official `nginx` (`/opt/homebrew/bin/nginx` or
//! `NGINORA_NGINX_BIN`).
//!
//! Gated on `NGINORA_DIFF_NGINX=1`. Runs identical `.conf` templates and HTTP request sequences
//! against both Nginora and official `nginx`, normalizing transport headers (`Date`, `Server`,
//! `X-Request-ID`, `Connection`) and enforcing zero undocumented divergences outside
//! `tests/differential/allowlist.toml`.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::net::TcpStream;

use crate::allowlist::DifferentialAllowlist;
use crate::client::RawHttpResponse;
use crate::error::ConformanceError;
use crate::mock_upstream::EchoPayload;

/// Default local Homebrew Nginx binary path on macOS ARM64.
pub const DEFAULT_NGINX_BIN: &str = "/opt/homebrew/bin/nginx";

/// Returns `true` when differential testing against official `nginx` is requested via
/// `NGINORA_DIFF_NGINX=1` (or `true`).
#[must_use]
pub fn is_diff_nginx_enabled() -> bool {
    std::env::var("NGINORA_DIFF_NGINX").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// Resolves the `nginx` binary path from `NGINORA_NGINX_BIN`, falling back to
/// `/opt/homebrew/bin/nginx` and then `nginx` on `PATH`.
#[must_use]
pub fn resolve_nginx_bin() -> PathBuf {
    if let Ok(custom) = std::env::var("NGINORA_NGINX_BIN") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let homebrew = Path::new(DEFAULT_NGINX_BIN);
    if homebrew.exists() {
        return homebrew.to_path_buf();
    }
    PathBuf::from("nginx")
}

/// Reserves an ephemeral loopback port (`127.0.0.1:<port>`) for configuring a test listener.
///
/// # Errors
///
/// Returns [`ConformanceError::Io`] if binding `127.0.0.1:0` fails.
pub fn allocate_ephemeral_loopback_addr() -> Result<SocketAddr, ConformanceError> {
    let sock = StdTcpListener::bind("127.0.0.1:0")?;
    let addr = sock.local_addr()?;
    drop(sock);
    Ok(addr)
}

/// Isolated temporary workspace prepared for running an `nginx` instance as a non-root user.
pub struct PreparedNginxWorkspace {
    /// Temporary directory backing logs, temp buffers, PID, and `nginx.conf`.
    pub tempdir: TempDir,
    /// Path to `nginx.conf` inside `tempdir`.
    pub conf_path: PathBuf,
    /// Path to `error.log` inside `tempdir`.
    pub error_log_path: PathBuf,
    /// Path to `nginx.pid` inside `tempdir`.
    pub pid_path: PathBuf,
}

impl PreparedNginxWorkspace {
    /// Creates an isolated workspace and writes `raw_conf` with sandbox-safe temp/log directories
    /// injected inside `http { ... }` so `nginx` never writes outside `tempdir`.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError::Io`] if directory or file creation fails.
    pub fn create(raw_conf: &str) -> Result<Self, ConformanceError> {
        let tempdir = TempDir::new()?;
        let base = tempdir.path();
        for sub in ["body", "proxy", "fastcgi", "uwsgi", "scgi"] {
            std::fs::create_dir_all(base.join(sub))?;
        }

        let conf_path = base.join("nginx.conf");
        let error_log_path = base.join("error.log");
        let pid_path = base.join("nginx.pid");
        let stripped = strip_nginora_only_directives_for_nginx(raw_conf);
        let quoted = quote_inline_regex_quantifiers_for_nginx(&stripped);
        let adapted = inject_sandbox_http_temp_paths(&quoted, base);
        std::fs::write(&conf_path, adapted)?;

        Ok(Self {
            tempdir,
            conf_path,
            error_log_path,
            pid_path,
        })
    }

    fn global_directive_arg(&self) -> String {
        format!("daemon off; pid {};", self.pid_path.display())
    }
}

/// Strips Nginora-specific hardening directives (such as `upstream_deny_cidrs ...;`) that stock C
/// `nginx` does not recognize so shared `diff_nginx: true` suites run cleanly on both binaries.
fn strip_nginora_only_directives_for_nginx(conf: &str) -> String {
    let mut out = String::with_capacity(conf.len());
    for line in conf.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('#')
            && (trimmed.starts_with("upstream_deny_cidrs ")
                || trimmed.starts_with("upstream_deny_cidrs\t"))
            && trimmed.ends_with(';')
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Wraps unquoted regex tokens containing inline `{m,n}` quantifier braces (supported natively
/// unquoted by Nginora's lexer per `docs/CONFIG_SYNTAX_AND_NGINX_COMPAT.md` §2.1, e.g.
/// `location ~ ^/api/items/[0-9]{2,4}$ {`) in double quotes so stock C `nginx` parses the same
/// semantic regex without treating `{2,4}` as a block opener.
fn quote_inline_regex_quantifiers_for_nginx(conf: &str) -> String {
    let mut out = String::with_capacity(conf.len().saturating_add(32));
    for line in conf.lines() {
        let trimmed = line.trim_start();
        let is_regex_directive = !trimmed.starts_with('#')
            && (trimmed.starts_with("location ~")
                || trimmed.starts_with("rewrite ")
                || trimmed.starts_with("server_name ~"));

        if is_regex_directive {
            let mut tokens_out = Vec::new();
            let indent_len = line.len().saturating_sub(trimmed.len());
            let indent = line.get(..indent_len).unwrap_or("");
            for tok in trimmed.split_whitespace() {
                let is_unquoted = !tok.starts_with('"') && !tok.starts_with('\'');
                let has_inline_quantifier =
                    tok != "{" && tok != "}" && tok.contains('{') && tok.contains('}');
                if is_unquoted && has_inline_quantifier {
                    if let Some(stripped) = tok.strip_suffix(';') {
                        tokens_out.push(format!("\"{stripped}\";"));
                    } else {
                        tokens_out.push(format!("\"{tok}\""));
                    }
                } else {
                    tokens_out.push(tok.to_owned());
                }
            }
            out.push_str(indent);
            out.push_str(&tokens_out.join(" "));
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Injects local temp/access_log directives immediately after the first `http {` token so
/// non-root / sandboxed `nginx` runs unmodified conformance configs without touching
/// `/opt/homebrew/var/...`.
fn inject_sandbox_http_temp_paths(conf: &str, dir: &Path) -> String {
    let injection = format!(
        "\n    access_log {}/access.log;\n    client_body_temp_path {}/body;\n    proxy_temp_path {}/proxy;\n    fastcgi_temp_path {}/fastcgi;\n    uwsgi_temp_path {}/uwsgi;\n    scgi_temp_path {}/scgi;\n",
        dir.display(),
        dir.display(),
        dir.display(),
        dir.display(),
        dir.display(),
        dir.display(),
    );

    // Locate `http` block header outside `#` comments
    let mut offset: usize = 0;
    for line in conf.lines() {
        let line_len = line.len();
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') {
            if let Some(rel_http) = line.find("http") {
                let abs_http = offset.saturating_add(rel_http);
                let after_http = conf.get(abs_http.saturating_add(4)..).unwrap_or("");
                if let Some(brace_rel) = after_http.find('{') {
                    let prefix_part = after_http.get(..brace_rel).unwrap_or("");
                    if prefix_part.trim().is_empty() {
                        let split_at = abs_http
                            .saturating_add(4)
                            .saturating_add(brace_rel)
                            .saturating_add(1);
                        let head = conf.get(..split_at).unwrap_or(conf);
                        let tail = conf.get(split_at..).unwrap_or("");
                        let mut out =
                            String::with_capacity(conf.len().saturating_add(injection.len()));
                        out.push_str(head);
                        out.push_str(&injection);
                        out.push_str(tail);
                        return out;
                    }
                }
            }
        }
        // Advance past line + `\n` (handle both LF and CRLF via slice search)
        let after_line = conf.get(offset.saturating_add(line_len)..).unwrap_or("");
        let nl_len = if after_line.starts_with("\r\n") {
            2
        } else {
            usize::from(after_line.starts_with('\n'))
        };
        offset = offset.saturating_add(line_len).saturating_add(nl_len);
    }

    conf.to_owned()
}

/// Outcome of running `nginx -t` on a rendered configuration.
#[derive(Debug, Clone)]
pub struct NginxConfigTestResult {
    /// `true` if `nginx -t` exited with status `0`.
    pub success: bool,
    /// Combined `stderr` + `stdout` diagnostic output from `nginx -t`.
    pub output: String,
}

/// Runs `nginx -t` inside an isolated [`PreparedNginxWorkspace`].
///
/// # Errors
///
/// Returns [`ConformanceError::Process`] if the `nginx` binary cannot be executed.
pub fn run_nginx_config_test(raw_conf: &str) -> Result<NginxConfigTestResult, ConformanceError> {
    let ws = PreparedNginxWorkspace::create(raw_conf)?;
    let bin = resolve_nginx_bin();
    let out = Command::new(&bin)
        .arg("-p")
        .arg(ws.tempdir.path())
        .arg("-e")
        .arg(&ws.error_log_path)
        .arg("-c")
        .arg(&ws.conf_path)
        .arg("-g")
        .arg(ws.global_directive_arg())
        .arg("-t")
        .output()
        .map_err(|e| {
            ConformanceError::Process(format!(
                "failed to execute `{}` for `-t`: {e}",
                bin.display()
            ))
        })?;

    let mut combined = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.stdout.is_empty() {
        combined.push_str(&String::from_utf8_lossy(&out.stdout));
    }

    Ok(NginxConfigTestResult {
        success: out.status.success(),
        output: combined,
    })
}

/// Live `nginx` child process managed via RAII (`Drop` guarantees clean termination).
pub struct RunningNginxOracle {
    /// Listening loopback address configured for `{{listener.http.addr}}`.
    pub listen_addr: SocketAddr,
    workspace: PreparedNginxWorkspace,
    child: Child,
}

impl RunningNginxOracle {
    /// Validates `raw_conf` with `nginx -t`, spawns `nginx` in foreground (`daemon off;`), and
    /// awaits TCP readiness on `listen_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError`] if `nginx -t` fails, spawning fails, or the listener fails to
    /// accept connections within 4 seconds.
    pub async fn start(
        suite_name: &str,
        raw_conf: &str,
        listen_addr: SocketAddr,
    ) -> Result<Self, ConformanceError> {
        let workspace = PreparedNginxWorkspace::create(raw_conf)?;
        let bin = resolve_nginx_bin();

        let test_out = Command::new(&bin)
            .arg("-p")
            .arg(workspace.tempdir.path())
            .arg("-e")
            .arg(&workspace.error_log_path)
            .arg("-c")
            .arg(&workspace.conf_path)
            .arg("-g")
            .arg(workspace.global_directive_arg())
            .arg("-t")
            .output()
            .map_err(|e| {
                ConformanceError::Process(format!("failed to execute `{}`: {e}", bin.display()))
            })?;

        if !test_out.status.success() {
            let err_text = String::from_utf8_lossy(&test_out.stderr).into_owned();
            return Err(ConformanceError::ConfigValidation {
                suite: suite_name.to_owned(),
                detail: format!("`nginx -t` rejected config: {err_text}"),
            });
        }

        let stderr_file = std::fs::File::create(workspace.tempdir.path().join("nginx-stderr.log"))?;
        let mut child = Command::new(&bin)
            .arg("-p")
            .arg(workspace.tempdir.path())
            .arg("-e")
            .arg(&workspace.error_log_path)
            .arg("-c")
            .arg(&workspace.conf_path)
            .arg("-g")
            .arg(workspace.global_directive_arg())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .map_err(|e| {
                ConformanceError::Process(format!("failed to spawn `{}`: {e}", bin.display()))
            })?;

        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            if TcpStream::connect(listen_addr).await.is_ok() {
                break;
            }
            if let Ok(Some(exit_status)) = child.try_wait() {
                let err_log =
                    std::fs::read_to_string(&workspace.error_log_path).unwrap_or_default();
                return Err(ConformanceError::Process(format!(
                    "`nginx` exited prematurely ({exit_status}) while starting suite `{suite_name}`: {err_log}"
                )));
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let err_log =
                    std::fs::read_to_string(&workspace.error_log_path).unwrap_or_default();
                return Err(ConformanceError::Timeout(format!(
                    "`nginx` did not bind {listen_addr} within 4s for `{suite_name}`: {err_log}"
                )));
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        Ok(Self {
            listen_addr,
            workspace,
            child,
        })
    }

    /// Reads the `error.log` emitted by this `nginx` oracle instance.
    #[must_use]
    pub fn read_error_log(&self) -> String {
        std::fs::read_to_string(&self.workspace.error_log_path).unwrap_or_default()
    }
}

impl Drop for RunningNginxOracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Compares Nginora's HTTP response and upstream call capture against official `nginx`, consulting
/// `allowlist` for explicitly documented intentional divergences.
///
/// # Errors
///
/// Returns [`ConformanceError::DifferentialMismatch`] on any undocumented behavioral mismatch.
pub fn assert_differential_parity(
    suite: &str,
    case_id: &str,
    nginora_resp: &RawHttpResponse,
    nginora_upstreams: &[EchoPayload],
    nginx_resp: &RawHttpResponse,
    nginx_upstreams: &[EchoPayload],
    allowlist: &DifferentialAllowlist,
) -> Result<(), ConformanceError> {
    if allowlist.find(suite, case_id).is_some() {
        return Ok(());
    }

    if nginora_resp.status != nginx_resp.status {
        return Err(ConformanceError::DifferentialMismatch {
            suite: suite.to_owned(),
            case_id: case_id.to_owned(),
            detail: format!(
                "HTTP status mismatch: nginora={} vs nginx={}",
                nginora_resp.status, nginx_resp.status
            ),
        });
    }

    let parsed_echo_pair = match (
        serde_json::from_slice::<EchoPayload>(&nginora_resp.body),
        serde_json::from_slice::<EchoPayload>(&nginx_resp.body),
    ) {
        (Ok(ngn_echo), Ok(ngx_echo)) => Some((ngn_echo, ngx_echo)),
        _ => None,
    };

    let is_synthetic_non_2xx = nginora_resp.status >= 300
        && nginx_resp.body_text().contains("<center>nginx")
        && !nginora_resp.body_text().contains("<center>nginx");

    let is_head_echo_json = parsed_echo_pair.is_none()
        && nginora_resp.body.is_empty()
        && nginx_resp.body.is_empty()
        && !nginora_upstreams.is_empty()
        && nginora_resp
            .headers
            .get("content-type")
            .is_some_and(|ct| ct.eq_ignore_ascii_case("application/json"));
    let strip_echo_cl = parsed_echo_pair.is_some() || is_head_echo_json;

    let norm_nginora_hdrs =
        normalize_response_headers(&nginora_resp.headers, is_synthetic_non_2xx, strip_echo_cl);
    let norm_nginx_hdrs =
        normalize_response_headers(&nginx_resp.headers, is_synthetic_non_2xx, strip_echo_cl);

    if norm_nginora_hdrs != norm_nginx_hdrs {
        return Err(ConformanceError::DifferentialMismatch {
            suite: suite.to_owned(),
            case_id: case_id.to_owned(),
            detail: format!(
                "response headers mismatch:\n  nginora: {norm_nginora_hdrs:?}\n  nginx:   {norm_nginx_hdrs:?}"
            ),
        });
    }

    if nginora_upstreams.len() != nginx_upstreams.len() {
        return Err(ConformanceError::DifferentialMismatch {
            suite: suite.to_owned(),
            case_id: case_id.to_owned(),
            detail: format!(
                "upstream call count mismatch: nginora={} vs nginx={}",
                nginora_upstreams.len(),
                nginx_upstreams.len()
            ),
        });
    }

    for (ngn_call, ngx_call) in nginora_upstreams.iter().zip(nginx_upstreams.iter()) {
        compare_echo_calls(suite, case_id, ngn_call, ngx_call)?;
    }

    // Compare response bodies:
    // 1. If both parse as EchoPayload JSON, compare normalized EchoPayload fields.
    // 2. Otherwise, unless Nginx generated its default `<center>nginx/...</center>` HTML error/redirect
    //    page for a status >= 300, require byte-for-byte identical response bodies.
    if let Some((ngn_echo, ngx_echo)) = parsed_echo_pair {
        compare_echo_calls(suite, case_id, &ngn_echo, &ngx_echo)?;
    } else if !is_synthetic_non_2xx && nginora_resp.body != nginx_resp.body {
        return Err(ConformanceError::DifferentialMismatch {
            suite: suite.to_owned(),
            case_id: case_id.to_owned(),
            detail: format!(
                "response body mismatch:\n  nginora: {:?}\n  nginx:   {:?}",
                nginora_resp.body_text(),
                nginx_resp.body_text()
            ),
        });
    }

    Ok(())
}

fn normalize_response_headers(
    headers: &BTreeMap<String, String>,
    strip_synthetic_entity_headers: bool,
    strip_echo_content_length: bool,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "date"
                | "server"
                | "x-request-id"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "traceparent"
        ) {
            continue;
        }
        if strip_echo_content_length && lower == "content-length" {
            continue;
        }
        if strip_synthetic_entity_headers
            && matches!(lower.as_str(), "content-length" | "content-type")
        {
            continue;
        }
        out.insert(lower, v.clone());
    }
    out
}

fn normalize_forwarded_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        // Strip transport/tracing headers and internal FastCGI socket remote_port/server_port jitter
        if matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "x-request-id"
                | "traceparent"
                | "tracestate"
                | "remote_port"
                | "server_port"
                | "server_addr"
        ) {
            continue;
        }
        // Default proxy `Host` when not overridden via `proxy_set_header Host $host` equals the
        // upstream loopback `127.0.0.1:<port>`, which matches identically across both instances.
        out.insert(lower, v.clone());
    }
    out
}

fn compare_echo_calls(
    suite: &str,
    case_id: &str,
    ngn: &EchoPayload,
    ngx: &EchoPayload,
) -> Result<(), ConformanceError> {
    if ngn.upstream != ngx.upstream || ngn.method != ngx.method || ngn.raw_uri != ngx.raw_uri {
        return Err(ConformanceError::DifferentialMismatch {
            suite: suite.to_owned(),
            case_id: case_id.to_owned(),
            detail: format!(
                "upstream target mismatch:\n  nginora: upstream={} method={} raw_uri={}\n  nginx:   upstream={} method={} raw_uri={}",
                ngn.upstream, ngn.method, ngn.raw_uri, ngx.upstream, ngx.method, ngx.raw_uri
            ),
        });
    }

    if ngn.body != ngx.body {
        return Err(ConformanceError::DifferentialMismatch {
            suite: suite.to_owned(),
            case_id: case_id.to_owned(),
            detail: format!(
                "upstream forwarded body mismatch:\n  nginora: {:?}\n  nginx:   {:?}",
                ngn.body, ngx.body
            ),
        });
    }

    let mut ngn_hdrs = normalize_forwarded_headers(&ngn.headers);
    let mut ngx_hdrs = normalize_forwarded_headers(&ngx.headers);
    if ngn.version == "FCGI/1" {
        // `nginora-fastcgi` provides standard RFC 3875 CGI/1.1 baseline parameters out of the box
        // without requiring an external `/etc/nginx/fastcgi_params` include file, and follows
        // RFC 3875 §4.1.18 by passing `CONTENT_TYPE` / `CONTENT_LENGTH` without duplicating them
        // as `HTTP_CONTENT_TYPE` / `HTTP_CONTENT_LENGTH`.
        for default_cgi_key in [
            "gateway_interface",
            "server_software",
            "server_protocol",
            "remote_addr",
            "request_scheme",
            "document_root",
            "document_uri",
            "script_name",
            "server_name",
        ] {
            if !ngx_hdrs.contains_key(default_cgi_key) {
                ngn_hdrs.remove(default_cgi_key);
            }
        }
        for rfc3875_dup in ["http_content_type", "http_content_length"] {
            if !ngn_hdrs.contains_key(rfc3875_dup) {
                ngx_hdrs.remove(rfc3875_dup);
            }
        }
    }
    if ngn_hdrs != ngx_hdrs {
        return Err(ConformanceError::DifferentialMismatch {
            suite: suite.to_owned(),
            case_id: case_id.to_owned(),
            detail: format!(
                "upstream forwarded headers mismatch:\n  nginora: {ngn_hdrs:?}\n  nginx:   {ngx_hdrs:?}"
            ),
        });
    }

    Ok(())
}
