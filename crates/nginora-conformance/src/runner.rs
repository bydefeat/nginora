//! Declarative conformance execution engine, expectation verifier, and differential coordinator.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::net::TcpStream;

use crate::allowlist::DifferentialAllowlist;
use crate::client::{RawHttpResponse, send_raw_http1};
use crate::error::ConformanceError;
use crate::mock_upstream::{EchoPayload, MockUpstreamCluster};
use crate::nginx_oracle::{
    RunningNginxOracle, allocate_ephemeral_loopback_addr, assert_differential_parity,
    is_diff_nginx_enabled, run_nginx_config_test,
};
use crate::schema::{CaseExpectation, CompileErrorCase, ConformanceCase, ConformanceSuite};

/// Default per-request HTTP timeout during local loopback conformance tests.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

/// Summary statistics from running one or more [`ConformanceSuite`]s.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuiteRunReport {
    /// Number of suites executed.
    pub suites_run: usize,
    /// Number of negative `compile_error_cases` verified.
    pub compile_cases_passed: usize,
    /// Number of runtime HTTP `cases` verified.
    pub runtime_cases_passed: usize,
    /// Number of cases verified differentially against official `nginx`.
    pub differential_cases_passed: usize,
}

impl SuiteRunReport {
    /// Accumulates counts from `other` into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.suites_run = self.suites_run.saturating_add(other.suites_run);
        self.compile_cases_passed = self
            .compile_cases_passed
            .saturating_add(other.compile_cases_passed);
        self.runtime_cases_passed = self
            .runtime_cases_passed
            .saturating_add(other.runtime_cases_passed);
        self.differential_cases_passed = self
            .differential_cases_passed
            .saturating_add(other.differential_cases_passed);
    }
}

/// Renders template placeholders (`{{listener.http.addr}}`, `{{listener.http.port}}`,
/// `{{tempdir}}`, and `{{upstream.<name>.addr}}` / `{{upstream.<name>.port}}`) inside `.conf`.
#[must_use]
pub fn render_conf_template(
    raw_conf: &str,
    listen_addr: SocketAddr,
    tempdir: &Path,
    upstreams: &MockUpstreamCluster,
) -> String {
    let mut conf = upstreams.substitute_placeholders(raw_conf.to_owned());
    conf = conf.replace("{{listener.http.addr}}", &listen_addr.to_string());
    conf = conf.replace("{{listener.http.port}}", &listen_addr.port().to_string());
    conf = conf.replace("{{tempdir}}", &tempdir.display().to_string());
    conf
}

/// Verifies a single [`ConformanceCase`]'s expectations against `resp` and `captured_upstreams`.
///
/// # Errors
///
/// Returns [`ConformanceError::AssertionFailed`] on any expectation mismatch.
pub fn verify_case_expectations(
    suite_name: &str,
    case: &ConformanceCase,
    resp: &RawHttpResponse,
    captured_upstreams: &[EchoPayload],
) -> Result<(), ConformanceError> {
    let exp: &CaseExpectation = &case.expect;

    if let Some(expected_status) = exp.status {
        if resp.status != expected_status {
            return Err(ConformanceError::AssertionFailed {
                suite: suite_name.to_owned(),
                case_id: case.id.clone(),
                detail: format!(
                    "expected HTTP status {expected_status}, got {} (body: {:?})",
                    resp.status,
                    resp.body_text()
                ),
            });
        }
    }

    if !exp.status_one_of.is_empty() && !exp.status_one_of.contains(&resp.status) {
        return Err(ConformanceError::AssertionFailed {
            suite: suite_name.to_owned(),
            case_id: case.id.clone(),
            detail: format!(
                "expected HTTP status in {:?}, got {} (body: {:?})",
                exp.status_one_of,
                resp.status,
                resp.body_text()
            ),
        });
    }

    for (hdr_name, expected_val) in &exp.headers_exact {
        let lower = hdr_name.to_ascii_lowercase();
        match resp.headers.get(&lower) {
            Some(actual_val) if actual_val == expected_val => {}
            Some(actual_val) => {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "response header `{lower}` mismatch: expected {expected_val:?}, got {actual_val:?}"
                    ),
                });
            }
            None => {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "missing expected response header `{lower}` (present headers: {:?})",
                        resp.headers
                    ),
                });
            }
        }
    }

    for (hdr_name, sub_val) in &exp.headers_contains {
        let lower = hdr_name.to_ascii_lowercase();
        match resp.headers.get(&lower) {
            Some(actual_val) if actual_val.contains(sub_val) => {}
            Some(actual_val) => {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "response header `{lower}` expected substring {sub_val:?}, got {actual_val:?}"
                    ),
                });
            }
            None => {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "missing expected response header `{lower}` (present headers: {:?})",
                        resp.headers
                    ),
                });
            }
        }
    }

    for required in &exp.headers_present {
        let lower = required.to_ascii_lowercase();
        if !resp.headers.contains_key(&lower) {
            return Err(ConformanceError::AssertionFailed {
                suite: suite_name.to_owned(),
                case_id: case.id.clone(),
                detail: format!(
                    "expected response header `{lower}` to be present (headers: {:?})",
                    resp.headers
                ),
            });
        }
    }

    for forbidden in &exp.headers_absent {
        let lower = forbidden.to_ascii_lowercase();
        if let Some(val) = resp.headers.get(&lower) {
            return Err(ConformanceError::AssertionFailed {
                suite: suite_name.to_owned(),
                case_id: case.id.clone(),
                detail: format!(
                    "response header `{lower}` must be absent, but found value {val:?}"
                ),
            });
        }
    }

    if let Some(ref exact_body) = exp.body_exact {
        let actual_body = resp.body_text();
        if &actual_body != exact_body {
            return Err(ConformanceError::AssertionFailed {
                suite: suite_name.to_owned(),
                case_id: case.id.clone(),
                detail: format!(
                    "response body mismatch: expected {exact_body:?}, got {actual_body:?}"
                ),
            });
        }
    }

    if let Some(ref needle) = exp.body_contains {
        let actual_body = resp.body_text();
        if !actual_body.contains(needle) {
            return Err(ConformanceError::AssertionFailed {
                suite: suite_name.to_owned(),
                case_id: case.id.clone(),
                detail: format!(
                    "expected response body to contain {needle:?}, got {actual_body:?}"
                ),
            });
        }
    }

    if exp.upstream_not_called && !captured_upstreams.is_empty() {
        return Err(ConformanceError::AssertionFailed {
            suite: suite_name.to_owned(),
            case_id: case.id.clone(),
            detail: format!(
                "expected zero upstream requests (`upstream_not_called: true`), but captured {} call(s): {:?}",
                captured_upstreams.len(),
                captured_upstreams
            ),
        });
    }

    if let Some(ref up_exp) = exp.upstream_received {
        let matched = captured_upstreams
            .iter()
            .find(|c| c.upstream == up_exp.upstream)
            .or_else(|| captured_upstreams.first())
            .ok_or_else(|| ConformanceError::AssertionFailed {
                suite: suite_name.to_owned(),
                case_id: case.id.clone(),
                detail: format!(
                    "expected upstream `{}` to receive a request, but 0 upstream calls occurred (response status={}, body={:?})",
                    up_exp.upstream,
                    resp.status,
                    resp.body_text()
                ),
            })?;

        if matched.upstream != up_exp.upstream {
            return Err(ConformanceError::AssertionFailed {
                suite: suite_name.to_owned(),
                case_id: case.id.clone(),
                detail: format!(
                    "wrong upstream reached: expected `{}`, got `{}`",
                    up_exp.upstream, matched.upstream
                ),
            });
        }

        if let Some(ref exp_method) = up_exp.method {
            if &matched.method != exp_method {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "upstream method mismatch: expected {exp_method:?}, got {:?}",
                        matched.method
                    ),
                });
            }
        }

        if let Some(ref exp_uri) = up_exp.raw_uri {
            if &matched.raw_uri != exp_uri {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "upstream raw_uri mismatch: expected {exp_uri:?}, got {:?}",
                        matched.raw_uri
                    ),
                });
            }
        }

        for (k, exp_v) in up_exp.headers.iter().chain(up_exp.params.iter()) {
            let lower = k.to_ascii_lowercase();
            match matched.headers.get(&lower) {
                Some(actual_v) if actual_v == exp_v => {}
                Some(actual_v) => {
                    return Err(ConformanceError::AssertionFailed {
                        suite: suite_name.to_owned(),
                        case_id: case.id.clone(),
                        detail: format!(
                            "upstream header/param `{lower}` mismatch: expected {exp_v:?}, got {actual_v:?}"
                        ),
                    });
                }
                None => {
                    return Err(ConformanceError::AssertionFailed {
                        suite: suite_name.to_owned(),
                        case_id: case.id.clone(),
                        detail: format!(
                            "upstream missing expected header/param `{lower}` (received: {:?})",
                            matched.headers
                        ),
                    });
                }
            }
        }

        for absent_hdr in &up_exp.headers_absent {
            let lower = absent_hdr.to_ascii_lowercase();
            if let Some(actual_v) = matched.headers.get(&lower) {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "upstream header `{lower}` should have been stripped, but received {actual_v:?}"
                    ),
                });
            }
        }

        if let Some(ref exp_body) = up_exp.body_exact {
            if &matched.body != exp_body {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "upstream received body mismatch: expected {exp_body:?}, got {:?}",
                        matched.body
                    ),
                });
            }
        }

        if let Some(ref sub_body) = up_exp.body_contains {
            if !matched.body.contains(sub_body) {
                return Err(ConformanceError::AssertionFailed {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: format!(
                        "upstream body expected substring {sub_body:?}, got {:?}",
                        matched.body
                    ),
                });
            }
        }
    }

    Ok(())
}

/// Validates negative [`CompileErrorCase`] items against `nginora_config::compile_from_str` (and
/// optionally `nginx -t` when `NGINORA_DIFF_NGINX=1` and `diff_nginx_also_fails` is `true`).
///
/// # Errors
///
/// Returns [`ConformanceError::ConfigValidation`] if an invalid config unexpectedly compiles or
/// emits the wrong diagnostic code.
pub fn verify_compile_error_cases(
    suite_name: &str,
    cases: &[CompileErrorCase],
) -> Result<usize, ConformanceError> {
    let mut verified = 0_usize;
    for case in cases {
        match nginora_config::compile_from_str(&case.nginx_conf) {
            Ok(output) => {
                let has_code = output
                    .diagnostics
                    .iter()
                    .any(|d| d.code.as_str() == case.expected_code);
                if !has_code {
                    return Err(ConformanceError::ConfigValidation {
                        suite: suite_name.to_owned(),
                        detail: format!(
                            "compile_error_case `{}` unexpectedly succeeded without `{}` (diagnostics: {:?})",
                            case.id, case.expected_code, output.diagnostics
                        ),
                    });
                }
            }
            Err(diags) => {
                let has_code = diags.iter().any(|d| d.code.as_str() == case.expected_code);
                if !has_code {
                    return Err(ConformanceError::ConfigValidation {
                        suite: suite_name.to_owned(),
                        detail: format!(
                            "compile_error_case `{}` failed with {:?}, expected `{}`",
                            case.id, diags, case.expected_code
                        ),
                    });
                }
            }
        }

        if case.diff_nginx_also_fails && is_diff_nginx_enabled() {
            let ngx_out = run_nginx_config_test(&case.nginx_conf)?;
            if ngx_out.success {
                return Err(ConformanceError::DifferentialMismatch {
                    suite: suite_name.to_owned(),
                    case_id: case.id.clone(),
                    detail: "expected `nginx -t` to reject invalid config, but `nginx -t` exited 0"
                        .to_owned(),
                });
            }
        }

        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

/// Executes a `diff_nginx: true` suite directly against official `nginx` as a standalone oracle
/// check (verifying fixture validity, mock HTTP/FastCGI upstreams, and expectations).
///
/// # Errors
///
/// Returns [`ConformanceError`] if `nginx` fails config check or any case expectation fails.
pub async fn run_suite_against_nginx_only(
    suite: &ConformanceSuite,
) -> Result<SuiteRunReport, ConformanceError> {
    let mut report = SuiteRunReport {
        suites_run: 1,
        ..SuiteRunReport::default()
    };

    if suite.cases.is_empty() || suite.nginx_conf.trim().is_empty() {
        return Ok(report);
    }

    let upstreams = MockUpstreamCluster::start(&suite.upstreams).await?;
    let tempdir = TempDir::new()?;
    let nginx_addr = allocate_ephemeral_loopback_addr()?;
    let rendered = render_conf_template(&suite.nginx_conf, nginx_addr, tempdir.path(), &upstreams);

    let oracle = RunningNginxOracle::start(&suite.suite, &rendered, nginx_addr).await?;
    let _ = upstreams.drain_all_captured().await;

    for case in &suite.cases {
        if case.diff_nginx == Some(false) || case.allow_nginx_divergence.is_some() {
            continue;
        }
        let resp =
            send_raw_http1(oracle.listen_addr, &case.request, DEFAULT_REQUEST_TIMEOUT).await?;
        let calls = upstreams.drain_all_captured().await;
        verify_case_expectations(&suite.suite, case, &resp, &calls)?;
        report.runtime_cases_passed = report.runtime_cases_passed.saturating_add(1);
    }

    drop(oracle);
    upstreams.shutdown().await;
    Ok(report)
}

/// Resolves the compiled `nginora` CLI binary if available in `NGINORA_BIN` or the Cargo target
/// directory adjacent to the running test executable.
#[must_use]
pub fn locate_nginora_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("NGINORA_BIN") {
        let path = PathBuf::from(explicit.trim());
        if path.is_file() {
            return Some(path);
        }
    }

    let exe = std::env::current_exe().ok()?;
    let deps_or_debug = exe.parent()?;
    let candidate_direct = deps_or_debug.join("nginora");
    if candidate_direct.is_file() {
        return Some(candidate_direct);
    }
    let parent = deps_or_debug.parent()?;
    let candidate_parent = parent.join("nginora");
    if candidate_parent.is_file() {
        return Some(candidate_parent);
    }
    None
}

/// Ensures the `nginora` CLI binary is available, linking `nginora-cli` offline into the current
/// Cargo target directory if `cargo test` was invoked for an individual package/test target before
/// `cargo build --bin nginora`.
///
/// # Errors
///
/// Returns [`ConformanceError::Process`] if `nginora` is neither pre-built nor buildable offline.
pub fn ensure_nginora_binary() -> Result<PathBuf, ConformanceError> {
    if let Some(found) = locate_nginora_binary() {
        return Ok(found);
    }

    let workspace_manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
        .join("Cargo.toml");

    // Current test binary lives at `<target_dir>/<profile>/deps/<test_bin>`
    let maybe_target_dir = std::env::current_exe().ok().and_then(|exe| {
        exe.parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(Path::to_path_buf)
    });

    let cargo_bin = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut cmd = Command::new(&cargo_bin);
    cmd.arg("build")
        .arg("--manifest-path")
        .arg(&workspace_manifest)
        .arg("-p")
        .arg("nginora-cli")
        .arg("--bin")
        .arg("nginora")
        .arg("--offline");

    if let Some(ref tdir) = maybe_target_dir {
        cmd.env("CARGO_TARGET_DIR", tdir);
    }

    let out = cmd.output().map_err(|e| {
        ConformanceError::Process(format!(
            "failed to invoke `{cargo_bin} build --bin nginora`: {e}"
        ))
    })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(ConformanceError::Process(format!(
            "`cargo build --bin nginora --offline` failed: {stderr}"
        )));
    }

    locate_nginora_binary().ok_or_else(|| {
        ConformanceError::Process(
            "built `nginora` binary, but could not locate it in target directory".to_owned(),
        )
    })
}

/// Live `nginora` child process managed via RAII (`Drop` terminates and reaps the child).
pub struct RunningNginoraProcess {
    /// Primary HTTP listener address bound by Nginora.
    pub listen_addr: SocketAddr,
    /// Temporary workspace containing `nginora.conf`, `nginora.pid`, and logs.
    pub tempdir: TempDir,
    /// Path to `nginora.conf` (writable for live `SIGHUP` / `SIGUSR2` reload tests).
    pub conf_path: PathBuf,
    /// Path to `nginora.pid`.
    pub pid_path: PathBuf,
    child: Child,
}

impl RunningNginoraProcess {
    /// Spawns `nginora_bin -c <conf>` with `rendered_conf` and waits for `listen_addr` to accept
    /// TCP connections.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError`] if `-t` validation fails, spawning fails, or readiness times out.
    pub async fn start(
        nginora_bin: &Path,
        suite_name: &str,
        rendered_conf: &str,
        listen_addr: SocketAddr,
        acme_http01_challenges: &BTreeMap<String, String>,
    ) -> Result<Self, ConformanceError> {
        let tempdir = TempDir::new()?;
        let conf_path = tempdir.path().join("nginora.conf");
        let pid_path = tempdir.path().join("nginora.pid");
        let acme_seed_path = tempdir.path().join("acme-http01-seed.json");

        std::fs::write(&conf_path, rendered_conf)?;
        if !acme_http01_challenges.is_empty() {
            let seed_json = serde_json::to_vec(acme_http01_challenges)?;
            std::fs::write(&acme_seed_path, seed_json)?;
        }

        let test_out = Command::new(nginora_bin)
            .arg("-t")
            .arg("-c")
            .arg(&conf_path)
            .output()
            .map_err(|e| {
                ConformanceError::Process(format!(
                    "failed to execute `{} -t`: {e}",
                    nginora_bin.display()
                ))
            })?;

        if !test_out.status.success() {
            let stderr = String::from_utf8_lossy(&test_out.stderr);
            let stdout = String::from_utf8_lossy(&test_out.stdout);
            return Err(ConformanceError::ConfigValidation {
                suite: suite_name.to_owned(),
                detail: format!("`nginora -t` exited non-zero: {stderr}{stdout}"),
            });
        }

        let stderr_log = std::fs::File::create(tempdir.path().join("nginora-stderr.log"))?;
        let mut cmd = Command::new(nginora_bin);
        cmd.arg("-c")
            .arg(&conf_path)
            .arg("-g")
            .arg(format!("daemon off; pid {};", pid_path.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log));

        if !acme_http01_challenges.is_empty() {
            cmd.env("NGINORA_ACME_HTTP01_SEED_FILE", &acme_seed_path);
        }

        let mut child = cmd.spawn().map_err(|e| {
            ConformanceError::Process(format!("failed to spawn `{}`: {e}", nginora_bin.display()))
        })?;

        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            if TcpStream::connect(listen_addr).await.is_ok() {
                break;
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(ConformanceError::Process(format!(
                    "`nginora` exited prematurely ({status}) while starting `{suite_name}`"
                )));
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ConformanceError::Timeout(format!(
                    "`nginora` did not bind {listen_addr} within 4s for `{suite_name}`"
                )));
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        Ok(Self {
            listen_addr,
            tempdir,
            conf_path,
            pid_path,
            child,
        })
    }

    /// Returns the OS PID of the spawned `nginora` child process.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Checks whether the spawned process is still alive (`Ok(None)` = alive).
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError::Io`] if polling child status fails.
    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, ConformanceError> {
        Ok(self.child.try_wait()?)
    }
}

impl Drop for RunningNginoraProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs a complete [`ConformanceSuite`] against Nginora (and differentially against official
/// `nginx` when `suite.diff_nginx && is_diff_nginx_enabled()`).
///
/// # Errors
///
/// Returns [`ConformanceError`] on compile check failure, assertion failure, or unregistered
/// differential divergence.
pub async fn run_conformance_suite(
    suite: &ConformanceSuite,
    nginora_bin: &Path,
    allowlist: &DifferentialAllowlist,
) -> Result<SuiteRunReport, ConformanceError> {
    let mut report = SuiteRunReport {
        suites_run: 1,
        ..SuiteRunReport::default()
    };

    if !suite.compile_error_cases.is_empty() {
        report.compile_cases_passed =
            verify_compile_error_cases(&suite.suite, &suite.compile_error_cases)?;
    }

    if suite.cases.is_empty() || suite.nginx_conf.trim().is_empty() {
        return Ok(report);
    }

    let upstreams = MockUpstreamCluster::start(&suite.upstreams).await?;
    let ngn_temp = TempDir::new()?;
    let ngn_addr = allocate_ephemeral_loopback_addr()?;
    let ngn_conf = render_conf_template(&suite.nginx_conf, ngn_addr, ngn_temp.path(), &upstreams);

    let ngn_proc = RunningNginoraProcess::start(
        nginora_bin,
        &suite.suite,
        &ngn_conf,
        ngn_addr,
        &suite.acme_http01_challenges,
    )
    .await?;

    let suite_wants_diff =
        suite.diff_nginx && suite.allow_nginx_divergence.is_none() && is_diff_nginx_enabled();

    let maybe_nginx = if suite_wants_diff {
        let ngx_temp = TempDir::new()?;
        let ngx_addr = allocate_ephemeral_loopback_addr()?;
        let ngx_conf =
            render_conf_template(&suite.nginx_conf, ngx_addr, ngx_temp.path(), &upstreams);
        Some((
            ngx_temp,
            RunningNginxOracle::start(&suite.suite, &ngx_conf, ngx_addr).await?,
        ))
    } else {
        None
    };

    let _ = upstreams.drain_all_captured().await;

    for case in &suite.cases {
        let mut req = case.request.clone();
        if let Some(ref cip) = req.client_ip {
            if !req
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("x-forwarded-for"))
            {
                req.headers
                    .insert("X-Forwarded-For".to_owned(), cip.clone());
            }
        }

        let ngn_resp = send_raw_http1(ngn_proc.listen_addr, &req, DEFAULT_REQUEST_TIMEOUT).await?;
        let ngn_calls = upstreams.drain_all_captured().await;
        verify_case_expectations(&suite.suite, case, &ngn_resp, &ngn_calls)?;
        report.runtime_cases_passed = report.runtime_cases_passed.saturating_add(1);

        let case_wants_diff =
            case.diff_nginx.unwrap_or(true) && case.allow_nginx_divergence.is_none();

        if case_wants_diff {
            if let Some((_, ngx_oracle)) = &maybe_nginx {
                let ngx_resp =
                    send_raw_http1(ngx_oracle.listen_addr, &req, DEFAULT_REQUEST_TIMEOUT).await?;
                let ngx_calls = upstreams.drain_all_captured().await;
                assert_differential_parity(
                    &suite.suite,
                    &case.id,
                    &ngn_resp,
                    &ngn_calls,
                    &ngx_resp,
                    &ngx_calls,
                    allowlist,
                )?;
                report.differential_cases_passed =
                    report.differential_cases_passed.saturating_add(1);
            }
        }
    }

    drop(maybe_nginx);
    drop(ngn_proc);
    upstreams.shutdown().await;
    Ok(report)
}
