#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Declarative Nginx behavioral conformance test harness and differential `nginx:stable` oracle.
//!
//! Provides:
//! - [`schema`]: YAML fixture deserialization and deterministic suite discovery (`examples/conformance/`, `tests/conformance/`).
//! - [`mock_upstream`]: Self-contained async HTTP/1.1, WebSocket, SSE, and pure-Rust FastCGI v1 mock echo servers.
//! - [`client`]: Wire-exact raw HTTP/1.1 test client preserving `%2F`, double slashes, and custom `Host` headers.
//! - [`allowlist`]: Built-in and TOML-backed differential divergence registry (`SPECS.md` / `docs/TESTING_STRATEGY.md`).
//! - [`nginx_oracle`]: Isolated sandbox-safe `/opt/homebrew/bin/nginx` (`NGINORA_NGINX_BIN`) differential runner.
//! - [`runner`]: Expectation assertion engine, negative compile-error checker, and suite orchestrator.

pub mod allowlist;
pub mod client;
pub mod error;
pub mod mock_upstream;
pub mod nginx_oracle;
pub mod runner;
pub mod schema;

pub use allowlist::{AllowlistEntry, BUILTIN_ALLOWLIST_TOML, DifferentialAllowlist};
pub use client::{RawHttpResponse, send_raw_http1};
pub use error::ConformanceError;
pub use mock_upstream::{EchoPayload, MockUpstreamCluster, RunningMockUpstream};
pub use nginora_config::NginoraConfig;
pub use nginora_proxy::RuntimeSnapshot;
pub use nginx_oracle::{
    DEFAULT_NGINX_BIN, RunningNginxOracle, allocate_ephemeral_loopback_addr,
    assert_differential_parity, is_diff_nginx_enabled, resolve_nginx_bin, run_nginx_config_test,
};
pub use runner::{
    DEFAULT_REQUEST_TIMEOUT, RunningNginoraProcess, SuiteRunReport, ensure_nginora_binary,
    is_binary_fresh, locate_nginora_binary, materialize_suite_filesystem, render_conf_template,
    run_conformance_suite, run_suite_against_nginx_only, verify_case_expectations,
    verify_compile_error_cases,
};
pub use schema::{
    CaseExpectation, CaseRequest, CompileErrorCase, ConformanceCase, ConformanceSuite,
    ExpectedUpstreamCall, MockUpstreamSpec, UpstreamMode, UpstreamProtocol, discover_suites,
    load_suite_from_path, load_suite_from_str,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    fn workspace_root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."))
    }

    #[test]
    fn builtin_allowlist_and_example_fixture_load_cleanly() -> Result<(), ConformanceError> {
        let allowlist = DifferentialAllowlist::load_workspace(workspace_root())?;
        if allowlist.len() < 3 {
            return Err(ConformanceError::ConfigValidation {
                suite: "allowlist".to_owned(),
                detail: "expected >= 3 built-in allowlist entries".to_owned(),
            });
        }

        let example_yaml = workspace_root().join("examples/conformance/location-precedence.yaml");
        let suite = load_suite_from_path(&example_yaml)?;
        if suite.suite != "location-precedence-and-proxy-pass-uri"
            || !suite.diff_nginx
            || suite.cases.len() != 7
        {
            return Err(ConformanceError::ConfigValidation {
                suite: suite.suite,
                detail:
                    "unexpected parsed metadata from examples/conformance/location-precedence.yaml"
                        .to_owned(),
            });
        }
        Ok(())
    }

    #[tokio::test]
    async fn mock_http1_echo_preserves_wire_raw_uri_and_headers() -> Result<(), ConformanceError> {
        let up = RunningMockUpstream::spawn(
            "echo_unit".to_owned(),
            MockUpstreamSpec {
                protocol: UpstreamProtocol::Http1,
                mode: UpstreamMode::EchoJson,
                ..MockUpstreamSpec::default()
            },
        )
        .await?;

        let mut hdrs = BTreeMap::new();
        hdrs.insert("X-Test-Token".to_owned(), "abc-123".to_owned());

        let req = CaseRequest {
            method: "POST".to_owned(),
            host: Some("EXAMPLE.TEST:8080".to_owned()),
            raw_uri: "/api/a%2Fb//double?k=1".to_owned(),
            http_version: None,
            client_ip: None,
            headers: hdrs,
            body: Some("{\"ping\":true}".to_owned()),
            tls_sni: None,
        };

        let resp = send_raw_http1(up.addr, &req, Duration::from_secs(2)).await?;
        let captured = up.drain_captured().await;
        up.shutdown().await;

        let case = ConformanceCase {
            id: "raw-uri-echo".to_owned(),
            diff_nginx: None,
            allow_nginx_divergence: None,
            request: req,
            expect: CaseExpectation {
                status: Some(200),
                upstream_received: Some(ExpectedUpstreamCall {
                    upstream: "echo_unit".to_owned(),
                    method: Some("POST".to_owned()),
                    raw_uri: Some("/api/a%2Fb//double?k=1".to_owned()),
                    headers: BTreeMap::from([
                        ("host".to_owned(), "EXAMPLE.TEST:8080".to_owned()),
                        ("x-test-token".to_owned(), "abc-123".to_owned()),
                    ]),
                    params: BTreeMap::new(),
                    headers_absent: Vec::new(),
                    body_exact: Some("{\"ping\":true}".to_owned()),
                    body_contains: None,
                }),
                ..CaseExpectation::default()
            },
        };

        verify_case_expectations("unit-http1", &case, &resp, &captured)
    }

    #[tokio::test]
    async fn mock_fastcgi_responder_handles_keep_conn_and_stdin() -> Result<(), ConformanceError> {
        let fcgi = RunningMockUpstream::spawn(
            "php_unit".to_owned(),
            MockUpstreamSpec {
                protocol: UpstreamProtocol::Fastcgi,
                mode: UpstreamMode::EchoFastcgi,
                ..MockUpstreamSpec::default()
            },
        )
        .await?;

        let mut stream = TcpStream::connect(fcgi.addr).await?;
        // Send FCGI_BEGIN_REQUEST (req_id=1, role=FCGI_RESPONDER=1, flags=FCGI_KEEP_CONN=1)
        let begin_rec: [u8; 16] = [
            1, 1, 0, 1, 0, 8, 0, 0, // header
            0, 1, 1, 0, 0, 0, 0, 0, // role=1, flags=1 (KEEP_CONN)
        ];
        stream.write_all(&begin_rec).await?;

        // Encode two FCGI_PARAMS: REQUEST_METHOD=POST, REQUEST_URI=/app.php?x=1
        let mut params_payload = Vec::new();
        for (k, v) in [
            (&b"REQUEST_METHOD"[..], &b"POST"[..]),
            (&b"REQUEST_URI"[..], &b"/app.php?x=1"[..]),
        ] {
            params_payload.push(u8::try_from(k.len()).unwrap_or(0));
            params_payload.push(u8::try_from(v.len()).unwrap_or(0));
            params_payload.extend_from_slice(k);
            params_payload.extend_from_slice(v);
        }
        let [plen_hi, plen_lo] = u16::try_from(params_payload.len())
            .unwrap_or(0)
            .to_be_bytes();
        stream
            .write_all(&[1, 4, 0, 1, plen_hi, plen_lo, 0, 0])
            .await?;
        stream.write_all(&params_payload).await?;
        // Empty FCGI_PARAMS terminator
        stream.write_all(&[1, 4, 0, 1, 0, 0, 0, 0]).await?;

        // FCGI_STDIN body `"hello"` + empty FCGI_STDIN terminator
        stream.write_all(&[1, 5, 0, 1, 0, 5, 0, 0]).await?;
        stream.write_all(b"hello").await?;
        stream.write_all(&[1, 5, 0, 1, 0, 0, 0, 0]).await?;
        stream.flush().await?;

        // Read response records until FCGI_END_REQUEST (type 3)
        let mut stdout_acc = Vec::new();
        let mut hdr = [0_u8; 8];
        loop {
            stream.read_exact(&mut hdr).await?;
            let rtype = hdr.get(1).copied().unwrap_or(0);
            let clen = usize::from(u16::from_be_bytes([
                hdr.get(4).copied().unwrap_or(0),
                hdr.get(5).copied().unwrap_or(0),
            ]));
            let pad = usize::from(hdr.get(6).copied().unwrap_or(0));
            let mut body = vec![0_u8; clen];
            if clen > 0 {
                stream.read_exact(&mut body).await?;
            }
            if pad > 0 {
                let mut pbuf = vec![0_u8; pad];
                stream.read_exact(&mut pbuf).await?;
            }
            if rtype == 6 && clen > 0 {
                stdout_acc.extend_from_slice(&body);
            } else if rtype == 3 {
                break;
            }
        }

        let captured = fcgi.drain_captured().await;
        fcgi.shutdown().await;

        let out_str = String::from_utf8_lossy(&stdout_acc);
        if !out_str.contains("Status: 200 OK")
            || !out_str.contains("X-FastCGI-Mock: ok")
            || captured.len() != 1
        {
            return Err(ConformanceError::Protocol(format!(
                "unexpected FastCGI mock output: {out_str}"
            )));
        }
        Ok(())
    }

    #[tokio::test]
    async fn run_all_discovered_yaml_conformance_and_differential_suites()
    -> Result<(), ConformanceError> {
        let root = workspace_root();
        let examples_dir = root.join("examples/conformance");
        let tests_dir = root.join("tests/conformance");
        let allowlist = DifferentialAllowlist::load_workspace(root)?;
        let suites = discover_suites(&[examples_dir.as_path(), tests_dir.as_path()])?;

        if suites.is_empty() {
            return Err(ConformanceError::ConfigValidation {
                suite: "discovery".to_owned(),
                detail: "no YAML conformance suites discovered".to_owned(),
            });
        }

        let ngn_bin = ensure_nginora_binary()?;

        let mut totals = SuiteRunReport::default();
        let mut failures = Vec::new();
        for (path, suite) in &suites {
            match run_conformance_suite(suite, &ngn_bin, &allowlist).await {
                Ok(rep) => totals.merge(&rep),
                Err(err) => failures.push(format!("{}: {err}", path.display())),
            }
        }

        if !failures.is_empty() {
            return Err(ConformanceError::ConfigValidation {
                suite: "all-suites".to_owned(),
                detail: failures.join("\n"),
            });
        }

        println!(
            "[nginora-conformance] suites={} compile_cases={} runtime_cases={} differential_cases={}",
            totals.suites_run,
            totals.compile_cases_passed,
            totals.runtime_cases_passed,
            totals.differential_cases_passed,
        );
        Ok(())
    }
}
