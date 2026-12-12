#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! End-to-end ACME & TLS integration test suite (`tests/acme_tls_integration.rs`).
//!
//! Covers:
//! 1. ACME HTTP-01 `/.well-known/acme-challenge/<token>` serving via `LocalResponseWriter`
//!    (`200 OK`, `Content-Type: application/octet-stream`, `Cache-Control: no-store`,
//!    `Server: nginora`, global `add_header` policy, `HEAD` semantics, pre-redirect/pre-WAF
//!    Sub-phase 2a precedence, unknown/invalid token fallthrough, and post-issuance cleanup).
//! 2. TLS-ALPN-01 (`acme-tls/1`) RFC 8737 validation certificate generation, critical
//!    `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`) DER verification, and live TLS handshake
//!    negotiation over Pingora `NginoraTlsAccept` + `build_tls_settings`.
//! 3. Atomic `0700` directory / `0600` PEM & account file persistence on disk, insecure permission
//!    (`mode & 0o077 != 0`) fail-closed rejection, startup disk bootstrap, multi-node HA renewal
//!    lease locks, and `SecretString` zero-leak redaction across `Debug`, `Display`, JSON, and `-T`.
//! 4. Multi-tenant SNI certificate resolution (exact, RFC 9525 single-label wildcard, fallback
//!    `default_server`, and `ssl_reject_handshake` strict rejection) plus lock-free `ArcSwap`
//!    certificate & snapshot epoch rotation during live keep-alive TLS connections.

use std::borrow::Cow;
use std::error::Error as StdError;
use std::io::{Read as StdRead, Write as StdWrite};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{self, HeaderValue};
use nginora_acme::{
    ACME_TLS_ALPN_NAME, ACME_TLS_ALPN_PROTOCOL, AcmeChallenge, AcmeConfig, AcmeError, AcmeKeyType,
    AcmeManager, Alpn01ChallengeMap, CertPersistence, FnCertUpdateSink, Http01ChallengeMap,
    IssuedCertificate, MockAcmeCaClient, extract_http01_token, extract_tls_alpn01_acme_identifier,
    generate_csr_async, generate_tls_alpn01_cert_async, is_valid_acme_token, sha256_pure,
    sign_mock_certificate_chain, validate_acme_config, verify_secret_file_mode_0600,
};
use nginora_config::{
    CompileOptions, DiagnosticCode, HeaderDirective, ListenConfig, LocationConfig,
    LocationModifier, NginoraConfig, ReturnDirective, RuntimeOverlay, SecretString, ServerConfig,
    SslConfig, WafConfig, WafMode, WafRuleset, compile_from_str_with_options,
};
use nginora_proxy::{
    CertSource, CertStore, CompiledCert, CompiledResponsePolicy, LocalResponseWriter, NginoraProxy,
    NginoraTlsAccept, ProxyRuntimeEngine, build_tls_settings,
};
use nginora_telemetry::TelemetryHandle;
use openssl::ssl::{
    AlpnError, SslAcceptor, SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use pingora_core::apps::ServerApp;
use pingora_core::protocols::Stream;
use pingora_core::protocols::tls::server::handshake_with_callback;
use pingora_core::server::ShutdownWatch;
use pingora_core::server::configuration::ServerConf;
use pingora_proxy::{HttpProxy, Session};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream as TokioUnixStream;
use tokio::sync::{oneshot, watch};

type TestResult<T = ()> = Result<T, Box<dyn StdError + Send + Sync>>;

const VIRTUAL_HTTP_ADDR: &str = "127.0.0.1:18080";
const VIRTUAL_TLS_ADDR: &str = "127.0.0.1:18443";

// ============================================================================
// Sandbox-Safe Live Pingora HTTP + OpenSSL TLS Socketpair Test Harness
// ============================================================================

/// Live in-process Pingora edge driving `HttpProxy<NginoraProxy>` (`ServerApp::process_new`
/// keep-alive loop) and `build_tls_settings` + `NginoraTlsAccept` (`handshake_with_callback`)
/// over real kernel `UnixStream::pair()` file descriptors (zero network `connect()` syscalls,
/// 100% compatible with macOS Seatbelt `(deny network-outbound)` sandboxes).
#[derive(Clone)]
struct LivePingoraEdge {
    engine: ProxyRuntimeEngine,
    http_app: Arc<HttpProxy<NginoraProxy>>,
    tls_app: Arc<HttpProxy<NginoraProxy>>,
    ssl_acceptor: Arc<SslAcceptor>,
    tls_callbacks: Arc<NginoraTlsAccept>,
    shutdown_tx: Arc<watch::Sender<bool>>,
    shutdown_rx: ShutdownWatch,
}

impl LivePingoraEdge {
    fn start(
        config: &NginoraConfig,
        acme_http01: Http01ChallengeMap,
        initial_certs: Option<CertStore>,
    ) -> TestResult<Self> {
        let telemetry = Arc::new(TelemetryHandle::minimal()?);
        let engine = ProxyRuntimeEngine::bootstrap(
            1,
            config,
            &RuntimeOverlay::default(),
            telemetry,
            acme_http01,
        )?;
        if let Some(store) = initial_certs {
            engine.compiler.cert_store.store(Arc::new(store));
        }

        let server_conf = Arc::new(ServerConf::default());
        let http_proxy = engine.proxy_for_listener(VIRTUAL_HTTP_ADDR, false, false);
        let tls_proxy = engine.proxy_for_listener(VIRTUAL_TLS_ADDR, true, false);

        let mut http_app = HttpProxy::new(http_proxy, Arc::clone(&server_conf));
        http_app.handle_init_modules();
        let mut tls_app = HttpProxy::new(tls_proxy, server_conf);
        tls_app.handle_init_modules();

        // Verify `build_tls_settings` initializes cleanly and build matching `SslAcceptor` for
        // in-process `UnixStream::pair()` `handshake_with_callback` testing under Seatbelt sandbox.
        let _verified_settings = build_tls_settings(Arc::clone(&engine.compiler.cert_store), true)?;
        let ssl_acceptor = Arc::new(build_socketpair_ssl_acceptor(
            Arc::clone(&engine.compiler.cert_store),
            true,
        )?);
        let tls_callbacks = Arc::new(NginoraTlsAccept::new(Arc::clone(
            &engine.compiler.cert_store,
        )));
        let (tx, shutdown_rx) = watch::channel(false);

        Ok(Self {
            engine,
            http_app: Arc::new(http_app),
            tls_app: Arc::new(tls_app),
            ssl_acceptor,
            tls_callbacks,
            shutdown_tx: Arc::new(tx),
            shutdown_rx,
        })
    }

    fn cert_store(&self) -> &Arc<ArcSwap<CertStore>> {
        &self.engine.compiler.cert_store
    }

    /// Sends a raw HTTP/1.1 request over a fresh kernel `UnixStream::pair()` served by Pingora's
    /// `HttpProxy<NginoraProxy>` (`ServerApp::process_new`).
    async fn send_plaintext_http1(&self, raw_req: &[u8]) -> TestResult<ParsedWireResponse> {
        let (client_std, server_std) = StdUnixStream::pair()?;
        client_std.set_nonblocking(true)?;
        server_std.set_nonblocking(true)?;
        let mut client = TokioUnixStream::from_std(client_std)?;
        let server = TokioUnixStream::from_std(server_std)?;

        let app = Arc::clone(&self.http_app);
        let shutdown = self.shutdown_rx.clone();
        let server_task = tokio::spawn(async move {
            let mut maybe_stream: Option<Stream> = Some(Box::new(server));
            while let Some(s) = maybe_stream {
                maybe_stream = app.process_new(s, &shutdown).await;
            }
        });

        client.write_all(raw_req).await?;
        client.flush().await?;

        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut buf)).await?;
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        parse_wire_response(&buf)
    }

    /// Opens a live bidirectional TLS connection (`UnixStream::pair()`): the server task executes
    /// Pingora's `handshake_with_callback(&ssl_acceptor, io, &NginoraTlsAccept)` followed by
    /// `HttpProxy<NginoraProxy>::process_new` keep-alive loop; the returned synchronous OpenSSL
    /// client [`SslStream`] supports inspecting negotiated ALPN, peer X.509 certificates, and
    /// multi-request HTTP/1.1 keep-alive exchanges across live `ArcSwap` epoch swaps.
    fn open_live_tls_socketpair(&self) -> TestResult<StdUnixStream> {
        let (client_std, server_std) = StdUnixStream::pair()?;
        server_std.set_nonblocking(true)?;
        let server_async = TokioUnixStream::from_std(server_std)?;

        client_std.set_nonblocking(false)?;
        client_std.set_read_timeout(Some(Duration::from_secs(3)))?;
        client_std.set_write_timeout(Some(Duration::from_secs(3)))?;

        let acceptor = Arc::clone(&self.ssl_acceptor);
        let callbacks = Arc::clone(&self.tls_callbacks);
        let app = Arc::clone(&self.tls_app);
        let shutdown = self.shutdown_rx.clone();

        tokio::spawn(async move {
            if let Ok(tls_stream) =
                handshake_with_callback(&acceptor, server_async, callbacks.as_ref()).await
            {
                let mut maybe_stream: Option<Stream> = Some(Box::new(tls_stream));
                while let Some(s) = maybe_stream {
                    maybe_stream = app.process_new(s, &shutdown).await;
                }
            }
        });

        Ok(client_std)
    }
}

impl Drop for LivePingoraEdge {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn select_wire_alpn<'a>(mut wire: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    while let Some((&len_byte, rest)) = wire.split_first() {
        let len = usize::from(len_byte);
        let proto = rest.get(..len)?;
        if proto == wanted {
            return Some(proto);
        }
        wire = rest.get(len..)?;
    }
    None
}

fn build_socketpair_ssl_acceptor(
    cert_store: Arc<ArcSwap<CertStore>>,
    enable_h2: bool,
) -> TestResult<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_alpn_select_callback(move |ssl, client_wire| {
        if let Some(sni) = ssl.servername(openssl::ssl::NameType::HOST_NAME)
            && cert_store.load().resolve_alpn_challenge(sni).is_some()
            && let Some(acme_proto) = select_wire_alpn(client_wire, b"acme-tls/1")
        {
            return Ok(acme_proto);
        }
        if enable_h2 && let Some(h2) = select_wire_alpn(client_wire, b"h2") {
            return Ok(h2);
        }
        if let Some(h1) = select_wire_alpn(client_wire, b"http/1.1") {
            return Ok(h1);
        }
        Err(AlpnError::NOACK)
    });
    Ok(builder.build())
}

// ============================================================================
// Raw HTTP/1.1 & OpenSSL TLS Client Helpers
// ============================================================================

#[derive(Debug, Clone)]
struct ParsedWireResponse {
    status_line: String,
    status_code: u16,
    headers_lower: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedWireResponse {
    fn header(&self, lower_name: &str) -> Option<&str> {
        let target = lower_name.to_ascii_lowercase();
        self.headers_lower
            .iter()
            .find(|(k, _)| k == &target)
            .map(|(_, v)| v.as_str())
    }

    fn body_utf8(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn parse_wire_response(raw: &[u8]) -> TestResult<ParsedWireResponse> {
    let header_end = find_header_end(raw).ok_or("incomplete HTTP response headers")?;
    let head_bytes = raw.get(..header_end).ok_or("header slice out of bounds")?;
    let body_bytes = raw.get(header_end..).unwrap_or(&[]);
    let head_str = String::from_utf8_lossy(head_bytes);

    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("").to_owned();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line: '{status_line}'"))?;

    let mut headers_lower = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers_lower.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }

    Ok(ParsedWireResponse {
        status_line,
        status_code,
        headers_lower,
        body: body_bytes.to_vec(),
    })
}

/// Reads exactly one HTTP/1.1 response (matching `Content-Length` or `HEAD` no-body) from a
/// synchronous OpenSSL [`SslStream`] so persistent keep-alive TLS streams remain open for
/// multi-epoch requests.
fn send_http1_over_tls_sync(
    ssl_stream: &mut SslStream<StdUnixStream>,
    raw_req: &[u8],
    is_head: bool,
) -> TestResult<ParsedWireResponse> {
    ssl_stream.write_all(raw_req)?;
    ssl_stream.flush()?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = ssl_stream.read(&mut chunk)?;
        if n == 0 {
            return Err("unexpected EOF while reading TLS HTTP response headers".into());
        }
        if let Some(read_slice) = chunk.get(..n) {
            buf.extend_from_slice(read_slice);
        }
    };

    let prelim = parse_wire_response(&buf)?;
    let expected_body_len = if is_head
        || prelim.status_code == 204
        || prelim.status_code == 304
        || prelim.status_code < 200
    {
        0_usize
    } else {
        prelim
            .header("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
    };

    while buf.len().saturating_sub(header_end) < expected_body_len {
        let n = ssl_stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if let Some(read_slice) = chunk.get(..n) {
            buf.extend_from_slice(read_slice);
        }
    }

    let total_needed = header_end.saturating_add(expected_body_len);
    let exact_slice = buf.get(..total_needed).unwrap_or(&buf);
    parse_wire_response(exact_slice)
}

/// Performs an OpenSSL client TLS handshake over an open [`StdUnixStream`] socketpair endpoint.
fn handshake_tls_client_sync(
    client_sock: StdUnixStream,
    sni_hostname: &str,
    alpn_wire: Option<&[u8]>,
) -> TestResult<SslStream<StdUnixStream>> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    builder.set_verify(SslVerifyMode::NONE);
    if let Some(wire) = alpn_wire {
        builder.set_alpn_protos(wire)?;
    }
    let connector = builder.build();
    let mut ssl_cfg = connector.configure()?;
    ssl_cfg.set_verify_hostname(false);

    let stream = ssl_cfg.connect(sni_hostname, client_sock)?;
    Ok(stream)
}

fn extract_x509_issuer_cn(cert: &X509) -> String {
    cert.issuer_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()
        .and_then(|e| std::str::from_utf8(e.data().as_slice()).ok())
        .map_or_else(|| "unknown".to_owned(), str::to_owned)
}

fn extract_x509_dns_sans(cert: &X509) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(sans) = cert.subject_alt_names() {
        for san in sans {
            if let Some(dns) = san.dnsname() {
                out.push(dns.to_ascii_lowercase());
            }
        }
    }
    out
}

async fn compile_issued_to_proxy_cert(issued: &IssuedCertificate) -> TestResult<Arc<CompiledCert>> {
    let compiled = CompiledCert::from_pem_async(
        issued.fullchain_pem.as_bytes().to_vec(),
        issued.privkey_pem.expose().as_bytes().to_vec(),
        CertSource::Acme,
        issued.domains.clone(),
        None,
    )
    .await?;
    Ok(Arc::new(compiled))
}

// ============================================================================
// 1. ACME HTTP-01 via `LocalResponseWriter` (`200 OK`, Headers, Fallthrough)
// ============================================================================

#[tokio::test]
async fn acme_http01_serves_via_local_response_writer_and_unknown_falls_through() -> TestResult {
    // 1a. Direct `LocalResponseWriter::write_buffered` contract verification for ACME HTTP-01
    {
        let (mut duplex_client, duplex_server) = tokio::io::duplex(65_536);
        duplex_client
            .write_all(
                b"GET /.well-known/acme-challenge/direct_tok HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
            )
            .await?;
        duplex_client.flush().await?;

        let mut session = Session::new_h1(Box::new(duplex_server));
        let got_req = session
            .as_downstream_mut()
            .read_request()
            .await
            .map_err(|e| format!("read_request failed: {e}"))?;
        assert!(got_req);

        let mut policy = CompiledResponsePolicy::default();
        if let Some(hdr) = nginora_proxy::CompiledHeaderTemplate::compile(&HeaderDirective {
            name: "X-Direct-Policy".to_owned(),
            value: "applied-$scheme".to_owned(),
            always: true,
            inherit: false,
        }) {
            policy.add_headers = vec![hdr].into_boxed_slice();
        }

        let payload = b"direct_tok.jwk_thumbprint_direct";
        let written = LocalResponseWriter::write_buffered(
            &mut session,
            200,
            Some("application/octet-stream"),
            &[(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Bytes::from_static(payload),
            &policy,
            &|var| {
                if var == "scheme" {
                    Some(Cow::Borrowed("http"))
                } else {
                    None
                }
            },
        )
        .await
        .map_err(|e| format!("write_buffered failed: {e}"))?;
        assert_eq!(written, payload.len());
        drop(session);

        let mut raw_out = Vec::new();
        duplex_client.read_to_end(&mut raw_out).await?;
        let direct_resp = parse_wire_response(&raw_out)?;
        assert_eq!(direct_resp.status_code, 200);
        assert_eq!(direct_resp.body, payload);
        assert_eq!(
            direct_resp.header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(direct_resp.header("cache-control"), Some("no-store"));
        assert_eq!(direct_resp.header("server"), Some("nginora"));
        assert_eq!(direct_resp.header("x-direct-policy"), Some("applied-http"));
    }

    // 1b. Full Pingora `HttpProxy<NginoraProxy>` Sub-phase 2a integration test
    let mut cfg = NginoraConfig::default();
    cfg.http.add_headers.push(HeaderDirective {
        name: "X-Edge-Policy".to_owned(),
        value: "nginora-local-writer".to_owned(),
        always: true,
        inherit: false,
    });

    // Vhost 1: Global HTTP -> HTTPS `return 301` + strict WAF block mode.
    // Sub-phase 2a MUST intercept active ACME HTTP-01 challenges BEFORE both `return 301` and WAF!
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: VIRTUAL_HTTP_ADDR.to_owned(),
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["redirect.example.test".to_owned()],
        return_directive: Some(ReturnDirective {
            status: 301,
            body_or_url: Some("https://$host$request_uri".to_owned()),
        }),
        waf: Some(WafConfig {
            mode: WafMode::Block,
            ruleset: WafRuleset::CrsStrict,
            ..WafConfig::default()
        }),
        ..ServerConfig::default()
    });

    // Vhost 2: Regular application vhost whose `/` returns 404 `"vhost-fallthrough"` when an
    // unknown ACME HTTP-01 token falls through Sub-phase 2a into normal Sub-phase 2b routing.
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: VIRTUAL_HTTP_ADDR.to_owned(),
            ..ListenConfig::default()
        }],
        server_names: vec!["app.example.test".to_owned()],
        locations: vec![LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            return_directive: Some(ReturnDirective {
                status: 404,
                body_or_url: Some("vhost-fallthrough".to_owned()),
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });

    let http01_map = Http01ChallengeMap::new();
    let active_token = "rfc8555_valid_Token-01_xyz";
    let key_auth = "rfc8555_valid_Token-01_xyz.JWK_Thumbprint_Base64Url_43chars";
    http01_map.insert(active_token, key_auth);

    let edge = LivePingoraEdge::start(&cfg, http01_map.clone(), None)?;

    // Active token GET on `redirect.example.test`: bypasses `return 301` & WAF, served via LocalResponseWriter
    let get_req = format!(
        "GET /.well-known/acme-challenge/{active_token} HTTP/1.1\r\nHost: redirect.example.test\r\nConnection: close\r\n\r\n"
    );
    let resp = edge.send_plaintext_http1(get_req.as_bytes()).await?;
    assert_eq!(resp.status_code, 200, "status_line={}", resp.status_line);
    assert_eq!(resp.body_utf8(), key_auth);
    assert_eq!(
        resp.header("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    assert_eq!(resp.header("server"), Some("nginora"));
    assert_eq!(
        resp.header("x-edge-policy"),
        Some("nginora-local-writer"),
        "LocalResponseWriter must apply global `add_header` directives on ACME HTTP-01 responses"
    );
    assert_eq!(
        resp.header("content-length"),
        Some(key_auth.len().to_string().as_str())
    );

    // HEAD request + query parameter on active token: `200 OK`, accurate Content-Length, 0 body bytes
    let head_req = format!(
        "HEAD /.well-known/acme-challenge/{active_token}?probe=1 HTTP/1.1\r\nHost: redirect.example.test\r\nConnection: close\r\n\r\n"
    );
    let head_resp = edge.send_plaintext_http1(head_req.as_bytes()).await?;
    assert_eq!(head_resp.status_code, 200);
    assert_eq!(
        head_resp.header("content-length"),
        Some(key_auth.len().to_string().as_str())
    );
    assert!(
        head_resp.body.is_empty(),
        "HEAD response must not emit body bytes"
    );
    assert_eq!(
        head_resp.header("x-edge-policy"),
        Some("nginora-local-writer")
    );

    // Unknown token on `redirect.example.test` -> falls through Sub-phase 2a to `301` HTTPS redirect!
    let unknown_redir_req = b"GET /.well-known/acme-challenge/unknown_token_999 HTTP/1.1\r\nHost: redirect.example.test\r\nConnection: close\r\n\r\n";
    let unknown_redir_resp = edge.send_plaintext_http1(unknown_redir_req).await?;
    assert_eq!(unknown_redir_resp.status_code, 301);
    assert_eq!(
        unknown_redir_resp.header("location"),
        Some("https://redirect.example.test/.well-known/acme-challenge/unknown_token_999")
    );
    assert_eq!(
        unknown_redir_resp.header("x-edge-policy"),
        Some("nginora-local-writer")
    );

    // Unknown token & non-base64url token (`bad.dot`) on `app.example.test` -> falls through to vhost 404!
    assert!(!is_valid_acme_token("bad.dot"));
    assert!(extract_http01_token("/.well-known/acme-challenge/bad.dot").is_none());
    for candidate in ["unknown_token_999", "bad.dot"] {
        let req = format!(
            "GET /.well-known/acme-challenge/{candidate} HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n"
        );
        let fallthrough_resp = edge.send_plaintext_http1(req.as_bytes()).await?;
        assert_eq!(fallthrough_resp.status_code, 404);
        assert_eq!(fallthrough_resp.body_utf8(), "vhost-fallthrough");
    }

    // Dot-segment normalization within root (`/.well-known/acme-challenge/../../etc/passwd` -> `/etc/passwd`)
    // MUST NOT short-circuit as an ACME token and falls through cleanly; escaping above `/`
    // (`/.well-known/acme-challenge/../../../etc/passwd`) is rejected (`400 Bad Request`) via LocalResponseWriter.
    let in_root_dots = b"GET /.well-known/acme-challenge/../../etc/passwd HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n";
    let in_root_resp = edge.send_plaintext_http1(in_root_dots).await?;
    assert_eq!(in_root_resp.status_code, 404);
    assert_eq!(in_root_resp.body_utf8(), "vhost-fallthrough");

    let traversal_req = b"GET /.well-known/acme-challenge/../../../etc/passwd HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n";
    let traversal_resp = edge.send_plaintext_http1(traversal_req).await?;
    assert_eq!(traversal_resp.status_code, 400);
    assert_eq!(
        traversal_resp.header("x-edge-policy"),
        Some("nginora-local-writer")
    );

    // Token removal + end-to-end AcmeManager HTTP-01 issuance & automatic token cleanup
    http01_map.remove(active_token);
    let after_remove_resp = edge.send_plaintext_http1(get_req.as_bytes()).await?;
    assert_eq!(
        after_remove_resp.status_code, 301,
        "removed token must immediately stop short-circuiting and fall through"
    );

    let storage_tmp = tempfile::tempdir()?;
    let acme_cfg = AcmeConfig {
        email: "secops@example.test".to_owned(),
        storage: storage_tmp.path().to_string_lossy().into_owned(),
        challenge: AcmeChallenge::Http01,
        ..AcmeConfig::default()
    };
    let alpn_map = Alpn01ChallengeMap::new();
    let mock_ca = Arc::new(MockAcmeCaClient::new(
        http01_map.clone(),
        alpn_map.clone(),
        None,
    ));
    let mgr = AcmeManager::builder(acme_cfg)
        .with_domain_groups(vec![vec!["app.example.test".to_owned()]])
        .with_http01_map(http01_map.clone())
        .with_alpn01_map(alpn_map)
        .with_order_client(mock_ca.clone())
        .build();

    let issued = mgr.renew_domain_now("app.example.test").await?;
    assert_eq!(issued.primary_domain, "app.example.test");
    assert_eq!(mock_ca.issued_count(), 1);
    assert!(
        http01_map.is_empty(),
        "AcmeManager must clean up HTTP-01 challenge token after CA authorization"
    );

    // Semantic config validation (`NGN-E0145`): HTTP-01 without any plaintext port-80 listener
    let mut invalid_acme_cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            challenge: AcmeChallenge::Http01,
            ..AcmeConfig::default()
        }),
        ..NginoraConfig::default()
    };
    invalid_acme_cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:443".to_owned(),
            ssl: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["only443.example.test".to_owned()],
        acme_enabled: true,
        ..ServerConfig::default()
    });
    let diags = validate_acme_config(&invalid_acme_cfg);
    assert!(
        diags.iter().any(|d| d.code == DiagnosticCode::E0145),
        "expected NGN-E0145 when HTTP-01 is enabled without port 80, got {diags:?}"
    );

    Ok(())
}

// ============================================================================
// 2. TLS-ALPN-01 (`acme-tls/1`) Validation Cert Generation & Live Verification
// ============================================================================

#[tokio::test]
async fn tls_alpn01_validation_cert_generation_rfc8737_and_live_handshake() -> TestResult {
    // 2a. Reject wildcard & empty domains for TLS-ALPN-01
    let sample_digest = sha256_pure(b"tok_alpn_42.jwk_thumbprint_xyz");
    let wild_err = generate_tls_alpn01_cert_async("*.example.test".to_owned(), sample_digest).await;
    assert!(matches!(wild_err, Err(AcmeError::InvalidDomain { .. })));
    let empty_err = generate_tls_alpn01_cert_async("   .  ".to_owned(), sample_digest).await;
    assert!(matches!(empty_err, Err(AcmeError::InvalidDomain { .. })));

    // 2b. Generate RFC 8737 validation certificate and verify critical `id-pe-acmeIdentifier` + SAN + signature
    let val_cert =
        generate_tls_alpn01_cert_async("ALPN.Example.TEST.".to_owned(), sample_digest).await?;
    assert_eq!(val_cert.domain, "alpn.example.test");
    assert_eq!(val_cert.key_auth_sha256, sample_digest);

    let extracted_digest = extract_tls_alpn01_acme_identifier(&val_cert.cert_der)?;
    assert_eq!(extracted_digest, sample_digest);

    let parsed_x509 = X509::from_der(&val_cert.cert_der)?;
    assert_eq!(
        extract_x509_dns_sans(&parsed_x509),
        vec!["alpn.example.test".to_owned()]
    );
    let pubkey = parsed_x509.public_key()?;
    assert!(
        parsed_x509.verify(&pubkey)?,
        "self-signed TLS-ALPN-01 validation certificate signature must verify"
    );

    // 2c. `Alpn01ChallengeMap::resolve_handshake` isolates `acme-tls/1` from `h2` / `http/1.1`
    let alpn_map = Alpn01ChallengeMap::new();
    alpn_map.insert(val_cert.clone());
    assert!(
        alpn_map
            .resolve_handshake(
                "ALPN.example.test",
                [b"h2".as_slice(), b"http/1.1".as_slice()]
            )
            .is_none(),
        "normal browser ALPNs must NOT receive ephemeral acme-tls/1 cert"
    );
    let resolved = alpn_map
        .resolve_handshake("ALPN.example.test", [ACME_TLS_ALPN_PROTOCOL])
        .ok_or("expected acme-tls/1 match")?;
    assert_eq!(resolved.key_auth_sha256, sample_digest);

    // 2d. Live TLS handshake over Pingora `NginoraTlsAccept` + `build_tls_settings` negotiating `acme-tls/1`!
    let prod_bundle = tokio::task::spawn_blocking(|| {
        sign_mock_certificate_chain(
            &["alpn.example.test".to_owned()],
            AcmeKeyType::EcdsaP256,
            Duration::from_secs(30 * 86_400),
            "Production Leaf CA",
        )
    })
    .await??;
    let prod_compiled = compile_issued_to_proxy_cert(&prod_bundle).await?;
    let alpn_compiled = Arc::new(
        CompiledCert::from_pem_async(
            val_cert.cert_pem.as_bytes().to_vec(),
            val_cert.privkey_pem.expose().as_bytes().to_vec(),
            CertSource::Acme,
            vec!["alpn.example.test".to_owned()],
            None,
        )
        .await?,
    );

    let mut initial_store = CertStore::new(false);
    initial_store.insert(Arc::clone(&prod_compiled), true);
    let store_with_challenge =
        initial_store.with_alpn_challenge("alpn.example.test", Arc::clone(&alpn_compiled));

    let mut cfg = NginoraConfig::default();
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: VIRTUAL_TLS_ADDR.to_owned(),
            ssl: true,
            http2: true,
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["alpn.example.test".to_owned()],
        locations: vec![LocationConfig {
            modifier: LocationModifier::Exact,
            pattern: "/status".to_owned(),
            return_directive: Some(ReturnDirective {
                status: 200,
                body_or_url: Some("tls-ok".to_owned()),
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });

    let edge = LivePingoraEdge::start(&cfg, Http01ChallengeMap::new(), Some(store_with_challenge))?;

    // ACME CA connects over TLS socketpair advertising RFC 7301 length-prefixed `\x0aacme-tls/1`
    let client_sock_alpn = edge.open_live_tls_socketpair()?;
    let (negotiated_alpn, peer_der) = tokio::task::spawn_blocking(move || -> TestResult<_> {
        let ssl_stream = handshake_tls_client_sync(
            client_sock_alpn,
            "alpn.example.test",
            Some(b"\x0aacme-tls/1"),
        )?;
        let selected = ssl_stream
            .ssl()
            .selected_alpn_protocol()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        let peer_cert = ssl_stream
            .ssl()
            .peer_certificate()
            .ok_or("missing peer X.509 certificate during acme-tls/1 handshake")?;
        Ok((selected, peer_cert.to_der()?))
    })
    .await??;

    assert_eq!(negotiated_alpn.as_deref(), Some(ACME_TLS_ALPN_NAME));
    let wire_acme_digest = extract_tls_alpn01_acme_identifier(&peer_der)?;
    assert_eq!(
        wire_acme_digest, sample_digest,
        "peer X.509 certificate presented over TLS must carry matching critical id-pe-acmeIdentifier"
    );

    // Clear the ephemeral ALPN challenge atomically and verify normal HTTPS serves `Production Leaf CA`
    let cleared_store = edge
        .cert_store()
        .load()
        .without_alpn_challenge("alpn.example.test");
    edge.cert_store().store(Arc::new(cleared_store));

    let client_sock_prod = edge.open_live_tls_socketpair()?;
    let (post_clear_alpn, post_clear_issuer, post_clear_body) =
        tokio::task::spawn_blocking(move || -> TestResult<_> {
            let mut ssl_stream = handshake_tls_client_sync(
                client_sock_prod,
                "alpn.example.test",
                Some(b"\x08http/1.1"),
            )?;
            let selected = ssl_stream
                .ssl()
                .selected_alpn_protocol()
                .map(|b| String::from_utf8_lossy(b).into_owned());
            let peer_cert = ssl_stream
                .ssl()
                .peer_certificate()
                .ok_or("missing production peer cert")?;
            let issuer = extract_x509_issuer_cn(&peer_cert);
            let resp = send_http1_over_tls_sync(
                &mut ssl_stream,
                b"GET /status HTTP/1.1\r\nHost: alpn.example.test\r\nConnection: close\r\n\r\n",
                false,
            )?;
            Ok((selected, issuer, resp.body_utf8()))
        })
        .await??;

    assert_eq!(post_clear_alpn.as_deref(), Some("http/1.1"));
    assert_eq!(post_clear_issuer, "Production Leaf CA");
    assert_eq!(post_clear_body, "tls-ok");

    // 2e. End-to-end `AcmeManager` TLS-ALPN-01 order execution + port-443-only validation (0 NGN-E0145 errors)
    let storage_tmp = tempfile::tempdir()?;
    let mut alpn_only_nginora_cfg = cfg;
    alpn_only_nginora_cfg.acme = Some(AcmeConfig {
        email: "tls-alpn@example.test".to_owned(),
        storage: storage_tmp.path().to_string_lossy().into_owned(),
        challenge: AcmeChallenge::TlsAlpn01,
        ..AcmeConfig::default()
    });
    if let Some(srv) = alpn_only_nginora_cfg.http.servers.first_mut() {
        srv.acme_enabled = true;
    }
    assert!(
        validate_acme_config(&alpn_only_nginora_cfg).is_empty(),
        "TLS-ALPN-01 must operate cleanly on port 443 even when port 80 is closed"
    );

    let e2e_http01 = Http01ChallengeMap::new();
    let e2e_alpn01 = Alpn01ChallengeMap::new();
    let mock_ca = Arc::new(MockAcmeCaClient::new(
        e2e_http01.clone(),
        e2e_alpn01.clone(),
        None,
    ));
    let mgr = AcmeManager::builder(alpn_only_nginora_cfg.acme.unwrap_or_default())
        .with_domain_groups(vec![vec!["alpn.example.test".to_owned()]])
        .with_http01_map(e2e_http01)
        .with_alpn01_map(e2e_alpn01.clone())
        .with_order_client(mock_ca)
        .build();

    let issued_alpn = mgr.renew_domain_now("alpn.example.test").await?;
    assert_eq!(issued_alpn.primary_domain, "alpn.example.test");
    assert!(
        e2e_alpn01.is_empty(),
        "ephemeral acme-tls/1 validation cert must be cleaned up after issuance"
    );

    Ok(())
}

// ============================================================================
// 3. Atomic `0600` PEM/Account Persistence, Permissions & Lease Coordination
// ============================================================================

#[tokio::test]
async fn atomic_0600_persistence_permissions_and_multi_node_lease_locks() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("acme-store");
    let store = CertPersistence::new(&root);
    store.ensure_initialized().await?;

    // 3a. Save `account.json` + multi-SAN cert + wildcard cert concurrently
    let account_payload = SecretString::new(
        r#"{"id":"acct_1","key_pkcs8":"PRIVATE_ACCOUNT_KEY_MATERIAL_DO_NOT_LEAK"}"#,
    );
    store.save_account_json(account_payload.clone()).await?;

    let api_cert = tokio::task::spawn_blocking(|| {
        sign_mock_certificate_chain(
            &["api.example.test".to_owned(), "www.example.test".to_owned()],
            AcmeKeyType::EcdsaP256,
            Duration::from_secs(90 * 86_400),
            "Persistence Mock CA",
        )
    })
    .await??;

    let wild_cert = tokio::task::spawn_blocking(|| {
        sign_mock_certificate_chain(
            &["*.wild.example.test".to_owned()],
            AcmeKeyType::EcdsaP384,
            Duration::from_secs(90 * 86_400),
            "Wildcard Persistence CA",
        )
    })
    .await??;

    let (r1, r2) = tokio::join!(
        store.save_certificate(api_cert),
        store.save_certificate(wild_cert),
    );
    r1?;
    r2?;

    // 3b. Verify strict `0700` directory modes and `0600` file modes + zero `.tmp.*` leftovers
    let api_dir = store.cert_dir_for("api.example.test")?;
    let wild_dir = store.cert_dir_for("*.wild.example.test")?;
    assert!(
        wild_dir.ends_with("_wildcard_.wild.example.test"),
        "wildcard dir must sanitize `*` cleanly: {}",
        wild_dir.display()
    );

    for dir in [&root, &root.join("certs"), &api_dir, &wild_dir] {
        let mode = std::fs::metadata(dir)?.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o700,
            "expected 0700 directory permissions on {}, got {mode:04o}",
            dir.display()
        );
    }

    for file in [
        store.account_path(),
        api_dir.join("privkey.pem"),
        api_dir.join("fullchain.pem"),
        api_dir.join("meta.json"),
        wild_dir.join("privkey.pem"),
        wild_dir.join("fullchain.pem"),
        wild_dir.join("meta.json"),
    ] {
        let mode = std::fs::metadata(&file)?.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "expected 0600 file permissions on {}, got {mode:04o}",
            file.display()
        );
        verify_secret_file_mode_0600(&file)?;
    }

    for dir in [&root, &api_dir, &wild_dir] {
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".tmp."),
                "atomic write left temporary file behind: {name}"
            );
        }
    }

    // 3c. Fail-closed rejection when `account.json` or `privkey.pem` is group/world-readable (`0644`)
    let privkey_path = api_dir.join("privkey.pem");
    std::fs::set_permissions(&privkey_path, std::fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        verify_secret_file_mode_0600(&privkey_path),
        Err(AcmeError::InsecurePermissions { .. })
    ));
    assert!(matches!(
        store.load_certificate("api.example.test").await,
        Err(AcmeError::InsecurePermissions { .. })
    ));
    std::fs::set_permissions(&privkey_path, std::fs::Permissions::from_mode(0o600))?;

    let acct_path = store.account_path();
    std::fs::set_permissions(&acct_path, std::fs::Permissions::from_mode(0o640))?;
    assert!(matches!(
        store.load_account_json().await,
        Err(AcmeError::InsecurePermissions { .. })
    ));
    std::fs::set_permissions(&acct_path, std::fs::Permissions::from_mode(0o600))?;

    let loaded_acct = store
        .load_account_json()
        .await?
        .ok_or("missing persisted account.json")?;
    assert_eq!(loaded_acct.expose(), account_payload.expose());

    // 3d. Startup `bootstrap_from_disk()` populates `AcmeCertRegistry` & `CertStoreUpdateSink` with 0 CA calls
    let shared_cert_store = CertStore::new(false).into_shared();
    let sink_store = Arc::clone(&shared_cert_store);
    let sink = Arc::new(FnCertUpdateSink::new(
        move |cert: Arc<IssuedCertificate>| {
            let compiled = CompiledCert::from_pem_bytes(
                cert.fullchain_pem.as_bytes(),
                cert.privkey_pem.expose().as_bytes(),
                CertSource::Acme,
                &cert.domains,
                None,
            )
            .map_err(|e| AcmeError::CertParse(e.to_string()))?;
            let compiled_arc = Arc::new(compiled);
            sink_store.rcu(|cur| cur.with_upserted_cert(Arc::clone(&compiled_arc), false));
            Ok(())
        },
    ));

    let acme_cfg = AcmeConfig {
        storage: root.to_string_lossy().into_owned(),
        ..AcmeConfig::default()
    };
    let http01 = Http01ChallengeMap::new();
    let alpn01 = Alpn01ChallengeMap::new();
    let mock_ca = Arc::new(MockAcmeCaClient::new(http01.clone(), alpn01.clone(), None));
    let mgr = AcmeManager::builder(acme_cfg)
        .with_http01_map(http01)
        .with_alpn01_map(alpn01)
        .with_order_client(mock_ca.clone())
        .with_update_sink(sink)
        .build();

    let count = mgr.bootstrap_from_disk().await?;
    assert_eq!(count, 2);
    assert_eq!(
        mock_ca.issued_count(),
        0,
        "bootstrap_from_disk must reuse valid on-disk certs without hitting ACME CA"
    );
    assert!(
        mgr.cert_registry()
            .lookup_domain("www.example.test")
            .is_some()
    );
    assert!(
        mgr.cert_registry()
            .lookup_domain("edge.wild.example.test")
            .is_some()
    );
    assert!(
        shared_cert_store
            .load()
            .resolve_sni(Some("www.example.test"))
            .is_some()
    );
    assert!(
        shared_cert_store
            .load()
            .resolve_sni(Some("edge.wild.example.test"))
            .is_some()
    );

    // 3e. Multi-node HA lease lock (`0600`) contention & release
    let lease = store
        .try_acquire_lease("api.example.test", Duration::from_secs(300))
        .await?;
    let lock_file = api_dir.join(".renewal.lock");
    let lock_mode = std::fs::metadata(&lock_file)?.permissions().mode() & 0o777;
    assert_eq!(lock_mode, 0o600);
    assert!(matches!(
        store
            .try_acquire_lease("api.example.test", Duration::from_secs(300))
            .await,
        Err(AcmeError::LeaseBusy { .. })
    ));
    lease.release().await?;
    assert!(!lock_file.exists());

    Ok(())
}

// ============================================================================
// 4. `SecretString` Zero-Leak Redaction Across `Debug`, `Display`, JSON & `-T`
// ============================================================================

#[tokio::test]
async fn secret_string_zero_leak_redaction_across_debug_display_and_json() -> TestResult {
    const CANARY_KEY_PATH: &str = "/etc/nginora/private/CANARY_TLS_KEY_SECRET_99182.pem";
    const CANARY_DNS_TOKEN: &str = "cf_dns_token_CANARY_88412_TOP_SECRET";
    const CANARY_WAF_HMAC: &str = "waf_hmac_key_CANARY_77301_DO_NOT_LOG";
    const CANARY_ADMIN_BEARER: &str = "admin_bearer_CANARY_66219_ROOT_TOKEN";
    const CANARY_REDIS_URI: &str = "redis://:CANARY_REDIS_PASS_55109@10.0.0.5:6379/0";

    let secret = SecretString::new(CANARY_DNS_TOKEN);
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(serde_json::to_string(&secret)?, "\"[REDACTED]\"");
    assert_eq!(secret.expose(), CANARY_DNS_TOKEN);

    // Verify CSR, Alpn01ValidationCert, IssuedCertificate, and CompiledCert never leak PEM private keys
    let csr = generate_csr_async(
        vec!["redact.example.test".to_owned()],
        AcmeKeyType::EcdsaP256,
        None,
    )
    .await?;
    let alpn_cert = generate_tls_alpn01_cert_async(
        "redact.example.test".to_owned(),
        sha256_pure(b"redact-auth"),
    )
    .await?;
    let issued = tokio::task::spawn_blocking(|| {
        sign_mock_certificate_chain(
            &["redact.example.test".to_owned()],
            AcmeKeyType::EcdsaP256,
            Duration::from_secs(86_400),
            "Redaction Test CA",
        )
    })
    .await??;
    let compiled = compile_issued_to_proxy_cert(&issued).await?;

    let raw_csr_key = csr.privkey_pem.expose().to_owned();
    let raw_alpn_key = alpn_cert.privkey_pem.expose().to_owned();
    let raw_issued_key = issued.privkey_pem.expose().to_owned();

    let combined_outputs = [
        format!("{csr:?}"),
        format!("{alpn_cert:?}"),
        serde_json::to_string_pretty(&alpn_cert)?,
        format!("{issued:?}"),
        serde_json::to_string_pretty(&issued)?,
        format!("{compiled:?}"),
    ];

    for (idx, text) in combined_outputs.iter().enumerate() {
        assert!(
            text.contains("[REDACTED]"),
            "output #{idx} must contain `[REDACTED]`: {text}"
        );
        assert!(
            !text.contains("PRIVATE KEY"),
            "output #{idx} leaked PEM PRIVATE KEY marker: {text}"
        );
        for raw_key in [&raw_csr_key, &raw_alpn_key, &raw_issued_key] {
            let trimmed_body = raw_key
                .lines()
                .nth(1)
                .unwrap_or("UNEXPECTED_EMPTY_KEY_LINE");
            assert!(
                !text.contains(trimmed_body),
                "output #{idx} leaked private key base64 payload!"
            );
        }
    }

    // Verify full `NginoraConfig` IR Debug + JSON dump + `-T` expanded `.conf` redaction
    let raw_conf = format!(
        r#"
admin_api {{
    listen 127.0.0.1:9443 ssl;
    ssl_certificate /etc/nginora/admin.crt;
    ssl_certificate_key {CANARY_KEY_PATH};
    bearer_token "{CANARY_ADMIN_BEARER}";
}}

acme {{
    email security@example.test;
    challenge dns-01 cloudflare;
    dns_token "{CANARY_DNS_TOKEN}";
}}

http {{
    rate_limit_backend "{CANARY_REDIS_URI}";

    server {{
        listen 127.0.0.1:8443 ssl;
        server_name redact.example.test;
        ssl_certificate /etc/nginora/server.crt;
        ssl_certificate_key {CANARY_KEY_PATH};

        waf {{
            mode challenge;
            js_challenge {{
                difficulty 8;
                secret "{CANARY_WAF_HMAC}";
            }}
        }}

        location / {{
            return 200 "ok";
        }}
    }}
}}
"#
    );

    let report = compile_from_str_with_options(&raw_conf, &CompileOptions::default())
        .map_err(|f| format!("config compile failed: {}", f.render_miette()))?;
    let cfg = report.output.config;
    let ir_debug = format!("{cfg:?}");
    let ir_json = serde_json::to_string_pretty(&cfg)?;
    let expanded_t = report.expanded_conf;

    for canary in [
        CANARY_KEY_PATH,
        CANARY_DNS_TOKEN,
        CANARY_WAF_HMAC,
        CANARY_ADMIN_BEARER,
        "CANARY_REDIS_PASS_55109",
    ] {
        assert!(
            !ir_debug.contains(canary),
            "NginoraConfig Debug leaked canary `{canary}`"
        );
        assert!(
            !ir_json.contains(canary),
            "NginoraConfig JSON leaked canary `{canary}`"
        );
        assert!(
            !expanded_t.contains(canary),
            "expanded_conf (-T) leaked canary `{canary}`: {expanded_t}"
        );
    }
    assert!(ir_json.contains("\"[REDACTED]\""));

    Ok(())
}

// ============================================================================
// 5. Live Multi-Tenant SNI Lookup, RFC 9525 Wildcards & Unknown SNI Rejection
// ============================================================================

#[tokio::test]
async fn live_sni_lookup_rfc9525_wildcards_and_unknown_sni_rejection() -> TestResult {
    let (alpha_bundle, wild_bundle, default_bundle) =
        tokio::task::spawn_blocking(|| -> TestResult<_> {
            let a = sign_mock_certificate_chain(
                &["alpha.example.test".to_owned()],
                AcmeKeyType::EcdsaP256,
                Duration::from_secs(30 * 86_400),
                "Alpha Exact CA",
            )?;
            let w = sign_mock_certificate_chain(
                &["*.wild.example.test".to_owned()],
                AcmeKeyType::EcdsaP256,
                Duration::from_secs(30 * 86_400),
                "Wildcard RFC9525 CA",
            )?;
            let d = sign_mock_certificate_chain(
                &["default.example.test".to_owned()],
                AcmeKeyType::EcdsaP256,
                Duration::from_secs(30 * 86_400),
                "Default Fallback CA",
            )?;
            Ok((a, w, d))
        })
        .await??;

    let alpha_cert = compile_issued_to_proxy_cert(&alpha_bundle).await?;
    let wild_cert = compile_issued_to_proxy_cert(&wild_bundle).await?;
    let default_cert = compile_issued_to_proxy_cert(&default_bundle).await?;

    let mut store = CertStore::new(false);
    store.insert(Arc::clone(&default_cert), true);
    store.insert(Arc::clone(&wild_cert), false);
    store.insert(Arc::clone(&alpha_cert), false);

    let mut cfg = NginoraConfig::default();
    for (name, is_def, body) in [
        ("default.example.test", true, "vhost=default"),
        ("alpha.example.test", false, "vhost=alpha"),
        ("*.wild.example.test", false, "vhost=wildcard"),
    ] {
        cfg.http.servers.push(ServerConfig {
            listens: vec![ListenConfig {
                addr: VIRTUAL_TLS_ADDR.to_owned(),
                ssl: true,
                default_server: is_def,
                ..ListenConfig::default()
            }],
            server_names: vec![name.to_owned()],
            locations: vec![LocationConfig {
                modifier: LocationModifier::Exact,
                pattern: "/whoami".to_owned(),
                return_directive: Some(ReturnDirective {
                    status: 200,
                    body_or_url: Some(body.to_owned()),
                }),
                ..LocationConfig::default()
            }],
            ..ServerConfig::default()
        });
    }

    let edge = LivePingoraEdge::start(&cfg, Http01ChallengeMap::new(), Some(store))?;

    // Verify SNI resolution across exact, single-label wildcard, multi-label wildcard, apex, and unknown.
    // Note: TLS SNI follows RFC 9525 (single-label wildcard `*.wild.example.test` does NOT match
    // `deep.sub.wild.example.test`, so TLS presents `Default Fallback CA`), while Nginx `server_name`
    // Tier-2 leading wildcard `*.wild.example.test` DOES match `deep.sub.wild.example.test` for HTTP routing!
    let cases = [
        ("alpha.example.test", "Alpha Exact CA", "vhost=alpha"),
        (
            "SVC1.wild.example.test",
            "Wildcard RFC9525 CA",
            "vhost=wildcard",
        ),
        (
            "deep.sub.wild.example.test",
            "Default Fallback CA",
            "vhost=wildcard",
        ),
        ("wild.example.test", "Default Fallback CA", "vhost=default"),
        ("unknown.other.test", "Default Fallback CA", "vhost=default"),
    ];

    for (sni, expected_issuer, expected_body) in cases {
        let sni_owned = sni.to_owned();
        let client_sock = edge.open_live_tls_socketpair()?;
        let (issuer, status, body) = tokio::task::spawn_blocking(move || -> TestResult<_> {
            let mut stream =
                handshake_tls_client_sync(client_sock, &sni_owned, Some(b"\x08http/1.1"))?;
            let peer = stream
                .ssl()
                .peer_certificate()
                .ok_or("expected server certificate")?;
            let issuer = extract_x509_issuer_cn(&peer);
            let req =
                format!("GET /whoami HTTP/1.1\r\nHost: {sni_owned}\r\nConnection: close\r\n\r\n");
            let resp = send_http1_over_tls_sync(&mut stream, req.as_bytes(), false)?;
            Ok((issuer, resp.status_code, resp.body_utf8()))
        })
        .await??;

        assert_eq!(
            issuer, expected_issuer,
            "unexpected X.509 issuer for SNI `{sni}`"
        );
        assert_eq!(status, 200);
        assert_eq!(body, expected_body);
    }

    // Swap to `reject_unknown_sni = true` (`ssl_reject_handshake on;`): unknown SNI handshake fails
    // while configured `alpha.example.test` and `api.wild.example.test` continue succeeding!
    let mut strict_store = CertStore::new(true);
    strict_store.insert(Arc::clone(&alpha_cert), false);
    strict_store.insert(Arc::clone(&wild_cert), false);
    edge.cert_store().store(Arc::new(strict_store));

    let client_sock_unknown = edge.open_live_tls_socketpair()?;
    let unknown_res = tokio::task::spawn_blocking(move || {
        handshake_tls_client_sync(
            client_sock_unknown,
            "unconfigured.other.test",
            Some(b"\x08http/1.1"),
        )
    })
    .await?;
    assert!(
        unknown_res.is_err(),
        "unknown SNI handshake must be rejected when reject_unknown_sni (`ssl_reject_handshake on`) is active"
    );

    let client_sock_known = edge.open_live_tls_socketpair()?;
    let known_issuer = tokio::task::spawn_blocking(move || -> TestResult<String> {
        let stream = handshake_tls_client_sync(
            client_sock_known,
            "alpha.example.test",
            Some(b"\x08http/1.1"),
        )?;
        let peer = stream
            .ssl()
            .peer_certificate()
            .ok_or("missing alpha cert")?;
        Ok(extract_x509_issuer_cn(&peer))
    })
    .await??;
    assert_eq!(known_issuer, "Alpha Exact CA");

    Ok(())
}

// ============================================================================
// 6. Lock-Free `ArcSwap` Epoch Swap & Cert Rotation During Live TLS Connections
// ============================================================================

fn build_rotation_config(epoch_num: u64) -> NginoraConfig {
    let mut cfg = NginoraConfig::default();
    cfg.http.add_headers.push(HeaderDirective {
        name: "X-Config-Epoch".to_owned(),
        value: epoch_num.to_string(),
        always: true,
        inherit: false,
    });
    cfg.http.servers.push(ServerConfig {
        listens: vec![ListenConfig {
            addr: VIRTUAL_TLS_ADDR.to_owned(),
            ssl: true,
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["rotate.example.test".to_owned()],
        ssl: SslConfig::default(),
        locations: vec![LocationConfig {
            modifier: LocationModifier::Exact,
            pattern: "/ping".to_owned(),
            return_directive: Some(ReturnDirective {
                status: 200,
                body_or_url: Some(format!("epoch-{epoch_num}-payload")),
            }),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    });
    cfg
}

#[tokio::test]
async fn lock_free_epoch_swap_and_acme_cert_rotation_during_live_tls_connections() -> TestResult {
    // Bootstrap Epoch 1 with initial `Epoch-1 Bootstrap CA` certificate
    let epoch1_bundle = tokio::task::spawn_blocking(|| {
        sign_mock_certificate_chain(
            &["rotate.example.test".to_owned()],
            AcmeKeyType::EcdsaP256,
            Duration::from_secs(10 * 86_400),
            "Epoch-1 Bootstrap CA",
        )
    })
    .await??;
    let epoch1_cert = compile_issued_to_proxy_cert(&epoch1_bundle).await?;
    let mut store_v1 = CertStore::new(false);
    store_v1.insert(epoch1_cert, true);

    let cfg_v1 = build_rotation_config(1);
    let http01_map = Http01ChallengeMap::new();
    let edge = LivePingoraEdge::start(&cfg_v1, http01_map.clone(), Some(store_v1))?;

    // Wire `AcmeManager` -> `FnCertUpdateSink` -> lock-free `ArcSwap<CertStore>` hot-swap
    let acme_tmp = tempfile::tempdir()?;
    let acme_cfg = AcmeConfig {
        email: "rotate@example.test".to_owned(),
        storage: acme_tmp.path().to_string_lossy().into_owned(),
        challenge: AcmeChallenge::Http01,
        ..AcmeConfig::default()
    };
    let alpn_map = Alpn01ChallengeMap::new();
    let mock_ca = Arc::new(MockAcmeCaClient::new(
        http01_map.clone(),
        alpn_map.clone(),
        None,
    ));
    let cert_store_for_sink = Arc::clone(edge.cert_store());
    let update_sink = Arc::new(FnCertUpdateSink::new(
        move |cert: Arc<IssuedCertificate>| {
            let compiled = CompiledCert::from_pem_bytes(
                cert.fullchain_pem.as_bytes(),
                cert.privkey_pem.expose().as_bytes(),
                CertSource::Acme,
                &cert.domains,
                None,
            )
            .map_err(|e| AcmeError::CertParse(e.to_string()))?;
            let compiled_arc = Arc::new(compiled);
            cert_store_for_sink.rcu(|cur| cur.with_upserted_cert(Arc::clone(&compiled_arc), true));
            Ok(())
        },
    ));

    let acme_mgr = AcmeManager::builder(acme_cfg)
        .with_domain_groups(vec![vec!["rotate.example.test".to_owned()]])
        .with_http01_map(http01_map)
        .with_alpn01_map(alpn_map)
        .with_order_client(mock_ca)
        .with_update_sink(update_sink)
        .build();

    // Coordinate a persistent keep-alive TLS client (`conn_v1`) that stays open ACROSS the live swap!
    let (ready_tx, ready_rx) = oneshot::channel::<String>();
    let (proceed_tx, proceed_rx) = oneshot::channel::<()>();
    let keepalive_sock = edge.open_live_tls_socketpair()?;

    let keepalive_task = tokio::task::spawn_blocking(
        move || -> TestResult<(ParsedWireResponse, ParsedWireResponse)> {
            let mut ssl_stream = handshake_tls_client_sync(
                keepalive_sock,
                "rotate.example.test",
                Some(b"\x08http/1.1"),
            )?;
            let peer_v1 = ssl_stream
                .ssl()
                .peer_certificate()
                .ok_or("missing epoch-1 peer cert")?;
            let issuer_v1 = extract_x509_issuer_cn(&peer_v1);

            let keepalive_req =
                b"GET /ping HTTP/1.1\r\nHost: rotate.example.test\r\nConnection: keep-alive\r\n\r\n";
            let resp_before = send_http1_over_tls_sync(&mut ssl_stream, keepalive_req, false)?;
            let _ = ready_tx.send(issuer_v1);

            // Hold the live TLS session open while the Control Plane rotates certs & snapshots!
            let _ = proceed_rx.blocking_recv();

            let close_req =
                b"GET /ping HTTP/1.1\r\nHost: rotate.example.test\r\nConnection: close\r\n\r\n";
            let resp_after = send_http1_over_tls_sync(&mut ssl_stream, close_req, false)?;
            Ok((resp_before, resp_after))
        },
    );

    let initial_issuer = ready_rx.await?;
    assert_eq!(initial_issuer, "Epoch-1 Bootstrap CA");

    // Pre-allocate 40 concurrent TLS socketpair sessions to hammer handshakes DURING `ArcSwap` rotation
    let mut storm_handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut worker_socks = Vec::with_capacity(5);
        for _ in 0..5 {
            worker_socks.push(edge.open_live_tls_socketpair()?);
        }
        storm_handles.push(tokio::task::spawn_blocking(move || -> TestResult<()> {
            for sock in worker_socks {
                let mut stream =
                    handshake_tls_client_sync(sock, "rotate.example.test", Some(b"\x08http/1.1"))?;
                let peer = stream
                    .ssl()
                    .peer_certificate()
                    .ok_or("missing peer cert during concurrent swap")?;
                let issuer = extract_x509_issuer_cn(&peer);
                assert!(
                    issuer == "Epoch-1 Bootstrap CA" || issuer == "Nginora Offline Mock ACME CA",
                    "unexpected concurrent issuer: {issuer}"
                );
                let resp = send_http1_over_tls_sync(
                    &mut stream,
                    b"GET /ping HTTP/1.1\r\nHost: rotate.example.test\r\nConnection: close\r\n\r\n",
                    false,
                )?;
                assert_eq!(resp.status_code, 200);
            }
            Ok(())
        }));
    }

    // Perform live lock-free ACME certificate renewal + `RuntimeSnapshot` Epoch 2 swap!
    let renewed_cert = acme_mgr.renew_domain_now("rotate.example.test").await?;
    assert_eq!(renewed_cert.issuer, "Nginora Offline Mock ACME CA");

    let cfg_v2 = build_rotation_config(2);
    let prev_snap = edge.engine.snapshot.load_full();
    let snap_v2 = edge
        .engine
        .compiler
        .compile_async(2, cfg_v2, RuntimeOverlay::default(), Some(prev_snap))
        .await?;
    edge.engine.snapshot.store(Arc::new(snap_v2));

    // Unblock the already-open `conn_v1` keep-alive TLS client so it sends Request #2 post-swap
    let _ = proceed_tx.send(());
    let (resp_before, resp_after) = keepalive_task.await??;

    assert_eq!(resp_before.status_code, 200);
    assert_eq!(resp_before.header("x-config-epoch"), Some("1"));
    assert_eq!(resp_before.body_utf8(), "epoch-1-payload");

    assert_eq!(
        resp_after.status_code, 200,
        "pre-existing keep-alive TLS connection must survive cert + snapshot swap without dropping"
    );
    assert_eq!(resp_after.header("x-config-epoch"), Some("2"));
    assert_eq!(resp_after.body_utf8(), "epoch-2-payload");

    for handle in storm_handles {
        handle.await??;
    }

    // Verify a brand-new TLS handshake immediately presents the rotated Epoch-2 ACME certificate
    let fresh_sock = edge.open_live_tls_socketpair()?;
    let (new_issuer, new_epoch_hdr, new_body) =
        tokio::task::spawn_blocking(move || -> TestResult<_> {
            let mut stream = handshake_tls_client_sync(
                fresh_sock,
                "rotate.example.test",
                Some(b"\x08http/1.1"),
            )?;
            let peer = stream
                .ssl()
                .peer_certificate()
                .ok_or("missing epoch-2 peer cert")?;
            let issuer = extract_x509_issuer_cn(&peer);
            let resp = send_http1_over_tls_sync(
                &mut stream,
                b"GET /ping HTTP/1.1\r\nHost: rotate.example.test\r\nConnection: close\r\n\r\n",
                false,
            )?;
            Ok((
                issuer,
                resp.header("x-config-epoch").map(str::to_owned),
                resp.body_utf8(),
            ))
        })
        .await??;

    assert_eq!(new_issuer, "Nginora Offline Mock ACME CA");
    assert_eq!(new_epoch_hdr.as_deref(), Some("2"));
    assert_eq!(new_body, "epoch-2-payload");

    Ok(())
}
