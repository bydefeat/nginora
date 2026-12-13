#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! End-to-end checks for the JA3/JA4 pre-TLS hook (`ClientHelloFingerprinter`) on real sockets:
//! real TLS clients, byte-dribbling clients, early data, oversized/garbage prefixes, early close,
//! concurrency, PROXY protocol metadata preservation, and full HTTPS H1/H2 Pingora proxy rounds
//! verifying `$ssl_ja3`/`$ssl_ja4`/`$ssl_ja3_string`/`$ssl_ja4_r` across headers, `map`,
//! `limit_req`, JSON logs, and custom `log_format`.

use std::sync::Arc;
use std::time::Duration;

use nginora_proxy::{ClientHelloFingerprinter, extract_tls_fingerprint};
use nginora_waf::TlsFingerprint;
use pingora_core::listeners::PreTlsProcess;
use pingora_core::protocols::GetProxyDigest;
use pingora_core::protocols::l4::stream::Stream as L4Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Wireshark-verified JA4 of the captured Chromium hello (see `nginora-waf` corpus tests).
const CHROMIUM_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";

fn chromium_hello() -> Result<Vec<u8>, BoxError> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nginora-waf/tests/fixtures/client_hello/chromium_sni_a.bin");
    Ok(std::fs::read(path)?)
}

/// Accepts one connection, runs the hook, and returns the stream plus the fingerprint read back
/// through the same `Digest` path the HTTP layer uses.
async fn accept_and_fingerprint(
    listener: &TcpListener,
) -> Result<(L4Stream, Option<Arc<TlsFingerprint>>), BoxError> {
    let (tcp, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept()).await??;
    let mut stream = L4Stream::from(tcp);
    tokio::time::timeout(
        Duration::from_secs(10),
        ClientHelloFingerprinter.process(&mut stream),
    )
    .await??;
    let digest = pingora_core::protocols::Digest {
        proxy_digest: stream.get_proxy_digest(),
        ..Default::default()
    };
    let fp = extract_tls_fingerprint(Some(&digest));
    Ok((stream, fp))
}

async fn read_exactly(stream: &mut L4Stream, n: usize) -> Result<Vec<u8>, BoxError> {
    let mut got = vec![0_u8; n];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut got)).await??;
    Ok(got)
}

#[tokio::test]
async fn real_tls_client_is_fingerprinted_and_stream_is_rewound() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .resolve("fp.example.test", addr)
        .timeout(Duration::from_secs(5))
        .build()?;
    let req = tokio::spawn(async move {
        client
            .get(format!("https://fp.example.test:{}/", addr.port()))
            .send()
            .await
    });

    let (mut stream, fp) = accept_and_fingerprint(&listener).await?;
    let fp = fp.ok_or("ClientHello from rustls must be fingerprinted")?;

    // rustls offers TLS 1.3 with SNI and ALPN `h2` first (reqwest `http2` feature).
    assert!(fp.ja4.starts_with("t13d"), "ja4={}", fp.ja4);
    assert_eq!(fp.ja4.get(8..10), Some("h2"), "ja4={}", fp.ja4);
    assert_eq!(fp.ja4.len(), 36, "ja4={}", fp.ja4);
    assert_eq!(fp.ja3.len(), 32);
    assert!(fp.ja3_string.starts_with("771,"), "ja3={}", fp.ja3_string);
    assert!(fp.ja4_r.starts_with(fp.ja4.get(..10).ok_or("ja4")?));

    // Every byte the hook consumed must be readable again, unchanged, by the TLS backend.
    let mut replay = read_exactly(&mut stream, 5).await?;
    assert_eq!(
        replay.first(),
        Some(&0x16),
        "first rewound byte must be a handshake record"
    );
    let record_len = match replay.get(3..5) {
        Some(&[hi, lo]) => usize::from(u16::from_be_bytes([hi, lo])),
        _ => return Err("short header".into()),
    };
    replay.extend(read_exactly(&mut stream, record_len).await?);
    let again = TlsFingerprint::from_tcp_prefix(&replay).ok_or("rewound bytes changed")?;
    assert_eq!(again, *fp);

    drop(stream);
    let _ = req.await?; // handshake fails (we never answer); only the hello mattered
    Ok(())
}

#[tokio::test]
async fn byte_by_byte_client_is_reassembled_and_fully_rewound() -> TestResult {
    let hello = chromium_hello()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let sent = hello.clone();
    let writer = tokio::spawn(async move {
        let mut c = TcpStream::connect(addr).await?;
        c.set_nodelay(true)?;
        for b in &sent {
            c.write_all(std::slice::from_ref(b)).await?;
            c.flush().await?;
            tokio::task::yield_now().await;
        }
        Ok::<_, std::io::Error>(c)
    });

    let (mut stream, fp) = accept_and_fingerprint(&listener).await?;
    assert_eq!(fp.ok_or("no fingerprint")?.ja4, CHROMIUM_JA4);
    assert_eq!(read_exactly(&mut stream, hello.len()).await?, hello);
    drop(writer.await??);
    Ok(())
}

#[tokio::test]
async fn hello_followed_by_early_data_keeps_byte_order() -> TestResult {
    let hello = chromium_hello()?;
    let mut wire = hello.clone();
    // A pipelined application-data record right behind the hello (TLS 1.3 0-RTT shape).
    wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x05, b'e', b'a', b'r', b'l', b'y']);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let sent = wire.clone();
    let writer = tokio::spawn(async move {
        let mut c = TcpStream::connect(addr).await?;
        c.write_all(&sent).await?;
        Ok::<_, std::io::Error>(c)
    });

    let (mut stream, fp) = accept_and_fingerprint(&listener).await?;
    assert_eq!(fp.ok_or("no fingerprint")?.ja4, CHROMIUM_JA4);
    assert_eq!(read_exactly(&mut stream, wire.len()).await?, wire);
    drop(writer.await??);
    Ok(())
}

#[tokio::test]
async fn non_tls_and_oversized_prefixes_pass_through_untouched() -> TestResult {
    let mut oversized = vec![0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0xff, 0xff];
    oversized.resize(16_384 + 5, 0x41); // declares a ~64 KiB ClientHello: over the 32 KiB cap
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("http", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()),
        (
            "proxy_v1",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 1 443\r\n".to_vec(),
        ),
        ("proxy_v2", b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec()),
        (
            "sslv2",
            vec![0x80, 0x2e, 0x01, 0x00, 0x02, 0x00, 0x15, 0x00, 0x00],
        ),
        (
            "server_hello",
            vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00],
        ),
        ("oversized", oversized),
    ];
    for (name, sent) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let payload = sent.clone();
        let writer = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await?;
            c.write_all(&payload).await?;
            Ok::<_, std::io::Error>(c)
        });
        let (mut stream, fp) = accept_and_fingerprint(&listener).await?;
        assert!(fp.is_none(), "{name}: must not be fingerprinted");
        assert_eq!(read_exactly(&mut stream, sent.len()).await?, sent, "{name}");
        drop(writer.await??);
    }
    Ok(())
}

#[tokio::test]
async fn early_close_and_empty_connections_never_error() -> TestResult {
    let hello = chromium_hello()?;
    let partials: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x16, 0x03],
        hello.get(..hello.len() / 2).ok_or("half")?.to_vec(),
        hello.get(..hello.len() - 1).ok_or("all but one")?.to_vec(),
    ];
    for sent in partials {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let payload = sent.clone();
        let writer = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await?;
            c.write_all(&payload).await?;
            c.shutdown().await
        });
        let (mut stream, fp) = accept_and_fingerprint(&listener).await?;
        assert!(fp.is_none(), "{} bytes then EOF", sent.len());
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut got)).await??;
        assert_eq!(got, sent);
        writer.await??;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_connections_are_fingerprinted_independently() -> TestResult {
    let hello = Arc::new(chromium_hello()?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    const N: usize = 256;

    let server = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(N);
        for _ in 0..N {
            let (tcp, _) = listener.accept().await?;
            tasks.push(tokio::spawn(async move {
                let mut stream = L4Stream::from(tcp);
                ClientHelloFingerprinter.process(&mut stream).await?;
                let digest = pingora_core::protocols::Digest {
                    proxy_digest: stream.get_proxy_digest(),
                    ..Default::default()
                };
                Ok::<_, BoxError>(extract_tls_fingerprint(Some(&digest)).map(|f| f.ja4.clone()))
            }));
        }
        let mut out = Vec::with_capacity(N);
        for t in tasks {
            out.push(t.await??);
        }
        Ok::<_, BoxError>(out)
    });

    let mut clients = Vec::with_capacity(N);
    for i in 0..N {
        let hello = Arc::clone(&hello);
        clients.push(tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await?;
            // Odd clients split the hello mid-record to interleave partial reads.
            let split = if i % 2 == 1 { 7 + i % 300 } else { hello.len() };
            let (a, b) = hello.split_at(split.min(hello.len()));
            c.write_all(a).await?;
            tokio::task::yield_now().await;
            c.write_all(b).await?;
            Ok::<_, std::io::Error>(c)
        }));
    }
    let ja4s = tokio::time::timeout(Duration::from_secs(30), server).await???;
    for c in clients {
        drop(c.await??);
    }
    assert_eq!(ja4s.len(), N);
    assert!(ja4s.iter().all(|j| j.as_deref() == Some(CHROMIUM_JA4)));
    Ok(())
}

#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
async fn handshake_with_pingora_tls(
    stream: L4Stream,
    cert_store: Arc<arc_swap::ArcSwap<nginora_proxy::CertStore>>,
    listener_key: Option<String>,
    enable_h2: bool,
) -> Result<pingora_core::protocols::Stream, BoxError> {
    #[cfg(feature = "tls-openssl")]
    {
        use nginora_proxy::{NginoraTlsAccept, configure_tls_acceptor_builder};
        use pingora_core::protocols::tls::server::handshake_with_callback;

        let mut builder =
            openssl::ssl::SslAcceptor::mozilla_intermediate_v5(openssl::ssl::SslMethod::tls())?;
        configure_tls_acceptor_builder(
            &mut builder,
            Arc::clone(&cert_store),
            listener_key.clone(),
            enable_h2,
        )?;
        let acceptor = builder.build();
        let callbacks = match listener_key {
            Some(lk) => NginoraTlsAccept::for_listener(cert_store, lk),
            None => NginoraTlsAccept::new(cert_store),
        };
        let tls = handshake_with_callback(&acceptor, stream, &callbacks).await?;
        Ok(Box::new(tls))
    }
    #[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
    {
        let settings =
            nginora_proxy::build_tls_settings_for_listener(cert_store, listener_key, enable_h2)?;
        let acceptor = settings.build();
        let tls = acceptor.tls_handshake(stream).await?;
        Ok(Box::new(tls))
    }
}

#[tokio::test]
async fn pre_tls_hook_preserves_existing_proxy_protocol_metadata() -> TestResult {
    use nginora_proxy::{PreTlsConnectionMeta, ProxyProtocolClientMeta};

    let hello = chromium_hello()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let sent = hello.clone();
    let writer = tokio::spawn(async move {
        let mut c = TcpStream::connect(addr).await?;
        c.write_all(&sent).await?;
        Ok::<_, std::io::Error>(c)
    });

    let (tcp, _) = listener.accept().await?;
    let mut stream = L4Stream::from(tcp);
    let pp_addr: std::net::SocketAddr = "198.51.100.42:51515".parse()?;
    let placeholder = pingora_http::ResponseHeader::build(200, Some(0))?;
    stream.set_proxy_digest(pingora_core::protocols::raw_connect::ProxyDigest::new(
        Box::new(placeholder),
        Some(Box::new(ProxyProtocolClientMeta {
            client_addr: pp_addr,
        })),
    ));

    ClientHelloFingerprinter.process(&mut stream).await?;
    let digest = pingora_core::protocols::Digest {
        proxy_digest: stream.get_proxy_digest(),
        ..Default::default()
    };
    let fp = extract_tls_fingerprint(Some(&digest)).ok_or("missing fingerprint")?;
    assert_eq!(fp.ja4, CHROMIUM_JA4);

    let pd = digest.proxy_digest.as_ref().ok_or("missing proxy_digest")?;
    let ud = pd.user_data.as_deref().ok_or("missing user_data")?;
    let meta = ud
        .downcast_ref::<PreTlsConnectionMeta>()
        .ok_or("expected PreTlsConnectionMeta")?;
    assert_eq!(
        meta.proxy_protocol,
        Some(ProxyProtocolClientMeta {
            client_addr: pp_addr
        })
    );

    drop(writer.await??);
    Ok(())
}

/// Full handshake through Pingora's TLS acceptor (OpenSSL and rustls) after the hook: proves
/// the TLS backend accepts the rewound stream and keeps the fingerprint on the stream digest.
#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
#[tokio::test]
async fn tls_handshake_completes_after_hook_and_keeps_fingerprint() -> TestResult {
    use nginora_config::{RuntimeOverlay, compile_from_str};
    use nginora_proxy::ProxyRuntimeEngine;
    use nginora_telemetry::TelemetryHandle;

    let ck = rcgen::generate_simple_self_signed(vec!["fp.example.test".to_owned()])?;
    let dir = std::env::temp_dir().join(format!(
        "nginora-ja4-handshake-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir)?;
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, ck.cert.pem())?;
    std::fs::write(&key_path, ck.key_pair.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let conf = format!(
        r#"
events {{ worker_connections 1024; }}
http {{
    server {{
        listen 127.0.0.1:18443 ssl http2;
        server_name fp.example.test;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        location / {{
            return 200 "ok";
        }}
    }}
}}
"#,
        cert = cert_path.display(),
        key = key_path.display(),
    );
    let compiled = compile_from_str(&conf).map_err(|e| format!("{e:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        nginora_acme::Http01ChallengeMap::default(),
    )?;
    engine
        .compiler
        .reload_certificates_with_prefix_sync(&compiled.config, None)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .resolve("fp.example.test", addr)
        .timeout(Duration::from_secs(5))
        .build()?;
    let req = tokio::spawn(async move {
        client
            .get(format!("https://fp.example.test:{}/", addr.port()))
            .send()
            .await
    });

    let (stream, fp_before) = accept_and_fingerprint(&listener).await?;
    let tls = handshake_with_pingora_tls(
        stream,
        Arc::clone(&engine.compiler.cert_store),
        Some("127.0.0.1:18443".to_owned()),
        true,
    )
    .await?;
    let digest = pingora_core::protocols::Digest {
        proxy_digest: tls.get_proxy_digest(),
        ..Default::default()
    };
    let fp_after = extract_tls_fingerprint(Some(&digest)).ok_or("fingerprint after handshake")?;
    assert_eq!(Some(fp_after), fp_before);

    drop(tls);
    let _ = req.await?;
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// Full-stack Pingora HTTP/1.1 keep-alive & HTTP/2 E2E verification with real TCP + TLS:
/// verifies `$ssl_ja4`, `$ssl_ja4_r`, `$ssl_ja3`, and `$ssl_ja3_string` flow through `map`,
/// `limit_req_zone` custom keys, response headers, structured JSON access logs, and custom
/// `log_format` templates under both OpenSSL and rustls.
#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
#[tokio::test]
async fn full_https_proxy_h1_and_h2_propagates_ja3_ja4_to_headers_map_ratelimit_and_logs()
-> TestResult {
    use nginora_config::{RuntimeOverlay, compile_from_str};
    use nginora_proxy::ProxyRuntimeEngine;
    use nginora_telemetry::TelemetryHandle;
    use pingora_core::apps::ServerApp;
    use pingora_core::server::configuration::ServerConf;
    use pingora_proxy::HttpProxy;

    let ck = rcgen::generate_simple_self_signed(vec!["e2e.fp.example.test".to_owned()])?;
    let dir = std::env::temp_dir().join(format!(
        "nginora-ja4-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir)?;
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    let json_log = dir.join("access.jsonl");
    let raw_log = dir.join("fp-raw.log");
    std::fs::write(&cert_path, ck.cert.pem())?;
    std::fs::write(&key_path, ck.key_pair.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let conf = format!(
        r#"
events {{ worker_connections 1024; }}
http {{
    map $ssl_ja4 $ja4_class {{
        default other;
        "~^t13d.*$" tls13_fp;
    }}
    limit_req_zone $remote_addr$ssl_ja4 zone=fp_rl:10m rate=1r/m;
    limit_req_status 429;
    log_format fp_raw '$ssl_ja4|$ssl_ja4_r|$ssl_ja3|$ssl_ja3_string';

    access_log {json_log} format=json buffer=1k flush=100ms;
    access_log {raw_log} fp_raw buffer=1k flush=100ms;

    server {{
        listen 127.0.0.1:18443 ssl http2;
        server_name e2e.fp.example.test;
        ssl_certificate {cert};
        ssl_certificate_key {key};

        location / {{
            limit_req zone=fp_rl burst=1 nodelay;
            add_header X-JA4 $ssl_ja4 always;
            add_header X-JA3 $ssl_ja3 always;
            add_header X-JA4-Class $ja4_class always;
            return 200 "fp-ok";
        }}
    }}
}}
"#,
        json_log = json_log.display(),
        raw_log = raw_log.display(),
        cert = cert_path.display(),
        key = key_path.display(),
    );

    let compiled = compile_from_str(&conf).map_err(|e| format!("{e:?}"))?;
    let telemetry = Arc::new(TelemetryHandle::from_config(&compiled.config).await?);
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::clone(&telemetry),
        nginora_acme::Http01ChallengeMap::default(),
    )?;
    engine
        .compiler
        .reload_certificates_with_prefix_sync(&compiled.config, None)?;

    let server_conf = Arc::new(ServerConf::default());
    let proxy = engine.proxy_for_listener("127.0.0.1:18443", true, false);
    let mut app = HttpProxy::new(proxy, server_conf);
    app.handle_init_modules();
    let app = Arc::new(app);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Phase 1: HTTP/1.1 keep-alive (2 sequential requests over one TLS connection) -> 200 + 200.
    let h1_listener = TcpListener::bind("127.0.0.1:0").await?;
    let h1_addr = h1_listener.local_addr()?;
    let h1_cert_store = Arc::clone(&engine.compiler.cert_store);
    let h1_app = Arc::clone(&app);
    let h1_shut = shutdown_rx.clone();
    let h1_srv = tokio::spawn(async move {
        let (tcp, _) =
            tokio::time::timeout(Duration::from_secs(10), h1_listener.accept()).await??;
        let mut l4 = L4Stream::from(tcp);
        ClientHelloFingerprinter.process(&mut l4).await?;
        let tls = handshake_with_pingora_tls(
            l4,
            h1_cert_store,
            Some("127.0.0.1:18443".to_owned()),
            false,
        )
        .await?;
        let mut maybe_stream = Some(tls);
        while let Some(s) = maybe_stream {
            maybe_stream = h1_app.process_new(s, &h1_shut).await;
        }
        Ok::<_, BoxError>(())
    });

    let h1_client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .resolve("e2e.fp.example.test", h1_addr)
        .timeout(Duration::from_secs(5))
        .build()?;
    let mut h1_ja4s = Vec::new();
    let mut h1_ja3 = String::new();
    for _ in 0..2 {
        let resp = h1_client
            .get(format!("https://e2e.fp.example.test:{}/", h1_addr.port()))
            .send()
            .await?;
        assert_eq!(resp.status().as_u16(), 200);
        let ja4 = resp
            .headers()
            .get("x-ja4")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing X-JA4")?
            .to_owned();
        let ja3 = resp
            .headers()
            .get("x-ja3")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing X-JA3")?
            .to_owned();
        let class = resp
            .headers()
            .get("x-ja4-class")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing X-JA4-Class")?
            .to_owned();
        assert_eq!(ja4.len(), 36);
        assert_eq!(
            ja4.get(8..10),
            Some("h1"),
            "expected h1 ALPN JA4, got {ja4}"
        );
        assert_eq!(ja3.len(), 32);
        assert_eq!(class, "tls13_fp");
        assert_eq!(resp.text().await?, "fp-ok");
        h1_ja4s.push(ja4);
        h1_ja3 = ja3;
    }
    assert_eq!(h1_ja4s.first(), h1_ja4s.get(1));
    drop(h1_client);
    let _ = tokio::time::timeout(Duration::from_secs(3), h1_srv).await;

    // Phase 2: HTTP/2 connection from the SAME IP (`127.0.0.1`) offers `h2` ALPN, giving a
    // distinct `$remote_addr$ssl_ja4` rate-limit key: 2 requests succeed, 3rd hits 429.
    let h2_listener = TcpListener::bind("127.0.0.1:0").await?;
    let h2_addr = h2_listener.local_addr()?;
    let h2_cert_store = Arc::clone(&engine.compiler.cert_store);
    let h2_app = Arc::clone(&app);
    let h2_shut = shutdown_rx.clone();
    let h2_srv = tokio::spawn(async move {
        let (tcp, _) =
            tokio::time::timeout(Duration::from_secs(10), h2_listener.accept()).await??;
        let mut l4 = L4Stream::from(tcp);
        ClientHelloFingerprinter.process(&mut l4).await?;
        let tls =
            handshake_with_pingora_tls(l4, h2_cert_store, Some("127.0.0.1:18443".to_owned()), true)
                .await?;
        let mut maybe_stream = Some(tls);
        while let Some(s) = maybe_stream {
            maybe_stream = h2_app.process_new(s, &h2_shut).await;
        }
        Ok::<_, BoxError>(())
    });

    let h2_client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .resolve("e2e.fp.example.test", h2_addr)
        .timeout(Duration::from_secs(5))
        .build()?;
    let mut h2_statuses = Vec::new();
    let mut h2_ja4 = String::new();
    for _ in 0..3 {
        let resp = h2_client
            .get(format!("https://e2e.fp.example.test:{}/", h2_addr.port()))
            .send()
            .await?;
        assert_eq!(resp.version(), reqwest::Version::HTTP_2);
        if h2_ja4.is_empty() {
            h2_ja4 = resp
                .headers()
                .get("x-ja4")
                .and_then(|v| v.to_str().ok())
                .ok_or("missing H2 X-JA4")?
                .to_owned();
        }
        h2_statuses.push(resp.status().as_u16());
    }
    assert_eq!(h2_statuses, vec![200, 200, 429]);
    assert_eq!(
        h2_ja4.get(8..10),
        Some("h2"),
        "expected h2 ALPN JA4, got {h2_ja4}"
    );
    assert_ne!(Some(&h2_ja4), h1_ja4s.first());
    drop(h2_client);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), h2_srv).await;

    telemetry.flush_logs().await?;
    let json_text = std::fs::read_to_string(&json_log)?;
    let raw_text = std::fs::read_to_string(&raw_log)?;
    assert!(!json_text.trim().is_empty(), "JSON log must not be empty");
    assert!(!raw_text.trim().is_empty(), "fp_raw log must not be empty");

    for line in json_text.lines() {
        let v: serde_json::Value = serde_json::from_str(line)?;
        let ja4 = v
            .get("ja4")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let ja3 = v
            .get("ja3")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        assert_eq!(ja4.len(), 36);
        assert_eq!(ja3.len(), 32);
    }
    for line in raw_text.lines() {
        let parts: Vec<&str> = line.split('|').collect();
        assert_eq!(parts.len(), 4, "unexpected fp_raw line: {line}");
        assert_eq!(parts.first().map(|s| s.len()), Some(36));
        assert!(parts.get(1).is_some_and(|s| s.starts_with("t13d")));
        assert_eq!(parts.get(2).map(|s| s.len()), Some(32));
        assert!(parts.get(3).is_some_and(|s| s.starts_with("771,")));
    }
    assert!(raw_text.contains(&h1_ja3));
    assert!(raw_text.contains(&h2_ja4));

    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}
