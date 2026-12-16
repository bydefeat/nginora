//! End-to-end checks for `listen ... proxy_protocol;` on real sockets: the PROXY header is consumed
//! before HTTP (plaintext, via `ProxyProtocolApp`) or before TLS (via `ClientHelloFingerprinter`),
//! and its source address reaches `$proxy_protocol_addr` and the WAF client IP.

use std::sync::Arc;
use std::time::Duration;

use nginora_acme::Http01ChallengeMap;
use nginora_config::{RuntimeOverlay, compile_from_str};
use nginora_proxy::{
    ClientHelloFingerprinter, ConnectionUserData, NginoraProxy, ProxyProtocolApp,
    ProxyRuntimeEngine,
};
use nginora_telemetry::TelemetryHandle;
use pingora_core::apps::ServerApp;
use pingora_core::listeners::PreTlsProcess;
use pingora_core::protocols::l4::stream::Stream as L4Stream;
use pingora_core::protocols::{Digest, GetProxyDigest};
use pingora_core::server::configuration::ServerConf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
type BoxError = Box<dyn std::error::Error + Send + Sync>;

const CONF: &str = r#"
http {
    real_ip_header proxy_protocol;
    set_real_ip_from 127.0.0.1;
    server {
        listen 127.0.0.1:18096 proxy_protocol;
        server_name pp.example.test;
        location / {
            add_header X-Vars "$remote_addr|$proxy_protocol_addr:$proxy_protocol_port" always;
            return 200 "ok";
        }
    }
}
"#;

fn pp_proxy() -> Result<NginoraProxy, BoxError> {
    let compiled = compile_from_str(CONF).map_err(|d| format!("compile failed: {d:?}"))?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(TelemetryHandle::minimal()?),
        Http01ChallengeMap::new(),
    )?;
    Ok(engine.proxy_for_listener("127.0.0.1:18096", false, true))
}

/// Serves one plaintext connection through the same `ServerApp` stack `attach_to_pingora_server`
/// builds (`ProxyProtocolApp` over Pingora's `HttpProxy`, which loops on keep-alive reuse the way
/// Pingora's `Service` does) and returns the client end.
async fn serve_one() -> Result<(TcpStream, tokio::task::JoinHandle<()>), BoxError> {
    serve_with(pp_proxy()?).await
}

async fn serve_with(
    proxy: NginoraProxy,
) -> Result<(TcpStream, tokio::task::JoinHandle<()>), BoxError> {
    let app = Arc::new(ProxyProtocolApp::new(
        pingora_proxy::http_proxy(&Arc::new(ServerConf::default()), proxy),
        true,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (tcp, _) = listener.accept().await?;
    let server = tokio::spawn(async move {
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let mut next = app
            .process_new(Box::new(L4Stream::from(tcp)), &shutdown)
            .await;
        while let Some(stream) = next {
            next = app.process_new(stream, &shutdown).await;
        }
    });
    Ok((client, server))
}

async fn write_all(client: &mut TcpStream, wire: &[u8], byte_by_byte: bool) -> TestResult {
    if byte_by_byte {
        client.set_nodelay(true)?;
        for b in wire {
            client.write_all(std::slice::from_ref(b)).await?;
            client.flush().await?;
            tokio::task::yield_now().await;
        }
    } else {
        client.write_all(wire).await?;
    }
    Ok(())
}

/// Sends `wire` (then half-closes if `eof`) on a fresh connection and returns everything written
/// back until the server closes.
async fn roundtrip(wire: Vec<u8>, byte_by_byte: bool, eof: bool) -> Result<String, BoxError> {
    let (mut client, server) = serve_one().await?;
    write_all(&mut client, &wire, byte_by_byte).await?;
    if eof {
        client.shutdown().await?;
    }
    let mut out = Vec::new();
    match tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out)).await? {
        // Closing with unread input sends RST on some platforms (Windows): still "no response".
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        r => drop(r?),
    }
    tokio::time::timeout(Duration::from_secs(10), server).await??;
    Ok(String::from_utf8_lossy(&out).to_ascii_lowercase())
}

fn v2_tcp4(src: [u8; 4], sport: u16) -> Vec<u8> {
    let mut out = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    out.extend_from_slice(&src);
    out.extend_from_slice(&[10, 0, 0, 1]);
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&443_u16.to_be_bytes());
    out
}

const REQ: &[u8] = b"GET / HTTP/1.1\r\nHost: pp.example.test\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn plaintext_v1_header_sets_proxy_protocol_addr_and_waf_client_ip() -> TestResult {
    let mut wire = b"PROXY TCP4 198.51.100.77 10.0.0.1 54321 80\r\n".to_vec();
    wire.extend_from_slice(REQ);
    let resp = roundtrip(wire, false, false).await?;
    assert!(resp.starts_with("http/1.1 200"), "resp={resp}");
    assert!(
        resp.contains("x-vars: 198.51.100.77|198.51.100.77:54321"),
        "resp={resp}"
    );
    Ok(())
}

#[tokio::test]
async fn plaintext_v2_header_delivered_byte_by_byte() -> TestResult {
    let mut wire = v2_tcp4([203, 0, 113, 5], 40000);
    wire.extend_from_slice(REQ);
    let resp = roundtrip(wire, true, false).await?;
    assert!(
        resp.contains("x-vars: 203.0.113.5|203.0.113.5:40000"),
        "resp={resp}"
    );
    Ok(())
}

#[tokio::test]
async fn plaintext_header_is_read_once_per_keepalive_connection() -> TestResult {
    let (mut client, server) = serve_one().await?;
    let mut first = b"PROXY TCP6 2001:db8::5 2001:db8::1 1234 80\r\n".to_vec();
    first.extend_from_slice(b"GET / HTTP/1.1\r\nHost: pp.example.test\r\n\r\n");
    write_all(&mut client, &first, false).await?;
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    while !String::from_utf8_lossy(&got).contains("\r\n\r\nok") {
        let n = tokio::time::timeout(Duration::from_secs(10), client.read(&mut buf)).await??;
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(buf.get(..n).ok_or("read")?);
    }
    // Second request on the same connection: no new PROXY header, same client address.
    write_all(&mut client, REQ, false).await?;
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut got)).await??;
    tokio::time::timeout(Duration::from_secs(10), server).await??;
    let all = String::from_utf8_lossy(&got).to_ascii_lowercase();
    assert_eq!(
        all.matches("x-vars: 2001:db8::5|2001:db8::5:1234").count(),
        2,
        "all={all}"
    );
    Ok(())
}

#[tokio::test]
async fn plaintext_missing_or_broken_header_closes_without_response() -> TestResult {
    for wire in [
        REQ.to_vec(),
        b"PROXY TCP4 198.51.100.77 10.0.0.1 99999 80\r\n".to_vec(),
        b"PROXY TCP4 198.51.100.77 10.0.0.1".to_vec(), // then EOF
    ] {
        let resp = roundtrip(wire, false, true).await?;
        assert!(resp.is_empty(), "resp={resp}");
    }
    Ok(())
}

/// Wireshark-verified JA4 of the captured Chromium hello (see `nginora-waf` corpus tests).
const CHROMIUM_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";

/// Runs the TLS pre-hook with `proxy_protocol` on one connection carrying `wire`, and returns the
/// hook result, the parsed user data, and the first `peek` bytes the TLS backend would read next.
async fn tls_hook(
    wire: Vec<u8>,
    byte_by_byte: bool,
    peek: usize,
) -> Result<
    (
        pingora_error::Result<()>,
        Option<ConnectionUserData>,
        Vec<u8>,
    ),
    BoxError,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut client = TcpStream::connect(listener.local_addr()?).await?;
    let (tcp, _) = listener.accept().await?;
    let writer = tokio::spawn(async move {
        write_all(&mut client, &wire, byte_by_byte).await?;
        client.shutdown().await?;
        Ok::<_, BoxError>(client)
    });
    let mut stream = L4Stream::from(tcp);
    let hook = ClientHelloFingerprinter {
        proxy_protocol: true,
    };
    let res = tokio::time::timeout(Duration::from_secs(10), hook.process(&mut stream)).await?;
    let digest = Digest {
        proxy_digest: stream.get_proxy_digest(),
        ..Default::default()
    };
    let data = ConnectionUserData::from_digest(Some(&digest)).cloned();
    let mut next = vec![0_u8; peek];
    if res.is_ok() {
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut next)).await??;
    }
    drop(writer.await??);
    Ok((res, data, next))
}

fn chromium_hello() -> Result<Vec<u8>, BoxError> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nginora-waf/tests/fixtures/client_hello/chromium_sni_a.bin");
    Ok(std::fs::read(path)?)
}

#[tokio::test]
async fn tls_listener_gets_both_proxy_address_and_ja4() -> TestResult {
    let hello = chromium_hello()?;
    for (header, want) in [
        (
            b"PROXY TCP4 198.51.100.77 10.0.0.1 54321 443\r\n".to_vec(),
            "198.51.100.77:54321",
        ),
        (v2_tcp4([203, 0, 113, 5], 40000), "203.0.113.5:40000"),
    ] {
        for byte_by_byte in [false, true] {
            let mut wire = header.clone();
            wire.extend_from_slice(&hello);
            let (res, data, next) = tls_hook(wire, byte_by_byte, hello.len()).await?;
            res?;
            let data = data.ok_or("user data")?;
            let pp = data.proxy_protocol.ok_or("proxy meta")?;
            assert_eq!(pp.client_addr, want.parse()?);
            let fp = data.tls_fingerprint.ok_or("fingerprint")?;
            assert_eq!(fp.ja4, CHROMIUM_JA4);
            // The PROXY header is consumed; the TLS backend reads the untouched ClientHello.
            assert_eq!(next, hello, "byte_by_byte={byte_by_byte}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn tls_listener_rejects_missing_header_and_keeps_local_without_address() -> TestResult {
    let hello = chromium_hello()?;
    let (res, data, _) = tls_hook(hello.clone(), false, 0).await?;
    assert!(
        res.is_err(),
        "ClientHello without PROXY header must be rejected"
    );
    assert!(data.is_none());

    // v2 LOCAL (balancer health check): accepted, no client address, still fingerprinted.
    let mut wire = b"\r\n\r\n\0\r\nQUIT\n\x20\x00\x00\x00".to_vec();
    wire.extend_from_slice(&hello);
    let (res, data, _) = tls_hook(wire, false, 0).await?;
    res?;
    let data = data.ok_or("user data")?;
    assert!(data.proxy_protocol.is_none());
    assert_eq!(data.tls_fingerprint.ok_or("fingerprint")?.ja4, CHROMIUM_JA4);
    Ok(())
}

#[tokio::test]
async fn log_format_renders_proxy_protocol_addr_and_port() -> TestResult {
    let dir = std::env::temp_dir().join(format!("nginora-pp-log-{}", std::process::id()));
    tokio::fs::create_dir_all(&dir).await?;
    let log = dir.join("pp.log");
    let conf = format!(
        r#"
http {{
    log_format pp '$remote_addr pp=$proxy_protocol_addr:$proxy_protocol_port $status';
    access_log {log} pp flush=50ms;
    server {{
        listen 127.0.0.1:18096 proxy_protocol;
        server_name pp.example.test;
        location / {{ return 200 "ok"; }}
    }}
}}
"#,
        log = log.display()
    );
    let compiled = compile_from_str(&conf).map_err(|d| format!("compile failed: {d:?}"))?;
    let (telemetry, activator) = TelemetryHandle::prepare_pre_runtime(&compiled.config)?;
    let (_stop, stop_rx) = tokio::sync::watch::channel(false);
    let _exporter = activator.activate(&telemetry, None, stop_rx).await?;
    let engine = ProxyRuntimeEngine::bootstrap(
        1,
        &compiled.config,
        &RuntimeOverlay::default(),
        Arc::new(telemetry),
        Http01ChallengeMap::new(),
    )?;
    let (mut client, server) =
        serve_with(engine.proxy_for_listener("127.0.0.1:18096", false, true)).await?;
    let mut wire = b"PROXY TCP4 198.51.100.77 10.0.0.1 54321 80\r\n".to_vec();
    wire.extend_from_slice(REQ);
    write_all(&mut client, &wire, false).await?;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out)).await??;
    tokio::time::timeout(Duration::from_secs(10), server).await??;
    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(engine);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let logged = tokio::fs::read_to_string(&log).await?;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    assert!(
        logged.contains("pp=198.51.100.77:54321 200"),
        "log={logged}"
    );
    Ok(())
}
