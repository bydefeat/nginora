//! End-to-end checks for the JA3/JA4 pre-TLS hook (`ClientHelloFingerprinter`) on real sockets:
//! real TLS clients, byte-dribbling clients, early data, oversized/garbage prefixes, early close,
//! concurrency, and (with `tls-rustls`) a full handshake through Pingora after the hook.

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
    let (tcp, _) = listener.accept().await?;
    let mut stream = L4Stream::from(tcp);
    tokio::time::timeout(
        Duration::from_secs(10),
        ClientHelloFingerprinter::default().process(&mut stream),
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
                ClientHelloFingerprinter::default()
                    .process(&mut stream)
                    .await?;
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

/// Full handshake through Pingora's rustls acceptor after the hook: proves the TLS backend
/// accepts the rewound stream and that the fingerprint survives into the TLS stream's digest.
#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn rustls_handshake_completes_after_hook_and_keeps_fingerprint() -> TestResult {
    use pingora_core::listeners::tls::TlsSettings;
    use pingora_core::protocols::ALPN;

    let ck = rcgen::generate_simple_self_signed(vec!["fp.example.test".to_owned()])?;
    let dir = std::env::temp_dir().join(format!("nginora-ja4-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, ck.cert.pem())?;
    std::fs::write(&key_path, ck.key_pair.serialize_pem())?;
    let mut settings = TlsSettings::intermediate(
        cert_path.to_str().ok_or("path")?,
        key_path.to_str().ok_or("path")?,
    )?;
    settings.set_alpn(ALPN::H2H1);
    let acceptor = settings.build();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let client = reqwest::Client::builder()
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
    let tls = acceptor.tls_handshake(stream).await?;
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
