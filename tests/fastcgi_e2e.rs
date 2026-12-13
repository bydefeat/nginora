#![forbid(unsafe_code)]

//! End-to-end FastCGI integration tests covering TCP and Unix Domain Socket mock PHP-FPM servers,
//! `fastcgi_param`/`fastcgi_index`/`fastcgi_split_path_info` propagation, >64 KiB chunked
//! `FCGI_STDIN`/`FCGI_STDOUT` framing and streaming, cross-thread `FCGI_KEEP_CONN` pooling and
//! stale connection recovery, `Status:`/`Location:` CGI parsing, `FCGI_STDERR`, and timeout /
//! protocol error propagation.

use std::collections::HashMap;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use nginora_config::{DurationSpec, FastCgiConfig};
use nginora_fastcgi::{
    BeginRequestBody, CompiledFastCgiConfig, DEFAULT_REQUEST_ID, EndRequestBody, FCGI_KEEP_CONN,
    FCGI_MAX_CONTENT_LEN, FastCgiClient, FastCgiEndpoint, FastCgiError, FastCgiPool,
    FastCgiPoolConfig, FastCgiRequestMeta, FastCgiRequestOptions, ProtocolStatus, RecordType,
    decode_name_value_pairs, read_record, write_empty_record, write_record,
};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Notify;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// Captured incoming FastCGI request received by a mock PHP-FPM worker.
#[derive(Debug, Clone)]
struct CapturedRequest {
    request_id: u16,
    keep_conn: bool,
    params: Vec<(String, String)>,
    stdin: Bytes,
    stdin_record_count: usize,
    conn_req_index: usize,
}

impl CapturedRequest {
    fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Scripted behavior for the mock PHP-FPM responder.
#[derive(Debug, Clone)]
enum MockAction {
    /// Send normal `FCGI_STDOUT` chunks, optional `FCGI_STDERR` chunks, and `FCGI_END_REQUEST`.
    Respond {
        stdout_chunks: Vec<Vec<u8>>,
        stderr_chunks: Vec<Vec<u8>>,
        app_status: u32,
        protocol_status: ProtocolStatus,
        /// If `true`, close the transport immediately after `FCGI_END_REQUEST` even if
        /// `FCGI_KEEP_CONN` was set (simulates PHP-FPM `pm.max_requests` or idle recycle).
        close_after: bool,
    },
    /// Sleep before writing any response records (tests `fastcgi_read_timeout`).
    DelayBeforeResponse { delay: Duration },
    /// Write header chunk, sleep, then write trailing chunk (tests mid-stream read timeout).
    DelayMidStream {
        head_chunk: Vec<u8>,
        delay: Duration,
        tail_chunk: Vec<u8>,
    },
    /// Send headers without terminator and immediately finish `FCGI_STDOUT` + `FCGI_END_REQUEST`.
    MalformedHeaders { raw_stdout: Vec<u8> },
}

impl MockAction {
    fn ok_text(body: impl Into<Vec<u8>>) -> Self {
        let mut payload = b"Content-Type: text/plain\r\n\r\n".to_vec();
        payload.extend_from_slice(&body.into());
        Self::Respond {
            stdout_chunks: vec![payload],
            stderr_chunks: Vec::new(),
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
            close_after: false,
        }
    }
}

type MockHandler = Arc<dyn Fn(CapturedRequest) -> MockAction + Send + Sync>;

struct MockServerStats {
    accepted_connections: AtomicUsize,
    requests_handled: AtomicUsize,
    close_idle_notify: Option<Arc<Notify>>,
}

impl MockServerStats {
    fn new(close_idle_notify: Option<Arc<Notify>>) -> Self {
        Self {
            accepted_connections: AtomicUsize::new(0),
            requests_handled: AtomicUsize::new(0),
            close_idle_notify,
        }
    }
}

struct MockPhpFpmTcp {
    addr: SocketAddr,
    stats: Arc<MockServerStats>,
    task: tokio::task::JoinHandle<()>,
}

impl MockPhpFpmTcp {
    async fn start(
        handler: MockHandler,
        close_idle_notify: Option<Arc<Notify>>,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let stats = Arc::new(MockServerStats::new(close_idle_notify));
        let stats_bg = Arc::clone(&stats);

        let task = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                stats_bg
                    .accepted_connections
                    .fetch_add(1, Ordering::Relaxed);
                let handler = Arc::clone(&handler);
                let stats_conn = Arc::clone(&stats_bg);
                tokio::spawn(async move {
                    serve_fastcgi_connection(stream, handler, stats_conn).await;
                });
            }
        });

        Ok(Self { addr, stats, task })
    }

    fn pass_addr(&self) -> String {
        self.addr.to_string()
    }

    fn endpoint(&self) -> Result<FastCgiEndpoint, FastCgiError> {
        FastCgiEndpoint::parse(&self.pass_addr())
    }
}

impl Drop for MockPhpFpmTcp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct MockPhpFpmUds {
    _dir: TempDir,
    sock_path: PathBuf,
    stats: Arc<MockServerStats>,
    task: tokio::task::JoinHandle<()>,
}

impl MockPhpFpmUds {
    async fn start(
        handler: MockHandler,
        close_idle_notify: Option<Arc<Notify>>,
    ) -> Result<Self, std::io::Error> {
        let dir = tempfile::tempdir()?;
        let sock_path = dir.path().join("php-fpm.sock");
        let listener = UnixListener::bind(&sock_path)?;
        let stats = Arc::new(MockServerStats::new(close_idle_notify));
        let stats_bg = Arc::clone(&stats);

        let task = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                stats_bg
                    .accepted_connections
                    .fetch_add(1, Ordering::Relaxed);
                let handler = Arc::clone(&handler);
                let stats_conn = Arc::clone(&stats_bg);
                tokio::spawn(async move {
                    serve_fastcgi_connection(stream, handler, stats_conn).await;
                });
            }
        });

        Ok(Self {
            _dir: dir,
            sock_path,
            stats,
            task,
        })
    }

    fn pass_addr(&self) -> String {
        format!("unix:{}", self.sock_path.display())
    }

    fn endpoint(&self) -> Result<FastCgiEndpoint, FastCgiError> {
        FastCgiEndpoint::parse(&self.pass_addr())
    }
}

impl Drop for MockPhpFpmUds {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_fastcgi_connection<S>(
    mut stream: S,
    handler: MockHandler,
    stats: Arc<MockServerStats>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut conn_req_index = 0usize;

    loop {
        let begin_rec = if let Some(notify) = &stats.close_idle_notify {
            if conn_req_index > 0 {
                tokio::select! {
                    () = notify.notified() => return,
                    res = read_record(&mut stream) => match res {
                        Ok(rec) => rec,
                        Err(_) => return,
                    },
                }
            } else {
                match read_record(&mut stream).await {
                    Ok(rec) => rec,
                    Err(_) => return,
                }
            }
        } else {
            match read_record(&mut stream).await {
                Ok(rec) => rec,
                Err(_) => return,
            }
        };

        if begin_rec.header.record_type != RecordType::BeginRequest {
            return;
        }
        let Ok(begin_body) = BeginRequestBody::decode(&begin_rec.content) else {
            return;
        };
        let request_id = begin_rec.header.request_id;
        let keep_conn = (begin_body.flags & FCGI_KEEP_CONN) != 0;

        // Read FCGI_PARAMS until empty terminator.
        let mut raw_params = BytesMut::new();
        loop {
            let Ok(rec) = read_record(&mut stream).await else {
                return;
            };
            if rec.header.record_type != RecordType::Params {
                return;
            }
            if rec.content.is_empty() {
                break;
            }
            raw_params.extend_from_slice(&rec.content);
        }
        let Ok(raw_kv) = decode_name_value_pairs(&raw_params) else {
            return;
        };
        let params: Vec<(String, String)> = raw_kv
            .into_iter()
            .map(|(k, v)| {
                (
                    String::from_utf8_lossy(&k).into_owned(),
                    String::from_utf8_lossy(&v).into_owned(),
                )
            })
            .collect();

        // Read FCGI_STDIN until empty terminator.
        let mut stdin_buf = BytesMut::new();
        let mut stdin_record_count = 0usize;
        loop {
            let Ok(rec) = read_record(&mut stream).await else {
                return;
            };
            if rec.header.record_type != RecordType::Stdin {
                return;
            }
            if rec.content.is_empty() {
                break;
            }
            stdin_record_count += 1;
            stdin_buf.extend_from_slice(&rec.content);
        }

        stats.requests_handled.fetch_add(1, Ordering::Relaxed);
        let captured = CapturedRequest {
            request_id,
            keep_conn,
            params,
            stdin: stdin_buf.freeze(),
            stdin_record_count,
            conn_req_index,
        };
        conn_req_index += 1;

        let action = handler(captured);
        match action {
            MockAction::Respond {
                stdout_chunks,
                stderr_chunks,
                app_status,
                protocol_status,
                close_after,
            } => {
                let mut out = BytesMut::new();
                for chunk in &stderr_chunks {
                    for slice in chunk.chunks(FCGI_MAX_CONTENT_LEN) {
                        if write_record(&mut out, RecordType::Stderr, request_id, slice).is_err() {
                            return;
                        }
                    }
                }
                if !stderr_chunks.is_empty() {
                    write_empty_record(&mut out, RecordType::Stderr, request_id);
                }

                for chunk in &stdout_chunks {
                    if chunk.len() <= FCGI_MAX_CONTENT_LEN {
                        if write_record(&mut out, RecordType::Stdout, request_id, chunk).is_err() {
                            return;
                        }
                    } else {
                        for slice in chunk.chunks(FCGI_MAX_CONTENT_LEN) {
                            if write_record(&mut out, RecordType::Stdout, request_id, slice)
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                write_empty_record(&mut out, RecordType::Stdout, request_id);

                let end = EndRequestBody {
                    app_status,
                    protocol_status,
                };
                if write_record(&mut out, RecordType::EndRequest, request_id, &end.encode())
                    .is_err()
                {
                    return;
                }

                if stream.write_all(&out).await.is_err() || stream.flush().await.is_err() {
                    return;
                }

                if !keep_conn || close_after {
                    return;
                }
            }
            MockAction::DelayBeforeResponse { delay } => {
                tokio::time::sleep(delay).await;
                return;
            }
            MockAction::DelayMidStream {
                head_chunk,
                delay,
                tail_chunk,
            } => {
                let mut first = BytesMut::new();
                if write_record(&mut first, RecordType::Stdout, request_id, &head_chunk).is_err() {
                    return;
                }
                if stream.write_all(&first).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                tokio::time::sleep(delay).await;

                let mut second = BytesMut::new();
                let _ = write_record(&mut second, RecordType::Stdout, request_id, &tail_chunk);
                write_empty_record(&mut second, RecordType::Stdout, request_id);
                let end = EndRequestBody {
                    app_status: 0,
                    protocol_status: ProtocolStatus::RequestComplete,
                };
                let _ = write_record(
                    &mut second,
                    RecordType::EndRequest,
                    request_id,
                    &end.encode(),
                );
                let _ = stream.write_all(&second).await;
                let _ = stream.flush().await;
                return;
            }
            MockAction::MalformedHeaders { raw_stdout } => {
                let mut out = BytesMut::new();
                if write_record(&mut out, RecordType::Stdout, request_id, &raw_stdout).is_err() {
                    return;
                }
                write_empty_record(&mut out, RecordType::Stdout, request_id);
                let end = EndRequestBody {
                    app_status: 0,
                    protocol_status: ProtocolStatus::RequestComplete,
                };
                if write_record(&mut out, RecordType::EndRequest, request_id, &end.encode())
                    .is_err()
                {
                    return;
                }
                let _ = stream.write_all(&out).await;
                let _ = stream.flush().await;
                return;
            }
        }
    }
}

#[tokio::test]
async fn tcp_and_uds_param_index_and_split_path_info_propagation() -> TestResult {
    let echo_handler: MockHandler = Arc::new(|req: CapturedRequest| {
        let mut lines = Vec::new();
        for key in [
            "SCRIPT_NAME",
            "SCRIPT_FILENAME",
            "PATH_INFO",
            "QUERY_STRING",
            "REQUEST_METHOD",
            "DOCUMENT_ROOT",
            "HTTPS",
            "CUSTOM_VAR",
            "LITERAL_DOLLAR",
            "SERVER_SOFTWARE",
            "HTTP_X_TRACE_ID",
            "HTTP_COOKIE",
            "HTTP_X_MULTI",
        ] {
            let val = req.param(key).unwrap_or("");
            lines.push(format!("{key}={val}"));
        }
        lines.push(format!("REQ_ID={}", req.request_id));
        lines.push(format!("STDIN={}", String::from_utf8_lossy(&req.stdin)));
        MockAction::ok_text(lines.join("\n").into_bytes())
    });

    let tcp_server = MockPhpFpmTcp::start(Arc::clone(&echo_handler), None).await?;
    let uds_server = MockPhpFpmUds::start(Arc::clone(&echo_handler), None).await?;
    let client = FastCgiClient::default();

    // 1. Test TCP with `fastcgi_split_path_info`, custom `fastcgi_param`, overrides, and HTTPS.
    let tcp_cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: tcp_server.pass_addr(),
        params: vec![
            (
                "SCRIPT_FILENAME".to_owned(),
                "$document_root$fastcgi_script_name".to_owned(),
            ),
            ("PATH_INFO".to_owned(), "$fastcgi_path_info".to_owned()),
            ("CUSTOM_VAR".to_owned(), "env-${app_env}".to_owned()),
            ("LITERAL_DOLLAR".to_owned(), r"price=\$42".to_owned()),
            (
                "SERVER_SOFTWARE".to_owned(),
                "nginora-custom/1.0".to_owned(),
            ),
        ],
        index: Some("index.php".to_owned()),
        split_path_info: Some(r"^(.+?\.php)(/.*)$".to_owned()),
        read_timeout: Some(DurationSpec::from_secs(5)),
        send_timeout: Some(DurationSpec::from_secs(5)),
        keep_conn: true,
    })?;

    let mut extra_vars = HashMap::new();
    extra_vars.insert("app_env".to_owned(), "production".to_owned());

    let meta_split = FastCgiRequestMeta {
        method: "POST".to_owned(),
        uri: "/app/index.php/users/42/profile".to_owned(),
        request_uri: "/app/index.php/users/42/profile?tab=settings".to_owned(),
        query_string: "tab=settings".to_owned(),
        document_root: "/var/www/html".to_owned(),
        server_protocol: "HTTP/1.1".to_owned(),
        scheme: "https".to_owned(),
        server_name: "php.example.com".to_owned(),
        server_addr: "127.0.0.1".to_owned(),
        server_port: 443,
        remote_addr: "198.51.100.7".to_owned(),
        remote_port: 54321,
        content_type: Some("application/x-www-form-urlencoded".to_owned()),
        content_length: Some(11),
        headers: vec![
            ("X-Trace-Id".to_owned(), "trace-abc".to_owned()),
            ("Cookie".to_owned(), "sid=1".to_owned()),
            ("Cookie".to_owned(), "theme=dark".to_owned()),
            ("X-Multi".to_owned(), "one".to_owned()),
            ("X-Multi".to_owned(), "two".to_owned()),
        ],
    };

    let resp_tcp = client
        .execute(&tcp_cfg, &meta_split, Some(&extra_vars), b"hello=world")
        .await?;
    assert_eq!(resp_tcp.status, 200);
    let body_tcp = std::str::from_utf8(&resp_tcp.body)?;
    assert!(body_tcp.contains("SCRIPT_NAME=/app/index.php"));
    assert!(body_tcp.contains("SCRIPT_FILENAME=/var/www/html/app/index.php"));
    assert!(body_tcp.contains("PATH_INFO=/users/42/profile"));
    assert!(body_tcp.contains("QUERY_STRING=tab=settings"));
    assert!(body_tcp.contains("REQUEST_METHOD=POST"));
    assert!(body_tcp.contains("DOCUMENT_ROOT=/var/www/html"));
    assert!(body_tcp.contains("HTTPS=on"));
    assert!(body_tcp.contains("CUSTOM_VAR=env-production"));
    assert!(body_tcp.contains("LITERAL_DOLLAR=price=$42"));
    assert!(body_tcp.contains("SERVER_SOFTWARE=nginora-custom/1.0"));
    assert!(body_tcp.contains("HTTP_X_TRACE_ID=trace-abc"));
    assert!(body_tcp.contains("HTTP_COOKIE=sid=1; theme=dark"));
    assert!(body_tcp.contains("HTTP_X_MULTI=one, two"));
    assert!(body_tcp.contains(&format!("REQ_ID={DEFAULT_REQUEST_ID}")));
    assert!(body_tcp.contains("STDIN=hello=world"));

    // 2. Test UDS with `fastcgi_index` appended to directory URI `/admin/`.
    let uds_cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: uds_server.pass_addr(),
        params: vec![(
            "SCRIPT_FILENAME".to_owned(),
            "$document_root$fastcgi_script_name".to_owned(),
        )],
        index: Some("index.php".to_owned()),
        split_path_info: Some(r"^(.+?\.php)(/.*)$".to_owned()),
        read_timeout: Some(DurationSpec::from_secs(5)),
        send_timeout: Some(DurationSpec::from_secs(5)),
        keep_conn: true,
    })?;

    let meta_index = FastCgiRequestMeta {
        method: "GET".to_owned(),
        uri: "/admin/".to_owned(),
        request_uri: "/admin/".to_owned(),
        document_root: "/srv/wordpress".to_owned(),
        scheme: "http".to_owned(),
        ..FastCgiRequestMeta::default()
    };

    let resp_uds = client.execute(&uds_cfg, &meta_index, None, b"").await?;
    assert_eq!(resp_uds.status, 200);
    let body_uds = std::str::from_utf8(&resp_uds.body)?;
    assert!(body_uds.contains("SCRIPT_NAME=/admin/index.php"));
    assert!(body_uds.contains("SCRIPT_FILENAME=/srv/wordpress/admin/index.php"));
    assert!(body_uds.contains("PATH_INFO=\n"));
    assert!(body_uds.contains("HTTPS=\n"));

    Ok(())
}

#[tokio::test]
async fn large_chunked_stdin_and_streaming_stdout_over_64kib() -> TestResult {
    // > 200 KiB payload (>3 FastCGI 65535-byte records) to verify multi-record STDIN & STDOUT.
    let payload_len = 220 * 1024 + 137;
    let request_body: Vec<u8> = (0..payload_len)
        .map(|i| u8::try_from((i * 31 + 17) % 251).unwrap_or(0))
        .collect();
    let expected_body = request_body.clone();

    let observed_stdin_records = Arc::new(AtomicUsize::new(0));
    let observed_stdin_records_bg = Arc::clone(&observed_stdin_records);

    let handler: MockHandler = Arc::new(move |req: CapturedRequest| {
        observed_stdin_records_bg.store(req.stdin_record_count, Ordering::Relaxed);

        // Split CGI headers across two records right in the middle of `\r\n\r\n`,
        // then stream back the entire >200 KiB body across multiple >64 KiB & small chunks.
        let mut chunks = vec![
            b"Content-Type: application/octet-stream\r\nX-Streamed: yes\r\n".to_vec(),
            b"\r\n".to_vec(),
        ];
        // Chunk the echoed body into 40 KiB slices so streaming yields multiple chunks.
        for slice in req.stdin.chunks(40 * 1024) {
            chunks.push(slice.to_vec());
        }
        MockAction::Respond {
            stdout_chunks: chunks,
            stderr_chunks: Vec::new(),
            app_status: 0,
            protocol_status: ProtocolStatus::RequestComplete,
            close_after: false,
        }
    });

    let server = MockPhpFpmTcp::start(handler, None).await?;
    let endpoint = server.endpoint()?;
    let client = FastCgiClient::default();

    let params = vec![
        ("REQUEST_METHOD".to_owned(), "POST".to_owned()),
        ("CONTENT_LENGTH".to_owned(), payload_len.to_string()),
    ];
    let opts = FastCgiRequestOptions {
        keep_conn: true,
        read_timeout: Duration::from_secs(10),
        send_timeout: Duration::from_secs(10),
        ..FastCgiRequestOptions::default()
    };

    let mut stream = client
        .execute_streaming_with_params(&endpoint, &params, &request_body, opts)
        .await?;

    assert_eq!(stream.head().status, 200);
    assert!(
        stream
            .head()
            .headers
            .iter()
            .any(|(k, v)| k == "X-Streamed" && v == "yes")
    );

    let mut received = Vec::with_capacity(payload_len);
    let mut chunk_count = 0usize;
    while let Some(chunk) = stream.next_body_chunk().await? {
        assert!(!chunk.is_empty());
        chunk_count += 1;
        received.extend_from_slice(&chunk);
    }

    // Verify multi-record STDIN framing (>3 records for ~220 KiB at 65535 max per record).
    let expected_min_records = payload_len.div_ceil(FCGI_MAX_CONTENT_LEN);
    assert!(
        observed_stdin_records.load(Ordering::Relaxed) >= expected_min_records,
        "expected at least {expected_min_records} FCGI_STDIN records"
    );
    assert!(
        chunk_count >= 4,
        "expected streaming response to yield multiple chunks, got {chunk_count}"
    );
    assert_eq!(received.len(), expected_body.len());
    assert_eq!(received, expected_body);
    assert_eq!(
        stream.protocol_status(),
        Some(ProtocolStatus::RequestComplete)
    );
    assert_eq!(client.pool().idle_count(&endpoint).await, 1);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keep_conn_cross_thread_pooling_and_no_keep_conn_isolation() -> TestResult {
    let handler: MockHandler = Arc::new(|req: CapturedRequest| {
        let msg = format!(
            "req_idx={} keep={}",
            req.conn_req_index,
            u8::from(req.keep_conn)
        );
        MockAction::ok_text(msg.into_bytes())
    });

    let tcp_server = MockPhpFpmTcp::start(Arc::clone(&handler), None).await?;
    let uds_server = MockPhpFpmUds::start(Arc::clone(&handler), None).await?;

    let pool = FastCgiPool::new(FastCgiPoolConfig {
        max_idle_per_endpoint: 8,
        idle_timeout: Duration::from_secs(30),
        connect_timeout: Duration::from_secs(5),
        max_requests_per_conn: 100,
        ..FastCgiPoolConfig::default()
    });
    let client = Arc::new(FastCgiClient::new(pool));
    let tcp_ep = tcp_server.endpoint()?;
    let uds_ep = uds_server.endpoint()?;

    // Run 40 sequential+concurrent keepalive requests across 4 Tokio worker threads on both TCP and UDS.
    let mut join_set: JoinSet<Result<(), FastCgiError>> = JoinSet::new();
    for worker in 0..4usize {
        let client = Arc::clone(&client);
        let tcp_ep = tcp_ep.clone();
        let uds_ep = uds_ep.clone();
        join_set.spawn(async move {
            let opts = FastCgiRequestOptions {
                keep_conn: true,
                ..FastCgiRequestOptions::default()
            };
            let params = vec![("WORKER".to_owned(), worker.to_string())];
            for _ in 0..10 {
                let r1 = client
                    .execute_with_params(&tcp_ep, &params, b"", opts)
                    .await?;
                if r1.status != 200 {
                    return Err(FastCgiError::Protocol(format!(
                        "unexpected TCP status {}",
                        r1.status
                    )));
                }
                let r2 = client
                    .execute_with_params(&uds_ep, &params, b"", opts)
                    .await?;
                if r2.status != 200 {
                    return Err(FastCgiError::Protocol(format!(
                        "unexpected UDS status {}",
                        r2.status
                    )));
                }
            }
            Ok(())
        });
    }

    while let Some(res) = join_set.join_next().await {
        res??;
    }

    let stats = client.pool().stats();
    assert_eq!(stats.active_connections, 0);
    assert!(
        stats.pool_hits >= 60,
        "expected heavy cross-thread keepalive reuse, got stats={stats:?}"
    );
    assert!(
        tcp_server
            .stats
            .accepted_connections
            .load(Ordering::Relaxed)
            <= 8,
        "expected <= 8 TCP connections for 40 requests, got {}",
        tcp_server
            .stats
            .accepted_connections
            .load(Ordering::Relaxed)
    );
    assert!(
        uds_server
            .stats
            .accepted_connections
            .load(Ordering::Relaxed)
            <= 8,
        "expected <= 8 UDS connections for 40 requests, got {}",
        uds_server
            .stats
            .accepted_connections
            .load(Ordering::Relaxed)
    );
    assert_eq!(
        tcp_server.stats.requests_handled.load(Ordering::Relaxed),
        40
    );
    assert_eq!(
        uds_server.stats.requests_handled.load(Ordering::Relaxed),
        40
    );

    // Verify `keep_conn: false` never returns connections to a fresh pool.
    let no_keep_client = FastCgiClient::default();
    let opts_no_keep = FastCgiRequestOptions {
        keep_conn: false,
        ..FastCgiRequestOptions::default()
    };
    for _ in 0..3 {
        let resp = no_keep_client
            .execute_with_params(&tcp_ep, &[], b"", opts_no_keep)
            .await?;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.as_ref(), b"req_idx=0 keep=0");
    }
    assert_eq!(no_keep_client.pool().idle_count(&tcp_ep).await, 0);
    assert_eq!(no_keep_client.pool().stats().pool_hits, 0);
    assert_eq!(no_keep_client.pool().stats().connections_created, 3);

    Ok(())
}

#[tokio::test]
async fn stale_pooled_connection_recovery_on_tcp_and_uds() -> TestResult {
    // Case A: Backend closes connection immediately after finishing request #1 while client
    // still returns it to the pool (simulates PHP-FPM `pm.max_requests` recycle).
    let close_notify_tcp = Arc::new(Notify::new());
    let handler_tcp: MockHandler = Arc::new(|req: CapturedRequest| {
        MockAction::ok_text(format!("tcp-ok-{}", req.conn_req_index).into_bytes())
    });
    let tcp_server = MockPhpFpmTcp::start(handler_tcp, Some(Arc::clone(&close_notify_tcp))).await?;
    let tcp_ep = tcp_server.endpoint()?;

    let client = FastCgiClient::default();
    let opts = FastCgiRequestOptions {
        keep_conn: true,
        ..FastCgiRequestOptions::default()
    };

    let r1 = client.execute_with_params(&tcp_ep, &[], b"", opts).await?;
    assert_eq!(r1.status, 200);
    assert_eq!(client.pool().idle_count(&tcp_ep).await, 1);

    // Tell the mock PHP-FPM server to close the idle keepalive socket behind the client's back.
    close_notify_tcp.notify_waiters();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Request #2 must transparently detect/retry the stale socket and succeed on a fresh connection.
    let r2 = client.execute_with_params(&tcp_ep, &[], b"", opts).await?;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body.as_ref(), b"tcp-ok-0");
    assert_eq!(
        tcp_server
            .stats
            .accepted_connections
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(client.pool().stats().active_connections, 0);

    // Case B: Same stale connection recovery over Unix Domain Socket.
    let close_notify_uds = Arc::new(Notify::new());
    let handler_uds: MockHandler = Arc::new(|req: CapturedRequest| {
        MockAction::ok_text(format!("uds-ok-{}", req.conn_req_index).into_bytes())
    });
    let uds_server = MockPhpFpmUds::start(handler_uds, Some(Arc::clone(&close_notify_uds))).await?;
    let uds_ep = uds_server.endpoint()?;

    let u1 = client.execute_with_params(&uds_ep, &[], b"", opts).await?;
    assert_eq!(u1.status, 200);
    assert_eq!(client.pool().idle_count(&uds_ep).await, 1);

    close_notify_uds.notify_waiters();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let u2 = client.execute_with_params(&uds_ep, &[], b"", opts).await?;
    assert_eq!(u2.status, 200);
    assert_eq!(u2.body.as_ref(), b"uds-ok-0");
    assert_eq!(
        uds_server
            .stats
            .accepted_connections
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(client.pool().stats().active_connections, 0);

    Ok(())
}

#[tokio::test]
async fn status_parsing_location_implicit_302_and_stderr_error_propagation() -> TestResult {
    let handler: MockHandler = Arc::new(|req: CapturedRequest| {
        let mode = req.param("TEST_MODE").unwrap_or("default");
        match mode {
            "status_201" => MockAction::Respond {
                stdout_chunks: vec![
                    b"Status: 201 Created\r\nContent-Type: application/json\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; HttpOnly\r\n\r\n{\"created\":true}"
                        .to_vec(),
                ],
                stderr_chunks: Vec::new(),
                app_status: 0,
                protocol_status: ProtocolStatus::RequestComplete,
                close_after: false,
            },
            "location_implicit_302" => MockAction::Respond {
                stdout_chunks: vec![
                    b"Location: https://example.com/login\r\nContent-Type: text/html\r\n\r\nRedirecting..."
                        .to_vec(),
                ],
                stderr_chunks: Vec::new(),
                app_status: 0,
                protocol_status: ProtocolStatus::RequestComplete,
                close_after: false,
            },
            "location_explicit_301" => MockAction::Respond {
                stdout_chunks: vec![
                    b"Status: 301 Moved Permanently\r\nLocation: https://example.com/new\r\n\r\n"
                        .to_vec(),
                ],
                stderr_chunks: Vec::new(),
                app_status: 0,
                protocol_status: ProtocolStatus::RequestComplete,
                close_after: false,
            },
            "stderr_warning" => MockAction::Respond {
                stdout_chunks: vec![
                    b"Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nfatal"
                        .to_vec(),
                ],
                stderr_chunks: vec![
                    b"PHP Warning: Undefined variable $foo in /var/www/index.php on line 12\n"
                        .to_vec(),
                    b"PHP Fatal error: Uncaught RuntimeException\n".to_vec(),
                ],
                app_status: 255,
                protocol_status: ProtocolStatus::RequestComplete,
                close_after: false,
            },
            "overloaded" => MockAction::Respond {
                stdout_chunks: vec![b"Content-Type: text/plain\r\n\r\nbusy".to_vec()],
                stderr_chunks: vec![b"pm.max_children reached".to_vec()],
                app_status: 1,
                protocol_status: ProtocolStatus::Overloaded,
                close_after: true,
            },
            "unknown_role" => MockAction::Respond {
                stdout_chunks: vec![b"Content-Type: text/plain\r\n\r\n".to_vec()],
                stderr_chunks: Vec::new(),
                app_status: 0,
                protocol_status: ProtocolStatus::UnknownRole,
                close_after: true,
            },
            "cant_mpx" => MockAction::Respond {
                stdout_chunks: vec![b"Content-Type: text/plain\r\n\r\n".to_vec()],
                stderr_chunks: Vec::new(),
                app_status: 42,
                protocol_status: ProtocolStatus::CantMpxConn,
                close_after: true,
            },
            "timeout_before_headers" => MockAction::DelayBeforeResponse {
                delay: Duration::from_millis(400),
            },
            "timeout_mid_stream" => MockAction::DelayMidStream {
                head_chunk: b"Content-Type: text/plain\r\n\r\nfirst-chunk".to_vec(),
                delay: Duration::from_millis(400),
                tail_chunk: b"-never-arrives".to_vec(),
            },
            "malformed_headers" => MockAction::MalformedHeaders {
                raw_stdout: b"Content-Type: text/plain\r\nMissing-Terminator: yes".to_vec(),
            },
            _ => MockAction::ok_text(b"default"),
        }
    });

    let server = MockPhpFpmTcp::start(handler, None).await?;
    let endpoint = server.endpoint()?;
    let client = FastCgiClient::default();
    let opts = FastCgiRequestOptions {
        keep_conn: true,
        read_timeout: Duration::from_millis(120),
        send_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(2),
        ..FastCgiRequestOptions::default()
    };

    // 1. Explicit `Status: 201 Created`, stripped from headers, multi-value Set-Cookie preserved.
    let r201 = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "status_201".to_owned())],
            b"",
            opts,
        )
        .await?;
    assert_eq!(r201.status, 201);
    assert_eq!(r201.reason.as_deref(), Some("Created"));
    assert!(
        !r201
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("status")),
        "CGI Status pseudo-header must be stripped"
    );
    let cookies: Vec<&str> = r201
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(cookies, vec!["a=1; Path=/", "b=2; HttpOnly"]);
    assert_eq!(r201.body.as_ref(), br#"{"created":true}"#);

    // 2. `Location:` without `Status:` -> implicit 302 Found.
    let r302 = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "location_implicit_302".to_owned())],
            b"",
            opts,
        )
        .await?;
    assert_eq!(r302.status, 302);
    assert!(
        r302.headers
            .iter()
            .any(|(k, v)| k == "Location" && v == "https://example.com/login")
    );

    // 3. `Location:` with explicit `Status: 301 Moved Permanently` -> 301 preserved.
    let r301 = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "location_explicit_301".to_owned())],
            b"",
            opts,
        )
        .await?;
    assert_eq!(r301.status, 301);
    assert_eq!(r301.reason.as_deref(), Some("Moved Permanently"));

    // 4. `FCGI_STDERR` capture and non-zero `app_status`.
    let r_err = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "stderr_warning".to_owned())],
            b"",
            opts,
        )
        .await?;
    assert_eq!(r_err.status, 500);
    assert_eq!(r_err.app_status, 255);
    let stderr_str = std::str::from_utf8(&r_err.stderr)?;
    assert!(stderr_str.contains("PHP Warning: Undefined variable $foo"));
    assert!(stderr_str.contains("PHP Fatal error: Uncaught RuntimeException"));

    // 5. `FCGI_OVERLOADED` -> `BackendOverloaded` (HTTP 503).
    let overloaded_err = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "overloaded".to_owned())],
            b"",
            opts,
        )
        .await;
    match overloaded_err {
        Err(ref e @ FastCgiError::BackendOverloaded) => assert_eq!(e.to_http_status(), 503),
        other => return Err(format!("expected BackendOverloaded, got {other:?}").into()),
    }

    // 6. `FCGI_UNKNOWN_ROLE` -> `UnknownRole` (HTTP 502).
    let unknown_role_err = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "unknown_role".to_owned())],
            b"",
            opts,
        )
        .await;
    match unknown_role_err {
        Err(ref e @ FastCgiError::UnknownRole) => assert_eq!(e.to_http_status(), 502),
        other => return Err(format!("expected UnknownRole, got {other:?}").into()),
    }

    // 7. `FCGI_CANT_MPX_CONN` -> `RequestAborted` (HTTP 502).
    let cant_mpx_err = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "cant_mpx".to_owned())],
            b"",
            opts,
        )
        .await;
    match cant_mpx_err {
        Err(
            ref e @ FastCgiError::RequestAborted {
                app_status: 42,
                protocol_status: ProtocolStatus::CantMpxConn,
            },
        ) => assert_eq!(e.to_http_status(), 502),
        other => return Err(format!("expected RequestAborted(CantMpxConn), got {other:?}").into()),
    }

    // 8. Read timeout before response headers -> `ReadTimeout` (HTTP 504).
    let timeout_head = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "timeout_before_headers".to_owned())],
            b"",
            opts,
        )
        .await;
    match timeout_head {
        Err(ref e @ FastCgiError::ReadTimeout(_)) => assert_eq!(e.to_http_status(), 504),
        other => return Err(format!("expected ReadTimeout before headers, got {other:?}").into()),
    }

    // 9. Read timeout mid-stream after first chunk -> `ReadTimeout` (HTTP 504) & socket discarded.
    let mut mid_stream = client
        .execute_streaming_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "timeout_mid_stream".to_owned())],
            b"",
            opts,
        )
        .await?;
    assert_eq!(mid_stream.head().status, 200);
    let first = mid_stream.next_body_chunk().await?;
    assert_eq!(first.as_deref(), Some(b"first-chunk".as_slice()));
    let second = mid_stream.next_body_chunk().await;
    match second {
        Err(ref e @ FastCgiError::ReadTimeout(_)) => assert_eq!(e.to_http_status(), 504),
        other => return Err(format!("expected ReadTimeout mid-stream, got {other:?}").into()),
    }

    // 10. Malformed CGI headers (missing CRLFCRLF/LFLF) -> `HeaderParse` (HTTP 502).
    let malformed = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "malformed_headers".to_owned())],
            b"",
            opts,
        )
        .await;
    match malformed {
        Err(ref e @ FastCgiError::HeaderParse(_)) => assert_eq!(e.to_http_status(), 502),
        other => return Err(format!("expected HeaderParse, got {other:?}").into()),
    }

    assert_eq!(client.pool().stats().active_connections, 0);
    Ok(())
}

#[tokio::test]
async fn security_hardening_httpoxy_header_smuggling_traversal_and_pool_cap() -> TestResult {
    let handler: MockHandler = Arc::new(|req: CapturedRequest| {
        let mode = req.param("TEST_MODE").unwrap_or("echo_proxy");
        match mode {
            "conflicting_cl" => MockAction::Respond {
                stdout_chunks: vec![
                    b"Content-Type: text/plain\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
                        .to_vec(),
                ],
                stderr_chunks: Vec::new(),
                app_status: 0,
                protocol_status: ProtocolStatus::RequestComplete,
                close_after: true,
            },
            "hop_by_hop" => MockAction::Respond {
                stdout_chunks: vec![
                    b"Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: X-Secret-Hop\r\nX-Secret-Hop: dropme\r\nX-Safe: keep\r\n\r\nok"
                        .to_vec(),
                ],
                stderr_chunks: Vec::new(),
                app_status: 0,
                protocol_status: ProtocolStatus::RequestComplete,
                close_after: false,
            },
            "slow" => MockAction::DelayMidStream {
                head_chunk: b"Content-Type: text/plain\r\n\r\npart1".to_vec(),
                delay: Duration::from_millis(250),
                tail_chunk: b"-part2".to_vec(),
            },
            _ => {
                let has_http_proxy = req.param("HTTP_PROXY").is_some();
                MockAction::ok_text(format!("HTTP_PROXY_PRESENT={has_http_proxy}").into_bytes())
            }
        }
    });

    let server = MockPhpFpmTcp::start(handler, None).await?;
    let endpoint = server.endpoint()?;
    let cfg = CompiledFastCgiConfig::compile(&FastCgiConfig {
        pass: server.pass_addr(),
        params: vec![(
            "SCRIPT_FILENAME".to_owned(),
            "$document_root$fastcgi_script_name".to_owned(),
        )],
        index: Some("index.php".to_owned()),
        split_path_info: None,
        read_timeout: Some(DurationSpec::from_secs(5)),
        send_timeout: Some(DurationSpec::from_secs(5)),
        keep_conn: true,
    })?;

    let client = FastCgiClient::default();

    // 1. NGN-SEC-013 (httpoxy): client `Proxy` header must be stripped unconditionally.
    let meta_httpoxy = FastCgiRequestMeta {
        method: "GET".to_owned(),
        uri: "/index.php".to_owned(),
        request_uri: "/index.php".to_owned(),
        document_root: "/var/www/html".to_owned(),
        headers: vec![(
            "Proxy".to_owned(),
            "http://attacker.invalid:8080".to_owned(),
        )],
        ..FastCgiRequestMeta::default()
    };
    let resp_proxy = client.execute(&cfg, &meta_httpoxy, None, b"").await?;
    assert_eq!(resp_proxy.status, 200);
    assert_eq!(resp_proxy.body.as_ref(), b"HTTP_PROXY_PRESENT=false");

    // 2. NGN-SEC-045: NUL byte and `..` path traversal rejected before contacting backend.
    let meta_traversal = FastCgiRequestMeta {
        method: "GET".to_owned(),
        uri: "/app/../etc/passwd".to_owned(),
        request_uri: "/app/../etc/passwd".to_owned(),
        document_root: "/var/www/html".to_owned(),
        ..FastCgiRequestMeta::default()
    };
    match client.execute(&cfg, &meta_traversal, None, b"").await {
        Err(ref e @ FastCgiError::InvalidParam(_)) => assert_eq!(e.to_http_status(), 400),
        other => return Err(format!("expected InvalidParam for traversal, got {other:?}").into()),
    }

    let meta_nul = FastCgiRequestMeta {
        method: "GET".to_owned(),
        uri: "/index.php\0.jpg".to_owned(),
        request_uri: "/index.php\0.jpg".to_owned(),
        document_root: "/var/www/html".to_owned(),
        ..FastCgiRequestMeta::default()
    };
    match client.execute(&cfg, &meta_nul, None, b"").await {
        Err(ref e @ FastCgiError::InvalidParam(_)) => assert_eq!(e.to_http_status(), 400),
        other => return Err(format!("expected InvalidParam for NUL byte, got {other:?}").into()),
    }

    // 3. NGN-SEC-022: conflicting Content-Length rejected with 502; hop-by-hop headers stripped.
    let opts = FastCgiRequestOptions {
        keep_conn: true,
        read_timeout: Duration::from_secs(2),
        ..FastCgiRequestOptions::default()
    };
    match client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "conflicting_cl".to_owned())],
            b"",
            opts,
        )
        .await
    {
        Err(ref e @ FastCgiError::HeaderParse(_)) => assert_eq!(e.to_http_status(), 502),
        other => {
            return Err(format!("expected HeaderParse for conflicting CL, got {other:?}").into());
        }
    }

    let resp_hop = client
        .execute_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "hop_by_hop".to_owned())],
            b"",
            opts,
        )
        .await?;
    assert_eq!(resp_hop.status, 200);
    assert!(
        !resp_hop.headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("x-secret-hop")
        }),
        "hop-by-hop and Connection-nominated headers must be stripped: {:?}",
        resp_hop.headers
    );
    assert!(
        resp_hop
            .headers
            .iter()
            .any(|(k, v)| k == "X-Safe" && v == "keep")
    );

    // 4. NGN-SEC-068: per-endpoint `max_active_per_endpoint` semaphore cap fails fast with 503.
    let capped_pool =
        FastCgiPool::new(FastCgiPoolConfig::default().with_max_active_per_endpoint(Some(1)));
    let capped_client = FastCgiClient::new(capped_pool);
    let mut active_stream = capped_client
        .execute_streaming_with_params(
            &endpoint,
            &[("TEST_MODE".to_owned(), "slow".to_owned())],
            b"",
            opts,
        )
        .await?;
    match capped_client
        .execute_with_params(&endpoint, &[], b"", opts)
        .await
    {
        Err(ref e @ FastCgiError::PoolOverloaded { limit: 1 }) => {
            assert_eq!(e.to_http_status(), 503);
        }
        other => return Err(format!("expected PoolOverloaded(1), got {other:?}").into()),
    }
    // Drain and release permit; subsequent request must succeed.
    while active_stream.next_body_chunk().await?.is_some() {}
    let after_release = capped_client
        .execute_with_params(&endpoint, &[], b"", opts)
        .await?;
    assert_eq!(after_release.status, 200);

    Ok(())
}
