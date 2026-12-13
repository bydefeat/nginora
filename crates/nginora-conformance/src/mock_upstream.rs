//! Self-contained async mock HTTP/1.1, WebSocket, SSE, and FastCGI v1 upstream servers.
//!
//! Captures exact wire-level `raw_uri`, method, headers/CGI params, and body bytes into an
//! inspectable request log so conformance tests can assert both echoed payloads and zero-call
//! guarantees (e.g., WAF pre-upstream blocks and SSRF denials).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

use crate::client::{find_subslice, read_chunked_body};
use crate::error::ConformanceError;
use crate::schema::{MockUpstreamSpec, UpstreamMode, UpstreamProtocol};

/// Wire-accurate record of a single request received by a mock upstream server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoPayload {
    /// Logical name of the mock upstream from the suite's `upstreams:` map.
    pub upstream: String,
    /// HTTP method (`GET`, `POST`, etc.) or FastCGI `REQUEST_METHOD`.
    pub method: String,
    /// Exact raw URI received on the request line or FastCGI `REQUEST_URI`.
    pub raw_uri: String,
    /// Wire protocol version (`"HTTP/1.1"`, `"HTTP/1.0"`, `"FCGI/1"`).
    pub version: String,
    /// Lowercase header map (or lowercase FastCGI parameter map).
    pub headers: BTreeMap<String, String>,
    /// UTF-8 (or lossy UTF-8) request body text.
    pub body: String,
}

/// Atomic wire counters for a [`RunningMockUpstream`] instance.
#[derive(Debug, Default)]
pub struct MockUpstreamCounters {
    /// Total TCP connections accepted by the mock listener.
    pub accepted_conns: AtomicUsize,
    /// Total HTTP/FastCGI request headers completely received.
    pub requests_in: AtomicUsize,
    /// Total HTTP/FastCGI responses completely flushed to the socket.
    pub responses_out: AtomicUsize,
}

/// Running handle to a single mock upstream server bound on `127.0.0.1:<ephemeral>`.
pub struct RunningMockUpstream {
    /// Logical upstream name.
    pub name: String,
    /// Bound loopback socket address.
    pub addr: SocketAddr,
    captured: Arc<Mutex<Vec<EchoPayload>>>,
    counters: Arc<MockUpstreamCounters>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl RunningMockUpstream {
    /// Spawns a mock upstream matching `spec` on an ephemeral `127.0.0.1:0` port.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError::Io`] if binding the loopback listener fails.
    pub async fn spawn(name: String, spec: MockUpstreamSpec) -> Result<Self, ConformanceError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);
        let counters = Arc::new(MockUpstreamCounters::default());
        let counters_bg = Arc::clone(&counters);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let up_name = name.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _peer)) = accept_res else {
                            continue;
                        };
                        counters_bg.accepted_conns.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.set_nodelay(true);
                        let conn_name = up_name.clone();
                        let conn_spec = spec.clone();
                        let conn_log = Arc::clone(&captured_bg);
                        let conn_cnt = Arc::clone(&counters_bg);
                        tokio::spawn(async move {
                            match conn_spec.protocol {
                                UpstreamProtocol::Fastcgi => {
                                    let _ = serve_fastcgi_conn(stream, conn_name, conn_spec, conn_log, conn_cnt).await;
                                }
                                UpstreamProtocol::Websocket
                                | UpstreamProtocol::Http1
                                | UpstreamProtocol::Http2 => {
                                    let _ = serve_http1_conn(stream, conn_name, conn_spec, conn_log, conn_cnt).await;
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            name,
            addr,
            captured,
            counters,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }

    /// Returns `(accepted_conns, requests_in, responses_out)` observed by this mock upstream.
    #[must_use]
    pub fn stats(&self) -> (usize, usize, usize) {
        (
            self.counters.accepted_conns.load(Ordering::Relaxed),
            self.counters.requests_in.load(Ordering::Relaxed),
            self.counters.responses_out.load(Ordering::Relaxed),
        )
    }

    /// Atomically drains and returns all requests captured since the previous drain.
    pub async fn drain_captured(&self) -> Vec<EchoPayload> {
        let mut guard = self.captured.lock().await;
        std::mem::take(&mut *guard)
    }

    /// Gracefully stops the mock upstream listener.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_millis(200), &mut self.task).await;
        self.task.abort();
    }
}

impl Drop for RunningMockUpstream {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

/// Group of named mock upstreams active for a [`crate::schema::ConformanceSuite`].
pub struct MockUpstreamCluster {
    upstreams: BTreeMap<String, RunningMockUpstream>,
}

impl MockUpstreamCluster {
    /// Starts all mock upstreams declared in `specs`.
    ///
    /// # Errors
    ///
    /// Returns [`ConformanceError::Io`] if any loopback listener cannot bind.
    pub async fn start(
        specs: &BTreeMap<String, MockUpstreamSpec>,
    ) -> Result<Self, ConformanceError> {
        let mut upstreams = BTreeMap::new();
        for (name, spec) in specs {
            let running = RunningMockUpstream::spawn(name.clone(), spec.clone()).await?;
            upstreams.insert(name.clone(), running);
        }
        Ok(Self { upstreams })
    }

    /// Renders `{{upstream.<name>.addr}}` and `{{upstream.<name>.port}}` placeholders in `conf`.
    #[must_use]
    pub fn substitute_placeholders(&self, mut conf: String) -> String {
        for (name, up) in &self.upstreams {
            let addr_token = format!("{{{{upstream.{name}.addr}}}}");
            let port_token = format!("{{{{upstream.{name}.port}}}}");
            conf = conf.replace(&addr_token, &up.addr.to_string());
            conf = conf.replace(&port_token, &up.addr.port().to_string());
        }
        conf
    }

    /// Drains all captured upstream calls across the entire cluster in deterministic upstream order.
    pub async fn drain_all_captured(&self) -> Vec<EchoPayload> {
        let mut all = Vec::new();
        for up in self.upstreams.values() {
            let mut part = up.drain_captured().await;
            all.append(&mut part);
        }
        all
    }

    /// Shuts down all mock upstreams in the cluster.
    pub async fn shutdown(self) {
        for (_name, up) in self.upstreams {
            up.shutdown().await;
        }
    }
}

async fn serve_http1_conn(
    mut stream: TcpStream,
    upstream_name: String,
    spec: MockUpstreamSpec,
    captured: Arc<Mutex<Vec<EchoPayload>>>,
    counters: Arc<MockUpstreamCounters>,
) -> Result<(), ConformanceError> {
    let mut buf = Vec::with_capacity(4096);
    let mut scratch = [0_u8; 4096];

    loop {
        let header_end = loop {
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                break pos;
            }
            let n = stream.read(&mut scratch).await?;
            if n == 0 {
                return Ok(());
            }
            if let Some(chunk) = scratch.get(..n) {
                buf.extend_from_slice(chunk);
            }
            if buf.len() > 256 * 1024 {
                return Err(ConformanceError::Protocol(
                    "upstream received >256 KiB request headers".to_owned(),
                ));
            }
        };

        let header_bytes = buf.get(..header_end).unwrap_or(&[]);
        let header_str = String::from_utf8_lossy(header_bytes).into_owned();
        let mut lines = header_str.split("\r\n");
        let req_line = lines
            .next()
            .ok_or_else(|| ConformanceError::Protocol("missing HTTP request line".to_owned()))?;
        let mut parts = req_line.splitn(3, ' ');
        let method = parts.next().unwrap_or("GET").to_owned();
        let raw_uri = parts.next().unwrap_or("/").to_owned();
        let version = parts.next().unwrap_or("HTTP/1.1").to_owned();

        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                headers
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }
        }

        let body_start = header_end.saturating_add(4);
        let mut remainder = buf.get(body_start..).unwrap_or(&[]).to_vec();

        let is_chunked = headers
            .get("transfer-encoding")
            .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));

        let (body_bytes, leftover) = if is_chunked {
            let decoded = read_chunked_body(&mut stream, &mut remainder).await?;
            (decoded, Vec::new())
        } else if let Some(cl_str) = headers.get("content-length") {
            let cl = cl_str.parse::<usize>().unwrap_or(0);
            while remainder.len() < cl {
                let n = stream.read(&mut scratch).await?;
                if n == 0 {
                    break;
                }
                if let Some(chunk) = scratch.get(..n) {
                    remainder.extend_from_slice(chunk);
                }
            }
            let body_part = remainder.get(..cl).unwrap_or(&remainder).to_vec();
            let rest = remainder.get(cl..).unwrap_or(&[]).to_vec();
            (body_part, rest)
        } else {
            (Vec::new(), remainder)
        };
        buf = leftover;
        counters.requests_in.fetch_add(1, Ordering::Relaxed);

        // Check for RFC 6455 WebSocket upgrade handshake (`Upgrade: websocket`)
        if spec.mode == UpstreamMode::WsEcho
            || headers
                .get("upgrade")
                .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
        {
            if let Some(ws_key) = headers.get("sec-websocket-key") {
                let accept_val =
                    tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_val}\r\n\r\n"
                );
                stream.write_all(resp.as_bytes()).await?;
                stream.flush().await?;
                return run_raw_ws_frame_echo(&mut stream).await;
            }
        }

        if let Some(delay) = spec.delay_ms {
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }

        let payload = EchoPayload {
            upstream: upstream_name.clone(),
            method,
            raw_uri,
            version: version.clone(),
            headers: headers.clone(),
            body: String::from_utf8_lossy(&body_bytes).into_owned(),
        };

        {
            let mut guard = captured.lock().await;
            guard.push(payload.clone());
        }

        if spec.mode == UpstreamMode::SseHeartbeat {
            let sse_hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
            stream.write_all(sse_hdr.as_bytes()).await?;
            stream.flush().await?;
            let mut seq: u64 = 0;
            loop {
                seq = seq.saturating_add(1);
                let frame = format!("data: heartbeat-{seq}\n\n");
                if stream.write_all(frame.as_bytes()).await.is_err() {
                    return Ok(());
                }
                if stream.flush().await.is_err() {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(35)).await;
            }
        }

        let want_close = version == "HTTP/1.0"
            || headers
                .get("connection")
                .is_some_and(|c| c.eq_ignore_ascii_case("close"));
        let conn_hdr = if want_close { "close" } else { "keep-alive" };

        let (status_code, default_ct, resp_body) = match spec.mode {
            UpstreamMode::StaticStatus => {
                let code = spec.status.unwrap_or(200);
                let text = spec.body.clone().unwrap_or_default();
                (code, "text/plain; charset=utf-8", text.into_bytes())
            }
            _ => {
                let code = spec.status.unwrap_or(200);
                let json = serde_json::to_vec(&payload)?;
                (code, "application/json", json)
            }
        };

        let custom_ct = spec
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str());
        let content_type = custom_ct.unwrap_or(default_ct);

        let reason = http_reason_phrase(status_code);
        let mut resp_head = format!(
            "HTTP/1.1 {status_code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n",
            resp_body.len()
        );
        for (hk, hv) in &spec.headers {
            if !hk.eq_ignore_ascii_case("content-type")
                && !hk.eq_ignore_ascii_case("content-length")
                && !hk.eq_ignore_ascii_case("connection")
            {
                resp_head.push_str(hk);
                resp_head.push_str(": ");
                resp_head.push_str(hv);
                resp_head.push_str("\r\n");
            }
        }
        resp_head.push_str("\r\n");
        stream.write_all(resp_head.as_bytes()).await?;
        stream.write_all(&resp_body).await?;
        stream.flush().await?;
        counters.responses_out.fetch_add(1, Ordering::Relaxed);

        if want_close {
            return Ok(());
        }
    }
}

/// Pure-Rust RFC 6455 bidirectional frame echo loop (handles masked client frames -> unmasked
/// server frames, Ping -> Pong, and Close frames cleanly).
async fn run_raw_ws_frame_echo(stream: &mut TcpStream) -> Result<(), ConformanceError> {
    let mut header = [0_u8; 2];
    loop {
        if stream.read_exact(&mut header).await.is_err() {
            return Ok(());
        }
        let b0 = header.first().copied().unwrap_or(0);
        let b1 = header.get(1).copied().unwrap_or(0);
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let len7 = usize::from(b1 & 0x7f);

        let payload_len = if len7 == 126 {
            let mut ext = [0_u8; 2];
            stream.read_exact(&mut ext).await?;
            usize::from(u16::from_be_bytes(ext))
        } else if len7 == 127 {
            let mut ext = [0_u8; 8];
            stream.read_exact(&mut ext).await?;
            usize::try_from(u64::from_be_bytes(ext)).unwrap_or(0)
        } else {
            len7
        };

        let mut mask_key = [0_u8; 4];
        if masked {
            stream.read_exact(&mut mask_key).await?;
        }

        let mut payload = vec![0_u8; payload_len];
        if payload_len > 0 {
            stream.read_exact(&mut payload).await?;
        }
        if masked {
            for (idx, byte) in payload.iter_mut().enumerate() {
                if let Some(m) = mask_key.get(idx % 4) {
                    *byte ^= *m;
                }
            }
        }

        if opcode == 0x08 {
            // Close frame
            let _ = stream.write_all(&[0x88, 0x00]).await;
            let _ = stream.flush().await;
            return Ok(());
        }

        let resp_opcode = if opcode == 0x09 { 0x0a } else { opcode };
        let mut out = Vec::with_capacity(10 + payload.len());
        out.push(0x80 | resp_opcode);
        if payload.len() < 126 {
            out.push(u8::try_from(payload.len()).unwrap_or(0));
        } else if let Ok(len16) = u16::try_from(payload.len()) {
            out.push(126);
            out.extend_from_slice(&len16.to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(&payload);
        stream.write_all(&out).await?;
        stream.flush().await?;
    }
}

/// Pure-Rust FastCGI v1 responder (`FCGI_RESPONDER`) supporting `FCGI_KEEP_CONN`.
async fn serve_fastcgi_conn(
    mut stream: TcpStream,
    upstream_name: String,
    spec: MockUpstreamSpec,
    captured: Arc<Mutex<Vec<EchoPayload>>>,
    counters: Arc<MockUpstreamCounters>,
) -> Result<(), ConformanceError> {
    const FCGI_VERSION_1: u8 = 1;
    const FCGI_BEGIN_REQUEST: u8 = 1;
    const FCGI_END_REQUEST: u8 = 3;
    const FCGI_PARAMS: u8 = 4;
    const FCGI_STDIN: u8 = 5;
    const FCGI_STDOUT: u8 = 6;
    const FCGI_KEEP_CONN: u8 = 1;

    let mut keep_conn = false;
    let mut params_buf = Vec::new();
    let mut stdin_buf = Vec::new();
    let mut hdr = [0_u8; 8];

    loop {
        if stream.read_exact(&mut hdr).await.is_err() {
            return Ok(());
        }

        let rec_type = hdr.get(1).copied().unwrap_or(0);
        let req_id = u16::from_be_bytes([
            hdr.get(2).copied().unwrap_or(0),
            hdr.get(3).copied().unwrap_or(0),
        ]);
        let content_len = usize::from(u16::from_be_bytes([
            hdr.get(4).copied().unwrap_or(0),
            hdr.get(5).copied().unwrap_or(0),
        ]));
        let pad_len = usize::from(hdr.get(6).copied().unwrap_or(0));

        let mut content = vec![0_u8; content_len];
        if content_len > 0 {
            stream.read_exact(&mut content).await?;
        }
        if pad_len > 0 {
            let mut pad = vec![0_u8; pad_len];
            stream.read_exact(&mut pad).await?;
        }

        match rec_type {
            FCGI_BEGIN_REQUEST => {
                let flags = content.get(2).copied().unwrap_or(0);
                keep_conn = (flags & FCGI_KEEP_CONN) != 0;
                params_buf.clear();
                stdin_buf.clear();
            }
            FCGI_PARAMS => {
                if content_len > 0 {
                    params_buf.extend_from_slice(&content);
                }
            }
            FCGI_STDIN => {
                if content_len > 0 {
                    stdin_buf.extend_from_slice(&content);
                } else {
                    // End of FCGI_STDIN -> execute mock responder!
                    counters.requests_in.fetch_add(1, Ordering::Relaxed);
                    if let Some(delay) = spec.delay_ms {
                        if delay > 0 {
                            tokio::time::sleep(Duration::from_millis(delay)).await;
                        }
                    }

                    let params = decode_fcgi_params(&params_buf);
                    let method = params
                        .get("request_method")
                        .cloned()
                        .unwrap_or_else(|| "GET".to_owned());
                    let raw_uri = params
                        .get("request_uri")
                        .cloned()
                        .unwrap_or_else(|| "/".to_owned());

                    let payload = EchoPayload {
                        upstream: upstream_name.clone(),
                        method,
                        raw_uri,
                        version: "FCGI/1".to_owned(),
                        headers: params,
                        body: String::from_utf8_lossy(&stdin_buf).into_owned(),
                    };

                    {
                        let mut guard = captured.lock().await;
                        guard.push(payload.clone());
                    }

                    let status_code = spec.status.unwrap_or(200);
                    let reason = http_reason_phrase(status_code);
                    let json_bytes = serde_json::to_vec(&payload)?;
                    let mut stdout_payload = format!(
                        "Status: {status_code} {reason}\r\nContent-Type: application/json\r\nX-FastCGI-Mock: ok\r\nContent-Length: {}\r\n\r\n",
                        json_bytes.len()
                    )
                    .into_bytes();
                    stdout_payload.extend_from_slice(&json_bytes);

                    for chunk in stdout_payload.chunks(32_768) {
                        write_fcgi_record(&mut stream, FCGI_VERSION_1, FCGI_STDOUT, req_id, chunk)
                            .await?;
                    }
                    // Empty FCGI_STDOUT marks EOF
                    write_fcgi_record(&mut stream, FCGI_VERSION_1, FCGI_STDOUT, req_id, &[])
                        .await?;
                    // FCGI_END_REQUEST (appStatus = 0, protocolStatus = FCGI_REQUEST_COMPLETE = 0)
                    write_fcgi_record(
                        &mut stream,
                        FCGI_VERSION_1,
                        FCGI_END_REQUEST,
                        req_id,
                        &[0_u8; 8],
                    )
                    .await?;
                    stream.flush().await?;
                    counters.responses_out.fetch_add(1, Ordering::Relaxed);

                    if !keep_conn {
                        return Ok(());
                    }
                }
            }
            _ => {}
        }
    }
}

async fn write_fcgi_record(
    stream: &mut TcpStream,
    version: u8,
    rec_type: u8,
    req_id: u16,
    content: &[u8],
) -> Result<(), ConformanceError> {
    let len_u16 = u16::try_from(content.len()).map_err(|_| {
        ConformanceError::Protocol("FastCGI record content exceeds 65535 bytes".to_owned())
    })?;
    let pad_len = (8 - (content.len() % 8)) % 8;
    let pad_u8 = u8::try_from(pad_len).unwrap_or(0);
    let [id_hi, id_lo] = req_id.to_be_bytes();
    let [len_hi, len_lo] = len_u16.to_be_bytes();
    let hdr = [version, rec_type, id_hi, id_lo, len_hi, len_lo, pad_u8, 0];
    stream.write_all(&hdr).await?;
    if !content.is_empty() {
        stream.write_all(content).await?;
    }
    if pad_len > 0 {
        let zeros = [0_u8; 8];
        if let Some(pad_slice) = zeros.get(..pad_len) {
            stream.write_all(pad_slice).await?;
        }
    }
    Ok(())
}

fn decode_fcgi_params(buf: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut pos: usize = 0;
    while pos < buf.len() {
        let Some((name_len, next_pos)) = read_fcgi_len(buf, pos) else {
            break;
        };
        let Some((val_len, data_pos)) = read_fcgi_len(buf, next_pos) else {
            break;
        };
        let name_end = data_pos.saturating_add(name_len);
        let val_end = name_end.saturating_add(val_len);
        let Some(name_bytes) = buf.get(data_pos..name_end) else {
            break;
        };
        let Some(val_bytes) = buf.get(name_end..val_end) else {
            break;
        };
        let key = String::from_utf8_lossy(name_bytes).to_ascii_lowercase();
        let val = String::from_utf8_lossy(val_bytes).into_owned();
        map.insert(key, val);
        pos = val_end;
    }
    map
}

fn read_fcgi_len(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    let b0 = *buf.get(pos)?;
    if (b0 & 0x80) == 0 {
        Some((usize::from(b0), pos.saturating_add(1)))
    } else {
        let b1 = usize::from(*buf.get(pos.saturating_add(1))?);
        let b2 = usize::from(*buf.get(pos.saturating_add(2))?);
        let b3 = usize::from(*buf.get(pos.saturating_add(3))?);
        let len = (usize::from(b0 & 0x7f) << 24) | (b1 << 16) | (b2 << 8) | b3;
        Some((len, pos.saturating_add(4)))
    }
}

fn http_reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}
