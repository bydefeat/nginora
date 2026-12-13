//! Wire-exact raw HTTP/1.1 client for conformance and differential testing.
//!
//! Sends `raw_uri` and `Host` byte-for-byte untouched on the TCP wire so percent-encoding
//! (`%2F`), double slashes (`//`), traversal probes (`../../`), and custom `Host: NAME:PORT`
//! headers are never silently mutated by a high-level URL parser before reaching the proxy.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::ConformanceError;
use crate::schema::CaseRequest;

/// Parsed HTTP response captured from Nginora or `nginx:stable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHttpResponse {
    /// HTTP version string (e.g. `"HTTP/1.1"`).
    pub version: String,
    /// Numeric HTTP status code (e.g. `200`, `301`, `403`, `429`).
    pub status: u16,
    /// Lowercase response header map (multiple headers with identical names joined by `", "`).
    pub headers: BTreeMap<String, String>,
    /// Raw decoded response body bytes (chunked transfer encoding already decoded).
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    /// Returns the response body decoded lossily as UTF-8 for human assertions.
    #[must_use]
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Sends a single HTTP/1.1 request with `Connection: close` over TCP to `addr` and reads the
/// complete response within `timeout`.
///
/// # Errors
///
/// Returns [`ConformanceError`] on connect failure, timeout, or malformed HTTP response framing.
pub async fn send_raw_http1(
    addr: SocketAddr,
    req: &CaseRequest,
    timeout: Duration,
) -> Result<RawHttpResponse, ConformanceError> {
    let stage = std::sync::atomic::AtomicU8::new(0);
    tokio::time::timeout(timeout, send_raw_http1_inner(addr, req, &stage))
        .await
        .map_err(|_| {
            let phase = match stage.load(std::sync::atomic::Ordering::Relaxed) {
                0 => "tcp_connect",
                1 => "write_request",
                2 => "read_response_headers",
                3 => "read_response_body",
                _ => "unknown",
            };
            ConformanceError::Timeout(format!(
                "HTTP/1.1 request `{} {}` to {addr} timed out during `{phase}` after {timeout:?}",
                req.method, req.raw_uri
            ))
        })?
}

async fn send_raw_http1_inner(
    addr: SocketAddr,
    req: &CaseRequest,
    stage: &std::sync::atomic::AtomicU8,
) -> Result<RawHttpResponse, ConformanceError> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    stage.store(1, std::sync::atomic::Ordering::Relaxed);

    let version = match req.http_version.as_deref() {
        Some("1.0") => "HTTP/1.0",
        _ => "HTTP/1.1",
    };

    let body_bytes = req.body.as_deref().unwrap_or("").as_bytes();
    let mut wire = Vec::with_capacity(256 + body_bytes.len());
    wire.extend_from_slice(req.method.as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(req.raw_uri.as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(version.as_bytes());
    wire.extend_from_slice(b"\r\n");

    let has_explicit_host = req.headers.keys().any(|k| k.eq_ignore_ascii_case("host"));
    if !has_explicit_host {
        let host_val = req.host.clone().unwrap_or_else(|| addr.to_string());
        wire.extend_from_slice(b"Host: ");
        wire.extend_from_slice(host_val.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }

    let has_connection = req
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("connection"));
    if !has_connection {
        wire.extend_from_slice(b"Connection: close\r\n");
    }

    let has_content_length = req
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("content-length"));
    let is_chunked_req = req.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let has_transfer_encoding = req
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("transfer-encoding"));

    if !has_content_length
        && !has_transfer_encoding
        && (!body_bytes.is_empty() || req.method == "POST" || req.method == "PUT")
    {
        wire.extend_from_slice(format!("Content-Length: {}\r\n", body_bytes.len()).as_bytes());
    }

    for (k, v) in &req.headers {
        wire.extend_from_slice(k.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(v.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    if is_chunked_req {
        append_chunked_request_body(&mut wire, body_bytes);
    } else {
        wire.extend_from_slice(body_bytes);
    }

    stream.write_all(&wire).await?;
    stream.flush().await?;
    stage.store(2, std::sync::atomic::Ordering::Relaxed);

    read_http1_response(
        &mut stream,
        req.method.eq_ignore_ascii_case("HEAD"),
        Some(stage),
    )
    .await
}

/// Reads and parses an HTTP/1.x response from an async byte stream.
pub(crate) async fn read_http1_response(
    stream: &mut TcpStream,
    is_head_request: bool,
    stage: Option<&std::sync::atomic::AtomicU8>,
) -> Result<RawHttpResponse, ConformanceError> {
    let mut buf = Vec::with_capacity(4096);
    let mut scratch = [0_u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut scratch).await?;
        if n == 0 {
            return Err(ConformanceError::Protocol(
                "peer closed connection before completing HTTP response headers".to_owned(),
            ));
        }
        if let Some(chunk) = scratch.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if buf.len() > 256 * 1024 {
            return Err(ConformanceError::Protocol(
                "HTTP response headers exceeded 256 KiB safety limit".to_owned(),
            ));
        }
    };

    let header_bytes = buf.get(..header_end).unwrap_or(&[]);
    let header_text = String::from_utf8_lossy(header_bytes).into_owned();
    let mut lines = header_text.split("\r\n");

    let status_line = lines.next().ok_or_else(|| {
        ConformanceError::Protocol("missing HTTP response status line".to_owned())
    })?;
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts
        .next()
        .ok_or_else(|| ConformanceError::Protocol("missing HTTP version".to_owned()))?
        .to_owned();
    let status_str = status_parts.next().ok_or_else(|| {
        ConformanceError::Protocol(format!("malformed status line `{status_line}`"))
    })?;
    let status = status_str.parse::<u16>().map_err(|_| {
        ConformanceError::Protocol(format!("invalid status code in `{status_line}`"))
    })?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let lower_name = name.trim().to_ascii_lowercase();
        let trimmed_val = val.trim().to_owned();
        headers
            .entry(lower_name)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&trimmed_val);
            })
            .or_insert(trimmed_val);
    }

    let body_start = header_end.saturating_add(4);
    let mut remainder = buf.get(body_start..).unwrap_or(&[]).to_vec();
    if let Some(st) = stage {
        st.store(3, std::sync::atomic::Ordering::Relaxed);
    }

    if is_head_request || matches!(status, 100..=199 | 204 | 304) {
        return Ok(RawHttpResponse {
            version,
            status,
            headers,
            body: Vec::new(),
        });
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));

    let body = if is_chunked {
        read_chunked_body(stream, &mut remainder).await?
    } else if let Some(cl_str) = headers.get("content-length") {
        let expected_len = cl_str.parse::<usize>().map_err(|_| {
            ConformanceError::Protocol(format!("invalid Content-Length `{cl_str}`"))
        })?;
        while remainder.len() < expected_len {
            let n = stream.read(&mut scratch).await?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = scratch.get(..n) {
                remainder.extend_from_slice(chunk);
            }
        }
        remainder.truncate(expected_len);
        remainder
    } else {
        loop {
            let n = stream.read(&mut scratch).await?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = scratch.get(..n) {
                remainder.extend_from_slice(chunk);
            }
        }
        remainder
    };

    Ok(RawHttpResponse {
        version,
        status,
        headers,
        body,
    })
}

pub(crate) async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, ConformanceError> {
    let mut decoded = Vec::new();
    let mut scratch = [0_u8; 4096];
    let mut cursor: usize = 0;

    loop {
        let line_end = loop {
            let tail = buf.get(cursor..).unwrap_or(&[]);
            if let Some(rel) = find_subslice(tail, b"\r\n") {
                break cursor.saturating_add(rel);
            }
            let n = stream.read(&mut scratch).await?;
            if n == 0 {
                return Err(ConformanceError::Protocol(
                    "unexpected EOF reading chunk size line".to_owned(),
                ));
            }
            if let Some(chunk) = scratch.get(..n) {
                buf.extend_from_slice(chunk);
            }
        };

        let size_bytes = buf.get(cursor..line_end).unwrap_or(&[]);
        let size_line = String::from_utf8_lossy(size_bytes);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ConformanceError::Protocol(format!("invalid chunk size `{size_line}`")))?;

        cursor = line_end.saturating_add(2);
        if chunk_size == 0 {
            break;
        }

        let needed_end = cursor.saturating_add(chunk_size).saturating_add(2);
        while buf.len() < needed_end {
            let n = stream.read(&mut scratch).await?;
            if n == 0 {
                return Err(ConformanceError::Protocol(
                    "unexpected EOF reading chunk payload".to_owned(),
                ));
            }
            if let Some(chunk) = scratch.get(..n) {
                buf.extend_from_slice(chunk);
            }
        }

        let data_end = cursor.saturating_add(chunk_size);
        if let Some(payload) = buf.get(cursor..data_end) {
            decoded.extend_from_slice(payload);
        }
        cursor = needed_end;
    }

    Ok(decoded)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Encodes `body_bytes` into HTTP/1.1 chunked transfer-encoding frames (preserving pre-framed
/// chunk streams that already terminate with `0\r\n\r\n`, and splitting larger payloads into two
/// chunks so multi-chunk streaming inspection is exercised on the wire).
fn append_chunked_request_body(wire: &mut Vec<u8>, body_bytes: &[u8]) {
    if body_bytes.ends_with(b"0\r\n\r\n") {
        wire.extend_from_slice(body_bytes);
        return;
    }
    if body_bytes.is_empty() {
        wire.extend_from_slice(b"0\r\n\r\n");
        return;
    }
    if body_bytes.len() > 8 {
        let mid = body_bytes.len() / 2;
        if let (Some(first), Some(second)) = (body_bytes.get(..mid), body_bytes.get(mid..)) {
            wire.extend_from_slice(format!("{:x}\r\n", first.len()).as_bytes());
            wire.extend_from_slice(first);
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(format!("{:x}\r\n", second.len()).as_bytes());
            wire.extend_from_slice(second);
            wire.extend_from_slice(b"\r\n0\r\n\r\n");
            return;
        }
    }
    wire.extend_from_slice(format!("{:x}\r\n", body_bytes.len()).as_bytes());
    wire.extend_from_slice(body_bytes);
    wire.extend_from_slice(b"\r\n0\r\n\r\n");
}
