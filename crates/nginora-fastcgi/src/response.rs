//! Incremental CGI/FastCGI response header parser (`Status:` and HTTP header framing).

use bytes::{Bytes, BytesMut};

use crate::error::FastCgiError;
use crate::protocol::ProtocolStatus;

/// Default maximum CGI response header block size (`64 KiB`).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Parsed CGI response head extracted from the start of `FCGI_STDOUT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastCgiResponseHead {
    /// HTTP status code (`200` by default, `302` if `Location:` is present without `Status:`, or
    /// parsed from the CGI `Status:` header).
    pub status: u16,
    /// Optional status reason phrase parsed from `Status: <code> <reason>`.
    pub reason: Option<String>,
    /// HTTP response headers with the CGI pseudo-header `Status` stripped (order and multi-value
    /// headers such as `Set-Cookie` preserved).
    pub headers: Vec<(String, String)>,
}

/// Complete buffered FastCGI response (convenient for small responses and testing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastCgiResponse {
    /// Parsed HTTP status code.
    pub status: u16,
    /// Optional status reason phrase from `Status:`.
    pub reason: Option<String>,
    /// Parsed HTTP response headers (`Status` stripped).
    pub headers: Vec<(String, String)>,
    /// Response body bytes from `FCGI_STDOUT` after the header separator.
    pub body: Bytes,
    /// Diagnostic error bytes emitted by the backend on `FCGI_STDERR` (bounded).
    pub stderr: Bytes,
    /// Application exit status from `FCGI_END_REQUEST`.
    pub app_status: u32,
    /// Protocol status from `FCGI_END_REQUEST`.
    pub protocol_status: ProtocolStatus,
}

/// Result of feeding a chunk of `FCGI_STDOUT` into [`CgiHeaderParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderParseStep {
    /// Need more `FCGI_STDOUT` bytes before the header terminator (`\r\n\r\n` or `\n\n`) arrives.
    Incomplete,
    /// Headers parsed cleanly; `body_prefix` holds any trailing body bytes that arrived in the same
    /// `FCGI_STDOUT` record.
    Complete {
        /// Parsed HTTP status and headers.
        head: FastCgiResponseHead,
        /// Leading body bytes already received after the header separator.
        body_prefix: Bytes,
    },
}

/// Incremental, bounded-memory CGI header parser handling chunk boundaries split mid-line or
/// mid-terminator (`\r\n\r\n` / `\n\n`).
#[derive(Debug)]
pub struct CgiHeaderParser {
    buf: BytesMut,
    max_header_bytes: usize,
}

impl CgiHeaderParser {
    /// Creates a new incremental parser with the specified maximum header buffer limit.
    #[must_use]
    pub fn new(max_header_bytes: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(512),
            max_header_bytes,
        }
    }

    /// Feeds the next chunk of `FCGI_STDOUT` bytes into the parser.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<HeaderParseStep, FastCgiError> {
        if !chunk.is_empty() {
            let new_len = self.buf.len().saturating_add(chunk.len());
            // Check if a separator already lies within the bounded prefix even if this chunk
            // carries trailing body bytes exceeding `max_header_bytes`.
            self.buf.extend_from_slice(chunk);

            if let Some((header_end, body_start)) = find_header_terminator(&self.buf) {
                if header_end > self.max_header_bytes {
                    return Err(FastCgiError::HeaderParse(format!(
                        "FastCGI response headers exceed limit of {} bytes",
                        self.max_header_bytes
                    )));
                }
                let raw_headers = self
                    .buf
                    .get(..header_end)
                    .ok_or_else(|| FastCgiError::HeaderParse("invalid header slice".to_owned()))?;
                let head = parse_cgi_headers(raw_headers)?;
                let body_prefix = self
                    .buf
                    .get(body_start..)
                    .map(Bytes::copy_from_slice)
                    .unwrap_or_default();
                self.buf.clear();
                return Ok(HeaderParseStep::Complete { head, body_prefix });
            }

            if new_len > self.max_header_bytes {
                return Err(FastCgiError::HeaderParse(format!(
                    "FastCGI response headers exceed limit of {} bytes without terminator",
                    self.max_header_bytes
                )));
            }
        }
        Ok(HeaderParseStep::Incomplete)
    }

    /// Called when `FCGI_STDOUT` reaches EOF before a header terminator was seen.
    pub fn finish_eof(&self) -> Result<FastCgiResponseHead, FastCgiError> {
        if self.buf.is_empty() {
            return Err(FastCgiError::HeaderParse(
                "FastCGI backend closed STDOUT without sending HTTP headers".to_owned(),
            ));
        }
        Err(FastCgiError::HeaderParse(
            "FastCGI STDOUT ended before header terminator (missing CRLFCRLF/LFLF)".to_owned(),
        ))
    }
}

/// Finds the earliest CGI header terminator (`\r\n\r\n` or `\n\n`) in `buf`.
///
/// Returns `(header_bytes_end, body_bytes_start)`.
fn find_header_terminator(buf: &[u8]) -> Option<(usize, usize)> {
    // Handle an empty header block starting immediately with CRLF or LF.
    if buf.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    if buf.starts_with(b"\n") {
        return Some((0, 1));
    }

    let mut i = 0usize;
    while i < buf.len() {
        let Some(&b) = buf.get(i) else {
            break;
        };
        if b == b'\r' {
            if buf.get(i..i + 4) == Some(b"\r\n\r\n".as_slice()) {
                return Some((i, i + 4));
            }
        } else if b == b'\n' && buf.get(i..i + 2) == Some(b"\n\n".as_slice()) {
            return Some((i, i + 2));
        }
        i += 1;
    }
    None
}

/// Parses a raw CGI header block (without the trailing blank line) into a [`FastCgiResponseHead`].
pub fn parse_cgi_headers(raw: &[u8]) -> Result<FastCgiResponseHead, FastCgiError> {
    if raw.contains(&0) {
        return Err(FastCgiError::HeaderParse(
            "NUL byte detected in FastCGI response headers".to_owned(),
        ));
    }

    let text = std::str::from_utf8(raw).map_err(|_| {
        FastCgiError::HeaderParse("non-UTF-8 bytes in FastCGI response headers".to_owned())
    })?;

    let mut explicit_status: Option<(u16, Option<String>)> = None;
    let mut has_location = false;
    let mut headers = Vec::new();

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            return Err(FastCgiError::HeaderParse(format!(
                "malformed CGI header line (missing ':'): {line}"
            )));
        };

        let name = raw_name.trim();
        if name.is_empty() || !is_valid_header_name(name) {
            return Err(FastCgiError::HeaderParse(format!(
                "invalid CGI header name: '{name}'"
            )));
        }

        let value = raw_value.trim();

        if name.eq_ignore_ascii_case("status") {
            let (code, reason) = parse_status_value(value)?;
            explicit_status = Some((code, reason));
            // CGI `Status:` is a pseudo-header and MUST NOT be forwarded verbatim to HTTP clients.
            continue;
        }

        if name.eq_ignore_ascii_case("location") && !value.is_empty() {
            has_location = true;
        }

        headers.push((name.to_owned(), value.to_owned()));
    }

    let (status, reason) = match explicit_status {
        Some((code, reason)) => (code, reason),
        None if has_location => (302, Some("Found".to_owned())),
        None => (200, None),
    };

    Ok(FastCgiResponseHead {
        status,
        reason,
        headers,
    })
}

/// Parses a CGI `Status:` header value such as `"404 Not Found"` or `"201"`.
fn parse_status_value(value: &str) -> Result<(u16, Option<String>), FastCgiError> {
    let trimmed = value.trim();
    let (code_str, reason) = match trimmed.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((code, rest)) => {
            let rest_trimmed = rest.trim();
            let reason = if rest_trimmed.is_empty() {
                None
            } else {
                Some(rest_trimmed.to_owned())
            };
            (code, reason)
        }
        None => (trimmed, None),
    };

    if code_str.len() != 3 {
        return Err(FastCgiError::HeaderParse(format!(
            "invalid CGI Status code: '{value}'"
        )));
    }
    let code = code_str.parse::<u16>().map_err(|_| {
        FastCgiError::HeaderParse(format!("non-numeric CGI Status code: '{value}'"))
    })?;
    if !(100..=599).contains(&code) {
        return Err(FastCgiError::HeaderParse(format!(
            "out-of-range CGI Status code: {code}"
        )));
    }

    Ok((code, reason))
}

/// Checks RFC 9110 `tchar` validity for HTTP header field names.
fn is_valid_header_name(name: &str) -> bool {
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}
