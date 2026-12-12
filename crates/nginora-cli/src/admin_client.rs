//! Lightweight pure-Rust HTTP/1.1 client for communicating with `nginora-admin` over Unix Domain
//! Socket (`unix:/run/nginora/admin.sock`) or loopback TCP (`127.0.0.1:<port>`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use nginora_config::NginoraConfig;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use crate::args::DEFAULT_ADMIN_SOCK;
use crate::lifecycle::resolve_prefix_path;

/// Transport endpoint resolved for the local Control Plane Admin API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminEndpoint {
    /// Local Unix Domain Socket path (`SO_PEERCRED` / `LOCAL_PEERCRED` authenticated).
    Unix(PathBuf),
    /// Loopback TCP socket (`host:port`).
    Tcp(String),
}

impl AdminEndpoint {
    /// Parses an endpoint string (`unix:/run/nginora/admin.sock`, `/path/to.sock`, or
    /// `http://127.0.0.1:9443` / `127.0.0.1:9443`).
    #[must_use]
    pub fn parse(raw: &str, prefix: &Path) -> Self {
        if let Some(uds_raw) = raw.strip_prefix("unix:") {
            return Self::Unix(resolve_prefix_path(prefix, uds_raw));
        }
        if let Some(tcp_raw) = raw.strip_prefix("http://") {
            return Self::Tcp(tcp_raw.trim_end_matches('/').to_owned());
        }
        if raw.starts_with('/') || raw.ends_with(".sock") {
            return Self::Unix(resolve_prefix_path(prefix, raw));
        }
        Self::Tcp(raw.to_owned())
    }

    /// Resolves the Admin API endpoint from CLI override or `cfg.admin_api`.
    #[must_use]
    pub fn from_config_or_override(
        override_addr: Option<&str>,
        cfg: Option<&NginoraConfig>,
        prefix: &Path,
    ) -> Option<Self> {
        if let Some(addr) = override_addr {
            return Some(Self::parse(addr, prefix));
        }
        if let Some(conf) = cfg {
            let admin = conf.admin_api.as_ref()?;
            if admin.ssl {
                // HTTPS/mTLS endpoints require external TLS client certs; skip plain HTTP client.
                return None;
            }
            return Some(Self::parse(&admin.listen, prefix));
        }
        let default_sock = PathBuf::from(DEFAULT_ADMIN_SOCK);
        if default_sock.exists() {
            Some(Self::Unix(default_sock))
        } else {
            None
        }
    }
}

/// Errors produced when communicating with the local Admin API socket.
#[derive(Debug, Error)]
pub enum AdminClientError {
    /// Failed to connect or perform I/O on the Admin API socket.
    #[error("admin API socket error: {0}")]
    Transport(#[from] std::io::Error),

    /// Request timed out waiting for Control Plane response.
    #[error("admin API request timed out after {0:?}")]
    Timeout(Duration),

    /// Malformed HTTP/1.1 response received from Admin API.
    #[error("malformed HTTP response from admin API: {0}")]
    Protocol(String),
}

/// Parsed HTTP response returned by [`AdminClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminHttpResponse {
    /// HTTP status code (`200`, `201`, `202`, `409`, `422`, etc.).
    pub status: u16,
    /// Optional `ETag` snapshot epoch header value.
    pub etag: Option<String>,
    /// UTF-8 response body payload.
    pub body: String,
}

impl AdminHttpResponse {
    /// Returns `true` for `2xx` HTTP status codes.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// Minimal async HTTP/1.1 client supporting Unix Domain Sockets and loopback TCP.
#[derive(Debug, Clone)]
pub struct AdminClient {
    endpoint: AdminEndpoint,
    bearer_token: Option<String>,
    timeout: Duration,
}

impl AdminClient {
    /// Constructs a new [`AdminClient`] targeting `endpoint`.
    #[must_use]
    pub fn new(endpoint: AdminEndpoint) -> Self {
        let bearer_token = std::env::var("NGINORA_ADMIN_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());
        Self {
            endpoint,
            bearer_token,
            timeout: Duration::from_secs(15),
        }
    }

    /// Sets a custom per-request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets an explicit Bearer token header value.
    #[must_use]
    pub fn with_bearer_token(mut self, token: Option<String>) -> Self {
        self.bearer_token = token;
        self
    }

    /// Returns the configured [`AdminEndpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &AdminEndpoint {
        &self.endpoint
    }

    /// Executes an HTTP `GET` request against `path_and_query` (e.g. `"/v1/status"`).
    pub async fn get(&self, path_and_query: &str) -> Result<AdminHttpResponse, AdminClientError> {
        self.request("GET", path_and_query, None).await
    }

    /// Executes an HTTP `POST` request with an optional JSON body against `path_and_query`.
    pub async fn post_json(
        &self,
        path_and_query: &str,
        json_body: Option<&str>,
    ) -> Result<AdminHttpResponse, AdminClientError> {
        self.request("POST", path_and_query, json_body).await
    }

    /// Executes an HTTP/1.1 request over an arbitrary async read/write stream (such as a
    /// `UnixStream`, `TcpStream`, or in-memory `tokio::io::DuplexStream`).
    pub async fn request_over_io<S>(
        &self,
        stream: &mut S,
        method: &str,
        path_and_query: &str,
        json_body: Option<&str>,
    ) -> Result<AdminHttpResponse, AdminClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (req_headers, body_bytes) = self.build_raw_request(method, path_and_query, json_body);
        send_and_read(stream, req_headers.as_bytes(), body_bytes).await
    }

    fn build_raw_request<'a>(
        &self,
        method: &str,
        path_and_query: &str,
        json_body: Option<&'a str>,
    ) -> (String, &'a [u8]) {
        let body_bytes = json_body.unwrap_or("").as_bytes();
        let mut req = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: nginora-cli/{}\r\nAccept: application/json, text/plain\r\nConnection: close\r\n",
            crate::NGINORA_VERSION
        );
        if let Some(tok) = &self.bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if json_body.is_some() || method == "POST" {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req.push_str("\r\n");
        (req, body_bytes)
    }

    async fn request(
        &self,
        method: &str,
        path_and_query: &str,
        json_body: Option<&str>,
    ) -> Result<AdminHttpResponse, AdminClientError> {
        let (req, body_bytes) = self.build_raw_request(method, path_and_query, json_body);

        let fut = async {
            match &self.endpoint {
                AdminEndpoint::Unix(path) => {
                    let mut stream = UnixStream::connect(path).await?;
                    send_and_read(&mut stream, req.as_bytes(), body_bytes).await
                }
                AdminEndpoint::Tcp(addr) => {
                    let mut stream = TcpStream::connect(addr).await?;
                    send_and_read(&mut stream, req.as_bytes(), body_bytes).await
                }
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| AdminClientError::Timeout(self.timeout))?
    }
}

async fn send_and_read<S>(
    stream: &mut S,
    header_bytes: &[u8],
    body_bytes: &[u8],
) -> Result<AdminHttpResponse, AdminClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(header_bytes).await?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    // Cap Admin API CLI response read at 16 MiB for bounded memory safety.
    stream.take(16 * 1024 * 1024).read_to_end(&mut raw).await?;
    parse_http1_response(&raw)
}

fn parse_http1_response(raw: &[u8]) -> Result<AdminHttpResponse, AdminClientError> {
    let Some(header_end) = find_double_crlf(raw) else {
        return Err(AdminClientError::Protocol(
            "missing HTTP header terminator".to_owned(),
        ));
    };
    let header_slice = raw.get(..header_end).unwrap_or(&[]);
    let body_slice = raw.get(header_end.saturating_add(4)..).unwrap_or(&[]);

    let header_str = std::str::from_utf8(header_slice)
        .map_err(|_| AdminClientError::Protocol("non-UTF8 HTTP response headers".to_owned()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| AdminClientError::Protocol("empty HTTP status line".to_owned()))?;

    let mut parts = status_line.split_whitespace();
    let _http_ver = parts.next();
    let status_token = parts.next().ok_or_else(|| {
        AdminClientError::Protocol(format!("invalid status line '{status_line}'"))
    })?;
    let status = status_token.parse::<u16>().map_err(|_| {
        AdminClientError::Protocol(format!("invalid HTTP status code '{status_token}'"))
    })?;

    let mut etag = None;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim();
            let value = val.trim();
            if key.eq_ignore_ascii_case("etag") {
                etag = Some(value.to_owned());
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                content_length = value.parse::<usize>().ok();
            }
        }
    }

    let decoded_bytes = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_length {
        body_slice
            .get(..len.min(body_slice.len()))
            .unwrap_or(body_slice)
            .to_vec()
    } else {
        body_slice.to_vec()
    };

    let body = String::from_utf8_lossy(&decoded_bytes).into_owned();
    Ok(AdminHttpResponse { status, etag, body })
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked_body(mut buf: &[u8]) -> Result<Vec<u8>, AdminClientError> {
    let mut out = Vec::new();
    while let Some(crlf_pos) = buf.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(buf.get(..crlf_pos).unwrap_or(&[]))
            .map_err(|_| AdminClientError::Protocol("invalid chunk size line".to_owned()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| AdminClientError::Protocol(format!("invalid chunk size '{hex_part}'")))?;
        buf = buf.get(crlf_pos.saturating_add(2)..).unwrap_or(&[]);
        if chunk_len == 0 {
            break;
        }
        let Some(chunk_data) = buf.get(..chunk_len) else {
            return Err(AdminClientError::Protocol(
                "truncated chunked HTTP body".to_owned(),
            ));
        };
        out.extend_from_slice(chunk_data);
        buf = buf.get(chunk_len.saturating_add(2)..).unwrap_or(&[]);
    }
    Ok(out)
}
