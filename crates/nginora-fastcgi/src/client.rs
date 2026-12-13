//! High-level async FastCGI client with buffered and incremental streaming response modes.

use std::collections::HashMap;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::AsyncWriteExt;
use tracing::warn;

use crate::error::FastCgiError;
use crate::params::{
    CompiledFastCgiConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT, DEFAULT_SEND_TIMEOUT,
    FastCgiRequestMeta,
};
use crate::pool::{FastCgiPool, PooledConnection};
use crate::protocol::{
    DEFAULT_REQUEST_ID, EndRequestBody, FCGI_MAX_CONTENT_LEN, FCGI_VERSION_1, ProtocolStatus,
    RecordHeader, RecordType, Role, padding_for, read_record, write_begin_request,
    write_empty_record, write_params_records,
};
use crate::response::{
    CgiHeaderParser, DEFAULT_MAX_HEADER_BYTES, FastCgiResponse, FastCgiResponseHead,
    HeaderParseStep,
};
use crate::transport::FastCgiEndpoint;

/// Cap on captured `FCGI_STDERR` bytes per request (`64 KiB`) to bound memory under noisy backends.
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// Per-request execution options for low-level [`FastCgiClient::execute_with_params`] calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastCgiRequestOptions {
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Send timeout (`fastcgi_send_timeout`).
    pub send_timeout: Duration,
    /// Read timeout (`fastcgi_read_timeout`).
    pub read_timeout: Duration,
    /// Enable `FCGI_KEEP_CONN` and return healthy connections to [`FastCgiPool`].
    pub keep_conn: bool,
    /// Maximum CGI response header size in bytes.
    pub max_header_bytes: usize,
}

impl Default for FastCgiRequestOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            send_timeout: DEFAULT_SEND_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            keep_conn: false,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
        }
    }
}

impl From<&CompiledFastCgiConfig> for FastCgiRequestOptions {
    fn from(cfg: &CompiledFastCgiConfig) -> Self {
        Self {
            connect_timeout: cfg.connect_timeout,
            send_timeout: cfg.send_timeout,
            read_timeout: cfg.read_timeout,
            keep_conn: cfg.keep_conn,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
        }
    }
}

/// Pure-Rust async FastCGI client backed by a shared cross-thread [`FastCgiPool`].
#[derive(Debug, Clone, Default)]
pub struct FastCgiClient {
    pool: FastCgiPool,
}

impl FastCgiClient {
    /// Creates a new [`FastCgiClient`] using the given shared [`FastCgiPool`].
    #[must_use]
    pub const fn new(pool: FastCgiPool) -> Self {
        Self { pool }
    }

    /// Returns a reference to the underlying cross-thread keepalive pool.
    #[must_use]
    pub const fn pool(&self) -> &FastCgiPool {
        &self.pool
    }

    /// Executes a FastCGI request using a [`CompiledFastCgiConfig`] and [`FastCgiRequestMeta`],
    /// returning the full buffered [`FastCgiResponse`].
    pub async fn execute(
        &self,
        config: &CompiledFastCgiConfig,
        meta: &FastCgiRequestMeta,
        extra_vars: Option<&HashMap<String, String>>,
        body: &[u8],
    ) -> Result<FastCgiResponse, FastCgiError> {
        let params = config.try_build_params(meta, extra_vars)?;
        let options = FastCgiRequestOptions::from(config);
        self.execute_with_params(&config.endpoint, &params, body, options)
            .await
    }

    /// Executes a FastCGI request with pre-built CGI parameters, returning a buffered
    /// [`FastCgiResponse`].
    pub async fn execute_with_params(
        &self,
        endpoint: &FastCgiEndpoint,
        params: &[(String, String)],
        body: &[u8],
        options: FastCgiRequestOptions,
    ) -> Result<FastCgiResponse, FastCgiError> {
        let mut stream = self
            .execute_streaming_with_params(endpoint, params, body, options)
            .await?;

        let head = stream.head().clone();
        let mut body_buf = BytesMut::new();
        while let Some(chunk) = stream.next_body_chunk().await? {
            body_buf.extend_from_slice(&chunk);
        }

        Ok(FastCgiResponse {
            status: head.status,
            reason: head.reason,
            headers: head.headers,
            body: body_buf.freeze(),
            stderr: Bytes::copy_from_slice(stream.stderr()),
            app_status: stream.app_status().unwrap_or(0),
            protocol_status: stream
                .protocol_status()
                .unwrap_or(ProtocolStatus::RequestComplete),
        })
    }

    /// Executes a FastCGI request and returns a [`FastCgiResponseStream`] as soon as the CGI
    /// response headers are parsed, allowing incremental streaming of `FCGI_STDOUT` chunks without
    /// buffering the entire response body in RAM.
    pub async fn execute_streaming(
        &self,
        config: &CompiledFastCgiConfig,
        meta: &FastCgiRequestMeta,
        extra_vars: Option<&HashMap<String, String>>,
        body: &[u8],
    ) -> Result<FastCgiResponseStream, FastCgiError> {
        let params = config.try_build_params(meta, extra_vars)?;
        let options = FastCgiRequestOptions::from(config);
        self.execute_streaming_with_params(&config.endpoint, &params, body, options)
            .await
    }

    /// Low-level streaming execution with explicit parameters and timeouts.
    ///
    /// Streams `FCGI_STDIN` directly in `<= 65,535`-byte records without double-buffering `body`
    /// into a second contiguous allocation (`NGN-SEC-068`). If a reused keepalive socket fails
    /// while sending the request or before the first response record arrives (e.g., backend closed
    /// an idle socket concurrently), transparently retries once on a fresh connection.
    pub async fn execute_streaming_with_params(
        &self,
        endpoint: &FastCgiEndpoint,
        params: &[(String, String)],
        body: &[u8],
        options: FastCgiRequestOptions,
    ) -> Result<FastCgiResponseStream, FastCgiError> {
        let request_head = encode_request_head(
            DEFAULT_REQUEST_ID,
            params,
            body.is_empty(),
            options.keep_conn,
        )?;

        let mut allow_reuse = options.keep_conn;
        for attempt in 0..2u8 {
            let mut conn = self
                .pool
                .acquire(endpoint, options.connect_timeout, allow_reuse)
                .await?;
            let was_reused = conn.is_reused();

            match start_exchange(
                conn.stream_mut()?,
                &request_head,
                body,
                DEFAULT_REQUEST_ID,
                options,
            )
            .await
            {
                Ok(ExchangeStart {
                    head,
                    pending_body,
                    stderr,
                    end_request,
                }) => {
                    let mut response_stream = FastCgiResponseStream {
                        conn: Some(conn),
                        request_id: DEFAULT_REQUEST_ID,
                        read_timeout: options.read_timeout,
                        keep_conn: options.keep_conn,
                        head,
                        pending_body: if pending_body.is_empty() {
                            None
                        } else {
                            Some(pending_body)
                        },
                        stderr,
                        end_request,
                        finished: false,
                    };

                    // If `FCGI_END_REQUEST` already arrived before or alongside header parsing,
                    // finalize the connection return right away (pending_body will still drain).
                    if response_stream.end_request.is_some() {
                        response_stream.release_conn_if_complete().await;
                    }
                    return Ok(response_stream);
                }
                Err(StartFailure::RetryableBeforeResponse(err)) if was_reused && attempt == 0 => {
                    // Drop the stale keepalive connection and retry once on a fresh socket.
                    conn.release(false).await;
                    allow_reuse = false;
                    let _ = err;
                    continue;
                }
                Err(StartFailure::RetryableBeforeResponse(err) | StartFailure::Fatal(err)) => {
                    conn.release(false).await;
                    return Err(err);
                }
            }
        }

        Err(FastCgiError::Protocol(
            "FastCGI request retry loop exhausted unexpectedly".to_owned(),
        ))
    }
}

/// Incremental FastCGI response stream.
///
/// Call [`Self::head`] immediately for HTTP status and headers, then pull body chunks via
/// [`Self::next_body_chunk`] until `Ok(None)`. When `FCGI_END_REQUEST` (`RequestComplete`) is
/// consumed and `keep_conn` was enabled, the underlying socket is returned to [`FastCgiPool`].
#[derive(Debug)]
pub struct FastCgiResponseStream {
    conn: Option<PooledConnection>,
    request_id: u16,
    read_timeout: Duration,
    keep_conn: bool,
    head: FastCgiResponseHead,
    pending_body: Option<Bytes>,
    stderr: BytesMut,
    end_request: Option<EndRequestBody>,
    finished: bool,
}

impl FastCgiResponseStream {
    /// Returns the parsed HTTP status code and response headers.
    #[must_use]
    pub const fn head(&self) -> &FastCgiResponseHead {
        &self.head
    }

    /// Returns any accumulated `FCGI_STDERR` bytes emitted so far by the FastCGI backend.
    #[must_use]
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    /// Returns the `app_status` from `FCGI_END_REQUEST` once the stream has completed.
    #[must_use]
    pub fn app_status(&self) -> Option<u32> {
        self.end_request.map(|e| e.app_status)
    }

    /// Returns the [`ProtocolStatus`] from `FCGI_END_REQUEST` once the stream has completed.
    #[must_use]
    pub fn protocol_status(&self) -> Option<ProtocolStatus> {
        self.end_request.map(|e| e.protocol_status)
    }

    /// Reads the next chunk of `FCGI_STDOUT` response body bytes.
    ///
    /// Returns `Ok(None)` after `FCGI_END_REQUEST` (`RequestComplete`) has been received and the
    /// connection has been released back to the keepalive pool (when `keep_conn` is enabled).
    pub async fn next_body_chunk(&mut self) -> Result<Option<Bytes>, FastCgiError> {
        if let Some(chunk) = self.pending_body.take()
            && !chunk.is_empty()
        {
            return Ok(Some(chunk));
        }

        if self.finished {
            return Ok(None);
        }

        if self.end_request.is_some() {
            self.finished = true;
            self.release_conn_if_complete().await;
            return Ok(None);
        }

        loop {
            let read_timeout = self.read_timeout;
            let record = {
                let conn = self.conn.as_mut().ok_or_else(|| {
                    FastCgiError::Protocol("FastCGI connection closed unexpectedly".to_owned())
                })?;
                let stream = conn.stream_mut()?;
                match tokio::time::timeout(read_timeout, read_record(stream)).await {
                    Ok(Ok(rec)) => rec,
                    Ok(Err(err)) => {
                        self.discard_conn().await;
                        return Err(err);
                    }
                    Err(_) => {
                        self.discard_conn().await;
                        return Err(FastCgiError::ReadTimeout(read_timeout));
                    }
                }
            };

            if record.header.request_id != self.request_id {
                self.discard_conn().await;
                return Err(FastCgiError::Protocol(format!(
                    "unexpected FastCGI request_id {} (expected {})",
                    record.header.request_id, self.request_id
                )));
            }

            match record.header.record_type {
                RecordType::Stdout => {
                    if !record.content.is_empty() {
                        return Ok(Some(record.content));
                    }
                    // Empty FCGI_STDOUT marks end of stdout; continue reading until FCGI_END_REQUEST.
                }
                RecordType::Stderr => {
                    append_stderr(&mut self.stderr, &record.content);
                }
                RecordType::EndRequest => {
                    let end = EndRequestBody::decode(&record.content)?;
                    self.end_request = Some(end);
                    self.finished = true;

                    if !self.stderr.is_empty() {
                        let msg = String::from_utf8_lossy(&self.stderr);
                        warn!(target: "nginora_fastcgi", stderr = %msg, "FastCGI backend emitted stderr");
                    }

                    match end.protocol_status {
                        ProtocolStatus::RequestComplete => {
                            self.release_conn_if_complete().await;
                            return Ok(None);
                        }
                        ProtocolStatus::Overloaded => {
                            self.discard_conn().await;
                            return Err(FastCgiError::BackendOverloaded);
                        }
                        ProtocolStatus::UnknownRole => {
                            self.discard_conn().await;
                            return Err(FastCgiError::UnknownRole);
                        }
                        ProtocolStatus::CantMpxConn => {
                            self.discard_conn().await;
                            return Err(FastCgiError::RequestAborted {
                                app_status: end.app_status,
                                protocol_status: end.protocol_status,
                            });
                        }
                    }
                }
                other => {
                    self.discard_conn().await;
                    return Err(FastCgiError::Protocol(format!(
                        "unexpected FastCGI record type {other:?} while reading response body"
                    )));
                }
            }
        }
    }

    async fn release_conn_if_complete(&mut self) {
        if let Some(conn) = self.conn.take() {
            let reusable = self.keep_conn
                && self
                    .end_request
                    .is_some_and(|e| e.protocol_status == ProtocolStatus::RequestComplete);
            conn.release(reusable).await;
        }
    }

    async fn discard_conn(&mut self) {
        self.finished = true;
        if let Some(conn) = self.conn.take() {
            conn.release(false).await;
        }
    }
}

struct ExchangeStart {
    head: FastCgiResponseHead,
    pending_body: Bytes,
    stderr: BytesMut,
    end_request: Option<EndRequestBody>,
}

enum StartFailure {
    RetryableBeforeResponse(FastCgiError),
    Fatal(FastCgiError),
}

/// Encodes `FCGI_BEGIN_REQUEST` + `FCGI_PARAMS` (+ EOF) into a small contiguous head buffer.
///
/// When `body_is_empty` is `true`, also appends the 8-byte empty `FCGI_STDIN` terminator so
/// bodyless requests still flush in a single syscall. Non-empty bodies are streamed directly in
/// `<= 65,535`-byte chunks inside [`start_exchange`] without double-buffering (`NGN-SEC-068`).
fn encode_request_head(
    request_id: u16,
    params: &[(String, String)],
    body_is_empty: bool,
    keep_conn: bool,
) -> Result<Bytes, FastCgiError> {
    let mut buf = BytesMut::with_capacity(512);
    write_begin_request(&mut buf, request_id, Role::Responder, keep_conn);
    write_params_records(
        &mut buf,
        request_id,
        params.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())),
    )?;
    if body_is_empty {
        write_empty_record(&mut buf, RecordType::Stdin, request_id);
    }
    Ok(buf.freeze())
}

/// Sends the encoded FastCGI request head, streams any non-empty `body` in `<= 65,535`-byte
/// `FCGI_STDIN` records without copying `body` into an intermediate buffer, and reads records
/// until CGI headers are parsed (or `EndRequest` arrives).
async fn start_exchange<S>(
    stream: &mut S,
    request_head: &[u8],
    body: &[u8],
    request_id: u16,
    options: FastCgiRequestOptions,
) -> Result<ExchangeStart, StartFailure>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Write request head + chunked FCGI_STDIN records under `send_timeout`.
    let write_res = tokio::time::timeout(options.send_timeout, async {
        stream.write_all(request_head).await?;
        if !body.is_empty() {
            let zeros = [0u8; 8];
            for chunk in body.chunks(FCGI_MAX_CONTENT_LEN) {
                let content_length = chunk.len() as u16;
                let padding_length = padding_for(chunk.len());
                let header = RecordHeader {
                    version: FCGI_VERSION_1,
                    record_type: RecordType::Stdin,
                    request_id,
                    content_length,
                    padding_length,
                }
                .to_bytes();
                stream.write_all(&header).await?;
                stream.write_all(chunk).await?;
                if padding_length > 0
                    && let Some(pad) = zeros.get(..usize::from(padding_length))
                {
                    stream.write_all(pad).await?;
                }
            }
            let eof_stdin = RecordHeader::new(RecordType::Stdin, request_id, 0).to_bytes();
            stream.write_all(&eof_stdin).await?;
        }
        stream.flush().await
    })
    .await;

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(io_err)) => {
            return Err(StartFailure::RetryableBeforeResponse(FastCgiError::Io(
                io_err,
            )));
        }
        Err(_) => {
            return Err(StartFailure::Fatal(FastCgiError::SendTimeout(
                options.send_timeout,
            )));
        }
    }

    let mut header_parser = CgiHeaderParser::new(options.max_header_bytes);
    let mut stderr = BytesMut::new();
    let mut received_any_record = false;

    loop {
        let record = match tokio::time::timeout(options.read_timeout, read_record(stream)).await {
            Ok(Ok(rec)) => rec,
            Ok(Err(err)) => {
                if !received_any_record {
                    return Err(StartFailure::RetryableBeforeResponse(err));
                }
                return Err(StartFailure::Fatal(err));
            }
            Err(_) => {
                return Err(StartFailure::Fatal(FastCgiError::ReadTimeout(
                    options.read_timeout,
                )));
            }
        };

        received_any_record = true;

        if record.header.request_id != request_id {
            return Err(StartFailure::Fatal(FastCgiError::Protocol(format!(
                "unexpected FastCGI request_id {} (expected {})",
                record.header.request_id, request_id
            ))));
        }

        match record.header.record_type {
            RecordType::Stdout => {
                if record.content.is_empty() {
                    // STDOUT closed before header terminator.
                    let head = header_parser.finish_eof().map_err(StartFailure::Fatal)?;
                    return Ok(ExchangeStart {
                        head,
                        pending_body: Bytes::new(),
                        stderr,
                        end_request: None,
                    });
                }

                match header_parser
                    .feed(&record.content)
                    .map_err(StartFailure::Fatal)?
                {
                    HeaderParseStep::Incomplete => {}
                    HeaderParseStep::Complete { head, body_prefix } => {
                        return Ok(ExchangeStart {
                            head,
                            pending_body: body_prefix,
                            stderr,
                            end_request: None,
                        });
                    }
                }
            }
            RecordType::Stderr => {
                append_stderr(&mut stderr, &record.content);
            }
            RecordType::EndRequest => {
                let end = EndRequestBody::decode(&record.content).map_err(StartFailure::Fatal)?;
                if !stderr.is_empty() {
                    let msg = String::from_utf8_lossy(&stderr);
                    warn!(target: "nginora_fastcgi", stderr = %msg, "FastCGI backend emitted stderr");
                }
                match end.protocol_status {
                    ProtocolStatus::Overloaded => {
                        return Err(StartFailure::Fatal(FastCgiError::BackendOverloaded));
                    }
                    ProtocolStatus::UnknownRole => {
                        return Err(StartFailure::Fatal(FastCgiError::UnknownRole));
                    }
                    ProtocolStatus::CantMpxConn => {
                        return Err(StartFailure::Fatal(FastCgiError::RequestAborted {
                            app_status: end.app_status,
                            protocol_status: end.protocol_status,
                        }));
                    }
                    ProtocolStatus::RequestComplete => {
                        // Ended before headers completed -> report header parse error cleanly.
                        let head = header_parser.finish_eof().map_err(StartFailure::Fatal)?;
                        return Ok(ExchangeStart {
                            head,
                            pending_body: Bytes::new(),
                            stderr,
                            end_request: Some(end),
                        });
                    }
                }
            }
            other => {
                return Err(StartFailure::Fatal(FastCgiError::Protocol(format!(
                    "unexpected FastCGI record type {other:?} while reading response headers"
                ))));
            }
        }
    }
}

fn append_stderr(dst: &mut BytesMut, chunk: &[u8]) {
    if chunk.is_empty() || dst.len() >= MAX_STDERR_BYTES {
        return;
    }
    let remaining = MAX_STDERR_BYTES.saturating_sub(dst.len());
    let to_copy = chunk.len().min(remaining);
    if let Some(slice) = chunk.get(..to_copy) {
        dst.extend_from_slice(slice);
    }
}
