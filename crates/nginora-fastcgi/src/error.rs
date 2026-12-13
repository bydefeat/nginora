//! Error types for the pure-Rust FastCGI client.

use std::time::Duration;

use thiserror::Error;

use crate::protocol::ProtocolStatus;

/// Errors returned by [`crate::FastCgiClient`], [`crate::FastCgiPool`], and FastCGI protocol
/// codecs.
#[derive(Debug, Error)]
pub enum FastCgiError {
    /// Invalid `fastcgi_pass` endpoint syntax.
    #[error("invalid FastCGI endpoint '{0}'")]
    InvalidEndpoint(String),

    /// Invalid `fastcgi_split_path_info` regular expression.
    #[error("invalid fastcgi_split_path_info regex '{pattern}': {message}")]
    InvalidSplitPathInfo {
        /// Original regex pattern from config.
        pattern: String,
        /// Linear-time regex compiler error detail.
        message: String,
    },

    /// Underlying socket I/O error.
    #[error("FastCGI I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Timed out connecting to the FastCGI backend.
    #[error("FastCGI connect timeout after {0:?}")]
    ConnectTimeout(Duration),

    /// Timed out writing request frames to the FastCGI backend.
    #[error("FastCGI send timeout after {0:?}")]
    SendTimeout(Duration),

    /// Timed out reading response frames from the FastCGI backend.
    #[error("FastCGI read timeout after {0:?}")]
    ReadTimeout(Duration),

    /// FastCGI wire protocol violation or unexpected EOF.
    #[error("FastCGI protocol error: {0}")]
    Protocol(String),

    /// Malformed CGI response headers or invalid `Status:` line.
    #[error("FastCGI response header error: {0}")]
    HeaderParse(String),

    /// Backend reported `FCGI_OVERLOADED` in `FCGI_END_REQUEST`.
    #[error("FastCGI backend overloaded")]
    BackendOverloaded,

    /// Per-endpoint active connection cap (`max_active_per_endpoint`) was reached.
    #[error("FastCGI endpoint active connection limit ({limit}) reached")]
    PoolOverloaded {
        /// Configured `max_active_per_endpoint` concurrency limit.
        limit: usize,
    },

    /// Backend reported `FCGI_UNKNOWN_ROLE` in `FCGI_END_REQUEST`.
    #[error("FastCGI backend rejected responder role")]
    UnknownRole,

    /// Backend aborted request with non-complete protocol status.
    #[error(
        "FastCGI request aborted (protocol_status={protocol_status:?}, app_status={app_status})"
    )]
    RequestAborted {
        /// Application-specific exit status from `FCGI_END_REQUEST`.
        app_status: u32,
        /// FastCGI protocol status code.
        protocol_status: ProtocolStatus,
    },

    /// Attempted to encode a FastCGI name or value larger than 2^31 - 1 bytes.
    #[error("FastCGI name-value length {0} exceeds protocol maximum")]
    ParamTooLarge(usize),

    /// Rejected unsafe FastCGI parameter (e.g., NUL byte or `..` path traversal segment).
    #[error("invalid FastCGI parameter: {0}")]
    InvalidParam(String),
}

impl FastCgiError {
    /// Maps a FastCGI error to an appropriate HTTP gateway status code (`400`, `502`, `503`, or
    /// `504`).
    #[must_use]
    pub const fn to_http_status(&self) -> u16 {
        match self {
            Self::InvalidParam(_) => 400,
            Self::ConnectTimeout(_) | Self::SendTimeout(_) | Self::ReadTimeout(_) => 504,
            Self::BackendOverloaded | Self::PoolOverloaded { .. } => 503,
            Self::InvalidEndpoint(_)
            | Self::InvalidSplitPathInfo { .. }
            | Self::Io(_)
            | Self::Protocol(_)
            | Self::HeaderParse(_)
            | Self::UnknownRole
            | Self::RequestAborted { .. }
            | Self::ParamTooLarge(_) => 502,
        }
    }
}
