//! Error types for the Nginora behavioral conformance runner and differential oracle.

use std::path::PathBuf;
use thiserror::Error;

/// Unified error returned by conformance suite loading, mock upstreams, target execution,
/// assertion verification, and differential `nginx:stable` comparison.
#[derive(Debug, Error)]
pub enum ConformanceError {
    /// Underlying filesystem or socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Declarative YAML fixture deserialization failure.
    #[error("YAML parse error in {path}: {source}")]
    Yaml {
        /// Path or identifier of the YAML source.
        path: PathBuf,
        /// Underlying `serde_yaml` error.
        #[source]
        source: serde_yaml::Error,
    },

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid allowlist syntax or missing mandatory allowlist metadata.
    #[error("allowlist parse error in {path}:{line}: {detail}")]
    AllowlistParse {
        /// Path to `allowlist.toml`.
        path: PathBuf,
        /// 1-based line number.
        line: usize,
        /// Error explanation.
        detail: String,
    },

    /// Configuration compilation or `-t` validation failed unexpectedly (or succeeded when
    /// expected to fail).
    #[error("configuration check error in suite `{suite}`: {detail}")]
    ConfigValidation {
        /// Suite identifier.
        suite: String,
        /// Detailed compiler/process diagnostic output.
        detail: String,
    },

    /// Wire-level HTTP/1.1 or FastCGI protocol framing error.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Process spawn, readiness timeout, or signal error.
    #[error("process lifecycle error: {0}")]
    Process(String),

    /// Operation timed out waiting for listener readiness or response.
    #[error("timeout: {0}")]
    Timeout(String),

    /// Declarative conformance expectation failed for a test case.
    #[error("conformance assertion failed in `{suite}::{case_id}`: {detail}")]
    AssertionFailed {
        /// Suite name.
        suite: String,
        /// Case ID within the suite.
        case_id: String,
        /// Detailed mismatch description.
        detail: String,
    },

    /// Unregistered behavioral divergence detected against official `nginx`.
    #[error("unregistered differential divergence in `{suite}::{case_id}`: {detail}")]
    DifferentialMismatch {
        /// Suite name.
        suite: String,
        /// Case ID within the suite.
        case_id: String,
        /// Exact diff between Nginora and Nginx.
        detail: String,
    },
}
