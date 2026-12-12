#![forbid(unsafe_code)]

//! Native in-process Rust WAF, IP/CIDR ban trie, fixed-capacity set-associative GCRA rate
//! limiter, `pingora-limits` CMS flood detector, OWASP CRS engine, and stateless JS/PoW challenge.

pub use nginora_config::{OnBodyLimit, WafConfig, WafMode, WafRuleset};

/// High-level enforcement decision emitted by the WAF engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WafAction {
    /// Permit request to proceed.
    Allow,
    /// Log detection without blocking (`mode detect_only`).
    DetectOnly,
    /// Reject request with HTTP `403`.
    Block,
    /// Reject request with configured rate-limit status (`429` / `503`).
    RateLimit,
    /// Serve stateless HMAC JS/PoW challenge page.
    Challenge,
}
