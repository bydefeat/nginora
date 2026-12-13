#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Native in-process Rust WAF, IP/CIDR/ASN radix-trie access control, trusted `real_ip` resolver,
//! fixed-capacity sharded set-associative GCRA rate limiter, `pingora-limits` Count-Min Sketch
//! volumetric flood detector, OWASP CRS linear-time engine, multi-codec streaming body
//! decompressor, and stateless HMAC JS/PoW challenge.

use thiserror::Error;

pub mod challenge;
pub mod crs;
pub mod engine;
pub mod ip_acl;
pub mod rate_limit;
pub mod tls_fingerprint;

pub use nginora_config::{
    AccessRule, IpBanEntry, JsChallengeConfig, LimitConnDirective, LimitConnZoneConfig,
    LimitExceptConfig, LimitReqDirective, LimitReqZoneConfig, OnBodyLimit, SecretString, WafConfig,
    WafMode, WafRuleset,
};

pub use challenge::{
    CHALLENGE_TOKEN_TTL_SECS, CHALLENGE_VERIFY_PATH, CLEARANCE_COOKIE_NAME, ChallengePage,
    JsChallengeEngine, NonceReplayCache, OwnedVerifyChallengeInput, VerifyChallengeOutcome,
    canonical_challenge_host, count_leading_zero_bits, generate_csprng_secret, is_safe_return_to,
    parse_verify_form_body, solve_pow,
};
pub use crs::{
    BodyGateDecision, CrsEvaluation, CrsRuleSet, CrsSeverity, CustomRuleSpec,
    MAX_DECOMPRESSION_RATIO, MAX_INSPECT_BODY_LIMIT_BYTES, RequestInspectionInput, RuleCategory,
    RuleMatch, RuleTargets, decode_json_escapes, decompress_bounded, decompress_bounded_stream,
    inspect_body_gate, inspect_body_gate_with_te, is_supported_content_encoding,
    join_cookie_headers, normalize_payload, validate_decompressed_body,
};
pub use engine::{
    CompiledLimitExcept, CompiledServerWaf, ScopedWafPolicy, Stage1Input, Stage1Outcome,
    Stage1Reject, Stage2Input, Stage2Outcome, WafEngine, WafStatsCounters, WafStatusReport,
    merge_inherited_waf_config,
};
pub use ip_acl::{
    AccessControlList, AccessDecision, ActiveBanInfo, AsnAcl, AsnDecision, AsnGeoMetadata,
    AsnRangeEntry, BanDecision, IpBanTable, IpRadixTrie, RealIpResolver, RealIpSource,
    canonical_ip, canonical_net, canonical_rate_limit_ip_key, current_unix_secs,
    normalize_rate_limit_key, parse_ip_or_cidr,
};
pub use rate_limit::{
    BoxRateLimitFuture, ConnGuard, ConnLimitZoneRegistry, ConnLimiter, DistributedRateLimitClient,
    FloodDecision, FloodDetectorConfig, FloodGuard, GcraDecision, GcraTable, REDIS_GCRA_LUA_SCRIPT,
    RateLimitZoneRegistry, VolumetricFloodDetector, format_distributed_rate_limit_key,
};
pub use tls_fingerprint::{
    ClientHello, ClientHelloScan, ClientHelloScanRef, TlsFingerprint, parse_client_hello,
    scan_client_hello, scan_client_hello_cow,
};

/// Errors emitted while compiling WAF configurations, CIDR tables, CRS signatures, or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WafError {
    /// Malformed IP address or CIDR block in `allow`, `deny`, `set_real_ip_from`, or ban table.
    #[error("invalid IP or CIDR specification: '{0}'")]
    InvalidCidr(String),
    /// Invalid linear-time regular expression or missing Aho-Corasick anchor in a CRS rule.
    #[error("invalid WAF rule {rule_id}: {reason}")]
    InvalidRule {
        /// Offending rule ID.
        rule_id: u32,
        /// Explanation of failure.
        reason: String,
    },
    /// Missing, empty, symlinked, or unreadable HMAC secret for `js_challenge`.
    #[error("invalid js_challenge HMAC secret: {0}")]
    InvalidSecret(String),
    /// Internal automaton or backend error.
    #[error("WAF compilation or backend error: {0}")]
    Compilation(String),
}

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
    /// Serve stateless HMAC JS/PoW challenge page (`503`).
    Challenge,
}
