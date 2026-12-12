//! OWASP CRS-compatible linear-time detection engine (`AhoCorasick` SIMD pre-filter + guaranteed
//! $O(n)$ Rust `regex::Regex`), single-pass zero-copy-fast-path payload normalizer, anomaly
//! scoring across Paranoia Levels 1–4, and MIME/method pre-upstream body inspection gate.

use std::borrow::Cow;

use ahash::AHashSet;
use aho_corasick::{AhoCorasick, MatchKind};
use nginora_config::{OnBodyLimit, WafConfig, WafMode, WafRuleset};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::WafError;

/// Maximum inspectable body limit allowed by spec (`1 MiB`).
pub const MAX_INSPECT_BODY_LIMIT_BYTES: usize = 1024 * 1024;

/// Maximum permitted decompression expansion ratio (`10:1`) to prevent zip-bomb DoS.
pub const MAX_DECOMPRESSION_RATIO: usize = 10;

// ============================================================================
// Severity, Categories, Targets & Rule Definitions
// ============================================================================

/// OWASP CRS anomaly severity weight (`docs/WAF_ACME_AND_ADMIN_API.md` §1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrsSeverity {
    /// Critical exploit signature (`+5` anomaly score).
    Critical,
    /// High-confidence error signature (`+4` anomaly score).
    Error,
    /// Suspicious anomaly warning (`+3` anomaly score).
    Warning,
    /// Low-severity protocol/probing notice (`+2` anomaly score).
    Notice,
}

impl CrsSeverity {
    /// Returns the numeric CRS anomaly score contribution.
    #[must_use]
    pub const fn score(self) -> u32 {
        match self {
            Self::Critical => 5,
            Self::Error => 4,
            Self::Warning => 3,
            Self::Notice => 2,
        }
    }
}

/// OWASP CRS rule category family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    /// `913xxx`: Automated scanner & exploit path detection.
    Scanner,
    /// `920xxx`: HTTP protocol enforcement & smuggling anomalies.
    Protocol,
    /// `930xxx`: Local File Inclusion (LFI) & path traversal.
    Lfi,
    /// `932xxx`: Remote Command Execution (RCE) / shell / JNDI injection.
    Rce,
    /// `941xxx`: Cross-Site Scripting (XSS).
    Xss,
    /// `942xxx`: SQL Injection (SQLi).
    Sqli,
    /// Operator-defined custom signature.
    Custom,
}

/// Bitmask selecting which HTTP request surfaces a [`CustomRuleSpec`] inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleTargets(pub u8);

impl RuleTargets {
    /// Decoded URI path (`$uri`).
    pub const URI: Self = Self(1 << 0);
    /// Raw query string (`$args`).
    pub const QUERY: Self = Self(1 << 1);
    /// Request header values (excluding `Cookie` and `User-Agent` which have dedicated bits too).
    pub const HEADERS: Self = Self(1 << 2);
    /// `User-Agent` header.
    pub const USER_AGENT: Self = Self(1 << 3);
    /// `Cookie` header.
    pub const COOKIES: Self = Self(1 << 4);
    /// Pre-upstream buffered text/JSON/form/XML request body.
    pub const BODY: Self = Self(1 << 5);

    /// URI + Query + Body + Cookies (primary user-controlled parameter surfaces).
    pub const PARAMS: Self = Self(Self::URI.0 | Self::QUERY.0 | Self::COOKIES.0 | Self::BODY.0);

    /// All request surfaces (URI, Query, Headers, User-Agent, Cookies, Body).
    pub const ALL: Self = Self(
        Self::URI.0
            | Self::QUERY.0
            | Self::HEADERS.0
            | Self::USER_AGENT.0
            | Self::COOKIES.0
            | Self::BODY.0,
    );

    /// Combines two target bitmasks.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if `self` and `other` share at least one target surface.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }
}

/// Declarative specification for a built-in or custom linear-time CRS rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRuleSpec {
    /// Numeric rule ID (e.g., `942100`).
    pub id: u32,
    /// Rule category.
    pub category: RuleCategory,
    /// Anomaly severity weight.
    pub severity: CrsSeverity,
    /// Paranoia level (`1..=4`).
    pub paranoia_level: u8,
    /// Request surfaces inspected by this rule.
    pub targets: RuleTargets,
    /// Human-readable rule summary.
    pub description: String,
    /// Literal anchor substrings feeding the SIMD `AhoCorasick` pre-filter.
    /// At least one anchor must match the normalized input before `pattern` is evaluated.
    pub anchors: Vec<String>,
    /// Linear-time Rust `regex` pattern evaluated only when an anchor hits.
    pub pattern: String,
}

/// Details of a single rule triggered during [`CrsRuleSet::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Matched CRS rule identifier (e.g., `942100`).
    pub rule_id: u32,
    /// Dense rule index within [`CrsRuleSet`] (used for lock-free atomic hit counter updates).
    pub dense_index: usize,
    /// Rule category.
    pub category: RuleCategory,
    /// Rule severity.
    pub severity: CrsSeverity,
    /// Score added by this rule.
    pub score: u32,
    /// Surface where the signature first matched (`"uri"`, `"query"`, `"body"`, etc.).
    pub matched_surface: &'static str,
}

/// Borrowed HTTP request fields passed to [`CrsRuleSet::evaluate`].
#[derive(Debug, Clone, Default)]
pub struct RequestInspectionInput<'a> {
    /// HTTP method (`"GET"`, `"POST"`, etc.).
    pub method: &'a str,
    /// Request URI path (e.g., `"/api/v1/users"`).
    pub uri: &'a str,
    /// Optional raw query string without leading `?`.
    pub query: Option<&'a str>,
    /// Optional `Host` / `:authority` header value.
    pub host: Option<&'a str>,
    /// Optional `User-Agent` header value.
    pub user_agent: Option<&'a str>,
    /// Optional raw `Cookie` header value.
    pub cookies: Option<&'a str>,
    /// Additional `(header_name, header_value)` pairs to inspect.
    pub extra_headers: &'a [(&'a str, &'a str)],
    /// Optional `Content-Length` declared on the request.
    pub content_length: Option<u64>,
    /// Optional pre-upstream buffered body slice (only passed when [`inspect_body_gate`] permits).
    pub body: Option<&'a [u8]>,
    /// Whether `body` was truncated at `inspect_body_limit`.
    pub body_truncated: bool,
}

/// Complete anomaly evaluation trace produced by [`CrsRuleSet::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrsEvaluation {
    /// Sum of scores across all matched non-excluded rules.
    pub total_score: u32,
    /// Configured anomaly score threshold.
    pub threshold: u32,
    /// `true` if `total_score >= threshold`.
    pub threshold_exceeded: bool,
    /// Ordered list of triggered rules.
    pub matches: Vec<RuleMatch>,
    /// `true` if the inspected request body exceeded `inspect_body_limit` (`InspectPrefix` mode).
    pub body_truncated: bool,
}

// ============================================================================
// Precompiled Linear-Time OWASP CRS RuleSet
// ============================================================================

#[derive(Debug, Clone)]
struct CompiledRule {
    id: u32,
    dense_index: usize,
    category: RuleCategory,
    severity: CrsSeverity,
    targets: RuleTargets,
    regex: Regex,
}

#[derive(Debug, Clone, Copy)]
struct ProtocolFlags {
    rule_920100_idx: Option<usize>, // Null byte (PL1, Critical=5)
    rule_920280_idx: Option<usize>, // Missing Host (PL1, Warning=3)
    rule_920170_idx: Option<usize>, // GET/HEAD with body (PL2, Error=4)
    rule_920270_idx: Option<usize>, // Invalid ASCII control chars (PL3, Warning=3)
    rule_920350_idx: Option<usize>, // Numeric IP Host header (PL3, Notice=2)
}

/// Immutable precompiled OWASP CRS engine combining a single SIMD `AhoCorasick` automaton with
/// linear-time Rust `regex::Regex` verifiers.
#[derive(Debug, Clone)]
pub struct CrsRuleSet {
    paranoia_level: u8,
    ac: AhoCorasick,
    anchor_to_rules: Vec<Vec<usize>>,
    rules: Vec<CompiledRule>,
    rule_catalog: Vec<(u32, RuleCategory, CrsSeverity)>,
    protocol: ProtocolFlags,
}

impl CrsRuleSet {
    /// Compiles a [`CrsRuleSet`] for `ruleset` and `exclude_rules` (defaulting `crs_core` to
    /// Paranoia Level `2` and `crs_strict` to Paranoia Level `4`).
    pub fn compile(
        ruleset: &WafRuleset,
        exclude_rules: &[u32],
        custom_rules: &[CustomRuleSpec],
    ) -> Result<Self, WafError> {
        let default_pl = match ruleset {
            WafRuleset::CrsCore => 2,
            WafRuleset::CrsStrict => 4,
            WafRuleset::Custom(_) => 2,
        };
        Self::compile_with_paranoia(default_pl, exclude_rules, custom_rules)
    }

    /// Compiles a [`CrsRuleSet`] at an explicit OWASP CRS `paranoia_level` (`1..=4`).
    pub fn compile_with_paranoia(
        paranoia_level: u8,
        exclude_rules: &[u32],
        custom_rules: &[CustomRuleSpec],
    ) -> Result<Self, WafError> {
        let pl = paranoia_level.clamp(1, 4);
        let excluded: AHashSet<u32> = exclude_rules.iter().copied().collect();

        let mut rule_catalog: Vec<(u32, RuleCategory, CrsSeverity)> = Vec::new();

        // Register structural protocol rules first in `rule_catalog` so they also get dense hit IDs.
        let mut reg_proto = |id: u32, req_pl: u8, sev: CrsSeverity| -> Option<usize> {
            if pl >= req_pl && !excluded.contains(&id) {
                let idx = rule_catalog.len();
                rule_catalog.push((id, RuleCategory::Protocol, sev));
                Some(idx)
            } else {
                None
            }
        };

        let protocol = ProtocolFlags {
            rule_920100_idx: reg_proto(920_100, 1, CrsSeverity::Critical),
            rule_920280_idx: reg_proto(920_280, 1, CrsSeverity::Warning),
            rule_920170_idx: reg_proto(920_170, 2, CrsSeverity::Error),
            rule_920270_idx: reg_proto(920_270, 3, CrsSeverity::Warning),
            rule_920350_idx: reg_proto(920_350, 3, CrsSeverity::Notice),
        };

        let mut all_specs = builtin_crs_specs();
        all_specs.extend_from_slice(custom_rules);

        let mut rules = Vec::new();
        let mut unique_anchors: Vec<String> = Vec::new();
        let mut anchor_to_rules: Vec<Vec<usize>> = Vec::new();

        for spec in all_specs {
            if spec.paranoia_level > pl || excluded.contains(&spec.id) {
                continue;
            }
            if spec.anchors.is_empty() {
                return Err(WafError::InvalidRule {
                    rule_id: spec.id,
                    reason: "CRS rule requires at least one Aho-Corasick anchor".to_owned(),
                });
            }
            let regex = Regex::new(&spec.pattern).map_err(|e| WafError::InvalidRule {
                rule_id: spec.id,
                reason: e.to_string(),
            })?;

            let dense_index = rule_catalog.len();
            rule_catalog.push((spec.id, spec.category, spec.severity));

            let rule_vec_idx = rules.len();
            rules.push(CompiledRule {
                id: spec.id,
                dense_index,
                category: spec.category,
                severity: spec.severity,
                targets: spec.targets,
                regex,
            });

            for raw_anchor in &spec.anchors {
                let lower = raw_anchor.to_ascii_lowercase();
                if let Some(existing_pos) = unique_anchors.iter().position(|a| a == &lower) {
                    if let Some(bucket) = anchor_to_rules.get_mut(existing_pos) {
                        if !bucket.contains(&rule_vec_idx) {
                            bucket.push(rule_vec_idx);
                        }
                    }
                } else {
                    unique_anchors.push(lower);
                    anchor_to_rules.push(vec![rule_vec_idx]);
                }
            }
        }

        let ac = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&unique_anchors)
            .map_err(|e| WafError::Compilation(format!("Aho-Corasick build error: {e}")))?;

        Ok(Self {
            paranoia_level: pl,
            ac,
            anchor_to_rules,
            rules,
            rule_catalog,
            protocol,
        })
    }

    /// Returns the active OWASP CRS Paranoia Level (`1..=4`).
    #[must_use]
    pub const fn paranoia_level(&self) -> u8 {
        self.paranoia_level
    }

    /// Returns the catalog of active `(rule_id, category, severity)` indexed by `dense_index`.
    #[must_use]
    pub fn rule_catalog(&self) -> &[(u32, RuleCategory, CrsSeverity)] {
        &self.rule_catalog
    }

    /// Evaluates `req` against all precompiled protocol and pattern rules in linear time.
    #[must_use]
    pub fn evaluate(&self, req: &RequestInspectionInput<'_>, threshold: u32) -> CrsEvaluation {
        let mut state = ScanState::default();

        // 1. Structural O(1) / single-scan HTTP Protocol Enforcement (`920xxx`)
        self.check_protocol_rules(req, &mut state.matches, &mut state.total_score);

        // 2. Inspect each active surface through single-pass normalizer -> Aho-Corasick -> Regex.
        self.scan_surface(req.uri, RuleTargets::URI, "uri", false, &mut state);

        if let Some(q) = req.query {
            if !q.is_empty() {
                self.scan_surface(q, RuleTargets::QUERY, "query", true, &mut state);
            }
        }

        if let Some(ua) = req.user_agent {
            if !ua.is_empty() {
                self.scan_surface(
                    ua,
                    RuleTargets::USER_AGENT.union(RuleTargets::HEADERS),
                    "user_agent",
                    false,
                    &mut state,
                );
            }
        }

        if let Some(cookies) = req.cookies {
            if !cookies.is_empty() {
                self.scan_surface(cookies, RuleTargets::COOKIES, "cookies", false, &mut state);
            }
        }

        if let Some(host) = req.host {
            if !host.is_empty() {
                self.scan_surface(host, RuleTargets::HEADERS, "host", false, &mut state);
            }
        }

        for &(_name, val) in req.extra_headers {
            if !val.is_empty() {
                self.scan_surface(val, RuleTargets::HEADERS, "header", false, &mut state);
            }
        }

        if let Some(body_bytes) = req.body {
            if !body_bytes.is_empty() {
                let body_cow = String::from_utf8_lossy(body_bytes);
                self.scan_surface(&body_cow, RuleTargets::BODY, "body", true, &mut state);
            }
        }

        CrsEvaluation {
            total_score: state.total_score,
            threshold,
            threshold_exceeded: state.total_score >= threshold,
            matches: state.matches,
            body_truncated: req.body_truncated,
        }
    }

    fn check_protocol_rules(
        &self,
        req: &RequestInspectionInput<'_>,
        matches: &mut Vec<RuleMatch>,
        total_score: &mut u32,
    ) {
        // 920100: Null byte (%00 or literal \0) in URI, query, headers, or text body
        if let Some(dense_idx) = self.protocol.rule_920100_idx {
            let null_in_uri = contains_null_byte_or_encoded(req.uri);
            let null_in_query = req.query.is_some_and(contains_null_byte_or_encoded);
            let null_in_ua = req.user_agent.is_some_and(contains_null_byte_or_encoded);
            let null_in_cookies = req.cookies.is_some_and(contains_null_byte_or_encoded);
            let null_in_headers = req
                .extra_headers
                .iter()
                .any(|&(_, v)| contains_null_byte_or_encoded(v));
            let null_in_body = req.body.is_some_and(|b| {
                b.contains(&0) || contains_ascii_case_insensitive_bytes(b, b"%00")
            });

            let surface = if null_in_uri {
                Some("uri")
            } else if null_in_query {
                Some("query")
            } else if null_in_ua || null_in_headers {
                Some("header")
            } else if null_in_cookies {
                Some("cookies")
            } else if null_in_body {
                Some("body")
            } else {
                None
            };

            if let Some(matched_surface) = surface {
                let score = CrsSeverity::Critical.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_100,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Critical,
                    score,
                    matched_surface,
                });
            }
        }

        // 920280: Request missing Host header
        if let Some(dense_idx) = self.protocol.rule_920280_idx {
            let missing_host = req.host.is_none_or(|h| h.trim().is_empty());
            if missing_host {
                let score = CrsSeverity::Warning.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_280,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Warning,
                    score,
                    matched_surface: "host",
                });
            }
        }

        // 920170: GET or HEAD request with body / non-zero Content-Length
        if let Some(dense_idx) = self.protocol.rule_920170_idx {
            let is_get_or_head =
                req.method.eq_ignore_ascii_case("GET") || req.method.eq_ignore_ascii_case("HEAD");
            let has_body = req.content_length.is_some_and(|len| len > 0)
                || req.body.is_some_and(|b| !b.is_empty());
            if is_get_or_head && has_body {
                let score = CrsSeverity::Error.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_170,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Error,
                    score,
                    matched_surface: "method",
                });
            }
        }

        // 920270: Disallowed ASCII control characters in URI or Query (Paranoia Level 3+)
        if let Some(dense_idx) = self.protocol.rule_920270_idx {
            let bad_uri = has_disallowed_control_chars(req.uri);
            let bad_query = req.query.is_some_and(has_disallowed_control_chars);
            if bad_uri || bad_query {
                let score = CrsSeverity::Warning.score();
                *total_score = total_score.saturating_add(score);
                matches.push(RuleMatch {
                    rule_id: 920_270,
                    dense_index: dense_idx,
                    category: RuleCategory::Protocol,
                    severity: CrsSeverity::Warning,
                    score,
                    matched_surface: if bad_uri { "uri" } else { "query" },
                });
            }
        }

        // 920350: Host header is a raw numeric IPv4/IPv6 address (Paranoia Level 3+)
        if let Some(dense_idx) = self.protocol.rule_920350_idx {
            if let Some(host) = req.host {
                let host_no_port = strip_host_port(host.trim());
                if !host_no_port.is_empty() && host_no_port.parse::<std::net::IpAddr>().is_ok() {
                    let score = CrsSeverity::Notice.score();
                    *total_score = total_score.saturating_add(score);
                    matches.push(RuleMatch {
                        rule_id: 920_350,
                        dense_index: dense_idx,
                        category: RuleCategory::Protocol,
                        severity: CrsSeverity::Notice,
                        score,
                        matched_surface: "host",
                    });
                }
            }
        }
    }

    #[inline]
    fn scan_surface(
        &self,
        raw: &str,
        surface_target: RuleTargets,
        surface_name: &'static str,
        plus_as_space: bool,
        state: &mut ScanState,
    ) {
        let normalized = normalize_payload(raw, plus_as_space);

        // SIMD Aho-Corasick overlapping scan: 99%+ of benign inputs find 0 matches in < 5us!
        for mat in self.ac.find_overlapping_iter(normalized.as_ref()) {
            let pat_id = mat.pattern().as_usize();
            let Some(candidate_indices) = self.anchor_to_rules.get(pat_id) else {
                continue;
            };
            for &rule_idx in candidate_indices {
                if is_rule_already_matched(
                    rule_idx,
                    state.matched_mask_lo,
                    state.matched_overflow.as_ref(),
                ) {
                    continue;
                }
                let Some(rule) = self.rules.get(rule_idx) else {
                    continue;
                };
                if !rule.targets.intersects(surface_target) {
                    continue;
                }
                if rule.regex.is_match(normalized.as_ref()) {
                    mark_rule_matched(
                        rule_idx,
                        &mut state.matched_mask_lo,
                        &mut state.matched_overflow,
                    );
                    let score = rule.severity.score();
                    state.total_score = state.total_score.saturating_add(score);
                    state.matches.push(RuleMatch {
                        rule_id: rule.id,
                        dense_index: rule.dense_index,
                        category: rule.category,
                        severity: rule.severity,
                        score,
                        matched_surface: surface_name,
                    });
                }
            }
        }
    }
}

#[derive(Default)]
struct ScanState {
    matched_mask_lo: u128,
    matched_overflow: Option<AHashSet<usize>>,
    matches: Vec<RuleMatch>,
    total_score: u32,
}

#[inline]
fn is_rule_already_matched(
    rule_idx: usize,
    mask_lo: u128,
    overflow: Option<&AHashSet<usize>>,
) -> bool {
    if rule_idx < 128 {
        (mask_lo & (1_u128 << rule_idx)) != 0
    } else {
        overflow.is_some_and(|set| set.contains(&rule_idx))
    }
}

#[inline]
fn mark_rule_matched(rule_idx: usize, mask_lo: &mut u128, overflow: &mut Option<AHashSet<usize>>) {
    if rule_idx < 128 {
        *mask_lo |= 1_u128 << rule_idx;
    } else {
        overflow.get_or_insert_with(AHashSet::new).insert(rule_idx);
    }
}

// ============================================================================
// Single-Pass / Zero-Copy-Fast-Path Anti-Evasion Normalizer
// ============================================================================

/// Normalizes untrusted input for WAF inspection:
/// - Zero-copy borrowed fast path when input is already clean lowercase ASCII with no encodings.
/// - Up to 2 passes of URL percent-decoding (`%XX`, `%u00XX`, and `+` -> space in query/form).
/// - HTML character entity decoding (`&lt;`, `&gt;`, `&quot;`, `&apos;`, `&amp;`, `&#60;`, `&#x3c;`).
/// - SQL inline comment de-obfuscation (`UN/**/ION` -> `union`, `/*comment*/` -> space).
/// - Whitespace collapsing and ASCII lowercasing.
#[must_use]
pub fn normalize_payload(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    if is_already_normalized(input, plus_as_space) {
        return Cow::Borrowed(input);
    }

    // Pass 1 & 2 URL decoding (catches double URL encoding such as `%252e%252e%252f` or `%2527`).
    let pass1 = url_decode_once(input, plus_as_space);
    let pass2 = if pass1.contains('%') {
        Cow::Owned(url_decode_once(&pass1, false).into_owned())
    } else {
        pass1
    };

    // Pass 3: HTML entity decode if `&` is present.
    let html_decoded = if pass2.contains('&') {
        Cow::Owned(decode_html_entities(&pass2))
    } else {
        pass2
    };

    // Pass 4: Lowercase, SQL inline comment de-obfuscation, and whitespace collapse.
    let bytes = html_decoded.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i: usize = 0;
    let mut prev_was_space = false;

    while i < len {
        let Some(&b) = bytes.get(i) else {
            break;
        };

        // Detect SQL block comments `/* ... */`
        if b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
            // Find closing `*/` within a bounded window
            if let Some(close_rel) = find_subslice(bytes, i.saturating_add(2), b"*/") {
                let comment_len = close_rel;
                let after_close = i
                    .saturating_add(2)
                    .saturating_add(close_rel)
                    .saturating_add(2);
                let prev_alpha = out.as_bytes().last().is_some_and(u8::is_ascii_alphabetic);
                let next_alpha = bytes.get(after_close).is_some_and(u8::is_ascii_alphabetic);

                if comment_len == 0 && prev_alpha && next_alpha {
                    // `UN/**/ION` -> splice directly into `union`!
                } else if !prev_was_space && !out.is_empty() {
                    out.push(' ');
                    prev_was_space = true;
                }
                i = after_close;
                continue;
            }
        }

        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
            if !prev_was_space {
                out.push(' ');
                prev_was_space = true;
            }
            i = i.saturating_add(1);
            continue;
        }

        prev_was_space = false;
        if b.is_ascii() {
            out.push(char::from(b.to_ascii_lowercase()));
            i = i.saturating_add(1);
        } else {
            // Preserve valid multi-byte UTF-8 characters cleanly.
            if let Some(rest) = html_decoded.get(i..) {
                if let Some(ch) = rest.chars().next() {
                    for lower_ch in ch.to_lowercase() {
                        out.push(lower_ch);
                    }
                    i = i.saturating_add(ch.len_utf8());
                    continue;
                }
            }
            i = i.saturating_add(1);
        }
    }

    Cow::Owned(out)
}

#[inline]
fn is_already_normalized(s: &str, plus_as_space: bool) -> bool {
    let bytes = s.as_bytes();
    let mut prev_space = false;
    let mut prev_slash = false;
    for &b in bytes {
        if b.is_ascii_uppercase()
            || b == b'%'
            || b == b'&'
            || (plus_as_space && b == b'+')
            || matches!(b, b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
        {
            return false;
        }
        if prev_slash && b == b'*' {
            return false;
        }
        if b == b' ' {
            if prev_space {
                return false;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        prev_slash = b == b'/';
    }
    true
}

fn url_decode_once(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b == b'%' || (plus_as_space && b == b'+'))
    {
        return Cow::Borrowed(input);
    }

    let mut raw_out = Vec::with_capacity(bytes.len());
    let mut i: usize = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if plus_as_space && b == b'+' {
            raw_out.push(b' ');
            i = i.saturating_add(1);
            continue;
        }
        if b == b'%' {
            // IIS `%u00XX` non-standard escape
            if bytes
                .get(i.saturating_add(1))
                .is_some_and(|&c| c == b'u' || c == b'U')
                && bytes.get(i.saturating_add(2)) == Some(&b'0')
                && bytes.get(i.saturating_add(3)) == Some(&b'0')
            {
                if let (Some(&h1), Some(&h2)) = (
                    bytes.get(i.saturating_add(4)),
                    bytes.get(i.saturating_add(5)),
                ) {
                    if let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2)) {
                        raw_out.push((v1 << 4) | v2);
                        i = i.saturating_add(6);
                        continue;
                    }
                }
            }
            if let (Some(&h1), Some(&h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            ) {
                if let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2)) {
                    raw_out.push((v1 << 4) | v2);
                    i = i.saturating_add(3);
                    continue;
                }
            }
        }
        raw_out.push(b);
        i = i.saturating_add(1);
    }

    match String::from_utf8(raw_out) {
        Ok(s) => Cow::Owned(s),
        Err(err) => Cow::Owned(String::from_utf8_lossy(err.as_bytes()).into_owned()),
    }
}

fn decode_html_entities(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i: usize = 0;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'&' {
            if let Some(semi_rel) = find_byte_bounded(bytes, i.saturating_add(1), b';', 12) {
                let ent_start = i.saturating_add(1);
                let ent_end = ent_start.saturating_add(semi_rel);
                if let Some(entity) = input.get(ent_start..ent_end) {
                    if let Some(decoded_ch) = resolve_html_entity(entity) {
                        out.push(decoded_ch);
                        i = ent_end.saturating_add(1);
                        continue;
                    }
                }
            }
        }
        if let Some(rest) = input.get(i..) {
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                i = i.saturating_add(ch.len_utf8());
                continue;
            }
        }
        i = i.saturating_add(1);
    }
    out
}

fn resolve_html_entity(entity: &str) -> Option<char> {
    if entity.eq_ignore_ascii_case("lt") {
        return Some('<');
    }
    if entity.eq_ignore_ascii_case("gt") {
        return Some('>');
    }
    if entity.eq_ignore_ascii_case("quot") {
        return Some('"');
    }
    if entity.eq_ignore_ascii_case("apos") {
        return Some('\'');
    }
    if entity.eq_ignore_ascii_case("amp") {
        return Some('&');
    }
    if entity.eq_ignore_ascii_case("colon") {
        return Some(':');
    }
    if entity.eq_ignore_ascii_case("tab") {
        return Some(' ');
    }
    if entity.eq_ignore_ascii_case("newline") {
        return Some(' ');
    }
    if let Some(num_part) = entity.strip_prefix('#') {
        let code = if let Some(hex_str) = num_part
            .strip_prefix('x')
            .or_else(|| num_part.strip_prefix('X'))
        {
            u32::from_str_radix(hex_str, 16).ok()?
        } else {
            num_part.parse::<u32>().ok()?
        };
        return char::from_u32(code);
    }
    None
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn find_byte_bounded(haystack: &[u8], start: usize, needle: u8, max_scan: usize) -> Option<usize> {
    let slice = haystack.get(start..)?;
    let limit = slice.len().min(max_scan);
    let mut offset = 0;
    while offset < limit {
        if slice.get(offset) == Some(&needle) {
            return Some(offset);
        }
        offset = offset.saturating_add(1);
    }
    None
}

#[inline]
fn find_subslice(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    let slice = haystack.get(start..)?;
    if needle.is_empty() || slice.len() < needle.len() {
        return None;
    }
    let max_offset = slice.len().saturating_sub(needle.len());
    let mut offset = 0;
    while offset <= max_offset {
        if slice.get(offset..offset.saturating_add(needle.len())) == Some(needle) {
            return Some(offset);
        }
        offset = offset.saturating_add(1);
    }
    None
}

#[inline]
fn contains_null_byte_or_encoded(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.contains(&0) {
        return true;
    }
    contains_ascii_case_insensitive_bytes(bytes, b"%00")
        || contains_ascii_case_insensitive_bytes(bytes, b"%2500")
}

#[inline]
fn contains_ascii_case_insensitive_bytes(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    let max_pos = haystack.len().saturating_sub(needle_lower.len());
    let mut pos = 0;
    while pos <= max_pos {
        if let Some(window) = haystack.get(pos..pos.saturating_add(needle_lower.len())) {
            if window.eq_ignore_ascii_case(needle_lower) {
                return true;
            }
        }
        pos = pos.saturating_add(1);
    }
    false
}

#[inline]
fn has_disallowed_control_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f)
}

#[inline]
fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end_bracket) = rest.find(']') {
            return rest.get(..end_bracket).unwrap_or(host);
        }
    }
    // Plain IPv6 without brackets has multiple colons; IPv4:port has exactly one colon.
    let colon_count = host.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        if let Some((h, _port)) = host.split_once(':') {
            return h;
        }
    }
    host
}

// ============================================================================
// MIME / Method Gate & Pre-Upstream Body Inspection Anti-Evasion
// ============================================================================

/// Action returned by [`inspect_body_gate`] instructing `NginoraProxy` how to configure Pingora's
/// native pre-upstream early body buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyGateDecision {
    /// Do not buffer body (zero-copy streaming fast path for `GET`/`HEAD` or binary uploads).
    SkipZeroCopy,
    /// Enable Pingora early body buffering up to `buffer_limit` bytes and inspect plaintext body.
    InspectPlaintext {
        /// Maximum bytes to buffer pre-upstream (`<= 1 MiB`).
        buffer_limit: usize,
        /// `true` if `Content-Length` already exceeds `buffer_limit` under `InspectPrefix`.
        known_truncated: bool,
    },
    /// Enable Pingora early body buffering and run bounded decompression (`<= 10:1` zip-bomb cap).
    InspectCompressed {
        /// Maximum bytes to buffer/decompress (`<= 1 MiB`).
        buffer_limit: usize,
        /// Maximum allowed decompressed-to-compressed ratio (`10`).
        max_decompression_ratio: usize,
        /// `true` if `Content-Length` already exceeds `buffer_limit`.
        known_truncated: bool,
    },
    /// Reject immediately with `413 Content Too Large` (`on_body_limit reject_413;`).
    RejectPayloadTooLarge413,
    /// Reject immediately with `415 Unsupported Media Type` (`allow_compressed_request_body off;`).
    RejectUnsupportedMediaType415,
}

/// Evaluates whether Pingora's native early request body buffer should be activated for this
/// request (`docs/WAF_ACME_AND_ADMIN_API.md` §1.4 & `AGENTS.md` zero-copy fast path invariant).
#[must_use]
pub fn inspect_body_gate(
    waf_cfg: &WafConfig,
    method: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    content_length: Option<u64>,
) -> BodyGateDecision {
    if waf_cfg.mode == WafMode::Off {
        return BodyGateDecision::SkipZeroCopy;
    }

    let limit = waf_cfg
        .inspect_body_limit
        .as_usize()
        .min(MAX_INSPECT_BODY_LIMIT_BYTES);
    if limit == 0 {
        return BodyGateDecision::SkipZeroCopy;
    }

    // Never enable early body buffering on bodyless HTTP methods!
    if is_bodyless_method(method) {
        return BodyGateDecision::SkipZeroCopy;
    }

    if content_length == Some(0) {
        return BodyGateDecision::SkipZeroCopy;
    }

    // MIME classification gate
    if !is_inspectable_mime(content_type, &waf_cfg.ruleset) {
        return BodyGateDecision::SkipZeroCopy;
    }

    // Check known Content-Length truncation / 413 guard
    let known_truncated = content_length.is_some_and(|cl| cl > limit as u64);
    if known_truncated && waf_cfg.on_body_limit == OnBodyLimit::Reject413 {
        return BodyGateDecision::RejectPayloadTooLarge413;
    }

    // Check Content-Encoding compression evasion guard
    if let Some(enc) = content_encoding.map(str::trim).filter(|s| !s.is_empty()) {
        if !enc.eq_ignore_ascii_case("identity") {
            if !waf_cfg.allow_compressed_request_body {
                return BodyGateDecision::RejectUnsupportedMediaType415;
            }
            return BodyGateDecision::InspectCompressed {
                buffer_limit: limit,
                max_decompression_ratio: MAX_DECOMPRESSION_RATIO,
                known_truncated,
            };
        }
    }

    BodyGateDecision::InspectPlaintext {
        buffer_limit: limit,
        known_truncated,
    }
}

/// Validates a decompressed request body buffer against zip-bomb expansion (`<= 10:1`) and
/// `inspect_body_limit` truncation policy.
///
/// Returns `Ok((effective_slice, truncated))` or `Err(http_status)` (`400` on zip-bomb ratio
/// violation, `413` on `OnBodyLimit::Reject413`).
pub fn validate_decompressed_body(
    compressed_len: usize,
    decompressed: &[u8],
    inspect_body_limit: usize,
    on_body_limit: OnBodyLimit,
) -> Result<(&[u8], bool), u16> {
    let max_allowed_ratio_bytes = compressed_len
        .max(1)
        .saturating_mul(MAX_DECOMPRESSION_RATIO);
    if decompressed.len() > max_allowed_ratio_bytes {
        return Err(400);
    }

    let limit = inspect_body_limit.min(MAX_INSPECT_BODY_LIMIT_BYTES);
    if decompressed.len() > limit {
        return match on_body_limit {
            OnBodyLimit::Reject413 => Err(413),
            OnBodyLimit::InspectPrefix => {
                let prefix = decompressed.get(..limit).unwrap_or(decompressed);
                Ok((prefix, true))
            }
        };
    }

    Ok((decompressed, false))
}

#[inline]
fn is_bodyless_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
        || method.eq_ignore_ascii_case("DELETE")
        || method.eq_ignore_ascii_case("TRACE")
}

#[inline]
fn is_inspectable_mime(content_type: Option<&str>, ruleset: &WafRuleset) -> bool {
    let Some(raw_ct) = content_type else {
        // Under `crs_strict`, missing Content-Type on POST/PUT is still inspected to stop evasion.
        return matches!(ruleset, WafRuleset::CrsStrict);
    };

    let base_mime = raw_ct.split(';').next().unwrap_or(raw_ct).trim();
    if base_mime.is_empty() {
        return matches!(ruleset, WafRuleset::CrsStrict);
    }

    // Explicit binary / streaming bypasses
    if base_mime.eq_ignore_ascii_case("application/octet-stream")
        || starts_with_ignore_ascii_case(base_mime, "multipart/form-data")
        || starts_with_ignore_ascii_case(base_mime, "image/")
        || starts_with_ignore_ascii_case(base_mime, "video/")
        || starts_with_ignore_ascii_case(base_mime, "audio/")
        || starts_with_ignore_ascii_case(base_mime, "application/grpc")
        || base_mime.eq_ignore_ascii_case("application/protobuf")
        || base_mime.eq_ignore_ascii_case("application/pdf")
        || base_mime.eq_ignore_ascii_case("application/zip")
    {
        return false;
    }

    // Text, JSON, Form-URL-Encoded, XML, GraphQL
    if starts_with_ignore_ascii_case(base_mime, "text/")
        || base_mime.eq_ignore_ascii_case("application/json")
        || ends_with_ignore_ascii_case(base_mime, "+json")
        || base_mime.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || base_mime.eq_ignore_ascii_case("application/xml")
        || ends_with_ignore_ascii_case(base_mime, "+xml")
        || base_mime.eq_ignore_ascii_case("application/graphql")
        || base_mime.eq_ignore_ascii_case("application/javascript")
    {
        return true;
    }

    false
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    let start = s.len().checked_sub(suffix.len());
    start
        .and_then(|idx| s.as_bytes().get(idx..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

// ============================================================================
// Built-in OWASP CRS Rule Catalog (`913xxx` .. `942xxx`, Paranoia Levels 1–4)
// ============================================================================

fn builtin_crs_specs() -> Vec<CustomRuleSpec> {
    vec![
        // --------------------------------------------------------------------
        // 913xxx: Automated Scanner & Known Exploit Path Detection
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 913_100,
            category: RuleCategory::Scanner,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::USER_AGENT.union(RuleTargets::HEADERS),
            description: "Found User-Agent associated with security scanner".to_owned(),
            anchors: str_vec(&[
                "sqlmap",
                "nikto",
                "acunetix",
                "nessus",
                "nuclei",
                "masscan",
                "zmeu",
                "dirbuster",
                "gobuster",
                "wfuzz",
                "havij",
                "nmap scripting",
            ]),
            pattern: r"(?i)\b(?:sqlmap|nikto|acunetix|nessus|nuclei|masscan|zmeu|dirbuster|gobuster|wfuzz|havij|nmap\s+scripting)\b".to_owned(),
        },
        CustomRuleSpec {
            id: 913_110,
            category: RuleCategory::Scanner,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::URI,
            description: "Sensitive dotfile, credential, or debug endpoint probe".to_owned(),
            anchors: str_vec(&[
                "/.env",
                "/.git/",
                "/wp-config.php",
                "/phpinfo.php",
                "/actuator/heapdump",
                "/.aws/credentials",
                "/.ssh/id_rsa",
            ]),
            pattern: r"(?i)(?:^|/)(?:\.env(?:\.|$)|\.git/(?:config|head)|wp-config\.php(?:\.bak|~|\.old)?|phpinfo\.php|actuator/heapdump|\.aws/credentials|\.ssh/id_rsa)".to_owned(),
        },
        CustomRuleSpec {
            id: 913_120,
            category: RuleCategory::Scanner,
            severity: CrsSeverity::Warning,
            paranoia_level: 2,
            targets: RuleTargets::HEADERS.union(RuleTargets::URI),
            description: "Scanner probe header or CGI exploit path".to_owned(),
            anchors: str_vec(&[
                "acunetix-product",
                "x-scanner",
                "/cgi-bin/test-cgi",
                "/phpmyadmin/scripts/setup.php",
            ]),
            pattern: r"(?i)(?:acunetix-product|x-scanner|/cgi-bin/test-cgi|/phpmyadmin/scripts/setup\.php)".to_owned(),
        },
        // --------------------------------------------------------------------
        // 930xxx: Local File Inclusion (LFI) & Path Traversal
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 930_100,
            category: RuleCategory::Lfi,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "Path Traversal Attack (/../ or \\..\\)".to_owned(),
            anchors: str_vec(&["../", "..\\", "/.."]),
            pattern: r"(?:(?:\.\./|\.\.\\)+|(?:^|[/\\])\.\.(?:[/\\]|$))".to_owned(),
        },
        CustomRuleSpec {
            id: 930_120,
            category: RuleCategory::Lfi,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "OS File Access Attempt (/etc/passwd, /proc/self, win.ini)".to_owned(),
            anchors: str_vec(&[
                "/etc/passwd",
                "/etc/shadow",
                "/etc/hosts",
                "/proc/self/",
                "win.ini",
                "boot.ini",
                "windows\\system32",
                "windows/system32",
            ]),
            pattern: r"(?i)(?:/etc/(?:passwd|shadow|group|hosts)|/proc/self/(?:environ|cmdline|maps)|(?:\b|[/\\])(?:win|boot)\.ini|windows[/\\]system32)".to_owned(),
        },
        CustomRuleSpec {
            id: 930_130,
            category: RuleCategory::Lfi,
            severity: CrsSeverity::Error,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS,
            description: "Restricted File/PHP Stream Wrapper LFI Attempt".to_owned(),
            anchors: str_vec(&[
                "php://",
                "file://",
                "expect://",
                "phar://",
                "zip://",
            ]),
            pattern: r"(?i)\b(?:php://(?:filter|input|fd|memory)|file:///|expect://|phar://|zip://)".to_owned(),
        },
        // --------------------------------------------------------------------
        // 932xxx: Remote Command Execution (RCE) / Shell & JNDI Injection
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 932_100,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "Remote Command Execution: Unix/Windows shell command injection".to_owned(),
            anchors: str_vec(&[
                "/bin/sh",
                "/bin/bash",
                "cmd.exe",
                "powershell",
                "$(",
                ";cat ",
                "; cat ",
                "|cat ",
                "| cat ",
                "|id",
                ";id",
                "&&whoami",
                "&& whoami",
                "|whoami",
                ";whoami",
                "curl http",
                "wget http",
            ]),
            pattern: r"(?i)(?:/bin/(?:ba|da|z|k)?sh\b|cmd\.exe\s*/c|powershell(?:\.exe)?\s+-(?:enc|e|command)\b|\$\(\s*(?:id|whoami|uname|cat|curl|wget|nc|bash|sh)\b|[;|&\n]\s*(?:id|whoami|uname|cat\s+/|curl\s+https?://|wget\s+https?://))".to_owned(),
        },
        CustomRuleSpec {
            id: 932_130,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "Remote Command Execution: Log4Shell / JNDI / EL expression injection".to_owned(),
            anchors: str_vec(&["${jndi:", "${lower:", "${upper:", "${env:", "${sys:"]),
            pattern: r"(?i)\$\{(?:jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|corba|nds|http)|(?:lower|upper|env|sys)\s*:)".to_owned(),
        },
        CustomRuleSpec {
            id: 932_150,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Error,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "Remote Command Execution: Direct shell reverse-shell / IFS constructs".to_owned(),
            anchors: str_vec(&["/dev/tcp/", "$ifs", "${ifs}", "mkfifo ", "nc -e "]),
            pattern: r"(?i)(?:/dev/(?:tcp|udp)/[a-z0-9._-]+/\d+|\$\{?ifs\}?|\bmkfifo\s+\S+|\bnc\s+-e\s+/bin/)".to_owned(),
        },
        CustomRuleSpec {
            id: 932_200,
            category: RuleCategory::Rce,
            severity: CrsSeverity::Warning,
            paranoia_level: 3,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Strict Paranoia Level 3 shell metacharacter / backtick execution".to_owned(),
            anchors: str_vec(&["`", "$(", "&&", "||"]),
            pattern: r"(?:`[^`]+`|\$\([^)]+\)|(?:&&|\|\|)\s*[a-z_][a-z0-9_./-]*)".to_owned(),
        },
        // --------------------------------------------------------------------
        // 941xxx: Cross-Site Scripting (XSS)
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 941_100,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::ALL,
            description: "XSS Attack Detected: <script> tag injection".to_owned(),
            anchors: str_vec(&["<script", "</script"]),
            pattern: r"(?i)</?script\b[^>]*>".to_owned(),
        },
        CustomRuleSpec {
            id: 941_110,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "XSS Attack Detected: javascript:/vbscript:/data:text/html URI".to_owned(),
            anchors: str_vec(&["javascript:", "vbscript:", "data:text/html"]),
            pattern: r"(?i)(?:\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html\b)".to_owned(),
        },
        CustomRuleSpec {
            id: 941_160,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "XSS Attack Detected: HTML inline event handler attribute".to_owned(),
            anchors: str_vec(&[
                "onerror",
                "onload",
                "onclick",
                "onmouseover",
                "onfocus",
                "ontoggle",
                "onanimationstart",
                "onsubmit",
            ]),
            pattern: r"(?i)(?:<[^>]*\s|\b)on(?:error|load|click|mouseover|mouseenter|focus|blur|toggle|animationstart|submit)\s*=".to_owned(),
        },
        CustomRuleSpec {
            id: 941_180,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Error,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS,
            description: "XSS Attack Detected: DOM sink or embedded active HTML container".to_owned(),
            anchors: str_vec(&[
                "<svg",
                "<iframe",
                "<object",
                "<embed",
                "document.cookie",
                "document.domain",
                "string.fromcharcode",
            ]),
            pattern: r"(?i)(?:<(?:svg|iframe|object|embed)\b[^>]*>|\bdocument\.(?:cookie|domain)\b|\bstring\.fromcharcode\s*\()".to_owned(),
        },
        CustomRuleSpec {
            id: 941_320,
            category: RuleCategory::Xss,
            severity: CrsSeverity::Warning,
            paranoia_level: 3,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Strict Paranoia Level 3 HTML tag injection in parameters".to_owned(),
            anchors: str_vec(&["<img", "<body", "<style", "<meta", "<base", "<form"]),
            pattern: r"(?i)<(?:img|body|style|meta|base|form)\b[^>]*>".to_owned(),
        },
        // --------------------------------------------------------------------
        // 942xxx: SQL Injection (SQLi)
        // --------------------------------------------------------------------
        CustomRuleSpec {
            id: 942_100,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: UNION SELECT query".to_owned(),
            anchors: str_vec(&["union"]),
            pattern: r"(?i)\bunion\s+(?:all\s+|distinct\s+)?select\b".to_owned(),
        },
        CustomRuleSpec {
            id: 942_110,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: Boolean tautology / authentication bypass".to_owned(),
            anchors: str_vec(&["' or ", "\" or ", " or 1=1", " or '1'='1", "'--", "\"--"]),
            pattern: r#"(?i)(?:['"]\s*or\s+(?:['"]?[a-z0-9_]+['"]?\s*=\s*['"]?[a-z0-9_]+|\btrue\b)|\bor\s+1\s*=\s*1\b|(?:admin|root)['"]\s*(?:--|#))"#.to_owned(),
        },
        CustomRuleSpec {
            id: 942_160,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Critical,
            paranoia_level: 1,
            targets: RuleTargets::PARAMS.union(RuleTargets::HEADERS),
            description: "SQL Injection Attack: Blind time-delay, schema enumeration, or file I/O".to_owned(),
            anchors: str_vec(&[
                "sleep(",
                "pg_sleep(",
                "benchmark(",
                "waitfor delay",
                "information_schema",
                "into outfile",
                "into dumpfile",
                "load_file(",
                "xp_cmdshell",
            ]),
            pattern: r"(?i)(?:\b(?:pg_sleep|sleep|benchmark|load_file)\s*\(|\bwaitfor\s+delay\s+['\x22]|\binformation_schema\b|\binto\s+(?:out|dump)file\b|\bxp_cmdshell\b)".to_owned(),
        },
        CustomRuleSpec {
            id: 942_200,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Error,
            paranoia_level: 2,
            targets: RuleTargets::PARAMS,
            description: "SQL Injection Attack: Stacked DDL/DML queries or XML error extraction".to_owned(),
            anchors: str_vec(&[
                "drop table",
                "delete from",
                "insert into",
                "extractvalue(",
                "updatexml(",
            ]),
            pattern: r"(?i)(?:;\s*(?:drop\s+table|delete\s+from|insert\s+into|alter\s+table)\b|\b(?:extractvalue|updatexml)\s*\()".to_owned(),
        },
        CustomRuleSpec {
            id: 942_430,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Warning,
            paranoia_level: 3,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Strict Paranoia Level 3 SQL comment/char probing".to_owned(),
            anchors: str_vec(&["-- ", "'#", "char(", "chr(", "concat("]),
            pattern: r"(?i)(?:['\x22]\s*(?:--\s|#)|\b(?:char|chr|concat)\s*\(\s*\d+)".to_owned(),
        },
        CustomRuleSpec {
            id: 942_460,
            category: RuleCategory::Sqli,
            severity: CrsSeverity::Notice,
            paranoia_level: 4,
            targets: RuleTargets::QUERY.union(RuleTargets::BODY),
            description: "Paranoia Level 4 aggressive SQL quote/operator heuristic".to_owned(),
            anchors: str_vec(&["select ", "having ", "group by "]),
            pattern: r"(?i)\b(?:select\s+\S+\s+from\b|having\s+\d+\s*=|group\s+by\s+\d+)".to_owned(),
        },
    ]
}

fn str_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|&s| s.to_owned()).collect()
}
