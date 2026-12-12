//! Unified two-stage `WafEngine` orchestrating Stage-1 pre-routing checks (`real_ip`, dynamic/global
//! IP bans, global `allow`/`deny`, ASN/country ACL, `pingora-limits` CMS flood detection) and
//! Stage-2 post-routing checks (scoped `allow`/`deny`, `limit_conn`, exact sharded GCRA `limit_req`,
//! OWASP CRS linear-time inspection, and stateless HMAC JS/PoW anti-bot challenges).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crossbeam_utils::CachePadded;
use nginora_config::{
    JsChallengeConfig, LimitConnDirective, LimitReqDirective, LocationConfig, NginoraConfig,
    RuntimeOverlay, ServerConfig, WafConfig, WafMode,
};
use serde::{Deserialize, Serialize};

use crate::challenge::{
    ChallengePage, JsChallengeEngine, NonceReplayCache, VerifyChallengeOutcome,
    parse_verify_form_body,
};
use crate::crs::{
    BodyGateDecision, CrsEvaluation, CrsRuleSet, CustomRuleSpec, RequestInspectionInput,
    inspect_body_gate,
};
use crate::ip_acl::{
    AccessControlList, AccessDecision, ActiveBanInfo, AsnAcl, AsnDecision, AsnGeoMetadata,
    BanDecision, IpBanTable, RealIpResolver, canonical_ip,
};
use crate::rate_limit::{
    ConnGuard, ConnLimitZoneRegistry, FloodDecision, FloodDetectorConfig, FloodGuard, GcraDecision,
    RateLimitZoneRegistry, VolumetricFloodDetector,
};
use crate::{WafAction, WafError};

// ============================================================================
// Lock-Free Atomic WAF Telemetry & Admin API Introspection
// ============================================================================

/// Lock-free atomic WAF statistics shared across Tokio worker threads.
#[derive(Debug)]
pub struct WafStatsCounters {
    inspected_total: CachePadded<AtomicU64>,
    blocked_total: CachePadded<AtomicU64>,
    challenged_total: CachePadded<AtomicU64>,
    rate_limited_total: CachePadded<AtomicU64>,
    conn_limited_total: CachePadded<AtomicU64>,
    detect_only_total: CachePadded<AtomicU64>,
    body_truncated_total: CachePadded<AtomicU64>,
    rule_hits_by_id: BTreeMap<u32, CachePadded<AtomicU64>>,
}

impl WafStatsCounters {
    fn new(known_rule_ids: impl IntoIterator<Item = u32>) -> Self {
        let mut rule_hits_by_id = BTreeMap::new();
        for id in known_rule_ids {
            rule_hits_by_id
                .entry(id)
                .or_insert_with(|| CachePadded::new(AtomicU64::new(0)));
        }
        Self {
            inspected_total: CachePadded::new(AtomicU64::new(0)),
            blocked_total: CachePadded::new(AtomicU64::new(0)),
            challenged_total: CachePadded::new(AtomicU64::new(0)),
            rate_limited_total: CachePadded::new(AtomicU64::new(0)),
            conn_limited_total: CachePadded::new(AtomicU64::new(0)),
            detect_only_total: CachePadded::new(AtomicU64::new(0)),
            body_truncated_total: CachePadded::new(AtomicU64::new(0)),
            rule_hits_by_id,
        }
    }

    #[inline]
    fn record_rule_hit(&self, rule_id: u32) {
        if let Some(counter) = self.rule_hits_by_id.get(&rule_id) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Serializable status snapshot returned by `GET /v1/waf/status` in `nginora-admin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafStatusReport {
    /// Global `http`-level WAF mode.
    pub global_mode: WafMode,
    /// Number of currently active dynamic IP/CIDR bans.
    pub active_ban_count: usize,
    /// Total Stage-2 requests inspected.
    pub inspected_total: u64,
    /// Total requests blocked (`403`).
    pub blocked_total: u64,
    /// Total JS/PoW challenges served (`503`).
    pub challenged_total: u64,
    /// Total requests rejected by `limit_req` or flood detection (`429` / `503`).
    pub rate_limited_total: u64,
    /// Total requests rejected by `limit_conn` (`503`).
    pub conn_limited_total: u64,
    /// Total requests triggering rules in `detect_only` mode.
    pub detect_only_total: u64,
    /// Total inspectable bodies truncated at `inspect_body_limit`.
    pub body_truncated_total: u64,
    /// Non-zero rule hit counters (`rule_id -> count`).
    pub rule_hits: BTreeMap<u32, u64>,
}

// ============================================================================
// Precompiled Scoped WAF Policy (`http` / `server` / `location`)
// ============================================================================

/// Immutable precompiled WAF, ACL, rate-limit, CRS, and challenge policy for a single
/// `http`, `server`, or `location` scope.
#[derive(Debug)]
pub struct ScopedWafPolicy {
    /// Effective inherited [`WafConfig`] for this scope.
    pub config: WafConfig,
    /// Scoped `allow`/`deny` ACL rules.
    pub acl: AccessControlList,
    /// Scoped `limit_req` rules.
    pub limit_reqs: Vec<LimitReqDirective>,
    /// Scoped `limit_conn` rules.
    pub limit_conns: Vec<LimitConnDirective>,
    /// Precompiled linear-time OWASP CRS rule set for this scope.
    pub crs: CrsRuleSet,
    /// Stateless HMAC JS/PoW challenge engine for this scope.
    pub challenge_engine: JsChallengeEngine,
    /// `true` when an explicit `js_challenge {}` block was configured on this scope (enabling
    /// proactive browser clearance challenge when `mode == WafMode::Challenge`).
    pub always_challenge_browsers: bool,
}

impl ScopedWafPolicy {
    /// Compiles a standalone [`ScopedWafPolicy`] from an effective [`WafConfig`], ACL, and limit
    /// directives.
    pub fn compile(
        config: WafConfig,
        access_rules: &[nginora_config::AccessRule],
        limit_reqs: Vec<LimitReqDirective>,
        limit_conns: Vec<LimitConnDirective>,
        custom_rules: &[CustomRuleSpec],
        replay_cache: Option<Arc<NonceReplayCache>>,
    ) -> Result<Self, WafError> {
        let acl = AccessControlList::compile(access_rules)?;
        let crs = CrsRuleSet::compile(&config.ruleset, &config.exclude_rules, custom_rules)?;
        let always_challenge_browsers = config.js_challenge.is_some();
        let js_cfg = config.js_challenge.clone().unwrap_or_default();
        let challenge_engine = JsChallengeEngine::compile(&js_cfg, replay_cache)?;

        Ok(Self {
            config,
            acl,
            limit_reqs,
            limit_conns,
            crs,
            challenge_engine,
            always_challenge_browsers,
        })
    }

    /// Returns the active [`WafMode`] for this scope.
    #[must_use]
    pub const fn mode(&self) -> WafMode {
        self.config.mode
    }
}

/// Precompiled WAF policies for a `server {}` block and its `location {}` routes.
#[derive(Debug)]
pub struct CompiledServerWaf {
    /// Server-level fallback policy (when no location matches or before location dispatch).
    pub server_policy: Arc<ScopedWafPolicy>,
    /// Location-level policies indexed by `LocationConfig` declaration index.
    pub location_policies: Vec<Arc<ScopedWafPolicy>>,
}

// ============================================================================
// Stage-1 & Stage-2 Data Plane Inputs & Outcomes
// ============================================================================

/// Input passed to [`WafEngine::evaluate_stage1`] in `ProxyHttp::early_request_filter` (`< 20 µs`).
#[derive(Debug, Clone, Copy)]
pub struct Stage1Input<'a> {
    /// Immediate downstream TCP peer IP (or placeholder loopback IP for Unix Domain Sockets).
    pub peer_ip: IpAddr,
    /// `true` if downstream connection arrived over a Unix Domain Socket.
    pub is_unix_peer: bool,
    /// Client IP extracted from PROXY protocol v1/v2 header, if listener enabled `proxy_protocol`.
    pub proxy_protocol_ip: Option<IpAddr>,
    /// Value of the configured `real_ip_header` (e.g., `X-Forwarded-For` or `X-Real-IP`).
    pub real_ip_header_value: Option<&'a str>,
}

/// Reason why Stage 1 flagged a request for immediate or deferred Sub-phase 2a rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage1Reject {
    /// Client IP matched an active dynamic or static CIDR ban (`403 Forbidden`).
    IpBanned {
        /// HTTP status (`403`).
        status: u16,
        /// Matching CIDR string.
        cidr: String,
        /// Ban reason.
        reason: String,
    },
    /// Client IP denied by global `http`-level `allow`/`deny` rule (`403 Forbidden`).
    GlobalAclDenied {
        /// HTTP status (`403`).
        status: u16,
    },
    /// Client IP belongs to a blocked ASN or ISO country (`403 Forbidden`).
    AsnOrGeoDenied {
        /// HTTP status (`403`).
        status: u16,
        /// Blocked ASN (`0` if country or missing-allowlist block).
        asn: u32,
    },
    /// Volumetric heavy-hitter flood detected via `pingora-limits` CMS (`429 Too Many Requests`).
    VolumetricFlood {
        /// HTTP status (`429`).
        status: u16,
        /// When `true`, `early_request_filter` may return `Err` to drop the connection immediately.
        drop_immediately: bool,
    },
}

impl Stage1Reject {
    /// Returns the HTTP response status code to emit in `request_filter` Sub-phase 2a.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::IpBanned { status, .. }
            | Self::GlobalAclDenied { status }
            | Self::AsnOrGeoDenied { status, .. }
            | Self::VolumetricFlood { status, .. } => *status,
        }
    }
}

/// Result returned by [`WafEngine::evaluate_stage1`].
#[derive(Debug)]
pub struct Stage1Outcome {
    /// True client IP after trusted `set_real_ip_from` / `PROXY protocol` evaluation.
    pub client_ip: IpAddr,
    /// Optional ASN & ISO country metadata for `$geoip_asn` and `$geoip_country_code`.
    pub asn_meta: Option<AsnGeoMetadata>,
    /// RAII Count-Min Sketch in-flight guard held in `NginoraCtx` for the duration of the request.
    pub flood_guard: Option<FloodGuard>,
    /// Optional rejection to render cleanly in `request_filter` Sub-phase 2a (`LocalResponseWriter`).
    pub early_reject: Option<Stage1Reject>,
}

/// Input passed to [`WafEngine::evaluate_stage2`] in `ProxyHttp::request_filter` Sub-phase 2c.
#[derive(Debug, Clone)]
pub struct Stage2Input<'a> {
    /// Trusted client IP resolved in Stage 1.
    pub client_ip: IpAddr,
    /// String key used for `$binary_remote_addr` / `$remote_addr` rate/conn limit zones (optional;
    /// computed automatically from `client_ip` if `None`).
    pub custom_zone_keys: &'a [(&'a str, &'a str)],
    /// Borrowed HTTP request headers, URI, query, and buffered body prefix.
    pub request: RequestInspectionInput<'a>,
}

/// Complete WAF evaluation trace stored in `NginoraCtx::waf_outcome` for `$nginora_waf_action`,
/// `$nginora_waf_score`, structured access logging, and `LocalResponseWriter` short-circuiting.
#[derive(Debug)]
pub struct Stage2Outcome {
    /// Final enforcement decision (`Allow`, `DetectOnly`, `Block`, `RateLimit`, `Challenge`).
    pub action: WafAction,
    /// HTTP status code when `action` blocks/rate-limits/challenges (`403`, `429`, `503`), or `200`.
    pub http_status: u16,
    /// Required async leaky-bucket pacing sleep before `upstream_peer` (`Duration::ZERO` if none).
    pub pacing_sleep: Duration,
    /// Optional `Retry-After` duration when rejected by `limit_req`.
    pub retry_after: Option<Duration>,
    /// Generated `< 4 KB` self-contained HTML/JS PoW challenge page when `action == Challenge`.
    pub challenge_page: Option<ChallengePage>,
    /// OWASP CRS evaluation details (score, matched rule IDs, `body_truncated`).
    pub crs: CrsEvaluation,
    /// RAII connection-limit guards that MUST stay alive in `NginoraCtx` until request end.
    pub conn_guards: Vec<ConnGuard>,
}

impl Stage2Outcome {
    /// Returns `true` if `request_filter` MUST short-circuit and emit a local response (`Ok(true)`)
    /// without forwarding any bytes upstream.
    #[must_use]
    pub const fn should_short_circuit(&self) -> bool {
        matches!(
            self.action,
            WafAction::Block | WafAction::RateLimit | WafAction::Challenge
        )
    }

    /// Returns the string value for `$nginora_waf_action`.
    #[must_use]
    pub const fn action_str(&self) -> &'static str {
        match self.action {
            WafAction::Allow => "allow",
            WafAction::DetectOnly => "detect_only",
            WafAction::Block => "block",
            WafAction::RateLimit => "rate_limit",
            WafAction::Challenge => "challenge",
        }
    }
}

// ============================================================================
// Top-Level Lock-Free `WafEngine`
// ============================================================================

/// Precompiled lock-free WAF engine embedded inside `nginora_proxy::RuntimeSnapshot`.
#[derive(Debug)]
pub struct WafEngine {
    real_ip: RealIpResolver,
    ip_bans: IpBanTable,
    global_acl: AccessControlList,
    asn_acl: AsnAcl,
    flood_detector: Arc<VolumetricFloodDetector>,
    rate_limit_zones: Arc<RateLimitZoneRegistry>,
    conn_limit_zones: Arc<ConnLimitZoneRegistry>,
    replay_cache: Arc<NonceReplayCache>,
    global_policy: Arc<ScopedWafPolicy>,
    servers: Vec<CompiledServerWaf>,
    custom_rules: Vec<CustomRuleSpec>,
    stats: Arc<WafStatsCounters>,
}

impl WafEngine {
    /// Compiles a [`WafEngine`] from `config` with an empty [`RuntimeOverlay`].
    pub fn from_config(config: &NginoraConfig) -> Result<Self, WafError> {
        Self::compile(config, &RuntimeOverlay::default(), None)
    }

    /// Compiles a [`WafEngine`] merging `config` and `overlay`, preserving unchanged rate-limit,
    /// connection-limit, CMS flood, and PoW replay tables from `prev` across Tier-1 soft reloads.
    pub fn compile(
        config: &NginoraConfig,
        overlay: &RuntimeOverlay,
        prev: Option<&Self>,
    ) -> Result<Self, WafError> {
        Self::compile_with_extensions(
            config,
            overlay,
            prev.map_or(&[], |p| p.custom_rules.as_slice()),
            prev.map(|p| p.asn_acl.clone()).unwrap_or_default(),
            prev.and_then(|p| p.flood_detector.config()),
            prev,
        )
    }

    /// Compiles a [`WafEngine`] with optional custom CRS rules, ASN/Geo table, and CMS flood config.
    pub fn compile_with_extensions(
        config: &NginoraConfig,
        overlay: &RuntimeOverlay,
        custom_rules: &[CustomRuleSpec],
        asn_acl: AsnAcl,
        flood_cfg: Option<FloodDetectorConfig>,
        prev: Option<&Self>,
    ) -> Result<Self, WafError> {
        let http = &config.http;

        let real_ip = RealIpResolver::compile(
            &http.set_real_ip_from,
            http.real_ip_header.as_deref(),
            http.real_ip_recursive,
        )?;
        let ip_bans = IpBanTable::compile(overlay.ip_bans.values());
        let global_acl = AccessControlList::compile(&http.access_rules)?;

        let flood_detector = match (prev, flood_cfg) {
            (Some(p), cfg) if p.flood_detector.config() == cfg => Arc::clone(&p.flood_detector),
            (_, Some(cfg)) => Arc::new(VolumetricFloodDetector::new(cfg)),
            (_, None) => Arc::new(VolumetricFloodDetector::disabled()),
        };

        let rate_limit_zones = Arc::new(RateLimitZoneRegistry::compile(
            &http.limit_req_zones,
            http.limit_req_status,
            http.rate_limit_backend.clone(),
            prev.map(|p| p.rate_limit_zones.as_ref()),
        ));

        let conn_limit_zones = Arc::new(ConnLimitZoneRegistry::compile(
            &http.limit_conn_zones,
            http.limit_conn_status,
            prev.map(|p| p.conn_limit_zones.as_ref()),
        ));

        let replay_cache = prev
            .map(|p| Arc::clone(&p.replay_cache))
            .unwrap_or_else(|| Arc::new(NonceReplayCache::new()));

        let mut base_http_waf = http.waf.clone().unwrap_or_default();
        if let Some(&mode_ov) = overlay.waf_mode_overrides.get("http") {
            base_http_waf.mode = mode_ov;
        }

        // Global http policy uses empty scoped ACL because `global_acl` already runs in Stage 1.
        let global_policy = Arc::new(ScopedWafPolicy::compile(
            base_http_waf.clone(),
            &[],
            Vec::new(),
            Vec::new(),
            custom_rules,
            Some(Arc::clone(&replay_cache)),
        )?);

        let mut all_rule_ids: Vec<u32> = global_policy
            .crs
            .rule_catalog()
            .iter()
            .map(|&(id, _, _)| id)
            .collect();

        let mut servers = Vec::with_capacity(http.servers.len());
        for (srv_idx, srv) in http.servers.iter().enumerate() {
            let compiled_srv = compile_server_waf(
                srv_idx,
                srv,
                &base_http_waf,
                overlay,
                custom_rules,
                &replay_cache,
                &mut all_rule_ids,
            )?;
            servers.push(compiled_srv);
        }

        let stats = Arc::new(WafStatsCounters::new(all_rule_ids));

        Ok(Self {
            real_ip,
            ip_bans,
            global_acl,
            asn_acl,
            flood_detector,
            rate_limit_zones,
            conn_limit_zones,
            replay_cache,
            global_policy,
            servers,
            custom_rules: custom_rules.to_vec(),
            stats,
        })
    }

    /// Accesses the compiled [`RealIpResolver`].
    #[must_use]
    pub const fn real_ip(&self) -> &RealIpResolver {
        &self.real_ip
    }

    /// Accesses the compiled dynamic [`IpBanTable`].
    #[must_use]
    pub const fn ip_bans(&self) -> &IpBanTable {
        &self.ip_bans
    }

    /// Accesses the compiled [`AsnAcl`].
    #[must_use]
    pub const fn asn_acl(&self) -> &AsnAcl {
        &self.asn_acl
    }

    /// Accesses the shared [`RateLimitZoneRegistry`].
    #[must_use]
    pub fn rate_limit_zones(&self) -> &RateLimitZoneRegistry {
        &self.rate_limit_zones
    }

    /// Accesses the shared [`ConnLimitZoneRegistry`].
    #[must_use]
    pub fn conn_limit_zones(&self) -> &ConnLimitZoneRegistry {
        &self.conn_limit_zones
    }

    /// Returns the `http`-level global [`ScopedWafPolicy`].
    #[must_use]
    pub fn global_policy(&self) -> &Arc<ScopedWafPolicy> {
        &self.global_policy
    }

    /// Looks up the precompiled [`ScopedWafPolicy`] for `(server_idx, location_idx)`, falling back
    /// cleanly to the server policy or global policy.
    #[must_use]
    pub fn policy_for(
        &self,
        server_idx: usize,
        location_idx: Option<usize>,
    ) -> &Arc<ScopedWafPolicy> {
        let Some(srv) = self.servers.get(server_idx) else {
            return &self.global_policy;
        };
        if let Some(loc_i) = location_idx {
            if let Some(loc_pol) = srv.location_policies.get(loc_i) {
                return loc_pol;
            }
        }
        &srv.server_policy
    }

    /// Executes Stage 1 (`ProxyHttp::early_request_filter` global fast path, `< 20 µs`, zero alloc).
    #[must_use]
    pub fn evaluate_stage1(&self, input: &Stage1Input<'_>) -> Stage1Outcome {
        let client_ip = self.real_ip.resolve(
            input.peer_ip,
            input.is_unix_peer,
            input.proxy_protocol_ip,
            input.real_ip_header_value,
        );

        // 1. Dynamic Admin API & static global IP/CIDR bans
        if let BanDecision::Banned { cidr, reason } = self.ip_bans.check(client_ip) {
            self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
            return Stage1Outcome {
                client_ip,
                asn_meta: None,
                flood_guard: None,
                early_reject: Some(Stage1Reject::IpBanned {
                    status: 403,
                    cidr: cidr.to_string(),
                    reason,
                }),
            };
        }

        // 2. Global `http`-level `allow`/`deny`
        if self.global_acl.check(client_ip) == AccessDecision::Deny {
            self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
            return Stage1Outcome {
                client_ip,
                asn_meta: None,
                flood_guard: None,
                early_reject: Some(Stage1Reject::GlobalAclDenied { status: 403 }),
            };
        }

        // 3. Global ASN & Country ACL
        let asn_meta = match self.asn_acl.check(client_ip) {
            AsnDecision::Allow(meta) => meta,
            AsnDecision::DenyAsn(asn) => {
                self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
                return Stage1Outcome {
                    client_ip,
                    asn_meta: None,
                    flood_guard: None,
                    early_reject: Some(Stage1Reject::AsnOrGeoDenied { status: 403, asn }),
                };
            }
            AsnDecision::DenyCountry(_) => {
                self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
                return Stage1Outcome {
                    client_ip,
                    asn_meta: None,
                    flood_guard: None,
                    early_reject: Some(Stage1Reject::AsnOrGeoDenied {
                        status: 403,
                        asn: 0,
                    }),
                };
            }
        };

        // 4. `pingora-limits` Count-Min Sketch volumetric flood tripwire
        match self.flood_detector.check_ip(client_ip) {
            FloodDecision::Allow { guard, .. } => Stage1Outcome {
                client_ip,
                asn_meta,
                flood_guard: Some(guard),
                early_reject: None,
            },
            FloodDecision::FloodDetected {
                drop_immediately, ..
            } => {
                self.stats
                    .rate_limited_total
                    .fetch_add(1, Ordering::Relaxed);
                Stage1Outcome {
                    client_ip,
                    asn_meta,
                    flood_guard: None,
                    early_reject: Some(Stage1Reject::VolumetricFlood {
                        status: 429,
                        drop_immediately,
                    }),
                }
            }
        }
    }

    /// Evaluates the MIME/method gate instructing Pingora whether to enable native pre-upstream
    /// early body buffering (`early_request_body_buffer_limit`).
    #[must_use]
    pub fn check_body_gate(
        &self,
        policy: &ScopedWafPolicy,
        method: &str,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
        content_length: Option<u64>,
    ) -> BodyGateDecision {
        inspect_body_gate(
            &policy.config,
            method,
            content_type,
            content_encoding,
            content_length,
        )
    }

    /// Handles `POST /.nginora/challenge/verify` Proof-of-Work verification callbacks in
    /// `request_filter` Sub-phase 2a before routing.
    #[must_use]
    pub fn verify_challenge_callback(
        &self,
        policy: &ScopedWafPolicy,
        client_ip: IpAddr,
        user_agent: Option<&str>,
        form_body: &[u8],
        is_https: bool,
    ) -> VerifyChallengeOutcome {
        let Some(parsed) = parse_verify_form_body(form_body) else {
            return VerifyChallengeOutcome::InvalidOrExpiredToken;
        };
        policy
            .challenge_engine
            .verify_submission(&parsed, client_ip, user_agent, is_https)
    }

    /// Executes Stage 2 (`ProxyHttp::request_filter` Sub-phases 2b/2c, `< 200 µs` P99).
    #[must_use]
    pub fn evaluate_stage2(
        &self,
        policy: &ScopedWafPolicy,
        input: &Stage2Input<'_>,
    ) -> Stage2Outcome {
        self.stats.inspected_total.fetch_add(1, Ordering::Relaxed);
        let client_ip = canonical_ip(input.client_ip);

        // 1. Scoped `server` / `location` `allow`/`deny`
        if policy.acl.check(client_ip) == AccessDecision::Deny {
            self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
            return Stage2Outcome {
                action: WafAction::Block,
                http_status: 403,
                pacing_sleep: Duration::ZERO,
                retry_after: None,
                challenge_page: None,
                crs: CrsEvaluation::default(),
                conn_guards: Vec::new(),
            };
        }

        // Stack-format canonical IP once if needed by `limit_conn` or `limit_req`.
        let ip_key_owned = if !policy.limit_conns.is_empty() || !policy.limit_reqs.is_empty() {
            Some(client_ip.to_string())
        } else {
            None
        };
        let default_ip_key = ip_key_owned.as_deref().unwrap_or("");

        // 2. Scoped `limit_conn` enforcement (RAII `ConnGuard`s stored in `Stage2Outcome`)
        let conn_guards = match self
            .conn_limit_zones
            .try_acquire_all(&policy.limit_conns, |key_expr| {
                resolve_zone_key(key_expr, default_ip_key, input.custom_zone_keys)
            }) {
            Ok(guards) => guards,
            Err(status) => {
                self.stats
                    .conn_limited_total
                    .fetch_add(1, Ordering::Relaxed);
                return Stage2Outcome {
                    action: WafAction::RateLimit,
                    http_status: status,
                    pacing_sleep: Duration::ZERO,
                    retry_after: None,
                    challenge_page: None,
                    crs: CrsEvaluation::default(),
                    conn_guards: Vec::new(),
                };
            }
        };

        // 3. Scoped fixed-capacity sharded set-associative GCRA `limit_req`
        let mut pacing_sleep = Duration::ZERO;
        if !policy.limit_reqs.is_empty() {
            match self
                .rate_limit_zones
                .check_local_all(&policy.limit_reqs, |key_expr| {
                    resolve_zone_key(key_expr, default_ip_key, input.custom_zone_keys)
                }) {
                GcraDecision::Allow { sleep, .. } => {
                    pacing_sleep = sleep;
                }
                GcraDecision::DryRunWouldReject { .. } => {}
                GcraDecision::Rejected {
                    retry_after,
                    status,
                } => {
                    self.stats
                        .rate_limited_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Stage2Outcome {
                        action: WafAction::RateLimit,
                        http_status: status,
                        pacing_sleep: Duration::ZERO,
                        retry_after: Some(retry_after),
                        challenge_page: None,
                        crs: CrsEvaluation::default(),
                        conn_guards: Vec::new(),
                    };
                }
            }
        }

        // 4. Short-circuit CRS if WAF mode is `off` for this scope
        if policy.config.mode == WafMode::Off {
            return Stage2Outcome {
                action: WafAction::Allow,
                http_status: 200,
                pacing_sleep,
                retry_after: None,
                challenge_page: None,
                crs: CrsEvaluation::default(),
                conn_guards,
            };
        }

        // 5. OWASP CRS linear-time inspection (`AhoCorasick` pre-filter + `regex::Regex`)
        let crs_eval = policy
            .crs
            .evaluate(&input.request, policy.config.anomaly_threshold);
        if crs_eval.body_truncated {
            self.stats
                .body_truncated_total
                .fetch_add(1, Ordering::Relaxed);
        }
        for matched in &crs_eval.matches {
            self.stats.record_rule_hit(matched.rule_id);
        }

        // 6. Enforce configured `WafMode` (`detect_only` | `block` | `challenge`)
        match policy.config.mode {
            WafMode::Off => Stage2Outcome {
                action: WafAction::Allow,
                http_status: 200,
                pacing_sleep,
                retry_after: None,
                challenge_page: None,
                crs: crs_eval,
                conn_guards,
            },
            WafMode::DetectOnly => {
                let action = if crs_eval.threshold_exceeded {
                    self.stats.detect_only_total.fetch_add(1, Ordering::Relaxed);
                    WafAction::DetectOnly
                } else {
                    WafAction::Allow
                };
                Stage2Outcome {
                    action,
                    http_status: 200,
                    pacing_sleep,
                    retry_after: None,
                    challenge_page: None,
                    crs: crs_eval,
                    conn_guards,
                }
            }
            WafMode::Block => {
                if crs_eval.threshold_exceeded {
                    self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
                    return Stage2Outcome {
                        action: WafAction::Block,
                        http_status: 403,
                        pacing_sleep: Duration::ZERO,
                        retry_after: None,
                        challenge_page: None,
                        crs: crs_eval,
                        conn_guards: Vec::new(),
                    };
                }
                Stage2Outcome {
                    action: WafAction::Allow,
                    http_status: 200,
                    pacing_sleep,
                    retry_after: None,
                    challenge_page: None,
                    crs: crs_eval,
                    conn_guards,
                }
            }
            WafMode::Challenge => {
                let has_clearance = policy.challenge_engine.has_valid_clearance_cookie(
                    input.request.cookies,
                    client_ip,
                    input.request.user_agent,
                );

                // Even with a valid clearance cookie, hard OWASP CRS attacks are blocked (`403`)!
                if crs_eval.threshold_exceeded && has_clearance {
                    self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
                    return Stage2Outcome {
                        action: WafAction::Block,
                        http_status: 403,
                        pacing_sleep: Duration::ZERO,
                        retry_after: None,
                        challenge_page: None,
                        crs: crs_eval,
                        conn_guards: Vec::new(),
                    };
                }

                let should_challenge = !has_clearance
                    && (policy.always_challenge_browsers || crs_eval.threshold_exceeded);

                if should_challenge {
                    let is_browser_nav = input.request.method.eq_ignore_ascii_case("GET")
                        || input.request.method.eq_ignore_ascii_case("HEAD");

                    if is_browser_nav {
                        let return_to = match input.request.query {
                            Some(q) if !q.is_empty() => format!("{}?{q}", input.request.uri),
                            _ => input.request.uri.to_owned(),
                        };
                        let page = policy
                            .challenge_engine
                            .generate_challenge(client_ip, &return_to);
                        let status = page.status;
                        self.stats.challenged_total.fetch_add(1, Ordering::Relaxed);
                        return Stage2Outcome {
                            action: WafAction::Challenge,
                            http_status: status,
                            pacing_sleep: Duration::ZERO,
                            retry_after: None,
                            challenge_page: Some(page),
                            crs: crs_eval,
                            conn_guards: Vec::new(),
                        };
                    }

                    // Non-browser `POST`/`PUT` API request failing CRS or missing mandatory shield:
                    // reject cleanly with `403` instead of breaking API clients with HTML redirects.
                    self.stats.blocked_total.fetch_add(1, Ordering::Relaxed);
                    return Stage2Outcome {
                        action: WafAction::Block,
                        http_status: 403,
                        pacing_sleep: Duration::ZERO,
                        retry_after: None,
                        challenge_page: None,
                        crs: crs_eval,
                        conn_guards: Vec::new(),
                    };
                }

                Stage2Outcome {
                    action: WafAction::Allow,
                    http_status: 200,
                    pacing_sleep,
                    retry_after: None,
                    challenge_page: None,
                    crs: crs_eval,
                    conn_guards,
                }
            }
        }
    }

    /// Exports active dynamic IP bans for `GET /v1/waf/bans`.
    #[must_use]
    pub fn active_bans(&self, now_unix: u64) -> Vec<ActiveBanInfo> {
        self.ip_bans.active_bans(now_unix)
    }

    /// Exports a point-in-time [`WafStatusReport`] for `GET /v1/waf/status`.
    #[must_use]
    pub fn status_report(&self, now_unix: u64) -> WafStatusReport {
        let mut rule_hits = BTreeMap::new();
        for (&id, counter) in &self.stats.rule_hits_by_id {
            let v = counter.load(Ordering::Relaxed);
            if v > 0 {
                rule_hits.insert(id, v);
            }
        }

        WafStatusReport {
            global_mode: self.global_policy.mode(),
            active_ban_count: self.ip_bans.active_bans(now_unix).len(),
            inspected_total: self.stats.inspected_total.load(Ordering::Relaxed),
            blocked_total: self.stats.blocked_total.load(Ordering::Relaxed),
            challenged_total: self.stats.challenged_total.load(Ordering::Relaxed),
            rate_limited_total: self.stats.rate_limited_total.load(Ordering::Relaxed),
            conn_limited_total: self.stats.conn_limited_total.load(Ordering::Relaxed),
            detect_only_total: self.stats.detect_only_total.load(Ordering::Relaxed),
            body_truncated_total: self.stats.body_truncated_total.load(Ordering::Relaxed),
            rule_hits,
        }
    }
}

fn resolve_zone_key<'a>(
    key_expr: &str,
    default_ip: &'a str,
    custom_keys: &'a [(&'a str, &'a str)],
) -> &'a str {
    for &(expr, val) in custom_keys {
        if expr == key_expr {
            return val;
        }
    }
    if key_expr == "$binary_remote_addr" || key_expr == "$remote_addr" {
        return default_ip;
    }
    default_ip
}

/// Resolves child [`WafConfig`] overrides over a parent [`WafConfig`], preserving parent
/// `js_challenge` settings when the child omits `js_challenge {}` and merging `exclude_rules`.
#[must_use]
pub fn merge_inherited_waf_config(
    parent: &WafConfig,
    child: Option<&WafConfig>,
    mode_override: Option<WafMode>,
) -> WafConfig {
    let mut merged = match child {
        None => parent.clone(),
        Some(c) => {
            let mut combined_excludes = parent.exclude_rules.clone();
            for &id in &c.exclude_rules {
                if !combined_excludes.contains(&id) {
                    combined_excludes.push(id);
                }
            }
            let js_challenge: Option<JsChallengeConfig> = c
                .js_challenge
                .clone()
                .or_else(|| parent.js_challenge.clone());

            WafConfig {
                mode: c.mode,
                ruleset: c.ruleset.clone(),
                anomaly_threshold: c.anomaly_threshold,
                inspect_body_limit: c.inspect_body_limit,
                on_body_limit: c.on_body_limit,
                allow_compressed_request_body: c.allow_compressed_request_body,
                exclude_rules: combined_excludes,
                js_challenge,
            }
        }
    };

    if let Some(ov) = mode_override {
        merged.mode = ov;
    }
    merged
}

fn compile_server_waf(
    srv_idx: usize,
    srv: &ServerConfig,
    http_waf: &WafConfig,
    overlay: &RuntimeOverlay,
    custom_rules: &[CustomRuleSpec],
    replay_cache: &Arc<NonceReplayCache>,
    all_rule_ids: &mut Vec<u32>,
) -> Result<CompiledServerWaf, WafError> {
    let srv_mode_ov = overlay
        .waf_mode_overrides
        .get(&format!("server:{srv_idx}"))
        .copied()
        .or_else(|| {
            srv.server_names.first().and_then(|name| {
                overlay
                    .waf_mode_overrides
                    .get(&format!("server:{name}"))
                    .copied()
            })
        });

    let srv_waf_cfg = merge_inherited_waf_config(http_waf, srv.waf.as_ref(), srv_mode_ov);
    let server_policy = Arc::new(ScopedWafPolicy::compile(
        srv_waf_cfg.clone(),
        &srv.access_rules,
        srv.limit_reqs.clone(),
        srv.limit_conns.clone(),
        custom_rules,
        Some(Arc::clone(replay_cache)),
    )?);

    for &(id, _, _) in server_policy.crs.rule_catalog() {
        if !all_rule_ids.contains(&id) {
            all_rule_ids.push(id);
        }
    }

    let mut location_policies = Vec::with_capacity(srv.locations.len());
    for loc in &srv.locations {
        let loc_pol = compile_location_waf(
            loc,
            &srv_waf_cfg,
            srv,
            overlay,
            custom_rules,
            replay_cache,
            all_rule_ids,
        )?;
        location_policies.push(loc_pol);
    }

    Ok(CompiledServerWaf {
        server_policy,
        location_policies,
    })
}

fn compile_location_waf(
    loc: &LocationConfig,
    srv_waf_cfg: &WafConfig,
    srv: &ServerConfig,
    overlay: &RuntimeOverlay,
    custom_rules: &[CustomRuleSpec],
    replay_cache: &Arc<NonceReplayCache>,
    all_rule_ids: &mut Vec<u32>,
) -> Result<Arc<ScopedWafPolicy>, WafError> {
    let loc_mode_ov = overlay
        .waf_mode_overrides
        .get(&format!("location:{}", loc.pattern))
        .copied();
    let loc_waf_cfg = merge_inherited_waf_config(srv_waf_cfg, loc.waf.as_ref(), loc_mode_ov);

    let effective_acl = if loc.access_rules.is_empty() {
        &srv.access_rules
    } else {
        &loc.access_rules
    };
    let effective_limit_reqs = if loc.limit_reqs.is_empty() {
        srv.limit_reqs.clone()
    } else {
        loc.limit_reqs.clone()
    };
    let effective_limit_conns = if loc.limit_conns.is_empty() {
        srv.limit_conns.clone()
    } else {
        loc.limit_conns.clone()
    };

    let policy = Arc::new(ScopedWafPolicy::compile(
        loc_waf_cfg,
        effective_acl,
        effective_limit_reqs,
        effective_limit_conns,
        custom_rules,
        Some(Arc::clone(replay_cache)),
    )?);

    for &(id, _, _) in policy.crs.rule_catalog() {
        if !all_rule_ids.contains(&id) {
            all_rule_ids.push(id);
        }
    }

    Ok(policy)
}
