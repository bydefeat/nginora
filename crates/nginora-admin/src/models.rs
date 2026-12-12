//! OpenAPI 3.1.0 request and response models for `/v1/*` (`docs/api/openapi-admin-v1.yaml`).

use nginora_config::{
    ConfigDiff, ReloadTier, RuntimeOverlay, SecretString, ServerOverrideState, WafMode,
};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEntry, AuditVerification};
use crate::error::DiagnosticItem;

// ============================================================================
// System Endpoints
// ============================================================================

/// Response for `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status (`"ok"` or `"degraded"`).
    pub status: String,
    /// Current active monotonic snapshot epoch.
    pub epoch: u64,
    /// Process uptime in seconds.
    pub uptime_secs: u64,
}

/// Response for `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    /// OS process ID.
    pub pid: u32,
    /// Nginora version string.
    pub version: String,
    /// Linked Pingora version string.
    pub pingora_version: String,
    /// Active TLS backend (`"openssl"`, `"boringssl"`, `"rustls"`).
    pub tls_backend: String,
    /// Current active snapshot epoch.
    pub epoch: u64,
    /// Currently active downstream connections.
    pub active_connections: u64,
    /// Configured listener addresses.
    pub listeners: Vec<String>,
    /// Number of loaded TLS certificates in `CertStore`.
    pub loaded_certs: usize,
    /// Number of active dynamic IP/CIDR bans in `RuntimeOverlay`.
    pub overlay_bans: usize,
    /// Number of active upstream server overrides/dynamic additions in `RuntimeOverlay`.
    pub overlay_upstream_overrides: usize,
}

// ============================================================================
// Config Endpoints
// ============================================================================

/// Query parameters for `GET /v1/config`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GetConfigQuery {
    /// Output format (`"json"` or `"conf"`, default `"json"`).
    pub format: Option<String>,
    /// Configuration view (`"effective"`, `"base"`, or `"overlay"`, default `"effective"`).
    pub view: Option<String>,
}

/// Response for `POST /v1/config/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResponse {
    /// `true` iff zero error-level diagnostics occurred.
    pub valid: bool,
    /// Fatal configuration errors.
    pub errors: Vec<DiagnosticItem>,
    /// Non-fatal warnings and compatibility hints.
    pub warnings: Vec<DiagnosticItem>,
    /// Classified reload tier relative to the active snapshot (`tier1_soft` or `tier2_upgrade`).
    pub reload_tier: ReloadTier,
}

/// Response for `POST /v1/config/diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffResponse {
    /// Current active epoch compared against.
    pub current_epoch: u64,
    /// Semantic diff between active base config and candidate config.
    pub diff: ConfigDiff,
}

/// Query parameters for `POST /v1/config/reload`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReloadConfigQuery {
    /// When `true`, clears ephemeral `RuntimeOverlay` back to pure disk/pushed config.
    #[serde(default)]
    pub reset_overlay: bool,
}

/// Response for `POST /v1/config/reload`, `POST /v1/config/rollback`, and `POST /v1/waf/rules/reload`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReloadResponse {
    /// Newly committed snapshot epoch.
    pub epoch: u64,
    /// Reload tier executed (`tier1_soft` or `tier2_upgrade`).
    pub tier: ReloadTier,
    /// Total validation + compilation + atomic swap duration in milliseconds.
    pub duration_ms: f64,
}

/// Optional request body for `POST /v1/config/rollback`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollbackRequest {
    /// Explicit target epoch in the rollback ring buffer; omit for immediate previous epoch.
    pub target_epoch: Option<u64>,
}

/// Generic acknowledgement returned by mutating overlay endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationAck {
    /// Newly committed monotonic snapshot epoch.
    pub epoch: u64,
    /// Human-readable confirmation message.
    pub message: String,
}

// ============================================================================
// Upstream Endpoints
// ============================================================================

/// Runtime state of a single upstream server matching `UpstreamServerState`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamServerState {
    /// Backend endpoint (`host:port`, `ip:port`, or `unix:/path`).
    pub addr: String,
    /// Effective load-balancing weight.
    pub weight: u32,
    /// Operational state (`"active"`, `"drain"`, `"down"`).
    pub state: ServerOverrideState,
    /// Health probe state (`"healthy"`, `"unhealthy"`, `"unknown"`).
    pub health: String,
    /// Current active connections to this peer.
    pub active_connections: u64,
    /// Whether this peer is a backup server.
    pub backup: bool,
    /// Last active health check probe latency in milliseconds, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check_latency_ms: Option<f64>,
    /// Last active/passive health check error message, if any.
    pub last_error: Option<String>,
}

/// Upstream cluster summary matching `UpstreamSummary`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamSummary {
    /// Upstream cluster name.
    pub name: String,
    /// Configured load-balancing algorithm name.
    pub algorithm: String,
    /// Effective servers (base + dynamic overlay + state overrides).
    pub servers: Vec<UpstreamServerState>,
}

/// Response for `GET /v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamListResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// All configured upstream clusters.
    pub upstreams: Vec<UpstreamSummary>,
}

/// Detailed upstream status matching `UpstreamDetail` (`GET /v1/upstreams/{name}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamDetail {
    /// Upstream cluster name.
    pub name: String,
    /// Load-balancing algorithm name.
    pub algorithm: String,
    /// Effective servers and live health status.
    pub servers: Vec<UpstreamServerState>,
    /// Remaining DNS TTL in seconds if DNS discovery is active.
    pub dns_ttl_remaining_secs: Option<u64>,
    /// Whether active background health checks are enabled.
    pub active_health_check_enabled: bool,
}

/// Request body for `POST /v1/upstreams/{name}/servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddUpstreamServerRequest {
    /// Backend endpoint (`10.0.1.9:8080`, `[::1]:8080`, or `unix:/run/app.sock`).
    pub addr: String,
    /// Load-balancing weight (minimum 1, default 1).
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Whether the server is a backup peer (default `false`).
    #[serde(default)]
    pub backup: bool,
}

const fn default_weight() -> u32 {
    1
}

/// Request body for `PATCH /v1/upstreams/{name}/servers` and `PATCH /v1/upstreams/{name}/servers/{addr}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchUpstreamServerRequest {
    /// Optional replacement weight (minimum 1).
    pub weight: Option<u32>,
    /// Optional operational state (`active`, `drain`, `down`).
    pub state: Option<ServerOverrideState>,
}

/// Query selector `?addr=...` for upstream server PATCH/DELETE endpoints.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerAddrQuery {
    /// Server endpoint address.
    pub addr: String,
}

// ============================================================================
// WAF & Rate Limit Endpoints
// ============================================================================

/// Response for `GET /v1/waf/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafStatusResponse {
    /// Default HTTP-level WAF mode (`off`, `detect_only`, `block`, `challenge`).
    pub default_mode: WafMode,
    /// Active WAF ruleset identifier.
    pub ruleset: String,
    /// Count of active unexpired dynamic IP/CIDR bans.
    pub active_bans: usize,
    /// Cumulative WAF blocked requests counter.
    pub blocked_total: u64,
    /// Cumulative WAF challenged requests counter.
    pub challenged_total: u64,
}

/// Single dynamic IP/CIDR ban entry matching `WafBanEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafBanEntry {
    /// Canonical CIDR string (e.g., `"203.0.113.42/32"`).
    pub cidr: String,
    /// Operator-provided ban reason.
    pub reason: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// Remaining TTL in seconds (`null` for permanent ban).
    pub ttl_remaining_secs: Option<u64>,
}

/// Response for `GET /v1/waf/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafBansListResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// Active unexpired ban entries.
    pub bans: Vec<WafBanEntry>,
}

/// Request body for `POST /v1/waf/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWafBanRequest {
    /// IPv4/IPv6 IP or CIDR string (bare IPs normalized to `/32` or `/128`).
    pub cidr: String,
    /// Optional TTL in seconds (`None` = indefinite until removed; minimum `1` when provided).
    pub ttl_seconds: Option<u64>,
    /// Operator-supplied ban reason (defaults to `"manual-admin-ban"`).
    #[serde(default = "default_ban_reason")]
    pub reason: String,
}

fn default_ban_reason() -> String {
    "manual-admin-ban".to_owned()
}

/// Query selector `?cidr=...` for `DELETE /v1/waf/bans`.
#[derive(Debug, Clone, Deserialize)]
pub struct CidrQuery {
    /// IP or CIDR block to unban.
    pub cidr: String,
}

/// Request body for `PATCH /v1/waf/mode` (emergency runtime WAF mode override).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchWafModeRequest {
    /// Scope key (`"http"`, `"server:<name>"`, etc.).
    pub scope: String,
    /// Target WAF mode (`off`, `detect_only`, `block`, `challenge`).
    pub mode: WafMode,
}

/// Configured rate-limit zone summary exposed on `GET /v1/waf/ratelimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitZoneSummary {
    /// Zone name.
    pub name: String,
    /// Key expression (e.g., `"$binary_remote_addr"`).
    pub key: String,
    /// Fixed memory cap in bytes.
    pub memory_bytes: u64,
    /// Permitted requests per period.
    pub requests: u64,
    /// Period duration in milliseconds.
    pub period_ms: u64,
}

/// Response for `GET /v1/waf/ratelimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafRateLimitsResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// Configured `limit_req_zone` definitions.
    pub limit_req_zones: Vec<RateLimitZoneSummary>,
}

// ============================================================================
// Certificate / ACME Endpoints
// ============================================================================

/// Loaded TLS certificate metadata matching `CertSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummary {
    /// Covered DNS SANs / CNs.
    pub domains: Vec<String>,
    /// Issuing CA label.
    pub issuer: String,
    /// Certificate expiration timestamp (RFC 3339).
    pub not_after: String,
    /// Certificate origin (`"file"`, `"acme"`, or `"api"`).
    pub source: String,
    /// Whole days remaining until expiration (negative if expired).
    pub days_remaining: i64,
}

/// Response for `GET /v1/certs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertListResponse {
    /// All loaded certificates in `CertStore`.
    pub certs: Vec<CertSummary>,
}

/// Request body for `POST /v1/certs/upload`.
///
/// `privkey_pem` is wrapped in [`SecretString`] so it is automatically redacted in `Debug`/`Display`/`Serialize`
/// and zeroized on drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertUploadRequest {
    /// PEM-encoded certificate chain (`-----BEGIN CERTIFICATE-----`).
    pub fullchain_pem: String,
    /// PEM-encoded private key (`writeOnly`, wrapped in [`SecretString`]).
    pub privkey_pem: SecretString,
    /// Optional explicit domain list when uploading into a mock/lightweight cert store.
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Response for `POST /v1/certs/{domain}/renew`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeRenewResponse {
    /// Domain whose renewal was triggered.
    pub domain: String,
    /// Renewal status (`"queued"` or `"completed"`).
    pub status: String,
}

// ============================================================================
// Cache & Route Explain Endpoints
// ============================================================================

/// Request body for `POST /v1/cache/purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeRequest {
    /// Target `cache_zone` name.
    pub zone: String,
    /// Exact cache key to purge.
    pub key: Option<String>,
    /// Cache key prefix to purge.
    pub prefix: Option<String>,
}

/// Response for `POST /v1/cache/purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePurgeResponse {
    /// Purged cache zone name.
    pub zone: String,
    /// Number of cache entries evicted.
    pub purged_entries: u64,
}

/// Request body for `POST /v1/routes/explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplainRequest {
    /// Request `Host` / `:authority` header value.
    pub host: String,
    /// Request URI path (e.g., `"/v1/orders"`).
    pub path: String,
    /// HTTP method (default `"GET"`).
    #[serde(default = "default_method")]
    pub method: String,
    /// URI scheme (`"http"` or `"https"`, default `"https"`).
    #[serde(default = "default_scheme")]
    pub scheme: String,
    /// Target listening port (default `443`).
    #[serde(default = "default_port")]
    pub port: u16,
}

fn default_method() -> String {
    "GET".to_owned()
}

fn default_scheme() -> String {
    "https".to_owned()
}

const fn default_port() -> u16 {
    443
}

/// Response for `POST /v1/routes/explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplainResponse {
    /// Active snapshot epoch evaluated.
    pub epoch: u64,
    /// Matched listener socket string.
    pub listener: String,
    /// Matched virtual host `server_name`.
    pub matched_server: String,
    /// `server_name` precedence tier (`exact`, `leading_wildcard`, `trailing_wildcard`, `regex`, `default_server`).
    pub server_match_tier: String,
    /// Matched `location` pattern, if any.
    pub matched_location: Option<String>,
    /// `location` precedence tier (`exact`, `preferential_prefix`, `matchit`, `regex`, `prefix`, or `null`).
    pub location_match_tier: Option<String>,
    /// Ordered rewrite steps applied during simulation.
    #[serde(default)]
    pub rewrites_applied: Vec<String>,
    /// Target upstream or proxy_pass host, if any.
    pub target_upstream: Option<String>,
    /// Computed upstream URI after `proxy_pass` rewriting, if any.
    pub upstream_uri: Option<String>,
}

// ============================================================================
// Overlay & Audit Endpoints
// ============================================================================

/// Response for `GET /v1/overlay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayResponse {
    /// Active snapshot epoch.
    pub epoch: u64,
    /// Active runtime overlay mutations.
    pub overlay: RuntimeOverlay,
}

/// Query parameters for `GET /v1/audit`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQuery {
    /// Maximum number of recent entries to return (default `100`, capped at `512`).
    pub limit: Option<usize>,
}

/// Response for `GET /v1/audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditListResponse {
    /// Cryptographic hash-chain verification status.
    pub verification: AuditVerification,
    /// Recent tamper-evident audit log entries.
    pub entries: Vec<AuditEntry>,
}
