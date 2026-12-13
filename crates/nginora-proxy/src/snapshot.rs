//! Immutable compiled `RuntimeSnapshot`, deterministic `RuntimeOverlay` merger, and non-blocking
//! `SnapshotCompiler` (offloaded to `tokio::task::spawn_blocking`) reconciling warm upstream pools,
//! cache zones, FastCGI pools, WAF rate-limit tables, and SNI `CertStore` across Tier-1 `ArcSwap` reloads.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use http::HeaderName;
use ipnet::IpNet;
use nginora_config::{
    AccessLogConfig, AuthRequestConfig, DisableSymlinks, DurationSpec, ErrorPageDirective,
    HeaderDirective, LocationConfig, MirrorConfig, NginoraConfig, ProxySslConfig, RuntimeOverlay,
    ServerConfig, StaticFileConfig,
};
use nginora_fastcgi::{CompiledFastCgiConfig, FastCgiClient, FastCgiError, FastCgiPool};
use nginora_router::{
    CompiledProxyPass, HttpRouter, LocationId, ProxyPassRewriter, RouteExplanation, RouterError,
    ServerId, TemplateString,
};
use nginora_telemetry::RouteMetricsHandle;
use nginora_waf::{WafEngine, WafError};
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;

use crate::cache::{CacheManager, CacheZoneRuntime};
use crate::response::{
    CompiledExpires, CompiledHeaderTemplate, CompiledResponsePolicy, StaticFileCache,
    resolve_inherited_headers,
};
use crate::tls::{
    CertSource, CertStore, CompiledCert, CompiledDownstreamSslPolicy, TlsCertError,
    read_private_key_zeroizing,
};
use crate::upstream::{AsyncDnsResolver, UpstreamPool, UpstreamRuntimeRegistry};

/// Dense upstream pool identifier indexing into `RuntimeSnapshot::upstreams` via `.get()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UpstreamId(pub u32);

/// Errors emitted when compiling a [`RuntimeSnapshot`] on the Control Plane.
#[derive(Debug, Error)]
pub enum SnapshotCompileError {
    /// Router compilation error (invalid regex, duplicate `default_server`, invalid `proxy_pass`).
    #[error("router compilation failed: {0}")]
    Router(#[from] RouterError),
    /// WAF compilation error (invalid CIDR, CRS rule, or JS challenge secret).
    #[error("WAF compilation failed: {0}")]
    Waf(#[from] WafError),
    /// FastCGI location compilation error.
    #[error("FastCGI compilation failed: {0}")]
    FastCgi(#[from] FastCgiError),
    /// TLS PEM certificate or key error.
    #[error("TLS certificate compilation failed: {0}")]
    Tls(#[from] TlsCertError),
    /// Blocking task join error.
    #[error("snapshot compiler background task failed: {0}")]
    Join(String),
}

/// Pre-parsed upstream retry policy (`proxy_next_upstream*`).
#[derive(Debug, Clone)]
pub struct CompiledRetryPolicy {
    /// Maximum attempts (`0` = number of peers, capped at `16`).
    pub max_tries: u8,
    /// Maximum cumulative retry window (`proxy_next_upstream_timeout`).
    pub timeout: Option<Duration>,
    /// Retry on TCP/TLS connection or socket write error (`error`).
    pub on_error: bool,
    /// Retry on connect/read/write timeout (`timeout`).
    pub on_timeout: bool,
    /// Retry on malformed upstream response header (`invalid_header`).
    pub on_invalid_header: bool,
    /// Retry on upstream `500` (`http_500`).
    pub on_http_500: bool,
    /// Retry on upstream `502` (`http_502`).
    pub on_http_502: bool,
    /// Retry on upstream `503` (`http_503`).
    pub on_http_503: bool,
    /// Retry on upstream `504` (`http_504`).
    pub on_http_504: bool,
    /// Retry on upstream `429` (`http_429`).
    pub on_http_429: bool,
    /// Explicitly permit retrying non-idempotent methods (`POST`, `PATCH`, `LOCK`).
    pub non_idempotent: bool,
    /// Disabled completely (`proxy_next_upstream off;`).
    pub disabled: bool,
}

impl Default for CompiledRetryPolicy {
    fn default() -> Self {
        // Nginx default: `proxy_next_upstream error timeout;`
        Self {
            max_tries: 0,
            timeout: None,
            on_error: true,
            on_timeout: true,
            on_invalid_header: false,
            on_http_500: false,
            on_http_502: false,
            on_http_503: false,
            on_http_504: false,
            on_http_429: false,
            non_idempotent: false,
            disabled: false,
        }
    }
}

impl CompiledRetryPolicy {
    fn compile(tokens: &[String], tries: Option<u32>, timeout: Option<DurationSpec>) -> Self {
        let max_tries = tries
            .map(|t| u8::try_from(t.min(16)).unwrap_or(16))
            .unwrap_or(0);
        let timeout_dur = timeout.map(|d| d.as_duration()).filter(|d| !d.is_zero());

        if tokens.is_empty() {
            return Self {
                max_tries,
                timeout: timeout_dur,
                ..Self::default()
            };
        }

        let mut pol = Self {
            max_tries,
            timeout: timeout_dur,
            on_error: false,
            on_timeout: false,
            on_invalid_header: false,
            on_http_500: false,
            on_http_502: false,
            on_http_503: false,
            on_http_504: false,
            on_http_429: false,
            non_idempotent: false,
            disabled: false,
        };

        for tok in tokens {
            match tok.as_str() {
                "off" => {
                    pol.disabled = true;
                }
                "error" => pol.on_error = true,
                "timeout" => pol.on_timeout = true,
                "invalid_header" => pol.on_invalid_header = true,
                "http_500" => pol.on_http_500 = true,
                "http_502" => pol.on_http_502 = true,
                "http_503" => pol.on_http_503 = true,
                "http_504" => pol.on_http_504 = true,
                "http_429" => pol.on_http_429 = true,
                "non_idempotent" => pol.non_idempotent = true,
                _ => {}
            }
        }
        pol
    }

    /// Returns `true` if `status` triggers upstream failover under this policy.
    #[must_use]
    pub const fn should_retry_status(&self, status: u16) -> bool {
        if self.disabled {
            return false;
        }
        match status {
            500 => self.on_http_500,
            502 => self.on_http_502,
            503 => self.on_http_503,
            504 => self.on_http_504,
            429 => self.on_http_429,
            _ => false,
        }
    }
}

/// Pre-compiled per-location execution metadata indexed by `LocationId(u32)`.
#[derive(Clone)]
pub struct CompiledRouteExt {
    /// Dense integer upstream index when static `proxy_pass` or `grpc_pass` targets a declared `upstream {}`.
    pub upstream_id: Option<UpstreamId>,
    /// Optional `limit_except` method-restricted `proxy_pass` override (`NGN-SEC-006` / `NGN-SEC-023`).
    pub limit_except_proxy_pass: Option<(CompiledProxyPass, Option<UpstreamId>)>,
    /// Pre-compiled response header & compression policy (`LocalResponseWriter` & `response_filter`).
    pub response_policy: CompiledResponsePolicy,
    /// Effective `client_max_body_size` in bytes (`0` = unlimited).
    pub client_max_body_size: u64,
    /// Effective static file serving settings (`root`, `alias`, `index`, `try_files`, `etag`, `autoindex`, `disable_symlinks`).
    pub static_files: StaticFileConfig,
    /// Optional pre-compiled FastCGI backend configuration.
    pub fastcgi: Option<CompiledFastCgiConfig>,
    /// Optional HTTP response cache zone runtime.
    pub cache_zone: Option<Arc<CacheZoneRuntime>>,
    /// Pre-compiled `proxy_cache_key` template (default `"$scheme:$server_port:$host$request_uri"`, `NGN-SEC-003`).
    pub cache_key_template: Option<TemplateString>,
    /// Pre-compiled `proxy_cache_bypass` condition templates (`NGN-SEC-003`).
    pub cache_bypass: Box<[TemplateString]>,
    /// Pre-compiled `proxy_no_cache` condition templates (`NGN-SEC-003`).
    pub no_cache: Box<[TemplateString]>,
    /// Per-status cache validity durations (`proxy_cache_valid`).
    pub cache_valid: Vec<(Vec<u16>, DurationSpec)>,
    /// `proxy_cache_use_stale` conditions.
    pub cache_use_stale: Vec<String>,
    /// Force HTTP/2 to upstream (`proxy_http_version 2` or `grpc_pass`).
    pub upstream_h2: bool,
    /// Whether HTTP/1.1 `Upgrade` tunneling is permitted (`proxy_http_version 1.1` + `Upgrade` in `proxy_set_headers`).
    pub allow_h1_upgrade: bool,
    /// Upstream connect timeout (`proxy_connect_timeout`).
    pub connect_timeout: Duration,
    /// Upstream read timeout (`proxy_read_timeout`).
    pub read_timeout: Duration,
    /// Upstream write/send timeout (`proxy_send_timeout`).
    pub write_timeout: Duration,
    /// Response buffering toggle (`false` for immediate SSE/streaming flush).
    pub proxy_buffering: bool,
    /// Headers hidden from upstream responses (`proxy_hide_header`).
    pub hide_headers: Box<[HeaderName]>,
    /// Headers explicitly passed from upstream responses (`proxy_pass_header`).
    pub pass_headers: Box<[HeaderName]>,
    /// `proxy_redirect` prefix rewrites `(from, to)`.
    pub proxy_redirects: Box<[(String, String)]>,
    /// Upstream TLS/SNI settings (`proxy_ssl_*`).
    pub proxy_ssl: ProxySslConfig,
    /// Pre-compiled upstream custom CA bundle (`proxy_ssl_trusted_certificate`, `NGN-SEC-030`).
    #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
    pub proxy_ssl_ca: Option<Arc<pingora_core::protocols::tls::CaType>>,
    /// Pre-compiled upstream mTLS client certificate & key (`proxy_ssl_certificate*`, `NGN-SEC-030`).
    #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
    pub proxy_ssl_client_cert_key: Option<Arc<pingora_core::utils::tls::CertKey>>,
    /// Pre-built redirect-disabled subrequest HTTP/HTTPS client honoring `proxy_ssl_*` (`NGN-SEC-007`).
    pub subrequest_tls_client: Option<reqwest::Client>,
    /// Compiled `proxy_next_upstream` retry policy.
    pub retry_policy: CompiledRetryPolicy,
    /// Whether `proxy_intercept_errors on;` remaps upstream `>= 300` statuses through `error_pages`.
    pub proxy_intercept_errors: bool,
    /// Effective `error_page` mappings.
    pub error_pages: Box<[ErrorPageDirective]>,
    /// Optional `auth_request` subrequest config.
    pub auth_request: Option<AuthRequestConfig>,
    /// Optional `mirror` traffic-shadowing config.
    pub mirror: Option<MirrorConfig>,
    /// Declaration index within the enclosing server's flattened locations (for `WafEngine::policy_for`).
    pub waf_location_index: usize,
    /// Whether access logging is active for requests landing on this location (`access_log off;` -> `false`).
    pub access_log_enabled: bool,
    /// `true` if `proxy_set_headers` or `proxy_pass` on this route requires `request_headers`.
    pub proxy_templates_need_req_headers: bool,
    /// `true` if cache key / bypass / `no_cache` templates require `request_headers`.
    pub cache_templates_need_req_headers: bool,
    /// `true` if effective `proxy_set_headers` explicitly overrides the outbound `Host` header.
    pub sets_host_header: bool,
    /// Lock-free cached Prometheus handle for `(server_label, location_pattern)`.
    pub metrics: Arc<RouteMetricsHandle>,
}

impl std::fmt::Debug for CompiledRouteExt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRouteExt")
            .field("upstream_id", &self.upstream_id)
            .field("client_max_body_size", &self.client_max_body_size)
            .field("waf_location_index", &self.waf_location_index)
            .finish()
    }
}

/// Pre-compiled per-server execution metadata indexed by `ServerId(u32)`.
#[derive(Debug, Clone)]
pub struct CompiledServerExt {
    /// Primary `server_name` label for bounded-cardinality Prometheus metrics.
    pub metrics_label: Arc<str>,
    /// Downstream `ssl_verify_client` policy (`"off"`, `"on"`, `"optional"`, `"optional_no_ca"`) for `421` check.
    pub verify_client_policy: Box<str>,
    /// SHA-256 fingerprint of `ssl_client_certificate` if configured (`NGN-SEC-036`).
    pub client_ca_fingerprint: Option<[u8; 32]>,
    /// Effective `underscores_in_headers` (`false` by default; strips underscore request headers when `false`, `NGN-SEC-047`).
    pub underscores_in_headers: bool,
    /// Effective maximum request header bytes (`large_client_header_buffers`, default `32 KiB`, `NGN-SEC-019`).
    pub max_header_bytes: usize,
    /// Effective `http2_max_concurrent_streams` (`default 128`, `NGN-SEC-019`).
    pub http2_max_concurrent_streams: u32,
    /// Server-level response policy (used when server-level `return` or `404` fires before location match).
    pub response_policy: CompiledResponsePolicy,
    /// Effective server-level `client_max_body_size`.
    pub client_max_body_size: u64,
    /// Server-level `error_page` rules.
    pub error_pages: Box<[ErrorPageDirective]>,
    /// Whether access logging is active at server scope (`access_log off;` -> `false`).
    pub access_log_enabled: bool,
    /// Dense location metadata slice indexed by `LocationId(u32)`.
    pub locations: Box<[CompiledRouteExt]>,
}

impl CompiledServerExt {
    /// Fetches a [`CompiledRouteExt`] by dense [`LocationId`] in $O(1)$.
    #[must_use]
    pub fn route(&self, id: LocationId) -> Option<&CompiledRouteExt> {
        self.locations.get(id.0 as usize)
    }
}

/// Immutable compiled Data Plane snapshot swapped atomically via [`ArcSwap`].
///
/// Pinned once per request in `ProxyHttp::early_request_filter` via `ArcSwap::load_full()` so the
/// entire request executes against a single consistent configuration epoch without holding any
/// lock or `arc_swap::Guard` across `.await` points.
#[derive(Debug, Clone)]
pub struct RuntimeSnapshot {
    /// Monotonic configuration epoch number.
    pub epoch: u64,
    /// Effective merged configuration IR for this epoch.
    pub config: Arc<NginoraConfig>,
    /// Active runtime overlay merged into this epoch.
    pub overlay: Arc<RuntimeOverlay>,
    /// Pre-compiled 5-tier virtual host & hybrid Nginx/Radix/`matchit` location router.
    pub router: Arc<HttpRouter>,
    /// Pre-compiled two-stage WAF, IP/CIDR ban trie, sharded GCRA rate limiter, and JS/PoW engine.
    pub waf: Arc<WafEngine>,
    /// Dense slice of shared upstream connection/health pools indexed by [`UpstreamId`].
    pub upstreams: Box<[Arc<UpstreamPool>]>,
    /// Name-to-ID map used ONLY when variable `proxy_pass http://$backend` targets a named cluster.
    pub upstream_ids_by_name: BTreeMap<String, UpstreamId>,
    /// Dense slice of server execution extensions indexed by [`ServerId`].
    pub servers_ext: Box<[CompiledServerExt]>,
    /// Pre-compiled custom non-IP `limit_req_zone` / `limit_conn_zone` key templates (`NGN-SEC-023`).
    pub custom_limit_zone_keys: Box<[(Box<str>, TemplateString)]>,
    /// Fallback `http`-level response policy (for pre-routing Stage-1 / Sub-phase 2a responses).
    pub global_response_policy: CompiledResponsePolicy,
    /// Shared cross-thread FastCGI client & keepalive pool.
    pub fastcgi_client: Arc<FastCgiClient>,
    /// Shared redirect-disabled HTTP subrequest client (`auth_request` & `mirror`, `NGN-SEC-007`, `NGN-SEC-055`).
    pub subrequest_http_client: reqwest::Client,
    /// Async TTL-aware DNS resolver for dynamic `proxy_pass` hosts.
    pub dns_resolver: Arc<AsyncDnsResolver>,
    /// SSRF deny CIDRs enforced on dynamic variable `proxy_pass` resolution.
    pub upstream_deny_cidrs: Arc<[IpNet]>,
    /// Lock-free bounded L1 micro-cache for verified small static assets (`<= 256 KiB`).
    pub static_cache: Arc<StaticFileCache>,
}

fn build_subrequest_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(8)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

impl RuntimeSnapshot {
    /// Constructs a standalone compiled [`RuntimeSnapshot`] from `(epoch, config)` with default
    /// registries. Used for zero-config bootstrap, unit tests, and initial server startup.
    #[must_use]
    pub fn bootstrap(epoch: u64, config: NginoraConfig) -> Self {
        let compiler = SnapshotCompiler::new();
        match compiler.compile_sync(epoch, &config, &RuntimeOverlay::default(), None) {
            Ok(snap) => snap,
            Err(err) => {
                tracing::warn!(error = %err, "bootstrap config had invalid route/waf syntax; falling back to minimal empty router");
                let empty_cfg = NginoraConfig::default();
                let router = HttpRouter::compile(&empty_cfg.http)
                    .unwrap_or_else(|_| fallback_empty_router());
                let waf =
                    WafEngine::from_config(&empty_cfg).unwrap_or_else(|_| fallback_empty_waf());
                let default_deny: Arc<[IpNet]> = empty_cfg.http.upstream_deny_cidrs.into();
                Self {
                    epoch,
                    config: Arc::new(config),
                    overlay: Arc::new(RuntimeOverlay::default()),
                    router: Arc::new(router),
                    waf: Arc::new(waf),
                    upstreams: Box::new([]),
                    upstream_ids_by_name: BTreeMap::new(),
                    servers_ext: Box::new([]),
                    custom_limit_zone_keys: Box::new([]),
                    global_response_policy: CompiledResponsePolicy::default(),
                    fastcgi_client: Arc::new(FastCgiClient::new(FastCgiPool::default())),
                    subrequest_http_client: compiler.subrequest_http_client,
                    dns_resolver: Arc::new(AsyncDnsResolver::from_config(None)),
                    upstream_deny_cidrs: default_deny,
                    static_cache: Arc::new(StaticFileCache::new()),
                }
            }
        }
    }

    /// Creates a lock-free [`ArcSwap`] handle initialized with this snapshot.
    #[must_use]
    pub fn into_shared(self) -> Arc<ArcSwap<Self>> {
        Arc::new(ArcSwap::from_pointee(self))
    }

    /// Looks up an [`UpstreamPool`] by dense [`UpstreamId`] in $O(1)$.
    #[must_use]
    pub fn upstream(&self, id: UpstreamId) -> Option<&Arc<UpstreamPool>> {
        self.upstreams.get(id.0 as usize)
    }

    /// Looks up a [`CompiledServerExt`] by dense [`ServerId`] in $O(1)$.
    #[must_use]
    pub fn server_ext(&self, id: ServerId) -> Option<&CompiledServerExt> {
        self.servers_ext.get(id.0 as usize)
    }

    /// Dry-run route resolution against this snapshot (`nginora explain-route` & `POST /v1/routes/explain`).
    pub fn explain_route(
        &self,
        listener: &str,
        host: &str,
        request_uri: &str,
        method: &str,
    ) -> Result<RouteExplanation, RouterError> {
        self.router
            .explain_route(listener, host, request_uri, method)
    }
}

fn fallback_empty_router() -> HttpRouter {
    match HttpRouter::compile(&nginora_config::HttpConfig::default()) {
        Ok(r) => r,
        Err(_) => unreachable_infallible_router(),
    }
}

fn unreachable_infallible_router() -> HttpRouter {
    let cfg = nginora_config::HttpConfig::default();
    let Ok(r) = HttpRouter::compile(&cfg) else {
        loop {
            std::hint::spin_loop();
        }
    };
    r
}

fn fallback_empty_waf() -> WafEngine {
    let cfg = NginoraConfig::default();
    let Ok(w) = WafEngine::from_config(&cfg) else {
        loop {
            std::hint::spin_loop();
        }
    };
    w
}

/// Deterministic Control Plane merge of `RuntimeOverlay` onto `base` `NginoraConfig`.
#[must_use]
pub fn merge_config_with_overlay(base: &NginoraConfig, overlay: &RuntimeOverlay) -> NginoraConfig {
    if overlay.is_empty() {
        return base.clone();
    }
    let mut effective = base.clone();

    // Apply WAF mode overrides (`"http"`, `"server:<idx>"`, `"server:<name>"`)
    if let Some(&http_mode) = overlay.waf_mode_overrides.get("http") {
        let mut waf = effective.http.waf.unwrap_or_default();
        waf.mode = http_mode;
        effective.http.waf = Some(waf);
    }

    for (idx, srv) in effective.http.servers.iter_mut().enumerate() {
        let idx_key = format!("server:{idx}");
        let mut matched_mode = overlay.waf_mode_overrides.get(&idx_key).copied();
        if matched_mode.is_none() {
            for name in &srv.server_names {
                let key = format!("server:{name}");
                if let Some(&m) = overlay.waf_mode_overrides.get(&key) {
                    matched_mode = Some(m);
                    break;
                }
            }
        }
        if let Some(mode) = matched_mode {
            let mut waf = srv.waf.clone().unwrap_or_default();
            waf.mode = mode;
            srv.waf = Some(waf);
        }
    }

    // Apply upstream server overrides and dynamically added servers into effective IR view
    for (up_name, up_cfg) in &mut effective.http.upstreams {
        if let Some(ov_map) = overlay.server_overrides.get(up_name) {
            for srv in &mut up_cfg.servers {
                if let Some(ov) = ov_map.get(&srv.addr) {
                    if let Some(w) = ov.weight {
                        srv.weight = w.max(1);
                    }
                    if ov.state == nginora_config::ServerOverrideState::Down {
                        srv.down = true;
                    }
                }
            }
        }
        if let Some(dyn_list) = overlay.dynamic_servers.get(up_name) {
            for dyn_srv in dyn_list {
                if !up_cfg.servers.iter().any(|s| s.addr == dyn_srv.addr) {
                    up_cfg.servers.push(nginora_config::UpstreamServerConfig {
                        addr: dyn_srv.addr.clone(),
                        weight: dyn_srv.weight.max(1),
                        backup: dyn_srv.backup,
                        ..nginora_config::UpstreamServerConfig::default()
                    });
                }
            }
        }
    }

    effective
}

/// Control Plane compiler lowering `(NginoraConfig, RuntimeOverlay)` into immutable [`RuntimeSnapshot`]s
/// off Tokio worker threads (`spawn_blocking`) while reconciling warm upstream, cache, FastCGI, and WAF state.
#[derive(Clone)]
pub struct SnapshotCompiler {
    /// Global shared upstream pool registry across all listeners and epochs.
    pub upstream_registry: Arc<UpstreamRuntimeRegistry>,
    /// Global shared cache zone manager across all listeners and epochs.
    pub cache_manager: Arc<CacheManager>,
    /// Global shared FastCGI keepalive connection pool.
    pub fastcgi_client: Arc<FastCgiClient>,
    /// Global shared redirect-disabled HTTP client for `auth_request` and `mirror`.
    pub subrequest_http_client: reqwest::Client,
    /// Global shared async DNS resolver swapped on `dns_resolver` changes.
    pub dns_resolver: Arc<ArcSwap<AsyncDnsResolver>>,
    /// Global shared TLS SNI certificate store.
    pub cert_store: Arc<ArcSwap<CertStore>>,
}

impl std::fmt::Debug for SnapshotCompiler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotCompiler").finish()
    }
}

impl Default for SnapshotCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotCompiler {
    /// Creates a new [`SnapshotCompiler`] owning fresh shared runtime registries.
    #[must_use]
    pub fn new() -> Self {
        Self {
            upstream_registry: Arc::new(UpstreamRuntimeRegistry::new()),
            cache_manager: Arc::new(CacheManager::new()),
            fastcgi_client: Arc::new(FastCgiClient::new(FastCgiPool::default())),
            subrequest_http_client: build_subrequest_http_client(),
            dns_resolver: Arc::new(ArcSwap::from_pointee(AsyncDnsResolver::from_config(None))),
            cert_store: CertStore::new(false).into_shared(),
        }
    }

    /// Creates a [`SnapshotCompiler`] wired to caller-supplied shared registries.
    #[must_use]
    pub fn with_shared(
        upstream_registry: Arc<UpstreamRuntimeRegistry>,
        cache_manager: Arc<CacheManager>,
        fastcgi_client: Arc<FastCgiClient>,
        dns_resolver: Arc<ArcSwap<AsyncDnsResolver>>,
        cert_store: Arc<ArcSwap<CertStore>>,
    ) -> Self {
        Self {
            upstream_registry,
            cache_manager,
            fastcgi_client,
            subrequest_http_client: build_subrequest_http_client(),
            dns_resolver,
            cert_store,
        }
    }

    /// Compiles a new [`RuntimeSnapshot`] on a `tokio::task::spawn_blocking` thread so async Tokio
    /// workers NEVER block on regex DFA compilation, Aho-Corasick construction, or disk I/O.
    pub async fn compile_async(
        &self,
        epoch: u64,
        base_config: NginoraConfig,
        overlay: RuntimeOverlay,
        prev: Option<Arc<RuntimeSnapshot>>,
    ) -> Result<RuntimeSnapshot, SnapshotCompileError> {
        let compiler = self.clone();
        tokio::task::spawn_blocking(move || {
            compiler.compile_sync(epoch, &base_config, &overlay, prev.as_deref())
        })
        .await
        .map_err(|e| SnapshotCompileError::Join(e.to_string()))?
    }

    /// Synchronously loads and compiles all file-backed `ssl_certificate` / `ssl_certificate_key`
    /// pairs configured across `config.http.servers` (resolving relative paths against `prefix` when
    /// provided), enforces `0o077` private key permissions & `Zeroizing` key buffers (`NGN-SEC-054`),
    /// compiles downstream mTLS policies (`NGN-SEC-002`), scopes SNI per listener (`NGN-SEC-036`),
    /// preserves existing API/ACME certificates & active ALPN challenges (`NGN-SEC-037`), and
    /// atomically swaps `self.cert_store`.
    pub fn reload_certificates_with_prefix_sync(
        &self,
        config: &NginoraConfig,
        prefix: Option<&Path>,
    ) -> Result<usize, SnapshotCompileError> {
        let all_servers_reject = !config.http.servers.is_empty()
            && config.http.servers.iter().all(|s| s.ssl.reject_handshake);
        let mut next_store = CertStore::new(all_servers_reject);

        let current = self.cert_store.load_full();
        let mut loaded_count = 0_usize;

        for srv in &config.http.servers {
            if let (Some(cert_raw), Some(key_secret)) =
                (&srv.ssl.certificate, &srv.ssl.certificate_key)
            {
                let cert_path = resolve_optional_prefix(prefix, cert_raw);
                let key_path = resolve_optional_prefix(prefix, key_secret.expose());

                let cert_bytes = std::fs::read(&cert_path).map_err(|e| TlsCertError::Io {
                    path: cert_path.display().to_string(),
                    message: e.to_string(),
                })?;
                // NGN-SEC-054: Validate `(mode & 0o077) == 0` (non-symlink), report `key_path` on error,
                // and scrub raw PEM key material on drop via `Zeroizing<Vec<u8>>`!
                let key_bytes = read_private_key_zeroizing(&key_path)?;

                let client_ca_bytes = if let Some(ref ca_raw) = srv.ssl.client_certificate {
                    let ca_path = resolve_optional_prefix(prefix, ca_raw);
                    Some(std::fs::read(&ca_path).map_err(|e| TlsCertError::Io {
                        path: ca_path.display().to_string(),
                        message: e.to_string(),
                    })?)
                } else {
                    None
                };

                let ssl_policy = CompiledDownstreamSslPolicy::from_ssl_config(
                    &srv.ssl,
                    client_ca_bytes.as_deref(),
                )?;

                let compiled = Arc::new(
                    CompiledCert::from_pem_bytes(
                        &cert_bytes,
                        &key_bytes,
                        CertSource::File,
                        &srv.server_names,
                        srv.ssl.verify_client.clone(),
                    )?
                    .with_ssl_policy(ssl_policy),
                );

                let listeners: Vec<(String, bool)> = if srv.listens.is_empty() {
                    vec![("0.0.0.0:443".to_owned(), false)]
                } else {
                    srv.listens
                        .iter()
                        .map(|l| (l.addr.clone(), l.default_server))
                        .collect()
                };
                next_store.insert_for_listeners(&listeners, compiled, srv.ssl.reject_handshake);
                loaded_count = loaded_count.saturating_add(1);
            } else if srv.ssl.certificate.is_some() != srv.ssl.certificate_key.is_some() {
                return Err(SnapshotCompileError::Tls(TlsCertError::InvalidSslPolicy(
                    "ssl_certificate and ssl_certificate_key must both be specified".to_owned(),
                )));
            } else if srv.ssl.reject_handshake {
                if srv.listens.is_empty() {
                    next_store.mark_listener_reject_unknown_sni("0.0.0.0:443");
                } else {
                    for l in srv.listens.iter().filter(|l| l.ssl) {
                        next_store.mark_listener_reject_unknown_sni(&l.addr);
                    }
                }
            }
        }

        // NGN-SEC-037: Preserve API-uploaded and ACME-issued certs + active `acme-tls/1` challenges!
        next_store.merge_dynamic_from(&current);
        self.cert_store.store(Arc::new(next_store));
        Ok(loaded_count)
    }

    /// Loads and compiles all file-backed `ssl_certificate` / `ssl_certificate_key` pairs configured
    /// across `config.http.servers` on a `spawn_blocking` thread and atomically swaps `self.cert_store`.
    pub async fn reload_certificates_async(
        &self,
        config: Arc<NginoraConfig>,
    ) -> Result<usize, SnapshotCompileError> {
        let compiler = self.clone();
        tokio::task::spawn_blocking(move || {
            compiler.reload_certificates_with_prefix_sync(&config, None)
        })
        .await
        .map_err(|e| SnapshotCompileError::Join(e.to_string()))?
    }

    /// Synchronously compiles `(epoch, base_config, overlay)` into an immutable [`RuntimeSnapshot`].
    ///
    /// When called from an async context, prefer [`Self::compile_async`].
    pub fn compile_sync(
        &self,
        epoch: u64,
        base_config: &NginoraConfig,
        overlay: &RuntimeOverlay,
        prev: Option<&RuntimeSnapshot>,
    ) -> Result<RuntimeSnapshot, SnapshotCompileError> {
        let effective = merge_config_with_overlay(base_config, overlay);
        let router = Arc::new(HttpRouter::compile(&effective.http)?);
        let waf = Arc::new(WafEngine::compile(
            base_config,
            overlay,
            prev.map(|p| p.waf.as_ref()),
        )?);

        // Reconcile DNS resolver if config changed
        let dns_changed =
            prev.is_none_or(|p| p.config.http.dns_resolver != effective.http.dns_resolver);
        let dns_arc = if dns_changed {
            let fresh = Arc::new(AsyncDnsResolver::from_config(
                effective.http.dns_resolver.as_ref(),
            ));
            self.dns_resolver.store(Arc::clone(&fresh));
            fresh
        } else {
            self.dns_resolver.load_full()
        };

        // Reconcile shared upstream pools (reusing unchanged pools across Tier-1 reloads!)
        let has_dns = effective.http.dns_resolver.is_some();
        let (dense_upstreams, raw_name_to_id) = self.upstream_registry.reconcile(
            &base_config.http.upstreams,
            prev.map(|p| p.overlay.as_ref()),
            overlay,
            has_dns,
        );
        let mut upstream_ids_by_name = BTreeMap::new();
        for (k, raw_id) in raw_name_to_id {
            upstream_ids_by_name.insert(k, UpstreamId(raw_id));
        }

        // Reconcile cache zones
        let active_caches = self.cache_manager.reconcile(&effective.http.cache_zones);

        let global_add_compiled = compile_header_list(&effective.http.add_headers);
        let global_response_policy = CompiledResponsePolicy {
            add_headers: global_add_compiled,
            expires: None,
            charset: effective.http.charset.clone(),
            server_tokens: effective.http.server_tokens,
            compression: effective.http.compression.clone(),
        };

        let mut servers_ext = Vec::with_capacity(effective.http.servers.len());
        for (srv_idx, srv_cfg) in effective.http.servers.iter().enumerate() {
            let compiled_srv_router = router.server(ServerId(u32::try_from(srv_idx).unwrap_or(0)));
            servers_ext.push(compile_server_ext(
                srv_idx,
                srv_cfg,
                &effective,
                compiled_srv_router,
                &upstream_ids_by_name,
                &active_caches,
            )?);
        }

        // Pre-compile custom non-IP `limit_req_zone` / `limit_conn_zone` variable templates (`NGN-SEC-023`).
        let mut seen_zone_exprs = BTreeSet::new();
        let mut custom_limit_zone_keys = Vec::new();
        for expr in effective
            .http
            .limit_req_zones
            .values()
            .map(|z| z.key.as_str())
            .chain(
                effective
                    .http
                    .limit_conn_zones
                    .values()
                    .map(|z| z.key.as_str()),
            )
        {
            let trimmed = expr.trim();
            if !trimmed.is_empty()
                && trimmed != "$binary_remote_addr"
                && trimmed != "$remote_addr"
                && seen_zone_exprs.insert(trimmed.to_owned())
            {
                custom_limit_zone_keys.push((
                    trimmed.to_owned().into_boxed_str(),
                    TemplateString::compile(trimmed),
                ));
            }
        }

        let deny_cidrs: Arc<[IpNet]> = effective.http.upstream_deny_cidrs.clone().into();

        Ok(RuntimeSnapshot {
            epoch,
            config: Arc::new(effective),
            overlay: Arc::new(overlay.clone()),
            router,
            waf,
            upstreams: dense_upstreams.into_boxed_slice(),
            upstream_ids_by_name,
            servers_ext: servers_ext.into_boxed_slice(),
            custom_limit_zone_keys: custom_limit_zone_keys.into_boxed_slice(),
            global_response_policy,
            fastcgi_client: Arc::clone(&self.fastcgi_client),
            subrequest_http_client: self.subrequest_http_client.clone(),
            dns_resolver: dns_arc,
            upstream_deny_cidrs: deny_cidrs,
            static_cache: Arc::new(StaticFileCache::new()),
        })
    }
}

fn resolve_optional_prefix(prefix: Option<&Path>, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(pfx) = prefix {
        pfx.join(p)
    } else {
        p.to_path_buf()
    }
}

fn compile_header_list(dirs: &[HeaderDirective]) -> Box<[CompiledHeaderTemplate]> {
    dirs.iter()
        .filter_map(CompiledHeaderTemplate::compile)
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

fn compile_server_ext(
    srv_idx: usize,
    srv_cfg: &ServerConfig,
    effective: &NginoraConfig,
    compiled_srv: Option<&nginora_router::CompiledServer>,
    upstream_ids: &BTreeMap<String, UpstreamId>,
    caches: &BTreeMap<String, Arc<CacheZoneRuntime>>,
) -> Result<CompiledServerExt, SnapshotCompileError> {
    let http = &effective.http;
    let metrics_label: Arc<str> = Arc::from(
        srv_cfg
            .server_names
            .first()
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("server_{srv_idx}")),
    );

    let verify_client_policy: Box<str> = srv_cfg
        .ssl
        .verify_client
        .as_deref()
        .unwrap_or("off")
        .trim()
        .to_ascii_lowercase()
        .into_boxed_str();

    let client_ca_fingerprint = srv_cfg
        .ssl
        .client_certificate
        .as_deref()
        .and_then(|ca_path| {
            std::fs::read(ca_path).ok().map(|bytes| {
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                hasher.finalize().into()
            })
        });

    let eff_server_tokens = srv_cfg.server_tokens.unwrap_or(http.server_tokens);
    let eff_underscores = srv_cfg.underscores_in_headers || http.underscores_in_headers;
    let max_header_bytes = usize::try_from(
        srv_cfg
            .large_client_header_buffers
            .unwrap_or(http.large_client_header_buffers)
            .total_bytes(),
    )
    .unwrap_or(32 * 1024)
    .max(1024);
    let http2_max_concurrent_streams = srv_cfg
        .http2_max_concurrent_streams
        .unwrap_or(http.http2_max_concurrent_streams)
        .max(1);

    let srv_add_dirs = resolve_inherited_headers(&http.add_headers, &srv_cfg.add_headers);
    let srv_proxy_dirs =
        resolve_inherited_headers(&http.proxy_set_headers, &srv_cfg.proxy_set_headers);

    let srv_body_limit = srv_cfg
        .client_max_body_size
        .unwrap_or(http.client_max_body_size)
        .as_u64();

    let srv_response_policy = CompiledResponsePolicy {
        add_headers: compile_header_list(&srv_add_dirs),
        expires: None,
        charset: http.charset.clone(),
        server_tokens: eff_server_tokens,
        compression: http.compression.clone(),
    };

    let http_access_log_enabled = resolve_access_log_enabled(true, &http.access_logs);
    let srv_access_log_enabled =
        resolve_access_log_enabled(http_access_log_enabled, &srv_cfg.access_logs);
    let mut flat_routes = Vec::new();
    let root_parent = ParentLocationContext {
        server_metrics_label: Arc::clone(&metrics_label),
        add_headers: &srv_add_dirs,
        proxy_headers: &srv_proxy_dirs,
        body_limit: srv_body_limit,
        server_tokens: eff_server_tokens,
        static_files: &srv_cfg.static_files,
        error_pages: &srv_cfg.error_pages,
        access_log_enabled: srv_access_log_enabled,
    };
    compile_locations_ext_with_ctx(
        &srv_cfg.locations,
        &root_parent,
        effective,
        compiled_srv,
        upstream_ids,
        caches,
        &mut flat_routes,
    )?;

    Ok(CompiledServerExt {
        metrics_label,
        verify_client_policy,
        client_ca_fingerprint,
        underscores_in_headers: eff_underscores,
        max_header_bytes,
        http2_max_concurrent_streams,
        response_policy: srv_response_policy,
        client_max_body_size: srv_body_limit,
        error_pages: srv_cfg.error_pages.clone().into_boxed_slice(),
        access_log_enabled: srv_access_log_enabled,
        locations: flat_routes.into_boxed_slice(),
    })
}

fn resolve_access_log_enabled(parent_enabled: bool, scope_logs: &[AccessLogConfig]) -> bool {
    if scope_logs.is_empty() {
        parent_enabled
    } else {
        !scope_logs.iter().all(|l| l.off)
    }
}

struct ParentLocationContext<'a> {
    server_metrics_label: Arc<str>,
    add_headers: &'a [HeaderDirective],
    proxy_headers: &'a [HeaderDirective],
    body_limit: u64,
    server_tokens: bool,
    static_files: &'a StaticFileConfig,
    error_pages: &'a [ErrorPageDirective],
    access_log_enabled: bool,
}

fn compile_locations_ext_with_ctx(
    locations: &[LocationConfig],
    parent: &ParentLocationContext<'_>,
    effective: &NginoraConfig,
    compiled_srv: Option<&nginora_router::CompiledServer>,
    upstream_ids: &BTreeMap<String, UpstreamId>,
    caches: &BTreeMap<String, Arc<CacheZoneRuntime>>,
    out: &mut Vec<CompiledRouteExt>,
) -> Result<(), SnapshotCompileError> {
    let http = &effective.http;
    for loc in locations {
        let loc_idx = out.len();
        let eff_add = resolve_inherited_headers(parent.add_headers, &loc.add_headers);
        let eff_proxy = resolve_inherited_headers(parent.proxy_headers, &loc.proxy_set_headers);
        let eff_body_limit = loc
            .client_max_body_size
            .map_or(parent.body_limit, |s| s.as_u64());

        let eff_static = merge_static_config(parent.static_files, &loc.static_files);
        let eff_access_log =
            resolve_access_log_enabled(parent.access_log_enabled, &loc.access_logs);
        let eff_errors = if loc.error_pages.is_empty() {
            parent.error_pages.to_vec()
        } else {
            loc.error_pages.clone()
        };

        // Pre-resolve dense `UpstreamId` for static `proxy_pass` / `grpc_pass` targets!
        let router_loc =
            compiled_srv.and_then(|s| s.location(LocationId(u32::try_from(loc_idx).unwrap_or(0))));
        let upstream_id = router_loc
            .and_then(|rl| rl.proxy_pass.as_ref().or(rl.grpc_pass.as_ref()))
            .and_then(|pp| match pp {
                CompiledProxyPass::Static { authority, .. } => {
                    upstream_ids.get(authority.as_ref()).copied()
                }
                CompiledProxyPass::Dynamic { .. } => None,
            });

        let limit_except_proxy_pass = if let Some(ref le) = loc.limit_except
            && let Some(ref pp_str) = le.proxy_pass
        {
            let compiled_pp = ProxyPassRewriter::compile(pp_str, loc.modifier, &loc.pattern)?;
            let le_uid = match &compiled_pp {
                CompiledProxyPass::Static { authority, .. } => {
                    upstream_ids.get(authority.as_ref()).copied()
                }
                CompiledProxyPass::Dynamic { .. } => None,
            };
            Some((compiled_pp, le_uid))
        } else {
            None
        };

        let fastcgi = match &loc.fastcgi {
            Some(fcgi_cfg) => Some(CompiledFastCgiConfig::compile(fcgi_cfg)?),
            None => None,
        };

        let cache_zone = loc
            .proxy_cache
            .as_deref()
            .filter(|&z| z != "off")
            .and_then(|z| caches.get(z).cloned());
        // NGN-SEC-003: Include `:$server_port:` in default cache key so distinct ports sharing a zone never collide!
        let cache_key_template = loc
            .proxy_cache_key
            .as_deref()
            .map(TemplateString::compile)
            .or_else(|| {
                cache_zone
                    .is_some()
                    .then(|| TemplateString::compile("$scheme:$server_port:$host$request_uri"))
            });
        let cache_bypass = loc
            .proxy_cache_bypass
            .iter()
            .map(|s| TemplateString::compile(s))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let no_cache = loc
            .proxy_no_cache
            .iter()
            .map(|s| TemplateString::compile(s))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let cache_use_stale = cache_zone
            .as_ref()
            .map(|z| z.config.use_stale.clone())
            .unwrap_or_default();

        let upstream_h2 = loc.grpc_pass.is_some()
            || loc
                .proxy_http_version
                .as_deref()
                .is_some_and(|v| v.trim() == "2" || v.trim().eq_ignore_ascii_case("2.0"));

        let has_upgrade_header = eff_proxy
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("upgrade") && !h.value.is_empty());
        let allow_h1_upgrade = !upstream_h2
            && has_upgrade_header
            && loc.proxy_http_version.as_deref().unwrap_or("1.1").trim() == "1.1";

        let hide_headers = loc
            .proxy_hide_headers
            .iter()
            .filter_map(|h| HeaderName::from_bytes(h.trim().as_bytes()).ok())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let pass_headers = loc
            .proxy_pass_headers
            .iter()
            .filter_map(|h| HeaderName::from_bytes(h.trim().as_bytes()).ok())
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let response_policy = CompiledResponsePolicy {
            add_headers: compile_header_list(&eff_add),
            expires: loc.expires.as_deref().map(CompiledExpires::parse),
            charset: http.charset.clone(),
            server_tokens: parent.server_tokens,
            compression: http.compression.clone(),
        };

        #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
        let (proxy_ssl_ca, proxy_ssl_client_cert_key) =
            compile_upstream_ssl_credentials(&loc.proxy_ssl)?;
        let subrequest_tls_client = compile_subrequest_tls_client(&loc.proxy_ssl)?;
        let proxy_templates_need_req_headers = router_loc.is_some_and(|rl| {
            rl.proxy_set_headers
                .iter()
                .any(nginora_router::HeaderTemplate::needs_req_headers)
                || matches!(
                    rl.proxy_pass.as_ref().or(rl.grpc_pass.as_ref()),
                    Some(CompiledProxyPass::Dynamic { authority, uri_template, .. })
                        if authority.needs_req_headers()
                            || uri_template.as_ref().is_some_and(|u| {
                                u.path.needs_req_headers()
                                    || u.query
                                        .as_ref()
                                        .is_some_and(TemplateString::needs_req_headers)
                            })
                )
        });
        let cache_templates_need_req_headers = cache_key_template
            .as_ref()
            .is_some_and(TemplateString::needs_req_headers)
            || cache_bypass.iter().any(TemplateString::needs_req_headers)
            || no_cache.iter().any(TemplateString::needs_req_headers);
        let sets_host_header = eff_proxy
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("host"));
        let metrics = Arc::new(RouteMetricsHandle::new(
            Arc::clone(&parent.server_metrics_label),
            Arc::from(loc.pattern.as_str()),
        ));

        out.push(CompiledRouteExt {
            upstream_id,
            limit_except_proxy_pass,
            response_policy,
            client_max_body_size: eff_body_limit,
            static_files: eff_static.clone(),
            fastcgi,
            cache_zone,
            cache_key_template,
            cache_bypass,
            no_cache,
            cache_valid: loc.proxy_cache_valid.clone(),
            cache_use_stale,
            upstream_h2,
            allow_h1_upgrade,
            connect_timeout: loc
                .proxy_connect_timeout
                .map_or(Duration::from_secs(10), |d| d.as_duration()),
            read_timeout: loc
                .proxy_read_timeout
                .map_or(Duration::from_secs(60), |d| d.as_duration()),
            write_timeout: loc
                .proxy_send_timeout
                .map_or(Duration::from_secs(60), |d| d.as_duration()),
            proxy_buffering: loc.proxy_buffering.unwrap_or(true),
            hide_headers,
            pass_headers,
            proxy_redirects: loc.proxy_redirects.clone().into_boxed_slice(),
            proxy_ssl: loc.proxy_ssl.clone(),
            #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
            proxy_ssl_ca,
            #[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
            proxy_ssl_client_cert_key,
            subrequest_tls_client,
            retry_policy: CompiledRetryPolicy::compile(
                &loc.proxy_next_upstream,
                loc.proxy_next_upstream_tries,
                loc.proxy_next_upstream_timeout,
            ),
            proxy_intercept_errors: loc.proxy_intercept_errors,
            error_pages: eff_errors.clone().into_boxed_slice(),
            auth_request: loc.auth_request.clone(),
            mirror: loc.mirror.clone(),
            waf_location_index: loc_idx,
            access_log_enabled: eff_access_log,
            proxy_templates_need_req_headers,
            cache_templates_need_req_headers,
            sets_host_header,
            metrics,
        });

        if !loc.nested_locations.is_empty() {
            let child_ctx = ParentLocationContext {
                server_metrics_label: Arc::clone(&parent.server_metrics_label),
                add_headers: &eff_add,
                proxy_headers: &eff_proxy,
                body_limit: eff_body_limit,
                server_tokens: parent.server_tokens,
                static_files: &eff_static,
                error_pages: &eff_errors,
                access_log_enabled: eff_access_log,
            };
            compile_locations_ext_with_ctx(
                &loc.nested_locations,
                &child_ctx,
                effective,
                compiled_srv,
                upstream_ids,
                caches,
                out,
            )?;
        }
    }
    Ok(())
}

#[cfg(any(feature = "tls-openssl", feature = "tls-rustls"))]
type CompiledUpstreamSslCreds = (
    Option<Arc<pingora_core::protocols::tls::CaType>>,
    Option<Arc<pingora_core::utils::tls::CertKey>>,
);

fn compile_subrequest_tls_client(
    proxy_ssl: &ProxySslConfig,
) -> Result<Option<reqwest::Client>, TlsCertError> {
    if proxy_ssl.verify
        && proxy_ssl.trusted_certificate.is_none()
        && proxy_ssl.certificate.is_none()
        && proxy_ssl.certificate_key.is_none()
    {
        return Ok(None);
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .danger_accept_invalid_certs(!proxy_ssl.verify);

    if let Some(ref ca_path) = proxy_ssl.trusted_certificate {
        let ca_bytes = std::fs::read(ca_path).map_err(|e| TlsCertError::Io {
            path: ca_path.clone(),
            message: e.to_string(),
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&ca_bytes)
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_trusted_certificate: {e}")))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if let (Some(cert_path), Some(key_secret)) =
        (&proxy_ssl.certificate, &proxy_ssl.certificate_key)
    {
        let cert_bytes = std::fs::read(cert_path).map_err(|e| TlsCertError::Io {
            path: cert_path.clone(),
            message: e.to_string(),
        })?;
        let key_path = PathBuf::from(key_secret.expose());
        let key_bytes = read_private_key_zeroizing(&key_path)?;
        let mut combined =
            zeroize::Zeroizing::new(Vec::with_capacity(cert_bytes.len() + key_bytes.len() + 2));
        combined.extend_from_slice(&cert_bytes);
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&key_bytes);
        let identity = reqwest::Identity::from_pem(&combined)
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_certificate: {e}")))?;
        builder = builder.identity(identity);
    }

    let client = builder
        .build()
        .map_err(|e| TlsCertError::InvalidSslPolicy(format!("subrequest TLS client: {e}")))?;
    Ok(Some(client))
}

/// Pre-compiles `proxy_ssl_trusted_certificate` and `proxy_ssl_certificate` / `proxy_ssl_certificate_key`
/// off Tokio worker threads (`NGN-SEC-030` & `NGN-SEC-054`).
#[cfg(feature = "tls-openssl")]
fn compile_upstream_ssl_credentials(
    proxy_ssl: &ProxySslConfig,
) -> Result<CompiledUpstreamSslCreds, TlsCertError> {
    let ca_bundle = if let Some(ref ca_path) = proxy_ssl.trusted_certificate {
        let ca_bytes = std::fs::read(ca_path).map_err(|e| TlsCertError::Io {
            path: ca_path.clone(),
            message: e.to_string(),
        })?;
        let certs = openssl::x509::X509::stack_from_pem(&ca_bytes)
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_trusted_certificate: {e}")))?;
        if certs.is_empty() {
            return Err(TlsCertError::EmptyChain);
        }
        Some(Arc::new(certs.into_boxed_slice()))
    } else {
        None
    };

    let client_ck = match (&proxy_ssl.certificate, &proxy_ssl.certificate_key) {
        (Some(cert_path), Some(key_secret)) => {
            let cert_bytes = std::fs::read(cert_path).map_err(|e| TlsCertError::Io {
                path: cert_path.clone(),
                message: e.to_string(),
            })?;
            let key_path = PathBuf::from(key_secret.expose());
            let key_bytes = read_private_key_zeroizing(&key_path)?;
            let certs = openssl::x509::X509::stack_from_pem(&cert_bytes)
                .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_certificate: {e}")))?;
            let Some(leaf) = certs.first() else {
                return Err(TlsCertError::EmptyChain);
            };
            let pkey = openssl::pkey::PKey::private_key_from_pem(&key_bytes)
                .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_certificate_key: {e}")))?;
            let leaf_pub = leaf
                .public_key()
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?;
            if !leaf_pub.public_eq(&pkey) {
                return Err(TlsCertError::KeyMismatch);
            }
            Some(Arc::new(pingora_core::utils::tls::CertKey::new(
                certs, pkey,
            )))
        }
        (None, None) => None,
        _ => {
            return Err(TlsCertError::InvalidSslPolicy(
                "proxy_ssl_certificate and proxy_ssl_certificate_key must both be specified"
                    .to_owned(),
            ));
        }
    };

    Ok((ca_bundle, client_ck))
}

#[cfg(all(feature = "tls-rustls", not(feature = "tls-openssl")))]
fn compile_upstream_ssl_credentials(
    proxy_ssl: &ProxySslConfig,
) -> Result<CompiledUpstreamSslCreds, TlsCertError> {
    let ca_bundle = if let Some(ref ca_path) = proxy_ssl.trusted_certificate {
        let ca_ders = pingora_rustls::load_pem_file_ca(&ca_path.clone())
            .map_err(|e| TlsCertError::InvalidPem(format!("proxy_ssl_trusted_certificate: {e}")))?;
        if ca_ders.is_empty() {
            return Err(TlsCertError::EmptyChain);
        }
        let wrapped = vec![pingora_core::utils::tls::WrappedX509::new(
            ca_ders,
            pingora_core::utils::tls::parse_x509,
        )];
        let arc_slice: Arc<pingora_core::protocols::tls::CaType> = wrapped.into();
        Some(arc_slice)
    } else {
        None
    };

    let client_ck = match (&proxy_ssl.certificate, &proxy_ssl.certificate_key) {
        (Some(cert_path), Some(key_secret)) => {
            let key_path = PathBuf::from(key_secret.expose());
            let _ = read_private_key_zeroizing(&key_path)?;
            let loaded = pingora_rustls::load_certs_and_key_files(cert_path, key_secret.expose())
                .map_err(|e| TlsCertError::InvalidPem(e.to_string()))?
                .ok_or(TlsCertError::EmptyChain)?;
            let cert_vecs: Vec<Vec<u8>> =
                loaded.0.into_iter().map(|c| c.as_ref().to_vec()).collect();
            let key_vec = loaded.1.secret_der().to_vec();
            Some(Arc::new(pingora_core::utils::tls::CertKey::new(
                cert_vecs, key_vec,
            )))
        }
        (None, None) => None,
        _ => {
            return Err(TlsCertError::InvalidSslPolicy(
                "proxy_ssl_certificate and proxy_ssl_certificate_key must both be specified"
                    .to_owned(),
            ));
        }
    };

    Ok((ca_bundle, client_ck))
}

fn merge_static_config(parent: &StaticFileConfig, child: &StaticFileConfig) -> StaticFileConfig {
    StaticFileConfig {
        root: child.root.clone().or_else(|| parent.root.clone()),
        alias: child.alias.clone(),
        index: if child.index.is_empty() {
            parent.index.clone()
        } else {
            child.index.clone()
        },
        autoindex: child.autoindex || parent.autoindex,
        etag: child.etag.or(parent.etag),
        try_files: child.try_files.clone(),
        disable_symlinks: if child.disable_symlinks_explicit
            || !matches!(child.disable_symlinks, DisableSymlinks::Off)
        {
            child.disable_symlinks.clone()
        } else {
            parent.disable_symlinks.clone()
        },
        disable_symlinks_explicit: child.disable_symlinks_explicit
            || parent.disable_symlinks_explicit,
    }
}
