//! Cloudflare Pingora (`>= 0.9.1`) `ProxyHttp` Data Plane engine (`NginoraProxy`, `NginoraCtx`,
//! and `ProxyRuntimeEngine`).
//!
//! Enforces every `AGENTS.md` Data Plane invariant:
//! - Pins `Arc<RuntimeSnapshot>` **once** per request in `early_request_filter` via `ArcSwap::load_full()`
//!   (never holding an `arc_swap::Guard` across `.await`).
//! - Routes **every** `request_filter -> Ok(true)` local short-circuit response (ACME HTTP-01, PoW
//!   verify, Stage-1/Stage-2 WAF `403`/`429`/Challenge, `400`/`413`/`415`/`421`, `return`, `error_page`,
//!   static files, and `fastcgi_pass`) exclusively through [`LocalResponseWriter`].
//! - Uses Pingora's native early retry body buffer (`enable_retry_buffering`) + streaming
//!   `request_body_filter` (never calling `read_request_body()` and then returning `Ok(false)`).
//! - Enforces strict post-`101 Switching Protocols` connection upgrade validation (`CVE-2026-2833`).

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr as InetSocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use flate2::read::GzDecoder;
use http::header::{self, HeaderName, HeaderValue};
use nginora_acme::Http01ChallengeMap;
use nginora_config::{ErrorPageDirective, OnBodyLimit, WafMode};
use nginora_fastcgi::FastCgiRequestMeta;
use nginora_router::{
    HeaderTemplate, LazyVarBag, LocationId, MAX_INTERNAL_REDIRECTS, ProxyPassRewriter,
    RequestVarContext, ResolvedProxyPass, ReturnAction, ServerId, VarEngine, normalize_host,
    normalize_request_uri,
};
use nginora_telemetry::{
    AccessLogRecord, RequestId, SpanStatus, TRACEPARENT_HEADER, TRACESTATE_HEADER, TelemetryHandle,
    TraceParentHeader, TraceSpanHandle,
};
use nginora_waf::{
    AsnGeoMetadata, BodyGateDecision, CHALLENGE_VERIFY_PATH, ConnGuard, FloodGuard,
    MAX_DECOMPRESSION_RATIO, RequestInspectionInput, Stage1Input, Stage1Reject, Stage2Input,
    VerifyChallengeOutcome, WafAction, validate_decompressed_body,
};
use pingora_core::prelude::background_service;
use pingora_core::protocols::Digest;
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::upstreams::peer::{ALPN, HttpPeer};
use pingora_error::{Error, ErrorSource, ErrorType, OrErr, Result as PingoraResult};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{FailToProxy, ProxyHttp, Session, http_proxy_service};
use smallvec::SmallVec;
use tokio::sync::mpsc;

use crate::cache::CacheStatus;
#[cfg(feature = "cache")]
use crate::cache::resolve_cache_ttl;
use crate::response::{
    CompiledResponsePolicy, LocalResponseWriter, StaticFileHandler, StaticOutcome,
    StaticServeParams, StreamCompressor,
};
use crate::snapshot::{CompiledRouteExt, RuntimeSnapshot, SnapshotCompiler, UpstreamId};
use crate::tls::TlsConnectionMeta;
use crate::upstream::{
    ActiveConnGuard, ActiveHealthCheckService, DnsDiscoveryService, PeerSelectInput,
    parse_peer_socket_addr,
};

/// Default bounded capacity for fire-and-forget `mirror` shadow traffic (`docs/ARCHITECTURE.md` §7).
pub const DEFAULT_MIRROR_QUEUE_CAPACITY: usize = 4_096;

/// Pingora `0.9.1` native `FixedBuffer` retry buffer capacity (`BODY_BUF_LIMIT = 64 KiB`).
const PINGORA_RETRY_BUF_LIMIT: usize = 64 * 1024;

/// Builds a [`RequestVarContext`] using disjoint field borrows of `NginoraCtx` so `&mut ctx.vars`
/// can be passed concurrently to [`VarEngine::new`].
macro_rules! make_var_ctx {
    ($proxy:expr, $session:expr, $ctx:expr, $req_headers:expr) => {{
        let scheme = if $proxy.is_tls || $ctx.tls_meta.is_some() {
            "https"
        } else {
            "http"
        };
        let srv_port = $proxy.listener_port_str();
        RequestVarContext {
            method: $session.req_header().method.as_str(),
            scheme,
            host: &$ctx.normalized_host,
            http_host: $session
                .req_header()
                .headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(&$ctx.normalized_host),
            uri: &$ctx.normalized_uri,
            request_uri: &$ctx.raw_request_uri,
            args: &$ctx.query_args,
            server_protocol: format_http_version($session.req_header().version),
            remote_addr: &$ctx.client_ip_str,
            remote_port: &$ctx.peer_port_str,
            realip_remote_addr: &$ctx.peer_ip_str,
            server_port: srv_port,
            server_name: &$ctx.matched_server_name,
            request_id: $ctx.request_id.as_str(),
            content_type: $session
                .req_header()
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            content_length: $session
                .req_header()
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            ssl_protocol: $ctx
                .tls_meta
                .as_ref()
                .map_or("", |m| m.protocol_version.as_str()),
            ssl_cipher: $ctx.tls_meta.as_ref().map_or("", |m| m.cipher.as_str()),
            ssl_server_name: $ctx
                .tls_meta
                .as_ref()
                .and_then(|m| m.sni_host.as_deref())
                .unwrap_or(""),
            upstream_cache_status: $ctx.cache_status.as_header_str().unwrap_or(""),
            request_headers: $req_headers,
            ..RequestVarContext::default()
        }
    }};
}

/// Fire-and-forget shadow request dispatched via `mirror` directive.
#[derive(Debug, Clone)]
pub struct MirrorTask {
    /// Target mirror URI or upstream URL.
    pub target_uri: String,
    /// Original HTTP method.
    pub method: http::Method,
    /// Cloned request headers.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Optional buffered body when `mirror_request_body on;`.
    pub body: Option<Bytes>,
}

/// Per-request execution context created in `ProxyHttp::new_ctx` and carried across all hooks.
pub struct NginoraCtx {
    /// Monotonic request start timestamp (`$request_time`).
    pub started_at: Instant,
    /// Unique `$request_id`.
    pub request_id: RequestId,
    /// Pinned immutable configuration snapshot for the entire lifetime of this request.
    pub snapshot: Option<Arc<RuntimeSnapshot>>,
    /// Raw immediate downstream peer IP (`$realip_remote_addr`).
    pub peer_ip: Option<IpAddr>,
    /// Pre-formatted `$realip_remote_addr`.
    pub peer_ip_str: String,
    /// Downstream peer TCP port (`$remote_port`).
    pub peer_port: Option<u16>,
    /// Pre-formatted `$remote_port`.
    pub peer_port_str: String,
    /// Trusted client IP after `set_real_ip_from` / `PROXY protocol` (`$remote_addr`).
    pub client_ip: Option<IpAddr>,
    /// Pre-formatted `$remote_addr`.
    pub client_ip_str: String,
    /// Optional GeoIP/ASN metadata resolved in Stage 1.
    pub asn_meta: Option<AsnGeoMetadata>,
    /// Deferred Stage-1 rejection rendered via [`LocalResponseWriter`] in `request_filter` Sub-phase 2a.
    pub early_reject: Option<Stage1Reject>,
    /// RAII Count-Min Sketch in-flight flood guard.
    pub flood_guard: Option<FloodGuard>,
    /// RAII scoped `limit_conn` connection guards.
    pub conn_guards: Vec<ConnGuard>,
    /// RAII active upstream connection guard (`max_conns` & `least_conn`).
    pub active_upstream_conn: Option<ActiveConnGuard>,
    /// Matched virtual host [`ServerId`].
    pub matched_server: Option<ServerId>,
    /// Matched route [`LocationId`].
    pub matched_location: Option<LocationId>,
    /// Matched `server_name` string.
    pub matched_server_name: String,
    /// Normalized lowercase `$host`.
    pub normalized_host: String,
    /// Untouched raw `$request_uri`.
    pub raw_request_uri: String,
    /// Normalized `$uri` (updated by `rewrite`).
    pub normalized_uri: String,
    /// Raw query string (`$args`).
    pub query_args: String,
    /// Computed `proxy_pass` / `grpc_pass` target & URI.
    pub resolved_proxy_pass: Option<ResolvedProxyPass>,
    /// Rewritten upstream request-target URI bytes.
    pub rewritten_uri: Option<Bytes>,
    /// Dense [`UpstreamId`] when targeting a named `upstream {}` block.
    pub upstream_id: Option<UpstreamId>,
    /// Logical upstream name for metrics & structured access logs.
    pub upstream_name: Option<String>,
    /// Number of upstream connection attempts made so far.
    pub upstream_tries: u8,
    /// Attempted upstream peer addresses (excluded on `proxy_next_upstream` retries).
    pub upstream_addrs: SmallVec<[String; 2]>,
    /// Upstream HTTP status codes received across attempts.
    pub upstream_statuses: SmallVec<[u16; 2]>,
    /// Monotonic timestamp when current upstream attempt began.
    pub upstream_start: Option<Instant>,
    /// Measured upstream response header latency.
    pub upstream_elapsed: Option<Duration>,
    /// Lazy memoized variable bag (`map`, `geo`, `split_clients`, `set`, captures, `matchit`).
    pub vars: LazyVarBag,
    /// Final WAF enforcement decision (`$nginora_waf_action`).
    pub waf_action: WafAction,
    /// Cumulative OWASP CRS anomaly score (`$nginora_waf_score`).
    pub waf_score: u32,
    /// Whether an inspectable request body exceeded `inspect_body_limit`.
    pub waf_body_truncated: bool,
    /// Pre-evaluated WAF body inspection gate decision.
    pub body_gate: BodyGateDecision,
    /// Streaming request body bytes received so far (for chunked `client_max_body_size` enforcement).
    pub body_bytes_received: u64,
    /// Bounded prefix accumulator for streaming `request_body_filter` WAF inspection.
    pub body_waf_buffer: BytesMut,
    /// Whether body WAF inspection has already completed.
    pub body_waf_inspected: bool,
    /// HTTP cache lookup outcome (`$upstream_cache_status`).
    pub cache_status: CacheStatus,
    /// Computed cache lookup key for `proxy_cache`.
    pub cache_raw_key: Option<String>,
    /// Active W3C / OpenTelemetry ingress span handle.
    pub trace_span: Option<TraceSpanHandle>,
    /// Outbound 55-byte W3C `traceparent` header injected into upstream requests.
    pub traceparent_out: Option<TraceParentHeader>,
    /// Optional outbound W3C `tracestate` header.
    pub tracestate_out: Option<String>,
    /// TLS handshake metadata extracted from Pingora `SslDigest`.
    pub tls_meta: Option<TlsConnectionMeta>,
    /// Status code emitted by a local `Ok(true)` short-circuit response.
    pub local_status: Option<u16>,
    /// Payload bytes emitted by a local `Ok(true)` response or streamed proxied response.
    pub response_bytes_sent: u64,
    /// Incremental downstream response compressor (`gzip`/`brotli`/`zstd`).
    pub stream_compressor: Option<StreamCompressor>,
    /// Disable response buffering (`proxy_buffering off` / `text/event-stream` SSE).
    pub unbuffered_stream: bool,
    /// `true` ONLY when downstream sent a valid HTTP/1.1 `Upgrade` on an upgrade-enabled route.
    pub valid_h1_upgrade_requested: bool,
    /// Dynamic `add_header` templates activated by matching safe `if` blocks.
    pub extra_add_headers: Vec<HeaderTemplate>,
    /// Dynamic `proxy_set_header` templates activated by matching safe `if` blocks.
    pub extra_proxy_set_headers: Vec<HeaderTemplate>,
    /// Optional WAF mode override activated by a matching safe `if` block.
    pub waf_mode_override: Option<WafMode>,
    /// Prevents recursive `error_page` loops (`recursive_error_pages off;` Nginx default).
    pub error_page_handled: bool,
    /// Status override from an `error_page <code> [=<override>] <target>;` internal redirect.
    pub error_page_status_override: Option<u16>,
    /// Whether `proxy_intercept_errors on;` replaced the upstream error response.
    pub intercepted_error_active: bool,
    /// Replacement response body emitted once on the first `response_body_filter` chunk.
    pub intercepted_error_body: Option<Bytes>,
    /// Decrements listener active connection gauge once in `logging`.
    conn_counted: bool,
}

/// Shared Pingora `ProxyHttp` Data Plane service instance bound per listener socket.
///
/// Multiple `NginoraProxy` instances (e.g. `:80` and `:443`) share the **exact same**
/// `Arc<ArcSwap<RuntimeSnapshot>>`, `Http01ChallengeMap`, `Arc<TelemetryHandle>`, and background
/// health/DNS tasks (`docs/ARCHITECTURE.md` §4.1).
#[derive(Clone)]
pub struct NginoraProxy {
    /// Normalized listener address key (e.g. `"0.0.0.0:80"`, `"0.0.0.0:443"`).
    pub listener_key: String,
    /// Whether this listener terminates TLS (`$scheme = "https"`).
    pub is_tls: bool,
    /// Whether this listener expects PROXY protocol headers.
    pub proxy_protocol: bool,
    /// Single global lock-free active configuration snapshot.
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Single global lock-free ACME HTTP-01 challenge map (`/.well-known/acme-challenge/*`).
    pub acme_http01: Http01ChallengeMap,
    /// Shared Prometheus metrics, W3C tracer, `$request_id` generator, and async access log writer.
    pub telemetry: Arc<TelemetryHandle>,
    /// Non-blocking bounded channel for fire-and-forget `mirror` shadow requests.
    pub mirror_tx: mpsc::Sender<MirrorTask>,
    /// Global atomic counter of currently active in-flight HTTP requests across all listeners.
    pub active_requests: Arc<AtomicU64>,
}

impl std::fmt::Debug for NginoraProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NginoraProxy")
            .field("listener_key", &self.listener_key)
            .field("is_tls", &self.is_tls)
            .finish()
    }
}

impl NginoraProxy {
    /// Constructs a new [`NginoraProxy`] sharing global Data Plane handles.
    #[must_use]
    pub fn new(
        listener_key: impl Into<String>,
        is_tls: bool,
        snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
        acme_http01: Http01ChallengeMap,
        telemetry: Arc<TelemetryHandle>,
    ) -> Self {
        let (mirror_tx, mirror_rx) = mpsc::channel(DEFAULT_MIRROR_QUEUE_CAPACITY);
        spawn_mirror_drain_worker(mirror_rx);
        Self {
            listener_key: listener_key.into(),
            is_tls,
            proxy_protocol: false,
            snapshot,
            acme_http01,
            telemetry,
            mirror_tx,
            active_requests: Arc::new(AtomicU64::new(0)),
        }
    }

    fn scheme_str(&self, ctx: &NginoraCtx) -> &'static str {
        if self.is_tls || ctx.tls_meta.is_some() {
            "https"
        } else {
            "http"
        }
    }

    fn listener_port(&self) -> u16 {
        self.listener_key
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(if self.is_tls { 443 } else { 80 })
    }

    fn listener_port_str(&self) -> &str {
        self.listener_key
            .rsplit_once(':')
            .filter(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .map_or(if self.is_tls { "443" } else { "80" }, |(_, p)| p)
    }

    fn resolve_dynamic_policy_vars(
        &self,
        session: &Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        policy: &CompiledResponsePolicy,
    ) -> SmallVec<[(String, String); 4]> {
        let mut resolved = SmallVec::new();
        if !policy.has_dynamic_headers() {
            return resolved;
        }
        let mut names = Vec::new();
        policy.collect_dynamic_vars(&mut names);
        if names.is_empty() {
            return resolved;
        }
        let req_headers_owned = collect_request_headers(session.req_header());
        let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
        let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
        for name in names {
            if matches!(name, "status" | "upstream_addr" | "upstream_cache_status") {
                continue;
            }
            let val = var_eng.get(name);
            resolved.push((name.to_owned(), val));
        }
        resolved
    }

    fn find_matching_error_page(
        snap: &RuntimeSnapshot,
        ctx: &NginoraCtx,
        status: u16,
    ) -> Option<ErrorPageDirective> {
        if status < 300 || ctx.error_page_handled {
            return None;
        }
        let error_pages: &[ErrorPageDirective] = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .map(|srv| {
                ctx.matched_location
                    .and_then(|lid| srv.route(lid))
                    .map_or(srv.error_pages.as_ref(), |r| r.error_pages.as_ref())
            })
            .unwrap_or(&[]);
        error_pages
            .iter()
            .find(|ep| ep.codes.contains(&status))
            .cloned()
    }

    fn eval_extra_add_headers(
        &self,
        session: &Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        status: u16,
    ) -> Vec<(HeaderName, HeaderValue)> {
        if ctx.extra_add_headers.is_empty() {
            return Vec::new();
        }
        let is_positive = matches!(
            status,
            200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
        );
        let templates = ctx.extra_add_headers.clone();
        let req_headers_owned = collect_request_headers(session.req_header());
        let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
        let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
        let mut scratch = BytesMut::with_capacity(64);
        let mut out = Vec::with_capacity(templates.len());

        for tmpl in &templates {
            match tmpl {
                HeaderTemplate::Static {
                    name,
                    value,
                    always,
                    ..
                } => {
                    if (*always || is_positive) && !value.is_empty() {
                        out.push((name.clone(), value.clone()));
                    }
                }
                HeaderTemplate::Dynamic {
                    name,
                    template,
                    always,
                    ..
                } => {
                    if *always || is_positive {
                        scratch.clear();
                        var_eng.render_into(template, &mut scratch);
                        if !scratch.is_empty()
                            && let Ok(hv) = HeaderValue::from_bytes(&scratch)
                        {
                            out.push((name.clone(), hv));
                        }
                    }
                }
            }
        }
        out
    }

    fn active_response_policy<'a>(
        snap: &'a RuntimeSnapshot,
        ctx: &NginoraCtx,
    ) -> &'a CompiledResponsePolicy {
        if let Some(sid) = ctx.matched_server
            && let Some(srv_ext) = snap.server_ext(sid)
        {
            if let Some(lid) = ctx.matched_location
                && let Some(route_ext) = srv_ext.route(lid)
            {
                return &route_ext.response_policy;
            }
            return &srv_ext.response_policy;
        }
        &snap.global_response_policy
    }

    /// Emits a `ReturnAction` (`return <code> [text|url];` or `rewrite ... redirect|permanent;`)
    /// through [`LocalResponseWriter`].
    async fn emit_return_action(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        mut ret: ReturnAction,
    ) -> PingoraResult<bool> {
        if let Some(override_code) = ctx.error_page_status_override {
            ret.status = override_code;
        }
        let policy = Self::active_response_policy(snap, ctx);
        let mut extra = Vec::new();
        if let Some(ref loc_url) = ret.location
            && let Ok(hv) = HeaderValue::from_str(loc_url)
        {
            extra.push((header::LOCATION, hv));
        }
        extra.extend(self.eval_extra_add_headers(session, ctx, snap, ret.status));
        let body = Bytes::from(ret.body.unwrap_or_default());
        let content_type = if ret.location.is_some() {
            Some("text/html")
        } else if !body.is_empty() {
            Some(resolve_nginx_return_content_type(
                &ctx.normalized_uri,
                &snap.config.http.mime_types,
                &snap.config.http.default_type,
            ))
        } else {
            None
        };

        let dyn_vars = self.resolve_dynamic_policy_vars(session, ctx, snap, policy);
        let status_str = ret.status.to_string();

        let sent = LocalResponseWriter::write_buffered(
            session,
            ret.status,
            content_type,
            &extra,
            body,
            policy,
            &|var| {
                if var == "status" {
                    return Some(Cow::Borrowed(status_str.as_str()));
                }
                dyn_vars
                    .iter()
                    .find(|(k, _)| k == var)
                    .map(|(_, v)| Cow::Borrowed(v.as_str()))
            },
        )
        .await?;

        ctx.local_status = Some(ret.status);
        ctx.response_bytes_sent = sent as u64;
        Ok(true)
    }

    /// Emits a local error status (consulting `error_page` directives first if configured) via
    /// [`LocalResponseWriter`].
    async fn emit_local_error(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        status: u16,
    ) -> PingoraResult<bool> {
        let is_head = session.req_header().method == http::Method::HEAD;
        let policy = Self::active_response_policy(snap, ctx);

        if let Some(ep) = Self::find_matching_error_page(snap, ctx, status) {
            ctx.error_page_handled = true;
            let final_code = ep.response_code.unwrap_or(status);
            if (ep.target.starts_with("http://") || ep.target.starts_with("https://"))
                && let Ok(hv) = HeaderValue::from_str(&ep.target)
            {
                let redir_code = ep.response_code.unwrap_or(302);
                let sent = LocalResponseWriter::write_buffered(
                    session,
                    redir_code,
                    Some("text/html"),
                    &[(header::LOCATION, hv)],
                    Bytes::new(),
                    policy,
                    &|_| None,
                )
                .await?;
                ctx.local_status = Some(redir_code);
                ctx.response_bytes_sent = sent as u64;
                return Ok(true);
            }
            // If `error_page` points to a `@named` or internal `/uri` location with a `return` directive, execute it!
            if let Some(sid) = ctx.matched_server
                && let Some(srv) = snap.router.server(sid)
            {
                let target_loc_id = if ep.target.starts_with('@') {
                    srv.location_router
                        .match_named(&ep.target)
                        .map(|m| m.location_id)
                } else {
                    let (p, _) = ep
                        .target
                        .split_once('?')
                        .unwrap_or((ep.target.as_str(), ""));
                    srv.location_router.match_location(p).map(|m| m.location_id)
                };
                if let Some(tid) = target_loc_id
                    && let Some(target_loc) = srv.location(tid)
                {
                    ctx.matched_location = Some(tid);
                    ctx.error_page_status_override = Some(final_code);
                    let phase = {
                        let var_ctx = make_var_ctx!(self, session, ctx, &[]);
                        let mut var_eng =
                            VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                        target_loc.rewrite_phase.execute(&mut var_eng)
                    };
                    ctx.extra_add_headers.extend(phase.extra_add_headers);
                    if let Some(ret) = phase.return_action {
                        return self.emit_return_action(session, ctx, snap, ret).await;
                    }
                }
            }
        }

        let req_id_str = ctx.request_id.as_str().to_owned();
        let sent =
            LocalResponseWriter::write_sanitized_error(session, status, is_head, policy, &|var| {
                match var {
                    "request_id" => Some(Cow::Borrowed(req_id_str.as_str())),
                    _ => None,
                }
            })
            .await?;
        ctx.local_status = Some(status);
        ctx.response_bytes_sent = sent as u64;
        Ok(true)
    }

    /// Executes `auth_request` internal authorization subrequest before upstream proxying.
    async fn execute_auth_subrequest(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        sid: ServerId,
        auth_uri: &str,
        set_vars: &[(String, String)],
    ) -> PingoraResult<Option<u16>> {
        let Some(srv) = snap.router.server(sid) else {
            return Ok(Some(500));
        };
        let Some(loc_match) = srv.location_router.match_location(auth_uri) else {
            return Ok(Some(500));
        };
        let Some(auth_loc) = srv.location(loc_match.location_id) else {
            return Ok(Some(500));
        };

        // Case A: internal `location = /auth` uses declarative `return` / `if` (zero network hop!)
        let hdr_pairs = collect_request_headers(session.req_header());
        let mut temp_bag = ctx.vars.clone();
        let var_ctx = make_var_ctx!(self, session, ctx, &hdr_pairs);
        let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut temp_bag);
        let phase = auth_loc.rewrite_phase.execute(&mut var_eng);
        if let Some(ret) = phase.return_action {
            return match ret.status {
                200..=299 => Ok(None),
                401 | 403 => Ok(Some(ret.status)),
                _ => Ok(Some(500)),
            };
        }

        // Case B: `auth_request` location proxies to an HTTP auth service (`proxy_pass`)
        let Some(ref pp) = auth_loc.proxy_pass else {
            return Ok(Some(500));
        };
        let resolved = ProxyPassRewriter::rewrite(pp, auth_uri, &mut var_eng, false);
        let target_addr = if let Some(&up_id) = snap.upstream_ids_by_name.get(&resolved.authority)
            && let Some(pool) = snap.upstream(up_id)
            && let Some(conn_guard) = pool.select_peer(&PeerSelectInput {
                client_ip: ctx.client_ip,
                hash_key: None,
                attempted_addrs: &[],
            }) {
            conn_guard.peer().addr_str.clone()
        } else {
            resolved.authority.clone()
        };

        let url = format!(
            "{}://{}{}",
            resolved.scheme.as_str(),
            target_addr,
            String::from_utf8_lossy(&resolved.upstream_uri)
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let mut req_builder = client
            .get(url)
            .header("x-original-uri", &ctx.raw_request_uri)
            .header("x-original-method", session.req_header().method.as_str());
        if let Some(authz) = session.req_header().headers.get(header::AUTHORIZATION) {
            req_builder = req_builder.header(header::AUTHORIZATION, authz);
        }
        if let Some(cookie) = session.req_header().headers.get(header::COOKIE) {
            req_builder = req_builder.header(header::COOKIE, cookie);
        }

        let Ok(resp) = req_builder.send().await else {
            return Ok(Some(500));
        };
        let code = resp.status().as_u16();
        match code {
            200..=299 => {
                for (var_name, expr) in set_vars {
                    if let Some(hdr_suffix) = expr
                        .trim()
                        .strip_prefix("$upstream_http_")
                        .or_else(|| expr.trim().strip_prefix("$sent_http_"))
                    {
                        let hdr_name = hdr_suffix.replace('_', "-");
                        if let Some(val) =
                            resp.headers().get(&hdr_name).and_then(|v| v.to_str().ok())
                        {
                            ctx.vars.set_var(var_name, val);
                        }
                    }
                }
                Ok(None)
            }
            401 | 403 => Ok(Some(code)),
            _ => Ok(Some(500)),
        }
    }

    /// Executes `fastcgi_pass` via `nginora-fastcgi` and streams `FCGI_STDOUT` chunks incrementally
    /// through [`LocalResponseWriter`] (`request_filter -> Ok(true)`).
    async fn execute_fastcgi_handler(
        &self,
        session: &mut Session,
        ctx: &mut NginoraCtx,
        snap: &RuntimeSnapshot,
        route_ext: &CompiledRouteExt,
        fcgi: &nginora_fastcgi::CompiledFastCgiConfig,
    ) -> PingoraResult<bool> {
        let is_head = session.req_header().method == http::Method::HEAD;
        let max_body = route_ext.client_max_body_size;

        // Note: This branch ALWAYS returns `Ok(true)` (local FastCGI responder; never proxies via
        // Pingora HTTP `upstream_peer`), so reading the downstream request body here is completely safe.
        let mut req_body = BytesMut::new();
        if let Some(buffered) = session.as_downstream().get_retry_buffer() {
            if max_body > 0 && (buffered.len() as u64) > max_body {
                return self.emit_local_error(session, ctx, snap, 413).await;
            }
            req_body.extend_from_slice(&buffered);
        }
        while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
            if max_body > 0 && (req_body.len() as u64).saturating_add(chunk.len() as u64) > max_body
            {
                return self.emit_local_error(session, ctx, snap, 413).await;
            }
            req_body.extend_from_slice(&chunk);
        }

        let doc_root = route_ext
            .static_files
            .root
            .clone()
            .unwrap_or_else(|| "/var/www/html".to_owned());
        let headers_vec = collect_request_headers(session.req_header());
        let content_type = session
            .req_header()
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let content_length = (!req_body.is_empty()).then_some(req_body.len() as u64);

        let meta = FastCgiRequestMeta {
            method: session.req_header().method.as_str().to_owned(),
            uri: ctx.normalized_uri.clone(),
            request_uri: ctx.raw_request_uri.clone(),
            query_string: ctx.query_args.clone(),
            document_root: doc_root,
            server_protocol: format_http_version(session.req_header().version).to_owned(),
            scheme: self.scheme_str(ctx).to_owned(),
            content_type,
            content_length,
            remote_addr: ctx
                .client_ip
                .map_or_else(|| "127.0.0.1".to_owned(), |ip| ip.to_string()),
            remote_port: ctx.peer_port.unwrap_or(0),
            server_addr: "127.0.0.1".to_owned(),
            server_port: self.listener_port(),
            server_name: ctx.matched_server_name.clone(),
            headers: headers_vec,
        };

        let mut extra_vars = HashMap::new();
        extra_vars.insert("request_id".to_owned(), ctx.request_id.as_str().to_owned());
        extra_vars.insert("host".to_owned(), ctx.normalized_host.clone());

        ctx.upstream_start = Some(Instant::now());
        ctx.upstream_name = Some("fastcgi".to_owned());
        ctx.upstream_addrs.push(format!("{:?}", fcgi.endpoint));

        let mut stream = match snap
            .fastcgi_client
            .execute_streaming(fcgi, &meta, Some(&extra_vars), &req_body)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                let err_code = err.to_http_status();
                ctx.upstream_statuses.push(err_code);
                return self.emit_local_error(session, ctx, snap, err_code).await;
            }
        };

        if let Some(started) = ctx.upstream_start {
            ctx.upstream_elapsed = Some(started.elapsed());
        }
        let head = stream.head().clone();
        ctx.upstream_statuses.push(head.status);

        let mut resp = ResponseHeader::build(head.status, Some(head.headers.len() + 6)).or_err(
            ErrorType::InternalError,
            "failed building FastCGI ResponseHeader",
        )?;
        for (k, v) in &head.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                let _ = resp.append_header(hn, hv);
            }
        }

        let req_id_str = ctx.request_id.as_str().to_owned();
        let mut compressor = LocalResponseWriter::begin_streaming(
            session,
            resp,
            None,
            is_head,
            &route_ext.response_policy,
            &|var| match var {
                "request_id" => Some(Cow::Borrowed(req_id_str.as_str())),
                _ => None,
            },
        )
        .await?;

        let mut total_sent = 0_usize;
        if !is_head {
            while let Some(chunk) = stream.next_body_chunk().await.map_err(|e| {
                Error::explain(ErrorType::HTTPStatus(e.to_http_status()), e.to_string())
            })? {
                total_sent +=
                    LocalResponseWriter::write_stream_chunk(session, &mut compressor, chunk, false)
                        .await?;
            }
            total_sent += LocalResponseWriter::write_stream_chunk(
                session,
                &mut compressor,
                Bytes::new(),
                true,
            )
            .await?;
        }

        ctx.local_status = Some(head.status);
        ctx.response_bytes_sent = total_sent as u64;
        Ok(true)
    }
}

#[async_trait]
impl ProxyHttp for NginoraProxy {
    type CTX = NginoraCtx;

    fn new_ctx(&self) -> Self::CTX {
        self.active_requests.fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .metrics
            .inc_connections_active(&self.listener_key);

        NginoraCtx {
            started_at: Instant::now(),
            request_id: self.telemetry.next_request_id(None),
            snapshot: None,
            peer_ip: None,
            peer_ip_str: String::new(),
            peer_port: None,
            peer_port_str: String::new(),
            client_ip: None,
            client_ip_str: String::new(),
            asn_meta: None,
            early_reject: None,
            flood_guard: None,
            conn_guards: Vec::new(),
            active_upstream_conn: None,
            matched_server: None,
            matched_location: None,
            matched_server_name: String::new(),
            normalized_host: String::new(),
            raw_request_uri: String::new(),
            normalized_uri: String::new(),
            query_args: String::new(),
            resolved_proxy_pass: None,
            rewritten_uri: None,
            upstream_id: None,
            upstream_name: None,
            upstream_tries: 0,
            upstream_addrs: SmallVec::new(),
            upstream_statuses: SmallVec::new(),
            upstream_start: None,
            upstream_elapsed: None,
            vars: LazyVarBag::new(),
            waf_action: WafAction::Allow,
            waf_score: 0,
            waf_body_truncated: false,
            body_gate: BodyGateDecision::SkipZeroCopy,
            body_bytes_received: 0,
            body_waf_buffer: BytesMut::new(),
            body_waf_inspected: false,
            cache_status: CacheStatus::Disabled,
            cache_raw_key: None,
            trace_span: None,
            traceparent_out: None,
            tracestate_out: None,
            tls_meta: None,
            local_status: None,
            response_bytes_sent: 0,
            stream_compressor: None,
            unbuffered_stream: false,
            valid_h1_upgrade_requested: false,
            extra_add_headers: Vec::new(),
            extra_proxy_set_headers: Vec::new(),
            waf_mode_override: None,
            error_page_handled: false,
            error_page_status_override: None,
            intercepted_error_active: false,
            intercepted_error_body: None,
            conn_counted: true,
        }
    }

    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        // 1. Pin immutable `Arc<RuntimeSnapshot>` ONCE per request (NEVER hold `arc_swap::Guard` across `.await`!).
        let snap = self.snapshot.load_full();

        // 2. Validate framing & duplicate conflicting Content-Length headers (`docs/SECURITY.md` §2).
        validate_strict_content_length(session.req_header())?;

        // 3. Refresh `$request_id` (preserving sanitized incoming `X-Request-ID`) and start W3C trace span.
        let incoming_req_id = session
            .req_header()
            .headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok());
        ctx.request_id = self.telemetry.next_request_id(incoming_req_id);

        let incoming_tp = session
            .req_header()
            .headers
            .get(TRACEPARENT_HEADER)
            .and_then(|v| v.to_str().ok());
        let incoming_ts = session
            .req_header()
            .headers
            .get(TRACESTATE_HEADER)
            .and_then(|v| v.to_str().ok());
        let span =
            self.telemetry
                .tracer
                .start_ingress_span("http.ingress", incoming_tp, incoming_ts);
        let (tp_out, ts_out) = span.outbound_headers();
        ctx.traceparent_out = Some(tp_out);
        ctx.tracestate_out = ts_out;
        ctx.trace_span = Some(span);

        // 4. Extract peer IP & TLS handshake extension metadata (`TlsConnectionMeta`).
        let (peer_ip, peer_port, is_unix) = extract_peer_address(session);
        ctx.peer_ip = Some(peer_ip);
        ctx.peer_ip_str = peer_ip.to_string();
        ctx.peer_port = peer_port;
        if let Some(p) = peer_port {
            ctx.peer_port_str = p.to_string();
        }
        ctx.tls_meta = extract_tls_meta(session.digest());

        // 5. Run Stage-1 global WAF fast path (`real_ip`, dynamic IP bans, global ACL, ASN, CMS flood).
        let real_ip_hdr_name = snap
            .config
            .http
            .real_ip_header
            .as_deref()
            .unwrap_or("x-forwarded-for");
        let real_ip_hdr_val = session
            .req_header()
            .headers
            .get(real_ip_hdr_name)
            .and_then(|v| v.to_str().ok());

        let stage1 = snap.waf.evaluate_stage1(&Stage1Input {
            peer_ip,
            is_unix_peer: is_unix,
            proxy_protocol_ip: None,
            real_ip_header_value: real_ip_hdr_val,
        });
        ctx.client_ip = Some(stage1.client_ip);
        if stage1.client_ip == peer_ip {
            ctx.client_ip_str.clone_from(&ctx.peer_ip_str);
        } else {
            ctx.client_ip_str = stage1.client_ip.to_string();
        }
        ctx.asn_meta = stage1.asn_meta;
        ctx.flood_guard = stage1.flood_guard;

        if let Some(Stage1Reject::VolumetricFlood {
            drop_immediately: true,
            ..
        }) = stage1.early_reject
        {
            return Err(Error::explain(
                ErrorType::HTTPStatus(429),
                "volumetric flood protection immediate drop",
            ));
        }
        ctx.early_reject = stage1.early_reject;

        // 6. Fast pre-check for WAF body inspection gate (`GET`/`HEAD` & binary uploads bypass in 1 branch!).
        let method_str = session.req_header().method.as_str();
        if !matches!(method_str, "GET" | "HEAD" | "OPTIONS" | "DELETE") {
            let raw_host = extract_raw_host(session.req_header());
            let raw_uri = extract_raw_request_uri(session.req_header());
            let srv_idx = snap
                .router
                .virtual_host_router(&self.listener_key)
                .map(|vr| vr.match_host_fast(&raw_host).server_id.0 as usize)
                .unwrap_or(0);
            let loc_idx = normalize_request_uri(&raw_uri, snap.router.merge_slashes())
                .ok()
                .and_then(|norm| {
                    snap.router
                        .server(ServerId(u32::try_from(srv_idx).unwrap_or(0)))
                        .and_then(|s| s.location_router.match_location_fast(&norm.uri))
                        .map(|lm| lm.location_id.0 as usize)
                });
            let waf_policy = snap.waf.policy_for(srv_idx, loc_idx);
            let ct = session
                .req_header()
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            let ce = session
                .req_header()
                .headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok());
            let cl = parse_content_length_u64(session.req_header());

            let gate = snap.waf.check_body_gate(waf_policy, method_str, ct, ce, cl);
            if matches!(
                gate,
                BodyGateDecision::InspectPlaintext { .. }
                    | BodyGateDecision::InspectCompressed { .. }
            ) {
                // Enable Pingora's native `FixedBuffer` retry buffer (`64 KiB`) pre-upstream!
                session.as_downstream_mut().enable_retry_buffering();
            }
            ctx.body_gate = gate;
        }

        ctx.snapshot = Some(snap);
        Ok(())
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<bool> {
        let Some(snap) = ctx.snapshot.clone() else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "missing pinned RuntimeSnapshot in NginoraCtx",
            ));
        };

        let raw_uri = extract_raw_request_uri(session.req_header());
        let raw_host = extract_raw_host(session.req_header());
        ctx.raw_request_uri = raw_uri.clone();
        ctx.normalized_host = normalize_host(&raw_host);

        // ====================================================================
        // Sub-phase 2a: Pre-Routing Intercepts (ACME HTTP-01, PoW Verify, Stage-1 Reject)
        // ====================================================================

        // 2a.1 ACME HTTP-01 (`/.well-known/acme-challenge/<token>`) BEFORE redirects & Stage-2 WAF
        if raw_uri.starts_with(nginora_acme::ACME_HTTP01_PREFIX)
            && let Some(key_auth) = self.acme_http01.resolve_request_path(&raw_uri)
        {
            let sent = LocalResponseWriter::write_buffered(
                session,
                200,
                Some("application/octet-stream"),
                &[(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Bytes::copy_from_slice(key_auth.as_bytes()),
                &snap.global_response_policy,
                &|_| None,
            )
            .await?;
            ctx.local_status = Some(200);
            ctx.response_bytes_sent = sent as u64;
            return Ok(true);
        }

        // 2a.2 Stateless JS/PoW Challenge Verification (`POST /.nginora/challenge/verify`)
        let path_only = raw_uri.split_once('?').map_or(raw_uri.as_str(), |(p, _)| p);
        if path_only == CHALLENGE_VERIFY_PATH && session.req_header().method == http::Method::POST {
            // Local-only PoW endpoint (always returns `Ok(true)`).
            let mut form_buf = BytesMut::new();
            while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
                if form_buf.len().saturating_add(chunk.len()) > 8192 {
                    return self.emit_local_error(session, ctx, &snap, 413).await;
                }
                form_buf.extend_from_slice(&chunk);
            }
            let srv_idx = snap
                .router
                .virtual_host_router(&self.listener_key)
                .map(|vr| vr.match_host_fast(&raw_host).server_id.0 as usize)
                .unwrap_or(0);
            let loc_idx = nginora_waf::parse_verify_form_body(&form_buf).and_then(|parsed| {
                let rt_path = parsed
                    .return_to
                    .split_once('?')
                    .map_or(parsed.return_to.as_str(), |(p, _)| p);
                snap.router
                    .server(ServerId(u32::try_from(srv_idx).unwrap_or(0)))
                    .and_then(|s| s.location_router.match_location_fast(rt_path))
                    .map(|lm| lm.location_id.0 as usize)
            });
            let waf_pol = snap.waf.policy_for(srv_idx, loc_idx);
            let ua = session
                .req_header()
                .headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let client_ip = ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let is_https = self.is_tls || ctx.tls_meta.is_some();

            match snap.waf.verify_challenge_callback(
                waf_pol,
                client_ip,
                ua.as_deref(),
                &form_buf,
                is_https,
            ) {
                VerifyChallengeOutcome::Verified {
                    status,
                    redirect_location,
                    set_cookie_header,
                    ..
                } => {
                    let mut extra = Vec::with_capacity(3);
                    if let Ok(hv) = HeaderValue::from_str(&redirect_location) {
                        extra.push((header::LOCATION, hv));
                    }
                    if let Ok(hv) = HeaderValue::from_str(&set_cookie_header) {
                        extra.push((header::SET_COOKIE, hv));
                    }
                    extra.push((header::CACHE_CONTROL, HeaderValue::from_static("no-store")));
                    let sent = LocalResponseWriter::write_buffered(
                        session,
                        status,
                        Some("text/plain"),
                        &extra,
                        Bytes::new(),
                        &snap.global_response_policy,
                        &|_| None,
                    )
                    .await?;
                    ctx.local_status = Some(status);
                    ctx.response_bytes_sent = sent as u64;
                    return Ok(true);
                }
                VerifyChallengeOutcome::InvalidReturnTo => {
                    return self.emit_local_error(session, ctx, &snap, 400).await;
                }
                VerifyChallengeOutcome::InvalidOrExpiredToken
                | VerifyChallengeOutcome::InsufficientWork
                | VerifyChallengeOutcome::ReplayDetected => {
                    ctx.waf_action = WafAction::Block;
                    return self.emit_local_error(session, ctx, &snap, 403).await;
                }
            }
        }

        // 2a.3 Deferred Stage-1 rejection (`403` IP ban/ACL or `429` flood)
        if let Some(ref reject) = ctx.early_reject {
            let code = reject.http_status();
            ctx.waf_action = if code == 429 {
                WafAction::RateLimit
            } else {
                WafAction::Block
            };
            self.telemetry.metrics.record_waf_event(
                if code == 429 { "rate_limit" } else { "block" },
                "stage1",
                "ip_acl",
            );
            return self.emit_local_error(session, ctx, &snap, code).await;
        }

        // ====================================================================
        // Sub-phase 2b: Path Normalization, 5-Tier Routing, HTTP/2 421 Guard & Rewrite
        // ====================================================================

        let normalized = match normalize_request_uri(&raw_uri, snap.router.merge_slashes()) {
            Ok(n) => n,
            Err(_) => {
                return self.emit_local_error(session, ctx, &snap, 400).await;
            }
        };
        ctx.normalized_uri = normalized.uri;
        ctx.query_args = normalized.args;

        let vhost_router = snap
            .router
            .virtual_host_router(&self.listener_key)
            .or_else(|| {
                snap.router
                    .servers()
                    .first()
                    .and_then(|_| snap.router.virtual_host_router("0.0.0.0:80"))
            });

        let Some(vhost_router) = vhost_router else {
            return self.emit_local_error(session, ctx, &snap, 404).await;
        };

        let host_match = vhost_router.match_host(&raw_host);
        ctx.matched_server = Some(host_match.server_id);
        ctx.matched_server_name = host_match.matched_pattern.to_string();
        if !host_match.captures.is_empty() {
            ctx.vars.set_captures(host_match.captures);
        }
        for (k, v) in host_match.named_captures {
            ctx.vars.set_named_capture(&k, v);
        }

        let (Some(compiled_srv), Some(srv_ext)) = (
            snap.router.server(host_match.server_id),
            snap.server_ext(host_match.server_id),
        ) else {
            return self.emit_local_error(session, ctx, &snap, 500).await;
        };

        // RFC 9113 §9.1.1 HTTP/2 Connection Coalescing Guard (`421 Misdirected Request`)
        if session.as_downstream().is_http2()
            && let Some(ref tls_meta) = ctx.tls_meta
            && !tls_meta
                .handshake_verify_client_policy
                .eq_ignore_ascii_case(&srv_ext.verify_client_policy)
        {
            return self.emit_local_error(session, ctx, &snap, 421).await;
        }

        let req_headers_owned = collect_request_headers(session.req_header());
        let mut uri_rewritten_by_break;
        let mut uri_rewritten_by_last = false;
        let mut named_target: Option<String> = None;
        let mut internal_redirects = 0_u8;

        // Server-level `set` / `if` / `rewrite` / `return`
        {
            let pre_uri = ctx.normalized_uri.clone();
            let pre_args = ctx.query_args.clone();
            let (new_uri, new_args, srv_phase) = {
                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                let srv_phase = compiled_srv.rewrite_phase.execute(&mut var_eng);
                (
                    var_eng.current_uri().to_owned(),
                    var_eng.current_args().to_owned(),
                    srv_phase,
                )
            };
            if new_uri != pre_uri || new_args != pre_args || srv_phase.restart_location_match {
                uri_rewritten_by_last = true;
            }
            ctx.normalized_uri = new_uri;
            ctx.query_args = new_args;
            ctx.extra_add_headers.extend(srv_phase.extra_add_headers);
            ctx.extra_proxy_set_headers
                .extend(srv_phase.extra_proxy_set_headers);
            if let Some(m) = srv_phase.waf_mode_override {
                ctx.waf_mode_override = Some(m);
            }
            if let Some(ret) = srv_phase.return_action {
                return self.emit_return_action(session, ctx, &snap, ret).await;
            }
            uri_rewritten_by_break = srv_phase.uri_rewritten_by_break;
        }

        // Location matching loop with 10-hop internal redirect guard (`rewrite ... last;` / `error_page` / `try_files`)
        let (compiled_loc, route_ext) = loop {
            let loc_id = if let Some(ref named_key) = named_target.take() {
                let Some(named_match) = compiled_srv.location_router.match_named(named_key) else {
                    return self.emit_local_error(session, ctx, &snap, 404).await;
                };
                named_match.location_id
            } else {
                let Some(loc_match) = compiled_srv
                    .location_router
                    .match_location(&ctx.normalized_uri)
                else {
                    return self.emit_local_error(session, ctx, &snap, 404).await;
                };
                if !loc_match.captures.is_empty() {
                    ctx.vars.set_captures(loc_match.captures);
                }
                for (k, v) in loc_match.named_captures {
                    ctx.vars.set_named_capture(&k, v);
                }
                if !loc_match.route_params.is_empty() {
                    ctx.vars.set_route_params(loc_match.route_params);
                }
                loc_match.location_id
            };

            ctx.matched_location = Some(loc_id);
            let (Some(c_loc), Some(r_ext)) = (compiled_srv.location(loc_id), srv_ext.route(loc_id))
            else {
                return self.emit_local_error(session, ctx, &snap, 500).await;
            };

            // Enforce `internal;` directive: external clients cannot hit an internal location directly!
            if c_loc.internal && internal_redirects == 0 {
                return self.emit_local_error(session, ctx, &snap, 404).await;
            }

            let (new_uri, new_args, loc_phase) = {
                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                let loc_phase = c_loc.rewrite_phase.execute(&mut var_eng);
                (
                    var_eng.current_uri().to_owned(),
                    var_eng.current_args().to_owned(),
                    loc_phase,
                )
            };
            ctx.normalized_uri = new_uri;
            ctx.query_args = new_args;
            ctx.extra_add_headers.extend(loc_phase.extra_add_headers);
            ctx.extra_proxy_set_headers
                .extend(loc_phase.extra_proxy_set_headers);
            if let Some(m) = loc_phase.waf_mode_override {
                ctx.waf_mode_override = Some(m);
            }

            if let Some(ret) = loc_phase.return_action {
                // Consult `error_page` for local non-redirect error statuses (`>= 300`, e.g. `return 404;` / `return 418;`)
                if ret.status >= 300
                    && ret.location.is_none()
                    && let Some(ep) = Self::find_matching_error_page(&snap, ctx, ret.status)
                {
                    ctx.error_page_handled = true;
                    let final_code = ep.response_code.unwrap_or(ret.status);
                    if (ep.target.starts_with("http://") || ep.target.starts_with("https://"))
                        && let Ok(hv) = HeaderValue::from_str(&ep.target)
                    {
                        let redir_code = ep.response_code.unwrap_or(302);
                        let policy = Self::active_response_policy(&snap, ctx);
                        let sent = LocalResponseWriter::write_buffered(
                            session,
                            redir_code,
                            Some("text/html"),
                            &[(header::LOCATION, hv)],
                            Bytes::new(),
                            policy,
                            &|_| None,
                        )
                        .await?;
                        ctx.local_status = Some(redir_code);
                        ctx.response_bytes_sent = sent as u64;
                        return Ok(true);
                    }

                    internal_redirects = internal_redirects.saturating_add(1);
                    if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                        return self.emit_local_error(session, ctx, &snap, 500).await;
                    }
                    ctx.error_page_status_override = Some(final_code);
                    if ep.target.starts_with('@') {
                        named_target = Some(ep.target);
                    } else {
                        let (new_p, new_q) = ep
                            .target
                            .split_once('?')
                            .unwrap_or((ep.target.as_str(), ""));
                        ctx.normalized_uri = new_p.to_owned();
                        ctx.query_args = new_q.to_owned();
                        ctx.vars.set_uri(ctx.normalized_uri.clone());
                        ctx.vars.set_args(ctx.query_args.clone());
                        ctx.vars.invalidate_memo();
                        uri_rewritten_by_last = true;
                        uri_rewritten_by_break = false;
                    }
                    continue;
                }

                return self.emit_return_action(session, ctx, &snap, ret).await;
            }

            if loc_phase.restart_location_match {
                internal_redirects = internal_redirects.saturating_add(1);
                if internal_redirects >= MAX_INTERNAL_REDIRECTS {
                    return self.emit_local_error(session, ctx, &snap, 500).await;
                }
                uri_rewritten_by_last = true;
                uri_rewritten_by_break = false;
                continue;
            }

            if loc_phase.uri_rewritten_by_break {
                uri_rewritten_by_break = true;
            }

            break (c_loc, r_ext);
        };

        // Check `Content-Length` against effective `client_max_body_size` (`413 Content Too Large`)
        let declared_cl = parse_content_length_u64(session.req_header());
        if route_ext.client_max_body_size > 0
            && let Some(cl) = declared_cl
            && cl > route_ext.client_max_body_size
        {
            return self.emit_local_error(session, ctx, &snap, 413).await;
        }

        // ====================================================================
        // Sub-phase 2c: WAF Stage-2, Early Body Gate, Auth Subrequest & Mirror
        // ====================================================================

        let waf_policy = snap.waf.policy_for(
            host_match.server_id.0 as usize,
            Some(route_ext.waf_location_index),
        );

        // Re-evaluate exact scoped body gate against the final matched location's WAF config!
        let ct_hdr = session
            .req_header()
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let ce_hdr = session
            .req_header()
            .headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok());
        let scoped_gate = snap.waf.check_body_gate(
            waf_policy,
            session.req_header().method.as_str(),
            ct_hdr,
            ce_hdr,
            declared_cl,
        );
        ctx.body_gate = scoped_gate;

        match scoped_gate {
            BodyGateDecision::RejectPayloadTooLarge413 => {
                ctx.waf_action = WafAction::Block;
                return self.emit_local_error(session, ctx, &snap, 413).await;
            }
            BodyGateDecision::RejectUnsupportedMediaType415 => {
                ctx.waf_action = WafAction::Block;
                return self.emit_local_error(session, ctx, &snap, 415).await;
            }
            BodyGateDecision::InspectPlaintext {
                known_truncated, ..
            }
            | BodyGateDecision::InspectCompressed {
                known_truncated, ..
            } => {
                session.as_downstream_mut().enable_retry_buffering();
                if known_truncated {
                    ctx.waf_body_truncated = true;
                    self.telemetry
                        .metrics
                        .record_waf_body_truncated(&srv_ext.metrics_label, &compiled_loc.pattern);
                }
            }
            BodyGateDecision::SkipZeroCopy => {}
        }

        // Pre-populate Pingora's native `64 KiB` `FixedBuffer` retry buffer when a bounded
        // (`Content-Length <= 65,536`) inspectable body is present so Stage-2 WAF blocks SQLi/XSS/RCE
        // BEFORE `upstream_peer` opens any upstream socket (`06-waf-ratelimit-crs.yaml`), while clean
        // bodies replay automatically from `session.as_downstream().get_retry_buffer()` (`proxy_h1.rs:483`).
        let mut early_retry_bytes: Option<Bytes> = session.as_downstream().get_retry_buffer();
        if early_retry_bytes.is_none()
            && ctx.waf_mode_override != Some(WafMode::Off)
            && matches!(
                scoped_gate,
                BodyGateDecision::InspectPlaintext { .. }
                    | BodyGateDecision::InspectCompressed { .. }
            )
            && declared_cl.is_some_and(|cl| cl > 0 && cl <= PINGORA_RETRY_BUF_LIMIT as u64)
        {
            while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
                let _ = chunk;
                if session.as_downstream().retry_buffer_truncated() {
                    break;
                }
            }
            early_retry_bytes = session.as_downstream().get_retry_buffer();
        }

        let decompressed_early_body: Vec<u8>;
        let inspect_body_slice: Option<&[u8]> = match (&scoped_gate, &early_retry_bytes) {
            (BodyGateDecision::InspectPlaintext { buffer_limit, .. }, Some(raw_bytes)) => {
                ctx.body_waf_inspected = true;
                if raw_bytes.len() > *buffer_limit {
                    ctx.waf_body_truncated = true;
                }
                Some(
                    raw_bytes
                        .get(..(*buffer_limit).min(raw_bytes.len()))
                        .unwrap_or(raw_bytes),
                )
            }
            (BodyGateDecision::InspectCompressed { buffer_limit, .. }, Some(raw_bytes)) => {
                ctx.body_waf_inspected = true;
                match decompress_gzip_bounded(raw_bytes, *buffer_limit, MAX_DECOMPRESSION_RATIO) {
                    Ok(dec) => {
                        decompressed_early_body = dec;
                        Some(decompressed_early_body.as_slice())
                    }
                    Err(code) => {
                        ctx.waf_action = WafAction::Block;
                        return self.emit_local_error(session, ctx, &snap, code).await;
                    }
                }
            }
            _ => None,
        };

        let extra_hdr_refs: Vec<(&str, &str)> = req_headers_owned
            .iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("host")
                    && !k.eq_ignore_ascii_case("user-agent")
                    && !k.eq_ignore_ascii_case("cookie")
            })
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let ua_ref = session
            .req_header()
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        let cookie_ref = session
            .req_header()
            .headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok());

        let stage2 = snap.waf.evaluate_stage2(
            waf_policy,
            &Stage2Input {
                client_ip: ctx.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                custom_zone_keys: &[],
                request: RequestInspectionInput {
                    method: session.req_header().method.as_str(),
                    uri: &ctx.normalized_uri,
                    query: (!ctx.query_args.is_empty()).then_some(ctx.query_args.as_str()),
                    host: (!ctx.normalized_host.is_empty()).then_some(ctx.normalized_host.as_str()),
                    user_agent: ua_ref,
                    cookies: cookie_ref,
                    extra_headers: &extra_hdr_refs,
                    content_length: declared_cl,
                    body: inspect_body_slice,
                    body_truncated: ctx.waf_body_truncated,
                },
            },
        );

        let should_short_circuit = if ctx.waf_mode_override == Some(WafMode::Off) {
            stage2.action == WafAction::RateLimit
        } else {
            stage2.should_short_circuit()
        };
        let stage2_action_str = stage2.action_str();
        ctx.waf_action = stage2.action;
        ctx.waf_score = stage2.crs.total_score;
        ctx.conn_guards = stage2.conn_guards;

        for m in &stage2.crs.matches {
            let id_str = m.rule_id.to_string();
            let cat_str = format!("{:?}", m.category).to_ascii_lowercase();
            self.telemetry
                .metrics
                .record_waf_event(stage2_action_str, &id_str, &cat_str);
        }

        if should_short_circuit {
            if stage2.action == WafAction::RateLimit {
                for lr in &waf_policy.limit_reqs {
                    self.telemetry.metrics.record_ratelimit_rejection(&lr.zone);
                }
                let mut extra = Vec::new();
                if let Some(ra) = stage2.retry_after {
                    let secs = ra.as_secs().max(1).to_string();
                    if let Ok(hv) = HeaderValue::from_str(&secs) {
                        extra.push((header::RETRY_AFTER, hv));
                    }
                }
                let sent = LocalResponseWriter::write_buffered(
                    session,
                    stage2.http_status,
                    Some("text/html"),
                    &extra,
                    Bytes::from_static(
                        b"<html><body><h1>429 Too Many Requests</h1></body></html>\n",
                    ),
                    &route_ext.response_policy,
                    &|_| None,
                )
                .await?;
                ctx.local_status = Some(stage2.http_status);
                ctx.response_bytes_sent = sent as u64;
                return Ok(true);
            }

            if let Some(page) = stage2.challenge_page {
                let sent = LocalResponseWriter::write_buffered(
                    session,
                    page.status,
                    Some("text/html; charset=utf-8"),
                    &[(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                    Bytes::from(page.html),
                    &route_ext.response_policy,
                    &|_| None,
                )
                .await?;
                ctx.local_status = Some(page.status);
                ctx.response_bytes_sent = sent as u64;
                return Ok(true);
            }

            return self
                .emit_local_error(session, ctx, &snap, stage2.http_status)
                .await;
        }

        if !stage2.pacing_sleep.is_zero() {
            tokio::time::sleep(stage2.pacing_sleep).await;
        }

        // 2c.3 Optional `auth_request` async subrequest
        if let Some(ref auth_cfg) = route_ext.auth_request
            && let Some(ref auth_uri) = auth_cfg.uri
            && let Some(deny_status) = self
                .execute_auth_subrequest(
                    session,
                    ctx,
                    &snap,
                    host_match.server_id,
                    auth_uri,
                    &auth_cfg.set_vars,
                )
                .await?
        {
            return self
                .emit_local_error(session, ctx, &snap, deny_status)
                .await;
        }

        // 2c.4 Optional non-blocking `mirror` shadow traffic dispatch
        if let Some(ref mirror_cfg) = route_ext.mirror {
            let hdr_clones: Vec<(HeaderName, HeaderValue)> = session
                .req_header()
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for target_uri in &mirror_cfg.uris {
                let task = MirrorTask {
                    target_uri: target_uri.clone(),
                    method: session.req_header().method.clone(),
                    headers: hdr_clones.clone(),
                    body: if mirror_cfg.mirror_request_body {
                        early_retry_bytes.clone()
                    } else {
                        None
                    },
                };
                if self.mirror_tx.try_send(task).is_err() {
                    self.telemetry.metrics.record_mirror_dropped(target_uri);
                }
            }
        }

        // ====================================================================
        // Sub-phase 2d: FastCGI, Static Files (`root`/`alias`/`try_files`), or Proxy
        // ====================================================================

        // 2d.1 Pure-Rust FastCGI (`fastcgi_pass`)
        if let Some(ref fcgi) = route_ext.fastcgi {
            return self
                .execute_fastcgi_handler(session, ctx, &snap, route_ext, fcgi)
                .await;
        }

        // 2d.2 Static file serving (`root` / `alias` / `try_files`) when no upstream proxy is configured
        let active_proxy_pass = compiled_loc
            .proxy_pass
            .as_ref()
            .or(compiled_loc.grpc_pass.as_ref());

        if active_proxy_pass.is_none() {
            let req_id_str = ctx.request_id.as_str().to_owned();
            let uri_copy = ctx.normalized_uri.clone();
            let args_copy = ctx.query_args.clone();
            let is_args = if args_copy.is_empty() { "" } else { "?" };

            let outcome = StaticFileHandler::serve(
                session,
                &StaticServeParams {
                    normalized_uri: &uri_copy,
                    location_prefix: &compiled_loc.pattern,
                    cfg: &route_ext.static_files,
                    mime_types: &snap.config.http.mime_types,
                    default_type: &snap.config.http.default_type,
                    policy: &route_ext.response_policy,
                },
                &|var| match var {
                    "uri" => Some(Cow::Borrowed(uri_copy.as_str())),
                    "args" | "query_string" => Some(Cow::Borrowed(args_copy.as_str())),
                    "is_args" => Some(Cow::Borrowed(is_args)),
                    "request_id" => Some(Cow::Borrowed(req_id_str.as_str())),
                    _ => None,
                },
            )
            .await?;

            match outcome {
                StaticOutcome::Served { status, bytes_sent } => {
                    ctx.local_status = Some(status);
                    ctx.response_bytes_sent = bytes_sent as u64;
                    return Ok(true);
                }
                StaticOutcome::InternalRedirect(target) => {
                    // `try_files` fallback to `@named` location or internal URI
                    if target.starts_with('@')
                        && let Some(named_match) = compiled_srv.location_router.match_named(&target)
                        && let Some(n_loc) = compiled_srv.location(named_match.location_id)
                        && let Some(n_ext) = srv_ext.route(named_match.location_id)
                    {
                        ctx.matched_location = Some(named_match.location_id);
                        if let Some(ref fcgi) = n_ext.fastcgi {
                            return self
                                .execute_fastcgi_handler(session, ctx, &snap, n_ext, fcgi)
                                .await;
                        }
                        if let Some(pp) = n_loc.proxy_pass.as_ref().or(n_loc.grpc_pass.as_ref()) {
                            let resolved = {
                                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
                                let mut var_eng = VarEngine::new(
                                    snap.router.var_tables(),
                                    &var_ctx,
                                    &mut ctx.vars,
                                );
                                ProxyPassRewriter::rewrite(
                                    pp,
                                    &ctx.raw_request_uri,
                                    &mut var_eng,
                                    false,
                                )
                            };
                            ctx.rewritten_uri = Some(resolved.upstream_uri.clone());
                            ctx.upstream_id = n_ext.upstream_id;
                            ctx.resolved_proxy_pass = Some(resolved);
                            ctx.unbuffered_stream = !n_ext.proxy_buffering;
                            return Ok(false);
                        }
                    }
                    return self.emit_local_error(session, ctx, &snap, 404).await;
                }
                StaticOutcome::NotConfigured => {
                    return self.emit_local_error(session, ctx, &snap, 404).await;
                }
            }
        }

        // 2d.3 Upstream Proxy (`proxy_pass` / `grpc_pass`) -> compute target & URI, return `Ok(false)`!
        if let Some(pp) = active_proxy_pass {
            let effective_raw_uri = if uri_rewritten_by_last {
                format_rewritten_raw_uri(&ctx.normalized_uri, &ctx.query_args)
            } else {
                ctx.raw_request_uri.clone()
            };
            let (resolved, cache_key) = {
                let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
                let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                let resolved = ProxyPassRewriter::rewrite(
                    pp,
                    &effective_raw_uri,
                    &mut var_eng,
                    uri_rewritten_by_break,
                );
                let cache_key = route_ext
                    .cache_key_template
                    .as_ref()
                    .map(|key_tpl| var_eng.render_string(key_tpl));
                (resolved, cache_key)
            };
            ctx.rewritten_uri = Some(resolved.upstream_uri.clone());
            ctx.upstream_id = route_ext.upstream_id;
            ctx.resolved_proxy_pass = Some(resolved);
            ctx.unbuffered_stream = !route_ext.proxy_buffering;
            ctx.valid_h1_upgrade_requested =
                route_ext.allow_h1_upgrade && session.as_downstream().is_upgrade_req();
            if cache_key.is_some() {
                ctx.cache_raw_key = cache_key;
            }
        }

        Ok(false)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(ref snap) = ctx.snapshot else {
            return Ok(());
        };
        let Some(chunk) = body.as_ref() else {
            return Ok(());
        };

        ctx.body_bytes_received = ctx.body_bytes_received.saturating_add(chunk.len() as u64);

        let route_ext = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        // 1. Streaming `client_max_body_size` enforcement for chunked requests without `Content-Length`
        if let Some(r_ext) = route_ext
            && r_ext.client_max_body_size > 0
            && ctx.body_bytes_received > r_ext.client_max_body_size
        {
            *body = None;
            return Err(Error::explain(
                ErrorType::HTTPStatus(413),
                "chunked request body exceeded client_max_body_size",
            ));
        }

        // 2. Streaming WAF prefix inspection when body was not already evaluated in `get_retry_buffer()`
        if !ctx.body_waf_inspected {
            match ctx.body_gate {
                BodyGateDecision::SkipZeroCopy
                | BodyGateDecision::RejectPayloadTooLarge413
                | BodyGateDecision::RejectUnsupportedMediaType415 => {}
                BodyGateDecision::InspectPlaintext { buffer_limit, .. }
                | BodyGateDecision::InspectCompressed { buffer_limit, .. } => {
                    let remaining_cap = buffer_limit.saturating_sub(ctx.body_waf_buffer.len());
                    if remaining_cap > 0 {
                        let take_len = chunk.len().min(remaining_cap);
                        if let Some(prefix) = chunk.get(..take_len) {
                            ctx.body_waf_buffer.extend_from_slice(prefix);
                        }
                    }
                    if chunk.len() > remaining_cap && !ctx.waf_body_truncated {
                        ctx.waf_body_truncated = true;
                        if let (Some(sid), Some(lid)) = (ctx.matched_server, ctx.matched_location)
                            && let (Some(s_ext), Some(c_srv)) =
                                (snap.server_ext(sid), snap.router.server(sid))
                            && let Some(c_loc) = c_srv.location(lid)
                        {
                            self.telemetry
                                .metrics
                                .record_waf_body_truncated(&s_ext.metrics_label, &c_loc.pattern);
                        }
                    }

                    if end_of_stream || ctx.body_waf_buffer.len() >= buffer_limit {
                        ctx.body_waf_inspected = true;
                        let waf_pol = snap.waf.policy_for(
                            ctx.matched_server.map_or(0, |s| s.0 as usize),
                            route_ext.map(|r| r.waf_location_index),
                        );

                        let payload_cow: Cow<'_, [u8]> = if matches!(
                            ctx.body_gate,
                            BodyGateDecision::InspectCompressed { .. }
                        ) {
                            match decompress_gzip_bounded(
                                &ctx.body_waf_buffer,
                                buffer_limit,
                                MAX_DECOMPRESSION_RATIO,
                            ) {
                                Ok(decompressed) => Cow::Owned(decompressed),
                                Err(code) => {
                                    *body = None;
                                    return Err(Error::explain(
                                        ErrorType::HTTPStatus(code),
                                        "compressed request body exceeded zip-bomb ratio limit",
                                    ));
                                }
                            }
                        } else {
                            Cow::Borrowed(&ctx.body_waf_buffer)
                        };

                        let eval = waf_pol.crs.evaluate(
                            &RequestInspectionInput {
                                method: session.req_header().method.as_str(),
                                uri: &ctx.normalized_uri,
                                query: None,
                                host: None,
                                user_agent: None,
                                cookies: None,
                                extra_headers: &[],
                                content_length: Some(ctx.body_bytes_received),
                                body: Some(&payload_cow),
                                body_truncated: ctx.waf_body_truncated,
                            },
                            waf_pol.config.anomaly_threshold,
                        );
                        ctx.waf_score = ctx.waf_score.saturating_add(eval.total_score);
                        if eval.threshold_exceeded
                            && matches!(
                                waf_pol.config.mode,
                                nginora_config::WafMode::Block | nginora_config::WafMode::Challenge
                            )
                        {
                            ctx.waf_action = WafAction::Block;
                            *body = None;
                            return Err(Error::explain(
                                ErrorType::HTTPStatus(403),
                                "WAF CRS body signature matched",
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    #[cfg(feature = "cache")]
    fn request_cache_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(ref snap) = ctx.snapshot else {
            return Ok(());
        };
        let Some(route_ext) = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
        else {
            return Ok(());
        };
        let Some(ref zone) = route_ext.cache_zone else {
            return Ok(());
        };

        let method = &session.req_header().method;
        if method != http::Method::GET && method != http::Method::HEAD {
            ctx.cache_status = CacheStatus::Bypass;
            return Ok(());
        }
        if let Some(ref raw_key) = ctx.cache_raw_key
            && zone.is_key_purged(raw_key)
        {
            ctx.cache_status = CacheStatus::Miss;
            return Ok(());
        }

        ctx.cache_status = CacheStatus::Miss;
        session
            .cache
            .enable(zone.storage, None, None, zone.cache_lock, None);
        Ok(())
    }

    #[cfg(feature = "cache")]
    fn cache_key_callback(
        &self,
        session: &Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<pingora_cache::CacheKey> {
        let raw_key = ctx
            .cache_raw_key
            .clone()
            .unwrap_or_else(|| session.req_header().uri.to_string());
        if let Some(ref snap) = ctx.snapshot
            && let Some(route_ext) = ctx
                .matched_server
                .and_then(|sid| snap.server_ext(sid))
                .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
            && let Some(ref zone) = route_ext.cache_zone
        {
            return Ok(zone.build_cache_key(&raw_key));
        }
        Ok(pingora_cache::CacheKey::new(
            format!("7:default:0:{raw_key}"),
            "default",
        ))
    }

    #[cfg(feature = "cache")]
    async fn cache_hit_filter(
        &self,
        _session: &mut Session,
        _meta: &pingora_cache::CacheMeta,
        _hit_handler: &mut pingora_cache::HitHandler,
        is_fresh: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Option<pingora_cache::ForcedFreshness>> {
        ctx.cache_status = if is_fresh {
            CacheStatus::Hit
        } else {
            CacheStatus::Stale
        };
        Ok(None)
    }

    #[cfg(feature = "cache")]
    fn response_cache_filter(
        &self,
        _session: &Session,
        resp: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<pingora_cache::RespCacheable> {
        let Some(ref snap) = ctx.snapshot else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::NeverEnabled,
            ));
        };
        let Some(route_ext) = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
        else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::NeverEnabled,
            ));
        };
        let Some(ref zone) = route_ext.cache_zone else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::NeverEnabled,
            ));
        };

        let status = resp.status.as_u16();
        let Some(ttl) = resolve_cache_ttl(status, &route_ext.cache_valid) else {
            return Ok(pingora_cache::RespCacheable::Uncacheable(
                pingora_cache::NoCacheReason::OriginNotCache,
            ));
        };

        if let Some(ref raw_key) = ctx.cache_raw_key {
            zone.record_admitted_key(raw_key);
        }

        let now = SystemTime::now();
        let fresh_until = now + ttl;
        let stale_err_secs = if route_ext.cache_use_stale.is_empty() {
            0
        } else {
            300
        };
        let meta = pingora_cache::CacheMeta::new(
            fresh_until,
            now,
            stale_err_secs,
            stale_err_secs,
            resp.clone(),
        );
        Ok(pingora_cache::RespCacheable::Cacheable(meta))
    }

    #[cfg(feature = "cache")]
    fn should_serve_stale(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
        error: Option<&Error>,
    ) -> bool {
        let Some(ref snap) = ctx.snapshot else {
            return false;
        };
        let Some(route_ext) = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
        else {
            return false;
        };
        if route_ext.cache_use_stale.is_empty() {
            return false;
        }
        let conds = &route_ext.cache_use_stale;
        match error {
            None => conds.iter().any(|c| c == "updating"),
            Some(err) => match err.etype() {
                ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => {
                    conds.iter().any(|c| c == "timeout")
                }
                ErrorType::HTTPStatus(500) => conds.iter().any(|c| c == "http_500"),
                ErrorType::HTTPStatus(502) => conds.iter().any(|c| c == "http_502"),
                ErrorType::HTTPStatus(503) => conds.iter().any(|c| c == "http_503"),
                ErrorType::HTTPStatus(504) => conds.iter().any(|c| c == "http_504"),
                _ => conds.iter().any(|c| c == "error"),
            },
        }
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Box<HttpPeer>> {
        // Release any previous attempt's active connection guard before selecting a retry peer.
        ctx.active_upstream_conn = None;

        let Some(ref snap) = ctx.snapshot else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "missing RuntimeSnapshot in upstream_peer",
            ));
        };
        let Some(ref resolved) = ctx.resolved_proxy_pass else {
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                "no upstream target resolved for location",
            ));
        };

        let route_ext = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        let tls = resolved.scheme.is_tls();
        let default_port: u16 = if tls { 443 } else { 80 };

        // Resolve dense `UpstreamId` (either pre-resolved at compile time, or looked up for variable `$backend`)
        let pool_id = ctx
            .upstream_id
            .or_else(|| snap.upstream_ids_by_name.get(&resolved.authority).copied());

        let (peer_sock, sni_host) = if let Some(uid) = pool_id
            && let Some(pool) = snap.upstream(uid)
        {
            ctx.upstream_name = Some(pool.name.clone());
            let hash_key_owned: Option<String> = match &pool.algorithm {
                nginora_config::LbAlgorithm::Hash { key, .. } => Some(key.clone()),
                _ => None,
            };
            let select_in = PeerSelectInput {
                client_ip: ctx.client_ip,
                hash_key: hash_key_owned.as_deref().map(str::as_bytes),
                attempted_addrs: &ctx.upstream_addrs,
            };

            let Some(conn_guard) = pool.select_peer(&select_in) else {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "no healthy upstream peers available",
                ));
            };

            let Some(sock) = conn_guard.peer().socket_addr.clone() else {
                return Err(Error::explain(
                    ErrorType::HTTPStatus(502),
                    "selected upstream peer has unresolved address",
                ));
            };
            let addr_label = conn_guard.peer().addr_str.clone();
            ctx.upstream_addrs.push(addr_label);
            ctx.active_upstream_conn = Some(conn_guard);

            let sni = route_ext
                .and_then(|r| r.proxy_ssl.name.clone())
                .unwrap_or_else(|| resolved.authority.clone());
            (sock, sni)
        } else {
            // Direct literal `ip:port` / `unix:/path` OR dynamic DNS hostname (`Case 16` with SSRF guard!)
            ctx.upstream_name = Some(resolved.authority.clone());
            let (parsed_sock, _) = parse_peer_socket_addr(&resolved.authority);
            if let Some(sock) = parsed_sock {
                if resolved.is_dynamic_host
                    && let PingoraSocketAddr::Inet(inet) = &sock
                    && crate::upstream::check_ssrf_cidrs(
                        &resolved.authority,
                        inet.ip(),
                        &snap.upstream_deny_cidrs,
                    )
                    .is_err()
                {
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(502),
                        "dynamic proxy_pass target denied by upstream_deny_cidrs",
                    ));
                }
                ctx.upstream_addrs.push(resolved.authority.clone());
                let host_only = resolved
                    .authority
                    .rsplit_once(':')
                    .map_or(resolved.authority.as_str(), |(h, _)| h);
                (sock, host_only.to_owned())
            } else {
                let (host_part, port_part) =
                    split_authority_host_port(&resolved.authority, default_port);
                let deny_slice: &[ipnet::IpNet] = if resolved.is_dynamic_host {
                    &snap.upstream_deny_cidrs
                } else {
                    &[]
                };
                let (ips, _) = snap
                    .dns_resolver
                    .resolve_host(&host_part, deny_slice)
                    .await
                    .map_err(|_| {
                        self.telemetry
                            .metrics
                            .record_dns_lookup_error(&resolved.authority);
                        Error::explain(
                            ErrorType::HTTPStatus(502),
                            "dynamic upstream DNS resolution or SSRF check failed",
                        )
                    })?;
                let Some(&first_ip) = ips.first() else {
                    return Err(Error::explain(
                        ErrorType::HTTPStatus(502),
                        "DNS returned empty address list",
                    ));
                };
                let inet = InetSocketAddr::new(first_ip, port_part);
                ctx.upstream_addrs.push(inet.to_string());
                (PingoraSocketAddr::Inet(inet), host_part)
            }
        };

        ctx.upstream_tries = ctx.upstream_tries.saturating_add(1);
        ctx.upstream_start = Some(Instant::now());

        let mut peer = HttpPeer::new(peer_sock, tls, sni_host);
        if let Some(r_ext) = route_ext {
            peer.options.connection_timeout = Some(r_ext.connect_timeout);
            peer.options.read_timeout = Some(r_ext.read_timeout);
            peer.options.write_timeout = Some(r_ext.write_timeout);
            peer.options.verify_cert = r_ext.proxy_ssl.verify;
            peer.options.verify_hostname = r_ext.proxy_ssl.verify && r_ext.proxy_ssl.server_name;
            if r_ext.upstream_h2 {
                peer.options.alpn = ALPN::H2;
            } else {
                peer.options.alpn = ALPN::H1;
            }
        }
        if let Some(uid) = pool_id
            && let Some(pool) = snap.upstream(uid)
            && let Some(ka_idle) = pool.config.keepalive_timeout
        {
            peer.options.idle_timeout = Some(ka_idle.as_duration());
        }

        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(ref snap) = ctx.snapshot else {
            return Ok(());
        };

        // 1. Apply 16-case `proxy_pass` URI transformation
        if let Some(ref uri_bytes) = ctx.rewritten_uri
            && let Ok(parsed_uri) = http::Uri::try_from(uri_bytes.as_ref())
        {
            upstream_request.set_uri(parsed_uri);
        }

        // 2. Strip RFC 9110 hop-by-hop headers (preserving `Upgrade` ONLY when `ctx.valid_h1_upgrade_requested`!)
        for hop in [
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
        ] {
            upstream_request.remove_header(hop);
        }
        if !ctx.valid_h1_upgrade_requested {
            upstream_request.remove_header(&header::UPGRADE);
            upstream_request.remove_header(&header::CONNECTION);
        }

        // 3. Default `Host` to upstream authority unless overridden by `proxy_set_header Host ...`
        if let Some(ref resolved) = ctx.resolved_proxy_pass {
            let _ = upstream_request.insert_header(header::HOST, &resolved.authority);
        }

        // 4. Apply `proxy_set_header` templates (static zero-alloc `HeaderValue` clone vs dynamic `VarEngine`)
        if let (Some(sid), Some(lid)) = (ctx.matched_server, ctx.matched_location)
            && let Some(c_srv) = snap.router.server(sid)
            && let Some(c_loc) = c_srv.location(lid)
        {
            let extra_proxy_templates = ctx.extra_proxy_set_headers.clone();
            let req_headers_owned = collect_request_headers(session.req_header());
            let var_ctx = make_var_ctx!(self, session, ctx, &req_headers_owned);
            let mut var_eng = VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
            let mut scratch = BytesMut::with_capacity(64);

            for tmpl in c_loc
                .proxy_set_headers
                .iter()
                .chain(extra_proxy_templates.iter())
            {
                match tmpl {
                    HeaderTemplate::Static { name, value, .. } => {
                        if value.is_empty() {
                            upstream_request.remove_header(name);
                        } else {
                            let _ = upstream_request.insert_header(name.clone(), value.clone());
                        }
                    }
                    HeaderTemplate::Dynamic { name, template, .. } => {
                        scratch.clear();
                        var_eng.render_into(template, &mut scratch);
                        if scratch.is_empty() {
                            upstream_request.remove_header(name);
                        } else if let Ok(hv) = HeaderValue::from_bytes(&scratch) {
                            let _ = upstream_request.insert_header(name.clone(), hv);
                        }
                    }
                }
            }
        }

        // 5. Inject `$request_id` and W3C `traceparent` / `tracestate`
        if !upstream_request.headers.contains_key("x-request-id") {
            let _ = upstream_request.insert_header("x-request-id", ctx.request_id.as_str());
        }
        if let Some(ref tp) = ctx.traceparent_out {
            let _ = upstream_request.insert_header(TRACEPARENT_HEADER, tp.as_str());
        }
        if let Some(ref ts) = ctx.tracestate_out {
            let _ = upstream_request.insert_header(TRACESTATE_HEADER, ts.as_str());
        }

        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        if let Some(started) = ctx.upstream_start {
            ctx.upstream_elapsed = Some(started.elapsed());
        }

        let status = upstream_response.status.as_u16();
        ctx.upstream_statuses.push(status);

        // CVE-2026-2833 / RUSTSEC-2026-0033 Strict Upgrade Defense:
        // An upstream `101 Switching Protocols` response is ONLY permitted when downstream sent
        // an authorized HTTP/1.1 `Upgrade` request AND upstream includes `Upgrade` + `Connection: upgrade`.
        if status == 101 {
            let has_upgrade_hdr = upstream_response.headers.contains_key(header::UPGRADE);
            let conn_is_upgrade = upstream_response
                .headers
                .get(header::CONNECTION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| {
                    s.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                });
            if !ctx.valid_h1_upgrade_requested || !has_upgrade_hdr || !conn_is_upgrade {
                return Err(Error::explain(
                    ErrorType::InvalidHTTPHeader,
                    "rejected unsolicited or malformed upstream 101 Switching Protocols response (CVE-2026-2833)",
                ));
            }
        } else {
            // Strip any rogue `Upgrade` header on non-101 responses so downstream never misinterprets framing.
            upstream_response.remove_header(&header::UPGRADE);
        }

        let Some(ref snap) = ctx.snapshot else {
            return Ok(());
        };
        let route_ext = ctx
            .matched_server
            .and_then(|sid| snap.server_ext(sid))
            .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)));

        // Record passive upstream health outcome
        if let Some(ref conn_guard) = ctx.active_upstream_conn {
            let is_fail_status =
                route_ext.is_some_and(|r| r.retry_policy.should_retry_status(status));
            if is_fail_status {
                conn_guard.peer().record_passive_failure();
            } else if status < 500 {
                conn_guard.peer().record_passive_success();
            }
        }

        if let Some(r_ext) = route_ext {
            // SSE / `X-Accel-Buffering: no` detection for zero-buffer immediate streaming
            if upstream_response
                .headers
                .get("x-accel-buffering")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
            {
                ctx.unbuffered_stream = true;
            }
            if upstream_response
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"))
            {
                ctx.unbuffered_stream = true;
            }

            // Apply `proxy_hide_header` (unless explicitly whitelisted in `proxy_pass_header`)
            for hidden in r_ext.hide_headers.iter() {
                if !r_ext.pass_headers.contains(hidden) {
                    upstream_response.remove_header(hidden);
                }
            }

            // Apply `proxy_redirect` on `Location` response headers
            if !r_ext.proxy_redirects.is_empty()
                && let Some(loc_val) = upstream_response.headers.get(header::LOCATION).cloned()
                && let Ok(loc_str) = loc_val.to_str()
            {
                for (from, to) in r_ext.proxy_redirects.iter() {
                    if from == "off" {
                        break;
                    }
                    if let Some(rest) = loc_str.strip_prefix(from.as_str()) {
                        let rewritten = format!("{to}{rest}");
                        let _ = upstream_response.insert_header(header::LOCATION, &rewritten);
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(snap) = ctx.snapshot.clone() else {
            return Ok(());
        };

        // Apply `error_page` status override if we entered this upstream via an `error_page` `@named` redirect!
        if let Some(override_code) = ctx.error_page_status_override
            && let Ok(sc) = http::StatusCode::from_u16(override_code)
        {
            let _ = upstream_response.set_status(sc);
        }

        // `proxy_intercept_errors on;`: remap upstream `>= 300` status codes matching `error_page`
        let upstream_code = upstream_response.status.as_u16();
        if upstream_code >= 300
            && !ctx.error_page_handled
            && let Some(sid) = ctx.matched_server
            && let Some(srv_ext) = snap.server_ext(sid)
            && let Some(route_ext) = ctx.matched_location.and_then(|lid| srv_ext.route(lid))
            && route_ext.proxy_intercept_errors
            && let Some(ep) = Self::find_matching_error_page(&snap, ctx, upstream_code)
            && let Some(c_srv) = snap.router.server(sid)
        {
            let target_loc_id = if ep.target.starts_with('@') {
                c_srv
                    .location_router
                    .match_named(&ep.target)
                    .map(|m| m.location_id)
            } else {
                let (p, _) = ep
                    .target
                    .split_once('?')
                    .unwrap_or((ep.target.as_str(), ""));
                c_srv
                    .location_router
                    .match_location(p)
                    .map(|m| m.location_id)
            };
            if let Some(tid) = target_loc_id
                && let Some(target_loc) = c_srv.location(tid)
            {
                ctx.error_page_handled = true;
                ctx.matched_location = Some(tid);
                let final_code = ep.response_code.unwrap_or(upstream_code);
                let phase = {
                    let var_ctx = make_var_ctx!(self, session, ctx, &[]);
                    let mut var_eng =
                        VarEngine::new(snap.router.var_tables(), &var_ctx, &mut ctx.vars);
                    target_loc.rewrite_phase.execute(&mut var_eng)
                };
                ctx.extra_add_headers.extend(phase.extra_add_headers);
                if let Some(mut ret) = phase.return_action {
                    ret.status = if ep.response_code.is_some() {
                        final_code
                    } else {
                        ret.status
                    };
                    if let Ok(sc) = http::StatusCode::from_u16(ret.status) {
                        let _ = upstream_response.set_status(sc);
                    }
                    upstream_response.remove_header("transfer-encoding");
                    upstream_response.remove_header(&header::CONTENT_ENCODING);
                    if let Some(ref loc_url) = ret.location {
                        let _ = upstream_response.insert_header(header::LOCATION, loc_url);
                    }
                    let new_body = Bytes::from(ret.body.unwrap_or_default());
                    if !new_body.is_empty() {
                        let _ = upstream_response
                            .insert_header(header::CONTENT_TYPE, &snap.config.http.default_type);
                    }
                    let _ = upstream_response.set_content_length(new_body.len());
                    ctx.intercepted_error_active = true;
                    ctx.intercepted_error_body = Some(new_body);
                }
            }
        }

        let policy = Self::active_response_policy(&snap, ctx);
        let cache_hdr = ctx.cache_status.as_header_str();

        // Record cache metric if caching was active on this request
        if let Some(cs_str) = cache_hdr
            && let Some(route_ext) = ctx
                .matched_server
                .and_then(|sid| snap.server_ext(sid))
                .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
            && let Some(ref zone) = route_ext.cache_zone
        {
            self.telemetry
                .metrics
                .record_cache_request(&zone.name, cs_str);
        }

        let dyn_vars = self.resolve_dynamic_policy_vars(session, ctx, &snap, policy);
        let status_str = upstream_response.status.as_u16().to_string();
        let cache_status_str = cache_hdr.unwrap_or("");
        let up_addr_str = ctx.upstream_addrs.last().cloned().unwrap_or_default();

        let mut scratch = String::new();
        policy.apply_headers(
            upstream_response,
            cache_hdr,
            &mut scratch,
            &|var| match var {
                "status" => Some(Cow::Borrowed(status_str.as_str())),
                "upstream_cache_status" => Some(Cow::Borrowed(cache_status_str)),
                "upstream_addr" => Some(Cow::Borrowed(up_addr_str.as_str())),
                _ => dyn_vars
                    .iter()
                    .find(|(k, _)| k == var)
                    .map(|(_, v)| Cow::Borrowed(v.as_str())),
            },
        );
        for (k, v) in
            self.eval_extra_add_headers(session, ctx, &snap, upstream_response.status.as_u16())
        {
            let _ = upstream_response.append_header(k, v);
        }

        if !ctx.unbuffered_stream
            && !ctx.intercepted_error_active
            && upstream_response.status.as_u16() != 101
        {
            let known_cl = upstream_response
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok());
            let accept_enc = session
                .req_header()
                .headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok());

            ctx.stream_compressor = policy
                .negotiate_compression(upstream_response, accept_enc, known_cl)
                .and_then(|enc| StreamCompressor::new(enc, policy.compression.gzip_comp_level));
        }

        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Option<Duration>> {
        if ctx.intercepted_error_active {
            if let Some(payload) = ctx.intercepted_error_body.take() {
                ctx.response_bytes_sent = payload.len() as u64;
                *body = Some(payload);
            } else {
                *body = Some(Bytes::new());
            }
            return Ok(None);
        }
        if let Some(ref mut compressor) = ctx.stream_compressor {
            let raw = body.as_deref().unwrap_or(&[]);
            let encoded = compressor.encode_chunk(raw, end_of_stream);
            ctx.response_bytes_sent = ctx.response_bytes_sent.saturating_add(encoded.len() as u64);
            *body = (!encoded.is_empty() || end_of_stream).then_some(encoded);
        } else if let Some(ref chunk) = *body {
            ctx.response_bytes_sent = ctx.response_bytes_sent.saturating_add(chunk.len() as u64);
        }
        Ok(None)
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if let Some(ref conn_guard) = ctx.active_upstream_conn {
            conn_guard.peer().record_passive_failure();
        }
        ctx.active_upstream_conn = None;

        let can_retry = evaluate_retry_eligibility(session, ctx, &e);
        e.set_retry(can_retry);
        e
    }

    fn error_while_proxy(
        &self,
        _peer: &HttpPeer,
        session: &mut Session,
        mut e: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        if e.esource() == &ErrorSource::Upstream
            && let Some(ref conn_guard) = ctx.active_upstream_conn
        {
            conn_guard.peer().record_passive_failure();
        }
        ctx.active_upstream_conn = None;

        if session.response_written().is_some() {
            // Never retry after response headers have started flushing downstream!
            e.set_retry(false);
            return e;
        }

        let eligible = evaluate_retry_eligibility(session, ctx, &e);
        if !eligible {
            e.set_retry(false);
        } else if client_reused {
            e.set_retry(true);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        e
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        ctx.active_upstream_conn = None;

        let code: u16 = match e.etype() {
            ErrorType::HTTPStatus(c) => *c,
            ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => {
                if e.esource() == &ErrorSource::Downstream {
                    408
                } else {
                    504
                }
            }
            ErrorType::InvalidHTTPHeader => {
                if e.esource() == &ErrorSource::Downstream {
                    400
                } else {
                    502
                }
            }
            ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed
                if e.esource() == &ErrorSource::Downstream =>
            {
                0
            }
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => 400,
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };

        if code > 0 && session.response_written().is_none() {
            if let Some(snap) = ctx.snapshot.clone() {
                let _ = self.emit_local_error(session, ctx, &snap, code).await;
            } else {
                let _ = session.respond_error(code).await;
            }
        }

        FailToProxy {
            error_code: if code == 0 { 499 } else { code },
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        // Drop active connection & rate/flood RAII guards promptly.
        ctx.active_upstream_conn = None;
        ctx.conn_guards.clear();
        ctx.flood_guard = None;

        if ctx.conn_counted {
            ctx.conn_counted = false;
            self.active_requests.fetch_sub(1, Ordering::Relaxed);
            self.telemetry
                .metrics
                .dec_connections_active(&self.listener_key);
        }

        let elapsed = ctx.started_at.elapsed();
        let final_status = session
            .response_written()
            .map(|r| r.status.as_u16())
            .or(ctx.local_status)
            .unwrap_or_else(|| if e.is_some() { 502 } else { 200 });

        let (srv_label, loc_label, epoch) = if let Some(ref snap) = ctx.snapshot {
            let s_lbl = ctx
                .matched_server
                .and_then(|sid| snap.server_ext(sid))
                .map_or("_default", |s| s.metrics_label.as_ref());
            let l_lbl = ctx
                .matched_server
                .and_then(|sid| snap.router.server(sid))
                .and_then(|s| ctx.matched_location.and_then(|lid| s.location(lid)))
                .map_or("_unmatched", |l| l.pattern.as_ref());
            (s_lbl, l_lbl, snap.epoch)
        } else {
            ("_default", "_unmatched", 0)
        };

        let method_str = session.req_header().method.as_str();
        self.telemetry.metrics.record_http_request(
            srv_label,
            loc_label,
            method_str,
            final_status,
            elapsed,
        );

        if let (Some(up_name), Some(up_dur)) = (&ctx.upstream_name, ctx.upstream_elapsed) {
            let up_srv = ctx.upstream_addrs.last().map_or("unknown", String::as_str);
            self.telemetry
                .metrics
                .record_upstream_request(up_name, up_srv, up_dur);
        }

        // Finish OpenTelemetry W3C span
        if let Some(mut span) = ctx.trace_span.take() {
            span.set_http_status(final_status);
            if final_status >= 500 {
                span.set_status(SpanStatus::Error {
                    message: format!("HTTP {final_status}"),
                });
            } else {
                span.set_status(SpanStatus::Ok);
            }
            let trace_id = Some(span.trace_id());
            let _ = span.finish(&self.telemetry.tracer);

            let body_sent =
                (session.as_downstream().body_bytes_sent() as u64).max(ctx.response_bytes_sent);
            let waf_action_str = match ctx.waf_action {
                WafAction::Allow => "allow",
                WafAction::DetectOnly => "detect_only",
                WafAction::Block => "block",
                WafAction::RateLimit => "rate_limit",
                WafAction::Challenge => "challenge",
            };

            let record = AccessLogRecord {
                timestamp: SystemTime::now(),
                request_id: ctx.request_id,
                trace_id,
                epoch,
                client_ip: ctx
                    .client_ip
                    .map_or_else(|| "0.0.0.0".to_owned(), |ip| ip.to_string()),
                remote_port: ctx.peer_port,
                remote_user: None,
                host: ctx.normalized_host.clone(),
                server_name: ctx.matched_server_name.clone(),
                server_port: self.listener_port(),
                scheme: self.scheme_str(ctx).to_owned(),
                method: method_str.to_owned(),
                uri: if ctx.raw_request_uri.is_empty() {
                    extract_raw_request_uri(session.req_header())
                } else {
                    ctx.raw_request_uri.clone()
                },
                normalized_uri: (!ctx.normalized_uri.is_empty())
                    .then(|| ctx.normalized_uri.clone()),
                proto: format_http_version(session.req_header().version).to_owned(),
                status: final_status,
                bytes_sent: body_sent,
                body_bytes_sent: body_sent,
                request_length: ctx.body_bytes_received,
                request_time: elapsed,
                upstream: ctx.upstream_name.clone(),
                upstream_addr: ctx.upstream_addrs.last().cloned(),
                upstream_status: ctx.upstream_statuses.last().copied(),
                upstream_time: ctx.upstream_elapsed,
                cache_status: ctx.cache_status.as_header_str().map(str::to_owned),
                waf_action: waf_action_str.to_owned(),
                waf_score: ctx.waf_score,
                tls_proto: ctx.tls_meta.as_ref().map(|m| m.protocol_version.clone()),
                ssl_cipher: ctx.tls_meta.as_ref().map(|m| m.cipher.clone()),
                referer: session
                    .req_header()
                    .headers
                    .get(header::REFERER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                user_agent: session
                    .req_header()
                    .headers
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                x_forwarded_for: session
                    .req_header()
                    .headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
                extra_vars: None,
            };
            self.telemetry.log_access(record);
        }
    }
}

// ============================================================================
// High-Level Turnkey `ProxyRuntimeEngine` for `nginora-cli` & `nginora-admin`
// ============================================================================

/// Shared Data Plane & Control Plane runtime bundle coordinating `RuntimeSnapshot`, `CertStore`,
/// `UpstreamRuntimeRegistry`, `CacheManager`, `Http01ChallengeMap`, `TelemetryHandle`, and Pingora
/// listener & background services.
#[derive(Clone)]
pub struct ProxyRuntimeEngine {
    /// Non-blocking snapshot & certificate compiler.
    pub compiler: SnapshotCompiler,
    /// Shared active snapshot (`ArcSwap`).
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    /// Shared live ACME HTTP-01 challenge map.
    pub acme_http01: Http01ChallengeMap,
    /// Shared observability pipeline.
    pub telemetry: Arc<TelemetryHandle>,
    /// Shared active downstream request gauge across all listeners.
    pub active_requests: Arc<AtomicU64>,
    /// Shared non-blocking `mirror` worker channel.
    mirror_tx: mpsc::Sender<MirrorTask>,
}

impl std::fmt::Debug for ProxyRuntimeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyRuntimeEngine")
            .field("epoch", &self.snapshot.load().epoch)
            .field(
                "active_requests",
                &self.active_requests.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl ProxyRuntimeEngine {
    /// Bootstraps a complete [`ProxyRuntimeEngine`] from an initial `(epoch, config, overlay)`.
    pub fn bootstrap(
        epoch: u64,
        config: &nginora_config::NginoraConfig,
        overlay: &nginora_config::RuntimeOverlay,
        telemetry: Arc<TelemetryHandle>,
        acme_http01: Http01ChallengeMap,
    ) -> Result<Self, crate::snapshot::SnapshotCompileError> {
        let compiler = SnapshotCompiler::new();
        let initial_snap = compiler.compile_sync(epoch, config, overlay, None)?;
        telemetry.metrics.set_snapshot_epoch(epoch);
        let snapshot = initial_snap.into_shared();
        let (mirror_tx, mirror_rx) = mpsc::channel(DEFAULT_MIRROR_QUEUE_CAPACITY);
        spawn_mirror_drain_worker(mirror_rx);

        Ok(Self {
            compiler,
            snapshot,
            acme_http01,
            telemetry,
            active_requests: Arc::new(AtomicU64::new(0)),
            mirror_tx,
        })
    }

    /// Creates a per-listener [`NginoraProxy`] instance sharing all global state of this engine.
    #[must_use]
    pub fn proxy_for_listener(
        &self,
        listener_key: impl Into<String>,
        is_tls: bool,
        proxy_protocol: bool,
    ) -> NginoraProxy {
        NginoraProxy {
            listener_key: listener_key.into(),
            is_tls,
            proxy_protocol,
            snapshot: Arc::clone(&self.snapshot),
            acme_http01: self.acme_http01.clone(),
            telemetry: Arc::clone(&self.telemetry),
            mirror_tx: self.mirror_tx.clone(),
            active_requests: Arc::clone(&self.active_requests),
        }
    }

    /// Registers all unique `listen` HTTP/HTTPS/UDS services AND the single shared Active Health
    /// Check + DNS Discovery background services onto `server`.
    pub fn attach_to_pingora_server(
        &self,
        server: &mut pingora_core::server::Server,
    ) -> PingoraResult<()> {
        let snap = self.snapshot.load_full();

        // Deduplicate listener bindings across `server {}` blocks:
        // `(addr) -> (ssl, http2, proxy_protocol, reuseport, backlog)`
        let mut unique_listeners: std::collections::BTreeMap<
            String,
            (bool, bool, bool, bool, Option<i32>),
        > = std::collections::BTreeMap::new();

        for srv in &snap.config.http.servers {
            if srv.listens.is_empty() {
                unique_listeners
                    .entry("0.0.0.0:80".to_owned())
                    .or_insert((false, srv.http2, false, false, None));
            } else {
                for l in &srv.listens {
                    let entry = unique_listeners.entry(l.addr.clone()).or_insert((
                        l.ssl,
                        l.http2 || srv.http2,
                        l.proxy_protocol,
                        l.reuseport,
                        l.backlog,
                    ));
                    entry.0 |= l.ssl;
                    entry.1 |= l.http2 || srv.http2;
                    entry.2 |= l.proxy_protocol;
                    entry.3 |= l.reuseport;
                    if entry.4.is_none() {
                        entry.4 = l.backlog;
                    }
                }
            }
        }

        for (addr, (is_ssl, enable_h2, proxy_proto, reuseport, _backlog)) in unique_listeners {
            let app = self.proxy_for_listener(addr.clone(), is_ssl, proxy_proto);
            let mut svc = http_proxy_service(&server.configuration, app);

            #[cfg(unix)]
            if let Some(uds_path) = addr.strip_prefix("unix:") {
                svc.add_uds(uds_path, None);
                server.add_service(svc);
                continue;
            }

            if is_ssl {
                #[cfg(feature = "tls-openssl")]
                {
                    let tls_settings = crate::tls::build_tls_settings(
                        Arc::clone(&self.compiler.cert_store),
                        enable_h2,
                    )?;
                    svc.add_tls_with_settings(&addr, None, tls_settings);
                }
                #[cfg(not(feature = "tls-openssl"))]
                {
                    let _ = enable_h2;
                    svc.add_tcp(&addr);
                }
            } else if reuseport {
                let mut sock_opts = pingora_core::listeners::TcpSocketOptions::default();
                sock_opts.so_reuseport = Some(true);
                svc.add_tcp_with_settings(&addr, sock_opts);
            } else {
                svc.add_tcp(&addr);
            }
            server.add_service(svc);
        }

        // Register single shared Active Health Check & DNS Discovery background services!
        let hc_svc = background_service(
            "Nginora Active Health Checker",
            ActiveHealthCheckService::new(
                Arc::clone(&self.compiler.upstream_registry),
                Duration::from_secs(2),
            ),
        );
        server.add_service(hc_svc);

        let dns_svc = background_service(
            "Nginora Async DNS Discovery",
            DnsDiscoveryService::new(
                Arc::clone(&self.compiler.upstream_registry),
                Arc::clone(&self.compiler.dns_resolver),
                Duration::from_secs(5),
            ),
        );
        server.add_service(dns_svc);

        Ok(())
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

fn validate_strict_content_length(req: &RequestHeader) -> PingoraResult<()> {
    let mut seen: Option<&[u8]> = None;
    for val in req.headers.get_all(header::CONTENT_LENGTH) {
        let bytes = val.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(Error::explain(
                ErrorType::InvalidHTTPHeader,
                "malformed Content-Length header",
            ));
        }
        if let Some(prev) = seen {
            if prev != bytes {
                return Err(Error::explain(
                    ErrorType::InvalidHTTPHeader,
                    "conflicting duplicate Content-Length headers",
                ));
            }
        } else {
            seen = Some(bytes);
        }
    }
    Ok(())
}

fn parse_content_length_u64(req: &RequestHeader) -> Option<u64> {
    req.headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn extract_peer_address(session: &Session) -> (IpAddr, Option<u16>, bool) {
    match session.client_addr() {
        Some(PingoraSocketAddr::Inet(inet)) => (inet.ip(), Some(inet.port()), false),
        #[cfg(unix)]
        Some(PingoraSocketAddr::Unix(_)) => (IpAddr::V4(Ipv4Addr::LOCALHOST), None, true),
        None => (IpAddr::V4(Ipv4Addr::LOCALHOST), None, false),
    }
}

fn extract_tls_meta(digest: Option<&Digest>) -> Option<TlsConnectionMeta> {
    let ssl_digest = digest?.ssl_digest.as_ref()?;
    ssl_digest.extension.get::<TlsConnectionMeta>().cloned()
}

fn extract_raw_host(req: &RequestHeader) -> String {
    if let Some(h) = req.headers.get(header::HOST).and_then(|v| v.to_str().ok())
        && !h.is_empty()
    {
        return h.to_owned();
    }
    req.uri
        .authority()
        .map_or_else(String::new, |a| a.as_str().to_owned())
}

fn extract_raw_request_uri(req: &RequestHeader) -> String {
    let raw_bytes = req.raw_path();
    if !raw_bytes.is_empty() {
        let s = String::from_utf8_lossy(raw_bytes);
        if s.starts_with('/') {
            return s.into_owned();
        }
    }
    req.uri
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned())
}

fn collect_request_headers(req: &RequestHeader) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(req.headers.len());
    for (k, v) in &req.headers {
        if let Ok(vs) = v.to_str() {
            out.push((k.as_str().to_owned(), vs.to_owned()));
        }
    }
    out
}

const fn format_http_version(v: http::Version) -> &'static str {
    if matches!(v, http::Version::HTTP_2) {
        "HTTP/2.0"
    } else if matches!(v, http::Version::HTTP_10) {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    }
}

fn resolve_nginx_return_content_type<'a>(
    uri: &str,
    mime_types: &'a std::collections::BTreeMap<String, String>,
    default_type: &'a str,
) -> &'a str {
    let last_segment = uri.rsplit('/').next().unwrap_or(uri);
    if let Some((_, ext)) = last_segment.rsplit_once('.')
        && !ext.is_empty()
    {
        let lower = ext.to_ascii_lowercase();
        if !mime_types.is_empty() {
            if let Some(found) = mime_types.get(&lower) {
                return found.as_str();
            }
            return default_type;
        }
        // Matches C Nginx `ngx_http_core_default_types` when `types {}` is omitted.
        match lower.as_str() {
            "html" | "htm" | "shtml" => return "text/html",
            "gif" => return "image/gif",
            "jpg" => return "image/jpeg",
            _ => {}
        }
    }
    default_type
}

fn format_rewritten_raw_uri(uri: &str, args: &str) -> String {
    let mut out = String::with_capacity(uri.len() + args.len() + 2);
    for &b in uri.as_bytes() {
        if b <= 0x20
            || b >= 0x7F
            || matches!(b, b'"' | b'#' | b'<' | b'>' | b'?' | b'`' | b'{' | b'}')
        {
            let hi = char::from_digit(u32::from(b >> 4), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            let lo = char::from_digit(u32::from(b & 0x0F), 16)
                .unwrap_or('0')
                .to_ascii_uppercase();
            out.push('%');
            out.push(hi);
            out.push(lo);
        } else {
            out.push(char::from(b));
        }
    }
    if !args.is_empty() {
        out.push('?');
        out.push_str(args);
    }
    out
}

fn evaluate_retry_eligibility(session: &Session, ctx: &NginoraCtx, err: &Error) -> bool {
    let Some(ref snap) = ctx.snapshot else {
        return false;
    };
    let Some(route_ext) = ctx
        .matched_server
        .and_then(|sid| snap.server_ext(sid))
        .and_then(|s| ctx.matched_location.and_then(|lid| s.route(lid)))
    else {
        return false;
    };

    let pol = &route_ext.retry_policy;
    if pol.disabled {
        return false;
    }

    // Never retry if request body buffer was truncated (`> 64 KiB` already streamed).
    if session.as_downstream().retry_buffer_truncated() {
        return false;
    }

    // Enforce method idempotency unless `non_idempotent` is explicitly configured.
    let method = &session.req_header().method;
    let is_non_idempotent = matches!(method.as_str(), "POST" | "PATCH" | "LOCK");
    if is_non_idempotent && !pol.non_idempotent {
        return false;
    }

    // Enforce `proxy_next_upstream_tries` and peer pool bound.
    let total_peers = ctx
        .upstream_id
        .and_then(|uid| snap.upstream(uid))
        .map_or(1_u8, |p| {
            u8::try_from(p.all_peers().len().min(16)).unwrap_or(16)
        });
    let max_tries = if pol.max_tries == 0 {
        total_peers.max(1)
    } else {
        pol.max_tries.min(total_peers.max(1))
    };
    if ctx.upstream_tries >= max_tries {
        return false;
    }

    // Enforce `proxy_next_upstream_timeout`.
    if let Some(max_dur) = pol.timeout
        && ctx.started_at.elapsed() >= max_dur
    {
        return false;
    }

    match err.etype() {
        ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout => {
            pol.on_timeout
        }
        ErrorType::InvalidHTTPHeader => pol.on_invalid_header,
        ErrorType::HTTPStatus(code) => pol.should_retry_status(*code),
        _ => pol.on_error,
    }
}

fn split_authority_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (host.to_owned(), port);
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return (host.to_owned(), port);
    }
    (trimmed.to_owned(), default_port)
}

fn decompress_gzip_bounded(
    compressed: &[u8],
    max_output_bytes: usize,
    max_ratio: usize,
) -> Result<Vec<u8>, u16> {
    let cap = max_output_bytes.min(compressed.len().saturating_mul(max_ratio).max(1024));
    let decoder = GzDecoder::new(compressed);
    let mut limited = decoder.take((cap as u64).saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out).map_err(|_| 400_u16)?;
    if out.len() > cap
        || validate_decompressed_body(
            compressed.len(),
            &out,
            max_output_bytes,
            OnBodyLimit::InspectPrefix,
        )
        .is_err()
    {
        return Err(400);
    }
    Ok(out)
}

fn spawn_mirror_drain_worker(mut rx: mpsc::Receiver<MirrorTask>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());

            while let Some(task) = rx.recv().await {
                if task.target_uri.starts_with("http://") || task.target_uri.starts_with("https://")
                {
                    let mut rb = client.request(task.method, &task.target_uri);
                    for (k, v) in task.headers {
                        rb = rb.header(k, v);
                    }
                    if let Some(b) = task.body {
                        rb = rb.body(b);
                    }
                    let _ = rb.send().await;
                }
            }
        });
    }
}
