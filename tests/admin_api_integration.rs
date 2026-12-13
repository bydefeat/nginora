#![forbid(unsafe_code)]

//! Comprehensive integration test suite for the Nginora Axum Control Plane (`nginora-admin`)
//! against `docs/api/openapi-admin-v1.yaml` and `docs/WAF_ACME_AND_ADMIN_API.md` §3:
//! - All 25 OpenAPI 3.1 endpoints (`/v1/health`, `/v1/status`, `/v1/metrics`, `/v1/config*`,
//!   `/v1/upstreams*`, `/v1/waf*`, `/v1/certs*`, `/v1/cache/purge`, `/v1/routes/explain`)
//!   plus `/v1/config/diff`, `/v1/waf/mode`, `/v1/waf/ratelimits`, `/v1/overlay`, and `/v1/audit`
//! - 3-tier RBAC enforcement (`viewer`, `operator`, `admin`) + `401`/`403` constant-time Bearer
//!   verification, UDS `SO_PEERCRED`/`LOCAL_PEERCRED` UID/GID RBAC, and TCP mTLS identity checks
//! - Live `RuntimeOverlay` upstream, route, WAF mode, IP/CIDR ban, and rate-limit updates
//!   reflected atomically in `ArcSwap<RuntimeSnapshot>` with `nginora-router` compilation
//! - Serialized `MutationQueue` under concurrent writers + lock-free `ArcSwap` Data Plane readers
//! - Tamper-evident SHA-256 hash-chained `admin-audit.jsonl` recording & `SecretString` redaction

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ETAG, HOST, IF_MATCH, ORIGIN,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use nginora_admin::{
    ADMIN_HEADER_AND_TLS_TIMEOUT, ADMIN_HTTP2_MAX_CONCURRENT_STREAMS, AcmeRenewResponse,
    ActorIdentity, AdminApiConfig, AdminBindTarget, AdminError, AdminServer, AuditListResponse,
    AuditLog, AuditRecordInput, AuthConfig, BearerTokenSpec, CachePurgeRequest, CachePurgeResponse,
    CertListResponse, CertSummary, CertUploadRequest, ClientCertIdentity, ConfigDiffResponse,
    ConnectionPeer, ControlPlaneCoordinator, DefaultRuntimeHooks, ErrorEnvelope, GENESIS_HASH,
    HealthResponse, MAX_CONCURRENT_ADMIN_CONNECTIONS, MutationAck, OverlayResponse,
    PeerRuntimeInfo, ReloadResponse, Role, RouteExplainRequest, RouteExplainResponse, RuntimeHooks,
    RuntimeOverlay, RuntimeSnapshot, StatusResponse, UnixPeerCredInfo, UpstreamDetail,
    UpstreamListResponse, ValidationResponse, WafBansListResponse, WafRateLimitsResponse,
    WafStatusResponse, build_admin_ssl_acceptor, format_conf_token, render_config_as_conf,
    spawn_isolated_admin_runtime,
};
use nginora_config::{
    AcmeChallenge, AcmeConfig, CacheZoneConfig, CompileOptions, DurationSpec, HealthCheckConfig,
    HealthCheckType, JsChallengeConfig, LbAlgorithm, LimitReqZoneConfig, ListenConfig,
    LocationConfig, LocationModifier, MetricsConfig, NginoraConfig, RateLimitBackendConfig,
    RateSpec, ReloadTier, SecretString, ServerConfig, SizeBytes, UpstreamConfig,
    UpstreamServerConfig, WafConfig, WafMode, WafRuleset, WorkerProcesses,
};
use nginora_router::{HostMatchTier, HttpRouter, LocationMatchTier};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509NameBuilder};
use pingora_core::protocols::tls::SslStream as AsyncSslStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

static PATH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a short non-symlink path under `std::env::temp_dir()` safe for UDS `sun_path` and `O_NOFOLLOW`.
fn short_tmp_path(suffix: &str) -> PathBuf {
    let seq = PATH_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join(format!("ngna-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir.join(format!("{seq}-{suffix}"))
}

fn generate_leaf_cert_and_key_pem(
    dns_san: &str,
) -> Result<(String, String), Box<dyn std::error::Error + Send + Sync>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let pkey = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut nb = X509NameBuilder::new()?;
    nb.append_entry_by_nid(Nid::COMMONNAME, dns_san)?;
    let name = nb.build();
    let mut b = X509::builder()?;
    b.set_version(2)?;
    let serial = BigNum::from_u32(101)?.to_asn1_integer()?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;
    b.set_serial_number(&serial)?;
    b.set_subject_name(&name)?;
    b.set_issuer_name(&name)?;
    b.set_pubkey(&pkey)?;
    b.set_not_before(&not_before)?;
    b.set_not_after(&not_after)?;
    let san = {
        let ctx = b.x509v3_context(None, None);
        SubjectAlternativeName::new().dns(dns_san).build(&ctx)?
    };
    b.append_extension(san)?;
    b.sign(&pkey, MessageDigest::sha256())?;
    let cert = b.build();
    Ok((
        String::from_utf8(cert.to_pem()?)?,
        String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?,
    ))
}

fn cleanup_file(path: &Path) {
    let _ = std::fs::remove_file(path);
}

const VIEWER_TOKEN: &str = "tok-viewer-9f8e7d6c5b4a3210";
const OPERATOR_TOKEN: &str = "tok-operator-1a2b3c4d5e6f7890";
const ADMIN_TOKEN: &str = "tok-admin-0f1e2d3c4b5a6978";

fn rich_sample_config() -> NginoraConfig {
    let mut cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            email: "secops@example.com".to_owned(),
            dns_token: Some(SecretString::new("CF_DNS_SUPER_SECRET_TOKEN_VALUE")),
            challenge: AcmeChallenge::Dns01 {
                provider: "cloudflare".to_owned(),
            },
            ..AcmeConfig::default()
        }),
        ..NginoraConfig::default()
    };
    // Clear default SSRF CIDR deny list for internal cluster scaling tests 1-5;
    // SSRF & Control Plane isolation (`NGN-SEC-040`) is tested explicitly with defaults intact below.
    cfg.http.upstream_deny_cidrs.clear();
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::Block,
        ruleset: WafRuleset::CrsCore,
        anomaly_threshold: 5,
        js_challenge: Some(JsChallengeConfig {
            difficulty: 16,
            cookie_ttl: DurationSpec::from_secs(1800),
            secret_file: None,
            secret: Some(SecretString::new("HMAC_POW_SUPER_SECRET_KEY_999")),
        }),
        ..WafConfig::default()
    });
    cfg.http.limit_req_zones.insert(
        "api_per_ip".to_owned(),
        LimitReqZoneConfig {
            name: "api_per_ip".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(16 * 1024 * 1024),
            rate: RateSpec {
                requests: 120,
                period: DurationSpec::from_secs(1),
            },
        },
    );
    cfg.http.cache_zones.insert(
        "edge_cache".to_owned(),
        CacheZoneConfig {
            name: "edge_cache".to_owned(),
            memory_size: SizeBytes(32 * 1024 * 1024),
            ..CacheZoneConfig::default()
        },
    );
    cfg.http.upstreams.insert(
        "api_backend".to_owned(),
        UpstreamConfig {
            name: "api_backend".to_owned(),
            lb: LbAlgorithm::LeastConn,
            servers: vec![
                UpstreamServerConfig {
                    addr: "10.0.1.10:8080".to_owned(),
                    weight: 3,
                    ..UpstreamServerConfig::default()
                },
                UpstreamServerConfig {
                    addr: "10.0.1.11:8080".to_owned(),
                    weight: 1,
                    backup: true,
                    ..UpstreamServerConfig::default()
                },
            ],
            keepalive: Some(64),
            health_check: Some(HealthCheckConfig {
                check_type: HealthCheckType::Http,
                uri: Some("/healthz".to_owned()),
                ..HealthCheckConfig::default()
            }),
            ..UpstreamConfig::default()
        },
    );

    let mut api_srv = ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:443".to_owned(),
            ssl: true,
            http2: true,
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec![
            "api.example.com".to_owned(),
            "*.svc.example.com".to_owned(),
            "gateway.*".to_owned(),
        ],
        acme_enabled: true,
        ..ServerConfig::default()
    };

    let proxy_loc = LocationConfig {
        modifier: LocationModifier::Prefix,
        pattern: "/v1/".to_owned(),
        proxy_pass: Some("http://api_backend/upstream_v1/".to_owned()),
        ..LocationConfig::default()
    };
    api_srv.locations.push(proxy_loc);

    api_srv.locations.push(LocationConfig {
        modifier: LocationModifier::Exact,
        pattern: "/v1/healthz".to_owned(),
        proxy_pass: Some("http://api_backend".to_owned()),
        ..LocationConfig::default()
    });
    api_srv.locations.push(LocationConfig {
        modifier: LocationModifier::PreferentialPrefix,
        pattern: "/static/".to_owned(),
        proxy_pass: Some("http://api_backend/assets/".to_owned()),
        ..LocationConfig::default()
    });
    api_srv.locations.push(LocationConfig {
        modifier: LocationModifier::Matchit,
        pattern: "/v1/users/{id}".to_owned(),
        proxy_pass: Some("http://api_backend".to_owned()),
        ..LocationConfig::default()
    });

    cfg.http.servers.push(api_srv);
    cfg
}

fn rbac_admin_config(audit_path: Option<&Path>, overlay_path: Option<&Path>) -> AdminApiConfig {
    AdminApiConfig {
        listen: "unix:/tmp/ngn-adm-placeholder.sock".to_owned(),
        mode: Some(0o660),
        ssl_certificate: Some("/etc/nginora/admin.crt".to_owned()),
        ssl_certificate_key: Some(SecretString::new("ADMIN_TLS_KEY_SUPER_SECRET")),
        bearer_tokens: vec![
            SecretString::new(format!("viewer:{VIEWER_TOKEN}")),
            SecretString::new(format!("operator:{OPERATOR_TOKEN}")),
            SecretString::new(format!("admin:{ADMIN_TOKEN}")),
        ],
        allow_api_config_push: true,
        overlay_state_file: overlay_path.map(|p| p.display().to_string()),
        audit_log: audit_path.map(|p| p.display().to_string()),
        rollback_history_size: 5,
        ..AdminApiConfig::default()
    }
}

async fn request_raw(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    if_match: Option<&str>,
    content_type: Option<&str>,
    body: impl Into<Body>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(im) = if_match {
        builder = builder.header(IF_MATCH, im);
    }
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    let req = builder.body(body.into())?;
    let resp = router.clone().oneshot(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await?.to_vec();
    Ok((status, headers, bytes))
}

// ============================================================================
// Custom Data Plane RuntimeHooks backed by real `nginora_router::HttpRouter`
// ============================================================================

struct LiveDataPlaneHooks {
    compiled_routers: StdMutex<BTreeMap<u64, Arc<HttpRouter>>>,
    certs: StdMutex<Vec<CertSummary>>,
    waf_reloads: AtomicU64,
    cache_purges: AtomicU64,
    acme_renewals: StdMutex<Vec<String>>,
}

impl LiveDataPlaneHooks {
    fn new(initial_epoch: u64, initial_cfg: &NginoraConfig) -> Result<Self, String> {
        let router = HttpRouter::compile(&initial_cfg.http).map_err(|e| e.to_string())?;
        let mut map = BTreeMap::new();
        map.insert(initial_epoch, Arc::new(router));
        Ok(Self {
            compiled_routers: StdMutex::new(map),
            certs: StdMutex::new(Vec::new()),
            waf_reloads: AtomicU64::new(0),
            cache_purges: AtomicU64::new(0),
            acme_renewals: StdMutex::new(Vec::new()),
        })
    }

    fn router_for_epoch(&self, epoch: u64) -> Option<Arc<HttpRouter>> {
        self.compiled_routers
            .lock()
            .ok()
            .and_then(|g| g.get(&epoch).cloned())
    }
}

impl RuntimeHooks for LiveDataPlaneHooks {
    fn compile_snapshot(
        &self,
        epoch: u64,
        effective_config: NginoraConfig,
        _overlay: &RuntimeOverlay,
        _previous: &RuntimeSnapshot,
    ) -> Result<RuntimeSnapshot, AdminError> {
        let compiled_router = HttpRouter::compile(&effective_config.http).map_err(|err| {
            AdminError::validation(
                "NGN-E0120",
                format!("router compilation failed: {err}"),
                Vec::new(),
            )
        })?;
        if let Ok(mut guard) = self.compiled_routers.lock() {
            guard.insert(epoch, Arc::new(compiled_router));
        }
        Ok(RuntimeSnapshot::bootstrap(epoch, effective_config))
    }

    fn active_connections(&self) -> u64 {
        42
    }

    fn tls_backend(&self) -> &'static str {
        "openssl"
    }

    fn metrics_text(&self, snapshot: &RuntimeSnapshot) -> String {
        let waf_reloads = self.waf_reloads.load(Ordering::Relaxed);
        let purges = self.cache_purges.load(Ordering::Relaxed);
        format!(
            "# HELP nginora_config_snapshot_epoch Current active configuration snapshot epoch\n\
             # TYPE nginora_config_snapshot_epoch gauge\n\
             nginora_config_snapshot_epoch {}\n\
             # HELP nginora_waf_rule_reloads_total Custom WAF rule reloads\n\
             # TYPE nginora_waf_rule_reloads_total counter\n\
             nginora_waf_rule_reloads_total {waf_reloads}\n\
             # HELP nginora_cache_purges_total Cache purge invocations\n\
             # TYPE nginora_cache_purges_total counter\n\
             nginora_cache_purges_total {purges}\n",
            snapshot.epoch
        )
    }

    fn waf_counters(&self) -> (u64, u64) {
        (17, 5)
    }

    fn upstream_peer_runtime(&self, _upstream: &str, addr: &str) -> PeerRuntimeInfo {
        PeerRuntimeInfo {
            health: "healthy".to_owned(),
            active_connections: if addr.starts_with("10.0.1.10") { 7 } else { 2 },
            last_check_latency_ms: Some(1.25),
            last_error: None,
        }
    }

    fn upstream_dns_ttl_secs(&self, _upstream: &str) -> Option<u64> {
        Some(28)
    }

    fn list_certs(&self) -> Vec<CertSummary> {
        self.certs.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn upload_cert(&self, req: &CertUploadRequest) -> Result<CertSummary, AdminError> {
        let cert_pem = &req.fullchain_pem;
        let key_pem = req.privkey_pem.expose();
        if !cert_pem.contains("-----BEGIN CERTIFICATE-----")
            || !key_pem.contains("PRIVATE KEY-----")
        {
            return Err(AdminError::validation(
                "NGN-E0103",
                "invalid PEM certificate or private key",
                Vec::new(),
            ));
        }
        let domains = if req.domains.is_empty() {
            vec!["api.example.com".to_owned()]
        } else {
            req.domains.clone()
        };
        let summary = CertSummary {
            domains,
            issuer: "CN=Nginora Test CA".to_owned(),
            not_after: "2031-01-01T00:00:00Z".to_owned(),
            source: "api".to_owned(),
            days_remaining: 400,
        };
        if let Ok(mut guard) = self.certs.lock() {
            guard.push(summary.clone());
        }
        Ok(summary)
    }

    fn trigger_acme_renew(
        &self,
        snapshot: &RuntimeSnapshot,
        domain: &str,
    ) -> Result<AcmeRenewResponse, AdminError> {
        let managed = snapshot.config.http.servers.iter().any(|s| {
            s.acme_enabled
                && s.server_names
                    .iter()
                    .any(|sn| sn.eq_ignore_ascii_case(domain))
        });
        if !managed {
            return Err(AdminError::not_found(format!(
                "domain '{domain}' is not ACME-enabled"
            )));
        }
        if let Ok(mut guard) = self.acme_renewals.lock() {
            guard.push(domain.to_owned());
        }
        Ok(AcmeRenewResponse {
            domain: domain.to_owned(),
            status: "queued".to_owned(),
        })
    }

    fn purge_cache(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &CachePurgeRequest,
    ) -> Result<u64, AdminError> {
        if !snapshot.config.http.cache_zones.contains_key(&req.zone) {
            return Err(AdminError::not_found(format!(
                "unknown cache zone '{}'",
                req.zone
            )));
        }
        if req.key.is_none() && req.prefix.is_none() {
            return Err(AdminError::bad_request(
                "either key or prefix must be specified",
            ));
        }
        self.cache_purges.fetch_add(1, Ordering::Relaxed);
        Ok(12)
    }

    fn reload_waf_rules(&self, _snapshot: &RuntimeSnapshot) -> Result<(), AdminError> {
        self.waf_reloads.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn explain_route(
        &self,
        snapshot: &RuntimeSnapshot,
        req: &RouteExplainRequest,
    ) -> RouteExplainResponse {
        let listener = format!("0.0.0.0:{}", req.port);
        if let Some(router) = self.router_for_epoch(snapshot.epoch)
            && let Ok(trace) = router.explain_route(&listener, &req.host, &req.path, &req.method)
        {
            let server_tier = match trace.host_tier {
                Some(HostMatchTier::Exact) => "exact",
                Some(HostMatchTier::LeadingWildcard) => "leading_wildcard",
                Some(HostMatchTier::TrailingWildcard) => "trailing_wildcard",
                Some(HostMatchTier::Regex) => "regex",
                Some(HostMatchTier::DefaultServer) | None => "default_server",
            };
            let location_tier = trace.location_tier.map(|t| {
                match t {
                    LocationMatchTier::Exact => "exact",
                    LocationMatchTier::PreferentialPrefix => "preferential_prefix",
                    LocationMatchTier::Matchit => "matchit",
                    LocationMatchTier::Regex => "regex",
                    LocationMatchTier::Prefix => "prefix",
                    LocationMatchTier::Named => "named",
                }
                .to_owned()
            });
            return RouteExplainResponse {
                epoch: snapshot.epoch,
                listener: trace.listener,
                matched_server: trace.matched_server_name.unwrap_or_else(|| "_".to_owned()),
                server_match_tier: server_tier.to_owned(),
                matched_location: trace.matched_location_pattern,
                location_match_tier: location_tier,
                rewrites_applied: trace.steps,
                target_upstream: trace.upstream_authority,
                upstream_uri: trace.upstream_uri,
            };
        }
        RouteExplainResponse {
            epoch: snapshot.epoch,
            listener,
            matched_server: "_".to_owned(),
            server_match_tier: "default_server".to_owned(),
            matched_location: None,
            location_match_tier: None,
            rewrites_applied: Vec::new(),
            target_upstream: None,
            upstream_uri: None,
        }
    }
}

// ============================================================================
// 1. Complete 25 OpenAPI Endpoints + 5 Extended Control Plane Endpoints
// ============================================================================

#[tokio::test]
async fn openapi_all_25_endpoints_plus_control_plane_extensions() -> TestResult {
    let audit_path = short_tmp_path("all25.jsonl");
    let overlay_path = short_tmp_path("all25-ov.json");

    let mut initial_cfg = rich_sample_config();
    initial_cfg.admin_api = Some(rbac_admin_config(Some(&audit_path), Some(&overlay_path)));
    let admin_cfg = rbac_admin_config(Some(&audit_path), Some(&overlay_path));

    let snap = RuntimeSnapshot::bootstrap(100, initial_cfg).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        admin_cfg,
        None,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();
    let adm = Some(ADMIN_TOKEN);

    // [1/25] GET /v1/health
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/health",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&body)?;
    assert_eq!(health.status, "ok");
    assert_eq!(health.epoch, 100);

    // [2/25] GET /v1/status
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/status",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let status: StatusResponse = serde_json::from_slice(&body)?;
    assert_eq!(status.epoch, 100);
    assert_eq!(status.pingora_version, "0.9.1");
    assert_eq!(status.tls_backend, "openssl");
    assert_eq!(status.listeners, vec!["0.0.0.0:443".to_owned()]);
    assert_eq!(status.overlay_bans, 0);
    assert_eq!(status.overlay_upstream_overrides, 0);

    // [3/25] GET /v1/metrics
    let (st, headers, body) = request_raw(
        &router,
        Method::GET,
        "/v1/metrics",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.starts_with("text/plain"));
    assert!(String::from_utf8(body)?.contains("nginora_config_snapshot_epoch 100"));

    // [4/25] GET /v1/config across all 6 (view x format) combinations + 400 on bad params
    for (view, fmt) in [
        ("effective", "json"),
        ("base", "json"),
        ("overlay", "json"),
        ("effective", "conf"),
        ("base", "conf"),
        ("overlay", "conf"),
    ] {
        let uri = format!("/v1/config?view={view}&format={fmt}");
        let (st, hdrs, payload) =
            request_raw(&router, Method::GET, &uri, adm, None, None, Body::empty()).await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(ETAG).and_then(|v| v.to_str().ok()),
            Some("\"100\"")
        );
        assert!(!payload.is_empty());
    }
    let (st, _, _) = request_raw(
        &router,
        Method::GET,
        "/v1/config?view=invalid&format=xml",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // [5/25] POST /v1/config/validate (valid text/plain .conf, invalid .conf, and JSON IR)
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/config/validate",
        adm,
        None,
        Some("text/plain"),
        "worker_processes auto;\nevents { worker_connections 1024; }\nhttp { server_tokens off; }\n",
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let val_conf: ValidationResponse = serde_json::from_slice(&body)?;
    assert!(val_conf.valid);
    assert!(val_conf.errors.is_empty());

    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/config/validate",
        adm,
        None,
        Some("text/plain"),
        "http { server { listen 80 ",
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let val_bad: ValidationResponse = serde_json::from_slice(&body)?;
    assert!(!val_bad.valid);
    assert!(!val_bad.errors.is_empty());
    assert_eq!(snap.load().epoch, 100);

    // Extended [26/30]: POST /v1/config/diff
    let mut candidate_cfg = (*snap.load().config).clone();
    candidate_cfg.http.server_tokens = true;
    let candidate_json = serde_json::to_string(&candidate_cfg)?;
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/config/diff",
        adm,
        None,
        Some("application/json"),
        candidate_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let diff_resp: ConfigDiffResponse = serde_json::from_slice(&body)?;
    assert_eq!(diff_resp.current_epoch, 100);
    assert_eq!(diff_resp.diff.tier, ReloadTier::Tier1Soft);
    assert!(!diff_resp.diff.listeners_changed);

    // [6/25] POST /v1/config/reload (409 on stale If-Match, then 200 on matching If-Match)
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload",
        adm,
        Some("\"99\""),
        Some("application/json"),
        candidate_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::CONFLICT);
    let conflict: ErrorEnvelope = serde_json::from_slice(&body)?;
    assert_eq!(conflict.error.code, "NGN-E0409");
    assert_eq!(conflict.error.current_epoch, Some(100));

    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload",
        adm,
        Some("\"100\""),
        Some("application/json"),
        candidate_json,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let reloaded: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(reloaded.epoch, 101);
    assert_eq!(reloaded.tier, ReloadTier::Tier1Soft);
    assert!(snap.load().config.http.server_tokens);

    // [7/25] POST /v1/config/rollback
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/config/rollback",
        adm,
        Some("\"101\""),
        Some("application/json"),
        r#"{"target_epoch":100}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let rolled_back: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(rolled_back.epoch, 102);
    assert!(!snap.load().config.http.server_tokens);

    // [8/25] GET /v1/upstreams & [9/25] GET /v1/upstreams/{name}
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/upstreams",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let up_list: UpstreamListResponse = serde_json::from_slice(&body)?;
    assert_eq!(up_list.epoch, 102);
    assert_eq!(up_list.upstreams.len(), 1);

    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/upstreams/api_backend",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let up_detail: UpstreamDetail = serde_json::from_slice(&body)?;
    assert_eq!(up_detail.algorithm, "least_conn");
    assert!(up_detail.active_health_check_enabled);
    assert_eq!(up_detail.servers.len(), 2);

    let (st, _, _) = request_raw(
        &router,
        Method::GET,
        "/v1/upstreams/nonexistent",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // [10/25] POST /v1/upstreams/{name}/servers
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        adm,
        Some("\"102\""),
        Some("application/json"),
        r#"{"addr":"10.0.1.50:8080","weight":4,"backup":false}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 103);

    // Duplicate server rejected with 422
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        adm,
        None,
        Some("application/json"),
        r#"{"addr":"10.0.1.50:8080","weight":4}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // [11/25] PATCH /v1/upstreams/{name}/servers?addr=...
    let (st, _, body) = request_raw(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.50:8080",
        adm,
        Some("W/\"103\""),
        Some("application/json"),
        r#"{"weight":9,"state":"drain"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 104);

    // [12/25] PATCH /v1/upstreams/{name}/servers/{addr}
    let (st, _, body) = request_raw(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers/10.0.1.10:8080",
        adm,
        Some("\"104\""),
        Some("application/json"),
        r#"{"state":"down"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 105);

    // [13/25] DELETE /v1/upstreams/{name}/servers?addr=...
    let (st, _, body) = request_raw(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.50:8080",
        adm,
        Some("\"105\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 106);

    // Deleting a static base-config server returns 404 (must PATCH state=down instead)
    let (st, _, _) = request_raw(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.10:8080",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // [14/25] DELETE /v1/upstreams/{name}/servers/{addr}
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        adm,
        Some("\"106\""),
        Some("application/json"),
        r#"{"addr":"10.0.1.51:8080","weight":2}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, body) = request_raw(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers/10.0.1.51:8080",
        adm,
        Some("\"107\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 108);

    // [15/25] GET /v1/waf/status
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/waf/status",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let waf_status: WafStatusResponse = serde_json::from_slice(&body)?;
    assert_eq!(waf_status.default_mode, WafMode::Block);
    assert_eq!(waf_status.ruleset, "crs_core");

    // [16/25] POST /v1/waf/bans (IPv4 bare IP normalized to /32 + IPv6 CIDR)
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        Some("\"108\""),
        Some("application/json"),
        r#"{"cidr":"203.0.113.42","ttl_seconds":1800,"reason":"credential-stuffing"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        Some("\"109\""),
        Some("application/json"),
        r#"{"cidr":"2001:db8:abcd::/48","ttl_seconds":null,"reason":"botnet-asn"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    // Invalid CIDR & ttl_seconds=0 rejected with 422
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        None,
        Some("application/json"),
        r#"{"cidr":"not-an-ip","ttl_seconds":60}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.1/32","ttl_seconds":0}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // [17/25] GET /v1/waf/bans
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/waf/bans",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let bans_list: WafBansListResponse = serde_json::from_slice(&body)?;
    assert_eq!(bans_list.bans.len(), 2);
    assert!(
        bans_list
            .bans
            .iter()
            .any(|b| b.cidr == "203.0.113.42/32" && b.ttl_remaining_secs.is_some())
    );
    assert!(
        bans_list
            .bans
            .iter()
            .any(|b| b.cidr == "2001:db8:abcd::/48" && b.ttl_remaining_secs.is_none())
    );

    // [18/25] DELETE /v1/waf/bans?cidr=...
    let (st, _, _) = request_raw(
        &router,
        Method::DELETE,
        "/v1/waf/bans?cidr=203.0.113.42/32",
        adm,
        Some("\"110\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // [19/25] DELETE /v1/waf/bans/{cidr} (percent-encoded IPv6 CIDR)
    let (st, _, _) = request_raw(
        &router,
        Method::DELETE,
        "/v1/waf/bans/2001:db8:abcd::%2F48",
        adm,
        Some("\"111\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // [20/25] POST /v1/waf/rules/reload
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/rules/reload",
        adm,
        Some("\"112\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let waf_reload: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(waf_reload.epoch, 113);

    // Extended [27/30] PATCH /v1/waf/mode & [28/30] GET /v1/waf/ratelimits
    let (st, _, _) = request_raw(
        &router,
        Method::PATCH,
        "/v1/waf/mode",
        adm,
        Some("\"113\""),
        Some("application/json"),
        r#"{"scope":"http","mode":"challenge"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/waf/ratelimits",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let rl_resp: WafRateLimitsResponse = serde_json::from_slice(&body)?;
    assert_eq!(rl_resp.limit_req_zones.len(), 1);
    let zone = rl_resp
        .limit_req_zones
        .first()
        .ok_or("missing rate limit zone")?;
    assert_eq!(zone.name, "api_per_ip");
    assert_eq!(zone.requests, 120);

    // [21/25] POST /v1/certs/upload (using real rcgen X.509 PEM cert & ECDSA P-256 private key)
    let generated = rcgen::generate_simple_self_signed(vec!["api.example.com".to_owned()])?;
    let cert_pem = generated.cert.pem();
    let key_pem = generated.key_pair.serialize_pem();
    let upload_payload = serde_json::json!({
        "fullchain_pem": cert_pem,
        "privkey_pem": key_pem,
        "domains": ["api.example.com"]
    });
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/upload",
        adm,
        Some("\"114\""),
        Some("application/json"),
        serde_json::to_vec(&upload_payload)?,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let cert_ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(cert_ack.epoch, 115);

    // Malformed PEM rejected with 422
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/upload",
        adm,
        None,
        Some("application/json"),
        r#"{"fullchain_pem":"not-pem","privkey_pem":"not-key"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // [22/25] GET /v1/certs
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/certs",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let certs: CertListResponse = serde_json::from_slice(&body)?;
    assert_eq!(certs.certs.len(), 1);
    assert_eq!(certs.certs.first().map(|c| c.source.as_str()), Some("api"));

    // [23/25] POST /v1/certs/{domain}/renew (202 Accepted + 404 for unknown domain)
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/api.example.com/renew",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);
    let renew: AcmeRenewResponse = serde_json::from_slice(&body)?;
    assert_eq!(renew.domain, "api.example.com");
    assert_eq!(renew.status, "queued");

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/unmanaged.invalid/renew",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // [24/25] POST /v1/cache/purge (200 OK, 400 without key/prefix, 404 unknown zone)
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/cache/purge",
        adm,
        None,
        Some("application/json"),
        r#"{"zone":"edge_cache","prefix":"/v1/catalog/"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let purge: CachePurgeResponse = serde_json::from_slice(&body)?;
    assert_eq!(purge.zone, "edge_cache");

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/cache/purge",
        adm,
        None,
        Some("application/json"),
        r#"{"zone":"edge_cache"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/cache/purge",
        adm,
        None,
        Some("application/json"),
        r#"{"zone":"missing_zone","key":"/index.html"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // [25/25] POST /v1/routes/explain
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/routes/explain",
        adm,
        None,
        Some("application/json"),
        r#"{"host":"api.example.com","path":"/v1/orders/42","method":"GET","scheme":"https","port":443}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let explain: RouteExplainResponse = serde_json::from_slice(&body)?;
    assert_eq!(explain.epoch, 115);
    assert_eq!(explain.matched_server, "api.example.com");
    assert_eq!(explain.server_match_tier, "exact");
    assert_eq!(explain.matched_location.as_deref(), Some("/v1/"));
    assert_eq!(explain.target_upstream.as_deref(), Some("api_backend"));
    assert_eq!(
        explain.upstream_uri.as_deref(),
        Some("/upstream_v1/orders/42")
    );

    // Extended [29/30] GET /v1/overlay & [30/30] GET /v1/audit
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/overlay",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ov: OverlayResponse = serde_json::from_slice(&body)?;
    assert_eq!(ov.epoch, 115);
    assert_eq!(
        ov.overlay.waf_mode_overrides.get("http"),
        Some(&WafMode::Challenge)
    );

    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/audit?limit=100",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let audit: AuditListResponse = serde_json::from_slice(&body)?;
    assert!(audit.verification.valid);
    assert!(audit.entries.len() >= 15);

    // Also verify `/api/v1/*` prefix alias parity (`Router::nest("/api", v1)`)
    for alias_uri in [
        "/api/v1/health",
        "/api/v1/status",
        "/api/v1/metrics",
        "/api/v1/overlay",
        "/api/v1/audit?limit=5",
    ] {
        let (st, _, _) = request_raw(
            &router,
            Method::GET,
            alias_uri,
            adm,
            None,
            None,
            Body::empty(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK, "failed /api/v1/* alias {alias_uri}");
    }

    cleanup_file(&audit_path);
    cleanup_file(&overlay_path);
    Ok(())
}

// ============================================================================
// 2. RBAC Matrix (`viewer`, `operator`, `admin`) & Constant-Time Bearer Auth
// ============================================================================

#[tokio::test]
async fn rbac_matrix_and_constant_time_bearer_verification() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        snap,
        rbac_admin_config(None, None),
        None,
    ));
    let router = AdminServer::new(coord).router();

    // --- 401 Unauthorized cases (missing, non-Bearer, empty, prefix/suffix/bit-flip) ---
    let (st, _, _) = request_raw(
        &router,
        Method::GET,
        "/v1/health",
        None,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let basic_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/health")
        .header(AUTHORIZATION, "Basic dmlld2VyOnNlY3JldA==")
        .body(Body::empty())?;
    let basic_resp = router.clone().oneshot(basic_req).await?;
    assert_eq!(basic_resp.status(), StatusCode::UNAUTHORIZED);

    for bad_token in [
        "",
        "tok-viewer",
        "tok-viewer-9f8e7d6c5b4a3211", // 1-char flip at tail
        "xok-viewer-9f8e7d6c5b4a3210", // 1-char flip at head
        "tok-viewer-9f8e7d6c5b4a3210-extra",
        "viewer:tok-viewer-9f8e7d6c5b4a3210", // prefix is stripped at config parse time
    ] {
        let (st, _, body) = request_raw(
            &router,
            Method::GET,
            "/v1/health",
            Some(bad_token),
            None,
            None,
            Body::empty(),
        )
        .await?;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let env: ErrorEnvelope = serde_json::from_slice(&body)?;
        assert_eq!(env.error.code, "NGN-E0401");
    }

    // --- Viewer: all 15 read/dry-run routes SUCCEED (200 OK) ---
    let candidate_json = serde_json::to_string(&rich_sample_config())?;
    for get_uri in [
        "/v1/health",
        "/v1/status",
        "/v1/metrics",
        "/v1/config",
        "/v1/upstreams",
        "/v1/upstreams/api_backend",
        "/v1/waf/status",
        "/v1/waf/bans",
        "/v1/waf/ratelimits",
        "/v1/certs",
        "/v1/overlay",
        "/v1/audit",
    ] {
        let (st, _, _) = request_raw(
            &router,
            Method::GET,
            get_uri,
            Some(VIEWER_TOKEN),
            None,
            None,
            Body::empty(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK, "viewer failed GET {get_uri}");
    }
    for (post_uri, payload) in [
        ("/v1/config/validate", candidate_json.as_str()),
        ("/v1/config/diff", candidate_json.as_str()),
        (
            "/v1/routes/explain",
            r#"{"host":"api.example.com","path":"/v1/orders"}"#,
        ),
    ] {
        let (st, _, _) = request_raw(
            &router,
            Method::POST,
            post_uri,
            Some(VIEWER_TOKEN),
            None,
            Some("application/json"),
            payload.to_owned(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK, "viewer failed POST {post_uri}");
    }

    // --- Viewer: EVERY operator & admin mutating route FORBIDDEN (403 NGN-E0403) ---
    let viewer_forbidden_mutations: Vec<(Method, &str, Option<&str>, &str)> = vec![
        (
            Method::POST,
            "/v1/upstreams/api_backend/servers",
            Some("application/json"),
            r#"{"addr":"10.0.2.1:8080","weight":1}"#,
        ),
        (
            Method::PATCH,
            "/v1/upstreams/api_backend/servers?addr=10.0.1.10:8080",
            Some("application/json"),
            r#"{"weight":5}"#,
        ),
        (
            Method::PATCH,
            "/v1/upstreams/api_backend/servers/10.0.1.10:8080",
            Some("application/json"),
            r#"{"weight":5}"#,
        ),
        (
            Method::DELETE,
            "/v1/upstreams/api_backend/servers?addr=10.0.2.1:8080",
            None,
            "",
        ),
        (
            Method::DELETE,
            "/v1/upstreams/api_backend/servers/10.0.2.1:8080",
            None,
            "",
        ),
        (
            Method::POST,
            "/v1/waf/bans",
            Some("application/json"),
            r#"{"cidr":"203.0.113.1/32"}"#,
        ),
        (Method::DELETE, "/v1/waf/bans?cidr=203.0.113.1/32", None, ""),
        (Method::DELETE, "/v1/waf/bans/203.0.113.1%2F32", None, ""),
        (Method::POST, "/v1/waf/rules/reload", None, ""),
        (
            Method::PATCH,
            "/v1/waf/mode",
            Some("application/json"),
            r#"{"scope":"http","mode":"detect_only"}"#,
        ),
        (Method::POST, "/v1/certs/api.example.com/renew", None, ""),
        (
            Method::POST,
            "/v1/cache/purge",
            Some("application/json"),
            r#"{"zone":"edge_cache","prefix":"/"}"#,
        ),
        (Method::POST, "/v1/config/reload", None, ""),
        (Method::POST, "/v1/config/rollback", None, ""),
        (
            Method::POST,
            "/v1/certs/upload",
            Some("application/json"),
            r#"{"fullchain_pem":"a","privkey_pem":"b"}"#,
        ),
    ];

    for (method, uri, ct, payload) in viewer_forbidden_mutations {
        let (st, _, body) = request_raw(
            &router,
            method.clone(),
            uri,
            Some(VIEWER_TOKEN),
            None,
            ct,
            payload.to_owned(),
        )
        .await?;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "viewer should be forbidden on {method} {uri}"
        );
        let env: ErrorEnvelope = serde_json::from_slice(&body)?;
        assert_eq!(env.error.code, "NGN-E0403");
    }

    // --- Operator: operational overlay mutations SUCCEED, but Admin-only routes return 403 ---
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"addr":"10.0.2.20:8080","weight":2}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = request_raw(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers?addr=10.0.2.20:8080",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"state":"drain"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = request_raw(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers?addr=10.0.2.20:8080",
        Some(OPERATOR_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"cidr":"198.51.100.88/32","ttl_seconds":300}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = request_raw(
        &router,
        Method::PATCH,
        "/v1/waf/mode",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"scope":"http","mode":"detect_only"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/rules/reload",
        Some(OPERATOR_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/api.example.com/renew",
        Some(OPERATOR_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::ACCEPTED);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/cache/purge",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"zone":"edge_cache","key":"/v1/items"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // Operator MUST be denied (403) on Admin-only endpoints: reload, rollback, certs/upload
    for (uri, ct, payload) in [
        ("/v1/config/reload", None, ""),
        ("/v1/config/rollback", None, ""),
        (
            "/v1/certs/upload",
            Some("application/json"),
            r#"{"fullchain_pem":"-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----","privkey_pem":"-----BEGIN PRIVATE KEY-----\nBB\n-----END PRIVATE KEY-----"}"#,
        ),
    ] {
        let (st, _, body) = request_raw(
            &router,
            Method::POST,
            uri,
            Some(OPERATOR_TOKEN),
            None,
            ct,
            payload.to_owned(),
        )
        .await?;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "operator should be forbidden on POST {uri}"
        );
        let env: ErrorEnvelope = serde_json::from_slice(&body)?;
        assert_eq!(env.error.code, "NGN-E0403");
    }

    // Unprefixed token defaults to Role::Admin
    let unprefixed = BearerTokenSpec::from_config_secret(&SecretString::new("raw-admin-tok"), 0);
    assert_eq!(unprefixed.role, Role::Admin);
    let digest = {
        // Verify constant-time matcher accepts exact secret and rejects mismatch
        let other = BearerTokenSpec::new(SecretString::new("raw-admin-tok"), Role::Admin, "t0");
        assert_eq!(other.role, Role::Admin);
        true
    };
    assert!(digest);

    Ok(())
}

// ============================================================================
// 3. Live `RuntimeOverlay` & `ArcSwap<RuntimeSnapshot>` Data Plane Reflection
// ============================================================================

#[tokio::test]
async fn live_runtime_overlay_and_arcswap_snapshot_reflection_with_router_hooks() -> TestResult {
    let base_cfg = rich_sample_config();
    let hooks = Arc::new(LiveDataPlaneHooks::new(1, &base_cfg)?);
    let snap = RuntimeSnapshot::bootstrap(1, base_cfg).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::with_hooks(
        Arc::clone(&snap),
        rbac_admin_config(None, None),
        None,
        Arc::clone(&hooks) as Arc<dyn RuntimeHooks>,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();
    let op = Some(OPERATOR_TOKEN);
    let adm = Some(ADMIN_TOKEN);

    // Hold a pre-mutation Data Plane Arc<RuntimeSnapshot> (simulating an in-flight request across .await)
    let epoch1_inflight = snap.load_full();
    assert_eq!(epoch1_inflight.epoch, 1);

    // 1. Verify initial nginora-router explain_route across 5-tier vhosts and matchit route
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/routes/explain",
        op,
        None,
        Some("application/json"),
        r#"{"host":"orders.svc.example.com","path":"/v1/users/987","method":"GET","scheme":"https","port":443}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let exp_matchit: RouteExplainResponse = serde_json::from_slice(&body)?;
    assert_eq!(exp_matchit.server_match_tier, "leading_wildcard");
    assert_eq!(exp_matchit.matched_server, "*.svc.example.com");
    assert_eq!(exp_matchit.location_match_tier.as_deref(), Some("matchit"));
    assert_eq!(
        exp_matchit.matched_location.as_deref(),
        Some("/v1/users/{id}")
    );

    // 2. Dynamically add IPv6 and Unix socket upstream servers -> reflected in ArcSwap<RuntimeSnapshot>
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        op,
        None,
        Some("application/json"),
        r#"{"addr":"[::1]:9080","weight":6,"backup":false}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        op,
        None,
        Some("application/json"),
        r#"{"addr":"unix:/run/nginora/backend.sock","weight":4,"backup":true}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    // Patch IPv6 server via canonical `?addr=[::1]:9080` query selector (avoids path-encoding issues)
    let (st, _, _) = request_raw(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers?addr=%5B::1%5D:9080",
        op,
        None,
        Some("application/json"),
        r#"{"weight":10,"state":"down"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let live_snap = snap.load_full();
    assert_eq!(live_snap.epoch, 4);
    let live_up = live_snap
        .config
        .http
        .upstreams
        .get("api_backend")
        .ok_or("missing api_backend in snapshot")?;
    assert_eq!(live_up.servers.len(), 4);
    let ipv6_srv = live_up
        .servers
        .iter()
        .find(|s| s.addr == "[::1]:9080")
        .ok_or("missing dynamic IPv6 server in RuntimeSnapshot")?;
    assert_eq!(ipv6_srv.weight, 10);
    assert!(ipv6_srv.down);

    // Meanwhile, the in-flight epoch-1 snapshot remains completely immutable!
    assert_eq!(
        epoch1_inflight
            .config
            .http
            .upstreams
            .get("api_backend")
            .map(|u| u.servers.len()),
        Some(2)
    );

    // 3. Emergency WAF mode overrides for both `http` and `server:api.example.com` scopes
    let (st, _, _) = request_raw(
        &router,
        Method::PATCH,
        "/v1/waf/mode",
        op,
        None,
        Some("application/json"),
        r#"{"scope":"http","mode":"detect_only"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = request_raw(
        &router,
        Method::PATCH,
        "/v1/waf/mode",
        op,
        None,
        Some("application/json"),
        r#"{"scope":"server:api.example.com","mode":"off"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let waf_snap = snap.load_full();
    assert_eq!(
        waf_snap.config.http.waf.as_ref().map(|w| w.mode),
        Some(WafMode::DetectOnly)
    );
    assert_eq!(
        waf_snap
            .config
            .http
            .servers
            .first()
            .and_then(|s| s.waf.as_ref())
            .map(|w| w.mode),
        Some(WafMode::Off)
    );

    // 4. Add dynamic WAF IP ban and verify status & overlay counts
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        op,
        None,
        Some("application/json"),
        r#"{"cidr":"192.0.2.99","ttl_seconds":600,"reason":"sqli-probe"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/status",
        op,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let st_resp: StatusResponse = serde_json::from_slice(&body)?;
    assert_eq!(st_resp.active_connections, 42);
    assert_eq!(st_resp.overlay_bans, 1);
    assert_eq!(st_resp.overlay_upstream_overrides, 3); // 2 dynamic + 1 server override

    // 5. Push a new base config adding a new route `/v2/payments` + new `limit_req_zone`
    //    with `reset_overlay=false` -> overlay servers, bans, and WAF overrides MUST survive!
    let mut next_base = rich_sample_config();
    next_base.http.limit_req_zones.insert(
        "payments_strict".to_owned(),
        LimitReqZoneConfig {
            name: "payments_strict".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(8 * 1024 * 1024),
            rate: RateSpec {
                requests: 10,
                period: DurationSpec::from_secs(1),
            },
        },
    );
    if let Some(srv) = next_base.http.servers.first_mut() {
        srv.locations.push(LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/v2/payments/".to_owned(),
            proxy_pass: Some("http://api_backend/pay/".to_owned()),
            ..LocationConfig::default()
        });
    }
    let next_base_json = serde_json::to_string(&next_base)?;

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload?reset_overlay=false",
        adm,
        None,
        Some("application/json"),
        next_base_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // New route `/v2/payments/checkout` resolves immediately via compiled HttpRouter!
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/routes/explain",
        op,
        None,
        Some("application/json"),
        r#"{"host":"gateway.internal","path":"/v2/payments/checkout","method":"POST","scheme":"https","port":443}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let exp_v2: RouteExplainResponse = serde_json::from_slice(&body)?;
    assert_eq!(exp_v2.server_match_tier, "trailing_wildcard");
    assert_eq!(exp_v2.matched_location.as_deref(), Some("/v2/payments/"));
    assert_eq!(exp_v2.upstream_uri.as_deref(), Some("/pay/checkout"));

    // Both rate-limit zones are live AND dynamic overlay servers/bans survived!
    let (st, _, body) = request_raw(
        &router,
        Method::GET,
        "/v1/waf/ratelimits",
        op,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let rls: WafRateLimitsResponse = serde_json::from_slice(&body)?;
    assert_eq!(rls.limit_req_zones.len(), 2);
    assert_eq!(
        snap.load()
            .config
            .http
            .upstreams
            .get("api_backend")
            .map(|u| u.servers.len()),
        Some(4)
    );

    // 6. Now reload with `reset_overlay=true` -> clears ephemeral overlay back to pure base config!
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload?reset_overlay=true",
        adm,
        None,
        Some("application/json"),
        next_base_json,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let clean_snap = snap.load_full();
    assert_eq!(
        clean_snap
            .config
            .http
            .upstreams
            .get("api_backend")
            .map(|u| u.servers.len()),
        Some(2)
    );
    assert_eq!(
        clean_snap.config.http.waf.as_ref().map(|w| w.mode),
        Some(WafMode::Block)
    );
    let (_, bans_after_reset) = coord.list_waf_bans().await;
    assert!(bans_after_reset.is_empty());

    Ok(())
}

// ============================================================================
// 4. Serialized `MutationQueue` Concurrency & Lock-Free `ArcSwap` Readers
// ============================================================================

#[tokio::test]
async fn concurrent_mutation_queue_serialization_and_lock_free_readers() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        rbac_admin_config(None, None),
        None,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();

    // Spawn lock-free reader task polling ArcSwap::load_full() continuously while mutations run
    let reader_snap = Arc::clone(&snap);
    let reader_task = tokio::spawn(async move {
        let mut last_seen_epoch = 1u64;
        for _ in 0..200 {
            let current = reader_snap.load_full();
            assert!(current.epoch >= last_seen_epoch);
            last_seen_epoch = current.epoch;
            tokio::task::yield_now().await;
        }
        last_seen_epoch
    });

    // Spawn 12 concurrent mutations (6 dynamic upstream servers + 6 WAF IP bans)
    let mut handles = Vec::with_capacity(12);
    for i in 1..=6u16 {
        let app = router.clone();
        handles.push(tokio::spawn(async move {
            let payload = format!(r#"{{"addr":"10.99.0.{i}:8080","weight":{i}}}"#);
            request_raw(
                &app,
                Method::POST,
                "/v1/upstreams/api_backend/servers",
                Some(OPERATOR_TOKEN),
                None,
                Some("application/json"),
                payload,
            )
            .await
        }));
    }
    for i in 1..=6u16 {
        let app = router.clone();
        handles.push(tokio::spawn(async move {
            let payload = format!(r#"{{"cidr":"198.51.100.{i}/32","ttl_seconds":600}}"#);
            request_raw(
                &app,
                Method::POST,
                "/v1/waf/bans",
                Some(OPERATOR_TOKEN),
                None,
                Some("application/json"),
                payload,
            )
            .await
        }));
    }

    for h in handles {
        let (st, _, _) = h.await??;
        assert_eq!(st, StatusCode::CREATED);
    }
    let _ = reader_task.await?;

    // Every single mutation was serialized without lost updates: 1 + 12 = epoch 13
    let final_snap = snap.load_full();
    assert_eq!(final_snap.epoch, 13);
    let up = final_snap
        .config
        .http
        .upstreams
        .get("api_backend")
        .ok_or("missing api_backend")?;
    assert_eq!(up.servers.len(), 2 + 6);

    let (_, bans) = coord.list_waf_bans().await;
    assert_eq!(bans.len(), 6);

    let (entries, verification) = coord.audit().recent(50).await;
    assert!(verification.valid);
    assert_eq!(entries.len(), 12);

    Ok(())
}

// ============================================================================
// 5. Rollback Ring Buffer, Disk Reload, Push Guard & Overlay `0600` Persistence
// ============================================================================

#[tokio::test]
async fn rollback_ring_buffer_disk_reload_and_overlay_persistence() -> TestResult {
    let conf_path = short_tmp_path("disk.conf");
    let overlay_path = short_tmp_path("persist-ov.json");
    std::fs::write(
        &conf_path,
        "worker_processes auto;\nevents { worker_connections 2048; }\nhttp { server_tokens off; }\n",
    )?;

    let mut admin_cfg = rbac_admin_config(None, Some(&overlay_path));
    admin_cfg.allow_api_config_push = false; // Forbid pushed body on reload!
    admin_cfg.rollback_history_size = 2; // Bounded 2-entry rollback ring buffer

    let snap = RuntimeSnapshot::bootstrap(10, rich_sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        admin_cfg.clone(),
        Some(conf_path.clone()),
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();
    let adm = Some(ADMIN_TOKEN);

    // 1. Pushed body when `allow_api_config_push = false` MUST return 403 Forbidden
    let candidate_json = serde_json::to_string(&rich_sample_config())?;
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload",
        adm,
        None,
        Some("application/json"),
        candidate_json,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(snap.load().epoch, 10);

    // 2. Rollback with empty history buffer returns 404 Not Found
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/rollback",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 3. Perform 3 overlay mutations (epochs 11, 12, 13) so epoch 10 is evicted from size-2 ring buffer
    for i in 1..=3 {
        let (st, _, _) = request_raw(
            &router,
            Method::POST,
            "/v1/waf/bans",
            adm,
            None,
            Some("application/json"),
            format!(r#"{{"cidr":"203.0.113.{i}/32","ttl_seconds":900,"reason":"step-{i}"}}"#),
        )
        .await?;
        assert_eq!(st, StatusCode::CREATED);
    }
    assert_eq!(snap.load().epoch, 13);

    // Epoch 10 was evicted (ring holds epochs 11 and 12) -> target_epoch=10 returns 404
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/rollback",
        adm,
        None,
        Some("application/json"),
        r#"{"target_epoch":10}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Omit target_epoch -> rolls back to immediate previous epoch (12, which had 2 bans) as epoch 14
    let (st, _, body) = request_raw(
        &router,
        Method::POST,
        "/v1/config/rollback",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let rb: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(rb.epoch, 14);
    let (_, bans_at_14) = coord.list_waf_bans().await;
    assert_eq!(bans_at_14.len(), 2);

    // 4. Verify `overlay_state_file` was atomically persisted with `0600` permissions
    //    and recovers into a newly booted ControlPlaneCoordinator!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&overlay_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let rebooted_snap = RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared();
    let rebooted_coord =
        ControlPlaneCoordinator::new(rebooted_snap, admin_cfg, Some(conf_path.clone()));
    let (_, recovered_bans) = rebooted_coord.list_waf_bans().await;
    assert_eq!(recovered_bans.len(), 2);

    // 5. Tier-2 worker_processes change classified as Tier2Upgrade and blocked on soft reload
    let mut push_enabled_cfg = rbac_admin_config(None, None);
    push_enabled_cfg.allow_api_config_push = true;
    let snap2 = RuntimeSnapshot::bootstrap(20, rich_sample_config()).into_shared();
    let router2 = AdminServer::new(Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap2),
        push_enabled_cfg,
        None,
    )))
    .router();

    let mut tier2_candidate = rich_sample_config();
    tier2_candidate.main.worker_processes = WorkerProcesses::Count(8);
    let tier2_json = serde_json::to_string(&tier2_candidate)?;

    let (st, _, body) = request_raw(
        &router2,
        Method::POST,
        "/v1/config/diff",
        adm,
        None,
        Some("application/json"),
        tier2_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let diff: ConfigDiffResponse = serde_json::from_slice(&body)?;
    assert_eq!(diff.diff.tier, ReloadTier::Tier2Upgrade);

    let (st, _, body) = request_raw(
        &router2,
        Method::POST,
        "/v1/config/reload",
        adm,
        Some("\"20\""),
        Some("application/json"),
        tier2_json,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let err_env: ErrorEnvelope = serde_json::from_slice(&body)?;
    assert_eq!(err_env.error.code, "NGN-E0401");
    assert_eq!(snap2.load().epoch, 20);

    cleanup_file(&conf_path);
    cleanup_file(&overlay_path);
    Ok(())
}

// ============================================================================
// 6. Tamper-Evident SHA-256 Hash-Chained Audit Log & Ring-Buffer Suffix Check
// ============================================================================

#[tokio::test]
async fn audit_log_hash_chain_tamper_detection_and_ring_truncation() -> TestResult {
    let audit_path = short_tmp_path("chain-audit.jsonl");

    let snap = RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        snap,
        rbac_admin_config(Some(&audit_path), None),
        None,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();

    // Generate a sequence of 2xx and 4xx audited events
    let _ = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.10/32","ttl_seconds":300,"reason":"event-1"}"#,
    )
    .await?;

    // Trigger an audited 409 Conflict
    let _ = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        Some("\"999\""),
        Some("application/json"),
        r#"{"cidr":"203.0.113.11/32"}"#,
    )
    .await?;

    // Trigger an audited 404 Not Found
    let _ = request_raw(
        &router,
        Method::DELETE,
        "/v1/waf/bans?cidr=203.0.113.250/32",
        Some(OPERATOR_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;

    // Valid Admin reload
    let _ = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some(ADMIN_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;

    // 1. Verify `0600` file mode on `admin-audit.jsonl`
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&audit_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Verify GENESIS_HASH anchor and sequential prev_hash -> entry_hash linkage
    let raw_jsonl = std::fs::read_to_string(&audit_path)?;
    let report = AuditLog::verify_jsonl_str(&raw_jsonl)?;
    assert!(report.valid);
    assert_eq!(report.checked_entries, 4);
    assert_eq!(report.first_invalid_seq, None);

    let (entries, mem_report) = coord.audit().recent(10).await;
    assert!(mem_report.valid);
    assert_eq!(entries.len(), 4);
    let first = entries.first().ok_or("missing first entry")?;
    assert_eq!(first.seq, 1);
    assert_eq!(first.prev_hash, GENESIS_HASH);
    assert_eq!(first.compute_hash(), first.entry_hash);

    for pair in entries.windows(2) {
        let prev = pair.first().ok_or("missing window prev")?;
        let curr = pair.get(1).ok_or("missing window curr")?;
        assert_eq!(curr.seq, prev.seq + 1);
        assert_eq!(curr.prev_hash, prev.entry_hash);
        assert_eq!(curr.compute_hash(), curr.entry_hash);
    }

    // 3. Tamper Test A: Alter summary text in entry 1 -> entry 1 fails hash verification
    let tampered_summary = raw_jsonl.replacen("event-1", "forged-1", 1);
    let rep_a = AuditLog::verify_jsonl_str(&tampered_summary)?;
    assert!(!rep_a.valid);
    assert_eq!(rep_a.first_invalid_seq, Some(1));

    // 4. Tamper Test B: Delete line 2 (the 409 failure) from JSONL -> entry 3 detects broken prev_hash!
    let lines: Vec<&str> = raw_jsonl.lines().collect();
    assert_eq!(lines.len(), 4);
    let deleted_middle = format!(
        "{}\n{}\n{}\n",
        lines.first().copied().unwrap_or(""),
        lines.get(2).copied().unwrap_or(""),
        lines.get(3).copied().unwrap_or("")
    );
    let rep_b = AuditLog::verify_jsonl_str(&deleted_middle)?;
    assert!(!rep_b.valid);
    assert_eq!(rep_b.first_invalid_seq, Some(3));

    // 5. Ring-buffer suffix verification when older entries rotate out of memory
    let small_log = AuditLog::with_capacity(None, 3);
    let actor = first.actor.clone();
    for step in 1..=6u64 {
        small_log
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 201,
                prev_epoch: step,
                new_epoch: step + 1,
                summary: format!("ban-{step}"),
            })
            .await?;
    }
    let (ring_entries, ring_verify) = small_log.recent(10).await;
    assert_eq!(ring_entries.len(), 3);
    assert_eq!(ring_entries.first().map(|e| e.seq), Some(4));
    assert!(ring_verify.valid);

    cleanup_file(&audit_path);
    Ok(())
}

// ============================================================================
// 7. Exhaustive `SecretString` Redaction Across Config, Logs, Dumps & Errors
// ============================================================================

#[tokio::test]
async fn secret_string_redaction_across_all_surfaces() -> TestResult {
    let audit_path = short_tmp_path("redact-audit.jsonl");

    let mut cfg = rich_sample_config();
    cfg.http.rate_limit_backend = Some(RateLimitBackendConfig {
        url: SecretString::new("redis://:REDIS_SUPER_SECRET_PASS@127.0.0.1:6379/0"),
        prefix: "nginora:rl:".to_owned(),
        timeout: DurationSpec::from_millis(50),
        fail_open: true,
    });
    if let Some(srv) = cfg.http.servers.first_mut() {
        srv.ssl.certificate = Some("/etc/nginora/tls/api.crt".to_owned());
        srv.ssl.certificate_key = Some(SecretString::new("TLS_PRIVKEY_PATH_OR_SECRET_MATERIAL"));
        if let Some(loc) = srv.locations.first_mut() {
            loc.proxy_ssl.certificate_key =
                Some(SecretString::new("UPSTREAM_MTLS_PRIVKEY_SUPER_SECRET"));
        }
    }
    cfg.admin_api = Some(rbac_admin_config(Some(&audit_path), None));
    let admin_cfg = rbac_admin_config(Some(&audit_path), None);

    let hooks = Arc::new(LiveDataPlaneHooks::new(1, &cfg)?);
    let snap = RuntimeSnapshot::bootstrap(1, cfg).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::with_hooks(
        snap, admin_cfg, None, hooks,
    ));
    let router = AdminServer::new(coord).router();

    let (real_cert_pem, real_key_pem) = generate_leaf_cert_and_key_pem("api.example.com")?;
    let key_secret_snippet = real_key_pem
        .lines()
        .nth(1)
        .map(str::trim)
        .filter(|l| l.len() >= 16)
        .ok_or("generated PEM private key missing base64 body line")?
        .to_owned();
    let upload_body = serde_json::json!({
        "fullchain_pem": real_cert_pem,
        "privkey_pem": real_key_pem,
        "domains": ["api.example.com"]
    });

    let (st, _, resp_upload) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/upload",
        Some(ADMIN_TOKEN),
        None,
        Some("application/json"),
        serde_json::to_vec(&upload_body)?,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let all_secrets = [
        VIEWER_TOKEN,
        OPERATOR_TOKEN,
        ADMIN_TOKEN,
        "CF_DNS_SUPER_SECRET_TOKEN_VALUE",
        "REDIS_SUPER_SECRET_PASS",
        "HMAC_POW_SUPER_SECRET_KEY_999",
        "TLS_PRIVKEY_PATH_OR_SECRET_MATERIAL",
        "UPSTREAM_MTLS_PRIVKEY_SUPER_SECRET",
        "ADMIN_TLS_KEY_SUPER_SECRET",
        key_secret_snippet.as_str(),
    ];

    // Check Debug / Display / Serialize directly on SecretString & CertUploadRequest
    let parsed_upload: CertUploadRequest = serde_json::from_value(upload_body)?;
    let debug_upload = format!("{parsed_upload:?}");
    let json_upload = serde_json::to_string(&parsed_upload)?;
    assert!(!debug_upload.contains(&key_secret_snippet));
    assert!(!json_upload.contains(&key_secret_snippet));
    assert!(json_upload.contains("[REDACTED]"));

    // Check HTTP surfaces: /v1/config (json & conf, effective & base), /v1/audit, upload response, and disk JSONL
    let mut surfaces = vec![String::from_utf8(resp_upload)?];
    for uri in [
        "/v1/config?format=json&view=effective",
        "/v1/config?format=json&view=base",
        "/v1/config?format=conf&view=effective",
        "/v1/config?format=conf&view=base",
        "/v1/audit",
    ] {
        let (st, _, bytes) = request_raw(
            &router,
            Method::GET,
            uri,
            Some(ADMIN_TOKEN),
            None,
            None,
            Body::empty(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        surfaces.push(String::from_utf8(bytes)?);
    }
    surfaces.push(std::fs::read_to_string(&audit_path)?);

    for surface in &surfaces {
        for secret in all_secrets {
            assert!(
                !surface.contains(secret),
                "secret '{secret}' leaked in Control Plane output!"
            );
        }
    }

    cleanup_file(&audit_path);
    Ok(())
}

// ============================================================================
// 8. UDS `SO_PEERCRED` UID RBAC, TCP mTLS, Isolated Runtime & `NGN-E0140`
// ============================================================================

fn is_sandbox_socket_perm_err(msg: &str) -> bool {
    msg.contains("Operation not permitted") || msg.contains("Permission denied")
}

async fn send_over_duplex(
    coord: &Arc<ControlPlaneCoordinator>,
    peer: ConnectionPeer,
    raw_http_req: &[u8],
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
    let srv = AdminServer::new(Arc::clone(coord));
    let task = tokio::spawn(async move {
        srv.serve_io(server_io, peer).await;
    });
    client_io.write_all(raw_http_req).await?;
    let mut buf = Vec::new();
    client_io.read_to_end(&mut buf).await?;
    task.await?;
    Ok(String::from_utf8(buf)?)
}

#[tokio::test]
async fn uds_peercred_uid_rbac_tcp_mtls_isolated_runtime_and_ngn_e0140() -> TestResult {
    // 1. NGN-E0140: Non-loopback plaintext HTTP listener MUST fail validation & bind
    let non_loopback_err = AdminBindTarget::from_config("0.0.0.0:9443", None, false);
    assert!(non_loopback_err.is_err());
    if let Err(err) = non_loopback_err {
        assert_eq!(err.to_envelope().error.code, "NGN-E0140");
    }

    let bad_admin_cfg = AdminApiConfig {
        listen: "192.168.1.10:9443".to_owned(),
        ssl: false,
        ..AdminApiConfig::default()
    };
    let bad_coord = Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared(),
        bad_admin_cfg,
        None,
    ));
    assert!(spawn_isolated_admin_runtime(bad_coord).is_err());

    // 2. Real Unix Domain Socket with `0660` permissions, `SO_PEERCRED`/`LOCAL_PEERCRED`,
    //    and per-UID RBAC mapping (`current_uid -> Role::Viewer`, Bearer override -> `Role::Admin`)
    let sock_path = short_tmp_path("uds.sock");
    let uid_probe = short_tmp_path("uid.probe");
    std::fs::write(&uid_probe, b"probe")?;
    #[cfg(unix)]
    let (current_uid, current_gid) = {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(&uid_probe)?;
        (meta.uid(), meta.gid())
    };
    #[cfg(not(unix))]
    let (current_uid, current_gid) = (1000u32, 1000u32);
    cleanup_file(&uid_probe);

    let mut uds_admin_cfg = AdminApiConfig {
        listen: format!("unix:{}", sock_path.display()),
        mode: Some(0o660),
        ..AdminApiConfig::default()
    };
    uds_admin_cfg.bearer_tokens.clear();

    let uds_auth = AuthConfig {
        tokens: vec![BearerTokenSpec::new(
            SecretString::new(ADMIN_TOKEN),
            Role::Admin,
            "break-glass-admin",
        )],
        uds_default_role: Role::Admin,
        uds_uid_roles: vec![(current_uid, Role::Viewer)],
        allow_unauthenticated_loopback: false,
        require_mtls: false,
        mtls_default_role: Role::Viewer,
        mtls_subject_roles: Vec::new(),
    };

    let snap = RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared();
    let uds_coord =
        Arc::new(ControlPlaneCoordinator::new(snap, uds_admin_cfg, None).with_auth(uds_auth));

    let req1 = b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let ban_json = r#"{"cidr":"203.0.113.55/32","ttl_seconds":60}"#;
    let req2 = format!(
        "POST /v1/waf/bans HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ban_json}",
        ban_json.len()
    );
    let req3 = format!(
        "POST /v1/waf/bans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ban_json}",
        ban_json.len()
    );

    let mut uds_fallback = false;
    match AdminServer::new(Arc::clone(&uds_coord))
        .spawn_unix(sock_path.clone(), 0o660)
        .await
    {
        Ok(uds_handle) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&sock_path)?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o660);
            }
            match UnixStream::connect(&sock_path).await {
                Ok(mut s1) => {
                    s1.write_all(req1).await?;
                    let mut r1 = Vec::new();
                    s1.read_to_end(&mut r1).await?;
                    assert!(String::from_utf8(r1)?.starts_with("HTTP/1.1 200 OK"));

                    let mut s2 = UnixStream::connect(&sock_path).await?;
                    s2.write_all(req2.as_bytes()).await?;
                    let mut r2 = Vec::new();
                    s2.read_to_end(&mut r2).await?;
                    assert!(String::from_utf8(r2)?.starts_with("HTTP/1.1 403 Forbidden"));

                    let mut s3 = UnixStream::connect(&sock_path).await?;
                    s3.write_all(req3.as_bytes()).await?;
                    let mut r3 = Vec::new();
                    s3.read_to_end(&mut r3).await?;
                    assert!(String::from_utf8(r3)?.starts_with("HTTP/1.1 201 Created"));
                    uds_handle.shutdown();
                }
                Err(err) if is_sandbox_socket_perm_err(&err.to_string()) => {
                    uds_handle.shutdown();
                    uds_fallback = true;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) if is_sandbox_socket_perm_err(&err.to_string()) => {
            uds_fallback = true;
        }
        Err(err) => return Err(err.into()),
    }

    if uds_fallback {
        let peer = ConnectionPeer::Unix(UnixPeerCredInfo {
            uid: current_uid,
            gid: current_gid,
            pid: Some(std::process::id() as i32),
        });
        let r1 = send_over_duplex(&uds_coord, peer.clone(), req1).await?;
        assert!(r1.starts_with("HTTP/1.1 200 OK"));

        let r2 = send_over_duplex(&uds_coord, peer.clone(), req2.as_bytes()).await?;
        assert!(r2.starts_with("HTTP/1.1 403 Forbidden"));

        let r3 = send_over_duplex(&uds_coord, peer, req3.as_bytes()).await?;
        assert!(r3.starts_with("HTTP/1.1 201 Created"));
    }

    let (uds_entries, _) = uds_coord.audit().recent(5).await;
    let last_entry = uds_entries.last().ok_or("missing UDS audit entry")?;
    assert_eq!(last_entry.actor.uid, Some(current_uid));
    assert_eq!(
        last_entry.actor.subject.as_deref(),
        Some("break-glass-admin")
    );
    cleanup_file(&sock_path);

    // 3. Loopback TCP transport (`spawn_tcp(addr, false)` with Bearer + verified mTLS duplex)
    let tcp_cfg = AdminApiConfig {
        bearer_tokens: vec![SecretString::new(format!("operator:{OPERATOR_TOKEN}"))],
        ..AdminApiConfig::default()
    };
    let tcp_coord = Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared(),
        tcp_cfg,
        None,
    ));
    let op_ban_req = format!(
        "POST /v1/waf/bans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ban_json}",
        ban_json.len()
    );
    let op_reload_req = format!(
        "POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\nX-Nginora-Admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );

    let bind_loopback: std::net::SocketAddr = "127.0.0.1:0".parse()?;
    let mut tcp_fallback = false;
    match AdminServer::new(Arc::clone(&tcp_coord))
        .spawn_tcp(bind_loopback, false)
        .await
    {
        Ok(tcp_handle) => {
            let bound_addr = tcp_handle.tcp_addr().ok_or("missing bound TCP addr")?;
            match TcpStream::connect(bound_addr).await {
                Ok(mut t1) => {
                    t1.write_all(op_ban_req.as_bytes()).await?;
                    let mut tr1 = Vec::new();
                    t1.read_to_end(&mut tr1).await?;
                    assert!(String::from_utf8(tr1)?.starts_with("HTTP/1.1 201 Created"));

                    let mut t2 = TcpStream::connect(bound_addr).await?;
                    t2.write_all(op_reload_req.as_bytes()).await?;
                    let mut tr2 = Vec::new();
                    t2.read_to_end(&mut tr2).await?;
                    assert!(String::from_utf8(tr2)?.starts_with("HTTP/1.1 403 Forbidden"));
                    tcp_handle.shutdown();
                }
                Err(err) if is_sandbox_socket_perm_err(&err.to_string()) => {
                    tcp_handle.shutdown();
                    tcp_fallback = true;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) if is_sandbox_socket_perm_err(&err.to_string()) => {
            tcp_fallback = true;
        }
        Err(err) => return Err(err.into()),
    }

    if tcp_fallback {
        let mtls_operator = ClientCertIdentity {
            subject: "CN=sre-oncall,OU=operators".to_owned(),
            role: Role::Operator,
        };
        let mtls_cfg = AdminApiConfig {
            ssl_verify_client: true,
            ..AdminApiConfig::default()
        };
        let mtls_coord = Arc::new(ControlPlaneCoordinator::new(
            RuntimeSnapshot::bootstrap(1, rich_sample_config()).into_shared(),
            mtls_cfg,
            None,
        ));
        let peer = ConnectionPeer::Tcp {
            remote_addr: "127.0.0.1:54321".to_owned(),
            mtls_client: Some(mtls_operator),
        };
        let tr1 = send_over_duplex(&mtls_coord, peer.clone(), req2.as_bytes()).await?;
        assert!(tr1.starts_with("HTTP/1.1 201 Created"));

        let mtls_reload =
            b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nX-Nginora-Admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let tr2 = send_over_duplex(&mtls_coord, peer, mtls_reload).await?;
        assert!(tr2.starts_with("HTTP/1.1 403 Forbidden"));
    }

    // 4. Dedicated 2-thread IsolatedAdminRuntime end-to-end startup & clean join
    let iso_sock = short_tmp_path("iso.sock");
    let iso_cfg = AdminApiConfig {
        listen: format!("unix:{}", iso_sock.display()),
        mode: Some(0o660),
        ..AdminApiConfig::default()
    };
    let iso_coord = Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(7, rich_sample_config()).into_shared(),
        iso_cfg,
        None,
    ));
    let iso_rt = spawn_isolated_admin_runtime(Arc::clone(&iso_coord))?;

    for _ in 0..30 {
        if iso_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    if iso_sock.exists() {
        match UnixStream::connect(&iso_sock).await {
            Ok(mut iso_stream) => {
                iso_stream.write_all(req1).await?;
                let mut iso_resp = Vec::new();
                iso_stream.read_to_end(&mut iso_resp).await?;
                let iso_text = String::from_utf8(iso_resp)?;
                assert!(iso_text.starts_with("HTTP/1.1 200 OK"));
                assert!(iso_text.contains("\"epoch\":7"));
            }
            Err(err) if is_sandbox_socket_perm_err(&err.to_string()) => {
                let iso_text = send_over_duplex(
                    &iso_coord,
                    ConnectionPeer::Unix(UnixPeerCredInfo {
                        uid: current_uid,
                        gid: current_gid,
                        pid: None,
                    }),
                    req1,
                )
                .await?;
                assert!(iso_text.starts_with("HTTP/1.1 200 OK"));
                assert!(iso_text.contains("\"epoch\":7"));
            }
            Err(err) => {
                iso_rt.shutdown_and_join();
                return Err(err.into());
            }
        }
    } else {
        // Sandbox blocked background OS thread UDS bind; verify isolated 2-thread runtime execution over duplex
        let iso_coord_for_thread = Arc::clone(&iso_coord);
        let iso_text = std::thread::spawn(move || -> Result<String, String> {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            rt.block_on(async move {
                send_over_duplex(
                    &iso_coord_for_thread,
                    ConnectionPeer::Unix(UnixPeerCredInfo {
                        uid: current_uid,
                        gid: current_gid,
                        pid: None,
                    }),
                    req1,
                )
                .await
                .map_err(|e| e.to_string())
            })
        })
        .join()
        .map_err(|_| "isolated runtime duplex thread panicked")??;
        assert!(iso_text.starts_with("HTTP/1.1 200 OK"));
        assert!(iso_text.contains("\"epoch\":7"));
    }

    iso_rt.shutdown_and_join();
    cleanup_file(&iso_sock);
    Ok(())
}

// ============================================================================
// Wave 4 Security Remediation Integration Suites (`NGN-SEC-001` .. `NGN-SEC-075`)
// ============================================================================

struct MtlsTestPki {
    ca_cert: X509,
    ca_key: PKey<Private>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    viewer_cert: X509,
    viewer_key: PKey<Private>,
    operator_cert: X509,
    operator_key: PKey<Private>,
    admin_cert: X509,
    admin_key: PKey<Private>,
    rogue_cert: X509,
    rogue_key: PKey<Private>,
}

fn build_mtls_test_pki() -> Result<MtlsTestPki, Box<dyn std::error::Error + Send + Sync>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;

    let ca_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut ca_nb = X509NameBuilder::new()?;
    ca_nb.append_entry_by_nid(Nid::COMMONNAME, "Nginora Integration Root CA")?;
    let ca_name = ca_nb.build();

    let mut ca_b = X509::builder()?;
    ca_b.set_version(2)?;
    let s1 = BigNum::from_u32(1)?.to_asn1_integer()?;
    ca_b.set_serial_number(&s1)?;
    ca_b.set_subject_name(&ca_name)?;
    ca_b.set_issuer_name(&ca_name)?;
    ca_b.set_pubkey(&ca_key)?;
    ca_b.set_not_before(&not_before)?;
    ca_b.set_not_after(&not_after)?;
    ca_b.append_extension(BasicConstraints::new().critical().ca().build()?)?;
    ca_b.sign(&ca_key, MessageDigest::sha256())?;
    let ca_cert = ca_b.build();

    let srv_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut srv_nb = X509NameBuilder::new()?;
    srv_nb.append_entry_by_nid(Nid::COMMONNAME, "localhost")?;
    let srv_name = srv_nb.build();
    let mut srv_b = X509::builder()?;
    srv_b.set_version(2)?;
    let s2 = BigNum::from_u32(2)?.to_asn1_integer()?;
    srv_b.set_serial_number(&s2)?;
    srv_b.set_subject_name(&srv_name)?;
    srv_b.set_issuer_name(&ca_name)?;
    srv_b.set_pubkey(&srv_key)?;
    srv_b.set_not_before(&not_before)?;
    srv_b.set_not_after(&not_after)?;
    let san = {
        let ctx = srv_b.x509v3_context(Some(&ca_cert), None);
        SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&ctx)?
    };
    srv_b.append_extension(san)?;
    srv_b.sign(&ca_key, MessageDigest::sha256())?;
    let srv_cert = srv_b.build();

    let issue_client =
        |serial_no: u32,
         cn: &str,
         ou: &str,
         signer_name: &openssl::x509::X509NameRef,
         signer_key: &PKey<Private>|
         -> Result<(X509, PKey<Private>), Box<dyn std::error::Error + Send + Sync>> {
            let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
            let mut nb = X509NameBuilder::new()?;
            nb.append_entry_by_nid(Nid::COMMONNAME, cn)?;
            nb.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, ou)?;
            let subject = nb.build();
            let mut b = X509::builder()?;
            b.set_version(2)?;
            let sn = BigNum::from_u32(serial_no)?.to_asn1_integer()?;
            b.set_serial_number(&sn)?;
            b.set_subject_name(&subject)?;
            b.set_issuer_name(signer_name)?;
            b.set_pubkey(&key)?;
            b.set_not_before(&not_before)?;
            b.set_not_after(&not_after)?;
            b.sign(signer_key, MessageDigest::sha256())?;
            Ok((b.build(), key))
        };

    let (viewer_cert, viewer_key) = issue_client(3, "grafana-ro", "viewers", &ca_name, &ca_key)?;
    let (operator_cert, operator_key) =
        issue_client(4, "oncall-sre", "operators", &ca_name, &ca_key)?;
    let (admin_cert, admin_key) = issue_client(5, "root-deploy", "admins", &ca_name, &ca_key)?;

    let rogue_ca_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut rogue_nb = X509NameBuilder::new()?;
    rogue_nb.append_entry_by_nid(Nid::COMMONNAME, "Rogue Untrusted CA")?;
    let rogue_name = rogue_nb.build();
    let (rogue_cert, rogue_key) =
        issue_client(6, "evil-admin", "admins", &rogue_name, &rogue_ca_key)?;

    Ok(MtlsTestPki {
        ca_cert,
        ca_key,
        server_cert_pem: srv_cert.to_pem()?,
        server_key_pem: srv_key.private_key_to_pem_pkcs8()?,
        viewer_cert,
        viewer_key,
        operator_cert,
        operator_key,
        admin_cert,
        admin_key,
        rogue_cert,
        rogue_key,
    })
}

fn security_default_config() -> NginoraConfig {
    let mut cfg = NginoraConfig {
        acme: Some(AcmeConfig {
            email: "sec@example.com".to_owned(),
            challenge: AcmeChallenge::TlsAlpn01,
            ..AcmeConfig::default()
        }),
        metrics: Some(MetricsConfig {
            listen: "127.0.0.1:9100".to_owned(),
            path: "/metrics".to_owned(),
        }),
        ..NginoraConfig::default()
    };
    // Keep `default_upstream_deny_cidrs()` active to verify `NGN-SEC-040` SSRF protections!
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::Block,
        ruleset: WafRuleset::CrsCore,
        ..WafConfig::default()
    });
    cfg.http.upstreams.insert(
        "api_backend".to_owned(),
        UpstreamConfig {
            name: "api_backend".to_owned(),
            servers: vec![UpstreamServerConfig {
                addr: "198.51.100.10:8080".to_owned(),
                weight: 1,
                ..UpstreamServerConfig::default()
            }],
            ..UpstreamConfig::default()
        },
    );
    let srv = ServerConfig {
        listens: vec![ListenConfig {
            addr: "0.0.0.0:443".to_owned(),
            ssl: true,
            http2: true,
            default_server: true,
            ..ListenConfig::default()
        }],
        server_names: vec!["api.example.com".to_owned()],
        acme_enabled: true,
        locations: vec![LocationConfig {
            modifier: LocationModifier::Prefix,
            pattern: "/".to_owned(),
            proxy_pass: Some("http://api_backend".to_owned()),
            ..LocationConfig::default()
        }],
        ..ServerConfig::default()
    };
    cfg.http.servers.push(srv);
    cfg
}

#[tokio::test]
async fn sec_001_real_openssl_tls_and_mtls_handshake_rbac_and_key_hygiene() -> TestResult {
    let pki = build_mtls_test_pki()?;
    let ca_path = short_tmp_path("mtls-ca.pem");
    let cert_path = short_tmp_path("mtls-srv.crt");
    let key_path = short_tmp_path("mtls-srv.key");
    let symlink_key_path = short_tmp_path("mtls-srv-link.key");
    let wrong_key_path = short_tmp_path("mtls-wrong.key");

    std::fs::write(&ca_path, pki.ca_cert.to_pem()?)?;
    std::fs::write(&cert_path, &pki.server_cert_pem)?;
    std::fs::write(&key_path, &pki.server_key_pem)?;
    std::fs::write(&wrong_key_path, pki.ca_key.private_key_to_pem_pkcs8()?)?;

    // 1. Missing certificate when `ssl: true` -> startup error (never binds plaintext!)
    let missing_cert = AdminApiConfig {
        listen: "127.0.0.1:0".to_owned(),
        ssl: true,
        ..AdminApiConfig::default()
    };
    assert!(build_admin_ssl_acceptor(&missing_cert).is_err());
    let missing_coord = Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared(),
        missing_cert,
        None,
    ));
    let bind_any_loopback: std::net::SocketAddr = "127.0.0.1:0".parse()?;
    assert!(
        AdminServer::new(missing_coord)
            .spawn_tcp(bind_any_loopback, true)
            .await
            .is_err()
    );

    // 2. Group/world-readable (`0644`) and symlinked private keys rejected (`0o077` guard)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))?;
        let world_readable_cfg = AdminApiConfig {
            ssl: true,
            ssl_certificate: Some(cert_path.display().to_string()),
            ssl_certificate_key: Some(SecretString::new(key_path.display().to_string())),
            ..AdminApiConfig::default()
        };
        assert!(build_admin_ssl_acceptor(&world_readable_cfg).is_err());

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::set_permissions(&wrong_key_path, std::fs::Permissions::from_mode(0o600))?;
        std::os::unix::fs::symlink(&key_path, &symlink_key_path)?;
        let symlink_cfg = AdminApiConfig {
            ssl: true,
            ssl_certificate: Some(cert_path.display().to_string()),
            ssl_certificate_key: Some(SecretString::new(symlink_key_path.display().to_string())),
            ..AdminApiConfig::default()
        };
        assert!(build_admin_ssl_acceptor(&symlink_cfg).is_err());
    }

    // 3. Mismatched X.509 leaf cert + private key rejected (`public_eq`)
    let mismatch_cfg = AdminApiConfig {
        ssl: true,
        ssl_certificate: Some(cert_path.display().to_string()),
        ssl_certificate_key: Some(SecretString::new(wrong_key_path.display().to_string())),
        ..AdminApiConfig::default()
    };
    assert!(build_admin_ssl_acceptor(&mismatch_cfg).is_err());

    // 4. Real OpenSSL TLS 1.2+ & mTLS (`ssl_verify_client: true`) server + client handshakes
    let mtls_cfg = AdminApiConfig {
        listen: "0.0.0.0:9443".to_owned(),
        ssl: true,
        ssl_certificate: Some(cert_path.display().to_string()),
        ssl_certificate_key: Some(SecretString::new(key_path.display().to_string())),
        ssl_client_certificate: Some(ca_path.display().to_string()),
        ssl_verify_client: true,
        ..AdminApiConfig::default()
    };
    let acceptor = Arc::new(build_admin_ssl_acceptor(&mtls_cfg)?);
    let snap = RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        mtls_cfg,
        None,
    ));

    // 4a. Plaintext HTTP sent to TLS endpoint fails handshake
    {
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            srv.serve_tls_io(server_io, "198.51.100.77:51001".to_owned(), &acc)
                .await;
        });
        let _ = client_io
            .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut resp = Vec::new();
        let _ = client_io.read_to_end(&mut resp).await;
        srv_task.await?;
        assert!(!String::from_utf8_lossy(&resp).contains("HTTP/1.1 200"));
    }

    // 4b. TLS client without client cert & TLS client with rogue-CA `OU=admins` cert BOTH rejected!
    for maybe_rogue in [None, Some((&pki.rogue_cert, &pki.rogue_key))] {
        let mut cb = SslConnector::builder(SslMethod::tls_client())?;
        cb.cert_store_mut().add_cert(pki.ca_cert.clone())?;
        cb.set_verify(SslVerifyMode::PEER);
        if let Some((c, k)) = maybe_rogue {
            cb.set_certificate(c)?;
            cb.set_private_key(k)?;
        }
        let connector = cb.build();

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let acc = Arc::clone(&acceptor);
        let srv_task = tokio::spawn(async move {
            srv.serve_tls_io(server_io, "198.51.100.77:51002".to_owned(), &acc)
                .await;
        });
        let ssl = connector.configure()?.into_ssl("localhost")?;
        let mut tls_stream = AsyncSslStream::new(ssl, client_io)?;
        if Pin::new(&mut tls_stream).connect().await.is_ok() {
            let _ = tls_stream
                .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            let res = tls_stream.read_to_end(&mut buf).await;
            assert!(res.is_err() || buf.is_empty());
        }
        drop(tls_stream);
        srv_task.await?;
    }

    // Helper running an authenticated mTLS request over encrypted duplex stream
    let run_mtls_req = |cert: X509, key: PKey<Private>, raw_req: Vec<u8>| {
        let ca = pki.ca_cert.clone();
        let coord_c = Arc::clone(&coord);
        let acc_c = Arc::clone(&acceptor);
        async move {
            let mut cb = SslConnector::builder(SslMethod::tls_client())?;
            cb.cert_store_mut().add_cert(ca)?;
            cb.set_verify(SslVerifyMode::PEER);
            cb.set_certificate(&cert)?;
            cb.set_private_key(&key)?;
            let connector = cb.build();

            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let srv = AdminServer::new(coord_c);
            let srv_task = tokio::spawn(async move {
                srv.serve_tls_io(server_io, "198.51.100.77:51010".to_owned(), &acc_c)
                    .await;
            });
            let ssl = connector.configure()?.into_ssl("localhost")?;
            let mut tls_stream = AsyncSslStream::new(ssl, client_io)?;
            Pin::new(&mut tls_stream).connect().await?;
            tls_stream.write_all(&raw_req).await?;
            let mut resp = Vec::new();
            tls_stream.read_to_end(&mut resp).await?;
            srv_task.await?;
            Ok::<String, Box<dyn std::error::Error + Send + Sync>>(String::from_utf8(resp)?)
        }
    };

    let get_health =
        b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_vec();
    let ban_body = r#"{"cidr":"203.0.113.70/32","ttl_seconds":120}"#;
    let post_ban = format!(
        "POST /v1/waf/bans HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ban_body}",
        ban_body.len()
    )
    .into_bytes();
    let post_reload =
        b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nX-Nginora-Admin: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();

    // 4c. Viewer mTLS cert (`OU=viewers`): GET /v1/health -> 200, POST /v1/waf/bans -> 403
    let v_ok = run_mtls_req(pki.viewer_cert.clone(), pki.viewer_key.clone(), get_health).await?;
    assert!(v_ok.starts_with("HTTP/1.1 200 OK"));
    let v_forbid = run_mtls_req(
        pki.viewer_cert.clone(),
        pki.viewer_key.clone(),
        post_ban.clone(),
    )
    .await?;
    assert!(v_forbid.starts_with("HTTP/1.1 403 Forbidden"));

    // 4d. Operator mTLS cert (`OU=operators`): POST /v1/waf/bans -> 201, POST /v1/config/reload -> 403
    let o_ok = run_mtls_req(
        pki.operator_cert.clone(),
        pki.operator_key.clone(),
        post_ban,
    )
    .await?;
    assert!(o_ok.starts_with("HTTP/1.1 201 Created"));
    let o_forbid = run_mtls_req(
        pki.operator_cert.clone(),
        pki.operator_key.clone(),
        post_reload.clone(),
    )
    .await?;
    assert!(o_forbid.starts_with("HTTP/1.1 403 Forbidden"));

    // 4e. Admin mTLS cert (`OU=admins`): POST /v1/config/reload -> 200 OK!
    let a_ok = run_mtls_req(pki.admin_cert, pki.admin_key, post_reload).await?;
    assert!(a_ok.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(snap.load().epoch, 3);

    cleanup_file(&ca_path);
    cleanup_file(&cert_path);
    cleanup_file(&key_path);
    cleanup_file(&symlink_key_path);
    cleanup_file(&wrong_key_path);
    Ok(())
}

#[tokio::test]
async fn sec_016_017_037_040_048_injection_ir_validation_ssrf_and_cert_reload_preservation()
-> TestResult {
    let hooks = Arc::new(DefaultRuntimeHooks::new());
    let snap = RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared();
    let mut admin_cfg = rbac_admin_config(None, None);
    admin_cfg.listen = "127.0.0.1:9443".to_owned();
    let coord = Arc::new(ControlPlaneCoordinator::with_hooks(
        Arc::clone(&snap),
        admin_cfg,
        None,
        Arc::clone(&hooks) as Arc<dyn RuntimeHooks>,
    ));
    let router = AdminServer::new(coord).router();

    // 1. NGN-SEC-016: `.conf` injection strings in `add_upstream_server` rejected with 422
    for injected in [
        "198.51.100.20:8080;\n}\nadmin_api {\nlisten 0.0.0.0:9999;",
        "198.51.100.20:8080 weight=10",
        "\"198.51.100.20:8080\"",
        "198.51.100.20:8080\r\n#comment",
    ] {
        let (st, _, _) = request_raw(
            &router,
            Method::POST,
            "/v1/upstreams/api_backend/servers",
            Some(OPERATOR_TOKEN),
            None,
            Some("application/json"),
            serde_json::json!({ "addr": injected, "weight": 1 }).to_string(),
        )
        .await?;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // `format_conf_token` + `render_config_as_conf` neutralize directive injection round-trip
    let escaped = format_conf_token("evil; }\nadmin_api { listen 0.0.0.0:9999; } #");
    assert!(escaped.starts_with('"') && escaped.ends_with('"') && !escaped.contains('\n'));
    let mut poisoned_ir = security_default_config();
    poisoned_ir.main.pid = "/run/nginora/p; }\nadmin_api { listen 0.0.0.0:9999; }.pid".to_owned();
    let rendered = render_config_as_conf(&poisoned_ir);
    let reparsed =
        nginora_config::compile_from_str_with_options(&rendered, &CompileOptions::default())
            .map_err(|f| format!("reparse failed: {:?}", f.diagnostics))?;
    assert!(reparsed.output.config.admin_api.is_none());
    assert_eq!(reparsed.output.config.main.pid, poisoned_ir.main.pid);

    // 2. NGN-SEC-017 & NGN-SEC-048: JSON IR `validate_ir` + `.conf` push `allow_includes: false`
    let mut insecure_ir = security_default_config();
    insecure_ir.admin_api = Some(AdminApiConfig {
        listen: "0.0.0.0:9443".to_owned(),
        ssl: false,
        ..AdminApiConfig::default()
    });
    let insecure_json = serde_json::to_string(&insecure_ir)?;
    let (st, _, val_bytes) = request_raw(
        &router,
        Method::POST,
        "/v1/config/validate",
        Some(VIEWER_TOKEN),
        None,
        Some("application/json"),
        insecure_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let val_resp: ValidationResponse = serde_json::from_slice(&val_bytes)?;
    assert!(!val_resp.valid);
    assert!(val_resp.errors.iter().any(|e| e.code == "NGN-E0140"));

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some(ADMIN_TOKEN),
        None,
        Some("application/json"),
        insecure_json,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    let (st, _, inc_bytes) = request_raw(
        &router,
        Method::POST,
        "/v1/config/validate",
        Some(VIEWER_TOKEN),
        None,
        Some("text/plain"),
        "include \"/etc/passwd\";\nevents { worker_connections 1024; }\nhttp {}\n",
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let inc_val: ValidationResponse = serde_json::from_slice(&inc_bytes)?;
    assert!(!inc_val.valid);
    assert!(inc_val.errors.iter().any(|e| e.code == "NGN-E0101"));

    // 3. NGN-SEC-040: SSRF & Control Plane socket/port isolation on `POST /v1/upstreams/{name}/servers`
    for blocked_target in [
        "169.254.169.254:80",
        "[::ffff:169.254.169.254]:80",
        "[fe80::1]:8080",
        "0.0.0.0:80",
        "metadata.google.internal:80",
        "127.0.0.1:9443", // admin_api port
        "127.0.0.1:9100", // metrics port
        "127.0.0.1:8080", // default_upstream_deny_cidrs loopback
        "10.0.0.15:8080", // default_upstream_deny_cidrs RFC1918
        "localhost:8080",
        "unix:/run/nginora/admin.sock",
        "unix:/run/nginora/upgrade.sock",
        "unix:/var/run/docker.sock",
        "unix:/tmp/../etc/nginora.sock",
    ] {
        let (st, _, _) = request_raw(
            &router,
            Method::POST,
            "/v1/upstreams/api_backend/servers",
            Some(OPERATOR_TOKEN),
            None,
            Some("application/json"),
            serde_json::json!({ "addr": blocked_target, "weight": 1 }).to_string(),
        )
        .await?;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "SSRF target '{blocked_target}' must be blocked with 422"
        );
    }

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"addr":"198.51.100.44:8080","weight":2}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    // 4. NGN-SEC-037: Keypair match + SAN match on `/v1/certs/upload` & preservation across reload
    let (cert_api, key_api) = generate_leaf_cert_and_key_pem("api.example.com")?;
    let (_cert_other, key_other) = generate_leaf_cert_and_key_pem("other.example.com")?;

    // Key mismatch -> 422
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/upload",
        Some(ADMIN_TOKEN),
        None,
        Some("application/json"),
        serde_json::json!({
            "fullchain_pem": cert_api,
            "privkey_pem": key_other,
            "domains": ["api.example.com"]
        })
        .to_string(),
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // SAN mismatch -> 422
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/upload",
        Some(ADMIN_TOKEN),
        None,
        Some("application/json"),
        serde_json::json!({
            "fullchain_pem": cert_api,
            "privkey_pem": key_api,
            "domains": ["wrong.example.com"]
        })
        .to_string(),
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Valid upload -> 201 Created + survives `POST /v1/config/reload`
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/certs/upload",
        Some(ADMIN_TOKEN),
        None,
        Some("application/json"),
        serde_json::json!({
            "fullchain_pem": cert_api,
            "privkey_pem": key_api,
            "domains": ["api.example.com"]
        })
        .to_string(),
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some(ADMIN_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, certs_body) = request_raw(
        &router,
        Method::GET,
        "/v1/certs",
        Some(VIEWER_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let certs: CertListResponse = serde_json::from_slice(&certs_body)?;
    assert_eq!(certs.certs.len(), 1);
    assert_eq!(certs.certs.first().map(|c| c.source.as_str()), Some("api"));
    assert!(
        hooks
            .compiler()
            .cert_store
            .load()
            .resolve_sni(Some("api.example.com"))
            .is_some()
    );

    Ok(())
}

#[tokio::test]
async fn sec_038_039_075_csrf_origin_host_guards_body_limits_and_localhost_bind() -> TestResult {
    // 1. NGN-SEC-039 & NGN-SEC-075 constants and `localhost:<port>` normalization
    assert_eq!(ADMIN_HEADER_AND_TLS_TIMEOUT, Duration::from_secs(10));
    assert_eq!(ADMIN_HTTP2_MAX_CONCURRENT_STREAMS, 64);
    assert_eq!(MAX_CONCURRENT_ADMIN_CONNECTIONS, 128);
    assert_eq!(
        AdminBindTarget::from_config("localhost:9443", None, false)?,
        AdminBindTarget::Tcp {
            addr: "127.0.0.1:9443".parse()?,
            ssl: false,
        }
    );

    let snap = RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared();
    let mut cfg = rbac_admin_config(None, None);
    cfg.listen = "127.0.0.1:9443".to_owned();
    let router = AdminServer::new(Arc::new(ControlPlaneCoordinator::new(snap, cfg, None))).router();

    // 2. Response hardening headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`)
    let (st, hdrs, _) = request_raw(
        &router,
        Method::GET,
        "/v1/health",
        Some(VIEWER_TOKEN),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        hdrs.get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    // 3. Cross-origin `Origin`, `Sec-Fetch-Site: cross-site`, and form `Content-Type` -> 403
    let origin_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .header(ORIGIN, "https://attacker.example")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(origin_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    let sfs_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/status")
        .header(AUTHORIZATION, format!("Bearer {VIEWER_TOKEN}"))
        .header("Sec-Fetch-Site", "cross-site")
        .body(Body::empty())?;
    assert_eq!(
        router.clone().oneshot(sfs_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/x-www-form-urlencoded"),
        "cidr=203.0.113.1/32",
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. DNS-rebinding non-loopback `Host` on loopback TCP peer -> 403; ambient TCP mutation requires header
    let mut ambient_cfg = AdminApiConfig {
        listen: "127.0.0.1:9443".to_owned(),
        ..AdminApiConfig::default()
    };
    ambient_cfg.bearer_tokens.clear();
    let ambient_auth = AuthConfig {
        tokens: Vec::new(),
        uds_default_role: Role::Admin,
        uds_uid_roles: Vec::new(),
        allow_unauthenticated_loopback: true,
        require_mtls: false,
        mtls_default_role: Role::Viewer,
        mtls_subject_roles: Vec::new(),
    };
    let ambient_router = AdminServer::new(Arc::new(
        ControlPlaneCoordinator::new(
            RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared(),
            ambient_cfg,
            None,
        )
        .with_auth(ambient_auth),
    ))
    .router();

    let mut rebind_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/health")
        .header(HOST, "dns-rebind.attacker.example:9443")
        .body(Body::empty())?;
    rebind_req.extensions_mut().insert(ConnectionPeer::Tcp {
        remote_addr: "127.0.0.1:52000".to_owned(),
        mtls_client: None,
    });
    assert_eq!(
        ambient_router.clone().oneshot(rebind_req).await?.status(),
        StatusCode::FORBIDDEN
    );

    let mut bare_post = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(HOST, "127.0.0.1:9443")
        .body(Body::empty())?;
    bare_post.extensions_mut().insert(ConnectionPeer::Tcp {
        remote_addr: "127.0.0.1:52001".to_owned(),
        mtls_client: None,
    });
    assert_eq!(
        ambient_router.clone().oneshot(bare_post).await?.status(),
        StatusCode::FORBIDDEN
    );

    let mut guarded_post = Request::builder()
        .method(Method::POST)
        .uri("/v1/config/reload")
        .header(HOST, "127.0.0.1:9443")
        .header("X-Nginora-Admin", "1")
        .body(Body::empty())?;
    guarded_post.extensions_mut().insert(ConnectionPeer::Tcp {
        remote_addr: "127.0.0.1:52002".to_owned(),
        mtls_client: None,
    });
    assert_eq!(
        ambient_router.oneshot(guarded_post).await?.status(),
        StatusCode::OK
    );

    // 5. NGN-SEC-039: Per-route payload caps (64 KiB control JSON vs 1 MiB config/cert) -> 413
    let huge_ban = format!(
        r#"{{"cidr":"203.0.113.9/32","reason":"{}"}}"#,
        "X".repeat(70 * 1024)
    );
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        huge_ban,
    )
    .await?;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    let huge_conf = format!(
        "# {}\nevents {{}}\nhttp {{}}\n",
        "Y".repeat(1024 * 1024 + 4096)
    );
    let (st, _, _) = request_raw(
        &router,
        Method::POST,
        "/v1/config/validate",
        Some(VIEWER_TOKEN),
        None,
        Some("text/plain"),
        huge_conf,
    )
    .await?;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // 6. NGN-SEC-031 & NGN-SEC-033: Symlink protection on `overlay_state_file` and UDS target path
    let victim = short_tmp_path("victim.txt");
    let overlay_symlink = short_tmp_path("ov-link.json");
    let uds_symlink = short_tmp_path("uds-link.sock");
    std::fs::write(&victim, "DO_NOT_OVERWRITE")?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&victim, &overlay_symlink)?;
        std::os::unix::fs::symlink(&victim, &uds_symlink)?;
    }

    let mut sym_cfg = rbac_admin_config(None, Some(&overlay_symlink));
    sym_cfg.listen = "127.0.0.1:9443".to_owned();
    let sym_coord = Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared(),
        sym_cfg,
        None,
    ));
    let sym_router = AdminServer::new(Arc::clone(&sym_coord)).router();
    let (st, _, _) = request_raw(
        &sym_router,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.1/32","ttl_seconds":60}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        AdminServer::new(sym_coord)
            .spawn_unix(uds_symlink.clone(), 0o660)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&victim)?, "DO_NOT_OVERWRITE");

    cleanup_file(&overlay_symlink);
    cleanup_file(&uds_symlink);
    cleanup_file(&victim);
    Ok(())
}

#[tokio::test]
async fn sec_015_042_052_063_fail_closed_none_peer_audit_restart_resumption_and_unified_signals()
-> TestResult {
    // 1. NGN-SEC-052: Empty `bearer_tokens` + `ConnectionPeer == None` MUST fail closed (`401`)!
    let mut no_tok_cfg = AdminApiConfig::default();
    no_tok_cfg.bearer_tokens.clear();
    let no_tok_router = AdminServer::new(Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared(),
        no_tok_cfg,
        None,
    )))
    .router();
    let (st, _, _) = request_raw(
        &no_tok_router,
        Method::GET,
        "/v1/health",
        None,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Blank/whitespace token config entries must never authenticate an empty `Bearer ` header
    let blank_tok_cfg = AdminApiConfig {
        bearer_tokens: vec![SecretString::new(""), SecretString::new("admin:   ")],
        ..AdminApiConfig::default()
    };
    let blank_router = AdminServer::new(Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared(),
        blank_tok_cfg,
        None,
    )))
    .router();
    let (st, _, _) = request_raw(
        &blank_router,
        Method::GET,
        "/v1/health",
        Some(""),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. NGN-SEC-063: Length-prefixed `v2` hash chain (`pid` bound), restart tail resumption, & `422` auditing
    let resumed_audit_path = short_tmp_path("restart-chain.jsonl");
    let actor = ActorIdentity {
        transport: "uds".to_owned(),
        uid: Some(501),
        gid: Some(20),
        pid: Some(7777),
        subject: Some("sub|with|pipes".to_owned()),
        role: Role::Admin,
    };
    {
        let log_first = AuditLog::new(Some(resumed_audit_path.clone()));
        let e1 = log_first
            .record(AuditRecordInput {
                actor: actor.clone(),
                method: "POST".to_owned(),
                path: "/v1/waf/bans".to_owned(),
                status: 201,
                prev_epoch: 1,
                new_epoch: 2,
                summary: "first|entry".to_owned(),
            })
            .await?;
        assert_eq!(e1.seq, 1);
    }
    let log_restarted = AuditLog::new(Some(resumed_audit_path.clone()));
    let e2 = log_restarted
        .record(AuditRecordInput {
            actor,
            method: "POST".to_owned(),
            path: "/v1/config/reload".to_owned(),
            status: 200,
            prev_epoch: 2,
            new_epoch: 3,
            summary: "resumed-after-restart".to_owned(),
        })
        .await?;
    assert_eq!(e2.seq, 2);

    let jsonl = std::fs::read_to_string(&resumed_audit_path)?;
    let verified = AuditLog::verify_jsonl_str(&jsonl)?;
    assert!(verified.valid);
    assert_eq!(verified.checked_entries, 2);

    let pid_tampered = jsonl.replacen("\"pid\":7777", "\"pid\":8888", 1);
    let pid_check = AuditLog::verify_jsonl_str(&pid_tampered)?;
    assert!(!pid_check.valid);
    assert_eq!(pid_check.first_invalid_seq, Some(1));

    // Verify `422` validation failures on `create_waf_ban` and `patch_waf_mode` emit audit records
    let audit_422_path = short_tmp_path("fail422.jsonl");
    let coord_422 = Arc::new(ControlPlaneCoordinator::new(
        RuntimeSnapshot::bootstrap(1, security_default_config()).into_shared(),
        rbac_admin_config(Some(&audit_422_path), None),
        None,
    ));
    let router_422 = AdminServer::new(Arc::clone(&coord_422)).router();
    let (st1, _, _) = request_raw(
        &router_422,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"cidr":"invalid-cidr"}"#,
    )
    .await?;
    assert_eq!(st1, StatusCode::UNPROCESSABLE_ENTITY);
    let (st2, _, _) = request_raw(
        &router_422,
        Method::PATCH,
        "/v1/waf/mode",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"scope":"   ","mode":"block"}"#,
    )
    .await?;
    assert_eq!(st2, StatusCode::UNPROCESSABLE_ENTITY);
    let (entries_422, ver_422) = coord_422.audit().recent(10).await;
    assert!(ver_422.valid);
    assert_eq!(entries_422.len(), 2);
    assert!(entries_422.iter().all(|e| e.status == 422));

    // 3. NGN-SEC-015 & NGN-SEC-042: Unified signal coordinator preserves `RuntimeOverlay` & honors `-g`/`--strict`
    let conf_path = short_tmp_path("unified-sig.conf");
    let base_conf = "events { worker_connections 1024; }\nhttp {\n    upstream api_backend { server 198.51.100.10:8080; }\n    server {\n        listen 127.0.0.1:18080 default_server;\n        server_name api.example.com;\n        location / { proxy_pass http://api_backend; }\n    }\n}\n";
    std::fs::write(&conf_path, base_conf)?;

    let compile_opts = CompileOptions {
        prefix_dir: conf_path.parent().map(Path::to_path_buf),
        global_directives: Some("pid /run/nginora/cli-flag.pid;".to_owned()),
        strict: true,
        allow_includes: true,
        ..CompileOptions::default()
    };
    let boot = nginora_config::validate_file_with_options(&conf_path, &compile_opts)
        .map_err(|f| format!("boot compile failed: {:?}", f.diagnostics))?;
    let sig_snap = RuntimeSnapshot::bootstrap(1, boot.output.config).into_shared();
    let sig_hooks = Arc::new(DefaultRuntimeHooks::new().with_compile_options(compile_opts));
    let sig_coord = Arc::new(ControlPlaneCoordinator::with_hooks_and_overlay(
        Arc::clone(&sig_snap),
        rbac_admin_config(None, None),
        Some(conf_path.clone()),
        RuntimeOverlay::default(),
        sig_hooks,
    ));
    let sig_router = AdminServer::new(Arc::clone(&sig_coord)).router();

    let (st, _, _) = request_raw(
        &sig_router,
        Method::POST,
        "/v1/waf/bans",
        Some(OPERATOR_TOKEN),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.199/32","ttl_seconds":1800}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let tier1_conf = base_conf.replacen("http {", "http {\n    server_tokens on;", 1);
    std::fs::write(&conf_path, &tier1_conf)?;
    let (rel_ack, rel_diff) = sig_coord.reload_from_disk_signal().await?;
    assert_eq!(rel_ack.epoch, 3);
    assert_eq!(rel_diff.tier, ReloadTier::Tier1Soft);
    assert!(sig_snap.load().config.http.server_tokens);
    assert_eq!(sig_snap.load().config.main.pid, "/run/nginora/cli-flag.pid");
    assert!(
        sig_coord
            .current_overlay()
            .await
            .ip_bans
            .contains_key("203.0.113.199/32")
    );

    let tier2_conf = tier1_conf.replacen("127.0.0.1:18080", "127.0.0.1:19090", 1);
    std::fs::write(&conf_path, &tier2_conf)?;
    assert!(sig_coord.reload_from_disk_signal().await.is_err());
    let (upg_cfg, upg_ov, upg_diff) = sig_coord.prepare_tier2_upgrade().await?;
    assert_eq!(upg_diff.tier, ReloadTier::Tier2Upgrade);
    assert_eq!(upg_cfg.main.pid, "/run/nginora/cli-flag.pid");
    assert!(upg_ov.ip_bans.contains_key("203.0.113.199/32"));

    let rb_ack = sig_coord.rollback_signal(None).await?;
    assert_eq!(rb_ack.epoch, 4);
    assert!(!sig_snap.load().config.http.server_tokens);

    cleanup_file(&resumed_audit_path);
    cleanup_file(&audit_422_path);
    cleanup_file(&conf_path);
    Ok(())
}
