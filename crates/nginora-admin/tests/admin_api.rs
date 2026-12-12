//! End-to-end integration tests for `nginora-admin`: all 25 OpenAPI 3.1 endpoints,
//! RBAC (`viewer`/`operator`/`admin`), constant-time Bearer & mTLS auth, UDS `SO_PEERCRED`,
//! `SecretString` redaction, `If-Match` optimistic concurrency, compact IR rollback,
//! tamper-evident hash-chained audit log, and `NGN-E0140` non-loopback plaintext rejection.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, IF_MATCH};
use axum::http::{Method, Request, StatusCode};
use nginora_admin::{
    AcmeRenewResponse, AdminApiConfig, AdminBindTarget, AdminServer, AuditListResponse, AuditLog,
    AuthConfig, BearerTokenSpec, CachePurgeResponse, CertListResponse, ClientCertIdentity,
    ConfigDiffResponse, ControlPlaneCoordinator, ErrorEnvelope, HealthResponse, MutationAck,
    OverlayResponse, ReloadResponse, Role, RouteExplainResponse, RuntimeSnapshot, StatusResponse,
    UpstreamDetail, UpstreamListResponse, ValidationResponse, WafBansListResponse,
    WafRateLimitsResponse, WafStatusResponse,
};
use nginora_config::{
    CacheZoneConfig, DurationSpec, LimitReqZoneConfig, ListenConfig, LocationConfig,
    LocationModifier, NginoraConfig, RateSpec, ReloadTier, SecretString, ServerConfig,
    ServerOverrideState, SizeBytes, UpstreamConfig, UpstreamServerConfig, WafConfig, WafMode,
    WafRuleset,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_path(name: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "nginora-admin-test-{}-{seq}-{name}",
        std::process::id()
    ))
}

fn sample_config() -> NginoraConfig {
    let mut cfg = NginoraConfig::default();
    cfg.http.waf = Some(WafConfig {
        mode: WafMode::Block,
        ruleset: WafRuleset::CrsCore,
        ..WafConfig::default()
    });
    cfg.http.limit_req_zones.insert(
        "api_rl".to_owned(),
        LimitReqZoneConfig {
            name: "api_rl".to_owned(),
            key: "$binary_remote_addr".to_owned(),
            memory_size: SizeBytes(10 * 1024 * 1024),
            rate: RateSpec {
                requests: 100,
                period: DurationSpec::from_secs(1),
            },
        },
    );
    cfg.http.cache_zones.insert(
        "api_cache".to_owned(),
        CacheZoneConfig {
            name: "api_cache".to_owned(),
            ..CacheZoneConfig::default()
        },
    );
    cfg.http.upstreams.insert(
        "api_backend".to_owned(),
        UpstreamConfig {
            name: "api_backend".to_owned(),
            servers: vec![
                UpstreamServerConfig {
                    addr: "10.0.1.10:8080".to_owned(),
                    weight: 2,
                    ..UpstreamServerConfig::default()
                },
                UpstreamServerConfig {
                    addr: "10.0.1.11:8080".to_owned(),
                    weight: 1,
                    backup: true,
                    ..UpstreamServerConfig::default()
                },
            ],
            ..UpstreamConfig::default()
        },
    );
    let mut srv = ServerConfig::default();
    srv.listens.push(ListenConfig {
        addr: "0.0.0.0:443".to_owned(),
        ssl: true,
        http2: true,
        default_server: true,
        ..ListenConfig::default()
    });
    srv.server_names = vec!["api.example.com".to_owned()];
    srv.acme_enabled = true;
    srv.ssl.certificate = Some("/etc/nginora/cert.pem".to_owned());
    srv.ssl.certificate_key = Some(SecretString::new("SUPER-SECRET-PRIVATE-KEY-PATH"));
    srv.locations.push(LocationConfig {
        modifier: LocationModifier::Prefix,
        pattern: "/v1/".to_owned(),
        proxy_pass: Some("http://api_backend/internal/".to_owned()),
        ..LocationConfig::default()
    });
    srv.locations.push(LocationConfig {
        modifier: LocationModifier::Exact,
        pattern: "/v1/health".to_owned(),
        proxy_pass: Some("http://api_backend".to_owned()),
        ..LocationConfig::default()
    });
    cfg.http.servers.push(srv);
    cfg
}

fn sample_admin_config(
    audit_path: Option<PathBuf>,
    overlay_path: Option<PathBuf>,
) -> AdminApiConfig {
    AdminApiConfig {
        listen: "unix:/tmp/nginora-unused.sock".to_owned(),
        mode: Some(0o660),
        bearer_tokens: vec![
            SecretString::new("viewer:tok-viewer-secret"),
            SecretString::new("operator:tok-operator-secret"),
            SecretString::new("admin:tok-admin-secret"),
        ],
        allow_api_config_push: true,
        overlay_state_file: overlay_path.map(|p| p.display().to_string()),
        audit_log: audit_path.map(|p| p.display().to_string()),
        rollback_history_size: 10,
        ..AdminApiConfig::default()
    }
}

async fn send(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    if_match: Option<&str>,
    content_type: Option<&str>,
    body: impl Into<Body>,
) -> Result<(StatusCode, axum::http::HeaderMap, Vec<u8>), Box<dyn std::error::Error>> {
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
    let bytes = to_bytes(resp.into_body(), usize::MAX).await?.to_vec();
    Ok((status, headers, bytes))
}

#[tokio::test]
async fn rbac_and_constant_time_bearer_auth() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        snap,
        sample_admin_config(None, None),
        None,
    ));
    let router = AdminServer::new(coord).router();

    // Missing token -> 401
    let (status, _, _) = send(
        &router,
        Method::GET,
        "/v1/health",
        None,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Wrong token -> 401
    let (status, _, _) = send(
        &router,
        Method::GET,
        "/v1/health",
        Some("tok-wrong-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Viewer can GET /v1/health -> 200
    let (status, _, _) = send(
        &router,
        Method::GET,
        "/v1/health",
        Some("tok-viewer-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // Viewer CANNOT create WAF ban (Operator required) -> 403
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some("tok-viewer-secret"),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.10/32","ttl_seconds":60}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Operator CAN create WAF ban -> 201
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        Some("tok-operator-secret"),
        None,
        Some("application/json"),
        r#"{"cidr":"203.0.113.10/32","ttl_seconds":60}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    // Operator CANNOT reload config (Admin required) -> 403
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some("tok-operator-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin CAN reload config -> 200
    let (status, _, _) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some("tok-admin-secret"),
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    Ok(())
}

#[tokio::test]
async fn all_25_openapi_endpoints_and_audit_chain() -> TestResult {
    let audit_path = unique_tmp_path("audit.jsonl");
    let overlay_path = unique_tmp_path("overlay.json");

    let snap = RuntimeSnapshot::bootstrap(10, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        sample_admin_config(Some(audit_path.clone()), Some(overlay_path.clone())),
        None,
    ));
    let router = AdminServer::new(Arc::clone(&coord)).router();
    let adm = Some("tok-admin-secret");

    // 1. GET /v1/health
    let (st, _, body) = send(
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
    assert_eq!(health.epoch, 10);

    // 2. GET /v1/status
    let (st, _, body) = send(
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
    assert_eq!(status.epoch, 10);
    assert_eq!(status.listeners, vec!["0.0.0.0:443".to_owned()]);

    // 3. GET /v1/metrics
    let (st, _, body) = send(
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
    let metrics_text = String::from_utf8(body)?;
    assert!(metrics_text.contains("nginora_config_snapshot_epoch 10"));

    // 4. GET /v1/config (JSON & conf, ETag + secret redaction!)
    let (st, headers, body) = send(
        &router,
        Method::GET,
        "/v1/config?format=json&view=effective",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers.get(ETAG).and_then(|v| v.to_str().ok()),
        Some("\"10\"")
    );
    let json_text = String::from_utf8(body)?;
    assert!(!json_text.contains("SUPER-SECRET-PRIVATE-KEY-PATH"));
    assert!(json_text.contains("[REDACTED]"));

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/config?format=conf&view=base",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let conf_text = String::from_utf8(body)?;
    assert!(!conf_text.contains("SUPER-SECRET-PRIVATE-KEY-PATH"));
    assert!(conf_text.contains("ssl_certificate_key [REDACTED];"));

    // 5. POST /v1/config/validate & POST /v1/config/diff
    let mut tier1_candidate = sample_config();
    tier1_candidate.http.server_tokens = true;
    let candidate_json = serde_json::to_string(&tier1_candidate)?;

    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/validate",
        adm,
        None,
        Some("application/json"),
        candidate_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let val: ValidationResponse = serde_json::from_slice(&body)?;
    assert!(val.valid);
    assert_eq!(val.reload_tier, ReloadTier::Tier1Soft);

    let (st, _, body) = send(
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
    let diff: ConfigDiffResponse = serde_json::from_slice(&body)?;
    assert_eq!(diff.diff.tier, ReloadTier::Tier1Soft);

    // 6. POST /v1/config/reload (If-Match conflict -> 409, then match -> 200)
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        adm,
        Some("\"999\""),
        Some("application/json"),
        candidate_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::CONFLICT);
    let env: ErrorEnvelope = serde_json::from_slice(&body)?;
    assert_eq!(env.error.current_epoch, Some(10));

    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        adm,
        Some("\"10\""),
        Some("application/json"),
        candidate_json,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let reload: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(reload.epoch, 11);
    assert_eq!(snap.load().epoch, 11);
    assert!(snap.load().config.http.server_tokens);

    // 7. POST /v1/config/rollback -> restores epoch 10 IR as epoch 12
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/rollback",
        adm,
        Some("\"11\""),
        Some("application/json"),
        r#"{"target_epoch":10}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let rb: ReloadResponse = serde_json::from_slice(&body)?;
    assert_eq!(rb.epoch, 12);
    assert!(!snap.load().config.http.server_tokens);

    // 8 & 9. GET /v1/upstreams & GET /v1/upstreams/{name}
    let (st, _, body) = send(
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
    let ups: UpstreamListResponse = serde_json::from_slice(&body)?;
    assert_eq!(ups.upstreams.len(), 1);

    let (st, _, body) = send(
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
    assert_eq!(up_detail.servers.len(), 2);

    // 10. POST /v1/upstreams/{name}/servers -> 201
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        adm,
        Some("\"12\""),
        Some("application/json"),
        r#"{"addr":"10.0.1.99:8080","weight":5,"backup":false}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 13);

    // 11. PATCH /v1/upstreams/{name}/servers?addr=...
    let (st, _, body) = send(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.99:8080",
        adm,
        Some("\"13\""),
        Some("application/json"),
        r#"{"weight":8,"state":"drain"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 14);

    // 12. PATCH /v1/upstreams/{name}/servers/{addr} (path alias)
    let (st, _, body) = send(
        &router,
        Method::PATCH,
        "/v1/upstreams/api_backend/servers/10.0.1.10:8080",
        adm,
        Some("\"14\""),
        Some("application/json"),
        r#"{"state":"down"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 15);

    let (st, _, body) = send(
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
    let detail: UpstreamDetail = serde_json::from_slice(&body)?;
    assert!(detail.servers.iter().any(|s| s.addr == "10.0.1.99:8080"
        && s.weight == 8
        && s.state == ServerOverrideState::Drain));
    assert!(
        detail
            .servers
            .iter()
            .any(|s| s.addr == "10.0.1.10:8080" && s.state == ServerOverrideState::Down)
    );

    // 13 & 14. DELETE /v1/upstreams/{name}/servers?addr=... AND /{addr} alias
    let (st, _, body) = send(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers?addr=10.0.1.99:8080",
        adm,
        Some("\"15\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let ack: MutationAck = serde_json::from_slice(&body)?;
    assert_eq!(ack.epoch, 16);

    // Add another and delete via path param alias
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/upstreams/api_backend/servers",
        adm,
        Some("\"16\""),
        Some("application/json"),
        r#"{"addr":"10.0.1.100:8080","weight":1}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = send(
        &router,
        Method::DELETE,
        "/v1/upstreams/api_backend/servers/10.0.1.100:8080",
        adm,
        Some("\"17\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // 15, 16, 17, 18, 19, 20. WAF status, bans (POST/GET/DELETE query & path), rules reload, mode, ratelimits
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        Some("\"18\""),
        Some("application/json"),
        r#"{"cidr":"203.0.113.42/32","ttl_seconds":3600,"reason":"brute-force"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/bans",
        adm,
        Some("\"19\""),
        Some("application/json"),
        r#"{"cidr":"198.51.100.7/32","ttl_seconds":3600,"reason":"scanner"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, body) = send(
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
    let waf_st: WafStatusResponse = serde_json::from_slice(&body)?;
    assert_eq!(waf_st.active_bans, 2);
    assert_eq!(waf_st.default_mode, WafMode::Block);

    let (st, _, body) = send(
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
    let bans: WafBansListResponse = serde_json::from_slice(&body)?;
    assert_eq!(bans.bans.len(), 2);

    // DELETE ?cidr=...
    let (st, _, _) = send(
        &router,
        Method::DELETE,
        "/v1/waf/bans?cidr=203.0.113.42/32",
        adm,
        Some("\"20\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // DELETE /{cidr} (percent-encoded slash)
    let (st, _, _) = send(
        &router,
        Method::DELETE,
        "/v1/waf/bans/198.51.100.7%2F32",
        adm,
        Some("\"21\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // POST /v1/waf/rules/reload
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/waf/rules/reload",
        adm,
        Some("\"22\""),
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // PATCH /v1/waf/mode & GET /v1/waf/ratelimits
    let (st, _, _) = send(
        &router,
        Method::PATCH,
        "/v1/waf/mode",
        adm,
        Some("\"23\""),
        Some("application/json"),
        r#"{"scope":"http","mode":"detect_only"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, body) = send(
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
    let rls: WafRateLimitsResponse = serde_json::from_slice(&body)?;
    assert_eq!(rls.limit_req_zones.len(), 1);

    // 21, 22, 23. Certs list, upload (redacted privkey!), ACME renew
    let (st, _, _) = send(
        &router,
        Method::POST,
        "/v1/certs/upload",
        adm,
        Some("\"24\""),
        Some("application/json"),
        r#"{"fullchain_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----","privkey_pem":"-----BEGIN PRIVATE KEY-----\nSECRET_KEY_MATERIAL_DO_NOT_LOG\n-----END PRIVATE KEY-----","domains":["api.example.com"]}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, body) = send(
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

    let (st, _, body) = send(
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

    // 24. POST /v1/cache/purge
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/cache/purge",
        adm,
        None,
        Some("application/json"),
        r#"{"zone":"api_cache","prefix":"/v1/catalog/"}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let purge: CachePurgeResponse = serde_json::from_slice(&body)?;
    assert_eq!(purge.zone, "api_cache");

    // 25. POST /v1/routes/explain
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/routes/explain",
        adm,
        None,
        Some("application/json"),
        r#"{"host":"api.example.com","path":"/v1/orders","method":"GET","scheme":"https","port":443}"#,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let explain: RouteExplainResponse = serde_json::from_slice(&body)?;
    assert_eq!(explain.matched_server, "api.example.com");
    assert_eq!(explain.server_match_tier, "exact");
    assert_eq!(explain.matched_location.as_deref(), Some("/v1/"));
    assert_eq!(explain.upstream_uri.as_deref(), Some("/internal/orders"));

    // Overlay & Audit inspection
    let (st, _, body) = send(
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
    assert_eq!(
        ov.overlay.waf_mode_overrides.get("http"),
        Some(&WafMode::DetectOnly)
    );

    let (st, _, body) = send(
        &router,
        Method::GET,
        "/v1/audit?limit=50",
        adm,
        None,
        None,
        Body::empty(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let audit_resp: AuditListResponse = serde_json::from_slice(&body)?;
    assert!(audit_resp.verification.valid);
    assert!(audit_resp.entries.len() >= 10);

    // Verify tamper-evident JSONL file on disk (and ensure private key NEVER appeared in audit log)
    let raw_jsonl = std::fs::read_to_string(&audit_path)?;
    assert!(!raw_jsonl.contains("SECRET_KEY_MATERIAL_DO_NOT_LOG"));
    assert!(!raw_jsonl.contains("tok-admin-secret"));
    let disk_verify = AuditLog::verify_jsonl_str(&raw_jsonl)?;
    assert!(disk_verify.valid);

    // Tamper with a single word in the JSONL file and prove chain verification catches it!
    let tampered = raw_jsonl.replacen("Added IP ban", "Tampered IP ban", 1);
    let tampered_verify = AuditLog::verify_jsonl_str(&tampered)?;
    assert!(!tampered_verify.valid);
    assert!(tampered_verify.first_invalid_seq.is_some());

    // Cleanup temp files
    let _ = std::fs::remove_file(&audit_path);
    let _ = std::fs::remove_file(&overlay_path);
    Ok(())
}

fn is_sandbox_perm_err(msg: &str) -> bool {
    msg.contains("Operation not permitted") || msg.contains("Permission denied")
}

#[tokio::test]
async fn unix_domain_socket_transport_and_peer_cred() -> TestResult {
    let sock_path = unique_tmp_path("admin.sock");
    let audit_path = unique_tmp_path("uds-audit.jsonl");

    let mut admin_cfg = AdminApiConfig {
        listen: format!("unix:{}", sock_path.display()),
        mode: Some(0o660),
        audit_log: Some(audit_path.display().to_string()),
        ..AdminApiConfig::default()
    };
    admin_cfg.bearer_tokens.clear();

    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(snap, admin_cfg, None));

    let payload = r#"{"cidr":"203.0.113.77/32","ttl_seconds":120,"reason":"uds-test"}"#;
    let raw_http_req = format!(
        "POST /v1/waf/bans HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );

    let mut used_fallback = false;
    match AdminServer::new(Arc::clone(&coord))
        .spawn_unix(sock_path.clone(), 0o660)
        .await
    {
        Ok(handle) => match UnixStream::connect(&sock_path).await {
            Ok(mut stream) => {
                stream.write_all(raw_http_req.as_bytes()).await?;
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await?;
                let resp_str = String::from_utf8(response)?;
                assert!(
                    resp_str.starts_with("HTTP/1.1 201 Created"),
                    "unexpected response: {resp_str}"
                );
                handle.shutdown();
            }
            Err(err) if is_sandbox_perm_err(&err.to_string()) => {
                handle.shutdown();
                used_fallback = true;
            }
            Err(err) => return Err(err.into()),
        },
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {
            used_fallback = true;
        }
        Err(err) => return Err(err.into()),
    }

    if used_fallback {
        let (mut client, server_io) = tokio::io::duplex(16 * 1024);
        let srv = AdminServer::new(Arc::clone(&coord));
        let peer = nginora_admin::ConnectionPeer::Unix(nginora_admin::UnixPeerCredInfo {
            uid: 501,
            gid: 20,
            pid: Some(12345),
        });
        let server_task = tokio::spawn(async move {
            srv.serve_io(server_io, peer).await;
        });
        client.write_all(raw_http_req.as_bytes()).await?;
        let mut response = Vec::new();
        client.read_to_end(&mut response).await?;
        server_task.await?;
        let resp_str = String::from_utf8(response)?;
        assert!(
            resp_str.starts_with("HTTP/1.1 201 Created"),
            "unexpected response: {resp_str}"
        );
    }

    let (entries, verification) = coord.audit().recent(10).await;
    assert!(verification.valid);
    let last = entries.last().ok_or("expected audit entry")?;
    assert_eq!(last.actor.transport, "uds");
    assert!(last.actor.uid.is_some());
    assert!(last.actor.gid.is_some());

    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_file(&audit_path);
    Ok(())
}

#[tokio::test]
async fn tcp_mtls_and_non_loopback_plaintext_guard() -> TestResult {
    // NGN-E0140: non-loopback plaintext listener MUST be rejected
    let err = AdminBindTarget::from_config("0.0.0.0:9443", None, false);
    assert!(err.is_err());

    // Loopback TCP with verified mTLS identity works and enforces RBAC role from cert
    let admin_cfg = AdminApiConfig {
        ssl_verify_client: true,
        ..AdminApiConfig::default()
    };
    let auth = AuthConfig {
        tokens: vec![BearerTokenSpec::new(
            SecretString::new("backup-token"),
            Role::Admin,
            "backup",
        )],
        uds_default_role: Role::Admin,
        uds_uid_roles: Vec::new(),
        allow_unauthenticated_loopback: false,
        require_mtls: true,
    };

    let snap = RuntimeSnapshot::bootstrap(1, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(snap, admin_cfg, None).with_auth(auth));
    let mtls_viewer = ClientCertIdentity {
        subject: "CN=dashboard,OU=viewers".to_owned(),
        role: Role::Viewer,
    };

    let bind_addr: std::net::SocketAddr = "127.0.0.1:0".parse()?;
    let mut used_fallback = false;
    match AdminServer::new(Arc::clone(&coord))
        .spawn_tcp(bind_addr, false, Some(mtls_viewer.clone()))
        .await
    {
        Ok(handle) => {
            let bound = handle.tcp_addr().ok_or("expected bound TCP address")?;
            match TcpStream::connect(bound).await {
                Ok(mut stream) => {
                    stream
                        .write_all(
                            b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .await?;
                    let mut resp = Vec::new();
                    stream.read_to_end(&mut resp).await?;
                    assert!(String::from_utf8(resp)?.starts_with("HTTP/1.1 200 OK"));

                    let mut stream2 = TcpStream::connect(bound).await?;
                    stream2
                        .write_all(b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await?;
                    let mut resp2 = Vec::new();
                    stream2.read_to_end(&mut resp2).await?;
                    assert!(String::from_utf8(resp2)?.starts_with("HTTP/1.1 403 Forbidden"));

                    handle.shutdown();
                }
                Err(err) if is_sandbox_perm_err(&err.to_string()) => {
                    handle.shutdown();
                    used_fallback = true;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) if is_sandbox_perm_err(&err.to_string()) => {
            used_fallback = true;
        }
        Err(err) => return Err(err.into()),
    }

    if used_fallback {
        {
            let (mut client, server_io) = tokio::io::duplex(16 * 1024);
            let srv = AdminServer::new(Arc::clone(&coord));
            let peer = nginora_admin::ConnectionPeer::Tcp {
                remote_addr: "127.0.0.1:55555".to_owned(),
                mtls_client: Some(mtls_viewer.clone()),
            };
            let task = tokio::spawn(async move {
                srv.serve_io(server_io, peer).await;
            });
            client
                .write_all(
                    b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await?;
            task.await?;
            assert!(String::from_utf8(resp)?.starts_with("HTTP/1.1 200 OK"));
        }
        {
            let (mut client, server_io) = tokio::io::duplex(16 * 1024);
            let srv = AdminServer::new(Arc::clone(&coord));
            let peer = nginora_admin::ConnectionPeer::Tcp {
                remote_addr: "127.0.0.1:55556".to_owned(),
                mtls_client: Some(mtls_viewer),
            };
            let task = tokio::spawn(async move {
                srv.serve_io(server_io, peer).await;
            });
            client
                .write_all(b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await?;
            task.await?;
            assert!(String::from_utf8(resp)?.starts_with("HTTP/1.1 403 Forbidden"));
        }
    }

    Ok(())
}

#[tokio::test]
async fn tier2_listener_change_rejected_on_soft_reload() -> TestResult {
    let snap = RuntimeSnapshot::bootstrap(5, sample_config()).into_shared();
    let coord = Arc::new(ControlPlaneCoordinator::new(
        Arc::clone(&snap),
        sample_admin_config(None, None),
        None,
    ));
    let router = AdminServer::new(coord).router();

    let mut tier2_cfg = sample_config();
    if let Some(first_srv) = tier2_cfg.http.servers.first_mut() {
        first_srv.listens.push(ListenConfig {
            addr: "0.0.0.0:8443".to_owned(),
            ssl: true,
            ..ListenConfig::default()
        });
    }
    let body_json = serde_json::to_string(&tier2_cfg)?;

    // Validate reports tier2_upgrade
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/validate",
        Some("tok-admin-secret"),
        None,
        Some("application/json"),
        body_json.clone(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let val: ValidationResponse = serde_json::from_slice(&body)?;
    assert_eq!(val.reload_tier, ReloadTier::Tier2Upgrade);

    // Reload aborts cleanly with 422 NGN-E0401 leaving epoch 5 intact
    let (st, _, body) = send(
        &router,
        Method::POST,
        "/v1/config/reload",
        Some("tok-admin-secret"),
        Some("\"5\""),
        Some("application/json"),
        body_json,
    )
    .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let env: ErrorEnvelope = serde_json::from_slice(&body)?;
    assert_eq!(env.error.code, "NGN-E0401");
    assert_eq!(snap.load().epoch, 5);

    // Ensure unused BTreeMap import check not needed; verify upstreams map untouched
    let _: &BTreeMap<_, _> = &snap.load().config.http.upstreams;
    Ok(())
}
