//! Axum 0.8 REST/JSON router exposing all 25 OpenAPI 3.1 endpoints from
//! `docs/api/openapi-admin-v1.yaml` plus `diff`, `overlay`, `waf/mode`, `waf/ratelimits`, and `audit`.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::header::{CONTENT_TYPE, ETAG};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};

use crate::auth::{ActorIdentity, ConnectionPeer, Role, parse_if_match_epoch};
use crate::coordinator::ControlPlaneCoordinator;
use crate::error::AdminError;
use crate::models::{
    AddUpstreamServerRequest, AuditListResponse, AuditQuery, CachePurgeRequest, CertListResponse,
    CertUploadRequest, CidrQuery, CreateWafBanRequest, GetConfigQuery, HealthResponse,
    OverlayResponse, PatchUpstreamServerRequest, PatchWafModeRequest, ReloadConfigQuery,
    RollbackRequest, RouteExplainRequest, ServerAddrQuery, UpstreamListResponse,
    WafBansListResponse,
};
use crate::render::render_config_as_conf;

/// Builds the complete `/v1/*` (and `/api/v1/*` alias) Axum [`Router`] backed by `coordinator`.
pub fn build_router(coordinator: Arc<ControlPlaneCoordinator>) -> Router {
    let v1 = Router::new()
        // System (3 OpenAPI endpoints)
        .route("/v1/health", get(get_health))
        .route("/v1/status", get(get_status))
        .route("/v1/metrics", get(get_metrics))
        // Config (4 OpenAPI endpoints + /v1/config/diff)
        .route("/v1/config", get(get_config))
        .route("/v1/config/validate", post(validate_config))
        .route("/v1/config/diff", post(diff_config))
        .route("/v1/config/reload", post(reload_config))
        .route("/v1/config/rollback", post(rollback_config))
        // Upstreams (7 OpenAPI endpoints)
        .route("/v1/upstreams", get(list_upstreams))
        .route("/v1/upstreams/{name}", get(get_upstream))
        .route(
            "/v1/upstreams/{name}/servers",
            post(add_upstream_server)
                .patch(patch_upstream_server_by_query)
                .delete(delete_upstream_server_by_query),
        )
        .route(
            "/v1/upstreams/{name}/servers/{addr}",
            patch(patch_upstream_server_by_path).delete(delete_upstream_server_by_path),
        )
        // WAF (6 OpenAPI endpoints + /v1/waf/mode + /v1/waf/ratelimits)
        .route("/v1/waf/status", get(get_waf_status))
        .route(
            "/v1/waf/bans",
            get(list_waf_bans)
                .post(create_waf_ban)
                .delete(delete_waf_ban_by_query),
        )
        .route(
            "/v1/waf/bans/{cidr}",
            axum::routing::delete(delete_waf_ban_by_path),
        )
        .route("/v1/waf/rules/reload", post(reload_waf_rules))
        .route("/v1/waf/mode", patch(patch_waf_mode))
        .route("/v1/waf/ratelimits", get(list_waf_rate_limits))
        // Certificates & ACME (3 OpenAPI endpoints)
        .route("/v1/certs", get(list_certs))
        .route("/v1/certs/upload", post(upload_cert))
        .route("/v1/certs/{domain}/renew", post(renew_acme_cert))
        // Cache & Routing (2 OpenAPI endpoints)
        .route("/v1/cache/purge", post(purge_cache))
        .route("/v1/routes/explain", post(explain_route))
        // Overlay & Audit inspection
        .route("/v1/overlay", get(get_overlay))
        .route("/v1/audit", get(get_audit))
        .with_state(coordinator);

    Router::new().merge(v1.clone()).nest("/api", v1)
}

fn auth_check(
    coord: &ControlPlaneCoordinator,
    peer: Option<&ConnectionPeer>,
    headers: &HeaderMap,
    required: Role,
) -> Result<ActorIdentity, AdminError> {
    coord
        .auth()
        .authenticate_and_authorize(peer, headers, required)
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"))
}

// ============================================================================
// System Handlers
// ============================================================================

async fn get_health(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<HealthResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let snap = coord.current_snapshot();
    Ok(Json(HealthResponse {
        status: "ok".to_owned(),
        epoch: snap.epoch,
        uptime_secs: coord.uptime_secs(),
    }))
}

async fn get_status(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::StatusResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    Ok(Json(coord.status().await))
}

async fn get_metrics(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Response, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let body = coord.metrics_text();
    Ok((
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response())
}

// ============================================================================
// Config Handlers
// ============================================================================

async fn get_config(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<GetConfigQuery>,
) -> Result<Response, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let (epoch, base, overlay, effective) = coord.config_views().await;

    let view = query.view.as_deref().unwrap_or("effective");
    let format = query.format.as_deref().unwrap_or("json");

    let etag_val = HeaderValue::from_str(&format!("\"{epoch}\""))
        .map_err(|_| AdminError::internal("failed to format ETag header"))?;

    match (view, format) {
        ("effective", "json") => {
            let mut resp = Json(effective.as_ref()).into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("base", "json") => {
            let mut resp = Json(base.as_ref()).into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("overlay", "json") => {
            let mut resp = Json(overlay).into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("effective", "conf") => {
            let text = render_config_as_conf(&effective);
            let mut resp = (
                StatusCode::OK,
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                )],
                text,
            )
                .into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("base", "conf") => {
            let text = render_config_as_conf(&base);
            let mut resp = (
                StatusCode::OK,
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                )],
                text,
            )
                .into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        ("overlay", "conf") => {
            let text = serde_json::to_string_pretty(&overlay).map_err(|err| {
                AdminError::internal(format!("failed to serialize overlay: {err}"))
            })?;
            let mut resp = (
                StatusCode::OK,
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                )],
                text,
            )
                .into_response();
            resp.headers_mut().insert(ETAG, etag_val);
            Ok(resp)
        }
        _ => Err(AdminError::bad_request(format!(
            "invalid query parameters: format='{format}', view='{view}'"
        ))),
    }
}

async fn validate_config(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::models::ValidationResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| AdminError::bad_request("request body must be valid UTF-8"))?;
    let is_json = is_json_content_type(&headers);
    let result = coord.validate_candidate(text, is_json).await?;
    Ok(Json(result))
}

async fn diff_config(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::models::ConfigDiffResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| AdminError::bad_request("request body must be valid UTF-8"))?;
    let is_json = is_json_content_type(&headers);
    let result = coord.diff_candidate(text, is_json).await?;
    Ok(Json(result))
}

async fn reload_config(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<ReloadConfigQuery>,
    body: Bytes,
) -> Result<Json<crate::models::ReloadResponse>, AdminError> {
    let actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Admin)?;
    let if_match = parse_if_match_epoch(&headers)?;
    let pushed_body = if body.is_empty() {
        None
    } else {
        let text = String::from_utf8(body.to_vec())
            .map_err(|_| AdminError::bad_request("pushed config body must be valid UTF-8"))?;
        Some((text, is_json_content_type(&headers)))
    };
    let resp = coord
        .reload_config(&actor, if_match, query.reset_overlay, pushed_body)
        .await?;
    Ok(Json(resp))
}

async fn rollback_config(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::models::ReloadResponse>, AdminError> {
    let actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Admin)?;
    let if_match = parse_if_match_epoch(&headers)?;
    let req: RollbackRequest = if body.is_empty() {
        RollbackRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|err| AdminError::bad_request(format!("invalid rollback JSON body: {err}")))?
    };
    let resp = coord
        .rollback_config(&actor, if_match, req.target_epoch)
        .await?;
    Ok(Json(resp))
}

// ============================================================================
// Upstream Handlers
// ============================================================================

async fn list_upstreams(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<UpstreamListResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let (epoch, upstreams) = coord.list_upstreams().await;
    Ok(Json(UpstreamListResponse { epoch, upstreams }))
}

async fn get_upstream(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<crate::models::UpstreamDetail>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let detail = coord.get_upstream(&name).await?;
    Ok(Json(detail))
}

async fn add_upstream_server(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<AddUpstreamServerRequest>,
) -> Result<(StatusCode, Json<crate::models::MutationAck>), AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord
        .add_upstream_server(&actor, &name, if_match, req)
        .await?;
    Ok((StatusCode::CREATED, Json(ack)))
}

async fn patch_upstream_server_by_query(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<ServerAddrQuery>,
    Json(req): Json<PatchUpstreamServerRequest>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord
        .patch_upstream_server(&actor, &name, &query.addr, if_match, req)
        .await?;
    Ok(Json(ack))
}

async fn patch_upstream_server_by_path(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path((name, addr)): Path<(String, String)>,
    Json(req): Json<PatchUpstreamServerRequest>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord
        .patch_upstream_server(&actor, &name, &addr, if_match, req)
        .await?;
    Ok(Json(ack))
}

async fn delete_upstream_server_by_query(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<ServerAddrQuery>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord
        .delete_upstream_server(&actor, &name, &query.addr, if_match)
        .await?;
    Ok(Json(ack))
}

async fn delete_upstream_server_by_path(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path((name, addr)): Path<(String, String)>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord
        .delete_upstream_server(&actor, &name, &addr, if_match)
        .await?;
    Ok(Json(ack))
}

// ============================================================================
// WAF & Rate Limit Handlers
// ============================================================================

async fn get_waf_status(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::WafStatusResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    Ok(Json(coord.waf_status().await))
}

async fn list_waf_bans(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<WafBansListResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let (epoch, bans) = coord.list_waf_bans().await;
    Ok(Json(WafBansListResponse { epoch, bans }))
}

async fn create_waf_ban(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<CreateWafBanRequest>,
) -> Result<(StatusCode, Json<crate::models::MutationAck>), AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord.create_waf_ban(&actor, if_match, req).await?;
    Ok((StatusCode::CREATED, Json(ack)))
}

async fn delete_waf_ban_by_query(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<CidrQuery>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord.delete_waf_ban(&actor, &query.cidr, if_match).await?;
    Ok(Json(ack))
}

async fn delete_waf_ban_by_path(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(cidr): Path<String>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord.delete_waf_ban(&actor, &cidr, if_match).await?;
    Ok(Json(ack))
}

async fn reload_waf_rules(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::ReloadResponse>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let resp = coord.reload_waf_rules(&actor, if_match).await?;
    Ok(Json(resp))
}

async fn patch_waf_mode(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<PatchWafModeRequest>,
) -> Result<Json<crate::models::MutationAck>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord.patch_waf_mode(&actor, if_match, req).await?;
    Ok(Json(ack))
}

async fn list_waf_rate_limits(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<crate::models::WafRateLimitsResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    Ok(Json(coord.list_rate_limits()))
}

// ============================================================================
// Certificates & ACME Handlers
// ============================================================================

async fn list_certs(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<CertListResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    Ok(Json(CertListResponse {
        certs: coord.list_certs(),
    }))
}

async fn upload_cert(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<CertUploadRequest>,
) -> Result<(StatusCode, Json<crate::models::MutationAck>), AdminError> {
    let actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Admin)?;
    let if_match = parse_if_match_epoch(&headers)?;
    let ack = coord.upload_cert(&actor, if_match, req).await?;
    Ok((StatusCode::CREATED, Json(ack)))
}

async fn renew_acme_cert(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Result<(StatusCode, Json<crate::models::AcmeRenewResponse>), AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let resp = coord.renew_acme_cert(&actor, &domain).await?;
    Ok((StatusCode::ACCEPTED, Json(resp)))
}

// ============================================================================
// Cache, Routing, Overlay & Audit Handlers
// ============================================================================

async fn purge_cache(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<CachePurgeRequest>,
) -> Result<Json<crate::models::CachePurgeResponse>, AdminError> {
    let actor = auth_check(
        &coord,
        peer.as_ref().map(|e| &e.0),
        &headers,
        Role::Operator,
    )?;
    let resp = coord.purge_cache(&actor, req).await?;
    Ok(Json(resp))
}

async fn explain_route(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Json(req): Json<RouteExplainRequest>,
) -> Result<Json<crate::models::RouteExplainResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    Ok(Json(coord.explain_route(&req)))
}

async fn get_overlay(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
) -> Result<Json<OverlayResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let (epoch, _base, overlay, _effective) = coord.config_views().await;
    Ok(Json(OverlayResponse { epoch, overlay }))
}

async fn get_audit(
    State(coord): State<Arc<ControlPlaneCoordinator>>,
    peer: Option<Extension<ConnectionPeer>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditListResponse>, AdminError> {
    let _actor = auth_check(&coord, peer.as_ref().map(|e| &e.0), &headers, Role::Viewer)?;
    let limit = query.limit.unwrap_or(100).min(512);
    let (entries, verification) = coord.audit().recent(limit).await;
    Ok(Json(AuditListResponse {
        verification,
        entries,
    }))
}
