//! HTTP router, RBAC authentication, Admin Web API, Agent write-only API,
//! internal per-service bundle delivery, and static Web UI serving.

use crate::{
    crypto::{self, Charset},
    mcp,
    oidc::{self, OidcConfig},
    pg_sync::{self, PgSyncConfig},
    store::{AuthenticatedToken, SecretStore, StoreError, TokenRole},
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::{path::PathBuf, sync::Arc};

#[derive(Clone)]
pub struct AppState {
    pub store: SecretStore,
    pub oidc: Option<Arc<OidcConfig>>,
    pub pg_config: PgSyncConfig,
    pub wwwroot: Option<PathBuf>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        // Passi OIDC auth for human admins
        .route("/auth/login", get(auth_login))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/logout", post(auth_logout))
        .route("/api/me", get(api_me))
        // Admin Web API (human OIDC session or admin Bearer token)
        .route(
            "/api/services",
            get(admin_list_services).post(admin_create_service),
        )
        .route("/api/services/{service}", delete(admin_delete_service))
        .route("/api/services/{service}/keys", get(admin_list_keys))
        .route(
            "/api/services/{service}/keys/{key}",
            post(admin_set_secret).delete(admin_delete_secret),
        )
        .route(
            "/api/services/{service}/keys/{key}/generate",
            post(admin_generate_secret),
        )
        .route(
            "/api/services/{service}/keys/{key}/reveal",
            post(admin_reveal_secret),
        )
        .route(
            "/api/services/{service}/keys/{key}/rollback",
            post(admin_rollback_secret),
        )
        .route(
            "/api/services/{service}/rotate-pg-password",
            post(admin_rotate_pg_password),
        )
        .route(
            "/api/tokens",
            get(admin_list_tokens).post(admin_create_token),
        )
        .route("/api/tokens/{id}", delete(admin_revoke_token))
        .route("/api/audit", get(admin_list_audit))
        // AI Agent Write-Only REST API (never reveals values)
        .route(
            "/api/agent/services",
            get(agent_list_services).post(agent_create_service),
        )
        .route("/api/agent/services/{service}/keys", get(agent_list_keys))
        .route(
            "/api/agent/services/{service}/keys/{key}",
            post(agent_set_secret),
        )
        .route(
            "/api/agent/services/{service}/keys/{key}/generate",
            post(agent_generate_secret),
        )
        .route(
            "/api/agent/services/{service}/rotate-pg-password",
            post(agent_rotate_pg_password),
        )
        // AI Agent MCP server (Streamable HTTP JSON-RPC 2.0, write-only + metadata)
        .route("/mcp", post(mcp::mcp_endpoint))
        // Internal per-service bundle delivery (blocked from public internet in HAProxy)
        .route(
            "/internal/v1/services/{service}/bundle",
            get(internal_service_bundle),
        )
        // Static Web UI
        .route("/", get(ui_index))
        .route("/styles.css", get(ui_styles))
        .route("/app.js", get(ui_script))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

struct AdminActor {
    actor: String,
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<AdminActor, Response> {
    if let Some(user) = oidc::read_session_user(headers, state.store.master_key()) {
        return Ok(AdminActor { actor: user.email });
    }
    if let Some(raw) = bearer_token(headers) {
        match state.store.authenticate_token(raw) {
            Ok(Some(tok)) if tok.role == TokenRole::Admin => {
                return Ok(AdminActor {
                    actor: format!("admin:{}", tok.name),
                });
            }
            Ok(Some(_)) => {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "Admin access required" })),
                )
                    .into_response());
            }
            Ok(None) => {}
            Err(_) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "Auth error" })),
                )
                    .into_response());
            }
        }
    }
    Err((
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "Authentication required" })),
    )
        .into_response())
}

fn require_agent(state: &AppState, headers: &HeaderMap) -> Result<AuthenticatedToken, Response> {
    let Some(raw) = bearer_token(headers) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing Bearer token" })),
        )
            .into_response());
    };
    match state.store.authenticate_token(raw) {
        Ok(Some(tok)) if matches!(tok.role, TokenRole::AgentWrite | TokenRole::Admin) => Ok(tok),
        Ok(Some(_)) => Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Agent write token required" })),
        )
            .into_response()),
        Ok(None) => Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or revoked token" })),
        )
            .into_response()),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Auth error" })),
        )
            .into_response()),
    }
}

fn map_store_error(err: StoreError) -> Response {
    let status = match err {
        StoreError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        StoreError::NotFound(_) => StatusCode::NOT_FOUND,
        StoreError::Conflict(_) => StatusCode::CONFLICT,
        StoreError::Crypto(_) | StoreError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

// --- OIDC Auth ---

async fn auth_login(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(oidc_cfg) = state.oidc.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "OIDC is not configured" })),
        )
            .into_response();
    };
    let force_prompt = oidc::read_cookie(&headers, oidc::LOGGED_OUT_COOKIE_NAME).is_some();
    match oidc_cfg.start_login(force_prompt).await {
        Ok(url) => {
            let mut res = StatusCode::FOUND.into_response();
            if let Ok(loc) = HeaderValue::from_str(&url) {
                res.headers_mut().insert(header::LOCATION, loc);
            }
            if let Ok(clear) =
                HeaderValue::from_str(&oidc::clear_logged_out_cookie(oidc_cfg.secure_cookies))
            {
                res.headers_mut().append(header::SET_COOKIE, clear);
            }
            res
        }
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))).into_response(),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

async fn auth_callback(
    State(state): State<AppState>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Some(oidc_cfg) = state.oidc.as_ref() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "OIDC not configured").into_response();
    };
    let (Some(code), Some(st)) = (query.code, query.state) else {
        return (StatusCode::BAD_REQUEST, "Missing code or state").into_response();
    };
    match oidc_cfg.finish_login(&code, &st).await {
        Ok(user) => {
            let _ =
                state
                    .store
                    .record_custom_audit(&user.email, "admin", "oidc_login", None, None, "");
            let mut res = StatusCode::FOUND.into_response();
            res.headers_mut()
                .insert(header::LOCATION, HeaderValue::from_static("/"));
            if let Ok(cookie) = HeaderValue::from_str(&oidc::make_session_cookie(
                state.store.master_key(),
                &user,
                oidc_cfg.secure_cookies,
            )) {
                res.headers_mut().append(header::SET_COOKIE, cookie);
            }
            res
        }
        Err(err) => (StatusCode::FORBIDDEN, err).into_response(),
    }
}

async fn auth_logout(State(state): State<AppState>) -> Response {
    let secure = state.oidc.as_ref().is_some_and(|c| c.secure_cookies);
    let mut res = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(c1) = HeaderValue::from_str(&oidc::clear_session_cookie(secure)) {
        res.headers_mut().append(header::SET_COOKIE, c1);
    }
    if let Ok(c2) = HeaderValue::from_str(&oidc::make_logged_out_cookie(secure)) {
        res.headers_mut().append(header::SET_COOKIE, c2);
    }
    res
}

async fn api_me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match require_admin(&state, &headers) {
        Ok(admin) => (
            StatusCode::OK,
            Json(json!({ "authenticated": true, "email": admin.actor })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::OK,
            Json(json!({
                "authenticated": false,
                "oidc_enabled": state.oidc.is_some()
            })),
        )
            .into_response(),
    }
}

// --- Request DTOs ---

#[derive(Deserialize)]
struct CreateServiceReq {
    name: String,
    #[serde(default)]
    description: String,
    pg_role: Option<String>,
    pg_database: Option<String>,
    pg_url_key: Option<String>,
}

#[derive(Deserialize)]
struct SetSecretReq {
    value: String,
}

#[derive(Deserialize)]
struct GenerateSecretReq {
    length: Option<usize>,
    charset: Option<String>,
}

#[derive(Deserialize)]
struct RollbackReq {
    version: i64,
}

#[derive(Deserialize)]
struct CreateTokenReq {
    name: String,
    role: String,
    scope_services: String,
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

// --- Admin Endpoints ---

async fn admin_list_services(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(res) = require_admin(&state, &headers) {
        return res;
    }
    match state.store.list_services() {
        Ok(services) => (StatusCode::OK, Json(json!({ "services": services }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_create_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateServiceReq>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match state.store.create_service(
        &body.name,
        &body.description,
        body.pg_role.as_deref(),
        body.pg_database.as_deref(),
        body.pg_url_key.as_deref(),
        &admin.actor,
        "admin",
    ) {
        Ok(service) => (StatusCode::CREATED, Json(json!({ "service": service }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_delete_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(service): Path<String>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match state.store.delete_service(&service, &admin.actor, "admin") {
        Ok(()) => (StatusCode::OK, Json(json!({ "deleted": service }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_list_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(service): Path<String>,
) -> Response {
    if let Err(res) = require_admin(&state, &headers) {
        return res;
    }
    match state.store.list_key_metadata(&service) {
        Ok(keys) => (
            StatusCode::OK,
            Json(json!({ "service": service, "keys": keys })),
        )
            .into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_set_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((service, key)): Path<(String, String)>,
    Json(body): Json<SetSecretReq>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match state
        .store
        .set_secret(&service, &key, &body.value, &admin.actor, "admin")
    {
        Ok(meta) => (StatusCode::OK, Json(json!({ "secret": meta }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_generate_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((service, key)): Path<(String, String)>,
    Json(body): Json<GenerateSecretReq>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    let length = body.length.unwrap_or(32).clamp(16, 128);
    let charset = Charset::parse(body.charset.as_deref());
    let value = match crypto::generate_random_secret(length, charset) {
        Ok(v) => v,
        Err(err) => return map_store_error(StoreError::from(err)),
    };
    match state
        .store
        .set_secret(&service, &key, &value, &admin.actor, "admin")
    {
        Ok(meta) => (StatusCode::OK, Json(json!({ "secret": meta }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_reveal_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((service, key)): Path<(String, String)>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match state
        .store
        .reveal_secret(&service, &key, &admin.actor, "admin")
    {
        Ok((value, version)) => {
            let mut res = (
                StatusCode::OK,
                Json(json!({
                    "service": service,
                    "key": key,
                    "version": version,
                    "value": value
                })),
            )
                .into_response();
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(err) => map_store_error(err),
    }
}

async fn admin_rollback_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((service, key)): Path<(String, String)>,
    Json(body): Json<RollbackReq>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match state
        .store
        .rollback_secret(&service, &key, body.version, &admin.actor, "admin")
    {
        Ok(meta) => (StatusCode::OK, Json(json!({ "secret": meta }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_delete_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((service, key)): Path<(String, String)>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match state
        .store
        .delete_secret(&service, &key, &admin.actor, "admin")
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "deleted": key }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_rotate_pg_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(service): Path<String>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match pg_sync::rotate_service_pg_password(
        &state.store,
        &state.pg_config,
        &service,
        &admin.actor,
        "admin",
    )
    .await
    {
        Ok(result) => (StatusCode::OK, Json(json!({ "rotated": result }))).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn admin_list_tokens(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(res) = require_admin(&state, &headers) {
        return res;
    }
    match state.store.list_tokens() {
        Ok(tokens) => (StatusCode::OK, Json(json!({ "tokens": tokens }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateTokenReq>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    let Some(role) = TokenRole::parse(&body.role) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Role must be agent_write, service_read, or admin" })),
        )
            .into_response();
    };
    match state.store.create_token(
        &body.name,
        role,
        &body.scope_services,
        &admin.actor,
        "admin",
    ) {
        Ok((record, plaintext_token)) => {
            let mut res = (
                StatusCode::CREATED,
                Json(json!({ "token": record, "plaintext_token": plaintext_token })),
            )
                .into_response();
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(err) => map_store_error(err),
    }
}

async fn admin_revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = match require_admin(&state, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    match state.store.revoke_token(&id, &admin.actor, "admin") {
        Ok(()) => (StatusCode::OK, Json(json!({ "revoked": id }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn admin_list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Err(res) = require_admin(&state, &headers) {
        return res;
    }
    match state.store.list_audit(query.limit.unwrap_or(100)) {
        Ok(entries) => (StatusCode::OK, Json(json!({ "audit": entries }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

// --- Agent Write-Only REST API ---

async fn agent_list_services(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let auth = match require_agent(&state, &headers) {
        Ok(t) => t,
        Err(res) => return res,
    };
    match state.store.list_services() {
        Ok(services) => {
            let filtered: Vec<_> = services
                .into_iter()
                .filter(|s| auth.allows_service(&s.name))
                .collect();
            (StatusCode::OK, Json(json!({ "services": filtered }))).into_response()
        }
        Err(err) => map_store_error(err),
    }
}

async fn agent_create_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateServiceReq>,
) -> Response {
    let auth = match require_agent(&state, &headers) {
        Ok(t) => t,
        Err(res) => return res,
    };
    if !auth.allows_service(&body.name) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token not authorized for this service" })),
        )
            .into_response();
    }
    let actor = format!("agent:{}", auth.name);
    match state.store.create_service(
        &body.name,
        &body.description,
        body.pg_role.as_deref(),
        body.pg_database.as_deref(),
        body.pg_url_key.as_deref(),
        &actor,
        auth.role.as_str(),
    ) {
        Ok(service) => (StatusCode::CREATED, Json(json!({ "service": service }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn agent_list_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(service): Path<String>,
) -> Response {
    let auth = match require_agent(&state, &headers) {
        Ok(t) => t,
        Err(res) => return res,
    };
    if !auth.allows_service(&service) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token not authorized for this service" })),
        )
            .into_response();
    }
    match state.store.list_key_metadata(&service) {
        Ok(keys) => (
            StatusCode::OK,
            Json(json!({ "service": service, "keys": keys })),
        )
            .into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn agent_set_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((service, key)): Path<(String, String)>,
    Json(body): Json<SetSecretReq>,
) -> Response {
    let auth = match require_agent(&state, &headers) {
        Ok(t) => t,
        Err(res) => return res,
    };
    if !auth.allows_service(&service) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token not authorized for this service" })),
        )
            .into_response();
    }
    let actor = format!("agent:{}", auth.name);
    match state
        .store
        .set_secret(&service, &key, &body.value, &actor, auth.role.as_str())
    {
        Ok(meta) => (StatusCode::OK, Json(json!({ "stored": meta }))).into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn agent_generate_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((service, key)): Path<(String, String)>,
    Json(body): Json<GenerateSecretReq>,
) -> Response {
    let auth = match require_agent(&state, &headers) {
        Ok(t) => t,
        Err(res) => return res,
    };
    if !auth.allows_service(&service) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token not authorized for this service" })),
        )
            .into_response();
    }
    let length = body.length.unwrap_or(32).clamp(16, 128);
    let charset = Charset::parse(body.charset.as_deref());
    let value = match crypto::generate_random_secret(length, charset) {
        Ok(v) => v,
        Err(err) => return map_store_error(StoreError::from(err)),
    };
    let actor = format!("agent:{}", auth.name);
    match state
        .store
        .set_secret(&service, &key, &value, &actor, auth.role.as_str())
    {
        Ok(meta) => (
            StatusCode::OK,
            Json(json!({ "generated": meta, "length": length })),
        )
            .into_response(),
        Err(err) => map_store_error(err),
    }
}

async fn agent_rotate_pg_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(service): Path<String>,
) -> Response {
    let auth = match require_agent(&state, &headers) {
        Ok(t) => t,
        Err(res) => return res,
    };
    if !auth.allows_service(&service) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token not authorized for this service" })),
        )
            .into_response();
    }
    let actor = format!("agent:{}", auth.name);
    match pg_sync::rotate_service_pg_password(
        &state.store,
        &state.pg_config,
        &service,
        &actor,
        auth.role.as_str(),
    )
    .await
    {
        Ok(result) => (StatusCode::OK, Json(json!({ "rotated": result }))).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

// --- Internal Service Delivery ---

async fn internal_service_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(service): Path<String>,
) -> Response {
    let Some(raw) = bearer_token(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing service token" })),
        )
            .into_response();
    };
    let tok = match state.store.authenticate_token(raw) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Invalid or revoked token" })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Auth error" })),
            )
                .into_response();
        }
    };
    if !matches!(tok.role, TokenRole::ServiceRead | TokenRole::Admin)
        || !tok.allows_service(&service)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token not authorized to read this service bundle" })),
        )
            .into_response();
    }
    let actor = format!("service:{}", tok.name);
    match state
        .store
        .get_service_bundle(&service, &actor, tok.role.as_str())
    {
        Ok(secrets) => {
            let mut res = (
                StatusCode::OK,
                Json(json!({ "service": service, "secrets": secrets })),
            )
                .into_response();
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(err) => map_store_error(err),
    }
}

// --- Static Web UI ---

async fn ui_index(State(state): State<AppState>) -> Response {
    serve_static(&state, "index.html", "text/html; charset=utf-8")
}

async fn ui_styles(State(state): State<AppState>) -> Response {
    serve_static(&state, "styles.css", "text/css; charset=utf-8")
}

async fn ui_script(State(state): State<AppState>) -> Response {
    serve_static(&state, "app.js", "application/javascript; charset=utf-8")
}

fn serve_static(state: &AppState, file_name: &str, content_type: &'static str) -> Response {
    let Some(root) = state.wwwroot.as_ref() else {
        return (StatusCode::NOT_FOUND, "Web UI not configured").into_response();
    };
    let path = root.join(file_name);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let mut res = (StatusCode::OK, bytes).into_response();
            res.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(_) => (StatusCode::NOT_FOUND, "Asset not found").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use serde_json::Value;
    use tower::ServiceExt;

    fn test_app() -> (Router, String, String, String) {
        let store = SecretStore::open_in_memory(MasterKey::generate().unwrap()).unwrap();
        store
            .create_service(
                "passi-git",
                "Git",
                Some("passi_git"),
                Some("passi_git"),
                Some("PASSI_GIT_POSTGRES_URL"),
                "init",
                "admin",
            )
            .unwrap();
        store
            .create_service(
                "finance",
                "Finance",
                Some("finance"),
                Some("finance"),
                Some("DATABASE_URL"),
                "init",
                "admin",
            )
            .unwrap();
        store
            .set_secret("finance", "BANK_KEY", "top-secret-bank", "init", "admin")
            .unwrap();

        let (_, admin_tok) = store
            .create_token("admin-cli", TokenRole::Admin, "*", "init", "admin")
            .unwrap();
        let (_, agent_tok) = store
            .create_token(
                "ai-agent",
                TokenRole::AgentWrite,
                "passi-git",
                "init",
                "admin",
            )
            .unwrap();
        let (_, svc_tok) = store
            .create_token(
                "git-svc",
                TokenRole::ServiceRead,
                "passi-git",
                "init",
                "admin",
            )
            .unwrap();

        let state = AppState {
            store,
            oidc: None,
            pg_config: PgSyncConfig::from_environment(),
            wwwroot: None,
        };
        (build_router(state), admin_tok, agent_tok, svc_tok)
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn rbac_agent_write_cannot_reveal_or_read_bundles_or_cross_scope() {
        let (app, admin_tok, agent_tok, svc_tok) = test_app();

        // Agent CAN write to passi-git
        let (st, body) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/agent/services/passi-git/keys/OIDC_SECRET")
                .header("authorization", format!("Bearer {agent_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"value":"my-oidc-secret"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(!body.to_string().contains("my-oidc-secret"));

        // Agent CANNOT write to out-of-scope service finance
        let (st, _) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/agent/services/finance/keys/NEW_KEY")
                .header("authorization", format!("Bearer {agent_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"value":"x"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Agent CANNOT reveal secrets
        let (st, _) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/services/passi-git/keys/OIDC_SECRET/reveal")
                .header("authorization", format!("Bearer {agent_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Agent CANNOT read internal service bundle
        let (st, _) = send(
            &app,
            Request::builder()
                .method("GET")
                .uri("/internal/v1/services/passi-git/bundle")
                .header("authorization", format!("Bearer {agent_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // service_read token CAN read passi-git bundle, CANNOT read finance bundle
        let (st, body) = send(
            &app,
            Request::builder()
                .method("GET")
                .uri("/internal/v1/services/passi-git/bundle")
                .header("authorization", format!("Bearer {svc_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["secrets"]["OIDC_SECRET"], "my-oidc-secret");

        let (st, _) = send(
            &app,
            Request::builder()
                .method("GET")
                .uri("/internal/v1/services/finance/bundle")
                .header("authorization", format!("Bearer {svc_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // service_read token CANNOT call /mcp
        let (st, _) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {svc_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Admin CAN reveal
        let (st, body) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/services/passi-git/keys/OIDC_SECRET/reveal")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["value"], "my-oidc-secret");
    }

    #[tokio::test]
    async fn mcp_protocol_write_only_and_server_side_generate() {
        let (app, admin_tok, agent_tok, _) = test_app();

        // initialize
        let (st, body) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {agent_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["result"]["serverInfo"]["name"], "passi-secrets");

        // generate_secret on server (must NOT return plaintext!)
        let (st, body) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", format!("Bearer {agent_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"generate_secret","arguments":{"service":"passi-git","key":"WEBHOOK_SECRET","length":40}}}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["result"]["isError"], false);

        // Verify via admin reveal that a 40-char secret was stored and NOT leaked in MCP response
        let (st, rev) = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/services/passi-git/keys/WEBHOOK_SECRET/reveal")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let generated_val = rev["value"].as_str().unwrap();
        assert_eq!(generated_val.len(), 40);
        assert!(!body.to_string().contains(generated_val));
    }
}
