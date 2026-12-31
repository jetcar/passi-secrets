//! Write-only + metadata MCP server (Streamable HTTP JSON-RPC 2.0) at `POST /mcp`.
//!
//! Security guarantee: NO tool on `/mcp` can ever read or return plaintext secret values.
//! AI agents can inspect service/key metadata, insert new keys, ask the server to generate
//! random secrets server-side, or trigger PostgreSQL role password rotation without ever
//! seeing the plaintext secrets.

use crate::{
    api::AppState,
    crypto::{self, Charset},
    pg_sync,
    store::{AuthenticatedToken, TokenRole},
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn rpc_ok(id: Value, result: Value) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
    )
        .into_response()
}

fn rpc_err(id: Value, code: i64, message: &str) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            }
        })),
    )
        .into_response()
}

fn tool_text(payload: Value, is_error: bool) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned())
            }
        ],
        "isError": is_error
    })
}

pub async fn mcp_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Response {
    let Some(raw_token) = extract_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Missing Bearer token"})),
        )
            .into_response();
    };
    let auth: AuthenticatedToken = match state.store.authenticate_token(raw_token) {
        Ok(Some(tok)) if matches!(tok.role, TokenRole::AgentWrite | TokenRole::Admin) => tok,
        Ok(Some(_)) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "Token role is not permitted on /mcp"})),
            )
                .into_response();
        }
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Invalid or revoked token"})),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "Authentication store error"})),
            )
                .into_response();
        }
    };

    if req.method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }

    let id = req.id.unwrap_or(Value::Null);
    match req.method.as_str() {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "passi-secrets",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = handle_tool_call(&state, &auth, name, &args).await;
            rpc_ok(id, result)
        }
        _ => rpc_err(id, -32601, "Method not found"),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_services",
            "description": "List secret namespaces (services) accessible to this agent token, including PostgreSQL role binding and key counts. Never returns secret values.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "list_keys",
            "description": "List secret key names and versions for a service (metadata only; values are never returned).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string", "description": "Service name, e.g. passi-rust" }
                },
                "required": ["service"],
                "additionalProperties": false
            }
        },
        {
            "name": "create_service",
            "description": "Register a new service secret namespace, optionally bound to a PostgreSQL role and database.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Lowercase service identifier (e.g. passi-rust)" },
                    "description": { "type": "string" },
                    "pg_role": { "type": "string", "description": "Optional PostgreSQL role name" },
                    "pg_database": { "type": "string", "description": "Optional PostgreSQL database name" },
                    "pg_url_key": { "type": "string", "description": "Optional env key name for DATABASE_URL (default DATABASE_URL)" }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "set_secret",
            "description": "Insert or update a secret key for a service. Encrypts with AES-256-GCM and increments version. Never echoes the secret value.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string" },
                    "key": { "type": "string", "description": "UPPER_SNAKE_CASE key name" },
                    "value": { "type": "string", "description": "Plaintext secret value to encrypt and store" }
                },
                "required": ["service", "key", "value"],
                "additionalProperties": false
            }
        },
        {
            "name": "generate_secret",
            "description": "Generate a cryptographically random secret on the server and store it encrypted under service/key without exposing the value to the agent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string" },
                    "key": { "type": "string" },
                    "length": { "type": "integer", "minimum": 16, "maximum": 128, "default": 32 },
                    "charset": { "type": "string", "enum": ["alphanumeric", "urlsafe", "hex", "asciisafe"], "default": "alphanumeric" }
                },
                "required": ["service", "key"],
                "additionalProperties": false
            }
        },
        {
            "name": "rotate_pg_password",
            "description": "Generate a new strong password on the server, apply ALTER ROLE / CREATE ROLE in PostgreSQL, and store the encrypted password (and DATABASE_URL if configured) in the vault without exposing it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service": { "type": "string" }
                },
                "required": ["service"],
                "additionalProperties": false
            }
        }
    ])
}

async fn handle_tool_call(
    state: &AppState,
    auth: &AuthenticatedToken,
    name: &str,
    args: &Value,
) -> Value {
    let actor = format!("agent:{}", auth.name);
    let actor_role = auth.role.as_str();

    match name {
        "list_services" => match state.store.list_services() {
            Ok(services) => {
                let filtered: Vec<_> = services
                    .into_iter()
                    .filter(|s| auth.allows_service(&s.name))
                    .collect();
                tool_text(json!({ "services": filtered }), false)
            }
            Err(err) => tool_text(json!({ "error": err.to_string() }), true),
        },
        "list_keys" => {
            let Some(service) = args.get("service").and_then(Value::as_str) else {
                return tool_text(
                    json!({ "error": "Missing required argument: service" }),
                    true,
                );
            };
            if !auth.allows_service(service) {
                return tool_text(
                    json!({ "error": "Token not authorized for this service" }),
                    true,
                );
            }
            match state.store.list_key_metadata(service) {
                Ok(keys) => tool_text(json!({ "service": service, "keys": keys }), false),
                Err(err) => tool_text(json!({ "error": err.to_string() }), true),
            }
        }
        "create_service" => {
            let Some(service) = args.get("name").and_then(Value::as_str) else {
                return tool_text(json!({ "error": "Missing required argument: name" }), true);
            };
            if !auth.allows_service(service) {
                return tool_text(
                    json!({ "error": "Token not authorized for this service" }),
                    true,
                );
            }
            let desc = args
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let pg_role = args.get("pg_role").and_then(Value::as_str);
            let pg_database = args.get("pg_database").and_then(Value::as_str);
            let pg_url_key = args.get("pg_url_key").and_then(Value::as_str);
            match state.store.create_service(
                service,
                desc,
                pg_role,
                pg_database,
                pg_url_key,
                &actor,
                actor_role,
            ) {
                Ok(rec) => tool_text(json!({ "service": rec }), false),
                Err(err) => tool_text(json!({ "error": err.to_string() }), true),
            }
        }
        "set_secret" => {
            let Some(service) = args.get("service").and_then(Value::as_str) else {
                return tool_text(
                    json!({ "error": "Missing required argument: service" }),
                    true,
                );
            };
            let Some(key) = args.get("key").and_then(Value::as_str) else {
                return tool_text(json!({ "error": "Missing required argument: key" }), true);
            };
            let Some(value) = args.get("value").and_then(Value::as_str) else {
                return tool_text(json!({ "error": "Missing required argument: value" }), true);
            };
            if !auth.allows_service(service) {
                return tool_text(
                    json!({ "error": "Token not authorized for this service" }),
                    true,
                );
            }
            match state
                .store
                .set_secret(service, key, value, &actor, actor_role)
            {
                Ok(meta) => tool_text(json!({ "stored": meta }), false),
                Err(err) => tool_text(json!({ "error": err.to_string() }), true),
            }
        }
        "generate_secret" => {
            let Some(service) = args.get("service").and_then(Value::as_str) else {
                return tool_text(
                    json!({ "error": "Missing required argument: service" }),
                    true,
                );
            };
            let Some(key) = args.get("key").and_then(Value::as_str) else {
                return tool_text(json!({ "error": "Missing required argument: key" }), true);
            };
            if !auth.allows_service(service) {
                return tool_text(
                    json!({ "error": "Token not authorized for this service" }),
                    true,
                );
            }
            let length = args
                .get("length")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(32)
                .clamp(16, 128);
            let charset = Charset::parse(args.get("charset").and_then(Value::as_str));
            let generated = match crypto::generate_random_secret(length, charset) {
                Ok(v) => v,
                Err(err) => return tool_text(json!({ "error": err.to_string() }), true),
            };
            match state
                .store
                .set_secret(service, key, &generated, &actor, actor_role)
            {
                Ok(meta) => tool_text(
                    json!({
                        "generated": meta,
                        "length": length,
                        "note": "Secret generated and encrypted server-side; value is intentionally withheld."
                    }),
                    false,
                ),
                Err(err) => tool_text(json!({ "error": err.to_string() }), true),
            }
        }
        "rotate_pg_password" => {
            let Some(service) = args.get("service").and_then(Value::as_str) else {
                return tool_text(
                    json!({ "error": "Missing required argument: service" }),
                    true,
                );
            };
            if !auth.allows_service(service) {
                return tool_text(
                    json!({ "error": "Token not authorized for this service" }),
                    true,
                );
            }
            match pg_sync::rotate_service_pg_password(
                &state.store,
                &state.pg_config,
                service,
                &actor,
                actor_role,
            )
            .await
            {
                Ok(result) => tool_text(json!({ "rotated": result }), false),
                Err(err) => tool_text(json!({ "error": err.to_string() }), true),
            }
        }
        _ => tool_text(json!({ "error": format!("Unknown tool: {name}") }), true),
    }
}
