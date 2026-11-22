//! Multi-Tenant HTTP/REST + NDJSON Streaming + WebSocket PTY Server (`axum`).

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};

use crate::auth::{AuthError, TenantAuthRegistry, TenantQuota};
use crate::orchestrator::{AegisOrchestrator, DaemonError};
use crate::protocol::{CreateSandboxRequest, ExecRequest, ForkSandboxRequest, PtyClientMessage};

#[derive(Clone)]
pub struct AppState {
    pub orchestrator: Arc<AegisOrchestrator>,
    pub auth: Arc<TenantAuthRegistry>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/sandboxes", post(handle_create_sandbox))
        .route(
            "/v1/sandboxes/:id",
            get(handle_get_sandbox).delete(handle_delete_sandbox),
        )
        .route("/v1/sandboxes/:id/fork", post(handle_fork_sandbox))
        .route("/v1/sandboxes/:id/snapshot", post(handle_snapshot_sandbox))
        .route(
            "/v1/sandboxes/:id/hibernate",
            post(handle_hibernate_sandbox),
        )
        .route("/v1/sandboxes/:id/exec", post(handle_exec_sandbox))
        .route("/v1/sandboxes/:id/pty", get(handle_pty_ws))
        .route(
            "/v1/sandboxes/:id/files",
            put(handle_put_file).get(handle_get_file),
        )
        .route("/v1/telemetry/trace", get(handle_telemetry_trace))
        .route("/v1/fleet/summary", get(handle_fleet_summary))
        .route("/healthz", delete(handle_noop).get(handle_healthz))
        .with_state(state)
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn handle_noop() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

#[allow(clippy::result_large_err)]
fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<TenantQuota, Response> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    state.auth.authenticate_bearer(raw).map_err(map_auth_err)
}

fn map_auth_err(err: AuthError) -> Response {
    let code = match err {
        AuthError::Unauthorized => StatusCode::UNAUTHORIZED,
        AuthError::Forbidden(_) => StatusCode::FORBIDDEN,
        AuthError::QuotaExceeded(_) | AuthError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
    };
    (code, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
}

fn map_daemon_err(err: DaemonError) -> Response {
    match err {
        DaemonError::Auth(ae) => map_auth_err(ae),
        DaemonError::NotFound(msg) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("not found: {msg}") })),
        )
            .into_response(),
        other => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": other.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_create_sandbox(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateSandboxRequest>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let orch = Arc::clone(&st.orchestrator);
    let res = tokio::task::spawn_blocking(move || orch.create_sandbox(&quota, req)).await;
    match res {
        Ok(Ok(info)) => (StatusCode::CREATED, Json(info)).into_response(),
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_get_sandbox(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    match st.orchestrator.get_sandbox_info(&quota, &id) {
        Ok(info) => (StatusCode::OK, Json(info)).into_response(),
        Err(e) => map_daemon_err(e),
    }
}

async fn handle_fork_sandbox(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ForkSandboxRequest>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let orch = Arc::clone(&st.orchestrator);
    let res =
        tokio::task::spawn_blocking(move || orch.fork_sandbox(&quota, &id, req.label.as_deref()))
            .await;
    match res {
        Ok(Ok(info)) => (StatusCode::CREATED, Json(info)).into_response(),
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_snapshot_sandbox(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let orch = Arc::clone(&st.orchestrator);
    let res = tokio::task::spawn_blocking(move || orch.snapshot_sandbox(&quota, &id)).await;
    match res {
        Ok(Ok(snap)) => (StatusCode::OK, Json(snap)).into_response(),
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_hibernate_sandbox(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let orch = Arc::clone(&st.orchestrator);
    let res = tokio::task::spawn_blocking(move || orch.hibernate_sandbox(&quota, &id)).await;
    match res {
        Ok(Ok(hib)) => (StatusCode::OK, Json(hib)).into_response(),
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_exec_sandbox(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ExecRequest>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let orch = Arc::clone(&st.orchestrator);
    let res = tokio::task::spawn_blocking(move || orch.exec_in_sandbox(&quota, &id, req)).await;
    match res {
        Ok(Ok(events)) => {
            let mut ndjson = String::new();
            for ev in &events {
                if let Ok(line) = serde_json::to_string(ev) {
                    ndjson.push_str(&line);
                    ndjson.push('\n');
                }
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/x-ndjson")
                .body(Body::from(ndjson))
                .unwrap()
        }
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_put_file(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let Some(guest_path) = params.get("path").cloned() else {
        return (StatusCode::BAD_REQUEST, "missing ?path= query parameter").into_response();
    };
    let orch = Arc::clone(&st.orchestrator);
    let res =
        tokio::task::spawn_blocking(move || orch.write_file(&quota, &id, &guest_path, &body)).await;
    match res {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_get_file(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let Some(guest_path) = params.get("path").cloned() else {
        return (StatusCode::BAD_REQUEST, "missing ?path= query parameter").into_response();
    };
    let orch = Arc::clone(&st.orchestrator);
    let res = tokio::task::spawn_blocking(move || orch.read_file(&quota, &id, &guest_path)).await;
    match res {
        Ok(Ok(bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(bytes))
            .unwrap(),
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_delete_sandbox(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    let orch = Arc::clone(&st.orchestrator);
    let res = tokio::task::spawn_blocking(move || orch.destroy_sandbox(&quota, &id)).await;
    match res {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => map_daemon_err(e),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_pty_ws(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let quota = match check_auth(&st, &headers) {
        Ok(q) => q,
        Err(resp) => return resp,
    };
    if let Err(e) = st.orchestrator.get_sandbox_info(&quota, &id) {
        return map_daemon_err(e);
    }
    let orch = Arc::clone(&st.orchestrator);
    ws.on_upgrade(move |socket| drive_pty_ws(socket, orch, quota, id))
}

async fn drive_pty_ws(
    mut socket: WebSocket,
    orch: Arc<AegisOrchestrator>,
    quota: TenantQuota,
    sandbox_id: String,
) {
    let mut cols: u16 = 80;
    let mut rows: u16 = 24;
    while let Some(Ok(Message::Text(txt))) = socket.recv().await {
        let Ok(msg) = serde_json::from_str::<PtyClientMessage>(&txt) else {
            continue;
        };
        if let Some(c) = msg.cols {
            cols = c;
        }
        if let Some(r) = msg.rows {
            rows = r;
        }
        let cmd = msg.input.unwrap_or_else(|| "true".to_string());
        let o_clone = Arc::clone(&orch);
        let q_clone = quota.clone();
        let s_clone = sandbox_id.clone();
        if let Ok(Ok(reply)) = tokio::task::spawn_blocking(move || {
            o_clone.pty_interact(&q_clone, &s_clone, &cmd, cols, rows)
        })
        .await
        {
            if let Ok(json_s) = serde_json::to_string(&reply) {
                if socket.send(Message::Text(json_s)).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn handle_telemetry_trace(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&st, &headers) {
        return resp;
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .body(Body::from(st.orchestrator.export_traces_jsonl()))
        .unwrap()
}

async fn handle_fleet_summary(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&st, &headers) {
        return resp;
    }
    Json(st.orchestrator.fleet_summary()).into_response()
}
