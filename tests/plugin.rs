use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use awesome_plugin::{install_cursor, login, run_command, Client, MemoryStore, RefreshStore};
use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

struct Mock {
    polls: AtomicUsize,
    refreshes: AtomicUsize,
    me: AtomicUsize,
}

async fn spawn(state: Arc<Mock>) -> String {
    let app = Router::new()
        .route("/v1/connect/device", post(device))
        .route("/v1/connect/token", post(token))
        .route("/v1/agents/refresh", post(refresh))
        .route("/v1/me", axum::routing::get(me))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://127.0.0.1:{port}")
}

async fn device() -> Json<Value> {
    Json(json!({
        "ok": true,
        "device_code": "awd_test",
        "user_code": "ABCD-EFGH",
        "verification_uri": "https://tools.awe-some.ai/connect?code=ABCD-EFGH",
        "expires_in": 600
    }))
}

async fn token(State(state): State<Arc<Mock>>) -> Json<Value> {
    let n = state.polls.fetch_add(1, Ordering::SeqCst);
    if n == 0 {
        return Json(json!({"ok": false, "error": {"code": "pending", "message": "waiting for approval"}}));
    }
    Json(json!({
        "ok": true,
        "access_token": "awe_access",
        "refresh_token": "awr_refresh",
        "expires_in": 3600
    }))
}

async fn refresh(State(state): State<Arc<Mock>>, Json(body): Json<Value>) -> (axum::http::StatusCode, Json<Value>) {
    let n = state.refreshes.fetch_add(1, Ordering::SeqCst);
    let current = body["refresh_token"].as_str().unwrap_or("");
    if current == "awr_dead" || n > 1 {
        return (axum::http::StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "error": {"code": "unauthenticated", "message": "revoked"}})));
    }
    let next = if n == 0 { "awr_rotated" } else { "awr_again" };
    let access = if n == 0 { "awe_first" } else { "awe_second" };
    (axum::http::StatusCode::OK, Json(json!({"ok": true, "access_token": access, "refresh_token": next, "expires_in": 3600})))
}

async fn me(State(state): State<Arc<Mock>>, headers: axum::http::HeaderMap) -> (axum::http::StatusCode, Json<Value>) {
    let n = state.me.fetch_add(1, Ordering::SeqCst);
    let auth = headers.get("authorization").and_then(|value| value.to_str().ok()).unwrap_or("");
    if n == 0 || auth.ends_with("awe_first") {
        return (axum::http::StatusCode::UNAUTHORIZED, Json(json!({"ok": false})));
    }
    (axum::http::StatusCode::OK, Json(json!({"ok": true})))
}

#[tokio::test]
async fn login_waits_for_approval_and_stores_refresh_once() {
    let mock = Arc::new(Mock { polls: AtomicUsize::new(0), refreshes: AtomicUsize::new(0), me: AtomicUsize::new(0) });
    let api = spawn(mock.clone()).await;
    let store = MemoryStore::new(None);
    let opened = Arc::new(std::sync::Mutex::new(String::new()));
    let opened_for_callback = opened.clone();
    login(&api, "Cursor", &store, move |url| {
        *opened_for_callback.lock().unwrap() = url.to_string();
    }, Duration::from_millis(20))
    .await
    .unwrap();
    assert_eq!(store.load().as_deref(), Some("awr_refresh"));
    assert_eq!(mock.polls.load(Ordering::SeqCst), 2);
    let opened = opened.lock().unwrap().clone();
    assert!(opened.contains("ABCD-EFGH"), "{opened}");
}

#[tokio::test]
async fn install_writes_the_binary_and_no_token() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcp.json");
    std::fs::write(&path, r#"{"mcpServers":{"supabase":{"url":"https://example.test"},"awesome":{"url":"http://127.0.0.1:8797/mcp"}}}"#).unwrap();
    let binary = dir.path().join("awesome-plugin");
    install_cursor(&path, &binary, "https://tools.awe-some.ai").unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["mcpServers"]["awesome"]["command"], binary.display().to_string());
    assert_eq!(value["mcpServers"]["awesome"]["env"]["AWESOME_API"], "https://tools.awe-some.ai");
    assert!(value["mcpServers"]["awesome"].get("url").is_none());
    assert_eq!(value["mcpServers"]["supabase"]["url"], "https://example.test");
    assert!(!text.contains("AWESOME_TOKEN"));
    assert!(!text.contains("awr_"));
    assert!(!text.contains("awe_"));
}

#[tokio::test]
async fn expired_access_refreshes_once() {
    let mock = Arc::new(Mock { polls: AtomicUsize::new(0), refreshes: AtomicUsize::new(0), me: AtomicUsize::new(0) });
    let api = spawn(mock.clone()).await;
    let store = MemoryStore::new(Some("awr_refresh".into()));
    let mut client = Client::connect(&api, &store).await.unwrap();
    assert_eq!(store.load().as_deref(), Some("awr_rotated"));
    let body = client.exchange(&store, "GET", "/v1/me", None).await.unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(store.load().as_deref(), Some("awr_again"));
    assert_eq!(client.access(), "awe_second");
}

#[tokio::test]
async fn revoked_refresh_clears_the_store() {
    let mock = Arc::new(Mock { polls: AtomicUsize::new(0), refreshes: AtomicUsize::new(0), me: AtomicUsize::new(0) });
    let api = spawn(mock).await;
    let store = MemoryStore::new(Some("awr_dead".into()));
    let err = match Client::connect(&api, &store).await {
        Err(err) => err,
        Ok(_) => panic!("revoked refresh should fail"),
    };
    assert!(err.contains("revoked"), "{err}");
    assert!(store.load().is_none());
}

#[test]
fn secret_exec_scrubs_stdout() {
    let secret = "sk_live_second_value";
    let ran = run_command(secret, &["printf".into(), "%s".into(), "{{secret}}".into()]);
    assert_eq!(ran["stdout"], "[redacted]", "{ran}");
    assert!(!ran.to_string().contains(secret));
}
