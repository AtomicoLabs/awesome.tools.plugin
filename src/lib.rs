use std::path::Path;
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};
use zeroize::Zeroize;

use crate::crypto::{command_hash, open_release, release_aad, release_keypair};

pub mod crypto;

fn http_client() -> reqwest::Client {
    reqwest::Client::builder().user_agent("awesome-plugin/0.1").build().unwrap_or_else(|_| reqwest::Client::new())
}

pub trait RefreshStore: Send + Sync {
    fn load(&self) -> Option<String>;
    fn save(&self, refresh: &str);
    fn clear(&self);
}

pub struct MemoryStore {
    value: std::sync::Mutex<Option<String>>,
}

impl MemoryStore {
    pub fn new(value: Option<String>) -> Self {
        Self { value: std::sync::Mutex::new(value) }
    }
}

impl RefreshStore for MemoryStore {
    fn load(&self) -> Option<String> {
        self.value.lock().ok().and_then(|value| value.clone())
    }

    fn save(&self, refresh: &str) {
        if let Ok(mut value) = self.value.lock() {
            *value = Some(refresh.to_string());
        }
    }

    fn clear(&self) {
        if let Ok(mut value) = self.value.lock() {
            *value = None;
        }
    }
}

pub struct Keychain {
    service: &'static str,
    account: &'static str,
}

impl Keychain {
    pub fn awesome() -> Self {
        Self { service: "ai.awe-some.tools", account: "default" }
    }
}

impl RefreshStore for Keychain {
    fn load(&self) -> Option<String> {
        let output = std::process::Command::new("security")
            .args(["find-generic-password", "-s", self.service, "-a", self.account, "-w"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8(output.stdout).ok()?;
        let text = text.trim();
        (!text.is_empty()).then(|| text.to_string())
    }

    fn save(&self, refresh: &str) {
        let _ = std::process::Command::new("security")
            .args(["add-generic-password", "-U", "-s", self.service, "-a", self.account, "-w", refresh])
            .status();
    }

    fn clear(&self) {
        let _ = std::process::Command::new("security")
            .args(["delete-generic-password", "-s", self.service, "-a", self.account])
            .status();
    }
}

pub struct Client {
    api: String,
    http: reqwest::Client,
    access: String,
    refresh: String,
}

impl Client {
    pub async fn connect(api: &str, store: &dyn RefreshStore) -> Result<Self, String> {
        let refresh = store.load().ok_or_else(|| "run awesome-plugin login".to_string())?;
        let mut client = Self {
            api: api.trim_end_matches('/').to_string(),
            http: http_client(),
            access: String::new(),
            refresh,
        };
        client.rotate(store).await?;
        Ok(client)
    }

    pub async fn rotate(&mut self, store: &dyn RefreshStore) -> Result<(), String> {
        let response = self
            .http
            .post(format!("{}/v1/agents/refresh", self.api))
            .json(&json!({"refresh_token": self.refresh}))
            .send()
            .await
            .map_err(|err| err.to_string())?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            store.clear();
            return Err("the agent was revoked".into());
        }
        let body: Value = response.json().await.map_err(|err| err.to_string())?;
        if body.get("ok").and_then(|flag| flag.as_bool()) != Some(true) {
            store.clear();
            return Err(body["error"]["message"].as_str().unwrap_or("the agent was revoked").to_string());
        }
        self.access = body["access_token"].as_str().unwrap_or("").to_string();
        self.refresh = body["refresh_token"].as_str().unwrap_or("").to_string();
        if self.refresh.is_empty() {
            store.clear();
            return Err("refresh did not return a token".into());
        }
        store.save(&self.refresh);
        Ok(())
    }

    pub async fn exchange(&mut self, store: &dyn RefreshStore, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let first = self.dispatch(method, path, body.clone()).await?;
        if first.0 == reqwest::StatusCode::UNAUTHORIZED {
            self.rotate(store).await?;
            let second = self.dispatch(method, path, body).await?;
            return Ok(second.1);
        }
        Ok(first.1)
    }

    async fn dispatch(&self, method: &str, path: &str, body: Option<Value>) -> Result<(reqwest::StatusCode, Value), String> {
        let url = format!("{}{}", self.api, path);
        let request = match method {
            "GET" => self.http.get(url),
            "POST" => self.http.post(url),
            "PUT" => self.http.put(url),
            "DELETE" => self.http.delete(url),
            _ => return Err("unknown method".into()),
        };
        let request = request.bearer_auth(&self.access);
        let request = if let Some(body) = body { request.json(&body) } else { request };
        let response = request.send().await.map_err(|err| err.to_string())?;
        let status = response.status();
        let value = response.json().await.unwrap_or(json!({"ok": false}));
        Ok((status, value))
    }

    pub fn access(&self) -> &str {
        &self.access
    }
}

pub async fn login(api: &str, client_name: &str, store: &dyn RefreshStore, mut open: impl FnMut(&str), poll_every: Duration) -> Result<(), String> {
    let http = http_client();
    let api = api.trim_end_matches('/');
    let started_response = http
        .post(format!("{api}/v1/connect/device"))
        .json(&json!({"client_name": client_name}))
        .send()
        .await
        .map_err(|err| err.to_string())?;
    let started_status = started_response.status();
    let started_text = started_response.text().await.map_err(|err| err.to_string())?;
    let started: Value = serde_json::from_str(&started_text).map_err(|err| format!("{started_status} {err}: {started_text}"))?;
    let device = started["device_code"].as_str().ok_or("device code missing")?.to_string();
    let uri = started["verification_uri"].as_str().ok_or("verification uri missing")?.to_string();
    open(&uri);
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        if std::time::Instant::now() > deadline {
            return Err("connect timed out".into());
        }
        let polled = http
            .post(format!("{api}/v1/connect/token"))
            .json(&json!({"device_code": device}))
            .send()
            .await
            .map_err(|err| err.to_string())?;
        let polled_status = polled.status();
        let polled_text = polled.text().await.map_err(|err| err.to_string())?;
        let body: Value = serde_json::from_str(&polled_text).map_err(|err| format!("{polled_status} {err}: {polled_text}"))?;
        if body.get("ok").and_then(|flag| flag.as_bool()) == Some(true) {
            let refresh = body["refresh_token"].as_str().ok_or("refresh token missing")?;
            store.save(refresh);
            return Ok(());
        }
        if body["error"]["code"].as_str() == Some("pending") {
            tokio::time::sleep(poll_every).await;
            continue;
        }
        return Err(body["error"]["message"].as_str().unwrap_or("connect failed").to_string());
    }
}

pub fn install_cursor(path: &Path, binary: &Path, api: &str) -> Result<(), String> {
    let current = std::fs::read_to_string(path).unwrap_or_else(|_| "{}".into());
    let mut root: Value = serde_json::from_str(&current).unwrap_or_else(|_| json!({}));
    if !root.is_object() {
        root = json!({});
    }
    let servers = root.as_object_mut().unwrap().entry("mcpServers").or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    servers["awesome"] = json!({
        "command": binary.display().to_string(),
        "env": {"AWESOME_API": api}
    });
    let text = serde_json::to_string_pretty(&root).map_err(|err| err.to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    std::fs::write(path, format!("{text}\n")).map_err(|err| err.to_string())
}

pub fn run_command(secret: &str, command: &[String]) -> Value {
    if command.is_empty() || command[0].contains('/') {
        return json!({"ok": false, "error": {"code": "invalid_argument", "message": "command must be a bare executable"}});
    }
    let args: Vec<String> = command.iter().map(|part| part.replace("{{secret}}", secret).replace("{{path}}", secret)).collect();
    let output = std::process::Command::new(&args[0])
        .args(&args[1..])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()))
        .env("AWESOME_SECRET", secret)
        .output();
    let output = match output {
        Ok(output) => output,
        Err(err) => return json!({"ok": false, "error": {"message": err.to_string()}}),
    };
    let stdout = scrub(&String::from_utf8_lossy(&output.stdout), secret);
    let stderr = scrub(&String::from_utf8_lossy(&output.stderr), secret);
    json!({
        "ok": output.status.success(),
        "status": output.status.code(),
        "stdout": stdout,
        "stderr": stderr,
        "command": command,
    })
}

fn scrub(text: &str, secret: &str) -> String {
    if secret.is_empty() { text.to_string() } else { text.replace(secret, "[redacted]") }
}

pub async fn exec_remote(client: &mut Client, store: &dyn RefreshStore, path: &str, command: &[String]) -> Result<Value, String> {
    let (secret_key, public_key) = release_keypair();
    let public_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key);
    let body = client
        .exchange(
            store,
            "POST",
            "/v1/secrets/release",
            Some(json!({"path": path, "public_key": public_b64, "command": command})),
        )
        .await?;
    if body.get("ok").and_then(|flag| flag.as_bool()) != Some(true) {
        return Ok(body);
    }
    let hash = command_hash(command);
    let expires = body["expires_at"].as_i64().unwrap_or(0);
    let agent = body.get("agent_id").and_then(|value| value.as_str()).unwrap_or("");
    let aad = release_aad(agent, path, &hash, expires);
    let mut plain = open_release(&secret_key, body["ephemeral_public"].as_str().unwrap_or(""), &aad, body["ciphertext"].as_str().unwrap_or(""))?;
    let secret = String::from_utf8(plain.clone()).map_err(|_| "secret is not utf-8".to_string())?;
    plain.zeroize();
    let result = run_command(&secret, command);
    Ok(result)
}

pub async fn call_tool(client: &mut Client, store: &dyn RefreshStore, name: &str, args: &Value) -> Value {
    if name == "secret_exec" {
        let path = args.get("secret").and_then(|value| value.as_str()).unwrap_or("");
        let command = args
            .get("command")
            .and_then(|value| value.as_array())
            .map(|items| items.iter().filter_map(|value| value.as_str().map(str::to_string)).collect::<Vec<_>>())
            .unwrap_or_default();
        return exec_remote(client, store, path, &command).await.unwrap_or_else(|err| json!({"ok": false, "error": {"message": err}}));
    }
    let api_path = match name {
        "drive_list" => format!("/v1/drive/list?path={}", query(args.get("path"))),
        "drive_read" => format!("/v1/drive/file?path={}", query(args.get("path"))),
        "drive_stat" => format!("/v1/drive/stat?path={}", query(args.get("path"))),
        "drive_versions" => format!("/v1/drive/versions?path={}", query(args.get("path"))),
        "drive_grep" => format!("/v1/drive/grep?path={}&pattern={}", query(args.get("path")), query(args.get("pattern"))),
        "drive_delete" => format!("/v1/drive/file?path={}", query(args.get("path"))),
        "secret_list" => "/v1/secrets".into(),
        "drive_write" | "drive_mkdir" | "drive_move" | "secret_put" => String::new(),
        _ => return json!({"ok": false, "error": {"message": "unknown tool"}}),
    };
    let (method, path, body) = match name {
        "drive_write" => ("PUT", "/v1/drive/file".to_string(), Some(json!({"path": args["path"], "content": args["content"]}))),
        "drive_mkdir" => ("POST", "/v1/drive/mkdir".to_string(), Some(json!({"path": args["path"]}))),
        "drive_move" => ("POST", "/v1/drive/move".to_string(), Some(args.clone())),
        "secret_put" => ("PUT", "/v1/secrets".to_string(), Some(json!({"path": args["secret"], "value": args["value"]}))),
        "drive_delete" => ("DELETE", api_path, None),
        _ => ("GET", api_path, None),
    };
    client.exchange(store, method, &path, body).await.unwrap_or_else(|err| json!({"ok": false, "error": {"message": err}}))
}

fn query(value: Option<&Value>) -> String {
    let raw = value.and_then(|value| value.as_str()).unwrap_or("");
    urlencoding(raw)
}

fn urlencoding(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn tool_names() -> [&'static str; 12] {
    ["drive_list", "drive_read", "drive_write", "drive_stat", "drive_mkdir", "drive_move", "drive_delete", "drive_grep", "drive_versions", "secret_put", "secret_list", "secret_exec"]
}
