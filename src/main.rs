use std::io::{Read, Write};
use std::time::Duration;

use awesome_plugin::{call_tool, install_cursor, login, tool_names, Client, Keychain};
use serde_json::{json, Value};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let api = std::env::var("AWESOME_API").unwrap_or_else(|_| "https://tools.awe-some.ai".into());
    match args.next().as_deref() {
        Some("login") => {
            let store = Keychain::awesome();
            match login(&api, "Cursor", &store, open_browser, Duration::from_secs(1)).await {
                Ok(()) => println!("Connected. Refresh Cursor's MCP server."),
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(1);
                }
            }
        }
        Some("install") => {
            let binary = std::env::current_exe().expect("current exe");
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            let path = std::path::PathBuf::from(home).join(".cursor").join("mcp.json");
            if let Err(err) = install_cursor(&path, &binary, "https://tools.awe-some.ai") {
                eprintln!("{err}");
                std::process::exit(1);
            }
            println!("Cursor will launch {}", binary.display());
        }
        Some(other) => {
            eprintln!("unknown command {other}");
            std::process::exit(2);
        }
        None => serve(&api).await,
    }
}

fn open_browser(url: &str) {
    println!("{url}");
    let _ = std::process::Command::new("open").arg(url).spawn();
}

async fn serve(api: &str) {
    let store = Keychain::awesome();
    let mut client = Client::connect(api, &store).await.ok();
    loop {
        let Some(message) = read_message() else { break };
        let method = message.get("method").and_then(|value| value.as_str()).unwrap_or("");
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        if method.starts_with("notifications/") {
            continue;
        }
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "awesome-plugin", "version": "0.1.0"}
            }),
            "tools/list" => json!({"tools": tool_names().into_iter().map(|name| json!({"name": name, "description": name, "inputSchema": {"type": "object"}})).collect::<Vec<_>>()}),
            "tools/call" => match client.as_mut() {
                None => json!({"ok": false, "error": {"message": "run awesome-plugin login"}}),
                Some(client) => {
                    let params = message.get("params").cloned().unwrap_or(json!({}));
                    let name = params.get("name").and_then(|value| value.as_str()).unwrap_or("");
                    let args = params.get("arguments").cloned().unwrap_or(json!({}));
                    call_tool(client, &store, name, &args).await
                }
            },
            _ => json!({"error": "unknown method"}),
        };
        if method == "tools/call" {
            let is_error = result.get("ok").and_then(|flag| flag.as_bool()) == Some(false) || result.get("error").is_some();
            write_message(&json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": result.to_string()}], "isError": is_error}}));
        } else if result.get("error").is_some() {
            write_message(&json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": result}}));
        } else {
            write_message(&json!({"jsonrpc": "2.0", "id": id, "result": result}));
        }
    }
}

fn read_message() -> Option<Value> {
    let mut stdin = std::io::stdin();
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if stdin.read(&mut byte).ok()? == 0 {
            return None;
        }
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
        if header.len() > 1024 {
            return None;
        }
    }
    let text = String::from_utf8_lossy(&header);
    let length = text.lines().find_map(|line| line.strip_prefix("Content-Length: "))?.trim().parse::<usize>().ok()?;
    let mut body = vec![0u8; length];
    stdin.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn write_message(value: &Value) {
    let body = value.to_string();
    let mut out = std::io::stdout();
    let _ = write!(out, "Content-Length: {}\r\n\r\n{body}", body.len());
    let _ = out.flush();
}
