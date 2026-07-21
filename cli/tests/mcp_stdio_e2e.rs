use std::net::{Ipv4Addr, TcpListener};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn unused_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn send(stdin: &mut tokio::process::ChildStdin, message: Value) {
    stdin
        .write_all(format!("{message}\n").as_bytes())
        .await
        .unwrap();
    stdin.flush().await.unwrap();
}

async fn response_with_id(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    id: u64,
) -> Value {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let line = lines.next_line().await.unwrap().expect("MCP stdout closed");
            let value: Value = serde_json::from_str(&line).unwrap();
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                break value;
            }
        }
    })
    .await
    .expect("timed out waiting for MCP response")
}

#[tokio::test]
async fn compiled_process_completes_handshake_and_serves_tools() {
    let data_dir = tempfile::tempdir().unwrap();
    let port = unused_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_localsend_cli"))
        .args([
            "--mcp",
            "--alias",
            "E2E Agent",
            "--port",
            &port.to_string(),
            "--discovery-ports",
            &port.to_string(),
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "--allowed-root",
            data_dir.path().to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "localsend-e2e", "version": "1.0"}
            }
        }),
    )
    .await;
    let initialize = response_with_id(&mut lines, 1).await;
    assert_eq!(initialize["result"]["serverInfo"]["name"], "localsend-mcp");

    send(
        &mut stdin,
        json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    )
    .await;
    send(
        &mut stdin,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    )
    .await;
    let tools = response_with_id(&mut lines, 2).await;
    let mut names = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "discover_devices",
            "get_identity",
            "list_inbox",
            "list_trusted_devices",
            "pair_device",
            "probe_device",
            "read_inbox",
            "send_files",
            "send_message",
            "unpair_device",
        ]
    );
    assert!(
        tools.to_string().contains("linkPreview"),
        "list_inbox output schema must expose rich link metadata"
    );

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "get_identity", "arguments": {}}
        }),
    )
    .await;
    let identity = response_with_id(&mut lines, 3).await;
    assert_eq!(identity["result"]["isError"], false);
    let identity_json = identity.to_string();
    assert!(identity_json.contains("E2E Agent"));
    assert!(identity_json.contains(&port.to_string()));

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("MCP process did not stop after stdin closed")
        .unwrap();
    assert!(status.success());
}
