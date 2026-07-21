use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use localsend_cli::config::{DEFAULT_MULTICAST_GROUP, RuntimeConfig};
use localsend_cli::model::{InboxStatus, PeerProtocol};
use localsend_cli::network::NetworkService;

fn unused_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(data_dir: &Path, port: u16, alias: &str) -> RuntimeConfig {
    RuntimeConfig {
        alias: alias.to_string(),
        port,
        discovery_ports: vec![port],
        multicast_group: DEFAULT_MULTICAST_GROUP.parse().unwrap(),
        data_dir: data_dir.to_path_buf(),
        allowed_roots: vec![data_dir.canonicalize().unwrap()],
        max_transfer_bytes: 16 * 1024 * 1024,
        receive_pin: None,
        allow_unencrypted: false,
        link_previews: true,
    }
}

async fn start_peer(data_dir: &Path, alias: &str) -> Arc<NetworkService> {
    let peer = Arc::new(
        NetworkService::new(config(data_dir, unused_port(), alias))
            .await
            .unwrap(),
    );
    peer.start().await.unwrap();
    peer
}

async fn wait_for_complete_file(peer: &NetworkService, name: &str) -> PathBuf {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let inbox = peer.list_inbox(false, 20).await;
            if let Some(path) = inbox
                .iter()
                .filter(|item| item.status == InboxStatus::Complete)
                .flat_map(|item| &item.files)
                .find(|file| file.name == name)
                .map(|file| PathBuf::from(&file.path))
            {
                break path;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("file transfer did not complete")
}

#[tokio::test]
async fn paired_https_peers_exchange_durable_messages_and_files() {
    let first_dir = tempfile::tempdir().unwrap();
    let second_dir = tempfile::tempdir().unwrap();
    let first = start_peer(first_dir.path(), "First Agent").await;
    let second = start_peer(second_dir.path(), "Second Agent").await;

    first
        .probe_device(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            second.port(),
            PeerProtocol::Https,
        )
        .await
        .unwrap();
    second
        .probe_device(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            first.port(),
            PeerProtocol::Https,
        )
        .await
        .unwrap();
    first.pair_device(second.fingerprint()).await.unwrap();

    let rejected = first
        .send_message(second.fingerprint(), "not paired by receiver", None)
        .await;
    assert!(rejected.is_err());

    second.pair_device(first.fingerprint()).await.unwrap();
    first
        .send_message(second.fingerprint(), "hello from an agent", None)
        .await
        .unwrap();
    let messages = second.list_inbox(true, 20).await;
    let message = messages
        .iter()
        .find(|item| item.message.as_deref() == Some("hello from an agent"))
        .unwrap();
    assert_eq!(message.sender_fingerprint, first.fingerprint());
    assert_eq!(message.status, InboxStatus::Complete);

    let source = first_dir.path().join("payload.txt");
    tokio::fs::write(&source, b"agent payload").await.unwrap();
    first
        .send_files(second.fingerprint(), vec![source], None)
        .await
        .unwrap();
    let received_path = wait_for_complete_file(&second, "payload.txt").await;
    assert_eq!(
        tokio::fs::read(received_path).await.unwrap(),
        b"agent payload"
    );

    let read = second.read_inbox(&message.id).await.unwrap().unwrap();
    assert!(read.read);
    assert!(
        second
            .list_inbox(true, 20)
            .await
            .iter()
            .all(|item| item.id != message.id)
    );

    first.shutdown().await;
    second.shutdown().await;
    drop(first);
    drop(second);

    let reopened = NetworkService::new(config(second_dir.path(), unused_port(), "Second Agent"))
        .await
        .unwrap();
    let durable = reopened.list_inbox(false, 20).await;
    assert!(
        durable
            .iter()
            .any(|item| item.message.as_deref() == Some("hello from an agent") && item.read)
    );
    assert!(
        durable
            .iter()
            .flat_map(|item| &item.files)
            .any(|file| file.name == "payload.txt")
    );
}
