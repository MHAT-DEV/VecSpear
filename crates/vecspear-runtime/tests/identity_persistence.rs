//! Identity persistence across node reconnections.
//!
//! A node is bound from an identity loaded out of a shared key store, then
//! dropped. A second node is bound from an identity loaded again from the same
//! store. Both must report the same device id: reconnection preserves device
//! identity.
//!
//! Loopback only. No NAT, restart of a real process, or OS key vault is
//! claimed; the in-memory store stands in for durable backing.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use vecspear_connectivity::CandidatePolicy;
use vecspear_identity::{load_or_create_identity, DeviceKey, FileKeyStore, MemoryKeyStore};
use vecspear_runtime::{Node, NodeConfig};

fn config(identity: DeviceKey) -> NodeConfig {
    let mut config = NodeConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), identity);
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config
}

#[tokio::test]
async fn reconnection_preserves_device_identity() {
    let store = Arc::new(MemoryKeyStore::new());

    let first_key = load_or_create_identity(store.as_ref()).expect("first identity");
    let first = Node::bind(config(first_key)).await.expect("first node");
    let recorded = first.device_id();
    drop(first);

    let second_key = load_or_create_identity(store.as_ref()).expect("reloaded identity");
    let second = Node::bind(config(second_key)).await.expect("second node");
    assert_eq!(second.device_id(), recorded);
}

/// The file-backed store, not just the in-memory one, survives a simulated
/// process restart: both the store and the node are dropped and recreated.
///
/// Loopback only. A real process restart, crash consistency and an OS key vault
/// are still not claimed.
#[tokio::test]
async fn file_key_store_survives_simulated_restart() {
    let unique = format!(
        "vecspear-runtime-identity-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("device.key");

    let recorded = {
        let store = FileKeyStore::new(&path);
        let key = load_or_create_identity(&store).expect("first identity");
        let node = Node::bind(config(key)).await.expect("first node");
        node.device_id()
    }; // Node and store dropped: simulates process exit.

    let store = FileKeyStore::new(&path);
    let key = load_or_create_identity(&store).expect("reloaded identity");
    let node = Node::bind(config(key)).await.expect("second node");
    assert_eq!(node.device_id(), recorded);

    drop(node);
    std::fs::remove_dir_all(&dir).ok();
}
