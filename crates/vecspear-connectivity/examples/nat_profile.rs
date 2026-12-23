//! NAT behavior discovery against local STUN responders.
//!
//! Run with:
//!
//! ```text
//! cargo run -p vecspear-connectivity --example nat_profile
//! ```
//!
//! Loopback has no NAT, so the profile mostly demonstrates the API and the
//! honest state handling: a mapping that cannot be distinguished is reported
//! as inconclusive, and filtering without `CHANGE-REQUEST` support is reported
//! as unsupported. No real NAT traversal claim is made.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use vecspear_connectivity::nat::{LifetimeProbe, NatDiscoverer, NatDiscoveryConfig, NatProfile};
use vecspear_connectivity::observability::{
    AddressFamily, ConnectivityEvent, ConnectivityMetrics, NatDiscoveryClass,
};
use vecspear_connectivity::stun::{ATTR_MESSAGE_INTEGRITY, BINDING_SUCCESS, MAGIC_COOKIE};

fn xor_mapped_attr(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let cookie = MAGIC_COOKIE.to_be_bytes();
    let mut value = vec![0u8];
    match addr.ip() {
        IpAddr::V4(v4) => {
            value.push(0x01);
            value.extend_from_slice(&(addr.port() ^ ((MAGIC_COOKIE >> 16) as u16)).to_be_bytes());
            for (index, byte) in v4.octets().iter().enumerate() {
                value.push(byte ^ cookie[index]);
            }
        }
        IpAddr::V6(v6) => {
            value.push(0x02);
            value.extend_from_slice(&(addr.port() ^ ((MAGIC_COOKIE >> 16) as u16)).to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&cookie);
            mask[4..].copy_from_slice(txid);
            for (index, byte) in v6.octets().iter().enumerate() {
                value.push(byte ^ mask[index]);
            }
        }
    }
    let mut attr = Vec::new();
    attr.extend_from_slice(&0x0020u16.to_be_bytes());
    attr.extend_from_slice(&(value.len() as u16).to_be_bytes());
    attr.extend_from_slice(&value);
    attr
}

fn binding_response(mapped: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let mut attrs = xor_mapped_attr(mapped, txid);
    // Presence only. VecSpear has no STUN credentials and never treats this
    // as verified.
    attrs.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
    attrs.extend_from_slice(&20u16.to_be_bytes());
    attrs.extend_from_slice(&[0u8; 20]);
    let mut packet = Vec::new();
    packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    packet.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    packet.extend_from_slice(txid);
    packet.extend_from_slice(&attrs);
    packet
}

async fn spawn_stun(ip: Ipv4Addr, requests: Arc<AtomicU64>) -> Option<SocketAddr> {
    let socket = UdpSocket::bind((ip, 0)).await.ok()?;
    let addr = socket.local_addr().ok()?;
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            if len < 20 {
                continue;
            }
            requests.fetch_add(1, Ordering::Relaxed);
            let txid: [u8; 12] = buffer[8..20].try_into().expect("length checked");
            let _ = socket.send_to(&binding_response(from, &txid), from).await;
        }
    });
    Some(addr)
}

fn profile_class(profile: &NatProfile) -> NatDiscoveryClass {
    if profile.mapping.known().is_some() || profile.filtering.known().is_some() {
        NatDiscoveryClass::Known
    } else {
        NatDiscoveryClass::Inconclusive
    }
}

#[tokio::main]
async fn main() {
    let requests = Arc::new(AtomicU64::new(0));
    let mut servers = Vec::new();
    if let Some(addr) = spawn_stun(Ipv4Addr::LOCALHOST, Arc::clone(&requests)).await {
        servers.push(addr);
    }
    // A second server: a different loopback IP when available, otherwise a
    // second port on the same IP. Only the former can distinguish mapping
    // behavior, and the printed profile says which result was reached.
    let second_ip = if UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .is_ok()
    {
        Ipv4Addr::new(127, 0, 0, 2)
    } else {
        Ipv4Addr::LOCALHOST
    };
    if let Some(addr) = spawn_stun(second_ip, Arc::clone(&requests)).await {
        servers.push(addr);
    }
    if servers.is_empty() {
        eprintln!("could not bind a local STUN responder");
        return;
    }

    let mut config = NatDiscoveryConfig::new(servers.clone());
    config.request_timeout = Duration::from_millis(200);
    config.max_attempts_per_test = 2;
    config.min_request_interval = Duration::from_millis(10);
    config.filtering = true;
    config.lifetime = Some(LifetimeProbe {
        max_duration: Duration::from_millis(50),
        interval: Duration::from_millis(20),
    });
    let discoverer = NatDiscoverer::new(config).expect("valid configuration");
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let profile = discoverer
        .discover(&socket)
        .await
        .expect("local STUN responders answer");
    println!("configured STUN servers: {}", servers.len());
    println!("{profile}");
    println!(
        "mapping is a heuristic, not a connectivity guarantee: {}",
        profile.has_known_behavior()
    );

    let before = requests.load(Ordering::Relaxed);
    discoverer.discover(&socket).await.expect("cached");
    println!(
        "cache served the second run without requests: {}",
        requests.load(Ordering::Relaxed) == before
    );
    println!("cached profile present: {}", discoverer.cached().is_some());

    // Failure classification: a local address with no listener.
    let dead = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let mut failing = NatDiscoveryConfig::new(vec![dead_addr]);
    failing.request_timeout = Duration::from_millis(50);
    failing.max_attempts_per_test = 1;
    failing.min_request_interval = Duration::ZERO;
    failing.filtering = false;
    let failing_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    match NatDiscoverer::new(failing)
        .expect("valid")
        .discover(&failing_socket)
        .await
    {
        Ok(profile) => println!("unexpected profile from a dead server: {profile}"),
        Err(error) => println!("failure classification: {error}"),
    }

    // Local-only observability: the recorder does no I/O.
    let metrics = ConnectivityMetrics::with_defaults();
    metrics.record(ConnectivityEvent::StunQuery {
        duration_ms: 4,
        success: true,
        family: AddressFamily::Ipv4,
    });
    metrics.record(ConnectivityEvent::NatDiscovery {
        class: profile_class(&profile),
        mapping: profile.mapping.known().copied(),
        filtering: profile.filtering.known().copied(),
    });
    println!("{}", metrics.snapshot());
}
