//! NAT behavior discovery against local STUN test doubles.
//!
//! The doubles speak the binding subset VecSpear understands, including
//! `OTHER-ADDRESS` and `CHANGE-REQUEST`. They are test code, not a STUN
//! implementation, and they run on loopback where no NAT exists.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;
use vecspear_connectivity::nat::{
    BindingLifetime, InconclusiveReason, LifetimeProbe, NatDiscoverer, NatDiscoveryConfig,
    NatDiscoveryError, NatFiltering, NatMapping, NatProbeFailure, Observation, ServerCapability,
};
use vecspear_connectivity::stun::{
    ATTR_CHANGE_REQUEST, ATTR_MESSAGE_INTEGRITY, ATTR_OTHER_ADDRESS, ATTR_RESPONSE_ORIGIN,
    BINDING_REQUEST, BINDING_SUCCESS, CHANGE_IP_FLAG, CHANGE_PORT_FLAG, MAGIC_COOKIE,
};

#[derive(Debug, Clone, Copy)]
enum ChangeSupport {
    /// Reply from the original address, whatever was requested.
    Ignore,
    /// Reply from the requested alternate address.
    Honor,
    /// Honor a port change only; drop requests that ask for an IP change.
    HonorPortOnly,
    /// Drop every request that carries `CHANGE-REQUEST`.
    DropAll,
}

#[derive(Clone)]
struct Sockets {
    primary: Arc<UdpSocket>,
    alternate_port: Arc<UdpSocket>,
    alternate_ip: Arc<UdpSocket>,
    other: Arc<UdpSocket>,
}

impl Sockets {
    fn for_change(&self, flags: u32) -> Option<&Arc<UdpSocket>> {
        match (flags & CHANGE_IP_FLAG != 0, flags & CHANGE_PORT_FLAG != 0) {
            (true, true) => Some(&self.other),
            (true, false) => Some(&self.alternate_ip),
            (false, true) => Some(&self.alternate_port),
            (false, false) => Some(&self.primary),
        }
    }
}

struct Mock {
    primary: SocketAddr,
    requests: Arc<AtomicU64>,
}

async fn spawn_mock(change: ChangeSupport) -> Option<Mock> {
    let primary = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?);
    let alternate_port = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?);
    let primary_addr = primary.local_addr().ok()?;
    let alternate_port_addr = alternate_port.local_addr().ok()?;
    let alternate_ip = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), primary_addr.port()))
            .await
            .ok()?,
    );
    let other = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), alternate_port_addr.port()))
            .await
            .ok()?,
    );
    let other_addr = other.local_addr().ok()?;
    let sockets = Sockets {
        primary: Arc::clone(&primary),
        alternate_port: Arc::clone(&alternate_port),
        alternate_ip,
        other,
    };
    let requests = Arc::new(AtomicU64::new(0));
    for socket in [
        sockets.primary.clone(),
        sockets.alternate_port.clone(),
        sockets.alternate_ip.clone(),
        sockets.other.clone(),
    ] {
        spawn_responder(
            socket,
            sockets.clone(),
            other_addr,
            change,
            Arc::clone(&requests),
        );
    }
    Some(Mock {
        primary: primary_addr,
        requests,
    })
}

fn spawn_responder(
    socket: Arc<UdpSocket>,
    sockets: Sockets,
    other: SocketAddr,
    change: ChangeSupport,
    requests: Arc<AtomicU64>,
) {
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            requests.fetch_add(1, Ordering::Relaxed);
            let Some((txid, flags)) = parse_request(&buffer[..len]) else {
                continue;
            };
            let local = socket.local_addr().expect("bound socket");
            let respond_from = if flags == 0 {
                local
            } else {
                match change {
                    ChangeSupport::Ignore => local,
                    ChangeSupport::DropAll => continue,
                    ChangeSupport::Honor => match sockets.for_change(flags) {
                        Some(target) => target.local_addr().expect("bound socket"),
                        None => continue,
                    },
                    ChangeSupport::HonorPortOnly => {
                        if flags & CHANGE_IP_FLAG != 0 {
                            continue;
                        }
                        match sockets.for_change(flags) {
                            Some(target) => target.local_addr().expect("bound socket"),
                            None => continue,
                        }
                    }
                }
            };
            let sender = if respond_from == sockets.primary.local_addr().unwrap() {
                sockets.primary.clone()
            } else if respond_from == sockets.alternate_port.local_addr().unwrap() {
                sockets.alternate_port.clone()
            } else if respond_from == sockets.alternate_ip.local_addr().unwrap() {
                sockets.alternate_ip.clone()
            } else {
                sockets.other.clone()
            };
            let response = build_response(from, other, respond_from, &txid);
            let _ = sender.send_to(&response, from).await;
        }
    });
}

fn parse_request(packet: &[u8]) -> Option<([u8; 12], u32)> {
    if packet.len() < 20 {
        return None;
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != BINDING_REQUEST {
        return None;
    }
    if u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) != MAGIC_COOKIE {
        return None;
    }
    let txid: [u8; 12] = packet[8..20].try_into().ok()?;
    let declared = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = 20usize.checked_add(declared)?;
    if packet.len() < end {
        return None;
    }
    let mut flags = 0;
    let mut offset = 20;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        let value_start = offset + 4;
        let value_end = value_start.checked_add(attr_len)?;
        if value_end > end {
            return None;
        }
        if attr_type == ATTR_CHANGE_REQUEST && attr_len == 4 {
            flags = u32::from_be_bytes([
                packet[value_start],
                packet[value_start + 1],
                packet[value_start + 2],
                packet[value_start + 3],
            ]);
        }
        offset = value_start + ((attr_len + 3) & !3);
    }
    Some((txid, flags))
}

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

fn plain_address_attr(attr_type: u16, addr: SocketAddr) -> Vec<u8> {
    let mut value = vec![0u8];
    match addr.ip() {
        IpAddr::V4(v4) => {
            value.push(0x01);
            value.extend_from_slice(&addr.port().to_be_bytes());
            value.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            value.push(0x02);
            value.extend_from_slice(&addr.port().to_be_bytes());
            value.extend_from_slice(&v6.octets());
        }
    }
    let mut attr = Vec::new();
    attr.extend_from_slice(&attr_type.to_be_bytes());
    attr.extend_from_slice(&(value.len() as u16).to_be_bytes());
    attr.extend_from_slice(&value);
    attr
}

fn build_response(
    mapped: SocketAddr,
    other: SocketAddr,
    origin: SocketAddr,
    txid: &[u8; 12],
) -> Vec<u8> {
    let mut attrs = xor_mapped_attr(mapped, txid);
    attrs.extend_from_slice(&plain_address_attr(ATTR_OTHER_ADDRESS, other));
    attrs.extend_from_slice(&plain_address_attr(ATTR_RESPONSE_ORIGIN, origin));
    // Presence only: the value is not a real HMAC and VecSpear never verifies
    // it without credentials.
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

fn config(servers: Vec<SocketAddr>) -> NatDiscoveryConfig {
    NatDiscoveryConfig {
        servers,
        request_timeout: Duration::from_millis(100),
        max_attempts_per_test: 1,
        min_request_interval: Duration::ZERO,
        cache_ttl: Duration::from_secs(10),
        filtering: true,
        lifetime: None,
    }
}

async fn client() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

#[tokio::test]
async fn endpoint_independent_mapping_and_filtering() {
    let Some(mock) = spawn_mock(ChangeSupport::Honor).await else {
        eprintln!("alternate loopback address unavailable; skipping");
        return;
    };
    let discoverer = NatDiscoverer::new(config(vec![mock.primary])).unwrap();
    let socket = client().await;
    let profile = discoverer.discover(&socket).await.unwrap();

    assert_eq!(
        profile.mapping,
        Observation::Known(NatMapping::EndpointIndependent)
    );
    assert_eq!(
        profile.filtering,
        Observation::Known(NatFiltering::EndpointIndependent)
    );
    assert!(profile.change_request_supported);
    assert!(profile.other_address_available);
    assert_eq!(profile.servers_configured, 1);
    assert_eq!(profile.servers_answered, 2);
    assert_eq!(
        profile.message_integrity,
        vecspear_connectivity::nat::MessageIntegrity::PresentUnverified
    );
    assert!(mock.requests.load(Ordering::Relaxed) > 0);
    // The second call is served from the cache.
    let before = mock.requests.load(Ordering::Relaxed);
    discoverer.discover(&socket).await.unwrap();
    assert_eq!(mock.requests.load(Ordering::Relaxed), before);
    assert_eq!(discoverer.cache_len(), 1);
}

#[tokio::test]
async fn server_that_ignores_change_request_is_unsupported() {
    let Some(mock) = spawn_mock(ChangeSupport::Ignore).await else {
        return;
    };
    let discoverer = NatDiscoverer::new(config(vec![mock.primary])).unwrap();
    let profile = discoverer.discover(&client().await).await.unwrap();
    assert_eq!(
        profile.filtering,
        Observation::Unsupported(ServerCapability::ChangeRequest)
    );
    assert!(!profile.change_request_supported);
    assert!(profile.other_address_available);
}

#[tokio::test]
async fn port_only_change_proves_address_dependent_filtering() {
    let Some(mock) = spawn_mock(ChangeSupport::HonorPortOnly).await else {
        return;
    };
    let discoverer = NatDiscoverer::new(config(vec![mock.primary])).unwrap();
    let profile = discoverer.discover(&client().await).await.unwrap();
    assert_eq!(
        profile.filtering,
        Observation::Known(NatFiltering::AddressDependent)
    );
    assert!(profile.change_request_supported);
}

#[tokio::test]
async fn silent_change_requests_are_inconclusive_not_filtering_claims() {
    let Some(mock) = spawn_mock(ChangeSupport::DropAll).await else {
        return;
    };
    let discoverer = NatDiscoverer::new(config(vec![mock.primary])).unwrap();
    let profile = discoverer.discover(&client().await).await.unwrap();
    assert_eq!(
        profile.filtering,
        Observation::Inconclusive(InconclusiveReason::ChangeRequestUnverified)
    );
    assert!(!profile.change_request_supported);
}

#[tokio::test]
async fn retries_are_bounded_and_timeout_is_reported() {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let requests = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&requests);
    tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        while silent.recv_from(&mut buffer).await.is_ok() {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
    let mut settings = config(vec![silent_addr]);
    settings.max_attempts_per_test = 2;
    let discoverer = NatDiscoverer::new(settings).unwrap();
    let error = discoverer.discover(&client().await).await.unwrap_err();
    match error {
        NatDiscoveryError::NoServerAnswered {
            attempts,
            last_failure,
        } => {
            assert_eq!(attempts, 1);
            assert_eq!(last_failure, NatProbeFailure::Timeout);
        }
        other => panic!("unexpected error: {other}"),
    }
    // One logical test, two attempts, no more.
    assert_eq!(requests.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn malformed_response_is_classified() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server_addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        while let Ok((_, from)) = server.recv_from(&mut buffer).await {
            let _ = server.send_to(&[0u8; 20], from).await;
        }
    });
    let discoverer = NatDiscoverer::new(config(vec![server_addr])).unwrap();
    let error = discoverer.discover(&client().await).await.unwrap_err();
    match error {
        NatDiscoveryError::NoServerAnswered { last_failure, .. } => {
            assert_eq!(last_failure, NatProbeFailure::MalformedResponse);
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[tokio::test]
async fn response_from_wrong_source_is_rejected() {
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let sender_addr = sender.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        loop {
            let Ok((len, from)) = target.recv_from(&mut buffer).await else {
                return;
            };
            if len < 20 {
                continue;
            }
            let txid: [u8; 12] = buffer[8..20].try_into().unwrap();
            let response = build_response(from, sender_addr, sender_addr, &txid);
            let _ = sender.send_to(&response, from).await;
        }
    });
    let discoverer = NatDiscoverer::new(config(vec![target_addr])).unwrap();
    let error = discoverer.discover(&client().await).await.unwrap_err();
    match error {
        NatDiscoveryError::NoServerAnswered { last_failure, .. } => {
            assert_eq!(last_failure, NatProbeFailure::WrongSource);
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[tokio::test]
async fn cancelled_discovery_leaves_socket_usable() {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut slow = config(vec![silent.local_addr().unwrap()]);
    slow.request_timeout = Duration::from_secs(1);
    let slow = NatDiscoverer::new(slow).unwrap();
    let socket = client().await;
    assert!(timeout(Duration::from_millis(20), slow.discover(&socket))
        .await
        .is_err());

    let Some(mock) = spawn_mock(ChangeSupport::Ignore).await else {
        return;
    };
    let fast = NatDiscoverer::new(config(vec![mock.primary])).unwrap();
    let profile = fast.discover(&socket).await.unwrap();
    assert!(profile.has_known_behavior());
}

#[tokio::test]
async fn rate_limit_spaces_requests() {
    let Some(mock) = spawn_mock(ChangeSupport::Ignore).await else {
        return;
    };
    let mut settings = config(vec![mock.primary]);
    settings.min_request_interval = Duration::from_millis(40);
    let discoverer = NatDiscoverer::new(settings).unwrap();
    let started = std::time::Instant::now();
    discoverer.discover(&client().await).await.unwrap();
    // At least the primary and the advertised alternate were queried.
    assert!(started.elapsed() >= Duration::from_millis(40));
}

#[tokio::test]
async fn lifetime_probe_is_bounded_and_reports_stability() {
    let Some(mock) = spawn_mock(ChangeSupport::Ignore).await else {
        return;
    };
    let mut settings = config(vec![mock.primary]);
    settings.filtering = false;
    settings.lifetime = Some(LifetimeProbe {
        max_duration: Duration::from_millis(40),
        interval: Duration::from_millis(10),
    });
    let discoverer = NatDiscoverer::new(settings).unwrap();
    let profile = discoverer.discover(&client().await).await.unwrap();
    match profile.lifetime {
        Observation::Known(BindingLifetime {
            probes,
            changed_after,
            ..
        }) => {
            assert!(probes >= 2, "{probes}");
            assert_eq!(changed_after, None);
        }
        other => panic!("unexpected lifetime: {other:?}"),
    }
}

#[tokio::test]
async fn ipv6_single_server_is_honest_about_missing_capabilities() {
    let server = match UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await {
        Ok(socket) => socket,
        Err(_) => {
            eprintln!("IPv6 loopback unavailable; skipping");
            return;
        }
    };
    let server_addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 256];
        while let Ok((len, from)) = server.recv_from(&mut buffer).await {
            if len < 20 {
                continue;
            }
            let txid: [u8; 12] = buffer[8..20].try_into().unwrap();
            // A server without an alternate address.
            let attrs = xor_mapped_attr(from, &txid);
            let mut response = Vec::new();
            response.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
            response.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            response.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
            response.extend_from_slice(&txid);
            response.extend_from_slice(&attrs);
            let _ = server.send_to(&response, from).await;
        }
    });
    let discoverer = NatDiscoverer::new(config(vec![server_addr])).unwrap();
    let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
    let profile = discoverer.discover(&client).await.unwrap();
    assert_eq!(
        profile.mapping,
        Observation::Inconclusive(InconclusiveReason::InsufficientObservations)
    );
    assert_eq!(
        profile.filtering,
        Observation::Unsupported(ServerCapability::OtherAddress)
    );
    assert_eq!(profile.servers_answered, 1);
}

#[tokio::test]
async fn mixed_address_family_config_is_bounded() {
    // An IPv4 client socket cannot query an IPv6 server. The honest result is
    // a family failure, not a silent skip or a made-up observation.
    let mut settings = config(vec!["[::1]:3478".parse().unwrap()]);
    settings.request_timeout = Duration::from_millis(20);
    let discoverer = NatDiscoverer::new(settings).unwrap();
    let error = discoverer.discover(&client().await).await.unwrap_err();
    match error {
        NatDiscoveryError::NoServerAnswered { last_failure, .. } => {
            assert_eq!(last_failure, NatProbeFailure::AddressFamilyMismatch);
        }
        other => panic!("unexpected error: {other}"),
    }
}
