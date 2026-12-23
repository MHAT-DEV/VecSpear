//! Minimal STUN (RFC 5389) binding client used to learn the observed UDP
//! mapping. Only the binding request/response subset needed by VecSpear is
//! implemented; authentication, integrity verification and TURN extensions
//! are out of scope. `MESSAGE-INTEGRITY` presence is reported, but a response
//! carrying it is never treated as verified. Parsing is strict and bounded.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Magic cookie that prefixes every STUN message.
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
/// Binding request message type.
pub const BINDING_REQUEST: u16 = 0x0001;
/// Binding success response message type.
pub const BINDING_SUCCESS: u16 = 0x0101;

const HEADER_LEN: usize = 20;
const TXID_LEN: usize = 12;
const ATTR_HEADER_LEN: usize = 4;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// `CHANGE-REQUEST` attribute (RFC 5780).
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
/// `MESSAGE-INTEGRITY` attribute (RFC 5389).
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
/// `LIFETIME` attribute (RFC 5780).
pub const ATTR_LIFETIME: u16 = 0x000D;
/// `RESPONSE-ORIGIN` attribute (RFC 5780).
pub const ATTR_RESPONSE_ORIGIN: u16 = 0x802B;
/// `OTHER-ADDRESS` attribute (RFC 5780).
pub const ATTR_OTHER_ADDRESS: u16 = 0x802C;
/// `CHANGE-REQUEST` flag: ask the server to answer from another IP.
pub const CHANGE_IP_FLAG: u32 = 0x04;
/// `CHANGE-REQUEST` flag: ask the server to answer from another port.
pub const CHANGE_PORT_FLAG: u32 = 0x02;

/// Build a binding request with a fresh transaction id.
pub fn build_binding_request() -> ([u8; HEADER_LEN], [u8; TXID_LEN]) {
    let mut txid = [0u8; TXID_LEN];
    rand::rng().fill_bytes(&mut txid);
    let mut packet = [0u8; HEADER_LEN];
    packet[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    packet[2..4].copy_from_slice(&0u16.to_be_bytes());
    packet[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    packet[8..20].copy_from_slice(&txid);
    (packet, txid)
}

/// Address and port the server should answer from for a `CHANGE-REQUEST`.
///
/// This is a request, not a guarantee: a server may ignore it, reject it, or
/// answer from the original address. Callers must judge the actual response
/// source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChangeRequest {
    /// Ask the server to answer from a different IP address.
    pub change_ip: bool,
    /// Ask the server to answer from a different port.
    pub change_port: bool,
}

impl ChangeRequest {
    /// No change requested.
    pub const NONE: Self = Self {
        change_ip: false,
        change_port: false,
    };
    /// Ask for a different IP only.
    pub const IP: Self = Self {
        change_ip: true,
        change_port: false,
    };
    /// Ask for a different port only.
    pub const PORT: Self = Self {
        change_ip: false,
        change_port: true,
    };
    /// Ask for a different IP and port.
    pub const BOTH: Self = Self {
        change_ip: true,
        change_port: true,
    };

    /// Whether neither flag is set.
    pub fn is_none(self) -> bool {
        !self.change_ip && !self.change_port
    }

    fn value(self) -> u32 {
        let mut value = 0;
        if self.change_ip {
            value |= CHANGE_IP_FLAG;
        }
        if self.change_port {
            value |= CHANGE_PORT_FLAG;
        }
        value
    }
}

/// Build a binding request carrying an optional `CHANGE-REQUEST` attribute.
///
/// The packet is at most 28 bytes. No credentials, `MESSAGE-INTEGRITY` or
/// `FINGERPRINT` attribute is added: VecSpear does not implement STUN
/// authentication.
pub fn build_binding_request_with_change(change: ChangeRequest) -> (Vec<u8>, [u8; TXID_LEN]) {
    if change.is_none() {
        let (packet, txid) = build_binding_request();
        return (packet.to_vec(), txid);
    }
    let mut txid = [0u8; TXID_LEN];
    rand::rng().fill_bytes(&mut txid);
    let mut packet = Vec::with_capacity(HEADER_LEN + 8);
    packet.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    packet.extend_from_slice(&8u16.to_be_bytes());
    packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    packet.extend_from_slice(&txid);
    packet.extend_from_slice(&ATTR_CHANGE_REQUEST.to_be_bytes());
    packet.extend_from_slice(&4u16.to_be_bytes());
    packet.extend_from_slice(&change.value().to_be_bytes());
    (packet, txid)
}

/// Parsed binding success response.
///
/// `other_address`, `response_origin` and `lifetime` are optional RFC 5780
/// additions. `has_message_integrity` only says the attribute was present; it
/// is not a verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingResponse {
    /// Address the server observed for the sender.
    pub mapped: SocketAddr,
    /// Alternate address of the same server, when advertised.
    pub other_address: Option<SocketAddr>,
    /// Address the response was sent from, when advertised.
    pub response_origin: Option<SocketAddr>,
    /// Advertised mapping lifetime, when present.
    pub lifetime: Option<Duration>,
    /// Whether a `MESSAGE-INTEGRITY` attribute was present (not verified).
    pub has_message_integrity: bool,
}

/// Parse a binding success response and return the mapped address.
pub fn parse_binding_response(
    packet: &[u8],
    expected_txid: &[u8; TXID_LEN],
) -> Result<SocketAddr, StunError> {
    parse_binding_response_full(packet, expected_txid).map(|response| response.mapped)
}

/// Parse a binding success response, including optional RFC 5780 attributes.
///
/// Validation is unchanged from [`parse_binding_response`]: message type,
/// magic cookie, transaction id, declared message length and every attribute
/// length are checked before use. Address attributes must be well-formed
/// IPv4/IPv6 values. Unknown attributes are ignored.
pub fn parse_binding_response_full(
    packet: &[u8],
    expected_txid: &[u8; TXID_LEN],
) -> Result<BindingResponse, StunError> {
    if packet.len() < HEADER_LEN {
        return Err(StunError::Truncated {
            got: packet.len(),
            need: HEADER_LEN,
        });
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != BINDING_SUCCESS {
        return Err(StunError::NotBindingSuccess(msg_type));
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != MAGIC_COOKIE {
        return Err(StunError::BadMagicCookie(cookie));
    }
    let txid: [u8; TXID_LEN] = packet[8..20].try_into().expect("length checked");
    if &txid != expected_txid {
        return Err(StunError::BadTransactionId);
    }
    let end = HEADER_LEN
        .checked_add(msg_len)
        .ok_or(StunError::BadMessageLength(msg_len))?;
    if packet.len() < end {
        return Err(StunError::Truncated {
            got: packet.len(),
            need: end,
        });
    }

    let mut offset = HEADER_LEN;
    let mut mapped = None;
    let mut xor_mapped = None;
    let mut other_address = None;
    let mut response_origin = None;
    let mut lifetime = None;
    let mut has_message_integrity = false;
    while offset + ATTR_HEADER_LEN <= end {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        let value_start = offset + ATTR_HEADER_LEN;
        let value_end = value_start
            .checked_add(attr_len)
            .ok_or(StunError::BadAttributeLength(attr_len))?;
        if value_end > end {
            return Err(StunError::BadAttributeLength(attr_len));
        }
        let value = &packet[value_start..value_end];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                xor_mapped = Some(parse_xor_mapped(value, cookie, &txid)?);
            }
            ATTR_MAPPED_ADDRESS => {
                mapped = Some(parse_mapped(value)?);
            }
            ATTR_OTHER_ADDRESS => {
                other_address = Some(parse_mapped(value)?);
            }
            ATTR_RESPONSE_ORIGIN => {
                response_origin = Some(parse_mapped(value)?);
            }
            ATTR_LIFETIME => {
                if value.len() != 4 {
                    return Err(StunError::BadAttributeLength(value.len()));
                }
                lifetime = Some(Duration::from_secs(u32::from_be_bytes([
                    value[0], value[1], value[2], value[3],
                ]) as u64));
            }
            ATTR_MESSAGE_INTEGRITY => has_message_integrity = true,
            _ => {}
        }
        // Attributes are padded to a four-byte boundary.
        let padded = (attr_len + 3) & !3;
        let padded_end = value_start
            .checked_add(padded)
            .ok_or(StunError::BadAttributeLength(attr_len))?;
        if padded_end > end {
            return Err(StunError::BadAttributeLength(attr_len));
        }
        offset = padded_end;
    }

    let mapped = xor_mapped.or(mapped).ok_or(StunError::NoMappedAddress)?;
    Ok(BindingResponse {
        mapped,
        other_address,
        response_origin,
        lifetime,
        has_message_integrity,
    })
}

fn parse_xor_mapped(
    value: &[u8],
    cookie: u32,
    txid: &[u8; TXID_LEN],
) -> Result<SocketAddr, StunError> {
    if value.len() < 4 {
        return Err(StunError::BadAttributeLength(value.len()));
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]) ^ ((cookie >> 16) as u16);
    let cookie_bytes = cookie.to_be_bytes();
    match family {
        0x01 => {
            if value.len() != 8 {
                return Err(StunError::BadAttributeLength(value.len()));
            }
            let ip = Ipv4Addr::new(
                value[4] ^ cookie_bytes[0],
                value[5] ^ cookie_bytes[1],
                value[6] ^ cookie_bytes[2],
                value[7] ^ cookie_bytes[3],
            );
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 => {
            if value.len() != 20 {
                return Err(StunError::BadAttributeLength(value.len()));
            }
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&cookie_bytes);
            mask[4..].copy_from_slice(txid);
            let mut octets = [0u8; 16];
            for (i, byte) in octets.iter_mut().enumerate() {
                *byte = value[4 + i] ^ mask[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(StunError::UnsupportedFamily(other)),
    }
}

fn parse_mapped(value: &[u8]) -> Result<SocketAddr, StunError> {
    if value.len() < 4 {
        return Err(StunError::BadAttributeLength(value.len()));
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]);
    match family {
        0x01 => {
            if value.len() != 8 {
                return Err(StunError::BadAttributeLength(value.len()));
            }
            let ip = Ipv4Addr::new(value[4], value[5], value[6], value[7]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 => {
            if value.len() != 20 {
                return Err(StunError::BadAttributeLength(value.len()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(StunError::UnsupportedFamily(other)),
    }
}

/// Query `server` from `socket` and return the observed mapped address.
///
/// The socket is not connected; the response must come from the STUN server
/// address. Unrelated datagrams are ignored until the timeout expires. A
/// malformed datagram from the server does not abort discovery either: the
/// last parse error is returned only if nothing valid arrives before the
/// deadline.
pub async fn discover_mapped_address(
    socket: &UdpSocket,
    server: SocketAddr,
    wait: Duration,
) -> Result<SocketAddr, StunError> {
    let (request, txid) = build_binding_request();
    socket.send_to(&request, server).await?;
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = [0u8; 1500];
    let mut last_parse_error = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(last_parse_error.unwrap_or(StunError::Timeout));
        }
        let received = match timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok(received)) => received,
            // A datagram larger than the buffer is discarded by the OS; the
            // socket stays usable.
            Ok(Err(err)) if crate::is_oversized_datagram_error(&err) => continue,
            Ok(Err(err)) => return Err(StunError::Io(err)),
            Err(_) => return Err(last_parse_error.unwrap_or(StunError::Timeout)),
        };
        let (len, from) = received;
        if from != server {
            continue;
        }
        match parse_binding_response(&buf[..len], &txid) {
            Ok(addr) => return Ok(addr),
            // Unauthenticated STUN has no integrity check, so garbage from the
            // server address must not end the attempt. Keep the error for
            // diagnostics in case no valid response ever arrives.
            Err(err) => last_parse_error = Some(err),
        }
    }
}

/// NAT mapping behavior inferred from STUN observations.
///
/// This is a description of how a NAT allocates external mappings, not a
/// prediction of whether two peers can connect. Filtering behavior, firewall
/// policy and the peer's NAT all still decide reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingBehavior {
    /// One external mapping is reused for every destination.
    EndpointIndependent,
    /// The mapping is reused for the same destination IP.
    AddressDependent,
    /// The mapping changes with the destination IP and port.
    AddressAndPortDependent,
    /// Two observations differ, but address-dependent and
    /// address-and-port-dependent cannot be distinguished from them.
    NotEndpointIndependent,
    /// Fewer than two usable observations, or no second server IP.
    Inconclusive,
}

impl MappingBehavior {
    /// Stable lowercase label for logs and JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "endpoint-independent",
            Self::AddressDependent => "address-dependent",
            Self::AddressAndPortDependent => "address-and-port-dependent",
            Self::NotEndpointIndependent => "not-endpoint-independent",
            Self::Inconclusive => "inconclusive",
        }
    }

    /// Whether the mapping is reusable for any destination.
    pub fn is_endpoint_independent(self) -> bool {
        matches!(self, Self::EndpointIndependent)
    }
}

/// Classify NAT mapping behavior from `(STUN server, observed address)` pairs.
///
/// Follows the spirit of RFC 5780 section 4.3 with the minimum number of
/// observations:
///
/// - a same-IP/different-port pair that changes the mapped address proves
///   address-and-port-dependent mapping, and one that keeps it is consistent
///   with address-dependent or endpoint-independent mapping;
/// - with no contradicting same-IP pair, a second server IP that observes the
///   same mapped address implies endpoint-independent mapping; a different
///   address implies address-dependent mapping when a same-IP pair was
///   consistent, otherwise only `not-endpoint-independent`;
/// - otherwise the result is [`MappingBehavior::Inconclusive`].
///
/// Duplicate servers are ignored (first observation wins). A NAT pool with
/// several external IPs can look address-and-port-dependent; the result is a
/// heuristic, not proof.
pub fn classify_mapping(observations: &[(SocketAddr, SocketAddr)]) -> MappingBehavior {
    let mut unique: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    for &(server, mapped) in observations {
        if !unique.iter().any(|(seen, _)| *seen == server) {
            unique.push((server, mapped));
        }
    }
    if unique.len() < 2 {
        return MappingBehavior::Inconclusive;
    }

    // RFC 5780 test II: same server IP, different port. A changed mapping
    // indicates address-and-port dependence.
    let mut same_ip_equal = None;
    for (i, (server_a, mapped_a)) in unique.iter().enumerate() {
        for (server_b, mapped_b) in unique.iter().skip(i + 1) {
            if server_a.ip() != server_b.ip() || server_a.port() == server_b.port() {
                continue;
            }
            let equal = mapped_a == mapped_b;
            match same_ip_equal {
                Some(previous) if previous != equal => {
                    // A NAT pool or a changing mapping makes the simple
                    // classification unreliable.
                    return MappingBehavior::NotEndpointIndependent;
                }
                _ => same_ip_equal = Some(equal),
            }
        }
    }
    // RFC 5780 test I: a second server IP.
    let (_, base_mapped) = unique[0];
    let other = unique
        .iter()
        .find(|(server, _)| server.ip() != unique[0].0.ip());
    match (same_ip_equal, other) {
        // Test I says endpoint-independent while test II says the mapping
        // changed. The observations contradict each other, so claim neither.
        (Some(false), Some((_, mapped))) if *mapped == base_mapped => {
            MappingBehavior::NotEndpointIndependent
        }
        (Some(false), _) => MappingBehavior::AddressAndPortDependent,
        (Some(true), Some((_, mapped))) => {
            if *mapped == base_mapped {
                MappingBehavior::EndpointIndependent
            } else {
                MappingBehavior::AddressDependent
            }
        }
        (Some(true), None) | (None, None) => {
            // Only one server IP: endpoint independence cannot be tested.
            MappingBehavior::Inconclusive
        }
        (None, Some((_, mapped))) => {
            if *mapped == base_mapped {
                MappingBehavior::EndpointIndependent
            } else {
                // Address-dependent and address-and-port-dependent cannot be
                // distinguished without a same-IP pair.
                MappingBehavior::NotEndpointIndependent
            }
        }
    }
}

/// Query `servers` and classify the observed mapping behavior.
///
/// Failed queries are skipped; if none succeed the last error is returned.
/// Queries run sequentially, so the worst-case wait is `servers.len() * wait`;
/// callers should keep the server list short. Callers that already queried
/// STUN for candidates should reuse those observations with
/// [`classify_mapping`] instead of probing twice.
pub async fn discover_mapping_behavior(
    socket: &UdpSocket,
    servers: &[SocketAddr],
    wait: Duration,
) -> Result<MappingBehavior, StunError> {
    let mut observations = Vec::new();
    let mut last_error = None;
    for server in servers {
        match discover_mapped_address(socket, *server, wait).await {
            Ok(mapped) => observations.push((*server, mapped)),
            Err(err) => last_error = Some(err),
        }
    }
    if observations.is_empty() {
        return Err(last_error.unwrap_or(StunError::Timeout));
    }
    Ok(classify_mapping(&observations))
}

/// STUN discovery failures.
#[derive(Debug, thiserror::Error)]
pub enum StunError {
    /// UDP I/O failed.
    #[error("stun udp error: {0}")]
    Io(#[from] std::io::Error),
    /// No response before the deadline.
    #[error("stun request timed out")]
    Timeout,
    /// Packet shorter than a STUN header or declared message.
    #[error("stun message truncated: got {got}, need {need}")]
    Truncated {
        /// Available bytes.
        got: usize,
        /// Required bytes.
        need: usize,
    },
    /// Not a binding success response.
    #[error("not a stun binding success response: {0:#06x}")]
    NotBindingSuccess(u16),
    /// Wrong magic cookie.
    #[error("bad stun magic cookie {0:#010x}")]
    BadMagicCookie(u32),
    /// Response transaction id did not match the request.
    #[error("stun transaction id mismatch")]
    BadTransactionId,
    /// Declared message length is unusable.
    #[error("bad stun message length {0}")]
    BadMessageLength(usize),
    /// Attribute length is unusable.
    #[error("bad stun attribute length {0}")]
    BadAttributeLength(usize),
    /// Address family is neither IPv4 nor IPv6.
    #[error("unsupported stun address family {0}")]
    UnsupportedFamily(u8),
    /// Neither XOR-MAPPED-ADDRESS nor MAPPED-ADDRESS was present.
    #[error("stun response has no mapped address")]
    NoMappedAddress,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XOR-MAPPED-ADDRESS attribute from RFC 5769 section 2.3
    /// (192.0.2.1:32853), with the sample transaction id and cookie.
    fn rfc5769_ipv4_response() -> Vec<u8> {
        let txid: [u8; 12] = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let attr: [u8; 12] = [
            0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
        ];
        let mut packet = Vec::new();
        packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        packet.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        packet.extend_from_slice(&txid);
        packet.extend_from_slice(&attr);
        packet
    }

    #[test]
    fn parses_rfc5769_ipv4_xor_mapped_address() {
        let packet = rfc5769_ipv4_response();
        let txid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let addr = parse_binding_response(&packet, &txid).unwrap();
        assert_eq!(addr, "192.0.2.1:32853".parse().unwrap());
    }

    #[test]
    fn parses_rfc5769_ipv6_xor_mapped_address() {
        // RFC 5769 section 2.4 sample values: [2001:db8:1234:5678:11:2233:4455:6677]:32853
        let txid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let attr: [u8; 24] = [
            0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3,
            0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
        ];
        let mut packet = Vec::new();
        packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        packet.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        packet.extend_from_slice(&txid);
        packet.extend_from_slice(&attr);
        let addr = parse_binding_response(&packet, &txid).unwrap();
        assert_eq!(
            addr,
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                .parse()
                .unwrap()
        );
    }

    #[test]
    fn parses_plain_mapped_address_fallback() {
        let txid = [9u8; 12];
        let attr: [u8; 12] = [
            0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x1f, 0x90, 0xc0, 0x00, 0x02, 0x01,
        ];
        let mut packet = Vec::new();
        packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        packet.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        packet.extend_from_slice(&txid);
        packet.extend_from_slice(&attr);
        let addr = parse_binding_response(&packet, &txid).unwrap();
        assert_eq!(addr, "192.0.2.1:8080".parse().unwrap());
    }

    #[test]
    fn rejects_wrong_txid_and_bad_cookie() {
        let mut packet = rfc5769_ipv4_response();
        assert!(matches!(
            parse_binding_response(&packet, &[0u8; 12]),
            Err(StunError::BadTransactionId)
        ));
        packet[4] ^= 0xff;
        let txid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        assert!(matches!(
            parse_binding_response(&packet, &txid),
            Err(StunError::BadMagicCookie(_))
        ));
    }

    #[test]
    fn rejects_truncated_and_oversized_attributes() {
        let packet = rfc5769_ipv4_response();
        let txid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        for cut in [0, 5, 19, 20, 25, 31] {
            assert!(parse_binding_response(&packet[..cut], &txid).is_err());
        }
        let mut oversized = packet.clone();
        oversized[23] = 0xff; // attribute length high byte
        assert!(parse_binding_response(&oversized, &txid).is_err());
    }

    #[test]
    fn binding_request_has_cookie_and_unique_txids() {
        let (req, txid) = build_binding_request();
        assert_eq!(&req[0..2], &BINDING_REQUEST.to_be_bytes());
        assert_eq!(&req[4..8], &MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&req[8..20], &txid);
        let (_, txid2) = build_binding_request();
        assert_ne!(txid, txid2);
    }

    fn xor_mapped_attr(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let mut value = Vec::new();
        value.push(0);
        match addr.ip() {
            IpAddr::V4(v4) => {
                value.push(0x01);
                value.extend_from_slice(
                    &(addr.port() ^ ((MAGIC_COOKIE >> 16) as u16)).to_be_bytes(),
                );
                for (i, byte) in v4.octets().iter().enumerate() {
                    value.push(byte ^ cookie[i]);
                }
            }
            IpAddr::V6(v6) => {
                value.push(0x02);
                value.extend_from_slice(
                    &(addr.port() ^ ((MAGIC_COOKIE >> 16) as u16)).to_be_bytes(),
                );
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&cookie);
                mask[4..].copy_from_slice(txid);
                for (i, byte) in v6.octets().iter().enumerate() {
                    value.push(byte ^ mask[i]);
                }
            }
        }
        let mut attr = Vec::new();
        attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        attr.extend_from_slice(&(value.len() as u16).to_be_bytes());
        attr.extend_from_slice(&value);
        attr
    }

    fn binding_response(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
        let attr = xor_mapped_attr(addr, txid);
        let mut packet = Vec::new();
        packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        packet.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        packet.extend_from_slice(txid);
        packet.extend_from_slice(&attr);
        packet
    }

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn mapping_behavior_classification() {
        use MappingBehavior::*;
        let s1 = sa("192.0.2.1:3478");
        let s2 = sa("198.51.100.2:3478");
        let s3 = sa("192.0.2.1:3479");
        let m1 = sa("203.0.113.10:40000");
        let m2 = sa("203.0.113.10:40001");
        let m3 = sa("203.0.113.11:40000");

        assert_eq!(classify_mapping(&[]), Inconclusive);
        assert_eq!(classify_mapping(&[(s1, m1)]), Inconclusive);
        // Same server IP, different ports: cannot prove endpoint independence.
        assert_eq!(classify_mapping(&[(s1, m1), (s3, m1)]), Inconclusive);
        // Different IPs, same mapping: endpoint-independent.
        assert_eq!(classify_mapping(&[(s1, m1), (s2, m1)]), EndpointIndependent);
        // Different IPs and mappings, no same-IP pair: not endpoint-independent.
        assert_eq!(
            classify_mapping(&[(s1, m1), (s2, m2)]),
            NotEndpointIndependent
        );
        // Same-IP pair keeps the mapping: address-dependent.
        assert_eq!(
            classify_mapping(&[(s1, m1), (s2, m2), (s3, m1)]),
            AddressDependent
        );
        // Same-IP pair changes the mapping: address-and-port-dependent.
        assert_eq!(
            classify_mapping(&[(s1, m1), (s2, m2), (s3, m3)]),
            AddressAndPortDependent
        );
        // A repeated server does not count twice.
        assert_eq!(
            classify_mapping(&[(s1, m1), (s1, m2), (s2, m1)]),
            EndpointIndependent
        );
        // Contradictory evidence: different-IP pair agrees but same-IP pair
        // differs. No specific behavior is claimed.
        assert_eq!(
            classify_mapping(&[(s1, m1), (s2, m1), (s3, m2)]),
            NotEndpointIndependent
        );
    }

    async fn serve_one(server: UdpSocket, mapped: SocketAddr) {
        let mut buf = [0u8; 128];
        let (len, from) = server.recv_from(&mut buf).await.unwrap();
        assert!(len >= HEADER_LEN);
        let txid: [u8; 12] = buf[8..20].try_into().unwrap();
        server
            .send_to(&binding_response(mapped, &txid), from)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn discover_mapping_behavior_same_server_ip_is_inconclusive() {
        let server_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr_a = server_a.local_addr().unwrap();
        let addr_b = server_b.local_addr().unwrap();
        let mapped = sa("203.0.113.5:5555");
        let handle_a = tokio::spawn(serve_one(server_a, mapped));
        let handle_b = tokio::spawn(serve_one(server_b, mapped));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let behavior =
            discover_mapping_behavior(&client, &[addr_a, addr_b], Duration::from_secs(2))
                .await
                .unwrap();
        assert_eq!(behavior, MappingBehavior::Inconclusive);
        handle_a.await.unwrap();
        handle_b.await.unwrap();
    }

    #[tokio::test]
    async fn discover_mapping_behavior_endpoint_independent_across_two_ips() {
        let server_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_b = match UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).await {
            Ok(socket) => socket,
            Err(_) => {
                eprintln!("127.0.0.2 unavailable; skipping");
                return;
            }
        };
        let addr_a = server_a.local_addr().unwrap();
        let addr_b = server_b.local_addr().unwrap();
        let mapped = sa("203.0.113.5:5555");
        let handle_a = tokio::spawn(serve_one(server_a, mapped));
        let handle_b = tokio::spawn(serve_one(server_b, mapped));
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let behavior =
            discover_mapping_behavior(&client, &[addr_a, addr_b], Duration::from_secs(2))
                .await
                .unwrap();
        assert_eq!(behavior, MappingBehavior::EndpointIndependent);
        handle_a.await.unwrap();
        handle_b.await.unwrap();
    }

    #[tokio::test]
    async fn discover_mapped_address_from_mock_server_ipv4() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            assert!(len >= HEADER_LEN);
            let txid: [u8; 12] = buf[8..20].try_into().unwrap();
            let response = binding_response(from, &txid);
            server.send_to(&response, from).await.unwrap();
        });
        let mapped = discover_mapped_address(&client, server_addr, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(mapped, client_addr);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn discover_mapped_address_from_mock_server_ipv6() {
        let server = match UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await {
            Ok(socket) => socket,
            Err(_) => {
                eprintln!("IPv6 loopback unavailable; skipping");
                return;
            }
        };
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            assert!(len >= HEADER_LEN);
            let txid: [u8; 12] = buf[8..20].try_into().unwrap();
            let response = binding_response(from, &txid);
            server.send_to(&response, from).await.unwrap();
        });
        let mapped = discover_mapped_address(&client, server_addr, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(mapped, client_addr);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn discover_ignores_malformed_and_oversized_datagrams() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (len, from) = server.recv_from(&mut buf).await.unwrap();
            assert!(len >= HEADER_LEN);
            let txid: [u8; 12] = buf[8..20].try_into().unwrap();
            // Oversized garbage: WSAEMSGSIZE on Windows, truncated and
            // unparsable elsewhere.
            server.send_to(&vec![0u8; 4096], from).await.unwrap();
            // Well-formed header, wrong magic cookie.
            let mut malformed = binding_response(from, &txid);
            malformed[4] ^= 0xff;
            server.send_to(&malformed, from).await.unwrap();
            server
                .send_to(&binding_response(from, &txid), from)
                .await
                .unwrap();
        });
        let mapped = discover_mapped_address(&client, server_addr, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(mapped, client_addr);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn discover_deadline_bounds_malformed_responses() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (_, from) = server.recv_from(&mut buf).await.unwrap();
            let mut garbage = vec![0u8; HEADER_LEN];
            garbage[..2].copy_from_slice(&BINDING_SUCCESS.to_be_bytes());
            garbage[4..8].copy_from_slice(&0xdead_beefu32.to_be_bytes());
            server.send_to(&garbage, from).await.unwrap();
        });
        let started = std::time::Instant::now();
        let err = discover_mapped_address(&client, server_addr, Duration::from_millis(100))
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        // The last parse error is reported, not a silent timeout...
        assert!(matches!(err, StunError::BadMagicCookie(_)), "{err:?}");
        // ...and only after the bounded wait, not on the first bad datagram.
        assert!(elapsed >= Duration::from_millis(50), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        handle.await.unwrap();
    }

    fn plain_address_attr(attr_type: u16, addr: SocketAddr) -> Vec<u8> {
        let mut value = Vec::new();
        value.push(0);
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

    #[test]
    fn change_request_builder_sets_flags_and_bounded_length() {
        let (packet, txid) = build_binding_request_with_change(ChangeRequest::BOTH);
        assert_eq!(packet.len(), HEADER_LEN + 8);
        assert_eq!(&packet[0..2], &BINDING_REQUEST.to_be_bytes());
        assert_eq!(&packet[8..20], &txid);
        assert_eq!(
            u16::from_be_bytes([packet[2], packet[3]]) as usize,
            packet.len() - HEADER_LEN
        );
        assert_eq!(
            u16::from_be_bytes([packet[20], packet[21]]),
            ATTR_CHANGE_REQUEST
        );
        assert_eq!(
            u32::from_be_bytes([packet[24], packet[25], packet[26], packet[27]]),
            CHANGE_IP_FLAG | CHANGE_PORT_FLAG
        );
        let (packet, _) = build_binding_request_with_change(ChangeRequest::PORT);
        assert_eq!(
            u32::from_be_bytes([packet[24], packet[25], packet[26], packet[27]]),
            CHANGE_PORT_FLAG
        );
        let (packet, _) = build_binding_request_with_change(ChangeRequest::NONE);
        assert_eq!(packet.len(), HEADER_LEN);
    }

    #[test]
    fn full_parser_reads_rfc5780_attributes() {
        let txid = [3u8; 12];
        let mapped = sa("203.0.113.7:41000");
        let other = sa("198.51.100.9:3479");
        let origin = sa("192.0.2.5:3478");
        let mut attrs = xor_mapped_attr(mapped, &txid);
        attrs.extend_from_slice(&plain_address_attr(ATTR_OTHER_ADDRESS, other));
        attrs.extend_from_slice(&plain_address_attr(ATTR_RESPONSE_ORIGIN, origin));
        attrs.extend_from_slice(&[0x00, 0x0d, 0x00, 0x04, 0x00, 0x00, 0x00, 0x3c]);
        attrs.extend_from_slice(&[0x00, 0x08, 0x00, 0x04, 1, 2, 3, 4]);
        let mut packet = Vec::new();
        packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        packet.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        packet.extend_from_slice(&txid);
        packet.extend_from_slice(&attrs);

        let response = parse_binding_response_full(&packet, &txid).unwrap();
        assert_eq!(response.mapped, mapped);
        assert_eq!(response.other_address, Some(other));
        assert_eq!(response.response_origin, Some(origin));
        assert_eq!(response.lifetime, Some(Duration::from_secs(60)));
        assert!(response.has_message_integrity);
        // The compatibility helper returns the same mapped address.
        assert_eq!(parse_binding_response(&packet, &txid).unwrap(), mapped);
    }

    #[test]
    fn full_parser_rejects_malformed_lifetime_and_other_address() {
        let txid = [4u8; 12];
        let mapped_attr = xor_mapped_attr(sa("203.0.113.7:41000"), &txid);
        let build = |extra: &[u8]| {
            let mut attrs = mapped_attr.clone();
            attrs.extend_from_slice(extra);
            let mut packet = Vec::new();
            packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
            packet.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
            packet.extend_from_slice(&txid);
            packet.extend_from_slice(&attrs);
            packet
        };
        // LIFETIME must be exactly four bytes.
        let bad_lifetime = build(&[0x00, 0x0d, 0x00, 0x02, 0x00, 0x01]);
        assert!(matches!(
            parse_binding_response_full(&bad_lifetime, &txid),
            Err(StunError::BadAttributeLength(2))
        ));
        // OTHER-ADDRESS with an unsupported family.
        let bad_family = build(&[0x80, 0x2c, 0x00, 0x08, 0x00, 0x09, 0x00, 0x01, 192, 0, 2, 1]);
        assert!(matches!(
            parse_binding_response_full(&bad_family, &txid),
            Err(StunError::UnsupportedFamily(9))
        ));
        // Declared attribute length runs past the message.
        let truncated = build(&[0x80, 0x2b, 0x00, 0x08, 0x00, 0x01]);
        assert!(matches!(
            parse_binding_response_full(&truncated, &txid),
            Err(StunError::BadAttributeLength(8))
        ));
    }
}
