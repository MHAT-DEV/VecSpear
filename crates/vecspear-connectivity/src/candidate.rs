//! Connection candidates and their validation policy.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum number of candidates carried by one ticket.
pub const MAX_CANDIDATES: usize = 16;

/// How a candidate address was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CandidateKind {
    /// Local interface address.
    Host,
    /// Public mapping observed by a STUN server.
    ServerReflexive,
    /// Address advertised by a relay service.
    ///
    /// No relay transport exists in this crate. A relay candidate is rejected
    /// by [`Candidate::validate`] unless [`CandidatePolicy::allow_relay`] is
    /// set, and even then it cannot carry payload by itself.
    Relay,
}

impl CandidateKind {
    /// Wire discriminator.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Host => 1,
            Self::ServerReflexive => 2,
            Self::Relay => 3,
        }
    }

    /// Parse the wire discriminator.
    pub fn from_u8(value: u8) -> Result<Self, CandidateError> {
        match value {
            1 => Ok(Self::Host),
            2 => Ok(Self::ServerReflexive),
            3 => Ok(Self::Relay),
            other => Err(CandidateError::UnknownKind(other)),
        }
    }
}

/// One address a peer may be reachable at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Candidate {
    /// How the address was obtained.
    pub kind: CandidateKind,
    /// Socket address.
    pub addr: SocketAddr,
    /// Higher values are attempted first.
    pub priority: u8,
}

impl Candidate {
    /// A local interface candidate.
    pub fn host(addr: SocketAddr) -> Self {
        Self {
            kind: CandidateKind::Host,
            addr,
            priority: 200,
        }
    }

    /// A STUN-observed candidate.
    pub fn server_reflexive(addr: SocketAddr) -> Self {
        Self {
            kind: CandidateKind::ServerReflexive,
            addr,
            priority: 100,
        }
    }

    /// A relay candidate with the lowest priority.
    ///
    /// Relay candidates are unusable by default: no relay transport exists in
    /// this crate. A policy must explicitly allow them, and a caller must
    /// supply its own transport before the address can carry traffic.
    pub fn relay(addr: SocketAddr) -> Self {
        Self {
            kind: CandidateKind::Relay,
            addr,
            priority: 10,
        }
    }

    /// Validate this candidate against a policy.
    pub fn validate(&self, policy: &CandidatePolicy) -> Result<(), CandidateError> {
        if self.kind == CandidateKind::Relay && !policy.allow_relay {
            return Err(CandidateError::RelayDisabled);
        }
        validate_address(self.addr, policy)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum IpWire {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl From<IpAddr> for IpWire {
    fn from(value: IpAddr) -> Self {
        match value {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => Self::V6(v6.octets()),
        }
    }
}

impl From<IpWire> for IpAddr {
    fn from(value: IpWire) -> Self {
        match value {
            IpWire::V4(bytes) => IpAddr::V4(bytes.into()),
            IpWire::V6(bytes) => IpAddr::V6(bytes.into()),
        }
    }
}

impl Serialize for Candidate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Candidate", 4)?;
        state.serialize_field("kind", &self.kind.as_u8())?;
        state.serialize_field("ip", &IpWire::from(self.addr.ip()))?;
        state.serialize_field("port", &self.addr.port())?;
        state.serialize_field("priority", &self.priority)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Candidate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Repr {
            kind: u8,
            ip: IpWire,
            port: u16,
            priority: u8,
        }

        struct CandidateVisitor;

        impl<'de> Visitor<'de> for CandidateVisitor {
            type Value = Candidate;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a VecSpear candidate")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let repr = Repr::deserialize(de::value::MapAccessDeserializer::new(map))?;
                let kind = CandidateKind::from_u8(repr.kind)
                    .map_err(|e| de::Error::custom(e.to_string()))?;
                let addr = SocketAddr::new(repr.ip.into(), repr.port);
                Ok(Candidate {
                    kind,
                    addr,
                    priority: repr.priority,
                })
            }
        }

        deserializer.deserialize_struct(
            "Candidate",
            &["kind", "ip", "port", "priority"],
            CandidateVisitor,
        )
    }
}

/// Policy applied to candidates before advertising or dialing them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidatePolicy {
    /// Permit loopback addresses (tests and same-host demos only).
    pub allow_loopback: bool,
    /// Permit unspecified addresses such as `0.0.0.0`.
    pub allow_unspecified: bool,
    /// Permit relay candidates.
    ///
    /// Off by default because this crate has no relay transport. Enabling it
    /// only permits the address; it does not make a relay path exist.
    pub allow_relay: bool,
    /// Maximum candidates accepted from one ticket.
    pub max_candidates: usize,
}

impl Default for CandidatePolicy {
    fn default() -> Self {
        Self {
            allow_loopback: false,
            allow_unspecified: false,
            allow_relay: false,
            max_candidates: MAX_CANDIDATES,
        }
    }
}

impl CandidatePolicy {
    /// Policy that additionally allows loopback, for same-host tests.
    pub fn loopback_for_tests() -> Self {
        Self {
            allow_loopback: true,
            ..Self::default()
        }
    }

    /// Check that the policy itself is usable.
    pub fn validate(&self) -> Result<(), CandidateError> {
        if self.max_candidates == 0 || self.max_candidates > MAX_CANDIDATES {
            return Err(CandidateError::BadCandidateLimit(self.max_candidates));
        }
        Ok(())
    }
}

/// Rewrite `target` into the address family the local socket can send on.
///
/// A dual-stack IPv6 socket reaches IPv4 destinations through the
/// IPv4-mapped form, and an IPv4 socket cannot address a native IPv6 target.
/// Returns `None` when the target is unreachable from the local family, so a
/// caller can drop it instead of collecting a send error every round.
///
/// The scope id of a native IPv6 target is preserved; conversions between
/// families cannot carry one.
pub(crate) fn fit_target_family(local: IpAddr, target: SocketAddr) -> Option<SocketAddr> {
    match (local, target.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => Some(target),
        (IpAddr::V6(_), IpAddr::V4(v4)) => Some(SocketAddr::new(
            IpAddr::V6(v4.to_ipv6_mapped()),
            target.port(),
        )),
        (IpAddr::V4(_), IpAddr::V6(v6)) => v6
            .to_ipv4_mapped()
            .map(|v4| SocketAddr::new(IpAddr::V4(v4), target.port())),
    }
}

fn validate_address(addr: SocketAddr, policy: &CandidatePolicy) -> Result<(), CandidateError> {
    if addr.port() == 0 {
        return Err(CandidateError::PortZero(addr));
    }
    // An IPv4-mapped IPv6 address reaches the same IPv4 destination on a
    // dual-stack socket, so apply the policy to the embedded IPv4 address.
    let ip = match addr.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        ip => ip,
    };
    if ip.is_unspecified() && !policy.allow_unspecified {
        return Err(CandidateError::Unspecified(addr));
    }
    if ip.is_multicast() {
        return Err(CandidateError::Multicast(addr));
    }
    if matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
        return Err(CandidateError::Broadcast(addr));
    }
    if ip.is_loopback() && !policy.allow_loopback {
        return Err(CandidateError::Loopback(addr));
    }
    if let IpAddr::V6(v6) = ip {
        // Link-local IPv6 needs a scope id that this ticket format does not
        // carry yet.
        if (v6.segments()[0] & 0xffc0) == 0xfe80 {
            return Err(CandidateError::LinkLocalV6(addr));
        }
    }
    Ok(())
}

/// Collapse candidates that share an address, keeping the highest priority.
///
/// The result is ordered by descending priority, then ascending address, so
/// callers get a deterministic dial order. A host candidate therefore wins
/// over a server-reflexive candidate for the same address.
pub fn dedupe_candidates(candidates: impl IntoIterator<Item = Candidate>) -> Vec<Candidate> {
    let mut best: std::collections::BTreeMap<SocketAddr, Candidate> =
        std::collections::BTreeMap::new();
    for candidate in candidates {
        match best.get_mut(&candidate.addr) {
            Some(existing) if existing.priority >= candidate.priority => {}
            Some(existing) => *existing = candidate,
            None => {
                best.insert(candidate.addr, candidate);
            }
        }
    }
    let mut out: Vec<Candidate> = best.into_values().collect();
    out.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.addr.cmp(&b.addr)));
    out
}

/// Candidate validation failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CandidateError {
    /// Port zero is not routable.
    #[error("candidate {0} has port zero")]
    PortZero(SocketAddr),
    /// Unspecified address is not a destination.
    #[error("candidate {0} is unspecified")]
    Unspecified(SocketAddr),
    /// Multicast is not a unicast destination.
    #[error("candidate {0} is multicast")]
    Multicast(SocketAddr),
    /// Limited broadcast is not a unicast destination.
    #[error("candidate {0} is broadcast")]
    Broadcast(SocketAddr),
    /// Loopback is forbidden by policy.
    #[error("candidate {0} is loopback and policy forbids it")]
    Loopback(SocketAddr),
    /// Link-local IPv6 is unsupported without a scope id.
    ///
    /// A scope id (zone) is part of a live [`SocketAddr`] but is not carried by
    /// the ticket wire format, so a peer cannot dial the address back. This is
    /// a documented limitation, not a policy toggle.
    #[error("candidate {0} is IPv6 link-local; tickets cannot carry its scope id")]
    LinkLocalV6(SocketAddr),
    /// Unknown candidate kind discriminator.
    #[error("unknown candidate kind {0}")]
    UnknownKind(u8),
    /// Relay candidate rejected because the policy does not allow it.
    #[error("relay candidate rejected: relay transport is disabled by policy")]
    RelayDisabled,
    /// Candidate count policy is invalid or exceeded.
    #[error("invalid or exceeded candidate limit {0}")]
    BadCandidateLimit(usize),
    /// Duplicate candidate address.
    #[error("duplicate candidate {0}")]
    Duplicate(SocketAddr),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(a, b, c, d), port))
    }

    #[test]
    fn private_lan_address_accepted() {
        let c = Candidate::host(v4(192, 168, 1, 20, 4321));
        c.validate(&CandidatePolicy::default()).unwrap();
    }

    #[test]
    fn loopback_requires_policy() {
        let c = Candidate::host(v4(127, 0, 0, 1, 1234));
        assert!(matches!(
            c.validate(&CandidatePolicy::default()),
            Err(CandidateError::Loopback(_))
        ));
        c.validate(&CandidatePolicy::loopback_for_tests()).unwrap();
    }

    #[test]
    fn rejects_unspecified_multicast_broadcast_port_zero() {
        let policy = CandidatePolicy::default();
        for addr in [
            v4(0, 0, 0, 0, 1),
            v4(224, 0, 0, 1, 1),
            v4(255, 255, 255, 255, 1),
            v4(192, 168, 1, 2, 0),
        ] {
            assert!(Candidate::host(addr).validate(&policy).is_err());
        }
    }

    #[test]
    fn rejects_ipv6_link_local() {
        let addr = SocketAddr::from((Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4), 9));
        assert!(matches!(
            Candidate::host(addr).validate(&CandidatePolicy::default()),
            Err(CandidateError::LinkLocalV6(_))
        ));
    }

    #[test]
    fn rejects_ipv6_link_local_even_with_scope_id() {
        // A scope id exists in a live SocketAddr but the ticket wire format
        // drops it, so the peer could not use the address anyway.
        let addr = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4),
            9,
            0,
            3,
        ));
        assert!(matches!(
            Candidate::host(addr).validate(&CandidatePolicy::default()),
            Err(CandidateError::LinkLocalV6(_))
        ));
    }

    #[test]
    fn rejects_ipv6_unspecified_multicast_port_zero() {
        let policy = CandidatePolicy::default();
        for text in ["[::]:9", "[ff02::1]:9", "[2001:db8::1]:0"] {
            let addr: SocketAddr = text.parse().unwrap();
            assert!(
                Candidate::host(addr).validate(&policy).is_err(),
                "{text} should be rejected"
            );
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_policed_as_ipv4() {
        let policy = CandidatePolicy::default();
        for text in [
            "[::ffff:127.0.0.1]:9",
            "[::ffff:0.0.0.0]:9",
            "[::ffff:224.0.0.1]:9",
        ] {
            let addr: SocketAddr = text.parse().unwrap();
            assert!(
                Candidate::host(addr).validate(&policy).is_err(),
                "{text} should be rejected"
            );
        }
        let private: SocketAddr = "[::ffff:192.168.1.10]:9".parse().unwrap();
        Candidate::host(private).validate(&policy).unwrap();
    }

    #[test]
    fn global_ipv6_accepted() {
        let addr = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9));
        Candidate::host(addr)
            .validate(&CandidatePolicy::default())
            .unwrap();
    }

    #[test]
    fn dedupe_keeps_highest_priority_and_orders() {
        let host = Candidate::host(v4(192, 168, 1, 20, 4321));
        let same_addr_sr = Candidate {
            kind: CandidateKind::ServerReflexive,
            addr: host.addr,
            priority: 100,
        };
        let other = Candidate::server_reflexive(v4(203, 0, 113, 7, 9000));
        let deduped = dedupe_candidates(vec![same_addr_sr, other, host]);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0], host);
        assert_eq!(deduped[1], other);
        assert!(dedupe_candidates(Vec::new()).is_empty());
    }

    #[test]
    fn dedupe_is_deterministic_for_equal_priorities() {
        let a: SocketAddr = "203.0.113.9:1000".parse().unwrap();
        let b: SocketAddr = "198.51.100.4:2000".parse().unwrap();
        let c: SocketAddr = "192.0.2.7:3000".parse().unwrap();
        let deduped = dedupe_candidates(vec![
            Candidate::host(c),
            Candidate::host(a),
            Candidate::host(b),
        ]);
        assert_eq!(
            deduped.iter().map(|c| c.addr).collect::<Vec<_>>(),
            vec![c, b, a]
        );
    }

    #[test]
    fn ipv4_mapped_and_plain_ipv4_are_not_merged() {
        // A dual-stack socket can reach both forms, but a v4-only socket
        // cannot use the mapped form, so dedupe keeps both targets.
        let plain: SocketAddr = "192.168.1.2:5000".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.168.1.2]:5000".parse().unwrap();
        let deduped = dedupe_candidates(vec![Candidate::host(plain), Candidate::host(mapped)]);
        assert_eq!(deduped.len(), 2);
    }

    #[test]
    fn targets_fit_the_local_socket_family() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let plain: SocketAddr = "192.168.1.2:5000".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.168.1.2]:5000".parse().unwrap();
        let native6: SocketAddr = "[2001:db8::1]:5000".parse().unwrap();

        // An IPv4 socket keeps IPv4, converts mapped IPv6 down, drops native
        // IPv6.
        assert_eq!(fit_target_family(v4, plain), Some(plain));
        assert_eq!(fit_target_family(v4, mapped), Some(plain));
        assert_eq!(fit_target_family(v4, native6), None);

        // An IPv6 socket keeps IPv6 and maps IPv4 up.
        let mapped_loopback: SocketAddr = "[::ffff:127.0.0.1]:5000".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert_eq!(fit_target_family(v6, loopback), Some(mapped_loopback));
        assert_eq!(fit_target_family(v6, native6), Some(native6));
    }

    #[test]
    fn family_fitting_preserves_ipv6_scope_id() {
        let target = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4),
            9,
            0,
            7,
        ));
        let local = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(fit_target_family(local, target), Some(target));
    }

    #[test]
    fn kind_wire_roundtrip() {
        for kind in [CandidateKind::Host, CandidateKind::ServerReflexive] {
            assert_eq!(CandidateKind::from_u8(kind.as_u8()).unwrap(), kind);
        }
        assert_eq!(
            CandidateKind::from_u8(9),
            Err(CandidateError::UnknownKind(9))
        );
    }
}
