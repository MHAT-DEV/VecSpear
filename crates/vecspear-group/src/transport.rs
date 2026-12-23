//! Direct-only transport contract and an in-memory test link.
//!
//! # Contract
//!
//! A [`GroupTransport`] moves already-encoded frames between two directly
//! connected endpoints. Implementations **must not**:
//!
//! - relay or forward a frame on behalf of another member,
//! - queue a frame for an offline peer (store-and-forward),
//! - fan one frame out to members that are not the addressed peer.
//!
//! If there is no direct connection to the addressed peer, sending fails. A
//! successful connection or delivery proves nothing about group membership:
//! [`GroupState`](crate::GroupState) decides that from credentials and epoch.
//!
//! # Offline behavior
//!
//! A disconnected member is never silently queued by the library. A send with
//! no direct link returns a typed transport error
//! ([`GroupError::TransportFailed`](crate::GroupError::TransportFailed) through
//! [`GroupSession`](crate::GroupSession)). Retrying, waiting for the peer to
//! reconnect, or choosing another path is the caller's job. A member that
//! stays offline receives nothing; the library has no mailbox for it.
//!
//! # Runtime integration
//!
//! QUIC/runtime integration is **not implemented**. The only implementation is
//! [`InMemoryDirectTransport`], a bounded in-memory link for tests.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::id::MemberId;

/// Maximum frame size accepted by the in-memory test transport.
///
/// This is a harness buffer bound, not a wire protocol limit.
pub const MAX_TRANSPORT_FRAME_BYTES: usize = 1024 * 1024;

/// A direct, single-peer transport for encoded group frames.
pub trait GroupTransport {
    /// Transport failure.
    type Error;

    /// Deliver `frame` directly to `to`.
    ///
    /// Returns an error when `to` is not the directly connected peer or the
    /// connection is closed. Implementations must not fall back to a relay or
    /// a queue.
    fn send_direct(&mut self, to: MemberId, frame: &[u8]) -> Result<(), Self::Error>;

    /// Take the next frame delivered directly to this endpoint.
    fn receive_direct(&mut self) -> Option<(MemberId, Vec<u8>)>;
}

/// One bidirectional link between two endpoints.
#[derive(Debug, Default)]
struct LinkState {
    open: bool,
    a_to_b: VecDeque<Vec<u8>>,
    b_to_a: VecDeque<Vec<u8>>,
}

#[derive(Debug)]
struct PeerLink {
    state: Arc<Mutex<LinkState>>,
    /// Whether the owning endpoint is side `a` of this link.
    is_a: bool,
}

/// One endpoint of one or more bidirectional in-memory direct links.
///
/// The endpoint delivers only over its direct links. It holds no offline
/// mailbox: closing a link clears its buffered frames and later sends fail.
pub struct InMemoryDirectTransport {
    local: MemberId,
    links: BTreeMap<MemberId, PeerLink>,
}

impl InMemoryDirectTransport {
    /// Create both endpoints of a direct link between `a` and `b`.
    pub fn connect(a: MemberId, b: MemberId) -> Result<(Self, Self), InMemoryTransportError> {
        if a == b {
            return Err(InMemoryTransportError::SelfConnect);
        }
        let state = Arc::new(Mutex::new(LinkState {
            open: true,
            ..LinkState::default()
        }));
        let a_side = Self {
            local: a,
            links: BTreeMap::from([(
                b,
                PeerLink {
                    state: Arc::clone(&state),
                    is_a: true,
                },
            )]),
        };
        let b_side = Self {
            local: b,
            links: BTreeMap::from([(a, PeerLink { state, is_a: false })]),
        };
        Ok((a_side, b_side))
    }

    /// Create one endpoint per member, each directly linked to every other.
    ///
    /// This is a fully connected test harness, not a routing fabric: a frame
    /// still travels only over the single direct link to its addressed peer.
    /// Members must be distinct.
    pub fn mesh(members: &[MemberId]) -> Result<Vec<Self>, InMemoryTransportError> {
        let mut seen = BTreeSet::new();
        for member in members {
            if !seen.insert(*member) {
                return Err(InMemoryTransportError::DuplicateMember(*member));
            }
        }
        let mut links: Vec<BTreeMap<MemberId, PeerLink>> =
            members.iter().map(|_| BTreeMap::new()).collect();
        for i in 0..members.len() {
            for j in (i + 1)..members.len() {
                let state = Arc::new(Mutex::new(LinkState {
                    open: true,
                    ..LinkState::default()
                }));
                links[i].insert(
                    members[j],
                    PeerLink {
                        state: Arc::clone(&state),
                        is_a: true,
                    },
                );
                links[j].insert(members[i], PeerLink { state, is_a: false });
            }
        }
        Ok(links
            .into_iter()
            .enumerate()
            .map(|(index, links)| Self {
                local: members[index],
                links,
            })
            .collect())
    }

    /// Identifier of this endpoint.
    pub fn local(&self) -> MemberId {
        self.local
    }

    /// Peers this endpoint has a direct link to, in identifier order.
    pub fn peers(&self) -> impl Iterator<Item = MemberId> + '_ {
        self.links.keys().copied()
    }

    /// Whether every direct link is still open.
    ///
    /// An endpoint with no links is not connected.
    pub fn is_connected(&self) -> bool {
        !self.links.is_empty() && self.links.values().all(|link| lock(&link.state).open)
    }

    /// Whether the direct link to `peer` exists and is open.
    pub fn is_connected_to(&self, peer: MemberId) -> bool {
        self.links
            .get(&peer)
            .is_some_and(|link| lock(&link.state).open)
    }

    /// Close every direct link and drop buffered frames.
    pub fn close(&mut self) {
        for link in self.links.values() {
            let mut state = lock(&link.state);
            state.open = false;
            state.a_to_b.clear();
            state.b_to_a.clear();
        }
    }
}

fn lock(state: &Arc<Mutex<LinkState>>) -> MutexGuard<'_, LinkState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl fmt::Debug for InMemoryDirectTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryDirectTransport")
            .field("local", &self.local)
            .field("peers", &self.peers().collect::<Vec<_>>())
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl GroupTransport for InMemoryDirectTransport {
    type Error = InMemoryTransportError;

    fn send_direct(&mut self, to: MemberId, frame: &[u8]) -> Result<(), Self::Error> {
        if frame.len() > MAX_TRANSPORT_FRAME_BYTES {
            return Err(InMemoryTransportError::FrameTooLarge {
                len: frame.len(),
                max: MAX_TRANSPORT_FRAME_BYTES,
            });
        }
        let link = self
            .links
            .get(&to)
            // No routing, forwarding or relay path exists.
            .ok_or(InMemoryTransportError::NotConnected)?;
        let mut state = lock(&link.state);
        if !state.open {
            return Err(InMemoryTransportError::NotConnected);
        }
        let outbound = if link.is_a {
            &mut state.a_to_b
        } else {
            &mut state.b_to_a
        };
        outbound.push_back(frame.to_vec());
        Ok(())
    }

    fn receive_direct(&mut self) -> Option<(MemberId, Vec<u8>)> {
        for (peer, link) in &self.links {
            let mut state = lock(&link.state);
            if !state.open {
                continue;
            }
            let inbound = if link.is_a {
                &mut state.b_to_a
            } else {
                &mut state.a_to_b
            };
            if let Some(frame) = inbound.pop_front() {
                return Some((*peer, frame));
            }
        }
        None
    }
}

/// Failure of the in-memory direct transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InMemoryTransportError {
    /// No direct link to the addressed peer exists, or it was closed.
    #[error("peer is not directly connected")]
    NotConnected,
    /// A member cannot open a link to itself.
    #[error("cannot connect a member to itself")]
    SelfConnect,
    /// The same member was passed twice to [`InMemoryDirectTransport::mesh`].
    #[error("member {0} appears more than once")]
    DuplicateMember(MemberId),
    /// The frame exceeds the harness buffer bound.
    #[error("transport frame is {len} bytes, max {max}")]
    FrameTooLarge {
        /// Provided length.
        len: usize,
        /// Harness bound.
        max: usize,
    },
}
