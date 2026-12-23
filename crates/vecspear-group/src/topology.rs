//! Bounded group transport topology planning.
//!
//! A [`TopologyPlan`] describes, for one local member, a bounded set of direct
//! links between group members and the route from the local member to every
//! other member. It does not open sockets, does not encrypt anything and does
//! not change the direct-only [`GroupTransport`](crate::GroupTransport)
//! contract.
//!
//! # Kinds
//!
//! - [`TopologyKind::DirectFanout`]: the local member has direct links to at
//!   most `max_direct_peers` peers and nothing else. There is no relay path.
//! - [`TopologyKind::ManagedPool`]: a degree-bounded ring over all available
//!   members with deterministic chords. Every member stays at or below
//!   `max_direct_peers` direct links.
//! - [`TopologyKind::Tree`]: a rooted tree with at most `max_children` children
//!   per node and at most `max_depth` levels below the root.
//! - [`TopologyKind::Hierarchical`]: the same bounded tree plus sibling links
//!   inside each parent's child set, up to `max_direct_peers` per member.
//!
//! A full mesh is never built implicitly.
//! [`InMemoryDirectTransport::mesh`](crate::transport::InMemoryDirectTransport::mesh)
//! remains an explicit test helper; no topology kind calls it.
//!
//! # Routes and delivery class
//!
//! Each member gets a [`Route`]: [`Route::Direct`], [`Route::Via`] with the
//! next hop and hop count, or [`Route::Unreachable`]. Reachable routes map to a
//! [`DeliveryClass`], so a caller can always tell a direct send from a member
//! forwarded one.
//!
//! # Forwarding is not secure
//!
//! Forwarding is an experimental in-memory harness feature. Without MLS there
//! is **no end-to-end authentication**: a forwarder can read, drop, reorder or
//! tamper with a frame, and it can rewrite the claimed sender. A receiver can
//! only compare the envelope's claimed sender with the peer that actually
//! delivered the frame ([`classify_delivery`]); that comparison is not a
//! cryptographic check and does not preserve identity end to end. The existing
//! [`GroupSession`](crate::GroupSession) receive path rejects forwarded frames
//! with `SenderMismatch` because the envelope sender is not the direct peer, so
//! forwarding is deliberately not integrated into the session or the transport
//! contract. Do not describe this forwarding as secure.
//!
//! # Bounds
//!
//! Every collection is bounded by the member count and the connection cap:
//! adjacency holds at most `max_connections` edges, routes one entry per
//! member, the forwarding queue at most `max_queue` frames, and nothing is
//! allocated from an unbounded input.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::id::MemberId;
use crate::policy::ABSOLUTE_MAX_MEMBERS;
use crate::transport::MAX_TRANSPORT_FRAME_BYTES;

/// Hard ceiling on direct links configured for one member.
pub const ABSOLUTE_MAX_DIRECT_PEERS: usize = 64;

/// Hard ceiling on planned connections in one topology.
pub const ABSOLUTE_MAX_CONNECTIONS: usize = ABSOLUTE_MAX_MEMBERS * ABSOLUTE_MAX_DIRECT_PEERS;

/// Hard ceiling on children of one tree node.
pub const ABSOLUTE_MAX_CHILDREN: usize = ABSOLUTE_MAX_MEMBERS;

/// Hard ceiling on tree depth below the root.
pub const ABSOLUTE_MAX_DEPTH: usize = 64;

/// Hard ceiling on route hop count and forwarding hops.
pub const ABSOLUTE_MAX_FORWARDING_HOPS: usize = 64;

/// Hard ceiling on queued forwarding frames.
pub const ABSOLUTE_MAX_QUEUE: usize = 1024;

/// Shape of a planned group topology.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum TopologyKind {
    /// Local member fans out directly to a bounded number of peers.
    DirectFanout,
    /// Degree-bounded shared link pool over every available member.
    ManagedPool,
    /// Rooted tree with bounded children and depth.
    #[default]
    Tree,
    /// Bounded tree plus sibling links inside each child set.
    Hierarchical,
}

/// One validated set of topology bounds.
///
/// All fields are validated for every kind, including fields a kind does not
/// use. Unused bounds are documented per field and ignored by the planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopologyPolicy {
    /// Topology shape.
    pub kind: TopologyKind,
    /// Direct peers for `DirectFanout`, total degree bound for `ManagedPool`,
    /// and total degree bound for the `Hierarchical` backbone plus sibling
    /// links. Not used by `Tree`.
    pub max_direct_peers: usize,
    /// Hard cap on planned undirected connections.
    pub max_connections: usize,
    /// Maximum children of one tree node (`Tree`/`Hierarchical`).
    pub max_children: usize,
    /// Maximum tree depth below the root (`Tree`/`Hierarchical`).
    pub max_depth: usize,
    /// Maximum route length in links.
    pub max_forwarding_hops: usize,
    /// Maximum queued frames in the forwarding harness.
    pub max_queue: usize,
}

impl TopologyPolicy {
    /// Validated bounds for `kind`.
    pub const fn default_for(kind: TopologyKind) -> Self {
        match kind {
            TopologyKind::DirectFanout => Self {
                kind,
                max_direct_peers: 4,
                max_connections: 128,
                max_children: 2,
                max_depth: 2,
                max_forwarding_hops: 1,
                max_queue: 32,
            },
            TopologyKind::ManagedPool => Self {
                kind,
                max_direct_peers: 4,
                max_connections: 256,
                max_children: 2,
                max_depth: 2,
                max_forwarding_hops: 16,
                max_queue: 64,
            },
            TopologyKind::Tree => Self {
                kind,
                max_direct_peers: 2,
                max_connections: 256,
                max_children: 4,
                max_depth: 8,
                max_forwarding_hops: 16,
                max_queue: 64,
            },
            TopologyKind::Hierarchical => Self {
                kind,
                max_direct_peers: 4,
                max_connections: 512,
                max_children: 4,
                max_depth: 8,
                max_forwarding_hops: 16,
                max_queue: 64,
            },
        }
    }

    /// Check that every bound is non-zero and within its absolute ceiling.
    pub fn validate(self) -> Result<(), TopologyError> {
        check_bound(
            self.max_direct_peers,
            ABSOLUTE_MAX_DIRECT_PEERS,
            TopologyError::ZeroDirectPeers,
            |requested, absolute| TopologyError::DirectPeersTooLarge {
                requested,
                absolute,
            },
        )?;
        check_bound(
            self.max_connections,
            ABSOLUTE_MAX_CONNECTIONS,
            TopologyError::ZeroConnections,
            |requested, absolute| TopologyError::ConnectionsTooLarge {
                requested,
                absolute,
            },
        )?;
        check_bound(
            self.max_children,
            ABSOLUTE_MAX_CHILDREN,
            TopologyError::ZeroChildren,
            |requested, absolute| TopologyError::ChildrenTooLarge {
                requested,
                absolute,
            },
        )?;
        check_bound(
            self.max_depth,
            ABSOLUTE_MAX_DEPTH,
            TopologyError::ZeroDepth,
            |requested, absolute| TopologyError::DepthTooLarge {
                requested,
                absolute,
            },
        )?;
        check_bound(
            self.max_forwarding_hops,
            ABSOLUTE_MAX_FORWARDING_HOPS,
            TopologyError::ZeroForwardingHops,
            |requested, absolute| TopologyError::ForwardingHopsTooLarge {
                requested,
                absolute,
            },
        )?;
        check_bound(
            self.max_queue,
            ABSOLUTE_MAX_QUEUE,
            TopologyError::ZeroQueueLimit,
            |requested, absolute| TopologyError::QueueLimitTooLarge {
                requested,
                absolute,
            },
        )?;
        if self.kind == TopologyKind::ManagedPool && self.max_direct_peers < 2 {
            return Err(TopologyError::PoolDegreeTooSmall {
                requested: self.max_direct_peers,
            });
        }
        Ok(())
    }

    /// Forwarding policy matching this plan's hop and queue bounds.
    pub const fn forwarding_policy(self) -> ForwardingPolicy {
        ForwardingPolicy::enabled(self.max_forwarding_hops, self.max_queue)
    }
}

impl Default for TopologyPolicy {
    fn default() -> Self {
        Self::default_for(TopologyKind::default())
    }
}

fn check_bound(
    value: usize,
    absolute: usize,
    zero: TopologyError,
    too_large: fn(usize, usize) -> TopologyError,
) -> Result<(), TopologyError> {
    if value == 0 {
        return Err(zero);
    }
    if value > absolute {
        return Err(too_large(value, absolute));
    }
    Ok(())
}

/// Why a topology policy, plan or availability change is unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TopologyError {
    /// A topology needs at least one direct peer slot.
    #[error("max_direct_peers must be greater than zero")]
    ZeroDirectPeers,
    /// The direct peer bound exceeds the hard ceiling.
    #[error("max_direct_peers {requested} exceeds the absolute limit {absolute}")]
    DirectPeersTooLarge {
        /// Requested bound.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// A topology needs at least one connection slot.
    #[error("max_connections must be greater than zero")]
    ZeroConnections,
    /// The connection bound exceeds the hard ceiling.
    #[error("max_connections {requested} exceeds the absolute limit {absolute}")]
    ConnectionsTooLarge {
        /// Requested bound.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// A tree needs at least one child slot.
    #[error("max_children must be greater than zero")]
    ZeroChildren,
    /// The child bound exceeds the hard ceiling.
    #[error("max_children {requested} exceeds the absolute limit {absolute}")]
    ChildrenTooLarge {
        /// Requested bound.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// A tree needs at least one level below the root.
    #[error("max_depth must be greater than zero")]
    ZeroDepth,
    /// The depth bound exceeds the hard ceiling.
    #[error("max_depth {requested} exceeds the absolute limit {absolute}")]
    DepthTooLarge {
        /// Requested bound.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// A route needs at least one hop.
    #[error("max_forwarding_hops must be greater than zero")]
    ZeroForwardingHops,
    /// The hop bound exceeds the hard ceiling.
    #[error("max_forwarding_hops {requested} exceeds the absolute limit {absolute}")]
    ForwardingHopsTooLarge {
        /// Requested bound.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// A forwarding queue needs at least one slot.
    #[error("max_queue must be greater than zero")]
    ZeroQueueLimit,
    /// The queue bound exceeds the hard ceiling.
    #[error("max_queue {requested} exceeds the absolute limit {absolute}")]
    QueueLimitTooLarge {
        /// Requested bound.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// A managed pool needs room for its base ring.
    #[error("managed pool needs max_direct_peers >= 2, got {requested}")]
    PoolDegreeTooSmall {
        /// Requested degree bound.
        requested: usize,
    },
    /// A plan needs at least one member.
    #[error("a topology needs at least one member")]
    NoMembers,
    /// The member list exceeds the absolute member ceiling.
    #[error("{count} members exceed the absolute limit {max}")]
    TooManyMembers {
        /// Provided member count.
        count: usize,
        /// Hard ceiling.
        max: usize,
    },
    /// The same member appeared twice.
    #[error("member {0} appears more than once")]
    DuplicateMember(MemberId),
    /// The local member is not in the member list.
    #[error("local member {0} is not in the member list")]
    LocalNotMember(MemberId),
    /// An availability change named a member outside the plan.
    #[error("member {0} is not part of this plan")]
    UnknownMember(MemberId),
    /// The local member cannot be marked unavailable.
    #[error("local member {0} must stay available")]
    LocalMustStayAvailable(MemberId),
}

/// How one member is reached from the local member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Delivered over one direct link, or the local member itself.
    Direct,
    /// Delivered through `next_hop` after `hops` links.
    Via {
        /// First member a frame is handed to.
        next_hop: MemberId,
        /// Total links from the local member, at least two.
        hops: usize,
    },
    /// No bounded path exists.
    Unreachable,
}

impl Route {
    /// Whether this route can deliver a frame.
    pub const fn is_reachable(self) -> bool {
        matches!(self, Self::Direct | Self::Via { .. })
    }

    /// Explicit delivery class, or `None` for an unreachable route.
    pub const fn delivery_class(self) -> Option<DeliveryClass> {
        match self {
            Self::Direct => Some(DeliveryClass::Direct),
            Self::Via { next_hop, hops } => Some(DeliveryClass::MemberForwarded {
                via: next_hop,
                hops,
            }),
            Self::Unreachable => None,
        }
    }
}

/// Whether a frame is delivered directly or forwarded by another member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryClass {
    /// The addressed member is the direct peer.
    Direct,
    /// Another member carries the frame for the first `hops` links.
    MemberForwarded {
        /// Member that forwards the frame.
        via: MemberId,
        /// Total links from the local member.
        hops: usize,
    },
}

/// Plain summary of one plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopologyMetrics {
    /// Members in the plan, including the local member.
    pub members: usize,
    /// Members currently marked available.
    pub available_members: usize,
    /// Undirected direct connections.
    pub connections: usize,
    /// Highest number of direct links at one member.
    pub max_degree: usize,
    /// Longest route in links; 0 for a lone member, 1 when all direct.
    pub forwarding_depth: usize,
    /// Double-sweep diameter estimate over the local component.
    pub estimated_diameter: usize,
    /// Total frame transmissions for one broadcast from the local member.
    pub per_send_bandwidth_multiplier: usize,
    /// Highest forwarding load at one member.
    pub max_forwarding_load: usize,
    /// Members other than the local one with a reachable route.
    pub reachable_members: usize,
    /// Members other than the local one without a bounded route.
    pub unreachable_members: usize,
    /// Frames one broadcast asks each forwarding member to relay.
    pub per_member_forwarding_load: BTreeMap<MemberId, usize>,
}

/// Deterministic bounded topology for one local member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyPlan {
    local: MemberId,
    policy: TopologyPolicy,
    members: Vec<MemberId>,
    available: BTreeSet<MemberId>,
    adjacency: BTreeMap<MemberId, Vec<MemberId>>,
    routes: BTreeMap<MemberId, Route>,
    metrics: TopologyMetrics,
}

impl TopologyPlan {
    /// Plan a topology for `local` over `members`.
    ///
    /// Members are sorted and deduplicated by rejection, so the result does
    /// not depend on input order. `local` must be one of `members`.
    pub fn build(
        local: MemberId,
        members: &[MemberId],
        policy: TopologyPolicy,
    ) -> Result<Self, TopologyError> {
        policy.validate()?;
        if members.is_empty() {
            return Err(TopologyError::NoMembers);
        }
        if members.len() > ABSOLUTE_MAX_MEMBERS {
            return Err(TopologyError::TooManyMembers {
                count: members.len(),
                max: ABSOLUTE_MAX_MEMBERS,
            });
        }
        let mut sorted = members.to_vec();
        sorted.sort_unstable();
        for pair in sorted.windows(2) {
            if pair[0] == pair[1] {
                return Err(TopologyError::DuplicateMember(pair[0]));
            }
        }
        if sorted.binary_search(&local).is_err() {
            return Err(TopologyError::LocalNotMember(local));
        }
        let available = sorted.iter().copied().collect();
        let mut plan = Self {
            local,
            policy,
            members: sorted,
            available,
            adjacency: BTreeMap::new(),
            routes: BTreeMap::new(),
            metrics: TopologyMetrics::default(),
        };
        plan.rebuild();
        Ok(plan)
    }

    /// Local member this plan routes from.
    pub fn local(&self) -> MemberId {
        self.local
    }

    /// Policy the plan was built with.
    pub fn policy(&self) -> TopologyPolicy {
        self.policy
    }

    /// Every member, including unavailable ones, in sorted order.
    pub fn members(&self) -> impl Iterator<Item = MemberId> + '_ {
        self.members.iter().copied()
    }

    /// Number of members in the plan.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Whether `member` is currently available.
    pub fn is_available(&self, member: MemberId) -> bool {
        self.available.contains(&member)
    }

    /// Available members in sorted order.
    pub fn available_members(&self) -> impl Iterator<Item = MemberId> + '_ {
        self.available.iter().copied()
    }

    /// Direct peers of `member`, or an empty slice for an unknown member.
    pub fn neighbors(&self, member: MemberId) -> &[MemberId] {
        self.adjacency.get(&member).map_or(&[], Vec::as_slice)
    }

    /// Number of direct links at `member`.
    pub fn degree(&self, member: MemberId) -> usize {
        self.neighbors(member).len()
    }

    /// Route from the local member to `member`, if `member` is in the plan.
    pub fn route(&self, member: MemberId) -> Option<Route> {
        self.routes.get(&member).copied()
    }

    /// Explicit delivery class for `member`, if it is reachable.
    pub fn delivery_class(&self, member: MemberId) -> Option<DeliveryClass> {
        self.route(member)?.delivery_class()
    }

    /// Metrics of the current plan.
    pub fn metrics(&self) -> TopologyMetrics {
        self.metrics.clone()
    }

    /// Include or exclude `member` and rebuild adjacency, routes and metrics.
    ///
    /// Returns whether availability changed. Excluding a member never
    /// reroutes through an unbounded path: the rebuild keeps the same hop,
    /// depth, child and connection bounds, and routes that cannot be
    /// re-established become [`Route::Unreachable`]. The local member must stay
    /// available.
    pub fn update_availability(
        &mut self,
        member: MemberId,
        available: bool,
    ) -> Result<bool, TopologyError> {
        if member == self.local && !available {
            return Err(TopologyError::LocalMustStayAvailable(member));
        }
        if self.members.binary_search(&member).is_err() {
            return Err(TopologyError::UnknownMember(member));
        }
        let changed = if available {
            self.available.insert(member)
        } else {
            self.available.remove(&member)
        };
        if changed {
            self.rebuild();
        }
        Ok(changed)
    }

    fn rebuild(&mut self) {
        self.adjacency = self.build_adjacency();
        let (routes, load) = self.build_routes();
        self.routes = routes;
        self.metrics = self.compute_metrics(&load);
    }

    fn build_adjacency(&self) -> BTreeMap<MemberId, Vec<MemberId>> {
        let active: Vec<MemberId> = self
            .members
            .iter()
            .copied()
            .filter(|member| self.available.contains(member))
            .collect();
        let mut adjacency: BTreeMap<MemberId, Vec<MemberId>> =
            active.iter().map(|member| (*member, Vec::new())).collect();
        match self.policy.kind {
            TopologyKind::DirectFanout => self.build_direct_fanout(&active, &mut adjacency),
            TopologyKind::ManagedPool => self.build_managed_pool(&active, &mut adjacency),
            TopologyKind::Tree => self.build_tree(&active, &mut adjacency, false),
            TopologyKind::Hierarchical => self.build_tree(&active, &mut adjacency, true),
        }
        for neighbors in adjacency.values_mut() {
            neighbors.sort_unstable();
            neighbors.dedup();
        }
        adjacency
    }

    fn build_direct_fanout(
        &self,
        active: &[MemberId],
        adjacency: &mut BTreeMap<MemberId, Vec<MemberId>>,
    ) {
        let mut edges = count_edges(adjacency);
        for &peer in active
            .iter()
            .filter(|member| **member != self.local)
            .take(self.policy.max_direct_peers)
        {
            if edges >= self.policy.max_connections {
                break;
            }
            add_edge(
                adjacency,
                &mut edges,
                self.policy.max_connections,
                self.local,
                peer,
            );
        }
    }

    fn build_managed_pool(
        &self,
        active: &[MemberId],
        adjacency: &mut BTreeMap<MemberId, Vec<MemberId>>,
    ) {
        let n = active.len();
        if n < 2 {
            return;
        }
        let mut edges = count_edges(adjacency);
        // The base ring keeps every available member connected.
        for (index, &member) in active.iter().enumerate() {
            let next = active[(index + 1) % n];
            add_edge(
                adjacency,
                &mut edges,
                self.policy.max_connections,
                member,
                next,
            );
        }
        // Deterministic chords fill the remaining degree budget.
        'chords: for offset in 2..n {
            for (index, &member) in active.iter().enumerate() {
                if edges >= self.policy.max_connections {
                    break 'chords;
                }
                let other = active[(index + offset) % n];
                let degree = adjacency.get(&member).map_or(0, Vec::len);
                let other_degree = adjacency.get(&other).map_or(0, Vec::len);
                if degree >= self.policy.max_direct_peers
                    || other_degree >= self.policy.max_direct_peers
                {
                    continue;
                }
                add_edge(
                    adjacency,
                    &mut edges,
                    self.policy.max_connections,
                    member,
                    other,
                );
            }
        }
    }

    fn build_tree(
        &self,
        active: &[MemberId],
        adjacency: &mut BTreeMap<MemberId, Vec<MemberId>>,
        with_siblings: bool,
    ) {
        let Some(&root) = active.first() else {
            return;
        };
        let mut edges = count_edges(adjacency);
        let mut depth = BTreeMap::from([(root, 0)]);
        let mut children: BTreeMap<MemberId, Vec<MemberId>> = BTreeMap::new();
        let mut queue = VecDeque::from([root]);

        for member in active.iter().copied().skip(1) {
            let mut placed = false;
            while let Some(&parent) = queue.front() {
                let parent_depth = depth[&parent];
                let child_count = children.get(&parent).map_or(0, Vec::len);
                let degree = adjacency.get(&parent).map_or(0, Vec::len);
                if parent_depth >= self.policy.max_depth
                    || child_count >= self.policy.max_children
                    || (with_siblings && degree >= self.policy.max_direct_peers)
                {
                    queue.pop_front();
                    continue;
                }
                if edges >= self.policy.max_connections {
                    break;
                }
                add_edge(
                    adjacency,
                    &mut edges,
                    self.policy.max_connections,
                    parent,
                    member,
                );
                depth.insert(member, parent_depth + 1);
                children.entry(parent).or_default().push(member);
                queue.push_back(member);
                placed = true;
                break;
            }
            if !placed {
                break;
            }
        }

        if !with_siblings {
            return;
        }
        // Sibling links widen each hierarchy level without breaking the
        // depth or child bounds of the tree backbone.
        for kids in children.values() {
            for (index, &member) in kids.iter().enumerate() {
                for &sibling in &kids[index + 1..] {
                    if edges >= self.policy.max_connections {
                        return;
                    }
                    let degree = adjacency.get(&member).map_or(0, Vec::len);
                    let sibling_degree = adjacency.get(&sibling).map_or(0, Vec::len);
                    if degree >= self.policy.max_direct_peers
                        || sibling_degree >= self.policy.max_direct_peers
                    {
                        continue;
                    }
                    add_edge(
                        adjacency,
                        &mut edges,
                        self.policy.max_connections,
                        member,
                        sibling,
                    );
                }
            }
        }
    }

    fn build_routes(&self) -> (BTreeMap<MemberId, Route>, BTreeMap<MemberId, usize>) {
        let mut parents: BTreeMap<MemberId, MemberId> = BTreeMap::new();
        let mut depths = BTreeMap::from([(self.local, 0)]);
        let mut frontier = VecDeque::from([self.local]);
        while let Some(current) = frontier.pop_front() {
            let depth = depths[&current];
            if depth >= self.policy.max_forwarding_hops {
                continue;
            }
            for &next in self.neighbors(current) {
                if depths.contains_key(&next) {
                    continue;
                }
                depths.insert(next, depth + 1);
                parents.insert(next, current);
                frontier.push_back(next);
            }
        }

        let direct: &[MemberId] = self.neighbors(self.local);
        let mut routes = BTreeMap::new();
        for &member in &self.members {
            let route = if member == self.local || direct.contains(&member) {
                Route::Direct
            } else if let Some(&hops) = depths.get(&member) {
                Route::Via {
                    next_hop: first_hop(member, self.local, &parents),
                    hops,
                }
            } else {
                Route::Unreachable
            };
            routes.insert(member, route);
        }

        let mut load: BTreeMap<MemberId, usize> = BTreeMap::new();
        for (&destination, route) in &routes {
            if !matches!(route, Route::Via { .. }) {
                continue;
            }
            let mut current = destination;
            while let Some(&parent) = parents.get(&current) {
                if parent == self.local {
                    break;
                }
                *load.entry(parent).or_insert(0) += 1;
                current = parent;
            }
        }
        (routes, load)
    }

    fn compute_metrics(&self, load: &BTreeMap<MemberId, usize>) -> TopologyMetrics {
        let connections = self.adjacency.values().map(Vec::len).sum::<usize>() / 2;
        let max_degree = self.adjacency.values().map(Vec::len).max().unwrap_or(0);
        let mut forwarding_depth = 0;
        let mut per_send_bandwidth_multiplier = 0;
        let mut reachable_members = 0;
        for (&member, route) in &self.routes {
            if member == self.local {
                continue;
            }
            match route {
                Route::Direct => {
                    reachable_members += 1;
                    per_send_bandwidth_multiplier += 1;
                    forwarding_depth = forwarding_depth.max(1);
                }
                Route::Via { hops, .. } => {
                    reachable_members += 1;
                    per_send_bandwidth_multiplier += hops;
                    forwarding_depth = forwarding_depth.max(*hops);
                }
                Route::Unreachable => {}
            }
        }
        let max_forwarding_load = load.values().copied().max().unwrap_or(0);
        TopologyMetrics {
            members: self.members.len(),
            available_members: self.available.len(),
            connections,
            max_degree,
            forwarding_depth,
            estimated_diameter: self.estimate_diameter(),
            per_send_bandwidth_multiplier,
            max_forwarding_load,
            reachable_members,
            unreachable_members: self.members.len() - 1 - reachable_members,
            per_member_forwarding_load: load.clone(),
        }
    }

    /// Double-sweep estimate. Exact for trees, a lower bound in general, and
    /// limited to the local member's component.
    fn estimate_diameter(&self) -> usize {
        let (farthest, _) = self.bfs_farthest(self.local);
        self.bfs_farthest(farthest).1
    }

    fn bfs_farthest(&self, start: MemberId) -> (MemberId, usize) {
        let mut seen = BTreeSet::from([start]);
        let mut queue = VecDeque::from([(start, 0)]);
        let mut best = (start, 0);
        while let Some((node, distance)) = queue.pop_front() {
            if distance > best.1 {
                best = (node, distance);
            }
            for &next in self.neighbors(node) {
                if seen.insert(next) {
                    queue.push_back((next, distance + 1));
                }
            }
        }
        best
    }
}

fn first_hop(
    destination: MemberId,
    local: MemberId,
    parents: &BTreeMap<MemberId, MemberId>,
) -> MemberId {
    let mut current = destination;
    while let Some(&parent) = parents.get(&current) {
        if parent == local {
            break;
        }
        current = parent;
    }
    current
}

fn count_edges(adjacency: &BTreeMap<MemberId, Vec<MemberId>>) -> usize {
    adjacency.values().map(Vec::len).sum::<usize>() / 2
}

fn add_edge(
    adjacency: &mut BTreeMap<MemberId, Vec<MemberId>>,
    edges: &mut usize,
    max_edges: usize,
    a: MemberId,
    b: MemberId,
) -> bool {
    if a == b || *edges >= max_edges {
        return false;
    }
    if adjacency
        .get(&a)
        .is_some_and(|neighbors| neighbors.contains(&b))
    {
        return false;
    }
    adjacency.entry(a).or_default().push(b);
    adjacency.entry(b).or_default().push(a);
    *edges += 1;
    true
}

/// Policy for the experimental in-memory forwarding harness.
///
/// Disabled by default ([`Self::DISABLED`]). Enabling it never makes
/// forwarding secure: see the module documentation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForwardingPolicy {
    enabled: bool,
    max_hops: usize,
    max_queue: usize,
}

impl ForwardingPolicy {
    /// Forwarding off; no hop or queue bound applies.
    pub const DISABLED: Self = Self {
        enabled: false,
        max_hops: 0,
        max_queue: 0,
    };

    /// Forwarding on with explicit bounds.
    pub const fn enabled(max_hops: usize, max_queue: usize) -> Self {
        Self {
            enabled: true,
            max_hops,
            max_queue,
        }
    }

    /// Whether forwarding is allowed.
    pub const fn is_enabled(self) -> bool {
        self.enabled
    }

    /// Maximum hops a frame may travel before it is no longer forwarded.
    pub const fn max_hops(self) -> usize {
        self.max_hops
    }

    /// Maximum queued frames.
    pub const fn max_queue(self) -> usize {
        self.max_queue
    }

    /// Validate the bounds when forwarding is enabled.
    pub fn validate(self) -> Result<(), TopologyError> {
        if !self.enabled {
            return Ok(());
        }
        check_bound(
            self.max_hops,
            ABSOLUTE_MAX_FORWARDING_HOPS,
            TopologyError::ZeroForwardingHops,
            |requested, absolute| TopologyError::ForwardingHopsTooLarge {
                requested,
                absolute,
            },
        )?;
        check_bound(
            self.max_queue,
            ABSOLUTE_MAX_QUEUE,
            TopologyError::ZeroQueueLimit,
            |requested, absolute| TopologyError::QueueLimitTooLarge {
                requested,
                absolute,
            },
        )
    }
}

/// One frame waiting at a member to be forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardFrame {
    /// Member the frame is forwarded to.
    pub destination: MemberId,
    /// Links the frame already travelled.
    pub hops: usize,
    /// Opaque frame bytes.
    pub frame: Vec<u8>,
}

impl ForwardFrame {
    /// Build a frame with its already travelled hop count.
    pub fn new(destination: MemberId, hops: usize, frame: Vec<u8>) -> Self {
        Self {
            destination,
            hops,
            frame,
        }
    }
}

/// Bounded queue of frames one member would forward.
///
/// This is the forwarding abstraction for the in-memory harness. It never
/// sends anything itself and is not a [`GroupTransport`](crate::GroupTransport)
/// implementation, so the direct-only transport contract is unchanged.
#[derive(Debug)]
pub struct ForwardingQueue {
    policy: ForwardingPolicy,
    pending: VecDeque<ForwardFrame>,
}

impl ForwardingQueue {
    /// Create an empty queue; the policy is validated when forwarding is on.
    pub fn new(policy: ForwardingPolicy) -> Result<Self, TopologyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            pending: VecDeque::new(),
        })
    }

    /// Policy of this queue.
    pub fn policy(&self) -> ForwardingPolicy {
        self.policy
    }

    /// Queued frames.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Queue one frame, enforcing the policy bounds.
    ///
    /// A frame is rejected when forwarding is disabled, when it exceeds the
    /// harness frame bound, when forwarding it would exceed `max_hops`, or
    /// when the queue is full.
    pub fn enqueue(&mut self, frame: ForwardFrame) -> Result<(), ForwardingError> {
        if !self.policy.is_enabled() {
            return Err(ForwardingError::Disabled);
        }
        if frame.frame.len() > MAX_TRANSPORT_FRAME_BYTES {
            return Err(ForwardingError::FrameTooLarge {
                len: frame.frame.len(),
                max: MAX_TRANSPORT_FRAME_BYTES,
            });
        }
        if frame.hops >= self.policy.max_hops() {
            return Err(ForwardingError::HopLimitExceeded {
                hops: frame.hops,
                max: self.policy.max_hops(),
            });
        }
        if self.pending.len() >= self.policy.max_queue() {
            return Err(ForwardingError::QueueFull {
                max: self.policy.max_queue(),
            });
        }
        self.pending.push_back(frame);
        Ok(())
    }

    /// Take the next frame to forward.
    pub fn pop(&mut self) -> Option<ForwardFrame> {
        self.pending.pop_front()
    }
}

/// Why a frame was not queued for forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ForwardingError {
    /// Forwarding is disabled.
    #[error("forwarding is disabled")]
    Disabled,
    /// The frame exceeds the harness buffer bound.
    #[error("forwarding frame is {len} bytes, max {max}")]
    FrameTooLarge {
        /// Provided length.
        len: usize,
        /// Harness bound.
        max: usize,
    },
    /// Forwarding the frame would exceed the hop bound.
    #[error("frame already travelled {hops} hops, max {max}")]
    HopLimitExceeded {
        /// Hops already travelled.
        hops: usize,
        /// Configured bound.
        max: usize,
    },
    /// The forwarding queue is full.
    #[error("forwarding queue is full ({max} frames)")]
    QueueFull {
        /// Configured bound.
        max: usize,
    },
}

/// What a receiver can observe about a delivered frame.
///
/// This compares the claimed sender with the direct delivering peer. It is
/// not authentication: a forwarder can rewrite the claimed sender, and without
/// MLS there is no end-to-end identity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedDelivery {
    /// The delivering peer claims to be the sender.
    Direct,
    /// A different member delivered the frame.
    Forwarded {
        /// Peer that delivered the frame.
        via: MemberId,
        /// Sender claimed inside the frame.
        claimed_sender: MemberId,
    },
}

/// Classify a delivery by comparing claimed sender and delivering peer.
///
/// See [`ObservedDelivery`]: this is a consistency check, not authentication.
pub fn classify_delivery(delivered_by: MemberId, claimed_sender: MemberId) -> ObservedDelivery {
    if delivered_by == claimed_sender {
        ObservedDelivery::Direct
    } else {
        ObservedDelivery::Forwarded {
            via: delivered_by,
            claimed_sender,
        }
    }
}
