//! Topology planning and bounded forwarding harness tests.

use std::collections::{BTreeMap, VecDeque};

use vecspear_group::{
    classify_delivery, DeliveryClass, Epoch, ForwardFrame, ForwardingError, ForwardingPolicy,
    ForwardingQueue, GroupEnvelope, GroupId, GroupTransport, InMemoryDirectTransport, MemberId,
    ObservedDelivery, Route, TopologyError, TopologyKind, TopologyPlan, TopologyPolicy,
    ABSOLUTE_MAX_CHILDREN, ABSOLUTE_MAX_CONNECTIONS, ABSOLUTE_MAX_DEPTH, ABSOLUTE_MAX_DIRECT_PEERS,
    ABSOLUTE_MAX_FORWARDING_HOPS, ABSOLUTE_MAX_MEMBERS, ABSOLUTE_MAX_QUEUE, GROUP_ID_LEN,
    MAX_TRANSPORT_FRAME_BYTES,
};
use vecspear_identity::{DeviceId, DeviceKey};

const KINDS: [TopologyKind; 4] = [
    TopologyKind::DirectFanout,
    TopologyKind::ManagedPool,
    TopologyKind::Tree,
    TopologyKind::Hierarchical,
];

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn id(seed: u8) -> MemberId {
    MemberId::new(key(seed).device_id())
}

fn members(count: u8) -> Vec<MemberId> {
    (1..=count).map(id).collect()
}

fn policy(kind: TopologyKind) -> TopologyPolicy {
    TopologyPolicy::default_for(kind)
}

fn full_mesh_edges(members: usize) -> usize {
    members * (members - 1) / 2
}

/// Depth of the available tree backbone, measured from the smallest member.
fn tree_depth(plan: &TopologyPlan) -> usize {
    let Some(root) = plan.available_members().next() else {
        return 0;
    };
    let mut depths = BTreeMap::from([(root, 0)]);
    let mut queue = VecDeque::from([root]);
    let mut max = 0;
    while let Some(node) = queue.pop_front() {
        let depth = depths[&node];
        max = max.max(depth);
        for &next in plan.neighbors(node) {
            if let std::collections::btree_map::Entry::Vacant(entry) = depths.entry(next) {
                entry.insert(depth + 1);
                queue.push_back(next);
            }
        }
    }
    max
}

fn envelope(sender: MemberId, seq: u64, payload: &[u8]) -> Vec<u8> {
    GroupEnvelope::new(
        GroupId::from_bytes([0x11; GROUP_ID_LEN]),
        Epoch::INITIAL,
        sender,
        seq,
        payload.to_vec(),
    )
    .expect("valid envelope")
    .encode()
}

#[test]
fn default_policies_are_valid_for_every_kind() {
    for kind in KINDS {
        policy(kind).validate().unwrap();
    }
    assert_eq!(TopologyKind::default(), TopologyKind::Tree);
    assert_eq!(TopologyPolicy::default().kind, TopologyKind::Tree);
}

#[test]
fn zero_and_absurd_bounds_are_typed_errors() {
    let base = policy(TopologyKind::Tree);

    assert_eq!(
        TopologyPolicy {
            max_direct_peers: 0,
            ..base
        }
        .validate(),
        Err(TopologyError::ZeroDirectPeers)
    );
    assert_eq!(
        TopologyPolicy {
            max_direct_peers: ABSOLUTE_MAX_DIRECT_PEERS + 1,
            ..base
        }
        .validate(),
        Err(TopologyError::DirectPeersTooLarge {
            requested: ABSOLUTE_MAX_DIRECT_PEERS + 1,
            absolute: ABSOLUTE_MAX_DIRECT_PEERS,
        })
    );
    assert_eq!(
        TopologyPolicy {
            max_connections: 0,
            ..base
        }
        .validate(),
        Err(TopologyError::ZeroConnections)
    );
    assert_eq!(
        TopologyPolicy {
            max_connections: ABSOLUTE_MAX_CONNECTIONS + 1,
            ..base
        }
        .validate(),
        Err(TopologyError::ConnectionsTooLarge {
            requested: ABSOLUTE_MAX_CONNECTIONS + 1,
            absolute: ABSOLUTE_MAX_CONNECTIONS,
        })
    );
    assert_eq!(
        TopologyPolicy {
            max_children: 0,
            ..base
        }
        .validate(),
        Err(TopologyError::ZeroChildren)
    );
    assert_eq!(
        TopologyPolicy {
            max_children: ABSOLUTE_MAX_CHILDREN + 1,
            ..base
        }
        .validate(),
        Err(TopologyError::ChildrenTooLarge {
            requested: ABSOLUTE_MAX_CHILDREN + 1,
            absolute: ABSOLUTE_MAX_CHILDREN,
        })
    );
    assert_eq!(
        TopologyPolicy {
            max_depth: 0,
            ..base
        }
        .validate(),
        Err(TopologyError::ZeroDepth)
    );
    assert_eq!(
        TopologyPolicy {
            max_depth: ABSOLUTE_MAX_DEPTH + 1,
            ..base
        }
        .validate(),
        Err(TopologyError::DepthTooLarge {
            requested: ABSOLUTE_MAX_DEPTH + 1,
            absolute: ABSOLUTE_MAX_DEPTH,
        })
    );
    assert_eq!(
        TopologyPolicy {
            max_forwarding_hops: 0,
            ..base
        }
        .validate(),
        Err(TopologyError::ZeroForwardingHops)
    );
    assert_eq!(
        TopologyPolicy {
            max_forwarding_hops: ABSOLUTE_MAX_FORWARDING_HOPS + 1,
            ..base
        }
        .validate(),
        Err(TopologyError::ForwardingHopsTooLarge {
            requested: ABSOLUTE_MAX_FORWARDING_HOPS + 1,
            absolute: ABSOLUTE_MAX_FORWARDING_HOPS,
        })
    );
    assert_eq!(
        TopologyPolicy {
            max_queue: 0,
            ..base
        }
        .validate(),
        Err(TopologyError::ZeroQueueLimit)
    );
    assert_eq!(
        TopologyPolicy {
            max_queue: ABSOLUTE_MAX_QUEUE + 1,
            ..base
        }
        .validate(),
        Err(TopologyError::QueueLimitTooLarge {
            requested: ABSOLUTE_MAX_QUEUE + 1,
            absolute: ABSOLUTE_MAX_QUEUE,
        })
    );
    assert_eq!(
        TopologyPolicy {
            kind: TopologyKind::ManagedPool,
            max_direct_peers: 1,
            ..base
        }
        .validate(),
        Err(TopologyError::PoolDegreeTooSmall { requested: 1 })
    );
}

#[test]
fn bounds_hold_for_every_kind() {
    let members = members(12);
    for kind in KINDS {
        let policy = policy(kind);
        let plan = TopologyPlan::build(id(1), &members, policy).unwrap();
        let metrics = plan.metrics();
        assert_eq!(metrics.members, 12);
        assert_eq!(metrics.available_members, 12);
        assert!(metrics.connections <= policy.max_connections);
        assert_eq!(
            metrics.reachable_members + metrics.unreachable_members,
            members.len() - 1
        );
        for member in plan.members() {
            assert!(plan.degree(member) < members.len());
            let route = plan.route(member).expect("a route for every member");
            assert_eq!(plan.delivery_class(member), route.delivery_class());
        }
        match kind {
            TopologyKind::DirectFanout => {
                assert!(plan.degree(id(1)) <= policy.max_direct_peers);
            }
            TopologyKind::ManagedPool => {
                for member in plan.members() {
                    assert!(plan.degree(member) <= policy.max_direct_peers);
                }
            }
            TopologyKind::Tree | TopologyKind::Hierarchical => {
                assert!(tree_depth(&plan) <= policy.max_depth);
            }
        }
        if kind == TopologyKind::Tree {
            assert!(metrics.max_degree <= policy.max_children + 1);
        }
        if kind == TopologyKind::Hierarchical {
            assert!(metrics.max_degree <= policy.max_direct_peers);
        }
    }
}

#[test]
fn no_implicit_full_mesh() {
    let members = members(50);
    let mesh = full_mesh_edges(members.len());
    for kind in [
        TopologyKind::ManagedPool,
        TopologyKind::Tree,
        TopologyKind::Hierarchical,
    ] {
        let plan = TopologyPlan::build(id(1), &members, policy(kind)).unwrap();
        let metrics = plan.metrics();
        assert!(
            metrics.connections < mesh,
            "{kind:?} built {} edges, full mesh is {mesh}",
            metrics.connections
        );
        assert!(metrics.max_degree < members.len() - 1);
    }

    let fanout_policy = TopologyPolicy {
        max_direct_peers: 3,
        ..policy(TopologyKind::DirectFanout)
    };
    let plan = TopologyPlan::build(id(1), &members, fanout_policy).unwrap();
    assert_eq!(plan.metrics().connections, 3);
    assert_eq!(plan.degree(id(1)), 3);
    let direct: Vec<MemberId> = plan.members().filter(|m| *m != id(1)).take(3).collect();
    for member in &direct {
        assert_eq!(plan.route(*member), Some(Route::Direct));
    }
    let outside = plan
        .members()
        .find(|m| *m != id(1) && !direct.contains(m))
        .unwrap();
    assert_eq!(plan.route(outside), Some(Route::Unreachable));
}

#[test]
fn plan_is_deterministic() {
    let members = members(20);
    for kind in KINDS {
        let policy = policy(kind);
        let forward = TopologyPlan::build(id(3), &members, policy).unwrap();
        let reversed: Vec<MemberId> = members.iter().rev().copied().collect();
        let backward = TopologyPlan::build(id(3), &reversed, policy).unwrap();
        assert_eq!(forward, backward, "{kind:?} depends on input order");

        let mut left = forward.clone();
        let mut right = backward;
        assert!(left.update_availability(id(5), false).unwrap());
        assert!(right.update_availability(id(5), false).unwrap());
        assert_eq!(left, right, "{kind:?} rebuild is not deterministic");
    }
}

#[test]
fn tree_respects_depth_and_children() {
    let members = members(50);
    let policy = TopologyPolicy {
        kind: TopologyKind::Tree,
        max_children: 3,
        max_depth: 4,
        max_connections: 1000,
        ..policy(TopologyKind::Tree)
    };
    let plan = TopologyPlan::build(id(1), &members, policy).unwrap();
    assert!(tree_depth(&plan) <= policy.max_depth);
    assert!(plan.metrics().max_degree <= policy.max_children + 1);
    assert_eq!(plan.metrics().connections, members.len() - 1);
    // 1 + 3 + 9 + 27 + 81 slots hold all 50 members.
    assert_eq!(plan.metrics().reachable_members, members.len() - 1);
    assert_eq!(plan.metrics().unreachable_members, 0);

    // A depth cap that cannot hold everyone leaves the rest isolated instead
    // of overfilling one node.
    let tight = TopologyPolicy {
        max_children: 2,
        max_depth: 2,
        ..policy
    };
    let plan = TopologyPlan::build(id(1), &members, tight).unwrap();
    assert!(tree_depth(&plan) <= tight.max_depth);
    assert_eq!(plan.metrics().connections, 6); // 1 + 2 + 4 nodes, 6 edges
    assert!(plan.metrics().unreachable_members > 0);
}

#[test]
fn route_and_bandwidth_metrics() {
    let members = members(10);
    let fanout = TopologyPlan::build(
        id(1),
        &members,
        TopologyPolicy {
            max_direct_peers: 3,
            ..policy(TopologyKind::DirectFanout)
        },
    )
    .unwrap();
    let metrics = fanout.metrics();
    assert_eq!(metrics.reachable_members, 3);
    assert_eq!(metrics.unreachable_members, 6);
    assert_eq!(metrics.forwarding_depth, 1);
    assert_eq!(metrics.per_send_bandwidth_multiplier, 3);
    assert_eq!(metrics.max_forwarding_load, 0);
    assert_eq!(fanout.route(id(1)), Some(Route::Direct));

    // The largest member is a leaf, so a tree send from it must climb first.
    let members_sorted: Vec<MemberId> = {
        let mut sorted = members.clone();
        sorted.sort();
        sorted
    };
    let local = *members_sorted.last().unwrap();
    let tree_policy = TopologyPolicy {
        max_children: 3,
        max_depth: 8,
        ..policy(TopologyKind::Tree)
    };
    let plan = TopologyPlan::build(local, &members, tree_policy).unwrap();
    let metrics = plan.metrics();
    assert_eq!(metrics.reachable_members, 9);
    assert!(metrics.max_forwarding_load > 0);
    assert!(metrics.forwarding_depth >= 2);
    assert!(metrics.per_send_bandwidth_multiplier > 9);

    let mut expected_bandwidth = 0;
    let mut expected_load = 0;
    for member in plan.members().filter(|member| *member != local) {
        match plan.route(member).unwrap() {
            Route::Direct => expected_bandwidth += 1,
            Route::Via { hops, .. } => {
                expected_bandwidth += hops;
                expected_load += hops - 1;
            }
            Route::Unreachable => {}
        }
    }
    assert_eq!(metrics.per_send_bandwidth_multiplier, expected_bandwidth);
    assert_eq!(
        metrics.per_member_forwarding_load.values().sum::<usize>(),
        expected_load
    );
    assert_eq!(
        metrics.max_forwarding_load,
        metrics
            .per_member_forwarding_load
            .values()
            .copied()
            .max()
            .unwrap()
    );

    let forwarded = plan
        .members()
        .find(|member| matches!(plan.route(*member), Some(Route::Via { .. })))
        .unwrap();
    let Route::Via { next_hop, hops } = plan.route(forwarded).unwrap() else {
        unreachable!()
    };
    assert_eq!(
        plan.delivery_class(forwarded),
        Some(DeliveryClass::MemberForwarded {
            via: next_hop,
            hops,
        })
    );
}

#[test]
fn unavailable_members_are_excluded() {
    let members = members(10);
    let mut plan = TopologyPlan::build(id(1), &members, policy(TopologyKind::Tree)).unwrap();
    assert!(plan.is_available(id(5)));
    assert!(plan.update_availability(id(5), false).unwrap());
    assert!(!plan.is_available(id(5)));
    assert_eq!(plan.degree(id(5)), 0);
    assert_eq!(plan.route(id(5)), Some(Route::Unreachable));
    for member in plan.available_members() {
        assert!(!plan.neighbors(member).contains(&id(5)));
    }
    assert!(!plan.update_availability(id(5), false).unwrap());

    assert_eq!(
        plan.update_availability(id(1), false),
        Err(TopologyError::LocalMustStayAvailable(id(1)))
    );
    assert_eq!(
        plan.update_availability(id(11), false),
        Err(TopologyError::UnknownMember(id(11)))
    );

    // Removing every other member leaves no route and no connection.
    for member in members.iter().copied().filter(|m| *m != id(1)) {
        plan.update_availability(member, false).unwrap();
    }
    assert_eq!(plan.metrics().connections, 0);
    for member in plan.members().filter(|m| *m != id(1)) {
        assert_eq!(plan.route(member), Some(Route::Unreachable));
    }

    // Availability can be restored and rebuilds inside the same bounds.
    assert!(plan.update_availability(id(5), true).unwrap());
    assert!(plan.is_available(id(5)));
    assert!(plan.degree(id(5)) <= 1);
}

#[test]
fn invalid_member_lists_are_typed() {
    assert_eq!(
        TopologyPlan::build(id(1), &[], policy(TopologyKind::Tree)),
        Err(TopologyError::NoMembers)
    );
    assert_eq!(
        TopologyPlan::build(id(3), &members(2), policy(TopologyKind::Tree)),
        Err(TopologyError::LocalNotMember(id(3)))
    );
    assert_eq!(
        TopologyPlan::build(id(1), &[id(1), id(1)], policy(TopologyKind::Tree)),
        Err(TopologyError::DuplicateMember(id(1)))
    );

    let too_many: Vec<MemberId> = (0..=ABSOLUTE_MAX_MEMBERS)
        .map(|index| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
            MemberId::new(DeviceId::from_public_key(&bytes))
        })
        .collect();
    assert_eq!(
        TopologyPlan::build(id(1), &too_many, policy(TopologyKind::Tree)),
        Err(TopologyError::TooManyMembers {
            count: ABSOLUTE_MAX_MEMBERS + 1,
            max: ABSOLUTE_MAX_MEMBERS,
        })
    );
}

#[test]
fn forwarding_is_disabled_by_default() {
    let policy = ForwardingPolicy::default();
    assert!(!policy.is_enabled());
    assert_eq!(policy, ForwardingPolicy::DISABLED);
    policy.validate().unwrap();

    let mut queue = ForwardingQueue::new(policy).unwrap();
    assert!(queue.is_empty());
    assert_eq!(queue.len(), 0);
    assert_eq!(
        queue.enqueue(ForwardFrame::new(id(2), 0, b"x".to_vec())),
        Err(ForwardingError::Disabled)
    );
    assert!(queue.pop().is_none());
}

#[test]
fn forwarding_enforces_hop_limit() {
    let policy = ForwardingPolicy::enabled(2, 4);
    let mut queue = ForwardingQueue::new(policy).unwrap();
    assert!(queue
        .enqueue(ForwardFrame::new(id(2), 1, b"x".to_vec()))
        .is_ok());
    assert_eq!(
        queue.enqueue(ForwardFrame::new(id(2), 2, b"x".to_vec())),
        Err(ForwardingError::HopLimitExceeded { hops: 2, max: 2 })
    );
    assert_eq!(
        ForwardingPolicy::enabled(0, 4).validate(),
        Err(TopologyError::ZeroForwardingHops)
    );
    assert_eq!(
        ForwardingPolicy::enabled(ABSOLUTE_MAX_FORWARDING_HOPS + 1, 4).validate(),
        Err(TopologyError::ForwardingHopsTooLarge {
            requested: ABSOLUTE_MAX_FORWARDING_HOPS + 1,
            absolute: ABSOLUTE_MAX_FORWARDING_HOPS,
        })
    );
}

#[test]
fn forwarding_queue_is_bounded() {
    let mut queue = ForwardingQueue::new(ForwardingPolicy::enabled(4, 2)).unwrap();
    assert!(queue.enqueue(ForwardFrame::new(id(1), 0, vec![1])).is_ok());
    assert!(queue.enqueue(ForwardFrame::new(id(2), 0, vec![2])).is_ok());
    assert_eq!(queue.len(), 2);
    assert_eq!(
        queue.enqueue(ForwardFrame::new(id(3), 0, vec![3])),
        Err(ForwardingError::QueueFull { max: 2 })
    );
    assert_eq!(queue.pop().unwrap().destination, id(1));
    assert!(queue.enqueue(ForwardFrame::new(id(3), 0, vec![3])).is_ok());

    let oversize = vec![0u8; MAX_TRANSPORT_FRAME_BYTES + 1];
    assert_eq!(
        queue.enqueue(ForwardFrame::new(id(4), 0, oversize)),
        Err(ForwardingError::FrameTooLarge {
            len: MAX_TRANSPORT_FRAME_BYTES + 1,
            max: MAX_TRANSPORT_FRAME_BYTES,
        })
    );

    assert_eq!(
        ForwardingPolicy::enabled(4, 0).validate(),
        Err(TopologyError::ZeroQueueLimit)
    );
    assert_eq!(
        ForwardingPolicy::enabled(4, ABSOLUTE_MAX_QUEUE + 1).validate(),
        Err(TopologyError::QueueLimitTooLarge {
            requested: ABSOLUTE_MAX_QUEUE + 1,
            absolute: ABSOLUTE_MAX_QUEUE,
        })
    );
}

#[test]
fn direct_and_forwarded_delivery_are_distinguished() {
    let mut links = InMemoryDirectTransport::mesh(&[id(1), id(2), id(3)])
        .unwrap()
        .into_iter();
    let mut a = links.next().unwrap();
    let mut b = links.next().unwrap();
    let mut c = links.next().unwrap();

    let frame = envelope(id(1), 1, b"hello");
    a.send_direct(id(3), &frame).unwrap();
    let (from, received) = c.receive_direct().unwrap();
    assert_eq!(from, id(1));
    let claimed = GroupEnvelope::decode(&received).unwrap().sender();
    assert_eq!(classify_delivery(from, claimed), ObservedDelivery::Direct);

    // B receives A's frame and relays it to C over its own direct link.
    a.send_direct(id(2), &frame).unwrap();
    let (from, received) = b.receive_direct().unwrap();
    assert_eq!(from, id(1));

    let mut queue = ForwardingQueue::new(ForwardingPolicy::enabled(2, 8)).unwrap();
    queue
        .enqueue(ForwardFrame::new(id(3), 1, received))
        .unwrap();
    let forwarding = queue.pop().unwrap();
    b.send_direct(forwarding.destination, &forwarding.frame)
        .unwrap();

    let (from, received) = c.receive_direct().unwrap();
    assert_eq!(from, id(2));
    let claimed = GroupEnvelope::decode(&received).unwrap().sender();
    assert_eq!(claimed, id(1));
    assert_eq!(
        classify_delivery(from, claimed),
        ObservedDelivery::Forwarded {
            via: id(2),
            claimed_sender: id(1),
        }
    );
}

#[test]
fn scaling_fifty_members_stays_far_below_full_mesh() {
    let members = members(50);
    let mesh = full_mesh_edges(members.len());
    assert_eq!(mesh, 1225);

    for kind in [
        TopologyKind::ManagedPool,
        TopologyKind::Tree,
        TopologyKind::Hierarchical,
    ] {
        let policy = policy(kind);
        let plan = TopologyPlan::build(id(1), &members, policy).unwrap();
        let metrics = plan.metrics();
        assert!(
            metrics.connections * 4 < mesh,
            "{kind:?}: {} edges vs {mesh}",
            metrics.connections
        );
        assert!(metrics.max_degree < members.len() - 1);
        assert!(
            metrics.per_send_bandwidth_multiplier
                <= (members.len() - 1) * policy.max_forwarding_hops
        );
        for member in plan.members() {
            match plan.route(member).unwrap() {
                Route::Direct => {}
                Route::Via { hops, .. } => assert!(hops <= policy.max_forwarding_hops),
                Route::Unreachable => {}
            }
        }
        assert!(metrics.reachable_members >= 25, "{kind:?}");
    }

    let tree = TopologyPlan::build(id(1), &members, policy(TopologyKind::Tree)).unwrap();
    assert_eq!(tree.metrics().connections, members.len() - 1);
    assert_eq!(tree.metrics().reachable_members, members.len() - 1);

    let hierarchical =
        TopologyPlan::build(id(1), &members, policy(TopologyKind::Hierarchical)).unwrap();
    assert!(hierarchical.metrics().connections > tree.metrics().connections);
    assert!(hierarchical.metrics().connections < mesh);
}
