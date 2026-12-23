//! Plan a small group under every topology kind and print the metrics.
//!
//! Planning only: no cryptography, no sockets, no group encryption. See
//! `vecspear_group::topology` for the bounds and the forwarding caveats.

use vecspear_group::{MemberId, TopologyKind, TopologyPlan, TopologyPolicy};
use vecspear_identity::DeviceKey;

fn id(seed: u8) -> MemberId {
    MemberId::new(DeviceKey::from_seed(&[seed; 32]).device_id())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let members: Vec<MemberId> = (1..=12).map(id).collect();
    let local = members[0];

    for kind in [
        TopologyKind::DirectFanout,
        TopologyKind::ManagedPool,
        TopologyKind::Tree,
        TopologyKind::Hierarchical,
    ] {
        let policy = TopologyPolicy::default_for(kind);
        let plan = TopologyPlan::build(local, &members, policy)?;
        let metrics = plan.metrics();
        println!(
            "{kind:?}: connections={} max_degree={} forwarding_depth={} \
             estimated_diameter={} bandwidth_multiplier={} max_forwarding_load={} \
             reachable={} unreachable={}",
            metrics.connections,
            metrics.max_degree,
            metrics.forwarding_depth,
            metrics.estimated_diameter,
            metrics.per_send_bandwidth_multiplier,
            metrics.max_forwarding_load,
            metrics.reachable_members,
            metrics.unreachable_members,
        );
    }

    Ok(())
}
