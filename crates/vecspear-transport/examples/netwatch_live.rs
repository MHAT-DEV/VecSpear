//! Poll the platform network watcher for a bounded time.
//!
//! Prints event labels and counts only, never addresses, so the output is safe
//! to paste into a lab report. Intended for the Linux namespace lab:
//!
//! ```text
//! ip netns exec vs-lab cargo run -p vecspear-transport --example netwatch_live
//! # in another shell of the same namespace:
//! ip link add vsa type veth peer name vsb
//! ip link set vsa up
//! ip addr add 10.99.0.1/24 dev vsa
//! ip link set vsa down
//! ip link del vsa
//! ```

use std::time::{Duration, Instant};

use vecspear_transport::{NetworkEvent, NetworkEventSource, PlatformNetworkWatcher};

fn main() {
    let mut watcher = PlatformNetworkWatcher::open();
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut seen = 0u32;
    while Instant::now() < deadline && seen < 32 {
        match watcher.poll_network_event() {
            Ok(Some(event)) => {
                seen += 1;
                match event {
                    NetworkEvent::InterfaceUp { .. } => println!("event interface-up"),
                    NetworkEvent::InterfaceDown { .. } => println!("event interface-down"),
                    NetworkEvent::AddressAdded { .. } => println!("event address-added"),
                    NetworkEvent::AddressRemoved { .. } => println!("event address-removed"),
                    NetworkEvent::AvailabilityChanged { available } => {
                        println!("event availability available={available}")
                    }
                    NetworkEvent::PathDegraded { reason } => {
                        println!("event path-degraded reason={}", reason.as_str())
                    }
                    NetworkEvent::Resynchronized {
                        interfaces,
                        addresses,
                    } => println!(
                        "event resynchronized interfaces={interfaces} addresses={addresses}"
                    ),
                }
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(error) => {
                println!("error {error}");
                if matches!(
                    error,
                    vecspear_transport::NetworkEventError::LostEvents { .. }
                ) && watcher.resync().is_ok()
                {
                    continue;
                }
                return;
            }
        }
    }
    println!("done events={seen}");
}
