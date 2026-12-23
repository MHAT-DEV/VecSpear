//! Peer discovery: record validation, directory semantics, TTL, capacity,
//! events, lag recovery and concurrency.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::broadcast::error::TryRecvError;
use vecspear_connectivity::{
    DiscoveryError, DiscoveryOrigin, DiscoveryRecord, DiscoverySource, MemoryDiscoverySource,
    PeerDirectory, PeerEvent, UpsertOutcome, EVENT_BUFFER, MAX_RECORD_ADDRESSES, MAX_RECORD_TTL,
    MAX_SERVICE_NAME_LEN,
};
use vecspear_identity::DeviceKey;

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn addr(host: u8, port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(192, 168, 1, host), port))
}

fn record(seed: u8, origin: DiscoveryOrigin, ttl: Duration) -> DiscoveryRecord {
    DiscoveryRecord::new(
        key(seed).public_key(),
        vec![addr(seed, 4000 + u16::from(seed))],
        Some("_vecspear._udp.local".to_string()),
        origin,
        ttl,
    )
    .expect("valid test record")
}

fn manual(seed: u8) -> DiscoveryRecord {
    record(seed, DiscoveryOrigin::Manual, Duration::from_secs(60))
}

fn discovered(seed: u8) -> DiscoveryRecord {
    record(seed, DiscoveryOrigin::Mdns, Duration::from_secs(30))
}

// ---------------------------------------------------------------- records

#[test]
fn record_keeps_bounded_metadata_and_is_never_verified() {
    let key = key(1);
    let record = DiscoveryRecord::new(
        key.public_key(),
        vec![addr(1, 4000), addr(1, 4000), addr(2, 4001)],
        Some("_vecspear._udp.local".to_string()),
        DiscoveryOrigin::Mdns,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(record.device_id(), key.device_id());
    assert_eq!(record.public_key(), key.public_key());
    // Duplicates are suppressed, order is preserved.
    assert_eq!(record.addresses(), &[addr(1, 4000), addr(2, 4001)]);
    assert_eq!(record.service_name(), Some("_vecspear._udp.local"));
    assert_eq!(record.origin(), DiscoveryOrigin::Mdns);
    assert_eq!(record.ttl(), Duration::from_secs(30));
    // Discovery is not authentication, ever.
    assert!(!record.verified());
}

#[test]
fn record_rejects_device_id_that_is_not_the_key_hash() {
    let a = key(1);
    let b = key(2);
    let err = DiscoveryRecord::from_parts(
        b.device_id(),
        a.public_key(),
        vec![addr(1, 4000)],
        None,
        DiscoveryOrigin::Mdns,
        Duration::from_secs(30),
    )
    .unwrap_err();
    assert_eq!(err, DiscoveryError::DeviceIdMismatch);
}

#[test]
fn record_rejects_unbounded_fields() {
    let key = key(1);
    let many: Vec<SocketAddr> = (0..=MAX_RECORD_ADDRESSES as u16)
        .map(|i| addr(1, 4000 + i))
        .collect();
    assert_eq!(many.len(), MAX_RECORD_ADDRESSES + 1);
    assert!(matches!(
        DiscoveryRecord::new(
            key.public_key(),
            many,
            None,
            DiscoveryOrigin::Mdns,
            Duration::from_secs(30)
        ),
        Err(DiscoveryError::TooManyAddresses {
            count,
            max: MAX_RECORD_ADDRESSES
        }) if count == MAX_RECORD_ADDRESSES + 1
    ));

    assert_eq!(
        DiscoveryRecord::new(
            key.public_key(),
            Vec::new(),
            None,
            DiscoveryOrigin::Mdns,
            Duration::from_secs(30)
        )
        .unwrap_err(),
        DiscoveryError::NoAddresses
    );

    for ttl in [Duration::ZERO, MAX_RECORD_TTL + Duration::from_secs(1)] {
        assert_eq!(
            DiscoveryRecord::new(
                key.public_key(),
                vec![addr(1, 4000)],
                None,
                DiscoveryOrigin::Mdns,
                ttl
            )
            .unwrap_err(),
            DiscoveryError::InvalidTtl
        );
    }
    assert!(DiscoveryRecord::new(
        key.public_key(),
        vec![addr(1, 4000)],
        None,
        DiscoveryOrigin::Mdns,
        MAX_RECORD_TTL
    )
    .is_ok());

    let longest = "a".repeat(MAX_SERVICE_NAME_LEN);
    assert!(DiscoveryRecord::new(
        key.public_key(),
        vec![addr(1, 4000)],
        Some(longest),
        DiscoveryOrigin::Mdns,
        Duration::from_secs(30)
    )
    .is_ok());
    for bad in [
        String::new(),
        "a".repeat(MAX_SERVICE_NAME_LEN + 1),
        "caf\u{e9}".to_string(),
        "with\ncontrol".to_string(),
    ] {
        assert_eq!(
            DiscoveryRecord::new(
                key.public_key(),
                vec![addr(1, 4000)],
                Some(bad),
                DiscoveryOrigin::Mdns,
                Duration::from_secs(30)
            )
            .unwrap_err(),
            DiscoveryError::InvalidServiceName
        );
    }
}

#[test]
fn record_rejects_non_dialable_addresses() {
    let key = key(1);
    for case in [
        "0.0.0.0:4000",
        "224.0.0.1:4000",
        "255.255.255.255:4000",
        "192.168.1.1:0",
        "[fe80::1]:4000",
    ] {
        let addr: SocketAddr = case.parse().unwrap();
        let err = DiscoveryRecord::new(
            key.public_key(),
            vec![addr],
            None,
            DiscoveryOrigin::Mdns,
            Duration::from_secs(30),
        )
        .unwrap_err();
        assert!(
            matches!(err, DiscoveryError::Address(_)),
            "{case} must be rejected, got {err}"
        );
    }
}

#[test]
fn loopback_is_manual_only() {
    let loopback: SocketAddr = "127.0.0.1:4000".parse().unwrap();
    assert!(DiscoveryRecord::new(
        key(1).public_key(),
        vec![loopback],
        None,
        DiscoveryOrigin::Manual,
        Duration::from_secs(30)
    )
    .is_ok());
    for origin in [DiscoveryOrigin::Mdns, DiscoveryOrigin::Other] {
        assert!(DiscoveryRecord::new(
            key(1).public_key(),
            vec![loopback],
            None,
            origin,
            Duration::from_secs(30)
        )
        .is_err());
    }
}

#[test]
fn origin_priority_is_explicit() {
    assert!(DiscoveryOrigin::Manual.priority() > DiscoveryOrigin::Mdns.priority());
    assert!(DiscoveryOrigin::Mdns.priority() > DiscoveryOrigin::Other.priority());
    assert!(DiscoveryOrigin::Manual.is_manual());
    assert!(!DiscoveryOrigin::Mdns.is_manual());
}

// -------------------------------------------------------------- directory

#[tokio::test]
async fn duplicate_device_id_is_suppressed_into_one_entry() {
    let directory = PeerDirectory::new();
    let now = Instant::now();
    let first = discovered(1);
    let second = DiscoveryRecord::new(
        key(1).public_key(),
        vec![addr(9, 5000)],
        Some("other-service".to_string()),
        DiscoveryOrigin::Mdns,
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(
        directory.upsert_discovered(first.clone(), now).unwrap(),
        UpsertOutcome::Added
    );
    let mut events = directory.subscribe();
    assert_eq!(
        directory.upsert_discovered(second.clone(), now).unwrap(),
        UpsertOutcome::Updated
    );
    assert_eq!(directory.len(), 1);
    assert_eq!(directory.list(), vec![second.clone()]);
    assert_eq!(events.try_recv().unwrap(), PeerEvent::Updated(second));
    // Replacement, not merging: the old address is gone.
    assert_eq!(
        directory.get(&first.device_id()).unwrap().addresses(),
        &[addr(9, 5000)]
    );
}

#[tokio::test]
async fn manual_entry_wins_over_discovered() {
    let directory = PeerDirectory::new();
    let manual = manual(1);
    directory.register_manual(manual.clone()).unwrap();
    let mut events = directory.subscribe();
    assert_eq!(
        directory
            .upsert_discovered(discovered(1), Instant::now())
            .unwrap(),
        UpsertOutcome::IgnoredManual
    );
    assert_eq!(directory.get(&manual.device_id()), Some(manual));
    assert!(
        matches!(events.try_recv(), Err(TryRecvError::Empty)),
        "an ignored upsert must not emit an event"
    );
}

#[tokio::test]
async fn manual_registration_replaces_discovered_entry() {
    let directory = PeerDirectory::new();
    let now = Instant::now();
    directory.upsert_discovered(discovered(1), now).unwrap();
    let manual = manual(1);
    let mut events = directory.subscribe();
    directory.register_manual(manual.clone()).unwrap();
    assert_eq!(
        events.try_recv().unwrap(),
        PeerEvent::Updated(manual.clone())
    );
    assert_eq!(directory.get(&manual.device_id()), Some(manual));
}

#[tokio::test]
async fn remove_manual_entry_allows_discovery_again() {
    let directory = PeerDirectory::new();
    let manual = manual(1);
    directory.register_manual(manual.clone()).unwrap();
    assert_eq!(directory.remove(&manual.device_id()), Some(manual.clone()));
    assert_eq!(directory.remove(&manual.device_id()), None);
    assert_eq!(
        directory
            .upsert_discovered(discovered(1), Instant::now())
            .unwrap(),
        UpsertOutcome::Added
    );
}

#[tokio::test]
async fn manual_registration_requires_manual_origin() {
    let directory = PeerDirectory::new();
    assert_eq!(
        directory.register_manual(discovered(1)).unwrap_err(),
        DiscoveryError::NotManualOrigin
    );
    assert_eq!(
        directory
            .upsert_discovered(manual(1), Instant::now())
            .unwrap_err(),
        DiscoveryError::ManualOriginNotDiscovered
    );
}

#[test]
fn ttl_expiry_is_explicit_and_manual_entries_never_expire() {
    let directory = PeerDirectory::new();
    let now = Instant::now();
    let short = record(1, DiscoveryOrigin::Mdns, Duration::from_secs(10));
    let long = record(2, DiscoveryOrigin::Other, Duration::from_secs(60));
    let manual = record(3, DiscoveryOrigin::Manual, Duration::from_secs(1));
    directory.upsert_discovered(short.clone(), now).unwrap();
    directory.upsert_discovered(long.clone(), now).unwrap();
    directory.register_manual(manual.clone()).unwrap();

    // Just before expiry nothing is purged.
    assert_eq!(
        directory.purge_expired(now + Duration::from_secs(10) - Duration::from_millis(1)),
        0
    );
    assert_eq!(directory.purge_expired(now + Duration::from_secs(10)), 1);
    assert_eq!(directory.get(&short.device_id()), None);
    assert!(directory.get(&long.device_id()).is_some());
    assert_eq!(directory.purge_expired(now + Duration::from_secs(60)), 1);
    assert_eq!(directory.get(&long.device_id()), None);
    // Manual entry has a 1s TTL but never expires.
    assert_eq!(directory.purge_expired(now + Duration::from_secs(3600)), 0);
    assert_eq!(directory.get(&manual.device_id()), Some(manual));
}

#[tokio::test]
async fn capacity_is_bounded_and_updates_still_fit() {
    let directory = PeerDirectory::with_capacity(2);
    assert_eq!(directory.capacity(), 2);
    let now = Instant::now();
    directory.upsert_discovered(discovered(1), now).unwrap();
    directory.upsert_discovered(discovered(2), now).unwrap();
    assert_eq!(
        directory.upsert_discovered(discovered(3), now).unwrap_err(),
        DiscoveryError::DirectoryFull { capacity: 2 }
    );
    // Updating an existing device needs no new slot.
    assert_eq!(
        directory.upsert_discovered(discovered(1), now).unwrap(),
        UpsertOutcome::Updated
    );
    // Manual registration replaces an existing slot...
    directory.register_manual(manual(1)).unwrap();
    // ...but a new device still needs one.
    assert_eq!(
        directory.register_manual(manual(3)).unwrap_err(),
        DiscoveryError::DirectoryFull { capacity: 2 }
    );
    directory.remove(&discovered(2).device_id());
    directory.register_manual(manual(3)).unwrap();
    assert_eq!(directory.len(), 2);
}

#[tokio::test]
async fn events_cover_added_updated_removed_expired() {
    let directory = PeerDirectory::with_capacity(8);
    let mut events = directory.subscribe();
    let now = Instant::now();
    let first = discovered(1);
    directory.upsert_discovered(first.clone(), now).unwrap();
    directory.upsert_discovered(first.clone(), now).unwrap();
    directory.remove(&first.device_id()).unwrap();
    let second = record(2, DiscoveryOrigin::Mdns, Duration::from_millis(10));
    directory.upsert_discovered(second.clone(), now).unwrap();
    assert_eq!(directory.purge_expired(now + Duration::from_millis(10)), 1);

    assert_eq!(
        events.recv().await.unwrap(),
        PeerEvent::Added(first.clone())
    );
    assert_eq!(
        events.recv().await.unwrap(),
        PeerEvent::Updated(first.clone())
    );
    assert_eq!(
        events.recv().await.unwrap(),
        PeerEvent::Removed(first.device_id())
    );
    assert_eq!(
        events.recv().await.unwrap(),
        PeerEvent::Added(second.clone())
    );
    assert_eq!(
        events.recv().await.unwrap(),
        PeerEvent::Expired(second.device_id())
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn lagged_subscriber_resynchronizes_from_list() {
    let directory = PeerDirectory::new();
    let mut events = directory.subscribe();
    let now = Instant::now();
    for seed in 0..=EVENT_BUFFER as u8 {
        directory.upsert_discovered(discovered(seed), now).unwrap();
    }
    match events.try_recv() {
        Err(TryRecvError::Lagged(skipped)) => {
            assert!(skipped >= 1, "lag must report skipped events");
        }
        other => panic!("expected lag, got {other:?}"),
    }
    // A lagged subscriber resynchronizes from the authoritative directory.
    assert_eq!(directory.list().len(), EVENT_BUFFER + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_upserts_and_purges_stay_bounded() {
    let directory = Arc::new(PeerDirectory::with_capacity(32));
    let now = Instant::now();
    let mut tasks = Vec::new();
    for task in 0u8..4 {
        let directory = Arc::clone(&directory);
        tasks.push(tokio::spawn(async move {
            for i in 0u8..32 {
                let seed = task.wrapping_mul(32).wrapping_add(i);
                let record = record(seed, DiscoveryOrigin::Other, Duration::from_millis(5));
                match directory.upsert_discovered(record, now) {
                    Ok(_) | Err(DiscoveryError::DirectoryFull { .. }) => {}
                    Err(err) => panic!("unexpected upsert error: {err}"),
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    let purger = {
        let directory = Arc::clone(&directory);
        tokio::spawn(async move {
            for step in 0..64u64 {
                directory.purge_expired(now + Duration::from_millis(step));
                tokio::task::yield_now().await;
            }
        })
    };
    for task in tasks {
        task.await.unwrap();
    }
    purger.await.unwrap();

    assert!(directory.len() <= directory.capacity());
    let list = directory.list();
    let unique: HashSet<_> = list.iter().map(DiscoveryRecord::device_id).collect();
    assert_eq!(unique.len(), list.len(), "one entry per device id");
    for record in &list {
        assert_eq!(directory.get(&record.device_id()).as_ref(), Some(record));
    }
}

#[test]
fn directory_and_records_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>() {}
    assert_send_sync::<PeerDirectory>();
    assert_send_sync::<DiscoveryRecord>();
    assert_send::<PeerEvent>();
    assert_send::<MemoryDiscoverySource>();
}

// ----------------------------------------------------------------- source

#[test]
fn memory_source_is_bounded_and_drains() {
    let mut source = MemoryDiscoverySource::with_capacity(2);
    assert_eq!(source.name(), "memory");
    assert!(source.is_empty());
    source.push(discovered(1)).unwrap();
    source.push(discovered(2)).unwrap();
    assert_eq!(source.push(discovered(3)), Err(DiscoveryError::SourceFull));
    assert_eq!(source.len(), 2);
    let drained = source.drain();
    assert_eq!(drained.len(), 2);
    assert!(source.is_empty());
    assert!(source.drain().is_empty());
}

#[test]
fn event_shape_carries_only_records_or_ids() {
    // Exhaustive match: no byte buffer or payload variant exists.
    fn split(event: PeerEvent) -> (Option<DiscoveryRecord>, Option<vecspear_identity::DeviceId>) {
        match event {
            PeerEvent::Added(record) | PeerEvent::Updated(record) => (Some(record), None),
            PeerEvent::Removed(device_id) | PeerEvent::Expired(device_id) => {
                (None, Some(device_id))
            }
        }
    }
    let (record, device_id) = split(PeerEvent::Added(discovered(1)));
    assert!(record.is_some() && device_id.is_none());
}

// ------------------------------------------------------------------ mDNS

#[cfg(feature = "mdns")]
mod mdns {
    use std::net::IpAddr;

    use vecspear_connectivity::discovery::mdns::{parse_mdns_response, MdnsError, SERVICE};

    use super::*;

    const SERVICE_LABELS: [&str; 3] = ["_vecspear", "_udp", "local"];

    /// Byte-accurate DNS message builder with compression pointer support.
    struct Message {
        bytes: Vec<u8>,
        answers: u16,
    }

    impl Message {
        fn new() -> Self {
            Self {
                bytes: vec![0; 12],
                answers: 0,
            }
        }

        fn name(&mut self, labels: &[&str]) -> usize {
            let start = self.bytes.len();
            for label in labels {
                self.bytes.push(label.len() as u8);
                self.bytes.extend_from_slice(label.as_bytes());
            }
            self.bytes.push(0);
            start
        }

        fn pointer(&mut self, target: usize) {
            self.bytes.push(0xC0 | ((target >> 8) as u8 & 0x3F));
            self.bytes.push(target as u8);
        }

        fn u16(&mut self, value: u16) {
            self.bytes.extend_from_slice(&value.to_be_bytes());
        }

        fn u32(&mut self, value: u32) {
            self.bytes.extend_from_slice(&value.to_be_bytes());
        }

        fn rr(&mut self, rtype: u16, ttl: u32, rdata: impl FnOnce(&mut Self)) {
            self.u16(rtype);
            self.u16(1); // class IN
            self.u32(ttl);
            let length_at = self.bytes.len();
            self.u16(0);
            let start = self.bytes.len();
            rdata(&mut *self);
            let length = (self.bytes.len() - start) as u16;
            self.bytes[length_at..length_at + 2].copy_from_slice(&length.to_be_bytes());
            self.answers += 1;
        }

        fn finish(mut self) -> Vec<u8> {
            self.bytes[6..8].copy_from_slice(&self.answers.to_be_bytes());
            self.bytes
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn message_for(
        key: &DeviceKey,
        ttl: u32,
        extra_txt: Option<&str>,
        address: Ipv4Addr,
    ) -> Vec<u8> {
        let mut message = Message::new();
        let mut instance = 0;
        message.name(&SERVICE_LABELS);
        message.rr(12, ttl, |message| {
            instance = message.name(&["vecspear-test", "_vecspear", "_udp", "local"]);
        });
        let mut host = 0;
        message.pointer(instance);
        message.rr(33, ttl, |message| {
            message.u16(0);
            message.u16(0);
            message.u16(4321);
            host = message.name(&["vecspear-host", "local"]);
        });
        let mut entries = vec![format!("pk={}", hex(&key.public_key().to_bytes()))];
        if let Some(extra) = extra_txt {
            entries.push(extra.to_string());
        }
        message.pointer(instance);
        message.rr(16, ttl, |message| {
            for entry in &entries {
                message.bytes.push(entry.len() as u8);
                message.bytes.extend_from_slice(entry.as_bytes());
            }
        });
        message.pointer(host);
        message.rr(1, ttl, |message| {
            message.bytes.extend_from_slice(&address.octets());
        });
        message.finish()
    }

    #[test]
    fn parses_complete_instance_with_compressed_names() {
        let key = key(5);
        let packet = message_for(&key, 120, None, Ipv4Addr::new(192, 168, 1, 50));
        let records = parse_mdns_response(&packet).unwrap();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.device_id(), key.device_id());
        assert_eq!(record.public_key(), key.public_key());
        assert_eq!(
            record.addresses(),
            &[SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                4321
            )]
        );
        assert_eq!(record.ttl(), Duration::from_secs(120));
        assert_eq!(record.service_name(), Some(SERVICE));
        assert_eq!(record.origin(), DiscoveryOrigin::Mdns);
        assert!(!record.verified());
    }

    #[test]
    fn non_pk_txt_entries_are_ignored() {
        let key = key(6);
        let address = Ipv4Addr::new(192, 168, 1, 51);
        let plain = parse_mdns_response(&message_for(&key, 120, None, address)).unwrap();
        let with_extra =
            parse_mdns_response(&message_for(&key, 120, Some("payload=deadbeef"), address))
                .unwrap();
        assert_eq!(plain, with_extra);
        assert_eq!(with_extra.len(), 1);
    }

    #[test]
    fn goodbye_and_incomplete_instances_are_skipped() {
        // TTL zero is an mDNS goodbye.
        assert!(parse_mdns_response(&message_for(
            &key(7),
            0,
            None,
            Ipv4Addr::new(192, 168, 1, 52)
        ))
        .unwrap()
        .is_empty());

        // PTR only: no SRV, TXT or address.
        let mut message = Message::new();
        message.name(&SERVICE_LABELS);
        let mut instance = 0;
        message.rr(12, 120, |message| {
            instance = message.name(&["inst", "_vecspear", "_udp", "local"]);
        });
        assert_ne!(instance, 0);
        assert!(parse_mdns_response(&message.finish()).unwrap().is_empty());
    }

    #[test]
    fn discovered_loopback_addresses_are_rejected() {
        let packet = message_for(&key(8), 120, None, Ipv4Addr::LOCALHOST);
        assert!(parse_mdns_response(&packet).unwrap().is_empty());
    }

    #[test]
    fn malformed_packets_are_rejected() {
        assert!(matches!(
            parse_mdns_response(&[]),
            Err(MdnsError::Malformed)
        ));
        assert!(matches!(
            parse_mdns_response(&[0u8; 11]),
            Err(MdnsError::Malformed)
        ));

        // Self-referential compression pointer: must never loop.
        let mut packet = vec![0u8; 12];
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            parse_mdns_response(&packet),
            Err(MdnsError::Malformed)
        ));

        // Record count above the parser bound.
        let mut packet = vec![0u8; 12];
        packet[6..8].copy_from_slice(&300u16.to_be_bytes());
        assert!(matches!(
            parse_mdns_response(&packet),
            Err(MdnsError::Malformed)
        ));

        // rdlength points beyond the packet.
        let mut packet = vec![0u8; 12];
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 1, 2]);
        assert!(matches!(
            parse_mdns_response(&packet),
            Err(MdnsError::Malformed)
        ));
    }
}
