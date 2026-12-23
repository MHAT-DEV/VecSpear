use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vecspear_identity::DeviceKey;
use vecspear_mailbox::{
    FileMailbox, InMemoryMailbox, MailboxAction, MailboxAuth, MailboxError, MailboxMessage,
    MailboxStore, MessageId, PageRequest, StoredMessage, MAX_CIPHERTEXT_BYTES,
    MAX_MESSAGES_PER_OWNER, MAX_PAGE_SIZE,
};

const NOW: u64 = 1_000_000;

fn nonce(value: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    bytes
}

fn message_id(value: u128) -> MessageId {
    MessageId::from_bytes(value.to_be_bytes())
}

fn auth(
    key: &DeviceKey,
    action: MailboxAction,
    id: Option<MessageId>,
    nonce_value: u64,
) -> MailboxAuth {
    MailboxAuth::sign(key, action, id, nonce(nonce_value), NOW + 60).expect("auth")
}

fn put_message(
    store: &mut impl MailboxStore,
    key: &DeviceKey,
    id: MessageId,
    ciphertext: Vec<u8>,
    nonce_value: u64,
) -> StoredMessage {
    let message = MailboxMessage::new(id, ciphertext, NOW + 3600).expect("message");
    let request = auth(key, MailboxAction::Put, Some(id), nonce_value);
    store.put(&request, message, NOW).expect("put")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vecspear-mailbox-{}-{counter}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn only_message_file(dir: &Path) -> PathBuf {
    let mut found = None;
    for entry in fs::read_dir(dir).expect("read owner dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().into_string().expect("utf8 name");
        if name.ends_with(".msg") {
            assert!(found.is_none(), "expected one message file");
            found = Some(entry.path());
        }
    }
    found.expect("message file")
}

#[test]
fn put_fetch_delete_roundtrip() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    let id = message_id(1);
    let payload = b"opaque payload".to_vec();
    let stored = put_message(&mut store, &key, id, payload.clone(), 1);
    assert_eq!(stored.sequence(), 1);
    assert_eq!(stored.owner(), key.device_id());

    let fetched = store
        .fetch(&auth(&key, MailboxAction::Fetch, Some(id), 2), id, NOW)
        .expect("fetch");
    assert_eq!(fetched.ciphertext(), payload.as_slice());

    let page = store
        .list(
            &auth(&key, MailboxAction::Fetch, None, 3),
            PageRequest::first(10),
            NOW,
        )
        .expect("list");
    assert_eq!(page.len(), 1);

    store
        .delete(&auth(&key, MailboxAction::Delete, Some(id), 4), id, NOW)
        .expect("delete");
    let missing = store.fetch(&auth(&key, MailboxAction::Fetch, Some(id), 5), id, NOW);
    assert!(matches!(missing, Err(MailboxError::NotFound { .. })));
}

#[test]
fn quota_is_enforced() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    for i in 0..MAX_MESSAGES_PER_OWNER {
        let id = message_id(i as u128 + 1);
        put_message(&mut store, &key, id, vec![0u8; 1], i as u64 + 1);
    }
    let id = message_id(u128::MAX);
    let message = MailboxMessage::new(id, vec![0u8; 1], NOW + 3600).expect("message");
    let request = auth(
        &key,
        MailboxAction::Put,
        Some(id),
        MAX_MESSAGES_PER_OWNER as u64 + 1,
    );
    let result = store.put(&request, message, NOW);
    assert!(matches!(result, Err(MailboxError::QuotaExceeded { .. })));
}

#[test]
fn expiry_blocks_fetch_and_purge_removes() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    let id = message_id(1);
    let message = MailboxMessage::new(id, b"short lived".to_vec(), NOW + 10).expect("message");
    store
        .put(&auth(&key, MailboxAction::Put, Some(id), 1), message, NOW)
        .expect("put");

    let expired = store.fetch(&auth(&key, MailboxAction::Fetch, Some(id), 2), id, NOW + 10);
    assert!(matches!(expired, Err(MailboxError::Expired { .. })));

    let page = store
        .list(
            &auth(&key, MailboxAction::Fetch, None, 3),
            PageRequest::first(10),
            NOW + 10,
        )
        .expect("list");
    assert!(page.is_empty());

    assert_eq!(store.purge_expired(NOW + 10).expect("purge"), 1);
    let stats = store.stats(key.device_id(), NOW + 10).expect("stats");
    assert_eq!(stats.messages, 0);
    assert_eq!(stats.bytes, 0);
}

#[test]
fn wrong_owner_is_rejected() {
    let owner = DeviceKey::generate();
    let other = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    let id = message_id(1);
    put_message(&mut store, &owner, id, b"for owner".to_vec(), 1);

    let result = store.fetch(&auth(&other, MailboxAction::Fetch, Some(id), 2), id, NOW);
    assert!(matches!(result, Err(MailboxError::NotFound { .. })));

    let page = store
        .list(
            &auth(&other, MailboxAction::Fetch, None, 3),
            PageRequest::first(10),
            NOW,
        )
        .expect("other owner lists its own empty mailbox");
    assert!(page.is_empty());
}

#[test]
fn expired_challenge_is_rejected() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    let id = message_id(1);
    put_message(&mut store, &key, id, b"payload".to_vec(), 1);

    let expired =
        MailboxAuth::sign(&key, MailboxAction::Fetch, Some(id), nonce(2), NOW).expect("auth");
    let result = store.fetch(&expired, id, NOW);
    assert!(matches!(result, Err(MailboxError::ChallengeExpired)));

    let too_long =
        MailboxAuth::sign(&key, MailboxAction::Fetch, Some(id), nonce(3), NOW + 301).expect("auth");
    let result = store.fetch(&too_long, id, NOW);
    assert!(matches!(result, Err(MailboxError::InvalidInput { .. })));
}

#[test]
fn replayed_nonce_is_rejected() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    let id = message_id(1);
    put_message(&mut store, &key, id, b"payload".to_vec(), 1);
    let request = auth(&key, MailboxAction::Fetch, Some(id), 2);
    store.fetch(&request, id, NOW).expect("first fetch");
    let result = store.fetch(&request, id, NOW);
    assert!(matches!(result, Err(MailboxError::Replay)));
}

#[test]
fn substituted_message_id_is_rejected() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    let first = message_id(1);
    let second = message_id(2);
    put_message(&mut store, &key, first, b"one".to_vec(), 1);
    put_message(&mut store, &key, second, b"two".to_vec(), 2);

    let request = auth(&key, MailboxAction::Fetch, Some(first), 3);
    let result = store.fetch(&request, second, NOW);
    assert!(matches!(result, Err(MailboxError::Unauthorized { .. })));

    // The rejected request must not burn its nonce.
    store.fetch(&request, first, NOW).expect("bound id works");
}

#[test]
fn pagination_is_bounded() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    for i in 0..5u128 {
        put_message(
            &mut store,
            &key,
            message_id(i + 1),
            vec![i as u8],
            i as u64 + 1,
        );
    }
    let first = store
        .list(
            &auth(&key, MailboxAction::Fetch, None, 10),
            PageRequest::first(2),
            NOW,
        )
        .expect("first page");
    assert_eq!(first.len(), 2);
    let cursor = first.next_after_sequence().expect("cursor");
    let second = store
        .list(
            &auth(&key, MailboxAction::Fetch, None, 11),
            PageRequest::after(cursor, 2),
            NOW,
        )
        .expect("second page");
    assert_eq!(second.len(), 2);
    let cursor = second.next_after_sequence().expect("cursor");
    let third = store
        .list(
            &auth(&key, MailboxAction::Fetch, None, 12),
            PageRequest::after(cursor, 2),
            NOW,
        )
        .expect("third page");
    assert_eq!(third.len(), 1);
    assert!(third.next_after_sequence().is_none());

    let zero = store.list(
        &auth(&key, MailboxAction::Fetch, None, 13),
        PageRequest::first(0),
        NOW,
    );
    assert!(matches!(zero, Err(MailboxError::InvalidPage { .. })));
    let too_large = store.list(
        &auth(&key, MailboxAction::Fetch, None, 14),
        PageRequest::first(MAX_PAGE_SIZE + 1),
        NOW,
    );
    assert!(matches!(too_large, Err(MailboxError::InvalidPage { .. })));
}

#[test]
fn ciphertext_is_opaque_and_unmodified() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    let id = message_id(1);
    let payload = vec![0xff, 0x00, 0xfe, b'f', b'o', b'r', b'w', b'a', b'r', b'd'];
    put_message(&mut store, &key, id, payload.clone(), 1);
    let fetched = store
        .fetch(&auth(&key, MailboxAction::Fetch, Some(id), 2), id, NOW)
        .expect("fetch");
    assert_eq!(fetched.ciphertext(), payload.as_slice());
}

#[test]
fn oversized_ciphertext_is_rejected() {
    let id = message_id(1);
    let result = MailboxMessage::new(id, vec![0u8; MAX_CIPHERTEXT_BYTES + 1], NOW + 3600);
    assert!(matches!(result, Err(MailboxError::MessageTooLarge { .. })));

    let exact = MailboxMessage::new(id, vec![0u8; MAX_CIPHERTEXT_BYTES], NOW + 3600);
    assert!(exact.is_ok());
}

#[test]
fn purge_owner_clears_messages_and_keeps_sequence() {
    let key = DeviceKey::generate();
    let mut store = InMemoryMailbox::new();
    put_message(&mut store, &key, message_id(1), b"one".to_vec(), 1);
    put_message(&mut store, &key, message_id(2), b"two".to_vec(), 2);
    let removed = store
        .purge_owner(&auth(&key, MailboxAction::Purge, None, 3), NOW)
        .expect("purge");
    assert_eq!(removed, 2);
    let page = store
        .list(
            &auth(&key, MailboxAction::Fetch, None, 4),
            PageRequest::first(10),
            NOW,
        )
        .expect("list");
    assert!(page.is_empty());
    let stored = put_message(&mut store, &key, message_id(3), b"three".to_vec(), 5);
    assert_eq!(stored.sequence(), 3);
}

#[test]
fn file_provider_persists_across_reopen() {
    let temp = TempDir::new("persist");
    let key = DeviceKey::generate();
    let id = message_id(1);
    let payload = vec![7u8; 1024];
    {
        let mut store = FileMailbox::open(temp.path()).expect("open");
        put_message(&mut store, &key, id, payload.clone(), 1);
    }
    {
        let mut store = FileMailbox::open(temp.path()).expect("reopen");
        let fetched = store
            .fetch(&auth(&key, MailboxAction::Fetch, Some(id), 2), id, NOW)
            .expect("fetch after reopen");
        assert_eq!(fetched.ciphertext(), payload.as_slice());
        assert_eq!(fetched.sequence(), 1);

        // A second put replaces the sequence metadata file in place.
        let second = message_id(2);
        put_message(&mut store, &key, second, b"second".to_vec(), 3);
        store
            .delete(&auth(&key, MailboxAction::Delete, Some(id), 4), id, NOW)
            .expect("delete");
        let page = store
            .list(
                &auth(&key, MailboxAction::Fetch, None, 5),
                PageRequest::first(10),
                NOW,
            )
            .expect("list");
        assert_eq!(page.len(), 1);
        assert_eq!(page.messages()[0].id(), second);
        assert_eq!(page.messages()[0].sequence(), 2);
    }
}

#[test]
fn file_provider_purges_expired_records() {
    let temp = TempDir::new("expire");
    let key = DeviceKey::generate();
    let id = message_id(1);
    let mut store = FileMailbox::open(temp.path()).expect("open");
    let message = MailboxMessage::new(id, b"short".to_vec(), NOW + 10).expect("message");
    store
        .put(&auth(&key, MailboxAction::Put, Some(id), 1), message, NOW)
        .expect("put");
    assert_eq!(store.purge_expired(NOW + 10).expect("purge"), 1);
    let stats = store.stats(key.device_id(), NOW + 10).expect("stats");
    assert_eq!(stats.messages, 0);
}

#[test]
fn tampered_record_is_rejected() {
    let temp = TempDir::new("tamper");
    let key = DeviceKey::generate();
    let id = message_id(1);
    let mut store = FileMailbox::open(temp.path()).expect("open");
    put_message(&mut store, &key, id, b"payload".to_vec(), 1);
    drop(store);

    let owner_dir = temp.path().join(key.device_id().to_hex());
    let file = only_message_file(&owner_dir);
    let mut bytes = fs::read(&file).expect("read record");
    bytes[38] ^= 0xff; // first byte of the record id
    fs::write(&file, bytes).expect("write tampered record");

    let mut store = FileMailbox::open(temp.path()).expect("reopen");
    let result = store.fetch(&auth(&key, MailboxAction::Fetch, Some(id), 2), id, NOW);
    assert!(matches!(result, Err(MailboxError::CorruptRecord { .. })));
}

#[test]
fn corrupt_record_fails_closed() {
    let temp = TempDir::new("corrupt");
    let owner = DeviceKey::generate().device_id();
    let owner_dir = temp.path().join(owner.to_hex());
    fs::create_dir_all(&owner_dir).expect("owner dir");
    let name = format!("{:020}-{}.msg", 1, message_id(1).to_hex());
    fs::write(owner_dir.join(name), b"not a mailbox record").expect("garbage record");

    let store = FileMailbox::open(temp.path()).expect("open");
    let result = store.stats(owner, NOW);
    assert!(matches!(result, Err(MailboxError::CorruptRecord { .. })));
}

#[test]
fn file_provider_stats_are_consistent() {
    let temp = TempDir::new("quota");
    let key = DeviceKey::generate();
    let mut store = FileMailbox::open(temp.path()).expect("open");
    let id = message_id(1);
    let message = MailboxMessage::new(id, vec![0u8; 1024], NOW + 3600).expect("message");
    // Shrink the effective quota by filling the mailbox through the public API
    // is expensive; instead check that a valid put succeeds and stats agree.
    store
        .put(&auth(&key, MailboxAction::Put, Some(id), 1), message, NOW)
        .expect("put");
    let stats = store.stats(key.device_id(), NOW).expect("stats");
    assert_eq!(stats.messages, 1);
    assert_eq!(stats.bytes, 1024);
    assert_eq!(stats.oldest_sequence, Some(1));
    assert_eq!(stats.newest_sequence, Some(1));
}
