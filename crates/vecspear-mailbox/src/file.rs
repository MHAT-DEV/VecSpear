use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vecspear_identity::DeviceId;

use crate::auth::{MailboxAction, NonceReplayGuard};
use crate::error::MailboxError;
use crate::message::{
    MailboxMessage, MailboxPage, MailboxStats, MessageId, PageRequest, StoredMessage,
    MAX_BYTES_PER_OWNER, MAX_CIPHERTEXT_BYTES, MAX_MAILBOXES, MAX_MESSAGES_PER_OWNER,
};
use crate::store::{check_quota, collect_page, page_limit, validate_message_expiry, MailboxStore};

const MESSAGE_MAGIC: &[u8; 4] = b"VSMB";
const MESSAGE_VERSION: u8 = 1;
const MESSAGE_HEADER_LEN: usize = 4 + 1 + 1 + 32 + 16 + 8 + 8 + 4;
const MAX_RECORD_BYTES: usize = MESSAGE_HEADER_LEN + MAX_CIPHERTEXT_BYTES;

const META_MAGIC: &[u8; 4] = b"VSMM";
const META_VERSION: u8 = 1;
const META_LEN: usize = 4 + 1 + 8;
const META_FILE: &str = "mailbox.meta";
const MESSAGE_EXT: &str = ".msg";
const TEMP_PREFIX: &str = ".tmp-";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Self-hosted directory mailbox provider.
///
/// Layout: one directory per owner (hex device id) under the root, one file
/// per message plus a small sequence file. Writes go to a temporary file in
/// the same directory and are renamed into place; directory fsync is attempted
/// on Unix and skipped on Windows. The provider never opens ciphertext for
/// interpretation, only for bounded copying.
///
/// There is no network access and no locking: one writer per mailbox
/// directory is assumed. Concurrent writers can race on quota checks even
/// though individual records stay whole.
///
/// A sequence number is reserved durably before its message is written, so a
/// failed write can leave a gap. Sequences are never reused. Expired messages
/// still count against quota until they are deleted or purged.
#[derive(Debug)]
pub struct FileMailbox {
    root: PathBuf,
    replay: NonceReplayGuard,
}

impl FileMailbox {
    /// Open (or create) a mailbox directory tree at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, MailboxError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|source| io_error(&root, source))?;
        Ok(Self {
            root,
            replay: NonceReplayGuard::new(),
        })
    }

    /// Root directory of this provider.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn verify(
        &mut self,
        auth: &crate::MailboxAuth,
        action: MailboxAction,
        message_id: Option<MessageId>,
        now: u64,
    ) -> Result<(), MailboxError> {
        auth.verify(action, message_id, now, &mut self.replay)
    }

    fn owner_dir(&self, owner: DeviceId) -> PathBuf {
        self.root.join(owner.to_hex())
    }

    fn load_owner(&self, owner: DeviceId) -> Result<Vec<StoredMessage>, MailboxError> {
        let dir = self.owner_dir(owner);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => return Err(io_error(&dir, source)),
        };
        let mut messages = Vec::new();
        let mut entries_seen = 0usize;
        for entry in entries {
            let entry = entry.map_err(|source| io_error(&dir, source))?;
            entries_seen += 1;
            if entries_seen > MAX_MESSAGES_PER_OWNER + 16 {
                return Err(corrupt(&dir, "mailbox directory holds too many entries"));
            }
            let path = entry.path();
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| corrupt(&path, "mailbox entry name is not UTF-8"))?;
            if name.starts_with(TEMP_PREFIX) {
                continue;
            }
            if name == META_FILE {
                continue;
            }
            if !name.ends_with(MESSAGE_EXT) {
                return Err(corrupt(&path, "unexpected entry in mailbox directory"));
            }
            if messages.len() >= MAX_MESSAGES_PER_OWNER {
                return Err(corrupt(&path, "mailbox holds too many messages"));
            }
            let (sequence, id) =
                parse_message_file_name(&name).map_err(|detail| corrupt(&path, detail))?;
            let message = read_record(&path, owner)?;
            if message.id() != id || message.sequence() != sequence {
                return Err(corrupt(&path, "record does not match its file name"));
            }
            if messages
                .iter()
                .any(|known: &StoredMessage| known.id() == id || known.sequence() == sequence)
            {
                return Err(corrupt(&path, "duplicate message id or sequence"));
            }
            messages.push(message);
        }
        messages.sort_by_key(StoredMessage::sequence);
        let bytes = messages.iter().fold(0usize, |total, message| {
            total.saturating_add(message.ciphertext_len())
        });
        if bytes > MAX_BYTES_PER_OWNER {
            return Err(corrupt(&dir, "mailbox exceeds the stored byte quota"));
        }
        Ok(messages)
    }

    fn read_meta(&self, dir: &Path) -> Result<u64, MailboxError> {
        let path = dir.join(META_FILE);
        match fs::metadata(&path) {
            Ok(metadata) => {
                if metadata.len() > META_LEN as u64 {
                    return Err(corrupt(&path, "mailbox metadata is too large"));
                }
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(1),
            Err(source) => return Err(io_error(&path, source)),
        }
        let bytes = read_bounded(&path, META_LEN)?;
        if bytes.len() != META_LEN {
            return Err(corrupt(&path, "mailbox metadata has the wrong length"));
        }
        if &bytes[0..4] != META_MAGIC {
            return Err(corrupt(&path, "mailbox metadata has a bad magic"));
        }
        if bytes[4] != META_VERSION {
            return Err(corrupt(
                &path,
                "mailbox metadata has an unsupported version",
            ));
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[5..13]);
        let next = u64::from_be_bytes(raw);
        if next == 0 {
            return Err(corrupt(
                &path,
                "mailbox metadata sequence must be at least 1",
            ));
        }
        Ok(next)
    }

    fn write_meta(&self, dir: &Path, next_sequence: u64) -> Result<(), MailboxError> {
        let mut bytes = Vec::with_capacity(META_LEN);
        bytes.extend_from_slice(META_MAGIC);
        bytes.push(META_VERSION);
        bytes.extend_from_slice(&next_sequence.to_be_bytes());
        write_atomic(dir, &dir.join(META_FILE), &bytes)
    }

    fn write_record(&self, message: &StoredMessage) -> Result<PathBuf, MailboxError> {
        let dir = self.owner_dir(message.owner());
        let path = dir.join(message_file_name(message.sequence(), message.id()));
        let bytes = encode_record(message);
        write_atomic(&dir, &path, &bytes)?;
        Ok(path)
    }

    fn remove_message(
        &self,
        owner: DeviceId,
        sequence: u64,
        id: MessageId,
    ) -> Result<(), MailboxError> {
        let dir = self.owner_dir(owner);
        let path = dir.join(message_file_name(sequence, id));
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_dir(&dir);
                Ok(())
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                Err(MailboxError::NotFound { id })
            }
            Err(source) => Err(io_error(&path, source)),
        }
    }
}

impl MailboxStore for FileMailbox {
    fn put(
        &mut self,
        auth: &crate::MailboxAuth,
        message: MailboxMessage,
        now: u64,
    ) -> Result<StoredMessage, MailboxError> {
        self.verify(auth, MailboxAction::Put, Some(message.id()), now)?;
        validate_message_expiry(message.id(), message.expires_at(), now)?;
        let owner = auth.owner();
        let dir = self.owner_dir(owner);
        if !dir.exists() {
            let owners = owner_directories(&self.root)?;
            if owners.len() >= MAX_MAILBOXES {
                return Err(MailboxError::CapacityExceeded { max: MAX_MAILBOXES });
            }
        }
        fs::create_dir_all(&dir).map_err(|source| io_error(&dir, source))?;
        let messages = self.load_owner(owner)?;
        if messages.iter().any(|known| known.id() == message.id()) {
            return Err(MailboxError::DuplicateMessage { id: message.id() });
        }
        let bytes = messages.iter().fold(0usize, |total, known| {
            total.saturating_add(known.ciphertext_len())
        });
        check_quota(owner, messages.len(), bytes, message.ciphertext().len())?;
        let max_sequence = messages
            .iter()
            .map(StoredMessage::sequence)
            .max()
            .unwrap_or(0);
        let next = self
            .read_meta(&dir)?
            .max(max_sequence.saturating_add(1))
            .max(1);
        let reserved = next.checked_add(1).ok_or(MailboxError::InvalidInput {
            detail: "mailbox sequence exhausted",
        })?;
        self.write_meta(&dir, reserved)?;
        let stored = StoredMessage::new(
            owner,
            message.id(),
            next,
            message.expires_at(),
            message.ciphertext().to_vec(),
        );
        self.write_record(&stored)?;
        Ok(stored)
    }

    fn fetch(
        &mut self,
        auth: &crate::MailboxAuth,
        id: MessageId,
        now: u64,
    ) -> Result<StoredMessage, MailboxError> {
        self.verify(auth, MailboxAction::Fetch, Some(id), now)?;
        let messages = self.load_owner(auth.owner())?;
        let message = messages
            .iter()
            .find(|known| known.id() == id)
            .ok_or(MailboxError::NotFound { id })?;
        if message.is_expired(now) {
            return Err(MailboxError::Expired { id });
        }
        Ok(message.clone())
    }

    fn list(
        &mut self,
        auth: &crate::MailboxAuth,
        page: PageRequest,
        now: u64,
    ) -> Result<MailboxPage, MailboxError> {
        self.verify(auth, MailboxAction::Fetch, None, now)?;
        let limit = page_limit(&page)?;
        let messages = self.load_owner(auth.owner())?;
        Ok(collect_page(messages.iter(), &page, limit, now))
    }

    fn delete(
        &mut self,
        auth: &crate::MailboxAuth,
        id: MessageId,
        now: u64,
    ) -> Result<(), MailboxError> {
        self.verify(auth, MailboxAction::Delete, Some(id), now)?;
        let owner = auth.owner();
        let messages = self.load_owner(owner)?;
        let message = messages
            .iter()
            .find(|known| known.id() == id)
            .ok_or(MailboxError::NotFound { id })?;
        self.remove_message(owner, message.sequence(), id)
    }

    fn purge_owner(&mut self, auth: &crate::MailboxAuth, now: u64) -> Result<usize, MailboxError> {
        self.verify(auth, MailboxAction::Purge, None, now)?;
        let owner = auth.owner();
        let messages = self.load_owner(owner)?;
        for message in &messages {
            self.remove_message(owner, message.sequence(), message.id())?;
        }
        Ok(messages.len())
    }

    fn purge_expired(&mut self, now: u64) -> Result<usize, MailboxError> {
        let mut removed = 0;
        for owner in owner_directories(&self.root)? {
            for message in self.load_owner(owner)? {
                if message.is_expired(now) {
                    self.remove_message(owner, message.sequence(), message.id())?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    fn stats(&self, owner: DeviceId, now: u64) -> Result<MailboxStats, MailboxError> {
        let messages = self.load_owner(owner)?;
        Ok(MailboxStats::from_messages(owner, messages.iter(), now))
    }
}

fn message_file_name(sequence: u64, id: MessageId) -> String {
    format!("{sequence:020}-{}{MESSAGE_EXT}", id.to_hex())
}

fn parse_message_file_name(name: &str) -> Result<(u64, MessageId), &'static str> {
    let stem = name
        .strip_suffix(MESSAGE_EXT)
        .ok_or("unexpected mailbox entry")?;
    let (sequence, id) = stem.split_once('-').ok_or("malformed message file name")?;
    if sequence.len() != 20 || !sequence.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("malformed message sequence in file name");
    }
    let sequence: u64 = sequence
        .parse()
        .map_err(|_| "malformed message sequence in file name")?;
    if sequence == 0 {
        return Err("message sequence must be at least 1");
    }
    let id = MessageId::from_hex(id).map_err(|_| "malformed message id in file name")?;
    Ok((sequence, id))
}

fn encode_record(message: &StoredMessage) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MESSAGE_HEADER_LEN + message.ciphertext_len());
    bytes.extend_from_slice(MESSAGE_MAGIC);
    bytes.push(MESSAGE_VERSION);
    bytes.push(0);
    bytes.extend_from_slice(message.owner().as_bytes());
    bytes.extend_from_slice(message.id().as_bytes());
    bytes.extend_from_slice(&message.sequence().to_be_bytes());
    bytes.extend_from_slice(&message.expires_at().to_be_bytes());
    let len = u32::try_from(message.ciphertext_len()).unwrap_or(u32::MAX);
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(message.ciphertext());
    bytes
}

fn read_record(path: &Path, expected_owner: DeviceId) -> Result<StoredMessage, MailboxError> {
    let bytes = read_bounded(path, MAX_RECORD_BYTES)?;
    if bytes.len() < MESSAGE_HEADER_LEN {
        return Err(corrupt(path, "record is truncated"));
    }
    if &bytes[0..4] != MESSAGE_MAGIC {
        return Err(corrupt(path, "record has a bad magic"));
    }
    if bytes[4] != MESSAGE_VERSION {
        return Err(corrupt(path, "record has an unsupported version"));
    }
    if bytes[5] != 0 {
        return Err(corrupt(path, "record has unsupported flags"));
    }
    if &bytes[6..38] != expected_owner.as_bytes() {
        return Err(corrupt(path, "record owner does not match its mailbox"));
    }
    let mut raw_id = [0u8; MessageId::LEN];
    raw_id.copy_from_slice(&bytes[38..54]);
    let id = MessageId::from_bytes(raw_id);
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[54..62]);
    let sequence = u64::from_be_bytes(raw);
    raw.copy_from_slice(&bytes[62..70]);
    let expires_at = u64::from_be_bytes(raw);
    let mut raw_len = [0u8; 4];
    raw_len.copy_from_slice(&bytes[70..74]);
    let len = u32::from_be_bytes(raw_len) as usize;
    if len > MAX_CIPHERTEXT_BYTES {
        return Err(corrupt(path, "record ciphertext exceeds the maximum size"));
    }
    if MESSAGE_HEADER_LEN + len != bytes.len() {
        return Err(corrupt(path, "record length does not match its header"));
    }
    let ciphertext = bytes[MESSAGE_HEADER_LEN..].to_vec();
    Ok(StoredMessage::new(
        expected_owner,
        id,
        sequence,
        expires_at,
        ciphertext,
    ))
}

fn owner_directories(root: &Path) -> Result<Vec<DeviceId>, MailboxError> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(io_error(root, source)),
    };
    let mut owners = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| io_error(root, source))?;
        let path = entry.path();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| corrupt(&path, "mailbox root entry name is not UTF-8"))?;
        if name.starts_with(TEMP_PREFIX) {
            continue;
        }
        let file_type = entry
            .file_type()
            .map_err(|source| io_error(&path, source))?;
        if !file_type.is_dir() {
            return Err(corrupt(&path, "unexpected entry in mailbox root"));
        }
        let owner = DeviceId::from_hex(&name)
            .map_err(|_| corrupt(&path, "invalid owner directory name"))?;
        owners.push(owner);
        if owners.len() > MAX_MAILBOXES {
            return Err(corrupt(&path, "mailbox root holds too many owners"));
        }
    }
    Ok(owners)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, MailboxError> {
    let file = File::open(path).map_err(|source| io_error(path, source))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    if bytes.len() > limit {
        return Err(corrupt(path, "record exceeds the maximum size"));
    }
    Ok(bytes)
}

fn write_atomic(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), MailboxError> {
    let (temp, mut file) = create_temp(dir)?;
    if let Err(source) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(io_error(&temp, source));
    }
    let _ = file.sync_all();
    drop(file);
    if let Err(source) = fs::rename(&temp, target) {
        let _ = fs::remove_file(&temp);
        return Err(io_error(target, source));
    }
    sync_dir(dir);
    Ok(())
}

fn create_temp(dir: &Path) -> Result<(PathBuf, File), MailboxError> {
    for _ in 0..32 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{TEMP_PREFIX}{}-{counter}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(io_error(&path, source)),
        }
    }
    Err(MailboxError::InvalidInput {
        detail: "could not allocate a temporary mailbox file",
    })
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

fn corrupt(path: &Path, detail: &'static str) -> MailboxError {
    MailboxError::CorruptRecord {
        path: path.to_path_buf(),
        detail,
    }
}

fn io_error(path: &Path, source: std::io::Error) -> MailboxError {
    MailboxError::Io {
        path: path.to_path_buf(),
        source,
    }
}
