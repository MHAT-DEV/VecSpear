use vecspear_identity::DeviceId;

use crate::auth::MailboxAuth;
use crate::error::MailboxError;
use crate::message::{
    MailboxMessage, MailboxPage, MailboxStats, MessageId, PageRequest, MAX_BYTES_PER_OWNER,
    MAX_MESSAGES_PER_OWNER, MAX_MESSAGE_TTL_SECS, MAX_PAGE_SIZE,
};

/// Storage interface for an authenticated, owner-scoped mailbox.
///
/// Every mutating operation except maintenance is authorized by a
/// [`MailboxAuth`] signed by the owner's device key. Providers store opaque
/// ciphertext only; they never decrypt or parse it.
///
/// A successful `put` means the bytes were stored. It is **not** a delivery
/// acknowledgement: nothing is forwarded to a live session, and the recipient
/// has to fetch explicitly.
pub trait MailboxStore {
    /// Store one message for the authenticated owner.
    fn put(
        &mut self,
        auth: &MailboxAuth,
        message: MailboxMessage,
        now: u64,
    ) -> Result<crate::StoredMessage, MailboxError>;

    /// Read one message without deleting it.
    fn fetch(
        &mut self,
        auth: &MailboxAuth,
        id: MessageId,
        now: u64,
    ) -> Result<crate::StoredMessage, MailboxError>;

    /// List a bounded page, oldest sequence first.
    fn list(
        &mut self,
        auth: &MailboxAuth,
        page: PageRequest,
        now: u64,
    ) -> Result<MailboxPage, MailboxError>;

    /// Delete one message of the authenticated owner.
    fn delete(&mut self, auth: &MailboxAuth, id: MessageId, now: u64) -> Result<(), MailboxError>;

    /// Delete every message of the authenticated owner.
    fn purge_owner(&mut self, auth: &MailboxAuth, now: u64) -> Result<usize, MailboxError>;

    /// Delete expired messages of every owner. Provider maintenance, no auth.
    fn purge_expired(&mut self, now: u64) -> Result<usize, MailboxError>;

    /// Counters for one mailbox. The provider already sees this metadata.
    fn stats(&self, owner: DeviceId, now: u64) -> Result<MailboxStats, MailboxError>;
}

/// Filter expired messages, apply a page cursor and stop at `limit`.
pub(crate) fn collect_page<'a>(
    messages: impl Iterator<Item = &'a crate::StoredMessage>,
    page: &PageRequest,
    limit: usize,
    now: u64,
) -> MailboxPage {
    let mut out = Vec::with_capacity(limit);
    let mut next_after_sequence = None;
    for message in messages {
        if message.is_expired(now) {
            continue;
        }
        if page
            .after_sequence
            .is_some_and(|after| message.sequence() <= after)
        {
            continue;
        }
        if out.len() == limit {
            next_after_sequence = out.last().map(crate::StoredMessage::sequence);
            break;
        }
        out.push(message.clone());
    }
    MailboxPage::new(out, next_after_sequence)
}

/// Validate an expiry against `now` and the configured retention bound.
pub(crate) fn validate_message_expiry(
    id: MessageId,
    expires_at: u64,
    now: u64,
) -> Result<(), MailboxError> {
    if expires_at <= now {
        return Err(MailboxError::Expired { id });
    }
    if expires_at - now > MAX_MESSAGE_TTL_SECS {
        return Err(MailboxError::InvalidInput {
            detail: "message expiry exceeds the maximum retention",
        });
    }
    Ok(())
}

/// Validate a page request and return its effective limit.
pub(crate) fn page_limit(page: &PageRequest) -> Result<usize, MailboxError> {
    if page.limit == 0 || page.limit > MAX_PAGE_SIZE {
        return Err(MailboxError::InvalidPage {
            limit: page.limit,
            max: MAX_PAGE_SIZE,
        });
    }
    Ok(page.limit)
}

/// Reject a put that would exceed the per-owner count or byte quota.
pub(crate) fn check_quota(
    owner: DeviceId,
    messages: usize,
    bytes: usize,
    additional: usize,
) -> Result<(), MailboxError> {
    if messages >= MAX_MESSAGES_PER_OWNER || bytes.saturating_add(additional) > MAX_BYTES_PER_OWNER
    {
        return Err(MailboxError::QuotaExceeded { owner });
    }
    Ok(())
}
