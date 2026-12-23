use std::collections::BTreeMap;

use vecspear_identity::DeviceId;

use crate::auth::{MailboxAction, NonceReplayGuard};
use crate::error::MailboxError;
use crate::message::{
    MailboxMessage, MailboxPage, MailboxStats, MessageId, PageRequest, StoredMessage, MAX_MAILBOXES,
};
use crate::store::{check_quota, collect_page, page_limit, validate_message_expiry, MailboxStore};

#[derive(Debug)]
struct OwnerMailbox {
    next_sequence: u64,
    messages: BTreeMap<u64, StoredMessage>,
}

impl OwnerMailbox {
    fn new() -> Self {
        Self {
            next_sequence: 1,
            messages: BTreeMap::new(),
        }
    }

    fn allocate_sequence(&mut self) -> Result<u64, MailboxError> {
        let sequence = self.next_sequence.max(1);
        self.next_sequence = sequence.checked_add(1).ok_or(MailboxError::InvalidInput {
            detail: "mailbox sequence exhausted",
        })?;
        Ok(sequence)
    }

    fn total_bytes(&self) -> usize {
        self.messages.values().fold(0usize, |total, message| {
            total.saturating_add(message.ciphertext_len())
        })
    }

    fn find_by_id(&self, id: MessageId) -> Option<&StoredMessage> {
        self.messages.values().find(|message| message.id() == id)
    }

    fn sequence_of(&self, id: MessageId) -> Option<u64> {
        self.messages
            .iter()
            .find(|(_, message)| message.id() == id)
            .map(|(sequence, _)| *sequence)
    }
}

/// In-memory mailbox provider.
///
/// State is lost when the value is dropped. It is bounded by
/// [`MAX_MAILBOXES`] owners and the per-owner quota.
#[derive(Debug)]
pub struct InMemoryMailbox {
    owners: BTreeMap<DeviceId, OwnerMailbox>,
    replay: NonceReplayGuard,
}

impl InMemoryMailbox {
    /// Empty provider.
    pub fn new() -> Self {
        Self {
            owners: BTreeMap::new(),
            replay: NonceReplayGuard::new(),
        }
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
}

impl Default for InMemoryMailbox {
    fn default() -> Self {
        Self::new()
    }
}

impl MailboxStore for InMemoryMailbox {
    fn put(
        &mut self,
        auth: &crate::MailboxAuth,
        message: MailboxMessage,
        now: u64,
    ) -> Result<StoredMessage, MailboxError> {
        self.verify(auth, MailboxAction::Put, Some(message.id()), now)?;
        validate_message_expiry(message.id(), message.expires_at(), now)?;
        let owner = auth.owner();
        if !self.owners.contains_key(&owner) && self.owners.len() >= MAX_MAILBOXES {
            return Err(MailboxError::CapacityExceeded { max: MAX_MAILBOXES });
        }
        let mailbox = self.owners.entry(owner).or_insert_with(OwnerMailbox::new);
        if mailbox.find_by_id(message.id()).is_some() {
            return Err(MailboxError::DuplicateMessage { id: message.id() });
        }
        check_quota(
            owner,
            mailbox.messages.len(),
            mailbox.total_bytes(),
            message.ciphertext().len(),
        )?;
        let sequence = mailbox.allocate_sequence()?;
        let stored = StoredMessage::new(
            owner,
            message.id(),
            sequence,
            message.expires_at(),
            message.ciphertext().to_vec(),
        );
        mailbox.messages.insert(sequence, stored.clone());
        Ok(stored)
    }

    fn fetch(
        &mut self,
        auth: &crate::MailboxAuth,
        id: MessageId,
        now: u64,
    ) -> Result<StoredMessage, MailboxError> {
        self.verify(auth, MailboxAction::Fetch, Some(id), now)?;
        let mailbox = self
            .owners
            .get(&auth.owner())
            .ok_or(MailboxError::NotFound { id })?;
        let message = mailbox
            .find_by_id(id)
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
        let Some(mailbox) = self.owners.get(&auth.owner()) else {
            return Ok(MailboxPage::new(Vec::new(), None));
        };
        Ok(collect_page(mailbox.messages.values(), &page, limit, now))
    }

    fn delete(
        &mut self,
        auth: &crate::MailboxAuth,
        id: MessageId,
        now: u64,
    ) -> Result<(), MailboxError> {
        self.verify(auth, MailboxAction::Delete, Some(id), now)?;
        let mailbox = self
            .owners
            .get_mut(&auth.owner())
            .ok_or(MailboxError::NotFound { id })?;
        let sequence = mailbox
            .sequence_of(id)
            .ok_or(MailboxError::NotFound { id })?;
        mailbox.messages.remove(&sequence);
        Ok(())
    }

    fn purge_owner(&mut self, auth: &crate::MailboxAuth, now: u64) -> Result<usize, MailboxError> {
        self.verify(auth, MailboxAction::Purge, None, now)?;
        let Some(mailbox) = self.owners.get_mut(&auth.owner()) else {
            return Ok(0);
        };
        let removed = mailbox.messages.len();
        mailbox.messages.clear();
        Ok(removed)
    }

    fn purge_expired(&mut self, now: u64) -> Result<usize, MailboxError> {
        let mut removed = 0;
        for mailbox in self.owners.values_mut() {
            let before = mailbox.messages.len();
            mailbox
                .messages
                .retain(|_, message| !message.is_expired(now));
            removed += before - mailbox.messages.len();
        }
        Ok(removed)
    }

    fn stats(&self, owner: DeviceId, now: u64) -> Result<MailboxStats, MailboxError> {
        let Some(mailbox) = self.owners.get(&owner) else {
            return Ok(MailboxStats::empty(owner));
        };
        Ok(MailboxStats::from_messages(
            owner,
            mailbox.messages.values(),
            now,
        ))
    }
}
