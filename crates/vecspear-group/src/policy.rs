//! Bounded group policy limits.

/// Default maximum number of members in one group.
pub const DEFAULT_MAX_MEMBERS: usize = 32;

/// Hard ceiling on the configured member limit.
pub const ABSOLUTE_MAX_MEMBERS: usize = 4096;

/// Default maximum application payload carried by one group message.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 48 * 1024;

/// Hard ceiling on the configured payload limit.
pub const ABSOLUTE_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Limits applied by group state and message acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupPolicy {
    /// Maximum number of concurrent members, including the creator.
    pub max_members: usize,
    /// Maximum application payload accepted for one group message.
    pub max_payload_bytes: usize,
}

impl GroupPolicy {
    /// Validated default policy.
    pub const DEFAULT: Self = Self {
        max_members: DEFAULT_MAX_MEMBERS,
        max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
    };

    /// Check that the limits are non-zero and bounded.
    pub fn validate(self) -> Result<(), PolicyError> {
        if self.max_members == 0 {
            return Err(PolicyError::ZeroMaxMembers);
        }
        if self.max_members > ABSOLUTE_MAX_MEMBERS {
            return Err(PolicyError::MaxMembersTooLarge {
                requested: self.max_members,
                absolute: ABSOLUTE_MAX_MEMBERS,
            });
        }
        if self.max_payload_bytes == 0 {
            return Err(PolicyError::ZeroPayloadLimit);
        }
        if self.max_payload_bytes > ABSOLUTE_MAX_PAYLOAD_BYTES {
            return Err(PolicyError::PayloadLimitTooLarge {
                requested: self.max_payload_bytes,
                absolute: ABSOLUTE_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

impl Default for GroupPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a [`GroupPolicy`] value is unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// A group needs at least one member.
    #[error("max_members must be greater than zero")]
    ZeroMaxMembers,
    /// The member limit exceeds the hard ceiling.
    #[error("max_members {requested} exceeds the absolute limit {absolute}")]
    MaxMembersTooLarge {
        /// Requested limit.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// A zero payload limit would reject every message.
    #[error("max_payload_bytes must be greater than zero")]
    ZeroPayloadLimit,
    /// The payload limit exceeds the hard ceiling.
    #[error("max_payload_bytes {requested} exceeds the absolute limit {absolute}")]
    PayloadLimitTooLarge {
        /// Requested limit.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_valid() {
        GroupPolicy::DEFAULT.validate().unwrap();
    }

    #[test]
    fn zero_limits_rejected() {
        assert_eq!(
            GroupPolicy {
                max_members: 0,
                ..GroupPolicy::DEFAULT
            }
            .validate(),
            Err(PolicyError::ZeroMaxMembers)
        );
        assert_eq!(
            GroupPolicy {
                max_payload_bytes: 0,
                ..GroupPolicy::DEFAULT
            }
            .validate(),
            Err(PolicyError::ZeroPayloadLimit)
        );
    }

    #[test]
    fn absolute_ceilings_enforced() {
        assert!(matches!(
            GroupPolicy {
                max_members: ABSOLUTE_MAX_MEMBERS + 1,
                ..GroupPolicy::DEFAULT
            }
            .validate(),
            Err(PolicyError::MaxMembersTooLarge { .. })
        ));
        assert!(matches!(
            GroupPolicy {
                max_payload_bytes: ABSOLUTE_MAX_PAYLOAD_BYTES + 1,
                ..GroupPolicy::DEFAULT
            }
            .validate(),
            Err(PolicyError::PayloadLimitTooLarge { .. })
        ));
    }
}
