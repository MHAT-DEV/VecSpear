//! Group, member and epoch identifiers.

use std::fmt;

use vecspear_identity::DeviceId;

/// Length in bytes of a [`GroupId`].
pub const GROUP_ID_LEN: usize = 32;

/// Stable identifier of a group.
///
/// Fixed length so no parser can allocate proportional to a declared length.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId([u8; GROUP_ID_LEN]);

impl GroupId {
    /// Build an identifier from raw bytes.
    pub const fn from_bytes(bytes: [u8; GROUP_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Raw identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; GROUP_ID_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(GROUP_ID_LEN * 2);
        for byte in self.0 {
            use fmt::Write;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl From<[u8; GROUP_ID_LEN]> for GroupId {
    fn from(bytes: [u8; GROUP_ID_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GroupId({})", self.to_hex())
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A group member: exactly one authenticated device.
///
/// [`MemberId`] is the [`DeviceId`] of the member's Ed25519 public key. There
/// is no separate membership identity that could disagree with the device.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberId(DeviceId);

impl MemberId {
    /// Wrap a device identifier as a member identifier.
    pub const fn new(device_id: DeviceId) -> Self {
        Self(device_id)
    }

    /// The underlying device identifier.
    pub const fn device_id(self) -> DeviceId {
        self.0
    }
}

impl From<DeviceId> for MemberId {
    fn from(device_id: DeviceId) -> Self {
        Self(device_id)
    }
}

impl From<MemberId> for DeviceId {
    fn from(member: MemberId) -> Self {
        member.0
    }
}

impl fmt::Debug for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MemberId({})", self.0)
    }
}

impl fmt::Display for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// MLS-style epoch counter.
///
/// A group starts at [`Epoch::INITIAL`]; a successful commit advances by
/// exactly one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Epoch(u64);

impl Epoch {
    /// First epoch of a new group.
    pub const INITIAL: Self = Self(0);

    /// Build an epoch from its numeric value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Numeric value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next epoch, or `None` on overflow.
    pub fn checked_next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl From<u64> for Epoch {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<Epoch> for u64 {
    fn from(epoch: Epoch) -> Self {
        epoch.0
    }
}

impl fmt::Debug for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Epoch({})", self.0)
    }
}

impl fmt::Display for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_advances_by_one_and_stops_at_max() {
        assert_eq!(Epoch::INITIAL.checked_next(), Some(Epoch::new(1)));
        assert_eq!(Epoch::new(u64::MAX).checked_next(), None);
    }

    #[test]
    fn member_id_roundtrips_device_id() {
        let device = DeviceId::from_public_key(&[7u8; 32]);
        let member = MemberId::new(device);
        assert_eq!(member.device_id(), device);
        assert_eq!(DeviceId::from(member), device);
        assert_eq!(MemberId::from(device), member);
    }

    #[test]
    fn group_id_hex_is_stable() {
        let id = GroupId::from_bytes([0xab; GROUP_ID_LEN]);
        assert_eq!(id.to_hex(), "ab".repeat(GROUP_ID_LEN));
        assert_eq!(GroupId::from(*id.as_bytes()), id);
    }
}
