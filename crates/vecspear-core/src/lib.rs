#![forbid(unsafe_code)]
//! Shared foundational types for the VecSpear workspace.
//!
//! This crate intentionally stays small: identifiers live with the subsystem
//! that owns them, while protocol-wide limits and constants live here.

/// Name of the protocol, including the major version.
pub const PROTOCOL_NAME: &str = "vecspear/1";

/// Major protocol version implemented by this workspace.
pub const PROTOCOL_VERSION: u16 = 1;

/// TLS ALPN identifier for the direct QUIC transport.
pub const ALPN: &[u8] = b"vecspear/1";

/// Hard upper bound on a single framed message, including the frame type byte.
///
/// The limit is enforced before any allocation proportional to the declared
/// length is made.
pub const ABSOLUTE_MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Default maximum frame size used by the MVP.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 64 * 1024;

/// Default maximum application payload carried inside one message frame.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 48 * 1024;

/// Size limits applied by the framing and application layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum size of a frame body plus its type byte.
    pub max_frame_bytes: usize,
    /// Maximum application payload accepted inside a message frame.
    pub max_payload_bytes: usize,
}

impl Limits {
    /// Validated default limits.
    pub const DEFAULT: Self = Self {
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
    };

    /// Check that the limits are non-zero, bounded and internally consistent.
    pub fn validate(&self) -> Result<(), LimitError> {
        if self.max_frame_bytes == 0 {
            return Err(LimitError::ZeroFrameLimit);
        }
        if self.max_frame_bytes > ABSOLUTE_MAX_FRAME_BYTES {
            return Err(LimitError::FrameLimitTooLarge {
                requested: self.max_frame_bytes,
                absolute: ABSOLUTE_MAX_FRAME_BYTES,
            });
        }
        if self.max_payload_bytes == 0 || self.max_payload_bytes >= self.max_frame_bytes {
            return Err(LimitError::PayloadLimitOutOfRange {
                payload: self.max_payload_bytes,
                frame: self.max_frame_bytes,
            });
        }
        Ok(())
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a [`Limits`] value is unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitError {
    /// A zero frame limit would reject every frame.
    #[error("max_frame_bytes must be greater than zero")]
    ZeroFrameLimit,
    /// The frame limit exceeds the protocol's absolute ceiling.
    #[error("max_frame_bytes {requested} exceeds the absolute limit {absolute}")]
    FrameLimitTooLarge {
        /// Requested limit.
        requested: usize,
        /// Hard ceiling.
        absolute: usize,
    },
    /// The payload limit must be positive and smaller than the frame limit.
    #[error("max_payload_bytes {payload} must be in 1..{frame}")]
    PayloadLimitOutOfRange {
        /// Requested payload limit.
        payload: usize,
        /// Configured frame limit.
        frame: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_valid() {
        Limits::DEFAULT.validate().expect("default limits valid");
    }

    #[test]
    fn zero_frame_limit_rejected() {
        let limits = Limits {
            max_frame_bytes: 0,
            max_payload_bytes: 0,
        };
        assert_eq!(limits.validate(), Err(LimitError::ZeroFrameLimit));
    }

    #[test]
    fn payload_must_be_smaller_than_frame() {
        let limits = Limits {
            max_frame_bytes: 1024,
            max_payload_bytes: 1024,
        };
        assert!(matches!(
            limits.validate(),
            Err(LimitError::PayloadLimitOutOfRange { .. })
        ));
    }

    #[test]
    fn absolute_frame_ceiling_enforced() {
        let limits = Limits {
            max_frame_bytes: ABSOLUTE_MAX_FRAME_BYTES + 1,
            max_payload_bytes: 16,
        };
        assert!(matches!(
            limits.validate(),
            Err(LimitError::FrameLimitTooLarge { .. })
        ));
    }
}
