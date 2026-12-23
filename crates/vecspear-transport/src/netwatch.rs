//! Operating-system network event adapters.
//!
//! Each adapter translates native notifications into [`NetworkEvent`] and
//! implements [`NetworkEventSource`]. Adapters are non-blocking, deduplicate
//! repeated notifications, keep a bounded queue and report typed errors.
//!
//! Only platforms with an adapter in this build are listed. Elsewhere
//! [`PlatformNetworkWatcher::open`] returns an explicit unsupported variant;
//! callers can always use [`crate::path::ManualNetworkSource`].
//!
//! Unsafe code is confined to the platform modules and each call documents the
//! pointer or handle invariant it relies on.

use crate::path::{NetworkEvent, NetworkEventError, NetworkEventSource};

/// Default bounded local event queue for OS adapters.
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;

/// Bounded per-adapter counters. They never carry an address or interface name.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetworkEventCounters {
    /// Interface up/down observations emitted.
    pub interface_events: u64,
    /// Address added/removed observations emitted.
    pub address_events: u64,
    /// Availability changes emitted.
    pub availability_events: u64,
    /// Degradation observations emitted.
    pub degradation_events: u64,
    /// Repeated observations suppressed by deduplication.
    pub deduplicated: u64,
    /// Times the bounded queue overflowed.
    pub queue_overflows: u64,
    /// Native events dropped because a queue or kernel buffer was full.
    pub lost_events: u64,
    /// Successful resynchronizations.
    pub resyncs: u64,
    /// Notifications discarded as malformed.
    pub malformed: u64,
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::LinuxNetworkWatcher;

/// Adapts a [`NetworkEventSource`] into the path-manager event stream.
///
/// The pump keeps the current local/remote addresses so an address
/// notification can be turned into a `LocalAddressChanged` with the real
/// socket port. It never stores addresses in telemetry: only the private
/// fields of this helper.
pub struct PathEventPump<S> {
    source: S,
    local: Option<std::net::SocketAddr>,
    remote: Option<std::net::SocketAddr>,
}

impl<S: NetworkEventSource> PathEventPump<S> {
    /// Wrap a source.
    pub fn new(source: S) -> Self {
        Self {
            source,
            local: None,
            remote: None,
        }
    }

    /// Update the addresses used for mapping.
    pub fn set_addresses(
        &mut self,
        local: Option<std::net::SocketAddr>,
        remote: Option<std::net::SocketAddr>,
    ) {
        self.local = local;
        self.remote = remote;
    }

    /// Next mapped path event, or `None` when the source has nothing pending.
    ///
    /// Observable events that do not map (for example a resynchronization) are
    /// consumed and reported through the next call.
    pub fn poll(&mut self) -> Result<Option<crate::path::PathEvent>, NetworkEventError> {
        loop {
            let Some(event) = self.source.poll_network_event()? else {
                return Ok(None);
            };
            if let Some(mapped) = event.to_path_event(self.local, self.remote) {
                return Ok(Some(mapped));
            }
        }
    }

    /// The wrapped source.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// Mutable access to the wrapped source, for counters or resync.
    pub fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::WindowsNetworkWatcher;

/// The OS-backed watcher available on this build's platform.
///
/// The unsupported variant exists so callers compile and receive a typed
/// runtime answer on every platform instead of a silent no-op.
#[derive(Debug)]
pub enum PlatformNetworkWatcher {
    /// Linux netlink route watcher.
    ///
    /// Boxed because the netlink watcher is much larger than the other
    /// variants; the enum is created once per process.
    #[cfg(target_os = "linux")]
    Linux(Box<LinuxNetworkWatcher>),
    /// Windows IP Helper watcher.
    #[cfg(windows)]
    Windows(WindowsNetworkWatcher),
    /// No adapter is compiled for this platform.
    Unsupported {
        /// Platform label.
        platform: &'static str,
    },
}

impl PlatformNetworkWatcher {
    /// Open the platform watcher, or the unsupported variant.
    pub fn open() -> Self {
        #[cfg(target_os = "linux")]
        {
            match LinuxNetworkWatcher::open() {
                Ok(watcher) => return Self::Linux(Box::new(watcher)),
                Err(error) => {
                    // A failed open is still a typed error through poll.
                    return Self::Linux(Box::new(LinuxNetworkWatcher::failed(error)));
                }
            }
        }
        #[cfg(windows)]
        {
            match WindowsNetworkWatcher::open() {
                Ok(watcher) => return Self::Windows(watcher),
                Err(error) => return Self::Windows(WindowsNetworkWatcher::failed(error)),
            }
        }
        #[allow(unreachable_code)]
        Self::Unsupported {
            platform: std::env::consts::OS,
        }
    }

    /// Counters of the active adapter.
    pub fn counters(&self) -> NetworkEventCounters {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(watcher) => watcher.counters(),
            #[cfg(windows)]
            Self::Windows(watcher) => watcher.counters(),
            Self::Unsupported { .. } => NetworkEventCounters::default(),
        }
    }
}

impl NetworkEventSource for PlatformNetworkWatcher {
    fn poll_network_event(&mut self) -> Result<Option<NetworkEvent>, NetworkEventError> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(watcher) => watcher.poll_network_event(),
            #[cfg(windows)]
            Self::Windows(watcher) => watcher.poll_network_event(),
            Self::Unsupported { platform } => Err(NetworkEventError::Unsupported { platform }),
        }
    }

    fn resync(&mut self) -> Result<(), NetworkEventError> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(watcher) => watcher.resync(),
            #[cfg(windows)]
            Self::Windows(watcher) => watcher.resync(),
            Self::Unsupported { platform } => Err(NetworkEventError::Unsupported { platform }),
        }
    }
}

/// Map an OS error to the bounded typed form.
#[cfg(target_os = "linux")]
fn os_error(context: &'static str, error: &std::io::Error) -> NetworkEventError {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        NetworkEventError::PermissionDenied
    } else {
        NetworkEventError::Io {
            context,
            kind: error.kind(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;
    use crate::path::{ManualNetworkSource, PathEvent};

    #[test]
    fn pump_maps_bounded_events_and_skips_unmapped_ones() {
        let mut manual = ManualNetworkSource::with_capacity(4);
        assert!(manual.push(NetworkEvent::Resynchronized {
            interfaces: 2,
            addresses: 3
        }));
        assert!(manual.push(NetworkEvent::AvailabilityChanged { available: false }));
        let mut pump = PathEventPump::new(manual);
        assert_eq!(pump.poll(), Ok(Some(PathEvent::NetworkLost)));
        assert_eq!(pump.poll(), Ok(None));
    }

    #[test]
    fn pump_uses_current_local_address_for_address_events() {
        let local: SocketAddr = "10.0.0.5:4444".parse().unwrap();
        let mut manual = ManualNetworkSource::with_capacity(2);
        assert!(manual.push(NetworkEvent::AddressAdded {
            index: 1,
            address: local.ip()
        }));
        let mut pump = PathEventPump::new(manual);
        pump.set_addresses(Some(local), None);
        assert_eq!(
            pump.poll(),
            Ok(Some(PathEvent::LocalAddressChanged { local }))
        );
    }
}
