//! Windows IP Helper notification adapter.
//!
//! `NotifyIpInterfaceChange` and `NotifyUnicastIpAddressChange` deliver
//! callbacks on OS threads. Each callback only updates a mutex-protected,
//! bounded state; the application polls it later. Callbacks never block on I/O
//! and never panic across the FFI boundary.

#![allow(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::c_void;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, FreeMibTable, GetIpInterfaceTable, GetUnicastIpAddressTable,
    MibDeleteInstance, MibInitialNotification, NotifyIpInterfaceChange,
    NotifyUnicastIpAddressChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

use crate::netwatch::NetworkEventCounters;
use crate::path::{NetworkEvent, NetworkEventError, NetworkEventSource};

/// Default bounded local event queue.
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;
/// Hard cap on rows walked from an OS table during resynchronization.
const MAX_TABLE_ROWS: usize = 4096;

#[derive(Debug)]
struct State {
    queue: VecDeque<NetworkEvent>,
    capacity: usize,
    interfaces: BTreeMap<u32, bool>,
    addresses: BTreeSet<(u32, IpAddr)>,
    overflow: bool,
    dropped: u64,
    counters: NetworkEventCounters,
}

impl State {
    fn push(&mut self, event: NetworkEvent) {
        if self.overflow {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        if self.queue.len() >= self.capacity {
            self.dropped = self
                .dropped
                .saturating_add(self.queue.len() as u64)
                .saturating_add(1);
            self.queue.clear();
            self.overflow = true;
            self.counters.queue_overflows = self.counters.queue_overflows.saturating_add(1);
            self.counters.lost_events = self.counters.lost_events.saturating_add(1);
            return;
        }
        match event {
            NetworkEvent::InterfaceUp { .. } | NetworkEvent::InterfaceDown { .. } => {
                self.counters.interface_events = self.counters.interface_events.saturating_add(1)
            }
            NetworkEvent::AddressAdded { .. } | NetworkEvent::AddressRemoved { .. } => {
                self.counters.address_events = self.counters.address_events.saturating_add(1)
            }
            NetworkEvent::AvailabilityChanged { .. } => {
                self.counters.availability_events =
                    self.counters.availability_events.saturating_add(1)
            }
            NetworkEvent::PathDegraded { .. } => {
                self.counters.degradation_events =
                    self.counters.degradation_events.saturating_add(1)
            }
            NetworkEvent::Resynchronized { .. } => {}
        }
        self.queue.push_back(event);
    }
}

struct Shared {
    state: Mutex<State>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn on_interface(&self, index: u32, connected: bool, initial: bool) {
        let mut state = self.lock();
        let changed = state.interfaces.insert(index, connected) != Some(connected);
        if !changed {
            state.counters.deduplicated = state.counters.deduplicated.saturating_add(1);
        } else if !initial {
            state.push(if connected {
                NetworkEvent::InterfaceUp { index }
            } else {
                NetworkEvent::InterfaceDown { index }
            });
        }
    }

    fn on_address(&self, index: u32, address: IpAddr, added: bool, initial: bool) {
        let mut state = self.lock();
        let changed = if added {
            state.addresses.insert((index, address))
        } else {
            state.addresses.remove(&(index, address))
        };
        if !changed {
            state.counters.deduplicated = state.counters.deduplicated.saturating_add(1);
        } else if !initial {
            state.push(if added {
                NetworkEvent::AddressAdded { index, address }
            } else {
                NetworkEvent::AddressRemoved { index, address }
            });
        }
    }
}

/// Event source backed by Windows IP Helper notifications.
pub struct WindowsNetworkWatcher {
    shared: Arc<Shared>,
    /// Raw callback context; one strong `Arc<Shared>` reference.
    context: usize,
    interface_handle: usize,
    address_handle: usize,
    failed: Option<NetworkEventError>,
}

impl fmt::Debug for WindowsNetworkWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.shared.lock();
        f.debug_struct("WindowsNetworkWatcher")
            .field("queued", &state.queue.len())
            .field("interfaces", &state.interfaces.len())
            .field("addresses", &state.addresses.len())
            .field("overflow", &state.overflow)
            .field("counters", &state.counters)
            .finish()
    }
}

impl WindowsNetworkWatcher {
    /// Register interface and unicast-address notifications.
    pub fn open() -> Result<Self, NetworkEventError> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                queue: VecDeque::new(),
                capacity: DEFAULT_QUEUE_CAPACITY,
                interfaces: BTreeMap::new(),
                addresses: BTreeSet::new(),
                overflow: false,
                dropped: 0,
                counters: NetworkEventCounters::default(),
            }),
        });
        // SAFETY: into_raw keeps the reference alive; it is reclaimed exactly
        // once in Drop after both notifications are cancelled.
        let context = Arc::into_raw(Arc::clone(&shared)) as *const c_void;
        let mut interface_handle: HANDLE = std::ptr::null_mut();
        // SAFETY: callback is a valid extern "system" function, context is a
        // live Arc pointer and the out-pointer is valid. Initial notification
        // seeds current state without emitting events.
        let interface_code = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_callback),
                context,
                true,
                &mut interface_handle,
            )
        };
        if interface_code != 0 {
            // SAFETY: the raw reference was created above and is reclaimed once.
            drop(unsafe { Arc::from_raw(context as *const Shared) });
            return Err(win_error("interface notifications", interface_code));
        }
        let mut address_handle: HANDLE = std::ptr::null_mut();
        // SAFETY: same invariants as the interface registration.
        let address_code = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(address_callback),
                context,
                true,
                &mut address_handle,
            )
        };
        if address_code != 0 {
            // SAFETY: the interface handle is live and owned here.
            unsafe {
                CancelMibChangeNotify2(interface_handle);
            }
            // SAFETY: reclaim the one raw reference.
            drop(unsafe { Arc::from_raw(context as *const Shared) });
            return Err(win_error("address notifications", address_code));
        }
        Ok(Self {
            shared,
            context: context as usize,
            interface_handle: interface_handle as usize,
            address_handle: address_handle as usize,
            failed: None,
        })
    }

    /// Build a watcher that reports a typed open failure on first poll.
    pub fn failed(error: NetworkEventError) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    queue: VecDeque::new(),
                    capacity: DEFAULT_QUEUE_CAPACITY,
                    interfaces: BTreeMap::new(),
                    addresses: BTreeSet::new(),
                    overflow: false,
                    dropped: 0,
                    counters: NetworkEventCounters::default(),
                }),
            }),
            context: 0,
            interface_handle: 0,
            address_handle: 0,
            failed: Some(error),
        }
    }

    /// Counters of this adapter.
    pub fn counters(&self) -> NetworkEventCounters {
        self.shared.lock().counters
    }

    /// Number of events waiting in the bounded queue.
    pub fn queued(&self) -> usize {
        self.shared.lock().queue.len()
    }

    /// Rebuild interface and address state from the current OS tables.
    pub fn resync(&mut self) -> Result<(), NetworkEventError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        // Hold the state lock across the snapshot and replacement so a
        // callback cannot slip an update between them. Callbacks only take this
        // same mutex and never block on I/O, so there is no lock inversion.
        let mut state = self.shared.lock();
        let mut interfaces = BTreeMap::new();
        // SAFETY: table is null-initialized and freed below on success.
        let mut interface_table: *mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPINTERFACE_TABLE =
            std::ptr::null_mut();
        // SAFETY: out-pointer is valid; the OS owns the returned table.
        let interface_code = unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut interface_table) };
        if interface_code != 0 {
            return Err(win_error("interface table", interface_code));
        }
        if !interface_table.is_null() {
            // SAFETY: the OS returned a table with NumEntries rows. The loop is
            // additionally capped so a corrupt count cannot walk out of it.
            unsafe {
                let entries = (*interface_table).NumEntries as usize;
                let base = (*interface_table).Table.as_ptr();
                for index in 0..entries.min(MAX_TABLE_ROWS) {
                    let row = &*base.add(index);
                    interfaces.insert(row.InterfaceIndex, row.Connected);
                }
                FreeMibTable(interface_table as *const c_void);
            }
        }

        let mut addresses = BTreeSet::new();
        // SAFETY: same pattern as the interface table.
        let mut address_table: *mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_TABLE =
            std::ptr::null_mut();
        // SAFETY: out-pointer is valid; the OS owns the returned table.
        let address_code = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut address_table) };
        if address_code != 0 {
            return Err(win_error("address table", address_code));
        }
        if !address_table.is_null() {
            // SAFETY: as above; address_of only reads the row's union fields.
            unsafe {
                let entries = (*address_table).NumEntries as usize;
                let base = (*address_table).Table.as_ptr();
                for index in 0..entries.min(MAX_TABLE_ROWS) {
                    let row = &*base.add(index);
                    if let Some(address) = address_of(row) {
                        addresses.insert((row.InterfaceIndex, address));
                    }
                }
                FreeMibTable(address_table as *const c_void);
            }
        }

        state.queue.clear();
        state.overflow = false;
        state.dropped = 0;
        state.interfaces = interfaces;
        state.addresses = addresses;
        state.counters.resyncs = state.counters.resyncs.saturating_add(1);
        let interfaces = state.interfaces.len().min(usize::from(u16::MAX)) as u16;
        let addresses = state.addresses.len().min(usize::from(u16::MAX)) as u16;
        state.push(NetworkEvent::Resynchronized {
            interfaces,
            addresses,
        });
        Ok(())
    }
}

impl NetworkEventSource for WindowsNetworkWatcher {
    fn poll_network_event(&mut self) -> Result<Option<NetworkEvent>, NetworkEventError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let mut state = self.shared.lock();
        if state.overflow {
            return Err(NetworkEventError::LostEvents {
                dropped: state.dropped,
            });
        }
        Ok(state.queue.pop_front())
    }

    fn resync(&mut self) -> Result<(), NetworkEventError> {
        WindowsNetworkWatcher::resync(self)
    }
}

impl Drop for WindowsNetworkWatcher {
    fn drop(&mut self) {
        if self.interface_handle != 0 {
            // SAFETY: handle was returned by the matching Notify call and is
            // cancelled exactly once here.
            unsafe {
                CancelMibChangeNotify2(self.interface_handle as HANDLE);
            }
            self.interface_handle = 0;
        }
        if self.address_handle != 0 {
            // SAFETY: same invariant as the interface handle.
            unsafe {
                CancelMibChangeNotify2(self.address_handle as HANDLE);
            }
            self.address_handle = 0;
        }
        if self.context != 0 {
            // SAFETY: CancelMibChangeNotify2 returned, so no callback is
            // running; the one raw strong reference is reclaimed here.
            drop(unsafe { Arc::from_raw(self.context as *const Shared) });
            self.context = 0;
        }
    }
}

unsafe extern "system" fn interface_callback(
    context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    notification: MIB_NOTIFICATION_TYPE,
) {
    if context.is_null() || row.is_null() {
        return;
    }
    // SAFETY: context is the Arc<Shared> pointer kept alive until cancellation;
    // row is valid for the duration of this callback.
    let shared = unsafe { &*(context as *const Shared) };
    let row = unsafe { &*row };
    let initial = notification == MibInitialNotification;
    let connected = if notification == MibDeleteInstance {
        false
    } else {
        row.Connected
    };
    shared.on_interface(row.InterfaceIndex, connected, initial);
}

unsafe extern "system" fn address_callback(
    context: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    notification: MIB_NOTIFICATION_TYPE,
) {
    if context.is_null() || row.is_null() {
        return;
    }
    // SAFETY: as in interface_callback.
    let shared = unsafe { &*(context as *const Shared) };
    let row = unsafe { &*row };
    let Some(address) = (unsafe { address_of(row) }) else {
        return;
    };
    let added = notification != MibDeleteInstance;
    shared.on_address(
        row.InterfaceIndex,
        address,
        added,
        notification == MibInitialNotification,
    );
}

/// Read the unicast address from a row.
///
/// # Safety
///
/// `row` must point to a valid `MIB_UNICASTIPADDRESS_ROW` for this call.
unsafe fn address_of(row: &MIB_UNICASTIPADDRESS_ROW) -> Option<IpAddr> {
    match row.Address.si_family {
        AF_INET => {
            let raw = row.Address.Ipv4.sin_addr.S_un.S_addr;
            Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
        }
        AF_INET6 => {
            let bytes = row.Address.Ipv6.sin6_addr.u.Byte;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn win_error(context: &'static str, code: u32) -> NetworkEventError {
    if code == ERROR_ACCESS_DENIED {
        NetworkEventError::PermissionDenied
    } else {
        NetworkEventError::Io {
            context,
            kind: std::io::Error::from_raw_os_error(code as i32).kind(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_poll_and_resync() {
        let mut watcher = match WindowsNetworkWatcher::open() {
            Ok(watcher) => watcher,
            Err(NetworkEventError::PermissionDenied) => return,
            Err(error) => panic!("open: {error}"),
        };
        // Drain initial notification seeds without requiring any event.
        let _ = watcher.poll_network_event().expect("poll");
        watcher.resync().expect("resync");
        let event = watcher
            .poll_network_event()
            .expect("poll")
            .expect("resync event");
        assert!(matches!(event, NetworkEvent::Resynchronized { .. }));
        assert!(watcher.counters().resyncs >= 1);
    }

    #[test]
    fn failed_watcher_is_typed() {
        let mut watcher = WindowsNetworkWatcher::failed(NetworkEventError::PermissionDenied);
        assert_eq!(
            watcher.poll_network_event(),
            Err(NetworkEventError::PermissionDenied)
        );
        assert_eq!(watcher.resync(), Err(NetworkEventError::PermissionDenied));
    }

    fn watcher_for_tests() -> WindowsNetworkWatcher {
        WindowsNetworkWatcher::failed(NetworkEventError::PermissionDenied)
    }

    #[test]
    fn initial_state_is_seeded_without_emitting() {
        let watcher = watcher_for_tests();
        let shared = Arc::clone(&watcher.shared);
        shared.on_interface(7, true, true);
        shared.on_address(7, "10.0.0.7".parse().unwrap(), true, true);
        let state = shared.lock();
        assert_eq!(state.interfaces.get(&7), Some(&true));
        assert!(state.addresses.contains(&(7, "10.0.0.7".parse().unwrap())));
        assert!(state.queue.is_empty());
    }

    #[test]
    fn notifications_are_deduplicated() {
        let watcher = watcher_for_tests();
        let shared = Arc::clone(&watcher.shared);
        shared.on_interface(7, true, false);
        shared.on_interface(7, true, false);
        shared.on_address(7, "10.0.0.7".parse().unwrap(), true, false);
        shared.on_address(7, "10.0.0.7".parse().unwrap(), true, false);
        let mut state = shared.lock();
        assert_eq!(state.queue.len(), 2);
        assert!(state.counters.deduplicated >= 2);
        assert!(matches!(
            state.queue.pop_front(),
            Some(NetworkEvent::InterfaceUp { index: 7 })
        ));
    }

    #[test]
    fn interface_and_address_events_reconcile_in_order() {
        let watcher = watcher_for_tests();
        let shared = Arc::clone(&watcher.shared);
        let address: IpAddr = "10.0.0.7".parse().unwrap();
        shared.on_interface(7, true, false);
        shared.on_address(7, address, true, false);
        shared.on_address(7, address, false, false);
        shared.on_interface(7, false, false);
        let mut state = shared.lock();
        assert_eq!(state.interfaces.get(&7), Some(&false));
        assert!(!state.addresses.contains(&(7, address)));
        let events: Vec<_> = state.queue.drain(..).collect();
        assert_eq!(
            events,
            vec![
                NetworkEvent::InterfaceUp { index: 7 },
                NetworkEvent::AddressAdded { index: 7, address },
                NetworkEvent::AddressRemoved { index: 7, address },
                NetworkEvent::InterfaceDown { index: 7 },
            ]
        );
    }

    #[test]
    fn overflow_is_bounded_and_requires_resync() {
        let watcher = watcher_for_tests();
        let shared = Arc::clone(&watcher.shared);
        for index in 0..=(DEFAULT_QUEUE_CAPACITY as u32) {
            shared.on_interface(index, true, false);
        }
        let state = shared.lock();
        assert!(state.overflow);
        assert!(state.queue.len() <= DEFAULT_QUEUE_CAPACITY);
        assert!(state.counters.lost_events >= 1);
    }

    #[test]
    fn concurrent_storm_stays_bounded() {
        let watcher = watcher_for_tests();
        let shared = Arc::clone(&watcher.shared);
        let mut threads = Vec::new();
        for thread in 0..4u32 {
            let shared = Arc::clone(&shared);
            threads.push(std::thread::spawn(move || {
                for step in 0..100u32 {
                    let index = thread * 100 + step;
                    shared.on_interface(index, step % 2 == 0, false);
                    shared.on_address(index, "10.1.2.3".parse().unwrap(), true, false);
                }
            }));
        }
        for thread in threads {
            thread.join().expect("storm thread");
        }
        let state = shared.lock();
        assert!(state.queue.len() <= DEFAULT_QUEUE_CAPACITY);
        assert!(state.interfaces.len() <= 400);
    }

    #[test]
    fn repeated_open_and_drop_keeps_callback_context_valid() {
        for _ in 0..16 {
            match WindowsNetworkWatcher::open() {
                Ok(watcher) => drop(watcher),
                Err(NetworkEventError::PermissionDenied) => return,
                Err(error) => panic!("open: {error}"),
            }
        }
    }
}
