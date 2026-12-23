//! Linux netlink route adapter.
//!
//! A `NETLINK_ROUTE` socket subscribed to link and IPv4/IPv6 address groups is
//! read non-blocking. Kernel messages are parsed into deduplicated
//! [`NetworkEvent`]s. A kernel receive-buffer overflow (`ENOBUFS`) or a local
//! queue overflow sets a resynchronization flag; [`LinuxNetworkWatcher::resync`]
//! performs a full `RTM_GETLINK`/`RTM_GETADDR` dump and rebuilds the view.

#![allow(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

use crate::netwatch::NetworkEventCounters;
use crate::path::{NetworkEvent, NetworkEventError, NetworkEventSource};

/// Default bounded local event queue.
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;
const RECEIVE_BUFFER: usize = 32 * 1024;
const RESYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const POLL_SLICE_MS: i32 = 100;

/// Event source backed by Linux netlink route notifications.
pub struct LinuxNetworkWatcher {
    fd: RawFd,
    queue: VecDeque<NetworkEvent>,
    capacity: usize,
    interfaces: BTreeMap<u32, bool>,
    addresses: BTreeSet<(u32, IpAddr)>,
    link_dump_seq: Option<u32>,
    addr_dump_seq: Option<u32>,
    next_seq: u32,
    needs_resync: bool,
    dropped: u64,
    closed: bool,
    failed: Option<NetworkEventError>,
    counters: NetworkEventCounters,
}

impl fmt::Debug for LinuxNetworkWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxNetworkWatcher")
            .field("queued", &self.queue.len())
            .field("interfaces", &self.interfaces.len())
            .field("addresses", &self.addresses.len())
            .field("needs_resync", &self.needs_resync)
            .field("closed", &self.closed)
            .field("counters", &self.counters)
            .finish()
    }
}

impl LinuxNetworkWatcher {
    /// Open the netlink socket and subscribe to link and address groups.
    pub fn open() -> Result<Self, NetworkEventError> {
        // SAFETY: socket(2) has no pointer arguments. The returned fd is
        // checked before it is stored.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(super::os_error(
                "netlink socket",
                &io::Error::last_os_error(),
            ));
        }
        let watcher = Self {
            fd,
            queue: VecDeque::new(),
            capacity: DEFAULT_QUEUE_CAPACITY,
            interfaces: BTreeMap::new(),
            addresses: BTreeSet::new(),
            link_dump_seq: None,
            addr_dump_seq: None,
            next_seq: 1,
            needs_resync: false,
            dropped: 0,
            closed: false,
            failed: None,
            counters: NetworkEventCounters::default(),
        };
        watcher.bind()?;
        Ok(watcher)
    }

    /// Build a watcher that reports a typed open failure on first poll.
    pub fn failed(error: NetworkEventError) -> Self {
        Self {
            fd: -1,
            queue: VecDeque::new(),
            capacity: DEFAULT_QUEUE_CAPACITY,
            interfaces: BTreeMap::new(),
            addresses: BTreeSet::new(),
            link_dump_seq: None,
            addr_dump_seq: None,
            next_seq: 1,
            needs_resync: false,
            dropped: 0,
            closed: true,
            failed: Some(error),
            counters: NetworkEventCounters::default(),
        }
    }

    fn bind(&self) -> Result<(), NetworkEventError> {
        // SAFETY: addr is a fully initialized sockaddr_nl and the length is its
        // exact size. bind only reads that many bytes.
        unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as u16;
            addr.nl_groups =
                (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR) as u32;
            let result = libc::bind(
                self.fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            );
            if result < 0 {
                return Err(super::os_error("netlink bind", &io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    /// Counters of this adapter.
    pub fn counters(&self) -> NetworkEventCounters {
        self.counters
    }

    /// Number of events waiting in the bounded queue.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    fn push(&mut self, event: NetworkEvent) {
        if self.needs_resync {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        if self.queue.len() >= self.capacity {
            self.dropped = self
                .dropped
                .saturating_add(self.queue.len() as u64)
                .saturating_add(1);
            self.queue.clear();
            self.needs_resync = true;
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

    /// Read every pending netlink datagram without blocking.
    fn drain(&mut self) -> Result<(), NetworkEventError> {
        let mut buffer = [0u8; RECEIVE_BUFFER];
        loop {
            // SAFETY: buffer is valid for its length and recv writes at most
            // that many bytes into it.
            let received = unsafe {
                libc::recv(
                    self.fd,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if received < 0 {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(libc::EAGAIN) => Ok(()),
                    Some(libc::EINTR) => continue,
                    Some(libc::ENOBUFS) => {
                        self.needs_resync = true;
                        self.counters.lost_events = self.counters.lost_events.saturating_add(1);
                        Ok(())
                    }
                    _ => Err(super::os_error("netlink recv", &error)),
                };
            }
            if received == 0 {
                self.closed = true;
                return Err(NetworkEventError::Closed);
            }
            let len = received as usize;
            if len > buffer.len() {
                self.counters.malformed = self.counters.malformed.saturating_add(1);
                return Err(NetworkEventError::Malformed {
                    detail: "datagram larger than the bounded receive buffer",
                });
            }
            self.parse(&buffer[..len])?;
        }
    }

    /// Parse one netlink datagram.
    fn parse(&mut self, data: &[u8]) -> Result<(), NetworkEventError> {
        let mut offset = 0usize;
        while offset + size_of::<libc::nlmsghdr>() <= data.len() {
            // SAFETY: the bound above guarantees a full nlmsghdr is readable.
            // read_unaligned accepts the packed stream offset.
            let header = unsafe {
                std::ptr::read_unaligned(data.as_ptr().add(offset) as *const libc::nlmsghdr)
            };
            let message_len = header.nlmsg_len as usize;
            if message_len < size_of::<libc::nlmsghdr>() || offset + message_len > data.len() {
                self.counters.malformed = self.counters.malformed.saturating_add(1);
                return Err(NetworkEventError::Malformed {
                    detail: "netlink message length out of bounds",
                });
            }
            let payload = &data[offset + size_of::<libc::nlmsghdr>()..offset + message_len];
            let kind = header.nlmsg_type;
            if kind == libc::NLMSG_DONE as u16 {
                if Some(header.nlmsg_seq) == self.link_dump_seq {
                    self.link_dump_seq = None;
                }
                if Some(header.nlmsg_seq) == self.addr_dump_seq {
                    self.addr_dump_seq = None;
                }
            } else if kind == libc::NLMSG_ERROR as u16 {
                // SAFETY: an NLMSG_ERROR payload starts with nlmsgerr. Only
                // the error code is read, and the payload bound is checked.
                if payload.len() < size_of::<libc::nlmsgerr>() {
                    self.counters.malformed = self.counters.malformed.saturating_add(1);
                    return Err(NetworkEventError::Malformed {
                        detail: "short netlink error",
                    });
                }
                let code = unsafe {
                    std::ptr::read_unaligned(payload.as_ptr() as *const libc::nlmsgerr).error
                };
                if code == 0 {
                    // Acknowledgement, nothing to do.
                } else if code == -libc::ENOBUFS {
                    self.needs_resync = true;
                    self.counters.lost_events = self.counters.lost_events.saturating_add(1);
                } else {
                    return Err(NetworkEventError::Io {
                        context: "netlink request",
                        kind: io::Error::from_raw_os_error(-code).kind(),
                    });
                }
            } else if kind == libc::RTM_NEWLINK || kind == libc::RTM_DELLINK {
                self.parse_link(&header, payload)?;
            } else if kind == libc::RTM_NEWADDR || kind == libc::RTM_DELADDR {
                self.parse_addr(&header, payload)?;
            }
            let aligned = nlmsg_align(message_len);
            if aligned == 0 || offset + aligned <= offset {
                break;
            }
            offset += aligned;
        }
        Ok(())
    }

    fn parse_link(
        &mut self,
        header: &libc::nlmsghdr,
        payload: &[u8],
    ) -> Result<(), NetworkEventError> {
        if payload.len() < size_of::<libc::ifinfomsg>() {
            self.counters.malformed = self.counters.malformed.saturating_add(1);
            return Err(NetworkEventError::Malformed {
                detail: "short link message",
            });
        }
        // SAFETY: the length check above guarantees a full ifinfomsg.
        let info = unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const libc::ifinfomsg) };
        let index = info.ifi_index as u32;
        let dumping = Some(header.nlmsg_seq) == self.link_dump_seq;
        if header.nlmsg_type == libc::RTM_DELLINK {
            if !dumping {
                if self.interfaces.remove(&index) == Some(true) {
                    self.push(NetworkEvent::InterfaceDown { index });
                } else {
                    self.counters.deduplicated = self.counters.deduplicated.saturating_add(1);
                }
            }
            return Ok(());
        }
        let up = info.ifi_flags & libc::IFF_UP as u32 != 0
            && info.ifi_flags & libc::IFF_RUNNING as u32 != 0;
        let changed = self.interfaces.insert(index, up) != Some(up);
        if !changed {
            self.counters.deduplicated = self.counters.deduplicated.saturating_add(1);
        } else if !dumping {
            self.push(if up {
                NetworkEvent::InterfaceUp { index }
            } else {
                NetworkEvent::InterfaceDown { index }
            });
        }
        Ok(())
    }

    fn parse_addr(
        &mut self,
        header: &libc::nlmsghdr,
        payload: &[u8],
    ) -> Result<(), NetworkEventError> {
        if payload.len() < size_of::<libc::ifaddrmsg>() {
            self.counters.malformed = self.counters.malformed.saturating_add(1);
            return Err(NetworkEventError::Malformed {
                detail: "short address message",
            });
        }
        // SAFETY: the length check above guarantees a full ifaddrmsg.
        let info = unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const libc::ifaddrmsg) };
        let index = info.ifa_index;
        let mut local: Option<IpAddr> = None;
        let mut address: Option<IpAddr> = None;
        let mut offset = ifaddr_align(size_of::<libc::ifaddrmsg>());
        while offset + size_of::<libc::rtattr>() <= payload.len() {
            // SAFETY: the bound above guarantees a full rtattr.
            let attr = unsafe {
                std::ptr::read_unaligned(payload.as_ptr().add(offset) as *const libc::rtattr)
            };
            let attr_len = attr.rta_len as usize;
            if attr_len < size_of::<libc::rtattr>() || offset + attr_len > payload.len() {
                self.counters.malformed = self.counters.malformed.saturating_add(1);
                return Err(NetworkEventError::Malformed {
                    detail: "netlink attribute length out of bounds",
                });
            }
            let value = &payload[offset + size_of::<libc::rtattr>()..offset + attr_len];
            let parsed = match (attr.rta_type, info.ifa_family as i32) {
                (libc::IFA_LOCAL, libc::AF_INET) => ipv4(value),
                (libc::IFA_ADDRESS, libc::AF_INET) => ipv4(value),
                (libc::IFA_ADDRESS, libc::AF_INET6) => ipv6(value),
                _ => None,
            };
            match attr.rta_type {
                libc::IFA_LOCAL => local = parsed.or(local),
                libc::IFA_ADDRESS => address = parsed.or(address),
                _ => {}
            }
            let aligned = rta_align(attr_len);
            if aligned == 0 {
                break;
            }
            offset += aligned;
        }
        let Some(address) = local.or(address) else {
            return Ok(());
        };
        let dumping = Some(header.nlmsg_seq) == self.addr_dump_seq;
        if header.nlmsg_type == libc::RTM_DELADDR {
            if self.addresses.remove(&(index, address)) {
                if !dumping {
                    self.push(NetworkEvent::AddressRemoved { index, address });
                }
            } else {
                self.counters.deduplicated = self.counters.deduplicated.saturating_add(1);
            }
        } else if self.addresses.insert((index, address)) {
            if !dumping {
                self.push(NetworkEvent::AddressAdded { index, address });
            }
        } else {
            self.counters.deduplicated = self.counters.deduplicated.saturating_add(1);
        }
        Ok(())
    }

    fn send_dump(&mut self, request: u16) -> Result<Option<u32>, NetworkEventError> {
        let sequence = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        // A dump request needs its address-family payload: ifinfomsg for links,
        // ifaddrmsg for addresses. A header alone gets no kernel reply.
        let payload_len = if request == libc::RTM_GETLINK {
            size_of::<libc::ifinfomsg>()
        } else {
            size_of::<libc::ifaddrmsg>()
        };
        let total = size_of::<libc::nlmsghdr>() + payload_len;
        let mut bytes = [0u8; size_of::<libc::nlmsghdr>() + size_of::<libc::ifinfomsg>()];
        let mut header: libc::nlmsghdr = unsafe { std::mem::zeroed() };
        header.nlmsg_len = total as u32;
        header.nlmsg_type = request;
        header.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
        header.nlmsg_seq = sequence;
        // SAFETY: the array is at least one nlmsghdr long; write_unaligned
        // accepts the packed byte offset.
        unsafe {
            std::ptr::write_unaligned(bytes.as_mut_ptr() as *mut libc::nlmsghdr, header);
        }
        // SAFETY: bytes is fully initialized for `total` bytes, and destination
        // is a fully initialized sockaddr_nl.
        unsafe {
            let mut destination: libc::sockaddr_nl = std::mem::zeroed();
            destination.nl_family = libc::AF_NETLINK as u16;
            let sent = libc::sendto(
                self.fd,
                bytes.as_ptr().cast(),
                total,
                0,
                &destination as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            );
            if sent < 0 {
                return Err(super::os_error("netlink dump", &io::Error::last_os_error()));
            }
        }
        Ok(Some(sequence))
    }

    /// Rebuild the interface/address view from full netlink dumps.
    ///
    /// Queued events are discarded because they may be older than the
    /// snapshot. Returns `Resynchronized` with counts on the next poll.
    pub fn resync(&mut self) -> Result<(), NetworkEventError> {
        if self.closed && self.failed.is_none() {
            return Err(NetworkEventError::Closed);
        }
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        self.queue.clear();
        self.interfaces.clear();
        self.addresses.clear();
        self.dropped = 0;
        let deadline = std::time::Instant::now() + RESYNC_TIMEOUT;
        // One netlink dump at a time: a second concurrent dump on the same
        // socket is refused with EBUSY.
        self.link_dump_seq = self.send_dump(libc::RTM_GETLINK)?;
        self.wait_dump(true, deadline)?;
        self.addr_dump_seq = self.send_dump(libc::RTM_GETADDR)?;
        self.wait_dump(false, deadline)?;
        self.needs_resync = false;
        self.counters.resyncs = self.counters.resyncs.saturating_add(1);
        self.queue.push_back(NetworkEvent::Resynchronized {
            interfaces: self.interfaces.len().min(usize::from(u16::MAX)) as u16,
            addresses: self.addresses.len().min(usize::from(u16::MAX)) as u16,
        });
        Ok(())
    }

    fn wait_dump(
        &mut self,
        link: bool,
        deadline: std::time::Instant,
    ) -> Result<(), NetworkEventError> {
        while (if link {
            self.link_dump_seq
        } else {
            self.addr_dump_seq
        })
        .is_some()
            && std::time::Instant::now() < deadline
        {
            // SAFETY: one pollfd is initialized and its fd is owned by self.
            let ready = unsafe {
                let mut pollfd = libc::pollfd {
                    fd: self.fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                libc::poll(&mut pollfd, 1, POLL_SLICE_MS)
            };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(super::os_error("netlink poll", &error));
            }
            if ready > 0 {
                self.drain()?;
            }
        }
        if (if link {
            self.link_dump_seq
        } else {
            self.addr_dump_seq
        })
        .is_some()
        {
            self.link_dump_seq = None;
            self.addr_dump_seq = None;
            self.needs_resync = true;
            return Err(NetworkEventError::Io {
                context: "resync",
                kind: io::ErrorKind::TimedOut,
            });
        }
        Ok(())
    }
}

impl NetworkEventSource for LinuxNetworkWatcher {
    fn poll_network_event(&mut self) -> Result<Option<NetworkEvent>, NetworkEventError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if self.closed {
            return Err(NetworkEventError::Closed);
        }
        if let Some(event) = self.queue.pop_front() {
            return Ok(Some(event));
        }
        self.drain()?;
        if self.needs_resync {
            return Err(NetworkEventError::LostEvents {
                dropped: self.dropped,
            });
        }
        Ok(self.queue.pop_front())
    }

    fn resync(&mut self) -> Result<(), NetworkEventError> {
        LinuxNetworkWatcher::resync(self)
    }
}

impl Drop for LinuxNetworkWatcher {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: fd is owned by this watcher and closed exactly once.
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn ifaddr_align(len: usize) -> usize {
    (len + 3) & !3
}

fn rta_align(len: usize) -> usize {
    (len + 3) & !3
}

fn ipv4(bytes: &[u8]) -> Option<IpAddr> {
    let octets: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(octets)))
}

fn ipv6(bytes: &[u8]) -> Option<IpAddr> {
    let octets: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_matches_netlink_macros() {
        for len in 0..17usize {
            assert_eq!(nlmsg_align(len), (len + 3) & !3);
            assert_eq!(rta_align(len), (len + 3) & !3);
            assert_eq!(ifaddr_align(len), (len + 3) & !3);
        }
    }

    #[test]
    fn address_parsers_require_full_length() {
        assert_eq!(ipv4(&[10, 0, 0]), None);
        assert_eq!(
            ipv4(&[10, 0, 0, 1]),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert_eq!(ipv6(&[0; 15]), None);
        assert!(ipv6(&[0; 16]).is_some());
    }

    #[test]
    fn open_subscribes_and_drop_releases() {
        let watcher = match LinuxNetworkWatcher::open() {
            Ok(watcher) => watcher,
            Err(NetworkEventError::PermissionDenied) => return,
            Err(error) => panic!("open: {error}"),
        };
        // No assertion on kernel state here; resync exercises the dump path.
        let mut watcher = watcher;
        watcher.resync().expect("resync");
        let event = watcher
            .poll_network_event()
            .expect("poll")
            .expect("resync event");
        assert!(matches!(event, NetworkEvent::Resynchronized { .. }));
        assert!(watcher.counters().resyncs >= 1);
    }

    /// One RTM_NEWADDR/RTM_DELADDR message with an IFA_ADDRESS attribute.
    fn address_message(kind: u16, index: u32, address: [u8; 4]) -> Vec<u8> {
        let attr_len = size_of::<libc::rtattr>() + address.len();
        let total =
            size_of::<libc::nlmsghdr>() + size_of::<libc::ifaddrmsg>() + rta_align(attr_len);
        let mut bytes = vec![0u8; total];
        // SAFETY: the buffer is sized for both structures and the attribute;
        // write_unaligned accepts packed offsets.
        unsafe {
            let header = bytes.as_mut_ptr() as *mut libc::nlmsghdr;
            std::ptr::write_unaligned(
                header,
                libc::nlmsghdr {
                    nlmsg_len: total as u32,
                    nlmsg_type: kind,
                    nlmsg_flags: 0,
                    nlmsg_seq: 0,
                    nlmsg_pid: 0,
                },
            );
            let info = bytes.as_mut_ptr().add(size_of::<libc::nlmsghdr>()) as *mut libc::ifaddrmsg;
            std::ptr::write_unaligned(
                info,
                libc::ifaddrmsg {
                    ifa_family: libc::AF_INET as u8,
                    ifa_prefixlen: 24,
                    ifa_flags: 0,
                    ifa_scope: 0,
                    ifa_index: index,
                },
            );
            let attr = bytes
                .as_mut_ptr()
                .add(size_of::<libc::nlmsghdr>() + size_of::<libc::ifaddrmsg>())
                as *mut libc::rtattr;
            std::ptr::write_unaligned(
                attr,
                libc::rtattr {
                    rta_len: attr_len as u16,
                    rta_type: libc::IFA_ADDRESS as u16,
                },
            );
            std::ptr::copy_nonoverlapping(
                address.as_ptr(),
                bytes.as_mut_ptr().add(
                    size_of::<libc::nlmsghdr>()
                        + size_of::<libc::ifaddrmsg>()
                        + size_of::<libc::rtattr>(),
                ),
                address.len(),
            );
        }
        bytes
    }

    #[test]
    fn duplicate_address_notifications_are_deduplicated() {
        let mut watcher = match LinuxNetworkWatcher::open() {
            Ok(watcher) => watcher,
            Err(NetworkEventError::PermissionDenied) => return,
            Err(error) => panic!("open: {error}"),
        };
        let bytes = address_message(libc::RTM_NEWADDR as u16, 9, [10, 9, 9, 9]);
        watcher.parse(&bytes).expect("first");
        watcher.parse(&bytes).expect("second");
        assert!(matches!(
            watcher.poll_network_event(),
            Ok(Some(NetworkEvent::AddressAdded { .. }))
        ));
        assert!(matches!(watcher.poll_network_event(), Ok(None)));
        assert!(watcher.counters().deduplicated >= 1);
    }

    #[test]
    fn queue_overflow_requires_resync() {
        let mut watcher = match LinuxNetworkWatcher::open() {
            Ok(watcher) => watcher,
            Err(NetworkEventError::PermissionDenied) => return,
            Err(error) => panic!("open: {error}"),
        };
        for index in 0..=DEFAULT_QUEUE_CAPACITY {
            watcher.push(NetworkEvent::InterfaceUp {
                index: index as u32,
            });
        }
        assert!(watcher.needs_resync);
        assert!(matches!(
            watcher.poll_network_event(),
            Err(NetworkEventError::LostEvents { .. })
        ));
        watcher.resync().expect("resync");
        assert!(!watcher.needs_resync);
        assert!(matches!(
            watcher.poll_network_event(),
            Ok(Some(NetworkEvent::Resynchronized { .. }))
        ));
    }
}
