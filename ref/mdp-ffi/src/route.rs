//! Which local address to bind: the source address the system would use
//! toward a peer (`core-api.md`, gap H2).
//!
//! A UDP socket bound to the wildcard address and connected to a target
//! has, as its local address, the source the system's routing table picks
//! for that target. Connecting a UDP socket sends nothing. The probe socket
//! is closed at once and never carries a packet, so spec 06, UDP rule 4
//! (send from where you receive) is not touched: the endpoint's own socket
//! is then bound to the specific address found.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};

/// Where a route is probed toward when no peer address is known: TEST-NET-1
/// (RFC 5737), which is never assigned, so the system answers with the
/// source address of its default route.
pub(crate) const DEFAULT_TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9);

/// Finds the local IPv4 address packets toward `target` would leave from.
pub(crate) type RouteProbe = Box<dyn FnMut(SocketAddrV4) -> Option<Ipv4Addr> + Send>;

/// The system's answer: `None` when there is no route, or when the source
/// would be a loopback or unspecified address (neither may be a hint).
pub(crate) fn system_route(target: SocketAddrV4) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(target).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}
