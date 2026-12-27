//! The UDP bearer, spec 06 (the UDP rules of the partial draft).
//!
//! A bearer moves packets and does nothing else: it adds no byte to a
//! packet, never replies by itself and knows nothing of pairs. This one
//! carries each packet as the whole payload of one UDP datagram.
//!
//! The rules of spec 06, "UDP", and where each is kept:
//!
//! 1. **One packet per payload.** [`UdpBearer::send`] sends exactly the
//!    bytes it is given as one payload.
//! 2. **The whole payload is the packet.** [`UdpBearer::receive`] hands
//!    over a complete payload or nothing. A payload under 31 or over 1200
//!    bytes is dropped here, before any table is consulted. The buffer is
//!    1201 bytes, so a payload of more than 1200 is told from one of 1200
//!    whether the system truncates it or reports an error.
//! 3. **No fixed port.** [`UdpBearer::bind`] takes the port the user
//!    configured, or failing that the port the endpoint had before a
//!    restart if that is free, or failing that asks the system for one.
//!    This file contains no port number.
//! 4. **Send from where it receives.** One socket both receives and sends,
//!    and it is bound to one specific local address: every packet leaves
//!    from the address and port it receives at. A wildcard address is
//!    refused ([`UdpBearer::bind`]): from a socket bound to it, the system
//!    chooses the source address of each packet, and on a host with
//!    several addresses of one family a reply can leave from another
//!    address than the one the peer's packet arrived at. An endpoint that
//!    receives at several addresses binds one bearer at each.
//! 5. **Source address.** The address reported for a packet is the source
//!    IP address and port of its payload, an IPv4-mapped one rewritten as
//!    IPv4 ([`Address::from_socket`]).
//! 6. **Size.** Nothing is done for a path that cannot carry 1200 bytes.
//! 7. **Network errors.** An error the socket reports because of a message
//!    from the network is swallowed by [`UdpBearer::receive`]: the socket
//!    stays open on the same port, and nothing is reported upward. An
//!    error [`UdpBearer::receive`] does return is one it could not put
//!    down to the network; a caller must still not close the socket or
//!    stop on it, since a system may report a network message in a way
//!    this file does not know.
//!
//! The socket never has broadcast sending enabled (spec 04, "Address").

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use crate::address::{Address, Bearers, LocalAddress};
use crate::datagram::{MAX_PACKET, MIN_PACKET};

/// What one call of [`UdpBearer::receive`] produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// One packet, exactly as it was sent, and the address it came from.
    Packet(Vec<u8>, Address),
    /// Something arrived and was dropped: a payload under 31 or over 1200
    /// bytes, a truncated receive, or an error report from the network.
    /// Nothing is to be done about it.
    Dropped,
    /// Nothing arrived within the timeout.
    Idle,
}

/// One UDP socket that carries MDP packets.
#[derive(Debug)]
pub struct UdpBearer {
    socket: UdpSocket,
}

impl UdpBearer {
    /// Binds a socket at the local address `local` (spec 06, UDP rule 3):
    ///
    /// - to `configured`, the port the user configured, if there is one; a
    ///   failure to bind it is an error;
    /// - failing that to `kept`, the port the endpoint had before a
    ///   restart, if it keeps one and the port is free;
    /// - failing that to a port chosen by the operating system.
    ///
    /// The caller stores [`Self::port`] afterwards if it keeps its port. A
    /// hint or a stored address that names this endpoint stops working when
    /// the port changes.
    ///
    /// `local` is the address of the interface the endpoint is reached at.
    /// A wildcard address (`0.0.0.0` or `::`), and `255.255.255.255`,
    /// which Linux binds as it binds the wildcard, is refused with
    /// [`io::ErrorKind::InvalidInput`]: from such a socket the system picks
    /// the source address of each packet by its routing table, so on a
    /// host with several addresses of one family a reply can leave from
    /// another address than the one the peer's packet arrived at, which
    /// rule 4 forbids.
    pub fn bind(local: IpAddr, configured: Option<u16>, kept: Option<u16>) -> io::Result<Self> {
        // An IPv4 address given in IPv4-mapped IPv6 form is the IPv4
        // address: one address, one form (spec 04, "Address"), and one
        // bearer, UDP over IPv4.
        let local = match local {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(local),
            _ => local,
        };
        // Linux binds the IPv4 limited broadcast address as it binds the
        // wildcard, so it is refused the same way.
        if local.is_unspecified() || local == IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bind a specific local address: from a wildcard address a reply can leave from the wrong one",
            ));
        }
        // Not a port: the value that asks the system to choose one.
        let chosen_by_system = u16::MIN;
        let socket = match (configured, kept) {
            (Some(port), _) => UdpSocket::bind(SocketAddr::new(local, port))?,
            (None, Some(port)) => match UdpSocket::bind(SocketAddr::new(local, port)) {
                Ok(socket) => socket,
                Err(_) => UdpSocket::bind(SocketAddr::new(local, chosen_by_system))?,
            },
            (None, None) => UdpSocket::bind(SocketAddr::new(local, chosen_by_system))?,
        };
        Ok(Self { socket })
    }

    /// The local address and port the socket is bound to.
    pub fn local(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The port the socket is bound to: the one to keep for the next start.
    pub fn port(&self) -> io::Result<u16> {
        Ok(self.local()?.port())
    }

    /// Which of the two UDP bearers this socket is: UDP over IPv4 for a
    /// socket bound to an IPv4 address, UDP over IPv6 for one bound to an
    /// IPv6 address. A socket bound to one IPv6 address receives no IPv4.
    pub fn bearers(&self) -> io::Result<Bearers> {
        let v4 = self.local()?.is_ipv4();
        Ok(Bearers { udp4: v4, udp6: !v4 })
    }

    /// The addresses this bearer established locally, for the endpoint's
    /// own hints: the socket's local address and port.
    pub fn hints(&self) -> io::Result<Vec<LocalAddress>> {
        Ok(vec![LocalAddress::established_locally(Address::from_socket(self.local()?))])
    }

    /// The local address and port from which a packet for a peer leaves
    /// now, for [`crate::endpoint::Endpoint::local_report`]: the bound
    /// address, whatever the peer. A socket cannot leave its address; an
    /// endpoint that moves to a new network binds a new bearer there.
    pub fn local_toward(&self, _peer: &Address) -> io::Result<Address> {
        Ok(Address::from_socket(self.local()?))
    }

    /// Sends one packet as one UDP payload, with nothing before or after
    /// it. A packet under 31 or over 1200 bytes is refused.
    ///
    /// An error is the system refusing or failing the send. The caller
    /// does nothing about it: delivery is best effort, and an error that
    /// reflects a message from the network changes nothing (rule 7).
    pub fn send(&self, packet: &[u8], to: &Address) -> io::Result<()> {
        if !(MIN_PACKET..=MAX_PACKET).contains(&packet.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not the size of a packet"));
        }
        let sent = self.socket.send_to(packet, to.to_socket())?;
        if sent != packet.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "the payload was not sent whole"));
        }
        Ok(())
    }

    /// Sets how long [`Self::receive`] waits for a payload. `None` waits
    /// without limit.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        // The system refuses a wait of zero.
        self.socket.set_read_timeout(timeout.map(|t| t.max(Duration::from_millis(1))))
    }

    /// Waits for one UDP payload and hands it over whole, with the source
    /// address and port of that payload.
    ///
    /// A payload that is not the size of a packet is dropped, and so is one
    /// the system reports as truncated: no prefix, suffix or second packet
    /// inside a payload is ever tried. An error the socket reports because
    /// of a message from the network, such as the reset that follows an
    /// ICMP port-unreachable, is dropped too; the socket stays open.
    pub fn receive(&self) -> io::Result<Received> {
        let mut buffer = [0u8; MAX_PACKET + 1];
        match self.next_payload(&mut buffer) {
            Ok((len, source)) if (MIN_PACKET..=MAX_PACKET).contains(&len) => {
                Ok(Received::Packet(buffer[..len].to_vec(), Address::from_socket(source)))
            }
            Ok(_) => Ok(Received::Dropped),
            Err(error) => match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Ok(Received::Idle),
                _ if from_the_network(&error) => Ok(Received::Dropped),
                _ => Err(error),
            },
        }
    }

    /// The next payload, waiting no longer than the timeout.
    ///
    /// On Windows a receive that times out can take a payload that arrives
    /// at that moment and lose it: about 1 in 40 timeouts did when payloads
    /// came about as often as timeouts. A peek takes nothing, so the wait
    /// is a peek there, and only a payload that is there is received.
    fn next_payload(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        #[cfg(windows)]
        if let Err(error) = self.socket.peek_from(buffer)
            && matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        {
            return Err(error);
        }
        // Any other error of the peek (a payload larger than the buffer, a
        // message from the network) stays queued until it is received.
        self.socket.recv_from(buffer)
    }

    /// Whether broadcast sending is enabled on the socket. It never is:
    /// this bearer does not enable it.
    pub fn broadcast(&self) -> io::Result<bool> {
        self.socket.broadcast()
    }

    /// Sends one packet to an IPv4 multicast group with TTL 1, **from** this
    /// unicast socket so receivers learn this socket's real IP and port.
    /// Broadcast sending is never enabled.
    pub(crate) fn send_multicast_v4(&self, packet: &[u8], group: Ipv4Addr, port: u16, loop_local: bool) -> io::Result<()> {
        if !(MIN_PACKET..=MAX_PACKET).contains(&packet.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not the size of a packet"));
        }
        if !group.is_multicast() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a multicast group"));
        }
        self.socket.set_multicast_ttl_v4(1)?;
        self.socket.set_multicast_loop_v4(loop_local)?;
        let sent = self.socket.send_to(packet, SocketAddr::V4(SocketAddrV4::new(group, port)))?;
        if sent != packet.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "the multicast payload was not sent whole"));
        }
        Ok(())
    }
}

/// Dual-stack pool managing an optional IPv4 [`UdpBearer`], an optional IPv6
/// [`UdpBearer`], and optional externally advertised addresses (for example
/// from automatic router port mapping or `--advertise`).
#[derive(Debug)]
pub struct UdpPool {
    v4: Option<UdpBearer>,
    v6: Option<UdpBearer>,
    advertised: Vec<Address>,
    poll_v6_first: bool,
}

impl UdpPool {
    /// Creates a pool from optional IPv4 and IPv6 bearers.
    pub fn new(v4: Option<UdpBearer>, v6: Option<UdpBearer>) -> Self {
        Self { v4, v6, advertised: Vec::new(), poll_v6_first: false }
    }

    /// Creates an IPv4-only pool.
    pub fn from_v4(v4: UdpBearer) -> Self {
        Self::new(Some(v4), None)
    }

    /// Creates an IPv6-only pool.
    pub fn from_v6(v6: UdpBearer) -> Self {
        Self::new(None, Some(v6))
    }

    /// The bound IPv4 bearer, if any.
    pub fn v4(&self) -> Option<&UdpBearer> {
        self.v4.as_ref()
    }

    /// The bound IPv6 bearer, if any.
    pub fn v6(&self) -> Option<&UdpBearer> {
        self.v6.as_ref()
    }

    /// Replaces the IPv4 bearer.
    pub fn set_v4(&mut self, v4: Option<UdpBearer>) {
        self.v4 = v4;
    }

    /// Replaces the IPv6 bearer.
    pub fn set_v6(&mut self, v6: Option<UdpBearer>) {
        self.v6 = v6;
    }

    /// Sets externally advertised addresses (e.g. mapped public IPv4:port).
    pub fn set_advertised(&mut self, advertised: Vec<Address>) {
        self.advertised = advertised;
    }

    /// Currently configured advertised addresses.
    pub fn advertised(&self) -> &[Address] {
        &self.advertised
    }

    /// Which UDP bearer families this pool can currently send and receive on.
    pub fn bearers(&self) -> io::Result<Bearers> {
        Ok(Bearers { udp4: self.v4.is_some(), udp6: self.v6.is_some() })
    }

    /// Sends `packet` on the bearer matching `to`'s address family.
    pub fn send(&self, packet: &[u8], to: &Address) -> io::Result<()> {
        match to {
            Address::Udp4 { .. } => self
                .v4
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no IPv4 bearer bound"))?
                .send(packet, to),
            Address::Udp6 { .. } => self
                .v6
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no IPv6 bearer bound"))?
                .send(packet, to),
        }
    }

    /// Local address from which a packet toward `peer` leaves, if the matching
    /// bearer family is bound.
    pub fn local_toward(&self, peer: &Address) -> io::Result<Option<Address>> {
        match peer {
            Address::Udp4 { .. } => self.v4.as_ref().map(|b| b.local_toward(peer)).transpose(),
            Address::Udp6 { .. } => self.v6.as_ref().map(|b| b.local_toward(peer)).transpose(),
        }
    }

    /// Locally established hints ordered by reachability preference:
    /// advertised addresses first, then IPv6, then IPv4 (deduplicated).
    pub fn hints(&self) -> io::Result<Vec<LocalAddress>> {
        let mut out: Vec<Address> = Vec::new();
        for &addr in &self.advertised {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        if let Some(v6) = &self.v6 {
            for local in v6.hints()? {
                if !out.contains(&local.address()) {
                    out.push(local.address());
                }
            }
        }
        if let Some(v4) = &self.v4 {
            for local in v4.hints()? {
                if !out.contains(&local.address()) {
                    out.push(local.address());
                }
            }
        }
        Ok(out.into_iter().map(LocalAddress::established_locally).collect())
    }

    /// Receives one packet from either bound socket, waiting up to `timeout`.
    /// When both families are bound, alternates which socket is polled first
    /// so neither family can starve the other.
    pub fn receive_any(&mut self, timeout: Duration) -> io::Result<Received> {
        let timeout = timeout.max(Duration::from_millis(1));
        match (&self.v4, &self.v6) {
            (None, None) => {
                std::thread::sleep(timeout);
                Ok(Received::Idle)
            }
            (Some(v4), None) => {
                v4.set_timeout(Some(timeout))?;
                v4.receive()
            }
            (None, Some(v6)) => {
                v6.set_timeout(Some(timeout))?;
                v6.receive()
            }
            (Some(v4), Some(v6)) => {
                let deadline = Instant::now() + timeout;
                let step = Duration::from_millis(1);
                v4.set_timeout(Some(step))?;
                v6.set_timeout(Some(step))?;
                loop {
                    let order = if self.poll_v6_first { [true, false] } else { [false, true] };
                    self.poll_v6_first = !self.poll_v6_first;
                    for pick_v6 in order {
                        let res = if pick_v6 { v6.receive() } else { v4.receive() };
                        match res {
                            Ok(Received::Packet(p, src)) => return Ok(Received::Packet(p, src)),
                            Ok(Received::Dropped) => return Ok(Received::Dropped),
                            Ok(Received::Idle) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    if Instant::now() >= deadline {
                        return Ok(Received::Idle);
                    }
                }
            }
        }
    }
}

/// Discovers the local IPv4 source address the OS routing table chooses for
/// outbound internet traffic. Connecting a UDP socket sends zero packets.
pub fn discover_local_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))).ok()?;
    socket.connect(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9))).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Discovers a globally routable local IPv6 source address if the host has
/// one. Connecting a UDP socket sends zero packets. Filters out loopback,
/// unspecified, link-local (`fe80::/10`), and IPv4-mapped addresses.
pub fn discover_local_ipv6() -> Option<Ipv6Addr> {
    let socket = UdpSocket::bind(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))).ok()?;
    let target: Ipv6Addr = "2001:db8::1".parse().ok()?;
    socket.connect(SocketAddr::V6(SocketAddrV6::new(target, 9, 0, 0))).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V6(ip) => {
            let seg = ip.segments();
            let link_local = seg[0] & 0xffc0 == 0xfe80;
            let unique_local = seg[0] & 0xfe00 == 0xfc00;
            if !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !link_local
                && !unique_local
                && ip.to_ipv4_mapped().is_none()
            {
                Some(ip)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Whether a receive error is the system passing on something the network
/// said, or a payload larger than the buffer, rather than a fault of the
/// socket itself.
fn from_the_network(error: &io::Error) -> bool {
    // Windows reports a payload that did not fit the buffer as an error
    // (WSAEMSGSIZE, 10040) where other systems truncate silently. It also
    // reports two ICMP messages with errors the standard library gives no
    // kind of their own: a time-exceeded for a datagram this socket sent
    // (WSAENETRESET, 10052) and a host that is down (WSAEHOSTDOWN, 10064).
    #[cfg(windows)]
    const BY_CODE: &[i32] = &[10040, 10052, 10064];
    #[cfg(not(windows))]
    const BY_CODE: &[i32] = &[];
    if error.raw_os_error().is_some_and(|code| BY_CODE.contains(&code)) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spec 06, UDP rule 7: the errors Windows reports on a datagram
    /// socket because of an ICMP message are all recognised, those with
    /// no error kind of their own included, and so is a payload larger
    /// than the buffer. An error that is the socket's own is not.
    #[cfg(windows)]
    #[test]
    fn errors_caused_by_the_network_are_recognised() {
        // WSAEMSGSIZE, WSAENETRESET (ICMP time exceeded), WSAECONNRESET
        // (ICMP port unreachable), WSAEHOSTDOWN, WSAENETUNREACH,
        // WSAEHOSTUNREACH.
        for code in [10040, 10052, 10054, 10064, 10051, 10065] {
            assert!(from_the_network(&io::Error::from_raw_os_error(code)), "{code}");
        }
        // WSAENOTSOCK, WSAEINVAL, WSAEFAULT: faults of the socket or the call.
        for code in [10038, 10022, 10014] {
            assert!(!from_the_network(&io::Error::from_raw_os_error(code)), "{code}");
        }
    }

    /// A socket is one bearer: the family of the address it is bound to.
    #[test]
    fn a_socket_is_the_bearer_of_its_address_family() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let v4 = UdpBearer::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), None, None).unwrap();
        assert_eq!(v4.bearers().unwrap(), Bearers { udp4: true, udp6: false });
        if let Ok(v6) = UdpBearer::bind(IpAddr::V6(Ipv6Addr::LOCALHOST), None, None) {
            assert_eq!(v6.bearers().unwrap(), Bearers { udp4: false, udp6: true });
        }
    }
}
