//! Silent pair-derived LAN discovery.
//!
//! Two paired endpoints on the same local subnet (including behind the same
//! non-hairpinning home router) can discover each other with no server, no
//! fixed port, no broadcast, and no recognizable header or service name:
//!
//! - From each pair's 16-byte rendezvous tag, both sides derive an
//!   RFC 2365 organization-local multicast group in `239.192.0.1..=239.254.255.255`
//!   (avoiding SSDP `239.255.255.250`) and a pair of ephemeral ports in
//!   `49152..=65535`.
//! - `lo` listens on `port_lo` and sends to `port_hi`; `hi` listens on
//!   `port_hi` and sends to `port_lo`. That way two endpoints on the same
//!   host never collide on bind.
//! - Probes are sent **from** the endpoint's real unicast [`UdpBearer`]
//!   with TTL 1, carrying the endpoint's normal 139-byte sealed `Message1`
//!   packet. The receiver sees the sender's real unicast LAN IP and UDP port
//!   and hands the packet directly into `Endpoint::receive`.
//! - An unpaired observer sees only 139 random-looking bytes on an ordinary
//!   private multicast address.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};

use crate::address::Address;
use crate::datagram::{MAX_PACKET, MIN_PACKET};
use crate::endpoint::PeerId;
use crate::kdf;
use crate::pairing::Side;
use crate::rendezvous::TAG_LEN;
use crate::udp::UdpBearer;

/// Domain separation label for deriving the v1 pair's private LAN multicast channel.
const LABEL_LAN: &str = "mdp1 lan channel";
/// Domain separation label for deriving the v2 pair's private LAN multicast channel.
const LABEL_LAN_V2: &str = "mdp2 lan channel";

/// Derives the private RFC 2365 multicast group and `(listen_port, send_port)`
/// for a v1 pair given its 16-byte rendezvous tag and local [`Side`].
///
/// The derived group always lies in `239.192.0.1..=239.254.255.255`, never
/// touching SSDP (`239.255.255.250`), and the ports always lie in
/// `49152..=65535`.
pub fn lan_channel(tag: &[u8; TAG_LEN], side: Side) -> (Ipv4Addr, u16, u16) {
    lan_channel_for_version(1, tag, side)
}

/// Derives the private RFC 2365 multicast group and `(listen_port, send_port)`
/// for protocol `version` (`1` or `2`).
pub fn lan_channel_for_version(version: u8, tag: &[u8; TAG_LEN], side: Side) -> (Ipv4Addr, u16, u16) {
    let mut out = [0u8; 8];
    if version == 1 {
        let key = kdf::hash(tag);
        kdf::kdf(&key, LABEL_LAN, b"", &mut out);
    } else {
        let key = kdf::hash2(tag);
        kdf::kdf2(&key, LABEL_LAN_V2, b"", &mut out);
    }
    // 239.192..=239.254 avoids 239.255.x.x (incl. SSDP 239.255.255.250).
    let group = Ipv4Addr::new(239, 192 + (out[0] % 63), out[1], out[2].max(1));
    let port_lo = 49_152 + (u16::from_be_bytes([out[3], out[4]]) % 8192) * 2;
    let port_hi = port_lo + 1;
    match side {
        Side::Lo => (group, port_lo, port_hi),
        Side::Hi => (group, port_hi, port_lo),
    }
}

struct Listener {
    group: Ipv4Addr,
    listen_port: u16,
    send_port: u16,
    socket: UdpSocket,
}

/// Manages non-blocking multicast listeners for silent pair-derived LAN discovery.
pub struct LanDiscovery {
    local_v4: Ipv4Addr,
    loop_local: bool,
    listeners: BTreeMap<PeerId, Listener>,
}

impl LanDiscovery {
    /// Creates a new LAN discovery manager on interface `local_v4`.
    ///
    /// Set `loop_local` to `true` only when two endpoints share the same host
    /// (for example in tests or Windows-to-WSL setups).
    pub fn new(local_v4: Ipv4Addr, loop_local: bool) -> Self {
        Self { local_v4, loop_local, listeners: BTreeMap::new() }
    }

    /// The local IPv4 interface used for multicast join and send.
    pub fn local_v4(&self) -> Ipv4Addr {
        self.local_v4
    }

    /// Number of active pair discovery listeners.
    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }

    /// Updates the local IPv4 interface and clears listeners so the next
    /// [`Self::sync`] rejoins on the new interface.
    pub fn set_local_v4(&mut self, local_v4: Ipv4Addr) {
        if self.local_v4 != local_v4 {
            self.local_v4 = local_v4;
            self.listeners.clear();
        }
    }

    /// Ensures one non-blocking multicast listener exists for each tuple
    /// `(peer, group, listen_port, send_port)`, dropping listeners for removed
    /// or changed peers.
    pub fn sync(&mut self, channels: &[(PeerId, Ipv4Addr, u16, u16)]) {
        self.listeners.retain(|peer, l| {
            channels
                .iter()
                .any(|&(p, g, lp, sp)| p == *peer && g == l.group && lp == l.listen_port && sp == l.send_port)
        });
        for &(peer, group, listen_port, send_port) in channels {
            if self.listeners.contains_key(&peer) {
                continue;
            }
            if let Ok(socket) = open_multicast_listener(self.local_v4, group, listen_port) {
                self.listeners.insert(peer, Listener { group, listen_port, send_port, socket });
            }
        }
    }

    /// Sends a sealed `Message1` discovery probe from `bearer`'s real unicast
    /// socket to `(group, send_port)` with TTL 1.
    pub fn probe(&self, bearer: &UdpBearer, group: Ipv4Addr, send_port: u16, packet: &[u8]) -> io::Result<()> {
        bearer.send_multicast_v4(packet, group, send_port, self.loop_local)
    }

    /// Drains all currently queued discovery packets without blocking,
    /// returning `(packet, unicast_source)` pairs ready for `Endpoint::receive`.
    pub fn poll(&self) -> Vec<(Vec<u8>, Address)> {
        let mut out = Vec::new();
        let mut buf = [0u8; MAX_PACKET + 1];
        for listener in self.listeners.values() {
            for _ in 0..16 {
                match listener.socket.recv_from(&mut buf) {
                    Ok((len, src)) if (MIN_PACKET..=MAX_PACKET).contains(&len) => {
                        out.push((buf[..len].to_vec(), Address::from_socket(src)));
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        out
    }
}

fn open_multicast_listener(local_v4: Ipv4Addr, group: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    let bind_addr = if cfg!(windows) {
        // On Windows, joining multicast reliably binds 0.0.0.0:<port> and
        // selects the interface in join_multicast_v4.
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)
    } else {
        // On Unix, binding the multicast group itself avoids cross-talk
        // from unrelated traffic on the same port.
        SocketAddrV4::new(group, port)
    };
    let socket = match UdpSocket::bind(SocketAddr::V4(bind_addr)) {
        Ok(s) => s,
        Err(_) => UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)))?,
    };
    socket.join_multicast_v4(&group, &local_v4)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_is_private_multicast_and_mirrored_by_side() {
        let tag = [0x42u8; TAG_LEN];
        let (g_lo, l_lo, s_lo) = lan_channel(&tag, Side::Lo);
        let (g_hi, l_hi, s_hi) = lan_channel(&tag, Side::Hi);
        assert_eq!(g_lo, g_hi);
        assert_eq!(l_lo, s_hi);
        assert_eq!(s_lo, l_hi);
        assert_ne!(l_lo, l_hi);
        let o = g_lo.octets();
        assert_eq!(o[0], 239);
        assert!((192..=254).contains(&o[1]));
        assert!(o[3] >= 1);
        assert!(l_lo >= 49_152 && l_hi >= 49_152);
        // Different tags map to different channels.
        let (g2, l2, _) = lan_channel(&[0x43u8; TAG_LEN], Side::Lo);
        assert_ne!((g_lo, l_lo), (g2, l2));
    }
}
