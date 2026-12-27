//! Automatic local-router port mapping: PCP v2 (RFC 6887), NAT-PMP v0
//! (RFC 6886), and UPnP IGD v1/v2, with cascaded 2-hop Double-NAT support.
//!
//! All three protocols speak only to the endpoint's own local gateway router
//! on the LAN. No external server, hostname, DNS lookup, or fixed service
//! port is used, so this keeps MDP core rules 1 to 4 intact. The UPnP
//! description string is `"udp"`, never `"MDP"`.
//!
//! # Cascaded Double-NAT
//!
//! Home setups commonly stack two private routers (for example a mesh Wi-Fi
//! router whose WAN IP is `192.168.1.x` behind an ISP gateway at
//! `192.168.1.1`). After Hop 1 succeeds on IPv4, if Hop 1 reports a private
//! RFC 1918 external address, [`map_udp`] tries a second hop toward the
//! outer gateway (either [`MapConfig::outer_gateway`] or `<hop1_ext>.1`).
//! On Hop 2, PCP sets `client_ip` to Hop 1's external IP (matching what
//! Hop 1 SNATs outbound packets to); if PCP is unavailable or unsupported,
//! it falls back to NAT-PMP. If Hop 2 fails, Hop 1 is still returned.
//!
//! # SSRF guard for UPnP
//!
//! An SSDP `LOCATION` URL is followed only when its host is a private,
//! link-local, or loopback IP address (or matches an explicitly configured
//! gateway / location override). XML responses are capped at 64 KiB.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::address::Address;

/// Standard port shared by PCP (RFC 6887) and NAT-PMP (RFC 6886).
pub const PCP_NATPMP_PORT: u16 = 5351;
/// SSDP multicast group (UPnP).
const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
/// SSDP multicast port (UPnP).
const SSDP_PORT: u16 = 1900;
/// Maximum HTTP response body read from a router's UPnP descriptor or SOAP endpoint.
const MAX_HTTP_BODY: usize = 64 * 1024;
/// Default lease duration requested from the router.
pub const DEFAULT_LEASE: Duration = Duration::from_secs(3600);
/// Default socket timeout for each router request.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1200);
/// Minimum interval before considering renewal.
const MIN_RENEW_INTERVAL: Duration = Duration::from_secs(30);
/// PCP version 2.
const PCP_VERSION: u8 = 2;
/// PCP MAP opcode.
const PCP_OP_MAP: u8 = 1;
/// PCP response flag (high bit of opcode byte).
const PCP_RESPONSE_FLAG: u8 = 0x80;
/// PCP result code: success.
const PCP_RES_SUCCESS: u8 = 0;
/// PCP result code: unsupported version (fall back to NAT-PMP).
const PCP_RES_UNSUPP_VERSION: u8 = 1;
/// NAT-PMP version 0.
const NATPMP_VERSION: u8 = 0;
/// NAT-PMP external address opcode.
const NATPMP_OP_ADDR: u8 = 0;
/// NAT-PMP UDP mapping opcode.
const NATPMP_OP_MAP_UDP: u8 = 1;
/// NAT-PMP response flag.
const NATPMP_RESPONSE_FLAG: u8 = 0x80;
/// IP protocol number for UDP.
const IPPROTO_UDP: u8 = 17;

/// Which router mapping protocol created a hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Port Control Protocol (RFC 6887), version 2.
    Pcp,
    /// NAT Port Mapping Protocol (RFC 6886), version 0.
    NatPmp,
    /// UPnP Internet Gateway Device (v1 or v2).
    Upnp,
}

impl core::fmt::Display for Protocol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Protocol::Pcp => "PCP",
            Protocol::NatPmp => "NAT-PMP",
            Protocol::Upnp => "UPnP",
        })
    }
}

/// One router hop's active port mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopMapping {
    /// Gateway address this mapping was installed on.
    pub gateway: IpAddr,
    /// Protocol used to install this mapping.
    pub protocol: Protocol,
    /// Internal IP address registered on this hop.
    pub internal_ip: IpAddr,
    /// Internal UDP port registered on this hop.
    pub internal_port: u16,
    /// External IP address reported by this hop.
    pub external_ip: IpAddr,
    /// External UDP port assigned by this hop.
    pub external_port: u16,
    /// Lease duration granted by the router (`Duration::MAX` for permanent UPnP leases).
    pub lifetime: Duration,
    /// PCP/NAT-PMP port used (5351 in normal operation; overridable in tests).
    control_port: u16,
    /// Socket bind IP used to reach the gateway.
    bind_ip: IpAddr,
    /// Request timeout for renew/unmap.
    timeout: Duration,
    /// PCP 12-byte mapping nonce, kept for renewal and deletion.
    pcp_nonce: Option<[u8; 12]>,
    /// UPnP SOAP control endpoint, kept for renewal and deletion.
    upnp_control: Option<UpnpControl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UpnpControl {
    host: String,
    port: u16,
    connect_ip: IpAddr,
    path: String,
    service_type: String,
}

/// Configuration for [`map_udp`].
#[derive(Debug, Clone)]
pub struct MapConfig {
    /// Local interface IP bound by the MDP UDP socket.
    pub local_ip: IpAddr,
    /// Local UDP port bound by the MDP UDP socket.
    pub local_port: u16,
    /// Preferred external port (defaults to `local_port` when `None`).
    pub preferred_external_port: Option<u16>,
    /// Requested lease duration.
    pub lease: Duration,
    /// Optional explicit Hop 1 gateway override.
    pub gateway: Option<IpAddr>,
    /// Optional explicit Hop 2 (outer) gateway override for Double-NAT.
    pub outer_gateway: Option<IpAddr>,
    /// Timeout for each router protocol request.
    pub timeout: Duration,
}

impl MapConfig {
    /// Creates a default mapping configuration for `local_ip:local_port`.
    pub fn new(local_ip: IpAddr, local_port: u16) -> Self {
        Self {
            local_ip,
            local_port,
            preferred_external_port: None,
            lease: DEFAULT_LEASE,
            gateway: None,
            outer_gateway: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// An active UDP port mapping across one or two NAT hops.
#[derive(Debug, Clone)]
pub struct PortMapping {
    hops: Vec<HopMapping>,
    mapped_at: Instant,
}

impl PortMapping {
    /// The outermost hop's external IP and port.
    pub fn external_addr(&self) -> Address {
        let outer = self.hops.last().expect("PortMapping always has at least one hop");
        Address::from_socket(SocketAddr::new(outer.external_ip, outer.external_port))
    }

    /// Every mapped hop, ordered inner-to-outer.
    pub fn hops(&self) -> &[HopMapping] {
        &self.hops
    }

    /// The protocol used on the outermost hop.
    pub fn protocol(&self) -> Protocol {
        self.hops.last().expect("PortMapping always has at least one hop").protocol
    }

    /// Whether the outermost external IP is globally routable (not RFC 1918,
    /// CGNAT `100.64.0.0/10`, loopback, link-local, unspecified, multicast,
    /// or IPv6 ULA).
    pub fn is_public(&self) -> bool {
        let outer = self.hops.last().expect("PortMapping always has at least one hop");
        is_globally_routable(outer.external_ip)
    }

    /// Whether it is time to renew the mapping at `now` (half of the shortest
    /// hop lifetime, clamped to at least 30 seconds).
    pub fn renewal_due(&self, now: Instant) -> bool {
        let min_life = self.hops.iter().map(|h| h.lifetime).min().unwrap_or(DEFAULT_LEASE);
        if min_life == Duration::MAX {
            return false;
        }
        let after = (min_life / 2).max(MIN_RENEW_INTERVAL);
        now.saturating_duration_since(self.mapped_at) >= after
    }

    /// Renews every hop inner-to-outer and returns the outermost external address.
    pub fn renew(&mut self) -> io::Result<Address> {
        let mut prev_ext: Option<(IpAddr, u16)> = None;
        for hop in &mut self.hops {
            let (int_ip, int_port) = prev_ext.unwrap_or((hop.internal_ip, hop.internal_port));
            hop.internal_ip = int_ip;
            hop.internal_port = int_port;
            let lease = if hop.lifetime == Duration::MAX {
                Duration::ZERO
            } else {
                hop.lifetime.max(Duration::from_secs(60))
            };
            let refreshed = match hop.protocol {
                Protocol::Pcp => pcp_map(
                    hop.bind_ip,
                    hop.gateway,
                    hop.control_port,
                    int_ip,
                    int_port,
                    hop.external_port,
                    lease,
                    hop.timeout,
                    hop.pcp_nonce,
                )?,
                Protocol::NatPmp => {
                    let IpAddr::V4(bind_v4) = hop.bind_ip else {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NAT-PMP is IPv4-only"));
                    };
                    let IpAddr::V4(gw_v4) = hop.gateway else {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NAT-PMP gateway must be IPv4"));
                    };
                    natpmp_map(bind_v4, gw_v4, hop.control_port, int_ip, int_port, hop.external_port, lease, hop.timeout)?
                }
                Protocol::Upnp => {
                    let control = hop
                        .upnp_control
                        .clone()
                        .ok_or_else(|| io::Error::other("missing UPnP control endpoint"))?;
                    let IpAddr::V4(int_v4) = int_ip else {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "UPnP is IPv4-only"));
                    };
                    upnp_add_and_wrap(
                        hop.bind_ip,
                        hop.gateway,
                        &control,
                        int_v4,
                        int_port,
                        hop.external_port,
                        lease,
                        hop.timeout,
                    )?
                }
            };
            *hop = refreshed;
            prev_ext = Some((hop.external_ip, hop.external_port));
        }
        self.mapped_at = Instant::now();
        Ok(self.external_addr())
    }

    /// Removes every mapped hop outer-to-inner. Best effort; errors are ignored.
    pub fn unmap(&mut self) {
        for hop in self.hops.iter().rev() {
            let _ = match hop.protocol {
                Protocol::Pcp => pcp_unmap(hop),
                Protocol::NatPmp => natpmp_unmap(hop),
                Protocol::Upnp => upnp_unmap(hop),
            };
        }
    }
}

/// Whether `ip` is in RFC 1918 private space (`10/8`, `172.16/12`, `192.168/16`).
pub fn is_private_rfc1918(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// Whether `ip` is in RFC 6598 Carrier-Grade NAT shared address space (`100.64.0.0/10`).
fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// Whether `ip` is globally routable on the public internet.
pub fn is_globally_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && o[0] != 0
                && !is_private_rfc1918(v4)
                && !is_cgnat(v4)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_globally_routable(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let link_local = seg[0] & 0xffc0 == 0xfe80;
            let unique_local = seg[0] & 0xfe00 == 0xfc00;
            !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast() && !link_local && !unique_local
        }
    }
}

/// Whether `ip` is safe to connect to for UPnP discovery/SOAP (SSRF guard).
fn is_local_router_ip(ip: IpAddr, allowed_gateway: Option<IpAddr>) -> bool {
    if allowed_gateway == Some(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => is_private_rfc1918(v4) || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xfe00 == 0xfc00) || (seg[0] & 0xffc0 == 0xfe80)
        }
    }
}

/// Attempts to map `config.local_ip:config.local_port` on the local router
/// (and outer router if Hop 1 reports an RFC 1918 address).
///
/// Protocol preference per hop: PCP v2 -> NAT-PMP v0 -> UPnP IGD v1/v2.
pub fn map_udp(config: &MapConfig) -> io::Result<PortMapping> {
    map_udp_with_port(config, PCP_NATPMP_PORT, None)
}

/// Like [`map_udp`], allowing a custom PCP/NAT-PMP control port and optional
/// UPnP root descriptor URL override (useful for testing against mock routers
/// on unprivileged loopback ports).
pub fn map_udp_with_port(
    config: &MapConfig,
    control_port: u16,
    upnp_location_override: Option<&str>,
) -> io::Result<PortMapping> {
    if config.local_port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "local_port must be non-zero"));
    }
    let ext_port = config.preferred_external_port.unwrap_or(config.local_port);
    let gateway = config.gateway.or_else(|| discover_gateway(config.local_ip));

    let hop1 = map_one_hop(
        config.local_ip,
        gateway,
        control_port,
        config.local_ip,
        config.local_port,
        ext_port,
        config.lease,
        config.timeout,
        upnp_location_override,
        true,
    )?;

    let mut hops = vec![hop1];

    // Cascaded Double-NAT: if Hop 1's external IP is private RFC 1918, try Hop 2
    // against the outer gateway. On Hop 2, PCP's client_ip MUST be Hop 1's
    // external IP because Hop 1 SNATs outbound packets to that address.
    if let IpAddr::V4(hop1_ext_v4) = hops[0].external_ip
        && is_private_rfc1918(hop1_ext_v4)
        && let IpAddr::V4(_) = config.local_ip
    {
        let o = hop1_ext_v4.octets();
        let candidate_outer = config
            .outer_gateway
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 1)));
        if candidate_outer != hops[0].gateway && candidate_outer != hops[0].external_ip {
            let hop1_ext_port = hops[0].external_port;
            if let Ok(hop2) = map_one_hop(
                config.local_ip,
                Some(candidate_outer),
                control_port,
                hops[0].external_ip,
                hop1_ext_port,
                hop1_ext_port,
                config.lease,
                config.timeout,
                None,
                false,
            ) {
                hops.push(hop2);
            }
        }
    }

    Ok(PortMapping { hops, mapped_at: Instant::now() })
}

#[allow(clippy::too_many_arguments)]
fn map_one_hop(
    bind_ip: IpAddr,
    gateway: Option<IpAddr>,
    control_port: u16,
    internal_ip: IpAddr,
    internal_port: u16,
    preferred_ext_port: u16,
    lease: Duration,
    timeout: Duration,
    upnp_location_override: Option<&str>,
    allow_upnp: bool,
) -> io::Result<HopMapping> {
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no gateway discovered");

    if let Some(gw) = gateway {
        match pcp_map(bind_ip, gw, control_port, internal_ip, internal_port, preferred_ext_port, lease, timeout, None) {
            Ok(hop) => return Ok(hop),
            Err(err) => last_err = err,
        }

        if let (IpAddr::V4(bind_v4), IpAddr::V4(gw_v4)) = (bind_ip, gw) {
            match natpmp_map(bind_v4, gw_v4, control_port, internal_ip, internal_port, preferred_ext_port, lease, timeout) {
                Ok(hop) => return Ok(hop),
                Err(err) => last_err = err,
            }
        }
    }

    if allow_upnp
        && let IpAddr::V4(bind_v4) = bind_ip
        && let IpAddr::V4(int_v4) = internal_ip
    {
        let location = match upnp_location_override {
            Some(url) => Ok((url.to_string(), gateway)),
            None => ssdp_discover_igd(bind_v4, timeout).map(|(url, src)| (url, Some(src))),
        };
        match location {
            Ok((url, src)) => {
                match upnp_map_from_location(
                    bind_ip,
                    src.or(gateway).unwrap_or(IpAddr::V4(bind_v4)),
                    gateway,
                    &url,
                    int_v4,
                    internal_port,
                    preferred_ext_port,
                    lease,
                    timeout,
                ) {
                    Ok(hop) => return Ok(hop),
                    Err(err) => last_err = err,
                }
            }
            Err(err) => {
                if gateway.is_none() {
                    last_err = err;
                }
            }
        }
    }

    Err(last_err)
}

// ---------------------------------------------------------------------
// Gateway discovery

/// Discovers the default gateway IP address for `local_ip` without sending
/// any external network traffic.
pub fn discover_gateway(local_ip: IpAddr) -> Option<IpAddr> {
    match local_ip {
        IpAddr::V4(v4) => discover_gateway_v4(v4).map(IpAddr::V4),
        IpAddr::V6(v6) => discover_gateway_v6(v6).map(IpAddr::V6),
    }
}

fn discover_gateway_v4(local_v4: Ipv4Addr) -> Option<Ipv4Addr> {
    #[cfg(windows)]
    {
        if let Ok(output) = std::process::Command::new("route").args(["print", "-4", "0.0.0.0"]).output()
            && output.status.success()
            && let Some(gw) = parse_windows_route_v4(&String::from_utf8_lossy(&output.stdout), local_v4)
        {
            return Some(gw);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(table) = std::fs::read_to_string("/proc/net/route")
            && let Some(gw) = parse_linux_route_v4(&table)
        {
            return Some(gw);
        }
    }
    if let Ok((_, IpAddr::V4(gw))) = ssdp_discover_igd(local_v4, Duration::from_millis(600)) {
        return Some(gw);
    }
    if is_private_rfc1918(local_v4) {
        let o = local_v4.octets();
        return Some(Ipv4Addr::new(o[0], o[1], o[2], 1));
    }
    None
}

fn discover_gateway_v6(_local_v6: Ipv6Addr) -> Option<Ipv6Addr> {
    #[cfg(windows)]
    {
        if let Ok(output) = std::process::Command::new("route").args(["print", "-6", "::/0"]).output()
            && output.status.success()
        {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[1] == "::/0" {
                    let gw_str = parts[2].split('%').next().unwrap_or(parts[2]);
                    if let Ok(gw) = gw_str.parse::<Ipv6Addr>()
                        && !gw.is_unspecified()
                        && !gw.is_loopback()
                    {
                        return Some(gw);
                    }
                }
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(table) = std::fs::read_to_string("/proc/net/ipv6_route") {
            for line in table.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5
                    && parts[0] == "00000000000000000000000000000000"
                    && parts[1] == "00"
                    && let Some(gw) = parse_hex_ipv6(parts[4])
                    && !gw.is_unspecified()
                    && !gw.is_loopback()
                {
                    return Some(gw);
                }
            }
        }
    }
    None
}

#[cfg(any(windows, test))]
fn parse_windows_route_v4(output: &str, local_v4: Ipv4Addr) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    let mut fallback: Option<(u32, Ipv4Addr)> = None;
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
            let Ok(gw) = parts[2].parse::<Ipv4Addr>() else { continue };
            let Ok(iface) = parts[3].parse::<Ipv4Addr>() else { continue };
            let metric = parts[4].parse::<u32>().unwrap_or(u32::MAX);
            if gw.is_unspecified() {
                continue;
            }
            if iface == local_v4 && best.is_none_or(|(m, _)| metric < m) {
                best = Some((metric, gw));
            }
            if fallback.is_none_or(|(m, _)| metric < m) {
                fallback = Some((metric, gw));
            }
        }
    }
    best.or(fallback).map(|(_, gw)| gw)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_linux_route_v4(table: &str) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in table.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 7 && parts[1] == "00000000" {
            let Ok(gw_hex) = u32::from_str_radix(parts[2], 16) else { continue };
            if gw_hex == 0 {
                continue;
            }
            let gw = Ipv4Addr::from(gw_hex.to_ne_bytes());
            let metric = parts[6].parse::<u32>().unwrap_or(u32::MAX);
            if best.is_none_or(|(m, _)| metric < m) {
                best = Some((metric, gw));
            }
        }
    }
    best.map(|(_, gw)| gw)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_hex_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

// ---------------------------------------------------------------------
// PCP v2 (RFC 6887)

fn ip_to_pcp_bytes(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn pcp_bytes_to_ip(bytes: &[u8]) -> IpAddr {
    let octets: [u8; 16] = bytes.try_into().expect("16 bytes");
    let v6 = Ipv6Addr::from(octets);
    v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
}

#[allow(clippy::too_many_arguments)]
fn pcp_map(
    bind_ip: IpAddr,
    gateway: IpAddr,
    control_port: u16,
    client_ip: IpAddr,
    internal_port: u16,
    external_port: u16,
    lease: Duration,
    timeout: Duration,
    existing_nonce: Option<[u8; 12]>,
) -> io::Result<HopMapping> {
    let mut nonce = existing_nonce.unwrap_or([0u8; 12]);
    if existing_nonce.is_none() {
        getrandom::getrandom(&mut nonce)
            .map_err(|e| io::Error::other(format!("random nonce failed: {e}")))?;
    }
    let lifetime_secs = lease.as_secs().min(u32::MAX as u64) as u32;
    let ext_ip = match client_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };

    let mut req = [0u8; 60];
    req[0] = PCP_VERSION;
    req[1] = PCP_OP_MAP;
    // req[2..4] reserved
    req[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    req[8..24].copy_from_slice(&ip_to_pcp_bytes(client_ip));
    req[24..36].copy_from_slice(&nonce);
    req[36] = IPPROTO_UDP;
    // req[37..40] reserved
    req[40..42].copy_from_slice(&internal_port.to_be_bytes());
    req[42..44].copy_from_slice(&external_port.to_be_bytes());
    req[44..60].copy_from_slice(&ip_to_pcp_bytes(ext_ip));

    let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
    sock.set_read_timeout(Some(timeout))?;
    sock.send_to(&req, SocketAddr::new(gateway, control_port))?;

    let mut resp = [0u8; 128];
    let (len, _) = sock.recv_from(&mut resp)?;
    if len < 60 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short PCP response"));
    }
    if resp[0] != PCP_VERSION || resp[1] != (PCP_OP_MAP | PCP_RESPONSE_FLAG) {
        if resp[0] == NATPMP_VERSION || resp[3] == PCP_RES_UNSUPP_VERSION {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "PCP unsupported version"));
        }
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected PCP response header"));
    }
    let result = resp[3];
    if result == PCP_RES_UNSUPP_VERSION {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "PCP unsupported version"));
    }
    if result != PCP_RES_SUCCESS {
        return Err(io::Error::other(format!("PCP error code {result}")));
    }
    if resp[24..36] != nonce {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "PCP nonce mismatch"));
    }
    let granted_life = u32::from_be_bytes([resp[4], resp[5], resp[6], resp[7]]);
    let assigned_port = u16::from_be_bytes([resp[42], resp[43]]);
    let assigned_ip = pcp_bytes_to_ip(&resp[44..60]);
    if assigned_port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "PCP returned port 0"));
    }

    Ok(HopMapping {
        gateway,
        protocol: Protocol::Pcp,
        internal_ip: client_ip,
        internal_port,
        external_ip: assigned_ip,
        external_port: assigned_port,
        lifetime: Duration::from_secs(u64::from(granted_life)),
        control_port,
        bind_ip,
        timeout,
        pcp_nonce: Some(nonce),
        upnp_control: None,
    })
}

fn pcp_unmap(hop: &HopMapping) -> io::Result<()> {
    let nonce = hop.pcp_nonce.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing PCP nonce"))?;
    let mut req = [0u8; 60];
    req[0] = PCP_VERSION;
    req[1] = PCP_OP_MAP;
    req[8..24].copy_from_slice(&ip_to_pcp_bytes(hop.internal_ip));
    req[24..36].copy_from_slice(&nonce);
    req[36] = IPPROTO_UDP;
    req[40..42].copy_from_slice(&hop.internal_port.to_be_bytes());
    let sock = UdpSocket::bind(SocketAddr::new(hop.bind_ip, 0))?;
    sock.set_read_timeout(Some(hop.timeout))?;
    sock.send_to(&req, SocketAddr::new(hop.gateway, hop.control_port))?;
    Ok(())
}

// ---------------------------------------------------------------------
// NAT-PMP v0 (RFC 6886)

#[allow(clippy::too_many_arguments)]
fn natpmp_map(
    bind_v4: Ipv4Addr,
    gw_v4: Ipv4Addr,
    control_port: u16,
    internal_ip: IpAddr,
    internal_port: u16,
    external_port: u16,
    lease: Duration,
    timeout: Duration,
) -> io::Result<HopMapping> {
    let gw_sock = SocketAddr::new(IpAddr::V4(gw_v4), control_port);
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_v4), 0))?;
    sock.set_read_timeout(Some(timeout))?;

    // 1. External address request.
    sock.send_to(&[NATPMP_VERSION, NATPMP_OP_ADDR], gw_sock)?;
    let mut addr_resp = [0u8; 32];
    let (len, _) = sock.recv_from(&mut addr_resp)?;
    if len < 12 || addr_resp[0] != NATPMP_VERSION || addr_resp[1] != (NATPMP_OP_ADDR | NATPMP_RESPONSE_FLAG) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid NAT-PMP address response"));
    }
    let res = u16::from_be_bytes([addr_resp[2], addr_resp[3]]);
    if res != 0 {
        return Err(io::Error::other(format!("NAT-PMP address error {res}")));
    }
    let ext_ip = IpAddr::V4(Ipv4Addr::new(addr_resp[8], addr_resp[9], addr_resp[10], addr_resp[11]));

    // 2. UDP mapping request.
    let lifetime_secs = lease.as_secs().min(u32::MAX as u64) as u32;
    let mut req = [0u8; 12];
    req[0] = NATPMP_VERSION;
    req[1] = NATPMP_OP_MAP_UDP;
    req[4..6].copy_from_slice(&internal_port.to_be_bytes());
    req[6..8].copy_from_slice(&external_port.to_be_bytes());
    req[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    sock.send_to(&req, gw_sock)?;

    let mut map_resp = [0u8; 32];
    let (len, _) = sock.recv_from(&mut map_resp)?;
    if len < 16 || map_resp[0] != NATPMP_VERSION || map_resp[1] != (NATPMP_OP_MAP_UDP | NATPMP_RESPONSE_FLAG) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid NAT-PMP map response"));
    }
    let res = u16::from_be_bytes([map_resp[2], map_resp[3]]);
    if res != 0 {
        return Err(io::Error::other(format!("NAT-PMP map error {res}")));
    }
    let assigned_port = u16::from_be_bytes([map_resp[10], map_resp[11]]);
    let granted_life = u32::from_be_bytes([map_resp[12], map_resp[13], map_resp[14], map_resp[15]]);
    if assigned_port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "NAT-PMP returned port 0"));
    }

    Ok(HopMapping {
        gateway: IpAddr::V4(gw_v4),
        protocol: Protocol::NatPmp,
        internal_ip,
        internal_port,
        external_ip: ext_ip,
        external_port: assigned_port,
        lifetime: Duration::from_secs(u64::from(granted_life)),
        control_port,
        bind_ip: IpAddr::V4(bind_v4),
        timeout,
        pcp_nonce: None,
        upnp_control: None,
    })
}

fn natpmp_unmap(hop: &HopMapping) -> io::Result<()> {
    let mut req = [0u8; 12];
    req[0] = NATPMP_VERSION;
    req[1] = NATPMP_OP_MAP_UDP;
    req[4..6].copy_from_slice(&hop.internal_port.to_be_bytes());
    let sock = UdpSocket::bind(SocketAddr::new(hop.bind_ip, 0))?;
    sock.set_read_timeout(Some(hop.timeout))?;
    sock.send_to(&req, SocketAddr::new(hop.gateway, hop.control_port))?;
    Ok(())
}

// ---------------------------------------------------------------------
// UPnP IGD v1/v2

fn ssdp_discover_igd(bind_v4: Ipv4Addr, timeout: Duration) -> io::Result<(String, IpAddr)> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_v4), 0))?;
    sock.set_read_timeout(Some(timeout))?;
    let target = SocketAddr::new(IpAddr::V4(SSDP_GROUP), SSDP_PORT);
    for st in [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    ] {
        let query = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_GROUP}:{SSDP_PORT}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(query.as_bytes(), target);
    }
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((len, src)) => {
                let text = String::from_utf8_lossy(&buf[..len]);
                for line in text.lines() {
                    if let Some((key, value)) = line.split_once(':')
                        && key.trim().eq_ignore_ascii_case("location")
                    {
                        let url = value.trim();
                        if !url.is_empty() {
                            return Ok((url.to_string(), src.ip()));
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "no UPnP IGD responded to SSDP"))
}

fn parse_http_url(url: &str) -> io::Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UPnP URL must be http://"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(bracket) = authority.strip_prefix('[') {
        let (h, after) = bracket
            .split_once(']')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad IPv6 host in URL"))?;
        let p = match after.strip_prefix(':') {
            Some(ps) => ps.parse::<u16>().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port in URL"))?,
            None => 80,
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port in URL"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty host in URL"));
    }
    Ok((host, port, path.to_string()))
}

fn http_request(
    addr: SocketAddr,
    host_header: &str,
    method: &str,
    path: &str,
    soap_action: Option<&str>,
    body: &str,
    timeout: Duration,
) -> io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let req = match soap_action {
        Some(action) => format!(
            "{method} {path} HTTP/1.0\r\nHost: {host_header}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{action}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
        None => format!(
            "{method} {path} HTTP/1.0\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
        ),
    };
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.take((MAX_HTTP_BODY + 4096) as u64).read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status"))?;
    let truncated = if resp_body.len() > MAX_HTTP_BODY {
        &resp_body[..MAX_HTTP_BODY]
    } else {
        resp_body
    };
    Ok((status, truncated.to_string()))
}

fn xml_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let open_end = format!("<{tag} ");
    let close = format!("</{tag}>");
    let start = if let Some(idx) = xml.find(&open) {
        idx + open.len()
    } else if let Some(idx) = xml.find(&open_end) {
        idx + xml[idx..].find('>')? + 1
    } else {
        return None;
    };
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim())
}

fn extract_upnp_service(xml: &str) -> Option<(String, String)> {
    const WANTED: &[&str] = &[
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for wanted in WANTED {
        let mut rest = xml;
        while let Some(idx) = rest.find("<service>") {
            let block_start = idx + "<service>".len();
            let Some(block_end) = rest[block_start..].find("</service>") else { break };
            let block = &rest[block_start..block_start + block_end];
            if let Some(st) = xml_tag_value(block, "serviceType")
                && st == *wanted
                && let Some(ctrl) = xml_tag_value(block, "controlURL")
            {
                return Some(((*wanted).to_string(), ctrl.to_string()));
            }
            rest = &rest[block_start + block_end..];
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn upnp_map_from_location(
    bind_ip: IpAddr,
    gateway: IpAddr,
    allowed_gateway: Option<IpAddr>,
    location: &str,
    internal_v4: Ipv4Addr,
    internal_port: u16,
    preferred_ext_port: u16,
    lease: Duration,
    timeout: Duration,
) -> io::Result<HopMapping> {
    let (host, port, path) = parse_http_url(location)?;
    let connect_ip: IpAddr = host
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UPnP location host must be an IP literal"))?;
    if !is_local_router_ip(connect_ip, allowed_gateway) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "UPnP location host refused by local-only guard"));
    }
    let host_header = format!("{host}:{port}");
    let (status, xml) = http_request(SocketAddr::new(connect_ip, port), &host_header, "GET", &path, None, "", timeout)?;
    if status != 200 {
        return Err(io::Error::other(format!("UPnP descriptor HTTP {status}")));
    }
    let (service_type, raw_control_url) = extract_upnp_service(&xml)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no WANIP/WANPPPConnection service in UPnP XML"))?;
    let control_path = if raw_control_url.starts_with('/') {
        raw_control_url
    } else if raw_control_url.starts_with("http://") {
        let (ch, _, cp) = parse_http_url(&raw_control_url)?;
        if ch != host {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "UPnP controlURL host mismatch"));
        }
        cp
    } else {
        format!("/{raw_control_url}")
    };
    let control = UpnpControl {
        host: host_header,
        port,
        connect_ip,
        path: control_path,
        service_type,
    };
    upnp_add_and_wrap(bind_ip, gateway, &control, internal_v4, internal_port, preferred_ext_port, lease, timeout)
}

#[allow(clippy::too_many_arguments)]
fn upnp_add_and_wrap(
    bind_ip: IpAddr,
    gateway: IpAddr,
    control: &UpnpControl,
    internal_v4: Ipv4Addr,
    internal_port: u16,
    preferred_ext_port: u16,
    lease: Duration,
    timeout: Duration,
) -> io::Result<HopMapping> {
    let ext_ip = upnp_get_external_ip(control, timeout)?;
    let mut lease_secs = lease.as_secs().min(u32::MAX as u64) as u32;
    let mut candidate_ports = [
        preferred_ext_port,
        preferred_ext_port.wrapping_add(1).max(1024),
        preferred_ext_port.wrapping_add(2).max(1024),
        preferred_ext_port.wrapping_add(3).max(1024),
    ];
    if candidate_ports[0] == 0 {
        candidate_ports[0] = internal_port;
    }

    for &ext_port in &candidate_ports {
        for attempt in 0..2 {
            let body = format!(
                "<?xml version=\"1.0\"?>\
                 <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
                 <s:Body><u:AddPortMapping xmlns:u=\"{}\">\
                 <NewRemoteHost></NewRemoteHost>\
                 <NewExternalPort>{ext_port}</NewExternalPort>\
                 <NewProtocol>UDP</NewProtocol>\
                 <NewInternalPort>{internal_port}</NewInternalPort>\
                 <NewInternalClient>{internal_v4}</NewInternalClient>\
                 <NewEnabled>1</NewEnabled>\
                 <NewPortMappingDescription>udp</NewPortMappingDescription>\
                 <NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
                 </u:AddPortMapping></s:Body></s:Envelope>",
                control.service_type
            );
            let action = format!("{}#AddPortMapping", control.service_type);
            let (status, resp) = http_request(
                SocketAddr::new(control.connect_ip, control.port),
                &control.host,
                "POST",
                &control.path,
                Some(&action),
                &body,
                timeout,
            )?;
            if status == 200 {
                let granted = if lease_secs == 0 {
                    Duration::MAX
                } else {
                    Duration::from_secs(u64::from(lease_secs))
                };
                return Ok(HopMapping {
                    gateway,
                    protocol: Protocol::Upnp,
                    internal_ip: IpAddr::V4(internal_v4),
                    internal_port,
                    external_ip: IpAddr::V4(ext_ip),
                    external_port: ext_port,
                    lifetime: granted,
                    control_port: PCP_NATPMP_PORT,
                    bind_ip,
                    timeout,
                    pcp_nonce: None,
                    upnp_control: Some(control.clone()),
                });
            }
            let code = xml_tag_value(&resp, "errorCode").unwrap_or("");
            if code == "725" && attempt == 0 && lease_secs != 0 {
                // OnlyPermanentLeasesSupported: retry with lease 0.
                lease_secs = 0;
                continue;
            }
            if code == "718" {
                // ConflictInMappingEntry: try next external port.
                break;
            }
            return Err(io::Error::other(
                format!("UPnP AddPortMapping failed (HTTP {status}, code {code})"),
            ));
        }
    }
    Err(io::Error::new(io::ErrorKind::AddrInUse, "UPnP external port conflict on all retries"))
}

fn upnp_get_external_ip(control: &UpnpControl, timeout: Duration) -> io::Result<Ipv4Addr> {
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:GetExternalIPAddress xmlns:u=\"{}\"></u:GetExternalIPAddress></s:Body></s:Envelope>",
        control.service_type
    );
    let action = format!("{}#GetExternalIPAddress", control.service_type);
    let (status, resp) = http_request(
        SocketAddr::new(control.connect_ip, control.port),
        &control.host,
        "POST",
        &control.path,
        Some(&action),
        &body,
        timeout,
    )?;
    if status != 200 {
        return Err(io::Error::other(format!("UPnP GetExternalIPAddress HTTP {status}")));
    }
    xml_tag_value(&resp, "NewExternalIPAddress")
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .filter(|ip| !ip.is_unspecified())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing external IP in UPnP response"))
}

fn upnp_unmap(hop: &HopMapping) -> io::Result<()> {
    let control = hop
        .upnp_control
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing UPnP control endpoint"))?;
    let body = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:DeletePortMapping xmlns:u=\"{}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         </u:DeletePortMapping></s:Body></s:Envelope>",
        control.service_type, hop.external_port
    );
    let action = format!("{}#DeletePortMapping", control.service_type);
    let _ = http_request(
        SocketAddr::new(control.connect_ip, control.port),
        &control.host,
        "POST",
        &control.path,
        Some(&action),
        &body,
        hop.timeout,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routable_and_private_classification() {
        assert!(is_private_rfc1918(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_private_rfc1918(Ipv4Addr::new(172, 16, 1, 1)));
        assert!(is_private_rfc1918(Ipv4Addr::new(192, 168, 0, 1)));
        assert!(!is_private_rfc1918(Ipv4Addr::new(172, 32, 0, 1)));
        assert!(!is_private_rfc1918(Ipv4Addr::new(203, 0, 113, 5)));

        assert!(is_globally_routable(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
        assert!(!is_globally_routable(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(!is_globally_routable(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1))));
        assert!(!is_globally_routable(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_globally_routable(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(is_globally_routable(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert!(!is_globally_routable(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!is_globally_routable(IpAddr::V6("fd00::1".parse().unwrap())));
        assert!(!is_globally_routable(IpAddr::V6("::1".parse().unwrap())));
    }

    #[test]
    fn route_parsers() {
        let win = "\
IPv4 Route Table
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0     192.168.0.1   192.168.0.196     50
          0.0.0.0          0.0.0.0     192.168.0.1   192.168.0.197     55
";
        assert_eq!(parse_windows_route_v4(win, Ipv4Addr::new(192, 168, 0, 197)), Some(Ipv4Addr::new(192, 168, 0, 1)));
    }

    #[test]
    fn xml_and_url_helpers() {
        let xml = r#"<root><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></root>"#;
        let (st, ctrl) = extract_upnp_service(xml).unwrap();
        assert_eq!(st, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(ctrl, "/ctl/IPConn");
        assert_eq!(parse_http_url("http://192.168.0.1:5500/rootDesc.xml").unwrap(), ("192.168.0.1".to_string(), 5500, "/rootDesc.xml".to_string()));
    }
}
