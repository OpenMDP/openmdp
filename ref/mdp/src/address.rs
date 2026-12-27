//! Addresses and mobility, spec 04.
//!
//! A pair secret names a peer; it does not say where the peer is. This
//! module is how an endpoint writes an address down ([`Address`], the hint
//! format), which addresses it keeps for a peer and how much it may send to
//! each ([`AddressState`]), and how it decides that one of them is where the
//! peer is now (the validation attempt inside [`AddressState`], and the two
//! control messages [`TYPE_PATH_CHALLENGE`] and [`TYPE_PATH_RESPONSE`]).
//!
//! Nothing here performs I/O, reads a clock or opens a socket. An
//! [`AddressState`] is told what happened (a packet opened from an address,
//! a packet was sent, a timer reading) and answers questions (may this
//! packet go there, what is due now). [`crate::endpoint::Endpoint`] joins
//! it to the pair state of [`crate::handshake::Pair`] and applies the
//! "Order of processing" of the spec.
//!
//! # Time
//!
//! Every method that depends on time takes `now`, a reading of the caller's
//! monotonic timer that keeps counting while the device is suspended, as in
//! [`crate::handshake`].
//!
//! # Spec 05 in this module
//!
//! Spec 05 adds to spec 04, and this module implements, these and no
//! others: a pair's one **rendezvous candidate** (an entry named by an
//! accepted Meet, [`AddressState::meet_named`]); the **rendezvous probe**, a
//! third allowance of the send limit ([`Allowance::RendezvousProbe`]: 3
//! packets per accepted Meet, a message 1 or a path challenge only, to the
//! rendezvous candidate or to the former one an attempt started toward
//! while it was the candidate, while nothing has opened from it, not
//! counted in `tx`); cold probes counted spent for an entry a Meet named,
//! until it next stops being current; the place of a never-heard entry
//! that spec 05 created in the removal order (before every hint); and the
//! removal of such an entry once it has stopped being the rendezvous
//! candidate, at once or when the attempt targeting it ends. Becoming
//! current, and stopping being current, end the rendezvous designation and
//! allowance of an address. The rest of spec 05 (Meets, holders, the meet
//! waits) is in [`crate::rendezvous`] and [`crate::endpoint`].
//!
//! # What is kept where
//!
//! Everything in an [`AddressState`] is memory only. Of it, spec 04 lets an
//! endpoint persist one thing, the address that was most recently current
//! ([`AddressState::last_address`]); the caller does that, outside the pair
//! state.

use core::fmt;
use core::time::Duration;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use zeroize::Zeroizing;

pub use crate::datagram::{TYPE_PATH_CHALLENGE, TYPE_PATH_RESPONSE};
use crate::pairing::MAX_HINTS;

/// Address kind: UDP over IPv4.
pub const KIND_UDP4: u8 = 0x01;
/// Address kind: UDP over IPv6.
pub const KIND_UDP6: u8 = 0x02;
/// The most candidates a pair keeps: the number of entries a 64-byte hint
/// field can hold.
pub const MAX_CANDIDATES: usize = 8;
/// How many handshake message 1 packets an address nothing has opened from
/// may be sent (v1: 3 single-packet attempts).
pub const COLD_PROBES: u8 = 3;
/// Cold probe packet budget for v2 pairs (3 full 2-packet Message 1 attempts).
pub const COLD_PROBES_V2: u8 = 6;
/// Spec 05: how many packets, each a message 1 or a path challenge, an
/// accepted Meet lets an endpoint send to the address it names while
/// nothing has opened from it (v1: 3).
pub const RENDEZVOUS_PROBES: u8 = 3;
/// Rendezvous probe packet budget for v2 pairs (6 packets = 3 full v2 Message 1s).
pub const RENDEZVOUS_PROBES_V2: u8 = 6;
/// Length of the nonce of a path challenge.
pub const NONCE_LEN: usize = 8;
/// When the up to three path challenges of a validation attempt are sent,
/// counted from the start of the attempt.
pub const CHALLENGE_TIMES: [Duration; 3] = [Duration::ZERO, Duration::from_secs(1), Duration::from_secs(3)];
/// How long a validation attempt lasts.
pub const ATTEMPT_LIFETIME: Duration = Duration::from_secs(7);
/// The shortest wait before a message 1 or a message 2 is first sent again
/// to an address. Each later wait is at least twice the one before.
pub const FIRST_RESEND_WAIT: Duration = Duration::from_secs(1);

const ALEN_UDP4: usize = 6;
const ALEN_UDP6: usize = 18;

/// An address of a peer: a bearer kind and the bytes that bearer
/// interprets (spec 04, "Address"). Only UDP over IPv4 and over IPv6 exist.
///
/// Two addresses are the same when their kind and bytes are equal. An IPv4
/// address has one form: [`Address::from_socket`] rewrites the IPv4-mapped
/// IPv6 form a dual-stack socket reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Address {
    /// Kind `0x01`, UDP over IPv4.
    Udp4 {
        /// The IPv4 address.
        ip: [u8; 4],
        /// The UDP port.
        port: u16,
    },
    /// Kind `0x02`, UDP over IPv6.
    Udp6 {
        /// The IPv6 address.
        ip: [u8; 16],
        /// The UDP port.
        port: u16,
    },
}

/// What the endpoint's own system says about the networks it is on, as far
/// as spec 04 needs it: which addresses are broadcast addresses of a local
/// network. One probe to such an address reaches many hosts.
#[derive(Debug, Clone, Default)]
pub struct LocalNetwork {
    broadcasts: Vec<[u8; 4]>,
    #[cfg(any(test, feature = "test-vectors"))]
    loopback_hints: bool,
}

impl LocalNetwork {
    /// A system that has identified no broadcast address.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an IPv4 address the system identifies as the broadcast
    /// address of a local network.
    pub fn add_broadcast(&mut self, ip: [u8; 4]) {
        if !self.broadcasts.contains(&ip) {
            self.broadcasts.push(ip);
        }
    }

    /// Lets loopback addresses pass as hints, so that tests can run two
    /// endpoints on one host. Spec 04 allows no pairing hint at a loopback
    /// address, and a normal build has no way to allow one.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn allow_loopback_hints_for_tests(&mut self) {
        self.loopback_hints = true;
    }

    fn loopback_hints(&self) -> bool {
        #[cfg(any(test, feature = "test-vectors"))]
        {
            self.loopback_hints
        }
        #[cfg(not(any(test, feature = "test-vectors")))]
        {
            false
        }
    }
}

impl Address {
    /// The address a UDP socket reported or will be given. An IPv4 address
    /// in IPv4-mapped IPv6 form becomes kind `0x01`, so that one address
    /// has one encoding.
    pub fn from_socket(socket: SocketAddr) -> Self {
        match socket.ip() {
            IpAddr::V4(ip) => Address::Udp4 { ip: ip.octets(), port: socket.port() },
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(v4) => Address::Udp4 { ip: v4.octets(), port: socket.port() },
                None => Address::Udp6 { ip: ip.octets(), port: socket.port() },
            },
        }
    }

    /// The same address for a UDP socket.
    pub fn to_socket(&self) -> SocketAddr {
        match *self {
            Address::Udp4 { ip, port } => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port),
            Address::Udp6 { ip, port } => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port),
        }
    }

    /// The `kind` byte.
    pub fn kind(&self) -> u8 {
        match self {
            Address::Udp4 { .. } => KIND_UDP4,
            Address::Udp6 { .. } => KIND_UDP6,
        }
    }

    /// The UDP port.
    pub fn port(&self) -> u16 {
        match *self {
            Address::Udp4 { port, .. } | Address::Udp6 { port, .. } => port,
        }
    }

    /// Whether the address may be used at all (spec 04, "Address"). It is
    /// unusable if its port is zero, or it is the unspecified address, a
    /// multicast address, the IPv4 limited broadcast address, a broadcast
    /// address the system identified, an IPv4-mapped IPv6 address in kind
    /// `0x02` form, or an IPv6 link-local address. An unknown kind and a
    /// wrong `alen` never become an [`Address`].
    ///
    /// An endpoint never sends to an unusable address, never keeps one as a
    /// candidate and never encodes one.
    pub fn is_usable(&self, local: &LocalNetwork) -> bool {
        match *self {
            Address::Udp4 { ip, port } => {
                port != 0
                    && ip != [0; 4]
                    && !(224..=239).contains(&ip[0])
                    && ip != [255; 4]
                    && !local.broadcasts.contains(&ip)
            }
            Address::Udp6 { ip, port } => {
                let mapped = ip[..10] == [0; 10] && ip[10..12] == [0xff; 2];
                let link_local = ip[0] == 0xfe && ip[1] & 0xc0 == 0x80;
                port != 0 && ip != [0; 16] && ip[0] != 0xff && !mapped && !link_local
            }
        }
    }

    /// Whether the address may stand in a hint: usable, not a loopback
    /// address and not an IPv4 address in 0.0.0.0/8 (spec 04, "Hints",
    /// step 2).
    pub fn is_hintable(&self, local: &LocalNetwork) -> bool {
        let loopback = match *self {
            Address::Udp4 { ip, .. } => ip[0] == 127,
            Address::Udp6 { ip, .. } => ip == Ipv6Addr::LOCALHOST.octets(),
        };
        let zero_net = matches!(*self, Address::Udp4 { ip, .. } if ip[0] == 0);
        self.is_usable(local) && !zero_net && (!loopback || local.loopback_hints())
    }

    /// The address as an entry, `kind (1) || alen (1) || addr (alen)`, with
    /// the port big-endian. The functions of this module that put an entry
    /// into a hint or a path response encode only usable addresses.
    pub fn entry(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + ALEN_UDP6);
        match self {
            Address::Udp4 { ip, port } => {
                out.extend_from_slice(&[KIND_UDP4, ALEN_UDP4 as u8]);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Address::Udp6 { ip, port } => {
                out.extend_from_slice(&[KIND_UDP6, ALEN_UDP6 as u8]);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        out
    }

    /// Reads exactly one entry of a known kind with the `alen` of that
    /// kind. `None` for anything else, including bytes left over.
    pub fn from_entry(entry: &[u8]) -> Option<Self> {
        let (&kind, rest) = entry.split_first()?;
        let (&alen, addr) = rest.split_first()?;
        if usize::from(alen) != addr.len() {
            return None;
        }
        Self::from_parts(kind, addr)
    }

    /// The address of `kind` whose `addr` bytes are these, if the kind is
    /// known and the length is the one that kind has.
    fn from_parts(kind: u8, addr: &[u8]) -> Option<Self> {
        match (kind, addr.len()) {
            (KIND_UDP4, ALEN_UDP4) => {
                Some(Address::Udp4 { ip: addr[..4].try_into().ok()?, port: u16::from_be_bytes([addr[4], addr[5]]) })
            }
            (KIND_UDP6, ALEN_UDP6) => {
                Some(Address::Udp6 { ip: addr[..16].try_into().ok()?, port: u16::from_be_bytes([addr[16], addr[17]]) })
            }
            _ => None,
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_socket())
    }
}

// ---------------------------------------------------------------------
// Hints

/// Parses the `hints` field of a pairing payload (spec 04, "Hints"). Never
/// fails, whatever the bytes:
///
/// 1. with fewer than 2 bytes left, or an `alen` that runs past the end, it
///    stops and keeps what it has read;
/// 2. an entry of unknown kind or wrong `alen`, an unusable address, a
///    loopback address, an IPv4 address in 0.0.0.0/8 and a repeat of an
///    earlier entry are skipped;
/// 3. it keeps at most 8 entries.
pub fn parse_hints(hints: &[u8], local: &LocalNetwork) -> Vec<Address> {
    let mut kept: Vec<Address> = Vec::new();
    let mut rest = hints;
    while kept.len() < MAX_CANDIDATES && rest.len() >= 2 {
        let (kind, alen) = (rest[0], usize::from(rest[1]));
        let Some(addr) = rest.get(2..2 + alen) else { break };
        rest = &rest[2 + alen..];
        let Some(address) = Address::from_parts(kind, addr) else { continue };
        if address.is_hintable(local) && !kept.contains(&address) {
            kept.push(address);
        }
    }
    kept
}

/// An address this endpoint established locally: an address of one of its
/// own network interfaces, with the port of the socket on which it will
/// receive a peer's packets (spec 04, "Hints"; spec 06, UDP rule 4).
///
/// Only such an address may go into the endpoint's own hints. The type is
/// the reminder: nothing in this crate turns a candidate, a hint received
/// from a peer or the `observed` field of a path response into one. What
/// counts is where the address was learned, not its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalAddress(Address);

impl LocalAddress {
    /// States that the endpoint learned `address` from its own system: it
    /// is the local address and port of a socket the endpoint bound.
    pub fn established_locally(address: Address) -> Self {
        Self(address)
    }

    /// The address.
    pub fn address(&self) -> Address {
        self.0
    }
}

/// Builds the endpoint's own `hints` field from addresses it established
/// locally: each distinct address that may stand in a hint, in order, as
/// long as the field stays within 64 bytes. The result may be empty; hints
/// are optional.
pub fn encode_hints(own: &[LocalAddress], local: &LocalNetwork) -> Vec<u8> {
    let mut seen: Vec<Address> = Vec::new();
    let mut out = Vec::new();
    for LocalAddress(address) in own {
        let entry = address.entry();
        if address.is_hintable(local) && !seen.contains(address) && out.len() + entry.len() <= MAX_HINTS {
            seen.push(*address);
            out.extend_from_slice(&entry);
        }
    }
    out
}

// ---------------------------------------------------------------------
// Control messages

/// Reads the content of a path challenge: valid if it is exactly the
/// 8-byte nonce. Anything else is of invalid form and is ignored.
pub fn parse_challenge(content: &[u8]) -> Option<[u8; NONCE_LEN]> {
    content.try_into().ok()
}

/// The content of a path response: the challenge's nonce, then `observed`,
/// the address the challenge opened from, as an entry. `observed` is left
/// empty if there is no such address or it is not a usable one.
pub fn encode_response(nonce: &[u8; NONCE_LEN], observed: Option<&Address>, local: &LocalNetwork) -> Vec<u8> {
    let mut out = nonce.to_vec();
    if let Some(address) = observed.filter(|a| a.is_usable(local)) {
        out.extend_from_slice(&address.entry());
    }
    out
}

/// Reads the content of a path response and returns its nonce: valid if the
/// nonce is followed by nothing, or by exactly one whole entry (`kind`,
/// `alen` and `alen` bytes) with nothing after. The entry is not examined:
/// a response of valid form counts for its nonce whatever the entry holds,
/// and this endpoint keeps nothing from it.
pub fn parse_response(content: &[u8]) -> Option<[u8; NONCE_LEN]> {
    let nonce: [u8; NONCE_LEN] = content.get(..NONCE_LEN)?.try_into().ok()?;
    let observed = &content[NONCE_LEN..];
    let valid = observed.is_empty() || (observed.len() >= 2 && observed.len() == 2 + usize::from(observed[1]));
    valid.then_some(nonce)
}

// ---------------------------------------------------------------------
// Candidates and the send limit

/// One address the endpoint may send packets for a pair to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    address: Address,
    /// Bytes of packets that opened from it while it was not current.
    rx: u128,
    /// Bytes sent to it under the three-times allowance.
    tx: u128,
    /// Cold probes sent to it.
    probes: u8,
    /// Whether a packet has opened from it: whether it is in the recency
    /// order.
    heard: bool,
    /// Its place in startup order, for an entry loaded at startup or at
    /// pairing: the last address first, then the hints.
    loaded: Option<u8>,
    /// Spec 05: the entry was created by an accepted Meet. Cleared when it
    /// becomes current, after which spec 04 alone governs it.
    rendezvous_created: bool,
    /// Spec 05: a Meet named it; its cold probes count as spent until it
    /// next stops being current.
    cold_spent: bool,
    /// Spec 05: packets sent to it under the rendezvous probe since the
    /// latest accepted Meet that named it.
    rendezvous_sent: u8,
}

impl Candidate {
    fn new(address: Address, heard: bool, loaded: Option<u8>) -> Self {
        Self {
            address,
            rx: 0,
            tx: 0,
            probes: 0,
            heard,
            loaded,
            rendezvous_created: false,
            cold_spent: false,
            rendezvous_sent: 0,
        }
    }
}

impl Candidate {
    /// The address.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Bytes of packets that opened from this address since its entry was
    /// created or it last stopped being current, while it was not current.
    pub fn rx(&self) -> u128 {
        self.rx
    }

    /// Bytes sent to this address under the three-times allowance, over
    /// the same span.
    pub fn tx(&self) -> u128 {
        self.tx
    }

    /// Cold probes sent to this address over the same span, 0 to 3.
    pub fn probes(&self) -> u8 {
        self.probes
    }

    /// Whether a packet has opened from this address.
    pub fn heard(&self) -> bool {
        self.heard
    }

    /// Spec 05: packets sent to this address under the rendezvous probe
    /// since the latest accepted Meet that named it, 0 to 3.
    pub fn rendezvous_sent(&self) -> u8 {
        self.rendezvous_sent
    }

    /// Spec 05: whether an accepted Meet created this entry and it has not
    /// been current since.
    pub fn rendezvous_created(&self) -> bool {
        self.rendezvous_created
    }
}

/// The kinds of packet "Where each packet goes" tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packet {
    /// Application data, or an introduction message of spec 07: to the
    /// current address only.
    Data,
    /// A bare acknowledgement, a handshake message 2 or a path response:
    /// to the current address, or to another candidate within three times
    /// received.
    Control,
    /// A path challenge: as [`Packet::Control`], or under spec 05's
    /// rendezvous probe.
    Challenge,
    /// A handshake message 1: as [`Packet::Control`], or as a cold probe or
    /// a rendezvous probe to an address nothing has opened from.
    Message1,
}

/// Under which rule of "The send limit" a packet may go to an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowance {
    /// The address is current: any packet may be sent to it.
    Current,
    /// After the packet, `tx` is at most `3 × rx`. The packet is counted in
    /// `tx`.
    ThreeTimes,
    /// Nothing has opened from the address, the packet is a message 1, and
    /// fewer than 3 such probes have gone to it. Not counted in `tx`.
    ColdProbe,
    /// Spec 05: nothing has opened from the address, it is the pair's
    /// rendezvous candidate (or was when the attempt now targeting it
    /// started), the packet is a message 1 or a path challenge, and fewer
    /// than 3 have gone to it since the latest Meet that named it was
    /// accepted. Not counted in `tx`.
    RendezvousProbe,
}

/// Which bearers the endpoint can send on now. Spec 04 counts an address
/// as a place to send only on "a bearer the endpoint can send on now".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bearers {
    /// UDP over IPv4.
    pub udp4: bool,
    /// UDP over IPv6.
    pub udp6: bool,
}

impl Bearers {
    /// Both UDP bearers.
    pub const ALL: Bearers = Bearers { udp4: true, udp6: true };
    /// No bearer at all.
    pub const NONE: Bearers = Bearers { udp4: false, udp6: false };

    /// Whether `address` is on a bearer that can send now.
    pub fn carries(&self, address: &Address) -> bool {
        match address {
            Address::Udp4 { .. } => self.udp4,
            Address::Udp6 { .. } => self.udp6,
        }
    }
}

/// The one validation attempt a pair may hold.
struct Attempt {
    nonce: Zeroizing<[u8; NONCE_LEN]>,
    target: Address,
    /// The timer reading when the attempt started.
    started: Duration,
    /// How many of the three challenge times have been used.
    used: usize,
    /// The challenge times that passed while the device was suspended, as
    /// the caller reported it ([`AddressState::suspended`]).
    missed: [bool; 3],
    /// Spec 05: the target was the pair's rendezvous candidate when the
    /// attempt started, so it keeps its rendezvous probes while nothing
    /// has opened from it.
    rendezvous_target: bool,
    /// Spec 05: the target was the current address when the attempt
    /// started; a success then does not return the pair's meet wait.
    target_was_current: bool,
}

impl Attempt {
    /// Whether the challenge time due next, which has come at `age`, is
    /// used without a challenge: it passed during a reported suspension,
    /// or the time after it has come too.
    fn passed_over(&self, age: Duration) -> bool {
        self.missed[self.used] || CHALLENGE_TIMES.get(self.used + 1).is_some_and(|next| age >= *next)
    }
}

/// A validation that succeeded, as [`AddressState::response_opened_spec05`]
/// reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validation {
    /// The address now current.
    pub target: Address,
    /// Whether it was not current before this success.
    pub newly_current: bool,
    /// Whether it was current when the attempt started.
    pub target_was_current: bool,
}

/// What [`AddressState::poll_attempt`] found.
#[derive(Clone, PartialEq, Eq)]
pub enum AttemptPoll {
    /// No attempt, or nothing due.
    Idle,
    /// A challenge time has come. It is used whether or not the challenge
    /// can be sent: one the send limit forbids, or that falls due with no
    /// current session, counts as one of the three.
    Challenge {
        /// Where the challenge goes: the target of the attempt.
        target: Address,
        /// The nonce of the attempt.
        nonce: [u8; NONCE_LEN],
    },
    /// The attempt reached 7 seconds without success and was erased.
    /// Nothing else changed.
    Failed,
}

/// Prints the kind and the target, never the nonce.
impl fmt::Debug for AttemptPoll {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttemptPoll::Idle => f.write_str("Idle"),
            AttemptPoll::Challenge { target, .. } => write!(f, "Challenge(to {target})"),
            AttemptPoll::Failed => f.write_str("Failed"),
        }
    }
}

/// The address state of one pair (spec 04, "State per pair"): the candidate
/// list with each candidate's `rx`, `tx` and probes, the recency order, the
/// current address and the validation attempt. Memory only.
pub struct AddressState {
    candidates: Vec<Candidate>,
    /// The candidates a packet has opened from, most recent first.
    recency: Vec<Address>,
    current: Option<Address>,
    attempt: Option<Attempt>,
    /// The address that was most recently current, including one loaded
    /// from storage.
    last: Option<Address>,
    /// Spec 05: the pair's rendezvous candidate.
    rendezvous: Option<Address>,
    /// Per-address cold/rendezvous probe packet budget (`3` for v1, `6` for v2).
    probe_limit: u8,
    #[cfg(any(test, feature = "test-vectors"))]
    next_nonce: Option<[u8; NONCE_LEN]>,
}

/// Prints addresses and counts, never the nonce of the attempt.
impl fmt::Debug for AddressState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressState")
            .field("candidates", &self.candidates)
            .field("recency", &self.recency)
            .field("current", &self.current)
            .field("attempt", &self.attempt.as_ref().map(|a| a.target))
            .field("rendezvous", &self.rendezvous)
            .finish()
    }
}

impl AddressState {
    /// The state at startup or at pairing (spec 04, "Candidates"): the
    /// persisted last address first, if there is one, then the entries of
    /// `hints_peer` in order. Only distinct usable entries are loaded, and
    /// loading stops at eight in all. None has been heard from, none is
    /// current, and there is no attempt.
    pub fn load(last: Option<Address>, hints_peer: &[u8], local: &LocalNetwork) -> Self {
        Self::load_for_version(1, last, hints_peer, local)
    }

    /// Loads address state with the probe budget appropriate for `version`
    /// (`3` packets for v1, `6` packets for v2's 2-fragment Message 1).
    pub fn load_for_version(version: u8, last: Option<Address>, hints_peer: &[u8], local: &LocalNetwork) -> Self {
        let last = last.filter(|a| a.is_usable(local));
        let mut candidates: Vec<Candidate> = Vec::new();
        for address in last.into_iter().chain(parse_hints(hints_peer, local)) {
            if candidates.len() < MAX_CANDIDATES && !candidates.iter().any(|c| c.address == address) {
                let loaded = Some(candidates.len() as u8);
                candidates.push(Candidate::new(address, false, loaded));
            }
        }
        let probe_limit = if version == 1 { COLD_PROBES } else { COLD_PROBES_V2 };
        Self {
            candidates,
            recency: Vec::new(),
            current: None,
            attempt: None,
            last,
            rendezvous: None,
            probe_limit,
            #[cfg(any(test, feature = "test-vectors"))]
            next_nonce: None,
        }
    }

    /// The candidate list, at most 8 addresses, none twice.
    pub fn candidates(&self) -> &[Candidate] {
        &self.candidates
    }

    /// The candidate with this address, if it is in the list.
    pub fn candidate(&self, address: &Address) -> Option<&Candidate> {
        self.candidates.iter().find(|c| c.address == *address)
    }

    /// The candidates a packet has opened from, in the order in which each
    /// last had one open, most recent first.
    pub fn recency(&self) -> &[Address] {
        &self.recency
    }

    /// The current address: the one the endpoint has validated for the
    /// peer and not since given up. It is where application data goes.
    pub fn current(&self) -> Option<Address> {
        self.current
    }

    /// The address that was most recently current: the one thing of this
    /// state an endpoint may persist (spec 04, "What is persisted").
    pub fn last_address(&self) -> Option<Address> {
        self.last
    }

    /// The target of the validation attempt in progress, if there is one.
    pub fn attempt_target(&self) -> Option<Address> {
        self.attempt.as_ref().map(|a| a.target)
    }

    /// Spec 05: the pair's rendezvous candidate, if it has one.
    pub fn rendezvous_candidate(&self) -> Option<Address> {
        self.rendezvous
    }

    /// Spec 05: whether `address` may be sent to under the rendezvous
    /// probe, by address alone: it is the rendezvous candidate, or the
    /// target of an attempt that started while it was.
    fn rendezvous_designated(&self, address: &Address) -> bool {
        self.rendezvous == Some(*address)
            || self.attempt.as_ref().is_some_and(|a| a.rendezvous_target && a.target == *address)
    }

    /// Spec 05, "A second start": the rendezvous candidate, if nothing has
    /// opened from it and it has rendezvous probes left.
    pub fn rendezvous_probe_target(&self) -> Option<Address> {
        let address = self.rendezvous?;
        let candidate = self.candidate(&address)?;
        (candidate.rx == 0 && candidate.rendezvous_sent < self.probe_limit).then_some(address)
    }

    /// Adds a direct candidate address (for example an advertised external
    /// address or a user-supplied IP:port for direct knocking). Validates
    /// [`Address::is_hintable`], inserts it if absent (evicting if full), and
    /// leaves `rx`, `tx`, `probes`, and `heard` at zero.
    pub fn add_direct_candidate(&mut self, address: Address, local: &LocalNetwork) -> bool {
        if !address.is_hintable(local) {
            return false;
        }
        if self.candidate(&address).is_some() {
            return true;
        }
        if self.candidates.len() >= MAX_CANDIDATES && !self.evict() {
            return false;
        }
        self.candidates.push(Candidate::new(address, false, None));
        true
    }

    /// Candidates eligible for direct surgical knocking on bearers that are
    /// currently up: every non-current candidate, with never-heard entries
    /// first and heard non-current entries after.
    pub(crate) fn knock_candidates(&self, up: Bearers) -> Vec<Address> {
        let mut unheard = Vec::new();
        let mut heard = Vec::new();
        for c in &self.candidates {
            if self.current == Some(c.address) || !up.carries(&c.address) {
                continue;
            }
            if c.rx == 0 {
                unheard.push(c.address);
            } else {
                heard.push(c.address);
            }
        }
        unheard.extend(heard);
        unheard
    }

    // ----- the send limit

    /// Whether a packet of `size` bytes may be sent to `to` now, and under
    /// which allowance (spec 04, "The send limit"). `None` if it may not:
    /// the address is not a candidate of this pair, it is on a bearer that
    /// cannot send now, or no allowance covers the packet.
    ///
    /// This is the limit only. Which address a packet is meant for is in
    /// "Where each packet goes": see [`Self::acknowledgement_destination`]
    /// and [`Self::message1_destinations`].
    pub fn allowance(&self, to: &Address, size: usize, packet: Packet, up: Bearers) -> Option<Allowance> {
        let candidate = self.candidate(to)?;
        if !up.carries(to) {
            return None;
        }
        if self.current == Some(*to) {
            return Some(Allowance::Current);
        }
        // Spec 05's rendezvous probe: nothing has opened from it, it is
        // (or the attempt's target was) the rendezvous candidate, and a
        // probe is left.
        let rendezvous = candidate.rx == 0
            && candidate.rendezvous_sent < self.probe_limit
            && self.rendezvous_designated(to)
            && matches!(packet, Packet::Message1 | Packet::Challenge);
        match packet {
            Packet::Data => None,
            // Nothing has opened from it: the cold probe, unless a Meet has
            // named it; then the rendezvous probe.
            Packet::Message1 if candidate.rx == 0 => {
                if !candidate.cold_spent && candidate.probes < self.probe_limit {
                    Some(Allowance::ColdProbe)
                } else {
                    rendezvous.then_some(Allowance::RendezvousProbe)
                }
            }
            Packet::Challenge if rendezvous => Some(Allowance::RendezvousProbe),
            // Exact: `rx` and `tx` are sums of packet sizes, far below the
            // range of the type. A sum or a product that would leave that
            // range is not rounded to its edge: the packet is refused.
            Packet::Control | Packet::Challenge | Packet::Message1 => {
                let after = candidate.tx.checked_add(size as u128)?;
                let limit = candidate.rx.checked_mul(3)?;
                (after <= limit).then_some(Allowance::ThreeTimes)
            }
        }
    }

    /// Records that a packet of `size` bytes was sent to `to` under
    /// `allowance`, as [`Self::allowance`] gave it.
    pub fn sent(&mut self, to: &Address, size: usize, allowance: Allowance) {
        let Some(candidate) = self.candidates.iter_mut().find(|c| c.address == *to) else { return };
        match allowance {
            Allowance::Current => {}
            Allowance::ThreeTimes => candidate.tx = candidate.tx.saturating_add(size as u128),
            Allowance::ColdProbe => candidate.probes = candidate.probes.saturating_add(1).min(self.probe_limit),
            Allowance::RendezvousProbe => {
                candidate.rendezvous_sent = candidate.rendezvous_sent.saturating_add(1).min(self.probe_limit)
            }
        }
    }

    /// Where a bare acknowledgement goes: the current address, or with
    /// none, the candidate most recent in the recency order. It is also
    /// the target rule 3 of "When an attempt starts" names. The send limit
    /// is tested separately.
    pub fn acknowledgement_destination(&self) -> Option<Address> {
        self.current.or_else(|| self.recency.first().copied())
    }

    /// Where a handshake message 1 goes: the current address, or with
    /// none, every candidate. The send limit is tested for each.
    pub fn message1_destinations(&self) -> Vec<Address> {
        match self.current {
            Some(current) => vec![current],
            None => self.candidates.iter().map(|c| c.address).collect(),
        }
    }

    /// Spec 04, "Believing a peer is reachable": the pair has an address to
    /// which a handshake message 1 of `message1_size` bytes would be sent
    /// now, on a bearer that can send now. That is the current address, or
    /// with none, a candidate with a cold probe or a rendezvous probe left
    /// or one that has been heard from and has room for the message within
    /// three times received. Spec 05's other reason, a usable relay holder,
    /// is the endpoint's to add.
    pub fn reachable(&self, message1_size: usize, up: Bearers) -> bool {
        self.message1_destinations().iter().any(|to| self.allowance(to, message1_size, Packet::Message1, up).is_some())
    }

    // ----- a packet opened

    /// Step 2 of "Order of processing", for an eligible packet of `size`
    /// bytes that opened from `source`: the address is added to the
    /// candidate list if it is absent, moves to the front of the recency
    /// order and, if it is not current, has `size` added to its `rx`.
    ///
    /// The caller has checked that the packet is eligible, which includes
    /// that `source` is usable. When the list is full, one entry that is
    /// neither current nor the target of the attempt is removed: the least
    /// recently heard, or, if none has been heard, the one loaded last.
    pub fn opened_from(&mut self, source: &Address, size: usize) {
        if self.candidate(source).is_none() {
            if self.candidates.len() >= MAX_CANDIDATES && !self.evict() {
                return;
            }
            self.candidates.push(Candidate::new(*source, true, None));
        }
        self.recency.retain(|a| a != source);
        self.recency.insert(0, *source);
        let current = self.current == Some(*source);
        if let Some(candidate) = self.candidates.iter_mut().find(|c| c.address == *source) {
            candidate.heard = true;
            if !current {
                candidate.rx = candidate.rx.saturating_add(size as u128);
            }
        }
    }

    /// Removes one entry to make room. Returns whether one was removed.
    fn evict(&mut self) -> bool {
        let (current, target) = (self.current, self.attempt_target());
        let protected = |a: &Address| Some(*a) == current || Some(*a) == target;
        // The least recent of the entries a packet has opened from.
        if let Some(position) = self.recency.iter().rposition(|a| !protected(a)) {
            let gone = self.recency.remove(position);
            self.candidates.retain(|c| c.address != gone);
            if self.rendezvous == Some(gone) {
                self.rendezvous = None;
            }
            return true;
        }
        // None was heard: the never-heard entry latest in startup order,
        // the last hint first and the last address last. A never-heard
        // entry that spec 05 created counts as loaded after every hint.
        let latest = self
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.heard && !protected(&c.address))
            .max_by_key(|(_, c)| if c.rendezvous_created { u16::MAX } else { c.loaded.map_or(0, u16::from) })
            .map(|(i, _)| i);
        match latest {
            Some(i) => {
                let gone = self.candidates.remove(i).address;
                if self.rendezvous == Some(gone) {
                    self.rendezvous = None;
                }
                true
            }
            None => false,
        }
    }

    /// Spec 05: an accepted Meet named `address` for this pair (spec 05,
    /// "The rendezvous candidate and the rendezvous probe"). It becomes the
    /// pair's rendezvous candidate, with 3 rendezvous probes and its cold
    /// probes counted spent; an absent address gets an entry, never heard,
    /// with `rx` and `tx` at zero, made room for by the removal rule.
    /// Returns `false`, with nothing changed, if the list is full and the
    /// rule can remove nothing.
    ///
    /// The previous rendezvous candidate, if another address, stops being
    /// it; if this module created it and nothing has opened from it, it is
    /// removed, at once or when the attempt targeting it ends.
    pub fn meet_named(&mut self, address: Address) -> bool {
        if self.candidate(&address).is_none() {
            if self.candidates.len() >= MAX_CANDIDATES && !self.evict() {
                return false;
            }
            let mut entry = Candidate::new(address, false, None);
            entry.rendezvous_created = true;
            self.candidates.push(entry);
        }
        let previous = self.rendezvous.replace(address);
        if let Some(entry) = self.candidates.iter_mut().find(|c| c.address == address) {
            entry.cold_spent = true;
            entry.rendezvous_sent = 0;
        }
        if previous.is_some_and(|p| p != address) {
            self.drop_former_rendezvous();
        }
        true
    }

    /// Removes every entry this module created that is no longer the
    /// rendezvous candidate, nothing has opened from, and no attempt
    /// targets. Removal gives nothing back.
    fn drop_former_rendezvous(&mut self) {
        let (rendezvous, target) = (self.rendezvous, self.attempt_target());
        let gone: Vec<Address> = self
            .candidates
            .iter()
            .filter(|c| c.rendezvous_created && !c.heard && rendezvous != Some(c.address) && target != Some(c.address))
            .map(|c| c.address)
            .collect();
        if gone.is_empty() {
            return;
        }
        self.candidates.retain(|c| !gone.contains(&c.address));
        self.recency.retain(|a| !gone.contains(a));
    }

    /// An attempt ended (success, failure, a replacement or a restart):
    /// spec 05's former rendezvous candidate it protected may go now.
    fn attempt_ended(&mut self) {
        self.drop_former_rendezvous();
    }

    /// `address` stops being current: an ordinary candidate with `rx`,
    /// `tx` and probes at zero, and no rendezvous designation, allowance or
    /// spent cold probes (spec 05).
    fn demote(&mut self, address: Address) {
        if let Some(candidate) = self.candidates.iter_mut().find(|c| c.address == address) {
            (candidate.rx, candidate.tx, candidate.probes) = (0, 0, 0);
            candidate.cold_spent = false;
            candidate.rendezvous_sent = 0;
            candidate.rendezvous_created = false;
        }
        if self.rendezvous == Some(address) {
            self.rendezvous = None;
        }
        if let Some(attempt) = self.attempt.as_mut().filter(|a| a.target == address) {
            attempt.rendezvous_target = false;
        }
    }

    /// `address` becomes current: it stops being the rendezvous candidate,
    /// and from then on spec 04 alone governs it (spec 05).
    fn promote(&mut self, address: Address) {
        if self.rendezvous == Some(address) {
            self.rendezvous = None;
        }
        if let Some(candidate) = self.candidates.iter_mut().find(|c| c.address == address) {
            candidate.rendezvous_created = false;
            candidate.rendezvous_sent = 0;
        }
        self.current = Some(address);
        self.drop_former_rendezvous();
    }

    /// The current address stops being current and becomes an ordinary
    /// candidate with `rx`, `tx` and probes at zero (spec 04, "What current
    /// means"). The caller calls this when spec 02's run rule discards the
    /// current session and when a pending initiation, started with no
    /// current session, ends by its timeout. Validation of another address
    /// does it by itself; a restart loses the current address with the
    /// rest of this state.
    pub fn lapse_current(&mut self) {
        let Some(current) = self.current.take() else { return };
        self.demote(current);
    }

    /// Drops every address that `local` makes unusable, after the system's
    /// set of broadcast addresses has changed: an endpoint "never keeps
    /// one as a candidate" (spec 04, "Address"). Such an address leaves
    /// the candidate list and the recency order; if it was the current
    /// address there is none now, and if it was the target of the attempt
    /// the attempt is erased.
    pub fn forget_unusable(&mut self, local: &LocalNetwork) {
        self.candidates.retain(|c| c.address.is_usable(local));
        self.recency.retain(|a| a.is_usable(local));
        self.current = self.current.filter(|a| a.is_usable(local));
        self.rendezvous = self.rendezvous.filter(|a| a.is_usable(local));
        if self.attempt.as_ref().is_some_and(|a| !a.target.is_usable(local)) {
            self.attempt = None;
            self.attempt_ended();
        }
    }

    // ----- validation

    /// Starts a validation attempt toward `target` at `now`, replacing any
    /// attempt in progress, and returns its nonce: 8 bytes from the
    /// operating system's random generator, one independent draw per
    /// attempt. `None`, with nothing changed, if the generator fails.
    ///
    /// The caller has checked that a rule of "When an attempt starts"
    /// applies and that the send limit allows the first challenge, and
    /// sends that challenge now: the first of the three challenge times is
    /// the start itself and is used by this call. If the challenge cannot
    /// be made after all, [`Self::cancel_attempt`] undoes the start.
    pub fn start_attempt(&mut self, target: Address, now: Duration) -> Option<[u8; NONCE_LEN]> {
        let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
        #[cfg(any(test, feature = "test-vectors"))]
        let fixed = self.next_nonce.take();
        #[cfg(not(any(test, feature = "test-vectors")))]
        let fixed: Option<[u8; NONCE_LEN]> = None;
        match fixed {
            Some(fixed) => *nonce = fixed,
            None => getrandom::getrandom(&mut nonce[..]).ok()?,
        }
        let returned = *nonce;
        let rendezvous_target = self.rendezvous == Some(target);
        let target_was_current = self.current == Some(target);
        self.attempt =
            Some(Attempt { nonce, target, started: now, used: 1, missed: [false; 3], rendezvous_target, target_was_current });
        // A replaced attempt no longer protects its former target.
        self.attempt_ended();
        Some(returned)
    }

    /// Erases the attempt in progress, if any. Nothing else of spec 04
    /// changes; a former rendezvous candidate it protected goes (spec 05).
    pub fn cancel_attempt(&mut self) {
        self.attempt = None;
        self.attempt_ended();
    }

    /// What the attempt needs done at `now` ("Running an attempt"). Call
    /// until it returns [`AttemptPoll::Idle`].
    ///
    /// At 7 seconds the attempt is erased and [`AttemptPoll::Failed`] is
    /// returned. Before that, a challenge time that has come (1 and 3
    /// seconds after the start; the challenge at 0 belongs to the start) is
    /// used and returned as [`AttemptPoll::Challenge`], unless it is
    /// passed over: then it is used without being returned. A time is
    /// passed over if it fell inside a suspension the caller reported
    /// ([`Self::suspended`]): "a challenge whose time passed during
    /// suspension is not sent on resume". It is also passed over if the
    /// next challenge time has come as well, so that a timer reading that
    /// finds two due sends one challenge, never two at once.
    pub fn poll_attempt(&mut self, now: Duration) -> AttemptPoll {
        self.poll(now, false)
    }

    /// [`Self::poll_attempt`] for a caller about to apply something that
    /// happened at `now`, such as a packet that opened: only challenge
    /// times strictly before `now` are used, and one at exactly `now` is
    /// left for after it. The attempt still ends at 7 seconds, `now`
    /// included, and a time is passed over exactly as
    /// [`Self::poll_attempt`] at `now` would pass it over.
    pub fn poll_attempt_before(&mut self, now: Duration) -> AttemptPoll {
        self.poll(now, true)
    }

    fn poll(&mut self, now: Duration, strictly_before: bool) -> AttemptPoll {
        let Some(attempt) = &mut self.attempt else { return AttemptPoll::Idle };
        let age = now.saturating_sub(attempt.started);
        if age >= ATTEMPT_LIFETIME {
            self.attempt = None;
            self.attempt_ended();
            return AttemptPoll::Failed;
        }
        let has_come = |time: Duration| if strictly_before { age > time } else { age >= time };
        while attempt.used < CHALLENGE_TIMES.len() && has_come(CHALLENGE_TIMES[attempt.used]) {
            let passed_over = attempt.passed_over(age);
            attempt.used += 1;
            if !passed_over {
                return AttemptPoll::Challenge { target: attempt.target, nonce: *attempt.nonce };
            }
        }
        AttemptPoll::Idle
    }

    /// The device was suspended between the timer readings `from` and
    /// `to`, as the endpoint's own system reported on resume ("Running an
    /// attempt": "A challenge whose time passed during suspension is not
    /// sent on resume"). `from` is the last reading before the suspension
    /// and `to` the first after it. Every challenge time of the attempt in
    /// progress strictly between the two is marked: [`Self::poll_attempt`]
    /// uses it without returning a challenge. Nothing else changes; the
    /// attempt still ends at 7 seconds.
    pub fn suspended(&mut self, from: Duration, to: Duration) {
        let Some(attempt) = &mut self.attempt else { return };
        for (missed, time) in attempt.missed.iter_mut().zip(CHALLENGE_TIMES) {
            let at = attempt.started.saturating_add(time);
            *missed |= from < at && at < to;
        }
    }

    /// Brings the attempt up to `now` without sending anything, for a
    /// caller about to apply something that happened at `now`, such as a
    /// packet that opened: what time alone decided comes first.
    ///
    /// An attempt that has reached 7 seconds is erased, so its target is
    /// no longer protected from removal. A challenge time that has come
    /// and is not yet used is used here, unsent, unless
    /// [`Self::poll_attempt`] would return it and `may_send` is true; that
    /// one is left for [`Self::poll_attempt`]. `may_send` says whether a
    /// challenge to the target could be sent as things stood before the
    /// caller's change: a current session, and room in the send limit. So
    /// a challenge that the limit forbids when its time comes is not paid
    /// for by a packet that opens later.
    pub fn settle_attempt(&mut self, now: Duration, may_send: bool) {
        if self.attempt.as_ref().is_some_and(|a| now.saturating_sub(a.started) >= ATTEMPT_LIFETIME) {
            self.attempt = None;
            self.attempt_ended();
        }
        let Some(attempt) = &mut self.attempt else { return };
        let age = now.saturating_sub(attempt.started);
        while attempt.used < CHALLENGE_TIMES.len() && age >= CHALLENGE_TIMES[attempt.used] {
            if may_send && !attempt.passed_over(age) {
                break;
            }
            attempt.used += 1;
        }
    }

    /// A path response of valid form, carrying `nonce`, opened at `now` in
    /// a session datagram of the pair from `source`, in an eligible packet.
    /// Returns whether the attempt succeeded.
    ///
    /// It succeeds if an attempt is in progress, has not reached 7 seconds,
    /// and both its nonce and its target equal these. Then the target
    /// becomes the current address, if it is not already; the address that
    /// was current becomes an ordinary candidate with `rx`, `tx` and probes
    /// at zero; and the attempt is erased. A response that does not match
    /// has no validation effect and changes nothing.
    pub fn response_opened(&mut self, nonce: &[u8; NONCE_LEN], source: &Address, now: Duration) -> bool {
        self.response_opened_spec05(nonce, source, now).is_some()
    }

    /// [`Self::response_opened`], telling spec 05 what it needs: `None` if
    /// nothing validated; otherwise whether the target was not the current
    /// address when the attempt started (spec 05: the pair's meet wait
    /// returns to its first value) and whether the target is newly current.
    pub fn response_opened_spec05(&mut self, nonce: &[u8; NONCE_LEN], source: &Address, now: Duration) -> Option<Validation> {
        let attempt = self.attempt.as_ref()?;
        if now.saturating_sub(attempt.started) >= ATTEMPT_LIFETIME {
            // It ended before this response; `poll_attempt` reports that.
            return None;
        }
        // Both comparisons always run: which of them failed is not told
        // by how long the answer took.
        let nonce_equal = attempt.nonce.iter().zip(nonce).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0;
        if !(nonce_equal & (attempt.target == *source)) {
            return None;
        }
        let (target, was_current) = (attempt.target, attempt.target_was_current);
        self.attempt = None;
        let newly_current = self.current != Some(target);
        if newly_current {
            self.lapse_current();
            self.promote(target);
        }
        self.attempt_ended();
        self.last = Some(target);
        Some(Validation { target, newly_current, target_was_current: was_current })
    }

    /// The timer reading at which [`Self::poll_attempt`] next has something
    /// to do: the next challenge time, or the end of the attempt.
    pub fn next_timer(&self) -> Option<Duration> {
        let attempt = self.attempt.as_ref()?;
        let after = CHALLENGE_TIMES.get(attempt.used).copied().unwrap_or(ATTEMPT_LIFETIME);
        attempt.started.checked_add(after)
    }

    // ----- for tests

    /// Makes the next attempt use `nonce` instead of a random one. Exists
    /// only to reproduce test vectors and to let a test forge a response.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_next_nonce_for_tests(&mut self, nonce: [u8; NONCE_LEN]) {
        self.next_nonce = Some(nonce);
    }

    /// Sets the `rx` of a candidate, for tests of the arithmetic of the
    /// send limit at large numbers. Returns whether the candidate exists.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn force_rx_for_tests(&mut self, address: &Address, rx: u128) -> bool {
        match self.candidates.iter_mut().find(|c| c.address == *address) {
            Some(candidate) => {
                candidate.rx = rx;
                true
            }
            None => false,
        }
    }

    /// Sets the `tx` of a candidate, for the same tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn force_tx_for_tests(&mut self, address: &Address, tx: u128) -> bool {
        match self.candidates.iter_mut().find(|c| c.address == *address) {
            Some(candidate) => {
                candidate.tx = tx;
                true
            }
            None => false,
        }
    }
}
