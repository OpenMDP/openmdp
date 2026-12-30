//! One endpoint: its pairs, their addresses and the tag table that joins
//! them (spec 03, "Tag table"; spec 04; the parts of spec 02 that say when
//! an endpoint sends).
//!
//! An [`Endpoint`] owns one [`Pair`] and one [`AddressState`] per peer. It
//! performs no I/O and reads no clock. The caller feeds it
//!
//! - packets, each with the address it came from if a bearer reported one
//!   ([`Endpoint::receive`]),
//! - application data for a peer ([`Endpoint::send`]),
//! - what its system says about the local address ([`Endpoint::local_report`]),
//! - and the time ([`Endpoint::tick`], at the readings [`Endpoint::next_timer`]
//!   gives),
//!
//! and takes out packets with their destinations ([`Endpoint::poll_transmit`])
//! and what happened ([`Endpoint::poll_event`]).
//!
//! # Storage
//!
//! The endpoint is given a [`Storage`] and calls it itself. Every rule of
//! [`crate::handshake`] about storing before releasing is kept in here: a
//! sealed packet is encrypted, the content of an opened datagram is acted
//! on, and anything is sent in answer, only after the write that covers it
//! has returned. A caller cannot get that order wrong, because it never
//! holds a pending packet or an opened datagram. A write that fails stops
//! the pair: nothing more is sent, received or stored for it, and
//! [`Event::Stopped`] says so.
//!
//! # The tag table
//!
//! One table maps each wire tag any pair accepts to the pairs that accept
//! it. A received packet costs one lookup of its first 8 bytes. With no
//! entry it is dropped there: no pair is consulted and no cryptographic
//! work is done. With an entry, the packet is offered to each pair that
//! registered the tag, in turn, until one opens it.
//!
//! The table is kept equal to what the pairs accept. A pair's accepted
//! tags change only when a datagram opens in one of its receive states or
//! one of its session slots changes; [`Pair`] reports both through one
//! value, and the endpoint compares that value after every operation that
//! touches the pair and re-registers the pair's tags when it has changed.
//!
//! # Handles
//!
//! A [`PeerId`] is a local handle chosen by the caller. It is derived from
//! no key and means nothing to any other endpoint (core rule 3).
//!
//! # Taking out what an operation produced
//!
//! Packets and events wait in the endpoint until the caller takes them
//! out. A caller empties both, with [`Endpoint::poll_transmit`] and
//! [`Endpoint::poll_event`], after every call that can produce any
//! ([`Endpoint::receive`], [`Endpoint::send`], [`Endpoint::tick`],
//! [`Endpoint::local_report`], [`Endpoint::suspended`],
//! [`Endpoint::resumed`], [`Endpoint::start`]) and before the next one.
//! Then no more waits than one operation produced: for a received packet,
//! its content once and a handful of control packets.
//!
//! What a peer can make wait is bounded all the same: while
//! [`MAX_WAITING`] events or packets wait, a packet given to
//! [`Endpoint::receive`] is dropped before the tag table is consulted, as
//! if the bearer had lost it. It opens nothing and changes nothing, and
//! the peer's next copy or next packet is processed once the caller has
//! taken out what waits. A file given to [`Endpoint::receive_file`] is the
//! application's own input, one packet per call, and is always looked at.
//!
//! What waits for a pair is dropped when the pair is removed, and the
//! packets that wait for it when it is stopped: nothing already handed
//! to the caller can be taken back.
//!
//! Introductions (spec 07) have a third queue, of notices for the
//! application: [`Endpoint::poll_introduction`]. Empty it with the other
//! two, and before taking out packets: a first endpoint's code is queued
//! before the payload up it depends on is.
//!
//! # Introductions
//!
//! The endpoint is both an introducer ([`Endpoint::introduce`]) and an
//! introduced endpoint ([`Endpoint::accept_introduction`],
//! [`Endpoint::refuse_introduction`], [`Endpoint::compare_introduction`]).
//! The state machines are in [`crate::introduction`]; this module seals,
//! stores, releases and sends their messages under specs 02 to 04. A
//! message of spec 07 is sealed only once the pair has data credit and a
//! current address to send it to. Until then it waits, unsealed, and counts
//! as something to send: with no current session it starts a handshake if
//! the peer is believed reachable and the start gate allows; with a current
//! session and no current address it starts a validation attempt under
//! rule 3 of spec 04. A packet kept for resending starts nothing.
//!
//! A candidate pair record is never a [`Pair`]: it has no tag in the table,
//! no candidate address and no chains running until the application gives
//! "match", which installs it as any freshly paired record is installed.
//!
//! # Padding
//!
//! Every packet the endpoint makes is padded as spec 06 says, and no build
//! can turn that off: a packet that would be shorter than
//! [`crate::datagram::FLOOR`] (139 bytes) is padded to exactly 139, and
//! only application data and a Register may carry more. A Deliver is the
//! one exception: a holder adds no padding to it. Every size the send limit
//! is tested against is the padded size. So a handshake message, a path
//! challenge, a path response and a bare acknowledgement are each 139
//! bytes, and an endpoint cannot answer one that does not pad: its 139-byte
//! response is over the 117 bytes a 39-byte challenge from a new address
//! allows.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use zeroize::Zeroizing;

use crate::address::{
    self, Address, AddressState, Allowance, AttemptPoll, Bearers, FIRST_RESEND_WAIT, LocalAddress, LocalNetwork,
    NONCE_LEN, Packet, TYPE_PATH_CHALLENGE, TYPE_PATH_RESPONSE, encode_hints,
};
use crate::datagram::{self, FLOOR, HANDSHAKE_LEN, MAX_CONTENT, MAX_PACKET, MIN_PACKET, TYPE_DATA, TYPE_INTRODUCTION_FIRST};
use crate::handshake::{Acknowledgement, Config, Delivered, Handshake, Opened, Pair, PendingPacket, Receipt, Sent};
use crate::introduction::{
    self as intro, Acceptance, Comparison, EndReason, Entry, EntryHandle, EntryState, FinalRetry, FragKindV2,
    IntroduceError, Introduction, Kept, Message as IntroMessage, Notice, Role, Stage, Taken,
};
use crate::kdf;
use crate::pairing::{CAPS_DEFINED, PairRecord};
use crate::rendezvous::{self as rv, Services};

mod file;
mod knock;
mod services;
pub use file::{FileRead, FileRefusal};
pub use knock::KnockPolicy;
use knock::KnockSession;
use services::{Dest, PeerRv, Routes};

/// Size of a handshake message 1 or message 2 packet, padded under spec
/// 06: 139 bytes (79 unpadded).
pub const HANDSHAKE_PACKET: usize = padded(MIN_PACKET + HANDSHAKE_LEN);
/// Size of a bare acknowledgement packet, padded: 139 bytes (31 unpadded).
pub const ACKNOWLEDGEMENT_PACKET: usize = padded(MIN_PACKET);
/// Size of a path challenge packet, padded: 139 bytes (39 unpadded).
pub const CHALLENGE_PACKET: usize = padded(MIN_PACKET + NONCE_LEN);

/// A packet of `unpadded` bytes with no optional padding, under spec 06.
const fn padded(unpadded: usize) -> usize {
    if unpadded < FLOOR { FLOOR } else { unpadded }
}

/// The size of the packet a datagram of type `typ` with `content_len`
/// bytes of content and no optional padding makes, under spec 06. A
/// content too long for one packet gives a size no bearer takes.
fn sealed_size(typ: u8, content_len: usize) -> usize {
    datagram::packet_len(typ, content_len, 0).unwrap_or(usize::MAX)
}


/// How many events, and how many packets, may wait to be taken out before
/// a received packet is dropped unread. See "Taking out what an operation
/// produced" in the module documentation.
pub const MAX_WAITING: usize = 256;

type Tag = [u8; 8];

/// A local handle for one pair, chosen by the caller. It is not derived
/// from any key and is never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u64);

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A write, a read or an erasure that the storage could not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageError;

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("storage failed")
    }
}

impl std::error::Error for StorageError {}

/// One pair as storage holds it.
pub struct StoredPair {
    /// The handle the pair was stored under.
    pub peer: PeerId,
    /// The bytes last given to [`Storage::store_pair`] for it. They hold
    /// the pair's secrets, and are erased when dropped.
    pub state: Zeroizing<Vec<u8>>,
    /// The entry last given to [`Storage::store_last_address`] for it, if
    /// there is one and it could be read. A copy that is lost or damaged is
    /// reported as `None`: it costs only the address.
    pub last_address: Option<Vec<u8>>,
}

/// Durable storage for an endpoint's pairs. The endpoint calls it at the
/// moments the specs require; the implementation supplies the platform's
/// part of spec 03, "Persistence and copies".
///
/// An implementation must be the only writer of what it stores, must never
/// hand back an earlier state than the last one stored, and must keep the
/// stored state out of backups and device transfers.
pub trait Storage {
    /// Every pair in storage, each with the state last stored for it. Called
    /// once, when the endpoint starts.
    fn load(&mut self) -> Result<Vec<StoredPair>, StorageError>;

    /// Replaces the stored state of `peer` with `state`, atomically: after
    /// a crash at any moment, storage holds either the state before this
    /// call or `state`, whole. Returns `Ok` only once `state` is durable.
    /// `state` holds the pair's secrets.
    fn store_pair(&mut self, peer: PeerId, state: &[u8]) -> Result<(), StorageError>;

    /// Stores the address that was most recently current for `peer`, as an
    /// address entry, or erases it when `entry` is `None` (spec 04, "What
    /// is persisted"). It is kept encrypted at rest and apart from the pair
    /// state, so that losing it or half writing it never harms the pair.
    fn store_last_address(&mut self, peer: PeerId, entry: Option<&[u8]>) -> Result<(), StorageError>;

    /// Erases everything stored for `peer`: the pair state and the last
    /// address.
    fn remove_pair(&mut self, peer: PeerId) -> Result<(), StorageError>;

    /// Spec 05: every held item storage holds, each under its number. Read
    /// when the endpoint starts, and again once an erasure has failed
    /// ([`Endpoint::held_store_failed`]). A storage that keeps none holds
    /// none.
    fn load_held(&mut self) -> Result<Vec<HeldRecord>, StorageError> {
        Ok(Vec::new())
    }

    /// Spec 05: stores held item `order` (`Some`), replacing what was stored
    /// under that number, or erases it (`None`). Called only while the
    /// endpoint persists held items ([`Services::persist_held`]), and for
    /// erasures at startup. The item must be kept encrypted at rest and
    /// apart from the pair states, so that a lost or half written item
    /// costs only that item. A storage that cannot keep items fails.
    fn store_held(&mut self, order: u64, item: Option<&[u8]>) -> Result<(), StorageError> {
        let _ = order;
        if item.is_none() { Ok(()) } else { Err(StorageError) }
    }
}

/// A held item as storage keeps it (spec 05): its number and its bytes,
/// erased when dropped.
pub type HeldRecord = (u64, Zeroizing<Vec<u8>>);

/// What an endpoint is configured with.
#[derive(Debug, Clone)]
pub struct Options {
    /// The time limits of the start gate, for pairs added from now on. A
    /// restored pair keeps the limits it was created with.
    pub handshake: Config,
    /// Whether the address that was most recently current is persisted for
    /// each pair. Spec 04 requires that an endpoint can run without it.
    pub persist_last_address: bool,
    /// What the endpoint's own system says about its networks.
    pub local: LocalNetwork,
    /// The bearers the endpoint can send on now. See
    /// [`Endpoint::set_bearers`].
    pub bearers: Bearers,
    /// Whether introduction entries, introductions in progress and final
    /// retries (spec 07) are persisted, inside the stored state of their
    /// pair. Spec 07 requires that an endpoint can run without it; then a
    /// restart ends every introduction at this endpoint.
    pub persist_introductions: bool,
    /// What this endpoint serves as a holder (spec 05): its local policy.
    /// Nothing, by default.
    pub services: Services,
}

/// The first byte of a stored pair state that carries spec 07's section
/// beside the pair's own bytes. A pair's own bytes start with its format
/// number, 1.
const WRAPPED_STATE: u8 = 0xa7;

/// `WRAPPED_STATE || u32(len(pair)) || pair || section || H(all before)`.
fn wrap_state(pair: &[u8], section: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(1 + 4 + pair.len() + section.len() + 32));
    out.push(WRAPPED_STATE);
    out.extend_from_slice(&(pair.len() as u32).to_be_bytes());
    out.extend_from_slice(pair);
    out.extend_from_slice(section);
    let checksum = kdf::hash(&out);
    out.extend_from_slice(&checksum);
    out
}

/// The pair's own bytes and spec 07's section, if the state carries one.
/// `None` if a wrapped state is not whole.
fn unwrap_state(bytes: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if bytes.first() != Some(&WRAPPED_STATE) {
        return Some((bytes, None));
    }
    let body_len = bytes.len().checked_sub(32)?;
    let (body, checksum) = bytes.split_at(body_len);
    if kdf::hash(body)[..] != *checksum {
        return None;
    }
    let len = u32::from_be_bytes(body.get(1..5)?.try_into().ok()?) as usize;
    let pair = body.get(5..5usize.checked_add(len)?)?;
    Some((pair, Some(&body[5 + len..])))
}

/// A packet to hand to a bearer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// The packet, 31 to 1200 bytes.
    pub packet: Vec<u8>,
    /// The address to send it to: a usable candidate of the pair it is for.
    pub to: Address,
    /// The pair the packet is for. A bearer has no use for it and must
    /// send nothing of it.
    pub peer: PeerId,
}

/// Something the application is told.
pub enum Event {
    /// Application data from a peer. Erased when dropped.
    Data {
        /// The peer that sent it.
        peer: PeerId,
        /// The data.
        data: Zeroizing<Vec<u8>>,
    },
    /// A validation attempt succeeded: `address` is now the current address
    /// of `peer`, where application data for it goes.
    Validated {
        /// The peer.
        peer: PeerId,
        /// Its current address.
        address: Address,
    },
    /// Storage failed for this pair, and the endpoint has stopped using it
    /// (spec 03, "Persistence and copies"). The remedy is to pair again.
    Stopped {
        /// The peer.
        peer: PeerId,
    },
}

/// Prints the kind and the length of application data, never the data.
impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Data { peer, data } => write!(f, "Data(peer {peer}, {} bytes)", data.len()),
            Event::Validated { peer, address } => write!(f, "Validated(peer {peer}, {address})"),
            Event::Stopped { peer } => write!(f, "Stopped(peer {peer})"),
        }
    }
}

/// What became of application data offered to [`Endpoint::send`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// A datagram carrying the data was made and is waiting in
    /// [`Endpoint::poll_transmit`]. Delivery is best effort.
    Sent,
    /// There is no current session, so a handshake was started instead
    /// (spec 02). **The data was not sent** and is not kept: offer it again.
    HandshakeStarted,
    /// There is no current session: a handshake was started (spec 02), and
    /// the data was also sealed as a sealed datagram and made, as spec 05
    /// requires of data offered with no current session ("Deposit"), for
    /// the destinations it has. It is waiting in [`Endpoint::poll_transmit`].
    SentAndHandshakeStarted,
    /// There is a current session and no current address, so a validation
    /// attempt was started toward the most recently heard candidate (spec
    /// 04, rule 3). **The data was not sent** and is not kept.
    ValidationStarted,
    /// Nothing was made and nothing was started.
    NotSent(NotSent),
}

/// Why offered data was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotSent {
    /// No pair has this handle.
    UnknownPeer,
    /// The pair was stopped after a storage failure.
    Stopped,
    /// The pair has no current address, and no handshake or validation
    /// attempt could be started now. Application data goes to the current
    /// address only; a datagram with no permitted destination is not made.
    NoAddress,
    /// The data does not fit in one datagram.
    TooLong,
    /// The sealed chain has no credit for application data (spec 03).
    NoCredit,
    /// The datagram could not be made for another reason.
    Failed,
}

/// Why a pair was not added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddError {
    /// A pair with this handle exists.
    Exists,
    /// The record is not a fresh one: it is confirmed, or its chain roots
    /// were already taken.
    Record,
    /// The new pair could not be stored, so it was not started.
    Storage,
}

impl fmt::Display for AddError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AddError::Exists => "a pair with this handle exists",
            AddError::Record => "the pair record is not a fresh one",
            AddError::Storage => "the pair could not be stored",
        })
    }
}

impl std::error::Error for AddError {}

/// Which handshake message is being sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Message {
    /// Message 1: to the current address, or with none to every candidate.
    One,
    /// Message 2: only to the address its message 1 opened from, or with
    /// none, through the holder that message 1 arrived through (spec 05).
    Two(Route),
}

/// Where a message 2 goes: decided by the first copy of its message 1 to
/// open (spec 05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Address(Address),
    Holder(PeerId),
}

impl Event {
    /// The pair the event is about.
    fn peer(&self) -> PeerId {
        match self {
            Event::Data { peer, .. } | Event::Validated { peer, .. } | Event::Stopped { peer } => *peer,
        }
    }
}

/// The retransmission of the one handshake message a pair has outstanding.
/// The bytes are the pair's; this is only when they go out.
///
/// The message is sent in rounds, one schedule for the whole message: the
/// first round when it is sealed, at `R0`; the second at least 1 second
/// later; and each later round at least twice the whole time since `R0`
/// after the one before (`R1 = R0 + 1 s`, then `R0 + 3 s`, `R0 + 9 s`,
/// `R0 + 27 s`, ... when each round is on time). In each round the message
/// goes to every address it is meant for that the limit allows at that
/// moment; an address the limit forbids in a round is passed over in that
/// round, not held. So any two sends to one address are a whole number of
/// rounds apart: at least 1 second, and each wait at least twice the one
/// before (spec 04, "Retransmission"), however addresses come and go, and
/// nothing about any address needs to be remembered. An address the
/// message becomes meant for between rounds has its first send at the
/// next round.
struct Resend {
    message: Message,
    size: usize,
    flight_size: usize,
    /// The timer reading of the first round.
    first: Duration,
    /// When the next round is due; `None` if that time is past what a
    /// `Duration` can hold, so that there is no next round.
    next: Option<Duration>,
    /// Every place the message was sent, in a round or outside one (spec
    /// 05: the address a Meet names, a relay holder gained): the time of
    /// its last send there and the wait it keeps before the next (spec 04's
    /// waits, per place).
    places: Vec<Place>,
    /// The address the latest accepted Meet that reached its step 5 named
    /// (spec 05): later rounds send message 1 there too, while it is the
    /// rendezvous candidate, whether or not the send at the Meet went.
    named: Option<Address>,
    /// A message 1 of an initiation a due Register started (spec 05, "on a
    /// direct path"): never forwarded to a relay holder.
    direct_only: bool,
}

/// One place a handshake message was sent: see [`Resend::places`].
#[derive(Clone, Copy)]
struct Place {
    dest: Dest,
    last: Duration,
    wait: Duration,
}

impl Resend {
    fn new(message: Message, size: usize, count: usize, now: Duration) -> Self {
        Self {
            message,
            size,
            flight_size: size.saturating_mul(count.max(1)),
            first: now,
            next: Some(now),
            places: Vec::new(),
            named: None,
            direct_only: false,
        }
    }

    /// After a round run at the actual reading `now`: when the next one is
    /// due.
    fn after_round(&mut self, now: Duration) {
        let since_first = now.saturating_sub(self.first);
        self.next = since_first.checked_mul(2).and_then(|wait| now.checked_add(wait.max(FIRST_RESEND_WAIT)));
    }

    /// Whether the message may go to `dest` at `now`: never sent there, or
    /// its wait there has passed.
    fn due(&self, dest: Dest, now: Duration) -> bool {
        self.places.iter().find(|p| p.dest == dest).is_none_or(|p| p.last.checked_add(p.wait).is_some_and(|at| now >= at))
    }

    /// The message was sent to `dest` at `now` (in a round, or outside
    /// one): the next wait there is twice the one just kept, at least 1
    /// second.
    fn sent_to(&mut self, dest: Dest, now: Duration) {
        match self.places.iter_mut().find(|p| p.dest == dest) {
            Some(place) => {
                place.wait = now.saturating_sub(place.last).saturating_mul(2).max(FIRST_RESEND_WAIT);
                place.last = now;
            }
            None => self.places.push(Place { dest, last: now, wait: FIRST_RESEND_WAIT }),
        }
    }
}

struct PairEntry {
    pair: Pair,
    addresses: AddressState,
    /// The tags registered in the table for this pair.
    tags: HashSet<Tag>,
    /// The value of [`Pair::tag_changes`] when `tags` was registered.
    tag_changes: Option<[u64; 7]>,
    resend: Option<Resend>,
    /// The local address the system last reported for this pair's packets.
    local: Option<Address>,
    stopped: bool,
    /// Spec 07: the entry for an introduction offered on this pair.
    intro: Option<Entry>,
    /// Spec 07 v2: in-memory fragment reassembler for an incoming 2-fragment
    /// `OfferSecond` before the entry is created.
    intro_offer_reasm: intro::Reassembler,
    /// Spec 07: the final retries of introductions completed toward this
    /// pair, as the introducer.
    retries: Vec<FinalRetry>,
    /// Spec 07 state of this pair changed and is not yet stored.
    intro_dirty: bool,
    /// The reading at which this pair's state was last written.
    written: Duration,
    /// The current session last seen, so that a kept packet's wait returns
    /// to 1 second when a new one becomes current.
    session_seen: Option<u64>,
    /// Spec 07 notices about a change of this pair's state that is not yet
    /// stored. They are given to the application once a write of the pair
    /// succeeds, and dropped if the pair is stopped.
    held_notices: Vec<Notice>,
    /// Spec 05 state of this peer, as a pair and as a holder.
    rv: PeerRv,
    /// Active surgical direct knock session (memory only).
    knock: Option<KnockSession>,
    /// Last timer reading when a packet was transmitted directly to the
    /// current address (for opt-in NAT keepalive).
    last_direct_tx: Option<Duration>,
}

/// One endpoint. See the module documentation.
pub struct Endpoint<S: Storage> {
    storage: S,
    options: Options,
    pairs: BTreeMap<PeerId, PairEntry>,
    /// Spec 03, "Tag table": from wire tag to the pairs that accept it.
    table: HashMap<Tag, Vec<PeerId>>,
    transmits: VecDeque<Transmit>,
    events: VecDeque<Event>,
    /// Running without persisted last addresses: the handles under which
    /// storage may still hold one, because erasing it at the start failed.
    /// See [`Endpoint::unerased_last_addresses`].
    unerased: Vec<PeerId>,
    /// Spec 07: the introductions in progress at this endpoint as the
    /// introducer.
    introductions: Vec<Introduction>,
    /// Spec 07: notices for the application.
    notices: VecDeque<Notice>,
    /// The next entry handle to give out.
    next_handle: u64,
    /// The handles of the entries restored at the start of this run. None
    /// of them is given to a new entry in this run, even once its entry is
    /// gone.
    restored_handles: Vec<EntryHandle>,
    /// The latest timer reading given.
    clock: Duration,
    /// Spec 05, as a holder: the registrations of its peers.
    registry: rv::Registry,
    /// Spec 05, as a holder: the held datagrams.
    held: rv::Held,
    /// Spec 05: the inner packets of Delivers that opened in this
    /// operation, with the peer that sent each, to be received once the
    /// outer packet has been processed.
    inner: Vec<(Vec<u8>, PeerId)>,
    /// When the time held of persisted items was last written.
    held_written: Duration,
    /// Spec 05, as a holder: what storage holds of held items is not known
    /// in this run (reading them at the start failed, or an erasure
    /// failed). See [`Endpoint::held_store_failed`].
    held_fault: bool,
    /// Surgical serverless direct knocking and NAT keepalive policy.
    knock_policy: KnockPolicy,
    /// Spec 05, as a holder: the limit on what is relayed (default: none).
    relay_limit: rv::RelayLimit,
    /// What was relayed in the current windows of that limit.
    relay_usage: rv::RelayUsage,
    /// What this endpoint has done as a holder since it started.
    counters: rv::ServiceCounters,
    /// Whether incoming legacy v1 introductions are accepted (default `false`
    /// for strict anti-downgrade).
    allow_legacy_v1_introductions: bool,
    #[cfg(any(test, feature = "test-vectors"))]
    stats: TableStats,
    #[cfg(any(test, feature = "test-vectors"))]
    next_keys: VecDeque<[u8; 32]>,
    #[cfg(any(test, feature = "test-vectors"))]
    next_kem_seeds: VecDeque<[u8; crate::pairing::MLKEM_SEED_LEN]>,
    #[cfg(any(test, feature = "test-vectors"))]
    next_reveals: VecDeque<[u8; intro::REVEAL_LEN]>,
    #[cfg(any(test, feature = "test-vectors"))]
    next_encaps_m: VecDeque<[u8; crate::pairing::MLKEM_SS_LEN]>,
    #[cfg(any(test, feature = "test-vectors"))]
    next_ids: VecDeque<intro::Id>,
}

/// Counts of the work received packets have cost, for tests.
#[cfg(any(test, feature = "test-vectors"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TableStats {
    /// Lookups in the tag table: one for each packet of a legal size.
    pub lookups: u64,
    /// Times a packet was offered to a pair. A pair searches its own
    /// entries and may run an AEAD operation only when offered a packet.
    pub offers: u64,
    /// AEAD attempts made by the receive states the pairs hold now.
    pub aead_attempts: u64,
}

impl<S: Storage> Endpoint<S> {
    /// Starts an endpoint from what `storage` holds. `now` is the reading
    /// of the caller's timer.
    ///
    /// Every stored pair is restored once, from the state last stored. A
    /// pair whose stored state is not a complete state is refused: it is
    /// not started, and its handle is in the list returned beside the
    /// endpoint. Its stored bytes are left as they are; the remedy is to
    /// remove the pair and pair again.
    ///
    /// After a restart no pair has a session, a current address or a
    /// validation attempt. Each pair's candidates are its persisted last
    /// address, if the endpoint persists one, and the usable entries of the
    /// peer's hints. Debts are tested at once, as spec 03 requires after a
    /// restart, so packets may be waiting in [`Self::poll_transmit`].
    pub fn start(storage: S, options: Options, now: Duration) -> Result<(Self, Vec<PeerId>), StorageError> {
        let mut first_handle = [0u8; 8];
        // A random start, so that a handle of an earlier run is met again
        // only by chance. Without a random generator it starts at 1.
        let next_handle = match getrandom::getrandom(&mut first_handle) {
            Ok(()) => u64::from_be_bytes(first_handle),
            Err(_) => 1,
        };
        let mut endpoint = Self {
            storage,
            options,
            pairs: BTreeMap::new(),
            table: HashMap::new(),
            transmits: VecDeque::new(),
            events: VecDeque::new(),
            unerased: Vec::new(),
            introductions: Vec::new(),
            notices: VecDeque::new(),
            next_handle,
            restored_handles: Vec::new(),
            clock: now,
            registry: rv::Registry::default(),
            held: rv::Held::default(),
            inner: Vec::new(),
            held_written: now,
            held_fault: false,
            knock_policy: KnockPolicy::disabled(),
            relay_limit: rv::RelayLimit::default(),
            relay_usage: rv::RelayUsage::default(),
            counters: rv::ServiceCounters::default(),
            allow_legacy_v1_introductions: false,
            #[cfg(any(test, feature = "test-vectors"))]
            stats: TableStats::default(),
            #[cfg(any(test, feature = "test-vectors"))]
            next_keys: VecDeque::new(),
            #[cfg(any(test, feature = "test-vectors"))]
            next_kem_seeds: VecDeque::new(),
            #[cfg(any(test, feature = "test-vectors"))]
            next_reveals: VecDeque::new(),
            #[cfg(any(test, feature = "test-vectors"))]
            next_encaps_m: VecDeque::new(),
            #[cfg(any(test, feature = "test-vectors"))]
            next_ids: VecDeque::new(),
        };
        let mut refused = Vec::new();
        let mut stored_introductions: Vec<Introduction> = Vec::new();
        for stored in endpoint.storage.load()? {
            let peer = stored.peer;
            // Running without it: storage holds none, readable or not, for
            // a pair that starts and for one that is refused alike. An
            // erasure that fails costs the pair nothing; the handle is
            // remembered, so that no new pair is stored under it while the
            // address may still be there.
            if !endpoint.options.persist_last_address && endpoint.storage.store_last_address(peer, None).is_err() {
                endpoint.unerased.push(peer);
            }
            let Some((pair_bytes, section_bytes)) = unwrap_state(&stored.state) else {
                refused.push(peer);
                continue;
            };
            let Some(pair) = Pair::from_bytes(pair_bytes, now) else {
                refused.push(peer);
                continue;
            };
            let section = match section_bytes {
                None => None,
                Some(bytes) => match intro::decode(bytes, now) {
                    Some(section) => Some(section),
                    None => {
                        refused.push(peer);
                        continue;
                    }
                },
            };
            let last = if endpoint.options.persist_last_address {
                stored.last_address.as_deref().and_then(Address::from_entry)
            } else {
                None
            };
            let addresses =
                AddressState::load_for_version(pair.record().version(), last, pair.record().peer_hints(), &endpoint.options.local);
            endpoint.insert(peer, pair, addresses);
            if let Some(section) = section {
                endpoint.restore_section(peer, section, &mut stored_introductions);
            }
        }
        let repairs = endpoint.reconcile_introductions(stored_introductions, now);
        // Spec 05: held items, if they are persisted; erased if not.
        endpoint.start_held(now);
        // The startup repairs of spec 07 state must be stored before the
        // endpoint runs, whether or not that state is persisted: the
        // removal of a match's remnant (were the installed pair used and
        // later deleted while the remnant stayed stored, a restart would
        // offer its candidate again) and the erasure of a copy of an
        // introduction that is not kept. If one cannot be, the endpoint
        // does not start.
        for peer in repairs {
            if !endpoint.persist(peer) {
                return Err(StorageError);
            }
        }
        // Every startup change is stored (the restart's hour, what is not
        // persisted, an expiry, a handle told apart) before the
        // application is told what is held, and that before any packet is
        // released.
        let peers: Vec<PeerId> = endpoint.pairs.keys().copied().collect();
        for peer in &peers {
            endpoint.persist(*peer);
        }
        endpoint.report_held();
        for peer in peers {
            endpoint.after(peer, now);
        }
        Ok((endpoint, refused))
    }

    fn insert(&mut self, peer: PeerId, pair: Pair, addresses: AddressState) {
        let tag = rv::derive_tag_for_version(pair.record().version(), pair.record().pair_secret());
        let entry = PairEntry {
            pair,
            addresses,
            tags: HashSet::new(),
            tag_changes: None,
            resend: None,
            local: None,
            stopped: false,
            intro: None,
            intro_offer_reasm: intro::Reassembler::default(),
            retries: Vec::new(),
            intro_dirty: false,
            written: self.clock,
            session_seen: None,
            held_notices: Vec::new(),
            rv: PeerRv::new(tag),
            knock: None,
            last_direct_tx: None,
        };
        self.pairs.insert(peer, entry);
        self.resync(peer);
    }

    /// Adds a freshly paired record under the handle `peer`. The new pair
    /// is stored before it is used. Its candidates are the usable entries
    /// of the peer's hints.
    ///
    /// A last address that storage still holds under this handle belongs
    /// to an earlier pair. It is erased first, whether or not the endpoint
    /// persists last addresses, so that a later start that does persist
    /// them cannot load it for the new pair; if the erasure fails the pair
    /// is not added. Erasing writes no address.
    ///
    /// Nor is it added while storage may hold a deposit made under this
    /// handle ([`Self::held_store_failed`]): the pair would inherit it.
    pub fn add_pair(&mut self, peer: PeerId, record: PairRecord, now: Duration) -> Result<(), AddError> {
        if self.pairs.contains_key(&peer) {
            return Err(AddError::Exists);
        }
        let mut pair = Pair::new(record, self.options.handshake).ok_or(AddError::Record)?;
        pair.tick(now);
        if self.held_fault && !self.erase_deposits(peer) {
            return Err(AddError::Storage);
        }
        self.storage.store_last_address(peer, None).map_err(|_| AddError::Storage)?;
        self.unerased.retain(|p| *p != peer);
        let snapshot = pair.to_bytes();
        self.storage.store_pair(peer, &snapshot).map_err(|_| AddError::Storage)?;
        // A fresh snapshot always matches; if it did not, the pair would
        // not be covered by what was stored, and is not started.
        if !pair.stored(&snapshot) {
            let _ = self.storage.remove_pair(peer);
            return Err(AddError::Storage);
        }
        drop(snapshot);
        let addresses = AddressState::load_for_version(pair.record().version(), None, pair.record().peer_hints(), &self.options.local);
        self.insert(peer, pair, addresses);
        Ok(())
    }

    /// Drops a pairing: erases the pair from memory, its tags from the
    /// table, every event and packet still waiting for it, and its record
    /// and last address from storage. Returns whether there was such a
    /// pair and storage erased it. If storage could not, the pair is gone
    /// from memory all the same, and what storage still holds of it is
    /// loaded again at the next start. What was already taken out is not
    /// taken back.
    ///
    /// Spec 05: what the peer deposited here as with a holder goes first. If
    /// storage may still hold some of it, the record stays too and this
    /// returns `false`: under a handle whose record is gone, a later pair
    /// would inherit it. Do not add a pair under this handle then.
    ///
    /// Spec 07: the pair's introduction entry and final retries go with it,
    /// and every introduction in progress with this peer as either leg ends
    /// and is erased.
    pub fn remove_pair(&mut self, peer: PeerId) -> bool {
        let Some(entry) = self.pairs.remove(&peer) else { return false };
        for tag in &entry.tags {
            Self::unregister(&mut self.table, tag, peer);
        }
        let holders = entry.rv.holders.clone();
        drop(entry);
        let deposits_gone = self.forget_peer(peer);
        self.events.retain(|event| event.peer() != peer);
        self.notices.retain(|notice| notice.peer() != peer);
        self.transmits.retain(|transmit| transmit.peer != peer);
        // Spec 05: the set of tags for each holder the pair chose has
        // changed, and a Register is due to it at once.
        let now = self.clock;
        for holder in holders {
            self.send_register_if_due(holder, now);
        }
        let removed = deposits_gone && self.storage.remove_pair(peer).is_ok();
        // Introductions with this peer end; a copy stored with the other
        // pair is erased from its state.
        let mut homes = Vec::new();
        self.introductions.retain(|i| {
            if i.involves(peer) {
                homes.extend(i.home);
                false
            } else {
                true
            }
        });
        for home in homes {
            self.mark(home);
        }
        self.persist_dirty();
        removed
    }

    /// Running without persisted last addresses: the handles under which
    /// storage may still hold a last address, because erasing it when the
    /// endpoint started failed. None of them is loaded; each is erased
    /// again before a new pair is added under its handle.
    pub fn unerased_last_addresses(&self) -> &[PeerId] {
        &self.unerased
    }

    // ----- what the endpoint holds

    /// The handles of the pairs the endpoint holds, stopped ones included.
    pub fn peers(&self) -> Vec<PeerId> {
        self.pairs.keys().copied().collect()
    }

    /// The pair state of `peer`, to read.
    pub fn pair(&self, peer: PeerId) -> Option<&Pair> {
        self.pairs.get(&peer).map(|e| &e.pair)
    }

    /// The address state of `peer`, to read.
    pub fn addresses(&self, peer: PeerId) -> Option<&AddressState> {
        self.pairs.get(&peer).map(|e| &e.addresses)
    }

    /// Whether the pair was stopped after a storage failure.
    pub fn is_stopped(&self, peer: PeerId) -> bool {
        self.pairs.get(&peer).is_some_and(|e| e.stopped)
    }

    /// The storage, to read.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Ends the endpoint and gives the storage back. Sessions, current
    /// addresses and validation attempts end with it, as at any restart.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Says which bearers the endpoint can send on now. An address on a
    /// bearer that cannot send is not a place to send anything, a message 1
    /// included, and does not make its peer reachable (spec 04, "Believing
    /// a peer is reachable").
    ///
    /// The change applies from now on. A caller first calls [`Self::tick`]
    /// at the current reading, so that whatever fell due before the change
    /// (a resend round, a challenge time) is decided under the bearers that
    /// were up then: a send that was forbidden when it fell due is passed
    /// over, not sent because a bearer came up afterwards.
    pub fn set_bearers(&mut self, bearers: Bearers) {
        self.options.bearers = bearers;
    }

    /// Replaces what the endpoint's own system says about its networks,
    /// after a change of network: the broadcast addresses it identifies
    /// now. Spec 04 ("Address"): an endpoint never keeps an unusable
    /// address as a candidate and never sends to one. Every address the new
    /// set makes unusable leaves every pair's candidates and recency order;
    /// if it was a pair's current address that pair has none now, and if
    /// it was the target of a validation attempt the attempt ends. Packets
    /// waiting for such an address are dropped.
    pub fn set_local_network(&mut self, local: LocalNetwork) {
        for entry in self.pairs.values_mut() {
            entry.addresses.forget_unusable(&local);
        }
        self.transmits.retain(|transmit| transmit.to.is_usable(&local));
        self.options.local = local;
    }

    /// Whether the endpoint believes `peer` is reachable (spec 04): it has
    /// an address to which it would send a handshake message 1 now.
    pub fn believes_reachable(&self, peer: PeerId) -> bool {
        self.reachable(peer)
    }

    /// The next packet to hand to a bearer, if any.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front()
    }

    /// The next thing to tell the application, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The earliest timer reading at which [`Self::tick`] has something to
    /// do, if anything is waiting on time. It may be in the past.
    pub fn next_timer(&self) -> Option<Duration> {
        let pairs = self
            .pairs
            .values()
            .filter(|e| !e.stopped)
            .flat_map(|e| [e.pair.next_timer(), e.addresses.next_timer(), e.resend.as_ref().and_then(|r| r.next)])
            .flatten();
        pairs
            .chain(self.introduction_timers())
            .chain(self.rendezvous_timers())
            .chain(self.knock_timers())
            .min()
    }

    // ----- storage and the tag table

    /// Writes the pair's state if it has a change no write contains.
    /// Returns whether the pair's state is stored now. On a failed write
    /// the pair is stopped.
    fn persist(&mut self, peer: PeerId) -> bool {
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        if entry.stopped {
            return false;
        }
        if !entry.pair.needs_store() && !entry.intro_dirty {
            self.notices.extend(entry.held_notices.drain(..));
            return true;
        }
        let now = self.clock;
        let snapshot = entry.pair.to_bytes();
        // Spec 07's state of the pair goes in the same write as the pair's
        // own, so a step that seals is in the write that advances the chain.
        let homed: Vec<&Introduction> = self.introductions.iter().filter(|i| i.home == Some(peer)).collect();
        let carries = entry.intro.is_some() || !entry.retries.is_empty() || !homed.is_empty();
        let stored = if self.options.persist_introductions && carries {
            let retries: Vec<&FinalRetry> = entry.retries.iter().collect();
            let section = intro::encode(entry.intro.as_ref(), &homed, &retries, now);
            let bytes = wrap_state(&snapshot, &section);
            self.storage.store_pair(peer, &bytes).is_ok()
        } else {
            self.storage.store_pair(peer, &snapshot).is_ok()
        };
        if stored && entry.pair.stored(&snapshot) {
            entry.intro_dirty = false;
            entry.written = now;
            self.notices.extend(entry.held_notices.drain(..));
            return true;
        }
        drop(snapshot);
        self.stop(peer);
        false
    }

    /// Stops using a pair whose state could not be stored. Packets still
    /// waiting for it are dropped: nothing more is sent for it.
    fn stop(&mut self, peer: PeerId) {
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        if !entry.stopped {
            entry.stopped = true;
            entry.resend = None;
            entry.knock = None;
            entry.addresses.cancel_attempt();
            self.events.push_back(Event::Stopped { peer });
        }
        // Spec 07: what they describe was not stored.
        entry.held_notices.clear();
        self.transmits.retain(|transmit| transmit.peer != peer);
        self.resync(peer);
    }

    fn unregister(table: &mut HashMap<Tag, Vec<PeerId>>, tag: &Tag, peer: PeerId) {
        if let Some(owners) = table.get_mut(tag) {
            if let Some(position) = owners.iter().position(|p| *p == peer) {
                owners.remove(position);
            }
            if owners.is_empty() {
                table.remove(tag);
            }
        }
    }

    /// Makes the table hold exactly the tags `peer`'s pair accepts now. A
    /// stopped pair accepts none.
    fn resync(&mut self, peer: PeerId) {
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        let changes = (!entry.stopped).then(|| entry.pair.tag_changes());
        // Up to date, unless the pair was stopped with tags still listed.
        let stale = entry.stopped && !entry.tags.is_empty();
        if entry.tag_changes == changes && !stale {
            return;
        }
        let accepted: HashSet<Tag> =
            if entry.stopped { HashSet::new() } else { entry.pair.accepted_tags().copied().collect() };
        for tag in entry.tags.difference(&accepted) {
            Self::unregister(&mut self.table, tag, peer);
        }
        for tag in accepted.difference(&entry.tags) {
            self.table.entry(*tag).or_default().push(peer);
        }
        entry.tags = accepted;
        entry.tag_changes = changes;
    }

    /// What follows from the pair's own bookkeeping, checked after every
    /// call into it: the current address is given up when spec 02's run
    /// rule has discarded the current session, and when an initiation
    /// started with no current session has ended by its timeout (spec 04,
    /// "What current means").
    fn lapse(entry: &mut PairEntry) {
        let run = entry.pair.take_run_discard();
        let timeout = entry.pair.take_initiation_lapse();
        if run || timeout {
            entry.addresses.lapse_current();
            // Spec 05: the relay holder is forgotten too.
            entry.rv.relay = None;
        }
    }

    // ----- sending

    /// Queues a packet for `to` and counts it against the allowance it is
    /// sent under.
    fn transmit(&mut self, peer: PeerId, packet: Vec<u8>, to: Address, allowance: Allowance) {
        if let Some(entry) = self.pairs.get_mut(&peer) {
            entry.addresses.sent(&to, packet.len(), allowance);
            if allowance == Allowance::Current {
                entry.last_direct_tx = Some(self.clock);
            }
            Self::lapse(entry);
        }
        self.transmits.push_back(Transmit { packet, to, peer });
    }

    /// Stores the pair, then encrypts a sealed packet. `None` if the write
    /// failed, in which case the pair is stopped and the packet is erased.
    fn release(&mut self, peer: PeerId, pending: PendingPacket) -> Option<Vec<u8>> {
        self.release_all(peer, pending).and_then(|mut v| v.drain(..1).next())
    }

    /// Stores the pair, then encrypts a sealed packet or both fragments of a
    /// v2 handshake message. `None` if the write failed.
    pub(super) fn release_all(&mut self, peer: PeerId, pending: PendingPacket) -> Option<Vec<Vec<u8>>> {
        if !self.persist(peer) {
            return None;
        }
        self.pairs.get_mut(&peer)?.pair.release_all(pending).ok()
    }

    /// Offers application data for `peer` (spec 02, "When a session ends";
    /// spec 04, "Where each packet goes" and rule 3).
    ///
    /// - With a current session and a current address, the data is sent in
    ///   the session to that address.
    /// - With a current session and no current address, nothing is made
    ///   for the data. If no validation attempt is in progress and a
    ///   challenge fits the allowance of the most recently heard candidate,
    ///   an attempt starts toward it.
    /// - With no current session, a handshake is started if the peer is
    ///   believed reachable and the start gate allows it; the data is not
    ///   sent. Otherwise the data is sealed and sent to the current
    ///   address, if there is one.
    ///
    /// The endpoint queues nothing: data that was not sent is gone.
    pub fn send(&mut self, peer: PeerId, data: &[u8], now: Duration) -> Offer {
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get_mut(&peer) else { return Offer::NotSent(NotSent::UnknownPeer) };
        if entry.stopped {
            return Offer::NotSent(NotSent::Stopped);
        }
        if data.len() > MAX_CONTENT {
            return Offer::NotSent(NotSent::TooLong);
        }
        self.at(now);
        self.timers(peer, now);
        // Spec 05: something to send to the pair's peer, for its Seeks,
        // which go after the data (in `after`).
        self.want(peer, now);
        let offer = self.offer(peer, data, now, up);
        self.maybe_auto_knock(peer, now);
        self.after(peer, now);
        offer
    }

    /// Says that the application has something to send to `peer` that it
    /// does not offer now (spec 02, "When a session ends"; spec 08, "With no
    /// current session", rule 4). With no current session a handshake starts
    /// if the peer is believed reachable and the start gate allows, and the
    /// endpoint seeks the peer (spec 05), as [`Self::send`] would have it. No
    /// application data is sealed. Returns whether a handshake was started.
    pub fn want_session(&mut self, peer: PeerId, now: Duration) -> bool {
        if self.pairs.get(&peer).is_none_or(|e| e.stopped) {
            return false;
        }
        self.at(now);
        self.timers(peer, now);
        self.want(peer, now);
        let started = self.start_handshake(peer, now);
        self.maybe_auto_knock(peer, now);
        self.after(peer, now);
        started
    }

    /// Says that the application waits for an answer to data it sent to
    /// `peer` in the current session at `since`. If that was
    /// [`UNANSWERED`](crate::rendezvous::UNANSWERED) ago or earlier, and so
    /// was the first datagram sent after the last that opened, what goes to
    /// the current address is going unanswered, and the endpoint seeks the
    /// peer (spec 05, "Seek"), until a datagram of the session opens.
    /// Otherwise nothing happens. The endpoint cannot tell this by itself: a
    /// peer that has nothing to say acknowledges only every eighth datagram.
    /// Call it again while the answer stays away. Sends no application data.
    pub fn expects_answer(&mut self, peer: PeerId, since: Duration, now: Duration) {
        if self.pairs.get(&peer).is_none_or(|e| e.stopped) {
            return;
        }
        self.at(now);
        self.timers(peer, now);
        if self.pairs.get_mut(&peer).is_some_and(|e| e.pair.expects_answer(since, now)) {
            self.want(peer, now);
        }
        self.after(peer, now);
    }

    fn offer(&mut self, peer: PeerId, data: &[u8], now: Duration, up: Bearers) -> Offer {
        let Some(entry) = self.pairs.get_mut(&peer) else { return Offer::NotSent(NotSent::UnknownPeer) };
        if entry.stopped {
            return Offer::NotSent(NotSent::Stopped);
        }
        let size = sealed_size(TYPE_DATA, data.len());
        let current = entry
            .addresses
            .current()
            .and_then(|to| entry.addresses.allowance(&to, size, Packet::Data, up).map(|allowance| (to, allowance)));
        if entry.pair.has_session() {
            let Some((to, allowance)) = current else {
                // A current address that the limit or the bearers refuse
                // now: nothing goes elsewhere, since a pair with a current
                // address sends no Forward but message 2 (spec 05).
                if entry.addresses.current().is_some() {
                    return Offer::NotSent(NotSent::NoAddress);
                }
                // Rule 3: data is waiting. The offered datagram is not sent
                // on an addressed bearer; spec 05 forwards it through the
                // relay holder, if there is one usable now.
                let target = entry.addresses.acknowledgement_destination();
                let idle = entry.addresses.attempt_target().is_none();
                let started = matches!(target, Some(target) if idle && self.start_attempt(peer, target, now));
                if let Some(relay) = self.relay_route(peer).filter(|_| size <= rv::INNER_MAX)
                    && let Some(entry) = self.pairs.get_mut(&peer)
                    && let Ok(Sent::Session(packet)) = entry.pair.send(data, 0, now, false)
                {
                    self.hand_to_holder(relay, datagram::TYPE_FORWARD, peer, &packet, now);
                    return Offer::Sent;
                }
                return if started { Offer::ValidationStarted } else { Offer::NotSent(NotSent::NoAddress) };
            };
            return match entry.pair.send(data, 0, now, false) {
                Ok(Sent::Session(packet)) => {
                    self.transmit(peer, packet, to, allowance);
                    Offer::Sent
                }
                // Cannot happen: there is a session, and `send` was told
                // the peer is not reachable. A sealed packet is erased
                // unsent rather than sent where no rule was tested for it.
                Ok(Sent::Sealed(_)) | Ok(Sent::Initiation(_)) => Offer::NotSent(NotSent::Failed),
                Err(_) => Offer::NotSent(NotSent::Failed),
            };
        }
        // No current session: the data is sealed whether or not an
        // initiation is pending or is started by this offer, within its
        // credit, and made if it has a destination (spec 05, "Deposit";
        // spec 04, "A packet that cannot be sent"). Then a handshake if the
        // peer is believed reachable and the gate allows (spec 02): its
        // message 1 uses a counter of its own, after the data's.
        let made = self.seal_offered(peer, data, size, now);
        let started = self.start_handshake(peer, now);
        if self.pairs.get(&peer).is_some_and(|e| e.stopped) {
            // A write after the data's failed (message 1's): what was
            // queued for the pair is dropped, but a copy handed to a holder
            // is on its way, and the data was sent. `Event::Stopped` tells
            // of the failure.
            return match made {
                Ok(true) => Offer::Sent,
                _ => Offer::NotSent(NotSent::Stopped),
            };
        }
        match made {
            Ok(_) if started => Offer::SentAndHandshakeStarted,
            Ok(_) => Offer::Sent,
            Err(reason @ (NotSent::Stopped | NotSent::UnknownPeer)) => Offer::NotSent(reason),
            Err(_) if started => Offer::HandshakeStarted,
            Err(reason) => Offer::NotSent(reason),
        }
    }

    /// Seals data offered with no current session and sends it everywhere
    /// the sealed datagram may go: the current address, holders that hold,
    /// the relay holder (spec 05). The routes are tested before it is made.
    /// `Ok(true)` if a copy was handed to a holder.
    fn seal_offered(&mut self, peer: PeerId, data: &[u8], size: usize, now: Duration) -> Result<bool, NotSent> {
        let Some(entry) = self.pairs.get(&peer) else { return Err(NotSent::UnknownPeer) };
        if entry.stopped {
            return Err(NotSent::Stopped);
        }
        if entry.pair.has_session() {
            return Err(NotSent::Failed);
        }
        let routes = self.sealed_routes(peer, size);
        if !routes.any() {
            return Err(NotSent::NoAddress);
        }
        let Some(entry) = self.pairs.get_mut(&peer) else { return Err(NotSent::UnknownPeer) };
        if !entry.pair.can_seal_data() {
            return Err(NotSent::NoCredit);
        }
        match entry.pair.send(data, 0, now, false) {
            Ok(Sent::Sealed(pending)) => match self.release(peer, pending) {
                Some(packet) => Ok(self.send_routes(peer, &packet, routes, now)),
                None => Err(NotSent::Stopped),
            },
            _ => Err(NotSent::Failed),
        }
    }

    /// Sends one sealed packet of the pair everywhere `routes` names: the
    /// same bytes to the address, in a Deposit to each holder, in a Forward
    /// to the relay holder. Returns whether a holder was handed it.
    fn send_routes(&mut self, peer: PeerId, packet: &[u8], routes: Routes, now: Duration) -> bool {
        if let Some((to, allowance)) = routes.direct {
            self.transmit(peer, packet.to_vec(), to, allowance);
        }
        let mut handed = false;
        for holder in routes.deposit {
            handed |= self.hand_to_holder(holder, datagram::TYPE_DEPOSIT, peer, packet, now);
        }
        if let Some(relay) = routes.forward {
            handed |= self.hand_to_holder(relay, datagram::TYPE_FORWARD, peer, packet, now);
        }
        handed
    }

    /// Starts an initiation if spec 02 and spec 04 allow one now: no
    /// current session, the peer believed reachable, no unfinished
    /// handshake and an open start gate. Message 1 goes out at once to
    /// every address "Where each packet goes" names and the limit allows.
    /// Returns whether an initiation was started.
    fn start_handshake(&mut self, peer: PeerId, now: Duration) -> bool {
        self.start_initiation(peer, now, None, false)
    }

    /// [`Self::start_handshake`], with two cases of spec 05. `named` is the
    /// address an accepted Meet named: message 1 goes there too (step 5),
    /// so it is a destination in the test of whether one may be made.
    /// `direct_only` is for an initiation a due Register starts ("on a
    /// direct path"): it starts only if an address may be sent message 1,
    /// and its message 1 is never forwarded to a relay holder.
    pub(super) fn start_initiation(&mut self, peer: PeerId, now: Duration, named: Option<Address>, direct_only: bool) -> bool {
        if self.pairs.get(&peer).is_none_or(|e| e.stopped || e.pair.has_session()) {
            return false;
        }
        // Spec 05: the holders' own time first, whatever operation this
        // is part of, so that one whose session has ended is no route.
        self.holders_at(peer, now);
        if !self.may_initiate(peer, named, direct_only) {
            return false;
        }
        // Spec 05: an owed sealed acknowledgement is deposited before any
        // message 1. It can take the last room in the run toward the relay
        // holder, or stop the pair (its write failed): message 1's
        // destination is settled again, by the same test, before it is made.
        self.deposit_owed_acknowledgement(peer, now);
        if !self.may_initiate(peer, named, direct_only) {
            return false;
        }
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        // An initiation a Register started, pending, is now wanted for more
        // than the Register: its message 1 goes the ordinary ways from now.
        if !direct_only && let Some(resend) = entry.resend.as_mut().filter(|r| r.message == Message::One) {
            resend.direct_only = false;
        }
        // When it is false no message 1 is sealed. A refusal here (an
        // unfinished handshake, a closed gate, no credit) seals nothing.
        let Ok(pending) = entry.pair.initiate(now) else { return false };
        let Some(packets) = self.release_all(peer, pending) else { return false };
        if let Some(entry) = self.pairs.get_mut(&peer) {
            let pkt_size = packets.first().map_or(HANDSHAKE_PACKET, |p| p.len());
            let mut resend = Resend::new(Message::One, pkt_size, packets.len(), now);
            resend.direct_only = direct_only;
            entry.resend = Some(resend);
        }
        self.handshake_sends(peer, now, Some(packets));
        true
    }

    /// Whether a message 1 of the pair would have a destination now: an
    /// address that may be sent it (spec 04), `named` among them; or, unless
    /// `direct_only`, the relay holder (spec 05). False for a stopped pair.
    fn may_initiate(&self, peer: PeerId, named: Option<Address>, direct_only: bool) -> bool {
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get(&peer).filter(|e| !e.stopped) else { return false };
        let flight = entry.pair.handshake_packet_size() * entry.pair.handshake_packet_count();
        let direct = entry.addresses.reachable(flight, up)
            || named.is_some_and(|to| entry.addresses.allowance(&to, flight, Packet::Message1, up).is_some());
        direct || (!direct_only && self.reachable(peer))
    }

    /// Runs a round of the pair's outstanding handshake message if one is
    /// due (see [`Resend`]): the message goes to every address it is meant
    /// for that the limit allows at this moment. `first` is the packet(s) just
    /// sealed, for the first round; later the pair hands back the same
    /// bytes.
    fn handshake_sends(&mut self, peer: PeerId, now: Duration, first: Option<Vec<Vec<u8>>>) {
        self.round(peer, now, first, false);
    }

    fn round(&mut self, peer: PeerId, now: Duration, first: Option<Vec<Vec<u8>>>, before_input: bool) {
        let up = self.options.bearers;
        let holder = match self.pairs.get(&peer).and_then(|e| {
            let resend = e.resend.as_ref()?;
            Some((resend.message, resend.direct_only, e.addresses.current()))
        }) {
            Some((Message::One, false, None)) => self.relay_route(peer),
            Some((Message::Two(Route::Holder(h)), ..)) => self.relay_capable(peer, h),
            _ => None,
        };
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        let Some(resend) = &entry.resend else { return };
        let still = matches!(
            (resend.message, entry.pair.unfinished()),
            (Message::One, Some(Handshake::PendingInitiation)) | (Message::Two(_), Some(Handshake::PendingResponse))
        );
        if entry.stopped || !still {
            entry.resend = None;
            return;
        }
        let message = resend.message;
        let (destinations, packet_kind) = match message {
            Message::One => {
                let mut to = entry.addresses.message1_destinations();
                if let Some(at) = entry.addresses.rendezvous_candidate()
                    && resend.named == Some(at)
                    && !to.contains(&at)
                {
                    to.push(at);
                }
                (to, Packet::Message1)
            }
            Message::Two(Route::Address(to)) => (vec![to], Packet::Control),
            Message::Two(Route::Holder(_)) => (Vec::new(), Packet::Control),
        };
        let due_now = match resend.next {
            Some(next) if before_input => next < now,
            Some(next) => next <= now,
            None => false,
        };
        if first.is_none() && !due_now {
            return;
        }
        let size = resend.size;
        let flight_size = resend.flight_size;
        let waits = |dest: Dest| resend.due(dest, now);
        let due: Vec<(Address, Allowance)> = destinations
            .iter()
            .filter(|to| waits(Dest::Addr(**to)))
            .filter_map(|to| entry.addresses.allowance(to, flight_size, packet_kind, up).map(|allowance| (*to, allowance)))
            .collect();
        let holder = holder.filter(|h| size <= rv::INNER_MAX && waits(Dest::Holder(*h)));
        if let Some(resend) = &mut entry.resend {
            resend.after_round(now);
        }
        if due.is_empty() && holder.is_none() {
            return;
        }
        let packets = match first {
            Some(packets) => packets,
            None => match entry.pair.resend_all(now) {
                Some(packets) => packets,
                None => {
                    entry.resend = None;
                    return;
                }
            },
        };
        let mut sent: Vec<Dest> = Vec::new();
        for (to, allowance) in due {
            let mut any_sent = false;
            for packet in &packets {
                let allowed = self.pairs.get(&peer).and_then(|e| e.addresses.allowance(&to, packet.len(), packet_kind, up));
                if let Some(a) = allowed {
                    let _ = allowance;
                    self.transmit(peer, packet.clone(), to, a);
                    any_sent = true;
                }
            }
            if any_sent {
                sent.push(Dest::Addr(to));
            }
        }
        if let Some(holder) = holder {
            let mut any_handed = false;
            for packet in &packets {
                any_handed |= self.hand_to_holder(holder, datagram::TYPE_FORWARD, peer, packet, now);
            }
            if any_handed {
                sent.push(Dest::Holder(holder));
            }
        }
        if let Some(resend) = self.pairs.get_mut(&peer).and_then(|e| e.resend.as_mut()) {
            for dest in sent {
                resend.sent_to(dest, now);
            }
        }
    }

    /// `holder` as the route of a message 2 of the pair with `peer`: if it
    /// is usable for the pair's tag and relays, tested at each send, and a
    /// bearer that can send reaches it.
    fn relay_capable(&self, peer: PeerId, holder: PeerId) -> Option<PeerId> {
        let tag = self.pairs.get(&peer)?.rv.tag;
        (self.usable(holder, &tag) && self.caps(holder) & crate::pairing::CAP_WILL_RELAY != 0 && self.can_send_to(holder))
            .then_some(holder)
    }

    /// Starts a validation attempt toward `target` if the endpoint holds a
    /// current session and the send limit allows the first challenge, and
    /// sends that challenge. Any attempt in progress is replaced. Returns
    /// whether an attempt started.
    fn start_attempt(&mut self, peer: PeerId, target: Address, now: Duration) -> bool {
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        if entry.stopped || !entry.pair.has_session() {
            return false;
        }
        let Some(allowance) = entry.addresses.allowance(&target, CHALLENGE_PACKET, Packet::Challenge, up) else {
            return false;
        };
        let Some(nonce) = entry.addresses.start_attempt(target, now) else { return false };
        match entry.pair.send_path(TYPE_PATH_CHALLENGE, &nonce, now) {
            Ok(packet) => {
                self.transmit(peer, packet, target, allowance);
                true
            }
            Err(_) => {
                entry.addresses.cancel_attempt();
                false
            }
        }
    }

    /// Runs what the validation attempt has due at `now`: a challenge at
    /// its time, in the session that is current at that moment, if the
    /// limit allows it; and the end of the attempt at 7 seconds.
    fn timers(&mut self, peer: PeerId, now: Duration) {
        self.timers_at(peer, now, false);
    }

    /// [`Self::timers`] at the actual reading `now`; with `before_input`,
    /// for a packet about to be processed at `now`: an attempt that has
    /// reached 7 seconds still ends, but only challenge times strictly
    /// before `now` are run, and one at exactly `now` is left for after
    /// the packet.
    fn timers_at(&mut self, peer: PeerId, now: Duration, before_input: bool) {
        let up = self.options.bearers;
        // Spec 05: the pair's holders' own time first, so that one whose
        // session has ended is no route for what this operation makes.
        self.holders_at(peer, now);
        loop {
            let Some(entry) = self.pairs.get_mut(&peer) else { return };
            if entry.stopped {
                return;
            }
            entry.pair.tick(now);
            Self::lapse(entry);
            let poll =
                if before_input { entry.addresses.poll_attempt_before(now) } else { entry.addresses.poll_attempt(now) };
            match poll {
                AttemptPoll::Idle => return,
                AttemptPoll::Failed => {}
                AttemptPoll::Challenge { target, nonce } => {
                    // One the limit forbids at its time, or that falls due
                    // with no current session, is not sent then or later.
                    if !entry.pair.has_session() {
                        continue;
                    }
                    let Some(allowance) = entry.addresses.allowance(&target, CHALLENGE_PACKET, Packet::Challenge, up)
                    else {
                        continue;
                    };
                    if let Ok(packet) = entry.pair.send_path(TYPE_PATH_CHALLENGE, &nonce, now) {
                        self.transmit(peer, packet, target, allowance);
                    }
                }
            }
        }
    }

    /// Tests both debts of spec 03, and what spec 04 makes of an
    /// acknowledgement that cannot be sent.
    ///
    /// A bare acknowledgement goes to the current address, or with none to
    /// the most recently heard candidate within three times received. If
    /// it may not be sent it is not made: a session acknowledgement keeps
    /// its debt, and a sealed one stays owed and counts as something to
    /// send, so that with no current session the endpoint starts a
    /// handshake if it may, and message 1 carries the acknowledgement.
    fn settle(&mut self, peer: PeerId, now: Duration) {
        // Each round sends one acknowledgement; no state owes more than two.
        for _ in 0..4 {
            let Some(entry) = self.pairs.get_mut(&peer) else { return };
            if entry.stopped {
                return;
            }
            Self::lapse(entry);
            let session = entry.pair.owes_session_acknowledgement();
            let sealed = entry.pair.owes_sealed_acknowledgement();
            let sealable = sealed && entry.pair.can_seal_control();
            if !session && !sealable {
                return;
            }
            // Each debt is tested with the routes of its own carriage: a
            // session acknowledgement that has none stays owed, and does not
            // keep the sealed one from going where it may (spec 03, both
            // debts independently; spec 05).
            if session {
                let routes = self.acknowledgement_routes(peer, true);
                if routes.any() {
                    let Some(entry) = self.pairs.get_mut(&peer) else { return };
                    match entry.pair.acknowledge(0, now) {
                        Ok(Some(Acknowledgement::Session(packet))) => match (routes.direct, routes.forward) {
                            (Some((to, allowance)), _) => self.transmit(peer, packet, to, allowance),
                            (None, Some(relay)) => {
                                self.hand_to_holder(relay, datagram::TYPE_FORWARD, peer, &packet, now);
                            }
                            _ => return,
                        },
                        _ => return,
                    }
                    continue;
                }
            }
            if !sealable {
                return;
            }
            let routes = self.acknowledgement_routes(peer, false);
            let Some(entry) = self.pairs.get_mut(&peer) else { return };
            if !routes.any() {
                if !entry.pair.has_session() {
                    self.start_handshake(peer, now);
                }
                return;
            }
            // The sealed acknowledgement itself, whatever the session owes.
            let Ok(pending) = entry.pair.seal_owed_acknowledgement(now) else { return };
            match self.release(peer, pending) {
                Some(packet) => {
                    self.send_routes(peer, &packet, routes, now);
                }
                None => return,
            }
        }
    }

    /// Where a bare acknowledgement of the pair may go now: with no current
    /// address, a holder that will take it for its carriage (the relay
    /// holder for a `session` one; holders that hold, or else the relay
    /// holder, for a sealed one, spec 05); with no such holder, the current
    /// address or the most recently heard candidate, within the limit.
    fn acknowledgement_routes(&self, peer: PeerId, session: bool) -> Routes {
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get(&peer) else { return Routes::default() };
        let mut routes = Routes::default();
        if entry.addresses.current().is_none() {
            if session {
                routes.forward = self.relay_route(peer);
            } else {
                routes = self.sealed_routes(peer, ACKNOWLEDGEMENT_PACKET);
            }
        }
        if !routes.any() {
            routes.direct = entry.addresses.acknowledgement_destination().and_then(|to| {
                entry.addresses.allowance(&to, ACKNOWLEDGEMENT_PACKET, Packet::Control, up).map(|allowance| (to, allowance))
            });
        }
        routes
    }

    /// What every operation on a pair ends with: handshake messages that
    /// are due, both debts, the write of anything not yet stored, and the
    /// tag table.
    fn after(&mut self, peer: PeerId, now: Duration) {
        self.at(now);
        self.handshake_sends(peer, now, None);
        // Spec 05: a Register due to this peer as a holder, and the Seeks
        // due for this pair.
        self.send_register_if_due(peer, now);
        self.seek(peer, now);
        // Spec 07: its time limits, its resends, and what waits to be sealed.
        self.introduction_expiry(peer, now);
        self.introduction_resends(peer, now);
        self.introduction_sends(peer, now);
        // The debts after the content is acted on (spec 03): a message of
        // spec 07 sealed just now carries the acknowledgement, so a bare one
        // does not take the counter that message needed.
        self.settle(peer, now);
        if let Some(entry) = self.pairs.get_mut(&peer) {
            Self::lapse(entry);
            // A packet made earlier in this operation for an address that
            // has since left the pair's candidates (a full list removed
            // it) is not handed out: nothing for a pair goes to an address
            // outside its candidate list (spec 04, "Candidates"). It is a
            // packet lost.
            let addresses = &entry.addresses;
            self.transmits.retain(|t| t.peer != peer || addresses.candidate(&t.to).is_some());
        }
        self.persist(peer);
        self.resync(peer);
        // An introduction this operation moved on may wait to seal on its
        // other pair.
        let others: BTreeSet<PeerId> = self
            .introductions
            .iter()
            .filter_map(|i| i.waiting().map(|(to, ..)| to))
            .filter(|to| *to != peer)
            .collect();
        for other in others {
            // That pair's own timers and time limits first, at this
            // reading: nothing is sealed there for an entry or an
            // introduction past its limit.
            self.timers(other, now);
            self.introduction_expiry(other, now);
            self.introduction_sends(other, now);
            self.persist(other);
            self.resync(other);
        }
        self.persist_dirty();
    }

    // ----- receiving

    /// Offers a received packet. `source` is the address an addressed
    /// bearer reported for it (spec 06), or `None` for a packet that
    /// reached the endpoint any other way.
    ///
    /// A packet under 31 or over 1200 bytes is dropped before the table is
    /// consulted. A packet whose tag is not in the table is dropped after
    /// one lookup, with no cryptographic work. A packet that fails to open
    /// changes nothing. None of them causes anything to be sent.
    ///
    /// A packet that opens is processed to the end before this returns, in
    /// the order of spec 04, "Order of processing": the receipt is stored;
    /// if the packet is eligible, its source is added to the candidates,
    /// moved to the front of the recency order and credited; the content is
    /// acted on (a path challenge draws its response, a path response is
    /// tested against the validation attempt); rule 1 is evaluated; both
    /// debts are tested.
    pub fn receive(&mut self, packet: &[u8], source: Option<Address>, now: Duration) {
        // The caller has not taken out what waits: dropped, as if lost. (A
        // file, handed over by the application itself, is always looked
        // at; the inner packet of a Deliver is one per outer packet.)
        if self.events.len() >= MAX_WAITING || self.transmits.len() >= MAX_WAITING || self.notices.len() >= MAX_WAITING
        {
            return;
        }
        self.receive_with_inner(packet, source, now);
    }

    /// [`Self::receive`], then the inner packets of the Delivers that
    /// opened. Returns whether the packet itself opened: authenticated for
    /// a pair at `now` (see [`FileRead::Opened`]).
    fn receive_with_inner(&mut self, packet: &[u8], source: Option<Address>, now: Duration) -> bool {
        let opened = self.receive_from(packet, source, None, now);
        // Spec 05: the content of each Deliver that opened is received as a
        // packet with no source address, once the outer packet is done. A
        // message of spec 05 inside it is ignored, so no Deliver inside a
        // Deliver is acted on.
        while !self.inner.is_empty() {
            let (inner, via) = self.inner.remove(0);
            let _ = self.receive_from(&inner, None, Some(via), now);
        }
        opened
    }

    /// [`Self::receive`] for one packet; `via` is the peer whose Deliver
    /// carried it, if one did.
    fn receive_from(&mut self, packet: &[u8], source: Option<Address>, via: Option<PeerId>, now: Duration) -> bool {
        if !(MIN_PACKET..=MAX_PACKET).contains(&packet.len()) {
            return false;
        }
        let Ok(tag) = Tag::try_from(&packet[..8]) else { return false };
        #[cfg(any(test, feature = "test-vectors"))]
        {
            self.stats.lookups += 1;
        }
        let Some(owners) = self.table.get(&tag) else { return false };
        // Several entries may share a tag: each is tried.
        for peer in owners.clone() {
            if self.pairs.get(&peer).is_none_or(|e| e.stopped) {
                continue;
            }
            #[cfg(any(test, feature = "test-vectors"))]
            {
                self.stats.offers += 1;
            }
            // Only for the pair the packet opens for is anything done: a
            // packet that does not open changes no state and sends nothing,
            // not even what time has made due (spec 05 check 48; spec 06,
            // rule 7). The trial changes nothing; the time it is made at is
            // `now`, as the pair's own receipt would be. What it verified
            // is given to the receipt: one AEAD operation per packet.
            let Some(trial) = self.pairs[&peer].pair.trial(packet, now) else {
                continue;
            };
            self.at(now);
            // What fell due strictly before this packet is done first, at
            // the actual reading and on the state before the packet: a
            // challenge time or a resend round that came while its send
            // could go is sent, and one that came while the limit or the
            // bearers forbade it is passed over, so that the credit this
            // packet brings does not pay for it afterwards. An attempt that
            // has reached 7 seconds ends here. What falls due at exactly
            // this reading is left for after the packet.
            self.timers_at(peer, now, true);
            self.round(peer, now, None, true);
            let Some(entry) = self.pairs.get_mut(&peer) else { continue };
            if entry.stopped {
                continue;
            }
            let session_before = entry.pair.current_session_id();
            match entry.pair.receive_tried(packet, now, trial) {
                Receipt::Opened(opened) => {
                    // Spec 05: places end when `REG_LIFE` passes, before any
                    // packet that comes after it is acted on, ticked or not.
                    // Only once it has opened: a packet that does not open
                    // changes no state (check 48; spec 06, rule 7).
                    self.registry.expire(now);
                    self.opened(peer, opened, packet.len(), source, via, session_before, now);
                    return true;
                }
                // The work due strictly before it ended the session it
                // opened in (spec 02's run rule, a counter used up): what
                // that work did is finished, and the content of a session
                // that has ended is not acted on. The packet authenticated
                // all the same (spec 06: a file that opens is not reported
                // as nothing opened).
                Receipt::Dropped | Receipt::Undelivered => {
                    Self::lapse(entry);
                    self.persist(peer);
                    self.resync(peer);
                    return true;
                }
            }
        }
        false
    }

    /// A packet opened for `peer`: "Order of processing" from step 1.
    /// Everything that fell due strictly before `now` has been done by
    /// [`Self::receive`] before the packet was looked at.
    ///
    /// Spec 03's session bookkeeping (promotion, the run count) is done by
    /// [`Pair::receive`], before step 2 here, where the spec puts it after.
    /// The two touch disjoint state: step 2 reads and changes only the
    /// address state (candidates, recency, `rx`), and the bookkeeping only
    /// the pair's sessions, so either order has the same outcome. Every
    /// action that depends on both, a path response, a response's test
    /// against the attempt and rule 1, comes after both.
    #[allow(clippy::too_many_arguments)]
    fn opened(
        &mut self,
        peer: PeerId,
        opened: Opened,
        size: usize,
        source: Option<Address>,
        via: Option<PeerId>,
        session_before: Option<u64>,
        now: Duration,
    ) {
        // Step 1: the receipt is committed. Until this write has returned
        // the content is not looked at and nothing is sent.
        if !self.persist(peer) {
            return;
        }
        let up = self.options.bearers;
        let info = opened.info();
        // A packet with no source address, or an unusable one, gives the
        // address rules nothing.
        let source = source.filter(|a| a.is_usable(&self.options.local));
        // If this packet is a handshake message 2 that completes a pending
        // initiation, or a path response validating a direct address, note
        // whether we should trigger a reverse punch below.
        // Note: `opened()` may also run `after()` which runs `knock_peer`.
        let mut reverse_punch_source: Option<Address> = None;
        // Spec 05: a packet that arrived through a holder usable for the
        // pair's tag, and that holder if it also relays.
        let through = if source.is_none() { self.through(peer, via) } else { None };
        let relays = through.filter(|h| self.caps(*h) & crate::pairing::CAP_WILL_RELAY != 0);
        // A message 2 is made for that holder only if a bearer reaches it.
        let reply_route = relays.filter(|h| self.can_send_to(*h));
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        // An attempt that reached 7 seconds at or before `now` has already
        // ended, on the way in (`timers_at`), and protects no target from
        // removal. A challenge time at exactly `now` is the one tie: the
        // packet is processed first, and the challenge, if it then may go,
        // follows at step 4.
        let mut eligible = source.is_some() && !info.malformed && !info.sealed_path;

        // Steps 2 and 3. For a sealed datagram everything eligibility
        // depends on is known before the content is taken out, so step 2
        // comes first and a message 1 is answered only if its answer may
        // be sent. For a session datagram the form of a path message is
        // known only from its content; taking the content out changes no
        // address state, so step 2 still precedes every path action.
        let delivered = if info.sealed {
            if let (true, Some(source)) = (eligible, &source) {
                entry.addresses.opened_from(source, size);
            }
            // Spec 05, "Giving up the direct path": a well-formed message 1
            // that arrived through a holder ends the current address,
            // whatever spec 02 then does with it.
            if info.message1 && !info.malformed && through.is_some() {
                entry.addresses.lapse_current();
            }
            // Message 2 goes only to the address its message 1 opened
            // from, within the limit, or with no source address through the
            // holder it arrived through if that one relays (spec 05). With
            // neither it is not made.
            let may_reply = !info.message1
                || match (eligible, &source) {
                    (true, Some(source)) => {
                        let flight = entry.pair.handshake_packet_size() * entry.pair.handshake_packet_count();
                        entry.addresses.allowance(source, flight, Packet::Control, up).is_some()
                    }
                    _ => reply_route.is_some(),
                };
            entry.pair.deliver_reply(opened, now, may_reply)
        } else {
            let delivered = entry.pair.deliver(opened, now);
            if let Ok(Delivered::Path { typ, content }) = &delivered {
                let valid = match *typ {
                    TYPE_PATH_CHALLENGE => address::parse_challenge(content).is_some(),
                    _ => address::parse_response(content).is_some(),
                };
                eligible &= valid;
            }
            if let (true, Some(source)) = (eligible, &source) {
                entry.addresses.opened_from(source, size);
            }
            delivered
        };
        Self::lapse(entry);
        // The write has returned, so the content is always handed over.
        // Were it not, the packet's effects on the pair are still
        // finished: due sends, debts, the write and the tag table.
        let Ok(delivered) = delivered else {
            self.after(peer, now);
            return;
        };
        let source = source.filter(|_| eligible);
        if eligible {
            reverse_punch_source = source;
        }
        // Spec 05: a session datagram or a handshake message that arrived
        // through a holder that relays makes it the pair's relay holder. A
        // sealed datagram that is not a handshake message sets nothing.
        let handshake_or_session = (!info.sealed && !info.malformed) || info.message1 || info.message2;
        if let Some(relay) = relays.filter(|_| handshake_or_session) {
            self.set_relay(peer, relay, now);
        }

        let mut completed = false;
        match delivered {
            Delivered::Nothing => {}
            Delivered::Data(data) => self.events.push_back(Event::Data { peer, data }),
            Delivered::Reply(pending) => {
                // The first copy of message 1 to open decides the route.
                let route = source.map(Route::Address).or(relays.map(Route::Holder));
                if let (Some(route), Some(packets)) = (route, self.release_all(peer, pending)) {
                    let pkt_size = packets.first().map_or(HANDSHAKE_PACKET, |p| p.len());
                    if let Some(entry) = self.pairs.get_mut(&peer) {
                        entry.resend = Some(Resend::new(Message::Two(route), pkt_size, packets.len(), now));
                    }
                    self.handshake_sends(peer, now, Some(packets));
                }
            }
            Delivered::Completed => {
                completed = true;
                if let Some(entry) = self.pairs.get_mut(&peer) {
                    entry.resend = None;
                }
            }
            Delivered::Introduction { typ, content } => self.introduction_message(peer, typ, &content, now),
            // Spec 05: acted on only with a usable source address; with
            // none, as inside a Deliver, ignored.
            Delivered::Rendezvous { typ, content } => {
                if let Some(source) = source {
                    self.rendezvous_message(peer, typ, &content, source, info.session, now);
                }
            }
            Delivered::Path { typ, content } => {
                if let Some(source) = source {
                    if typ == TYPE_PATH_CHALLENGE {
                        if let Some(nonce) = address::parse_challenge(&content) {
                            self.answer_challenge(peer, &nonce, source, now);
                        }
                    } else if let Some(nonce) = address::parse_response(&content) {
                        self.response(peer, &nonce, source, now);
                    }
                }
            }
        }

        // Step 4: rule 1 of "When an attempt starts". An attempt that has
        // run out of time is ended first, so that it does not count as in
        // progress.
        self.timers(peer, now);
        if let (Some(source), Some(entry)) = (source, self.pairs.get(&peer)) {
            let elsewhere = entry.addresses.current() != Some(source);
            let idle = entry.addresses.attempt_target().is_none();
            if elsewhere && idle && entry.pair.has_session() && (info.newest_in_current || completed) {
                self.start_attempt(peer, source, now);
            }
        }
        // Spec 05, "A second start": a session of the pair became current
        // with this packet, whatever its source, while the pair has no
        // current address and, once rule 1 has been evaluated, no attempt
        // is in progress: an attempt toward the rendezvous candidate, if
        // nothing has opened from it and it has probes left.
        self.second_start(peer, session_before, now);
        // Step 5: both debts, each independently of the address rules.
        if let Some(source) = reverse_punch_source {
            self.maybe_reverse_punch(peer, source, now);
        }
        self.after(peer, now);
    }

    /// Spec 05, "A second start", after a packet that may have made a
    /// session of the pair current. `session_before` is the current
    /// session before the packet.
    fn second_start(&mut self, peer: PeerId, session_before: Option<u64>, now: Duration) {
        let Some(entry) = self.pairs.get(&peer) else { return };
        let session = entry.pair.current_session_id();
        let became_current = session.is_some() && session != session_before;
        if !became_current || entry.addresses.current().is_some() || entry.addresses.attempt_target().is_some() {
            return;
        }
        if let Some(target) = entry.addresses.rendezvous_probe_target() {
            // The session datagram spec 02 requires at once goes first, by
            // the route its carriage has (through the relay holder, in
            // trace 2); the attempt's challenges cost rendezvous probes,
            // not that datagram.
            self.settle(peer, now);
            self.start_attempt(peer, target, now);
        }
    }

    /// Path response (spec 04): one response in the current session, if
    /// there is one, to the address the challenge opened from, if the send
    /// limit allows. Otherwise none is sent and none is queued.
    fn answer_challenge(&mut self, peer: PeerId, nonce: &[u8; NONCE_LEN], source: Address, now: Duration) {
        let up = self.options.bearers;
        let content = address::encode_response(nonce, Some(&source), &self.options.local);
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        if !entry.pair.has_session() {
            return;
        }
        let Some(allowance) = entry.addresses.allowance(&source, sealed_size(TYPE_PATH_RESPONSE, content.len()), Packet::Control, up)
        else {
            return;
        };
        if let Ok(packet) = entry.pair.send_path(TYPE_PATH_RESPONSE, &content, now) {
            self.transmit(peer, packet, source, allowance);
        }
    }

    /// A path response of valid form opened from `source`. If it completes
    /// the validation attempt, the target is the current address.
    fn response(&mut self, peer: PeerId, nonce: &[u8; NONCE_LEN], source: Address, now: Duration) {
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        let before = entry.addresses.last_address();
        let Some(validation) = entry.addresses.response_opened_spec05(nonce, &source, now) else { return };
        // Direct path is validated: stop any active knock immediately and
        // seed the keepalive idle timer so even a silent responder keeps its
        // NAT mapping warm.
        entry.knock = None;
        if validation.newly_current {
            entry.last_direct_tx = Some(now);
        }
        self.validated(peer, validation, now);
        self.events.push_back(Event::Validated { peer, address: source });
        // The one address an endpoint may persist. It is stored apart from
        // the pair state, and a failed write costs only the address.
        if self.options.persist_last_address && before != Some(source) {
            let _ = self.storage.store_last_address(peer, Some(&source.entry()));
        }
    }

    /// The run toward `peer`: datagrams sent in a row in the current
    /// session with none opened in it (spec 02; spec 05, "Terms"). `None`
    /// with no current session or no such pair.
    pub fn run(&self, peer: PeerId) -> Option<u64> {
        self.pairs.get(&peer)?.pair.run()
    }

    // ----- time and the local system

    /// Applies everything that depends only on time, for every pair: the
    /// time limits of spec 02, the challenge times and the end of a
    /// validation attempt, handshake messages due to be sent again, and
    /// the write of elapsed gate time. Call at every reading
    /// [`Self::next_timer`] gives. A reading lower than an earlier one is
    /// treated as equal to it.
    pub fn tick(&mut self, now: Duration) {
        self.at(now);
        self.expire_introductions(now);
        self.rendezvous_tick(now);
        for peer in self.peers() {
            self.timers(peer, now);
            self.knock_peer(peer, now);
            self.after(peer, now);
        }
    }

    /// The system's report of the local address and port from which the
    /// packets for `peer` now leave (spec 04, "When an attempt starts",
    /// rule 2; spec 06, UDP rule 4).
    ///
    /// The first report for a pair only records the address. A later
    /// report that changes neither the address nor the port is ignored. A
    /// report that changes either is a local change: if the pair has a
    /// current session and a current address, any attempt in progress ends
    /// and a new one starts toward the current address, whose challenge
    /// tells the peer that this endpoint has moved. A pair without both is
    /// told nothing.
    ///
    /// A network error report is not a local change and must not be given
    /// here.
    pub fn local_report(&mut self, peer: PeerId, local: Address, now: Duration) {
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        let previous = entry.local.replace(local);
        if entry.stopped || previous.is_none() || previous == Some(local) {
            return;
        }
        // Spec 05: after a local change a Register is due, as soon as it can
        // be sent.
        entry.rv.register_dirty = true;
        entry.pair.tick(now);
        Self::lapse(entry);
        if let (true, Some(current)) = (entry.pair.has_session(), entry.addresses.current()) {
            // The attempt in progress ends here; what it had due is not
            // sent.
            entry.addresses.cancel_attempt();
            self.start_attempt(peer, current, now);
        } else {
            self.timers(peer, now);
        }
        self.after(peer, now);
    }

    /// For an endpoint whose timer counts suspended time, on resuming: the
    /// system reports that the device was suspended between the timer
    /// readings `from` (the last before) and `to` (the first after). A
    /// challenge of a validation attempt whose time passed during the
    /// suspension is not sent on resume (spec 04, "Running an attempt"); it
    /// counts as one of the three.
    ///
    /// This does nothing else, and does not move the endpoint's own time to
    /// `to`. Call [`Self::tick`] at `to` next, before any other call:
    /// everything else follows from the timer there, as usual (an attempt
    /// that reached 7 seconds has ended, and spec 02's limits apply). A call
    /// that takes no reading ([`Self::set_holders`], [`Self::remove_pair`],
    /// [`Self::set_services`]) acts at the last one the endpoint was given:
    /// made before that `tick`, it could send in a session that ended during
    /// the suspension.
    pub fn suspended(&mut self, from: Duration, to: Duration) {
        for entry in self.pairs.values_mut() {
            entry.addresses.suspended(from, to);
        }
    }

    /// For an endpoint whose timer does not count suspended time, on
    /// resuming: every session and unfinished handshake is discarded (spec
    /// 02, "When a session ends"), and every validation attempt ends, as
    /// each would have had the timer kept counting.
    ///
    /// Spec 07: such an endpoint also ends its introductions when it
    /// resumes. Every entry is removed, with a notice, and every
    /// introduction in progress and every final retry is erased.
    pub fn resumed(&mut self, now: Duration) {
        self.at(now);
        self.rendezvous_resumed();
        let homes: Vec<PeerId> = self.introductions.drain(..).filter_map(|i| i.home).collect();
        for home in homes {
            self.mark(home);
        }
        for peer in self.peers() {
            let Some(entry) = self.pairs.get_mut(&peer) else { continue };
            let had = !entry.retries.is_empty();
            entry.retries.clear();
            if let Some(gone) = entry.intro.take() {
                let ended = Notice::Ended { peer, handle: gone.handle, reason: EndReason::Resumed };
                Self::ended(&mut self.notices, entry, self.options.persist_introductions, ended);
                self.mark(peer);
            } else if had {
                self.mark(peer);
            }
        }
        for peer in self.peers() {
            if let Some(entry) = self.pairs.get_mut(&peer) {
                if entry.stopped {
                    continue;
                }
                entry.pair.discard_sessions(now);
                entry.addresses.cancel_attempt();
                entry.resend = None;
                entry.knock = None;
                entry.last_direct_tx = None;
                Self::lapse(entry);
            }
            self.after(peer, now);
        }
    }

    // ----- for tests

    /// Runs `f` on the pair of `peer`, then stores the pair and brings the
    /// tag table up to date. For tests that need a packet no endpoint
    /// would send.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn with_pair_for_tests<R>(&mut self, peer: PeerId, f: impl FnOnce(&mut Pair) -> R) -> Option<R> {
        let entry = self.pairs.get_mut(&peer)?;
        let result = f(&mut entry.pair);
        Self::lapse(entry);
        entry.tag_changes = None;
        self.persist(peer);
        self.resync(peer);
        Some(result)
    }

    /// A sealed datagram of any plaintext type from the pair of `peer`,
    /// stored and released as the endpoint does it, without the address
    /// rules: it goes nowhere unless the test carries it. For tests that
    /// need a packet no endpoint would send.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn sealed_packet_for_tests(&mut self, peer: PeerId, typ: u8, content: &[u8]) -> Option<Vec<u8>> {
        let pending = self.pairs.get_mut(&peer)?.pair.seal_type_for_tests(typ, content).ok()?;
        self.release(peer, pending)
    }

    /// The address state of `peer`, to change. For tests that force a
    /// count or a nonce.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn addresses_mut_for_tests(&mut self, peer: PeerId) -> Option<&mut AddressState> {
        self.pairs.get_mut(&peer).map(|e| &mut e.addresses)
    }

    /// What received packets have cost so far.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn table_stats_for_tests(&self) -> TableStats {
        let aead_attempts = self.pairs.values().map(|e| e.pair.aead_attempts_for_tests()).sum();
        TableStats { aead_attempts, ..self.stats }
    }

    /// The number of distinct tags in the table.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn table_len_for_tests(&self) -> usize {
        self.table.len()
    }

    /// Whether the table's entries are exactly the tags the pairs accept
    /// now, each listed for the pairs that accept it.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn table_is_exact_for_tests(&self) -> bool {
        let mut expected: HashMap<Tag, Vec<PeerId>> = HashMap::new();
        for (peer, entry) in &self.pairs {
            if entry.stopped {
                continue;
            }
            let accepted: HashSet<Tag> = entry.pair.accepted_tags().copied().collect();
            for tag in accepted {
                expected.entry(tag).or_default().push(*peer);
            }
        }
        let sorted = |table: &HashMap<Tag, Vec<PeerId>>| {
            let mut entries: Vec<(Tag, Vec<PeerId>)> = table
                .iter()
                .map(|(tag, owners)| {
                    let mut owners = owners.clone();
                    owners.sort();
                    (*tag, owners)
                })
                .collect();
            entries.sort();
            entries
        };
        sorted(&expected) == sorted(&self.table)
    }

    /// Lists `peer` first under `tag` in the table, as if one of its
    /// entries shared that tag with another pair's. For the test that
    /// several entries sharing a tag are each tried.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn share_tag_for_tests(&mut self, tag: [u8; 8], peer: PeerId) {
        self.table.entry(tag).or_default().insert(0, peer);
    }

    /// Returns the pair-derived silent LAN multicast channel
    /// `(group, listen_port, send_port)` for `peer`, keeping the underlying
    /// rendezvous tag private.
    #[cfg(feature = "udp")]
    pub fn lan_channel(&self, peer: PeerId) -> Option<(std::net::Ipv4Addr, u16, u16)> {
        let entry = self.pairs.get(&peer)?;
        if entry.stopped {
            return None;
        }
        Some(crate::lan::lan_channel_for_version(
            entry.pair.record().version(),
            &entry.rv.tag,
            entry.pair.record().side(),
        ))
    }

    /// Returns the sealed `Message1` packet(s) to emit as a silent LAN
    /// discovery probe for `peer` (1 packet for v1, 2 fragments for v2).
    pub fn lan_probe_packets(&mut self, peer: PeerId, now: Duration) -> Vec<Vec<u8>> {
        self.at(now);
        self.timers(peer, now);
        let Some(entry) = self.pairs.get_mut(&peer) else { return Vec::new() };
        if entry.stopped || entry.addresses.current().is_some() || entry.pair.has_session() {
            return Vec::new();
        }
        if let Some(packets) = entry.pair.pending_message1_packets() {
            return packets.to_vec();
        }
        if entry.pair.unfinished().is_none()
            && let Ok(pending) = entry.pair.initiate(now)
            && let Some(packets) = self.release_all(peer, pending)
        {
            return packets;
        }
        Vec::new()
    }

    /// Returns the first sealed `Message1` packet for a silent LAN discovery
    /// probe. For v2 pairs, prefer [`Self::lan_probe_packets`].
    pub fn lan_probe_packet(&mut self, peer: PeerId, now: Duration) -> Option<Vec<u8>> {
        self.lan_probe_packets(peer, now).into_iter().next()
    }
}

/// Spec 07, introductions: the application's inputs and notices, and what
/// the endpoint does with the messages.
impl<S: Storage> Endpoint<S> {
    // ----- the application's side

    /// Enables or disables accepting incoming legacy v1 introductions.
    /// Defaults to `false` (strict anti-downgrade).
    pub fn set_allow_legacy_v1_introductions(&mut self, allow: bool) {
        self.allow_legacy_v1_introductions = allow;
    }

    /// Whether incoming legacy v1 introductions are currently accepted.
    pub fn allow_legacy_v1_introductions(&self) -> bool {
        self.allow_legacy_v1_introductions
    }

    /// Starts a post-quantum v2 introduction as the introducer: `first` is
    /// offered it first, `second` only once `first` has accepted (spec 07,
    /// "Version 2 PQ-hybrid introduction"). Both pairs must exist, differ, be
    /// `confirmed` and not be stopped, and neither peer may have an
    /// introduction in progress with this endpoint; otherwise nothing starts.
    ///
    /// After this the application is told nothing about the introduction,
    /// and has no input to end it: it ends at the time limit or when either
    /// pair is removed.
    pub fn introduce(&mut self, first: PeerId, second: PeerId, now: Duration) -> Result<(), IntroduceError> {
        self.start_introduction(first, second, true, now)
    }

    /// Starts an explicit legacy v1 introduction (opt-in compatibility only).
    pub fn introduce_v1(&mut self, first: PeerId, second: PeerId, now: Duration) -> Result<(), IntroduceError> {
        self.start_introduction(first, second, false, now)
    }

    fn start_introduction(&mut self, first: PeerId, second: PeerId, v2: bool, now: Duration) -> Result<(), IntroduceError> {
        self.at(now);
        if first == second {
            return Err(IntroduceError::SamePeer);
        }
        for peer in [first, second] {
            let entry = self.pairs.get(&peer).ok_or(IntroduceError::UnknownPeer)?;
            if entry.stopped {
                return Err(IntroduceError::Stopped);
            }
            if entry.pair.record().state() != crate::pairing::State::Confirmed {
                return Err(IntroduceError::NotConfirmed);
            }
        }
        self.expire_introductions(now);
        if self.introductions.iter().any(|i| i.involves(first) || i.involves(second)) {
            return Err(IntroduceError::InProgress);
        }
        let id_first = self.fresh_intro_id().ok_or(IntroduceError::Random)?;
        let id_second = self.fresh_intro_id().ok_or(IntroduceError::Random)?;
        let intro = if v2 {
            Introduction::new_v2(first, second, id_first, id_second, now)
        } else {
            Introduction::new(first, second, id_first, id_second, now)
        };
        self.introductions.push(intro);
        let index = self.introductions.len() - 1;
        self.rehome(index, first);
        self.timers(first, now);
        self.after(first, now);
        Ok(())
    }

    /// Accepts the introduction offered in entry `handle`, with the
    /// capability flags and the locally established addresses this
    /// endpoint puts in its payload. Only addresses that may stand in a
    /// hint (spec 04) are used, within 64 bytes.
    ///
    /// The acceptance is recorded; the key pair and the payload are made
    /// only when the message that carries them can be sealed. Returns
    /// whether the input applied: `false` for a handle whose entry is gone,
    /// an entry not in `offered`, an acceptance already recorded, or `caps`
    /// with a reserved bit set.
    pub fn accept_introduction(&mut self, handle: EntryHandle, caps: u8, hints: &[LocalAddress], now: Duration) -> bool {
        self.at(now);
        let Some(peer) = self.live_entry_peer(handle, now) else { return false };
        if caps & !CAPS_DEFINED != 0 {
            return false;
        }
        let hints = encode_hints(hints, &self.options.local);
        let Some(entry) = self.pairs.get_mut(&peer).and_then(|e| e.intro.as_mut()).filter(|e| e.handle == handle) else {
            return false;
        };
        if !entry.accept(Acceptance { caps, hints }) {
            return false;
        }
        self.mark(peer);
        // The recorded acceptance is reported only once it is stored.
        let stored = self.persist(peer);
        self.after(peer, now);
        stored
    }

    /// Refuses entry `handle`, in any state: the entry is removed and
    /// nothing is sent (spec 07, "A refusal is silence"). Returns whether
    /// there was such an entry.
    pub fn refuse_introduction(&mut self, handle: EntryHandle, now: Duration) -> bool {
        self.at(now);
        let Some(peer) = self.live_entry_peer(handle, now) else { return false };
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        entry.intro = None;
        self.mark(peer);
        // A removal is reported only once it is stored.
        let stored = self.persist(peer);
        self.after(peer, now);
        stored
    }

    /// The pair whose live entry has `handle`, at `now`: the pair's timers
    /// and the time limits are applied first, and what that changed is
    /// stored, whether or not the input then applies. `None` if no entry
    /// has the handle now, or its pair is stopped.
    fn live_entry_peer(&mut self, handle: EntryHandle, now: Duration) -> Option<PeerId> {
        let peer = self.entry_peer(handle)?;
        if self.pairs.get(&peer).is_none_or(|e| e.stopped) {
            return None;
        }
        self.timers(peer, now);
        self.introduction_expiry(peer, now);
        self.persist(peer);
        self.persist_dirty();
        let entry = self.pairs.get(&peer)?;
        (!entry.stopped && entry.intro.as_ref().is_some_and(|e| e.handle == handle)).then_some(peer)
    }

    /// Gives the comparison result for entry `handle`. Taken only for a
    /// live `derived` entry whose code has been given to the application;
    /// otherwise nothing changes and `Ok(false)` is returned.
    ///
    /// - [`Comparison::Match`]: the candidate is installed as a fresh
    ///   unconfirmed pair under the handle the application chose, then the
    ///   entry and the code are erased. A handle already in use is refused
    ///   with [`AddError::Exists`] and changes nothing. If the new pair
    ///   cannot be stored the candidate is lost, the entry is removed and
    ///   [`AddError::Storage`] is returned. If the new pair is stored but
    ///   the entry's removal cannot be, the new pair is removed again before
    ///   it is used, and [`AddError::Storage`] is returned: a usable pair
    ///   exists only once both writes have succeeded.
    /// - [`Comparison::NoMatch`]: the entry and the candidate are erased.
    ///   Nothing is sent to anyone. [`AddError::Storage`] if the removal
    ///   cannot be stored.
    pub fn compare_introduction(&mut self, handle: EntryHandle, result: Comparison, now: Duration) -> Result<bool, AddError> {
        self.at(now);
        let Some(peer) = self.live_entry_peer(handle, now) else { return Ok(false) };
        let Some(entry) = self.pairs.get_mut(&peer) else { return Ok(false) };
        let Some(live) = entry.intro.as_mut() else { return Ok(false) };
        if !matches!(live.state(), EntryState::Derived { code_given: true }) {
            return Ok(false);
        }
        let outcome = match result {
            Comparison::NoMatch => {
                entry.intro = None;
                self.mark(peer);
                if self.persist(peer) { Ok(true) } else { Err(AddError::Storage) }
            }
            Comparison::Match { as_peer } => {
                if self.pairs.contains_key(&as_peer) {
                    return Err(AddError::Exists);
                }
                let Some(candidate) =
                    self.pairs.get_mut(&peer).and_then(|e| e.intro.as_mut()).and_then(|e| e.take_candidate())
                else {
                    return Ok(false);
                };
                // The new record is written first. The entry's removal
                // follows; a restart between the two finds the remnant and
                // removes it.
                let added = self.add_pair(as_peer, candidate, now);
                if let Some(entry) = self.pairs.get_mut(&peer) {
                    entry.intro = None;
                }
                self.mark(peer);
                let removed = self.persist(peer);
                match added {
                    Ok(()) if removed => Ok(true),
                    Ok(()) => {
                        // The entry is still stored with its candidate, so
                        // the new pair must not be used: were it used and
                        // later deleted, a restart would offer the
                        // candidate again and its chains would start from
                        // their roots a second time. If its removal from
                        // storage fails too, a restart finds both and
                        // removes the entry.
                        self.remove_pair(as_peer);
                        Err(AddError::Storage)
                    }
                    Err(error) => Err(error),
                }
            }
        };
        self.after(peer, now);
        outcome
    }

    /// The next notice for the application about an introduction offered
    /// to this endpoint, if any.
    pub fn poll_introduction(&mut self) -> Option<Notice> {
        self.notices.pop_front()
    }

    /// The entry the pair with `peer` holds, if any: its handle and its
    /// state. No secret, and not the role: the application is given the
    /// role with the code (spec 07, "What the two people see and do").
    pub fn introduction_entry(&self, peer: PeerId) -> Option<(EntryHandle, EntryState)> {
        self.pairs.get(&peer)?.intro.as_ref().map(|e| (e.handle, e.state()))
    }

    // ----- bookkeeping

    /// Records the latest timer reading.
    fn at(&mut self, now: Duration) {
        self.clock = self.clock.max(now);
    }

    /// Notes that spec 07 state stored with `peer` changed. Nothing is
    /// noted when introductions are not persisted.
    fn mark(&mut self, peer: PeerId) {
        if self.options.persist_introductions
            && let Some(entry) = self.pairs.get_mut(&peer)
        {
            entry.intro_dirty = true;
        }
    }

    /// Writes every pair whose spec 07 state changed and is not stored.
    fn persist_dirty(&mut self) {
        let dirty: Vec<PeerId> =
            self.pairs.iter().filter(|(_, e)| e.intro_dirty && !e.stopped).map(|(peer, _)| *peer).collect();
        for peer in dirty {
            self.persist(peer);
        }
    }

    /// Introduction `index` changed in the write of `peer`'s state: it is
    /// stored there from now on, and erased from where it was stored.
    fn rehome(&mut self, index: usize, peer: PeerId) {
        if !self.options.persist_introductions {
            return;
        }
        let intro = &mut self.introductions[index];
        intro.version += 1;
        let old = intro.home.replace(peer);
        self.mark(peer);
        if let Some(old) = old.filter(|old| *old != peer) {
            self.mark(old);
        }
    }

    /// The pair whose entry has `handle`.
    fn entry_peer(&self, handle: EntryHandle) -> Option<PeerId> {
        self.pairs.iter().find(|(_, e)| e.intro.as_ref().is_some_and(|i| i.handle == handle)).map(|(peer, _)| *peer)
    }

    /// A handle not given out before in this run: no live entry has it, no
    /// entry restored at the start had it, and the counter only moves on.
    fn new_handle(&mut self) -> EntryHandle {
        loop {
            let handle = EntryHandle(self.next_handle);
            self.next_handle = self.next_handle.wrapping_add(1);
            if self.entry_peer(handle).is_none() && !self.restored_handles.contains(&handle) {
                return handle;
            }
        }
    }

    /// A notice about a change of `peer`'s spec 07 state: given to the
    /// application once a write of the pair has stored the change.
    fn notify(&mut self, peer: PeerId, notice: Notice) {
        if let Some(entry) = self.pairs.get_mut(&peer) {
            entry.held_notices.push(notice);
        }
    }

    /// An entry was removed from memory. Without persistence the removal is
    /// complete and is told at once. With it, the application is told once
    /// the removal is stored; on a stopped pair no write comes, the stored
    /// entry is still there, and nothing is told.
    fn ended(notices: &mut VecDeque<Notice>, entry: &mut PairEntry, persist: bool, notice: Notice) {
        if !persist {
            // Nothing of the entry is stored: its removal is complete now,
            // whatever becomes of the pair's next write.
            notices.push_back(notice);
        } else if !entry.stopped {
            entry.held_notices.push(notice);
        }
    }

    /// Whether introduction `i` can go on: neither of its pairs is
    /// stopped. Nothing more is sealed or sent on a stopped pair, and
    /// nothing is forwarded on the strength of a change its failed write
    /// did not store. A halted introduction waits for its time limit.
    fn runnable(&self, i: &Introduction) -> bool {
        [i.first, i.second].iter().all(|p| self.pairs.get(p).is_some_and(|e| !e.stopped))
    }

    /// A fresh X25519 key pair for one introduction, from the CSPRNG.
    fn fresh_intro_key(&mut self) -> Option<Box<x25519_dalek::StaticSecret>> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(fixed) = self.next_keys.pop_front() {
            return Some(Box::new(x25519_dalek::StaticSecret::from(fixed)));
        }
        intro::fresh_key()
    }

    /// A fresh 64-byte ML-KEM-1024 seed for a v2 introduction.
    fn fresh_intro_kem_seed(&mut self) -> Option<Box<Zeroizing<[u8; crate::pairing::MLKEM_SEED_LEN]>>> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(fixed) = self.next_kem_seeds.pop_front() {
            return Some(Box::new(Zeroizing::new(fixed)));
        }
        intro::fresh_kem_seed()
    }

    /// A fresh 32-byte blinding nonce `r_A` for a v2 introduction.
    fn fresh_intro_reveal(&mut self) -> Option<Box<Zeroizing<[u8; intro::REVEAL_LEN]>>> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(fixed) = self.next_reveals.pop_front() {
            return Some(Box::new(Zeroizing::new(fixed)));
        }
        intro::fresh_reveal()
    }

    /// A fresh 32-byte ML-KEM-1024 encapsulation randomness `m` for a v2 intro.
    fn fresh_intro_encaps_m(&mut self) -> Option<Box<Zeroizing<[u8; crate::pairing::MLKEM_SS_LEN]>>> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(fixed) = self.next_encaps_m.pop_front() {
            return Some(Box::new(Zeroizing::new(fixed)));
        }
        intro::fresh_encaps_m()
    }

    /// A fresh introduction identifier, from the CSPRNG.
    fn fresh_intro_id(&mut self) -> Option<intro::Id> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(fixed) = self.next_ids.pop_front() {
            return Some(fixed);
        }
        intro::fresh_id()
    }

    // ----- startup

    /// Takes what a pair's stored state held of spec 07, at a restart.
    /// Without persistence it is still read, so that the repairs at
    /// startup see it (a match's remnant, a superseded copy), and then
    /// dropped by [`Self::reconcile_introductions`]; the pair is rewritten
    /// without it.
    fn restore_section(&mut self, peer: PeerId, section: intro::Section, introductions: &mut Vec<Introduction>) {
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        entry.intro = section.entry;
        entry.retries = section.retries;
        introductions.extend(section.introductions.into_iter().map(|mut i| {
            i.home = Some(peer);
            i
        }));
        // Written at every startup: the hour each restart adds, or the
        // removal of what is not persisted.
        entry.intro_dirty = true;
    }

    /// After every pair is loaded: keeps the newest stored copy of each
    /// introduction, drops those whose pairs are gone, removes a `derived`
    /// entry whose candidate is already installed (the remnant of a crash
    /// between the two writes of a match), drops everything when spec 07
    /// state is not persisted, and applies the time limits.
    ///
    /// Returns the pairs whose next write is a repair that must be stored
    /// before the endpoint runs, whether or not spec 07 state is persisted:
    /// the removal of a match's remnant (or a later deletion of the
    /// installed pair would let the candidate be installed again) and the
    /// erasure of a copy of an introduction that is not kept (or, once the
    /// kept one is erased, a restart could resume the other at a step
    /// already sealed).
    fn reconcile_introductions(&mut self, mut stored: Vec<Introduction>, now: Duration) -> Vec<PeerId> {
        let mut repairs = Vec::new();
        stored.sort_by_key(|i| core::cmp::Reverse(i.version));
        for candidate in stored {
            let duplicate = self.introductions.iter().any(|i| {
                i.first == candidate.first
                    && i.second == candidate.second
                    && i.id_first == candidate.id_first
                    && i.id_second == candidate.id_second
            });
            let pairs_present = self.pairs.contains_key(&candidate.first) && self.pairs.contains_key(&candidate.second);
            let busy = self.introductions.iter().any(|i| i.involves(candidate.first) || i.involves(candidate.second));
            if duplicate || !pairs_present || busy {
                // An older copy, or one whose pair is gone: erased from the
                // state it was stored in, by a write that must succeed.
                if let Some(home) = candidate.home {
                    if let Some(entry) = self.pairs.get_mut(&home) {
                        entry.intro_dirty = true;
                    }
                    repairs.push(home);
                }
                continue;
            }
            self.introductions.push(candidate);
        }
        // A `derived` entry whose candidate is installed (same secret, same
        // side) is the remnant of a crash between the two writes of a match.
        let remnants: Vec<PeerId> = self
            .pairs
            .iter()
            .filter(|(_, e)| {
                e.intro.as_ref().is_some_and(|entry| self.pairs.values().any(|p| entry.candidate_is(p.pair.record())))
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in &remnants {
            if let Some(entry) = self.pairs.get_mut(peer) {
                entry.intro = None;
                entry.intro_dirty = true;
            }
        }
        repairs.extend(remnants);
        // Without persistence, what was stored is only read for the
        // repairs above: it is dropped, and the startup writes erase it.
        if !self.options.persist_introductions {
            self.introductions.clear();
            for entry in self.pairs.values_mut() {
                entry.intro = None;
                entry.retries.clear();
            }
        }
        // No handle restored in this run is given to a new entry; two
        // stored entries with one handle (not something this module
        // writes) are told apart before either is reported.
        let peers: Vec<PeerId> = self.pairs.keys().copied().collect();
        for peer in &peers {
            let Some(handle) = self.pairs.get(peer).and_then(|e| e.intro.as_ref()).map(|e| e.handle) else { continue };
            if self.restored_handles.contains(&handle) {
                let fresh = self.new_handle();
                if let Some(entry) = self.pairs.get_mut(peer).and_then(|e| e.intro.as_mut()) {
                    entry.handle = fresh;
                }
            }
            let handle = self.pairs.get(peer).and_then(|e| e.intro.as_ref()).map(|e| e.handle);
            self.restored_handles.extend(handle);
        }
        // The time limits, at this reading with the restart's hour added:
        // an entry past its limit is removed, and reported as ended, not
        // as held.
        for peer in &peers {
            self.introduction_expiry(*peer, now);
        }
        repairs.sort();
        repairs.dedup();
        repairs
    }

    /// After the startup writes: tells the application of every entry it
    /// still holds on a pair whose startup write succeeded, in its present
    /// state, with the code where it may be given. Before any packet is
    /// released.
    fn report_held(&mut self) {
        let peers: Vec<PeerId> = self.pairs.keys().copied().collect();
        for peer in peers {
            let Some(entry) = self.pairs.get(&peer).filter(|e| !e.stopped) else { continue };
            if let Some(held) = &entry.intro {
                self.notices.push_back(Notice::Held { peer, handle: held.handle, state: held.state() });
                if let Some(code) = held.code() {
                    self.notices.push_back(Notice::Code { peer, handle: held.handle, code, role: held.role });
                }
            }
        }
    }

    // ----- time

    /// The readings at which spec 07 has something to do: a time limit, a
    /// resend round, the hourly write of elapsed time.
    fn introduction_timers(&self) -> Vec<Duration> {
        let mut times = Vec::new();
        // On a stopped pair only the time limits: the entry and the final
        // retries are still erased from memory at theirs.
        for entry in self.pairs.values().filter(|e| e.stopped) {
            times.extend(entry.intro.as_ref().map(|e| e.timer.expires_at()));
            times.extend(entry.retries.iter().map(|r| r.timer.expires_at()));
        }
        for entry in self.pairs.values().filter(|e| !e.stopped) {
            if let Some(e) = &entry.intro {
                times.push(e.timer.expires_at());
                times.extend(e.kept.as_ref().and_then(Kept::next));
            }
            for retry in &entry.retries {
                times.push(retry.timer.expires_at());
                times.extend(retry.kept.next());
            }
            if self.options.persist_introductions && (entry.intro.is_some() || !entry.retries.is_empty()) {
                times.extend(entry.written.checked_add(intro::ELAPSED_WRITE_INTERVAL));
            }
        }
        let live = |peer: PeerId| self.pairs.get(&peer).is_some_and(|e| !e.stopped);
        for i in &self.introductions {
            times.push(i.timer.expires_at());
            if live(i.first) {
                times.extend(i.kept_first.as_ref().and_then(Kept::next));
            }
            if live(i.second) {
                times.extend(i.kept_second.as_ref().and_then(Kept::next));
            }
            if let Some(home) = i.home.and_then(|h| self.pairs.get(&h)).filter(|h| !h.stopped) {
                times.extend(home.written.checked_add(intro::ELAPSED_WRITE_INTERVAL));
            }
        }
        times
    }

    /// Ends every introduction in progress whose time limit has passed.
    fn expire_introductions(&mut self, now: Duration) {
        let mut homes = Vec::new();
        self.introductions.retain(|i| {
            if i.timer.expired(now) {
                homes.extend(i.home);
                false
            } else {
                true
            }
        });
        for home in homes {
            self.mark(home);
        }
    }

    /// The time limits of the pair's entry and final retries, and the
    /// hourly write of elapsed time. No datagram is sent on expiry.
    fn introduction_expiry(&mut self, peer: PeerId, now: Duration) {
        self.expire_introductions(now);
        let persist = self.options.persist_introductions;
        let homed = self.introductions.iter().any(|i| i.home == Some(peer));
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        let mut changed = false;
        if let Some(gone) = entry.intro.take_if(|e| e.timer.expired(now)) {
            let ended = Notice::Ended { peer, handle: gone.handle, reason: EndReason::TimeLimit };
            Self::ended(&mut self.notices, entry, persist, ended);
            changed = true;
        }
        let before = entry.retries.len();
        entry.retries.retain(|r| !r.timer.expired(now));
        changed |= entry.retries.len() != before;
        let carries = entry.intro.is_some() || !entry.retries.is_empty() || homed;
        if persist && carries && entry.written.checked_add(intro::ELAPSED_WRITE_INTERVAL).is_some_and(|t| t <= now) {
            changed = true;
        }
        if changed {
            self.mark(peer);
        }
    }

    /// Sends again, unchanged, every packet of spec 07 kept for this pair
    /// whose round is due, to the current address only. A round with no
    /// current address sends nothing. When a new session has become
    /// current, each kept packet's wait returns to 1 second.
    fn introduction_resends(&mut self, peer: PeerId, now: Duration) {
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        if entry.stopped {
            return;
        }
        let session = entry.pair.current_session_id();
        let fresh = session.is_some() && session != entry.session_seen;
        entry.session_seen = session;
        let current = entry.addresses.current();
        let addresses = &entry.addresses;
        let mut sends: Vec<(Vec<u8>, Address, Allowance)> = Vec::new();
        let mut round = |kept: &mut Kept| {
            if fresh {
                kept.restart_wait(now);
            }
            if kept.due(now) {
                if let Some(to) = current {
                    for pkt in &kept.packets {
                        if let Some(allowance) = addresses.allowance(&to, pkt.len(), Packet::Data, up) {
                            sends.push((pkt.clone(), to, allowance));
                        }
                    }
                }
                kept.after_round(now);
            }
        };
        if let Some(kept) = entry.intro.as_mut().and_then(|e| e.kept.as_mut()) {
            round(kept);
        }
        for retry in &mut entry.retries {
            round(&mut retry.kept);
        }
        for i in &mut self.introductions {
            if let Some(kept) = i.kept_for(peer) {
                round(kept);
            }
        }
        for (packet, to, allowance) in sends {
            self.transmit(peer, packet, to, allowance);
        }
    }

    // ----- sending

    /// Seals what spec 07 has waiting on the pair, while the pair has data
    /// credit and a current address; what still waits then counts as
    /// something to send.
    fn introduction_sends(&mut self, peer: PeerId, now: Duration) {
        // An entry and one introduction per pair: a few messages at most.
        for _ in 0..4 {
            let sealed = match self.waiting_on(peer) {
                None => return,
                Some(None) => self.seal_entry_message(peer, now),
                Some(Some(index)) => self.seal_introduction_message(peer, index, now),
            };
            if !sealed {
                break;
            }
        }
        if self.waiting_on(peer).is_some() {
            self.something_to_send(peer, now);
        }
    }

    /// What waits to be sealed on the pair: `Some(None)` for the pair's
    /// entry, `Some(Some(index))` for an introduction.
    fn waiting_on(&self, peer: PeerId) -> Option<Option<usize>> {
        let entry = self.pairs.get(&peer)?;
        if entry.stopped {
            return None;
        }
        if entry.intro.as_ref().is_some_and(|e| e.waiting_spec().is_some()) {
            return Some(None);
        }
        self.introductions
            .iter()
            .position(|i| self.runnable(i) && i.waiting().is_some_and(|(to, ..)| to == peer))
            .map(Some)
    }

    /// Where a message of this file with `len` bytes of content (per fragment
    /// if `two_frags` is true) may go now.
    fn intro_destination(&self, peer: PeerId, len: usize, two_frags: bool) -> Option<Routes> {
        let entry = self.pairs.get(&peer)?;
        let can_seal = if two_frags { entry.pair.can_seal_data_pair() } else { entry.pair.can_seal_data() };
        if entry.stopped || !can_seal {
            return None;
        }
        let routes = self.sealed_routes(peer, sealed_size(TYPE_INTRODUCTION_FIRST, len));
        routes.any().then_some(routes)
    }

    /// Seals the message the pair's entry waits to send, if it can go now.
    /// Returns whether the entry progressed.
    fn seal_entry_message(&mut self, peer: PeerId, now: Duration) -> bool {
        let Some((len, two_frags)) =
            self.pairs.get(&peer).and_then(|e| e.intro.as_ref()).and_then(Entry::waiting_spec)
        else {
            return false;
        };
        let Some(_routes) = self.intro_destination(peer, len, two_frags) else { return false };
        let needs_key = self.pairs.get(&peer).and_then(|e| e.intro.as_ref()).is_some_and(Entry::needs_key);
        if needs_key {
            let v2_role = self.pairs.get(&peer).and_then(|e| e.intro.as_ref()).and_then(Entry::is_v2_accept_pending);
            // Only now, with the message sure to be sealed, is the key made.
            let Some(e) = self.fresh_intro_key() else { return false };
            let answer = match v2_role {
                Some(Role::First) => {
                    let Some(kem_seed) = self.fresh_intro_kem_seed() else { return false };
                    let Some(r_a) = self.fresh_intro_reveal() else { return false };
                    let Some(entry) = self.pairs.get_mut(&peer) else { return false };
                    let Some(a) = entry.intro.as_ref().and_then(|i| i.answer_v2_first(e, kem_seed, r_a)) else {
                        return false;
                    };
                    a
                }
                Some(Role::Second) => {
                    let Some(encaps_m) = self.fresh_intro_encaps_m() else { return false };
                    let Some(entry) = self.pairs.get_mut(&peer) else { return false };
                    let Some(i) = entry.intro.as_mut() else { return false };
                    match i.answer_v2_second(e, encaps_m) {
                        Ok(a) => a,
                        Err(_) => {
                            let handle = i.handle;
                            i.stage = Stage::Spent;
                            i.kept = None;
                            i.reasm.clear();
                            self.mark(peer);
                            if self.persist(peer) {
                                self.notices.push_back(Notice::Spent { peer, handle });
                            }
                            return true;
                        }
                    }
                }
                None => {
                    let Some(entry) = self.pairs.get_mut(&peer) else { return false };
                    let Some(a) = entry.intro.as_ref().and_then(|i| i.answer(e)) else { return false };
                    a
                }
            };
            let Some(entry) = self.pairs.get_mut(&peer) else { return false };
            let pending = match &answer.frag1 {
                Some(frag1) => entry.pair.seal_introduction_pair(answer.typ, &answer.content, frag1, now),
                None => entry.pair.seal_introduction(answer.typ, &answer.content, now),
            };
            let Ok(pending) = pending else { return false };
            if let Some(i) = entry.intro.as_mut() {
                i.stage = answer.next;
            }
            self.mark(peer);
            // The write holds the chain advance and the new stage together.
            let Some(packets) = self.release_all(peer, pending) else { return false };
            for packet in &packets {
                let pkt_routes = self.sealed_routes(peer, packet.len());
                self.send_routes(peer, packet, pkt_routes, now);
            }
            if let Some(i) = self.pairs.get_mut(&peer).and_then(|e| e.intro.as_mut()) {
                i.kept = Some(Kept::new_many(packets, now));
            }
            self.mark(peer);
            return true;
        }
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        let Some((content, handle, role)) = entry.intro.as_ref().and_then(|i| Some((i.pending_up()?, i.handle, i.role)))
        else {
            return false;
        };
        let Ok(pending) = entry.pair.seal_introduction(intro::TYPE_PAYLOAD_UP, &content, now) else { return false };
        if let Some(i) = entry.intro.as_mut() {
            i.up_sealed();
        }
        self.mark(peer);
        // The write that seals the payload up / reveal up and clears the mark;
        // then the code and the role to the application; then the packet.
        let Some(packet) = self.release(peer, pending) else { return false };
        if let Some(code) = self.pairs.get(&peer).and_then(|e| e.intro.as_ref()).and_then(Entry::code) {
            self.notices.push_back(Notice::Code { peer, handle, code, role });
        }
        let pkt_routes = self.sealed_routes(peer, packet.len());
        self.send_routes(peer, &packet, pkt_routes, now);
        if let Some(i) = self.pairs.get_mut(&peer).and_then(|e| e.intro.as_mut()) {
            i.kept = Some(Kept::new(packet, now));
        }
        self.mark(peer);
        true
    }

    /// Seals the message introduction `index` waits to send on `peer`, if
    /// it can go now. Returns whether it was sealed.
    fn seal_introduction_message(&mut self, peer: PeerId, index: usize, now: Duration) -> bool {
        let Some((to_peer, typ, content, frag1)) = self.introductions.get(index).and_then(Introduction::waiting) else {
            return false;
        };
        if to_peer != peer {
            return false;
        }
        let (max_len, two_frags) = match &frag1 {
            Some(f1) => (content.len().max(f1.len()), true),
            None => (content.len(), false),
        };
        let Some(_routes) = self.intro_destination(peer, max_len, two_frags) else { return false };
        if let Some(other) = self.introductions[index].home.filter(|home| *home != peer) {
            self.introductions[index].home = None;
            self.mark(other);
            if !self.persist(other) {
                self.introductions[index].home = Some(other);
                return false;
            }
        }
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        let pending = match &frag1 {
            Some(f1) => entry.pair.seal_introduction_pair(typ, &content, f1, now),
            None => entry.pair.seal_introduction(typ, &content, now),
        };
        let Ok(pending) = pending else { return false };
        drop(content);
        drop(frag1);
        let complete = self.introductions[index].advance();
        self.rehome(index, peer);
        let completed = complete.then(|| self.introductions.remove(index));
        if let Some(done) = &completed {
            if let Some(home) = done.home {
                self.mark(home);
            }
            self.mark(peer);
        }
        let Some(packets) = self.release_all(peer, pending) else { return false };
        for packet in &packets {
            let pkt_routes = self.sealed_routes(peer, packet.len());
            self.send_routes(peer, packet, pkt_routes, now);
        }
        match completed {
            Some(done) => {
                if let Some(entry) = self.pairs.get_mut(&peer) {
                    entry.retries.push(FinalRetry { kept: Kept::new_many(packets, now), timer: done.timer });
                }
            }
            None => self.introductions[index].keep(peer, Kept::new_many(packets, now)),
        }
        self.mark(peer);
        true
    }

    /// A message of this file waits for the pair and cannot be sent: spec
    /// 02's something to send and spec 04's rule 3.
    fn something_to_send(&mut self, peer: PeerId, now: Duration) {
        if self.pairs.get(&peer).is_none_or(|e| e.stopped) {
            return;
        }
        // Spec 05: something to send to the pair's peer, for its Seeks.
        self.wants(peer, now);
        let Some(entry) = self.pairs.get(&peer) else { return };
        if !entry.pair.has_session() {
            self.start_handshake(peer, now);
            return;
        }
        let idle = entry.addresses.current().is_none() && entry.addresses.attempt_target().is_none();
        if let (true, Some(target)) = (idle, entry.addresses.acknowledgement_destination()) {
            self.start_attempt(peer, target, now);
        }
    }

    // ----- receiving

    /// A sealed datagram of type `0x10` to `0x13` opened from `peer`, and
    /// its receipt is stored. Types `0x10` and `0x13` are matched only
    /// against the entry this endpoint holds as an introduced endpoint, and
    /// `0x11` and `0x12` only against an introduction it started.
    fn introduction_message(&mut self, peer: PeerId, typ: u8, content: &[u8], now: Duration) {
        let Some(message) = intro::parse(typ, content) else { return };
        // An entry or introduction past its time limit is gone before
        // anything is matched against it.
        self.introduction_expiry(peer, now);
        match message {
            IntroMessage::Offer { id, commit } => {
                if !self.allow_legacy_v1_introductions {
                    return;
                }
                let has_entry = self.pairs.get(&peer).is_none_or(|e| e.intro.is_some());
                if has_entry {
                    // Dropped, not queued.
                    return;
                }
                let handle = self.new_handle();
                if let Some(entry) = self.pairs.get_mut(&peer) {
                    entry.intro = Some(Entry::new(handle, id, commit, now));
                }
                self.mark(peer);
                // Told once the new entry is stored.
                self.notify(peer, Notice::Offered { peer, handle });
            }
            IntroMessage::OfferFirstV2 { id } => {
                let has_entry = self.pairs.get(&peer).is_none_or(|e| e.intro.is_some());
                if has_entry {
                    return;
                }
                let handle = self.new_handle();
                if let Some(entry) = self.pairs.get_mut(&peer) {
                    entry.intro = Some(Entry::new_v2(handle, id, None, now));
                }
                self.mark(peer);
                self.notify(peer, Notice::Offered { peer, handle });
            }
            IntroMessage::FragV2 { kind: FragKindV2::OfferSecond, id, part, total_len, chunk } => {
                let Some(entry) = self.pairs.get_mut(&peer) else { return };
                if entry.intro.is_some() {
                    return;
                }
                let Some(full) = entry.intro_offer_reasm.push(
                    FragKindV2::OfferSecond,
                    id,
                    FragKindV2::OfferSecond,
                    id,
                    part,
                    total_len,
                    &chunk,
                ) else {
                    return;
                };
                let split = full.len() - intro::COMMIT_LEN_V2;
                let payload_a = Zeroizing::new(full[..split].to_vec());
                let commit_a: [u8; intro::COMMIT_LEN_V2] = full[split..].try_into().expect("checked");
                let handle = self.new_handle();
                if let Some(entry) = self.pairs.get_mut(&peer) {
                    entry.intro = Some(Entry::new_v2(handle, id, Some((payload_a, commit_a)), now));
                }
                self.mark(peer);
                self.notify(peer, Notice::Offered { peer, handle });
            }
            IntroMessage::FragV2 { kind: FragKindV2::Down, id, part, total_len, chunk } => {
                let Some(entry) = self.pairs.get_mut(&peer).and_then(|e| e.intro.as_mut()).filter(|e| e.id == id)
                else {
                    return;
                };
                let Some(payload_b) =
                    entry.reasm.push(FragKindV2::Down, id, FragKindV2::Down, id, part, total_len, &chunk)
                else {
                    return;
                };
                let (handle, _role) = (entry.handle, entry.role);
                let taken = entry.take_down_v2(&payload_b);
                if taken == Taken::Ignored {
                    return;
                }
                self.mark(peer);
                if taken == Taken::Fault && self.persist(peer) {
                    self.notices.push_back(Notice::Spent { peer, handle });
                }
            }
            IntroMessage::RevealDownV2 { id, r_a } => {
                let Some(entry) = self.pairs.get_mut(&peer).and_then(|e| e.intro.as_mut()).filter(|e| e.id == id)
                else {
                    return;
                };
                let (handle, role) = (entry.handle, entry.role);
                let taken = entry.take_reveal_v2(&r_a);
                if taken == Taken::Ignored {
                    return;
                }
                self.mark(peer);
                match taken {
                    Taken::Derived if role == Role::Second => {
                        if self.persist(peer)
                            && let Some(code) = self.pairs.get(&peer).and_then(|e| e.intro.as_ref()).and_then(Entry::code)
                        {
                            self.notices.push_back(Notice::Code { peer, handle, code, role });
                        }
                    }
                    Taken::Fault if self.persist(peer) => self.notices.push_back(Notice::Spent { peer, handle }),
                    _ => {}
                }
            }
            IntroMessage::Down { id, payload } => {
                let Some(entry) = self.pairs.get_mut(&peer).and_then(|e| e.intro.as_mut()).filter(|e| e.id == id)
                else {
                    return;
                };
                let (handle, role) = (entry.handle, entry.role);
                let taken = entry.take_down(&payload);
                if taken == Taken::Ignored {
                    return;
                }
                self.mark(peer);
                // The outcome is committed before anything that depends on
                // it is released. A first entry's payload up and code wait
                // for the write that seals it.
                match taken {
                    Taken::Derived if role == Role::Second => {
                        if self.persist(peer)
                            && let Some(code) = self.pairs.get(&peer).and_then(|e| e.intro.as_ref()).and_then(Entry::code)
                        {
                            self.notices.push_back(Notice::Code { peer, handle, code, role });
                        }
                    }
                    Taken::Fault if self.persist(peer) => self.notices.push_back(Notice::Spent { peer, handle }),
                    _ => {}
                }
            }
            IntroMessage::Commit { .. }
            | IntroMessage::Up { .. }
            | IntroMessage::FragV2 { kind: FragKindV2::CommitPub | FragKindV2::Up, .. }
            | IntroMessage::RevealUpV2 { .. } => {
                let Some(index) = self.introductions.iter().position(|i| i.involves(peer)) else { return };
                if !self.runnable(&self.introductions[index]) {
                    if self.introductions[index].answered_while_halted(peer, &message)
                        && let Some(home) = self.introductions[index].home
                    {
                        self.mark(home);
                    }
                    return;
                }
                if self.introductions[index].take(peer, &message) {
                    self.rehome(index, peer);
                }
            }
        }
    }

    // ----- for tests

    /// Makes the next introductions this endpoint accepts use these private
    /// keys, in order. Exists only to reproduce test vectors.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_introduction_keys_for_tests(&mut self, keys: &[[u8; 32]]) {
        self.next_keys.extend(keys.iter().copied());
    }

    /// Makes the next v2 introductions this endpoint accepts use these
    /// 64-byte ML-KEM-1024 seeds, in order.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_introduction_kem_seeds_for_tests(&mut self, seeds: &[[u8; crate::pairing::MLKEM_SEED_LEN]]) {
        self.next_kem_seeds.extend(seeds.iter().copied());
    }

    /// Makes the next v2 introductions this endpoint accepts as First use
    /// these 32-byte blinding nonces `r_A`, in order.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_introduction_reveals_for_tests(&mut self, reveals: &[[u8; intro::REVEAL_LEN]]) {
        self.next_reveals.extend(reveals.iter().copied());
    }

    /// Makes the next v2 introductions this endpoint accepts as Second use
    /// these 32-byte ML-KEM-1024 encapsulation randomness values `m`, in order.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_introduction_encaps_m_for_tests(&mut self, ms: &[[u8; crate::pairing::MLKEM_SS_LEN]]) {
        self.next_encaps_m.extend(ms.iter().copied());
    }

    /// Makes the next introduction identifiers this endpoint draws these,
    /// in order.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_introduction_ids_for_tests(&mut self, ids: &[intro::Id]) {
        self.next_ids.extend(ids.iter().copied());
    }

    /// Makes the next entry handle drawn this one, as a start with no
    /// random generator would. For tests of handle reuse.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_next_handle_for_tests(&mut self, next: u64) {
        self.next_handle = next;
    }

    /// The introductions in progress at this endpoint as the introducer:
    /// the two pairs and the two identifiers of each.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn introductions_for_tests(&self) -> Vec<(PeerId, PeerId, intro::Id, intro::Id)> {
        self.introductions.iter().map(|i| (i.first, i.second, i.id_first, i.id_second)).collect()
    }

    /// The final retries held for the pair with `peer`: the sealed bytes of
    /// each.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn final_retries_for_tests(&self, peer: PeerId) -> Vec<Vec<u8>> {
        self.pairs.get(&peer).map(|e| e.retries.iter().map(|r| r.kept.packets[0].clone()).collect()).unwrap_or_default()
    }

    /// The role of the pair's entry, before any code.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn introduction_role_for_tests(&self, peer: PeerId) -> Option<Role> {
        self.pairs.get(&peer)?.intro.as_ref().map(|e| e.role)
    }

    /// The identifier of the pair's entry.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn introduction_id_for_tests(&self, peer: PeerId) -> Option<intro::Id> {
        self.pairs.get(&peer)?.intro.as_ref().map(|e| e.id)
    }

    /// The first packet the pair's entry keeps for resending, if any.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn kept_packet_for_tests(&self, peer: PeerId) -> Option<Vec<u8>> {
        self.pairs.get(&peer)?.intro.as_ref()?.kept.as_ref().and_then(|k| k.packets.first().cloned())
    }
}

/// Prints the pairs and their address state, never key material.
impl<S: Storage> fmt::Debug for Endpoint<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (peer, entry) in &self.pairs {
            map.entry(peer, &(&entry.pair, &entry.addresses, entry.stopped));
        }
        map.finish()
    }
}
