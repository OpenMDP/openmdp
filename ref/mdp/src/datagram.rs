//! Datagrams and wire tags, spec 03.
//!
//! [`SealedState`] is one pair's sealed chains: it seals datagrams that can
//! wait in transit and opens the peer's, keeping the two ends inside each
//! other's windows. [`SessionSend`] and [`SessionRecv`] seal and open the
//! datagrams of one live session. Only the handshake module creates any of
//! the three, the sessions from the secrets of a completed handshake, and
//! only it uses them: an endpoint works with a pair through
//! [`crate::handshake::Pair`], which owns the sealed state and the sessions
//! together. Nothing outside this crate can make a [`SealedState`], so no
//! handshake type is sealed and no sealed chain runs except under the rules
//! of spec 02.
//!
//! Nothing here performs I/O. The spec requires state to be written to
//! durable storage before a datagram is sealed and before an opened one is
//! acted on. [`SealedState::seal`] therefore returns a [`PendingSeal`] and
//! [`SealedState::open`] a [`PendingOpen`]: take [`SealedState::to_bytes`],
//! store it, then hand that [`Snapshot`] to `persisted`. Only then is the
//! packet encrypted, or the content parsed.
//!
//! # What the caller's storage must do
//!
//! This module cannot see storage, so these rules of the spec are the
//! caller's to keep:
//!
//! - Replace the stored state atomically, in the order the snapshots were
//!   taken. Never replace a newer state with an older one.
//! - Restore (with [`crate::handshake::Pair::from_bytes`]) only the latest
//!   stored state, with exclusive ownership, when no other state of the
//!   pair exists. Two states restored from one snapshot seal different
//!   plaintexts under one key.
//! - Never restore a state the platform reports as copied or rolled back,
//!   and keep it out of backups and device transfers.
//! - Make superseded stored states unreadable, and drop a [`Snapshot`] as
//!   soon as it is written: it holds every key the state held.
//! - Complete the write for an opened datagram before sending anything that
//!   reflects it, session datagrams included.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use poly1305::Poly1305;
use poly1305::universal_hash::UniversalHash;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::kdf::{self, KEY_LEN};
use crate::pairing::{PairRecord, Side};

/// The window size `W`.
pub const W: u64 = 64;
/// Smallest packet: tag, the 7-byte plaintext header and the AEAD tag.
pub const MIN_PACKET: usize = 31;
/// Largest packet.
pub const MAX_PACKET: usize = 1200;
/// Largest content of one datagram.
pub const MAX_CONTENT: usize = MAX_PACKET - MIN_PACKET;
/// Length of a v1 handshake message carried as content.
pub const HANDSHAKE_LEN: usize = 48;
/// Length of a v2 PQNoise handshake message (`32 + 1568 + 16`).
pub const HANDSHAKE_V2_LEN: usize = 1616;
/// Byte length of each half of a v2 PQNoise handshake message.
pub const HANDSHAKE_V2_HALF: usize = HANDSHAKE_V2_LEN / 2;
/// Content length of a v2 handshake fragment (`part (1) || half (808)`).
pub const HANDSHAKE_V2_FRAG_LEN: usize = 1 + HANDSHAKE_V2_HALF;
/// Packet size of one v2 handshake fragment (`31 + 809 = 840` bytes).
pub const HANDSHAKE_V2_PACKET: usize = MIN_PACKET + HANDSHAKE_V2_FRAG_LEN;

const TAG_LEN: usize = 8;
/// Version of the private v1 storage format written by `to_bytes`.
const STATE_FORMAT: u8 = 1;
/// Version of the private v2 storage format written by `to_bytes`.
const STATE_FORMAT_V2: u8 = 2;
const HEADER_LEN: usize = 7;
/// The last legal sealed counter, `2^32 - 2`.
const LAST_SEALED: u64 = (1 << 32) - 2;
/// The last legal session counter, `2^32 - 1`.
const LAST_SESSION: u64 = (1 << 32) - 1;

const TYPE_BARE: u8 = 0x00;
/// Plaintext type of application data.
pub const TYPE_DATA: u8 = 0x01;
const TYPE_HANDSHAKE_1: u8 = 0x02;
const TYPE_HANDSHAKE_2: u8 = 0x03;
/// Plaintext type of a path challenge (spec 04). Session datagrams only.
pub const TYPE_PATH_CHALLENGE: u8 = 0x04;
/// Plaintext type of a path response (spec 04). Session datagrams only.
pub const TYPE_PATH_RESPONSE: u8 = 0x05;
/// The first of the four introduction types of spec 07, `0x10` (offer).
/// Sealed datagrams only.
pub const TYPE_INTRODUCTION_FIRST: u8 = 0x10;
/// The last of the four introduction types of spec 07, `0x13` (payload
/// down). Sealed datagrams only.
pub const TYPE_INTRODUCTION_LAST: u8 = 0x13;

/// Plaintext type of a Register (spec 05). Session datagrams only.
pub const TYPE_REGISTER: u8 = 0x06;
/// Plaintext type of a Seek (spec 05). Session datagrams only.
pub const TYPE_SEEK: u8 = 0x07;
/// Plaintext type of a Meet (spec 05). Session datagrams only.
pub const TYPE_MEET: u8 = 0x08;
/// Plaintext type of a Forward (spec 05). Session datagrams only.
pub const TYPE_FORWARD: u8 = 0x09;
/// Plaintext type of a Deposit (spec 05). Session datagrams only.
pub const TYPE_DEPOSIT: u8 = 0x0A;
/// Plaintext type of a Deliver (spec 05). Session datagrams only, and the
/// one packet spec 06's floor does not cover.
pub const TYPE_DELIVER: u8 = 0x0B;

/// Spec 06, "Padding": every packet an endpoint makes, other than a
/// Deliver, is at least this many bytes. No build can change it.
pub const FLOOR: usize = 139;

/// Whether `typ` is one of the introduction types `0x10` to `0x13`.
pub(crate) fn is_introduction_type(typ: u8) -> bool {
    (TYPE_INTRODUCTION_FIRST..=TYPE_INTRODUCTION_LAST).contains(&typ)
}

/// Whether `typ` is one of the six types of spec 05, `0x06` to `0x0B`.
pub(crate) fn is_rendezvous_type(typ: u8) -> bool {
    (TYPE_REGISTER..=TYPE_DELIVER).contains(&typ)
}

/// Spec 06, "Padding", rule 2: the two types that may carry padding above
/// the floor, application data and a Register.
fn optional_padding_allowed(typ: u8) -> bool {
    typ == TYPE_DATA || typ == TYPE_REGISTER
}

/// The padding a packet of type `typ` with `content_len` bytes of content
/// carries when `optional` bytes of optional padding are asked for (spec
/// 06, "Padding"): rule 1 pads a packet that would be shorter than
/// [`FLOOR`] to exactly [`FLOOR`]; rule 2 allows optional padding only for
/// application data and a Register; rule 4 leaves a Deliver unpadded.
/// Refused with [`SealError::Padding`] for optional padding on any other
/// type, and with [`SealError::TooLong`] when the packet would not fit.
pub fn padding(typ: u8, content_len: usize, optional: usize) -> Result<usize, SealError> {
    if optional != 0 && !optional_padding_allowed(typ) {
        return Err(SealError::Padding);
    }
    let base = MIN_PACKET
        .checked_add(content_len)
        .and_then(|l| l.checked_add(optional))
        .ok_or(SealError::TooLong)?;
    if content_len > MAX_CONTENT || base > MAX_PACKET {
        return Err(SealError::TooLong);
    }
    let total = if typ == TYPE_DELIVER { base } else { base.max(FLOOR) };
    Ok(total - MIN_PACKET - content_len)
}

/// The size of the packet that sealing `content_len` bytes of type `typ`
/// with `optional` bytes of optional padding makes, under spec 06.
pub fn packet_len(typ: u8, content_len: usize, optional: usize) -> Result<usize, SealError> {
    // The checked padding first: once it is known, the sum is at most 1200.
    let pad = padding(typ, content_len, optional)?;
    Ok(MIN_PACKET + content_len + pad)
}

/// A chain key or a one-use sealed key. It lives in one heap allocation
/// from the moment it is derived until it is erased, so that handing it on
/// moves a pointer and leaves no copy of the key behind.
type ChainKey = Box<Zeroizing<[u8; KEY_LEN]>>;
/// A session key or session tag key, kept the same way: moving a session
/// (into a slot, out of a pending response) moves pointers, and the one
/// copy of each key is erased when the session is dropped.
type Secret = ChainKey;
type Tag = [u8; TAG_LEN];

fn blank_key() -> ChainKey {
    Box::new(Zeroizing::new([0u8; KEY_LEN]))
}

/// Gives every [`SealedState`] in this process a different number, so a
/// snapshot of one state cannot release a result of another.
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

fn new_instance() -> u64 {
    NEXT_INSTANCE
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
        .expect("sealed-state instance numbers exhausted")
}

/// The bytes of a [`SealedState`] at one moment, from
/// [`SealedState::to_bytes`]. It dereferences to the bytes to store, and
/// remembers which state it was taken from and after how many changes.
pub struct Snapshot {
    bytes: Zeroizing<Vec<u8>>,
    instance: u64,
    generation: u64,
}

impl Snapshot {
    /// A snapshot whose bytes hold more than the sealed state: the pair
    /// state of the handshake module, which numbers its changes with the
    /// generation of the sealed state inside it.
    pub(crate) fn wrap(bytes: Zeroizing<Vec<u8>>, inner: &Snapshot) -> Self {
        Self { bytes, instance: inner.instance, generation: inner.generation }
    }

    /// The state this snapshot was taken from.
    pub(crate) fn instance(&self) -> u64 {
        self.instance
    }

    /// The last change this snapshot contains.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
}

impl core::ops::Deref for Snapshot {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A datagram that has been given its counter and is not yet encrypted.
///
/// It is encrypted and released only by a [`Snapshot`] of the same state
/// taken after the seal that produced it. That rules out releasing a packet
/// with no snapshot at all, or with bytes taken before the seal, and it
/// means a key has encrypted nothing until the state that has moved past it
/// is in the caller's hands. It cannot show that the snapshot was written:
/// see the module documentation.
///
/// Dropping it erases the key and the plaintext; the counter stays used.
#[must_use = "store a snapshot of the state, then call `persisted` with it"]
pub struct PendingSeal {
    tag: Tag,
    key: ChainKey,
    plaintext: Zeroizing<Vec<u8>>,
    instance: u64,
    generation: u64,
    version: u8,
}

impl PendingSeal {
    /// Call once `stored` has been written to durable storage. Returns the
    /// packet, or gives `self` back if `stored` belongs to another state or
    /// was taken before this seal.
    pub fn persisted(self, stored: &Snapshot) -> Result<Vec<u8>, Self> {
        self.release_stored(stored.instance, stored.generation)
    }

    /// The same release, for an owner that has already been shown a
    /// snapshot of state `instance` containing change `generation`.
    pub(crate) fn release_stored(self, instance: u64, generation: u64) -> Result<Vec<u8>, Self> {
        if self.instance == instance && generation >= self.generation {
            Ok(aead_seal_packet(self.version, &self.key, &[0u8; 12], &self.tag, &self.plaintext))
        } else {
            Err(self)
        }
    }
}

impl core::fmt::Debug for PendingSeal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PendingSeal(generation {})", self.generation)
    }
}

/// A sealed datagram that has opened and whose content is not yet parsed.
///
/// The content is handed over only by a [`Snapshot`] of the same state
/// taken after the open. Dropping it erases the plaintext; the datagram
/// stays consumed.
#[must_use = "store a snapshot of the state, then call `persisted` with it"]
pub struct PendingOpen {
    plaintext: Zeroizing<Vec<u8>>,
    kind: Kind,
    /// The sealed counter the datagram was opened at.
    counter: u64,
    instance: u64,
    generation: u64,
}

impl PendingOpen {
    /// Call once `stored` has been written to durable storage. Returns the
    /// content, or gives `self` back if `stored` belongs to another state
    /// or was taken before this open.
    pub fn persisted(self, stored: &Snapshot) -> Result<Content, Self> {
        self.release_stored(stored.instance, stored.generation).map(|(_, content)| content)
    }

    /// The same release, for an owner that has already been shown a
    /// snapshot of state `instance` containing change `generation`. Also
    /// returns the sealed counter the datagram was opened at.
    pub(crate) fn release_stored(self, instance: u64, generation: u64) -> Result<(u64, Content), Self> {
        if self.instance == instance && generation >= self.generation {
            Ok((self.counter, content_of(&self.plaintext, self.kind)))
        } else {
            Err(self)
        }
    }
}

impl PendingOpen {
    /// Whether the plaintext is malformed (spec 03, plaintext step 2).
    pub(crate) fn malformed(&self) -> bool {
        self.kind == Kind::Malformed
    }

    /// Whether the datagram carries a handshake message 1.
    pub(crate) fn is_message1(&self) -> bool {
        matches!(self.kind, Kind::Handshake1 | Kind::Handshake1Frag)
    }

    /// Whether the datagram carries a handshake message 2.
    pub(crate) fn is_message2(&self) -> bool {
        matches!(self.kind, Kind::Handshake2 | Kind::Handshake2Frag)
    }

    /// Whether the datagram carries type `0x04` or `0x05`, which spec 04
    /// allows in session datagrams only. Spec 03 ignores its content.
    pub(crate) fn is_sealed_path(&self) -> bool {
        self.kind == Kind::SealedPath
    }
}

impl core::fmt::Debug for PendingOpen {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PendingOpen(generation {})", self.generation)
    }
}

/// A session datagram that has opened and whose content is not yet parsed.
///
/// It holds the `ack` the datagram carried, what kind of plaintext it is,
/// and the plaintext itself, which is erased when this is dropped. The
/// handshake module applies the `ack`, and takes the content out only once
/// a snapshot that contains any rise of `a` has been presented to it.
#[must_use = "apply the `ack`, store the state if `a` rose, then take the content"]
pub struct SessionOpen {
    plaintext: Zeroizing<Vec<u8>>,
    kind: Kind,
    ack: u32,
    /// Whether the datagram's counter is the highest opened in its session
    /// so far (spec 04, "When an attempt starts", rule 1).
    newest: bool,
    /// The session counter the datagram opened at.
    counter: u64,
}

impl SessionOpen {
    /// The `ack` the datagram carried.
    pub fn ack(&self) -> u32 {
        self.ack
    }

    /// Whether the plaintext is malformed (spec 03, plaintext step 2).
    pub fn malformed(&self) -> bool {
        self.kind == Kind::Malformed
    }

    /// Whether opening this datagram adds to an acknowledgement debt.
    pub fn adds_debt(&self) -> bool {
        self.kind.adds_debt()
    }

    /// Whether the datagram's counter is the highest opened in its session
    /// so far.
    pub fn newest(&self) -> bool {
        self.newest
    }

    /// The session counter the datagram opened at (spec 05: a holder
    /// accepts a Register only above every counter of a Register it has
    /// accepted in that session).
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Parses the rest of the plaintext: the part of the receiver's rules
    /// that comes after the write.
    pub(crate) fn content(self) -> Content {
        content_of(&self.plaintext, self.kind)
    }

    /// [`Self::content`], for tests of this module through its public items.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn content_for_tests(self) -> Content {
        self.content()
    }
}

/// Prints the kind, never the plaintext.
impl core::fmt::Debug for SessionOpen {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SessionOpen({:?}, ack {})", self.kind, self.ack)
    }
}

/// What a datagram carries, after the receiver's parsing rules.
#[derive(Clone, PartialEq, Eq)]
pub enum Content {
    /// Malformed plaintext. Its tag is consumed and its `ack` applied;
    /// nothing else happens.
    Malformed,
    /// A bare acknowledgement.
    Bare,
    /// A well-formed datagram whose content is ignored: a reserved type, a
    /// handshake type inside a session datagram, or a path challenge or
    /// path response inside a sealed datagram.
    Ignored,
    /// Application data. Erased when dropped.
    Data(Zeroizing<Vec<u8>>),
    /// Handshake message 1, from a v1 sealed datagram.
    Handshake1([u8; HANDSHAKE_LEN]),
    /// Handshake message 2, from a v1 sealed datagram.
    Handshake2([u8; HANDSHAKE_LEN]),
    /// One half (`part` = 0 or 1) of a v2 PQNoise handshake message 1.
    Handshake1Frag {
        /// Fragment index: `0` or `1`.
        part: u8,
        /// The 808-byte half.
        data: Box<[u8; HANDSHAKE_V2_HALF]>,
    },
    /// One half (`part` = 0 or 1) of a v2 PQNoise handshake message 2.
    Handshake2Frag {
        /// Fragment index: `0` or `1`.
        part: u8,
        /// The 808-byte half.
        data: Box<[u8; HANDSHAKE_V2_HALF]>,
    },
    /// A path challenge ([`TYPE_PATH_CHALLENGE`]) or a path response
    /// ([`TYPE_PATH_RESPONSE`]), from a session datagram, for spec 04. The
    /// content is whatever the datagram carried: spec 04's length rules are
    /// applied there and do not change what is malformed. Erased when
    /// dropped.
    Path {
        /// The plaintext type, `0x04` or `0x05`.
        typ: u8,
        /// The content, of any length.
        content: Zeroizing<Vec<u8>>,
    },
    /// An introduction message (types `0x10` to `0x13`), from a sealed
    /// datagram, for spec 07. The content is whatever the datagram carried:
    /// spec 07's length rules are applied there and do not change what is
    /// malformed. In a session datagram these types are [`Content::Ignored`].
    /// Erased when dropped.
    Introduction {
        /// The plaintext type, `0x10` to `0x13`.
        typ: u8,
        /// The content, of any length.
        content: Zeroizing<Vec<u8>>,
    },
    /// A message of spec 05 (types `0x06` to `0x0B`), from a session
    /// datagram. The content is whatever the datagram carried: spec 05's
    /// length rules are applied there and do not change what is
    /// malformed. In a sealed datagram these types are [`Content::Ignored`].
    /// Erased when dropped.
    Rendezvous {
        /// The plaintext type, `0x06` to `0x0B`.
        typ: u8,
        /// The content, of any length.
        content: Zeroizing<Vec<u8>>,
    },
}

/// Prints the kind and the length of application data, never the data.
impl core::fmt::Debug for Content {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Content::Malformed => f.write_str("Malformed"),
            Content::Bare => f.write_str("Bare"),
            Content::Ignored => f.write_str("Ignored"),
            Content::Data(d) => write!(f, "Data({} bytes)", d.len()),
            Content::Handshake1(_) => f.write_str("Handshake1"),
            Content::Handshake2(_) => f.write_str("Handshake2"),
            Content::Handshake1Frag { part, .. } => write!(f, "Handshake1Frag({part})"),
            Content::Handshake2Frag { part, .. } => write!(f, "Handshake2Frag({part})"),
            Content::Path { typ, content } => write!(f, "Path(type {typ:#04x}, {} bytes)", content.len()),
            Content::Introduction { typ, content } => {
                write!(f, "Introduction(type {typ:#04x}, {} bytes)", content.len())
            }
            Content::Rendezvous { typ, content } => write!(f, "Rendezvous(type {typ:#04x}, {} bytes)", content.len()),
        }
    }
}

impl Content {
    /// Whether opening this datagram adds to an acknowledgement debt.
    pub fn adds_debt(&self) -> bool {
        !matches!(self, Content::Malformed | Content::Bare)
    }
}

/// What to seal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outgoing<'a> {
    /// Application data.
    Data(&'a [u8]),
    /// Handshake message 1. Sealed datagrams only.
    Handshake1(&'a [u8; HANDSHAKE_LEN]),
    /// Handshake message 2. Sealed datagrams only.
    Handshake2(&'a [u8; HANDSHAKE_LEN]),
    /// An introduction message of spec 07: a type from `0x10` to `0x13`
    /// and its content. Sealed datagrams only, under the data limit.
    Introduction(u8, &'a [u8]),
}

/// Prints the kind and the length of application data, never the data.
impl core::fmt::Debug for Outgoing<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Outgoing::Data(d) => write!(f, "Data({} bytes)", d.len()),
            Outgoing::Handshake1(_) => f.write_str("Handshake1"),
            Outgoing::Handshake2(_) => f.write_str("Handshake2"),
            Outgoing::Introduction(typ, c) => write!(f, "Introduction(type {typ:#04x}, {} bytes)", c.len()),
        }
    }
}

/// Why a datagram could not be sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The window does not allow this kind of datagram now.
    NoCredit,
    /// The direction has used its last counter.
    Exhausted,
    /// Content and padding do not fit in one packet.
    TooLong,
    /// A bare acknowledgement is sealed only when one is owed.
    NotOwed,
    /// Handshake messages are not carried in session datagrams.
    NotInSession,
    /// [`Outgoing::Introduction`] was given a type outside `0x10` to `0x13`.
    NotIntroduction,
    /// Optional padding was asked for a type that may carry none (spec 06,
    /// "Padding", rule 2: only application data and a Register).
    Padding,
}

impl core::fmt::Display for SealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SealError::NoCredit => "no credit for this datagram",
            SealError::Exhausted => "the direction has used its last counter",
            SealError::TooLong => "content and padding exceed one packet",
            SealError::NotOwed => "no acknowledgement is owed",
            SealError::NotInSession => "handshake messages are sealed datagrams only",
            SealError::NotIntroduction => "not an introduction type",
            SealError::Padding => "only application data and a Register carry padding above the floor",
        })
    }
}

impl std::error::Error for SealError {}

fn encode_plaintext(typ: u8, ack: u32, content: &[u8], pad: usize) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let len = HEADER_LEN
        .checked_add(content.len())
        .and_then(|l| l.checked_add(pad))
        .ok_or(SealError::TooLong)?;
    if content.len() > MAX_CONTENT || len > MAX_PACKET - TAG_LEN - 16 {
        return Err(SealError::TooLong);
    }
    let mut pt = Zeroizing::new(Vec::with_capacity(len));
    pt.push(typ);
    pt.extend_from_slice(&ack.to_be_bytes());
    pt.extend_from_slice(&(content.len() as u16).to_be_bytes());
    pt.extend_from_slice(content);
    pt.resize(len, 0);
    Ok(pt)
}

fn outgoing_parts<'a>(out: &Outgoing<'a>) -> (u8, &'a [u8]) {
    match *out {
        Outgoing::Data(d) => (TYPE_DATA, d),
        Outgoing::Handshake1(m) => (TYPE_HANDSHAKE_1, &m[..]),
        Outgoing::Handshake2(m) => (TYPE_HANDSHAKE_2, &m[..]),
        Outgoing::Introduction(typ, c) => (typ, c),
    }
}

/// What an opened plaintext is, decided without copying its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Malformed,
    Bare,
    Ignored,
    Data,
    Handshake1,
    Handshake2,
    Handshake1Frag,
    Handshake2Frag,
    /// Type `0x04` or `0x05` in a session datagram: delivered to spec 04.
    Path(u8),
    /// Type `0x04` or `0x05` in a sealed datagram: ignored, and known as
    /// such so that spec 04 can leave its source out of address processing.
    SealedPath,
    /// Type `0x10` to `0x13` in a sealed datagram: delivered to spec 07.
    Introduction(u8),
    /// Type `0x06` to `0x0B` in a session datagram: delivered to spec 05.
    Rendezvous(u8),
}

impl Kind {
    fn adds_debt(self) -> bool {
        !matches!(self, Kind::Malformed | Kind::Bare)
    }
}

/// Reads `ack` and classifies an opened plaintext: the part of the
/// receiver's rules that comes before the commit. `plaintext` is at least
/// [`HEADER_LEN`] bytes because a packet is at least [`MIN_PACKET`].
fn classify_v(plaintext: &[u8], sealed: bool, version: u8) -> (u32, Kind) {
    let typ = plaintext[0];
    let ack = u32::from_be_bytes([plaintext[1], plaintext[2], plaintext[3], plaintext[4]]);
    let length = u16::from_be_bytes([plaintext[5], plaintext[6]]) as usize;
    let body = &plaintext[HEADER_LEN..];
    if length > body.len() || body[length..].iter().any(|&b| b != 0) {
        return (ack, Kind::Malformed);
    }
    let kind = match typ {
        TYPE_BARE if length == 0 => Kind::Bare,
        TYPE_BARE => Kind::Malformed,
        TYPE_DATA => Kind::Data,
        TYPE_HANDSHAKE_1 | TYPE_HANDSHAKE_2 if version == 1 && length != HANDSHAKE_LEN => Kind::Malformed,
        TYPE_HANDSHAKE_1 | TYPE_HANDSHAKE_2 if version >= 2 && (length != HANDSHAKE_V2_FRAG_LEN || body[0] > 1) => {
            Kind::Malformed
        }
        TYPE_HANDSHAKE_1 if sealed && version == 1 => Kind::Handshake1,
        TYPE_HANDSHAKE_2 if sealed && version == 1 => Kind::Handshake2,
        TYPE_HANDSHAKE_1 if sealed && version >= 2 => Kind::Handshake1Frag,
        TYPE_HANDSHAKE_2 if sealed && version >= 2 => Kind::Handshake2Frag,
        TYPE_PATH_CHALLENGE | TYPE_PATH_RESPONSE if sealed => Kind::SealedPath,
        TYPE_PATH_CHALLENGE | TYPE_PATH_RESPONSE => Kind::Path(typ),
        // Spec 03, plaintext step 5: to spec 07 from a sealed datagram,
        // ignored in a session datagram.
        t if is_introduction_type(t) && sealed => Kind::Introduction(t),
        // Spec 05: to spec 05 from a session datagram, ignored in a sealed
        // datagram.
        t if is_rendezvous_type(t) && !sealed => Kind::Rendezvous(t),
        _ => Kind::Ignored,
    };
    (ack, kind)
}

/// Takes the content out of a plaintext that [`classify`] gave `kind`: the
/// part of the receiver's rules that comes after the commit.
fn content_of(plaintext: &[u8], kind: Kind) -> Content {
    let length = u16::from_be_bytes([plaintext[5], plaintext[6]]) as usize;
    let handshake = || -> [u8; HANDSHAKE_LEN] {
        plaintext[HEADER_LEN..HEADER_LEN + HANDSHAKE_LEN].try_into().expect("length checked by classify")
    };
    let frag = || -> (u8, Box<[u8; HANDSHAKE_V2_HALF]>) {
        let part = plaintext[HEADER_LEN];
        let mut data = Box::new([0u8; HANDSHAKE_V2_HALF]);
        data.copy_from_slice(&plaintext[HEADER_LEN + 1..HEADER_LEN + 1 + HANDSHAKE_V2_HALF]);
        (part, data)
    };
    match kind {
        Kind::Malformed => Content::Malformed,
        Kind::Bare => Content::Bare,
        Kind::Ignored | Kind::SealedPath => Content::Ignored,
        Kind::Path(typ) => {
            Content::Path { typ, content: Zeroizing::new(plaintext[HEADER_LEN..HEADER_LEN + length].to_vec()) }
        }
        Kind::Introduction(typ) => Content::Introduction {
            typ,
            content: Zeroizing::new(plaintext[HEADER_LEN..HEADER_LEN + length].to_vec()),
        },
        Kind::Rendezvous(typ) => Content::Rendezvous {
            typ,
            content: Zeroizing::new(plaintext[HEADER_LEN..HEADER_LEN + length].to_vec()),
        },
        Kind::Data => Content::Data(Zeroizing::new(plaintext[HEADER_LEN..HEADER_LEN + length].to_vec())),
        Kind::Handshake1 => Content::Handshake1(handshake()),
        Kind::Handshake2 => Content::Handshake2(handshake()),
        Kind::Handshake1Frag => {
            let (part, data) = frag();
            Content::Handshake1Frag { part, data }
        }
        Kind::Handshake2Frag => {
            let (part, data) = frag();
            Content::Handshake2Frag { part, data }
        }
    }
}

/// [`classify_v`], then [`content_of`], for tests of the parsing rules.
#[cfg(test)]
fn parse(plaintext: &[u8], sealed: bool) -> (u32, Content) {
    let (ack, kind) = classify_v(plaintext, sealed, 1);
    (ack, content_of(plaintext, kind))
}

fn aead_seal(key: &[u8; KEY_LEN], nonce: &[u8; 12], tag: &Tag, plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let sealed = cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad: tag })
        .expect("plaintext is far below the AEAD limit");
    let mut packet = Vec::with_capacity(TAG_LEN + sealed.len());
    packet.extend_from_slice(tag);
    packet.extend_from_slice(&sealed);
    packet
}

/// Computes the RFC 8439 Poly1305 authentication tag over `(ad, ciphertext)`
/// using the ChaCha20 block-0 one-time key, zeroizing all secret temporaries.
fn poly1305_tag(key: &[u8; KEY_LEN], nonce: &[u8; 12], ad: &[u8], ct: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut block0 = Zeroizing::new([0u8; 64]);
    let mut c = ChaCha20::new(key.into(), nonce.into());
    c.apply_keystream(&mut block0[..]);
    let mut otk = Zeroizing::new([0u8; 32]);
    otk.copy_from_slice(&block0[..32]);
    drop(block0);

    let mut mac = Poly1305::new((&*otk).into());
    let zeros = [0u8; 16];
    mac.update_padded(ad);
    mac.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    mac.update_padded(&lens);
    let _ = zeros;
    let out = mac.finalize();
    let mut tag = Zeroizing::new([0u8; 16]);
    tag.copy_from_slice(out.as_slice());
    tag
}

/// Computes the 16-byte CTX key-committing tag (Chan & Rogaway, CRYPTO 2022)
/// binding `key`, `nonce`, `ad`, and `t_poly` under zeroizing BLAKE2b-512.
fn ctx_commit_tag(key: &[u8; KEY_LEN], nonce: &[u8; 12], ad: &[u8], t_poly: &[u8; 16]) -> [u8; 16] {
    let ad_len = (ad.len() as u64).to_be_bytes();
    let h = kdf::hash2_parts(&[b"mdp2 aead ctx\x00", key, nonce, &ad_len, ad, t_poly]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&h[..16]);
    tag
}

/// Version 2 key-committing AEAD seal (CTX over ChaCha20-Poly1305 + BLAKE2b-512).
/// Returns `ciphertext || commit_tag (16)` with zero wire overhead.
pub(crate) fn aead_seal_v2(key: &[u8; KEY_LEN], nonce: &[u8; 12], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    let mut c = ChaCha20::new(key.into(), nonce.into());
    c.seek(64u32);
    c.apply_keystream(&mut out);
    let t_poly = poly1305_tag(key, nonce, ad, &out);
    let t_commit = ctx_commit_tag(key, nonce, ad, &t_poly);
    out.extend_from_slice(&t_commit);
    out
}

/// [`aead_seal_v2`], for known-answer vector tests.
#[cfg(any(test, feature = "test-vectors"))]
pub fn aead_seal_v2_for_tests(key: &[u8; KEY_LEN], nonce: &[u8; 12], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    aead_seal_v2(key, nonce, ad, plaintext)
}

/// One step of the v2 BLAKE2b-512 seal chain: returns `(tag, key, next_ck)`.
#[cfg(any(test, feature = "test-vectors"))]
pub fn chain_step_v2_for_tests(ck: &[u8; KEY_LEN]) -> (Tag, [u8; KEY_LEN], [u8; KEY_LEN]) {
    let mut tag = [0u8; TAG_LEN];
    let mut key = [0u8; KEY_LEN];
    seal_tag_key_v(2, ck, &mut tag, &mut key);
    let next = chain_next_v(2, ck);
    (tag, key, **next)
}

/// Version 2 key-committing AEAD open (CTX over ChaCha20-Poly1305 + BLAKE2b-512).
/// Rejects any ciphertext forged for another key, nonce, or associated data.
pub(crate) fn aead_open_v2(
    key: &[u8; KEY_LEN],
    nonce: &[u8; 12],
    ad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if sealed.len() < 16 {
        return None;
    }
    let (ct, recv_tag) = sealed.split_at(sealed.len() - 16);
    let t_poly = poly1305_tag(key, nonce, ad, ct);
    let expected = ctx_commit_tag(key, nonce, ad, &t_poly);
    if !bool::from(expected.ct_eq(recv_tag)) {
        return None;
    }
    let mut pt = Zeroizing::new(ct.to_vec());
    let mut c = ChaCha20::new(key.into(), nonce.into());
    c.seek(64u32);
    c.apply_keystream(&mut pt);
    Some(pt)
}

fn aead_seal_packet(version: u8, key: &[u8; KEY_LEN], nonce: &[u8; 12], tag: &Tag, plaintext: &[u8]) -> Vec<u8> {
    if version == 1 {
        aead_seal(key, nonce, tag, plaintext)
    } else {
        let sealed = aead_seal_v2(key, nonce, tag, plaintext);
        let mut packet = Vec::with_capacity(TAG_LEN + sealed.len());
        packet.extend_from_slice(tag);
        packet.extend_from_slice(&sealed);
        packet
    }
}

/// What a trial open found ([`SealedState::trial`], [`SessionRecv::trial`]):
/// the receive state (`instance`), the counter whose entry opened the
/// packet, and the plaintext the AEAD verified. Given back to the open of
/// the same packet, so that a packet that opens is verified once.
pub(crate) struct Tried {
    instance: u64,
    counter: u64,
    plaintext: Zeroizing<Vec<u8>>,
}

#[cfg(any(test, feature = "test-vectors"))]
thread_local! {
    static AEAD_OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The number of AEAD verifications of received packets made on this
/// thread, trials included. For tests of what a packet costs.
#[cfg(any(test, feature = "test-vectors"))]
pub fn aead_opens_for_tests() -> u64 {
    AEAD_OPENS.with(|n| n.get())
}

fn aead_open_packet(version: u8, key: &[u8; KEY_LEN], nonce: &[u8; 12], packet: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    #[cfg(any(test, feature = "test-vectors"))]
    AEAD_OPENS.with(|n| n.set(n.get() + 1));
    if version == 1 {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: &packet[TAG_LEN..], aad: &packet[..TAG_LEN] })
            .ok()
            .map(Zeroizing::new)
    } else {
        aead_open_v2(key, nonce, &packet[..TAG_LEN], &packet[TAG_LEN..])
    }
}

fn length_ok(packet: &[u8]) -> bool {
    (MIN_PACKET..=MAX_PACKET).contains(&packet.len())
}

/// Compares two wire tags without stopping at the first difference.
fn tag_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

// ---------------------------------------------------------------------
// Sealed chain

/// `ck[n+1]` from `ck[n]`. Called only when counter `n + 1` is legal.
fn chain_next_v(version: u8, ck: &[u8; KEY_LEN]) -> ChainKey {
    let mut next = blank_key();
    if version == 1 {
        kdf::kdf(ck, "mdp1 seal next", b"", &mut next[..]);
    } else {
        kdf::kdf2(ck, "mdp2 seal next", b"", &mut next[..]);
    }
    next
}

/// `tag[n]` and `key[n]` from `ck[n]`, written where they will be kept.
#[cfg(test)]
fn seal_tag_key(ck: &[u8; KEY_LEN], tag: &mut Tag, key: &mut [u8; KEY_LEN]) {
    seal_tag_key_v(1, ck, tag, key);
}

fn seal_tag_key_v(version: u8, ck: &[u8; KEY_LEN], tag: &mut Tag, key: &mut [u8; KEY_LEN]) {
    if version == 1 {
        kdf::kdf(ck, "mdp1 seal tag", b"", tag);
        kdf::kdf(ck, "mdp1 seal key", b"", key);
    } else {
        kdf::kdf2(ck, "mdp2 seal tag", b"", tag);
        kdf::kdf2(ck, "mdp2 seal key", b"", key);
    }
}

/// One counter the receiver can still accept. Always held in a `Box`, so
/// that the map moves a pointer and never copies the key, and erased, tag
/// included, when dropped.
struct Entry {
    tag: Tag,
    key: [u8; KEY_LEN],
}

impl Entry {
    fn blank() -> Box<Self> {
        Box::new(Self { tag: [0u8; TAG_LEN], key: [0u8; KEY_LEN] })
    }

    /// The entry of the counter whose chain key is `ck`, derived in place.
    fn derive(version: u8, ck: &[u8; KEY_LEN]) -> Box<Self> {
        let mut entry = Self::blank();
        let Entry { tag, key } = &mut *entry;
        seal_tag_key_v(version, ck, tag, key);
        entry
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.tag.zeroize();
        self.key.zeroize();
    }
}

/// Result of offering a packet to a receiver.
#[derive(Debug)]
pub enum Received<T> {
    /// No entry matched, the packet failed to open, or its length was out
    /// of range. Nothing changed and nothing is to be sent.
    Dropped,
    /// The packet opened and its tag is consumed.
    Opened(T),
}

/// One pair's sealed chains, both directions.
pub struct SealedState {
    /// Pair protocol version (`1` or `2`).
    version: u8,
    /// Next counter to seal.
    n: u64,
    /// Chain key at `n`; `None` once the last counter is used.
    send_ck: Option<ChainKey>,
    /// Largest valid `ack` received.
    a: u64,
    /// One more than the highest counter opened.
    h: u64,
    /// First receive counter not yet derived.
    top: u64,
    /// Chain key at `top`; `None` once the last counter is derived.
    recv_ck: Option<ChainKey>,
    entries: BTreeMap<u64, Box<Entry>>,
    debt: u32,
    /// Counts AEAD attempts, so tests can show that an unknown tag costs none.
    #[cfg(any(test, feature = "test-vectors"))]
    aead_ops: u64,
    /// This state's number in the process. Not stored.
    instance: u64,
    /// Rises with every change that must be stored. Not stored.
    generation: u64,
    /// Rises whenever the set of accepted tags changes: with every datagram
    /// that opens. Not stored.
    opens: u64,
}

impl SealedState {
    /// Starts the chains of a freshly paired record, taking its chain
    /// roots. Returns `None` if the roots were already taken.
    ///
    /// Not public, and nor is [`Self::from_bytes`]: a sealed state exists
    /// only inside a [`crate::handshake::Pair`]. On its own it would seal
    /// handshake types with any content and no start gate, and hand
    /// handshake messages to a caller with none of spec 02 applied.
    pub(crate) fn from_pair(record: &mut PairRecord) -> Option<Self> {
        let version = record.version();
        let roots = record.take_chain_roots()?;
        let (send, recv) = match record.side() {
            Side::Lo => (roots.lo, roots.hi),
            Side::Hi => (roots.hi, roots.lo),
        };
        let mut state = Self {
            version,
            n: 0,
            send_ck: Some(send),
            a: 0,
            h: 0,
            top: 0,
            recv_ck: Some(recv),
            entries: BTreeMap::new(),
            debt: 0,
            #[cfg(any(test, feature = "test-vectors"))]
            aead_ops: 0,
            instance: new_instance(),
            generation: 0,
            opens: 0,
        };
        state.extend_window();
        Some(state)
    }

    /// The protocol version (`1` or `2`) governing this state's KDF and AEAD.
    pub(crate) fn version(&self) -> u8 {
        self.version
    }

    /// The next sealed counter this endpoint will use.
    pub fn next_counter(&self) -> u64 {
        self.n
    }

    /// The largest valid acknowledgement received, `a`.
    pub fn acknowledged(&self) -> u64 {
        self.a
    }

    /// One more than the highest counter opened, `h`; the `ack` this
    /// endpoint puts in every datagram.
    ///
    /// It rises as soon as [`Self::open`] returns, before the state that
    /// open produced is stored. A sealed datagram carries it safely, because
    /// a [`PendingSeal`] is released only by a snapshot that contains the
    /// open. Session datagrams are sent by [`crate::handshake::Pair`], which
    /// sends none while an open is not yet stored.
    pub fn ack_value(&self) -> u32 {
        self.h as u32
    }

    /// The sealed debt.
    pub fn debt(&self) -> u32 {
        self.debt
    }

    /// Whether application data can be sealed now.
    pub fn can_seal_data(&self) -> bool {
        self.send_ck.is_some() && self.n < self.a + W
    }

    /// Whether a handshake message or an owed acknowledgement can be sealed.
    pub fn can_seal_control(&self) -> bool {
        self.send_ck.is_some() && self.n < self.a + 2 * W
    }

    /// Whether a complete handshake message can be sealed (1 counter for v1,
    /// 2 contiguous counters for v2 PQNoise).
    pub fn can_seal_handshake(&self) -> bool {
        if self.version == 1 {
            self.can_seal_control()
        } else {
            self.send_ck.is_some() && self.n < LAST_SEALED && self.n + 2 <= self.a + 2 * W
        }
    }

    /// Seals a 1,616-byte v2 PQNoise handshake message as two contiguous
    /// 809-byte fragments (`part 0` and `part 1`), advancing the chain twice
    /// under a single storage generation so both counters commit atomically.
    pub(crate) fn seal_handshake_v2(
        &mut self,
        typ: u8,
        msg: &[u8; HANDSHAKE_V2_LEN],
    ) -> Result<[PendingSeal; 2], SealError> {
        if typ != TYPE_HANDSHAKE_1 && typ != TYPE_HANDSHAKE_2 {
            return Err(SealError::NotInSession);
        }
        if self.send_ck.is_none() || self.n + 1 > LAST_SEALED {
            return Err(SealError::Exhausted);
        }
        if self.n + 2 > self.a + 2 * W {
            return Err(SealError::NoCredit);
        }
        let ack = self.ack_value();
        let mut frag0 = Zeroizing::new([0u8; HANDSHAKE_V2_FRAG_LEN]);
        frag0[0] = 0;
        frag0[1..].copy_from_slice(&msg[..HANDSHAKE_V2_HALF]);
        let mut frag1 = Zeroizing::new([0u8; HANDSHAKE_V2_FRAG_LEN]);
        frag1[0] = 1;
        frag1[1..].copy_from_slice(&msg[HANDSHAKE_V2_HALF..]);
        let pt0 = encode_plaintext(typ, ack, &frag0[..], padding(typ, HANDSHAKE_V2_FRAG_LEN, 0)?)?;
        let pt1 = encode_plaintext(typ, ack, &frag1[..], padding(typ, HANDSHAKE_V2_FRAG_LEN, 0)?)?;

        let ck0 = self.send_ck.take().expect("checked");
        let mut tag0 = [0u8; TAG_LEN];
        let mut key0 = blank_key();
        seal_tag_key_v(self.version, &ck0, &mut tag0, &mut key0);
        let ck1 = chain_next_v(self.version, &ck0);
        drop(ck0);

        let mut tag1 = [0u8; TAG_LEN];
        let mut key1 = blank_key();
        seal_tag_key_v(self.version, &ck1, &mut tag1, &mut key1);
        self.send_ck = (self.n + 1 < LAST_SEALED).then(|| chain_next_v(self.version, &ck1));
        drop(ck1);

        self.n += 2;
        self.debt = 0;
        self.generation += 1;
        let generation = self.generation;
        Ok([
            PendingSeal { tag: tag0, key: key0, plaintext: pt0, instance: self.instance, generation, version: self.version },
            PendingSeal { tag: tag1, key: key1, plaintext: pt1, instance: self.instance, generation, version: self.version },
        ])
    }

    /// Whether two contiguous data-credit datagrams (for a 2-fragment v2
    /// introduction message) can be sealed now.
    pub fn can_seal_data_pair(&self) -> bool {
        self.send_ck.is_some() && self.n < LAST_SEALED && self.n + 2 <= self.a + W
    }

    /// Seals a 2-fragment v2 introduction message (`frag0`, `frag1`) as two
    /// contiguous sealed-chain datagrams under one storage generation, so both
    /// counters commit atomically.
    pub(crate) fn seal_introduction_pair(
        &mut self,
        typ: u8,
        frag0: &[u8],
        frag1: &[u8],
    ) -> Result<[PendingSeal; 2], SealError> {
        if !is_introduction_type(typ) {
            return Err(SealError::NotInSession);
        }
        if self.send_ck.is_none() || self.n + 1 > LAST_SEALED {
            return Err(SealError::Exhausted);
        }
        if self.n + 2 > self.a + W {
            return Err(SealError::NoCredit);
        }
        let ack = self.ack_value();
        let pt0 = encode_plaintext(typ, ack, frag0, padding(typ, frag0.len(), 0)?)?;
        let pt1 = encode_plaintext(typ, ack, frag1, padding(typ, frag1.len(), 0)?)?;

        let ck0 = self.send_ck.take().expect("checked");
        let mut tag0 = [0u8; TAG_LEN];
        let mut key0 = blank_key();
        seal_tag_key_v(self.version, &ck0, &mut tag0, &mut key0);
        let ck1 = chain_next_v(self.version, &ck0);
        drop(ck0);

        let mut tag1 = [0u8; TAG_LEN];
        let mut key1 = blank_key();
        seal_tag_key_v(self.version, &ck1, &mut tag1, &mut key1);
        self.send_ck = (self.n + 1 < LAST_SEALED).then(|| chain_next_v(self.version, &ck1));
        drop(ck1);

        self.n += 2;
        self.debt = 0;
        self.generation += 1;
        let generation = self.generation;
        Ok([
            PendingSeal { tag: tag0, key: key0, plaintext: pt0, instance: self.instance, generation, version: self.version },
            PendingSeal { tag: tag1, key: key1, plaintext: pt1, instance: self.instance, generation, version: self.version },
        ])
    }

    /// Whether a bare acknowledgement must be sealed as soon as possible.
    ///
    /// Test this only after the content returned by [`Self::open`] has been
    /// processed. The debt is already raised when `open` returns; if
    /// processing the content seals a new datagram (a handshake reply, for
    /// example), that datagram clears the debt and no bare acknowledgement
    /// is sealed.
    pub fn owes_acknowledgement(&self) -> bool {
        u64::from(self.debt) >= W / 2
    }

    /// Applies an `ack` carried by a datagram that opened. Returns whether
    /// `a` rose, in which case the state must be persisted.
    ///
    /// Not public: an `ack` is taken only from a datagram that opened, by
    /// this module or by the handshake module, which holds back the content
    /// of that datagram until the raised `a` is stored.
    pub(crate) fn apply_ack(&mut self, ack: u32) -> bool {
        let ack = u64::from(ack);
        if ack <= self.n && ack > self.a {
            self.a = ack;
            self.generation += 1;
            true
        } else {
            false
        }
    }

    /// Gives a datagram with `pad` bytes of padding the next counter. The
    /// packet itself comes from [`PendingSeal::persisted`].
    pub fn seal(&mut self, out: Outgoing<'_>, pad: usize) -> Result<PendingSeal, SealError> {
        let (typ, content) = outgoing_parts(&out);
        let allowed = match out {
            // Spec 03: application data and the introduction types use the
            // data window only.
            Outgoing::Data(_) | Outgoing::Introduction(..) => self.n < self.a + W,
            Outgoing::Handshake1(_) | Outgoing::Handshake2(_) => self.n < self.a + 2 * W,
        };
        if let Outgoing::Introduction(typ, _) = out
            && !is_introduction_type(typ)
        {
            return Err(SealError::NotIntroduction);
        }
        self.seal_inner(typ, content, pad, allowed)
    }

    /// Seals the bare acknowledgement this endpoint owes. Fails with
    /// [`SealError::NotOwed`] unless the sealed debt has reached `W / 2`.
    pub fn seal_acknowledgement(&mut self, pad: usize) -> Result<PendingSeal, SealError> {
        if !self.owes_acknowledgement() {
            return Err(SealError::NotOwed);
        }
        let allowed = self.n < self.a + 2 * W;
        self.seal_inner(TYPE_BARE, &[], pad, allowed)
    }

    fn seal_inner(&mut self, typ: u8, content: &[u8], pad: usize, allowed: bool) -> Result<PendingSeal, SealError> {
        let plaintext = encode_plaintext(typ, self.ack_value(), content, padding(typ, content.len(), pad)?)?;
        self.seal_plaintext_checked(plaintext, allowed)
    }

    /// Gives an encoded plaintext the next counter, if a chain key remains
    /// and the window allows it.
    fn seal_plaintext_checked(&mut self, plaintext: Zeroizing<Vec<u8>>, allowed: bool) -> Result<PendingSeal, SealError> {
        if self.send_ck.is_none() {
            return Err(SealError::Exhausted);
        }
        if !allowed {
            return Err(SealError::NoCredit);
        }
        Ok(self.seal_plaintext(plaintext))
    }

    /// Gives `plaintext` the next counter. The caller has checked that a
    /// chain key remains and that the window allows the datagram.
    ///
    /// The order is the spec's: derive `tag[n]` and `key[n]`, advance to
    /// `ck[n+1]`, erase `ck[n]`; the caller persists; then
    /// [`PendingSeal::persisted`] encrypts and erases `key[n]`.
    fn seal_plaintext(&mut self, plaintext: Zeroizing<Vec<u8>>) -> PendingSeal {
        let ck = self.send_ck.take().expect("the caller checked for a chain key");
        let mut tag = [0u8; TAG_LEN];
        let mut key = blank_key();
        seal_tag_key_v(self.version, &ck, &mut tag, &mut key);
        // No chain key is derived for a counter beyond the last legal one.
        self.send_ck = (self.n < LAST_SEALED).then(|| chain_next_v(self.version, &ck));
        drop(ck);
        self.n += 1;
        self.debt = 0;
        self.generation += 1;
        PendingSeal { tag, key, plaintext, instance: self.instance, generation: self.generation, version: self.version }
    }

    /// What [`Self::open`] would open `packet` as now: the counter and the
    /// plaintext. Nothing changes: no entry, window, `a` or debt. The
    /// endpoint asks this before it does any work for a packet, so that a
    /// packet that does not open causes none (spec 05 check 48; spec 06,
    /// rule 7), and then hands the result to [`Self::open_tried`], so that
    /// the packet is verified once.
    pub(crate) fn trial(&self, packet: &[u8]) -> Option<Tried> {
        if !length_ok(packet) {
            return None;
        }
        self.entries.iter().filter(|(_, e)| tag_eq(&e.tag, &packet[..TAG_LEN])).find_map(|(&counter, e)| {
            let plaintext = aead_open_packet(self.version, &e.key, &[0u8; 12], packet)?;
            Some(Tried { instance: self.instance, counter, plaintext })
        })
    }

    /// Offers a received packet to the sealed chain.
    pub fn open(&mut self, packet: &[u8]) -> Received<PendingOpen> {
        self.open_tried(packet, None)
    }

    /// [`Self::open`], with what [`Self::trial`] found for the same packet:
    /// if its entry is still there, the plaintext the trial verified is
    /// taken, and no AEAD operation is made again.
    pub(crate) fn open_tried(&mut self, packet: &[u8], tried: Option<Tried>) -> Received<PendingOpen> {
        if !length_ok(packet) {
            return Received::Dropped;
        }
        let tag = &packet[..TAG_LEN];
        let tried = tried.filter(|t| t.instance == self.instance && self.entries.get(&t.counter).is_some_and(|e| tag_eq(&e.tag, tag)));
        let candidates: Vec<u64> = match &tried {
            Some(t) => vec![t.counter],
            None => self.entries.iter().filter(|(_, e)| tag_eq(&e.tag, tag)).map(|(&c, _)| c).collect(),
        };
        let mut tried = tried.map(|t| t.plaintext);
        for counter in candidates {
            #[cfg(any(test, feature = "test-vectors"))]
            {
                self.aead_ops = self.aead_ops.saturating_add(1);
            }
            let Some(plaintext) =
                tried.take().or_else(|| aead_open_packet(self.version, &self.entries[&counter].key, &[0u8; 12], packet))
            else {
                continue;
            };
            let (ack, kind) = classify_v(&plaintext, true, self.version);
            // One commit: the entry, the window, `a` and the debt.
            self.apply_ack(ack);
            self.entries.remove(&counter);
            if counter + 1 > self.h {
                self.h = counter + 1;
            }
            self.extend_window();
            self.prune_below();
            if kind.adds_debt() {
                self.debt += 1;
            }
            self.generation += 1;
            self.opens += 1;
            return Received::Opened(PendingOpen {
                plaintext,
                kind,
                counter,
                instance: self.instance,
                generation: self.generation,
            });
        }
        Received::Dropped
    }

    /// Adds entries at the top so every unopened counter from `h` to
    /// `h + 2W - 1` has one, as far as the last legal counter.
    fn extend_window(&mut self) {
        let limit = (self.h + 2 * W).min(LAST_SEALED + 1);
        while self.top < limit {
            let Some(ck) = self.recv_ck.take() else { break };
            self.entries.insert(self.top, Entry::derive(self.version, &ck));
            // No chain key is derived for a counter beyond the last legal one.
            self.recv_ck = (self.top < LAST_SEALED).then(|| chain_next_v(self.version, &ck));
            self.top += 1;
        }
    }

    /// Of the entries below `h`, keeps the `W` highest and erases the rest.
    fn prune_below(&mut self) {
        let below: Vec<u64> = self.entries.range(..self.h).map(|(&c, _)| c).collect();
        let excess = below.len().saturating_sub(W as usize);
        for counter in &below[..excess] {
            self.entries.remove(counter);
        }
    }

    /// The state as bytes, for durable storage. The format is private to
    /// this implementation and is not part of the protocol.
    ///
    /// The bytes end with a hash of everything before it, so a file that
    /// mixes old and new content is refused when it is restored. The
    /// hash is not a secret: it detects a torn write, not a copy, a
    /// rollback or a deliberate change. The caller must still replace the
    /// stored state atomically.
    ///
    /// The returned [`Snapshot`] releases every [`PendingSeal`] and
    /// [`PendingOpen`] this state has produced so far.
    pub fn to_bytes(&self) -> Snapshot {
        let chain_keys = usize::from(self.send_ck.is_some()) + usize::from(self.recv_ck.is_some());
        let sum_len = if self.version == 1 { KEY_LEN } else { kdf::HASH2_LEN };
        let fmt = if self.version == 1 { STATE_FORMAT } else { STATE_FORMAT_V2 };
        let capacity = 1 + 36 + 2 + chain_keys * KEY_LEN + 2 + self.entries.len() * 48 + sum_len;
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        out.push(fmt);
        for v in [self.n, self.a, self.h, self.top] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&self.debt.to_be_bytes());
        for ck in [&self.send_ck, &self.recv_ck] {
            match ck {
                Some(k) => {
                    out.push(1);
                    out.extend_from_slice(&k[..]);
                }
                None => out.push(0),
            }
        }
        out.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for (counter, entry) in &self.entries {
            out.extend_from_slice(&counter.to_be_bytes());
            out.extend_from_slice(&entry.tag);
            out.extend_from_slice(&entry.key[..]);
        }
        if self.version == 1 {
            let checksum = kdf::hash(&out);
            out.extend_from_slice(&checksum);
        } else {
            let checksum = kdf::hash2(&out);
            out.extend_from_slice(&checksum);
        }
        debug_assert_eq!(out.len(), capacity);
        Snapshot { bytes: out, instance: self.instance, generation: self.generation }
    }

    /// Restores a state written by [`Self::to_bytes`]. Returns `None` if
    /// the bytes are not a complete state, which the caller must treat as
    /// a partly written record and stop using the pair.
    ///
    /// Every structural rule a state of this module obeys is checked. That
    /// the keys are the right ones cannot be checked. Restore only the
    /// latest stored state, once, with no other state of the pair alive:
    /// see the module documentation.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let fmt = *bytes.first()?;
        let (version, body) = match fmt {
            STATE_FORMAT => {
                let body_len = bytes.len().checked_sub(KEY_LEN)?;
                let (body, checksum) = bytes.split_at(body_len);
                if kdf::hash(body)[..] != *checksum {
                    return None;
                }
                (1u8, body)
            }
            STATE_FORMAT_V2 => {
                let body_len = bytes.len().checked_sub(kdf::HASH2_LEN)?;
                let (body, checksum) = bytes.split_at(body_len);
                if kdf::hash2(body)[..] != *checksum {
                    return None;
                }
                (2u8, body)
            }
            _ => return None,
        };
        let mut r = Reader(body);
        let _ = r.take(1)?;
        let (n, a, h, top) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
        let debt = r.u32()?;
        let send_ck = r.optional_key()?;
        let recv_ck = r.optional_key()?;
        let count = usize::from(r.u16()?);
        if count as u64 > 3 * W {
            return None;
        }
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let counter = r.u64()?;
            let mut entry = Entry::blank();
            entry.tag.copy_from_slice(r.take(TAG_LEN)?);
            entry.key.copy_from_slice(r.take(KEY_LEN)?);
            if counter >= top {
                return None;
            }
            entries.insert(counter, entry);
        }
        // Every state this module can produce satisfies all of these. The
        // order matters: each line may rely on the ones above it, so no
        // subtraction or addition here can wrap.
        let below = entries.range(..h).count() as u64;
        let consistent = r.0.is_empty()
            && entries.len() == count
            // Sender: `a` never passes `n`, and `n` never passes `a + 2W`.
            && a <= n
            && n <= LAST_SEALED + 1
            && n - a <= 2 * W
            && send_ck.is_some() == (n <= LAST_SEALED)
            // Receiver: the window always reaches exactly `h + 2W`, as far
            // as the last legal counter.
            && h <= LAST_SEALED + 1
            && top == (h + 2 * W).min(LAST_SEALED + 1)
            && recv_ck.is_some() == (top <= LAST_SEALED)
            // No counter from `h` up has opened, so each has its entry.
            && entries.range(h..).count() as u64 == top - h
            // Counter `h - 1` has opened, so it has none.
            && (h == 0 || !entries.contains_key(&(h - 1)))
            && below <= W
            // Debt counts opened datagrams; unopened ones below `h` are not among them.
            && u64::from(debt) <= h - below;
        consistent.then(|| Self {
            version,
            n,
            send_ck,
            a,
            h,
            top,
            recv_ck,
            entries,
            debt,
            #[cfg(any(test, feature = "test-vectors"))]
            aead_ops: 0,
            instance: new_instance(),
            generation: 0,
            opens: 0,
        })
    }

    /// This state's number in the process.
    pub(crate) fn instance(&self) -> u64 {
        self.instance
    }

    /// The number of the last change that must be stored.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Records a change, made by the owner of this state to fields it
    /// stores beside it, that must be stored like a change to the chains.
    pub(crate) fn touch(&mut self) {
        self.generation += 1;
    }

    /// Whether the receiver holds an entry for `counter`.
    pub(crate) fn holds_entry(&self, counter: u64) -> bool {
        self.entries.contains_key(&counter)
    }

    /// How many of the peer's counters below `h` this receiver can no
    /// longer accept: those that opened and those whose entries it erased.
    pub(crate) fn consumed(&self) -> u64 {
        // Entries below `h` have distinct counters below `h`.
        self.h - self.entries.range(..self.h).count() as u64
    }

    /// The wire tags this receiver accepts now, for the endpoint's tag
    /// table (spec 03, "Tag table").
    pub(crate) fn accepted_tags(&self) -> impl Iterator<Item = &[u8; TAG_LEN]> {
        self.entries.values().map(|entry| &entry.tag)
    }

    /// A number that changes whenever [`Self::accepted_tags`] does.
    pub(crate) fn tag_changes(&self) -> u64 {
        self.opens
    }

    /// Gives a datagram of any type, with content of the test's choosing,
    /// the next counter, under the data window. For tests of what a
    /// receiver does with types this endpoint never seals.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_type_for_tests(&mut self, typ: u8, content: &[u8]) -> Result<PendingSeal, SealError> {
        let allowed = self.n < self.a + W;
        self.seal_inner(typ, content, 0, allowed)
    }

    /// [`Self::seal_type_for_tests`] with no padding at all: a packet no
    /// conformant endpoint makes (spec 06), for tests that a receiver opens
    /// a packet of any size.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_unpadded_for_tests(&mut self, typ: u8, content: &[u8]) -> Result<PendingSeal, SealError> {
        let allowed = self.n < self.a + 2 * W;
        let plaintext = encode_plaintext(typ, self.ack_value(), content, 0)?;
        self.seal_plaintext_checked(plaintext, allowed)
    }

    /// Starts the chains of a freshly paired record outside a pair, for
    /// tests of this module through its public items.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn from_pair_for_tests(record: &mut PairRecord) -> Option<Self> {
        Self::from_pair(record)
    }

    /// Restores a state written by [`Self::to_bytes`] outside a pair, for
    /// tests of this module through its public items.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn from_bytes_for_tests(bytes: &[u8]) -> Option<Self> {
        Self::from_bytes(bytes)
    }

    /// Seals a handshake message 2 that carries `ack` instead of this
    /// endpoint's own value, as a peer with a faulty `ack` would. For the
    /// handshake module's tests.
    #[cfg(test)]
    pub(crate) fn seal_message2_with_ack_for_tests(&mut self, message: &[u8; HANDSHAKE_LEN], ack: u32) -> PendingSeal {
        let plaintext = encode_plaintext(TYPE_HANDSHAKE_2, ack, message, 0).expect("a handshake message fits");
        assert!(self.can_seal_control());
        self.seal_plaintext(plaintext)
    }

    /// Sets the sealed debt to a number chosen by a test of what
    /// [`crate::handshake::Pair::from_bytes`] refuses.
    #[cfg(test)]
    pub(crate) fn set_debt_for_tests(&mut self, debt: u32) {
        self.debt = debt;
    }

    /// [`Self::apply_ack`] with a number chosen by a test.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn apply_ack_for_tests(&mut self, ack: u32) -> bool {
        self.apply_ack(ack)
    }

    /// Number of AEAD attempts made by [`Self::open`], a trial's whose
    /// result it took counted as one. For tests; [`aead_opens_for_tests`]
    /// counts every verification, trials included.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn aead_attempts(&self) -> u64 {
        self.aead_ops
    }

    /// Whether the receiver still holds an entry for `counter`. For tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn has_entry(&self, counter: u64) -> bool {
        self.entries.contains_key(&counter)
    }
}

/// Reads stored bytes field by field. Every read fails cleanly when the
/// bytes run out.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.0.len() < len {
            return None;
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Some(head)
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn key(&mut self) -> Option<ChainKey> {
        let mut key = blank_key();
        key.copy_from_slice(self.take(KEY_LEN)?);
        Some(key)
    }
    fn optional_key(&mut self) -> Option<Option<ChainKey>> {
        match self.take(1)?[0] {
            0 => Some(None),
            1 => Some(Some(self.key()?)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------
// Session datagrams

/// `sk` and `stk` of one direction, each derived where it will be kept.
#[cfg(test)]
fn session_keys(ss: &[u8; KEY_LEN]) -> (Secret, Secret) {
    session_keys_v(1, ss)
}

fn session_keys_v(version: u8, ss: &[u8; KEY_LEN]) -> (Secret, Secret) {
    let (mut sk, mut stk) = (blank_key(), blank_key());
    if version == 1 {
        kdf::kdf(ss, "mdp1 session key", b"", &mut sk[..]);
        kdf::kdf(ss, "mdp1 session tag key", b"", &mut stk[..]);
    } else {
        kdf::kdf2(ss, "mdp2 session key", b"", &mut sk[..]);
        kdf::kdf2(ss, "mdp2 session tag key", b"", &mut stk[..]);
    }
    (sk, stk)
}

#[cfg(test)]
fn session_tag(stk: &[u8; KEY_LEN], n: u64) -> Tag {
    session_tag_v(1, stk, n)
}

fn session_tag_v(version: u8, stk: &[u8; KEY_LEN], n: u64) -> Tag {
    let mut tag = [0u8; TAG_LEN];
    if version == 1 {
        kdf::kdf(stk, "mdp1 session tag", &n.to_be_bytes(), &mut tag);
    } else {
        kdf::kdf2(stk, "mdp2 session tag", &n.to_be_bytes(), &mut tag);
    }
    tag
}

/// `4 zero bytes || n as 8 bytes big-endian`.
fn session_nonce(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_be_bytes());
    nonce
}

/// The sending half of one session direction. Never persisted.
///
/// Created and used only by the handshake module: it knows which secret
/// belongs to which direction, and it takes every `ack` from stored state.
pub struct SessionSend {
    version: u8,
    sk: Secret,
    stk: Secret,
    /// Next counter; `None` after the last one is allocated.
    n: Option<u64>,
}

impl SessionSend {
    /// Starts a v1 sender from the session secret of its direction.
    #[cfg(test)]
    pub(crate) fn new(ss: &[u8; KEY_LEN]) -> Self {
        Self::new_v(1, ss)
    }

    /// Starts a sender for `version` (`1` or `2`) from its session secret.
    pub(crate) fn new_v(version: u8, ss: &[u8; KEY_LEN]) -> Self {
        let (sk, stk) = session_keys_v(version, ss);
        Self { version, sk, stk, n: Some(0) }
    }

    /// Seals application data, carrying `ack`, the pair's stored sealed
    /// acknowledgement value.
    pub(crate) fn data(&mut self, ack: u32, data: &[u8], pad: usize) -> Result<Vec<u8>, SealError> {
        self.seal(TYPE_DATA, ack, data, pad)
    }

    /// Seals a bare acknowledgement in the session.
    pub(crate) fn acknowledgement(&mut self, ack: u32, pad: usize) -> Result<Vec<u8>, SealError> {
        self.seal(TYPE_BARE, ack, &[], pad)
    }

    /// Seals a path challenge or a path response (spec 04), the two types
    /// that travel in session datagrams only. Any other type is refused.
    pub(crate) fn path(&mut self, typ: u8, ack: u32, content: &[u8]) -> Result<Vec<u8>, SealError> {
        if typ != TYPE_PATH_CHALLENGE && typ != TYPE_PATH_RESPONSE {
            return Err(SealError::NotInSession);
        }
        self.seal(typ, ack, content, 0)
    }

    /// Seals a message of spec 05 (types `0x06` to `0x0B`), the six types
    /// that travel in session datagrams only, with `pad` bytes of optional
    /// padding (a Register only). Any other type is refused.
    pub(crate) fn rendezvous(&mut self, typ: u8, ack: u32, content: &[u8], pad: usize) -> Result<Vec<u8>, SealError> {
        if !is_rendezvous_type(typ) {
            return Err(SealError::NotInSession);
        }
        self.seal(typ, ack, content, pad)
    }

    /// Seals a datagram of any type with content of the test's choosing.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_type_for_tests(&mut self, typ: u8, ack: u32, content: &[u8]) -> Result<Vec<u8>, SealError> {
        self.seal(typ, ack, content, 0)
    }

    /// Whether the last counter of this direction has been allocated.
    pub(crate) fn exhausted(&self) -> bool {
        self.n.is_none()
    }

    /// A sender from a secret chosen by a test (v1).
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn for_tests(ss: &[u8; KEY_LEN]) -> Self {
        Self::new_v(1, ss)
    }

    /// A v2 sender from a secret chosen by a test.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn for_tests_v2(ss: &[u8; KEY_LEN]) -> Self {
        Self::new_v(2, ss)
    }

    /// [`Self::data`] with an `ack` chosen by a test.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_data(&mut self, ack: u32, data: &[u8], pad: usize) -> Result<Vec<u8>, SealError> {
        self.data(ack, data, pad)
    }

    /// [`Self::acknowledgement`] with an `ack` chosen by a test.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_acknowledgement(&mut self, ack: u32, pad: usize) -> Result<Vec<u8>, SealError> {
        self.acknowledgement(ack, pad)
    }

    fn seal(&mut self, typ: u8, ack: u32, content: &[u8], pad: usize) -> Result<Vec<u8>, SealError> {
        let plaintext = encode_plaintext(typ, ack, content, padding(typ, content.len(), pad)?)?;
        self.seal_plaintext(plaintext)
    }

    fn seal_plaintext(&mut self, plaintext: Zeroizing<Vec<u8>>) -> Result<Vec<u8>, SealError> {
        let n = self.n.ok_or(SealError::Exhausted)?;
        self.n = (n < LAST_SESSION).then_some(n + 1);
        let tag = session_tag_v(self.version, &self.stk, n);
        Ok(aead_seal_packet(self.version, &self.sk, &session_nonce(n), &tag, &plaintext))
    }

    /// Seals a malformed datagram at the next counter: a bare
    /// acknowledgement that has content. For tests of what a receiver does
    /// with one.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_malformed_for_tests(&mut self, ack: u32) -> Result<Vec<u8>, SealError> {
        self.seal(TYPE_BARE, ack, b"x", 0)
    }

    /// Seals a datagram of any type with no padding at all, as no
    /// conformant endpoint does (spec 06). For tests that a receiver opens
    /// a packet of any size.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_unpadded_for_tests(&mut self, typ: u8, ack: u32, content: &[u8]) -> Result<Vec<u8>, SealError> {
        let plaintext = encode_plaintext(typ, ack, content, 0)?;
        self.seal_plaintext(plaintext)
    }

    /// Fast-forwards the counter. For tests of counters above 255.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_counter_for_tests(&mut self, n: u64) {
        self.n = Some(n);
    }
}

/// The receiving half of one session direction. Never persisted.
///
/// Created and used only by the handshake module.
pub struct SessionRecv {
    version: u8,
    sk: Secret,
    stk: Secret,
    /// First counter that has never had an entry.
    top: u64,
    highest: Option<u64>,
    entries: BTreeMap<u64, Tag>,
    /// Rises whenever the set of accepted tags changes: with every datagram
    /// that opens.
    opens: u64,
    /// Counts AEAD attempts, so tests can show that an unknown tag costs none.
    #[cfg(any(test, feature = "test-vectors"))]
    aead_ops: u64,
}

impl SessionRecv {
    /// Starts a v1 receiver from the session secret of the peer's direction.
    #[cfg(test)]
    pub(crate) fn new(ss: &[u8; KEY_LEN]) -> Self {
        Self::new_v(1, ss)
    }

    /// Starts a receiver for `version` (`1` or `2`) from the peer's secret.
    pub(crate) fn new_v(version: u8, ss: &[u8; KEY_LEN]) -> Self {
        let (sk, stk) = session_keys_v(version, ss);
        let mut recv = Self {
            version,
            sk,
            stk,
            top: 0,
            highest: None,
            entries: BTreeMap::new(),
            opens: 0,
            #[cfg(any(test, feature = "test-vectors"))]
            aead_ops: 0,
        };
        recv.extend_to(W - 1);
        recv
    }

    /// A receiver from a secret chosen by a test (v1).
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn for_tests(ss: &[u8; KEY_LEN]) -> Self {
        Self::new_v(1, ss)
    }

    /// A v2 receiver from a secret chosen by a test.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn for_tests_v2(ss: &[u8; KEY_LEN]) -> Self {
        Self::new_v(2, ss)
    }

    /// Whether the last counter of this direction has opened: the peer can
    /// send nothing more in it.
    pub(crate) fn exhausted(&self) -> bool {
        self.highest == Some(LAST_SESSION)
    }

    fn extend_to(&mut self, last: u64) {
        let last = last.min(LAST_SESSION);
        while self.top <= last {
            self.entries.insert(self.top, session_tag_v(self.version, &self.stk, self.top));
            self.top += 1;
        }
    }

    /// What [`Self::open`] would open `packet` as now, with nothing changed
    /// (see [`SealedState::trial`]). The session is named by the pair, so
    /// `instance` is 0.
    pub(crate) fn trial(&self, packet: &[u8]) -> Option<Tried> {
        if !length_ok(packet) {
            return None;
        }
        self.entries.iter().filter(|(_, t)| tag_eq(&t[..], &packet[..TAG_LEN])).find_map(|(&counter, _)| {
            let plaintext = aead_open_packet(self.version, &self.sk, &session_nonce(counter), packet)?;
            Some(Tried { instance: 0, counter, plaintext })
        })
    }

    /// Offers a received packet to the session. On success the entry is
    /// removed and the receive state updated, and what comes back is the
    /// `ack` the datagram carried, to be applied to the pair's sealed
    /// state, its classification, and its plaintext, not yet parsed.
    pub fn open(&mut self, packet: &[u8]) -> Received<SessionOpen> {
        self.open_tried(packet, None)
    }

    /// [`Self::open`], with what [`Self::trial`] found for the same packet
    /// in this session: if its entry is still there, the plaintext the
    /// trial verified is taken, and no AEAD operation is made again.
    pub(crate) fn open_tried(&mut self, packet: &[u8], tried: Option<Tried>) -> Received<SessionOpen> {
        if !length_ok(packet) {
            return Received::Dropped;
        }
        let tag = &packet[..TAG_LEN];
        let tried = tried.filter(|t| self.entries.get(&t.counter).is_some_and(|e| tag_eq(&e[..], tag)));
        let candidates: Vec<u64> = match &tried {
            Some(t) => vec![t.counter],
            None => self.entries.iter().filter(|(_, t)| tag_eq(&t[..], tag)).map(|(&c, _)| c).collect(),
        };
        let mut tried = tried.map(|t| t.plaintext);
        for counter in candidates {
            #[cfg(any(test, feature = "test-vectors"))]
            {
                self.aead_ops = self.aead_ops.saturating_add(1);
            }
            let Some(plaintext) =
                tried.take().or_else(|| aead_open_packet(self.version, &self.sk, &session_nonce(counter), packet))
            else {
                continue;
            };
            self.entries.remove(&counter);
            self.opens += 1;
            let newest = self.highest.is_none_or(|h| counter > h);
            if newest {
                self.highest = Some(counter);
            }
            let highest = self.highest.expect("just set");
            self.extend_to(highest.saturating_add(W));
            let below: Vec<u64> = self.entries.range(..highest).map(|(&c, _)| c).collect();
            let excess = below.len().saturating_sub(W as usize);
            for c in &below[..excess] {
                self.entries.remove(c);
            }
            let (ack, kind) = classify_v(&plaintext, false, self.version);
            return Received::Opened(SessionOpen { plaintext, kind, ack, newest, counter });
        }
        Received::Dropped
    }

    /// The wire tags this receiver accepts now, for the endpoint's tag
    /// table (spec 03, "Tag table").
    pub(crate) fn accepted_tags(&self) -> impl Iterator<Item = &[u8; TAG_LEN]> {
        self.entries.values()
    }

    /// A number that changes whenever [`Self::accepted_tags`] does.
    pub(crate) fn tag_changes(&self) -> u64 {
        self.opens
    }

    /// Number of AEAD attempts made by [`Self::open`], a trial's whose
    /// result it took counted as one. For tests; [`aead_opens_for_tests`]
    /// counts every verification, trials included.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn aead_attempts(&self) -> u64 {
        self.aead_ops
    }

    /// Whether the receiver still holds an entry for `counter`. For tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn has_entry(&self, counter: u64) -> bool {
        self.entries.contains_key(&counter)
    }

    /// Moves a receiver that has opened nothing to a window that starts at
    /// counter `first`. For tests of the last counters.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_window_for_tests(&mut self, first: u64) {
        assert!(self.highest.is_none());
        self.entries.clear();
        self.top = first;
        self.extend_to(first.saturating_add(W - 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../tests/vectors/datagram-01.json")).unwrap()
    }

    fn hex32(v: &serde_json::Value) -> [u8; 32] {
        hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
    }

    struct ChainStep {
        tag: Tag,
        key: ChainKey,
        next: ChainKey,
    }

    /// One step of the chain, for comparing against vectors.
    fn chain_step(ck: &[u8; KEY_LEN]) -> ChainStep {
        let mut tag = [0u8; TAG_LEN];
        let mut key = blank_key();
        seal_tag_key(ck, &mut tag, &mut key);
        ChainStep { tag, key, next: chain_next_v(1, ck) }
    }

    /// Spec 03 check 2, chain half: the first three tags and keys of each
    /// direction, computed by `tests/vectors/gen_datagram_vector.py`.
    #[test]
    fn chain_matches_vector() {
        let v = vector();
        for dir in ["lo", "hi"] {
            let mut ck = Box::new(Zeroizing::new(hex32(&v[format!("root_{dir}")])));
            for i in 0..3 {
                let step = chain_step(&ck);
                assert_eq!(hex::encode(step.tag), v[dir][i]["tag"].as_str().unwrap());
                assert_eq!(hex::encode(&step.key[..]), v[dir][i]["key"].as_str().unwrap());
                ck = step.next;
            }
        }
    }

    /// Spec 03 check 2, packet halves.
    #[test]
    fn packets_match_vector() {
        let v = vector();
        // Sealed packet: lo's counter 0, data "hello", 5 bytes of padding.
        let step = chain_step(&hex32(&v["root_lo"]));
        let pt = encode_plaintext(TYPE_DATA, 0, b"hello", 5).unwrap();
        assert_eq!(hex::encode(&pt[..]), v["sealed_plaintext"].as_str().unwrap());
        let packet = aead_seal(&step.key, &[0u8; 12], &step.tag, &pt);
        assert_eq!(hex::encode(&packet), v["sealed_packet"].as_str().unwrap());

        // A second sealed packet, longer than one cipher block and with a
        // non-zero ack: hi's counter 1, 200 bytes of data, ack 3, padding 9.
        let step = chain_step(&chain_step(&hex32(&v["root_hi"])).next);
        let content: Vec<u8> = (0..200u8).collect();
        let pt = encode_plaintext(TYPE_DATA, 3, &content, 9).unwrap();
        assert_eq!(hex::encode(&pt[..]), v["sealed_plaintext_2"].as_str().unwrap());
        let packet = aead_seal(&step.key, &[0u8; 12], &step.tag, &pt);
        assert_eq!(hex::encode(&packet), v["sealed_packet_2"].as_str().unwrap());

        // Session packet at counter 300 with ack 7.
        let ss = hex32(&v["session_secret"]);
        let (sk, stk) = session_keys(&ss);
        assert_eq!(hex::encode(&sk[..]), v["session_key"].as_str().unwrap());
        assert_eq!(hex::encode(&stk[..]), v["session_tag_key"].as_str().unwrap());
        assert_eq!(hex::encode(session_tag(&stk, 300)), v["session_tag"].as_str().unwrap());
        // The vector fixes the format with the padding it names, none here;
        // what an endpoint sends is that format padded as spec 06 says.
        let mut send = SessionSend::new(&ss);
        send.set_counter_for_tests(300);
        let packet = send.seal_unpadded_for_tests(TYPE_DATA, 7, b"session data").unwrap();
        assert_eq!(hex::encode(&packet), v["session_packet"].as_str().unwrap());
        let mut send = SessionSend::new(&ss);
        send.set_counter_for_tests(300);
        let padded = send.seal_data(7, b"session data", 0).unwrap();
        assert_eq!(padded.len(), FLOOR);
        assert_eq!(padded[..8], packet[..8], "the same tag");
    }

    #[test]
    fn sizes() {
        assert_eq!(MAX_CONTENT, 1169);
        let pt = encode_plaintext(TYPE_BARE, 0, &[], 0).unwrap();
        assert_eq!(aead_seal(&[1; 32], &[0; 12], &[2; 8], &pt).len(), MIN_PACKET);
        let pt = encode_plaintext(TYPE_DATA, 0, &[0; MAX_CONTENT], 0).unwrap();
        assert_eq!(aead_seal(&[1; 32], &[0; 12], &[2; 8], &pt).len(), MAX_PACKET);
        assert_eq!(encode_plaintext(TYPE_DATA, 0, &[0; MAX_CONTENT], 1).err(), Some(SealError::TooLong));
        assert_eq!(encode_plaintext(TYPE_DATA, 0, &[0; MAX_CONTENT + 1], 0).err(), Some(SealError::TooLong));
        let pt = encode_plaintext(TYPE_HANDSHAKE_1, 0, &[0; 48], 0).unwrap();
        assert_eq!(aead_seal(&[1; 32], &[0; 12], &[2; 8], &pt).len(), 79);
    }

    #[test]
    fn parsing_rules() {
        let p = |typ, content: &[u8], pad| encode_plaintext(typ, 9, content, pad).unwrap();
        assert_eq!(parse(&p(TYPE_BARE, &[], 3), true), (9, Content::Bare));
        assert_eq!(parse(&p(TYPE_BARE, b"x", 0), true), (9, Content::Malformed));
        assert_eq!(parse(&p(TYPE_DATA, b"x", 2), true), (9, Content::Data(b"x".to_vec().into())));
        assert_eq!(parse(&p(TYPE_HANDSHAKE_1, &[7; 47], 0), true).1, Content::Malformed);
        assert_eq!(parse(&p(TYPE_HANDSHAKE_1, &[7; 48], 0), true).1, Content::Handshake1([7; 48]));
        assert_eq!(parse(&p(TYPE_HANDSHAKE_2, &[7; 48], 0), true).1, Content::Handshake2([7; 48]));
        // Handshake types inside a session: 48 bytes is ignored, 47 malformed.
        assert_eq!(parse(&p(TYPE_HANDSHAKE_1, &[7; 48], 0), false).1, Content::Ignored);
        assert_eq!(parse(&p(TYPE_HANDSHAKE_1, &[7; 47], 0), false).1, Content::Malformed);
        // Reserved type.
        assert_eq!(parse(&p(0x7f, b"abc", 1), true).1, Content::Ignored);
        // Non-zero padding and a length past the end.
        let mut bad = p(TYPE_DATA, b"x", 2).to_vec();
        *bad.last_mut().unwrap() = 1;
        assert_eq!(parse(&bad, true), (9, Content::Malformed));
        let mut long = p(TYPE_DATA, b"x", 0).to_vec();
        long[6] = 2;
        assert_eq!(parse(&long, true), (9, Content::Malformed));
        assert!(!Content::Malformed.adds_debt() && !Content::Bare.adds_debt());
        assert!(Content::Ignored.adds_debt());
    }

    use crate::pairing::{Ceremony, PairRecord};

    /// Two freshly paired v1 records (for existing v1 unit tests in this module).
    fn records() -> (PairRecord, PairRecord) {
        let mut a = Ceremony::start_v1(0, b"").unwrap();
        let mut b = Ceremony::start_v1(0, b"").unwrap();
        let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
        (a.complete(&pb).unwrap(), b.complete(&pa).unwrap())
    }

    fn records_v2() -> (PairRecord, PairRecord) {
        let mut a = Ceremony::start(0, b"").unwrap();
        let (rb, answer) = Ceremony::respond(a.payload().unwrap(), 0, b"").unwrap();
        let ra = a.complete(answer.payload()).unwrap();
        (ra, rb)
    }

    fn states() -> (SealedState, SealedState) {
        let (mut ra, mut rb) = records();
        (SealedState::from_pair(&mut ra).unwrap(), SealedState::from_pair(&mut rb).unwrap())
    }

    fn release(s: &SealedState, pending: PendingSeal) -> Vec<u8> {
        pending.persisted(&s.to_bytes()).unwrap()
    }

    fn seal_data(s: &mut SealedState, content: &[u8]) -> Vec<u8> {
        let pending = s.seal(Outgoing::Data(content), 0).unwrap();
        release(s, pending)
    }

    fn open(s: &mut SealedState, packet: &[u8]) -> Option<Content> {
        match s.open(packet) {
            Received::Opened(c) => Some(c.persisted(&s.to_bytes()).unwrap()),
            Received::Dropped => None,
        }
    }

    fn contains(haystack: &[u8], needle: &[u8; KEY_LEN]) -> bool {
        haystack.windows(KEY_LEN).any(|w| w == needle)
    }

    /// Spec 03 check 7: two entries forced to share a tag.
    #[test]
    fn check_07_forced_tag_collision() {
        let (mut a, mut b) = states();
        let packets: Vec<Vec<u8>> = (0..6).map(|_| seal_data(&mut a, b"real")).collect();
        // Give b's entry for counter 5 the tag of counter 3.
        let tag3 = b.entries[&3].tag;
        let key3 = b.entries[&3].key;
        let key5 = b.entries[&5].key;
        b.entries.get_mut(&5).unwrap().tag = tag3;
        // What a sender whose tags collided would produce at counter 5.
        let pt = encode_plaintext(TYPE_DATA, 0, b"five", 0).unwrap();
        let forced = aead_seal(&key5, &[0u8; 12], &tag3, &pt);

        let before = b.aead_ops;
        assert_eq!(open(&mut b, &forced), Some(Content::Data(b"five".to_vec().into())));
        assert_eq!(b.aead_ops, before + 2, "tried counter 3, then opened under counter 5");
        assert!(!b.has_entry(5));
        assert!(b.has_entry(3), "the other entry is unchanged");
        assert_eq!((b.entries[&3].tag, b.entries[&3].key), (tag3, key3));
        assert_eq!(b.ack_value(), 6);
        assert!(open(&mut b, &forced).is_none(), "accepted once");
        assert_eq!(open(&mut b, &packets[3]), Some(Content::Data(b"real".to_vec().into())));
    }

    /// Spec 03 check 9. Replaces a test that sealed one counter twice.
    #[test]
    fn check_09_used_keys_are_absent_from_stored_state() {
        let (mut ra, mut rb) = records();
        let (lo, hi) = ra.chain_roots_for_tests().unwrap();
        let (root_a, root_b) = match ra.side() {
            Side::Lo => (lo, hi),
            Side::Hi => (hi, lo),
        };
        let mut a = SealedState::from_pair(&mut ra).unwrap();
        let mut b = SealedState::from_pair(&mut rb).unwrap();
        // No chain root remains in a pair record once its chains are started.
        assert!(ra.chain_roots_for_tests().is_none() && rb.chain_roots_for_tests().is_none());

        // ck[0..=2] and key[0..=1] of a's direction, from the known root.
        let mut ck = vec![root_a];
        let mut key = Vec::new();
        for n in 0..2 {
            let step = chain_step(&ck[n]);
            key.push(**step.key);
            ck.push(**step.next);
        }

        // Before first use a's root is its chain key; b never stores it.
        assert!(contains(&a.to_bytes(), &ck[0]));
        assert!(!contains(&b.to_bytes(), &ck[0]));
        // The receiver holds the keys it may still need, and no chain key
        // that could derive them.
        assert!(contains(&b.to_bytes(), &key[0]) && contains(&b.to_bytes(), &key[1]));

        let p0 = seal_data(&mut a, b"zero");
        let p1 = seal_data(&mut a, b"one");
        let stored = a.to_bytes();
        for n in 0..2 {
            assert!(!contains(&stored, &ck[n]), "sender still stores ck[{n}]");
            assert!(!contains(&stored, &key[n]), "sender still stores key[{n}]");
        }
        assert!(contains(&stored, &ck[2]), "the search finds the chain key that is stored");

        // The receiver opens counter 1 while counter 0 is outstanding.
        assert!(open(&mut b, &p1).is_some());
        let stored = b.to_bytes();
        assert!(!contains(&stored, &key[1]), "receiver still stores key[1]");
        assert!(contains(&stored, &key[0]), "the outstanding counter keeps its key");
        for (n, chain_key) in ck.iter().enumerate() {
            assert!(!contains(&stored, chain_key), "receiver stores ck[{n}]");
        }
        assert!(open(&mut b, &p0).is_some());
        assert!(!contains(&b.to_bytes(), &key[0]), "receiver still stores key[0]");

        // b's own root goes on b's first seal.
        assert!(contains(&b.to_bytes(), &root_b));
        seal_data(&mut b, b"first");
        assert!(!contains(&b.to_bytes(), &root_b));
    }

    /// Spec 03 check 21, through `open`: what each kind of datagram does to
    /// the entry, `a` and the debt.
    #[test]
    fn check_21_malformed_and_reserved_through_open() {
        let (mut a, mut b) = states();
        // b has sealed 5 datagrams, so acks up to 5 are valid for it.
        for _ in 0..5 {
            seal_data(&mut b, b"b");
        }
        let mut nonzero_padding = encode_plaintext(TYPE_DATA, 1, b"x", 2).unwrap();
        *nonzero_padding.last_mut().unwrap() = 1;
        let mut length_past_end = encode_plaintext(TYPE_DATA, 2, b"x", 0).unwrap();
        length_past_end[6] = 2;
        let bare_with_content = encode_plaintext(TYPE_BARE, 3, b"x", 0).unwrap();
        let short_handshake = encode_plaintext(TYPE_HANDSHAKE_2, 4, &[7; 47], 0).unwrap();
        let malformed = [nonzero_padding, length_past_end, bare_with_content, short_handshake];
        for (i, pt) in malformed.iter().enumerate() {
            let pending = a.seal_plaintext(pt.clone());
            let packet = release(&a, pending);
            assert_eq!(open(&mut b, &packet), Some(Content::Malformed), "case {i}");
            assert_eq!(b.acknowledged(), i as u64 + 1, "ack applied, case {i}");
            assert_eq!(b.debt(), 0, "no debt, case {i}");
            assert!(!b.has_entry(i as u64), "consumed, case {i}");
            assert!(open(&mut b, &packet).is_none(), "accepted once, case {i}");
        }
        // A reserved type: consumed, ack applied, debt added, nothing delivered.
        let reserved = encode_plaintext(0x7f, 5, b"abc", 1).unwrap();
        let pending = a.seal_plaintext(reserved);
        let packet = release(&a, pending);
        assert_eq!(open(&mut b, &packet), Some(Content::Ignored));
        assert_eq!((b.acknowledged(), b.debt()), (5, 1));
        assert!(!b.has_entry(4));
        // An ack above the receiver's own next counter is ignored.
        let too_high = encode_plaintext(TYPE_DATA, 6, b"x", 0).unwrap();
        let pending = a.seal_plaintext(too_high);
        let packet = release(&a, pending);
        assert!(open(&mut b, &packet).is_some());
        assert_eq!((b.acknowledged(), b.debt()), (5, 2));

        // Session datagrams: a handshake type of length 48 is ignored and
        // one of another length is malformed; both are consumed and both
        // hand back their ack.
        let ss = [0x44u8; KEY_LEN];
        let (mut send, mut recv) = (SessionSend::new(&ss), SessionRecv::new(&ss));
        let ignored = send.seal(TYPE_HANDSHAKE_1, 9, &[7; 48], 0).unwrap();
        let bad = send.seal(TYPE_HANDSHAKE_1, 10, &[7; 47], 0).unwrap();
        let Received::Opened(opened) = recv.open(&ignored) else { panic!("did not open") };
        assert!(opened.adds_debt() && !opened.malformed());
        assert_eq!((opened.ack(), opened.content()), (9, Content::Ignored));
        let Received::Opened(opened) = recv.open(&bad) else { panic!("did not open") };
        assert!(!opened.adds_debt() && opened.malformed());
        assert_eq!((opened.ack(), opened.content()), (10, Content::Malformed));
        assert!(matches!(recv.open(&ignored), Received::Dropped));
        assert!(matches!(recv.open(&bad), Received::Dropped));
        assert!(!recv.has_entry(0) && !recv.has_entry(1));
    }

    /// The last legal sealed counter, `2^32 - 2`, on both sides.
    #[test]
    fn the_last_sealed_counter() {
        let (mut a, mut b) = states();
        // Move both ends of a's direction to four counters before the end.
        // The chain key there is arbitrary; only the two ends must agree.
        let start = LAST_SEALED - 3;
        (a.n, a.a) = (start, start);
        b.entries.clear();
        (b.h, b.top) = (start, start);
        b.recv_ck = a.send_ck.clone();
        b.extend_window();
        assert_eq!(b.entries.len(), 4, "no entry beyond the last legal counter");
        assert_eq!(b.top, LAST_SEALED + 1);
        assert!(b.recv_ck.is_none());
        assert!(SealedState::from_bytes(&b.to_bytes()).is_some());

        let packets: Vec<Vec<u8>> = (0..4).map(|_| seal_data(&mut a, b"end")).collect();
        assert_eq!(a.n, LAST_SEALED + 1);
        assert!(a.send_ck.is_none());
        assert!(!a.can_seal_data() && !a.can_seal_control());
        assert_eq!(a.seal(Outgoing::Data(b"x"), 0).unwrap_err(), SealError::Exhausted);
        assert_eq!(a.seal(Outgoing::Handshake1(&[0; 48]), 0).unwrap_err(), SealError::Exhausted);
        a.debt = (W / 2) as u32;
        assert_eq!(a.seal_acknowledgement(0).unwrap_err(), SealError::Exhausted);
        a.debt = 0;
        // The exhausted state survives a restart and still accepts the
        // largest ack there is.
        let mut a = SealedState::from_bytes(&a.to_bytes()).unwrap();
        assert_eq!(a.seal(Outgoing::Data(b"x"), 0).unwrap_err(), SealError::Exhausted);
        assert!(a.apply_ack(u32::MAX));
        assert_eq!(a.acknowledged(), LAST_SEALED + 1);

        for p in packets.iter().rev() {
            assert!(open(&mut b, p).is_some());
        }
        assert_eq!(b.h, LAST_SEALED + 1);
        assert_eq!(b.ack_value(), u32::MAX);
        assert!(b.entries.range(start..).next().is_none());
        assert!(SealedState::from_bytes(&b.to_bytes()).is_some());
    }

    /// Recomputes the trailing hash after a test has edited stored bytes.
    fn rehash(bytes: &mut [u8]) {
        let body = bytes.len() - KEY_LEN;
        let checksum = kdf::hash(&bytes[..body]);
        bytes[body..].copy_from_slice(&checksum);
    }

    /// Second QA pass, R2 to R4: `from_bytes` refuses every state this
    /// module cannot produce, and no stored number can make it panic.
    #[test]
    fn from_bytes_refuses_impossible_states() {
        let restores = |s: &SealedState| SealedState::from_bytes(&s.to_bytes()).is_some();
        let fresh = || states().0;
        assert!(restores(&fresh()));

        // A window with no entries: every packet would be dropped for good.
        let mut s = fresh();
        s.entries.clear();
        assert!(!restores(&s));
        // A window that stops short of h + 2W, or lacks one counter.
        let mut s = fresh();
        s.entries.remove(&(2 * W - 1));
        assert!(!restores(&s));
        let mut s = fresh();
        s.entries.remove(&5);
        assert!(!restores(&s));
        let mut s = fresh();
        s.top -= 1;
        assert!(!restores(&s));

        // An entry for the counter that `h` says has opened.
        let (mut a, mut b) = states();
        let p0 = seal_data(&mut a, b"0");
        let p1 = seal_data(&mut a, b"1");
        assert!(open(&mut b, &p1).is_some());
        assert!(restores(&b));
        b.entries.insert(1, Entry::blank());
        assert!(!restores(&b));
        b.entries.remove(&1);
        // Debt above the number of datagrams that can have opened: `h` is 2
        // and counter 0 is still unopened, so at most 1.
        assert_eq!((b.h, b.debt), (2, 1));
        b.debt = 2;
        assert!(!restores(&b));
        b.debt = 1;
        assert!(restores(&b));
        assert!(open(&mut b, &p0).is_some());
        assert!(restores(&b));

        // More than W entries below `h`.
        let (mut a, mut b) = states();
        let packets: Vec<Vec<u8>> = (0..W + 2).map(|_| {
            let pending = a.seal(Outgoing::Handshake1(&[0; HANDSHAKE_LEN]), 0).unwrap();
            release(&a, pending)
        }).collect();
        assert!(open(&mut b, &packets[W as usize + 1]).is_some());
        assert_eq!(b.entries.range(..b.h).count() as u64, W);
        assert!(restores(&b));
        b.entries.insert(0, Entry::blank());
        assert!(!restores(&b));

        // Send credit the sender can never have used: n beyond a + 2W.
        let mut s = fresh();
        s.n = 2 * W;
        assert!(restores(&s));
        s.n = 2 * W + 1;
        assert!(!restores(&s));
        // `a` beyond `n`.
        let mut s = fresh();
        s.a = 1;
        assert!(!restores(&s));

        // Numbers chosen to wrap any unchecked arithmetic: n, a, h, top are
        // the four 8-byte fields after the format byte.
        let good = fresh().to_bytes().to_vec();
        for field in 0..4 {
            for value in [u64::MAX, u64::MAX - 1, 1 << 63, LAST_SEALED + 2] {
                let mut bytes = good.clone();
                bytes[1 + 8 * field..9 + 8 * field].copy_from_slice(&value.to_be_bytes());
                rehash(&mut bytes);
                assert!(SealedState::from_bytes(&bytes).is_none(), "field {field} = {value}");
            }
        }
        // An entry count above 3W is refused before any entry is read.
        let mut bytes = good.clone();
        let count_at = 1 + 36 + 2 * 33;
        bytes[count_at..count_at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        rehash(&mut bytes);
        assert!(SealedState::from_bytes(&bytes).is_none());
        // The helper itself produces acceptable bytes when nothing is wrong.
        let mut bytes = good.clone();
        rehash(&mut bytes);
        assert!(SealedState::from_bytes(&bytes).is_some());
    }

    /// Second QA pass, R1: a pending seal that is dropped has encrypted
    /// nothing, and the counter it took stays used.
    #[test]
    fn a_dropped_pending_seal_keeps_its_counter() {
        let (mut a, mut b) = states();
        drop(a.seal(Outgoing::Data(b"never encrypted"), 0).unwrap());
        assert_eq!(a.next_counter(), 1);
        let packet = seal_data(&mut a, b"counter 1");
        assert_eq!(open(&mut b, &packet), Some(Content::Data(b"counter 1".to_vec().into())));
        assert_eq!(b.ack_value(), 2);
        assert!(b.has_entry(0), "counter 0 was never sent");
    }

    /// Handshake QA, H1: a session's keys stay where they were derived.
    /// Moving the session half (into a session slot, into and out of a
    /// pending response) moves pointers and leaves no second copy of a key.
    #[test]
    fn moving_a_session_does_not_copy_its_keys() {
        let ss = [0x66u8; KEY_LEN];
        let at = |key: &Secret| -> *const [u8; KEY_LEN] { &***key };

        let send = SessionSend::new(&ss);
        let (sk, stk) = (at(&send.sk), at(&send.stk));
        let boxed = Box::new(send);
        assert_eq!((at(&boxed.sk), at(&boxed.stk)), (sk, stk));
        let unboxed = *boxed;
        let held = Some(unboxed);
        let send = held.as_ref().unwrap();
        assert_eq!((at(&send.sk), at(&send.stk)), (sk, stk));

        let recv = SessionRecv::new(&ss);
        let (sk, stk) = (at(&recv.sk), at(&recv.stk));
        let boxed = Box::new(recv);
        assert_eq!((at(&boxed.sk), at(&boxed.stk)), (sk, stk));
        let recv = *boxed;
        assert_eq!((at(&recv.sk), at(&recv.stk)), (sk, stk));
        // The keys are the ones the vector test checks, still in place.
        let (expected_sk, expected_stk) = session_keys(&ss);
        assert_eq!((&**recv.sk, &**recv.stk), (&**expected_sk, &**expected_stk));
    }

    /// Second QA pass, R9.
    #[test]
    fn debug_of_outgoing_does_not_print_data() {
        assert_eq!(format!("{:?}", Outgoing::Data(b"secret")), "Data(6 bytes)");
    }

    #[test]
    fn ctx_aead_matches_poly1305_and_commits_key() {
        use chacha20poly1305::aead::AeadInPlace;
        let key1 = [0x11u8; KEY_LEN];
        let key2 = [0x22u8; KEY_LEN];
        let nonce = [0x33u8; 12];
        let ad = b"header-ad";
        for len in [0usize, 1, 15, 16, 17, 139, 840] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 19 + 3) as u8).collect();
            let mut buf = pt.clone();
            let ref_tag = ChaCha20Poly1305::new(Key::from_slice(&key1))
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), ad, &mut buf)
                .unwrap();
            let computed = poly1305_tag(&key1, &nonce, ad, &buf);
            assert_eq!(&computed[..], ref_tag.as_slice(), "poly1305 mismatch at len={len}");

            let sealed = aead_seal_v2(&key1, &nonce, ad, &pt);
            assert_eq!(sealed.len(), len + 16);
            assert_eq!(aead_open_v2(&key1, &nonce, ad, &sealed).as_deref().map(|v| v.as_slice()), Some(&pt[..]));
            // Key-commitment & integrity: wrong key, nonce, ad, ct, or tag all fail.
            assert!(aead_open_v2(&key2, &nonce, ad, &sealed).is_none());
            let mut bad_nonce = nonce;
            bad_nonce[0] ^= 1;
            assert!(aead_open_v2(&key1, &bad_nonce, ad, &sealed).is_none());
            assert!(aead_open_v2(&key1, &nonce, b"other-ad", &sealed).is_none());
            let mut bad_tag = sealed.clone();
            *bad_tag.last_mut().unwrap() ^= 1;
            assert!(aead_open_v2(&key1, &nonce, ad, &bad_tag).is_none());
        }
    }

    #[test]
    fn v2_sealed_handshake_fragments_and_storage_round_trip() {
        let (mut ra, mut rb) = records_v2();
        let mut a = SealedState::from_pair(&mut ra).unwrap();
        let mut b = SealedState::from_pair(&mut rb).unwrap();
        assert_eq!((a.version(), b.version()), (2, 2));

        let msg: [u8; HANDSHAKE_V2_LEN] = core::array::from_fn(|i| (i * 13 + 5) as u8);
        let [s0, s1] = a.seal_handshake_v2(TYPE_HANDSHAKE_1, &msg).unwrap();
        assert_eq!(a.next_counter(), 2);
        let snap = a.to_bytes();
        let p0 = s0.persisted(&snap).unwrap();
        let p1 = s1.persisted(&snap).unwrap();
        assert_eq!(p0.len(), HANDSHAKE_V2_PACKET);
        assert_eq!(p1.len(), HANDSHAKE_V2_PACKET);

        // Open out of order (p1 before p0) on receiver b!
        let c1 = open(&mut b, &p1).unwrap();
        let c0 = open(&mut b, &p0).unwrap();
        match (c0, c1) {
            (Content::Handshake1Frag { part: 0, data: d0 }, Content::Handshake1Frag { part: 1, data: d1 }) => {
                assert_eq!(&d0[..], &msg[..HANDSHAKE_V2_HALF]);
                assert_eq!(&d1[..], &msg[HANDSHAKE_V2_HALF..]);
            }
            other => panic!("unexpected fragments: {other:?}"),
        }
        // Persistence round trip preserves v2 format.
        let b_snap = b.to_bytes();
        assert_eq!(b_snap[0], STATE_FORMAT_V2);
        let b_restored = SealedState::from_bytes(&b_snap).unwrap();
        assert_eq!(b_restored.version(), 2);
        assert_eq!(b_restored.ack_value(), 2);
    }
}
