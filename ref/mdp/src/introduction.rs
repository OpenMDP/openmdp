//! Introduction, spec 07: the messages, the derivation and the code, and the
//! state an introducer and an introduced endpoint keep.
//!
//! Nothing here performs I/O, reads a clock or seals a datagram. The state
//! machines say what is to be sent and take what has opened;
//! [`crate::endpoint::Endpoint`] seals, stores, releases and sends, under
//! the rules of specs 02 to 04, and gives the application its notices and
//! inputs. The application's side is in the endpoint's documentation:
//! [`crate::endpoint::Endpoint::introduce`],
//! [`crate::endpoint::Endpoint::accept_introduction`],
//! [`crate::endpoint::Endpoint::refuse_introduction`],
//! [`crate::endpoint::Endpoint::compare_introduction`] and
//! [`crate::endpoint::Endpoint::poll_introduction`].
//!
//! # Readings of the spec
//!
//! Where spec 07 leaves a choice to the implementation, or can be read two
//! ways, this implementation reads it as follows.
//!
//! - **Resend schedule.** A kept packet is sent in rounds: the first when it
//!   is sealed, the next 1 second later, and each later one twice the whole
//!   time since the first after the one before (`+1 s`, `+3 s`, `+9 s`,
//!   ...), as the endpoint's handshake resends are. A round that falls due
//!   with no current address is used and nothing is sent in it. So any two
//!   sends are at least 1 second apart and each wait is at least twice the
//!   one before, whichever rounds were missed. This sends a packet at most
//!   14 times in 7 days (the first send and 13 resends, the last at
//!   `3^12 s`), fewer than the "about 20" of the fastest schedule the spec
//!   allows and within check 30's 20. The wait returns to 1 second (the spec's MAY) when a
//!   new session with the peer becomes current.
//! - **Payload up before the code is released, and the queues.** The
//!   endpoint queues the code notice before it queues the packet. The two
//!   sit in two queues; a caller that takes notices before packets sees
//!   them in that order.
//! - **Handles.** A handle is unique among the handles of one run of the
//!   endpoint. A persisted entry keeps its handle across a restart, and no
//!   handle restored in a run is given to a new entry in that run, even
//!   once its entry is gone. The counter for new handles starts each run at
//!   a random 64-bit value, so a handle of a removed entry from an earlier
//!   run is met again only by chance.
//! - **Notices and results after the write.** A notice of an offer, of an
//!   entry ended, or of a code, and the success of an input, are given only
//!   once the write that stores the change has succeeded; at startup the
//!   entries held are reported once every startup write is done, and only
//!   on pairs whose write succeeded. A pair whose write fails is stopped
//!   (spec 03); it takes no input, its entry still ends at its time limit
//!   (told only if entries are not persisted, since the stored one is
//!   still there), and an introduction with it as either leg is halted:
//!   nothing more is sealed or forwarded for it, a packet it keeps stops
//!   being resent when the message answering it opens, and it ends at its
//!   time limit.
//! - **Entries in storage.** A persisted entry, introduction or final retry
//!   is written inside the stored state of its pair, in the same call to
//!   [`crate::endpoint::Storage::store_pair`] as the pair's chains, so a
//!   step that seals is in the same atomic write as the chain advance. It is
//!   as encrypted at rest as the pair state is: the storage's duty.
//! - **The introducer's introduction is stored once,** inside the stored
//!   state of the pair whose write last changed it, with a version number.
//!   A copy left in the other pair's state by a crash between the two
//!   writes is older and is discarded at startup. Before a forward is
//!   sealed on one pair, the copy stored with the other pair is erased by
//!   a write of its own, so the introduction is never stored with both. A
//!   crash between the two writes loses that forward, which spec 07
//!   accepts as a lost message; a failure of the erasing write stops that
//!   pair and the forward is not sealed. Nothing is ever sealed twice. A
//!   stored image with two copies (left by an earlier writer) is repaired
//!   at startup: the copy not kept is erased before the endpoint runs, or
//!   the endpoint does not start.
//! - **"Match" and the two writes.** The new pair record and the entry are
//!   in two stored states, and storage writes one pair at a time, so the
//!   spec's one atomic write is two (a departure, for the owner). The new
//!   record is written first, then the entry's removal. If the removal
//!   cannot be stored, the new pair is removed again before it is used. At
//!   startup a `derived` entry whose candidate is a pair that was loaded
//!   (the same secret and the same side) is the remnant of a crash between
//!   the two writes, and is removed without being reported; that removal
//!   is stored before the endpoint runs, whether or not entries are
//!   persisted in this run, and if it cannot be the endpoint does not
//!   start. This is a
//!   recovery step, not validation of a received payload: spec 07's rule
//!   against consulting other records applies to the latter.
//! - **When a waiting message is tested again.** At the end of every
//!   operation on its pair (a packet, an input, a tick), and on the other
//!   leg's pair after an introducer's step: a superset of the moments the
//!   spec lists. Each test is idempotent; a tick can seal a message whose
//!   bearer came up since, which the spec's list would leave until the next
//!   packet.
//! - **No session and a current address.** A message that can be sealed
//!   and sent now is sealed and sent to the current address, and does not
//!   wait. Only a message that waits counts, for spec 02, as something to
//!   send, so this one starts no handshake.
//! - **Another bearer.** No holder (spec 05) or file (spec 06) exists yet,
//!   so the only destination is the current address.
//! - **The role** is given to the application with the code only, never at
//!   the offer (council ruling D11): [`Notice::Held`] and
//!   [`crate::endpoint::Endpoint::introduction_entry`] carry no role.
//! - **"Match" with a handle in use** is refused and changes nothing; if
//!   the new pair cannot be stored the candidate is lost and the entry
//!   removed.
//! - **A kept packet after a restart** continues its schedule from the time
//!   counted toward it before, from the restart's reading.
//! - **Spec 01 check 7 inside a payload message.** A payload under 36 bytes,
//!   or with 65 bytes of hints, makes a message the length rule ignores; it
//!   never reaches validation. A declared hints length of 65 inside an
//!   allowed length is a fault, as spec 01 rejects it.

use core::fmt;
use core::time::Duration;

use ml_kem::{B32, Ciphertext, Decapsulate, DecapsulationKey, KeyExport, MlKem1024, Seed};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::datagram::Reader;
use crate::endpoint::PeerId;
use crate::kdf::{self, KEY_LEN};
use crate::pairing::{
    self, ChainRoots, HEADER_LEN, HEADER_LEN_V2, LABEL_PAIR_SECRET, LABEL_PAIR_SECRET_V2, LABEL_SEAL_CHAIN,
    LABEL_SEAL_CHAIN_V2, MAX_HINTS, MLKEM_SEED_LEN, MLKEM_SS_LEN, PairRecord, Reject, Side, VERSION_V1 as VERSION,
    VERSION_V2,
};

/// Plaintext type of an offer: introducer to endpoint.
pub const TYPE_OFFER: u8 = 0x10;
/// Plaintext type of a commit: endpoint to introducer.
pub const TYPE_COMMIT: u8 = 0x11;
/// Plaintext type of a payload up: endpoint to introducer.
pub const TYPE_PAYLOAD_UP: u8 = 0x12;
/// Plaintext type of a payload down: introducer to endpoint.
pub const TYPE_PAYLOAD_DOWN: u8 = 0x13;
/// Length of an introduction identifier.
pub const ID_LEN: usize = 8;
/// Length of a commitment, `H(payload)`.
pub const COMMIT_LEN: usize = 32;
/// Shortest pairing payload, with no hints.
pub const MIN_PAYLOAD: usize = HEADER_LEN;
/// Longest pairing payload, with 64 bytes of hints.
pub const MAX_PAYLOAD: usize = HEADER_LEN + MAX_HINTS;
/// Length of a v2 commitment, `BLAKE2b-512(payload_A_pub || r_A)`.
pub const COMMIT_LEN_V2: usize = 64;
/// Length of a v2 blinding nonce `r_A`.
pub const REVEAL_LEN: usize = 32;
/// `part` byte marking a single-packet v2 Reveal (`id || 0x02 || 0x02 || r_A`).
pub const PART_REVEAL_V2: u8 = 0x02;
/// Header length of a v2 2-fragment introduction message:
/// `id (8) || version (1) || part (1) || total_len_be (2)`.
pub const HEADER_V2_FRAG: usize = ID_LEN + 1 + 1 + 2;
/// Content length of a v2 Reveal message: `id (8) || 0x02 (1) || 0x02 (1) || r_A (32)`.
pub const CONTENT_V2_REVEAL: usize = ID_LEN + 1 + 1 + REVEAL_LEN;
/// Shortest v2 pairing payload (`payload_A_pub` or `payload_B`).
pub const MIN_PAYLOAD_V2: usize = HEADER_LEN_V2;
/// Longest v2 pairing payload (`payload_A_pub` or `payload_B`).
pub const MAX_PAYLOAD_V2: usize = HEADER_LEN_V2 + MAX_HINTS;
/// Shortest v2 Commit+Pub / OfferSecond body (`payload_A_pub || commit_A`).
pub const MIN_COMMIT_PUB_V2: usize = MIN_PAYLOAD_V2 + COMMIT_LEN_V2;
/// Longest v2 Commit+Pub / OfferSecond body (`payload_A_pub || commit_A`).
pub const MAX_COMMIT_PUB_V2: usize = MAX_PAYLOAD_V2 + COMMIT_LEN_V2;
/// Each endpoint ends its part of an introduction this long after it
/// began, by its own timer, counting time spent suspended.
pub const TIME_LIMIT: Duration = Duration::from_secs(7 * 24 * 3600);
/// What each restart adds to the elapsed time of a persisted entry or
/// introduction.
pub const RESTART_CHARGE: Duration = Duration::from_secs(3600);
/// How often the elapsed time of a persisted entry or introduction is
/// written.
pub const ELAPSED_WRITE_INTERVAL: Duration = Duration::from_secs(3600);
/// The code is the derived 8 bytes, as a big-endian integer, modulo this.
pub const CODE_MODULUS: u64 = 1_000_000;
/// The number of digits of a code.
pub const CODE_DIGITS: usize = 6;
/// The label of the v1 code (spec 07, "Labels defined here").
pub const LABEL_INTRO_CODE: &str = "mdp1 intro code";
/// The label of the v2 code (spec 07, "Version 2 PQ-hybrid introduction").
pub const LABEL_INTRO_CODE_V2: &str = "mdp2 intro code";

/// The wait before the first resend of a kept packet.
const FIRST_RESEND_WAIT: Duration = Duration::from_secs(1);

/// An introduction identifier: 8 bytes drawn by the introducer, one per leg.
pub type Id = [u8; ID_LEN];

/// Which endpoint of an introduction this one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Offered the introduction first, with an offer of length 8. Commits
    /// before it sees the other payload. Its person reads the code out:
    /// "say this code".
    First,
    /// Offered the introduction after the first accepted, with an offer of
    /// length 40. Its person checks the code heard: "check the code you
    /// hear".
    Second,
}

impl Role {
    /// The instruction shown with the code.
    pub fn instruction(&self) -> &'static str {
        match self {
            Role::First => "say this code",
            Role::Second => "check the code you hear",
        }
    }
}

/// The local handle of one entry, given with every notice about it and
/// named by every input for it. Never used for two entries in one run of an
/// endpoint. Derived from nothing and never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryHandle(pub u64);

impl fmt::Display for EntryHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The state of an entry, as the application may see it. No secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    /// Waiting for the application to accept or refuse; `accepted` if an
    /// acceptance is recorded and waits to be acted on.
    Offered {
        /// An acceptance is recorded and waits until its message can be
        /// sealed.
        accepted: bool,
    },
    /// First endpoint: commit sealed, waiting for the other payload.
    Committed,
    /// Second endpoint: own payload sealed, waiting for the committed one.
    Answered,
    /// The candidate and the code exist. `code_given` is false while a
    /// first endpoint's payload up waits to be sealed: the code is withheld.
    Derived {
        /// Whether the code has been given to the application.
        code_given: bool,
    },
    /// Ended by a fault. Holds no secret and accepts nothing.
    Spent,
}

/// Why an entry was removed without an input of the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// Seven days elapsed on the endpoint's timer.
    TimeLimit,
    /// The endpoint cannot count suspended time and has resumed.
    Resumed,
}

/// What an introduced endpoint tells its application, each time with the
/// entry's handle and the pair the entry arrived on.
#[derive(Clone, PartialEq, Eq)]
pub enum Notice {
    /// An offer arrived on the pair with `peer`.
    Offered {
        /// The introducer.
        peer: PeerId,
        /// The entry.
        handle: EntryHandle,
    },
    /// The entry reached `derived`: the code and this endpoint's role. At a
    /// first endpoint this comes only once its payload up is sealed.
    Code {
        /// The introducer.
        peer: PeerId,
        /// The entry.
        handle: EntryHandle,
        /// Exactly six ASCII digits, leading zeros included. Show them all,
        /// in order, in two groups of three.
        code: String,
        /// Whether this endpoint was first or second.
        role: Role,
    },
    /// The entry became `spent`: a fault. It still holds its place.
    Spent {
        /// The introducer.
        peer: PeerId,
        /// The entry.
        handle: EntryHandle,
    },
    /// The entry was removed without an input of the application.
    Ended {
        /// The introducer.
        peer: PeerId,
        /// The entry.
        handle: EntryHandle,
        /// Why.
        reason: EndReason,
    },
    /// After a restart: an entry the endpoint still holds, in its present
    /// state. A code that may be given follows as [`Notice::Code`].
    Held {
        /// The introducer.
        peer: PeerId,
        /// The entry.
        handle: EntryHandle,
        /// Its state. The role is not given here: it is given with the
        /// code, which follows as [`Notice::Code`] when it may be given.
        state: EntryState,
    },
}

impl Notice {
    /// The pair the notice is about.
    pub fn peer(&self) -> PeerId {
        match self {
            Notice::Offered { peer, .. }
            | Notice::Code { peer, .. }
            | Notice::Spent { peer, .. }
            | Notice::Ended { peer, .. }
            | Notice::Held { peer, .. } => *peer,
        }
    }

    /// The entry the notice is about.
    pub fn handle(&self) -> EntryHandle {
        match self {
            Notice::Offered { handle, .. }
            | Notice::Code { handle, .. }
            | Notice::Spent { handle, .. }
            | Notice::Ended { handle, .. }
            | Notice::Held { handle, .. } => *handle,
        }
    }
}

/// Prints the kind, the pair and the handle. The code is printed: it is
/// not a secret.
impl fmt::Debug for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Notice::Offered { peer, handle } => write!(f, "Offered(peer {peer}, entry {handle})"),
            Notice::Code { peer, handle, code, role } => write!(f, "Code(peer {peer}, entry {handle}, {code}, {role:?})"),
            Notice::Spent { peer, handle } => write!(f, "Spent(peer {peer}, entry {handle})"),
            Notice::Ended { peer, handle, reason } => write!(f, "Ended(peer {peer}, entry {handle}, {reason:?})"),
            Notice::Held { peer, handle, state } => write!(f, "Held(peer {peer}, entry {handle}, {state:?})"),
        }
    }
}

/// The comparison result the application gives for a `derived` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    /// The digits were equal and exactly one of the two endpoints was
    /// first. The candidate is installed as a pair record under `as_peer`,
    /// a handle the application chooses, as for a pair made in person.
    Match {
        /// The handle for the new pair.
        as_peer: PeerId,
    },
    /// Anything else. The entry and the candidate are erased.
    NoMatch,
}

/// Why an introducer's start input started nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntroduceError {
    /// No pair has one of the handles.
    UnknownPeer,
    /// The two handles name the same pair.
    SamePeer,
    /// One of the two pair records is not `confirmed`.
    NotConfirmed,
    /// An introduction with one of the two peers is in progress.
    InProgress,
    /// One of the two pairs was stopped after a storage failure.
    Stopped,
    /// The operating system's random generator failed.
    Random,
}

impl fmt::Display for IntroduceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IntroduceError::UnknownPeer => "no pair has this handle",
            IntroduceError::SamePeer => "an introduction needs two different pairs",
            IntroduceError::NotConfirmed => "both pair records must be confirmed",
            IntroduceError::InProgress => "an introduction with this peer is in progress",
            IntroduceError::Stopped => "the pair was stopped",
            IntroduceError::Random => "random generator failed",
        })
    }
}

impl std::error::Error for IntroduceError {}

// ---------------------------------------------------------------------
// Messages

/// Kind of 2-fragment v2 introduction message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FragKindV2 {
    OfferSecond,
    CommitPub,
    Up,
    Down,
}

impl FragKindV2 {
    pub(crate) fn len_range(self) -> core::ops::RangeInclusive<usize> {
        match self {
            FragKindV2::OfferSecond | FragKindV2::CommitPub => MIN_COMMIT_PUB_V2..=MAX_COMMIT_PUB_V2,
            FragKindV2::Up | FragKindV2::Down => MIN_PAYLOAD_V2..=MAX_PAYLOAD_V2,
        }
    }
}

/// Out-of-order reassembler for 2-fragment v2 introduction messages.
#[derive(Default)]
pub(crate) struct Reassembler {
    kind: Option<FragKindV2>,
    id: Option<Id>,
    total_len: Option<u16>,
    frag0: Option<Zeroizing<Vec<u8>>>,
    frag1: Option<Zeroizing<Vec<u8>>>,
}

impl Reassembler {
    pub(crate) fn clear(&mut self) {
        self.kind = None;
        self.id = None;
        self.total_len = None;
        self.frag0 = None;
        self.frag1 = None;
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push(
        &mut self,
        expected_kind: FragKindV2,
        expected_id: Id,
        kind: FragKindV2,
        id: Id,
        part: u8,
        total_len: u16,
        chunk: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if kind != expected_kind || id != expected_id || part > 1 {
            return None;
        }
        let total = usize::from(total_len);
        if !expected_kind.len_range().contains(&total) {
            return None;
        }
        let split = total.div_ceil(2);
        let expected_chunk = if part == 0 { split } else { total - split };
        if chunk.len() != expected_chunk {
            return None;
        }
        if self.kind != Some(kind) || self.id != Some(id) || self.total_len != Some(total_len) {
            self.clear();
            self.kind = Some(kind);
            self.id = Some(id);
            self.total_len = Some(total_len);
        }
        if part == 0 {
            if self.frag0.is_none() {
                self.frag0 = Some(Zeroizing::new(chunk.to_vec()));
            }
        } else if self.frag1.is_none() {
            self.frag1 = Some(Zeroizing::new(chunk.to_vec()));
        }
        if self.frag0.is_some() && self.frag1.is_some() {
            let f0 = self.frag0.take().expect("checked");
            let f1 = self.frag1.take().expect("checked");
            self.clear();
            let mut full = Zeroizing::new(Vec::with_capacity(total));
            full.extend_from_slice(&f0);
            full.extend_from_slice(&f1);
            return Some(full);
        }
        None
    }
}

/// Splits a v2 introduction body into two framed fragment contents:
/// `id (8) || 0x02 (1) || part (1) || total_len_be (2) || chunk`.
pub(crate) fn fragment_v2(id: &Id, body: &[u8]) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    let total = body.len();
    debug_assert!(total <= usize::from(u16::MAX));
    let total_be = (total as u16).to_be_bytes();
    let split = total.div_ceil(2);
    let make = |part: u8, chunk: &[u8]| {
        let mut out = Zeroizing::new(Vec::with_capacity(HEADER_V2_FRAG + chunk.len()));
        out.extend_from_slice(id);
        out.push(VERSION_V2);
        out.push(part);
        out.extend_from_slice(&total_be);
        out.extend_from_slice(chunk);
        out
    };
    (make(0, &body[..split]), make(1, &body[split..]))
}

/// Builds a v2 OfferFirst content: `id (8) || 0x02 (1)`.
pub(crate) fn offer_first_v2_content(id: &Id) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(ID_LEN + 1));
    out.extend_from_slice(id);
    out.push(VERSION_V2);
    out
}

/// Builds a v2 Reveal content: `id (8) || 0x02 (1) || 0x02 (1) || r_a (32)`.
pub(crate) fn reveal_v2_content(id: &Id, r_a: &[u8; REVEAL_LEN]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(CONTENT_V2_REVEAL));
    out.extend_from_slice(id);
    out.push(VERSION_V2);
    out.push(PART_REVEAL_V2);
    out.extend_from_slice(r_a);
    out
}

/// Computes `commit_A = BLAKE2b-512(payload_A_pub || r_A)`.
pub(crate) fn commit_v2(payload_a: &[u8], r_a: &[u8; REVEAL_LEN]) -> [u8; COMMIT_LEN_V2] {
    *kdf::hash2_parts(&[payload_a, r_a])
}

/// A message of this file, after the length rule.
pub(crate) enum Message {
    Offer { id: Id, commit: Option<[u8; COMMIT_LEN]> },
    Commit { id: Id, commit: [u8; COMMIT_LEN] },
    Up { id: Id, payload: Zeroizing<Vec<u8>> },
    Down { id: Id, payload: Zeroizing<Vec<u8>> },
    OfferFirstV2 { id: Id },
    FragV2 { kind: FragKindV2, id: Id, part: u8, total_len: u16, chunk: Zeroizing<Vec<u8>> },
    RevealUpV2 { id: Id, r_a: Zeroizing<[u8; REVEAL_LEN]> },
    RevealDownV2 { id: Id, r_a: Zeroizing<[u8; REVEAL_LEN]> },
}

/// Applies the length rule, this file's only test of form. v1 and v2 are
/// unambiguously separated by length and version byte. Anything else is
/// ignored (`None`).
pub(crate) fn parse(typ: u8, content: &[u8]) -> Option<Message> {
    let id: Id = content.get(..ID_LEN)?.try_into().ok()?;
    let rest = &content[ID_LEN..];
    // v2 OfferFirst: id(8) || 0x02(1)
    if typ == TYPE_OFFER && rest.len() == 1 && rest[0] == VERSION_V2 {
        return Some(Message::OfferFirstV2 { id });
    }
    // v2 RevealUp / RevealDown: id(8) || 0x02(1) || 0x02(1) || r_A(32)
    if (typ == TYPE_PAYLOAD_UP || typ == TYPE_PAYLOAD_DOWN)
        && rest.len() == 2 + REVEAL_LEN
        && rest[0] == VERSION_V2
        && rest[1] == PART_REVEAL_V2
    {
        let r_a: [u8; REVEAL_LEN] = rest[2..].try_into().ok()?;
        let r_a = Zeroizing::new(r_a);
        return Some(if typ == TYPE_PAYLOAD_UP {
            Message::RevealUpV2 { id, r_a }
        } else {
            Message::RevealDownV2 { id, r_a }
        });
    }
    // v2 2-fragment framing: id(8) || 0x02(1) || part(1) || total_len(2) || chunk
    // Every v2 fragment is at least 806 bytes (> MAX_PAYLOAD = 100), so it can
    // never collide with a v1 payload carrying `version_max = 2, caps = 0`.
    if rest.len() > MAX_PAYLOAD && rest[0] == VERSION_V2 && (rest[1] == 0 || rest[1] == 1) {
        let kind = match typ {
            TYPE_OFFER => FragKindV2::OfferSecond,
            TYPE_COMMIT => FragKindV2::CommitPub,
            TYPE_PAYLOAD_UP => FragKindV2::Up,
            TYPE_PAYLOAD_DOWN => FragKindV2::Down,
            _ => return None,
        };
        let part = rest[1];
        let total_len = u16::from_be_bytes([rest[2], rest[3]]);
        let chunk = &rest[4..];
        let total = usize::from(total_len);
        if !kind.len_range().contains(&total) {
            return None;
        }
        let split = total.div_ceil(2);
        let expected_chunk = if part == 0 { split } else { total - split };
        if chunk.len() != expected_chunk {
            return None;
        }
        return Some(Message::FragV2 { kind, id, part, total_len, chunk: Zeroizing::new(chunk.to_vec()) });
    }
    // v1 framing (unchanged).
    let commit = || -> Option<[u8; COMMIT_LEN]> { rest.try_into().ok() };
    let payload_ok = (MIN_PAYLOAD..=MAX_PAYLOAD).contains(&rest.len());
    match typ {
        TYPE_OFFER if rest.is_empty() => Some(Message::Offer { id, commit: None }),
        TYPE_OFFER if rest.len() == COMMIT_LEN => Some(Message::Offer { id, commit: commit() }),
        TYPE_COMMIT if rest.len() == COMMIT_LEN => Some(Message::Commit { id, commit: commit()? }),
        TYPE_PAYLOAD_UP if payload_ok => Some(Message::Up { id, payload: Zeroizing::new(rest.to_vec()) }),
        TYPE_PAYLOAD_DOWN if payload_ok => Some(Message::Down { id, payload: Zeroizing::new(rest.to_vec()) }),
        _ => None,
    }
}

/// `id || rest`, the content of every message of this file.
fn content(id: &Id, rest: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(ID_LEN + rest.len()));
    out.extend_from_slice(id);
    out.extend_from_slice(rest);
    out
}

/// A fresh identifier from the CSPRNG.
pub(crate) fn fresh_id() -> Option<Id> {
    let mut id = [0u8; ID_LEN];
    getrandom::getrandom(&mut id).ok()?;
    Some(id)
}

/// A fresh X25519 private key from the CSPRNG, in a box of its own.
pub(crate) fn fresh_key() -> Option<Box<StaticSecret>> {
    let mut seed = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::getrandom(&mut seed[..]).ok()?;
    Some(Box::new(StaticSecret::from(*seed)))
}

/// A fresh 64-byte ML-KEM-1024 seed from the CSPRNG.
pub(crate) fn fresh_kem_seed() -> Option<Box<Zeroizing<[u8; MLKEM_SEED_LEN]>>> {
    let mut seed = Box::new(Zeroizing::new([0u8; MLKEM_SEED_LEN]));
    getrandom::getrandom(&mut seed[..]).ok()?;
    Some(seed)
}

/// A fresh 32-byte blinding nonce `r_A` from the CSPRNG.
pub(crate) fn fresh_reveal() -> Option<Box<Zeroizing<[u8; REVEAL_LEN]>>> {
    let mut r = Box::new(Zeroizing::new([0u8; REVEAL_LEN]));
    getrandom::getrandom(&mut r[..]).ok()?;
    Some(r)
}

/// A fresh 32-byte ML-KEM-1024 encapsulation randomness `m` from the CSPRNG.
pub(crate) fn fresh_encaps_m() -> Option<Box<Zeroizing<[u8; MLKEM_SS_LEN]>>> {
    let mut m = Box::new(Zeroizing::new([0u8; MLKEM_SS_LEN]));
    getrandom::getrandom(&mut m[..]).ok()?;
    Some(m)
}

// ---------------------------------------------------------------------
// Derivation and the code

/// The outputs of a derivation that succeeded: the candidate pair record
/// and the code. `e`, `K` and `prk` are already erased.
pub(crate) struct Derived {
    pub(crate) record: PairRecord,
    pub(crate) code: Zeroizing<[u8; CODE_DIGITS]>,
}

/// `f`: `0x00` if the lo endpoint is the first endpoint, `0x01` if the hi
/// endpoint is.
fn role_byte(own_side: Side, own_role: Role) -> u8 {
    match (own_side, own_role) {
        (Side::Lo, Role::First) | (Side::Hi, Role::Second) => 0x00,
        _ => 0x01,
    }
}

#[cfg(any(test, feature = "test-vectors"))]
std::thread_local! {
    static MODULUS_FOR_TESTS: core::cell::Cell<Option<u64>> = const { core::cell::Cell::new(None) };
}

/// The modulus of the code: a million, or in a test build the reduced one
/// a test of this thread has set.
fn modulus() -> u64 {
    #[cfg(any(test, feature = "test-vectors"))]
    if let Some(m) = MODULUS_FOR_TESTS.with(|c| c.get()) {
        return m;
    }
    CODE_MODULUS
}

/// Sets, for the calling thread only, a reduced modulus for the code, so
/// that a test can measure the rate of equal codes (spec 07, check 24).
/// `None` restores a million. Never in a deployed endpoint.
#[cfg(any(test, feature = "test-vectors"))]
pub fn set_code_modulus_for_tests(modulus: Option<u64>) {
    assert!(modulus.is_none_or(|m| (1..=CODE_MODULUS).contains(&m)));
    MODULUS_FOR_TESTS.with(|c| c.set(modulus));
}

/// The six ASCII digits of `value`, which is below a million, with leading
/// zeros.
fn digits(mut value: u64) -> Zeroizing<[u8; CODE_DIGITS]> {
    let mut out = Zeroizing::new([b'0'; CODE_DIGITS]);
    for i in (0..CODE_DIGITS).rev() {
        out[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    out
}

/// Every intermediate value of a derivation, for comparing against the
/// published vector. Holds secrets; test builds only.
#[cfg(any(test, feature = "test-vectors"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// The agreed version.
    pub version: u8,
    /// This endpoint's side.
    pub side: Side,
    /// `f`.
    pub f: u8,
    /// `K = DH(e, E_peer)`.
    pub k: [u8; KEY_LEN],
    /// The transcript.
    pub transcript: Vec<u8>,
    /// `H(transcript)`.
    pub salt: [u8; KEY_LEN],
    /// The `Extract` output, `prk`.
    pub prk: [u8; KEY_LEN],
    /// `PS`.
    pub ps: [u8; KEY_LEN],
    /// `root_lo`.
    pub root_lo: [u8; KEY_LEN],
    /// `root_hi`.
    pub root_hi: [u8; KEY_LEN],
    /// The 8 code bytes.
    pub code_bytes: [u8; 8],
    /// The code as a number below the modulus.
    pub code_value: u64,
    /// The six-character string given to the application.
    pub code: String,
}

/// Validation and derivation, spec 07, "Deriving the pair record". `f`
/// is given, so that a test can derive with it changed alone; every caller
/// in this crate passes [`role_byte`] of the entry's role.
///
/// `e` is taken by value: it and `K` are erased as soon as `prk` is
/// computed, and `prk` as soon as the four outputs are, or when the
/// derivation rejects (each is erased when dropped).
fn derive_with_f(
    e: Box<StaticSecret>,
    own: &[u8],
    peer: &[u8],
    f_of: impl FnOnce(Side) -> u8,
    #[cfg(any(test, feature = "test-vectors"))] trace: &mut Option<Trace>,
) -> Result<Derived, Reject> {
    // Spec 01's validation, unchanged. The only equality test on the
    // received `E` is the one below, against this entry's own `E`.
    let peer_e = pairing::validate(peer)?;
    let own_e = &own[2..34];
    let version = own[0].min(peer[0]);
    if version != VERSION {
        return Err(Reject::UnsupportedVersion);
    }
    let side = match own_e.cmp(&peer_e[..]) {
        core::cmp::Ordering::Less => Side::Lo,
        core::cmp::Ordering::Greater => Side::Hi,
        core::cmp::Ordering::Equal => return Err(Reject::OwnKey),
    };
    let k = e.diffie_hellman(&PublicKey::from(peer_e));
    if !k.was_contributory() {
        return Err(Reject::ZeroSharedSecret);
    }
    let f = f_of(side);
    let (lo, hi) = match side {
        Side::Lo => (own, peer),
        Side::Hi => (peer, own),
    };
    let mut transcript = Vec::with_capacity(6 + lo.len() + hi.len());
    transcript.push(version);
    transcript.extend_from_slice(&(lo.len() as u16).to_be_bytes());
    transcript.extend_from_slice(lo);
    transcript.extend_from_slice(&(hi.len() as u16).to_be_bytes());
    transcript.extend_from_slice(hi);
    transcript.push(f);

    let salt = kdf::hash(&transcript);
    let prk = kdf::extract(&salt, k.as_bytes());
    #[cfg(any(test, feature = "test-vectors"))]
    let k_for_trace = *k.as_bytes();
    // `prk` is computed: `e` and `K` are erased now.
    drop(k);
    drop(e);
    let mut ps = Zeroizing::new([0u8; KEY_LEN]);
    kdf::kdf(&prk, LABEL_PAIR_SECRET, b"", &mut ps[..]);
    let roots = ChainRoots {
        lo: Box::new(Zeroizing::new([0u8; KEY_LEN])),
        hi: Box::new(Zeroizing::new([0u8; KEY_LEN])),
    };
    let mut roots = roots;
    kdf::kdf(&prk, LABEL_SEAL_CHAIN, &[0x00], &mut roots.lo[..]);
    kdf::kdf(&prk, LABEL_SEAL_CHAIN, &[0x01], &mut roots.hi[..]);
    let mut code_bytes = Zeroizing::new([0u8; 8]);
    kdf::kdf(&prk, LABEL_INTRO_CODE, b"", &mut code_bytes[..]);
    #[cfg(any(test, feature = "test-vectors"))]
    let prk_for_trace = *prk;
    // The four outputs are computed: `prk` is erased now.
    drop(prk);
    let value = u64::from_be_bytes(*code_bytes) % modulus();
    let code = digits(value);

    #[cfg(any(test, feature = "test-vectors"))]
    {
        *trace = Some(Trace {
            version,
            side,
            f,
            k: k_for_trace,
            transcript: transcript.clone(),
            salt,
            prk: prk_for_trace,
            ps: *ps,
            root_lo: **roots.lo,
            root_hi: **roots.hi,
            code_bytes: *code_bytes,
            code_value: value,
            code: String::from_utf8(code.to_vec()).expect("ASCII digits"),
        });
    }
    // `code_bytes` is erased here, on return.
    let record = PairRecord::from_derivation(ps, roots, side, version, peer[1], peer[HEADER_LEN..].to_vec());
    Ok(Derived { record, code })
}

/// Every intermediate value of a v2 derivation, for comparing against the
/// published vector. Holds secrets; test builds only.
#[cfg(any(test, feature = "test-vectors"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceV2 {
    /// The agreed version (`2`).
    pub version: u8,
    /// This endpoint's side (`Lo` for First, `Hi` for Second).
    pub side: Side,
    /// `f`.
    pub f: u8,
    /// `ss_pq` from ML-KEM-1024.
    pub ss_pq: [u8; MLKEM_SS_LEN],
    /// `ss_cl = X25519(e, E_peer)`.
    pub ss_cl: [u8; KEY_LEN],
    /// The transcript.
    pub transcript: Vec<u8>,
    /// `BLAKE2b-512(transcript)`.
    pub salt: [u8; kdf::HASH2_LEN],
    /// `HKDF-BLAKE2b-512.Extract(salt, ss_pq || ss_cl)`.
    pub prk: [u8; kdf::HASH2_LEN],
    /// `PS`.
    pub ps: [u8; KEY_LEN],
    /// `root_lo`.
    pub root_lo: [u8; KEY_LEN],
    /// `root_hi`.
    pub root_hi: [u8; KEY_LEN],
    /// The 8 code bytes.
    pub code_bytes: [u8; 8],
    /// The code as a number below the modulus.
    pub code_value: u64,
    /// The six-character string given to the application.
    pub code: String,
}

/// Core v2 hybrid PQ derivation once `ss_pq` and `ss_cl` are computed.
#[allow(clippy::too_many_arguments)]
fn derive_v2_from_secrets(
    payload_a: &[u8],
    payload_b: &[u8],
    r_a: &[u8; REVEAL_LEN],
    ss_pq: Zeroizing<[u8; MLKEM_SS_LEN]>,
    ss_cl: Zeroizing<[u8; KEY_LEN]>,
    side: Side,
    peer_caps: u8,
    peer_hints: Vec<u8>,
    f: u8,
    #[cfg(any(test, feature = "test-vectors"))] trace: &mut Option<TraceV2>,
) -> Derived {
    let mut transcript = Vec::with_capacity(6 + payload_a.len() + payload_b.len() + REVEAL_LEN);
    transcript.push(VERSION_V2);
    transcript.extend_from_slice(&(payload_a.len() as u16).to_be_bytes());
    transcript.extend_from_slice(payload_a);
    transcript.extend_from_slice(&(payload_b.len() as u16).to_be_bytes());
    transcript.extend_from_slice(payload_b);
    transcript.extend_from_slice(r_a);
    transcript.push(f);

    let salt = kdf::hash2(&transcript);
    let mut ikm = Zeroizing::new([0u8; MLKEM_SS_LEN + KEY_LEN]);
    ikm[..MLKEM_SS_LEN].copy_from_slice(&ss_pq[..]);
    ikm[MLKEM_SS_LEN..].copy_from_slice(&ss_cl[..]);
    let prk = kdf::extract2(&salt, &ikm[..]);
    drop(ikm);

    let mut ps = Zeroizing::new([0u8; KEY_LEN]);
    kdf::kdf2(&prk[..], LABEL_PAIR_SECRET_V2, b"", &mut ps[..]);
    let mut roots = ChainRoots {
        lo: Box::new(Zeroizing::new([0u8; KEY_LEN])),
        hi: Box::new(Zeroizing::new([0u8; KEY_LEN])),
    };
    kdf::kdf2(&prk[..], LABEL_SEAL_CHAIN_V2, &[0x00], &mut roots.lo[..]);
    kdf::kdf2(&prk[..], LABEL_SEAL_CHAIN_V2, &[0x01], &mut roots.hi[..]);
    let mut code_bytes = Zeroizing::new([0u8; 8]);
    kdf::kdf2(&prk[..], LABEL_INTRO_CODE_V2, b"", &mut code_bytes[..]);
    #[cfg(any(test, feature = "test-vectors"))]
    let prk_for_trace = *prk;
    drop(prk);

    let value = u64::from_be_bytes(*code_bytes) % modulus();
    let code = digits(value);
    #[cfg(any(test, feature = "test-vectors"))]
    {
        *trace = Some(TraceV2 {
            version: VERSION_V2,
            side,
            f,
            ss_pq: *ss_pq,
            ss_cl: *ss_cl,
            transcript: transcript.clone(),
            salt,
            prk: prk_for_trace,
            ps: *ps,
            root_lo: **roots.lo,
            root_hi: **roots.hi,
            code_bytes: *code_bytes,
            code_value: value,
            code: String::from_utf8(code.to_vec()).expect("ASCII digits"),
        });
    }
    drop(ss_pq);
    drop(ss_cl);
    let record = PairRecord::from_derivation(ps, roots, side, VERSION_V2, peer_caps, peer_hints);
    Derived { record, code }
}

/// First endpoint (`A`, `Side::Lo`) validates `payload_b` (v2 Answer),
/// decapsulates `ct_B` with `kem_seed`, computes `X25519(e, E_B)`, and derives.
pub(crate) fn derive_v2_first(
    e: Box<StaticSecret>,
    kem_seed: Box<Zeroizing<[u8; MLKEM_SEED_LEN]>>,
    own_payload_a: &[u8],
    payload_b: &[u8],
    r_a: &[u8; REVEAL_LEN],
    #[cfg(any(test, feature = "test-vectors"))] trace: &mut Option<TraceV2>,
) -> Result<Derived, Reject> {
    let (peer_e, ct_bytes) = pairing::validate_answer_v2(payload_b)?;
    let own_e = PublicKey::from(&*e);
    if own_e.as_bytes() == &peer_e {
        return Err(Reject::OwnKey);
    }
    let ss_cl_dh = e.diffie_hellman(&PublicKey::from(peer_e));
    if !ss_cl_dh.was_contributory() {
        return Err(Reject::ZeroSharedSecret);
    }
    let ss_cl = Zeroizing::new(*ss_cl_dh.as_bytes());
    drop(ss_cl_dh);
    drop(e);

    let seed_arr: Seed = (*kem_seed)[..].try_into().expect("64-byte seed");
    let dk = Box::new(DecapsulationKey::<MlKem1024>::from_seed(seed_arr));
    drop(kem_seed);
    let ct: Ciphertext<MlKem1024> = ct_bytes[..].try_into().map_err(|_| Reject::Length)?;
    let ss_pq_raw = Zeroizing::new(dk.decapsulate(&ct));
    drop(dk);
    let mut ss_pq = Zeroizing::new([0u8; MLKEM_SS_LEN]);
    ss_pq.copy_from_slice(&ss_pq_raw[..]);
    drop(ss_pq_raw);

    let peer_caps = payload_b[1];
    let peer_hints = payload_b[HEADER_LEN_V2..].to_vec();
    let f = role_byte(Side::Lo, Role::First);
    Ok(derive_v2_from_secrets(
        own_payload_a,
        payload_b,
        r_a,
        ss_pq,
        ss_cl,
        Side::Lo,
        peer_caps,
        peer_hints,
        f,
        #[cfg(any(test, feature = "test-vectors"))]
        trace,
    ))
}

/// Second endpoint (`B`, `Side::Hi`) verifies `commit_A` in constant time
/// after receiving `r_A`, then derives from its held `ss_pq` and `ss_cl`.
#[allow(clippy::boxed_local)]
pub(crate) fn derive_v2_second(
    payload_a: &[u8],
    commit_a: &[u8; COMMIT_LEN_V2],
    own_payload_b: &[u8],
    r_a: &[u8; REVEAL_LEN],
    ss_pq: Box<Zeroizing<[u8; MLKEM_SS_LEN]>>,
    ss_cl: Box<Zeroizing<[u8; KEY_LEN]>>,
    #[cfg(any(test, feature = "test-vectors"))] trace: &mut Option<TraceV2>,
) -> Result<Derived, Reject> {
    let expected = commit_v2(payload_a, r_a);
    if !bool::from(expected.ct_eq(commit_a)) {
        return Err(Reject::Length);
    }
    let peer_caps = payload_a[1];
    let peer_hints = payload_a[HEADER_LEN_V2..].to_vec();
    let f = role_byte(Side::Hi, Role::Second);
    Ok(derive_v2_from_secrets(
        payload_a,
        own_payload_b,
        r_a,
        *ss_pq,
        *ss_cl,
        Side::Hi,
        peer_caps,
        peer_hints,
        f,
        #[cfg(any(test, feature = "test-vectors"))]
        trace,
    ))
}

/// v2 derivation trace for First endpoint (`A`). For the published vector.
#[cfg(any(test, feature = "test-vectors"))]
pub fn derive_v2_first_for_tests(
    e_a: [u8; KEY_LEN],
    kem_seed_a: [u8; MLKEM_SEED_LEN],
    payload_a: &[u8],
    payload_b: &[u8],
    r_a: [u8; REVEAL_LEN],
) -> Result<TraceV2, Reject> {
    let mut trace = None;
    derive_v2_first(
        Box::new(StaticSecret::from(e_a)),
        Box::new(Zeroizing::new(kem_seed_a)),
        payload_a,
        payload_b,
        &r_a,
        &mut trace,
    )?;
    Ok(trace.expect("trace set on success"))
}

/// Validates `peer` and derives the candidate record and the code for an
/// endpoint of `role` that holds `e` and sent `own`.
pub(crate) fn derive(e: Box<StaticSecret>, own: &[u8], peer: &[u8], role: Role) -> Result<Derived, Reject> {
    derive_with_f(
        e,
        own,
        peer,
        |side| role_byte(side, role),
        #[cfg(any(test, feature = "test-vectors"))]
        &mut None,
    )
}

/// The derivation of an endpoint that holds the private key `e` and sent
/// `own`, with every intermediate value. For the published vector.
#[cfg(any(test, feature = "test-vectors"))]
pub fn derive_for_tests(e: [u8; KEY_LEN], own: &[u8], peer: &[u8], role: Role) -> Result<Trace, Reject> {
    let mut trace = None;
    derive_with_f(Box::new(StaticSecret::from(e)), own, peer, |side| role_byte(side, role), &mut trace)?;
    Ok(trace.expect("a derivation that succeeds leaves its trace"))
}

/// [`derive_for_tests`] with `f` given directly, so that a test can change
/// it alone (spec 07, check 3).
#[cfg(any(test, feature = "test-vectors"))]
pub fn derive_with_f_for_tests(e: [u8; KEY_LEN], own: &[u8], peer: &[u8], f: u8) -> Result<Trace, Reject> {
    let mut trace = None;
    derive_with_f(Box::new(StaticSecret::from(e)), own, peer, |_| f, &mut trace)?;
    Ok(trace.expect("a derivation that succeeds leaves its trace"))
}

/// The candidate record an endpoint would derive, with its chain roots, so
/// that a test can seal a datagram under it (spec 07, check 9).
#[cfg(any(test, feature = "test-vectors"))]
pub fn candidate_for_tests(e: [u8; KEY_LEN], own: &[u8], peer: &[u8], role: Role) -> Result<PairRecord, Reject> {
    derive(Box::new(StaticSecret::from(e)), own, peer, role).map(|d| d.record)
}

/// A payload as an introduced endpoint builds it, for a test that holds
/// the private key.
#[cfg(any(test, feature = "test-vectors"))]
pub fn payload_for_tests(e: [u8; KEY_LEN], caps: u8, hints: &[u8]) -> Vec<u8> {
    let public = PublicKey::from(&StaticSecret::from(e));
    pairing::build_payload(public.as_bytes(), VERSION, caps, hints)
}

// ---------------------------------------------------------------------
// Time

/// Elapsed time toward the time limit, on the endpoint's timer: `base` at
/// the reading `since`, counting on from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timer {
    base: Duration,
    since: Duration,
}

impl Timer {
    pub(crate) fn start(now: Duration) -> Self {
        Self { base: Duration::ZERO, since: now }
    }

    /// A timer restored at a restart: the elapsed time stored, plus the
    /// hour each restart adds.
    pub(crate) fn restored(stored: Duration, now: Duration) -> Self {
        Self { base: stored.saturating_add(RESTART_CHARGE), since: now }
    }

    pub(crate) fn elapsed(&self, now: Duration) -> Duration {
        self.base.saturating_add(now.saturating_sub(self.since))
    }

    pub(crate) fn expired(&self, now: Duration) -> bool {
        self.elapsed(now) >= TIME_LIMIT
    }

    /// The reading at which the time limit is reached.
    pub(crate) fn expires_at(&self) -> Duration {
        match TIME_LIMIT.checked_sub(self.base) {
            Some(left) => self.since.saturating_add(left),
            None => self.since,
        }
    }

    fn to_ms(self, now: Duration) -> u64 {
        u64::try_from(self.elapsed(now).as_millis()).unwrap_or(u64::MAX)
    }
}

/// A sealed packet flight (1 packet for v1 and v2 OfferFirst/Reveal, 2 for
/// v2 fragmented messages) kept for sending again, and when.
///
/// Rounds: the first when the packet is sealed, the second 1 second later,
/// each later one twice the time since the first after the one before. A
/// round with no current address sends nothing and is used all the same.
pub(crate) struct Kept {
    pub(crate) packets: Vec<Vec<u8>>,
    /// The reading of the first round.
    first: Duration,
    /// Time counted toward the schedule before `first`, carried across a
    /// restart.
    carried: Duration,
    next: Option<Duration>,
}

impl Kept {
    /// A single packet sent for the first time at `now`.
    pub(crate) fn new(packet: Vec<u8>, now: Duration) -> Self {
        Self { packets: vec![packet], first: now, carried: Duration::ZERO, next: now.checked_add(FIRST_RESEND_WAIT) }
    }

    /// A flight of one or two packets sent for the first time at `now`.
    pub(crate) fn new_many(packets: Vec<Vec<u8>>, now: Duration) -> Self {
        Self { packets, first: now, carried: Duration::ZERO, next: now.checked_add(FIRST_RESEND_WAIT) }
    }

    fn since_first(&self, now: Duration) -> Duration {
        self.carried.saturating_add(now.saturating_sub(self.first))
    }

    /// When the next round is due.
    pub(crate) fn next(&self) -> Option<Duration> {
        self.next
    }

    pub(crate) fn due(&self, now: Duration) -> bool {
        self.next.is_some_and(|next| next <= now)
    }

    /// After a round run at `now`, sent or not: when the next is due.
    pub(crate) fn after_round(&mut self, now: Duration) {
        let since = self.since_first(now);
        self.next = since.checked_mul(2).and_then(|wait| now.checked_add(wait.max(FIRST_RESEND_WAIT)));
    }

    /// A new session with the peer became current: the wait returns to 1
    /// second.
    pub(crate) fn restart_wait(&mut self, now: Duration) {
        self.first = now;
        self.carried = Duration::ZERO;
        self.next = now.checked_add(FIRST_RESEND_WAIT);
    }

    fn restored_many(packets: Vec<Vec<u8>>, since: Duration, now: Duration) -> Self {
        let next = since.checked_mul(2).and_then(|wait| now.checked_add(wait.max(FIRST_RESEND_WAIT)));
        Self { packets, first: now, carried: since, next }
    }
}

impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total: usize = self.packets.iter().map(Vec::len).sum();
        write!(f, "Kept({} pkts, {} bytes, next {:?})", self.packets.len(), total, self.next)
    }
}

// ---------------------------------------------------------------------
// The introduced endpoint

/// A recorded acceptance: what the payload will carry once it can be
/// sealed. Nothing is generated before then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Acceptance {
    pub(crate) caps: u8,
    pub(crate) hints: Vec<u8>,
}

/// The state of an entry, with what it holds.
pub(crate) enum Stage {
    Offered { commit: Option<[u8; COMMIT_LEN]>, acceptance: Option<Acceptance> },
    Committed { e: Box<StaticSecret>, own: Zeroizing<Vec<u8>> },
    Answered { e: Box<StaticSecret>, own: Zeroizing<Vec<u8>>, commit: [u8; COMMIT_LEN] },
    /// `pending` is the first endpoint's own payload (v1) or 32-byte `r_A`
    /// (v2) while its message waits to be sealed; the code is withheld until
    /// then.
    Derived { candidate: Box<PairRecord>, code: Zeroizing<[u8; CODE_DIGITS]>, pending: Option<Zeroizing<Vec<u8>>> },
    Spent,
    /// v2 PQ-hybrid offered entry. First holds `None`/`None`; Second holds
    /// `payload_A_pub` and `commit_A`.
    OfferedV2 {
        payload_a: Option<Zeroizing<Vec<u8>>>,
        commit_a: Option<[u8; COMMIT_LEN_V2]>,
        acceptance: Option<Acceptance>,
    },
    /// v2 First endpoint after sealing Commit+Pub (`payload_A_pub || commit_A`).
    /// ML-KEM-1024 decapsulation key is stored strictly as its 64-byte seed.
    CommittedV2 {
        e: Box<StaticSecret>,
        kem_seed: Box<Zeroizing<[u8; MLKEM_SEED_LEN]>>,
        r_a: Box<Zeroizing<[u8; REVEAL_LEN]>>,
        own: Zeroizing<Vec<u8>>,
    },
    /// v2 Second endpoint after sealing `payload_B`, awaiting `RevealDownV2`.
    AnsweredV2 {
        payload_a: Zeroizing<Vec<u8>>,
        commit_a: [u8; COMMIT_LEN_V2],
        own: Zeroizing<Vec<u8>>,
        ss_pq: Box<Zeroizing<[u8; MLKEM_SS_LEN]>>,
        ss_cl: Box<Zeroizing<[u8; KEY_LEN]>>,
    },
}

/// One entry: an introduction offered to this endpoint on one pair.
pub(crate) struct Entry {
    pub(crate) handle: EntryHandle,
    pub(crate) id: Id,
    pub(crate) role: Role,
    pub(crate) stage: Stage,
    pub(crate) timer: Timer,
    pub(crate) kept: Option<Kept>,
    /// In-memory fragment reassembler for 2-fragment v2 messages.
    pub(crate) reasm: Reassembler,
}

/// What a payload down did to an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Taken {
    /// Not for this entry, or not at the step that takes one: nothing.
    Ignored,
    /// The entry is `derived`.
    Derived,
    /// The entry is `spent`.
    Fault,
}

/// The message an accepted entry seals, and the stage it then enters.
pub(crate) struct Answer {
    pub(crate) typ: u8,
    pub(crate) content: Zeroizing<Vec<u8>>,
    /// If `Some`, `content` and `frag1` are sealed as a 2-fragment v2 pair.
    pub(crate) frag1: Option<Zeroizing<Vec<u8>>>,
    pub(crate) next: Stage,
}

impl Entry {
    pub(crate) fn new(handle: EntryHandle, id: Id, commit: Option<[u8; COMMIT_LEN]>, now: Duration) -> Self {
        let role = if commit.is_some() { Role::Second } else { Role::First };
        Self {
            handle,
            id,
            role,
            stage: Stage::Offered { commit, acceptance: None },
            timer: Timer::start(now),
            kept: None,
            reasm: Reassembler::default(),
        }
    }

    pub(crate) fn new_v2(
        handle: EntryHandle,
        id: Id,
        offer: Option<(Zeroizing<Vec<u8>>, [u8; COMMIT_LEN_V2])>,
        now: Duration,
    ) -> Self {
        let (role, payload_a, commit_a) = match offer {
            None => (Role::First, None, None),
            Some((p, c)) => (Role::Second, Some(p), Some(c)),
        };
        Self {
            handle,
            id,
            role,
            stage: Stage::OfferedV2 { payload_a, commit_a, acceptance: None },
            timer: Timer::start(now),
            kept: None,
            reasm: Reassembler::default(),
        }
    }

    pub(crate) fn state(&self) -> EntryState {
        match &self.stage {
            Stage::Offered { acceptance, .. } | Stage::OfferedV2 { acceptance, .. } => {
                EntryState::Offered { accepted: acceptance.is_some() }
            }
            Stage::Committed { .. } | Stage::CommittedV2 { .. } => EntryState::Committed,
            Stage::Answered { .. } | Stage::AnsweredV2 { .. } => EntryState::Answered,
            Stage::Derived { pending, .. } => EntryState::Derived { code_given: pending.is_none() },
            Stage::Spent => EntryState::Spent,
        }
    }

    /// The code, once it may be given to the application.
    pub(crate) fn code(&self) -> Option<String> {
        match &self.stage {
            Stage::Derived { code, pending: None, .. } => Some(String::from_utf8(code.to_vec()).expect("ASCII digits")),
            _ => None,
        }
    }

    /// Records an acceptance. Only an entry in `offered` with none recorded
    /// takes one; a second changes nothing.
    pub(crate) fn accept(&mut self, acceptance: Acceptance) -> bool {
        match &mut self.stage {
            Stage::Offered { acceptance: slot @ None, .. } | Stage::OfferedV2 { acceptance: slot @ None, .. } => {
                *slot = Some(acceptance);
                true
            }
            _ => false,
        }
    }

    /// The content length (per fragment if 2-fragment) this entry waits to
    /// seal, and whether it requires 2 contiguous data-credit slots.
    pub(crate) fn waiting_spec(&self) -> Option<(usize, bool)> {
        match &self.stage {
            Stage::Offered { acceptance: Some(_), .. } if self.role == Role::First => Some((ID_LEN + COMMIT_LEN, false)),
            Stage::Offered { acceptance: Some(acceptance), .. } => {
                Some((ID_LEN + HEADER_LEN + acceptance.hints.len(), false))
            }
            Stage::OfferedV2 { acceptance: Some(acceptance), .. } if self.role == Role::First => {
                let total = HEADER_LEN_V2 + acceptance.hints.len() + COMMIT_LEN_V2;
                Some((HEADER_V2_FRAG + total.div_ceil(2), true))
            }
            Stage::OfferedV2 { acceptance: Some(acceptance), .. } => {
                let total = HEADER_LEN_V2 + acceptance.hints.len();
                Some((HEADER_V2_FRAG + total.div_ceil(2), true))
            }
            Stage::Derived { pending: Some(own), candidate, .. } if candidate.version() == VERSION_V2 => {
                debug_assert_eq!(own.len(), REVEAL_LEN);
                Some((CONTENT_V2_REVEAL, false))
            }
            Stage::Derived { pending: Some(own), .. } => Some((ID_LEN + own.len(), false)),
            _ => None,
        }
    }

    /// Whether the entry waits for a fresh X25519 key before it can seal.
    pub(crate) fn needs_key(&self) -> bool {
        matches!(self.stage, Stage::Offered { acceptance: Some(_), .. } | Stage::OfferedV2 { acceptance: Some(_), .. })
    }

    /// Whether the entry waits for fresh v2 PQ material (`kem_seed`, `r_A`, or
    /// `encaps_m`) before it can seal.
    pub(crate) fn is_v2_accept_pending(&self) -> Option<Role> {
        match self.stage {
            Stage::OfferedV2 { acceptance: Some(_), .. } => Some(self.role),
            _ => None,
        }
    }

    /// For an accepted v1 entry: the payload from the fresh key `e`, the
    /// message to seal and the stage after it.
    pub(crate) fn answer(&self, e: Box<StaticSecret>) -> Option<Answer> {
        let Stage::Offered { commit, acceptance: Some(acceptance) } = &self.stage else { return None };
        let public = PublicKey::from(&*e);
        let own = Zeroizing::new(pairing::build_payload(public.as_bytes(), VERSION, acceptance.caps, &acceptance.hints));
        Some(match (self.role, commit) {
            (Role::First, _) => Answer {
                typ: TYPE_COMMIT,
                content: content(&self.id, &kdf::hash(&own)),
                frag1: None,
                next: Stage::Committed { e, own },
            },
            (Role::Second, Some(commit)) => Answer {
                typ: TYPE_PAYLOAD_UP,
                content: content(&self.id, &own),
                frag1: None,
                next: Stage::Answered { e, own, commit: *commit },
            },
            (Role::Second, None) => return None,
        })
    }

    /// For an accepted v2 First entry: builds `payload_A_pub || commit_A`,
    /// splits into 2 fragments, and transitions to `CommittedV2` (storing only
    /// the 64-byte ML-KEM seed).
    pub(crate) fn answer_v2_first(
        &self,
        e: Box<StaticSecret>,
        kem_seed: Box<Zeroizing<[u8; MLKEM_SEED_LEN]>>,
        r_a: Box<Zeroizing<[u8; REVEAL_LEN]>>,
    ) -> Option<Answer> {
        let Stage::OfferedV2 { acceptance: Some(acceptance), .. } = &self.stage else { return None };
        if self.role != Role::First {
            return None;
        }
        let seed_arr: Seed = (*kem_seed)[..].try_into().ok()?;
        let dk = Box::new(DecapsulationKey::<MlKem1024>::from_seed(seed_arr));
        let ek_bytes: [u8; pairing::MLKEM_EK_LEN] = dk.encapsulation_key().to_bytes()[..].try_into().ok()?;
        drop(dk);
        let public = PublicKey::from(&*e);
        let own = Zeroizing::new(pairing::build_offer_v2(
            public.as_bytes(),
            &ek_bytes,
            VERSION_V2,
            acceptance.caps,
            &acceptance.hints,
        ));
        let commit_a = commit_v2(&own, &r_a);
        let mut body = Zeroizing::new(Vec::with_capacity(own.len() + COMMIT_LEN_V2));
        body.extend_from_slice(&own);
        body.extend_from_slice(&commit_a);
        let (f0, f1) = fragment_v2(&self.id, &body);
        Some(Answer {
            typ: TYPE_COMMIT,
            content: f0,
            frag1: Some(f1),
            next: Stage::CommittedV2 { e, kem_seed, r_a, own },
        })
    }

    /// For an accepted v2 Second entry: validates `payload_A_pub`, encapsulates
    /// `(ct_B, ss_pq)`, computes `ss_cl`, splits `payload_B` into 2 fragments,
    /// and transitions to `AnsweredV2`. Returns `Err(Reject)` if `payload_A_pub`
    /// fails validation (caller should mark the entry `Spent`).
    pub(crate) fn answer_v2_second(
        &self,
        e: Box<StaticSecret>,
        encaps_m: Box<Zeroizing<[u8; MLKEM_SS_LEN]>>,
    ) -> Result<Answer, Reject> {
        let Stage::OfferedV2 { payload_a: Some(payload_a), commit_a: Some(commit_a), acceptance: Some(acceptance) } =
            &self.stage
        else {
            return Err(Reject::Length);
        };
        if self.role != Role::Second {
            return Err(Reject::WrongRole);
        }
        let (peer_e, ek_a) = pairing::validate_offer_v2(payload_a)?;
        let own_e = PublicKey::from(&*e);
        if own_e.as_bytes() == &peer_e {
            return Err(Reject::OwnKey);
        }
        let ss_cl_dh = e.diffie_hellman(&PublicKey::from(peer_e));
        if !ss_cl_dh.was_contributory() {
            return Err(Reject::ZeroSharedSecret);
        }
        let ss_cl = Box::new(Zeroizing::new(*ss_cl_dh.as_bytes()));
        drop(ss_cl_dh);
        drop(e);

        let m_arr: B32 = (*encaps_m)[..].try_into().map_err(|_| Reject::Length)?;
        let (ct, ss_pq_raw) = ek_a.encapsulate_deterministic(&m_arr);
        drop(encaps_m);
        let mut ct_bytes = [0u8; pairing::MLKEM_CT_LEN];
        ct_bytes.copy_from_slice(&ct[..]);
        let mut ss_pq = Box::new(Zeroizing::new([0u8; MLKEM_SS_LEN]));
        ss_pq.copy_from_slice(&ss_pq_raw[..]);

        let own = Zeroizing::new(pairing::build_answer_v2(
            own_e.as_bytes(),
            &ct_bytes,
            VERSION_V2,
            acceptance.caps,
            &acceptance.hints,
        ));
        let (f0, f1) = fragment_v2(&self.id, &own);
        Ok(Answer {
            typ: TYPE_PAYLOAD_UP,
            content: f0,
            frag1: Some(f1),
            next: Stage::AnsweredV2 { payload_a: payload_a.clone(), commit_a: *commit_a, own, ss_pq, ss_cl },
        })
    }

    /// For a first entry whose payload up (v1) or RevealUp (v2) waits: the
    /// message content to seal.
    pub(crate) fn pending_up(&self) -> Option<Zeroizing<Vec<u8>>> {
        match &self.stage {
            Stage::Derived { pending: Some(data), candidate, .. } if candidate.version() == VERSION_V2 => {
                let r_a: &[u8; REVEAL_LEN] = data.as_slice().try_into().ok()?;
                Some(reveal_v2_content(&self.id, r_a))
            }
            Stage::Derived { pending: Some(own), .. } => Some(content(&self.id, own)),
            _ => None,
        }
    }

    /// The payload up is sealed: the pending mark is cleared.
    pub(crate) fn up_sealed(&mut self) {
        if let Stage::Derived { pending, .. } = &mut self.stage {
            *pending = None;
        }
    }

    /// A payload down with this entry's `id` opened. Only `committed` (first)
    /// and `answered` (second) take one; either way the entry leaves that
    /// state, so it takes at most one. `e` is erased in both outcomes.
    pub(crate) fn take_down(&mut self, payload: &[u8]) -> Taken {
        let stage = core::mem::replace(&mut self.stage, Stage::Spent);
        let result = match stage {
            Stage::Committed { e, own } => derive(e, &own, payload, Role::First).map(|d| (d, Some(own))),
            Stage::Answered { e, own, commit } => {
                if kdf::hash(payload) != commit {
                    Err(Reject::Length)
                } else {
                    derive(e, &own, payload, Role::Second).map(|d| (d, None))
                }
            }
            other => {
                self.stage = other;
                return Taken::Ignored;
            }
        };
        // The next message of the introduction opened: resending stops.
        self.kept = None;
        match result {
            Ok((d, pending)) => {
                self.stage = Stage::Derived { candidate: Box::new(d.record), code: d.code, pending };
                Taken::Derived
            }
            Err(_) => Taken::Fault,
        }
    }

    /// Handles a v2 `PayloadDown` (assembled from 2 fragments) at First (`A`).
    pub(crate) fn take_down_v2(&mut self, payload_b: &[u8]) -> Taken {
        let stage = core::mem::replace(&mut self.stage, Stage::Spent);
        let result = match stage {
            Stage::CommittedV2 { e, kem_seed, r_a, own } => derive_v2_first(
                e,
                kem_seed,
                &own,
                payload_b,
                &r_a,
                #[cfg(any(test, feature = "test-vectors"))]
                &mut None,
            )
            .map(|d| (d, Some(Zeroizing::new(r_a.to_vec())))),
            other => {
                self.stage = other;
                return Taken::Ignored;
            }
        };
        self.kept = None;
        self.reasm.clear();
        match result {
            Ok((d, pending)) => {
                self.stage = Stage::Derived { candidate: Box::new(d.record), code: d.code, pending };
                Taken::Derived
            }
            Err(_) => Taken::Fault,
        }
    }

    /// Handles a v2 `RevealDownV2` at Second (`B`), verifying `commit_A` in
    /// constant time before deriving.
    pub(crate) fn take_reveal_v2(&mut self, r_a: &[u8; REVEAL_LEN]) -> Taken {
        let stage = core::mem::replace(&mut self.stage, Stage::Spent);
        let result = match stage {
            Stage::AnsweredV2 { payload_a, commit_a, own, ss_pq, ss_cl } => derive_v2_second(
                &payload_a,
                &commit_a,
                &own,
                r_a,
                ss_pq,
                ss_cl,
                #[cfg(any(test, feature = "test-vectors"))]
                &mut None,
            ),
            other => {
                self.stage = other;
                return Taken::Ignored;
            }
        };
        self.kept = None;
        self.reasm.clear();
        match result {
            Ok(d) => {
                self.stage = Stage::Derived { candidate: Box::new(d.record), code: d.code, pending: None };
                Taken::Derived
            }
            Err(_) => Taken::Fault,
        }
    }

    /// Whether `installed` is this entry's candidate: the same pair secret
    /// and the same side. For the recovery check at startup. The side
    /// matters: an endpoint introduced to itself holds two candidates with
    /// one secret and opposite sides (spec 07, "What this file does not
    /// do"), and installing one does not install the other.
    pub(crate) fn candidate_is(&self, installed: &PairRecord) -> bool {
        match &self.stage {
            Stage::Derived { candidate, .. } => {
                candidate.side() == installed.side() && candidate.pair_secret() == installed.pair_secret()
            }
            _ => false,
        }
    }

    /// Takes the candidate out for installation. Only a `derived` entry
    /// whose code has been given has one to take.
    pub(crate) fn take_candidate(&mut self) -> Option<PairRecord> {
        match core::mem::replace(&mut self.stage, Stage::Spent) {
            Stage::Derived { candidate, pending: None, .. } => Some(*candidate),
            other => {
                self.stage = other;
                None
            }
        }
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Entry({}, {:?}, {:?})", self.handle, self.role, self.state())
    }
}

// ---------------------------------------------------------------------
// The introducer

/// Where an introduction stands at the introducer: a message to seal, or a
/// message to wait for.
pub(crate) enum Step {
    /// Step 1 (v1): the offer of length 8 to the first endpoint.
    OfferFirst,
    AwaitCommit,
    /// Step 2 (v1): the offer of length 40 to the second endpoint.
    OfferSecond { commit: [u8; COMMIT_LEN] },
    AwaitSecondUp,
    /// Step 3 (v1): the second endpoint's payload, down to the first.
    DownFirst { payload: Zeroizing<Vec<u8>> },
    AwaitFirstUp,
    /// Step 4 (v1): the first endpoint's payload, down to the second.
    DownSecond { payload: Zeroizing<Vec<u8>> },
    /// Step 1 (v2 PQ): OfferFirst (`id || 0x02`) to First.
    OfferFirstV2,
    /// Awaiting 2-fragment Commit+Pub (`payload_A_pub || commit_A`) from First.
    AwaitCommitPubV2,
    /// Step 2 (v2 PQ): 2-fragment OfferSecond (`payload_A_pub || commit_A`) to Second.
    OfferSecondV2 { body: Zeroizing<Vec<u8>> },
    /// Awaiting 2-fragment PayloadUp (`payload_B`) from Second.
    AwaitSecondUpV2,
    /// Step 3 (v2 PQ): 2-fragment PayloadDown (`payload_B`) to First.
    DownFirstV2 { payload: Zeroizing<Vec<u8>> },
    /// Awaiting 1-packet RevealUp (`r_A`) from First.
    AwaitFirstRevealV2,
    /// Step 4 (v2 PQ): 1-packet RevealDown (`r_A`) to Second.
    DownSecondRevealV2 { r_a: Zeroizing<[u8; REVEAL_LEN]> },
}

impl Step {
    fn code(&self) -> u8 {
        match self {
            Step::OfferFirst => 0,
            Step::AwaitCommit => 1,
            Step::OfferSecond { .. } => 2,
            Step::AwaitSecondUp => 3,
            Step::DownFirst { .. } => 4,
            Step::AwaitFirstUp => 5,
            Step::DownSecond { .. } => 6,
            Step::OfferFirstV2 => 10,
            Step::AwaitCommitPubV2 => 11,
            Step::OfferSecondV2 { .. } => 12,
            Step::AwaitSecondUpV2 => 13,
            Step::DownFirstV2 { .. } => 14,
            Step::AwaitFirstRevealV2 => 15,
            Step::DownSecondRevealV2 { .. } => 16,
        }
    }

    fn expected_version(&self) -> u64 {
        let code = self.code();
        if code >= 10 {
            u64::from(code - 10) + 1
        } else {
            u64::from(code) + 1
        }
    }
}

/// One introduction in progress at the introducer. It holds no private
/// key, no Diffie-Hellman result and no code: none ever reaches it.
pub(crate) struct Introduction {
    pub(crate) first: PeerId,
    pub(crate) second: PeerId,
    pub(crate) id_first: Id,
    pub(crate) id_second: Id,
    pub(crate) step: Step,
    pub(crate) timer: Timer,
    /// The packet(s) kept for resending on the leg to the first endpoint, and
    /// on the leg to the second.
    pub(crate) kept_first: Option<Kept>,
    pub(crate) kept_second: Option<Kept>,
    /// In-memory fragment reassembler for 2-fragment v2 messages arriving on
    /// either leg.
    pub(crate) reasm: Reassembler,
    /// The pair whose stored state holds this introduction, if it is
    /// stored; and the number of the change it was stored at.
    pub(crate) home: Option<PeerId>,
    pub(crate) version: u64,
}

/// What the introducer keeps once its part is complete: the sealed bytes
/// of step 4, their resend schedule and the time left. No identifier and no
/// reference to the other pair.
pub(crate) struct FinalRetry {
    pub(crate) kept: Kept,
    pub(crate) timer: Timer,
}

impl Introduction {
    pub(crate) fn new(first: PeerId, second: PeerId, id_first: Id, id_second: Id, now: Duration) -> Self {
        Self {
            first,
            second,
            id_first,
            id_second,
            step: Step::OfferFirst,
            timer: Timer::start(now),
            kept_first: None,
            kept_second: None,
            reasm: Reassembler::default(),
            home: None,
            version: 0,
        }
    }

    pub(crate) fn new_v2(first: PeerId, second: PeerId, id_first: Id, id_second: Id, now: Duration) -> Self {
        Self {
            first,
            second,
            id_first,
            id_second,
            step: Step::OfferFirstV2,
            timer: Timer::start(now),
            kept_first: None,
            kept_second: None,
            reasm: Reassembler::default(),
            home: None,
            version: 0,
        }
    }

    pub(crate) fn involves(&self, peer: PeerId) -> bool {
        self.first == peer || self.second == peer
    }

    /// The message this introduction waits to seal: the pair, the type, the
    /// content (or first fragment), and optional second fragment.
    #[allow(clippy::type_complexity)]
    pub(crate) fn waiting(&self) -> Option<(PeerId, u8, Zeroizing<Vec<u8>>, Option<Zeroizing<Vec<u8>>>)> {
        match &self.step {
            Step::OfferFirst => Some((self.first, TYPE_OFFER, content(&self.id_first, &[]), None)),
            Step::OfferSecond { commit } => Some((self.second, TYPE_OFFER, content(&self.id_second, commit), None)),
            Step::DownFirst { payload } => Some((self.first, TYPE_PAYLOAD_DOWN, content(&self.id_first, payload), None)),
            Step::DownSecond { payload } => Some((self.second, TYPE_PAYLOAD_DOWN, content(&self.id_second, payload), None)),
            Step::OfferFirstV2 => Some((self.first, TYPE_OFFER, offer_first_v2_content(&self.id_first), None)),
            Step::OfferSecondV2 { body } => {
                let (f0, f1) = fragment_v2(&self.id_second, body);
                Some((self.second, TYPE_OFFER, f0, Some(f1)))
            }
            Step::DownFirstV2 { payload } => {
                let (f0, f1) = fragment_v2(&self.id_first, payload);
                Some((self.first, TYPE_PAYLOAD_DOWN, f0, Some(f1)))
            }
            Step::DownSecondRevealV2 { r_a } => {
                Some((self.second, TYPE_PAYLOAD_DOWN, reveal_v2_content(&self.id_second, r_a), None))
            }
            _ => None,
        }
    }

    /// The waiting message is sealed: the step moves on, and the commit or
    /// payload it forwarded is erased. Returns whether this was step 4, in
    /// which case the introducer's part is complete and the caller ends the
    /// introduction, keeping only the final retry.
    pub(crate) fn advance(&mut self) -> bool {
        let (next, complete) = match self.step {
            Step::OfferFirst => (Step::AwaitCommit, false),
            Step::OfferSecond { .. } => (Step::AwaitSecondUp, false),
            Step::DownFirst { .. } => (Step::AwaitFirstUp, false),
            Step::DownSecond { .. } => (Step::AwaitFirstUp, true),
            Step::OfferFirstV2 => (Step::AwaitCommitPubV2, false),
            Step::OfferSecondV2 { .. } => (Step::AwaitSecondUpV2, false),
            Step::DownFirstV2 { .. } => (Step::AwaitFirstRevealV2, false),
            Step::DownSecondRevealV2 { .. } => (Step::AwaitFirstRevealV2, true),
            _ => return false,
        };
        self.step = next;
        complete
    }

    /// The packet(s) just sealed on the leg to `peer` are kept for resending.
    pub(crate) fn keep(&mut self, peer: PeerId, kept: Kept) {
        if peer == self.first {
            self.kept_first = Some(kept);
        } else if peer == self.second {
            self.kept_second = Some(kept);
        }
    }

    /// A message opened from `from`. Acts only on the message the step
    /// waits for, from the right pair, with that leg's `id`; anything else
    /// is ignored. Returns whether the introduction changed.
    pub(crate) fn take(&mut self, from: PeerId, message: &Message) -> bool {
        self.take_or_halt(from, message, true)
    }

    /// For an introduction that is halted (a leg's pair is stopped): the
    /// message the step waits for opened, so resending the packet it
    /// answers stops (spec 07, "Sending again"); the step does not move on
    /// and nothing is forwarded. Returns whether a kept packet was dropped.
    pub(crate) fn answered_while_halted(&mut self, from: PeerId, message: &Message) -> bool {
        self.take_or_halt(from, message, false)
    }

    fn take_or_halt(&mut self, from: PeerId, message: &Message, advance: bool) -> bool {
        let next = match (&self.step, message) {
            (Step::AwaitCommit, Message::Commit { id, commit }) if from == self.first && *id == self.id_first => {
                self.kept_first = None;
                Step::OfferSecond { commit: *commit }
            }
            (Step::AwaitSecondUp, Message::Up { id, payload }) if from == self.second && *id == self.id_second => {
                self.kept_second = None;
                Step::DownFirst { payload: payload.clone() }
            }
            (Step::AwaitFirstUp, Message::Up { id, payload }) if from == self.first && *id == self.id_first => {
                self.kept_first = None;
                Step::DownSecond { payload: payload.clone() }
            }
            (Step::AwaitCommitPubV2, Message::FragV2 { kind, id, part, total_len, chunk })
                if from == self.first && *id == self.id_first =>
            {
                let Some(full) =
                    self.reasm.push(FragKindV2::CommitPub, self.id_first, *kind, *id, *part, *total_len, chunk)
                else {
                    return false;
                };
                self.kept_first = None;
                Step::OfferSecondV2 { body: full }
            }
            (Step::AwaitSecondUpV2, Message::FragV2 { kind, id, part, total_len, chunk })
                if from == self.second && *id == self.id_second =>
            {
                let Some(full) = self.reasm.push(FragKindV2::Up, self.id_second, *kind, *id, *part, *total_len, chunk)
                else {
                    return false;
                };
                self.kept_second = None;
                Step::DownFirstV2 { payload: full }
            }
            (Step::AwaitFirstRevealV2, Message::RevealUpV2 { id, r_a })
                if from == self.first && *id == self.id_first =>
            {
                self.kept_first = None;
                Step::DownSecondRevealV2 { r_a: r_a.clone() }
            }
            _ => return false,
        };
        if advance {
            self.step = next;
        }
        true
    }

    /// The packet kept for resending on the leg to `peer`, if any.
    pub(crate) fn kept_for(&mut self, peer: PeerId) -> Option<&mut Kept> {
        if peer == self.first {
            self.kept_first.as_mut()
        } else if peer == self.second {
            self.kept_second.as_mut()
        } else {
            None
        }
    }
}

impl fmt::Debug for Introduction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Introduction({} -> {}, step {})", self.first, self.second, self.step.code())
    }
}

// ---------------------------------------------------------------------
// Storage

/// What one pair's stored state holds of this file: its entry, the
/// introductions stored with it, and its final retries.
#[derive(Default)]
pub(crate) struct Section {
    pub(crate) entry: Option<Entry>,
    pub(crate) introductions: Vec<Introduction>,
    pub(crate) retries: Vec<FinalRetry>,
}

/// Room for the largest stored stage: v2 `AnsweredV2`, at most
/// 1 + (2 + 1669) + 64 + (2 + 1669) + 32 + 32 = 3471 bytes.
const STAGE_CAPACITY: usize = 4096;

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn kept_encoded_size(kept: Option<&Kept>) -> usize {
    match kept {
        None => 1,
        Some(k) if k.packets.len() == 1 => 1 + 2 + k.packets[0].len() + 8,
        Some(k) => 1 + 1 + k.packets.iter().map(|p| 2 + p.len()).sum::<usize>() + 8,
    }
}

fn put_kept(out: &mut Vec<u8>, kept: Option<&Kept>, now: Duration) {
    match kept {
        None => out.push(0),
        Some(kept) if kept.packets.len() == 1 => {
            out.push(1);
            put_bytes(out, &kept.packets[0]);
            let since = u64::try_from(kept.since_first(now).as_millis()).unwrap_or(u64::MAX);
            out.extend_from_slice(&since.to_be_bytes());
        }
        Some(kept) => {
            out.push(2);
            out.push(kept.packets.len() as u8);
            for p in &kept.packets {
                put_bytes(out, p);
            }
            let since = u64::try_from(kept.since_first(now).as_millis()).unwrap_or(u64::MAX);
            out.extend_from_slice(&since.to_be_bytes());
        }
    }
}

/// Encodes an entry, an introduction stored here and a final retry, with
/// elapsed times as of `now`. Every secret an entry holds is in the bytes,
/// which hold the pair's secrets already.
pub(crate) fn encode(
    entry: Option<&Entry>,
    introductions: &[&Introduction],
    retries: &[&FinalRetry],
    now: Duration,
) -> Zeroizing<Vec<u8>> {
    // Every buffer is erased when dropped and sized before anything is
    // written to it, so that none grows and leaves a copy in a freed
    // allocation: the stage (secrets) at the largest a stage can be; what
    // comes before it (the entry's identifier), what comes after it (the
    // introducer's identifiers, references and forwarded payloads) and the
    // whole section exactly.
    // Final retries are not bounded by the one introduction in progress per
    // peer. Persisting one is optional (spec 07, "What is persisted"): past
    // what the count can hold, the oldest are kept in memory only, so that
    // the stored state always reads back.
    let retries = &retries[retries.len().saturating_sub(usize::from(u16::MAX))..];
    let head_size = 1 + entry.map_or(0, |e| 8 + ID_LEN + 1 + 8 + kept_encoded_size(e.kept.as_ref()) + 2);
    let tail_size = 2
        + introductions
            .iter()
            .map(|i| {
                let step = match &i.step {
                    Step::OfferSecond { .. } => COMMIT_LEN,
                    Step::DownFirst { payload } | Step::DownSecond { payload } => 2 + payload.len(),
                    Step::OfferSecondV2 { body } => 2 + body.len(),
                    Step::DownFirstV2 { payload } => 2 + payload.len(),
                    Step::DownSecondRevealV2 { .. } => REVEAL_LEN,
                    _ => 0,
                };
                8 * 3
                    + 2 * ID_LEN
                    + 8
                    + 1
                    + step
                    + kept_encoded_size(i.kept_first.as_ref())
                    + kept_encoded_size(i.kept_second.as_ref())
            })
            .sum::<usize>()
        + 2
        + retries.iter().map(|r| 8 + kept_encoded_size(Some(&r.kept))).sum::<usize>();
    let mut head = Zeroizing::new(Vec::with_capacity(head_size));
    let mut out = Zeroizing::new(Vec::with_capacity(tail_size));
    let capacities = (head.capacity(), out.capacity());
    let mut st = Zeroizing::new(Vec::with_capacity(STAGE_CAPACITY));
    let capacity = st.capacity();
    match entry {
        None => head.push(0),
        Some(entry) => {
            head.push(1);
            head.extend_from_slice(&entry.handle.0.to_be_bytes());
            head.extend_from_slice(&entry.id);
            head.push(u8::from(entry.role == Role::Second));
            head.extend_from_slice(&entry.timer.to_ms(now).to_be_bytes());
            put_kept(&mut head, entry.kept.as_ref(), now);
            match &entry.stage {
                Stage::Offered { commit, acceptance } => {
                    st.push(0);
                    match commit {
                        Some(c) => {
                            st.push(1);
                            st.extend_from_slice(c);
                        }
                        None => st.push(0),
                    }
                    match acceptance {
                        Some(a) => {
                            st.push(1);
                            st.push(a.caps);
                            put_bytes(&mut st, &a.hints);
                        }
                        None => st.push(0),
                    }
                }
                Stage::Committed { e, own } => {
                    st.push(1);
                    st.extend_from_slice(&*Zeroizing::new(e.to_bytes()));
                    put_bytes(&mut st, own);
                }
                Stage::Answered { e, own, commit } => {
                    st.push(2);
                    st.extend_from_slice(&*Zeroizing::new(e.to_bytes()));
                    put_bytes(&mut st, own);
                    st.extend_from_slice(commit);
                }
                Stage::Derived { candidate, code, pending } => {
                    st.push(3);
                    let roots = candidate.chain_roots().expect("a candidate holds its roots until installed");
                    st.extend_from_slice(candidate.pair_secret());
                    st.extend_from_slice(&roots.lo[..]);
                    st.extend_from_slice(&roots.hi[..]);
                    st.push(u8::from(candidate.side() == Side::Hi));
                    st.push(candidate.version());
                    st.push(candidate.peer_caps_as_received());
                    put_bytes(&mut st, candidate.peer_hints());
                    st.extend_from_slice(&code[..]);
                    match pending {
                        Some(own) => {
                            st.push(1);
                            put_bytes(&mut st, own);
                        }
                        None => st.push(0),
                    }
                }
                Stage::Spent => st.push(4),
                Stage::OfferedV2 { payload_a, commit_a, acceptance } => {
                    st.push(10);
                    match (payload_a, commit_a) {
                        (Some(p), Some(c)) => {
                            st.push(1);
                            put_bytes(&mut st, p);
                            st.extend_from_slice(c);
                        }
                        _ => st.push(0),
                    }
                    match acceptance {
                        Some(a) => {
                            st.push(1);
                            st.push(a.caps);
                            put_bytes(&mut st, &a.hints);
                        }
                        None => st.push(0),
                    }
                }
                Stage::CommittedV2 { e, kem_seed, r_a, own } => {
                    st.push(11);
                    st.extend_from_slice(&*Zeroizing::new(e.to_bytes()));
                    st.extend_from_slice(&kem_seed[..]);
                    st.extend_from_slice(&r_a[..]);
                    put_bytes(&mut st, own);
                }
                Stage::AnsweredV2 { payload_a, commit_a, own, ss_pq, ss_cl } => {
                    st.push(12);
                    put_bytes(&mut st, payload_a);
                    st.extend_from_slice(commit_a);
                    put_bytes(&mut st, own);
                    st.extend_from_slice(&ss_pq[..]);
                    st.extend_from_slice(&ss_cl[..]);
                }
            }
            debug_assert_eq!(st.capacity(), capacity, "the stage buffer never grows");
            head.extend_from_slice(&(st.len() as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(&(introductions.len() as u16).to_be_bytes());
    for intro in introductions {
        out.extend_from_slice(&intro.version.to_be_bytes());
        out.extend_from_slice(&intro.first.0.to_be_bytes());
        out.extend_from_slice(&intro.second.0.to_be_bytes());
        out.extend_from_slice(&intro.id_first);
        out.extend_from_slice(&intro.id_second);
        out.extend_from_slice(&intro.timer.to_ms(now).to_be_bytes());
        out.push(intro.step.code());
        match &intro.step {
            Step::OfferSecond { commit } => out.extend_from_slice(commit),
            Step::DownFirst { payload } | Step::DownSecond { payload } => put_bytes(&mut out, payload),
            Step::OfferSecondV2 { body } => put_bytes(&mut out, body),
            Step::DownFirstV2 { payload } => put_bytes(&mut out, payload),
            Step::DownSecondRevealV2 { r_a } => out.extend_from_slice(&r_a[..]),
            _ => {}
        }
        put_kept(&mut out, intro.kept_first.as_ref(), now);
        put_kept(&mut out, intro.kept_second.as_ref(), now);
    }
    out.extend_from_slice(&(retries.len() as u16).to_be_bytes());
    for retry in retries {
        out.extend_from_slice(&retry.timer.to_ms(now).to_be_bytes());
        put_kept(&mut out, Some(&retry.kept), now);
    }
    debug_assert_eq!((head.len(), out.len()), (head_size, tail_size), "the sizes computed beforehand");
    debug_assert_eq!((head.capacity(), out.capacity()), capacities, "no buffer grows");
    let mut section = Zeroizing::new(Vec::with_capacity(head.len() + st.len() + out.len()));
    section.extend_from_slice(&head);
    section.extend_from_slice(&st);
    section.extend_from_slice(&out);
    section
}

fn take_bytes<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let len = usize::from(r.u16()?);
    r.take(len)
}

fn take_array<const N: usize>(r: &mut Reader<'_>) -> Option<[u8; N]> {
    r.take(N)?.try_into().ok()
}

/// A stored kept packet: `None` if the bytes do not read; `Some(None)` for
/// none. Whether one may be there, and its length, are checked by the
/// caller against what was sealed.
fn take_kept(r: &mut Reader<'_>, now: Duration) -> Option<Option<Kept>> {
    match r.take(1)?[0] {
        0 => Some(None),
        1 => {
            let packet = take_bytes(r)?.to_vec();
            let since = Duration::from_millis(r.u64()?);
            Some(Some(Kept::restored_many(vec![packet], since, now)))
        }
        2 => {
            let count = usize::from(r.take(1)?[0]);
            if count == 0 || count > 2 {
                return None;
            }
            let mut packets = Vec::with_capacity(count);
            for _ in 0..count {
                packets.push(take_bytes(r)?.to_vec());
            }
            let since = Duration::from_millis(r.u64()?);
            Some(Some(Kept::restored_many(packets, since, now)))
        }
        _ => None,
    }
}

/// The length of the sealed packet that carries `content` bytes of a
/// message of this file, padded under spec 06: 139 bytes for every message
/// whose content is at most 108 bytes.
fn sealed_len(content: usize) -> usize {
    crate::datagram::packet_len(crate::datagram::TYPE_INTRODUCTION_FIRST, content, 0).unwrap_or(usize::MAX)
}

/// Whether `kept` has a length the message it was sealed for can have.
#[derive(Clone, Copy)]
enum Sealed {
    FirstOffer,
    SecondOffer,
    Commit,
    /// A payload message whose payload is no longer held.
    Payload,
    /// A payload message carrying a payload of this length, still held.
    PayloadOf(usize),
    /// A v2 single-packet OfferFirst (`id || 0x02`).
    FirstOfferV2,
    /// A v2 single-packet Reveal (`id || 0x02 || 0x02 || r_A`).
    RevealV2,
    /// A v2 2-fragment CommitPub or OfferSecond (`payload_A_pub || commit_A`).
    FragCommitPubV2,
    /// A v2 2-fragment CommitPub or OfferSecond with known `own` payload length.
    FragCommitPubV2Of(usize),
    /// A v2 2-fragment PayloadUp or PayloadDown (`payload_B`).
    FragPayloadV2,
    /// A v2 2-fragment PayloadUp or PayloadDown with known `own` payload length.
    FragPayloadV2Of(usize),
}

fn kept_fits(kept: &Kept, sealed: Sealed) -> bool {
    let fits_pair = |total: usize| -> bool {
        if kept.packets.len() != 2 {
            return false;
        }
        let split = total.div_ceil(2);
        kept.packets[0].len() == sealed_len(HEADER_V2_FRAG + split)
            && kept.packets[1].len() == sealed_len(HEADER_V2_FRAG + (total - split))
    };
    let fits_pair_range = |range: core::ops::RangeInclusive<usize>| -> bool {
        if kept.packets.len() != 2 {
            return false;
        }
        let (min_t, max_t) = (*range.start(), *range.end());
        let min0 = sealed_len(HEADER_V2_FRAG + min_t.div_ceil(2));
        let max0 = sealed_len(HEADER_V2_FRAG + max_t.div_ceil(2));
        let min1 = sealed_len(HEADER_V2_FRAG + min_t / 2);
        let max1 = sealed_len(HEADER_V2_FRAG + max_t / 2);
        (min0..=max0).contains(&kept.packets[0].len()) && (min1..=max1).contains(&kept.packets[1].len())
    };
    match sealed {
        Sealed::FirstOffer => kept.packets.len() == 1 && kept.packets[0].len() == sealed_len(ID_LEN),
        Sealed::SecondOffer | Sealed::Commit => {
            kept.packets.len() == 1 && kept.packets[0].len() == sealed_len(ID_LEN + COMMIT_LEN)
        }
        Sealed::Payload => {
            kept.packets.len() == 1
                && (sealed_len(ID_LEN + MIN_PAYLOAD)..=sealed_len(ID_LEN + MAX_PAYLOAD)).contains(&kept.packets[0].len())
        }
        Sealed::PayloadOf(payload) => {
            kept.packets.len() == 1 && kept.packets[0].len() == sealed_len(ID_LEN + payload)
        }
        Sealed::FirstOfferV2 => kept.packets.len() == 1 && kept.packets[0].len() == sealed_len(ID_LEN + 1),
        Sealed::RevealV2 => kept.packets.len() == 1 && kept.packets[0].len() == sealed_len(CONTENT_V2_REVEAL),
        Sealed::FragCommitPubV2 => fits_pair_range(MIN_COMMIT_PUB_V2..=MAX_COMMIT_PUB_V2),
        Sealed::FragCommitPubV2Of(own_len) => fits_pair(own_len + COMMIT_LEN_V2),
        Sealed::FragPayloadV2 => fits_pair_range(MIN_PAYLOAD_V2..=MAX_PAYLOAD_V2),
        Sealed::FragPayloadV2Of(own_len) => fits_pair(own_len),
    }
}

fn take_payload_v2(r: &mut Reader<'_>) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = take_bytes(r)?;
    (MIN_PAYLOAD_V2..=MAX_PAYLOAD_V2).contains(&bytes.len()).then(|| Zeroizing::new(bytes.to_vec()))
}

fn take_commit_pub_v2(r: &mut Reader<'_>) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = take_bytes(r)?;
    (MIN_COMMIT_PUB_V2..=MAX_COMMIT_PUB_V2).contains(&bytes.len()).then(|| Zeroizing::new(bytes.to_vec()))
}

fn take_payload(r: &mut Reader<'_>) -> Option<Zeroizing<Vec<u8>>> {
    checked_payload(take_bytes(r)?)
}

/// A payload of a length the length rule passes, copied.
fn checked_payload(payload: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    (MIN_PAYLOAD..=MAX_PAYLOAD).contains(&payload.len()).then(|| Zeroizing::new(payload.to_vec()))
}

/// The stage-specific part of a stored entry. `None` if it does not
/// establish the entry's safe next step.
fn take_stage(r: &mut Reader<'_>, role: Role) -> Option<Stage> {
    let key = |r: &mut Reader<'_>| -> Option<Box<StaticSecret>> {
        let bytes = Zeroizing::new(take_array::<KEY_LEN>(r)?);
        Some(Box::new(StaticSecret::from(*bytes)))
    };
    let stage = match r.take(1)?[0] {
        0 => {
            let commit = match r.take(1)?[0] {
                0 => None,
                1 => Some(take_array::<COMMIT_LEN>(r)?),
                _ => return None,
            };
            let acceptance = match r.take(1)?[0] {
                0 => None,
                1 => {
                    let caps = r.take(1)?[0];
                    let hints = take_bytes(r)?.to_vec();
                    if hints.len() > MAX_HINTS || caps & !pairing::CAPS_DEFINED != 0 {
                        return None;
                    }
                    Some(Acceptance { caps, hints })
                }
                _ => return None,
            };
            if commit.is_some() != (role == Role::Second) {
                return None;
            }
            Stage::Offered { commit, acceptance }
        }
        1 if role == Role::First => {
            let e = key(r)?;
            let own = take_payload(r)?;
            Stage::Committed { e, own }
        }
        2 if role == Role::Second => {
            let e = key(r)?;
            let own = take_payload(r)?;
            let commit = take_array::<COMMIT_LEN>(r)?;
            Stage::Answered { e, own, commit }
        }
        3 => {
            let ps = Zeroizing::new(take_array::<KEY_LEN>(r)?);
            let roots = ChainRoots {
                lo: Box::new(Zeroizing::new(take_array::<KEY_LEN>(r)?)),
                hi: Box::new(Zeroizing::new(take_array::<KEY_LEN>(r)?)),
            };
            let side = match r.take(1)?[0] {
                0 => Side::Lo,
                1 => Side::Hi,
                _ => return None,
            };
            let version = r.take(1)?[0];
            let caps = r.take(1)?[0];
            let hints = take_bytes(r)?.to_vec();
            let code = Zeroizing::new(take_array::<CODE_DIGITS>(r)?);
            let pending = match r.take(1)?[0] {
                0 => None,
                1 if role == Role::First && version == VERSION_V2 => {
                    let bytes = take_bytes(r)?;
                    if bytes.len() != REVEAL_LEN {
                        return None;
                    }
                    Some(Zeroizing::new(bytes.to_vec()))
                }
                1 if role == Role::First => Some(take_payload(r)?),
                _ => return None,
            };
            if (version != VERSION && version != VERSION_V2)
                || hints.len() > MAX_HINTS
                || !code.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let candidate = PairRecord::from_derivation(ps, roots, side, version, caps, hints);
            Stage::Derived { candidate: Box::new(candidate), code, pending }
        }
        4 => Stage::Spent,
        10 => {
            let (payload_a, commit_a) = match r.take(1)?[0] {
                0 => (None, None),
                1 => (Some(take_payload_v2(r)?), Some(take_array::<COMMIT_LEN_V2>(r)?)),
                _ => return None,
            };
            let acceptance = match r.take(1)?[0] {
                0 => None,
                1 => {
                    let caps = r.take(1)?[0];
                    let hints = take_bytes(r)?.to_vec();
                    if hints.len() > MAX_HINTS || caps & !pairing::CAPS_DEFINED != 0 {
                        return None;
                    }
                    Some(Acceptance { caps, hints })
                }
                _ => return None,
            };
            if payload_a.is_some() != (role == Role::Second) {
                return None;
            }
            Stage::OfferedV2 { payload_a, commit_a, acceptance }
        }
        11 if role == Role::First => {
            let e = key(r)?;
            let kem_seed = Box::new(Zeroizing::new(take_array::<MLKEM_SEED_LEN>(r)?));
            let r_a = Box::new(Zeroizing::new(take_array::<REVEAL_LEN>(r)?));
            let own = take_payload_v2(r)?;
            Stage::CommittedV2 { e, kem_seed, r_a, own }
        }
        12 if role == Role::Second => {
            let payload_a = take_payload_v2(r)?;
            let commit_a = take_array::<COMMIT_LEN_V2>(r)?;
            let own = take_payload_v2(r)?;
            let ss_pq = Box::new(Zeroizing::new(take_array::<MLKEM_SS_LEN>(r)?));
            let ss_cl = Box::new(Zeroizing::new(take_array::<KEY_LEN>(r)?));
            Stage::AnsweredV2 { payload_a, commit_a, own, ss_pq, ss_cl }
        }
        _ => return None,
    };
    Some(stage)
}

/// Decodes what [`encode`] wrote, at a restart at `now`. Every timer gains
/// the hour a restart adds. `None` if the bytes are not a section this
/// module writes: the caller refuses the pair, as for a torn pair state.
/// An entry whose header reads but whose stage does not establish a safe
/// next step is restored `spent`, with its secrets erased.
pub(crate) fn decode(bytes: &[u8], now: Duration) -> Option<Section> {
    let mut r = Reader(bytes);
    let mut section = Section::default();
    match r.take(1)?[0] {
        0 => {}
        1 => {
            let handle = EntryHandle(r.u64()?);
            let id = take_array::<ID_LEN>(&mut r)?;
            let role = match r.take(1)?[0] {
                0 => Role::First,
                1 => Role::Second,
                _ => return None,
            };
            let timer = Timer::restored(Duration::from_millis(r.u64()?), now);
            let kept = take_kept(&mut r, now)?;
            // The stage has its length in front, so a stage that does not
            // establish a safe next step is passed over and the rest of the
            // section still reads.
            let stage_bytes = take_bytes(&mut r)?;
            let mut sr = Reader(stage_bytes);
            let stage = match take_stage(&mut sr, role) {
                Some(stage) if sr.0.is_empty() => stage,
                _ => Stage::Spent,
            };
            // Only a stage that has sealed its message and waits for the
            // next one keeps a packet, of that message's length: a commit
            // (`committed`), a second's payload up (`answered`), a first's
            // payload up once sealed (`derived`, nothing pending). A kept
            // packet beside any other stage, or of another length, is a
            // state this module does not write: the entry is `spent`, with
            // nothing to resend. A stage with no kept packet is whole: a
            // packet may be lost, never rebuilt.
            let may_keep = match &stage {
                Stage::Committed { .. } => Some(Sealed::Commit),
                Stage::Answered { own, .. } => Some(Sealed::PayloadOf(own.len())),
                Stage::CommittedV2 { own, .. } => Some(Sealed::FragCommitPubV2Of(own.len())),
                Stage::AnsweredV2 { own, .. } => Some(Sealed::FragPayloadV2Of(own.len())),
                Stage::Derived { pending: None, candidate, .. } if role == Role::First && candidate.version() == VERSION_V2 => {
                    Some(Sealed::RevealV2)
                }
                Stage::Derived { pending: None, .. } if role == Role::First => Some(Sealed::Payload),
                _ => None,
            };
            let (stage, kept) = match kept {
                Some(k) if !may_keep.is_some_and(|sealed| kept_fits(&k, sealed)) => (Stage::Spent, None),
                kept => (stage, kept),
            };
            section.entry = Some(Entry { handle, id, role, stage, timer, kept, reasm: Reassembler::default() });
        }
        _ => return None,
    }
    let count = r.u16()?;
    for _ in 0..count {
        let version = r.u64()?;
        let first = PeerId(r.u64()?);
        let second = PeerId(r.u64()?);
        let id_first = take_array::<ID_LEN>(&mut r)?;
        let id_second = take_array::<ID_LEN>(&mut r)?;
        let timer = Timer::restored(Duration::from_millis(r.u64()?), now);
        // A payload of a length the length rule does not pass (`None`
        // inside) would be forwarded as a message the receiver ignores.
        let step = match r.take(1)?[0] {
            0 => Some(Step::OfferFirst),
            1 => Some(Step::AwaitCommit),
            2 => Some(Step::OfferSecond { commit: take_array::<COMMIT_LEN>(&mut r)? }),
            3 => Some(Step::AwaitSecondUp),
            4 => checked_payload(take_bytes(&mut r)?).map(|payload| Step::DownFirst { payload }),
            5 => Some(Step::AwaitFirstUp),
            6 => checked_payload(take_bytes(&mut r)?).map(|payload| Step::DownSecond { payload }),
            10 => Some(Step::OfferFirstV2),
            11 => Some(Step::AwaitCommitPubV2),
            12 => take_commit_pub_v2(&mut r).map(|body| Step::OfferSecondV2 { body }),
            13 => Some(Step::AwaitSecondUpV2),
            14 => take_payload_v2(&mut r).map(|payload| Step::DownFirstV2 { payload }),
            15 => Some(Step::AwaitFirstRevealV2),
            16 => Some(Step::DownSecondRevealV2 { r_a: Zeroizing::new(take_array::<REVEAL_LEN>(&mut r)?) }),
            _ => return None,
        };
        let kept_first = take_kept(&mut r, now)?;
        let kept_second = take_kept(&mut r, now)?;
        if first == second {
            return None;
        }
        let Some(step) = step.filter(|step| version == step.expected_version()) else { continue };
        let (first_may, second_may) = match step {
            Step::AwaitCommit => (Some(Sealed::FirstOffer), None),
            Step::AwaitSecondUp => (None, Some(Sealed::SecondOffer)),
            Step::AwaitFirstUp => (Some(Sealed::Payload), None),
            Step::AwaitCommitPubV2 => (Some(Sealed::FirstOfferV2), None),
            Step::AwaitSecondUpV2 => (None, Some(Sealed::FragCommitPubV2)),
            Step::AwaitFirstRevealV2 => (Some(Sealed::FragPayloadV2), None),
            _ => (None, None),
        };
        let fits = |kept: &Option<Kept>, may: Option<Sealed>| {
            kept.as_ref().is_none_or(|k| may.is_some_and(|sealed| kept_fits(k, sealed)))
        };
        if !fits(&kept_first, first_may) || !fits(&kept_second, second_may) {
            continue;
        }
        section.introductions.push(Introduction {
            first,
            second,
            id_first,
            id_second,
            step,
            timer,
            kept_first,
            kept_second,
            reasm: Reassembler::default(),
            home: None,
            version,
        });
    }
    let count = r.u16()?;
    for _ in 0..count {
        let timer = Timer::restored(Duration::from_millis(r.u64()?), now);
        // A final retry is either a v1 payload down (139 B) or a v2 reveal
        // down (139 B).
        if let Some(kept) = take_kept(&mut r, now)?
            .filter(|k| kept_fits(k, Sealed::Payload) || kept_fits(k, Sealed::RevealV2))
        {
            section.retries.push(FinalRetry { kept, timer });
        }
    }
    r.0.is_empty().then_some(section)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(stage: Stage, role: Role) -> Entry {
        Entry {
            handle: EntryHandle(7),
            id: [3; ID_LEN],
            role,
            stage,
            timer: Timer::start(Duration::ZERO),
            kept: None,
            reasm: Reassembler::default(),
        }
    }

    #[test]
    fn the_length_rule() {
        let ok = |typ, len: usize| parse(typ, &vec![0; len]).is_some();
        assert!(ok(TYPE_OFFER, 8) && ok(TYPE_OFFER, 40) && !ok(TYPE_OFFER, 9) && !ok(TYPE_OFFER, 7));
        assert!(ok(TYPE_COMMIT, 40) && !ok(TYPE_COMMIT, 8) && !ok(TYPE_COMMIT, 41));
        for typ in [TYPE_PAYLOAD_UP, TYPE_PAYLOAD_DOWN] {
            assert!(ok(typ, 44) && ok(typ, 108) && !ok(typ, 43) && !ok(typ, 109));
        }
        assert!(!ok(0x14, 8) && !ok(0x01, 8));
    }

    #[test]
    fn a_stored_entry_round_trips() {
        let now = Duration::from_secs(100);
        let own = Zeroizing::new(pairing::build_payload(&[9; 32], VERSION, 0, &[1, 2]));
        let stages = [
            (Stage::Offered { commit: None, acceptance: Some(Acceptance { caps: 1, hints: vec![5; 8] }) }, Role::First),
            (Stage::Offered { commit: Some([4; 32]), acceptance: None }, Role::Second),
            (Stage::Committed { e: Box::new(StaticSecret::from([8; 32])), own: own.clone() }, Role::First),
            (Stage::Answered { e: Box::new(StaticSecret::from([8; 32])), own: own.clone(), commit: [6; 32] }, Role::Second),
            (Stage::Spent, Role::Second),
        ];
        for (stage, role) in stages {
            let mut e = entry(stage, role);
            // Only a stage that has sealed its message keeps a packet.
            match &e.stage {
                Stage::Committed { .. } => e.kept = Some(Kept::new(vec![0xab; sealed_len(ID_LEN + COMMIT_LEN)], now)),
                Stage::Answered { own, .. } => e.kept = Some(Kept::new(vec![0xab; sealed_len(ID_LEN + own.len())], now)),
                _ => {}
            }
            let state = e.state();
            let bytes = encode(Some(&e), &[], &[], now + Duration::from_secs(10));
            let section = decode(&bytes, now).unwrap();
            let back = section.entry.unwrap();
            assert_eq!((back.handle, back.id, back.role, back.state()), (e.handle, e.id, e.role, state));
            assert_eq!(back.kept.map(|k| k.packets), e.kept.as_ref().map(|k| k.packets.clone()));
            // The hour a restart adds, and the 110 seconds that had elapsed
            // since the entry's timer started at zero.
            assert_eq!(back.timer.elapsed(now), RESTART_CHARGE + Duration::from_secs(110));
        }
    }

    /// Spec 07, check 19: an entry whose stored state does not establish
    /// its safe next step is restored `spent`, with its secrets gone.
    #[test]
    fn check_07_19_an_unsafe_stored_entry_is_spent() {
        let now = Duration::from_secs(100);
        let own = Zeroizing::new(pairing::build_payload(&[9; 32], VERSION, 0, &[]));
        // A first endpoint stored as `answered`, which only a second can be;
        // a committed entry whose payload is cut short; an unknown stage.
        let committed = entry(Stage::Committed { e: Box::new(StaticSecret::from([8; 32])), own: own.clone() }, Role::First);
        let good = encode(Some(&committed), &[], &[], now);
        // The stage starts after: flag, handle, id, role, elapsed, kept flag,
        // and its own two-byte length.
        let at = 1 + 8 + ID_LEN + 1 + 8 + 1 + 2;
        let mut wrong_stage = good.to_vec();
        wrong_stage[at] = 2;
        let mut unknown = good.to_vec();
        unknown[at] = 9;
        let mut short = good.to_vec();
        let last = short.len() - 4 - 1; // the payload's last byte, before both counts
        short.remove(last);
        let len = u16::from_be_bytes([short[at - 2], short[at - 1]]) - 1;
        short[at - 2..at].copy_from_slice(&len.to_be_bytes());
        for (name, bytes) in [("answered at a first", wrong_stage), ("unknown stage", unknown), ("short payload", short)] {
            let section = decode(&bytes, now).unwrap_or_else(|| panic!("{name}: the section reads"));
            let e = section.entry.unwrap();
            assert_eq!(e.state(), EntryState::Spent, "{name}");
            assert!(e.kept.is_none(), "{name}");
        }
    }

    /// Kills M42 to M45: more stored stages that do not establish a safe
    /// next step, each with a kept packet in the header: restored `spent`,
    /// with no kept packet.
    #[test]
    fn qa07_gap_more_unsafe_stored_entries_are_spent() {
        let now = Duration::from_secs(100);
        let own = Zeroizing::new(pairing::build_payload(&[9; 32], VERSION, 0, &[]));
        let role_at = 1 + 8 + ID_LEN;
        let stage_at = role_at + 1 + 8 + (1 + 2 + 139 + 8) + 2;
        let with_kept = |stage: Stage, role: Role| {
            let mut e = entry(stage, role);
            e.kept = Some(Kept::new(vec![0xab; 139], now));
            encode(Some(&e), &[], &[], now).to_vec()
        };
        let committed = with_kept(Stage::Committed { e: Box::new(StaticSecret::from([8; 32])), own: own.clone() }, Role::First);
        // A committed stage at a second endpoint.
        let mut at_second = committed.clone();
        at_second[role_at] = 1;
        // A stage with a trailing byte inside its length.
        let mut trailing = committed.clone();
        let len = u16::from_be_bytes([trailing[stage_at - 2], trailing[stage_at - 1]]);
        trailing.insert(stage_at + usize::from(len), 0);
        trailing[stage_at - 2..stage_at].copy_from_slice(&(len + 1).to_be_bytes());
        // A derived stage with a pending payload at a second endpoint.
        let roots = ChainRoots { lo: Box::new(Zeroizing::new([1; KEY_LEN])), hi: Box::new(Zeroizing::new([2; KEY_LEN])) };
        let candidate = PairRecord::from_derivation(Zeroizing::new([3; KEY_LEN]), roots, Side::Lo, VERSION, 0, vec![]);
        // (Without a kept packet: a pending first entry keeps none, and one
        // stored with one is spent for that reason alone.)
        let pending = encode(
            Some(&entry(
                Stage::Derived { candidate: Box::new(candidate), code: Zeroizing::new(*b"012345"), pending: Some(own.clone()) },
                Role::First,
            )),
            &[],
            &[],
            now,
        )
        .to_vec();
        let mut pending_at_second = pending.clone();
        pending_at_second[role_at] = 1;
        for (name, bytes) in [("committed at a second", at_second), ("trailing byte", trailing), ("pending at a second", pending_at_second)] {
            let e = decode(&bytes, now).unwrap_or_else(|| panic!("{name}: the section reads")).entry.unwrap();
            assert_eq!(e.state(), EntryState::Spent, "{name}");
            assert!(e.kept.is_none(), "{name}: a spent entry keeps no packet");
        }
        // The unchanged bytes still restore (the cases above differ only as stated).
        assert_eq!(decode(&committed, now).unwrap().entry.unwrap().state(), EntryState::Committed);
        assert!(matches!(decode(&pending, now).unwrap().entry.unwrap().state(), EntryState::Derived { code_given: false }));
    }

    fn candidate() -> Box<PairRecord> {
        let roots = ChainRoots { lo: Box::new(Zeroizing::new([1; KEY_LEN])), hi: Box::new(Zeroizing::new([2; KEY_LEN])) };
        Box::new(PairRecord::from_derivation(Zeroizing::new([3; KEY_LEN]), roots, Side::Lo, VERSION, 0, vec![]))
    }

    /// QA 07, R14: a kept packet is restored only beside a stage that has
    /// sealed its message and waits for the next; beside any other stage
    /// the entry is `spent`, with nothing to resend. A kept packet of a
    /// length no packet has is restored as none.
    #[test]
    fn qa07_r14_a_kept_packet_only_beside_a_stage_that_sealed() {
        let now = Duration::from_secs(100);
        let own = Zeroizing::new(pairing::build_payload(&[9; 32], VERSION, 0, &[]));
        let restore = |stage: Stage, role: Role, packet_len: usize| {
            let mut e = entry(stage, role);
            e.kept = Some(Kept::new(vec![0xab; packet_len], now));
            decode(&encode(Some(&e), &[], &[], now), now).unwrap().entry.unwrap()
        };
        let derived = |pending| Stage::Derived { candidate: candidate(), code: Zeroizing::new(*b"012345"), pending };
        let refused = [
            ("offered", restore(Stage::Offered { commit: None, acceptance: None }, Role::First, 139)),
            ("pending first", restore(derived(Some(own.clone())), Role::First, 139)),
            ("derived second", restore(derived(None), Role::Second, 139)),
        ];
        for (name, e) in refused {
            assert_eq!(e.state(), EntryState::Spent, "{name}");
            assert!(e.kept.is_none(), "{name}");
        }
        let kept = [
            ("committed", restore(Stage::Committed { e: Box::new(StaticSecret::from([8; 32])), own: own.clone() }, Role::First, 139)),
            ("derived first, sealed", restore(derived(None), Role::First, 139)),
            (
                "answered, 139 bytes for a 36-byte payload",
                restore(Stage::Answered { e: Box::new(StaticSecret::from([8; 32])), own: own.clone(), commit: [6; 32] }, Role::Second, 139),
            ),
        ];
        for (name, e) in kept {
            assert_ne!(e.state(), EntryState::Spent, "{name}");
            assert!(e.kept.is_some(), "{name}");
        }
        // Confirmation 1, C3: a kept packet of a length its message cannot
        // have, or any kept packet beside a stage that sealed nothing, is
        // not a state this module writes.
        for (name, e) in [
            ("committed, 31 bytes", restore(Stage::Committed { e: Box::new(StaticSecret::from([8; 32])), own: own.clone() }, Role::First, 31)),
            ("committed, 140 bytes", restore(Stage::Committed { e: Box::new(StaticSecret::from([8; 32])), own: own.clone() }, Role::First, 140)),
            ("derived first, 138 bytes", restore(derived(None), Role::First, 138)),
            ("offered, 30 bytes", restore(Stage::Offered { commit: None, acceptance: None }, Role::First, 30)),
            // Confirmation 2, D3: a second's kept payload up carries its own
            // payload, still held. Padded under spec 06 it is 139 bytes
            // whatever the payload: 75 unpadded is not a length it has.
            (
                "answered, 75 bytes for a 36-byte payload",
                restore(Stage::Answered { e: Box::new(StaticSecret::from([8; 32])), own: own.clone(), commit: [6; 32] }, Role::Second, 75),
            ),
        ] {
            assert_eq!(e.state(), EntryState::Spent, "{name}");
            assert!(e.kept.is_none(), "{name}");
        }
    }

    /// Confirmation 1, C3: an introducer's kept packet is restored only on
    /// the leg and at the step that has one, of that message's length; a
    /// final retry only as a payload down.
    #[test]
    fn qa07_c3_an_introducers_kept_packet_must_fit_its_step() {
        let now = Duration::from_secs(100);
        let kept = |len: usize| Some(Kept::new(vec![0xab; len], now));
        let with = |step: Step, version: u64, first: Option<Kept>, second: Option<Kept>| {
            let mut i = introduction(step, version);
            i.kept_first = first;
            i.kept_second = second;
            decode(&encode(None, &[&i], &[], now), now).expect("the section reads").introductions.len()
        };
        let payload = || Zeroizing::new(vec![7u8; MIN_PAYLOAD]);
        // Padded under spec 06 every message of spec 07 is 139 bytes.
        assert_eq!(with(Step::AwaitCommit, 2, kept(139), None), 1);
        assert_eq!(with(Step::AwaitSecondUp, 4, None, kept(139)), 1);
        assert_eq!(with(Step::AwaitFirstUp, 6, kept(139), None), 1);
        assert_eq!(with(Step::OfferFirst, 1, None, kept(139)), 0, "no message to the second is sealed at step 1");
        assert_eq!(with(Step::AwaitCommit, 2, kept(39), None), 0, "the first's offer is 139 bytes, padded");
        assert_eq!(with(Step::AwaitSecondUp, 4, kept(139), kept(139)), 0, "the first's offer stops at the commit");
        assert_eq!(with(Step::DownSecond { payload: payload() }, 7, kept(139), None), 0, "a step that waits to seal keeps none");
        let retry = |len: usize| FinalRetry { kept: Kept::new(vec![0xcd; len], now), timer: Timer::start(now) };
        let (good, bad) = (retry(139), retry(75));
        assert_eq!(decode(&encode(None, &[], &[&good, &bad], now), now).unwrap().retries.len(), 1);
    }

    fn introduction(step: Step, version: u64) -> Introduction {
        let mut i = Introduction::new(PeerId(1), PeerId(2), [1; ID_LEN], [2; ID_LEN], Duration::ZERO);
        i.step = step;
        i.version = version;
        i
    }

    /// QA 07, R14 and R15: an introducer's stored introduction is restored
    /// only at the version its step is stored at (`step + 1`), and only with
    /// a payload the length rule passes; otherwise it is read past and
    /// ended, and the rest of the section still reads.
    #[test]
    fn qa07_r15_a_stored_introduction_must_be_at_its_steps_version() {
        let now = Duration::from_secs(100);
        let payload = || Zeroizing::new(vec![7u8; MIN_PAYLOAD]);
        let good = [
            introduction(Step::OfferFirst, 1),
            introduction(Step::AwaitCommit, 2),
            introduction(Step::OfferSecond { commit: [5; COMMIT_LEN] }, 3),
            introduction(Step::AwaitSecondUp, 4),
            introduction(Step::DownFirst { payload: payload() }, 5),
            introduction(Step::AwaitFirstUp, 6),
            introduction(Step::DownSecond { payload: payload() }, 7),
        ];
        for i in &good {
            let section = decode(&encode(None, &[i], &[], now), now).unwrap();
            assert_eq!(section.introductions.len(), 1, "step {}", i.step.code());
        }
        let bad = [
            introduction(Step::AwaitCommit, u64::MAX),
            introduction(Step::AwaitCommit, 1),
            introduction(Step::DownFirst { payload: Zeroizing::new(vec![7u8; MIN_PAYLOAD - 1]) }, 5),
            introduction(Step::DownSecond { payload: Zeroizing::new(vec![7u8; MAX_PAYLOAD + 1]) }, 7),
        ];
        let retry = FinalRetry { kept: Kept::new(vec![0xcd; 139], now), timer: Timer::start(now) };
        for i in &bad {
            let section = decode(&encode(None, &[i], &[&retry], now), now).expect("the section reads");
            assert!(section.introductions.is_empty(), "step {} version {}", i.step.code(), i.version);
            assert_eq!(section.retries.len(), 1);
        }
    }

    /// QA 07, R4: more final retries than the stored count can hold still
    /// give a section that reads back; the newest are the ones stored.
    #[test]
    fn qa07_r4_any_number_of_final_retries_reads_back() {
        let now = Duration::from_secs(100);
        let count = usize::from(u16::MAX) + 2;
        let retries: Vec<FinalRetry> = (0..count)
            .map(|i| {
                // A 139-byte packet that differs from every other.
                let mut packet = (i as u32).to_be_bytes().to_vec();
                packet.resize(139, 0);
                FinalRetry { kept: Kept::new(packet, now), timer: Timer::start(now) }
            })
            .collect();
        let refs: Vec<&FinalRetry> = retries.iter().collect();
        let section = decode(&encode(None, &[], &refs, now), now).expect("the section reads");
        assert_eq!(section.retries.len(), usize::from(u16::MAX));
        assert_eq!(section.retries.last().unwrap().kept.packets, retries.last().unwrap().kept.packets);
    }

    #[test]
    fn digits_keep_leading_zeros() {
        assert_eq!(&*digits(42), b"000042");
        assert_eq!(&*digits(999_999), b"999999");
        assert_eq!(&*digits(0), b"000000");
    }

    #[test]
    fn v2_pq_intro_happy_path_out_of_order_and_persistence() {
        let now = Duration::from_secs(100);
        let id_a = [0x11; ID_LEN];
        let id_b = [0x22; ID_LEN];
        let e_a = [0x31; KEY_LEN];
        let kem_seed_a = [0x41; MLKEM_SEED_LEN];
        let r_a = [0x51; REVEAL_LEN];
        let e_b = [0x61; KEY_LEN];
        let encaps_m_b = [0x71; MLKEM_SS_LEN];

        // 1. OfferFirstV2 parses cleanly and does not collide with v1 lengths.
        let offer_first = offer_first_v2_content(&id_a);
        assert_eq!(offer_first.len(), 9);
        assert!(matches!(parse(TYPE_OFFER, &offer_first), Some(Message::OfferFirstV2 { id }) if id == id_a));

        // 2. First creates CommitPubV2 (payload_A_pub || commit_A), persists CommittedV2 (64-byte seed only).
        let mut entry_a = Entry::new_v2(EntryHandle(1), id_a, None, now);
        assert!(entry_a.accept(Acceptance { caps: 1, hints: vec![9; 8] }));
        let ans_a = entry_a
            .answer_v2_first(
                Box::new(StaticSecret::from(e_a)),
                Box::new(Zeroizing::new(kem_seed_a)),
                Box::new(Zeroizing::new(r_a)),
            )
            .unwrap();
        assert_eq!(ans_a.typ, TYPE_COMMIT);
        let f1_a = ans_a.frag1.unwrap();
        entry_a.stage = ans_a.next;
        entry_a.kept = Some(Kept::new_many(
            vec![
                vec![0xaa; sealed_len(ans_a.content.len())],
                vec![0xbb; sealed_len(f1_a.len())],
            ],
            now,
        ));
        let encoded_a = encode(Some(&entry_a), &[], &[], now + Duration::from_secs(5));
        let mut entry_a = decode(&encoded_a, now).unwrap().entry.unwrap();
        assert_eq!(entry_a.state(), EntryState::Committed);

        // 3. Reassemble CommitPubV2 out of order (part 1 before part 0).
        let mut reasm = Reassembler::default();
        let m1 = parse(TYPE_COMMIT, &f1_a).unwrap();
        let m0 = parse(TYPE_COMMIT, &ans_a.content).unwrap();
        let body = match (m1, m0) {
            (
                Message::FragV2 { kind: k1, id: i1, part: p1, total_len: t1, chunk: c1 },
                Message::FragV2 { kind: k0, id: i0, part: p0, total_len: t0, chunk: c0 },
            ) => {
                assert!(reasm.push(FragKindV2::CommitPub, id_a, k1, i1, p1, t1, &c1).is_none());
                reasm.push(FragKindV2::CommitPub, id_a, k0, i0, p0, t0, &c0).unwrap()
            }
            _ => panic!("expected FragV2"),
        };
        let split = body.len() - COMMIT_LEN_V2;
        let payload_a = Zeroizing::new(body[..split].to_vec());
        let commit_a: [u8; COMMIT_LEN_V2] = body[split..].try_into().unwrap();

        // 4. Second accepts, encapsulates, persists AnsweredV2.
        let mut entry_b = Entry::new_v2(EntryHandle(2), id_b, Some((payload_a.clone(), commit_a)), now);
        assert!(entry_b.accept(Acceptance { caps: 2, hints: vec![7; 6] }));
        let ans_b = entry_b
            .answer_v2_second(Box::new(StaticSecret::from(e_b)), Box::new(Zeroizing::new(encaps_m_b)))
            .unwrap();
        assert_eq!(ans_b.typ, TYPE_PAYLOAD_UP);
        let f1_b = ans_b.frag1.unwrap();
        entry_b.stage = ans_b.next;
        let encoded_b = encode(Some(&entry_b), &[], &[], now + Duration::from_secs(5));
        let mut entry_b = decode(&encoded_b, now).unwrap().entry.unwrap();
        assert_eq!(entry_b.state(), EntryState::Answered);

        // 5. Reassemble payload_B out of order and deliver to First.
        let m1 = parse(TYPE_PAYLOAD_UP, &f1_b).unwrap();
        let m0 = parse(TYPE_PAYLOAD_UP, &ans_b.content).unwrap();
        let payload_b = match (m1, m0) {
            (
                Message::FragV2 { id: i1, part: p1, total_len: t1, chunk: c1, .. },
                Message::FragV2 { id: i0, part: p0, total_len: t0, chunk: c0, .. },
            ) => {
                assert!(reasm.push(FragKindV2::Up, id_b, FragKindV2::Up, i1, p1, t1, &c1).is_none());
                reasm.push(FragKindV2::Up, id_b, FragKindV2::Up, i0, p0, t0, &c0).unwrap()
            }
            _ => panic!("expected FragV2"),
        };
        assert_eq!(entry_a.take_down_v2(&payload_b), Taken::Derived);
        // Code withheld until RevealUpV2 is sealed.
        assert!(entry_a.code().is_none());
        let reveal_content = entry_a.pending_up().unwrap();
        assert_eq!(reveal_content.len(), CONTENT_V2_REVEAL);
        entry_a.up_sealed();
        let code_a = entry_a.code().unwrap();

        // 6. Deliver RevealDownV2 to Second -> matching code and matching pair secret.
        let Some(Message::RevealUpV2 { r_a: got_r, .. }) = parse(TYPE_PAYLOAD_UP, &reveal_content) else {
            panic!("expected RevealUpV2");
        };
        assert_eq!(*got_r, r_a);
        assert_eq!(entry_b.take_reveal_v2(&got_r), Taken::Derived);
        let code_b = entry_b.code().unwrap();
        assert_eq!(code_a, code_b);

        let rec_a = entry_a.take_candidate().unwrap();
        let rec_b = entry_b.take_candidate().unwrap();
        assert_eq!(rec_a.version(), VERSION_V2);
        assert_eq!(rec_b.version(), VERSION_V2);
        assert_eq!(rec_a.side(), Side::Lo);
        assert_eq!(rec_b.side(), Side::Hi);
        assert_eq!(rec_a.pair_secret(), rec_b.pair_secret());

        // 7. Wrong reveal nonce r_A fails commitment check and marks entry Spent.
        let mut entry_b_bad = Entry::new_v2(EntryHandle(3), id_b, Some((payload_a, commit_a)), now);
        assert!(entry_b_bad.accept(Acceptance { caps: 2, hints: vec![] }));
        let ans_bad = entry_b_bad
            .answer_v2_second(Box::new(StaticSecret::from(e_b)), Box::new(Zeroizing::new(encaps_m_b)))
            .unwrap();
        entry_b_bad.stage = ans_bad.next;
        let mut bad_r = r_a;
        bad_r[0] ^= 0xff;
        assert_eq!(entry_b_bad.take_reveal_v2(&bad_r), Taken::Fault);
        assert_eq!(entry_b_bad.state(), EntryState::Spent);
    }

    #[test]
    fn v2_pq_intro_rejects_invalid_mlkem_ek() {
        let now = Duration::from_secs(100);
        let mut bad_payload_a = pairing::build_offer_v2(&[9; KEY_LEN], &[0xff; pairing::MLKEM_EK_LEN], VERSION_V2, 0, &[]);
        bad_payload_a[1] = 0;
        let commit_a = commit_v2(&bad_payload_a, &[1; REVEAL_LEN]);
        let mut entry_b = Entry::new_v2(EntryHandle(1), [2; ID_LEN], Some((Zeroizing::new(bad_payload_a), commit_a)), now);
        assert!(entry_b.accept(Acceptance { caps: 0, hints: vec![] }));
        let err = entry_b.answer_v2_second(
            Box::new(StaticSecret::from([3; KEY_LEN])),
            Box::new(Zeroizing::new([4; MLKEM_SS_LEN])),
        );
        assert!(matches!(err, Err(Reject::InvalidKemKey)));
    }
}
