//! Rendezvous, relay and holding, spec 05: the parts that are pure state
//! and arithmetic.
//!
//! This module holds the rendezvous tag, the six messages and their form
//! rules, the meet waits, a holder's registrations and its store of held
//! datagrams. It performs no I/O and reads no clock. What an endpoint does
//! with them (who is asked, when a message is sent, what a packet that
//! arrived through a holder does) is in [`crate::endpoint`], which calls
//! these with the packets that opened and the timer readings it is given.
//!
//! # Readings of spec 05 taken here
//!
//! - **Policy.** Which peers serve as holders for which pairs is the
//!   application's ([`crate::endpoint::Endpoint::set_holders`]). What this
//!   endpoint serves as a holder is [`Services`], off by default: "a holder
//!   serves or does not by its own policy at that moment".
//! - **Seeks.** An endpoint seeks for a pair, at each holder usable for its
//!   tag, while it has had something to send to the pair's peer in the last
//!   [`MEET_WAIT`] (application data or a waiting introduction message
//!   offered) and no working direct exchange: no current address, no
//!   current session, or a run toward the pair of [`W`]`/ 4` = 16 or more (a
//!   live peer acknowledges every eighth datagram, so a run of 16 has had
//!   one acknowledgement go unanswered, the margin spec 05 gives a usable
//!   holder; a run of 8 is reached on every live one-way stream, while the
//!   pair's datagrams are opening from its current address).
//!   Fewer datagrams are enough when the application says that it waits for
//!   an answer to them and none of the session has opened for
//!   [`UNANSWERED`] = 10 seconds: a few short messages to a peer that moved
//!   never make a run of 16.
//!   The three Seeks of one wait go at 0, 1 and 3 seconds.
//! - **Refresh.** A Register is sent every [`REFRESH`] (30 seconds) while
//!   the set is not empty. The refresh is a timer of
//!   [`crate::endpoint::Endpoint::next_timer`] only while a Register can
//!   be sent: a current session and a current address on a bearer that is
//!   up.
//! - **Persisted held items** are written whole, one item per storage
//!   record ([`crate::endpoint::Storage::store_held`]); the storage
//!   encrypts them at rest. An item whose time held cannot be written is
//!   erased from storage (it stays held in memory); a replacement is
//!   written only once the item it displaced is erased from storage;
//!   persistence turned off erases what is stored. The quotas
//!   ([`Held::trim`]) apply to what storage gives back at a start and at
//!   once when the total is lowered. While storage may hold an item's
//!   record (persistence on, or holding failed closed), the record is
//!   erased before its Deliver is released. When storage cannot read the
//!   items at a start (the file store's directory listing failing part way
//!   included), or an erasure fails (that of an item expiring as a Deposit
//!   arrives included), holding fails closed for the run: no Deposit is
//!   taken, no new record is stored, once an hour the records of items
//!   still held are renewed and the others erased, an item is released only
//!   once its record is erased, and
//!   [`crate::endpoint::Endpoint::set_services`] returns an error
//!   ([`crate::endpoint::Endpoint::held_store_failed`]).
//! - **Relay limit.** "A holder MAY apply any lower limit of rate or
//!   volume, per tag, per peer or in total": [`RelayLimit`], none by
//!   default.

use core::time::Duration;
use std::collections::{BTreeMap, HashMap};

use crate::address::Address;
use crate::datagram::{MAX_CONTENT, MIN_PACKET, TYPE_DELIVER, TYPE_DEPOSIT, TYPE_FORWARD, TYPE_MEET, TYPE_REGISTER, TYPE_SEEK, W};
use crate::endpoint::PeerId;
use crate::kdf::{self, KEY_LEN};

/// Length of a rendezvous tag.
pub const TAG_LEN: usize = 16;
/// A rendezvous tag, `KDF(PS, "mdp1 rendezvous tag", "", 16)`.
pub type Tag = [u8; TAG_LEN];
/// The label of the v1 rendezvous tag.
pub const LABEL: &str = "mdp1 rendezvous tag";
/// The label of the v2 rendezvous tag.
pub const LABEL_V2: &str = "mdp2 rendezvous tag";
/// Distinct tags per peer at one holder.
pub const REG_MAX: usize = 64;
/// How long a holder keeps a peer's places after its last accepted Register.
pub const REG_LIFE: Duration = Duration::from_secs(120);
/// How often this endpoint refreshes its registrations: `REG_LIFE / 4`.
pub const REFRESH: Duration = Duration::from_secs(30);
/// The time a holder leaves between Meets for one tag.
pub const MEET_WAIT: Duration = Duration::from_secs(30);
/// At most this many Seeks for a pair to a holder in any `MEET_WAIT`.
pub const SEEKS_PER_WAIT: usize = 3;
/// The first value of both meet waits at an endpoint; each doubles.
pub const MEET_FIRST: Duration = Duration::from_secs(15);
/// A holder sends a Meet or a Deliver only while its run toward the
/// recipient is below this: `W / 2`.
pub const RELAY_RUN_LIMIT: u64 = W / 2;
/// A holder is usable only while the run toward it is below this: `W / 4`.
pub const USABLE_RUN_LIMIT: u64 = W / 4;
/// How long the peer has been silent in the session, while datagrams went to
/// it, before an answer the application waits for counts as gone unanswered
/// ([`crate::endpoint::Endpoint::expects_answer`]). Not shorter: a Seek costs
/// the holder's one Meet of the next [`MEET_WAIT`], and an application that
/// starts its endpoint again after 10 seconds of silence needs that one.
pub const UNANSWERED: Duration = Duration::from_secs(10);
/// The largest inner packet: `1169 - 16`.
pub const INNER_MAX: usize = MAX_CONTENT - TAG_LEN;
/// Content and padding of a datagram that is to travel through a holder.
pub const INNER_CONTENT_MAX: usize = INNER_MAX - MIN_PACKET;
/// Packets held per tag and depositor.
pub const HOLD_TAG: usize = 64;
/// Packets held per depositing peer.
pub const HOLD_PEER: usize = 256;
/// Packets held in all, by default.
pub const HOLD_TOTAL: usize = 4096;
/// The longest an item is held.
pub const HOLD_LIFE: Duration = Duration::from_secs(7 * 24 * 3600);
/// How often the time held of persisted items is written.
pub const HELD_WRITE_INTERVAL: Duration = Duration::from_secs(3600);
/// What each restart adds to the time held of a persisted item.
pub const RESTART_ADDS: Duration = Duration::from_secs(3600);
/// How long a window of a [`RelayLimit`] lasts.
pub const RELAY_WINDOW: Duration = Duration::from_secs(3600);

/// What this endpoint serves as a holder: its local policy (spec 05, "Who
/// is asked": "the holder's local policy decides"). All off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Services {
    /// Answers Seeks with Meets. (Registers are accepted whatever is on,
    /// which spec 05 allows and does not require. A Register never draws
    /// Meets; with `hold` on, the appearance it makes can release held
    /// items.)
    pub rendezvous: bool,
    /// Turns Forwards into Delivers.
    pub relay: bool,
    /// Stores Deposits and releases them in Delivers.
    pub hold: bool,
    /// The most packets held in all: `HOLD_TOTAL` by default; any finite
    /// value.
    pub hold_total: usize,
    /// Whether held items are kept across a restart, encrypted at rest by
    /// the storage. Spec 05 requires a way to run without it: `false`.
    pub persist_held: bool,
}

impl Default for Services {
    fn default() -> Self {
        Self { rendezvous: false, relay: false, hold: false, hold_total: HOLD_TOTAL, persist_held: false }
    }
}

impl Services {
    /// Every service, with the default total and no persistence.
    pub const fn all() -> Self {
        Self { rendezvous: true, relay: true, hold: true, hold_total: HOLD_TOTAL, persist_held: false }
    }
}

/// The most this endpoint relays as a holder, in bytes of inner packets per
/// window of [`RELAY_WINDOW`] (one hour). `None` is no limit; both are
/// `None` by default. `Some(0)` relays nothing.
///
/// A window begins with the first packet counted in it, and the first packet
/// counted an hour or more later begins the next. So one window never takes
/// more than the limit, but an hour that spans the end of one and the start
/// of the next can see up to twice as much.
///
/// Who is charged: the peer that asked for the Forward, never its
/// counterpart. A packet is charged when it is sent on, in a Deliver. One
/// that is dropped for any reason costs nothing.
///
/// Holding is not relaying: a Deposit and its release are not charged.
/// Holding has its own quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RelayLimit {
    /// For each peer, what it had relayed.
    pub per_peer: Option<u64>,
    /// For all peers together.
    pub total: Option<u64>,
}

/// What this endpoint has done as a holder since it started. Memory only; a
/// restart begins again at zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServiceCounters {
    /// Packets relayed: Forwards sent on in a Deliver.
    pub relayed_packets: u64,
    /// The bytes of inner packet in them.
    pub relayed_bytes: u64,
    /// Forwards for a counterpart that is present, dropped because of the
    /// [`RelayLimit`]. The limit is tested before the send, so one that could
    /// then not have been sent (no bearer that reaches the counterpart, say)
    /// is counted too.
    pub relay_refused: u64,
    /// Items taken into holding, those that displaced an older one
    /// included. Items restored from storage at the start are not counted.
    pub items_taken: u64,
    /// Held items released in a Deliver. Items erased for any other reason
    /// are not counted.
    pub items_released: u64,
}

/// How much is held at this endpoint as a holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeldUsage {
    /// The number of items.
    pub items: usize,
    /// The bytes of inner packet in them.
    pub bytes: u64,
}

/// One window of the relay limit: when it began and what it has taken.
#[derive(Debug, Clone, Copy)]
struct RelayWindow {
    began: Duration,
    bytes: u64,
}

/// What was relayed in the current windows, per peer charged and in total.
/// It is kept whether or not a limit is set, so that a limit set later
/// counts what the current window has already taken. At most one window per
/// pair, and one more. Memory only.
#[derive(Debug, Default)]
pub(crate) struct RelayUsage {
    total: Option<RelayWindow>,
    peers: BTreeMap<PeerId, RelayWindow>,
}

impl RelayUsage {
    /// The bytes `window` has taken, as far as they count at `now`.
    fn taken(window: Option<&RelayWindow>, now: Duration) -> u64 {
        window.filter(|w| now.saturating_sub(w.began) < RELAY_WINDOW).map_or(0, |w| w.bytes)
    }

    /// Whether `limit` lets `bytes` more go for `peer` at `now`: a window
    /// may be filled exactly.
    pub(crate) fn allows(&self, limit: &RelayLimit, peer: PeerId, bytes: u64, now: Duration) -> bool {
        let fits = |limit: Option<u64>, window| {
            limit.is_none_or(|most| Self::taken(window, now).checked_add(bytes).is_some_and(|sum| sum <= most))
        };
        fits(limit.per_peer, self.peers.get(&peer)) && fits(limit.total, self.total.as_ref())
    }

    /// `bytes` were relayed for `peer` at `now`.
    pub(crate) fn charge(&mut self, peer: PeerId, bytes: u64, now: Duration) {
        let charged = |window: Option<&RelayWindow>| match window {
            Some(w) if now.saturating_sub(w.began) < RELAY_WINDOW => {
                RelayWindow { began: w.began, bytes: w.bytes.saturating_add(bytes) }
            }
            _ => RelayWindow { began: now, bytes },
        };
        self.total = Some(charged(self.total.as_ref()));
        let window = charged(self.peers.get(&peer));
        self.peers.insert(peer, window);
    }

    /// Forgets `peer` (deleted pair). What it had relayed stays in the
    /// total, so that pairing again does not get round it.
    pub(crate) fn forget_peer(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
    }
}

/// The v1 rendezvous tag of a pair secret.
#[cfg(any(test, feature = "test-vectors"))]
pub(crate) fn derive_tag(ps: &[u8; KEY_LEN]) -> Tag {
    derive_tag_for_version(1, ps)
}

/// The rendezvous tag of a pair secret for protocol `version` (`1` or `2`).
pub(crate) fn derive_tag_for_version(version: u8, ps: &[u8; KEY_LEN]) -> Tag {
    let mut tag = [0u8; TAG_LEN];
    if version == 1 {
        kdf::kdf(ps, LABEL, b"", &mut tag);
    } else {
        kdf::kdf2(ps, LABEL_V2, b"", &mut tag);
    }
    tag
}

/// [`derive_tag_for_version`], for v2 vector tests.
#[cfg(any(test, feature = "test-vectors"))]
pub fn derive_tag_for_version_for_tests(version: u8, ps: &[u8; KEY_LEN]) -> Tag {
    derive_tag_for_version(version, ps)
}

/// [`derive_tag`], for the vector test of check 1.
#[cfg(any(test, feature = "test-vectors"))]
pub fn derive_tag_for_tests(ps: &[u8; KEY_LEN]) -> Tag {
    derive_tag(ps)
}

// ---------------------------------------------------------------------
// Messages

/// A message of spec 05, of valid form.
#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    /// `0x06`: the whole set of tags the endpoint wants the holder to know.
    Register(Vec<Tag>),
    /// `0x07`.
    Seek(Tag),
    /// `0x08`: a tag and one whole address entry, of any kind (whether the
    /// entry is one the receiver accepts is acceptance condition 3).
    Meet(Tag, Vec<u8>),
    /// `0x09`: a tag and a whole packet of the pair being served.
    Forward(Tag, Vec<u8>),
    /// `0x0A`.
    Deposit(Tag, Vec<u8>),
    /// `0x0B`: a whole packet of the pair being served.
    Deliver(Vec<u8>),
}

impl core::fmt::Debug for Message {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Message::Register(tags) => write!(f, "Register({} tags)", tags.len()),
            Message::Seek(_) => f.write_str("Seek"),
            Message::Meet(_, entry) => write!(f, "Meet({} bytes of entry)", entry.len()),
            Message::Forward(_, inner) => write!(f, "Forward({} bytes)", inner.len()),
            Message::Deposit(_, inner) => write!(f, "Deposit({} bytes)", inner.len()),
            Message::Deliver(inner) => write!(f, "Deliver({} bytes)", inner.len()),
        }
    }
}

fn tag_of(bytes: &[u8]) -> Tag {
    bytes[..TAG_LEN].try_into().expect("checked length")
}

/// Reads a message of type `typ` (`0x06` to `0x0B`) with this content,
/// under spec 05's form rules. `None` for invalid form, which is ignored.
pub fn parse(typ: u8, content: &[u8]) -> Option<Message> {
    let len = content.len();
    let carried = (TAG_LEN + MIN_PACKET..=TAG_LEN + INNER_MAX).contains(&len);
    match typ {
        TYPE_REGISTER if len.is_multiple_of(TAG_LEN) && len <= REG_MAX * TAG_LEN => {
            Some(Message::Register(content.chunks(TAG_LEN).map(tag_of).collect()))
        }
        TYPE_SEEK if len == TAG_LEN => Some(Message::Seek(tag_of(content))),
        // 24 or 36 bytes: a tag and one IPv4 or IPv6 entry.
        TYPE_MEET if matches!(len, 24 | 36) => {
            let entry = &content[TAG_LEN..];
            (entry.len() == 2 + usize::from(entry[1])).then(|| Message::Meet(tag_of(content), entry.to_vec()))
        }
        TYPE_FORWARD if carried => Some(Message::Forward(tag_of(content), content[TAG_LEN..].to_vec())),
        TYPE_DEPOSIT if carried => Some(Message::Deposit(tag_of(content), content[TAG_LEN..].to_vec())),
        TYPE_DELIVER if (MIN_PACKET..=INNER_MAX).contains(&len) => Some(Message::Deliver(content.to_vec())),
        _ => None,
    }
}

/// The type and content of a message.
pub fn encode(message: &Message) -> (u8, Vec<u8>) {
    match message {
        Message::Register(tags) => (TYPE_REGISTER, tags.concat()),
        Message::Seek(tag) => (TYPE_SEEK, tag.to_vec()),
        Message::Meet(tag, entry) => (TYPE_MEET, [&tag[..], entry].concat()),
        Message::Forward(tag, inner) => (TYPE_FORWARD, [&tag[..], inner].concat()),
        Message::Deposit(tag, inner) => (TYPE_DEPOSIT, [&tag[..], inner].concat()),
        Message::Deliver(inner) => (TYPE_DELIVER, inner.clone()),
    }
}

// ---------------------------------------------------------------------
// Meet waits

/// One meet wait at an endpoint: the pair's, or the holder's (spec 05,
/// "The two meet waits"). Memory only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
    /// The time of the last Meet accepted under it, if any since the start.
    last: Option<Duration>,
    /// Its value: `MEET_FIRST`, doubled at each acceptance but the first.
    wait: Duration,
}

impl Default for Wait {
    fn default() -> Self {
        Self { last: None, wait: MEET_FIRST }
    }
}

impl Wait {
    /// Whether a Meet may be accepted under it at `now`.
    pub fn allows(&self, now: Duration) -> bool {
        self.last.is_none_or(|last| now.saturating_sub(last) >= self.wait)
    }

    /// A Meet was accepted under it at `now`. No ceiling.
    pub fn accepted(&mut self, now: Duration) {
        if self.last.is_some() {
            self.wait = self.wait.checked_mul(2).unwrap_or(Duration::MAX);
        }
        self.last = Some(now);
    }

    /// The wait returns to `MEET_FIRST`.
    pub fn reset(&mut self) {
        self.wait = MEET_FIRST;
    }

    /// Its value now.
    pub fn value(&self) -> Duration {
        self.wait
    }
}

// ---------------------------------------------------------------------
// A holder's registrations

/// One peer's registration at this holder. Memory only.
#[derive(Debug, Clone)]
struct Registration {
    /// The tags it holds a place for, in the order it listed them.
    places: Vec<Tag>,
    /// The source address of its latest accepted Register.
    reg_addr: Address,
    /// The timer reading of that Register.
    at: Duration,
    /// The session (the pair's own identity of it) and counter of the
    /// latest Register accepted in the holder's current session with it.
    session: u64,
    counter: u64,
}

/// A holder's registrations: per peer, its places and `reg_addr`; per tag,
/// the peers that hold a place (at most two) and when Meets were last sent
/// for it. Memory only; a restart empties it.
#[derive(Debug, Default)]
pub struct Registry {
    peers: BTreeMap<PeerId, Registration>,
    tags: HashMap<Tag, TagRecord>,
}

#[derive(Debug, Default)]
struct TagRecord {
    places: Vec<PeerId>,
    last_meets: Option<Duration>,
}

impl Registry {
    /// Accepts a Register from `peer`, of valid form, that opened in the
    /// holder's current session with it (`session`, its identity in the
    /// pair) at session counter `counter`, from the usable source address
    /// `source`, at `now`. Returns `None`, with nothing changed, if a
    /// Register at that counter or above was already accepted in that
    /// session, or if there are more than [`REG_MAX`] tags, which no
    /// Register of valid form has; otherwise the tags it now holds a place
    /// for that the Register named.
    pub fn register(&mut self, peer: PeerId, tags: &[Tag], source: Address, session: u64, counter: u64, now: Duration) -> Option<Vec<Tag>> {
        if tags.len() > REG_MAX {
            return None;
        }
        if let Some(existing) = self.peers.get(&peer)
            && existing.session == session
            && counter <= existing.counter
        {
            return None;
        }
        // A tag listed twice counts once.
        let mut listed: Vec<Tag> = Vec::with_capacity(tags.len());
        for tag in tags {
            if !listed.contains(tag) {
                listed.push(*tag);
            }
        }
        // 1. X's place ends for every tag not in the new list.
        let old: Vec<Tag> = self.peers.get(&peer).map(|r| r.places.clone()).unwrap_or_default();
        for tag in old.iter().filter(|t| !listed.contains(t)) {
            self.leave(peer, tag);
        }
        // 2. In order: keep, give if fewer than two hold one, or skip.
        let mut places = Vec::new();
        for tag in &listed {
            let record = self.tags.entry(*tag).or_default();
            if record.places.contains(&peer) {
                places.push(*tag);
            } else if record.places.len() < 2 {
                record.places.push(peer);
                places.push(*tag);
            }
        }
        // 3. `reg_addr`, the timer and the counter.
        self.peers.insert(peer, Registration { places: places.clone(), reg_addr: source, at: now, session, counter });
        Some(places)
    }

    /// `peer`'s place for `tag` ends; the tag's record is erased with its
    /// last place.
    fn leave(&mut self, peer: PeerId, tag: &Tag) {
        if let Some(record) = self.tags.get_mut(tag) {
            record.places.retain(|p| *p != peer);
            if record.places.is_empty() {
                self.tags.remove(tag);
            }
        }
    }

    /// Ends every place of `peer`: `REG_LIFE` passed, or its pair record
    /// was deleted.
    pub fn forget(&mut self, peer: PeerId) {
        if let Some(registration) = self.peers.remove(&peer) {
            for tag in &registration.places {
                self.leave(peer, tag);
            }
        }
    }

    /// Ends the places of every peer whose last accepted Register is
    /// `REG_LIFE` old at `now`. The session and counter of that Register
    /// are kept, so that a late Register restores nothing; they go with
    /// [`Self::forget`] and [`Self::clear`].
    pub fn expire(&mut self, now: Duration) {
        let old: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, r)| !r.places.is_empty() && now.saturating_sub(r.at) >= REG_LIFE)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in old {
            let places = self.peers.get_mut(&peer).map(|r| std::mem::take(&mut r.places)).unwrap_or_default();
            for tag in &places {
                self.leave(peer, tag);
            }
        }
    }

    /// Forgets everything: a restart, or a resume with no count of the time
    /// suspended.
    pub fn clear(&mut self) {
        self.peers.clear();
        self.tags.clear();
    }

    /// When the next registration with places lapses, if any.
    pub fn next_expiry(&self) -> Option<Duration> {
        self.peers.values().filter(|r| !r.places.is_empty()).filter_map(|r| r.at.checked_add(REG_LIFE)).min()
    }

    /// Whether `peer` holds a place for `tag`.
    pub fn holds(&self, peer: PeerId, tag: &Tag) -> bool {
        self.tags.get(tag).is_some_and(|r| r.places.contains(&peer))
    }

    /// The peers holding a place for `tag`.
    pub fn place_holders(&self, tag: &Tag) -> Vec<PeerId> {
        self.tags.get(tag).map(|r| r.places.clone()).unwrap_or_default()
    }

    /// The one other place-holder of `tag`, if exactly one other peer than
    /// `peer` holds a place for it.
    pub fn counterpart(&self, peer: PeerId, tag: &Tag) -> Option<PeerId> {
        let others: Vec<PeerId> = self.place_holders(tag).into_iter().filter(|p| *p != peer).collect();
        (others.len() == 1).then(|| others[0])
    }

    /// `reg_addr` of `peer`, if a Register of it was accepted and not
    /// forgotten (its places may have ended).
    pub fn reg_addr(&self, peer: PeerId) -> Option<Address> {
        self.peers.get(&peer).map(|r| r.reg_addr)
    }

    /// The tags `peer` holds a place for.
    pub fn places(&self, peer: PeerId) -> Vec<Tag> {
        self.peers.get(&peer).map(|r| r.places.clone()).unwrap_or_default()
    }

    /// Whether Meets may be sent for `tag` at `now`: none sent for it in
    /// the last `MEET_WAIT`.
    pub fn meets_allowed(&self, tag: &Tag, now: Duration) -> bool {
        self.tags.get(tag).and_then(|r| r.last_meets).is_none_or(|last| now.saturating_sub(last) >= MEET_WAIT)
    }

    /// Meets were sent for `tag` at `now`.
    pub fn meets_sent(&mut self, tag: &Tag, now: Duration) {
        if let Some(record) = self.tags.get_mut(tag) {
            record.last_meets = Some(now);
        }
    }

    /// How many peers hold at least one place at `now`. A peer whose places
    /// have lapsed is not counted, whether or not [`Self::expire`] has run.
    pub fn registered(&self, now: Duration) -> usize {
        self.peers.values().filter(|r| !r.places.is_empty() && now.saturating_sub(r.at) < REG_LIFE).count()
    }

    /// The number of tags with a record, for tests.
    pub fn tag_count(&self) -> usize {
        self.tags.len()
    }

    /// The time of last Meets for `tag`, for tests.
    pub fn last_meets(&self, tag: &Tag) -> Option<Duration> {
        self.tags.get(tag).and_then(|r| r.last_meets)
    }
}

// ---------------------------------------------------------------------
// Held items

/// One held datagram (spec 05, "What the holder does": "A stored item is:
/// the tag, which peer deposited it, the inner bytes, its place in the
/// holder's order of arrival, and the time it has been held").
#[derive(Clone)]
pub struct Item {
    /// Its number in the holder's order of arrival, and its storage key.
    pub order: u64,
    /// The tag it was deposited under.
    pub tag: Tag,
    /// The peer that deposited it.
    pub depositor: PeerId,
    /// The packet, byte for byte.
    pub inner: Vec<u8>,
    /// Time held before `since`.
    held_before: Duration,
    /// The timer reading from which time held counts on.
    since: Duration,
}

impl core::fmt::Debug for Item {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Item(order {}, depositor {}, {} bytes)", self.order, self.depositor, self.inner.len())
    }
}

impl Item {
    /// The time it has been held at `now`.
    pub fn held(&self, now: Duration) -> Duration {
        self.held_before.saturating_add(now.saturating_sub(self.since))
    }

    /// Whether it has been held for `HOLD_LIFE` at `now`.
    pub fn expired(&self, now: Duration) -> bool {
        self.held(now) >= HOLD_LIFE
    }

    /// The item as stored: `order || tag || depositor || held ms || inner`.
    pub fn encode(&self, now: Duration) -> Vec<u8> {
        let held = u64::try_from(self.held(now).as_millis()).unwrap_or(u64::MAX);
        let mut out = Vec::with_capacity(8 + TAG_LEN + 8 + 8 + self.inner.len());
        out.extend_from_slice(&self.order.to_be_bytes());
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.depositor.0.to_be_bytes());
        out.extend_from_slice(&held.to_be_bytes());
        out.extend_from_slice(&self.inner);
        out
    }

    /// An item as [`Self::encode`] stored it, restored at `now` with
    /// `added` more time held (each restart adds at least an hour). `None`
    /// for bytes that are not a whole item, and for the number `u64::MAX`,
    /// which no deposit gives (no number would follow it).
    pub fn decode(bytes: &[u8], now: Duration, added: Duration) -> Option<Self> {
        if bytes.len() < 8 + TAG_LEN + 8 + 8 + MIN_PACKET || bytes.len() > 8 + TAG_LEN + 8 + 8 + INNER_MAX {
            return None;
        }
        let order = u64::from_be_bytes(bytes[..8].try_into().ok()?);
        if order == u64::MAX {
            return None;
        }
        let tag: Tag = bytes[8..8 + TAG_LEN].try_into().ok()?;
        let at = 8 + TAG_LEN;
        let depositor = PeerId(u64::from_be_bytes(bytes[at..at + 8].try_into().ok()?));
        let held = Duration::from_millis(u64::from_be_bytes(bytes[at + 8..at + 16].try_into().ok()?));
        let inner = bytes[at + 16..].to_vec();
        Some(Self { order, tag, depositor, inner, held_before: held.saturating_add(added), since: now })
    }
}

/// Why a Deposit was not stored. Nothing is sent to the depositor either
/// way; this is for the holder's own accounting and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The same bytes are already held under the tag from that peer.
    Duplicate,
    /// The depositor has `HOLD_PEER` held, or the store its total.
    Full,
}

/// What storing a Deposit did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// Stored as a new item.
    Added(u64),
    /// Stored in place of the depositor's oldest item under that tag,
    /// whose number is given: it is erased.
    Replaced {
        /// The new item's number.
        added: u64,
        /// The number of the item it displaced.
        erased: u64,
    },
}

/// A holder's store of held datagrams.
#[derive(Debug, Default)]
pub struct Held {
    items: Vec<Item>,
    next_order: u64,
}

impl Held {
    /// The items, in order of arrival.
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// Number of items held.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The number of items held and their bytes of inner packet.
    pub fn usage(&self) -> HeldUsage {
        HeldUsage { items: self.items.len(), bytes: self.items.iter().map(|i| i.inner.len() as u64).sum() }
    }

    /// Stores `inner` deposited under `tag` by `depositor` at `now`, under
    /// the quotas: at `HOLD_TAG` for the tag and depositor the oldest is
    /// erased and this takes its place; otherwise it is added only below
    /// `HOLD_PEER` for the depositor and `total` in all. Refused as full
    /// once the numbers are used up (`u64::MAX` is never given).
    pub fn deposit(&mut self, tag: Tag, depositor: PeerId, inner: &[u8], total: usize, now: Duration) -> Result<Stored, Refusal> {
        let mine = |i: &&Item| i.depositor == depositor;
        if self.next_order == u64::MAX {
            return Err(Refusal::Full);
        }
        if self.items.iter().filter(mine).any(|i| i.tag == tag && i.inner[..] == inner[..]) {
            return Err(Refusal::Duplicate);
        }
        let bucket: Vec<u64> = self.items.iter().filter(mine).filter(|i| i.tag == tag).map(|i| i.order).collect();
        let order = self.next_order;
        let item = Item { order, tag, depositor, inner: inner.to_vec(), held_before: Duration::ZERO, since: now };
        if bucket.len() >= HOLD_TAG {
            let oldest = *bucket.iter().min().expect("a full bucket");
            self.items.retain(|i| i.order != oldest);
            self.items.push(item);
            self.next_order += 1;
            return Ok(Stored::Replaced { added: order, erased: oldest });
        }
        let per_peer = self.items.iter().filter(mine).count();
        if per_peer >= HOLD_PEER || self.items.len() >= total {
            return Err(Refusal::Full);
        }
        self.items.push(item);
        self.next_order += 1;
        Ok(Stored::Added(order))
    }

    /// Keeps the store within the quotas, with `total` in all, as deposits
    /// of its items in their order of arrival would have left it: at
    /// `HOLD_TAG` for a tag and depositor the oldest gives way; past
    /// `HOLD_PEER` for a depositor or `total` in all, the later item goes.
    /// Returns the numbers of the items erased.
    pub fn trim(&mut self, total: usize) -> Vec<u64> {
        let mut kept: Vec<Item> = Vec::with_capacity(self.items.len());
        let mut gone = Vec::new();
        for item in std::mem::take(&mut self.items) {
            let mine = |i: &&Item| i.depositor == item.depositor;
            let bucket: Vec<u64> = kept.iter().filter(mine).filter(|i| i.tag == item.tag).map(|i| i.order).collect();
            if bucket.len() >= HOLD_TAG {
                let oldest = *bucket.iter().min().expect("a full bucket");
                kept.retain(|i| i.order != oldest);
                gone.push(oldest);
                kept.push(item);
            } else if kept.iter().filter(mine).count() >= HOLD_PEER || kept.len() >= total {
                gone.push(item.order);
            } else {
                kept.push(item);
            }
        }
        self.items = kept;
        gone
    }

    /// The numbers of the items held under any of `tags` that `recipient`
    /// did not deposit, in order of arrival.
    pub fn for_recipient(&self, tags: &[Tag], recipient: PeerId) -> Vec<u64> {
        self.items.iter().filter(|i| tags.contains(&i.tag) && i.depositor != recipient).map(|i| i.order).collect()
    }

    /// Item `order`, if held.
    pub fn get(&self, order: u64) -> Option<&Item> {
        self.items.iter().find(|i| i.order == order)
    }

    /// Erases item `order`. Returns whether it was held.
    pub fn erase(&mut self, order: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|i| i.order != order);
        self.items.len() != before
    }

    /// Erases every item of `depositor`, and returns their numbers.
    pub fn erase_depositor(&mut self, depositor: PeerId) -> Vec<u64> {
        let gone: Vec<u64> = self.items.iter().filter(|i| i.depositor == depositor).map(|i| i.order).collect();
        self.items.retain(|i| i.depositor != depositor);
        gone
    }

    /// Erases every item held for `HOLD_LIFE` at `now`, and returns their
    /// numbers.
    pub fn expire(&mut self, now: Duration) -> Vec<u64> {
        let gone: Vec<u64> = self.items.iter().filter(|i| i.expired(now)).map(|i| i.order).collect();
        self.items.retain(|i| !i.expired(now));
        gone
    }

    /// Erases everything, and returns the numbers.
    pub fn clear(&mut self) -> Vec<u64> {
        let gone = self.items.iter().map(|i| i.order).collect();
        self.items.clear();
        gone
    }

    /// When the next item reaches `HOLD_LIFE`.
    pub fn next_expiry(&self) -> Option<Duration> {
        self.items.iter().filter_map(|i| i.since.checked_add(HOLD_LIFE.saturating_sub(i.held_before))).min()
    }

    /// Restores items as storage held them, in order of arrival; new
    /// numbers continue after the highest.
    pub fn restore(&mut self, mut items: Vec<Item>) {
        items.sort_by_key(|i| i.order);
        items.dedup_by_key(|i| i.order);
        self.next_order = items.last().map_or(0, |i| i.order.saturating_add(1));
        self.items = items;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_rules() {
        assert!(parse(TYPE_REGISTER, &[]).is_some());
        assert!(parse(TYPE_REGISTER, &[0; 1024]).is_some());
        for len in [15, 17, 1040] {
            assert!(parse(TYPE_REGISTER, &vec![0; len]).is_none(), "{len}");
        }
        assert!(parse(TYPE_SEEK, &[0; 16]).is_some());
        assert!(parse(TYPE_SEEK, &[0; 17]).is_none());
        let mut meet = vec![0u8; 16];
        meet.extend_from_slice(&[0x01, 6, 10, 0, 0, 1, 0, 80]);
        assert!(parse(TYPE_MEET, &meet).is_some());
        assert!(parse(TYPE_MEET, &meet[..23]).is_none());
        meet.push(0);
        assert!(parse(TYPE_MEET, &meet).is_none());
        assert!(parse(TYPE_FORWARD, &[0; 47]).is_some() && parse(TYPE_FORWARD, &[0; 1169]).is_some());
        assert!(parse(TYPE_FORWARD, &[0; 46]).is_none() && parse(TYPE_DEPOSIT, &[0; 46]).is_none());
        assert!(parse(TYPE_DELIVER, &[0; 31]).is_some() && parse(TYPE_DELIVER, &[0; 1153]).is_some());
        assert!(parse(TYPE_DELIVER, &[0; 30]).is_none() && parse(TYPE_DELIVER, &[0; 1154]).is_none());
    }

    #[test]
    fn waits_double_from_the_second() {
        let mut wait = Wait::default();
        let s = Duration::from_secs;
        let mut accepted = Vec::new();
        for t in 0..300 {
            if wait.allows(s(t)) {
                wait.accepted(s(t));
                accepted.push(t);
            }
        }
        assert_eq!(accepted, [0, 15, 45, 105, 225]);
    }
}
