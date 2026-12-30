//! Spec 05 at the endpoint: what it asks its holders, what it serves as a
//! holder, and what a packet that arrived through a holder does. The pure
//! state (tag, messages, waits, registrations, held items) is in
//! [`crate::rendezvous`]; this module joins it to the pairs, the address
//! rules and storage, as the rest of [`super`] does for specs 02 to 04.

use super::*;

use crate::datagram::{W, TYPE_DELIVER, TYPE_DEPOSIT, TYPE_FORWARD, TYPE_MEET, TYPE_REGISTER, TYPE_SEEK};
use crate::pairing::{CAP_WILL_HOLD, CAP_WILL_RELAY};
use crate::rendezvous::{
    self as rv, HELD_WRITE_INTERVAL, HeldUsage, INNER_MAX, MEET_WAIT, Message as RvMessage, REFRESH, REG_LIFE, REG_MAX,
    RELAY_RUN_LIMIT, RESTART_ADDS, RelayLimit, SEEKS_PER_WAIT, ServiceCounters, Stored, Tag as RvTag, USABLE_RUN_LIMIT, Wait,
};

/// Spec 05 state of one peer, in both of its roles toward this endpoint:
/// as the peer of a pair this endpoint may seek, relay or deposit for, and
/// as a holder this endpoint may register with. Memory only.
#[derive(Debug)]
pub(super) struct PeerRv {
    /// The pair's rendezvous tag.
    pub(super) tag: RvTag,
    /// The holders the application chose for this pair.
    pub(super) holders: Vec<PeerId>,
    /// The pair's meet wait.
    pub(super) meet_wait: Wait,
    /// The pair's relay holder.
    pub(super) relay: Option<PeerId>,
    /// Per holder: the Seeks sent for this pair, and the time of the last
    /// Meet from it for this pair accepted or refused only by a wait.
    pub(super) seeks: BTreeMap<PeerId, SeekLog>,
    /// The last time this pair had something to send to its peer.
    pub(super) wanting: Option<Duration>,
    /// As a holder: the tags of this endpoint's latest Register to it.
    pub(super) registered: Vec<RvTag>,
    /// As a holder: when that Register was sent.
    pub(super) register_sent: Option<Duration>,
    /// As a holder: the session and address it was sent in and to.
    pub(super) register_basis: Option<(u64, Address)>,
    /// As a holder: a Register is due at once (a local change).
    pub(super) register_dirty: bool,
    /// As a holder: the holder's meet wait.
    pub(super) holder_wait: Wait,
    /// As a holder: the pair and address of the Meet most recently
    /// accepted from it.
    pub(super) latest_meet: Option<(PeerId, Address)>,
}

impl PeerRv {
    pub(super) fn new(tag: RvTag) -> Self {
        Self {
            tag,
            holders: Vec::new(),
            meet_wait: Wait::default(),
            relay: None,
            seeks: BTreeMap::new(),
            wanting: None,
            registered: Vec::new(),
            register_sent: None,
            register_basis: None,
            register_dirty: false,
            holder_wait: Wait::default(),
            latest_meet: None,
        }
    }
}

/// The Seeks for one pair to one holder.
#[derive(Debug, Default)]
pub(super) struct SeekLog {
    sent: Vec<Duration>,
    stopped_at: Option<Duration>,
}

impl SeekLog {
    /// When the next Seek may go, at or after `now`: at most 3 in any
    /// `MEET_WAIT`, the second at least 1 second after the first and the
    /// third at least 2 seconds after the second, and none in the
    /// `MEET_WAIT` after a Meet accepted or refused only by a wait.
    fn next(&self, now: Duration) -> Option<Duration> {
        let recent: Vec<Duration> = self.sent.iter().copied().filter(|t| now.saturating_sub(*t) < MEET_WAIT).collect();
        let mut at = now;
        if let Some(stopped) = self.stopped_at.and_then(|s| s.checked_add(MEET_WAIT)) {
            at = at.max(stopped);
        }
        if recent.len() >= SEEKS_PER_WAIT {
            at = at.max(recent[recent.len() - SEEKS_PER_WAIT].checked_add(MEET_WAIT)?);
        }
        match recent.len() % SEEKS_PER_WAIT {
            1 => at = at.max(recent[recent.len() - 1].checked_add(Duration::from_secs(1))?),
            2 => at = at.max(recent[recent.len() - 1].checked_add(Duration::from_secs(2))?),
            _ => {}
        }
        Some(at)
    }
}

/// Where a packet goes besides an address, in a resend round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dest {
    Addr(Address),
    Holder(PeerId),
}

/// Where a datagram of a pair may go: directly to an address, in a Deposit
/// to holders, in a Forward to the relay holder.
#[derive(Debug, Default)]
pub(super) struct Routes {
    pub(super) direct: Option<(Address, Allowance)>,
    pub(super) deposit: Vec<PeerId>,
    pub(super) forward: Option<PeerId>,
}

impl Routes {
    pub(super) fn any(&self) -> bool {
        self.direct.is_some() || !self.deposit.is_empty() || self.forward.is_some()
    }
}

impl<S: Storage> Endpoint<S> {
    // ----- the application's side

    /// Chooses the holders of the pair with `peer` (spec 05, "Who is
    /// asked": local policy, per pair). The pair's tag is registered with
    /// each of them whose flags allow it (will relay or will hold), never
    /// with the pair's own peer, and with no more than 64 tags per holder.
    /// An empty list withdraws the tag everywhere. Returns `false` for an
    /// unknown pair.
    pub fn set_holders(&mut self, peer: PeerId, holders: &[PeerId]) -> bool {
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        let mut chosen: Vec<PeerId> = Vec::new();
        for holder in holders {
            if *holder != peer && !chosen.contains(holder) {
                chosen.push(*holder);
            }
        }
        let before = std::mem::replace(&mut entry.rv.holders, chosen);
        let changed: BTreeSet<PeerId> = before.into_iter().chain(self.pairs[&peer].rv.holders.iter().copied()).collect();
        let now = self.clock;
        for holder in changed {
            self.send_register_if_due(holder, now);
        }
        true
    }

    /// The holders chosen for the pair with `peer`.
    pub fn holders(&self, peer: PeerId) -> Vec<PeerId> {
        self.pairs.get(&peer).map(|e| e.rv.holders.clone()).unwrap_or_default()
    }

    /// Limits what this endpoint relays as a holder from now on (spec 05: "A
    /// holder MAY apply any lower limit of rate or volume"). None by
    /// default. A packet over the limit is dropped, and nobody is told. See
    /// [`RelayLimit`] for what is counted and who is charged.
    ///
    /// The current windows go on: what they have already taken counts
    /// against the new limit, also if no limit was set until now.
    ///
    /// The windows run on the caller's timer. If it counts suspended time
    /// they end while the device is suspended. If it does not, they are kept
    /// at [`Self::resumed`] and last longer by the time suspended, which can
    /// only relay less. They are not stored: a restart begins new ones.
    pub fn set_relay_limit(&mut self, limit: RelayLimit) {
        self.relay_limit = limit;
    }

    /// The limit on what this endpoint relays as a holder.
    pub fn relay_limit(&self) -> RelayLimit {
        self.relay_limit
    }

    /// What this endpoint has done as a holder since it started.
    pub fn service_counters(&self) -> ServiceCounters {
        self.counters
    }

    /// How many items this endpoint holds as a holder, and their bytes of
    /// inner packet. Unlike [`Self::held`], it copies no item.
    pub fn held_usage(&self) -> HeldUsage {
        self.held.usage()
    }

    /// How many peers hold at least one place at this endpoint as a holder,
    /// at the latest timer reading it was given. A Register is accepted
    /// whatever is served, so with every service off this counts the peers
    /// that go on asking, and says nothing of any being served.
    pub fn registered_peers(&self) -> usize {
        self.registry.registered(self.clock)
    }

    /// The pair's relay holder, if it has one usable now.
    pub fn relay_holder(&self, peer: PeerId) -> Option<PeerId> {
        self.relay_usable(peer)
    }

    /// What this endpoint serves as a holder from now on.
    ///
    /// The items held are kept to the new total at once, as deposits in
    /// their order of arrival would have left them. Persistence turned off
    /// erases the stored items (an item left in storage could be restored
    /// at a later start and released again); turned on, it writes those
    /// held, with their time held.
    ///
    /// The services are set in every case. Returns [`StorageError`] if what
    /// storage holds of held items is not known: an erasure failed, now or
    /// earlier in this run, or reading the items at the start failed. Then
    /// holding has failed closed ([`Self::held_store_failed`]).
    pub fn set_services(&mut self, services: Services) -> Result<(), StorageError> {
        let (before, persisted) = (self.held_durable(), self.options.services.persist_held);
        self.options.services = services;
        let gone = self.held.trim(services.hold_total);
        if before {
            for order in gone {
                self.erase_held(order);
            }
        }
        let write = if services.persist_held { !persisted } else { before };
        if write {
            self.write_held(self.clock);
        }
        if self.held_fault { Err(StorageError) } else { Ok(()) }
    }

    /// Whether holding has failed closed in this run, because what storage
    /// holds of held items is not known: reading them at the start failed,
    /// or erasing one failed (an item left there could be restored at a
    /// later start, past its quotas or released twice). From then on no
    /// Deposit is accepted and no new record of a held item is stored. Once
    /// an hour, the records of items still held are renewed with their time
    /// held, and the erasure of all others is tried again. A held item is
    /// released only once its record has been erased. The pairs are not
    /// affected, but while storage may hold a deposit made under a handle, a
    /// pair is neither removed from storage under it nor added
    /// ([`Self::remove_pair`], [`Self::add_pair`]). A restart reads storage
    /// again.
    pub fn held_store_failed(&self) -> bool {
        self.held_fault
    }

    /// Whether storage may hold a record of a held item: items are
    /// persisted, or what storage holds is not known.
    fn held_durable(&self) -> bool {
        self.options.services.persist_held || self.held_fault
    }

    /// Erases held item `order` from storage. A failure makes holding fail
    /// closed ([`Self::held_store_failed`]). Returns whether it was erased.
    fn erase_held(&mut self, order: u64) -> bool {
        let erased = self.storage.store_held(order, None).is_ok();
        if !erased {
            self.held_fault = true;
        }
        erased
    }

    /// Whether `holder` is usable for the tag of the pair with `peer` now
    /// (spec 05, "Who is asked").
    pub fn holder_usable(&self, holder: PeerId, peer: PeerId) -> bool {
        self.pairs.get(&peer).is_some_and(|e| self.usable(holder, &e.rv.tag))
    }

    /// The items held at this endpoint as a holder: `(depositor, inner)`,
    /// in order of arrival.
    pub fn held(&self) -> Vec<(PeerId, Vec<u8>)> {
        self.held.items().iter().map(|i| (i.depositor, i.inner.clone())).collect()
    }

    /// The registry of this endpoint as a holder, to read. For tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn registry_for_tests(&self) -> &rv::Registry {
        &self.registry
    }

    /// The rendezvous tag of the pair with `peer`. For tests: the tag is
    /// never shown outside a session datagram.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn rendezvous_tag_for_tests(&self, peer: PeerId) -> Option<RvTag> {
        self.pairs.get(&peer).map(|e| e.rv.tag)
    }

    /// The tags of this endpoint's latest Register to `holder`. For tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn registered_for_tests(&self, holder: PeerId) -> Vec<RvTag> {
        self.pairs.get(&holder).map(|e| e.rv.registered.clone()).unwrap_or_default()
    }

    /// How many Seek times the pair with `peer` keeps for `holder`. For
    /// tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seek_times_kept_for_tests(&self, peer: PeerId, holder: PeerId) -> usize {
        self.pairs.get(&peer).and_then(|e| e.rv.seeks.get(&holder)).map_or(0, |log| log.sent.len())
    }

    /// The two meet waits a Meet for `peer` from `holder` is tested
    /// against: the pair's and the holder's. For tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn meet_waits_for_tests(&self, peer: PeerId, holder: PeerId) -> Option<(Duration, Duration)> {
        Some((self.pairs.get(&peer)?.rv.meet_wait.value(), self.pairs.get(&holder)?.rv.holder_wait.value()))
    }

    // ----- small questions

    pub(super) fn caps(&self, peer: PeerId) -> u8 {
        self.pairs.get(&peer).map_or(0, |e| e.pair.record().peer_caps())
    }

    /// Spec 05, "usable for a tag": a current session and a current address
    /// for the holder, the endpoint's latest Register to it named the tag
    /// less than `REG_LIFE` ago, and the run toward it below `W / 4`.
    pub(super) fn usable(&self, holder: PeerId, tag: &RvTag) -> bool {
        let Some(entry) = self.pairs.get(&holder) else { return false };
        !entry.stopped
            && entry.pair.has_session()
            && entry.addresses.current().is_some()
            && entry.rv.registered.contains(tag)
            && entry.rv.register_sent.is_some_and(|sent| self.clock.saturating_sub(sent) < REG_LIFE)
            && entry.pair.run().is_some_and(|run| run < USABLE_RUN_LIMIT)
    }

    /// The pair's relay holder, if it is usable now and relays.
    pub(super) fn relay_usable(&self, peer: PeerId) -> Option<PeerId> {
        let entry = self.pairs.get(&peer)?;
        let relay = entry.rv.relay?;
        (self.usable(relay, &entry.rv.tag) && self.caps(relay) & CAP_WILL_RELAY != 0).then_some(relay)
    }

    /// Whether a packet can be handed to `holder` now: its current address
    /// is on a bearer that can send now. Spec 04, "A packet that cannot be
    /// sent": a holder that will take a packet is another bearer, and one
    /// that no bearer reaches takes nothing, so nothing is made for it.
    /// "Usable for a tag" is the endpoint's belief and does not test this.
    pub(super) fn can_send_to(&self, holder: PeerId) -> bool {
        self.pairs.get(&holder).and_then(|e| e.addresses.current()).is_some_and(|to| self.options.bearers.carries(&to))
    }

    /// The pair's relay holder as a route for a packet made now: usable,
    /// relays, and reached by a bearer that can send.
    pub(super) fn relay_route(&self, peer: PeerId) -> Option<PeerId> {
        self.relay_usable(peer).filter(|h| self.can_send_to(*h))
    }

    /// The holders a sealed datagram of the pair is deposited with: each
    /// usable for its tag whose flags have bit 2, and that a bearer that can
    /// send reaches.
    pub(super) fn deposit_holders(&self, peer: PeerId) -> Vec<PeerId> {
        let Some(entry) = self.pairs.get(&peer) else { return Vec::new() };
        entry
            .rv
            .holders
            .iter()
            .copied()
            .filter(|h| self.usable(*h, &entry.rv.tag) && self.caps(*h) & CAP_WILL_HOLD != 0 && self.can_send_to(*h))
            .collect()
    }

    /// Brings the time of the pair's holders (those chosen and the relay
    /// holder) to `now`, as a tick would: a holder whose session has ended
    /// is not counted as a route for a packet made now.
    pub(super) fn holders_at(&mut self, peer: PeerId, now: Duration) {
        let Some(entry) = self.pairs.get(&peer) else { return };
        let holders: Vec<PeerId> = entry.rv.holders.iter().copied().chain(entry.rv.relay).collect();
        for holder in holders {
            if let Some(entry) = self.pairs.get_mut(&holder)
                && !entry.stopped
            {
                entry.pair.tick(now);
                Self::lapse(entry);
            }
        }
    }

    /// Spec 04 "Believing a peer is reachable", with spec 05's case: with
    /// no current address, a usable relay holder that can take message 1.
    pub(super) fn reachable(&self, peer: PeerId) -> bool {
        let Some(entry) = self.pairs.get(&peer) else { return false };
        if entry.stopped {
            return false;
        }
        let pkt_size = entry.pair.handshake_packet_size();
        entry.addresses.reachable(pkt_size, self.options.bearers)
            || (entry.addresses.current().is_none() && pkt_size <= INNER_MAX && self.relay_route(peer).is_some())
    }

    /// Where a sealed datagram of the pair that is not a handshake message,
    /// of `size` bytes, goes (spec 05, "What an endpoint sends through a
    /// holder" and "Deposit"; spec 04 for the address).
    pub(super) fn sealed_routes(&self, peer: PeerId, size: usize) -> Routes {
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get(&peer) else { return Routes::default() };
        let mut routes = Routes::default();
        let current = entry.addresses.current();
        routes.direct =
            current.and_then(|to| entry.addresses.allowance(&to, size, Packet::Data, up).map(|allowance| (to, allowance)));
        if size <= INNER_MAX {
            if current.is_none() {
                routes.deposit = self.deposit_holders(peer);
                if routes.deposit.is_empty() {
                    routes.forward = self.relay_route(peer);
                }
            } else if !entry.pair.has_session() {
                // The SHOULD of "Deposit": with a current address and no
                // session, a copy goes to the holders too.
                routes.deposit = self.deposit_holders(peer);
            }
        }
        routes
    }

    /// Hands `inner` of the pair with `peer` to `holder` in a Forward or a
    /// Deposit, in the endpoint's current session with the holder, to its
    /// current address. Returns whether it was sent.
    pub(super) fn hand_to_holder(&mut self, holder: PeerId, typ: u8, peer: PeerId, inner: &[u8], now: Duration) -> bool {
        let Some(tag) = self.pairs.get(&peer).map(|e| e.rv.tag) else { return false };
        if inner.len() > INNER_MAX {
            return false;
        }
        let message = if typ == TYPE_FORWARD {
            RvMessage::Forward(tag, inner.to_vec())
        } else {
            RvMessage::Deposit(tag, inner.to_vec())
        };
        self.send_message(holder, &message, now)
    }

    /// Sends a message of spec 05 to `to`, in the current session, to its
    /// current address. Returns whether it was sent.
    pub(super) fn send_message(&mut self, to: PeerId, message: &RvMessage, now: Duration) -> bool {
        let (typ, content) = rv::encode(message);
        let Some(entry) = self.pairs.get_mut(&to) else { return false };
        if entry.stopped {
            return false;
        }
        let Some(address) = entry.addresses.current() else { return false };
        if !self.options.bearers.carries(&address) {
            return false;
        }
        match entry.pair.send_rendezvous(typ, &content, 0, now) {
            Ok(packet) => {
                self.transmit(to, packet, address, Allowance::Current);
                true
            }
            Err(_) => false,
        }
    }

    // ----- received messages

    /// A message of spec 05 opened in a session datagram of `peer`, from
    /// the usable source address `source`. `session` is whether it opened
    /// in the current session and its counter.
    pub(super) fn rendezvous_message(
        &mut self,
        peer: PeerId,
        typ: u8,
        content: &[u8],
        source: Address,
        session: Option<(bool, u64)>,
        now: Duration,
    ) {
        let Some(message) = rv::parse(typ, content) else { return };
        match message {
            RvMessage::Register(tags) => self.holder_register(peer, &tags, source, session, now),
            RvMessage::Seek(tag) => self.holder_seek(peer, tag, now),
            RvMessage::Meet(tag, entry) => self.meet(peer, tag, &entry, now),
            RvMessage::Forward(tag, inner) => self.holder_forward(peer, tag, &inner, now),
            RvMessage::Deposit(tag, inner) => self.holder_deposit(peer, tag, &inner, now),
            RvMessage::Deliver(inner) => self.inner.push((inner, peer)),
        }
    }

    // ----- as a holder

    /// Spec 05, "What a holder keeps": whether `peer` is present for `tag`.
    pub(super) fn present(&self, peer: PeerId, tag: &RvTag) -> bool {
        let Some(entry) = self.pairs.get(&peer) else { return false };
        !entry.stopped
            && self.registry.holds(peer, tag)
            && entry.pair.has_session()
            && entry.addresses.current().is_some()
            && entry.addresses.current() == self.registry.reg_addr(peer)
    }

    fn holder_register(&mut self, peer: PeerId, tags: &[RvTag], source: Address, session: Option<(bool, u64)>, now: Duration) {
        // Accepted only in the holder's current session, above every
        // counter of a Register accepted in it. Spec 05 also lets a holder
        // refuse by its policy; this one takes the Register whatever it
        // serves, and each service tests the policy itself: a peer can end
        // its places while all are off.
        let Some((true, counter)) = session else { return };
        let Some(id) = self.pairs.get(&peer).and_then(|e| e.pair.current_session_id()) else { return };
        let Some(named) = self.registry.register(peer, tags, source, id, counter, now) else { return };
        // An appearance for each tag named, if the peer is present.
        let appearing: Vec<RvTag> = named.into_iter().filter(|t| self.present(peer, t)).collect();
        self.appear(peer, &appearing, now);
    }

    fn holder_seek(&mut self, peer: PeerId, tag: RvTag, now: Duration) {
        if !self.options.services.rendezvous || !self.present(peer, &tag) {
            return;
        }
        let Some(other) = self.registry.counterpart(peer, &tag) else { return };
        // Both pairs' time is brought to `now` first (spec 02's limits), so
        // that presence and the runs are tested as the sends would find
        // them: a session that ends at this reading makes its peer absent,
        // and neither Meet goes.
        for p in [peer, other] {
            if let Some(entry) = self.pairs.get_mut(&p) {
                entry.pair.tick(now);
                Self::lapse(entry);
            }
        }
        if !self.present(peer, &tag) || !self.present(other, &tag) || !self.registry.meets_allowed(&tag, now) {
            return;
        }
        let below = |e: &Self, p: PeerId| e.pairs.get(&p).and_then(|x| x.pair.run()).is_some_and(|run| run < RELAY_RUN_LIMIT);
        if !below(self, peer) || !below(self, other) {
            return;
        }
        let (Some(at_peer), Some(at_other)) =
            (self.pairs[&peer].addresses.current(), self.pairs[&other].addresses.current())
        else {
            return;
        };
        // Both or neither: each is the pair's current address, on a bearer
        // that can send now; one directly after the other.
        if !self.options.bearers.carries(&at_peer) || !self.options.bearers.carries(&at_other) {
            return;
        }
        self.send_message(peer, &RvMessage::Meet(tag, at_other.entry()), now);
        self.send_message(other, &RvMessage::Meet(tag, at_peer.entry()), now);
        self.registry.meets_sent(&tag, now);
    }

    /// Whether the relay limit lets `bytes` of inner packet from `peer` go
    /// on now. Asked last before the send; a refusal is counted, also of a
    /// packet the send would then not have taken.
    fn relay_allowed(&mut self, peer: PeerId, bytes: usize) -> bool {
        let allowed = self.relay_usage.allows(&self.relay_limit, peer, bytes as u64, self.clock);
        if !allowed {
            self.counters.relay_refused = self.counters.relay_refused.saturating_add(1);
        }
        allowed
    }

    /// `bytes` of inner packet from `peer` were sent on: counted, and
    /// charged to it.
    fn relayed(&mut self, peer: PeerId, bytes: usize) {
        self.relay_usage.charge(peer, bytes as u64, self.clock);
        self.counters.relayed_packets = self.counters.relayed_packets.saturating_add(1);
        self.counters.relayed_bytes = self.counters.relayed_bytes.saturating_add(bytes as u64);
    }

    fn holder_forward(&mut self, peer: PeerId, tag: RvTag, inner: &[u8], now: Duration) {
        if !self.options.services.relay || !self.registry.holds(peer, &tag) {
            return;
        }
        let Some(other) = self.registry.counterpart(peer, &tag) else { return };
        if !self.present(other, &tag) {
            return;
        }
        if self.pairs.get(&other).and_then(|e| e.pair.run()).is_none_or(|run| run >= RELAY_RUN_LIMIT) {
            return;
        }
        if self.relay_allowed(peer, inner.len()) && self.send_message(other, &RvMessage::Deliver(inner.to_vec()), now) {
            self.relayed(peer, inner.len());
        }
    }

    fn holder_deposit(&mut self, peer: PeerId, tag: RvTag, inner: &[u8], now: Duration) {
        // Holding fails closed while what storage holds is not known: no
        // item is taken over a store that may already hold its quotas.
        if !self.options.services.hold || self.held_fault {
            return;
        }
        // An item that has reached `HOLD_LIFE` takes no room.
        self.expire_held(now);
        // Its erasure can fail here: then storage may still hold it, and
        // this Deposit is not taken either.
        if self.held_fault {
            return;
        }
        let total = self.options.services.hold_total;
        let Ok(stored) = self.held.deposit(tag, peer, inner, total, now) else { return };
        self.counters.items_taken = self.counters.items_taken.saturating_add(1);
        let (added, erased) = match stored {
            Stored::Added(added) => (added, None),
            Stored::Replaced { added, erased } => (added, Some(erased)),
        };
        if self.options.services.persist_held {
            // A lost or failed write costs only the item. A replacement is
            // written only once the item it displaced is gone from storage,
            // so that storage never holds more than the quotas allow; if it
            // cannot be erased, no new record is stored (`held_fault`).
            let displaced_gone = erased.is_none_or(|erased| self.erase_held(erased));
            if displaced_gone && let Some(item) = self.held.get(added) {
                let bytes = item.encode(now);
                let _ = self.storage.store_held(added, Some(&bytes));
            }
        }
    }

    /// Erases every held item that has reached `HOLD_LIFE` at `now`, from
    /// storage too if storage may hold it.
    fn expire_held(&mut self, now: Duration) {
        let gone = self.held.expire(now);
        if self.held_durable() {
            for order in gone {
                self.erase_held(order);
            }
        }
    }

    /// `peer` appears for `tags`: the items held under them that it did not
    /// deposit are released to it, in order of arrival, each tested again.
    pub(super) fn appear(&mut self, peer: PeerId, tags: &[RvTag], now: Duration) {
        if tags.is_empty() {
            return;
        }
        self.expire_held(now);
        for order in self.held.for_recipient(tags, peer) {
            let Some(item) = self.held.get(order) else { continue };
            let (tag, expired) = (item.tag, item.expired(now));
            let room = self.pairs.get(&peer).and_then(|e| e.pair.run()).is_some_and(|run| run < RELAY_RUN_LIMIT);
            // One that no bearer can carry now stays, its record too.
            if !self.options.services.hold || expired || !self.present(peer, &tag) || !room || !self.can_send_to(peer) {
                continue;
            }
            let inner = item.inner.clone();
            // Erased from storage before its Deliver is released: one whose
            // record cannot be erased is not released (a later start could
            // restore it and release it again). One erased and then not sent
            // stays held; a restart loses it, which spec 05 allows.
            if self.held_durable() && !self.erase_held(order) {
                continue;
            }
            if self.send_message(peer, &RvMessage::Deliver(inner), now) {
                self.held.erase(order);
                self.counters.items_released = self.counters.items_released.saturating_add(1);
            }
        }
    }

    // ----- as an end: registration

    /// The tags this endpoint wants `holder` to know: those of the pairs
    /// that chose it, if its flags allow, at most 64.
    fn wanted_at(&self, holder: PeerId) -> Vec<RvTag> {
        if self.caps(holder) & (CAP_WILL_RELAY | CAP_WILL_HOLD) == 0 {
            return Vec::new();
        }
        let mut tags = Vec::new();
        for (peer, entry) in &self.pairs {
            if *peer != holder && !entry.stopped && entry.rv.holders.contains(&holder) && !tags.contains(&entry.rv.tag) {
                tags.push(entry.rv.tag);
            }
        }
        tags.truncate(REG_MAX);
        tags
    }

    /// Sends a Register to `holder` if one is due (spec 05, "What an
    /// endpoint sends"); with none possible for want of a session, a due
    /// Register is something to send and may start a handshake.
    pub(super) fn send_register_if_due(&mut self, holder: PeerId, now: Duration) {
        let wanted = self.wanted_at(holder);
        let Some(entry) = self.pairs.get(&holder) else { return };
        if entry.stopped {
            return;
        }
        let basis = entry.pair.current_session_id().zip(entry.addresses.current());
        if wanted.is_empty() {
            // An empty Register only withdraws a set that was sent.
            if !entry.rv.registered.is_empty() && basis.is_some() {
                self.send_register(holder, Vec::new(), now);
            }
            return;
        }
        let Some(basis) = basis else {
            // Spec 05: "starts a handshake with it under the ordinary rules,
            // on a direct path": only toward an address that may be sent
            // message 1, and never through a relay holder.
            if !entry.pair.has_session() {
                self.start_initiation(holder, now, None, true);
            }
            return;
        };
        let due = entry.rv.register_dirty
            || entry.rv.register_basis != Some(basis)
            || entry.rv.registered != wanted
            || entry.rv.register_sent.is_none_or(|sent| now.saturating_sub(sent) >= REFRESH);
        if due {
            self.send_register(holder, wanted, now);
        }
    }

    fn send_register(&mut self, holder: PeerId, tags: Vec<RvTag>, now: Duration) {
        if !self.send_message(holder, &RvMessage::Register(tags.clone()), now) {
            return;
        }
        let Some(entry) = self.pairs.get_mut(&holder) else { return };
        entry.rv.register_basis = entry.pair.current_session_id().zip(entry.addresses.current());
        entry.rv.register_dirty = false;
        entry.rv.register_sent = (!tags.is_empty()).then_some(now);
        entry.rv.registered = tags;
    }

    // ----- as an end: Seek and Meet

    /// The pair with `peer` has something to send to its peer at `now`.
    pub(super) fn wants(&mut self, peer: PeerId, now: Duration) {
        self.want(peer, now);
        self.seek(peer, now);
    }

    /// [`Self::wants`] without the Seeks: for data, which goes first (spec
    /// 05, trace 1: the datagram is deposited, then the Seek is sent); the
    /// Seeks follow at the end of the operation.
    pub(super) fn want(&mut self, peer: PeerId, now: Duration) {
        if let Some(entry) = self.pairs.get_mut(&peer) {
            entry.rv.wanting = Some(now);
        }
    }

    /// Whether the pair has no working direct exchange: no current
    /// address, no current session, or a run of `W / 4` or more toward it
    /// (a live peer acknowledges every `W / 8`: at `W / 4` one
    /// acknowledgement has gone unanswered), or an answer the application
    /// waits for that has not come ([`Endpoint::expects_answer`]).
    fn no_direct_exchange(&self, peer: PeerId) -> bool {
        let Some(entry) = self.pairs.get(&peer) else { return false };
        entry.addresses.current().is_none() || !entry.pair.has_session() || entry.pair.run().is_some_and(|run| run >= W / 4)
            || entry.pair.is_unanswered()
    }

    /// Sends the Seeks due for the pair with `peer`.
    pub(super) fn seek(&mut self, peer: PeerId, now: Duration) {
        let Some(entry) = self.pairs.get(&peer) else { return };
        if entry.stopped || entry.rv.wanting.is_none_or(|w| now.saturating_sub(w) >= MEET_WAIT) || !self.no_direct_exchange(peer) {
            return;
        }
        let tag = entry.rv.tag;
        let holders: Vec<PeerId> =
            entry.rv.holders.iter().copied().filter(|h| self.usable(*h, &tag) && self.can_send_to(*h)).collect();
        for holder in holders {
            let due = self.pairs[&peer].rv.seeks.get(&holder).map_or(Some(now), |log| log.next(now));
            if due.is_some_and(|at| at <= now)
                && self.send_message(holder, &RvMessage::Seek(tag), now)
                && let Some(entry) = self.pairs.get_mut(&peer)
            {
                // Only the times of the last `MEET_WAIT` count (`SeekLog::next`).
                let log = entry.rv.seeks.entry(holder).or_default();
                log.sent.retain(|t| now.saturating_sub(*t) < MEET_WAIT);
                log.sent.push(now);
            }
        }
    }

    /// When the pair with `peer` next has a Seek due.
    fn seek_timer(&self, peer: PeerId) -> Option<Duration> {
        let entry = self.pairs.get(&peer)?;
        let wanting = entry.rv.wanting?;
        let until = wanting.checked_add(MEET_WAIT)?;
        if self.clock >= until || !self.no_direct_exchange(peer) {
            return None;
        }
        entry
            .rv
            .holders
            .iter()
            // A Seek that no bearer can carry now is no timer: the bearers
            // are told by `set_bearers`, and the next operation tests again.
            .filter(|h| self.usable(**h, &entry.rv.tag) && self.can_send_to(**h))
            .filter_map(|h| entry.rv.seeks.get(h).and_then(|log| log.next(self.clock)))
            .filter(|at| *at < until)
            .min()
    }

    /// A Meet opened from `holder` (spec 05, "What an endpoint does with a
    /// Meet").
    fn meet(&mut self, holder: PeerId, tag: RvTag, entry_bytes: &[u8], now: Duration) {
        // 1. From a holder usable for the tag (tested again below, once the
        // pair's own time has been brought to `now`).
        if !self.usable(holder, &tag) {
            return;
        }
        // 2. The tag of one of the endpoint's pairs.
        let Some(peer) = self.pairs.iter().find(|(p, e)| **p != holder && !e.stopped && e.rv.tag == tag).map(|(p, _)| *p) else {
            return;
        };
        // 3. A known kind with the right `alen`, usable, not loopback, not
        // in 0.0.0.0/8.
        let Some(named) = Address::from_entry(entry_bytes).filter(|a| a.is_hintable(&self.options.local)) else { return };
        // The pair's own time is brought to `now` first, as for a packet of
        // its own: its sessions, its attempt (which ends at 7 seconds) and
        // its holders as they are at this reading; what fell due strictly
        // before the Meet is sent under the allowances before it, not under
        // the probes the Meet grants. Then whether an attempt, an
        // initiation or a session exists is decided.
        self.timers_at(peer, now, true);
        self.round(peer, now, None, true);
        if self.pairs.get(&peer).is_none_or(|e| e.stopped) {
            return;
        }
        // 1, again: what that work sent may have gone through this holder
        // and taken its run to 16. A holder no longer usable is not one.
        if !self.usable(holder, &tag) {
            return;
        }
        // 4. The two meet waits.
        let relays = self.caps(holder) & CAP_WILL_RELAY != 0;
        let allowed = self.pairs[&peer].rv.meet_wait.allows(now) && self.pairs[&holder].rv.holder_wait.allows(now);
        if let Some(entry) = self.pairs.get_mut(&peer) {
            entry.rv.seeks.entry(holder).or_default().stopped_at = Some(now);
        }
        if !allowed {
            // Refused only by a wait: the holder becomes the relay holder if
            // the pair has none usable now and it relays.
            if relays && self.relay_usable(peer).is_none() {
                self.set_relay(peer, holder, now);
            }
            return;
        }
        if let Some(entry) = self.pairs.get_mut(&peer) {
            entry.rv.meet_wait.accepted(now);
        }
        if let Some(entry) = self.pairs.get_mut(&holder) {
            entry.rv.holder_wait.accepted(now);
            entry.rv.latest_meet = Some((peer, named));
        }
        // 1. The rendezvous candidate.
        let added = self.pairs.get_mut(&peer).is_some_and(|e| e.addresses.meet_named(named));
        // Step 5 applies (an address added, no session, so no attempt): the
        // Meet is something to send for spec 02, as an offer is. A pending
        // initiation that only a due Register asked for is from now on the
        // ordinary one, so that a relay holder this Meet makes takes its
        // message 1 at once (step 2; "Relay").
        if added
            && let Some(entry) = self.pairs.get_mut(&peer)
            && !entry.pair.has_session()
            && entry.addresses.attempt_target().is_none()
            && let Some(resend) = entry.resend.as_mut().filter(|r| r.message == Message::One)
        {
            resend.direct_only = false;
        }
        // 2. The relay holder.
        if relays {
            self.set_relay(peer, holder, now);
        }
        if !added {
            return;
        }
        let Some(entry) = self.pairs.get(&peer) else { return };
        // 3. An attempt in progress: nothing more.
        if entry.addresses.attempt_target().is_some() {
            return;
        }
        if entry.pair.has_session() {
            // 4. An attempt toward the address, if its first challenge fits.
            self.start_attempt(peer, named, now);
        } else if entry.pair.unfinished() == Some(Handshake::PendingInitiation) {
            // 5. A pending initiation's message 1 goes to the address now.
            self.message1_to(peer, Dest::Addr(named), now);
        } else if self.start_initiation(peer, now, Some(named), false) {
            // 5. Otherwise one starts if spec 02 allows, and its message 1
            // goes to the address too: the first round sent it there if
            // spec 04 names it (no current address); with a current address
            // it goes now, and later rounds keep sending it there. The
            // address is a destination when whether one may start is
            // tested, a current address that cannot be sent to or not.
            self.message1_to(peer, Dest::Addr(named), now);
        }
    }

    /// Makes `holder` the pair's relay holder; if an initiation of the pair
    /// is pending and the pair has no current address, its message 1 is
    /// forwarded at once.
    pub(super) fn set_relay(&mut self, peer: PeerId, holder: PeerId, now: Duration) {
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        let gained = entry.rv.relay != Some(holder);
        entry.rv.relay = Some(holder);
        let pending = entry.pair.unfinished() == Some(Handshake::PendingInitiation) && entry.addresses.current().is_none();
        if gained && pending {
            self.message1_to(peer, Dest::Holder(holder), now);
        }
    }

    /// Sends the pending message 1 of the pair to `dest` now, outside the
    /// rounds, if spec 04's wait since its last send there has passed (a
    /// round's send included); later rounds send it there too, at the same
    /// waits.
    fn message1_to(&mut self, peer: PeerId, dest: Dest, now: Duration) {
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        let Some(resend) = &mut entry.resend else { return };
        if resend.message != Message::One {
            return;
        }
        // The address a Meet named is a destination of the later rounds
        // while it is the rendezvous candidate, whether or not this send can
        // go (a bearer that is down now may be up at the next round).
        if let Dest::Addr(to) = dest {
            resend.named = Some(to);
        }
        if !resend.due(dest, now) || matches!(dest, Dest::Holder(_)) && resend.direct_only {
            return;
        }
        let Some(packet) = entry.pair.resend(now) else { return };
        let sent = match dest {
            Dest::Addr(to) => match entry.addresses.allowance(&to, packet.len(), Packet::Message1, up) {
                Some(allowance) => {
                    self.transmit(peer, packet, to, allowance);
                    true
                }
                None => false,
            },
            Dest::Holder(holder) => self.relay_usable(peer) == Some(holder) && self.hand_to_holder(holder, TYPE_FORWARD, peer, &packet, now),
        };
        if sent && let Some(resend) = self.pairs.get_mut(&peer).and_then(|e| e.resend.as_mut()) {
            resend.sent_to(dest, now);
        }
    }

    // ----- what a validation does

    /// A validation of `peer` succeeded (spec 05: the two meet waits
    /// return; as a holder, the peer may appear).
    pub(super) fn validated(&mut self, peer: PeerId, validation: address::Validation, now: Duration) {
        if !validation.target_was_current
            && let Some(entry) = self.pairs.get_mut(&peer)
        {
            entry.rv.meet_wait.reset();
        }
        if validation.newly_current {
            // As an end: the holder's address became current, which is a
            // change of the Register's basis even when it is the address and
            // the session of the last Register (it was given up meanwhile).
            if let Some(entry) = self.pairs.get_mut(&peer) {
                entry.rv.register_dirty = true;
            }
            for entry in self.pairs.values_mut() {
                if entry.rv.latest_meet == Some((peer, validation.target)) {
                    entry.rv.holder_wait.reset();
                }
            }
            // As a holder: `reg_addr` just became the peer's current
            // address, and that is an appearance for every tag it holds.
            if self.registry.reg_addr(peer) == Some(validation.target) {
                let places = self.registry.places(peer);
                let appearing: Vec<RvTag> = places.into_iter().filter(|t| self.present(peer, t)).collect();
                self.appear(peer, &appearing, now);
            }
        }
        // As an end: a holder whose address just became current may now
        // take a Register.
        self.send_register_if_due(peer, now);
    }

    // ----- time

    /// What spec 05 has due at `now`, for every pair: lapsed registrations
    /// and items as a holder, the hourly write of time held, Registers and
    /// Seeks as an end.
    pub(super) fn rendezvous_tick(&mut self, now: Duration) {
        self.registry.expire(now);
        self.expire_held(now);
        if self.held_durable() && now.saturating_sub(self.held_written) >= HELD_WRITE_INTERVAL {
            self.write_held(now);
        }
        for peer in self.peers() {
            self.send_register_if_due(peer, now);
            self.seek(peer, now);
        }
    }

    /// Writes every held item with its time held. When an item's write
    /// fails, its stored record is erased: left there, its older time held
    /// would let a later start keep the item past `HOLD_LIFE` (spec 05: "A
    /// holder MUST NOT keep an item for more than `HOLD_LIFE` of time
    /// held"). The item stays held in memory, where its time is counted; a
    /// restart loses it, which spec 05 allows. If that erasure fails too,
    /// holding fails closed.
    ///
    /// Once it has, the records storage has go on being renewed, for the
    /// same reason, but none is added: beside a record that could not be
    /// erased, an item that never had one could take storage past the
    /// quotas. Records of items no longer held are erased. If storage cannot
    /// say which it has, those of the items held are.
    ///
    /// Without persistence, every record is erased instead.
    fn write_held(&mut self, now: Duration) {
        let stored: Option<BTreeSet<u64>> = self
            .held_fault
            .then(|| self.storage.load_held().map(|records| records.iter().map(|(order, _)| *order).collect()).unwrap_or_default());
        let mut erase = stored.clone().unwrap_or_default();
        for item in self.held.items() {
            let renewed = self.options.services.persist_held
                && stored.as_ref().is_none_or(|stored| stored.contains(&item.order))
                && self.storage.store_held(item.order, Some(&item.encode(now))).is_ok();
            if renewed {
                erase.remove(&item.order);
            } else {
                erase.insert(item.order);
            }
        }
        for order in erase {
            self.erase_held(order);
        }
        self.held_written = now;
    }

    /// The readings at which spec 05 has something to do.
    pub(super) fn rendezvous_timers(&self) -> Vec<Duration> {
        let mut times = Vec::new();
        times.extend(self.registry.next_expiry());
        times.extend(self.held.next_expiry());
        if self.held_fault || self.options.services.persist_held && !self.held.is_empty() {
            times.extend(self.held_written.checked_add(HELD_WRITE_INTERVAL));
        }
        for (peer, entry) in &self.pairs {
            if entry.stopped {
                continue;
            }
            // A refresh is a timer only while a Register can be sent then:
            // without a session, the handshake a due Register starts has
            // timers of its own, and the Register goes when the basis
            // returns; without a bearer, when the bearers change.
            let sendable = entry.pair.has_session()
                && entry.addresses.current().is_some_and(|to| self.options.bearers.carries(&to));
            if !entry.rv.registered.is_empty() && sendable {
                times.extend(entry.rv.register_sent.and_then(|s| s.checked_add(REFRESH)));
            }
            times.extend(self.seek_timer(*peer));
        }
        times
    }

    /// At startup: held items as storage held them, if they are
    /// persisted, each with an hour more held and written back; otherwise
    /// whatever storage holds is erased. If storage cannot say what it
    /// holds, that is not taken for nothing: nothing is restored, erased or
    /// written, and holding fails closed for this run
    /// ([`Self::held_store_failed`]); the pairs start as usual. A restart
    /// within the hour can still restore the items; after it they are erased
    /// ([`Self::write_held`]), since the hour a restart adds would no longer
    /// cover the time they were held.
    pub(super) fn start_held(&mut self, now: Duration) {
        let Ok(stored) = self.storage.load_held() else {
            self.held_fault = true;
            return;
        };
        if !self.options.services.persist_held {
            for (order, _) in stored {
                self.erase_held(order);
            }
            return;
        }
        let mut items = Vec::new();
        for (order, bytes) in stored {
            match rv::Item::decode(&bytes, now, RESTART_ADDS).filter(|i| i.order == order && self.pairs.contains_key(&i.depositor)) {
                Some(item) => items.push(item),
                None => {
                    self.erase_held(order);
                }
            }
        }
        self.held.restore(items);
        self.expire_held(now);
        // The quotas hold for what storage gave back, as at a deposit.
        for order in self.held.trim(self.options.services.hold_total) {
            self.erase_held(order);
        }
        self.write_held(now);
    }

    /// `peer` was removed: its registrations and its deposits go, and it is
    /// no longer anyone's holder. Returns whether storage holds none of its
    /// deposits any more.
    pub(super) fn forget_peer(&mut self, peer: PeerId) -> bool {
        self.registry.forget(peer);
        self.relay_usage.forget_peer(peer);
        for order in self.held.erase_depositor(peer) {
            if self.held_durable() {
                self.erase_held(order);
            }
        }
        for entry in self.pairs.values_mut() {
            entry.rv.holders.retain(|h| *h != peer);
            entry.rv.seeks.remove(&peer);
            if entry.rv.relay == Some(peer) {
                entry.rv.relay = None;
            }
            if entry.rv.latest_meet.is_some_and(|(p, _)| p == peer) {
                entry.rv.latest_meet = None;
            }
        }
        !self.held_fault || self.erase_deposits(peer)
    }

    /// Erases every deposit of `peer` that storage itself has, for when what
    /// it holds is not known: also those no longer in memory, whose erasure
    /// failed before. A record that is no whole item may be one of them: it
    /// is erased too, as at a start. Returns whether none can be left.
    pub(super) fn erase_deposits(&mut self, peer: PeerId) -> bool {
        let Ok(stored) = self.storage.load_held() else { return false };
        let mut none_left = true;
        for (order, bytes) in stored {
            if rv::Item::decode(&bytes, self.clock, Duration::ZERO).is_none_or(|i| i.depositor == peer) {
                none_left &= self.erase_held(order);
            }
        }
        none_left
    }

    /// On resuming with no count of the time suspended: every registration
    /// and every Register sent is older than `REG_LIFE`, the relay holders
    /// are forgotten, and the held items are erased. The windows of the relay
    /// limit are kept: how much of their hour has passed is not known, and
    /// ending them early could relay more than the limit in an hour.
    pub(super) fn rendezvous_resumed(&mut self) {
        self.registry.clear();
        for order in self.held.clear() {
            if self.held_durable() {
                self.erase_held(order);
            }
        }
        if self.held_fault {
            // And the records of items no longer held.
            self.write_held(self.clock);
        }
        for entry in self.pairs.values_mut() {
            entry.rv.registered.clear();
            entry.rv.register_sent = None;
            entry.rv.register_basis = None;
            entry.rv.relay = None;
        }
    }

    // ----- through a holder

    /// The relay holder that `via` is, for a packet of `peer` that arrived
    /// in a Deliver from `via`: `Some` if `via` is usable for the pair's
    /// tag at this moment (spec 05, "Receiving through a holder").
    pub(super) fn through(&self, peer: PeerId, via: Option<PeerId>) -> Option<PeerId> {
        let via = via?;
        let tag = self.pairs.get(&peer)?.rv.tag;
        self.usable(via, &tag).then_some(via)
    }

    /// The deposit of an owed sealed acknowledgement, before any message 1
    /// (spec 05, "An owed acknowledgement"): with no current address and a
    /// holder that holds, a bare acknowledgement is sealed and deposited
    /// with each. Returns whether one was.
    pub(super) fn deposit_owed_acknowledgement(&mut self, peer: PeerId, now: Duration) -> bool {
        let Some(entry) = self.pairs.get(&peer) else { return false };
        if entry.stopped
            || entry.addresses.current().is_some()
            || !entry.pair.owes_sealed_acknowledgement()
            || !entry.pair.can_seal_control()
            || entry.pair.owes_session_acknowledgement()
        {
            return false;
        }
        let holders = self.deposit_holders(peer);
        if holders.is_empty() {
            return false;
        }
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        let Ok(Some(Acknowledgement::Sealed(pending))) = entry.pair.acknowledge(0, now) else { return false };
        let Some(packet) = self.release(peer, pending) else { return false };
        for holder in holders {
            self.hand_to_holder(holder, TYPE_DEPOSIT, peer, &packet, now);
        }
        true
    }
}

// Silences the import of the types used only in some configurations.
const _: (u8, u8, u8) = (TYPE_REGISTER, TYPE_MEET, TYPE_DELIVER);
const _: u8 = TYPE_SEEK;
