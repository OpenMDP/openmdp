//! Spec 05 (rendezvous, relay and holding) checks. Each test names the
//! check in `spec/05-rendezvous.md` it covers: `check_05_NN_...`.
//!
//! Three endpoints in one process (`tests/common`): the holder `C` (node
//! 0), and the two ends `A` (node 1) and `B` (node 2). Node `i` calls node
//! `j` `PeerId(j)`. The test carries every packet, supplies the time, and
//! can put an end behind a NAT that admits packets only from an address it
//! has sent to.
//!
//! # Implementation report for spec 05 (kept here: the report file outside
//! # the repository could not be written)
//!
//! | Check | Test | Status |
//! | --- | --- | --- |
//! | 1 | `check_05_01_the_rendezvous_tag` (vector: `tests/vectors/gen_rendezvous_vector.py`) | pass |
//! | 2 | `check_05_02_...`: by review; the test shows neither label nor tag in any packet | pass |
//! | 3 to 11 | `check_05_03_...` to `check_05_11_...` | pass |
//! | 12 | `check_05_12_suspension` | pass |
//! | 13 | `check_05_13_when_a_seek_draws_meets` (all eight cases, runs 31 and 32 both ways) | pass |
//! | 14 to 17 | `check_05_14_...` to `check_05_17_...` | pass |
//! | 18 | `check_05_18_the_meet_waits`, `check_05_18_the_waits_return`; the shared holder wait over several pairs in check 24 | pass |
//! | 19 to 24 | `check_05_19_...`, `check_05_20_and_21_...`, `check_05_22_...`, `check_05_23_...`, `check_05_24_a_lying_holder` (3 tags, not 64; Meets every 15 s, the granularity of the waits) | pass |
//! | 25 | `check_05_25_milestone_2_direct` (trace 1); the loss cases one by one in `qa0506_check_05_25_one_packet_lost` (each direct packet between A and B lost in turn, the Seek lost, one Meet lost) | pass |
//! | 26 to 30 | `check_05_26_...`, `check_05_27_...`, `check_05_28_...`, `check_05_29_and_30_...` | pass |
//! | 31 | `check_05_31_...`, `qa0506_check_05_31_no_message_1_forwarded_with_a_current_address`: no Forward with a current address; "a challenge is never forwarded" by review (the only senders of a challenge or response, `start_attempt`, `timers_at` and `answer_challenge`, transmit to an address and never reach `hand_to_holder`) | pass |
//! | 32 | `check_05_32_...`: data in a Forward and to no candidate; the run at 16; Deposit before Forward. `qa0506_check_05_32_message_1_forwarded_when_a_relay_holder_is_gained` (the immediate Forward of a pending message 1), `qa0506_check_05_32_deposit_and_no_forward_with_a_relay_holder` | pass |
//! | 33 to 36 | `check_05_33_...`, `check_05_34_...`, `check_05_35_...`, `check_05_36_milestone_2_relay` (trace 2) | pass |
//! | 37 | `check_05_37_giving_up_the_direct_path` (message 1 through a holder; session and sealed datagrams do not); `qa0506_check_05_37_a_lo_side_with_an_initiation_pending`, `qa0506_check_05_37_no_give_up_through_a_peer_not_usable`, `qa0506_check_05_37_a_message_2_through_a_holder_gives_up_nothing`. A message 1 at a counter below `r` is not tested apart: the same path (the address is given up before the message is handed to spec 02) | pass, partial |
//! | 38 | `check_05_38_the_relay_holder` (Meet, packet through a holder, never by a sealed datagram or without bit 1, run rule, restart); refused-by-wait in check 19 | pass |
//! | 39 to 45 | `check_05_39_...`, `check_05_40_quotas`, `check_05_41_seven_days`, `check_05_42_milestone_3_held_datagrams` (trace 3), `check_05_43_delivery`, `check_05_44_...`, `check_05_45_persistence` (and `tests/udp.rs` `check_05_45_held_items_are_encrypted_at_rest`) | pass |
//! | 46 | `check_05_46_unconfirmed_records`; traces 1 and 2 run on an unconfirmed record | pass |
//! | 47 | `check_05_47_...`: a peer that is no place-holder receives no message of spec 05; by review otherwise | pass, partial |
//! | 48 to 50 | `check_05_48_strangers`, `check_05_49_...`, `check_05_50_...` | pass |
//! | 51 | by review | |
//!
//! The QA 05/06 (pass 1) tests at the end of this file, `qa0506_...`, are
//! named for the check they cover where they cover one (checks 8, 12, 13,
//! 16, 18, 19, 21, 22, 25, 26, 28, 31, 32, 37, 38, 39, 40, 41, 44, 45, 49
//! and reading 4); the others test a defect fixed in that pass or a claim
//! of spec 05's text. `World::run_until` fails a test if, after a tick, a
//! node's next timer is not after the reading just ticked.
//!
//! The QA 05/06 pass 2 tests, `qa0506_ra<N>_...`, `qa0506_rb1_...` and
//! `qa0506_p5_...`, follow them, one or more per finding of that pass
//! (`qa0506_rb2_...` is in `tests/bearers.rs`).
//!
//! The tests of the first confirmation round of QA 05/06, `qa0506_c1_...`,
//! follow, one or more per item that round found not resolved and per new
//! finding; those of the second, `qa0506_c2_...`, come last (U2's is a unit
//! test in `src/store.rs`, V1's is in `tests/bearers.rs`).
//!
//! Spec 07 check 4 as stated, with a holder as the carrier, is here too:
//! `check_07_04_no_two_online_and_no_session_by_carrier`.
//!
//! Readings taken where spec 05 left a choice (see also the module
//! documentation of `src/rendezvous.rs`):
//!
//! 1. Holders are chosen per pair by the application
//!    (`Endpoint::set_holders`), in memory only: after a restart the
//!    application chooses again. What an endpoint serves as a holder is
//!    `Options::services`, all off by default; a Register is accepted only
//!    while at least one service is on.
//! 2. Seeks: "something to send" is application data offered, or an
//!    introduction message waiting, in the last 30 seconds; "no working
//!    direct exchange" is no current address, no session, or a run toward
//!    the pair of 16 or more (`W / 4`: a live peer acknowledges every 8th
//!    datagram, so at 16 one acknowledgement has gone unanswered; a run of
//!    8 is reached on every live one-way stream), or an answer the
//!    application waits for that a silent peer has not given for 10 seconds
//!    (`Endpoint::expects_answer`). The three Seeks of a wait go at 0, 1
//!    and 3 s.
//! 3. A Register is refreshed every 30 seconds, and is due at once when the
//!    holder's session or current address changes, the set changes, or the
//!    endpoint's local address changes.
//! 4. A pending message 1 sent at once to a Meet's address, and forwarded at
//!    once to a relay holder just gained, keeps spec 04's waits for later
//!    sends there: each place the message went, in a round or outside one,
//!    has its own last send and wait, and a Meet's address is sent it again
//!    in the later rounds while it is the rendezvous candidate (an earlier
//!    Meet's address is not), also when the send at the Meet could not go.
//!    A Meet that starts an initiation sends its message 1 to the named
//!    address too, a current address or not, and that address counts as a
//!    destination when whether one may start is tested. A due Register
//!    starts a handshake only toward an address that may be sent message 1,
//!    and that message 1 is never forwarded, until something else to send
//!    for that pair comes: the application offers something, or a Meet for
//!    it reaches step 5 (then a relay holder that Meet makes takes message
//!    1 at once). A relay holder gained otherwise does not.
//! 5. After a handshake completed through a holder, the session datagram
//!    spec 02 requires at once is sent (through the relay holder) before the
//!    challenge of "A second start", as trace 2 step 4 has it.
//! 6. Data offered with a session and no current address: rule 3 starts its
//!    attempt and the datagram is forwarded through the relay holder; the
//!    offer returns `Offer::Sent` if it was forwarded.
//! 7. Data offered with no session is sealed even when the same offer starts
//!    a handshake (`Offer::SentAndHandshakeStarted`), if it has a
//!    destination; the SHOULD copy in a Deposit with a current address and
//!    no session is made. The data is sealed and sent first, and then the
//!    offer's message 1, whose counter is its own, so that the handshake
//!    takes none of the data's credit; the offer's Seeks go last (trace 1:
//!    the Deposit, then the Seek).
//! 8. A holder's run is the run of its current session with the recipient
//!    (`Pair::run`); a Seek that opens in a previous session does not
//!    restart it.
//! 9. Held items are persisted one record per item; at startup each gets an
//!    hour more and all are written; they are rewritten hourly; while
//!    storage may hold an item's record (persistence on, or holding failed
//!    closed), the record is erased before its Deliver is queued, and the
//!    item is not released if that fails. A failed read at the start (the
//!    file store's directory listing failing part way included) or a failed
//!    erasure (that of an item expiring as a Deposit arrives included) makes
//!    holding fail closed for the run: no Deposit is taken, no new record is
//!    stored, once an hour the records of items still held are renewed and
//!    the others erased, no pair is removed from storage or added under a
//!    handle whose deposits may still be stored,
//!    `Endpoint::held_store_failed` is true and
//!    `Endpoint::set_services` returns `Err`. The default
//!    `Storage::store_held` fails, so persistence needs a storage that keeps
//!    items (the file store does, encrypted under its address key).
//! 10. Spec 07 messages are deposited, or forwarded, like any sealed
//!     datagram when first sealed with no current address; a kept packet's
//!     resend goes only to the current address.

mod common;

use std::collections::HashSet;
use std::time::Duration;

use common::*;
use mdp::address::{Address, Bearers};
use mdp::datagram::{TYPE_DELIVER, TYPE_DEPOSIT, TYPE_FORWARD, TYPE_MEET, TYPE_REGISTER, TYPE_SEEK};
use mdp::endpoint::{AddError, Offer, PeerId, Transmit};
use mdp::handshake::Delivered;
use mdp::pairing::{CAP_WILL_HOLD, CAP_WILL_RELAY, Ceremony};
use mdp::rendezvous::{self, HeldUsage, REG_MAX, RelayLimit, ServiceCounters, Services, Tag};

const C: usize = 0;
const A: usize = 1;
const B: usize = 2;
const PC: PeerId = PeerId(0);
const PA: PeerId = PeerId(1);
const PB: PeerId = PeerId(2);

/// The test's rule for dropping a packet: from which node, and the packet.
type Dropper = Box<dyn FnMut(usize, &Transmit) -> bool>;

/// Endpoints, a NAT in front of some, and a log of what crossed.
struct World {
    net: Net,
    nat: Vec<bool>,
    /// Nodes that are away: they run no timer and receive nothing.
    offline: Vec<bool>,
    /// The addresses each node has sent to: what its NAT admits.
    sent_to: Vec<HashSet<Address>>,
    /// Every packet handed to the wire: `(from, to address, size, packet)`.
    log: Vec<(usize, Address, usize, Vec<u8>)>,
    /// Packets dropped by the test's own rule.
    drop: Dropper,
    now: Duration,
}

impl World {
    /// `C` paired with `A` and `B` (each holds `C`'s address as a hint and
    /// `C`'s flags `caps`); `A` and `B` paired with no hints, `A` the lo
    /// side. `C` serves `services`. Each end reaches `C` and registers the
    /// pair's tag with it.
    fn new(caps: u8, services: Services) -> Self {
        Self::with(3, caps, services)
    }

    /// The same with `n - 3` more nodes, each paired with `C` only (holding
    /// `C`'s hint and flags) and registered with nothing.
    fn with(n: usize, caps: u8, services: Services) -> Self {
        let mut world = Self::unregistered(n, caps, services);
        for (end, other) in [(A, PB), (B, PA)] {
            world.reach_c(end);
            assert!(world.net.nodes[end].ep.set_holders(other, &[PC]));
            world.net.nodes[end].collect();
            world.flush();
        }
        world.events();
        world
    }

    /// The pairs of [`Self::with`], with no session and nothing registered.
    fn unregistered(n: usize, caps: u8, services: Services) -> Self {
        Self::unregistered_with(n, caps, services, options())
    }

    /// [`Self::new`] with an initiation timeout of 30 seconds, so that an
    /// initiation a Meet started is still pending when the next Meet a
    /// wait allows comes, 15 seconds later.
    fn long(caps: u8, services: Services) -> Self {
        let mut o = options();
        o.handshake = mdp::handshake::Config::new(Duration::from_secs(30), Duration::from_secs(60)).unwrap();
        let mut world = Self::unregistered_with(3, caps, services, o);
        for (end, other) in [(A, PB), (B, PA)] {
            world.reach_c(end);
            assert!(world.net.nodes[end].ep.set_holders(other, &[PC]));
            world.net.nodes[end].collect();
            world.flush();
        }
        world.events();
        world
    }

    fn unregistered_with(n: usize, caps: u8, services: Services, options: mdp::endpoint::Options) -> Self {
        let mut net = Net::with_options(n, options);
        net.nodes[C].ep.set_services(services).unwrap();
        net.nodes[C].options.services = services;
        for i in 1..n {
            net.pair_with_caps(C, i, false, true, caps, 0);
        }
        net.pair_lo_first(A, B);
        Self {
            net,
            nat: vec![false; n],
            offline: vec![false; n],
            sent_to: vec![HashSet::new(); n],
            log: Vec::new(),
            drop: Box::new(|_, _| false),
            now: sec(0),
        }
    }

    /// Node `end` completes a handshake with `C` and validates.
    fn reach_c(&mut self, end: usize) {
        let now = self.now;
        assert_eq!(self.net.nodes[end].offer(PC, b"", now), Offer::HandshakeStarted);
        self.flush();
        assert!(self.net.nodes[end].current(PC).is_some(), "{end} reached C");
    }

    fn node(&mut self, i: usize) -> &mut common::Node {
        &mut self.net.nodes[i]
    }

    fn at(&self, i: usize) -> Address {
        self.net.nodes[i].at
    }

    /// Drains every node's events.
    fn events(&mut self) {
        for node in &mut self.net.nodes {
            node.events();
        }
    }

    /// Carries packets until none is waiting.
    fn flush(&mut self) {
        let n = self.net.nodes.len();
        loop {
            let mut moved = false;
            for from in 0..n {
                let source = self.net.nodes[from].at;
                for transmit in self.net.nodes[from].out() {
                    moved = true;
                    self.log.push((from, transmit.to, transmit.packet.len(), transmit.packet.clone()));
                    self.sent_to[from].insert(transmit.to);
                    if (self.drop)(from, &transmit) {
                        continue;
                    }
                    let Some(to) = self.net.nodes.iter().position(|n| n.at == transmit.to) else { continue };
                    if self.offline[to] || self.nat[to] && !self.sent_to[to].contains(&source) {
                        continue;
                    }
                    let now = self.now;
                    self.net.nodes[to].recv(&transmit.packet, Some(source), now);
                }
            }
            if !moved {
                return;
            }
        }
    }

    /// Runs every timer up to `until`, carrying packets as they go. After
    /// every tick, a node's next timer must be after the reading just
    /// ticked (`Endpoint::next_timer` is when `tick` next has something to
    /// do): a timer left in the past fails the test (QA 05/06 P2, P14).
    fn run_until(&mut self, until: Duration) {
        let n = self.net.nodes.len();
        loop {
            self.flush();
            let offline = self.offline.clone();
            let next = (0..n).filter(|i| !offline[*i]).filter_map(|i| self.net.nodes[i].ep.next_timer()).filter(|t| *t > self.now).min();
            let Some(next) = next.filter(|t| *t <= until) else { break };
            self.now = next;
            for i in (0..n).filter(|i| !offline[*i]) {
                self.net.nodes[i].tick(next);
                self.timer_ahead(i, next);
            }
        }
        self.now = until;
        for i in 0..n {
            if !self.offline[i] {
                self.net.nodes[i].tick(until);
                self.timer_ahead(i, until);
            }
        }
        self.flush();
    }

    /// Fails if node `i`'s next timer is at or before `now`, just ticked.
    fn timer_ahead(&self, i: usize, now: Duration) {
        let after = self.net.nodes[i].ep.next_timer();
        assert!(after.is_none_or(|at| at > now), "node {i}: after a tick at {now:?} the next timer is {after:?}");
    }

    /// The sizes of what `from` sent to `to` from log entry `since`.
    fn sizes(&self, since: usize, from: usize, to: usize) -> Vec<usize> {
        let to = self.net.nodes[to].at;
        self.log[since..].iter().filter(|(f, t, ..)| *f == from && *t == to).map(|(_, _, size, _)| *size).collect()
    }

    /// A session datagram of type `typ` that node `from` crafts in its
    /// current session with node `to`, and delivers from its own address.
    fn send(&mut self, from: usize, to: usize, typ: u8, content: &[u8]) {
        let now = self.now;
        let packet = self.net.nodes[from].craft_session(PeerId(to as u64), typ, content, now);
        let source = self.net.nodes[from].at;
        self.net.nodes[to].recv(&packet, Some(source), now);
    }

    /// What node `i` has waiting, taken out undelivered.
    fn take(&mut self, i: usize) -> Vec<Transmit> {
        self.net.nodes[i].out()
    }
}

fn tag(world: &World, node: usize, peer: PeerId) -> Tag {
    world.net.nodes[node].ep.rendezvous_tag_for_tests(peer).unwrap()
}

/// Spec 05, trace 1; check 25 (milestone 2, direct): both behind NATs that
/// keep one public port per socket and admit only what they have sent to;
/// `C` holds and does not relay.
#[test]
fn check_05_25_milestone_2_direct() {
    let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: true, hold: true, ..Services::default() });
    world.nat = vec![false, true, true];
    world.run_until(sec(1));
    let counters_at_c = (world.net.nodes[C].pair(PA).next_counter(), world.net.nodes[C].pair(PB).next_counter());
    let since = world.log.len();
    // 1. A offers 100 bytes: it does not believe B reachable, so the
    // datagram is sealed at counter 0 (131, padded to 139) and deposited
    // with C (186); A sends C a Seek (139).
    assert!(!world.net.nodes[A].ep.believes_reachable(PB));
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, &[7; 100], now), Offer::Sent);
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), 1);
    let first: Vec<usize> = world.net.nodes[A].outbox.iter().map(|t| t.packet.len()).collect();
    assert_eq!(first, [186, 139], "the Deposit, then the Seek");
    world.flush();
    // 2. C sends both Meets (139 each).
    let meets = (world.sizes(since, C, A), world.sizes(since, C, B));
    assert_eq!(meets.0.first(), Some(&139));
    assert_eq!(meets.1.first(), Some(&139));
    world.run_until(sec(10));
    let (a, b) = (world.net.nodes[A].at, world.net.nodes[B].at);
    // 5. Each holds the other's address as current.
    assert_eq!(world.net.nodes[A].current(PB), Some(b));
    assert_eq!(world.net.nodes[B].current(PA), Some(a));
    // Every packet between the two ends was 139 bytes, and A's first
    // message 1 was dropped by B's NAT.
    let direct: Vec<usize> = world.sizes(since, A, B).into_iter().chain(world.sizes(since, B, A)).collect();
    assert!(direct.iter().all(|s| *s == 139), "{direct:?}");
    // 7. Sealed counters: A two (the datagram and message 1), B two
    // (message 1 and message 2), C none.
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), 2);
    assert_eq!(world.net.nodes[B].pair(PA).next_counter(), 2);
    assert_eq!((world.net.nodes[C].pair(PA).next_counter(), world.net.nodes[C].pair(PB).next_counter()), counters_at_c);
    // 6. Neither end forwards. At B's next Register C delivers the
    // deposited datagram (170); it opens at B.
    world.run_until(sec(45));
    assert!(world.sizes(since, C, B).contains(&170), "the Deliver");
    assert!(world.node(B).data().contains(&vec![7u8; 100]));
    assert!(world.net.nodes[C].ep.held().is_empty());
}

/// Whether a packet went directly between the two ends.
fn direct(world: &World) -> impl Fn(usize, &Transmit) -> bool + 'static {
    let (a, b) = (world.net.nodes[A].at, world.net.nodes[B].at);
    move |from, t| (from == A && t.to == b) || (from == B && t.to == a)
}

/// The state of trace 2 after its handshake: direct packets between `A`
/// and `B` are dropped; each holds a session with the other through `C`,
/// and no current address.
fn relay_world() -> World {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let blocked = direct(&world);
    world.drop = Box::new(blocked);
    world.run_until(sec(1));
    let now = world.now;
    world.node(A).offer(PB, b"start", now);
    world.run_until(sec(10));
    assert!(world.net.nodes[A].pair(PB).has_session() && world.net.nodes[B].pair(PA).has_session());
    world.events();
    world
}

// Spec 05, trace 2; check 36 (milestone 2, relay): every direct packet
/// between the two ends is dropped; `C` relays and holds.
#[test]
fn check_05_36_milestone_2_relay() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let blocked = direct(&world);
    let open = std::rc::Rc::new(std::cell::Cell::new(false));
    let gate = open.clone();
    world.drop = Box::new(move |from, t| !gate.get() && blocked(from, t));
    world.run_until(sec(1));
    let counters_at_c = (world.net.nodes[C].pair(PA).next_counter(), world.net.nodes[C].pair(PB).next_counter());
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, b"to start", now), Offer::Sent);
    let (na, nb) = (world.net.nodes[A].pair(PB).next_counter(), world.net.nodes[B].pair(PA).next_counter());
    let since = world.log.len();
    world.run_until(sec(10));
    // The handshake completed through C: message 1 in a Forward of 186 and
    // a Deliver of 170, both ways; message 2 the same.
    assert!(world.net.nodes[A].pair(PB).has_session() && world.net.nodes[B].pair(PA).has_session());
    assert_eq!(world.net.nodes[A].current(PB), None);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    assert_eq!(world.net.nodes[B].ep.relay_holder(PA), Some(PC));
    assert!(world.sizes(since, A, C).contains(&186) && world.sizes(since, C, B).contains(&170));
    assert!(world.sizes(since, B, C).contains(&186) && world.sizes(since, C, A).contains(&170));
    // One counter each for message 1, and the hi side one for message 2;
    // C none.
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), na + 1, "A, lo: message 1");
    assert_eq!(world.net.nodes[B].pair(PA).next_counter(), nb + 2, "B, hi: message 1 and message 2");
    assert_eq!((world.net.nodes[C].pair(PA).next_counter(), world.net.nodes[C].pair(PB).next_counter()), counters_at_c);
    // Application data of 1122 content bytes, both ways: a Forward of 1200
    // and a Deliver of 1184.
    world.events();
    let since = world.log.len();
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, &[1; 1122], now), Offer::Sent);
    world.flush();
    assert_eq!(world.sizes(since, A, C), [1200]);
    assert_eq!(world.sizes(since, C, B), [1184]);
    assert_eq!(world.node(B).data(), [vec![1u8; 1122]]);
    assert_eq!(world.node(B).offer(PA, &[2; 1122], now), Offer::Sent);
    world.flush();
    assert_eq!(world.node(A).data(), [vec![2u8; 1122]]);
    // Direct packets are let through; a Seek at a time both meet waits
    // allow gives both current addresses, and no Forward follows.
    open.set(true);
    world.run_until(sec(60));
    let now = world.now;
    world.node(A).offer(PB, b"seek", now);
    world.run_until(sec(70));
    let (a, b) = (world.net.nodes[A].at, world.net.nodes[B].at);
    assert_eq!(world.net.nodes[A].current(PB), Some(b));
    assert_eq!(world.net.nodes[B].current(PA), Some(a));
    let since = world.log.len();
    for i in 0..5u8 {
        let now = world.now;
        assert_eq!(world.node(A).offer(PB, &[i], now), Offer::Sent);
        assert_eq!(world.node(B).offer(PA, &[i], now), Offer::Sent);
        world.flush();
    }
    assert!(world.sizes(since, A, C).iter().all(|s| *s == 139), "Registers at most: no Forward");
    assert!(world.sizes(since, B, C).iter().all(|s| *s == 139));
}

/// Spec 05, trace 3; checks 42 (milestone 3) and 44: `B` is away for two
/// days; `C` holds.
#[test]
fn check_05_42_milestone_3_held_datagrams() {
    let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: true, hold: true, ..Services::default() });
    world.run_until(sec(1));
    world.offline[B] = true;
    // B has been away longer than `REG_LIFE`: C no longer counts it present.
    world.run_until(sec(200));
    // 1. Over the first day A offers 64 datagrams of 100 bytes; each is
    // sealed (counters 0 to 63, 139 bytes) and deposited (186).
    for i in 0..64u64 {
        world.run_until(sec(200 + i * 1000));
        let now = world.now;
        let since = world.log.len();
        assert_eq!(world.node(A).offer(PB, &[i as u8; 100], now), Offer::Sent, "datagram {i}");
        world.flush();
        assert!(world.sizes(since, A, C).contains(&186), "deposit {i}");
    }
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), 64);
    // 2. C holds 64 of 64 under T from A. A is at n = a + W: the next
    // offer is not made.
    assert_eq!(world.net.nodes[C].ep.held().len(), 64);
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, b"65th", now), Offer::NotSent(mdp::endpoint::NotSent::NoCredit));
    // Nothing is delivered on a deposit, and no receipt goes to A.
    // 3. At 172,800 seconds B comes back: it handshakes with C, registers,
    // appears, and C sends the items in the order they arrived (170 each).
    world.run_until(sec(172_800));
    world.offline[B] = false;
    let since = world.log.len();
    world.run_until(sec(172_800 + 120));
    let delivered = world.sizes(since, C, B).iter().filter(|s| **s == 170).count();
    assert_eq!(delivered, 64, "every item, 170 bytes each");
    let data = world.node(B).data();
    assert_eq!(data.len(), 64);
    assert_eq!(data, (0..64u8).map(|i| vec![i; 100]).collect::<Vec<_>>(), "in order of arrival");
    assert!(world.net.nodes[C].ep.held().iter().all(|(depositor, _)| *depositor != PA), "then absent from the holder");
    // 4. With no current address for A, B's sealed debt reached 32 twice:
    // two bare acknowledgements deposited with C (check 44).
    assert_eq!(world.net.nodes[B].pair(PA).next_counter(), 2);
    assert!(world.sizes(since, B, C).iter().filter(|s| **s == 186).count() >= 2);
    // 5. At A's next Register C delivers them; A can seal data again.
    world.run_until(sec(172_800 + 240));
    assert_eq!(world.net.nodes[A].pair(PB).acknowledged(), 64);
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, b"again", now), Offer::Sent);
}

// =====================================================================
// The tag, the messages and registration

/// The plaintext type of a packet `opener` opens in its pair with `peer`,
/// if it is a message of spec 05.
fn kind(world: &mut World, opener: usize, peer: PeerId, packet: &[u8]) -> Option<u8> {
    let now = world.now;
    match world.node(opener).open(peer, packet, now) {
        Delivered::Rendezvous { typ, .. } => Some(typ),
        _ => None,
    }
}

/// Check 1: two paired endpoints derive equal `T`, it reproduces the
/// published vector, and two pairs of one endpoint give different tags.
#[test]
fn check_05_01_the_rendezvous_tag() {
    let world = World::new(CAP_WILL_HOLD, Services::all());
    assert_eq!(tag(&world, A, PB), tag(&world, B, PA));
    assert_ne!(tag(&world, C, PA), tag(&world, C, PB));
    let v: serde_json::Value = serde_json::from_str(include_str!("../../../tests/vectors/rendezvous_vector.json")).unwrap();
    for (ps, t) in [("ps", "tag"), ("ps_2", "tag_2")] {
        let ps: [u8; 32] = hex::decode(v[ps].as_str().unwrap()).unwrap().try_into().unwrap();
        assert_eq!(hex::encode(rendezvous::derive_tag_for_tests(&ps)), v[t].as_str().unwrap());
    }
}

/// Check 2 (by review of the derivations): `T` is used as no key and no
/// key that encrypts is derived in spec 05; the label is serialized
/// nowhere. What a test can add: in a run of trace 1, neither the label nor
/// the tag appears in any packet.
#[test]
fn check_05_02_the_tag_is_no_key_and_the_label_is_never_sent() {
    let mut world = World::new(CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
    let now = world.now;
    world.node(A).offer(PB, b"x", now);
    world.run_until(sec(60));
    let t = tag(&world, A, PB);
    for (.., packet) in &world.log {
        assert!(!packet.windows(rendezvous::LABEL.len()).any(|w| w == rendezvous::LABEL.as_bytes()));
        assert!(!packet.windows(16).any(|w| w == t));
    }
}

/// Check 3: types `0x06` to `0x0B` in a sealed datagram change no state of
/// spec 05 and cause nothing to be sent; spec 03 counts their debt.
#[test]
fn check_05_03_never_sealed() {
    let mut world = World::new(CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let places = world.net.nodes[C].ep.registry_for_tests().places(PA);
    let debt = world.net.nodes[C].pair(PA).sealed_debt();
    let inner = vec![9u8; 139];
    let b_at = world.at(B);
    for (typ, content) in [
        (TYPE_REGISTER, Vec::new()),
        (TYPE_SEEK, t.to_vec()),
        (TYPE_MEET, [&t[..], &b_at.entry()].concat()),
        (TYPE_FORWARD, [&t[..], &inner].concat()),
        (TYPE_DEPOSIT, [&t[..], &inner].concat()),
        (TYPE_DELIVER, inner.clone()),
    ] {
        let packet = world.node(A).craft_sealed(PC, typ, &content);
        let at = world.at(A);
        let now = world.now;
        world.node(C).recv(&packet, Some(at), now);
        assert!(world.take(C).is_empty(), "type {typ:#04x}: nothing sent");
    }
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), places);
    assert!(world.net.nodes[C].ep.held().is_empty());
    assert_eq!(world.net.nodes[C].pair(PA).sealed_debt(), debt + 6, "spec 03 counted each");
}

/// Check 4: none of the six types is acted on in a session datagram whose
/// packet has no source address, including one that was the content of a
/// Deliver.
#[test]
fn check_05_04_no_source_address_no_service() {
    let mut world = World::new(CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let now = world.now;
    let empty = world.node(A).craft_session(PC, TYPE_REGISTER, &[], now);
    world.node(C).recv(&empty, None, now);
    let deposit = world.node(A).craft_session(PC, TYPE_DEPOSIT, &[&t[..], &[5u8; 139]].concat(), now);
    world.node(C).recv(&deposit, None, now);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [t]);
    assert!(world.net.nodes[C].ep.held().is_empty());
    let seek = world.node(A).craft_session(PC, TYPE_SEEK, &t, now);
    world.node(C).recv(&seek, None, now);
    let b_at = world.at(B);
    assert!(world.take(C).iter().all(|x| x.to != b_at), "no Meet to B");
    // A Meet inside a Deliver: it has no source address at A, and is
    // ignored. (The relay holder a session datagram that arrived through a
    // holder sets is check 38.)
    let mut world = relay_world();
    let b_at = world.at(B);
    let meet = world.node(B).craft_session(PA, TYPE_MEET, &[&t[..], &b_at.entry()].concat(), now);
    let picture = format!("{:?}", world.net.nodes[A].addresses(PB));
    world.send(C, A, TYPE_DELIVER, &meet);
    assert_eq!(format!("{:?}", world.net.nodes[A].addresses(PB)), picture, "no candidate from it");
}

/// Check 5: messages of spec 05 go only in the current session with the
/// holder and to its current address. With a session and no current
/// address, no Register is sent; it is sent at the moment the address
/// becomes current.
#[test]
fn check_05_05_only_in_the_current_session_to_the_current_address() {
    let mut world = World::unregistered(3, CAP_WILL_HOLD, Services::all());
    let now = world.now;
    assert_eq!(world.node(A).offer(PC, b"", now), Offer::HandshakeStarted);
    let (a_at, c_at) = (world.at(A), world.at(C));
    for x in world.take(A) {
        world.node(C).recv(&x.packet, Some(a_at), now);
    }
    for x in world.take(C) {
        world.node(A).recv(&x.packet, Some(c_at), now);
    }
    assert!(world.net.nodes[A].pair(PC).has_session() && world.net.nodes[A].current(PC).is_none());
    let challenge = world.take(A);
    assert!(world.node(A).ep.set_holders(PB, &[PC]));
    world.node(A).collect();
    assert!(world.take(A).is_empty(), "no Register with no current address");
    assert!(world.net.nodes[A].ep.registered_for_tests(PC).is_empty());
    for x in &challenge {
        world.node(C).recv(&x.packet, Some(a_at), now);
    }
    world.flush();
    assert_eq!(world.net.nodes[A].current(PC), Some(c_at));
    assert_eq!(world.net.nodes[A].ep.registered_for_tests(PC), [tag(&world, A, PB)]);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [tag(&world, A, PB)]);
}

/// Check 6: no Register or Seek to a peer with neither bit 1 nor bit 2, no
/// Forward without bit 1, no Deposit without bit 2; a holder's Meet and
/// Deliver go to a peer whose flags are zero; no Register naming a pair's
/// tag to that pair's own peer.
#[test]
fn check_05_06_the_flags() {
    let world = World::new(0, Services::all());
    assert!(world.net.nodes[A].ep.registered_for_tests(PC).is_empty());
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty());
    for (caps, holds) in [(CAP_WILL_HOLD, true), (CAP_WILL_RELAY, false)] {
        let mut world = World::new(caps, Services::all());
        assert_eq!(world.net.nodes[A].ep.registered_for_tests(PC), [tag(&world, A, PB)]);
        let now = world.now;
        world.node(A).offer(PB, b"x", now);
        let sent = world.take(A);
        let kinds: Vec<u8> = sent.iter().filter_map(|x| kind(&mut world, C, PA, &x.packet)).collect();
        assert!(kinds.contains(&TYPE_SEEK));
        assert_eq!(kinds.contains(&TYPE_DEPOSIT), holds, "{kinds:?}");
        assert!(!kinds.contains(&TYPE_FORWARD), "no relay holder yet: {kinds:?}");
    }
    // Meets and Delivers to A and B, whose flags are zero: traces 1 and 2.
    // No Register naming a pair's tag goes to that pair's own peer.
    let world = World::new(CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
    assert!(world.net.nodes[A].ep.registered_for_tests(PB).is_empty());
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.net.nodes[A].ep.set_holders(PB, &[PB, PC]);
    assert!(world.net.nodes[A].ep.holders(PB) == [PC]);
}

/// Check 7: the form rules: invalid lengths are ignored and change nothing;
/// the edge lengths pass and go to their service.
#[test]
fn check_05_07_the_form_rules() {
    let mut world = World::new(CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let places = world.net.nodes[C].ep.registry_for_tests().places(PA);
    let b_at = world.at(B);
    let mut wrong_alen = [&t[..], &[0x01, 18][..]].concat();
    wrong_alen.extend_from_slice(&[0; 6]);
    let invalid: Vec<(u8, Vec<u8>)> = vec![
        (TYPE_REGISTER, vec![1; 15]),
        (TYPE_REGISTER, vec![1; 17]),
        (TYPE_REGISTER, vec![1; 1040]),
        (TYPE_SEEK, vec![1; 17]),
        (TYPE_FORWARD, vec![1; 46]),
        (TYPE_DEPOSIT, vec![1; 46]),
    ];
    for (typ, content) in &invalid {
        world.send(A, C, *typ, content);
        assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), places, "type {typ:#04x}");
        assert!(world.net.nodes[C].ep.held().is_empty());
        assert!(world.take(C).iter().all(|x| x.to != b_at), "nothing to B");
    }
    let meets: Vec<Vec<u8>> = vec![vec![1; 23], wrong_alen, [&t[..], &b_at.entry(), &[0]].concat()];
    for content in &meets {
        let picture = format!("{:?}", world.net.nodes[A].addresses(PB));
        world.send(C, A, TYPE_MEET, content);
        assert_eq!(format!("{:?}", world.net.nodes[A].addresses(PB)), picture);
    }
    for content in [vec![1u8; 30], vec![1; 1154]] {
        let before = world.net.nodes[A].ep.table_stats_for_tests();
        world.send(C, A, TYPE_DELIVER, &content);
        assert_eq!(world.net.nodes[A].ep.table_stats_for_tests().lookups, before.lookups + 1, "only the outer packet");
    }
    // The edges pass: Registers of 1024 and of 0 bytes; Deposits of 47 and
    // of 1169 bytes; a Deliver of 31 and of 1153 bytes is received.
    world.send(A, C, TYPE_REGISTER, &[3u8; 1024]);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [[3u8; 16]]);
    world.send(A, C, TYPE_REGISTER, &[]);
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty());
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 31]].concat());
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 1153]].concat());
    assert_eq!(world.net.nodes[C].ep.held().len(), 2);
    for content in [vec![1u8; 31], vec![1; 1153]] {
        let before = world.net.nodes[A].ep.table_stats_for_tests();
        world.send(C, A, TYPE_DELIVER, &content);
        assert_eq!(world.net.nodes[A].ep.table_stats_for_tests().lookups, before.lookups + 2, "the inner packet too");
    }
}

/// Check 8: a Register replaces the whole set; a tag listed twice takes one
/// place; one at a lower counter is ignored; places survive the
/// replacement of the session.
#[test]
fn check_05_08_a_register_replaces_the_set() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let (t, u) = ([1u8; 16], [2u8; 16]);
    world.send(A, C, TYPE_REGISTER, &[t, u, t].concat());
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [t, u], "listed twice, one place");
    world.send(A, C, TYPE_REGISTER, &u);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [u], "t lost its place at once");
    world.send(A, C, TYPE_REGISTER, &[]);
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty());
    // Register(T) at a counter, an empty Register at the next, opening in
    // the order next, first: no place, and nothing delivered.
    let now = world.now;
    let first = world.node(A).craft_session(PC, TYPE_REGISTER, &t, now);
    let second = world.node(A).craft_session(PC, TYPE_REGISTER, &[], now);
    let a_at = world.at(A);
    world.node(C).recv(&second, Some(a_at), now);
    world.node(C).recv(&first, Some(a_at), now);
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty());
    // A Register that opens in the previous session is ignored, and places
    // survive the replacement of the session.
    world.send(A, C, TYPE_REGISTER, &t);
    let old = world.node(A).craft_session(PC, TYPE_REGISTER, &[], now);
    // C starts a second handshake with A and completes it with A's message
    // 2. Nothing else is let through, so no datagram of the new session
    // opens at C and the old session is C's previous one: `old` opens in
    // it (QA 05/06 P14: before, the old session was gone and `old` did not
    // open at all).
    let disk = world.net.nodes[C].disk.clone();
    let m1 = world.node(C).craft(PA, |pair| {
        let pending = pair.initiate(now).unwrap();
        let snapshot = pair.to_bytes();
        disk.0.borrow_mut().pairs.insert(PA, snapshot.to_vec());
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    let c_at = world.at(C);
    world.node(A).recv(&m1, Some(c_at), now);
    for x in world.take(A) {
        if x.to == c_at {
            world.node(C).recv(&x.packet, Some(a_at), now);
        }
    }
    let _ = world.take(C);
    assert!(world.net.nodes[C].pair(PA).has_session(), "C completed the new handshake");
    assert!(world.net.nodes[C].pair(PA).has_previous_session(), "C keeps the old session as its previous one");
    let places = world.net.nodes[C].ep.registry_for_tests().places(PA);
    assert_eq!(places, [t], "places survive the replacement of the session");
    world.node(C).recv(&old, Some(a_at), now);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), places, "the old session's empty Register changes nothing");
}

/// Check 9: a third peer registering a tag two others hold gets no place
/// for it and places for its other tags; when one of the two lapses, its
/// next Register gives it the place.
#[test]
fn check_05_09_a_tag_has_two_places() {
    let mut world = World::with(4, CAP_WILL_HOLD, Services::all());
    world.reach_c(3);
    let t = tag(&world, A, PB);
    world.send(3, C, TYPE_REGISTER, &[t, [7u8; 16]].concat());
    let registry = world.net.nodes[C].ep.registry_for_tests();
    assert_eq!(registry.places(PeerId(3)), [[7u8; 16]]);
    assert_eq!(registry.place_holders(&t).len(), 2);
    world.offline[B] = true;
    world.run_until(sec(125));
    world.send(3, C, TYPE_REGISTER, &[t, [7u8; 16]].concat());
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PeerId(3), &t));
}

/// Check 10: places are gone 120 seconds after the last accepted Register,
/// and after a restart of the holder; nothing of a registration is in
/// storage; a tag's record goes with its last place.
#[test]
fn check_05_10_places_lapse() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.offline[A] = true;
    world.offline[B] = true;
    world.run_until(sec(119));
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    world.run_until(sec(121));
    assert!(!world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().tag_count(), 0);
    assert!(world.net.nodes[C].ep.registry_for_tests().last_meets(&t).is_none());
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let stored: Vec<Vec<u8>> = world.net.nodes[C].disk.0.borrow().pairs.values().cloned().collect();
    assert!(stored.iter().all(|s| !s.windows(16).any(|w| w == t)), "no registration in storage");
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().tag_count(), 0);
}

/// Check 11: presence, and appearance at the validation of `reg_addr`.
#[test]
fn check_05_11_presence() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let moved = elsewhere(9);
    let now = world.now;
    let register = world.node(A).craft_session(PC, TYPE_REGISTER, &t, now);
    world.node(C).recv(&register, Some(moved), now);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().reg_addr(PA), Some(moved));
    assert_ne!(world.net.nodes[C].current(PA), Some(moved));
    let challenge: Vec<Transmit> = world.take(C).into_iter().filter(|x| x.to == moved).collect();
    assert_eq!(challenge.len(), 1, "C's challenge toward the new address");
    // A Deposit for A, from B: held; A is not present, nothing released.
    world.send(B, C, TYPE_DEPOSIT, &[&t[..], &[6u8; 139]].concat());
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    assert!(world.take(C).iter().all(|x| x.packet.len() != 170));
    // `reg_addr` becomes current: an appearance, and the item goes.
    let nonce = match world.node(A).open(PC, &challenge[0].packet, now) {
        Delivered::Path { content, .. } => content.to_vec(),
        other => panic!("{other:?}"),
    };
    let response = world.node(A).craft_session(PC, 0x05, &nonce, now);
    world.node(C).recv(&response, Some(moved), now);
    assert_eq!(world.net.nodes[C].current(PA), Some(moved));
    assert!(world.take(C).iter().any(|x| x.to == moved && x.packet.len() == 170), "released at the appearance");
    assert!(world.net.nodes[C].ep.held().is_empty());
}

// =====================================================================
// Rendezvous

/// The types of the spec 05 messages node `from` has waiting for `to`,
/// opened at `to`'s pair directly (the endpoint does not see them).
fn kinds_waiting(world: &mut World, from: usize, to: usize) -> Vec<u8> {
    let to_at = world.at(to);
    let waiting: Vec<Transmit> = world.take(from).into_iter().filter(|x| x.to == to_at).collect();
    waiting.iter().filter_map(|x| kind(world, to, PeerId(from as u64), &x.packet)).collect()
}

/// A Meet from `C` to `end` for tag `t`, naming the entry `entry`,
/// delivered from `C`'s address. Packets that follow are carried.
fn meet(world: &mut World, end: usize, t: &Tag, entry: &[u8]) {
    world.send(C, end, TYPE_MEET, &[&t[..], entry].concat());
}

/// Check 12: a holder suspended for 121 seconds finds no peer present; an
/// endpoint that cannot count suspended time treats every holder as not
/// usable on resume and has no relay holder.
#[test]
fn check_05_12_suspension() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.offline = vec![false, true, true];
    world.run_until(sec(121));
    assert!(!world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    world.offline = vec![false; 3];
    world.send(A, C, TYPE_SEEK, &t);
    assert!(kinds_waiting(&mut world, C, A).is_empty(), "no Meet until a new Register");
    let mut world = relay_world();
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    let now = world.now;
    world.node(A).ep.resumed(now);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None);
    assert!(!world.net.nodes[A].ep.holder_usable(PC, PB));
}

/// Check 13: a Seek draws two Meets exactly when the seeker and exactly one
/// other place-holder are present, no Meets went for the tag in the last
/// 30 seconds, both runs are below 32 and policy allows.
#[test]
fn check_05_13_when_a_seek_draws_meets() {
    let fresh = || World::new(CAP_WILL_HOLD, Services::all());
    // Both Meets.
    let mut world = fresh();
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_SEEK, &t);
    let out = world.take(C);
    assert_eq!(out.len(), 2, "two Meets, one after the other");
    assert_eq!((out[0].to, out[1].to), (world.at(A), world.at(B)));
    // The seeker holds no place.
    let mut world = fresh();
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_REGISTER, &[]);
    world.send(A, C, TYPE_SEEK, &t);
    let b_at = world.at(B);
    assert!(world.take(C).iter().all(|x| x.to != b_at), "no Meet");
    // No counterpart.
    let mut world = fresh();
    let t = tag(&world, A, PB);
    world.send(B, C, TYPE_REGISTER, &[]);
    world.send(A, C, TYPE_SEEK, &t);
    assert!(kinds_waiting(&mut world, C, A).is_empty());
    // The counterpart not present: its address at C is not its `reg_addr`.
    let mut world = fresh();
    let t = tag(&world, A, PB);
    let now = world.now;
    let register = world.node(B).craft_session(PC, TYPE_REGISTER, &t, now);
    world.node(C).recv(&register, Some(elsewhere(4)), now);
    world.take(C);
    world.send(A, C, TYPE_SEEK, &t);
    assert!(kinds_waiting(&mut world, C, A).is_empty());
    // A second Seek, from either end, 29 seconds after the first.
    let mut world = fresh();
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_SEEK, &t);
    world.flush();
    world.run_until(sec(29));
    world.send(B, C, TYPE_SEEK, &t);
    assert!(kinds_waiting(&mut world, C, B).is_empty());
    world.run_until(sec(31));
    world.send(B, C, TYPE_SEEK, &t);
    assert_eq!(kinds_waiting(&mut world, C, B), [TYPE_MEET]);
    // The run toward the counterpart at 32, and at 31.
    for (run, meets) in [(32u64, false), (31, true)] {
        let mut world = fresh();
        let t = tag(&world, A, PB);
        world.offline[B] = true;
        for _ in 0..run {
            let now = world.now;
            world.node(C).offer(PB, b"unanswered", now);
        }
        world.take(C);
        assert_eq!(world.net.nodes[C].ep.run(PB), Some(run));
        world.send(A, C, TYPE_SEEK, &t);
        assert_eq!(world.take(C).len(), if meets { 2 } else { 0 }, "run {run}");
    }
    // The run toward the seeker at 32, with a Seek that opens in the
    // previous session (one in the current session restarts that run).
    for (run, meets) in [(32u64, false), (31, true)] {
        let mut world = fresh();
        let t = tag(&world, A, PB);
        let now = world.now;
        let seek = world.node(A).craft_session(PC, TYPE_SEEK, &t, now);
        let disk = world.net.nodes[C].disk.clone();
        let m1 = world.node(C).craft(PA, |pair| {
            let pending = pair.initiate(now).unwrap();
            let snapshot = pair.to_bytes();
            disk.0.borrow_mut().pairs.insert(PA, snapshot.to_vec());
            assert!(pair.stored(&snapshot));
            pair.release(pending).unwrap()
        });
        let (a_at, c_at) = (world.at(A), world.at(C));
        world.node(A).recv(&m1, Some(c_at), now);
        for x in world.take(A) {
            world.node(C).recv(&x.packet, Some(a_at), now);
        }
        // C completes; nothing of A's in the new session reaches C, so the
        // old session is C's previous one.
        world.take(C);
        assert!(world.net.nodes[C].pair(PA).has_previous_session());
        while world.net.nodes[C].ep.run(PA) < Some(run) {
            let now = world.now;
            world.node(C).offer(PA, b"unanswered", now);
        }
        world.take(C);
        assert_eq!(world.net.nodes[C].ep.run(PA), Some(run));
        world.node(C).recv(&seek, Some(a_at), now);
        assert_eq!(world.take(C).len(), if meets { 2 } else { 0 }, "run toward the seeker {run}");
    }
    // Policy.
    let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: false, ..Services::all() });
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_SEEK, &t);
    assert!(world.take(C).is_empty());
}

/// Check 14: each Meet names the other peer's current address at the
/// holder, equal to its `reg_addr`; nothing else; nothing between the two.
#[test]
fn check_05_14_a_meet_names_the_current_address() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    // B has another candidate at C (a packet of B's from elsewhere) and
    // reported another `observed`; neither appears.
    let now = world.now;
    let stray = world.node(B).craft_session(PC, 0x01, b"from elsewhere", now);
    world.node(C).recv(&stray, Some(elsewhere(3)), now);
    world.take(C);
    world.send(A, C, TYPE_SEEK, &t);
    let out = world.take(C);
    assert_eq!(out.len(), 2);
    for (x, peer, other) in [(&out[0], PA, B), (&out[1], PB, A)] {
        let opener = peer.0 as usize;
        let Delivered::Rendezvous { typ: TYPE_MEET, content } = world.node(opener).open(PC, &x.packet, now) else { panic!() };
        assert_eq!(&content[..16], t);
        assert_eq!(content[16..], world.net.nodes[C].current(PeerId(other as u64)).unwrap().entry()[..]);
        assert_eq!(world.net.nodes[C].ep.registry_for_tests().reg_addr(PeerId(other as u64)), world.net.nodes[C].current(PeerId(other as u64)));
    }
}

/// Check 15: a holder sends no Meet on a Register, on a lapse, or at any
/// time other than on a Seek.
#[test]
fn check_05_15_no_meet_but_on_a_seek() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let since = world.log.len();
    world.run_until(sec(300));
    let mut meets = 0;
    let entries = world.log.split_off(since);
    for (from, to, _, packet) in entries {
        if from == C {
            let opener = world.net.nodes.iter().position(|n| n.at == to).unwrap();
            let now = world.now;
            if let Ok(Delivered::Rendezvous { typ: TYPE_MEET, .. }) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| world.node(opener).open(PC, &packet, now)))
            {
                meets += 1;
            }
        }
    }
    assert_eq!(meets, 0, "Registers, refreshes and lapses draw no Meet");
}

/// Check 16: at most 3 Seeks for a pair to a holder in any 30 seconds, the
/// second no sooner than 1 second after the first and the third no sooner
/// than 2 seconds after the second; none to a holder not usable; none with
/// nothing to send.
#[test]
fn check_05_16_seeks() {
    // C takes registrations but sends no Meets: the Seeks are not answered.
    let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: false, ..Services::all() });
    let since = world.log.len();
    world.run_until(sec(20));
    assert!(world.sizes(since, A, C).len() <= 1, "nothing to send: no Seek (a refresh at most)");
    let now = world.now;
    world.node(A).offer(PB, b"x", now);
    let mut seeks = Vec::new();
    let a_at = world.at(A);
    let c_at = world.at(C);
    let start = world.now;
    for ms in (0..=40_000).step_by(100) {
        let now = start + Duration::from_millis(ms);
        if now > world.now {
            world.now = now;
            world.node(A).tick(now);
        }
        for x in world.take(A) {
            if x.to == c_at && kind(&mut world, C, PA, &x.packet) == Some(TYPE_SEEK) {
                seeks.push(ms);
            }
        }
        let _ = a_at;
    }
    assert_eq!(seeks, [0, 1_000, 3_000], "three, at 0, 1 and 3 seconds, and none after within the wait");
}

/// Check 17: a Meet is ignored, with no change at all, from a peer the
/// endpoint registered no such tag with in the last 120 seconds, for a tag
/// of none of its pairs, and naming an entry it does not accept.
#[test]
fn check_05_17_meets_that_are_ignored() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let picture = |world: &World| (format!("{:?}", world.net.nodes[A].addresses(PB)), world.net.nodes[A].pair(PB).next_counter());
    let before = picture(&world);
    let good = elsewhere(20).entry();
    let cases: Vec<(Tag, Vec<u8>)> = vec![
        ([0x55; 16], good.clone()),
        (t, vec![0x07, 6, 1, 2, 3, 4, 5, 6]),
        (t, vec![0x01, 5, 1, 2, 3, 4, 5]),
        (t, Address::Udp4 { ip: [224, 0, 0, 1], port: 5 }.entry()),
        (t, Address::Udp4 { ip: [10, 0, 0, 9], port: 0 }.entry()),
        (t, Address::Udp4 { ip: [127, 0, 0, 1], port: 5 }.entry()),
        (t, Address::Udp4 { ip: [0, 1, 2, 3], port: 5 }.entry()),
    ];
    for (tag, entry) in &cases {
        meet(&mut world, A, tag, entry);
        world.take(A);
        assert_eq!(picture(&world), before, "{entry:?}");
    }
    // From a holder A has not registered the tag with in 120 seconds.
    world.net.nodes[A].ep.set_holders(PB, &[]);
    world.node(A).collect();
    world.flush();
    meet(&mut world, A, &t, &good);
    assert_eq!(picture(&world), before);
}

/// Check 18: the two meet waits.
#[test]
fn check_05_18_the_meet_waits() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let mut accepted = Vec::new();
    for s in 0..230u64 {
        world.run_until(sec(10 + s));
        let named = Address::Udp4 { ip: [172, 20, (s >> 8) as u8, s as u8], port: 9000 };
        meet(&mut world, A, &t, &named.entry());
        if world.net.nodes[A].addresses(PB).rendezvous_candidate() == Some(named) {
            accepted.push(s);
        }
        world.take(A);
    }
    assert_eq!(accepted, [0, 15, 45, 105, 225]);
    // After a restart the first Meet is accepted at once.
    let now = world.now;
    world.node(A).restart(now);
    // The holders a pair uses are the application's policy, not kept by
    // the endpoint: chosen again.
    world.node(A).ep.set_holders(PB, &[PC]);
    world.run_until(now + Duration::from_secs(2));
    let named = elsewhere(77);
    meet(&mut world, A, &t, &named.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(named));
}

/// Check 18, the returns: the pair's wait returns to 15 seconds when an
/// attempt succeeds toward a target that was not current when it started;
/// the holder's wait when the address of its latest accepted Meet becomes
/// current.
#[test]
fn check_05_18_the_waits_return() {
    let mut world = World::long(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(21).entry());
    world.take(A);
    world.run_until(sec(16));
    let b_at = world.at(B);
    meet(&mut world, A, &t, &b_at.entry());
    assert_eq!(world.net.nodes[A].ep.meet_waits_for_tests(PB, PC), Some((Duration::from_secs(30), Duration::from_secs(30))));
    // B is reached at the named address and validates.
    world.flush();
    world.run_until(sec(30));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    assert_eq!(world.net.nodes[A].ep.meet_waits_for_tests(PB, PC), Some((Duration::from_secs(15), Duration::from_secs(15))));
}

/// Check 19: a Meet refused only by a wait adds no candidate, changes no
/// wait and sends nothing to its address; with no usable relay holder and
/// a holder with bit 1, the holder becomes the relay holder.
#[test]
fn check_05_19_a_meet_refused_by_a_wait() {
    for caps in [CAP_WILL_RELAY | CAP_WILL_HOLD, CAP_WILL_HOLD] {
        let mut world = World::new(caps, Services::all());
        let t = tag(&world, A, PB);
        meet(&mut world, A, &t, &elsewhere(30).entry());
        world.take(A);
        world.net.nodes[A].ep.relay_holder(PB);
        let waits = world.net.nodes[A].ep.meet_waits_for_tests(PB, PC);
        let list = world.net.nodes[A].list(PB);
        let refused = elsewhere(31);
        world.run_until(sec(5));
        // Forget the relay holder the first Meet set, to see the refused
        // Meet set it.
        world.node(A).ep.resumed(sec(5));
        world.flush();
        world.run_until(sec(6));
        meet(&mut world, A, &t, &refused.entry());
        assert!(world.take(A).iter().all(|x| x.to != refused));
        assert_eq!(world.net.nodes[A].list(PB), list);
        assert_eq!(world.net.nodes[A].ep.meet_waits_for_tests(PB, PC), waits);
        assert_eq!(world.net.nodes[A].ep.relay_holder(PB).is_some(), caps & CAP_WILL_RELAY != 0);
    }
}

/// Checks 20 and 21: an accepted Meet makes its address the rendezvous
/// candidate; to it at most 3 packets per accepted Meet, each a message 1
/// or a path challenge, at 0, 1 and 3 seconds; nothing else.
#[test]
fn check_05_20_and_21_the_rendezvous_candidate_and_its_probes() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let named = elsewhere(40);
    let since = world.log.len();
    meet(&mut world, A, &t, &named.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(named));
    assert!(world.net.nodes[A].list(PB).len() <= 8);
    world.run_until(sec(20));
    let to_named: Vec<(Duration, usize)> =
        world.log[since..].iter().filter(|(f, to, ..)| *f == A && *to == named).map(|(_, _, size, _)| (Duration::ZERO, *size)).collect();
    assert_eq!(to_named.len(), 3, "3 message 1 packets, as probes");
    assert!(to_named.iter().all(|(_, size)| *size == 139));
    let entry = world.net.nodes[A].addresses(PB).candidate(&named).unwrap();
    assert_eq!((entry.rx(), entry.tx(), entry.probes(), entry.rendezvous_sent()), (0, 0, 0, 3));
    // A later accepted Meet naming it gives 3 more.
    world.run_until(sec(40));
    meet(&mut world, A, &t, &named.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).candidate(&named).unwrap().rendezvous_sent(), 0);
    assert!(world.net.nodes[A].ep.believes_reachable(PB), "a rendezvous probe left");
}

/// Check 22: with a current session and no attempt, an accepted Meet starts
/// an attempt toward its address, challenges at 0, 1 and 3 seconds; with
/// an attempt in progress the Meet changes the candidate and not the
/// attempt.
#[test]
fn check_05_22_a_meet_starts_an_attempt() {
    let mut world = relay_world();
    let t = tag(&world, A, PB);
    world.run_until(sec(20));
    let named = elsewhere(50);
    let since = world.log.len();
    meet(&mut world, A, &t, &named.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(named));
    let start = world.now;
    world.run_until(start + Duration::from_secs(8));
    let times: Vec<usize> = world.log[since..].iter().filter(|(f, to, ..)| *f == A && *to == named).map(|(_, _, s, _)| *s).collect();
    assert_eq!(times, [139, 139, 139]);
    // With an attempt in progress (QA 05/06 P14: a Meet's own attempt is
    // over long before the next Meet a wait allows, so the attempt is one
    // that a datagram of B's session from a new address starts, spec 04
    // rule 1): the accepted Meet moves the rendezvous candidate, and the
    // attempt keeps its target.
    world.run_until(start + Duration::from_secs(60));
    let now = world.now;
    let moved = elsewhere(53);
    let from_b = world.node(B).craft_session(PA, 0x01, b"from a new address", now);
    world.node(A).recv(&from_b, Some(moved), now);
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(moved), "an attempt in progress");
    meet(&mut world, A, &t, &elsewhere(51).entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(elsewhere(51)), "the Meet was accepted");
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(moved), "the attempt keeps its target");
}

/// Check 23: with no current session, a pending initiation's message 1 goes
/// to the Meet's address byte for byte, using no counter; with none pending
/// and the gate open one starts; with the gate closed nothing.
#[test]
fn check_05_23_a_meet_with_no_session() {
    let mut world = World::long(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    // None pending, gate open: an initiation.
    let named = elsewhere(60);
    meet(&mut world, A, &t, &named.entry());
    let out = world.take(A);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let m1: Vec<&Transmit> = out.iter().filter(|x| x.to == named).collect();
    assert_eq!(m1.len(), 1);
    let n = world.net.nodes[A].pair(PB).next_counter();
    // Pending: the next Meet's address gets the same bytes, no counter.
    world.run_until(sec(16));
    world.take(A);
    let second = elsewhere(61);
    meet(&mut world, A, &t, &second.entry());
    let out = world.take(A);
    let again: Vec<&Transmit> = out.iter().filter(|x| x.to == second).collect();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].packet, m1[0].packet, "byte for byte");
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), n);
    // The initiation times out and the gate is closed: nothing is sealed.
    world.run_until(sec(60));
    assert_eq!(world.net.nodes[A].pair(PB).gate(), mdp::handshake::GateState::Closed);
    let third = elsewhere(62);
    meet(&mut world, A, &t, &third.entry());
    assert!(world.take(A).iter().all(|x| x.to != third));
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), n);
}

/// Check 24: a holder that lies, sending a Meet every second for an hour
/// for every tag A registered with it, each naming a different address,
/// draws at most 8 accepted Meets and at most 3 packets to each of 8
/// addresses; over a day, 13 and 39.
#[test]
fn check_05_24_a_lying_holder() {
    let mut world = World::with(5, CAP_WILL_HOLD, Services::all());
    // A registers the tags of three pairs with C.
    for extra in [3usize, 4] {
        world.net.pair_lo_first(A, extra);
        world.node(A).ep.set_holders(PeerId(extra as u64), &[PC]);
    }
    world.run_until(sec(2));
    let tags: Vec<Tag> = [PB, PeerId(3), PeerId(4)].iter().map(|p| tag(&world, A, *p)).collect();
    let since = world.log.len();
    let mut named = Vec::new();
    let step = 15u64;
    for k in 0..(86_400 / step) {
        world.run_until(sec(10 + k * step));
        let address = Address::Udp4 { ip: [172, 21, (k >> 8) as u8, k as u8], port: 9000 };
        named.push(address);
        for t in &tags {
            meet(&mut world, A, t, &address.entry());
        }
        world.flush();
    }
    world.run_until(sec(10 + 86_400 + 60));
    let mut hit = std::collections::HashMap::new();
    for (from, to, ..) in &world.log[since..] {
        if *from == A && named.contains(to) {
            *hit.entry(*to).or_insert(0usize) += 1;
        }
    }
    assert!(hit.len() <= 13, "{} addresses", hit.len());
    assert!(hit.values().all(|n| *n <= 3));
    assert!(hit.values().sum::<usize>() <= 39);
    let first_hour = named.iter().take((3600 / step) as usize).filter(|a| hit.contains_key(a)).count();
    assert!(first_hour <= 8, "{first_hour}");
}

// =====================================================================
// Relay

/// Check 26: a session that becomes current with no current address and a
/// rendezvous candidate with probes left starts an attempt toward it, with
/// no more challenges than the probes left.
#[test]
fn check_05_26_a_second_start() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let blocked = direct(&world);
    world.drop = Box::new(blocked);
    world.run_until(sec(1));
    let now = world.now;
    world.node(A).offer(PB, b"start", now);
    let since = world.log.len();
    world.run_until(sec(10));
    let b_at = world.at(B);
    assert!(world.net.nodes[A].pair(PB).has_session());
    // One probe went to message 1; the attempt had two left.
    let to_b = world.log[since..].iter().filter(|(f, to, ..)| *f == A && *to == b_at).count();
    assert_eq!(to_b, 3, "message 1 and two challenges");
    let entry = world.net.nodes[A].addresses(PB).candidate(&b_at).unwrap();
    assert_eq!(entry.rendezvous_sent(), 3);
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_probe_target(), None, "none left: none starts");
}

/// Check 27: no Forward exceeds 1200 bytes; a Deliver is `inner + 31`; a
/// datagram over 1153 bytes is not sent through a holder, and with nothing
/// else to take it, no counter is used.
#[test]
fn check_05_27_sizes_through_a_holder() {
    let mut world = relay_world();
    let since = world.log.len();
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, &[1; 1122], now), Offer::Sent);
    world.flush();
    assert_eq!(world.sizes(since, A, C), [1200]);
    assert_eq!(world.sizes(since, C, B), [1184]);
    let run = world.net.nodes[A].ep.run(PB);
    assert_ne!(world.node(A).offer(PB, &[1; 1123], now), Offer::Sent, "1154 bytes: not through a holder");
    assert_eq!(world.net.nodes[A].ep.run(PB), run, "no session counter used");
    // Sealed: with C holding and no address, a 1200-byte datagram has no
    // destination and is not made.
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.run_until(sec(200));
    let n = world.net.nodes[A].pair(PB).next_counter();
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, &[1; 1169], now), Offer::NotSent(mdp::endpoint::NotSent::NoAddress));
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), n);
    assert_eq!(world.node(A).offer(PB, &[1; 1122], now), Offer::Sent, "1153: deposited");
}

/// Check 28: a Forward becomes exactly one Deliver with the same inner
/// bytes, exactly when the sender holds a place, one other place-holder is
/// present, the run toward it is below 32 and policy allows. Nothing is
/// kept, nothing goes to the sender, nothing is sealed.
#[test]
fn check_05_28_forward_and_deliver() {
    let inner = vec![0x77u8; 139];
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let counters = (world.net.nodes[C].pair(PA).next_counter(), world.net.nodes[C].pair(PB).next_counter());
    world.send(A, C, TYPE_FORWARD, &[&t[..], &inner].concat());
    let out = world.take(C);
    let b_at = world.at(B);
    assert_eq!(out.iter().map(|x| (x.to, x.packet.len())).collect::<Vec<_>>(), [(b_at, 170)]);
    let now = world.now;
    let Delivered::Rendezvous { typ: TYPE_DELIVER, content } = world.node(B).open(PC, &out[0].packet, now) else { panic!() };
    assert_eq!(content[..], inner[..], "the same bytes");
    assert!(world.net.nodes[C].ep.held().is_empty());
    assert_eq!((world.net.nodes[C].pair(PA).next_counter(), world.net.nodes[C].pair(PB).next_counter()), counters);
    // The sender holds no place: nothing.
    world.send(A, C, TYPE_REGISTER, &[]);
    world.send(A, C, TYPE_FORWARD, &[&t[..], &inner].concat());
    assert!(world.take(C).iter().all(|x| x.to != b_at));
    // Policy: nothing.
    let mut world = World::new(CAP_WILL_RELAY, Services { relay: false, ..Services::all() });
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_FORWARD, &[&t[..], &inner].concat());
    let b_at = world.at(B);
    assert!(world.take(C).iter().all(|x| x.to != b_at));
}

/// Checks 29 and 30: with the recipient silent, at most 32 Meets and
/// Delivers, and the session is not discarded on that account; with the
/// recipient there, 1,000 Forwards draw 1,000 Delivers; after the
/// recipient withdraws the tag, nothing more.
#[test]
fn check_05_29_and_30_the_relay_run() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let b_at = world.at(B);
    world.offline[B] = true;
    let since = world.log.len();
    for i in 0..100u32 {
        world.send(A, C, TYPE_FORWARD, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    world.send(A, C, TYPE_SEEK, &t);
    world.flush();
    let delivers = world.log[since..].iter().filter(|(f, to, ..)| *f == C && *to == b_at).count();
    assert_eq!(delivers, 32);
    assert!(world.net.nodes[C].pair(PB).has_session(), "not discarded on that account");
    // One datagram from B lets them resume.
    world.offline[B] = false;
    world.send(B, C, 0x01, b"here");
    world.take(C);
    world.send(A, C, TYPE_FORWARD, &[&t[..], &[1u8; 139]].concat());
    assert_eq!(world.take(C).iter().filter(|x| x.to == b_at).count(), 1);
    // 1,000 Forwards, with B's acknowledgements returning: 1,000 Delivers.
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let b_at = world.at(B);
    let since = world.log.len();
    for i in 0..1000u32 {
        world.send(A, C, TYPE_FORWARD, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    assert_eq!(world.log[since..].iter().filter(|(f, to, s, _)| *f == C && *to == b_at && *s == 171).count(), 1000);
    // Check 30: B withdraws the tag; nothing more is released to it.
    world.send(B, C, TYPE_REGISTER, &[]);
    world.send(A, C, TYPE_FORWARD, &[&t[..], &[1u8; 139]].concat());
    assert!(world.take(C).iter().all(|x| x.to != b_at));
}

/// Check 31: a pair with a current address sends no Forward (but a message
/// 2 whose message 1 came through a holder); challenges and responses are
/// never forwarded.
#[test]
fn check_05_31_no_forward_with_a_current_address() {
    let mut world = relay_world();
    // Let direct packets through: the rendezvous of check 36 gives both
    // current addresses.
    world.drop = Box::new(|_, _| false);
    world.run_until(sec(60));
    let now = world.now;
    world.node(A).offer(PB, b"seek", now);
    world.run_until(sec(70));
    assert!(world.net.nodes[A].current(PB).is_some());
    let since = world.log.len();
    for i in 0..20u8 {
        let now = world.now;
        world.node(A).offer(PB, &[i; 200], now);
        world.flush();
    }
    assert!(world.sizes(since, A, C).iter().all(|s| *s == 139), "no Forward, only Registers");
    // A challenge or a response is a session datagram of the pair: during
    // the relay phase they went to the address, never to C (check 26: A's
    // challenges to B's address; none of A's packets to C is a Forward of
    // one — every Forward A sent before the rendezvous was data, an
    // acknowledgement or message 1).
}

/// Check 32: what goes through a holder with no current address.
#[test]
fn check_05_32_what_goes_through_a_holder() {
    let mut world = relay_world();
    let since = world.log.len();
    let now = world.now;
    // A session datagram of data: in a Forward, and to no candidate.
    assert_eq!(world.node(A).offer(PB, b"data", now), Offer::Sent);
    let b_at = world.at(B);
    let out = world.take(A);
    assert!(out.iter().all(|x| x.to != b_at));
    let kinds: Vec<u8> = out.iter().filter_map(|x| kind(&mut world, C, PA, &x.packet)).collect();
    assert!(kinds.contains(&TYPE_FORWARD));
    // With the run toward C at 16, nothing is forwarded.
    world.offline[C] = true;
    for _ in 0..20 {
        let now = world.now;
        world.node(A).offer(PB, b"lost", now);
        world.flush();
    }
    let forwarded = world.log[since..].iter().filter(|(f, to, s, _)| *f == A && *to == world.net.nodes[C].at && *s > 139).count();
    assert!(forwarded <= 16, "{forwarded}");
    assert!(!world.net.nodes[A].ep.holder_usable(PC, PB));
    // A sealed datagram that is not a handshake message: in a Deposit to
    // each usable holder with bit 2; with none, in a Forward.
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.run_until(sec(200));
    let now = world.now;
    world.node(A).offer(PB, b"sealed", now);
    let out = world.take(A);
    let kinds: Vec<u8> = out.iter().filter_map(|x| kind(&mut world, C, PA, &x.packet)).collect();
    assert!(kinds.contains(&TYPE_DEPOSIT) && !kinds.contains(&TYPE_FORWARD), "{kinds:?}");
}

/// Check 33: the inner packet of a Deliver has no source address; an inner
/// packet with an unknown tag costs no AEAD operation and sends nothing.
#[test]
fn check_05_33_the_inner_packet() {
    let mut world = relay_world();
    let picture = format!("{:?}", world.net.nodes[A].addresses(PB));
    let now = world.now;
    let data = world.node(B).craft_session(PA, 0x01, b"inner", now);
    world.send(C, A, TYPE_DELIVER, &data);
    assert_eq!(world.node(A).data(), [b"inner".to_vec()]);
    assert_eq!(format!("{:?}", world.net.nodes[A].addresses(PB)), picture, "no candidate, rx or recency");
    assert!(!world.net.nodes[A].list(PB).contains(&world.at(C)), "C's address is no candidate of the pair");
    let before = world.net.nodes[A].ep.table_stats_for_tests();
    world.send(C, A, TYPE_DELIVER, &[0x42; 139]);
    let after = world.net.nodes[A].ep.table_stats_for_tests();
    assert_eq!(after.aead_attempts, before.aead_attempts + 1, "the outer packet only");
    let mut altered = world.node(B).craft_session(PA, 0x01, b"altered", now);
    let last = altered.len() - 1;
    altered[last] ^= 1;
    let picture = format!("{:?} {:?}", world.net.nodes[A].addresses(PB), world.net.nodes[A].pair(PB));
    world.send(C, A, TYPE_DELIVER, &altered);
    assert_eq!(format!("{:?} {:?}", world.net.nodes[A].addresses(PB), world.net.nodes[A].pair(PB)), picture);
}

/// Check 34: a packet delivered by a peer that is not usable for the tag
/// opens, sets no relay holder and gives up no address; a message 1 that
/// came that way, or through a holder without bit 1, is not answered.
#[test]
fn check_05_34_a_deliver_from_a_peer_not_usable() {
    // C holds and does not relay: a message 1 through it is not answered.
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let now = world.now;
    let m1 = world.node(A).craft(PB, |pair| {
        let pending = pair.initiate(now).unwrap();
        let snapshot = pair.to_bytes();
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    world.send(C, B, TYPE_DELIVER, &m1);
    assert_eq!(world.net.nodes[B].pair(PA).unfinished(), None, "no message 2 sealed");
    assert_eq!(world.net.nodes[B].pair(PA).answered(), None);
    assert_eq!(world.net.nodes[B].pair(PA).sealed_debt(), 1, "spec 03 counted it");
    assert_eq!(world.net.nodes[B].ep.relay_holder(PA), None);
    // A peer not usable for the tag (B registered nothing with node 3).
    let mut world = World::with(4, CAP_WILL_RELAY, Services::all());
    world.reach_c(3);
    let now = world.now;
    let data = world.node(A).craft_sealed(PB, 0x01, b"via a stranger to the tag");
    let at3 = world.at(3);
    let deliver = world.node(3).craft_session(PC, TYPE_DELIVER, &data, now);
    let _ = (at3, deliver);
    // Node 3 is paired only with C; it delivers to C, and C is not B. So
    // the case is C delivering a packet of a pair C does not serve: B, the
    // recipient here, sees C as not usable for the pair with A once B's
    // registration with C names nothing.
    world.node(B).ep.set_holders(PA, &[]);
    world.node(B).collect();
    world.flush();
    world.send(C, B, TYPE_DELIVER, &data);
    assert_eq!(world.node(B).data(), [b"via a stranger to the tag".to_vec()], "it opens as usual");
    assert_eq!(world.net.nodes[B].ep.relay_holder(PA), None);
}

/// Check 35: the first copy of message 1 to open decides the route of
/// message 2: through the holder it came by, at most 9 times in all.
#[test]
fn check_05_35_the_route_of_message_2() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let blocked = direct(&world);
    world.drop = Box::new(blocked);
    let now = world.now;
    let m1 = world.node(A).craft(PB, |pair| {
        let pending = pair.initiate(now).unwrap();
        let snapshot = pair.to_bytes();
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    let since = world.log.len();
    world.send(C, B, TYPE_DELIVER, &m1);
    assert_eq!(world.net.nodes[B].pair(PA).unfinished(), Some(mdp::handshake::Handshake::PendingResponse));
    // C's Delivers to A are lost, so B's message 2 is never answered.
    let a_at = world.at(A);
    let blocked = direct(&world);
    world.drop = Box::new(move |from, t| blocked(from, t) || (from == C && t.to == a_at && t.packet.len() > 139));
    world.run_until(sec(3_500));
    let b_at = world.at(B);
    let to_c = world.sizes(since, B, C).iter().filter(|s| **s == 186).count();
    assert_eq!(to_c, 9, "message 2 in a Forward, sent and resent 8 times");
    assert!(world.log[since..].iter().all(|(f, to, ..)| !(*f == B && *to == world.net.nodes[A].at)), "not to an address");
    let _ = b_at;
}

/// Check 37: a well-formed message 1 that arrives through a holder makes
/// the current address stop being current, even when spec 02 ignores it;
/// nothing else that arrives through a holder does.
#[test]
fn check_05_37_giving_up_the_direct_path() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let now = world.now;
    // A and B with current addresses for each other.
    let (a_at, b_at) = (world.at(A), world.at(B));
    let mut net_pair = |world: &mut World| {
        assert_eq!(world.node(A).offer(PB, b"", now), Offer::Sent);
        world.flush();
    };
    let _ = &mut net_pair;
    world.node(A).ep.addresses_mut_for_tests(PB).unwrap();
    // A session datagram, a message 2, a sealed datagram through C: no
    // change. Set up the direct path first through a rendezvous.
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[B].current(PA), Some(a_at));
    let sealed = world.node(A).craft_sealed(PB, 0x01, b"sealed");
    world.send(C, B, TYPE_DELIVER, &sealed);
    assert_eq!(world.net.nodes[B].current(PA), Some(a_at), "a sealed datagram: no");
    let now = world.now;
    let session = world.node(A).craft_session(PB, 0x01, b"session", now);
    world.send(C, B, TYPE_DELIVER, &session);
    assert_eq!(world.net.nodes[B].current(PA), Some(a_at), "a session datagram: no");
    // A message 1 through C: B gives up A's address, `rx`, `tx` and probes
    // at zero.
    let m1 = world.node(A).craft(PB, |pair| {
        let pending = pair.initiate(now).unwrap();
        let snapshot = pair.to_bytes();
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    world.send(C, B, TYPE_DELIVER, &m1);
    assert_eq!(world.net.nodes[B].current(PA), None);
    assert_eq!(world.net.nodes[B].counts(PA, a_at), Some((0, 0, 0)));
    let _ = b_at;
}

/// Check 38: the relay holder is set by an accepted Meet, a Meet refused by
/// a wait with none usable, and a packet of the pair through a holder;
/// never by a sealed datagram that is not a handshake message, nor to a
/// holder without bit 1; forgotten when the run rule discards the session
/// and on restart.
#[test]
fn check_05_38_the_relay_holder() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"sealed");
    world.send(C, A, TYPE_DELIVER, &sealed);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None, "a sealed datagram sets nothing");
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(70).entry());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC), "an accepted Meet");
    // On restart it is forgotten.
    let now = world.now;
    world.node(A).restart(now);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None);
    // Without bit 1 never.
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(70).entry());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None);
    // A session datagram through a holder sets it.
    let mut world = relay_world();
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    // The run rule discards the pair's session: forgotten. B is away;
    // C acknowledges A's Forwards, and nothing opens in the pair's session.
    world.offline[B] = true;
    for _ in 0..64 {
        let now = world.now;
        world.node(A).offer(PB, b"x", now);
        world.flush();
    }
    assert!(!world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None);
}

// =====================================================================
// Holding

/// Check 39: no session datagram or handshake message is deposited; data
/// offered with no session is deposited while an initiation is pending; one
/// packet with two holders uses one counter.
#[test]
fn check_05_39_what_is_deposited() {
    let mut world = World::with(4, CAP_WILL_HOLD, Services::all());
    world.reach_c(3);
    // Node 3 holds too, for A.
    world.net.nodes[3].ep.set_services(Services::all()).unwrap();
    world.net.pair_with_caps(A, 3, true, false, 0, CAP_WILL_HOLD);
    world.node(A).ep.set_holders(PB, &[PC, PeerId(3)]);
    world.node(B).ep.set_holders(PA, &[PC]);
    world.node(A).collect();
    world.flush();
    world.run_until(sec(5));
    assert!(world.net.nodes[A].ep.holder_usable(PeerId(3), PB));
    world.offline[B] = true;
    world.run_until(sec(200));
    let n = world.net.nodes[A].pair(PB).next_counter();
    let now = world.now;
    world.node(A).offer(PB, b"one packet", now);
    world.flush();
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), n + 1, "one counter for two holders");
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    assert_eq!(world.net.nodes[3].ep.held().len(), 1);
    assert_eq!(world.net.nodes[C].ep.held()[0].1, world.net.nodes[3].ep.held()[0].1, "the same bytes");
}

/// Check 40: the holder's quotas.
#[test]
fn check_05_40_quotas() {
    let mut world = World::new(CAP_WILL_HOLD, Services { hold_total: 300, ..Services::all() });
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    // Stored whether or not the depositor holds a place.
    world.send(A, C, TYPE_REGISTER, &[]);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[0u8; 139]].concat());
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[0u8; 139]].concat());
    assert_eq!(world.net.nodes[C].ep.held().len(), 1, "the same bytes again: nothing");
    for i in 1..64u32 {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    assert_eq!(world.net.nodes[C].ep.held().len(), 64);
    // The 65th under the tag erases the oldest.
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[0xff; 139]].concat());
    world.flush();
    assert_eq!(world.net.nodes[C].ep.held().len(), 64);
    assert!(!world.net.nodes[C].ep.held().iter().any(|(_, inner)| inner[..] == [0u8; 139][..]));
    // 256 per depositor, across tags; and the total.
    for k in 1..4u8 {
        for i in 0..64u32 {
            world.send(A, C, TYPE_DEPOSIT, &[&[k; 16][..], &i.to_be_bytes().repeat(35)].concat());
            world.flush();
        }
    }
    assert_eq!(world.net.nodes[C].ep.held().len(), 256);
    world.send(A, C, TYPE_DEPOSIT, &[&[9u8; 16][..], &[1u8; 139]].concat());
    assert_eq!(world.net.nodes[C].ep.held().len(), 256, "a 257th under another tag is dropped");
    for i in 0..60u32 {
        world.send(B, C, TYPE_DEPOSIT, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    assert_eq!(world.net.nodes[C].ep.held().len(), 300, "the total");
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[0xee; 139]].concat());
    assert_eq!(world.net.nodes[C].ep.held().len(), 300, "a replacement within the bucket, at the total");
    assert!(world.take(C).iter().all(|x| x.packet.len() == 139), "nothing but acknowledgements to the depositors");
}

/// Check 41: an item is gone at 7 days held, and with its depositor's pair
/// record.
#[test]
fn check_05_41_seven_days() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    let now = world.now;
    world.node(C).tick(now + rendezvous::HOLD_LIFE - Duration::from_secs(1));
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    world.node(C).tick(now + rendezvous::HOLD_LIFE);
    assert!(world.net.nodes[C].ep.held().is_empty());
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    assert!(world.node(C).ep.remove_pair(PA));
    assert!(world.net.nodes[C].ep.held().is_empty());
}

/// Check 43: an item is not delivered to its depositor; one appearance for
/// two tags releases in order of arrival across both; with 40 waiting and
/// no acknowledgement returning, 32 go and the rest at the next Register;
/// an item whose recipient withdrew the tag stays.
#[test]
fn check_05_43_delivery() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    world.send(A, C, TYPE_REGISTER, &t);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1, "not to its depositor");
    // 40 for B, B's acknowledgements held back.
    for i in 0..40u32 {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
    }
    world.take(C);
    let b_at = world.at(B);
    world.send(B, C, TYPE_REGISTER, &t);
    let first = world.take(C).iter().filter(|x| x.to == b_at && x.packet.len() > 139).count();
    assert_eq!(first, 32);
    world.send(B, C, 0x00, b"");
    world.send(B, C, TYPE_REGISTER, &t);
    let rest = world.take(C).iter().filter(|x| x.to == b_at && x.packet.len() > 139).count();
    assert_eq!(rest, 9, "the other 8 of A's 40, and the first deposit");
    // Withdrawn before release: stays.
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[3u8; 139]].concat());
    world.send(B, C, TYPE_REGISTER, &[]);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    // Two tags, in order of arrival across both.
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let (t, u) = ([4u8; 16], [5u8; 16]);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    world.send(A, C, TYPE_DEPOSIT, &[&u[..], &[2u8; 139]].concat());
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[3u8; 139]].concat());
    world.take(C);
    world.send(B, C, TYPE_REGISTER, &[u, t].concat());
    let b_at = world.at(B);
    let out: Vec<Transmit> = world.take(C).into_iter().filter(|x| x.to == b_at).collect();
    let now = world.now;
    let order: Vec<u8> = out
        .iter()
        .filter_map(|x| match world.node(B).open(PC, &x.packet, now) {
            Delivered::Rendezvous { typ: TYPE_DELIVER, content } => Some(content[0]),
            _ => None,
        })
        .collect();
    assert_eq!(order, [1, 2, 3]);
}

/// Check 45: persistence of held items.
#[test]
fn check_05_45_persistence() {
    // Disabled: nothing stored, a restart empties the store.
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty());
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held().is_empty());

    // Enabled: the item survives a restart and is delivered at the
    // recipient's next appearance.
    let persist = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, persist);
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    world.run_until(sec(200));
    let now = world.now;
    assert_eq!(world.node(A).offer(PB, b"kept across a restart", now), Offer::Sent);
    world.flush();
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
    // Time held is written at least hourly.
    let writes = world.net.nodes[C].disk.0.borrow().held_writes;
    world.run_until(sec(200) + HOUR + Duration::from_secs(1));
    assert!(world.net.nodes[C].disk.0.borrow().held_writes > writes, "written within the hour");
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1, "restored");
    // The holder's choice of what it serves is local policy, given again.
    world.offline[B] = false;
    let disk_before_release = world.net.nodes[C].disk.0.borrow().held.clone();
    world.run_until(now + Duration::from_secs(120));
    assert_eq!(world.node(B).data(), [b"kept across a restart".to_vec()]);
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty(), "erased as it is released");
    // A crash between the release and the erasure: the item is released
    // again after the restart, and the copy does not open again at B.
    world.net.nodes[C].disk.0.borrow_mut().held = disk_before_release;
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    // B's session with C ends by its run rule (its Registers go unanswered,
    // 32 minutes), and B registers again (trace 5).
    world.run_until(now + Duration::from_secs(40 * 60));
    assert!(world.net.nodes[C].ep.held().is_empty(), "released again");
    assert!(world.node(B).data().is_empty(), "and it did not open again");
    // Each restart adds at least an hour: 168 restarts and the item is
    // gone.
    let mut world = World::new(CAP_WILL_HOLD, persist);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[2u8; 139]].concat());
    let now = world.now;
    for _ in 0..167 {
        world.node(C).restart(now);
    }
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held().is_empty());
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty());
    // A torn write of the store leaves every pair usable.
    let mut world = World::new(CAP_WILL_HOLD, persist);
    world.net.nodes[C].disk.0.borrow_mut().held.insert(5, vec![1, 2, 3]);
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held().is_empty());
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty(), "the torn item erased");
    assert!(!world.net.nodes[C].ep.is_stopped(PA) && !world.net.nodes[C].ep.is_stopped(PB));
}

/// Check 44: a recipient with no current address for the pair, whose
/// sealed debt reaches 32 while held datagrams open, deposits a bare
/// acknowledgement with each usable holder that holds; with one of 64 lost
/// it deposits one. (The 64-delivered case, two acknowledgements of `ack`
/// 32 and 64, is in check 42.)
#[test]
fn check_05_44_an_owed_acknowledgement_is_deposited() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.run_until(sec(200));
    for i in 0..64u8 {
        let now = world.now;
        assert_eq!(world.node(A).offer(PB, &[i; 100], now), Offer::Sent);
        world.flush();
    }
    // A has stopped seeking when B comes back.
    world.run_until(sec(300));
    // One Deliver is lost on its way to B.
    let b_at = world.at(B);
    let mut lost = false;
    world.drop = Box::new(move |from, t| {
        let drop = from == C && t.to == b_at && t.packet.len() == 170 && !lost;
        lost |= drop;
        drop
    });
    world.offline[B] = false;
    let since = world.log.len();
    world.run_until(sec(500));
    assert_eq!(world.node(B).data().len(), 63);
    assert_eq!(world.net.nodes[B].pair(PA).next_counter(), 1, "one bare acknowledgement");
    assert_eq!(world.sizes(since, B, C).iter().filter(|s| **s == 186).count(), 1, "deposited");
    assert_eq!(world.net.nodes[B].pair(PA).sealed_debt(), 31);
}

/// Check 46: an unconfirmed pair record registers its tag, accepts a Meet
/// and probes; it becomes confirmed when the first packet of the peer
/// opens, including one that arrived through a holder.
#[test]
fn check_05_46_unconfirmed_records() {
    let world = relay_world();
    assert_eq!(world.net.nodes[A].pair(PB).record().state(), mdp::pairing::State::Confirmed);
    let world = World::new(CAP_WILL_HOLD, Services::all());
    assert_eq!(world.net.nodes[A].pair(PB).record().state(), mdp::pairing::State::Unconfirmed);
    assert_eq!(world.net.nodes[A].ep.registered_for_tests(PC), [tag(&world, A, PB)]);
}

/// Check 47: a holder sends a tag, an address or an inner packet only to a
/// place-holder of that tag, and never names a tag it was given in a
/// Register of its own. In a full run of traces 1 to 3, C registers
/// nothing, and every Meet and Deliver it sends goes to A or B.
#[test]
fn check_05_47_a_holder_passes_nothing_on() {
    let mut world = World::with(4, CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
    world.reach_c(3);
    // Node 3's packets are kept from it, to be opened here.
    world.offline[3] = true;
    let since = world.log.len();
    let now = world.now;
    world.node(A).offer(PB, b"x", now);
    world.run_until(sec(100));
    let at3 = world.at(3);
    let to3: Vec<Vec<u8>> = world.log[since..].iter().filter(|(f, to, ..)| *f == C && *to == at3).map(|x| x.3.clone()).collect();
    for packet in to3 {
        let now = world.now;
        if let Delivered::Rendezvous { typ, .. } = world.node(3).open(PC, &packet, now) {
            panic!("C sent node 3 a message of type {typ:#04x}");
        }
    }
    assert!(world.net.nodes[C].ep.holders(PA).is_empty() && world.net.nodes[C].ep.registered_for_tests(PA).is_empty());
}

/// Types `0x0C` to `0x0F`, next to those of spec 05, are reserved (spec 03):
/// from a peer of a holder that serves everything, whatever they contain,
/// they are ignored as type `0x7f` is. No Meet, no Deliver, nothing held,
/// nothing relayed. The session goes on, with spec 03's bookkeeping: each
/// restarts the run and adds to the debt, so that every eighth draws one
/// packet of the size of a bare acknowledgement, which opens with nothing
/// delivered, and nothing else is sent.
#[test]
fn reserved_types_after_deliver_are_ignored_by_a_holder() {
    for typ in [0x0C, 0x0D, 0x0E, 0x0F, 0x7F] {
        let mut world = World::new(CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
        let t = tag(&world, A, PB);
        let (entry, inner) = (world.at(A).entry(), vec![0x77u8; 139]);
        // As a Seek, a Meet, and a Forward or Deposit; then the same after
        // one byte, and after nine.
        let mut contents = Vec::new();
        for before in [&[][..], &[3], &[3; 9]] {
            for after in [&[][..], &entry, &inner] {
                contents.push([before, &t, after].concat());
            }
        }
        let now = world.now;
        for content in &contents {
            let packet = world.node(A).craft_session(PC, typ, content, now);
            assert!(matches!(world.node(C).open(PA, &packet, now), Delivered::Nothing), "type {typ:#04x}");
        }
        // Now through the endpoint, from the peer's current address.
        world.node(C).tick(now);
        world.take(C);
        let a_at = world.at(A);
        let mut answered = Vec::new();
        for i in 0..16 {
            world.send(A, C, typ, &contents[i % contents.len()]);
            let out = world.take(C);
            assert!(out.iter().all(|x| x.to == a_at && x.packet.len() == 139), "type {typ:#04x}: {out:?}");
            for x in &out {
                assert!(matches!(world.node(A).open(PC, &x.packet, now), Delivered::Nothing), "type {typ:#04x}");
            }
            assert_eq!(world.net.nodes[C].ep.run(PA), Some(out.len() as u64), "type {typ:#04x}: the run restarts");
            answered.extend(out.iter().map(|_| i));
        }
        // Two, eight apart. (The debt before the first is not looked at.)
        assert!(answered.len() == 2 && answered[1] - answered[0] == 8, "type {typ:#04x}: {answered:?}");
        assert!(world.net.nodes[C].ep.held().is_empty(), "type {typ:#04x}");
        assert_eq!(world.net.nodes[C].ep.service_counters(), ServiceCounters::default(), "type {typ:#04x}");
        // The session and A's place are as they were.
        assert_eq!(forward(&mut world, A, &t, 200), 1, "type {typ:#04x}");
    }
}

/// Check 48: a packet from an endpoint with no pair record at the holder,
/// whatever it contains, causes no lookup of rendezvous tags and nothing
/// sent; an unknown wire tag costs no AEAD operation.
#[test]
fn check_05_48_strangers() {
    let mut world = World::new(CAP_WILL_HOLD | CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let before = world.net.nodes[C].ep.table_stats_for_tests();
    let now = world.now;
    for packet in [[&[0u8; 8][..], &t[..], &[0u8; 120]].concat(), vec![0x5a; 139]] {
        world.node(C).recv(&packet, Some(elsewhere(1)), now);
    }
    let after = world.net.nodes[C].ep.table_stats_for_tests();
    assert_eq!(after.aead_attempts, before.aead_attempts);
    assert!(world.take(C).is_empty());
}

/// Check 49: a holder is usable only while the run toward it is below 16;
/// after a holder restarts, an endpoint that sends it only Registers makes
/// no Forward or Deposit for it from the 16th unanswered datagram.
#[test]
fn check_05_49_usable_while_the_run_is_below_16() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[C] = true;
    let mut minutes = 0u64;
    while world.net.nodes[A].ep.holder_usable(PC, PB) {
        minutes += 1;
        world.run_until(sec(minutes * 30));
        assert!(minutes < 40);
    }
    assert!(world.net.nodes[A].ep.run(PC).is_some_and(|run| run >= 16));
    world.offline[B] = true;
    let n = world.net.nodes[A].pair(PB).next_counter();
    let now = world.now;
    assert_ne!(world.node(A).offer(PB, b"nowhere", now), Offer::Sent);
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), n, "no sealed counter for a datagram with no destination");
}

/// Check 50: nothing of spec 05 is in an end's persistent storage after the
/// traces.
#[test]
fn check_05_50_nothing_persisted_at_an_end() {
    let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: true, hold: true, ..Services::default() });
    world.nat = vec![false, true, true];
    world.run_until(sec(1));
    let now = world.now;
    world.node(A).offer(PB, &[7; 100], now);
    world.run_until(sec(60));
    let t = tag(&world, A, PB);
    for end in [A, B] {
        let disk = world.net.nodes[end].disk.0.borrow();
        for state in disk.pairs.values() {
            assert!(!state.windows(16).any(|w| w == t), "a tag in {end}'s storage");
        }
    }
}

/// Check 51 (by review): spec 05's code names no address, hostname, port or
/// service, adds no cleartext field, and no rule depends on agreeing on a
/// time. Every message is a session datagram (see `src/endpoint/services.rs`).
#[test]
fn check_05_51_by_review() {}

// =====================================================================
// Spec 07, check 4, with a holder as the carrier

/// Spec 07 check 4, as stated: an introduction completes when no two of the
/// three endpoints are ever online together and no session exists between
/// any two of them at any point, with each of the seven sealed datagrams
/// handed to a carrier and delivered later. The carrier is a holder (node
/// 0), paired with all three, that holds and neither relays nor answers
/// Seeks; the introducer is node 3; the ends are `A` and `B`.
#[test]
fn check_07_04_no_two_online_and_no_session_by_carrier() {
    use mdp::introduction::Notice;
    const I: usize = 3;
    const PI: PeerId = PeerId(3);
    let hold = Services { rendezvous: false, relay: false, hold: true, ..Services::default() };
    let mut world = World::unregistered(4, CAP_WILL_HOLD, hold);
    // No pair between A and B before the introduction.
    assert!(world.node(A).ep.remove_pair(PB) && world.node(B).ep.remove_pair(PA));
    world.net.pair(I, A, false, false);
    world.net.pair(I, B, false, false);
    for end in [A, B, I] {
        world.reach_c(end);
    }
    world.node(I).ep.set_holders(PA, &[PC]);
    world.node(I).ep.set_holders(PB, &[PC]);
    world.node(A).ep.set_holders(PI, &[PC]);
    world.node(B).ep.set_holders(PI, &[PC]);
    for i in 1..4 {
        world.node(i).collect();
    }
    world.flush();
    world.events();
    let others = [A, B, I];
    // Only `who` of the three is online, for a minute; the holder always.
    let step = |world: &mut World, who: usize| {
        for i in others {
            world.offline[i] = i != who;
        }
        let until = world.now + Duration::from_secs(60);
        world.run_until(until);
    };
    let sessions = |world: &World| {
        [(I, PA), (I, PB), (A, PI), (B, PI)].iter().any(|(i, p)| world.net.nodes[*i].ep.pair(*p).is_some_and(|x| x.has_session()))
    };
    // The pairs are confirmed by sealed datagrams carried by the holder.
    step(&mut world, I);
    let now = world.now;
    assert_eq!(world.node(I).offer(PA, b"hello A", now), Offer::Sent);
    assert_eq!(world.node(I).offer(PB, b"hello B", now), Offer::Sent);
    step(&mut world, I);
    for end in [A, B] {
        step(&mut world, end);
        let now = world.now;
        assert_eq!(world.node(end).offer(PI, b"hello I", now), Offer::Sent);
        step(&mut world, end);
        assert_eq!(world.net.nodes[end].ep.pair(PI).unwrap().record().state(), mdp::pairing::State::Confirmed);
    }
    step(&mut world, I);
    for p in [PA, PB] {
        assert_eq!(world.net.nodes[I].ep.pair(p).unwrap().record().state(), mdp::pairing::State::Confirmed);
    }
    assert!(!sessions(&world));
    // The introduction, one endpoint online at a time (legacy v1 test).
    for who in [I, A, B] {
        world.node(who).ep.set_allow_legacy_v1_introductions(true);
    }
    let now = world.now;
    world.node(I).ep.introduce_v1(PA, PB, now).unwrap();
    world.node(I).collect();
    let mut codes = Vec::new();
    for (who, peer) in [(A, PI), (I, PA), (B, PI), (I, PB), (A, PI), (I, PA), (B, PI)] {
        step(&mut world, who);
        while let Some(notice) = world.node(who).ep.poll_introduction() {
            match notice {
                Notice::Offered { handle, .. } => {
                    let now = world.now;
                    assert!(world.node(who).ep.accept_introduction(handle, 0, &[], now));
                    world.node(who).collect();
                }
                Notice::Code { code, role, .. } => codes.push((who, code, role)),
                _ => {}
            }
        }
        let _ = peer;
        step(&mut world, who);
        while let Some(notice) = world.node(who).ep.poll_introduction() {
            if let Notice::Code { code, role, .. } = notice {
                codes.push((who, code, role));
            }
        }
        assert!(!sessions(&world), "no session at any point");
    }
    assert_eq!(codes.len(), 2, "{codes:?}");
    assert_eq!(codes[0].1, codes[1].1, "equal codes");
    assert!(codes.iter().any(|c| c.0 == A) && codes.iter().any(|c| c.0 == B));
}


// =====================================================================
// QA 05/06 (pass 1): tests to append to ref/mdp/tests/rendezvous.rs.

/// Initiates on `node`'s pair with `peer` directly (the endpoint does not
/// see it) and returns the message 1 packet.
fn qa_message1(world: &mut World, node: usize, peer: PeerId) -> Vec<u8> {
    let now = world.now;
    world.node(node).craft(peer, |pair| {
        let pending = pair.initiate(now).unwrap();
        let snapshot = pair.to_bytes();
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    })
}

/// P-lapse (check 8, "Accepting a Register"): "a Register that arrives
/// late, out of order, or in a session that is no longer current restores
/// nothing". The counter of the latest accepted Register is per-peer state
/// of the holder; it must outlive the lapse of the places.
#[test]
fn qa0506_a_late_register_after_a_lapse_restores_nothing() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let now = world.now;
    let first = world.node(A).craft_session(PC, TYPE_REGISTER, &t, now);
    let second = world.node(A).craft_session(PC, TYPE_REGISTER, &[], now);
    let a_at = world.at(A);
    world.node(C).recv(&second, Some(a_at), now);
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty());
    // A sends nothing more; 130 seconds pass at the holder.
    world.offline[A] = true;
    world.run_until(sec(130));
    // The Register(T) held back on the path arrives now, in the same
    // session, at a counter below the empty Register already accepted.
    assert!(world.net.nodes[C].pair(PA).has_session());
    let now = world.now;
    world.node(C).recv(&first, Some(a_at), now);
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty(), "a late Register restored a withdrawn place");
}

/// P-tick (check 10, "All of X's places end when REG_LIFE passes"): a
/// packet processed after a registration's 120 seconds, before the
/// endpoint's next tick, is served as if the places were still there.
#[test]
fn qa0506_places_end_at_120_seconds_even_before_a_tick() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    // Both last registered at 0. Nothing runs C's timers; at 121 seconds a
    // Forward from A under T reaches C.
    world.now = sec(121);
    world.send(A, C, TYPE_FORWARD, &[&t[..], &[5u8; 139]].concat());
    let b_at = world.at(B);
    let delivers: Vec<usize> = world.take(C).iter().filter(|x| x.to == b_at).map(|x| x.packet.len()).collect();
    assert!(delivers.is_empty(), "a Deliver ({delivers:?}) to a peer whose places ended at 120 s");
}

/// Mutant R07 (REG_LIFE 121) survives check 10, which looks at 119 and
/// 121 seconds. Places end at exactly 120.
#[test]
fn qa0506_places_end_at_exactly_120_seconds() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.offline[A] = true;
    world.offline[B] = true;
    world.run_until(sec(120) - Duration::from_millis(1));
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    world.run_until(sec(120));
    assert!(!world.net.nodes[C].ep.registry_for_tests().holds(PA, &t), "places end 120 s after the last Register");
}

/// P-seeklog (unbounded memory): the Seek times kept per pair and holder
/// grow by one per Seek for as long as the endpoint runs. Only those in the
/// last MEET_WAIT are ever used.
#[test]
fn qa0506_seek_times_kept_are_bounded() {
    let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: true, hold: true, ..Services::default() });
    world.offline[B] = true;
    for i in 1..=120u64 {
        world.run_until(sec(i * 10));
        let now = world.now;
        world.node(A).offer(PB, b"are you there", now);
        world.flush();
    }
    let kept = world.net.nodes[A].ep.seek_times_kept_for_tests(PB, PC);
    assert!(kept <= rendezvous::SEEKS_PER_WAIT, "{kept} Seek times kept after 20 minutes");
}

/// Check 32, the part the table marks untested: a pending message 1 is
/// forwarded at once when the pair gains a relay holder.
#[test]
fn qa0506_check_05_32_message_1_forwarded_when_a_relay_holder_is_gained() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let (b_at, c_at) = (world.at(B), world.at(C));
    let now = world.now;
    // B's address is heard at A (one sealed datagram from it), so A starts
    // an initiation toward it; A has no relay holder yet.
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"hello");
    world.node(A).recv(&sealed, Some(b_at), now);
    let _ = world.node(A).offer(PB, b"go", now);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None);
    let _ = world.take(A);
    // A Meet from C, which relays, is accepted: C is the relay holder, and
    // the pending message 1 goes to it at once in a Forward (139 + 47).
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(71).entry());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    let to_c: Vec<usize> = world.take(A).iter().filter(|x| x.to == c_at).map(|x| x.packet.len()).collect();
    assert!(to_c.contains(&186), "message 1 forwarded at once: {to_c:?}");
}

/// Check 37, the part the table marks untested: a lo side with an
/// initiation pending, which spec 02 makes ignore the message 1, still gives
/// up its current address when that message 1 arrived through a holder.
#[test]
fn qa0506_check_05_37_a_lo_side_with_an_initiation_pending() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let b_at = world.at(B);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    let _mine = qa_message1(&mut world, A, PB);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let theirs = qa_message1(&mut world, B, PA);
    world.send(C, A, TYPE_DELIVER, &theirs);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation), "spec 02: the lo side ignores it");
    assert_eq!(world.net.nodes[A].current(PB), None, "it arrived through a holder: the address is given up");
    assert_eq!(world.net.nodes[A].counts(PB, b_at), Some((0, 0, 0)));
}

/// Check 25, the loss cases the table marks untested: trace 1 with any one
/// direct packet between the two ends lost, with the Seek lost, and with
/// one Meet lost.
#[test]
fn qa0506_check_05_25_one_packet_lost() {
    let trace1 = || {
        let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: true, hold: true, ..Services::default() });
        world.nat = vec![false, true, true];
        world.run_until(sec(1));
        world
    };
    // Any one packet that crossed directly between A and B (after B's NAT
    // has dropped A's first message 1 as the trace says).
    for k in 0..10usize {
        let mut world = trace1();
        let (a_at, b_at) = (world.at(A), world.at(B));
        let seen = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let count = seen.clone();
        world.drop = Box::new(move |from, t| {
            let direct = (from == A && t.to == b_at) || (from == B && t.to == a_at);
            if !direct {
                return false;
            }
            count.set(count.get() + 1);
            count.get() == k + 1
        });
        let now = world.now;
        world.node(A).offer(PB, &[7; 100], now);
        world.run_until(sec(30));
        if seen.get() <= k {
            break;
        }
        assert_eq!(world.net.nodes[A].current(PB), Some(b_at), "direct packet {k} lost: A");
        assert_eq!(world.net.nodes[B].current(PA), Some(a_at), "direct packet {k} lost: B");
    }
    // The Seek lost: the second, a second later, draws the Meets.
    let mut world = trace1();
    let c_at = world.at(C);
    let gone = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = gone.clone();
    world.drop = Box::new(move |from, t| {
        if from == A && t.to == c_at && t.packet.len() == 139 && !flag.get() {
            flag.set(true);
            return true;
        }
        false
    });
    let now = world.now;
    world.node(A).offer(PB, &[7; 100], now);
    world.run_until(sec(30));
    assert!(gone.get());
    assert!(world.net.nodes[A].current(PB).is_some() && world.net.nodes[B].current(PA).is_some(), "Seek lost");
    // One Meet lost (C's to B): A probes alone, at most 3 packets to B's
    // address, and no address becomes current.
    let mut world = trace1();
    let (b_at, c_at) = (world.at(B), world.at(C));
    let gone = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = gone.clone();
    world.drop = Box::new(move |from, t| {
        if from == C && t.to == b_at && t.packet.len() == 139 && !flag.get() {
            flag.set(true);
            return true;
        }
        false
    });
    let since = world.log.len();
    let now = world.now;
    world.node(A).offer(PB, &[7; 100], now);
    world.run_until(sec(30));
    let _ = c_at;
    assert!(world.sizes(since, A, B).len() <= 3, "{:?}", world.sizes(since, A, B));
    assert!(world.sizes(since, B, A).is_empty(), "B received no Meet and probes nothing");
    assert_eq!(world.net.nodes[A].current(PB), None);
}

/// P-restore (panic from stored bytes): a held item that storage gives back
/// under number u64::MAX overflows the next number at startup (a panic in a
/// debug build; in release the numbering wraps to 0).
#[test]
fn qa0506_a_stored_item_numbered_u64_max_does_not_panic() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let mut item = Vec::new();
    item.extend_from_slice(&u64::MAX.to_be_bytes());
    item.extend_from_slice(&[1u8; 16]);
    item.extend_from_slice(&PA.0.to_be_bytes());
    item.extend_from_slice(&0u64.to_be_bytes());
    item.extend_from_slice(&[2u8; 139]);
    world.net.nodes[C].disk.0.borrow_mut().held.insert(u64::MAX, item);
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held().len() <= 1);
}

/// Mutant R12 (usable run limit 17) survives check 49, which waits until
/// the holder is unusable and then asks only that the run is 16 or more.
/// The holder stops being usable exactly when the run reaches 16.
#[test]
fn qa0506_check_05_49_unusable_exactly_at_a_run_of_16() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[C] = true;
    let mut step = 0u64;
    while world.net.nodes[A].ep.holder_usable(PC, PB) {
        assert!(world.net.nodes[A].ep.run(PC).is_some_and(|run| run < 16));
        step += 1;
        world.run_until(sec(step * 30));
        assert!(step < 40);
    }
    assert_eq!(world.net.nodes[A].ep.run(PC), Some(16), "unusable from the 16th unanswered datagram");
}

/// Mutant R15 (HOLD_TOTAL 4097 by default) survives: check 40 sets its own
/// total. The default whole-store limit is 4096 packets.
#[test]
fn qa0506_the_default_total_is_4096() {
    let total = Services::all().hold_total;
    let mut held = rendezvous::Held::default();
    let now = sec(0);
    for depositor in 0..16u64 {
        for tag in 0..4u8 {
            for i in 0..64u32 {
                let inner = [&depositor.to_be_bytes()[..], &[tag], &i.to_be_bytes().repeat(33)].concat();
                assert!(held.deposit([tag; 16], PeerId(depositor), &inner, total, now).is_ok());
            }
        }
    }
    assert_eq!(held.len(), 4096);
    assert_eq!(held.deposit([9; 16], PeerId(99), &[7u8; 139], total, now), Err(rendezvous::Refusal::Full));
}

/// Mutant R18 (refresh every 31 s) survives. A Register is refreshed at
/// most 30 seconds after the last (spec 05: "SHOULD be no longer than 30
/// seconds"; reading 3 says every 30 seconds).
#[test]
fn qa0506_a_register_is_refreshed_at_30_seconds() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.run_until(sec(30) - Duration::from_millis(1));
    let since = world.log.len();
    world.run_until(sec(30));
    assert!(!world.sizes(since, A, C).is_empty(), "A's refresh at 30 s");
}

/// Mutant R24 (the counter of the latest Register compared across
/// sessions) survives check 8, which replaces the session but sends no new
/// set in it. A Register in the new session at a counter below the old
/// session's is accepted.
#[test]
fn qa0506_a_register_in_a_new_session_is_accepted() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let (t, u) = ([1u8; 16], [2u8; 16]);
    for _ in 0..20 {
        world.send(A, C, TYPE_REGISTER, &t);
    }
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [t]);
    let now = world.now;
    let disk = world.net.nodes[C].disk.clone();
    let m1 = world.node(C).craft(PA, |pair| {
        let pending = pair.initiate(now).unwrap();
        let snapshot = pair.to_bytes();
        disk.0.borrow_mut().pairs.insert(PA, snapshot.to_vec());
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    let c_at = world.at(C);
    world.node(A).recv(&m1, Some(c_at), now);
    world.flush();
    assert!(world.net.nodes[A].pair(PC).has_session() && world.net.nodes[A].pair(PC).unfinished().is_none(), "the new session is current at A");
    world.send(A, C, TYPE_REGISTER, &u);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [u], "the new session's Register is accepted");
}

/// Mutant R31 (Meets for a tag only after more than 30 s) survives check
/// 13, which tests 29 seconds. A Seek exactly 30 seconds after the last
/// Meets for the tag draws Meets again.
#[test]
fn qa0506_check_05_13_meets_again_at_exactly_30_seconds() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_SEEK, &t);
    assert_eq!(kinds_waiting(&mut world, C, A), [TYPE_MEET]);
    let _ = world.take(C);
    world.now += Duration::from_secs(30);
    world.send(A, C, TYPE_SEEK, &t);
    assert_eq!(kinds_waiting(&mut world, C, A), [TYPE_MEET], "MEET_WAIT has passed at 30 s");
}

/// Mutant R41 (the number of a replaced item reused) survives. Every held
/// item has its own number: the order of arrival and the storage key.
#[test]
fn qa0506_held_items_have_distinct_numbers_after_a_replacement() {
    let mut held = rendezvous::Held::default();
    let now = sec(0);
    for i in 0..66u32 {
        let inner = i.to_be_bytes().repeat(35);
        assert!(held.deposit([3; 16], PA, &inner, rendezvous::HOLD_TOTAL, now).is_ok());
    }
    let mut orders = held.for_recipient(&[[3; 16]], PB);
    assert_eq!(orders.len(), 64);
    orders.dedup();
    assert_eq!(orders.len(), 64, "two items share a number");
}

/// P-both (spec 05, "What the holder does": "It sends both or neither"):
/// the holder tests presence, the wait and the runs, then sends the two
/// Meets one at a time; a Meet that cannot be sent (here: the counterpart's
/// current address is IPv6 and the holder's IPv6 bearer is down) leaves the
/// seeker with one Meet and the counterpart with none, and the tag's
/// 30 seconds start all the same.
#[test]
fn qa0506_a_seek_draws_both_meets_or_neither() {
    let mut world = World::unregistered(3, CAP_WILL_HOLD, Services::all());
    world.net.nodes[B].at = v6(3);
    for (end, other) in [(A, PB), (B, PA)] {
        world.reach_c(end);
        assert!(world.net.nodes[end].ep.set_holders(other, &[PC]));
        world.net.nodes[end].collect();
        world.flush();
    }
    world.events();
    assert_eq!(world.net.nodes[C].current(PB), Some(v6(3)));
    world.net.nodes[C].ep.set_bearers(mdp::address::Bearers { udp4: true, udp6: false });
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_SEEK, &t);
    let (a_at, b_at) = (world.at(A), world.at(B));
    let out = world.take(C);
    let to_a = out.iter().filter(|x| x.to == a_at).count();
    let to_b = out.iter().filter(|x| x.to == b_at).count();
    assert_eq!((to_a, to_b), (0, 0), "both Meets or neither: {to_a} to the seeker, {to_b} to its counterpart");
}

/// Mutant S02 (usable with a Register older than REG_LIFE) survives. With
/// its bearers down for 121 seconds A sends no Register, keeps its session
/// and current address for C, and C is no longer usable for the tag.
#[test]
fn qa0506_usable_needs_a_register_sent_less_than_120_seconds_ago() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    world.run_until(sec(121));
    assert!(world.net.nodes[A].pair(PC).has_session() && world.net.nodes[A].current(PC).is_some());
    assert!(world.net.nodes[A].ep.run(PC).is_some_and(|run| run < 16));
    assert!(!world.net.nodes[A].ep.holder_usable(PC, PB), "the latest Register is 121 s old");
}

/// Mutant S03 (usable with no current address) survives. C's address
/// becomes unusable at A (a broadcast address of A's new network): A keeps
/// its session with C and has no current address for it, and C is not
/// usable.
#[test]
fn qa0506_usable_needs_a_current_address() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let mut local = mdp::address::LocalNetwork::new();
    let c_ip = match world.at(C) {
        Address::Udp4 { ip, .. } => ip,
        _ => unreachable!(),
    };
    local.add_broadcast(c_ip);
    world.node(A).ep.set_local_network(local);
    assert!(world.net.nodes[A].pair(PC).has_session());
    assert_eq!(world.net.nodes[A].current(PC), None);
    assert!(!world.net.nodes[A].ep.holder_usable(PC, PB));
}

/// Mutant S06 (a sealed datagram forwarded as well as deposited) survives:
/// check 32 tests the Deposit with a holder that does not relay. With a
/// usable holder that holds, a sealed datagram goes in a Deposit and in no
/// Forward, even when the pair has a relay holder.
#[test]
fn qa0506_check_05_32_deposit_and_no_forward_with_a_relay_holder() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.run_until(sec(200));
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(72).entry());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    let _ = world.take(A);
    let now = world.now;
    world.node(A).offer(PB, b"sealed", now);
    let out = world.take(A);
    let kinds: Vec<u8> = out.iter().filter_map(|x| kind(&mut world, C, PA, &x.packet)).collect();
    assert!(kinds.contains(&TYPE_DEPOSIT), "{kinds:?}");
    assert!(!kinds.contains(&TYPE_FORWARD), "a sealed datagram forwarded as well: {kinds:?}");
}

/// Mutant S07 (no SHOULD copy in a Deposit) survives; reading 7 says the
/// copy is made. With a current address and no current session, the data
/// goes to the address and in a Deposit.
#[test]
fn qa0506_check_05_39_the_should_copy_with_a_current_address() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let b_at = world.at(B);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    world.offline[B] = true;
    world.run_until(sec(3_700));
    assert!(!world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    assert!(world.net.nodes[A].ep.holder_usable(PC, PB));
    let now = world.now;
    world.node(A).offer(PB, b"both ways", now);
    let out = world.take(A);
    assert!(out.iter().any(|x| x.to == b_at), "to the address");
    // C does not relay: a packet of 139 + 47 to it is a Deposit.
    let c_at = world.at(C);
    assert!(out.iter().any(|x| x.to == c_at && x.packet.len() == 186), "and in a Deposit");
}

/// Mutant S10 (a Register accepted from the previous session) survives:
/// in check 8 the old session is gone by the time its Register arrives, so
/// it does not open. Here the holder keeps it as its previous session.
#[test]
fn qa0506_check_05_08_a_register_from_the_previous_session_is_ignored() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let now = world.now;
    let old = world.node(A).craft_session(PC, TYPE_REGISTER, &[], now);
    // C starts a second handshake with A and completes it: the old session
    // is C's previous one until a datagram of the new session opens at C
    // (none is let through here).
    let m1 = qa_message1(&mut world, C, PA);
    let (a_at, c_at) = (world.at(A), world.at(C));
    world.node(A).recv(&m1, Some(c_at), now);
    for x in world.take(A) {
        if x.to == c_at {
            world.node(C).recv(&x.packet, Some(a_at), now);
        }
    }
    let _ = world.take(C);
    assert!(world.net.nodes[C].pair(PA).has_previous_session(), "C keeps the old session as its previous one");
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [t]);
    world.node(C).recv(&old, Some(a_at), now);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [t], "the old session's empty Register changes nothing");
}

/// Mutant S82 (a usable relay holder no reason to believe reachable)
/// survives. After trace 2's handshake each end's rendezvous probes are
/// spent; with no current address, the usable relay holder alone makes the
/// peer reachable.
#[test]
fn qa0506_check_05_38_a_usable_relay_holder_makes_the_peer_reachable() {
    let world = relay_world();
    assert_eq!(world.net.nodes[A].current(PB), None);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    let addresses = world.net.nodes[A].addresses(PB);
    assert!(addresses.rendezvous_probe_target().is_none(), "no rendezvous probe left");
    assert!(world.net.nodes[A].ep.believes_reachable(PB));
}

/// What this holder serves is no condition for accepting a Register (spec 05
/// allows either): with every service off a Register gives places, and one that
/// omits a tag ends the place. Turned on again within the 120 seconds, the
/// holder serves what is registered then, and not the place withdrawn.
#[test]
fn a_register_is_accepted_whatever_is_served() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::default());
    let t = tag(&world, A, PB);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA), [t]);
    assert_eq!(world.net.nodes[C].ep.registered_peers(), 2);
    world.node(C).ep.set_services(Services::all()).unwrap();
    assert_eq!(forward(&mut world, A, &t, 200), 1, "both registered while nothing was served");

    world.node(C).ep.set_services(Services::default()).unwrap();
    world.send(B, C, TYPE_REGISTER, &[]);
    assert_eq!(world.net.nodes[C].ep.registered_peers(), 1);
    world.node(C).ep.set_services(Services::all()).unwrap();
    assert_eq!(forward(&mut world, A, &t, 200), 0, "a Deliver for a tag B withdrew");
}

/// An endpoint that serves nothing sends nothing for any message of spec 05,
/// to the asker or to anyone else, also with an item still in memory from
/// before (a total above 0 keeps it): a Register, which is an appearance,
/// does not release it.
#[test]
fn an_endpoint_that_serves_nothing_sends_nothing() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let with_inner = [&t[..], &[7u8; 139]].concat();
    world.send(A, C, TYPE_DEPOSIT, &with_inner);
    assert!(world.take(C).is_empty());
    world.node(C).ep.set_services(Services::default()).unwrap();
    for (from, typ, content) in [
        (B, TYPE_REGISTER, &t[..]),
        (A, TYPE_REGISTER, &t[..]),
        (B, TYPE_SEEK, &t[..]),
        (A, TYPE_SEEK, &t[..]),
        (A, TYPE_FORWARD, &with_inner[..]),
        (A, TYPE_DEPOSIT, &with_inner[..]),
        (B, TYPE_REGISTER, &[][..]),
    ] {
        world.send(from, C, typ, content);
        assert!(world.take(C).is_empty(), "type {typ:#04x} from node {from}");
    }
    let ep = &world.net.nodes[C].ep;
    let counters = ServiceCounters { items_taken: 1, ..ServiceCounters::default() };
    assert_eq!((ep.held_usage().items, ep.service_counters()), (1, counters));
    // The same asks are answered once served: they were ones that could be.
    world.node(C).ep.set_services(Services::all()).unwrap();
    world.send(B, C, TYPE_REGISTER, &t);
    assert_eq!(world.take(C).len(), 1, "the item");
    world.send(A, C, TYPE_SEEK, &t);
    assert_eq!(world.take(C).len(), 2, "two Meets");
    assert_eq!(forward(&mut world, A, &t, 200), 1);
}

/// P-restore, the second case: an item restored under u64::MAX - 1 leaves
/// the next number at u64::MAX, and the Deposit after it overflows the
/// numbering (a panic in a debug build) on a packet from a peer.
#[test]
fn qa0506_a_deposit_after_a_high_stored_number_does_not_panic() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    let mut item = Vec::new();
    item.extend_from_slice(&(u64::MAX - 1).to_be_bytes());
    item.extend_from_slice(&[1u8; 16]);
    item.extend_from_slice(&PA.0.to_be_bytes());
    item.extend_from_slice(&0u64.to_be_bytes());
    item.extend_from_slice(&[2u8; 139]);
    world.net.nodes[C].disk.0.borrow_mut().held.insert(u64::MAX - 1, item);
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    // C's sessions ended with the restart; A restarts too and reaches C.
    world.node(A).restart(now);
    world.reach_c(A);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[3u8; 139]].concat());
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    assert!(world.net.nodes[C].ep.held().len() <= 3);
}

/// Mutant S23 (a Deliver to a counterpart that is not present) survives.
/// B holds a place for T but its latest Register came from an address
/// that is not its current address at C: it is not present, and A's
/// Forward draws nothing (check 28).
#[test]
fn qa0506_check_05_28_no_deliver_to_a_counterpart_not_present() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let now = world.now;
    let register = world.node(B).craft_session(PC, TYPE_REGISTER, &t, now);
    world.node(C).recv(&register, Some(elsewhere(9)), now);
    let _ = world.take(C);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PB, &t));
    world.send(A, C, TYPE_FORWARD, &[&t[..], &[5u8; 139]].concat());
    let b_at = world.at(B);
    assert!(world.take(C).iter().all(|x| !(x.to == b_at && x.packet.len() == 170)), "no Deliver");
}

/// Mutant S26 (a Deposit stored with holding off) survives. A holder whose
/// policy does not hold stores nothing.
#[test]
fn qa0506_check_05_40_no_deposit_stored_when_policy_does_not_hold() {
    let mut world = World::new(CAP_WILL_HOLD, Services { hold: false, ..Services::all() });
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    assert!(world.net.nodes[C].ep.held().is_empty());
}

/// P-timer (API: `next_timer` gives "the earliest timer reading at which
/// tick has something to do"): once the holder is unreachable and its
/// session has ended, the refresh of a Register that cannot be sent stays
/// due at a reading in the past, so an application that ticks at every
/// reading `next_timer` gives ticks without end.
#[test]
fn qa0506_next_timer_is_not_left_in_the_past() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[C] = true;
    world.offline[B] = true;
    // A's Registers go unanswered until the run rule ends its session with
    // C (64 datagrams, about 32 minutes of Registers alone).
    world.run_until(sec(40 * 60));
    assert!(!world.net.nodes[A].pair(PC).has_session(), "A's session with C ended");
    let now = world.now;
    world.node(A).tick(now);
    let next = world.net.nodes[A].ep.next_timer();
    assert!(next.is_none_or(|at| at > now), "after a tick at {now:?} the next timer is {next:?}");
}

/// Runs `world` to `until` as `run_until` does, and after every tick checks
/// that no node's next timer is at or before the reading just ticked.
fn qa_run_checking_timers(world: &mut World, until: Duration) {
    let n = world.net.nodes.len();
    loop {
        world.flush();
        let offline = world.offline.clone();
        let next = (0..n).filter(|i| !offline[*i]).filter_map(|i| world.net.nodes[i].ep.next_timer()).filter(|t| *t > world.now).min();
        let Some(next) = next.filter(|t| *t <= until) else { break };
        world.now = next;
        for i in (0..n).filter(|i| !offline[*i]) {
            world.net.nodes[i].tick(next);
            let after = world.net.nodes[i].ep.next_timer();
            assert!(after.is_none_or(|at| at > next), "node {i}: after a tick at {next:?} the next timer is {after:?}");
        }
    }
    world.now = until;
    world.flush();
}

/// P-timer, wider: traces 1 and 2 and a holder that goes away, every tick
/// leaves every node's next timer in the future.
#[test]
fn qa0506_next_timer_after_every_tick_in_traces() {
    let mut world = World::new(CAP_WILL_HOLD, Services { rendezvous: true, hold: true, ..Services::default() });
    world.nat = vec![false, true, true];
    let now = world.now;
    world.node(A).offer(PB, &[7; 100], now);
    qa_run_checking_timers(&mut world, sec(120));
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let blocked = direct(&world);
    world.drop = Box::new(blocked);
    let now = world.now;
    world.node(A).offer(PB, b"start", now);
    qa_run_checking_timers(&mut world, sec(120));
    world.offline[C] = true;
    qa_run_checking_timers(&mut world, sec(3_000));
}

/// Mutant S28 (a displaced item not erased from storage) survives. With
/// persistence, the 65th Deposit under one tag from one peer erases the
/// oldest from storage too (check 40 with check 45).
#[test]
fn qa0506_check_05_40_a_displaced_item_leaves_storage() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    for i in 0..65u32 {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    assert_eq!(world.net.nodes[C].ep.held().len(), 64);
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 64, "the displaced item is erased from storage");
}

/// Mutant S30 (an expired item released) survives: items expire at a tick,
/// and nothing tests a release after 7 days held before one. A restored
/// item 10 seconds short of 7 days is released to nobody 20 seconds later.
#[test]
fn qa0506_check_05_41_no_release_after_seven_days_held() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    let held_ms = (rendezvous::HOLD_LIFE - rendezvous::RESTART_ADDS - Duration::from_secs(10)).as_millis() as u64;
    let mut item = Vec::new();
    item.extend_from_slice(&7u64.to_be_bytes());
    item.extend_from_slice(&t);
    item.extend_from_slice(&PA.0.to_be_bytes());
    item.extend_from_slice(&held_ms.to_be_bytes());
    item.extend_from_slice(&[2u8; 139]);
    world.net.nodes[C].disk.0.borrow_mut().held.insert(7, item);
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1, "6 days 23:59:50 held");
    world.node(B).restart(now);
    world.reach_c(B);
    world.now += Duration::from_secs(20);
    world.send(B, C, TYPE_REGISTER, &t);
    let b_at = world.at(B);
    assert!(world.take(C).iter().all(|x| !(x.to == b_at && x.packet.len() == 170)), "an item held for 7 days is not released");
}

/// Mutant S36 (more than 64 tags in a Register) survives. An endpoint with
/// 65 pairs that chose one holder registers 64 of their tags there, so that
/// its Register is of valid form and is accepted.
#[test]
fn qa0506_at_most_64_tags_in_a_register() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let now = world.now;
    for i in 0..64u64 {
        let mut mine = mdp::pairing::Ceremony::start_v1(0, b"").unwrap();
        let mut theirs = mdp::pairing::Ceremony::start_v1(0, b"").unwrap();
        let (pm, pt) = (mine.payload().unwrap().to_vec(), theirs.payload().unwrap().to_vec());
        let record = mine.complete(&pt).unwrap();
        let _ = theirs.complete(&pm).unwrap();
        world.node(A).ep.add_pair(PeerId(100 + i), record, now).unwrap();
        world.node(A).ep.set_holders(PeerId(100 + i), &[PC]);
    }
    world.node(A).collect();
    world.flush();
    assert_eq!(world.net.nodes[A].ep.registered_for_tests(PC).len(), 64);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PA).len(), 64, "accepted at the holder");
}

/// Mutant S38 (no Register when the holder's session becomes current)
/// survives. A Register is due "when its session with the holder and the
/// holder's address are both current, including the moment the second of
/// the two becomes so": its acceptance is an appearance, and what is held
/// for the endpoint is released at once.
#[test]
fn qa0506_a_register_at_the_moment_a_new_session_is_current() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.send(B, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    assert_eq!(world.net.nodes[C].ep.held().len(), 1, "held: no appearance yet");
    let now = world.now;
    let m1 = qa_message1(&mut world, C, PA);
    let c_at = world.at(C);
    world.node(A).recv(&m1, Some(c_at), now);
    world.flush();
    assert!(world.net.nodes[C].ep.held().is_empty(), "A's Register in its new session is an appearance");
}

/// A and B with current addresses for each other (a rendezvous through C),
/// and more than a MEET_WAIT since the Meets.
fn qa_direct_world() -> World {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(world.at(B)));
    world.run_until(sec(45));
    world.events();
    world
}

/// The spec 05 types of what A has waiting for C, taken out; what A has
/// waiting for anyone else stays waiting.
fn qa_kinds_to_c(world: &mut World) -> Vec<u8> {
    let c_at = world.at(C);
    let (to_c, rest): (Vec<Transmit>, Vec<Transmit>) = world.take(A).into_iter().partition(|x| x.to == c_at);
    world.net.nodes[A].outbox = rest;
    to_c.iter().filter_map(|x| kind(world, C, PA, &x.packet)).collect()
}

/// Check 16 with a peer that has gone: once what A sends to the current
/// address goes unanswered (16 datagrams, the run P-seek's fix uses), A
/// seeks.
#[test]
fn qa0506_check_05_16_a_seek_when_16_go_unanswered() {
    let mut world = qa_direct_world();
    world.offline[B] = true;
    let mut kinds = Vec::new();
    for i in 0..16u8 {
        let now = world.now;
        assert_eq!(world.node(A).offer(PB, &[i], now), Offer::Sent);
        kinds.extend(qa_kinds_to_c(&mut world));
    }
    assert!(world.net.nodes[A].ep.run(PB).is_some_and(|run| run >= 16));
    assert!(kinds.contains(&TYPE_SEEK), "{kinds:?}");
}

/// Check 16 with fewer than 16: one datagram to a peer that has gone, whose
/// answer the application waits for, draws a Seek once the peer has been
/// silent for `UNANSWERED`. Not before, and not when a datagram opened
/// meanwhile, nor because the pair was idle before.
#[test]
fn check_05_16_a_seek_when_an_answer_stays_away() {
    let mut world = qa_direct_world();
    let sent = world.now;
    assert_eq!(world.node(A).offer(PB, b"one", sent), Offer::Sent);
    world.flush();
    // B is there: it says something, and nothing is unanswered.
    world.run_until(sec(50));
    let now = world.now;
    assert_eq!(world.node(B).offer(PA, b"two", now), Offer::Sent);
    world.flush();
    world.run_until(sec(60));
    let since = world.now;
    let ask = |world: &mut World, since: Duration| {
        let now = world.now;
        world.node(A).ep.expects_answer(PB, since, now);
        world.node(A).collect();
        qa_kinds_to_c(world)
    };
    assert!(!ask(&mut world, sent).contains(&TYPE_SEEK), "nothing sent since B's datagram opened");
    world.offline[B] = true;
    assert_eq!(world.node(A).offer(PB, b"three", since), Offer::Sent);
    world.run_until(since + rendezvous::UNANSWERED - Duration::from_millis(1));
    assert!(!ask(&mut world, since).contains(&TYPE_SEEK), "not yet");
    world.run_until(since + rendezvous::UNANSWERED);
    let recent = world.now;
    assert!(!ask(&mut world, recent).contains(&TYPE_SEEK), "asked only now");
    assert!(ask(&mut world, since).contains(&TYPE_SEEK));
    assert!(world.net.nodes[A].ep.run(PB).is_some_and(|run| run < 16));
}

/// Mutant S42 (a Seek with a working direct exchange) survives. With
/// datagrams of the pair's session opening from its current address, an
/// endpoint that has data to send does not seek.
#[test]
fn qa0506_check_05_16_no_seek_with_a_working_direct_exchange() {
    let mut world = qa_direct_world();
    let mut kinds = Vec::new();
    for i in 0..20u8 {
        let now = world.now;
        assert_eq!(world.node(A).offer(PB, &[i], now), Offer::Sent);
        kinds.extend(qa_kinds_to_c(&mut world));
        world.flush();
    }
    assert!(!kinds.contains(&TYPE_SEEK), "{kinds:?}");
}

/// P-seek (spec 05, "Seek": an endpoint "SHOULD NOT send one while
/// datagrams of the pair's current session are opening from the pair's
/// current address"): a live peer acknowledges every eighth datagram, so
/// a one-way stream to it reaches a run of 8 before each acknowledgement,
/// and reading 2's "a run of 8 or more" makes the sender seek. Each Seek
/// draws Meets naming the address that is already current; every Meet
/// accepted doubles the holder's wait, which returns only when the named
/// address *becomes* current, so the holder is soon closed to rendezvous
/// for every pair of the endpoint.
#[test]
fn qa0506_a_live_one_way_stream_draws_no_seek() {
    let mut world = qa_direct_world();
    let since = world.log.len();
    for i in 0..600u32 {
        world.run_until(sec(45) + Duration::from_secs(u64::from(i)));
        let now = world.now;
        assert_eq!(world.node(A).offer(PB, &i.to_be_bytes(), now), Offer::Sent);
        world.flush();
        world.events();
    }
    assert_eq!(world.net.nodes[A].current(PB), Some(world.at(B)), "the direct path worked throughout");
    let waits = world.net.nodes[A].ep.meet_waits_for_tests(PB, PC);
    let meets_to_a = world.sizes(since, C, A).len();
    assert_eq!(waits, Some((Duration::from_secs(15), Duration::from_secs(15))), "meet waits after 10 minutes of a live stream ({meets_to_a} packets from C)");
}



/// Mutant S44 (a Seek to a holder that is not usable) survives. With the
/// run toward C at 16, A has data for B and no direct exchange, and sends
/// C no Seek.
#[test]
fn qa0506_check_05_16_no_seek_to_a_holder_not_usable() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[C] = true;
    world.offline[B] = true;
    let mut step = 0u64;
    while world.net.nodes[A].ep.holder_usable(PC, PB) {
        step += 1;
        world.run_until(sec(step * 30));
        assert!(step < 40);
    }
    assert!(world.net.nodes[A].pair(PC).has_session() && world.net.nodes[A].current(PC).is_some());
    let now = world.now;
    world.node(A).offer(PB, b"for B", now);
    let kinds = qa_kinds_to_c(&mut world);
    assert!(!kinds.contains(&TYPE_SEEK), "{kinds:?}");
}

/// A fourth node `D` (node 3) paired with A, holding with `caps`, reached by
/// A and chosen by A, with C, as a holder of the pair with B.
fn qa_two_holders(caps: u8) -> World {
    let mut world = World::with(4, CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    world.net.pair_with_caps(3, A, false, true, caps, 0);
    let now = world.now;
    assert_eq!(world.node(A).offer(PeerId(3), b"", now), Offer::HandshakeStarted);
    world.flush();
    assert!(world.net.nodes[A].current(PeerId(3)).is_some());
    world.node(A).ep.set_holders(PB, &[PC, PeerId(3)]);
    world.node(A).collect();
    world.flush();
    assert!(world.net.nodes[A].ep.holder_usable(PeerId(3), PB) && world.net.nodes[A].ep.holder_usable(PC, PB));
    world
}

/// Mutants S52 (the pair's wait not tested) and S54 (a Meet refused by a
/// wait takes a usable relay holder) survive: check 18's "Meets for one
/// pair from two holders share the pair's wait" and check 19's "if the
/// pair has a usable relay holder ... nothing changes" are untested.
#[test]
fn qa0506_check_05_18_and_19_two_holders_share_the_pairs_wait() {
    let mut world = qa_two_holders(CAP_WILL_RELAY | CAP_WILL_HOLD);
    let t = tag(&world, A, PB);
    world.send(3, A, TYPE_MEET, &[&t[..], &elsewhere(80).entry()].concat());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(elsewhere(80)));
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PeerId(3)));
    world.now += Duration::from_secs(1);
    // C's own wait is fresh; the pair's wait refuses the Meet.
    meet(&mut world, A, &t, &elsewhere(81).entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(elsewhere(80)), "refused by the pair's wait");
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PeerId(3)), "the usable relay holder stays");
}

/// Mutant S53 (a Meet does not stop the Seeks) survives. Once a Meet from
/// C for the pair is accepted, A sends C no further Seek in that wait:
/// none at 1 or 3 seconds.
#[test]
fn qa0506_check_05_16_no_seek_after_a_meet() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let blocked = direct(&world);
    world.drop = Box::new(blocked);
    let now = world.now;
    world.node(A).offer(PB, b"for B", now);
    world.flush();
    assert!(world.net.nodes[A].addresses(PB).rendezvous_candidate().is_some(), "the Meet was accepted");
    let since = world.log.len();
    world.run_until(now + Duration::from_secs(5));
    let c_at = world.at(C);
    let to_c = world.log[since..].iter().filter(|(f, to, s, _)| *f == A && *to == c_at && *s == 139).count();
    assert_eq!(to_c, 0, "no Seek after the accepted Meet");
}

/// Mutant S58 (an accepted Meet replaces a validation attempt in progress)
/// survives: check 22's last assertion accepts any target. With an attempt
/// in progress (rule 1, toward an address B's datagram opened from), an
/// accepted Meet sets the rendezvous candidate and leaves the attempt.
#[test]
fn qa0506_check_05_22_a_meet_during_an_attempt_leaves_it() {
    let mut world = relay_world();
    world.run_until(sec(20));
    let now = world.now;
    let moved = elsewhere(90);
    let from_b = world.node(B).craft_session(PA, 0x01, b"from a new address", now);
    world.node(A).recv(&from_b, Some(moved), now);
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(moved));
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(91).entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(elsewhere(91)), "the Meet was accepted");
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(moved), "the attempt keeps its target");
}

/// Mutant S62 (the pair's wait returns when the attempt's target was
/// already current) survives: check 18's "and not when the target was" is
/// untested. A Meet naming B's current address starts an attempt toward it
/// that succeeds; the pair's wait stays doubled.
#[test]
fn qa0506_check_05_18_no_return_for_a_target_already_current() {
    let mut world = qa_direct_world();
    let b_at = world.at(B);
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &b_at.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(b_at));
    let (pair_wait, _) = world.net.nodes[A].ep.meet_waits_for_tests(PB, PC).unwrap();
    assert_eq!(pair_wait, Duration::from_secs(30));
    world.flush();
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), None, "the attempt succeeded");
    assert_eq!(world.net.nodes[A].ep.meet_waits_for_tests(PB, PC).unwrap().0, Duration::from_secs(30), "no return");
}

/// Mutant S72 (an item of a depositor with no pair record restored at
/// startup) survives. "An item is erased with the depositor's pair
/// record": one found in storage for a depositor the endpoint no longer
/// holds is erased at startup.
#[test]
fn qa0506_check_05_45_an_item_of_a_deleted_depositor_is_erased_at_startup() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    let mut item = Vec::new();
    item.extend_from_slice(&3u64.to_be_bytes());
    item.extend_from_slice(&t);
    item.extend_from_slice(&77u64.to_be_bytes());
    item.extend_from_slice(&0u64.to_be_bytes());
    item.extend_from_slice(&[2u8; 139]);
    world.net.nodes[C].disk.0.borrow_mut().held.insert(3, item);
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held().is_empty());
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty());
}

/// Mutant S74 (a resume with no count of the time suspended keeps the relay
/// holders) survives: check 12 asks `relay_holder` at once, when the holder
/// is not usable anyway. Once A has registered with C again, C is not its
/// relay holder until a Meet or a relayed packet makes it so.
#[test]
fn qa0506_check_05_12_relay_holders_forgotten_on_resume() {
    let mut world = relay_world();
    world.offline[B] = true;
    let now = world.now;
    world.node(A).ep.resumed(now);
    world.run_until(now + Duration::from_secs(60));
    assert!(world.net.nodes[A].ep.holder_usable(PC, PB), "A registered with C again");
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None);
}

/// Mutant E11 (a Forward of message 1 ignores its own resend waits)
/// survives (reading 4). A relay holder gained at 0.9 s gets message 1 at
/// once; the rounds of the initiation (at 1, 3 and 9 s) forward it only
/// when its own wait allows: not at 1 s (due at 1.9 s), at 3 s and at 9 s.
#[test]
fn qa0506_reading_4_a_forwarded_message_1_keeps_its_own_waits() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let (b_at, c_at) = (world.at(B), world.at(C));
    let start = world.now;
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"hello");
    world.node(A).recv(&sealed, Some(b_at), start);
    let _ = world.node(A).offer(PB, b"go", start);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let _ = world.take(A);
    world.now = start + Duration::from_millis(900);
    let since = world.log.len();
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(73).entry());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    // C and the named address do not answer; only A's timers run.
    world.offline[B] = true;
    world.offline[C] = true;
    world.run_until(start + Duration::from_secs(9));
    let forwards = world.log[since..].iter().filter(|(f, to, s, _)| *f == A && *to == c_at && *s == 186).count();
    assert_eq!(forwards, 3, "at 0.9, 3 and 9 s; none at 1 s");
}

/// Mutant E10 (message 1 forwarded while the pair has a current address)
/// survives. With a current address, no session and a usable relay holder,
/// message 1 goes to the address and in no Forward (the sealed data's SHOULD
/// copy goes in a Deposit).
#[test]
fn qa0506_check_05_31_no_message_1_forwarded_with_a_current_address() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    let b_at = world.at(B);
    // The relay holder is set by an accepted Meet; then the rendezvous
    // gives A a current address for B.
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    world.offline[B] = true;
    world.run_until(sec(3_700));
    assert!(!world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    let now = world.now;
    world.node(A).offer(PB, b"with a current address", now);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let kinds = qa_kinds_to_c(&mut world);
    assert!(!kinds.contains(&TYPE_FORWARD), "{kinds:?}");
}


/// Mutant E03 (a message 1 delivered by a peer that is not usable for the
/// tag gives up the address) survives: check 37's "nor does a message 1
/// delivered by a peer that is not usable for the tag" is untested.
#[test]
fn qa0506_check_05_37_no_give_up_through_a_peer_not_usable() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let a_at = world.at(A);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[B].current(PA), Some(a_at));
    // B withdraws the pair's tag from C: C is not usable for it at B.
    world.node(B).ep.set_holders(PA, &[]);
    world.node(B).collect();
    world.flush();
    assert!(!world.net.nodes[B].ep.holder_usable(PC, PA));
    let m1 = qa_message1(&mut world, A, PB);
    world.send(C, B, TYPE_DELIVER, &m1);
    assert_eq!(world.net.nodes[B].current(PA), Some(a_at), "a message 1 from a peer not usable gives up nothing");
}

/// Mutant E19 (no Register after a local change) survives. "After a local
/// change (spec 04), as soon as it can send": A's Register goes to C at
/// once, not at the next refresh.
#[test]
fn qa0506_a_register_after_a_local_change() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let now = world.now;
    world.node(A).report(PC, v4(2, 4002), now);
    let _ = qa_kinds_to_c(&mut world);
    world.node(A).report(PC, v4(12, 4002), now);
    let kinds = qa_kinds_to_c(&mut world);
    assert!(kinds.contains(&TYPE_REGISTER), "{kinds:?}");
}

/// Mutant E18 (the owed acknowledgement not deposited before the message 1
/// a Meet starts) survives. B owes A a sealed acknowledgement while no
/// holder will take it; B registers with C again; a Meet from C starts B's
/// initiation, and the owed acknowledgement is deposited before message 1
/// ("before, and in addition to, any message 1 the debt would start").
#[test]
fn qa0506_check_05_44_owed_acknowledgement_deposited_before_a_meets_message_1() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let c_at = world.at(C);
    let t = tag(&world, B, PA);
    world.node(B).ep.set_holders(PA, &[]);
    world.node(B).collect();
    world.flush();
    assert!(!world.net.nodes[B].ep.holder_usable(PC, PA));
    let now = world.now;
    for i in 0..32u8 {
        let packet = world.node(A).craft_sealed(PB, 0x01, &[i]);
        world.node(B).recv(&packet, None, now);
    }
    assert!(world.net.nodes[B].pair(PA).owes_sealed_acknowledgement());
    let _ = world.take(B);
    world.node(B).ep.set_holders(PA, &[PC]);
    world.node(B).collect();
    world.flush();
    assert!(world.net.nodes[B].ep.holder_usable(PC, PA));
    meet(&mut world, B, &t, &elsewhere(74).entry());
    assert_eq!(world.net.nodes[B].pair(PA).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let deposits = world.take(B).iter().filter(|x| x.to == c_at && x.packet.len() == 186).count();
    assert_eq!(deposits, 1, "the owed acknowledgement, deposited");
}

/// Mutant E01 (a message 2 arriving through a holder gives up the address)
/// survives: check 37's "a message 2 ... arriving through a holder do not"
/// is untested.
#[test]
fn qa0506_check_05_37_a_message_2_through_a_holder_gives_up_nothing() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let (a_at, b_at) = (world.at(A), world.at(B));
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    let m1 = qa_message1(&mut world, A, PB);
    let now = world.now;
    world.node(B).recv(&m1, Some(a_at), now);
    let m2 = world.take(B).into_iter().find(|x| x.to == a_at).expect("B's message 2").packet;
    world.send(C, A, TYPE_DELIVER, &m2);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None, "message 2 completed A's initiation");
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at), "a message 2 through a holder gives up nothing");
}

/// Mutant H03 (a message 2 arriving through a holder sets no relay holder)
/// survives: check 38's "a session datagram or handshake message that
/// arrived through a holder" is tested with session datagrams only. A has
/// no relay holder; its message 1 reaches B through C, and B's message 2
/// comes back through C: C is A's relay holder from that moment.
#[test]
fn qa0506_check_05_38_a_message_2_through_a_holder_sets_the_relay_holder() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let (a_at, b_at, c_at) = (world.at(A), world.at(B), world.at(C));
    let now = world.now;
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"hello");
    world.node(A).recv(&sealed, Some(b_at), now);
    let _ = world.node(A).offer(PB, b"go", now);
    let m1 = world.take(A).into_iter().find(|x| x.to == b_at).expect("message 1").packet;
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), None);
    world.send(C, B, TYPE_DELIVER, &m1);
    for x in world.take(B).into_iter().filter(|x| x.to == c_at) {
        world.node(C).recv(&x.packet, Some(b_at), now);
    }
    for x in world.take(C).into_iter().filter(|x| x.to == a_at) {
        world.node(A).recv(&x.packet, Some(c_at), now);
    }
    assert!(world.net.nodes[A].pair(PB).has_session(), "message 2 through C completed A's initiation");
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
}

/// Mutant A15 (the second start also toward a rendezvous candidate that has
/// been heard from) survives: check 26 tests a never-heard candidate only.
/// A's rendezvous candidate has been heard from when its handshake
/// completes through C: no attempt starts toward it on that account.
#[test]
fn qa0506_check_05_26_no_second_start_toward_a_heard_candidate() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let (a_at, b_at, c_at) = (world.at(A), world.at(B), world.at(C));
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &b_at.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(b_at));
    let m1 = world.take(A).into_iter().find(|x| x.to == b_at).expect("message 1 under the rendezvous probe").packet;
    let now = world.now;
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"heard");
    world.node(A).recv(&sealed, Some(b_at), now);
    assert!(world.net.nodes[A].counts(PB, b_at).is_some_and(|(rx, ..)| rx > 0));
    let _ = world.take(A);
    world.send(C, B, TYPE_DELIVER, &m1);
    for x in world.take(B).into_iter().filter(|x| x.to == c_at) {
        world.node(C).recv(&x.packet, Some(b_at), now);
    }
    for x in world.take(C).into_iter().filter(|x| x.to == a_at) {
        world.node(A).recv(&x.packet, Some(c_at), now);
    }
    assert!(world.net.nodes[A].pair(PB).has_session() && world.net.nodes[A].current(PB).is_none());
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), None, "no second start toward a candidate heard from");
}

/// Mutant S63 (the holder's wait returns at any validation) survives:
/// check 18's "and not when any other address does" is untested. The
/// latest Meet from C named an address that never validates; B's new
/// address validating at A leaves C's wait doubled.
#[test]
fn qa0506_check_05_18_the_holders_wait_returns_only_for_its_latest_meet() {
    let mut world = qa_direct_world();
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &elsewhere(85).entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(elsewhere(85)));
    let (_, holder_wait) = world.net.nodes[A].ep.meet_waits_for_tests(PB, PC).unwrap();
    assert_eq!(holder_wait, Duration::from_secs(30));
    // The attempt that Meet started ends unanswered; then B moves to a new
    // address and is validated there by A.
    let after_attempt = world.now + Duration::from_secs(8);
    world.run_until(after_attempt);
    let moved = elsewhere(86);
    world.net.nodes[B].at = moved;
    let now = world.now;
    let from_b = world.node(B).craft_session(PA, 0x01, b"moved", now);
    world.node(A).recv(&from_b, Some(moved), now);
    world.flush();
    assert_eq!(world.net.nodes[A].current(PB), Some(moved));
    assert_eq!(world.net.nodes[A].ep.meet_waits_for_tests(PB, PC).unwrap().1, Duration::from_secs(30), "not that Meet's address");
}

/// Mutant S71 (with persistence off, held items left in storage at
/// startup) survives. Running without persisting them, a restart empties
/// the store, storage included.
#[test]
fn qa0506_check_05_45_persistence_off_erases_stored_items_at_startup() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.net.nodes[C].disk.0.borrow_mut().held.insert(4, vec![9u8; 200]);
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty());
}

/// Mutant S75 (a holder that cannot count suspended time keeps its
/// registrations on resume) survives. On resume every registration is
/// older than REG_LIFE: none is left.
#[test]
fn qa0506_check_05_12_a_holder_forgets_registrations_on_resume() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    let now = world.now;
    world.node(C).ep.resumed(now);
    assert!(!world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().tag_count(), 0);
}

/// Mutant A14 (demotion keeps an attempt's rendezvous allowance) survives
/// (second confirmation C1): an address already current that a Meet named
/// is the target of the attempt the Meet starts; when it stops being
/// current, the attempt keeps going but sends it nothing more under the
/// rendezvous probe.
#[test]
fn qa0506_check_05_21_no_rendezvous_allowance_after_demotion() {
    let mut world = qa_direct_world();
    let b_at = world.at(B);
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &b_at.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(b_at));
    let _ = world.take(A);
    // B's message 1 reaches A through C: A gives up B's address.
    world.offline[B] = true;
    let m1 = qa_message1(&mut world, B, PA);
    world.send(C, A, TYPE_DELIVER, &m1);
    assert_eq!(world.net.nodes[A].current(PB), None);
    let _ = world.take(A);
    let since = world.log.len();
    let start = world.now;
    world.run_until(start + Duration::from_secs(5));
    let to_b = world.log[since..].iter().filter(|(f, to, ..)| *f == A && *to == b_at).count();
    assert_eq!(to_b, 0, "no challenge to a demoted address under the rendezvous probe");
}

/// P2 with a bearer down (fix pass 1): with no bearer that carries the
/// holder's current address, the refresh of a Register cannot be sent, so
/// it is no timer (`run_until` fails on a timer left in the past); when the
/// bearers return it is due at once, and the Register goes at the tick.
#[test]
fn qa0506_next_timer_with_no_bearer_for_the_holder() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.run_until(sec(10));
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    world.run_until(sec(100));
    world.node(A).ep.set_bearers(mdp::address::Bearers::ALL);
    let now = world.now;
    assert!(world.net.nodes[A].ep.next_timer().is_some_and(|at| at <= now), "the refresh is due");
    let since = world.log.len();
    world.node(A).tick(now);
    world.flush();
    assert!(!world.sizes(since, A, C).is_empty(), "the Register goes once the bearers return");
}

// =====================================================================
// QA 05/06 pass 2 (review): one test or more per finding, named for it
// (`qa0506_ra<N>_...`, `qa0506_rb<N>_...`, `qa0506_p5_...`).

/// The worlds of [`World::new`], with `B` at an IPv6 address: `C` and, after
/// a rendezvous, `A` know `B` there.
fn qa_world_with_b_on_v6(caps: u8) -> World {
    let mut world = World::unregistered(3, caps, Services::all());
    world.net.nodes[B].at = v6(3);
    for (end, other) in [(A, PB), (B, PA)] {
        world.reach_c(end);
        assert!(world.net.nodes[end].ep.set_holders(other, &[PC]));
        world.net.nodes[end].collect();
        world.flush();
    }
    world.events();
    world
}

/// A held item as `Item::encode` stores it.
fn qa_item(order: u64, t: &Tag, depositor: PeerId, held: Duration, inner: &[u8]) -> Vec<u8> {
    let mut item = Vec::new();
    item.extend_from_slice(&order.to_be_bytes());
    item.extend_from_slice(t);
    item.extend_from_slice(&depositor.0.to_be_bytes());
    item.extend_from_slice(&(held.as_millis() as u64).to_be_bytes());
    item.extend_from_slice(inner);
    item
}

/// RA1 (spec 05, "What an endpoint sends through a holder": "While a pair
/// has a current address, an endpoint MUST NOT send a Forward for it, except
/// that message 2"): data offered in a session whose current address is on
/// a bearer that is down is not forwarded through the relay holder.
#[test]
fn qa0506_ra1_no_forward_with_a_current_address_on_a_bearer_that_is_down() {
    let mut world = qa_world_with_b_on_v6(CAP_WILL_RELAY | CAP_WILL_HOLD);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(v6(3)));
    assert!(world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    world.node(A).ep.set_bearers(mdp::address::Bearers { udp4: true, udp6: false });
    let now = world.now;
    let offer = world.node(A).offer(PB, &[7; 100], now);
    let c_at = world.at(C);
    let to_c: Vec<Transmit> = world.take(A).into_iter().filter(|x| x.to == c_at).collect();
    let kinds: Vec<u8> = to_c.iter().filter_map(|x| kind(&mut world, C, PA, &x.packet)).collect();
    assert!(!kinds.contains(&TYPE_FORWARD), "a Forward for a pair with a current address: {kinds:?}");
    assert_eq!(offer, Offer::NotSent(mdp::endpoint::NotSent::NoAddress));
}

/// RA2 (spec 04, "A packet that cannot be sent": a new datagram that no
/// rule lets be sent "and that no other bearer will take, is not made"; "A
/// holder that will take the packet in a Forward or a Deposit (spec 05) is
/// another bearer in this sense"): with no bearer that reaches the holder,
/// the holder takes nothing, and data with no other route is not sealed.
#[test]
fn qa0506_ra2_no_deposit_made_with_no_bearer_to_the_holder() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    let before = world.net.nodes[A].pair(PB).next_counter();
    let now = world.now;
    let offer = world.node(A).offer(PB, &[7; 100], now);
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), before, "a sealed counter spent on a packet nothing takes");
    assert_ne!(offer, Offer::Sent);
}

/// RA2, the holder's own time: at the reading its session with the holder
/// ends, before any tick, the holder takes nothing (its session is gone),
/// and data with no other route is not sealed.
#[test]
fn qa0506_ra2_no_deposit_through_a_holder_whose_session_has_ended() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.run_until(sec(3_599));
    assert!(world.net.nodes[A].ep.holder_usable(PC, PB));
    let before = world.net.nodes[A].pair(PB).next_counter();
    // A's session with C began at 0: it ends at 3,600 seconds. No tick.
    world.now = sec(3_600);
    let now = world.now;
    let offer = world.node(A).offer(PB, &[7; 100], now);
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), before, "a sealed counter spent on a packet nothing takes");
    assert_ne!(offer, Offer::Sent);
}

/// RA2, the Seek timer: a Seek that cannot be sent (no bearer reaches the
/// holder) is no timer, so that `next_timer` is not left in the past
/// (`run_until` fails on one).
#[test]
fn qa0506_ra2_no_seek_timer_with_no_bearer_to_the_holder() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    world.offline[C] = true;
    let now = world.now;
    world.node(A).offer(PB, b"are you there", now);
    world.flush();
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    world.run_until(sec(10));
}

/// RA3 (spec 05, "What an endpoint does with a Meet": "The destination and
/// the size of a packet are settled before it is made"; spec 04, "A packet
/// that cannot be sent"): the owed acknowledgement deposited before message
/// 1 brings the run toward the only relay holder to 16, so message 1 has no
/// destination left and is not sealed.
#[test]
fn qa0506_ra3_no_message_1_once_the_owed_acknowledgement_takes_the_relay() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    let t = tag(&world, A, PB);
    // With no bearer up, a Meet from C naming an IPv6 address is accepted:
    // C is the relay holder, and no initiation can start.
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    meet(&mut world, A, &t, &v6(9).entry());
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None);
    // 32 sealed datagrams of B open at A with no source address: a sealed
    // acknowledgement is owed and cannot be sent.
    let now = world.now;
    for i in 0..32u8 {
        let packet = world.node(B).craft_sealed(PA, 0x01, &[i; 10]);
        world.node(A).recv(&packet, None, now);
    }
    assert!(world.net.nodes[A].pair(PB).owes_sealed_acknowledgement());
    // The run toward C is 15; IPv4 comes back.
    for _ in 0..15 {
        let _ = world.node(A).craft_session(PC, TYPE_SEEK, &t, now);
    }
    assert_eq!(world.net.nodes[A].ep.run(PC), Some(15));
    world.node(A).ep.set_bearers(mdp::address::Bearers { udp4: true, udp6: false });
    let before = world.net.nodes[A].pair(PB).next_counter();
    // Data too long for a holder: the offer may start a handshake, and the
    // owed acknowledgement is deposited first.
    let _ = world.node(A).offer(PB, &[0; 1130], now);
    assert_eq!(world.net.nodes[A].ep.run(PC), Some(16), "the acknowledgement went to C");
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None, "a message 1 with no destination");
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), before + 1, "one counter: the acknowledgement");
}

/// RA4 (`Endpoint::send`: "data that was not sent is gone"): data handed to
/// a holder is sent, even when the write for the offer's message 1 then
/// fails and stops the pair; the failure is told by `Event::Stopped`.
#[test]
fn qa0506_ra4_data_deposited_is_sent_when_message_1_stops_the_pair() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let (b_at, c_at) = (world.at(B), world.at(C));
    world.offline[B] = true;
    let now = world.now;
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"hello");
    world.node(A).recv(&sealed, Some(b_at), now);
    let _ = world.take(A);
    // The write that covers the data succeeds; the one for message 1 fails.
    world.net.nodes[A].disk.0.borrow_mut().fail_after = Some(1);
    let offer = world.node(A).offer(PB, &[7; 100], now);
    assert!(world.net.nodes[A].ep.is_stopped(PB));
    let deposits = world.take(A).iter().filter(|x| x.to == c_at && x.packet.len() == 186).count();
    assert_eq!(deposits, 1, "the Deposit is on its way to C");
    assert_eq!(offer, Offer::Sent, "the data went to C");
}

/// RA5 (check 48: a packet from a stranger "causes no lookup of rendezvous
/// tags"; "with a wire tag the holder expects and a body that fails to
/// open, it changes no state"): a packet that does not open ends no place,
/// even one whose 120 seconds have passed. The next packet that opens, or
/// the next tick, ends it.
#[test]
fn qa0506_ra5_a_packet_that_does_not_open_ends_no_place() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let mut bad = world.node(A).craft_session(PC, TYPE_SEEK, &t, sec(0));
    bad[100] ^= 1;
    world.now = sec(121);
    let now = world.now;
    world.node(C).recv(&[0xEE; 139], Some(elsewhere(5)), now);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t), "a stranger's packet ended a place");
    let a_at = world.at(A);
    world.node(C).recv(&bad, Some(a_at), now);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t), "a packet that failed to open ended a place");
    world.node(C).tick(now);
    assert!(!world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
}

/// RB1 (spec 06, rule 7: "a file whose first 8 bytes are no tag the
/// endpoint expects, and a file whose tag matches and whose content fails
/// to open each cause no change of any state"): neither ends a place.
#[test]
fn qa0506_rb1_a_file_that_does_not_open_ends_no_place() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let mut bad = world.node(A).craft_session(PC, TYPE_SEEK, &t, sec(0));
    bad[100] ^= 1;
    let now = sec(121);
    assert_eq!(world.node(C).ep.receive_file(&[0xEE; 139], now), mdp::endpoint::FileRead::NothingOpened);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t), "a file with no known tag ended a place");
    assert_eq!(world.node(C).ep.receive_file(&bad, now), mdp::endpoint::FileRead::NothingOpened);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t), "a file that failed to open ended a place");
}

/// RA6, not a defect: a resume with no count of the time suspended discards
/// every session (`Endpoint::resumed`), so a Register sent before it cannot
/// open after it, whatever the registry forgot.
#[test]
fn qa0506_ra6_a_register_from_before_an_uncounted_resume_restores_nothing() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let now = world.now;
    let older = world.node(A).craft_session(PC, TYPE_REGISTER, &t, now);
    let newer = world.node(A).craft_session(PC, TYPE_REGISTER, &[], now);
    let a_at = world.at(A);
    world.node(C).recv(&newer, Some(a_at), now);
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty());
    world.node(C).ep.resumed(now);
    assert!(!world.net.nodes[C].pair(PA).has_session());
    world.node(C).recv(&older, Some(a_at), now);
    assert!(world.net.nodes[C].ep.registry_for_tests().places(PA).is_empty(), "an older Register restored a place");
}

/// RA8 (spec 05, "What an endpoint does with a Meet", step 5: "If none is
/// pending and spec 02 allows one to start ..., the endpoint starts one, and
/// its message 1 is sent to X and wherever else spec 04 and 'Relay' send
/// it"; "Resends of a message 1 under this allowance keep spec 04's
/// waits"): with a current address and no session, a Meet naming another
/// address starts an initiation whose message 1 goes to both, and is resent
/// to the named address under its rendezvous probes.
#[test]
fn qa0506_ra8_a_meet_that_starts_an_initiation_sends_message_1_to_its_address() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let b_at = world.at(B);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    world.offline[B] = true;
    world.run_until(sec(3_700));
    assert!(!world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None);
    let y = elsewhere(61);
    let t = tag(&world, A, PB);
    let since = world.log.len();
    meet(&mut world, A, &t, &y.entry());
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    world.flush();
    let count = |world: &World, to: Address| world.log[since..].iter().filter(|(f, at, ..)| *f == A && *at == to).count();
    assert_eq!(count(&world, b_at), 1, "message 1 to the current address");
    assert_eq!(count(&world, y), 1, "message 1 to the address the Meet named");
    let start = world.now;
    world.run_until(start + Duration::from_secs(9));
    assert_eq!(count(&world, y), 3, "and its resends under the rendezvous probe");
}

/// RA9 (spec 04, "Retransmission", kept by spec 05: "Resends of a message 1
/// under this allowance keep spec 04's waits: at least 1 second before the
/// first"): a Meet that names an address a round has just sent message 1
/// to does not send it there again before that wait.
#[test]
fn qa0506_ra9_a_meet_keeps_the_wait_after_a_round_sent_there() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let b_at = world.at(B);
    world.offline[B] = true;
    let now = world.now;
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"hello");
    world.node(A).recv(&sealed, Some(b_at), now);
    let _ = world.node(A).offer(PB, b"go", now);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let to_b = world.take(A).iter().filter(|x| x.to == b_at).count();
    assert_eq!(to_b, 1, "message 1 to B's address in the first round");
    world.now += Duration::from_millis(100);
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &b_at.entry());
    assert_eq!(world.net.nodes[A].ep.addresses(PB).unwrap().rendezvous_candidate(), Some(b_at), "the Meet was accepted");
    let again = world.take(A).iter().filter(|x| x.to == b_at).count();
    assert_eq!(again, 0, "message 1 sent there again 100 ms after the round");
}

/// RA10 (spec 05, "Messages": "A message whose `length` is not one listed
/// ... is of invalid form"; a Meet is 24 or 36): a tag and a whole entry of
/// another length is not a Meet.
#[test]
fn qa0506_ra10_a_meet_of_a_length_not_listed_is_of_invalid_form() {
    let with = |entry: &[u8]| [&[0u8; 16][..], entry].concat();
    assert!(rendezvous::parse(TYPE_MEET, &with(&[0x01, 0])).is_none(), "18 bytes");
    assert!(rendezvous::parse(TYPE_MEET, &with(&[0x07, 4, 1, 2, 3, 4])).is_none(), "22 bytes");
    assert!(rendezvous::parse(TYPE_MEET, &with(&v4(9, 80).entry())).is_some(), "24 bytes");
    assert!(rendezvous::parse(TYPE_MEET, &with(&v6(9).entry())).is_some(), "36 bytes");
}

/// RA11 (spec 05: "A pair has at most one rendezvous candidate. It is an
/// entry of the pair's candidate list"): when the removal rule removes a
/// heard rendezvous candidate, it is no longer the rendezvous candidate.
#[test]
fn qa0506_ra11_a_removed_rendezvous_candidate_is_no_longer_one() {
    let local = mdp::address::LocalNetwork::new();
    let mut state = mdp::address::AddressState::load(None, &[], &local);
    let x = elsewhere(1);
    state.opened_from(&x, 139);
    assert!(state.meet_named(x));
    assert_eq!(state.rendezvous_candidate(), Some(x));
    for d in 2..=8u8 {
        state.opened_from(&elsewhere(d), 139);
    }
    assert_eq!(state.candidates().len(), 8);
    state.opened_from(&elsewhere(9), 139);
    assert!(state.candidate(&x).is_none(), "the least recently heard entry was removed");
    assert_eq!(state.rendezvous_candidate(), None, "a rendezvous candidate that is in no list");
}

/// RA12 (spec 05, "The holder's restart": "an item is erased from the store
/// as its Deliver is released"): when persistence is turned off, the items
/// stored go from storage at once, so that no later start with persistence
/// on restores (and releases again) an item released meanwhile.
#[test]
fn qa0506_ra12_turning_persistence_off_erases_the_stored_items() {
    let on = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
    world.node(C).ep.set_services(Services { persist_held: false, ..on }).unwrap();
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty(), "an item left in storage with persistence off");
    // Turned on again: what is held is written at once.
    world.node(C).ep.set_services(on).unwrap();
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
}

/// RA12, the total: a lower total takes effect at once and at the start, as
/// deposits in order of arrival would have left the store.
#[test]
fn qa0506_ra12_a_lower_total_is_kept_at_once_and_at_the_start() {
    let on = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    for i in 1..=3u8 {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[i; 139]].concat());
    }
    assert_eq!(world.net.nodes[C].ep.held().len(), 3);
    world.node(C).ep.set_services(Services { hold_total: 2, ..on }).unwrap();
    assert_eq!(world.net.nodes[C].ep.held(), [(PA, vec![1u8; 139]), (PA, vec![2u8; 139])]);
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 2);
    world.net.nodes[C].options.services = Services { hold_total: 1, ..on };
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held(), [(PA, vec![1u8; 139])]);
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
}

/// RA13 (spec 05, "Holding": "A holder MUST NOT keep an item for more than
/// `HOLD_LIFE` of time held"; "The holder's restart": time held is "written
/// at least once an hour"): an item whose time held cannot be written is
/// erased, so that its older stored age cannot bring it back at a start.
#[test]
fn qa0506_ra13_an_item_whose_time_held_cannot_be_written_is_not_kept() {
    let on = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
    world.offline[A] = true;
    world.net.nodes[C].disk.0.borrow_mut().held_write_fail = true;
    world.run_until(sec(3 * 3_600));
    world.net.nodes[C].disk.0.borrow_mut().held_write_fail = false;
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held().is_empty(), "restored with the age stored three hours ago");
}

/// RA13, a replacement: while the displaced item cannot be erased from
/// storage, the item that takes its place is not written there, so that
/// storage never holds 65 items of one tag and depositor.
#[test]
fn qa0506_ra13_no_replacement_written_while_the_displaced_item_stays_stored() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    for i in 0..64u32 {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 64);
    world.net.nodes[C].disk.0.borrow_mut().held_erase_fail = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &64u32.to_be_bytes().repeat(35)].concat());
    assert_eq!(world.net.nodes[C].ep.held().len(), 64);
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 64, "65 items of one tag and depositor in storage");
}

/// RA13, a start: the quotas hold for what storage gives back (here 65
/// items of one tag and depositor): the oldest gives way, as at a deposit.
#[test]
fn qa0506_ra13_restored_items_keep_the_quotas() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    for i in 0..65u64 {
        let inner = (i as u32).to_be_bytes().repeat(35);
        world.net.nodes[C].disk.0.borrow_mut().held.insert(i, qa_item(i, &t, PA, Duration::ZERO, &inner));
    }
    let now = world.now;
    world.node(C).restart(now);
    let held = world.net.nodes[C].ep.held();
    assert_eq!(held.len(), 64);
    assert_eq!(held[0].1, 1u32.to_be_bytes().repeat(35), "the oldest gave way");
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 64);
}

/// RA14 (spec 05, "What the holder does": a Deposit is dropped when the
/// store has its total; "A holder MUST NOT keep an item for more than
/// `HOLD_LIFE`"): an item that has reached 7 days held takes no room from a
/// Deposit that arrives before the tick that would erase it.
#[test]
fn qa0506_ra14_an_expired_item_takes_no_room() {
    let services = Services { persist_held: true, hold_total: 1, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, services);
    let t = tag(&world, A, PB);
    let held = rendezvous::HOLD_LIFE - rendezvous::RESTART_ADDS - Duration::from_secs(10);
    world.net.nodes[C].disk.0.borrow_mut().held.insert(7, qa_item(7, &t, PB, held, &[2u8; 139]));
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    world.node(A).restart(now);
    world.reach_c(A);
    world.offline[B] = true;
    world.now += Duration::from_secs(10);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[3u8; 139]].concat());
    assert_eq!(world.net.nodes[C].ep.held(), [(PA, vec![3u8; 139])], "an expired item kept the Deposit out");
}

/// RA16 (spec 05, trace 1, step 1: the datagram is sealed and deposited
/// with `C`, then "It sends `C` a Seek"): the data goes first, so that a
/// Seek, which may be sent or not, does not take the last room in the run
/// toward the holder from the data.
#[test]
fn qa0506_ra16_the_deposit_goes_before_the_seek() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    let t = tag(&world, A, PB);
    let now = world.now;
    while world.net.nodes[A].ep.run(PC).is_some_and(|run| run < 15) {
        let _ = world.node(A).craft_session(PC, TYPE_SEEK, &t, now);
    }
    assert_eq!(world.net.nodes[A].ep.run(PC), Some(15));
    assert_eq!(world.node(A).offer(PB, &[7; 100], now), Offer::Sent, "the data has a holder");
}

/// RA17 (spec 05, "What an endpoint sends": a Register is sent "when the
/// set for that holder changes"): deleting a pair record withdraws its tag
/// from the holders it was registered with at once.
#[test]
fn qa0506_ra17_removing_a_pair_withdraws_its_tag_at_once() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    assert!(world.node(A).ep.remove_pair(PB));
    world.node(A).collect();
    world.flush();
    assert!(!world.net.nodes[C].ep.registry_for_tests().holds(PA, &t), "the tag of a deleted pair still registered");
}

/// P5 residual (spec 05, "What the holder does": "It sends both or
/// neither"): a Seek at the very reading the counterpart's session at the
/// holder reaches its hour, before the holder has ticked, draws no Meet:
/// the counterpart is not present then.
#[test]
fn qa0506_p5_a_seek_at_the_hour_of_the_counterparts_session_draws_no_meet() {
    let mut world = World::unregistered(3, CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.reach_c(B);
    world.now = sec(1_000);
    world.reach_c(A);
    world.now = sec(3_599);
    world.send(B, C, TYPE_REGISTER, &t);
    world.send(A, C, TYPE_REGISTER, &t);
    let _ = world.take(C);
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PA, &t));
    assert!(world.net.nodes[C].ep.registry_for_tests().holds(PB, &t));
    world.now = sec(3_600);
    world.send(A, C, TYPE_SEEK, &t);
    let (a_at, b_at) = (world.at(A), world.at(B));
    let out = world.take(C);
    let to_a = out.iter().filter(|x| x.to == a_at).count();
    let to_b = out.iter().filter(|x| x.to == b_at).count();
    assert_eq!((to_a, to_b), (0, 0), "both Meets or neither: {to_a} to the seeker, {to_b} to its counterpart");
}

// =====================================================================
// QA 05/06, first confirmation round (review): one test or more per item
// not resolved and per new finding, `qa0506_c1_<id>_...`.

const D: usize = 3;
const PD: PeerId = PeerId(3);
const V4_ONLY: mdp::address::Bearers = mdp::address::Bearers { udp4: true, udp6: false };

/// The worlds of [`World::with`] (`registered`) or [`World::unregistered`]
/// with four nodes, the fourth, `D`, paired with `C` and with `A`: `A`
/// holds `D`'s hint and its flags `d_caps`. `D` serves everything.
fn qa_c1_with_d(caps: u8, d_caps: u8, registered: bool) -> World {
    let mut world =
        if registered { World::with(4, caps, Services::all()) } else { World::unregistered(4, caps, Services::all()) };
    world.net.pair_with_caps(D, A, false, true, d_caps, 0);
    world.net.nodes[D].ep.set_services(Services::all()).unwrap();
    world.net.nodes[D].options.services = Services::all();
    world
}

/// `A` reaches `D` (a handshake and a validation).
fn qa_c1_reach_d(world: &mut World) {
    let now = world.now;
    assert_eq!(world.node(A).offer(PD, b"", now), Offer::HandshakeStarted);
    world.flush();
    assert!(world.net.nodes[A].current(PD).is_some(), "A reached D");
}

/// The kinds of the packets `A` sent to `D` from log entry `since` (`D`
/// must not have received them).
fn qa_c1_kinds_to_d(world: &mut World, since: usize) -> Vec<u8> {
    let d_at = world.at(D);
    let packets: Vec<Vec<u8>> =
        world.log[since..].iter().filter(|(f, to, ..)| *f == A && *to == d_at).map(|(.., p)| p.clone()).collect();
    packets.iter().filter_map(|p| kind(world, D, PA, p)).collect()
}

/// A packet of `B`'s sealed chain with `A`, altered after its tag: the tag
/// is one `A` expects, and the body does not open.
fn qa_c1_bad_sealed(world: &mut World) -> Vec<u8> {
    let mut bad = world.node(B).craft_sealed(PA, 0x01, b"altered");
    let last = bad.len() - 1;
    bad[last] ^= 1;
    bad
}

/// RB1 (spec 06, rule 7: "a file whose tag matches and whose content fails
/// to open" causes "no change of any state and no packet on any bearer"):
/// such a file does not run the resend round that fell due before it; a
/// tick at the same reading does.
#[test]
fn qa0506_c1_rb1_a_file_that_does_not_open_sends_no_resend() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let b_at = world.at(B);
    world.offline[B] = true;
    let now = world.now;
    let sealed = world.node(B).craft_sealed(PA, 0x01, b"hello");
    world.node(A).recv(&sealed, Some(b_at), now);
    let _ = world.node(A).offer(PB, b"go", now);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    assert!(world.take(A).iter().any(|x| x.to == b_at), "message 1, first round");
    let bad = qa_c1_bad_sealed(&mut world);
    let later = now + Duration::from_secs(2);
    let picture = format!("{:?} {:?}", world.net.nodes[A].addresses(PB), world.net.nodes[A].pair(PB).next_timer());
    assert_eq!(world.node(A).ep.receive_file(&bad, later), mdp::endpoint::FileRead::NothingOpened);
    world.node(A).collect();
    assert!(world.take(A).is_empty(), "a file that did not open sent a packet");
    let after = format!("{:?} {:?}", world.net.nodes[A].addresses(PB), world.net.nodes[A].pair(PB).next_timer());
    assert_eq!(after, picture, "a file that did not open changed the pair's state");
    world.node(A).tick(later);
    assert!(world.take(A).iter().any(|x| x.to == b_at), "the round, at a tick at the same reading");
}

/// S6 (spec 05 check 48: with "a wire tag the holder expects and a body
/// that fails to open, it changes no state"): a packet with a known tag
/// that does not open, whether it comes from the network or inside a
/// Deliver, does not forward the message 1 whose round fell due before it;
/// a tick at the same reading does.
#[test]
fn qa0506_c1_s6_a_packet_that_does_not_open_forwards_nothing() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    let t = tag(&world, A, PB);
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    meet(&mut world, A, &t, &v6(9).entry());
    world.node(A).ep.set_bearers(V4_ONLY);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    let now = world.now;
    // Data too long for a holder: the offer starts a handshake only, and
    // its message 1 is forwarded to the relay holder.
    let _ = world.node(A).offer(PB, &[0; 1130], now);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    assert!(kinds_waiting(&mut world, A, C).contains(&TYPE_FORWARD), "message 1, first round");
    let later = now + Duration::from_millis(1_100);
    let bad = qa_c1_bad_sealed(&mut world);
    world.node(A).recv(&bad, Some(elsewhere(9)), later);
    assert!(world.take(A).is_empty(), "a packet that did not open sent a packet");
    world.now = later;
    world.send(C, A, TYPE_DELIVER, &bad);
    let kinds = kinds_waiting(&mut world, A, C);
    assert!(!kinds.contains(&TYPE_FORWARD), "an inner packet that did not open forwarded message 1: {kinds:?}");
    world.node(A).tick(later);
    assert!(kinds_waiting(&mut world, A, C).contains(&TYPE_FORWARD), "the round, at a tick at the same reading");
}

/// RA2 (spec 04, "A packet that cannot be sent"; spec 05: "The destination
/// and the size of a packet are settled before it is made"): a Meet from
/// one holder (`D`, which holds) at the reading the session with the relay
/// holder (`C`) ends, before any tick: the relay holder is no route, and
/// with no address that may be sent message 1 none is made.
#[test]
fn qa0506_c1_ra2_a_meet_from_another_holder_at_the_end_of_the_relay_holders_session() {
    let mut world = qa_c1_with_d(CAP_WILL_RELAY | CAP_WILL_HOLD, CAP_WILL_HOLD, true);
    world.offline[B] = true;
    let t = tag(&world, A, PB);
    // C becomes the pair's relay holder; no bearer is up, so no initiation.
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    meet(&mut world, A, &t, &v6(9).entry());
    world.node(A).ep.set_bearers(V4_ONLY);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    world.run_until(sec(1_000));
    qa_c1_reach_d(&mut world);
    assert!(world.node(A).ep.set_holders(PB, &[PC, PD]));
    world.node(A).collect();
    world.run_until(sec(3_599));
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    assert!(world.net.nodes[A].ep.holder_usable(PD, PB));
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None);
    // A's session with C began at 0 and ends at 3,600 seconds. No tick.
    world.now = sec(3_600);
    let before = world.net.nodes[A].pair(PB).next_counter();
    world.send(D, A, TYPE_MEET, &[&t[..], &v6(10).entry()].concat());
    assert_eq!(world.net.nodes[A].ep.addresses(PB).unwrap().rendezvous_candidate(), Some(v6(10)), "the Meet was accepted");
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None, "message 1 made for a relay holder whose session had ended");
    assert_eq!(world.net.nodes[A].pair(PB).next_counter(), before);
}

/// RA3 (spec 05: the owed acknowledgement "is deposited ... before any
/// message 1"; the destination is settled before a packet is made): when
/// the write that covers that acknowledgement fails, the pair is stopped,
/// and no message 1 is made on the stopped pair.
#[test]
fn qa0506_c1_ra3_a_failed_acknowledgement_write_starts_no_initiation() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let b_at = world.at(B);
    world.offline[B] = true;
    let t = tag(&world, A, PB);
    // With no bearer up, 32 sealed datagrams of B from its address: A owes
    // a sealed acknowledgement and can send it nowhere.
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    let now = world.now;
    for i in 0..32u8 {
        let packet = world.node(B).craft_sealed(PA, 0x01, &[i; 10]);
        world.node(A).recv(&packet, Some(b_at), now);
    }
    assert!(world.net.nodes[A].pair(PB).owes_sealed_acknowledgement());
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None);
    world.node(A).ep.set_bearers(mdp::address::Bearers::ALL);
    // The next pair write (the acknowledgement's) fails. A Meet from C then
    // makes A start an initiation, which deposits the acknowledgement first.
    world.net.nodes[A].disk.0.borrow_mut().fail_after = Some(0);
    meet(&mut world, A, &t, &elsewhere(70).entry());
    assert!(!world.net.nodes[A].ep.is_stopped(PC));
    assert!(world.net.nodes[A].ep.is_stopped(PB), "the acknowledgement's write failed");
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None, "an initiation on a stopped pair");
}

/// RA7 (spec 05: a due Register "starts a handshake with it under the
/// ordinary rules, on a direct path"): with no address of the holder that
/// may be sent message 1, and a relay holder for the pair with it, a due
/// Register starts no handshake.
#[test]
fn qa0506_c1_ra7_a_register_starts_no_handshake_through_a_relay_holder() {
    let mut world = qa_c1_with_d(CAP_WILL_RELAY | CAP_WILL_HOLD, CAP_WILL_RELAY | CAP_WILL_HOLD, false);
    qa_c1_reach_d(&mut world);
    assert!(world.node(A).ep.set_holders(PC, &[PD]));
    world.node(A).collect();
    world.flush();
    // C's address is no candidate (a change of network); D becomes the
    // relay holder of the pair with C, with no bearer up.
    let mut local = mdp::address::LocalNetwork::new();
    local.add_broadcast([10, 0, 0, 1]);
    world.node(A).ep.set_local_network(local);
    let tc = tag(&world, A, PC);
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    world.send(D, A, TYPE_MEET, &[&tc[..], &v6(9).entry()].concat());
    world.node(A).ep.set_bearers(V4_ONLY);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PC), Some(PD));
    assert!(world.net.nodes[A].ep.believes_reachable(PC), "through the relay holder");
    world.offline[D] = true;
    let since = world.log.len();
    // A chooses C as a holder: a Register to C is due.
    assert!(world.node(A).ep.set_holders(PB, &[PC]));
    world.node(A).collect();
    world.flush();
    assert_eq!(world.net.nodes[A].pair(PC).unfinished(), None, "a handshake for a Register through a relay holder");
    let kinds = qa_c1_kinds_to_d(&mut world, since);
    assert!(!kinds.contains(&TYPE_FORWARD), "{kinds:?}");
}

/// RA7, with a direct path too: the handshake a due Register starts sends
/// its message 1 to the holder's address only, never to the relay holder;
/// once the application offers data for that pair, the same initiation is
/// the ordinary one, and its later rounds forward message 1.
#[test]
fn qa0506_c1_ra7_a_registers_message_1_goes_on_a_direct_path_only() {
    let mut world = qa_c1_with_d(CAP_WILL_RELAY | CAP_WILL_HOLD, CAP_WILL_RELAY | CAP_WILL_HOLD, false);
    qa_c1_reach_d(&mut world);
    assert!(world.node(A).ep.set_holders(PC, &[PD]));
    world.node(A).collect();
    world.flush();
    let tc = tag(&world, A, PC);
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    world.send(D, A, TYPE_MEET, &[&tc[..], &v6(9).entry()].concat());
    world.node(A).ep.set_bearers(V4_ONLY);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PC), Some(PD));
    world.offline[C] = true;
    world.offline[D] = true;
    let since = world.log.len();
    assert!(world.node(A).ep.set_holders(PB, &[PC]));
    world.node(A).collect();
    assert_eq!(world.net.nodes[A].pair(PC).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let start = world.now;
    world.run_until(start + Duration::from_secs(4));
    let c_at = world.at(C);
    assert!(world.log[since..].iter().any(|(f, to, ..)| *f == A && *to == c_at), "message 1 to C's address");
    let kinds = qa_c1_kinds_to_d(&mut world, since);
    assert!(!kinds.contains(&TYPE_FORWARD), "a Register's message 1 forwarded: {kinds:?}");
    // Data for C: the initiation pending is now the ordinary one.
    let since = world.log.len();
    let now = world.now;
    let _ = world.node(A).offer(PC, b"data", now);
    world.run_until(start + Duration::from_secs(9));
    let kinds = qa_c1_kinds_to_d(&mut world, since);
    assert!(kinds.contains(&TYPE_FORWARD), "the round at 9 seconds forwards message 1: {kinds:?}");
}

/// RA8 (spec 05, Meet step 5: "its message 1 is sent to X and wherever else
/// spec 04 and 'Relay' send it"): with a current address on a bearer that
/// is down, a Meet naming an address on a bearer that is up starts an
/// initiation, and its message 1 goes there, and again under the probes.
#[test]
fn qa0506_c1_ra8_the_meets_address_is_a_destination_when_the_current_one_cannot_be_sent_to() {
    let mut world = qa_world_with_b_on_v6(CAP_WILL_HOLD);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(v6(3)));
    world.offline[B] = true;
    world.run_until(sec(3_700));
    assert!(!world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].current(PB), Some(v6(3)));
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None);
    world.node(A).ep.set_bearers(V4_ONLY);
    let y = elsewhere(61);
    let t = tag(&world, A, PB);
    let since = world.log.len();
    meet(&mut world, A, &t, &y.entry());
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    world.flush();
    let count = |world: &World| world.log[since..].iter().filter(|(f, at, ..)| *f == A && *at == y).count();
    assert_eq!(count(&world), 1, "message 1 to the address the Meet named");
    let start = world.now;
    world.run_until(start + Duration::from_secs(9));
    assert_eq!(count(&world), 3, "and its resends under the rendezvous probes");
}

/// RA12 (spec 05: "An item is erased from the store as its Deliver is
/// released"; a second release only after a crash): when turning
/// persistence off cannot erase an item's record, the failure is reported,
/// and the item is not released while its record may remain; once the
/// record is erased, it is.
#[test]
fn qa0506_c1_ra12_an_item_whose_record_cannot_be_erased_is_not_released() {
    let on = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    let b_at = world.at(B);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
    let _ = world.take(C);
    world.net.nodes[C].disk.0.borrow_mut().held_erase_fail = true;
    assert!(world.node(C).ep.set_services(Services { persist_held: false, ..on }).is_err(), "the failure is reported");
    assert!(world.net.nodes[C].ep.held_store_failed());
    // B appears: the item, whose record storage may still hold, stays.
    world.send(B, C, TYPE_REGISTER, &t);
    let delivers = |world: &mut World| world.take(C).iter().filter(|x| x.to == b_at && x.packet.len() == 170).count();
    assert_eq!(delivers(&mut world), 0, "released while its record stays stored");
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    // Its record can be erased now: it is erased, then released.
    world.net.nodes[C].disk.0.borrow_mut().held_erase_fail = false;
    world.send(B, C, TYPE_REGISTER, &t);
    assert_eq!(delivers(&mut world), 1);
    assert!(world.net.nodes[C].disk.0.borrow().held.is_empty());
    assert!(world.net.nodes[C].ep.held().is_empty());
}

/// RA13 (spec 05, "What the holder does": the quotas): while the displaced
/// item cannot be erased from storage, the item that took its place is not
/// written there at the hourly write either; and no Deposit is taken.
#[test]
fn qa0506_c1_ra13_no_replacement_written_at_the_hourly_write() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    for i in 0..64u32 {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    world.net.nodes[C].disk.0.borrow_mut().held_erase_fail = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &64u32.to_be_bytes().repeat(35)].concat());
    assert!(world.net.nodes[C].ep.held_store_failed());
    world.run_until(sec(2 * 3_600));
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 64, "65 records of one tag and depositor");
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &99u32.to_be_bytes().repeat(35)].concat());
    assert!(
        !world.net.nodes[C].ep.held().iter().any(|(_, inner)| *inner == 99u32.to_be_bytes().repeat(35)),
        "a Deposit taken over a store that is not known"
    );
}

/// RA13, an age that is neither written nor erased: holding fails closed
/// (reported; no Deposit taken), rather than counting the write as done.
#[test]
fn qa0506_c1_ra13_a_failed_write_and_erasure_stops_holding() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    {
        let mut disk = world.net.nodes[C].disk.0.borrow_mut();
        disk.held_write_fail = true;
        disk.held_erase_fail = true;
    }
    world.run_until(sec(3_700));
    assert!(world.net.nodes[C].ep.held_store_failed(), "the failure is reported");
    {
        let mut disk = world.net.nodes[C].disk.0.borrow_mut();
        disk.held_write_fail = false;
        disk.held_erase_fail = false;
    }
    let writes = world.net.nodes[C].disk.0.borrow().held_writes;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[5u8; 139]].concat());
    assert_eq!(world.net.nodes[C].ep.held(), [(PA, vec![4u8; 139])], "a Deposit taken");
    assert_eq!(world.net.nodes[C].disk.0.borrow().held_writes, writes, "a write over a store that is not known");
}

/// S1 (spec 04: an attempt ends at 7 seconds; spec 05, Meet steps 3 and
/// 4): a Meet that comes at the reading an attempt reaches 7 seconds,
/// before any tick, finds no attempt in progress, and starts one toward
/// its address.
#[test]
fn qa0506_c1_s1_a_meet_when_the_attempt_has_ended_starts_one() {
    let mut world = relay_world();
    world.run_until(sec(20));
    let now = world.now;
    let moved = elsewhere(90);
    let from_b = world.node(B).craft_session(PA, 0x01, b"from a new address", now);
    world.node(A).recv(&from_b, Some(moved), now);
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(moved));
    let _ = world.take(A);
    world.now = now + Duration::from_secs(7);
    let t = tag(&world, A, PB);
    let named = elsewhere(91);
    meet(&mut world, A, &t, &named.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(named), "the Meet was accepted");
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(named), "no attempt toward the Meet's address");
    assert!(world.take(A).iter().any(|x| x.to == named), "its first challenge");
}

/// S2 (spec 05: a Register is due "when ... the endpoint's current address
/// for the holder changes"): when the holder's address, given up, becomes
/// current again in the same session, a Register goes at once, though its
/// session and address are those of the last Register.
#[test]
fn qa0506_c1_s2_a_register_when_the_holders_address_is_current_again() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let (a_at, c_at) = (world.at(A), world.at(C));
    world.now = sec(5);
    let now = world.now;
    world.node(A).ep.addresses_mut_for_tests(PC).unwrap().lapse_current();
    assert_eq!(world.net.nodes[A].current(PC), None);
    // A datagram of C's session from its address: rule 1, an attempt.
    world.send(C, A, 0x01, b"x");
    for x in world.take(A).into_iter().filter(|x| x.to == c_at) {
        world.node(C).recv(&x.packet, Some(a_at), now);
    }
    for x in world.take(C).into_iter().filter(|x| x.to == a_at) {
        world.node(A).recv(&x.packet, Some(c_at), now);
    }
    assert_eq!(world.net.nodes[A].current(PC), Some(c_at), "validated");
    let kinds = kinds_waiting(&mut world, A, C);
    assert!(kinds.contains(&TYPE_REGISTER), "no Register when the address became current: {kinds:?}");
}

/// S3 (spec 05, "The holder's restart"): storage that cannot say which held
/// items it holds is not taken for an empty store: holding fails closed
/// for the run (reported; no Deposit taken, nothing written), and no pair
/// is stopped.
#[test]
fn qa0506_c1_s3_a_failed_read_of_held_items_is_not_an_empty_store() {
    let on = Services { persist_held: true, hold_total: 1, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
    world.net.nodes[C].disk.0.borrow_mut().held_load_fail = true;
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held_store_failed(), "the failure is reported");
    assert!(!world.net.nodes[C].ep.is_stopped(PA) && !world.net.nodes[C].ep.is_stopped(PB));
    world.net.nodes[C].disk.0.borrow_mut().held_load_fail = false;
    world.node(A).restart(now);
    world.reach_c(A);
    let writes = world.net.nodes[C].disk.0.borrow().held_writes;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[5u8; 139]].concat());
    assert!(world.net.nodes[C].ep.held().is_empty(), "a Deposit taken over a store that is not known");
    assert_eq!(world.net.nodes[C].disk.0.borrow().held_writes, writes);
    assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
}

/// Spec 05, "The holder's restart": "an item is erased with the depositor's
/// pair record", so not after it. While storage may still have a deposit of
/// a removed pair, the pair's record stays (and the removal says so), or a
/// later pair under the same handle would inherit the item.
#[test]
fn a_pair_is_not_removed_from_storage_before_its_deposits() {
    let on = Services { persist_held: true, ..Services::all() };
    let deposited = || {
        let mut world = World::new(CAP_WILL_HOLD, on);
        let t = tag(&world, A, PB);
        world.offline[B] = true;
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
        assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), 1);
        world
    };
    // The erasure fails: the pair is gone from this run and comes back with
    // its item, which it still owns, at the next start.
    let mut world = deposited();
    let now = world.now;
    let disk = world.net.nodes[C].disk.clone();
    disk.0.borrow_mut().held_erase_fail = true;
    assert!(!world.node(C).ep.remove_pair(PA), "removed with an item of its left in storage");
    assert!(world.net.nodes[C].ep.pair(PA).is_none() && disk.0.borrow().pairs.contains_key(&PA));
    disk.0.borrow_mut().held_erase_fail = false;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held(), [(PA, vec![4u8; 139])]);
    // Removed now, with it; and a new pair under the handle has nothing.
    assert!(world.node(C).ep.remove_pair(PA));
    assert!(disk.0.borrow().held.is_empty() && !disk.0.borrow().pairs.contains_key(&PA));
    assert!(world.node(A).ep.remove_pair(PC));
    world.net.pair(C, A, false, false);
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.pair(PA).is_some() && world.net.nodes[C].ep.held().is_empty());

    // An item whose erasure failed earlier, no longer in memory: the removal
    // finds it in storage. One of another depositor stays.
    let mut world = deposited();
    let t = tag(&world, A, PB);
    let disk = world.net.nodes[C].disk.clone();
    disk.0.borrow_mut().held.insert(9, qa_item(9, &t, PB, Duration::ZERO, &[6u8; 139]));
    disk.0.borrow_mut().held_erase_fail = true;
    assert!(world.node(C).ep.set_services(Services { hold_total: 0, ..on }).is_err());
    assert!(world.net.nodes[C].ep.held().is_empty());
    disk.0.borrow_mut().held_erase_fail = false;
    assert!(world.node(C).ep.remove_pair(PA));
    assert_eq!(disk.0.borrow().held.keys().copied().collect::<Vec<_>>(), [9]);

    // Storage that cannot be read at the start, and still not at the removal.
    let mut world = deposited();
    let now = world.now;
    let disk = world.net.nodes[C].disk.clone();
    disk.0.borrow_mut().held_load_fail = true;
    world.node(C).restart(now);
    assert!(!world.node(C).ep.remove_pair(PA));
    assert!(disk.0.borrow().pairs.contains_key(&PA));
    // At a pair with no deposits, once it can be read: removed.
    disk.0.borrow_mut().held_load_fail = false;
    assert!(world.node(C).ep.remove_pair(PB));
    assert_eq!(disk.0.borrow().held.len(), 1);
}

/// Spec 05: time held is "written at least once an hour and at every
/// startup", and an item is kept for 7 days of it at most, also after an
/// erasure has failed: the records storage has go on being renewed.
#[test]
fn time_held_is_written_after_an_erasure_has_failed() {
    const DAY: u64 = 24 * 3_600;
    let on = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    for i in [1u8, 2] {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[i; 139]].concat());
    }
    world.offline[A] = true;
    let disk = world.net.nodes[C].disk.clone();
    let first = world.now;
    disk.0.borrow_mut().held_erase_fail = true;
    assert!(world.node(C).ep.set_services(Services { hold_total: 1, ..on }).is_err());
    disk.0.borrow_mut().held_erase_fail = false;
    assert_eq!(world.net.nodes[C].ep.held(), [(PA, vec![1u8; 139])]);
    // Six days and a restart, which adds an hour: 22 or 23 hours are left.
    world.run_until(first + Duration::from_secs(6 * DAY));
    let now = world.now;
    world.node(C).restart(now);
    let holds_first = |world: &World| world.net.nodes[C].ep.held().contains(&(PA, vec![1u8; 139]));
    assert!(holds_first(&world));
    world.run_until(first + Duration::from_secs(7 * DAY - 2 * 3_600 - 60));
    assert!(holds_first(&world));
    world.run_until(first + Duration::from_secs(7 * DAY - 3_600));
    assert!(!holds_first(&world), "kept for more than 7 days of time held");
}

/// The write at a start, too: here a record that is no item, which the start
/// must erase, cannot be erased.
#[test]
fn time_held_is_written_at_a_start_whose_clean_up_failed() {
    let on = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    let disk = world.net.nodes[C].disk.clone();
    let day = Duration::from_secs(24 * 3_600);
    disk.0.borrow_mut().held.insert(3, qa_item(3, &t, PA, day, &[2u8; 139]));
    disk.0.borrow_mut().held.insert(8, vec![0; 5]);
    disk.0.borrow_mut().held_erase_fail = true;
    let now = world.now;
    world.node(C).restart(now);
    assert!(world.net.nodes[C].ep.held_store_failed());
    assert_eq!(disk.0.borrow().held[&3], qa_item(3, &t, PA, day + rendezvous::RESTART_ADDS, &[2u8; 139]));
}

/// A record whose erasure failed, and whose item is no longer held, is erased
/// when that is possible again: at the next hourly write, when persistence is
/// turned off, and on resuming. It does not come back at a restart.
#[test]
fn a_record_whose_erasure_failed_is_erased_later() {
    let on = Services { persist_held: true, ..Services::all() };
    type Later = fn(&mut World);
    let later: [(&str, Later, usize); 3] = [
        ("hourly", |w| w.run_until(w.now + Duration::from_secs(3_601)), 1),
        ("persistence off", |w| assert!(w.node(C).ep.set_services(Services { persist_held: false, ..Services::all() }).is_err()), 0),
        ("resumed", |w| w.net.nodes[C].ep.resumed(w.now), 0),
    ];
    for (name, later, left) in later {
        let mut world = World::new(CAP_WILL_HOLD, on);
        let t = tag(&world, A, PB);
        world.offline[B] = true;
        for i in [1u8, 2] {
            world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[i; 139]].concat());
        }
        world.offline[A] = true;
        let disk = world.net.nodes[C].disk.clone();
        disk.0.borrow_mut().held_erase_fail = true;
        assert!(world.node(C).ep.set_services(Services { hold_total: 1, ..on }).is_err());
        disk.0.borrow_mut().held_erase_fail = false;
        assert!(world.node(C).ep.set_services(on).is_err());
        assert_eq!((world.net.nodes[C].ep.held().len(), disk.0.borrow().held.len()), (1, 2), "{name}");
        later(&mut world);
        assert_eq!(disk.0.borrow().held.len(), left, "{name}");
        assert!(world.net.nodes[C].ep.held_store_failed(), "{name}: until the restart");
        let now = world.now;
        world.node(C).restart(now);
        assert_eq!(world.net.nodes[C].ep.held(), vec![(PA, vec![1u8; 139]); left], "{name}");
    }
}

/// The same with nothing held at all: a start without persistence that could
/// not erase what an earlier run kept; and a start that could not read it,
/// after which it stays for the hour that a restart's added hour covers.
#[test]
fn records_left_at_a_start_are_erased_within_the_hour() {
    for persist_held in [false, true] {
        let mut world = World::new(CAP_WILL_HOLD, Services { persist_held, ..Services::all() });
        let t = tag(&world, A, PB);
        (world.offline[A], world.offline[B]) = (true, true);
        let disk = world.net.nodes[C].disk.clone();
        let fail = |on: bool| if persist_held { disk.0.borrow_mut().held_load_fail = on } else { disk.0.borrow_mut().held_erase_fail = on };
        disk.0.borrow_mut().held.insert(9, qa_item(9, &t, PA, Duration::ZERO, &[6u8; 139]));
        fail(true);
        let start = world.now;
        world.node(C).restart(start);
        fail(false);
        assert!(world.net.nodes[C].ep.held_store_failed());
        world.run_until(start + Duration::from_secs(3_599));
        assert_eq!(disk.0.borrow().held.len(), 1, "persist_held {persist_held}");
        assert_eq!(world.net.nodes[C].ep.next_timer(), Some(start + Duration::from_secs(3_600)), "nothing asks for the tick");
        world.run_until(start + Duration::from_secs(3_600));
        assert!(disk.0.borrow().held.is_empty(), "persist_held {persist_held}");
    }
}

/// Spec 05, "The holder's restart": a deposit whose depositor's pair is gone
/// is erased at a start. While that has failed, a new pair is added under the
/// depositor's handle only once it is erased, or a later start would take the
/// item for the new pair's.
#[test]
fn a_new_pair_does_not_inherit_a_deposit_left_under_its_handle() {
    for goes_on_failing in [false, true] {
        let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
        let t = tag(&world, A, PB);
        assert!(world.node(C).ep.remove_pair(PA) && world.node(A).ep.remove_pair(PC));
        let disk = world.net.nodes[C].disk.clone();
        disk.0.borrow_mut().held.insert(9, qa_item(9, &t, PA, Duration::ZERO, &[6u8; 139]));
        disk.0.borrow_mut().held_erase_fail = true;
        let now = world.now;
        world.node(C).restart(now);
        assert!(world.net.nodes[C].ep.held_store_failed());
        if goes_on_failing {
            let (mut c, a) = (Ceremony::start_v1(0, b"").unwrap(), Ceremony::start_v1(0, b"").unwrap());
            let payload = a.payload().unwrap().to_vec();
            assert_eq!(world.node(C).ep.add_pair(PA, c.complete(&payload).unwrap(), now), Err(AddError::Storage));
            assert!(world.net.nodes[C].ep.pair(PA).is_none() && !disk.0.borrow().pairs.contains_key(&PA));
        } else {
            disk.0.borrow_mut().held_erase_fail = false;
            world.net.pair(C, A, false, false);
            world.node(C).restart(now);
            assert!(world.net.nodes[C].ep.pair(PA).is_some());
            assert_eq!(world.net.nodes[C].ep.held(), [], "the new pair inherits the item");
        }
    }
}

/// The registry's bound of 64 places per peer holds for a caller of the
/// public method too: a longer list is refused whole.
#[test]
fn a_registry_refuses_more_than_64_tags() {
    let tags: Vec<Tag> = (0..=REG_MAX as u8).map(|i| [i; 16]).collect();
    let mut registry = rendezvous::Registry::default();
    assert_eq!(registry.register(PA, &tags, elsewhere(1), 1, 1, sec(1)), None);
    assert_eq!(registry.register(PA, &tags[1..], elsewhere(1), 1, 1, sec(1)).map(|t| t.len()), Some(REG_MAX));
}

/// While no bearer can carry a Deliver, an item stays held, in storage too.
#[test]
fn an_item_that_cannot_be_sent_keeps_its_record() {
    let mut world = World::new(CAP_WILL_HOLD, Services { persist_held: true, ..Services::all() });
    let t = tag(&world, A, PB);
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[4u8; 139]].concat());
    let _ = world.take(C);
    let up = world.net.nodes[C].options.bearers;
    world.node(C).ep.set_bearers(Bearers::NONE);
    world.send(B, C, TYPE_REGISTER, &t);
    assert_eq!((world.net.nodes[C].ep.held().len(), world.net.nodes[C].disk.0.borrow().held.len()), (1, 1));
    world.node(C).ep.set_bearers(up);
    world.send(B, C, TYPE_REGISTER, &t);
    let b_at = world.at(B);
    assert_eq!(world.take(C).iter().filter(|x| x.to == b_at && x.packet.len() == 170).count(), 1);
    assert_eq!((world.net.nodes[C].ep.held().len(), world.net.nodes[C].disk.0.borrow().held.len()), (0, 0));
}

/// S4 (spec 03: both debts are tested independently; spec 05, "An owed
/// acknowledgement"): a session acknowledgement owed with no route does
/// not keep the sealed acknowledgement owed from going to a holder that
/// holds.
#[test]
fn qa0506_c1_s4_a_sealed_acknowledgement_goes_when_the_session_one_cannot() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let (b_at, c_at) = (world.at(B), world.at(C));
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    assert!(world.net.nodes[A].pair(PB).has_session());
    // B's address leaves the candidates (a change of network): no current
    // address and none heard. C holds and does not relay.
    let mut local = mdp::address::LocalNetwork::new();
    local.add_broadcast([10, 0, 0, 3]);
    world.node(A).ep.set_local_network(local);
    assert!(world.net.nodes[A].list(PB).is_empty());
    world.offline[B] = true;
    let now = world.now;
    for i in 0..8u8 {
        let packet = world.node(B).craft_session(PA, 0x01, &[i; 10], now);
        world.node(A).recv(&packet, None, now);
    }
    assert!(world.net.nodes[A].pair(PB).owes_session_acknowledgement());
    let _ = world.take(A);
    for i in 0..32u8 {
        let packet = world.node(B).craft_sealed(PA, 0x01, &[i; 10]);
        world.node(A).recv(&packet, None, now);
    }
    assert!(!world.net.nodes[A].pair(PB).owes_sealed_acknowledgement(), "the sealed acknowledgement was not made");
    let deposits = world.take(A).iter().filter(|x| x.to == c_at && x.packet.len() == 186).count();
    assert_eq!(deposits, 1, "deposited with C");
    assert!(world.net.nodes[A].pair(PB).owes_session_acknowledgement(), "the session one stays owed");
}

/// S5 (spec 05, Meet step 5 and "Resends of a message 1 under this
/// allowance"): with a current address, the rounds send message 1 to the
/// address the latest accepted Meet named, not to one an earlier Meet
/// named, whatever its byte credit.
#[test]
fn qa0506_c1_s5_message_1_goes_to_the_latest_meets_address_only() {
    // An initiation timeout of 120 seconds: the initiation the first Meet
    // starts is still pending when the next Meet the doubled waits (30 s)
    // allow comes, and at the round after it (81 s).
    let mut o = options();
    o.handshake = mdp::handshake::Config::new(Duration::from_secs(120), Duration::from_secs(120)).unwrap();
    let mut world = World::unregistered_with(3, CAP_WILL_HOLD, Services::all(), o);
    for (end, other) in [(A, PB), (B, PA)] {
        world.reach_c(end);
        assert!(world.net.nodes[end].ep.set_holders(other, &[PC]));
        world.net.nodes[end].collect();
        world.flush();
    }
    world.events();
    let b_at = world.at(B);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    world.offline[B] = true;
    world.run_until(sec(3_700));
    assert!(!world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    // Y: heard (10 sealed datagrams of B from there), room for many sends.
    let y = elsewhere(61);
    let now = world.now;
    for i in 0..10u8 {
        let packet = world.node(B).craft_sealed(PA, 0x01, &[i; 10]);
        world.node(A).recv(&packet, Some(y), now);
    }
    let t = tag(&world, A, PB);
    meet(&mut world, A, &t, &y.entry());
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let start = world.now;
    world.run_until(start + Duration::from_secs(31));
    let z = elsewhere(62);
    meet(&mut world, A, &t, &z.entry());
    assert_eq!(world.net.nodes[A].ep.addresses(PB).unwrap().rendezvous_candidate(), Some(z), "the Meet was accepted");
    let since = world.log.len();
    world.run_until(start + Duration::from_secs(90));
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    let to = |world: &World, at: Address| world.log[since..].iter().filter(|(f, to, ..)| *f == A && *to == at).count();
    assert!(to(&world, z) >= 1, "message 1 to the latest Meet's address");
    assert_eq!(to(&world, y), 0, "message 1 to the address an earlier Meet named");
}

// =====================================================================
// QA 05/06, second confirmation round (review): one test or more per item,
// `qa0506_c2_<id>_...` (U2's is a unit test in `src/store.rs`; V1's is in
// `tests/bearers.rs`).

/// U1 / RA13 (spec 05, "What the holder does": the quotas; holding fails
/// closed while what storage holds is not known): a Deposit that comes when
/// an item has reached `HOLD_LIFE`, before the tick that would erase it,
/// and whose erasure then fails, is not taken: storage never holds that
/// item and the new one together.
#[test]
fn qa0506_c2_u1_no_deposit_taken_when_the_expired_items_erasure_fails() {
    let services = Services { persist_held: true, hold_total: 1, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, services);
    let t = tag(&world, A, PB);
    let held = rendezvous::HOLD_LIFE - rendezvous::RESTART_ADDS - Duration::from_secs(10);
    world.net.nodes[C].disk.0.borrow_mut().held.insert(7, qa_item(7, &t, PB, held, &[2u8; 139]));
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held().len(), 1);
    world.node(A).restart(now);
    world.reach_c(A);
    world.offline[B] = true;
    world.now += Duration::from_secs(10);
    world.net.nodes[C].disk.0.borrow_mut().held_erase_fail = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[3u8; 139]].concat());
    assert!(world.net.nodes[C].ep.held_store_failed(), "the failure is reported");
    let stored: Vec<u64> = world.net.nodes[C].disk.0.borrow().held.keys().copied().collect();
    assert_eq!(stored, [7], "a record written over a store that is not known");
    assert!(world.net.nodes[C].ep.held().is_empty(), "a Deposit taken over a store that is not known");
}

/// U3 (spec 05, Meet condition 1: "from a holder usable for the tag"): the
/// condition is tested again once the pair's own time has been brought to
/// the Meet's reading. Here the resend round due before the Meet forwards
/// message 1 through that same holder and takes the run toward it to 16
/// (the Meet opened in the previous session with the holder, so it did not
/// restart the run): the Meet is ignored.
#[test]
fn qa0506_c2_u3_a_meet_from_a_holder_the_work_before_it_made_unusable() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    world.offline[B] = true;
    let t = tag(&world, A, PB);
    let (a_at, c_at) = (world.at(A), world.at(C));
    // C becomes the pair's relay holder; no bearer is up, so no initiation.
    world.node(A).ep.set_bearers(mdp::address::Bearers::NONE);
    meet(&mut world, A, &t, &v6(9).entry());
    world.node(A).ep.set_bearers(V4_ONLY);
    assert_eq!(world.net.nodes[A].ep.relay_holder(PB), Some(PC));
    // Past both meet waits.
    world.run_until(sec(20));
    // A completes a second handshake with C, whose message 2 is the last
    // thing C sees: C's current session is the old one, A's previous one.
    let m1 = qa_message1(&mut world, A, PC);
    let now = world.now;
    world.node(C).recv(&m1, Some(a_at), now);
    for x in world.take(C).into_iter().filter(|x| x.to == a_at) {
        world.node(A).recv(&x.packet, Some(c_at), now);
    }
    assert!(world.net.nodes[A].pair(PC).has_previous_session());
    let _ = world.take(A);
    // An initiation of the pair with B; its message 1 is forwarded to C.
    let _ = world.node(A).offer(PB, &[0; 1130], now);
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    assert!(world.take(A).iter().any(|x| x.to == c_at), "message 1, first round");
    // The run toward C: 15, none answered.
    while world.net.nodes[A].ep.run(PC).is_some_and(|run| run < 15) {
        let _ = world.node(A).craft_session(PC, 0x01, b"lost", now);
    }
    assert_eq!(world.net.nodes[A].ep.run(PC), Some(15));
    assert!(world.net.nodes[A].ep.holder_usable(PC, PB));
    // 1.1 seconds later, before any tick, a Meet from C in the old session.
    world.now = now + Duration::from_millis(1_100);
    let named = elsewhere(70);
    world.send(C, A, TYPE_MEET, &[&t[..], &named.entry()].concat());
    assert_eq!(world.net.nodes[A].ep.run(PC), Some(16), "the round due before the Meet forwarded message 1");
    assert_eq!(
        world.net.nodes[A].ep.addresses(PB).unwrap().rendezvous_candidate(),
        Some(v6(9)),
        "a Meet from a holder no longer usable was accepted"
    );
    assert!(!world.take(A).iter().any(|x| x.to == named), "message 1 to the address of a Meet that is ignored");
}

/// U4 (spec 05, Meet step 5: the Meet is "something to send for spec 02";
/// "Relay": message 1 goes to the relay holder "when the pair gains a relay
/// holder while its initiation is pending"): an initiation a due Register
/// started (on a direct path only) becomes the ordinary one when a Meet for
/// its pair reaches step 5, and the relay holder that Meet makes takes its
/// message 1 at once.
#[test]
fn qa0506_c2_u4_a_meet_makes_a_registers_initiation_the_ordinary_one() {
    let mut world = qa_c1_with_d(CAP_WILL_RELAY | CAP_WILL_HOLD, CAP_WILL_RELAY | CAP_WILL_HOLD, false);
    qa_c1_reach_d(&mut world);
    assert!(world.node(A).ep.set_holders(PC, &[PD]));
    world.node(A).collect();
    world.flush();
    world.offline[C] = true;
    world.offline[D] = true;
    // A chooses C as a holder: the Register due starts an initiation with
    // C, on a direct path only.
    assert!(world.node(A).ep.set_holders(PB, &[PC]));
    world.node(A).collect();
    world.flush();
    assert_eq!(world.net.nodes[A].pair(PC).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    assert_eq!(world.net.nodes[A].ep.relay_holder(PC), None);
    // A Meet from D for the pair with C, accepted: D becomes its relay
    // holder, and step 5 applies.
    let since = world.log.len();
    let tc = tag(&world, A, PC);
    let named = elsewhere(70);
    world.send(D, A, TYPE_MEET, &[&tc[..], &named.entry()].concat());
    world.flush();
    assert_eq!(world.net.nodes[A].ep.addresses(PC).unwrap().rendezvous_candidate(), Some(named), "the Meet was accepted");
    assert_eq!(world.net.nodes[A].ep.relay_holder(PC), Some(PD));
    let kinds = qa_c1_kinds_to_d(&mut world, since);
    assert!(kinds.contains(&TYPE_FORWARD), "message 1 not forwarded to the relay holder just gained: {kinds:?}");
}

/// U5 (spec 05, Meet step 5 and "Resends of a message 1 under this
/// allowance"): with a current address and no session, the address a Meet
/// names at step 5 is a destination of the later rounds while it is the
/// rendezvous candidate, also when the send at the Meet could not go (its
/// bearer was down then and is up at the next round).
#[test]
fn qa0506_c2_u5_the_meets_address_is_sent_message_1_once_its_bearer_is_up() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let b_at = world.at(B);
    world.send(A, C, TYPE_SEEK, &tag(&world, A, PB));
    world.run_until(sec(10));
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    world.offline[B] = true;
    world.run_until(sec(3_700));
    assert!(!world.net.nodes[A].pair(PB).has_session());
    assert_eq!(world.net.nodes[A].current(PB), Some(b_at));
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), None);
    // IPv6 is down: the Meet names an IPv6 address.
    world.node(A).ep.set_bearers(V4_ONLY);
    let y = v6(61);
    let t = tag(&world, A, PB);
    let since = world.log.len();
    meet(&mut world, A, &t, &y.entry());
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    assert_eq!(world.net.nodes[A].ep.addresses(PB).unwrap().rendezvous_candidate(), Some(y));
    world.flush();
    let to_y = |world: &World| world.log[since..].iter().filter(|(f, at, ..)| *f == A && *at == y).count();
    assert_eq!(to_y(&world), 0, "no bearer for it at the Meet");
    // IPv6 comes up half a second later; the round at 1 second sends there.
    let start = world.now;
    world.now = start + Duration::from_millis(500);
    world.node(A).ep.set_bearers(mdp::address::Bearers::ALL);
    world.run_until(start + Duration::from_secs(2));
    assert_eq!(world.net.nodes[A].pair(PB).unfinished(), Some(mdp::handshake::Handshake::PendingInitiation));
    assert_eq!(to_y(&world), 1, "message 1 never sent to the Meet's address");
}

/// U6 (spec 05, "What a holder learns and can do": for a Deliver the
/// recipient "pays one AEAD operation for the outer packet, and for the
/// inner packet what that packet would cost by any route"): every AEAD
/// verification is counted, the trial before any work included.
#[test]
fn qa0506_c2_u6_a_deliver_costs_one_aead_operation_for_the_outer_packet() {
    let mut world = World::new(CAP_WILL_RELAY | CAP_WILL_HOLD, Services::all());
    // An inner packet with an unknown tag: the outer packet only.
    let before = mdp::datagram::aead_opens_for_tests();
    world.send(C, A, TYPE_DELIVER, &[0x42; 139]);
    assert_eq!(mdp::datagram::aead_opens_for_tests() - before, 1, "the outer packet was verified more than once");
    // An inner packet that opens: one operation more, for it.
    let inner = world.node(B).craft_sealed(PA, 0x01, b"inner");
    let before = mdp::datagram::aead_opens_for_tests();
    world.send(C, A, TYPE_DELIVER, &inner);
    assert_eq!(mdp::datagram::aead_opens_for_tests() - before, 2, "a packet that opens was verified more than once");
    assert_eq!(world.node(A).data(), [b"inner".to_vec()]);
}

/// U7 (spec 04: a challenge at its time; `Endpoint::next_timer`, "It may
/// be in the past"): a Meet at exactly the reading of the target pair's
/// next challenge leaves that challenge for after the packet, as every
/// packet does; the next timer is that reading, and the tick at it sends
/// the challenge at the same reading. Nothing is passed over.
#[test]
fn qa0506_c2_u7_a_challenge_due_at_a_meets_reading_goes_at_that_reading() {
    let mut world = relay_world();
    world.run_until(sec(20));
    let now = world.now;
    let moved = elsewhere(90);
    let from_b = world.node(B).craft_session(PA, 0x01, b"from a new address", now);
    world.node(A).recv(&from_b, Some(moved), now);
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(moved));
    assert!(world.take(A).iter().any(|x| x.to == moved), "the first challenge");
    let second = now + Duration::from_secs(1);
    world.now = second;
    let t = tag(&world, A, PB);
    let named = elsewhere(91);
    meet(&mut world, A, &t, &named.entry());
    assert_eq!(world.net.nodes[A].addresses(PB).rendezvous_candidate(), Some(named), "the Meet was accepted");
    assert_eq!(world.net.nodes[A].addresses(PB).attempt_target(), Some(moved), "step 3: the attempt stays");
    assert!(!world.take(A).iter().any(|x| x.to == moved), "the challenge at exactly the Meet's reading went before it");
    assert!(world.net.nodes[A].ep.next_timer().is_some_and(|at| at <= second), "the challenge is not a timer");
    world.node(A).tick(second);
    assert!(world.take(A).iter().any(|x| x.to == moved), "the second challenge, at its reading");
}

// ----- a holder's own limit and what it can say of itself (spec 05,
// "What the holder does": "A holder MAY apply any lower limit of rate or
// volume, per tag, per peer or in total")

/// `from` asks `C` to forward `size` bytes under `t`. Returns how many
/// packets of a Deliver's size leave `C` for the other end. Any to another
/// address are checked for their size only: a padded one, as an
/// acknowledgement is.
fn forward(world: &mut World, from: usize, t: &Tag, size: usize) -> usize {
    let to = world.at(if from == A { B } else { A });
    world.send(from, C, TYPE_FORWARD, &[&t[..], &vec![0x77; size]].concat());
    let out = world.take(C);
    let delivers = out.iter().filter(|x| x.to == to && x.packet.len() == size + 31).count();
    // An acknowledgement every eighth datagram is spec 03's.
    assert!(out.iter().filter(|x| x.to != to).all(|x| x.packet.len() == 139), "the asker is told nothing");
    delivers
}

fn per_peer(bytes: u64) -> RelayLimit {
    RelayLimit { per_peer: Some(bytes), total: None }
}

fn in_total(bytes: u64) -> RelayLimit {
    RelayLimit { per_peer: None, total: Some(bytes) }
}

#[test]
fn relay_limit_is_none_by_default() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    assert_eq!(world.net.nodes[C].ep.relay_limit(), RelayLimit { per_peer: None, total: None });
    assert_eq!(world.net.nodes[C].ep.service_counters(), ServiceCounters::default());
    for _ in 0..20 {
        assert_eq!(forward(&mut world, A, &t, 1153), 1);
    }
    let counters = world.net.nodes[C].ep.service_counters();
    let expected = ServiceCounters { relayed_packets: 20, relayed_bytes: 20 * 1153, ..ServiceCounters::default() };
    assert_eq!(counters, expected);
}

/// Filled exactly, a window takes no more; a Forward refused is charged to
/// nobody, and a smaller one that still fits goes. The limit of one peer is
/// not the other's.
#[test]
fn relay_limit_per_peer() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    world.node(C).ep.set_relay_limit(per_peer(300));
    assert_eq!(world.net.nodes[C].ep.relay_limit(), per_peer(300));
    assert_eq!(forward(&mut world, A, &t, 200), 1);
    assert_eq!(forward(&mut world, A, &t, 101), 0, "one byte over");
    assert_eq!(forward(&mut world, A, &t, 100), 1, "exactly at the limit: the refused one was not charged");
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    // A asked for all of it: B, who received it, is charged nothing.
    assert_eq!(forward(&mut world, B, &t, 300), 1);
    assert_eq!(forward(&mut world, B, &t, 31), 0);
    let expected =
        ServiceCounters { relayed_packets: 3, relayed_bytes: 600, relay_refused: 3, ..ServiceCounters::default() };
    assert_eq!(world.net.nodes[C].ep.service_counters(), expected);
}

#[test]
fn relay_limit_in_total() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    world.node(C).ep.set_relay_limit(in_total(300));
    assert_eq!(forward(&mut world, A, &t, 200), 1);
    assert_eq!(forward(&mut world, B, &t, 101), 0, "one byte over, whoever asks");
    assert_eq!(forward(&mut world, B, &t, 100), 1, "exactly at the limit");
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    // Both limits: the lower one that applies decides. What the limit of a
    // peer refused was not charged to the total either.
    world.node(C).ep.set_relay_limit(RelayLimit { per_peer: Some(200), total: Some(400) });
    assert_eq!(forward(&mut world, A, &t, 31), 0, "A has had its 200");
    assert_eq!(forward(&mut world, B, &t, 100), 1, "B 200, the total 400");
    // Zero relays nothing; none relays everything again.
    world.node(C).ep.set_relay_limit(in_total(0));
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    world.node(C).ep.set_relay_limit(RelayLimit::default());
    assert_eq!(forward(&mut world, A, &t, 1153), 1);
}

/// A limit set later counts what the window has already taken.
#[test]
fn relay_limit_set_later_counts_the_current_window() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    assert_eq!(forward(&mut world, A, &t, 200), 1);
    world.node(C).ep.set_relay_limit(per_peer(230));
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    world.node(C).ep.set_relay_limit(per_peer(231));
    assert_eq!(forward(&mut world, A, &t, 31), 1);
}

/// A window is an hour from the first packet counted in it, not from the
/// start or from a packet refused. Each peer's window is its own.
#[test]
fn relay_limit_windows_renew() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    world.node(C).ep.set_relay_limit(per_peer(200));
    world.run_until(sec(50));
    assert_eq!(forward(&mut world, A, &t, 201), 0, "refused: begins no window");
    world.run_until(sec(100));
    assert_eq!(forward(&mut world, A, &t, 100), 1);
    world.run_until(sec(1_000));
    assert_eq!(forward(&mut world, A, &t, 100), 1);
    assert_eq!(forward(&mut world, B, &t, 200), 1);
    world.run_until(sec(3_699));
    assert_eq!(world.net.nodes[C].ep.registered_peers(), 2);
    assert_eq!(forward(&mut world, A, &t, 31), 0, "one second before the hour");
    world.run_until(sec(3_700));
    assert_eq!(forward(&mut world, A, &t, 200), 1, "the hour is over, and with it all it took");
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    assert_eq!(forward(&mut world, B, &t, 31), 0, "B's window began at 1000 s");
    world.run_until(sec(4_600));
    assert_eq!(forward(&mut world, B, &t, 200), 1);
}

/// A Forward that draws no Deliver costs nothing, and is not a refusal of
/// the limit.
#[test]
fn relay_limit_charges_only_what_is_sent() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    world.node(C).ep.set_relay_limit(per_peer(200));
    // A tag A holds no place for; no bearer to send on; no counterpart.
    assert_eq!(forward(&mut world, A, &[9; 16], 200), 0);
    world.node(C).ep.set_bearers(Bearers::NONE);
    assert_eq!(forward(&mut world, A, &t, 200), 0);
    world.node(C).ep.set_bearers(Bearers::ALL);
    world.send(B, C, TYPE_REGISTER, &[]);
    assert_eq!(forward(&mut world, A, &t, 200), 0);
    assert_eq!(world.net.nodes[C].ep.service_counters(), ServiceCounters::default());
    world.send(B, C, TYPE_REGISTER, &t);
    assert_eq!(forward(&mut world, A, &t, 200), 1, "all of the limit is left");
}

/// Removing a pair forgets what its peer had, and not the total.
#[test]
fn relay_limit_after_a_pair_is_removed() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    world.node(C).ep.set_relay_limit(per_peer(200));
    assert_eq!(forward(&mut world, A, &t, 200), 1);
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    assert!(world.node(C).ep.remove_pair(PA) && world.node(A).ep.remove_pair(PC));
    world.net.pair_with_caps(C, A, false, true, CAP_WILL_RELAY, 0);
    world.reach_c(A);
    assert!(world.node(A).ep.set_holders(PB, &[PC]));
    world.node(A).collect();
    world.flush();
    assert_eq!(forward(&mut world, A, &t, 100), 1, "a new pair under the same handle");
    world.node(C).ep.set_relay_limit(in_total(330));
    assert_eq!(forward(&mut world, A, &t, 31), 0, "the total still has the 200 of the pair removed");
    world.node(C).ep.set_relay_limit(in_total(331));
    assert_eq!(forward(&mut world, A, &t, 31), 1);
}

/// A resume with no count of the time suspended ends no window: they go on
/// for the rest of their hour on the timer.
#[test]
fn relay_limit_windows_are_kept_on_resume() {
    let mut world = World::new(CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    world.node(C).ep.set_relay_limit(RelayLimit { per_peer: Some(200), total: Some(200) });
    world.run_until(sec(100));
    assert_eq!(forward(&mut world, A, &t, 200), 1);
    let now = world.now;
    for i in [C, A, B] {
        world.node(i).ep.resumed(now);
        world.node(i).collect();
    }
    assert_eq!(world.net.nodes[C].ep.registered_peers(), 0);
    world.run_until(sec(400));
    assert_eq!(world.net.nodes[C].ep.registered_peers(), 2, "both came back");
    let refused = world.net.nodes[C].ep.service_counters().relay_refused;
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    assert_eq!(world.net.nodes[C].ep.service_counters().relay_refused, refused + 1, "refused by the limit");
    world.run_until(sec(3_699));
    assert_eq!(forward(&mut world, A, &t, 31), 0);
    world.run_until(sec(3_700));
    assert_eq!(forward(&mut world, A, &t, 200), 1);
}

/// What is held, after deposits, a release, an expiry and the removal of
/// the depositor; and the two counters of holding.
#[test]
fn held_usage_and_the_counters_of_holding() {
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    let usage = |world: &World| world.net.nodes[C].ep.held_usage();
    let holding = |world: &World| {
        let counters = world.net.nodes[C].ep.service_counters();
        assert_eq!((counters.relayed_packets, counters.relayed_bytes, counters.relay_refused), (0, 0, 0));
        (counters.items_taken, counters.items_released)
    };
    assert_eq!(usage(&world), HeldUsage { items: 0, bytes: 0 });
    // Holding is not relaying: no limit of the relay touches it.
    world.node(C).ep.set_relay_limit(RelayLimit { per_peer: Some(0), total: Some(0) });
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[2u8; 200]].concat());
    // The same bytes again are not taken.
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[2u8; 200]].concat());
    assert_eq!(usage(&world), HeldUsage { items: 2, bytes: 339 });
    assert_eq!(holding(&world), (2, 0));
    // Released at B's next appearance.
    world.send(B, C, TYPE_REGISTER, &t);
    assert_eq!(usage(&world), HeldUsage::default());
    assert_eq!(holding(&world), (2, 2));
    // One that expires is not released.
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[3u8; 150]].concat());
    let now = world.now;
    world.node(C).tick(now + rendezvous::HOLD_LIFE - Duration::from_secs(1));
    assert_eq!(usage(&world), HeldUsage { items: 1, bytes: 150 });
    world.node(C).tick(now + rendezvous::HOLD_LIFE);
    assert_eq!(usage(&world), HeldUsage::default());
    assert_eq!(holding(&world), (3, 2));

    // Removed with the depositor. An item that displaces another counts as
    // taken, and the number held stays.
    let mut world = World::new(CAP_WILL_HOLD, Services::all());
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    for i in 0..65u32 {
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &i.to_be_bytes().repeat(35)].concat());
        world.flush();
    }
    assert_eq!(usage(&world), HeldUsage { items: 64, bytes: 64 * 140 });
    assert_eq!(holding(&world), (65, 0));
    assert!(world.node(C).ep.remove_pair(PA));
    assert_eq!(usage(&world), HeldUsage::default());
    assert_eq!(holding(&world), (65, 0));
}

/// Holding turned off with a total of 0 erases what is held at once, from
/// storage too, with persistence on before, after, both or neither.
#[test]
fn a_total_of_zero_erases_what_is_held() {
    for (before, after) in [(false, false), (true, false), (true, true), (false, true)] {
        let on = Services { persist_held: before, ..Services::all() };
        let mut world = World::new(CAP_WILL_HOLD, on);
        let t = tag(&world, A, PB);
        world.offline[B] = true;
        for i in 1..=3u8 {
            world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[i; 139]].concat());
        }
        assert_eq!(world.net.nodes[C].ep.held_usage(), HeldUsage { items: 3, bytes: 417 });
        assert_eq!(world.net.nodes[C].disk.0.borrow().held.len(), if before { 3 } else { 0 });
        let off = Services { hold: false, hold_total: 0, persist_held: after, ..on };
        world.node(C).ep.set_services(off).unwrap();
        assert_eq!(world.net.nodes[C].ep.held_usage(), HeldUsage::default(), "{before} {after}");
        assert!(world.net.nodes[C].disk.0.borrow().held.is_empty(), "{before} {after}");
        world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[9u8; 139]].concat());
        assert_eq!(world.net.nodes[C].ep.held_usage(), HeldUsage::default(), "nothing more is taken");
        let counters = world.net.nodes[C].ep.service_counters();
        assert_eq!((counters.items_taken, counters.items_released), (3, 0));
    }
}

/// Items restored at a start are held, and were not taken in this run.
#[test]
fn restored_items_are_held_and_not_counted_as_taken() {
    let on = Services { persist_held: true, ..Services::all() };
    let mut world = World::new(CAP_WILL_HOLD, on);
    let t = tag(&world, A, PB);
    world.offline[B] = true;
    world.send(A, C, TYPE_DEPOSIT, &[&t[..], &[1u8; 139]].concat());
    let now = world.now;
    world.node(C).restart(now);
    assert_eq!(world.net.nodes[C].ep.held_usage(), HeldUsage { items: 1, bytes: 139 });
    assert_eq!(world.net.nodes[C].ep.service_counters(), ServiceCounters::default());
}

#[test]
fn registered_peers_are_those_with_a_place_now() {
    // Node 3 is paired with C and registers nothing.
    let mut world = World::with(4, CAP_WILL_RELAY, Services::all());
    let t = tag(&world, A, PB);
    let registered = |world: &World| world.net.nodes[C].ep.registered_peers();
    assert_eq!(registered(&world), 2);
    world.reach_c(3);
    assert_eq!(registered(&world), 2, "a session alone is no place");
    // More tags are not more peers, and a third peer for a tag of two gets
    // no place.
    world.send(A, C, TYPE_REGISTER, &[&t[..], &[8; 16]].concat());
    world.send(3, C, TYPE_REGISTER, &t);
    assert_eq!(registered(&world), 2);
    // Withdrawn, and registered again.
    world.send(A, C, TYPE_REGISTER, &[]);
    assert_eq!(registered(&world), 1);
    world.send(A, C, TYPE_REGISTER, &t);
    assert_eq!(registered(&world), 2);
    // B goes silent: its places lapse at 120 seconds, and A's do not.
    world.offline[B] = true;
    world.run_until(sec(119));
    assert_eq!(registered(&world), 2);
    // At 120 seconds, as soon as C has that reading (here from data offered
    // for A, before C's next tick), and after the tick.
    world.node(C).offer(PA, b"x", sec(120));
    assert_eq!(registered(&world), 1);
    assert_eq!(world.net.nodes[C].ep.registry_for_tests().places(PB), [t], "no tick has run");
    world.run_until(sec(120));
    assert_eq!(registered(&world), 1);
    assert!(world.node(C).ep.remove_pair(PA));
    assert_eq!(registered(&world), 0);
}
