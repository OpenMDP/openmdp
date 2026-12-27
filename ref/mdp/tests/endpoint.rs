//! Spec 04 (addresses and mobility) checks that need packets, and the tests
//! of the endpoint itself: the tag table of spec 03 across pairs (QA
//! finding R8) and the storage discipline. Each test names the check in
//! `spec/04-addresses.md` it covers.
//!
//! Endpoints are driven in one process. The test carries every packet
//! itself, so it can drop one, hold one, deliver it twice or deliver it
//! from a source address of its choosing, and it supplies the time. All
//! sizes are as padded under spec 06: 139 bytes a handshake message, a path
//! challenge, a path response and a bare acknowledgement, and a datagram of
//! application data `max(139, 31 + its length)`. Where a check delivers a
//! packet of a size spec 06 does not make (79, 31), the test seals it.
//!
//! Every packet an endpoint hands out is checked as it is collected: 31 to
//! 1200 bytes, to a usable address (check 34), and to an address that is a
//! candidate, at that moment, of the pair the packet is for (check 6).
//!
//! Not here: checks 1 to 4, 16, 32, 36 and 38 and the format halves of 8,
//! 14, 17, 18, 29 and 30 are in `tests/address.rs`; the storage half of
//! check 31 against real files, and check 37 over real sockets, are in
//! `tests/udp.rs`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use mdp::address::{Address, AddressState, Bearers, LocalAddress, LocalNetwork, encode_hints};
use mdp::datagram::W;
use mdp::endpoint::{Endpoint, Event, NotSent, Offer, Options, PeerId, Storage, StorageError, StoredPair, Transmit};
use mdp::handshake::{Config, Delivered, GateState, Handshake, Pair, Receipt, SESSION_LIFETIME};
use mdp::pairing::Ceremony;

const TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_WAIT: Duration = Duration::from_secs(60);
const HOUR: Duration = SESSION_LIFETIME;

/// The two nodes of most tests, and the handle each uses for the other.
const A: usize = 0;
const B: usize = 1;
const PA: PeerId = PeerId(0);
const PB: PeerId = PeerId(1);

/// A time, in milliseconds on the test's own timer.
fn t(ms: u64) -> Duration {
    Duration::from_secs(50_000) + Duration::from_millis(ms)
}

fn sec(s: u64) -> Duration {
    t(s * 1000)
}

/// The size of a packet of `unpadded` bytes, padded under spec 06.
fn p(unpadded: usize) -> usize {
    unpadded.max(139)
}

fn v4(d: u8, port: u16) -> Address {
    Address::Udp4 { ip: [10, 0, 0, d], port }
}

/// An address no node has: a forged source, or a place a node moved to.
fn elsewhere(d: u8) -> Address {
    Address::Udp4 { ip: [172, 16, 0, d], port: 7000 + u16::from(d) }
}

fn v6(d: u8) -> Address {
    let mut ip = [0u8; 16];
    ip[0] = 0x20;
    ip[1] = 0x01;
    ip[15] = d;
    Address::Udp6 { ip, port: 9000 + u16::from(d) }
}

// ----- storage in memory

#[derive(Default)]
struct Disk {
    pairs: BTreeMap<PeerId, Vec<u8>>,
    last: BTreeMap<PeerId, Vec<u8>>,
    fail: bool,
    pair_writes: usize,
    /// Writes of a last address. An erasure is not one.
    last_writes: usize,
}

/// A [`Storage`] that keeps what it is given, and survives the endpoint.
#[derive(Clone, Default)]
struct Mem(Rc<RefCell<Disk>>);

impl Storage for Mem {
    fn load(&mut self) -> Result<Vec<StoredPair>, StorageError> {
        let disk = self.0.borrow();
        Ok(disk
            .pairs
            .iter()
            .map(|(peer, state)| StoredPair {
                peer: *peer,
                state: state.clone().into(),
                last_address: disk.last.get(peer).cloned(),
            })
            .collect())
    }

    fn store_pair(&mut self, peer: PeerId, state: &[u8]) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        if disk.fail {
            return Err(StorageError);
        }
        disk.pair_writes += 1;
        disk.pairs.insert(peer, state.to_vec());
        Ok(())
    }

    fn store_last_address(&mut self, peer: PeerId, entry: Option<&[u8]>) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        if disk.fail {
            return Err(StorageError);
        }
        // Only a write of an address counts: an erasure stores nothing.
        match entry {
            Some(entry) => {
                disk.last_writes += 1;
                disk.last.insert(peer, entry.to_vec())
            }
            None => disk.last.remove(&peer),
        };
        Ok(())
    }

    fn remove_pair(&mut self, peer: PeerId) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        disk.pairs.remove(&peer);
        disk.last.remove(&peer);
        Ok(())
    }
}

fn options() -> Options {
    Options {
        handshake: Config::new(TIMEOUT, FIRST_WAIT).unwrap(),
        persist_last_address: true,
        persist_introductions: false,
        services: mdp::rendezvous::Services::default(),
        local: LocalNetwork::new(),
        bearers: Bearers::ALL,
    }
}

// ----- one endpoint and what the test knows about it

/// What an endpoint told the application, without the handle.
#[derive(Debug, PartialEq, Eq)]
enum Ev {
    Data(Vec<u8>),
    Validated(Address),
    Stopped,
}

struct Node {
    ep: Endpoint<Mem>,
    disk: Mem,
    /// The address this node's packets come from.
    at: Address,
    options: Options,
    outbox: Vec<Transmit>,
}

impl Node {
    fn new(at: Address, options: Options) -> Self {
        let disk = Mem::default();
        let (ep, refused) = Endpoint::start(disk.clone(), options.clone(), t(0)).unwrap();
        assert!(refused.is_empty());
        Self { ep, disk, at, options, outbox: Vec::new() }
    }

    /// Takes what the endpoint has to send, checking each packet.
    fn collect(&mut self) {
        while let Some(transmit) = self.ep.poll_transmit() {
            assert!((31..=1200).contains(&transmit.packet.len()), "a packet of {} bytes", transmit.packet.len());
            assert!(transmit.to.is_usable(&LocalNetwork::new()), "check 34: a packet for {}", transmit.to);
            let candidate = self
                .ep
                .peers()
                .iter()
                .any(|peer| self.ep.addresses(*peer).unwrap().candidate(&transmit.to).is_some());
            assert!(candidate, "check 6: a packet for {}, which is no pair's candidate", transmit.to);
            // And of the pair the packet is for, not merely of some pair.
            let own = self.ep.addresses(transmit.peer).is_some_and(|a| a.candidate(&transmit.to).is_some());
            assert!(own, "check 6: a packet of pair {} for {}, which is not its candidate", transmit.peer, transmit.to);
            self.outbox.push(transmit);
        }
    }

    fn recv(&mut self, packet: &[u8], source: Option<Address>, now: Duration) {
        self.ep.receive(packet, source, now);
        self.collect();
    }

    fn offer(&mut self, peer: PeerId, data: &[u8], now: Duration) -> Offer {
        let offer = self.ep.send(peer, data, now);
        self.collect();
        offer
    }

    fn tick(&mut self, now: Duration) {
        self.ep.tick(now);
        self.collect();
    }

    fn report(&mut self, peer: PeerId, local: Address, now: Duration) {
        self.ep.local_report(peer, local, now);
        self.collect();
    }

    /// The packets waiting to leave, taken out.
    fn out(&mut self) -> Vec<Transmit> {
        std::mem::take(&mut self.outbox)
    }

    /// The sizes of the packets waiting to leave, which are taken out.
    fn sizes(&mut self) -> Vec<usize> {
        self.out().iter().map(|transmit| transmit.packet.len()).collect()
    }

    /// The sizes and destinations of the packets waiting to leave.
    fn sent(&mut self) -> Vec<(usize, Address)> {
        self.out().iter().map(|transmit| (transmit.packet.len(), transmit.to)).collect()
    }

    fn events(&mut self) -> Vec<Ev> {
        let mut all = Vec::new();
        while let Some(event) = self.ep.poll_event() {
            all.push(match event {
                Event::Data { data, .. } => Ev::Data(data.to_vec()),
                Event::Validated { address, .. } => Ev::Validated(address),
                Event::Stopped { .. } => Ev::Stopped,
            });
        }
        all
    }

    fn addresses(&self, peer: PeerId) -> &AddressState {
        self.ep.addresses(peer).unwrap()
    }

    fn pair(&self, peer: PeerId) -> &Pair {
        self.ep.pair(peer).unwrap()
    }

    fn current(&self, peer: PeerId) -> Option<Address> {
        self.addresses(peer).current()
    }

    /// `(rx, tx, probes)` of a candidate, or `None` if it is not one.
    fn counts(&self, peer: PeerId, address: Address) -> Option<(u128, u128, u8)> {
        self.addresses(peer).candidate(&address).map(|c| (c.rx(), c.tx(), c.probes()))
    }

    fn list(&self, peer: PeerId) -> Vec<Address> {
        self.addresses(peer).candidates().iter().map(|c| c.address()).collect()
    }

    /// Everything spec 04 keeps for a pair, as text, to show that
    /// something left it unchanged.
    fn picture(&self, peer: PeerId) -> String {
        format!("{:?}", self.addresses(peer))
    }

    /// A restart: the endpoint is rebuilt from what its storage holds.
    fn restart(&mut self, now: Duration) {
        let (ep, refused) = Endpoint::start(self.disk.clone(), self.options.clone(), now).unwrap();
        assert!(refused.is_empty());
        self.ep = ep;
        self.outbox.clear();
        self.collect();
    }

    fn craft<R>(&mut self, peer: PeerId, f: impl FnOnce(&mut Pair) -> R) -> R {
        self.ep.with_pair_for_tests(peer, f).unwrap()
    }

    /// A sealed datagram of any type that this node's pair makes without
    /// the endpoint's rules: type `0x01` for application data nobody
    /// offered, `0x04` and `0x05` for what must never be sealed.
    fn craft_sealed(&mut self, peer: PeerId, typ: u8, content: &[u8]) -> Vec<u8> {
        let disk = self.disk.clone();
        self.craft(peer, |pair| {
            let pending = pair.seal_type_for_tests(typ, content).unwrap();
            let snapshot = pair.to_bytes();
            disk.0.borrow_mut().pairs.insert(peer, snapshot.to_vec());
            assert!(pair.stored(&snapshot));
            pair.release(pending).unwrap()
        })
    }

    /// A sealed datagram as [`Self::craft_sealed`] makes it, with no padding
    /// at all: a packet no conformant endpoint makes (spec 06), for checks
    /// that deliver a size spec 06 does not make.
    fn craft_sealed_unpadded(&mut self, peer: PeerId, typ: u8, content: &[u8]) -> Vec<u8> {
        let disk = self.disk.clone();
        self.craft(peer, |pair| {
            let pending = pair.seal_unpadded_for_tests(typ, content).unwrap();
            let snapshot = pair.to_bytes();
            disk.0.borrow_mut().pairs.insert(peer, snapshot.to_vec());
            assert!(pair.stored(&snapshot));
            pair.release(pending).unwrap()
        })
    }

    /// A datagram of any type in this node's current session.
    fn craft_session(&mut self, peer: PeerId, typ: u8, content: &[u8], now: Duration) -> Vec<u8> {
        self.craft(peer, |pair| pair.session_type_for_tests(typ, content, now).unwrap())
    }

    /// Opens a packet with this node's pair directly, to read its content.
    /// The endpoint does not see it.
    fn open(&mut self, peer: PeerId, packet: &[u8], now: Duration) -> Delivered {
        let disk = self.disk.clone();
        self.craft(peer, |pair| {
            let Receipt::Opened(opened) = pair.receive(packet, now) else { panic!("the packet did not open") };
            let snapshot = pair.to_bytes();
            disk.0.borrow_mut().pairs.insert(peer, snapshot.to_vec());
            assert!(pair.stored(&snapshot));
            pair.deliver(opened, now).unwrap()
        })
    }
}

struct Net {
    nodes: Vec<Node>,
}

impl Net {
    /// `n` endpoints with no pairs. Node `i` is at `10.0.0.(i+1)`.
    fn new(n: usize) -> Self {
        Self::with_options(n, options())
    }

    fn with_options(n: usize, options: Options) -> Self {
        let nodes = (0..n).map(|i| Node::new(v4(i as u8 + 1, 4001 + i as u16), options.clone())).collect();
        Self { nodes }
    }

    /// Pairs nodes `i` and `j`. Node `i` calls the other `PeerId(j)`, and
    /// holds its address as a hint if `i_knows_j`.
    fn pair(&mut self, i: usize, j: usize, i_knows_j: bool, j_knows_i: bool) {
        let hints = |node: &Node, given: bool| {
            if given { encode_hints(&[LocalAddress::established_locally(node.at)], &LocalNetwork::new()) } else { Vec::new() }
        };
        let mut ci = Ceremony::start_v1(0, &hints(&self.nodes[i], j_knows_i)).unwrap();
        let mut cj = Ceremony::start_v1(0, &hints(&self.nodes[j], i_knows_j)).unwrap();
        let (pi, pj) = (ci.payload().unwrap().to_vec(), cj.payload().unwrap().to_vec());
        self.nodes[i].ep.add_pair(PeerId(j as u64), ci.complete(&pj).unwrap(), t(0)).unwrap();
        self.nodes[j].ep.add_pair(PeerId(i as u64), cj.complete(&pi).unwrap(), t(0)).unwrap();
    }

    /// Delivers everything `from` has waiting to `to`, from `from`'s own
    /// address, and returns the sizes. Every packet must be for `to`.
    fn pass(&mut self, from: usize, to: usize, now: Duration) -> Vec<usize> {
        let (source, destination) = (self.nodes[from].at, self.nodes[to].at);
        let packets = self.nodes[from].out();
        for transmit in &packets {
            assert_eq!(transmit.to, destination, "a packet of {} bytes went elsewhere", transmit.packet.len());
            self.nodes[to].recv(&transmit.packet, Some(source), now);
        }
        packets.iter().map(|transmit| transmit.packet.len()).collect()
    }

    /// Carries packets between the nodes, each to the node at its
    /// destination address and from its sender's address, until none is
    /// waiting. A packet for an address no node has is lost.
    fn flush(&mut self, now: Duration) {
        loop {
            let mut moved = false;
            for from in 0..self.nodes.len() {
                let source = self.nodes[from].at;
                for transmit in self.nodes[from].out() {
                    if let Some(to) = self.nodes.iter().position(|node| node.at == transmit.to) {
                        self.nodes[to].recv(&transmit.packet, Some(source), now);
                        moved = true;
                    }
                }
            }
            if !moved {
                return;
            }
        }
    }

    fn a(&mut self) -> &mut Node {
        &mut self.nodes[A]
    }

    fn b(&mut self) -> &mut Node {
        &mut self.nodes[B]
    }
}

/// Two paired endpoints. `a` holds `b`'s address as a hint if `a_knows_b`.
fn duo(a_knows_b: bool, b_knows_a: bool) -> Net {
    let mut net = Net::new(2);
    net.pair(A, B, a_knows_b, b_knows_a);
    net
}

/// Two endpoints after a handshake started by `a` at `now`, with every
/// packet delivered: each holds a current session and the other's address
/// as current.
fn established(now: Duration) -> Net {
    let mut net = duo(true, false);
    assert_eq!(net.a().offer(PB, b"first", now), Offer::HandshakeStarted);
    net.flush(now);
    let (at_a, at_b) = (net.a().at, net.b().at);
    assert_eq!((net.a().current(PB), net.b().current(PA)), (Some(at_b), Some(at_a)));
    assert!(net.a().pair(PB).has_session() && net.b().pair(PA).has_session());
    assert_eq!(net.a().events(), [Ev::Validated(at_b)]);
    assert_eq!(net.b().events(), [Ev::Validated(at_a)]);
    net
}

/// Application data from `from` reaches `to`, in one packet to `to`'s own
/// address.
fn flows(net: &mut Net, from: usize, to: usize, now: Duration) -> bool {
    let (peer_to, data) = (PeerId(to as u64), format!("from {from} at {now:?}").into_bytes());
    if net.nodes[from].offer(peer_to, &data, now) != Offer::Sent {
        return false;
    }
    let sizes = net.pass(from, to, now);
    net.flush(now);
    sizes == [p(31 + data.len())] && net.nodes[to].events().contains(&Ev::Data(data))
}

/// The fixture of check 21: a handshake in which the initiator's three
/// challenges are lost. At `sec(7)` its attempt has failed; it holds a
/// current session and no current address, with `rx` 139 and `tx` 417 for
/// the responder's address. The responder holds the session as pending and
/// has sent message 2 three times.
fn challenges_lost() -> Net {
    let mut net = duo(true, false);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.pass(B, A, sec(0)), [139]);
    assert_eq!(net.a().sizes(), [139], "the first challenge, lost");
    for (s, tx) in [(1, 278), (3, 417)] {
        net.a().tick(sec(s));
        net.b().tick(sec(s));
        assert_eq!(net.a().sizes(), [139]);
        assert_eq!(net.b().sizes(), [139], "message 2 again, lost");
        let at_b = net.b().at;
        assert_eq!(net.a().counts(PB, at_b), Some((139, tx, 1)));
    }
    net.a().tick(sec(7));
    net.b().tick(sec(7));
    assert!(net.a().sizes().is_empty() && net.b().sizes().is_empty());
    let (at_a, at_b) = (net.a().at, net.b().at);
    assert_eq!((net.a().current(PB), net.a().addresses(PB).attempt_target()), (None, None));
    assert!(net.a().pair(PB).has_session());
    assert_eq!(net.a().counts(PB, at_b), Some((139, 417, 1)));
    assert_eq!(net.b().pair(PA).unfinished(), Some(Handshake::PendingResponse));
    assert_eq!(net.b().counts(PA, at_a), Some((139, 417, 0)));
    net
}

// ---------------------------------------------------------------------
// The tag table (spec 03, "Tag table"; QA finding R8)

/// A packet with an unknown tag costs one lookup: it is offered to no pair
/// and no AEAD operation runs, however many pairs the endpoint has.
#[test]
fn r8_an_unknown_tag_costs_one_lookup_and_nothing_else() {
    let mut net = Net::new(4);
    for peer in 1..4 {
        net.pair(0, peer, true, true);
    }
    assert_eq!(net.nodes[0].offer(PeerId(1), b"x", sec(0)), Offer::HandshakeStarted);
    net.flush(sec(0));
    let hub = &mut net.nodes[0];
    hub.events();
    assert!(hub.ep.table_is_exact_for_tests());
    // Three sealed windows of 2W, and one session of W.
    assert_eq!(hub.ep.table_len_for_tests() as u64, 3 * 2 * W + W);

    let before = hub.ep.table_stats_for_tests();
    let picture: Vec<String> = (1..4).map(|p| hub.picture(PeerId(p))).collect();
    for (i, len) in [31usize, 32, 79, 500, 1200].into_iter().enumerate() {
        let stranger = vec![0xa5u8 ^ i as u8; len];
        hub.recv(&stranger, Some(elsewhere(1)), sec(1));
        hub.recv(&stranger, None, sec(1));
    }
    let after = hub.ep.table_stats_for_tests();
    assert_eq!(after.lookups, before.lookups + 10, "one lookup each");
    assert_eq!(after.offers, before.offers, "no pair was asked");
    assert_eq!(after.aead_attempts, before.aead_attempts, "no cryptographic work");
    // A packet of an illegal size is dropped before the table is consulted.
    for len in [0usize, 7, 8, 30, 1201, 5000] {
        hub.recv(&vec![1u8; len], Some(elsewhere(1)), sec(1));
    }
    assert_eq!(hub.ep.table_stats_for_tests(), after);
    assert!(hub.out().is_empty() && hub.events().is_empty(), "and none of them is answered");
    assert_eq!(picture, (1..4).map(|p| hub.picture(PeerId(p))).collect::<Vec<_>>());

    // A known tag is offered to the one pair that registered it.
    assert!(flows(&mut net, 1, 0, sec(2)));
    let hub = &mut net.nodes[0];
    let now = hub.ep.table_stats_for_tests();
    assert_eq!((now.lookups, now.offers, now.aead_attempts), (after.lookups + 1, after.offers + 1, after.aead_attempts + 1));
}

/// The table holds exactly what the pairs accept, at every step: as sealed
/// windows move, as sessions are made, promoted, replaced and discarded,
/// and as pairs come and go.
#[test]
fn r8_the_table_follows_the_pairs() {
    let mut net = Net::new(3);
    let exact = |net: &Net, what: &str| {
        for (i, node) in net.nodes.iter().enumerate() {
            assert!(node.ep.table_is_exact_for_tests(), "node {i}: {what}");
        }
    };
    assert_eq!(net.nodes[0].ep.table_len_for_tests(), 0);
    net.pair(0, 1, true, true);
    net.pair(0, 2, true, true);
    exact(&net, "two new pairs");
    assert_eq!(net.nodes[0].ep.table_len_for_tests() as u64, 4 * W);

    // A handshake, step by step.
    assert_eq!(net.nodes[0].offer(PeerId(1), b"x", sec(0)), Offer::HandshakeStarted);
    exact(&net, "message 1 sealed");
    net.pass(0, 1, sec(0));
    exact(&net, "message 1 opened, a session pending at the responder");
    assert_eq!(net.nodes[1].ep.table_len_for_tests() as u64, 2 * W + W);
    net.pass(1, 0, sec(0));
    exact(&net, "completed");
    net.pass(0, 1, sec(0));
    exact(&net, "promoted");
    net.flush(sec(0));
    exact(&net, "validated");

    // Sealed windows move: 40 sealed datagrams, delivered out of order.
    net.nodes[0].events();
    let packets: Vec<Vec<u8>> = (0..40).map(|i| net.nodes[2].craft_sealed(PeerId(0), 0x01, &[i])).collect();
    for packet in packets.iter().rev() {
        net.nodes[0].recv(packet, None, sec(1));
        assert!(net.nodes[0].ep.table_is_exact_for_tests());
    }
    assert_eq!(net.nodes[0].events().len(), 40);
    net.nodes[0].out();

    // Session windows move, in both directions.
    for i in 0..(2 * W) {
        assert!(flows(&mut net, (i % 2) as usize, ((i + 1) % 2) as usize, sec(2)));
        exact(&net, "session datagrams");
    }
    // A session reaches its time limit.
    net.nodes[0].tick(sec(2) + HOUR);
    net.nodes[1].tick(sec(2) + HOUR);
    exact(&net, "sessions gone by time");
    assert!(!net.nodes[0].pair(PeerId(1)).has_session());
    assert_eq!(net.nodes[0].ep.table_len_for_tests() as u64, 4 * W);
    // A packet of the session that is gone now has an unknown tag.
    let later = sec(3) + HOUR;
    assert_eq!(net.nodes[1].offer(PeerId(0), b"again", later), Offer::SentAndHandshakeStarted);
    exact(&net, "a second handshake");
    net.flush(later);
    exact(&net, "and its session");
    assert!(flows(&mut net, 0, 1, later));

    // The run rule discards a session: its tags leave the table.
    for _ in 0..W {
        net.nodes[1].offer(PeerId(0), b"into the void", later);
        net.nodes[1].out();
    }
    assert!(!net.nodes[1].pair(PeerId(0)).has_session());
    exact(&net, "discarded by the run rule");

    // A pair is removed: its tags go, and its packets find no entry.
    let packet = net.nodes[2].craft_sealed(PeerId(0), 0x01, b"late");
    assert!(net.nodes[0].ep.remove_pair(PeerId(2)));
    exact(&net, "a pair removed");
    net.nodes[0].events();
    let before = net.nodes[0].ep.table_stats_for_tests();
    let at_2 = net.nodes[2].at;
    net.nodes[0].recv(&packet, Some(at_2), later);
    let after = net.nodes[0].ep.table_stats_for_tests();
    assert_eq!((after.lookups, after.offers), (before.lookups + 1, before.offers));
    assert!(net.nodes[0].events().is_empty());
    assert_eq!(net.nodes[0].ep.peers(), [PeerId(1)]);

    // A restart rebuilds the table from the stored pairs.
    net.nodes[0].restart(later);
    exact(&net, "after a restart");
    assert_eq!(net.nodes[0].ep.table_len_for_tests() as u64, 2 * W);
}

/// Spec 03, "Tag table", step 2: if several entries share a tag, each is
/// tried. The entry that does not open the packet is left as it was.
#[test]
fn r8_entries_that_share_a_tag_are_each_tried() {
    let mut net = Net::new(3);
    net.pair(0, 1, true, true);
    net.pair(0, 2, true, true);
    let packet = net.nodes[1].craft_sealed(PeerId(0), 0x01, b"for the pair with node 1");
    let tag: [u8; 8] = packet[..8].try_into().unwrap();
    // The pair with node 2 is listed first under that tag.
    let hub = &mut net.nodes[0];
    hub.ep.share_tag_for_tests(tag, PeerId(2));
    let other = hub.picture(PeerId(2));
    let other_state = hub.disk.0.borrow().pairs[&PeerId(2)].clone();
    let before = hub.ep.table_stats_for_tests();
    hub.recv(&packet, None, sec(0));
    let after = hub.ep.table_stats_for_tests();
    assert_eq!((after.lookups, after.offers), (before.lookups + 1, before.offers + 2), "both were tried");
    assert_eq!(hub.events(), [Ev::Data(b"for the pair with node 1".to_vec())]);
    assert_eq!(hub.picture(PeerId(2)), other);
    assert_eq!(hub.disk.0.borrow().pairs[&PeerId(2)], other_state, "the other pair's stored state is untouched");
    assert_eq!(hub.pair(PeerId(2)).sealed_debt(), 0);
    assert_eq!(hub.pair(PeerId(1)).sealed_debt(), 1);
}

// ---------------------------------------------------------------------
// Storage

/// Nothing is released or acted on before the write that covers it. Every
/// packet an endpoint hands out, and every piece of data it delivers, is
/// already reflected in what storage holds.
#[test]
fn storage_every_release_is_covered_by_a_write() {
    let mut net = duo(true, false);
    let stored = |node: &Node, peer: PeerId| {
        let bytes = node.disk.0.borrow().pairs[&peer].clone();
        Pair::from_bytes(&bytes, sec(0)).expect("what is stored is a whole state")
    };
    // Message 1: the stored state has moved past its counter and holds
    // the marker and the pending gate, before the packet exists outside.
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.a().outbox.len(), 1);
    let on_disk = stored(net.a(), PB);
    assert_eq!((on_disk.next_counter(), on_disk.marker()), (1, Some(0)));
    assert_eq!(on_disk.gate(), GateState::Closed, "found pending at startup, so closed");
    // Message 2: the stored state holds the consumed message 1 and `r`.
    net.pass(A, B, sec(0));
    assert_eq!(net.b().outbox.len(), 1);
    let on_disk = stored(net.b(), PA);
    assert_eq!((on_disk.next_counter(), on_disk.answered(), on_disk.sealed_debt()), (1, Some(0), 0));
    net.flush(sec(0));
    // Sealed data delivered to the application: its consumption is stored.
    let packet = net.a().craft_sealed(PB, 0x01, b"sealed");
    let writes = net.b().disk.0.borrow().pair_writes;
    net.b().recv(&packet, None, sec(1));
    assert_eq!(net.b().events(), [Ev::Validated(v4(1, 4001)), Ev::Data(b"sealed".to_vec())]);
    assert!(net.b().disk.0.borrow().pair_writes > writes);
    assert_eq!(stored(net.b(), PA).sealed_debt(), 1);
    // Whatever was delivered cannot be delivered again after a restart.
    net.b().restart(sec(2));
    net.b().recv(&packet, None, sec(2));
    assert!(net.b().events().is_empty());
}

/// A failed write stops the pair: the packet that needed it is not
/// released, nothing is sent in answer, and the pair is used no more.
#[test]
fn storage_a_failed_write_stops_the_pair() {
    // At the receive write: message 1 opens, the write fails, no reply.
    let mut net = duo(true, false);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out();
    net.b().disk.0.borrow_mut().fail = true;
    net.b().recv(&message1[0].packet, Some(v4(1, 4001)), sec(0));
    assert!(net.b().out().is_empty(), "no message 2");
    assert_eq!(net.b().events(), [Ev::Stopped]);
    assert!(net.b().ep.is_stopped(PA));
    assert_eq!(net.b().ep.table_len_for_tests(), 0, "its tags are gone: its packets cost one lookup");
    assert_eq!(net.b().offer(PA, b"y", sec(1)), Offer::NotSent(NotSent::Stopped));
    net.b().tick(sec(100));
    assert!(net.b().out().is_empty() && net.b().events().is_empty());
    // Stored state is as it was before the packet arrived.
    net.b().disk.0.borrow_mut().fail = false;
    net.b().restart(sec(200));
    assert!(!net.b().ep.is_stopped(PA));
    assert_eq!(net.b().pair(PA).sealed_debt(), 0);

    // At the send write: the sealed packet is never released.
    let mut net = duo(true, false);
    net.a().disk.0.borrow_mut().fail = true;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::NotSent(NotSent::Stopped));
    assert!(net.a().out().is_empty());
    assert_eq!(net.a().events(), [Ev::Stopped]);

    // At the write for application data: it is not delivered.
    let mut net = established(sec(0));
    let packet = net.a().craft_sealed(PB, 0x01, b"never delivered");
    net.b().disk.0.borrow_mut().fail = true;
    net.b().recv(&packet, None, sec(1));
    assert_eq!(net.b().events(), [Ev::Stopped]);
    assert!(net.b().out().is_empty());

    // A new pair that cannot be stored is not started.
    let mut net = Net::new(2);
    net.a().disk.0.borrow_mut().fail = true;
    let mut ours = Ceremony::start_v1(0, b"").unwrap();
    let theirs = Ceremony::start_v1(0, b"").unwrap();
    let record = ours.complete(theirs.payload().unwrap()).unwrap();
    assert!(net.a().ep.add_pair(PB, record, sec(0)).is_err());
    assert!(net.a().ep.peers().is_empty());
}

/// A stored state that is not whole is refused at startup, and the other
/// pairs start.
#[test]
fn storage_a_damaged_pair_is_refused_at_startup() {
    let mut net = Net::new(3);
    net.pair(0, 1, true, true);
    net.pair(0, 2, true, true);
    let disk = net.nodes[0].disk.clone();
    {
        let mut inner = disk.0.borrow_mut();
        let state = inner.pairs.get_mut(&PeerId(1)).unwrap();
        let cut = state.len() / 2;
        state.truncate(cut);
    }
    let (ep, refused) = Endpoint::start(disk, options(), sec(0)).unwrap();
    assert_eq!(refused, [PeerId(1)]);
    assert_eq!(ep.peers(), [PeerId(2)]);
    assert!(ep.table_is_exact_for_tests());
}

// ---------------------------------------------------------------------
// Spec 04 checks

#[test]
fn check_02_no_address_learned_from_a_peer_becomes_a_hint() {
    // `a` learns `b`'s address as a candidate, receives path responses
    // whose `observed` is `a`'s own address as `b` sees it, and holds a
    // hint from `b`.
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    assert_eq!(net.a().list(PB), [at_b]);
    // Its hints for another pairing are made from what it established
    // locally and from nothing else: the function takes nothing else.
    let own = [LocalAddress::established_locally(at_a)];
    let hints = encode_hints(&own, &LocalNetwork::new());
    assert_eq!(hints, at_a.entry());
    assert!(hints.len() <= 64);
    assert!(!hints.windows(at_b.entry().len()).any(|w| w == at_b.entry()), "the peer's address is not in them");
    // An interface address is not left out because a path response
    // reported the same bytes: `b` did report `at_a` as `observed`.
    assert_eq!(net.b().current(PA), Some(at_a));
}

#[test]
fn check_03_an_ipv4_mapped_source_is_recorded_and_echoed_as_kind_01() {
    let mut net = duo(true, false);
    let mapped = Address::from_socket("[::ffff:10.0.0.1]:4001".parse().unwrap());
    assert_eq!(mapped, net.a().at);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out();
    net.b().recv(&message1[0].packet, Some(mapped), sec(0));
    assert_eq!(net.b().list(PA), [v4(1, 4001)]);
    net.flush(sec(0));
    assert_eq!(net.b().current(PA), Some(v4(1, 4001)));
    // The response `b` sends to a challenge carries the address as kind
    // 0x01, in a 139-byte packet, and the entry inside says so.
    let nonce = [3u8; 8];
    let challenge = net.a().craft_session(PB, 0x04, &nonce, sec(1));
    net.b().recv(&challenge, Some(mapped), sec(1));
    let response = net.b().out();
    assert_eq!(response.len(), 1);
    assert_eq!((response[0].packet.len(), response[0].to), (139, v4(1, 4001)));
    match net.a().open(PB, &response[0].packet, sec(1)) {
        Delivered::Path { typ: 0x05, content } => {
            assert_eq!(content[..8], nonce);
            assert_eq!(content[8..], [0x01, 6, 10, 0, 0, 1, 0x0f, 0xa1]);
        }
        other => panic!("expected a path response, got {other:?}"),
    }
}

#[test]
fn check_05_what_does_not_open_changes_nothing() {
    let mut net = established(sec(0));
    let forged = elsewhere(1);
    let (at_a, at_b) = (net.a().at, net.b().at);
    // A genuine packet, opened once.
    assert_eq!(net.a().offer(PB, b"genuine", sec(1)), Offer::Sent);
    let genuine = net.a().out().remove(0).packet;
    net.b().recv(&genuine, Some(at_a), sec(1));
    assert_eq!(net.b().events(), [Ev::Data(b"genuine".to_vec())]);
    // One that has not been delivered, to alter.
    assert_eq!(net.a().offer(PB, b"altered in transit", sec(1)), Offer::Sent);
    let mut altered = net.a().out().remove(0).packet;
    *altered.last_mut().unwrap() ^= 1;
    // An attempt in progress at `b`, so that "any attempt" has something
    // to leave unchanged.
    net.b().report(PA, at_b, sec(1));
    net.b().report(PA, elsewhere(9), sec(1));
    assert_eq!(net.b().sizes(), [139]);
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(at_a));

    let picture = net.b().picture(PA);
    let stored = net.b().disk.0.borrow().pairs[&PA].clone();
    let cases: [(&str, Vec<u8>); 4] = [
        ("an unknown tag", vec![0x5a; 60]),
        ("a packet that fails to open", altered),
        ("a second copy of a packet that opened", genuine.clone()),
        ("a truncated copy", genuine[..genuine.len() - 1].to_vec()),
    ];
    for (what, packet) in &cases {
        for source in [Some(forged), Some(at_a), None] {
            net.b().recv(packet, source, sec(2));
            assert_eq!(net.b().picture(PA), picture, "{what} from {source:?}");
            assert!(net.b().out().is_empty(), "{what}: nothing is sent");
            assert!(net.b().events().is_empty(), "{what}");
        }
    }
    assert_eq!(net.b().disk.0.borrow().pairs[&PA], stored, "and nothing was written");
    assert_eq!((net.b().current(PA), net.b().addresses(PA).attempt_target()), (Some(at_a), Some(at_a)));
    assert_eq!(net.b().list(PA), [at_a]);
    // An ICMP error has no way in: `Endpoint` takes packets, application
    // data, timer readings and local reports, and a network error is none
    // of them (`Endpoint::local_report` says so). The bearer's side of
    // this is spec 06 check 6, in `tests/udp.rs`.
}

#[test]
fn check_06_nothing_is_sent_outside_the_pairs_own_candidates() {
    // One endpoint, two peers at different addresses.
    let mut net = Net::new(3);
    net.pair(0, 1, true, true);
    net.pair(0, 2, true, true);
    let (at_1, at_2) = (net.nodes[1].at, net.nodes[2].at);
    assert_eq!(net.nodes[0].offer(PeerId(1), b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.nodes[0].sent(), [(139, at_1)], "never to the other pair's candidate");
    assert_eq!(net.nodes[0].offer(PeerId(2), b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.nodes[0].sent(), [(139, at_2)]);
    for (s, expected) in [(1, 2), (3, 2), (7, 0), (15, 0)] {
        net.nodes[0].tick(sec(s));
        let sent = net.nodes[0].sent();
        assert_eq!(sent.len(), expected);
        assert!(sent.iter().all(|(_, to)| *to == at_1 || *to == at_2));
    }
    // A packet for pair 1 that opens from pair 2's address makes that
    // address a candidate of pair 1, by the rule for a packet that opens;
    // until then nothing for pair 1 went there.
    assert_eq!(net.nodes[0].list(PeerId(1)), [at_1]);
    assert_eq!(net.nodes[0].list(PeerId(2)), [at_2]);

    // An address received in a path response is sent nothing and becomes
    // no one's candidate (also check 33).
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    let claimed = elsewhere(5);
    net.b().report(PA, at_b, sec(1));
    net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests([6; 8]);
    net.b().report(PA, elsewhere(9), sec(1));
    assert_eq!(net.b().sent(), [(139, at_a)]);
    let response = net.a().craft_session(PB, 0x05, &[&[6u8; 8][..], &claimed.entry()].concat(), sec(1));
    net.b().recv(&response, Some(at_a), sec(1));
    assert_eq!(net.b().addresses(PA).attempt_target(), None, "the response counted for its nonce");
    assert_eq!(net.b().list(PA), [at_a]);
    assert!(net.b().out().is_empty());
    for s in 2..40 {
        net.b().tick(sec(s));
        assert!(flows(&mut net, B, A, sec(s)));
    }
    assert_eq!(net.b().list(PA), [at_a]);
    let disk = net.b().disk.0.borrow();
    assert_eq!(disk.last[&PA], at_a.entry(), "check 33: storage holds the validated address, not the claim");
    assert!(!disk.pairs[&PA].windows(8).any(|w| w == claimed.entry()), "nor is it in the pair state");
}

#[test]
fn check_07_cold_probes() {
    // Two hints, one on each bearer, and a peer that never answers.
    let mut net = Net::new(2);
    let (h4, h6) = (v4(2, 4002), v6(2));
    let mut ours = Ceremony::start_v1(0, b"").unwrap();
    let theirs = Ceremony::start_v1(0, &[h4.entry(), h6.entry()].concat()).unwrap();
    let record = ours.complete(theirs.payload().unwrap()).unwrap();
    net.a().ep.add_pair(PB, record, sec(0)).unwrap();
    net.a().ep.set_bearers(Bearers { udp4: true, udp6: false });
    net.a().options.bearers = Bearers { udp4: true, udp6: false };

    // Message 1 goes to the candidate on the bearer that can send: at
    // once, then no sooner than 1 second later, then no sooner than 2
    // seconds after that. Three in all, and nothing else.
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let first = net.a().out();
    assert_eq!((first.len(), first[0].packet.len(), first[0].to), (1, 139, h4));
    assert_eq!(net.a().ep.next_timer(), Some(sec(1)));
    net.a().tick(t(999));
    assert!(net.a().out().is_empty(), "not before 1 second");
    net.a().tick(sec(1));
    let second = net.a().out();
    assert_eq!(second, first, "the same bytes to the same address");
    net.a().tick(t(2_999));
    assert!(net.a().out().is_empty(), "not before 2 seconds after that");
    net.a().tick(sec(3));
    assert_eq!(net.a().out(), first);
    assert_eq!(net.a().counts(PB, h4), Some((0, 0, 3)));
    assert_eq!(net.a().counts(PB, h6), Some((0, 0, 0)), "nothing on a bearer that is down");
    for ms in (3_001..9_999).step_by(499) {
        net.a().tick(t(ms));
        assert!(net.a().out().is_empty(), "a fourth probe at {ms} ms");
    }
    assert!(!net.a().ep.believes_reachable(PB));
    // The initiation ends by its timeout; the gate then waits.
    net.a().tick(sec(10));
    assert_eq!((net.a().pair(PB).unfinished(), net.a().pair(PB).gate()), (None, GateState::Closed));
    let wait_over = sec(10) + FIRST_WAIT;
    net.a().tick(wait_over);
    assert_eq!(net.a().offer(PB, b"x", wait_over), Offer::NotSent(NotSent::NoAddress));
    assert_eq!(net.a().pair(PB).next_counter(), 1, "no message 1 is sealed for a peer not believed reachable");

    // A later initiation in the same run, with a newly sealed message 1,
    // sends nothing to the candidate that has had 3. The other bearer
    // comes up, so there is an address to start one for.
    net.a().ep.set_bearers(Bearers::ALL);
    assert!(net.a().ep.believes_reachable(PB));
    assert_eq!(net.a().offer(PB, b"x", wait_over), Offer::HandshakeStarted);
    assert_eq!(net.a().pair(PB).next_counter(), 2, "a newly sealed message 1");
    let later = net.a().out();
    assert_eq!((later.len(), later[0].to), (1, h6));
    assert_ne!(later[0].packet, first[0].packet);
    for s in [1, 3, 7] {
        net.a().tick(wait_over + Duration::from_secs(s));
        let sent = net.a().sent();
        assert!(sent.iter().all(|(size, to)| (*size, *to) == (139, h6)), "nothing to the one that had 3");
        assert_eq!(sent.len(), if s < 7 { 1 } else { 0 });
    }
    assert_eq!((net.a().counts(PB, h4), net.a().counts(PB, h6)), (Some((0, 0, 3)), Some((0, 0, 3))));

    // After a restart each loaded candidate may again receive 3.
    let restarted = wait_over + HOUR;
    net.a().options.bearers = Bearers::ALL;
    net.a().restart(restarted);
    assert_eq!((net.a().counts(PB, h4), net.a().counts(PB, h6)), (Some((0, 0, 0)), Some((0, 0, 0))));
    let gate_open = restarted + FIRST_WAIT * 4;
    net.a().tick(gate_open);
    assert_eq!(net.a().offer(PB, b"x", gate_open), Offer::HandshakeStarted);
    let mut sent = net.a().sent();
    for s in [1, 3, 7] {
        net.a().tick(gate_open + Duration::from_secs(s));
        sent.extend(net.a().sent());
    }
    assert_eq!(sent.iter().filter(|(_, to)| *to == h4).count(), 3);
    assert_eq!(sent.iter().filter(|(_, to)| *to == h6).count(), 3);
    assert_eq!(sent.len(), 6);
}

#[test]
fn check_07_message_1_to_the_current_address_is_resent_until_its_initiation_ends() {
    let mut net = established(sec(0));
    let at_b = net.b().at;
    // The session reaches its time limit; the current address stays.
    let start = sec(0) + HOUR;
    net.a().tick(start);
    assert!(!net.a().pair(PB).has_session());
    assert_eq!(net.a().current(PB), Some(at_b));
    // Spec 05, "Deposit": the data is sealed and sent to the current
    // address too; it is sealed before message 1, whose counter is its own
    // (spec 06, "Writing"; QA 05/06 P8).
    assert_eq!(net.a().offer(PB, b"x", start), Offer::SentAndHandshakeStarted);
    let mut first = net.a().out();
    assert_eq!(first.iter().map(|x| (x.packet.len(), x.to)).collect::<Vec<_>>(), [(139, at_b), (139, at_b)]);
    first.remove(0);
    // Rounds of the whole message: waits of 1, 2 and 6 seconds (each at
    // least twice the time since the first send), so sends at 1, 3 and 9
    // seconds. The next would be at 27, after the initiation has ended
    // at 10.
    let mut resent = Vec::new();
    for ms in (100..=20_000).step_by(100) {
        net.a().tick(start + Duration::from_millis(ms));
        for transmit in net.a().out() {
            assert_eq!(transmit, first[0], "the same bytes");
            resent.push(ms);
        }
    }
    assert_eq!(resent, [1_000, 3_000, 9_000]);
    // No cold probe and no allowance was spent: the address was current.
    assert_eq!(net.a().counts(PB, at_b), Some((0, 0, 0)));
}

#[test]
fn check_08_one_packet_pays_for_three_times_its_size() {
    // A 79-byte message 1, which the test seals since spec 06 makes none,
    // opens at `b` from an address that is not current; `a` then hears
    // nothing. Of the 237 bytes it allows, `b` sends one 139-byte message
    // 2; a second (278) does not fit, and no more is sent.
    let mut net = duo(true, true);
    let at_a = net.a().at;
    let disk = net.a().disk.clone();
    let message1 = net.a().craft(PB, |pair| {
        let pending = pair.initiate_unpadded_for_tests(sec(0)).unwrap();
        let snapshot = pair.to_bytes();
        disk.0.borrow_mut().pairs.insert(PB, snapshot.to_vec());
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    assert_eq!(message1.len(), 79);
    net.b().recv(&message1, Some(at_a), sec(0));
    let mut total = net.b().sizes().iter().sum::<usize>();
    for ms in (100..=30_000).step_by(100) {
        net.b().tick(t(ms));
        total += net.b().sizes().iter().sum::<usize>();
    }
    assert_eq!(total, 139);
    assert_eq!(net.b().counts(PA, at_a), Some((79, 139, 0)), "and it was given no cold probe, hint though it is");

    // A padded 139-byte message 1 allows 417: message 2 three times.
    let mut net = duo(true, true);
    let at_a = net.a().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    let mut total = net.b().sizes().iter().sum::<usize>();
    for ms in (100..=30_000).step_by(100) {
        net.b().tick(t(ms));
        total += net.b().sizes().iter().sum::<usize>();
    }
    assert_eq!(total, 417);
    assert_eq!(net.b().counts(PA, at_a), Some((139, 417, 0)));

    // A 31-byte packet, sealed by the test, opens from an address never
    // heard from before: at most 93 bytes go there, and no cold probe.
    // Padded, that is nothing: a 139-byte challenge does not fit, so no
    // attempt starts.
    let mut net = established(sec(0));
    let forged = elsewhere(1);
    let bare = net.a().craft(PB, |pair| pair.session_unpadded_for_tests(0x00, b"", sec(1)).unwrap());
    assert_eq!(bare.len(), 31);
    net.b().recv(&bare, Some(forged), sec(1));
    let mut sent = net.b().sent();
    for ms in (1_100..=20_000).step_by(100) {
        net.b().tick(t(ms));
        sent.extend(net.b().sent());
    }
    assert!(sent.iter().all(|(_, to)| *to != forged), "nothing of 93 bytes fits a 139-byte packet");
    assert_eq!(net.b().counts(PA, forged), Some((31, 0, 0)));
    assert_eq!(net.b().addresses(PA).attempt_target(), None);

    // A padded 139-byte packet from a new address allows 417: challenges
    // at 0, 1 and 3 seconds, 417 of 417.
    let mut net = established(sec(0));
    for i in 0..8u8 {
        assert_eq!(net.b().offer(PA, &[i], sec(1)), Offer::Sent);
    }
    assert_eq!(net.pass(B, A, sec(1)), [139; 8]);
    let acknowledgement = net.a().out();
    assert_eq!(acknowledgement[0].packet.len(), 139);
    net.b().recv(&acknowledgement[0].packet, Some(forged), sec(1));
    let mut sent = net.b().sent();
    for ms in (1_100..=20_000).step_by(100) {
        net.b().tick(t(ms));
        sent.extend(net.b().sent());
    }
    assert_eq!(sent, [(139, forged), (139, forged), (139, forged)], "417 of 417");
    assert_eq!(net.b().counts(PA, forged), Some((139, 417, 0)));
}

#[test]
fn check_09_a_packet_from_elsewhere_does_not_move_application_data() {
    let mut net = established(sec(0));
    let (at_a, forged) = (net.a().at, elsewhere(1));
    assert_eq!(net.a().offer(PB, b"captured", sec(1)), Offer::Sent);
    let captured = net.a().out().remove(0).packet;
    net.b().recv(&captured, Some(forged), sec(1));
    assert_eq!(net.b().events(), [Ev::Data(b"captured".to_vec())]);
    assert_eq!(net.b().sent(), [(139, forged)], "an attempt toward the new address");
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(forged));
    // Before the attempt fails.
    for ms in [1_000u64, 1_500, 4_000, 7_999] {
        assert_eq!(net.b().offer(PA, b"data", t(ms)), Offer::Sent);
        let sent = net.b().sent();
        assert!(sent.contains(&(139, at_a)), "application data goes to the current address");
        assert!(sent.iter().all(|(size, to)| *to == at_a || *size == 139), "only challenges go elsewhere");
    }
    // After it has failed.
    net.b().tick(sec(9));
    assert_eq!((net.b().addresses(PA).attempt_target(), net.b().current(PA)), (None, Some(at_a)));
    for s in 9..20 {
        assert_eq!(net.b().offer(PA, b"data", sec(s)), Offer::Sent);
        assert_eq!(net.b().sent(), [(139, at_a)]);
    }
}

#[test]
fn check_10_with_no_current_address_no_data_is_made() {
    // No session and no address at all.
    let mut net = duo(false, false);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::NotSent(NotSent::NoAddress));
    assert!(net.a().out().is_empty());
    assert_eq!(net.a().pair(PB).next_counter(), 0, "no sealed counter was used");

    // A session and no current address: nothing is made for the data.
    // Padded, the fixture leaves no room for a challenge either (556 of
    // 417): see check 21.
    let mut net = challenges_lost();
    assert_eq!(net.a().offer(PB, b"not sent", sec(8)), Offer::NotSent(NotSent::NoAddress));
    assert!(net.a().out().is_empty(), "no challenge fits, and no datagram for the data");
    assert_eq!(net.a().offer(PB, b"not sent", sec(8)), Offer::NotSent(NotSent::NoAddress));
    assert!(net.a().out().is_empty());
    assert_eq!(net.a().pair(PB).next_counter(), 1);

    // A bare acknowledgement goes to the most recently heard candidate,
    // within three times received. `b` holds a session and no current
    // address; eight datagrams open from a new address.
    let mut net = challenges_lost();
    let (at_a, moved) = (net.a().at, elsewhere(1));
    let first = net.a().craft_session(PB, 0x01, b"0", sec(8));
    net.b().recv(&first, Some(at_a), sec(8));
    // That promoted the pending session and, under rule 1, drew a
    // challenge toward `at_a` (556 of 834).
    assert_eq!(net.b().sent(), [(139, at_a)]);
    assert!(net.b().pair(PA).has_session() && net.b().current(PA).is_none());
    // (The challenge was a new datagram in the session, so the session
    // debt starts again from zero.)
    for i in 0..8u8 {
        assert!(net.b().out().is_empty(), "before the eighth: {i}");
        let packet = net.a().craft_session(PB, 0x01, &[i], sec(8));
        net.b().recv(&packet, Some(moved), sec(8));
    }
    assert_eq!(net.b().sent(), [(139, moved)], "the acknowledgement goes where the peer was last heard");
    assert_eq!(net.b().counts(PA, moved), Some((8 * 139, 139, 0)));
    assert_eq!(net.b().addresses(PA).recency(), [moved, at_a]);
    // Only within three times received: with the allowance spent, the
    // acknowledgement is not sent and its debt stays (check 12).
    net.b().ep.addresses_mut_for_tests(PA).unwrap().force_tx_for_tests(&moved, 3 * (16 * 139) - 138);
    for i in 0..8u8 {
        let packet = net.a().craft_session(PB, 0x01, &[i], sec(8));
        net.b().recv(&packet, Some(moved), sec(8));
    }
    assert!(net.b().out().is_empty(), "138 bytes of allowance are not enough for 139");
    assert!(net.b().pair(PA).owes_session_acknowledgement(), "the debt stays");
    // When another packet opens from there, the acknowledgement fits.
    let packet = net.a().craft_session(PB, 0x01, b"one more", sec(8));
    net.b().recv(&packet, Some(moved), sec(8));
    assert_eq!(net.b().sent(), [(139, moved)]);
    assert!(!net.b().pair(PA).owes_session_acknowledgement());
}

#[test]
fn check_11_message_2_goes_only_where_its_message_1_came_from() {
    // To the address message 1 opened from, and to no other candidate: at
    // once, no sooner than 1 second later, no sooner than 2 after that.
    let mut net = duo(true, true);
    let (at_a, came_from) = (net.a().at, elsewhere(1));
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out().remove(0).packet;
    assert_eq!(net.b().list(PA), [at_a], "a hint, never heard from");
    net.b().recv(&message1, Some(came_from), sec(0));
    let first = net.b().out();
    assert_eq!((first.len(), first[0].packet.len(), first[0].to), (1, 139, came_from));
    let mut times = Vec::new();
    for ms in (1..=40_000).step_by(1) {
        if ms % 1000 > 2 && ms % 1000 < 998 {
            continue;
        }
        net.b().tick(t(ms));
        for transmit in net.b().out() {
            assert_eq!(transmit, first[0], "the same bytes, to the same address");
            times.push(ms);
        }
    }
    assert_eq!(times, [1_000, 3_000], "three sends in all: 417 of 417");
    assert_eq!(net.b().counts(PA, came_from), Some((139, 417, 0)));
    assert_eq!(net.b().counts(PA, at_a), Some((0, 0, 0)), "nothing went to the hint");

    // A message 1 with no source address: message 2 is not sent on an
    // addressed bearer, and here there is no other, so it is not made.
    let mut net = duo(true, true);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out().remove(0).packet;
    net.b().recv(&message1, None, sec(0));
    assert!(net.b().out().is_empty());
    assert_eq!((net.b().pair(PA).next_counter(), net.b().pair(PA).answered(), net.b().pair(PA).unfinished()), (0, None, None));
    assert_eq!(net.b().pair(PA).sealed_debt(), 1, "spec 03 counted it as usual");
    for s in 1..20 {
        net.b().tick(sec(s));
    }
    assert!(net.b().out().is_empty());

    // Once the address has left the candidate list, message 2 is not sent
    // again. Eight packets that open from other addresses displace it.
    let mut net = duo(true, false);
    let at_a = net.a().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    let message2 = net.b().out();
    assert_eq!((message2.len(), message2[0].packet.len(), message2[0].to), (1, 139, at_a));
    for d in 1..=8u8 {
        let packet = net.a().craft_sealed(PB, 0x01, &[d]);
        net.b().recv(&packet, Some(elsewhere(d)), t(500));
    }
    assert!(!net.b().list(PA).contains(&at_a));
    assert_eq!(net.b().pair(PA).unfinished(), Some(Handshake::PendingResponse));
    net.b().out();
    for s in 1..40 {
        net.b().tick(sec(s));
        assert!(net.b().out().iter().all(|x| x.packet != message2[0].packet), "message 2 at {s} s");
    }
}

#[test]
fn check_12_a_datagram_with_no_permitted_destination_is_not_made() {
    // `b` has no address for `a`. W / 2 sealed datagrams reach it with no
    // source address: it owes a sealed acknowledgement and has nowhere to
    // send one.
    let half = (W / 2) as u8;
    let mut net = duo(true, false);
    for i in 0..half {
        let packet = net.a().craft_sealed(PB, 0x01, &[i]);
        net.b().recv(&packet, None, sec(0));
    }
    assert_eq!(net.b().events().len(), usize::from(half));
    assert_eq!(u64::from(net.b().pair(PA).sealed_debt()), W / 2);
    assert!(net.b().out().is_empty());
    assert_eq!(net.b().pair(PA).next_counter(), 0, "no bare acknowledgement was sealed");
    // It is tested again when a packet opens, and stays owed.
    let packet = net.a().craft_sealed(PB, 0x01, b"more");
    net.b().recv(&packet, None, sec(1));
    assert_eq!((u64::from(net.b().pair(PA).sealed_debt()), net.b().pair(PA).next_counter()), (W / 2 + 1, 0));
    // After a restart, with no heard candidate and no candidate at all, it
    // seals no bare acknowledgement and keeps the debt.
    net.b().restart(sec(2));
    net.b().tick(sec(3));
    assert!(net.b().out().is_empty());
    assert_eq!((u64::from(net.b().pair(PA).sealed_debt()), net.b().pair(PA).next_counter()), (W / 2 + 1, 0));
    assert!(!net.b().ep.believes_reachable(PA));

    // With a candidate that has a cold probe left and an open gate, the
    // owed acknowledgement is something to send: after the restart the
    // endpoint starts a handshake, and sealing message 1 clears the debt.
    let mut net = duo(true, true);
    let at_a = net.a().at;
    net.b().ep.set_bearers(Bearers::NONE);
    for i in 0..half {
        let packet = net.a().craft_sealed(PB, 0x01, &[i]);
        net.b().recv(&packet, None, sec(0));
    }
    assert!(net.b().out().is_empty(), "no bearer can send: nothing is made");
    assert_eq!((u64::from(net.b().pair(PA).sealed_debt()), net.b().pair(PA).next_counter()), (W / 2, 0));
    net.b().restart(sec(1));
    let probe: Vec<(usize, Address)> = net.b().outbox.iter().map(|x| (x.packet.len(), x.to)).collect();
    assert_eq!(probe, [(139, at_a)], "message 1, as a cold probe");
    let pair = net.b().pair(PA);
    assert_eq!((pair.sealed_debt(), pair.next_counter(), pair.unfinished()), (0, 1, Some(Handshake::PendingInitiation)));
    assert_eq!(net.b().counts(PA, at_a), Some((0, 0, 1)));
    // Message 1 carried the acknowledgement.
    assert_eq!(net.pass(B, A, sec(1)), [139]);
    assert_eq!(net.a().pair(PB).acknowledged(), W / 2);

    // With a closed gate there is no handshake either, until the wait has
    // run; then the endpoint starts one by itself.
    let mut net = duo(true, true);
    assert_eq!(net.b().offer(PA, b"x", sec(0)), Offer::HandshakeStarted);
    net.b().tick(sec(10));
    net.b().out();
    assert_eq!(net.b().pair(PA).gate(), GateState::Closed);
    for i in 0..half {
        let packet = net.a().craft_sealed(PB, 0x01, &[i]);
        net.b().recv(&packet, None, sec(11));
    }
    // The datagrams acknowledged `b`'s message 1? No: `a` never opened it.
    assert_eq!((u64::from(net.b().pair(PA).sealed_debt()), net.b().pair(PA).gate()), (W / 2, GateState::Closed));
    assert!(net.b().out().is_empty(), "the gate is closed");
    net.b().restart(sec(12));
    assert!(net.b().out().is_empty(), "the gate is still closed");
    // The gate closed at 10 seconds, and the last write, at 11, recorded 1
    // second of the wait. The restart continues from there.
    let waited = sec(12) + FIRST_WAIT - Duration::from_secs(1);
    net.b().tick(waited - Duration::from_millis(1));
    assert!(net.b().out().is_empty());
    net.b().tick(waited);
    assert_eq!(net.b().sent(), [(139, at_a)], "started by the endpoint itself when the wait had run");
    assert_eq!(net.b().pair(PA).sealed_debt(), 0);

    // A session acknowledgement the limit forbids is not sent and its debt
    // stays: in `check_10_with_no_current_address_no_data_is_made`.
}

#[test]
fn check_13_path_types_in_a_sealed_datagram_do_nothing() {
    let mut net = established(sec(0));
    let (at_a, at_b, forged) = (net.a().at, net.b().at, elsewhere(1));
    // An attempt in progress at `b`, with a nonce the test knows.
    net.b().report(PA, at_b, sec(1));
    net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests([6; 8]);
    net.b().report(PA, elsewhere(9), sec(1));
    assert_eq!(net.b().sizes(), [139]);

    let picture = net.b().picture(PA);
    let mut debt = net.b().pair(PA).sealed_debt();
    // `a` has sealed nothing but message 1 so far; these raise `b`'s `h`.
    for (typ, content) in [(0x04u8, &[1u8; 8][..]), (0x05, &[6; 8]), (0x05, &[&[6u8; 8][..], &at_a.entry()].concat()), (0x04, b"odd")] {
        for source in [forged, at_a] {
            let packet = net.a().craft_sealed(PB, typ, content);
            net.b().recv(&packet, Some(source), sec(1));
            // No response, no validation success, no attempt; the source
            // is not inserted, credited or moved.
            assert!(net.b().out().is_empty(), "type {typ:#04x} from {source}");
            assert_eq!(net.b().picture(PA), picture);
            assert!(net.b().events().is_empty());
            // Spec 03 consumed it and counted its sealed debt as usual.
            debt += 1;
            assert_eq!(net.b().pair(PA).sealed_debt(), debt);
            net.b().recv(&packet, Some(source), sec(1));
            assert_eq!(net.b().pair(PA).sealed_debt(), debt, "accepted once");
        }
    }
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(at_a), "the attempt is still waiting");
    // Its `ack` was applied: `b` sealed nothing, so there is nothing to
    // acknowledge, but `a`'s own view shows the datagrams were opened when
    // `b` next sends a sealed datagram. The same response in a session
    // datagram does validate.
    let genuine = net.a().craft_session(PB, 0x05, &[6; 8], sec(1));
    net.b().recv(&genuine, Some(at_a), sec(1));
    assert_eq!(net.b().addresses(PA).attempt_target(), None);
    // An endpoint never seals either type: `Pair::send_path`, the only way
    // this crate makes one, sends in the current session or not at all.
}

/// The fixture for datagrams of a previous session: `b` completes a second
/// handshake, so the session `a` still sends on is `b`'s previous one.
/// `b`'s first datagram of the new session is not delivered, so `a` has
/// not promoted and keeps sending on the old one.
fn b_holds_a_previous_session(now: Duration) -> Net {
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    let disk = net.b().disk.clone();
    let message1 = net.b().craft(PA, |pair| {
        let pending = pair.initiate(now).unwrap();
        let snapshot = pair.to_bytes();
        disk.0.borrow_mut().pairs.insert(PA, snapshot.to_vec());
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    net.a().recv(&message1, Some(at_b), now);
    assert_eq!(net.a().sent(), [(139, at_b)]);
    let message2 = net.a().craft(PB, |pair| pair.resend(now)).unwrap();
    net.b().recv(&message2, Some(at_a), now);
    // The address was current: no challenge, a bare acknowledgement.
    assert_eq!(net.b().sent(), [(139, at_a)]);
    assert!(net.b().pair(PA).has_session() && net.b().pair(PA).has_previous_session());
    assert_eq!(net.a().pair(PB).unfinished(), Some(Handshake::PendingResponse));
    net
}

#[test]
fn check_14_an_invalid_form_is_ignored_and_is_not_malformed() {
    let mut net = established(sec(0));
    let (at_a, forged) = (net.a().at, elsewhere(1));
    let nonce = [6u8; 8];
    let invalid: Vec<(u8, Vec<u8>)> = vec![
        (0x04, vec![6; 7]),
        (0x04, vec![6; 9]),
        (0x04, vec![]),
        (0x04, [&nonce[..], &at_a.entry()].concat()),
        (0x05, vec![6; 7]),
        (0x05, [&nonce[..], &[1]].concat()),
        (0x05, [&nonce[..], &[1, 3]].concat()),
        (0x05, [&nonce[..], &at_a.entry(), &[0]].concat()),
        (0x05, [&nonce[..], &at_a.entry()[..5]].concat()),
    ];
    // From an address never heard from: no response, nothing validated,
    // no attempt; the source is not inserted, credited or moved.
    let picture = net.b().picture(PA);
    for (typ, content) in &invalid {
        let packet = net.a().craft_session(PB, *typ, content, sec(1));
        net.b().recv(&packet, Some(forged), sec(1));
        assert_eq!(net.b().picture(PA), picture, "type {typ:#04x} with {} bytes", content.len());
        assert!(net.b().sent().iter().all(|(size, to)| (*size, *to) == (139, at_a)), "nothing but acknowledgements");
        assert!(net.b().events().is_empty());
    }

    // Eight such datagrams of the current session from the current
    // address draw a session acknowledgement: an invalid form is not
    // malformed under spec 03, and each counts toward the session debt.
    // The debt is first brought to zero by a datagram `b` sends.
    let mut net = established(sec(0));
    let at_a = net.a().at;
    assert_eq!(net.b().offer(PA, b"clears the debt", sec(1)), Offer::Sent);
    net.b().out();
    for i in 0..8 {
        assert!(net.b().out().is_empty(), "before the eighth: {i}");
        let (typ, content) = &invalid[i % invalid.len()];
        let packet = net.a().craft_session(PB, *typ, content, sec(1));
        net.b().recv(&packet, Some(at_a), sec(1));
    }
    assert_eq!(net.b().sent(), [(139, at_a)]);
    // A malformed datagram, by contrast, counts toward nothing.
    for _ in 0..8 {
        let packet = net.a().craft(PB, |pair| pair.session_malformed_for_tests(sec(1)).unwrap());
        net.b().recv(&packet, Some(at_a), sec(1));
    }
    assert!(net.b().out().is_empty());

    // Eight of the previous session draw none.
    let mut net = b_holds_a_previous_session(sec(1));
    let at_a = net.a().at;
    for i in 0..8 {
        let (typ, content) = &invalid[i % invalid.len()];
        let packet = net.a().craft_session(PB, *typ, content, sec(1));
        net.b().recv(&packet, Some(at_a), sec(1));
    }
    assert!(net.b().out().is_empty());
    assert!(net.b().pair(PA).has_previous_session(), "they opened in the previous session");

    // A response whose entry is of an unknown kind, of a known kind with
    // the wrong `alen`, or names an unusable address, counts for its nonce.
    let odd_entries: [Vec<u8>; 4] = [vec![0x7f, 3, 1, 2, 3], vec![0x01, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], vec![0x01, 6, 224, 0, 0, 1, 0, 0], vec![0x02, 0]];
    for entry in odd_entries {
        let mut net = established(sec(0));
        let (at_a, at_b) = (net.a().at, net.b().at);
        net.b().report(PA, at_b, sec(1));
        net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests(nonce);
        net.b().report(PA, elsewhere(9), sec(1));
        assert_eq!(net.b().addresses(PA).attempt_target(), Some(at_a));
        let response = net.a().craft_session(PB, 0x05, &[&nonce[..], &entry].concat(), sec(1));
        net.b().recv(&response, Some(at_a), sec(1));
        assert_eq!(net.b().addresses(PA).attempt_target(), None, "entry {entry:?}");
        assert_eq!(net.b().list(PA), [at_a], "and nothing was kept from it");
    }
}

#[test]
fn check_15_a_challenge_draws_exactly_one_response() {
    for source in [elsewhere(1), v6(1)] {
        let mut net = established(sec(0));
        let nonce = [0xc4u8; 8];
        let challenge = net.a().craft_session(PB, 0x04, &nonce, sec(1));
        net.b().recv(&challenge, Some(source), sec(1));
        // One response, to that address, of 139 bytes whichever kind of
        // `observed` it carries. It fits only because the challenge was
        // counted in `rx` first: 3 × 139 = 417. (Rule 1 then adds a
        // challenge of `b`'s own.)
        let sent = net.b().out();
        assert_eq!(sent.iter().map(|x| (x.packet.len(), x.to)).collect::<Vec<_>>(), [(139, source), (139, source)]);
        assert_eq!(net.b().counts(PA, source), Some((139, 278, 0)));
        // In the current session, with the same nonce and that address as
        // `observed`.
        match net.a().open(PB, &sent[0].packet, sec(1)) {
            Delivered::Path { typ: 0x05, content } => {
                assert_eq!(content[..8], nonce);
                assert_eq!(content[8..], source.entry()[..]);
            }
            other => panic!("expected a path response, got {other:?}"),
        }
        // A second copy of the challenge does not open: one response.
        net.b().recv(&challenge, Some(source), sec(1));
        assert!(net.b().out().is_empty());
    }

    // A challenge with no source address draws none, then or later.
    let mut net = established(sec(0));
    let challenge = net.a().craft_session(PB, 0x04, &[1; 8], sec(1));
    let picture = net.b().picture(PA);
    net.b().recv(&challenge, None, sec(1));
    for s in 1..10 {
        net.b().tick(sec(s));
        assert!(net.b().out().is_empty());
    }
    assert_eq!(net.b().picture(PA), picture);

    // A challenge that opens when the endpoint has no current session
    // draws none. `b`'s new session is discarded by the run rule; the
    // challenge then opens in the session that is left, the previous one.
    let mut net = b_holds_a_previous_session(sec(1));
    let at_a = net.a().at;
    while net.b().pair(PA).has_session() {
        net.b().offer(PA, b"lost", sec(1));
    }
    net.b().out();
    assert!(net.b().pair(PA).has_previous_session() && net.b().current(PA).is_none());
    let challenge = net.a().craft_session(PB, 0x04, &[1; 8], sec(1));
    net.b().recv(&challenge, Some(at_a), sec(1));
    assert_eq!(net.b().counts(PA, at_a), Some((139, 0, 0)), "it opened and was credited");
    for s in 1..10 {
        net.b().tick(sec(s));
        net.b().out();
        assert_eq!(net.b().counts(PA, at_a).map(|c| c.1), Some(0), "no response, then or later");
    }
}

#[test]
fn check_17_an_attempt_sends_at_most_three_challenges() {
    // Three distinct session datagrams with one nonce, at 0, 1 and 3
    // seconds, and the end at 7 with nothing sent and nothing changed.
    let mut net = established(sec(0));
    let (at_a, at_b, moved) = (net.a().at, net.b().at, elsewhere(1));
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, moved, sec(1));
    let mut challenges = net.a().out();
    for ms in (1_100..=9_000).step_by(100) {
        net.a().tick(t(ms));
        for transmit in net.a().out() {
            assert!([2_000, 4_000].contains(&ms), "a challenge at {ms} ms");
            challenges.push(transmit);
        }
    }
    assert_eq!(challenges.len(), 3);
    assert!(challenges.iter().all(|c| (c.packet.len(), c.to) == (139, at_b)));
    assert!(challenges[0].packet != challenges[1].packet && challenges[1].packet != challenges[2].packet, "distinct datagrams");
    assert_eq!((net.a().addresses(PB).attempt_target(), net.a().current(PB)), (None, Some(at_b)));
    assert!(net.a().events().is_empty());
    // One nonce: each of the three carries the same content.
    let contents: Vec<Vec<u8>> = challenges
        .iter()
        .map(|c| match net.b().open(PA, &c.packet, sec(9)) {
            Delivered::Path { typ: 0x04, content } => content.to_vec(),
            other => panic!("expected a challenge, got {other:?}"),
        })
        .collect();
    assert!(contents[0].len() == 8 && contents[0] == contents[1] && contents[1] == contents[2]);

    // None after it succeeds.
    let mut net = established(sec(0));
    moves(&mut net, v4(1, 5555), sec(1));
    net.flush(sec(1));
    assert_eq!(net.a().addresses(PB).attempt_target(), None, "succeeded");
    for ms in (1_100..=9_000).step_by(100) {
        net.a().tick(t(ms));
        assert!(net.a().out().is_empty(), "a challenge after success, at {ms} ms");
    }

    // A challenge the send limit forbids at its time is not sent then or
    // later. One 139-byte challenge from a new address pays for a response
    // and two challenges; the third does not fit, and room that appears
    // afterwards does not bring it back.
    let mut net = established(sec(0));
    let moved = elsewhere(1);
    let challenge = net.a().craft_session(PB, 0x04, &[1; 8], sec(1));
    net.b().recv(&challenge, Some(moved), sec(1));
    assert_eq!(net.b().sizes(), [139, 139]);
    net.b().tick(sec(2));
    assert_eq!(net.b().sizes(), [139], "417 of 417");
    net.b().tick(sec(4));
    assert!(net.b().out().is_empty(), "556 would exceed 417");
    let more = net.a().craft_session(PB, 0x01, &[0; 100], t(4_500));
    net.b().recv(&more, Some(moved), t(4_500));
    for ms in (4_600..=9_000).step_by(100) {
        net.b().tick(t(ms));
        assert!(net.b().out().is_empty(), "a forbidden challenge sent later, at {ms} ms");
    }

    // Suspended from 0.5 to 5 seconds of the attempt, as the system
    // reports on resume: no challenge is sent on resume.
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, elsewhere(1), sec(1));
    assert_eq!(net.a().sizes(), [139]);
    net.a().tick(t(1_500));
    net.a().ep.suspended(t(1_500), sec(6));
    net.a().tick(sec(6));
    assert!(net.a().out().is_empty());
    assert_eq!(net.a().addresses(PB).attempt_target(), Some(at_b), "the attempt has not ended");
    // Suspended past 7 seconds: the attempt has ended on resume.
    net.a().ep.suspended(sec(6), sec(60));
    net.a().tick(sec(60));
    assert!(net.a().out().is_empty());
    assert_eq!((net.a().addresses(PB).attempt_target(), net.a().current(PB)), (None, Some(at_b)));

    // QA pass 2, R9: a short suspension across one challenge time, from
    // 0.9 to 1.2 seconds of the attempt. That challenge is not sent on
    // resume; the one at 3 seconds, after the resume, is.
    let mut net = established(sec(0));
    let at_a = net.a().at;
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, elsewhere(1), sec(1));
    assert_eq!(net.a().sizes(), [139]);
    net.a().tick(t(1_900));
    net.a().ep.suspended(t(1_900), t(2_200));
    net.a().tick(t(2_200));
    assert!(net.a().out().is_empty(), "the challenge at 1 second passed during suspension");
    net.a().tick(sec(4));
    assert_eq!(net.a().sizes(), [139]);
    // With no suspension, a timer that is late still sends the challenge.
    let mut net = established(sec(0));
    let at_a = net.a().at;
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, elsewhere(1), sec(1));
    assert_eq!(net.a().sizes(), [139]);
    net.a().tick(t(3_900));
    assert_eq!(net.a().sizes(), [139], "late, not suspended");
}

#[test]
fn check_18_what_a_response_does_and_does_not_do() {
    let nonce = [6u8; 8];
    // An attempt at `b` toward a new address, with a nonce the test knows.
    let attempt = || {
        let mut net = established(sec(0));
        let (at_a, target) = (net.a().at, elsewhere(1));
        net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests(nonce);
        let packet = net.a().craft_session(PB, 0x01, b"moved", sec(1));
        net.b().recv(&packet, Some(target), sec(1));
        assert_eq!(net.b().sent(), [(139, target)]);
        assert_eq!((net.b().addresses(PA).attempt_target(), net.b().current(PA)), (Some(target), Some(at_a)));
        net.b().events();
        (net, at_a, target)
    };

    // The attempt's nonce, from the target: the target is current.
    let (mut net, at_a, target) = attempt();
    let response = net.a().craft_session(PB, 0x05, &nonce, sec(2));
    net.b().recv(&response, Some(target), sec(2));
    assert_eq!((net.b().current(PA), net.b().addresses(PA).attempt_target()), (Some(target), None));
    assert_eq!(net.b().events(), [Ev::Validated(target)]);
    assert_eq!(net.b().counts(PA, at_a), Some((0, 0, 0)), "the old address is an ordinary candidate");

    // Another nonce, another address, no source address, and after the
    // attempt ended: no validation success.
    let other = elsewhere(2);
    let cases: [(&str, [u8; 8], Option<Address>, u64); 5] = [
        ("another nonce", [7; 8], Some(target), 2),
        ("from another address", nonce, Some(other), 2),
        ("from the current address", nonce, Some(at_a), 2),
        ("with no source address", nonce, None, 2),
        ("after the attempt ended", nonce, Some(target), 9),
    ];
    for (what, carried, source, s) in cases {
        let (mut net, at_a, target) = attempt();
        let response = net.a().craft_session(PB, 0x05, &carried, sec(s));
        net.b().recv(&response, source, sec(s));
        assert_eq!(net.b().current(PA), Some(at_a), "{what}");
        assert!(net.b().events().is_empty(), "{what}");
        // Receipt processing still applies to the packet that carried it.
        if let Some(source) = source.filter(|s| *s != at_a) {
            assert!(net.b().counts(PA, source).unwrap().0 >= 139, "{what}: credited");
        }
        if s == 2 {
            assert_eq!(net.b().addresses(PA).attempt_target(), Some(target), "{what}: the attempt goes on");
        } else {
            // After the attempt ended, rule 1 applies under its ordinary
            // conditions: a new attempt toward that address, with a new
            // nonce, which this response does not match.
            assert_eq!(net.b().addresses(PA).attempt_target(), Some(target));
            assert_eq!(net.b().sent(), [(139, target)]);
        }
    }

    // With no attempt in progress, a response that opens from an address
    // that is not current, at the highest counter of the current session,
    // is credited and starts an attempt toward that address.
    let mut net = established(sec(0));
    let (at_a, from) = (net.a().at, elsewhere(3));
    let response = net.a().craft_session(PB, 0x05, &[&nonce[..], &at_a.entry()].concat(), sec(1));
    net.b().recv(&response, Some(from), sec(1));
    assert_eq!(net.b().counts(PA, from), Some((139, 139, 0)));
    assert_eq!((net.b().addresses(PA).attempt_target(), net.b().current(PA)), (Some(from), Some(at_a)));
    assert_eq!(net.b().sent(), [(139, from)]);
}

#[test]
fn check_19_what_starts_no_attempt() {
    // A session datagram whose counter is below the highest opened.
    let mut net = established(sec(0));
    let (at_a, forged) = (net.a().at, elsewhere(1));
    let older = net.a().craft_session(PB, 0x01, b"older", sec(1));
    let newer = net.a().craft_session(PB, 0x01, b"newer", sec(1));
    net.b().recv(&newer, Some(at_a), sec(1));
    net.b().recv(&older, Some(forged), sec(1));
    assert_eq!(net.b().events(), [Ev::Data(b"newer".to_vec()), Ev::Data(b"older".to_vec())]);
    assert_eq!(net.b().addresses(PA).attempt_target(), None, "a late packet pulls nothing back");
    assert!(net.b().out().is_empty());
    // It is an eligible packet all the same: its source is credited.
    assert_eq!(net.b().counts(PA, forged), Some((139, 0, 0)));

    // Any datagram of the previous session.
    let mut net = b_holds_a_previous_session(sec(1));
    let forged = elsewhere(1);
    for i in 0..3u8 {
        let packet = net.a().craft_session(PB, 0x01, &[i], sec(1));
        net.b().recv(&packet, Some(forged), sec(1));
    }
    assert_eq!(net.b().events().len(), 3);
    assert_eq!(net.b().addresses(PA).attempt_target(), None);
    assert!(net.b().out().is_empty());
    assert_eq!(net.b().counts(PA, forged), Some((3 * 139, 0, 0)));

    // A malformed datagram: no attempt, and its source is not inserted,
    // credited or moved in recency.
    let mut net = established(sec(0));
    let picture = net.b().picture(PA);
    for source in [elsewhere(1), net.a().at] {
        let malformed = net.a().craft(PB, |pair| pair.session_malformed_for_tests(sec(1)).unwrap());
        net.b().recv(&malformed, Some(source), sec(1));
        assert_eq!(net.b().picture(PA), picture);
        assert!(net.b().out().is_empty() && net.b().events().is_empty());
    }
    // The same datagram well formed, at the highest counter, does start
    // one: the three cases above are what stopped it.
    let good = net.a().craft_session(PB, 0x01, b"good", sec(1));
    net.b().recv(&good, Some(elsewhere(1)), sec(1));
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(elsewhere(1)));
}

#[test]
fn check_20_one_attempt_at_a_time() {
    // With an attempt in progress, a packet from a second address starts
    // none, and a response to the attempt's nonce from its target still
    // succeeds.
    let mut net = established(sec(0));
    let (at_a, at_b, first, second) = (net.a().at, net.b().at, elsewhere(1), elsewhere(2));
    let packet = net.a().craft_session(PB, 0x01, b"1", sec(1));
    net.b().recv(&packet, Some(first), sec(1));
    let challenge = net.b().out();
    assert_eq!((challenge.len(), challenge[0].to), (1, first));
    let packet = net.a().craft_session(PB, 0x01, b"2", sec(1));
    net.b().recv(&packet, Some(second), sec(1));
    assert!(net.b().out().is_empty(), "no second attempt");
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(first));
    assert_eq!(net.b().counts(PA, second), Some((139, 0, 0)), "credited, and that is all");
    // The peer answers the challenge; its answer arrives from the target.
    net.a().recv(&challenge[0].packet, Some(at_b), sec(1));
    let response = net.a().out();
    assert_eq!((response.len(), response[0].packet.len(), response[0].to), (1, 139, at_b));
    net.b().recv(&response[0].packet, Some(first), sec(1));
    assert_eq!(net.b().current(PA), Some(first));
    assert_eq!(net.b().counts(PA, at_a), Some((0, 0, 0)));

    // With a current session and a current address, a local change during
    // an attempt replaces it with one toward the current address. A
    // response to the first nonce then does not validate its former target.
    let mut net = established(sec(0));
    let (at_a, at_b, target) = (net.a().at, net.b().at, elsewhere(1));
    net.b().report(PA, at_b, sec(0));
    net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests([1; 8]);
    let packet = net.a().craft_session(PB, 0x01, b"1", sec(1));
    net.b().recv(&packet, Some(target), sec(1));
    assert_eq!(net.b().sent(), [(139, target)]);
    net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests([2; 8]);
    net.b().report(PA, elsewhere(9), sec(2));
    assert_eq!(net.b().sent(), [(139, at_a)], "a new attempt, toward the current address");
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(at_a));
    let to_first = net.a().craft_session(PB, 0x05, &[1; 8], sec(2));
    net.b().recv(&to_first, Some(target), sec(2));
    assert_eq!(net.b().current(PA), Some(at_a), "the first nonce validates nothing now");
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(at_a));
    let to_second = net.a().craft_session(PB, 0x05, &[2; 8], sec(2));
    net.b().recv(&to_second, Some(at_a), sec(2));
    assert_eq!((net.b().current(PA), net.b().addresses(PA).attempt_target()), (Some(at_a), None));
}

#[test]
fn check_21_data_is_waiting() {
    // The fixture: `rx` 139 and `tx` 417, a session, no current address.
    let mut net = challenges_lost();
    let at_b = net.b().at;
    // A datagram offered after 7 seconds starts no attempt and sends
    // nothing: a challenge would bring `tx` to 556, over 417.
    assert_eq!(net.a().offer(PB, b"waiting", sec(8)), Offer::NotSent(NotSent::NoAddress));
    assert!(net.a().out().is_empty());
    assert_eq!(net.a().addresses(PB).attempt_target(), None);
    assert_eq!(net.a().counts(PB, at_b), Some((139, 417, 1)));
    // Nor does a message 1 fit there, when spec 02 ends the session.
    net.a().tick(sec(8) + HOUR);
    assert!(!net.a().ep.believes_reachable(PB));
    assert_eq!(net.a().offer(PB, b"waiting", sec(8) + HOUR), Offer::NotSent(NotSent::NoAddress));
    assert_eq!(net.a().pair(PB).next_counter(), 1);

    // If a further 139-byte sealed datagram of the peer, delivered by the
    // test from that candidate, opens after 7 seconds, `rx` is 278, and an
    // offer then starts an attempt whose first challenge brings `tx` to
    // 556 of 834. The offered datagram is not sent.
    let mut net = challenges_lost();
    let at_b = net.b().at;
    let further = net.b().craft_sealed(PA, 0x01, b"further");
    assert_eq!(further.len(), 139);
    net.a().recv(&further, Some(at_b), sec(8));
    assert_eq!(net.a().events(), [Ev::Data(b"further".to_vec())]);
    assert!(net.a().out().is_empty());
    assert_eq!(net.a().counts(PB, at_b), Some((278, 417, 1)));
    assert_eq!(net.a().offer(PB, b"waiting", sec(8)), Offer::ValidationStarted);
    assert_eq!(net.a().sent(), [(139, at_b)], "a challenge, and no datagram for the data");
    assert_eq!(net.a().counts(PB, at_b), Some((278, 556, 1)));

    // A separate run: the initiator's first challenge is delivered at
    // once, while the responder still holds the pending session; then the
    // response, the responder's challenge and the response to that, in
    // order, before the next challenge time. Both ends validate, and the
    // initiator sends no second challenge.
    let mut net = duo(true, false);
    let (at_a, at_b) = (net.a().at, net.b().at);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.pass(B, A, sec(0)), [139]);
    assert_eq!(net.b().pair(PA).unfinished(), Some(Handshake::PendingResponse));
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert!(net.b().pair(PA).has_session(), "promoted");
    assert_eq!(net.b().counts(PA, at_a), Some((278, 417, 0)), "417 of 834");
    assert_eq!(net.pass(B, A, sec(0)), [139, 139]);
    assert_eq!(net.a().current(PB), Some(at_b));
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.b().current(PA), Some(at_a));
    for ms in (100..=8_000).step_by(100) {
        net.a().tick(t(ms));
        net.b().tick(t(ms));
        assert!(net.a().out().is_empty() && net.b().out().is_empty(), "no second challenge");
    }
    assert!(flows(&mut net, A, B, sec(9)) && flows(&mut net, B, A, sec(9)));
}

/// The four steps under "After a handshake, both ends validate", between
/// two endpoints at these addresses that hold no current address for each
/// other, with every packet 139 bytes as spec 06 pads it, whichever kind of
/// `observed` a response carries.
fn check_22(a_at: Address, b_at: Address) {
    let mut net = Net::new(2);
    net.a().at = a_at;
    net.b().at = b_at;
    net.pair(A, B, true, false);

    // Step 1. The initiator sends message 1 to its candidates, as cold
    // probes. It opens at the responder: `rx` 139, allowance 417. The
    // responder sends message 2: `tx` 139 of 417.
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.a().counts(PB, b_at), Some((0, 0, 1)));
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.b().counts(PA, a_at), Some((139, 139, 0)));

    // Step 2. Message 2 opens at the initiator: `rx` 139. It completes.
    // Rule 1 starts an attempt; its first session datagram is a path
    // challenge: `tx` 139 of 417.
    assert_eq!(net.pass(B, A, sec(0)), [139]);
    assert!(net.a().pair(PB).has_session());
    assert_eq!(net.a().addresses(PB).attempt_target(), Some(b_at));
    assert_eq!(net.a().counts(PB, b_at), Some((139, 139, 1)));
    assert_eq!(net.a().outbox.iter().map(|x| x.packet.len()).collect::<Vec<_>>(), [139]);

    // Step 3. The challenge opens at the responder and promotes the
    // session: `rx` 278, allowance 834. It sends a response and, under
    // rule 1, a challenge: `tx` 417 of 834.
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert!(net.b().pair(PA).has_session());
    assert_eq!(net.b().counts(PA, a_at), Some((278, 417, 0)));
    assert_eq!(net.b().outbox.iter().map(|x| x.packet.len()).collect::<Vec<_>>(), [139, 139]);

    // Step 4. The response opens from the target: the responder's address
    // is current. The responder's challenge opens; the initiator sends a
    // response to the current address.
    assert_eq!(net.pass(B, A, sec(0)), [139, 139]);
    assert_eq!((net.a().current(PB), net.a().addresses(PB).attempt_target()), (Some(b_at), None));
    assert_eq!(net.a().counts(PB, b_at), Some((278, 139, 1)), "counted until it became current");
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!((net.b().current(PA), net.b().addresses(PA).attempt_target()), (Some(a_at), None));
    // No step exceeded its allowance: every `tx` above is within 3 × `rx`,
    // and the endpoint tests that before it makes each packet.
    assert!(net.a().out().is_empty() && net.b().out().is_empty(), "and nothing more is sent");
    assert_eq!(net.a().events(), [Ev::Validated(b_at)]);
    assert_eq!(net.b().events(), [Ev::Validated(a_at)]);
    assert!(flows(&mut net, A, B, sec(1)) && flows(&mut net, B, A, sec(1)));
}

#[test]
fn check_22_after_a_handshake_both_ends_validate() {
    check_22(v4(1, 4001), v4(2, 4002));
    check_22(v6(1), v6(2));
}

#[test]
fn check_22_three_sends_of_message_2_still_leave_room() {
    // If the responder sent message 2 three times before the challenge
    // opened, its `tx` is 417 + 139 + 139 = 695 of 834, and it can still
    // send its challenge at 1 second: 834 of 834 (spec 06, "What the floor
    // does to the send limit").
    let mut net = Net::new(2);
    net.a().at = v6(1);
    net.b().at = v6(2);
    net.pair(A, B, true, false);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    let message2 = net.b().out();
    net.b().tick(sec(1));
    net.b().tick(sec(3));
    assert_eq!(net.b().sizes(), [139, 139]);
    net.a().recv(&message2[0].packet, Some(v6(2)), sec(3));
    // `a`'s own message 1 round, due since 1 second and not yet run, goes
    // first, before the message 2 is looked at; at `b` the copy opens
    // nothing. Then the challenge.
    assert_eq!(net.pass(A, B, sec(3)), [139, 139]);
    assert_eq!(net.b().counts(PA, v6(1)), Some((278, 695, 0)));
    let answer = net.b().out();
    assert_eq!(answer.len(), 2, "a response and a challenge");
    net.b().tick(sec(4));
    assert_eq!(net.b().sizes(), [139], "the challenge at 1 second");
    assert_eq!(net.b().counts(PA, v6(1)), Some((278, 834, 0)));
    for transmit in answer {
        net.a().recv(&transmit.packet, Some(v6(2)), sec(4));
    }
    net.flush(sec(4));
    assert_eq!((net.a().current(PB), net.b().current(PA)), (Some(v6(2)), Some(v6(1))));
}

#[test]
fn check_23_no_challenge_between_addresses_that_are_already_current() {
    let mut net = established(sec(0));
    let later = sec(0) + HOUR;
    net.a().tick(later);
    net.b().tick(later);
    assert!(!net.a().pair(PB).has_session() && !net.b().pair(PA).has_session());
    // A session reaching its time limit does not change the current
    // address.
    let (at_a, at_b) = (net.a().at, net.b().at);
    assert_eq!((net.a().current(PB), net.b().current(PA)), (Some(at_b), Some(at_a)));
    assert_eq!(net.b().offer(PA, b"again", later), Offer::SentAndHandshakeStarted);
    assert_eq!(net.pass(B, A, later), [139, 139], "message 1, and the data sealed to the current address");
    assert_eq!(net.a().events(), [Ev::Data(b"again".to_vec())]);
    assert_eq!(net.pass(A, B, later), [139]);
    // The session datagram spec 02 requires at once is a bare
    // acknowledgement: no attempt started.
    assert_eq!(net.pass(B, A, later), [139]);
    assert!(net.a().out().is_empty() && net.b().out().is_empty());
    assert!(net.a().pair(PB).has_session() && net.b().pair(PA).has_session());
    for node in [A, B] {
        assert_eq!(net.nodes[node].addresses(PeerId(1 - node as u64)).attempt_target(), None);
        assert!(net.nodes[node].events().is_empty(), "no validation, none was needed");
    }
    assert!(flows(&mut net, A, B, later) && flows(&mut net, B, A, later));
}

/// Carries packets with a delay each way, runs both endpoints' timers at
/// the readings they ask for, and lets the test drop packets. `a`'s
/// packets arrive from `a`'s address at that moment.
struct Wire {
    net: Net,
    /// `(arrival, destination node, packet, source)`
    flying: Vec<(Duration, usize, Vec<u8>, Address)>,
    delay: Duration,
    /// Every packet handed to the wire: `(when, from node, size, to)`.
    log: Vec<(Duration, usize, usize, Address)>,
}

impl Wire {
    fn new(net: Net) -> Self {
        Self { net, flying: Vec::new(), delay: Duration::from_millis(10), log: Vec::new() }
    }

    /// Hands what the nodes have waiting to the wire at `now`. `lose`
    /// says, for `(from node, size, how many of that size that node has
    /// sent before)`, whether the packet is lost.
    fn launch(&mut self, now: Duration, lose: &mut dyn FnMut(usize, usize, usize) -> bool) {
        for from in [A, B] {
            let source = self.net.nodes[from].at;
            for transmit in self.net.nodes[from].out() {
                let size = transmit.packet.len();
                let earlier = self.log.iter().filter(|(_, f, s, _)| (*f, *s) == (from, size)).count();
                self.log.push((now, from, size, transmit.to));
                let to = 1 - from;
                // A packet for an address the other node has left is lost.
                if transmit.to == self.net.nodes[to].at && !lose(from, size, earlier) {
                    self.flying.push((now + self.delay, to, transmit.packet, source));
                }
            }
        }
    }

    /// Runs from `from` to `until`, processing every arrival and every
    /// timer at its own time.
    fn run(&mut self, from: Duration, until: Duration, lose: &mut dyn FnMut(usize, usize, usize) -> bool) {
        let mut now = from;
        self.launch(now, lose);
        loop {
            let arrival = self.flying.iter().map(|f| f.0).min();
            let timers = [A, B].into_iter().filter_map(|n| self.net.nodes[n].ep.next_timer()).filter(|t| *t > now).min();
            let Some(next) = [arrival, timers].into_iter().flatten().min().filter(|next| *next <= until) else { break };
            now = next;
            let mut i = 0;
            while i < self.flying.len() {
                if self.flying[i].0 <= now {
                    let (_, to, packet, source) = self.flying.remove(i);
                    self.net.nodes[to].recv(&packet, Some(source), now);
                } else {
                    i += 1;
                }
            }
            self.net.nodes[A].tick(now);
            self.net.nodes[B].tick(now);
            self.launch(now, lose);
        }
        self.net.nodes[A].tick(until);
        self.net.nodes[B].tick(until);
        self.launch(until, lose);
    }
}

/// `a` moves to `to` at `now`, and its system reports it.
fn moves(net: &mut Net, to: Address, now: Duration) {
    let old = net.a().at;
    net.a().report(PB, old, now);
    net.a().at = to;
    net.a().report(PB, to, now);
}

#[test]
fn check_24_milestone_1_one_side_changes_its_address() {
    let moved = elsewhere(1);
    // Every packet delivered at once.
    let mut net = established(sec(0));
    let (old, at_b) = (net.a().at, net.b().at);
    let counters = (net.a().pair(PB).next_counter(), net.b().pair(PA).next_counter());
    moves(&mut net, moved, sec(10));
    // 1. A challenge to the peer's current address, from the new address.
    assert_eq!(net.a().outbox.iter().map(|x| (x.packet.len(), x.to)).collect::<Vec<_>>(), [(139, at_b)]);
    assert_eq!(net.pass(A, B, sec(10)), [139]);
    // 2. It opens from the new address: `rx` 139, allowance 417. The peer
    // answers and starts its own attempt: `tx` 278.
    assert_eq!(net.b().counts(PA, moved), Some((139, 278, 0)));
    assert_eq!(net.b().current(PA), Some(old), "not adopted before its own challenge is answered");
    assert_eq!(net.b().outbox.iter().map(|x| (x.packet.len(), x.to)).collect::<Vec<_>>(), [(139, moved), (139, moved)]);
    // 3. The response completes the mover's attempt; it answers the
    // peer's challenge, to the peer's current address.
    assert_eq!(net.pass(B, A, sec(10)), [139, 139]);
    assert_eq!((net.a().addresses(PB).attempt_target(), net.a().current(PB)), (None, Some(at_b)));
    // 4. The new address is current at the peer.
    assert_eq!(net.pass(A, B, sec(10)), [139]);
    assert_eq!(net.b().current(PA), Some(moved));
    assert_eq!(net.b().events(), [Ev::Validated(moved)]);
    assert_eq!(net.b().counts(PA, old), Some((0, 0, 0)), "the old one is an ordinary candidate");
    // Application data then goes to the new address and none to the old.
    for s in 11..20 {
        assert_eq!(net.b().offer(PA, b"to the new address", sec(s)), Offer::Sent);
        assert_eq!(net.b().sent(), [(139, moved)]);
    }
    assert!(flows(&mut net, A, B, sec(20)) && flows(&mut net, B, A, sec(20)));
    // No handshake was needed and no sealed counter was used.
    assert_eq!((net.a().pair(PB).next_counter(), net.b().pair(PA).next_counter()), counters);
    net.a().tick(sec(30));
    net.b().tick(sec(30));
    assert!(net.a().out().is_empty() && net.b().out().is_empty());

    // With 10 ms of delay each way and immediate processing, and only the
    // mover's first challenge lost, or only the peer's response: both
    // attempts succeed within 2 seconds of the move.
    for lost in ["the mover's first challenge", "the peer's response"] {
        let mut wire = Wire::new(established(sec(0)));
        let (old, at_b) = (wire.net.a().at, wire.net.b().at);
        moves(&mut wire.net, moved, sec(10));
        let mut dropped = 0;
        let mut lose = |from: usize, size: usize, earlier: usize| {
            let lost = match lost {
                // The mover's first packet is its challenge, and the peer's
                // first is its response.
                "the mover's first challenge" => (from, size, earlier) == (A, 139, 0),
                _ => (from, size, earlier) == (B, 139, 0),
            };
            dropped += usize::from(lost);
            lost
        };
        wire.run(sec(10), sec(12), &mut lose);
        assert_eq!(dropped, 1, "{lost}: exactly that packet was lost");
        assert_eq!(wire.net.b().current(PA), Some(moved), "{lost}: the peer's attempt");
        assert_eq!((wire.net.a().current(PB), wire.net.a().addresses(PB).attempt_target()), (Some(at_b), None), "{lost}: the mover's attempt");
        assert_eq!(wire.net.b().addresses(PA).attempt_target(), None);
        assert_eq!(wire.net.b().events(), [Ev::Validated(moved)]);
        assert_eq!(wire.net.b().counts(PA, old), Some((0, 0, 0)));
    }

    // Both of the peer's challenges, at 0 and 1 seconds, are lost and the
    // mover sends nothing more: the peer's attempt fails and the old
    // address stays current.
    let mut wire = Wire::new(established(sec(0)));
    let (old, at_b) = (wire.net.a().at, wire.net.b().at);
    moves(&mut wire.net, moved, sec(10));
    // The peer's packets: its response (0), then its challenges (1, 2).
    let mut lose = |from: usize, size: usize, earlier: usize| from == B && size == 139 && (1..=2).contains(&earlier);
    wire.run(sec(10), sec(14), &mut lose);
    assert_eq!(wire.net.a().addresses(PB).attempt_target(), None, "the mover's attempt succeeded");
    assert_eq!((wire.net.b().addresses(PA).attempt_target(), wire.net.b().current(PA)), (Some(moved), Some(old)));
    // The peer could afford a response and two challenges: 417 of 417.
    // The one due at 3 seconds (556) was not sent.
    let from_b: Vec<usize> = wire.log.iter().filter(|(when, from, ..)| *from == B && *when >= sec(10)).map(|x| x.2).collect();
    assert_eq!(from_b, [139, 139, 139]);
    assert_eq!(wire.net.b().counts(PA, moved), Some((139, 417, 0)));
    // A packet that opens from the new address at 4 seconds into that
    // attempt sends no challenge and starts no attempt.
    let packet = wire.net.a().craft_session(PB, 0x01, b"at 4 seconds", sec(14));
    wire.net.b().recv(&packet, Some(moved), sec(14));
    assert!(wire.net.b().out().is_empty());
    assert_eq!(wire.net.b().addresses(PA).attempt_target(), Some(moved));
    let mut nothing_lost = |_: usize, _: usize, _: usize| false;
    wire.run(sec(14), sec(18), &mut nothing_lost);
    assert_eq!((wire.net.b().addresses(PA).attempt_target(), wire.net.b().current(PA)), (None, Some(old)), "failed at 7 seconds");
    assert!(wire.log.iter().all(|(when, from, ..)| !(*from == B && *when > sec(11) + Duration::from_millis(20))));
    // Until a validation succeeds, the peer's data goes to the old address.
    assert_eq!(wire.net.b().offer(PA, b"lost", sec(18)), Offer::Sent);
    assert_eq!(wire.net.b().sent(), [(139, old)]);
    // After the attempt has ended, a session datagram from the new address
    // at the highest counter of the current session starts an attempt,
    // which succeeds when its challenge and the response are delivered.
    assert_eq!(wire.net.a().offer(PB, b"still here", sec(19)), Offer::Sent);
    wire.run(sec(19), sec(20), &mut nothing_lost);
    assert_eq!(wire.net.b().current(PA), Some(moved));
    assert_eq!(wire.net.b().events(), [Ev::Data(b"at 4 seconds".to_vec()), Ev::Data(b"still here".to_vec()), Ev::Validated(moved)]);
    assert_eq!(wire.net.a().current(PB), Some(at_b));
}

#[test]
fn check_25_a_move_the_system_does_not_report() {
    let mut net = established(sec(0));
    let (old, at_b, moved) = (net.a().at, net.b().at, elsewhere(1));
    // The address changes, as when a NAT assigns a new mapping. Nothing
    // is reported, and the endpoint starts nothing.
    net.a().at = moved;
    net.a().tick(sec(10));
    assert!(net.a().out().is_empty());
    // Its next session datagram reaches the peer from the new address and
    // rule 1 runs there.
    assert_eq!(net.a().offer(PB, b"from the new address", sec(11)), Offer::Sent);
    assert_eq!(net.pass(A, B, sec(11)), [139]);
    assert_eq!(net.b().events(), [Ev::Data(b"from the new address".to_vec())]);
    let challenge = net.b().out();
    assert_eq!((challenge.len(), challenge[0].packet.len(), challenge[0].to), (1, 139, moved));
    assert_eq!(net.b().current(PA), Some(old));
    assert_eq!(net.a().addresses(PB).attempt_target(), None, "the mover has no attempt of its own");
    // The challenge reaches the mover, which answers to the peer's current
    // address; the answer opens at the peer from the target.
    net.a().recv(&challenge[0].packet, Some(at_b), sec(11));
    assert_eq!(net.pass(A, B, sec(11)), [139]);
    assert_eq!(net.b().current(PA), Some(moved), "the same result");
    assert_eq!(net.a().current(PB), Some(at_b));
    assert_eq!(net.b().counts(PA, old), Some((0, 0, 0)));
    assert!(flows(&mut net, B, A, sec(12)) && flows(&mut net, A, B, sec(12)));
}

#[test]
fn check_26_what_one_challenge_pays_for() {
    for moved in [elsewhere(1), v6(1)] {
        for more_arrives in [false, true] {
            let mut net = established(sec(0));
            // One 139-byte challenge opens from a new address and nothing
            // else does: one response and one challenge, 278 bytes.
            let challenge = net.a().craft_session(PB, 0x04, &[1; 8], sec(1));
            net.b().recv(&challenge, Some(moved), sec(1));
            assert_eq!(net.b().sent(), [(139, moved), (139, moved)]);
            assert_eq!(net.b().counts(PA, moved), Some((139, 278, 0)));
            // A second challenge at 1 second: 417 bytes in all.
            net.b().tick(sec(2));
            assert_eq!(net.b().sent(), [(139, moved)]);
            assert_eq!(net.b().counts(PA, moved), Some((139, 417, 0)));
            if !more_arrives {
                // None at 3 seconds: 556 against 417.
                net.b().tick(sec(4));
                assert!(net.b().out().is_empty());
                assert_eq!(net.b().counts(PA, moved), Some((139, 417, 0)));
                continue;
            }
            // After one more packet opens from that address, the challenge
            // due next is sent.
            let more = net.a().craft_session(PB, 0x01, b"", t(2_500));
            net.b().recv(&more, Some(moved), t(2_500));
            assert!(net.b().out().is_empty(), "it is not due yet");
            net.b().tick(sec(4));
            assert_eq!(net.b().sent(), [(139, moved)]);
            assert_eq!(net.b().counts(PA, moved), Some((278, 556, 0)));
        }
    }
}

#[test]
fn check_27_a_replayed_packet_draws_at_most_three_times_its_size() {
    // An address that is current and stays current; one session datagram
    // (139 bytes, padded) captured and first delivered from a never-heard
    // address.
    let mut net = established(sec(0));
    let (at_a, forged) = (net.a().at, elsewhere(1));
    assert_eq!(net.a().offer(PB, b"nine byte", sec(1)), Offer::Sent);
    let captured = net.a().out().remove(0).packet;
    assert_eq!(captured.len(), 139);
    net.b().recv(&captured, Some(forged), sec(1));
    let mut sent = net.b().sent();
    for ms in (1_100..=30_000).step_by(100) {
        net.b().tick(t(ms));
        // The application keeps sending, too.
        if ms % 1000 == 0 {
            assert_eq!(net.b().offer(PA, b"data", t(ms)), Offer::Sent);
        }
        sent.extend(net.b().sent());
    }
    let toward: Vec<usize> = sent.iter().filter(|(_, to)| *to == forged).map(|(size, _)| *size).collect();
    assert_eq!(toward, [139, 139, 139], "three challenges, 417 of 417: no message 1, no data, no acknowledgement");
    assert!(sent.iter().filter(|(_, to)| *to != forged).all(|(_, to)| *to == at_a));
    assert_eq!(net.b().counts(PA, forged), Some((139, 417, 0)));
    // After the attempt fails the current address is unchanged.
    assert_eq!((net.b().current(PA), net.b().addresses(PA).attempt_target()), (Some(at_a), None));

    // With no current address, a message 1 to a heard candidate spends the
    // same allowance. One 139-byte session datagram opens from a
    // never-heard address; one 139-byte challenge is sent to it; the
    // session ends before the next challenge time; a 139-byte message 1
    // started with an open gate is sent to it (278 of 417), and is not a
    // cold probe.
    let mut net = challenges_lost();
    let (at_a, forged) = (net.a().at, elsewhere(1));
    let first = net.a().craft_session(PB, 0x01, b"", sec(8));
    net.b().recv(&first, Some(at_a), sec(8));
    net.b().tick(sec(16));
    net.b().out();
    assert!(net.b().pair(PA).has_session() && net.b().current(PA).is_none());
    assert_eq!(net.b().addresses(PA).attempt_target(), None);
    let datagram = net.a().craft_session(PB, 0x01, b"nine byte", sec(20));
    assert_eq!(datagram.len(), 139);
    net.b().recv(&datagram, Some(forged), sec(20));
    assert_eq!(net.b().sent(), [(139, forged)]);
    net.b().ep.resumed(t(20_500));
    assert!(!net.b().pair(PA).has_session());
    assert_eq!(net.b().pair(PA).gate(), GateState::Open);
    assert_eq!(net.b().offer(PA, b"x", t(20_500)), Offer::HandshakeStarted);
    let sent = net.b().sent();
    assert!(sent.contains(&(139, forged)));
    assert_eq!(net.b().counts(PA, forged), Some((139, 278, 0)), "278 of 417, and no cold probe");
    // One resend fits (417 of 417); a third send would not.
    let mut resent = 0;
    for s in 21..40 {
        net.b().tick(sec(s));
        resent += net.b().sent().iter().filter(|(_, to)| *to == forged).count();
    }
    assert_eq!(resent, 1);
    assert_eq!(net.b().counts(PA, forged), Some((139, 417, 0)));
}

#[test]
fn check_28_who_is_told_of_a_local_change() {
    // One endpoint, three peers: one with a session and a current address,
    // one with neither, one with a session and no current address.
    let mut net = Net::new(4);
    net.pair(0, 1, true, true);
    net.pair(0, 2, true, true);
    net.pair(0, 3, true, false);
    assert_eq!(net.nodes[0].offer(PeerId(1), b"x", sec(0)), Offer::HandshakeStarted);
    net.flush(sec(0));
    assert_eq!(net.nodes[0].offer(PeerId(3), b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.nodes[0].out();
    let at_0 = net.nodes[0].at;
    net.nodes[3].recv(&message1[0].packet, Some(at_0), sec(0));
    let message2 = net.nodes[3].out();
    let at_3 = net.nodes[3].at;
    net.nodes[0].recv(&message2[0].packet, Some(at_3), sec(0));
    net.nodes[0].tick(sec(8));
    net.nodes[0].out();
    let hub = &mut net.nodes[0];
    assert!(hub.pair(PeerId(1)).has_session() && hub.current(PeerId(1)).is_some());
    assert!(!hub.pair(PeerId(2)).has_session() && hub.current(PeerId(2)).is_none());
    assert!(hub.pair(PeerId(3)).has_session() && hub.current(PeerId(3)).is_none());

    let (old, new) = (at_0, elsewhere(1));
    for peer in 1..=3 {
        hub.report(PeerId(peer), old, sec(9));
    }
    assert!(hub.out().is_empty(), "the first report is where the endpoint starts from");
    // A report that changes neither the address nor the port sends nothing.
    for peer in 1..=3 {
        hub.report(PeerId(peer), old, sec(9));
        hub.report(PeerId(peer), old, sec(10));
    }
    assert!(hub.out().is_empty());
    // A change: a challenge only to the peer with both.
    let at_1 = v4(2, 4002);
    for peer in 1..=3 {
        hub.report(PeerId(peer), new, sec(11));
    }
    assert_eq!(hub.sent(), [(139, at_1)]);
    assert_eq!(hub.addresses(PeerId(1)).attempt_target(), Some(at_1));
    assert_eq!(hub.addresses(PeerId(2)).attempt_target(), None);
    assert_eq!(hub.addresses(PeerId(3)).attempt_target(), None);
    // A change of the port alone is a change.
    let Address::Udp4 { ip, port } = new else { unreachable!() };
    hub.report(PeerId(1), Address::Udp4 { ip, port: port + 1 }, sec(12));
    assert_eq!(hub.sent(), [(139, at_1)]);
    // The same report again changes nothing.
    hub.report(PeerId(1), Address::Udp4 { ip, port: port + 1 }, sec(13));
    assert!(hub.out().is_empty());
}

#[test]
fn check_29_when_the_current_address_stops_being_current() {
    let zero = Some((0u128, 0u128, 0u8));

    // 1. Another address of the pair is validated: check 24.
    // 2. The run rule discards the current session.
    let mut net = established(sec(0));
    let at_a = net.a().at;
    for i in 0..W {
        assert!(net.b().pair(PA).has_session(), "after {i}");
        assert_eq!(net.b().current(PA), Some(at_a));
        assert_eq!(net.b().offer(PA, b"unanswered", sec(1)), Offer::Sent);
    }
    assert!(!net.b().pair(PA).has_session());
    assert_eq!(net.b().current(PA), None);
    assert_eq!(net.b().counts(PA, at_a), zero);
    assert_eq!(net.b().out().len() as u64, W);
    // It may again receive 3 cold probes (check 7).
    assert_eq!(net.b().offer(PA, b"x", sec(2)), Offer::HandshakeStarted);
    net.b().tick(sec(3));
    net.b().tick(sec(5));
    net.b().tick(sec(9));
    assert_eq!(net.b().sent(), [(139, at_a); 3]);
    assert_eq!(net.b().counts(PA, at_a), Some((0, 0, 3)));

    // 3. A pending initiation, started with no current session, ends by
    // its timeout.
    let mut net = established(sec(0));
    let at_b = net.b().at;
    let start = sec(0) + HOUR;
    net.a().tick(start);
    assert_eq!(net.a().offer(PB, b"x", start), Offer::SentAndHandshakeStarted);
    net.a().tick(start + TIMEOUT - Duration::from_millis(1));
    assert_eq!(net.a().current(PB), Some(at_b));
    net.a().tick(start + TIMEOUT);
    assert_eq!(net.a().current(PB), None);
    assert_eq!(net.a().counts(PB, at_b), zero);
    // An initiation started while a session was current changes nothing
    // when it times out.
    let mut net = established(sec(0));
    let at_b = net.b().at;
    let disk = net.a().disk.clone();
    net.a().craft(PB, |pair| {
        let pending = pair.initiate(sec(1)).unwrap();
        let snapshot = pair.to_bytes();
        disk.0.borrow_mut().pairs.insert(PB, snapshot.to_vec());
        assert!(pair.stored(&snapshot));
        pair.release(pending).unwrap()
    });
    net.a().tick(sec(1) + TIMEOUT);
    assert_eq!((net.a().pair(PB).unfinished(), net.a().current(PB)), (None, Some(at_b)));

    // 4. The endpoint restarts: the current address is never persisted as
    // current.
    let mut net = established(sec(0));
    let at_b = net.b().at;
    net.a().restart(sec(1));
    assert_eq!(net.a().current(PB), None);
    assert_eq!(net.a().counts(PB, at_b), zero);

    // It does not stop being current when a session reaches its time
    // limit, when an attempt fails, or when the local address changes.
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, elsewhere(1), sec(1));
    assert_eq!(net.a().current(PB), Some(at_b), "the local address changed");
    net.a().tick(sec(9));
    assert_eq!((net.a().addresses(PB).attempt_target(), net.a().current(PB)), (None, Some(at_b)), "the attempt failed");
    net.a().tick(sec(9) + HOUR);
    assert!(!net.a().pair(PB).has_session());
    assert_eq!(net.a().current(PB), Some(at_b), "the session reached its time limit");
}

#[test]
fn check_30_no_message_1_is_sealed_for_a_peer_not_believed_reachable() {
    // A new pair with empty hints: false.
    let mut net = duo(false, true);
    let at_a = net.a().at;
    assert!(!net.a().ep.believes_reachable(PB));
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::NotSent(NotSent::NoAddress));
    assert_eq!((net.a().pair(PB).next_counter(), net.a().pair(PB).unfinished()), (0, None));
    // A new pair with one usable hint: true.
    assert!(net.b().ep.believes_reachable(PA));
    // False when the only candidates are on a bearer that is down.
    net.b().ep.set_bearers(Bearers { udp4: false, udp6: true });
    assert!(!net.b().ep.believes_reachable(PA));
    assert_eq!(net.b().offer(PA, b"x", sec(0)), Offer::NotSent(NotSent::NoAddress));
    assert_eq!(net.b().pair(PA).next_counter(), 0);
    net.b().ep.set_bearers(Bearers::ALL);
    // False once that hint has had 3 probes and nothing has opened.
    assert_eq!(net.b().offer(PA, b"x", sec(0)), Offer::HandshakeStarted);
    assert!(net.b().ep.believes_reachable(PA));
    net.b().tick(sec(1));
    assert!(net.b().ep.believes_reachable(PA));
    net.b().tick(sec(3));
    assert!(!net.b().ep.believes_reachable(PA));
    let probes = net.b().out();
    assert_eq!(probes.len(), 3);
    let gate_open = sec(10) + FIRST_WAIT;
    net.b().tick(gate_open);
    assert_eq!(net.b().offer(PA, b"x", gate_open), Offer::NotSent(NotSent::NoAddress));
    assert_eq!(net.b().pair(PA).next_counter(), 1, "no message 1 is sealed");
    // True again when a packet of at least 47 bytes opens from the peer
    // (3 × 47 = 141 has room for a 139-byte message 1). Here it is `a`
    // that reaches `b`: `b`'s first message 1 gets through late, `a`
    // answers, and the answer opens at `b`.
    net.a().recv(&probes[0].packet, Some(v4(2, 4002)), gate_open);
    let answer = net.a().out();
    assert_eq!(answer[0].packet.len(), 139);
    net.b().recv(&answer[0].packet, Some(at_a), gate_open);
    assert!(net.b().ep.believes_reachable(PA));
    assert_eq!(net.b().counts(PA, at_a), Some((139, 0, 3)));
    assert_eq!(net.b().offer(PA, b"x", gate_open), Offer::HandshakeStarted);
    assert_eq!(net.b().sent(), [(139, at_a)]);
    assert_eq!(net.b().counts(PA, at_a), Some((139, 139, 3)), "counted in `tx`: not a cold probe");

    // The threshold, with packets the test seals: a 46-byte packet allows
    // 138 bytes, no room for a message 1; a 47-byte one allows 141.
    for (size, reachable) in [(46usize, false), (47, true)] {
        let mut net = duo(false, true);
        let at_a = net.a().at;
        assert_eq!(net.b().offer(PA, b"x", sec(0)), Offer::HandshakeStarted);
        net.b().tick(sec(1));
        net.b().tick(sec(3));
        net.b().out();
        assert!(!net.b().ep.believes_reachable(PA));
        let packet = net.a().craft_sealed_unpadded(PB, 0x01, &vec![0; size - 31]);
        assert_eq!(packet.len(), size);
        net.b().recv(&packet, Some(at_a), sec(4));
        assert_eq!(net.b().ep.believes_reachable(PA), reachable, "{size} bytes");
    }
}

#[test]
fn check_31_what_storage_holds() {
    // With persistence enabled: at most one address per pair beyond the
    // hints, the one that was most recently current.
    let mut net = established(sec(0));
    let (at_a, at_b, moved, forged) = (net.a().at, net.b().at, elsewhere(1), elsewhere(2));
    assert_eq!(net.b().disk.0.borrow().last.get(&PA), Some(&at_a.entry()));
    assert_eq!(net.a().disk.0.borrow().last.get(&PB), Some(&at_b.entry()));
    // Other candidates come and go; a path response reports an address;
    // the peer moves. Storage holds the newly validated address and no
    // other.
    let replayed = net.a().craft_session(PB, 0x01, b"replayed", sec(1));
    net.b().recv(&replayed, Some(forged), sec(1));
    net.b().tick(sec(9));
    net.b().out();
    moves(&mut net, moved, sec(10));
    net.flush(sec(10));
    assert_eq!(net.b().current(PA), Some(moved));
    assert!(net.b().list(PA).contains(&forged) && net.b().list(PA).contains(&at_a));
    {
        let disk = net.b().disk.0.borrow();
        assert_eq!(disk.last.len(), 1);
        assert_eq!(disk.last[&PA], moved.entry());
        // No candidate, `rx`, `tx`, nonce or observed address is in the
        // pair state: it has no address at all beyond the hints, and `b`
        // was given none.
        for address in [at_a, at_b, moved, forged] {
            let entry = address.entry();
            assert!(!disk.pairs[&PA].windows(entry.len() - 2).any(|w| w == &entry[2..]), "{address} is in the pair state");
        }
    }
    // The pair state of `a` holds `b`'s hint and nothing else of the kind.
    {
        let disk = net.a().disk.0.borrow();
        let (hint, state) = (at_b.entry(), &disk.pairs[&PB]);
        assert_eq!(state.windows(hint.len()).filter(|w| *w == &hint[..]).count(), 1);
    }
    // Deleting the pair removes it.
    assert!(net.b().ep.remove_pair(PA));
    assert!(net.b().disk.0.borrow().last.is_empty() && net.b().disk.0.borrow().pairs.is_empty());

    // With persistence disabled, storage holds none, and one left from an
    // earlier run is erased.
    let mut quiet = options();
    quiet.persist_last_address = false;
    let mut net = Net::with_options(2, quiet);
    net.pair(A, B, true, false);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    net.flush(sec(0));
    assert!(net.a().current(PB).is_some() && net.b().current(PA).is_some());
    assert!(net.a().disk.0.borrow().last.is_empty() && net.b().disk.0.borrow().last.is_empty());
    assert_eq!(net.b().disk.0.borrow().last_writes, 0);
    net.b().disk.0.borrow_mut().last.insert(PA, v4(1, 4001).entry());
    net.b().restart(sec(1));
    assert!(net.b().disk.0.borrow().last.is_empty());
    assert!(net.b().list(PA).is_empty(), "and it was not loaded");

    // A torn write of the last address leaves the pair usable: whatever
    // the bytes, the pair starts, with no last address.
    for torn in [vec![], vec![0x01], vec![0x01, 6, 10, 0], vec![0x01, 6, 10, 0, 0, 1, 0x0f, 0xa1, 0xff], vec![0xff; 40], vec![0x01, 6, 0, 0, 0, 0, 0, 0]] {
        let mut net = established(sec(0));
        net.b().disk.0.borrow_mut().last.insert(PA, torn.clone());
        net.b().restart(sec(1));
        assert_eq!(net.b().ep.peers(), [PA]);
        assert!(net.b().list(PA).is_empty(), "{torn:?}");
        assert!(!net.b().ep.is_stopped(PA));
        // The peer still reaches it, and it answers.
        net.a().restart(sec(1));
        let later = sec(1) + FIRST_WAIT * 2;
        net.a().tick(later);
        assert_eq!(net.a().offer(PB, b"x", later), Offer::HandshakeStarted);
        net.flush(later);
        assert!(flows(&mut net, B, A, later));
    }
    // A failed write of the last address stops nothing either.
    let mut net = duo(true, false);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.pass(B, A, sec(0)), [139]);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    // (`Mem` fails every write while `fail` is set, and a failed pair
    // write stops the pair. The step that validates writes only the
    // address, so the failure is confined to that one call.)
    net.a().disk.0.borrow_mut().fail = true;
    assert_eq!(net.pass(B, A, sec(0)), [139, 139]);
    net.a().disk.0.borrow_mut().fail = false;
    assert_eq!(net.a().current(PB), Some(v4(2, 4002)));
    assert!(!net.a().ep.is_stopped(PB));
    assert!(net.a().disk.0.borrow().last.is_empty());
    net.flush(sec(0));
    assert!(flows(&mut net, A, B, sec(1)));
}

#[test]
fn check_32_after_a_restart() {
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    // An attempt in progress, and a candidate that is neither hint nor
    // last address.
    let replayed = net.a().craft_session(PB, 0x01, b"replayed", sec(1));
    net.b().recv(&replayed, Some(elsewhere(1)), sec(1));
    assert!(net.b().addresses(PA).attempt_target().is_some());
    for node in [A, B] {
        net.nodes[node].restart(sec(2));
    }
    // No current address and no attempt; the candidates are the last
    // address and the usable hints, each never heard, no probe spent.
    assert_eq!((net.a().current(PB), net.a().addresses(PB).attempt_target()), (None, None));
    assert_eq!((net.b().current(PA), net.b().addresses(PA).attempt_target()), (None, None));
    assert_eq!(net.a().list(PB), [at_b], "last address and hint are one address");
    assert_eq!(net.b().list(PA), [at_a], "the last address; `b` holds no hint");
    for (node, peer, address) in [(A, PB, at_b), (B, PA, at_a)] {
        assert_eq!(net.nodes[node].counts(peer, address), Some((0, 0, 0)));
        assert!(!net.nodes[node].addresses(peer).candidates()[0].heard());
        assert!(net.nodes[node].addresses(peer).recency().is_empty());
        assert!(!net.nodes[node].pair(peer).has_session());
    }
    assert!(net.a().out().is_empty() && net.b().out().is_empty());
}

#[test]
fn check_33_nothing_is_done_on_the_authority_of_an_observed_field() {
    let claims: [Address; 4] = [elsewhere(5), v6(5), v4(2, 4002), v4(1, 4001)];
    for claimed in claims {
        let mut net = established(sec(0));
        let (at_a, at_b) = (net.a().at, net.b().at);
        // `b` has an attempt in progress, so that a response is acted on.
        net.b().report(PA, at_b, sec(1));
        net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests([6; 8]);
        net.b().report(PA, elsewhere(9), sec(1));
        net.b().out();
        let stored_state = net.b().disk.0.borrow().pairs[&PA].clone();
        // The response is genuine in every way but its `observed`.
        let response = net.a().craft_session(PB, 0x05, &[&[6u8; 8][..], &claimed.entry()].concat(), sec(1));
        net.b().recv(&response, Some(at_a), sec(1));
        assert_eq!(net.b().addresses(PA).attempt_target(), None, "it counted for its nonce");
        // No candidate, nothing stored, nothing sent, then or later.
        assert_eq!(net.b().list(PA), [at_a], "{claimed} is no candidate");
        assert_eq!(net.b().disk.0.borrow().last[&PA], at_a.entry());
        assert_eq!(net.b().disk.0.borrow().pairs[&PA], stored_state, "the pair state did not change");
        for s in 2..30 {
            net.b().tick(sec(s));
            assert_eq!(net.b().offer(PA, b"data", sec(s)), Offer::Sent);
            assert_eq!(net.b().sent(), [(139, at_a)]);
        }
        // Hints are made from addresses established locally, and the
        // function that makes them is given nothing else (check 2).
        let own = [LocalAddress::established_locally(at_b)];
        assert_eq!(encode_hints(&own, &LocalNetwork::new()), at_b.entry());
        // And the endpoint that sends a response reports what it saw, not
        // what it was told: `a` keeps nothing from the field either.
        assert_eq!(net.a().list(PB), [at_b]);
    }
}

#[test]
fn check_34_no_packet_goes_to_an_unusable_address() {
    // The system has identified one broadcast address.
    let mut with_broadcast = options();
    with_broadcast.local.add_broadcast([10, 0, 0, 255]);
    let unusable: Vec<Address> = [
        "224.0.0.1:5",
        "255.255.255.255:5",
        "10.0.0.255:5",
        "10.0.0.9:0",
        "0.0.0.0:5",
        "[ff02::1]:5",
        "[fe80::1]:5",
    ]
    .iter()
    .map(|text| match text.parse::<std::net::SocketAddr>().unwrap() {
        std::net::SocketAddr::V4(s) => Address::Udp4 { ip: s.ip().octets(), port: s.port() },
        std::net::SocketAddr::V6(s) => Address::Udp6 { ip: s.ip().octets(), port: s.port() },
    })
    .collect();
    let good = v4(2, 4002);

    // As hints: none is loaded, so none is probed. (Three IPv4 entries and
    // the good one fit in a hint field at a time.)
    for chunk in unusable.chunks(2) {
        let mut net = Net::with_options(2, with_broadcast.clone());
        let hints: Vec<u8> = chunk.iter().chain([&good]).flat_map(|a| a.entry()).collect();
        assert!(hints.len() <= 64);
        let mut ours = Ceremony::start_v1(0, b"").unwrap();
        let theirs = Ceremony::start_v1(0, &hints).unwrap();
        let record = ours.complete(theirs.payload().unwrap()).unwrap();
        net.a().ep.add_pair(PB, record, sec(0)).unwrap();
        assert_eq!(net.a().list(PB), [good]);
        assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
        for s in [1, 3, 7, 15] {
            net.a().tick(sec(s));
        }
        assert_eq!(net.a().sent(), [(139, good); 3]);
    }
    // As the source of a packet that opens: no candidate, so nothing is
    // ever sent there, whatever the packet asks for. (`Node::collect`
    // checks every packet of every test for the same thing.)
    let mut net = Net::with_options(2, with_broadcast.clone());
    net.pair(A, B, true, false);
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    net.flush(sec(0));
    let at_a = net.a().at;
    net.b().events();
    for source in &unusable {
        let picture = net.b().picture(PA);
        for (typ, content) in [(0x04u8, &[1u8; 8][..]), (0x01, b"data"), (0x05, &[2; 8])] {
            let packet = net.a().craft_session(PB, typ, content, sec(1));
            net.b().recv(&packet, Some(*source), sec(1));
        }
        assert_eq!(net.b().picture(PA), picture, "{source}");
        assert!(net.b().sent().iter().all(|(_, to)| *to == at_a));
        assert_eq!(net.b().events(), [Ev::Data(b"data".to_vec())]);
    }
    // An unusable address is never encoded: not in a hint, and not as the
    // `observed` of a response (`tests/address.rs`, checks 2, 3 and 14).
    // That no socket has broadcast sending enabled is in `tests/udp.rs`.
}

#[test]
fn check_35_a_packet_with_no_source_address_gives_the_address_rules_nothing() {
    let unusable: [Option<Address>; 6] = [
        None,
        Some(Address::Udp4 { ip: [10, 0, 0, 1], port: 0 }),
        Some(Address::Udp4 { ip: [0, 0, 0, 0], port: 5 }),
        Some(Address::Udp4 { ip: [224, 0, 0, 1], port: 5 }),
        Some(Address::Udp4 { ip: [255; 4], port: 5 }),
        Some(Address::from_socket("[fe80::1]:5".parse().unwrap())),
    ];
    for source in unusable {
        let mut net = established(sec(0));
        let (at_a, at_b) = (net.a().at, net.b().at);
        // An attempt at `b` with a known nonce, for a response to fail to
        // complete.
        net.b().report(PA, at_b, sec(1));
        net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests([6; 8]);
        net.b().report(PA, elsewhere(9), sec(1));
        net.b().out();
        let picture = net.b().picture(PA);

        // Data: spec 03 handles it as usual. It is delivered.
        let data = net.a().craft_session(PB, 0x01, b"delivered", sec(1));
        net.b().recv(&data, source, sec(1));
        assert_eq!(net.b().events(), [Ev::Data(b"delivered".to_vec())], "{source:?}");
        // A challenge draws no response; a response completes no attempt.
        let challenge = net.a().craft_session(PB, 0x04, &[1; 8], sec(1));
        net.b().recv(&challenge, source, sec(1));
        let response = net.a().craft_session(PB, 0x05, &[6; 8], sec(1));
        net.b().recv(&response, source, sec(1));
        assert_eq!(net.b().picture(PA), picture, "{source:?}: no candidate, no rx, no recency, no attempt");
        assert!(net.b().out().is_empty(), "{source:?}");
        // The debts are counted as usual: five more make eight, and the
        // acknowledgement goes to the current address.
        for i in 0..5u8 {
            let packet = net.a().craft_session(PB, 0x01, &[i], sec(1));
            net.b().recv(&packet, source, sec(1));
        }
        assert_eq!(net.b().sent(), [(139, at_a)]);
        assert_eq!(net.b().picture(PA), picture);

        // A message 1 with such a source is not answered (check 11), and a
        // message 2 completes without starting an attempt.
        let mut net = duo(true, true);
        assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
        assert_eq!(net.pass(A, B, sec(0)), [139]);
        let message2 = net.b().out();
        net.a().recv(&message2[0].packet, source, sec(0));
        assert!(net.a().pair(PB).has_session());
        assert_eq!(net.a().addresses(PB).attempt_target(), None);
        assert_eq!(net.a().counts(PB, v4(2, 4002)), Some((0, 0, 1)));
        // Neither a challenge nor an acknowledgement may be sent: nothing
        // has opened from any address. None is made.
        assert!(net.a().out().is_empty(), "{source:?}");
    }
}

#[test]
fn check_37_both_restart_and_find_each_other_at_the_stored_address() {
    // `b` holds no hint for `a`: all it has after the restart is the last
    // address it persisted.
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    net.a().restart(sec(100));
    net.b().restart(sec(100));
    assert_eq!(net.b().list(PA), [at_a]);
    // Either then has something to send: here the one with no hint. It
    // sends message 1 to the stored address as a cold probe.
    assert_eq!(net.b().offer(PA, b"hello again", sec(100)), Offer::HandshakeStarted);
    assert_eq!(net.b().outbox.iter().map(|x| (x.packet.len(), x.to)).collect::<Vec<_>>(), [(139, at_a)]);
    assert_eq!(net.b().counts(PA, at_a), Some((0, 0, 1)));
    // The two complete a handshake and validate as in check 22.
    assert_eq!(net.pass(B, A, sec(100)), [139]);
    assert_eq!(net.pass(A, B, sec(100)), [139]);
    assert_eq!(net.pass(B, A, sec(100)), [139]);
    assert_eq!(net.a().counts(PB, at_b), Some((278, 417, 0)));
    assert_eq!(net.pass(A, B, sec(100)), [139, 139]);
    assert_eq!(net.pass(B, A, sec(100)), [139]);
    assert_eq!((net.a().current(PB), net.b().current(PA)), (Some(at_b), Some(at_a)));
    assert!(flows(&mut net, B, A, sec(101)) && flows(&mut net, A, B, sec(101)));
    // And the other way round, after another restart of both.
    net.a().restart(sec(200));
    net.b().restart(sec(200));
    assert_eq!(net.a().offer(PB, b"hello", sec(200)), Offer::HandshakeStarted);
    net.flush(sec(200));
    assert_eq!((net.a().current(PB), net.b().current(PA)), (Some(at_b), Some(at_a)));
}

// ---------------------------------------------------------------------
// Amplification, as a property

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// For random interleavings of authentic packets, replays of them from
/// forged sources, time, moves and the application's own sends: the bytes
/// an endpoint sends to an address while it is not current never exceed
/// three times the bytes of eligible packets that opened from it, plus its
/// cold-probe allowance, three 139-byte packets for each time it could be
/// probed afresh.
///
/// The count is the test's own, kept beside the endpoint: what opened is
/// read off the endpoint's count of opened datagrams, not off its `rx`.
#[test]
fn amplification_is_bounded_for_every_address() {
    const PROBE: u128 = 139;
    let (mut total_to_forged, mut closest) = (0u128, u128::MAX);
    for seed in 1..=60u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut net = duo(true, true);
        let (at_a, at_b) = (net.a().at, net.b().at);
        let forged: Vec<Address> = (1..=12).map(elsewhere).collect();
        // What `b` received from and sent to each address while that
        // address was not current, and how often each became probeable.
        let mut received: BTreeMap<String, u128> = BTreeMap::new();
        let mut sent: BTreeMap<String, u128> = BTreeMap::new();
        let mut fresh: BTreeMap<String, u128> = BTreeMap::new();
        fresh.insert(at_a.to_string(), 1);
        // Every packet `a` has ever sent, to replay.
        let mut captured: Vec<Vec<u8>> = Vec::new();
        let mut now = sec(0);

        for _step in 0..400 {
            let current_before = net.b().current(PA);
            let opened_before = net.b().ep.table_stats_for_tests();
            let debt_before = net.b().pair(PA).sealed_debt();
            let mut arrived: Option<(Address, usize)> = None;
            match rng.below(100) {
                // `a`'s application sends, or starts what it must first.
                0..=24 => {
                    let data = vec![7u8; rng.below(40) as usize];
                    net.a().offer(PB, &data, now);
                }
                // An authentic delivery of something `a` has waiting.
                25..=49 => {
                    if let Some(transmit) = net.a().outbox.pop() {
                        captured.push(transmit.packet.clone());
                        if transmit.to == at_b {
                            net.b().recv(&transmit.packet, Some(at_a), now);
                            arrived = Some((at_a, transmit.packet.len()));
                        }
                    }
                }
                // A replay, or a first delivery, from a forged source.
                50..=74 => {
                    let source = forged[rng.below(forged.len() as u64) as usize];
                    let packet = match net.a().outbox.pop() {
                        Some(transmit) if rng.below(2) == 0 => {
                            captured.push(transmit.packet.clone());
                            Some(transmit.packet)
                        }
                        Some(transmit) => {
                            net.a().outbox.push(transmit);
                            (!captured.is_empty()).then(|| captured[rng.below(captured.len() as u64) as usize].clone())
                        }
                        None => (!captured.is_empty()).then(|| captured[rng.below(captured.len() as u64) as usize].clone()),
                    };
                    if let Some(packet) = packet {
                        net.b().recv(&packet, Some(source), now);
                        arrived = Some((source, packet.len()));
                    }
                }
                // What `b` sends reaches `a`, when it was meant for `a`.
                75..=84 => {
                    for transmit in net.b().out() {
                        if transmit.to == at_a || rng.below(4) == 0 {
                            net.a().recv(&transmit.packet, Some(at_b), now);
                        }
                    }
                }
                // `b`'s application sends.
                85..=89 => {
                    net.b().offer(PA, b"from b", now);
                }
                // Time passes, by a little or by a lot.
                90..=97 => {
                    now += Duration::from_millis([50, 400, 1_000, 2_500, 9_000, 70_000][rng.below(6) as usize]);
                    net.a().tick(now);
                    net.b().tick(now);
                }
                // `b`'s system reports a local change.
                _ => {
                    let local = elsewhere(100 + rng.below(3) as u8);
                    net.b().report(PA, local, now);
                }
            }

            // Account for the step.
            let opened = net.b().ep.table_stats_for_tests();
            let current_after = net.b().current(PA);
            if let Some((source, size)) = arrived {
                // It opened if an AEAD attempt was made and something
                // changed that only an open changes; here every packet is
                // well formed and of valid form, so opened means eligible.
                let did_open = opened.aead_attempts > opened_before.aead_attempts
                    && (net.b().addresses(PA).recency().first() == Some(&source))
                    && net.b().addresses(PA).candidate(&source).is_some();
                let _ = debt_before;
                if did_open && current_before != Some(source) {
                    *received.entry(source.to_string()).or_default() += size as u128;
                }
            }
            for transmit in net.b().outbox.iter() {
                let to = transmit.to;
                // A packet for an address that was current before or
                // after the step is not counted: it was, or may have been,
                // sent to the current address.
                if current_before != Some(to) && current_after != Some(to) {
                    *sent.entry(to.to_string()).or_default() += transmit.packet.len() as u128;
                }
            }
            // An address that stopped being current may be probed afresh.
            if let Some(was) = current_before.filter(|was| current_after != Some(*was)) {
                *fresh.entry(was.to_string()).or_default() += 1;
            }
            // `b`'s packets stay in its outbox until a step carries them;
            // the ones counted must not be counted twice.
            let waiting = net.b().out();
            if rng.below(3) == 0 {
                // Keep them for a later delivery step.
                for transmit in &waiting {
                    if transmit.to == at_a {
                        net.a().recv(&transmit.packet, Some(at_b), now);
                    }
                }
            }

            for (address, bytes) in &sent {
                let allowed = 3 * received.get(address).copied().unwrap_or(0) + 3 * PROBE * fresh.get(address).copied().unwrap_or(0);
                assert!(
                    *bytes <= allowed,
                    "seed {seed}: {bytes} bytes sent to {address}, {allowed} allowed ({} received)",
                    received.get(address).copied().unwrap_or(0)
                );
            }
        }
        // The run did something: packets opened from forged addresses, and
        // packets went to them.
        assert!(!received.is_empty(), "seed {seed}");
        let to_forged: u128 = forged.iter().filter_map(|f| sent.get(&f.to_string())).sum();
        total_to_forged += to_forged;
        // How close the endpoint came to the limit somewhere: the bound is
        // not met with room to spare everywhere.
        for (address, bytes) in &sent {
            let allowed = 3 * received.get(address).copied().unwrap_or(0) + 3 * PROBE * fresh.get(address).copied().unwrap_or(0);
            closest = closest.min(allowed - bytes);
        }
    }
    assert!(total_to_forged > 10_000, "packets did go to forged addresses: {total_to_forged} bytes");
    assert!(closest < 139, "somewhere the allowance was used to within one packet: {closest} bytes left");
}

// ---------------------------------------------------------------------
// Cases the first QA pass (QA04) found untested. Each names the check it
// completes and the fault it would catch.

/// Check 6, per pair: every packet names the pair it is for and goes to a
/// candidate of that pair. `Node::collect` asserts it for every packet of
/// every test; here an endpoint with two peers shows what the field holds.
#[test]
fn check_06_each_packet_goes_to_a_candidate_of_its_own_pair() {
    let mut net = Net::new(3);
    net.pair(0, 1, true, true);
    net.pair(0, 2, true, true);
    let (at_1, at_2) = (net.nodes[1].at, net.nodes[2].at);
    assert_eq!(net.nodes[0].offer(PeerId(1), b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.nodes[0].offer(PeerId(2), b"x", sec(0)), Offer::HandshakeStarted);
    let mut seen = Vec::new();
    for s in 0..8 {
        net.nodes[0].tick(sec(s));
        for transmit in net.nodes[0].out() {
            let expected = if transmit.peer == PeerId(1) { at_1 } else { at_2 };
            assert_eq!(transmit.to, expected, "a packet of pair {}", transmit.peer);
            seen.push(transmit.peer);
        }
    }
    assert_eq!(seen.iter().filter(|peer| **peer == PeerId(1)).count(), 3);
    assert_eq!(seen.iter().filter(|peer| **peer == PeerId(2)).count(), 3);

    // With both pairs live, the same holds for session datagrams.
    let mut net = Net::new(3);
    net.pair(0, 1, true, true);
    net.pair(0, 2, true, true);
    for peer in [PeerId(1), PeerId(2)] {
        assert_eq!(net.nodes[0].offer(peer, b"x", sec(0)), Offer::HandshakeStarted);
        net.flush(sec(0));
    }
    assert_eq!((net.nodes[0].current(PeerId(1)), net.nodes[0].current(PeerId(2))), (Some(at_1), Some(at_2)));
    for (peer, to) in [(PeerId(1), at_1), (PeerId(2), at_2)] {
        assert_eq!(net.nodes[0].offer(peer, b"data", sec(1)), Offer::Sent);
        let out = net.nodes[0].out();
        assert_eq!(out.iter().map(|transmit| (transmit.peer, transmit.to)).collect::<Vec<_>>(), [(peer, to)]);
    }
}

/// Check 7 and "Where each packet goes": with no current address a
/// message 1 goes to every candidate. A candidate that appears while the
/// initiation is pending is sent the same message 1 in the next resend
/// round, within its own allowance (QA confirmation round, C4: rounds of
/// the whole message).
#[test]
fn check_07_a_candidate_that_appears_during_an_initiation_gets_message_1() {
    let mut net = duo(true, false);
    let (at_b, new) = (net.b().at, elsewhere(1));
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let first = net.a().out();
    assert_eq!(first.iter().map(|transmit| (transmit.packet.len(), transmit.to)).collect::<Vec<_>>(), [(139, at_b)]);
    // A sealed datagram of `b`'s opens at `a` from an address `a` did not
    // hold: 139 bytes, so 417 are allowed there.
    let sealed = net.b().craft_sealed(PA, 0x01, b"from somewhere new");
    net.a().recv(&sealed, Some(new), t(500));
    assert!(net.a().out().is_empty(), "nothing until the next round");
    net.a().tick(sec(1));
    let out = net.a().out();
    let to: Vec<Address> = out.iter().map(|transmit| transmit.to).collect();
    assert_eq!(to, [at_b, new], "the second round: the hint and the new candidate");
    assert!(out.iter().all(|transmit| transmit.packet == first[0].packet), "the same message 1");
    assert_eq!(net.a().counts(PB, new), Some((139, 139, 0)), "counted in `tx`: not a cold probe");
    assert_eq!(net.a().counts(PB, at_b), Some((0, 0, 2)));
    net.a().tick(sec(3));
    assert_eq!(net.a().sent(), [(139, at_b), (139, new)]);
    assert_eq!(net.a().counts(PB, new), Some((139, 278, 0)));
    assert_eq!(net.a().counts(PB, at_b), Some((0, 0, 3)));
    // A fourth send there would bring `tx` to 556, over 417; the third
    // fits. The hint has had its three cold probes.
    net.a().tick(sec(9));
    assert_eq!(net.a().sent(), [(139, new)]);
    assert_eq!(net.a().counts(PB, new), Some((139, 417, 0)));
}

/// Check 11: message 2 goes only to the address its message 1 opened
/// from, even when another candidate has been heard from and has room for
/// it within three times received.
#[test]
fn check_11_message_2_does_not_go_to_another_heard_candidate() {
    let mut net = duo(true, false);
    let (at_a, other) = (net.a().at, elsewhere(1));
    // `b` first hears `a` from a second address: 139 bytes, 417 allowed.
    let sealed = net.a().craft_sealed(PB, 0x01, b"from elsewhere");
    net.b().recv(&sealed, Some(other), sec(0));
    assert_eq!(net.b().counts(PA, other), Some((139, 0, 0)));
    assert!(net.b().out().is_empty());
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out().remove(0).packet;
    net.b().recv(&message1, Some(at_a), sec(0));
    let mut sent = net.b().sent();
    for s in [1, 3, 7, 15] {
        net.b().tick(sec(s));
        sent.extend(net.b().sent());
    }
    assert_eq!(sent, [(139, at_a), (139, at_a), (139, at_a)], "three sends, all to where message 1 came from");
    assert_eq!(net.b().counts(PA, other), Some((139, 0, 0)), "nothing went to the other candidate");
}

/// Check 11 and "A packet that cannot be sent": a message 1 that opens
/// from an address on a bearer that cannot send now has no permitted
/// destination for its answer, so message 2 is not made: no sealed
/// counter and no `r` are used for it.
#[test]
fn check_11_message_2_is_not_made_when_its_bearer_cannot_send() {
    let mut net = duo(true, false);
    let at_a = net.a().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out().remove(0).packet;
    net.b().ep.set_bearers(Bearers::NONE);
    net.b().recv(&message1, Some(at_a), sec(0));
    assert!(net.b().out().is_empty());
    assert_eq!(
        (net.b().pair(PA).next_counter(), net.b().pair(PA).answered(), net.b().pair(PA).unfinished()),
        (0, None, None),
        "message 2 was made"
    );
    assert_eq!(net.b().counts(PA, at_a), Some((139, 0, 0)), "the packet opened and was credited all the same");
    // Nothing is held for later either.
    net.b().ep.set_bearers(Bearers::ALL);
    for s in 1..10 {
        net.b().tick(sec(s));
    }
    assert!(net.b().out().is_empty());
    assert_eq!(net.b().pair(PA).next_counter(), 0);
}

/// "Order of processing", step 5, and spec 03's "as soon as it can": both
/// debts are tested, each independently, in one pass. A session
/// acknowledgement and a sealed one that are owed together both go out as
/// soon as there is somewhere to send them.
#[test]
fn check_12_both_acknowledgements_go_out_in_one_pass() {
    let mut net = established(sec(0));
    let at_b = net.b().at;
    net.a().ep.set_bearers(Bearers::NONE);
    for i in 0..8u8 {
        let packet = net.b().craft_session(PA, 0x01, &[i], sec(1));
        net.a().recv(&packet, Some(at_b), sec(1));
    }
    for i in 0..(W / 2) as u8 {
        let packet = net.b().craft_sealed(PA, 0x01, &[i]);
        net.a().recv(&packet, Some(at_b), sec(1));
    }
    assert!(net.a().out().is_empty(), "no bearer can send: nothing is made");
    assert!(net.a().pair(PB).owes_session_acknowledgement() && net.a().pair(PB).owes_sealed_acknowledgement());
    net.a().ep.set_bearers(Bearers::ALL);
    net.a().tick(sec(2));
    assert_eq!(net.a().sent(), [(139, at_b), (139, at_b)], "both acknowledgements, at once");
    assert!(!net.a().pair(PB).owes_session_acknowledgement() && !net.a().pair(PB).owes_sealed_acknowledgement());
}

/// Check 15 and "Path response": the response is sent only "if the send
/// limit allows", and the limit is tested against the response's own size.
/// With 138 bytes of room a 139-byte response is not sent.
#[test]
fn check_15_a_response_is_tested_against_its_own_size() {
    let mut net = established(sec(0));
    let forged = elsewhere(1);
    let first = net.a().craft_session(PB, 0x04, &[1; 8], sec(1));
    net.b().recv(&first, Some(forged), sec(1));
    assert_eq!(net.b().sent(), [(139, forged), (139, forged)], "the response, and the challenge of rule 1");
    assert_eq!(net.b().counts(PA, forged), Some((139, 278, 0)));
    // Once the next challenge has opened, `rx` is 278 and 834 bytes are
    // allowed. With `tx` at 696, 138 are left.
    assert!(net.b().ep.addresses_mut_for_tests(PA).unwrap().force_tx_for_tests(&forged, 696));
    let second = net.a().craft_session(PB, 0x04, &[2; 8], sec(1));
    net.b().recv(&second, Some(forged), sec(1));
    assert!(net.b().sent().iter().all(|(_, to)| *to != forged), "a packet larger than the room left");
    let (rx, tx, _) = net.b().counts(PA, forged).unwrap();
    assert_eq!((rx, tx), (278, 696));
    // With exactly 139 bytes of room the response is sent.
    assert!(net.b().ep.addresses_mut_for_tests(PA).unwrap().force_tx_for_tests(&forged, 3 * 417 - 139));
    let third = net.a().craft_session(PB, 0x04, &[3; 8], sec(1));
    net.b().recv(&third, Some(forged), sec(1));
    assert_eq!(net.b().sent(), [(139, forged)]);
    assert_eq!(net.b().counts(PA, forged), Some((417, 1251, 0)));
}

/// Check 20 and rule 2 as this endpoint reads it: a local change ends the
/// attempt in progress for a pair with a current session and a current
/// address, also when the attempt that should replace it cannot start
/// because the current address is on a bearer that cannot send now.
#[test]
fn check_20_a_local_change_ends_the_attempt_even_if_no_new_one_can_start() {
    let mut net = established(sec(0));
    let (at_a, at_b, target) = (net.a().at, net.b().at, elsewhere(1));
    net.b().report(PA, at_b, sec(0));
    net.b().ep.addresses_mut_for_tests(PA).unwrap().set_next_nonce_for_tests([1; 8]);
    let packet = net.a().craft_session(PB, 0x01, b"1", sec(1));
    net.b().recv(&packet, Some(target), sec(1));
    assert_eq!(net.b().sent(), [(139, target)]);
    assert_eq!(net.b().addresses(PA).attempt_target(), Some(target));
    net.b().events();
    // The system reports a local change while no bearer can send.
    net.b().ep.set_bearers(Bearers::NONE);
    net.b().report(PA, elsewhere(9), sec(2));
    assert!(net.b().out().is_empty(), "no challenge can be sent");
    assert_eq!(net.b().addresses(PA).attempt_target(), None, "the attempt in progress has ended");
    assert_eq!(net.b().current(PA), Some(at_a), "and nothing else changed");
    // A response to the ended attempt's nonce from its former target
    // validates nothing.
    net.b().ep.set_bearers(Bearers::ALL);
    let response = net.a().craft_session(PB, 0x05, &[1; 8], sec(2));
    net.b().recv(&response, Some(target), sec(2));
    assert_eq!(net.b().current(PA), Some(at_a));
    assert!(!net.b().events().contains(&Ev::Validated(target)));
}

/// Check 31, "erased with the pair record": a last address that storage
/// still holds under a handle, left by a removal that did not finish, is
/// not inherited by the next pair stored under that handle.
#[test]
fn check_31_a_new_pair_does_not_inherit_a_stored_last_address() {
    let (stale, hint) = (elsewhere(7), v4(2, 4002));
    let mut net = Net::new(2);
    // What an interrupted removal leaves: an address and no pair.
    net.a().disk.0.borrow_mut().last.insert(PB, stale.entry());
    net.pair(A, B, true, false);
    assert!(net.a().disk.0.borrow().last.is_empty(), "erased before the new pair was stored");
    assert_eq!(net.a().list(PB), [hint]);
    net.a().restart(sec(1));
    assert_eq!(net.a().list(PB), [hint], "after a restart too: the hint and nothing else");
    assert_eq!(net.a().offer(PB, b"x", sec(1)), Offer::HandshakeStarted);
    assert_eq!(net.a().sent(), [(139, hint)]);

    // If the stale address cannot be erased, the pair is not added.
    let mut net = Net::new(2);
    net.a().disk.0.borrow_mut().last.insert(PB, stale.entry());
    net.a().disk.0.borrow_mut().fail = true;
    let mut ours = Ceremony::start_v1(0, b"").unwrap();
    let theirs = Ceremony::start_v1(0, &hint.entry()).unwrap();
    let record = ours.complete(theirs.payload().unwrap()).unwrap();
    assert!(net.a().ep.add_pair(PB, record, sec(0)).is_err());
    assert!(net.a().ep.peers().is_empty() && net.a().disk.0.borrow().pairs.is_empty());
}

/// "Order of processing", step 1: nothing follows a receipt whose write
/// failed. The pair stops, and the packet gives the address rules nothing:
/// its source does not become a candidate and no bytes are credited.
#[test]
fn storage_a_failed_receipt_write_gives_the_address_rules_nothing() {
    // A sealed packet from an address the pair does not hold.
    let mut net = duo(true, false);
    let at_a = net.a().at;
    assert!(net.b().list(PA).is_empty());
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out().remove(0).packet;
    net.b().disk.0.borrow_mut().fail = true;
    net.b().recv(&message1, Some(at_a), sec(0));
    assert_eq!(net.b().events(), [Ev::Stopped]);
    assert!(net.b().list(PA).is_empty(), "the source of a packet whose receipt was not stored is no candidate");
    assert_eq!(net.b().counts(PA, at_a), None);

    // A sealed datagram, whose receipt must be stored, from an address
    // that is a candidate already but not the current one: nothing is
    // credited to it.
    let mut net = established(sec(0));
    let other = elsewhere(1);
    let first = net.a().craft_session(PB, 0x01, b"1", sec(1));
    net.b().recv(&first, Some(other), sec(1));
    let before = net.b().counts(PA, other);
    assert!(before.is_some());
    net.b().events();
    net.b().out();
    let second = net.a().craft_sealed(PB, 0x01, b"2");
    net.b().disk.0.borrow_mut().fail = true;
    net.b().recv(&second, Some(other), sec(1));
    assert!(net.b().ep.is_stopped(PA));
    assert_eq!(net.b().counts(PA, other), before, "nothing was credited");
    assert!(net.b().out().is_empty());
}

// ---------------------------------------------------------------------
// Cases the second QA pass (QA04, review) found.

/// A fresh pair record for `PA` at node `b`'s side, whose peer hints are
/// `hints`.
fn fresh_record(hints: &[u8]) -> mdp::pairing::PairRecord {
    let mut ours = Ceremony::start_v1(0, b"").unwrap();
    let theirs = Ceremony::start_v1(0, hints).unwrap();
    ours.complete(theirs.payload().unwrap()).unwrap()
}

/// R3: what waits for a pair goes with it. Data that opened and was not
/// taken out, and a packet made and not taken out, are dropped when the
/// pair is removed: a new pair under the same handle is not handed the old
/// pair's data, and the bearer is not handed the old pair's packet.
#[test]
fn storage_what_waits_for_a_removed_pair_is_dropped() {
    let mut net = established(sec(0));
    let at_a = net.a().at;
    let data = net.a().craft_session(PB, 0x01, b"for the old pair", sec(1));
    net.b().ep.receive(&data, Some(at_a), sec(1));
    assert_eq!(net.b().ep.send(PA, b"to the old pair", sec(1)), Offer::Sent);
    assert!(net.b().ep.remove_pair(PA));
    assert!(net.b().ep.poll_event().is_none(), "no event of the removed pair");
    assert!(net.b().ep.poll_transmit().is_none(), "no packet of the removed pair");
    // A new pairing under the same handle starts with nothing waiting.
    net.b().ep.add_pair(PA, fresh_record(b""), sec(1)).unwrap();
    assert!(net.b().ep.poll_event().is_none() && net.b().ep.poll_transmit().is_none());

    // Another pair's waiting packets and events stay.
    let mut net = Net::new(3);
    net.pair(A, B, true, false);
    net.pair(2, B, true, false);
    for from in [A, 2] {
        assert_eq!(net.nodes[from].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
        net.flush(sec(0));
    }
    net.b().events();
    let at_c = net.nodes[2].at;
    let data = net.nodes[2].craft_session(PB, 0x01, b"for the other pair", sec(1));
    net.b().ep.receive(&data, Some(at_c), sec(1));
    assert_eq!(net.b().ep.send(PeerId(2), b"to the other pair", sec(1)), Offer::Sent);
    assert!(net.b().ep.remove_pair(PA));
    assert!(matches!(net.b().ep.poll_event(), Some(Event::Data { peer: PeerId(2), .. })));
    assert!(net.b().ep.poll_transmit().is_some_and(|t| t.peer == PeerId(2)));
}

/// R3: a pair stopped by a failed write sends nothing more, including a
/// packet it made before the failure that was not yet taken out.
#[test]
fn storage_a_stopped_pair_sends_nothing_that_was_waiting() {
    let mut net = established(sec(0));
    let at_a = net.a().at;
    assert_eq!(net.b().ep.send(PA, b"made before the failure", sec(1)), Offer::Sent);
    let sealed = net.a().craft_sealed(PB, 0x01, b"needs a write");
    net.b().disk.0.borrow_mut().fail = true;
    net.b().ep.receive(&sealed, Some(at_a), sec(1));
    assert!(net.b().ep.is_stopped(PA));
    assert!(net.b().ep.poll_transmit().is_none());
    assert_eq!(net.b().events(), [Ev::Stopped]);
}

/// R4: what a peer can make wait is bounded. A caller that feeds packets
/// in without taking events out keeps at most `MAX_WAITING` of them; the
/// rest are dropped unread, as if lost, and open once what waits has been
/// taken out.
#[test]
fn what_waits_to_be_taken_out_is_bounded() {
    use mdp::endpoint::MAX_WAITING;
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    let mut packets = Vec::new();
    for i in 0..MAX_WAITING + 20 {
        packets.push(net.a().craft_session(PB, 0x01, format!("{i}").as_bytes(), sec(1)));
        // Now and then a packet the other way, so that `a`'s run rule
        // keeps its session.
        if i % 32 == 31 {
            let back = net.b().craft_session(PA, 0x01, b"", sec(1));
            net.a().recv(&back, Some(at_b), sec(1));
            net.a().out();
            net.a().events();
        }
    }
    for packet in &packets {
        net.b().ep.receive(packet, Some(at_a), sec(1));
        // The bearer is served; the application is not.
        while net.b().ep.poll_transmit().is_some() {}
    }
    let events = net.b().events();
    assert_eq!(events.len(), MAX_WAITING);
    assert_eq!(events.last(), Some(&Ev::Data(format!("{}", MAX_WAITING - 1).into_bytes())));
    // The packets that were dropped did not open: they open now.
    net.b().recv(&packets[MAX_WAITING], Some(at_a), sec(1));
    assert_eq!(net.b().events(), [Ev::Data(format!("{MAX_WAITING}").into_bytes())]);
}

/// R5: running without persisted last addresses, a refused record does not
/// leave its address for a new pair under its handle. The address is
/// erased at the start before the record is parsed; if that fails the
/// handle is reported, and adding a pair under it erases it first, so a
/// later start that persists last addresses does not load it.
#[test]
fn check_31_a_refused_record_leaves_no_address_for_a_new_pair() {
    let (stale, hint) = (elsewhere(7), v4(2, 4002));
    let mut quiet = options();
    quiet.persist_last_address = false;
    // Erased at the start, although the record is refused.
    let disk = Mem::default();
    disk.0.borrow_mut().pairs.insert(PB, vec![1, 2, 3]);
    disk.0.borrow_mut().last.insert(PB, stale.entry());
    let (_, refused) = Endpoint::start(disk.clone(), quiet.clone(), t(0)).unwrap();
    assert_eq!(refused, [PB]);
    assert!(disk.0.borrow().last.is_empty());
    // The erasure fails: reported, and done before a new pair is added.
    let disk = Mem::default();
    disk.0.borrow_mut().pairs.insert(PB, vec![1, 2, 3]);
    disk.0.borrow_mut().last.insert(PB, stale.entry());
    disk.0.borrow_mut().fail = true;
    let (mut ep, refused) = Endpoint::start(disk.clone(), quiet.clone(), t(0)).unwrap();
    assert_eq!(refused, [PB]);
    assert_eq!(ep.unerased_last_addresses(), [PB]);
    disk.0.borrow_mut().fail = false;
    ep.add_pair(PB, fresh_record(&hint.entry()), t(0)).unwrap();
    assert!(disk.0.borrow().last.is_empty(), "erased before the new pair was stored");
    assert!(ep.unerased_last_addresses().is_empty());
    assert_eq!(disk.0.borrow().last_writes, 0, "and no address was written");
    drop(ep);
    let (ep, refused) = Endpoint::start(disk.clone(), options(), t(1)).unwrap();
    assert!(refused.is_empty());
    let list: Vec<Address> = ep.addresses(PB).unwrap().candidates().iter().map(|c| c.address()).collect();
    assert_eq!(list, [hint], "the new pair's hint and nothing else");
}

/// R10: an attempt that reached 7 seconds before a packet arrives has
/// ended, and its target is not protected when that packet needs room in
/// a full list.
#[test]
fn check_04_an_ended_attempt_protects_nothing() {
    // At 7.1 seconds of the attempt, and at exactly 7 (the attempt "ends at
    // 7 seconds"), before any tick, a ninth source.
    for ninth_at in [t(8_100), t(8_000)] {
        let mut net = established(sec(0));
        // Seven sources fill the list beside the current address; the
        // first starts an attempt (rule 1) and is the least recently heard.
        for d in 1..=7 {
            let packet = net.a().craft_session(PB, 0x01, b"replayed", sec(1));
            net.b().recv(&packet, Some(elsewhere(d)), sec(1));
        }
        assert_eq!(net.b().list(PA).len(), 8);
        assert_eq!(net.b().addresses(PA).attempt_target(), Some(elsewhere(1)));
        net.b().out();
        let packet = net.a().craft_session(PB, 0x01, b"ninth", ninth_at);
        net.b().recv(&packet, Some(elsewhere(8)), ninth_at);
        let list = net.b().list(PA);
        assert!(!list.contains(&elsewhere(1)), "the former target was removed at {ninth_at:?}: {list:?}");
        assert!(list.contains(&elsewhere(2)) && list.contains(&elsewhere(8)));
    }
}

/// The second confirmation's D4: a round run on the way into a packet is
/// run at the packet's actual reading, and the next round is counted from
/// that reading. Message 1 at 0; at 1 s + 1 ns a packet that opens runs the
/// second round; the third is then due at 1 s + 1 ns + 2 × (1 s + 1 ns),
/// not at 3 s, so no actual wait is shorter than twice the one before.
///
/// QA 05/06 confirmation (RB1, S6): a packet with a known tag that does not
/// open, at the same reading, runs nothing (spec 06, rule 7; spec 05 check
/// 48). It was this test's vehicle before; the packet that opens is now.
#[test]
fn check_07_a_round_run_before_a_packet_counts_from_the_packets_reading() {
    let mut net = duo(true, false);
    let at_b = net.b().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.a().sent(), [(139, at_b)]);
    let good = net.b().craft_sealed(PA, 0x01, b"opens");
    let mut bad = net.b().craft_sealed(PA, 0x01, b"altered");
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let reading = sec(1) + Duration::from_nanos(1);
    net.a().recv(&bad, Some(at_b), reading);
    assert!(net.a().out().is_empty(), "a packet that does not open runs no round");
    net.a().recv(&good, Some(at_b), reading);
    assert_eq!(net.a().sent(), [(139, at_b)], "the second round, due before the packet");
    net.a().tick(sec(3));
    assert!(net.a().out().is_empty(), "the third round is not at 3 s");
    assert_eq!(net.a().ep.next_timer(), Some(sec(3) + Duration::from_nanos(3)));
}

/// The second confirmation's D5: an attempt that reaches 7 seconds at the
/// reading of a packet has ended, and a challenge time it never ran is not
/// sent on the way into that packet, as a tick at the same reading would
/// not send it.
///
/// QA 05/06 confirmation (RB1, S6): the vehicle is a packet that opens; one
/// with a known tag that does not open does nothing at all, the end of the
/// attempt included (spec 06, rule 7; spec 05 check 48).
#[test]
fn check_17_an_attempt_at_its_end_sends_nothing_before_a_packet() {
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, elsewhere(1), sec(1));
    assert_eq!(net.a().sent(), [(139, at_b)]);
    net.a().tick(sec(2));
    assert_eq!(net.a().sent(), [(139, at_b)]);
    // No tick at 4 s. At exactly 7 s into the attempt, a packet with a
    // known tag that does not open, and then one that opens.
    let good = net.b().craft_session(PA, 0x01, b"opens", sec(8));
    let mut bad = net.b().craft_session(PA, 0x01, b"altered", sec(8));
    let last = bad.len() - 1;
    bad[last] ^= 1;
    net.a().recv(&bad, Some(at_b), sec(8));
    assert!(net.a().out().is_empty());
    assert_eq!(net.a().addresses(PB).attempt_target(), Some(at_b), "a packet that does not open ends no attempt");
    net.a().recv(&good, Some(at_b), sec(8));
    assert!(net.a().out().is_empty(), "the 3-second challenge of an ended attempt");
    assert_eq!(net.a().addresses(PB).attempt_target(), None);
}

/// A resend round that runs late counts the next one from when it ran, so
/// the waits between actual sends still grow: a round due at 1 second and
/// run at 2.5 is followed by one at 7.5 (2.5 + 2 × 2.5), not at 3.
#[test]
fn check_07_a_late_round_counts_from_when_it_ran() {
    let mut net = duo(true, false);
    let at_b = net.b().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.a().sent(), [(139, at_b)]);
    let mut sent = Vec::new();
    for ms in (2_500..=9_900).step_by(100) {
        net.a().tick(t(ms));
        if !net.a().sent().is_empty() {
            sent.push(ms);
        }
    }
    assert_eq!(sent, [2_500, 7_500]);
}

/// R10: a challenge time that came while the limit forbade the challenge
/// is used then; credit from a packet that opens afterwards, before the
/// next tick, does not pay for it.
#[test]
fn check_17_late_credit_does_not_pay_for_a_missed_challenge() {
    let mut net = established(sec(0));
    let moved = elsewhere(1);
    let challenge = net.a().craft_session(PB, 0x04, &[1; 8], sec(1));
    net.b().recv(&challenge, Some(moved), sec(1));
    assert_eq!(net.b().sizes(), [139, 139]);
    assert_eq!(net.b().counts(PA, moved), Some((139, 278, 0)));
    // Padded, the 1-second challenge would fit (417 of 417); one more byte
    // of `tx` keeps it out (418 against 417). It comes and cannot go. A
    // packet at 1.1 seconds, before any tick, does not pay for it.
    assert!(net.b().ep.addresses_mut_for_tests(PA).unwrap().force_tx_for_tests(&moved, 279));
    let small = net.a().craft_session(PB, 0x01, b"", t(2_100));
    assert_eq!(small.len(), 139);
    net.b().recv(&small, Some(moved), t(2_100));
    assert!(!net.b().sent().contains(&(139, moved)), "the missed challenge was sent late");
    assert_eq!(net.b().counts(PA, moved), Some((278, 279, 0)));
    // The next one, at 3 seconds, fits the new allowance and goes.
    net.b().tick(sec(4));
    assert_eq!(net.b().sent(), [(139, moved)]);
}

/// R10, the other side: a challenge time that came before a packet, while
/// the challenge could go, is sent in the same call that processes the
/// packet, before rule 1, not left for the next tick.
#[test]
fn check_17_a_due_challenge_goes_out_with_a_packet_that_arrives_first() {
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, elsewhere(1), sec(1));
    assert_eq!(net.a().sent(), [(139, at_b)]);
    // The 1-second challenge is due at 2 s; no tick comes, a packet does.
    let packet = net.b().craft_session(PA, 0x01, b"first", t(2_100));
    net.a().recv(&packet, Some(at_b), t(2_100));
    assert_eq!(net.a().sent(), [(139, at_b)], "the due challenge, in the same call");
    net.a().tick(t(2_100));
    assert!(net.a().out().is_empty(), "and once");

    // A tie: the packet arrives at exactly the challenge time. The packet
    // is processed first, and the challenge follows in the same call.
    let mut net = established(sec(0));
    let (at_a, at_b) = (net.a().at, net.b().at);
    net.a().report(PB, at_a, sec(1));
    net.a().report(PB, elsewhere(1), sec(1));
    assert_eq!(net.a().sent(), [(139, at_b)]);
    let packet = net.b().craft_session(PA, 0x01, b"first", sec(2));
    net.a().recv(&packet, Some(at_b), sec(2));
    assert_eq!(net.a().sent(), [(139, at_b)], "the challenge due at the packet's own reading");
}

/// R11 and the confirmation's C4: a resend round that falls due while the
/// message may not be sent is passed over, not held, and the waits between
/// actual sends still grow. Message 1 at 0 to a never-heard hint; the
/// bearer is down at 1 second, when the second round falls due (the caller
/// ticks before changing the bearers); it is up again at 1.1. Nothing goes
/// then; the third round is at 3 seconds and the fourth at 9: actual waits
/// of 3 and 6 seconds, the second at least twice the first.
#[test]
fn check_07_a_resend_that_could_not_go_is_not_held() {
    let mut net = duo(true, false);
    let at_b = net.b().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.a().sent(), [(139, at_b)]);
    net.a().ep.set_bearers(Bearers::NONE);
    assert_eq!(net.a().ep.next_timer(), Some(sec(1)), "the round is tested at its time");
    net.a().tick(sec(1));
    assert!(net.a().out().is_empty());
    net.a().ep.set_bearers(Bearers::ALL);
    let mut sent = Vec::new();
    for ms in (1_100..=9_900).step_by(100) {
        net.a().tick(t(ms));
        for (size, to) in net.a().sent() {
            assert_eq!((size, to), (139, at_b));
            sent.push(ms);
        }
    }
    assert_eq!(sent, [3_000, 9_000], "the passed-over round is not revived");
    assert_eq!(net.a().counts(PB, at_b), Some((0, 0, 3)));
}

/// The tie: a round due at exactly a packet's reading is run after the
/// packet, so the packet's credit counts for it. Message 2 at 0, 1 and 3
/// seconds spends 417 of 417; the next round is due at 9. A 139-byte packet
/// from the same source at exactly 9 seconds brings the allowance to 834,
/// and the round then sends message 2 (556 of 834).
#[test]
fn check_11_a_round_due_at_a_packets_reading_follows_it() {
    let mut net = duo(true, false);
    let at_a = net.a().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    net.b().tick(sec(1));
    net.b().tick(sec(3));
    assert_eq!(net.b().sizes(), [139, 139, 139]);
    let small = net.a().craft_sealed(PB, 0x01, b"");
    net.b().recv(&small, Some(at_a), sec(9));
    assert!(net.b().sizes().contains(&139), "the round at 9 s, after the packet");
    assert_eq!(net.b().counts(PA, at_a).map(|c| (c.0, c.1)), Some((278, 556)));
}

/// A packet made on the way into a packet, for a candidate the packet then
/// removes from a full list, is not handed out: nothing for a pair goes to
/// an address outside its candidates. A pending message 1 with the list
/// full (the hint and seven heard sources); at 1.5 s, with the round of
/// 1 s not yet run, a sealed packet opens from a ninth source. The round
/// runs first, to all eight; the ninth source then removes the least
/// recently heard, whose copy is dropped.
#[test]
fn check_06_a_packet_for_a_candidate_removed_meanwhile_is_not_handed_out() {
    let mut net = duo(true, false);
    let at_a = net.a().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out().remove(0).packet;
    assert_eq!(message1.len(), 139);
    let source = |i: u8| Address::Udp4 { ip: [172, 19, 0, i], port: 6200 + u16::from(i) };
    let feed = |net: &mut Net, i: u8, now: Duration| -> Vec<Address> {
        let packet = net.b().craft_sealed(PA, 0x01, &[0; 30]);
        net.a().recv(&packet, Some(source(i)), now);
        let mut to = Vec::new();
        for transmit in net.a().out() {
            if transmit.packet == message1 {
                to.push(transmit.to);
            } else {
                net.b().recv(&transmit.packet, Some(at_a), now);
            }
        }
        net.b().out();
        to
    };
    for i in 1..=7 {
        assert!(feed(&mut net, i, t(100 + u64::from(i))).is_empty());
    }
    assert_eq!(net.a().list(PB).len(), 8);
    let to = feed(&mut net, 8, t(1_500));
    assert!(!net.a().list(PB).contains(&source(1)), "the least recently heard was removed");
    assert!(!to.contains(&source(1)), "its copy of the round was not handed out");
    assert_eq!(to.len(), 7, "the hint and the six heard sources that stay: {to:?}");
}

/// A round that falls due before a packet is run before that packet, on
/// the state before it: here a round in which the limit forbids a message 2
/// is passed over, and the credit a later packet brings does not pay for
/// it (the confirmation's C3). Message 2 to the source of a 139-byte message
/// 1 at 0, 1 and 3 seconds spends 417 of 417; at 9 seconds the next does not
/// fit. A 139-byte sealed packet from that source at 9.01 seconds, before
/// any tick, brings the allowance to 834, but the round at 9 has passed.
#[test]
fn check_11_credit_after_a_forbidden_round_does_not_pay_for_it() {
    let mut net = duo(true, false);
    let at_a = net.a().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.b().sent(), [(139, at_a)]);
    net.b().tick(sec(1));
    net.b().tick(sec(3));
    assert_eq!(net.b().sizes(), [139, 139]);
    assert_eq!(net.b().counts(PA, at_a), Some((139, 417, 0)));
    let small = net.a().craft_sealed(PB, 0x01, b"");
    assert_eq!(small.len(), 139);
    net.b().recv(&small, Some(at_a), t(9_010));
    assert_eq!(net.b().pair(PA).unfinished(), Some(Handshake::PendingResponse), "message 2 is still outstanding");
    assert!(!net.b().sizes().contains(&139), "the forbidden round at 9 s was not paid for afterwards");
    assert_eq!(net.b().counts(PA, at_a).map(|c| (c.0, c.1)), Some((278, 417)));
}

/// R11: an address the message is meant for that the limit or its bearer
/// kept from a round is sent it in the next round that allows it.
#[test]
fn check_07_an_address_whose_bearer_was_down_gets_message_1_in_the_next_round() {
    let mut net = Net::new(2);
    let (at_b, other) = (net.b().at, v6(9));
    let hints = [at_b.entry(), other.entry()].concat();
    net.a().ep.add_pair(PB, fresh_record(&hints), t(0)).unwrap();
    net.a().ep.set_bearers(Bearers { udp4: true, udp6: false });
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.a().sent(), [(139, at_b)]);
    net.a().tick(t(500));
    net.a().ep.set_bearers(Bearers::ALL);
    assert_eq!(net.a().ep.next_timer(), Some(sec(1)));
    net.a().tick(sec(1));
    assert_eq!(net.a().sent(), [(139, at_b), (139, other)]);
}

/// R12: no lifetime limit on the addresses a pending message 1 goes to.
/// While an initiation is pending, sealed datagrams of the peer open from
/// 80 new sources one after another; the next round sends message 1 to
/// every candidate the pair holds then, all of them among the last sources
/// to arrive. Nothing about the earlier ones is remembered.
#[test]
fn check_07_message_1_reaches_every_new_candidate_however_many() {
    let mut net = duo(true, false);
    let at_a = net.a().at;
    assert_eq!(net.a().offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.a().out().remove(0).packet;
    for i in 0..80u16 {
        let source = Address::Udp4 { ip: [172, 17, (i >> 8) as u8, i as u8], port: 6000 + i };
        let packet = net.b().craft_sealed(PA, 0x01, &[0; 30]);
        net.a().recv(&packet, Some(source), t(u64::from(i)));
        for transmit in net.a().out() {
            assert_ne!(transmit.packet, message1, "no message 1 between rounds");
            // The sealed acknowledgement is carried to `b`, so that it can
            // go on sealing.
            net.b().recv(&transmit.packet, Some(at_a), t(u64::from(i)));
        }
        net.b().out();
    }
    net.a().tick(sec(1));
    let mut to: Vec<Address> = net.a().out().into_iter().filter(|x| x.packet == message1).map(|x| x.to).collect();
    let mut list = net.a().list(PB);
    to.sort_by_key(|a| a.to_string());
    list.sort_by_key(|a| a.to_string());
    assert_eq!(to, list, "every candidate, the 80th source included");
    assert!(to.contains(&Address::Udp4 { ip: [172, 17, 0, 79], port: 6079 }));
}

/// R14: after a change of network the system's broadcast addresses are
/// replaced. An address that is now one leaves the pair's candidates; if
/// it was current, the pair has no current address; packets waiting for it
/// are dropped.
#[test]
fn check_34_a_new_broadcast_address_is_dropped_everywhere() {
    let mut net = established(sec(0));
    let at_a = net.a().at;
    assert_eq!(net.b().ep.send(PA, b"waiting", sec(1)), Offer::Sent);
    let mut local = LocalNetwork::new();
    let Address::Udp4 { ip, .. } = at_a else { unreachable!() };
    local.add_broadcast(ip);
    net.b().ep.set_local_network(local);
    assert!(net.b().ep.poll_transmit().is_none(), "the packet for it was dropped");
    assert_eq!(net.b().current(PA), None);
    assert!(!net.b().list(PA).contains(&at_a));
    assert!(!net.b().ep.believes_reachable(PA));
    // A packet that opens from it later gives the address rules nothing.
    let packet = net.a().craft_session(PB, 0x01, b"x", sec(2));
    net.b().recv(&packet, Some(at_a), sec(2));
    assert!(!net.b().list(PA).contains(&at_a));
    assert!(net.b().out().is_empty());
}
