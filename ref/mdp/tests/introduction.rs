//! Spec 07 (introduction) checks. Each test names the check in
//! `spec/07-introduction.md` it covers: `check_07_NN_...`.
//!
//! Three endpoints run in one process: the introducer `C` (node 0) and the
//! two introduced endpoints `A` (node 1, first) and `B` (node 2, second).
//! Node `i` calls node `j` `PeerId(j)`. The test carries every packet
//! itself, supplies the time, and can hold a packet for a node that is
//! offline, drop it, deliver it twice, capture it to act as a dishonest
//! introducer, or open it with a pair directly to read its plaintext.
//!
//! Sizes are as padded under spec 06: every message of this file, every
//! handshake message, challenge, response and bare acknowledgement is a
//! 139-byte packet. `check_07_30_unpadded_sizes` reads the content lengths
//! (an offer 8 or 40 bytes, a commit 40, a payload message 44 to 108), which
//! padding does not change.
//!
//! | Check | Tests | Status |
//! | --- | --- | --- |
//! | 1 | `check_07_01_milestone_four_lo_first`, `..._hi_first` | passes |
//! | 2 | `check_07_02_derivation_reproduces_the_published_vector`, `check_07_02_endpoints_reproduce_the_vector_end_to_end` | passes |
//! | 3 | `check_07_03_introduction_and_pairing_derivations_differ` | passes |
//! | 4 | `check_07_04_never_all_three_online_at_once` | passes (never all three online) |
//! | 4 | `check_07_04_no_two_online_and_no_session_by_carrier`, in `tests/rendezvous.rs` (a spec 05 holder as the carrier) | passes |
//! | 5 | `check_07_05_a_waiting_message_starts_a_handshake_on_udp`, `check_07_05_rule_3_and_a_kept_packet` | passes |
//! | 6 | `check_07_06_never_in_a_session_datagram` | passes |
//! | 7 | `check_07_07_the_length_rule` | passes |
//! | 8 | `check_07_08_types_are_matched_only_against_their_side` | passes |
//! | 9 | `check_07_09_nothing_between_a_and_b_before_the_result` | passes |
//! | 10 | `check_07_10_derived_adds_nothing_and_the_result_decides` | passes |
//! | 11 | `check_07_11_an_introduced_record_is_a_spec_01_record` | passes |
//! | 12 | `check_07_12_no_input_no_key_and_removal_at_the_time_limit` | passes |
//! | 13 | `check_07_13_a_refusal_removes_the_entry_and_sends_nothing` | passes |
//! | 14 | `check_07_14_each_acceptance_draws_a_new_key` | passes |
//! | 15 | `check_07_15_one_entry_per_pair_and_one_acceptance` | passes |
//! | 16 | `check_07_16_the_first_endpoint_on_a_bad_payload_down` | passes |
//! | 17 | `check_07_17_the_second_endpoint_checks_the_commit` | passes |
//! | 18 | `check_07_18_the_first_endpoint_withholds_its_code_until_sealed` | passes |
//! | 19 | `check_07_19_crash_injection_at_every_write`, `check_07_19_crash_then_a_second_payload_down`, `check_07_19_a_fault_leaves_no_key_in_storage`; unit test `introduction::tests::check_07_19_an_unsafe_stored_entry_is_spent` | passes |
//! | 20 | `check_07_20_crash_around_match` | passes |
//! | 21 | `check_07_21_a_spent_entry` | passes |
//! | 22 | `check_07_22_role_by_offer_length_and_six_ascii_digits` | passes |
//! | 23 | `check_07_23_the_first_payload_is_sealed_only_after_a_payload_down` | passes (with review of the order) |
//! | 24 | `check_07_24_substituted_codes_are_equal_at_the_expected_rate` | passes (modulus 10, 400 runs) |
//! | 25 | `check_07_25_both_first_or_both_second` | passes |
//! | 26 | `check_07_26_changes_in_transit` | passes |
//! | 27 | `check_07_27_the_introducer_forwards_byte_for_byte` | passes |
//! | 28 | `check_07_28_the_introducer_starts_only_what_it_may` | passes |
//! | 29 | `check_07_29_the_introducer_acts_in_order_and_once` | passes |
//! | 30 | `check_07_30_each_message_sealed_once_and_resent_unchanged`, `check_07_30_unpadded_sizes` | passes |
//! | 30 | `check_07_30_padded_every_introduction_packet_is_139_bytes` | passes |
//! | 31 | `check_07_31_a_message_waits_for_credit_and_a_destination` | passes |
//! | 32 | `check_07_32_the_introducer_keeps_only_the_final_retry` | passes |
//! | 33 | `check_07_33_no_message_carries_the_code_or_a_secret` | passes (inspection of field sources) |
//! | 34 | `check_07_34_nothing_kept_after_the_entry_is_removed` | passes (storage); zeroed buffers by construction (`Zeroizing`), not observable |
//! | 35 | `check_07_35_the_time_limit` | passes |
//! | 36 | `check_07_36_persistence` | passes; "not readable in the clear" is the storage's duty: tested that the entry lives only inside the pair state |
//! | 37 | `check_07_37_hints_are_first_hand_and_kept_byte_for_byte` | passes |
//! | 38 | `check_07_38_first_contact_follows_spec_04` | passes |
//! | 39 | `check_07_39_duplicates_and_late_messages` | passes |
//! | 40 | `check_07_40_handles` | passes |
//! | 41 | `check_07_41_no_label_in_any_packet` | passes |
//! | 42 | `check_07_42_sealed_on_existing_pairs_with_no_introducer_address` | passes (by review; the test adds what it can) |
//!
//! Tests named `qa07_*` were added in the code QA of spec 07
//! `qa07_i*` confirm a fixed finding,
//! `qa07_gap_*` close a test gap a surviving mutant showed.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::time::Duration;

use mdp::address::{Address, Bearers, LocalAddress, LocalNetwork, encode_hints};
use mdp::datagram::{Outgoing, SealedState, W};
use mdp::endpoint::{AddError, Endpoint, Event, Options, PeerId, Storage, StorageError, StoredPair, Transmit};
use mdp::handshake::{Config, Delivered, Pair, Receipt};
use mdp::introduction::{
    self as intro, CODE_DIGITS, Comparison, EndReason, EntryHandle, EntryState, IntroduceError, LABEL_INTRO_CODE,
    Notice, Role, TIME_LIMIT, TYPE_COMMIT, TYPE_OFFER, TYPE_PAYLOAD_DOWN, TYPE_PAYLOAD_UP,
};
use mdp::pairing::{Ceremony, Side, State};
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_WAIT: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

const C: usize = 0;
const A: usize = 1;
const B: usize = 2;
const PC: PeerId = PeerId(0);
const PA: PeerId = PeerId(1);
const PB: PeerId = PeerId(2);

fn t(ms: u64) -> Duration {
    Duration::from_secs(80_000) + Duration::from_millis(ms)
}

fn v4(d: u8, port: u16) -> Address {
    Address::Udp4 { ip: [10, 0, 0, d], port }
}

fn vector() -> Value {
    serde_json::from_str(include_str!("../../../tests/vectors/introduction_vector.json")).unwrap()
}

fn hex(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().unwrap_or_else(|| panic!("{name}"))).unwrap()
}

fn key(v: &Value, name: &str) -> [u8; 32] {
    hex(v, name).try_into().unwrap()
}

// ----- storage in memory, with every state it was given

#[derive(Default, Clone)]
struct Disk {
    pairs: BTreeMap<PeerId, Vec<u8>>,
    last: BTreeMap<PeerId, Vec<u8>>,
    /// The pair states after each write, in order.
    history: Vec<BTreeMap<PeerId, Vec<u8>>>,
    fail: bool,
    /// QA: the number of writes that still succeed before one fails.
    fail_after: Option<usize>,
    /// QA: the writes of one pair only: the number that still succeed
    /// before every later one of that pair fails.
    fail_peer: Option<(PeerId, usize)>,
}

#[derive(Clone, Default)]
struct Mem(Rc<RefCell<Disk>>);

impl Mem {
    fn writes(&self) -> usize {
        self.0.borrow().history.len()
    }

    /// Everything stored, as one byte string, to search.
    fn all_bytes(&self) -> Vec<u8> {
        let disk = self.0.borrow();
        disk.pairs.values().chain(disk.last.values()).flatten().copied().collect()
    }
}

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
        if let Some(left) = disk.fail_after {
            if left == 0 {
                return Err(StorageError);
            }
            disk.fail_after = Some(left - 1);
        }
        if disk.fail {
            return Err(StorageError);
        }
        if let Some((failing, left)) = disk.fail_peer
            && failing == peer
        {
            if left == 0 {
                return Err(StorageError);
            }
            disk.fail_peer = Some((failing, left - 1));
        }
        disk.pairs.insert(peer, state.to_vec());
        let snapshot = disk.pairs.clone();
        disk.history.push(snapshot);
        Ok(())
    }

    fn store_last_address(&mut self, peer: PeerId, entry: Option<&[u8]>) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        match entry {
            Some(entry) => disk.last.insert(peer, entry.to_vec()),
            None => disk.last.remove(&peer),
        };
        Ok(())
    }

    fn remove_pair(&mut self, peer: PeerId) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        disk.pairs.remove(&peer);
        disk.last.remove(&peer);
        let snapshot = disk.pairs.clone();
        disk.history.push(snapshot);
        Ok(())
    }
}

fn options(persist: bool) -> Options {
    Options {
        handshake: Config::new(TIMEOUT, FIRST_WAIT).unwrap(),
        persist_last_address: true,
        local: LocalNetwork::new(),
        bearers: Bearers::ALL,
        persist_introductions: persist,
        services: mdp::rendezvous::Services::default(),
    }
}

// ----- nodes and the network

/// A packet a node handed out, with what the test knows about it.
#[derive(Clone)]
struct Sent {
    from: usize,
    to: Address,
    peer: PeerId,
    packet: Vec<u8>,
}

struct Node {
    ep: Endpoint<Mem>,
    disk: Mem,
    at: Address,
    options: Options,
    outbox: Vec<Transmit>,
    notices: Vec<Notice>,
    events: Vec<Event>,
    online: bool,
    /// Packets that reached this node's address while it was offline.
    inbox: Vec<(Vec<u8>, Address)>,
}

impl Node {
    fn new(at: Address, options: Options) -> Self {
        let disk = Mem::default();
        let (mut ep, refused) = Endpoint::start(disk.clone(), options.clone(), t(0)).unwrap();
        ep.set_allow_legacy_v1_introductions(true);
        assert!(refused.is_empty());
        Self {
            ep,
            disk,
            at,
            options,
            outbox: Vec::new(),
            notices: Vec::new(),
            events: Vec::new(),
            online: true,
            inbox: Vec::new(),
        }
    }

    /// Takes out notices, then events, then packets, in that order.
    fn collect(&mut self) {
        while let Some(notice) = self.ep.poll_introduction() {
            self.notices.push(notice);
        }
        while let Some(event) = self.ep.poll_event() {
            self.events.push(event);
        }
        while let Some(transmit) = self.ep.poll_transmit() {
            assert!((31..=1200).contains(&transmit.packet.len()));
            self.outbox.push(transmit);
        }
    }

    /// A restart from what storage holds now, at `now`.
    fn restart(&mut self, now: Duration) {
        let pairs = self.disk.0.borrow().pairs.clone();
        self.restart_from(pairs, now);
    }

    /// A restart from the given pair states, as after a crash.
    fn restart_from(&mut self, pairs: BTreeMap<PeerId, Vec<u8>>, now: Duration) {
        let last = self.disk.0.borrow().last.clone();
        let disk = Mem::default();
        disk.0.borrow_mut().pairs = pairs;
        disk.0.borrow_mut().last = last;
        let (mut ep, refused) = Endpoint::start(disk.clone(), self.options.clone(), now).unwrap();
        ep.set_allow_legacy_v1_introductions(true);
        assert!(refused.is_empty(), "refused {refused:?}");
        self.ep = ep;
        self.disk = disk;
        self.outbox.clear();
        self.collect();
    }

    fn handle(&self, peer: PeerId) -> EntryHandle {
        self.ep.introduction_entry(peer).expect("an entry").0
    }

    fn state(&self, peer: PeerId) -> Option<EntryState> {
        self.ep.introduction_entry(peer).map(|e| e.1)
    }

    /// The codes this node's application was given, with their roles.
    fn codes(&self) -> Vec<(String, Role)> {
        self.notices
            .iter()
            .filter_map(|n| match n {
                Notice::Code { code, role, .. } => Some((code.clone(), *role)),
                _ => None,
            })
            .collect()
    }

    fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    fn accept(&mut self, peer: PeerId, now: Duration) -> bool {
        let handle = self.handle(peer);
        let hints = [LocalAddress::established_locally(self.at)];
        let accepted = self.ep.accept_introduction(handle, 0, &hints, now);
        self.collect();
        accepted
    }

    fn compare(&mut self, peer: PeerId, result: Comparison, now: Duration) -> Result<bool, AddError> {
        let handle = self.handle(peer);
        let r = self.ep.compare_introduction(handle, result, now);
        self.collect();
        r
    }

    /// Opens a packet with this node's pair directly, to read its content.
    /// The endpoint's own handling does not see it.
    fn open(&mut self, peer: PeerId, packet: &[u8], now: Duration) -> Option<Delivered> {
        let disk = self.disk.clone();
        self.ep
            .with_pair_for_tests(peer, |pair: &mut Pair| {
                let Receipt::Opened(opened) = pair.receive(packet, now) else { return None };
                let snapshot = pair.to_bytes();
                disk.0.borrow_mut().pairs.insert(peer, snapshot.to_vec());
                assert!(pair.stored(&snapshot));
                pair.deliver(opened, now).ok()
            })
            .flatten()
    }

    /// A sealed datagram of any type, with any content, from this node's
    /// pair: what a dishonest peer can send.
    fn craft(&mut self, peer: PeerId, typ: u8, content: &[u8]) -> Vec<u8> {
        let packet = self.ep.sealed_packet_for_tests(peer, typ, content).expect("sealed");
        self.collect();
        packet
    }
}

/// The introduction message a packet carries, read by opening it at the
/// receiving node's pair with the sender. Only for packets the endpoint
/// will not see.
fn introduction_of(delivered: Option<Delivered>) -> Option<(u8, Vec<u8>)> {
    match delivered? {
        Delivered::Introduction { typ, content } => Some((typ, content.to_vec())),
        _ => None,
    }
}

struct Net {
    nodes: Vec<Node>,
    now: Duration,
    /// Every packet delivered, in order.
    log: Vec<Sent>,
    /// Packets for this node are not delivered but captured: the test acts
    /// as that node (a dishonest introducer).
    capture: Option<usize>,
    captured: Vec<Sent>,
    /// A planned crash: the node, and the write after which it crashes.
    crash: Option<(usize, usize)>,
    crashed: bool,
}

impl Net {
    fn new(persist: bool) -> Self {
        Self::with_options(options(persist))
    }

    fn with_options(options: Options) -> Self {
        let nodes = (0..3).map(|i| Node::new(v4(i as u8 + 1, 4001 + i as u16), options.clone())).collect();
        Self { nodes, now: t(0), log: Vec::new(), capture: None, captured: Vec::new(), crash: None, crashed: false }
    }

    fn node(&mut self, i: usize) -> &mut Node {
        &mut self.nodes[i]
    }

    /// Pairs nodes `i` and `j` in person, each with the other's address as
    /// a hint.
    fn pair(&mut self, i: usize, j: usize) {
        let hints = |node: &Node| encode_hints(&[LocalAddress::established_locally(node.at)], &LocalNetwork::new());
        let mut ci = Ceremony::start_v1(0, &hints(&self.nodes[i])).unwrap();
        let mut cj = Ceremony::start_v1(0, &hints(&self.nodes[j])).unwrap();
        let (pi, pj) = (ci.payload().unwrap().to_vec(), cj.payload().unwrap().to_vec());
        let ri = ci.complete(&pj).unwrap();
        let rj = cj.complete(&pi).unwrap();
        let now = self.now;
        self.nodes[i].ep.add_pair(PeerId(j as u64), ri, now).unwrap();
        self.nodes[j].ep.add_pair(PeerId(i as u64), rj, now).unwrap();
    }

    /// Node `i` offers data to `j`, and everything is carried until quiet.
    fn talk(&mut self, i: usize, j: usize) {
        let now = self.now;
        let notices = self.nodes[i].notices.len();
        self.nodes[i].ep.send(PeerId(j as u64), b"hello", now);
        self.nodes[i].collect();
        self.op_done(i, Some(notices));
        self.settle();
    }

    /// `C` paired and confirmed with `A` and `B`, each pair with a current
    /// session and a current address at both ends.
    fn three(persist: bool) -> Self {
        let mut net = Self::new(persist);
        net.pair(C, A);
        net.pair(C, B);
        net.talk(C, A);
        net.talk(C, B);
        for (i, j) in [(C, A), (A, C), (C, B), (B, C)] {
            let peer = PeerId(j as u64);
            assert_eq!(net.nodes[i].ep.pair(peer).unwrap().record().state(), State::Confirmed, "{i} -> {j}");
            assert!(net.nodes[i].ep.addresses(peer).unwrap().current().is_some(), "{i} -> {j} has a current address");
        }
        net
    }

    fn index_of(&self, address: Address) -> Option<usize> {
        self.nodes.iter().position(|n| n.at == address)
    }

    /// Carries every packet until none is left. A packet for an offline
    /// node waits in its inbox.
    fn settle(&mut self) {
        for _ in 0..500 {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                if !self.nodes[i].online {
                    continue;
                }
                self.nodes[i].collect();
                let outbox = std::mem::take(&mut self.nodes[i].outbox);
                for transmit in outbox {
                    moved = true;
                    let from = i;
                    let source = self.nodes[i].at;
                    self.log.push(Sent { from, to: transmit.to, peer: transmit.peer, packet: transmit.packet.clone() });
                    let Some(j) = self.index_of(transmit.to) else { continue };
                    if self.capture == Some(j) {
                        self.captured.push(Sent { from, to: transmit.to, peer: transmit.peer, packet: transmit.packet });
                        continue;
                    }
                    if self.nodes[j].online {
                        let now = self.now;
                        let notices = self.nodes[j].notices.len();
                        self.nodes[j].ep.receive(&transmit.packet, Some(source), now);
                        self.nodes[j].collect();
                        self.op_done(j, Some(notices));
                    } else {
                        self.nodes[j].inbox.push((transmit.packet, source));
                    }
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the network did not settle");
    }

    /// After an operation of node `i`: if the planned crash's write has
    /// happened, the node restarts from the state that write left, and
    /// what it handed out in this operation is dropped. `notices` is how
    /// many notices it had before the operation.
    fn op_done(&mut self, i: usize, notices: Option<usize>) {
        let Some((who, at)) = self.crash else { return };
        if self.crashed || who != i || self.nodes[i].disk.writes() < at {
            return;
        }
        self.crashed = true;
        let state = self.nodes[i].disk.0.borrow().history[at - 1].clone();
        if let Some(count) = notices {
            self.nodes[i].notices.truncate(count);
        }
        let now = self.now;
        self.nodes[i].restart_from(state, now);
    }

    /// Brings node `i` online and hands it what waited for it.
    fn online(&mut self, i: usize) {
        self.nodes[i].online = true;
        let now = self.now;
        for (packet, source) in std::mem::take(&mut self.nodes[i].inbox) {
            self.nodes[i].ep.receive(&packet, Some(source), now);
        }
        self.nodes[i].collect();
        self.settle();
    }

    fn offline(&mut self, i: usize) {
        self.settle();
        self.nodes[i].online = false;
    }

    /// Advances the time and ticks every online node.
    fn advance(&mut self, by: Duration) {
        self.now += by;
        let now = self.now;
        for i in 0..self.nodes.len() {
            if !self.nodes[i].online {
                continue;
            }
            let notices = self.nodes[i].notices.len();
            self.nodes[i].ep.tick(now);
            self.nodes[i].collect();
            self.op_done(i, Some(notices));
        }
        self.settle();
    }

    /// Starts an introduction of `A` (first) to `B` at `C`.
    fn introduce(&mut self) {
        let now = self.now;
        self.nodes[C].ep.introduce_v1(PA, PB, now).unwrap();
        self.nodes[C].collect();
        self.op_done(C, None);
        self.settle();
    }

    fn accept(&mut self, i: usize) {
        self.accept_from(i, PC);
    }

    /// Node `i` accepts the entry it holds on the pair with `peer`.
    fn accept_from(&mut self, i: usize, peer: PeerId) {
        let now = self.now;
        let notices = self.nodes[i].notices.len();
        assert!(self.nodes[i].accept(peer, now));
        self.op_done(i, Some(notices));
        self.settle();
    }

    /// The whole honest exchange, everybody online: offer, both
    /// acceptances, both codes.
    fn run(&mut self) {
        self.introduce();
        self.accept(A);
        self.accept(B);
    }

    /// The packets delivered from node `from` to node `to`.
    fn sent(&self, from: usize, to: usize) -> Vec<Vec<u8>> {
        let at = self.nodes[to].at;
        self.log.iter().filter(|s| s.from == from && s.to == at).map(|s| s.packet.clone()).collect()
    }
}

fn code_of(node: &Node) -> (String, Role) {
    let codes = node.codes();
    assert_eq!(codes.len(), 1, "one code: {:?}", node.notices);
    codes[0].clone()
}

// =====================================================================
// Check 1

/// Runs the honest exchange with fixed keys, installs both, and shows that
/// each record is confirmed only by a datagram from the other that opens.
fn milestone_four(first_key: [u8; 32], second_key: [u8; 32], expect_first: Side) {
    let mut net = Net::three(false);
    net.node(A).ep.set_introduction_keys_for_tests(&[first_key]);
    net.node(B).ep.set_introduction_keys_for_tests(&[second_key]);
    net.run();
    let (code_a, role_a) = code_of(&net.nodes[A]);
    let (code_b, role_b) = code_of(&net.nodes[B]);
    assert_eq!(code_a, code_b);
    assert_eq!((role_a, role_b), (Role::First, Role::Second));

    let now = net.now;
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true));
    assert_eq!(net.node(B).compare(PC, Comparison::Match { as_peer: PA }, now), Ok(true));
    let (ra, rb) = (net.nodes[A].ep.pair(PB).unwrap().record(), net.nodes[B].ep.pair(PA).unwrap().record());
    assert_eq!(ra.side(), expect_first);
    assert_ne!(ra.side(), rb.side());
    assert_eq!((ra.version(), ra.state(), rb.state()), (1, State::Unconfirmed, State::Unconfirmed));
    // Equal secrets: a datagram sealed by one opens at the other, which is
    // what confirms; and neither installation confirmed the other.
    net.advance(Duration::from_secs(5));
    assert_eq!(net.nodes[B].ep.pair(PA).unwrap().record().state(), State::Unconfirmed);
    let now = net.now;
    net.node(A).ep.send(PB, b"first contact", now);
    net.node(A).collect();
    // A's message 1 to B's hint, carried and opened: it confirms B only.
    let out = std::mem::take(&mut net.node(A).outbox);
    let from = net.nodes[A].at;
    assert!(!out.is_empty());
    for transmit in &out {
        assert_eq!(transmit.to, net.nodes[B].at);
        net.node(B).ep.receive(&transmit.packet, Some(from), now);
    }
    assert_eq!(net.nodes[B].ep.pair(PA).unwrap().record().state(), State::Confirmed);
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().state(), State::Unconfirmed);
    net.node(B).collect();
    net.settle();
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().state(), State::Confirmed);
}

#[test]
fn check_07_01_milestone_four_lo_first() {
    let v = vector();
    assert_eq!(v["first_side"], "lo");
    milestone_four(key(&v, "first_private"), key(&v, "second_private"), Side::Lo);
}

#[test]
fn check_07_01_milestone_four_hi_first() {
    let v = vector();
    // The same two keys, the other way round: the first endpoint is hi.
    milestone_four(key(&v, "second_private"), key(&v, "first_private"), Side::Hi);
}

// =====================================================================
// Check 2

#[test]
fn check_07_02_derivation_reproduces_the_published_vector() {
    let v = vector();
    let (pf, ps) = (hex(&v, "first_payload"), hex(&v, "second_payload"));
    let first = intro::derive_for_tests(key(&v, "first_private"), &pf, &ps, Role::First).unwrap();
    let second = intro::derive_for_tests(key(&v, "second_private"), &ps, &pf, Role::Second).unwrap();
    // The payloads are what an introduced endpoint builds from the key.
    assert_eq!(intro::payload_for_tests(key(&v, "first_private"), 0x01, &pf[36..]), pf);
    assert_eq!(intro::payload_for_tests(key(&v, "second_private"), 0x03, &ps[36..]), ps);
    assert_eq!(hex(&v, "commit"), blake2s(&pf));
    for d in [&first, &second] {
        assert_eq!(d.version, 1);
        assert_eq!(u64::from(d.f), v["f"].as_u64().unwrap());
        assert_eq!(d.k.to_vec(), hex(&v, "k"));
        assert_eq!(d.transcript, hex(&v, "transcript"));
        assert_eq!(d.salt.to_vec(), hex(&v, "salt"));
        assert_eq!(d.prk.to_vec(), hex(&v, "extract"));
        assert_eq!(d.ps.to_vec(), hex(&v, "ps"));
        assert_eq!(d.root_lo.to_vec(), hex(&v, "root_lo"));
        assert_eq!(d.root_hi.to_vec(), hex(&v, "root_hi"));
        assert_eq!(d.code_bytes.to_vec(), hex(&v, "code_bytes"));
        assert_eq!(d.code_value, v["code_value"].as_u64().unwrap());
        assert_eq!(d.code, v["code"].as_str().unwrap());
    }
    assert_eq!((first.side, second.side), (Side::Lo, Side::Hi));
    // The vector was chosen so that the code has a leading zero.
    assert!(first.code.starts_with('0') && first.code.len() == CODE_DIGITS);
}

/// The same vector end to end: the endpoints, given the vector's keys,
/// identifiers, capabilities and hints, send exactly the vector's seven
/// messages and show the vector's code.
#[test]
fn check_07_02_endpoints_reproduce_the_vector_end_to_end() {
    let v = vector();
    let mut net = Net::three(false);
    let id = |name: &str| -> [u8; 8] { hex(&v, name).try_into().unwrap() };
    net.node(C).ep.set_introduction_ids_for_tests(&[id("id_first"), id("id_second")]);
    net.node(A).ep.set_introduction_keys_for_tests(&[key(&v, "first_private")]);
    net.node(B).ep.set_introduction_keys_for_tests(&[key(&v, "second_private")]);
    let hint = |h: &[u8]| LocalAddress::established_locally(Address::from_entry(h).unwrap());
    let (pf, ps) = (hex(&v, "first_payload"), hex(&v, "second_payload"));
    net.introduce();
    let now = net.now;
    let handle = net.nodes[A].handle(PC);
    assert!(net.node(A).ep.accept_introduction(handle, 0x01, &[hint(&pf[36..])], now));
    net.settle();
    let handle = net.nodes[B].handle(PC);
    assert!(net.node(B).ep.accept_introduction(handle, 0x03, &[hint(&ps[36..])], now));
    net.settle();
    assert_eq!(code_of(&net.nodes[A]).0, v["code"].as_str().unwrap());
    assert_eq!(code_of(&net.nodes[B]).0, v["code"].as_str().unwrap());
    // Every introduction packet, opened by a copy of the receiver's pair.
    let messages = read_introduction_messages(&net);
    let expected = |name: &str| hex(&v["messages"], name);
    assert_eq!(
        messages,
        vec![
            (C, A, TYPE_OFFER, expected("offer_first")),
            (A, C, TYPE_COMMIT, expected("commit")),
            (C, B, TYPE_OFFER, expected("offer_second")),
            (B, C, TYPE_PAYLOAD_UP, expected("up_second")),
            (C, A, TYPE_PAYLOAD_DOWN, expected("down_first")),
            (A, C, TYPE_PAYLOAD_UP, expected("up_first")),
            (C, B, TYPE_PAYLOAD_DOWN, expected("down_second")),
        ]
    );
}

fn blake2s(x: &[u8]) -> Vec<u8> {
    use blake2::Digest;
    blake2::Blake2s256::digest(x).to_vec()
}

/// Reads every introduction message in the log by replaying the log
/// against copies of the receivers' stored pair states from before the
/// exchange. Returns `(from, to, type, content)` in order.
fn read_introduction_messages(net: &Net) -> Vec<(usize, usize, u8, Vec<u8>)> {
    // Each pair keeps its own chains, so the log is replayed per receiving
    // node and pair: a fresh endpoint from the first stored state of the
    // receiver opens the packets in order.
    let mut out = Vec::new();
    let mut replicas: BTreeMap<usize, Node> = BTreeMap::new();
    for (i, node) in net.nodes.iter().enumerate() {
        let first = node.disk.0.borrow().history.iter().find(|h| h.len() >= if i == C { 2 } else { 1 }).cloned();
        let mut replica = Node::new(node.at, node.options.clone());
        replica.restart_from(first.unwrap(), t(0));
        replicas.insert(i, replica);
    }
    for sent in &net.log {
        let Some(to) = net.index_of(sent.to) else { continue };
        let peer = PeerId(sent.from as u64);
        let replica = replicas.get_mut(&to).unwrap();
        if let Some((typ, content)) = introduction_of(replica.open(peer, &sent.packet, net.now)) {
            out.push((sent.from, to, typ, content));
        }
    }
    out
}

// ----- helpers for the checks that follow

/// The next sealed counter of node `i`'s pair with `peer`.
fn n(net: &Net, i: usize, peer: PeerId) -> u64 {
    net.nodes[i].ep.pair(peer).unwrap().next_counter()
}

/// The packets node `i` has waiting, taken out without being delivered.
fn take_out(net: &mut Net, i: usize) -> Vec<Transmit> {
    net.nodes[i].collect();
    std::mem::take(&mut net.nodes[i].outbox)
}

/// Delivers a packet to node `to` as if from node `from`'s address.
fn deliver(net: &mut Net, from: usize, to: usize, packet: &[u8]) {
    let (source, now) = (net.nodes[from].at, net.now);
    net.nodes[to].ep.receive(packet, Some(source), now);
    net.nodes[to].collect();
}

/// Opens every captured packet at the capturing node's pair with its
/// sender, in order, and returns the introduction messages among them.
fn open_captured(net: &mut Net) -> Vec<(usize, u8, Vec<u8>)> {
    let at = net.capture.expect("capturing");
    let now = net.now;
    let mut out = Vec::new();
    for sent in std::mem::take(&mut net.captured) {
        let peer = PeerId(sent.from as u64);
        if let Some((typ, content)) = introduction_of(net.nodes[at].open(peer, &sent.packet, now)) {
            out.push((sent.from, typ, content));
        }
    }
    out
}

/// `id || rest`.
fn msg(id: &[u8], rest: &[u8]) -> Vec<u8> {
    [id, rest].concat()
}

/// The entry identifier node `i` holds for the pair with `peer`.
fn entry_id(net: &Net, i: usize, peer: PeerId) -> [u8; 8] {
    net.nodes[i].ep.introduction_id_for_tests(peer).expect("an entry")
}

/// A payload of a fresh key the test holds: what a dishonest introducer
/// substitutes.
fn fake_payload(seed: u8) -> ([u8; 32], Vec<u8>) {
    let mut k = [0u8; 32];
    k[0] = seed;
    k[1] = 0x5a;
    let mut extra = [0u8; 8];
    getrandom::getrandom(&mut extra).unwrap();
    k[8..16].copy_from_slice(&extra);
    (k, intro::payload_for_tests(k, 0, &[]))
}

// =====================================================================
// Check 3

#[test]
fn check_07_03_introduction_and_pairing_derivations_differ() {
    let v = vector();
    let (pf, ps) = (hex(&v, "first_payload"), hex(&v, "second_payload"));
    let d = intro::derive_for_tests(key(&v, "first_private"), &pf, &ps, Role::First).unwrap();
    // Spec 01's derivation of the same two payloads and keys, through the
    // in-person ceremony.
    let mut ceremony = Ceremony::from_test_inputs(key(&v, "first_private"), pf[0], pf[1], &pf[36..]);
    assert_eq!(ceremony.payload().unwrap(), &pf[..]);
    let record = ceremony.complete(&ps).unwrap();
    assert_eq!(record.pair_secret_for_tests().to_vec(), hex(&v, "ps_spec01"));
    assert_ne!(record.pair_secret_for_tests(), &d.ps);
    let (lo, hi) = record.chain_roots_for_tests().unwrap();
    assert_ne!((lo, hi), (d.root_lo, d.root_hi));
    // Changing `f` alone changes `PS` and both roots.
    let flipped = intro::derive_with_f_for_tests(key(&v, "first_private"), &pf, &ps, d.f ^ 1).unwrap();
    assert_eq!(flipped.ps.to_vec(), hex(&v, "ps_f_flipped"));
    assert_eq!(flipped.root_lo.to_vec(), hex(&v, "root_lo_f_flipped"));
    assert_eq!(flipped.root_hi.to_vec(), hex(&v, "root_hi_f_flipped"));
    assert_ne!(flipped.ps, d.ps);
    assert_ne!(flipped.root_lo, d.root_lo);
    assert_ne!(flipped.root_hi, d.root_hi);
    assert_eq!(&flipped.transcript[..flipped.transcript.len() - 1], &d.transcript[..d.transcript.len() - 1]);
    // `f` follows the roles: the lo endpoint taking the second role is the
    // vector with `f` flipped.
    let as_second = intro::derive_for_tests(key(&v, "first_private"), &pf, &ps, Role::Second).unwrap();
    assert_eq!((as_second.side, as_second.f), (Side::Lo, 1));
    assert_eq!(as_second.ps, flipped.ps);
}

// =====================================================================
// Check 4

/// The three are never all online at the same moment: `C` with `A`, then
/// `C` with `B`, then `C` with `A`, then `C` with `B`. Every message waits
/// for its receiver in the network.
#[test]
fn check_07_04_never_all_three_online_at_once() {
    let mut net = Net::three(false);
    net.offline(B);
    net.introduce();
    net.accept(A);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    net.offline(A);
    net.online(B);
    net.accept(B);
    assert_eq!(net.nodes[B].state(PC), Some(EntryState::Answered));
    net.offline(B);
    net.online(A);
    let (code_a, role_a) = code_of(&net.nodes[A]);
    net.offline(A);
    net.online(B);
    let (code_b, role_b) = code_of(&net.nodes[B]);
    assert_eq!(code_a, code_b);
    assert_eq!((role_a, role_b), (Role::First, Role::Second));
    // A and B were never online together, and neither was ever online
    // with both others.
}

// Check 4 as stated (no two online, no session, a carrier for each of the
// seven datagrams) is `check_07_04_no_two_online_and_no_session_by_carrier`
// in `tests/rendezvous.rs`: its carrier is a spec 05 holder, and that file
// has the harness for one.

// =====================================================================
// Check 5

/// UDP only, all three restarted: no session, no current address, no
/// other traffic. The waiting offer starts a handshake, is sealed only once
/// `A`'s address is current, and the introduction runs to both codes.
#[test]
fn check_07_05_a_waiting_message_starts_a_handshake_on_udp() {
    let mut net = Net::three(true);
    net.advance(Duration::from_secs(5));
    for i in [C, A, B] {
        let now = net.now;
        net.node(i).restart(now);
    }
    net.settle();
    assert!(!net.nodes[C].ep.pair(PA).unwrap().has_session());
    assert!(net.nodes[C].ep.addresses(PA).unwrap().current().is_none());
    let before = n(&net, C, PA);
    let now = net.now;
    net.node(C).ep.introduce_v1(PA, PB, now).unwrap();
    let out = take_out(&mut net, C);
    // Only message 1, to A's address: the offer is not sealed.
    assert!(!out.is_empty());
    assert!(out.iter().all(|t| t.peer == PA && t.packet.len() == 139), "only message 1: {out:?}");
    assert_eq!(n(&net, C, PA), before + 1, "message 1 only; the offer is not sealed with no destination");
    assert!(net.nodes[C].ep.pair(PA).unwrap().unfinished().is_some());
    // Put the packets back and run.
    net.nodes[C].outbox = out;
    net.settle();
    assert!(net.nodes[C].ep.addresses(PA).unwrap().current().is_some());
    assert!(matches!(net.nodes[A].state(PC), Some(EntryState::Offered { .. })));
    net.accept(A);
    net.accept(B);
    assert_eq!(code_of(&net.nodes[A]).0, code_of(&net.nodes[B]).0);
}

/// With a current session and no current address, a waiting message
/// starts a validation attempt under rule 3 when a challenge fits; a kept
/// packet starts no handshake and no attempt.
#[test]
fn check_07_05_rule_3_and_a_kept_packet() {
    let mut net = Net::three(false);
    let a_at = net.nodes[A].at;
    {
        let addresses = net.node(C).ep.addresses_mut_for_tests(PA).unwrap();
        addresses.lapse_current();
        assert!(addresses.force_rx_for_tests(&a_at, 1000));
    }
    assert!(net.nodes[C].ep.pair(PA).unwrap().has_session());
    let before = n(&net, C, PA);
    let now = net.now;
    net.node(C).ep.introduce_v1(PA, PB, now).unwrap();
    let out = take_out(&mut net, C);
    assert_eq!(net.nodes[C].ep.addresses(PA).unwrap().attempt_target(), Some(a_at), "rule 3 started an attempt");
    assert_eq!(out.len(), 1, "one challenge: {out:?}");
    assert_eq!(out[0].packet.len(), 139);
    assert_eq!(n(&net, C, PA), before, "nothing sealed");
    net.nodes[C].outbox = out;
    net.settle();
    assert_eq!(n(&net, C, PA), before + 1, "the offer, sealed once A's address is current");
    assert!(net.nodes[A].state(PC).is_some());

    // The offer is kept for resending. With no session and no current
    // address, its rounds send nothing and start nothing.
    net.offline(A);
    net.advance(HOUR + Duration::from_secs(1));
    net.node(C).ep.addresses_mut_for_tests(PA).unwrap().lapse_current();
    assert!(!net.nodes[C].ep.pair(PA).unwrap().has_session());
    let marker = net.nodes[C].ep.pair(PA).unwrap().marker();
    let sent = net.log.len();
    for _ in 0..20 {
        net.advance(Duration::from_secs(600));
    }
    let to_a: Vec<&Sent> = net.log[sent..].iter().filter(|s| s.from == C && s.peer == PA).collect();
    assert!(to_a.is_empty(), "a kept packet starts nothing: {}", to_a.len());
    assert_eq!(net.nodes[C].ep.pair(PA).unwrap().marker(), marker, "no handshake");
    assert!(net.nodes[C].ep.addresses(PA).unwrap().attempt_target().is_none(), "no attempt");
}

// =====================================================================
// Check 6

#[test]
fn check_07_06_never_in_a_session_datagram() {
    // Sent: in a whole run every introduction message is in a sealed
    // datagram (the replay opens only sealed datagrams; sessions are not
    // replayed), and there are exactly seven.
    let mut net = Net::three(false);
    net.run();
    let messages = read_introduction_messages(&net);
    assert_eq!(messages.len(), 7);
    // Received: each type in a session datagram is ignored by this file,
    // with spec 03's bookkeeping as for any ignored datagram.
    for typ in [TYPE_OFFER, TYPE_COMMIT, TYPE_PAYLOAD_UP, TYPE_PAYLOAD_DOWN] {
        let mut net = Net::three(false);
        let now = net.now;
        let content = msg(&[7; 8], if typ == TYPE_OFFER { &[] } else { &[0x33; 40] });
        let packet = net.node(C).ep.with_pair_for_tests(PA, |p| p.session_type_for_tests(typ, &content, now).unwrap()).unwrap();
        let reserved = net.node(C).ep.with_pair_for_tests(PA, |p| p.session_type_for_tests(0x7f, &content, now).unwrap()).unwrap();
        let notices_before = net.nodes[A].notices.len();
        deliver(&mut net, C, A, &packet);
        let after_intro = take_out(&mut net, A).len();
        deliver(&mut net, C, A, &reserved);
        let after_reserved = take_out(&mut net, A).len();
        assert!(net.nodes[A].state(PC).is_none(), "type {typ:#04x}: no entry");
        assert_eq!(net.nodes[A].notices.len(), notices_before);
        assert_eq!((after_intro, after_reserved), (0, 0), "nothing sent by this file, as for a reserved type");
        // The same at the introducer, with an introduction in progress.
        let mut net = Net::three(false);
        net.introduce();
        let packet = net.node(A).ep.with_pair_for_tests(PC, |p| p.session_type_for_tests(typ, &content, now).unwrap()).unwrap();
        let sealed = n(&net, C, PB);
        deliver(&mut net, A, C, &packet);
        assert!(take_out(&mut net, C).is_empty());
        assert_eq!(n(&net, C, PB), sealed);
        assert_eq!(net.nodes[C].ep.introductions_for_tests().len(), 1);
    }
}

// =====================================================================
// Check 7

#[test]
fn check_07_07_the_length_rule() {
    let mut net = Net::three(false);
    // Offers of other lengths create no entry.
    for len in [0usize, 7, 9, 39, 41, 48] {
        let packet = net.node(C).craft(PA, TYPE_OFFER, &vec![1; len]);
        deliver(&mut net, C, A, &packet);
        assert!(net.nodes[A].state(PC).is_none(), "offer of length {len}");
    }
    // At the introducer, a commit of another length is ignored.
    net.introduce();
    let id = entry_id(&net, A, PC);
    for len in [8usize, 39, 41, 72] {
        let content = msg(&id, &vec![2; len - 8]);
        let packet = net.node(A).craft(PC, TYPE_COMMIT, &content);
        let sealed = n(&net, C, PB);
        deliver(&mut net, A, C, &packet);
        net.settle();
        assert_eq!(n(&net, C, PB), sealed, "commit of length {len}");
    }
    // A payload message of 43 or 109 bytes changes no entry.
    net.accept(A);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    let (_, payload) = fake_payload(1);
    for len in [43usize, 109] {
        let mut content = msg(&id, &payload);
        content.resize(len, 0);
        let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &content);
        deliver(&mut net, C, A, &packet);
        assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed), "payload message of length {len}");
    }
    // 44 and 108 pass the rule and go on to spec 01's validation.
    for (len, valid) in [(44usize, true), (108, true), (44, false)] {
        let mut net = Net::three(false);
        net.introduce();
        net.accept(A);
        let id = entry_id(&net, A, PC);
        let (k, _) = fake_payload(9);
        let hints = vec![0xee; len - 44];
        let mut payload = intro::payload_for_tests(k, 0, &hints);
        if !valid {
            payload[33] |= 0x80; // E with its high bit set
        }
        let content = msg(&id, &payload);
        assert_eq!(content.len(), len);
        let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &content);
        deliver(&mut net, C, A, &packet);
        net.settle();
        let expected = if valid { EntryState::Derived { code_given: true } } else { EntryState::Spent };
        assert_eq!(net.nodes[A].state(PC), Some(expected), "length {len}, valid {valid}");
    }
}

// =====================================================================
// Check 8

/// `A` is both an introduced endpoint of `C` and an introducer with `C`
/// as a leg, and `C` chose the same identifier for its offer to `A` as `A`
/// chose for its own leg to `C`.
#[test]
fn check_07_08_types_are_matched_only_against_their_side() {
    let mut net = Net::three(false);
    net.pair(A, B);
    net.talk(A, B);
    let shared = [0x5e; 8];
    net.node(A).ep.set_introduction_ids_for_tests(&[shared, [0x6f; 8]]);
    net.node(C).ep.set_introduction_ids_for_tests(&[shared, [0x7a; 8]]);
    let now = net.now;
    net.node(A).ep.introduce_v1(PC, PB, now).unwrap();
    net.node(C).ep.introduce_v1(PA, PB, now).unwrap();
    net.settle();
    assert_eq!(entry_id(&net, A, PC), shared);
    assert_eq!(net.nodes[A].ep.introductions_for_tests()[0].2, shared);
    net.accept(A);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    // C as an introduced endpoint of A accepts: its commit (0x11, id
    // shared) goes to A's introduction, and is never taken by A's entry.
    net.accept_from(C, PA);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    // A payload up (0x12) with the shared id, from C, is never matched
    // against A's entry.
    let (_, payload) = fake_payload(3);
    let up = net.node(C).craft(PA, TYPE_PAYLOAD_UP, &msg(&shared, &payload));
    deliver(&mut net, C, A, &up);
    net.settle();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    // A payload down (0x13) with the shared id is never matched against
    // A's introduction, whose leg to C waits for a payload up: it goes to
    // the entry.
    let intros = net.nodes[A].ep.introductions_for_tests();
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&shared, &payload));
    deliver(&mut net, C, A, &down);
    net.settle();
    assert_eq!(net.nodes[A].ep.introductions_for_tests(), intros);
    assert!(matches!(net.nodes[A].state(PC), Some(EntryState::Derived { .. })));
}

// =====================================================================
// Check 9

#[test]
fn check_07_09_nothing_between_a_and_b_before_the_result() {
    let v = vector();
    let mut net = Net::three(false);
    net.node(A).ep.set_introduction_keys_for_tests(&[key(&v, "first_private")]);
    net.node(B).ep.set_introduction_keys_for_tests(&[key(&v, "second_private")]);
    let tables = [net.nodes[A].ep.table_len_for_tests(), net.nodes[B].ep.table_len_for_tests()];
    net.run();
    let (a_at, b_at) = (net.nodes[A].at, net.nodes[B].at);
    assert!(!net.log.iter().any(|s| (s.from == A && s.to == b_at) || (s.from == B && s.to == a_at)));
    assert!(net.nodes[A].ep.table_is_exact_for_tests() && net.nodes[B].ep.table_is_exact_for_tests());
    assert_eq!(net.nodes[A].ep.peers(), vec![PC]);
    assert_eq!(net.nodes[B].ep.peers(), vec![PC]);
    // The table holds only the pair with C: its size moved only by that
    // pair's own windows, never by a candidate's 2W entries.
    for (i, before) in [(A, tables[0]), (B, tables[1])] {
        assert!(net.nodes[i].ep.table_len_for_tests() < before + (W as usize), "node {i}");
    }
    // A datagram sealed under A's candidate, delivered to B before B's
    // result: one lookup, no offer to any pair, no AEAD operation, no reply.
    let pf = hex(&v, "first_payload");
    let ps = hex(&v, "second_payload");
    let mut candidate = intro::candidate_for_tests(key(&v, "first_private"), &pf, &ps, Role::First).unwrap();
    let mut chains = SealedState::from_pair_for_tests(&mut candidate).unwrap();
    let pending = chains.seal(Outgoing::Data(b"early"), 0).unwrap();
    let packet = pending.persisted(&chains.to_bytes()).unwrap();
    let before = net.nodes[B].ep.table_stats_for_tests();
    let events = net.nodes[B].events.len();
    deliver(&mut net, A, B, &packet);
    let after = net.nodes[B].ep.table_stats_for_tests();
    assert_eq!(after.lookups, before.lookups + 1);
    assert_eq!((after.offers, after.aead_attempts), (before.offers, before.aead_attempts));
    assert!(take_out(&mut net, B).is_empty());
    assert_eq!(net.nodes[B].events.len(), events);
}

// =====================================================================
// Check 10

#[test]
fn check_07_10_derived_adds_nothing_and_the_result_decides() {
    let mut net = Net::three(true);
    net.run();
    assert!(matches!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: true })));
    assert_eq!(net.nodes[A].ep.peers(), vec![PC]);
    assert!(net.nodes[A].ep.table_is_exact_for_tests());
    // The pair with the introducer works as before.
    net.talk(C, A);
    assert!(net.nodes[A].events.iter().any(|e| matches!(e, Event::Data { .. })));
    assert_eq!(net.nodes[A].ep.peers(), vec![PC]);
    // "match": a spec 01 record appears, unconfirmed, and the entry is gone.
    let now = net.now;
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true));
    assert_eq!(net.nodes[A].ep.peers(), vec![PC, PB]);
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().state(), State::Unconfirmed);
    assert!(net.nodes[A].state(PC).is_none());
    let stored = net.nodes[A].disk.0.borrow().pairs.clone();
    assert!(stored.contains_key(&PB));
    assert_ne!(stored[&PC][0], 0xa7, "the entry is gone from storage");
    // "no match": nothing appears, the entry is gone, nothing is sent.
    let _ = take_out(&mut net, B);
    let peers = net.nodes[B].ep.peers();
    assert_eq!(net.node(B).compare(PC, Comparison::NoMatch, now), Ok(true));
    assert_eq!(net.nodes[B].ep.peers(), peers);
    assert!(net.nodes[B].state(PC).is_none());
    assert!(take_out(&mut net, B).is_empty(), "nothing is sent on no match");
}

// =====================================================================
// Check 11

#[test]
fn check_07_11_an_introduced_record_is_a_spec_01_record() {
    let mut net = Net::three(false);
    net.run();
    let now = net.now;
    net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
    net.node(B).compare(PC, Comparison::Match { as_peer: PA }, now).unwrap();
    // Exactly spec 01's fields: PS, side, version, caps_peer, hints_peer and
    // state (the roots went to the chains), and nothing about an
    // introduction or an introducer.
    let shown = format!("{:?}", net.nodes[A].ep.pair(PB).unwrap().record());
    assert!(shown.starts_with("PairRecord { ps: \"<secret>\", side: "), "{shown}");
    for field in ["side:", "version:", "peer_caps:", "hints_peer:", "state:"] {
        assert!(shown.contains(field), "{field} in {shown}");
    }
    assert_eq!(shown.matches(": ").count(), 6, "six fields: {shown}");
    // Spec 01 check 14: unconfirmed; survives any advance of the timer;
    // confirmed by the first accepted message under the peer's side keys,
    // never by a returned copy of its own.
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().state(), State::Unconfirmed);
    net.advance(30 * DAY);
    assert!(net.nodes[A].ep.pair(PB).is_some());
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().state(), State::Unconfirmed);
    let now = net.now;
    net.node(A).ep.send(PB, b"x", now);
    let own: Vec<Transmit> = take_out(&mut net, A).into_iter().filter(|t| t.peer == PB).collect();
    assert!(!own.is_empty());
    for t in &own {
        deliver(&mut net, B, A, &t.packet); // its own packet, returned
    }
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().state(), State::Unconfirmed);
    for t in &own {
        deliver(&mut net, A, B, &t.packet);
    }
    assert_eq!(net.nodes[B].ep.pair(PA).unwrap().record().state(), State::Confirmed);
}

// =====================================================================
// Check 12

#[test]
fn check_07_12_no_input_no_key_and_removal_at_the_time_limit() {
    let mut net = Net::three(false);
    net.introduce();
    let state = net.nodes[A].state(PC);
    assert_eq!(state, Some(EntryState::Offered { accepted: false }));
    let sealed = n(&net, A, PC);
    let sent_before = net.log.len();
    for _ in 0..(7 * 24) {
        net.advance(HOUR);
        if net.nodes[A].state(PC).is_none() {
            break;
        }
        assert_eq!(net.nodes[A].state(PC), state);
    }
    assert!(net.nodes[A].state(PC).is_none(), "removed at the time limit");
    assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Ended { reason: EndReason::TimeLimit, .. })));
    // A sealed nothing on account of the offer: one opened offer adds one
    // to the sealed debt, far below an acknowledgement.
    assert_eq!(n(&net, A, PC), sealed);
    // A sent nothing at all on account of the offer.
    assert!(net.log[sent_before..].iter().all(|s| s.from != A), "A sent nothing");
}

// =====================================================================
// Check 13

/// Brings `net` to a state of A's entry for check 13 and 15.
fn entry_at(net: &mut Net, which: &str) {
    net.introduce();
    match which {
        "offered" => {}
        "accepted waiting" => {
            net.node(A).ep.addresses_mut_for_tests(PC).unwrap().lapse_current();
            let now = net.now;
            assert!(net.node(A).accept(PC, now));
            let _ = take_out(net, A); // the challenge rule 3 sent
        }
        "committed" => net.accept(A),
        "derived pending" => {
            net.accept(A);
            net.offline(A);
            net.accept(B);
            net.node(A).ep.addresses_mut_for_tests(PC).unwrap().lapse_current();
            let now = net.now;
            for (packet, source) in std::mem::take(&mut net.node(A).inbox) {
                net.node(A).ep.receive(&packet, Some(source), now);
            }
            let _ = take_out(net, A);
            net.node(A).online = true;
        }
        "derived" => {
            net.accept(A);
            net.accept(B);
        }
        "spent" => {
            net.accept(A);
            let id = entry_id(net, A, PC);
            let (_, mut payload) = fake_payload(4);
            payload[33] |= 0x80;
            let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &payload));
            deliver(net, C, A, &packet);
        }
        _ => unreachable!(),
    }
}

const STATES: [&str; 6] = ["offered", "accepted waiting", "committed", "derived pending", "derived", "spent"];

#[test]
fn check_07_13_a_refusal_removes_the_entry_and_sends_nothing() {
    for which in STATES {
        let mut net = Net::three(false);
        entry_at(&mut net, which);
        assert!(net.nodes[A].state(PC).is_some(), "{which}");
        let sealed = n(&net, A, PC);
        let _ = take_out(&mut net, A);
        let handle = net.nodes[A].handle(PC);
        let now = net.now;
        assert!(net.node(A).ep.refuse_introduction(handle, now), "{which}");
        assert!(take_out(&mut net, A).is_empty(), "{which}: no datagram");
        assert!(net.nodes[A].state(PC).is_none(), "{which}");
        assert_eq!(n(&net, A, PC), sealed, "{which}");
        if which == "derived" {
            // The second endpoint, too.
            let handle = net.nodes[B].handle(PC);
            let _ = take_out(&mut net, B);
            assert!(net.node(B).ep.refuse_introduction(handle, now));
            assert!(take_out(&mut net, B).is_empty());
        }
    }
    // Never answered against refused: the same packets, no acknowledgement
    // required in either case.
    let runs: Vec<Vec<usize>> = [false, true]
        .into_iter()
        .map(|refuse| {
            let mut net = Net::three(false);
            net.introduce();
            let sealed = n(&net, A, PC);
            if refuse {
                let handle = net.nodes[A].handle(PC);
                let now = net.now;
                net.node(A).ep.refuse_introduction(handle, now);
            }
            let start = net.log.len();
            for _ in 0..30 {
                net.advance(Duration::from_secs(60));
            }
            assert_eq!(n(&net, A, PC), sealed, "refused {refuse}: nothing sealed");
            net.log[start..].iter().filter(|s| s.from == A).map(|s| s.packet.len()).collect()
        })
        .collect();
    assert_eq!(runs[0], runs[1]);
}

// =====================================================================
// Check 14

#[test]
fn check_07_14_each_acceptance_draws_a_new_key() {
    let mut net = Net::three(false);
    net.capture = Some(C);
    let mut commits = BTreeSet::new();
    for round in 0..3u8 {
        let id = [round; 8];
        let offer = net.node(C).craft(PA, TYPE_OFFER, &id);
        deliver(&mut net, C, A, &offer);
        net.accept(A);
        let messages = open_captured(&mut net);
        let commit = messages.iter().find(|m| m.1 == TYPE_COMMIT).expect("a commit").2.clone();
        assert!(commits.insert(commit), "round {round}: a new commitment, so a new key");
        let handle = net.nodes[A].handle(PC);
        let now = net.now;
        net.node(A).ep.refuse_introduction(handle, now);
    }
}

// =====================================================================
// Check 15

#[test]
fn check_07_15_one_entry_per_pair_and_one_acceptance() {
    for which in STATES {
        let mut net = Net::three(false);
        entry_at(&mut net, which);
        let entry = net.nodes[A].ep.introduction_entry(PC).unwrap();
        let notices = net.nodes[A].notices.len();
        let offer = net.node(C).craft(PA, TYPE_OFFER, &[0x99; 8]);
        deliver(&mut net, C, A, &offer);
        net.settle();
        assert_eq!(net.nodes[A].ep.introduction_entry(PC).unwrap().0, entry.0, "{which}: the same entry");
        assert_eq!(net.nodes[A].notices.len(), notices, "{which}: no notice");
        // Not queued: once the entry is gone, none appears.
        let handle = entry.0;
        let now = net.now;
        net.node(A).ep.refuse_introduction(handle, now);
        net.advance(Duration::from_secs(5));
        assert!(net.nodes[A].state(PC).is_none(), "{which}: nothing was queued");
    }
    // A second acceptance generates no key and seals nothing.
    for which in ["accepted waiting", "committed"] {
        let mut net = Net::three(false);
        entry_at(&mut net, which);
        let sealed = n(&net, A, PC);
        let now = net.now;
        assert!(!net.node(A).accept(PC, now), "{which}");
        net.settle();
        assert_eq!(n(&net, A, PC), sealed, "{which}");
    }
}

// =====================================================================
// Check 16

#[test]
fn check_07_16_the_first_endpoint_on_a_bad_payload_down() {
    let own_key = [0x42u8; 32];
    let own_e = intro::payload_for_tests(own_key, 0, &[])[2..34].to_vec();
    let (_, good) = fake_payload(5);
    let with_e = |e: &[u8]| {
        let mut p = good.clone();
        p[2..34].copy_from_slice(e);
        p
    };
    let mut p_eq = [0xffu8; 32];
    p_eq[0] = 0xed;
    p_eq[31] = 0x7f;
    let mut high = good[2..34].to_vec();
    high[31] |= 0x80;
    let mut truncated = good.clone();
    truncated[35] = 10; // ten bytes of hints declared, none there
    let mut trailing = good.clone();
    trailing.push(0);
    let mut hints_65 = good.clone();
    hints_65[34..36].copy_from_slice(&65u16.to_be_bytes());
    hints_65.extend_from_slice(&[0; 60]);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("truncated", truncated),
        ("trailing bytes", trailing),
        ("hints of 65 bytes", hints_65),
        ("E with the high bit set", with_e(&high)),
        ("E at 2^255 - 19", with_e(&p_eq)),
        ("E equal to its own", with_e(&own_e)),
        ("E that gives an all-zero K", with_e(&[0u8; 32])),
    ];
    for (name, payload) in cases {
        let mut net = Net::three(false);
        net.node(A).ep.set_introduction_keys_for_tests(&[own_key]);
        net.introduce();
        net.accept(A);
        let id = entry_id(&net, A, PC);
        let sealed = n(&net, A, PC);
        let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &payload));
        deliver(&mut net, C, A, &packet);
        net.settle();
        assert_eq!(net.nodes[A].state(PC), Some(EntryState::Spent), "{name}");
        assert_eq!(n(&net, A, PC), sealed, "{name}: no payload up");
        assert!(net.nodes[A].codes().is_empty(), "{name}: no code");
        assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Spent { .. })), "{name}");
        // A second payload down for the same id, valid, is ignored.
        let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &good));
        deliver(&mut net, C, A, &packet);
        net.settle();
        assert_eq!(net.nodes[A].state(PC), Some(EntryState::Spent), "{name}: second");
        assert_eq!(n(&net, A, PC), sealed);
    }
    // Under 36 bytes cannot reach validation: the length rule ignores it
    // (check 7), and the entry stays committed.
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    let id = entry_id(&net, A, PC);
    let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &good[..35]));
    deliver(&mut net, C, A, &packet);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));

    // An E equal to a key A holds in an entry of another pair, or in an
    // open in-person ceremony, is handled as any valid payload.
    let mut net = Net::three(false);
    net.pair(A, B);
    net.talk(A, B);
    let other_key = [0x43u8; 32];
    net.node(A).ep.set_introduction_keys_for_tests(&[own_key, other_key]);
    net.introduce();
    net.accept(A);
    let now = net.now;
    net.node(B).ep.introduce_v1(PA, PC, now).unwrap();
    net.settle();
    net.accept_from(A, PB);
    assert_eq!(net.nodes[A].state(PB), Some(EntryState::Committed));
    let ceremony = Ceremony::start_v1(0, &[]).unwrap();
    let other_e = intro::payload_for_tests(other_key, 0, &[])[2..34].to_vec();
    for e in [other_e, ceremony.payload().unwrap()[2..34].to_vec()] {
        let mut net2 = Net::three(false);
        net2.node(A).ep.set_introduction_keys_for_tests(&[own_key]);
        net2.introduce();
        net2.accept(A);
        let id = entry_id(&net2, A, PC);
        let packet = net2.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &with_e(&e)));
        deliver(&mut net2, C, A, &packet);
        net2.settle();
        assert_eq!(net2.nodes[A].state(PC), Some(EntryState::Derived { code_given: true }));
    }
    // And in the network that holds the other entry, too.
    let id = entry_id(&net, A, PC);
    let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &with_e(&intro::payload_for_tests(other_key, 0, &[])[2..34])));
    deliver(&mut net, C, A, &packet);
    net.settle();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: true }));
}

// =====================================================================
// Check 17

#[test]
fn check_07_17_the_second_endpoint_checks_the_commit() {
    let mut net = Net::three(false);
    net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
    net.introduce();
    net.accept(A);
    // A offline: the exchange stops at the payload down to A.
    net.offline(A);
    net.accept(B);
    assert_eq!(net.nodes[B].state(PC), Some(EntryState::Answered));
    let (_, other) = fake_payload(6);
    let packet = net.node(C).craft(PB, TYPE_PAYLOAD_DOWN, &msg(&[0xb2; 8], &other));
    deliver(&mut net, C, B, &packet);
    assert_eq!(net.nodes[B].state(PC), Some(EntryState::Spent));
    assert!(net.nodes[B].codes().is_empty());
    // The committed payload after that: still nothing.
    net.online(A);
    assert!(!net.nodes[A].codes().is_empty(), "A revealed, and C sent B the committed payload");
    assert_eq!(net.nodes[B].state(PC), Some(EntryState::Spent));
    assert!(net.nodes[B].codes().is_empty());
}

// =====================================================================
// Check 18

#[test]
fn check_07_18_the_first_endpoint_withholds_its_code_until_sealed() {
    for no_credit in [true, false] {
        for refuse in [false, true] {
            let mut net = Net::three(false);
            net.introduce();
            net.accept(A);
            // A session datagram from C raises A's `a` to what C's payload
            // down will carry, so that it brings no credit.
            net.talk(C, A);
            net.offline(A);
            net.accept(B);
            net.node(A).online = true;
            let crafted: Vec<Vec<u8>> = if no_credit {
                let mut out = Vec::new();
                while net.nodes[A].ep.pair(PC).unwrap().can_seal_data() {
                    out.push(net.node(A).craft(PC, 0x01, b"x"));
                }
                let p = net.nodes[A].ep.pair(PC).unwrap();
                assert_eq!(p.next_counter(), p.acknowledged() + W);
                out
            } else {
                net.node(A).ep.addresses_mut_for_tests(PC).unwrap().lapse_current();
                Vec::new()
            };
            let sealed = n(&net, A, PC);
            let now = net.now;
            for (packet, source) in std::mem::take(&mut net.node(A).inbox) {
                net.node(A).ep.receive(&packet, Some(source), now);
            }
            net.node(A).collect();
            assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: false }));
            assert!(net.nodes[A].codes().is_empty(), "no code yet");
            assert_eq!(n(&net, A, PC), sealed, "nothing sealed");
            assert_eq!(net.node(A).compare(PC, Comparison::NoMatch, now), Ok(false), "no result taken");
            assert!(net.nodes[A].state(PC).is_some());
            if refuse {
                let handle = net.nodes[A].handle(PC);
                let _ = take_out(&mut net, A);
                assert!(net.node(A).ep.refuse_introduction(handle, now));
                assert_eq!(n(&net, A, PC), sealed, "a refusal seals nothing");
                assert!(net.nodes[A].codes().is_empty());
                continue;
            }
            // Credit or a destination comes back: one write seals the
            // payload up, then the code and role, then the packet.
            for packet in crafted {
                deliver(&mut net, A, C, &packet);
            }
            net.settle();
            assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: true }));
            assert_eq!(net.nodes[A].codes().len(), 1);
            assert_eq!(net.nodes[A].codes()[0].1, Role::First);
            let (code_b, role_b) = code_of(&net.nodes[B]);
            assert_eq!((code_b, role_b), (net.nodes[A].codes()[0].0.clone(), Role::Second));
        }
    }
}

// =====================================================================
// Checks 19 and 20: crash injection

/// What a run with one crash left behind.
struct Crashed {
    net: Net,
    /// Every introduction message delivered, read by replay.
    messages: Vec<(usize, usize, u8, Vec<u8>)>,
}

/// Runs the honest exchange with persistence, crashing node `who` right
/// after its write number `at` (counted in its storage's history) and
/// restarting it from the state that write left. What the node handed out
/// in the operation in which that write happened is dropped, as a crash
/// before any release would. Afterwards every node keeps talking to every
/// peer, so sessions and current addresses come back, and each
/// application accepts what it is offered again.
fn crash_run(who: usize, at: usize, also_match: bool) -> Crashed {
    let v = vector();
    let mut net = Net::three(true);
    net.node(A).ep.set_introduction_keys_for_tests(&[key(&v, "first_private"), [0x51; 32]]);
    net.node(B).ep.set_introduction_keys_for_tests(&[key(&v, "second_private"), [0x52; 32]]);
    net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
    net.crash = Some((who, at));
    net.introduce();
    for _ in 0..60 {
        for i in [A, B] {
            if net.nodes[i].state(PC) == Some(EntryState::Offered { accepted: false }) {
                net.accept(i);
            }
        }
        if also_match {
            for (i, other) in [(A, PB), (B, PA)] {
                if net.nodes[i].state(PC) == Some(EntryState::Derived { code_given: true })
                    && net.nodes[i].ep.pair(other).is_none()
                {
                    let now = net.now;
                    let _ = net.nodes[i].compare(PC, Comparison::Match { as_peer: other }, now);
                    net.op_done(i, None);
                    net.settle();
                }
            }
        }
        for (i, j) in [(C, A), (C, B), (A, C), (B, C)] {
            net.talk(i, j);
        }
        net.advance(Duration::from_secs(2));
    }
    let messages = read_introduction_messages(&net);
    Crashed { net, messages }
}

/// The invariants of check 19 on a run.
fn check_crash_invariants(run: &Crashed, label: &str, honest: bool) {
    // No message is sealed twice: each of the seven appears at most once
    // among the distinct datagrams delivered.
    let mut seen: BTreeMap<(usize, usize, u8), usize> = BTreeMap::new();
    for (from, to, typ, _) in &run.messages {
        *seen.entry((*from, *to, *typ)).or_default() += 1;
    }
    for (key, count) in &seen {
        assert_eq!(*count, 1, "{label}: {key:?} sealed {count} times");
    }
    // The first endpoint revealed at most one payload, and every code it
    // and the second gave is one code.
    let ups: BTreeSet<&Vec<u8>> =
        run.messages.iter().filter(|m| m.0 == A && m.2 == TYPE_PAYLOAD_UP).map(|m| &m.3).collect();
    assert!(ups.len() <= 1, "{label}: A revealed {} payloads", ups.len());
    for i in [A, B] {
        let codes: BTreeSet<String> = run.net.nodes[i].codes().into_iter().map(|c| c.0).collect();
        assert!(codes.len() <= 1, "{label}: node {i} gave codes {codes:?}");
    }
    let (ca, cb) = (run.net.nodes[A].codes(), run.net.nodes[B].codes());
    if let (true, Some(a), Some(b)) = (honest, ca.first(), cb.first()) {
        assert_eq!(a.0, b.0, "{label}: an honest introducer, equal codes");
    }
}

/// How many writes each node makes in a whole run with no crash, from its
/// first write after the network was set up.
fn writes_in_a_run() -> [(usize, usize); 3] {
    let mut out = [(0, 0); 3];
    for (slot, who) in [C, A, B].into_iter().enumerate() {
        let mut net = Net::three(true);
        let start = net.nodes[who].disk.writes();
        net.run();
        for _ in 0..3 {
            net.advance(Duration::from_secs(2));
        }
        out[slot] = (start, net.nodes[who].disk.writes());
    }
    out
}

#[test]
fn check_07_19_crash_injection_at_every_write() {
    for (who, (start, end)) in [C, A, B].into_iter().zip(writes_in_a_run()) {
        assert!(end > start + 3, "node {who} writes during the exchange");
        // Before and after each write: a crash right after write `at` is a
        // crash right before write `at + 1`.
        for at in start..=end + 2 {
            let label = format!("node {who} crashed after write {at}");
            let run = crash_run(who, at, false);
            assert!(run.net.crashed || at > end, "{label}: the crash happened");
            check_crash_invariants(&run, &label, true);
        }
    }
}

/// A dishonest introducer offers the first endpoint a second, different
/// payload down after a crash at each of its writes: the first endpoint
/// never releases its payload or a code against both.
#[test]
fn check_07_19_crash_then_a_second_payload_down() {
    let (start, end) = writes_in_a_run()[1];
    for at in start..=end {
        let mut run = crash_run(A, at, false);
        assert!(run.net.crashed);
        let (_, other) = fake_payload(7);
        let now = run.net.now;
        let packet = run.net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&[0xa1; 8], &other));
        let source = run.net.nodes[C].at;
        run.net.node(A).ep.receive(&packet, Some(source), now);
        run.net.node(A).collect();
        for _ in 0..5 {
            run.net.talk(A, C);
            run.net.advance(Duration::from_secs(2));
        }
        run.messages = read_introduction_messages(&run.net);
        check_crash_invariants(&run, &format!("A crashed after write {at}, then a second payload down"), false);
    }
}

/// A fault leaves no `e` in storage, and an entry restored from a state
/// that does not establish its next step is `spent` (also unit-tested in
/// the module, where a stored stage can be damaged without breaking the
/// state's hash).
#[test]
fn check_07_19_a_fault_leaves_no_key_in_storage() {
    let own = [0x61u8; 32];
    let mut net = Net::three(true);
    net.node(A).ep.set_introduction_keys_for_tests(&[own]);
    net.introduce();
    net.accept(A);
    assert!(net.nodes[A].disk.all_bytes().windows(32).any(|w| w == own), "committed: e is stored");
    let id = entry_id(&net, A, PC);
    let (_, mut bad) = fake_payload(8);
    bad[33] |= 0x80;
    let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &bad));
    deliver(&mut net, C, A, &packet);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Spent));
    assert!(!net.nodes[A].disk.all_bytes().windows(32).any(|w| w == own), "a fault erases e from storage");
    let now = net.now;
    net.node(A).restart(now);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Spent));
}

#[test]
fn check_07_20_crash_around_match() {
    // Find the writes the match makes at A.
    let (start, end) = {
        let mut net = Net::three(true);
        net.run();
        let start = net.nodes[A].disk.writes();
        let now = net.now;
        net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
        (start, net.nodes[A].disk.writes())
    };
    assert!(end >= start + 2, "the new record and the entry's removal");
    for at in start.saturating_sub(1)..=end {
        let mut net = Net::three(true);
        net.run();
        net.crash = Some((A, at));
        let handle = net.nodes[A].handle(PC);
        let now = net.now;
        let _ = net.nodes[A].compare(PC, Comparison::Match { as_peer: PB }, now);
        net.op_done(A, None);
        // After any crash: the entry with its candidate and no record, or
        // the record and no entry.
        let entry = net.nodes[A].state(PC);
        let record = net.nodes[A].ep.pair(PB).is_some();
        assert!(
            matches!((entry, record), (Some(EntryState::Derived { code_given: true }), false) | (None, true)),
            "after write {at}: entry {entry:?}, record {record}"
        );
        // The application gives its result again: the candidate never
        // initializes a record a second time or writes over one.
        if record {
            net.talk(A, C);
            let advanced = net.nodes[A].ep.pair(PB).unwrap().next_counter();
            assert_eq!(net.nodes[A].ep.compare_introduction(handle, Comparison::Match { as_peer: PB }, now), Ok(false));
            assert_eq!(net.nodes[A].ep.pair(PB).unwrap().next_counter(), advanced);
        } else {
            assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true));
            assert!(net.nodes[A].ep.pair(PB).is_some() && net.nodes[A].state(PC).is_none());
            assert_eq!(net.nodes[A].ep.compare_introduction(handle, Comparison::Match { as_peer: PB }, now), Ok(false));
        }
    }
}

// =====================================================================
// Check 21

#[test]
fn check_07_21_a_spent_entry() {
    let own = [0x62u8; 32];
    for persist in [true, false] {
        let mut net = Net::three(persist);
        net.node(A).ep.set_introduction_keys_for_tests(&[own]);
        entry_at(&mut net, "spent");
        assert_eq!(net.nodes[A].state(PC), Some(EntryState::Spent));
        assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Spent { .. })));
        assert!(!net.nodes[A].disk.all_bytes().windows(32).any(|w| w == own));
        // It holds the place, and nothing the introducer sends removes it.
        for typ in [TYPE_OFFER, TYPE_PAYLOAD_DOWN, TYPE_COMMIT, TYPE_PAYLOAD_UP] {
            let id = entry_id(&net, A, PC);
            let packet = net.node(C).craft(PA, typ, &msg(&id, &[0; 36]));
            deliver(&mut net, C, A, &packet);
            assert_eq!(net.nodes[A].state(PC), Some(EntryState::Spent));
        }
        // A restart that persisted it keeps it; one that did not ends it.
        let now = net.now;
        net.node(A).restart(now);
        assert_eq!(net.nodes[A].state(PC).is_some(), persist);
        // Not before 7 days, the hour the restart added included.
        let left = if persist { 6 * DAY + 22 * HOUR } else { 7 * DAY - Duration::from_secs(60) };
        net.advance(left);
        assert_eq!(net.nodes[A].state(PC).is_some(), persist);
        if persist {
            // A resume on an endpoint that cannot count suspended time ends it.
            net.node(A).ep.resumed(now);
            net.node(A).collect();
            assert!(net.nodes[A].state(PC).is_none());
            assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Ended { reason: EndReason::Resumed, .. })));
        }
    }
    // At 7 days, on its own.
    let mut net = Net::three(false);
    entry_at(&mut net, "spent");
    net.advance(7 * DAY + Duration::from_secs(1));
    assert!(net.nodes[A].state(PC).is_none());
}

// =====================================================================
// Check 22

#[test]
fn check_07_22_role_by_offer_length_and_six_ascii_digits() {
    for _ in 0..5 {
        let mut net = Net::three(false);
        net.run();
        for (i, role) in [(A, Role::First), (B, Role::Second)] {
            let (code, r) = code_of(&net.nodes[i]);
            assert_eq!(r, role);
            assert_eq!(code.len(), CODE_DIGITS);
            assert!(code.bytes().all(|b| b.is_ascii_digit()), "{code}");
        }
    }
    // The role is first exactly when the offer had length 8.
    let mut net = Net::three(false);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[1; 40]);
    deliver(&mut net, C, A, &offer);
    assert_eq!(net.nodes[A].ep.introduction_role_for_tests(PC), Some(Role::Second));
    let offer = net.node(C).craft(PB, TYPE_OFFER, &[1; 8]);
    deliver(&mut net, C, B, &offer);
    assert_eq!(net.nodes[B].ep.introduction_role_for_tests(PC), Some(Role::First));
    assert_eq!(Role::First.instruction(), "say this code");
    assert_eq!(Role::Second.instruction(), "check the code you hear");
}

// =====================================================================
// Check 23

/// (By review of the message order.) The first endpoint's payload is in
/// nothing it seals before it takes a payload down.
#[test]
fn check_07_23_the_first_payload_is_sealed_only_after_a_payload_down() {
    let own = [0x63u8; 32];
    let mut net = Net::three(false);
    net.node(A).ep.set_introduction_keys_for_tests(&[own]);
    net.capture = Some(C);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[0xa1; 8]);
    deliver(&mut net, C, A, &offer);
    net.accept(A);
    let payload = intro::payload_for_tests(own, 0, &encode_hints(&[LocalAddress::established_locally(net.nodes[A].at)], &LocalNetwork::new()));
    let e = &payload[2..34];
    let before = open_captured(&mut net);
    assert_eq!(before.len(), 1, "only the commit");
    assert_eq!(before[0].1, TYPE_COMMIT);
    assert_eq!(before[0].2, msg(&[0xa1; 8], &blake2s(&payload)));
    for sent in &net.log {
        assert!(!sent.packet.windows(32).any(|w| w == e));
    }
    assert!(!before[0].2.windows(32).any(|w| w == e));
    // Only after a payload down does the payload leave.
    let (_, other) = fake_payload(10);
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&[0xa1; 8], &other));
    deliver(&mut net, C, A, &down);
    net.settle();
    let after = open_captured(&mut net);
    assert_eq!(after.iter().filter(|m| m.1 == TYPE_PAYLOAD_UP).count(), 1);
    assert_eq!(after.iter().find(|m| m.1 == TYPE_PAYLOAD_UP).unwrap().2, msg(&[0xa1; 8], &payload));
}

// =====================================================================
// Check 24

/// One substituted run by a dishonest introducer with fresh keys, carried
/// to the end whatever the digits. Returns the two codes.
fn substituted_run(net: &mut Net, round: u32) -> (String, String) {
    let id_a = [round as u8, (round >> 8) as u8, 0xa, 0, 0, 0, 0, 1];
    let id_b = [round as u8, (round >> 8) as u8, 0xb, 0, 0, 0, 0, 2];
    let offer = net.node(C).craft(PA, TYPE_OFFER, &id_a);
    deliver(net, C, A, &offer);
    net.accept(A);
    let _commit = open_captured(net);
    // C commits to a payload of its own toward B.
    let (_, fake_a) = fake_payload(11);
    let offer = net.node(C).craft(PB, TYPE_OFFER, &msg(&id_b, &blake2s(&fake_a)));
    deliver(net, C, B, &offer);
    net.accept_from(B, PC);
    let _payload_b = open_captured(net);
    // A gets a payload of C's own in place of B's.
    let (_, fake_b) = fake_payload(12);
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id_a, &fake_b));
    deliver(net, C, A, &down);
    net.settle();
    let _payload_a = open_captured(net);
    let down = net.node(C).craft(PB, TYPE_PAYLOAD_DOWN, &msg(&id_b, &fake_a));
    deliver(net, C, B, &down);
    net.settle();
    let a = net.nodes[A].take_notices();
    let b = net.nodes[B].take_notices();
    let code = |notices: &[Notice]| {
        notices.iter().find_map(|n| match n {
            Notice::Code { code, .. } => Some(code.clone()),
            _ => None,
        })
    };
    let (ca, cb) = (code(&a).expect("A's code"), code(&b).expect("B's code"));
    let now = net.now;
    for i in [A, B] {
        let handle = net.nodes[i].handle(PC);
        assert!(net.nodes[i].ep.compare_introduction(handle, Comparison::NoMatch, now).unwrap());
        net.nodes[i].collect();
    }
    net.settle();
    (ca, cb)
}

#[test]
fn check_07_24_substituted_codes_are_equal_at_the_expected_rate() {
    const MODULUS: u64 = 10;
    const RUNS: u32 = 400;
    intro::set_code_modulus_for_tests(Some(MODULUS));
    let mut net = Net::three(false);
    net.capture = Some(C);
    let mut equal = 0;
    for round in 0..RUNS {
        let (a, b) = substituted_run(&mut net, round);
        assert!(a.parse::<u64>().unwrap() < MODULUS && b.parse::<u64>().unwrap() < MODULUS);
        equal += u32::from(a == b);
        if round % 50 == 49 {
            // Keep the sessions and the credit up.
            net.capture = None;
            net.talk(C, A);
            net.talk(C, B);
            net.capture = Some(C);
        }
    }
    intro::set_code_modulus_for_tests(None);
    // One in MODULUS: mean 40, standard deviation 6.
    assert!((15..=70).contains(&equal), "{equal} equal in {RUNS} with a modulus of {MODULUS}");

    // The introducer stops after opening the first endpoint's payload up:
    // only the first application reports a code.
    let mut net = Net::three(false);
    net.capture = Some(C);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[1; 8]);
    deliver(&mut net, C, A, &offer);
    net.accept(A);
    let (_, fake_a) = fake_payload(13);
    let offer = net.node(C).craft(PB, TYPE_OFFER, &msg(&[2; 8], &blake2s(&fake_a)));
    deliver(&mut net, C, B, &offer);
    net.accept_from(B, PC);
    let (_, fake_b) = fake_payload(14);
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&[1; 8], &fake_b));
    deliver(&mut net, C, A, &down);
    net.settle();
    let up = open_captured(&mut net);
    assert!(up.iter().any(|m| m.0 == A && m.1 == TYPE_PAYLOAD_UP));
    net.advance(Duration::from_secs(30));
    assert_eq!(net.nodes[A].codes().len(), 1);
    assert!(net.nodes[B].codes().is_empty());
}

// =====================================================================
// Check 25

#[test]
fn check_07_25_both_first_or_both_second() {
    // Both first: each commits; C gives each a payload, honest or its own.
    let mut net = Net::three(false);
    net.capture = Some(C);
    for (i, peer) in [(A, PA), (B, PB)] {
        let offer = net.node(C).craft(peer, TYPE_OFFER, &[i as u8; 8]);
        deliver(&mut net, C, i, &offer);
        net.accept_from(i, PC);
    }
    let _commits = open_captured(&mut net);
    let (_, fake) = fake_payload(15);
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&[A as u8; 8], &fake));
    deliver(&mut net, C, A, &down);
    net.settle();
    let up_a = open_captured(&mut net).into_iter().find(|m| m.1 == TYPE_PAYLOAD_UP).unwrap().2;
    // A's real payload, relayed honestly to B.
    let down = net.node(C).craft(PB, TYPE_PAYLOAD_DOWN, &msg(&[B as u8; 8], &up_a[8..]));
    deliver(&mut net, C, B, &down);
    net.settle();
    assert_eq!(code_of(&net.nodes[A]).1, Role::First);
    assert_eq!(code_of(&net.nodes[B]).1, Role::First);
    let now = net.now;
    net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
    net.node(B).compare(PC, Comparison::Match { as_peer: PA }, now).unwrap();
    let ps_a = *net.nodes[A].ep.pair(PB).unwrap().record().pair_secret_for_tests();
    let ps_b = *net.nodes[B].ep.pair(PA).unwrap().record().pair_secret_for_tests();
    assert_ne!(ps_a, ps_b, "both first: no two entries with equal PS");

    // Both second: each reveals at once; with no opening supplied, no code
    // anywhere.
    let mut net = Net::three(false);
    net.capture = Some(C);
    let (_, fa) = fake_payload(16);
    let (_, fb) = fake_payload(17);
    for (i, peer, fake) in [(A, PA, &fa), (B, PB, &fb)] {
        let offer = net.node(C).craft(peer, TYPE_OFFER, &msg(&[i as u8; 8], &blake2s(fake)));
        deliver(&mut net, C, i, &offer);
        net.accept_from(i, PC);
    }
    let ups = open_captured(&mut net);
    assert_eq!(ups.iter().filter(|m| m.1 == TYPE_PAYLOAD_UP).count(), 2, "both revealed");
    net.advance(Duration::from_secs(60));
    assert!(net.nodes[A].codes().is_empty() && net.nodes[B].codes().is_empty());
    // With openings supplied, both report "second", and the secrets differ.
    for (i, peer, fake) in [(A, PA, &fa), (B, PB, &fb)] {
        let down = net.node(C).craft(peer, TYPE_PAYLOAD_DOWN, &msg(&[i as u8; 8], fake));
        deliver(&mut net, C, i, &down);
    }
    net.settle();
    assert_eq!(code_of(&net.nodes[A]).1, Role::Second);
    assert_eq!(code_of(&net.nodes[B]).1, Role::Second);
    let now = net.now;
    net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
    net.node(B).compare(PC, Comparison::Match { as_peer: PA }, now).unwrap();
    let ps_a = *net.nodes[A].ep.pair(PB).unwrap().record().pair_secret_for_tests();
    let ps_b = *net.nodes[B].ep.pair(PA).unwrap().record().pair_secret_for_tests();
    assert_ne!(ps_a, ps_b);
}

// =====================================================================
// Check 26

#[test]
fn check_07_26_changes_in_transit() {
    // In the vector: the second endpoint's will-relay bit cleared.
    let v = vector();
    let (pf, changed) = (hex(&v, "first_payload"), hex(&v, "second_payload_caps_changed"));
    let at_first = intro::derive_for_tests(key(&v, "first_private"), &pf, &changed, Role::First).unwrap();
    assert_eq!(at_first.ps.to_vec(), hex(&v, "ps_caps_changed_at_first"));
    assert_ne!(at_first.ps.to_vec(), hex(&v, "ps"));
    assert_eq!(&changed[2..34], &hex(&v, "second_payload")[2..34], "the key is unchanged");

    // End to end: C flips the bit in B's payload on its way to A and
    // relays A's payload honestly. The two derive from different inputs
    // and hold different secrets.
    let mut net = Net::three(false);
    net.capture = Some(C);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[1; 8]);
    deliver(&mut net, C, A, &offer);
    net.accept(A);
    let commit = open_captured(&mut net).into_iter().find(|m| m.1 == TYPE_COMMIT).unwrap().2;
    let offer = net.node(C).craft(PB, TYPE_OFFER, &msg(&[2; 8], &commit[8..]));
    deliver(&mut net, C, B, &offer);
    net.accept_from(B, PC);
    let up_b = open_captured(&mut net).into_iter().find(|m| m.1 == TYPE_PAYLOAD_UP).unwrap().2;
    let mut flipped = up_b[8..].to_vec();
    flipped[1] ^= 0x02;
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&[1; 8], &flipped));
    deliver(&mut net, C, A, &down);
    net.settle();
    let up_a = open_captured(&mut net).into_iter().find(|m| m.1 == TYPE_PAYLOAD_UP).unwrap().2;
    let down = net.node(C).craft(PB, TYPE_PAYLOAD_DOWN, &msg(&[2; 8], &up_a[8..]));
    deliver(&mut net, C, B, &down);
    net.settle();
    let now = net.now;
    net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
    net.node(B).compare(PC, Comparison::Match { as_peer: PA }, now).unwrap();
    let ps_a = *net.nodes[A].ep.pair(PB).unwrap().record().pair_secret_for_tests();
    let ps_b = *net.nodes[B].ep.pair(PA).unwrap().record().pair_secret_for_tests();
    assert_ne!(ps_a, ps_b);
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().peer_caps(), 0x02, "A took the flipped byte");

    // One bit of the first endpoint's payload changed, the commitment
    // forwarded unchanged: the second's entry is spent.
    let mut net = Net::three(false);
    net.capture = Some(C);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[1; 8]);
    deliver(&mut net, C, A, &offer);
    net.accept(A);
    let commit = open_captured(&mut net).into_iter().find(|m| m.1 == TYPE_COMMIT).unwrap().2;
    let offer = net.node(C).craft(PB, TYPE_OFFER, &msg(&[2; 8], &commit[8..]));
    deliver(&mut net, C, B, &offer);
    net.accept_from(B, PC);
    let up_b = open_captured(&mut net).into_iter().find(|m| m.1 == TYPE_PAYLOAD_UP).unwrap().2;
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&[1; 8], &up_b[8..]));
    deliver(&mut net, C, A, &down);
    net.settle();
    let up_a = open_captured(&mut net).into_iter().find(|m| m.1 == TYPE_PAYLOAD_UP).unwrap().2;
    let mut changed_a = up_a[8..].to_vec();
    changed_a[1] ^= 0x01;
    let down = net.node(C).craft(PB, TYPE_PAYLOAD_DOWN, &msg(&[2; 8], &changed_a));
    deliver(&mut net, C, B, &down);
    net.settle();
    assert_eq!(net.nodes[B].state(PC), Some(EntryState::Spent));
}

// =====================================================================
// Check 27

#[test]
fn check_07_27_the_introducer_forwards_byte_for_byte() {
    let mut net = Net::three(false);
    net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
    net.introduce();
    // A, crafted: a payload with reserved capability bits, hints nobody can
    // parse and an E spec 01 rejects (its high bit set).
    let mut odd = vec![0x07, 0xf9];
    odd.extend_from_slice(&[0xee; 32]);
    odd[33] |= 0x80;
    odd.extend_from_slice(&5u16.to_be_bytes());
    odd.extend_from_slice(&[0xff, 0x00, 0x13, 0x37, 0x99]);
    let commit = blake2s(&odd);
    net.capture = Some(B);
    let packet = net.node(A).craft(PC, TYPE_COMMIT, &msg(&[0xa1; 8], &commit));
    deliver(&mut net, A, C, &packet);
    net.settle();
    // B's view: open what C sent it.
    let at_b = open_captured(&mut net);
    assert_eq!(at_b, vec![(C, TYPE_OFFER, msg(&[0xb2; 8], &commit))]);
    // B answers (crafted, its own payload of the test's choosing).
    let (_, payload_b) = fake_payload(18);
    let packet = net.node(B).craft(PC, TYPE_PAYLOAD_UP, &msg(&[0xb2; 8], &payload_b));
    net.capture = Some(A);
    deliver(&mut net, B, C, &packet);
    net.settle();
    let at_a = open_captured(&mut net);
    assert_eq!(at_a, vec![(C, TYPE_PAYLOAD_DOWN, msg(&[0xa1; 8], &payload_b))]);
    let packet = net.node(A).craft(PC, TYPE_PAYLOAD_UP, &msg(&[0xa1; 8], &odd));
    net.capture = Some(B);
    deliver(&mut net, A, C, &packet);
    net.settle();
    let at_b = open_captured(&mut net);
    assert_eq!(at_b, vec![(C, TYPE_PAYLOAD_DOWN, msg(&[0xb2; 8], &odd))]);
}

// =====================================================================
// Check 28

#[test]
fn check_07_28_the_introducer_starts_only_what_it_may() {
    let mut net = Net::three(true);
    let now = net.now;
    assert_eq!(net.node(C).ep.introduce_v1(PA, PA, now), Err(IntroduceError::SamePeer));
    assert_eq!(net.node(C).ep.introduce_v1(PA, PeerId(9), now), Err(IntroduceError::UnknownPeer));
    // An unconfirmed pair.
    let mut c1 = Ceremony::start_v1(0, &[]).unwrap();
    let mut c2 = Ceremony::start_v1(0, &[]).unwrap();
    let (p1, p2) = (c1.payload().unwrap().to_vec(), c2.payload().unwrap().to_vec());
    net.node(C).ep.add_pair(PeerId(7), c1.complete(&p2).unwrap(), now).unwrap();
    let _ = c2.complete(&p1);
    assert_eq!(net.node(C).ep.introduce_v1(PA, PeerId(7), now), Err(IntroduceError::NotConfirmed));
    assert!(take_out(&mut net, C).is_empty());
    assert!(net.nodes[C].ep.introductions_for_tests().is_empty());
    // One in progress per peer.
    net.introduce();
    let now = net.now;
    assert_eq!(net.node(C).ep.introduce_v1(PB, PA, now), Err(IntroduceError::InProgress));
    assert_eq!(net.node(C).ep.introduce_v1(PA, PB, now), Err(IntroduceError::InProgress));
    assert_eq!(net.nodes[C].ep.introductions_for_tests().len(), 1);
    // Deleting either pair ends it and erases what C holds for it.
    net.accept(A);
    let ids = net.nodes[C].ep.introductions_for_tests()[0];
    assert!(net.node(C).ep.remove_pair(PB));
    assert!(net.nodes[C].ep.introductions_for_tests().is_empty());
    let stored = net.nodes[C].disk.all_bytes();
    assert!(!stored.windows(8).any(|w| w == ids.2 || w == ids.3), "no identifier left in storage");
    assert_ne!(net.nodes[C].disk.0.borrow().pairs[&PA][0], 0xa7);
}

// =====================================================================
// Check 29

#[test]
fn check_07_29_the_introducer_acts_in_order_and_once() {
    let mut net = Net::three(false);
    net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
    net.introduce();
    let (_, payload) = fake_payload(19);
    let counters = |net: &Net| (n(net, C, PA), n(net, C, PB));
    let before = counters(&net);
    // Out of order or unknown: a payload up from B, a payload up from A, a
    // commit with an unknown id, a commit from B.
    for (from, peer, typ, content) in [
        (B, PC, TYPE_PAYLOAD_UP, msg(&[0xb2; 8], &payload)),
        (A, PC, TYPE_PAYLOAD_UP, msg(&[0xa1; 8], &payload)),
        (A, PC, TYPE_COMMIT, msg(&[0x77; 8], &[1; 32])),
        (B, PC, TYPE_COMMIT, msg(&[0xa1; 8], &[1; 32])),
        (B, PC, TYPE_COMMIT, msg(&[0xb2; 8], &[1; 32])),
    ] {
        let packet = net.node(from).craft(peer, typ, &content);
        deliver(&mut net, from, C, &packet);
        net.settle();
        assert_eq!(counters(&net), before, "type {typ:#04x} from {from}");
    }
    // In order, once each.
    let commit = net.node(A).craft(PC, TYPE_COMMIT, &msg(&[0xa1; 8], &[1; 32]));
    deliver(&mut net, A, C, &commit);
    net.settle();
    let after_commit = counters(&net);
    assert_eq!(after_commit.1, before.1 + 1);
    let commit = net.node(A).craft(PC, TYPE_COMMIT, &msg(&[0xa1; 8], &[2; 32]));
    deliver(&mut net, A, C, &commit);
    net.settle();
    assert_eq!(counters(&net).1, after_commit.1, "a second commit causes nothing");
}

// =====================================================================
// Check 30

/// The times at which node `i` sent a packet to node `j`, driving only
/// node `i`'s timer, from now until `until`.
fn sends_until(net: &mut Net, i: usize, j: usize, until: Duration) -> Vec<(Duration, Vec<u8>)> {
    let to = net.nodes[j].at;
    let mut out = Vec::new();
    loop {
        net.nodes[i].collect();
        for transmit in std::mem::take(&mut net.nodes[i].outbox) {
            if transmit.to == to {
                out.push((net.now, transmit.packet));
            }
        }
        let Some(next) = net.nodes[i].ep.next_timer() else { break };
        let next = next.max(net.now + Duration::from_millis(1));
        if next > until {
            break;
        }
        net.now = next;
        let now = net.now;
        net.nodes[i].ep.tick(now);
    }
    out
}

fn check_schedule(sends: &[(Duration, Vec<u8>)], label: &str) {
    assert!(sends.windows(2).all(|w| w[0].1 == w[1].1), "{label}: byte-identical");
    let gaps: Vec<Duration> = sends.windows(2).map(|w| w[1].0 - w[0].0).collect();
    assert!(gaps.iter().all(|g| *g >= Duration::from_secs(1)), "{label}: {gaps:?}");
    assert!(gaps.windows(2).all(|w| w[1] >= 2 * w[0]), "{label}: each wait at least double: {gaps:?}");
}

#[test]
fn check_07_30_each_message_sealed_once_and_resent_unchanged() {
    // Per introduction: the first endpoint seals 2, the second 1, the
    // introducer 4.
    let mut net = Net::three(false);
    net.run();
    let messages = read_introduction_messages(&net);
    let by = |i: usize| messages.iter().filter(|m| m.0 == i).count();
    assert_eq!((by(A), by(B), by(C)), (2, 1, 4));

    // A's commit, with C away: resent unchanged, to the current address,
    // on a schedule that doubles.
    let mut net = Net::three(false);
    net.introduce();
    net.offline(C);
    net.accept(A);
    let commit = net.log.iter().rev().find(|s| s.from == A).unwrap().packet.clone();
    let start = net.now;
    let sends = sends_until(&mut net, A, C, start + Duration::from_secs(600));
    check_schedule(&sends, "commit");
    assert!(sends.iter().all(|s| s.1 == commit));
    assert!(sends.len() >= 5);
    // `a` passing the commit's counter does not stop it. C's pair opens
    // the commit (its endpoint does not see it), and a session datagram
    // from C carries the higher acknowledgement to A.
    net.node(C).online = true;
    let held: Vec<Vec<u8>> = std::mem::take(&mut net.node(C).inbox).into_iter().map(|p| p.0).collect();
    let now = net.now;
    let mut opened = 0;
    for packet in &held {
        opened += usize::from(net.node(C).open(PA, packet, now).is_some());
    }
    assert_eq!(opened, 1, "the copies are one datagram");
    net.talk(C, A);
    assert!(net.nodes[A].ep.pair(PC).unwrap().acknowledged() > 1);
    net.node(C).online = false;
    let until = net.now + 2 * HOUR;
    let later = sends_until(&mut net, A, C, until);
    assert!(!later.is_empty() && later.iter().all(|s| s.1 == commit), "still resent after a passed it");
    // Over 7 days, with no return to 1 second: at most 20 sends.
    let mut net = Net::three(false);
    net.introduce();
    net.offline(C);
    net.accept(A);
    let start = net.now;
    let sends = sends_until(&mut net, A, C, start + TIME_LIMIT);
    check_schedule(&sends, "7 days");
    assert!(sends.len() <= 20, "{} sends in 7 days", sends.len());
    assert!(net.nodes[A].state(PC).is_none() || net.now <= start + TIME_LIMIT);

    // It stops when the next message opens: the payload down.
    let mut net = Net::three(false);
    net.run();
    let from_a = net.sent(A, C).len();
    // A's last packet, the payload up, is resent until the entry is removed.
    net.offline(C);
    let start = net.now;
    let ups = sends_until(&mut net, A, C, start + Duration::from_secs(100));
    assert!(!ups.is_empty());
    check_schedule(&ups, "payload up");
    let now = net.now;
    net.node(A).compare(PC, Comparison::NoMatch, now).unwrap();
    let after_removal = sends_until(&mut net, A, C, now + Duration::from_secs(1000));
    assert!(after_removal.is_empty(), "removal stops it");
    let _ = from_a;

    // The introducer's payload down to B is resent until its time limit,
    // whether or not B already has it.
    let mut net = Net::three(false);
    net.run();
    assert!(net.nodes[C].ep.introductions_for_tests().is_empty(), "C's part is complete");
    let retry = net.nodes[C].ep.final_retries_for_tests(PB);
    assert_eq!(retry.len(), 1);
    net.offline(B);
    let begin = net.now;
    let downs = sends_until(&mut net, C, B, begin + TIME_LIMIT + HOUR);
    assert!(downs.len() >= 5);
    check_schedule(&downs, "final retry");
    assert!(downs.iter().all(|d| d.1 == retry[0]));
    assert!(net.nodes[C].ep.final_retries_for_tests(PB).is_empty(), "erased at the time limit");
    assert!(downs.last().unwrap().0 < begin + TIME_LIMIT);
}

#[test]
fn check_07_30_unpadded_sizes() {
    let mut net = Net::three(false);
    net.run();
    let sizes: Vec<(u8, usize)> = read_introduction_messages(&net).iter().map(|m| (m.2, m.3.len() + 31)).collect();
    // One IPv4 hint each: payloads of 44 bytes, payload messages of 83.
    assert_eq!(
        sizes,
        vec![
            (TYPE_OFFER, 39),
            (TYPE_COMMIT, 71),
            (TYPE_OFFER, 71),
            (TYPE_PAYLOAD_UP, 83),
            (TYPE_PAYLOAD_DOWN, 83),
            (TYPE_PAYLOAD_UP, 83),
            (TYPE_PAYLOAD_DOWN, 83)
        ]
    );
}

/// Check 30 and the spend table as padded under spec 06: every message of
/// this file, and so every kept packet and final retry, is 139 bytes.
#[test]
fn check_07_30_padded_every_introduction_packet_is_139_bytes() {
    let mut net = Net::three(false);
    net.run();
    let messages = read_introduction_messages(&net);
    assert_eq!(messages.len(), 7);
    for sent in net.log.iter().filter(|s| s.from == A || s.from == B || s.from == C) {
        assert_eq!(sent.packet.len(), 139, "every small packet is 139 bytes");
    }
    assert!(net.nodes[C].ep.final_retries_for_tests(PB).iter().all(|p| p.len() == 139));
}

// =====================================================================
// Check 31

#[test]
fn check_07_31_a_message_waits_for_credit_and_a_destination() {
    let mut net = Net::three(false);
    net.introduce();
    // a = 1, n = 64 at A, with no permitted destination: nothing sealed.
    let a = net.nodes[A].ep.pair(PC).unwrap().acknowledged();
    assert_eq!(a, 1);
    let mut crafted = Vec::new();
    while n(&net, A, PC) < 64 {
        crafted.push(net.node(A).craft(PC, 0x01, b"x"));
    }
    net.node(A).ep.addresses_mut_for_tests(PC).unwrap().lapse_current();
    let now = net.now;
    assert!(net.node(A).accept(PC, now));
    let _ = take_out(&mut net, A);
    assert_eq!(n(&net, A, PC), 64, "credit, no destination: nothing sealed");
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Offered { accepted: true }), "nothing generated");
    // n = a + W: the upper window is not used, even with a destination.
    crafted.push(net.node(A).craft(PC, 0x01, b"x"));
    assert_eq!(n(&net, A, PC), 65);
    assert!(net.nodes[A].ep.pair(PC).unwrap().can_seal_control());
    let at_c = net.nodes[C].at;
    net.node(A).ep.addresses_mut_for_tests(PC).unwrap().force_rx_for_tests(&at_c, 10_000);
    net.advance(Duration::from_secs(1));
    assert!(net.nodes[A].ep.addresses(PC).unwrap().current().is_some(), "a destination again, by rule 3");
    assert_eq!(n(&net, A, PC), 65, "nothing in the upper window");
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Offered { accepted: true }));
    // Credit comes back once C opens A's datagrams and acknowledges them:
    // the commit is sealed, once.
    for packet in &crafted {
        deliver(&mut net, A, C, packet);
    }
    net.settle();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    let commits = read_introduction_messages(&net).iter().filter(|m| m.0 == A && m.2 == TYPE_COMMIT).count();
    assert_eq!(commits, 1);
}

// =====================================================================
// Check 32

#[test]
fn check_07_32_the_introducer_keeps_only_the_final_retry() {
    for end in ["time limit", "deletion"] {
        let mut net = Net::three(true);
        net.node(A).ep.set_introduction_keys_for_tests(&[[0x71; 32]]);
        net.node(B).ep.set_introduction_keys_for_tests(&[[0x72; 32]]);
        net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
        net.run();
        net.advance(Duration::from_secs(2));
        assert!(net.nodes[C].ep.introductions_for_tests().is_empty());
        assert_eq!(net.nodes[C].ep.final_retries_for_tests(PB).len(), 1);
        assert!(net.nodes[C].ep.final_retries_for_tests(PA).is_empty());
        let stored = net.nodes[C].disk.0.borrow().pairs.clone();
        assert_ne!(stored[&PA][0], 0xa7, "nothing of the introduction with the pair with A");
        assert_eq!(stored[&PB][0], 0xa7, "the final retry, with the pair with B");
        let retry = net.nodes[C].ep.final_retries_for_tests(PB)[0].clone();
        assert!(stored[&PB].windows(retry.len()).any(|w| w == retry.as_slice()), "the sealed bytes");
        let all = net.nodes[C].disk.all_bytes();
        assert!(!all.windows(8).any(|w| w == [0xa1; 8] || w == [0xb2; 8]), "no identifier");
        // At no point any secret of the introduced pair.
        let now = net.now;
        net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
        let ps = *net.nodes[A].ep.pair(PB).unwrap().record().pair_secret_for_tests();
        for state in net.nodes[C].disk.0.borrow().history.iter() {
            for bytes in state.values() {
                for secret in [&[0x71u8; 32][..], &[0x72; 32], &ps] {
                    assert!(!bytes.windows(32).any(|w| w == secret));
                }
            }
        }
        match end {
            "time limit" => {
                for _ in 0..(7 * 24) {
                    net.advance(HOUR);
                }
                assert!(net.nodes[C].ep.final_retries_for_tests(PB).is_empty());
                assert_ne!(net.nodes[C].disk.0.borrow().pairs[&PB][0], 0xa7, "nothing left");
            }
            _ => {
                assert!(net.node(C).ep.remove_pair(PB));
                assert!(!net.nodes[C].disk.0.borrow().pairs.contains_key(&PB));
                assert_ne!(net.nodes[C].disk.0.borrow().pairs[&PA][0], 0xa7);
            }
        }
    }
}

// =====================================================================
// Check 33

/// (By inspection of field sources.) Every field of every message decoded
/// from a run with the vector's inputs comes from its source: an
/// identifier C drew, `H` of the first payload, or a payload as its
/// endpoint built it. None is the code or an output of `prk`.
#[test]
fn check_07_33_no_message_carries_the_code_or_a_secret() {
    let v = vector();
    let mut net = Net::three(false);
    let id = |name: &str| -> Vec<u8> { hex(&v, name) };
    net.node(C).ep.set_introduction_ids_for_tests(&[id("id_first").try_into().unwrap(), id("id_second").try_into().unwrap()]);
    net.node(A).ep.set_introduction_keys_for_tests(&[key(&v, "first_private")]);
    net.node(B).ep.set_introduction_keys_for_tests(&[key(&v, "second_private")]);
    net.run();
    let code = code_of(&net.nodes[A]).0;
    let now = net.now;
    net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
    let ps = net.nodes[A].ep.pair(PB).unwrap().record().pair_secret_for_tests().to_vec();
    let payloads: BTreeMap<usize, Vec<u8>> = read_introduction_messages(&net)
        .into_iter()
        .filter(|m| m.2 == TYPE_PAYLOAD_UP)
        .map(|m| (m.0, m.3[8..].to_vec()))
        .collect();
    for (from, to, typ, content) in read_introduction_messages(&net) {
        let leg_id = if to == A || from == A { id("id_first") } else { id("id_second") };
        assert_eq!(content[..8], leg_id[..], "the identifier C drew for the leg");
        let rest = &content[8..];
        match typ {
            TYPE_OFFER if to == A => assert!(rest.is_empty()),
            TYPE_OFFER | TYPE_COMMIT => assert_eq!(rest, blake2s(&payloads[&A]).as_slice(), "H(first payload)"),
            TYPE_PAYLOAD_UP => assert_eq!(rest, payloads[&from].as_slice()),
            TYPE_PAYLOAD_DOWN => assert_eq!(rest, payloads[&if to == A { B } else { A }].as_slice()),
            _ => unreachable!(),
        }
        for field in [&content[..8], rest] {
            assert_ne!(field, code.as_bytes());
            assert_ne!(field, ps.as_slice());
        }
    }
}

// =====================================================================
// Check 34

#[test]
fn check_07_34_nothing_kept_after_the_entry_is_removed() {
    for how in ["match", "no match", "refusal", "time limit"] {
        let own = [0x73u8; 32];
        let mut net = Net::three(true);
        net.node(A).ep.set_introduction_keys_for_tests(&[own]);
        net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
        net.run();
        let payload = intro::payload_for_tests(own, 0, &encode_hints(&[LocalAddress::established_locally(net.nodes[A].at)], &LocalNetwork::new()));
        let code = code_of(&net.nodes[A]).0;
        let now = net.now;
        match how {
            "match" => assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true)),
            "no match" => assert_eq!(net.node(A).compare(PC, Comparison::NoMatch, now), Ok(true)),
            "refusal" => {
                let handle = net.nodes[A].handle(PC);
                assert!(net.node(A).ep.refuse_introduction(handle, now));
            }
            _ => {
                for _ in 0..(7 * 24 + 1) {
                    net.advance(HOUR);
                }
            }
        }
        assert!(net.nodes[A].state(PC).is_none(), "{how}");
        let disk = net.nodes[A].disk.0.borrow().clone();
        assert_ne!(disk.pairs[&PC][0], 0xa7, "{how}: the pair state carries nothing of the introduction");
        assert_eq!(disk.pairs.contains_key(&PB), how == "match", "{how}: only a match leaves a record");
        let all = net.nodes[A].disk.all_bytes();
        assert!(!all.windows(32).any(|w| w == own), "{how}: no key");
        assert!(!all.windows(payload.len()).any(|w| w == payload.as_slice()), "{how}: no payload");
        assert!(!all.windows(8).any(|w| w == [0xa1; 8]), "{how}: no identifier");
        let _ = code;
    }
}

// =====================================================================
// Check 35

#[test]
fn check_07_35_the_time_limit() {
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    assert!(net.nodes[B].state(PC).is_some());
    let start = net.now;
    while net.now + HOUR < start + TIME_LIMIT - Duration::from_secs(120) {
        net.advance(HOUR);
    }
    net.advance(start + TIME_LIMIT - Duration::from_secs(60) - net.now);
    assert!(net.nodes[A].state(PC).is_some() && net.nodes[B].state(PC).is_some(), "not before 7 days");
    assert_eq!(net.nodes[C].ep.introductions_for_tests().len(), 1);
    let sent = net.log.len();
    net.advance(Duration::from_secs(120));
    assert!(net.nodes[A].state(PC).is_none() && net.nodes[B].state(PC).is_none());
    assert!(net.nodes[C].ep.introductions_for_tests().is_empty());
    for i in [A, B] {
        assert!(net.nodes[i].notices.iter().any(|n| matches!(n, Notice::Ended { reason: EndReason::TimeLimit, .. })));
    }
    assert!(net.log[sent..].iter().all(|s| s.from == C), "no datagram from A or B on expiry");
    net.advance(DAY);
    assert_eq!(net.log.len(), sent, "and none from C afterwards");
    // An installed record survives any advance of the timer.
    let mut net = Net::three(false);
    net.run();
    let now = net.now;
    net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
    for _ in 0..30 {
        net.advance(DAY);
    }
    assert!(net.nodes[A].ep.pair(PB).is_some());
}

// =====================================================================
// Check 36

#[test]
fn check_07_36_persistence() {
    // Disabled: storage never holds an entry, and a restart ends every
    // introduction at that endpoint.
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    for i in [A, B, C] {
        assert!(net.nodes[i].disk.0.borrow().history.iter().all(|h| h.values().all(|s| s[0] != 0xa7)));
    }
    let now = net.now;
    net.node(A).restart(now);
    net.node(C).restart(now);
    assert!(net.nodes[A].state(PC).is_none());
    assert!(net.nodes[C].ep.introductions_for_tests().is_empty());

    // Enabled: the entry is written inside its pair's state, which the
    // storage must keep encrypted at rest, and nowhere else; it goes with
    // the pair.
    let own = [0x74u8; 32];
    let mut net = Net::three(true);
    net.node(A).ep.set_introduction_keys_for_tests(&[own]);
    net.introduce();
    net.accept(A);
    {
        let disk = net.nodes[A].disk.0.borrow();
        assert_eq!(disk.pairs[&PC][0], 0xa7);
        assert!(disk.pairs[&PC].windows(32).any(|w| w == own), "inside the pair state");
        assert!(disk.last.values().all(|l| l.len() <= 20), "only addresses in the other slot");
    }
    // Elapsed time: written at startup, and at least hourly.
    let before = net.nodes[A].disk.writes();
    let now = net.now;
    net.node(A).restart(now);
    assert!(net.nodes[A].disk.writes() > 0, "a write at startup");
    let _ = before;
    let writes = net.nodes[A].disk.writes();
    for _ in 0..3 {
        net.now += HOUR;
        let now = net.now;
        net.node(A).ep.tick(now);
        net.node(A).collect();
    }
    assert!(net.nodes[A].disk.writes() >= writes + 3, "hourly");
    assert!(net.node(A).ep.remove_pair(PC));
    assert!(!net.nodes[A].disk.0.borrow().pairs.contains_key(&PC));

    // Each restart adds an hour: an entry restarted 168 times is gone.
    let mut net = Net::three(true);
    net.introduce();
    let now = net.now;
    for i in 1..=168 {
        net.node(A).restart(now);
        assert_eq!(net.nodes[A].state(PC).is_some(), i < 168, "after {i} restarts");
    }
    // Restarted every 50 minutes: gone within 7 days of counted running time.
    let mut net = Net::three(true);
    net.introduce();
    let mut cycles = 0u32;
    while net.nodes[A].state(PC).is_some() {
        net.now += Duration::from_secs(50 * 60);
        let now = net.now;
        net.node(A).ep.tick(now);
        net.node(A).restart(now);
        cycles += 1;
        assert!(cycles < 200);
    }
    assert!(Duration::from_secs(50 * 60) * cycles <= TIME_LIMIT, "{cycles} cycles");

    // After a restart: each entry is reported; a first entry whose send is
    // pending gets no code; a recovered payload up is not released before
    // its code and role are given.
    let mut net = Net::three(true);
    net.introduce();
    net.accept(A);
    net.talk(C, A);
    net.offline(A);
    net.accept(B);
    net.node(A).online = true;
    while net.nodes[A].ep.pair(PC).unwrap().can_seal_data() {
        let _ = net.node(A).craft(PC, 0x01, b"x");
    }
    let now = net.now;
    for (packet, source) in std::mem::take(&mut net.node(A).inbox) {
        net.node(A).ep.receive(&packet, Some(source), now);
    }
    net.node(A).collect();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: false }));
    let _ = net.node(A).take_notices();
    net.node(A).restart(now);
    let notices = net.node(A).take_notices();
    assert!(matches!(notices.as_slice(), [Notice::Held { state: EntryState::Derived { code_given: false }, .. }]), "{notices:?}");

    let mut net = Net::three(true);
    net.run();
    let _ = net.node(A).take_notices();
    let now = net.now;
    net.node(A).restart(now);
    let notices = net.node(A).take_notices();
    assert!(
        matches!(
            notices.as_slice(),
            [Notice::Held { state: EntryState::Derived { code_given: true }, .. }, Notice::Code { role: Role::First, .. }]
        ),
        "{notices:?}"
    );
    assert!(net.nodes[A].outbox.is_empty(), "nothing released at the restart");
}

// =====================================================================
// Check 37

#[test]
fn check_07_37_hints_are_first_hand_and_kept_byte_for_byte() {
    let mut net = Net::three(false);
    net.introduce();
    let own = net.nodes[A].at;
    let offered = [
        Address::Udp4 { ip: [127, 0, 0, 1], port: 9 },
        Address::Udp4 { ip: [0, 1, 2, 3], port: 9 },
        Address::Udp4 { ip: [224, 0, 0, 1], port: 9 },
        own,
    ]
    .map(LocalAddress::established_locally);
    let handle = net.nodes[A].handle(PC);
    let now = net.now;
    assert!(net.node(A).ep.accept_introduction(handle, 0, &offered, now));
    net.settle();
    net.accept(B);
    let expected = encode_hints(&[LocalAddress::established_locally(own)], &LocalNetwork::new());
    let up = read_introduction_messages(&net).into_iter().find(|m| m.0 == A && m.2 == TYPE_PAYLOAD_UP).unwrap().3;
    assert_eq!(&up[8 + 36..], expected.as_slice(), "only the hint that passes spec 04 check 2");
    let now = net.now;
    net.node(B).compare(PC, Comparison::Match { as_peer: PA }, now).unwrap();
    assert_eq!(net.nodes[B].ep.pair(PA).unwrap().record().peer_hints(), &up[8 + 36..]);
}

// =====================================================================
// Check 38

#[test]
fn check_07_38_first_contact_follows_spec_04() {
    let mut net = Net::three(false);
    net.run();
    let now = net.now;
    net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now).unwrap();
    // B has not installed: nothing A sends opens there.
    let b_at = net.nodes[B].at;
    let sent = net.log.len();
    for _ in 0..40 {
        let now = net.now;
        net.node(A).ep.send(PB, b"hello", now);
        net.node(A).collect();
        net.settle();
        net.advance(Duration::from_secs(30));
    }
    let to_b: Vec<&Sent> = net.log[sent..].iter().filter(|s| s.from == A && s.to == b_at).collect();
    assert!(!to_b.is_empty());
    assert!(to_b.len() <= 3, "{} packets to the hint", to_b.len());
    assert!(to_b.iter().all(|s| s.packet.len() == 139), "message 1 only");
}

// =====================================================================
// Check 39

#[test]
fn check_07_39_duplicates_and_late_messages() {
    let mut net = Net::three(false);
    net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
    net.run();
    let states = [net.nodes[A].state(PC), net.nodes[B].state(PC)];
    let notices = [net.nodes[A].notices.len(), net.nodes[B].notices.len()];
    let sealed = [n(&net, C, PA), n(&net, C, PB), n(&net, A, PC), n(&net, B, PC)];
    // Every packet delivered a second time.
    for sent in net.log.clone() {
        let Some(to) = net.index_of(sent.to) else { continue };
        deliver(&mut net, sent.from, to, &sent.packet);
    }
    let _ = take_out(&mut net, A);
    let _ = take_out(&mut net, B);
    let _ = take_out(&mut net, C);
    assert_eq!([net.nodes[A].state(PC), net.nodes[B].state(PC)], states);
    assert_eq!([net.nodes[A].notices.len(), net.nodes[B].notices.len()], notices);
    assert_eq!([n(&net, C, PA), n(&net, C, PB), n(&net, A, PC), n(&net, B, PC)], sealed);
    // A commit or payload for an introduction that is gone causes nothing.
    let (_, payload) = fake_payload(20);
    let late = net.node(A).craft(PC, TYPE_COMMIT, &msg(&[0xa1; 8], &[3; 32]));
    deliver(&mut net, A, C, &late);
    let late = net.node(A).craft(PC, TYPE_PAYLOAD_UP, &msg(&[0xa1; 8], &payload));
    deliver(&mut net, A, C, &late);
    net.settle();
    assert_eq!((n(&net, C, PA), n(&net, C, PB)), (sealed[0], sealed[1]));
    let now = net.now;
    net.node(B).compare(PC, Comparison::NoMatch, now).unwrap();
    let late = net.node(C).craft(PB, TYPE_PAYLOAD_DOWN, &msg(&[0xb2; 8], &payload));
    deliver(&mut net, C, B, &late);
    assert!(net.nodes[B].state(PC).is_none());
    // An offer first delivered after its introducer ended the introduction
    // creates an entry.
    let mut net = Net::three(false);
    net.offline(A);
    net.introduce();
    assert!(net.node(C).ep.remove_pair(PB));
    assert!(net.nodes[C].ep.introductions_for_tests().is_empty());
    net.online(A);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Offered { accepted: false }));
}

// =====================================================================
// Check 40

#[test]
fn check_07_40_handles() {
    let mut net = Net::three(false);
    let mut handles = BTreeSet::new();
    for _ in 0..3 {
        net.run();
        let handle = net.nodes[A].handle(PC);
        assert!(handles.insert(handle), "a new handle for each entry");
        for notice in &net.nodes[A].notices {
            assert_eq!(notice.peer(), PC);
        }
        assert!(net.nodes[A].notices.iter().all(|n| n.handle() == handle));
        let now = net.now;
        // A result for an entry not yet derived, from the other side's
        // point of view, and inputs for a handle that is gone.
        assert_eq!(net.node(A).compare(PC, Comparison::NoMatch, now), Ok(true));
        assert!(!net.node(A).ep.accept_introduction(handle, 0, &[], now));
        assert!(!net.node(A).ep.refuse_introduction(handle, now));
        assert_eq!(net.node(A).ep.compare_introduction(handle, Comparison::Match { as_peer: PB }, now), Ok(false));
        assert!(net.nodes[A].ep.pair(PB).is_none());
        let bh = net.nodes[B].handle(PC);
        net.node(B).ep.refuse_introduction(bh, now);
        let _ = net.node(A).take_notices();
        let _ = net.node(B).take_notices();
    }
    // A comparison result for an entry that is not `derived`.
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    let handle = net.nodes[A].handle(PC);
    let now = net.now;
    assert_eq!(net.node(A).ep.compare_introduction(handle, Comparison::Match { as_peer: PB }, now), Ok(false));
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    // A result given after the entry reached its time limit.
    net.accept(B);
    let handle = net.nodes[A].handle(PC);
    let late = net.now + TIME_LIMIT;
    assert_eq!(net.node(A).ep.compare_introduction(handle, Comparison::Match { as_peer: PB }, late), Ok(false));
    assert!(net.nodes[A].ep.pair(PB).is_none() && net.nodes[A].state(PC).is_none());
}

// =====================================================================
// Check 41

#[test]
fn check_07_41_no_label_in_any_packet() {
    let mut net = Net::three(false);
    net.run();
    let labels: [&[u8]; 3] = [LABEL_INTRO_CODE.as_bytes(), b"mdp1 pair secret", b"mdp1 seal chain"];
    for (_, _, _, content) in read_introduction_messages(&net) {
        for label in labels {
            assert!(!content.windows(label.len()).any(|w| w == label));
        }
    }
    for sent in &net.log {
        for label in labels {
            assert!(!sent.packet.windows(label.len()).any(|w| w == label));
        }
    }
}

// =====================================================================
// Check 42

/// (By review.) What a test can add: every introduction message travelled
/// in a sealed datagram of an existing pair, to that pair's current
/// address, and none carries an address of the introducer's knowledge.
#[test]
fn check_07_42_sealed_on_existing_pairs_with_no_introducer_address() {
    let mut net = Net::three(false);
    let current = [
        (C, PA, net.nodes[C].ep.addresses(PA).unwrap().current()),
        (C, PB, net.nodes[C].ep.addresses(PB).unwrap().current()),
        (A, PC, net.nodes[A].ep.addresses(PC).unwrap().current()),
        (B, PC, net.nodes[B].ep.addresses(PC).unwrap().current()),
    ];
    net.run();
    let messages = read_introduction_messages(&net);
    assert_eq!(messages.len(), 7);
    for sent in &net.log {
        let Some(&(_, _, to)) = current.iter().find(|(i, p, _)| *i == sent.from && *p == sent.peer) else { continue };
        assert_eq!(Some(sent.to), to, "to the current address");
    }
    let c_entry = net.nodes[C].at.entry();
    for (from, _, typ, content) in &messages {
        let own_hint = net.nodes[*from].at.entry();
        assert!(!content.windows(c_entry.len()).any(|w| w == c_entry.as_slice()), "type {typ:#04x}");
        if *typ == TYPE_PAYLOAD_UP {
            assert!(content.windows(own_hint.len()).any(|w| w == own_hint.as_slice()), "first-hand hints");
        }
    }
}

// =====================================================================
// QA 07, pass 1: confirming tests

/// I1: an introduction in progress whose pair was stopped must not keep
/// `next_timer` in the past: its kept packet's round and its home's hourly
/// write never move on, and a caller that ticks at `next_timer` would spin
/// until the time limit.
#[test]
fn qa07_i1_a_stopped_pair_does_not_hold_next_timer_in_the_past() {
    let mut net = Net::three(true);
    net.introduce();
    net.offline(A);
    net.nodes[C].disk.0.borrow_mut().fail = true;
    net.now += HOUR;
    let now = net.now;
    net.node(C).ep.tick(now);
    net.node(C).collect();
    assert!(net.nodes[C].ep.is_stopped(PA), "the write failed and stopped the pair with A");
    net.nodes[C].disk.0.borrow_mut().fail = false;
    for _ in 0..3 {
        net.now += 3 * HOUR;
        let now = net.now;
        net.node(C).ep.tick(now);
        net.node(C).collect();
    }
    let next = net.nodes[C].ep.next_timer().expect("a timer");
    assert!(next > net.now, "next_timer {next:?} is not after now {:?}: tick changes nothing", net.now);
}

/// I2: a message of this file that opens after its entry's time limit,
/// before a tick removed the entry, is not handled against it: the second
/// endpoint gives no code for an entry already past its 7 days.
#[test]
fn qa07_i2_a_payload_down_after_the_time_limit_gives_no_code() {
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    net.offline(A);
    net.accept(B);
    assert_eq!(net.nodes[B].state(PC), Some(EntryState::Answered));
    net.offline(B);
    net.online(A);
    assert_eq!(net.nodes[A].codes().len(), 1);
    // B has the payload down waiting, and was not ticked for 7 days.
    net.now += TIME_LIMIT + Duration::from_secs(60);
    net.online(B);
    assert!(net.nodes[B].state(PC).is_none());
    assert!(net.nodes[B].codes().is_empty(), "a code after the time limit: {:?}", net.nodes[B].notices);
}

/// I2 (offer side): a new offer that opens after the old entry's time
/// limit, before a tick removed it, creates an entry.
#[test]
fn qa07_i2_an_offer_after_the_time_limit_creates_an_entry() {
    let mut net = Net::three(false);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[1; 8]);
    deliver(&mut net, C, A, &offer);
    let first = net.nodes[A].handle(PC);
    net.now += TIME_LIMIT + Duration::from_secs(60);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[2; 8]);
    deliver(&mut net, C, A, &offer);
    let now = net.now;
    net.node(A).ep.tick(now);
    net.node(A).collect();
    let entry = net.nodes[A].ep.introduction_entry(PC);
    assert!(entry.is_some_and(|e| e.0 != first), "the second offer was dropped: {entry:?}");
}

/// I3: no comparison result is taken for an entry whose code was never
/// given to the application (the write after derivation failed).
#[test]
fn qa07_i3_no_result_for_a_code_never_given() {
    let mut net = Net::three(true);
    net.introduce();
    net.accept(A);
    net.offline(A);
    net.accept(B);
    net.offline(B);
    net.online(A);
    let inbox = std::mem::take(&mut net.node(B).inbox);
    net.node(B).online = true;
    let now = net.now;
    for (packet, source) in inbox {
        net.nodes[B].disk.0.borrow_mut().fail_after = Some(1);
        net.node(B).ep.receive(&packet, Some(source), now);
        net.node(B).collect();
        if net.nodes[B].ep.is_stopped(PC) {
            break;
        }
    }
    net.nodes[B].disk.0.borrow_mut().fail_after = None;
    assert!(net.nodes[B].ep.is_stopped(PC), "the write after the derivation failed");
    assert!(net.nodes[B].codes().is_empty(), "no code was given");
    let handle = net.nodes[B].handle(PC);
    let r = net.node(B).ep.compare_introduction(handle, Comparison::Match { as_peer: PA }, now);
    assert_eq!(r, Ok(false), "a result for a code never given installs nothing");
    assert!(net.nodes[B].ep.pair(PA).is_none());
}

/// Reading "no session and a current address" in the introduction.rs
/// docs: a message that can be sealed and sent now is sealed and sent, and
/// does not also count as something to send: no handshake starts.
#[test]
fn qa07_reading_a_message_that_can_be_sent_starts_no_handshake() {
    let mut net = Net::three(false);
    net.advance(HOUR + Duration::from_secs(5));
    assert!(!net.nodes[C].ep.pair(PA).unwrap().has_session(), "no session");
    assert!(net.nodes[C].ep.addresses(PA).unwrap().current().is_some(), "a current address");
    let before = n(&net, C, PA);
    let now = net.now;
    net.node(C).ep.introduce_v1(PA, PB, now).unwrap();
    let out = take_out(&mut net, C);
    let sizes: Vec<usize> = out.iter().map(|t| t.packet.len()).collect();
    assert_eq!(sizes, vec![139], "only the offer, sealed to the current address");
    assert_eq!(n(&net, C, PA), before + 1, "one counter: the offer, and no message 1");
}

/// Kills M58: the first endpoint's code is given only once the write that
/// seals its payload up has succeeded. Here that write fails: no code.
#[test]
fn qa07_gap_no_code_when_the_sealing_write_fails() {
    let mut net = Net::three(true);
    net.introduce();
    net.accept(A);
    net.talk(C, A);
    net.offline(A);
    net.accept(B);
    net.node(A).online = true;
    net.node(A).ep.addresses_mut_for_tests(PC).unwrap().lapse_current();
    let now = net.now;
    for (packet, source) in std::mem::take(&mut net.node(A).inbox) {
        net.node(A).ep.receive(&packet, Some(source), now);
    }
    net.node(A).collect();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: false }));
    let sealed = n(&net, A, PC);
    // Every later write of A fails; the destination comes back.
    net.nodes[A].disk.0.borrow_mut().fail = true;
    net.settle();
    assert!(n(&net, A, PC) <= sealed + 1);
    assert!(net.nodes[A].codes().is_empty(), "a code without the write that seals the payload up: {:?}", net.nodes[A].notices);
}

/// Kills M13: the version rule of the derivation. A payload down with
/// version_max 0 faults; one with version_max 2 derives version 1.
#[test]
fn qa07_gap_the_version_rule() {
    for (version_max, expect) in [(0u8, EntryState::Spent), (2, EntryState::Derived { code_given: true })] {
        let mut net = Net::three(false);
        net.introduce();
        net.accept(A);
        let id = entry_id(&net, A, PC);
        let (_, mut payload) = fake_payload(21);
        payload[0] = version_max;
        let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &payload));
        deliver(&mut net, C, A, &packet);
        net.settle();
        assert_eq!(net.nodes[A].state(PC), Some(expect), "version_max {version_max}");
    }
}

/// Kills M91: a final retry ends at the introduction's time limit, counted
/// from the start, not from completion.
#[test]
fn qa07_gap_the_final_retry_ends_seven_days_after_the_start() {
    let mut net = Net::three(false);
    let start = net.now;
    net.introduce();
    net.advance(3 * 24 * HOUR);
    net.accept(A);
    net.accept(B);
    assert_eq!(net.nodes[C].ep.final_retries_for_tests(PB).len(), 1);
    while net.now < start + TIME_LIMIT + Duration::from_secs(60) {
        net.advance(HOUR);
    }
    assert!(net.nodes[C].ep.final_retries_for_tests(PB).is_empty(), "the final retry outlived the introduction's 7 days");
}

/// Kills M90: the introducer resends a packet of an introduction in
/// progress, unchanged, and stops once the next message opens.
#[test]
fn qa07_gap_the_introducer_resends_its_offer_until_the_commit() {
    let mut net = Net::three(false);
    net.offline(A);
    net.introduce();
    let start = net.now;
    let sends = sends_until(&mut net, C, A, start + Duration::from_secs(300));
    assert!(sends.len() >= 4, "{} sends of the offer", sends.len());
    check_schedule(&sends, "offer");
    net.online(A);
    net.accept(A);
    let now = net.now;
    let later = sends_until(&mut net, C, A, now + Duration::from_secs(3000));
    assert!(later.iter().all(|s| s.1 != sends[0].1), "the offer is resent after the commit opened");
}

/// Kills M61: a kept packet is resent only to the current address.
#[test]
fn qa07_gap_no_resend_without_a_current_address() {
    let mut net = Net::three(false);
    net.introduce();
    net.offline(C);
    net.accept(A);
    let commit = net.log.iter().rev().find(|s| s.from == A).unwrap().packet.clone();
    net.node(A).ep.addresses_mut_for_tests(PC).unwrap().lapse_current();
    let mut out = Vec::new();
    for _ in 0..60 {
        net.now += Duration::from_secs(10);
        let now = net.now;
        net.node(A).ep.tick(now);
        out.extend(take_out(&mut net, A));
    }
    assert!(out.iter().all(|t| t.packet != commit), "the commit was resent with no current address");
}

/// Kills M17: the second endpoint's payload up stops being resent once the
/// payload down opens; the first endpoint's commit stops at a fault.
#[test]
fn qa07_gap_resending_stops_when_the_payload_down_opens() {
    let mut net = Net::three(false);
    net.run();
    net.offline(C);
    let now = net.now;
    assert!(sends_until(&mut net, B, C, now + Duration::from_secs(600)).is_empty(), "B still resends its payload up");
    let mut net = Net::three(false);
    entry_at(&mut net, "spent");
    net.offline(C);
    let now = net.now;
    assert!(sends_until(&mut net, A, C, now + Duration::from_secs(600)).is_empty(), "a spent entry still resends its commit");
}

/// Kills M28: at step 3 the introducer takes B's payload up only with B's
/// leg id; with any other id nothing is sealed toward A.
#[test]
fn qa07_gap_step_3_needs_the_second_legs_id() {
    let mut net = Net::three(false);
    net.node(C).ep.set_introduction_ids_for_tests(&[[0xa1; 8], [0xb2; 8]]);
    net.introduce();
    let commit = net.node(A).craft(PC, TYPE_COMMIT, &msg(&[0xa1; 8], &[1; 32]));
    deliver(&mut net, A, C, &commit);
    net.settle();
    let toward_a = n(&net, C, PA);
    let (_, payload) = fake_payload(22);
    for id in [[0xa1u8; 8], [0x77; 8]] {
        let up = net.node(B).craft(PC, TYPE_PAYLOAD_UP, &msg(&id, &payload));
        deliver(&mut net, B, C, &up);
        net.settle();
        assert_eq!(n(&net, C, PA), toward_a, "a payload up from B with id {id:x?} was forwarded");
    }
}

/// Kills M30: the introducer stops resending its payload down to A once A's
/// payload up opens, also while step 4 still waits to be sealed.
#[test]
fn qa07_gap_the_down_to_a_stops_when_a_payload_up_opens() {
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    net.offline(A);
    net.accept(B);
    let down = net.nodes[A].inbox.last().expect("the payload down to A").0.clone();
    net.offline(B);
    net.node(C).ep.addresses_mut_for_tests(PB).unwrap().lapse_current();
    net.online(A);
    assert_eq!(net.nodes[A].codes().len(), 1);
    let now = net.now;
    let later = sends_until(&mut net, C, A, now + Duration::from_secs(600));
    assert!(later.iter().all(|s| s.1 != down), "the payload down to A is still resent");
}

/// Kills M39: the first resend comes at least 1 second after the first send
/// (check 30 tests the gaps between resends only).
#[test]
fn qa07_gap_the_first_resend_waits_a_second() {
    let mut net = Net::three(false);
    net.introduce();
    net.offline(C);
    let first = net.now;
    net.accept(A);
    let sends = sends_until(&mut net, A, C, first + Duration::from_secs(60));
    assert!(!sends.is_empty());
    assert!(sends[0].0 >= first + Duration::from_secs(1), "first resend {:?} after the first send", sends[0].0 - first);
}

/// Kills M48 and M49: the introducer's introduction in progress and its
/// final retry keep their elapsed time across a restart (plus the hour).
#[test]
fn qa07_gap_the_introducer_keeps_elapsed_time_across_a_restart() {
    // An introduction in progress.
    let mut net = Net::three(true);
    net.offline(A);
    net.introduce();
    net.advance(6 * DAY);
    let now = net.now;
    net.node(C).restart(now);
    assert_eq!(net.nodes[C].ep.introductions_for_tests().len(), 1);
    net.advance(23 * HOUR + Duration::from_secs(60));
    assert!(net.nodes[C].ep.introductions_for_tests().is_empty(), "6 days + the restart's hour + 23 hours");
    // A final retry.
    let mut net = Net::three(true);
    net.run();
    assert_eq!(net.nodes[C].ep.final_retries_for_tests(PB).len(), 1);
    net.offline(B);
    net.advance(6 * DAY);
    let now = net.now;
    net.node(C).restart(now);
    assert_eq!(net.nodes[C].ep.final_retries_for_tests(PB).len(), 1);
    net.advance(23 * HOUR + Duration::from_secs(60));
    assert!(net.nodes[C].ep.final_retries_for_tests(PB).is_empty(), "6 days + the restart's hour + 23 hours");
}

/// Kills M51: a payload down whose id is not the entry's changes nothing.
#[test]
fn qa07_gap_a_payload_down_with_another_id_is_ignored() {
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    let id = entry_id(&net, A, PC);
    let mut other = id;
    other[0] ^= 1;
    let (_, payload) = fake_payload(23);
    let sealed = n(&net, A, PC);
    let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&other, &payload));
    deliver(&mut net, C, A, &packet);
    net.settle();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    assert_eq!(n(&net, A, PC), sealed);
}

/// Kills M52 and M53: the second endpoint's code, and a fault's notice, are
/// given only after the write that commits them; here that write fails.
#[test]
fn qa07_gap_no_notice_when_the_committing_write_fails() {
    // The second endpoint's derivation.
    let mut net = Net::three(true);
    net.introduce();
    net.accept(A);
    net.offline(A);
    net.accept(B);
    net.offline(B);
    net.online(A);
    let inbox = std::mem::take(&mut net.node(B).inbox);
    net.node(B).online = true;
    let now = net.now;
    for (packet, source) in inbox {
        net.nodes[B].disk.0.borrow_mut().fail_after = Some(1);
        net.node(B).ep.receive(&packet, Some(source), now);
        net.node(B).collect();
        if net.nodes[B].ep.is_stopped(PC) {
            break;
        }
    }
    assert!(net.nodes[B].ep.is_stopped(PC));
    assert!(net.nodes[B].codes().is_empty(), "a code before its write: {:?}", net.nodes[B].notices);
    // A fault at the first endpoint.
    let mut net = Net::three(true);
    net.introduce();
    net.accept(A);
    let id = entry_id(&net, A, PC);
    let (_, mut bad) = fake_payload(24);
    bad[33] |= 0x80;
    let packet = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &bad));
    net.nodes[A].disk.0.borrow_mut().fail_after = Some(1);
    deliver(&mut net, C, A, &packet);
    assert!(net.nodes[A].ep.is_stopped(PC));
    assert!(!net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Spent { .. })), "a fault told before its write");
}

/// Kills M59: with no data credit nothing is generated for a waiting
/// acceptance: the key drawn once credit returns is the first one drawn.
#[test]
fn qa07_gap_no_key_is_drawn_while_an_acceptance_waits_for_credit() {
    let own = [0x75u8; 32];
    let mut net = Net::three(false);
    net.node(A).ep.set_introduction_keys_for_tests(&[own]);
    net.introduce();
    let mut crafted = Vec::new();
    while net.nodes[A].ep.pair(PC).unwrap().can_seal_data() {
        crafted.push(net.node(A).craft(PC, 0x01, b"x"));
    }
    let now = net.now;
    assert!(net.node(A).accept(PC, now));
    let _ = take_out(&mut net, A);
    for _ in 0..5 {
        net.advance(Duration::from_secs(1));
    }
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Offered { accepted: true }));
    net.capture = Some(C);
    for packet in &crafted {
        deliver(&mut net, A, C, packet);
    }
    net.capture = None;
    net.settle();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    let hints = encode_hints(&[LocalAddress::established_locally(net.nodes[A].at)], &LocalNetwork::new());
    let payload = intro::payload_for_tests(own, 0, &hints);
    let commit = read_introduction_messages(&net).into_iter().find(|m| m.0 == A && m.2 == TYPE_COMMIT).unwrap().3;
    assert_eq!(commit, msg(&entry_id(&net, A, PC), &blake2s(&payload)), "a key was drawn and thrown away while waiting");
}

/// Kills M66: an introduction in progress with the second peer blocks a new
/// one in which that peer is second and the first is a third peer.
#[test]
fn qa07_gap_one_in_progress_per_peer_as_second_too() {
    let mut net = Net::three(false);
    net.nodes.push(Node::new(v4(4, 4004), options(false)));
    net.pair(C, 3);
    net.talk(C, 3);
    net.introduce();
    let now = net.now;
    assert_eq!(net.node(C).ep.introduce_v1(PeerId(3), PB, now), Err(IntroduceError::InProgress));
    assert_eq!(net.nodes[C].ep.introductions_for_tests().len(), 1);
}

/// Kills M68: "match" under a handle in use is refused and changes nothing.
#[test]
fn qa07_gap_match_under_a_handle_in_use_changes_nothing() {
    let mut net = Net::three(false);
    net.run();
    let now = net.now;
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PC }, now), Err(AddError::Exists));
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: true }));
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true));
}

/// The introducer's introduction is never stored with both of its pairs at
/// once (confirmation 1, C2): before a forward is sealed on one pair, the
/// copy stored with the other is erased by a write of its own. (Pass 1's
/// version of this test, for mutant M72, looked for a state with a copy in
/// both pairs and checked that the newer one won; no such state is written
/// now.) C is offered nothing, so a pair state of C carries spec 07's
/// section (first byte 0xa7) only for an introduction or a final retry.
#[test]
fn qa07_gap_never_two_stored_copies() {
    let mut net = Net::three(true);
    net.run();
    assert_eq!(net.nodes[C].ep.final_retries_for_tests(PB).len(), 1);
    let history = net.nodes[C].disk.0.borrow().history.clone();
    let wrapped = |s: &BTreeMap<PeerId, Vec<u8>>, p: PeerId| s.get(&p).is_some_and(|x| x[0] == 0xa7);
    assert!(history.iter().any(|s| wrapped(s, PA)) && history.iter().any(|s| wrapped(s, PB)));
    assert!(
        !history.iter().any(|s| wrapped(s, PA) && wrapped(s, PB)),
        "a stored state with the introduction (or a final retry) in both pairs"
    );
}

/// Kills M83: MAX_WAITING undrained notices bound what waits, as events and packets do.
#[test]
fn qa07_gap_undrained_notices_bound_what_waits() {
    let mut net = Net::three(false);
    let (a_at, c_at) = (net.nodes[A].at, net.nodes[C].at);
    for round in 0..128u32 {
        let offer = net.node(C).craft(PA, TYPE_OFFER, &round.to_be_bytes().repeat(2));
        let now = net.now;
        net.nodes[A].ep.receive(&offer, Some(c_at), now);
        net.now += TIME_LIMIT + Duration::from_secs(1);
        let now = net.now;
        net.nodes[A].ep.tick(now);
        // Packets and events are taken out and carried; notices are not.
        while net.nodes[A].ep.poll_event().is_some() {}
        while let Some(t) = net.nodes[A].ep.poll_transmit() {
            if t.to == c_at {
                net.nodes[C].ep.receive(&t.packet, Some(a_at), now);
            }
        }
        net.nodes[C].collect();
        net.nodes[C].outbox.clear();
    }
    let before = net.nodes[A].ep.table_stats_for_tests().lookups;
    let packet = net.node(C).craft(PA, 0x01, b"x");
    let now = net.now;
    net.nodes[A].ep.receive(&packet, Some(c_at), now);
    assert_eq!(net.nodes[A].ep.table_stats_for_tests().lookups, before, "MAX_WAITING notices: the packet is dropped before the table");
}

/// Kills M85: the application is told that an offer arrived, on which pair.
#[test]
fn qa07_gap_an_offer_is_notified() {
    let mut net = Net::three(false);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Offered { peer, handle: h } if *peer == PC && *h == handle)));
}

/// Kills M87: an acceptance with a reserved capability bit is refused.
#[test]
fn qa07_gap_reserved_capability_bits_are_refused() {
    let mut net = Net::three(false);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    let now = net.now;
    assert!(!net.node(A).ep.accept_introduction(handle, 0x80, &[], now));
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Offered { accepted: false }));
}

/// Kills M88: a caller that ticks only at `next_timer` sees the entry
/// removed at its time limit.
#[test]
fn qa07_gap_next_timer_brings_the_time_limit() {
    let mut net = Net::three(false);
    let start = net.now;
    net.introduce();
    net.offline(C);
    let _ = sends_until(&mut net, A, C, start + TIME_LIMIT + Duration::from_secs(1));
    assert!(net.nodes[A].state(PC).is_none(), "the entry outlived its time limit for a next_timer-driven caller");
}

/// Kills M94: a commit for A's own introduction is acted on although the
/// same pair holds an entry offered by that peer (check 8's setting).
#[test]
fn qa07_gap_a_commit_is_taken_while_the_pair_holds_an_entry() {
    let mut net = Net::three(false);
    net.pair(A, B);
    net.talk(A, B);
    let now = net.now;
    net.node(A).ep.introduce_v1(PC, PB, now).unwrap();
    net.node(C).ep.introduce_v1(PA, PB, now).unwrap();
    net.settle();
    assert!(net.nodes[A].state(PC).is_some(), "A holds C's entry");
    let toward_b = n(&net, A, PB);
    net.accept_from(C, PA);
    assert_eq!(n(&net, A, PB), toward_b + 1, "A's step 2 toward B was sealed");
}

/// Kills M95: a refusal given after the time limit finds no entry; the
/// application was told the entry ended.
#[test]
fn qa07_gap_a_refusal_after_the_time_limit_is_ignored() {
    let mut net = Net::three(false);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    let late = net.now + TIME_LIMIT;
    assert!(!net.node(A).ep.refuse_introduction(handle, late));
    net.node(A).collect();
    assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Ended { reason: EndReason::TimeLimit, .. })));
}

/// Kills M97: at the datagram layer an introduction type is refused at
/// n = a + W, like data (the endpoint's own credit test hides this).
#[test]
fn qa07_gap_the_datagram_layer_keeps_introductions_out_of_the_upper_window() {
    let v = vector();
    let (pf, ps) = (hex(&v, "first_payload"), hex(&v, "second_payload"));
    let mut candidate = intro::candidate_for_tests(key(&v, "first_private"), &pf, &ps, Role::First).unwrap();
    let mut chains = SealedState::from_pair_for_tests(&mut candidate).unwrap();
    let mut sealed = 0;
    while let Ok(pending) = chains.seal(Outgoing::Data(b"x"), 0) {
        pending.persisted(&chains.to_bytes()).unwrap();
        sealed += 1;
    }
    assert!(sealed > 0);
    assert!(chains.seal(Outgoing::Introduction(TYPE_OFFER, &[0; 8]), 0).is_err());
}

// =====================================================================
// QA 07, pass 2 (review): confirming tests

/// R1: when the write that erases the introducer's copy at the first pair
/// fails before step 4, step 4 is not sealed in that run, since the copy
/// is still stored there; a restart finds the copy and seals step 4 once.
#[test]
fn qa07_r1_a_failed_erasing_write_never_lets_step_4_be_sealed_twice() {
    let mut net = Net::three(true);
    net.introduce();
    net.accept(A);
    net.offline(A);
    net.accept(B);
    // C can send nothing when A's payload up arrives: step 4 waits.
    net.nodes[C].ep.set_bearers(Bearers::NONE);
    net.online(A);
    assert_eq!(net.nodes[A].codes().len(), 1);
    // C holds step 4, stored with its pair with A. Every later write of
    // the pair with A fails; then the bearer comes back.
    assert!(net.nodes[C].ep.final_retries_for_tests(PB).is_empty());
    net.nodes[C].disk.0.borrow_mut().fail_peer = Some((PA, 0));
    let now = net.now;
    net.nodes[C].ep.tick(now);
    net.nodes[C].ep.set_bearers(Bearers::ALL);
    for _ in 0..5 {
        net.advance(Duration::from_secs(2));
    }
    assert!(net.nodes[C].ep.is_stopped(PA), "the erasing write failed");
    assert!(net.nodes[C].ep.final_retries_for_tests(PB).is_empty(), "step 4 sealed while its copy is still stored with A");
    assert!(net.nodes[B].codes().is_empty());
    net.nodes[C].disk.0.borrow_mut().fail_peer = None;
    let now = net.now;
    net.node(C).restart(now);
    net.settle();
    net.advance(Duration::from_secs(2));
    assert_eq!(net.nodes[C].ep.final_retries_for_tests(PB).len(), 1);
    assert_eq!(net.nodes[B].codes().len(), 1);
}

/// R2: an endpoint introduced to itself holds two candidates with one
/// secret and opposite sides. After a match of one and a restart, the
/// other entry is still live with its code: it is not the remnant of a
/// crash.
#[test]
fn qa07_r2_a_self_introduction_keeps_the_other_entry_across_a_restart() {
    let mut net = Net::three(true);
    // A second pair between C and A: C calls it 5, A calls it 6.
    let (p5, p6) = (PeerId(5), PeerId(6));
    let hints = |node: &Node| encode_hints(&[LocalAddress::established_locally(node.at)], &LocalNetwork::new());
    let mut cc = Ceremony::start_v1(0, &hints(&net.nodes[C])).unwrap();
    let mut ca = Ceremony::start_v1(0, &hints(&net.nodes[A])).unwrap();
    let (pc, pa) = (cc.payload().unwrap().to_vec(), ca.payload().unwrap().to_vec());
    let (rc, ra) = (cc.complete(&pa).unwrap(), ca.complete(&pc).unwrap());
    let now = net.now;
    net.nodes[C].ep.add_pair(p5, rc, now).unwrap();
    net.nodes[A].ep.add_pair(p6, ra, now).unwrap();
    net.nodes[C].ep.send(p5, b"hello", now);
    net.node(C).collect();
    net.settle();
    assert_eq!(net.nodes[C].ep.pair(p5).unwrap().record().state(), State::Confirmed);
    let now = net.now;
    net.nodes[C].ep.introduce_v1(PA, p5, now).unwrap();
    net.node(C).collect();
    net.settle();
    net.accept_from(A, PC);
    net.accept_from(A, p6);
    assert_eq!(net.nodes[A].codes().len(), 2, "{:?}", net.nodes[A].notices);
    let now = net.now;
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PeerId(9) }, now), Ok(true));
    net.node(A).take_notices();
    net.node(A).restart(now);
    assert!(matches!(net.nodes[A].state(p6), Some(EntryState::Derived { code_given: true })), "the other entry was removed");
    assert_eq!(net.nodes[A].codes().len(), 1, "its code is given again after the restart");
}

/// R3: when the new pair is stored but the entry's removal cannot be, the
/// new pair is not usable: it is removed again and the result is an
/// error. After a restart the entry is there with its candidate, and a
/// match installs the pair once.
#[test]
fn qa07_r3_a_failed_removal_write_leaves_no_usable_pair() {
    let mut net = Net::three(true);
    net.run();
    net.nodes[A].disk.0.borrow_mut().fail_peer = Some((PC, 0));
    let now = net.now;
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Err(AddError::Storage));
    assert!(net.nodes[A].ep.pair(PB).is_none(), "the new pair is usable without the entry's removal");
    assert!(!net.nodes[A].disk.0.borrow().pairs.contains_key(&PB));
    net.nodes[A].disk.0.borrow_mut().fail_peer = None;
    net.node(A).restart(now);
    assert!(matches!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: true })));
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true));
    assert_eq!(net.nodes[A].ep.pair(PB).unwrap().record().state(), State::Unconfirmed);
}

/// R5: a packet on another pair, arriving after an entry's time limit and
/// before any tick removed it, seals nothing for that entry: the entry's
/// own time limit is applied before anything waiting on its pair is
/// sealed.
#[test]
fn qa07_r5_another_pairs_packet_seals_nothing_for_an_expired_entry() {
    let mut net = Net::three(false);
    net.pair(A, B);
    net.talk(A, B);
    let started = net.now;
    net.introduce();
    net.accept(A);
    net.offline(A);
    net.accept(B);
    // A takes the payload down with no bearer up: its payload up waits.
    net.nodes[A].ep.set_bearers(Bearers::NONE);
    net.node(A).online = true;
    let now = net.now;
    for (packet, source) in std::mem::take(&mut net.node(A).inbox) {
        net.nodes[A].ep.receive(&packet, Some(source), now);
    }
    net.node(A).collect();
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: false }));
    // Ten seconds later A introduces C to B: its offer to C waits too.
    net.now += Duration::from_secs(10);
    let now = net.now;
    net.nodes[A].ep.introduce_v1(PC, PB, now).unwrap();
    net.node(A).collect();
    // Past the entry's 7 days, with no tick at A, the bearer comes back
    // and a packet opens on A's pair with B.
    net.now = started + TIME_LIMIT + Duration::from_secs(1);
    net.nodes[A].ep.set_bearers(Bearers::ALL);
    let packet = net.node(B).craft(PA, 0x01, b"x");
    deliver(&mut net, B, A, &packet);
    assert!(net.nodes[A].codes().is_empty(), "a code for an entry past its time limit: {:?}", net.nodes[A].notices);
    assert!(net.nodes[A].state(PC).is_none());
    assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Ended { reason: EndReason::TimeLimit, .. })));
}

/// R6: an entry that a restart's added hour takes past its time limit is
/// reported as ended, and neither as held nor with its code.
#[test]
fn qa07_r6_an_entry_past_its_limit_at_a_restart_is_reported_ended_not_held() {
    let mut net = Net::three(true);
    net.run();
    assert_eq!(net.nodes[A].codes().len(), 1);
    net.advance(167 * HOUR);
    assert!(net.nodes[A].state(PC).is_some(), "not yet at its limit");
    net.node(A).take_notices();
    let now = net.now;
    net.node(A).restart(now);
    let notices = net.node(A).take_notices();
    assert!(!notices.iter().any(|n| matches!(n, Notice::Held { .. } | Notice::Code { .. })), "{notices:?}");
    assert!(notices.iter().any(|n| matches!(n, Notice::Ended { reason: EndReason::TimeLimit, .. })), "{notices:?}");
    assert!(net.nodes[A].state(PC).is_none());
}

/// R7: the debts are tested after the content is acted on. A payload down
/// that brings the sealed debt to its threshold, at a first endpoint with
/// one data counter left, is answered by the payload up, which carries the
/// acknowledgement; no bare acknowledgement takes that counter first.
#[test]
fn qa07_r7_the_payload_up_carries_the_acknowledgement_that_was_due() {
    let mut net = Net::three(false);
    net.introduce();
    net.accept(A);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Committed));
    let id = entry_id(&net, A, PC);
    // A seals until one data counter is left; none of these reach C.
    loop {
        let pair = net.nodes[A].ep.pair(PC).unwrap();
        if pair.next_counter() + 1 == pair.acknowledged() + W {
            break;
        }
        net.node(A).craft(PC, 0x01, b"x");
    }
    // C's datagrams bring A's sealed debt to one below the threshold.
    while u64::from(net.nodes[A].ep.pair(PC).unwrap().sealed_debt()) + 1 < W / 2 {
        let packet = net.node(C).craft(PA, 0x01, b"y");
        deliver(&mut net, C, A, &packet);
        let _ = take_out(&mut net, A);
    }
    let (_, payload) = fake_payload(31);
    let down = net.node(C).craft(PA, TYPE_PAYLOAD_DOWN, &msg(&id, &payload));
    deliver(&mut net, C, A, &down);
    let out = take_out(&mut net, A);
    assert_eq!(net.nodes[A].state(PC), Some(EntryState::Derived { code_given: true }), "the payload up was sealed");
    assert_eq!(net.nodes[A].codes().len(), 1);
    assert_eq!(net.nodes[A].ep.pair(PC).unwrap().sealed_debt(), 0, "and it carried the acknowledgement");
    assert_eq!(out.len(), 1, "one packet, the payload up: {:?}", out.iter().map(|t| t.packet.len()).collect::<Vec<_>>());
}

/// R8: an input given after the time limit, before a tick removed the
/// entry, applies the limit and stores the removal, though the input
/// itself no longer applies.
#[test]
fn qa07_r8_an_input_after_the_time_limit_stores_the_removal() {
    let mut net = Net::three(true);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    net.now += TIME_LIMIT + DAY;
    let now = net.now;
    assert!(!net.node(A).ep.refuse_introduction(handle, now));
    net.node(A).restart(now);
    assert!(net.nodes[A].state(PC).is_none(), "the removal at the time limit was not stored");
}

/// R9: a change of an entry that could not be stored is not reported: no
/// notice of an offer whose entry was not stored, no success for a refusal
/// whose removal was not stored, and no input taken on a stopped pair.
#[test]
fn qa07_r9_no_notice_or_success_for_a_change_that_was_not_stored() {
    let mut net = Net::three(true);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[1; 8]);
    // The receipt is stored; the write of the new entry fails.
    net.nodes[A].disk.0.borrow_mut().fail_after = Some(1);
    deliver(&mut net, C, A, &offer);
    assert!(net.nodes[A].ep.is_stopped(PC));
    assert!(!net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Offered { .. })), "{:?}", net.nodes[A].notices);
    let handle = net.nodes[A].handle(PC);
    let now = net.now;
    assert!(!net.node(A).ep.accept_introduction(handle, 0, &[], now), "an input on a stopped pair");
    assert!(!net.node(A).ep.refuse_introduction(handle, now), "an input on a stopped pair");

    let mut net = Net::three(true);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    net.nodes[A].disk.0.borrow_mut().fail_after = Some(0);
    let now = net.now;
    assert!(!net.node(A).ep.refuse_introduction(handle, now), "a refusal whose removal was not stored");
    assert!(net.nodes[A].ep.is_stopped(PC));
}

/// R10: when the write of an introducer's step fails, nothing is forwarded
/// on the other leg on the strength of that step, then or later.
#[test]
fn qa07_r10_nothing_is_forwarded_on_a_transition_that_was_not_stored() {
    let mut net = Net::three(true);
    net.introduce();
    // The commit's receipt at C is stored; the write of the step after it
    // fails.
    net.nodes[C].disk.0.borrow_mut().fail_peer = Some((PA, 1));
    net.accept(A);
    assert!(net.nodes[C].ep.is_stopped(PA));
    net.advance(Duration::from_secs(5));
    assert!(net.nodes[B].state(PC).is_none(), "the offer was forwarded to B");
}

/// R11: a handle restored in this run is not given to a new entry, even
/// once its entry is gone and the counter comes round to it.
#[test]
fn qa07_r11_a_restored_handle_is_not_given_to_a_new_entry() {
    let mut net = Net::three(true);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    let now = net.now;
    net.node(A).restart(now);
    assert_eq!(net.nodes[A].handle(PC), handle);
    assert!(net.node(A).ep.refuse_introduction(handle, now));
    net.node(A).ep.set_next_handle_for_tests(handle.0);
    let offer = net.node(C).craft(PA, TYPE_OFFER, &[9; 8]);
    deliver(&mut net, C, A, &offer);
    assert_ne!(net.nodes[A].handle(PC), handle, "a handle of this run given to a second entry");
}

// =====================================================================
// QA 07, confirmation 1 (review): confirming tests

/// The pair states of `disk`, in a new storage whose writes of `peer` fail.
fn failing_copy(pairs: BTreeMap<PeerId, Vec<u8>>, peer: PeerId) -> Mem {
    let disk = Mem::default();
    disk.0.borrow_mut().pairs = pairs;
    disk.0.borrow_mut().fail_peer = Some((peer, 0));
    disk
}

/// C1: a start that finds the remnant of a match (the new pair stored, the
/// entry not yet removed) stores the remnant's removal before it runs; if
/// that write fails, the endpoint does not start.
#[test]
fn qa07_c1_a_start_whose_remnant_removal_fails_does_not_start() {
    let mut net = Net::three(true);
    net.run();
    let now = net.now;
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true));
    // The state between the two writes of the match.
    let history = net.nodes[A].disk.0.borrow().history.clone();
    let between = history.iter().find(|s| s.contains_key(&PB)).expect("the new pair's write").clone();
    let ok = Mem::default();
    ok.0.borrow_mut().pairs = between.clone();
    let (mut ep, refused) = Endpoint::start(ok, options(true), now).unwrap();
        ep.set_allow_legacy_v1_introductions(true);
    assert!(refused.is_empty());
    assert!(ep.introduction_entry(PC).is_none() && ep.pair(PB).is_some(), "the remnant is removed");
    assert!(Endpoint::start(failing_copy(between, PC), options(true), now).is_err(), "started with the remnant stored");
}

/// C2: before a forward is sealed on one pair, the copy of the
/// introduction stored with the other pair is erased; if that write fails,
/// the forward is not sealed. A restart finds the copy and seals it once.
#[test]
fn qa07_c2_a_failed_erasing_write_stops_a_forward_before_it_is_sealed() {
    let mut net = Net::three(true);
    net.introduce();
    // At C: the commit's receipt and the step it brings are stored with A
    // (two writes); the third write of that pair, the erasure before the
    // offer to B, fails.
    net.nodes[C].disk.0.borrow_mut().fail_peer = Some((PA, 2));
    net.accept(A);
    assert!(net.nodes[C].ep.is_stopped(PA));
    assert!(net.nodes[B].state(PC).is_none(), "the offer was sealed though the copy at A could not be erased");
    net.nodes[C].disk.0.borrow_mut().fail_peer = None;
    let now = net.now;
    net.node(C).restart(now);
    net.settle();
    net.advance(Duration::from_secs(2));
    assert!(net.nodes[B].state(PC).is_some(), "the restart seals the offer");
}

/// C4: an introduction halted by a stopped leg stops resending a packet
/// once the message that answers it opens, though it forwards nothing.
#[test]
fn qa07_c4_a_halted_introduction_stops_resending_when_the_answer_opens() {
    let mut net = Net::three(true);
    net.introduce();
    net.offline(B);
    net.accept(A);
    let offer = net.nodes[B].inbox.last().expect("the offer to B").0.clone();
    // C's pair with A is stopped by a failed write.
    net.nodes[C].disk.0.borrow_mut().fail_peer = Some((PA, 0));
    let packet = net.node(A).craft(PC, 0x01, b"x");
    deliver(&mut net, A, C, &packet);
    assert!(net.nodes[C].ep.is_stopped(PA));
    net.online(B);
    net.accept(B);
    let now = net.now;
    let later = sends_until(&mut net, C, B, now + Duration::from_secs(600));
    assert!(later.iter().all(|s| s.1 != offer), "the offer to B is still resent after B's payload up opened");
}

/// C5: an entry is reported held only once its pair's startup write has
/// succeeded; a pair whose startup write fails is stopped and reports
/// nothing.
#[test]
fn qa07_c5_no_entry_is_reported_held_before_its_startup_write() {
    let mut net = Net::three(true);
    net.introduce();
    let pairs = net.nodes[A].disk.0.borrow().pairs.clone();
    let (mut ep, _) = Endpoint::start(failing_copy(pairs, PC), options(true), net.now).unwrap();
        ep.set_allow_legacy_v1_introductions(true);
    assert!(ep.is_stopped(PC));
    let mut notices = Vec::new();
    while let Some(n) = ep.poll_introduction() {
        notices.push(n);
    }
    assert!(!notices.iter().any(|n| matches!(n, Notice::Held { .. })), "{notices:?}");
}

/// C6: an entry on a stopped pair still ends at its time limit: the limit
/// is a timer, and without persistence the application is told.
#[test]
fn qa07_c6_an_entry_on_a_stopped_pair_still_ends_at_its_limit() {
    let mut net = Net::three(false);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    net.nodes[A].disk.0.borrow_mut().fail = true;
    let packet = net.node(C).craft(PA, 0x01, b"x");
    deliver(&mut net, C, A, &packet);
    assert!(net.nodes[A].ep.is_stopped(PC));
    let next = net.nodes[A].ep.next_timer().expect("the entry's time limit is a timer");
    assert!(next <= net.now + TIME_LIMIT);
    net.now += TIME_LIMIT;
    let now = net.now;
    net.node(A).ep.tick(now);
    net.node(A).collect();
    assert!(net.nodes[A].state(PC).is_none());
    assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Ended { handle: h, .. } if *h == handle)));
}

/// C8: an acceptance refused for a reserved capability bit, given after
/// the time limit, still applies the limit and stores the removal.
#[test]
fn qa07_c8_a_refused_acceptance_after_the_limit_still_applies_the_limit() {
    let mut net = Net::three(true);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    net.now += TIME_LIMIT + DAY;
    let now = net.now;
    assert!(!net.node(A).ep.accept_introduction(handle, 0x80, &[], now));
    assert!(net.nodes[A].ep.introduction_entry(PC).is_none());
    net.node(A).restart(now);
    assert!(net.nodes[A].state(PC).is_none());
}

// =====================================================================
// QA 07, confirmation 2 (review): confirming tests

/// D1: a start without persistence of introductions still finds a match's
/// remnant in what is stored, and stores its removal before it runs; if
/// that write fails, the endpoint does not start.
#[test]
fn qa07_d1_without_persistence_a_remnant_is_still_repaired_before_the_endpoint_runs() {
    let mut net = Net::three(true);
    net.run();
    let now = net.now;
    assert_eq!(net.node(A).compare(PC, Comparison::Match { as_peer: PB }, now), Ok(true));
    let history = net.nodes[A].disk.0.borrow().history.clone();
    let between = history.iter().find(|s| s.contains_key(&PB)).expect("the new pair's write").clone();
    assert!(Endpoint::start(failing_copy(between.clone(), PC), options(false), now).is_err(), "started with the remnant stored");
    let ok = Mem::default();
    ok.0.borrow_mut().pairs = between;
    let (mut ep, refused) = Endpoint::start(ok.clone(), options(false), now).unwrap();
        ep.set_allow_legacy_v1_introductions(true);
    assert!(refused.is_empty() && ep.pair(PB).is_some());
    assert_ne!(ok.0.borrow().pairs[&PC][0], 0xa7, "the stored entry is erased");
}

/// D2: a stored image with two copies of one introduction (the older one
/// left by an earlier writer) starts only once the copy not kept is
/// erased; if that write fails, the endpoint does not start.
#[test]
fn qa07_d2_a_superseded_copy_must_be_erased_before_the_endpoint_runs() {
    let mut net = Net::three(true);
    net.introduce();
    net.accept(A);
    let history = net.nodes[C].disk.0.borrow().history.clone();
    let wrapped = |s: &BTreeMap<PeerId, Vec<u8>>, p: PeerId| s.get(&p).is_some_and(|x| x[0] == 0xa7);
    // The state after the offer to B was sealed (stored with B), and the
    // last one before it in which the introduction was stored with A.
    let sealed = history.iter().position(|s| wrapped(s, PB)).expect("the offer to B sealed");
    let before = history[..sealed].iter().rposition(|s| wrapped(s, PA)).expect("the copy with A before it");
    let mut both = history[sealed].clone();
    both.insert(PA, history[before][&PA].clone());
    let now = net.now;
    assert!(Endpoint::start(failing_copy(both.clone(), PA), options(true), now).is_err(), "started with the older copy stored");
    let ok = Mem::default();
    ok.0.borrow_mut().pairs = both;
    let (mut ep, refused) = Endpoint::start(ok.clone(), options(true), now).unwrap();
        ep.set_allow_legacy_v1_introductions(true);
    assert!(refused.is_empty());
    assert_eq!(ep.introductions_for_tests().len(), 1);
    assert_ne!(ok.0.borrow().pairs[&PA][0], 0xa7, "the older copy is erased");
}

/// D5: without persistence, an entry removed on resume is told at once,
/// even if the pair is stopped later in the same operation.
#[test]
fn qa07_d5_a_removal_not_stored_is_told_even_if_the_pair_then_stops() {
    let mut net = Net::three(false);
    net.introduce();
    let handle = net.nodes[A].handle(PC);
    // A has no session with C and an unfinished handshake toward it.
    net.offline(C);
    net.advance(HOUR + Duration::from_secs(5));
    let now = net.now;
    net.node(A).ep.send(PC, b"x", now);
    net.node(A).collect();
    assert!(!net.nodes[A].ep.pair(PC).unwrap().has_session());
    // Every write fails; the resume discards the handshake and the entry.
    net.nodes[A].disk.0.borrow_mut().fail = true;
    net.node(A).ep.resumed(now);
    net.node(A).collect();
    assert!(net.nodes[A].ep.is_stopped(PC), "the resume's write failed");
    assert!(net.nodes[A].notices.iter().any(|n| matches!(n, Notice::Ended { handle: h, .. } if *h == handle)), "{:?}", net.nodes[A].notices);
}
