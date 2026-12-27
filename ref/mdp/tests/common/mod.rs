//! A harness shared by the tests of specs 05 and 06: endpoints in one
//! process, a storage in memory, and a test that carries every packet
//! itself and supplies the time. Node `i` is at `10.0.0.(i+1)` and calls
//! node `j` `PeerId(j)`.
//!
//! Every packet an endpoint hands out is checked as it is collected: 31 to
//! 1200 bytes, to a usable address, and to an address that is a candidate,
//! at that moment, of the pair the packet is for (spec 04 checks 6 and 34).

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use mdp::address::{Address, AddressState, Bearers, LocalAddress, LocalNetwork, encode_hints};
use mdp::endpoint::{Endpoint, Event, Offer, Options, PeerId, Storage, StorageError, StoredPair, Transmit};
use mdp::handshake::{Config, Delivered, Pair, Receipt, SESSION_LIFETIME};
use mdp::pairing::Ceremony;

pub const TIMEOUT: Duration = Duration::from_secs(10);
pub const FIRST_WAIT: Duration = Duration::from_secs(60);
pub const HOUR: Duration = SESSION_LIFETIME;

/// A time, in milliseconds on the test's own timer.
pub fn t(ms: u64) -> Duration {
    Duration::from_secs(50_000) + Duration::from_millis(ms)
}

pub fn sec(s: u64) -> Duration {
    t(s * 1000)
}

pub fn v4(d: u8, port: u16) -> Address {
    Address::Udp4 { ip: [10, 0, 0, d], port }
}

/// An address no node has: a forged source, or a place a node moved to.
pub fn elsewhere(d: u8) -> Address {
    Address::Udp4 { ip: [172, 16, 0, d], port: 7000 + u16::from(d) }
}

pub fn v6(d: u8) -> Address {
    let mut ip = [0u8; 16];
    ip[0] = 0x20;
    ip[1] = 0x01;
    ip[15] = d;
    Address::Udp6 { ip, port: 9000 + u16::from(d) }
}

/// The size of a packet of `unpadded` bytes, padded under spec 06.
pub fn p(unpadded: usize) -> usize {
    unpadded.max(139)
}

// ----- storage in memory

#[derive(Default)]
pub struct Disk {
    pub pairs: BTreeMap<PeerId, Vec<u8>>,
    pub last: BTreeMap<PeerId, Vec<u8>>,
    pub fail: bool,
    /// Pair writes: this many more succeed, and every one after fails.
    pub fail_after: Option<usize>,
    pub pair_writes: usize,
    pub last_writes: usize,
    /// Spec 05: held items, as the endpoint stored them (a real storage
    /// encrypts them; see the file store's test in `tests/udp.rs`).
    pub held: BTreeMap<u64, Vec<u8>>,
    pub held_writes: usize,
    /// Held items: writes of an item fail (erasures still succeed).
    pub held_write_fail: bool,
    /// Held items: erasures fail (writes still succeed).
    pub held_erase_fail: bool,
    /// Held items: reading them at the start fails.
    pub held_load_fail: bool,
}

/// A [`Storage`] that keeps what it is given, and survives the endpoint.
#[derive(Clone, Default)]
pub struct Mem(pub Rc<RefCell<Disk>>);

impl Storage for Mem {
    fn load(&mut self) -> Result<Vec<StoredPair>, StorageError> {
        let disk = self.0.borrow();
        Ok(disk
            .pairs
            .iter()
            .map(|(peer, state)| StoredPair { peer: *peer, state: state.clone().into(), last_address: disk.last.get(peer).cloned() })
            .collect())
    }

    fn store_pair(&mut self, peer: PeerId, state: &[u8]) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        if disk.fail {
            return Err(StorageError);
        }
        match disk.fail_after {
            Some(0) => return Err(StorageError),
            Some(n) => disk.fail_after = Some(n - 1),
            None => {}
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

    fn load_held(&mut self) -> Result<Vec<mdp::endpoint::HeldRecord>, StorageError> {
        if self.0.borrow().held_load_fail {
            return Err(StorageError);
        }
        Ok(self.0.borrow().held.iter().map(|(k, v)| (*k, zeroize::Zeroizing::new(v.clone()))).collect())
    }

    fn store_held(&mut self, order: u64, item: Option<&[u8]>) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        match item {
            Some(_) if disk.held_write_fail => return Err(StorageError),
            None if disk.held_erase_fail => return Err(StorageError),
            Some(item) => {
                disk.held_writes += 1;
                disk.held.insert(order, item.to_vec());
            }
            None => {
                disk.held.remove(&order);
            }
        }
        Ok(())
    }
}

pub fn options() -> Options {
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
pub enum Ev {
    Data(PeerId, Vec<u8>),
    Validated(PeerId, Address),
    Stopped(PeerId),
}

pub struct Node {
    pub ep: Endpoint<Mem>,
    pub disk: Mem,
    /// The address this node's packets come from.
    pub at: Address,
    pub options: Options,
    pub outbox: Vec<Transmit>,
}

impl Node {
    pub fn new(at: Address, options: Options) -> Self {
        let disk = Mem::default();
        let (ep, refused) = Endpoint::start(disk.clone(), options.clone(), t(0)).unwrap();
        assert!(refused.is_empty());
        Self { ep, disk, at, options, outbox: Vec::new() }
    }

    /// Takes what the endpoint has to send, checking each packet.
    pub fn collect(&mut self) {
        while let Some(transmit) = self.ep.poll_transmit() {
            assert!((31..=1200).contains(&transmit.packet.len()), "a packet of {} bytes", transmit.packet.len());
            assert!(transmit.to.is_usable(&LocalNetwork::new()), "a packet for {}", transmit.to);
            let own = self.ep.addresses(transmit.peer).is_some_and(|a| a.candidate(&transmit.to).is_some());
            assert!(own, "a packet of pair {} for {}, which is not its candidate", transmit.peer, transmit.to);
            self.outbox.push(transmit);
        }
    }

    pub fn recv(&mut self, packet: &[u8], source: Option<Address>, now: Duration) {
        self.ep.receive(packet, source, now);
        self.collect();
    }

    pub fn offer(&mut self, peer: PeerId, data: &[u8], now: Duration) -> Offer {
        let offer = self.ep.send(peer, data, now);
        self.collect();
        offer
    }

    pub fn tick(&mut self, now: Duration) {
        self.ep.tick(now);
        self.collect();
    }

    pub fn report(&mut self, peer: PeerId, local: Address, now: Duration) {
        self.ep.local_report(peer, local, now);
        self.collect();
    }

    /// The packets waiting to leave, taken out.
    pub fn out(&mut self) -> Vec<Transmit> {
        std::mem::take(&mut self.outbox)
    }

    /// The sizes of the packets waiting to leave, which are taken out.
    pub fn sizes(&mut self) -> Vec<usize> {
        self.out().iter().map(|transmit| transmit.packet.len()).collect()
    }

    /// The sizes and destinations of the packets waiting to leave.
    pub fn sent(&mut self) -> Vec<(usize, Address)> {
        self.out().iter().map(|transmit| (transmit.packet.len(), transmit.to)).collect()
    }

    pub fn events(&mut self) -> Vec<Ev> {
        let mut all = Vec::new();
        while let Some(event) = self.ep.poll_event() {
            all.push(match event {
                Event::Data { peer, data } => Ev::Data(peer, data.to_vec()),
                Event::Validated { peer, address } => Ev::Validated(peer, address),
                Event::Stopped { peer } => Ev::Stopped(peer),
            });
        }
        all
    }

    /// The application data delivered, from any peer, taken out with the
    /// other events.
    pub fn data(&mut self) -> Vec<Vec<u8>> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Data(_, d) => Some(d),
                _ => None,
            })
            .collect()
    }

    pub fn addresses(&self, peer: PeerId) -> &AddressState {
        self.ep.addresses(peer).unwrap()
    }

    pub fn pair(&self, peer: PeerId) -> &Pair {
        self.ep.pair(peer).unwrap()
    }

    pub fn current(&self, peer: PeerId) -> Option<Address> {
        self.addresses(peer).current()
    }

    /// `(rx, tx, probes)` of a candidate, or `None` if it is not one.
    pub fn counts(&self, peer: PeerId, address: Address) -> Option<(u128, u128, u8)> {
        self.addresses(peer).candidate(&address).map(|c| (c.rx(), c.tx(), c.probes()))
    }

    pub fn list(&self, peer: PeerId) -> Vec<Address> {
        self.addresses(peer).candidates().iter().map(|c| c.address()).collect()
    }

    /// A restart: the endpoint is rebuilt from what its storage holds.
    pub fn restart(&mut self, now: Duration) {
        let (ep, refused) = Endpoint::start(self.disk.clone(), self.options.clone(), now).unwrap();
        assert!(refused.is_empty());
        self.ep = ep;
        self.outbox.clear();
        self.collect();
    }

    pub fn craft<R>(&mut self, peer: PeerId, f: impl FnOnce(&mut Pair) -> R) -> R {
        self.ep.with_pair_for_tests(peer, f).unwrap()
    }

    /// A sealed datagram of any type that this node's pair makes without
    /// the endpoint's rules, padded as spec 06 says.
    pub fn craft_sealed(&mut self, peer: PeerId, typ: u8, content: &[u8]) -> Vec<u8> {
        let disk = self.disk.clone();
        self.craft(peer, |pair| {
            let pending = pair.seal_type_for_tests(typ, content).unwrap();
            let snapshot = pair.to_bytes();
            disk.0.borrow_mut().pairs.insert(peer, snapshot.to_vec());
            assert!(pair.stored(&snapshot));
            pair.release(pending).unwrap()
        })
    }

    /// The same with no padding at all: a size spec 06 does not make.
    pub fn craft_sealed_unpadded(&mut self, peer: PeerId, typ: u8, content: &[u8]) -> Vec<u8> {
        let disk = self.disk.clone();
        self.craft(peer, |pair| {
            let pending = pair.seal_unpadded_for_tests(typ, content).unwrap();
            let snapshot = pair.to_bytes();
            disk.0.borrow_mut().pairs.insert(peer, snapshot.to_vec());
            assert!(pair.stored(&snapshot));
            pair.release(pending).unwrap()
        })
    }

    /// A message 1 sealed with no padding: 79 bytes.
    pub fn craft_message1_unpadded(&mut self, peer: PeerId, now: Duration) -> Vec<u8> {
        let disk = self.disk.clone();
        self.craft(peer, |pair| {
            let pending = pair.initiate_unpadded_for_tests(now).unwrap();
            let snapshot = pair.to_bytes();
            disk.0.borrow_mut().pairs.insert(peer, snapshot.to_vec());
            assert!(pair.stored(&snapshot));
            pair.release(pending).unwrap()
        })
    }

    /// A datagram of any type in this node's current session, padded.
    pub fn craft_session(&mut self, peer: PeerId, typ: u8, content: &[u8], now: Duration) -> Vec<u8> {
        self.craft(peer, |pair| pair.session_type_for_tests(typ, content, now).unwrap())
    }

    /// The same with no padding at all.
    pub fn craft_session_unpadded(&mut self, peer: PeerId, typ: u8, content: &[u8], now: Duration) -> Vec<u8> {
        self.craft(peer, |pair| pair.session_unpadded_for_tests(typ, content, now).unwrap())
    }

    /// Opens a packet with this node's pair directly, to read its content.
    /// The endpoint does not see it.
    pub fn open(&mut self, peer: PeerId, packet: &[u8], now: Duration) -> Delivered {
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

pub struct Net {
    pub nodes: Vec<Node>,
}

impl Net {
    /// `n` endpoints with no pairs. Node `i` is at `10.0.0.(i+1)`.
    pub fn new(n: usize) -> Self {
        Self::with_options(n, options())
    }

    pub fn with_options(n: usize, options: Options) -> Self {
        let nodes = (0..n).map(|i| Node::new(v4(i as u8 + 1, 4001 + i as u16), options.clone())).collect();
        Self { nodes }
    }

    /// Pairs nodes `i` and `j` with no capability flags. Node `i` holds
    /// `j`'s address as a hint if `i_knows_j`.
    pub fn pair(&mut self, i: usize, j: usize, i_knows_j: bool, j_knows_i: bool) {
        self.pair_with_caps(i, j, i_knows_j, j_knows_i, 0, 0);
    }

    /// Pairs nodes `i` and `j`; `caps_i` are the flags node `i` puts in its
    /// payload, so the flags node `j` holds for `i`.
    pub fn pair_with_caps(&mut self, i: usize, j: usize, i_knows_j: bool, j_knows_i: bool, caps_i: u8, caps_j: u8) {
        let hints = |node: &Node, given: bool| {
            if given { encode_hints(&[LocalAddress::established_locally(node.at)], &LocalNetwork::new()) } else { Vec::new() }
        };
        let mut ci = Ceremony::start_v1(caps_i, &hints(&self.nodes[i], j_knows_i)).unwrap();
        let mut cj = Ceremony::start_v1(caps_j, &hints(&self.nodes[j], i_knows_j)).unwrap();
        let (pi, pj) = (ci.payload().unwrap().to_vec(), cj.payload().unwrap().to_vec());
        self.nodes[i].ep.add_pair(PeerId(j as u64), ci.complete(&pj).unwrap(), t(0)).unwrap();
        self.nodes[j].ep.add_pair(PeerId(i as u64), cj.complete(&pi).unwrap(), t(0)).unwrap();
    }

    /// Pairs nodes `i` and `j` with no hints and no flags, with node `i`
    /// on the lo side (spec 01: the side follows from the two keys, so the
    /// ceremony is repeated until it falls that way).
    pub fn pair_lo_first(&mut self, i: usize, j: usize) {
        loop {
            let mut ci = Ceremony::start_v1(0, b"").unwrap();
            let mut cj = Ceremony::start_v1(0, b"").unwrap();
            let (pi, pj) = (ci.payload().unwrap().to_vec(), cj.payload().unwrap().to_vec());
            let (ri, rj) = (ci.complete(&pj).unwrap(), cj.complete(&pi).unwrap());
            if ri.side() == mdp::pairing::Side::Lo {
                self.nodes[i].ep.add_pair(PeerId(j as u64), ri, t(0)).unwrap();
                self.nodes[j].ep.add_pair(PeerId(i as u64), rj, t(0)).unwrap();
                return;
            }
        }
    }

    /// Delivers everything `from` has waiting to `to`, from `from`'s own
    /// address, and returns the sizes. Every packet must be for `to`.
    pub fn pass(&mut self, from: usize, to: usize, now: Duration) -> Vec<usize> {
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
    pub fn flush(&mut self, now: Duration) {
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

    /// Runs every node's timers at `now`, then flushes.
    pub fn tick_all(&mut self, now: Duration) {
        for node in &mut self.nodes {
            node.tick(now);
        }
        self.flush(now);
    }

    /// Nodes `i` and `j` complete a handshake started by `i` and validate
    /// each other's address, with every packet delivered. `i` must hold
    /// `j`'s address as a hint, or another candidate.
    pub fn establish(&mut self, i: usize, j: usize, now: Duration) {
        let pj = PeerId(j as u64);
        assert_eq!(self.nodes[i].offer(pj, b"", now), Offer::HandshakeStarted);
        self.flush(now);
        let pi = PeerId(i as u64);
        assert!(self.nodes[i].pair(pj).has_session() && self.nodes[j].pair(pi).has_session());
        assert_eq!(self.nodes[i].current(pj), Some(self.nodes[j].at));
        assert_eq!(self.nodes[j].current(pi), Some(self.nodes[i].at));
        self.nodes[i].events();
        self.nodes[j].events();
    }
}

/// Two paired endpoints. `a` holds `b`'s address as a hint if `a_knows_b`.
pub fn duo(a_knows_b: bool, b_knows_a: bool) -> Net {
    let mut net = Net::new(2);
    net.pair(0, 1, a_knows_b, b_knows_a);
    net
}
