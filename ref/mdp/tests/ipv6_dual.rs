//! Integration tests for first-class IPv6 and dual-stack `UdpPool`.

#![cfg(feature = "udp")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use mdp::address::{Address, Bearers, LocalNetwork, encode_hints};
use mdp::endpoint::{Endpoint, Event, Offer, Options, PeerId};
use mdp::handshake::Config;
use mdp::pairing::Ceremony;
use mdp::store::FileStore;
use mdp::udp::{Received, UdpBearer, UdpPool};

const PEER: PeerId = PeerId(1);

fn temp_dir(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mdp-v6-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn local_net() -> LocalNetwork {
    let mut l = LocalNetwork::new();
    l.allow_loopback_hints_for_tests();
    l
}

fn options(bearers: Bearers) -> Options {
    Options {
        handshake: Config::new(Duration::from_secs(10), Duration::from_secs(60)).unwrap(),
        persist_last_address: false,
        persist_introductions: false,
        services: mdp::rendezvous::Services::default(),
        local: local_net(),
        bearers,
    }
}

struct Node {
    ep: Endpoint<FileStore>,
    pool: UdpPool,
    dir: PathBuf,
    start: Instant,
    received: Vec<Vec<u8>>,
}

impl Node {
    fn new(name: &str, pool: UdpPool) -> Self {
        let dir = temp_dir(name);
        let store = FileStore::open(&dir).unwrap();
        let bearers = pool.bearers().unwrap();
        let (ep, _) = Endpoint::start(store, options(bearers), Duration::from_secs(10)).unwrap();
        Self { ep, pool, dir, start: Instant::now(), received: Vec::new() }
    }

    fn now(&self) -> Duration {
        Duration::from_secs(10) + self.start.elapsed()
    }

    fn flush(&mut self) {
        while let Some(tx) = self.ep.poll_transmit() {
            let _ = self.pool.send(&tx.packet, &tx.to);
        }
        while let Some(ev) = self.ep.poll_event() {
            if let Event::Data { data, .. } = ev {
                self.received.push(data.to_vec());
            }
        }
    }

    fn step(&mut self) {
        self.ep.tick(self.now());
        self.flush();
        if let Ok(Received::Packet(pkt, src)) = self.pool.receive_any(Duration::from_millis(5)) {
            self.ep.receive(&pkt, Some(src), self.now());
            self.flush();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn pair_nodes(a: &mut Node, b: &mut Node) {
    let l = local_net();
    let ha = encode_hints(&a.pool.hints().unwrap(), &l);
    let hb = encode_hints(&b.pool.hints().unwrap(), &l);
    let mut ca = Ceremony::start_v1(0, &ha).unwrap();
    let mut cb = Ceremony::start_v1(0, &hb).unwrap();
    let (pa, pb) = (ca.payload().unwrap().to_vec(), cb.payload().unwrap().to_vec());
    let ra = ca.complete(&pb).unwrap();
    let rb = cb.complete(&pa).unwrap();
    a.ep.add_pair(PEER, ra, a.now()).unwrap();
    b.ep.add_pair(PEER, rb, b.now()).unwrap();
}

#[test]
fn ipv6_only_handshake_and_data() {
    let Ok(ba) = UdpBearer::bind(IpAddr::V6(Ipv6Addr::LOCALHOST), None, None) else {
        return; // IPv6 loopback disabled on host
    };
    let bb = UdpBearer::bind(IpAddr::V6(Ipv6Addr::LOCALHOST), None, None).unwrap();
    let mut a = Node::new("v6a", UdpPool::from_v6(ba));
    let mut b = Node::new("v6b", UdpPool::from_v6(bb));
    pair_nodes(&mut a, &mut b);

    let _ = a.ep.send(PEER, b"hello", a.now());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline
        && (a.ep.addresses(PEER).unwrap().current().is_none() || b.ep.addresses(PEER).unwrap().current().is_none())
    {
        a.step();
        b.step();
    }
    assert!(a.ep.pair(PEER).unwrap().has_session());
    assert!(matches!(a.ep.addresses(PEER).unwrap().current(), Some(Address::Udp6 { .. })));

    assert_eq!(a.ep.send(PEER, b"over ipv6", a.now()), Offer::Sent);
    assert_eq!(b.ep.send(PEER, b"reply ipv6", b.now()), Offer::Sent);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && (a.received.is_empty() || b.received.is_empty()) {
        a.step();
        b.step();
    }
    assert_eq!(b.received, vec![b"over ipv6".to_vec()]);
    assert_eq!(a.received, vec![b"reply ipv6".to_vec()]);
}

#[test]
fn dual_stack_pool_hints_order_and_exchange() {
    let Ok(v6a) = UdpBearer::bind(IpAddr::V6(Ipv6Addr::LOCALHOST), None, None) else {
        return;
    };
    let v4a = UdpBearer::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), None, None).unwrap();
    let mut pool_a = UdpPool::new(Some(v4a), Some(v6a));
    let adv: Address = Address::from_socket("203.0.113.10:40000".parse().unwrap());
    pool_a.set_advertised(vec![adv]);

    // Verify hint priority: advertised -> IPv6 -> IPv4.
    let hints = pool_a.hints().unwrap();
    assert_eq!(hints.len(), 3);
    assert_eq!(hints[0].address(), adv);
    assert!(matches!(hints[1].address(), Address::Udp6 { .. }));
    assert!(matches!(hints[2].address(), Address::Udp4 { .. }));

    // Dual-stack A talks to IPv4-only B seamlessly while also listening on IPv6.
    let v4b = UdpBearer::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), None, None).unwrap();
    let mut a = Node::new("dsa", pool_a);
    let mut b = Node::new("v4b", UdpPool::from_v4(v4b));
    pair_nodes(&mut a, &mut b);

    let _ = b.ep.send(PEER, b"hi", b.now());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && b.ep.addresses(PEER).unwrap().current().is_none() {
        a.step();
        b.step();
    }
    assert!(matches!(b.ep.addresses(PEER).unwrap().current(), Some(Address::Udp4 { .. })));
    assert_eq!(b.ep.send(PEER, b"dual ok", b.now()), Offer::Sent);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && a.received.is_empty() {
        a.step();
        b.step();
    }
    assert_eq!(a.received, vec![b"dual ok".to_vec()]);
}
