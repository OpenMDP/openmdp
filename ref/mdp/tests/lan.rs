//! Integration test for silent pair-derived LAN multicast discovery.

#![cfg(feature = "udp")]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use mdp::address::{Address, Bearers, LocalNetwork};
use mdp::endpoint::{Endpoint, Event, Offer, Options, PeerId};
use mdp::handshake::Config;
use mdp::lan::LanDiscovery;
use mdp::pairing::Ceremony;
use mdp::rendezvous::Services;
use mdp::store::FileStore;
use mdp::udp::{Received, UdpBearer};

const PEER: PeerId = PeerId(1);

fn temp_dir(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mdp-lan-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct LanNode {
    ep: Endpoint<FileStore>,
    bearer: UdpBearer,
    lan: LanDiscovery,
    dir: PathBuf,
    start: Instant,
    received: Vec<Vec<u8>>,
}

impl LanNode {
    fn new(name: &str, ip: Ipv4Addr) -> Self {
        let dir = temp_dir(name);
        let store = FileStore::open(&dir).unwrap();
        let bearer = UdpBearer::bind(IpAddr::V4(ip), None, None).unwrap();
        bearer.set_timeout(Some(Duration::from_millis(5))).unwrap();
        let opts = Options {
            handshake: Config::new(Duration::from_secs(10), Duration::from_secs(60)).unwrap(),
            persist_last_address: false,
            persist_introductions: false,
            services: Services::default(),
            local: LocalNetwork::new(),
            bearers: Bearers { udp4: true, udp6: false },
        };
        let (ep, _) = Endpoint::start(store, opts, Duration::from_secs(10)).unwrap();
        Self { ep, bearer, lan: LanDiscovery::new(ip, true), dir, start: Instant::now(), received: Vec::new() }
    }

    fn now(&self) -> Duration {
        Duration::from_secs(10) + self.start.elapsed()
    }

    fn sync_and_probe(&mut self) {
        if let Some((g, lp, sp)) = self.ep.lan_channel(PEER) {
            self.lan.sync(&[(PEER, g, lp, sp)]);
            if let Some(pkt) = self.ep.lan_probe_packet(PEER, self.now()) {
                let _ = self.lan.probe(&self.bearer, g, sp, &pkt);
            }
        }
    }

    fn flush(&mut self) {
        while let Some(tx) = self.ep.poll_transmit() {
            let _ = self.bearer.send(&tx.packet, &tx.to);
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
        for (pkt, src) in self.lan.poll() {
            self.ep.receive(&pkt, Some(src), self.now());
            self.flush();
        }
        if let Ok(Received::Packet(pkt, src)) = self.bearer.receive() {
            self.ep.receive(&pkt, Some(src), self.now());
            self.flush();
        }
    }
}

impl Drop for LanNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn paired_endpoints_with_zero_hints_discover_over_silent_lan_multicast() {
    let ip = mdp::udp::discover_local_ipv4().unwrap_or(Ipv4Addr::LOCALHOST);
    let mut a = LanNode::new("a", ip);
    let mut b = LanNode::new("b", ip);
    let mut stranger = LanNode::new("s", ip);

    // Pair A and B with EMPTY hints (no IP or port shared at pairing time!).
    let mut ca = Ceremony::start_v1(0, &[]).unwrap();
    let mut cb = Ceremony::start_v1(0, &[]).unwrap();
    let (pa, pb) = (ca.payload().unwrap().to_vec(), cb.payload().unwrap().to_vec());
    a.ep.add_pair(PEER, ca.complete(&pb).unwrap(), a.now()).unwrap();
    b.ep.add_pair(PEER, cb.complete(&pa).unwrap(), b.now()).unwrap();

    // Pair stranger with a separate dummy key so it must never see A/B's traffic.
    let mut cs1 = Ceremony::start_v1(0, &[]).unwrap();
    let cs2 = Ceremony::start_v1(0, &[]).unwrap();
    stranger.ep.add_pair(PEER, cs1.complete(cs2.payload().unwrap()).unwrap(), stranger.now()).unwrap();

    // Start listeners on all three.
    a.sync_and_probe();
    b.sync_and_probe();
    stranger.sync_and_probe();

    let b_addr = Address::from_socket(b.bearer.local().unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline
        && (a.ep.addresses(PEER).unwrap().current().is_none() || b.ep.addresses(PEER).unwrap().current().is_none())
    {
        a.step();
        b.step();
        stranger.step();
        a.sync_and_probe();
        b.sync_and_probe();
    }

    assert_eq!(a.ep.addresses(PEER).unwrap().current(), Some(b_addr));
    assert!(b.ep.addresses(PEER).unwrap().current().is_some());
    assert!(stranger.ep.addresses(PEER).unwrap().current().is_none());

    assert_eq!(a.ep.send(PEER, b"lan hello", a.now()), Offer::Sent);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && b.received.is_empty() {
        a.step();
        b.step();
        stranger.step();
    }
    assert_eq!(b.received, vec![b"lan hello".to_vec()]);
    assert!(stranger.received.is_empty());
}
