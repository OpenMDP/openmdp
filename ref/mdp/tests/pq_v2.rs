//! End-to-end post-quantum MDP v2 integration tests covering:
//! - Hybrid X25519 + ML-KEM-1024 pairing (Offer/Answer & `complete_or_respond`)
//! - 2-fragment PQNoise handshake & bidirectional session data over `Endpoint`
//! - Full v2 PQ-hybrid `Endpoint::introduce` (A-C-B) with anti-grinding reveal
//! - Strict anti-downgrade (v1 pairing rejected by v2; v1 intro ignored by default)

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use mdp::address::{Address, Bearers, LocalAddress, LocalNetwork, encode_hints};
use mdp::endpoint::{Endpoint, Event, Offer, Options, PeerId, Storage, StorageError, StoredPair};
use mdp::handshake::Config;
use mdp::introduction::{Comparison, EntryHandle, Notice};
use mdp::pairing::{CAP_ACCEPTS_INBOUND, Ceremony, CeremonyOutcome, Error as PairingError, Reject, RespondError, VERSION_V2};
use mdp::rendezvous::Services;
use zeroize::Zeroizing;

#[derive(Default, Clone)]
struct MemStore {
    pairs: std::collections::BTreeMap<PeerId, (Vec<u8>, Option<Vec<u8>>)>,
}

impl Storage for MemStore {
    fn load(&mut self) -> Result<Vec<StoredPair>, StorageError> {
        Ok(self
            .pairs
            .iter()
            .map(|(peer, (state, addr))| StoredPair {
                peer: *peer,
                state: Zeroizing::new(state.clone()),
                last_address: addr.clone(),
            })
            .collect())
    }
    fn store_pair(&mut self, peer: PeerId, state: &[u8]) -> Result<(), StorageError> {
        self.pairs.entry(peer).or_default().0 = state.to_vec();
        Ok(())
    }
    fn store_last_address(&mut self, peer: PeerId, entry: Option<&[u8]>) -> Result<(), StorageError> {
        self.pairs.entry(peer).or_default().1 = entry.map(|b| b.to_vec());
        Ok(())
    }
    fn remove_pair(&mut self, peer: PeerId) -> Result<(), StorageError> {
        self.pairs.remove(&peer);
        Ok(())
    }
}

fn opts() -> Options {
    Options {
        handshake: Config::new(Duration::from_secs(30), Duration::from_secs(30)).unwrap(),
        persist_last_address: false,
        local: LocalNetwork::new(),
        bearers: Bearers { udp4: true, udp6: true },
        persist_introductions: true,
        services: Services::default(),
    }
}

struct Node {
    ep: Endpoint<MemStore>,
    addr: Address,
    delivered: Vec<(PeerId, Vec<u8>)>,
    notices: VecDeque<Notice>,
}

impl Node {
    fn new(octet: u8, now: Duration) -> Self {
        let mut o = opts();
        o.local = LocalNetwork::new();
        let (ep, _) = Endpoint::start(MemStore::default(), o, now).unwrap();
        let addr = Address::from_socket(std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)), 40000));
        Self { ep, addr, delivered: Vec::new(), notices: VecDeque::new() }
    }

    fn drain(&mut self) -> Vec<(Address, Vec<u8>)> {
        while let Some(ev) = self.ep.poll_event() {
            if let Event::Data { peer, data } = ev {
                self.delivered.push((peer, data.to_vec()));
            }
        }
        while let Some(n) = self.ep.poll_introduction() {
            self.notices.push_back(n);
        }
        let mut out = Vec::new();
        while let Some(tx) = self.ep.poll_transmit() {
            out.push((tx.to, tx.packet));
        }
        out
    }
}

fn pair_v2(nodes: &mut [Node], i: usize, pi: PeerId, j: usize, pj: PeerId, now: Duration) {
    let local = LocalNetwork::new();
    let ha = encode_hints(&[LocalAddress::established_locally(nodes[i].addr)], &local);
    let hb = encode_hints(&[LocalAddress::established_locally(nodes[j].addr)], &local);
    let mut ca = Ceremony::start(CAP_ACCEPTS_INBOUND, &ha).unwrap();
    let (rec_b, answer) = Ceremony::respond(ca.payload().unwrap(), CAP_ACCEPTS_INBOUND, &hb).unwrap();
    let rec_a = ca.complete(answer.payload()).unwrap();
    assert_eq!(rec_a.version(), VERSION_V2);
    assert_eq!(rec_b.version(), VERSION_V2);
    nodes[i].ep.add_pair(pi, rec_a, now).unwrap();
    nodes[j].ep.add_pair(pj, rec_b, now).unwrap();
}

fn pump(nodes: &mut [Node], now: Duration) {
    let addrs: Vec<Address> = nodes.iter().map(|n| n.addr).collect();
    for _ in 0..40 {
        let mut moved = false;
        for src in 0..nodes.len() {
            let pkts = nodes[src].drain();
            if !pkts.is_empty() {
                moved = true;
            }
            for (to, pkt) in pkts {
                if let Some(dst) = addrs.iter().position(|a| *a == to) {
                    nodes[dst].ep.receive(&pkt, Some(addrs[src]), now);
                }
            }
        }
        if !moved {
            break;
        }
    }
    for n in nodes.iter_mut() {
        n.drain();
    }
}

#[test]
fn v2_pq_endpoint_handshake_and_bidirectional_data() {
    let now = Duration::from_secs(10);
    let mut nodes = vec![Node::new(1, now), Node::new(2, now)];
    let (p_b, p_a) = (PeerId(1), PeerId(2));
    pair_v2(&mut nodes, 0, p_b, 1, p_a, now);

    assert_eq!(nodes[0].ep.send(p_b, b"first-pq", now), Offer::HandshakeStarted);
    pump(&mut nodes, now);
    assert!(nodes[0].ep.pair(p_b).unwrap().has_session());
    assert_eq!(nodes[0].ep.send(p_b, b"first-pq", now), Offer::Sent);
    pump(&mut nodes, now);
    assert!(nodes[1].ep.pair(p_a).unwrap().has_session());
    assert_eq!(nodes[1].delivered, [(p_a, b"first-pq".to_vec())]);

    let now = now + Duration::from_secs(1);
    assert_eq!(nodes[1].ep.send(p_a, b"reply-pq", now), Offer::Sent);
    pump(&mut nodes, now);
    assert_eq!(nodes[0].delivered, [(p_b, b"reply-pq".to_vec())]);

    for round in 0..4u64 {
        let t = now + Duration::from_secs(round + 1);
        let msg = format!("pq-msg-{round}");
        assert_eq!(nodes[0].ep.send(p_b, msg.as_bytes(), t), Offer::Sent);
        pump(&mut nodes, t);
    }
    assert!(nodes[1].delivered.iter().any(|(_, d)| d == b"pq-msg-3"));
}

#[test]
fn v2_pq_endpoint_full_introduction_a_c_b() {
    let now = Duration::from_secs(10);
    // 0 = A, 1 = B, 2 = C (introducer)
    let mut nodes = vec![Node::new(10, now), Node::new(11, now), Node::new(12, now)];
    let (p_a, p_b, p_c) = (PeerId(1), PeerId(2), PeerId(3));
    pair_v2(&mut nodes, 0, p_c, 2, p_a, now);
    pair_v2(&mut nodes, 1, p_c, 2, p_b, now);

    // Confirm both C-A and C-B pairs with bidirectional data.
    nodes[2].ep.send(p_a, b"hi-a", now);
    nodes[2].ep.send(p_b, b"hi-b", now);
    pump(&mut nodes, now);
    let now = now + Duration::from_secs(1);
    nodes[0].ep.send(p_c, b"hi-c-from-a", now);
    nodes[1].ep.send(p_c, b"hi-c-from-b", now);
    pump(&mut nodes, now);

    // Start v2 PQ-hybrid introduction on C.
    let now = now + Duration::from_secs(1);
    nodes[2].ep.introduce(p_a, p_b, now).unwrap();
    pump(&mut nodes, now);

    let mut code_a = None;
    let mut code_b = None;
    let mut handle_a: Option<EntryHandle> = None;
    let mut handle_b: Option<EntryHandle> = None;
    for step in 0..6u64 {
        let t = now + Duration::from_secs(step + 1);
        for (idx, who) in [(0, "A"), (1, "B")] {
            let notices: Vec<_> = nodes[idx].notices.drain(..).collect();
            for n in notices {
                match n {
                    Notice::Offered { handle, .. } => {
                        let hint = [LocalAddress::established_locally(nodes[idx].addr)];
                        assert!(nodes[idx].ep.accept_introduction(handle, CAP_ACCEPTS_INBOUND, &hint, t));
                        if idx == 0 {
                            handle_a = Some(handle);
                        } else {
                            handle_b = Some(handle);
                        }
                    }
                    Notice::Code { code, .. } => {
                        if who == "A" {
                            code_a = Some(code);
                        } else {
                            code_b = Some(code);
                        }
                    }
                    Notice::Spent { .. } => panic!("unexpected Spent on {who}"),
                    _ => {}
                }
            }
        }
        pump(&mut nodes, t);
    }

    assert!(code_a.is_some(), "A did not receive v2 intro code");
    assert_eq!(code_a, code_b, "A and B must derive identical 6-digit PQ intro code");

    // Match both sides to install the new v2 A-B pair.
    let t = now + Duration::from_secs(10);
    assert!(nodes[0].ep.compare_introduction(handle_a.unwrap(), Comparison::Match { as_peer: p_b }, t).unwrap());
    assert!(nodes[1].ep.compare_introduction(handle_b.unwrap(), Comparison::Match { as_peer: p_a }, t).unwrap());
    assert_eq!(nodes[0].ep.pair(p_b).unwrap().record().version(), VERSION_V2);
    assert_eq!(nodes[1].ep.pair(p_a).unwrap().record().version(), VERSION_V2);

    // Communicate directly between A and B over their newly introduced v2 PQ pair!
    assert_eq!(nodes[0].ep.send(p_b, b"direct-after-pq-intro", t), Offer::HandshakeStarted);
    pump(&mut nodes, t);
    assert_eq!(nodes[0].ep.send(p_b, b"direct-after-pq-intro", t), Offer::Sent);
    pump(&mut nodes, t);
    assert!(nodes[1].delivered.iter().any(|(p, d)| *p == p_a && d == b"direct-after-pq-intro"));
}

#[test]
fn strict_anti_downgrade_pairing_and_introduction() {
    // 1. v2 Ceremony strictly rejects v1 pairing payloads.
    let v1 = Ceremony::start_v1(0, b"").unwrap();
    let mut v2 = Ceremony::start(0, b"").unwrap();
    assert_eq!(v2.complete(v1.payload().unwrap()).err(), Some(PairingError::Rejected(Reject::UnsupportedVersion)));
    assert!(matches!(
        v2.complete_or_respond(v1.payload().unwrap()),
        Err(PairingError::Rejected(Reject::UnsupportedVersion))
    ));
    assert!(matches!(
        Ceremony::respond(v1.payload().unwrap(), 0, b""),
        Err(RespondError::Rejected(Reject::UnsupportedVersion))
    ));

    // 2. Endpoint ignores incoming v1 introduction Offers by default.
    let now = Duration::from_secs(10);
    let mut nodes = vec![Node::new(20, now), Node::new(21, now), Node::new(22, now)];
    let (p_a, p_b, p_c) = (PeerId(1), PeerId(2), PeerId(3));
    pair_v2(&mut nodes, 0, p_c, 2, p_a, now);
    pair_v2(&mut nodes, 1, p_c, 2, p_b, now);
    nodes[2].ep.send(p_a, b"c", now);
    nodes[2].ep.send(p_b, b"c", now);
    pump(&mut nodes, now);
    let now = now + Duration::from_secs(1);
    nodes[0].ep.send(p_c, b"a", now);
    nodes[1].ep.send(p_c, b"b", now);
    pump(&mut nodes, now);

    let now = now + Duration::from_secs(1);
    nodes[2].ep.introduce_v1(p_a, p_b, now).unwrap();
    pump(&mut nodes, now);
    assert!(nodes[0].notices.is_empty(), "v1 intro Offer must be ignored when allow_legacy_v1_introductions is false");
    assert!(nodes[0].ep.introduction_entry(p_c).is_none());

    // 3. v2 complete_or_respond works cleanly for both roles.
    let mut c_offer = Ceremony::start(CAP_ACCEPTS_INBOUND, b"").unwrap();
    let mut c_resp = Ceremony::start(CAP_ACCEPTS_INBOUND, b"").unwrap();
    let CeremonyOutcome::PairedWithAnswer { record: rec_resp, answer } =
        c_resp.complete_or_respond(c_offer.payload().unwrap()).unwrap()
    else {
        panic!("expected PairedWithAnswer");
    };
    let CeremonyOutcome::Paired(rec_offer) = c_offer.complete_or_respond(answer.payload()).unwrap() else {
        panic!("expected Paired");
    };
    assert_eq!(rec_offer.version(), VERSION_V2);
    assert_eq!(rec_resp.version(), VERSION_V2);
}
