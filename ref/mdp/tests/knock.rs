//! Integration tests for surgical serverless direct knocking and NAT keepalive.

use std::collections::BTreeMap;
use std::time::Duration;

use mdp::address::{Address, Bearers, LocalNetwork, encode_hints};
use mdp::endpoint::{Endpoint, Event, KnockPolicy, Offer, Options, PeerId, Storage, StorageError, StoredPair};
use mdp::handshake::Config;
use mdp::pairing::Ceremony;
use mdp::rendezvous::Services;

#[derive(Default)]
struct MemStorage {
    pairs: BTreeMap<PeerId, Vec<u8>>,
    last: BTreeMap<PeerId, Vec<u8>>,
}

impl Storage for MemStorage {
    fn load(&mut self) -> Result<Vec<StoredPair>, StorageError> {
        Ok(self
            .pairs
            .iter()
            .map(|(p, s)| StoredPair {
                peer: *p,
                state: zeroize::Zeroizing::new(s.clone()),
                last_address: self.last.get(p).cloned(),
            })
            .collect())
    }
    fn store_pair(&mut self, peer: PeerId, state: &[u8]) -> Result<(), StorageError> {
        self.pairs.insert(peer, state.to_vec());
        Ok(())
    }
    fn store_last_address(&mut self, peer: PeerId, entry: Option<&[u8]>) -> Result<(), StorageError> {
        match entry {
            Some(e) => {
                self.last.insert(peer, e.to_vec());
            }
            None => {
                self.last.remove(&peer);
            }
        }
        Ok(())
    }
    fn remove_pair(&mut self, peer: PeerId) -> Result<(), StorageError> {
        self.pairs.remove(&peer);
        self.last.remove(&peer);
        Ok(())
    }
}

fn addr(ip: [u8; 4], port: u16) -> Address {
    Address::Udp4 { ip, port }
}

fn opts() -> Options {
    Options {
        handshake: Config::new(Duration::from_secs(30), Duration::from_secs(60)).unwrap(),
        persist_last_address: false,
        persist_introductions: false,
        services: Services::default(),
        local: LocalNetwork::new(),
        bearers: Bearers::ALL,
    }
}

fn pair_two(a_addr: Address, b_addr: Address, now: Duration) -> (Endpoint<MemStorage>, Endpoint<MemStorage>) {
    let l = LocalNetwork::new();
    let ha = encode_hints(&[mdp::address::LocalAddress::established_locally(a_addr)], &l);
    let hb = encode_hints(&[mdp::address::LocalAddress::established_locally(b_addr)], &l);
    let mut ca = Ceremony::start_v1(0, &ha).unwrap();
    let mut cb = Ceremony::start_v1(0, &hb).unwrap();
    let (pa, pb) = (ca.payload().unwrap().to_vec(), cb.payload().unwrap().to_vec());
    let ra = ca.complete(&pb).unwrap();
    let rb = cb.complete(&pa).unwrap();
    let (mut a, _) = Endpoint::start(MemStorage::default(), opts(), now).unwrap();
    let (mut b, _) = Endpoint::start(MemStorage::default(), opts(), now).unwrap();
    a.add_pair(PeerId(1), ra, now).unwrap();
    b.add_pair(PeerId(1), rb, now).unwrap();
    (a, b)
}

/// Port-restricted NAT simulator: drops inbound packets unless `owner` sent
/// to `from` within the last 30 seconds.
struct PrNat {
    pub_addr: Address,
    timeout: Duration,
    openings: std::collections::HashMap<Address, Duration>,
}

impl PrNat {
    fn new(pub_addr: Address, timeout: Duration) -> Self {
        Self { pub_addr, timeout, openings: std::collections::HashMap::new() }
    }
    fn outbound(&mut self, to: Address, now: Duration) {
        self.openings.insert(to, now);
    }
    fn admits(&self, from: Address, now: Duration) -> bool {
        self.openings.get(&from).is_some_and(|at| now.saturating_sub(*at) < self.timeout)
    }
}

fn pump(
    a: &mut Endpoint<MemStorage>,
    na: &mut PrNat,
    b: &mut Endpoint<MemStorage>,
    nb: &mut PrNat,
    now: Duration,
    a_got: &mut Vec<Vec<u8>>,
    b_got: &mut Vec<Vec<u8>>,
) -> (usize, usize) {
    let mut sent_a = 0;
    let mut sent_b = 0;
    for _ in 0..8 {
        let mut any = false;
        while let Some(tx) = a.poll_transmit() {
            any = true;
            sent_a += 1;
            na.outbound(tx.to, now);
            if tx.to == nb.pub_addr && nb.admits(na.pub_addr, now) {
                b.receive(&tx.packet, Some(na.pub_addr), now);
            }
        }
        while let Some(tx) = b.poll_transmit() {
            any = true;
            sent_b += 1;
            nb.outbound(tx.to, now);
            if tx.to == na.pub_addr && na.admits(nb.pub_addr, now) {
                a.receive(&tx.packet, Some(nb.pub_addr), now);
            }
        }
        while let Some(ev) = a.poll_event() {
            if let Event::Data { data, .. } = ev {
                a_got.push(data.to_vec());
            }
        }
        while let Some(ev) = b.poll_event() {
            if let Event::Data { data, .. } = ev {
                b_got.push(data.to_vec());
            }
        }
        if !any {
            break;
        }
    }
    (sent_a, sent_b)
}

#[test]
fn staggered_45s_start_behind_pr_nats_connects_with_single_sealed_counter() {
    let t0 = Duration::from_secs(1000);
    let a_pub = addr([198, 51, 100, 10], 41000);
    let b_pub = addr([203, 0, 113, 20], 42000);
    let (mut a, mut b) = pair_two(a_pub, b_pub, t0);
    a.set_knock_policy(KnockPolicy::surgical());
    b.set_knock_policy(KnockPolicy::surgical());

    let mut na = PrNat::new(a_pub, Duration::from_secs(30));
    let mut nb = PrNat::new(b_pub, Duration::from_secs(30));
    let (mut a_got, mut b_got) = (Vec::new(), Vec::new());

    // A starts at t=0s and keeps knocking every 15s through the 30s NAT window.
    let _ = a.send(PeerId(1), b"wake", t0);
    assert!(a.is_knocking(PeerId(1)));
    let counters_after_start = a.pair(PeerId(1)).unwrap().next_counter();
    assert_eq!(counters_after_start, 1, "knocking must seal only 1 Message1");

    for s in 1..45 {
        let now = t0 + Duration::from_secs(s);
        a.tick(now);
        pump(&mut a, &mut na, &mut b, &mut nb, now, &mut a_got, &mut b_got);
        assert!(a.addresses(PeerId(1)).unwrap().current().is_none(), "B has not started yet");
    }

    // B wakes up 45 seconds later (well past the 30s NAT timeout and v1 3-probe limit!).
    let t_b = t0 + Duration::from_secs(45);
    b.tick(t_b);
    let _ = b.send(PeerId(1), b"hi a", t_b);
    pump(&mut a, &mut na, &mut b, &mut nb, t_b, &mut a_got, &mut b_got);

    // Advance up to 5 seconds so both sides finish validation.
    for ms in 1..=50 {
        let now = t_b + Duration::from_millis(ms * 100);
        a.tick(now);
        b.tick(now);
        pump(&mut a, &mut na, &mut b, &mut nb, now, &mut a_got, &mut b_got);
        if a.addresses(PeerId(1)).unwrap().current().is_some()
            && b.addresses(PeerId(1)).unwrap().current().is_some()
        {
            break;
        }
    }

    assert_eq!(a.addresses(PeerId(1)).unwrap().current(), Some(b_pub));
    assert_eq!(b.addresses(PeerId(1)).unwrap().current(), Some(a_pub));
    assert!(!a.is_knocking(PeerId(1)), "knocking must stop immediately on validation");
    assert!(!b.is_knocking(PeerId(1)), "knocking must stop immediately on validation");
    let a_n = a.pair(PeerId(1)).unwrap().next_counter();
    let b_n = b.pair(PeerId(1)).unwrap().next_counter();
    // Lo side spent 1 sealed counter (Message1); Hi side spent 2 (Message1 + yielding Message2).
    let (lo_n, hi_n) = if a.pair(PeerId(1)).unwrap().record().side() == mdp::pairing::Side::Lo {
        (a_n, b_n)
    } else {
        (b_n, a_n)
    };
    assert_eq!(lo_n, 1, "lo side spent only 1 sealed counter across 45s of knocking");
    assert_eq!(hi_n, 2, "hi side spent 2 sealed counters (Message1 + Message2)");

    // Verify direct encrypted messaging works both ways.
    assert_eq!(a.send(PeerId(1), b"direct from A", t_b + Duration::from_secs(6)), Offer::Sent);
    assert_eq!(b.send(PeerId(1), b"direct from B", t_b + Duration::from_secs(6)), Offer::Sent);
    pump(&mut a, &mut na, &mut b, &mut nb, t_b + Duration::from_secs(6), &mut a_got, &mut b_got);
    assert_eq!(b_got, vec![b"direct from A".to_vec()]);
    assert_eq!(a_got, vec![b"direct from B".to_vec()]);
}

#[test]
fn knock_budget_caps_cleanly_at_schedule_limit() {
    let t0 = Duration::from_secs(1000);
    let a_pub = addr([198, 51, 100, 10], 41000);
    let b_pub = addr([203, 0, 113, 20], 42000);
    let (mut a, _) = pair_two(a_pub, b_pub, t0);
    let policy = KnockPolicy::surgical();
    let max_len = policy.schedule.len();
    assert_eq!(max_len, 20);
    a.set_knock_policy(policy);

    assert!(a.knock(PeerId(1), None, t0));
    let mut knocks = 0usize;
    while a.poll_transmit().is_some() {
        knocks += 1;
    }
    // Step through 20 minutes; A must emit at most 20 knock packets (ignoring
    // normal v1 resend rounds which are separate) and stop cleanly.
    let mut last_tick = t0;
    while last_tick < t0 + Duration::from_secs(1200) {
        let next = a.next_timer().unwrap_or(last_tick + Duration::from_secs(30));
        last_tick = next.min(t0 + Duration::from_secs(1200));
        a.tick(last_tick);
        while a.poll_transmit().is_some() {
            knocks += 1;
        }
    }
    assert!(!a.is_knocking(PeerId(1)), "knock must stop cleanly after schedule exhaustion");
    assert!(knocks <= max_len + 12, "bounded packets sent: {knocks}");
    assert_eq!(a.pair(PeerId(1)).unwrap().next_counter(), 1, "only 1 sealed counter used");
}

#[test]
fn keepalive_keeps_pr_nat_warm_past_idle_timeout() {
    let t0 = Duration::from_secs(1000);
    let a_pub = addr([198, 51, 100, 10], 41000);
    let b_pub = addr([203, 0, 113, 20], 42000);
    let (mut a, mut b) = pair_two(a_pub, b_pub, t0);
    a.set_knock_policy(KnockPolicy::surgical());
    b.set_knock_policy(KnockPolicy::surgical());
    let mut na = PrNat::new(a_pub, Duration::from_secs(30));
    let mut nb = PrNat::new(b_pub, Duration::from_secs(30));
    let (mut a_got, mut b_got) = (Vec::new(), Vec::new());

    // Connect both sides at t0.
    let _ = a.send(PeerId(1), b"go", t0);
    let _ = b.send(PeerId(1), b"go", t0);
    for ms in 0..30 {
        let now = t0 + Duration::from_millis(ms * 100);
        a.tick(now);
        b.tick(now);
        pump(&mut a, &mut na, &mut b, &mut nb, now, &mut a_got, &mut b_got);
    }
    assert_eq!(a.addresses(PeerId(1)).unwrap().current(), Some(b_pub));
    assert_eq!(b.addresses(PeerId(1)).unwrap().current(), Some(a_pub));

    // Sit idle for 90 seconds (3x the 30s NAT timeout). Keepalives every 20s keep both NATs warm!
    for s in 3..=93 {
        let now = t0 + Duration::from_secs(s);
        a.tick(now);
        b.tick(now);
        pump(&mut a, &mut na, &mut b, &mut nb, now, &mut a_got, &mut b_got);
    }

    // Send a single message from A -> B with zero prior warm-up: must pass right through!
    let t_end = t0 + Duration::from_secs(94);
    assert_eq!(a.send(PeerId(1), b"still warm", t_end), Offer::Sent);
    let (sa, sb) = pump(&mut a, &mut na, &mut b, &mut nb, t_end, &mut a_got, &mut b_got);
    assert_eq!(
        b_got,
        vec![b"still warm".to_vec()],
        "sa={sa} sb={sb} na_open={:?} nb_open={:?} a_cur={:?} b_cur={:?} a_sess={} b_sess={}",
        na.openings.get(&b_pub),
        nb.openings.get(&a_pub),
        a.addresses(PeerId(1)).unwrap().current(),
        b.addresses(PeerId(1)).unwrap().current(),
        a.pair(PeerId(1)).unwrap().has_session(),
        b.pair(PeerId(1)).unwrap().has_session(),
    );
}
