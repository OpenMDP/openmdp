//! Spec 06 (bearers) UDP checks, the file store, and milestone 1 of the
//! thesis over real UDP sockets.
//!
//! Everything here runs on the loopback interface of one host. Spec 04
//! allows no pairing hint at a loopback address, and a normal build cannot
//! make or accept one; these tests turn on the allowance that exists only
//! under `cfg(any(test, feature = "test-vectors"))`
//! ([`LocalNetwork::allow_loopback_hints_for_tests`]). A loopback address
//! as the source of a packet needs no allowance: it is a usable address.

#![cfg(feature = "udp")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use mdp::address::{Address, Bearers, LocalNetwork, encode_hints};
use mdp::endpoint::{Endpoint, Event, Offer, Options, PeerId, Storage};
use mdp::handshake::Config;
use mdp::pairing::Ceremony;
use mdp::store::FileStore;
use mdp::udp::{Received, UdpBearer};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PEER: PeerId = PeerId(1);

/// A fresh directory for one test.
fn directory(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mdp-test-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn local_network() -> LocalNetwork {
    let mut local = LocalNetwork::new();
    local.allow_loopback_hints_for_tests();
    local
}

fn options(persist: bool) -> Options {
    Options {
        handshake: Config::new(Duration::from_secs(10), Duration::from_secs(60)).unwrap(),
        persist_last_address: persist,
        persist_introductions: false,
        services: mdp::rendezvous::Services::default(),
        local: local_network(),
        bearers: Bearers { udp4: true, udp6: false },
    }
}

fn bearer() -> UdpBearer {
    let bearer = UdpBearer::bind(LOOPBACK, None, None).unwrap();
    bearer.set_timeout(Some(Duration::from_millis(1))).unwrap();
    bearer
}

fn address_of(bearer: &UdpBearer) -> Address {
    Address::from_socket(bearer.local().unwrap())
}

/// Waits up to a second for one payload.
fn receive(bearer: &UdpBearer) -> Received {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match bearer.receive().unwrap() {
            Received::Idle if Instant::now() < deadline => {}
            other => return other,
        }
    }
}

/// Waits up to a second for one payload on a plain socket.
fn receive_raw(socket: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
    socket.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut buffer = [0u8; 2000];
    socket.recv_from(&mut buffer).ok().map(|(len, from)| (buffer[..len].to_vec(), from))
}

/// One endpoint with its socket, its files and its own timer.
struct Host {
    ep: Endpoint<FileStore>,
    bearer: UdpBearer,
    dir: PathBuf,
    started: Instant,
    data: Vec<Vec<u8>>,
    validated: Vec<Address>,
}

impl Host {
    /// Starts an endpoint from what `dir` holds, on a socket bound by spec
    /// 06's rule 3 with `kept` as the port it had before.
    fn start(dir: PathBuf, kept: Option<u16>, persist: bool) -> Self {
        let bearer = UdpBearer::bind(LOOPBACK, None, kept).unwrap();
        bearer.set_timeout(Some(Duration::from_millis(1))).unwrap();
        let started = Instant::now();
        let store = FileStore::open(&dir).unwrap();
        let (ep, refused) = Endpoint::start(store, options(persist), Duration::from_secs(1)).unwrap();
        assert!(refused.is_empty());
        Self { ep, bearer, dir, started, data: Vec::new(), validated: Vec::new() }
    }

    fn now(&self) -> Duration {
        Duration::from_secs(1) + self.started.elapsed()
    }

    fn at(&self) -> Address {
        address_of(&self.bearer)
    }

    /// One round: the timers, what there is to send, what has arrived.
    fn turn(&mut self) {
        self.ep.tick(self.now());
        self.flush();
        for _ in 0..32 {
            match self.bearer.receive().unwrap() {
                Received::Packet(packet, source) => {
                    self.ep.receive(&packet, Some(source), self.now());
                    self.flush();
                }
                Received::Dropped => {}
                Received::Idle => break,
            }
        }
    }

    fn flush(&mut self) {
        while let Some(transmit) = self.ep.poll_transmit() {
            let _ = self.bearer.send(&transmit.packet, &transmit.to);
        }
        while let Some(event) = self.ep.poll_event() {
            match event {
                Event::Data { data, .. } => self.data.push(data.to_vec()),
                Event::Validated { address, .. } => self.validated.push(address),
                Event::Stopped { .. } => panic!("storage failed"),
            }
        }
    }

    /// Waits up to a second for one payload of the size of a packet and
    /// gives it to the endpoint.
    fn take_in(&mut self) {
        let Received::Packet(packet, source) = receive(&self.bearer) else { panic!("no packet arrived") };
        self.ep.receive(&packet, Some(source), self.now());
        self.flush();
    }

    /// Ends the endpoint and its socket, as a process exit would, and
    /// returns the directory and the port to keep.
    fn stop(self) -> (PathBuf, u16) {
        let port = self.bearer.port().unwrap();
        drop(self.ep.into_storage());
        (self.dir, port)
    }
}

/// Runs both hosts until `done` says so, for at most ten seconds.
fn until(a: &mut Host, b: &mut Host, what: &str, mut done: impl FnMut(&mut Host, &mut Host) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.turn();
        b.turn();
        if done(a, b) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
    }
}

/// Offers `data` from `from` until the endpoint takes it, then runs until
/// it has arrived at `to`.
fn deliver(from: &mut Host, to: &mut Host, data: &[u8]) {
    let mut sent = false;
    let before = to.data.len();
    until(from, to, &format!("{:?} to arrive", String::from_utf8_lossy(data)), |from, to| {
        if !sent {
            sent = from.ep.send(PEER, data, from.now()) == Offer::Sent;
        }
        to.data[before..].iter().any(|d| d == data)
    });
}

/// Two hosts on loopback, paired by an exchange of payload text, each
/// holding the other's socket address as a hint.
fn paired(name: &str, persist: bool) -> (Host, Host) {
    let mut a = Host::start(directory(&format!("{name}-a")), None, persist);
    let mut b = Host::start(directory(&format!("{name}-b")), None, persist);
    let hints = |host: &Host| encode_hints(&host.bearer.hints().unwrap(), &local_network());
    assert_eq!(hints(&a), a.at().entry(), "the hint is the bound socket's own address and port");
    let mut ca = Ceremony::start_v1(0, &hints(&a)).unwrap();
    let mut cb = Ceremony::start_v1(0, &hints(&b)).unwrap();
    // "Pair by pasted key material": the text form, as a person would
    // carry it.
    let (ta, tb) = (ca.payload_text().unwrap(), cb.payload_text().unwrap());
    a.ep.add_pair(PEER, ca.complete_text(&tb).unwrap(), a.now()).unwrap();
    b.ep.add_pair(PEER, cb.complete_text(&ta).unwrap(), b.now()).unwrap();
    (a, b)
}

// ---------------------------------------------------------------------
// Milestone 1

/// Thesis, milestone 1: "Two endpoints, one network. Pair by pasted key
/// material, complete the handshake, exchange sealed datagrams over UDP,
/// and survive one side changing its address." Then both restart from
/// their files with kept ports and reconnect (spec 04 check 37, over real
/// sockets).
#[test]
fn milestone_1_two_endpoints_over_udp() {
    let (mut a, mut b) = paired("milestone", true);
    let (at_a, at_b) = (a.at(), b.at());

    // The handshake, and validation both ways.
    deliver(&mut a, &mut b, b"hello from a");
    deliver(&mut b, &mut a, b"hello from b");
    assert_eq!((a.validated.clone(), b.validated.clone()), (vec![at_b], vec![at_a]));
    assert_eq!((a.ep.addresses(PEER).unwrap().current(), b.ep.addresses(PEER).unwrap().current()), (Some(at_b), Some(at_a)));
    assert!(a.ep.pair(PEER).unwrap().has_session() && b.ep.pair(PEER).unwrap().has_session());
    // One sealed counter each: message 1 and message 2. Everything since
    // went in the session.
    assert_eq!((a.ep.pair(PEER).unwrap().next_counter(), b.ep.pair(PEER).unwrap().next_counter()), (1, 1));
    for i in 0..20u8 {
        deliver(&mut a, &mut b, &[b'a', i]);
        deliver(&mut b, &mut a, &[b'b', i]);
    }

    // `a` changes its address: its socket is closed and a new one bound,
    // on a new port, and its system reports the change.
    a.ep.local_report(PEER, at_a, a.now());
    a.bearer = bearer();
    let moved = a.at();
    assert_ne!(moved, at_a);
    a.ep.local_report(PEER, moved, a.now());
    until(&mut a, &mut b, "the peer to validate the new address", |_, b| b.ep.addresses(PEER).unwrap().current() == Some(moved));
    assert_eq!(b.validated, [at_a, moved]);
    assert_eq!(a.ep.addresses(PEER).unwrap().current(), Some(at_b), "the mover's view of the peer is unchanged");
    // Data still flows, both ways, to and from the new address. The old
    // socket is closed: anything sent there is lost, and nothing is.
    for i in 0..20u8 {
        deliver(&mut b, &mut a, &[b'B', i]);
        deliver(&mut a, &mut b, &[b'A', i]);
    }
    // No handshake was needed and no sealed counter was used.
    assert_eq!((a.ep.pair(PEER).unwrap().next_counter(), b.ep.pair(PEER).unwrap().next_counter()), (1, 1));

    // Both restart from their files, each binding the port it had.
    let ((dir_a, port_a), (dir_b, port_b)) = (a.stop(), b.stop());
    let mut a = Host::start(dir_a, Some(port_a), true);
    let mut b = Host::start(dir_b, Some(port_b), true);
    assert_eq!((a.at(), b.at()), (moved, at_b), "the kept ports were free, and were bound again");
    for host in [&a, &b] {
        let addresses = host.ep.addresses(PEER).unwrap();
        assert_eq!((addresses.current(), addresses.attempt_target()), (None, None));
        assert!(!host.ep.pair(PEER).unwrap().has_session());
    }
    // `b` holds two candidates for `a`: the address that was last current,
    // which is where `a` is, and the hint from pairing, where nobody
    // listens any more. Its probes to the dead one draw ICMP errors, which
    // change nothing.
    let candidates: Vec<Address> = b.ep.addresses(PEER).unwrap().candidates().iter().map(|c| c.address()).collect();
    assert_eq!(candidates, [moved, at_a]);
    deliver(&mut b, &mut a, b"hello again from b");
    deliver(&mut a, &mut b, b"hello again from a");
    assert_eq!((a.validated.clone(), b.validated.clone()), (vec![at_b], vec![moved]));
    assert_eq!((a.ep.pair(PEER).unwrap().next_counter(), b.ep.pair(PEER).unwrap().next_counter()), (2, 2));
    for i in 0..20u8 {
        deliver(&mut a, &mut b, &[b'x', i]);
        deliver(&mut b, &mut a, &[b'y', i]);
    }

    let (dir_a, _) = a.stop();
    let (dir_b, _) = b.stop();
    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

// ---------------------------------------------------------------------
// Spec 06, UDP checks

#[test]
fn check_01_one_payload_is_one_packet_unchanged() {
    let (sender, receiver) = (bearer(), bearer());
    let plain = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    let plain_at = Address::from_socket(plain.local_addr().unwrap());
    for len in [31usize, 32, 79, 600, 1199, 1200] {
        let packet: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
        // What leaves is the packet and nothing else: a plain socket sees
        // exactly those bytes, no byte before or after.
        sender.send(&packet, &plain_at).unwrap();
        let (payload, from) = receive_raw(&plain).expect("a payload");
        assert_eq!(payload, packet, "{len} bytes");
        assert_eq!(from, sender.local().unwrap());
        // What arrives is handed over unchanged.
        sender.send(&packet, &address_of(&receiver)).unwrap();
        assert_eq!(receive(&receiver), Received::Packet(packet, address_of(&sender)));
    }
    // Nothing that is not the size of a packet is ever sent.
    for len in [0usize, 1, 30, 1201, 3000] {
        assert!(sender.send(&vec![0u8; len], &plain_at).is_err(), "{len} bytes");
    }
    assert!(receive_raw(&plain).is_none());
}

#[test]
fn check_02_a_payload_that_is_not_one_packet_opens_nothing() {
    let (mut a, mut b) = paired("payloads", false);
    let plain = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    let to_b = b.bearer.local().unwrap();
    // Two valid packets: `a`'s message 1, and a sealed datagram of 1200
    // bytes, the largest there is.
    assert_eq!(a.ep.send(PEER, b"x", a.now()), Offer::HandshakeStarted);
    let message1 = a.ep.poll_transmit().unwrap().packet;
    let largest = a.ep.sealed_packet_for_tests(PEER, 0x01, &[0x42; 1169]).unwrap();
    assert_eq!((message1.len(), largest.len()), (139, 1200));

    let stats = b.ep.table_stats_for_tests();
    // 30 bytes, and 1201 bytes: dropped by the bearer, before any lookup.
    plain.send_to(&message1[..30], to_b).unwrap();
    assert_eq!(receive(&b.bearer), Received::Dropped);
    plain.send_to(&[&largest[..], &[0]].concat(), to_b).unwrap();
    assert_eq!(receive(&b.bearer), Received::Dropped, "1201 bytes whose first 1200 are a valid packet");
    plain.send_to(&vec![7u8; 1500], to_b).unwrap();
    assert_eq!(receive(&b.bearer), Received::Dropped);
    assert_eq!(b.ep.table_stats_for_tests(), stats, "the table was not consulted");
    // Two valid packets end to end: the size of a packet, so it reaches
    // the table, where its tag is known; it fails to open, and neither
    // packet inside it is tried.
    plain.send_to(&[&message1[..], &message1[..]].concat(), to_b).unwrap();
    b.take_in();
    plain.send_to(&[&message1[..], &largest[..1000]].concat(), to_b).unwrap();
    b.take_in();
    let after = b.ep.table_stats_for_tests();
    assert_eq!((after.lookups, after.offers), (stats.lookups + 2, stats.offers + 2));
    // No reply to any of them, and nothing opened.
    assert!(receive_raw(&plain).is_none());
    assert_eq!(a.bearer.receive().unwrap(), Received::Idle);
    assert!(b.data.is_empty());
    assert_eq!(b.ep.pair(PEER).unwrap().sealed_debt(), 0);

    // Each of the two, sent as one payload, still opens.
    plain.send_to(&largest, to_b).unwrap();
    b.take_in();
    assert_eq!(b.data, [vec![0x42; 1169]]);
    a.bearer.send(&message1, &b.at()).unwrap();
    until(&mut a, &mut b, "the handshake", |a, b| a.ep.pair(PEER).unwrap().has_session() && b.ep.pair(PEER).unwrap().has_session());
}

#[test]
fn check_03_no_fixed_port() {
    // With no port configured and none kept, the system chooses.
    let first = UdpBearer::bind(LOOPBACK, None, None).unwrap();
    let second = UdpBearer::bind(LOOPBACK, None, None).unwrap();
    let (port, other) = (first.port().unwrap(), second.port().unwrap());
    assert!(port != 0 && other != 0 && port != other);
    // An endpoint that keeps its port binds it again after a restart
    // while it is free.
    drop(first);
    let again = UdpBearer::bind(LOOPBACK, None, Some(port)).unwrap();
    assert_eq!(again.port().unwrap(), port);
    // While it is not free, the system chooses another.
    let elsewhere = UdpBearer::bind(LOOPBACK, None, Some(port)).unwrap();
    assert!(![0, port].contains(&elsewhere.port().unwrap()));
    // A configured port comes first, and failing to bind it is an error,
    // not a reason to pick another.
    drop(again);
    assert_eq!(UdpBearer::bind(LOOPBACK, Some(port), Some(other)).unwrap().port().unwrap(), port);
    assert!(UdpBearer::bind(LOOPBACK, Some(other), None).is_err(), "the configured port is taken");
    // That the source contains no port constant is by review: the only
    // value `src/udp.rs` passes as a port without having been given it is
    // the one that asks the system to choose, and `src/bin/mdp-demo.rs`
    // takes its port from the command line or from the file where it kept
    // the last one.
}

/// A payload that arrives as a wait ends is received by the next wait, not
/// lost. On Windows a timed receive loses some of them, so the bearer waits
/// another way there.
#[test]
fn a_payload_that_arrives_as_a_wait_ends_is_not_lost() {
    const SENT: u32 = 4000;
    let bearer = bearer();
    let to = bearer.local().unwrap();
    let sender = std::thread::spawn(move || {
        let socket = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        for n in 0..SENT {
            let mut packet = [0u8; 100];
            packet[..4].copy_from_slice(&n.to_be_bytes());
            socket.send_to(&packet, to).unwrap();
            // Gaps of 0.6 to 2.2 ms, around the wait of 1 ms.
            let next = Instant::now() + Duration::from_micros(600 + u64::from(n) * 37 % 1600);
            while Instant::now() < next {
                std::hint::spin_loop();
            }
        }
    });
    let mut arrived = std::collections::BTreeSet::new();
    let mut last = Instant::now();
    while arrived.len() < SENT as usize && last.elapsed() < Duration::from_secs(3) {
        if let Received::Packet(packet, _) = bearer.receive().unwrap() {
            arrived.insert(u32::from_be_bytes(packet[..4].try_into().unwrap()));
            last = Instant::now();
        }
    }
    sender.join().unwrap();
    let lost: Vec<u32> = (0..SENT).filter(|n| !arrived.contains(n)).collect();
    assert!(lost.is_empty(), "lost {} of {SENT}: {lost:?}", lost.len());
}

/// On a host with two local addresses of one family, with the peer's
/// packets arriving at the one the system would not choose by default.
/// Every address in 127.0.0.0/8 is local on Windows and Linux; toward
/// 127.0.0.1 the system's own choice of source is 127.0.0.1.
#[test]
fn check_04_packets_leave_from_where_they_arrive() {
    let second = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let Ok(bearer) = UdpBearer::bind(second, None, None) else {
        eprintln!("skipped: this host has no second loopback address");
        return;
    };
    bearer.set_timeout(Some(Duration::from_millis(1))).unwrap();
    let peer = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    // The system's default toward the peer is the first address.
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    probe.connect(peer.local_addr().unwrap()).unwrap();
    assert_eq!(probe.local_addr().unwrap().ip(), LOOPBACK, "not the address the packets arrive at");

    peer.send_to(&[1u8; 40], bearer.local().unwrap()).unwrap();
    let Received::Packet(_, source) = receive(&bearer) else { panic!("nothing arrived") };
    bearer.send(&[2u8; 40], &source).unwrap();
    let (_, from) = receive_raw(&peer).expect("the reply");
    assert_eq!(from, bearer.local().unwrap(), "it left from the address and port it receives at");
    assert_eq!(from.ip(), second);
    // The hint this bearer offers is that same address and port, and so is
    // what it reports as its local address toward the peer.
    assert_eq!(bearer.hints().unwrap()[0].address(), Address::from_socket(from));
    assert_eq!(bearer.local_toward(&source).unwrap(), Address::from_socket(from));
    // A wildcard address, from which the system would choose the source of
    // each reply, is refused: QA pass 2, R13.
    // The confirmation's C10: an IPv4 address in IPv4-mapped IPv6 form is
    // the IPv4 address, so the mapped wildcard is refused too, and a mapped
    // specific address binds as IPv4, the bearer UDP over IPv4.
    let mapped = UdpBearer::bind(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), None, None).unwrap();
    assert_eq!(mapped.local().unwrap().ip(), LOOPBACK);
    assert_eq!(mapped.bearers().unwrap(), Bearers { udp4: true, udp6: false });
    let mapped_wildcard = IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped());
    // The second confirmation's D6: Linux binds the IPv4 limited broadcast
    // address like the wildcard; it is refused too, in either form.
    let broadcast = IpAddr::V4(Ipv4Addr::BROADCAST);
    let mapped_broadcast = IpAddr::V6(Ipv4Addr::BROADCAST.to_ipv6_mapped());
    for wildcard in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        mapped_wildcard,
        broadcast,
        mapped_broadcast,
    ] {
        for (configured, kept) in [(None, None), (Some(bearer.port().unwrap()), None), (None, Some(1))] {
            let refused = UdpBearer::bind(wildcard, configured, kept).unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput, "{wildcard}");
        }
    }
}

#[test]
fn check_05_the_source_address_is_the_payloads_own() {
    let receiver = bearer();
    for _ in 0..4 {
        let sender = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        sender.send_to(&[9u8; 31], receiver.local().unwrap()).unwrap();
        let Received::Packet(packet, source) = receive(&receiver) else { panic!("nothing arrived") };
        assert_eq!(packet, [9u8; 31]);
        assert_eq!(source.to_socket(), sender.local_addr().unwrap());
        assert_eq!(source, Address::from_socket(sender.local_addr().unwrap()));
    }
    // Spec 04 check 3 at a real dual-stack socket would need IPv6; the
    // rewrite itself is tested in `tests/address.rs` and with packets in
    // `tests/endpoint.rs`.
}

#[test]
fn check_06_a_network_error_changes_nothing() {
    let (mut a, mut b) = paired("icmp", true);
    deliver(&mut a, &mut b, b"up");
    let port = a.bearer.port().unwrap();
    let picture = format!("{:?}", a.ep.addresses(PEER).unwrap());
    // A local port nobody listens on: a packet sent there draws an ICMP
    // port-unreachable aimed at the sender's socket.
    let closed = {
        let socket = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        Address::from_socket(socket.local_addr().unwrap())
    };
    for _ in 0..3 {
        let _ = a.bearer.send(&[0u8; 40], &closed);
        std::thread::sleep(Duration::from_millis(20));
        // Whatever the socket reports because of it is swallowed: the
        // bearer hands nothing up, so no packet is caused and no state of
        // spec 04 changes. On systems that report nothing for an
        // unconnected socket, there is nothing to swallow.
        for _ in 0..5 {
            assert!(matches!(a.bearer.receive().unwrap(), Received::Dropped | Received::Idle));
        }
    }
    a.turn();
    assert!(a.ep.poll_transmit().is_none());
    assert_eq!(format!("{:?}", a.ep.addresses(PEER).unwrap()), picture);
    // The socket is open, on the same port, and still works both ways.
    assert_eq!(a.bearer.port().unwrap(), port);
    deliver(&mut b, &mut a, b"still open");
    deliver(&mut a, &mut b, b"and sending");
}

/// Spec 04 check 34, the socket half: no socket has broadcast sending
/// enabled, so the system itself refuses a send to a broadcast address.
#[test]
fn spec_04_check_34_broadcast_sending_is_never_enabled() {
    for local in [LOOPBACK, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))] {
        let Ok(bearer) = UdpBearer::bind(local, None, None) else { continue };
        assert!(!bearer.broadcast().unwrap());
    }
    assert!(!include_str!("../src/udp.rs").contains("set_broadcast"));
}

// ---------------------------------------------------------------------
// The file store

#[test]
fn store_replaces_atomically_and_holds_only_the_latest_state() {
    let dir = directory("store");
    let mut store = FileStore::open(&dir).unwrap();
    assert!(store.load().unwrap().is_empty());
    for round in 0..5u8 {
        store.store_pair(PeerId(3), &[round; 100]).unwrap();
        store.store_pair(PeerId(12), &[round ^ 0xff; 50]).unwrap();
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "no temporary file is left: {names:?}");
        let loaded = store.load().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!((loaded[0].peer, &loaded[0].state[..]), (PeerId(3), &[round; 100][..]));
        assert_eq!((loaded[1].peer, &loaded[1].state[..]), (PeerId(12), &[round ^ 0xff; 50][..]));
    }
    // One writer: a second store cannot open the directory while the first
    // holds it, and can once it is gone.
    assert!(FileStore::open(&dir).is_err());
    drop(store);
    // A temporary file left by an interrupted write is never read, and is
    // removed; a file whose name is not one this store writes is not read.
    std::fs::write(dir.join("pair-3.state.tmp"), b"half a newer state").unwrap();
    std::fs::write(dir.join("pair-07.state"), b"not a name this store writes").unwrap();
    let mut store = FileStore::open(&dir).unwrap();
    assert!(!dir.join("pair-3.state.tmp").exists());
    let loaded = store.load().unwrap();
    assert_eq!(loaded.iter().map(|p| p.peer).collect::<Vec<_>>(), [PeerId(3), PeerId(12)]);
    assert_eq!(&loaded[0].state[..], &[4u8; 100][..], "the last state written, whole");
    // Removing a pair removes its files.
    store.store_last_address(PeerId(3), Some(&[1, 6, 10, 0, 0, 1, 0, 9])).unwrap();
    assert!(dir.join("pair-3.addr").exists());
    store.remove_pair(PeerId(3)).unwrap();
    assert!(!dir.join("pair-3.state").exists() && !dir.join("pair-3.addr").exists());
    assert_eq!(store.peers().unwrap(), [PeerId(12)]);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn store_a_damaged_pair_file_is_refused_at_startup() {
    let (a, b) = paired("damaged", true);
    let ((dir_a, _), (dir_b, _)) = (a.stop(), b.stop());
    let file = dir_a.join("pair-1.state");
    let whole = std::fs::read(&file).unwrap();
    for damaged in [&whole[..whole.len() - 1], &whole[..40], &[][..], &[&whole[..], &[0]].concat()] {
        std::fs::write(&file, damaged).unwrap();
        let store = FileStore::open(&dir_a).unwrap();
        let (ep, refused) = Endpoint::start(store, options(true), Duration::from_secs(1)).unwrap();
        assert_eq!(refused, [PEER], "{} of {} bytes", damaged.len(), whole.len());
        assert!(ep.peers().is_empty());
    }
    let mut flipped = whole.clone();
    flipped[whole.len() / 2] ^= 1;
    std::fs::write(&file, &flipped).unwrap();
    let (_, refused) = Endpoint::start(FileStore::open(&dir_a).unwrap(), options(true), Duration::from_secs(1)).unwrap();
    assert_eq!(refused, [PEER]);
    // The whole file starts.
    std::fs::write(&file, &whole).unwrap();
    let (ep, refused) = Endpoint::start(FileStore::open(&dir_a).unwrap(), options(true), Duration::from_secs(1)).unwrap();
    assert!(refused.is_empty());
    assert_eq!(ep.peers(), [PEER]);
    drop(ep);
    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

/// Spec 04 check 31, against real files.
#[test]
fn spec_04_check_31_the_last_address_on_disk() {
    let contains = |haystack: &[u8], needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);
    let (mut a, mut b) = paired("last-address", true);
    deliver(&mut a, &mut b, b"x");
    deliver(&mut b, &mut a, b"y");
    let (at_a, at_b) = (a.at(), b.at());
    let file = b.dir.join("pair-1.addr");
    // At most one address per pair beyond the hints, and not readable in
    // the clear: neither the entry nor the bare address bytes are in the
    // file, and each write looks different.
    let stored = std::fs::read(&file).unwrap();
    assert_eq!(stored.len(), 12 + 8 + 16, "a nonce, one IPv4 entry, an authentication tag");
    assert!(!contains(&stored, &at_a.entry()) && !contains(&stored, &at_a.entry()[2..]));
    // Nor is the peer's address readable in the encrypted pair state on disk;
    // the hint appears once inside the decrypted pair record state.
    let state = std::fs::read(b.dir.join("pair-1.state")).unwrap();
    assert!(state.starts_with(b"MDP2ENC\x01"), "pair state is encrypted at rest");
    assert_eq!(state.windows(8).filter(|w| *w == &at_a.entry()[..]).count(), 0, "encrypted on disk");
    let (dir_a, port_a) = a.stop();
    let (dir_b, port_b) = b.stop();
    {
        let mut store = FileStore::open(&dir_b).unwrap();
        let decrypted = store.load().unwrap();
        assert_eq!(
            decrypted[0].state.windows(8).filter(|w| *w == &at_a.entry()[..]).count(),
            1,
            "the hint, once in decrypted state"
        );
    }
    // A torn write of the last address leaves the pair usable: whatever is
    // in the file, the pair starts, with the hints as its candidates.
    for torn in [&stored[..stored.len() - 1], &stored[..5], &[][..], &[0u8; 36][..]] {
        std::fs::write(&file, torn).unwrap();
        let (ep, refused) = Endpoint::start(FileStore::open(&dir_b).unwrap(), options(true), Duration::from_secs(1)).unwrap();
        assert!(refused.is_empty());
        let candidates: Vec<Address> = ep.addresses(PEER).unwrap().candidates().iter().map(|c| c.address()).collect();
        assert_eq!(candidates, [at_a], "only the hint: {} bytes of the address file", torn.len());
    }
    // Losing address.key prevents decrypting the encrypted pair state (fail closed).
    std::fs::write(&file, &stored).unwrap();
    let saved_key = std::fs::read(dir_b.join("address.key")).unwrap();
    std::fs::remove_file(dir_b.join("address.key")).unwrap();
    let (ep, refused) = Endpoint::start(FileStore::open(&dir_b).unwrap(), options(true), Duration::from_secs(1)).unwrap();
    assert_eq!(refused, [PEER]);
    assert!(ep.peers().is_empty());
    drop(ep);
    std::fs::write(dir_b.join("address.key"), &saved_key).unwrap();
    // With persistence disabled, the file from the earlier run is erased
    // and none is written.
    let mut a = Host::start(dir_a, Some(port_a), false);
    let mut b = Host::start(dir_b, Some(port_b), false);
    assert!(!a.dir.join("pair-1.addr").exists() && !b.dir.join("pair-1.addr").exists());
    deliver(&mut a, &mut b, b"x");
    deliver(&mut b, &mut a, b"y");
    assert_eq!((a.validated.clone(), b.validated.clone()), (vec![at_b], vec![at_a]));
    assert!(!a.dir.join("pair-1.addr").exists() && !b.dir.join("pair-1.addr").exists());
    // Deleting the pair removes everything of it.
    let ((dir_a, _), (dir_b, _)) = (a.stop(), b.stop());
    let mut b = Host::start(dir_b, None, true);
    std::fs::write(b.dir.join("pair-1.addr"), [0u8; 36]).unwrap();
    assert!(b.dir.join("pair-1.state").exists());
    assert!(b.ep.remove_pair(PEER));
    assert!(!b.dir.join("pair-1.state").exists() && !b.dir.join("pair-1.addr").exists());
    let (dir_b, _) = b.stop();
    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

// ---------------------------------------------------------------------
// Cases the first QA pass (QA04) found.

/// A state file that cannot be opened or read stops its own pair and no
/// other. Here it is a directory with a state file's name: opening it
/// fails on Windows, reading it fails elsewhere.
#[test]
fn store_a_file_that_cannot_be_read_stops_its_pair_alone() {
    let (a, b) = paired("unreadable", true);
    let ((dir_a, _), (dir_b, _)) = (a.stop(), b.stop());
    std::fs::create_dir(dir_a.join("pair-5.state")).unwrap();
    let mut store = FileStore::open(&dir_a).unwrap();
    let loaded = store.load().expect("the store loads what it can");
    assert_eq!(loaded.iter().map(|p| (p.peer, p.state.is_empty())).collect::<Vec<_>>(), [(PEER, false), (PeerId(5), true)]);
    let (ep, refused) = Endpoint::start(store, options(true), Duration::from_secs(1)).unwrap();
    assert_eq!(refused, [PeerId(5)], "the unreadable one is refused");
    assert_eq!(ep.peers(), [PEER], "and the good pair starts");
    drop(ep);
    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

/// Opening a directory removes the temporary files this store writes and
/// leaves every other file alone, one whose name ends the same way
/// included.
#[test]
fn store_removes_only_its_own_temporary_files() {
    let dir = directory("temporaries");
    drop(FileStore::open(&dir).unwrap());
    let own = ["pair-3.state.tmp", "pair-3.addr.tmp", "pair-18446744073709551615.state.tmp", "address.key.tmp"];
    let foreign = [
        "my-notes.tmp",
        ".tmp",
        "lock.tmp",
        "bind.tmp",
        "pair-03.state.tmp",
        "pair-+3.state.tmp",
        "pair-x.addr.tmp",
        "pair-3.state.tmp.tmp",
        "pair-3.tmp",
        "pair-18446744073709551616.state.tmp",
        "xpair-3.state.tmp",
    ];
    for name in own.iter().chain(&foreign) {
        std::fs::write(dir.join(name), b"left behind").unwrap();
    }
    let store = FileStore::open(&dir).unwrap();
    for name in own {
        assert!(!dir.join(name).exists(), "{name} is this store's and was left");
    }
    for name in foreign {
        assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"left behind", "{name} is not this store's");
    }
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 04, "What is persisted": the last address is erased with the pair
/// record. An address file left without its pair is not inherited by the
/// next pair stored under the same handle: after a restart that pair's
/// candidates are its own hints, and message 1 goes nowhere else.
#[test]
fn store_a_new_pair_does_not_inherit_an_address_file_left_behind() {
    let dir = directory("orphan");
    let stale = Address::Udp4 { ip: [192, 0, 2, 77], port: 4444 };
    let hint = Address::Udp4 { ip: [198, 51, 100, 1], port: 5555 };
    {
        let mut store = FileStore::open(&dir).unwrap();
        store.store_last_address(PEER, Some(&stale.entry())).unwrap();
        assert!(dir.join("pair-1.addr").exists() && store.peers().unwrap().is_empty(), "an address and no pair");
        let (mut ep, _) = Endpoint::start(store, options(true), Duration::from_secs(1)).unwrap();
        let mut ours = Ceremony::start_v1(0, b"").unwrap();
        let theirs = Ceremony::start_v1(0, &hint.entry()).unwrap();
        ep.add_pair(PEER, ours.complete(theirs.payload().unwrap()).unwrap(), Duration::from_secs(1)).unwrap();
        assert!(!dir.join("pair-1.addr").exists(), "erased when the new pair was added");
    }
    let (mut ep, refused) = Endpoint::start(FileStore::open(&dir).unwrap(), options(true), Duration::from_secs(2)).unwrap();
    assert!(refused.is_empty());
    let candidates: Vec<Address> = ep.addresses(PEER).unwrap().candidates().iter().map(|c| c.address()).collect();
    assert_eq!(candidates, [hint], "the hint and nothing else");
    assert_eq!(ep.send(PEER, b"x", Duration::from_secs(2)), Offer::HandshakeStarted);
    let mut to = Vec::new();
    while let Some(transmit) = ep.poll_transmit() {
        to.push(transmit.to);
    }
    assert_eq!(to, [hint]);
    drop(ep);

    // Opening the directory removes an address file that has no state
    // file, whatever the endpoint is later told about persisting, and
    // leaves the address of a pair that has one.
    let mut store = FileStore::open(&dir).unwrap();
    store.store_last_address(PEER, Some(&stale.entry())).unwrap();
    store.store_last_address(PeerId(9), Some(&stale.entry())).unwrap();
    drop(store);
    assert!(dir.join("pair-1.addr").exists() && dir.join("pair-9.addr").exists() && !dir.join("pair-9.state").exists());
    let mut store = FileStore::open(&dir).unwrap();
    assert!(!dir.join("pair-9.addr").exists(), "an address without its pair");
    let loaded = store.load().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!((loaded[0].peer, loaded[0].last_address.as_deref()), (PEER, Some(&stale.entry()[..])), "a pair's own address stays");
    // Removal takes the address first, then the state.
    store.remove_pair(PEER).unwrap();
    assert!(!dir.join("pair-1.addr").exists() && !dir.join("pair-1.state").exists());
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// On a system with file modes the directory and every file in it are for
/// this user alone, and a directory that others can reach is refused.
#[cfg(unix)]
#[test]
fn store_files_are_for_this_user_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = directory("modes");
    let mode = |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let mut store = FileStore::open(&dir).unwrap();
    store.store_pair(PEER, &[1; 10]).unwrap();
    store.store_last_address(PEER, Some(&[1, 6, 10, 0, 0, 1, 0, 9])).unwrap();
    assert_eq!(mode(&dir), 0o700);
    for name in ["lock", "address.key", "pair-1.state", "pair-1.addr"] {
        assert_eq!(mode(&dir.join(name)) & 0o077, 0, "{name}");
    }
    drop(store);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(FileStore::open(&dir).is_err(), "a directory others can read is refused");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(FileStore::open(&dir).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 04 check 2, on the path the demo takes: an endpoint's own hints
/// come from its socket and from nothing else. After a handshake and
/// validation both ways, `a` holds `b`'s address as a hint, as a
/// candidate, as its current address and as its stored last address, and
/// has opened a path response whose `observed` is `a`'s own address. Its
/// hints for another pairing are still its own socket's address alone:
/// the peer's address is not in them, and its own is not left out because
/// a path response reported the same bytes.
#[test]
fn spec_04_check_02_an_endpoints_hints_come_from_its_own_socket_alone() {
    let (mut a, mut b) = paired("own-hints", true);
    let (at_a, at_b) = (a.at(), b.at());
    deliver(&mut a, &mut b, b"x");
    deliver(&mut b, &mut a, b"y");
    assert_eq!((a.validated.clone(), b.validated.clone()), (vec![at_b], vec![at_a]));
    let addresses = a.ep.addresses(PEER).unwrap();
    assert_eq!((addresses.current(), addresses.last_address()), (Some(at_b), Some(at_b)));
    assert!(a.dir.join("pair-1.addr").exists());

    let own = a.bearer.hints().unwrap();
    assert_eq!(own.iter().map(|hint| hint.address()).collect::<Vec<_>>(), [at_a]);
    let hints = encode_hints(&own, &local_network());
    assert_eq!(hints, at_a.entry(), "its own interface address with its own socket's port, and nothing else");
    assert!(hints.len() <= 64);
    assert_eq!(at_a.port(), a.bearer.port().unwrap());
    let entry = at_b.entry();
    assert!(!hints.windows(entry.len()).any(|w| w == entry), "the peer's address is not in them");
    // The payload of a second pairing carries exactly those hints.
    let again = Ceremony::start_v1(0, &hints).unwrap();
    let mut third = Ceremony::start_v1(0, b"").unwrap();
    let record = third.complete(again.payload().unwrap()).unwrap();
    assert_eq!(record.peer_hints(), at_a.entry());
    let ((dir_a, _), (dir_b, _)) = (a.stop(), b.stop());
    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

// ---------------------------------------------------------------------
// Cases the second QA pass (QA04, review) found.

/// R1: the directory is fixed when the store is opened. A relative path is
/// resolved then, once, to an absolute one, so a later change of the
/// working directory cannot send the writes to a directory other than the
/// one whose lock the store holds.
#[test]
fn store_the_directory_is_resolved_once_when_opened() {
    let relative = PathBuf::from(format!("target/mdp-test-{}-relative", std::process::id()));
    let _ = std::fs::remove_dir_all(&relative);
    let mut store = FileStore::open(&relative).unwrap();
    assert!(store.dir().is_absolute(), "{}", store.dir().display());
    assert_eq!(store.dir(), std::fs::canonicalize(&relative).unwrap());
    store.store_pair(PEER, &[7; 10]).unwrap();
    assert!(store.dir().join("pair-1.state").exists() && store.dir().join("lock").exists());
    drop(store);
    let _ = std::fs::remove_dir_all(relative);
}

/// R2: a damaged file of any size costs only what it holds, and none is
/// read whole. An address file or key of a size no stored one has gives no
/// last address and the pair starts; a state file larger than any state is
/// refused whole, and no prefix of it is taken for a state.
#[test]
fn store_files_of_the_wrong_size_are_not_taken_for_what_they_name() {
    let (a, b) = paired("sizes", true);
    let ((dir_a, _), (dir_b, _)) = (a.stop(), b.stop());
    let address = Address::Udp4 { ip: [192, 0, 2, 1], port: 4000 };
    {
        let mut store = FileStore::open(&dir_a).unwrap();
        store.store_last_address(PEER, Some(&address.entry())).unwrap();
        assert_eq!(store.load().unwrap()[0].last_address.as_deref(), Some(&address.entry()[..]));
    }
    let (addr, key, state) = (dir_a.join("pair-1.addr"), dir_a.join("address.key"), dir_a.join("pair-1.state"));
    let (good_addr, good_key, good_state) =
        (std::fs::read(&addr).unwrap(), std::fs::read(&key).unwrap(), std::fs::read(&state).unwrap());
    assert_eq!((good_addr.len(), good_key.len()), (36, 32));
    let starts_without_address = |expect_refused: bool| {
        let mut store = FileStore::open(&dir_a).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!((loaded.len(), loaded[0].last_address.is_none()), (1, true));
        let (ep, refused) = Endpoint::start(store, options(true), Duration::from_secs(1)).unwrap();
        if expect_refused {
            assert_eq!(refused, [PEER]);
            assert!(ep.peers().is_empty());
        } else {
            assert!(refused.is_empty() && ep.peers() == [PEER]);
        }
    };
    // An address file one byte longer, and one of 4 MiB.
    std::fs::write(&addr, [&good_addr[..], &[0]].concat()).unwrap();
    starts_without_address(false);
    std::fs::write(&addr, vec![0x5a; 4 << 20]).unwrap();
    starts_without_address(false);
    // A key one byte longer, and one of 4 MiB, beside a good address file:
    // both the address and the encrypted pair state are refused.
    std::fs::write(&addr, &good_addr).unwrap();
    std::fs::write(&key, [&good_key[..], &[0]].concat()).unwrap();
    starts_without_address(true);
    std::fs::write(&key, vec![0x5a; 4 << 20]).unwrap();
    starts_without_address(true);
    std::fs::write(&key, &good_key).unwrap();
    // A state file larger than any state, which begins with a whole one:
    // refused, and handed over empty rather than cut to a prefix.
    let mut large = good_state.clone();
    large.resize((1 << 20) + 1, 0);
    std::fs::write(&state, &large).unwrap();
    let mut store = FileStore::open(&dir_a).unwrap();
    assert!(store.load().unwrap()[0].state.is_empty());
    let (_, refused) = Endpoint::start(store, options(true), Duration::from_secs(1)).unwrap();
    assert_eq!(refused, [PEER]);
    // Put back whole, everything is read again.
    std::fs::write(&state, &good_state).unwrap();
    let mut store = FileStore::open(&dir_a).unwrap();
    assert_eq!(store.load().unwrap()[0].last_address.as_deref(), Some(&address.entry()[..]));
    drop(store);
    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

/// Confirmation 3, E1: a path with `..` does not make the store create a
/// directory inside one it has not checked. On Unix it is refused; on
/// Windows the path is made absolute with `..` resolved first, so nothing
/// is created inside it either.
#[test]
fn store_a_path_with_dot_dot_creates_nothing_inside() {
    let dir = directory("dotdot");
    std::fs::create_dir_all(&dir).unwrap();
    let opened = FileStore::open(dir.join("new").join(".."));
    assert!(!dir.join("new").exists(), "a directory was created inside the store");
    #[cfg(unix)]
    assert!(matches!(&opened, Err(error) if error.kind() == std::io::ErrorKind::InvalidInput));
    drop(opened);
    let _ = std::fs::remove_dir_all(dir);
}

/// R6: a removal reports success only once it is done. Here the address
/// file cannot be removed (a directory has its name): removing the pair
/// fails, and the state is left, so the pair is never left without its
/// state while its address remains. Erasing the address alone fails too.
#[test]
fn store_a_removal_that_cannot_finish_is_reported() {
    let dir = directory("removal");
    let mut store = FileStore::open(&dir).unwrap();
    store.store_pair(PEER, &[1; 10]).unwrap();
    std::fs::create_dir(dir.join("pair-1.addr")).unwrap();
    assert!(store.store_last_address(PEER, None).is_err());
    assert!(store.remove_pair(PEER).is_err());
    assert!(dir.join("pair-1.state").exists(), "the state stays while the address does");
    std::fs::remove_dir(dir.join("pair-1.addr")).unwrap();
    store.remove_pair(PEER).unwrap();
    assert!(!dir.join("pair-1.state").exists());
    // Nothing there to remove counts as removed.
    store.remove_pair(PEER).unwrap();
    store.store_last_address(PEER, None).unwrap();
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// R8: a temporary file is always created new. Whatever is at its name is
/// removed first and never written into; if it cannot be removed, the
/// write fails and the state before it stays.
#[test]
fn store_a_temporary_file_is_always_created_new() {
    let dir = directory("exclusive");
    let mut store = FileStore::open(&dir).unwrap();
    store.store_pair(PEER, &[1; 10]).unwrap();
    // A file left at the temporary name after the store was opened.
    std::fs::write(dir.join("pair-1.state.tmp"), [9u8; 500]).unwrap();
    store.store_pair(PEER, &[2; 10]).unwrap();
    let on_disk_2 = std::fs::read(dir.join("pair-1.state")).unwrap();
    assert!(on_disk_2.starts_with(b"MDP2ENC\x01"), "pair state is encrypted at rest");
    assert_eq!(store.load().unwrap()[0].state.as_slice(), &[2; 10], "the new state alone, not written into the old file");
    assert!(!dir.join("pair-1.state.tmp").exists());
    // Something at the name that cannot be removed: no write.
    std::fs::create_dir(dir.join("pair-1.state.tmp")).unwrap();
    assert!(store.store_pair(PEER, &[3; 10]).is_err());
    assert_eq!(std::fs::read(dir.join("pair-1.state")).unwrap(), on_disk_2);
    std::fs::remove_dir(dir.join("pair-1.state.tmp")).unwrap();
    store.store_pair(PEER, &[4; 10]).unwrap();
    assert_eq!(store.load().unwrap()[0].state.as_slice(), &[4; 10]);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// R8, on a system with links: a link at the temporary name is removed,
/// and the file it points to is not written.
#[cfg(unix)]
#[test]
fn store_a_link_at_a_temporary_name_is_not_followed() {
    let dir = directory("link");
    let outside = directory("link-target");
    std::fs::create_dir_all(&outside).unwrap();
    let target = outside.join("victim");
    std::fs::write(&target, b"untouched").unwrap();
    let mut store = FileStore::open(&dir).unwrap();
    let temporary = dir.join("pair-1.state.tmp");
    std::os::unix::fs::symlink(&target, &temporary).unwrap();
    store.store_pair(PEER, &[5; 10]).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
    // The state is a file of its own, not the link moved into place, and it
    // holds what was stored (encrypted at rest).
    assert!(std::fs::symlink_metadata(dir.join("pair-1.state")).unwrap().file_type().is_file());
    assert!(std::fs::symlink_metadata(&temporary).is_err(), "nothing is left at the temporary name");
    let loaded = store.load().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!((loaded[0].peer, &loaded[0].state[..]), (PEER, &[5; 10][..]));
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(outside);
}


/// Spec 05 check 45, the storage half: a held item is not readable in the
/// clear, reads back whole, cannot be moved to another number, and is
/// erased on request; a damaged item file costs only that item.
#[test]
fn check_05_45_held_items_are_encrypted_at_rest() {
    let dir = directory("held");
    let mut store = FileStore::open(&dir).unwrap();
    let item: Vec<u8> = b"an inner packet held for a peer, in the clear here".iter().copied().cycle().take(180).collect();
    store.store_held(7, Some(&item)).unwrap();
    let raw = std::fs::read(dir.join("held-7.item")).unwrap();
    assert!(!raw.windows(16).any(|w| item.windows(16).any(|x| x == w)), "not readable in the clear");
    let loaded = store.load_held().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!((loaded[0].0, &loaded[0].1[..]), (7, &item[..]));
    // Moved to another number, it does not open: handed over empty.
    std::fs::copy(dir.join("held-7.item"), dir.join("held-8.item")).unwrap();
    let mut loaded = store.load_held().unwrap();
    loaded.sort_by_key(|(order, _)| *order);
    assert!(loaded[1].1.is_empty());
    store.store_held(8, None).unwrap();
    store.store_held(7, None).unwrap();
    assert!(store.load_held().unwrap().is_empty());
    assert!(!dir.join("held-7.item").exists());
}
