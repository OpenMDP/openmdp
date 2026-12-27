//! Spec 04 (addresses and mobility) checks that need no endpoint: the
//! address and hint format, the candidate list, the arithmetic of the send
//! limit, the timing of a validation attempt and the forms of the two
//! control messages. Each test names the check in `spec/04-addresses.md` it
//! covers; the checks that need packets and pairs are in
//! `tests/endpoint.rs`, and a check listed in both has its other half there.
//!
//! Checks 16 and 38 are by review; a note stands where each would be.

use std::net::SocketAddr;
use std::time::Duration;

use mdp::address::{
    ATTEMPT_LIFETIME, Address, AddressState, Allowance, AttemptPoll, Bearers, CHALLENGE_TIMES,
    COLD_PROBES, KIND_UDP4, KIND_UDP6, LocalAddress, LocalNetwork, MAX_CANDIDATES, Packet, encode_hints,
    encode_response, parse_challenge, parse_hints, parse_response,
};

const UP: Bearers = Bearers::ALL;

fn v4(d: u8, port: u16) -> Address {
    Address::Udp4 { ip: [10, 0, 0, d], port }
}

fn v6(d: u8, port: u16) -> Address {
    let mut ip = [0u8; 16];
    ip[0] = 0x20;
    ip[1] = 0x01;
    ip[15] = d;
    Address::Udp6 { ip, port }
}

fn socket(text: &str) -> Address {
    Address::from_socket(text.parse::<SocketAddr>().unwrap())
}

/// An entry with any kind, `alen` and bytes.
fn raw(kind: u8, addr: &[u8]) -> Vec<u8> {
    let mut entry = vec![kind, addr.len() as u8];
    entry.extend_from_slice(addr);
    entry
}

fn entries(addresses: &[Address]) -> Vec<u8> {
    addresses.iter().flat_map(|a| a.entry()).collect()
}

fn local() -> LocalNetwork {
    LocalNetwork::new()
}

/// A time on the test's own timer.
fn at(ms: u64) -> Duration {
    Duration::from_secs(5_000) + Duration::from_millis(ms)
}

/// A small deterministic generator for the tests that try many inputs.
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

// ---------------------------------------------------------------------

#[test]
fn check_01_the_address_entry_format() {
    let a = v4(7, 0x1234);
    assert_eq!(a.entry(), [KIND_UDP4, 6, 10, 0, 0, 7, 0x12, 0x34], "the port is big-endian");
    let b = v6(9, 0xabcd);
    let mut expected = vec![KIND_UDP6, 18, 0x20, 0x01];
    expected.extend_from_slice(&[0; 13]);
    expected.extend_from_slice(&[9, 0xab, 0xcd]);
    assert_eq!(b.entry(), expected);
    assert_eq!((Address::from_entry(&a.entry()), Address::from_entry(&b.entry())), (Some(a), Some(b)));
    // Exactly one whole entry of a known kind with that kind's length.
    for bad in [&[][..], &[1], &[1, 6, 10, 0, 0, 7, 0x12], &[1, 6, 10, 0, 0, 7, 0x12, 0x34, 0], &[1, 5, 1, 2, 3, 4, 5], &[9, 0]] {
        assert_eq!(Address::from_entry(bad), None, "{bad:?}");
    }
    assert_eq!(a.to_socket(), "10.0.0.7:4660".parse().unwrap());
    assert_eq!(Address::from_socket(b.to_socket()), b);
}

#[test]
fn check_01_the_hint_parser_accepts_both_kinds_and_skips_what_it_must() {
    let (a, b, c) = (v4(1, 1001), v6(2, 1002), v4(3, 1003));
    // Both kinds, in order.
    assert_eq!(parse_hints(&entries(&[a, b, c]), &local()), [a, b, c]);
    // Three v6 entries fill 60 of the 64 bytes; eight v4 entries all 64.
    assert_eq!(entries(&[b, v6(3, 1), v6(4, 1)]).len(), 60);
    let eight: Vec<Address> = (1..=8).map(|d| v4(d, 2000)).collect();
    assert_eq!(entries(&eight).len(), 64);
    assert_eq!(parse_hints(&entries(&eight), &local()), eight);

    // An unknown kind is skipped by its `alen`, whatever that is.
    for alen in [0usize, 1, 6, 18, 30] {
        let mut hints = raw(0x7f, &vec![0xee; alen]);
        hints.extend(a.entry());
        assert_eq!(parse_hints(&hints, &local()), [a], "unknown kind with alen {alen}");
    }
    // A known kind with the wrong `alen` is skipped the same way.
    for (kind, alen) in [(KIND_UDP4, 5usize), (KIND_UDP4, 7), (KIND_UDP4, 18), (KIND_UDP6, 6), (KIND_UDP6, 17), (KIND_UDP4, 0)] {
        let mut hints = raw(kind, &vec![9; alen]);
        hints.extend(a.entry());
        assert_eq!(parse_hints(&hints, &local()), [a], "kind {kind} with alen {alen}");
    }
    // A duplicate of an earlier entry.
    assert_eq!(parse_hints(&entries(&[a, b, a, c, b]), &local()), [a, b, c]);

    // Each unusable address, a loopback address and 0.0.0.0/8, each
    // between two good entries.
    let mut with_broadcast = local();
    with_broadcast.add_broadcast([192, 168, 1, 255]);
    let skipped = [
        ("port zero", "10.0.0.9:0"),
        ("port zero, v6", "[2001::9]:0"),
        ("unspecified", "0.0.0.0:5"),
        ("unspecified, v6", "[::]:5"),
        ("multicast", "224.0.0.1:5"),
        ("multicast, top of the range", "239.255.255.255:5"),
        ("multicast, v6", "[ff02::1]:5"),
        ("limited broadcast", "255.255.255.255:5"),
        ("broadcast of a local network", "192.168.1.255:5"),
        ("link-local", "[fe80::1]:5"),
        ("link-local, top of the range", "[febf::1]:5"),
        ("loopback", "127.0.0.1:5"),
        ("loopback, anywhere in 127/8", "127.9.9.9:5"),
        ("loopback, v6", "[::1]:5"),
        ("0.0.0.0/8", "0.1.2.3:5"),
    ];
    for (what, text) in skipped {
        let bad = match text.parse::<SocketAddr>().unwrap() {
            SocketAddr::V4(s) => Address::Udp4 { ip: s.ip().octets(), port: s.port() },
            SocketAddr::V6(s) => Address::Udp6 { ip: s.ip().octets(), port: s.port() },
        };
        assert_eq!(parse_hints(&entries(&[a, bad, c]), &with_broadcast), [a, c], "{what}");
    }
    // IPv4-mapped IPv6 in encoded form, as kind 0x02.
    let mut mapped = [0u8; 18];
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12..16].copy_from_slice(&[10, 0, 0, 5]);
    mapped[17] = 5;
    let mut hints = a.entry();
    hints.extend(raw(KIND_UDP6, &mapped));
    hints.extend(c.entry());
    assert_eq!(parse_hints(&hints, &local()), [a, c], "IPv4-mapped IPv6");
    // Neighbours of the skipped ranges are kept: the broadcast address of
    // a network the system has not named, the edges of multicast and of
    // link-local.
    for text in ["192.168.1.255:5", "223.255.255.255:5", "240.0.0.1:5", "1.0.0.0:5", "128.0.0.1:5", "[fec0::1]:5", "[fe7f::1]:5", "[::2]:5"] {
        let good = socket(text);
        assert_eq!(parse_hints(&good.entry(), &local()), [good], "{text}");
    }
}

#[test]
fn check_01_the_hint_parser_stops_at_a_truncated_entry_and_never_fails() {
    let (a, b) = (v4(1, 1001), v6(2, 1002));
    // Every prefix of two entries: what was read whole is kept.
    let hints = entries(&[a, b]);
    for cut in 0..=hints.len() {
        let expected: &[Address] = if cut < 8 { &[] } else if cut < hints.len() { &[a] } else { &[a, b] };
        assert_eq!(parse_hints(&hints[..cut], &local()), expected, "cut at {cut}");
    }
    // An `alen` that runs past the end stops the parser even when the
    // bytes after it would have made an entry.
    let mut hints = a.entry();
    hints.extend([0x7f, 200]);
    hints.extend(b.entry());
    assert_eq!(parse_hints(&hints, &local()), [a]);

    // At most 8 are kept, of however many are offered.
    let many: Vec<Address> = (1..=20).map(|d| v4(d, 3000)).collect();
    assert_eq!(parse_hints(&entries(&many), &local()), many[..8]);

    // Any input of 0 to 64 bytes gives at most 8 distinct entries that may
    // stand in a hint, and no error: there is none to give.
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for round in 0..40_000u32 {
        let len = (round % 65) as usize;
        let mut hints = vec![0u8; len];
        for (i, byte) in hints.iter_mut().enumerate() {
            // Biased toward bytes that make plausible entries.
            *byte = match rng.below(4) {
                0 => [KIND_UDP4, KIND_UDP6, 6, 18, 0, 0xff, 0x7f, 2][rng.below(8) as usize],
                1 => i as u8,
                _ => rng.next() as u8,
            };
        }
        let parsed = parse_hints(&hints, &local());
        assert!(parsed.len() <= MAX_CANDIDATES);
        for (i, address) in parsed.iter().enumerate() {
            assert!(address.is_usable(&local()) && address.is_hintable(&local()), "{address:?} from {hints:?}");
            assert!(!parsed[..i].contains(address), "{address:?} twice from {hints:?}");
        }
    }
    for len in 0..=64usize {
        for fill in [0x00u8, 0x01, 0x02, 0x06, 0x12, 0xff] {
            assert!(parse_hints(&vec![fill; len], &local()).len() <= MAX_CANDIDATES);
        }
    }
}

/// Check 2, the half that is about the format. The other half, that an
/// address learned from a peer never becomes a hint, is a property of the
/// types: [`encode_hints`] takes only [`LocalAddress`] values, and nothing
/// in the crate makes one from a candidate, a peer's hint or an `observed`
/// field. `tests/endpoint.rs` has a test of that with packets, and
/// `tests/udp.rs` shows where a bearer's local addresses come from.
#[test]
fn check_02_own_hints_are_at_most_64_bytes_of_local_addresses() {
    let own: Vec<LocalAddress> = (1..=20).map(|d| LocalAddress::established_locally(v4(d, 5000))).collect();
    let hints = encode_hints(&own, &local());
    assert_eq!(hints.len(), 64);
    let parsed = parse_hints(&hints, &local());
    assert_eq!(parsed, own[..8].iter().map(|l| l.address()).collect::<Vec<_>>());

    // Mixed kinds: an entry that does not fit is left out, a later
    // smaller one still goes in.
    let mixed: Vec<LocalAddress> =
        [v6(1, 7), v6(2, 7), v6(3, 7), v6(4, 7), v4(5, 7)].map(LocalAddress::established_locally).to_vec();
    let hints = encode_hints(&mixed, &local());
    assert_eq!(hints.len(), 60);
    assert_eq!(parse_hints(&hints, &local()), [v6(1, 7), v6(2, 7), v6(3, 7)]);

    // Nothing unusable, no loopback address, nothing twice, and none at
    // all is a valid field.
    let odd: Vec<LocalAddress> = ["127.0.0.1:9", "0.0.0.0:9", "10.0.0.1:0", "[fe80::1]:9", "10.0.0.1:9", "10.0.0.1:9", "224.0.0.1:9"]
        .map(|t| LocalAddress::established_locally(socket(t)))
        .to_vec();
    assert_eq!(encode_hints(&odd, &local()), v4(1, 9).entry());
    assert!(encode_hints(&[], &local()).is_empty());
    // The test of where an address was learned is not its bytes: an
    // interface address is a hint even if a peer hinted the same bytes.
    let interface = LocalAddress::established_locally(v4(1, 9));
    let peer_hints = entries(&[v4(1, 9)]);
    assert_eq!(parse_hints(&peer_hints, &local()), [interface.address()]);
    assert_eq!(encode_hints(&[interface], &local()), v4(1, 9).entry());
}

#[test]
fn check_03_an_ipv4_mapped_source_is_rewritten_as_kind_01() {
    let mapped = socket("[::ffff:10.0.0.7]:4660");
    assert_eq!(mapped, v4(7, 4660));
    assert_eq!((mapped.kind(), mapped.entry()[0]), (KIND_UDP4, KIND_UDP4));
    assert!(mapped.is_usable(&local()), "the tests are applied to the result");
    // It is recorded as kind 0x01...
    let mut state = AddressState::load(None, &[], &local());
    state.opened_from(&mapped, 79);
    assert_eq!(state.candidates()[0].address(), v4(7, 4660));
    // ...and echoed as kind 0x01.
    let response = encode_response(&[1; 8], Some(&mapped), &local());
    assert_eq!(response[8..], [KIND_UDP4, 6, 10, 0, 0, 7, 0x12, 0x34]);
    // The same bytes written as kind 0x02 are unusable, and are never
    // echoed.
    let SocketAddr::V6(raw6) = "[::ffff:10.0.0.7]:4660".parse().unwrap() else { unreachable!() };
    let encoded = Address::Udp6 { ip: raw6.ip().octets(), port: 4660 };
    assert!(!encoded.is_usable(&local()));
    assert_eq!(encode_response(&[1; 8], Some(&encoded), &local()).len(), 8);
    // A mapped unspecified or multicast address is judged after the rewrite.
    assert!(!socket("[::ffff:0.0.0.0]:5").is_usable(&local()));
    assert!(!socket("[::ffff:224.0.0.1]:5").is_usable(&local()));
}

#[test]
fn check_04_the_candidate_list_at_startup() {
    let hints: Vec<Address> = (1..=8).map(|d| v4(d, 2000)).collect();
    let last = v4(99, 2000);

    // Eight distinct usable hints and a distinct last address: the last
    // address first, and the eighth hint is absent.
    let state = AddressState::load(Some(last), &entries(&hints), &local());
    let loaded: Vec<Address> = state.candidates().iter().map(|c| c.address()).collect();
    assert_eq!(loaded.len(), MAX_CANDIDATES);
    assert_eq!(loaded[0], last);
    assert_eq!(loaded[1..], hints[..7]);
    assert_eq!(state.last_address(), Some(last));

    // A last address equal to one of them: all eight hints are present.
    let state = AddressState::load(Some(hints[4]), &entries(&hints), &local());
    let loaded: Vec<Address> = state.candidates().iter().map(|c| c.address()).collect();
    assert_eq!(loaded.len(), 8);
    assert_eq!(loaded[0], hints[4]);
    assert!(hints.iter().all(|h| loaded.contains(h)));

    // No address twice, and only usable ones: an unusable last address is
    // not loaded.
    let state = AddressState::load(Some(socket("224.0.0.1:5")), &entries(&[hints[0], hints[0], hints[1]]), &local());
    let loaded: Vec<Address> = state.candidates().iter().map(|c| c.address()).collect();
    assert_eq!(loaded, hints[..2]);
    assert_eq!(state.last_address(), None);
    // A loopback last address is usable; only as a hint is it skipped.
    let state = AddressState::load(Some(socket("127.0.0.1:5")), &entries(&[socket("127.0.0.1:6")]), &local());
    assert_eq!(state.candidates().len(), 1);
    assert_eq!(state.candidates()[0].address(), socket("127.0.0.1:5"));
}

/// Makes `target` the current address of `state` by a real attempt.
fn validate(state: &mut AddressState, target: Address, now: Duration) {
    state.opened_from(&target, 79);
    let nonce = state.start_attempt(target, now).unwrap();
    assert!(state.response_opened(&nonce, &target, now));
    assert_eq!(state.current(), Some(target));
}

/// Check 4, eviction. One clause of the check cannot arise and is not
/// tested: "the last address removed only when no hint remains". A
/// never-heard entry is removed only when every removable entry is
/// never-heard, so only when every heard entry is protected; at most two
/// are (the current address and the target of the attempt), and the list
/// must be full. So at most three never-heard entries can ever be removed,
/// the three hints loaded last, and the last address, loaded first, is not
/// among them. The order of those three is what this test shows.
#[test]
fn check_04_eviction_order() {
    let hints: Vec<Address> = (1..=7).map(|d| v4(d, 2000)).collect();
    let last = v4(99, 2000);
    let addresses = |s: &AddressState| s.candidates().iter().map(|c| c.address()).collect::<Vec<_>>();
    let full = || AddressState::load(Some(last), &entries(&hints), &local());
    let (x1, x2, x3) = (v4(101, 1), v4(102, 1), v4(103, 1));

    // None of the eight was heard: a ninth address removes the hint
    // loaded last.
    let mut state = full();
    state.opened_from(&x1, 79);
    assert_eq!(addresses(&state), [&[last][..], &hints[..6], &[x1]].concat());

    // With a removable entry that was heard, that one goes, and what the
    // endpoint knew first-hand stays: replayed packets from forged sources
    // displace each other.
    let mut replayed = full();
    replayed.opened_from(&x1, 79);
    for d in 0..40u8 {
        replayed.opened_from(&v4(d, 9), 31);
        assert_eq!(addresses(&replayed)[..7], [&[last][..], &hints[..6]].concat()[..]);
        assert_eq!(addresses(&replayed)[7], v4(d, 9));
    }
    // The least recently heard of the heard entries, not the oldest in the
    // list: hearing an entry again moves it to the front.
    let mut recent = AddressState::load(None, &[], &local());
    let heard: Vec<Address> = (1..=8).map(|d| v4(d, 3000)).collect();
    for address in &heard {
        recent.opened_from(address, 31);
    }
    recent.opened_from(&heard[0], 31);
    assert_eq!(recent.recency()[0], heard[0]);
    recent.opened_from(&x1, 31);
    assert!(!addresses(&recent).contains(&heard[1]), "the second was heard longest ago");
    assert!(addresses(&recent).contains(&heard[0]));
    assert_eq!(recent.candidates().len(), 8);

    // The target of the attempt is never removed. With it the only heard
    // entry, the next newcomer removes the hint loaded last of those left.
    let nonce = state.start_attempt(x1, at(0)).unwrap();
    state.opened_from(&x2, 79);
    assert_eq!(addresses(&state), [&[last][..], &hints[..5], &[x1, x2]].concat());

    // Nor is the current address. With the two heard entries current and
    // target, the next newcomer removes the next hint.
    assert!(state.response_opened(&nonce, &x1, at(1)));
    state.start_attempt(x2, at(2)).unwrap();
    state.opened_from(&x3, 31);
    assert_eq!(addresses(&state), [&[last][..], &hints[..4], &[x1, x2, x3]].concat());
    assert_eq!((state.current(), state.attempt_target()), (Some(x1), Some(x2)));

    // From here a heard entry is always removable. Any number of newcomers
    // leave the current address, the target and every first-hand entry in
    // place; the list stays at 8 with no address twice.
    for d in 0..40u8 {
        state.opened_from(&v4(d, 9), 31);
        let list = addresses(&state);
        assert_eq!(list.len(), MAX_CANDIDATES);
        assert_eq!(list[..7], [&[last][..], &hints[..4], &[x1, x2]].concat()[..]);
        let distinct: std::collections::HashSet<Address> = list.iter().copied().collect();
        assert_eq!(distinct.len(), MAX_CANDIDATES, "no address twice");
    }
    // An address that was once current and has stopped being current is in
    // the recency order and can be displaced.
    let nonce = state.start_attempt(x2, at(3)).unwrap();
    assert!(state.response_opened(&nonce, &x2, at(4)));
    state.opened_from(&v4(200, 9), 31);
    state.opened_from(&v4(201, 9), 31);
    assert!(!addresses(&state).contains(&x1), "the address that stopped being current was displaced");
    assert!(addresses(&state).contains(&x2));
    // An address that is already in the list is not added again.
    state.opened_from(&x2, 31);
    state.opened_from(&hints[0], 31);
    assert_eq!(state.candidates().len(), MAX_CANDIDATES);
    assert_eq!(addresses(&state).iter().filter(|a| **a == hints[0]).count(), 1);
}

#[test]
fn check_08_the_two_allowances() {
    let hint = v4(1, 2000);
    let mut state = AddressState::load(None, &entries(&[hint]), &local());
    // Never heard: three cold probes, message 1 only, not counted in `tx`.
    assert_eq!(state.allowance(&hint, 31, Packet::Control, UP), None);
    assert_eq!(state.allowance(&hint, 31, Packet::Data, UP), None);
    for sent in 0..COLD_PROBES {
        assert_eq!(state.candidate(&hint).unwrap().probes(), sent);
        // Whatever its size: the probe is limited in packets.
        assert_eq!(state.allowance(&hint, 1200, Packet::Message1, UP), Some(Allowance::ColdProbe));
        state.sent(&hint, 79, Allowance::ColdProbe);
    }
    assert_eq!(state.allowance(&hint, 79, Packet::Message1, UP), None, "a fourth probe");
    assert_eq!((state.candidate(&hint).unwrap().tx(), state.candidate(&hint).unwrap().probes()), (0, 3));

    // One 79-byte packet opens from an address that is not current: at
    // most 237 bytes, and a message 1 is counted in that total.
    let heard = v4(2, 2000);
    state.opened_from(&heard, 79);
    assert_eq!(state.allowance(&heard, 79, Packet::Message1, UP), Some(Allowance::ThreeTimes), "not a cold probe");
    state.sent(&heard, 79, Allowance::ThreeTimes);
    assert_eq!(state.allowance(&heard, 158, Packet::Control, UP), Some(Allowance::ThreeTimes));
    assert_eq!(state.allowance(&heard, 159, Packet::Control, UP), None);
    state.sent(&heard, 158, Allowance::ThreeTimes);
    assert_eq!(state.candidate(&heard).unwrap().tx(), 237);
    for packet in [Packet::Control, Packet::Message1] {
        assert_eq!(state.allowance(&heard, 31, packet, UP), None, "237 of 237 is spent");
    }
    assert_eq!(state.candidate(&heard).unwrap().probes(), 0);

    // One 31-byte packet from an address never heard from before: at most
    // 93 bytes and no cold probe. A message 1 of 79 fits once, not twice.
    let small = v4(3, 2000);
    state.opened_from(&small, 31);
    assert_eq!(state.allowance(&small, 93, Packet::Control, UP), Some(Allowance::ThreeTimes));
    assert_eq!(state.allowance(&small, 94, Packet::Control, UP), None);
    assert_eq!(state.allowance(&small, 94, Packet::Message1, UP), None, "no cold probe once heard");
    state.sent(&small, 79, Allowance::ThreeTimes);
    assert_eq!(state.allowance(&small, 79, Packet::Message1, UP), None);
    assert_eq!(state.allowance(&small, 14, Packet::Control, UP), Some(Allowance::ThreeTimes));
    assert_eq!(state.allowance(&small, 15, Packet::Control, UP), None);

    // The cold probe ends for a hint as soon as a packet opens from it.
    let mut state = AddressState::load(None, &entries(&[hint]), &local());
    state.sent(&hint, 79, Allowance::ColdProbe);
    state.opened_from(&hint, 31);
    assert_eq!(state.allowance(&hint, 79, Packet::Message1, UP), Some(Allowance::ThreeTimes));
    assert_eq!(state.allowance(&hint, 94, Packet::Message1, UP), None);

    // An address that is not a candidate may be sent nothing at all.
    for packet in [Packet::Data, Packet::Control, Packet::Message1] {
        assert_eq!(state.allowance(&v4(77, 1), 31, packet, UP), None);
    }
    // To the current address, anything.
    validate(&mut state, hint, at(0));
    for packet in [Packet::Data, Packet::Control, Packet::Message1] {
        assert_eq!(state.allowance(&hint, 1200, packet, UP), Some(Allowance::Current));
    }
    let before = state.candidate(&hint).unwrap().clone();
    state.sent(&hint, 1200, Allowance::Current);
    assert_eq!(state.candidate(&hint).unwrap(), &before, "nothing is counted for the current address");
}

/// Check 14, the forms. What an endpoint does with each is in
/// `tests/endpoint.rs`.
#[test]
fn check_14_valid_and_invalid_forms() {
    // A challenge is valid if its length is 8.
    assert_eq!(parse_challenge(&[7; 8]), Some([7; 8]));
    for len in [0usize, 1, 7, 9, 16, 300] {
        assert_eq!(parse_challenge(&vec![7; len]), None, "length {len}");
    }
    // A response: a nonce followed by nothing, or by exactly one whole
    // entry with nothing after.
    let nonce = [5u8; 8];
    let with = |observed: &[u8]| [&nonce[..], observed].concat();
    assert_eq!(parse_response(&nonce), Some(nonce));
    assert_eq!(parse_response(&with(&v4(1, 2).entry())), Some(nonce));
    assert_eq!(parse_response(&with(&v6(1, 2).entry())), Some(nonce));
    assert_eq!(with(&v4(1, 2).entry()).len(), 16);
    assert_eq!(with(&v6(1, 2).entry()).len(), 28);
    // Length 10 with `alen` zero is one whole, empty entry.
    assert_eq!(parse_response(&with(&[KIND_UDP4, 0])), Some(nonce));
    // Invalid: shorter than a nonce, length 9, length 10 with `alen` not
    // zero, a truncated entry, bytes after the entry.
    for bad in [&nonce[..7], &with(&[1]), &with(&[1, 1]), &with(&[1, 6, 1, 2, 3]), &with(&[&v4(1, 2).entry()[..], &[0]].concat()), &with(&[1, 0, 0]), &[]] {
        assert_eq!(parse_response(bad), None, "{bad:?}");
    }
    // The entry is not examined: an unknown kind, a known kind with the
    // wrong `alen` and an unusable address all count for the nonce.
    for observed in [raw(0x7f, &[1, 2, 3]), raw(KIND_UDP4, &[1; 18]), raw(KIND_UDP6, &[1; 6]), socket("224.0.0.1:0").entry(), raw(0, &[])] {
        assert_eq!(parse_response(&with(&observed)), Some(nonce), "{observed:?}");
    }
    // What this endpoint writes: the nonce, and the address as an entry,
    // or nothing for an address it would never encode.
    assert_eq!(encode_response(&nonce, Some(&v4(1, 2)), &local()), with(&v4(1, 2).entry()));
    assert_eq!(encode_response(&nonce, None, &local()), nonce);
    assert_eq!(encode_response(&nonce, Some(&socket("10.0.0.1:0")), &local()), nonce);
}

// Check 16 is by review of `AddressState::start_attempt`: the nonce is 8
// bytes from `getrandom`, the operating system's generator, drawn inside
// that function once per attempt; the only other source is the value a
// test sets with `set_next_nonce_for_tests`, which exists only under
// `cfg(any(test, feature = "test-vectors"))`. The test below shows the one
// thing a test can: each attempt has a nonce of its own, and a fixed one is
// used once.
#[test]
fn check_16_each_attempt_draws_its_own_nonce() {
    let target = v4(1, 2000);
    let mut state = AddressState::load(None, &[], &local());
    state.opened_from(&target, 79);
    let drawn: Vec<[u8; 8]> = (0..16).map(|i| state.start_attempt(target, at(i)).unwrap()).collect();
    // Not required to differ by the check; sixteen equal 64-bit draws
    // would mean the generator is not one.
    assert!(drawn.windows(2).any(|w| w[0] != w[1]));
    state.set_next_nonce_for_tests([9; 8]);
    assert_eq!(state.start_attempt(target, at(20)), Some([9; 8]));
    assert_ne!(state.start_attempt(target, at(21)), Some([9; 8]), "a fixed nonce is used for one attempt");
}

/// Check 17, the times. That each challenge is a distinct session datagram
/// and that the limit can forbid one is in `tests/endpoint.rs`.
#[test]
fn check_17_the_times_of_an_attempt() {
    assert_eq!(CHALLENGE_TIMES, [Duration::ZERO, Duration::from_secs(1), Duration::from_secs(3)]);
    assert_eq!(ATTEMPT_LIFETIME, Duration::from_secs(7));
    let target = v4(1, 2000);
    let fresh = || {
        let mut state = AddressState::load(None, &[], &local());
        state.opened_from(&target, 79);
        let nonce = state.start_attempt(target, at(0)).unwrap();
        (state, nonce)
    };
    let challenge = |nonce: [u8; 8]| AttemptPoll::Challenge { target, nonce };

    // The challenge at 0 belongs to the start. Then 1 and 3 seconds, one
    // nonce throughout, and the end at 7.
    let (mut state, nonce) = fresh();
    assert_eq!(state.next_timer(), Some(at(1_000)));
    assert_eq!(state.poll_attempt(at(0)), AttemptPoll::Idle);
    assert_eq!(state.poll_attempt(at(999)), AttemptPoll::Idle);
    assert_eq!(state.poll_attempt(at(1_000)), challenge(nonce));
    assert_eq!(state.poll_attempt(at(1_000)), AttemptPoll::Idle, "once");
    assert_eq!(state.next_timer(), Some(at(3_000)));
    assert_eq!(state.poll_attempt(at(2_999)), AttemptPoll::Idle);
    assert_eq!(state.poll_attempt(at(3_000)), challenge(nonce));
    assert_eq!(state.next_timer(), Some(at(7_000)));
    assert_eq!(state.poll_attempt(at(6_999)), AttemptPoll::Idle);
    assert_eq!(state.attempt_target(), Some(target));
    assert_eq!(state.poll_attempt(at(7_000)), AttemptPoll::Failed);
    assert_eq!((state.attempt_target(), state.current(), state.next_timer()), (None, None, None));
    assert_eq!(state.poll_attempt(at(8_000)), AttemptPoll::Idle, "nothing after the end");
    // Failure changed nothing else: no allowance was added or taken.
    assert_eq!((state.candidate(&target).unwrap().rx(), state.candidate(&target).unwrap().tx()), (79, 0));

    // None after it succeeds.
    let (mut state, nonce) = fresh();
    assert!(state.response_opened(&nonce, &target, at(500)));
    assert_eq!((state.current(), state.attempt_target(), state.next_timer()), (Some(target), None, None));
    for ms in [1_000, 3_000, 7_000] {
        assert_eq!(state.poll_attempt(at(ms)), AttemptPoll::Idle);
    }

    // Suspended from 0.5 to 5 seconds, as the system reports on resume:
    // both remaining challenge times passed, and neither challenge is sent
    // on resume. The attempt is still alive and can still succeed.
    let (mut state, nonce) = fresh();
    assert_eq!(state.poll_attempt(at(500)), AttemptPoll::Idle);
    state.suspended(at(500), at(5_000));
    assert_eq!(state.poll_attempt(at(5_000)), AttemptPoll::Idle);
    assert_eq!(state.next_timer(), Some(at(7_000)));
    assert!(state.response_opened(&nonce, &target, at(5_001)));
    // QA pass 2, R9: a short suspension across one challenge time, 0.9 to
    // 1.2 seconds. That challenge is not sent on resume; the next, whose
    // time comes after the resume, is.
    let (mut state, nonce) = fresh();
    assert_eq!(state.poll_attempt(at(900)), AttemptPoll::Idle);
    state.suspended(at(900), at(1_200));
    assert_eq!(state.poll_attempt(at(1_200)), AttemptPoll::Idle, "the 1-second challenge passed during suspension");
    assert_eq!(state.next_timer(), Some(at(3_000)));
    assert_eq!(state.poll_attempt(at(3_000)), challenge(nonce));
    // Suspended from 0.9 to 3.2 seconds: neither is sent.
    let (mut state, _) = fresh();
    state.suspended(at(900), at(3_200));
    assert_eq!(state.poll_attempt(at(3_200)), AttemptPoll::Idle);
    assert_eq!(state.next_timer(), Some(at(7_000)));
    // A suspension that ends before a challenge time, or begins after it,
    // does not touch it; one reported with no attempt changes nothing.
    let (mut state, nonce) = fresh();
    state.suspended(at(100), at(999));
    assert_eq!(state.poll_attempt(at(1_000)), challenge(nonce));
    state.suspended(at(1_000), at(2_000));
    assert_eq!(state.poll_attempt(at(3_000)), challenge(nonce));
    // The span is open at both ends: a time equal to the last reading
    // before the suspension, or to the first after it, did not pass during
    // it, and its challenge is sent.
    let (mut state, nonce) = fresh();
    state.suspended(at(1_000), at(1_500));
    assert_eq!(state.poll_attempt(at(1_500)), challenge(nonce), "the time equal to `from`");
    let (mut state, nonce) = fresh();
    state.suspended(at(500), at(1_000));
    assert_eq!(state.poll_attempt(at(1_000)), challenge(nonce), "the time equal to `to`");
    let mut idle = AddressState::load(None, &[], &local());
    idle.suspended(at(0), at(10_000));
    assert_eq!(idle.poll_attempt(at(10_000)), AttemptPoll::Idle);

    // Suspended past 7 seconds: the attempt has ended on resume, and a
    // response that arrives then validates nothing.
    let (mut state, nonce) = fresh();
    assert!(!state.response_opened(&nonce, &target, at(7_000)), "after the attempt ended");
    assert_eq!(state.poll_attempt(at(60_000)), AttemptPoll::Failed);
    assert_eq!(state.current(), None);
    let (mut state, nonce) = fresh();
    assert_eq!(state.poll_attempt(at(60_000)), AttemptPoll::Failed);
    assert!(!state.response_opened(&nonce, &target, at(60_000)));

    // A timer that is merely late, with no suspension, still sends: the
    // challenge's time came while the device was awake. However late, it
    // is sent once, and the time is used.
    let (mut state, nonce) = fresh();
    assert_eq!(state.poll_attempt(at(2_900)), challenge(nonce));
    assert_eq!(state.poll_attempt(at(2_900)), AttemptPoll::Idle);
    assert_eq!(state.poll_attempt(at(6_900)), challenge(nonce));
    assert_eq!(state.next_timer(), Some(at(7_000)));
    // A reading that finds two challenge times come sends one challenge,
    // never two at once: the earlier is used without being sent.
    let (mut state, nonce) = fresh();
    assert_eq!(state.poll_attempt(at(3_100)), challenge(nonce));
    assert_eq!(state.poll_attempt(at(3_100)), AttemptPoll::Idle);
    assert_eq!(state.next_timer(), Some(at(7_000)));
}

/// QA pass 2, R10: what time alone decided before a packet comes first.
/// `settle_attempt` ends an attempt that has reached 7 seconds, and uses a
/// challenge time that came while no challenge could be sent, without
/// sending it; one that could be sent is left for `poll_attempt`.
#[test]
fn check_17_settling_an_attempt_before_a_packet() {
    let target = v4(1, 2000);
    let fresh = || {
        let mut state = AddressState::load(None, &[], &local());
        state.opened_from(&target, 79);
        let nonce = state.start_attempt(target, at(0)).unwrap();
        (state, nonce)
    };
    let challenge = |nonce: [u8; 8]| AttemptPoll::Challenge { target, nonce };
    // Ended at 7 seconds: the target is no longer protected.
    let (mut state, _) = fresh();
    state.settle_attempt(at(7_100), true);
    assert_eq!(state.attempt_target(), None);
    // A challenge time that came while none could be sent is used.
    let (mut state, _) = fresh();
    state.settle_attempt(at(1_100), false);
    assert_eq!(state.poll_attempt(at(1_100)), AttemptPoll::Idle);
    assert_eq!(state.next_timer(), Some(at(3_000)));
    // One that could be sent is left to be sent.
    let (mut state, nonce) = fresh();
    state.settle_attempt(at(1_100), true);
    assert_eq!(state.poll_attempt(at(1_100)), challenge(nonce));
    // Before any challenge time, nothing changes.
    let (mut state, _) = fresh();
    state.settle_attempt(at(900), false);
    assert_eq!(state.next_timer(), Some(at(1_000)));
    // A time passed during a reported suspension is used either way.
    let (mut state, _) = fresh();
    state.suspended(at(900), at(1_100));
    state.settle_attempt(at(1_100), true);
    assert_eq!(state.next_timer(), Some(at(3_000)));
}

/// Check 18 and check 20, the matching: the nonce and the target, both.
#[test]
fn check_18_only_the_attempts_nonce_from_its_target_validates() {
    let (target, other, old) = (v4(1, 2000), v4(2, 2000), v4(3, 2000));
    let mut state = AddressState::load(None, &[], &local());
    validate(&mut state, old, at(0));
    state.opened_from(&target, 79);
    state.opened_from(&other, 79);
    state.set_next_nonce_for_tests([4; 8]);
    let nonce = state.start_attempt(target, at(10)).unwrap();
    let snapshot = format!("{state:?}");
    assert!(!state.response_opened(&[5; 8], &target, at(11)), "another nonce");
    let mut close = nonce;
    close[7] ^= 1;
    assert!(!state.response_opened(&close, &target, at(11)), "one bit off");
    assert!(!state.response_opened(&nonce, &other, at(11)), "from another address");
    assert!(!state.response_opened(&nonce, &old, at(11)), "from the current address");
    assert_eq!(format!("{state:?}"), snapshot, "a response that does not match changes nothing");
    assert_eq!((state.current(), state.attempt_target()), (Some(old), Some(target)));

    // The match: the target is current, the old address an ordinary
    // candidate with everything at zero, the attempt erased.
    state.sent(&target, 39, Allowance::ThreeTimes);
    assert!(state.response_opened(&nonce, &target, at(12)));
    assert_eq!((state.current(), state.attempt_target(), state.last_address()), (Some(target), None, Some(target)));
    let was = state.candidate(&old).unwrap();
    assert_eq!((was.rx(), was.tx(), was.probes(), was.heard()), (0, 0, 0, true));
    assert!(state.recency().contains(&old), "it stays in the recency order");
    assert!(!state.response_opened(&nonce, &target, at(13)), "the attempt is gone");

    // A new attempt replaces the one in progress: a response to the first
    // nonce does not validate its former target.
    let first = state.start_attempt(other, at(20)).unwrap();
    let second = state.start_attempt(target, at(21)).unwrap();
    assert!(!state.response_opened(&first, &other, at(22)));
    assert_eq!(state.current(), Some(target));
    assert!(state.response_opened(&second, &target, at(22)), "the target was already current");
    assert_eq!((state.current(), state.attempt_target()), (Some(target), None));
}

/// Check 29, the state half: what an address is when it stops being
/// current. The four events that cause it are in `tests/endpoint.rs`.
#[test]
fn check_29_an_address_that_stops_being_current_starts_again_from_zero() {
    let address = v4(1, 2000);
    let mut state = AddressState::load(None, &entries(&[address]), &local());
    for _ in 0..COLD_PROBES {
        state.sent(&address, 79, Allowance::ColdProbe);
    }
    validate(&mut state, address, at(0));
    state.lapse_current();
    let candidate = state.candidate(&address).unwrap();
    assert_eq!((candidate.rx(), candidate.tx(), candidate.probes()), (0, 0, 0));
    assert_eq!((state.current(), state.last_address()), (None, Some(address)));
    // It may again receive 3 cold probes, and nothing else.
    assert_eq!(state.allowance(&address, 79, Packet::Message1, UP), Some(Allowance::ColdProbe));
    assert_eq!(state.allowance(&address, 31, Packet::Control, UP), None);
    // With no current address, lapsing is nothing.
    state.lapse_current();
    assert_eq!(state.candidates().len(), 1);
}

/// Check 30, the definition. That no message 1 is sealed when it is false
/// is in `tests/endpoint.rs`.
#[test]
fn check_30_believing_a_peer_is_reachable() {
    let hint = v4(1, 2000);
    // A new pair with empty hints: false. With one usable hint: true.
    let mut state = AddressState::load(None, &[], &local());
    assert!(!state.reachable(79, UP));
    // True again when a packet of at least 31 bytes opens from the peer,
    // since 93 has room for a 79-byte message 1.
    state.opened_from(&v4(2, 2000), 31);
    assert!(state.reachable(79, UP));
    // False when the only candidates are heard ones with no room.
    state.sent(&v4(2, 2000), 15, Allowance::ThreeTimes);
    assert!(!state.reachable(79, UP), "78 of 93 left is not room for 79");
    assert!(state.reachable(78, UP));

    let mut state = AddressState::load(None, &entries(&[hint]), &local());
    for _ in 0..COLD_PROBES {
        assert!(state.reachable(79, UP));
        state.sent(&hint, 79, Allowance::ColdProbe);
    }
    assert!(!state.reachable(79, UP), "false once the hint has had 3 probes and nothing has opened");
    state.opened_from(&hint, 31);
    assert!(state.reachable(79, UP));

    // False when the only candidates are on a bearer that is down, with or
    // without a current address.
    let v6_only = Bearers { udp4: false, udp6: true };
    assert!(!state.reachable(79, v6_only) && !state.reachable(79, Bearers::NONE));
    let mut both = AddressState::load(None, &entries(&[hint, v6(1, 2000)]), &local());
    assert!(both.reachable(79, v6_only) && both.reachable(79, Bearers { udp4: true, udp6: false }));
    validate(&mut both, hint, at(0));
    assert!(both.reachable(79, UP), "true with a current address");
    // With a current address, message 1 goes there and nowhere else: the
    // other candidate's cold probes do not count.
    assert!(!both.reachable(79, v6_only), "the current address is on a bearer that is down");
    assert_eq!(both.message1_destinations(), [hint]);
}

#[test]
fn check_32_after_a_restart_candidates_are_the_last_address_and_the_hints() {
    let hints = [v4(1, 2000), v6(2, 2000), socket("127.0.0.1:9"), v4(1, 2000)];
    let last = v4(9, 2000);
    let state = AddressState::load(Some(last), &entries(&hints), &local());
    assert_eq!((state.current(), state.attempt_target()), (None, None));
    assert!(state.recency().is_empty());
    let loaded: Vec<Address> = state.candidates().iter().map(|c| c.address()).collect();
    assert_eq!(loaded, [last, hints[0], hints[1]]);
    for candidate in state.candidates() {
        assert_eq!((candidate.rx(), candidate.tx(), candidate.probes(), candidate.heard()), (0, 0, 0, false));
        assert_eq!(state.allowance(&candidate.address(), 79, Packet::Message1, UP), Some(Allowance::ColdProbe));
    }
    assert_eq!(state.next_timer(), None, "no attempt: nothing waits on time");
}

#[test]
fn check_36_the_limit_is_exact_at_large_numbers() {
    let address = v4(1, 2000);
    let mut state = AddressState::load(None, &[], &local());
    state.opened_from(&address, 31);
    for rx in [1u128 << 32, (1 << 32) + 1, 1 << 33, (1 << 62) + 12_345, u64::MAX as u128, (u64::MAX as u128) * 5 + 3, 1 << 100] {
        assert!(state.force_rx_for_tests(&address, rx));
        let limit = rx * 3;
        for size in [31usize, 79, 1200] {
            // Exactly affordable, and one byte over.
            assert!(state.force_tx_for_tests(&address, limit - size as u128));
            assert_eq!(state.allowance(&address, size, Packet::Control, UP), Some(Allowance::ThreeTimes), "rx {rx}");
            assert_eq!(state.allowance(&address, size, Packet::Message1, UP), Some(Allowance::ThreeTimes));
            assert!(state.force_tx_for_tests(&address, limit - size as u128 + 1));
            assert_eq!(state.allowance(&address, size, Packet::Control, UP), None, "rx {rx}, one byte over");
            assert_eq!(state.allowance(&address, size, Packet::Message1, UP), None);
        }
        // Counting a sent packet is exact too.
        assert!(state.force_tx_for_tests(&address, limit - 1200));
        state.sent(&address, 1200, Allowance::ThreeTimes);
        assert_eq!(state.candidate(&address).unwrap().tx(), limit);
        // And so is counting a received one.
        state.opened_from(&address, 1200);
        assert_eq!(state.candidate(&address).unwrap().rx(), rx + 1200);
    }
    // A truncating 32-bit product would have refused or allowed wrongly at
    // the first of these: 3 × 2^32 does not fit in 32 bits.
    assert!(state.force_rx_for_tests(&address, 1 << 32));
    assert!(state.force_tx_for_tests(&address, 0));
    assert_eq!(state.allowance(&address, 1200, Packet::Control, UP), Some(Allowance::ThreeTimes));
    assert!(state.force_tx_for_tests(&address, 3 << 32));
    assert_eq!(state.allowance(&address, 1, Packet::Control, UP), None);

    // QA pass 2, R15: at the edge of the type nothing is rounded. With
    // `rx` a third of the largest value and `tx` the largest, nothing is
    // left; a saturating sum would have compared equal and allowed a
    // packet. A product past the type refuses too: it fails closed.
    let max = u128::MAX;
    assert!(state.force_rx_for_tests(&address, max / 3));
    assert!(state.force_tx_for_tests(&address, max));
    assert_eq!(state.allowance(&address, 31, Packet::Control, UP), None);
    assert_eq!(state.allowance(&address, 31, Packet::Message1, UP), None);
    assert!(state.force_tx_for_tests(&address, max - 31));
    assert_eq!(state.allowance(&address, 31, Packet::Control, UP), Some(Allowance::ThreeTimes), "exactly the last 31 bytes");
    assert!(state.force_rx_for_tests(&address, max / 3 + 1));
    assert!(state.force_tx_for_tests(&address, 0));
    assert_eq!(state.allowance(&address, 31, Packet::Control, UP), None, "3 × rx is past the type");
}

/// QA pass 2, R14: when the system's set of broadcast addresses changes,
/// an address it makes unusable leaves the candidates and the recency
/// order, stops being current, and ends an attempt that targets it.
#[test]
fn check_34_an_address_that_becomes_a_broadcast_address_is_dropped() {
    let (hint, heard, other) = (v4(255, 2000), v4(2, 2000), v4(3, 2000));
    let mut state = AddressState::load(None, &entries(&[hint, other]), &local());
    validate(&mut state, heard, at(0));
    state.opened_from(&hint, 79);
    let _ = state.start_attempt(hint, at(10));
    let mut broadcast = local();
    broadcast.add_broadcast([10, 0, 0, 255]);
    broadcast.add_broadcast([10, 0, 0, 2]);
    state.forget_unusable(&broadcast);
    let left: Vec<Address> = state.candidates().iter().map(|c| c.address()).collect();
    assert_eq!(left, [other]);
    assert!(state.recency().is_empty());
    assert_eq!((state.current(), state.attempt_target()), (None, None));
    // Nothing usable is touched.
    let mut state = AddressState::load(None, &entries(&[hint, other]), &local());
    validate(&mut state, heard, at(0));
    let before = format!("{state:?}");
    state.forget_unusable(&local());
    assert_eq!(format!("{state:?}"), before);
}

// Check 38 is by review: `spec/04-addresses.md` names no address, hostname,
// port number or service, and neither does `src/address.rs`: every address
// in it is a value the caller supplied or a packet's source. The two
// control messages are plaintext types inside the AEAD of a session
// datagram (`Pair::send_path`); no cleartext field is added to any packet,
// which `tests/endpoint.rs` shows by the sizes 39, 47 and 59.

// ---------------------------------------------------------------------
// Spec 05's additions to this file, at the level of one pair's address
// state. The checks of spec 05 that need Meets and holders are in
// `tests/rendezvous.rs`.

/// Spec 05 checks 20 and 21, address half: an accepted Meet makes its
/// address the rendezvous candidate, with 3 rendezvous probes, each a
/// message 1 or a path challenge, not counted in `tx`, and no cold probe.
#[test]
fn spec05_the_rendezvous_probe() {
    let mut state = AddressState::load(None, &[], &local());
    let named = v4(50, 5000);
    assert!(state.meet_named(named));
    assert_eq!(state.rendezvous_candidate(), Some(named));
    let entry = state.candidate(&named).unwrap();
    assert!(!entry.heard() && entry.rendezvous_created());
    assert!(state.reachable(139, UP), "a rendezvous probe left makes the peer reachable");
    for _ in 0..3 {
        assert_eq!(state.allowance(&named, 139, Packet::Message1, UP), Some(Allowance::RendezvousProbe));
        assert_eq!(state.allowance(&named, 139, Packet::Challenge, UP), Some(Allowance::RendezvousProbe));
        assert_eq!(state.allowance(&named, 139, Packet::Control, UP), None, "a response or an acknowledgement: no");
        assert_eq!(state.allowance(&named, 139, Packet::Data, UP), None);
        state.sent(&named, 139, Allowance::RendezvousProbe);
    }
    assert_eq!(state.allowance(&named, 139, Packet::Message1, UP), None, "3 per Meet, and no cold probe");
    assert_eq!(state.candidate(&named).map(|c| (c.tx(), c.probes(), c.rendezvous_sent())), Some((0, 0, 3)));
    assert!(!state.reachable(139, UP));
    // A later accepted Meet naming it gives 3 more.
    assert!(state.meet_named(named));
    assert_eq!(state.allowance(&named, 139, Packet::Challenge, UP), Some(Allowance::RendezvousProbe));
    // Once a packet opens from it, three times received governs it.
    state.opened_from(&named, 139);
    assert_eq!(state.allowance(&named, 139, Packet::Message1, UP), Some(Allowance::ThreeTimes));
    state.sent(&named, 417, Allowance::ThreeTimes);
    assert!(state.meet_named(named));
    assert_eq!(state.allowance(&named, 139, Packet::Challenge, UP), None, "rx 139, tx 417: a Meet adds nothing");
}

/// Spec 05 check 21: a hint named before any cold probe was sent to it
/// receives 3 packets in all, not 6; cold probes already sent stay sent.
#[test]
fn spec05_a_named_hint_has_its_cold_probes_spent() {
    let hint = v4(7, 7000);
    let mut state = AddressState::load(None, &entries(&[hint]), &local());
    assert!(state.meet_named(hint));
    assert!(!state.candidate(&hint).unwrap().rendezvous_created(), "an entry this file did not create");
    let mut sent = 0;
    while let Some(allowance) = state.allowance(&hint, 139, Packet::Message1, UP) {
        assert_eq!(allowance, Allowance::RendezvousProbe);
        state.sent(&hint, 139, allowance);
        sent += 1;
    }
    assert_eq!(sent, 3);
    // With one cold probe sent first: 1 + 3.
    let mut state = AddressState::load(None, &entries(&[hint]), &local());
    state.sent(&hint, 139, Allowance::ColdProbe);
    assert!(state.meet_named(hint));
    assert_eq!(state.allowance(&hint, 139, Packet::Message1, UP), Some(Allowance::RendezvousProbe));
}

/// Spec 05 check 20 and the removal order: a never-heard entry spec 05
/// created is removed before any hint; a former rendezvous candidate this
/// file created and never heard is removed when it stops being the
/// candidate, or when the attempt targeting it ends; a hint stays.
#[test]
fn spec05_former_rendezvous_candidates_and_the_removal_order() {
    let hints: Vec<Address> = (1..=7).map(|d| v4(d, 2000)).collect();
    let mut state = AddressState::load(None, &entries(&hints), &local());
    let (first, second, third) = (v4(60, 1), v4(61, 1), v4(62, 1));
    assert!(state.meet_named(first));
    assert_eq!(state.candidates().len(), 8);
    // The list is full of never-heard entries: the one this file created
    // goes first, even though it is the rendezvous candidate.
    state.opened_from(&v4(99, 1), 139);
    assert!(state.candidate(&first).is_none() && state.rendezvous_candidate().is_none());
    assert!(hints.iter().all(|h| state.candidate(h).is_some()));

    // A replaced rendezvous candidate, never heard, goes at once.
    let mut state = AddressState::load(None, &[], &local());
    assert!(state.meet_named(first));
    assert!(state.meet_named(second));
    assert!(state.candidate(&first).is_none() && state.rendezvous_candidate() == Some(second));
    // One that is an attempt's target goes when the attempt ends, and keeps
    // its rendezvous probes until then.
    state.start_attempt(second, at(0)).unwrap();
    state.sent(&second, 139, Allowance::RendezvousProbe);
    assert!(state.meet_named(third));
    assert!(state.candidate(&second).is_some(), "the target stays while the attempt lasts");
    assert_eq!(state.allowance(&second, 139, Packet::Challenge, UP), Some(Allowance::RendezvousProbe));
    assert_eq!(state.poll_attempt(at(7_000)), AttemptPoll::Failed);
    assert!(state.candidate(&second).is_none(), "gone when the attempt ended");
    // One that has been heard from stays as an ordinary candidate.
    state.opened_from(&third, 139);
    assert!(state.meet_named(first));
    assert!(state.candidate(&third).is_some());
    // A named hint is never removed on that account.
    let hint = v4(8, 8000);
    let mut state = AddressState::load(None, &entries(&[hint]), &local());
    assert!(state.meet_named(hint));
    assert!(state.meet_named(first));
    assert!(state.candidate(&hint).is_some());
    // A full list of heard entries: the least recently heard that is
    // neither current nor the target makes room. (A list from which the
    // rule can remove nothing cannot arise: at most two entries are
    // protected.)
    let mut state = AddressState::load(None, &[], &local());
    for d in 1..=8 {
        state.opened_from(&v4(d, 3), 139);
    }
    validate(&mut state, v4(1, 3), at(0));
    state.start_attempt(v4(2, 3), at(0)).unwrap();
    assert!(state.meet_named(v4(200, 1)));
    assert!(state.candidate(&v4(3, 3)).is_none(), "the least recently heard unprotected entry");
    assert!(state.candidate(&v4(1, 3)).is_some() && state.candidate(&v4(2, 3)).is_some());
}

/// Spec 05 check 21: a rendezvous candidate that becomes current stops
/// being it; when it then stops being current it is an ordinary candidate
/// with spec 04's 3 cold probes and no rendezvous probe.
#[test]
fn spec05_current_ends_the_rendezvous_designation() {
    let mut state = AddressState::load(None, &[], &local());
    let named = v4(50, 5000);
    assert!(state.meet_named(named));
    validate(&mut state, named, at(0));
    assert_eq!(state.rendezvous_candidate(), None);
    state.lapse_current();
    assert_eq!(state.candidate(&named).map(|c| (c.rx(), c.tx(), c.probes(), c.rendezvous_sent())), Some((0, 0, 0, 0)));
    for _ in 0..3 {
        assert_eq!(state.allowance(&named, 139, Packet::Message1, UP), Some(Allowance::ColdProbe));
        state.sent(&named, 139, Allowance::ColdProbe);
    }
    assert_eq!(state.allowance(&named, 139, Packet::Challenge, UP), None);
    // The same when the Meet named an address that was already current.
    let mut state = AddressState::load(None, &[], &local());
    validate(&mut state, named, at(0));
    assert!(state.meet_named(named));
    state.lapse_current();
    assert_eq!(state.rendezvous_candidate(), None);
    assert_eq!(state.allowance(&named, 139, Packet::Message1, UP), Some(Allowance::ColdProbe));
}
