//! Spec 02 (handshake) checks, through the public API only. Each test names
//! the check in `spec/02-handshake.md` it covers. Two pairs are driven
//! against each other in one process: the test delivers, drops and reorders
//! packets itself, and supplies the time.
//!
//! Checks 3, 4 and 8 are in the unit tests of `src/handshake.rs`, as are the
//! Noise half of check 2 and spec 03 check 18: they need handshake content
//! or sealed counters of the test's own making, which the public API cannot
//! produce. So are the tests for handshake QA findings H6 (completion with
//! an `ack` that is not above the marker) and H7 (no bare acknowledgement
//! while an opened datagram is undelivered), for the same reason.
//!
//! Also here: spec 03 check 20, and tests for the datagram findings that
//! were deferred to this module (Q4, Q6, R6 second half, R8). Q5 is a
//! property of visibility: see the `compile_fail` examples in the module
//! documentation of `src/handshake.rs`, which run as doc tests.
//!
//! At the end: the second handshake QA pass, R1, R4, R6 and R7. Its R2 and
//! R5 tests are unit tests of `src/handshake.rs`: they need session
//! counters near their end and stored states of the test's own making.

use std::time::Duration;

use mdp::datagram::{SealError, W};
use mdp::handshake::{
    Acknowledgement, Config, Delivered, GateState, Handshake, Pair, PendingPacket,
    RESPONSE_RETRIES, Receipt, SESSION_LIFETIME, SendError, Sent,
};
use mdp::pairing::{Ceremony, PairRecord, Side, State};

const TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_WAIT: Duration = Duration::from_secs(60);
const HOUR: Duration = SESSION_LIFETIME;
const MS: Duration = Duration::from_millis(1);

/// A time, in seconds on the test's own timer.
fn s(seconds: u64) -> Duration {
    Duration::from_secs(1_000 + seconds)
}

fn config() -> Config {
    Config::new(TIMEOUT, FIRST_WAIT).unwrap()
}

fn records() -> (PairRecord, PairRecord) {
    let mut a = Ceremony::start_v1(0, b"").unwrap();
    let mut b = Ceremony::start_v1(0, b"").unwrap();
    let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
    let (ra, rb) = (a.complete(&pb).unwrap(), b.complete(&pa).unwrap());
    if ra.side() == Side::Lo { (ra, rb) } else { (rb, ra) }
}

/// Two freshly paired endpoints, `(lo, hi)`.
fn pairs_with(config: Config) -> (Pair, Pair) {
    let (lo, hi) = records();
    let (mut lo, mut hi) = (Pair::new(lo, config).unwrap(), Pair::new(hi, config).unwrap());
    store(&mut lo);
    store(&mut hi);
    (lo, hi)
}

fn pairs() -> (Pair, Pair) {
    pairs_with(config())
}

/// What a caller does with its storage: take the bytes, write them, and
/// tell the pair. Returns the bytes written.
fn store(p: &mut Pair) -> Vec<u8> {
    let snapshot = p.to_bytes();
    assert!(p.stored(&snapshot));
    assert!(!p.needs_store());
    snapshot.to_vec()
}

/// A restart: the pair is rebuilt from the bytes last written.
fn restart(p: &mut Pair, now: Duration) {
    let written = store(p);
    *p = Pair::from_bytes(&written, now).unwrap();
}

fn release(p: &mut Pair, pending: PendingPacket) -> Vec<u8> {
    store(p);
    p.release(pending).unwrap()
}

/// Offers a packet; if it opens, stores and acts on it.
fn deliver(p: &mut Pair, packet: &[u8], now: Duration) -> Option<Delivered> {
    match p.receive(packet, now) {
        Receipt::Opened(opened) => {
            store(p);
            Some(p.deliver(opened, now).unwrap())
        }
        Receipt::Dropped => None,
        Receipt::Undelivered => panic!("an earlier datagram is undelivered"),
    }
}

fn data_of(delivered: Option<Delivered>) -> Vec<u8> {
    match delivered {
        Some(Delivered::Data(data)) => data.to_vec(),
        other => panic!("expected data, got {other:?}"),
    }
}

fn is_nothing(delivered: Option<Delivered>) -> bool {
    matches!(delivered, Some(Delivered::Nothing))
}

/// Starts an initiation and returns message 1, released.
fn initiate(p: &mut Pair, now: Duration) -> Vec<u8> {
    let pending = p.initiate(now).unwrap();
    release(p, pending)
}

/// Delivers a message 1 that must be answered, and returns message 2.
fn answer(p: &mut Pair, message1: &[u8], now: Duration) -> Vec<u8> {
    match deliver(p, message1, now) {
        Some(Delivered::Reply(pending)) => release(p, pending),
        other => panic!("expected a reply, got {other:?}"),
    }
}

fn completes(p: &mut Pair, message2: &[u8], now: Duration) {
    assert!(matches!(deliver(p, message2, now), Some(Delivered::Completed)));
}

/// A datagram that must go out as a sealed datagram.
fn sealed(p: &mut Pair, data: &[u8], now: Duration) -> Vec<u8> {
    match p.send(data, 0, now, false).unwrap() {
        Sent::Sealed(pending) => release(p, pending),
        other => panic!("expected a sealed datagram, got {other:?}"),
    }
}

/// A datagram that must go out in the current session.
fn in_session(p: &mut Pair, data: &[u8], now: Duration) -> Vec<u8> {
    match p.send(data, 0, now, false).unwrap() {
        Sent::Session(packet) => packet,
        other => panic!("expected a session datagram, got {other:?}"),
    }
}

/// The bare acknowledgement the pair must send in its session now.
fn session_ack(p: &mut Pair, now: Duration) -> Option<Vec<u8>> {
    match p.acknowledge(0, now).unwrap() {
        Some(Acknowledgement::Session(packet)) => Some(packet),
        Some(Acknowledgement::Sealed(_)) => panic!("a sealed acknowledgement was not expected"),
        None => None,
    }
}

/// A whole handshake with every packet delivered: `i` initiates, `r`
/// answers, `i` completes and sends its first session datagram, `r` opens
/// it. Both then have the session current.
fn establish(i: &mut Pair, r: &mut Pair, now: Duration) {
    let m1 = initiate(i, now);
    let m2 = answer(r, &m1, now);
    completes(i, &m2, now);
    let first = session_ack(i, now).expect("a session datagram at once");
    assert!(is_nothing(deliver(r, &first, now)));
}

fn current(p: &Pair) -> Option<u64> {
    p.session_ids_for_tests()[0]
}

fn previous(p: &Pair) -> Option<u64> {
    p.session_ids_for_tests()[1]
}

fn pending(p: &Pair) -> Option<u64> {
    p.session_ids_for_tests()[2]
}

/// Data sent by `from` in its current session opens at `to`.
fn flows(from: &mut Pair, to: &mut Pair, now: Duration) -> bool {
    let packet = in_session(from, b"through the session", now);
    matches!(deliver(to, &packet, now), Some(Delivered::Data(d)) if d[..] == b"through the session"[..])
}

// ---------------------------------------------------------------------

fn check_01(lo_initiates: bool) {
    let (mut lo, mut hi) = pairs();
    let (i, r) = if lo_initiates { (&mut lo, &mut hi) } else { (&mut hi, &mut lo) };
    let m1 = initiate(i, s(0));
    assert_eq!(m1.len(), 139, "a handshake message, padded under spec 06");
    assert_eq!((i.unfinished(), i.gate(), i.marker()), (Some(Handshake::PendingInitiation), GateState::Pending, Some(0)));
    let m2 = answer(r, &m1, s(0));
    assert_eq!(m2.len(), 139);
    assert_eq!((r.unfinished(), r.answered()), (Some(Handshake::PendingResponse), Some(0)));
    assert!(!r.has_session(), "a pending response is not a current session");

    completes(i, &m2, s(0));
    assert!(i.has_session() && i.unfinished().is_none());
    assert_eq!(i.gate(), GateState::Open);
    // The gate state is persisted, and completion changed it.
    assert!(i.needs_store(), "the open gate is a change to write");
    let restored = Pair::from_bytes(&i.to_bytes(), s(0)).unwrap();
    assert_eq!((restored.gate(), restored.gate_wait()), (GateState::Open, FIRST_WAIT));
    // The initiator sends a session datagram at once: a bare
    // acknowledgement, having nothing else to send.
    let first = session_ack(i, s(0)).expect("a session datagram at once");
    assert_eq!(first.len(), 139, "a bare acknowledgement, padded");
    assert!(session_ack(i, s(0)).is_none(), "once");
    assert!(is_nothing(deliver(r, &first, s(0))));
    assert!(r.has_session() && r.unfinished().is_none(), "promoted");
    assert_eq!((pending(r), previous(r), previous(i)), (None, None, None));

    // Equal secrets, assigned to directions: each end opens what the other
    // sends, in both directions, and nothing opens at its own sender.
    let from_i = in_session(i, b"initiator's direction", s(1));
    assert!(matches!(i.receive(&from_i, s(1)), Receipt::Dropped));
    assert_eq!(data_of(deliver(r, &from_i, s(1))), b"initiator's direction");
    let from_r = in_session(r, b"responder's direction", s(1));
    assert!(matches!(r.receive(&from_r, s(1)), Receipt::Dropped));
    assert_eq!(data_of(deliver(i, &from_r, s(1))), b"responder's direction");
    assert!(flows(i, r, s(2)) && flows(r, i, s(2)));
}

#[test]
fn check_01_handshake_with_a_lo_initiator() {
    check_01(true);
}

#[test]
fn check_01_handshake_with_a_hi_initiator() {
    check_01(false);
}

// ----- check 2

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../tests/vectors/handshake-01.json")).unwrap()
}

fn hex_of(v: &serde_json::Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().unwrap()).unwrap()
}

/// The two endpoints of the pairing vector, `(lo, hi)`.
fn vector_pairs() -> (Pair, Pair) {
    let p: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/vectors/pairing-01.json")).unwrap();
    let key = |name: &str| -> [u8; 32] { hex_of(&p, name).try_into().unwrap() };
    let mut a = Ceremony::from_test_inputs(key("a_private"), 1, 0x01, b"");
    let mut b = Ceremony::from_test_inputs(key("b_private"), 2, 0x82, &hex::decode("c0a801051f90").unwrap());
    assert_eq!(a.payload().unwrap(), &hex_of(&p, "a_payload")[..]);
    assert_eq!(b.payload().unwrap(), &hex_of(&p, "b_payload")[..]);
    let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
    let (ra, rb) = (a.complete(&pb).unwrap(), b.complete(&pa).unwrap());
    assert_eq!((ra.side(), rb.side()), (Side::Lo, Side::Hi));
    assert_eq!(ra.pair_secret_for_tests()[..], hex_of(&p, "ps")[..]);
    let (mut lo, mut hi) = (Pair::new(ra, config()).unwrap(), Pair::new(rb, config()).unwrap());
    store(&mut lo);
    store(&mut hi);
    (lo, hi)
}

/// Runs the exchange of `handshake-01.json`. Returns the five packets in
/// the vector's order and every state either end wrote on the way.
fn vector_exchange() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let v = vector();
    let pad = |name: &str| v["optional_padding"][name].as_u64().unwrap() as usize;
    let (mut lo, mut hi) = vector_pairs();
    let mut written = Vec::new();
    let now = s(0);

    // 1. lo's sealed counter 0: data, opened by hi.
    let Sent::Sealed(pending) = lo.send(&hex_of(&v, "data_content"), pad("data"), now, false).unwrap() else {
        panic!("expected a sealed datagram")
    };
    written.push(store(&mut lo));
    let data = lo.release(pending).unwrap();
    assert_eq!(data_of(deliver(&mut hi, &data, now)), hex_of(&v, "data_content"));
    written.push(store(&mut hi));

    // 2. Message 1 at lo's sealed counter 1.
    lo.set_next_ephemeral_for_tests(hex_of(&v, "e_i_private").try_into().unwrap());
    assert_eq!(lo.next_counter(), v["message_1_counter"].as_u64().unwrap());
    let pending = lo.initiate(now).unwrap();
    written.push(store(&mut lo));
    let m1 = lo.release(pending).unwrap();

    // 3. Message 2 at hi's sealed counter 0.
    hi.set_next_ephemeral_for_tests(hex_of(&v, "e_r_private").try_into().unwrap());
    assert_eq!(hi.next_counter(), v["message_2_counter"].as_u64().unwrap());
    let Receipt::Opened(opened) = hi.receive(&m1, now) else { panic!("message 1 did not open") };
    written.push(store(&mut hi));
    let Delivered::Reply(pending) = hi.deliver(opened, now).unwrap() else { panic!("message 1 was not answered") };
    written.push(store(&mut hi));
    let m2 = hi.release(pending).unwrap();

    // 4. lo completes and sends its first session datagram.
    let Receipt::Opened(opened) = lo.receive(&m2, now) else { panic!("message 2 did not open") };
    written.push(store(&mut lo));
    assert!(matches!(lo.deliver(opened, now).unwrap(), Delivered::Completed));
    written.push(store(&mut lo));
    let Sent::Session(from_lo) = lo.send(&hex_of(&v, "session_lo_content"), pad("session_lo"), now, false).unwrap()
    else {
        panic!("expected a session datagram")
    };
    written.push(store(&mut lo));

    // 5. hi opens it, which promotes the session, and sends its own.
    assert_eq!(data_of(deliver(&mut hi, &from_lo, now)), hex_of(&v, "session_lo_content"));
    written.push(store(&mut hi));
    let Sent::Session(from_hi) = hi.send(&hex_of(&v, "session_hi_content"), pad("session_hi"), now, false).unwrap()
    else {
        panic!("expected a session datagram")
    };
    assert_eq!(data_of(deliver(&mut lo, &from_hi, now)), hex_of(&v, "session_hi_content"));
    written.push(store(&mut lo));
    written.push(store(&mut hi));
    assert!(lo.unfinished().is_none() && hi.unfinished().is_none());
    (vec![data, m1, m2, from_lo, from_hi], written)
}

#[test]
fn check_02_reproduces_the_published_vector() {
    let v = vector();
    let (packets, _) = vector_exchange();
    let names = ["data_packet", "message_1_packet", "message_2_packet", "session_lo_packet", "session_hi_packet"];
    for (packet, name) in packets.iter().zip(names) {
        assert_eq!(hex::encode(packet), v[name].as_str().unwrap(), "{name}");
    }
    // PS, the roots, the psk, the prologue, both Noise messages, the
    // handshake hash and both session secrets are compared in the unit
    // test `noise_matches_vector`; the packets above depend on all of them.
}

/// Runs the exchange under `hi_initiator` in `handshake-01.json`, from the
/// same two freshly paired endpoints. Returns its four packets in the
/// vector's order.
fn hi_initiator_vector_exchange() -> Vec<Vec<u8>> {
    let top = vector();
    let v = &top["hi_initiator"];
    let pad = |name: &str| v["optional_padding"][name].as_u64().unwrap() as usize;
    let (mut lo, mut hi) = vector_pairs();
    let now = s(0);

    // 1. Message 1 at hi's sealed counter 0.
    hi.set_next_ephemeral_for_tests(hex_of(v, "e_i_private").try_into().unwrap());
    assert_eq!(hi.next_counter(), v["message_1_counter"].as_u64().unwrap());
    let m1 = initiate(&mut hi, now);

    // 2. Message 2 at lo's sealed counter 0.
    lo.set_next_ephemeral_for_tests(hex_of(v, "e_r_private").try_into().unwrap());
    assert_eq!(lo.next_counter(), v["message_2_counter"].as_u64().unwrap());
    let m2 = answer(&mut lo, &m1, now);

    // 3. hi completes and sends its first session datagram.
    completes(&mut hi, &m2, now);
    store(&mut hi);
    let Sent::Session(from_hi) = hi.send(&hex_of(v, "session_hi_content"), pad("session_hi"), now, false).unwrap()
    else {
        panic!("expected a session datagram")
    };

    // 4. lo opens it, which promotes the session, and sends its own.
    assert_eq!(data_of(deliver(&mut lo, &from_hi, now)), hex_of(v, "session_hi_content"));
    let Sent::Session(from_lo) = lo.send(&hex_of(v, "session_lo_content"), pad("session_lo"), now, false).unwrap()
    else {
        panic!("expected a session datagram")
    };
    assert_eq!(data_of(deliver(&mut hi, &from_lo, now)), hex_of(v, "session_lo_content"));
    assert!(lo.unfinished().is_none() && hi.unfinished().is_none());
    vec![m1, m2, from_hi, from_lo]
}

/// Check 2 for a hi initiator, and the part of check 1 that two copies of
/// one implementation cannot show by talking to each other: the prologue
/// carries the initiator's direction byte, and the first `Split()` output
/// belongs to the initiator's direction, here hi's. The packets were
/// computed independently by `tests/vectors/gen_handshake_vector.py`.
#[test]
fn check_02_reproduces_the_published_vector_for_a_hi_initiator() {
    let top = vector();
    let v = &top["hi_initiator"];
    assert_eq!((top["initiator"].as_str(), v["initiator"].as_str()), (Some("lo"), Some("hi")));
    let packets = hi_initiator_vector_exchange();
    let names = ["message_1_packet", "message_2_packet", "session_hi_packet", "session_lo_packet"];
    for (packet, name) in packets.iter().zip(names) {
        assert_eq!(hex::encode(packet), v[name].as_str().unwrap(), "{name}");
    }
    // Neither session secret of this exchange is in a packet.
    for name in ["e_i_private", "e_r_private", "ss_lo", "ss_hi"] {
        let secret = hex_of(v, name);
        assert!(packets.iter().all(|p| !p.windows(32).any(|w| w == secret)));
    }
}

// Checks 3 and 4: `check_03_...` and `check_04_...` in `src/handshake.rs`.

#[test]
fn check_05_second_copies_cause_nothing() {
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    let (ids, n) = (hi.session_ids_for_tests(), hi.next_counter());
    // A second copy of message 1 finds no table entry: no reply, no
    // acknowledgement, and nothing changed.
    assert!(matches!(hi.receive(&m1, s(0)), Receipt::Dropped));
    assert!(!hi.needs_store());
    assert!(hi.acknowledge(0, s(0)).unwrap().is_none());
    assert_eq!((hi.session_ids_for_tests(), hi.next_counter(), hi.answered()), (ids, n, Some(0)));

    completes(&mut lo, &m2, s(0));
    store(&mut lo);
    let (ids, n, gate) = (lo.session_ids_for_tests(), lo.next_counter(), lo.gate());
    assert!(matches!(lo.receive(&m2, s(0)), Receipt::Dropped));
    assert!(!lo.needs_store());
    assert_eq!((lo.session_ids_for_tests(), lo.next_counter(), lo.gate()), (ids, n, gate));
    // The session the first copy made still works.
    let first = session_ack(&mut lo, s(0)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(0))));
    assert!(flows(&mut hi, &mut lo, s(0)));
}

#[test]
fn check_06_own_message_1_returned_is_dropped() {
    let (mut lo, _hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    assert!(matches!(lo.receive(&m1, s(0)), Receipt::Dropped));
    assert_eq!(lo.unfinished(), Some(Handshake::PendingInitiation));
    assert_eq!(lo.answered(), None);
    assert_eq!(lo.record().state(), State::Unconfirmed, "an endpoint's own packet never confirms");
}

#[test]
fn check_07_retries_of_message_1_are_the_same_bytes() {
    let (mut lo, mut hi) = pairs();
    // Nothing to send again before message 1 has been released.
    let pending = lo.initiate(s(0)).unwrap();
    assert!(lo.resend(s(0)).is_none());
    let m1 = release(&mut lo, pending);
    assert_eq!(lo.next_counter(), 1);
    for i in 0..50u32 {
        assert_eq!(lo.resend(s(0) + MS * i).as_deref(), Some(&m1[..]), "retry {i}");
    }
    assert_eq!(lo.next_counter(), 1, "one sealed counter however many are sent");
    assert!(!lo.needs_store(), "a retry changes nothing that is stored");
    // A second initiation cannot start while this one is pending.
    assert_eq!(lo.initiate(s(1)).unwrap_err(), SendError::UnfinishedHandshake);
    // A retry is as good as the original.
    let retry = lo.resend(s(1)).unwrap();
    let m2 = answer(&mut hi, &retry, s(1));
    completes(&mut lo, &m2, s(1));
    assert!(lo.resend(s(1)).is_none(), "nothing to retry once complete");
}

// Check 8: `check_08_...` in `src/handshake.rs`.

#[test]
fn check_09_message_2_after_a_later_datagram_still_completes() {
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    // The responder has no current session, so this is a sealed datagram
    // at a later counter than message 2.
    let later = sealed(&mut hi, b"sealed after message 2", s(0));
    assert_eq!(data_of(deliver(&mut lo, &later, s(1))), b"sealed after message 2");
    assert_eq!(lo.unfinished(), Some(Handshake::PendingInitiation));
    completes(&mut lo, &m2, s(2));
    let first = session_ack(&mut lo, s(2)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(2))));
    assert!(flows(&mut lo, &mut hi, s(2)) && flows(&mut hi, &mut lo, s(2)));
}

#[test]
fn check_10_a_retry_of_message_2_completes_and_retries_are_bounded() {
    // The original is lost; a retry opens while the initiation is pending.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    let retry = hi.resend(s(1)).unwrap();
    assert_eq!(retry, m2, "the same bytes");
    assert_eq!(hi.next_counter(), 1, "a retry uses no counter");
    completes(&mut lo, &retry, s(1));

    // At most 8 retries.
    for i in 1..RESPONSE_RETRIES {
        assert_eq!(hi.resend(s(1)).as_deref(), Some(&m2[..]), "retry {}", i + 1);
    }
    assert!(hi.resend(s(1)).is_none(), "a ninth retry");
    assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse), "running out of retries ends nothing");

    // None after promotion.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    assert!(hi.resend(s(0)).is_some());
    completes(&mut lo, &m2, s(0));
    let first = session_ack(&mut lo, s(0)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(0))));
    assert!(hi.has_session() && hi.resend(s(0)).is_none());

    // None after replacement: the stored packet is the newer message 2.
    let m1_again = initiate(&mut lo, s(1));
    let m2_again = answer(&mut hi, &m1_again, s(1));
    completes(&mut lo, &m2_again, s(1));
    let m1_third = initiate(&mut lo, s(2));
    let m2_third = answer(&mut hi, &m1_third, s(2));
    assert_ne!(m2_again, m2_third);
    for _ in 0..RESPONSE_RETRIES {
        assert_eq!(hi.resend(s(2)).as_deref(), Some(&m2_third[..]));
    }
    assert!(hi.resend(s(2)).is_none());

    // None after expiry.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let _m2 = answer(&mut hi, &m1, s(0));
    assert!(hi.resend(s(0) + HOUR - MS).is_some());
    assert!(hi.resend(s(0) + HOUR).is_none());
    assert_eq!(hi.unfinished(), None);

    // None after a restart.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let _m2 = answer(&mut hi, &m1, s(0));
    restart(&mut hi, s(1));
    assert!(hi.resend(s(1)).is_none());
    assert_eq!((hi.unfinished(), hi.answered()), (None, Some(0)), "the response is gone, r is not");
}

#[test]
fn check_11_a_responder_never_sends_on_a_pending_session() {
    // With no current session it sends sealed datagrams.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    let n = hi.next_counter();
    let packet = sealed(&mut hi, b"sealed, not in the pending session", s(0));
    assert_eq!(hi.next_counter(), n + 1);
    assert_eq!(data_of(deliver(&mut lo, &packet, s(0))), b"sealed, not in the pending session");
    // It owes no session acknowledgement either, whatever arrives.
    assert!(hi.acknowledge(0, s(0)).unwrap().is_none());
    assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse));
    completes(&mut lo, &m2, s(0));
    let first = session_ack(&mut lo, s(0)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(0))));

    // With a current session it sends on that one. lo starts a second
    // handshake; until hi promotes the new session it keeps using the old.
    let old = current(&hi).unwrap();
    let m1 = initiate(&mut lo, s(1));
    let m2 = answer(&mut hi, &m1, s(1));
    completes(&mut lo, &m2, s(1));
    let new_at_hi = pending(&hi).unwrap();
    assert_eq!(current(&hi), Some(old));
    let n = hi.next_counter();
    let packet = in_session(&mut hi, b"on the old session", s(1));
    assert_eq!(hi.next_counter(), n, "a session datagram uses no sealed counter");
    assert_eq!((current(&hi), pending(&hi)), (Some(old), Some(new_at_hi)));
    // At lo the old session is now the previous one. Had the packet been
    // sent on the new session, opening it would have erased that.
    let before = lo.session_ids_for_tests();
    assert!(before[1].is_some());
    assert_eq!(data_of(deliver(&mut lo, &packet, s(1))), b"on the old session");
    assert_eq!(lo.session_ids_for_tests(), before);
}

/// Two message 1s from `first`: an old one at sealed counter 0 that was
/// never delivered, and a newer one at counter 1 that `second` has answered.
/// Returns the old one.
fn an_old_message_1_and_an_answered_newer_one(first: &mut Pair, second: &mut Pair) -> Vec<u8> {
    let old = initiate(first, s(0));
    first.tick(s(10));
    assert_eq!((first.unfinished(), first.gate()), (None, GateState::Closed));
    assert_eq!(first.initiate(s(69)).unwrap_err(), SendError::GateClosed);
    let newer = initiate(first, s(70));
    assert_eq!(first.marker(), Some(1));
    let _m2 = answer(second, &newer, s(70));
    assert_eq!(second.answered(), Some(1));
    old
}

#[test]
fn check_12_a_message_1_below_r_changes_nothing() {
    let (mut lo, mut hi) = pairs();
    let old = an_old_message_1_and_an_answered_newer_one(&mut lo, &mut hi);
    // It arrives while the newer response is pending.
    let (ids, n) = (hi.session_ids_for_tests(), hi.next_counter());
    assert!(ids[2].is_some());
    assert!(is_nothing(deliver(&mut hi, &old, s(71))));
    assert_eq!((hi.answered(), hi.session_ids_for_tests(), hi.next_counter()), (Some(1), ids, n));
    assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse));

    // The same once the newer session is current.
    let (mut lo, mut hi) = pairs();
    let old = initiate(&mut lo, s(0));
    lo.tick(s(10));
    let newer = initiate(&mut lo, s(70));
    let m2 = answer(&mut hi, &newer, s(70));
    completes(&mut lo, &m2, s(70));
    let first = session_ack(&mut lo, s(70)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(70))));
    let (ids, n) = (hi.session_ids_for_tests(), hi.next_counter());
    assert!(is_nothing(deliver(&mut hi, &old, s(71))));
    assert_eq!((hi.answered(), hi.session_ids_for_tests(), hi.next_counter()), (Some(1), ids, n));
    assert_eq!(hi.unfinished(), None);
}

#[test]
fn check_13_both_start_at_once_and_the_lo_side_wins() {
    let (mut lo, mut hi) = pairs();
    let from_lo = initiate(&mut lo, s(0));
    let from_hi = initiate(&mut hi, s(0));
    let hi_wait = hi.gate_wait();

    // The lo side ignores the hi side's message 1 and keeps its own.
    assert!(is_nothing(deliver(&mut lo, &from_hi, s(1))));
    assert_eq!((lo.unfinished(), lo.answered(), lo.gate()), (Some(Handshake::PendingInitiation), None, GateState::Pending));
    assert_eq!(lo.resend(s(1)).as_deref(), Some(&from_lo[..]), "and keeps sending it");

    // The hi side yields by committing a reply.
    let m2 = answer(&mut hi, &from_lo, s(1));
    assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse));
    assert_eq!(hi.gate_wait(), hi_wait, "yielding leaves the wait unchanged");
    assert_ne!(hi.gate(), GateState::Pending);
    assert_eq!(hi.resend(s(1)).as_deref(), Some(&m2[..]), "what it sends again is the reply, not its message 1");

    completes(&mut lo, &m2, s(1));
    let first = session_ack(&mut lo, s(1)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(1))));
    // Both ends have the lo side's session current.
    assert!(lo.has_session() && hi.has_session());
    assert!(lo.unfinished().is_none() && hi.unfinished().is_none());
    assert!(flows(&mut lo, &mut hi, s(2)) && flows(&mut hi, &mut lo, s(2)));
}

#[test]
fn check_13_both_start_at_once_and_the_lo_sides_message_is_lost() {
    let (mut lo, mut hi) = pairs();
    let from_lo = initiate(&mut lo, s(0));
    let from_hi = initiate(&mut hi, s(0));
    // Every retry of the lo side's message 1 is lost too.
    for i in 1..9 {
        assert_eq!(lo.resend(s(i)).as_deref(), Some(&from_lo[..]));
    }
    // The hi side's message 1 arrives while the lo side is still pending.
    assert!(is_nothing(deliver(&mut lo, &from_hi, s(9))));
    lo.tick(s(10));
    hi.tick(s(10));
    for end in [&lo, &hi] {
        assert!(!end.has_session(), "no session results");
        assert_eq!(end.unfinished(), None, "neither end holds a pending response");
        assert_eq!(end.gate(), GateState::Closed);
        assert_eq!(end.answered(), None);
    }
}

#[test]
fn check_13_the_hi_sides_message_arrives_after_the_lo_side_gave_up() {
    let (mut lo, mut hi) = pairs();
    let _lost = initiate(&mut lo, s(0));
    let from_hi = initiate(&mut hi, s(0));
    lo.tick(s(10));
    assert_eq!(lo.unfinished(), None);
    // The ordinary Responder steps apply, and step 6 produces the reply.
    let n = lo.next_counter();
    let m2 = answer(&mut lo, &from_hi, s(10) + MS);
    assert_eq!((lo.unfinished(), lo.answered(), lo.next_counter()), (Some(Handshake::PendingResponse), Some(0), n + 1));
    // The hi side has given up as well, so the reply completes nothing
    // and the response is never promoted.
    assert!(is_nothing(deliver(&mut hi, &m2, s(10) + MS)));
    assert!(!hi.has_session());
    assert!(!lo.has_session());
    assert_eq!(lo.unfinished(), Some(Handshake::PendingResponse));
}

#[test]
fn check_14_a_yielded_initiation_delivered_late_is_answered_but_never_used() {
    let (mut lo, mut hi) = pairs();
    let from_lo = initiate(&mut lo, s(0));
    let from_hi = initiate(&mut hi, s(0));
    let m2 = answer(&mut hi, &from_lo, s(0));
    completes(&mut lo, &m2, s(0));
    let first = session_ack(&mut lo, s(0)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(0))));
    let (session_lo, session_hi) = (current(&lo).unwrap(), current(&hi).unwrap());

    // The hi side's message 1 arrives after the lo side completed: steps 1
    // to 6, and it is answered.
    let late = answer(&mut lo, &from_hi, s(1));
    let response = pending(&lo).unwrap();
    assert_eq!((lo.answered(), current(&lo)), (Some(0), Some(session_lo)));
    // The pending response is never used to send...
    for _ in 0..5 {
        assert!(flows(&mut lo, &mut hi, s(2)), "sent on the current session, which hi holds");
        assert!(flows(&mut hi, &mut lo, s(2)));
    }
    assert_eq!((current(&lo), pending(&lo)), (Some(session_lo), Some(response)));
    // ...and never becomes current: its sender no longer holds the
    // initiation, so the reply is ignored there.
    assert!(is_nothing(deliver(&mut hi, &late, s(2))));
    assert_eq!((current(&hi), pending(&hi), hi.unfinished()), (Some(session_hi), None, None));
    lo.tick(s(1) + HOUR - MS);
    assert_eq!(pending(&lo), Some(response), "it occupies the slot until its time limit");
    lo.tick(s(1) + HOUR);
    assert_eq!(lo.session_ids_for_tests(), [None, None, None]);
}

#[test]
fn check_14_a_yielded_initiation_older_than_one_answered_is_ignored() {
    let (mut lo, mut hi) = pairs();
    let from_lo = initiate(&mut lo, s(0));
    let yielded = initiate(&mut hi, s(0));
    let m2 = answer(&mut hi, &from_lo, s(0));
    completes(&mut lo, &m2, s(0));
    let first = session_ack(&mut lo, s(0)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(0))));
    // lo has acknowledged hi's message 2, which is above hi's marker, so
    // hi's gate is open again and it starts a later initiation.
    assert_eq!(hi.gate(), GateState::Open);
    let later = initiate(&mut hi, s(1));
    let _m2 = answer(&mut lo, &later, s(1));
    assert_eq!(lo.answered(), Some(2));
    let (ids, n) = (lo.session_ids_for_tests(), lo.next_counter());
    // The yielded message 1, at counter 0, arrives now: ignored at step 1.
    assert!(is_nothing(deliver(&mut lo, &yielded, s(2))));
    assert_eq!((lo.answered(), lo.session_ids_for_tests(), lo.next_counter()), (Some(2), ids, n));
}

#[test]
fn check_15_restarts_inside_a_gate_wait() {
    let (mut lo, _hi) = pairs();
    let _unanswered = initiate(&mut lo, s(0));
    lo.tick(s(10));
    assert_eq!((lo.gate(), lo.gate_wait(), lo.next_counter()), (GateState::Closed, FIRST_WAIT, 1));
    let mut written = store(&mut lo);

    // 200 restarts in 50 seconds, the peer silent. The endpoint writes its
    // state whenever the pair asks, which for elapsed time is once per
    // tenth of the first gate wait.
    let mut now = s(10);
    let mut written_elapsed = Duration::ZERO;
    for i in 0..200 {
        now += Duration::from_millis(250);
        lo.tick(now);
        // Every third run ends with a write; the others lose power first.
        // (Runs this short never reach the tenth of the wait at which the
        // pair itself asks for a write.)
        assert!(!lo.needs_store());
        if i % 3 == 0 {
            written = store(&mut lo);
            written_elapsed = lo.gate_elapsed();
        }
        lo = Pair::from_bytes(&written, now).unwrap();
        // Elapsed time continues from the last value written.
        assert_eq!(lo.gate_elapsed(), written_elapsed, "restart {i}");
        assert_eq!(lo.gate(), GateState::Closed);
        // Nothing is sealed on account of a restart, and nothing can be.
        assert_eq!(lo.initiate(now).unwrap_err(), SendError::GateClosed);
        assert_eq!((lo.next_counter(), lo.gate_wait(), lo.marker()), (1, FIRST_WAIT, Some(0)));
        assert!(!lo.needs_store());
    }
    // 67 of the 200 runs were written, a quarter of a second each.
    assert_eq!(written_elapsed, Duration::from_millis(67 * 250));

    // The wait runs in full. Starting the attempt puts the new marker, the
    // doubled wait and the chain advance into one write.
    now += FIRST_WAIT - written_elapsed;
    let pending = lo.initiate(now).unwrap();
    let one_write = lo.to_bytes();
    let restored = Pair::from_bytes(&one_write, now).unwrap();
    assert_eq!((restored.marker(), restored.gate_wait(), restored.next_counter()), (Some(1), FIRST_WAIT * 2, 2));
    assert_eq!(restored.gate_elapsed(), Duration::ZERO);

    // A restart between that write and the release of message 1: the
    // attempt is spent, the gate is closed, and the doubled wait runs.
    drop(pending);
    let mut lo = restored;
    assert_eq!((lo.gate(), lo.unfinished()), (GateState::Closed, None));
    assert!(lo.resend(now).is_none(), "message 1 was never released");
    assert_eq!(lo.initiate(now + FIRST_WAIT * 2 - MS).unwrap_err(), SendError::GateClosed);
    let third = lo.initiate(now + FIRST_WAIT * 2).unwrap();
    assert_eq!((lo.marker(), lo.gate_wait(), lo.next_counter()), (Some(2), FIRST_WAIT * 4, 3));
    // Without the restart, the same write releases message 1.
    let packet = release(&mut lo, third);
    assert_eq!(lo.resend(now + FIRST_WAIT * 2).as_deref(), Some(&packet[..]));
}

/// An endpoint at `n = a + W` with a closed gate: its `W` data datagrams
/// and its first message 1 all went unanswered.
fn out_of_data_credit_with_a_closed_gate() -> (Pair, Pair) {
    let (mut lo, hi) = pairs();
    for _ in 0..W - 1 {
        let _lost = sealed(&mut lo, b"lost", s(0));
    }
    // With the peer believed reachable and no session, something to send
    // starts a handshake.
    let Sent::Initiation(pending) = lo.send(b"data", 0, s(0), true).unwrap() else { panic!("expected an initiation") };
    let _lost = release(&mut lo, pending);
    assert_eq!((lo.next_counter(), lo.acknowledged()), (W, 0));
    assert!(!lo.can_seal_data() && lo.can_seal_control());
    lo.tick(s(10));
    assert_eq!((lo.gate(), lo.unfinished()), (GateState::Closed, None));
    (lo, hi)
}

#[test]
fn check_16_an_attempt_starts_by_itself_when_the_wait_has_run() {
    let (mut lo, mut hi) = out_of_data_credit_with_a_closed_gate();
    // Before the wait has run, having something to send starts nothing,
    // and data cannot be sealed either.
    assert_eq!(lo.send(b"data", 0, s(69), true).unwrap_err(), SendError::Seal(SealError::NoCredit));
    assert_eq!(lo.next_counter(), W);
    // Once it has, the same call starts an initiation.
    let Sent::Initiation(pending) = lo.send(b"data", 0, s(70), true).unwrap() else { panic!("expected an initiation") };
    let m1 = release(&mut lo, pending);
    assert_eq!((lo.next_counter(), lo.gate(), lo.gate_wait()), (W + 1, GateState::Pending, FIRST_WAIT * 2));
    // It completes if the peer commits the matching reply and that reply
    // opens while the initiation is pending.
    let m2 = answer(&mut hi, &m1, s(71));
    completes(&mut lo, &m2, s(72));
    assert_eq!(data_of({
        let packet = in_session(&mut lo, b"data", s(72));
        deliver(&mut hi, &packet, s(72))
    }), b"data");
    // The reply acknowledged every counter, so data credit is back too.
    assert!(lo.can_seal_data());

    // Not believed reachable: no initiation, whatever the gate says.
    let (mut lo, _hi) = out_of_data_credit_with_a_closed_gate();
    assert_eq!(lo.send(b"data", 0, s(70), false).unwrap_err(), SendError::Seal(SealError::NoCredit));
}

#[test]
fn check_16_saved_elapsed_time_counts_across_restarts() {
    let (mut lo, mut hi) = out_of_data_credit_with_a_closed_gate();
    // The closing of the gate is written. From here on the only change is
    // elapsed time, which the pair asks to have written once per tenth of
    // the first gate wait: at 6 seconds, and not a millisecond sooner.
    store(&mut lo);
    lo.tick(s(16) - MS);
    assert!(!lo.needs_store());
    lo.tick(s(16));
    assert!(lo.needs_store());
    store(&mut lo);
    // 30 seconds of the wait, written; then a restart with a timer that
    // starts again from an arbitrary reading.
    lo.tick(s(40));
    assert!(lo.needs_store());
    restart(&mut lo, s(5_000));
    assert_eq!(lo.gate_elapsed(), Duration::from_secs(30));
    assert_eq!(lo.send(b"data", 0, s(5_029), true).unwrap_err(), SendError::Seal(SealError::NoCredit));
    // Saved elapsed time plus the current run reaches the gate wait.
    let Sent::Initiation(pending) = lo.send(b"data", 0, s(5_030), true).unwrap() else { panic!("expected an initiation") };
    let m1 = release(&mut lo, pending);
    let m2 = answer(&mut hi, &m1, s(5_030));
    completes(&mut lo, &m2, s(5_030));

    // Losing power again and again before a write postpones the attempt
    // without limit: every run starts from the same saved value.
    let (mut lo, _hi) = out_of_data_credit_with_a_closed_gate();
    let written = store(&mut lo);
    for run in 0..100 {
        let mut lo = Pair::from_bytes(&written, s(run * 100)).unwrap();
        lo.tick(s(run * 100 + 59));
        assert_eq!(lo.gate_elapsed(), Duration::from_secs(59));
        assert_eq!(lo.send(b"data", 0, s(run * 100 + 59), true).unwrap_err(), SendError::Seal(SealError::NoCredit));
        // Power is lost here: nothing is written.
    }
}

#[test]
fn check_17_elapsed_time_and_the_doubling_of_the_wait() {
    let (mut lo, mut hi) = pairs();
    let first_attempt = initiate(&mut lo, s(0));
    assert_eq!((lo.gate(), lo.marker(), lo.gate_elapsed(), lo.gate_wait()), (GateState::Pending, Some(0), Duration::ZERO, FIRST_WAIT));
    lo.tick(s(10) - MS);
    assert_eq!(lo.gate(), GateState::Pending);
    lo.tick(s(10));
    assert_eq!((lo.gate(), lo.gate_wait()), (GateState::Closed, FIRST_WAIT), "a timeout closes the gate");

    // Elapsed time reaching the gate wait neither seals a packet nor
    // changes the wait, however long it goes on.
    for seconds in [69, 70, 71, 500, 100_000] {
        lo.tick(s(seconds));
        assert_eq!((lo.gate(), lo.gate_wait(), lo.next_counter()), (GateState::Closed, FIRST_WAIT, 1));
        assert_eq!(lo.gate_elapsed(), Duration::from_secs(seconds - 10));
        assert!(lo.unfinished().is_none() && lo.resend(s(seconds)).is_none());
    }
    // Starting an attempt through the closed gate doubles the wait, and
    // sealing message 1 sets elapsed to zero.
    let _second_attempt = initiate(&mut lo, s(100_000));
    assert_eq!((lo.gate(), lo.marker(), lo.gate_elapsed(), lo.gate_wait()), (GateState::Pending, Some(1), Duration::ZERO, FIRST_WAIT * 2));
    lo.tick(s(100_010));
    assert_eq!(lo.initiate(s(100_010) + FIRST_WAIT * 2 - MS).unwrap_err(), SendError::GateClosed);
    let _third_attempt = initiate(&mut lo, s(100_010) + FIRST_WAIT * 2);
    assert_eq!((lo.marker(), lo.gate_wait()), (Some(2), FIRST_WAIT * 4));
    let t = s(100_020) + FIRST_WAIT * 2;
    lo.tick(t);
    assert_eq!((lo.gate(), lo.gate_wait()), (GateState::Closed, FIRST_WAIT * 4));

    // `a` rising above the marker returns the wait to its first value and
    // elapsed to zero, and opens the closed gate. Here the peer answers the
    // first attempt at last; its reply acknowledges counter 0 only, which
    // is not above the marker, and then a datagram acknowledges all three.
    lo.tick(t + Duration::from_secs(7));
    let stale_reply = answer(&mut hi, &first_attempt, t);
    assert!(is_nothing(deliver(&mut lo, &stale_reply, t + Duration::from_secs(7))), "no initiation is pending");
    assert_eq!((lo.acknowledged(), lo.gate(), lo.gate_wait()), (1, GateState::Closed, FIRST_WAIT * 4));
    assert_eq!(lo.gate_elapsed(), Duration::from_secs(7));
    let (mut lo2, mut hi2) = (lo, hi);
    // hi opens a later sealed datagram of lo's (lo has no session, so its
    // data goes sealed), and then acknowledges past the marker.
    let later = sealed(&mut lo2, b"sealed at counter 3", t + Duration::from_secs(8));
    assert_eq!(data_of(deliver(&mut hi2, &later, t + Duration::from_secs(8))), b"sealed at counter 3");
    let from_hi = sealed(&mut hi2, b"acknowledges 4", t + Duration::from_secs(8));
    let Receipt::Opened(opened) = lo2.receive(&from_hi, t + Duration::from_secs(9)) else { panic!("did not open") };
    // The same write as the acknowledgement holds the first wait, zero
    // elapsed and the open gate.
    let restored = Pair::from_bytes(&lo2.to_bytes(), t).unwrap();
    assert_eq!((restored.acknowledged(), restored.gate(), restored.gate_wait(), restored.gate_elapsed()), (4, GateState::Open, FIRST_WAIT, Duration::ZERO));
    store(&mut lo2);
    assert_eq!(data_of(Some(lo2.deliver(opened, t + Duration::from_secs(9)).unwrap())), b"acknowledges 4");
    assert_eq!((lo2.gate(), lo2.gate_wait(), lo2.gate_elapsed()), (GateState::Open, FIRST_WAIT, Duration::ZERO));
    // With the gate open an initiation starts at once and doubles nothing.
    let _fourth = initiate(&mut lo2, t + Duration::from_secs(9));
    assert_eq!(lo2.gate_wait(), FIRST_WAIT);
}

#[test]
fn check_17_a_rising_above_the_marker_does_not_end_a_pending_initiation() {
    let (mut lo, mut hi) = pairs();
    // Close the gate once and start through it, so the wait is doubled.
    let _lost = initiate(&mut lo, s(0));
    lo.tick(s(10));
    let m1 = initiate(&mut lo, s(70));
    assert_eq!((lo.gate(), lo.gate_wait(), lo.marker()), (GateState::Pending, FIRST_WAIT * 2, Some(1)));
    // hi opens message 1 but its reply is lost; a sealed datagram of hi's
    // then acknowledges the marker's counter.
    let _lost_reply = answer(&mut hi, &m1, s(70));
    let acknowledging = sealed(&mut hi, b"acknowledges 2", s(71));
    assert_eq!(data_of(deliver(&mut lo, &acknowledging, s(71))), b"acknowledges 2");
    assert_eq!(lo.acknowledged(), 2);
    assert_eq!((lo.gate(), lo.unfinished()), (GateState::Pending, Some(Handshake::PendingInitiation)));
    assert_eq!((lo.gate_wait(), lo.gate_elapsed()), (FIRST_WAIT, Duration::ZERO));
    // An acknowledgement, whatever its value, does not complete it either;
    // only message 2 does, and here a retry of it arrives.
    assert!(!lo.has_session());
    let retry = hi.resend(s(72)).unwrap();
    completes(&mut lo, &retry, s(72));
    // A handshake that completes leaves the wait at its first value.
    assert_eq!((lo.gate(), lo.gate_wait(), lo.gate_elapsed()), (GateState::Open, FIRST_WAIT, Duration::ZERO));

    // The same through a closed gate with a doubled wait, start to finish.
    let (mut lo, mut hi) = pairs();
    let _lost = initiate(&mut lo, s(0));
    lo.tick(s(10));
    let m1 = initiate(&mut lo, s(70));
    assert_eq!(lo.gate_wait(), FIRST_WAIT * 2);
    let m2 = answer(&mut hi, &m1, s(70));
    completes(&mut lo, &m2, s(70));
    assert_eq!((lo.gate(), lo.gate_wait()), (GateState::Open, FIRST_WAIT));
    // If the timeout then... there is none: the initiation is over.
    lo.tick(s(1_000));
    assert_eq!(lo.gate(), GateState::Open);
}

/// Check 17 and "Start gate": a timeout, a yield and a gate found pending
/// at startup close the gate, and "the `a > m` rule is then applied at
/// once". With `a` already above the marker the gate is therefore open
/// again in the same change, the wait is its first value, and what is
/// written is a state that restores. QA finding H4.
#[test]
fn check_17_a_above_the_marker_is_applied_at_once_when_the_gate_closes() {
    /// lo's initiation is pending, its message 2 is lost, and a sealed
    /// datagram of hi's has acknowledged the marker's counter.
    fn pending_with_a_above_the_marker() -> (Pair, Pair) {
        let (mut lo, mut hi) = pairs();
        let m1 = initiate(&mut lo, s(0));
        let _lost_reply = answer(&mut hi, &m1, s(0));
        let acknowledging = sealed(&mut hi, b"acknowledges 1", s(1));
        assert_eq!(data_of(deliver(&mut lo, &acknowledging, s(1))), b"acknowledges 1");
        assert_eq!((lo.acknowledged(), lo.marker()), (1, Some(0)));
        assert_eq!((lo.gate(), lo.unfinished()), (GateState::Pending, Some(Handshake::PendingInitiation)));
        (lo, hi)
    }
    /// The gate is open with nothing to wait for, across a restart too, and
    /// the next initiation starts at once and doubles nothing.
    fn open_and_stays_open(p: &mut Pair, now: Duration) {
        assert_eq!((p.gate(), p.gate_wait(), p.gate_elapsed()), (GateState::Open, FIRST_WAIT, Duration::ZERO));
        restart(p, now);
        assert_eq!((p.gate(), p.gate_wait(), p.gate_elapsed()), (GateState::Open, FIRST_WAIT, Duration::ZERO));
        assert_eq!(p.unfinished(), None);
        let n = p.next_counter();
        let _next = initiate(p, now);
        assert_eq!((p.gate(), p.marker(), p.gate_wait()), (GateState::Pending, Some(n), FIRST_WAIT));
    }

    // A timeout.
    let (mut lo, _hi) = pending_with_a_above_the_marker();
    lo.tick(s(10) - MS);
    assert_eq!(lo.gate(), GateState::Pending);
    lo.tick(s(10));
    assert_eq!(lo.unfinished(), None, "the initiation timed out");
    assert!(lo.needs_store());
    open_and_stays_open(&mut lo, s(11));

    // A timer that stopped during suspension ends the initiation the same way.
    let (mut lo, _hi) = pending_with_a_above_the_marker();
    lo.discard_sessions(s(2));
    assert_eq!(lo.unfinished(), None);
    open_and_stays_open(&mut lo, s(2));

    // A gate found pending at startup.
    let (mut lo, _hi) = pending_with_a_above_the_marker();
    let written = store(&mut lo);
    let mut lo = Pair::from_bytes(&written, s(2)).unwrap();
    assert_eq!(lo.unfinished(), None);
    open_and_stays_open(&mut lo, s(2));

    // A yield. Both start at once; the lo side ignores the hi side's
    // message 1 but has opened it, and a sealed datagram of the lo side's
    // says so before the lo side's own message 1 arrives.
    let (mut lo, mut hi) = pairs();
    let from_lo = initiate(&mut lo, s(0));
    let from_hi = initiate(&mut hi, s(0));
    assert!(is_nothing(deliver(&mut lo, &from_hi, s(1))));
    let acknowledging = sealed(&mut lo, b"acknowledges 1", s(1));
    assert_eq!(data_of(deliver(&mut hi, &acknowledging, s(1))), b"acknowledges 1");
    assert_eq!((hi.acknowledged(), hi.marker(), hi.gate()), (1, Some(0), GateState::Pending));
    assert_eq!(hi.unfinished(), Some(Handshake::PendingInitiation), "an acknowledgement ends nothing");
    let _m2 = answer(&mut hi, &from_lo, s(2));
    assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse), "it yielded");
    assert_eq!(hi.answered(), Some(0));
    open_and_stays_open(&mut hi, s(3));

    // The contrast: with `a` not above the marker, each of the three
    // leaves the gate closed.
    let (mut lo, mut hi) = pairs();
    let from_lo = initiate(&mut lo, s(0));
    let _from_hi = initiate(&mut hi, s(0));
    let _m2 = answer(&mut hi, &from_lo, s(1));
    assert_eq!((hi.acknowledged(), hi.gate(), hi.gate_wait()), (0, GateState::Closed, FIRST_WAIT));
    restart(&mut hi, s(2));
    assert_eq!(hi.gate(), GateState::Closed);
    restart(&mut lo, s(2));
    assert_eq!((lo.acknowledged(), lo.gate()), (0, GateState::Closed));
}

/// "Start gate": the endpoint writes elapsed time at least once per tenth
/// of the first gate wait. The pair asks for that write through
/// `needs_store`, and an endpoint that follows it loses less than a tenth
/// of the wait at a restart. QA finding H8.
#[test]
fn check_17_elapsed_time_is_written_once_per_tenth_of_the_first_wait() {
    let tenth = FIRST_WAIT / 10;
    let (mut lo, _hi) = pairs();
    let _unanswered = initiate(&mut lo, s(0));
    lo.tick(s(10));
    assert_eq!(lo.gate(), GateState::Closed);
    assert!(lo.needs_store(), "the closing of the gate");
    let mut written = store(&mut lo);
    let closed_at = s(10);
    // Twenty tenths: the cadence does not stop when the wait has run.
    for k in 1..=20u32 {
        lo.tick(closed_at + tenth * k - MS);
        assert!(!lo.needs_store(), "before tenth {k}");
        // A restart here continues from the value last written.
        let restored = Pair::from_bytes(&written, s(0)).unwrap();
        assert_eq!(restored.gate_elapsed(), tenth * (k - 1));
        lo.tick(closed_at + tenth * k);
        assert!(lo.needs_store(), "at tenth {k}");
        written = store(&mut lo);
        assert_eq!(Pair::from_bytes(&written, s(0)).unwrap().gate_elapsed(), tenth * k);
        assert_eq!((lo.gate(), lo.gate_wait(), lo.next_counter()), (GateState::Closed, FIRST_WAIT, 1));
    }
    // Readings that do not fall on the tenths: a write is asked for at the
    // first reading after a tenth, and the tenths stay where they were,
    // counted from the closure (confirmation round, S1). A late reading
    // does not move the next one.
    let from = closed_at + tenth * 20;
    lo.tick(from + tenth / 2);
    assert!(!lo.needs_store());
    lo.tick(from + tenth * 3 / 2);
    assert!(lo.needs_store(), "tenth 21 has passed");
    store(&mut lo);
    lo.tick(from + tenth * 2 - MS);
    assert!(!lo.needs_store());
    lo.tick(from + tenth * 2);
    assert!(lo.needs_store(), "tenth 22, half a tenth after the last write");
}

/// "Start gate": elapsed time accrues only while the state is closed. Not
/// while it is open, and not while an initiation is pending, including one
/// started through a closed gate. QA finding H9.
#[test]
fn check_17_elapsed_time_accrues_only_while_the_gate_is_closed() {
    let (mut lo, mut hi) = pairs();
    // Open, before any initiation.
    lo.tick(s(500));
    assert_eq!((lo.gate(), lo.gate_elapsed()), (GateState::Open, Duration::ZERO));
    assert!(!lo.needs_store());

    // Pending: nothing accrues and nothing asks to be written.
    let _lost = initiate(&mut lo, s(500));
    for ms in [1, 1_000, 5_000, 9_999] {
        lo.tick(s(500) + MS * ms);
        assert_eq!((lo.gate(), lo.gate_elapsed()), (GateState::Pending, Duration::ZERO), "after {ms} ms");
        assert!(!lo.needs_store(), "after {ms} ms");
    }
    // What a write at this point holds restores, with zero elapsed.
    let restored = Pair::from_bytes(&store(&mut lo), s(0)).unwrap();
    assert_eq!((restored.gate(), restored.gate_elapsed()), (GateState::Closed, Duration::ZERO));

    // Closed: it accrues from the moment the timeout expired, not from the
    // start of the initiation and not from the reading that noticed.
    lo.tick(s(513));
    assert_eq!((lo.gate(), lo.gate_elapsed()), (GateState::Closed, Duration::from_secs(3)));
    lo.tick(s(569));
    assert_eq!(lo.gate_elapsed(), Duration::from_secs(59));
    assert_eq!(lo.initiate(s(569)).unwrap_err(), SendError::GateClosed);

    // Pending again, through the closed gate: back to zero, and it stays.
    let m1 = initiate(&mut lo, s(570));
    assert_eq!((lo.gate(), lo.gate_wait(), lo.gate_elapsed()), (GateState::Pending, FIRST_WAIT * 2, Duration::ZERO));
    lo.tick(s(575));
    assert_eq!((lo.gate(), lo.gate_elapsed()), (GateState::Pending, Duration::ZERO));
    assert!(!lo.needs_store());
    let restored = Pair::from_bytes(&store(&mut lo), s(0)).unwrap();
    assert_eq!((restored.gate(), restored.gate_wait(), restored.gate_elapsed()), (GateState::Closed, FIRST_WAIT * 2, Duration::ZERO));

    // Open again after completion: none, however long.
    let m2 = answer(&mut hi, &m1, s(575));
    completes(&mut lo, &m2, s(576));
    store(&mut lo);
    lo.tick(s(576) + HOUR * 5);
    assert_eq!((lo.gate(), lo.gate_wait(), lo.gate_elapsed()), (GateState::Open, FIRST_WAIT, Duration::ZERO));
    assert!(!lo.needs_store());
    restart(&mut lo, s(0));
    assert_eq!((lo.gate(), lo.gate_elapsed()), (GateState::Open, Duration::ZERO));
}

#[test]
fn check_17_a_hi_side_forced_to_yield_seals_one_reply_per_yield() {
    // A first gate wait longer than the life of a pending response, so the
    // wait and not the occupied slot is what holds the hi side back.
    let two_hours = HOUR * 2;
    let (mut lo, mut hi) = pairs_with(Config::new(TIMEOUT, two_hours).unwrap());
    let mut now = s(0);
    let mut wait = two_hours;
    for round in 0..3u64 {
        // Both start at once. The hi side's message 1 is lost; the lo
        // side's arrives, and the hi side yields.
        let n = hi.next_counter();
        let from_lo = initiate(&mut lo, now);
        let _lost = initiate(&mut hi, now);
        assert_eq!(hi.gate_wait(), wait);
        let _lost_reply = answer(&mut hi, &from_lo, now + MS);
        assert_eq!(hi.next_counter(), n + 2, "round {round}: its own message 1 and one reply");
        assert_eq!((hi.gate(), hi.gate_wait(), hi.gate_elapsed()), (GateState::Closed, wait, Duration::ZERO), "round {round}");
        assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse));
        // While the response is pending the slot is taken.
        assert_eq!(hi.initiate(now + HOUR - MS).unwrap_err(), SendError::UnfinishedHandshake);
        // After it has expired the gate still holds until the wait has run.
        assert_eq!(hi.initiate(now + HOUR + MS).unwrap_err(), SendError::GateClosed);
        assert_eq!(hi.initiate(now + wait).unwrap_err(), SendError::GateClosed);
        assert_eq!(hi.next_counter(), n + 2, "no initiation until its wait has elapsed");
        // The lo side's own attempt has long timed out; let its gate run too.
        now += wait.max(lo.gate_wait()) + HOUR;
        lo.tick(now);
        hi.tick(now);
        assert_eq!((hi.gate(), hi.gate_wait()), (GateState::Closed, wait), "elapsed time changes neither");
        // The hi side's next initiation goes through the closed gate.
        wait *= 2;
    }
}

#[test]
fn check_18_no_handshake_state_is_kept_or_stored() {
    let v = vector();
    let (packets, written) = vector_exchange();
    assert!(written.len() >= 10);
    // Nothing either end wrote, at any step, holds an ephemeral private
    // key, the Diffie-Hellman result, the psk, a Noise message or a
    // session secret. The pair secret is there, as it must be.
    for name in ["e_i_private", "e_r_private", "dh", "psk", "noise_message_1", "noise_message_2", "handshake_hash", "ss_lo", "ss_hi"] {
        let secret = hex_of(&v, name);
        for (i, bytes) in written.iter().enumerate() {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret), "{name} in stored state {i}");
        }
    }
    let ps = hex_of(&v, "ps");
    assert!(written.iter().all(|bytes| bytes.windows(32).any(|w| w == ps)));
    // The ephemeral private keys are not in any packet either.
    for name in ["e_i_private", "e_r_private", "ss_lo", "ss_hi"] {
        let secret = hex_of(&v, name);
        assert!(packets.iter().all(|p| !p.windows(32).any(|w| w == secret)));
    }

    // A state written while an initiation is pending, and one written while
    // a response is pending, restore to a pair with no unfinished handshake.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let _m2 = answer(&mut hi, &m1, s(0));
    assert_eq!((lo.unfinished(), hi.unfinished()), (Some(Handshake::PendingInitiation), Some(Handshake::PendingResponse)));
    restart(&mut lo, s(1));
    restart(&mut hi, s(1));
    assert_eq!((lo.unfinished(), hi.unfinished()), (None, None));
    assert_eq!(lo.gate(), GateState::Closed, "a gate found pending at startup is closed");
    assert_eq!((lo.marker(), hi.answered()), (Some(0), Some(0)), "the marker and r are stored");
}

#[test]
fn check_18_everything_is_gone_after_one_hour_and_after_a_restart() {
    // A current session at both ends, a previous one at lo, a pending
    // response at hi.
    let build = || {
        let (mut lo, mut hi) = pairs_with(Config::new(HOUR, HOUR).unwrap());
        establish(&mut lo, &mut hi, s(0));
        let m1 = initiate(&mut lo, s(100));
        let m2 = answer(&mut hi, &m1, s(100));
        completes(&mut lo, &m2, s(100));
        (lo, hi)
    };
    let (mut lo, mut hi) = build();
    let [new, old, _] = lo.session_ids_for_tests();
    assert!(new.is_some() && old.is_some());
    let [hi_current, _, hi_pending] = hi.session_ids_for_tests();
    assert!(hi_current.is_some() && hi_pending.is_some());

    // Each is gone one hour after it began, and not a millisecond sooner.
    // The timer is the caller's and counts suspended time: a single late
    // reading is enough.
    lo.tick(s(0) + HOUR - MS);
    hi.tick(s(0) + HOUR - MS);
    assert_eq!(lo.session_ids_for_tests(), [new, old, None]);
    assert_eq!(hi.session_ids_for_tests(), [hi_current, None, hi_pending]);
    lo.tick(s(0) + HOUR);
    hi.tick(s(0) + HOUR);
    assert_eq!(lo.session_ids_for_tests(), [new, None, None], "the previous session, begun at 0");
    assert_eq!(hi.session_ids_for_tests(), [None, None, hi_pending], "the current session, begun at 0");
    lo.tick(s(100) + HOUR - MS);
    hi.tick(s(100) + HOUR - MS);
    assert_eq!((current(&lo), pending(&hi)), (new, hi_pending));
    lo.tick(s(100) + HOUR);
    hi.tick(s(100) + HOUR);
    assert_eq!(lo.session_ids_for_tests(), [None, None, None], "the current session, begun at 100");
    assert_eq!(hi.session_ids_for_tests(), [None, None, None], "the pending response, begun at 100");
    // A discarded session opens nothing and sends nothing.
    assert!(matches!(lo.send(b"x", 0, s(100) + HOUR, false).unwrap(), Sent::Sealed(_)));

    // A device that slept through the hour: the first reading after it
    // wakes discards everything at once.
    let (mut lo, mut hi) = build();
    let packet = in_session(&mut hi, b"sent before the sleep", s(101));
    assert!(matches!(lo.receive(&packet, s(100_000)), Receipt::Dropped));
    assert_eq!(lo.session_ids_for_tests(), [None, None, None]);

    // A pending initiation, with the longest timeout there is.
    let (mut lo, _hi) = pairs_with(Config::new(HOUR, HOUR).unwrap());
    let _m1 = initiate(&mut lo, s(0));
    lo.tick(s(0) + HOUR - MS);
    assert_eq!(lo.unfinished(), Some(Handshake::PendingInitiation));
    lo.tick(s(0) + HOUR);
    assert_eq!((lo.unfinished(), lo.gate()), (None, GateState::Closed));
    assert!(Config::new(HOUR + MS, HOUR * 2).is_none(), "no timeout longer than 1 hour");
    assert!(Config::new(TIMEOUT, TIMEOUT - MS).is_none(), "the first gate wait is at least the timeout");
    assert!(Config::new(Duration::ZERO, FIRST_WAIT).is_none());

    // After a restart: no session of any kind and no unfinished handshake.
    let (mut lo, mut hi) = build();
    let _m1 = initiate(&mut lo, s(101));
    restart(&mut lo, s(102));
    restart(&mut hi, s(102));
    for end in [&lo, &hi] {
        assert_eq!(end.session_ids_for_tests(), [None, None, None]);
        assert_eq!(end.unfinished(), None);
    }

    // An endpoint whose timer does not count suspended time discards
    // everything when it resumes.
    let (mut lo, mut hi) = build();
    let _m1 = initiate(&mut lo, s(101));
    lo.discard_sessions(s(102));
    hi.discard_sessions(s(102));
    for end in [&lo, &hi] {
        assert_eq!(end.session_ids_for_tests(), [None, None, None]);
        assert_eq!(end.unfinished(), None);
    }
    assert_eq!(lo.gate(), GateState::Closed);
}

#[test]
fn check_19_initiator_completion_moves_current_to_previous() {
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    let first = current(&lo).unwrap();
    let hi_first = current(&hi).unwrap();

    // A second handshake: the old current session becomes previous.
    let m1 = initiate(&mut lo, s(1));
    assert_eq!(lo.session_ids_for_tests(), [Some(first), None, None], "nothing moves before completion");
    let m2 = answer(&mut hi, &m1, s(1));
    completes(&mut lo, &m2, s(1));
    let second = current(&lo).unwrap();
    assert_ne!(second, first);
    assert_eq!(lo.session_ids_for_tests(), [Some(second), Some(first), None]);
    // hi, not yet promoted, still sends on the first session, and lo still
    // opens it as its previous session.
    assert_eq!(current(&hi), Some(hi_first));
    let on_first = in_session(&mut hi, b"on the first session", s(1));
    assert_eq!(data_of(deliver(&mut lo, &on_first, s(1))), b"on the first session");
    assert_eq!(lo.session_ids_for_tests(), [Some(second), Some(first), None], "not promoted, nothing erased");

    // A third handshake before anything opens in the second: the older
    // previous session is erased and the second becomes previous.
    let on_first_again = in_session(&mut hi, b"sent before, arriving after", s(2));
    let m1 = initiate(&mut lo, s(2));
    let m2 = answer(&mut hi, &m1, s(2));
    completes(&mut lo, &m2, s(2));
    let third = current(&lo).unwrap();
    assert_eq!(lo.session_ids_for_tests(), [Some(third), Some(second), None]);
    assert!(matches!(lo.receive(&on_first_again, s(2)), Receipt::Dropped), "the first session is erased");

    // The first datagram opened in the new current session erases the
    // previous one. hi promotes the third session first, on lo's datagram.
    let from_lo = session_ack(&mut lo, s(2)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &from_lo, s(2))));
    assert_ne!(current(&hi), Some(hi_first));
    let on_third = in_session(&mut hi, b"on the third session", s(3));
    assert_eq!(data_of(deliver(&mut lo, &on_third, s(3))), b"on the third session");
    assert_eq!(lo.session_ids_for_tests(), [Some(third), None, None]);
}

/// Initiator step 4: "the current session, if any, becomes previous,
/// replacing any older previous session". With no current session nothing
/// replaces the previous one, which is the session the responder sends on
/// until it promotes the new one. QA finding H5.
#[test]
fn check_19_completion_with_no_current_session_keeps_the_previous_one() {
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    let first = current(&lo).unwrap();
    let hi_first = current(&hi).unwrap();

    // A second handshake completes at lo; hi holds it pending. Everything
    // lo sends on it is lost, and the run rule discards it.
    let m1 = initiate(&mut lo, s(1));
    let m2 = answer(&mut hi, &m1, s(1));
    completes(&mut lo, &m2, s(1));
    let _lost = session_ack(&mut lo, s(1)).unwrap();
    for _ in 0..W - 1 {
        let _lost = in_session(&mut lo, b"lost", s(1));
    }
    assert_eq!(lo.session_ids_for_tests(), [None, Some(first), None], "no current session, the first one previous");

    // A third handshake, started with no current session.
    let m1 = initiate(&mut lo, s(2));
    let m2 = answer(&mut hi, &m1, s(2));
    completes(&mut lo, &m2, s(2));
    let third = current(&lo).unwrap();
    assert_eq!(lo.session_ids_for_tests(), [Some(third), Some(first), None], "the previous session is still there");

    // hi has not promoted the third session and sends on its current one,
    // the first. lo opens that as its previous session.
    assert_eq!(current(&hi), Some(hi_first));
    let on_first = in_session(&mut hi, b"before promotion", s(2));
    assert_eq!(data_of(deliver(&mut lo, &on_first, s(2))), b"before promotion");
    assert_eq!(lo.session_ids_for_tests(), [Some(third), Some(first), None]);

    // It goes as a previous session always does: when the first datagram
    // of the current session opens.
    let from_lo = session_ack(&mut lo, s(2)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &from_lo, s(2))));
    let on_third = in_session(&mut hi, b"on the third session", s(3));
    assert_eq!(data_of(deliver(&mut lo, &on_third, s(3))), b"on the third session");
    assert_eq!(lo.session_ids_for_tests(), [Some(third), None, None]);
}

#[test]
fn check_19_promotion_erases_the_current_and_the_previous_session() {
    let (mut lo, mut hi) = pairs();
    // hi initiates twice, so it holds a current and a previous session.
    establish(&mut hi, &mut lo, s(0));
    let m1 = initiate(&mut hi, s(1));
    let m2 = answer(&mut lo, &m1, s(1));
    completes(&mut hi, &m2, s(1));
    let [Some(hi_current), Some(hi_previous), None] = hi.session_ids_for_tests() else { panic!("slots") };
    // One datagram lo sends on each of them, kept for later. Between the
    // two, lo promotes hi's second session, which frees its handshake slot.
    let on_previous = in_session(&mut lo, b"on hi's previous session", s(1));
    let first = session_ack(&mut hi, s(1)).unwrap();
    assert!(is_nothing(deliver(&mut lo, &first, s(1))));
    let on_current = in_session(&mut lo, b"on hi's current session", s(1));
    assert_eq!(hi.session_ids_for_tests(), [Some(hi_current), Some(hi_previous), None]);

    // Now lo initiates and hi answers: hi also holds a pending response.
    let m1 = initiate(&mut lo, s(2));
    let m2 = answer(&mut hi, &m1, s(2));
    let hi_pending = pending(&hi).unwrap();
    assert_eq!(hi.session_ids_for_tests(), [Some(hi_current), Some(hi_previous), Some(hi_pending)]);
    completes(&mut lo, &m2, s(2));
    // A datagram of the pending session opens: promotion.
    let first = session_ack(&mut lo, s(2)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(2))));
    assert_eq!(hi.session_ids_for_tests(), [Some(hi_pending), None, None]);
    assert!(hi.resend(s(2)).is_none(), "the stored message 2 is erased");
    assert!(matches!(hi.receive(&on_previous, s(2)), Receipt::Dropped), "erased sessions open nothing");
    assert!(matches!(hi.receive(&on_current, s(2)), Receipt::Dropped));
    assert!(flows(&mut hi, &mut lo, s(3)) && flows(&mut lo, &mut hi, s(3)));
}

#[test]
fn check_19_the_previous_session_neither_promotes_nor_restarts_the_run() {
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    let m1 = initiate(&mut lo, s(1));
    let m2 = answer(&mut hi, &m1, s(1));
    completes(&mut lo, &m2, s(1));
    let slots = lo.session_ids_for_tests();
    assert!(slots[0].is_some() && slots[1].is_some());

    // lo sends W - 1 datagrams on its current session; all are lost, so hi
    // never promotes and keeps sending on what is lo's previous session.
    for _ in 0..W - 1 {
        let _lost = in_session(&mut lo, b"lost", s(2));
    }
    assert_eq!(lo.session_ids_for_tests(), slots);
    for i in 0..3 {
        let from_hi = in_session(&mut hi, b"on the previous session", s(2));
        assert_eq!(data_of(deliver(&mut lo, &from_hi, s(2))), b"on the previous session", "datagram {i}");
        assert_eq!(lo.session_ids_for_tests(), slots, "nothing is promoted, nothing erased");
    }
    // The run was not restarted: one more datagram is the W-th in a row.
    let _lost = in_session(&mut lo, b"the W-th", s(2));
    assert_eq!(lo.session_ids_for_tests(), [None, slots[1], None]);
}

#[test]
fn check_20_the_run_rule() {
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    // The bare acknowledgement that followed completion was the first of
    // the run; W - 2 more keep the session.
    let session = current(&lo);
    for i in 0..W - 2 {
        let _lost = in_session(&mut lo, b"lost", s(1));
        assert_eq!(current(&lo), session, "datagram {i}");
    }
    // The W-th in a row is still sent, and the session is then discarded.
    let last = in_session(&mut lo, b"the W-th", s(1));
    assert!(!lo.has_session());
    assert_eq!(data_of(deliver(&mut hi, &last, s(1))), b"the W-th");
    // With no session, data goes out sealed again.
    let n = lo.next_counter();
    let _ = sealed(&mut lo, b"sealed", s(1));
    assert_eq!(lo.next_counter(), n + 1);

    // The run restarts whenever a datagram of that session opens.
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    for _ in 0..W - 2 {
        let _lost = in_session(&mut lo, b"lost", s(1));
    }
    assert!(flows(&mut hi, &mut lo, s(1)));
    for _ in 0..W - 1 {
        let _lost = in_session(&mut lo, b"lost", s(1));
    }
    assert!(lo.has_session());
    let _lost = in_session(&mut lo, b"the W-th since", s(1));
    assert!(!lo.has_session());
}

#[test]
fn check_21_a_handshake_with_both_ends_out_of_data_credit() {
    for lo_initiates in [true, false] {
        let (mut lo, mut hi) = pairs();
        for end in [&mut lo, &mut hi] {
            for _ in 0..W {
                let _lost = sealed(end, b"lost", s(0));
            }
            assert_eq!((end.next_counter(), end.acknowledged()), (W, 0));
            assert!(!end.can_seal_data());
            assert_eq!(end.send(b"x", 0, s(0), false).unwrap_err(), SendError::Seal(SealError::NoCredit));
        }
        let (i, r) = if lo_initiates { (&mut lo, &mut hi) } else { (&mut hi, &mut lo) };
        // Message 1 and message 2 use the upper window.
        establish(i, r, s(1));
        assert!(i.has_session() && r.has_session());
        assert_eq!((i.next_counter(), r.next_counter()), (W + 1, W + 1));
        assert!(flows(i, r, s(2)) && flows(r, i, s(2)));
        // The handshake carried the acknowledgements: both have credit again.
        assert_eq!((i.acknowledged(), r.acknowledged()), (W + 1, W + 1));
    }
}

#[test]
fn check_22_no_label_in_any_packet_or_stored_state() {
    let (mut packets, written) = vector_exchange();
    let (mut lo, mut hi) = pairs();
    // Spec 06: a handshake message is exactly 139 bytes, and no build can
    // pad it further; most of it is padding.
    let m1 = initiate(&mut lo, s(0));
    assert_eq!(m1.len(), 139);
    let m2 = answer(&mut hi, &m1, s(0));
    packets.extend([m1, m2]);
    for label in ["mdp1", "handshake psk", "Noise", "NNpsk0", "25519", "ChaChaPoly", "BLAKE2s"] {
        for bytes in packets.iter().chain(written.iter()) {
            assert!(!bytes.windows(label.len()).any(|w| w == label.as_bytes()), "{label}");
        }
    }
}

// ---------------------------------------------------------------------
// Spec 03 checks that needed sessions.

// Spec 03 check 18 is `spec_03_check_18_...` in `src/handshake.rs`: it needs
// an endpoint one counter short of `a + 2W`, which takes private access.

#[test]
fn spec_03_check_20_session_acknowledgements() {
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));

    // A bare acknowledgement in the session at a session debt of W / 8,
    // and not before. It uses no sealed counter.
    let n = hi.next_counter();
    for i in 0..W / 8 - 1 {
        assert!(flows(&mut lo, &mut hi, s(1)));
        assert!(hi.acknowledge(0, s(1)).unwrap().is_none(), "after datagram {}", i + 1);
    }
    assert!(flows(&mut lo, &mut hi, s(1)));
    let ack = session_ack(&mut hi, s(1)).expect("owed at a debt of W / 8");
    assert_eq!(ack.len(), 139, "a bare acknowledgement, padded");
    assert!(hi.acknowledge(0, s(1)).unwrap().is_none(), "sending it cleared the debt");
    assert_eq!(hi.next_counter(), n);
    // Opening a bare acknowledgement adds no debt at the other end.
    assert!(is_nothing(deliver(&mut lo, &ack, s(1))));
    assert!(lo.acknowledge(0, s(1)).unwrap().is_none());
    // Sending any new datagram in the session clears the debt.
    for _ in 0..W / 8 - 1 {
        assert!(flows(&mut lo, &mut hi, s(1)));
    }
    assert!(flows(&mut hi, &mut lo, s(1)));
    assert!(flows(&mut lo, &mut hi, s(1)));
    assert!(hi.acknowledge(0, s(1)).unwrap().is_none());

    // A fresh current session: 64 consecutive data datagrams, each
    // delivered before the next is sent; every second acknowledgement is
    // dropped and the others are delivered at once.
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    let session_now = current(&lo);
    let mut acknowledgements = 0;
    for i in 0..W {
        assert!(flows(&mut lo, &mut hi, s(2)), "datagram {i}");
        if let Some(ack) = session_ack(&mut hi, s(2)) {
            acknowledgements += 1;
            if acknowledgements % 2 == 1 {
                assert!(is_nothing(deliver(&mut lo, &ack, s(2))));
            }
        }
        assert_eq!(current(&lo), session_now, "the sender never reaches a run of W");
    }
    assert_eq!(acknowledgements, 8);
    // The last acknowledgement delivered followed datagram 56, so the
    // run stands at 8: W - 8 - 1 more with nothing opened keep the
    // session, and the next one ends it.
    for _ in 0..W - 8 - 1 {
        let _lost = in_session(&mut lo, b"lost", s(2));
    }
    assert_eq!(current(&lo), session_now);
    let _lost = in_session(&mut lo, b"lost", s(2));
    assert!(!lo.has_session());
    // Had every acknowledgement been dropped, the 64 datagrams alone would
    // have ended the session (the first of the run was the datagram sent
    // at completion).
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    for _ in 0..W - 2 {
        assert!(flows(&mut lo, &mut hi, s(2)));
        let _dropped = session_ack(&mut hi, s(2));
    }
    assert!(lo.has_session());
    let _ = in_session(&mut lo, b"x", s(2));
    assert!(!lo.has_session());

    // Eight datagrams of the previous session cause no acknowledgement.
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    let m1 = initiate(&mut lo, s(1));
    let m2 = answer(&mut hi, &m1, s(1));
    completes(&mut lo, &m2, s(1));
    // The datagram lo must send at once in the new session is lost, so hi
    // keeps sending on the old one, which is lo's previous session.
    let _lost = session_ack(&mut lo, s(1)).unwrap();
    assert!(previous(&lo).is_some());
    for i in 0..W / 8 {
        let packet = in_session(&mut hi, b"on the previous session", s(1));
        assert_eq!(data_of(deliver(&mut lo, &packet, s(1))), b"on the previous session");
        assert!(lo.acknowledge(0, s(1)).unwrap().is_none(), "after datagram {}", i + 1);
    }
    assert!(previous(&lo).is_some());
}

// ---------------------------------------------------------------------
// The datagram findings deferred to this module.

/// Q4: the content of a session datagram that raises `a` is not parsed or
/// delivered until a snapshot with the raised `a` has been presented, and
/// the caller has no way to apply an `ack` of its own choosing (there is no
/// such method). What the datagram did by opening does not wait: second QA
/// pass, R1.
#[test]
fn q4_a_session_datagram_that_raises_a_waits_for_the_write() {
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    completes(&mut lo, &m2, s(0));
    // lo has opened hi's message 2, so its session datagrams carry ack 1.
    let first = in_session(&mut lo, b"raises a", s(0));
    assert_eq!(hi.acknowledged(), 0);
    let before = store(&mut hi);

    let Receipt::Opened(opened) = hi.receive(&first, s(0)) else { panic!("did not open") };
    assert_eq!(hi.acknowledged(), 1, "the ack is applied when the datagram opens");
    assert!(hi.needs_store());
    // The pending response is promoted by the open itself.
    assert_eq!((hi.unfinished(), hi.has_session()), (None, true));
    // The content is not handed over.
    let opened = hi.deliver(opened, s(0)).expect_err("the raised a is not stored yet");
    // A snapshot taken before the datagram opened does not release it, and
    // nor does one of another pair.
    let stale = Pair::from_bytes(&before, s(0)).unwrap();
    assert!(!hi.stored(&stale.to_bytes()));
    assert!(!hi.stored(&lo.to_bytes()));
    let opened = hi.deliver(opened, s(0)).expect_err("another pair's snapshot");
    // A crash here loses nothing that was acted on: the stored `a` is 0.
    assert_eq!(stale.acknowledged(), 0);

    let after = store(&mut hi);
    assert_eq!(data_of(Some(hi.deliver(opened, s(0)).unwrap())), b"raises a");
    assert_eq!(Pair::from_bytes(&after, s(0)).unwrap().acknowledged(), 1);

    // A session datagram that does not raise `a` changes nothing that is
    // stored, and is delivered without a new write.
    let second = in_session(&mut lo, b"no new ack", s(0));
    let Receipt::Opened(opened) = hi.receive(&second, s(0)) else { panic!("did not open") };
    assert!(!hi.needs_store());
    assert_eq!(data_of(Some(hi.deliver(opened, s(0)).unwrap())), b"no new ack");
    // The same while a change that no receive made waits to be written.
    let _unreleased = hi.initiate(s(0)).unwrap();
    assert!(hi.needs_store());
    let third = in_session(&mut lo, b"still no new ack", s(0));
    let Receipt::Opened(opened) = hi.receive(&third, s(0)) else { panic!("did not open") };
    assert_eq!(data_of(Some(hi.deliver(opened, s(0)).unwrap())), b"still no new ack");
}

/// The same discipline for sealed datagrams, through the pair.
#[test]
fn nothing_is_released_or_delivered_before_its_snapshot_is_presented() {
    let (lo_record, hi_record) = records();
    let (mut lo, mut hi) = (Pair::new(lo_record, config()).unwrap(), Pair::new(hi_record, config()).unwrap());
    // A new pair has never been stored.
    assert!(lo.needs_store());
    let Sent::Sealed(pending) = lo.send(b"x", 0, s(0), false).unwrap() else { panic!("expected a sealed datagram") };
    let pending = lo.release(pending).expect_err("nothing was ever stored");
    let early = hi.to_bytes();
    assert!(!lo.stored(&early), "another pair's snapshot");
    let pending = lo.release(pending).expect_err("another pair's snapshot");
    let packet = release(&mut lo, pending);

    // A snapshot taken before the seal does not release the packet.
    let early = lo.to_bytes();
    let Sent::Sealed(pending) = lo.send(b"y", 0, s(0), false).unwrap() else { panic!("expected a sealed datagram") };
    assert!(lo.stored(&early));
    let pending = lo.release(pending).expect_err("bytes taken before the seal");
    let _ = release(&mut lo, pending);

    // The receiving side.
    store(&mut hi);
    let early = hi.to_bytes();
    let Receipt::Opened(opened) = hi.receive(&packet, s(0)) else { panic!("did not open") };
    assert!(hi.stored(&early));
    let opened = hi.deliver(opened, s(0)).expect_err("bytes taken before the open");
    store(&mut hi);
    assert_eq!(data_of(Some(hi.deliver(opened, s(0)).unwrap())), b"x");

    // A message 1 released late keeps its bytes for retries all the same;
    // one never released leaves nothing to send again.
    let pending = lo.initiate(s(0)).unwrap();
    assert!(lo.resend(s(0)).is_none());
    let m1 = release(&mut lo, pending);
    assert_eq!(lo.resend(s(0)), Some(m1));
}

/// Q6, and spec 01 check 14: opening a datagram from the peer confirms the
/// pair record; nothing else does.
#[test]
fn q6_opening_a_datagram_confirms_the_pair_record() {
    let (mut lo, mut hi) = pairs();
    assert_eq!((lo.record().state(), hi.record().state()), (State::Unconfirmed, State::Unconfirmed));
    // Not a local send, not time, not a packet that does not open, not the
    // endpoint's own packet returned to it.
    let packet = sealed(&mut lo, b"hello", s(0));
    lo.tick(s(0) + HOUR * 24 * 365);
    assert!(matches!(lo.receive(&[0x5a; 64], s(0)), Receipt::Dropped));
    assert!(matches!(lo.receive(&packet, s(0)), Receipt::Dropped));
    let mut changed = packet.clone();
    changed[20] ^= 1;
    assert!(matches!(hi.receive(&changed, s(0)), Receipt::Dropped));
    assert_eq!((lo.record().state(), hi.record().state()), (State::Unconfirmed, State::Unconfirmed));
    assert!(Pair::from_bytes(&store(&mut hi), s(0)).unwrap().record().state() == State::Unconfirmed);

    // The first datagram that opens confirms, in the same write as its
    // consumption, and only at the end that opened it.
    let Receipt::Opened(opened) = hi.receive(&packet, s(0)) else { panic!("did not open") };
    assert_eq!(hi.record().state(), State::Confirmed);
    let written = store(&mut hi);
    assert_eq!(data_of(Some(hi.deliver(opened, s(0)).unwrap())), b"hello");
    assert_eq!(lo.record().state(), State::Unconfirmed);
    // It survives a restart, with the rest of the record.
    let restored = Pair::from_bytes(&written, s(0)).unwrap();
    assert_eq!(restored.record().state(), State::Confirmed);
    assert_eq!(restored.record().side(), Side::Hi);
    assert_eq!(restored.record().version(), hi.record().version());

    // A handshake message confirms like any other datagram.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    assert_eq!((lo.record().state(), hi.record().state()), (State::Unconfirmed, State::Confirmed));
    completes(&mut lo, &m2, s(0));
    assert_eq!(lo.record().state(), State::Confirmed);
}

/// R6, second half, and R8 of the datagram pass, and R4 of the second
/// handshake pass: a session datagram carries one more than the highest
/// sealed counter the sender has opened, taken from the pair's own state,
/// and only once that state is stored. The caller supplies no number. While
/// an open is not stored no new session datagram is encrypted at all:
/// neither with the raised `ack`, which a restart could take back, nor with
/// the old one, which is no longer the `ack` of spec 03.
#[test]
fn r4_no_session_datagram_while_an_open_is_not_stored() {
    let (mut lo, mut hi) = pairs();
    // lo's message 1 is at sealed counter 0; a sealed datagram follows at
    // counter 1 and is kept back until the session exists.
    let m1 = initiate(&mut lo, s(0));
    let kept_back = sealed(&mut lo, b"sealed during the handshake", s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    completes(&mut lo, &m2, s(0));
    let first = session_ack(&mut lo, s(0)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(0))));
    assert!(flows(&mut hi, &mut lo, s(0)));
    assert_eq!(lo.acknowledged(), 1, "hi has stored the open of counter 0 only");

    // hi opens counter 1. Its state is not stored yet.
    let Receipt::Opened(opened) = hi.receive(&kept_back, s(1)) else { panic!("did not open") };
    assert!(hi.needs_store());
    // While the datagram is undelivered nothing is sent.
    assert_eq!(hi.send(b"x", 0, s(1), false).unwrap_err(), SendError::Undelivered);
    // Its content given up, the open is still not stored: session data is
    // refused, however often it is offered, and the session is untouched.
    drop(opened);
    let session = current(&hi);
    for _ in 0..3 {
        assert_eq!(hi.send(b"x", 0, s(1), false).unwrap_err(), SendError::StoreFirst);
    }
    assert_eq!(current(&hi), session);
    assert!(hi.needs_store());
    assert_eq!(lo.acknowledged(), 1);
    // Once the state is stored the datagram goes out, and says 2.
    store(&mut hi);
    assert!(flows(&mut hi, &mut lo, s(1)));
    assert_eq!(lo.acknowledged(), 2);

    // The same for a session acknowledgement that is owed.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let kept_back = sealed(&mut lo, b"sealed during the handshake", s(0));
    let m2 = answer(&mut hi, &m1, s(0));
    completes(&mut lo, &m2, s(0));
    for _ in 0..W / 8 {
        assert!(flows(&mut lo, &mut hi, s(0)));
    }
    let Receipt::Opened(opened) = hi.receive(&kept_back, s(1)) else { panic!("did not open") };
    assert!(hi.acknowledge(0, s(1)).unwrap().is_none(), "undelivered: the content comes before the debt");
    drop(opened);
    for _ in 0..3 {
        assert_eq!(hi.acknowledge(0, s(1)).unwrap_err(), SendError::StoreFirst);
    }
    store(&mut hi);
    let ack = session_ack(&mut hi, s(1)).expect("owed at a debt of W / 8, and now stored");
    assert!(is_nothing(deliver(&mut lo, &ack, s(1))));
    assert_eq!(lo.acknowledged(), 2);
    assert!(hi.acknowledge(0, s(1)).unwrap().is_none());
}

// ---------------------------------------------------------------------
// Second handshake QA pass.

/// lo holds a current session C and a previous session P, hi holds C as
/// its current one, and lo has sent 9 datagrams in C since it last opened
/// one in it. Returns `(lo, hi, on_p, ack)`: a datagram hi sent in P before
/// it promoted C, and the bare acknowledgement of C that hi owes, whose
/// `ack` does not raise lo's `a`.
fn a_current_and_a_previous_session() -> (Pair, Pair, Vec<u8>, Vec<u8>) {
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    let m1 = initiate(&mut lo, s(1));
    let m2 = answer(&mut hi, &m1, s(1));
    completes(&mut lo, &m2, s(1));
    let on_p = in_session(&mut hi, b"on the previous session", s(1));
    let first = session_ack(&mut lo, s(1)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &first, s(1))));
    for _ in 0..W / 8 {
        assert!(flows(&mut lo, &mut hi, s(1)));
    }
    let ack = session_ack(&mut hi, s(1)).expect("owed at a debt of W / 8");
    assert!(current(&lo).is_some() && previous(&lo).is_some());
    (lo, hi, on_p, ack)
}

/// R1. Everything a datagram does by opening is done by `receive`: here
/// the run restart and the erasing of the previous session. Whether the
/// `Opened` is then delivered at once, delivered late or dropped changes
/// none of it, and until it is one or the other the pair seals, sends and
/// opens nothing else. The reviewer's sequence: a run of 63, a bare
/// acknowledgement of the current session received, a send before the
/// delivery.
#[test]
fn r1_the_run_restarts_and_the_previous_session_goes_when_the_datagram_opens() {
    for dropped in [false, true] {
        let (mut lo, _hi, on_p, ack) = a_current_and_a_previous_session();
        // 9 sent so far; 54 more make a run of 63.
        for _ in 0..W - 1 - (1 + W / 8) {
            let _lost = in_session(&mut lo, b"lost", s(2));
        }
        let [c, p, _] = lo.session_ids_for_tests();
        assert!(c.is_some() && p.is_some(), "a run of 63 keeps the session");
        store(&mut lo);

        let Receipt::Opened(opened) = lo.receive(&ack, s(10)) else { panic!("did not open") };
        assert!(!lo.needs_store(), "its ack raised nothing: no write is needed");
        // Done already: the previous session is erased.
        assert_eq!(lo.session_ids_for_tests(), [c, None, None]);
        // A send before the delivery is refused, so it cannot be the 64th
        // of a run; it changes nothing.
        assert_eq!(lo.send(b"early", 0, s(10), false).unwrap_err(), SendError::Undelivered);
        assert_eq!(lo.initiate(s(10)).unwrap_err(), SendError::Undelivered);
        assert!(lo.acknowledge(0, s(10)).unwrap().is_none());
        assert_eq!(lo.session_ids_for_tests(), [c, None, None]);
        // A packet of the previous session offered now is not looked at...
        assert!(matches!(lo.receive(&on_p, s(10)), Receipt::Undelivered));
        if dropped {
            drop(opened);
        } else {
            assert!(matches!(lo.deliver(opened, s(10)), Ok(Delivered::Nothing)));
        }
        // ...and afterwards it does not open: that session was erased when
        // the datagram of the current one opened.
        assert!(matches!(lo.receive(&on_p, s(10)), Receipt::Dropped));
        assert_eq!(lo.session_ids_for_tests(), [c, None, None], "dropped: {dropped}");

        // The run restarted when the datagram opened: the session takes
        // W - 1 more datagrams, and the W-th in a row ends it.
        for i in 0..W - 1 {
            let _lost = in_session(&mut lo, b"lost", s(10));
            assert_eq!(current(&lo), c, "datagram {i}, dropped: {dropped}");
        }
        let _lost = in_session(&mut lo, b"the W-th", s(10));
        assert!(!lo.has_session());
    }
}

/// R1. A datagram of the pending session promotes it when it opens. The
/// responder cannot send message 2 again afterwards, or have the response
/// replaced unpromoted, whatever it does with the `Opened`.
#[test]
fn r1_a_pending_response_is_promoted_when_its_datagram_opens() {
    for dropped in [false, true] {
        let (mut lo, mut hi) = pairs();
        establish(&mut hi, &mut lo, s(0));
        let old = current(&hi);
        let m1 = initiate(&mut lo, s(1));
        let m2 = answer(&mut hi, &m1, s(1));
        assert_eq!(hi.resend(s(1)).as_deref(), Some(&m2[..]));
        let on_old = in_session(&mut lo, b"sent before, in the session hi will erase", s(1));
        completes(&mut lo, &m2, s(1));
        let new = pending(&hi);
        assert_eq!(hi.session_ids_for_tests(), [old, None, new]);
        assert!(previous(&lo).is_some());
        // lo's first datagram in the new session raises hi's `a`.
        let first = session_ack(&mut lo, s(1)).unwrap();
        let Receipt::Opened(opened) = hi.receive(&first, s(2)) else { panic!("did not open") };
        assert!(hi.needs_store());
        // Promoted, by the open: the old current session is erased and
        // message 2 with it.
        assert_eq!((hi.session_ids_for_tests(), hi.unfinished()), ([new, None, None], None));
        assert!(hi.resend(s(2)).is_none());
        let opened = hi.deliver(opened, s(2)).expect_err("the raised a is not stored yet");
        assert!(hi.resend(s(2)).is_none());
        if dropped {
            drop(opened);
        } else {
            store(&mut hi);
            assert!(matches!(hi.deliver(opened, s(2)), Ok(Delivered::Nothing)));
        }
        assert!(hi.resend(s(2)).is_none(), "no retry of message 2 after promotion");
        assert!(matches!(hi.receive(&on_old, s(2)), Receipt::Dropped), "the old session is erased");
        assert_eq!(hi.session_ids_for_tests(), [new, None, None]);
        // The session it sends on is the promoted one, once it has stored.
        store(&mut hi);
        assert!(flows(&mut hi, &mut lo, s(2)) && flows(&mut lo, &mut hi, s(2)));
        assert_eq!(previous(&lo), None);
        // A later message 1 finds no unpromoted response to replace.
        let m1 = initiate(&mut lo, s(3));
        let _m2 = answer(&mut hi, &m1, s(3));
        assert_eq!(current(&hi), new);
        assert!(pending(&hi).is_some() && pending(&hi) != new);
    }
}

/// R1. The session debt is counted when the datagram opens, and tested
/// only after its content has been delivered or dropped.
#[test]
fn r1_the_session_debt_is_counted_when_the_datagram_opens() {
    for dropped in [false, true] {
        let (mut lo, mut hi) = pairs();
        establish(&mut lo, &mut hi, s(0));
        for _ in 0..W / 8 - 1 {
            assert!(flows(&mut lo, &mut hi, s(1)));
            assert!(hi.acknowledge(0, s(1)).unwrap().is_none());
        }
        let eighth = in_session(&mut lo, b"the eighth", s(1));
        let Receipt::Opened(opened) = hi.receive(&eighth, s(1)) else { panic!("did not open") };
        // The content comes before the debt, and before any send.
        assert!(hi.acknowledge(0, s(1)).unwrap().is_none());
        assert_eq!(hi.send(b"early", 0, s(1), false).unwrap_err(), SendError::Undelivered);
        if dropped {
            drop(opened);
        } else {
            assert_eq!(data_of(Some(hi.deliver(opened, s(1)).unwrap())), b"the eighth");
        }
        // The debt is 8 either way, so an acknowledgement is owed.
        assert_eq!(session_ack(&mut hi, s(1)).map(|ack| ack.len()), Some(139), "dropped: {dropped}");
        assert!(hi.acknowledge(0, s(1)).unwrap().is_none());

        // And a new datagram sent after the delivery clears it: none owed.
        for _ in 0..W / 8 - 1 {
            assert!(flows(&mut lo, &mut hi, s(1)));
        }
        let eighth = in_session(&mut lo, b"the eighth", s(1));
        let Receipt::Opened(opened) = hi.receive(&eighth, s(1)) else { panic!("did not open") };
        assert_eq!(data_of(Some(hi.deliver(opened, s(1)).unwrap())), b"the eighth");
        let _sent = in_session(&mut hi, b"carries the acknowledgement", s(1));
        assert!(hi.acknowledge(0, s(1)).unwrap().is_none());
    }
}

/// R1, for a handshake message in a sealed datagram: processing it is
/// acting on the content, which waits for the write, and nothing else is
/// sealed or opened in between. A dropped `Opened` leaves the message
/// unprocessed, as a restart after the write would, and the datagram is
/// still consumed and acknowledged.
#[test]
fn r1_a_handshake_message_waits_for_the_write_and_nothing_overtakes_it() {
    // Message 1.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let other = sealed(&mut lo, b"a later datagram", s(0));
    let Receipt::Opened(opened) = hi.receive(&m1, s(0)) else { panic!("did not open") };
    assert_eq!((hi.unfinished(), hi.answered(), hi.next_counter()), (None, None, 0), "not answered before the write");
    assert_eq!(hi.sealed_debt(), 1, "counted in the receive commit");
    assert!(matches!(hi.receive(&other, s(0)), Receipt::Undelivered));
    assert_eq!(hi.initiate(s(0)).unwrap_err(), SendError::Undelivered);
    assert_eq!(hi.send(b"x", 0, s(0), false).unwrap_err(), SendError::Undelivered);
    assert_eq!(hi.next_counter(), 0);
    // Time still passes.
    hi.tick(s(1));
    let opened = hi.deliver(opened, s(1)).expect_err("the open is not stored yet");
    store(&mut hi);
    let Delivered::Reply(pending) = hi.deliver(opened, s(1)).unwrap() else { panic!("message 1 was not answered") };
    let m2 = release(&mut hi, pending);
    assert_eq!((hi.unfinished(), hi.answered(), hi.next_counter()), (Some(Handshake::PendingResponse), Some(0), 1));
    assert_eq!(data_of(deliver(&mut hi, &other, s(1))), b"a later datagram");

    // Message 2.
    let Receipt::Opened(opened) = lo.receive(&m2, s(1)) else { panic!("did not open") };
    assert_eq!((lo.unfinished(), lo.has_session()), (Some(Handshake::PendingInitiation), false));
    assert!(lo.resend(s(1)).is_none(), "nothing is sent while a datagram is undelivered");
    assert_eq!(lo.send(b"x", 0, s(1), true).unwrap_err(), SendError::Undelivered);
    store(&mut lo);
    assert!(matches!(lo.deliver(opened, s(1)), Ok(Delivered::Completed)));
    assert!(lo.has_session());

    // A dropped message 1 is consumed and counted, and never answered.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, s(0));
    let Receipt::Opened(opened) = hi.receive(&m1, s(0)) else { panic!("did not open") };
    drop(opened);
    assert_eq!((hi.unfinished(), hi.answered(), hi.sealed_debt()), (None, None, 1));
    assert!(matches!(hi.receive(&m1, s(0)), Receipt::Dropped), "its tag is consumed");
    assert_eq!(hi.record().state(), State::Confirmed);
    // The pair works on: its own initiation starts.
    let _own = initiate(&mut hi, s(0));
}

/// R6. A timer may start anywhere. Readings are kept as they are given and
/// subtracted first, so a first reading at or beyond the largest number of
/// milliseconds still times an initiation out, ages a session and lets a
/// closed gate accrue time.
#[test]
fn r6_timer_readings_at_and_beyond_the_largest_number_of_milliseconds() {
    let origins = [
        Duration::from_millis(u64::MAX),
        Duration::from_millis(u64::MAX) + Duration::from_nanos(999_999),
        Duration::from_millis(u64::MAX) + HOUR * 1_000_000,
        Duration::MAX - HOUR * 10,
    ];
    for origin in origins {
        let at = |after: Duration| origin + after;
        // An initiation started there times out, and the gate it closes
        // accrues time and lets the next attempt through.
        let (mut lo, _hi) = pairs();
        let _lost = initiate(&mut lo, at(Duration::ZERO));
        lo.tick(at(TIMEOUT - MS));
        assert_eq!((lo.unfinished(), lo.gate()), (Some(Handshake::PendingInitiation), GateState::Pending));
        lo.tick(at(TIMEOUT));
        assert_eq!((lo.unfinished(), lo.gate()), (None, GateState::Closed), "origin {origin:?}");
        lo.tick(at(TIMEOUT + Duration::from_secs(7)));
        assert_eq!(lo.gate_elapsed(), Duration::from_secs(7));
        assert!(lo.needs_store(), "a tenth of the first wait has passed");
        // Elapsed time survives a restart whose timer starts elsewhere.
        restart(&mut lo, s(0));
        assert_eq!(lo.gate_elapsed(), Duration::from_secs(7));
        restart(&mut lo, at(TIMEOUT + Duration::from_secs(7)));
        assert_eq!(lo.initiate(at(TIMEOUT + FIRST_WAIT - MS)).unwrap_err(), SendError::GateClosed);
        let _second = initiate(&mut lo, at(TIMEOUT + FIRST_WAIT));
        assert_eq!((lo.marker(), lo.gate_wait()), (Some(1), FIRST_WAIT * 2));

        // A session, a previous session and a pending response made there
        // are each gone an hour later, and not before.
        let (mut lo, mut hi) = pairs();
        establish(&mut lo, &mut hi, at(Duration::ZERO));
        let m1 = initiate(&mut lo, at(MS * 500));
        let m2 = answer(&mut hi, &m1, at(MS * 500));
        completes(&mut lo, &m2, at(MS * 500));
        let [new, old, _] = lo.session_ids_for_tests();
        let [hi_current, _, hi_pending] = hi.session_ids_for_tests();
        assert!(new.is_some() && old.is_some() && hi_current.is_some() && hi_pending.is_some());
        lo.tick(at(HOUR - MS));
        hi.tick(at(HOUR - MS));
        assert_eq!((lo.session_ids_for_tests(), hi.session_ids_for_tests()), ([new, old, None], [hi_current, None, hi_pending]));
        lo.tick(at(HOUR));
        hi.tick(at(HOUR));
        assert_eq!((lo.session_ids_for_tests(), hi.session_ids_for_tests()), ([new, None, None], [None, None, hi_pending]));
        lo.tick(at(HOUR + MS * 499));
        hi.tick(at(HOUR + MS * 499));
        assert_eq!((current(&lo), pending(&hi)), (new, hi_pending));
        lo.tick(at(HOUR + MS * 500));
        hi.tick(at(HOUR + MS * 500));
        assert_eq!((lo.session_ids_for_tests(), hi.session_ids_for_tests()), ([None; 3], [None; 3]), "origin {origin:?}");
    }

    // The largest reading there is does no harm, at any point.
    let (mut lo, mut hi) = pairs();
    let m1 = initiate(&mut lo, Duration::MAX - TIMEOUT);
    let _m2 = answer(&mut hi, &m1, Duration::MAX);
    lo.tick(Duration::MAX);
    assert_eq!((lo.unfinished(), lo.gate(), lo.gate_elapsed()), (None, GateState::Closed, Duration::ZERO));
    hi.tick(Duration::MAX);
    assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse));
    assert!(Pair::from_bytes(&store(&mut lo), Duration::MAX).is_some());
    // A reading lower than an earlier one is treated as equal to it.
    lo.tick(Duration::ZERO);
    assert_eq!(lo.initiate(Duration::ZERO).unwrap_err(), SendError::GateClosed);
}

/// R7. The first gate wait is at least 10 milliseconds, so a tenth of it,
/// the interval at which elapsed time must be written, is at least the
/// millisecond in which elapsed time is stored. At that smallest wait, and
/// with the timer read every 100 microseconds, a write is asked for at
/// every whole millisecond: no fraction of one is lost between readings.
#[test]
fn r7_the_smallest_first_gate_wait_keeps_the_write_cadence() {
    assert!(Config::new(MS, MS).is_none());
    assert!(Config::new(MS, MS * 9).is_none());
    assert!(Config::new(MS, MS * 10 - Duration::from_nanos(1)).is_none());
    assert!(Config::new(MS * 5, MS * 5).is_none(), "at least the timeout is not enough");
    let smallest = Config::new(MS, MS * 10).expect("a first gate wait of 10 ms");
    assert_eq!((smallest.initiation_timeout(), smallest.first_gate_wait()), (MS, MS * 10));

    let (mut lo, _hi) = pairs_with(smallest);
    let _lost = initiate(&mut lo, s(0));
    lo.tick(s(0) + MS);
    assert_eq!(lo.gate(), GateState::Closed);
    let mut written = store(&mut lo);
    let closed_at = s(0) + MS;
    let reading = Duration::from_micros(100);
    for i in 1..=300u32 {
        lo.tick(closed_at + reading * i);
        if i % 10 == 0 {
            assert!(lo.needs_store(), "at {} ms", i / 10);
            assert_eq!(lo.gate_elapsed(), MS * (i / 10));
            written = store(&mut lo);
        } else {
            assert!(!lo.needs_store(), "at {} us", i * 100);
        }
        // A restart never loses a tenth of the first wait.
        let restored = Pair::from_bytes(&written, s(0)).unwrap();
        assert_eq!(restored.gate_elapsed(), MS * (i / 10));
    }
    // The gate lets the next attempt through when the wait has run.
    let (mut lo, _hi) = pairs_with(smallest);
    let _lost = initiate(&mut lo, s(0));
    let mut now = s(0);
    while now < closed_at + MS * 10 - reading {
        now += reading;
        assert_eq!(lo.initiate(now).unwrap_err(), if now < closed_at { SendError::UnfinishedHandshake } else { SendError::GateClosed });
    }
    assert!(lo.initiate(now + reading).is_ok());
}

// ---------------------------------------------------------------------
// Confirmation round of the second QA pass: S1 and S4. S2 and S3 are unit
// tests of `src/handshake.rs`, beside the other restore conditions.

/// S1. While the gate is closed, elapsed time is marked for storing at
/// fixed checkpoints one tenth of the first gate wait apart, counted from
/// the closure, and a call between two checkpoints does not move the next
/// one. The reviewer's example: a 100 ms first wait and calls at 9, 18, 27
/// and 36 ms. Before the fix the writes were at 18 and 36 ms.
#[test]
fn s1_elapsed_gate_time_is_stored_at_fixed_checkpoints() {
    let config = Config::new(MS * 50, MS * 100).unwrap();
    let closed_pair = || {
        let (mut lo, _hi) = pairs_with(config);
        let _lost = initiate(&mut lo, s(0));
        let closed_at = s(0) + MS * 50;
        lo.tick(closed_at);
        assert_eq!(lo.gate(), GateState::Closed);
        store(&mut lo);
        (lo, closed_at)
    };

    let (mut lo, closed_at) = closed_pair();
    assert_eq!(lo.next_timer(), Some(closed_at + MS * 10), "the first checkpoint");
    let mut writes = Vec::new();
    for ms in [9u32, 18, 27, 36] {
        lo.tick(closed_at + MS * ms);
        if lo.needs_store() {
            let written = store(&mut lo);
            writes.push(ms);
            // What is written is the elapsed time at the call, and a
            // restart continues from it.
            assert_eq!(Pair::from_bytes(&written, s(0)).unwrap().gate_elapsed(), MS * ms);
        }
    }
    assert_eq!(writes, [18, 27, 36], "one write for each checkpoint passed: 10, 20 and 30 ms");
    assert!(writes.windows(2).all(|w| w[1] - w[0] <= 10));
    assert_eq!(lo.next_timer(), Some(closed_at + MS * 40), "the next checkpoint is still at 40 ms");

    // A caller that calls at every reading `next_timer` gives writes at
    // every checkpoint exactly, whatever other calls come in between.
    let (mut lo, closed_at) = closed_pair();
    let mut writes = Vec::new();
    let mut extra = closed_at;
    while writes.len() < 10 {
        let due = lo.next_timer().unwrap();
        // Calls between checkpoints, at an awkward spacing.
        while extra + MS * 3 < due {
            extra += MS * 3;
            lo.tick(extra);
            assert!(!lo.needs_store(), "no checkpoint has passed at {:?}", extra - closed_at);
        }
        lo.tick(due);
        assert!(lo.needs_store(), "a checkpoint at {:?}", due - closed_at);
        store(&mut lo);
        writes.push(due - closed_at);
    }
    let expected: Vec<Duration> = (1..=10).map(|i| MS * 10 * i).collect();
    assert_eq!(writes, expected);
    // The tenth checkpoint is where the wait has run in full.
    assert!(lo.initiate(closed_at + MS * 100).is_ok());

    // After a restart the checkpoints are counted from the restore.
    let (mut lo, closed_at) = closed_pair();
    lo.tick(closed_at + MS * 14);
    let written = store(&mut lo);
    let mut lo = Pair::from_bytes(&written, s(500)).unwrap();
    assert_eq!((lo.gate(), lo.gate_elapsed()), (GateState::Closed, MS * 14));
    assert_eq!(lo.next_timer(), Some(s(500) + MS * 10));
    lo.tick(s(500) + MS * 9);
    assert!(!lo.needs_store());
    lo.tick(s(500) + MS * 10);
    assert!(lo.needs_store());
    assert_eq!(lo.gate_elapsed(), MS * 24);
}

/// S4. Spec 03, plaintext step 5: types `0x04` and `0x05` in a session
/// datagram are delivered to spec 04, whatever their length; in a sealed
/// datagram they are ignored. Either way the datagram is well formed and
/// counts toward its debt.
#[test]
fn s4_path_types_in_a_session_datagram_are_handed_over() {
    let (mut lo, mut hi) = pairs();
    establish(&mut lo, &mut hi, s(0));
    let cases: [(u8, &[u8]); 8] = [
        (0x04, &[7; 8]),
        (0x04, b"x"),
        (0x04, b""),
        (0x04, &[1; 300]),
        (0x05, &[9; 8]),
        (0x05, &[9; 16]),
        (0x05, b""),
        (0x05, &[3; 9]),
    ];
    for (i, (typ, content)) in cases.into_iter().enumerate() {
        assert!(!hi.owes_session_acknowledgement(), "before datagram {i}");
        let packet = lo.session_type_for_tests(typ, content, s(1)).unwrap();
        match deliver(&mut hi, &packet, s(1)) {
            Some(Delivered::Path { typ: got, content: carried }) => {
                assert_eq!((got, &carried[..]), (typ, content), "datagram {i}");
            }
            other => panic!("expected the path content, got {other:?}"),
        }
    }
    // Eight well-formed datagrams of the current session: a session debt
    // of W / 8.
    assert!(hi.owes_session_acknowledgement());
    assert!(session_ack(&mut hi, s(1)).is_some());

    // The content waits for the write like any other content.
    let packet = lo.session_type_for_tests(0x04, &[7; 8], s(1)).unwrap();
    assert!(matches!(deliver(&mut hi, &packet, s(1)), Some(Delivered::Path { typ: 0x04, .. })));

    // A reserved type in a session datagram is still ignored.
    let packet = lo.session_type_for_tests(0x7f, b"abc", s(1)).unwrap();
    assert!(is_nothing(deliver(&mut hi, &packet, s(1))));

    // In a sealed datagram both types are ignored, and counted.
    for typ in [0x04u8, 0x05] {
        let pending = lo.seal_type_for_tests(typ, &[7; 8]).unwrap();
        let packet = release(&mut lo, pending);
        let debt = hi.sealed_debt();
        assert!(is_nothing(deliver(&mut hi, &packet, s(1))), "type {typ:#04x} in a sealed datagram");
        assert_eq!(hi.sealed_debt(), debt + 1);
    }
}
