//! Spec 03 (datagram and wire tags) checks, through the public API and the
//! two test-only constructors of a bare `SealedState`: outside tests a
//! sealed state exists only inside a `Pair`. Each test names the check in
//! `spec/03-datagram.md` it covers.

use mdp::datagram::{
    Content, HANDSHAKE_LEN, MAX_CONTENT, MAX_PACKET, MIN_PACKET, Outgoing, PendingSeal, Received,
    SealError, SealedState, SessionRecv, SessionSend, W,
};
use mdp::pairing::Ceremony;

const HALF: u64 = W / 2;

/// Two freshly paired endpoints' sealed states.
fn pair() -> (SealedState, SealedState) {
    let mut a = Ceremony::start_v1(0, b"").unwrap();
    let mut b = Ceremony::start_v1(0, b"").unwrap();
    let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
    let mut ra = a.complete(&pb).unwrap();
    let mut rb = b.complete(&pa).unwrap();
    (SealedState::from_pair_for_tests(&mut ra).unwrap(), SealedState::from_pair_for_tests(&mut rb).unwrap())
}

/// Takes a snapshot of the state, as a caller would before storing it, and
/// releases `pending` with it.
fn release(s: &SealedState, pending: PendingSeal) -> Vec<u8> {
    pending.persisted(&s.to_bytes()).unwrap()
}

fn data(s: &mut SealedState, content: &[u8]) -> Vec<u8> {
    s_pad(s, content, 0)
}

fn hs1(s: &mut SealedState, message: &[u8; HANDSHAKE_LEN]) -> Vec<u8> {
    let pending = s.seal(Outgoing::Handshake1(message), 0).unwrap();
    release(s, pending)
}

fn bare(s: &mut SealedState) -> Vec<u8> {
    let pending = s.seal_acknowledgement(0).unwrap();
    release(s, pending)
}

fn open(s: &mut SealedState, packet: &[u8]) -> Option<Content> {
    match s.open(packet) {
        Received::Opened(c) => Some(c.persisted(&s.to_bytes()).unwrap()),
        Received::Dropped => None,
    }
}

/// The content of an application-data datagram.
fn dat(content: &[u8]) -> Content {
    Content::Data(content.to_vec().into())
}

/// Seals `count` data datagrams without delivering them.
fn burst(s: &mut SealedState, count: u64) -> Vec<Vec<u8>> {
    (0..count).map(|i| data(s, &i.to_be_bytes())).collect()
}

#[test]
fn check_01_sealed_datagram_opens_with_no_handshake() {
    let (mut a, mut b) = pair();
    let packet = s_pad(&mut a, b"waiting datagram", 11);
    assert_eq!(open(&mut b, &packet), Some(dat(b"waiting datagram")));
    // The roots can be taken only once.
    let mut c = Ceremony::start_v1(0, b"").unwrap();
    let d = Ceremony::start_v1(0, b"").unwrap();
    let mut rc = c.complete(d.payload().unwrap()).unwrap();
    assert!(SealedState::from_pair_for_tests(&mut rc).is_some());
    assert!(SealedState::from_pair_for_tests(&mut rc).is_none());
}

fn s_pad(s: &mut SealedState, content: &[u8], pad: usize) -> Vec<u8> {
    let pending = s.seal(Outgoing::Data(content), pad).unwrap();
    release(s, pending)
}

/// QA finding Q1: a result is released only by a snapshot of the same
/// state taken after the change that produced it.
#[test]
fn a_result_needs_a_snapshot_taken_after_its_change() {
    let (mut a, mut b) = pair();
    let early = a.to_bytes();
    let pending = a.seal(Outgoing::Data(b"x"), 0).unwrap();
    let pending = pending.persisted(&early).expect_err("bytes taken before the seal");
    let pending = pending.persisted(&b.to_bytes()).expect_err("another pair's state");
    let restored = SealedState::from_bytes_for_tests(&a.to_bytes()).unwrap();
    let pending = pending.persisted(&restored.to_bytes()).expect_err("a restored copy is another state");
    let packet = pending.persisted(&a.to_bytes()).unwrap();

    // One later snapshot releases every earlier result.
    let first = a.seal(Outgoing::Data(b"1"), 0).unwrap();
    let second = a.seal(Outgoing::Data(b"2"), 0).unwrap();
    let stored = a.to_bytes();
    first.persisted(&stored).unwrap();
    second.persisted(&stored).unwrap();

    // The same on the receiving side.
    let early = b.to_bytes();
    let Received::Opened(content) = b.open(&packet) else { panic!("did not open") };
    let content = content.persisted(&early).expect_err("bytes taken before the open");
    assert_eq!(content.persisted(&b.to_bytes()).unwrap(), dat(b"x"));

    // An acknowledgement that raises `a` makes earlier snapshots stale too.
    let pending = a.seal(Outgoing::Data(b"3"), 0).unwrap();
    let early = a.to_bytes();
    assert!(a.apply_ack_for_tests(1));
    let later = a.seal(Outgoing::Data(b"4"), 0).unwrap();
    pending.persisted(&early).unwrap();
    let _ = later.persisted(&early).expect_err("bytes taken before the second seal");
}

/// QA finding Q10: application data is not printed by `Debug`.
#[test]
fn debug_does_not_print_application_data() {
    assert_eq!(format!("{:?}", dat(b"secret")), "Data(6 bytes)");
    let (mut a, mut b) = pair();
    let packet = data(&mut a, b"secret");
    let shown = format!("{:?}", b.open(&packet));
    assert!(!shown.contains("secret") && !shown.contains("115, 101"), "{shown}");
}

#[test]
fn check_03_unknown_tag_and_bad_lengths_cost_nothing() {
    let (mut a, mut b) = pair();
    let good = data(&mut a, b"x");
    let before = b.aead_attempts();
    assert!(open(&mut b, &[0x5a; 64]).is_none(), "unknown tag");
    assert!(open(&mut b, &good[..MIN_PACKET - 1]).is_none(), "30 bytes");
    let mut long = good.clone();
    long.resize(MAX_PACKET + 1, 0);
    assert!(open(&mut b, &long).is_none(), "1201 bytes");
    assert!(open(&mut b, &[]).is_none());
    assert_eq!(b.aead_attempts(), before, "no AEAD operation");
    assert!(open(&mut b, &good).is_some());
}

#[test]
fn check_04_accepted_once_including_after_restart() {
    let (mut a, mut b) = pair();
    let packet = data(&mut a, b"once");
    assert!(open(&mut b, &packet).is_some());
    assert!(open(&mut b, &packet).is_none());
    let mut restarted = SealedState::from_bytes_for_tests(&b.to_bytes()).unwrap();
    assert!(open(&mut restarted, &packet).is_none());
}

#[test]
fn check_05_any_changed_bit_fails_and_leaves_the_entry() {
    let (mut a, mut b) = pair();
    let packet = s_pad(&mut a, b"integrity", 3);
    for bit in 0..packet.len() * 8 {
        let mut bad = packet.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(open(&mut b, &bad).is_none(), "bit {bit}");
    }
    assert_eq!(b.debt(), 0);
    assert_eq!(open(&mut b, &packet), Some(dat(b"integrity")));
}

#[test]
fn check_06_own_packet_returned_is_dropped() {
    let (mut a, _b) = pair();
    let packet = data(&mut a, b"reflected");
    let before = a.aead_attempts();
    assert!(open(&mut a, &packet).is_none());
    assert_eq!(a.aead_attempts(), before);
}

#[test]
fn check_08_window_order_and_eviction() {
    // Any W consecutive datagrams, in any order, from a fresh window.
    let (mut a, mut b) = pair();
    let mut packets = burst(&mut a, W);
    packets.reverse();
    for p in &packets {
        assert!(open(&mut b, p).is_some());
    }

    // Counter 127 first: 63..=126 stay, 0..=62 are erased for good.
    let (mut a, mut b) = pair();
    let mut packets = burst(&mut a, W);
    // Raise a's credit so it can seal 2W in total: b acknowledges nothing
    // yet, so use handshake-type datagrams, which may use the upper window.
    let hs = [0u8; HANDSHAKE_LEN];
    for _ in W..2 * W {
        packets.push(hs1(&mut a, &hs));
    }
    assert_eq!(packets.len() as u64, 2 * W);
    assert!(open(&mut b, &packets[127]).is_some());
    assert!(b.has_entry(63) && b.has_entry(126));
    assert!(!b.has_entry(62) && !b.has_entry(0));
    assert!(open(&mut b, &packets[0]).is_none(), "counter 0 was erased");
    assert!(open(&mut b, &packets[126]).is_some());
    assert!(!b.has_entry(62), "an erased counter never gets an entry again");
    assert!(open(&mut b, &packets[62]).is_none());
    for (c, packet) in packets.iter().enumerate().take(126).skip(63) {
        assert!(open(&mut b, packet).is_some(), "counter {c}");
    }
}

#[test]
fn check_08_any_w_consecutive_in_any_order() {
    // Runs of W consecutive counters starting at several offsets, each
    // delivered in several shuffled orders with nothing else delivered.
    let hs = [0u8; HANDSHAKE_LEN];
    for offset in [0usize, 1, 31, 64] {
        for seed in 1..=6u64 {
            let (mut a, mut b) = pair();
            let mut packets = burst(&mut a, W);
            for _ in W..2 * W {
                packets.push(hs1(&mut a, &hs));
            }
            let mut order: Vec<usize> = (offset..offset + W as usize).collect();
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            for i in (1..order.len()).rev() {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                order.swap(i, (x >> 33) as usize % (i + 1));
            }
            for c in order {
                assert!(open(&mut b, &packets[c]).is_some(), "offset {offset} seed {seed} counter {c}");
            }
        }
    }
}

// Check 9 is `check_09_used_keys_are_absent_from_stored_state` in
// `src/datagram.rs`: it needs the chain keys, which are not public.

#[test]
fn check_11_restart_never_reuses_a_counter() {
    let (mut a, mut b) = pair();
    // Crash before the write: nothing was encrypted, because encryption
    // waits for the snapshot. The old state gives the same counter out
    // again, and that is the only use of its key.
    let stored = a.to_bytes();
    let unreleased = a.seal(Outgoing::Data(b"lost"), 0).unwrap();
    drop(unreleased);
    let mut a = SealedState::from_bytes_for_tests(&stored).unwrap();
    assert_eq!(a.next_counter(), 0);

    // Crash between the write and the release: the stored state has moved on.
    let pending: PendingSeal = a.seal(Outgoing::Data(b"first"), 0).unwrap();
    let stored = a.to_bytes();
    let first = pending.persisted(&stored).unwrap();
    let mut a = SealedState::from_bytes_for_tests(&stored).unwrap();
    assert_eq!(a.next_counter(), 1);
    let second = data(&mut a, b"second");
    assert_ne!(first[..8], second[..8]);
    assert!(open(&mut b, &first).is_some());
    assert!(open(&mut b, &second).is_some());

    // Receiver crash before its write: the packet is still acceptable.
    let third = data(&mut a, b"third");
    let stored = b.to_bytes();
    let _ = b.open(&third);
    let mut b = SealedState::from_bytes_for_tests(&stored).unwrap();
    assert_eq!(open(&mut b, &third), Some(dat(b"third")));
    // After its write: consumption, `a` and debt are all recorded.
    let stored = b.to_bytes();
    let mut b = SealedState::from_bytes_for_tests(&stored).unwrap();
    assert!(open(&mut b, &third).is_none());
    assert_eq!(b.debt(), 3);
}

#[test]
fn check_11_a_received_ack_is_recorded_with_the_consumption() {
    let (mut a, mut b) = pair();
    for p in burst(&mut a, 5) {
        assert!(open(&mut b, &p).is_some());
    }
    let reply = data(&mut b, b"carries ack 5");
    let before = a.to_bytes();
    let Received::Opened(pending) = a.open(&reply) else { panic!("did not open") };
    let after = a.to_bytes();
    drop(pending);

    // Crash before the write: `a` is still 0 and the packet still opens.
    let mut early = SealedState::from_bytes_for_tests(&before).unwrap();
    assert_eq!(early.acknowledged(), 0);
    assert!(open(&mut early, &reply).is_some());
    assert_eq!(early.acknowledged(), 5);
    // Crash after the write: the consumption, `a` and the debt are all there.
    let mut late = SealedState::from_bytes_for_tests(&after).unwrap();
    assert_eq!(late.acknowledged(), 5);
    assert_eq!(late.debt(), 1);
    assert!(open(&mut late, &reply).is_none());
}

#[test]
fn check_12_one_lost_datagram_does_not_stop_the_direction() {
    let (mut a, mut b) = pair();
    let packets = burst(&mut a, W);
    assert!(!a.can_seal_data());
    for p in &packets[1..] {
        assert!(open(&mut b, p).is_some());
    }
    assert!(b.owes_acknowledgement());
    let ack = bare(&mut b);
    assert_eq!(open(&mut a, &ack), Some(Content::Bare));
    assert_eq!(a.acknowledged(), W);
    assert!(a.can_seal_data());
    assert_eq!(a.next_counter(), W);
    data(&mut a, b"counter 64");
}

#[test]
fn check_13_the_two_limits() {
    let (mut a, mut b) = pair();
    let hs = [0u8; HANDSHAKE_LEN];
    burst(&mut a, W);
    assert_eq!(a.seal(Outgoing::Data(b"x"), 0).unwrap_err(), SealError::NoCredit);
    // No bare acknowledgement below a debt of W/2, at any n.
    assert_eq!(a.seal_acknowledgement(0).unwrap_err(), SealError::NotOwed);
    assert_eq!(b.seal_acknowledgement(0).unwrap_err(), SealError::NotOwed);
    // Give a a debt of exactly W/2: it may then seal one at n = a + W.
    for p in burst(&mut b, HALF) {
        assert!(open(&mut a, &p).is_some());
    }
    assert_eq!(a.debt() as u64, HALF);
    bare(&mut a);
    assert_eq!(a.debt(), 0);
    // Handshake messages may use the upper window, up to a + 2W exactly.
    while a.next_counter() < 2 * W {
        hs1(&mut a, &hs);
    }
    assert_eq!(a.seal(Outgoing::Handshake1(&hs), 0).unwrap_err(), SealError::NoCredit);
    assert!(!a.can_seal_control());

    // A stale ack, and one above the endpoint's own next counter, do not change `a`.
    assert!(!a.apply_ack_for_tests(0));
    assert!(!a.apply_ack_for_tests(2 * W as u32 + 1));
    assert_eq!(a.acknowledged(), 0);
    // A larger ack restores exactly the credit the two limits allow.
    assert!(a.apply_ack_for_tests(W as u32));
    assert!(a.can_seal_control());
    assert!(!a.can_seal_data(), "n = 128 is not below a + W = 128");
    assert!(a.apply_ack_for_tests(W as u32 + 1));
    assert!(a.can_seal_data());
    // A repeated ack changes nothing.
    assert!(!a.apply_ack_for_tests(W as u32 + 1));
    assert_eq!(a.acknowledged(), W + 1);
    // An ack equal to the endpoint's own next counter is valid; one above is not.
    assert_eq!(a.next_counter(), 2 * W);
    assert!(a.apply_ack_for_tests(2 * W as u32));
    assert_eq!(a.acknowledged(), 2 * W);
    assert!(!a.apply_ack_for_tests(2 * W as u32));
    assert!(!a.apply_ack_for_tests(2 * W as u32 + 1));
    assert_eq!(a.acknowledged(), 2 * W);
}

#[test]
fn check_14_both_sides_resume_after_sending_w_while_apart() {
    let (mut a, mut b) = pair();
    let (from_a, from_b) = (burst(&mut a, W), burst(&mut b, W));
    for p in &from_a {
        assert!(open(&mut b, p).is_some());
    }
    for p in &from_b {
        assert!(open(&mut a, p).is_some());
    }
    assert!(!a.can_seal_data() && !b.can_seal_data());
    let (ack_a, ack_b) = (
        bare(&mut a),
        bare(&mut b),
    );
    assert_eq!(open(&mut a, &ack_b), Some(Content::Bare));
    assert_eq!(open(&mut b, &ack_a), Some(Content::Bare));
    assert!(a.can_seal_data() && b.can_seal_data());
}

#[test]
fn check_15_acknowledgement_at_the_32nd_datagram() {
    let (mut a, mut b) = pair();
    for (i, p) in burst(&mut a, HALF).iter().enumerate() {
        assert!(!b.owes_acknowledgement(), "not owed before datagram {i}");
        assert!(open(&mut b, p).is_some());
    }
    assert!(b.owes_acknowledgement());
}

#[test]
fn check_16_an_unheard_endpoint_spends_two_acknowledgements_per_window() {
    // Everything a seals is dropped; b sends four windows of data. A real b
    // could not: with a's acknowledgements lost it stops after one window.
    // Its credit is raised by hand here to show the bound on a.
    let (mut a, mut b) = pair();
    for window in 0..4 {
        b.apply_ack_for_tests(b.next_counter() as u32);
        let mut sealed = 0;
        for p in burst(&mut b, W) {
            assert!(open(&mut a, &p).is_some());
            if a.owes_acknowledgement() {
                bare(&mut a);
                sealed += 1;
            }
        }
        assert_eq!(sealed, 2, "two bare acknowledgements in window {window}");
    }
    assert_eq!(a.next_counter(), 8);
    // With `a` fixed, nothing is ever sealed at or beyond a + 2W.
    let hs = [0u8; HANDSHAKE_LEN];
    while a.seal(Outgoing::Handshake1(&hs), 0).is_ok() {}
    assert_eq!(a.next_counter(), 2 * W);
}

#[test]
fn check_17_bare_acknowledgements_add_no_debt() {
    let (mut a, mut b) = pair();
    for p in burst(&mut a, HALF) {
        open(&mut b, &p);
    }
    let ack = bare(&mut b);
    assert_eq!(open(&mut a, &ack), Some(Content::Bare));
    assert_eq!(a.debt(), 0);
    assert!(!a.owes_acknowledgement());
    // Sealing a new datagram clears the debt; an unchanged resend is only bytes.
    for p in burst(&mut a, 3) {
        open(&mut b, &p);
    }
    assert_eq!(b.debt(), 3);
    data(&mut b, b"new datagram");
    assert_eq!(b.debt(), 0);
}

#[test]
fn check_17_a_resend_and_a_session_datagram_leave_the_sealed_debt() {
    let (mut a, mut b) = pair();
    let first = data(&mut b, b"sealed once");
    for p in burst(&mut a, 3) {
        assert!(open(&mut b, &p).is_some());
    }
    assert_eq!(b.debt(), 3);
    // Session datagrams carry the sealed ack value and touch no sealed state.
    let mut session = SessionSend::for_tests(&[9u8; 32]);
    session.seal_data(b.ack_value(), b"in the session", 0).unwrap();
    session.seal_acknowledgement(b.ack_value(), 0).unwrap();
    // Sending a sealed packet again is sending the same bytes: it calls nothing.
    let resent = first.clone();
    assert_eq!(resent, first);
    assert_eq!(b.debt(), 3);
    assert_eq!(b.next_counter(), 1);
}

#[test]
fn check_19_debt_survives_a_restart_and_is_settled_when_credit_returns() {
    let (mut a, mut b) = pair();
    let hs = [0u8; HANDSHAKE_LEN];
    // b at n = a + 2W: it can seal nothing.
    burst(&mut b, W);
    while b.next_counter() < 2 * W {
        hs1(&mut b, &hs);
    }
    for p in burst(&mut a, HALF) {
        assert!(open(&mut b, &p).is_some());
    }
    assert!(b.owes_acknowledgement());
    assert_eq!(b.seal_acknowledgement(0).unwrap_err(), SealError::NoCredit);
    // Restart: the debt is still owed.
    let mut b = SealedState::from_bytes_for_tests(&b.to_bytes()).unwrap();
    assert!(b.owes_acknowledgement());
    // Credit returns: the acknowledgement is sealed.
    assert!(b.apply_ack_for_tests(1));
    bare(&mut b);
    assert_eq!(b.debt(), 0);
}

#[test]
fn check_21_malformed_and_reserved_datagrams() {
    // Covered at the plaintext level by the unit test `parsing_rules`.
    // Here: an ignored handshake-typed datagram still adds debt and applies ack.
    let (mut a, mut b) = pair();
    let hs = [3u8; HANDSHAKE_LEN];
    let p = hs1(&mut a, &hs);
    assert_eq!(open(&mut b, &p), Some(Content::Handshake1(hs)));
    assert_eq!(b.debt(), 1);
    assert_eq!(b.ack_value(), 1);
}

#[test]
fn check_22_no_packet_over_the_limit() {
    let (mut a, mut b) = pair();
    let full = vec![7u8; MAX_CONTENT];
    let packet = data(&mut a, &full);
    assert_eq!(packet.len(), MAX_PACKET);
    assert_eq!(open(&mut b, &packet), Some(dat(&full)));
    assert_eq!(a.seal(Outgoing::Data(&full), 1).unwrap_err(), SealError::TooLong);
    assert_eq!(a.seal(Outgoing::Data(&vec![0u8; MAX_CONTENT + 1]), 0).unwrap_err(), SealError::TooLong);
    // A refused seal uses no counter.
    assert_eq!(a.next_counter(), 1);
}

#[test]
fn check_23_session_counters_and_window() {
    let (ss_ab, ss_ba) = ([0x11u8; 32], [0x22u8; 32]);
    let mut send = SessionSend::for_tests(&ss_ab);
    let mut recv = SessionRecv::for_tests(&ss_ab);
    let mut wrong = SessionRecv::for_tests(&ss_ba);

    let packets: Vec<Vec<u8>> = (0..200u32).map(|i| send.seal_data(i, &i.to_be_bytes(), 0).unwrap()).collect();
    // Every packet has a different tag: counters rise by one from 0.
    let tags: std::collections::HashSet<&[u8]> = packets.iter().map(|p| &p[..8]).collect();
    assert_eq!(tags.len(), packets.len());

    assert!(matches!(wrong.open(&packets[0]), Received::Dropped), "other direction's keys");
    match recv.open(&packets[0]) {
        Received::Opened(opened) => {
            assert_eq!(opened.ack(), 0);
            assert!(opened.adds_debt() && !opened.malformed());
            assert_eq!(opened.content_for_tests(), Content::Data(0u32.to_be_bytes().to_vec().into()));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(recv.open(&packets[0]), Received::Dropped), "accepted once");
    // Counter 64 is in the window once 0 has opened; 65 is not yet.
    assert!(recv.has_entry(64) && !recv.has_entry(65));
    assert!(matches!(recv.open(&packets[65]), Received::Dropped));
    assert!(matches!(recv.open(&packets[64]), Received::Opened(_)));
    // Jump ahead: the W highest below stay, older ones are gone for good.
    assert!(matches!(recv.open(&packets[128]), Received::Opened(_)));
    // Below 128 the unopened counters are 1..=63 and 65..=127; the 64
    // highest of them are 63 and 65..=127.
    assert!(!recv.has_entry(1) && !recv.has_entry(62));
    assert!(recv.has_entry(63) && recv.has_entry(65) && recv.has_entry(127));
    assert!(matches!(recv.open(&packets[1]), Received::Dropped));
    assert!(matches!(recv.open(&packets[127]), Received::Opened(_)));
    assert!(!recv.has_entry(62), "a discarded counter never returns");

    // Handshake content cannot be sealed in a session, and a bare
    // acknowledgement in a session carries the sealed ack value.
    // Spec 06: a bare acknowledgement carries no optional padding.
    assert_eq!(send.seal_acknowledgement(42, 4).unwrap_err(), SealError::Padding);
    let bare = send.seal_acknowledgement(42, 0).unwrap();
    assert_eq!(bare.len(), 139, "padded to the floor");
    assert!(matches!(recv.open(&bare), Received::Dropped), "counter 200 is beyond the window");
}

#[test]
fn check_23_a_session_direction_stops_after_its_last_counter() {
    let ss = [0x33u8; 32];
    let mut send = SessionSend::for_tests(&ss);
    send.set_counter_for_tests(u64::from(u32::MAX) - 1);
    let second_last = send.seal_data(0, b"a", 0).unwrap();
    let last = send.seal_acknowledgement(0, 0).unwrap();
    assert_ne!(second_last[..8], last[..8]);
    assert_eq!(send.seal_data(0, b"b", 0).unwrap_err(), SealError::Exhausted);
    assert_eq!(send.seal_acknowledgement(0, 0).unwrap_err(), SealError::Exhausted);
}

#[test]
fn check_24_partly_written_state_is_refused() {
    let (mut a, mut b) = pair();
    let old = a.to_bytes();
    assert!(SealedState::from_bytes_for_tests(&old).is_some());
    for cut in [0, 1, 8, 36, old.len() / 2, old.len() - 1] {
        assert!(SealedState::from_bytes_for_tests(&old[..cut]).is_none(), "cut at {cut}");
    }
    let mut extra = old.to_vec();
    extra.push(0);
    assert!(SealedState::from_bytes_for_tests(&extra).is_none());

    // A torn in-place overwrite: same length, new content in the first
    // part and old content in the rest.
    for p in burst(&mut b, 3) {
        assert!(open(&mut a, &p).is_some());
    }
    data(&mut a, b"advance the sender too");
    let new = a.to_bytes();
    assert_eq!(new.len(), old.len());
    for split in [9, 40, 100, new.len() / 2, new.len() - 40] {
        let mut torn = new[..split].to_vec();
        torn.extend_from_slice(&old[split..]);
        assert!(SealedState::from_bytes_for_tests(&torn).is_none(), "torn at {split}");
    }
    // Any single changed bit is refused as well.
    for bit in (0..new.len() * 8).step_by(97) {
        let mut bad = new.to_vec();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(SealedState::from_bytes_for_tests(&bad).is_none(), "bit {bit}");
    }
    assert!(SealedState::from_bytes_for_tests(&new).is_some());
}

#[test]
fn seal_with_absurd_padding_is_refused_without_using_a_counter() {
    let (mut a, _b) = pair();
    assert_eq!(a.seal(Outgoing::Data(b"x"), usize::MAX).unwrap_err(), SealError::TooLong);
    assert_eq!(a.seal(Outgoing::Data(b"x"), usize::MAX - 7).unwrap_err(), SealError::TooLong);
    assert_eq!(a.next_counter(), 0);
}

#[test]
fn check_25_no_label_in_any_packet() {
    let (mut a, _b) = pair();
    let packet = s_pad(&mut a, b"payload", 100);
    let session = SessionSend::for_tests(&[5u8; 32]).seal_data(1, b"payload", 100).unwrap();
    let stored = a.to_bytes();
    for label in ["mdp1", "seal tag", "seal key", "seal next", "seal chain", "session"] {
        for bytes in [&packet[..], &session[..], &stored[..]] {
            assert!(!bytes.windows(label.len()).any(|w| w == label.as_bytes()), "{label}");
        }
    }
}
