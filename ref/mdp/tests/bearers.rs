//! Spec 06 (bearers) checks 7 to 25: the file bearer and padding. Each test
//! names the check in `spec/06-bearers.md` it covers: `check_06_NN_...`.
//! Checks 1 to 6, the UDP rules, are `check_01_...` to `check_06_...` in
//! `tests/udp.rs`.
//!
//! Endpoints run in one process (`tests/common`); the test carries every
//! packet, supplies the time, and seals a packet of a size spec 06 does not
//! make where a check delivers one.
//!
//! # Implementation report for spec 06 (kept here: the report file outside
//! # the repository could not be written)
//!
//! | Check | Test | Status |
//! | --- | --- | --- |
//! | 1 to 6 | `tests/udp.rs`, `check_01_...` to `check_06_...` | pass |
//! | 7 to 16 | `check_06_07_...` to `check_06_16_...` (8, 9 and 15 through the reference reader and writer, `src/file.rs`) | pass |
//! | 17 | `check_06_17_every_packet_is_at_least_139_bytes` | pass |
//! | 18 | `check_06_18_the_floor_and_the_send_limit`; spec 04 checks 21, 22, 24, 26 in `tests/endpoint.rs` | pass |
//! | 19 | `check_06_19_a_message_1_is_139_bytes`; inside a Forward: spec 05 checks 35 and 36 (186 bytes) | pass |
//! | 20 | `check_06_20_a_resent_packet_is_the_same_bytes`, `check_06_20_the_same_bytes_on_every_bearer`; the Deposit's inner bytes in spec 05 check 39 | pass |
//! | 21 | `check_06_21_no_splitting`; the holder's limit is spec 05 check 27 | pass |
//! | 22 | `check_06_22_any_size_opens`, `check_06_22_a_padded_endpoint_cannot_answer_an_unpadded_challenge` | pass |
//! | 23 | `check_06_23_a_pairing_payload_on_a_file` | pass |
//! | 24 | `check_06_24_milestone_3_walked` | pass |
//! | 25 | by review | |
//!
//! The QA 05/06 (pass 1) tests at the end of this file, `qa0506_...`: data
//! with a file and data offered by `send` keep their last credit (the
//! "Writing" claim of check 12), a file read while packets wait is looked
//! at (rule 7, reading 8), an owed acknowledgement as a file uses the upper
//! window. The QA 05/06 second confirmation round's test,
//! `qa0506_c2_v1_...`, comes last.
//!
//! Readings taken where spec 06 left a choice (padding stage):
//!
//! 1. Optional padding that leaves a packet under 139 bytes is absorbed by
//!    the floor: a packet is `max(139, 31 + content + optional)`.
//! 2. Optional padding asked for a type other than data or a Register is
//!    refused (`SealError::Padding`), not silently dropped.
//! 3. `datagram-01.json` stays a format vector with explicit padding (its
//!    Rust test seals the session packet with a test-only unpadded path and
//!    checks the padded size separately); `handshake-01.json`, which pins
//!    what endpoints send, is regenerated padded by an independent
//!    generator, with one data packet carrying optional padding (164 bytes).
//! 4. D2 ("no build has a way to turn the padding off"): the endpoint and
//!    every non-test path always pad. The `_for_tests` unpadded sealers
//!    (behind `test-vectors`) make single packets of sizes spec 06 does not
//!    make, as the checks' header requires; nothing changes what an endpoint
//!    sends.
//! 5. Spec 04 check 21's "separate run" is a fresh handshake whose first
//!    challenge is delivered at once (`06-round2.md`: responder `rx` 278,
//!    `tx` 417 of 834), since padded no second attempt can start.
//! 6. Spec 04 check 8 uses a test-sealed 79-byte message 1 (one 139-byte
//!    message 2 fits, 278 does not) and a test-sealed 31-byte packet
//!    (93 bytes: nothing fits, no attempt starts); padded counterparts are
//!    tested beside them.
//! 7. The file bearer is byte strings (D8-a): `Endpoint::send_file`,
//!    `Endpoint::acknowledgement_file`, `Endpoint::receive_file`. Data with a
//!    file is an offer like any other: it records something to send (for
//!    Seeks), may start a handshake, and the same packet goes to the address
//!    and the holders the sealed datagram would go to. The data is sealed
//!    before the message 1 the offer starts, which uses a counter of its
//!    own and takes none of the data's credit.
//! 8. A file is always looked at, whatever waits: the guard of
//!    [`mdp::endpoint::MAX_WAITING`] applies to packets given to
//!    `Endpoint::receive` (a sender the application does not pace), not to
//!    a file, the application's own input one packet at a time. "Nothing
//!    opened" is said only of a file that does not open (rule 7): a file
//!    that authenticates at the reading it is read is `FileRead::Opened`,
//!    also when what fell due strictly before that reading (done first)
//!    ended the session it opened in; that session's content is then not
//!    acted on.
//! 9. The reference writer never writes over an existing file; the reader
//!    reads at most 1201 bytes and opens the file read-only.

mod common;

use common::*;
use mdp::datagram::{
    self, Content, FLOOR, Outgoing, Received, SealError, SealedState, SessionRecv, SessionSend, TYPE_DATA, TYPE_DELIVER,
    TYPE_DEPOSIT, TYPE_FORWARD, TYPE_MEET, TYPE_PATH_CHALLENGE, TYPE_PATH_RESPONSE, TYPE_REGISTER, TYPE_SEEK,
};
use mdp::endpoint::{FileRead, FileRefusal, Offer, PeerId};
use mdp::handshake::Handshake;
use mdp::pairing::{Ceremony, PairRecord, Side};

const A: usize = 0;
const B: usize = 1;
const PA: PeerId = PeerId(0);
const PB: PeerId = PeerId(1);

/// Two fresh pair records of one pairing, `(lo, hi)`.
fn records() -> (PairRecord, PairRecord) {
    let mut a = Ceremony::start_v1(0, b"").unwrap();
    let mut b = Ceremony::start_v1(0, b"").unwrap();
    let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
    let (ra, rb) = (a.complete(&pb).unwrap(), b.complete(&pa).unwrap());
    if ra.side() == Side::Lo { (ra, rb) } else { (rb, ra) }
}

/// A sealed datagram of `out`, with `pad` bytes of optional padding, from
/// `from`, as the endpoint releases it.
fn sealed(from: &mut SealedState, out: Outgoing<'_>, pad: usize) -> Vec<u8> {
    let pending = from.seal(out, pad).unwrap();
    pending.persisted(&from.to_bytes()).unwrap()
}

/// Opens a sealed packet at `to` and returns its content.
fn open_sealed(to: &mut SealedState, packet: &[u8]) -> Content {
    let Received::Opened(pending) = to.open(packet) else { panic!("did not open") };
    pending.persisted(&to.to_bytes()).unwrap()
}

/// Opens a session packet and returns its content.
fn open_session(recv: &mut SessionRecv, packet: &[u8]) -> Content {
    let Received::Opened(opened) = recv.open(packet) else { panic!("did not open") };
    opened.content_for_tests()
}

// =====================================================================
// Padding

/// Check 17: every packet an endpoint makes, other than a Deliver, is at
/// least 139 bytes; the fixed-format messages are exactly 139 with no
/// optional padding; every padding byte is zero and inside the AEAD.
#[test]
fn check_06_17_every_packet_is_at_least_139_bytes() {
    // Session datagrams of every fixed-format type, each opened by the
    // receiving half: a padding byte that is not zero would make the
    // datagram malformed (spec 03), so each opening as its own type shows
    // the padding is zeros, and the packet is the tag, the AEAD output and
    // nothing else.
    let ss = [0x5au8; 32];
    let (mut send, mut recv) = (SessionSend::for_tests(&ss), SessionRecv::for_tests(&ss));
    let ipv4 = v4(1, 4001).entry();
    let ipv6 = v6(1).entry();
    let nonce = [9u8; 8];
    let mut fixed: Vec<(&str, u8, Vec<u8>)> = vec![
        ("path challenge", TYPE_PATH_CHALLENGE, nonce.to_vec()),
        ("path response, empty observed", TYPE_PATH_RESPONSE, nonce.to_vec()),
        ("path response, IPv4 observed", TYPE_PATH_RESPONSE, [&nonce[..], &ipv4].concat()),
        ("path response, IPv6 observed", TYPE_PATH_RESPONSE, [&nonce[..], &ipv6].concat()),
        ("Seek", TYPE_SEEK, vec![7; 16]),
        ("Meet, IPv4", TYPE_MEET, [&[7u8; 16][..], &ipv4].concat()),
        ("Meet, IPv6", TYPE_MEET, [&[7u8; 16][..], &ipv6].concat()),
        ("Register of 1 tag", TYPE_REGISTER, vec![7; 16]),
        ("Register of 6 tags", TYPE_REGISTER, vec![7; 96]),
        ("application data of 0 bytes", TYPE_DATA, vec![]),
        ("application data of 108 bytes", TYPE_DATA, vec![1; 108]),
    ];
    for (what, typ, content) in fixed.drain(..) {
        let packet = send.seal_type_for_tests(typ, 0, &content).unwrap();
        assert_eq!(packet.len(), 139, "{what}");
        let opened = open_session(&mut recv, &packet);
        assert!(!matches!(opened, Content::Malformed), "{what}: zero padding");
    }
    let bare = send.seal_acknowledgement(0, 0).unwrap();
    assert_eq!(bare.len(), 139, "bare acknowledgement");
    assert_eq!(open_session(&mut recv, &bare), Content::Bare);
    // With no optional padding, a Register of 7 tags and data of 109 bytes
    // carry none: 143 and 140.
    for (what, typ, content, size) in [("Register of 7 tags", TYPE_REGISTER, vec![7; 112], 143), ("data of 109 bytes", TYPE_DATA, vec![1; 109], 140)] {
        let packet = send.seal_type_for_tests(typ, 0, &content).unwrap();
        assert_eq!(packet.len(), size, "{what}");
        assert!(!matches!(open_session(&mut recv, &packet), Content::Malformed));
    }
    // A Forward and a Deposit are `max(139, inner + 47)`: 186 for an inner
    // packet of 139. A Deliver is `inner + 31`, never padded.
    for typ in [TYPE_FORWARD, TYPE_DEPOSIT] {
        let packet = send.seal_type_for_tests(typ, 0, &[[7u8; 16].to_vec(), vec![3; 139]].concat()).unwrap();
        assert_eq!(packet.len(), 186);
        assert_eq!(datagram::packet_len(typ, 16 + 31, 0), Ok(139), "inner + 47 = 78, padded to 139");
    }
    for inner in [31usize, 62, 139, 1153] {
        let packet = send.seal_type_for_tests(TYPE_DELIVER, 0, &vec![3; inner]).unwrap();
        assert_eq!(packet.len(), inner + 31, "a Deliver of an inner packet of {inner}");
    }

    // Sealed datagrams: each introduction message, with hints of 0 and of
    // 64 bytes, and application data.
    let (mut lo, mut hi) = records();
    let (mut lo, mut hi) = (SealedState::from_pair_for_tests(&mut lo).unwrap(), SealedState::from_pair_for_tests(&mut hi).unwrap());
    let introduction = [
        ("offer to the first", 0x10, 8usize),
        ("offer to the second", 0x10, 40),
        ("commit", 0x11, 40),
        ("payload up, no hints", 0x12, 8 + 36),
        ("payload up, 64 bytes of hints", 0x12, 8 + 100),
        ("payload down, no hints", 0x13, 8 + 36),
        ("payload down, 64 bytes of hints", 0x13, 8 + 100),
    ];
    for (what, typ, len) in introduction {
        let packet = sealed(&mut lo, Outgoing::Introduction(typ, &vec![4; len]), 0);
        assert_eq!(packet.len(), 139, "{what}");
        assert!(matches!(open_sealed(&mut hi, &packet), Content::Introduction { .. }), "{what}");
    }
    for len in [0usize, 108] {
        let packet = sealed(&mut lo, Outgoing::Data(&vec![1; len]), 0);
        assert_eq!(packet.len(), 139);
        assert!(matches!(open_sealed(&mut hi, &packet), Content::Data(d) if d.len() == len));
    }

    // Optional padding: only application data and a Register carry it.
    assert_eq!(datagram::packet_len(TYPE_DATA, 0, 200), Ok(231));
    assert_eq!(datagram::packet_len(TYPE_REGISTER, 16, 200), Ok(247));
    assert_eq!(datagram::packet_len(TYPE_REGISTER, 16, 50), Ok(139), "optional padding below the floor is absorbed");
    for typ in [0x00, 0x02, 0x03, TYPE_PATH_CHALLENGE, TYPE_PATH_RESPONSE, TYPE_SEEK, TYPE_MEET, TYPE_FORWARD, TYPE_DEPOSIT, TYPE_DELIVER, 0x10, 0x13] {
        assert_eq!(datagram::padding(typ, 8, 1), Err(SealError::Padding), "type {typ:#04x}");
    }
    assert_eq!(send.seal_acknowledgement(0, 1).unwrap_err(), SealError::Padding);

    // Handshake messages and everything else an endpoint makes in a
    // handshake and validation: each 139 bytes.
    let mut net = duo(true, false);
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let mut sizes = Vec::new();
    for _ in 0..4 {
        sizes.extend(net.pass(A, B, sec(0)));
        sizes.extend(net.pass(B, A, sec(0)));
    }
    assert_eq!(sizes.len(), 6, "message 1, message 2, then two challenges and two responses");
    assert!(sizes.iter().all(|s| *s == 139), "{sizes:?}");
    // No build has a setting that changes the floor: it is a constant.
    assert_eq!(FLOOR, 139);
}

/// Check 18: the send limit with every packet 139 bytes.
#[test]
fn check_06_18_the_floor_and_the_send_limit() {
    // After a handshake: responder 139 of 417 after message 2; initiator
    // 139 of 417 after its challenge; responder 417 of 834 after its
    // response and challenge.
    let mut net = duo(true, false);
    let (at_a, at_b) = (net.nodes[A].at, net.nodes[B].at);
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.nodes[B].counts(PA, at_a), Some((139, 139, 0)));
    assert_eq!(net.pass(B, A, sec(0)), [139]);
    assert_eq!(net.nodes[A].counts(PB, at_b), Some((139, 139, 1)));
    assert_eq!(net.pass(A, B, sec(0)), [139]);
    assert_eq!(net.nodes[B].counts(PA, at_a), Some((278, 417, 0)));
    net.flush(sec(0));
    assert_eq!((net.nodes[A].current(PB), net.nodes[B].current(PA)), (Some(at_b), Some(at_a)));

    // One 139-byte challenge from a new address: a response and two
    // challenges, 417 bytes, and no third.
    let moved = elsewhere(1);
    let challenge = net.nodes[A].craft_session(PB, TYPE_PATH_CHALLENGE, &[1; 8], sec(1));
    net.nodes[B].recv(&challenge, Some(moved), sec(1));
    let mut to_moved = net.nodes[B].sent();
    for s in 2..10 {
        net.nodes[B].tick(sec(s));
        to_moved.extend(net.nodes[B].sent());
    }
    assert_eq!(to_moved, [(139, moved); 3]);
    assert_eq!(net.nodes[B].counts(PA, moved), Some((139, 417, 0)));

    // A move in which the peer's first challenge is lost: the peer sends
    // its challenge at 1 second (417 of 417) and none at 3 seconds.
    let mut net = duo(true, false);
    net.establish(A, B, sec(0));
    let old = net.nodes[A].at;
    net.nodes[A].report(PB, old, sec(10));
    net.nodes[A].at = moved;
    net.nodes[A].report(PB, moved, sec(10));
    assert_eq!(net.pass(A, B, sec(10)), [139]);
    let answer = net.nodes[B].out();
    assert_eq!(answer.len(), 2, "a response and a challenge");
    let at_b = net.nodes[B].at;
    net.nodes[A].recv(&answer[0].packet, Some(at_b), sec(10));
    net.nodes[A].out();
    let mut later = Vec::new();
    for ms in (10_100..=18_000).step_by(100) {
        net.nodes[B].tick(t(ms));
        for (size, to) in net.nodes[B].sent() {
            later.push((ms, size, to));
        }
    }
    assert_eq!(later, [(11_000, 139, moved)], "the challenge at 1 second, and none at 3");
    assert_eq!(net.nodes[B].counts(PA, moved), Some((139, 417, 0)));

    // An initiator whose three challenges were unanswered, with `rx` 139,
    // sends that address nothing more, a message 1 included.
    let mut net = duo(true, false);
    let at_b = net.nodes[B].at;
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    net.pass(A, B, sec(0));
    net.pass(B, A, sec(0));
    net.nodes[A].out();
    for s in [1, 3, 7] {
        net.nodes[A].tick(sec(s));
        net.nodes[A].out();
        net.nodes[B].tick(sec(s));
        net.nodes[B].out();
    }
    assert_eq!(net.nodes[A].counts(PB, at_b), Some((139, 417, 1)));
    for s in 8..20 {
        assert_eq!(net.nodes[A].offer(PB, b"data", sec(s)), Offer::NotSent(mdp::endpoint::NotSent::NoAddress));
        net.nodes[A].tick(sec(s));
        assert!(net.nodes[A].out().is_empty(), "at {s} s");
    }
    let after = sec(20) + HOUR;
    net.nodes[A].tick(after);
    assert!(!net.nodes[A].ep.believes_reachable(PB), "no room for a message 1 either");
    assert_eq!(net.nodes[A].offer(PB, b"data", after), Offer::NotSent(mdp::endpoint::NotSent::NoAddress));
    assert!(net.nodes[A].out().is_empty());
}

/// Check 19, on UDP: no message 1 is larger than 139 bytes, and three cold
/// probes to one address are 417 bytes. (Inside a Forward: in
/// `tests/rendezvous.rs`, check 27.)
#[test]
fn check_06_19_a_message_1_is_139_bytes() {
    let mut net = duo(true, false);
    let at_b = net.nodes[B].at;
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let mut probes = net.nodes[A].sent();
    for s in 1..10 {
        net.nodes[A].tick(sec(s));
        probes.extend(net.nodes[A].sent());
    }
    assert_eq!(probes, [(139, at_b); 3]);
    assert_eq!(probes.iter().map(|p| p.0).sum::<usize>(), 417);
}

/// Check 20, the part UDP shows: a packet sealed once is the same bytes at
/// every send, and is never padded again or sealed again. (The same bytes
/// in a Forward, a Deposit and a file: `check_06_20_...` below, with the
/// holder and the file bearer.)
#[test]
fn check_06_20_a_resent_packet_is_the_same_bytes() {
    let mut net = duo(true, false);
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let first = net.nodes[A].out();
    let n = net.nodes[A].pair(PB).next_counter();
    for s in [1, 3] {
        net.nodes[A].tick(sec(s));
        let again = net.nodes[A].out();
        assert_eq!(again[0].packet, first[0].packet);
    }
    assert_eq!(net.nodes[A].pair(PB).next_counter(), n, "no counter used for a resend");
}

/// Check 22: an endpoint opens a packet of any size from 31 to 1200 bytes,
/// with any amount of valid padding, including a 31-byte bare
/// acknowledgement and a 79-byte message 1 that the test seals. It applies
/// no test for the floor.
#[test]
fn check_06_22_any_size_opens() {
    // Sealed datagrams of every size from 31 to 1200 that the test seals
    // with no padding, and ones with optional padding of any amount.
    let (mut lo, mut hi) = records();
    let (mut lo, mut hi) = (SealedState::from_pair_for_tests(&mut lo).unwrap(), SealedState::from_pair_for_tests(&mut hi).unwrap());
    for size in [31usize, 32, 79, 138, 139, 140, 600, 1199, 1200] {
        let content = vec![size as u8; size - 31];
        let pending = lo.seal_unpadded_for_tests(TYPE_DATA, &content).unwrap();
        let packet = pending.persisted(&lo.to_bytes()).unwrap();
        assert_eq!(packet.len(), size);
        assert!(matches!(open_sealed(&mut hi, &packet), Content::Data(d) if d[..] == content[..]), "{size} bytes");
    }
    for pad in [0usize, 1, 107, 108, 500, 1168] {
        let packet = sealed(&mut lo, Outgoing::Data(b"x"), pad);
        assert_eq!(packet.len(), (32 + pad).max(139));
        assert!(matches!(open_sealed(&mut hi, &packet), Content::Data(d) if d[..] == b"x"[..]), "padding {pad}");
    }

    // At an endpoint: a 31-byte bare acknowledgement in the session opens
    // (it restarts the run), and a 79-byte message 1 opens and is answered.
    let mut net = duo(true, false);
    net.establish(A, B, sec(0));
    let at_a = net.nodes[A].at;
    for _ in 0..3 {
        assert_eq!(net.nodes[B].offer(PA, b"unanswered", sec(1)), Offer::Sent);
    }
    net.nodes[B].out();
    assert_eq!(net.nodes[B].pair(PA).run(), Some(3));
    let bare = net.nodes[A].craft_session_unpadded(PB, 0x00, b"", sec(1));
    assert_eq!(bare.len(), 31);
    net.nodes[B].recv(&bare, Some(at_a), sec(1));
    assert_eq!(net.nodes[B].pair(PA).run(), Some(0), "it opened");

    let mut net = duo(true, false);
    let at_a = net.nodes[A].at;
    let message1 = net.nodes[A].craft_message1_unpadded(PB, sec(0));
    assert_eq!(message1.len(), 79);
    net.nodes[B].recv(&message1, Some(at_a), sec(0));
    assert_eq!(net.nodes[B].pair(PA).unfinished(), Some(Handshake::PendingResponse), "opened and answered");
    assert_eq!(net.nodes[B].sent(), [(139, at_a)], "a 139-byte message 2, within 3 × 79 = 237");
}

/// Spec 06, "Padding": "an endpoint that pads cannot answer one that does
/// not, since its 139-byte response is over the 117 bytes that a 39-byte
/// challenge from a new address allows."
#[test]
fn check_06_22_a_padded_endpoint_cannot_answer_an_unpadded_challenge() {
    let mut net = duo(true, false);
    net.establish(A, B, sec(0));
    let moved = elsewhere(1);
    let challenge = net.nodes[A].craft_session_unpadded(PB, TYPE_PATH_CHALLENGE, &[1; 8], sec(1));
    assert_eq!(challenge.len(), 39);
    net.nodes[B].recv(&challenge, Some(moved), sec(1));
    assert_eq!(net.nodes[B].counts(PA, moved), Some((39, 0, 0)), "it opened and was credited");
    for s in 2..10 {
        net.nodes[B].tick(sec(s));
    }
    assert!(net.nodes[B].sent().iter().all(|(_, to)| *to != moved), "no response and no challenge: 139 > 117");
    // The same challenge padded is answered.
    let challenge = net.nodes[A].craft_session(PB, TYPE_PATH_CHALLENGE, &[2; 8], sec(10));
    net.nodes[B].recv(&challenge, Some(elsewhere(2)), sec(10));
    assert_eq!(net.nodes[B].sent()[0], (139, elsewhere(2)));
}

// =====================================================================
// The file bearer

/// A directory of its own for one test, under the system's temporary
/// directory.
fn directory(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mdp-bearers-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Every file name in `dir` with its content.
fn listing(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap()))
        .collect();
    all.sort();
    all
}

/// A copy of `node`'s storage, to restart from the same state.
fn snapshot(node: &Node) -> Mem {
    let disk = node.disk.0.borrow();
    let copy = Mem::default();
    copy.0.borrow_mut().pairs = disk.pairs.clone();
    copy.0.borrow_mut().last = disk.last.clone();
    copy
}

/// `node` restarted from storage `disk`.
fn restart_from(node: &mut Node, disk: Mem, now: std::time::Duration) {
    node.disk = disk;
    node.restart(now);
}

/// Check 7: a file holds the packet and no other byte; two datagrams are
/// two packets.
#[test]
fn check_06_07_one_packet_per_file() {
    let mut net = duo(false, false);
    let dir = directory("07");
    let first = net.nodes[A].ep.send_file(PB, b"one", sec(0)).unwrap();
    let second = net.nodes[A].ep.send_file(PB, b"two", sec(0)).unwrap();
    assert_ne!(first, second);
    mdp::file::write(&dir.join("x"), &first).unwrap();
    mdp::file::write(&dir.join("y"), &second).unwrap();
    assert_eq!(std::fs::read(dir.join("x")).unwrap(), first);
    assert_eq!(first.len(), 139);
    assert!(mdp::file::write(&dir.join("x"), &second).is_err(), "never written over");
}

/// Check 8: a file of 30, 1201 or 5,000,000 bytes, or holding two packets
/// end to end, opens nothing, changes no state and sends nothing; the
/// reader reads no more than 1201 bytes.
#[test]
fn check_06_08_a_file_that_is_not_one_packet() {
    let mut net = duo(false, false);
    let dir = directory("08");
    let packet = net.nodes[A].ep.send_file(PB, &[1; 1169], sec(0)).unwrap();
    assert_eq!(packet.len(), 1200);
    let small = net.nodes[A].ep.send_file(PB, b"small", sec(0)).unwrap();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("30 bytes", small[..30].to_vec()),
        ("1201 bytes", [&packet[..], &[0]].concat()),
        ("5,000,000 bytes", [&packet[..], &vec![0; 5_000_000 - 1200]].concat()),
        ("two packets", [&small[..], &small[..]].concat()),
    ];
    let state = net.nodes[B].disk.0.borrow().pairs.clone();
    for (name, content) in &cases {
        std::fs::write(dir.join(name), content).unwrap();
        let read = mdp::file::read(&dir.join(name)).unwrap();
        assert!(read.len() <= 1201, "{name}: read {} bytes", read.len());
        assert_eq!(net.nodes[B].ep.receive_file(&read, sec(1)), FileRead::NothingOpened, "{name}");
        net.nodes[B].collect();
        assert!(net.nodes[B].out().is_empty() && net.nodes[B].events().is_empty());
    }
    assert_eq!(net.nodes[B].disk.0.borrow().pairs, state, "no state changed");
    for content in [&small[..30], &[&packet[..], &[0]].concat()[..]] {
        assert_eq!(net.nodes[B].ep.receive_file(content, sec(1)), FileRead::NothingOpened);
    }
    // The packets themselves still open.
    assert_eq!(net.nodes[B].ep.receive_file(&packet, sec(1)), FileRead::Opened);
    assert_eq!(net.nodes[B].ep.receive_file(&small, sec(1)), FileRead::Opened);
}

/// Check 9: no name is assigned (by review: the endpoint handles byte
/// strings only); the same content opens, or fails to open, identically
/// under any name, in any directory and with any timestamps, each case
/// from the same receiver state.
#[test]
fn check_06_09_names_mean_nothing() {
    let mut net = duo(false, false);
    let packet = net.nodes[A].ep.send_file(PB, b"named anyhow", sec(0)).unwrap();
    let before = snapshot(&net.nodes[B]);
    for (dir, name) in [("09a", "a"), ("09b", "mdp.packet"), ("09c", "UPPER.x.y")] {
        let dir = directory(dir);
        mdp::file::write(&dir.join(name), &packet).unwrap();
        restart_from(&mut net.nodes[B], snapshot_of(&before), sec(1));
        let read = mdp::file::read(&dir.join(name)).unwrap();
        assert_eq!(net.nodes[B].ep.receive_file(&read, sec(1)), FileRead::Opened, "{name}");
        let mut altered = read.clone();
        altered[20] ^= 1;
        restart_from(&mut net.nodes[B], snapshot_of(&before), sec(1));
        assert_eq!(net.nodes[B].ep.receive_file(&altered, sec(1)), FileRead::NothingOpened);
    }
}

fn snapshot_of(mem: &Mem) -> Mem {
    let copy = Mem::default();
    copy.0.borrow_mut().pairs = mem.0.borrow().pairs.clone();
    copy
}

/// Check 10: a packet read from a file adds no candidate and draws no
/// path response; a message 1 read from a file is not answered; a message
/// 2 read from a file completes a pending initiation.
#[test]
fn check_06_10_a_file_has_no_source_address() {
    let mut net = duo(true, false);
    // A message 1 by file: consumed, not answered.
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.nodes[A].out().remove(0).packet;
    let picture = format!("{:?}", net.nodes[B].addresses(PA));
    assert_eq!(net.nodes[B].ep.receive_file(&message1, sec(0)), FileRead::Opened);
    net.nodes[B].collect();
    assert!(net.nodes[B].out().is_empty());
    assert_eq!((net.nodes[B].pair(PA).answered(), net.nodes[B].pair(PA).unfinished()), (None, None));
    assert_eq!(format!("{:?}", net.nodes[B].addresses(PA)), picture, "no candidate, rx or recency");
    // A message 2 by file completes the pending initiation.
    let mut net = duo(true, false);
    let at_a = net.nodes[A].at;
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::HandshakeStarted);
    let message1 = net.nodes[A].out().remove(0).packet;
    net.nodes[B].recv(&message1, Some(at_a), sec(0));
    let message2 = net.nodes[B].out().remove(0).packet;
    assert_eq!(net.nodes[A].ep.receive_file(&message2, sec(0)), FileRead::Opened);
    assert!(net.nodes[A].pair(PB).has_session());
    assert_eq!(net.nodes[A].addresses(PB).attempt_target(), None, "no attempt under rule 1");
}

/// Check 11: the file bearer is handed only sealed datagrams of type 0x00
/// or 0x01; data offered with a file while the pair has a current session
/// seals nothing and sends nothing.
#[test]
fn check_06_11_what_goes_to_a_file() {
    let mut net = duo(true, false);
    net.establish(A, B, sec(0));
    let n = net.nodes[A].pair(PB).next_counter();
    let run = net.nodes[A].ep.run(PB);
    assert_eq!(net.nodes[A].ep.send_file(PB, b"x", sec(1)), Err(FileRefusal::CurrentSession));
    net.nodes[A].collect();
    assert!(net.nodes[A].out().is_empty());
    assert_eq!((net.nodes[A].pair(PB).next_counter(), net.nodes[A].ep.run(PB)), (n, run));
    // Without a request nothing goes to a file: the endpoint has no other
    // way to hand one over (a datagram with no destination is not made).
    let mut net = duo(false, false);
    assert_eq!(net.nodes[A].offer(PB, b"x", sec(0)), Offer::NotSent(mdp::endpoint::NotSent::NoAddress));
    assert_eq!(net.nodes[A].pair(PB).next_counter(), 0);
}

/// Check 12: data offered with a file, with nowhere else to go: sealed,
/// handed over, one counter, nothing of it kept; with a holder, the same
/// bytes deposited; 1154 to 1200 bytes to the file only; no credit.
#[test]
fn check_06_12_data_with_a_file() {
    let mut net = duo(false, false);
    let packet = net.nodes[A].ep.send_file(PB, b"to a file", sec(0)).unwrap();
    net.nodes[A].collect();
    assert!(net.nodes[A].out().is_empty(), "nowhere else to go");
    assert_eq!(net.nodes[A].pair(PB).next_counter(), 1);
    let stored: Vec<Vec<u8>> = net.nodes[A].disk.0.borrow().pairs.values().cloned().collect();
    assert!(stored.iter().all(|s| !s.windows(32).any(|w| w == &packet[packet.len() - 32..])), "not kept");
    for _ in 1..64 {
        net.nodes[A].ep.send_file(PB, b"more", sec(0)).unwrap();
    }
    let n = net.nodes[A].pair(PB).next_counter();
    assert_eq!(net.nodes[A].ep.send_file(PB, b"one too many", sec(0)), Err(FileRefusal::NoCredit));
    assert_eq!(net.nodes[A].pair(PB).next_counter(), n);
    assert_eq!(net.nodes[A].ep.send_file(PB, &[0; 1170], sec(0)), Err(FileRefusal::TooLong));
}

/// Check 13: an owed acknowledgement as a file: 139 bytes when the sealed
/// debt is 32 or more; nothing owed below; the same with a session.
#[test]
fn check_06_13_an_owed_acknowledgement_as_a_file() {
    for with_session in [false, true] {
        let mut net = duo(true, false);
        if with_session {
            net.establish(A, B, sec(0));
            // No bearer can send: the owed acknowledgement has nowhere to
            // go but a file.
            net.nodes[B].ep.set_bearers(mdp::address::Bearers::NONE);
        }
        assert_eq!(net.nodes[B].ep.acknowledgement_file(PA, sec(1)), Err(FileRefusal::NothingOwed));
        for i in 0..32u8 {
            let packet = net.nodes[A].craft_sealed(PB, 0x01, &[i]);
            assert_eq!(net.nodes[B].ep.receive_file(&packet, sec(1)), FileRead::Opened);
        }
        let ack = net.nodes[B].ep.acknowledgement_file(PA, sec(1)).unwrap();
        assert_eq!(ack.len(), 139);
        assert_eq!(net.nodes[B].ep.acknowledgement_file(PA, sec(1)), Err(FileRefusal::NothingOwed));
        let a_before = net.nodes[A].pair(PB).acknowledged();
        assert_eq!(net.nodes[A].ep.receive_file(&ack, sec(1)), FileRead::Opened);
        assert!(net.nodes[A].pair(PB).acknowledged() > a_before);
    }
}

/// Check 14: a file of random bytes, a packet of another pair, and an
/// expected tag with an altered body open nothing, change nothing, send
/// nothing, and are reported alike; the unaltered packet opens afterwards.
#[test]
fn check_06_14_hostile_files() {
    let mut net = Net::new(3);
    net.pair(0, 1, false, false);
    net.pair(2, 1, false, false);
    let genuine = net.nodes[0].ep.send_file(PeerId(1), b"genuine", sec(0)).unwrap();
    let other = net.nodes[2].ep.send_file(PeerId(1), b"for the other pair", sec(0)).unwrap();
    let mut altered = genuine.clone();
    altered[100] ^= 0x10;
    let state = net.nodes[1].disk.0.borrow().pairs.clone();
    let before = net.nodes[1].ep.table_stats_for_tests();
    assert_eq!(net.nodes[1].ep.receive_file(&[0x3c; 139], sec(1)), FileRead::NothingOpened, "random: a tag miss");
    assert_eq!(net.nodes[1].ep.table_stats_for_tests().aead_attempts, before.aead_attempts, "no AEAD on a tag miss");
    assert_eq!(net.nodes[1].ep.receive_file(&altered, sec(1)), FileRead::NothingOpened, "the expected tag, altered");
    assert_eq!(net.nodes[1].disk.0.borrow().pairs, state);
    net.nodes[1].collect();
    assert!(net.nodes[1].out().is_empty() && net.nodes[1].events().is_empty());
    assert_eq!(net.nodes[1].ep.receive_file(&genuine, sec(1)), FileRead::Opened);
    assert_eq!(net.nodes[1].ep.receive_file(&other, sec(1)), FileRead::Opened, "its own pair");
}

/// Check 15: after any read the file is byte for byte as it was, and no
/// file was added, removed or renamed.
#[test]
fn check_06_15_a_reader_never_changes_the_medium() {
    let mut net = duo(false, false);
    let dir = directory("15");
    let packet = net.nodes[A].ep.send_file(PB, b"left as it is", sec(0)).unwrap();
    mdp::file::write(&dir.join("p"), &packet).unwrap();
    std::fs::write(dir.join("junk"), [1u8; 50]).unwrap();
    let before = listing(&dir);
    for name in ["p", "junk", "p"] {
        let read = mdp::file::read(&dir.join(name)).unwrap();
        net.nodes[B].ep.receive_file(&read, sec(1));
    }
    assert_eq!(listing(&dir), before);
}

/// Check 16: a file read twice opens once; a file and a Deliver of the same
/// packet open once in either order; counters 0 and 1 open in either order;
/// counter 127 first from `h` = 0 erases the entries of 0 to 62.
#[test]
fn check_06_16_duplicates_and_order() {
    let mut net = duo(false, false);
    let packet = net.nodes[A].ep.send_file(PB, b"once", sec(0)).unwrap();
    assert_eq!(net.nodes[B].ep.receive_file(&packet, sec(1)), FileRead::Opened);
    assert_eq!(net.nodes[B].ep.receive_file(&packet, sec(1)), FileRead::NothingOpened);
    for order in [[0usize, 1], [1, 0]] {
        let mut net = duo(false, false);
        let files = [net.nodes[A].ep.send_file(PB, b"zero", sec(0)).unwrap(), net.nodes[A].ep.send_file(PB, b"one", sec(0)).unwrap()];
        for i in order {
            assert_eq!(net.nodes[B].ep.receive_file(&files[i], sec(1)), FileRead::Opened);
        }
    }
    let mut net = duo(false, false);
    let mut files = Vec::new();
    for i in 0..128u32 {
        // Sealed by the test past the data window, as a sender with 128
        // datagrams in flight would have them.
        files.push(net.nodes[A].craft_sealed_unpadded(PB, 0x01, &i.to_be_bytes()));
    }
    assert_eq!(net.nodes[B].ep.receive_file(&files[127], sec(1)), FileRead::Opened);
    for file in &files[..63] {
        assert_eq!(net.nodes[B].ep.receive_file(file, sec(1)), FileRead::NothingOpened);
    }
}

/// Check 20: a packet sealed once is the same bytes in a UDP payload, as
/// the inner packet of a Deposit, and in a file.
#[test]
fn check_06_20_the_same_bytes_on_every_bearer() {
    // A current address and no session: the data goes to the address, in a
    // Deposit (spec 05's SHOULD) and to the file, as one packet.
    let mut net = duo(true, false);
    net.establish(A, B, sec(0));
    net.nodes[A].tick(sec(0) + HOUR);
    assert!(!net.nodes[A].pair(PB).has_session());
    let at_b = net.nodes[B].at;
    let n = net.nodes[A].pair(PB).next_counter();
    let file = net.nodes[A].ep.send_file(PB, b"the same everywhere", sec(0) + HOUR).unwrap();
    net.nodes[A].collect();
    let udp: Vec<Vec<u8>> = net.nodes[A].out().into_iter().filter(|x| x.to == at_b).map(|x| x.packet).collect();
    assert!(udp.contains(&file), "the UDP payload is the file's bytes");
    assert_eq!(net.nodes[A].pair(PB).next_counter(), n + 2, "message 1 and the one datagram");
}

/// Check 21: a packet larger than a bearer's limit is not sent on it and is
/// not split; with no other bearer, no counter is used. (The holder's limit
/// is spec 05 check 27.)
#[test]
fn check_06_21_no_splitting() {
    let mut net = duo(false, false);
    let packet = net.nodes[A].ep.send_file(PB, &[5; 1169], sec(0)).unwrap();
    assert_eq!(packet.len(), 1200, "the file takes 1200 bytes, whole");
    net.nodes[A].collect();
    assert!(net.nodes[A].out().is_empty());
    let n = net.nodes[A].pair(PB).next_counter();
    assert_eq!(net.nodes[A].offer(PB, &[5; 1169], sec(0)), Offer::NotSent(mdp::endpoint::NotSent::NoAddress));
    assert_eq!(net.nodes[A].pair(PB).next_counter(), n);
}

/// Check 23: a pairing payload given as a file is accepted only whole; the
/// same file handed to the packet reader opens nothing; a packet handed to
/// a ceremony is rejected and makes no record.
#[test]
fn check_06_23_a_pairing_payload_on_a_file() {
    let dir = directory("23");
    let theirs = mdp::pairing::Ceremony::start_v1(0, b"").unwrap();
    std::fs::write(dir.join("payload"), theirs.payload().unwrap()).unwrap();
    let content = std::fs::read(dir.join("payload")).unwrap();
    let mut ours = mdp::pairing::Ceremony::start_v1(0, b"").unwrap();
    assert!(ours.complete(&content[..content.len() - 1]).is_err());
    let mut net = duo(false, false);
    assert_eq!(net.nodes[B].ep.receive_file(&content, sec(0)), FileRead::NothingOpened);
    let packet = net.nodes[A].ep.send_file(PB, b"a packet", sec(0)).unwrap();
    let mut ceremony = mdp::pairing::Ceremony::start_v1(0, b"").unwrap();
    assert!(ceremony.complete(&packet).is_err());
    assert!(ours.complete(&content).is_ok());
}

/// Check 24: milestone 3, the nine steps of "Milestone 3, walked".
#[test]
fn check_06_24_milestone_3_walked() {
    use mdp::pairing::{CAP_WILL_HOLD, Side};
    let mut net = Net::new(3);
    net.nodes[0].ep.set_services(mdp::rendezvous::Services::all()).unwrap();
    net.pair_with_caps(0, 1, false, true, CAP_WILL_HOLD, 0);
    net.pair_with_caps(0, 2, false, true, CAP_WILL_HOLD, 0);
    net.pair_lo_first(1, 2);
    let (pc, pa, pb) = (PeerId(0), PeerId(1), PeerId(2));
    assert_eq!(net.nodes[1].pair(pb).record().side(), Side::Lo);
    // A reaches C and registers T; B is away.
    assert_eq!(net.nodes[1].offer(pc, b"", sec(0)), Offer::HandshakeStarted);
    net.flush(sec(0));
    net.nodes[1].ep.set_holders(pb, &[pc]);
    net.nodes[1].collect();
    net.flush(sec(0));
    assert!(net.nodes[1].ep.holder_usable(pc, pb));
    // 1. 100 bytes with a file: counter 0, 139 bytes; a Deposit of 186.
    let first = net.nodes[1].ep.send_file(pb, &[1; 100], sec(1)).unwrap();
    assert_eq!(first.len(), 139);
    net.nodes[1].collect();
    let out = net.nodes[1].out();
    assert_eq!(out.iter().map(|x| x.packet.len()).collect::<Vec<_>>().iter().filter(|s| **s == 186).count(), 1);
    let at_a = net_at(&net, 1);
    for x in out {
        net.nodes[0].recv(&x.packet, Some(at_a), sec(1));
    }
    // 2. 1169 bytes with a file: 1200, to the file only.
    let second = net.nodes[1].ep.send_file(pb, &[2; 1169], sec(1)).unwrap();
    assert_eq!(second.len(), 1200);
    net.nodes[1].collect();
    assert!(net.nodes[1].out().iter().all(|x| x.packet.len() != 1200 + 47));
    assert_eq!(net.nodes[0].ep.held().len(), 1);
    // 3. A starts no handshake; 2 of 64 credits used.
    assert!(!net.nodes[1].ep.believes_reachable(pb));
    assert_eq!(net.nodes[1].pair(pb).next_counter(), 2);
    // 4. B reads the files, counter 0 first.
    assert_eq!(net.nodes[2].ep.receive_file(&first, sec(100)), FileRead::Opened);
    assert_eq!(net.nodes[2].ep.receive_file(&second, sec(100)), FileRead::Opened);
    assert_eq!(net.nodes[2].pair(pa).sealed_debt(), 2);
    assert_eq!(net.nodes[2].data(), [vec![1u8; 100], vec![2u8; 1169]]);
    // 5. No candidate, no session; nothing sent.
    net.nodes[2].collect();
    assert!(net.nodes[2].out().iter().all(|x| x.peer != pa));
    assert!(net.nodes[2].list(pa).is_empty() && !net.nodes[2].pair(pa).has_session());
    // 9. Nothing is owed: an acknowledgement file is refused.
    assert_eq!(net.nodes[2].ep.acknowledgement_file(pa, sec(100)), Err(FileRefusal::NothingOwed));
    // 7. B reaches C and registers; the held packet is delivered (170) and
    // dropped at the lookup: it was consumed by the file.
    assert_eq!(net.nodes[2].offer(pc, b"", sec(200)), Offer::HandshakeStarted);
    net.flush(sec(200));
    let before = net.nodes[2].ep.table_stats_for_tests();
    net.nodes[2].ep.set_holders(pa, &[pc]);
    net.nodes[2].collect();
    net.flush(sec(200));
    assert!(net.nodes[0].ep.held().is_empty(), "released");
    let after = net.nodes[2].ep.table_stats_for_tests();
    assert!(after.lookups > before.lookups);
    assert!(net.nodes[2].data().is_empty(), "the second copy opens nothing");
    assert_eq!(net.nodes[2].pair(pa).sealed_debt(), 2);
}

fn net_at(net: &Net, i: usize) -> mdp::address::Address {
    net.nodes[i].at
}

// =====================================================================
// QA 05/06 (pass 1): tests to append to ref/mdp/tests/bearers.rs.

/// P-filecredit (spec 06, "Writing": data with a file "is sealed ... within
/// its data credit (n < a + W)"; its message 1 "uses a counter of its
/// own"). With one data credit left and the peer believed reachable, the
/// handshake the offer starts takes that counter first and the data is
/// refused for no credit.
#[test]
fn qa0506_data_with_a_file_keeps_its_last_credit() {
    let mut net = duo(false, false);
    // 63 files while A does not believe B reachable: n = 63, a = 0.
    for i in 0..63u8 {
        assert!(net.nodes[A].ep.send_file(PB, &[i], t(1)).is_ok(), "file {i}");
    }
    assert_eq!(net.nodes[A].pair(PB).next_counter(), 63);
    let _ = net.nodes[A].out();
    // One sealed datagram of B's opens at A from B's address: a heard
    // candidate, so A believes B reachable; its `ack` is 0.
    let b_at = net_at(&net, B);
    let from_b = net.nodes[B].craft_sealed(PA, 0x01, b"hello");
    net.nodes[A].recv(&from_b, Some(b_at), t(2));
    assert!(net.nodes[A].ep.believes_reachable(PB));
    assert_eq!(net.nodes[A].pair(PB).acknowledged(), 0);
    // n = 63 < a + W = 64: the data is within its credit.
    let result = net.nodes[A].ep.send_file(PB, b"the 64th", t(3));
    assert!(result.is_ok(), "refused with {result:?}; next counter {}", net.nodes[A].pair(PB).next_counter());
}

/// P8 for `Endpoint::send` (spec 05, "Deposit": data offered with no
/// session "is sealed ... whether or not an initiation ... is started by
/// the same offer, within its credit"). With one data credit left, a
/// current address, the peer believed reachable and no initiation pending,
/// the data is sealed and sent, and the handshake the offer starts takes a
/// counter of its own after it.
#[test]
fn qa0506_data_offered_by_send_keeps_its_last_credit() {
    let mut net = duo(true, true);
    net.establish(A, B, t(0));
    let b_at = net_at(&net, B);
    // The session reaches its time limit; the current address stays.
    let start = mdp::handshake::SESSION_LIFETIME + sec(1);
    net.nodes[A].tick(start);
    assert!(!net.nodes[A].pair(PB).has_session());
    assert_eq!(net.nodes[A].current(PB), Some(b_at));
    // Sealed datagrams the endpoint does not see use A's counters until one
    // data credit is left (n = a + W - 1); none reaches B.
    while net.nodes[A].pair(PB).next_counter() < net.nodes[A].pair(PB).acknowledged() + 63 {
        let _ = net.nodes[A].craft_sealed(PB, 0x01, b"x");
    }
    assert!(net.nodes[A].pair(PB).unfinished().is_none());
    assert!(net.nodes[A].ep.believes_reachable(PB));
    let n = net.nodes[A].pair(PB).next_counter();
    // n < a + W: the data is within its credit, and is sealed at n.
    let later = start + sec(1);
    assert_eq!(net.nodes[A].offer(PB, b"the last", later), Offer::SentAndHandshakeStarted);
    let sent = net.nodes[A].out();
    assert_eq!(sent.len(), 2, "the data and message 1");
    assert_eq!(net.nodes[A].pair(PB).next_counter(), n + 2);
    // The first is the data, sealed at n: it opens at B as data.
    let a_at = net_at(&net, A);
    net.nodes[B].recv(&sent[0].packet, Some(a_at), later);
    assert_eq!(net.nodes[B].data(), [b"the last".to_vec()]);
}

/// P-filewait (spec 06 rule 7, bearers reading 8): a file read while
/// MAX_WAITING packets wait is reported exactly as a file that does not
/// open, although its bytes do open; the application cannot tell "never
/// opens" from "offer it again".
#[test]
fn qa0506_a_file_not_looked_at_is_not_reported_as_one_that_does_not_open() {
    let mut net = duo(true, true);
    net.establish(A, B, t(0));
    let a_at = net_at(&net, A);
    let file = net.nodes[A].craft_sealed(PB, 0x01, b"a file");
    // B's application does not take out what B sends; a datagram of A's
    // opens every 32 sends, so that B's run never reaches 64.
    for i in 0..mdp::endpoint::MAX_WAITING {
        if i % 32 == 0 {
            let keep = net.nodes[A].craft_session(PB, 0x01, b"keep", t(1));
            net.nodes[B].ep.receive(&keep, Some(a_at), t(1));
        }
        let _ = net.nodes[B].ep.send(PA, &[1], t(1));
    }
    let first = net.nodes[B].ep.receive_file(&file, t(2));
    while net.nodes[B].ep.poll_transmit().is_some() {}
    let second = net.nodes[B].ep.receive_file(&file, t(3));
    assert_eq!(
        first,
        FileRead::Opened,
        "a file that was not looked at was reported as one that does not open (taken again after the queue was drained: {second:?})"
    );
}


/// Spec 06, "Writing" (mutant F07): an owed acknowledgement as a file is
/// sealed in the upper window: with `n = a + W` (no data credit) and 32 of
/// the peer's datagrams opened, it is handed over.
#[test]
fn qa0506_an_owed_acknowledgement_file_uses_the_upper_window() {
    let mut net = duo(false, false);
    for i in 0..64u8 {
        net.nodes[B].ep.send_file(PA, &[i], sec(0)).unwrap();
    }
    assert!(!net.nodes[B].pair(PA).can_seal_data());
    for i in 0..32u8 {
        let file = net.nodes[A].ep.send_file(PB, &[i], sec(0)).unwrap();
        assert_eq!(net.nodes[B].ep.receive_file(&file, sec(1)), FileRead::Opened);
    }
    let ack = net.nodes[B].ep.acknowledgement_file(PA, sec(1));
    assert_eq!(ack.map(|a| a.len()), Ok(139));
}

/// RB2 (QA 05/06 pass 2): `datagram::packet_len`, a public size query,
/// refuses a content length that cannot be a packet instead of overflowing.
#[test]
fn qa0506_rb2_the_size_of_a_huge_content_is_too_long() {
    assert_eq!(datagram::packet_len(TYPE_DATA, usize::MAX, 0), Err(SealError::TooLong));
    assert_eq!(datagram::packet_len(TYPE_DATA, usize::MAX - 30, 0), Err(SealError::TooLong));
    assert_eq!(datagram::packet_len(TYPE_DATA, 100, 0), Ok(139));
}

// =====================================================================
// QA 05/06, second confirmation round (review): `qa0506_c2_<id>_...`.

/// V1 (spec 06, rule 7: only a file that does not open is reported as
/// nothing opened; spec 04's order: what fell due strictly before a packet
/// is done first, on the state before it): a file that authenticates at the
/// reading it is read is reported as opened, also when the work due before
/// it (a challenge, the 64th session datagram in a row) ends the session it
/// opened in. That work stands, and the ended session's content is not
/// acted on.
#[test]
fn qa0506_c2_v1_a_file_that_authenticates_is_opened_when_the_work_before_it_ends_its_session() {
    let mut net = duo(true, true);
    net.establish(A, B, t(0));
    let b_at = net_at(&net, B);
    let saved = net.nodes[B].craft_session(PA, 0x01, b"saved", t(0));
    // A local change: an attempt toward the current address, whose second
    // challenge is due at 1 second.
    net.nodes[A].report(PB, elsewhere(200), t(0));
    net.nodes[A].report(PB, elsewhere(201), t(0));
    assert_eq!(net.nodes[A].addresses(PB).attempt_target(), Some(b_at));
    // A's run toward B: 63 datagrams in a row, none answered.
    while net.nodes[A].ep.run(PB).is_some_and(|run| run < 63) {
        let _ = net.nodes[A].craft_session(PB, 0x01, b"lost", t(0));
    }
    assert_eq!(net.nodes[A].ep.run(PB), Some(63));
    let _ = net.nodes[A].out();
    // Two seconds later, before any tick.
    let read = net.nodes[A].ep.receive_file(&saved, sec(2));
    net.nodes[A].collect();
    assert!(net.nodes[A].out().iter().any(|x| x.to == b_at), "the challenge due at 1 second");
    assert!(!net.nodes[A].pair(PB).has_session(), "the 64th datagram ended the session");
    assert_eq!(read, FileRead::Opened, "a file that authenticated was reported as nothing opened");
    assert!(net.nodes[A].data().is_empty(), "the content of a session that had ended was acted on");
}
