//! Spec 06, "A file": `Node::file_out` and `Node::file_in`.
//!
//! - A line written as a file for a peer with no session opens once at the
//!   peer, with its exact text, as `Delivered` with `Via::File` and no
//!   source; a second reading opens nothing and delivers nothing, nor does
//!   one after the reader restarts.
//! - Files that do not open change nothing (the status is unchanged) and
//!   say only that nothing opened, up to a fence after each (rule 7):
//!   empty, too short, too long, random, a genuine packet cut short or with
//!   one byte changed, and a file the reader's own node wrote. The genuine
//!   packet still opens after the damaged copies (its entry stays). Every
//!   other file in these tests that does not open (a second reading, a
//!   payload, two packets joined) is held to the same: exactly one
//!   `FileRead { opened: false }` and no other event up to a fence.
//! - Rule 10 across bearers: a packet that came by UDP does not open from a
//!   file, and one read from a file is dropped when it comes by UDP.
//! - Rules 9 and 4: files read out of order each open, and add no address,
//!   `rx`, relay or validation. Rule 2: two genuine packets in one file of
//!   legal length open nothing, and each still opens alone.
//! - "A pairing payload on a file": a payload handed to `file_in` is
//!   dropped and leaves an open ceremony open; a file datagram handed to the
//!   ceremony is rejected and leaves it open, and still opens as a file.
//! - Rule 6, with two pairs installed: a file is sealed for the pair it was
//!   asked for. A file A writes for B opens nothing at C and opens once at
//!   B; the reverse for C. At A, a file from B is delivered as from B's
//!   handle, one from C as from C's.
//! - A file request leaves an older line waiting in the outbox, and the
//!   file carries its own line. Neither node there has a route, so neither
//!   has a socket: the file is still written, and still opens once at the
//!   reader, and a second reading opens nothing ("A sealed datagram can
//!   cross a gap that no network crosses"). Files that do not open say
//!   only that and change nothing there too (rule 7 with no route).
//! - Spec 01, "Confirmation": the reader's record of the writer is
//!   unconfirmed until a file opens, and then confirmed; a node's own file
//!   read back confirms nothing. A file of a mebibyte opens nothing.
//! - A 1201-byte file whose first 1200 bytes are a valid packet opens
//!   nothing (rule 2, check 8); the packet itself still opens.
//! - Refusals: no credit after 64 files (check 12), a line too long, an
//!   unknown pair; each also said as `FileRefused`, nothing sealed. (A
//!   current session: `tests/nodes.rs`, on the LAN address.)
//! - Every reader's test here has no session (the writer's peer is away).
//!   The same rules with a current session, which spec 06 does not let
//!   change the reader (files written before it open; rules 2, 4, 7, 9, 10
//!   and the reader's own file): `tests/nodes.rs`, on the LAN address.
//! - Interop with `mdp-demo`, whose `/file-out` and `/file-in` use the core's
//!   reference writer and reader (`mdp::file`): a file the node wrote opens
//!   in the demo, once; a file the demo wrote opens in the node, once.
//! - A file with no line: a bare acknowledgement the demo wrote
//!   (`/ack-file`) opens in the node, once, delivers nothing, and moves the
//!   pair's acknowledged counter.
//! - The node as the reader: its 32nd opened file brings its sealed debt
//!   to half the window, and it sends the acknowledgement to the one
//!   address it has heard A from; read at A, it restores A's credit.
//!
//! - Every file request's report is tied to it: each `file_out` and
//!   `file_in` is made between two fences of its node, and the file reports
//!   between them are exactly its own (`FileWritten` with the peer and the
//!   packet's length, `FileRefused` with the peer and the reason, or
//!   `FileRead` with what the answer said); over each node's whole run the
//!   file reports are exactly one per request, in order.
//! - Every reading that answers, here and in the other test files, is
//!   checked whole, with nothing filtered out (`common::read_nothing`,
//!   `common::read_opens`): up to a fence, exactly `FileRead { opened: false }`, or exactly the
//!   line the file carries (if any) and then `FileRead { opened: true }`;
//!   no other event, a diagnostic included (review confirmation 13, C1).
//! - Spec 01, "The channel", for the tests themselves: a pairing payload
//!   file is never written to, nor read from, a network share or a file
//!   system mounted from the network. The scratch directory, the demo
//!   pairing's payload directory and files, the payload writer (the file
//!   and its directory) and the payload reader (at each look) each refuse
//!   such a path before anything is made, removed, started, written or read
//!   (review confirmation 22, C1; confirmation 23, C1, C3). The mount table
//!   is read as the demo reads it (synthetic tables, every system). The
//!   writer never writes over, nor removes, a file at its temporary name
//!   (C2); the reader returns an empty file as empty and opens nothing but
//!   a regular file (C3).
//!
//! Files are written with `mdp::file::write` and read with `mdp::file::read`,
//! as the demo does. Their names are arbitrary and mean nothing.

mod common;

use std::net::Ipv4Addr;

use common::*;
use mdp_ffi::{FileRefusal, Node, NodeError, NodeEvent, NotSentReason, Via};

/// Every node and the demo bind loopback: a file needs no network, and the
/// session the refusal test needs forms on loopback too (no firewall prompt
/// on Windows, unlike a LAN address).
const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// A node bound to loopback, or with no route (no socket at all), so
/// that a test of the reader can run both ways (review confirmation 17,
/// C8): with no route, no reading can depend on a socket.
fn start(dir: &std::path::Path, name: &str, recorder: std::sync::Arc<Recorder>, route: bool) -> Node {
    if route { Node::start(config(dir, name, Some(LOOPBACK)), recorder).unwrap() } else { start_no_route(dir, name, recorder) }
}

/// The report of a reading.
fn file_read(opened: bool) -> NodeEvent {
    NodeEvent::FileRead { opened }
}

/// The report of a file written for `peer`.
fn written(peer: u64, packet: &[u8]) -> NodeEvent {
    NodeEvent::FileWritten { peer, len: packet.len() as u64 }
}

/// A line written as a file while the peer is away opens once, with its
/// exact text, marked as a file; the second reading opens nothing.
#[test]
fn a_file_opens_once_with_its_exact_text() {
    let ip = LOOPBACK;
    let dir = scratch("file-once");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    // B away: no session can form.
    drop(b);

    // Leading and trailing white space and a tab: the line byte for byte.
    let text = "  over the gap, by hand: é ✓\t\n";
    // Its one `FileWritten`, for B and with the packet's length, between
    // fences around the request (review confirmation 9).
    let packet = file_out_once(&a, &ra, b_at_a, text.into()).unwrap();
    // A short line: the packet is padded to the floor (139 bytes, spec 06
    // rule 2; review confirmation 3, C3).
    assert_eq!(packet.len(), 139, "short file datagram must be padded to the floor");
    let path = dir.join("q7");
    mdp::file::write(&path, &packet).unwrap();

    let rb = Recorder::new();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let content = mdp::file::read(&path).unwrap();
    assert_eq!(content, packet, "the file is the packet, byte for byte");

    // Exactly the line, then `FileRead { opened: true }`, and no other
    // event up to a fence (review confirmation 13, C1).
    let line = filed(a_at_b, text);
    // Spec 01, "Confirmation" and check 14: the record is unconfirmed
    // until a message that authenticates under the peer's keys is
    // accepted; a file that opens is one.
    let confirmed = || peer_status(&b.status().unwrap(), a_at_b).confirmed;
    assert!(!confirmed(), "{}", rb.shown());
    read_opens(&b, &rb, &content, Some(line.clone()));
    assert!(confirmed(), "{}", rb.shown());

    // A second reading opens nothing.
    read_nothing(&b, &rb, &content);
    assert_eq!(b.status().unwrap().peers[0].delivered, 1);
    // Over B's whole run: the line once (review confirmation 8), and one
    // report per reading (review confirmation 9).
    let whole = fenced(&b, &rb);
    assert_eq!(deliveries(&whole), [&line], "{}", rb.shown());
    assert_eq!(file_reports(&whole), [file_read(true), file_read(false)], "{}", rb.shown());

    // Nor after the reader restarts on the same store.
    drop(b);
    let rb = Recorder::new();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    read_nothing(&b, &rb, &content);

    // An empty line is application data too (spec 06, "Reading": the
    // receiver delivers application data to the application; the core
    // seals it as data): it opens once as a file and is delivered, empty,
    // unlike a bare acknowledgement, which delivers nothing (review
    // confirmation 8, C2).
    let empty_line = file_out_once(&a, &ra, b_at_a, String::new()).unwrap();
    let empty = filed(a_at_b, "");
    read_opens(&b, &rb, &empty_line, Some(empty.clone()));
    read_nothing(&b, &rb, &empty_line);
    let whole = fenced(&b, &rb);
    assert_eq!(deliveries(&whole), [&empty], "{}", rb.shown());
    assert_eq!(file_reports(&whole), [file_read(false), file_read(true), file_read(false)], "{}", rb.shown());
    // Over A's whole run: one `FileWritten` per file asked for, each for B
    // with its own packet's length, and nothing else.
    assert_eq!(file_reports(&fenced(&a, &ra)), [written(b_at_a, &packet), written(b_at_a, &empty_line)], "{}", ra.shown());

    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// Damaged, foreign and own files open nothing and deliver nothing; the
/// genuine packet still opens after them, once.
#[test]
fn files_that_do_not_open_change_nothing() {
    let ip = LOOPBACK;
    let dir = scratch("file-bad");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let packet = file_out_once(&a, &ra, b_at_a, "the genuine one".into()).unwrap();
    // A's own file, read by A: it holds no tag of its own direction, and a
    // message the endpoint itself sent, returned to it, never confirms
    // (spec 01, "Confirmation").
    let confirmed = || peer_status(&a.status().unwrap(), b_at_a).confirmed;
    assert!(!confirmed(), "{}", ra.shown());
    read_nothing(&a, &ra, &packet);
    assert!(!confirmed(), "{}", ra.shown());
    // Over A's whole run: one report per request (review confirmation 9).
    assert_eq!(file_reports(&fenced(&a, &ra)), [written(b_at_a, &packet), file_read(false)], "{}", ra.shown());
    // The reader alone, quiet: its only peer is away.
    drop(a);
    let rb = Recorder::new();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    assert!(rb.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", rb.shown());
    let before = b.status().unwrap();

    let mut changed = packet.clone();
    *changed.last_mut().unwrap() ^= 0x01;
    let mut too_long = packet.clone();
    too_long.resize(1201, 0);
    let random: Vec<u8> = (0..100u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let bad: [(&str, Vec<u8>); 7] = [
        ("empty", Vec::new()),
        ("30 bytes", packet[..30].to_vec()),
        ("cut short by one byte", packet[..packet.len() - 1].to_vec()),
        ("one byte changed", changed),
        ("1201 bytes", too_long),
        // "Longer than 1200 bytes, of any size" (spec 06, "A hostile file").
        ("a mebibyte starting with the packet", [packet.as_slice(), &[0x5a; 1 << 20]].concat()),
        ("random", random),
    ];
    for (what, content) in &bad {
        // Up to a fence (a line for no pair, refused at once), nothing but
        // `FileRead { opened: false }`: no reason is said, before it or
        // after it (rule 7). A fence first: what is between is this
        // reading's alone. No change of state: the status, and every file
        // in the scratch directory (the store and beside it), are as they
        // were before this reading (rule 7, "no write to the medium";
        // review confirmation 17, C9).
        eprintln!("reading the file: {what}");
        let (files, status) = (stored(&dir), b.status().unwrap());
        read_nothing(&b, &rb, content);
        assert_eq!(b.status().unwrap(), status, "{what}: the status changed");
        assert!(stored(&dir) == files, "{what}: a file was written");
    }
    assert_eq!(b.status().unwrap(), before, "a file that does not open changes nothing");

    // The entry stayed through the damaged copies.
    let line = filed(a_at_b, "the genuine one");
    read_opens(&b, &rb, &packet, Some(line.clone()));
    read_nothing(&b, &rb, &packet);
    // Over B's whole run: that line once, and no other (review
    // confirmation 8); one report per reading (review confirmation 9).
    let whole = fenced(&b, &rb);
    assert_eq!(deliveries(&whole), [&line], "{}", rb.shown());
    let reads: Vec<NodeEvent> = bad.iter().map(|_| file_read(false)).chain([file_read(true), file_read(false)]).collect();
    assert_eq!(file_reports(&whole), reads, "{}", rb.shown());

    drop(b);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, rule 10, across bearers: a packet that arrived by UDP does not
/// open again from a file; a packet read from a file is dropped when the
/// same bytes arrive by UDP after it; and after the reader restarts none
/// of them opens again. The bytes are sent from a plain loopback socket.
#[test]
fn a_packet_opens_once_whatever_the_bearer() {
    let ip = LOOPBACK;
    let dir = scratch("file-cross");
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let texts = ["by udp first", "by file first", "the fence"];
    let packets: Vec<Vec<u8>> = texts.iter().map(|t| file_out_once(&a, &ra, b_at_a, (*t).into()).unwrap()).collect();
    // Over A's whole run: one `FileWritten` per request (review
    // confirmation 9).
    let writes: Vec<NodeEvent> = packets.iter().map(|p| written(b_at_a, p)).collect();
    assert_eq!(file_reports(&fenced(&a, &ra)), writes, "{}", ra.shown());
    drop(a);
    let rb = Recorder::new();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let to = b.status().unwrap().bound.unwrap();
    let socket = std::net::UdpSocket::bind((ip, 0)).unwrap();
    let by_udp = |text: &'static str| {
        move |e: &NodeEvent| matches!(e, NodeEvent::Delivered { peer, text: t, from: Some(_), via_inferred: Via::Direct, .. } if *peer == a_at_b && t == text)
    };

    // By UDP, then the same bytes as a file.
    socket.send_to(&packets[0], &to).unwrap();
    assert!(rb.wait(WAIT, by_udp(texts[0])).is_some(), "{}", rb.shown());
    read_nothing(&b, &rb, &packets[0]);

    // As a file, then the same bytes by UDP, then another packet by UDP
    // as a fence.
    read_opens(&b, &rb, &packets[1], Some(filed(a_at_b, texts[1])));
    socket.send_to(&packets[1], &to).unwrap();
    socket.send_to(&packets[2], &to).unwrap();
    assert!(rb.wait(WAIT, by_udp(texts[2])).is_some(), "{}", rb.shown());
    // Over B's whole run, up to a fence: each line once, by the bearer it
    // first came by (review confirmation 8).
    let events = fenced(&b, &rb);
    let second: Vec<NodeEvent> = events.iter().filter(|e| delivered(e, a_at_b, texts[1])).cloned().collect();
    assert!(matches!(&second[..], [NodeEvent::Delivered { via_inferred: Via::File, from: None, .. }]), "{second:?}");
    for text in [texts[0], texts[2]] {
        assert_eq!(copies(&events, a_at_b, text), 1, "{text}:\n{}", rb.shown());
    }
    assert_eq!(deliveries(&events).len(), 3, "{}", rb.shown());
    // One report per reading; the packets that came by UDP give none.
    assert_eq!(file_reports(&events), [file_read(false), file_read(true)], "{}", rb.shown());

    drop(b);
    let rb = Recorder::new();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    for packet in &packets {
        read_nothing(&b, &rb, packet);
    }
    assert_eq!(file_reports(&fenced(&b, &rb)), vec![file_read(false); 3], "{}", rb.shown());
    drop(b);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, rule 9: files have no order (three read last first each open,
/// once); and rule 4: a file adds no address, no `rx`, no relay and no
/// validation at the reader. Rule 2: two packets joined open nothing.
#[test]
fn files_open_in_any_order_and_add_no_address() {
    any_order(true);
}

/// The same with no route at either node: no socket at all (review
/// confirmation 17, C8).
#[test]
fn files_open_in_any_order_with_no_route() {
    any_order(false);
}

fn any_order(route: bool) {
    let dir = scratch(if route { "file-order" } else { "file-order-no-route" });
    let ra = Recorder::new();
    let a = start(&dir, "a", ra.clone(), route);
    let b = start(&dir, "b", Recorder::new(), route);
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let texts = ["one", "two", "three"];
    let packets: Vec<Vec<u8>> = texts.iter().map(|t| file_out_once(&a, &ra, b_at_a, (*t).into()).unwrap()).collect();
    let writes: Vec<NodeEvent> = packets.iter().map(|p| written(b_at_a, p)).collect();
    assert_eq!(file_reports(&fenced(&a, &ra)), writes, "{}", ra.shown());
    drop(a);
    let rb = Recorder::new();
    let b = start(&dir, "b", rb.clone(), route);
    let before = peer_status(&b.status().unwrap(), a_at_b);
    // Rule 2: two genuine packets in one file, within the length limit,
    // open nothing; the reader tries no prefix, suffix or second packet,
    // and both entries stay for the loop below (review confirmation 4, C1).
    let joined = [packets[0].as_slice(), packets[1].as_slice()].concat();
    assert!(joined.len() <= 1200);
    read_nothing(&b, &rb, &joined);
    for i in [2, 0, 1] {
        read_opens(&b, &rb, &packets[i], Some(filed(a_at_b, texts[i])));
    }
    // Over B's whole run: each line once, and nothing else (review
    // confirmation 8).
    let events = fenced(&b, &rb);
    assert_eq!(deliveries(&events).len(), 3, "{}", rb.shown());
    for text in texts {
        assert_eq!(copies(&events, a_at_b, text), 1, "{text}:\n{}", rb.shown());
    }
    // One report per reading (review confirmation 9).
    assert_eq!(file_reports(&events), [false, true, true, true].map(file_read), "{}", rb.shown());
    let after = peer_status(&b.status().unwrap(), a_at_b);
    assert_eq!(after.delivered, before.delivered + 3);
    assert_eq!(
        (&after.current_address, &after.candidates, after.relay_holder, after.validated),
        (&before.current_address, &before.candidates, before.relay_holder, before.validated),
        "a file adds no address"
    );
    drop(b);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, "A pairing payload on a file": a payload and a file are separate
/// operations, and the endpoint never guesses which one a byte string is for
/// (review confirmation 4, C2). With a ceremony open at B: another node's
/// payload handed to `file_in` is dropped and leaves the ceremony open; a
/// genuine file datagram, and a payload with one byte more, handed to the
/// ceremony are rejected and leave it open; the payload completes it, and
/// the datagram still opens as a file. Nothing here leaves the process but
/// loopback packets, and no payload is sent on any network.
#[test]
fn a_pairing_payload_and_a_file_are_separate() {
    let ip = LOOPBACK;
    let dir = scratch("file-payload");
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let packet = file_out_once(&a, &ra, b_at_a, "not a payload".into()).unwrap();
    assert_eq!(file_reports(&fenced(&a, &ra)), [written(b_at_a, &packet)], "{}", ra.shown());
    // Longer than any payload (36 + L, L at most 64): spec 01 rejects it
    // by its length, the case the spec states for a packet.
    assert!(packet.len() > 100, "{}", packet.len());
    drop(a);

    let rb = Recorder::new();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let rc = Recorder::new();
    let c = Node::start(config(&dir, "c", Some(ip)), rc.clone()).unwrap();
    let offer_b = b.pairing_start_v1().unwrap();
    let offer_c = c.pairing_start_v1().unwrap();
    assert!((36..=100).contains(&offer_c.payload.len()), "{}", offer_c.payload.len());

    // The payload to the file reader: dropped, nothing installed, and
    // nothing said but that nothing opened, not that it was a payload
    // (rule 7; review confirmation 5, C1).
    read_nothing(&b, &rb, &offer_c.payload);
    assert_eq!(b.status().unwrap().peers.len(), 1, "only A");

    // The datagram, and the payload with one byte more (spec 01: exactly
    // 36 + L bytes), to the ceremony: rejected, the ceremony stays open.
    assert!(matches!(b.pairing_complete_bytes(packet.clone()), Err(NodeError::PayloadRejected { .. })));
    let mut longer = offer_c.payload.clone();
    longer.push(0);
    assert!(matches!(b.pairing_complete_bytes(longer), Err(NodeError::PayloadRejected { .. })));
    assert_eq!(b.status().unwrap().peers.len(), 1, "only A");

    // The ceremony completes with the payload that was offered to the file
    // reader; the datagram that was offered to the ceremony opens as a file.
    let c_at_b = b.pairing_complete_bytes(offer_c.payload).unwrap().peer;
    assert_ne!(c_at_b, a_at_b);
    let b_at_c = c.pairing_complete_bytes(offer_b.payload).unwrap().peer;
    assert_eq!(b.status().unwrap().peers.len(), 2);
    let line = filed(a_at_b, "not a payload");
    read_opens(&b, &rb, &packet, Some(line.clone()));
    // Over B's whole run: that line once, and no other (review
    // confirmation 8). One report per reading: the ceremony's calls give
    // none (review confirmation 9).
    let whole = fenced(&b, &rb);
    assert_eq!(deliveries(&whole), [&line], "{}", rb.shown());
    assert_eq!(file_reports(&whole), [file_read(false), file_read(true)], "{}", rb.shown());
    // The ceremony the payload and the datagram were offered beside is the
    // one that made the new pair: C's record of B is from B's offer, made
    // before them, and a file C writes opens at B (review confirmation 18,
    // C13).
    let proof = file_out_once(&c, &rc, b_at_c, "same B offer".into()).unwrap();
    read_opens(&b, &rb, &proof, Some(filed(c_at_b, "same B offer")));

    drop((b, c));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, rule 6: "The file bearer takes a packet only at a request of the
/// application for that pair." With two pairs installed, a file is sealed
/// for the pair it was asked for, not another (review confirmation 10, C1):
/// A is paired with B and with C, which are not paired with each other. A
/// file A writes for B opens nothing at C and opens once at B, with its
/// text, from A's handle at B; the reverse for C. And a reader with two
/// pairs says which one a file came from: at A, a file from B is delivered
/// as from B's handle, one from C as from C's. No session forms (each
/// writer's peer is away), and nothing binds but loopback.
#[test]
fn a_file_is_sealed_for_the_pair_asked_for() {
    let ip = LOOPBACK;
    let dir = scratch("file-two-pairs");
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let c = Node::start(config(&dir, "c", Some(ip)), Recorder::new()).unwrap();
    let (c_at_a, a_at_c) = pair_nodes(&a, &c);
    drop(c);
    assert_ne!(b_at_a, c_at_a);
    assert_eq!(a.status().unwrap().peers.len(), 2);

    // A writes one file for each pair; C's is written second, so that a
    // wrapper sealing for the first pair installed would seal it for B.
    let to_b = file_out_once(&a, &ra, b_at_a, "for B only".into()).unwrap();
    let to_c = file_out_once(&a, &ra, c_at_a, "for C only".into()).unwrap();
    assert_eq!(file_reports(&fenced(&a, &ra)), [written(b_at_a, &to_b), written(c_at_a, &to_c)], "{}", ra.shown());
    drop(a);

    // A away: B and C each write a file for A.
    let (rb, rc) = (Recorder::new(), Recorder::new());
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let c = Node::start(config(&dir, "c", Some(ip)), rc.clone()).unwrap();
    let from_b = file_out_once(&b, &rb, a_at_b, "from B".into()).unwrap();
    let from_c = file_out_once(&c, &rc, a_at_c, "from C".into()).unwrap();

    // Each file read first at the node it was not written for: it opens
    // nothing there. Then at its own: it opens, once, from A.
    read_nothing(&c, &rc, &to_b);
    let at_b = filed(a_at_b, "for B only");
    read_opens(&b, &rb, &to_b, Some(at_b.clone()));
    read_nothing(&b, &rb, &to_c);
    let at_c = filed(a_at_c, "for C only");
    read_opens(&c, &rc, &to_c, Some(at_c.clone()));
    // And not again, at either.
    read_nothing(&b, &rb, &to_b);
    read_nothing(&c, &rc, &to_c);
    // Over each run: its own line once, and no other; one report per
    // request, in order.
    let whole = fenced(&b, &rb);
    assert_eq!(deliveries(&whole), [&at_b], "{}", rb.shown());
    assert_eq!(file_reports(&whole), [written(a_at_b, &from_b), file_read(true), file_read(false), file_read(false)], "{}", rb.shown());
    let whole = fenced(&c, &rc);
    assert_eq!(deliveries(&whole), [&at_c], "{}", rc.shown());
    assert_eq!(file_reports(&whole), [written(a_at_c, &from_c), file_read(false), file_read(true), file_read(false)], "{}", rc.shown());
    drop((b, c));

    // A, with both pairs, reads the file from C and then the one from B:
    // each is delivered as from its own writer's handle.
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let of_c = filed(c_at_a, "from C");
    read_opens(&a, &ra, &from_c, Some(of_c.clone()));
    let of_b = filed(b_at_a, "from B");
    read_opens(&a, &ra, &from_b, Some(of_b.clone()));
    let whole = fenced(&a, &ra);
    assert_eq!(deliveries(&whole), [&of_c, &of_b], "{}", ra.shown());
    assert_eq!(file_reports(&whole), [file_read(true), file_read(true)], "{}", ra.shown());
    let status = a.status().unwrap();
    assert_eq!((peer_status(&status, b_at_a).delivered, peer_status(&status, c_at_a).delivered), (1, 1));

    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}

/// A line offered as a file while an older line waits for the same peer
/// (no route) leaves that line waiting: a file request is no outbox retry.
/// The file carries the line offered with it, not the waiting one (review,
/// C1). The waiting line still gets exactly one final report, when the
/// pair is removed. The waiting line spends no counter (it is not sealed
/// silently, file or not), and the file request spends exactly one (A's
/// `sealed_next` for B; review confirmation 22, C4).
///
/// Neither node has a route, so neither has a socket (spec 06: "A sealed
/// datagram can cross a gap that no network crosses"; review confirmation
/// 15, C1). The writer still makes the file ("a datagram offered with a
/// file is made even when no address and no holder would take it"), and
/// the reader still opens it once, as any packet with no source address;
/// a second reading opens nothing.
#[test]
fn a_file_leaves_a_waiting_line_waiting() {
    let dir = scratch("file-outbox");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), Box::new(|_| None)).unwrap();
    // B stays, with no route either: nothing reaches B but the file, and
    // B reads it with no socket.
    let b = Node::start_with_route_probe(config(&dir, "b", None), rb.clone(), Box::new(|_| None)).unwrap();
    assert_eq!(a.status().unwrap().bound, None, "{}", ra.shown());
    assert_eq!(b.status().unwrap().bound, None, "{}", rb.shown());
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    // The next counter A would seal for B: a waiting line spends none, and
    // the one file request spends exactly one (review confirmation 22, C4).
    let sealed_next = || peer_status(&a.status().unwrap(), b_at_a).sealed_next;
    let n = sealed_next();
    let id = a.send(b_at_a, "waits".into()).unwrap();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::NotSent { id: i, waits: true, .. } if *i == id)).is_some(), "{}", ra.shown());
    // Counted from A's first event: over the line's whole life, not over
    // an interval of it (review confirmation 8, C1).
    let finals = || finals_of(&ra.since(0), id).len();

    // A line sent the ordinary way makes no file, even with no other way
    // to send it (spec 06: "An endpoint never writes a file because a
    // packet could not be sent another way"; review confirmation 7, C2).
    assert!(file_reports(&fenced(&a, &ra)).is_empty(), "{}", ra.shown());
    // Nor is the waiting line sealed silently, as a file no one asked for
    // and no one is told of: no counter spent (review confirmation 22, C4).
    assert_eq!(sealed_next(), n, "the waiting line was sealed");

    // The request's one `FileWritten` is between fences around it.
    let packet = file_out_once(&a, &ra, b_at_a, "as a file".into()).unwrap();
    assert_eq!(sealed_next(), n + 1, "the file request sealed other than one packet");
    // Rule 7, with no socket either: a file that does not open says only
    // that, and changes nothing; the genuine file still opens after them.
    let before = b.status().unwrap();
    let mut changed = packet.clone();
    *changed.last_mut().unwrap() ^= 0x01;
    let mut too_long = packet.clone();
    too_long.resize(1201, 0);
    let bad = [Vec::new(), packet[..30].to_vec(), packet[..packet.len() - 1].to_vec(), changed, too_long];
    for content in &bad {
        let (files, status) = (stored(&dir), b.status().unwrap());
        read_nothing(&b, &rb, content);
        assert_eq!(b.status().unwrap(), status, "{} bytes: the status changed", content.len());
        assert!(stored(&dir) == files, "{} bytes: a file was written", content.len());
    }
    assert_eq!(b.status().unwrap(), before, "a file that does not open changes nothing");
    read_opens(&b, &rb, &packet, Some(filed(a_at_b, "as a file")));
    // Rule 10, with no socket either: a second reading opens nothing.
    read_nothing(&b, &rb, &packet);
    // The one file written is the one asked for, and it carries only its
    // own line: the waiting line was never delivered.
    assert_eq!(file_reports(&fenced(&a, &ra)), [written(b_at_a, &packet)], "{}", ra.shown());
    let b_events = fenced(&b, &rb);
    let reads: Vec<NodeEvent> = bad.iter().map(|_| file_read(false)).chain([file_read(true), file_read(false)]).collect();
    assert_eq!(file_reports(&b_events), reads, "{}", rb.shown());
    assert_eq!(copies(&b_events, a_at_b, "waits"), 0, "{}", rb.shown());
    assert_eq!(copies(&b_events, a_at_b, "as a file"), 1, "{}", rb.shown());
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).waiting, 1, "the older line still waits");
    assert_eq!(finals(), 0, "{}", ra.shown());

    let mark = ra.mark();
    assert_eq!(a.remove_pair(b_at_a), Ok(true));
    fence(&a, &ra, mark);
    // Exactly one final report over the line's whole life: the one the
    // removal gives (review confirmation 8, C1).
    assert_eq!(finals(), 1, "{}", ra.shown());
    assert!(ra.since(mark).contains(&NodeEvent::NotSent { peer: b_at_a, id, reason: NotSentReason::UnknownPeer, waits: false }));
    // The removal is no file request: still the one report.
    assert_eq!(file_reports(&ra.since(0)), [written(b_at_a, &packet)], "{}", ra.shown());
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, rule 2 and check 8: a 1201-byte file whose first 1200 bytes are
/// a valid packet opens nothing; the packet itself still opens.
#[test]
fn a_valid_packet_with_one_byte_more_opens_nothing() {
    one_byte_more(true);
}

/// The same with no route at either node (review confirmation 17, C8): a
/// reader with no socket tries no prefix either.
#[test]
fn a_valid_packet_with_one_byte_more_opens_nothing_with_no_route() {
    one_byte_more(false);
}

fn one_byte_more(route: bool) {
    let dir = scratch(if route { "file-1201" } else { "file-1201-no-route" });
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = start(&dir, "a", ra.clone(), route);
    let b = start(&dir, "b", rb.clone(), route);
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let packet = file_out_once(&a, &ra, b_at_a, "x".repeat(1169)).unwrap();
    assert_eq!(packet.len(), 1200);
    assert_eq!(file_reports(&fenced(&a, &ra)), [written(b_at_a, &packet)], "{}", ra.shown());
    let rb = Recorder::new();
    let b = start(&dir, "b", rb.clone(), route);
    let mut longer = packet.clone();
    longer.push(0);
    read_nothing(&b, &rb, &longer);
    // The entry stayed. The delivered line is the whole of the longest
    // text, not only its envelope (review confirmation 6, C2).
    let line = filed(a_at_b, &"x".repeat(1169));
    read_opens(&b, &rb, &packet, Some(line.clone()));
    // Over B's whole run: that line once (review confirmation 8), and one
    // report per reading (review confirmation 9).
    let whole = fenced(&b, &rb);
    assert_eq!(deliveries(&whole), [&line], "{}", rb.shown());
    assert_eq!(file_reports(&whole), [file_read(false), file_read(true)], "{}", rb.shown());
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, check 12: at `n = a + W` (64 files, none acknowledged) a line
/// offered with a file is refused for no credit, as an error and as
/// `FileRefused`, and nothing is sealed.
#[test]
fn files_stop_at_the_credit_limit() {
    let ip = LOOPBACK;
    let dir = scratch("file-credit");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, _) = pair_nodes(&a, &b);
    drop(b);
    // Each request between fences: its one `FileWritten`, for B, with its
    // packet's length (review confirmation 9, C1).
    let mut reports = Vec::new();
    for i in 0..64 {
        let packet = file_out_once(&a, &ra, b_at_a, format!("file {i}")).unwrap_or_else(|e| panic!("file {i}: {e}"));
        reports.push(written(b_at_a, &packet));
    }
    let before = peer_status(&a.status().unwrap(), b_at_a).sealed_next;
    // The refusal between fences: its `FileRefused` and no `FileWritten`.
    let refused = file_out_once(&a, &ra, b_at_a, "one too many".into());
    assert_eq!(refused, Err(NodeError::FileRefused { reason: FileRefusal::NoCredit }));
    reports.push(NodeEvent::FileRefused { peer: b_at_a, reason: FileRefusal::NoCredit });
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_next, before, "nothing sealed");
    // Over A's whole run, up to a fence: 64 files said written, one per
    // file made, and the refusal, in order.
    let whole = fenced(&a, &ra);
    assert_eq!(whole.iter().filter(|e| matches!(e, NodeEvent::FileWritten { .. })).count(), 64, "{}", ra.shown());
    assert_eq!(file_reports(&whole), reports, "{}", ra.shown());
    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}

/// A line too long and an unknown pair are refused, with the reason, as an
/// error and as `FileRefused`, and nothing is sealed. (A current session,
/// `CurrentSession`, needs a session, which loopback hints do not give:
/// `tests/nodes.rs` covers it on the LAN address, and the reason's mapping
/// is a unit test in `src/lib.rs`.)
#[test]
fn refusals_say_why() {
    let ip = LOOPBACK;
    let dir = scratch("file-refused");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, _) = pair_nodes(&a, &b);

    // Each refusal between fences: its one `FileRefused`, with the peer
    // and the reason, and no `FileWritten` (review confirmation 9).
    let refused = |peer: u64, text: String, reason: FileRefusal| {
        assert_eq!(file_out_once(&a, &ra, peer, text), Err(NodeError::FileRefused { reason }));
    };
    refused(b_at_a, "x".repeat(1170), FileRefusal::TooLong);
    refused(99, "to nobody".into(), FileRefusal::UnknownPeer);
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_next, 0, "nothing was sealed");
    // 1169 bytes, the most one datagram carries, is taken.
    let packet = file_out_once(&a, &ra, b_at_a, "x".repeat(1169)).unwrap();
    assert_eq!(packet.len(), 1200);
    // Over A's whole run: one report per request, in order.
    let reports = [
        NodeEvent::FileRefused { peer: b_at_a, reason: FileRefusal::TooLong },
        NodeEvent::FileRefused { peer: 99, reason: FileRefusal::UnknownPeer },
        written(b_at_a, &packet),
    ];
    assert_eq!(file_reports(&fenced(&a, &ra)), reports, "{}", ra.shown());

    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// `mdp-demo` and a node exchange files both ways, with no session between
/// them: each file opens once, with its exact text, and not a second time.
#[test]
fn files_cross_between_a_node_and_mdp_demo() {
    let ip = LOOPBACK;
    let dir = scratch("file-interop");
    let demo_dir = dir.join("demo");
    // The demo runs in `dir`: the names it is given are relative.
    let (to_demo, to_node) = (dir.join("k2p"), dir.join("zz9"));
    let config_a = config(&dir, "a", Some(ip));
    let ra = Recorder::new();
    let a = Node::start(config_a.clone(), ra.clone()).unwrap();
    let demo_at_a = pair_with_demo(&a, &demo_dir, &dir.join("payloads"), ip, false);

    // The node writes while the demo is not running, then stops.
    let packet = file_out_once(&a, &ra, demo_at_a, "node to demo".into()).unwrap();
    assert_eq!(file_reports(&fenced(&a, &ra)), [written(demo_at_a, &packet)], "{}", ra.shown());
    mdp::file::write(&to_demo, &packet).unwrap();
    drop(a);

    let mut demo = Demo::run(&demo_dir, false);
    assert!(demo.wait_for("event: ready", WAIT).is_some(), "{}", demo.shown());
    demo.type_line("/file-out zz9 demo to node");
    let written = demo.wait_for("event: file_", WAIT).unwrap_or_else(|| panic!("{}", demo.shown()));
    assert!(written.starts_with("event: file_written peer=1 path=zz9 "), "{written}");

    // Every line the demo printed for the reading: one delivery, exactly
    // this one, before its `file_read`.
    let delivered_since = |demo: &Demo, mark: usize| -> Vec<String> {
        demo.seen_since(mark).iter().filter(|l| l.starts_with("event: delivered")).cloned().collect()
    };
    let mark = demo.mark();
    demo.type_line("/file-in k2p");
    let result = demo.wait_for("event: file_read", WAIT).unwrap_or_else(|| panic!("{}", demo.shown()));
    assert_eq!(result, "event: file_read path=k2p result=opened");
    let expected = format!("event: delivered peer=1 len=12 hex={} via=file", hex("node to demo"));
    assert_eq!(delivered_since(&demo, mark), std::slice::from_ref(&expected), "{}", demo.shown());

    let mark = demo.mark();
    demo.type_line("/file-in k2p");
    let result = demo.wait_for("event: file_read", WAIT).unwrap_or_else(|| panic!("{}", demo.shown()));
    assert_eq!(result, "event: file_read path=k2p result=nothing");
    assert!(delivered_since(&demo, mark).is_empty(), "{}", demo.shown());
    // Every line the demo printed up to its second `file_read`: the line
    // once (review confirmation 8).
    assert_eq!(delivered_since(&demo, 0), [expected], "{}", demo.shown());
    demo.quit();

    // The node, started again, reads the demo's file.
    let ra = Recorder::new();
    let a = Node::start(config_a, ra.clone()).unwrap();
    let content = mdp::file::read(&to_node).unwrap();
    let line = filed(demo_at_a, "demo to node");
    read_opens(&a, &ra, &content, Some(line.clone()));
    read_nothing(&a, &ra, &content);
    // Over the node's whole run: the line once (review confirmation 8), and
    // one report per reading (review confirmation 9).
    let whole = fenced(&a, &ra);
    assert_eq!(deliveries(&whole), [&line], "{}", ra.shown());
    assert_eq!(file_reports(&whole), [file_read(true), file_read(false)], "{}", ra.shown());

    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}

/// A file that opens with no line (spec 06, "Reading": "A file that opens
/// is processed as any packet with no source address"), and credit that
/// comes back by file (spec 06, "No acknowledgement path": "Any sealed or
/// session datagram of the reader's that later opens at the writer
/// restores credit as far as the reader has opened the writer's
/// datagrams, by whatever bearer they came"). The node writes 64 files for
/// the demo (`n = a + W`), and the 65th is refused for no credit. The demo
/// reads 32 of them (`W / 2`, so it owes an acknowledgement) and writes the
/// bare acknowledgement as a file (`/ack-file`); the node opens it once,
/// delivers nothing, and its acknowledged counter is then exactly 32, the
/// 32 unread files not acknowledged; a file can be written again (review
/// confirmation 17, C10).
#[test]
fn an_acknowledgement_file_opens_with_no_line() {
    credit_comes_back_by_file(false);
}

/// The same, with the demo's answer an ordinary line written as a file
/// (`/file-out`): it is delivered once, as from a file, and it carries
/// the acknowledgement as far as the demo read, 32 (review confirmation 17,
/// C10).
#[test]
fn a_data_file_from_the_reader_returns_credit() {
    credit_comes_back_by_file(true);
}

fn credit_comes_back_by_file(reply: bool) {
    let ip = LOOPBACK;
    let dir = scratch(if reply { "file-ack-reply" } else { "file-ack" });
    let demo_dir = dir.join("demo");
    let config_a = config(&dir, "a", Some(ip));
    let ra = Recorder::new();
    let a = Node::start(config_a.clone(), ra.clone()).unwrap();
    let demo_at_a = pair_with_demo(&a, &demo_dir, &dir.join("payloads"), ip, false);
    let mut writes = Vec::new();
    for i in 0..64 {
        let packet = file_out_once(&a, &ra, demo_at_a, format!("{i}")).unwrap();
        writes.push(written(demo_at_a, &packet));
        mdp::file::write(&dir.join(format!("d{i}")), &packet).unwrap();
    }
    // At `n = a + W`: refused, nothing sealed.
    let refused = file_out_once(&a, &ra, demo_at_a, "one too many".into());
    assert_eq!(refused, Err(NodeError::FileRefused { reason: FileRefusal::NoCredit }));
    writes.push(NodeEvent::FileRefused { peer: demo_at_a, reason: FileRefusal::NoCredit });
    assert_eq!(file_reports(&fenced(&a, &ra)), writes, "{}", ra.shown());
    drop(a);

    let mut demo = Demo::run(&demo_dir, false);
    assert!(demo.wait_for("event: ready", WAIT).is_some(), "{}", demo.shown());
    for i in 0..32 {
        demo.type_line(&format!("/file-in d{i}"));
        let result = demo.wait_for("event: file_read", WAIT).unwrap_or_else(|| panic!("{}", demo.shown()));
        assert_eq!(result, format!("event: file_read path=d{i} result=opened"));
    }
    demo.type_line(if reply { "/file-out ack reply" } else { "/ack-file ack" });
    let said = demo.wait_for("event: file_", WAIT).unwrap_or_else(|| panic!("{}", demo.shown()));
    assert!(said.starts_with("event: file_written peer=1 path=ack "), "{said}\n{}", demo.shown());
    demo.quit();

    let ra = Recorder::new();
    let a = Node::start(config_a, ra.clone()).unwrap();
    let before = peer_status(&a.status().unwrap(), demo_at_a);
    assert_eq!((before.sealed_next, before.sealed_acknowledged), (64, 0), "{before:?}");
    let ack = mdp::file::read(&dir.join("ack")).unwrap();
    // Opens, and says only that (and the line, if it carries one): no
    // other event up to a fence.
    let line = reply.then(|| filed(demo_at_a, "reply"));
    read_opens(&a, &ra, &ack, line.clone());
    let after = peer_status(&a.status().unwrap(), demo_at_a);
    assert_eq!((after.sealed_next, after.sealed_acknowledged), (64, 32), "{before:?}\n{after:?}");
    assert_eq!(after.delivered, before.delivered + u64::from(reply));
    read_nothing(&a, &ra, &ack);
    // The credit is back: a file can be written again.
    let again = file_out_once(&a, &ra, demo_at_a, "credit returned".into()).unwrap();
    // The line, if any, once, at no other point of the node's run, after
    // a `FileRead` included: the second `read` ended at a fence (review,
    // C2).
    let whole = fenced(&a, &ra);
    assert_eq!(deliveries(&whole), line.iter().collect::<Vec<_>>(), "{}", ra.shown());
    // One report per request (review confirmation 9).
    assert_eq!(file_reports(&whole), [file_read(true), file_read(false), written(demo_at_a, &again)], "{}", ra.shown());
    // The file written with the returned credit carries its line: read at
    // the demo, the reader that gave the credit back, it opens on its first
    // presentation with exactly one delivery of "credit returned" (review
    // confirmation 20, C3: the report alone would pass for an empty file of
    // matching length). It is not presented a second time here (review
    // confirmation 21, C3).
    mdp::file::write(&dir.join("recovered"), &again).unwrap();
    drop(a);
    let mut demo = Demo::run(&demo_dir, false);
    assert!(demo.wait_for("event: ready", WAIT).is_some(), "{}", demo.shown());
    let mark = demo.mark();
    demo.type_line("/file-in recovered");
    let result = demo.wait_for("event: file_read", WAIT).unwrap_or_else(|| panic!("{}", demo.shown()));
    assert_eq!(result, "event: file_read path=recovered result=opened", "{}", demo.shown());
    let expected = format!("event: delivered peer=1 len=15 hex={} via=file", hex("credit returned"));
    let delivered: Vec<String> = demo.seen_since(mark).iter().filter(|l| l.starts_with("event: delivered")).cloned().collect();
    assert_eq!(delivered, [expected], "{}", demo.shown());
    demo.quit();

    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 03 and spec 06, "Reading": a file that opens adds to the reader's
/// sealed debt as any packet does, and "If opening it brings the sealed
/// debt to `W / 2`, the acknowledgement is owed and is sent when some
/// bearer will take it" (spec 04, rule 10: with no current address, a bare
/// acknowledgement goes to the most recently heard candidate). The node is
/// the reader here (review confirmation 18, C10): A (no route) writes 32
/// files for B (on loopback). The first reaches B over UDP from a plain
/// socket, so that the socket's address is B's one heard candidate for A:
/// the destination the test observes. B reads the other 31 from files.
/// After each of the first 31 opened, nothing reaches the socket; the
/// 32nd brings the debt to 32 and B sends the acknowledgement there. Read
/// at A from a file, it opens with no line and A's acknowledged counter is
/// then exactly 32. (With no destination at all the reader need not
/// answer: the no-route tests.)
#[test]
fn the_reader_sends_its_acknowledgement_at_half_the_window() {
    let dir = scratch("file-ack-threshold");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = start_no_route(&dir, "a", ra.clone());
    let b = start(&dir, "b", rb.clone(), true);
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let files: Vec<Vec<u8>> = (0..32).map(|i| file_out_once(&a, &ra, b_at_a, format!("file {i}")).unwrap()).collect();
    let to = b.status().unwrap().bound.unwrap();
    let socket = std::net::UdpSocket::bind((LOOPBACK, 0)).unwrap();
    let from = socket.local_addr().unwrap().to_string();
    let by_udp = NodeEvent::Delivered {
        peer: a_at_b,
        data: b"file 0".to_vec(),
        text: "file 0".into(),
        from: Some(from.clone()),
        via_inferred: Via::Direct,
    };
    // One datagram, best effort: the same bytes again, a bounded number of
    // times, until it is delivered (a copy after that is a replay).
    let mut sent = 0;
    loop {
        socket.send_to(&files[0], &to).unwrap();
        sent += 1;
        if rb.wait(if sent < OFFERS { OFFER_EVERY } else { WAIT }, |e| *e == by_udp).is_some() {
            break;
        }
        assert!(sent < OFFERS, "file 0 did not arrive:\n{}", rb.shown());
    }
    let s = peer_status(&b.status().unwrap(), a_at_b);
    assert_eq!(s.candidates.iter().map(|c| c.address.as_str()).collect::<Vec<_>>(), [from.as_str()], "{s:?}");
    socket.set_nonblocking(true).unwrap();
    let mut buffer = [0u8; 2048];
    let nothing = |socket: &std::net::UdpSocket, buffer: &mut [u8]| {
        let answer = socket.recv_from(buffer);
        matches!(&answer, Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    };
    for (i, file) in files.iter().enumerate().take(31).skip(1) {
        read_opens(&b, &rb, file, Some(filed(a_at_b, &format!("file {i}"))));
        assert!(nothing(&socket, &mut buffer), "file {i}: B sent something before its debt reached 32");
    }
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(std::time::Duration::from_millis(500))).unwrap();
    assert!(nothing(&socket, &mut buffer), "B sent something before its debt reached 32");
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_acknowledged, 0);

    read_opens(&b, &rb, &files[31], Some(filed(a_at_b, "file 31")));
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let (n, _) = socket.recv_from(&mut buffer).unwrap_or_else(|e| panic!("no acknowledgement: {e}\n{}", rb.shown()));
    let ack = buffer[..n].to_vec();
    // Spec 01, check 14: confirmed when the endpoint "first accepts a
    // message that authenticates": A has accepted nothing from B before, and
    // the acknowledgement carries no data (review confirmation 19, C10).
    let before = peer_status(&a.status().unwrap(), b_at_a);
    assert!(!before.confirmed, "{before:?}");
    read_opens(&a, &ra, &ack, None);
    let after = peer_status(&a.status().unwrap(), b_at_a);
    assert_eq!((after.sealed_next, after.sealed_acknowledged), (32, 32), "{after:?}");
    assert!(after.confirmed, "{after:?}");
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// The panic `call` ends in, which must say that a path is on a network
/// share or mount (a refusal of `refuse_a_share`), named `what`.
fn refused_as_on_a_network(what: &str, call: &dyn Fn()) {
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).expect_err(what);
    let said = panic.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(said.contains("is on a network share"), "{what}: {said}");
}

/// The names in `dir` that begin with `prefix`.
fn names_from(dir: &std::path::Path, prefix: &str) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|entries| entries.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(prefix)).collect())
        .unwrap_or_default()
}

/// What the fixtures do with a network directory `net` (named as a path a
/// test can see as being on a network) for the scratch directory `dir`: the
/// payload writer refuses before writing (no payload file, no temporary
/// file); the demo pairing refuses before its payload directory is made,
/// the demo started or the node's ceremony begun (the node has none open
/// afterwards); the payload reader refuses at its first look, before the
/// file is there; and the scratch helper refuses before making its
/// directory. Each refusal is a panic that says the path is on a network.
fn the_fixtures_refuse(dir: &std::path::Path, net: &std::path::Path) {
    refused_as_on_a_network("write_whole", &|| write_whole(&net.join("node.payload"), b"a payload"));
    assert!(names_from(net, "node.payload").is_empty(), "a payload file was written: {:?}", names_from(net, "node.payload"));
    let ra = Recorder::new();
    let a = start_no_route(dir, "a", ra.clone());
    refused_as_on_a_network("pair_with_demo", &|| {
        pair_with_demo(&a, &dir.join("demo"), &net.join("payloads"), LOOPBACK, false);
    });
    assert!(!net.join("payloads").exists(), "the payload directory was made");
    assert!(!dir.join("demo").exists(), "the demo's store was made");
    assert_eq!(a.pairing_complete_text("AAAA".into()), Err(NodeError::NoCeremony), "the node's ceremony began");
    drop(a);
    refused_as_on_a_network("read_when_there", &|| {
        read_when_there(&net.join("demo.payload"), std::time::Duration::from_millis(1));
    });
    refused_as_on_a_network("scratch_in", &|| {
        scratch_in(&net.join("tests"), "share");
    });
    assert!(!net.join("tests").exists(), "the scratch directory was made");
}

/// Spec 01, "The channel": "A payload generated by this in-person ceremony
/// MUST NOT be sent on a network bearer", for the tests' own payload files
/// (review confirmation 22, C1; confirmation 23, C1, C5): a file written on
/// a network share or mount is sent to its server. Local paths, absolute or
/// relative, made or not, are not on a network; on Windows a path that
/// names a share is. Then [`the_fixtures_refuse`] a network directory: on
/// Windows this machine's own administrative share of the scratch directory
/// (the same disk reached as a share, `\\localhost\E$\...`), and, where a
/// symbolic link may be made, a link to that share in the scratch
/// directory, which only resolution shows to be one; on Linux the
/// directory named by `MDP_TEST_NETWORK_DIR` (a network mount the run made,
/// as `mdp-demo`'s tests take it), named directly and through a link to it,
/// and a link in it to a local file, which only the check of the
/// directory shows to be written on a network. On Unix, not as root, a
/// path under a directory that may not be searched cannot be resolved, and
/// is refused as on a network. Each case is skipped, with a note, where it
/// cannot be made. What the system does not show (a
/// network file system presented as a local one) is not tested: the tests
/// are run on this machine's own storage.
#[test]
fn a_pairing_payload_file_is_never_put_on_a_share() {
    use std::path::PathBuf;
    #[cfg(windows)]
    use std::path::Path;
    let dir = scratch("payload-share");
    for local in [dir.clone(), dir.join("payloads").join("node.payload"), PathBuf::from("node.payload")] {
        assert!(!on_a_share(&local), "{}", local.display());
    }
    #[cfg(windows)]
    {
        for named in [r"\\server\share\node.payload", r"\\?\UNC\server\share\node.payload", r"\\localhost\C$\node.payload"] {
            assert!(on_a_share(Path::new(named)), "{named}");
        }
        let text = dir.to_string_lossy().into_owned();
        let share = match text.split_once(":\\") {
            Some((drive, rest)) if drive.len() == 1 => Some(PathBuf::from(format!(r"\\localhost\{drive}$\{rest}"))),
            _ => None,
        };
        match share.filter(|s| std::fs::metadata(s).is_ok()) {
            Some(share) => {
                the_fixtures_refuse(&dir, &share);
                // Resolved to a share (review confirmation 23, C5): a link
                // whose name shows no share.
                let alias = dir.join("share-alias");
                if std::os::windows::fs::symlink_dir(&share, &alias).is_ok() {
                    assert!(on_a_share(&alias.join("not-created.payload")));
                    refused_as_on_a_network("resolved share", &|| write_whole(&alias.join("not-created.payload"), b"fixture"));
                    assert!(names_from(&dir, "not-created.payload").is_empty());
                    std::fs::remove_dir(alias).unwrap();
                } else {
                    eprintln!("{text}: share symlink unavailable (no symbolic link privilege); the resolved-share case is not run");
                }
            }
            None => eprintln!("{text}: no \\\\localhost administrative share here; the share cases are not run"),
        }
    }
    // What cannot be resolved is not taken to be local (review confirmation
    // 23, C1): a path under a directory this user may not search (Unix, not
    // as root, who may).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let closed = dir.join("closed");
        std::fs::create_dir(&closed).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let inside = closed.join("x").join("node.payload");
        if std::fs::symlink_metadata(closed.join("x")).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
            assert!(on_a_network(&inside).is_err());
            assert!(on_a_share(&inside), "a path that cannot be resolved is taken as on a network");
            refused_as_on_a_network("a path that cannot be resolved", &|| write_whole(&inside, b"a payload"));
        } else {
            eprintln!("{}: searchable without permission (root): the unresolvable-path case is not run", closed.display());
        }
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(unix)]
    match std::env::var_os("MDP_TEST_NETWORK_DIR").map(PathBuf::from).filter(|net| !net.as_os_str().is_empty()) {
        Some(net) => {
            let net = net.join(format!("ffi-{}", std::process::id()));
            std::fs::create_dir_all(&net).unwrap();
            assert!(on_a_share(&net) && on_a_share(&net.join("node.payload")), "{}", net.display());
            the_fixtures_refuse(&dir, &net);
            // Resolved to the mount: a link in the scratch directory.
            let alias = dir.join("net-alias");
            std::os::unix::fs::symlink(&net, &alias).unwrap();
            assert!(on_a_share(&alias.join("node.payload")));
            the_fixtures_refuse(&dir, &alias);
            // A link on the mount to a local file: the file resolves to
            // local storage; its directory, where the temporary file would
            // be made, is on the network.
            let local = dir.join("local.payload");
            std::fs::write(&local, b"keep").unwrap();
            let link = net.join("link.payload");
            if std::os::unix::fs::symlink(&local, &link).is_ok() && on_a_network(&link).is_ok_and(|n| !n) {
                refused_as_on_a_network("a link on the mount to a local file", &|| write_whole(&link, b"a payload"));
                assert_eq!(std::fs::read(&local).unwrap(), b"keep");
                assert_eq!(names_from(&net, "link.payload").len(), 1, "{:?}", names_from(&net, "link.payload"));
            } else {
                eprintln!("{}: no link to a local file on this mount; the directory case is not run", net.display());
            }
            let _ = std::fs::remove_file(&link);
            let _ = std::fs::remove_dir_all(&net);
        }
        None => eprintln!("MDP_TEST_NETWORK_DIR not set: the network mount cases are not run"),
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The mount table read as `mdp-demo` reads it (review confirmation 23,
/// C1), on synthetic tables, on every system: a path under an NFS mount is
/// on a network, one under the local root is not; the deepest mount point
/// that holds the path decides, whole components compared, and of two on
/// one point the later; an escaped mount point is read back; a FUSE mount
/// from a host is a network one, one with no host is not; a table that does
/// not read, or holds no mount for the path, is an error (refused by the
/// caller).
#[test]
fn the_mount_table_tells_a_network_file_system() {
    use std::path::Path;
    let table = b"1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /work rw - nfs4 host:/export rw\n";
    assert!(mounted_from_a_network(table, Path::new("/work/payloads")).unwrap());
    assert!(!mounted_from_a_network(table, Path::new("/home/payloads")).unwrap());
    assert!(!mounted_from_a_network(table, Path::new("/workshop/payloads")).unwrap(), "whole components");
    let deeper = b"1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /work rw - nfs4 host:/export rw\n3 2 0:3 / /work/local rw - tmpfs tmpfs rw\n";
    assert!(!mounted_from_a_network(deeper, Path::new("/work/local/node.payload")).unwrap());
    let hidden = b"1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /work rw - ext4 /dev/sdb rw\n3 1 0:3 / /work rw shared:7 - cifs //server/share rw\n";
    assert!(mounted_from_a_network(hidden, Path::new("/work/a")).unwrap(), "the later mount on one point");
    let escaped = b"1 0 0:1 / / rw - ext4 /dev/root rw\n2 1 0:2 / /my\\040files rw - fuse.sshfs user@host:/dir rw\n";
    assert!(mounted_from_a_network(escaped, Path::new("/my files/a")).unwrap());
    assert!(network_file_system(b"fuse", b"https://host/dav") && network_file_system(b"9p", b"D:\\"));
    assert!(!network_file_system(b"fuse.gvfsd-fuse", b"gvfsd-fuse") && !network_file_system(b"ext4", b"/dev/sda1"));
    assert!(mounted_from_a_network(b"garbage\n", Path::new("/a")).is_err());
    assert!(mounted_from_a_network(b"2 1 0:2 / /work rw - nfs4 host:/export rw\n", Path::new("/home")).is_err(), "no mount holds it");
}

/// The payload writer never writes over, nor removes, a file it did not
/// make (review confirmation 23, C2): with a file at the old fixed temporary
/// name (`node.partial`) it writes the payload and leaves that file as it
/// was; with files at the next temporary names it would use (this
/// process's id and a counter) it panics, having written nothing, and each
/// keeps its bytes; once they are gone it writes, and leaves no temporary
/// file. No live payload is used: the bytes are a stand-in.
#[test]
fn the_payload_writer_never_writes_over_a_taken_name() {
    let dir = scratch("payload-taken");
    let path = dir.join("node.payload");
    std::fs::write(dir.join("node.partial"), b"keep").unwrap();
    write_whole(&path, b"stand-in 1");
    assert_eq!(std::fs::read(&path).unwrap(), b"stand-in 1");
    assert_eq!(std::fs::read(dir.join("node.partial")).unwrap(), b"keep");
    std::fs::remove_file(&path).unwrap();
    let next = PAYLOAD_TEMPORARIES.load(std::sync::atomic::Ordering::SeqCst);
    let taken: Vec<_> = (next..next + 4).map(|n| payload_temporary(&path, n)).collect();
    for name in &taken {
        std::fs::write(name, b"keep").unwrap();
    }
    let panic = std::panic::catch_unwind(|| write_whole(&path, b"stand-in 2")).expect_err("written over a taken name");
    let said = panic.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(said.contains("cannot be made new"), "{said}");
    assert!(!path.exists(), "a payload file was published");
    for name in &taken {
        assert_eq!(std::fs::read(name).unwrap(), b"keep", "{}", name.display());
        std::fs::remove_file(name).unwrap();
    }
    write_whole(&path, b"stand-in 3");
    assert_eq!(std::fs::read(&path).unwrap(), b"stand-in 3");
    let mut left = names_from(&dir, "node.payload.");
    left.sort();
    assert!(left.is_empty(), "temporary files left: {left:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// The payload reader (review confirmation 23, C3): an empty completed file
/// is returned as empty (to be rejected), not taken for no file; a long
/// one, as its first 101 bytes (still longer than any payload); a name that
/// is not a regular file (a directory; on Unix a FIFO with no writer, which
/// an open would wait on, and a link) is refused at once, never opened; and
/// on Linux, with `MDP_TEST_NETWORK_DIR`, a link in the scratch directory to
/// a file on the network mount is refused at the look, before it is read.
#[test]
fn the_payload_reader_takes_only_a_local_regular_file() {
    let dir = scratch("payload-read");
    let quick = std::time::Duration::from_millis(100);
    let path = dir.join("demo.payload");
    assert_eq!(read_when_there(&path, quick), None);
    std::fs::write(&path, b"").unwrap();
    assert_eq!(read_when_there(&path, quick), Some(Vec::new()));
    std::fs::write(&path, [7u8; 300]).unwrap();
    assert_eq!(read_when_there(&path, quick), Some(vec![7u8; 101]));
    let not_a_file = |what: &str, at: &std::path::Path| {
        let (tx, rx) = std::sync::mpsc::channel();
        let at = at.to_path_buf();
        std::thread::spawn(move || {
            let answer = std::panic::catch_unwind(|| read_when_there(&at, std::time::Duration::from_secs(1)));
            let said = answer.err().and_then(|p| p.downcast_ref::<String>().cloned()).unwrap_or_default();
            let _ = tx.send(said);
        });
        let said = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap_or_else(|_| panic!("{what}: no prompt answer"));
        assert!(said.contains("not a completed regular payload file"), "{what}: {said}");
    };
    std::fs::create_dir(dir.join("a-directory")).unwrap();
    not_a_file("a directory", &dir.join("a-directory"));
    #[cfg(unix)]
    {
        let fifo = dir.join("fifo.payload");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|s| s.success()), "mkfifo");
        not_a_file("a FIFO", &fifo);
        std::os::unix::fs::symlink(&path, dir.join("link.payload")).unwrap();
        not_a_file("a link", &dir.join("link.payload"));
        match std::env::var_os("MDP_TEST_NETWORK_DIR").map(std::path::PathBuf::from).filter(|net| !net.as_os_str().is_empty()) {
            Some(net) => {
                let net = net.join(format!("ffi-read-{}", std::process::id()));
                std::fs::create_dir_all(&net).unwrap();
                std::fs::write(net.join("remote.payload"), [1u8; 36]).unwrap();
                let link = dir.join("remote-link.payload");
                std::os::unix::fs::symlink(net.join("remote.payload"), &link).unwrap();
                refused_as_on_a_network("a link to a file on the mount", &|| {
                    read_when_there(&link, quick);
                });
                let _ = std::fs::remove_dir_all(&net);
            }
            None => eprintln!("MDP_TEST_NETWORK_DIR not set: the network mount case is not run"),
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}
