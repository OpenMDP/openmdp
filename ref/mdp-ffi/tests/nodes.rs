//! Two nodes on this machine's LAN address: pairing by text, lines both
//! ways, a restart of both, the outbox, and a file refused while a session
//! is current, while files written before it still open (the reader's rules
//! of spec 06 hold with a session as without one).

mod common;

use common::*;
use mdp_ffi::{FileRefusal, Node, NodeError, NodeEvent, Via};

/// Two nodes pair through `pairing_start` and `pairing_complete_text`,
/// exchange lines both ways, and after both restart exchange lines again
/// without pairing again. Node A follows the route (the system's probe);
/// node B is given the address.
#[test]
fn two_nodes_pair_exchange_lines_and_survive_a_restart() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("restart");
    let (config_a, config_b) = (config(&dir, "a", None), config(&dir, "b", Some(ip)));

    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config_a.clone(), ra.clone()).unwrap();
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();
    // A found the same address by following the route.
    let Some(NodeEvent::Bound { addr: a_addr, kept_port: false }) = ra.wait(WAIT, |e| matches!(e, NodeEvent::Bound { .. })) else {
        panic!("{}", ra.shown())
    };
    assert!(a_addr.starts_with(&format!("{ip}:")), "{a_addr}");
    assert!(a.status().unwrap().follows_route);
    assert!(!b.status().unwrap().follows_route);

    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    assert_eq!((b_at_a, a_at_b), (1, 1));
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Paired { peer: 1 }).is_some());

    a.send(b_at_a, "hello from a".into()).unwrap();
    let Some(NodeEvent::Delivered { from, via_inferred, .. }) = rb.wait(WAIT, |e| delivered(e, a_at_b, "hello from a")) else {
        panic!("b:\n{}\na:\n{}", rb.shown(), ra.shown())
    };
    assert_eq!(from.as_deref(), Some(a_addr.as_str()));
    assert_eq!(via_inferred, Via::Direct);
    b.send(a_at_b, "hello from b".into()).unwrap();
    assert!(ra.wait(WAIT, |e| delivered(e, b_at_a, "hello from b")).is_some(), "{}", ra.shown());
    // Each line once, over each receiver's whole run up to a fence (review
    // confirmation 8).
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "hello from a"), 1, "{}", rb.shown());
    assert_eq!(copies(&fenced(&a, &ra), b_at_a, "hello from b"), 1, "{}", ra.shown());
    let status = wait_status(&a, WAIT, |s| peer_status(s, b_at_a).confirmed && peer_status(s, b_at_a).session).unwrap();
    assert!(peer_status(&status, b_at_a).current_address.is_some(), "{status:?}");

    // Both restart, from the same store and port files.
    a.stop();
    b.stop();
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config_a, ra.clone()).unwrap();
    let b = Node::start(config_b, rb.clone()).unwrap();
    for r in [&ra, &rb] {
        assert!(r.wait(WAIT, |e| matches!(e, NodeEvent::Bound { kept_port: true, .. })).is_some(), "{}", r.shown());
        assert!(r.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![1], refused: vec![] }).is_some(), "{}", r.shown());
    }
    a.send(b_at_a, "after restart, from a".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "after restart, from a")).is_some(), "b:\n{}\na:\n{}", rb.shown(), ra.shown());
    b.send(a_at_b, "after restart, from b".into()).unwrap();
    assert!(ra.wait(WAIT, |e| delivered(e, b_at_a, "after restart, from b")).is_some(), "{}", ra.shown());
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "after restart, from a"), 1, "{}", rb.shown());
    assert_eq!(copies(&fenced(&a, &ra), b_at_a, "after restart, from b"), 1, "{}", ra.shown());
    for r in [&ra, &rb] {
        assert!(!r.since(0).iter().any(|e| matches!(e, NodeEvent::Paired { .. })), "{}", r.shown());
    }

    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// A line offered with no session starts a handshake and is not sent
/// (`Offer::HandshakeStarted`); the outbox keeps it and offers it again,
/// and it is sent once the session exists. Lines queued behind it keep
/// their order.
#[test]
fn the_outbox_offers_a_line_again_after_handshake_started() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("outbox");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);

    let mark = ra.mark();
    let first = a.send(b_at_a, "first".into()).unwrap();
    let second = a.send(b_at_a, "second".into()).unwrap();
    let third = a.send(b_at_a, "third".into()).unwrap();
    assert!(first < second && second < third);
    for text in ["first", "second", "third"] {
        assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, text)).is_some(), "b:\n{}\na:\n{}", rb.shown(), ra.shown());
    }
    // A's own record is complete once its last `Sent` is there: B's
    // delivery says nothing of A's dispatcher.
    assert!(ra.wait_from(mark, WAIT, |e| *e == NodeEvent::Sent { peer: b_at_a, id: third }).is_some(), "{}", ra.shown());

    let events = ra.since(mark);
    let at = |test: &dyn Fn(&NodeEvent) -> bool| events.iter().position(test);
    let started = at(&|e| *e == NodeEvent::HandshakeStarted { peer: b_at_a }).unwrap_or_else(|| panic!("{events:#?}"));
    let sent = at(&|e| *e == NodeEvent::Sent { peer: b_at_a, id: first }).unwrap_or_else(|| panic!("{events:#?}"));
    assert!(started < sent, "the line was sent only after the handshake: {events:#?}");
    // Nothing was dropped.
    assert!(!events.iter().any(|e| matches!(e, NodeEvent::NotSent { waits: false, .. })), "{events:#?}");
    // Each line said sent once and given no other final report, over A's
    // whole run up to a fence (review confirmation 8).
    let all = fenced(&a, &ra);
    for id in [first, second, third] {
        assert_eq!(finals_of(&all, id), [NodeEvent::Sent { peer: b_at_a, id }], "line {id}:\n{all:#?}");
    }
    // Arrived in the order sent, each once, over B's whole run up to a
    // fence.
    let texts: Vec<String> = fenced(&b, &rb)
        .into_iter()
        .filter_map(|e| match e {
            NodeEvent::Delivered { text, .. } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(texts, ["first", "second", "third"]);
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).waiting, 0);

    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, check 11: a line offered with a file while the pair has a
/// current session is refused for that reason, as an error and as
/// `FileRefused`; nothing is sealed and nothing is sent on the session.
///
/// Spec 06 restricts only the writer: a file that opens "is processed as any
/// packet with no source address", session or none (review confirmation 12,
/// C1). So two files A wrote for B before any session open at B while the
/// session is current, and every rule of "Reading" that `tests/file.rs`
/// checks with no session holds with one: rules 2 and 7 (a file empty, too
/// short, too long, a packet with one byte more, two packets joined, one
/// byte changed or random opens nothing and delivers nothing), a file the
/// reader's own node wrote opens nothing (A reads its own), rule 9 (the two
/// read last first each open, once, as a file, with no source), rule 10 (a
/// second reading opens nothing), rule 4 (no address, `rx`, relay or
/// validation added), and the session stays current at both nodes.
///
/// Review confirmation 18: the first saved file spends exactly two counters
/// (its data and the message 1 it starts), as the status reports (C7); each
/// file that does not open leaves B's whole status and every file under the
/// scratch root as they were (C6); over B's whole run exactly four lines are
/// delivered, so no refused offer reached B on the session (C7); and then,
/// with A stopped and a plain socket on A's address (B's current address
/// for A, B's session still current), each such file sends nothing there
/// (C6, a wire oracle).
#[test]
fn a_file_is_refused_while_a_session_is_current() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("file-session");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    // Paired as `pair_nodes` does, with A's two files written between the
    // two sides: B does not yet hold the pair, so nothing A sends can open
    // there or answer A's handshake, and no session can form before both
    // are written. A has no current address for B and no holder, so each
    // packet goes into its file and nowhere else.
    let offer_a = a.pairing_start_v1().unwrap();
    let offer_b = b.pairing_start_v1().unwrap();
    let b_at_a = a.pairing_complete_text(offer_b.text).unwrap().peer;
    let fresh = peer_status(&a.status().unwrap(), b_at_a);
    assert!(fresh.current_address.is_none() && fresh.holders.is_empty() && !fresh.session, "{fresh:?}");
    let texts = ["saved before the session", "saved second"];
    let mut saved = Vec::new();
    for text in texts {
        saved.push(file_out_once(&a, &ra, b_at_a, text.into()).unwrap());
        // The first: one counter for the data and one for the message 1 it
        // starts, both reported (review confirmation 18, C7).
        if saved.len() == 1 {
            assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_next, fresh.sealed_next + 2, "{}", ra.shown());
        }
        // Spec 06, "Writing": the datagram offered with a file "can start a
        // handshake ... whose message 1 uses a counter of its own": with
        // B's address hint and no session, it does (review confirmation 17,
        // section D).
        assert!(peer_status(&a.status().unwrap(), b_at_a).handshake_pending, "{}", ra.shown());
    }
    // The longest packet, saved too: 1200 bytes (review confirmation 17, C8).
    let longest = "x".repeat(1169);
    let max_packet = file_out_once(&a, &ra, b_at_a, longest.clone()).unwrap();
    assert_eq!(max_packet.len(), 1200);
    // One more, kept unread until the wire oracle below: its tag is still
    // expected there, so its altered copy is "a file whose tag matches and
    // whose content fails to open" while a watcher listens (review
    // confirmation 19, C5).
    let unused = file_out_once(&a, &ra, b_at_a, "watcher control".into()).unwrap();
    // Spec 01, "Confirmation": "If only one device received a payload, that
    // device holds a record that cannot confirm". Here only A has: B holds
    // no record at all, A's record of B is unconfirmed, and a file A wrote
    // for B opens nothing at B and leaves A's record unconfirmed (review
    // confirmation 23, C7; observed for this interval only). The same file
    // opens at B later, once B holds the pair.
    assert!(b.status().unwrap().peers.is_empty());
    assert!(!peer_status(&a.status().unwrap(), b_at_a).confirmed);
    read_nothing(&b, &rb, &saved[0]);
    assert!(!peer_status(&a.status().unwrap(), b_at_a).confirmed);
    let a_at_b = b.pairing_complete_text(offer_a.text).unwrap().peer;

    a.send(b_at_a, "makes a session".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "makes a session")).is_some(), "{}", rb.shown());
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "makes a session"), 1, "{}", rb.shown());
    assert!(wait_status(&a, WAIT, |s| peer_status(s, b_at_a).session).is_some());
    let before = peer_status(&a.status().unwrap(), b_at_a).sealed_next;
    let refused = Err(NodeError::FileRefused { reason: FileRefusal::CurrentSession });
    // Between fences around the request: its one `FileRefused`, with the
    // peer and the reason, and no `FileWritten` (review confirmation 9).
    assert_eq!(file_out_once(&a, &ra, b_at_a, "not as a file".into()), refused);
    let event = NodeEvent::FileRefused { peer: b_at_a, reason: FileRefusal::CurrentSession };
    // A refused offer is no session datagram: 64 more (the session's limit
    // of datagrams) leave the quiet session current (review confirmation
    // 17, section D).
    for i in 0..64 {
        assert_eq!(file_out_once(&a, &ra, b_at_a, format!("not as a file {i}")), refused);
    }
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_next, before, "nothing sealed");
    assert!(peer_status(&a.status().unwrap(), b_at_a).session, "the session stays current");
    assert!(!rb.since(0).iter().any(|e| delivered(e, a_at_b, "not as a file")), "nothing sent on the session");

    // Each reading between two fences of its node, checked whole with the
    // helpers `tests/file.rs` uses (`common::read_nothing` and
    // `common::read_opens`), nothing filtered out: up to the second fence,
    // exactly `FileRead { opened: false }`, or exactly the line and then
    // `FileRead { opened: true }`, and no other event, a diagnostic included
    // (spec 06, rule 7; review confirmation 13, C1).
    // A's own file, read by A with its session current: it holds no tag of
    // its own direction.
    read_nothing(&a, &ra, &saved[0]);

    // At B, with its session current too.
    let session = wait_status(&b, WAIT, |s| peer_status(s, a_at_b).session).unwrap_or_else(|| panic!("{}", rb.shown()));
    let start = peer_status(&session, a_at_b);
    let mut changed = saved[1].clone();
    *changed.last_mut().unwrap() ^= 0x01;
    let mut too_long = saved[0].clone();
    too_long.resize(1201, 0);
    let random: Vec<u8> = (0..100u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let bad: [(&str, Vec<u8>); 7] = [
        ("empty", Vec::new()),
        ("30 bytes", saved[0][..30].to_vec()),
        ("1201 bytes", too_long),
        ("one byte more", [saved[0].as_slice(), &[0]].concat()),
        ("two packets joined", saved.concat()),
        ("one byte changed", changed),
        ("random", random),
    ];
    // Rule 7 with the session current: each also leaves B's whole status
    // and every file under the scratch root as they were (no change to the
    // observed file contents; that nothing is written at all is by review).
    // Once the session's validation has settled: both current addresses
    // there (review confirmation 18, C6).
    for (node, peer) in [(&a, b_at_a), (&b, a_at_b)] {
        assert!(wait_status(node, WAIT, |s| peer_status(s, peer).current_address.is_some()).is_some());
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    for (what, content) in &bad {
        eprintln!("reading the file: {what}");
        let (files, status) = (stored(&dir), b.status().unwrap());
        read_nothing(&b, &rb, content);
        assert_eq!(b.status().unwrap(), status, "{what}: the status changed");
        assert!(stored(&dir) == files, "{what}: storage changed");
    }
    // The two read last first: each opens once, delivered as a file, with
    // no source; then a second reading of each opens nothing.
    for i in [1, 0] {
        read_opens(&b, &rb, &saved[i], Some(filed(a_at_b, texts[i])));
    }
    for packet in &saved {
        read_nothing(&b, &rb, packet);
    }
    // Rule 2 with a session: the longest packet and one byte opens nothing,
    // and no prefix is tried; the packet itself then opens (review
    // confirmation 17, C8).
    let mut over = max_packet.clone();
    over.push(0);
    read_nothing(&b, &rb, &over);
    read_opens(&b, &rb, &max_packet, Some(filed(a_at_b, &longest)));
    let end = peer_status(&b.status().unwrap(), a_at_b);
    assert!(end.session && end.sessions == start.sessions, "the session stays current:\n{start:?}\n{end:?}");
    assert_eq!(end.delivered, start.delivered + 3);
    assert_eq!(
        (&end.current_address, &end.candidates, end.relay_holder, end.validated),
        (&start.current_address, &start.candidates, start.relay_holder, start.validated),
        "a file adds no address"
    );
    assert!(peer_status(&a.status().unwrap(), b_at_a).session, "A's session stays current too");
    // Over B's whole run, up to a fence: each line once, and one report per
    // reading.
    let whole = fenced(&b, &rb);
    for text in texts.into_iter().chain(["makes a session", longest.as_str()]) {
        assert_eq!(copies(&whole, a_at_b, text), 1, "{text}:\n{}", rb.shown());
    }
    // And no other line: none of the 65 refused offers was delivered on the
    // session (review confirmation 18, C7; a delivered line, not proof that
    // no packet was sent).
    assert_eq!(deliveries(&whole).len(), 4, "unexpected delivery: {}", rb.shown());
    let reads: Vec<NodeEvent> =
        [false; 8].into_iter().chain([true, true, false, false, false, true]).map(|opened| NodeEvent::FileRead { opened }).collect();
    assert_eq!(file_reports(&whole), reads, "{}", rb.shown());
    // Over A's whole run, up to a fence: the two writes, the refusal and its
    // own reading, and no other report.
    let writes = saved.iter().chain([&max_packet, &unused]).map(|p| NodeEvent::FileWritten { peer: b_at_a, len: p.len() as u64 });
    let refusals = std::iter::repeat_n(event, 65);
    let expected: Vec<NodeEvent> = writes.chain(refusals).chain([NodeEvent::FileRead { opened: false }]).collect();
    assert_eq!(file_reports(&fenced(&a, &ra)), expected, "{}", ra.shown());

    // A wire oracle for rule 7 with B's session current (review confirmation
    // 18, C6): A stops and a plain socket takes A's address, which is B's
    // current address for A, B not knowing A has gone. Each file that does
    // not open sends nothing there (300 ms each), and changes nothing.
    let a_addr = a.status().unwrap().bound.unwrap();
    assert_eq!(peer_status(&b.status().unwrap(), a_at_b).current_address.as_deref(), Some(a_addr.as_str()));
    a.stop();
    drop(a);
    let watcher = std::net::UdpSocket::bind(&a_addr).unwrap();
    let mut buffer = [0u8; 2048];
    watcher.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
    until_quiet(&watcher, "A's address");
    // The files of the first loop, whose genuine tags are spent by now, and
    // the unread file altered in its last byte, whose tag B still expects
    // (review confirmation 19, C5).
    let mut altered = unused.clone();
    *altered.last_mut().unwrap() ^= 0x01;
    let bad: Vec<(&str, Vec<u8>)> = bad.into_iter().chain([("an expected tag, the content changed", altered)]).collect();
    for (what, content) in &bad {
        let (files, status) = (stored(&dir), b.status().unwrap());
        read_nothing(&b, &rb, content);
        let answer = watcher.recv_from(&mut buffer);
        assert!(
            matches!(&answer, Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
            "{what}: B sent something to A's current address: {answer:?}"
        );
        assert_eq!(b.status().unwrap(), status, "{what}: the status changed");
        assert!(stored(&dir) == files, "{what}: storage changed");
    }
    assert!(peer_status(&b.status().unwrap(), a_at_b).session, "B's session stays current");
    // The unaltered file then opens, once: its tag was still expected.
    read_opens(&b, &rb, &unused, Some(filed(a_at_b, "watcher control")));
    read_nothing(&b, &rb, &unused);
    drop((b, watcher));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, "A hostile file": "A captured genuine handshake message 1 ...
/// opens and is not answered: it has no source address and did not arrive
/// through a holder (spec 05)." What the wrapper adds is tested here: the
/// file drain of a handshake message (no application line) says `FileRead
/// { opened: true }` and nothing else, and sends nothing (review
/// confirmation 17, C12). The message is captured on the LAN before it is
/// first opened: B stops and a plain socket takes B's port, so A's message
/// 1 for B (the line A offers then starts a handshake) comes to that
/// socket. A then stops and a plain socket takes A's port, so that
/// anything B sends A comes to it. B starts again on its own port and reads
/// the message from a file: it opens, nothing is said but that, B has no
/// session and no handshake under way, and nothing reaches A's port. A
/// second reading opens nothing. Before it, each file that does not open
/// changes nothing and sends nothing to that port (rule 7).
#[test]
fn a_captured_message_1_read_from_a_file_is_not_answered() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("file-message-1");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let config_b = config(&dir, "b", Some(ip));
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();
    for r in [&ra, &rb] {
        assert!(r.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", r.shown());
    }
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let (a_addr, b_addr) = (a.status().unwrap().bound.unwrap(), b.status().unwrap().bound.unwrap());
    b.stop();
    drop(b);

    let catcher = std::net::UdpSocket::bind(&b_addr).unwrap();
    catcher.set_read_timeout(Some(WAIT)).unwrap();
    a.send(b_at_a, "starts a handshake".into()).unwrap();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::HandshakeStarted { peer: b_at_a }).is_some(), "{}", ra.shown());
    let mut buffer = [0u8; 2048];
    let (n, from) = catcher.recv_from(&mut buffer).unwrap_or_else(|e| panic!("no message 1: {e}\n{}", ra.shown()));
    assert_eq!(from.to_string(), a_addr);
    let message_1 = buffer[..n].to_vec();
    eprintln!("message 1: {n} bytes");
    a.stop();
    drop((a, catcher));

    let watcher = std::net::UdpSocket::bind(&a_addr).unwrap();
    let rb = Recorder::new();
    let b = Node::start(config_b, rb.clone()).unwrap();
    assert!(rb.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", rb.shown());
    assert_eq!(b.status().unwrap().bound.as_deref(), Some(b_addr.as_str()));
    // B holds A's hint, A's port, as a candidate: a quiet destination the
    // watcher observes.
    let s = peer_status(&b.status().unwrap(), a_at_b);
    assert_eq!(s.candidates.iter().map(|c| c.address.as_str()).collect::<Vec<_>>(), [a_addr.as_str()], "{s:?}");
    let silent = |wait: std::time::Duration| {
        watcher.set_read_timeout(Some(wait)).unwrap();
        let mut buffer = [0u8; 2048];
        let answer = watcher.recv_from(&mut buffer);
        matches!(&answer, Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    };

    // Rule 7 ("no change of any state, no packet on any bearer and no write
    // to the medium"), for each file that does not open, before the
    // genuine one: exactly `FileRead { opened: false }`, the status and
    // every file of the scratch directory unchanged, and nothing sent to
    // the address B holds for A (review confirmation 17, C9).
    let mut changed = message_1.clone();
    *changed.last_mut().unwrap() ^= 0x01;
    let mut too_long = message_1.clone();
    too_long.resize(1201, 0);
    let bad = [
        ("empty", Vec::new()),
        ("30 bytes", message_1[..30].to_vec()),
        ("cut short by one byte", message_1[..message_1.len() - 1].to_vec()),
        ("one byte changed", changed),
        ("1201 bytes", too_long),
    ];
    for (what, content) in &bad {
        let (files, status) = (stored(&dir), b.status().unwrap());
        read_nothing(&b, &rb, content);
        assert_eq!(b.status().unwrap(), status, "{what}: the status changed");
        assert!(stored(&dir) == files, "{what}: a file was written");
        assert!(silent(std::time::Duration::from_millis(300)), "{what}: B sent something");
    }

    // Spec 01, check 14: B has accepted nothing from A before; message 1,
    // which carries no data and forms no session here, authenticates, and
    // B's record is then confirmed (review confirmation 19, C10).
    assert!(!peer_status(&b.status().unwrap(), a_at_b).confirmed);
    read_opens(&b, &rb, &message_1, None);
    let s = peer_status(&b.status().unwrap(), a_at_b);
    assert!(s.confirmed, "{s:?}");
    assert!(!s.session && !s.handshake_pending && s.current_address.is_none(), "{s:?}");
    assert!(silent(std::time::Duration::from_secs(3)), "B answered message 1");
    // Spec 06: "a message 1 read from a file is not answered, so the copy
    // that would have been answered is dropped as a consumed tag". The
    // same message 1, now by UDP from A's address to B's (review
    // confirmation 20, C5): no answer at A's address, no session, no
    // handshake. That B received this copy is not observed.
    watcher.send_to(&message_1, &b_addr).unwrap();
    assert!(silent(std::time::Duration::from_secs(3)), "B answered the consumed message 1");
    let s = peer_status(&b.status().unwrap(), a_at_b);
    assert!(!s.session && !s.handshake_pending, "{s:?}");
    read_nothing(&b, &rb, &message_1);
    let s = peer_status(&b.status().unwrap(), a_at_b);
    assert!(!s.session && !s.handshake_pending, "{s:?}");
    drop(b);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, "A hostile file", two more rows (review confirmation 18, C9),
/// each captured on the LAN before it is first opened:
///
/// - "A captured genuine handshake message 2 ... If the reader's
///   initiation is pending, it completes ... Otherwise it is ignored (spec
///   02)." The case with no initiation pending: A's message 1 for B is
///   captured on B's port (B stopped), A stops, a plain socket on A's port
///   sends it to B started again, and B answers it there with message 2. B
///   stops; A starts again, with no initiation, and reads message 2 from a
///   file: it opens (spec 03's receipt), exactly `FileRead { opened: true }`
///   and no other event, and its content is ignored: no session, no
///   handshake under way, and nothing sent to B's port (a socket there
///   hears nothing for 3 s). A second reading opens nothing.
/// - "A captured session datagram ... opens only while its session and its
///   entry still exist." The case after its session ended: A and B make a
///   session, B stops, and A's next line, in that session, is captured on
///   B's port. B starts again, with no session, and reads it from a file:
///   it opens nothing, says only that, and sends nothing to A's port.
///
/// The other two cases, a message 2 for a pending initiation and a session
/// datagram while its session is current, are
/// `a_pending_message_2_and_live_session_data_read_from_files` (review
/// confirmation 19, C4).
#[test]
fn captured_handshake_and_session_packets_read_from_files() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("file-captured");
    let (config_a, config_b) = (config(&dir, "a", Some(ip)), config(&dir, "b", Some(ip)));
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config_a.clone(), ra.clone()).unwrap();
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();
    for r in [&ra, &rb] {
        assert!(r.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", r.shown());
    }
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let (a_addr, b_addr) = (a.status().unwrap().bound.unwrap(), b.status().unwrap().bound.unwrap());
    let bind = |addr: &str, wait: std::time::Duration| {
        let socket = std::net::UdpSocket::bind(addr).unwrap();
        socket.set_read_timeout(Some(wait)).unwrap();
        socket
    };
    let first = |socket: &std::net::UdpSocket, from: &str, what: &str| {
        let mut buffer = [0u8; 2048];
        let (n, source) = socket.recv_from(&mut buffer).unwrap_or_else(|e| panic!("no {what}: {e}"));
        assert_eq!(source.to_string(), from, "{what}");
        buffer[..n].to_vec()
    };
    let silent = |socket: &std::net::UdpSocket, wait: std::time::Duration| {
        socket.set_read_timeout(Some(wait)).unwrap();
        let mut buffer = [0u8; 2048];
        let answer = socket.recv_from(&mut buffer);
        matches!(&answer, Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    };

    // Message 1 (v2 PQ: two 840-byte fragments), captured on B's port.
    b.stop();
    drop(b);
    let catcher = bind(&b_addr, WAIT);
    a.send(b_at_a, "starts a handshake".into()).unwrap();
    let mut message_1: Vec<Vec<u8>> = Vec::new();
    let deadline = std::time::Instant::now() + WAIT;
    while message_1.len() < 2 {
        let left = deadline.checked_duration_since(std::time::Instant::now()).filter(|d| !d.is_zero()).expect("no message 1 before the deadline");
        catcher.set_read_timeout(Some(left)).unwrap();
        let pkt = first(&catcher, &a_addr, "message 1");
        if !message_1.contains(&pkt) {
            message_1.push(pkt);
        }
    }
    a.stop();
    drop((a, catcher));
    // Message 2 (v2 PQ: two 840-byte fragments), B's answer to it, captured on A's port.
    let catcher = bind(&a_addr, WAIT);
    let rb = Recorder::new();
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();
    assert!(rb.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", rb.shown());
    for frag in &message_1 {
        catcher.send_to(frag, &b_addr).unwrap();
    }
    let mut message_2: Vec<Vec<u8>> = Vec::new();
    let deadline = std::time::Instant::now() + WAIT;
    while message_2.len() < 2 {
        let left = deadline.checked_duration_since(std::time::Instant::now()).filter(|d| !d.is_zero()).expect("no message 2 before the deadline");
        catcher.set_read_timeout(Some(left)).unwrap();
        let pkt = first(&catcher, &b_addr, "message 2");
        if !message_2.contains(&pkt) {
            message_2.push(pkt);
        }
    }
    eprintln!(
        "message 1: [{}, {}] bytes, message 2: [{}, {}] bytes",
        message_1[0].len(),
        message_1[1].len(),
        message_2[0].len(),
        message_2[1].len()
    );
    b.stop();
    drop((b, catcher));

    // Read at A, which has no initiation pending.
    let watcher = bind(&b_addr, WAIT);
    let ra = Recorder::new();
    let a = Node::start(config_a.clone(), ra.clone()).unwrap();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", ra.shown());
    let before = peer_status(&a.status().unwrap(), b_at_a);
    assert!(!before.session && !before.handshake_pending, "{before:?}");
    for frag in &message_2 {
        read_opens(&a, &ra, frag, None);
    }
    let s = peer_status(&a.status().unwrap(), b_at_a);
    assert!(!s.session && !s.handshake_pending && s.current_address.is_none(), "{s:?}");
    assert!(silent(&watcher, std::time::Duration::from_secs(3)), "A sent something on reading message 2");
    for frag in &message_2 {
        read_nothing(&a, &ra, frag);
    }
    drop(watcher);

    // A session, then one of its datagrams captured on B's port.
    let rb = Recorder::new();
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();
    send_until_delivered(&a, b_at_a, &b, &rb, a_at_b, "makes a session");
    assert!(wait_status(&a, WAIT, |s| peer_status(s, b_at_a).session).is_some(), "{}", ra.shown());
    b.stop();
    drop(b);
    let catcher = bind(&b_addr, WAIT);
    a.send(b_at_a, "in the session".into()).unwrap();
    let datagram = first(&catcher, &a_addr, "a session datagram");
    a.stop();
    drop((a, catcher));
    let watcher = bind(&a_addr, WAIT);
    let rb = Recorder::new();
    let b = Node::start(config_b, rb.clone()).unwrap();
    assert!(rb.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", rb.shown());
    let (files, status) = (stored(&dir), b.status().unwrap());
    read_nothing(&b, &rb, &datagram);
    assert_eq!(b.status().unwrap(), status, "the status changed");
    assert!(stored(&dir) == files, "storage changed");
    assert!(silent(&watcher, std::time::Duration::from_secs(3)), "B sent something on reading the datagram");
    drop((b, watcher));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 06, "A hostile file", the two cases with the reader's own state
/// live, which report 18 left by review and review confirmation 19 showed
/// the test bed can make (C4; section A, the two live-reader deferrals):
///
/// - "A captured genuine handshake message 2 ... If the reader's initiation
///   is pending, it completes. The session becomes current, the reader
///   sends the session datagram spec 02 requires at once". A and B make a
///   session, so that A holds B's address as current; B stops and a plain
///   socket takes B's address; a suspension ends A's session (its current
///   address stays); a file A writes then starts A's handshake, whose
///   message 1 (and its resends) come to that socket. B starts again on
///   another port (its port file removed), so nothing of A's reaches it;
///   message 1 is handed to B from a third socket (offered again a bounded
///   number of times: UDP is best effort), and B answers there with message
///   2, its response pending (no session). Read at A from a file, message 2
///   opens: `FileRead { opened: true }`, A's initiation completes (a session,
///   no handshake under way), and A sends a session datagram at once, to
///   its current address, the plain socket. That datagram, read at B from a
///   file, opens and makes B's pending session current (spec 02, Responder
///   step 8): what A sent at once belongs to the new session, whatever its
///   destination.
/// - "A captured session datagram ... opens only while its session and its
///   entry still exist." With both sessions current, A's next line goes to
///   the plain socket; read at B from a file, it opens once, with its line,
///   as a file, and B's session stays current; a second reading opens
///   nothing.
#[test]
fn a_pending_message_2_and_live_session_data_read_from_files() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("file-pending");
    // A's initiation must stay pending for the whole test.
    let mut config_a = config(&dir, "a", None);
    config_a.initiation_timeout_ms = 600_000;
    config_a.gate_wait_ms = 600_000;
    let config_b = config(&dir, "b", Some(ip));
    let ahead = Arc::new(AtomicU64::new(0));
    let wall = {
        let ahead = ahead.clone();
        Box::new(move || std::time::SystemTime::now() + Duration::from_secs(ahead.load(Ordering::SeqCst)))
    };
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_hooks(config_a, ra.clone(), Box::new(move |_| Some(ip)), wall).unwrap();
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();
    for r in [&ra, &rb] {
        assert!(r.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", r.shown());
    }
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let (a_addr, b_addr) = (a.status().unwrap().bound.unwrap(), b.status().unwrap().bound.unwrap());
    let bind = |addr: &str, wait: Duration| {
        let socket = std::net::UdpSocket::bind(addr).unwrap();
        socket.set_read_timeout(Some(wait)).unwrap();
        socket
    };
    // The next packet from `from`, within the socket's timeout.
    let next = |socket: &std::net::UdpSocket, from: &str, what: &str| {
        let mut buffer = [0u8; 2048];
        let (n, source) = socket.recv_from(&mut buffer).unwrap_or_else(|e| panic!("no {what}: {e}"));
        assert_eq!(source.to_string(), from, "{what}");
        buffer[..n].to_vec()
    };

    // A session, so that A holds B's address as current.
    send_until_delivered(&a, b_at_a, &b, &rb, a_at_b, "makes a session");
    let current = |s: &mdp_ffi::NodeStatus| peer_status(s, b_at_a).current_address.as_deref() == Some(b_addr.as_str());
    assert!(wait_status(&a, WAIT, |s| current(s) && peer_status(s, b_at_a).session).is_some(), "{}", ra.shown());
    b.stop();
    drop(b);
    let dead = bind(&b_addr, Duration::from_millis(300));
    // A's session ends (the wall clock 10 s ahead: a suspension); its
    // current address stays.
    let mark = ra.mark();
    ahead.store(10, Ordering::SeqCst);
    assert!(ra.wait_from(mark, WAIT, |e| *e == NodeEvent::SessionEnded { peer: b_at_a }).is_some(), "{}", ra.shown());
    let s = a.status().unwrap();
    assert!(current(&s) && !peer_status(&s, b_at_a).session, "{s:?}");
    until_quiet(&dead, "B's address before the file");
    dead.set_read_timeout(Some(WAIT)).unwrap();

    // A file starts A's handshake, with no application line left waiting.
    // Message 1 goes to A's current address; the file's own sealed
    // datagram may go there too (spec 06, "Writing": the same packet may go
    // wherever the core sends it), and is told apart by its bytes.
    let saved = file_out_once(&a, &ra, b_at_a, "starts a handshake".into()).unwrap();
    // The two distinct fragments of v2 message 1 that are not copies of the
    // file's own sealed datagram, within one deadline: that datagram may come
    // any number of times (UDP may duplicate it; review confirmation 23, C9).
    let deadline = std::time::Instant::now() + WAIT;
    let mut message_1: Vec<Vec<u8>> = Vec::new();
    while message_1.len() < 2 {
        let left = deadline.checked_duration_since(std::time::Instant::now()).filter(|d| !d.is_zero()).expect("no message 1 before the deadline");
        dead.set_read_timeout(Some(left)).unwrap();
        let packet = next(&dead, &a_addr, "message 1");
        if packet != saved && !message_1.contains(&packet) {
            message_1.push(packet);
        }
    }
    dead.set_read_timeout(Some(WAIT)).unwrap();
    assert!(peer_status(&a.status().unwrap(), b_at_a).handshake_pending);

    // B starts again on another port: A's resends of message 1 still come
    // to the plain socket, never to B.
    std::fs::remove_file(&config_b.port_file).unwrap();
    let rb = Recorder::new();
    let b = Node::start(config_b, rb.clone()).unwrap();
    assert!(rb.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", rb.shown());
    let b2 = b.status().unwrap().bound.unwrap();
    assert_ne!(b2, b_addr);
    let proxy = bind(&format!("{ip}:0"), OFFER_EVERY);
    let mut offered = 0;
    let mut message_2: Vec<Vec<u8>> = Vec::new();
    while message_2.len() < 2 {
        if message_2.is_empty() {
            for frag in &message_1 {
                proxy.send_to(frag, &b2).unwrap();
            }
            offered += 1;
        }
        let mut buffer = [0u8; 2048];
        match proxy.recv_from(&mut buffer) {
            Ok((n, source)) => {
                assert_eq!(source.to_string(), b2, "message 2");
                let pkt = buffer[..n].to_vec();
                if !message_2.contains(&pkt) {
                    message_2.push(pkt);
                }
            }
            Err(e) => {
                assert!(offered < OFFERS, "no message 2 ({}/2) after {offered} offers of message 1: {e}\n{}", message_2.len(), rb.shown());
                for frag in &message_1 {
                    proxy.send_to(frag, &b2).unwrap();
                }
                offered += 1;
            }
        }
    }
    assert!(!peer_status(&b.status().unwrap(), a_at_b).session, "B's response is pending");
    assert!(peer_status(&a.status().unwrap(), b_at_a).handshake_pending, "A's initiation is pending");

    // Message 2 (both fragments), read at A from files: fragment 0 opens and
    // waits; fragment 1 opens and A's initiation completes. The `Session`
    // event comes in the round after the reading, which may be after the
    // fence that ends the reading's window.
    let (opened, events) = read(&a, &ra, &message_2[0]);
    assert!(opened, "{events:?}");
    assert!(events.iter().all(|e| *e == NodeEvent::FileRead { opened: true }), "{events:?}");
    let mark = ra.mark();
    let (opened, events) = read(&a, &ra, &message_2[1]);
    assert!(opened, "{events:?}");
    let session_a = NodeEvent::Session { peer: b_at_a };
    assert!(events.iter().all(|e| *e == NodeEvent::FileRead { opened: true } || *e == session_a), "{events:?}");
    assert!(ra.wait_from(mark, WAIT, |e| *e == session_a).is_some(), "{}", ra.shown());
    let s = peer_status(&a.status().unwrap(), b_at_a);
    assert!(s.session && !s.handshake_pending && s.confirmed, "{s:?}");
    // The session datagram A sends at once, at the plain socket: the first
    // packet from A there that is neither a resend of message 1 nor the
    // file's own sealed datagram, which may arrive in any order (spec 06,
    // "Writing"; review confirmation 20, C2). That it is the new session's
    // packet is shown by B promoting its pending session below, not by its
    // bytes differing.
    let deadline = std::time::Instant::now() + WAIT;
    let required = loop {
        let packet = next(&dead, &a_addr, "A's session datagram");
        if !message_1.contains(&packet) && packet != saved {
            break packet;
        }
        assert!(std::time::Instant::now() < deadline, "no new-session datagram");
    };
    // Read at B from a file: it opens, and B's pending session becomes
    // current.
    let mark = rb.mark();
    let (opened, events) = read(&b, &rb, &required);
    assert!(opened, "{events:?}");
    let session_b = NodeEvent::Session { peer: a_at_b };
    assert!(events.iter().all(|e| *e == NodeEvent::FileRead { opened: true } || *e == session_b), "{events:?}");
    assert!(rb.wait_from(mark, WAIT, |e| *e == session_b).is_some(), "{}", rb.shown());
    let start = peer_status(&b.status().unwrap(), a_at_b);
    assert!(start.session && !start.handshake_pending, "{start:?}");

    // A line in the live session, captured at the plain socket, read at B.
    let id = a.send(b_at_a, "in the session".into()).unwrap();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Sent { peer: b_at_a, id }).is_some(), "{}", ra.shown());
    // The line's session datagram: the first packet that is not a delayed
    // copy of message 1, of the file's own sealed datagram or of the packet
    // already identified above, which may still arrive in any order
    // (review confirmation 21, C1).
    let deadline = std::time::Instant::now() + WAIT;
    let data = loop {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .expect("no session data before the deadline");
        dead.set_read_timeout(Some(left)).unwrap();
        let packet = next(&dead, &a_addr, "the session datagram of the line");
        if packet != saved && !message_1.contains(&packet) && packet != required {
            break packet;
        }
    };
    read_opens(&b, &rb, &data, Some(filed(a_at_b, "in the session")));
    read_nothing(&b, &rb, &data);
    let end = peer_status(&b.status().unwrap(), a_at_b);
    assert!(end.session && end.sessions == start.sessions, "B's session stays current:\n{start:?}\n{end:?}");
    assert_eq!(end.delivered, start.delivered + 1);
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "in the session"), 1, "{}", rb.shown());
    drop((a, b, dead, proxy));
    let _ = std::fs::remove_dir_all(dir);
}
