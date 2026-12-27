//! Three endpoints: a holder (`mdp-demo --hold`) and two nodes, each
//! paired with it and with each other. Registration, lines both ways, then
//! held delivery: B is away, A restarts (so it has no session with B) and
//! sends; the holder keeps the datagram; B starts, registers, and receives
//! it from the holder's address, marked held.

mod common;

use std::time::{Duration, Instant};

use common::*;
use mdp_ffi::{Node, NodeEvent, Via};

/// Asks the holder for its status until it holds a datagram.
fn wait_held(holder: &mut Demo, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        holder.type_line("/status");
        let before_end = Instant::now() + Duration::from_secs(5);
        while let Some(line) = holder.wait_for("", before_end.saturating_duration_since(Instant::now())) {
            if line.starts_with("held for others: ") {
                return true;
            }
            if line == "end status" {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

#[test]
fn a_holder_registers_relays_and_holds_for_an_absent_node() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("holder");
    let holder_dir = dir.join("holder");
    let (config_a, config_b) = (config(&dir, "a", Some(ip)), config(&dir, "b", Some(ip)));
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config_a.clone(), ra.clone()).unwrap();
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();

    // The holder is peer 1 of A and of B; A and B are each other's peer 2.
    let h_at_a = pair_with_demo(&a, &holder_dir, &dir.join("payloads-a"), ip, true);
    let h_at_b = pair_with_demo(&b, &holder_dir, &dir.join("payloads-b"), ip, true);
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    assert_eq!((h_at_a, h_at_b, b_at_a, a_at_b), (1, 1, 2, 2));
    let status = a.status().unwrap();
    assert!(peer_status(&status, h_at_a).will_hold && peer_status(&status, h_at_a).will_relay, "{status:?}");
    assert!(!peer_status(&status, b_at_a).will_hold, "{status:?}");

    let mut holder = Demo::run(&holder_dir, true);
    let holder_addr = holder.bound();
    assert!(holder.wait_for("event: ready", WAIT).is_some(), "{}", holder.shown());

    // Lines both ways while both are here. They go before any
    // registration: a line offered with no session is also deposited with
    // the pair's usable holders, and a deposit is delivered only at the
    // recipient's next registration, up to 30 s later (spec 05, "Delivery").
    // Each line is one datagram and delivery is best effort (spec 03): a
    // line not delivered is offered again (common::send_until_delivered).
    send_until_delivered(&a, b_at_a, &b, &rb, a_at_b, "while both are here, from a");
    send_until_delivered(&b, a_at_b, &a, &ra, b_at_a, "while both are here, from b");

    // Registration: each node registers its pair with the holder.
    assert_eq!(a.set_holders(b_at_a, vec![h_at_a]), Ok(true));
    assert_eq!(b.set_holders(a_at_b, vec![h_at_b]), Ok(true));
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Holder { peer: b_at_a, holders: vec![h_at_a] }).is_some());
    for (node, pair, h) in [(&a, b_at_a, h_at_a), (&b, a_at_b, h_at_b)] {
        let registered = wait_status(node, WAIT, |s| peer_status(s, pair).usable_holders == vec![h]);
        assert!(registered.is_some(), "a:\n{}\nb:\n{}\nholder:\n{}", ra.shown(), rb.shown(), holder.shown());
    }

    // B goes away. A restarts, so that it has no session with B, applies
    // its holder choice again (the core keeps it in memory only), and
    // sends once the holder is usable: the line is deposited.
    b.stop();
    a.stop();
    let ra = Recorder::new();
    let a = Node::start(config_a, ra.clone()).unwrap();
    assert_eq!(a.set_holders(b_at_a, vec![h_at_a]), Ok(true));
    assert!(wait_status(&a, WAIT, |s| peer_status(s, b_at_a).usable_holders == vec![h_at_a]).is_some(), "{}", ra.shown());
    let id = a.send(b_at_a, offer_text("kept for b", 1)).unwrap();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Sent { peer: b_at_a, id }).is_some(), "{}", ra.shown());
    // A line made as SentAndHandshakeStarted leaves the outbox and is
    // reported once (QA pass 1, M12).
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).waiting, 0, "{}", ra.shown());
    // Once, and no other final report, over A's whole run up to a fence
    // (review confirmation 8).
    assert_eq!(finals_of(&fenced(&a, &ra), id), [NodeEvent::Sent { peer: b_at_a, id }], "{}", ra.shown());
    // The deposit is one datagram to the holder, and delivery is best
    // effort (spec 03): if the holder holds nothing, the line is offered
    // again, each offer a deposit of its own with a text of its own
    // (common::offer_text), a bounded number of times.
    let mut offers = 1;
    let mut ids = vec![id];
    while !wait_held(&mut holder, if offers < OFFERS { Duration::from_secs(5) } else { WAIT }) {
        assert!(offers < OFFERS, "the holder holds nothing after {offers} offers:\n{}\na:\n{}", holder.shown(), ra.shown());
        offers += 1;
        ids.push(a.send(b_at_a, offer_text("kept for b", offers)).unwrap());
    }
    // A's handshake toward the absent B runs out first, so that B, when it
    // starts, hears from the holder before it could hear from A.
    assert!(wait_status(&a, Duration::from_secs(30), |s| !peer_status(s, b_at_a).handshake_pending).is_some());

    // B returns and registers: the holder delivers.
    let rb = Recorder::new();
    let b = Node::start(config_b, rb.clone()).unwrap();
    assert_eq!(b.set_holders(a_at_b, vec![h_at_b]), Ok(true));
    let kept = |e: &NodeEvent| (1..=offers).any(|i| delivered(e, a_at_b, &offer_text("kept for b", i)));
    let Some(NodeEvent::Delivered { from, via_inferred, .. }) = rb.wait(WAIT, kept) else {
        panic!("b:\n{}\nholder:\n{}\na:\n{}", rb.shown(), holder.shown(), ra.shown())
    };
    assert_eq!(from, Some(holder_addr));
    assert_eq!(via_inferred, Via::Held);
    // Each deposit is a line of its own, delivered at most once, up to a
    // fence of B (review confirmation 7, C1).
    let events = fenced(&b, &rb);
    for i in 1..=offers {
        let copies = copies(&events, a_at_b, &offer_text("kept for b", i));
        assert!(copies <= 1, "deposit {i} delivered {copies} times:\n{}", rb.shown());
    }
    // Each offer has at most one final report over A's whole run up to a
    // fence (review confirmation 8; a later offer may still wait for A's
    // handshake, so none is required of it).
    let events = fenced(&a, &ra);
    for id in ids {
        assert!(finals_of(&events, id).len() <= 1, "line {id}:\n{}", ra.shown());
    }

    // Spec 01: "Nor does a tag lookup, a local send, or a carrier's receipt"
    // confirm a record (review confirmation 20, C4). A fresh pair: C pairs
    // with A and stops before anything is sent, so nothing of C's ever
    // reaches A. With the holder usable for that pair, an ordinary line to C
    // is handed to the network (`Sent`, `sent` counted), and A's record of
    // C stays unconfirmed. (A carrier's own receipt is not a wrapper input.)
    let rc = Recorder::new();
    let c = Node::start(config(&dir, "c", Some(ip)), rc.clone()).unwrap();
    let (c_at_a, _) = pair_nodes(&a, &c);
    c.stop();
    drop(c);
    assert_eq!(a.set_holders(c_at_a, vec![h_at_a]), Ok(true));
    assert!(wait_status(&a, WAIT, |s| peer_status(s, c_at_a).usable_holders == vec![h_at_a]).is_some(), "{}", ra.shown());
    assert!(!peer_status(&a.status().unwrap(), c_at_a).confirmed);
    let id = a.send(c_at_a, "outbound only".into()).unwrap();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Sent { peer: c_at_a, id }).is_some(), "{}", ra.shown());
    let s = peer_status(&a.status().unwrap(), c_at_a);
    assert!(s.sent > 0 && !s.confirmed, "{s:?}");

    holder.quit();
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}
