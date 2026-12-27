//! The outbox: a line dropped once with its reason, the 100-line limit,
//! per-peer outboxes, a wait said once and again after a send, and every
//! line still waiting reported when the node stops (QA pass 1: O7, O8).

mod common;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use mdp_ffi::{Node, NodeEvent, NotSentReason};

/// A line too long for one datagram is dropped once with its reason, and
/// the line behind it is sent (kills M16).
#[test]
fn a_line_too_long_is_dropped_once_and_the_next_goes() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("toolong");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let long = a.send(b_at_a, "x".repeat(1170)).unwrap();
    let next = a.send(b_at_a, "after the long one".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "after the long one")).is_some(), "{}", ra.shown());
    // A's own record holds the earlier rejection once the next line's
    // final report is there: B's delivery says nothing of A's dispatcher
    // (review, C3).
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Sent { peer: b_at_a, id: next }).is_some(), "{}", ra.shown());
    let reasons: Vec<_> = ra.since(0).into_iter().filter(|e| matches!(e, NodeEvent::NotSent { id, .. } if *id == long)).collect();
    assert_eq!(reasons, [NodeEvent::NotSent { peer: b_at_a, id: long, reason: NotSentReason::TooLong, waits: false }]);
    // Over A's whole run, up to a fence: one final report each, the
    // dropped line never said sent; B has the next line once and never
    // the long one (review confirmation 8).
    let events = fenced(&a, &ra);
    assert_eq!(finals_of(&events, long), reasons, "{}", ra.shown());
    assert_eq!(finals_of(&events, next), [NodeEvent::Sent { peer: b_at_a, id: next }], "{}", ra.shown());
    let events = fenced(&b, &rb);
    assert_eq!(copies(&events, a_at_b, "after the long one"), 1, "{}", rb.shown());
    assert_eq!(copies(&events, a_at_b, &"x".repeat(1170)), 0, "{}", rb.shown());
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).waiting, 0);
    drop((a, b));
}

/// With no route, at most 100 lines wait per peer; the 101st is refused
/// as OutboxFull, and a line that waits is said once (kills M18, M14).
#[test]
fn at_most_100_lines_wait_per_peer() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("full");
    let ra = Recorder::new();
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), Box::new(|_| None)).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, _) = pair_nodes(&a, &b);
    let ids: Vec<u64> = (0..101).map(|i| a.send(b_at_a, format!("line {i}")).unwrap()).collect();
    let full = |e: &NodeEvent| matches!(e, NodeEvent::NotSent { id, reason: NotSentReason::OutboxFull, waits: false, .. } if *id == ids[100]);
    assert!(ra.wait(WAIT, full).is_some(), "{}", ra.shown());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).waiting, 100);
    let waits = ra.since(0).iter().filter(|e| matches!(e, NodeEvent::NotSent { waits: true, .. })).count();
    assert_eq!(waits, 1, "{}", ra.shown());
    // Over A's whole run, up to a fence: the 101st line refused once and
    // never said sent; the 100 that wait have no final report (review
    // confirmation 8).
    let events = fenced(&a, &ra);
    let refused = NodeEvent::NotSent { peer: b_at_a, id: ids[100], reason: NotSentReason::OutboxFull, waits: false };
    assert_eq!(finals_of(&events, ids[100]), [refused], "{}", ra.shown());
    for id in &ids[..100] {
        assert!(finals_of(&events, *id).is_empty(), "line {id}:\n{}", ra.shown());
    }
    drop((a, b));
}

/// A line that waits for one peer does not hold up lines for another, and
/// removing a pair reports each of its waiting lines exactly once (kills
/// M17, M19).
#[test]
fn a_line_waiting_for_one_peer_does_not_hold_up_another() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("perpeer");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let x = Node::start(config(&dir, "x", Some(ip)), Recorder::new()).unwrap();
    let (x_at_a, _) = pair_nodes(&a, &x);
    x.stop();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    assert!(x_at_a < b_at_a);

    let waiting: Vec<u64> = (0..3).map(|i| a.send(x_at_a, format!("for x {i}")).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(300));
    let for_b = a.send(b_at_a, "for b".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "for b")).is_some(), "a:\n{}", ra.shown());
    assert_eq!(peer_status(&a.status().unwrap(), x_at_a).waiting, 3);
    // B has the line once (review confirmation 8).
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "for b"), 1, "{}", rb.shown());

    assert_eq!(a.remove_pair(x_at_a), Ok(true));
    // Over A's whole run, up to a fence after the removal: each waiting
    // line has exactly one final report, the removal's, and the line for
    // B one, its `Sent` (review confirmation 8).
    let events = fenced(&a, &ra);
    for id in waiting {
        let dropped = NodeEvent::NotSent { peer: x_at_a, id, reason: NotSentReason::UnknownPeer, waits: false };
        assert_eq!(finals_of(&events, id), [dropped], "{events:#?}");
    }
    assert_eq!(finals_of(&events, for_b), [NodeEvent::Sent { peer: b_at_a, id: for_b }], "{events:#?}");
    drop((a, b, x));
}

/// A line that waits is said once; after a line is sent, the next wait is
/// said again (kills M14, M15).
#[test]
fn each_wait_is_said_once_and_again_after_a_send() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("again");
    let route: Arc<Mutex<Option<Ipv4Addr>>> = Arc::new(Mutex::new(Some(ip)));
    let probe = {
        let route = route.clone();
        Box::new(move |_target| *route.lock().unwrap())
    };
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), probe).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let first = a.send(b_at_a, "first".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "first")).is_some(), "{}", ra.shown());
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "first"), 1, "{}", rb.shown());

    let waits = |r: &Recorder, from: usize| r.since(from).iter().filter(|e| matches!(e, NodeEvent::NotSent { waits: true, .. })).count();
    let mut lines = vec![first];
    for round in 0..2 {
        // The mark before the route changes: a periodic check may see the
        // loss before the hint does.
        let mark = ra.mark();
        *route.lock().unwrap() = None;
        a.network_changed();
        assert!(ra.wait_from(mark, WAIT, |e| *e == NodeEvent::NoRoute).is_some());
        let id = a.send(b_at_a, format!("during loss {round}")).unwrap();
        let said = |e: &NodeEvent| matches!(e, NodeEvent::NotSent { id: i, waits: true, .. } if *i == id);
        assert!(ra.wait_from(mark, WAIT, said).is_some(), "round {round}: {:#?}", ra.since(mark));
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(waits(&ra, mark), 1, "said once: {:#?}", ra.since(mark));
        *route.lock().unwrap() = Some(ip);
        a.network_changed();
        assert!(ra.wait_from(mark, WAIT, |e| matches!(e, NodeEvent::Sent { id: i, .. } if *i == id)).is_some(), "{:#?}", ra.since(mark));
        lines.push(id);
    }
    // Over A's whole run, up to a fence: each line said sent once and
    // given no other final report; each wait said once (review
    // confirmation 8).
    let events = fenced(&a, &ra);
    for (i, id) in lines.into_iter().enumerate() {
        assert_eq!(finals_of(&events, id), [NodeEvent::Sent { peer: b_at_a, id }], "line {id}:\n{events:#?}");
        // Each line during a loss: its wait said once.
        if i > 0 {
            let said = events.iter().filter(|e| matches!(e, NodeEvent::NotSent { id: w, waits: true, .. } if *w == id)).count();
            assert_eq!(said, 1, "line {id}:\n{events:#?}");
        }
    }
    drop((a, b));
}

/// Lines still in the outbox when the node stops (the one reported as
/// waiting and the ones behind it, never reported yet) each get one final
/// `NotSent { reason: Stopped, waits: false }`; a send after the stop is
/// refused (O7).
#[test]
fn a_waiting_line_is_reported_when_the_node_stops() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("stopped");
    let ra = Recorder::new();
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), Box::new(|_| None)).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, _) = pair_nodes(&a, &b);
    let ids: Vec<u64> = (0..3).map(|i| a.send(b_at_a, format!("waits {i}")).unwrap()).collect();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::NotSent { id: i, waits: true, .. } if *i == ids[0])).is_some(), "{}", ra.shown());
    a.stop();
    assert_eq!(a.send(b_at_a, "too late".into()), Err(mdp_ffi::NodeError::NotRunning));
    for id in &ids {
        let last = |e: &NodeEvent| {
            matches!(e, NodeEvent::NotSent { id: i, reason: NotSentReason::Stopped, waits: false, .. } if i == id)
        };
        assert!(ra.wait(WAIT, last).is_some(), "{}", ra.shown());
    }
    // Each id is reported once as final, and none as sent: counted once
    // the dispatcher has let go of the listener, over every event the node
    // ever gave (review confirmation 8).
    drop(a);
    dispatcher_ended(&ra);
    let events = ra.since(0);
    for id in &ids {
        let stopped = NodeEvent::NotSent { peer: b_at_a, id: *id, reason: NotSentReason::Stopped, waits: false };
        assert_eq!(finals_of(&events, *id), [stopped], "{}", ra.shown());
    }
    drop(b);
}

/// Lines sent from another thread while the node stops are each either
/// refused (`NotRunning`) or reported once as final: none is lost
/// unreported (O7).
#[test]
fn a_line_sent_while_the_node_stops_is_refused_or_reported() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("stopsend");
    let ra = Recorder::new();
    let a = Arc::new(Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap());
    // At most 4000 lines: with Bound and Ready, fewer events than the
    // queue holds, so none can be dropped and each must be seen.
    let (started, sending) = std::sync::mpsc::channel();
    let sender = {
        let a = a.clone();
        std::thread::spawn(move || {
            let mut accepted = Vec::new();
            for i in 0..4000 {
                match a.send(99, format!("line {i}")) {
                    Ok(id) => accepted.push(id),
                    Err(mdp_ffi::NodeError::NotRunning) => break,
                    Err(e) => panic!("unexpected send error: {e}"),
                }
                if i == 20 {
                    let _ = started.send(());
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            accepted
        })
    };
    // Stop while the lines are coming.
    sending.recv_timeout(WAIT).unwrap();
    a.stop();
    let accepted = sender.join().unwrap();
    eprintln!("accepted {} of 4000 before the stop", accepted.len());
    assert!(accepted.len() < 4000, "the stop came after every line; nothing raced it");
    // Every accepted id gets exactly one final report: UnknownPeer for a
    // line taken in, Stopped for one still in the outbox or queued.
    for id in &accepted {
        let final_for = |e: &NodeEvent| *e == NodeEvent::NotSent { peer: 99, id: *id, reason: NotSentReason::UnknownPeer, waits: false };
        assert!(ra.wait(WAIT, final_for).is_some(), "no final report for line {id}");
    }
    // Counted once the dispatcher has let go of the listener, over every
    // event the node ever gave: each accepted line exactly one final
    // report (a `Sent` counts too), and none for any other id (review
    // confirmation 8).
    drop(a);
    dispatcher_ended(&ra);
    let events = ra.since(0);
    for id in &accepted {
        assert_eq!(finals_of(&events, *id).len(), 1, "line {id}");
    }
    let finals = events.iter().filter(|e| matches!(e, NodeEvent::Sent { .. } | NodeEvent::NotSent { waits: false, .. })).count();
    assert_eq!(finals, accepted.len());
    assert!(!events.iter().any(|e| matches!(e, NodeEvent::EventsDropped { .. })));
}
