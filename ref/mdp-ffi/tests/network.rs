//! Following the route: a check that finds the same address changes
//! nothing; a lost route sets no bearers, and lines wait and flow again
//! when it returns. The route is the test's (`test-hooks`).

mod common;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use mdp_ffi::{Node, NodeEvent, NotSentReason};

#[test]
fn the_same_address_changes_nothing_and_a_lost_route_recovers() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("route");
    let route: Arc<Mutex<Option<Ipv4Addr>>> = Arc::new(Mutex::new(Some(ip)));
    let probe = {
        let route = route.clone();
        Box::new(move |_target| *route.lock().unwrap())
    };
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), probe).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);

    // Each line is one datagram and delivery is best effort (spec 03): a
    // line not delivered is offered again (common::send_until_delivered).
    send_until_delivered(&a, b_at_a, &b, &rb, a_at_b, "one");
    send_until_delivered(&b, a_at_b, &a, &ra, b_at_a, "two");
    let before = wait_status(&a, WAIT, |s| peer_status(s, b_at_a).session && peer_status(s, b_at_a).current_address.is_some())
        .unwrap_or_else(|| panic!("{}", ra.shown()));
    let bound = before.bound.clone().unwrap();

    // The same address: told now, and found again by the periodic check.
    let (mark_a, mark_b) = (ra.mark(), rb.mark());
    a.network_changed();
    std::thread::sleep(Duration::from_millis(2500));
    let three = a.send(b_at_a, offer_text("three", 1)).unwrap();
    delivered_after_offers(&b, &rb, a_at_b, "three", 1, |line| {
        a.send(b_at_a, line.into()).unwrap();
    });
    // A's own record is complete up to the line's `Sent`: B's delivery
    // says nothing of A's dispatcher.
    assert!(ra.wait_from(mark_a, WAIT, |e| *e == NodeEvent::Sent { peer: b_at_a, id: three }).is_some(), "{}", ra.shown());
    // Once, and no other final report, over A's whole run up to a fence
    // (review confirmation 8).
    assert_eq!(finals_of(&fenced(&a, &ra), three), [NodeEvent::Sent { peer: b_at_a, id: three }], "{}", ra.shown());
    let quiet = |e: &NodeEvent| {
        matches!(
            e,
            NodeEvent::Rebound { .. } | NodeEvent::NoRoute | NodeEvent::SessionEnded { .. } | NodeEvent::HandshakeStarted { .. }
        )
    };
    assert!(!ra.since(mark_a).iter().any(quiet), "{:#?}", ra.since(mark_a));
    assert!(!rb.since(mark_b).iter().any(|e| matches!(e, NodeEvent::Validated { .. })), "{:#?}", rb.since(mark_b));
    assert_eq!(a.status().unwrap().bound, Some(bound.clone()));

    // The route is lost: no socket, no bearer; a line waits.
    let mark_a = ra.mark();
    *route.lock().unwrap() = None;
    a.network_changed();
    assert!(ra.wait_from(mark_a, WAIT, |e| *e == NodeEvent::NoRoute).is_some(), "{}", ra.shown());
    let status = a.status().unwrap();
    assert_eq!(status.bound, None);
    let waiting = a.send(b_at_a, offer_text("during the loss", 1)).unwrap();
    let waits = |e: &NodeEvent| matches!(e, NodeEvent::NotSent { id, reason: NotSentReason::NoAddress, waits: true, .. } if *id == waiting);
    assert!(ra.wait_from(mark_a, WAIT, waits).is_some(), "{:#?}", ra.since(mark_a));
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).waiting, 1);
    std::thread::sleep(Duration::from_millis(500));
    assert!(!rb.since(0).iter().any(|e| delivered(e, a_at_b, &offer_text("during the loss", 1))));

    // The route returns at the same address: same port, and the line goes.
    *route.lock().unwrap() = Some(ip);
    a.network_changed();
    assert!(ra.wait_from(mark_a, WAIT, |e| *e == NodeEvent::Rebound { addr: bound.clone() }).is_some(), "{:#?}", ra.since(mark_a));
    assert!(ra.wait_from(mark_a, WAIT, |e| *e == NodeEvent::Sent { peer: b_at_a, id: waiting }).is_some(), "{:#?}", ra.since(mark_a));
    // The waiting line went (its `Sent`); if its datagram is lost, the
    // line is offered again.
    delivered_after_offers(&b, &rb, a_at_b, "during the loss", 1, |line| {
        a.send(b_at_a, line.into()).unwrap();
    });
    // Over A's whole run up to a fence: the waiting line's wait said once,
    // and one final report, its `Sent` (review confirmation 8).
    let events = fenced(&a, &ra);
    assert_eq!(events.iter().filter(|e| waits(e)).count(), 1, "{events:#?}");
    assert_eq!(finals_of(&events, waiting), [NodeEvent::Sent { peer: b_at_a, id: waiting }], "{events:#?}");
    send_until_delivered(&b, a_at_b, &a, &ra, b_at_a, "after the loss");
    assert_eq!(a.status().unwrap().bound, Some(bound));
    assert!(!ra.since(mark_a).iter().any(|e| matches!(e, NodeEvent::SessionEnded { .. })), "{:#?}", ra.since(mark_a));

    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}
