//! What a node serves as a holder, as far as loopback shows it: the
//! defaults, the policy read back, the flags a pairing carries, and what a
//! suspension or a change of the date does on each kind of timer. What
//! needs a session is in `holding.rs`.

mod common;

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use mdp_ffi::{Node, NodeError, NodeEvent, ServicePolicy};

const HERE: Option<Ipv4Addr> = Some(Ipv4Addr::LOCALHOST);

fn policy(relay: bool, hold: bool) -> ServicePolicy {
    ServicePolicy { relay, hold, ..ServicePolicy::default() }
}

/// Everything is off unless asked for, and `Node::start` asks for nothing.
#[test]
fn nothing_is_served_by_default() {
    let off = ServicePolicy::default();
    assert_eq!((off.relay, off.hold, off.keep_across_restart), (false, false, false));
    assert_eq!((off.relay_bytes_per_hour, off.relay_bytes_per_hour_per_peer), (None, None));
    assert_eq!(off.max_held_items as usize, mdp::rendezvous::HOLD_TOTAL);
    // The specified number, which the bindings' default also names as a
    // literal. No record of a binding is made here.
    assert_eq!(off.max_held_items, 4096);

    let dir = scratch("services-default");
    let node = Node::start(config(&dir, "a", HERE), Recorder::new()).unwrap();
    let status = node.service_status().unwrap();
    assert_eq!(status.policy, off);
    assert_eq!((status.held_items, status.held_bytes, status.registered_peers), (0, 0, 0));
    assert_eq!((status.relayed_packets, status.relayed_bytes, status.relay_refused), (0, 0, 0));
    assert_eq!((status.items_taken, status.items_released, status.holding_failed), (0, 0, false));
}

/// The policy in force is the one last given, whole, whichever way it was
/// given.
#[test]
fn the_policy_in_force_is_the_last_one_given() {
    let dir = scratch("services-policy");
    let first = ServicePolicy {
        relay: true,
        hold: true,
        max_held_items: 7,
        keep_across_restart: true,
        relay_bytes_per_hour: Some(1_000_000),
        relay_bytes_per_hour_per_peer: Some(0),
    };
    let node = Node::start_with_services(config(&dir, "a", HERE), first.clone(), Recorder::new()).unwrap();
    assert_eq!(node.service_status().unwrap().policy, first);
    let second = ServicePolicy { max_held_items: 0, relay_bytes_per_hour: None, ..first };
    assert_eq!(node.set_services(second.clone()).unwrap().policy, second);
    assert_eq!(node.service_status().unwrap().policy, second);
    node.stop();
    assert_eq!(node.set_services(second), Err(NodeError::NotRunning));
    assert_eq!(node.service_status(), Err(NodeError::NotRunning));
}

/// A pairing carries the flags of the policy in force when it was opened,
/// each by itself, in both roles and in both versions; a pair made earlier
/// keeps its own.
#[test]
fn a_pairing_carries_the_flags_of_the_policy_in_force() {
    let dir = scratch("services-flags");
    let holder = Node::start(config(&dir, "h", HERE), Recorder::new()).unwrap();
    let peer = Node::start(config(&dir, "p", HERE), Recorder::new()).unwrap();
    let flags = |handle| {
        let s = peer_status(&peer.status().unwrap(), handle);
        (s.will_relay, s.will_hold)
    };
    let mut made = Vec::new();
    for (relay, hold) in [(false, false), (true, false), (false, true), (true, true)] {
        holder.set_services(policy(relay, hold)).unwrap();
        // The holder opens the pairing, then the peer does.
        made.push((pair_nodes(&holder, &peer).1, (relay, hold)));
        made.push((pair_nodes(&peer, &holder).0, (relay, hold)));
        let (ours, theirs) = (holder.pairing_start_v1().unwrap(), peer.pairing_start_v1().unwrap());
        holder.pairing_complete_text(theirs.text).unwrap();
        made.push((peer.pairing_complete_text(ours.text).unwrap().peer, (relay, hold)));
    }
    // Changed between the opening and the completion: the payload shown
    // already says what it says.
    let offer = holder.pairing_start().unwrap();
    holder.set_services(policy(false, false)).unwrap();
    made.push((peer.pairing_respond_text(offer.text).unwrap().peer, (true, true)));
    // Every pair, looked at after all the changes.
    for (handle, expected) in made {
        assert_eq!(flags(handle), expected, "pair {handle}");
    }
    // The other way: the peer serves nothing, whatever the holder does.
    assert!(holder.status().unwrap().peers.iter().all(|p| !p.will_relay && !p.will_hold));
}

/// With a timer that counts suspended time, neither a suspension nor a
/// change of the date is a `Resumed`. (What is kept then, and what ends, is
/// in `holding.rs`: this node has nothing to lose.)
#[test]
fn a_counting_timer_says_no_resumed() {
    let dir = scratch("clock-counting");
    let (clocks, recorder) = (Clocks::new(), Recorder::new());
    let node = clocks.start(config(&dir, "a", None), policy(true, true), recorder.clone(), true, |_| HERE);
    for clock in [&clocks.date, &clocks.slept, &clocks.date] {
        clock.fetch_add(30 * 24 * 3600, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(300));
        fence(&node, &recorder, recorder.mark());
    }
    let said: Vec<_> = fenced(&node, &recorder).iter().map(|e| e.name()).collect();
    assert_eq!(said, ["bound", "ready", "not_sent", "not_sent", "not_sent", "not_sent"], "{}", recorder.shown());
}

/// With one that does not, a date that ran ahead is taken for a suspension,
/// as before: `Resumed`, once for each.
#[test]
fn a_timer_that_does_not_count_goes_by_the_date() {
    let dir = scratch("clock-plain");
    let (clocks, recorder) = (Clocks::new(), Recorder::new());
    let node = clocks.start(config(&dir, "a", None), policy(true, true), recorder.clone(), false, |_| HERE);
    for clock in [&clocks.date, &clocks.slept] {
        let mark = recorder.mark();
        clock.store(10, Ordering::SeqCst);
        assert!(recorder.wait_from(mark, WAIT, |e| *e == NodeEvent::Resumed).is_some(), "{}", recorder.shown());
    }
    std::thread::sleep(Duration::from_millis(300));
    let resumed = fenced(&node, &recorder).iter().filter(|e| **e == NodeEvent::Resumed).count();
    assert_eq!(resumed, 2, "{}", recorder.shown());
}

/// A clock that stops working: how long the device was suspended is not
/// known, so it is taken as not counted (an `Error`, then `Resumed`), once,
/// and from then on the date is looked at: a date set ahead before that, when
/// it was not, is no second `Resumed`. The node goes on.
#[test]
fn a_clock_that_fails_is_taken_as_not_counting() {
    let dir = scratch("clock-broken");
    let (clocks, recorder) = (Clocks::new(), Recorder::new());
    let node = clocks.start(config(&dir, "a", None), policy(true, true), recorder.clone(), true, |_| HERE);
    clocks.date.store(24 * 3600, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300));
    fence(&node, &recorder, 0);
    let mark = recorder.mark();
    clocks.broken.store(true, Ordering::SeqCst);
    assert!(recorder.wait_from(mark, WAIT, |e| *e == NodeEvent::Resumed).is_some(), "{}", recorder.shown());
    std::thread::sleep(Duration::from_millis(300));
    fence(&node, &recorder, mark);
    let said: Vec<_> = recorder.since(mark).iter().map(|e| e.name()).collect();
    assert_eq!(said, ["error", "resumed", "not_sent"], "{}", recorder.shown());
    let mark = recorder.mark();
    clocks.date.fetch_add(10, Ordering::SeqCst);
    assert!(recorder.wait_from(mark, WAIT, |e| *e == NodeEvent::Resumed).is_some(), "{}", recorder.shown());
    node.status().unwrap();
}

/// A suspension during the start itself, on a timer that does not count it:
/// found before anything else, since the date it is compared with was read
/// before the store was. (The date runs ahead once the port file is there,
/// which is after the store was read.)
#[test]
fn a_suspension_during_the_start_is_found() {
    let dir = scratch("clock-start");
    let recorder = Recorder::new();
    let config = config(&dir, "a", None);
    let port_file = std::path::PathBuf::from(&config.port_file);
    let date = move || {
        let slept = if port_file.exists() { 8 * 24 * 3600 } else { 0 };
        std::time::SystemTime::now() + Duration::from_secs(slept)
    };
    let node = Node::start_with_clocks(config, policy(true, true), recorder.clone(), Box::new(|_| HERE), Box::new(date), None).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let said: Vec<_> = fenced(&node, &recorder).iter().map(|e| e.name()).collect();
    assert_eq!(said, ["bound", "ready", "resumed", "not_sent"], "{}", recorder.shown());
}

/// A clock that gives the timer its start and then fails, before the
/// endpoint has its first reading: as one that cannot be read at the start.
/// Said once, and nothing is discarded, since nothing was there.
#[test]
fn a_clock_that_fails_before_the_endpoint_starts_is_not_used() {
    let dir = scratch("clock-once");
    let recorder = Recorder::new();
    let origin = std::time::Instant::now();
    let mut first = true;
    let boottime = Box::new(move || {
        if std::mem::take(&mut first) { Ok(origin.elapsed()) } else { Err(std::io::Error::other("no clock")) }
    });
    let monotonic = Box::new(move || Ok(origin.elapsed()));
    let node = Node::start_with_clocks(
        config(&dir, "a", None),
        policy(true, true),
        recorder.clone(),
        Box::new(|_| HERE),
        Box::new(std::time::SystemTime::now),
        Some([boottime, monotonic]),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let said: Vec<_> = fenced(&node, &recorder).iter().map(|e| e.name()).collect();
    assert_eq!(said, ["bound", "ready", "error", "not_sent"], "{}", recorder.shown());
}

/// A clock that cannot be read at the start: the node starts on the other
/// kind of timer, says so once, and discards nothing.
#[test]
fn a_clock_that_fails_at_the_start_is_not_used() {
    let dir = scratch("clock-none");
    let (clocks, recorder) = (Clocks::new(), Recorder::new());
    clocks.broken.store(true, Ordering::SeqCst);
    let node = clocks.start(config(&dir, "a", None), policy(true, true), recorder.clone(), true, |_| HERE);
    let said: Vec<_> = fenced(&node, &recorder).iter().map(|e| e.name()).collect();
    assert_eq!(said, ["bound", "ready", "error", "not_sent"], "{}", recorder.shown());
    clocks.date.store(10, Ordering::SeqCst);
    assert!(recorder.wait(WAIT, |e| *e == NodeEvent::Resumed).is_some(), "{}", recorder.shown());
}
