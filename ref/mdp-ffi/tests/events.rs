//! The dispatcher and the event queue: a listener that fails once still
//! gets the later events; a listener that does not keep up does not hold
//! up the driver, and what it lost is counted and said once there is room
//! (QA pass 1: O1, O3, O10); a file is not read while the listener is
//! behind (review, R1), measured against the queue's actual capacity (C3).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;

use common::*;
use mdp_ffi::{Node, NodeError, NodeEvent, NodeListener, Via};

/// A listener that panics once, on the first event, and records the rest.
#[derive(Default)]
struct PanicsOnce {
    inner: Recorder,
    panicked: AtomicBool,
}

impl NodeListener for PanicsOnce {
    fn on_event(&self, event: NodeEvent) {
        if !self.panicked.swap(true, Ordering::SeqCst) {
            panic!("a listener fault (expected by this test)");
        }
        self.inner.on_event(event);
    }
}

/// One failing `on_event` (a panic, as UniFFI makes of a foreign
/// exception) costs that event only: delivery goes on (O1).
#[test]
fn a_listener_that_fails_once_still_gets_later_events() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("panicky");
    let listener = Arc::new(PanicsOnce::default());
    let node = Node::start(config(&dir, "a", Some(ip)), listener.clone()).unwrap();
    // Bound went to the panicking call; Ready must still arrive.
    let ready = listener.inner.wait(Duration::from_secs(5), |e| matches!(e, NodeEvent::Ready { .. }));
    let dropped = node.status().unwrap().events_dropped;
    node.stop();
    assert!(ready.is_some(), "no event after the listener failed once; events_dropped = {dropped}");
    assert_eq!(dropped, 0);
}

/// A listener that blocks until opened, then records.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    opened: Condvar,
    inner: Recorder,
    /// The dispatcher has handed over its first event (`Bound`).
    entered: AtomicBool,
}

impl Gate {
    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }

    /// Waits until the dispatcher holds `Bound` in the listener, so that
    /// the number of events lost has a known basis: 4096 wait (`Ready`
    /// and 4095 lines) and the rest of 5000 lines are lost.
    fn wait_entered(&self) {
        let deadline = std::time::Instant::now() + WAIT;
        while !self.entered.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < deadline, "the dispatcher did not take Bound");
            std::thread::yield_now();
        }
    }
}

impl NodeListener for Gate {
    fn on_event(&self, event: NodeEvent) {
        self.entered.store(true, Ordering::Release);
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.opened.wait(open).unwrap();
        }
        drop(open);
        self.inner.on_event(event);
    }
}

fn status_within(node: &Arc<Node>, wait: Duration) -> Option<mdp_ffi::NodeStatus> {
    let (tx, rx) = mpsc::channel();
    let node = node.clone();
    std::thread::spawn(move || {
        let _ = tx.send(node.status());
    });
    rx.recv_timeout(wait).ok().and_then(|s| s.ok())
}

/// A listener that does not keep up: the driver does not wait for it,
/// counts what it drops, says so with one `EventsDropped` once there is
/// room again, without waiting for another event, and resets the count
/// (O3, O10; kills M35, M36).
#[test]
fn a_slow_listener_loses_events_counted_and_reported() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("slow");
    let gate = Arc::new(Gate::default());
    let node = Arc::new(Node::start(config(&dir, "a", Some(ip)), gate.clone()).unwrap());
    // Opens the gate if an assertion fails before it is opened: the
    // dispatcher is not left parked.
    let _opens = OnDrop(|| gate.open());
    gate.wait_entered();
    // Each line to an unknown peer gives one NotSent event.
    for i in 0..5000 {
        node.send(99, format!("line {i}")).unwrap();
    }
    let status = status_within(&node, Duration::from_secs(10));
    // Opened before any assertion: a failure must not leave the
    // dispatcher parked.
    gate.open();
    let status = status.expect("the driver answers while the listener blocks");
    // Bound is in the listener's hands, 4096 wait (Ready and 4095 lines),
    // the rest is dropped.
    assert_eq!(status.events_dropped, 5000 - 4095, "{status:?}");
    // Said once there is room, with no other event to carry it.
    let report = gate.inner.wait(Duration::from_secs(3), |e| matches!(e, NodeEvent::EventsDropped { .. }));
    assert_eq!(report, Some(NodeEvent::EventsDropped { count: 905 }), "{:?}", gate.inner.since(4090));
    // A later event comes alone: the count was reset (kills M35).
    node.send(99, "one more".into()).unwrap();
    assert!(gate.inner.wait(WAIT, |e| matches!(e, NodeEvent::NotSent { id: 5001, .. })).is_some());
    node.send(99, "and one more".into()).unwrap();
    assert!(gate.inner.wait(WAIT, |e| matches!(e, NodeEvent::NotSent { id: 5002, .. })).is_some());
    let reports = gate.inner.since(0).iter().filter(|e| matches!(e, NodeEvent::EventsDropped { .. })).count();
    assert_eq!(reports, 1, "reported once");
    assert_eq!(node.status().unwrap().events_dropped, 905, "the total stays");
    node.stop();
}

/// Once the listener has caught up, `EventsDropped` comes without waiting
/// for another event (O3).
#[test]
fn events_dropped_is_said_once_there_is_room() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("slow2");
    let gate = Arc::new(Gate::default());
    let node = Arc::new(Node::start(config(&dir, "a", Some(ip)), gate.clone()).unwrap());
    // Opens the gate if an assertion fails before it is opened: the
    // dispatcher is not left parked.
    let _opens = OnDrop(|| gate.open());
    gate.wait_entered();
    for i in 0..5000 {
        node.send(99, format!("line {i}")).unwrap();
    }
    // Every line taken in (the status comes after them): the loss is made.
    let status = status_within(&node, Duration::from_secs(10));
    gate.open();
    let status = status.expect("the driver answers while the listener blocks");
    assert_eq!(status.events_dropped, 905);
    let reported = gate.inner.wait(Duration::from_secs(3), |e| matches!(e, NodeEvent::EventsDropped { .. }));
    node.stop();
    assert!(reported.is_some(), "EventsDropped is not said until another event comes, though the queue has room");
}

/// A file is not read while the listener is behind: a file opens once, and
/// spec 03 delivers its data to the application (spec 06, "Reading"), so
/// `file_in` answers `Busy` at once and reads nothing; once the listener
/// has caught up, the same bytes open, once, and the line arrives (review,
/// R1). The `Busy` reading makes no event, not even one the full queue
/// drops: every event B makes is accounted for, delivered or dropped
/// (review confirmation 14, C1). Loopback only.
#[test]
fn a_file_is_not_read_while_the_listener_is_behind() {
    let ip = std::net::Ipv4Addr::LOCALHOST;
    let dir = scratch("filebehind");
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let text = "read me once there is room";
    // Its one `FileWritten`, between fences around it (review confirmation 9).
    let packet = file_out_once(&a, &ra, b_at_a, text.into()).unwrap();
    drop(a);

    let gate = Arc::new(Gate::default());
    let b = Arc::new(Node::start(config(&dir, "b", Some(ip)), gate.clone()).unwrap());
    // Opens the gate if an assertion fails before it is opened: the
    // dispatcher is not left parked.
    let _opens = OnDrop(|| gate.open());
    gate.wait_entered();
    for i in 0..5000 {
        b.send(99, format!("line {i}")).unwrap();
    }
    // Every line taken in (the status comes after them): the queue is full.
    let status = status_within(&b, Duration::from_secs(10));
    // At once: the caller's own 5 s reply timeout also gives `Busy`, so the
    // answer must come well before it (review confirmation 6, C1).
    let asked = std::time::Instant::now();
    let behind = b.file_in(packet.clone());
    let took = asked.elapsed();
    // The count again, the listener still parked: whatever the refused
    // reading made, queued or dropped, is in it by now (a status makes no
    // event).
    let after_busy = status_within(&b, Duration::from_secs(10));
    gate.open();
    // Every event B made in that window is accounted for, delivered or
    // dropped: `Bound` is in the listener's hands, `Ready` and 4095 lines
    // wait, and exactly the other 905 lines are dropped, the same count
    // before the reading and after it. A report about the unread file
    // counted as dropped (never seen by the listener) fails here (review
    // confirmation 14, C1).
    let before = status.expect("the driver answers while the listener blocks").events_dropped;
    assert_eq!(before, 5000 - 4095, "the queue was not full, or B made other events");
    assert_eq!(after_busy.map(|s| s.events_dropped), Some(before), "the unread file made an event, dropped");
    assert!(took < Duration::from_secs(3), "file admission waited {took:?}");
    assert_eq!(behind, Err(NodeError::Busy), "a file read while its line could not be queued");

    let report = gate.inner.wait(WAIT, |e| matches!(e, NodeEvent::EventsDropped { .. }));
    assert_eq!(report, Some(NodeEvent::EventsDropped { count: 905 }), "{}", gate.inner.shown());
    // Each reading looked at whole up to a fence after it, a fence first
    // (so the lines refused earlier are all recorded before it): the line
    // must come before its `FileRead`, and no other event, a diagnostic
    // included, is between the fences (review confirmation 3, C2;
    // confirmation 13, C1).
    let line = NodeEvent::Delivered { peer: a_at_b, data: text.as_bytes().to_vec(), text: text.into(), from: None, via_inferred: Via::File };
    read_opens(&b, &gate.inner, &packet, Some(line.clone()));
    // The second reading opens nothing and says only that: no other event
    // at all up to the fence (spec 06, rule 7; review confirmation 5, C1).
    read_nothing(&b, &gate.inner, &packet);
    // Over B's whole run (the `Busy` reading included): the line once
    // (review confirmation 8), and exactly the two readings' reports: the
    // `Busy` reading, not read, gave none (review confirmation 9, C2). Every
    // other event is the start's, a line for no pair (the 5000 and the
    // fences) or the count of those dropped: none about the file that was
    // not read (review confirmation 13, C1).
    let whole = fenced(&b, &gate.inner);
    assert_eq!(copies(&whole, a_at_b, text), 1, "{}", gate.inner.shown());
    assert_eq!(file_reports(&whole), [NodeEvent::FileRead { opened: true }, NodeEvent::FileRead { opened: false }], "{}", gate.inner.shown());
    let other = |e: &&NodeEvent| {
        !matches!(e, NodeEvent::Bound { .. } | NodeEvent::Ready { .. } | NodeEvent::EventsDropped { .. } | NodeEvent::NotSent { peer: 99, .. })
    };
    let about_the_file: Vec<&NodeEvent> = whole.iter().filter(other).collect();
    assert_eq!(about_the_file, [&line, &NodeEvent::FileRead { opened: true }, &NodeEvent::FileRead { opened: false }], "{}", gate.inner.shown());
    // The 905 dropped are said once, and nothing was dropped after them:
    // the listener got every other event B made (the start, 4095 of the
    // 5000 lines, the fences and the readings').
    let reports: Vec<&NodeEvent> = whole.iter().filter(|e| matches!(e, NodeEvent::EventsDropped { .. })).collect();
    assert_eq!(reports, [&NodeEvent::EventsDropped { count: 905 }], "{}", gate.inner.shown());
    let flood = whole.iter().filter(|e| matches!(e, NodeEvent::NotSent { peer: 99, id, .. } if *id <= 5000)).count();
    assert_eq!(flood + 905, 5000, "{}", gate.inner.shown());
    assert_eq!(b.status().unwrap().events_dropped, 905, "{}", gate.inner.shown());
    b.stop();
    let _ = std::fs::remove_dir_all(dir);
}

/// The room a file needs is measured against the queue's actual capacity:
/// with a queue of 2 places, `Bound` in the listener's hands and `Ready`
/// waiting, a file is refused with `Busy`, unread, rather than read with
/// no place for its `FileRead` (review, C3). Loopback only.
#[test]
fn a_file_is_not_read_beyond_a_small_queue() {
    let ip = std::net::Ipv4Addr::LOCALHOST;
    let dir = scratch("filesmall");
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let packet = file_out_once(&a, &ra, b_at_a, "no room for me".into()).unwrap();
    drop(a);

    let gate = Arc::new(Gate::default());
    let b = Arc::new(Node::start_with_queue_capacity(config(&dir, "b", Some(ip)), gate.clone(), 2).unwrap());
    // Opens the gate if an assertion fails before it is opened: the
    // dispatcher is not left parked.
    let _opens = OnDrop(|| gate.open());
    gate.wait_entered();
    let behind = b.file_in(packet.clone());
    // With the delivered count, the dropped count, the listener still
    // parked: an event the refused reading made and the queue dropped
    // would never reach the record checked below (review confirmation 14).
    let counts = status_within(&b, Duration::from_secs(10)).map(|s| (peer_status(&s, a_at_b).delivered, s.events_dropped));
    gate.open();
    assert_eq!(behind, Err(NodeError::Busy), "a file read with no place for its FileRead");
    assert_eq!(counts, Some((0, 0)), "the file was read, or an event was dropped");
    // Once `Ready` is with the listener the queue is empty, and a fence
    // fits: up to it B gave no file report, the unread file's included
    // (review confirmation 9), and no other event: B's whole record is its
    // start and the fence, nothing about the file that was not read (review
    // confirmation 13, C1).
    assert!(gate.inner.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", gate.inner.shown());
    let end = fence(&b, &gate.inner, gate.inner.mark());
    assert!(file_reports(&gate.inner.since(0)).is_empty(), "{}", gate.inner.shown());
    assert!(
        matches!(&gate.inner.since(0)[..], [NodeEvent::Bound { .. }, NodeEvent::Ready { pairs, refused }, last] if *pairs == [a_at_b] && refused.is_empty() && *last == end),
        "{}",
        gate.inner.shown()
    );
    b.stop();
    let _ = std::fs::remove_dir_all(dir);
}
