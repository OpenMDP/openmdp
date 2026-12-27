//! Failures and races (QA passes 2 and 3): `stop` and the last `Node`
//! dropped inside `on_event`, `Busy` from a driver held up, a driver or a
//! start that panics, a suspension seen only after a blocking receive, the
//! loss count of a stop while the listener is blocked, and pairings that
//! end their ceremony, a line queued in the same batch as the pairing
//! that takes its handle, and a file read after its caller gave up.

mod common;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use common::*;
use mdp_ffi::{Node, NodeError, NodeEvent, NodeListener, NotSentReason};

/// A listener that, on the first event after it is armed, takes the node
/// out of its slot and stops it, or drops it, then says so.
struct Takes {
    node: Mutex<Option<Arc<Node>>>,
    stop_first: bool,
    done: Mutex<Option<mpsc::Sender<()>>>,
    inner: Recorder,
}

impl NodeListener for Takes {
    fn on_event(&self, event: NodeEvent) {
        // Only the intended trigger takes the node: `Bound` or `Ready`
        // still in dispatch must not.
        let trigger = if self.stop_first { matches!(event, NodeEvent::NotSent { .. }) } else { event == NodeEvent::NoRoute };
        self.inner.on_event(event);
        if !trigger {
            return;
        }
        let Some(node) = self.node.lock().unwrap().take() else { return };
        if self.stop_first {
            node.stop();
        }
        drop(node);
        if let Some(done) = self.done.lock().unwrap().take() {
            let _ = done.send(());
        }
    }
}

/// `stop()` called inside `on_event` returns, and the node is stopped.
#[test]
fn stop_inside_on_event_returns() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("stopinside");
    let (done, finished) = mpsc::channel();
    let listener = Arc::new(Takes { node: Mutex::new(None), stop_first: true, done: Mutex::new(Some(done)), inner: Recorder::default() });
    let node = Arc::new(Node::start(config(&dir, "a", Some(ip)), listener.clone()).unwrap());
    *listener.node.lock().unwrap() = Some(node.clone());
    node.send(99, "an event".into()).unwrap();
    assert!(finished.recv_timeout(Duration::from_secs(10)).is_ok(), "stop inside on_event did not return");
    assert_eq!(node.status(), Err(NodeError::NotRunning));
}

/// The last `Node` dropped inside `on_event` stops it, and the drop
/// returns; the store is released.
#[test]
fn the_last_node_dropped_inside_on_event() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("dropinside");
    let armed = Arc::new(AtomicBool::new(false));
    // Once armed, the route is lost: the next check (within 2 s) gives an
    // event with no handle to the node left outside the listener.
    let probe = {
        let armed = armed.clone();
        Box::new(move |_| if armed.load(Ordering::SeqCst) { None } else { Some::<Ipv4Addr>(ip) })
    };
    let (done, finished) = mpsc::channel();
    let listener = Arc::new(Takes { node: Mutex::new(None), stop_first: false, done: Mutex::new(Some(done)), inner: Recorder::default() });
    let c = config(&dir, "a", None);
    let node = Arc::new(Node::start_with_route_probe(c.clone(), listener.clone(), probe).unwrap());
    assert!(listener.inner.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some());
    let weak = Arc::downgrade(&node);
    *listener.node.lock().unwrap() = Some(node);
    armed.store(true, Ordering::SeqCst);
    assert!(finished.recv_timeout(Duration::from_secs(10)).is_ok(), "the drop inside on_event did not return");
    assert!(weak.upgrade().is_none());
    assert!(Node::start(config(&dir, "a", Some(ip)), Recorder::new()).is_ok(), "the store was not released");
}

/// A route probe that the test can stall, and free again.
#[derive(Clone, Default)]
struct Stall(Arc<(Mutex<bool>, Condvar)>);

impl Stall {
    fn probe(&self, ip: Ipv4Addr) -> Box<dyn FnMut(std::net::SocketAddrV4) -> Option<Ipv4Addr> + Send> {
        let stall = self.0.clone();
        Box::new(move |_| {
            let (held, freed) = &*stall;
            let mut held = held.lock().unwrap();
            while *held {
                held = freed.wait(held).unwrap();
            }
            Some(ip)
        })
    }

    fn hold(&self) {
        *self.0.0.lock().unwrap() = true;
    }

    fn free(&self) {
        *self.0.0.lock().unwrap() = false;
        self.0.1.notify_all();
    }

    /// Frees the probe after `after`, whatever the test does: a failing
    /// assertion must not leave the driver held (dropping the node would
    /// then wait for it for good).
    /// It ends early once the probe is freed.
    fn watchdog(&self, after: Duration) -> std::thread::JoinHandle<()> {
        let stall = self.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + after;
            while Instant::now() < deadline {
                if !*stall.0.0.lock().unwrap() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            stall.free();
        })
    }
}

/// A driver held up past 5 seconds (here by a route probe that stalls)
/// makes a waiting method return `Busy`, not block; once it is free again
/// it answers.
#[test]
fn a_driver_held_up_gives_busy() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("busy");
    let stall = Stall::default();
    let ra = Recorder::new();
    let node = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), stall.probe(ip)).unwrap();
    assert!(node.status().is_ok());
    stall.hold();
    node.network_changed();
    let watchdog = stall.watchdog(Duration::from_secs(7));
    let asked = Instant::now();
    let answer = node.status();
    let took = asked.elapsed();
    stall.free();
    watchdog.join().unwrap();
    assert_eq!(answer, Err(NodeError::Busy), "after {took:?}");
    assert!(took >= Duration::from_secs(4) && took < Duration::from_secs(7), "{took:?}");
    assert!(node.status().is_ok());
}

/// A driver that panics ends the run: the application gets `Error` with no
/// panic text, later calls get `NotRunning`, and the store is released.
#[test]
fn a_driver_that_panics_ends_the_run() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("driverpanic");
    let fail = Arc::new(AtomicBool::new(false));
    let probe = {
        let fail = fail.clone();
        Box::new(move |_| {
            if fail.load(Ordering::SeqCst) {
                panic!("a probe fault (expected by this test)");
            }
            Some::<Ipv4Addr>(ip)
        })
    };
    let ra = Recorder::new();
    let c = config(&dir, "a", None);
    let node = Node::start_with_route_probe(c.clone(), ra.clone(), probe).unwrap();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some());
    let port: u16 = node.status().unwrap().bound.unwrap().rsplit(':').next().unwrap().parse().unwrap();
    fail.store(true, Ordering::SeqCst);
    node.network_changed();
    let error = ra.wait(WAIT, |e| matches!(e, NodeEvent::Error { .. }));
    assert_eq!(error, Some(NodeEvent::Error { what: "driver stopped unexpectedly".into() }), "{}", ra.shown());
    assert_eq!(node.status(), Err(NodeError::NotRunning));
    assert_eq!(node.send(1, "x".into()), Err(NodeError::NotRunning));
    node.stop();
    // The store and the very port are free again.
    let mut again = config(&dir, "a", Some(ip));
    again.port = Some(port);
    assert!(Node::start(again, Recorder::new()).is_ok(), "the store or the port was not released");
}

/// A panic while starting is a `Config` error without its text, and leaves
/// nothing held.
#[test]
fn a_start_that_panics_is_an_error() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("startpanic");
    let c = config(&dir, "a", None);
    let started = Node::start_with_route_probe(c.clone(), Recorder::new(), Box::new(|_| panic!("a probe fault (expected by this test)")));
    assert_eq!(started.err(), Some(NodeError::Config { what: "node initialization failed".into() }));
    assert!(Node::start(config(&dir, "a", Some(ip)), Recorder::new()).is_ok(), "the store was not released");
}

/// A latch the driver passes just before each receive batch: once armed,
/// the driver waits there until it is released.
#[derive(Default)]
struct Latch {
    armed: Mutex<bool>,
    released: Condvar,
    entered: AtomicBool,
}

impl Latch {
    fn hook(self: &Arc<Self>) -> Box<dyn FnMut() + Send> {
        let latch = self.clone();
        Box::new(move || {
            let mut armed = latch.armed.lock().unwrap();
            if *armed {
                latch.entered.store(true, Ordering::SeqCst);
            }
            while *armed {
                armed = latch.released.wait(armed).unwrap();
            }
        })
    }

    fn release(&self) {
        *self.armed.lock().unwrap() = false;
        self.released.notify_all();
    }
}

/// A suspension seen only when a blocking receive returns: the session is
/// discarded before the packet is looked at, so the datagram sealed under
/// it is not accepted (R4, C6). Deterministic: A is held after its last
/// reading of the clocks and before its receive; B's line is sent and
/// waits in A's socket; the wall clock jumps; A is released into the
/// receive, which returns the packet at once.
#[test]
fn a_suspension_is_handled_before_the_packet_that_ends_the_wait() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("wakepacket");
    let ahead = Arc::new(AtomicU64::new(0));
    let wall = {
        let ahead = ahead.clone();
        Box::new(move || SystemTime::now() + Duration::from_secs(ahead.load(Ordering::SeqCst)))
    };
    let latch = Arc::new(Latch::default());
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let probe = Box::new(move |_| Some::<Ipv4Addr>(ip));
    let a = Node::start_with_receive_latch(config(&dir, "a", None), ra.clone(), probe, wall, latch.hook()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    b.send(a_at_b, "before".into()).unwrap();
    assert!(ra.wait(WAIT, |e| delivered(e, b_at_a, "before")).is_some(), "{}", ra.shown());
    // The line once, over A's whole run up to a fence (review confirmation 8).
    assert_eq!(copies(&fenced(&a, &ra), b_at_a, "before"), 1, "{}", ra.shown());
    std::thread::sleep(Duration::from_millis(500));

    *latch.armed.lock().unwrap() = true;
    let deadline = Instant::now() + WAIT;
    while !latch.entered.load(Ordering::SeqCst) {
        if Instant::now() > deadline {
            latch.release();
            panic!("A did not reach its receive");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mark = ra.mark();
    let id = b.send(a_at_b, "after the jump".into()).unwrap_or_else(|e| {
        latch.release();
        panic!("send failed: {e}")
    });
    let sent = rb.wait(WAIT, |e| *e == NodeEvent::Sent { peer: a_at_b, id });
    std::thread::sleep(Duration::from_millis(200));
    ahead.store(10, Ordering::SeqCst);
    latch.release();
    assert!(sent.is_some(), "{}", rb.shown());
    assert!(ra.wait_from(mark, WAIT, |e| *e == NodeEvent::Resumed).is_some(), "{:#?}", ra.since(mark));
    std::thread::sleep(Duration::from_secs(2));
    // Over each node's whole run up to a fence: the line never delivered,
    // and said sent by B once, with no other final report (review
    // confirmation 8).
    let events = fenced(&a, &ra);
    assert!(!events.iter().any(|e| delivered(e, b_at_a, "after the jump")), "the old-session datagram was accepted: {events:#?}");
    assert_eq!(finals_of(&fenced(&b, &rb), id), [NodeEvent::Sent { peer: a_at_b, id }], "{}", rb.shown());
    drop((a, b));
}

/// A listener blocked through a stop: the count of what it lost is still
/// said, after the last queued event, once it catches up (R7).
#[test]
fn the_loss_count_is_said_after_a_stop() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("lossatstop");
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
        inner: Recorder,
        seen: AtomicUsize,
        entered: AtomicBool,
    }
    impl NodeListener for Gate {
        fn on_event(&self, event: NodeEvent) {
            self.entered.store(true, Ordering::Release);
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
            drop(open);
            self.seen.fetch_add(1, Ordering::SeqCst);
            self.inner.on_event(event);
        }
    }
    let gate = Arc::new(Gate::default());
    let node = Node::start(config(&dir, "a", Some(ip)), gate.clone()).unwrap();
    // Opens the gate if an assertion fails before it is opened: the
    // dispatcher is not left parked.
    let _opens = OnDrop(|| {
        *gate.open.lock().unwrap_or_else(|p| p.into_inner()) = true;
        gate.opened.notify_all();
    });
    // The dispatcher holds `Bound` in the listener: the count has a known
    // basis (4096 wait: `Ready` and 4095 lines; 905 are lost).
    let deadline = Instant::now() + WAIT;
    while !gate.entered.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "the dispatcher did not take Bound");
        std::thread::yield_now();
    }
    for i in 0..5000 {
        node.send(99, format!("line {i}")).unwrap();
    }
    // The stop on a thread of its own, waited for a bounded time, and the
    // gate opened whatever happened: a stop that waited for the listener
    // fails the test instead of hanging it.
    let (stopped, stopping) = mpsc::channel();
    let stopper = std::thread::spawn(move || {
        node.stop();
        drop(node);
        let _ = stopped.send(());
    });
    let stopped = stopping.recv_timeout(WAIT);
    *gate.open.lock().unwrap() = true;
    gate.opened.notify_all();
    assert!(stopped.is_ok(), "stop waited for the listener");
    stopper.join().unwrap();
    // The dispatcher ends, and lets go of the listener, after its last
    // event: then the record is complete.
    let deadline = Instant::now() + WAIT;
    while Arc::strong_count(&gate) > 1 {
        assert!(Instant::now() < deadline, "the dispatcher did not end");
        std::thread::sleep(Duration::from_millis(10));
    }
    let events = gate.inner.since(0);
    let report = events.iter().find(|e| matches!(e, NodeEvent::EventsDropped { .. }));
    assert_eq!(report, Some(&NodeEvent::EventsDropped { count: 905 }), "{}", gate.seen.load(Ordering::SeqCst));
    assert_eq!(events.last(), Some(&NodeEvent::EventsDropped { count: 905 }), "it is the last event");
}

/// A `pairing_start` whose caller gave up (`Busy`) ends its ceremony: the
/// offer nobody received cannot be completed (R3).
#[test]
fn a_pairing_start_nobody_received_is_ended() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("startgaveup");
    let stall = Stall::default();
    let a = Node::start_with_route_probe(config(&dir, "a", None), Recorder::new(), stall.probe(ip)).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let offer_b = b.pairing_start().unwrap();
    stall.hold();
    a.network_changed();
    let watchdog = stall.watchdog(Duration::from_secs(7));
    let started = a.pairing_start();
    stall.free();
    watchdog.join().unwrap();
    assert_eq!(started, Err(NodeError::Busy));
    assert_eq!(a.pairing_complete_text(offer_b.text), Err(NodeError::NoCeremony));
    drop((a, b));
}

/// A file made after the caller gave up (`Busy`) is not said to be
/// written: an `Error` says its bytes are lost instead, and its counter is
/// spent (spec 06, "Writing", last paragraph): exactly one data counter,
/// on loopback, where a pairing carries no address hint, so that no
/// handshake (whose message 1 has a counter of its own) can count instead
/// (review confirmation 17, C11). Then the file is written again at a new
/// counter: two files asked for separately with the same text as the one
/// given up on each open once at the peer, the first sealed at the next
/// counter (review confirmation 18, C8) and the second at the one after it,
/// each read back from B's acknowledgement (review confirmation 19, C6;
/// confirmation 21, C5), while two copies of one open once. (That the wrapper
/// keeps no handed-over packet is by review: `Driver::file_out` holds the
/// packet only until it is handed to the reply.)
#[test]
fn a_file_made_after_the_caller_gave_up_is_not_said_written() {
    let ip = Ipv4Addr::LOCALHOST;
    let dir = scratch("busyfile");
    let stall = Stall::default();
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), stall.probe(ip)).unwrap();
    let config_b = config(&dir, "b", Some(ip));
    let b = Node::start(config_b.clone(), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    drop(b);
    let n = peer_status(&a.status().unwrap(), b_at_a).sealed_next;
    stall.hold();
    a.network_changed();
    let watchdog = stall.watchdog(Duration::from_secs(7));
    // The same text as the two files asked for after it: data the
    // application offers again after its bytes were lost is sealed at a new
    // counter, not handed back as the abandoned packet (review confirmation
    // 18, C8).
    let answer = a.file_out(b_at_a, "the same text".into());
    stall.free();
    watchdog.join().unwrap();
    assert_eq!(answer, Err(NodeError::Busy));
    // Only the file's bytes are lost: the same packet may have gone on by
    // the network (spec 06, "Writing").
    // The whole text, not a part of it.
    let lost = NodeEvent::Error {
        what: format!(
            "a file for peer {b_at_a} was made after the caller gave up: the file's bytes are lost; the same packet may still reach the peer by the network"
        ),
    };
    assert!(ra.wait(WAIT, |e| *e == lost).is_some(), "{}", ra.shown());
    // A fence (a line for no pair, refused at once, after the file): no
    // file report came before it either, of any kind, for this request the
    // caller gave up on, the only one A was given (review confirmation 9).
    let fence = a.send(99, String::new()).unwrap();
    let end = NodeEvent::NotSent { peer: 99, id: fence, reason: NotSentReason::UnknownPeer, waits: false };
    assert!(ra.wait(WAIT, |e| *e == end).is_some(), "{}", ra.shown());
    assert!(file_reports(&ra.since(0)).is_empty(), "{}", ra.shown());
    let status = peer_status(&a.status().unwrap(), b_at_a);
    assert!(!status.handshake_pending && status.current_address.is_none(), "{status:?}");
    assert_eq!(status.sealed_next, n + 1, "one data counter is spent");

    // Written again, at new counters: the same text asked for twice gives
    // two files, each of which opens once at B; a copy opens nothing.
    let first = file_out_once(&a, &ra, b_at_a, "the same text".into()).unwrap();
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_next, n + 2, "the retry is sealed at a new counter");
    let second = file_out_once(&a, &ra, b_at_a, "the same text".into()).unwrap();
    assert_ne!(first, second);
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_next, n + 3);
    let rb = Recorder::new();
    let b = Node::start(config_b, rb.clone()).unwrap();
    let line = || Some(filed(a_at_b, "the same text"));
    read_opens(&b, &rb, &first, line());
    // The counter `first` carries, read back from B (review confirmation 19,
    // C6): before `second`, B answers with a data file, which acknowledges
    // what B has received. The retry was sealed at n + 1, so A's
    // acknowledged counter becomes n + 2; the abandoned packet, at n, would
    // give n + 1.
    let before = peer_status(&a.status().unwrap(), b_at_a);
    assert!(before.sealed_acknowledged < n + 2, "{before:?}");
    let back = file_out_once(&b, &rb, a_at_b, "first retry received".into()).unwrap();
    read_opens(&a, &ra, &back, Some(filed(b_at_a, "first retry received")));
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_acknowledged, n + 2, "{}", ra.shown());
    read_opens(&b, &rb, &second, line());
    // The counter `second` carries, read back the same way (review
    // confirmation 21, C5): sealed at n + 2, so A's acknowledged counter
    // becomes n + 3; the abandoned packet at n, handed back instead, would
    // leave it at n + 2.
    let back = file_out_once(&b, &rb, a_at_b, "second retry received".into()).unwrap();
    read_opens(&a, &ra, &back, Some(filed(b_at_a, "second retry received")));
    assert_eq!(peer_status(&a.status().unwrap(), b_at_a).sealed_acknowledged, n + 3, "{}", ra.shown());
    read_nothing(&b, &rb, &first);
    read_nothing(&b, &rb, &second);
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "the same text"), 2, "{}", rb.shown());
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// A file read after its caller gave up (`Busy`, the driver held past the
/// 5-second wait while the listener has room) is still processed as any
/// file: it is consumed once and its line is delivered to the application,
/// then `FileRead` (spec 06, "Reading": spec 03 "delivers application data
/// to the application"; `Node::file_in`: "`Busy` if it does not come within
/// 5 seconds (the file may still open: its line arrives as an event)").
/// Loopback only (review confirmation 11, C1).
#[test]
fn a_file_read_after_reply_timeout_still_delivers_as_a_file() {
    let ip = Ipv4Addr::LOCALHOST;
    let dir = scratch("late-file-read");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let stall = Stall::default();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start_with_route_probe(config(&dir, "b", None), rb.clone(), stall.probe(ip)).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let packet = file_out_once(&a, &ra, b_at_a, "late read".into()).unwrap();
    // A away: the line can come to B only from the file.
    drop(a);
    fence(&b, &rb, rb.mark());
    let mark = rb.mark();
    // The reader's driver held (its route probe stalls), not its listener.
    stall.hold();
    let watchdog = stall.watchdog(Duration::from_secs(10));
    b.network_changed();
    let asked = Instant::now();
    let result = b.file_in(packet.clone());
    let took = asked.elapsed();
    stall.free();
    watchdog.join().unwrap();
    // The caller's wait ends at 5 seconds, not when the driver is freed.
    assert_eq!(result, Err(NodeError::Busy), "after {took:?}");
    assert!(took >= Duration::from_secs(4) && took < Duration::from_secs(7), "{took:?}");
    // Then the file is read all the same: its line, as from a file with no
    // address, then `FileRead`, and nothing else up to a fence.
    let end = fence(&b, &rb, mark);
    let line = NodeEvent::Delivered {
        peer: a_at_b,
        data: b"late read".to_vec(),
        text: "late read".into(),
        from: None,
        via_inferred: mdp_ffi::Via::File,
    };
    assert_eq!(rb.since(mark), [line.clone(), NodeEvent::FileRead { opened: true }, end], "{}", rb.shown());
    // Consumed once: a second reading opens nothing and says only that
    // (the helper every reading that does not open goes through; review
    // confirmation 13, C1).
    read_nothing(&b, &rb, &packet);
    // Over B's whole run: the line once, one report per reading.
    let whole = fenced(&b, &rb);
    assert_eq!(copies(&whole, a_at_b, "late read"), 1, "{}", rb.shown());
    assert_eq!(file_reports(&whole), [NodeEvent::FileRead { opened: true }, NodeEvent::FileRead { opened: false }], "{}", rb.shown());
    assert_eq!(peer_status(&b.status().unwrap(), a_at_b).delivered, 1);
    drop(b);
    let _ = std::fs::remove_dir_all(dir);
}

/// A pairing whose new pair cannot be given a handle (a refused pair holds
/// the highest one) fails and ends its ceremony; with no ceremony open the
/// answer is `NoCeremony`, not the handle failure (R3).
#[test]
fn a_pairing_that_cannot_take_a_handle_ends_its_ceremony() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("nohandle");
    let config_a = config(&dir, "a", Some(ip));
    drop(Node::start(config_a.clone(), Recorder::new()).unwrap());
    let highest = std::path::Path::new(&config_a.store_dir).join(format!("pair-{}.state", u64::MAX));
    std::fs::write(&highest, b"damaged").unwrap();
    let ra = Recorder::new();
    let a = Node::start(config_a, ra.clone()).unwrap();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![], refused: vec![u64::MAX] }).is_some(), "{}", ra.shown());
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let answer = b.pairing_respond_text(a.pairing_start().unwrap().text).unwrap().answer.unwrap();
    assert!(matches!(a.pairing_complete_text(answer.text.clone()), Err(NodeError::Pairing { .. })));
    assert_eq!(a.pairing_complete_text(answer.text), Err(NodeError::NoCeremony));
    // Nor can it answer an Offer.
    assert!(matches!(a.pairing_respond_text(b.pairing_start().unwrap().text), Err(NodeError::Pairing { .. })));
    drop((a, b));
}

/// A wall clock that can hold the driver at the top of its next round.
#[derive(Default)]
struct Hold {
    held: Mutex<bool>,
    freed: Condvar,
    waiting: AtomicBool,
}

impl Hold {
    fn clock(self: &Arc<Self>) -> Box<dyn FnMut() -> SystemTime + Send> {
        let hold = self.clone();
        Box::new(move || {
            let mut held = hold.held.lock().unwrap();
            while *held {
                hold.waiting.store(true, Ordering::SeqCst);
                held = hold.freed.wait(held).unwrap();
            }
            hold.waiting.store(false, Ordering::SeqCst);
            SystemTime::now()
        })
    }

    fn hold_and_wait(&self) {
        *self.held.lock().unwrap() = true;
        let deadline = Instant::now() + WAIT;
        while !self.waiting.load(Ordering::SeqCst) {
            if Instant::now() > deadline {
                self.free();
                panic!("the driver did not come round");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn free(&self) {
        *self.held.lock().unwrap() = false;
        self.freed.notify_all();
    }
}

/// A line for a handle with no pair, queued in the same batch as, and
/// before, the pairing that then takes that handle, is dropped as
/// `UnknownPeer` and never reaches the new peer (R1, C7). Deterministic:
/// the driver is held at the top of a round while both commands are
/// queued, in order, from this thread.
#[test]
fn a_line_for_a_freed_handle_does_not_reach_the_pair_that_takes_it() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("samebatch");
    let hold = Arc::new(Hold::default());
    let ra = Recorder::new();
    let probe = Box::new(move |_| Some::<Ipv4Addr>(ip));
    let a = Node::start_with_hooks(config(&dir, "a", None), ra.clone(), probe, hold.clock()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, _) = pair_nodes(&a, &b);
    assert_eq!(a.remove_pair(b_at_a), Ok(true));
    // A new person; the pairing will take the freed handle.
    let rc = Recorder::new();
    let c = Node::start(config(&dir, "c", Some(ip)), rc.clone()).unwrap();
    let offer_a = a.pairing_start_v1().unwrap();
    let offer_c = c.pairing_start_v1().unwrap();
    let a_at_c = c.pairing_complete_text(offer_a.text).unwrap().peer;

    hold.hold_and_wait();
    let id = a.send(b_at_a, "for the old pair".into()).unwrap_or_else(|e| {
        hold.free();
        panic!("send failed: {e}")
    });
    let answer = a.queue_pairing_complete_bytes(offer_c.payload);
    // Let the test proceed with PairingResult.
    hold.free();
    assert_eq!(answer().map(|r| r.peer), Ok(b_at_a), "the new pair takes the freed handle");
    let dropped = NodeEvent::NotSent { peer: b_at_a, id, reason: NotSentReason::UnknownPeer, waits: false };
    assert!(ra.wait(WAIT, |e| *e == dropped).is_some(), "{}", ra.shown());
    std::thread::sleep(Duration::from_secs(2));
    // Over A's whole run up to a fence: the drop is the line's one final
    // report, never a `Sent`; C never has it (review confirmation 8).
    assert_eq!(finals_of(&fenced(&a, &ra), id), [dropped], "{}", ra.shown());
    assert_eq!(copies(&fenced(&c, &rc), a_at_c, "for the old pair"), 0, "{}", rc.shown());
    drop((a, b, c));
}

/// A route probe that blocks through a suspension (C1): its result is
/// applied with a reading taken after it, so the suspension is handled
/// first: `Resumed` comes before the `NoRoute` the probe's answer causes.
/// Deterministic: the probe is held, the wall clock moved, the route
/// taken away, then the probe released.
#[test]
fn a_route_probe_through_a_suspension_is_followed_by_a_fresh_reading() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("probesuspend");
    let stall = Stall::default();
    let route = Arc::new(Mutex::new(Some(ip)));
    let entered = Arc::new(AtomicBool::new(false));
    let probe = {
        let (mut inner, route, entered, stall) = (stall.probe(ip), route.clone(), entered.clone(), stall.clone());
        Box::new(move |target| {
            if *stall.0.0.lock().unwrap() {
                entered.store(true, Ordering::SeqCst);
            }
            inner(target);
            *route.lock().unwrap()
        })
    };
    let ahead = Arc::new(AtomicU64::new(0));
    let wall = {
        let ahead = ahead.clone();
        Box::new(move || SystemTime::now() + Duration::from_secs(ahead.load(Ordering::SeqCst)))
    };
    let ra = Recorder::new();
    let a = Node::start_with_hooks(config(&dir, "a", None), ra.clone(), probe, wall).unwrap();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some());
    stall.hold();
    let watchdog = stall.watchdog(Duration::from_secs(15));
    a.network_changed();
    let deadline = Instant::now() + WAIT;
    while !entered.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let mark = ra.mark();
    *route.lock().unwrap() = None;
    ahead.store(10, Ordering::SeqCst);
    stall.free();
    watchdog.join().unwrap();
    assert!(entered.load(Ordering::SeqCst), "the probe was not reached");
    assert!(ra.wait_from(mark, WAIT, |e| *e == NodeEvent::NoRoute).is_some(), "{:#?}", ra.since(mark));
    let events = ra.since(mark);
    let at = |e: &NodeEvent| events.iter().position(|x| x == e);
    assert!(at(&NodeEvent::Resumed).is_some() && at(&NodeEvent::Resumed) < at(&NodeEvent::NoRoute), "{events:#?}");
    drop(a);
}

/// A listener that asks the node for its status from inside `on_event`
/// (on the dispatcher thread) gets it.
#[test]
fn status_inside_on_event_answers() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("statusinside");
    struct Asks {
        node: Mutex<Option<Arc<Node>>>,
        answer: Mutex<Option<mpsc::Sender<Result<mdp_ffi::NodeStatus, NodeError>>>>,
    }
    impl NodeListener for Asks {
        fn on_event(&self, event: NodeEvent) {
            if !matches!(event, NodeEvent::NotSent { .. }) {
                return;
            }
            let node = self.node.lock().unwrap().clone();
            if let (Some(node), Some(answer)) = (node, self.answer.lock().unwrap().take()) {
                let _ = answer.send(node.status());
            }
        }
    }
    let (answer, answered) = mpsc::channel();
    let listener = Arc::new(Asks { node: Mutex::new(None), answer: Mutex::new(Some(answer)) });
    let node = Arc::new(Node::start(config(&dir, "a", Some(ip)), listener.clone()).unwrap());
    *listener.node.lock().unwrap() = Some(node.clone());
    node.send(99, "an event".into()).unwrap();
    let status = answered.recv_timeout(Duration::from_secs(10)).expect("status inside on_event did not return");
    *listener.node.lock().unwrap() = None;
    assert!(status.is_ok(), "{status:?}");
}
