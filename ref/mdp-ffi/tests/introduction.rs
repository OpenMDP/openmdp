//! An introduction by `mdp-demo` between two nodes: consent on each side,
//! the core's roles and instructions, a match and a no-match (QA pass 1,
//! O9; kills M43, M44, M45). The demo is the introducer; each node is
//! paired with it only.

mod common;

use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use common::*;
use mdp_ffi::{IntroRole, Node, NodeEvent, NodeListener, ServicePolicy};

#[test]
fn an_introduction_needs_each_person_and_shows_the_core_roles() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("intro");
    let demo_dir = dir.join("introducer");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    // The demo's handles: A is 1, B is 2.
    let c_at_a = pair_with_demo(&a, &demo_dir, &dir.join("payloads-a"), ip, false);
    let c_at_b = pair_with_demo(&b, &demo_dir, &dir.join("payloads-b"), ip, false);
    let mut c = Demo::run(&demo_dir, false);
    assert!(c.wait_for("event: ready", WAIT).is_some(), "{}", c.shown());

    // Both records confirmed at the introducer: each node sends it a line.
    a.send(c_at_a, "from a".into()).unwrap();
    assert!(c.wait_for(&format!("event: delivered peer=1 len=6 hex={}", hex("from a")), WAIT).is_some(), "{}", c.shown());
    b.send(c_at_b, "from b".into()).unwrap();
    assert!(c.wait_for(&format!("event: delivered peer=2 len=6 hex={}", hex("from b")), WAIT).is_some(), "{}", c.shown());

    c.type_line("/introduce 1 2");
    let Some(NodeEvent::IntroOffered { peer, handle: ha }) = ra.wait(WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) else {
        panic!("a:\n{}\nc:\n{}", ra.shown(), c.shown())
    };
    assert_eq!(peer, c_at_a);
    // Consent: nothing goes ahead until A's person accepts. The second
    // endpoint is offered nothing before the first has accepted.
    std::thread::sleep(Duration::from_secs(3));
    assert!(!rb.since(0).iter().any(|e| matches!(e, NodeEvent::IntroOffered { .. })), "{}", rb.shown());
    assert!(!ra.since(0).iter().any(|e| matches!(e, NodeEvent::IntroCode { .. })), "{}", ra.shown());

    assert_eq!(a.accept_introduction(ha), Ok(true));
    let Some(NodeEvent::IntroOffered { handle: hb, .. }) = rb.wait(WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) else {
        panic!("b:\n{}\nc:\n{}", rb.shown(), c.shown())
    };
    assert_eq!(b.accept_introduction(hb), Ok(true));

    let code = |r: &Recorder| match r.wait(WAIT, |e| matches!(e, NodeEvent::IntroCode { .. })) {
        Some(NodeEvent::IntroCode { code, role, instruction, .. }) => (code, role, instruction),
        _ => panic!("no code:\n{}", r.shown()),
    };
    let (code_a, role_a, say) = code(&ra);
    let (code_b, role_b, check) = code(&rb);
    assert_eq!(code_a, code_b);
    assert!(code_a.len() == 6 && code_a.bytes().all(|d| d.is_ascii_digit()));
    assert_eq!((role_a, say.as_str()), (IntroRole::First, "say this code"));
    assert_eq!((role_b, check.as_str()), (IntroRole::Second, "check the code you hear"));

    // A's person says match; B's says no match: B installs nothing.
    assert_eq!(a.compare_introduction(ha, true), Ok(Some(2)));
    assert_eq!(b.compare_introduction(hb, false), Ok(None));
    assert_eq!(b.status().unwrap().peers.len(), 1);
    assert!(!rb.since(0).iter().any(|e| matches!(e, NodeEvent::IntroInstalled { .. })), "{}", rb.shown());
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::IntroInstalled { handle: ha, peer: 2 }).is_some());

    c.quit();
    drop((a, b));
}

/// A listener whose gate can be closed and opened again; while it is
/// closed the dispatcher waits in `on_event`, as for a busy JS thread.
#[derive(Default)]
struct Gate {
    closed: Mutex<bool>,
    changed: Condvar,
    inner: Recorder,
    /// The dispatcher is waiting at the closed gate.
    parked: std::sync::atomic::AtomicBool,
}

impl Gate {
    fn set(&self, closed: bool) {
        *self.closed.lock().unwrap() = closed;
        self.changed.notify_all();
    }
}

impl NodeListener for Gate {
    fn on_event(&self, event: NodeEvent) {
        let mut closed = self.closed.lock().unwrap();
        while *closed {
            self.parked.store(true, std::sync::atomic::Ordering::Release);
            closed = self.changed.wait(closed).unwrap();
        }
        drop(closed);
        self.inner.on_event(event);
    }
}

/// Two nodes, each paired with an `mdp-demo` introducer only, both
/// confirmed at it; A's listener is a gate. Returns the nodes, B's
/// recorder and the introducer, with A as its peer 1 and B as its peer 2.
fn introducer_and_two_nodes(dir: &std::path::Path, ip: std::net::Ipv4Addr, ga: Arc<Gate>) -> (Arc<Node>, Node, Arc<Recorder>, Demo) {
    introducer_and(dir, ip, Node::start(config(dir, "a", Some(ip)), ga).unwrap())
}

/// As [`introducer_and_two_nodes`], with A started by the caller.
fn introducer_and(dir: &std::path::Path, ip: std::net::Ipv4Addr, a: Node) -> (Arc<Node>, Node, Arc<Recorder>, Demo) {
    let demo_dir = dir.join("introducer");
    let rb = Recorder::new();
    let a = Arc::new(a);
    let b = Node::start(config(dir, "b", Some(ip)), rb.clone()).unwrap();
    let c_at_a = pair_with_demo(&a, &demo_dir, &dir.join("payloads-a"), ip, false);
    let c_at_b = pair_with_demo(&b, &demo_dir, &dir.join("payloads-b"), ip, false);
    let mut c = Demo::run(&demo_dir, false);
    assert!(c.wait_for("event: ready", WAIT).is_some(), "{}", c.shown());
    // One line each, best effort (spec 03): offered again, a bounded number
    // of times, until the introducer has it (a run lost "from b" once).
    for (node, peer, n, text) in [(&*a, c_at_a, 1, "from a"), (&b, c_at_b, 2, "from b")] {
        let line = format!("event: delivered peer={n} len=6 hex={}", hex(text));
        let mut offered = 0;
        loop {
            node.send(peer, text.into()).unwrap();
            offered += 1;
            if c.wait_for(&line, if offered < OFFERS { OFFER_EVERY } else { WAIT }).is_some() {
                break;
            }
            assert!(offered < OFFERS, "{text} not delivered:\n{}", c.shown());
        }
    }
    (a, b, rb, c)
}

/// Opens the gate when dropped: a failing assertion must not leave the
/// dispatcher parked at it.
struct OpensOnDrop(Arc<Gate>);

impl Drop for OpensOnDrop {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Waits until the dispatcher waits at A's closed gate: no room in A's
/// queue appears later by its taking an event.
fn wait_parked(gate: &Gate) {
    let deadline = Instant::now() + WAIT;
    while !gate.parked.load(std::sync::atomic::Ordering::Acquire) {
        if Instant::now() >= deadline {
            gate.set(false);
            panic!("the dispatcher did not park");
        }
        std::thread::yield_now();
    }
}

/// The handle of the first offer from `from` on.
fn offered(r: &Recorder, from: usize) -> u64 {
    match r.wait_from(from, WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) {
        Some(NodeEvent::IntroOffered { handle, .. }) => handle,
        _ => panic!("no offer:
{}", r.shown()),
    }
}

/// A refusal sends nothing on: the second endpoint is offered nothing
/// (QA pass 2, C1).
#[test]
fn a_refusal_offers_the_second_endpoint_nothing() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("introrefuse");
    let ga = Arc::new(Gate::default());
    let (a, b, rb, mut c) = introducer_and_two_nodes(&dir, ip, ga.clone());
    c.type_line("/introduce 1 2");
    let handle = offered(&ga.inner, 0);
    assert_eq!(a.refuse_introduction(handle), Ok(true));
    std::thread::sleep(Duration::from_secs(3));
    assert!(!rb.since(0).iter().any(|e| matches!(e, NodeEvent::IntroOffered { .. })), "{}", rb.shown());
    assert!(!ga.inner.since(0).iter().any(|e| matches!(e, NodeEvent::IntroCode { .. })), "{}", ga.inner.shown());
    assert_eq!(a.refuse_introduction(handle), Ok(false), "the entry is gone");
    c.quit();
    drop((a, b));
}

/// An introduction goes ahead while A's listener is blocked and its event
/// queue is full of ordinary events: A's code still reaches it, from the
/// queue's reserve for introduction notices (QA pass 2, R6).
#[test]
fn a_code_survives_a_full_event_queue() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("introfull");
    let ga = Arc::new(Gate::default());
    let (a, b, rb, mut c) = introducer_and_two_nodes(&dir, ip, ga.clone());
    // Dropped before the nodes, also on a failure.
    let _opens = OpensOnDrop(ga.clone());
    let ra = &ga.inner;
    c.type_line("/introduce 1 2");
    let ha = offered(ra, 0);
    let mark = ra.mark();
    ga.set(true);
    a.send(99, "the dispatcher takes this one and blocks".into()).unwrap();
    wait_parked(&ga);
    for i in 0..5000 {
        a.send(99, format!("line {i}")).unwrap();
    }
    let status = {
        let (tx, rx) = mpsc::channel();
        let a = a.clone();
        std::thread::spawn(move || {
            let _ = tx.send(a.status());
        });
        rx.recv_timeout(Duration::from_secs(10)).expect("the driver answers").unwrap()
    };
    assert!(status.events_dropped > 0, "the queue is full: {status:?}");
    assert_eq!(a.accept_introduction(ha), Ok(true));
    let hb = offered(&rb, 0);
    assert_eq!(b.accept_introduction(hb), Ok(true));
    let Some(NodeEvent::IntroCode { code: code_b, .. }) = rb.wait(WAIT, |e| matches!(e, NodeEvent::IntroCode { .. })) else {
        panic!("b:
{}
c:
{}", rb.shown(), c.shown())
    };
    ga.set(false);
    let code_a = ra.wait_from(mark, WAIT, |e| matches!(e, NodeEvent::IntroCode { .. }));
    assert!(
        matches!(&code_a, Some(NodeEvent::IntroCode { code, role: IntroRole::First, handle, .. }) if *code == code_b && *handle == ha),
        "{code_a:?}"
    );
    c.quit();
    drop((a, b));
}

/// The fail-closed end (R6, C4, C10): with the queue's reserve taken
/// away (capacity `EVENT_QUEUE`) and A's listener blocked behind a full
/// queue, A's introduction code cannot be queued. A's run ends without
/// sending its payload up: B never gets its code. A answers
/// `NotRunning`, and its listener is told by the terminal `Error`.
#[test]
fn a_code_that_cannot_be_queued_stops_the_node() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("codelost");
    let demo_dir = dir.join("introducer");
    let ga = Arc::new(Gate::default());
    let rb = Recorder::new();
    let a = Arc::new(
        // 4096: the ordinary events only, no reserve for notices.
        Node::start_with_queue_capacity(config(&dir, "a", Some(ip)), ga.clone(), 4096).unwrap(),
    );
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    // Dropped before the nodes, also on a failure.
    let _opens = OpensOnDrop(ga.clone());
    let c_at_a = pair_with_demo(&a, &demo_dir, &dir.join("payloads-a"), ip, false);
    let c_at_b = pair_with_demo(&b, &demo_dir, &dir.join("payloads-b"), ip, false);
    let mut c = Demo::run(&demo_dir, false);
    assert!(c.wait_for("event: ready", WAIT).is_some(), "{}", c.shown());
    a.send(c_at_a, "from a".into()).unwrap();
    assert!(c.wait_for(&format!("event: delivered peer=1 len=6 hex={}", hex("from a")), WAIT).is_some(), "{}", c.shown());
    b.send(c_at_b, "from b".into()).unwrap();
    assert!(c.wait_for(&format!("event: delivered peer=2 len=6 hex={}", hex("from b")), WAIT).is_some(), "{}", c.shown());

    c.type_line("/introduce 1 2");
    let ha = match ga.inner.wait(WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) {
        Some(NodeEvent::IntroOffered { handle, .. }) => handle,
        _ => panic!("no offer:\n{}", ga.inner.shown()),
    };
    ga.set(true);
    a.send(99, "the dispatcher takes this one and blocks".into()).unwrap();
    wait_parked(&ga);
    for i in 0..5000 {
        a.send(99, format!("line {i}")).unwrap();
    }
    let full = {
        let (tx, rx) = mpsc::channel();
        let a = a.clone();
        std::thread::spawn(move || {
            let _ = tx.send(a.status());
        });
        rx.recv_timeout(Duration::from_secs(10))
    };
    let full = match full {
        Ok(Ok(status)) => status.events_dropped > 0,
        other => {
            ga.set(false);
            panic!("{other:?}");
        }
    };
    assert!(full, "the queue is full");
    assert_eq!(a.accept_introduction(ha), Ok(true));
    let hb = match rb.wait(WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) {
        Some(NodeEvent::IntroOffered { handle, .. }) => handle,
        _ => panic!("no offer at B:\n{}", rb.shown()),
    };
    assert_eq!(b.accept_introduction(hb), Ok(true));

    let deadline = Instant::now() + WAIT;
    while a.status() != Err(mdp_ffi::NodeError::NotRunning) {
        if Instant::now() > deadline {
            ga.set(false);
            panic!("code loss did not end A's run");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let b_code = rb.wait(Duration::from_secs(3), |e| matches!(e, NodeEvent::IntroCode { .. }));
    ga.set(false);
    assert!(b_code.is_none(), "B got its code, so A's payload up left: {b_code:?}");
    let terminal = NodeEvent::Error { what: "node stopped: an introduction code could not be delivered".into() };
    assert!(ga.inner.wait(WAIT, |e| *e == terminal).is_some(), "no terminal error");
    assert!(!ga.inner.since(0).iter().any(|e| matches!(e, NodeEvent::IntroCode { .. })));
    c.quit();
    drop((a, b));
}

/// A suspension the timer did not count, while an introduction entry is
/// live at A (offered, not yet answered): the entry ends with
/// `IntroEnded { why: "resumed" }`, after `Resumed`, and can no longer be
/// accepted (QA pass 3, section A).
#[test]
fn a_suspension_ends_a_live_introduction() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("introresumed");
    let ahead = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let wall = {
        let ahead = ahead.clone();
        Box::new(move || std::time::SystemTime::now() + Duration::from_secs(ahead.load(std::sync::atomic::Ordering::SeqCst)))
    };
    let ra = Recorder::new();
    let probe = Box::new(move |_| Some::<std::net::Ipv4Addr>(ip));
    let a = Node::start_with_hooks(config(&dir, "a", None), ra.clone(), probe, wall).unwrap();
    let (a, b, _rb, mut c) = introducer_and(&dir, ip, a);
    c.type_line("/introduce 1 2");
    let Some(NodeEvent::IntroOffered { peer, handle }) = ra.wait(WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) else {
        panic!("no offer:
{}", ra.shown())
    };
    let mark = ra.mark();
    ahead.store(10, std::sync::atomic::Ordering::SeqCst);
    let ended = NodeEvent::IntroEnded { peer, handle, why: "resumed".into() };
    assert!(ra.wait_from(mark, WAIT, |e| *e == ended).is_some(), "{:#?}", ra.since(mark));
    let events = ra.since(mark);
    let at = |e: &NodeEvent| events.iter().position(|x| x == e);
    assert!(matches!((at(&NodeEvent::Resumed), at(&ended)), (Some(r), Some(e)) if r < e), "{events:#?}");
    assert_eq!(a.accept_introduction(handle), Ok(false), "the entry is gone");
    c.quit();
    drop((a, b));
}

/// Spec 06, "A hostile file": "A captured introduction message (types
/// `0x10` to `0x13`) ... opens, and spec 07 acts on it as it would by any
/// bearer: spec 07 does not test a source address." What the wrapper adds
/// is tested here: an introduction notice that a file's drain gives
/// reaches the application (review confirmation 18, C9). The introducer's
/// offer to A is captured on the LAN before A first opens it: A stops and a
/// plain socket takes A's port, so the offer the introducer sends A's
/// current address (and its resends) comes to that socket. A starts again
/// on another port (its port file removed), where the introducer sends
/// nothing, and reads the first packet captured from a file: exactly
/// `IntroOffered` from the introducer's handle and then `FileRead { opened:
/// true }`, nothing else. A second reading opens nothing (spec 03), and the
/// offer can be refused, once.
#[test]
fn a_captured_introduction_offer_read_from_a_file_is_offered() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("introfile");
    let config_a = config(&dir, "a", Some(ip));
    let (a, b, _rb, mut c) = introducer_and(&dir, ip, Node::start(config_a.clone(), Recorder::new()).unwrap());
    let c_at_a = 1;
    let a_addr = a.status().unwrap().bound.unwrap();
    a.stop();
    drop(a);
    let catcher = std::net::UdpSocket::bind(&a_addr).unwrap();
    let mut buffer = [0u8; 2048];
    // What the introducer sent before the introduction is not the offer.
    catcher.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    until_quiet(&catcher, "before the introduction");
    catcher.set_read_timeout(Some(WAIT)).unwrap();
    c.type_line("/introduce 1 2");
    let (n, _) = catcher.recv_from(&mut buffer).unwrap_or_else(|e| panic!("no offer: {e}\n{}", c.shown()));
    let offer = buffer[..n].to_vec();
    eprintln!("offer: {n} bytes");

    std::fs::remove_file(&config_a.port_file).unwrap();
    let ra = Recorder::new();
    let a = Node::start(config_a, ra.clone()).unwrap();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", ra.shown());
    assert_ne!(a.status().unwrap().bound.as_deref(), Some(a_addr.as_str()));
    let (opened, events) = read(&a, &ra, &offer);
    assert!(opened, "{events:?}");
    let [NodeEvent::IntroOffered { peer, handle }, NodeEvent::FileRead { opened: true }] = &events[..] else {
        panic!("{events:?}\n{}", ra.shown())
    };
    assert_eq!(*peer, c_at_a);
    read_nothing(&a, &ra, &offer);
    assert_eq!(a.refuse_introduction(*handle), Ok(true));
    assert_eq!(a.refuse_introduction(*handle), Ok(false));
    c.quit();
    drop((a, b, catcher));
    let _ = std::fs::remove_dir_all(dir);
}

/// Accepting an introduction tells the new peer what the policy in force at
/// that moment says: A was started with everything off and turned holding on
/// before it accepted, B serves nothing.
#[test]
fn an_introduced_pair_carries_the_flags_of_the_policy() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("intro-flags");
    let ra = Recorder::new();
    let (a, b, rb, mut c) = introducer_and(&dir, ip, Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap());
    c.type_line("/introduce 1 2");
    let mut handles = Vec::new();
    for (node, r) in [(&*a, &ra), (&b, &rb)] {
        let Some(NodeEvent::IntroOffered { handle, .. }) = r.wait(WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) else {
            panic!("not offered:\n{}\nc:\n{}", r.shown(), c.shown())
        };
        if handles.is_empty() {
            node.set_services(ServicePolicy { hold: true, ..ServicePolicy::default() }).unwrap();
        }
        assert_eq!(node.accept_introduction(handle), Ok(true));
        handles.push(handle);
    }
    a.set_services(ServicePolicy::default()).unwrap();
    for (node, r, handle) in [(&*a, &ra, handles[0]), (&b, &rb, handles[1])] {
        assert!(r.wait(WAIT, |e| matches!(e, NodeEvent::IntroCode { .. })).is_some(), "{}", r.shown());
        assert_eq!(node.compare_introduction(handle, true), Ok(Some(2)));
    }
    let flags = |node: &Node| {
        let s = peer_status(&node.status().unwrap(), 2);
        (s.will_relay, s.will_hold)
    };
    assert_eq!((flags(&b), flags(&a)), ((false, true), (false, false)));
    c.quit();
    drop((a, b));
}

/// A node introduces two of its peers (`Node::introduce`), and the new pair
/// carries bytes that are no text (`Node::send_bytes`).
#[test]
fn a_node_introduces_two_peers_and_they_exchange_bytes() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("intro-node");
    let (ra, rb, rc) = (Recorder::new(), Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let c = Node::start(config(&dir, "c", Some(ip)), rc.clone()).unwrap();
    let (a_at_c, c_at_a) = pair_nodes(&c, &a);
    let (b_at_c, c_at_b) = pair_nodes(&c, &b);
    // Not before both are confirmed, nor with an unknown or the same peer.
    for (first, second) in [(a_at_c, b_at_c), (a_at_c, 99), (a_at_c, a_at_c)] {
        assert!(matches!(c.introduce(first, second), Err(mdp_ffi::NodeError::Pairing { .. })));
    }
    a.send(c_at_a, "from a".into()).unwrap();
    b.send(c_at_b, "from b".into()).unwrap();
    assert!(rc.wait(WAIT, |e| delivered(e, a_at_c, "from a")).is_some(), "{}", rc.shown());
    assert!(rc.wait(WAIT, |e| delivered(e, b_at_c, "from b")).is_some(), "{}", rc.shown());

    assert_eq!(c.introduce(a_at_c, b_at_c), Ok(()));
    for (node, recorder) in [(&a, &ra), (&b, &rb)] {
        let Some(NodeEvent::IntroOffered { handle, .. }) = recorder.wait(WAIT, |e| matches!(e, NodeEvent::IntroOffered { .. })) else {
            panic!("{}", recorder.shown())
        };
        assert_eq!(node.accept_introduction(handle), Ok(true));
    }
    let met: Vec<(u64, String)> = [(&a, &ra), (&b, &rb)]
        .map(|(node, recorder)| match recorder.wait(WAIT, |e| matches!(e, NodeEvent::IntroCode { .. })) {
            Some(NodeEvent::IntroCode { handle, code, .. }) => (node.compare_introduction(handle, true).unwrap().unwrap(), code),
            _ => panic!("no code:\n{}", recorder.shown()),
        })
        .into();
    assert_eq!(met[0].1, met[1].1);
    let bytes: Vec<u8> = (0..=255).collect();
    a.send_bytes(met[0].0, bytes.clone()).unwrap();
    let arrived = |e: &NodeEvent| matches!(e, NodeEvent::Delivered { peer, data, .. } if *peer == met[1].0 && *data == bytes);
    assert!(rb.wait(WAIT, arrived).is_some(), "{}", rb.shown());
    drop((a, b, c));
    let _ = std::fs::remove_dir_all(dir);
}
