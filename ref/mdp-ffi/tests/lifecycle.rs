//! Starting and stopping: a concurrent `stop`, a pair refused as damaged,
//! a port file inside the store under another spelling, and a suspension
//! the monotonic timer did not count (QA pass 1: O2, O4, O5, O11).

mod common;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, SystemTime};

use common::*;
use mdp_ffi::{FileRefusal, Node, NodeError, NodeEvent};

/// With a quiet session (its next timer far off, nothing arriving), the
/// driver still goes round its loop at least every 100 ms: `status()`, and
/// `network_changed()` then `status()`, each answer well within a second,
/// 20 times (app finding: a driver waiting on the socket until its next
/// timer froze the JS thread in `status()`; kills M39 at once).
#[test]
fn the_driver_answers_promptly_with_a_quiet_session() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("quiet");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    // A driver that does not go round its loop would not stop either: if
    // the test fails, the nodes are leaked rather than dropped, so that
    // the failure is reported instead of hanging the test.
    let a = LeakOnPanic(Some(Arc::new(Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap())));
    let b = LeakOnPanic(Some(Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap()));
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    a.send(b_at_a, "hello".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "hello")).is_some(), "{}", ra.shown());
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Session { peer: b_at_a }).is_some(), "{}", ra.shown());
    // The line once, over B's whole run up to a fence (review confirmation 8).
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "hello"), 1, "{}", rb.shown());
    // Let what the session's start set in motion settle.
    std::thread::sleep(Duration::from_millis(500));
    // Each call on its own thread, so that a call that never returns fails
    // the test in a second rather than hanging it.
    let mut late = None;
    'calls: for hint in [false, true] {
        for _ in 0..20 {
            let (tx, rx) = std::sync::mpsc::channel();
            let node = a.clone();
            let asked = std::time::Instant::now();
            std::thread::spawn(move || {
                if hint {
                    node.network_changed();
                }
                let _ = tx.send(node.status());
            });
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Ok(_)) => {}
                answer => {
                    late = Some(format!("network_changed first: {hint}; {answer:?} after {:?}", asked.elapsed()));
                    break 'calls;
                }
            }
        }
    }
    if let Some(late) = late {
        panic!("the node did not answer within a second: {late}");
    }
    drop((a, b));
}

/// Holds a value and drops it, unless the thread is panicking: then it is
/// leaked (see `the_driver_answers_promptly_with_a_quiet_session`).
struct LeakOnPanic<T>(Option<T>);

impl<T> std::ops::Deref for LeakOnPanic<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_ref().expect("held until dropped")
    }
}

impl<T> Drop for LeakOnPanic<T> {
    fn drop(&mut self) {
        if let Some(value) = self.0.take()
            && std::thread::panicking()
        {
            std::mem::forget(value);
        }
    }
}

/// Two threads stop the node at once: whichever returns first, the store
/// is released by then (O2).
#[test]
fn a_concurrent_stop_returns_after_the_store_is_released() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("stop2");
    let mut early = 0;
    for round in 0..10 {
        let c = config(&dir, &format!("a{round}"), Some(ip));
        let node = Arc::new(Node::start(c.clone(), Recorder::new()).unwrap());
        let barrier = Arc::new(Barrier::new(3));
        // Two callers on threads of their own, each saying when its stop
        // returned: the store must be free at the first return, whichever
        // caller it was.
        let (done, returned) = std::sync::mpsc::channel();
        let callers: Vec<_> = (0..2)
            .map(|_| {
                let (node, barrier, done) = (node.clone(), barrier.clone(), done.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    node.stop();
                    let _ = done.send(());
                })
            })
            .collect();
        // The callers hold the node while they stop it: no `Drop` here
        // must stop a driver that hangs.
        drop(node);
        barrier.wait();
        returned.recv_timeout(WAIT).expect("no stop returned");
        match Node::start(c, Recorder::new()) {
            Ok(again) => drop(again),
            Err(_) => early += 1,
        }
        // Both bounded: a second stop that hangs fails the test instead of
        // hanging it in the joins.
        returned.recv_timeout(WAIT).expect("the second stop did not return");
        for caller in callers {
            caller.join().unwrap();
        }
    }
    assert_eq!(early, 0, "a stop returned while the driver still held the store, {early} times in 10");
}

/// A pair refused as damaged: `remove_pair` does not count it as a pair
/// and does not erase its file, as `Ready` and `remove_pair` document (the
/// erasure needs the core; deferred). Pairing again gives a handle above
/// the refused one, so its file is not overwritten (O4; kills M29).
#[test]
fn a_pair_refused_as_damaged() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("damaged");
    let config_a = config(&dir, "a", Some(ip));
    let a = Node::start(config_a.clone(), Recorder::new()).unwrap();
    a.stop();
    drop(a);
    let state = std::path::Path::new(&config_a.store_dir).join("pair-1.state");
    std::fs::write(&state, b"damaged").unwrap();

    let ra = Recorder::new();
    let a = Node::start(config_a, ra.clone()).unwrap();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![], refused: vec![1] }).is_some(), "{}", ra.shown());
    assert_eq!(a.remove_pair(1), Ok(false));
    assert!(state.exists(), "the refused pair's file is kept, as documented");
    // Pairing again gives a handle above the refused one.
    let b = Node::start(config(&dir, "b", Some(ip)), Recorder::new()).unwrap();
    let (b_at_a, _) = pair_nodes(&a, &b);
    assert_eq!(b_at_a, 2);
    assert_eq!(std::fs::read(&state).unwrap(), b"damaged");
    drop((a, b));
}

/// A port file inside the store, named with other letter case (Windows
/// file names are case-insensitive), is refused and not written (O5).
#[cfg(windows)]
#[test]
fn a_port_file_inside_the_store_in_other_case_is_refused() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("portcase");
    let mut c = config(&dir, "a", Some(ip));
    c.port_file = format!("{}\\port", c.store_dir.to_uppercase());
    let started = Node::start(c.clone(), Recorder::new());
    let inside = std::path::Path::new(&c.store_dir).join("port").exists();
    assert!(matches!(started, Err(NodeError::Config { .. })), "started; port file written inside the store: {inside}");
    assert!(!inside);
    // The store was released: the same store starts with a good port file.
    drop(started);
    assert!(Node::start(config(&dir, "a", Some(ip)), Recorder::new()).is_ok());
}

/// A port file that reaches the store through `..` is refused (O5; on
/// Unix `std::path::absolute` keeps `..`, so only the resolved check sees
/// it).
#[test]
fn a_port_file_inside_the_store_through_dots_is_refused() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("portdots");
    std::fs::create_dir_all(dir.join("other")).unwrap();
    let mut c = config(&dir, "a", Some(ip));
    c.port_file = dir.join("other").join("..").join("a-store").join("port").to_string_lossy().into_owned();
    let started = Node::start(c.clone(), Recorder::new());
    assert!(matches!(started, Err(NodeError::Config { .. })), "started");
    assert!(!std::path::Path::new(&c.store_dir).join("port").exists());
}

/// review confirmation 18, C1, as far as Windows can show it: a store holds a
/// pair, and the port file is named as that pair's state through a junction
/// to the store directory (a junction is resolved by `fs::canonicalize`;
/// a bind mount on Unix is not, and is told by device and inode: the unit
/// test `the_port_file_check`), then through this machine's own
/// administrative share (not resolved to the drive; told by the lock the
/// open store holds). Each start, on loopback so that the port would be
/// kept, is refused; the state keeps its bytes; and the node then starts
/// with its pair, none refused. Binds loopback only.
#[cfg(windows)]
#[test]
fn a_port_file_that_is_a_stored_pair_through_a_junction_is_refused() {
    let dir = scratch("portjunction");
    let a = start_no_route(&dir, "a", Recorder::new());
    let b = start_no_route(&dir, "b", Recorder::new());
    assert_eq!(pair_nodes(&a, &b).0, 1);
    drop((a, b));
    let c = config(&dir, "a", Some(Ipv4Addr::LOCALHOST));
    let state = std::path::Path::new(&c.store_dir).join("pair-1.state");
    let before = std::fs::read(&state).unwrap();
    let made = std::process::Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(dir.join("alias")).arg(&c.store_dir).output().unwrap();
    assert!(made.status.success(), "mklink /J: {made:?}");
    let mut aliased = c.clone();
    aliased.port_file = dir.join("alias").join("pair-1.state").to_string_lossy().into_owned();
    let started = Node::start(aliased, Recorder::new());
    assert!(matches!(started, Err(NodeError::Config { .. })), "started");
    drop(started);
    assert_eq!(std::fs::read(&state).unwrap(), before, "the stored pair was written");
    // The same through this machine's own administrative share
    // (`\\localhost\E$\...`), which `fs::canonicalize` does not resolve to
    // the drive: told by the lock the open store holds (stage manager,
    // round 20). Skipped, with a note, where the share is not reachable.
    let text = c.store_dir.clone();
    let share = match text.split_once(":\\") {
        Some((drive, rest)) if drive.len() == 1 => Some(format!(r"\\localhost\{drive}$\{rest}")),
        _ => None,
    };
    match share.filter(|s| std::fs::metadata(s).is_ok()) {
        Some(share) => {
            let mut shared = c.clone();
            shared.port_file = format!(r"{share}\pair-1.state");
            let started = Node::start(shared, Recorder::new());
            assert!(matches!(started, Err(NodeError::Config { .. })), "started through {share}");
            drop(started);
            assert_eq!(std::fs::read(&state).unwrap(), before, "the stored pair was written through {share}");
        }
        None => eprintln!("{text}: no \\\\localhost administrative share here; the share case is not run"),
    }
    let r = Recorder::new();
    let again = Node::start(c, r.clone()).unwrap();
    assert!(r.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![1], refused: vec![] }).is_some(), "{}", r.shown());
    drop(again);
    let _ = std::fs::remove_dir_all(dir);
}

/// Review confirmation 19, C2: a store holds a pair, and the port file is a
/// hard link, in a directory outside the store, to that pair's state. On
/// Unix (Android, iOS) the start is refused (a file with more than one
/// link). On Windows, which has no link count in `std`, the start goes
/// ahead: the port is kept by replacing the name (a new file renamed over
/// it), never by writing through it, so the state keeps its bytes and the
/// name then holds the port; the node starts again, on its own port file,
/// with its pair, none refused. On loopback, so that a port is kept.
#[test]
fn a_port_file_that_is_a_hard_link_to_a_stored_pair_never_writes_it() {
    let dir = scratch("porthardlink");
    let a = start_no_route(&dir, "a", Recorder::new());
    let b = start_no_route(&dir, "b", Recorder::new());
    assert_eq!(pair_nodes(&a, &b).0, 1);
    drop((a, b));
    let c = config(&dir, "a", Some(Ipv4Addr::LOCALHOST));
    let state = std::path::Path::new(&c.store_dir).join("pair-1.state");
    let before = std::fs::read(&state).unwrap();
    let link = dir.join("outside.port");
    std::fs::hard_link(&state, &link).unwrap();
    let mut linked = c.clone();
    linked.port_file = link.to_string_lossy().into_owned();
    let r = Recorder::new();
    let started = Node::start(linked, r.clone());
    #[cfg(unix)]
    assert!(matches!(started, Err(NodeError::Config { .. })), "started");
    #[cfg(not(unix))]
    {
        let node = started.unwrap();
        let bound = r.wait(WAIT, |e| matches!(e, NodeEvent::Bound { .. })).unwrap_or_else(|| panic!("{}", r.shown()));
        assert!(r.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![1], refused: vec![] }).is_some(), "{}", r.shown());
        node.stop();
        drop(node);
        let NodeEvent::Bound { addr, kept_port } = bound else { unreachable!() };
        assert!(!kept_port);
        let port = addr.rsplit_once(':').unwrap().1;
        assert_eq!(std::fs::read_to_string(&link).unwrap(), port, "the name holds the port");
        assert!(!r.since(0).iter().any(|e| matches!(e, NodeEvent::Error { .. })), "{}", r.shown());
    }
    assert_eq!(std::fs::read(&state).unwrap(), before, "the stored pair was written");
    let r = Recorder::new();
    let again = Node::start(c, r.clone()).unwrap();
    assert!(r.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![1], refused: vec![] }).is_some(), "{}", r.shown());
    drop(again);
    let _ = std::fs::remove_dir_all(dir);
}

/// Review confirmation 23, C4: a stopped store with no pair 7 holds a file
/// at `pair-7.addr`, a last address with no pair, which the store removes
/// when it opens (`FileStore::open`, `ref/mdp/src/store.rs`). The port file
/// names that file through an alias of the store directory (a junction on
/// Windows, a symbolic link elsewhere; `fs::canonicalize` resolves both),
/// and on Windows also through this machine's own administrative share
/// (`\\localhost\E$\...`, which it does not resolve to the drive), as
/// written, in other letter case and with a trailing dot (which Windows
/// drops). Each start is refused before the store is opened: the file keeps
/// its bytes. A port file of that name in an ordinary directory is refused
/// too, and kept. The node then starts on its own port file, and only then
/// is the file removed, as the store does: the refusals came first. Binds
/// nothing but loopback, and only at that last start.
#[test]
fn a_port_file_the_store_would_remove_is_refused_before_the_store_opens() {
    let dir = scratch("portorphan");
    drop(start_no_route(&dir, "a", Recorder::new()));
    let c = config(&dir, "a", Some(Ipv4Addr::LOCALHOST));
    let orphan = std::path::Path::new(&c.store_dir).join("pair-7.addr");
    let bytes = b"an application's file".to_vec();
    std::fs::write(&orphan, &bytes).unwrap();
    let alias = dir.join("alias");
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(&alias).arg(&c.store_dir).output().unwrap();
        assert!(made.status.success(), "mklink /J: {made:?}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&c.store_dir, &alias).unwrap();
    let refused_and_kept = |port_file: String, file: &std::path::Path| {
        let mut named = c.clone();
        named.port_file = port_file.clone();
        let started = Node::start(named, Recorder::new());
        assert!(matches!(started, Err(NodeError::Config { .. })), "started with the port file {port_file}");
        drop(started);
        assert_eq!(std::fs::read(file).unwrap(), bytes, "{port_file}: the file was removed or changed");
    };
    refused_and_kept(alias.join("pair-7.addr").to_string_lossy().into_owned(), &orphan);
    #[cfg(windows)]
    {
        let text = c.store_dir.clone();
        let share = match text.split_once(":\\") {
            Some((drive, rest)) if drive.len() == 1 => Some(format!(r"\\localhost\{drive}$\{rest}")),
            _ => None,
        };
        match share.filter(|s| std::fs::metadata(s).is_ok()) {
            Some(share) => {
                for name in ["pair-7.addr", "PAIR-7.ADDR", "pair-7.addr."] {
                    refused_and_kept(format!(r"{share}\{name}"), &orphan);
                }
            }
            None => eprintln!("{text}: no \\\\localhost administrative share here; the share cases are not run"),
        }
    }
    let other = dir.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("pair-7.addr"), &bytes).unwrap();
    refused_and_kept(other.join("pair-7.addr").to_string_lossy().into_owned(), &other.join("pair-7.addr"));
    let r = Recorder::new();
    let node = Node::start(c, r.clone()).unwrap();
    assert!(r.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![], refused: vec![] }).is_some(), "{}", r.shown());
    drop(node);
    assert!(!orphan.exists(), "the store's open removes a last address with no pair");
    assert_eq!(std::fs::read(other.join("pair-7.addr")).unwrap(), bytes);
    #[cfg(windows)]
    std::fs::remove_dir(&alias).unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// The wall clock runs 10 s ahead of the monotonic timer between two
/// rounds (a suspension the timer did not count): the node says
/// `Resumed`, the session is discarded, and lines flow again after a new
/// handshake (O11; kills M07). A file refused for the current session is
/// written once the session has ended (review confirmation 18, section D).
#[test]
fn a_suspension_discards_the_sessions() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("suspend");
    let ahead = Arc::new(AtomicU64::new(0));
    let wall = {
        let ahead = ahead.clone();
        Box::new(move || SystemTime::now() + Duration::from_secs(ahead.load(Ordering::SeqCst)))
    };
    let probe = Box::new(move |_target| Some::<Ipv4Addr>(ip));
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_hooks(config(&dir, "a", None), ra.clone(), probe, wall).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    send_until_delivered(&a, b_at_a, &b, &rb, a_at_b, "before");
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Session { peer: b_at_a }).is_some(), "{}", ra.shown());
    assert!(wait_status(&a, WAIT, |s| peer_status(s, b_at_a).session).is_some());
    // Spec 06, "Writing": a file is refused while a session is current.
    let refused = Err(NodeError::FileRefused { reason: FileRefusal::CurrentSession });
    assert_eq!(file_out_once(&a, &ra, b_at_a, "during the session".into()), refused);

    let mark = ra.mark();
    ahead.store(10, Ordering::SeqCst);
    let resumed = ra.wait_from(mark, WAIT, |e| *e == NodeEvent::Resumed);
    assert!(resumed.is_some(), "{:#?}", ra.since(mark));
    let ended = |e: &NodeEvent| *e == NodeEvent::SessionEnded { peer: b_at_a };
    assert!(ra.wait_from(mark, WAIT, ended).is_some(), "{:#?}", ra.since(mark));
    let events = ra.since(mark);
    let at = |test: &dyn Fn(&NodeEvent) -> bool| events.iter().position(test);
    assert!(at(&|e| *e == NodeEvent::Resumed) < at(&ended), "{events:#?}");
    // Said once: the clock stays ahead, it does not run ahead again.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(ra.since(mark).iter().filter(|e| **e == NodeEvent::Resumed).count(), 1);
    // "The application learns that the wait is over only by offering
    // again": with the session ended, the next file is written, before any
    // new ordinary send (review confirmation 18, section D: the refusal is
    // not kept once its reason has gone).
    let file = file_out_once(&a, &ra, b_at_a, "after the session".into());
    assert!(file.is_ok(), "{file:?}\n{}", ra.shown());

    // A new handshake follows the next line. That line is one sealed
    // datagram, and delivery is best effort (spec 03): once the new session
    // is there, it is offered again, in the session, until one copy
    // arrives. (On Windows a receive whose timeout expires as a datagram
    // arrives loses it: a core bearer defect.)
    // Each offer has a text of its own, and each is delivered at most once,
    // up to a fence of B (common::delivered_after_offers; review
    // confirmation 7, C1).
    let send = |line: &str| a.send(b_at_a, line.into()).unwrap();
    let first = send(&offer_text("after", 1));
    let session = |e: &NodeEvent| *e == NodeEvent::Session { peer: b_at_a };
    assert!(ra.wait_from(mark, WAIT, session).is_some(), "{:#?}", ra.since(mark));
    assert!(ra.wait_from(mark, WAIT, |e| *e == NodeEvent::Sent { peer: b_at_a, id: first }).is_some(), "{:#?}", ra.since(mark));
    delivered_after_offers(&b, &rb, a_at_b, "after", 1, |line| {
        send(line);
    });
    // The first offer said sent once, and given no other final report,
    // over A's whole run up to a fence (review confirmation 8).
    assert_eq!(finals_of(&fenced(&a, &ra), first), [NodeEvent::Sent { peer: b_at_a, id: first }], "{}", ra.shown());
    drop((a, b));
}

/// The file written once a refusal's reason has gone carries its line
/// (review confirmation 19, C11; spec 06, "Writing": "If the pair has no
/// current session, the datagram is sealed ... The endpoint hands the
/// packet to the application"): as in `a_suspension_discards_the_sessions`,
/// a file is refused while the session is current and written once a
/// suspension has ended it; but B stops before the suspension, so the same
/// sealed datagram, which the core may also send to A's current address
/// for B, reaches no one. B, started again with no socket (nothing can
/// come to it but the file), reads it: it opens once, with its line, as a
/// file; a second reading opens nothing.
#[test]
fn a_file_written_after_a_refusal_carries_its_line() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("refused-then-written");
    let ahead = Arc::new(AtomicU64::new(0));
    let wall = {
        let ahead = ahead.clone();
        Box::new(move || SystemTime::now() + Duration::from_secs(ahead.load(Ordering::SeqCst)))
    };
    let probe = Box::new(move |_target| Some::<Ipv4Addr>(ip));
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_hooks(config(&dir, "a", None), ra.clone(), probe, wall).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    send_until_delivered(&a, b_at_a, &b, &rb, a_at_b, "before");
    assert!(wait_status(&a, WAIT, |s| peer_status(s, b_at_a).session).is_some(), "{}", ra.shown());
    let refused = Err(NodeError::FileRefused { reason: FileRefusal::CurrentSession });
    assert_eq!(file_out_once(&a, &ra, b_at_a, "during the session".into()), refused);
    b.stop();
    drop(b);
    let mark = ra.mark();
    ahead.store(10, Ordering::SeqCst);
    assert!(ra.wait_from(mark, WAIT, |e| *e == NodeEvent::SessionEnded { peer: b_at_a }).is_some(), "{}", ra.shown());
    let packet = file_out_once(&a, &ra, b_at_a, "after the session".into()).unwrap_or_else(|e| panic!("{e:?}\n{}", ra.shown()));
    let rb = Recorder::new();
    let b = start_no_route(&dir, "b", rb.clone());
    read_opens(&b, &rb, &packet, Some(filed(a_at_b, "after the session")));
    read_nothing(&b, &rb, &packet);
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// A port held by another socket for the whole attempt: the start fails
/// with `Bind`, and the store it had opened is released. A live store
/// opened a second time: `Store`. Both deterministic (QA pass 3, section A).
#[test]
fn a_taken_port_and_a_live_store_are_refused() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("collide");
    let holder = std::net::UdpSocket::bind((ip, 0)).unwrap();
    let port = holder.local_addr().unwrap().port();
    let mut taken = config(&dir, "a", Some(ip));
    taken.port = Some(port);
    assert!(matches!(Node::start(taken, Recorder::new()), Err(NodeError::Bind { .. })));
    // The store was released: the same store starts on another port.
    let live = Node::start(config(&dir, "a", Some(ip)), Recorder::new()).unwrap();
    assert!(matches!(Node::start(config(&dir, "a", Some(ip)), Recorder::new()), Err(NodeError::Store { .. })));
    drop(live);
    assert!(Node::start(config(&dir, "a", Some(ip)), Recorder::new()).is_ok());
    drop(holder);
}

/// The start's work runs on the driver thread, not the caller's: the route
/// probe the start asks (as every later one) runs on another thread, and
/// the node still starts and answers (`core-api.md`, "Threading": "never on
/// the UI or JS thread"; review C7). Loopback only.
#[test]
fn the_start_runs_on_the_driver_thread() {
    let dir = scratch("startthread");
    let caller = std::thread::current().id();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let probe = {
        let seen = seen.clone();
        Box::new(move |_: std::net::SocketAddrV4| {
            seen.lock().unwrap().push(std::thread::current().id());
            Some(Ipv4Addr::LOCALHOST)
        })
    };
    let recorder = Recorder::new();
    let node = Node::start_with_route_probe(config(&dir, "a", None), recorder.clone(), probe).unwrap();
    let first = seen.lock().unwrap().first().copied();
    assert!(first.is_some_and(|id| id != caller), "the start's route probe ran on the caller's thread: {first:?}");
    assert!(recorder.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", recorder.shown());
    assert!(node.status().unwrap().bound.is_some_and(|b| b.starts_with("127.0.0.1:")));
    drop(node);
    let _ = std::fs::remove_dir_all(dir);
}

/// After its own start succeeded, the driver waits for the dispatcher
/// before its loop: a start whose dispatcher is refused fails with the
/// driver never having gone to its socket, so no packet was taken in (and
/// its line lost with the dropped queue), and the listener hears nothing;
/// a start whose dispatcher runs goes to its socket after it. The start is
/// held 300 ms between the driver's start and the dispatcher, as a
/// descheduled caller would be (review confirmation 3, C1). Loopback only.
#[test]
fn the_driver_reads_nothing_before_the_dispatcher_runs() {
    let dir = scratch("dispatcherfirst");
    for refused in [true, false] {
        let receives = Arc::new(AtomicU64::new(0));
        let latch = {
            let receives = receives.clone();
            Box::new(move || {
                receives.fetch_add(1, Ordering::SeqCst);
            })
        };
        let seen = Arc::new(AtomicU64::new(u64::MAX));
        let recorder = Recorder::new();
        // On its own thread, so that a start that never returns (a failed
        // start joins its driver) fails the test instead of hanging it.
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let (receives, seen, recorder, config) = (receives.clone(), seen.clone(), recorder.clone(), config(&dir, "a", None));
            std::thread::spawn(move || {
                let before_dispatcher = Box::new(move || {
                    std::thread::sleep(Duration::from_millis(300));
                    seen.store(receives.load(Ordering::SeqCst), Ordering::SeqCst);
                    if refused { Err(std::io::Error::other("refused for the test")) } else { Ok(()) }
                });
                let probe = Box::new(|_: std::net::SocketAddrV4| Some(Ipv4Addr::LOCALHOST));
                let _ = tx.send(Node::start_with_dispatcher_hook(config, recorder, probe, latch, before_dispatcher));
            });
        }
        let started = rx.recv_timeout(WAIT).unwrap_or_else(|_| panic!("the start did not return (refused: {refused})"));
        assert_eq!(seen.load(Ordering::SeqCst), 0, "the driver went to its socket before the dispatcher ran (refused: {refused})");
        if refused {
            assert_eq!(started.err(), Some(NodeError::Config { what: "cannot start a thread: refused for the test".into() }));
            assert_eq!(receives.load(Ordering::SeqCst), 0, "the driver of a failed start went to its socket");
            assert!(recorder.since(0).is_empty(), "the listener heard of a failed start: {}", recorder.shown());
        } else {
            let node = started.unwrap();
            assert!(recorder.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", recorder.shown());
            let deadline = std::time::Instant::now() + WAIT;
            while receives.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(receives.load(Ordering::SeqCst) > 0, "the driver never went to its socket");
            drop(node);
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}
