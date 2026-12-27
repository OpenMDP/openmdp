//! Whole messages between two nodes (spec 08), on this machine's LAN
//! address as `nodes.rs`; what needs no network on loopback.

mod common;

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use mdp_ffi::{MessageConfig, MessageState, Node, NodeConfig, NodeError, NodeEvent, NodeListener, OfferedMessage};

const APP: &str = "com.example.chat";
/// A peer that comes back may first have to wait for a handshake to lapse.
const LONG: Duration = Duration::from_secs(60);

fn with_messages(dir: &Path, name: &str) -> NodeConfig {
    on(Ipv4Addr::LOCALHOST, dir, name)
}

fn on(ip: Ipv4Addr, dir: &Path, name: &str) -> NodeConfig {
    let messages = MessageConfig { dir: dir.join(format!("{name}-messages")).to_string_lossy().into_owned(), applications: vec![APP.into()] };
    NodeConfig { messages: Some(messages), ..config(dir, name, Some(ip)) }
}

fn start(config: &NodeConfig) -> (Node, Arc<Recorder>) {
    let recorder = Recorder::new();
    (Node::start(config.clone(), recorder.clone()).unwrap(), recorder)
}

fn offered(recorder: &Recorder, id: &str) -> OfferedMessage {
    match recorder.wait(LONG, |e| matches!(e, NodeEvent::MessageOffered { id: i, .. } if i == id)) {
        Some(NodeEvent::MessageOffered { peer, id, application, data }) => OfferedMessage { peer, id, application, data },
        _ => panic!("not offered:\n{:?}", recorder.since(0).iter().map(|e| e.name()).collect::<Vec<_>>()),
    }
}

fn ended(recorder: &Recorder, peer: u64, id: &str) -> MessageState {
    match recorder.wait(LONG, |e| matches!(e, NodeEvent::MessageEnded { peer: p, id: i, .. } if *p == peer && i == id)) {
        Some(NodeEvent::MessageEnded { state, .. }) => state,
        _ => panic!("not ended:\n{:?}", recorder.since(0).iter().map(|e| e.name()).collect::<Vec<_>>()),
    }
}

fn offers(events: &[NodeEvent], id: &str) -> usize {
    events.iter().filter(|e| matches!(e, NodeEvent::MessageOffered { id: i, .. } if i == id)).count()
}

/// Text both ways word for word, a message of 200 kB, and raw lines beside
/// them: each comes out in its own way only.
#[test]
fn messages_both_ways_and_a_large_one() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("messages-both");
    let ((a, ra), (b, rb)) = (start(&on(ip, &dir, "a")), start(&on(ip, &dir, "b")));
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);

    let long: Vec<u8> = "Grüße, 世界 🙂. ".bytes().cycle().take(200_000).collect();
    let texts = [(&a, &ra, b_at_a, &b, &rb, a_at_b, "hello — à bientôt".as_bytes().to_vec()), (&b, &rb, a_at_b, &a, &ra, b_at_a, b"and back".to_vec()), (&a, &ra, b_at_a, &b, &rb, a_at_b, long)];
    for (from, said, to, at, heard, sender, data) in texts {
        let id = from.send_message(to, APP.into(), data.clone()).unwrap();
        assert_eq!(id.len(), 32);
        let expected = OfferedMessage { peer: sender, id: id.clone(), application: APP.into(), data };
        assert!(offered(heard, &id) == expected, "another message");
        assert!(at.offered_messages().unwrap() == [expected], "another message");
        assert_eq!(from.message_state(to, id.clone()), Ok(Some(MessageState::Waiting)));
        assert_eq!(from.unfinished_messages(to), Ok(vec![id.clone()]));
        assert_eq!(at.accept_message(sender, id.clone()), Ok(true));
        assert_eq!(at.accept_message(sender, id.clone()), Ok(false));
        assert_eq!(ended(said, to, &id), MessageState::Accepted);
        assert_eq!(from.message_state(to, id.clone()), Ok(Some(MessageState::Accepted)));
        assert_eq!(from.unfinished_messages(to), Ok(vec![]));
        assert_eq!(at.offered_messages(), Ok(vec![]));
        assert_eq!(offers(&fenced(at, heard), &id), 1);
    }
    a.send(b_at_a, "a raw line".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "a raw line")).is_some());
    // Nothing of the layer came out as a line.
    let lines = |r: &Recorder| r.since(0).iter().filter(|e| matches!(e, NodeEvent::Delivered { .. })).count();
    assert_eq!((lines(&ra), lines(&rb)), (0, 1));
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn refused_unknown_cancelled_and_bad_calls() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("messages-refused");
    let ((a, ra), (b, rb)) = (start(&on(ip, &dir, "a")), start(&on(ip, &dir, "b")));
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);

    let id = a.send_message(b_at_a, APP.into(), b"no thanks".to_vec()).unwrap();
    offered(&rb, &id);
    assert_eq!(b.refuse_message(a_at_b, id.clone()), Ok(true));
    assert_eq!(ended(&ra, b_at_a, &id), MessageState::RefusedNotWanted);

    let id = a.send_message(b_at_a, "another.app".into(), b"anyone?".to_vec()).unwrap();
    assert_eq!(ended(&ra, b_at_a, &id), MessageState::RefusedNotWanted);
    assert_eq!(offers(&fenced(&b, &rb), &id), 0);

    b.stop();
    let id = a.send_message(b_at_a, APP.into(), b"never mind".to_vec()).unwrap();
    assert_eq!(a.cancel_message(b_at_a, id.clone()), Ok(true));
    assert_eq!(a.cancel_message(b_at_a, id.clone()), Ok(false));
    assert_eq!(a.message_state(b_at_a, id), Ok(Some(MessageState::Cancelled)));
    assert_eq!(a.unfinished_messages(b_at_a), Ok(vec![]));

    let refused = |r: Result<String, NodeError>| assert!(matches!(r, Err(NodeError::Messages { .. })), "{r:?}");
    refused(a.send_message(77, APP.into(), vec![1]));
    refused(a.send_message(b_at_a, "Bad Name".into(), vec![1]));
    refused(a.send_message(b_at_a, APP.into(), vec![0; 300_000]));
    assert!(matches!(a.message_state(b_at_a, "xyz".into()), Err(NodeError::Messages { .. })));
    assert_eq!(a.message_state(b_at_a, "00".repeat(16)), Ok(None));
    a.stop();
    assert_eq!(a.send_message(b_at_a, APP.into(), vec![1]), Err(NodeError::NotRunning));
    assert_eq!(a.offered_messages(), Err(NodeError::NotRunning));
    let _ = std::fs::remove_dir_all(dir);
}

/// Both restart with one message waiting (its receiver was off) and one
/// offered but not accepted. The first arrives when its receiver is back;
/// the second is offered again with the same id, and once accepted never
/// again.
#[test]
fn a_restart_loses_nothing_and_an_accepted_message_never_returns() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("messages-restart");
    let (ca, cb) = (on(ip, &dir, "a"), on(ip, &dir, "b"));
    let ((a, _ra), (b, rb)) = (start(&ca), start(&cb));
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    let first = a.send_message(b_at_a, APP.into(), b"undecided".to_vec()).unwrap();
    offered(&rb, &first);
    b.stop();
    let second = a.send_message(b_at_a, APP.into(), b"left for later".to_vec()).unwrap();
    a.stop();

    let ((a, ra), (b, rb)) = (start(&ca), start(&cb));
    assert_eq!(a.unfinished_messages(b_at_a), Ok(vec![first.clone(), second.clone()]));
    let again = offered(&rb, &first);
    assert_eq!((again.peer, again.data.as_slice()), (a_at_b, &b"undecided"[..]));
    assert_eq!(offered(&rb, &second).data, b"left for later");
    for id in [&first, &second] {
        assert_eq!(b.accept_message(a_at_b, id.clone()), Ok(true));
        assert_eq!(ended(&ra, b_at_a, id), MessageState::Accepted);
    }
    a.stop();
    b.stop();

    let ((a, ra), (b, rb)) = (start(&ca), start(&cb));
    assert_eq!(a.message_state(b_at_a, first.clone()), Ok(Some(MessageState::Accepted)));
    // One more message, so that both have talked since the restart.
    let third = a.send_message(b_at_a, APP.into(), b"third".to_vec()).unwrap();
    offered(&rb, &third);
    b.accept_message(a_at_b, third.clone()).unwrap();
    ended(&ra, b_at_a, &third);
    let all = fenced(&b, &rb);
    assert_eq!((offers(&all, &first), offers(&all, &second), offers(&all, &third)), (0, 0, 1));
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// A message to a peer that is off arrives once it starts, with its sender
/// running all along.
#[test]
fn a_message_waits_for_a_peer_that_is_off() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("messages-off");
    let cb = on(ip, &dir, "b");
    let ((a, ra), (b, _)) = (start(&on(ip, &dir, "a")), start(&cb));
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    // The two have met: with no session ever, how soon a handshake is tried
    // again is the start gate's (spec 02).
    a.send(b_at_a, "hi".into()).unwrap();
    assert!(wait_status(&a, WAIT, |s| peer_status(s, b_at_a).session).is_some());
    b.stop();
    let id = a.send_message(b_at_a, APP.into(), vec![7; 5000]).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(a.message_state(b_at_a, id.clone()), Ok(Some(MessageState::Waiting)));
    let (b, rb) = start(&cb);
    assert_eq!(offered(&rb, &id).data, vec![7; 5000]);
    b.accept_message(a_at_b, id.clone()).unwrap();
    assert_eq!(ended(&ra, b_at_a, &id), MessageState::Accepted);
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// A listener that blocks until opened.
#[derive(Default)]
struct Blocked {
    open: AtomicBool,
    seen: Mutex<Vec<NodeEvent>>,
}

impl NodeListener for Blocked {
    fn on_event(&self, event: NodeEvent) {
        while !self.open.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.seen.lock().unwrap().push(event);
    }
}

/// With the event queue full, the offer is dropped and counted, and
/// `offered_messages` gives the message.
#[test]
fn offered_messages_after_dropped_events() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("messages-dropped");
    let cb = on(ip, &dir, "b");
    let ((a, ra), (b, _)) = (start(&on(ip, &dir, "a")), start(&cb));
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    b.stop();
    let blocked = Arc::new(Blocked::default());
    let _opens = OnDrop(|| blocked.open.store(true, Ordering::SeqCst));
    let b = Node::start_with_queue_capacity(cb, blocked.clone(), 2).unwrap();
    for _ in 0..5 {
        b.send(99, String::new()).unwrap();
    }
    b.status().unwrap();
    let id = a.send_message(b_at_a, APP.into(), b"found".to_vec()).unwrap();
    let deadline = Instant::now() + LONG;
    let found = loop {
        let found = b.offered_messages().unwrap();
        if !found.is_empty() || Instant::now() > deadline {
            break found;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(found, [OfferedMessage { peer: a_at_b, id: id.clone(), application: APP.into(), data: b"found".to_vec() }]);
    assert_eq!(b.accept_message(a_at_b, id.clone()), Ok(true));
    assert_eq!(ended(&ra, b_at_a, &id), MessageState::Accepted);
    blocked.open.store(true, Ordering::SeqCst);
    while !blocked.seen.lock().unwrap().iter().any(|e| matches!(e, NodeEvent::EventsDropped { .. })) {
        assert!(Instant::now() < deadline, "the drop was not said");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(offers(&blocked.seen.lock().unwrap(), &id), 0, "it was to be dropped");
    b.stop();
    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}

/// Without messages everything is as before: bytes that begin as a message
/// does are delivered as they are, and the message calls say why they fail.
#[test]
fn a_node_without_messages_is_as_before() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("messages-none");
    let ((a, _ra), (b, rb)) = (start(&config(&dir, "a", Some(ip))), start(&config(&dir, "b", Some(ip))));
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    a.send_bytes(b_at_a, vec![2, 1, 0]).unwrap();
    assert!(rb.wait(WAIT, |e| matches!(e, NodeEvent::Delivered { peer, data, .. } if *peer == a_at_b && data[..] == [2, 1, 0])).is_some());
    assert!(matches!(a.send_message(b_at_a, APP.into(), vec![1]), Err(NodeError::Messages { .. })));
    assert!(matches!(a.offered_messages(), Err(NodeError::Messages { .. })));
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_bad_message_configuration_fails_the_start() {
    let dir = scratch("messages-config");
    let good = with_messages(&dir, "a");
    let with = |messages: MessageConfig| Node::start(NodeConfig { messages: Some(messages), ..good.clone() }, Recorder::new()).map(|_| ());
    let messages = good.messages.clone().unwrap();
    let config = |r: Result<(), NodeError>| assert!(matches!(r, Err(NodeError::Config { .. })), "{r:?}");
    config(with(MessageConfig { applications: vec!["Not A Name".into()], ..messages.clone() }));
    config(with(MessageConfig { dir: "relative".into(), ..messages.clone() }));
    config(with(MessageConfig { dir: Path::new(&good.store_dir).join("in").to_string_lossy().into_owned(), ..messages.clone() }));
    assert!(!Path::new(&good.store_dir).exists(), "refused before anything is made");
    // A file is where the directory should be.
    std::fs::write(&messages.dir, b"x").unwrap();
    let failed = with(messages.clone());
    assert!(matches!(failed, Err(NodeError::Store { .. })), "{failed:?}");
    std::fs::remove_file(&messages.dir).unwrap();
    // Nothing was left locked.
    assert_eq!(with(messages), Ok(()));
    let _ = std::fs::remove_dir_all(dir);
}

/// A removed pair's messages are forgotten, also if the pair was removed in
/// a run without messages; those of a pair refused as damaged are kept.
#[test]
fn messages_go_with_their_pair() {
    let dir = scratch("messages-remove");
    let ca = with_messages(&dir, "a");
    let ((a, _), (b, _)) = (start(&ca), start(&with_messages(&dir, "b")));
    let files = || {
        let all = std::fs::read_dir(&ca.messages.as_ref().unwrap().dir).unwrap();
        all.filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("peer-")).count()
    };
    let (peer, _) = pair_nodes(&a, &b);
    b.stop();
    a.send_message(peer, APP.into(), b"for the old pair".to_vec()).unwrap();
    assert_eq!(files(), 1);
    assert_eq!(a.remove_pair(peer), Ok(true));
    assert_eq!(files(), 0);

    let (b, _) = start(&with_messages(&dir, "c"));
    assert_eq!(pair_nodes(&a, &b).0, peer, "the handle is used again");
    b.stop();
    assert_eq!(a.unfinished_messages(peer), Ok(vec![]));
    a.send_message(peer, APP.into(), b"for the second pair".to_vec()).unwrap();
    a.stop();
    // Damaged: refused at the start, its messages kept.
    let state = Path::new(&ca.store_dir).join(format!("pair-{peer}.state"));
    let whole = std::fs::read(&state).unwrap();
    std::fs::write(&state, b"damaged").unwrap();
    let (a, ra) = start(&ca);
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![], refused: vec![peer] }).is_some(), "{}", ra.shown());
    assert_eq!(a.remove_pair(peer), Ok(false));
    a.stop();
    assert_eq!(files(), 1);
    std::fs::write(&state, whole).unwrap();
    // Removed in a run without messages: forgotten at the next with them.
    let (a, _) = start(&NodeConfig { messages: None, ..ca.clone() });
    assert_eq!(a.remove_pair(peer), Ok(true));
    a.stop();
    assert_eq!(files(), 1);
    let (a, _) = start(&ca);
    assert_eq!(files(), 0);
    a.stop();
    let _ = std::fs::remove_dir_all(dir);
}
