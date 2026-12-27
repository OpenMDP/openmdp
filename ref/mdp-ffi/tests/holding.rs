//! A node of this crate as the holder: H, paired with A and B, which are
//! paired with each other and choose H for their pair. By relay, and by
//! holding while one is away; the limits; what a restart, a change of the
//! policy, the removal of a peer and a failing store do to what is held;
//! and what a suspension does on each kind of timer.
//!
//! The relay tests need A and B to be really unable to reach each other:
//! `MDP_TEST_SPLIT=<h>,<a>,<b>` names three addresses of this machine of
//! which the system carries nothing between the last two (the README says
//! how to make them in a container). They skip without it, and check it
//! with sockets of their own before they rely on it.

mod common;

use std::net::{Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use mdp_ffi::{Node, NodeConfig, NodeError, NodeEvent, ServicePolicy, ServiceStatus, Via};

const DAY: u64 = 24 * 3600;

fn holding() -> ServicePolicy {
    ServicePolicy { hold: true, ..ServicePolicy::default() }
}

fn kept() -> ServicePolicy {
    ServicePolicy { keep_across_restart: true, ..holding() }
}

fn serve(config: NodeConfig, policy: ServicePolicy) -> (Node, Arc<Recorder>) {
    let recorder = Recorder::new();
    (Node::start_with_services(config, policy, recorder.clone()).unwrap(), recorder)
}

fn plain(config: NodeConfig) -> (Node, Arc<Recorder>) {
    let recorder = Recorder::new();
    (Node::start(config, recorder.clone()).unwrap(), recorder)
}

/// Waits until `test` holds for the holder's service status, and returns it.
fn wait_services(node: &Node, what: &str, test: impl Fn(&ServiceStatus) -> bool) -> ServiceStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        let status = node.service_status().unwrap();
        if test(&status) {
            return status;
        }
        assert!(Instant::now() < deadline, "{what}: {status:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `node` chooses `holder` for the pair with `peer` and can use it.
fn choose(node: &Node, recorder: &Recorder, peer: u64, holder: u64) {
    assert_eq!(node.set_holders(peer, vec![holder]), Ok(true));
    let usable = wait_status(node, WAIT, |s| peer_status(s, peer).usable_holders == [holder]);
    assert!(usable.is_some(), "the holder is not usable:\n{}", recorder.shown());
}

/// The files of held items in the store of `config`.
fn held_files(config: &NodeConfig) -> Vec<PathBuf> {
    let names = std::fs::read_dir(&config.store_dir).unwrap().map(|e| e.unwrap().path());
    names.filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("held-")).collect()
}

/// H, A and B, with A's side of the pair registered at H and B stopped
/// before anything of the pair was sent: what A sends to B is a sealed
/// datagram, and the holder is the only place it can wait. H is peer 1 of A
/// and of B, which are its peers 1 and 2, and each other's peer 2.
struct Away {
    h: Node,
    rh: Arc<Recorder>,
    a: Node,
    ra: Arc<Recorder>,
    config_h: NodeConfig,
    config_b: NodeConfig,
}

const A: u64 = 1;
const H: u64 = 1;
const PAIR: u64 = 2;

fn b_away(dir: &Path, [h, a, b]: [Ipv4Addr; 3], start_h: impl FnOnce(NodeConfig) -> (Node, Arc<Recorder>)) -> Away {
    let (config_h, config_b) = (config(dir, "h", Some(h)), config(dir, "b", Some(b)));
    let (h, rh) = start_h(config_h.clone());
    let (a, ra) = plain(config(dir, "a", Some(a)));
    let (b, _) = plain(config_b.clone());
    assert_eq!(pair_nodes(&h, &a), (1, 1));
    assert_eq!(pair_nodes(&h, &b), (2, 1));
    assert_eq!(pair_nodes(&a, &b), (2, 2));
    b.stop();
    choose(&a, &ra, PAIR, H);
    Away { h, rh, a, ra, config_h, config_b }
}

impl Away {
    /// A sends B lines `from` to `to`, each taken by the holder before the
    /// next is sent.
    fn deposit(&self, from: usize, to: usize) {
        for i in from..=to {
            let before = self.h.service_status().unwrap().items_taken;
            self.a.send(PAIR, offer_text("kept", i)).unwrap();
            wait_services(&self.h, &format!("line {i} is not held"), |s| s.items_taken == before + 1);
        }
    }

    /// A sends line `i`, which leaves A (`Sent`) and is not taken.
    fn deposit_refused(&self, i: usize) {
        let before = self.h.service_status().unwrap();
        let id = self.a.send(PAIR, offer_text("kept", i)).unwrap();
        assert!(self.ra.wait(WAIT, |e| *e == NodeEvent::Sent { peer: PAIR, id }).is_some(), "{}", self.ra.shown());
        std::thread::sleep(Duration::from_millis(300));
        let after = self.h.service_status().unwrap();
        assert_eq!((after.items_taken, after.held_items), (before.items_taken, before.held_items), "line {i}");
    }

    /// B returns and registers: the numbers of the lines it gets, all from
    /// `h`'s address and marked held, once nothing more comes.
    fn b_returns(&self, h: &Node) -> (Vec<usize>, Node, Arc<Recorder>) {
        let (b, rb) = plain(self.config_b.clone());
        choose(&b, &rb, PAIR, H);
        std::thread::sleep(Duration::from_secs(1));
        let events = fenced(&b, &rb);
        let address = h.status().unwrap().bound;
        let mut got = Vec::new();
        for event in deliveries(&events) {
            let NodeEvent::Delivered { peer, text, from, via_inferred, .. } = event else { unreachable!() };
            assert_eq!((*peer, from, *via_inferred), (PAIR, &address, Via::Held), "{}", rb.shown());
            got.push(text.strip_prefix("kept ").unwrap().parse().unwrap());
        }
        (got, b, rb)
    }
}

/// The addresses of `MDP_TEST_SPLIT`, once plain sockets have shown that
/// packets go between the first and each of the others, and none between
/// those two, either way.
fn split_or_skip() -> Option<[Ipv4Addr; 3]> {
    let Ok(text) = std::env::var("MDP_TEST_SPLIT") else {
        eprintln!("skipped: MDP_TEST_SPLIT does not name three addresses");
        return None;
    };
    let addresses: Vec<Ipv4Addr> = text.split(',').map(|a| a.trim().parse().unwrap()).collect();
    let [h, a, b] = addresses[..] else { panic!("MDP_TEST_SPLIT: three addresses, not {text}") };
    let carried = |from: Ipv4Addr, to: Ipv4Addr| {
        let (sender, receiver) = (UdpSocket::bind((from, 0)).unwrap(), UdpSocket::bind((to, 0)).unwrap());
        receiver.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        sender.send_to(b"probe", receiver.local_addr().unwrap()).is_ok() && receiver.recv_from(&mut [0; 16]).is_ok()
    };
    for (from, to) in [(h, a), (a, h), (h, b), (b, h)] {
        assert!(carried(from, to), "MDP_TEST_SPLIT: nothing goes from {from} to {to}");
    }
    assert!(!carried(a, b) && !carried(b, a), "MDP_TEST_SPLIT: {a} and {b} reach each other");
    Some([h, a, b])
}

fn one_address_or_skip() -> Option<[Ipv4Addr; 3]> {
    lan_or_skip().map(|ip| [ip; 3])
}

/// Two nodes that cannot reach each other exchange lines through a third:
/// kept while one is away, then forwarded both ways. The source address of
/// every packet and the holder's own counters show that the way was the
/// holder, and neither end ever has an address for the other.
#[test]
fn two_nodes_that_cannot_reach_each_other_meet_at_a_third() {
    let Some(addresses) = split_or_skip() else { return };
    let dir = scratch("holding-split");
    let both = ServicePolicy { relay: true, ..holding() };
    let away = b_away(&dir, addresses, |c| serve(c, both));
    away.deposit(1, 2);
    let held = away.h.service_status().unwrap();
    assert_eq!((held.held_items, held.relayed_packets), (2, 0), "{held:?}");
    assert!(held.held_bytes > 0);

    let (got, b, rb) = away.b_returns(&away.h);
    assert_eq!(got, [1, 2], "{}", rb.shown());
    let released = away.h.service_status().unwrap();
    assert_eq!((released.held_items, released.held_bytes, released.items_released), (0, 0, 2), "{released:?}");
    assert_eq!(released.registered_peers, 2);

    // Both here: a session through the holder, and lines in it.
    let (a, ra) = (&away.a, &away.ra);
    a.send(PAIR, "makes a session".into()).unwrap();
    for (node, r) in [(a, ra), (&b, &rb)] {
        let relayed = wait_status(node, Duration::from_secs(60), |s| {
            let p = peer_status(s, PAIR);
            p.session && p.relay_holder == Some(H)
        });
        assert!(relayed.is_some(), "no session through the holder:\n{}", r.shown());
    }
    let before = away.h.service_status().unwrap();
    let (mark_a, mark_b) = (ra.mark(), rb.mark());
    send_until_delivered(a, PAIR, &b, &rb, PAIR, "forwarded to b");
    send_until_delivered(&b, PAIR, a, ra, PAIR, "forwarded to a");
    let after = away.h.service_status().unwrap();
    assert!(after.relayed_packets >= before.relayed_packets + 2, "{before:?}\n{after:?}");
    assert!(after.relayed_bytes > before.relayed_bytes);
    assert_eq!((after.relay_refused, after.items_taken), (0, before.items_taken), "{after:?}");

    let address = away.h.status().unwrap().bound;
    for (node, r, mark) in [(a, ra, mark_a), (&b, &rb, mark_b)] {
        let events = r.since(mark);
        let texts = deliveries(&events).into_iter().filter(|e| matches!(e, NodeEvent::Delivered { text, .. } if text.starts_with("forwarded")));
        for event in texts {
            assert!(matches!(event, NodeEvent::Delivered { from, via_inferred: Via::Relay, .. } if *from == address), "{event:?}");
        }
        let status = peer_status(&node.status().unwrap(), PAIR);
        assert_eq!((status.current_address, status.validated), (None, 0), "a direct path: {}", r.shown());
    }
}

/// Either service by itself also brings two peers together: A and B paired
/// with no address to give each other, so only H can tell them, and their
/// line then goes directly, not through it.
#[test]
fn either_service_tells_two_peers_where_the_other_is() {
    let Some(ip) = lan_or_skip() else { return };
    for policy in [holding(), ServicePolicy { relay: true, ..ServicePolicy::default() }] {
        let dir = scratch(&format!("holding-meet-{}", policy.hold));
        let (h, _) = serve(config(&dir, "h", Some(ip)), policy);
        let route = Arc::new(std::sync::Mutex::new(None));
        let start = |name: &str| {
            let (route, recorder) = (route.clone(), Recorder::new());
            let probe = Box::new(move |_| *route.lock().unwrap());
            (Node::start_with_route_probe(config(&dir, name, None), recorder.clone(), probe).unwrap(), recorder)
        };
        let ((a, ra), (b, rb)) = (start("a"), start("b"));
        assert_eq!((pair_nodes(&h, &a), pair_nodes(&h, &b), pair_nodes(&a, &b)), ((1, 1), (2, 1), (2, 2)));
        *route.lock().unwrap() = Some(ip);
        a.network_changed();
        b.network_changed();
        choose(&a, &ra, PAIR, H);
        choose(&b, &rb, PAIR, H);
        a.send(PAIR, "where are you".into()).unwrap();
        let b_address = b.status().unwrap().bound;
        let direct = wait_status(&a, Duration::from_secs(60), |s| peer_status(s, PAIR).current_address == b_address);
        assert!(direct.is_some(), "a:\n{}\nb:\n{}", ra.shown(), rb.shown());
        send_until_delivered(&a, PAIR, &b, &rb, PAIR, "directly");
        let from = a.status().unwrap().bound;
        let direct = |e: &NodeEvent| matches!(e, NodeEvent::Delivered { text, from: f, via_inferred: Via::Direct, .. } if text.starts_with("directly") && *f == from);
        assert!(rb.wait(WAIT, direct).is_some(), "{}", rb.shown());
    }
}

/// The limits on forwarding, for one peer and for all together: what is
/// over them does not arrive and is counted; lifted, lines flow again.
#[test]
fn forwarding_stops_at_its_limits() {
    let Some(addresses) = split_or_skip() else { return };
    let dir = scratch("holding-relay-limit");
    let relay = ServicePolicy { relay: true, ..ServicePolicy::default() };
    // Started with a limit that forwards nothing: the pair's first handshake
    // stops at the holder.
    let away = b_away(&dir, addresses, |c| serve(c, ServicePolicy { relay_bytes_per_hour: Some(0), ..relay.clone() }));
    let (h, a, ra) = (&away.h, &away.a, &away.ra);
    let (b, rb) = plain(away.config_b.clone());
    choose(&b, &rb, PAIR, H);
    a.send(PAIR, "not forwarded".into()).unwrap();
    let status = wait_services(h, "a limit given at the start", |s| s.relay_refused > 0);
    assert_eq!(status.relayed_packets, 0, "{status:?}");
    h.set_services(relay.clone()).unwrap();
    let session = |s: &mdp_ffi::NodeStatus| peer_status(s, PAIR).session && peer_status(s, PAIR).relay_holder == Some(H);
    a.send(PAIR, "makes a session".into()).unwrap();
    for (node, r) in [(a, ra), (&b, &rb)] {
        assert!(wait_status(node, Duration::from_secs(60), session).is_some(), "{}", r.shown());
    }
    // A has far more forwarded than B.
    for i in 1..=20 {
        let line = format!("{i} {}", "x".repeat(1000));
        a.send(PAIR, line.clone()).unwrap();
        assert!(rb.wait(WAIT, |e| delivered(e, PAIR, &line)).is_some(), "line {i}:\n{}", rb.shown());
    }
    // `node` sends a line, which the holder refuses.
    let refused = |node: &Node, other: &Recorder, text: &str| {
        let before = h.service_status().unwrap();
        node.send(PAIR, text.into()).unwrap();
        wait_services(h, text, |s| s.relay_refused > before.relay_refused);
        std::thread::sleep(Duration::from_millis(300));
        assert!(!other.since(0).iter().any(|e| delivered(e, PAIR, text)), "{}", other.shown());
    };
    // Per peer: A is over it, B is not.
    h.set_services(ServicePolicy { relay_bytes_per_hour_per_peer: Some(15_000), ..relay.clone() }).unwrap();
    refused(a, &rb, "a is over its own limit");
    send_until_delivered(&b, PAIR, a, ra, PAIR, "b is under its own limit");
    // In total: neither has more.
    h.set_services(ServicePolicy { relay_bytes_per_hour: Some(15_000), ..relay.clone() }).unwrap();
    refused(a, &rb, "a, over the total");
    refused(&b, ra, "b, over the total");
    // None again.
    h.set_services(relay).unwrap();
    send_until_delivered(a, PAIR, &b, &rb, PAIR, "no limit");
    // Turned off: nothing is forwarded, and nothing is counted as refused.
    let before = h.set_services(ServicePolicy::default()).unwrap();
    a.send(PAIR, "off".into()).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let after = h.service_status().unwrap();
    assert_eq!((after.relayed_packets, after.relay_refused), (before.relayed_packets, before.relay_refused));
    assert!(!rb.since(0).iter().any(|e| delivered(e, PAIR, "off")), "{}", rb.shown());
}

/// `max_held_items`: no more are taken, and lowering it erases the newest
/// at once, from the store too. What is left reaches B.
#[test]
fn no_more_is_held_than_the_policy_allows() {
    let Some(addresses) = one_address_or_skip() else { return };
    let dir = scratch("holding-most");
    let away = b_away(&dir, addresses, |c| serve(c, ServicePolicy { max_held_items: 3, ..kept() }));
    away.deposit(1, 3);
    away.deposit_refused(4);
    assert_eq!(held_files(&away.config_h).len(), 3);
    let bytes = away.h.service_status().unwrap().held_bytes;
    let lowered = away.h.set_services(ServicePolicy { max_held_items: 2, ..kept() }).unwrap();
    assert_eq!(lowered.held_items, 2);
    assert!(lowered.held_bytes < bytes);
    assert_eq!(held_files(&away.config_h).len(), 2);
    let (got, ..) = away.b_returns(&away.h);
    assert_eq!(got, [1, 2]);
    assert_eq!(held_files(&away.config_h).len(), 0, "released, and still in the store");
}

/// One peer has at most 256 items held, whatever the total, and that does
/// not keep another peer from having its own.
#[test]
fn one_peer_does_not_fill_the_holder() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("holding-per-peer");
    let (h, _) = serve(config(&dir, "h", Some(ip)), holding());
    let (a, ra) = plain(config(&dir, "a", Some(ip)));
    let (c, rc) = plain(config(&dir, "c", Some(ip)));
    pair_nodes(&h, &a);
    pair_nodes(&h, &c);
    // Five peers of A that are away, and one of C.
    let mut pairs = Vec::new();
    for i in 0..5 {
        let (b, _) = plain(config(&dir, &format!("b{i}"), Some(ip)));
        pairs.push(pair_nodes(&a, &b).0);
        if i == 4 {
            assert_eq!(pair_nodes(&c, &b).0, 2);
        }
    }
    for pair in &pairs {
        choose(&a, &ra, *pair, H);
    }
    choose(&c, &rc, 2, H);
    // 52 for each pair (under the 64 one pair may have): 260 in all, sent a
    // few at a time so that none is lost on the way.
    let mut sent = 0;
    for pair in &pairs {
        for batch in 0..13 {
            for i in 0..4 {
                a.send(*pair, format!("{batch} {i}")).unwrap();
            }
            sent += 4;
            wait_services(&h, &format!("{sent} sent"), |s| s.held_items == sent.min(256));
        }
    }
    std::thread::sleep(Duration::from_millis(500));
    let full = h.service_status().unwrap();
    assert_eq!((sent, full.held_items, full.items_taken), (260, 256, 256), "{full:?}\n{}", ra.shown());
    c.send(2, "another peer's".into()).unwrap();
    wait_services(&h, "the other peer has room", |s| s.held_items == 257);
}

/// A restart keeps what is held only if the policy says so, and then B
/// still gets it. A start that holds nothing, `Node::start` too, erases what
/// an earlier run kept.
#[test]
fn a_restart_keeps_what_the_policy_says() {
    let Some(addresses) = one_address_or_skip() else { return };
    // Kept, and delivered after the restart.
    let dir = scratch("holding-restart");
    let away = b_away(&dir, addresses, |c| serve(c, kept()));
    away.deposit(1, 2);
    assert_eq!(held_files(&away.config_h).len(), 2);
    away.a.stop();
    away.h.stop();
    let (h, _) = serve(away.config_h.clone(), kept());
    let status = h.service_status().unwrap();
    assert_eq!((status.held_items, status.items_taken), (2, 0), "{status:?}");
    let (got, b, _) = away.b_returns(&h);
    assert_eq!(got, [1, 2]);
    drop((h, b));

    // Not kept: nothing was ever in the store.
    let dir = scratch("holding-restart-not");
    let away = b_away(&dir, addresses, |c| serve(c, holding()));
    away.deposit(1, 2);
    assert_eq!(held_files(&away.config_h).len(), 0);
    away.a.stop();
    away.h.stop();
    let (h, _) = serve(away.config_h.clone(), holding());
    assert_eq!(h.service_status().unwrap().held_items, 0);
    let (got, b, _) = away.b_returns(&h);
    assert!(got.is_empty(), "{got:?}");
    drop((h, b));

    // Kept, then a start that does not keep, or holds nothing.
    type Start = fn(NodeConfig) -> (Node, Arc<Recorder>);
    let starts: [(&str, Start); 3] = [
        ("start", plain),
        ("hold without keep", |c| serve(c, holding())),
        ("keep without hold", |c| serve(c, ServicePolicy { hold: false, ..kept() })),
    ];
    for (i, (what, start)) in starts.into_iter().enumerate() {
        let dir = scratch(&format!("holding-restart-off{i}"));
        let away = b_away(&dir, addresses, |c| serve(c, kept()));
        away.deposit(1, 1);
        away.h.stop();
        assert_eq!(held_files(&away.config_h).len(), 1, "{what}");
        let (h, _) = start(away.config_h.clone());
        assert_eq!(held_files(&away.config_h).len(), 0, "{what}");
        let status = h.service_status().unwrap();
        assert_eq!((status.held_items, status.holding_failed), (0, false), "{what}");
    }
}

/// Holding turned off erases what is held before the call returns, from
/// memory and from the store, and nothing more is taken. On again, nothing
/// of it comes back.
#[test]
fn holding_turned_off_erases_what_is_held() {
    let Some(addresses) = one_address_or_skip() else { return };
    for (name, policy, files) in [("memory", holding(), 0), ("store", kept(), 2)] {
        let dir = scratch(&format!("holding-off-{name}"));
        let away = b_away(&dir, addresses, |c| serve(c, policy.clone()));
        away.deposit(1, 2);
        assert_eq!(held_files(&away.config_h).len(), files);
        let off = away.h.set_services(ServicePolicy { hold: false, relay: true, ..policy.clone() }).unwrap();
        assert_eq!((off.held_items, off.held_bytes, off.holding_failed), (0, 0, false), "{name}");
        assert_eq!(held_files(&away.config_h).len(), 0, "{name}");
        assert_eq!(away.h.status().unwrap().held_for_others, 0);
        away.deposit_refused(3);
        away.h.set_services(policy).unwrap();
        away.deposit(4, 4);
        let (got, ..) = away.b_returns(&away.h);
        assert_eq!(got, [4], "{name}");
    }
    // Only the keeping turned off, then on: the items stay, their files
    // follow.
    let dir = scratch("holding-keep-off");
    let away = b_away(&dir, addresses, |c| serve(c, kept()));
    away.deposit(1, 2);
    for (policy, files) in [(holding(), 0), (kept(), 2)] {
        assert_eq!(away.h.set_services(policy).unwrap().held_items, 2);
        assert_eq!(held_files(&away.config_h).len(), files);
    }
}

/// What a peer left to be held goes with the pair.
#[test]
fn removing_a_depositor_erases_its_items() {
    let Some(addresses) = one_address_or_skip() else { return };
    let dir = scratch("holding-remove");
    let away = b_away(&dir, addresses, |c| serve(c, kept()));
    away.deposit(1, 2);
    assert_eq!(held_files(&away.config_h).len(), 2);
    assert_eq!(away.h.remove_pair(A), Ok(true));
    let status = away.h.service_status().unwrap();
    assert_eq!((status.held_items, status.held_bytes, status.holding_failed), (0, 0, false));
    assert_eq!(held_files(&away.config_h).len(), 0);
}

/// An item the store cannot erase: holding fails closed, which the call's
/// result, the status and one `Error` say. The new policy is in force and
/// the node goes on; no item is taken again until a restart, which finds the
/// store in order.
#[test]
fn a_store_that_fails_stops_holding_and_not_the_node() {
    let Some(addresses) = one_address_or_skip() else { return };
    let dir = scratch("holding-fault");
    let away = b_away(&dir, addresses, |c| serve(c, kept()));
    away.deposit(1, 1);
    // A directory with something in it, in the item's place.
    let file = held_files(&away.config_h).pop().unwrap();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(file.join("x"), b"x").unwrap();

    let failed = away.h.set_services(ServicePolicy::default()).unwrap();
    assert!(failed.holding_failed);
    assert_eq!((failed.held_items, failed.policy), (0, ServicePolicy::default()));
    let again = away.h.set_services(ServicePolicy { relay: true, ..kept() }).unwrap();
    assert!(again.holding_failed && again.policy.relay);
    away.deposit_refused(2);
    assert!(away.h.service_status().unwrap().holding_failed);
    // The node goes on: a line of A's to it, and one of its own.
    send_until_delivered(&away.a, H, &away.h, &away.rh, A, "to the holder");
    send_until_delivered(&away.h, A, &away.a, &away.ra, H, "from the holder");
    let errors = fenced(&away.h, &away.rh).into_iter().filter(|e| matches!(e, NodeEvent::Error { .. })).count();
    assert_eq!(errors, 1, "{}", away.rh.shown());

    away.h.stop();
    std::fs::remove_dir_all(&file).unwrap();
    let (h, _) = serve(away.config_h.clone(), kept());
    assert!(!h.service_status().unwrap().holding_failed);
}

/// An item that cannot be erased keeps the pair of the one who left it in
/// the store: `remove_pair` says `false`, no later pairing gets that handle,
/// and the next start has the pair and can remove it. Whose item cannot be
/// read is not known, so no pair is added at all until it is erased.
#[test]
fn a_depositor_whose_item_cannot_be_erased_keeps_its_handle() {
    let Some(addresses) = one_address_or_skip() else { return };
    let dir = scratch("holding-remove-fault");
    let away = b_away(&dir, addresses, |c| serve(c, kept()));
    away.deposit(1, 1);
    // A's is the highest handle now.
    assert_eq!(away.h.remove_pair(2), Ok(true));
    let file = held_files(&away.config_h).pop().unwrap();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(file.join("x"), b"x").unwrap();
    assert_eq!(away.h.remove_pair(A), Ok(false));
    assert!(away.h.status().unwrap().peers.is_empty());
    let (c, _) = plain(config(&dir, "c", Some(addresses[1])));
    let offer = away.h.pairing_start().unwrap();
    let answer = c.pairing_respond_text(offer.text).unwrap().answer.unwrap();
    let refused = away.h.pairing_complete_text(answer.text);
    assert!(matches!(refused, Err(NodeError::Pairing { .. })), "{refused:?}");
    assert!(away.h.status().unwrap().peers.is_empty());
    std::fs::remove_dir_all(&file).unwrap();
    assert_eq!(pair_nodes(&away.h, &c), (2, 2), "A's handle, 1, is not free");

    away.h.stop();
    let (h, _) = serve(away.config_h.clone(), kept());
    assert_eq!(h.status().unwrap().peers.iter().map(|p| p.peer).collect::<Vec<_>>(), [A, 2]);
    assert_eq!(h.remove_pair(A), Ok(true));
}

/// A pair made while the holder served nothing never registers with it,
/// also once it serves; one made after does. A holder that is started again
/// with `Node::start` serves neither, though the second pair goes on asking
/// and is counted as registered.
#[test]
fn a_pair_made_with_the_flags_off_never_registers() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("holding-flags");
    let config_h = config(&dir, "h", Some(ip));
    let (h, rh) = plain(config_h.clone());
    let (a, ra) = plain(config(&dir, "a", Some(ip)));
    let (b, _) = plain(config(&dir, "b", Some(ip)));
    let (_, h_at_a) = pair_nodes(&h, &a);
    let (b_at_a, _) = pair_nodes(&a, &b);
    b.stop();
    h.set_services(ServicePolicy { relay: true, ..holding() }).unwrap();
    // A session with H, in which a Register would go at once.
    send_until_delivered(&a, h_at_a, &h, &rh, A, "a session");
    assert_eq!(a.set_holders(b_at_a, vec![h_at_a]), Ok(true));
    a.send(b_at_a, "has nowhere to go".into()).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let old = peer_status(&a.status().unwrap(), b_at_a);
    assert_eq!((old.holders, old.usable_holders), (vec![h_at_a], vec![]));
    let status = h.service_status().unwrap();
    assert_eq!((status.registered_peers, status.items_taken), (0, 0), "{status:?}");

    // A pairs with H again: the new pair has the flags.
    let (a_again, h_again) = pair_nodes(&h, &a);
    choose(&a, &ra, b_at_a, h_again);
    wait_services(&h, "the new pair registers", |s| s.registered_peers == 1);
    // The line that had nowhere to go, if it still waited in A's outbox, goes
    // now too.
    a.send(b_at_a, "is kept".into()).unwrap();
    wait_services(&h, "and is served", |s| s.held_items == old.waiting + 1);

    h.stop();
    let (h, rh) = plain(config_h);
    // A session with this run of H, and A's Register in it.
    send_until_delivered(&h, a_again, &a, &ra, h_again, "a new session");
    send_until_delivered(&a, h_again, &h, &rh, a_again, "both ways");
    wait_services(&h, "the Register is accepted", |s| s.registered_peers == 1);
    a.send(b_at_a, "is lost".into()).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let status = h.service_status().unwrap();
    assert_eq!((status.registered_peers, status.held_items, status.items_taken), (1, 0, 0), "{status:?}");
}

/// The suspension of a holder whose timer counts it: sessions, registrations
/// and held items stay until their own time has passed, by that timer. A
/// change of the date does nothing. Held items end after 7 days.
#[test]
fn a_counted_suspension_ends_only_what_its_time_ended() {
    let Some(addresses @ [ip, ..]) = one_address_or_skip() else { return };
    let dir = scratch("holding-slept");
    let clocks = Clocks::new();
    let away = b_away(&dir, addresses, |mut c| {
        c.bind_address = None;
        let recorder = Recorder::new();
        (clocks.start(c, kept(), recorder.clone(), true, move |_| Some(ip)), recorder)
    });
    let (h, rh) = (&away.h, &away.rh);
    away.deposit(1, 1);
    let before = peer_status(&h.status().unwrap(), A);
    assert!(before.session);

    // Ten seconds asleep, then the date a day ahead: all stays, and the
    // next line goes in the same session.
    let mark = rh.mark();
    clocks.slept.store(10, Ordering::SeqCst);
    clocks.date.store(DAY, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300));
    let status = h.service_status().unwrap();
    assert_eq!((status.registered_peers, status.held_items), (1, 1), "{status:?}");
    send_until_delivered(h, A, &away.a, &away.ra, H, "after ten seconds");
    let after = peer_status(&h.status().unwrap(), A);
    assert_eq!((after.session, after.sessions, after.handshakes), (true, before.sessions, before.handshakes));
    let ended = |e: &NodeEvent| matches!(e, NodeEvent::Resumed | NodeEvent::SessionEnded { .. });
    assert!(!rh.since(mark).iter().any(ended), "{:#?}", rh.since(mark));

    // Past the life of a registration, not of a session or an item.
    clocks.slept.fetch_add(121, Ordering::SeqCst);
    let status = h.service_status().unwrap();
    assert_eq!((status.registered_peers, status.held_items), (0, 1), "{status:?}");
    assert!(peer_status(&h.status().unwrap(), A).session);

    // Past the life of a session: said as such, and not as `Resumed`.
    clocks.slept.fetch_add(6 * DAY, Ordering::SeqCst);
    assert!(rh.wait_from(mark, WAIT, |e| *e == NodeEvent::SessionEnded { peer: A }).is_some(), "{}", rh.shown());
    assert_eq!(h.service_status().unwrap().held_items, 1);
    assert_eq!(held_files(&away.config_h).len(), 1);
    // Past the 7 days of an item.
    clocks.slept.fetch_add(DAY, Ordering::SeqCst);
    assert_eq!(h.service_status().unwrap().held_items, 0);
    assert_eq!(held_files(&away.config_h).len(), 0);
    assert!(!fenced(h, rh).contains(&NodeEvent::Resumed), "{}", rh.shown());
}

/// The length of each of the two packets that carry a message 1.
const MESSAGE_1_PART: usize = 840;

/// A, on a timer that counts suspended time, in a session with H, whose
/// address a plain socket then takes; and the pair of A with B, registered
/// at H if `registered`. Two hours have passed when this returns, asleep or
/// (`awake`) with A's process held up, and its driver, which waits for
/// packets up to 100 ms at a time, has most likely not looked at a clock
/// since. That is not certain: the tests check what is seen after the jump,
/// not which `tick` handled it.
fn a_wakes(name: &str, awake: bool, registered: bool) -> Option<(Node, Arc<Recorder>, UdpSocket)> {
    let ip = lan_or_skip()?;
    let dir = scratch(&format!("{name}-{awake}"));
    let (clocks, ra) = (Clocks::new(), Recorder::new());
    let (h, rh) = serve(config(&dir, "h", Some(ip)), ServicePolicy { relay: true, ..holding() });
    let a = clocks.start(config(&dir, "a", None), ServicePolicy::default(), ra.clone(), true, move |_| Some(ip));
    let (b, _) = plain(config(&dir, "b", Some(ip)));
    assert_eq!(pair_nodes(&h, &a), (A, H));
    assert_eq!(pair_nodes(&a, &b), (PAIR, 1));
    b.stop();
    send_until_delivered(&a, H, &h, &rh, A, "a session");
    if registered {
        choose(&a, &ra, PAIR, H);
        wait_services(&h, "A registers", |s| s.registered_peers == 1);
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(peer_status(&a.status().unwrap(), H).session, "{}", ra.shown());
    let address = h.status().unwrap().bound.unwrap();
    h.stop();
    let socket = UdpSocket::bind(&address).unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
    until_quiet(&socket, "H's address");
    if awake { &clocks.awake } else { &clocks.slept }.store(2 * 3600, Ordering::SeqCst);
    Some((a, ra, socket))
}

/// The sizes of what arrives at `socket` until it is quiet for its read
/// timeout, within [`WAIT`]. Any other error fails the test.
fn sizes_until_quiet(socket: &UdpSocket) -> Vec<usize> {
    let (deadline, mut sizes) = (Instant::now() + WAIT, Vec::new());
    loop {
        assert!(Instant::now() < deadline, "never quiet: {sizes:?}");
        match socket.recv_from(&mut [0; 2048]) {
            Ok((size, _)) => sizes.push(size),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return sizes,
            Err(e) => panic!("{e}"),
        }
    }
}

/// Something of the size of a message 1's parts arrives at `socket`, and
/// nothing of another size: so no Register, which is shorter, of the session
/// that ended while A slept (spec 02, "When a session ends", check 18).
fn only_the_size_of_message_1(socket: &UdpSocket, ra: &Recorder) {
    let sizes = sizes_until_quiet(socket);
    assert!(!sizes.is_empty() && sizes.iter().all(|s| *s == MESSAGE_1_PART), "{sizes:?}\n{}", ra.shown());
}

/// The application's first call on waking is one that sends by the
/// endpoint's own last reading: a Register for a holder chosen now.
#[test]
fn holders_chosen_on_waking_are_not_told_in_a_session_that_has_ended() {
    for awake in [false, true] {
        let Some((a, ra, socket)) = a_wakes("wake-set-holders", awake, false) else { return };
        assert_eq!(a.set_holders(PAIR, vec![H]), Ok(true));
        only_the_size_of_message_1(&socket, &ra);
    }
}

/// The same with the withdrawal of a tag, for a pair removed.
#[test]
fn a_pair_removed_on_waking_is_not_withdrawn_in_a_session_that_has_ended() {
    for awake in [false, true] {
        let Some((a, ra, socket)) = a_wakes("wake-remove-pair", awake, true) else { return };
        assert_eq!(a.remove_pair(PAIR), Ok(true));
        only_the_size_of_message_1(&socket, &ra);
    }
}

/// The status asked for on waking is that of now: no session, and no holder
/// whose Register has lapsed.
#[test]
fn a_status_on_waking_shows_no_session_that_has_ended() {
    for awake in [false, true] {
        let Some((a, ra, _socket)) = a_wakes("wake-status", awake, true) else { return };
        let status = a.status().unwrap();
        assert!(!peer_status(&status, H).session, "{}", ra.shown());
        assert_eq!(peer_status(&status, PAIR).usable_holders, Vec::<u64>::new(), "{}", ra.shown());
    }
}

/// A route probe that holds the driver up while `hold` is set.
#[derive(Clone, Default)]
struct Gate {
    hold: Arc<AtomicBool>,
    held: Arc<AtomicBool>,
}

impl Gate {
    /// Gives up, and stays open, after twice [`WAIT`]: a test that failed
    /// with the gate closed must still be able to stop its node.
    fn pass(&self) {
        let deadline = Instant::now() + 2 * WAIT;
        while self.hold.load(Ordering::SeqCst) {
            if Instant::now() > deadline {
                self.open();
            }
            self.held.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Returns once the driver of `node` is held up.
    fn close(&self, node: &Node) {
        self.hold.store(true, Ordering::SeqCst);
        node.network_changed();
        let deadline = Instant::now() + WAIT;
        while !self.held.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the driver never asked for the route");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn open(&self) {
        self.hold.store(false, Ordering::SeqCst);
    }
}

/// H, with one item of A's for B kept in the store, on `clocks`, following
/// the route that `route` gives behind `gate`.
fn holder_behind(gate: &Gate, clocks: &Arc<Clocks>, dir: &Path, addresses: [Ipv4Addr; 3], route: Arc<AtomicBool>) -> Away {
    let gate = gate.clone();
    let away = b_away(dir, addresses, |mut c| {
        c.bind_address = None;
        (c.initiation_timeout_ms, c.gate_wait_ms) = (120_000, 120_000);
        let recorder = Recorder::new();
        let probe = move |_| {
            gate.pass();
            route.load(Ordering::SeqCst).then_some(addresses[0])
        };
        (clocks.start(c, kept(), recorder.clone(), true, probe), recorder)
    });
    away.deposit(1, 1);
    away
}

/// From now on the next write of the item's record takes `seconds`.
fn slow_write(clocks: &Clocks, away: &Away, seconds: u64) {
    let file = held_files(&away.config_h).pop().unwrap();
    let now = std::fs::read(&file).unwrap();
    *clocks.slow_write.lock().unwrap() = Some((file, now, seconds));
}

/// What falls due while the work before a command takes long once (the hourly
/// write) is not in the answer: here the item's 7 days end during that write.
/// The driver is held up while the clock moves, and the command has most
/// likely been queued when it goes on; which `tick` handled it is not shown.
/// A second long write in a row would not be covered.
#[test]
fn what_is_held_is_answered_as_of_the_end_of_a_long_write() {
    let Some(addresses) = one_address_or_skip() else { return };
    let dir = scratch("holding-long-write");
    let (gate, clocks) = (Gate::default(), Clocks::new());
    let away = holder_behind(&gate, &clocks, &dir, addresses, Arc::new(AtomicBool::new(true)));
    slow_write(&clocks, &away, 120);
    gate.close(&away.h);
    clocks.awake.store(7 * DAY - 60, Ordering::SeqCst);
    let status = std::thread::scope(|scope| {
        let asked = scope.spawn(|| away.h.service_status().unwrap());
        std::thread::sleep(Duration::from_millis(300));
        gate.open();
        asked.join().unwrap()
    });
    assert!(clocks.slow_write.lock().unwrap().is_none(), "nothing was written");
    assert_eq!(status.held_items, 0, "{status:?}");
}

/// The same before the bearers change: H, which has begun a handshake with
/// B, loses its route. One resend is due before the write and one falls due
/// during it, while the socket is still there: both go. One long write, as
/// above.
#[test]
fn what_falls_due_in_a_long_write_is_sent_before_the_route_is_lost() {
    let Some(addresses) = one_address_or_skip() else { return };
    let dir = scratch("holding-long-write-route");
    let (gate, clocks, route) = (Gate::default(), Clocks::new(), Arc::new(AtomicBool::new(true)));
    let away = holder_behind(&gate, &clocks, &dir, addresses, route.clone());
    // A, too, would send to B's address.
    away.a.stop();
    let port: u16 = std::fs::read_to_string(&away.config_b.port_file).unwrap().trim().parse().unwrap();
    let socket = UdpSocket::bind((addresses[2], port)).unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
    until_quiet(&socket, "B's address");
    // An hourly write now, so that the next is an hour from here.
    slow_write(&clocks, &away, 0);
    clocks.awake.store(3600, Ordering::SeqCst);
    let deadline = Instant::now() + WAIT;
    while clocks.slow_write.lock().unwrap().is_some() {
        assert!(Instant::now() < deadline, "the hourly write never came");
        std::thread::sleep(Duration::from_millis(5));
    }
    clocks.awake.fetch_add(3590, Ordering::SeqCst);
    away.h.send(2, "begins a handshake".into()).unwrap();
    assert_eq!(sizes_until_quiet(&socket), [MESSAGE_1_PART; 2], "{}", away.rh.shown());

    slow_write(&clocks, &away, 40);
    gate.close(&away.h);
    route.store(false, Ordering::SeqCst);
    clocks.awake.fetch_add(12, Ordering::SeqCst);
    gate.open();
    assert!(away.rh.wait(WAIT, |e| *e == NodeEvent::NoRoute).is_some(), "{}", away.rh.shown());
    assert!(clocks.slow_write.lock().unwrap().is_none(), "nothing was written");
    assert_eq!(sizes_until_quiet(&socket), [MESSAGE_1_PART; 4], "{}", away.rh.shown());
}

/// What falls due while time passes, awake, before a command is not in the
/// answer: here an item's 7 days. Which `tick` handled it is not shown.
#[test]
fn what_is_held_is_answered_as_of_the_command() {
    let Some(addresses @ [ip, ..]) = one_address_or_skip() else { return };
    type Ask = fn(&Node) -> ServiceStatus;
    let asks: [(&str, Ask); 2] =
        [("set", |h| h.set_services(kept()).unwrap()), ("status", |h| h.service_status().unwrap())];
    for (name, ask) in asks {
        let dir = scratch(&format!("holding-held-up-{name}"));
        let clocks = Clocks::new();
        let away = b_away(&dir, addresses, |mut c| {
            c.bind_address = None;
            let recorder = Recorder::new();
            (clocks.start(c, kept(), recorder.clone(), true, move |_| Some(ip)), recorder)
        });
        away.deposit(1, 1);
        clocks.awake.store(7 * DAY, Ordering::SeqCst);
        let status = ask(&away.h);
        assert_eq!((status.held_items, status.registered_peers), (0, 0), "{name}: {status:?}");
        assert_eq!(held_files(&away.config_h).len(), 0, "{name}");
    }
}

/// The same holder on a timer that does not count suspended time: a date
/// that ran ahead discards everything, as before.
#[test]
fn an_uncounted_suspension_discards_everything() {
    let Some(addresses @ [ip, ..]) = one_address_or_skip() else { return };
    let dir = scratch("holding-resumed");
    let clocks = Clocks::new();
    let away = b_away(&dir, addresses, |mut c| {
        c.bind_address = None;
        let recorder = Recorder::new();
        (clocks.start(c, kept(), recorder.clone(), false, move |_| Some(ip)), recorder)
    });
    away.deposit(1, 1);
    clocks.date.store(10, Ordering::SeqCst);
    assert!(away.rh.wait(WAIT, |e| *e == NodeEvent::Resumed).is_some(), "{}", away.rh.shown());
    assert!(away.rh.wait(WAIT, |e| *e == NodeEvent::SessionEnded { peer: A }).is_some(), "{}", away.rh.shown());
    let status = away.h.service_status().unwrap();
    assert_eq!((status.held_items, status.registered_peers), (0, 0), "{status:?}");
    assert_eq!(held_files(&away.config_h).len(), 0);
}

/// The endpoint is told of the suspension before the timers run on the new
/// reading: a path challenge whose time passed while the device slept is
/// not sent on waking (spec 04, "Running an attempt"). A moves to another
/// address, which starts a validation toward B, whose address a plain
/// socket has taken: it sees the challenges due at 0 s and at 3 s, and not
/// the one due at 1 s, during the sleep.
#[test]
fn a_challenge_whose_time_passed_asleep_is_not_sent() {
    let Some([here, there, _]) = split_or_skip() else { return };
    for (sleeps, expected) in [(false, 3), (true, 2)] {
        let dir = scratch(&format!("challenge-{sleeps}"));
        let (clocks, ra) = (Clocks::new(), Recorder::new());
        let route = Arc::new(std::sync::Mutex::new(here));
        let probe = {
            let route = route.clone();
            move |_| Some(*route.lock().unwrap())
        };
        let a = clocks.start(config(&dir, "a", None), ServicePolicy::default(), ra.clone(), true, probe);
        let (b, rb) = plain(config(&dir, "b", Some(here)));
        let (b_at_a, a_at_b) = pair_nodes(&a, &b);
        send_until_delivered(&a, b_at_a, &b, &rb, a_at_b, "a session");
        assert!(wait_status(&a, WAIT, |s| peer_status(s, b_at_a).session).is_some(), "{}", ra.shown());
        let b_address = b.status().unwrap().bound.unwrap();
        b.stop();
        let socket = UdpSocket::bind(&b_address).unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        until_quiet(&socket, "B's address before the move");

        *route.lock().unwrap() = there;
        a.network_changed();
        // Those that come from the new address, for longer than the last
        // is due.
        let from_there = |wait: Duration| {
            let (end, mut packets) = (Instant::now() + wait, 0);
            while Instant::now() < end {
                if let Ok((_, source)) = socket.recv_from(&mut [0; 2048])
                    && source.ip() == there
                {
                    packets += 1;
                }
            }
            packets
        };
        let mut packets = from_there(Duration::from_millis(500));
        assert_eq!(packets, 1, "the first challenge:\n{}", ra.shown());
        if sleeps {
            clocks.slept.store(1, Ordering::SeqCst);
        }
        packets += from_there(Duration::from_millis(3_500));
        assert_eq!(packets, expected, "asleep: {sleeps}\n{}", ra.shown());
    }
}
