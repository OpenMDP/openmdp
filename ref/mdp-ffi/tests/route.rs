//! Following the route, beyond `network.rs`: the port kept after a move,
//! `network_changed` acting at once, a move to another address of this
//! machine, and a packet flood that must not starve the commands (QA pass
//! 1, O10, O11; kills M28, M40, M42, and M30 where the machine has a second
//! address that reaches the first, `QA_SECOND_IPV4`).

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use mdp_ffi::{Node, NodeEvent};

/// After a move the port bound is kept in the port file (kills M28).
#[test]
fn the_port_is_kept_after_a_move() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("keepport");
    let route: Arc<Mutex<Option<Ipv4Addr>>> = Arc::new(Mutex::new(Some(ip)));
    let probe = {
        let route = route.clone();
        Box::new(move |_target| *route.lock().unwrap())
    };
    let ra = Recorder::new();
    let config_a = config(&dir, "a", None);
    let a = Node::start_with_route_probe(config_a.clone(), ra.clone(), probe).unwrap();
    let bound = a.status().unwrap().bound.unwrap();
    *route.lock().unwrap() = None;
    a.network_changed();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::NoRoute).is_some());
    std::fs::remove_file(&config_a.port_file).unwrap();
    *route.lock().unwrap() = Some(ip);
    a.network_changed();
    assert!(ra.wait(WAIT, |e| *e == NodeEvent::Rebound { addr: bound.clone() }).is_some(), "{}", ra.shown());
    let kept = std::fs::read_to_string(&config_a.port_file).ok();
    assert_eq!(kept.as_deref(), bound.rsplit(':').next());
    drop(a);
}

/// A flood of packets that open nothing does not starve the commands: the
/// driver goes back to its timers and commands after 64 packets (kills
/// M40).
#[test]
fn a_flood_does_not_starve_the_commands() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("flood");
    let node = Node::start(config(&dir, "a", Some(ip)), Recorder::new()).unwrap();
    let target = node.status().unwrap().bound.unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flooders: Vec<_> = (0..2)
        .map(|_| {
            let (stop, target) = (stop.clone(), target.clone());
            std::thread::spawn(move || {
                let socket = std::net::UdpSocket::bind((ip, 0)).unwrap();
                let junk = [0x5au8; 64];
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = socket.send_to(&junk, &target);
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    let mut slowest = Duration::ZERO;
    let mut error = None;
    for _ in 0..10 {
        let asked = std::time::Instant::now();
        if let Err(e) = node.status() {
            error = Some(e);
            break;
        }
        slowest = slowest.max(asked.elapsed());
    }
    // The flood ends before any assertion can unwind (dropping the node
    // would then wait for a driver still flooded).
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for f in flooders {
        f.join().unwrap();
    }
    assert!(error.is_none(), "status failed under flood: {error:?}");
    assert!(slowest < Duration::from_secs(1), "status took {slowest:?} under a flood");
    drop(node);
}

/// `network_changed` checks the route at once, not at the next 2-second
/// check (kills M42 unless every periodic check falls in the 500 ms
/// windows, about 1 run in 4000).
#[test]
fn network_changed_checks_at_once() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("hint");
    let route: Arc<Mutex<Option<Ipv4Addr>>> = Arc::new(Mutex::new(Some(ip)));
    let probe = {
        let route = route.clone();
        Box::new(move |_target| *route.lock().unwrap())
    };
    let ra = Recorder::new();
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), probe).unwrap();
    let soon = Duration::from_millis(500);
    for _ in 0..3 {
        let mark = ra.mark();
        *route.lock().unwrap() = None;
        a.network_changed();
        assert!(ra.wait_from(mark, soon, |e| *e == NodeEvent::NoRoute).is_some(), "{}", ra.shown());
        let mark = ra.mark();
        *route.lock().unwrap() = Some(ip);
        a.network_changed();
        assert!(ra.wait_from(mark, soon, |e| matches!(e, NodeEvent::Rebound { .. })).is_some(), "{}", ra.shown());
    }
    drop(a);
}

/// The node moves to another address of this machine: the peer is told
/// by a validation (old address reported before the new one), and the
/// peer's next line reaches the new address (kills M30, most runs).
#[test]
fn a_move_to_another_address_tells_the_peer() {
    let Some(ip1) = lan_or_skip() else { return };
    let Some(ip2) = second_address(ip1) else {
        eprintln!("skipped: no second IPv4 address");
        return;
    };
    let dir = scratch("move");
    let route = Arc::new(Mutex::new(ip1));
    let probe = {
        let route = route.clone();
        Box::new(move |_t: SocketAddrV4| Some(*route.lock().unwrap()))
    };
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start_with_route_probe(config(&dir, "a", None), ra.clone(), probe).unwrap();
    let b = Node::start(config(&dir, "b", Some(ip1)), rb.clone()).unwrap();
    let (b_at_a, a_at_b) = pair_nodes(&a, &b);
    a.send(b_at_a, "before".into()).unwrap();
    assert!(rb.wait(WAIT, |e| delivered(e, a_at_b, "before")).is_some());
    // Move at once, before a periodic check reports the address A has
    // had since its session began.
    *route.lock().unwrap() = ip2;
    a.network_changed();
    let Some(NodeEvent::Rebound { addr }) = ra.wait(WAIT, |e| matches!(e, NodeEvent::Rebound { .. })) else { panic!("{}", ra.shown()) };
    assert!(addr.starts_with(&format!("{ip2}:")));
    std::thread::sleep(Duration::from_secs(1));
    let told = rb.wait(Duration::from_secs(5), |e| matches!(e, NodeEvent::Validated { peer, addr: v } if *peer == a_at_b && *v == addr));
    if told.is_none() {
        // Control, as ref/mdp/tests/demo.rs does: a line from the new
        // address arrives only if this machine carries packets between
        // the two addresses for this process.
        a.send(b_at_a, "control".into()).unwrap();
        if rb.wait(Duration::from_secs(5), |e| delivered(e, a_at_b, "control")).is_none() {
            eprintln!("skipped: no packet from {ip2} reached the peer (a firewall?)\na:\n{}\nb:\n{}", ra.shown(), rb.shown());
            return;
        }
        panic!("the peer was not told of the move:\na:\n{}\nb:\n{}", ra.shown(), rb.shown());
    }
    b.send(a_at_b, "after the move".into()).unwrap();
    assert!(ra.wait(WAIT, |e| delivered(e, b_at_a, "after the move")).is_some(), "a:\n{}\nb:\n{}", ra.shown(), rb.shown());
    // Each line once, over each receiver's whole run up to a fence (review
    // confirmation 8).
    assert_eq!(copies(&fenced(&b, &rb), a_at_b, "before"), 1, "{}", rb.shown());
    assert_eq!(copies(&fenced(&a, &ra), b_at_a, "after the move"), 1, "{}", ra.shown());
    drop((a, b));
}

fn second_address(first: Ipv4Addr) -> Option<Ipv4Addr> {
    // Another address of this machine on the same network, given by the
    // environment (QA_SECOND_IPV4), else none.
    let ip: Ipv4Addr = std::env::var("QA_SECOND_IPV4").ok()?.parse().ok()?;
    (ip != first).then_some(ip)
}
