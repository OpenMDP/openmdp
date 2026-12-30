//! The layer over real MDP endpoints, in one process and with no sockets:
//! the test carries every packet, and loses some by a fixed seed.

#[path = "../../mdp/tests/common/mod.rs"]
mod common;
mod sim;

use std::time::Duration;

use common::{Net, options, sec};
use mdp::endpoint::Event as Below;
use mdp::pairing::{CAP_WILL_HOLD, CAP_WILL_RELAY, Ceremony};
use mdp::rendezvous::Services;
use mdp_messages::{Ending, Event, FileStorage, Message, Messages, Options, Outcome, PeerId, State};
use sim::{APP, Rng};

const PA: PeerId = PeerId(0);
const PB: PeerId = PeerId(1);

struct World {
    net: Net,
    dirs: Vec<std::path::PathBuf>,
    layers: Vec<Option<Messages<FileStorage>>>,
    taken: Vec<Vec<Message>>,
    away: Vec<bool>,
    /// Two nodes no packet passes between.
    apart: Option<(usize, usize)>,
    /// A node behind a router that lets in only packets from an address the
    /// node has sent to, and those addresses.
    router: Option<(usize, std::collections::HashSet<mdp::address::Address>)>,
    rng: Rng,
    loss: u64,
    now: Duration,
    packets: usize,
}

fn open(dir: &std::path::Path, now: Duration) -> Messages<FileStorage> {
    Messages::start(FileStorage::open(dir).unwrap(), Options::new(APP), now).unwrap()
}

impl World {
    fn new(name: &str, net: Net) -> Self {
        let n = net.nodes.len();
        let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("endpoints-{name}"));
        let _ = std::fs::remove_dir_all(&root);
        let dirs: Vec<_> = (0..n).map(|i| root.join(i.to_string())).collect();
        let now = sec(1);
        Self {
            net,
            layers: dirs.iter().map(|d| Some(open(d, now))).collect(),
            dirs,
            taken: vec![Vec::new(); n],
            away: vec![false; n],
            apart: None,
            router: None,
            rng: Rng::new(5),
            loss: 0,
            now,
            packets: 0,
        }
    }

    fn layer(&mut self, i: usize) -> &mut Messages<FileStorage> {
        self.layers[i].as_mut().unwrap()
    }

    /// What the crate documentation asks of a driver, for node `i`.
    fn drive(&mut self, i: usize) {
        let (node, now) = (&mut self.net.nodes[i], self.now);
        let layer = self.layers[i].as_mut().unwrap();
        loop {
            node.collect();
            while let Some(event) = node.ep.poll_event() {
                match event {
                    Below::Data { peer, data } => assert!(layer.receive(peer, &data, now)),
                    Below::Validated { .. } => {}
                    Below::Stopped { peer } => panic!("pair {peer} stopped"),
                }
            }
            layer.poll(&mut node.ep, now);
            while let Some(event) = layer.poll_event() {
                if let Event::Message(message) = event {
                    assert!(!self.taken[i].iter().any(|m| m.id == message.id), "offered after it was taken");
                    assert!(layer.accept(message.peer, &message.id).unwrap());
                    self.taken[i].push(message);
                }
            }
            layer.poll(&mut node.ep, now);
            node.collect();
            match node.ep.poll_event() {
                None => break,
                Some(Below::Data { peer, data }) => assert!(layer.receive(peer, &data, now)),
                Some(_) => {}
            }
        }
    }

    /// Runs for `time`: packets arrive 10 ms after they leave.
    fn run(&mut self, time: Duration) {
        let until = self.now + time;
        let n = self.net.nodes.len();
        while self.now < until {
            for i in (0..n).filter(|i| !self.away[*i]).collect::<Vec<_>>() {
                self.drive(i);
            }
            let mut moving = Vec::new();
            for from in 0..n {
                let source = self.net.nodes[from].at;
                for packet in self.net.nodes[from].out() {
                    self.packets += 1;
                    let to = self.net.nodes.iter().position(|x| x.at == packet.to);
                    if let Some((node, sent_to)) = &mut self.router
                        && *node == from
                    {
                        sent_to.insert(packet.to);
                    }
                    let shut = |to: usize| self.router.as_ref().is_some_and(|(node, sent_to)| *node == to && !sent_to.contains(&source));
                    let apart = |to: usize| self.apart.is_some_and(|(a, b)| (from, to) == (a, b) || (from, to) == (b, a));
                    if let Some(to) = to.filter(|to| !self.away[*to] && !self.away[from] && !apart(*to) && !shut(*to))
                        && !self.rng.percent(self.loss)
                    {
                        moving.push((to, source, packet.packet));
                    }
                }
            }
            let step = Duration::from_millis(10);
            if moving.is_empty() {
                let timers = (0..n).filter(|i| !self.away[*i]).flat_map(|i| {
                    [self.net.nodes[i].ep.next_timer(), self.layers[i].as_ref().unwrap().next_timer()]
                });
                let next = timers.flatten().min().unwrap_or(until);
                self.now = next.clamp(self.now + step, until.max(self.now + step));
                continue;
            }
            self.now += step;
            for (to, source, packet) in moving {
                self.net.nodes[to].recv(&packet, Some(source), self.now);
                self.drive(to);
            }
        }
    }

    /// The program at node `i` ends and starts again from its files.
    fn restart(&mut self, i: usize) {
        self.layers[i] = None;
        self.net.nodes[i].restart(self.now);
        self.layers[i] = Some(open(&self.dirs[i], self.now));
    }

    fn accepted(&mut self, i: usize, peer: PeerId, id: &mdp_messages::MessageId) -> bool {
        self.layer(i).state(peer, id) == Some(State::Ended(Ending::Receipt(Outcome::Accepted)))
    }
}

/// Two ends of version 2, `a` knowing `b`'s address.
fn duo() -> Net {
    let mut net = Net::new(2);
    let at = mdp::address::LocalAddress::established_locally(net.nodes[1].at);
    let hint = mdp::address::encode_hints(&[at], &mdp::address::LocalNetwork::new());
    let mut offer = Ceremony::start(0, b"").unwrap();
    let (rb, answer) = Ceremony::respond(offer.payload().unwrap(), 0, &hint).unwrap();
    let ra = offer.complete(answer.payload()).unwrap();
    net.nodes[0].ep.add_pair(PB, ra, common::t(0)).unwrap();
    net.nodes[1].ep.add_pair(PA, rb, common::t(0)).unwrap();
    net
}

#[test]
fn long_replies_both_ways_and_restarts() {
    for loss in [0, 20] {
        let mut world = World::new(&format!("duo-{loss}"), duo());
        world.loss = loss;
        // Check 12: more than 32 parts, and no session yet.
        let long = world.rng.bytes(120_000);
        let id = world.layer(0).send(PB, APP, &long).unwrap();
        world.run(Duration::from_millis(if loss == 0 { 80 } else { 3000 }));
        let short = world.layer(1).send(PA, APP, "Grüße, 你好".as_bytes()).unwrap();
        // Each end restarts with messages under way.
        world.restart(1);
        world.run(Duration::from_secs(1));
        world.restart(0);
        world.run(Duration::from_secs(3 * 3600));
        assert!(world.accepted(0, PB, &id), "loss {loss}");
        assert!(world.accepted(1, PA, &short), "loss {loss}");
        assert_eq!(world.taken[1].len(), 1);
        assert!(world.taken[1][0].data == long);
        assert_eq!(world.taken[0].len(), 1);
        assert_eq!(world.taken[0][0].data, "Grüße, 你好".as_bytes());
        // Idle now: nothing is due and nothing is sent.
        let packets = world.packets;
        world.run(Duration::from_secs(3 * 3600));
        assert_eq!(world.packets, packets);
        assert_eq!(world.layer(0).next_timer(), None);
    }
}

/// Check 4 with a real session: nothing ends it but its hour.
#[test]
fn a_peer_that_is_gone() {
    let mut world = World::new("gone", duo());
    let id = world.layer(0).send(PB, APP, b"first").unwrap();
    world.run(Duration::from_secs(20));
    assert!(world.accepted(0, PB, &id));
    world.away[1] = true;
    for i in 0..64 {
        world.layer(0).send(PB, APP, &[i; 3000]).unwrap();
    }
    world.run(Duration::from_secs(3500));
    assert!(world.net.nodes[0].pair(PB).has_session());
    assert!((32..=52).contains(&world.net.nodes[0].ep.run(PB).unwrap()));
    // The hour ends, and the peer comes back later.
    world.run(Duration::from_secs(1800));
    assert!(!world.net.nodes[0].pair(PB).has_session());
    assert!(world.net.nodes[0].pair(PB).can_seal_data());
    world.away[1] = false;
    // After an outage longer than a session, specs 02 and 04 can leave both
    // ends silent (spec 08, "What can wait"). The peer's own message ends it.
    world.layer(1).send(PA, APP, b"back").unwrap();
    world.run(Duration::from_secs(12 * 3600));
    assert!(world.layer(0).unfinished(PB).is_empty());
    assert_eq!(world.taken[1].len(), 65);
}

/// Check 6: node 0 holds for 1 and 2, which cannot reach each other.
#[test]
fn through_a_real_holder() {
    let mut net = Net::with_options(3, options());
    net.nodes[0].ep.set_services(Services { rendezvous: true, hold: true, ..Services::default() }).unwrap();
    for i in [1, 2] {
        net.pair_with_caps(0, i, false, true, CAP_WILL_HOLD, 0);
    }
    net.pair_lo_first(1, 2);
    let mut world = World::new("holder", net);
    for (end, other) in [(1, PeerId(2)), (2, PeerId(1))] {
        world.layer(end).send(PeerId(0), APP, b"hello, holder").unwrap();
        world.run(Duration::from_secs(5));
        assert!(world.net.nodes[end].ep.set_holders(other, &[PeerId(0)]));
    }
    world.run(Duration::from_secs(60));
    assert_eq!(world.taken[0].len(), 2);
    world.away[2] = true;
    world.run(Duration::from_secs(300));
    let text = world.rng.bytes(20_000);
    let id = world.layer(1).send(PeerId(2), APP, &text).unwrap();
    world.run(Duration::from_secs(3600));
    assert_eq!(world.net.nodes[0].ep.held().len(), 19, "each part held once");
    assert_eq!(world.layer(1).state(PeerId(2), &id), Some(State::Waiting));
    world.away[2] = false;
    world.run(Duration::from_secs(7200));
    assert_eq!(world.taken[2].len(), 1);
    assert!(world.taken[2][0].data == text);
    assert!(world.accepted(1, PeerId(2), &id));
}

/// Pairs `lo` and `hi` in version 2 with no hints, `lo` on the lo side.
fn pair_v2(net: &mut Net, lo: usize, hi: usize) {
    loop {
        let mut offer = Ceremony::start(0, b"").unwrap();
        let (rb, answer) = Ceremony::respond(offer.payload().unwrap(), 0, b"").unwrap();
        let ra = offer.complete(answer.payload()).unwrap();
        if ra.side() == mdp::pairing::Side::Lo {
            net.nodes[lo].ep.add_pair(PeerId(hi as u64), ra, common::t(0)).unwrap();
            net.nodes[hi].ep.add_pair(PeerId(lo as u64), rb, common::t(0)).unwrap();
            return;
        }
    }
}

/// 1 and 2 with a session on a direct path, 1 behind a router, and 0, which
/// relays and holds for them. Then 2 moves, and 0 learns its new address.
/// The router lets nothing in from there until 1 has sent to it.
fn moved(name: &str, lo: usize) -> World {
    let mut net = Net::with_options(3, options());
    net.nodes[0].ep.set_services(Services::all()).unwrap();
    for i in [1, 2] {
        net.pair_with_caps(0, i, false, true, CAP_WILL_HOLD | CAP_WILL_RELAY, 0);
    }
    pair_v2(&mut net, lo, 3 - lo);
    let mut world = World::new(name, net);
    world.router = Some((1, Default::default()));
    for (end, other) in [(1, PeerId(2)), (2, PeerId(1))] {
        world.layer(end).send(PeerId(0), APP, b"hello, holder").unwrap();
        world.run(Duration::from_secs(5));
        assert!(world.net.nodes[end].ep.set_holders(other, &[PeerId(0)]));
    }
    world.run(Duration::from_secs(60));
    let id = world.layer(2).send(PeerId(1), APP, b"at home").unwrap();
    world.run(Duration::from_secs(60));
    assert!(world.accepted(2, PeerId(1), &id));
    assert_eq!(world.net.nodes[1].current(PeerId(2)), Some(world.net.nodes[2].at), "a direct path");
    world.taken.iter_mut().for_each(Vec::clear);
    let (now, old, new) = (world.now, world.net.nodes[2].at, common::elsewhere(77));
    for peer in [PeerId(0), PeerId(1)] {
        world.net.nodes[2].report(peer, old, now);
    }
    world.net.nodes[2].at = new;
    for peer in [PeerId(0), PeerId(1)] {
        world.net.nodes[2].report(peer, new, now);
    }
    world
}

/// How long one message from `from` takes to arrive and to be confirmed.
fn one_message(world: &mut World, from: usize) -> [Option<u64>; 2] {
    let (to, peer) = (3 - from, PeerId(3 - from as u64));
    world.taken[to].clear();
    let id = world.layer(from).send(peer, APP, b"can you read this?").unwrap();
    let start = world.now;
    let mut times = [None; 2];
    while times[1].is_none() && world.now - start < Duration::from_secs(4000) {
        world.run(Duration::from_secs(1));
        let at = (world.now - start).as_secs();
        if !world.taken[to].is_empty() {
            times[0].get_or_insert(at);
        }
        if world.accepted(from, peer, &id) {
            times[1] = Some(at);
        }
    }
    times
}

/// One short message, from either end, after a move that left both with a
/// session: it waits neither for the end of that session nor for a run of 16.
/// The Seek goes at the resend after 14 seconds; the next resend arrives.
#[test]
fn a_short_message_after_a_move() {
    for lo in [1, 2] {
        for from in [1, 2] {
            let mut world = moved(&format!("moved-{lo}-{from}"), lo);
            let times = one_message(&mut world, from);
            println!("lo {lo}, from {from}: arrived and confirmed after {times:?} s");
            assert!(times.iter().all(|t| t.is_some_and(|t| t <= 35)), "lo {lo}, from {from}: {times:?}");
            assert_eq!(world.net.nodes[1].current(PeerId(2)), Some(world.net.nodes[2].at), "direct again");
            assert!(one_message(&mut world, 3 - from)[1].is_some_and(|t| t <= 1));
        }
    }
}

/// The same when only the holder reaches 2 from 1: both keep the dead
/// address while they have the session (spec 05, "Giving up the direct
/// path"), until one end starts its endpoint again. Then the holder relays:
/// at once if no Seek came before, and otherwise when it may send its next
/// Meets and the start gate allows.
#[test]
fn a_short_message_after_a_move_out_of_reach() {
    for (after, at_most) in [(10, 20), (50, 90)] {
        for (lo, from) in [(1, 1), (1, 2), (2, 1), (2, 2)] {
            let mut world = moved(&format!("away-{after}-{lo}-{from}"), lo);
            world.apart = Some((1, 2));
            let other = PeerId(3 - from as u64);
            let id = world.layer(from).send(other, APP, b"first").unwrap();
            world.run(Duration::from_secs(after));
            assert!(!world.accepted(from, other, &id));
            world.restart(from);
            assert!(world.net.nodes[from].ep.set_holders(other, &[PeerId(0)]));
            let start = world.now;
            while !world.accepted(from, other, &id) {
                world.run(Duration::from_secs(1));
                assert!(world.now - start <= Duration::from_secs(at_most), "lo {lo}, from {from}, after {after}");
            }
            println!("lo {lo}, from {from}, after {after}: confirmed {} s after the start", (world.now - start).as_secs());
        }
    }
}
