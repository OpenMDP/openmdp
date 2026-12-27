//! The layer over real MDP endpoints, in one process and with no sockets:
//! the test carries every packet, and loses some by a fixed seed.

#[path = "../../mdp/tests/common/mod.rs"]
mod common;
mod sim;

use std::time::Duration;

use common::{Net, options, sec};
use mdp::endpoint::Event as Below;
use mdp::pairing::{CAP_WILL_HOLD, Ceremony};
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
                    if let Some(to) = to.filter(|to| !self.away[*to] && !self.away[from])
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
