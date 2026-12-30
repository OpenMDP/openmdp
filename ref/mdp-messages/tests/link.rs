//! Spec 08's checks that need two ends, over the simulated link of `sim`.
//! The numbers are those of the section "Checks".

mod sim;

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use mdp_messages::wire::{BODY_MAX, PART};
use mdp_messages::{Link, Options, Outcome, Refusal, SendError, State};
use sim::*;

/// Data whose body, with [`APP`], has `len` bytes.
fn data(rng: &mut Rng, len: usize) -> Vec<u8> {
    rng.bytes(len - 1 - APP.len())
}

fn lossy(seed: u64) -> Sim {
    let mut sim = Sim::new(seed);
    sim.loss = 30;
    sim.repeat = 10;
    sim.jitter = ms(80);
    sim
}

#[test]
fn check_02_sizes_arrive_unchanged() {
    for session in [true, false] {
        let mut sim = Sim::new(2);
        sim.handshakes = session;
        for len in [2 + APP.len(), PART - 1, PART, PART + 1, 32 * PART, 33 * PART, BODY_MAX] {
            if !session && len > 32 * PART {
                continue;
            }
            let data = data(&mut sim.rng, len);
            let id = sim.send(A, &data);
            let until = sim.now + secs(600);
            assert!(sim.run(until, |s| s.accepted(A, &id)), "a body of {len} bytes, session {session}");
            assert_eq!(sim.taken(B).last(), Some(&data));
        }
        let over = vec![0; BODY_MAX - APP.len()];
        assert_eq!(sim.ends[A].layer.send(PEER, APP, &over), Err(SendError::TooLarge));
        assert!(sim.ends[A].layer.unfinished(PEER).is_empty());
        // No data at all is a message too.
        let id = sim.send(A, b"");
        sim.run_for(secs(30));
        assert!(sim.accepted(A, &id));
        assert_eq!(sim.taken(B).last(), Some(&vec![]));
    }
}

#[test]
fn check_03_a_thousand_messages_over_a_bad_link() {
    for wait in [0, 3] {
        let mut sim = lossy(3 + wait);
        sim.connect();
        sim.ends[B].app = App::TakesAfter(secs(wait));
        let messages: Vec<Vec<u8>> = (0..1000u32)
            .map(|i| {
                let len = if sim.rng.percent(5) { sim.rng.below(6000) } else { sim.rng.below(300) };
                [&i.to_be_bytes()[..], &sim.rng.bytes(len as usize)].concat()
            })
            .collect();
        sim.ends[A].todo = messages.clone();
        let until = sim.now + secs(400_000);
        assert!(sim.run(until, Sim::idle), "not all ended");
        assert_eq!(sim.ends[A].ended.len(), 1000);
        assert!(sim.ends[A].ended.iter().all(|(_, o)| *o == Outcome::Accepted));
        assert_eq!(sim.ends[B].offered.len(), 1000);
        assert_eq!(sim.ends[A].link.session, Some(1), "the session lasted");
        let mut taken = sim.taken(B);
        taken.sort();
        assert!(taken == messages, "each once, word for word");
    }
}

#[test]
fn check_03_a_message_under_way_survives_the_receiver() {
    for whole in [false, true] {
        let mut sim = lossy(33);
        sim.connect();
        let data = data(&mut sim.rng, 100 * PART);
        let id = sim.send(A, &data);
        let until = sim.now + secs(600);
        // The receiver loses its open entries in the middle.
        assert!(sim.run(until, |s| s.ends[A].link.made.len() > 60));
        sim.restart(B, whole);
        if whole {
            sim.connect();
        }
        assert!(sim.run(until, |s| s.accepted(A, &id)));
        assert_eq!(sim.taken(B), [data]);
    }
}

#[test]
fn check_04_a_peer_that_is_gone() {
    let mut sim = Sim::new(4);
    sim.handshakes = false;
    sim.connect();
    sim.ends[B].away = true;
    for i in 0..64 {
        sim.send(A, &vec![i; 3000]);
    }
    sim.run_for(secs(3600));
    let link = &sim.ends[A].link;
    assert!(link.made.len() <= 52, "{} datagrams", link.made.len());
    assert!(link.made.len() > 32, "and it goes on asking");
    assert_eq!(link.session, Some(1));
    // Rule 4: 3 minutes after the run reached 32, and every 3 minutes.
    let quiet: Vec<Duration> = link.made[31..].iter().map(|m| m.at).collect();
    assert!(quiet.windows(2).all(|w| w[1] - w[0] == secs(180)));
}

#[test]
fn check_04_outages() {
    for outage in [3, 30] {
        for start in [0, 45, 200] {
            let mut sim = Sim::new(outage + start);
            sim.connect();
            let ids = [A, B].map(|end| {
                let data = data(&mut sim.rng, 40 * PART);
                sim.send(end, &data)
            });
            sim.run_for(ms(start));
            sim.path = false;
            sim.run_for(secs(outage));
            sim.path = true;
            let until = sim.now + secs(240);
            assert!(sim.run(until, |s| s.accepted(A, &ids[0]) && s.accepted(B, &ids[1])), "{outage} s from {start} ms");
            assert_eq!([sim.ends[A].link.session, sim.ends[B].link.session], [Some(1); 2]);
        }
    }
}

/// The credit itself is asserted at every datagram, in `sim`.
#[test]
fn check_05_the_offline_credit() {
    // The peer away, with a holder; here, nobody ever answers.
    let mut sim = Sim::new(5);
    sim.handshakes = false;
    sim.ends[B].away = true;
    let mut ids: Vec<_> = (0..60).map(|i| sim.send(A, &[i; 1500])).collect();
    sim.run_for(secs(3600));
    assert_eq!(sim.ends[A].link.n, 40, "all the credit for parts, once");
    for id in ids.drain(..30) {
        assert_eq!(sim.ends[A].layer.cancel(PEER, &id), Ok(true));
        sim.send(A, b"another");
    }
    sim.restart(A, true);
    sim.run_for(secs(3600));
    assert_eq!(sim.ends[A].link.n, 40);

    // Both ends at once, with a path and no session.
    let mut sim = lossy(55);
    sim.handshakes = false;
    for i in 0..60 {
        sim.send(A, &[i; 1500]);
        sim.send(B, &[i; 1500]);
    }
    for round in 0..20 {
        sim.run_for(secs(30));
        let end = round % 2;
        if let Some(id) = sim.ends[end].layer.unfinished(PEER).first().copied() {
            sim.ends[end].layer.cancel(PEER, &id).unwrap();
            sim.send(end, &[round as u8; 700]);
        }
        if round == 10 {
            sim.restart(A, true);
        }
    }
    for end in &sim.ends {
        assert!(end.link.n < end.link.a + 64, "the application can still seal");
    }

    // A refused message of 32 parts: its parts, and the receipt.
    let mut sim = Sim::new(56);
    sim.handshakes = false;
    sim.ends[B].app = App::Refuses;
    let data = data(&mut sim.rng, 32 * PART);
    let id = sim.send(A, &data);
    sim.run_for(secs(60));
    let refused = State::Ended(mdp_messages::Ending::Receipt(Outcome::Refused(Refusal::NotWanted)));
    assert_eq!(sim.state(A, &id), Some(refused));
    assert!(sim.taken(B).is_empty());
}

fn held(seed: u64) -> Sim {
    let mut sim = Sim::new(seed);
    sim.handshakes = false;
    sim.holder = true;
    sim.ends[B].away = true;
    sim
}

#[test]
fn check_06_through_a_holder() {
    let mut sim = held(6);
    let id = sim.send(A, b"while you were out");
    sim.run_for(secs(86_400));
    assert_eq!(sim.ends[A].link.made.len(), 1, "sealed once");
    sim.back(B);
    sim.run_for(secs(5));
    assert!(sim.accepted(A, &id));
    assert_eq!(sim.taken(B), [b"while you were out"]);
}

#[test]
fn check_06_a_lost_deposit() {
    for later in [true, false] {
        let mut sim = held(60);
        let mut sealed = 0;
        sim.drop = Box::new(move |from, packet, _| {
            sealed += usize::from(from == A && packet.content.is_some());
            from == A && sealed == 5
        });
        let data = data(&mut sim.rng, 32 * PART);
        let id = sim.send(A, &data);
        sim.run_for(secs(60));
        sim.back(B);
        sim.run_for(secs(600));
        assert!(!sim.accepted(A, &id));
        // Ten later messages from the sender, or two from the peer.
        let (from, count) = if later { (A, 10) } else { (B, 2) };
        if !later {
            sim.run_for(secs(86_400));
            assert_eq!(sim.state(A, &id), Some(State::Waiting));
        }
        for i in 0..count {
            sim.send(from, &[i; 10]);
            sim.run_for(secs(5));
        }
        let until = sim.now + secs(600);
        assert!(sim.run(until, Sim::idle), "later messages from the sender: {later}");
        assert!(sim.accepted(A, &id));
        assert_eq!(sim.taken(B).iter().filter(|t| **t == data).count(), 1);
    }
}

#[test]
fn check_06_a_lost_final_receipt() {
    let mut sim = held(61);
    let mut receipts = 0;
    sim.drop = Box::new(move |from, packet, _| {
        receipts += usize::from(from == B && packet.content.is_some());
        from == B && receipts == 7
    });
    for i in 0..32 {
        sim.send(A, &[i; 10]);
    }
    sim.back(B);
    sim.run_for(secs(60));
    for i in 100..110 {
        sim.send(A, &[i; 10]);
    }
    let until = sim.now + secs(600);
    assert!(sim.run(until, Sim::idle));
    assert_eq!(sim.taken(B).len(), 42);
    assert_eq!(sim.ends[B].offered.len(), 42);
}

#[test]
fn check_07_a_lost_final_receipt_in_a_session() {
    for restart in [false, true] {
        let mut sim = Sim::new(7);
        sim.connect();
        sim.ends[B].app = App::TakesAfter(secs(10));
        // Every final receipt until the test says otherwise.
        let losing = Rc::new(RefCell::new(true));
        let flag = losing.clone();
        sim.drop = Box::new(move |from, packet, _| {
            let last = packet.content.as_ref().is_some_and(|c| c[1] == 2 && c[18] != 0);
            from == B && last && *flag.borrow()
        });
        let data = data(&mut sim.rng, 5 * PART);
        let id = sim.send(A, &data);
        // An Incomplete receipt shows every part before the end takes it.
        sim.run_for(secs(100));
        assert_eq!(sim.taken(B).len(), 1);
        assert_eq!(sim.state(A, &id), Some(State::Waiting));
        if restart {
            sim.restart(B, false);
        }
        *losing.borrow_mut() = false;
        sim.run_for(secs(61));
        assert!(sim.accepted(A, &id));
        assert_eq!(sim.taken(B), [data]);
    }
}

#[test]
fn check_12_a_long_message_gets_a_session() {
    let mut sim = Sim::new(12);
    let data = data(&mut sim.rng, 33 * PART);
    let id = sim.send(A, &data);
    assert!(sim.ends[A].link.made.is_empty(), "no part is sealed");
    assert!(sim.ends[A].link.wants);
    sim.run_for(secs(10));
    assert!(sim.accepted(A, &id));
    assert_eq!(sim.taken(B), [data]);
}

#[test]
fn check_13_the_cost_of_the_longest_message() {
    for delay in [1, 20, 300, 900] {
        let mut sim = Sim::new(13);
        sim.delay = ms(delay);
        sim.connect();
        let data = data(&mut sim.rng, BODY_MAX);
        let id = sim.send(A, &data);
        let until = sim.now + secs(600);
        assert!(sim.run(until, |s| s.accepted(A, &id)));
        let made = sim.ends[A].link.made.len();
        assert!((256..=300).contains(&made), "{made} parts at {delay} ms");
        assert_eq!(sim.taken(B), [data]);
    }
}

#[test]
fn check_14_unanswered_sealed_parts_when_a_session_starts() {
    let mut sim = Sim::new(14);
    sim.handshakes = false;
    sim.path = false;
    for i in 0..20 {
        sim.send(A, &[i; 2500]);
    }
    sim.run_for(secs(60));
    assert_eq!(sim.ends[A].link.n, 40);
    sim.path = true;
    sim.connect();
    let first = sim.ends[A].link.made[40..].to_vec();
    let mut messages: Vec<_> = first.iter().map(|m| m.part.unwrap().0).collect();
    messages.dedup();
    assert_eq!((first.len(), messages.len()), (8, 8), "one part of each of the eight oldest");
    let until = sim.now + secs(600);
    assert!(sim.run(until, Sim::idle));
    assert_eq!(sim.ends[A].link.session, Some(1));
    assert_eq!(sim.taken(B).len(), 20);
}

#[test]
fn half_of_all_datagrams_lost() {
    let mut sim = lossy(20);
    sim.loss = 50;
    sim.connect();
    for i in 0..20 {
        sim.send(A, &vec![i; 20_000]);
    }
    let until = sim.now + secs(20_000);
    assert!(sim.run(until, Sim::idle));
    assert_eq!(sim.taken(B).len(), 20);
}

#[test]
fn cancel_sends_no_more() {
    for session in [true, false] {
        let mut sim = Sim::new(21);
        sim.handshakes = false;
        if session {
            sim.connect();
        }
        sim.path = false;
        let id = sim.send(A, &[1; 30_000]);
        let other = sim.send(A, b"stays");
        sim.run_for(secs(1));
        assert_eq!(sim.ends[A].layer.cancel(PEER, &id), Ok(true));
        assert_eq!(sim.ends[A].layer.cancel(PEER, &id), Ok(false));
        assert_eq!(sim.state(A, &id), Some(State::Ended(mdp_messages::Ending::Cancelled)));
        let made = sim.ends[A].link.made.len();
        sim.path = true;
        sim.restart(A, false);
        sim.run_for(secs(300));
        let later = &sim.ends[A].link.made[made..];
        assert!(!later.is_empty() && later.iter().all(|m| m.part.unwrap().0 == other));
        assert!(sim.accepted(A, &other));
        assert_eq!(sim.taken(B), [b"stays"]);
        assert!(sim.ends[A].ended.iter().all(|(ended, _)| *ended != id), "a cancelled message has no other end");
    }
}

#[test]
fn a_datagram_that_is_not_made_is_offered_again() {
    for session in [true, false] {
        let mut sim = Sim::new(22);
        sim.handshakes = false;
        if session {
            sim.connect();
        }
        sim.ends[A].link.route = false;
        let id = sim.send(A, &[1; 5000]);
        sim.run_for(secs(60));
        assert!(sim.ends[A].link.made.is_empty());
        sim.ends[A].link.route = true;
        // And the receipt is not made at first either.
        sim.ends[B].link.route = false;
        sim.run_for(secs(10));
        assert_eq!((sim.taken(B).len(), sim.accepted(A, &id)), (1, false));
        sim.ends[B].link.route = true;
        sim.run_for(secs(3));
        assert!(sim.accepted(A, &id));
    }
}

/// The program dies at every write there is, before and after the write is
/// durable, at either end: nothing is lost, taken twice or offered after it
/// was taken.
#[test]
fn a_crash_at_every_write() {
    #[derive(Clone, Copy, Debug)]
    enum Way {
        Session,
        Offline,
        Holder,
    }
    let run = |way: Way, end: usize, crash: Option<Crash>, again: bool| {
        let mut sim = Sim::new(77);
        match way {
            Way::Session => {
                sim = lossy(77);
                sim.loss = 15;
            }
            Way::Offline => sim.handshakes = false,
            Way::Holder => {
                sim = held(77);
                sim.handshakes = true;
            }
        }
        let expected = [A, B].map(|e| {
            let sizes = if matches!(way, Way::Session) { [3, 5000, 44_000, 1] } else { [3, 5000, 1, 2] };
            let all: Vec<Vec<u8>> = sizes.iter().map(|len| [vec![e as u8], sim.rng.bytes(*len + 3)].concat()).collect();
            sim.ends[e].todo = all.clone();
            all
        });
        sim.ends[end].disk.0.borrow_mut().crash = crash;
        sim.ends[end].crash_every = crash.filter(|_| again);
        sim.run_for(secs(30));
        if sim.ends[B].away {
            sim.back(B);
        }
        let until = sim.now + secs(100_000);
        let what = format!("{way:?}, end {end}, {crash:?}, again {again}");
        // Offline, a repeat needs something later from the peer (spec 08,
        // "What can wait").
        let mut extra = [Vec::new(), Vec::new()];
        for _ in 0..40 {
            if sim.run(sim.now + secs(200), Sim::idle) {
                break;
            }
            assert!(sim.now < until);
            if !matches!(way, Way::Session) {
                for e in [A, B] {
                    let more = [vec![e as u8, 99], sim.rng.bytes(8)].concat();
                    sim.ends[e].todo.push(more.clone());
                    extra[e].push(more);
                }
            }
        }
        assert!(sim.idle(), "{what}: not all ended");
        for (e, expected) in expected.iter().enumerate() {
            let mut expected = [expected.clone(), extra[e].clone()].concat();
            let mut taken = sim.taken(1 - e);
            expected.sort();
            taken.sort();
            assert_eq!(taken, expected, "{what}");
            let endings = sim.ends[e].disk.0.borrow().peer.endings.clone();
            assert_eq!(endings.len(), expected.len(), "{what}");
            let accepted = mdp_messages::Ending::Receipt(Outcome::Accepted);
            assert!(endings.iter().all(|x| x.ending == accepted), "{what}");
        }
        assert_eq!(sim.ends[end].crashes > 0, crash.is_some(), "{what}");
        sim.ends[end].disk.0.borrow().writes
    };
    for way in [Way::Session, Way::Offline, Way::Holder] {
        for end in [A, B] {
            let writes = run(way, end, None, false);
            assert!(writes >= 16, "{writes}");
            for after in [false, true] {
                for at in 1..=writes {
                    run(way, end, Some(Crash { at, after }), false);
                }
                for at in 3..9 {
                    run(way, end, Some(Crash { at, after }), true);
                }
            }
        }
    }
}

#[test]
fn a_session_that_ends_and_starts_again_and_again() {
    let mut sim = lossy(23);
    sim.ends[A].todo = (0..60u8).map(|i| vec![i; 100 + usize::from(i) * 300]).collect();
    sim.ends[B].todo = (0..60u8).map(|i| vec![i; 100 + usize::from(i) * 500]).collect();
    for round in 0..200 {
        sim.run_for(ms(700));
        if round % 3 == 0 {
            sim.ends[round % 2].link.end_session();
        } else if round % 7 == 0 {
            sim.connect();
        }
    }
    let until = sim.now + secs(20_000);
    // Both ends have the same session or none: one alone would wait for its
    // hour to pass.
    sim.connect();
    assert!(sim.run(until, Sim::idle));
    assert_eq!((sim.taken(A).len(), sim.taken(B).len()), (60, 60));
}

#[test]
fn start_limits() {
    let mut sim = Sim::new(24);
    sim.connect();
    sim.path = false;
    for i in 0..64 {
        sim.send(A, &[i]);
    }
    let full = sim.ends[A].layer.send(PEER, APP, b"x");
    assert_eq!(full, Err(SendError::TooMany));
    // No message starts while one is older than the last 512.
    let oldest = sim.ends[A].layer.unfinished(PEER)[0];
    for id in sim.ends[A].layer.unfinished(PEER).split_off(1) {
        sim.ends[A].layer.cancel(PEER, &id).unwrap();
    }
    for i in 64..512u32 {
        let id = sim.send(A, &i.to_be_bytes());
        sim.ends[A].layer.cancel(PEER, &id).unwrap();
        if i == 300 {
            // The count is kept through a restart.
            sim.restart(A, false);
        }
    }
    sim.restart(A, false);
    let last = sim.send(A, b"the last of 513");
    let refused = sim.ends[A].layer.send(PEER, APP, b"x");
    assert_eq!(refused, Err(SendError::OldestWaits));
    sim.ends[A].layer.cancel(PEER, &oldest).unwrap();
    assert_eq!(sim.ends[A].layer.unfinished(PEER), [last]);
    sim.send(A, b"x");
}

#[test]
fn a_stopped_pair_leaves_its_messages_waiting() {
    struct Stopped;
    impl Link for Stopped {
        fn tick(&mut self, _: Duration) {}
        fn state(&self, _: mdp_messages::PeerId) -> Option<mdp_messages::LinkState> {
            None
        }
        fn send(&mut self, _: mdp_messages::PeerId, _: &[u8], _: Duration) -> bool {
            panic!("nothing is sent")
        }
        fn want_session(&mut self, _: mdp_messages::PeerId, _: Duration) {
            panic!("no handshake")
        }
        fn expects_answer(&mut self, _: mdp_messages::PeerId, _: Duration, _: Duration) {
            panic!("nothing was sent")
        }
    }
    let mut layer = mdp_messages::Messages::start(Mem::default(), Options::new(APP), secs(1)).unwrap();
    let id = layer.send(PEER, APP, b"x").unwrap();
    layer.poll(&mut Stopped, secs(1));
    assert_eq!(layer.state(PEER, &id), Some(State::Waiting));
    assert_eq!(layer.next_timer(), None);
}
