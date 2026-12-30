//! Spec 08's rules one by one, at one end: the test is the endpoint below
//! and the peer. The numbers are those of the section "Checks".

mod sim;

use std::time::Duration;

use mdp_messages::wire::{self, BODY_MAX, Datagram, MessageId, PART, PARTS_MAX, Status};
use mdp_messages::{
    Application, Ending, Event, Link, LinkState, Messages, Options, Outcome, PeerId, Refusal, State, Storage,
};
use sim::{APP, Mem, PEER, Rng, ms, secs};

/// An endpoint that makes every datagram and keeps it for the test.
struct Tap {
    state: LinkState,
    sent: Vec<Vec<u8>>,
    wanted: usize,
}

impl Tap {
    fn session() -> Self {
        let state = LinkState { session: Some(1), run: 0, next_counter: 0, acknowledged: 0 };
        Self { state, sent: Vec::new(), wanted: 0 }
    }

    fn offline() -> Self {
        let mut tap = Self::session();
        tap.state.session = None;
        tap
    }

    /// The parts sent since the last call, and the receipts.
    fn take(&mut self) -> (Vec<usize>, Vec<Vec<u8>>) {
        let (mut parts, mut receipts) = (Vec::new(), Vec::new());
        for content in std::mem::take(&mut self.sent) {
            match wire::read(&content).unwrap() {
                Datagram::Part { part, .. } => parts.push(part),
                Datagram::Receipt { .. } => receipts.push(content),
            }
        }
        (parts, receipts)
    }
}

impl Link for Tap {
    fn tick(&mut self, _: Duration) {}

    fn state(&self, _: PeerId) -> Option<LinkState> {
        Some(self.state)
    }

    fn send(&mut self, _: PeerId, content: &[u8], _: Duration) -> bool {
        self.sent.push(content.to_vec());
        if self.state.session.is_some() {
            self.state.run += 1;
        } else {
            self.state.next_counter += 1;
        }
        true
    }

    fn want_session(&mut self, _: PeerId, _: Duration) {
        self.wanted += 1;
    }

    fn expects_answer(&mut self, _: PeerId, _: Duration, _: Duration) {}
}

fn layer(options: Options) -> (Messages<Mem>, Mem) {
    let disk = Mem::default();
    (Messages::start(disk.clone(), options, secs(1)).unwrap(), disk)
}

fn id(n: u8) -> MessageId {
    MessageId([n; 16])
}

fn body(len: usize) -> Vec<u8> {
    wire::body(APP, &Rng::new(len as u64).bytes(len - 1 - APP.len())).unwrap()
}

fn bitmap(parts: usize, shown: impl Fn(usize) -> bool) -> Vec<u8> {
    let mut map = vec![0; parts.div_ceil(8)];
    (0..parts).filter(|i| shown(*i)).for_each(|i| map[i / 8] |= 1 << (i % 8));
    map
}

/// Everything of the layer a datagram could have changed, but the time.
fn picture(layer: &Messages<Mem>, disk: &Mem) -> String {
    let d = disk.0.borrow();
    format!("{:?} {:?} {:?} {}", layer.offered(), layer.unfinished(PEER), d.peer, d.writes)
}

#[test]
fn check_01_every_size() {
    let largest = body(BODY_MAX);
    for len in 2..=BODY_MAX {
        let body = &largest[..len];
        let parts = wire::parts_of(len);
        assert_eq!(parts, len.div_ceil(PART));
        for part in [0, parts - 1] {
            let content = wire::part(&id(1), body, part).unwrap();
            assert!(content.len() <= 1122);
            let bytes = &body[part * PART..len.min((part + 1) * PART)];
            assert_eq!(wire::read(&content), Some(Datagram::Part { id: id(1), part, parts, bytes }));
        }
        assert_eq!(wire::part(&id(1), body, parts), None);
    }
    assert_eq!(wire::part(&id(1), &vec![1; BODY_MAX + 1], 0), None);
    assert_eq!(wire::receipt(&id(1), Status::Incomplete(&bitmap(PARTS_MAX, |_| true))).len(), 51);
}

#[test]
fn names() {
    let long = "a".repeat(64);
    for good in ["a", "com.example.chat", "x-1_2.3", &long] {
        assert!(wire::is_name(good));
        let body = wire::body(good, b"data").unwrap();
        assert_eq!(wire::read_body(&body), Some((good, &b"data"[..])));
    }
    for bad in ["", "Chat", "a b", "é", "a/b", "a\0", &"a".repeat(65)] {
        assert!(!wire::is_name(bad));
        assert_eq!(wire::body(bad, b""), None);
        assert_eq!(layer(Options::new(APP)).0.send(PEER, bad, b""), Err(mdp_messages::SendError::Name));
    }
    for bad in [&b""[..], &[0], &[0, 1], &[3, b'a', b'b'], &[1, b'A'], &[1, 0xff], &[65; 80]] {
        assert_eq!(wire::read_body(bad), None);
    }
    assert_eq!(MessageId::from_hex(&id(0xa7).to_string()), Some(id(0xa7)));
    assert_eq!(MessageId::from_hex("a7"), None);
    assert_eq!(MessageId::from_hex(&"é".repeat(16)), None);
}

/// Rules 2 and 3 in a session: twelve parts, then one more after each wait.
#[test]
fn the_window_and_the_wait() {
    let (mut layer, _) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let sent = layer.send(PEER, APP, &vec![1; 50 * PART]).unwrap();
    let start = secs(10);
    layer.poll(&mut tap, start);
    assert_eq!(tap.take().0, (0..12).collect::<Vec<_>>());
    let mut at = start;
    for wait in [2, 4, 8, 16, 32, 60, 60] {
        at += secs(wait);
        assert_eq!(layer.next_timer(), Some(at));
        layer.poll(&mut tap, at - ms(1));
        assert!(tap.sent.is_empty());
        layer.poll(&mut tap, at);
        assert_eq!(tap.take().0, [0]);
    }
    // A receipt that shows a new part: the wait is 2 seconds again. All the
    // parts sent 2 seconds ago or more are no longer outstanding: at most
    // twelve go again, after the one that is new at the window's end.
    at += secs(1);
    tap.state.run = 0;
    layer.receive(PEER, &wire::receipt(&sent, Status::Incomplete(&bitmap(51, |i| i < 4))), at);
    layer.poll(&mut tap, at);
    // Part 0, sent a second ago, is shown.
    assert_eq!(tap.take().0, (4..16).collect::<Vec<_>>());
    assert_eq!(layer.next_timer(), Some(at + secs(2)));
    // A receipt that shows nothing new starts the wait again, no shorter.
    layer.poll(&mut tap, at + secs(2));
    assert_eq!(tap.take().0, [4]);
    tap.state.run = 0;
    layer.receive(PEER, &wire::receipt(&sent, Status::Incomplete(&bitmap(51, |i| i < 4))), at + ms(2500));
    layer.poll(&mut tap, at + ms(2500));
    let again = tap.take().0;
    // Part 4 is outstanding still, and four of the twelve went for the
    // first time.
    assert_eq!(again, (5..16).collect::<Vec<_>>());
    assert_eq!(layer.next_timer(), Some(at + ms(6500)));
    // All shown, and not taken yet: part 0.
    tap.state.run = 0;
    layer.receive(PEER, &wire::receipt(&sent, Status::Incomplete(&bitmap(51, |_| true))), at + secs(3));
    layer.poll(&mut tap, at + secs(3));
    assert!(tap.sent.is_empty());
    layer.poll(&mut tap, at + secs(5));
    assert_eq!(tap.take().0, [0]);
    tap.state.run = 0;
    layer.receive(PEER, &wire::receipt(&sent, Status::Accepted), at + secs(6));
    assert_eq!(layer.state(PEER, &sent), Some(State::Ended(Ending::Receipt(Outcome::Accepted))));
    layer.poll(&mut tap, at + secs(6));
    assert_eq!(layer.next_timer(), None);
}

#[test]
fn only_the_eight_oldest_in_a_session() {
    let (mut layer, _) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let ids: Vec<_> = (0..10).map(|i| layer.send(PEER, APP, &[i]).unwrap()).collect();
    layer.poll(&mut tap, secs(1));
    assert_eq!(tap.take().0.len(), 8);
    layer.receive(PEER, &wire::receipt(&ids[3], Status::Accepted), secs(1));
    layer.poll(&mut tap, secs(1));
    let ninth = wire::read(&tap.sent[0]).unwrap();
    assert!(matches!(ninth, Datagram::Part { id, .. } if id == ids[8]) && tap.sent.len() == 1);
}

#[test]
fn quiet_holds_back_receipts_too() {
    let (mut layer, _) = layer(Options::new(APP));
    let mut tap = Tap::session();
    layer.receive(PEER, &wire::part(&id(1), &body(50), 0).unwrap(), secs(1));
    tap.state.run = 32;
    layer.poll(&mut tap, secs(1));
    layer.accept(PEER, &id(1)).unwrap();
    layer.poll(&mut tap, secs(500));
    assert!(tap.sent.is_empty());
    assert_eq!(layer.next_timer(), None, "nothing to probe with");
    tap.state.run = 31;
    layer.poll(&mut tap, secs(501));
    assert_eq!(tap.take().1, [wire::receipt(&id(1), Status::Accepted)]);
}

/// "With no current session", rules 1, 2 and 4.
#[test]
fn sealed_parts() {
    let (mut layer, _) = layer(Options::new(APP));
    let mut tap = Tap::offline();
    let long = layer.send(PEER, APP, &vec![0; 32 * PART]).unwrap();
    layer.send(PEER, APP, &vec![1; 29 * PART]).unwrap();
    layer.send(PEER, APP, &vec![2; 14 * PART]).unwrap();
    layer.poll(&mut tap, secs(1));
    // The message of 33 parts waits. Then 30 parts, and 10 of 15.
    assert_eq!(tap.take().0, (0..30).chain(0..10).collect::<Vec<_>>());
    assert_eq!(tap.wanted, 1);
    layer.poll(&mut tap, secs(1000));
    assert!(tap.sent.is_empty());
    // The peer has opened the first 20: the 5 parts never sealed go first,
    // then the first ones again, at once: the wait is long over.
    tap.state.acknowledged = 20;
    layer.poll(&mut tap, secs(1001));
    assert_eq!(tap.take().0, (10..15).chain(0..15).collect::<Vec<_>>());
    // Each of these waits twice as long now. The others are not passed.
    tap.state.acknowledged = 60;
    layer.poll(&mut tap, secs(1002));
    assert_eq!(tap.take().0, (15..30).chain(0..10).collect::<Vec<_>>());
    layer.poll(&mut tap, secs(1002) + ms(1500));
    assert_eq!(tap.take().0, (10..15).collect::<Vec<_>>(), "sealed at 1001 for the first time");
    layer.poll(&mut tap, secs(1005));
    assert_eq!(tap.take().0, (0..10).collect::<Vec<_>>(), "sealed at 1001 for the second");
    assert_eq!(layer.state(PEER, &long), Some(State::Waiting));
    assert!(tap.wanted > 1);
}

#[test]
fn check_08_unknown_and_unwanted_are_the_same() {
    let mut options = Options::new(APP);
    options.applications.push(Application { name: "private".into(), peers: Some(vec![PeerId(99)]) });
    let (mut layer, _) = layer(options);
    let mut tap = Tap::session();
    let mut answers = Vec::new();
    for name in ["unknown", "private"] {
        let body = wire::body(name, b"hello").unwrap();
        layer.receive(PEER, &wire::part(&id(5), &body, 0).unwrap(), secs(1));
        layer.poll(&mut tap, secs(1));
        answers.extend(tap.take().1);
        layer.remove_peer(PEER).unwrap();
        assert_eq!(layer.poll_event(), None);
    }
    assert_eq!(answers, vec![wire::receipt(&id(5), Status::Refused(1)); 2]);
    // The peer it is for.
    let body = wire::body("private", b"hello").unwrap();
    layer.receive(PeerId(99), &wire::part(&id(5), &body, 0).unwrap(), secs(1));
    assert!(matches!(layer.poll_event(), Some(Event::Message(m)) if m.application == "private" && m.data == b"hello"));
}

#[test]
fn check_09_the_ninth_message() {
    let (mut layer, _) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let whole = body(100);
    for n in 0..9 {
        layer.receive(PEER, &wire::part(&id(n), &whole, 0).unwrap(), secs(1));
    }
    assert_eq!(layer.offered().len(), 8);
    layer.poll(&mut tap, secs(1));
    assert!(tap.sent.is_empty(), "dropped without an answer");
    // Whole messages are never erased for another.
    layer.receive(PEER, &wire::part(&id(8), &whole, 0).unwrap(), secs(10_000));
    assert_eq!(layer.offered().len(), 8);
    layer.accept(PEER, &id(3)).unwrap();
    layer.receive(PEER, &wire::part(&id(8), &whole, 0).unwrap(), secs(10_000));
    assert_eq!(layer.offered().len(), 8);
    assert_eq!(layer.offered().last().unwrap().id, id(8));

    // Eight that never complete: the one longest without a new part goes,
    // after 10 minutes.
    let (mut layer, _) = self::layer(Options::new(APP));
    let long = body(3 * PART);
    for n in 0..8 {
        layer.receive(PEER, &wire::part(&id(n), &long, 0).unwrap(), secs(u64::from(n)));
    }
    layer.receive(PEER, &wire::part(&id(0), &long, 1).unwrap(), secs(8));
    layer.receive(PEER, &wire::part(&id(8), &whole, 0).unwrap(), secs(600));
    assert!(layer.offered().is_empty());
    layer.receive(PEER, &wire::part(&id(8), &whole, 0).unwrap(), secs(601));
    assert_eq!(layer.offered().len(), 1);
    // It was number 1 that went: number 0 still completes.
    layer.receive(PEER, &wire::part(&id(0), &long, 2).unwrap(), secs(602));
    assert_eq!(layer.offered().len(), 2);
}

#[test]
fn check_10_malformed_datagrams_do_nothing() {
    let (mut layer, disk) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let long = body(9 * PART + 5);
    let good = |n: usize| wire::part(&id(1), &long, n).unwrap();
    layer.receive(PEER, &good(0), secs(1));
    layer.receive(PEER, &good(9), secs(1));
    let mine = layer.send(PEER, APP, &vec![1; 9 * PART]).unwrap();
    layer.poll(&mut tap, secs(1));
    tap.take();
    let with = |at: usize, bytes: &[u8]| {
        let mut content = good(1);
        content[at..at + bytes.len()].copy_from_slice(bytes);
        content
    };
    let receipt = |detail: &[u8]| [&[2, 2], &mine.0[..], detail].concat();
    let mut altered = good(0);
    altered[500] ^= 1;
    let mut bad = vec![
        vec![2],
        vec![2, 1],
        good(1)[..21].to_vec(),
        good(1)[..22].to_vec(),
        good(1)[..1121].to_vec(),
        [&good(1)[..], &[0]].concat(),
        good(9)[..22].to_vec(),
        with(1, &[0]),
        with(1, &[3]),
        with(18, &[0, 10]),
        with(18, &[1, 0]),
        with(20, &[0, 0]),
        with(20, &[1, 1]),
        with(20, &[0xff, 0xff]),
        // Receiving rule 3: another number of parts, other bytes.
        with(20, &[0, 11]),
        altered,
        // Receipts.
        receipt(&[]),
        receipt(&[3]),
        receipt(&[0]),
        receipt(&[0, 1]),
        receipt(&[0, 1, 0, 0]),
        receipt(&[0, 1, 4]),
        receipt(&[0, 1, 0x80]),
        receipt(&[1, 0]),
        receipt(&[2]),
        receipt(&[2, 1, 1]),
        receipt(&[0; 40]),
    ];
    // Receipts for a message that is not unfinished.
    bad.push(wire::receipt(&id(9), Status::Accepted));
    bad.push(wire::receipt(&id(9), Status::Incomplete(&[0])));
    let before = picture(&layer, &disk);
    let timer = layer.next_timer();
    for content in &bad {
        assert!(layer.receive(PEER, content, secs(1)), "it is of this layer: {content:?}");
        layer.poll(&mut tap, secs(1));
        assert!(tap.sent.is_empty(), "{:?}", &content[..content.len().min(24)]);
        assert_eq!(picture(&layer, &disk), before);
        assert_eq!(layer.next_timer(), timer);
    }
    assert!(!layer.receive(PEER, b"", secs(1)));
    assert!(!layer.receive(PEER, b"hello", secs(1)));
    assert!(!layer.receive(PEER, &[1, 2, 3], secs(1)));
    // The message is unharmed.
    for n in 1..9 {
        layer.receive(PEER, &good(n), secs(2));
    }
    let offered = layer.offered();
    assert_eq!(wire::body(APP, &offered[0].data).unwrap(), long);

    // A malformed body, of well-formed parts, is refused and not offered.
    while layer.poll_event().is_some() {}
    layer.poll(&mut tap, secs(2));
    tap.take();
    for (n, body) in [vec![0], vec![5, b'a'], vec![1, b'!'], vec![200; 1500]].into_iter().enumerate() {
        let id = id(50 + n as u8);
        for part in 0..wire::parts_of(body.len()) {
            layer.receive(PEER, &wire::part(&id, &body, part).unwrap(), secs(2));
        }
        layer.poll(&mut tap, secs(2));
        assert_eq!(tap.take().1, [wire::receipt(&id, Status::Refused(1))]);
        assert_eq!(layer.poll_event(), None);
    }
}

#[test]
fn check_10_false_bitmaps_draw_few_repeats() {
    let (mut layer, _) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let sent = layer.send(PEER, APP, &vec![1; 100 * PART]).unwrap();
    let mut times: Vec<Duration> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for tick in 0..3000u64 {
        let now = secs(1) + ms(tick * 10);
        let all = tick % 2 == 0;
        layer.receive(PEER, &wire::receipt(&sent, Status::Incomplete(&bitmap(101, |_| all))), now);
        tap.state.run = 0;
        layer.poll(&mut tap, now);
        for part in tap.take().0 {
            if !seen.insert(part) {
                times.push(now);
            }
        }
    }
    assert!(times.len() > 100);
    // The receipts keep rule 3 from ever being due, so these are all.
    for (i, at) in times.iter().enumerate() {
        let within = times[i..].iter().take_while(|t| **t < *at + secs(2)).count();
        assert!(within <= 12, "{within} in 2 seconds");
    }
}

#[test]
fn receipts() {
    let (mut layer, _) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let long = body(20 * PART);
    let part = |n| wire::part(&id(1), &long, n).unwrap();
    let shows = |n: usize| wire::receipt(&id(1), Status::Incomplete(&bitmap(20, |i| i < n)));
    let mut give = |layer: &mut Messages<Mem>, content: Vec<u8>, at| {
        layer.receive(PEER, &content, at);
        layer.poll(&mut tap, at);
        tap.take().1
    };
    let at = secs(1);
    assert_eq!(give(&mut layer, part(0), at), [shows(1)], "the first part");
    for n in 1..8 {
        assert!(give(&mut layer, part(n), at).is_empty());
    }
    assert_eq!(give(&mut layer, part(8), at), [shows(9)], "8 new ones");
    assert!(give(&mut layer, part(9), at + ms(999)).is_empty());
    assert_eq!(give(&mut layer, part(10), at + ms(1000)), [shows(11)], "a second later");
    assert_eq!(give(&mut layer, part(3), at + ms(1001)), [shows(11)], "one that had arrived");
    for n in 11..19 {
        give(&mut layer, part(n), at + ms(1002));
    }
    assert!(give(&mut layer, part(19), at + ms(1003)).is_empty(), "complete, and not decided");
    assert_eq!(give(&mut layer, part(19), at + secs(5)), [shows(20)]);
    assert!(matches!(layer.poll_event(), Some(Event::Message(_))));
    assert_eq!(layer.poll_event(), None, "offered once");
    assert!(layer.accept(PEER, &id(1)).unwrap());
    assert!(!layer.accept(PEER, &id(1)).unwrap() && !layer.refuse(PEER, &id(1)).unwrap());
    let accepted = wire::receipt(&id(1), Status::Accepted);
    assert_eq!(give(&mut layer, vec![2], at + secs(6)), std::slice::from_ref(&accepted));
    assert!(give(&mut layer, vec![2], at + secs(9)).is_empty(), "made once");
    assert_eq!(give(&mut layer, part(7), at + secs(10)), [accepted], "and for each part after it");

    // With no session: only final ones, within their credit.
    let (mut layer, _) = self::layer(Options::new(APP));
    let mut tap = Tap::offline();
    for n in 0..2 {
        layer.receive(PEER, &wire::part(&id(1), &body(2 * PART), n).unwrap(), secs(1));
        layer.receive(PEER, &wire::part(&id(1), &body(2 * PART), n).unwrap(), secs(1));
    }
    layer.poll(&mut tap, secs(1));
    assert!(tap.sent.is_empty());
    layer.accept(PEER, &id(1)).unwrap();
    tap.state.next_counter = 48;
    layer.poll(&mut tap, secs(1));
    assert!(tap.sent.is_empty());
    tap.state.acknowledged = 1;
    layer.poll(&mut tap, secs(1));
    assert_eq!(tap.take().1.len(), 1);
}

#[test]
fn a_smaller_size_limit() {
    let (mut layer, _) = layer(Options { max_parts: 2, ..Options::new(APP) });
    let mut tap = Tap::session();
    layer.receive(PEER, &wire::part(&id(1), &body(2 * PART + 1), 1).unwrap(), secs(1));
    layer.poll(&mut tap, secs(1));
    assert_eq!(tap.take().1, [wire::receipt(&id(1), Status::Refused(2))]);
    layer.receive(PEER, &wire::part(&id(2), &body(2 * PART), 1).unwrap(), secs(1));
    layer.receive(PEER, &wire::part(&id(2), &body(2 * PART), 0).unwrap(), secs(1));
    assert_eq!(layer.offered().len(), 1);
}

#[test]
fn refusals_reach_the_sender() {
    let (mut layer, _) = layer(Options::new(APP));
    for (reason, refusal) in
        [(1, Refusal::NotWanted), (2, Refusal::TooLarge), (0, Refusal::NotWanted), (77, Refusal::NotWanted)]
    {
        let id = layer.send(PEER, APP, b"x").unwrap();
        layer.receive(PEER, &wire::receipt(&id, Status::Refused(reason)), secs(1));
        let outcome = Outcome::Refused(refusal);
        assert_eq!(layer.poll_event(), Some(Event::Ended { peer: PEER, id, outcome }));
        assert_eq!(layer.state(PEER, &id), Some(State::Ended(Ending::Receipt(outcome))));
        // A final receipt ends it: a later one says nothing.
        layer.receive(PEER, &wire::receipt(&id, Status::Accepted), secs(1));
        assert_eq!(layer.poll_event(), None);
    }
}

#[test]
fn the_last_1024_are_remembered() {
    let (mut layer, disk) = layer(Options::new(APP));
    let number = |n: u32| {
        let mut id = [0; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        MessageId(id)
    };
    let whole = body(60);
    let give = |layer: &mut Messages<Mem>, n: u32| {
        layer.receive(PEER, &wire::part(&number(n), &whole, 0).unwrap(), secs(1));
        matches!(layer.poll_event(), Some(Event::Message(_)))
    };
    for n in 0..1025 {
        assert!(give(&mut layer, n));
        // A repeat of the oldest does not renew it.
        assert!(n == 0 || n > 1023 || !give(&mut layer, 0));
        layer.accept(PEER, &number(n)).unwrap();
    }
    assert!(!give(&mut layer, 1), "remembered");
    let mut layer = Messages::start(disk.clone(), Options::new(APP), secs(1)).unwrap();
    assert!(!give(&mut layer, 1), "and after a restart");
    assert!(give(&mut layer, 0), "forgotten");
    // What is owed is forgotten with it: 1024 receipts at most.
    let mut tap = Tap::session();
    loop {
        tap.state.run = 0;
        let before = tap.sent.len();
        layer.poll(&mut tap, secs(1));
        if tap.sent.len() == before {
            break;
        }
    }
    assert_eq!(tap.take().1.len(), 1024);
}

#[test]
fn failed_writes() {
    let (mut layer, disk) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let mine = layer.send(PEER, APP, b"stored").unwrap();
    disk.0.borrow_mut().fail = true;
    assert_eq!(layer.send(PEER, APP, b"x"), Err(mdp_messages::SendError::Storage));
    assert!(layer.cancel(PEER, &mine).is_err());
    assert_eq!(layer.unfinished(PEER), [mine]);
    // A message is offered although it could not be kept, and is not
    // acknowledged before it is stored that it was taken.
    layer.receive(PEER, &wire::part(&id(1), &body(60), 0).unwrap(), secs(1));
    assert!(matches!(layer.poll_event(), Some(Event::Message(_))));
    assert!(layer.accept(PEER, &id(1)).is_err());
    layer.poll(&mut tap, secs(1));
    assert!(tap.take().1.is_empty());
    disk.0.borrow_mut().fail = false;
    assert_eq!(layer.accept(PEER, &id(1)), Ok(true));
    layer.poll(&mut tap, secs(1));
    assert_eq!(tap.take().1.len(), 1);
}

#[test]
fn an_undecided_message_is_offered_again_after_a_restart() {
    let (mut layer, disk) = layer(Options::new(APP));
    layer.receive(PEER, &wire::part(&id(1), &body(60), 0).unwrap(), secs(1));
    let first = layer.poll_event();
    let mut layer = Messages::start(disk.clone(), Options::new(APP), secs(1)).unwrap();
    assert_eq!(layer.poll_event(), first);
    assert_eq!(layer.poll_event(), None);
    // Unless its application was uninstalled.
    let mut layer = Messages::start(disk, Options::new("other"), secs(1)).unwrap();
    assert_eq!(layer.poll_event(), None);
    assert!(layer.offered().is_empty());
}

#[test]
fn a_removed_peer_leaves_nothing() {
    let (mut layer, disk) = layer(Options::new(APP));
    layer.send(PEER, APP, b"x").unwrap();
    layer.receive(PEER, &wire::part(&id(1), &body(60), 0).unwrap(), secs(1));
    assert_eq!(layer.peers(), [PEER]);
    layer.remove_peer(PEER).unwrap();
    assert!(layer.peers().is_empty() && layer.offered().is_empty() && layer.unfinished(PEER).is_empty());
    assert_eq!(layer.poll_event(), None);
    assert_eq!(disk.0.borrow().peer, Default::default());
}

/// A peer that sends whatever it likes: nothing panics, and what it makes
/// this end keep stays bounded.
#[test]
fn a_hostile_peer() {
    let mut rng = Rng::new(99);
    let (mut layer, disk) = layer(Options::new(APP));
    let mut tap = Tap::session();
    let bodies = [body(60), body(2000), body(9000), vec![9; 1200]];
    let mut largest = 0;
    for step in 0..60_000u64 {
        let now = secs(1) + ms(step * 20);
        if step % 500 == 0 && layer.unfinished(PEER).len() < 20 {
            layer.send(PEER, APP, &vec![0; 5000]).unwrap();
        }
        let mine = layer.unfinished(PEER);
        let mut body = &bodies[rng.below(4) as usize];
        let id = match rng.below(3) {
            0 if !mine.is_empty() => mine[rng.below(mine.len() as u64) as usize],
            1 => MessageId([rng.below(12) as u8; 16]),
            _ => {
                // Mostly whole messages, so that they fill what is remembered.
                if !rng.percent(1) {
                    body = &bodies[0];
                }
                MessageId(rng.bytes(16).try_into().unwrap())
            }
        };
        let mut content = match rng.below(4) {
            0 => {
                let (b, len) = (rng.next() as u8, rng.below(40) as usize);
                wire::receipt(&id, Status::Incomplete(&vec![b; len]))
            }
            1 if rng.percent(10) => wire::receipt(&id, Status::Refused(rng.next() as u8)),
            2 => [vec![2], rng.bytes(60)].concat(),
            _ => wire::part(&id, body, rng.below(wire::parts_of(body.len()) as u64) as usize).unwrap(),
        };
        if rng.percent(30) {
            let at = rng.below(content.len().min(24) as u64) as usize;
            content[at] = rng.next() as u8;
        }
        if rng.percent(5) {
            content.truncate(rng.below(content.len() as u64) as usize);
        }
        tap.state.run = rng.below(40);
        if rng.percent(1) {
            tap.state.session = rng.percent(70).then(|| rng.next());
            tap.state.acknowledged = tap.state.next_counter;
        }
        let sent = tap.sent.len();
        layer.receive(PEER, &content, now);
        layer.poll(&mut tap, now);
        assert!(tap.sent.len() - sent <= 64);
        while layer.poll_event().is_some() {}
        for m in layer.offered() {
            if rng.percent(20) {
                layer.accept(PEER, &m.id).unwrap();
            }
        }
        assert!(layer.offered().len() <= 8);
        largest = largest.max(disk.0.borrow().peer.outcomes.len());
        tap.sent.clear();
        if step % 5000 == 4999 {
            layer = Messages::start(disk.clone(), Options::new(APP), now).unwrap();
            assert!(disk.0.borrow().peer.offered.len() <= 8);
            assert!(disk.clone().load().is_ok());
        }
    }
    assert!((500..=1024).contains(&largest), "{largest}");
}
