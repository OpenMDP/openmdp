//! Two ends with the layer above a model of the endpoint, on a simulated
//! link with a fixed seed. No sockets, no clock: the test owns the time.
//!
//! The model keeps what spec 08 depends on: sessions and their run (spec
//! 02), the sealed counters `n`, `a` and `h`, both debts and the bare
//! acknowledgements they draw (spec 03), and a holder that keeps sealed
//! datagrams for an end that is away (spec 05). Unlike a real endpoint it
//! hands a repeated datagram to the layer twice, which is harder on it.
//!
//! Every datagram of the layer is checked as it is made: at most 1122
//! bytes, and with no session a part only at `n < a + 40` and a receipt only
//! at `n < a + 48`, after which the application can still seal.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use mdp_messages::wire::{self, Datagram, Status};
use mdp_messages::{
    Ending, Event, Link, LinkState, MessageId, Messages, Options, Outcome, PeerId, REMEMBER, State, Storage,
    StorageError, StoredEnding, StoredOutcome, StoredOutgoing, StoredPeer,
};

pub const APP: &str = "com.example.chat";
/// The handle each end has for the other.
pub const PEER: PeerId = PeerId(7);
pub const A: usize = 0;
pub const B: usize = 1;

pub fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

pub fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// A small generator with a fixed seed.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn percent(&mut self, p: u64) -> bool {
        self.below(100) < p
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

// ----- storage

/// When the program dies: at the `n`th write from now, before or after it
/// is durable.
#[derive(Debug, Clone, Copy)]
pub struct Crash {
    pub at: usize,
    pub after: bool,
}

#[derive(Default)]
pub struct Disk {
    pub peer: StoredPeer,
    /// Data the sending application has started, in the same transaction.
    pub started: Vec<Vec<u8>>,
    /// What the receiving application took, in the same transaction.
    pub taken: Vec<(MessageId, Vec<u8>)>,
    pub writes: usize,
    pub crash: Option<Crash>,
    /// The program has died: nothing it still does counts.
    pub dead: bool,
    /// Every write fails.
    pub fail: bool,
}

/// The program's own storage, which survives the program. It holds the
/// application's messages too, so one write can cover both.
#[derive(Clone, Default)]
pub struct Mem(pub Rc<RefCell<Disk>>);

impl Mem {
    fn write(&self, change: impl FnOnce(&mut Disk)) -> Result<(), StorageError> {
        let mut disk = self.0.borrow_mut();
        if disk.dead || disk.fail {
            return Err(StorageError);
        }
        disk.writes += 1;
        if let Some(crash) = &mut disk.crash {
            crash.at -= 1;
            if crash.at == 0 {
                let after = crash.after;
                disk.crash = None;
                disk.dead = true;
                if after {
                    change(&mut disk);
                }
                return Err(StorageError);
            }
        }
        change(&mut disk);
        Ok(())
    }
}

fn keep<T>(list: &mut Vec<T>, item: T) {
    list.push(item);
    if list.len() > REMEMBER {
        list.remove(0);
    }
}

impl Storage for Mem {
    fn load(&mut self) -> Result<Vec<(PeerId, StoredPeer)>, StorageError> {
        Ok(vec![(PEER, self.0.borrow().peer.clone())])
    }

    fn store_outgoing(&mut self, _: PeerId, message: &StoredOutgoing) -> Result<(), StorageError> {
        self.write(|d| {
            d.started.push(wire::read_body(&message.body).unwrap().1.to_vec());
            d.peer.outgoing.push(message.clone());
        })
    }

    fn end_outgoing(&mut self, _: PeerId, ending: &StoredEnding) -> Result<(), StorageError> {
        self.write(|d| {
            d.peer.outgoing.retain(|m| m.id != ending.id);
            keep(&mut d.peer.endings, *ending);
        })
    }

    fn store_offered(&mut self, _: PeerId, id: &MessageId, body: &[u8]) -> Result<(), StorageError> {
        self.write(|d| d.peer.offered.push((*id, body.to_vec())))
    }

    fn store_outcome(
        &mut self,
        _: PeerId,
        outcome: &StoredOutcome,
        taken: Option<(&str, &[u8])>,
    ) -> Result<(), StorageError> {
        assert_eq!(taken.is_some(), outcome.outcome == Outcome::Accepted);
        self.write(|d| {
            d.peer.offered.retain(|(id, _)| *id != outcome.id);
            keep(&mut d.peer.outcomes, *outcome);
            if let Some((name, data)) = taken {
                assert_eq!(name, APP);
                assert!(!d.taken.iter().any(|(id, _)| *id == outcome.id), "taken twice");
                d.taken.push((outcome.id, data.to_vec()));
            }
        })
    }

    fn receipt_made(&mut self, _: PeerId, id: &MessageId) {
        let _ = self.write(|d| {
            if let Some(o) = d.peer.outcomes.iter_mut().find(|o| o.id == *id) {
                o.owed = false;
            }
        });
    }

    fn remove_peer(&mut self, _: PeerId) -> Result<(), StorageError> {
        self.write(|d| d.peer = StoredPeer::default())
    }
}

// ----- the model of an endpoint

const W: u64 = 64;

#[derive(Debug, Clone)]
pub struct Packet {
    /// The session it was sent in, or `None` if it was sealed.
    pub session: Option<u64>,
    pub ack: u64,
    pub counter: u64,
    /// `None` for a bare acknowledgement.
    pub content: Option<Vec<u8>>,
}

/// One datagram of the layer, as made.
#[derive(Debug, Clone, Copy)]
pub struct Made {
    pub at: Duration,
    pub part: Option<(MessageId, usize)>,
    pub session: bool,
}

pub struct Fake {
    disk: Mem,
    now: Duration,
    pub session: Option<u64>,
    pub run: u64,
    pub n: u64,
    pub a: u64,
    pub h: u64,
    sealed_debt: u64,
    session_debt: u64,
    /// Whether a datagram has a destination.
    pub route: bool,
    /// Whether the endpoint wants a session.
    pub wants: bool,
    out: Vec<Packet>,
    pub made: Vec<Made>,
}

impl Fake {
    fn new(disk: Mem) -> Self {
        Self {
            disk,
            now: Duration::ZERO,
            session: None,
            run: 0,
            n: 0,
            a: 0,
            h: 0,
            sealed_debt: 0,
            session_debt: 0,
            route: true,
            wants: false,
            out: Vec::new(),
            made: Vec::new(),
        }
    }

    fn emit(&mut self, content: Option<Vec<u8>>) {
        let session = self.session;
        let counter = if session.is_some() {
            self.run += 1;
            self.session_debt = 0;
            0
        } else {
            self.sealed_debt = 0;
            self.n += 1;
            self.n - 1
        };
        self.out.push(Packet { session, ack: self.h, counter, content });
        if self.run >= W {
            self.end_session();
        }
    }

    pub fn end_session(&mut self) {
        self.session = None;
        self.run = 0;
        self.session_debt = 0;
    }

    /// The bookkeeping of a datagram that opens. Returns its content.
    fn open(&mut self, packet: &Packet) -> Option<Vec<u8>> {
        if packet.session.is_some() && packet.session != self.session {
            return None;
        }
        self.a = self.a.max(packet.ack.min(self.n));
        if packet.session.is_some() {
            self.run = 0;
            self.session_debt += u64::from(packet.content.is_some());
        } else {
            self.h = self.h.max(packet.counter + 1);
            self.sealed_debt += u64::from(packet.content.is_some());
        }
        packet.content.clone()
    }

    /// The debts, after the content was acted on.
    fn settle(&mut self) {
        if self.session.is_some() && self.session_debt >= W / 8 {
            self.emit(None);
        }
        if self.sealed_debt >= W / 2 && self.n < self.a + 2 * W {
            let session = self.session.take();
            self.emit(None);
            self.session = session;
        }
    }
}

impl Link for Fake {
    fn tick(&mut self, now: Duration) {
        self.now = now;
    }

    fn state(&self, peer: PeerId) -> Option<LinkState> {
        assert_eq!(peer, PEER);
        Some(LinkState { session: self.session, run: self.run, next_counter: self.n, acknowledged: self.a })
    }

    fn send(&mut self, _: PeerId, content: &[u8], now: Duration) -> bool {
        assert!(content.len() <= 1122);
        self.wants |= self.session.is_none();
        if self.disk.0.borrow().dead || !self.route || self.session.is_none() && self.n >= self.a + W {
            return false;
        }
        let part = match wire::read(content).expect("a datagram of this layer") {
            Datagram::Part { id, part, .. } => Some((id, part)),
            Datagram::Receipt { status, .. } => {
                assert!(self.session.is_some() || !matches!(status, Status::Incomplete(_)));
                None
            }
        };
        if self.session.is_none() {
            assert!(self.n < self.a + if part.is_some() { 40 } else { 48 }, "over the offline credit");
        }
        self.made.push(Made { at: now, part, session: self.session.is_some() });
        self.emit(Some(content.to_vec()));
        true
    }

    fn want_session(&mut self, _: PeerId, _: Duration) {
        self.wants = true;
    }

    fn expects_answer(&mut self, _: PeerId, _: Duration, _: Duration) {}
}

// ----- two ends

/// What the receiving application does with a message offered to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    TakesAfter(Duration),
    Refuses,
    NeverDecides,
}

pub struct End {
    pub layer: Messages<Mem>,
    pub link: Fake,
    pub disk: Mem,
    pub options: Options,
    pub app: App,
    pub away: bool,
    /// Messages the application still has to start.
    pub todo: Vec<Vec<u8>>,
    pub offered: BTreeMap<MessageId, usize>,
    pub ended: Vec<(MessageId, Outcome)>,
    decide: Vec<(Duration, MessageId)>,
    pub crashes: usize,
    /// Crash again at every such write.
    pub crash_every: Option<Crash>,
}

type Drop = Box<dyn FnMut(usize, &Packet, Duration) -> bool>;

pub struct Sim {
    pub now: Duration,
    pub ends: [End; 2],
    pub rng: Rng,
    /// Percent of packets lost, and percent delivered twice.
    pub loss: u64,
    pub repeat: u64,
    /// One way, and at random up to this much more, which reorders.
    pub delay: Duration,
    pub jitter: Duration,
    pub path: bool,
    pub handshakes: bool,
    /// Whether a holder keeps sealed datagrams for an end that is away.
    pub holder: bool,
    /// The test's own rule for losing a packet from an end.
    pub drop: Drop,
    wire: BTreeMap<(Duration, u64), (usize, Packet)>,
    held: Vec<(usize, Packet)>,
    sequence: u64,
    sessions: u64,
    handshake: Option<Duration>,
}

impl Sim {
    pub fn new(seed: u64) -> Self {
        let end = || {
            let disk = Mem::default();
            let options = Options::new(APP);
            End {
                layer: Messages::start(disk.clone(), options.clone(), Duration::ZERO).unwrap(),
                link: Fake::new(disk.clone()),
                disk,
                options,
                app: App::TakesAfter(Duration::ZERO),
                away: false,
                todo: Vec::new(),
                offered: BTreeMap::new(),
                ended: Vec::new(),
                decide: Vec::new(),
                crashes: 0,
                crash_every: None,
            }
        };
        Self {
            now: secs(1000),
            ends: [end(), end()],
            rng: Rng::new(seed),
            loss: 0,
            repeat: 0,
            delay: ms(20),
            jitter: Duration::ZERO,
            path: true,
            handshakes: true,
            holder: false,
            drop: Box::new(|_, _, _| false),
            wire: BTreeMap::new(),
            held: Vec::new(),
            sequence: 0,
            sessions: 0,
            handshake: None,
        }
    }

    /// Both ends have the same new session.
    pub fn connect(&mut self) {
        self.sessions += 1;
        for end in &mut self.ends {
            end.link.end_session();
            end.link.session = Some(self.sessions);
            end.link.wants = false;
        }
        self.settle(A);
        self.settle(B);
    }

    pub fn send(&mut self, from: usize, data: &[u8]) -> MessageId {
        let id = self.ends[from].layer.send(PEER, APP, data).unwrap();
        self.settle(from);
        id
    }

    pub fn state(&self, end: usize, id: &MessageId) -> Option<State> {
        self.ends[end].layer.state(PEER, id)
    }

    pub fn accepted(&self, end: usize, id: &MessageId) -> bool {
        self.state(end, id) == Some(State::Ended(Ending::Receipt(Outcome::Accepted)))
    }

    pub fn taken(&self, end: usize) -> Vec<Vec<u8>> {
        self.ends[end].disk.0.borrow().taken.iter().map(|(_, data)| data.clone()).collect()
    }

    /// The program at `end` ends and starts again from its storage. With
    /// `whole`, the endpoint below loses its session too.
    pub fn restart(&mut self, end: usize, whole: bool) {
        let e = &mut self.ends[end];
        e.disk.0.borrow_mut().dead = false;
        e.layer = Messages::start(e.disk.clone(), e.options.clone(), self.now).unwrap();
        e.decide.clear();
        e.offered.clear();
        if whole {
            e.link.end_session();
        }
        self.settle(end);
    }

    /// What a driver does after anything has happened at an end.
    pub fn settle(&mut self, i: usize) {
        let now = self.now;
        if self.ends[i].away {
            return;
        }
        loop {
            let e = &mut self.ends[i];
            e.layer.poll(&mut e.link, now);
            let mut busy = false;
            while let Some(event) = e.layer.poll_event() {
                if e.disk.0.borrow().dead {
                    break;
                }
                match event {
                    Event::Message(m) => {
                        assert_eq!((m.peer, m.application.as_str()), (PEER, APP));
                        assert!(!e.disk.0.borrow().taken.iter().any(|(id, _)| *id == m.id), "offered after it was taken");
                        let times = e.offered.entry(m.id).or_default();
                        *times += 1;
                        assert_eq!(*times, 1, "offered twice");
                        match e.app {
                            App::TakesAfter(wait) => e.decide.push((now + wait, m.id)),
                            App::Refuses => {
                                let _ = e.layer.refuse(PEER, &m.id);
                            }
                            App::NeverDecides => {}
                        }
                        busy = true;
                    }
                    Event::Ended { peer, id, outcome } => {
                        assert_eq!(peer, PEER);
                        e.ended.push((id, outcome));
                        busy = true;
                    }
                }
            }
            while let Some(at) = e.decide.iter().position(|(at, _)| *at <= now) {
                let (_, id) = e.decide.remove(at);
                let _ = e.layer.accept(PEER, &id);
                busy = true;
            }
            // The application starts what it has to, as far as it may.
            let started = e.disk.0.borrow().started.clone();
            e.todo.retain(|data| !started.contains(data));
            while !e.todo.is_empty() && !e.disk.0.borrow().dead {
                if e.layer.send(PEER, APP, &e.todo[0]).is_err() {
                    break;
                }
                e.todo.remove(0);
                busy = true;
            }
            if e.disk.0.borrow().dead {
                e.crashes += 1;
                e.disk.0.borrow_mut().crash = e.crash_every;
                self.collect(i);
                return self.restart(i, true);
            }
            if !busy {
                break;
            }
        }
        self.ends[i].link.settle();
        self.collect(i);
        if self.handshakes && self.path && self.handshake.is_none() {
            let wanted = |e: &End| !e.away && e.link.wants && e.link.session.is_none();
            if self.ends.iter().any(wanted) && !self.ends.iter().any(|e| e.away) {
                self.handshake = Some(now + self.delay * 2);
            }
        }
    }

    /// Puts what an end has made on the wire.
    fn collect(&mut self, from: usize) {
        for packet in std::mem::take(&mut self.ends[from].link.out) {
            let to = 1 - from;
            if (self.drop)(from, &packet, self.now) {
                continue;
            }
            if self.ends[to].away || !self.path {
                if self.holder && packet.session.is_none() {
                    self.held.push((to, packet));
                }
                continue;
            }
            if self.rng.percent(self.loss) {
                continue;
            }
            let copies = 1 + usize::from(self.rng.percent(self.repeat));
            for _ in 0..copies {
                let jitter = self.rng.below(self.jitter.as_millis() as u64 + 1);
                self.sequence += 1;
                self.wire.insert((self.now + self.delay + ms(jitter), self.sequence), (to, packet.clone()));
            }
        }
    }

    /// The end is back, and gets what a holder kept for it.
    pub fn back(&mut self, end: usize) {
        self.ends[end].away = false;
        for (to, packet) in std::mem::take(&mut self.held) {
            if to == end {
                self.sequence += 1;
                self.wire.insert((self.now + self.delay, self.sequence), (to, packet));
            } else {
                self.held.push((to, packet));
            }
        }
        self.settle(end);
    }

    pub fn deliver(&mut self, to: usize, packet: &Packet) {
        if self.ends[to].away {
            return;
        }
        let e = &mut self.ends[to];
        if let Some(content) = e.link.open(packet) {
            assert!(e.layer.receive(PEER, &content, self.now));
        }
        self.settle(to);
    }

    /// Runs until `until` or until `done`. Returns whether `done`.
    pub fn run(&mut self, until: Duration, mut done: impl FnMut(&Sim) -> bool) -> bool {
        self.settle(A);
        self.settle(B);
        let mut rounds = 0u64;
        while !done(self) {
            rounds += 1;
            assert!(rounds < 3_000_000, "it spins");
            let timers = self.ends.iter().filter(|e| !e.away).flat_map(|e| {
                let decide = e.decide.iter().map(|(at, _)| *at).min();
                [e.layer.next_timer(), decide]
            });
            let next = timers.chain([self.wire.keys().next().map(|k| k.0), self.handshake]).flatten().min();
            let Some(next) = next.filter(|at| *at <= until) else {
                self.now = until;
                return done(self);
            };
            assert!(next >= self.now, "a timer in the past");
            self.now = next;
            if self.handshake.is_some_and(|at| at <= next) {
                self.handshake = None;
                if self.path && !self.ends.iter().any(|e| e.away) {
                    // Two sealed datagrams each way, all opened.
                    for e in &mut self.ends {
                        e.link.n += 2;
                    }
                    let n = [A, B].map(|i| self.ends[i].link.n);
                    for (e, theirs) in self.ends.iter_mut().zip([n[B], n[A]]) {
                        e.link.h = theirs;
                        e.link.a = e.link.n;
                    }
                    self.connect();
                }
                continue;
            }
            if let Some(entry) = self.wire.first_entry()
                && entry.key().0 <= next
            {
                let (to, packet) = entry.remove();
                self.deliver(to, &packet);
                continue;
            }
            self.settle(A);
            self.settle(B);
        }
        true
    }

    pub fn run_for(&mut self, time: Duration) {
        self.run(self.now + time, |_| false);
    }

    pub fn idle(&self) -> bool {
        self.ends.iter().all(|e| e.todo.is_empty() && e.layer.unfinished(PEER).is_empty())
    }
}
