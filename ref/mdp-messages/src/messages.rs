//! The layer: every peer's messages, their storage, and what is told to the
//! application.

use core::fmt;
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use mdp::endpoint::PeerId;

use crate::link::{Link, LinkState};
use crate::receive::{Arrival, Receiver};
use crate::send::Sender;
use crate::storage::{Ending, Outcome, Refusal, Storage, StorageError, StoredEnding, StoredOutcome, StoredOutgoing};
use crate::wire::{self, Datagram, MessageId, PARTS_MAX, Status};
use crate::{FIRST_WAIT, OPEN_MAX, RECEIPT_CREDIT};

/// While a message waits and there is no session, [`Messages::poll`] is due
/// at least this often: the endpoint forgets that something waits after 30
/// seconds (spec 05).
const WANT_AGAIN: Duration = Duration::from_secs(15);

/// An application of this endpoint that takes messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    /// Its name ([`wire::is_name`]).
    pub name: String,
    /// The peers it takes messages from, or `None` for every peer.
    pub peers: Option<Vec<PeerId>>,
}

impl Application {
    /// An application that takes messages from every peer.
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), peers: None }
    }
}

/// What the layer is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The applications installed here, running or not. A message for any
    /// other name is refused.
    pub applications: Vec<Application>,
    /// The largest message taken, in parts of [`wire::PART`] bytes. A larger
    /// one is refused at its first part.
    pub max_parts: usize,
}

impl Options {
    /// One application that takes messages from every peer, of any size.
    pub fn new(application: impl Into<String>) -> Self {
        Self { applications: vec![Application::new(application)], max_parts: PARTS_MAX }
    }
}

/// Why a message was not started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// The application name is not one: 1 to 64 bytes from `a-z`, `0-9`,
    /// `.`, `-` and `_`.
    Name,
    /// The name and the data need more than [`PARTS_MAX`] parts.
    TooLarge,
    /// The peer has [`crate::UNFINISHED_MAX`] unfinished messages. Try again
    /// when one ends.
    TooMany,
    /// The oldest unfinished message is older than the last
    /// [`crate::START_SPAN`] started. Try again when it ends, or cancel it.
    OldestWaits,
    /// The message could not be stored.
    Storage,
    /// The system gave no random bytes for an id.
    Random,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Name => "not an application name",
            Self::TooLarge => "the message is too large",
            Self::TooMany => "too many unfinished messages to this peer",
            Self::OldestWaits => "the oldest unfinished message to this peer must end first",
            Self::Storage => "the message could not be stored",
            Self::Random => "the random generator failed",
        })
    }
}

impl std::error::Error for SendError {}

/// The state of a message this endpoint started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// It has not ended. The layer never gives up by itself.
    Waiting,
    /// It has ended.
    Ended(Ending),
}

/// A whole message from a peer.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    /// Who sent it.
    pub peer: PeerId,
    /// Its id. The same one means the same message.
    pub id: MessageId,
    /// The application it is for.
    pub application: String,
    /// The data, as it was given to [`Messages::send`].
    pub data: Vec<u8>,
}

/// Prints the length of the data, never the data.
impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Message(peer {}, {}, for {}, {} bytes)", self.peer, self.id, self.application, self.data.len())
    }
}

/// Something the application is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A message for one of the applications. It stays open until
    /// [`Messages::accept`] or [`Messages::refuse`]. Eight open messages
    /// from a peer keep out its next.
    Message(Message),
    /// The peer's final receipt for a message this endpoint sent.
    Ended {
        /// The peer it was sent to.
        peer: PeerId,
        /// Which message.
        id: MessageId,
        /// What became of it.
        outcome: Outcome,
    },
}

#[derive(Default)]
struct Peer {
    sender: Sender,
    receiver: Receiver,
    next: Option<Duration>,
}

/// A datagram of this layer, chosen but not yet offered to the endpoint.
enum Next {
    Final(MessageId),
    Incomplete(MessageId),
    Part(crate::send::Pick),
}

/// The message layer of one endpoint. See the crate documentation for how it
/// is driven.
pub struct Messages<S: Storage> {
    storage: S,
    options: Options,
    peers: BTreeMap<PeerId, Peer>,
    events: VecDeque<Event>,
    clock: Duration,
}

impl<S: Storage> Messages<S> {
    /// Takes up what `storage` holds. Messages not yet accepted or refused
    /// are offered again.
    pub fn start(mut storage: S, options: Options, now: Duration) -> Result<Self, StorageError> {
        let stored = storage.load()?;
        let mut layer = Self { storage, options, peers: BTreeMap::new(), events: VecDeque::new(), clock: now };
        for (peer, mut stored) in stored {
            stored.outgoing.retain(|m| (1..=PARTS_MAX).contains(&wire::parts_of(m.body.len())));
            let receiver = Receiver { outcomes: stored.outcomes.into(), ..Receiver::default() };
            let sender = Sender::load(stored.outgoing, stored.endings);
            layer.peers.insert(peer, Peer { sender, receiver, next: None });
            for (id, body) in stored.offered.into_iter().take(OPEN_MAX) {
                layer.complete(peer, id, body, false);
            }
        }
        Ok(layer)
    }

    // ----- the sending application

    /// Starts a message to `peer` for its application `application`. It is
    /// stored, then sent from the next [`Self::poll`] on, until
    /// [`Event::Ended`] or [`Self::cancel`].
    pub fn send(&mut self, peer: PeerId, application: &str, data: &[u8]) -> Result<MessageId, SendError> {
        if !wire::is_name(application) {
            return Err(SendError::Name);
        }
        if data.len() > wire::BODY_MAX - 1 - application.len() {
            return Err(SendError::TooLarge);
        }
        let body = wire::body(application, data).ok_or(SendError::Name)?;
        let order = self.peers.get(&peer).map_or(Ok(0), |p| p.sender.may_start())?;
        let mut id = MessageId([0; 16]);
        getrandom::getrandom(&mut id.0).map_err(|_| SendError::Random)?;
        let message = StoredOutgoing { id, order, body };
        if self.storage.store_outgoing(peer, &message).is_err() {
            // The failed write may have become durable all the same.
            let _ = self.storage.end_outgoing(peer, &StoredEnding { id, order, ending: Ending::Cancelled });
            return Err(SendError::Storage);
        }
        self.peers.entry(peer).or_default().sender.start(message);
        Ok(id)
    }

    /// Sends no more of a message. The peer may already have taken it.
    /// Returns `false` if it is not unfinished. If the storage fails the
    /// message goes on.
    pub fn cancel(&mut self, peer: PeerId, id: &MessageId) -> Result<bool, StorageError> {
        self.end(peer, id, Ending::Cancelled)
    }

    /// The state of a message to `peer`: known while it is unfinished, and
    /// for the last [`crate::REMEMBER`] that ended, also after a restart.
    pub fn state(&self, peer: PeerId, id: &MessageId) -> Option<State> {
        let sender = &self.peers.get(&peer)?.sender;
        if sender.find(id).is_some() {
            return Some(State::Waiting);
        }
        sender.endings.iter().rev().find(|e| e.id == *id).map(|e| State::Ended(e.ending))
    }

    /// The unfinished messages to `peer`, in the order they were started.
    pub fn unfinished(&self, peer: PeerId) -> Vec<MessageId> {
        self.peers.get(&peer).map(|p| p.sender.unfinished.iter().map(|m| m.id).collect()).unwrap_or_default()
    }

    fn end(&mut self, peer: PeerId, id: &MessageId, ending: Ending) -> Result<bool, StorageError> {
        let Some(sender) = self.peers.get_mut(&peer).map(|p| &mut p.sender) else { return Ok(false) };
        let Some(order) = sender.find(id).map(|m| m.order) else { return Ok(false) };
        let ending = StoredEnding { id: *id, order, ending };
        let stored = self.storage.end_outgoing(peer, &ending);
        // A final receipt ends the message whether or not that is stored.
        // If not, it is sent again after a restart, and the peer, which
        // remembers it, answers the same.
        if ending.ending == Ending::Cancelled {
            stored?;
        }
        sender.end(ending);
        Ok(true)
    }

    // ----- the receiving application

    /// The application has made the message its own (see the crate
    /// documentation). This is stored, and then the sender is told. Returns
    /// `false` if no such message is offered. If the storage fails the
    /// message is still offered: call this again.
    pub fn accept(&mut self, peer: PeerId, id: &MessageId) -> Result<bool, StorageError> {
        self.decide(peer, id, Outcome::Accepted)
    }

    /// The application does not want the message. As [`Self::accept`].
    pub fn refuse(&mut self, peer: PeerId, id: &MessageId) -> Result<bool, StorageError> {
        self.decide(peer, id, Outcome::Refused(Refusal::NotWanted))
    }

    fn decide(&mut self, peer: PeerId, id: &MessageId, outcome: Outcome) -> Result<bool, StorageError> {
        let Some(receiver) = self.peers.get_mut(&peer).map(|p| &mut p.receiver) else { return Ok(false) };
        let Some(body) = receiver.entry(id).and_then(|e| e.whole()) else { return Ok(false) };
        let taken = wire::read_body(body).filter(|_| outcome == Outcome::Accepted);
        let outcome = StoredOutcome { id: *id, outcome, owed: true };
        self.storage.store_outcome(peer, &outcome, taken)?;
        receiver.finish(outcome);
        Ok(true)
    }

    /// The messages offered and neither accepted nor refused, for an
    /// application that has lost an [`Event::Message`].
    pub fn offered(&self) -> Vec<Message> {
        let mut all = Vec::new();
        for (peer, p) in &self.peers {
            for entry in &p.receiver.open {
                if let Some((name, data)) = entry.whole().and_then(wire::read_body) {
                    all.push(Message { peer: *peer, id: entry.id, application: name.into(), data: data.into() });
                }
            }
        }
        all
    }

    /// Installs an application, or replaces the one of that name.
    pub fn set_application(&mut self, application: Application) {
        self.remove_application(&application.name);
        self.options.applications.push(application);
    }

    /// Uninstalls an application. Messages for it that arrive from now on
    /// are refused. Those already offered still wait for a decision.
    pub fn remove_application(&mut self, name: &str) {
        self.options.applications.retain(|a| a.name != name);
    }

    fn wanted(&self, peer: PeerId, name: &str) -> bool {
        let takes = |a: &Application| a.peers.as_ref().is_none_or(|peers| peers.contains(&peer));
        self.options.applications.iter().any(|a| a.name == name && takes(a))
    }

    // ----- the driver

    /// Takes in application data that arrived from `peer`. Returns whether
    /// it is of this layer: if not, it is the application's own. Call
    /// [`Self::poll`] next: a receipt it draws is made there or not at all.
    pub fn receive(&mut self, peer: PeerId, content: &[u8], now: Duration) -> bool {
        if content.first() != Some(&wire::FORMAT) {
            return false;
        }
        let now = self.at(now);
        match wire::read(content) {
            None => {}
            Some(Datagram::Receipt { id, status }) => self.receipt(peer, id, status, now),
            Some(Datagram::Part { id, part, parts, bytes }) => {
                let receiver = &mut self.peers.entry(peer).or_default().receiver;
                match receiver.part(id, part, parts, bytes, self.options.max_parts, now) {
                    Arrival::Nothing => {}
                    Arrival::TooLarge => self.refuse_unasked(peer, id, Refusal::TooLarge),
                    Arrival::Complete(body) => self.complete(peer, id, body, true),
                }
            }
        }
        true
    }

    fn receipt(&mut self, peer: PeerId, id: MessageId, status: Status<'_>, now: Duration) {
        let outcome = match status {
            Status::Incomplete(bitmap) => {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.sender.incomplete(&id, bitmap, now);
                }
                return;
            }
            Status::Accepted => Outcome::Accepted,
            Status::Refused(2) => Outcome::Refused(Refusal::TooLarge),
            Status::Refused(_) => Outcome::Refused(Refusal::NotWanted),
        };
        if let Ok(true) = self.end(peer, &id, Ending::Receipt(outcome)) {
            self.events.push_back(Event::Ended { peer, id, outcome });
        }
    }

    /// Every part of a message is here: refuse it, or offer it once.
    fn complete(&mut self, peer: PeerId, id: MessageId, body: Vec<u8>, store: bool) {
        let read = wire::read_body(&body).filter(|(name, _)| self.wanted(peer, name));
        let Some((name, data)) = read else { return self.refuse_unasked(peer, id, Refusal::NotWanted) };
        let message = Message { peer, id, application: name.into(), data: data.into() };
        if store {
            // Not stored, it is only offered from memory: the sender has it.
            let _ = self.storage.store_offered(peer, &id, &body);
        }
        self.peers.entry(peer).or_default().receiver.completed(id, body, self.clock);
        self.events.push_back(Event::Message(message));
    }

    /// Refuses a message the application is not asked about. A failed write
    /// costs only that a repeat after a restart is refused anew.
    fn refuse_unasked(&mut self, peer: PeerId, id: MessageId, refusal: Refusal) {
        let outcome = StoredOutcome { id, outcome: Outcome::Refused(refusal), owed: true };
        let _ = self.storage.store_outcome(peer, &outcome, None);
        self.peers.entry(peer).or_default().receiver.finish(outcome);
    }

    /// Sends what can be sent now, through `link`. Call it after everything
    /// that can change that (see the crate documentation) and at the reading
    /// [`Self::next_timer`] gives.
    pub fn poll(&mut self, link: &mut impl Link, now: Duration) {
        let now = self.at(now);
        link.tick(now);
        for (peer, p) in &mut self.peers {
            p.next = None;
            // The state is read again before each datagram: the one before
            // it may have ended the session or used the last credit.
            while let Some(state) = link.state(*peer) {
                p.sender.observe(state, now);
                let Some((next, content)) = p.next(state, now) else {
                    p.finish_poll(*peer, link, state, now);
                    break;
                };
                let made = link.send(*peer, &content, now);
                match next {
                    Next::Final(id) if made => {
                        p.receiver.made(&id);
                        self.storage.receipt_made(*peer, &id);
                    }
                    Next::Final(_) => p.receiver.retry = Some(now.saturating_add(FIRST_WAIT)),
                    Next::Incomplete(id) if made => p.receiver.showed(&id, now),
                    Next::Incomplete(_) => {}
                    Next::Part(pick) => {
                        p.sender.offered(pick, made, state, now);
                        if let Some(since) = p.sender.overdue(pick) {
                            link.expects_answer(*peer, since, now);
                        }
                    }
                }
            }
        }
    }

    /// The next thing to tell the application, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The earliest timer reading at which [`Self::poll`] has something to
    /// do because of time alone, as of the last `poll`.
    pub fn next_timer(&self) -> Option<Duration> {
        self.peers.values().filter_map(|p| p.next).min()
    }

    /// Forgets everything about a peer, here and in storage. For a pair that
    /// was removed.
    pub fn remove_peer(&mut self, peer: PeerId) -> Result<(), StorageError> {
        self.peers.remove(&peer);
        self.events.retain(|event| match event {
            Event::Message(message) => message.peer != peer,
            Event::Ended { peer: of, .. } => *of != peer,
        });
        self.storage.remove_peer(peer)
    }

    /// The peers the layer holds something about. One that the endpoint has
    /// no pair for was removed while the program stopped: see
    /// [`Self::remove_peer`].
    pub fn peers(&self) -> Vec<PeerId> {
        self.peers.keys().copied().collect()
    }

    /// The storage.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// A reading lower than an earlier one is treated as equal to it.
    fn at(&mut self, now: Duration) -> Duration {
        self.clock = self.clock.max(now);
        self.clock
    }
}

impl Peer {
    /// Chooses the next datagram: receipts, then parts.
    fn next(&mut self, state: LinkState, now: Duration) -> Option<(Next, Vec<u8>)> {
        let quiet = self.sender.is_quiet(state);
        if state.session.is_none() || quiet {
            // It cannot be made now, so it is dropped.
            self.receiver.drop_incomplete();
        }
        let credit = state.session.is_some() || state.next_counter < state.acknowledged.saturating_add(RECEIPT_CREDIT);
        if !quiet
            && credit
            && self.receiver.retry.is_none_or(|at| at <= now)
            && let Some(done) = self.receiver.owed()
        {
            let status = match done.outcome {
                Outcome::Accepted => Status::Accepted,
                Outcome::Refused(Refusal::NotWanted) => Status::Refused(1),
                Outcome::Refused(Refusal::TooLarge) => Status::Refused(2),
            };
            return Some((Next::Final(done.id), wire::receipt(&done.id, status)));
        }
        if let Some((id, bitmap)) = self.receiver.take_incomplete() {
            return Some((Next::Incomplete(id), wire::receipt(&id, Status::Incomplete(&bitmap))));
        }
        let pick = self.sender.pick(state, now)?;
        Some((Next::Part(pick), self.sender.datagram(pick)?))
    }

    /// Nothing more can be sent now: asks for a session if one is needed,
    /// and notes when to look again.
    fn finish_poll(&mut self, peer: PeerId, link: &mut impl Link, state: LinkState, now: Duration) {
        let mut next = self.sender.next_timer(state, now);
        let mut at = |time: Duration| next = Some(next.map_or(time, |t| t.min(time)));
        if let Some(retry) = self.receiver.retry.filter(|at| *at > now && self.receiver.owed().is_some()) {
            at(retry);
        }
        if state.session.is_none() && !self.sender.unfinished.is_empty() {
            link.want_session(peer, now);
            at(now.saturating_add(WANT_AGAIN));
        }
        self.next = next;
    }
}
