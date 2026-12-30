//! The driver thread: a port of the `run` loop of `mdp-demo`
//! (`ref/mdp/src/bin/mdp-demo.rs`), with commands from a channel in place
//! of typed lines and events to a queue in place of printed ones.
//!
//! Differences from the demo, each on purpose:
//!
//! - **Drain order.** After every call that can produce output, the driver
//!   takes out introduction notices first, then packets, then events, as
//!   the module documentation of `mdp::endpoint` says (a first endpoint's
//!   code is queued before the payload up it depends on). The demo takes
//!   packets first (`core-api.md`, gap Q1).
//! - **Outbox per peer.** A line that waits for one peer does not hold up
//!   lines for another.
//! - **Following the route.** Unless given a fixed address, the driver
//!   binds the source address the system would use toward its peers, and
//!   moves when it changes, as the demo's `/bind` does by hand.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime};

use mdp::address::{Address, Bearers, LocalNetwork, encode_hints};
use mdp::endpoint::{Endpoint, Event, FileRead, NotSent, Offer, Options, PeerId};
use mdp::handshake::Config;
use mdp::introduction::{Comparison, EndReason, EntryHandle, Notice, Role};
use mdp::pairing::{CAP_WILL_HOLD, CAP_WILL_RELAY, Ceremony, PairRecord, PairingAnswer, RespondError, State};
use mdp::rendezvous::{RelayLimit, Services};
use mdp::store::FileStore;
use mdp::udp::{Received, UdpBearer};
use mdp_messages::{
    Application, Ending, FileStorage, Link, LinkState, MessageId, Messages, Outcome, Refusal, State as Progress, StorageError,
};

use crate::reply::Reply;
use crate::route::{DEFAULT_TARGET, RouteProbe};
use crate::timer::{CountingClocks, Gap, Timer};
use crate::{
    CandidateStatus, IntroRole, MessageConfig, MessageState, NodeConfig, NodeError, NodeEvent, NodeStatus, NotSentReason, OfferedMessage,
    PairingOffer, PairingResult, PeerStatus, ServicePolicy, ServiceStatus, Via,
};

/// Ordinary events waiting for the listener, at most.
pub(crate) const EVENT_QUEUE: usize = 4096;
/// Room in the event queue beyond [`EVENT_QUEUE`] kept for introduction
/// notices, so that a listener that does not keep up cannot make the driver
/// drop a code it must show (the queue's capacity is the sum).
pub(crate) const NOTICE_RESERVE: usize = 64;
/// Commands applied in one round before the timers and the socket again.
const COMMANDS_PER_ROUND: usize = 64;
/// The shortest socket wait: the system refuses a zero timeout
/// (`UdpBearer::set_timeout` makes zero 1 ms).
const SOCKET_MINIMUM: Duration = Duration::from_millis(1);
/// The terminal error of a run that ended because an introduction code
/// could not be queued. Nothing secret.
pub(crate) const CODE_LOST: &str = "node stopped: an introduction code could not be delivered";
/// Said once in a run whose holding has failed closed.
/// True also of a node that holds nothing: its start erases what an earlier
/// run kept, and that can fail.
const HOLDING_FAILED: &str = "what the store keeps of held items is not known, so none is taken in this run; a restart reads the store again";
/// Said if the clocks that count suspended time stop working.
const CLOCK_FAILED: &str = "the clock that counts suspended time could not be read; the node goes on with one that does not";
const LOCAL_CHECK_EVERY: Duration = Duration::from_secs(2);
const LONGEST_SLEEP: Duration = Duration::from_millis(100);
/// How far the wall clock may run ahead of the monotonic timer between two
/// rounds before the driver concludes the device was suspended and the
/// timer did not count it (as `mdp-demo`). Not used with a timer that
/// counts suspended time.
const SUSPENSION: Duration = Duration::from_secs(5);
/// Lines kept per peer that cannot be sent to yet (as `mdp-demo`).
const WAITING_LINES: usize = 100;
/// Packets taken from the socket in one round before the timers again.
const PACKETS_PER_ROUND: usize = 64;
/// Places below the ordinary limit a file needs free before it is read:
/// its line, a stop, and `FileRead`. Read only while the listener is that
/// far from the limit, the file's line and `FileRead` then also have
/// [`FILE_RESERVE`], whatever else its drain gives.
const FILE_EVENTS: usize = 3;
/// Room in the event queue beyond the notices' reserve, kept for the line
/// a file carried and its `FileRead`: a file opens once, so neither may be
/// dropped (the queue's capacity is `EVENT_QUEUE + NOTICE_RESERVE +
/// FILE_RESERVE`).
pub(crate) const FILE_RESERVE: usize = 2;

/// The driver owns the endpoint and moves to its own thread: the endpoint,
/// its store and the socket must be `Send` (`core-api.md`, "Threading").
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<Endpoint<FileStore>>();
    assert_send::<UdpBearer>();
    assert_send::<Driver>();
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<crate::Node>();
};

/// The wall clock the suspension check reads: the system's, or one a test
/// controls (`test-hooks`).
pub(crate) type WallClock = Box<dyn FnMut() -> SystemTime + Send>;

/// Called just before each receive batch: `None` except in this crate's
/// tests (`test-hooks`), which use it to hold the driver there.
pub(crate) type BeforeReceive = Option<Box<dyn FnMut() + Send>>;

/// A peer's pairing payload, as the person gave it.
pub(crate) enum Payload {
    Text(String),
    Bytes(Vec<u8>),
}

/// What the caller's threads ask of the driver.
pub(crate) enum Command {
    Send { peer: u64, id: u64, data: Vec<u8> },
    Status(Reply<NodeStatus>),
    SetServices { policy: ServicePolicy, reply: Reply<ServiceStatus> },
    ServiceStatus(Reply<ServiceStatus>),
    PairingStart { v1: bool, reply: Reply<Result<PairingOffer, NodeError>> },
    PairingComplete(Payload, Reply<Result<PairingResult, NodeError>>),
    PairingRespond(Payload, Reply<Result<PairingResult, NodeError>>),
    PairingCancel,
    SetHolders { peer: u64, holders: Vec<u64>, reply: Reply<bool> },
    AcceptIntroduction(u64, Reply<bool>),
    RefuseIntroduction(u64, Reply<bool>),
    CompareIntroduction { handle: u64, matched: bool, reply: Reply<Result<Option<u64>, NodeError>> },
    Introduce { first: u64, second: u64, reply: Reply<Result<(), NodeError>> },
    RemovePair(u64, Reply<bool>),
    FileOut { peer: u64, data: Vec<u8>, reply: Reply<Result<Vec<u8>, NodeError>> },
    FileIn { content: Vec<u8>, reply: Reply<Result<bool, NodeError>> },
    SendMessage { peer: u64, application: String, data: Vec<u8>, reply: Reply<Result<String, NodeError>> },
    MessageState { peer: u64, id: String, reply: Reply<Result<Option<MessageState>, NodeError>> },
    DecideMessage { peer: u64, id: String, decision: Decision, reply: Reply<Result<bool, NodeError>> },
    UnfinishedMessages(u64, Reply<Result<Vec<String>, NodeError>>),
    OfferedMessages(Reply<Result<Vec<OfferedMessage>, NodeError>>),
    NetworkChanged,
    Stop,
}

/// What the application does with a message it sent or was offered.
pub(crate) enum Decision {
    Cancel,
    Accept,
    Refuse,
}

/// Opens the pair store. The one place the store is chosen.
///
/// With `store_root`, `FileStore::open_within` syncs the store's ancestors
/// only up to that root (gap S1, `core-api.md`): inside the Android and
/// iOS sandboxes the directories above the app's own cannot be opened, and
/// `FileStore::open`, which syncs every ancestor up to `/`, fails there.
fn open_store(config: &NodeConfig) -> Result<FileStore, NodeError> {
    let key: Option<[u8; 32]> = match &config.store_key {
        None => None,
        Some(bytes) => {
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| NodeError::Config { what: "store_key must be 32 bytes".into() })?;
            Some(arr)
        }
    };
    let opened = match (&config.store_root, key) {
        (Some(root), Some(k)) => FileStore::open_within_encrypted(root, &config.store_dir, k),
        (Some(root), None) => FileStore::open_within(root, &config.store_dir),
        (None, Some(k)) => FileStore::open_encrypted(&config.store_dir, k),
        (None, None) => FileStore::open(&config.store_dir),
    };
    opened.map_err(|e| NodeError::Store { what: format!("cannot open {}: {e}", config.store_dir) })
}

/// What a configuration of messages must be, checked before anything is
/// created. The pair store is one flat directory: nothing may be put in it.
fn check_messages(config: &MessageConfig, store: &Path) -> Result<(), NodeError> {
    let dir = Path::new(&config.dir);
    if !dir.is_absolute() || inside(dir, store) {
        return Err(NodeError::Config {
            what: "the message directory must be an absolute file system path outside the store directory".into(),
        });
    }
    match config.applications.iter().find(|name| !mdp_messages::wire::is_name(name)) {
        Some(name) => Err(NodeError::Config {
            what: format!("not an application name (1 to 64 of a-z, 0-9, '.', '-' and '_'): {name:?}"),
        }),
        None => Ok(()),
    }
}

/// Opens the message store and takes up what it holds. After the pair store
/// is open: its lock keeps a second node out where the message store's own
/// cannot (Android).
fn open_messages(config: &MessageConfig, now: Duration) -> Result<Messages<FileStorage>, NodeError> {
    let failed = |e: &dyn std::fmt::Display| NodeError::Store { what: format!("cannot open the messages in {}: {e}", config.dir) };
    let storage = FileStorage::open(&config.dir).map_err(|e| failed(&e))?;
    let options = mdp_messages::Options {
        applications: config.applications.iter().map(Application::new).collect(),
        max_parts: mdp_messages::wire::PARTS_MAX,
    };
    Messages::start(storage, options, now).map_err(|e| failed(&e))
}

fn outcome_state(outcome: Outcome) -> MessageState {
    match outcome {
        Outcome::Accepted => MessageState::Accepted,
        Outcome::Refused(Refusal::NotWanted) => MessageState::RefusedNotWanted,
        Outcome::Refused(Refusal::TooLarge) => MessageState::RefusedTooLarge,
    }
}

fn message_id(text: &str) -> Result<MessageId, NodeError> {
    MessageId::from_hex(text).ok_or_else(|| NodeError::Messages { what: "not a message id".into() })
}

fn message_store(e: StorageError) -> NodeError {
    NodeError::Store { what: format!("messages: {e}") }
}

/// `policy` as the core takes it. Rendezvous (telling two registered peers
/// of one pair each other's address) is on with either service, so that they
/// need the holder no longer than they must. With holding off the total
/// is 0 and nothing is persisted, so that the core erases what is held,
/// from memory and from storage.
fn services(policy: &ServicePolicy) -> Services {
    Services {
        rendezvous: policy.relay || policy.hold,
        relay: policy.relay,
        hold: policy.hold,
        hold_total: if policy.hold { policy.max_held_items as usize } else { 0 },
        persist_held: policy.hold && policy.keep_across_restart,
    }
}

fn relay_limit(policy: &ServicePolicy) -> RelayLimit {
    RelayLimit { per_peer: policy.relay_bytes_per_hour_per_peer, total: policy.relay_bytes_per_hour }
}

/// The flags a pairing made under `policy` gives the peer (spec 01).
fn caps(policy: &ServicePolicy) -> u8 {
    let relay = if policy.relay { CAP_WILL_RELAY } else { 0 };
    let hold = if policy.hold { CAP_WILL_HOLD } else { 0 };
    relay | hold
}

/// What the driver counts per peer, for the status.
#[derive(Default)]
struct Counters {
    sent: u64,
    delivered: u64,
    handshakes: u64,
    sessions: u64,
    validated: u64,
}

/// What the driver and the dispatcher share about the event queue.
#[derive(Default)]
pub(crate) struct Shared {
    /// Events in the queue: added by the sink before each send, taken off
    /// by the dispatcher as it receives each one, so never below the true
    /// count.
    pub(crate) queued: AtomicUsize,
    /// The count still unreported when the sink is dropped, for the
    /// dispatcher to say after the last queued event.
    pub(crate) final_dropped: AtomicU64,
    /// The run ended because an introduction code could not be queued, and
    /// the terminal error could not be queued either: the dispatcher says
    /// it after the last queued event.
    pub(crate) code_lost: AtomicBool,
}

/// Events to the dispatcher, never blocking. At most `limit` ordinary
/// events wait; one the queue has no room for is dropped and counted.
/// Introduction notices may also use the [`NOTICE_RESERVE`] above that, and
/// a file's line and `FileRead` the whole `capacity`.
pub(crate) struct Sink {
    queue: mpsc::SyncSender<NodeEvent>,
    shared: Arc<Shared>,
    limit: usize,
    /// The queue's capacity.
    capacity: usize,
    dropped: u64,
    dropped_total: u64,
}

impl Sink {
    /// A sink for a queue of `capacity`: `EVENT_QUEUE + NOTICE_RESERVE +
    /// FILE_RESERVE`, or in this crate's tests a smaller one, whose
    /// ordinary limit is then no more than the capacity.
    pub(crate) fn new(queue: mpsc::SyncSender<NodeEvent>, shared: Arc<Shared>, capacity: usize) -> Sink {
        Sink { queue, shared, limit: capacity.min(EVENT_QUEUE), capacity, dropped: 0, dropped_total: 0 }
    }

    /// Queues `event` if fewer than `limit` events wait.
    fn offer(&mut self, event: NodeEvent, limit: usize) -> bool {
        if self.shared.queued.fetch_add(1, Ordering::AcqRel) >= limit {
            self.shared.queued.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        if self.queue.try_send(event).is_err() {
            self.shared.queued.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    fn lost(&mut self) {
        self.dropped += 1;
        self.dropped_total += 1;
    }

    /// Says how many events were dropped, once the queue has room. Called
    /// every round, so that the report does not wait for another event.
    fn flush(&mut self) {
        if self.dropped > 0 && self.offer(NodeEvent::EventsDropped { count: self.dropped }, self.limit) {
            self.dropped = 0;
        }
    }

    /// Whether `n` ordinary events would be queued now, right after a
    /// [`Self::flush`] (which leaves a count to report only when the queue
    /// is at its limit): `n` places are free below the limit. Only the
    /// driver adds to the queue, so the room cannot shrink before it uses
    /// it.
    fn has_room(&self, n: usize) -> bool {
        self.shared.queued.load(Ordering::Acquire).saturating_add(n) <= self.limit
    }

    /// An ordinary event.
    fn emit(&mut self, event: NodeEvent) {
        self.flush();
        if self.dropped > 0 || !self.offer(event, self.limit) {
            self.lost();
        }
    }

    /// The line a file carried, or its `FileRead`: it may use the whole
    /// capacity, the notices' reserve and [`FILE_RESERVE`] included, so that
    /// a file read with [`FILE_EVENTS`] places free loses neither, whatever
    /// else its drain gives. Queued even if a count of dropped events waits
    /// (the count follows it).
    fn file_event(&mut self, event: NodeEvent) {
        self.flush();
        if !self.offer(event, self.capacity) {
            self.lost();
        }
    }

    /// An introduction notice: it may use the reserve. Returns whether it
    /// was queued (if not, it is counted as dropped).
    fn notice(&mut self, event: NodeEvent) -> bool {
        let queued = self.offer(event, self.limit + NOTICE_RESERVE);
        if !queued {
            self.lost();
        }
        queued
    }

    /// The terminal error of an exceptional end: queued if there is room
    /// (the reserve too), else handed to the dispatcher to say last.
    fn terminal(&mut self, what: &str) {
        if !self.offer(NodeEvent::Error { what: what.into() }, self.limit + NOTICE_RESERVE) {
            self.shared.code_lost.store(true, Ordering::Release);
        }
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        // Before `queue` is dropped, so that the dispatcher, which ends when
        // the queue does, reads it after the last event.
        self.shared.final_dropped.store(self.dropped, Ordering::Release);
    }
}

/// Where the data a drain takes out came from.
enum Arrival {
    /// The UDP packet just received, from `source`; `sessions` says which
    /// pairs had a session before it.
    Udp { source: Address, sessions: Vec<(PeerId, bool)> },
    /// The content of the one file just handed to `receive_file`.
    File,
    /// Any other operation.
    Other,
}

pub(crate) struct Driver {
    endpoint: Endpoint<FileStore>,
    /// `None` while there is no route.
    bearer: Option<UdpBearer>,
    /// The local address packets last left from: reported first after a
    /// move, so that a move before any periodic check still counts.
    last_local: Option<Address>,
    /// `None` when following the route.
    fixed: Option<Ipv4Addr>,
    probe: RouteProbe,
    wall_clock: WallClock,
    /// The last timer and wall-clock readings, for the suspension check of
    /// a timer that does not count suspended time.
    clocks: (Duration, SystemTime),
    before_receive: BeforeReceive,
    configured_port: Option<u16>,
    port_file: PathBuf,
    timer: Timer,
    /// What this endpoint serves as a holder now.
    policy: ServicePolicy,
    /// [`HOLDING_FAILED`] was said.
    holding_failure_said: bool,
    sink: Sink,
    ceremony: Option<(Ceremony, bool)>,
    outbox: BTreeMap<PeerId, VecDeque<(u64, Vec<u8>)>>,
    /// The last waiting offer reported per peer, so that a line that keeps
    /// waiting is reported once (as `mdp-demo`).
    noted: BTreeMap<PeerId, Offer>,
    sessions: BTreeMap<PeerId, bool>,
    counters: BTreeMap<PeerId, Counters>,
    /// An introduction code could not be queued for the application: no
    /// packet is sent any more and the run ends (fail closed).
    failed: bool,
    /// The message layer, if the node was given one. Out of its place only
    /// while [`Self::poll_messages`] runs it.
    messages: Option<Messages<FileStorage>>,
    /// Removed pairs whose messages the store could not erase: their
    /// handles are not used again, so that no later pair inherits them.
    unforgotten: BTreeSet<PeerId>,
    /// Pairs to start a session with once there is a socket, each once in
    /// a run, if the node has messages: see [`Self::seek_sessions`].
    seek: Vec<PeerId>,
}

/// The endpoint as the message layer sees it: each call into it is drained,
/// and each that acts on the time has its own reading, as everywhere else.
impl Link for Driver {
    fn tick(&mut self, now: Duration) {
        if !self.failed {
            self.call(|e| e.tick(now));
        }
    }

    fn state(&self, peer: PeerId) -> Option<LinkState> {
        if self.failed { None } else { Link::state(&self.endpoint, peer) }
    }

    fn send(&mut self, peer: PeerId, content: &[u8], _: Duration) -> bool {
        // The layer chose this datagram for the session there was. If the
        // reading ended it (a suspension), the datagram is not made.
        let session = Link::state(self, peer).and_then(|s| s.session);
        let now = self.observe_time();
        if self.failed || Link::state(self, peer).and_then(|s| s.session) != session {
            return false;
        }
        self.call(|e| Link::send(e, peer, content, now)) && !self.failed
    }

    fn want_session(&mut self, peer: PeerId, _: Duration) {
        let now = self.observe_time();
        if !self.failed {
            self.call(|e| e.want_session(peer, now));
        }
    }

    fn expects_answer(&mut self, peer: PeerId, since: Duration, _: Duration) {
        let now = self.observe_time();
        if !self.failed {
            self.call(|e| e.expects_answer(peer, since, now));
        }
    }
}

impl Driver {
    /// Everything that can fail at start, on the driver thread, while
    /// [`crate::Node::start`] waits to say what failed.
    pub(crate) fn new(
        config: &NodeConfig,
        policy: ServicePolicy,
        mut sink: Sink,
        mut probe: RouteProbe,
        mut wall_clock: WallClock,
        counting: Option<CountingClocks>,
        before_receive: BeforeReceive,
    ) -> Result<Self, NodeError> {
        let handshake = Config::new(Duration::from_millis(config.initiation_timeout_ms), Duration::from_millis(config.gate_wait_ms))
            .ok_or_else(|| NodeError::Config {
                what: "the initiation timeout must be 1 ms to 1 hour, and the gate wait at least the timeout and 10 ms".into(),
            })?;
        let fixed = match &config.bind_address {
            None => None,
            Some(text) => match text.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) if !ip.is_unspecified() && !ip.is_broadcast() => Some(ip),
                _ => {
                    return Err(NodeError::Config { what: format!("not a specific IPv4 address of this device: {text}") });
                }
            },
        };
        // Refused before anything is created: a relative store path (or one
        // with `file://` left on), an empty or relative port file (which
        // would resolve against the working directory), or a port file
        // inside the store directory as written.
        if !Path::new(&config.store_dir).is_absolute()
            || config.store_root.as_deref().is_some_and(|root| !Path::new(root).is_absolute())
        {
            return Err(NodeError::Config { what: "the store paths must be absolute file system paths".into() });
        }
        let port_file = PathBuf::from(&config.port_file);
        if config.port_file.is_empty() || !port_file.is_absolute() || inside(&port_file, Path::new(&config.store_dir)) {
            return Err(NodeError::Config {
                what: "the port file must be an absolute path to an application file outside the store directory".into(),
            });
        }

        if let Some(messages) = &config.messages {
            check_messages(messages, Path::new(&config.store_dir))?;
        }

        // Before the store is opened, where its directory is there: every
        // check that needs no lock held ([`check_port_file_unlocked`]), so
        // that a port file the open could remove (an interrupted write's
        // temporary file, a last address with no pair) is refused while it
        // still has its bytes (review confirmation 23, C4). Where it is not
        // there, the store holds nothing yet for the open to remove.
        match fs::canonicalize(&config.store_dir) {
            Ok(existing) if existing.is_dir() => {
                check_port_file_unlocked(&port_file, &existing)?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(NodeError::Store { what: format!("cannot open {}: {e}", config.store_dir) }),
        }
        let store = open_store(config)?;
        // Again, now that the store directory exists and is locked, as the
        // system resolves it (letter case, links, `..`), with the lock
        // probe; the leaf must be a regular file or absent. The store is
        // dropped, and so released, on an error return.
        let port_file = check_port_file(&port_file, store.dir())?;
        let kept = read_port(&port_file);
        let local = match fixed {
            Some(ip) => Some(ip),
            None => probe(DEFAULT_TARGET),
        };
        let bearer = match local {
            Some(ip) => Some(
                UdpBearer::bind(IpAddr::V4(ip), config.port, kept)
                    .map_err(|e| NodeError::Bind { what: format!("cannot bind {ip}: {e}") })?,
            ),
            None => None,
        };
        let clock_expected = counting.is_some();
        let mut timer = Timer::start(counting);
        let options = Options {
            handshake,
            persist_last_address: true,
            // Introductions are not kept across a restart (as `mdp-demo`).
            persist_introductions: false,
            // Given at the start and not after it: a start with persistence
            // off erases the held items storage kept.
            services: services(&policy),
            local: LocalNetwork::new(),
            bearers: bearer.as_ref().and_then(|b| b.bearers().ok()).unwrap_or(Bearers::NONE),
        };
        // What the reading says of the moment since the timer's own start is
        // of no use: the endpoint has nothing yet that a suspension could
        // end. If a clock fails here, the timer goes on as one that does not
        // count, which is said below, with nothing discarded.
        let (now, _) = timer.read();
        let mut messages = config.messages.as_ref().map(|m| open_messages(m, now)).transpose()?;
        // What the wall clock is compared with later: read before the start,
        // whose store reads and writes may take time through a suspension. A
        // timer that counts is compared with nothing: the wall clock is then
        // not read.
        let clocks = (now, if timer.counts() { SystemTime::UNIX_EPOCH } else { wall_clock() });
        let (mut endpoint, refused) =
            Endpoint::start(store, options, now).map_err(|e| NodeError::Store { what: format!("cannot load the pairs: {e}") })?;
        if config.allow_legacy_v1_introductions {
            endpoint.set_allow_legacy_v1_introductions(true);
        }
        endpoint.set_relay_limit(relay_limit(&policy));
        let last_local = bearer.as_ref().and_then(|b| b.local().ok()).map(Address::from_socket);
        match &bearer {
            Some(bearer) => {
                let port = bearer.port().ok();
                if let Some(port) = port {
                    save_port(&port_file, port, &mut sink);
                }
                sink.emit(NodeEvent::Bound {
                    addr: last_local.map(|a| a.to_string()).unwrap_or_default(),
                    kept_port: kept.is_some() && kept == port,
                });
            }
            None => sink.emit(NodeEvent::NoRoute),
        }
        // Messages of a pair removed just before the last run ended. A pair
        // refused as damaged keeps its files, and so its messages.
        let mut unforgotten = BTreeSet::new();
        if let Some(messages) = &mut messages {
            for peer in messages.peers() {
                if endpoint.pair(peer).is_none() && !refused.contains(&peer) && messages.remove_peer(peer).is_err() {
                    unforgotten.insert(peer);
                }
            }
        }
        let pairs = endpoint.peers().iter().map(|p| p.0).collect();
        sink.emit(NodeEvent::Ready { pairs, refused: refused.iter().map(|p| p.0).collect() });
        if clock_expected && !timer.counts() {
            sink.emit(NodeEvent::Error { what: CLOCK_FAILED.into() });
        }
        let seek = if messages.is_some() { endpoint.peers() } else { Vec::new() };
        let mut driver = Driver {
            endpoint,
            bearer,
            last_local,
            fixed,
            probe,
            clocks,
            wall_clock,
            before_receive,
            configured_port: config.port,
            port_file,
            timer,
            policy,
            holding_failure_said: false,
            sink,
            ceremony: None,
            outbox: BTreeMap::new(),
            noted: BTreeMap::new(),
            sessions: BTreeMap::new(),
            counters: BTreeMap::new(),
            failed: false,
            messages,
            unforgotten,
            seek,
        };
        // `start` may leave packets waiting: a suspension during it is
        // handled before they go.
        driver.observe_time();
        if !driver.failed {
            driver.drain(Arrival::Other);
        }
        Ok(driver)
    }

    /// The loop. Returns when told to stop or when the node is dropped, or
    /// when an introduction code could not be queued (`failed`).
    ///
    /// Every reading of the timer the endpoint is given, but the one it
    /// started with, comes from `observe_time`, taken just before the call
    /// that uses it, or before one that uses the endpoint's last: the
    /// suspension check runs with each, and no call is given a reading
    /// older than one already given (a command, a route probe or a store
    /// write may take time).
    pub(crate) fn run(mut self, inbox: mpsc::Receiver<Command>) {
        // The first check is due at once: the start bound by the default
        // route only, and a peer's address may route elsewhere.
        let mut last_check = self.timer.peek().saturating_sub(LOCAL_CHECK_EVERY);
        let mut pending: Option<Command> = None;
        // Whether the last round skipped its wait because a timer was due.
        let mut skipped = false;
        loop {
            if self.failed {
                return self.finish(false);
            }
            self.observe_time();
            if self.failed {
                return self.finish(false);
            }

            // Commands, at most `COMMANDS_PER_ROUND`, each with its own
            // reading. If that many were applied, more may wait: the round's
            // wait is cut to the socket's minimum.
            let mut more = true;
            for _ in 0..COMMANDS_PER_ROUND {
                let command = match pending.take() {
                    Some(command) => command,
                    None => match inbox.try_recv() {
                        Ok(command) => command,
                        Err(mpsc::TryRecvError::Empty) => {
                            more = false;
                            break;
                        }
                        Err(mpsc::TryRecvError::Disconnected) => return self.finish(true),
                    },
                };
                if let Command::Stop = command {
                    return self.finish(true);
                }
                let at = self.observe_time();
                if self.failed {
                    // The command is not applied: its caller gets
                    // `NotRunning`, as for one still in the queue.
                    return self.finish(false);
                }
                if let Command::NetworkChanged = command {
                    last_check = at;
                }
                self.apply(command, at);
                if self.failed {
                    return self.finish(false);
                }
            }

            let now = self.observe_time();
            if self.failed {
                return self.finish(false);
            }
            if now.saturating_sub(last_check) >= LOCAL_CHECK_EVERY {
                last_check = now;
                self.check_network();
                if self.failed {
                    return self.finish(false);
                }
            }
            let now = self.observe_time();
            if self.failed {
                return self.finish(false);
            }
            self.call(|e| e.tick(now));
            if self.failed {
                return self.finish(false);
            }
            self.offer_outboxes();
            if self.failed {
                return self.finish(false);
            }
            self.poll_messages();
            if self.failed {
                return self.finish(false);
            }
            self.note_sessions();
            self.note_holding();
            self.sink.flush();

            // Wait for a packet or a command, no longer than until the next
            // timer and 100 ms, and not at all with a timer due. A timer
            // still due in the next round (after a `tick`, which should
            // not happen) gets, with a socket, the socket's minimum wait
            // (1 ms; the system refuses a zero timeout), so that it cannot
            // keep the loop spinning without reading the socket; with no
            // socket, a zero wait on the commands.
            let now = self.timer.peek();
            let mut wait = self.next_timer().map_or(LONGEST_SLEEP, |at| at.saturating_sub(now)).min(LONGEST_SLEEP);
            if more {
                wait = wait.min(SOCKET_MINIMUM);
            }
            if wait.is_zero() {
                if !skipped {
                    skipped = true;
                    continue;
                }
                // The socket refuses a zero wait; the command channel
                // does not, and waits not at all.
                if self.bearer.is_some() {
                    wait = SOCKET_MINIMUM;
                }
            }
            skipped = false;
            let Some(bearer) = &self.bearer else {
                // No socket: wait for a command instead.
                match inbox.recv_timeout(wait) {
                    Ok(command) => pending = Some(command),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return self.finish(true),
                }
                continue;
            };
            if bearer.set_timeout(Some(wait)).is_err() {
                std::thread::sleep(SOCKET_MINIMUM);
                continue;
            }
            if let Some(hook) = &mut self.before_receive {
                hook();
            }
            // Up to `PACKETS_PER_ROUND` packets, the first waited for, the
            // rest taken only if already there, and none once a timer is
            // due: then back to `tick`.
            for _ in 0..PACKETS_PER_ROUND {
                let Some(received) = self.bearer.as_ref().map(|b| b.receive()) else { break };
                match received {
                    Ok(Received::Packet(packet, source)) => {
                        // The receive may have taken time through a
                        // suspension: the timer is read, and a missed one
                        // handled, before the packet is looked at (spec 02).
                        // That can end sessions, so which pairs had one
                        // before the packet is asked after it.
                        let received_at = self.observe_time();
                        if self.failed {
                            break;
                        }
                        let sessions =
                            self.endpoint.peers().into_iter().map(|p| (p, self.has_session(p))).collect::<Vec<_>>();
                        self.endpoint.receive(&packet, Some(source), received_at);
                        self.drain(Arrival::Udp { source, sessions });
                        if self.failed {
                            break;
                        }
                        // Before the next packet: a receipt is made now or
                        // not at all.
                        self.poll_messages();
                        if self.failed {
                            break;
                        }
                        let at = self.timer.peek();
                        let rest = self.next_timer().map_or(SOCKET_MINIMUM, |due| due.saturating_sub(at).min(SOCKET_MINIMUM));
                        if rest.is_zero() || self.bearer.as_ref().is_none_or(|b| b.set_timeout(Some(rest)).is_err()) {
                            break;
                        }
                    }
                    // Back to the timers: a dropped payload is no input.
                    Ok(Received::Dropped) | Ok(Received::Idle) => break,
                    // Spec 06, UDP rule 7: whatever a receive reports, the
                    // socket stays open and the endpoint goes on.
                    Err(_) => {
                        std::thread::sleep(SOCKET_MINIMUM);
                        break;
                    }
                }
            }
        }
    }

    /// Brings the endpoint to the time now, before a command that acts at its
    /// last reading or a switch of bearers: that reading is old if this
    /// thread was held up since, with the machine awake too. Twice, because
    /// the first `tick` may itself take long (the hourly write of held items,
    /// a pair stored); the second then has little left to write. This is a
    /// limit, not a guarantee: every reading is older than the act it is used
    /// for, by whatever runs between the two. What falls due while the second
    /// `tick`, or the command itself, takes long is left for the next `tick`.
    /// Returns `false` if the run failed (`failed`).
    fn catch_up(&mut self) -> bool {
        for _ in 0..2 {
            let now = self.observe_time();
            if self.failed {
                return false;
            }
            self.call(|e| e.tick(now));
            if self.failed {
                return false;
            }
        }
        true
    }

    /// Reads the timer, and finds a suspension of the device since the last
    /// reading, before anything else is done with the new one.
    ///
    /// With a timer that counts suspended time, the endpoint is told between
    /// which readings it was ([`Endpoint::suspended`]) and its timers are run
    /// at the new one ([`Endpoint::tick`]) before this returns. It keeps its
    /// sessions, registrations and held items but those whose time has
    /// passed, by the timer, which that `tick` ends: no call that follows,
    /// one that takes no reading of its own (`set_holders`, `remove_pair`)
    /// included, can use a session past its hour (spec 02, "When a session
    /// ends"). The application is told nothing for the
    /// suspension itself (`Resumed` means that every session was discarded),
    /// only what ended (`SessionEnded`, `IntroEnded`). The wall clock is not
    /// read, so a change of the system's date does nothing.
    ///
    /// Otherwise, if the wall clock ran more than `SUSPENSION` ahead of the
    /// timer since the last reading, the device was suspended and the timer
    /// did not count it: the endpoint discards its sessions
    /// ([`Endpoint::resumed`], spec 02), `Resumed` said first. The same is
    /// done once if the clocks that count suspended time fail, since how
    /// long the device was suspended before that is then not known.
    ///
    /// Either may itself take time (through another suspension too): the
    /// reading returned is one taken after it. Either may fail the run
    /// (`failed`): the caller then makes no further call.
    fn observe_time(&mut self) -> Duration {
        loop {
            let (now, gap) = self.timer.read();
            match gap {
                Gap::Awake => return now,
                Gap::Slept { from } => {
                    // Produces nothing to take out.
                    self.endpoint.suspended(from, now);
                    self.call(|e| e.tick(now));
                    if self.failed {
                        return now;
                    }
                    continue;
                }
                Gap::NotCounted => {
                    let wall = (self.wall_clock)();
                    let (last_timer, last_wall) = std::mem::replace(&mut self.clocks, (now, wall));
                    if wall.duration_since(last_wall).unwrap_or_default() <= now.saturating_sub(last_timer) + SUSPENSION {
                        return now;
                    }
                }
                Gap::Failed => {
                    self.clocks = (now, (self.wall_clock)());
                    self.sink.emit(NodeEvent::Error { what: CLOCK_FAILED.into() });
                }
            }
            // Said first, so that the application reads what follows (an
            // introduction ended, sessions ended) as its consequence.
            self.sink.emit(NodeEvent::Resumed);
            self.call(|e| e.resumed(now));
            if self.failed {
                return now;
            }
        }
    }

    /// Ends the run: what the last calls produced is taken out, every line
    /// in an outbox is reported once more as dropped, the ceremony's key
    /// erased, the socket closed and the store released. Commands still
    /// queued are dropped with the channel: their callers get `NotRunning`,
    /// and `Node::send` queues no line behind a stop.
    ///
    /// `drain` is false when an introduction code could not be queued: an
    /// exceptional end, like a panic. Nothing more is taken out (no packet
    /// leaves), the application is told by a terminal `Error` (queued if
    /// there is room, else said by the dispatcher after the last queued
    /// event), and a line still in the command queue has an unknown outcome.
    fn finish(mut self, drain: bool) {
        if drain {
            self.drain(Arrival::Other);
        }
        for (peer, lines) in std::mem::take(&mut self.outbox) {
            for (id, _) in lines {
                self.sink.emit(NodeEvent::NotSent { peer: peer.0, id, reason: NotSentReason::Stopped, waits: false });
            }
        }
        if !drain {
            self.sink.terminal(CODE_LOST);
        }
        self.sink.flush();
        if let Some((mut ceremony, _)) = self.ceremony.take() {
            ceremony.end();
        }
    }

    /// The earlier of the endpoint's next timer and the message layer's.
    fn next_timer(&self) -> Option<Duration> {
        let messages = self.messages.as_ref().and_then(|m| m.next_timer());
        self.endpoint.next_timer().into_iter().chain(messages).min()
    }

    // ----- messages

    /// Starts a session with each pair, once after a start, so that what a
    /// peer has for this node comes now. A peer whose session began before
    /// this node stopped does not know that it is lost here, and its
    /// messages would otherwise wait for the end of it, up to an hour (spec
    /// 08, "What can wait").
    fn seek_sessions(&mut self) {
        if self.bearer.is_none() {
            return;
        }
        for peer in std::mem::take(&mut self.seek) {
            Link::want_session(self, peer, Duration::ZERO);
        }
    }

    /// Lets the message layer send what it can, and tells the application
    /// what it has to say. Nothing after a drain failed the run.
    fn poll_messages(&mut self) {
        if self.messages.is_none() {
            return;
        }
        self.seek_sessions();
        let now = self.observe_time();
        if self.failed {
            return;
        }
        if let Some(mut messages) = self.messages.take() {
            messages.poll(self, now);
            self.messages = Some(messages);
        }
        self.tell_messages();
    }

    /// Ordinary events: one that is dropped can be asked for
    /// (`offered_messages`, `message_state`).
    fn tell_messages(&mut self) {
        while let Some(event) = self.messages.as_mut().and_then(|m| m.poll_event()) {
            self.sink.emit(match event {
                mdp_messages::Event::Message(m) => {
                    NodeEvent::MessageOffered { peer: m.peer.0, id: m.id.to_string(), application: m.application, data: m.data }
                }
                mdp_messages::Event::Ended { peer, id, outcome } => {
                    NodeEvent::MessageEnded { peer: peer.0, id: id.to_string(), state: outcome_state(outcome) }
                }
            });
        }
    }

    fn layer(&mut self) -> Result<&mut Messages<FileStorage>, NodeError> {
        self.messages.as_mut().ok_or_else(|| NodeError::Messages { what: "this node was started without messages".into() })
    }

    fn send_message(&mut self, peer: PeerId, application: &str, data: &[u8]) -> Result<MessageId, NodeError> {
        self.layer()?;
        let refused = |what: &str| Err(NodeError::Messages { what: what.into() });
        if self.endpoint.pair(peer).is_none() {
            return refused("no such peer");
        }
        if self.endpoint.is_stopped(peer) {
            return refused("the pair is stopped after a storage failure: pair again");
        }
        self.layer()?.send(peer, application, data).map_err(|e| match e {
            mdp_messages::SendError::Storage => NodeError::Store { what: e.to_string() },
            _ => NodeError::Messages { what: e.to_string() },
        })
    }

    fn message_state(&mut self, peer: PeerId, id: &str) -> Result<Option<MessageState>, NodeError> {
        let id = message_id(id)?;
        Ok(self.layer()?.state(peer, &id).map(|state| match state {
            Progress::Waiting => MessageState::Waiting,
            Progress::Ended(Ending::Cancelled) => MessageState::Cancelled,
            Progress::Ended(Ending::Receipt(outcome)) => outcome_state(outcome),
        }))
    }

    fn decide_message(&mut self, peer: PeerId, id: &str, decision: Decision) -> Result<bool, NodeError> {
        let id = message_id(id)?;
        let layer = self.layer()?;
        match decision {
            Decision::Cancel => layer.cancel(peer, &id),
            Decision::Accept => layer.accept(peer, &id),
            Decision::Refuse => layer.refuse(peer, &id),
        }
        .map_err(message_store)
    }

    fn has_session(&self, peer: PeerId) -> bool {
        self.endpoint.pair(peer).is_some_and(|p| p.has_session())
    }

    // ----- taking out what the endpoint produced

    /// Runs one endpoint call that can produce output, then takes out what
    /// it produced (`mdp::endpoint`, "Taking out what an operation
    /// produced"), so that no call site can forget the drain.
    fn call<R>(&mut self, f: impl FnOnce(&mut Endpoint<FileStore>) -> R) -> R {
        let result = f(&mut self.endpoint);
        self.drain(Arrival::Other);
        result
    }

    /// Introduction notices first, then packets, then events: the order
    /// `ref/mdp/src/endpoint.rs` (module docs, lines 71 to 74) requires, a
    /// first endpoint's code being queued before the payload up it depends
    /// on. Not `mdp-demo`'s packets-first order (`core-api.md`, gap Q1).
    ///
    /// A code must reach the application's queue before the packets of the
    /// same drain leave (a first endpoint's payload up follows its code):
    /// notices may use the queue's reserve, and if even that is full the
    /// run fails closed: nothing more is sent and the node stops.
    fn drain(&mut self, arrival: Arrival) {
        if self.failed {
            return;
        }
        while let Some(notice) = self.endpoint.poll_introduction() {
            let Some(event) = notice_event(notice) else { continue };
            let code = matches!(event, NodeEvent::IntroCode { .. });
            if !self.sink.notice(event) && code {
                self.failed = true;
                return;
            }
        }
        while let Some(transmit) = self.endpoint.poll_transmit() {
            // Best effort; an error changes nothing (spec 06, UDP rule 7).
            if let Some(bearer) = &self.bearer {
                let _ = bearer.send(&transmit.packet, &transmit.to);
            }
        }
        while let Some(event) = self.endpoint.poll_event() {
            match event {
                Event::Data { peer, data } => {
                    let now = self.timer.peek();
                    if self.messages.as_mut().is_some_and(|m| m.receive(peer, &data, now)) {
                        self.tell_messages();
                        continue;
                    }
                    self.counters.entry(peer).or_default().delivered += 1;
                    let (from, via) = match &arrival {
                        Arrival::Udp { source, sessions } => {
                            let had = sessions.iter().any(|(p, s)| *p == peer && *s);
                            (Some(source.to_string()), self.infer_via(peer, source, had))
                        }
                        Arrival::File => (None, Via::File),
                        Arrival::Other => (None, Via::Direct),
                    };
                    let event = NodeEvent::Delivered {
                        peer: peer.0,
                        data: data.to_vec(),
                        text: String::from_utf8_lossy(&data).into_owned(),
                        from,
                        via_inferred: via,
                    };
                    match arrival {
                        Arrival::File => self.sink.file_event(event),
                        _ => self.sink.emit(event),
                    }
                }
                Event::Validated { peer, address } => {
                    self.counters.entry(peer).or_default().validated += 1;
                    self.sink.emit(NodeEvent::Validated { peer: peer.0, addr: address.to_string() });
                }
                Event::Stopped { peer } => self.sink.emit(NodeEvent::Stopped { peer: peer.0 }),
            }
        }
    }

    /// `core-api.md`, gap V1: the endpoint does not say how data arrived.
    /// The holder of the pair whose current address `source` is, if any,
    /// and the pair's relay holder, decide it ([`via`]).
    fn infer_via(&self, peer: PeerId, source: &Address, had_session: bool) -> Via {
        let relay = self.endpoint.relay_holder(peer);
        let matching = self
            .endpoint
            .holders(peer)
            .into_iter()
            .filter(|holder| self.endpoint.addresses(*holder).and_then(|a| a.current()).as_ref() == Some(source));
        via(through_holder(matching, relay), relay, had_session)
    }

    fn note_sessions(&mut self) {
        for peer in self.endpoint.peers() {
            let now_has = self.has_session(peer);
            if self.sessions.insert(peer, now_has).unwrap_or(false) != now_has {
                if now_has {
                    self.counters.entry(peer).or_default().sessions += 1;
                    self.sink.emit(NodeEvent::Session { peer: peer.0 });
                } else {
                    self.sink.emit(NodeEvent::SessionEnded { peer: peer.0 });
                }
            }
        }
    }

    /// Says once that holding has failed closed. The node goes on.
    fn note_holding(&mut self) {
        if !self.holding_failure_said && self.endpoint.held_store_failed() {
            self.holding_failure_said = true;
            self.sink.emit(NodeEvent::Error { what: HOLDING_FAILED.into() });
        }
    }

    // ----- lines

    /// Offers each peer's oldest waiting lines. The endpoint keeps
    /// nothing: a line it did not take stays here and is offered again.
    /// Each offer with its own reading: the previous one may have taken
    /// time (a store write) through a suspension. Stops at once if a drain
    /// failed the run: the line stays for `finish` to report.
    fn offer_outboxes(&mut self) {
        let peers: Vec<PeerId> = self.outbox.iter().filter(|(_, lines)| !lines.is_empty()).map(|(p, _)| *p).collect();
        for peer in peers {
            while let Some((id, data)) = self.outbox.get(&peer).and_then(|lines| lines.front()).cloned() {
                let now = self.observe_time();
                if self.failed {
                    return;
                }
                let offer = self.call(|e| e.send(peer, &data, now));
                if self.failed {
                    return;
                }
                match disposition(offer) {
                    Disposition::Sent => {
                        self.counters.entry(peer).or_default().sent += 1;
                        self.sink.emit(NodeEvent::Sent { peer: peer.0, id });
                        if offer == Offer::SentAndHandshakeStarted {
                            self.counters.entry(peer).or_default().handshakes += 1;
                            self.sink.emit(NodeEvent::HandshakeStarted { peer: peer.0 });
                        }
                        self.pop(peer);
                        self.noted.remove(&peer);
                    }
                    Disposition::Keep => {
                        self.waits(peer, id, offer);
                        break;
                    }
                    Disposition::Drop(reason) => {
                        self.sink.emit(NodeEvent::NotSent { peer: peer.0, id, reason, waits: false });
                        self.pop(peer);
                    }
                }
            }
        }
    }

    fn pop(&mut self, peer: PeerId) {
        if let Some(lines) = self.outbox.get_mut(&peer) {
            lines.pop_front();
            if lines.is_empty() {
                self.outbox.remove(&peer);
            }
        }
    }

    /// A line that waits: said once per peer and kind of wait, and not
    /// while a handshake or validation it waits for is under way (as
    /// `mdp-demo`).
    fn waits(&mut self, peer: PeerId, id: u64, offer: Offer) {
        let under_way = self.endpoint.pair(peer).is_some_and(|pair| pair.unfinished().is_some())
            || self.endpoint.addresses(peer).is_some_and(|a| a.attempt_target().is_some());
        let started = matches!(offer, Offer::HandshakeStarted | Offer::ValidationStarted);
        if self.noted.get(&peer) == Some(&offer) || (!started && under_way) {
            return;
        }
        match offer {
            Offer::HandshakeStarted => {
                self.counters.entry(peer).or_default().handshakes += 1;
                self.sink.emit(NodeEvent::HandshakeStarted { peer: peer.0 });
            }
            Offer::NotSent(reason) => {
                let reason = if reason == NotSent::NoCredit { NotSentReason::NoCredit } else { NotSentReason::NoAddress };
                self.sink.emit(NodeEvent::NotSent { peer: peer.0, id, reason, waits: true });
            }
            _ => {}
        }
        self.noted.insert(peer, offer);
    }

    // ----- commands

    fn apply(&mut self, command: Command, now: Duration) {
        // These act or answer at the endpoint's last reading: what fell due
        // by now comes first. So nothing is sent in a session that has ended,
        // and the core keeps, erases and counts the held items as they are
        // now.
        if matches!(
            command,
            Command::Status(_)
                | Command::SetServices { .. }
                | Command::ServiceStatus(_)
                | Command::SetHolders { .. }
                | Command::RemovePair(..)
        ) && !self.catch_up()
        {
            return;
        }
        match command {
            Command::Send { peer, id, data } => {
                let peer = PeerId(peer);
                // Checked now, when the line is taken in: a pair installed
                // later under the same handle (by a pairing or an
                // introduction queued behind this line) must not get it.
                let refused = if self.endpoint.pair(peer).is_none() {
                    Some(NotSentReason::UnknownPeer)
                } else if self.endpoint.is_stopped(peer) {
                    Some(NotSentReason::Stopped)
                } else {
                    None
                };
                if let Some(reason) = refused {
                    self.sink.emit(NodeEvent::NotSent { peer: peer.0, id, reason, waits: false });
                    return;
                }
                let lines = self.outbox.entry(peer).or_default();
                if lines.len() < WAITING_LINES {
                    lines.push_back((id, data));
                } else {
                    self.sink.emit(NodeEvent::NotSent { peer: peer.0, id, reason: NotSentReason::OutboxFull, waits: false });
                }
            }
            Command::Status(reply) => {
                let _ = reply.send(self.status());
            }
            Command::SetServices { policy, reply } => {
                self.policy = policy;
                self.endpoint.set_relay_limit(relay_limit(&self.policy));
                let services = services(&self.policy);
                // The services are set in every case; an error is that
                // holding has failed closed, which the status says.
                let _ = self.call(|e| e.set_services(services));
                if self.failed {
                    return;
                }
                self.note_holding();
                let _ = reply.send(self.service_status());
            }
            Command::ServiceStatus(reply) => {
                let _ = reply.send(self.service_status());
            }
            Command::PairingStart { v1, reply } => {
                let started = self.pairing_start(v1);
                if reply.send(started).is_err()
                    && let Some((mut ceremony, _)) = self.ceremony.take()
                {
                    ceremony.end();
                }
            }
            Command::PairingComplete(payload, reply) => {
                let _ = reply.send(self.pairing_complete(payload));
            }
            Command::PairingRespond(payload, reply) => {
                let _ = reply.send(self.pairing_respond(payload));
            }
            Command::PairingCancel => {
                if let Some((mut ceremony, _)) = self.ceremony.take() {
                    ceremony.end();
                }
            }
            Command::SetHolders { peer, holders, reply } => {
                let peer = PeerId(peer);
                let holders: Vec<PeerId> = holders.into_iter().map(PeerId).collect();
                let done = self.call(|e| e.set_holders(peer, &holders));
                if self.failed {
                    return;
                }
                if done {
                    let holders = self.endpoint.holders(peer).iter().map(|h| h.0).collect();
                    self.sink.emit(NodeEvent::Holder { peer: peer.0, holders });
                }
                let _ = reply.send(done);
            }
            Command::AcceptIntroduction(handle, reply) => {
                // The flags of the policy in force now, and this endpoint's
                // own address as its hint. The reading is taken after the socket is asked for its hints.
                let hints = self.bearer.as_ref().and_then(|b| b.hints().ok()).unwrap_or_default();
                let now = self.observe_time();
                if self.failed {
                    return;
                }
                let caps = caps(&self.policy);
                let done = self.call(|e| e.accept_introduction(EntryHandle(handle), caps, &hints, now));
                if self.failed {
                    return;
                }
                let _ = reply.send(done);
            }
            Command::RefuseIntroduction(handle, reply) => {
                let done = self.call(|e| e.refuse_introduction(EntryHandle(handle), now));
                if self.failed {
                    return;
                }
                let _ = reply.send(done);
            }
            Command::Introduce { first, second, reply } => {
                let started = self.call(|e| e.introduce(PeerId(first), PeerId(second), now));
                if self.failed {
                    return;
                }
                let _ = reply.send(started.map_err(|e| NodeError::Pairing { what: e.to_string() }));
            }
            Command::CompareIntroduction { handle, matched, reply } => {
                let _ = reply.send(self.compare_introduction(EntryHandle(handle), matched, now));
            }
            Command::RemovePair(peer, reply) => {
                let peer = PeerId(peer);
                // Not of a pair refused as damaged: its files are kept.
                let known = self.endpoint.pair(peer).is_some();
                let removed = self.call(|e| e.remove_pair(peer));
                if known && self.messages.as_mut().is_some_and(|m| m.remove_peer(peer).is_err()) {
                    self.unforgotten.insert(peer);
                }
                if self.failed {
                    return;
                }
                for (id, _) in self.outbox.remove(&peer).unwrap_or_default() {
                    self.sink.emit(NodeEvent::NotSent { peer: peer.0, id, reason: NotSentReason::UnknownPeer, waits: false });
                }
                self.noted.remove(&peer);
                self.sessions.remove(&peer);
                self.counters.remove(&peer);
                let _ = reply.send(removed);
            }
            Command::FileOut { peer, data, reply } => self.file_out(PeerId(peer), &data, reply, now),
            Command::FileIn { content, reply } => {
                // A file opens once, and spec 03 delivers its data to the
                // application: it is not consumed while the listener's
                // queue has no room for its line, a stop and `FileRead`
                // (the line and `FileRead` then also have the file
                // reserve). `Busy` at once, nothing read; the app reads it
                // again. Whatever the content: nothing says why a file did
                // not open (rule 7).
                self.sink.flush();
                if !self.sink.has_room(FILE_EVENTS) {
                    let _ = reply.send(Err(NodeError::Busy));
                    return;
                }
                // With this command's own reading. The endpoint's queues
                // are empty here (every call drains), so what this drain
                // takes out is the file's (as `mdp-demo`'s `/file-in`); what
                // fell due before the reading is the endpoint's to order
                // (`Endpoint::receive_file`, `FileRead::Opened`).
                let read = self.endpoint.receive_file(&content, now);
                self.drain(Arrival::File);
                if self.failed {
                    // The run fails closed (an introduction code could not
                    // be queued) and what the file carried was not taken
                    // out: no `FileRead`; the reply is dropped, so the
                    // caller gets `NotRunning`, and the run stops.
                    return;
                }
                let opened = read == FileRead::Opened;
                self.sink.file_event(NodeEvent::FileRead { opened });
                let _ = reply.send(Ok(opened));
            }
            // Messages: the poll that follows in this round sends.
            Command::SendMessage { peer, application, data, reply } => {
                let peer = PeerId(peer);
                let started = self.send_message(peer, &application, &data);
                let id = started.as_ref().ok().copied();
                if reply.send(started.map(|id| id.to_string())).is_err()
                    && let (Some(id), Some(messages)) = (id, &mut self.messages)
                {
                    // The caller gave up (`Busy`) and has no id: nothing of
                    // it has been sent, and it is not sent.
                    let _ = messages.cancel(peer, &id);
                }
            }
            Command::MessageState { peer, id, reply } => {
                let _ = reply.send(self.message_state(PeerId(peer), &id));
            }
            Command::DecideMessage { peer, id, decision, reply } => {
                let _ = reply.send(self.decide_message(PeerId(peer), &id, decision));
            }
            Command::UnfinishedMessages(peer, reply) => {
                let _ = reply.send(self.layer().map(|m| m.unfinished(PeerId(peer)).iter().map(|id| id.to_string()).collect()));
            }
            Command::OfferedMessages(reply) => {
                let _ = reply.send(self.layer().map(|m| {
                    let whole = m.offered().into_iter();
                    whole
                        .map(|m| OfferedMessage { peer: m.peer.0, id: m.id.to_string(), application: m.application, data: m.data })
                        .collect()
                }));
            }
            Command::NetworkChanged => self.check_network(),
            Command::Stop => {}
        }
    }

    /// Data, with a file (spec 06, "Writing"), as `mdp-demo`'s `/file-out`.
    /// The packet the endpoint also sent elsewhere leaves in the drain.
    fn file_out(&mut self, peer: PeerId, data: &[u8], reply: Reply<Result<Vec<u8>, NodeError>>, now: Duration) {
        let made = self.call(|e| e.send_file(peer, data, now));
        if self.failed {
            // The run fails closed: no packet leaves by any bearer, a file
            // included. The reply is dropped (`NotRunning`).
            return;
        }
        match made {
            Ok(packet) => {
                let len = packet.len() as u64;
                match reply.send(Ok(packet)) {
                    Ok(()) => self.sink.emit(NodeEvent::FileWritten { peer: peer.0, len }),
                    // The caller gave up (`Busy`): the app never has the
                    // file's bytes, and the counter is spent. The same
                    // packet already went wherever the endpoint sends that
                    // sealed datagram (spec 06, "Writing": the current
                    // address, a Deposit, a Forward, or nowhere), so it may
                    // still reach the peer.
                    Err(_) => self.sink.emit(NodeEvent::Error {
                        what: format!(
                            "a file for peer {peer} was made after the caller gave up: the file's bytes are lost; the same packet may still reach the peer by the network"
                        ),
                    }),
                }
            }
            Err(refusal) => {
                let reason = refusal.into();
                self.sink.emit(NodeEvent::FileRefused { peer: peer.0, reason });
                let _ = reply.send(Err(NodeError::FileRefused { reason }));
            }
        }
    }

    /// A handle no pair uses and no stored file names: one above the
    /// highest of both (a pair refused as damaged keeps its files).
    fn next_peer(&self) -> Result<PeerId, NodeError> {
        let stored = self.endpoint.storage().peers().map_err(|e| NodeError::Store { what: e.to_string() })?;
        let highest = stored.into_iter().chain(self.endpoint.peers()).chain(self.unforgotten.iter().copied()).max();
        match highest {
            None => Ok(PeerId(1)),
            Some(peer) => peer.0.checked_add(1).map(PeerId).ok_or(NodeError::Pairing { what: "no higher peer handle".into() }),
        }
    }

    fn pairing_start(&mut self, v1: bool) -> Result<PairingOffer, NodeError> {
        if let Some((mut old, _)) = self.ceremony.take() {
            old.end();
        }
        let own = self.bearer.as_ref().and_then(|b| b.hints().ok()).unwrap_or_default();
        let hints = encode_hints(&own, &LocalNetwork::new());
        // The flags of the policy in force now: they are in the payload.
        let caps = caps(&self.policy);
        let ceremony = if v1 {
            Ceremony::start_v1(caps, &hints)
        } else {
            Ceremony::start(caps, &hints)
        }
        .map_err(|e| NodeError::Pairing { what: e.to_string() })?;
        let offer = match (ceremony.payload(), ceremony.payload_text()) {
            (Some(payload), Some(text)) => PairingOffer { payload: payload.to_vec(), text },
            _ => return Err(NodeError::Pairing { what: "the ceremony has ended".into() }),
        };
        self.ceremony = Some((ceremony, v1));
        Ok(offer)
    }

    fn pairing_complete(&mut self, payload: Payload) -> Result<PairingResult, NodeError> {
        let (ceremony, _) = self.ceremony.as_mut().ok_or(NodeError::NoCeremony)?;
        // Never an Offer: two nodes that each took the other's Offer would
        // both say "paired" with different keys.
        let result = match &payload {
            Payload::Text(text) => ceremony.complete_text(text),
            Payload::Bytes(bytes) => ceremony.complete(bytes),
        };
        let record = match result {
            Ok(record) => record,
            Err(mdp::pairing::Error::Rejected(reason)) => {
                return Err(NodeError::PayloadRejected { reason: reason.to_string() });
            }
            Err(mdp::pairing::Error::CeremonyEnded) => {
                self.ceremony = None;
                return Err(NodeError::NoCeremony);
            }
        };
        self.ceremony = None;
        self.install(record, None)
    }

    /// Answers a peer's v2 Offer; only while this node shows no Offer of its
    /// own (see `pairing_complete`).
    fn pairing_respond(&mut self, payload: Payload) -> Result<PairingResult, NodeError> {
        if self.ceremony.is_some() {
            return Err(NodeError::Pairing { what: "this node has a pairing open: cancel it to answer another's".into() });
        }
        let own = self.bearer.as_ref().and_then(|b| b.hints().ok()).unwrap_or_default();
        let hints = encode_hints(&own, &LocalNetwork::new());
        let caps = caps(&self.policy);
        let made = match &payload {
            Payload::Text(text) => Ceremony::respond_text(text, caps, &hints),
            Payload::Bytes(bytes) => Ceremony::respond(bytes, caps, &hints),
        };
        match made {
            Ok((record, answer)) => self.install(record, Some(answer)),
            Err(RespondError::Rejected(reason)) => Err(NodeError::PayloadRejected { reason: reason.to_string() }),
            Err(RespondError::Start(e)) => Err(NodeError::Pairing { what: e.to_string() }),
        }
    }

    /// Adds the pair a ceremony made, under a free handle.
    fn install(&mut self, record: PairRecord, answer: Option<PairingAnswer>) -> Result<PairingResult, NodeError> {
        let answer = answer.map(|a| PairingOffer { payload: a.payload().to_vec(), text: a.text() });
        let peer = self.next_peer()?;
        let now = self.observe_time();
        if self.failed {
            return Err(NodeError::NotRunning);
        }
        let added = self.call(|e| e.add_pair(peer, record, now));
        if self.failed {
            return Err(NodeError::NotRunning);
        }
        added.map_err(|e| NodeError::Pairing { what: e.to_string() })?;
        self.sink.emit(NodeEvent::Paired { peer: peer.0 });
        Ok(PairingResult { peer: peer.0, answer })
    }

    fn compare_introduction(&mut self, handle: EntryHandle, matched: bool, now: Duration) -> Result<Option<u64>, NodeError> {
        if matched {
            let as_peer = self.next_peer()?;
            // A reading after the store was read, which may take time: a
            // suspension during it discards the candidate before the match.
            let now = self.observe_time();
            if self.failed {
                return Err(NodeError::NotRunning);
            }
            let result = self.call(|e| e.compare_introduction(handle, Comparison::Match { as_peer }, now));
            if self.failed {
                return Err(NodeError::NotRunning);
            }
            match result {
                Ok(true) => {
                    self.sink.emit(NodeEvent::IntroInstalled { handle: handle.0, peer: as_peer.0 });
                    Ok(Some(as_peer.0))
                }
                Ok(false) => Err(NodeError::Pairing { what: format!("no introduction {handle} waits for a comparison") }),
                Err(e) => Err(NodeError::Pairing { what: e.to_string() }),
            }
        } else {
            let result = self.call(|e| e.compare_introduction(handle, Comparison::NoMatch, now));
            if self.failed {
                return Err(NodeError::NotRunning);
            }
            match result {
                Ok(true) => Ok(None),
                Ok(false) => Err(NodeError::Pairing { what: format!("no introduction {handle} waits for a comparison") }),
                Err(e) => Err(NodeError::Pairing { what: e.to_string() }),
            }
        }
    }

    // ----- the network

    /// Every 2 seconds and on a hint from the platform: follow the route if
    /// the node does, then report the local address for every pair with a
    /// current address (spec 04, rule 2; `mdp-demo`'s `check_local`).
    fn check_network(&mut self) {
        if self.fixed.is_none() {
            self.follow_route();
            if self.failed {
                return;
            }
        }
        // Each report takes its own reading, after the probe and any move.
        if let Some(local) = self.bearer.as_ref().and_then(|b| b.local().ok()).map(Address::from_socket) {
            self.report_local(local);
        }
    }

    /// Each report with its own reading; none after a drain failed the run.
    fn report_local(&mut self, local: Address) {
        for peer in self.endpoint.peers() {
            if self.failed {
                return;
            }
            if self.endpoint.addresses(peer).and_then(|a| a.current()).is_some() {
                let now = self.observe_time();
                if self.failed {
                    return;
                }
                self.call(|e| e.local_report(peer, local, now));
            }
        }
    }

    /// The IPv4 targets to probe the route toward, most relevant first:
    /// holders' current addresses, other peers' current addresses, then
    /// the same for candidates. Loopback targets say nothing of the
    /// network and are skipped.
    fn route_targets(&self) -> Vec<SocketAddrV4> {
        let peers = self.endpoint.peers();
        let holders: Vec<PeerId> = peers.iter().flat_map(|p| self.endpoint.holders(*p)).collect();
        let (first, rest): (Vec<PeerId>, Vec<PeerId>) = peers.iter().partition(|p| holders.contains(p));
        let ordered: Vec<PeerId> = first.into_iter().chain(rest).collect();
        let mut targets = Vec::new();
        let mut add = |address: Address| {
            if let Address::Udp4 { ip, port } = address {
                let target = SocketAddrV4::new(Ipv4Addr::from(ip), port);
                if !target.ip().is_loopback() && !targets.contains(&target) {
                    targets.push(target);
                }
            }
        };
        for peer in &ordered {
            if let Some(current) = self.endpoint.addresses(*peer).and_then(|a| a.current()) {
                add(current);
            }
        }
        for peer in &ordered {
            for candidate in self.endpoint.addresses(*peer).map(|a| a.candidates()).unwrap_or_default() {
                add(candidate.address());
            }
        }
        targets
    }

    /// The local address the system would send from now, or `None` with no
    /// route at all.
    fn route_source(&mut self) -> Option<Ipv4Addr> {
        let targets = self.route_targets();
        targets.into_iter().chain([DEFAULT_TARGET]).find_map(|target| (self.probe)(target))
    }

    fn follow_route(&mut self) {
        let source = self.route_source();
        let bound = self.bearer.as_ref().and_then(|b| b.local().ok()).map(|a| a.ip());
        // The probe may block (through a suspension too): its result is
        // applied with readings taken after it (`catch_up`, in both), so that
        // a deadline passed with no bearer is decided before a bearer returns.
        match (source, bound) {
            (Some(ip), Some(bound)) if IpAddr::V4(ip) == bound => {}
            (None, None) => {}
            (None, Some(_)) => self.lose_route(),
            (Some(ip), _) => self.bind_to(ip),
        }
    }

    /// No route: whatever fell due is decided under the bearers that were
    /// up, then none is (`Endpoint::set_bearers`), and the socket closes.
    fn lose_route(&mut self) {
        if !self.catch_up() {
            return;
        }
        self.endpoint.set_bearers(Bearers::NONE);
        self.bearer = None;
        self.sink.emit(NodeEvent::NoRoute);
    }

    /// Binds `ip` on the same port, as `mdp-demo`'s `/bind`: the address
    /// packets left from until now is reported first, then the new one, so
    /// that a move made before any periodic check still counts as a local
    /// change.
    fn bind_to(&mut self, ip: Ipv4Addr) {
        let port = self.bearer.as_ref().and_then(|b| b.port().ok()).or(self.last_local.map(|a| a.port()));
        let bound = match port {
            Some(port) => UdpBearer::bind(IpAddr::V4(ip), Some(port), None).or_else(|error| {
                // The port is taken on the new address: one the system
                // chooses, said once. Hints that name the old port stop
                // reaching this endpoint.
                self.sink.emit(NodeEvent::Error { what: format!("cannot bind {ip}:{port} ({error}); taking another port") });
                UdpBearer::bind(IpAddr::V4(ip), self.configured_port, None)
            }),
            None => UdpBearer::bind(IpAddr::V4(ip), self.configured_port, read_port(&self.port_file)),
        };
        let new = match bound {
            Ok(new) => new,
            Err(error) => {
                self.sink.emit(NodeEvent::Error { what: format!("cannot bind {ip}: {error}") });
                return;
            }
        };
        let Ok(local) = new.local().map(Address::from_socket) else { return };
        if let Some(old) = self.last_local {
            self.report_local(old);
            if self.failed {
                return;
            }
        }
        // From no bearer, or to another family: decide what fell due under
        // the bearers that were up, with readings after the bind and the
        // reports, then switch (`Endpoint::set_bearers`).
        if !self.catch_up() {
            return;
        }
        self.endpoint.set_bearers(new.bearers().unwrap_or(Bearers::NONE));
        self.bearer = Some(new);
        self.last_local = Some(local);
        save_port(&self.port_file, local.port(), &mut self.sink);
        self.report_local(local);
        if self.failed {
            return;
        }
        self.sink.emit(NodeEvent::Rebound { addr: local.to_string() });
    }

    // ----- status

    /// Numbers only: no tag, no content, and nothing of who is paired with
    /// whom.
    fn service_status(&self) -> ServiceStatus {
        let (held, counters) = (self.endpoint.held_usage(), self.endpoint.service_counters());
        ServiceStatus {
            policy: self.policy.clone(),
            held_items: held.items as u64,
            held_bytes: held.bytes,
            registered_peers: self.endpoint.registered_peers() as u64,
            relayed_packets: counters.relayed_packets,
            relayed_bytes: counters.relayed_bytes,
            relay_refused: counters.relay_refused,
            items_taken: counters.items_taken,
            items_released: counters.items_released,
            holding_failed: self.endpoint.held_store_failed(),
        }
    }

    fn status(&self) -> NodeStatus {
        let peers = self
            .endpoint
            .peers()
            .into_iter()
            .filter_map(|peer| {
                let pair = self.endpoint.pair(peer)?;
                let addresses = self.endpoint.addresses(peer)?;
                let record = pair.record();
                let counters = self.counters.get(&peer);
                let count = |f: fn(&Counters) -> u64| counters.map_or(0, f);
                let holders = self.endpoint.holders(peer);
                Some(PeerStatus {
                    peer: peer.0,
                    version: record.version(),
                    confirmed: record.state() == State::Confirmed,
                    will_relay: record.peer_caps() & CAP_WILL_RELAY != 0,
                    will_hold: record.peer_caps() & CAP_WILL_HOLD != 0,
                    session: pair.has_session(),
                    handshake_pending: pair.unfinished().is_some(),
                    current_address: addresses.current().map(|a| a.to_string()),
                    believed_reachable: self.endpoint.believes_reachable(peer),
                    stopped: self.endpoint.is_stopped(peer),
                    usable_holders: holders.iter().filter(|h| self.endpoint.holder_usable(**h, peer)).map(|h| h.0).collect(),
                    holders: holders.iter().map(|h| h.0).collect(),
                    relay_holder: self.endpoint.relay_holder(peer).map(|h| h.0),
                    sealed_next: pair.next_counter(),
                    sealed_acknowledged: pair.acknowledged(),
                    sent: count(|c| c.sent),
                    delivered: count(|c| c.delivered),
                    handshakes: count(|c| c.handshakes),
                    sessions: count(|c| c.sessions),
                    validated: count(|c| c.validated),
                    waiting: self.outbox.get(&peer).map_or(0, |l| l.len() as u64),
                    candidates: addresses
                        .candidates()
                        .iter()
                        .map(|c| CandidateStatus {
                            address: c.address().to_string(),
                            rx: u64::try_from(c.rx()).unwrap_or(u64::MAX),
                            tx: u64::try_from(c.tx()).unwrap_or(u64::MAX),
                            cold_probes: c.probes().into(),
                            rendezvous_probes: c.rendezvous_sent().into(),
                        })
                        .collect(),
                })
            })
            .collect();
        NodeStatus {
            bound: self.bearer.as_ref().and_then(|b| b.local().ok()).map(|a| a.to_string()),
            follows_route: self.fixed.is_none(),
            peers,
            held_for_others: self.endpoint.held_usage().items as u64,
            events_dropped: self.sink.dropped_total,
        }
    }
}

/// Whether `path` is `dir` or inside it, comparing absolute forms.
fn inside(path: &Path, dir: &Path) -> bool {
    match (std::path::absolute(path), std::path::absolute(dir)) {
        (Ok(path), Ok(dir)) => path.starts_with(dir),
        _ => false,
    }
}

/// The port file as the node will use it: its parent directory must exist
/// and is resolved by the system (letter case, links, junctions, `..`);
/// the file must not be the store directory, a file in it or inside it, by
/// any path this check can tell leads there ([`holds_store_lock`] on its
/// directory as given and on every directory of its resolved chain, then
/// [`reaches_store`]); and it
/// must be a regular file or absent (not a link, a directory, a FIFO or a
/// device). The parent is the application's own directory: whoever can
/// change it already owns the application's data, so a change after this
/// check is not guarded against.
///
/// The store is one flat directory (`ref/mdp/src/store.rs`: "One directory
/// holds everything"), and a store that holds a directory is refused here,
/// whatever the port file: a directory inside the store can be reached by
/// a name of its own (a bind mount or a share of that directory alone)
/// whose chain shows neither the store nor its `lock`, and no test here
/// could tell a port file there from one outside (review confirmation 19,
/// C3).
///
/// Every check but the lock probe is [`check_port_file_unlocked`], which
/// `Driver::new` also runs before the store is opened (review confirmation
/// 23, C4); the lock probe tells something only while the store is open,
/// so it comes last, here.
fn check_port_file(port_file: &Path, store: &Path) -> Result<PathBuf, NodeError> {
    let resolved = check_port_file_unlocked(port_file, store)?;
    let given = port_file.parent().unwrap_or(port_file);
    if holds_store_lock(given) || resolved.ancestors().skip(1).any(holds_store_lock) {
        return Err(NodeError::Config { what: "the port file must be an application file outside the store directory".into() });
    }
    Ok(resolved)
}

/// The checks of [`check_port_file`] that need no lock held, so that they
/// can be made before the store is opened as well as after: the port
/// file's directory resolved; the store flat; the port file not in the
/// store by its canonical path, nor on Unix by identity ([`reaches_store`]);
/// the file a regular file of its own or absent; and its name, as given and,
/// if it is there, as the system resolves it, not one of the names the
/// store gives its own files ([`a_store_file_name`]). Returns the resolved
/// port file.
fn check_port_file_unlocked(port_file: &Path, store: &Path) -> Result<PathBuf, NodeError> {
    let invalid = |what: &str| NodeError::Config { what: format!("the port file {what}") };
    let given = port_file.parent().ok_or_else(|| invalid("has no parent directory"))?;
    let name = port_file.file_name().ok_or_else(|| invalid("has no file name"))?;
    let parent = fs::canonicalize(given).map_err(|_| invalid("must be in an existing directory"))?;
    let store = fs::canonicalize(store).map_err(|_| invalid("cannot be checked against the store directory"))?;
    let layout = |_| invalid("cannot be checked against the store directory");
    for entry in fs::read_dir(&store).map_err(layout)? {
        if entry.and_then(|e| e.file_type()).map_err(layout)?.is_dir() {
            return Err(invalid("cannot be checked against a store directory that holds a directory (the store is flat)"));
        }
    }
    let resolved = parent.join(name);
    match reaches_store(&parent, &resolved, &store) {
        Ok(false) => {}
        Ok(true) => return Err(invalid("must be an application file outside the store directory")),
        Err(_) => return Err(invalid("cannot be checked against the store directory")),
    }
    let there = match fs::symlink_metadata(&resolved) {
        Ok(meta) if independent_file(&meta) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => return Err(invalid("must be a regular file of its own (not a link, a hard link, a directory or a special file)")),
    };
    let resolved_name = if there { fs::canonicalize(&resolved).map_err(layout)?.file_name().map(|n| n.to_owned()) } else { None };
    if a_store_file_name(name) || resolved_name.as_deref().is_some_and(a_store_file_name) {
        return Err(invalid("must not have the name of a store file (`lock`, `address.key`, `pair-N.state`, `pair-N.addr`, `held-N.item`, or one of them with `.tmp`)"));
    }
    Ok(resolved)
}

/// Whether `name` is, or on some system could be another spelling of, the
/// name of a file the store keeps or may create or remove when it opens
/// (`ref/mdp/src/store.rs`: its `lock`, `address.key`, `pair-N.state`,
/// `pair-N.addr`, `held-N.item`, and any of them followed by `.tmp`, its
/// temporary files, which the open removes, as it removes a `pair-N.addr`
/// with no `pair-N.state`). Compared without regard to ASCII letter case,
/// with what follows a `:` (a Windows stream) and trailing dots and spaces
/// (which Windows drops) left out, and with any run of digits taken as a
/// number: a port file so named is refused wherever it is, since a name
/// that reaches the store directory by a path neither the canonical path
/// nor an identity shows (a share path on Windows) would otherwise be
/// removed by the open before the lock probe could tell it (review
/// confirmation 23, C4). A Windows short name (`PAIR-7~1.ADD`) is told by
/// the caller, from the name the system resolves an existing file to.
fn a_store_file_name(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    let name = name.split(':').next().unwrap_or_default().trim_end_matches(['.', ' ']);
    let name = name.strip_suffix(".tmp").unwrap_or(name);
    let numbered = |prefix: &str, suffix: &str| {
        name.strip_prefix(prefix).and_then(|n| n.strip_suffix(suffix)).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    name == STORE_LOCK || name == "address.key" || numbered("pair-", ".state") || numbered("pair-", ".addr") || numbered("held-", ".item")
}

/// The name of the file the store holds locked while it is open
/// (`LOCK_FILE` in `ref/mdp/src/store.rs`).
const STORE_LOCK: &str = "lock";

/// Whether `dir` is a store directory that is open now: its `lock` file is
/// there, and a lock taken on it through this path is refused because the
/// lock is held (`File::try_lock` gives `TryLockError::WouldBlock`). A lock
/// belongs to the file, not to the name it was opened by, so this tells the
/// store directory reached through any name of it: a share path that leads
/// back to this machine (`\\localhost\D$\...`), a junction, a link,
/// another case. The node's own store holds its lock while this probe runs
/// (it runs once the store is open; `Driver::new`). The file is opened
/// to read only, never created; a lock taken here (the directory is no open
/// store) is released when the file is closed, at once. The same probe as
/// `mdp-demo`'s guard on `--payload-out`. A directory that is another open
/// store (another node's, in this process or another) is refused too.
///
/// Only a regular file is opened, checked first without following a link
/// (`fs::symlink_metadata`): opening a FIFO named `lock` with no writer
/// would block the start for good, and a device could block too. Anything
/// else at that name (a FIFO, a device, a directory, a link, or nothing)
/// means "not shown to be the store", at once (review confirmation 19, C1).
/// As for the port file itself, a name replaced between this check and the
/// open is not guarded against: the directories probed are the
/// application's own.
fn holds_store_lock(dir: &Path) -> bool {
    let path = dir.join(STORE_LOCK);
    if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()) {
        return false;
    }
    match fs::File::open(path) {
        Ok(file) => matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)),
        Err(_) => false,
    }
}

/// Whether the port file `resolved` (in the canonical directory `parent`)
/// is the store directory `store` (canonical), a file in it or inside it:
/// by path, the canonical `resolved` under the canonical `store`; and on
/// Unix (Android, iOS) also by identity, which tells a directory alias that
/// `fs::canonicalize` does not resolve (a bind mount of the store
/// directory, or of a directory above it): the device and inode of
/// `parent` and of every directory above it, compared with the store
/// directory's, and, if the port file is there, its own device and inode
/// compared with those of every entry of the store (the store is one flat
/// directory: `ref/mdp/src/store.rs`). The same rule as `mdp-demo`'s guard
/// on `--payload-out` (`is_same` in `ref/mdp/src/bin/mdp-demo.rs`).
///
/// Limits, recorded: on Windows the standard library has no stable file
/// identity (its volume serial number and file index are unstable), and
/// the project adds no dependency and no `unsafe`, so there this test is
/// the canonical path alone (which does not resolve a share path that
/// leads back to this machine, `\\localhost\D$\...`, to `D:\`), and the
/// directory chain is told before it by the lock probe
/// ([`holds_store_lock`]). A hard link to a store file, named in a
/// directory outside the store, is not told on Windows (no link count in
/// `std`: [`independent_file`]), and it need not be: the port is kept by
/// replacing the name ([`replace_file`]), never by writing through it, so
/// such a file keeps its bytes (review confirmation 19, C2). Each read of
/// it as a kept port ([`read_port`]) is limited to 16 bytes; the start and
/// the save may both read it before it is replaced; a save replaces the
/// name only if the kept port needs updating, and the name then names the
/// new port file (review confirmation 20, C7). On Android `File::try_lock` is
/// unsupported, so the probe tells nothing there and the device and inode
/// test below is the check. Where a file system does not carry a lock from
/// one name of a file to another (a share that does not pass byte-range
/// locks on), the probe tells nothing either. An error reading an identity
/// is returned, and the caller refuses the port file.
fn reaches_store(parent: &Path, resolved: &Path, store: &Path) -> std::io::Result<bool> {
    if resolved.starts_with(store) {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let id = |meta: &fs::Metadata| (meta.dev(), meta.ino());
        let store_id = id(&fs::metadata(store)?);
        for dir in parent.ancestors() {
            if id(&fs::metadata(dir)?) == store_id {
                return Ok(true);
            }
        }
        let own = match fs::symlink_metadata(resolved) {
            Ok(meta) => id(&meta),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        for entry in fs::read_dir(store)? {
            match fs::symlink_metadata(entry?.path()) {
                Ok(meta) if id(&meta) == own => return Ok(true),
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(false)
}

/// Whether `path` is a regular file of its own, not following a link: on
/// Unix (Android, iOS) also not a hard link, which could be another name
/// of a file in the store. Windows has no stable way to count links in
/// `std`; there the check is the file type alone.
fn regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| independent_file(&meta))
}

fn independent_file(meta: &fs::Metadata) -> bool {
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink() == 1
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Of the pair's holders whose current address was the packet's source,
/// the relay holder if it is one of them, else the first (two handles may
/// name holders at one address).
fn through_holder(mut matching: impl Iterator<Item = PeerId>, relay: Option<PeerId>) -> Option<PeerId> {
    let first = matching.next()?;
    if Some(first) == relay {
        return Some(first);
    }
    matching.find(|holder| Some(*holder) == relay).or(Some(first))
}

/// The event for an introduction notice, the code, role and instruction
/// passed as the core gives them. `None` for `Notice::Held`: given only
/// after a restart by an endpoint that persists introductions, which this
/// one does not.
fn notice_event(notice: Notice) -> Option<NodeEvent> {
    Some(match notice {
        Notice::Offered { peer, handle } => NodeEvent::IntroOffered { peer: peer.0, handle: handle.0 },
        Notice::Code { peer, handle, code, role } => NodeEvent::IntroCode {
            peer: peer.0,
            handle: handle.0,
            code,
            role: match role {
                Role::First => IntroRole::First,
                Role::Second => IntroRole::Second,
            },
            instruction: role.instruction().to_string(),
        },
        Notice::Spent { peer, handle } => NodeEvent::IntroEnded { peer: peer.0, handle: handle.0, why: "spent".into() },
        Notice::Ended { peer, handle, reason } => NodeEvent::IntroEnded {
            peer: peer.0,
            handle: handle.0,
            why: match reason {
                EndReason::TimeLimit => "time_limit",
                EndReason::Resumed => "resumed",
            }
            .into(),
        },
        Notice::Held { .. } => return None,
    })
}

/// How the data came, from the holder of the pair whose current address
/// was the packet's source (`through`), the pair's relay holder now
/// (`relay`), and whether the pair had a session when the packet arrived:
/// `core-api.md`, gap V1.
fn via(through: Option<PeerId>, relay: Option<PeerId>, had_session: bool) -> Via {
    match through {
        None => Via::Direct,
        Some(_) if !had_session => Via::Held,
        Some(holder) if relay == Some(holder) => Via::Relay,
        // Through a holder that is not the pair's relay: V1 leaves this
        // open; a holder carries data otherwise only as a held datagram.
        Some(_) => Via::Held,
    }
}

/// What the outbox does with a line after an offer (`core-api.md`,
/// "Sending").
#[derive(Debug, PartialEq, Eq)]
enum Disposition {
    /// Handed to the network: reported `Sent`, taken out.
    Sent,
    /// Kept and offered again.
    Keep,
    /// Reported `NotSent` with this reason, taken out.
    Drop(NotSentReason),
}

fn disposition(offer: Offer) -> Disposition {
    match offer {
        Offer::Sent | Offer::SentAndHandshakeStarted => Disposition::Sent,
        Offer::HandshakeStarted | Offer::ValidationStarted | Offer::NotSent(NotSent::NoAddress | NotSent::NoCredit) => {
            Disposition::Keep
        }
        Offer::NotSent(NotSent::TooLong) => Disposition::Drop(NotSentReason::TooLong),
        Offer::NotSent(NotSent::UnknownPeer) => Disposition::Drop(NotSentReason::UnknownPeer),
        Offer::NotSent(NotSent::Stopped) => Disposition::Drop(NotSentReason::Stopped),
        Offer::NotSent(NotSent::Failed) => Disposition::Drop(NotSentReason::Failed),
    }
}

/// The kept port, if the file holds one. No more than 16 bytes are read;
/// anything but a regular file (checked again here, not following a link)
/// is not read.
fn read_port(path: &Path) -> Option<u16> {
    use std::io::Read;
    if !regular_file(path) {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path).ok()?.take(16).read_to_string(&mut text).ok()?;
    text.trim().parse().ok()
}

/// Keeps the port in the file, if it is a regular file or absent (checked
/// again here); anything else is left alone.
fn save_port(path: &Path, port: u16, sink: &mut Sink) {
    let usable = regular_file(path) || matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    if usable
        && read_port(path) != Some(port)
        && let Err(error) = replace_file(path, port.to_string().as_bytes())
    {
        sink.emit(NodeEvent::Error { what: format!("cannot keep the port in {}: {error}", path.display()) });
    }
}

/// Replaces the file `path` with `bytes` by atomic replacement, as the
/// store replaces its own files (`FileStore::replace` in
/// `ref/mdp/src/store.rs`): a temporary file beside it, created new
/// ([`temporary_name`]: the port file's name, this process's id and a
/// counter), written, then renamed over `path`. A rename re-points the name
/// and never writes through the file it named: if `path` was another name
/// of some other file (a hard link, which Windows cannot count), that file
/// keeps its bytes (review confirmation 19, C2).
///
/// Only a file this call created is ever removed: a name already taken (by
/// anything: an application file, a link, another save's temporary file) is
/// left alone and the next name is tried, at most [`TEMPORARY_TRIES`]
/// times, after which the save fails with `AlreadyExists` and nothing is
/// written (review confirmation 20, C1: the port file is the one name the
/// application gave; its siblings are not the wrapper's). The temporary
/// file is removed if the write or the rename fails, and at no other time.
fn replace_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut taken = None;
    for _ in 0..TEMPORARY_TRIES {
        let temporary = temporary_name(path, TEMPORARY_COUNTER.fetch_add(1, Ordering::SeqCst));
        let mut file = match fs::OpenOptions::new().write(true).create_new(true).open(&temporary) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                taken = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        let written = (|| {
            file.write_all(bytes)?;
            file.flush()?;
            drop(file);
            fs::rename(&temporary, path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return written;
    }
    Err(taken.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::AlreadyExists)))
}

/// How many temporary names [`replace_file`] tries before it gives up.
const TEMPORARY_TRIES: u64 = 16;

/// Counts the temporary names this process has tried, so that no two saves
/// try the same one.
static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The `n`th temporary name for `path`: `<port file>.<process id>-<n>.tmp`,
/// beside it.
fn temporary_name(path: &Path, n: u64) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}-{n}.tmp", std::process::id()));
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `core-api.md`, gap V1, word for word: through a holder, relay only
    /// with a session and when that holder is `relay_holder(peer)`; held
    /// with no session.
    #[test]
    fn via_follows_gap_v1() {
        let (h1, h2) = (Some(PeerId(1)), Some(PeerId(2)));
        assert_eq!(via(None, h1, true), Via::Direct);
        assert_eq!(via(None, None, false), Via::Direct);
        assert_eq!(via(h1, h1, false), Via::Held);
        assert_eq!(via(h1, h1, true), Via::Relay);
        assert_eq!(via(h2, h1, true), Via::Held);
        assert_eq!(via(h1, None, true), Via::Held);
    }

    /// The outbox's table (`core-api.md`, "Sending"); `ValidationStarted`
    /// needs a pair with a session and no current address, which the test
    /// bed cannot make on demand (M10).
    #[test]
    fn the_offer_table() {
        use Disposition::*;
        assert_eq!(disposition(Offer::Sent), Sent);
        assert_eq!(disposition(Offer::SentAndHandshakeStarted), Sent);
        assert_eq!(disposition(Offer::HandshakeStarted), Keep);
        assert_eq!(disposition(Offer::ValidationStarted), Keep);
        assert_eq!(disposition(Offer::NotSent(NotSent::NoAddress)), Keep);
        assert_eq!(disposition(Offer::NotSent(NotSent::NoCredit)), Keep);
        assert_eq!(disposition(Offer::NotSent(NotSent::TooLong)), Drop(NotSentReason::TooLong));
        assert_eq!(disposition(Offer::NotSent(NotSent::UnknownPeer)), Drop(NotSentReason::UnknownPeer));
        assert_eq!(disposition(Offer::NotSent(NotSent::Stopped)), Drop(NotSentReason::Stopped));
        assert_eq!(disposition(Offer::NotSent(NotSent::Failed)), Drop(NotSentReason::Failed));
    }

    /// The port file is checked as the system resolves its directory
    /// (`.`, `..`, letter case on Windows), must lie outside the store, and
    /// must be a regular file or absent.
    #[test]
    fn the_port_file_check() {
        let dir = std::env::temp_dir().join(format!("mdp-ffi-portfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = dir.join("a-store");
        fs::create_dir_all(&store).unwrap();
        fs::create_dir_all(dir.join("other")).unwrap();
        let refused = |path: &Path| matches!(check_port_file(path, &store), Err(NodeError::Config { .. }));
        assert!(refused(&store.join("port")));
        assert!(refused(&store));
        assert!(refused(&dir.join("other").join("..").join("a-store").join("port")));
        assert!(refused(&dir.join("a-store").join("sub").join("port")), "a missing directory");
        assert!(refused(&dir.join("missing").join("a.port")), "a missing directory");
        assert!(refused(&dir.join("other")), "a directory");
        #[cfg(windows)]
        assert!(refused(Path::new(&format!("{}\\port", store.to_string_lossy().to_uppercase()))));
        // A junction to the store, or to a directory above it (Windows;
        // `fs::canonicalize` follows a junction): a stored pair's state named
        // through it is refused, and so is a new file there; a junction to
        // a directory outside the store is not (review confirmation 18, C1).
        #[cfg(windows)]
        {
            let junction = |link: &Path, target: &Path| {
                let made = std::process::Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(link).arg(target).output().unwrap();
                assert!(made.status.success(), "mklink /J: {made:?}");
            };
            fs::write(store.join("pair-1.state"), b"4000").unwrap();
            junction(&dir.join("j-store"), &store);
            junction(&dir.join("j-up"), &dir);
            junction(&dir.join("j-other"), &dir.join("other"));
            assert!(refused(&dir.join("j-store").join("pair-1.state")));
            assert!(refused(&dir.join("j-store").join("port")));
            assert!(refused(&dir.join("j-up").join("a-store").join("pair-1.state")));
            assert!(refused(&dir.join("j-up").join("A-STORE").join("..").join("a-store").join("port")));
            assert_eq!(check_port_file(&dir.join("j-other").join("a.port"), &store).unwrap(), fs::canonicalize(dir.join("other")).unwrap().join("a.port"));
            assert_eq!(fs::read(store.join("pair-1.state")).unwrap(), b"4000");
            // The lock probe (stage manager, round 20): while the store
            // holds its `lock` file locked, as an open store does, a path
            // through this machine's own administrative share
            // (`\\localhost\C$\...`), which `fs::canonicalize` resolves to
            // the share and not to the drive, is told to be the store. Not
            // while nothing holds the lock: the canonical path alone does
            // not see it.
            let held = fs::File::create(store.join(STORE_LOCK)).unwrap();
            held.lock().unwrap();
            assert!(holds_store_lock(&store) && !holds_store_lock(&dir) && !holds_store_lock(&dir.join("other")));
            let text = store.to_string_lossy().into_owned();
            let share = match text.strip_prefix(r"\\?\").unwrap_or(&text).split_once(":\\") {
                Some((drive, rest)) if drive.len() == 1 => Some(PathBuf::from(format!(r"\\localhost\{drive}$\{rest}"))),
                _ => None,
            };
            match share.filter(|s| fs::metadata(s).is_ok()) {
                Some(share) => {
                    assert!(!fs::canonicalize(&share).unwrap().starts_with(fs::canonicalize(&store).unwrap()), "{share:?}");
                    assert!(refused(&share.join("pair-1.state")));
                    assert!(refused(&share.join("port")));
                    assert!(refused(&share.join("..").join("a-store").join("port")));
                    // In a directory inside the store, reached through the
                    // share: its own directory holds no `lock`; the store
                    // above it in the resolved chain does.
                    fs::create_dir_all(store.join("inner")).unwrap();
                    assert!(refused(&share.join("inner").join("port")));
                    fs::remove_dir(store.join("inner")).unwrap();
                    drop(held);
                    assert!(!holds_store_lock(&store));
                    assert!(!refused(&share.join("port")), "no lock held: the canonical path alone");
                }
                None => {
                    eprintln!("the_port_file_check: {text}: no \\\\localhost administrative share here; the share case is not run");
                    drop(held);
                }
            }
            fs::remove_file(store.join(STORE_LOCK)).unwrap();
            assert_eq!(fs::read(store.join("pair-1.state")).unwrap(), b"4000");
            fs::remove_file(store.join("pair-1.state")).unwrap();
        }
        // The lock probe on every system where `File::try_lock` works: a
        // directory whose `lock` file is held is told to be a store, by any
        // name of it; one whose `lock` is not held, or that has none, is not.
        {
            let held = fs::File::create(store.join(STORE_LOCK)).unwrap();
            if held.try_lock().is_ok() {
                assert!(holds_store_lock(&store));
                assert!(!holds_store_lock(&dir));
                held.unlock().unwrap();
                assert!(!holds_store_lock(&store));
            }
            drop(held);
            fs::remove_file(store.join(STORE_LOCK)).unwrap();
            // The probe of the directories above the port file's own (review
            // confirmation 20, C6): a held `lock` in an ordinary directory
            // (not the node's store, which stays flat) refuses a port file
            // in a directory below it whose own directory has no `lock`;
            // not once the lock is released.
            let other = dir.join("other");
            fs::create_dir_all(other.join("child")).unwrap();
            let held = fs::File::create(other.join(STORE_LOCK)).unwrap();
            if held.try_lock().is_ok() {
                let below = other.join("child").join("port");
                assert!(refused(&below), "a held lock in a directory above");
                held.unlock().unwrap();
                assert!(!refused(&below));
            }
            drop(held);
            fs::remove_file(other.join(STORE_LOCK)).unwrap();
            fs::remove_dir(other.join("child")).unwrap();
        }
        // The probe opens only a regular file (review confirmation 19, C1):
        // a directory named `lock` (every system), and on Unix a FIFO named
        // `lock` with no writer, which an open would wait on for good, in
        // the port file's directory or in one above it, are "not the
        // store", at once. Each check runs on a thread of its own and is
        // waited for at most 10 s; a thread still blocked then is left
        // behind (it ends with the test process) and the test fails.
        {
            let promptly = |what: &str, check: Box<dyn FnOnce() -> bool + Send>| {
                let (tx, rx) = mpsc::channel();
                let worker = std::thread::spawn(move || {
                    let _ = tx.send(check());
                });
                let answer = rx.recv_timeout(Duration::from_secs(10));
                if answer.is_ok() {
                    worker.join().unwrap();
                }
                assert_eq!(answer, Ok(true), "{what}: no prompt answer");
            };
            let odd = dir.join("odd-lock");
            fs::create_dir_all(odd.join("lock")).unwrap();
            fs::create_dir_all(odd.join("below")).unwrap();
            let store_c = store.clone();
            let (in_odd, below) = (odd.join("a.port"), odd.join("below").join("a.port"));
            promptly(
                "a directory named lock",
                Box::new(move || {
                    !holds_store_lock(&odd)
                        && check_port_file(&in_odd, &store_c).is_ok()
                        && check_port_file(&below, &store_c).is_ok()
                }),
            );
            #[cfg(unix)]
            {
                let fifo_dir = dir.join("fifo-lock");
                fs::create_dir_all(fifo_dir.join("below")).unwrap();
                let fifo = fifo_dir.join("lock");
                let made = std::process::Command::new("mkfifo").arg(&fifo).status();
                assert!(made.is_ok_and(|s| s.success()), "mkfifo");
                let store_c = store.clone();
                promptly(
                    "a FIFO named lock",
                    Box::new(move || {
                        !holds_store_lock(&fifo_dir)
                            && check_port_file(&fifo_dir.join("a.port"), &store_c).is_ok()
                            && check_port_file(&fifo_dir.join("below").join("a.port"), &store_c).is_ok()
                    }),
                );
            }
        }
        // The store is flat: one that holds a directory is refused, whatever
        // the port file, since a directory inside the store can be reached
        // by a name of its own whose chain shows neither the store nor its
        // `lock` (review confirmation 19, C3). Once it is gone, the same
        // port file is accepted.
        fs::create_dir_all(store.join("inner")).unwrap();
        assert!(refused(&dir.join("a.port")), "a store that holds a directory");
        #[cfg(unix)]
        {
            // The review's sequence, where a bind mount can be made (as root):
            // the store's inner directory alone mounted elsewhere; its
            // chain there shows no store.
            let mounted = dir.join("mounted-inner");
            fs::create_dir_all(&mounted).unwrap();
            let mount = std::process::Command::new("mount").arg("--bind").arg(store.join("inner")).arg(&mounted).output();
            if mount.is_ok_and(|m| m.status.success()) {
                assert!(refused(&mounted.join("port")));
                let _ = std::process::Command::new("umount").arg(&mounted).status();
            } else {
                eprintln!("the_port_file_check: no bind mount here (not root): the inner bind-mount case is not run");
            }
            assert!(!store.join("inner").join("port").exists());
        }
        fs::remove_dir(store.join("inner")).unwrap();
        assert!(!refused(&dir.join("a.port")));
        // The port is kept by replacing the name, never by writing through
        // it (review confirmation 19, C2): a port file that is a hard link
        // to a store file (which Windows cannot tell: accepted there and
        // read, at most 16 bytes each time; refused on Unix) leaves the
        // store file with its bytes; the port file then holds the port.
        {
            fs::write(store.join("pair-1.state"), b"4000").unwrap();
            let alias = dir.join("hard.port");
            fs::hard_link(store.join("pair-1.state"), &alias).unwrap();
            #[cfg(not(unix))]
            {
                assert_eq!(check_port_file(&alias, &store).unwrap(), fs::canonicalize(&dir).unwrap().join("hard.port"));
                assert_eq!(read_port(&alias), Some(4000), "read, not written");
            }
            #[cfg(unix)]
            assert!(refused(&alias));
            let (tx, rx) = mpsc::sync_channel(4);
            let mut sink = Sink::new(tx, Arc::new(Shared::default()), 4);
            save_port(&alias, 4001, &mut sink);
            assert_eq!(fs::read(store.join("pair-1.state")).unwrap(), b"4000", "written through the port file's name");
            #[cfg(not(unix))]
            assert_eq!(read_port(&alias), Some(4001));
            // No name but the port file's is the wrapper's (review
            // confirmation 20, C1): a hard link to a store file at the
            // round-21 temporary name (`plain.port.tmp`) and application
            // files at the next three names of this process's pattern each
            // keep their bytes and their name; the port is saved under the
            // first name nobody held, which is then gone (renamed).
            let plain = dir.join("plain.port");
            let old = dir.join("plain.port.tmp");
            fs::hard_link(store.join("pair-1.state"), &old).unwrap();
            let kept = |from: u64, count: u64| -> Vec<(PathBuf, Vec<u8>)> {
                (from..from + count).map(|n| (temporary_name(&plain, n), format!("keep this file {n}").into_bytes())).collect()
            };
            let survive = |files: &[(PathBuf, Vec<u8>)]| {
                for (name, bytes) in files {
                    assert_eq!(&fs::read(name).unwrap(), bytes, "{name:?} lost or changed");
                }
            };
            let next = TEMPORARY_COUNTER.load(Ordering::SeqCst);
            let occupied = kept(next, 3);
            for (name, bytes) in &occupied {
                fs::write(name, bytes).unwrap();
            }
            save_port(&plain, 4002, &mut sink);
            assert_eq!(fs::read(store.join("pair-1.state")).unwrap(), b"4000", "written through the temporary name");
            assert_eq!(fs::read(&old).unwrap(), b"4000", "the old temporary name removed or written");
            survive(&occupied);
            assert_eq!(read_port(&plain), Some(4002));
            assert!(!temporary_name(&plain, next + 3).exists(), "the temporary file is renamed");
            assert_eq!(sink.dropped, 0);
            assert_eq!(sink.shared.queued.load(Ordering::SeqCst), 0, "no error reported");
            // Every name it may try held: the save fails, says so, and
            // removes and writes nothing; once they are gone it saves.
            let next = TEMPORARY_COUNTER.load(Ordering::SeqCst);
            let all = kept(next, TEMPORARY_TRIES);
            for (name, bytes) in &all {
                fs::write(name, bytes).unwrap();
            }
            assert_eq!(replace_file(&plain, b"4003").unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
            survive(&all);
            assert_eq!(read_port(&plain), Some(4002));
            let again = kept(TEMPORARY_COUNTER.load(Ordering::SeqCst), TEMPORARY_TRIES);
            for (name, bytes) in &again {
                fs::write(name, bytes).unwrap();
            }
            save_port(&plain, 4003, &mut sink);
            survive(&again);
            assert_eq!(read_port(&plain), Some(4002));
            assert_eq!(sink.shared.queued.load(Ordering::SeqCst), 1, "the failed save is reported");
            // Reported as the `Error` it is, and nothing else (review
            // confirmation 21, C4): the receiver is only the test's oracle.
            assert!(
                matches!(rx.try_recv(), Ok(NodeEvent::Error { what })
                    if what.starts_with(&format!("cannot keep the port in {}:", plain.display()))),
                "not the save's Error"
            );
            assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
            for (name, _) in occupied.iter().chain(&all).chain(&again) {
                fs::remove_file(name).unwrap();
            }
            assert!(replace_file(&plain, b"4003").is_ok());
            assert_eq!(read_port(&plain), Some(4003));
            assert_eq!(fs::read(&old).unwrap(), b"4000");
            assert_eq!(fs::read(store.join("pair-1.state")).unwrap(), b"4000");
            for name in ["hard.port", "plain.port", "plain.port.tmp"] {
                fs::remove_file(dir.join(name)).unwrap();
            }
            fs::remove_file(store.join("pair-1.state")).unwrap();
        }
        // Unix: the identity test of `reaches_store`, given paths that do
        // not show the store (a symbolic link stands in for an alias that
        // `fs::canonicalize` does not resolve, such as a bind mount): a
        // directory that is the store, one whose parent is, and a file that
        // is a store file (a hard link), each by device and inode; a
        // directory elsewhere is not (review confirmation 18, C1).
        #[cfg(unix)]
        {
            fs::write(store.join("pair-1.state"), b"4000").unwrap();
            std::os::unix::fs::symlink(&store, dir.join("store-link")).unwrap();
            std::os::unix::fs::symlink(&dir, dir.join("up-link")).unwrap();
            let by_id = |parent: &Path, name: &str| reaches_store(parent, &parent.join(name), &fs::canonicalize(&store).unwrap()).unwrap();
            assert!(by_id(&dir.join("store-link"), "port"));
            assert!(by_id(&dir.join("store-link"), "pair-1.state"));
            assert!(by_id(&dir.join("up-link").join("a-store"), "port"));
            fs::hard_link(store.join("pair-1.state"), dir.join("other").join("state-link")).unwrap();
            assert!(by_id(&dir.join("other"), "state-link"));
            assert!(!by_id(&dir.join("other"), "a.port"));
            assert!(!by_id(&dir.join("up-link"), "a.port"));
            fs::remove_file(dir.join("other").join("state-link")).unwrap();
            fs::remove_file(store.join("pair-1.state")).unwrap();
            // The review's sequence, where a bind mount can be made (as root, in
            // a container): the store's directory mounted at `mounted`, the
            // port file named as a stored pair's state through it. Refused,
            // and the state is neither read as a port nor written.
            let mounted = dir.join("mounted");
            fs::create_dir_all(&mounted).unwrap();
            fs::write(store.join("pair-1.state"), b"4000").unwrap();
            let mount = std::process::Command::new("mount").arg("--bind").arg(&store).arg(&mounted).output();
            if mount.is_ok_and(|m| m.status.success()) {
                let alias = mounted.join("pair-1.state");
                assert_ne!(fs::canonicalize(&alias).unwrap(), fs::canonicalize(store.join("pair-1.state")).unwrap(), "a bind mount");
                assert!(refused(&alias));
                assert!(refused(&mounted.join("port")));
                let _ = std::process::Command::new("umount").arg(&mounted).status();
            } else {
                eprintln!("the_port_file_check: no bind mount here (not root): the bind-mount case is not run");
            }
            assert_eq!(fs::read(store.join("pair-1.state")).unwrap(), b"4000");
            fs::remove_file(store.join("pair-1.state")).unwrap();
        }
        #[cfg(unix)]
        {
            // A link, even a dangling one whose target would be in the store.
            std::os::unix::fs::symlink(store.join("port"), dir.join("link.port")).unwrap();
            assert!(refused(&dir.join("link.port")));
            // A hard link: another name of a file in the store. Refused at
            // start, and neither read nor written later (its content would
            // parse as a port).
            fs::write(store.join("pair-1.state"), b"4000").unwrap();
            let alias = dir.join("alias.port");
            fs::hard_link(store.join("pair-1.state"), &alias).unwrap();
            assert!(refused(&alias));
            assert_eq!(read_port(&alias), None);
            let (tx, _rx) = mpsc::sync_channel(2);
            let mut sink = Sink::new(tx, Arc::new(Shared::default()), 2);
            save_port(&alias, 4001, &mut sink);
            assert_eq!(fs::read(store.join("pair-1.state")).unwrap(), b"4000");
            // A FIFO: opening it could block the start. Not opened here
            // either: `read_port` and `save_port` open only what
            // `regular_file` accepts.
            let fifo = dir.join("fifo.port");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            if made.is_ok_and(|s| s.success()) {
                assert!(refused(&fifo));
                assert!(!regular_file(&fifo));
            }
        }
        let fine = check_port_file(&dir.join("a.port"), &store).unwrap();
        assert_eq!(fine, fs::canonicalize(&dir).unwrap().join("a.port"));
        fs::write(&fine, "4000").unwrap();
        assert_eq!(check_port_file(&dir.join("a.port"), &store).unwrap(), fine);
        assert_eq!(read_port(&fine), Some(4000));
        assert_eq!(read_port(&dir.join("other")), None, "not a regular file: not read");
        let _ = fs::remove_dir_all(dir);
    }

    /// A port file with the name of a store file, or another spelling of
    /// one, is refused wherever it is (review confirmation 23, C4): the names
    /// `ref/mdp/src/store.rs` gives its files, and their temporary names,
    /// in any letter case, with a trailing dot or space, or a stream after
    /// a `:`; and, on Windows, a short name (`PAIR-9~1.ADD`) of a file whose
    /// own name is one, told from the name the system resolves it to. Names
    /// that only look like them are not refused.
    #[test]
    fn a_port_file_with_a_store_file_name_is_refused() {
        use std::ffi::OsStr;
        let store_names = [
            "lock", "address.key", "pair-7.state", "pair-7.addr", "held-12.item", "pair-7.addr.tmp", "pair-7.state.tmp", "held-0.item.tmp",
            "address.key.tmp", "PAIR-7.ADDR", "Lock", "pair-7.addr.", "pair-7.addr . ", "pair-7.addr:stream", "pair-007.addr",
        ];
        for name in store_names {
            assert!(a_store_file_name(OsStr::new(name)), "{name}");
        }
        let other_names = [
            "a.port", "port", "pair-.addr", "pair-x.addr", "pair-7x.addr", "pair-7.addr.port", "pair-7.adr", "held-7.items", "address.keys", "locks",
            "my-lock", "pair-7.tmp", "pair-7.state.tmp.tmp", "apair-7.addr", ".tmp", "pair-7.state-",
        ];
        for name in other_names {
            assert!(!a_store_file_name(OsStr::new(name)), "{name}");
        }
        let dir = std::env::temp_dir().join(format!("mdp-ffi-portname-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = dir.join("a-store");
        fs::create_dir_all(&store).unwrap();
        fs::create_dir_all(dir.join("other")).unwrap();
        let refused = |path: &Path| matches!(check_port_file_unlocked(path, &store), Err(NodeError::Config { .. }));
        fs::write(dir.join("other").join("pair-9.addr"), b"keep").unwrap();
        assert!(refused(&dir.join("other").join("pair-9.addr")), "there");
        assert!(refused(&dir.join("other").join("held-3.item")), "absent");
        assert!(!refused(&dir.join("other").join("a.port")));
        #[cfg(windows)]
        {
            let short = dir.join("other").join("PAIR-9~1.ADD");
            if fs::metadata(&short).is_ok() {
                assert!(!a_store_file_name(short.file_name().unwrap()));
                assert!(refused(&short), "a short name of a store file name");
            } else {
                eprintln!("a_port_file_with_a_store_file_name_is_refused: no short names on this volume; the short-name case is not run");
            }
        }
        assert_eq!(fs::read(dir.join("other").join("pair-9.addr")).unwrap(), b"keep");
        let _ = fs::remove_dir_all(dir);
    }

    /// Of two holders at the source address, the relay holder is the one
    /// the data came through, wherever it is in the list; otherwise the
    /// first (R11).
    #[test]
    fn the_relay_holder_wins_among_holders_at_one_address() {
        let (h1, h2, h3) = (PeerId(1), PeerId(2), PeerId(3));
        assert_eq!(through_holder([h1, h2].into_iter(), Some(h2)), Some(h2));
        assert_eq!(through_holder([h2, h1].into_iter(), Some(h2)), Some(h2));
        assert_eq!(through_holder([h1, h2].into_iter(), Some(h3)), Some(h1));
        assert_eq!(through_holder([h1, h2].into_iter(), None), Some(h1));
        assert_eq!(through_holder(std::iter::empty(), Some(h1)), None);
        assert_eq!(via(through_holder([h1, h2].into_iter(), Some(h2)), Some(h2), true), Via::Relay);
    }

    /// The code, role and instruction of a notice pass through unchanged,
    /// leading zeros included.
    #[test]
    fn a_code_notice_passes_through_unchanged() {
        for (role, expected, instruction) in
            [(Role::First, IntroRole::First, "say this code"), (Role::Second, IntroRole::Second, "check the code you hear")]
        {
            let notice = Notice::Code { peer: PeerId(4), handle: EntryHandle(9), code: "001027".into(), role };
            assert_eq!(
                notice_event(notice),
                Some(NodeEvent::IntroCode { peer: 4, handle: 9, code: "001027".into(), role: expected, instruction: instruction.into() })
            );
        }
        let ended = Notice::Ended { peer: PeerId(4), handle: EntryHandle(9), reason: EndReason::Resumed };
        assert_eq!(notice_event(ended), Some(NodeEvent::IntroEnded { peer: 4, handle: 9, why: "resumed".into() }));
    }

    /// Ordinary events stop at the limit and are counted; introduction
    /// notices may use the reserve above it, and are refused only once it
    /// too is full. Events taken off by the dispatcher make room again.
    #[test]
    fn the_sink_keeps_a_reserve_for_notices() {
        let (queue, taken) = mpsc::sync_channel(2 + NOTICE_RESERVE);
        let shared = Arc::new(Shared::default());
        let mut sink = Sink::new(queue, shared.clone(), 2 + NOTICE_RESERVE);
        let queued = &shared.queued;
        sink.limit = 2;
        for _ in 0..3 {
            sink.emit(NodeEvent::NoRoute);
        }
        assert_eq!((queued.load(Ordering::SeqCst), sink.dropped), (2, 1));
        let code = || NodeEvent::IntroCode { peer: 1, handle: 1, code: "001027".into(), role: IntroRole::First, instruction: "say this code".into() };
        for _ in 0..NOTICE_RESERVE {
            assert!(sink.notice(code()));
        }
        assert!(!sink.notice(code()), "the reserve is full");
        // The terminal error of an exceptional end, with no room: handed
        // to the dispatcher.
        sink.terminal(CODE_LOST);
        assert!(shared.code_lost.load(Ordering::SeqCst));
        assert_eq!(sink.dropped, 2);
        // The dispatcher takes one: the count waits for ordinary room.
        taken.recv().unwrap();
        queued.fetch_sub(1, Ordering::SeqCst);
        sink.flush();
        assert_eq!(sink.dropped, 2, "no ordinary room yet: 2 + 64 - 1 still wait");
        drop(sink);
        assert_eq!(shared.final_dropped.load(Ordering::SeqCst), 2, "handed to the dispatcher");
    }

    /// A file read with `FILE_EVENTS` places free keeps its line and its
    /// `FileRead` whatever else its drain gives: with the ordinary places
    /// and the notices' reserve then all taken, both are still queued, in
    /// the two places kept for them, and nothing else is (review, C3).
    #[test]
    fn the_sink_keeps_two_places_for_a_file() {
        // The node's own queue capacity.
        let capacity = crate::QUEUE_CAPACITY;
        let (queue, _taken) = mpsc::sync_channel(capacity);
        let shared = Arc::new(Shared::default());
        let mut sink = Sink::new(queue, shared.clone(), capacity);
        assert_eq!(sink.limit, EVENT_QUEUE);
        for _ in 0..EVENT_QUEUE - FILE_EVENTS {
            sink.emit(NodeEvent::NoRoute);
        }
        assert!(sink.has_room(FILE_EVENTS) && !sink.has_room(FILE_EVENTS + 1));
        // The file's drain: more ordinary events and notices than the
        // three places, up to every limit.
        for _ in 0..FILE_EVENTS + 1 {
            sink.emit(NodeEvent::Resumed);
        }
        let code = || NodeEvent::IntroCode { peer: 1, handle: 1, code: "001027".into(), role: IntroRole::First, instruction: "say this code".into() };
        while sink.notice(code()) {}
        assert_eq!(shared.queued.load(Ordering::SeqCst), EVENT_QUEUE + NOTICE_RESERVE);
        let dropped = sink.dropped;
        let line = NodeEvent::Delivered { peer: 1, data: b"x".to_vec(), text: "x".into(), from: None, via_inferred: Via::File };
        sink.file_event(line);
        sink.file_event(NodeEvent::FileRead { opened: true });
        assert_eq!((shared.queued.load(Ordering::SeqCst), sink.dropped), (capacity, dropped), "the line and FileRead were queued");
        sink.file_event(NodeEvent::FileRead { opened: true });
        assert_eq!(sink.dropped, dropped + 1, "no place beyond the two");
    }

    /// In this crate's tests a smaller queue limits the ordinary events to
    /// its capacity, so that a file is refused before it is read (C3).
    #[test]
    fn a_small_queue_limits_the_room_for_a_file() {
        let (queue, _taken) = mpsc::sync_channel(2);
        let sink = Sink::new(queue, Arc::new(Shared::default()), 2);
        assert!(!sink.has_room(FILE_EVENTS));
        assert!(sink.has_room(2));
    }
}
