//! `@openmdp/node`: the `Node` of `mdp-ffi` for Node.js, through Node-API.
//!
//! `mdp-ffi` owns the threads, the socket, the store and the messages; this
//! crate only converts types. Its calls run on the JS thread and wait for
//! the driver thread, which never waits for JavaScript. Events go from
//! `mdp-ffi`'s dispatcher thread through a threadsafe function to the JS
//! thread; only the dispatcher ever waits for room in its queue. So no call
//! can deadlock with a callback.
//!
//! The doc comments of exported items become `index.d.ts`.

use std::sync::{Arc, OnceLock, Weak};

use mdp_ffi as ffi;
use napi::Env;
use napi::bindgen_prelude::{BigInt, Buffer, Function, Uint8Array};
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi_derive::napi;

/// The `code` of a thrown error: the name of the `NodeError` variant.
pub struct Code(&'static str);

impl AsRef<str> for Code {
    fn as_ref(&self) -> &str {
        self.0
    }
}

type Result<T> = std::result::Result<T, napi::Error<Code>>;

fn fail(e: ffi::NodeError) -> napi::Error<Code> {
    let code = match e {
        ffi::NodeError::Config { .. } => "Config",
        ffi::NodeError::Store { .. } => "Store",
        ffi::NodeError::Bind { .. } => "Bind",
        ffi::NodeError::NotRunning => "NotRunning",
        ffi::NodeError::NoCeremony => "NoCeremony",
        ffi::NodeError::PayloadRejected { .. } => "PayloadRejected",
        ffi::NodeError::Pairing { .. } => "Pairing",
        ffi::NodeError::Busy => "Busy",
        ffi::NodeError::FileRefused { .. } => "FileRefused",
        ffi::NodeError::Messages { .. } => "Messages",
    };
    napi::Error::new(Code(code), e.to_string())
}

fn config_error(what: String) -> napi::Error<Code> {
    fail(ffi::NodeError::Config { what })
}

/// A `bigint` as `u64`. One that is negative or too large is refused, not cut.
fn u64_of(value: BigInt, name: &str) -> Result<u64> {
    match value.get_u64() {
        (false, value, true) => Ok(value),
        _ => Err(napi::Error::new(Code("InvalidArg"), format!("{name} must be a bigint from 0 to 2^64 - 1"))),
    }
}

/// A `number` of the configuration as an integer up to `max`.
fn whole(value: f64, name: &str, max: u32) -> Result<u32> {
    if value.fract() == 0.0 && (0.0..=f64::from(max)).contains(&value) {
        Ok(value as u32)
    } else {
        Err(config_error(format!("{name} must be a whole number from 0 to {max}")))
    }
}

/// How a node is set up. Paths are absolute.
#[napi(object, object_to_js = false)]
pub struct NodeConfig {
    /// The directory of the pairs and their secrets. Give one that does not
    /// exist yet, so that it is made private. Never back it up or copy it.
    pub store_dir: String,
    /// A file outside `storeDir`, in a directory that exists, in which the
    /// node keeps its UDP port across restarts.
    pub port_file: String,
    /// Only inside an app sandbox: the sandbox directory that holds `storeDir`.
    pub store_root: Option<String>,
    /// A UDP port to bind. Without it the port kept from last time, or one
    /// the system chooses.
    pub port: Option<f64>,
    /// An IPv4 address of this machine to bind, always. Without it the node
    /// follows the system's route and moves when that changes.
    pub bind_address: Option<String>,
    /// How long a handshake attempt stays open, in milliseconds. Default 30000.
    pub initiation_timeout_ms: Option<f64>,
    /// The first wait after a failed handshake, in milliseconds, at least
    /// `initiationTimeoutMs`. Default 60000.
    pub gate_wait_ms: Option<f64>,
    /// A 32-byte key with which the store is encrypted. The same at every start.
    pub store_key: Option<Uint8Array>,
    /// Accept introductions of the old protocol version 1. Default false.
    pub allow_legacy_v1_introductions: Option<bool>,
    /// Whole messages. Without it this node neither sends nor takes any.
    /// Give it at every start.
    pub messages: Option<MessageConfig>,
}

/// Where messages are kept, and which applications take them.
#[napi(object, object_to_js = false)]
pub struct MessageConfig {
    /// A directory for messages alone, outside `storeDir`; made if it is not
    /// there. The text of messages is in it unencrypted.
    pub dir: String,
    /// The names of the applications here that take messages, each 1 to 64
    /// of `a-z`, `0-9`, `.`, `-` and `_`.
    pub applications: Vec<String>,
}

fn config_of(config: NodeConfig) -> Result<ffi::NodeConfig> {
    let ms = |value: Option<f64>, name, default| value.map_or(Ok(default), |v| whole(v, name, u32::MAX).map(u64::from));
    Ok(ffi::NodeConfig {
        store_dir: config.store_dir,
        store_root: config.store_root,
        port_file: config.port_file,
        port: config.port.map(|port| whole(port, "port", u16::MAX.into())).transpose()?.map(|port| port as u16),
        bind_address: config.bind_address,
        initiation_timeout_ms: ms(config.initiation_timeout_ms, "initiationTimeoutMs", 30_000)?,
        gate_wait_ms: ms(config.gate_wait_ms, "gateWaitMs", 60_000)?,
        store_key: config.store_key.map(|key| key.to_vec()),
        allow_legacy_v1_introductions: config.allow_legacy_v1_introductions.unwrap_or(false),
        messages: config.messages.map(|m| ffi::MessageConfig { dir: m.dir, applications: m.applications }),
    })
}

/// What this node does for its peers as a holder. What is left out is off,
/// or has its default. A peer learns at pairing whether this node relays and
/// holds, and is not told of a later change.
#[napi(object)]
pub struct ServicePolicy {
    /// Forward packets between two peers that cannot reach each other.
    pub relay: Option<bool>,
    /// Keep packets for a peer that is away, at most 7 days. Off, nothing is
    /// kept, and what was held is erased.
    pub hold: Option<bool>,
    /// The most packets held in all. Default 4096.
    pub max_held_items: Option<f64>,
    /// Write held packets to the store, encrypted, so that a restart keeps them.
    pub keep_across_restart: Option<bool>,
    /// The most bytes forwarded in an hour for all peers together. Left out:
    /// no limit.
    pub relay_bytes_per_hour: Option<BigInt>,
    /// The same for each peer.
    pub relay_bytes_per_hour_per_peer: Option<BigInt>,
}

fn policy_of(policy: ServicePolicy) -> Result<ffi::ServicePolicy> {
    let default = ffi::ServicePolicy::default();
    let bytes = |value: Option<BigInt>, name| value.map(|v| u64_of(v, name)).transpose();
    Ok(ffi::ServicePolicy {
        relay: policy.relay.unwrap_or(default.relay),
        hold: policy.hold.unwrap_or(default.hold),
        max_held_items: policy.max_held_items.map_or(Ok(default.max_held_items), |v| whole(v, "maxHeldItems", u32::MAX))?,
        keep_across_restart: policy.keep_across_restart.unwrap_or(default.keep_across_restart),
        relay_bytes_per_hour: bytes(policy.relay_bytes_per_hour, "relayBytesPerHour")?,
        relay_bytes_per_hour_per_peer: bytes(policy.relay_bytes_per_hour_per_peer, "relayBytesPerHourPerPeer")?,
    })
}

/// What this node does and has done as a holder.
#[napi(object, object_from_js = false)]
pub struct ServiceStatus {
    /// The policy in force.
    pub policy: ServicePolicy,
    /// Packets held now.
    pub held_items: u64,
    /// The bytes in them.
    pub held_bytes: u64,
    /// Peers registered with this node now.
    pub registered_peers: u64,
    /// Packets forwarded in this run.
    pub relayed_packets: u64,
    /// The bytes in them.
    pub relayed_bytes: u64,
    /// Packets dropped because of a limit on forwarding.
    pub relay_refused: u64,
    /// Packets taken to be held in this run.
    pub items_taken: u64,
    /// Held packets sent on in this run.
    pub items_released: u64,
    /// The store failed: nothing more is held until a restart.
    pub holding_failed: bool,
}

impl From<ffi::ServiceStatus> for ServiceStatus {
    fn from(s: ffi::ServiceStatus) -> Self {
        ServiceStatus {
            policy: ServicePolicy {
                relay: Some(s.policy.relay),
                hold: Some(s.policy.hold),
                max_held_items: Some(s.policy.max_held_items.into()),
                keep_across_restart: Some(s.policy.keep_across_restart),
                relay_bytes_per_hour: s.policy.relay_bytes_per_hour.map(BigInt::from),
                relay_bytes_per_hour_per_peer: s.policy.relay_bytes_per_hour_per_peer.map(BigInt::from),
            },
            held_items: s.held_items,
            held_bytes: s.held_bytes,
            registered_peers: s.registered_peers,
            relayed_packets: s.relayed_packets,
            relayed_bytes: s.relayed_bytes,
            relay_refused: s.relay_refused,
            items_taken: s.items_taken,
            items_released: s.items_released,
            holding_failed: s.holding_failed,
        }
    }
}

/// This node's half of a pairing. Show it on a screen, as a QR code or as
/// text for typing. Never send it over a network.
#[napi(object, object_from_js = false)]
pub struct PairingOffer {
    /// The bytes, for a QR code in one byte-mode segment.
    pub payload: Buffer,
    /// The same as text.
    pub text: String,
}

impl From<ffi::PairingOffer> for PairingOffer {
    fn from(o: ffi::PairingOffer) -> Self {
        PairingOffer { payload: o.payload.into(), text: o.text }
    }
}

/// A pairing that this side has completed.
#[napi(object, object_from_js = false)]
pub struct PairingResult {
    /// The new peer.
    pub peer: u64,
    /// After `pairingRespondText` and `pairingRespondBytes`: the answer to
    /// show to the other person, who completes with it.
    pub answer: Option<PairingOffer>,
}

impl From<ffi::PairingResult> for PairingResult {
    fn from(r: ffi::PairingResult) -> Self {
        PairingResult { peer: r.peer, answer: r.answer.map(Into::into) }
    }
}

/// One address of a peer.
#[napi(object, object_from_js = false)]
pub struct CandidateStatus {
    /// The address and port.
    pub address: String,
    /// Bytes received from it.
    pub rx: u64,
    /// Bytes sent to it.
    pub tx: u64,
    /// Cold probes spent on it.
    pub cold_probes: u32,
    /// Rendezvous probes spent on it.
    pub rendezvous_probes: u32,
}

/// One pair.
#[napi(object, object_from_js = false)]
pub struct PeerStatus {
    /// The peer.
    pub peer: u64,
    /// The protocol version: 2, or 1 for an old pair.
    pub version: u8,
    /// The peer has proved that it holds the pair's secret.
    pub confirmed: bool,
    /// The peer said at pairing that it relays.
    pub will_relay: bool,
    /// The peer said at pairing that it holds.
    pub will_hold: bool,
    /// The pair has a session now.
    pub session: bool,
    /// A handshake is under way.
    pub handshake_pending: bool,
    /// The peer's current address.
    pub current_address: Option<String>,
    /// The node believes it can reach the peer now.
    pub believed_reachable: bool,
    /// The pair is stopped after a storage failure. Pair again.
    pub stopped: bool,
    /// The holders chosen for the pair.
    pub holders: Vec<u64>,
    /// Those of them usable now.
    pub usable_holders: Vec<u64>,
    /// The holder that relays for the pair now.
    pub relay_holder: Option<u64>,
    /// The next sealed counter.
    pub sealed_next: u64,
    /// The sealed counter the peer has acknowledged.
    pub sealed_acknowledged: u64,
    /// Datagrams sent in this run.
    pub sent: u64,
    /// Datagrams delivered in this run.
    pub delivered: u64,
    /// Handshakes started in this run.
    pub handshakes: u64,
    /// Sessions begun in this run.
    pub sessions: u64,
    /// Addresses validated in this run.
    pub validated: u64,
    /// Datagrams that wait to be sent.
    pub waiting: u64,
    /// The peer's addresses.
    pub candidates: Vec<CandidateStatus>,
}

/// What the node holds now.
#[napi(object, object_from_js = false)]
pub struct NodeStatus {
    /// The bound address and port. Missing while there is no route.
    pub bound: Option<String>,
    /// Whether the node follows the route (no `bindAddress`).
    pub follows_route: bool,
    /// Every pair.
    pub peers: Vec<PeerStatus>,
    /// Packets held here for others.
    pub held_for_others: u64,
    /// Events dropped because `onEvent` did not keep up.
    pub events_dropped: u64,
}

impl From<ffi::NodeStatus> for NodeStatus {
    fn from(s: ffi::NodeStatus) -> Self {
        NodeStatus {
            bound: s.bound,
            follows_route: s.follows_route,
            peers: s.peers.into_iter().map(Into::into).collect(),
            held_for_others: s.held_for_others,
            events_dropped: s.events_dropped,
        }
    }
}

impl From<ffi::PeerStatus> for PeerStatus {
    fn from(p: ffi::PeerStatus) -> Self {
        PeerStatus {
            peer: p.peer,
            version: p.version,
            confirmed: p.confirmed,
            will_relay: p.will_relay,
            will_hold: p.will_hold,
            session: p.session,
            handshake_pending: p.handshake_pending,
            current_address: p.current_address,
            believed_reachable: p.believed_reachable,
            stopped: p.stopped,
            holders: p.holders,
            usable_holders: p.usable_holders,
            relay_holder: p.relay_holder,
            sealed_next: p.sealed_next,
            sealed_acknowledged: p.sealed_acknowledged,
            sent: p.sent,
            delivered: p.delivered,
            handshakes: p.handshakes,
            sessions: p.sessions,
            validated: p.validated,
            waiting: p.waiting,
            candidates: p
                .candidates
                .into_iter()
                .map(|c| CandidateStatus {
                    address: c.address,
                    rx: c.rx,
                    tx: c.tx,
                    cold_probes: c.cold_probes,
                    rendezvous_probes: c.rendezvous_probes,
                })
                .collect(),
        }
    }
}

/// A whole message from a peer, neither accepted nor refused yet.
#[napi(object, object_from_js = false)]
pub struct OfferedMessage {
    /// Who sent it.
    pub peer: u64,
    /// Its id. The same peer and id mean the same message.
    pub id: String,
    /// The application it is for.
    pub application: String,
    /// The data, as the sender gave it.
    pub data: Buffer,
}

/// The same variants as the enum of that name in `mdp-ffi`.
macro_rules! same_variants {
    ($name:ident { $($variant:ident),+ }) => {
        impl From<ffi::$name> for $name {
            fn from(value: ffi::$name) -> Self {
                match value { $(ffi::$name::$variant => $name::$variant),+ }
            }
        }
    };
}

/// What became of a message this node sent. `Waiting` is no error: it is
/// sent until it ends, also after a restart. `RefusedNotWanted`: the peer
/// refused it, or has no application of that name.
#[napi(string_enum)]
pub enum MessageState {
    Waiting,
    Accepted,
    RefusedNotWanted,
    RefusedTooLarge,
    Cancelled,
}
same_variants!(MessageState { Waiting, Accepted, RefusedNotWanted, RefusedTooLarge, Cancelled });

/// How data arrived, as far as the node can tell: from the peer, through a
/// holder at once or later, or from a file (this one is certain).
#[napi(string_enum)]
pub enum Via {
    Direct,
    Relay,
    Held,
    File,
}
same_variants!(Via { Direct, Relay, Held, File });

/// Why `fileOut` gave no packet. `CurrentSession`: the peer is connected, so
/// send the data instead. `NoCredit`: the peer has not acknowledged enough
/// of what it was sent.
#[napi(string_enum)]
pub enum FileRefusal {
    CurrentSession,
    NoCredit,
    NothingOwed,
    TooLong,
    UnknownPeer,
    Stopped,
}
same_variants!(FileRefusal { CurrentSession, NoCredit, NothingOwed, TooLong, UnknownPeer, Stopped });

/// The person's part in an introduction: `First` says the code, `Second`
/// checks the code they hear.
#[napi(string_enum)]
pub enum IntroRole {
    First,
    Second,
}
same_variants!(IntroRole { First, Second });

/// Why data was not sent. With `NoAddress` and `NoCredit` it waits;
/// otherwise it is dropped. `OutboxFull`: 100 datagrams already wait for
/// this peer.
#[napi(string_enum)]
pub enum NotSentReason {
    NoAddress,
    NoCredit,
    TooLong,
    UnknownPeer,
    Stopped,
    Failed,
    OutboxFull,
}
same_variants!(NotSentReason { NoAddress, NoCredit, TooLong, UnknownPeer, Stopped, Failed, OutboxFull });

/// Something the node tells the application. `type` says what:
///
/// - `Bound`: The socket is bound, at start.
/// - `Ready`: The node runs, with these pairs. `refused` were stored damaged: pair again.
/// - `Paired`: A pairing completed.
/// - `Sent`: Data was handed to the network (best effort).
/// - `NotSent`: Data was not sent. If `waits`, it is offered again; otherwise it is dropped.
/// - `HandshakeStarted`: A handshake with the peer started.
/// - `Session`: The pair has a session now.
/// - `SessionEnded`: The pair's session ended.
/// - `Validated`: `addr` is the peer's current address now.
/// - `Delivered`: Data from a peer. `text` is the same as text, invalid UTF-8 replaced.
///   `from` is missing for a file.
/// - `FileWritten`: `fileOut` gave a packet.
/// - `FileRefused`: `fileOut` gave nothing.
/// - `FileRead`: The content of a file was handed to `fileIn`.
/// - `Stopped`: Storage failed for the pair; it is stopped. Pair again.
/// - `Holder`: The pair's holders were set.
/// - `IntroOffered`: `peer` offers to introduce this node to someone. Ask the person.
/// - `IntroCode`: The six digits of an introduction, and what to do with them.
/// - `IntroEnded`: An introduction ended without the person's input: `spent`, `time_limit` or `resumed`.
/// - `IntroInstalled`: An introduction made a new pair.
/// - `Rebound`: The socket moved to a new address.
/// - `NoRoute`: There is no route: nothing is sent until one returns.
/// - `Resumed`: The machine was suspended: every session was discarded.
/// - `EventsDropped`: Events were dropped because `onEvent` did not keep up. Ask `offeredMessages`.
/// - `Error`: Something failed that the application should log.
/// - `MessageOffered`: A whole message. Store it under its peer and id, then call `acceptMessage`.
/// - `MessageEnded`: The peer accepted or refused a message this node sent.
#[napi(object_from_js = false)]
pub enum NodeEvent {
    Bound { addr: String, kept_port: bool },
    Ready { pairs: Vec<u64>, refused: Vec<u64> },
    Paired { peer: u64 },
    Sent { peer: u64, id: u64 },
    NotSent { peer: u64, id: u64, reason: NotSentReason, waits: bool },
    HandshakeStarted { peer: u64 },
    Session { peer: u64 },
    SessionEnded { peer: u64 },
    Validated { peer: u64, addr: String },
    Delivered { peer: u64, data: Buffer, text: String, from: Option<String>, via_inferred: Via },
    FileWritten { peer: u64, len: u64 },
    FileRefused { peer: u64, reason: FileRefusal },
    FileRead { opened: bool },
    Stopped { peer: u64 },
    Holder { peer: u64, holders: Vec<u64> },
    IntroOffered { peer: u64, handle: u64 },
    IntroCode { peer: u64, handle: u64, code: String, role: IntroRole, instruction: String },
    IntroEnded { peer: u64, handle: u64, why: String },
    IntroInstalled { handle: u64, peer: u64 },
    Rebound { addr: String },
    NoRoute,
    Resumed,
    EventsDropped { count: u64 },
    Error { what: String },
    MessageOffered { peer: u64, id: String, application: String, data: Buffer },
    MessageEnded { peer: u64, id: String, state: MessageState },
}

impl From<ffi::NodeEvent> for NodeEvent {
    fn from(event: ffi::NodeEvent) -> Self {
        use ffi::NodeEvent as E;
        match event {
            E::Bound { addr, kept_port } => NodeEvent::Bound { addr, kept_port },
            E::Ready { pairs, refused } => NodeEvent::Ready { pairs, refused },
            E::Paired { peer } => NodeEvent::Paired { peer },
            E::Sent { peer, id } => NodeEvent::Sent { peer, id },
            E::NotSent { peer, id, reason, waits } => NodeEvent::NotSent { peer, id, reason: reason.into(), waits },
            E::HandshakeStarted { peer } => NodeEvent::HandshakeStarted { peer },
            E::Session { peer } => NodeEvent::Session { peer },
            E::SessionEnded { peer } => NodeEvent::SessionEnded { peer },
            E::Validated { peer, addr } => NodeEvent::Validated { peer, addr },
            E::Delivered { peer, data, text, from, via_inferred } => {
                NodeEvent::Delivered { peer, data: data.into(), text, from, via_inferred: via_inferred.into() }
            }
            E::FileWritten { peer, len } => NodeEvent::FileWritten { peer, len },
            E::FileRefused { peer, reason } => NodeEvent::FileRefused { peer, reason: reason.into() },
            E::FileRead { opened } => NodeEvent::FileRead { opened },
            E::Stopped { peer } => NodeEvent::Stopped { peer },
            E::Holder { peer, holders } => NodeEvent::Holder { peer, holders },
            E::IntroOffered { peer, handle } => NodeEvent::IntroOffered { peer, handle },
            E::IntroCode { peer, handle, code, role, instruction } => {
                NodeEvent::IntroCode { peer, handle, code, role: role.into(), instruction }
            }
            E::IntroEnded { peer, handle, why } => NodeEvent::IntroEnded { peer, handle, why },
            E::IntroInstalled { handle, peer } => NodeEvent::IntroInstalled { handle, peer },
            E::Rebound { addr } => NodeEvent::Rebound { addr },
            E::NoRoute => NodeEvent::NoRoute,
            E::Resumed => NodeEvent::Resumed,
            E::EventsDropped { count } => NodeEvent::EventsDropped { count },
            E::Error { what } => NodeEvent::Error { what },
            E::MessageOffered { peer, id, application, data } => {
                NodeEvent::MessageOffered { peer, id, application, data: data.into() }
            }
            E::MessageEnded { peer, id, state } => NodeEvent::MessageEnded { peer, id, state: state.into() },
        }
    }
}

/// Events that wait for the JS thread here. Behind them `mdp-ffi` keeps its
/// own bounded queue, which counts what it must drop.
const JS_QUEUE: usize = 256;

type Callback = ThreadsafeFunction<NodeEvent, (), NodeEvent, napi::Status, false, false, JS_QUEUE>;

/// Hands events to the JS thread. It lives as long as the dispatcher thread,
/// so until the node has stopped and its last event is delivered. Until then
/// `callback` keeps the process alive, and `node` keeps the node running even
/// if the application keeps no reference to it.
struct Listener {
    callback: Callback,
    _node: Arc<OnceLock<Arc<ffi::Node>>>,
}

impl ffi::NodeListener for Listener {
    fn on_event(&self, event: ffi::NodeEvent) {
        self.callback.call(event.into(), ThreadsafeFunctionCallMode::Blocking);
    }
}

/// One MDP endpoint, running. It runs, and keeps the process alive, until `stop`.
///
/// Calls wait for the node's own thread, usually well under 100 ms, and never
/// for the network or a peer.
#[napi]
pub struct Node {
    node: Arc<ffi::Node>,
}

fn launch(env: Env, config: NodeConfig, policy: ServicePolicy, on_event: Function<NodeEvent, ()>) -> Result<Node> {
    let (config, policy) = (config_of(config)?, policy_of(policy)?);
    let internal = |e: napi::Error| config_error(e.to_string());
    let callback: Callback = on_event.build_threadsafe_function().max_queue_size::<JS_QUEUE>().build().map_err(internal)?;
    let running = Arc::new(OnceLock::new());
    let listener = Arc::new(Listener { callback, _node: running.clone() });
    let node = Arc::new(ffi::Node::start_with_services(config, policy, listener).map_err(fail)?);
    let _ = running.set(node.clone());
    // The process or worker ends without `stop`: release the store and the socket.
    let left: Weak<ffi::Node> = Arc::downgrade(&node);
    if let Err(e) = env.add_env_cleanup_hook(left, |left| {
        if let Some(node) = left.upgrade() {
            node.stop();
        }
    }) {
        node.stop();
        return Err(internal(e));
    }
    Ok(Node { node })
}

const NO_SERVICES: ServicePolicy = ServicePolicy {
    relay: None,
    hold: None,
    max_held_items: None,
    keep_across_restart: None,
    relay_bytes_per_hour: None,
    relay_bytes_per_hour_per_peer: None,
};

#[napi]
impl Node {
    /// Opens the store, binds the socket and starts the node. Events go to
    /// `onEvent`, the first after this call has returned. Holders chosen with
    /// `setHolders` must be set again after every start.
    #[napi(factory)]
    pub fn start(env: Env, config: NodeConfig, on_event: Function<NodeEvent, ()>) -> Result<Node> {
        launch(env, config, NO_SERVICES, on_event)
    }

    /// As `start`, relaying and holding for peers by `policy`. The policy is
    /// not stored: give it at every start.
    #[napi(factory)]
    pub fn start_with_services(env: Env, config: NodeConfig, policy: ServicePolicy, on_event: Function<NodeEvent, ()>) -> Result<Node> {
        launch(env, config, policy, on_event)
    }

    /// Stops the node. The socket is closed and the store released when this
    /// returns. Events already under way still arrive; then the process can
    /// exit. Calling it again does nothing.
    #[napi]
    pub fn stop(&self) {
        self.node.stop();
    }

    /// What the node holds now.
    #[napi]
    pub fn status(&self) -> Result<NodeStatus> {
        self.node.status().map(Into::into).map_err(fail)
    }

    /// Changes what this node does for its peers as a holder, from now on.
    #[napi]
    pub fn set_services(&self, policy: ServicePolicy) -> Result<ServiceStatus> {
        self.node.set_services(policy_of(policy)?).map(Into::into).map_err(fail)
    }

    /// What this node does and has done as a holder.
    #[napi]
    pub fn service_status(&self) -> Result<ServiceStatus> {
        self.node.service_status().map(Into::into).map_err(fail)
    }

    /// Opens a pairing and returns the code to show to the other person. A
    /// pairing already open is ended first.
    #[napi]
    pub fn pairing_start(&self) -> Result<PairingOffer> {
        self.node.pairing_start().map(Into::into).map_err(fail)
    }

    /// Opens a pairing of the old protocol version 1.
    #[napi(js_name = "pairingStartV1")]
    pub fn pairing_start_v1(&self) -> Result<PairingOffer> {
        self.node.pairing_start_v1().map(Into::into).map_err(fail)
    }

    /// Completes the open pairing with the other person's answer, exactly as
    /// typed or pasted.
    #[napi]
    pub fn pairing_complete_text(&self, text: String) -> Result<PairingResult> {
        self.node.pairing_complete_text(text).map(Into::into).map_err(fail)
    }

    /// As `pairingCompleteText`, with the bytes of a QR code.
    #[napi]
    pub fn pairing_complete_bytes(&self, payload: &[u8]) -> Result<PairingResult> {
        self.node.pairing_complete_bytes(payload.to_vec()).map(Into::into).map_err(fail)
    }

    /// Answers the other person's code: adds the pair, and returns the
    /// `answer` to show to them. Refused (`Pairing`) while a pairing of this
    /// node's own is open: call `pairingCancel` first.
    #[napi]
    pub fn pairing_respond_text(&self, text: String) -> Result<PairingResult> {
        self.node.pairing_respond_text(text).map(Into::into).map_err(fail)
    }

    /// As `pairingRespondText`, with the bytes of a QR code.
    #[napi]
    pub fn pairing_respond_bytes(&self, payload: &[u8]) -> Result<PairingResult> {
        self.node.pairing_respond_bytes(payload.to_vec()).map(Into::into).map_err(fail)
    }

    /// Ends the open pairing, if any, and erases its key.
    #[napi]
    pub fn pairing_cancel(&self) {
        self.node.pairing_cancel();
    }

    /// Sends text to `peer` in one datagram, best effort, at most 1169 bytes.
    /// Returns an id; `Sent` or `NotSent` with the same id follows.
    #[napi]
    pub fn send(&self, peer: BigInt, text: String) -> Result<u64> {
        self.node.send(u64_of(peer, "peer")?, text).map_err(fail)
    }

    /// As `send`, with any bytes.
    #[napi]
    pub fn send_bytes(&self, peer: BigInt, data: &[u8]) -> Result<u64> {
        self.node.send_bytes(u64_of(peer, "peer")?, data.to_vec()).map_err(fail)
    }

    /// Chooses the holders of the pair with `peer`; an empty list withdraws.
    /// Lasts until the node stops. Returns `false` for an unknown pair.
    #[napi]
    pub fn set_holders(&self, peer: BigInt, holders: Vec<BigInt>) -> Result<bool> {
        let holders = holders.into_iter().map(|holder| u64_of(holder, "holder")).collect::<Result<_>>()?;
        self.node.set_holders(u64_of(peer, "peer")?, holders).map_err(fail)
    }

    /// Introduces two peers to each other. Each person decides on their own device.
    #[napi]
    pub fn introduce(&self, first: BigInt, second: BigInt) -> Result<()> {
        self.node.introduce(u64_of(first, "first")?, u64_of(second, "second")?).map_err(fail)
    }

    /// Accepts the introduction `handle`. Only on the person's input. Returns
    /// whether it applied.
    #[napi]
    pub fn accept_introduction(&self, handle: BigInt) -> Result<bool> {
        self.node.accept_introduction(u64_of(handle, "handle")?).map_err(fail)
    }

    /// Refuses the introduction `handle`.
    #[napi]
    pub fn refuse_introduction(&self, handle: BigInt) -> Result<bool> {
        self.node.refuse_introduction(u64_of(handle, "handle")?).map_err(fail)
    }

    /// Gives the person's comparison of the code. With `matched` the new pair
    /// is made and its peer returned; otherwise all of it is erased.
    #[napi]
    pub fn compare_introduction(&self, handle: BigInt, matched: bool) -> Result<Option<u64>> {
        self.node.compare_introduction(u64_of(handle, "handle")?, matched).map_err(fail)
    }

    /// Removes a pair and erases it from the store. Returns `true` only if it
    /// was there and is erased.
    #[napi]
    pub fn remove_pair(&self, peer: BigInt) -> Result<bool> {
        self.node.remove_pair(u64_of(peer, "peer")?).map_err(fail)
    }

    /// Text for `peer` as the whole content of one file, to be carried by
    /// hand. Refused (`FileRefused`) while the pair has a session.
    #[napi]
    pub fn file_out(&self, peer: BigInt, text: String) -> Result<Buffer> {
        self.node.file_out(u64_of(peer, "peer")?, text).map(Into::into).map_err(fail)
    }

    /// The content of a file made by `fileOut`. Returns whether it opened;
    /// the text arrives as `Delivered`. A file opens once.
    #[napi]
    pub fn file_in(&self, content: &[u8]) -> Result<bool> {
        self.node.file_in(content.to_vec()).map_err(fail)
    }

    /// A hint that the network changed: the node checks now, not within 2 seconds.
    #[napi]
    pub fn network_changed(&self) {
        self.node.network_changed();
    }

    /// Sends a whole message, up to about 281 kB, to the application of that
    /// name at `peer`. Returns its id once it is stored: from then on it is
    /// sent, also after a restart, until `MessageEnded` or `cancelMessage`.
    #[napi]
    pub fn send_message(&self, peer: BigInt, application: String, data: &[u8]) -> Result<String> {
        self.node.send_message(u64_of(peer, "peer")?, application, data.to_vec()).map_err(fail)
    }

    /// The state of a message sent to `peer`. `null` if it is not known.
    #[napi]
    pub fn message_state(&self, peer: BigInt, id: String) -> Result<Option<MessageState>> {
        self.node.message_state(u64_of(peer, "peer")?, id).map(|state| state.map(Into::into)).map_err(fail)
    }

    /// Sends no more of a message. The peer may already have taken it.
    /// Returns `false` if it is not waiting.
    #[napi]
    pub fn cancel_message(&self, peer: BigInt, id: String) -> Result<bool> {
        self.node.cancel_message(u64_of(peer, "peer")?, id).map_err(fail)
    }

    /// The application has stored the message: the sender is told, and it is
    /// never offered again. Returns `false` if no such message is offered.
    #[napi]
    pub fn accept_message(&self, peer: BigInt, id: String) -> Result<bool> {
        self.node.accept_message(u64_of(peer, "peer")?, id).map_err(fail)
    }

    /// The application does not want the message: the sender is told.
    #[napi]
    pub fn refuse_message(&self, peer: BigInt, id: String) -> Result<bool> {
        self.node.refuse_message(u64_of(peer, "peer")?, id).map_err(fail)
    }

    /// The ids of the messages to `peer` that wait, in the order they were sent.
    #[napi]
    pub fn unfinished_messages(&self, peer: BigInt) -> Result<Vec<String>> {
        self.node.unfinished_messages(u64_of(peer, "peer")?).map_err(fail)
    }

    /// The messages neither accepted nor refused. Ask after every start and
    /// after `EventsDropped`.
    #[napi]
    pub fn offered_messages(&self) -> Result<Vec<OfferedMessage>> {
        let offered = self.node.offered_messages().map_err(fail)?;
        Ok(offered
            .into_iter()
            .map(|m| OfferedMessage { peer: m.peer, id: m.id, application: m.application, data: m.data.into() })
            .collect())
    }
}
