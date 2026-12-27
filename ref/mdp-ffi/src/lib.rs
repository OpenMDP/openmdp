//! `mdp-ffi`: one MDP endpoint behind a small API of plain types.
//!
//! The core (`mdp`) is a library with no I/O, no clock and no threads: its
//! caller feeds it packets and time readings and drains three queues in a
//! set order. This crate is that caller, packaged for an application that
//! is not written in Rust. One [`Node`] owns one driver thread, and that
//! thread alone owns the endpoint, the UDP socket, the file store and any
//! pairing ceremony. The application talks to it through methods that send
//! commands to the thread, and hears from it through a [`NodeListener`].
//!
//! # Threads
//!
//! - **The driver thread** runs a port of the `run` loop of `mdp-demo`
//!   (`ref/mdp/src/bin/mdp-demo.rs`): suspension check, commands, the
//!   route and local-address check every 2 seconds, `tick`, the outboxes,
//!   then a wait on the socket no longer than the next timer and 100 ms.
//!   After every call into the endpoint that can produce output it drains
//!   introduction notices first, then packets, then events, as the module
//!   documentation of `mdp::endpoint` requires.
//! - **The dispatcher thread** hands events to the listener. The driver
//!   puts them in a bounded queue and never waits for the listener; if the
//!   queue is full an event is dropped and counted, and
//!   [`NodeEvent::EventsDropped`] says so once there is room again. A
//!   listener that panics (or throws, on the foreign side) loses that one
//!   event; delivery goes on.
//! - **The caller's threads** call [`Node`]'s methods. A method that needs
//!   an answer waits for the driver's reply, which comes within one round
//!   of its loop (about 100 ms at most, plus any storage write), and no
//!   longer than 5 seconds: then it returns [`NodeError::Busy`].
//!
//! # What never crosses this boundary
//!
//! Keys, pair state and the ceremony's secret stay in the driver thread.
//! The caller sees pairing payloads (which are public by design), codes,
//! handles, addresses and its own lines. There is no function that sends a
//! pairing payload anywhere: spec 01 requires that a payload travel only
//! over a channel the two people control, so carrying it is the
//! application's job, by a QR code on a live screen or by hand.
//!
//! # Bindings
//!
//! The same API is exported through UniFFI proc-macros: [`Node`] as an
//! object (its constructors are [`Node::start`] and
//! [`Node::start_with_services`]), the configuration, status
//! and events as records and enums, [`NodeError`] as an error, and
//! [`NodeListener`] as a trait the foreign side implements. Every type at
//! the boundary is a string, an integer, a byte vector, or a record or
//! enum of those. Rust callers use the same types directly.
//!
//! A foreign listener may block the dispatcher thread until the foreign
//! side has run it (uniffi-bindgen-react-native schedules it on the JS
//! thread and waits). So the dispatcher holds no lock while it calls the
//! listener, the driver never calls it, and [`Node::stop`] does not wait
//! for the dispatcher: `stop` called on the JS thread while the dispatcher
//! waits for that thread would never return.

// The UniFFI macros generate the `extern "C"` scaffolding, which needs
// `unsafe`; the modules written here forbid it (`driver`, `route`, `timer`).
#![deny(unsafe_code)]
#![warn(missing_docs)]

uniffi::setup_scaffolding!();

mod driver;
mod reply;
mod route;
mod timer;

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use driver::Command;
use timer::CountingClocks;

/// How a node is set up. Paths are absolute file system paths (strip a
/// `file://` scheme first); a relative one is refused (`Config`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NodeConfig {
    /// The pair store's directory. It holds the pairs' secrets: it must be
    /// excluded from backups and device transfer. Give a directory that
    /// does not exist yet, so that the store creates it private.
    pub store_dir: String,
    /// The directory inside which the store may sync parent directories:
    /// the app's sandbox directory that holds `store_dir` (on Android
    /// `noBackupFilesDir`). Required inside a mobile sandbox, where the
    /// directories above it cannot be opened. `None` syncs every ancestor
    /// up to the file system root, as on a desktop.
    #[uniffi(default = None)]
    pub store_root: Option<String>,
    /// An application file, outside the store directory, in which the
    /// node keeps its UDP port across restarts. Its directory must exist;
    /// the file must be absent or a regular file (not a link, a directory
    /// or a special file).
    pub port_file: String,
    /// A port to bind, if the user configured one. Otherwise the kept
    /// port if it is free, else one the system chooses.
    #[uniffi(default = None)]
    pub port: Option<u16>,
    /// An IPv4 address of this device to bind, always. When `None` the node
    /// follows the route: it binds the source address the system would use
    /// toward its peers, checks it every 2 seconds and on
    /// [`Node::network_changed`], and moves when it changes.
    #[uniffi(default = None)]
    pub bind_address: Option<String>,
    /// How long a handshake initiation stays pending, in milliseconds (1 to
    /// 3,600,000). `mdp-demo` uses 30,000.
    pub initiation_timeout_ms: u64,
    /// The first wait of the start gate after a failed initiation, in
    /// milliseconds: at least the timeout and at least 10. `mdp-demo` uses
    /// 60,000.
    pub gate_wait_ms: u64,
    /// Optional 32-byte master key for encrypted-at-rest pair storage
    /// (`FileStore::open_encrypted` / `open_within_encrypted`). When set, no
    /// `address.key` file is ever written to disk and plaintext states are
    /// refused.
    #[uniffi(default = None)]
    pub store_key: Option<Vec<u8>>,
    /// Whether incoming legacy v1 introductions are accepted (default `false`
    /// for strict anti-downgrade).
    #[uniffi(default = false)]
    pub allow_legacy_v1_introductions: bool,
    /// Whole messages between peers ([`Node::send_message`]). `None`: this
    /// node neither sends nor takes any. Give it at every start: a pair
    /// removed in a run without it leaves its messages in the directory.
    #[uniffi(default = None)]
    pub messages: Option<MessageConfig>,
}

/// Where messages are kept, and which applications take them (spec 08).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MessageConfig {
    /// A directory for messages alone, outside the store directory; made if
    /// it is not there. The text of messages is in it unencrypted. Exclude
    /// it from backups, as the store.
    pub dir: String,
    /// The names of the applications here that take messages, each 1 to 64
    /// of `a-z`, `0-9`, `.`, `-` and `_`. A message for another name is
    /// refused ([`MessageState::RefusedNotWanted`]).
    pub applications: Vec<String>,
}

/// What became of a message this node sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MessageState {
    /// Not ended. No error: the peer may be away. It is sent until it ends,
    /// also after a restart.
    Waiting,
    /// The peer's application has taken it.
    Accepted,
    /// The peer refused it, or has no application of that name.
    RefusedNotWanted,
    /// The peer takes no message this large.
    RefusedTooLarge,
    /// Cancelled here. The peer may have taken it all the same.
    Cancelled,
}

/// A whole message from a peer, neither accepted nor refused yet.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OfferedMessage {
    /// Who sent it.
    pub peer: u64,
    /// Its id. The same peer and id mean the same message.
    pub id: String,
    /// The application it is for.
    pub application: String,
    /// The data, as the sender gave it.
    pub data: Vec<u8>,
}

/// What this node does for its peers as a holder (spec 05): forward packets
/// between two of them that cannot reach each other (`relay`), and keep
/// packets for one that is away until it returns (`hold`). With either on it
/// also tells two peers that registered the same tag each other's address, so
/// that they can find a direct path. Any node can be a holder, whatever it
/// runs on. Everything is off by default.
///
/// The policy decides what this node does now. What it told a peer is
/// another matter: each pairing carries two flags, "will relay" and "will
/// hold", taken from the policy in force when [`Node::pairing_start`] or
/// [`Node::accept_introduction`] was called. A pair keeps the flags it was
/// made with, and no peer is told of a later change of the policy:
///
/// - A peer paired while a service was off never asks for it, also once the
///   service is on. To ask for a service its pairing flags did not allow, it
///   must pair again, in person or by an introduction.
/// - A peer paired while a service was on goes on asking after it is turned
///   off, and gets no refusal. What it sends to be kept or forwarded is then
///   lost in silence, until it tries another way.
///
/// A holder reads nothing it carries. It does learn which of its peers
/// registered the same tag (which suggests, and does not prove, that they are
/// paired with each other), when each is there and at what address, and the
/// number, sizes and times of the packets (spec 05, "What a holder learns and
/// can do"). It needs a direct path to each peer it serves, and serves only while it runs
/// and is awake.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServicePolicy {
    /// Forward packets between two peers that registered the same tag with
    /// this node, as the two ends of a pair do.
    #[uniffi(default = false)]
    pub relay: bool,
    /// Keep packets for a peer that is away, at most 7 days, until it
    /// returns.
    ///
    /// Off, nothing is kept: items already held are erased at once, from
    /// memory and from the store, also at a start.
    #[uniffi(default = false)]
    pub hold: bool,
    /// The most items held in all (one item is one packet, at most 1153
    /// bytes). One peer never has more than 256 held, nor more than 64 under
    /// one tag. Lowering it erases the newest items over it at once.
    #[uniffi(default = 4096)]
    pub max_held_items: u32,
    /// Whether held items are also written to the store, encrypted, so that
    /// a restart keeps them. Each restart then adds an hour to the time an
    /// item has been held. Off, a restart loses them, and those who left
    /// them are not told. No effect unless `hold` is on.
    #[uniffi(default = false)]
    pub keep_across_restart: bool,
    /// The most bytes forwarded for all peers together, in a window of one
    /// hour that starts with the first packet counted. `None` is no limit,
    /// 0 forwards nothing. A packet over the limit is dropped in silence.
    /// An hour that spans two windows can see up to twice as much. Holding
    /// is not counted.
    #[uniffi(default = None)]
    pub relay_bytes_per_hour: Option<u64>,
    /// The same for each peer, counting what that peer asked to have
    /// forwarded.
    #[uniffi(default = None)]
    pub relay_bytes_per_hour_per_peer: Option<u64>,
}

impl Default for ServicePolicy {
    /// Everything off, with the core's own default total.
    fn default() -> Self {
        ServicePolicy {
            relay: false,
            hold: false,
            max_held_items: mdp::rendezvous::HOLD_TOTAL as u32,
            keep_across_restart: false,
            relay_bytes_per_hour: None,
            relay_bytes_per_hour_per_peer: None,
        }
    }
}

/// What this node does and has done as a holder. Numbers only: nothing here
/// says who is paired with whom, or what is held. What it has done is counted
/// from zero in each run; what it holds now includes the items restored at
/// the start.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServiceStatus {
    /// The policy in force.
    pub policy: ServicePolicy,
    /// Items held now.
    pub held_items: u64,
    /// The bytes in them.
    pub held_bytes: u64,
    /// Peers registered with this node now, for at least one tag.
    /// A peer registers by its own choice, whatever this node serves: one
    /// that goes on asking after everything was turned off is counted, and
    /// gets nothing.
    pub registered_peers: u64,
    /// Packets forwarded.
    pub relayed_packets: u64,
    /// The bytes of inner packet in them: what the sender asked to have
    /// forwarded, without what this node adds around it.
    pub relayed_bytes: u64,
    /// Packets dropped because of a limit on forwarding.
    pub relay_refused: u64,
    /// Items taken to be held. Those a restart kept are not counted again.
    pub items_taken: u64,
    /// Held items sent on, each to a peer registered for its tag.
    pub items_released: u64,
    /// Holding has failed closed: what the store keeps of held items is not
    /// known, because reading them at the start or erasing one failed. No
    /// further item is taken until a restart reads the store again. The
    /// erasure is tried again every hour, and until it succeeds an older copy
    /// may remain. An item whose write failed, but whose older copy was
    /// erased or never was, is no such failure: it is held in memory only,
    /// and a restart loses it. The node, its pairs and forwarding go on. Also
    /// said once by a [`NodeEvent::Error`].
    pub holding_failed: bool,
}

/// This node's half of a pairing: show it as a QR code (the bytes, in one
/// byte-mode segment) or as text for typing. Never send it over a network.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingOffer {
    /// The raw payload bytes, for a QR code.
    pub payload: Vec<u8>,
    /// The same payload as unpadded base64url, for typing.
    pub text: String,
}

/// Result of completing a pairing ceremony. For v2 post-quantum pairing,
/// when this node scanned the peer's Offer it responds with an Answer that
/// must be shown back to the peer so they can finish pairing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingResult {
    /// The newly stored peer handle.
    pub peer: u64,
    /// For a v2 responder: the Answer payload to display to the Offer creator.
    /// `None` when completing with an Answer or in legacy v1 pairing.
    pub answer: Option<PairingOffer>,
}

/// How a line arrived, as far as the application can tell. The core does
/// not say (`core-api.md`, gap V1), so this is inferred and must be shown
/// as inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Via {
    /// From an address that is not the current address of one of the
    /// pair's holders.
    Direct,
    /// From the current address of the pair's relay holder
    /// (`relay_holder(peer)`), while the pair had a session: a relayed
    /// datagram.
    Relay,
    /// From the current address of one of the pair's holders, while the
    /// pair had no session: a sealed datagram the holder kept or forwarded.
    /// Also from a holder that is not the pair's relay holder while the
    /// pair had a session, which gap V1 leaves open: a holder carries data
    /// otherwise only as a held datagram.
    ///
    /// A known limit of the inference (gap V1): a held datagram that the
    /// pair's relay holder delivers after a session has formed is labelled
    /// [`Via::Relay`].
    Held,
    /// From a file the application handed to [`Node::file_in`] (spec 06,
    /// "A file"). Known, not inferred: the node was given the bytes.
    File,
}

/// Why [`Node::file_out`] handed over no packet: the core's reasons
/// (`mdp::endpoint::FileRefusal`, spec 06, "Writing").
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileRefusal {
    /// The pair has a current session: a line goes in it, and a session
    /// datagram is never written to a file. Nothing was sealed or sent.
    /// The session ends within its hour; offer again later.
    CurrentSession,
    /// No sealed credit is left (`n = a + W`): the peer has not
    /// acknowledged enough of what it was sent.
    NoCredit,
    /// Not returned by `file_out`, which offers data; kept so that every
    /// reason of the core has a name here.
    NothingOwed,
    /// Longer than one datagram (1169 bytes).
    TooLong,
    /// No pair has this handle.
    UnknownPeer,
    /// The pair is stopped after a storage failure.
    Stopped,
}

/// This endpoint's role in an introduction, with the instruction to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum IntroRole {
    /// "say this code".
    First,
    /// "check the code you hear".
    Second,
}

/// Why a line was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NotSentReason {
    /// No way to reach the peer now. The line waits.
    NoAddress,
    /// The pair has no sealed credit left. The line waits.
    NoCredit,
    /// Longer than one datagram (1169 bytes). Dropped.
    TooLong,
    /// No such peer, or the pair was removed. Dropped.
    UnknownPeer,
    /// The pair is stopped after a storage failure, or the node stopped
    /// ([`Node::stop`]) before the line was sent. Dropped.
    Stopped,
    /// The datagram could not be made. Dropped.
    Failed,
    /// 100 lines already wait for this peer. Dropped.
    OutboxFull,
}

/// Something the node tells the application. Names follow `mdp-demo`'s
/// event names ([`NodeEvent::name`]), so app logs and PC logs read alike.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NodeEvent {
    /// The socket is bound, at start.
    Bound {
        /// Local address and port.
        addr: String,
        /// Whether the port is the one kept from last time.
        kept_port: bool,
    },
    /// The node runs, with these pairs. `refused` were stored damaged and
    /// were not started. Pair again: the new pair gets another handle.
    /// [`Node::remove_pair`] cannot erase a refused pair's files (the core
    /// erases only pairs it has loaded); they stay in the store directory.
    Ready {
        /// The pairs loaded.
        pairs: Vec<u64>,
        /// The pairs refused as damaged.
        refused: Vec<u64>,
    },
    /// A pairing completed: the new peer's handle.
    Paired {
        /// The new peer.
        peer: u64,
    },
    /// A line was handed to the network (best effort).
    Sent {
        /// The peer.
        peer: u64,
        /// The id [`Node::send`] returned.
        id: u64,
    },
    /// A line was not sent. If `waits`, it stays in the outbox and is
    /// offered again; otherwise it is dropped. For every id [`Node::send`]
    /// returned, the driver generates one final outcome, [`NodeEvent::Sent`]
    /// or a `NotSent` with `waits: false`, on normal running or at stop (a
    /// line still waiting then gets [`NotSentReason::Stopped`]). Delivery
    /// to the listener is best effort: an event the queue had no room for
    /// is only counted ([`NodeEvent::EventsDropped`]) and cannot be
    /// reconstructed from the count. Two exceptional ends of the run: an
    /// unexpected driver failure, and an introduction code that cannot be
    /// queued for the application (the run then sends no further packet;
    /// lines in the outbox still get `Stopped`). Each is told by a terminal
    /// [`NodeEvent::Error`] (best effort for a failure; for a lost code,
    /// said after the last queued event if it could not be queued), later
    /// calls return `NotRunning`, and the outcome of a line still in the
    /// command queue is unknown. A [`Node::file_in`] whose file's drain
    /// ends the run this way returns `NotRunning`, and the file may have
    /// been consumed (it opens nothing again) without its line arriving.
    NotSent {
        /// The peer.
        peer: u64,
        /// The id [`Node::send`] returned.
        id: u64,
        /// Why.
        reason: NotSentReason,
        /// Whether the line is kept and offered again.
        waits: bool,
    },
    /// A handshake with the peer started.
    HandshakeStarted {
        /// The peer.
        peer: u64,
    },
    /// The pair has a session now.
    Session {
        /// The peer.
        peer: u64,
    },
    /// The pair's session ended.
    SessionEnded {
        /// The peer.
        peer: u64,
    },
    /// A validation succeeded: `addr` is the peer's current address now.
    Validated {
        /// The peer.
        peer: u64,
        /// Its current address.
        addr: String,
    },
    /// Data from a peer.
    Delivered {
        /// The peer.
        peer: u64,
        /// The bytes as received.
        data: Vec<u8>,
        /// The bytes as text (invalid UTF-8 replaced).
        text: String,
        /// The source of the UDP packet that carried it: the peer's or a
        /// holder's. `None` for a file.
        from: Option<String>,
        /// Direct, relay or held: inferred, see [`Via`]. [`Via::File`] for
        /// a file handed to [`Node::file_in`], which is known.
        via_inferred: Via,
    },
    /// [`Node::file_out`] handed over a packet: the whole content of one
    /// file. Not said if the caller had given up waiting (`Busy`): an
    /// `Error` says that the file's bytes are lost instead.
    FileWritten {
        /// The peer it is for.
        peer: u64,
        /// The packet's length in bytes.
        len: u64,
    },
    /// [`Node::file_out`] handed over nothing.
    FileRefused {
        /// The peer.
        peer: u64,
        /// Why.
        reason: FileRefusal,
    },
    /// The content of a file was handed to [`Node::file_in`]. If it opened,
    /// what it carried came first: a line as a `Delivered` with
    /// [`Via::File`]; a packet that carries no line (an acknowledgement, an
    /// introduction message) opens with no `Delivered`. Spec
    /// 06, rule 7: a file that does not open is not said to be too short,
    /// too long, of no expected tag, or failing to authenticate.
    FileRead {
        /// Whether it opened.
        opened: bool,
    },
    /// Storage failed for the pair; it is stopped. Pair again.
    Stopped {
        /// The peer.
        peer: u64,
    },
    /// The pair's holders were set.
    Holder {
        /// The pair.
        peer: u64,
        /// Its holders now.
        holders: Vec<u64>,
    },
    /// `peer` offers to introduce this endpoint to someone. Accept or
    /// refuse, only on the person's input.
    IntroOffered {
        /// The introducer.
        peer: u64,
        /// The entry.
        handle: u64,
    },
    /// The six-digit code of an introduction, and what to do with it.
    IntroCode {
        /// The introducer.
        peer: u64,
        /// The entry.
        handle: u64,
        /// Exactly six ASCII digits: show them in two groups of three.
        code: String,
        /// This endpoint's role.
        role: IntroRole,
        /// The instruction to show with the code.
        instruction: String,
    },
    /// An introduction entry ended without the person's input.
    IntroEnded {
        /// The introducer.
        peer: u64,
        /// The entry.
        handle: u64,
        /// `spent` (a fault), `time_limit` or `resumed`.
        why: String,
    },
    /// A matched introduction installed a new pair.
    IntroInstalled {
        /// The entry.
        handle: u64,
        /// The new peer.
        peer: u64,
    },
    /// The node moved its socket to a new address (same port if it could).
    Rebound {
        /// Local address and port.
        addr: String,
    },
    /// The system has no route: the socket is closed and nothing is sent
    /// until a route returns.
    NoRoute,
    /// The device was suspended and the timer did not count it: every
    /// session and introduction was discarded, and every item held for
    /// others erased. Not said where the timer counts suspended time
    /// (Android): nothing is discarded then, and what ended meanwhile is
    /// said by its own event ([`NodeEvent::SessionEnded`],
    /// [`NodeEvent::IntroEnded`]).
    Resumed,
    /// Events were dropped because the listener did not keep up.
    EventsDropped {
        /// How many.
        count: u64,
    },
    /// Something failed that the application should log.
    Error {
        /// What.
        what: String,
    },
    /// A whole message for one of this node's applications. Store it under
    /// its peer and id, then call [`Node::accept_message`]. Until it is
    /// accepted or refused it is offered again after each start, with the
    /// same id. After [`NodeEvent::EventsDropped`] ask
    /// [`Node::offered_messages`].
    MessageOffered {
        /// Who sent it.
        peer: u64,
        /// Its id.
        id: String,
        /// The application it is for.
        application: String,
        /// The data.
        data: Vec<u8>,
    },
    /// The peer accepted or refused a message this node sent. Not said for
    /// one cancelled here. If it was missed, [`Node::message_state`] tells.
    MessageEnded {
        /// The peer it was sent to.
        peer: u64,
        /// Its id.
        id: String,
        /// What became of it.
        state: MessageState,
    },
}

impl NodeEvent {
    /// The event's name, as `mdp-demo` prints it (`no_route` and
    /// `events_dropped` are this crate's own).
    pub fn name(&self) -> &'static str {
        match self {
            NodeEvent::Bound { .. } => "bound",
            NodeEvent::Ready { .. } => "ready",
            NodeEvent::Paired { .. } => "paired",
            NodeEvent::Sent { .. } => "sent",
            NodeEvent::NotSent { .. } => "not_sent",
            NodeEvent::HandshakeStarted { .. } => "handshake_started",
            NodeEvent::Session { .. } => "session",
            NodeEvent::SessionEnded { .. } => "session_ended",
            NodeEvent::Validated { .. } => "validated",
            NodeEvent::Delivered { .. } => "delivered",
            NodeEvent::FileWritten { .. } => "file_written",
            NodeEvent::FileRefused { .. } => "file_refused",
            NodeEvent::FileRead { .. } => "file_read",
            NodeEvent::Stopped { .. } => "stopped",
            NodeEvent::Holder { .. } => "holder",
            NodeEvent::IntroOffered { .. } => "intro_offered",
            NodeEvent::IntroCode { .. } => "intro_code",
            NodeEvent::IntroEnded { .. } => "intro_ended",
            NodeEvent::IntroInstalled { .. } => "intro_installed",
            NodeEvent::Rebound { .. } => "rebound",
            NodeEvent::NoRoute => "no_route",
            NodeEvent::Resumed => "resumed",
            NodeEvent::EventsDropped { .. } => "events_dropped",
            NodeEvent::Error { .. } => "error",
            NodeEvent::MessageOffered { .. } => "message_offered",
            NodeEvent::MessageEnded { .. } => "message_ended",
        }
    }
}

impl From<mdp::endpoint::FileRefusal> for FileRefusal {
    fn from(refusal: mdp::endpoint::FileRefusal) -> Self {
        use mdp::endpoint::FileRefusal as Core;
        match refusal {
            Core::CurrentSession => FileRefusal::CurrentSession,
            Core::NoCredit => FileRefusal::NoCredit,
            Core::NothingOwed => FileRefusal::NothingOwed,
            Core::TooLong => FileRefusal::TooLong,
            Core::UnknownPeer => FileRefusal::UnknownPeer,
            Core::Stopped => FileRefusal::Stopped,
        }
    }
}

/// One candidate address of a peer, as `mdp-demo`'s `/status` shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CandidateStatus {
    /// The address.
    pub address: String,
    /// Bytes received from it (saturated at `u64::MAX`).
    pub rx: u64,
    /// Bytes sent to it (saturated at `u64::MAX`).
    pub tx: u64,
    /// Cold probes spent on it.
    pub cold_probes: u32,
    /// Rendezvous probes spent on it.
    pub rendezvous_probes: u32,
}

/// One pair, as `mdp-demo`'s `/status` shows it, plus what an app screen
/// needs. No secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PeerStatus {
    /// The local handle.
    pub peer: u64,
    /// Protocol version (`2` for post-quantum hybrid X25519 + ML-KEM-1024,
    /// `1` for legacy).
    pub version: u8,
    /// The peer has proved it holds the pair secret.
    pub confirmed: bool,
    /// The peer said at pairing that it will relay.
    pub will_relay: bool,
    /// The peer said at pairing that it will hold.
    pub will_hold: bool,
    /// The pair has a current session.
    pub session: bool,
    /// A handshake is under way.
    pub handshake_pending: bool,
    /// The peer's current address.
    pub current_address: Option<String>,
    /// The endpoint believes it can reach the peer now.
    pub believed_reachable: bool,
    /// The pair is stopped after a storage failure.
    pub stopped: bool,
    /// The holders chosen for the pair.
    pub holders: Vec<u64>,
    /// Those of them usable for the pair now.
    pub usable_holders: Vec<u64>,
    /// The pair's relay holder, if one is usable now.
    pub relay_holder: Option<u64>,
    /// The next sealed counter (`n`).
    pub sealed_next: u64,
    /// The sealed counter acknowledged by the peer (`a`).
    pub sealed_acknowledged: u64,
    /// Lines sent in this run.
    pub sent: u64,
    /// Lines delivered in this run.
    pub delivered: u64,
    /// Handshakes started in this run.
    pub handshakes: u64,
    /// Sessions begun in this run.
    pub sessions: u64,
    /// Validations that succeeded in this run.
    pub validated: u64,
    /// Lines waiting in the outbox.
    pub waiting: u64,
    /// The candidate addresses.
    pub candidates: Vec<CandidateStatus>,
}

/// What the node holds, as `mdp-demo`'s `/status` shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NodeStatus {
    /// The bound local address and port, or `None` with no route.
    pub bound: Option<String>,
    /// Whether the node follows the route (no fixed bind address).
    pub follows_route: bool,
    /// Every pair.
    pub peers: Vec<PeerStatus>,
    /// Datagrams held here for others (zero unless [`ServicePolicy::hold`]
    /// is on).
    pub held_for_others: u64,
    /// Events dropped because the listener did not keep up.
    pub events_dropped: u64,
}

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum NodeError {
    /// The configuration is not usable.
    Config {
        /// What is wrong.
        what: String,
    },
    /// The store could not be opened or loaded.
    Store {
        /// What failed.
        what: String,
    },
    /// The socket could not be bound.
    Bind {
        /// What failed.
        what: String,
    },
    /// The node has stopped.
    NotRunning,
    /// No pairing is open: call [`Node::pairing_start`] first.
    NoCeremony,
    /// The peer's payload was rejected. The pairing stays open: scan or
    /// type again.
    PayloadRejected {
        /// Why.
        reason: String,
    },
    /// A pairing or an introduction could not be completed.
    Pairing {
        /// What failed.
        what: String,
    },
    /// The node did not answer in time (5 seconds, well above one round of
    /// its loop plus a storage write). The command may still be carried
    /// out; its answer is dropped. From [`Node::file_in`] also at once,
    /// with the file not read, while the listener is behind.
    Busy,
    /// [`Node::file_out`] handed over no packet.
    FileRefused {
        /// Why.
        reason: FileRefusal,
    },
    /// A message call was refused: the node was started without messages,
    /// no such peer, a bad name or id, too much data, or too many
    /// unfinished messages to the peer.
    Messages {
        /// Why.
        what: String,
    },
}

/// How long a method that needs the driver's answer waits for it before
/// it returns [`NodeError::Busy`].
const REPLY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The event queue's capacity: the ordinary events, the reserve kept for
/// introduction notices, and the one kept for a file's line and `FileRead`.
pub(crate) const QUEUE_CAPACITY: usize = driver::EVENT_QUEUE + driver::NOTICE_RESERVE + driver::FILE_RESERVE;

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::Config { what } => write!(f, "bad configuration: {what}"),
            NodeError::Store { what } => write!(f, "store: {what}"),
            NodeError::Bind { what } => write!(f, "socket: {what}"),
            NodeError::NotRunning => f.write_str("the node has stopped"),
            NodeError::NoCeremony => f.write_str("no pairing is open"),
            NodeError::PayloadRejected { reason } => write!(f, "payload rejected: {reason}"),
            NodeError::Pairing { what } => write!(f, "pairing: {what}"),
            NodeError::Busy => f.write_str("the node did not answer in time"),
            NodeError::FileRefused { reason } => write!(f, "no file: {reason:?}"),
            NodeError::Messages { what } => write!(f, "messages: {what}"),
        }
    }
}

impl std::error::Error for NodeError {}

/// Receives the node's events, one at a time, on the node's dispatcher
/// thread (never on the caller's thread, never on the driver thread).
/// Implemented in Rust or by the foreign side.
#[uniffi::export(with_foreign)]
pub trait NodeListener: Send + Sync {
    /// One event. May take its time: the driver does not wait for it.
    fn on_event(&self, event: NodeEvent);
}

/// One MDP endpoint, running. Dropping it stops it.
#[derive(uniffi::Object)]
pub struct Node {
    commands: mpsc::Sender<Command>,
    next_id: AtomicU64,
    /// The driver thread, until [`Node::stop`] joins it. The dispatcher
    /// thread is never joined: it ends by itself once the driver has gone
    /// and the queued events are delivered.
    driver: Mutex<Option<JoinHandle<()>>>,
}

/// What a node runs on: the system's own parts, or in this crate's tests
/// (`test-hooks`) some the test controls.
struct Parts {
    probe: route::RouteProbe,
    wall_clock: driver::WallClock,
    /// The clocks that count suspended time, where they are used. With
    /// them the wall clock is not looked at.
    counting: Option<CountingClocks>,
    before_receive: driver::BeforeReceive,
    /// The event queue's: [`QUEUE_CAPACITY`] except in tests that take the
    /// reserve away to reach the fail-closed end of a run.
    capacity: usize,
    /// See `start_with_dispatcher_hook`.
    before_dispatcher: Option<Box<dyn FnOnce() -> std::io::Result<()>>>,
}

impl Parts {
    fn system() -> Parts {
        Parts {
            probe: Box::new(route::system_route),
            wall_clock: Box::new(std::time::SystemTime::now),
            counting: CountingClocks::system(),
            before_receive: None,
            capacity: QUEUE_CAPACITY,
            before_dispatcher: None,
        }
    }
}

impl Node {
    /// As [`Node::start`], with a route probe the test controls in place of
    /// the system's: given a target, it returns the local IPv4 address the
    /// node should bind, or `None` for "no route". For tests only.
    #[cfg(feature = "test-hooks")]
    pub fn start_with_route_probe(
        config: NodeConfig,
        listener: Arc<dyn NodeListener>,
        probe: Box<dyn FnMut(std::net::SocketAddrV4) -> Option<std::net::Ipv4Addr> + Send>,
    ) -> Result<Node, NodeError> {
        Self::launch(config, ServicePolicy::default(), listener, Parts { probe, ..Parts::system() })
    }

    /// As [`Node::start_with_route_probe`], with also a wall clock the test
    /// controls in place of the system's, to simulate a suspension the
    /// monotonic timer did not count. For tests only.
    #[cfg(feature = "test-hooks")]
    pub fn start_with_hooks(
        config: NodeConfig,
        listener: Arc<dyn NodeListener>,
        probe: Box<dyn FnMut(std::net::SocketAddrV4) -> Option<std::net::Ipv4Addr> + Send>,
        wall_clock: Box<dyn FnMut() -> std::time::SystemTime + Send>,
    ) -> Result<Node, NodeError> {
        Self::launch(config, ServicePolicy::default(), listener, Parts { probe, wall_clock, counting: None, ..Parts::system() })
    }

    /// As [`Node::start_with_hooks`], with also a function the driver calls
    /// just before each receive batch, to hold it there. For tests only.
    #[cfg(feature = "test-hooks")]
    pub fn start_with_receive_latch(
        config: NodeConfig,
        listener: Arc<dyn NodeListener>,
        probe: Box<dyn FnMut(std::net::SocketAddrV4) -> Option<std::net::Ipv4Addr> + Send>,
        wall_clock: Box<dyn FnMut() -> std::time::SystemTime + Send>,
        before_receive: Box<dyn FnMut() + Send>,
    ) -> Result<Node, NodeError> {
        let parts = Parts { probe, wall_clock, counting: None, before_receive: Some(before_receive), ..Parts::system() };
        Self::launch(config, ServicePolicy::default(), listener, parts)
    }

    /// As [`Node::start_with_services`], with the route probe and the wall
    /// clock of [`Node::start_with_hooks`] and, if `counting` is given, the clocks of a timer that
    /// counts suspended time (first the one that counts it, then the one
    /// that does not), as on Android. For tests only.
    #[cfg(feature = "test-hooks")]
    #[allow(clippy::type_complexity)]
    pub fn start_with_clocks(
        config: NodeConfig,
        policy: ServicePolicy,
        listener: Arc<dyn NodeListener>,
        probe: Box<dyn FnMut(std::net::SocketAddrV4) -> Option<std::net::Ipv4Addr> + Send>,
        wall_clock: Box<dyn FnMut() -> std::time::SystemTime + Send>,
        counting: Option<[Box<dyn FnMut() -> std::io::Result<std::time::Duration> + Send>; 2]>,
    ) -> Result<Node, NodeError> {
        let counting = counting.map(|[boottime, monotonic]| CountingClocks { boottime, monotonic });
        Self::launch(config, policy, listener, Parts { probe, wall_clock, counting, ..Parts::system() })
    }

    /// As [`Node::start`], with an event queue of `capacity` (no reserve
    /// for introduction notices or a file if it is `EVENT_QUEUE`, 4096), to
    /// reach the fail-closed end of a run. Ordinary events are then limited
    /// to the smaller of `capacity` and 4096. For tests only.
    #[cfg(feature = "test-hooks")]
    pub fn start_with_queue_capacity(
        config: NodeConfig,
        listener: Arc<dyn NodeListener>,
        capacity: usize,
    ) -> Result<Node, NodeError> {
        Self::launch(config, ServicePolicy::default(), listener, Parts { capacity, ..Parts::system() })
    }

    /// As [`Node::start_with_receive_latch`], with also a function the
    /// start calls on its own thread once the driver's start has
    /// succeeded, just before it starts the event dispatcher: an error from
    /// it is taken as the system refusing that thread (a slow constructor,
    /// then a failed thread). For tests only.
    #[cfg(feature = "test-hooks")]
    pub fn start_with_dispatcher_hook(
        config: NodeConfig,
        listener: Arc<dyn NodeListener>,
        probe: Box<dyn FnMut(std::net::SocketAddrV4) -> Option<std::net::Ipv4Addr> + Send>,
        before_receive: Box<dyn FnMut() + Send>,
        before_dispatcher: Box<dyn FnOnce() -> std::io::Result<()>>,
    ) -> Result<Node, NodeError> {
        let parts =
            Parts { probe, before_receive: Some(before_receive), before_dispatcher: Some(before_dispatcher), ..Parts::system() };
        Self::launch(config, ServicePolicy::default(), listener, parts)
    }

    /// Queues a pairing completion and returns at once, with a function
    /// that waits for its answer (as `pairing_complete_bytes` does): a test
    /// can then queue commands in a known order. For tests only.
    #[cfg(feature = "test-hooks")]
    pub fn queue_pairing_complete_bytes(&self, payload: Vec<u8>) -> impl FnOnce() -> Result<PairingResult, NodeError> + use<> {
        let (reply, answer) = reply::slot();
        let queued = self.commands.send(Command::PairingComplete(driver::Payload::Bytes(payload), reply)).is_ok();
        move || if queued { answer.wait(REPLY_WAIT)? } else { Err(NodeError::NotRunning) }
    }

    /// The one way every start goes.
    fn launch(config: NodeConfig, policy: ServicePolicy, listener: Arc<dyn NodeListener>, parts: Parts) -> Result<Node, NodeError> {
        let Parts { probe, wall_clock, counting, before_receive, capacity, before_dispatcher } = parts;
        let (events, queue) = mpsc::sync_channel(capacity);
        let shared = Arc::new(driver::Shared::default());
        // A clone kept by the driver thread, to say that the driver failed.
        let faults = events.clone();
        let sink = driver::Sink::new(events, shared.clone(), capacity);
        let (commands, inbox) = mpsc::channel();
        let (started, startup) = mpsc::channel::<Result<(), NodeError>>();
        // Sent once the dispatcher runs; dropped unsent if the start fails.
        let (begin, may_run) = mpsc::channel::<()>();
        let dispatcher_shared = shared.clone();
        let failed = || NodeError::Config { what: "node initialization failed".into() };
        // The driver thread first, and the start's work on it (store, port
        // file, route probe, socket, endpoint): the endpoint, the socket and
        // the store are never on the caller's thread (`core-api.md`,
        // "Threading"). The caller waits for the outcome. On an error the
        // driver is dropped there (socket closed, store released), and no
        // event reaches the listener, since no dispatcher runs. After a
        // successful start the driver waits for the dispatcher before its
        // loop: until then it reads no packet and makes no further endpoint
        // call, so a start that fails after it (the dispatcher refused)
        // drops the driver with nothing received, delivered or acknowledged
        // that its queue, dropped with the dispatcher's closure, would lose
        // (review confirmation 3, C1).
        let running = std::thread::Builder::new()
            .name("mdp-driver".into())
            .spawn(move || {
                // A panic while starting (a route probe, the core) is an
                // error of `start`, without its text; nothing is left
                // running.
                let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    driver::Driver::new(&config, policy, sink, probe, wall_clock, counting, before_receive)
                }))
                .unwrap_or_else(|_| Err(failed()));
                let driver = match made {
                    Ok(driver) => driver,
                    Err(e) => {
                        let _ = started.send(Err(e));
                        return;
                    }
                };
                if started.send(Ok(())).is_err() || may_run.recv().is_err() {
                    return;
                }
                // A driver that panics ends the run (its state, the socket
                // and the store are dropped as it unwinds); the application
                // is told, without the panic's text, best effort.
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| driver.run(inbox))).is_err() {
                    shared.queued.fetch_add(1, Ordering::AcqRel);
                    if faults.try_send(NodeEvent::Error { what: "driver stopped unexpectedly".into() }).is_err() {
                        shared.queued.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            })
            .map_err(|e| NodeError::Config { what: format!("cannot start a thread: {e}") })?;
        // The thread has ended, and released what it opened, before an
        // error returns.
        if let Err(e) = startup.recv().unwrap_or_else(|_| Err(failed())) {
            let _ = running.join();
            return Err(e);
        }
        // No lock is held here while the listener runs: a foreign listener
        // may block this thread until the foreign side has run it.
        let dispatch = move || {
            for event in queue {
                dispatcher_shared.queued.fetch_sub(1, Ordering::AcqRel);
                // A listener that fails (a panic, or an exception on the
                // foreign side, which UniFFI turns into a panic) costs
                // that one event, not every later one.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| listener.on_event(event)));
            }
            // What the driver could not queue before it ended: the
            // count of dropped events, then a terminal error.
            let count = dispatcher_shared.final_dropped.load(Ordering::Acquire);
            if count != 0 {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    listener.on_event(NodeEvent::EventsDropped { count })
                }));
            }
            if dispatcher_shared.code_lost.load(Ordering::Acquire) {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    listener.on_event(NodeEvent::Error { what: driver::CODE_LOST.into() })
                }));
            }
        };
        let dispatcher = match before_dispatcher.map_or(Ok(()), |hook| hook()) {
            Ok(()) => std::thread::Builder::new().name("mdp-events".into()).spawn(dispatch),
            Err(e) => {
                drop(dispatch);
                Err(e)
            }
        };
        if let Err(e) = dispatcher {
            // The queue went with the dispatcher's closure: the listener
            // hears nothing of a node whose start failed. The driver, told
            // not to run, ends at once with nothing received, and the store
            // is released, before the error returns.
            drop(begin);
            let _ = running.join();
            return Err(NodeError::Config { what: format!("cannot start a thread: {e}") });
        }
        // The dispatcher runs: the driver may start its loop.
        let _ = begin.send(());
        Ok(Node { commands, next_id: AtomicU64::new(1), driver: Mutex::new(Some(running)) })
    }

    /// Sends a command and waits for its answer, no longer than
    /// [`REPLY_WAIT`]: a caller (the JS thread) is never blocked for good,
    /// and the driver never waits for the caller (`reply`). An answer that
    /// comes after the caller gave up goes back to the driver; one stored
    /// just before is returned instead of `Busy`.
    fn ask<T>(&self, command: impl FnOnce(reply::Reply<T>) -> Command) -> Result<T, NodeError> {
        let (reply, answer) = reply::slot();
        self.commands.send(command(reply)).map_err(|_| NodeError::NotRunning)?;
        answer.wait(REPLY_WAIT)
    }
}

// The doc comments of exported methods and constructors are part of the
// checksums UniFFI compares when a binding loads the library: a binding
// generated before such a comment changed refuses the library after it. So
// the text of those already released is left alone here, and what is to be
// added to it is said in an ordinary comment, on the types, or in the README.
#[uniffi::export]
impl Node {
    /// Opens the store, binds the socket, starts the endpoint and its
    /// driver thread. Events go to `listener`; the first are
    /// [`NodeEvent::Bound`] (or [`NodeEvent::NoRoute`]) and
    /// [`NodeEvent::Ready`].
    ///
    /// The caller re-applies its saved holder choices with
    /// [`Node::set_holders`] after every start: the core keeps them in
    /// memory only (`core-api.md`, gap R1).
    ///
    /// The work (opening and loading the store, the port file, one route
    /// probe, one bind, starting the endpoint) is done on the driver
    /// thread, which alone ever holds the endpoint, the socket and the
    /// store; this waits for it, so that it can say what failed (`Config`,
    /// `Store`, `Bind`). It takes the time of local storage; nothing waits
    /// for the network or a peer.
    // The node serves nobody as a holder (`ServicePolicy`, everything off).
    #[uniffi::constructor]
    pub fn start(config: NodeConfig, listener: Arc<dyn NodeListener>) -> Result<Node, NodeError> {
        Self::launch(config, ServicePolicy::default(), listener, Parts::system())
    }

    /// As [`Node::start`], serving its peers as a holder by `policy` from
    /// the start. [`Node::start`] is this with everything off.
    ///
    /// The policy is not stored: give it at every start. It decides then
    /// what becomes of the items an earlier run left in the store: they are
    /// kept only if `hold` and `keep_across_restart` are both on, and are
    /// erased otherwise, by [`Node::start`] too.
    #[uniffi::constructor]
    pub fn start_with_services(
        config: NodeConfig,
        policy: ServicePolicy,
        listener: Arc<dyn NodeListener>,
    ) -> Result<Node, NodeError> {
        Self::launch(config, policy, listener, Parts::system())
    }

    /// Stops the driver: the socket is closed and the store released before
    /// this returns, also when another thread called it first. Events
    /// already queued are still delivered afterwards, on the dispatcher
    /// thread; this does not wait for them. Lines in the outbox, and lines
    /// sent but not yet taken in, are dropped, a final
    /// [`NodeEvent::NotSent`] with [`NotSentReason::Stopped`] generated for
    /// each (delivered best effort, see `NotSent`). Calling it again does
    /// nothing.
    pub fn stop(&self) {
        // The lock is held until the driver has ended, so that a second
        // caller, too, returns only once the socket and store are released.
        // The driver never takes this lock and never waits for the
        // dispatcher, so this cannot deadlock, also inside `on_event`.
        let Ok(mut driver) = self.driver.lock() else { return };
        let Some(running) = driver.take() else { return };
        let _ = self.commands.send(Command::Stop);
        let _ = running.join();
    }

    /// What the node holds now.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    pub fn status(&self) -> Result<NodeStatus, NodeError> {
        self.ask(Command::Status)
    }

    /// Changes what this node serves its peers as a holder, from now on, and
    /// returns the status that results. Peers are not told, and existing
    /// pairs keep the flags they were made with ([`ServicePolicy`]).
    ///
    /// What the new policy does not allow to be held is erased before this
    /// returns, from memory and from the store. With `keep_across_restart`
    /// newly on, the items held now are written to the store.
    ///
    /// The policy is in force whenever a status is returned. If the store
    /// could not erase an item, an older copy may remain in it, and holding
    /// has failed closed ([`ServiceStatus::holding_failed`]). An item it
    /// could not write, and of which it has no copy, is held in memory only,
    /// which no status says. The node goes on in both cases.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds (the policy may still come into force),
    /// [`NodeError::NotRunning`] once stopped.
    pub fn set_services(&self, policy: ServicePolicy) -> Result<ServiceStatus, NodeError> {
        self.ask(|reply| Command::SetServices { policy, reply })
    }

    /// What this node does and has done as a holder.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    pub fn service_status(&self) -> Result<ServiceStatus, NodeError> {
        self.ask(Command::ServiceStatus)
    }

    /// Opens a post-quantum v2 pairing Offer (caps 0: a phone neither relays
    /// nor holds) and returns this node's payload. A pairing already open is
    /// ended first.
    // "Caps 0" is of a node that serves nothing, as `Node::start` makes it:
    // the flags are those of the `ServicePolicy` in force now. The text
    // above is left as it was because it is in the method's checksum.
    pub fn pairing_start(&self) -> Result<PairingOffer, NodeError> {
        self.ask(|reply| Command::PairingStart { v1: false, reply })?
    }

    /// Opens an explicit legacy v1 pairing ceremony (opt-in compatibility
    /// only).
    // Its flags are those of `pairing_start`.
    pub fn pairing_start_v1(&self) -> Result<PairingOffer, NodeError> {
        self.ask(|reply| Command::PairingStart { v1: true, reply })?
    }

    /// Completes the open pairing with the peer's payload as text, exactly
    /// as typed or pasted: spec 01 ("Encodings") rejects anything whose
    /// re-encoding is not the input, white space included. A v2 pairing takes
    /// the peer's Answer only; an Offer is rejected, and is answered with
    /// [`Node::pairing_respond_text`]. A rejected payload leaves the pairing
    /// open. The result's `answer` is always `None`.
    pub fn pairing_complete_text(&self, text: String) -> Result<PairingResult, NodeError> {
        self.ask(|reply| Command::PairingComplete(driver::Payload::Text(text), reply))?
    }

    /// As [`Node::pairing_complete_text`], with the raw bytes a QR code
    /// carried.
    pub fn pairing_complete_bytes(&self, payload: Vec<u8>) -> Result<PairingResult, NodeError> {
        self.ask(|reply| Command::PairingComplete(driver::Payload::Bytes(payload), reply))?
    }

    /// Answers the peer's v2 Offer, given as text: adds the pair and returns
    /// the Answer in `answer`. Show it to the peer, who completes with it;
    /// until then only this side has the pair. One person shows an Offer and
    /// the other answers it: refused ([`NodeError::Pairing`]) while this node
    /// has a pairing of its own open ([`Node::pairing_cancel`] ends it).
    pub fn pairing_respond_text(&self, text: String) -> Result<PairingResult, NodeError> {
        self.ask(|reply| Command::PairingRespond(driver::Payload::Text(text), reply))?
    }

    /// As [`Node::pairing_respond_text`], with the raw bytes a QR code
    /// carried.
    pub fn pairing_respond_bytes(&self, payload: Vec<u8>) -> Result<PairingResult, NodeError> {
        self.ask(|reply| Command::PairingRespond(driver::Payload::Bytes(payload), reply))?
    }

    /// Ends the open pairing, if any, and erases its key.
    pub fn pairing_cancel(&self) {
        let _ = self.commands.send(Command::PairingCancel);
    }

    /// Queues a line for `peer` and returns its id. What becomes of it
    /// arrives as [`NodeEvent::Sent`] or [`NodeEvent::NotSent`] with the
    /// same id (generated once; delivered best effort, see
    /// [`NodeEvent::NotSent`]). A line for a peer with no pair when the
    /// node takes it in is dropped at once (`UnknownPeer`, or `Stopped` for
    /// a stopped pair): a pair installed later under the same handle never
    /// gets it. Lines wait in the outbox (100 per peer) while the peer
    /// cannot be reached. `NotRunning` once [`Node::stop`] has begun.
    pub fn send(&self, peer: u64, text: String) -> Result<u64, NodeError> {
        self.send_bytes(peer, text.into_bytes())
    }

    /// As [`Node::send`], with any bytes. They arrive as the `data` of
    /// [`NodeEvent::Delivered`].
    pub fn send_bytes(&self, peer: u64, data: Vec<u8>) -> Result<u64, NodeError> {
        // Under the driver lock, so that a line is queued either before the
        // stop (and reported) or not at all (`NotRunning`).
        let driver = self.driver.lock().map_err(|_| NodeError::NotRunning)?;
        if driver.is_none() {
            return Err(NodeError::NotRunning);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.commands.send(Command::Send { peer, id, data }).map_err(|_| NodeError::NotRunning)?;
        Ok(id)
    }

    /// Chooses the holders of the pair with `peer` (an empty list
    /// withdraws). Only peers that said they relay or hold are used. The
    /// choice lasts until the node stops: save it and apply it again after
    /// every start. Returns `false` for an unknown pair.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    pub fn set_holders(&self, peer: u64, holders: Vec<u64>) -> Result<bool, NodeError> {
        self.ask(|reply| Command::SetHolders { peer, holders, reply })
    }

    /// Introduces two peers to each other (spec 07): `first` is offered it
    /// first, `second` once `first` has accepted. Each person decides on
    /// their own device; this node is told nothing more about it. Refused
    /// ([`NodeError::Pairing`]) if a pair is unknown, stopped or not yet
    /// confirmed, or has an introduction with this node in progress.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    pub fn introduce(&self, first: u64, second: u64) -> Result<(), NodeError> {
        self.ask(|reply| Command::Introduce { first, second, reply })?
    }

    /// Accepts the introduction offered in entry `handle`. Only on the
    /// person's input. Returns whether it applied.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    // The new peer is told whether this node relays and holds, by the
    // `ServicePolicy` in force now.
    pub fn accept_introduction(&self, handle: u64) -> Result<bool, NodeError> {
        self.ask(|reply| Command::AcceptIntroduction(handle, reply))
    }

    /// Refuses the introduction in entry `handle`. Nothing is sent.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    pub fn refuse_introduction(&self, handle: u64) -> Result<bool, NodeError> {
        self.ask(|reply| Command::RefuseIntroduction(handle, reply))
    }

    /// Gives the person's comparison of the code: `matched` installs the
    /// new pair and returns its handle; otherwise the candidate is erased
    /// and `None` is returned. Only on the person's input.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    pub fn compare_introduction(&self, handle: u64, matched: bool) -> Result<Option<u64>, NodeError> {
        self.ask(|reply| Command::CompareIntroduction { handle, matched, reply })?
    }

    /// Removes a pair and erases its storage. Its waiting lines are
    /// dropped. Returns `true` only if the pair existed and storage erased
    /// it. If storage could not, the pair is gone from this run all the
    /// same, and what storage still holds of it is loaded again at the next
    /// start. A pair refused as damaged at start ([`NodeEvent::Ready`]) is
    /// not loaded: `false`, and its files are left alone.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped.
    pub fn remove_pair(&self, peer: u64) -> Result<bool, NodeError> {
        self.ask(|reply| Command::RemovePair(peer, reply))
    }

    /// A line for `peer` as a file (spec 06, "Writing": data, with a file).
    /// With no current session the line is sealed as any line offered with
    /// no session, within the pair's sealed credit, and the packet is
    /// returned: store it, byte for byte, as the whole content of one file
    /// (no header, no line ending), under a name of the application's
    /// choosing, which means nothing to MDP. The same packet also goes
    /// wherever the node would send that sealed datagram (the current
    /// address, a holder), and the offer may start a handshake, as any
    /// offer with no session can. The node keeps no copy; any number of
    /// copies of the file may be made, and only the first to be opened
    /// counts. [`NodeEvent::FileWritten`] or [`NodeEvent::FileRefused`]
    /// follows.
    ///
    /// Refused ([`NodeError::FileRefused`]) while the pair has a current
    /// session ([`FileRefusal::CurrentSession`]: nothing is sealed or sent;
    /// the session ends within its hour), with no credit, for a line over
    /// 1169 bytes, and for an unknown or stopped pair.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds, [`NodeError::NotRunning`] once stopped. On
    /// `Busy` the packet may have been made after the caller gave up: its
    /// bytes for the file are then lost (its counter is spent), and an
    /// [`NodeEvent::Error`] says so. The same packet may still have gone to
    /// the peer's address or a holder: a line offered again can arrive
    /// twice.
    pub fn file_out(&self, peer: u64, text: String) -> Result<Vec<u8>, NodeError> {
        self.ask(|reply| Command::FileOut { peer, data: text.into_bytes(), reply })?
    }

    /// The content of a file, as read (spec 06, "Reading"): the whole
    /// content is one packet, and a file of more than 1200 bytes opens
    /// nothing, so reading 1201 bytes is enough. Returns whether it opened.
    /// A file that opens is processed as any packet with no source address:
    /// its line arrives as [`NodeEvent::Delivered`] with [`Via::File`] and
    /// no `from`, then [`NodeEvent::FileRead`]. A file opens once: a second
    /// reading, a copy, or a packet that already arrived another way opens
    /// nothing. Nothing says why a file did not open (spec 06, rule 7). The
    /// node never changes, renames or deletes a file; that is the
    /// application's choice, and its name means nothing here.
    /// Waits for the driver's answer: [`NodeError::Busy`] if it does not
    /// come within 5 seconds (the file may still open: its line arrives as
    /// an event), [`NodeError::NotRunning`] once stopped, also when the
    /// run fails closed while handling this file (see
    /// [`NodeEvent::NotSent`]). Also `Busy`, at once and with the file not
    /// read, while the listener has not taken enough events for the queue
    /// to hold what the file would give (a file opens once, so its line is
    /// not risked): read it again later.
    pub fn file_in(&self, content: Vec<u8>) -> Result<bool, NodeError> {
        self.ask(|reply| Command::FileIn { content, reply })?
    }

    /// A hint from the platform that the network changed: the node checks
    /// its route and local address now rather than at the next 2-second
    /// check.
    pub fn network_changed(&self) {
        let _ = self.commands.send(Command::NetworkChanged);
    }

    /// Sends a whole message, of any bytes up to about 281 kB, to the
    /// application of that name at `peer`. Returns its id once it is stored:
    /// from then on it is sent until the peer accepts or refuses it
    /// ([`NodeEvent::MessageEnded`]) or [`Node::cancel_message`], also after
    /// a restart. One over about 35 kB arrives only once both are online
    /// together. On [`NodeError::Busy`] it is not sent.
    pub fn send_message(&self, peer: u64, application: String, data: Vec<u8>) -> Result<String, NodeError> {
        self.ask(|reply| Command::SendMessage { peer, application, data, reply })?
    }

    /// The state of a message sent to `peer`: known while it waits, and for
    /// the last 1024 to that peer that ended. `None` if it is not known.
    pub fn message_state(&self, peer: u64, id: String) -> Result<Option<MessageState>, NodeError> {
        self.ask(|reply| Command::MessageState { peer, id, reply })?
    }

    /// Sends no more of a message. The peer may already have taken it.
    /// Returns `false` if it is not waiting.
    pub fn cancel_message(&self, peer: u64, id: String) -> Result<bool, NodeError> {
        self.ask(|reply| Command::DecideMessage { peer, id, decision: driver::Decision::Cancel, reply })?
    }

    /// The application has stored the message as its own: the sender is
    /// told, and it is never offered again. Returns `false` if no such
    /// message is offered (also if it was already accepted). On an error it
    /// is still offered: call this again.
    pub fn accept_message(&self, peer: u64, id: String) -> Result<bool, NodeError> {
        self.ask(|reply| Command::DecideMessage { peer, id, decision: driver::Decision::Accept, reply })?
    }

    /// As [`Node::accept_message`], for a message the application does not
    /// want ([`MessageState::RefusedNotWanted`] at the sender).
    pub fn refuse_message(&self, peer: u64, id: String) -> Result<bool, NodeError> {
        self.ask(|reply| Command::DecideMessage { peer, id, decision: driver::Decision::Refuse, reply })?
    }

    /// The ids of the messages to `peer` that wait, in the order they were
    /// sent.
    pub fn unfinished_messages(&self, peer: u64) -> Result<Vec<String>, NodeError> {
        self.ask(|reply| Command::UnfinishedMessages(peer, reply))?
    }

    /// The messages offered and neither accepted nor refused, for an
    /// application that may have missed a [`NodeEvent::MessageOffered`].
    pub fn offered_messages(&self) -> Result<Vec<OfferedMessage>, NodeError> {
        self.ask(Command::OfferedMessages)?
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::FileRefusal;
    use mdp::endpoint::FileRefusal as Core;

    /// Every reason of the core keeps its name across the boundary.
    #[test]
    fn file_refusals_map_one_to_one() {
        let pairs = [
            (Core::CurrentSession, FileRefusal::CurrentSession),
            (Core::NoCredit, FileRefusal::NoCredit),
            (Core::NothingOwed, FileRefusal::NothingOwed),
            (Core::TooLong, FileRefusal::TooLong),
            (Core::UnknownPeer, FileRefusal::UnknownPeer),
            (Core::Stopped, FileRefusal::Stopped),
        ];
        for (core, ours) in pairs {
            assert_eq!(FileRefusal::from(core), ours);
        }
    }
}
