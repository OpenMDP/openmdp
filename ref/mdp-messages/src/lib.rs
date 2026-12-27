//! Whole messages over MDP, the Mutual Datagram Protocol: `spec/08-messages.md`.
//!
//! A message is an application name and up to about 281 kB of data. It
//! arrives whole or not at all, is offered to the receiving application once
//! for as long as its id is remembered, and its sender learns that the
//! application took or refused it.
//!
//! [`Messages`] is the layer. Like [`mdp::endpoint::Endpoint`], it performs
//! no I/O, has no threads and reads no clock: its caller gives it what
//! arrived, and the time. It sends through a [`Link`], which the endpoint
//! implements, and keeps messages in the program's own [`Storage`].
//! [`FileStorage`] is one, in files.
//!
//! # Driving it
//!
//! One loop drives the endpoint and the layer, with one timer:
//!
//! 1. After each call into the endpoint, take out its packets and events as
//!    its documentation says. Give the data of each
//!    [`mdp::endpoint::Event::Data`] to [`Messages::receive`]. If that
//!    returns `false` the data is not of this layer.
//! 2. Then, and after any call that starts, cancels or decides on a message,
//!    call [`Messages::poll`] with the endpoint, and take out the endpoint's
//!    packets and events again. An endpoint drops what it receives while too
//!    much waits in it, so this comes before the next packet.
//! 3. Take out the layer's events with [`Messages::poll_event`].
//! 4. Sleep until the earlier of the endpoint's `next_timer` and
//!    [`Messages::next_timer`], or until something arrives, and at the
//!    timer call `poll`.
//!
//! When a pair is removed, call [`Messages::remove_peer`], so that a later
//! pair under the same handle inherits no message.
//!
//! # Taking a message
//!
//! [`Event::Message`] offers a message. The application makes it its own
//! (for a chat, writes it to its history under the peer and the id) and then
//! calls [`Messages::accept`]. Only then is the sender told. After a crash
//! between the two the message is offered again with the same id: an
//! application that already has it only calls `accept` again. See
//! [`Storage::store_outcome`] for how both can be one write.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod file;
mod link;
mod messages;
mod receive;
mod send;
mod storage;
pub mod wire;

pub use file::FileStorage;
pub use link::{Link, LinkState};
pub use mdp::endpoint::PeerId;
pub use messages::{Application, Event, Message, Messages, Options, SendError, State};
pub use storage::{
    Ending, Outcome, Refusal, Storage, StorageError, StoredEnding, StoredOutcome, StoredOutgoing, StoredPeer,
};
pub use wire::MessageId;

use core::time::Duration;

/// The most parts per peer that are outstanding in a session.
pub const WINDOW: usize = 12;
/// The run at which the layer goes quiet in a session.
pub const QUIET_RUN: u64 = 32;
/// The time between two parts while it is quiet.
pub const QUIET_PROBE: Duration = Duration::from_secs(180);
/// The most parts of a message that can go without a session.
pub const OFFLINE_PARTS: usize = 32;
/// With no session, a part is sealed only while `n < a` + this.
pub const PART_CREDIT: u64 = 40;
/// With no session, a final receipt is sealed only while `n < a` + this.
pub const RECEIPT_CREDIT: u64 = 48;
/// The most messages from a peer that are neither accepted nor refused.
pub const OPEN_MAX: usize = 8;
/// The most unfinished messages to a peer.
pub const UNFINISHED_MAX: usize = 64;
/// How many ended messages are remembered per peer.
pub const REMEMBER: usize = 1024;
/// No message starts while an unfinished one is older than the last this
/// many started to the peer.
pub const START_SPAN: u64 = 512;
/// The first wait for a receipt.
pub const FIRST_WAIT: Duration = Duration::from_secs(2);
/// The longest wait for a receipt.
pub const LONGEST_WAIT: Duration = Duration::from_secs(60);
