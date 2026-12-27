//! What a program keeps so that messages survive a restart.

pub use mdp::endpoint::{PeerId, StorageError};

use crate::wire::MessageId;

/// Why a message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The peer has no application of that name, or that application takes
    /// no messages from this endpoint. Spec 08 gives both the same answer.
    NotWanted,
    /// The peer takes no message this large.
    TooLarge,
}

/// How a message ended at its receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The application took it.
    Accepted,
    /// It was refused.
    Refused(Refusal),
}

/// How a message ended at its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The peer's final receipt said so.
    Receipt(Outcome),
    /// The application cancelled it. The peer may have taken it all the same.
    Cancelled,
}

/// A message its sender has started and not ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOutgoing {
    /// Its id.
    pub id: MessageId,
    /// Its place in the order of messages started to that peer.
    pub order: u64,
    /// Its body: the application name and the data.
    pub body: Vec<u8>,
}

/// A message its sender has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredEnding {
    /// Its id.
    pub id: MessageId,
    /// The place it had.
    pub order: u64,
    /// How it ended.
    pub ending: Ending,
}

/// A message its receiver has accepted or refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredOutcome {
    /// Its id.
    pub id: MessageId,
    /// The outcome.
    pub outcome: Outcome,
    /// Whether [`Storage::receipt_made`] has not been called since.
    pub owed: bool,
}

/// Everything stored about one peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredPeer {
    /// Messages to it that have not ended.
    pub outgoing: Vec<StoredOutgoing>,
    /// The last [`crate::REMEMBER`] messages to it that ended, oldest first.
    pub endings: Vec<StoredEnding>,
    /// Whole messages from it that its application has not decided on.
    pub offered: Vec<(MessageId, Vec<u8>)>,
    /// The last [`crate::REMEMBER`] messages from it that were accepted or
    /// refused, in the order they were, oldest first.
    pub outcomes: Vec<StoredOutcome>,
}

/// The program's own storage. The layer calls it itself, before it sends
/// anything that depends on the write.
///
/// Each method is one transaction: after a crash at any moment, storage
/// holds all of it or nothing of it. It returns `Ok` only once the change is
/// durable ([`Self::receipt_made`] excepted). An implementation that keeps
/// nothing must say to its user that a message can be lost at a restart of
/// the sender, and offered twice after a restart of the receiver (spec 08).
///
/// Bodies are the plain text of messages. How they are protected at rest is
/// the implementation's.
pub trait Storage {
    /// Everything stored. Called once, by [`crate::Messages::start`].
    fn load(&mut self) -> Result<Vec<(PeerId, StoredPeer)>, StorageError>;

    /// Adds a message that is about to be sent. After a failure it must not
    /// be there: [`Self::end_outgoing`] is then called for it too.
    fn store_outgoing(&mut self, peer: PeerId, message: &StoredOutgoing) -> Result<(), StorageError>;

    /// Removes a message to `peer`, if it is there, and adds its ending,
    /// keeping the last [`crate::REMEMBER`] endings.
    fn end_outgoing(&mut self, peer: PeerId, ending: &StoredEnding) -> Result<(), StorageError>;

    /// Keeps a whole message until its application decides, so that a
    /// restart does not wait for the sender to send it again. A storage that
    /// fails here, or does nothing, costs only that.
    fn store_offered(&mut self, peer: PeerId, id: &MessageId, body: &[u8]) -> Result<(), StorageError>;

    /// Records that a message from `peer` was accepted or refused, as the
    /// newest of the last [`crate::REMEMBER`], and removes it from those
    /// offered.
    ///
    /// `taken` is the application name and the data of an accepted message.
    /// A storage that is also the application's own puts the message where
    /// the application keeps it in the same transaction: then it is taken
    /// exactly once, whenever a crash comes. Any other ignores it, and the
    /// application stores the message with its peer and id before it calls
    /// [`crate::Messages::accept`].
    fn store_outcome(
        &mut self,
        peer: PeerId,
        outcome: &StoredOutcome,
        taken: Option<(&str, &[u8])>,
    ) -> Result<(), StorageError>;

    /// The final receipt of a message from `peer` was made: it is no longer
    /// owed. This may be written later, with the next write. If it is lost,
    /// one receipt is sent again after a restart.
    fn receipt_made(&mut self, peer: PeerId, id: &MessageId);

    /// Erases everything about `peer`.
    fn remove_peer(&mut self, peer: PeerId) -> Result<(), StorageError>;
}
