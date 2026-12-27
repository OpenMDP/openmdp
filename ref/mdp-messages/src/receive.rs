//! Spec 08, "Receiving" and "Repeats", for one peer.

use core::time::Duration;
use std::collections::VecDeque;

use crate::storage::StoredOutcome;
use crate::wire::{self, MessageId, PART, PARTS_MAX};
use crate::{OPEN_MAX, REMEMBER};

/// An incomplete entry can make room for another message this long after
/// its last new part.
const STALE: Duration = Duration::from_secs(600);
/// How many new parts draw a receipt.
const NEW_PARTS: usize = 8;
/// A new part draws a receipt if none was made for this long.
const RECEIPT_AGE: Duration = Duration::from_secs(1);

enum Content {
    /// The parts that have arrived.
    Parts(Vec<Option<Box<[u8]>>>),
    /// All of them: the body, which is well formed.
    Whole(Vec<u8>),
}

/// An open message.
pub(crate) struct Entry {
    pub(crate) id: MessageId,
    parts: usize,
    content: Content,
    last_new: Duration,
    /// New parts since the last receipt made.
    new_parts: usize,
    last_receipt: Option<Duration>,
    /// An Incomplete receipt is to be made now or dropped.
    wants_receipt: bool,
}

impl Entry {
    /// The body, once every part has arrived.
    pub(crate) fn whole(&self) -> Option<&[u8]> {
        match &self.content {
            Content::Whole(body) => Some(body),
            Content::Parts(_) => None,
        }
    }

    /// The piece that has arrived as part `part`.
    fn arrived(&self, part: usize) -> Option<&[u8]> {
        match &self.content {
            Content::Parts(parts) => parts.get(part)?.as_deref(),
            Content::Whole(body) => body.chunks(PART).nth(part),
        }
    }

    fn bitmap(&self) -> Vec<u8> {
        let mut bitmap = vec![0u8; self.parts.div_ceil(8)];
        for i in (0..self.parts).filter(|i| self.arrived(*i).is_some()) {
            bitmap[i / 8] |= 1 << (i % 8);
        }
        bitmap
    }
}

/// What a part brought about.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Arrival {
    /// Nothing the caller acts on.
    Nothing,
    /// The message is larger than this receiver takes, and has no entry.
    TooLarge,
    /// The last part arrived. The body has not been looked at.
    Complete(Vec<u8>),
}

/// The messages from one peer.
#[derive(Default)]
pub(crate) struct Receiver {
    pub(crate) open: Vec<Entry>,
    /// The last messages accepted or refused, in the order they were.
    pub(crate) outcomes: VecDeque<StoredOutcome>,
    /// After a final receipt that could not be made: not before this.
    pub(crate) retry: Option<Duration>,
}

impl Receiver {
    pub(crate) fn part(
        &mut self,
        id: MessageId,
        part: usize,
        parts: usize,
        bytes: &[u8],
        max_parts: usize,
        now: Duration,
    ) -> Arrival {
        if let Some(done) = self.outcomes.iter_mut().find(|o| o.id == id) {
            done.owed = true;
            return Arrival::Nothing;
        }
        let position = match self.open.iter().position(|e| e.id == id) {
            Some(position) => position,
            None if parts > max_parts.min(PARTS_MAX) => return Arrival::TooLarge,
            None => {
                if self.open.len() >= OPEN_MAX && !self.make_room(now) {
                    return Arrival::Nothing;
                }
                self.open.push(Entry {
                    id,
                    parts,
                    content: Content::Parts(vec![None; parts]),
                    last_new: now,
                    new_parts: 0,
                    last_receipt: None,
                    wants_receipt: false,
                });
                self.open.len() - 1
            }
        };
        let entry = &mut self.open[position];
        if entry.parts != parts {
            return Arrival::Nothing;
        }
        if let Some(first) = entry.arrived(part) {
            entry.wants_receipt |= first == bytes;
            return Arrival::Nothing;
        }
        let Content::Parts(arrived) = &mut entry.content else { return Arrival::Nothing };
        arrived[part] = Some(bytes.into());
        entry.last_new = now;
        entry.new_parts += 1;
        if arrived.iter().all(Option::is_some) {
            let body: Vec<u8> = arrived.iter().flatten().flat_map(|piece| piece.iter().copied()).collect();
            return Arrival::Complete(body);
        }
        entry.wants_receipt |=
            entry.new_parts >= NEW_PARTS || entry.last_receipt.is_none_or(|at| now.saturating_sub(at) >= RECEIPT_AGE);
        Arrival::Nothing
    }

    fn make_room(&mut self, now: Duration) -> bool {
        let stale = self.open.iter().enumerate().filter(|(_, e)| e.whole().is_none()).min_by_key(|(_, e)| e.last_new);
        match stale {
            Some((position, entry)) if now.saturating_sub(entry.last_new) >= STALE => {
                self.open.remove(position);
                true
            }
            _ => false,
        }
    }

    /// Keeps the well-formed body of a message, to be offered.
    pub(crate) fn completed(&mut self, id: MessageId, body: Vec<u8>, now: Duration) {
        let parts = wire::parts_of(body.len());
        let content = Content::Whole(body);
        match self.open.iter_mut().find(|e| e.id == id) {
            Some(entry) => {
                entry.content = content;
                entry.wants_receipt = false;
            }
            None => self.open.push(Entry {
                id,
                parts,
                content,
                last_new: now,
                new_parts: 0,
                last_receipt: None,
                wants_receipt: false,
            }),
        }
    }

    pub(crate) fn entry(&self, id: &MessageId) -> Option<&Entry> {
        self.open.iter().find(|e| e.id == *id)
    }

    /// The message was accepted or refused.
    pub(crate) fn finish(&mut self, outcome: StoredOutcome) {
        self.open.retain(|e| e.id != outcome.id);
        self.outcomes.push_back(outcome);
        while self.outcomes.len() > REMEMBER {
            self.outcomes.pop_front();
        }
    }

    /// The final receipt that is owed and has waited longest.
    pub(crate) fn owed(&self) -> Option<StoredOutcome> {
        self.outcomes.iter().find(|o| o.owed).copied()
    }

    /// The final receipt of `id` was made.
    pub(crate) fn made(&mut self, id: &MessageId) {
        if let Some(done) = self.outcomes.iter_mut().find(|o| o.id == *id) {
            done.owed = false;
        }
    }

    /// Takes out one Incomplete receipt that is to be made now: the message
    /// and its bitmap. Call [`Self::showed`] if it was made.
    pub(crate) fn take_incomplete(&mut self) -> Option<(MessageId, Vec<u8>)> {
        let entry = self.open.iter_mut().find(|e| e.wants_receipt)?;
        entry.wants_receipt = false;
        Some((entry.id, entry.bitmap()))
    }

    pub(crate) fn showed(&mut self, id: &MessageId, now: Duration) {
        if let Some(entry) = self.open.iter_mut().find(|e| e.id == *id) {
            entry.new_parts = 0;
            entry.last_receipt = Some(now);
        }
    }

    pub(crate) fn drop_incomplete(&mut self) {
        self.open.iter_mut().for_each(|e| e.wants_receipt = false);
    }
}
