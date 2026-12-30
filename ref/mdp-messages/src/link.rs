//! What the layer needs from the endpoint below it.

use core::time::Duration;

use mdp::endpoint::{Endpoint, Offer, PeerId, Storage};

/// What the layer reads of one pair before each datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkState {
    /// The identity of the current session, or `None` without one. It must
    /// differ whenever another session has become current.
    pub session: Option<u64>,
    /// The run: datagrams sent in a row in the current session with none
    /// opened in it (spec 02). 0 without a session.
    pub run: u64,
    /// `n`, the next sealed counter (spec 03).
    pub next_counter: u64,
    /// `a`, the largest acknowledgement received (spec 03).
    pub acknowledged: u64,
}

/// "Send these bytes to this peer", and what the sending rules of spec 08
/// depend on. [`Endpoint`] implements it. A driver that must take out
/// packets after every call can implement it on itself instead.
pub trait Link {
    /// Applies what depends only on time. [`crate::Messages::poll`] calls
    /// this once, first.
    fn tick(&mut self, now: Duration);

    /// The state of the pair, or `None` if there is no such pair or it has
    /// stopped. Its messages then wait.
    fn state(&self, peer: PeerId) -> Option<LinkState>;

    /// Offers `content` as application data. Returns whether a datagram was
    /// made for it. If not, it is not kept.
    fn send(&mut self, peer: PeerId, content: &[u8], now: Duration) -> bool;

    /// The pair has no current session and something to send: start a
    /// handshake, and seek the peer, if the specs allow it now. Seals no
    /// application data.
    fn want_session(&mut self, peer: PeerId, now: Duration);

    /// No receipt has come for what was sent in the current session at
    /// `since`. If the peer is silent, seek it (spec 05). Sends no
    /// application data.
    fn expects_answer(&mut self, peer: PeerId, since: Duration, now: Duration);
}

impl<S: Storage> Link for Endpoint<S> {
    fn tick(&mut self, now: Duration) {
        Endpoint::tick(self, now);
    }

    fn state(&self, peer: PeerId) -> Option<LinkState> {
        if self.is_stopped(peer) {
            return None;
        }
        let pair = self.pair(peer)?;
        Some(LinkState {
            session: pair.current_session_id(),
            run: self.run(peer).unwrap_or(0),
            next_counter: pair.next_counter(),
            acknowledged: pair.acknowledged(),
        })
    }

    fn send(&mut self, peer: PeerId, content: &[u8], now: Duration) -> bool {
        matches!(Endpoint::send(self, peer, content, now), Offer::Sent | Offer::SentAndHandshakeStarted)
    }

    fn want_session(&mut self, peer: PeerId, now: Duration) {
        Endpoint::want_session(self, peer, now);
    }

    fn expects_answer(&mut self, peer: PeerId, since: Duration, now: Duration) {
        Endpoint::expects_answer(self, peer, since, now);
    }
}
