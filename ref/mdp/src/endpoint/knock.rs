//! Surgical serverless direct knocking and opt-in NAT keepalive.
//!
//! When two peers know each other's address (for example from pairing hints,
//! a persisted last address, or an out-of-band exchange) and both sit behind
//! port-preserving home routers with no mutual holder, v1 cold probes stop
//! after 3 packets and never retry. [`KnockPolicy::surgical`] solves that
//! without central servers or wall-clock sync:
//!
//! - Phase 1 (burst): 0 s, 1.5 s, 4 s — connects fast when both sides start together.
//! - Phase 2 (warm-NAT steady): every 15 s from 15 s to 180 s — reliably crosses
//!   staggered starts against typical 30 s router UDP idle timers.
//! - Phase 3 (gentle backoff & clean stop): 210 s, 270 s, 390 s, 630 s, 900 s —
//!   20 packets total over 15 minutes, then stops cleanly.
//!
//! Every knock reuses the single already-sealed `Message1` bytes (spending
//! zero extra sealed counters), or sends a session Path Challenge when a
//! session already exists (e.g. via relay). As soon as validation succeeds,
//! knocking stops immediately. While knocking, if a packet opens from a new
//! source and we are the `lo` side holding a pending initiation, our pending
//! `Message1` is fired right back in <1 RTT.
//!
//! Optional `keepalive` sends one 139-byte bare session acknowledgement after
//! the configured idle interval on an active direct session to keep NAT
//! mappings alive.

use core::time::Duration;

use crate::address::{Address, Packet};
use crate::handshake::{Handshake, SendError};

use super::{CHALLENGE_PACKET, Endpoint, PeerId, Storage};

/// Policy for serverless direct hole-punch knocking and direct-session NAT keepalive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnockPolicy {
    /// Whether surgical knocking automatically starts when `send()` has no
    /// current address and no usable relay.
    pub enabled: bool,
    /// Elapsed times (from knock start) at which each knock fires.
    pub schedule: Vec<Duration>,
    /// Optional idle interval after which one bare session acknowledgement is
    /// sent on an active direct session to keep NAT mappings warm.
    pub keepalive: Option<Duration>,
}

impl Default for KnockPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl KnockPolicy {
    /// Default v1-compatible policy: no extended knocking, no keepalive.
    pub fn disabled() -> Self {
        Self { enabled: false, schedule: Vec::new(), keepalive: None }
    }

    /// Bounded 3-phase surgical knock schedule (20 packets max over 15 minutes)
    /// plus a 20-second direct-session NAT keepalive.
    pub fn surgical() -> Self {
        let secs = |s: u64| Duration::from_secs(s);
        let schedule = vec![
            // Phase 1: fast burst
            Duration::ZERO,
            Duration::from_millis(1500),
            secs(4),
            // Phase 2: warm-NAT steady (every 15 s through 3 min)
            secs(15),
            secs(30),
            secs(45),
            secs(60),
            secs(75),
            secs(90),
            secs(105),
            secs(120),
            secs(135),
            secs(150),
            secs(165),
            secs(180),
            // Phase 3: gentle backoff & clean stop (15 min total)
            secs(210),
            secs(270),
            secs(390),
            secs(630),
            secs(900),
        ];
        Self {
            enabled: true,
            schedule,
            keepalive: Some(Duration::from_secs(20)),
        }
    }

    /// Total window length of this schedule.
    pub(super) fn max_window(&self) -> Duration {
        self.schedule.last().copied().unwrap_or(Duration::ZERO).saturating_add(Duration::from_secs(30))
    }
}

/// Active per-peer knock state. Memory only.
#[derive(Debug, Clone)]
pub(super) struct KnockSession {
    pub(super) started: Duration,
    /// Index of the next schedule entry to fire.
    pub(super) next_idx: usize,
    /// Optional explicit target override. When `None`, knocks all eligible
    /// direct candidates on bearers that are up.
    pub(super) target: Option<Address>,
    /// Cached nonce for Path Challenge knocks when a session already exists.
    challenge_nonce: Option<[u8; 8]>,
}

impl KnockSession {
    fn new(started: Duration, target: Option<Address>) -> Self {
        Self { started, next_idx: 0, target, challenge_nonce: None }
    }

    fn next_at(&self, schedule: &[Duration]) -> Option<Duration> {
        let offset = schedule.get(self.next_idx)?;
        self.started.checked_add(*offset)
    }

    fn nonce(&mut self) -> Option<[u8; 8]> {
        if let Some(n) = self.challenge_nonce {
            return Some(n);
        }
        let mut n = [0u8; 8];
        getrandom::getrandom(&mut n).ok()?;
        self.challenge_nonce = Some(n);
        Some(n)
    }
}

impl<S: Storage> Endpoint<S> {
    /// Sets the serverless direct knocking and NAT keepalive policy.
    pub fn set_knock_policy(&mut self, policy: KnockPolicy) {
        if !policy.enabled {
            for entry in self.pairs.values_mut() {
                entry.knock = None;
            }
        }
        self.knock_policy = policy;
    }

    /// Returns the active knocking policy.
    pub fn knock_policy(&self) -> &KnockPolicy {
        &self.knock_policy
    }

    /// Adds a direct candidate address to `peer` (validated by
    /// [`Address::is_hintable`]) so direct knocking or handshakes can try it.
    pub fn add_candidate(&mut self, peer: PeerId, address: Address) -> bool {
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        if entry.stopped {
            return false;
        }
        entry.addresses.add_direct_candidate(address, &self.options.local)
    }

    /// Starts (or restarts) a surgical direct knock toward `peer` (optionally
    /// adding and targeting `target`). Fires the first knock immediately if
    /// possible.
    pub fn knock(&mut self, peer: PeerId, target: Option<Address>, now: Duration) -> bool {
        self.at(now);
        if self.knock_policy.schedule.is_empty() {
            return false;
        }
        if let Some(addr) = target
            && !self.add_candidate(peer, addr)
        {
            return false;
        }
        let Some(entry) = self.pairs.get_mut(&peer) else { return false };
        if entry.stopped {
            return false;
        }
        entry.knock = Some(KnockSession::new(now, target));
        self.knock_peer(peer, now);
        self.persist(peer);
        self.resync(peer);
        self.pairs.get(&peer).is_some_and(|e| e.knock.is_some())
    }

    /// Stops any active direct knock for `peer`.
    pub fn stop_knock(&mut self, peer: PeerId) {
        if let Some(entry) = self.pairs.get_mut(&peer) {
            entry.knock = None;
        }
    }

    /// Whether a surgical direct knock is currently active for `peer`.
    pub fn is_knocking(&self, peer: PeerId) -> bool {
        self.pairs.get(&peer).is_some_and(|e| e.knock.is_some())
    }

    /// Auto-starts knocking when enabled, no current address, no usable relay,
    /// and the pair has at least one candidate on an up bearer.
    pub(super) fn maybe_auto_knock(&mut self, peer: PeerId, now: Duration) {
        if !self.knock_policy.enabled || self.knock_policy.schedule.is_empty() {
            return;
        }
        let up = self.options.bearers;
        let has_relay = self.relay_route(peer).is_some();
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        if entry.stopped || entry.knock.is_some() || entry.addresses.current().is_some() || has_relay {
            return;
        }
        if entry.addresses.knock_candidates(up).is_empty() {
            return;
        }
        entry.knock = Some(KnockSession::new(now, None));
        self.knock_peer(peer, now);
    }

    /// Fires any due knock step and keepalive for `peer`.
    pub(super) fn knock_peer(&mut self, peer: PeerId, now: Duration) {
        self.maybe_keepalive(peer, now);
        if self.knock_policy.schedule.is_empty() {
            return;
        }
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        if entry.stopped {
            entry.knock = None;
            return;
        }
        // Instant stop once a direct path is validated.
        if entry.addresses.current().is_some() {
            entry.knock = None;
            return;
        }
        let Some(mut knock) = entry.knock.take() else { return };
        let Some(due_at) = knock.next_at(&self.knock_policy.schedule) else {
            // Schedule exhausted; clean stop.
            return;
        };
        if now < due_at {
            entry.knock = Some(knock);
            return;
        }
        // Skip past any missed entries if the loop woke up late, firing only once.
        while let Some(next_offset) = self.knock_policy.schedule.get(knock.next_idx + 1) {
            if now >= knock.started.saturating_add(*next_offset) {
                knock.next_idx += 1;
            } else {
                break;
            }
        }
        let max_window = self.knock_policy.max_window();
        let targets: Vec<Address> = match knock.target {
            Some(addr) if up.carries(&addr) => vec![addr],
            Some(_) => Vec::new(),
            None => entry.addresses.knock_candidates(up),
        };
        let has_session = entry.pair.has_session();
        let mut fired = false;

        if has_session {
            if let Some(nonce) = knock.nonce() {
                for to in targets {
                    let Some(entry) = self.pairs.get_mut(&peer) else { return };
                    let Ok(packet) = entry.pair.send_path(crate::address::TYPE_PATH_CHALLENGE, &nonce, now) else {
                        break;
                    };
                    // Knock path challenges bypass cold-probe exhaustion intentionally
                    // within the bounded knock schedule.
                    if entry.addresses.allowance(&to, CHALLENGE_PACKET, Packet::Challenge, up).is_some() {
                        if let Some(allowance) = entry.addresses.allowance(&to, CHALLENGE_PACKET, Packet::Challenge, up) {
                            self.transmit(peer, packet, to, allowance);
                        }
                    } else {
                        self.transmits.push_back(super::Transmit { packet, to, peer });
                    }
                    fired = true;
                }
            }
        } else {
            // Zero extra sealed counters: keep the single pending initiation alive
            // for the entire knock window and re-emit its exact Message1 bytes.
            if entry.pair.unfinished() == Some(Handshake::PendingInitiation) {
                entry.pair.extend_pending_initiation(now, max_window);
            } else if entry.pair.unfinished().is_none() {
                // Start one initiation if allowed (1 counter for v1, 2 for v2).
                if let Ok(pending) = entry.pair.initiate(now) {
                    let _ = self.release_all(peer, pending);
                    if let Some(entry) = self.pairs.get_mut(&peer) {
                        entry.pair.extend_pending_initiation(now, max_window);
                    }
                }
            }
            if let Some(entry) = self.pairs.get(&peer)
                && let Some(packets) = entry.pair.pending_message1_packets().map(|ps| ps.to_vec())
            {
                for to in targets {
                    for packet in &packets {
                        self.transmits.push_back(super::Transmit { packet: packet.clone(), to, peer });
                        fired = true;
                    }
                }
            }
        }

        // Advance the schedule even if a gate temporarily prevented sealing.
        let _ = fired;
        knock.next_idx += 1;
        if knock.next_idx < self.knock_policy.schedule.len()
            && let Some(entry) = self.pairs.get_mut(&peer)
        {
            entry.knock = Some(knock);
        }
    }

    /// Instant reverse-punch callback: while knocking, if a packet opens from
    /// `source` and we are `lo` with a pending initiation (so spec 02 ignored
    /// `hi`'s Message1), fire our pending `Message1` straight back immediately
    /// instead of waiting for the next scheduled knock tick.
    pub(super) fn maybe_reverse_punch(&mut self, peer: PeerId, source: Address, now: Duration) {
        let Some(entry) = self.pairs.get(&peer) else { return };
        if entry.stopped || entry.knock.is_none() || entry.addresses.current().is_some() {
            return;
        }
        if entry.pair.record().side() != crate::pairing::Side::Lo {
            return;
        }
        if entry.pair.unfinished() != Some(Handshake::PendingInitiation) {
            return;
        }
        let Some(packets) = entry.pair.pending_message1_packets().map(|ps| ps.to_vec()) else {
            return;
        };
        for packet in packets {
            if let Some(allowance) =
                self.pairs.get(&peer).and_then(|e| e.addresses.allowance(&source, packet.len(), Packet::Message1, self.options.bearers))
            {
                self.transmit(peer, packet, source, allowance);
            } else {
                self.transmits.push_back(super::Transmit { packet, to: source, peer });
            }
        }
        let _ = now;
    }

    /// Sends one 139-byte bare session acknowledgement keepalive when a direct
    /// session has been idle for `knock_policy.keepalive`.
    fn maybe_keepalive(&mut self, peer: PeerId, now: Duration) {
        let Some(interval) = self.knock_policy.keepalive else { return };
        let up = self.options.bearers;
        let Some(entry) = self.pairs.get_mut(&peer) else { return };
        if entry.stopped || !entry.pair.has_session() {
            return;
        }
        let Some(current) = entry.addresses.current() else { return };
        if !up.carries(&current) {
            return;
        }
        let Some(last_tx) = entry.last_direct_tx else { return };
        if now.saturating_sub(last_tx) < interval {
            return;
        }
        match entry.pair.send_keepalive(now) {
            Ok(packet) => {
                self.transmit(peer, packet, current, super::Allowance::Current);
            }
            Err(SendError::StoreFirst | SendError::Undelivered | SendError::NoSession) => {}
            Err(_) => {}
        }
    }

    /// Earliest knock or keepalive timer across all peers.
    pub(super) fn knock_timers(&self) -> Vec<Duration> {
        let mut times = Vec::new();
        for entry in self.pairs.values().filter(|e| !e.stopped) {
            if let Some(knock) = &entry.knock
                && let Some(at) = knock.next_at(&self.knock_policy.schedule)
            {
                times.push(at);
            }
            if let Some(interval) = self.knock_policy.keepalive
                && entry.pair.has_session()
                && entry
                    .addresses
                    .current()
                    .is_some_and(|addr| self.options.bearers.carries(&addr))
                && let Some(last_tx) = entry.last_direct_tx
                && let Some(at) = last_tx.checked_add(interval)
            {
                times.push(at);
            }
        }
        times
    }
}
