//! The handshake and one pair's sessions, spec 02.
//!
//! [`Pair`] is everything one endpoint holds for one peer: the pair record
//! (spec 01), the sealed chains (spec 03), the fields spec 02 persists (the
//! start gate and `r`), and, in memory only, the sessions and the one
//! unfinished handshake. It is the type an endpoint works with; the sealed
//! state and the session halves of [`crate::datagram`] sit inside it.
//!
//! The handshake is Noise `NNpsk0_25519_ChaChaPoly_BLAKE2s`, written out
//! here, each message carried as the content of a sealed datagram.
//!
//! # Storage
//!
//! Nothing here performs I/O. [`Pair::to_bytes`] returns one [`Snapshot`]
//! that holds the pair record, the sealed chains and the persisted handshake
//! fields together, so whatever spec 02 requires "in the same atomic write"
//! is in the same bytes by construction. Sessions, ephemeral keys and Noise
//! state are never in those bytes.
//!
//! The caller writes the snapshot to durable storage and then tells the
//! pair with [`Pair::stored`]. Until a snapshot that contains a change has
//! been presented that way:
//!
//! - a [`PendingPacket`] (a new sealed datagram) is not encrypted;
//! - the content of an [`Opened`] datagram is not parsed, delivered or
//!   acted on;
//! - no new session datagram is encrypted while a datagram has opened and
//!   the state it left is not stored ([`SendError::StoreFirst`]), so every
//!   session datagram carries the `ack` of stored state and none is sent in
//!   response to an open that a restart could undo.
//!
//! # One receive at a time
//!
//! [`Pair::receive`] does, before it returns, everything the specs attach
//! to a datagram having opened: the tag is consumed, `ack` applied, and for
//! a session datagram the pending response promoted, the run restarted, the
//! previous session erased, the session debt counted and an exhausted
//! session discarded (spec 03, plaintext steps 1 to 5). None of that waits
//! for the caller, and none of it can be cancelled or reordered by what the
//! caller does with the [`Opened`] it gets back.
//!
//! The [`Opened`] holds only what the spec makes wait for the write: the
//! content. [`Pair::deliver`] hands application data over, or processes a
//! handshake message, once the state is stored. Dropping it instead
//! discards the content, as a restart between the write and the delivery
//! would.
//!
//! While an [`Opened`] exists the pair accepts no other protocol
//! operation: [`Pair::receive`] returns [`Receipt::Undelivered`] without
//! looking at the packet, [`Pair::send`] and [`Pair::initiate`] return
//! [`SendError::Undelivered`], and [`Pair::acknowledge`] and
//! [`Pair::resend`] return nothing. So the content of one datagram is
//! always processed before anything else is sealed, sent or opened, and
//! before a debt is tested (spec 03, "Acknowledging"). Time still passes:
//! [`Pair::tick`] and [`Pair::discard_sessions`] work as always.
//!
//! [`Pair::needs_store`] says when there is a change to write. The rules for
//! the storage itself are those of [`crate::datagram`]: replace atomically
//! and in order, restore only the latest state and only once, never restore
//! a copy, and drop a snapshot as soon as it is written.
//!
//! # Time
//!
//! Nothing here reads a clock. Every method that depends on time takes
//! `now`: the reading of a monotonic timer of the caller's that keeps
//! counting while the device is suspended, as a [`Duration`] since any fixed
//! origin. The origin may change across a restart. A reading lower than an
//! earlier one is treated as equal to it. An endpoint whose timer stops
//! while suspended must call [`Pair::discard_sessions`] when it resumes.
//!
//! Readings are kept as they are given and subtracted from each other at
//! full resolution, so any origin will do, however large its readings.
//! Only what is stored, the elapsed gate time and the gate wait, is in
//! whole milliseconds and stops at the largest number.
//!
//! While the start gate is closed, elapsed gate time is marked for storing
//! at fixed checkpoints one tenth of the first gate wait apart, counted
//! from the moment the gate closed or the pair was restored. Call
//! [`Pair::tick`] at every reading [`Pair::next_timer`] gives and store the
//! state when [`Pair::needs_store`] says so: that is how elapsed gate time
//! survives a restart. A call between two checkpoints does not move the
//! next one. The first gate wait is at least 10 milliseconds, so a tenth of
//! it is never less than the millisecond in which elapsed time is stored.
//!
//! # The caller's part
//!
//! [`crate::endpoint::Endpoint`] is the caller this module is written
//! for: it does all of the following for every pair it holds, with the
//! address rules of spec 04, and writes to storage itself. What follows is
//! for a caller that drives a [`Pair`] directly.
//!
//! - Whether the peer is believed reachable (spec 04) is passed to
//!   [`Pair::send`].
//! - Retransmission timers are the caller's. [`Pair::resend`] hands back the
//!   stored handshake packet when the caller's timer fires, and counts the
//!   responder's 8 retries.
//! - After every [`Pair::deliver`], and after dropping an [`Opened`], call
//!   [`Pair::acknowledge`] until it returns `None`, and send what it
//!   returns. Called earlier it does no harm: while a datagram has opened
//!   and is not yet delivered, no acknowledgement is sealed or sent,
//!   because the content is processed before the debt is tested (spec 03).
//!
//! # What only this module can do
//!
//! Sessions are created only from a completed handshake, and an `ack` is
//! applied only from a datagram that opened:
//!
//! ```compile_fail
//! let _ = mdp::datagram::SessionSend::new(&[0u8; 32]);
//! ```
//!
//! ```compile_fail
//! fn raise(state: &mut mdp::datagram::SealedState) {
//!     state.apply_ack(7);
//! }
//! ```
//!
//! A sealed chain exists only inside a [`Pair`]. Nothing else can start or
//! restore one, so a handshake type is sealed only by the Initiator and
//! Responder steps, behind the start gate, and an opened handshake message
//! always reaches them:
//!
//! ```compile_fail
//! fn chains(record: &mut mdp::pairing::PairRecord) {
//!     let _ = mdp::datagram::SealedState::from_pair(record);
//! }
//! ```
//!
//! ```compile_fail
//! fn chains(stored: &[u8]) {
//!     let _ = mdp::datagram::SealedState::from_bytes(stored);
//! }
//! ```

use core::fmt;
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ml_kem::{B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, Seed};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::datagram::{
    self, Content, HANDSHAKE_LEN, HANDSHAKE_V2_HALF, HANDSHAKE_V2_LEN, Outgoing, PendingOpen, PendingSeal, Reader,
    Received, SealError, SealedState, SessionOpen, SessionRecv, SessionSend, Snapshot, Tried, W,
};
#[cfg(any(test, feature = "test-vectors"))]
use crate::datagram::MIN_PACKET;
use crate::kdf::{self, HASH2_LEN, KEY_LEN};
use crate::pairing::{MAX_HINTS, MLKEM_CT_LEN, MLKEM_EK_LEN, MLKEM_SEED_LEN, MLKEM_SS_LEN, PairRecord, Side, State, VERSION_V1, VERSION_V2};

/// How long a session or an unfinished handshake may live: 1 hour, counted
/// from when the endpoint computed its secrets.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(3600);
/// How many times a responder sends message 2 again.
pub const RESPONSE_RETRIES: u8 = 8;

const LIFETIME_MS: u64 = 3_600_000;
/// The shortest first gate wait: ten times the millisecond in which elapsed
/// gate time is stored, so that a tenth of the wait, the interval at which
/// spec 02 requires elapsed time to be written, is never less than that.
const MIN_FIRST_WAIT_MS: u64 = 10;
/// Version of the private v1 storage format written by [`Pair::to_bytes`].
const PAIR_FORMAT: u8 = 1;
/// Version of the private v2 storage format written by [`Pair::to_bytes`].
const PAIR_FORMAT_V2: u8 = 2;
const LABEL_PSK: &str = "mdp1 handshake psk";
const LABEL_PSK_V2: &str = "mdp2 handshake psk";
const NOISE_NAME: &[u8] = b"Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
const NOISE_NAME_V2: &[u8] = b"Noise_PQNNpsk0_25519+MLKEM1024_ChaChaPoly_BLAKE2b";
const DH_LEN: usize = 32;
const AEAD_TAG_LEN: usize = 16;

/// A secret that stays in one heap allocation from the moment it is derived
/// until it is erased, so handing it on moves a pointer and leaves no copy.
type Secret = Box<Zeroizing<[u8; KEY_LEN]>>;
type Hash2Secret = Box<Zeroizing<[u8; HASH2_LEN]>>;

fn blank() -> Secret {
    Box::new(Zeroizing::new([0u8; KEY_LEN]))
}

fn blank2() -> Hash2Secret {
    Box::new(Zeroizing::new([0u8; HASH2_LEN]))
}

/// A length of time in whole milliseconds, stopping at the largest number.
///
/// Only for lengths of time: a configured limit, or the interval between
/// two timer readings. A timer reading itself is never converted. It is
/// kept as the [`Duration`] the caller gave and subtracted from another
/// reading first, so a reading beyond the largest number of milliseconds
/// still measures time correctly.
fn to_ms(interval: Duration) -> u64 {
    u64::try_from(interval.as_millis()).unwrap_or(u64::MAX)
}

/// The direction byte of datagrams sent by `side` (spec 03).
fn direction(side: Side) -> u8 {
    match side {
        Side::Lo => 0x00,
        Side::Hi => 0x01,
    }
}

fn other(side: Side) -> Side {
    match side {
        Side::Lo => Side::Hi,
        Side::Hi => Side::Lo,
    }
}

// ---------------------------------------------------------------------
// Noise NNpsk0

/// The nonce Noise gives ChaCha20-Poly1305: 4 zero bytes, then the counter
/// as 8 bytes little-endian. Spec 03's session nonce is big-endian instead.
fn noise_nonce(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    nonce
}

/// The Noise `SymmetricState` with its `CipherState`: the chaining key
/// `ck`, the handshake hash `h` and the cipher key `k`.
///
/// In `NNpsk0` every `EncryptAndHash` follows a `MixKey`, so `k` is always
/// set when it is used and its nonce counter is always 0. Erased on drop.
struct Symmetric {
    ck: Secret,
    h: Secret,
    k: Secret,
}

impl Symmetric {
    /// `InitializeSymmetric(protocol_name)`, then `MixHash(prologue)`. The
    /// name is longer than 32 bytes, so `h` starts as its hash.
    fn start(prologue: &[u8; 2]) -> Self {
        let mut state = Self { ck: blank(), h: blank(), k: blank() };
        **state.h = kdf::hash(NOISE_NAME);
        **state.ck = **state.h;
        state.mix_hash(prologue);
        state
    }

    /// A second state equal to this one. Message 2 is processed on a copy,
    /// so a message that fails leaves the pending initiation as it was.
    fn copy(&self) -> Self {
        let mut state = Self { ck: blank(), h: blank(), k: blank() };
        **state.ck = **self.ck;
        **state.h = **self.h;
        **state.k = **self.k;
        state
    }

    /// `MixHash(data)`: `h = HASH(h || data)`.
    fn mix_hash(&mut self, data: &[u8]) {
        let mut input = Zeroizing::new(Vec::with_capacity(KEY_LEN + data.len()));
        input.extend_from_slice(&self.h[..]);
        input.extend_from_slice(data);
        **self.h = kdf::hash(&input);
    }

    /// `MixKey(ikm)`: `ck, k = HKDF(ck, ikm, 2)`, nonce counter back to 0.
    fn mix_key(&mut self, ikm: &[u8]) {
        let mut ck = blank();
        kdf::noise_hkdf(&self.ck, ikm, &mut [&mut **ck, &mut **self.k]);
        self.ck = ck;
    }

    /// `MixKeyAndHash(ikm)`: `ck, temp_h, k = HKDF(ck, ikm, 3)`, then
    /// `MixHash(temp_h)`.
    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (mut ck, mut temp_h) = (blank(), blank());
        kdf::noise_hkdf(&self.ck, ikm, &mut [&mut **ck, &mut **temp_h, &mut **self.k]);
        self.ck = ck;
        self.mix_hash(&temp_h[..]);
    }

    /// `EncryptAndHash(payload)` with nonce counter 0.
    fn encrypt_and_hash(&mut self, payload: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.k[..]));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&noise_nonce(0)), Payload { msg: payload, aad: &self.h[..] })
            .expect("payload is far below the AEAD limit");
        self.mix_hash(&ciphertext);
        ciphertext
    }

    /// `DecryptAndHash(ciphertext)` with nonce counter 0. `None` if
    /// authentication fails.
    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.k[..]));
        let payload = cipher
            .decrypt(Nonce::from_slice(&noise_nonce(0)), Payload { msg: ciphertext, aad: &self.h[..] })
            .ok()
            .map(Zeroizing::new)?;
        self.mix_hash(ciphertext);
        Some(payload)
    }

    /// `Split()`: the two keys `HKDF(ck, empty, 2)`, in Noise's own order,
    /// before anything names them "send" and "receive".
    fn split(&self) -> SessionSecrets {
        let mut secrets = SessionSecrets { first: blank(), second: blank() };
        kdf::noise_hkdf(&self.ck, b"", &mut [&mut **secrets.first, &mut **secrets.second]);
        secrets
    }
}

/// The two outputs of `Split()`. `first` is `ss[d]` for the initiator's
/// direction `d`; `second` is `ss[1 - d]`, the responder's direction.
struct SessionSecrets {
    first: Secret,
    second: Secret,
}

/// What the end of a handshake leaves: the session secrets and, for tests
/// that compare against another implementation, the handshake hash.
struct Finished {
    secrets: SessionSecrets,
    #[cfg(test)]
    hash: [u8; KEY_LEN],
}

impl Finished {
    fn of(state: &Symmetric) -> Self {
        Self {
            secrets: state.split(),
            #[cfg(test)]
            hash: **state.h,
        }
    }
}

/// Initiator, `-> psk, e`: Noise message 1 for the ephemeral public key
/// `e_public`, and the state to keep for message 2. No Diffie-Hellman
/// operation happens here.
fn write_message1(psk: &[u8; KEY_LEN], prologue: &[u8; 2], e_public: &[u8; DH_LEN]) -> (Symmetric, [u8; HANDSHAKE_LEN]) {
    let mut state = Symmetric::start(prologue);
    state.mix_key_and_hash(psk);
    // In a handshake with a pre-shared key, the `e` token also mixes the
    // public key into the chaining key.
    state.mix_hash(e_public);
    state.mix_key(e_public);
    let tag = state.encrypt_and_hash(&[]);
    let mut message = [0u8; HANDSHAKE_LEN];
    message[..DH_LEN].copy_from_slice(e_public);
    message[DH_LEN..].copy_from_slice(&tag);
    (state, message)
}

/// Responder, `-> psk, e`: processes Noise message 1. Returns the state and
/// the initiator's ephemeral public key, or `None` if the message does not
/// authenticate under `psk` and `prologue` or its payload is not empty.
fn read_message1(psk: &[u8; KEY_LEN], prologue: &[u8; 2], message: &[u8]) -> Option<(Symmetric, [u8; DH_LEN])> {
    if message.len() < DH_LEN + AEAD_TAG_LEN {
        return None;
    }
    let (re, ciphertext) = message.split_at(DH_LEN);
    let re: [u8; DH_LEN] = re.try_into().ok()?;
    let mut state = Symmetric::start(prologue);
    state.mix_key_and_hash(psk);
    state.mix_hash(&re);
    state.mix_key(&re);
    let payload = state.decrypt_and_hash(ciphertext)?;
    payload.is_empty().then_some((state, re))
}

/// Responder, `<- e, ee`: builds Noise message 2 with the ephemeral key `e`
/// and computes the session secrets. `None` if the Diffie-Hellman result is
/// all zero. Consumes the state, which is erased on return.
fn write_message2(mut state: Symmetric, re: &[u8; DH_LEN], e: &StaticSecret) -> Option<([u8; HANDSHAKE_LEN], Finished)> {
    let e_public = PublicKey::from(e);
    state.mix_hash(e_public.as_bytes());
    state.mix_key(e_public.as_bytes());
    // The shared secret is erased when it goes out of scope.
    let shared = e.diffie_hellman(&PublicKey::from(*re));
    if !shared.was_contributory() {
        return None;
    }
    state.mix_key(shared.as_bytes());
    let tag = state.encrypt_and_hash(&[]);
    let mut message = [0u8; HANDSHAKE_LEN];
    message[..DH_LEN].copy_from_slice(e_public.as_bytes());
    message[DH_LEN..].copy_from_slice(&tag);
    Some((message, Finished::of(&state)))
}

/// Initiator, `<- e, ee`: processes Noise message 2 on a copy of `state`.
/// `None`, with `state` untouched, if the Diffie-Hellman result is all
/// zero, the message does not authenticate, or its payload is not empty.
fn read_message2(state: &Symmetric, e: &StaticSecret, message: &[u8]) -> Option<Finished> {
    if message.len() < DH_LEN + AEAD_TAG_LEN {
        return None;
    }
    let (re, ciphertext) = message.split_at(DH_LEN);
    let re: [u8; DH_LEN] = re.try_into().ok()?;
    let mut state = state.copy();
    state.mix_hash(&re);
    state.mix_key(&re);
    let shared = e.diffie_hellman(&PublicKey::from(re));
    if !shared.was_contributory() {
        return None;
    }
    state.mix_key(shared.as_bytes());
    let payload = state.decrypt_and_hash(ciphertext)?;
    payload.is_empty().then(|| Finished::of(&state))
}

// ---------------------------------------------------------------------
// PQNoise v2: Noise_PQNNpsk0_25519+MLKEM1024_ChaChaPoly_BLAKE2b

struct SymmetricV2 {
    ck: Hash2Secret,
    h: Hash2Secret,
    k: Secret,
}

impl SymmetricV2 {
    fn start(prologue: &[u8; 2]) -> Self {
        let mut state = Self { ck: blank2(), h: blank2(), k: blank() };
        // NOISE_NAME_V2 is 49 bytes <= 64, so zero-pad per Noise rev 34 section 5.2.
        state.h[..NOISE_NAME_V2.len()].copy_from_slice(NOISE_NAME_V2);
        **state.ck = **state.h;
        state.mix_hash(prologue);
        state
    }

    fn copy(&self) -> Self {
        let mut state = Self { ck: blank2(), h: blank2(), k: blank() };
        **state.ck = **self.ck;
        **state.h = **self.h;
        **state.k = **self.k;
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut input = Zeroizing::new(Vec::with_capacity(HASH2_LEN + data.len()));
        input.extend_from_slice(&self.h[..]);
        input.extend_from_slice(data);
        **self.h = kdf::hash2(&input);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (mut ck, mut temp_k) = (blank2(), blank2());
        kdf::noise_hkdf2(&self.ck, ikm, &mut [&mut **ck, &mut **temp_k]);
        self.ck = ck;
        self.k.copy_from_slice(&temp_k[..KEY_LEN]);
    }

    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (mut ck, mut temp_h, mut temp_k) = (blank2(), blank2(), blank2());
        kdf::noise_hkdf2(&self.ck, ikm, &mut [&mut **ck, &mut **temp_h, &mut **temp_k]);
        self.ck = ck;
        self.mix_hash(&temp_h[..]);
        self.k.copy_from_slice(&temp_k[..KEY_LEN]);
    }

    fn encrypt_and_hash(&mut self, payload: &[u8]) -> Vec<u8> {
        let ct = datagram::aead_seal_v2(&self.k, &noise_nonce(0), &self.h[..], payload);
        self.mix_hash(&ct);
        ct
    }

    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let pt = datagram::aead_open_v2(&self.k, &noise_nonce(0), &self.h[..], ct)?;
        self.mix_hash(ct);
        Some(pt)
    }

    fn split(&self) -> SessionSecrets {
        let (mut o1, mut o2) = (blank2(), blank2());
        kdf::noise_hkdf2(&self.ck, b"", &mut [&mut **o1, &mut **o2]);
        let mut secrets = SessionSecrets { first: blank(), second: blank() };
        secrets.first.copy_from_slice(&o1[..KEY_LEN]);
        secrets.second.copy_from_slice(&o2[..KEY_LEN]);
        secrets
    }
}

fn write_message1_v2(
    psk: &[u8; KEY_LEN],
    prologue: &[u8; 2],
    e_public: &[u8; DH_LEN],
    ek: &[u8; MLKEM_EK_LEN],
) -> (SymmetricV2, [u8; HANDSHAKE_V2_LEN]) {
    let mut state = SymmetricV2::start(prologue);
    state.mix_key_and_hash(psk);
    state.mix_hash(e_public);
    state.mix_key(e_public);
    state.mix_hash(ek);
    state.mix_key(ek);
    let tag = state.encrypt_and_hash(&[]);
    let mut message = [0u8; HANDSHAKE_V2_LEN];
    message[..DH_LEN].copy_from_slice(e_public);
    message[DH_LEN..DH_LEN + MLKEM_EK_LEN].copy_from_slice(ek);
    message[DH_LEN + MLKEM_EK_LEN..].copy_from_slice(&tag);
    (state, message)
}

fn read_message1_v2(
    psk: &[u8; KEY_LEN],
    prologue: &[u8; 2],
    message: &[u8; HANDSHAKE_V2_LEN],
) -> Option<(SymmetricV2, [u8; DH_LEN], EncapsulationKey<MlKem1024>)> {
    let mut re = [0u8; DH_LEN];
    re.copy_from_slice(&message[..DH_LEN]);
    if !crate::pairing::is_canonical(&re) {
        return None;
    }
    let ek_bytes = &message[DH_LEN..DH_LEN + MLKEM_EK_LEN];
    let ek_key = ek_bytes.try_into().ok()?;
    let ek = EncapsulationKey::<MlKem1024>::new(&ek_key).ok()?;
    let tag = &message[DH_LEN + MLKEM_EK_LEN..];

    let mut state = SymmetricV2::start(prologue);
    state.mix_key_and_hash(psk);
    state.mix_hash(&re);
    state.mix_key(&re);
    state.mix_hash(ek_bytes);
    state.mix_key(ek_bytes);
    let payload = state.decrypt_and_hash(tag)?;
    payload.is_empty().then_some((state, re, ek))
}

fn write_message2_v2(
    mut state: SymmetricV2,
    re: &[u8; DH_LEN],
    ek: &EncapsulationKey<MlKem1024>,
    e_r: &StaticSecret,
    encaps_m: &[u8; MLKEM_SS_LEN],
) -> Option<([u8; HANDSHAKE_V2_LEN], Finished)> {
    let e_pub = PublicKey::from(e_r);
    state.mix_hash(e_pub.as_bytes());
    state.mix_key(e_pub.as_bytes());
    let ss_cl = e_r.diffie_hellman(&PublicKey::from(*re));
    if !ss_cl.was_contributory() {
        return None;
    }
    state.mix_key(ss_cl.as_bytes());
    let m_arr: B32 = encaps_m.as_slice().try_into().expect("32-byte encaps randomness");
    let (ct, ss_pq) = ek.encapsulate_deterministic(&m_arr);
    let ss_pq = Zeroizing::new(ss_pq);
    let ct_slice = ct.as_slice();
    state.mix_hash(ct_slice);
    state.mix_key(ct_slice);
    state.mix_key(ss_pq.as_slice());
    let tag = state.encrypt_and_hash(&[]);
    let mut message = [0u8; HANDSHAKE_V2_LEN];
    message[..DH_LEN].copy_from_slice(e_pub.as_bytes());
    message[DH_LEN..DH_LEN + MLKEM_CT_LEN].copy_from_slice(ct_slice);
    message[DH_LEN + MLKEM_CT_LEN..].copy_from_slice(&tag);
    Some((
        message,
        Finished {
            secrets: state.split(),
            #[cfg(test)]
            hash: {
                let mut h = [0u8; KEY_LEN];
                h.copy_from_slice(&state.h[..KEY_LEN]);
                h
            },
        },
    ))
}

/// Runs `Noise_PQNNpsk0_25519+MLKEM1024_ChaChaPoly_BLAKE2b` deterministically
/// and returns `(msg1, msg2, k_first, k_second)` for known-answer vector tests.
#[cfg(any(test, feature = "test-vectors"))]
pub fn handshake_v2_for_tests(
    ps: [u8; KEY_LEN],
    prologue: [u8; 2],
    e_i: [u8; KEY_LEN],
    kem_seed_i: [u8; MLKEM_SEED_LEN],
    e_r: [u8; KEY_LEN],
    encaps_m_r: [u8; MLKEM_SS_LEN],
) -> ([u8; HANDSHAKE_V2_LEN], [u8; HANDSHAKE_V2_LEN], [u8; KEY_LEN], [u8; KEY_LEN]) {
    let mut psk = blank();
    kdf::kdf2(&ps, LABEL_PSK_V2, b"", &mut **psk);
    let e_i_s = StaticSecret::from(e_i);
    let e_i_pub = *PublicKey::from(&e_i_s).as_bytes();
    let seed_arr: Seed = kem_seed_i.as_slice().try_into().expect("64-byte seed");
    let dk_i = DecapsulationKey::<MlKem1024>::from_seed(seed_arr);
    let ek_i: [u8; MLKEM_EK_LEN] = dk_i.encapsulation_key().to_bytes()[..].try_into().expect("1568-byte ek");

    let (init_state, msg1) = write_message1_v2(&psk, &prologue, &e_i_pub, &ek_i);
    let (resp_state, re, ek) = read_message1_v2(&psk, &prologue, &msg1).expect("msg1 opens");
    let e_r_s = StaticSecret::from(e_r);
    let (msg2, resp_done) = write_message2_v2(resp_state, &re, &ek, &e_r_s, &encaps_m_r).expect("msg2 writes");
    let init_done = read_message2_v2(&init_state, &e_i_s, &dk_i, &msg2).expect("msg2 opens");
    assert_eq!(*init_done.secrets.first, *resp_done.secrets.first);
    assert_eq!(*init_done.secrets.second, *resp_done.secrets.second);
    (msg1, msg2, **init_done.secrets.first, **init_done.secrets.second)
}

fn read_message2_v2(
    state: &SymmetricV2,
    e_i: &StaticSecret,
    dk_i: &DecapsulationKey<MlKem1024>,
    message: &[u8; HANDSHAKE_V2_LEN],
) -> Option<Finished> {
    let mut re = [0u8; DH_LEN];
    re.copy_from_slice(&message[..DH_LEN]);
    if !crate::pairing::is_canonical(&re) {
        return None;
    }
    let ct_slice = &message[DH_LEN..DH_LEN + MLKEM_CT_LEN];
    let ct: Ciphertext<MlKem1024> = ct_slice.try_into().ok()?;
    let tag = &message[DH_LEN + MLKEM_CT_LEN..];

    let mut state = state.copy();
    state.mix_hash(&re);
    state.mix_key(&re);
    let ss_cl = e_i.diffie_hellman(&PublicKey::from(re));
    if !ss_cl.was_contributory() {
        return None;
    }
    state.mix_key(ss_cl.as_bytes());
    state.mix_hash(ct_slice);
    state.mix_key(ct_slice);
    let ss_pq = Zeroizing::new(dk_i.decapsulate(&ct));
    state.mix_key(ss_pq.as_slice());
    let payload = state.decrypt_and_hash(tag)?;
    payload.is_empty().then(|| Finished {
        secrets: state.split(),
        #[cfg(test)]
        hash: {
            let mut h = [0u8; KEY_LEN];
            h.copy_from_slice(&state.h[..KEY_LEN]);
            h
        },
    })
}

enum NoiseState {
    V1(Symmetric),
    V2(SymmetricV2),
}

/// One received fragment of a v2 2-packet handshake message (memory only).
struct PendingFrag {
    base: u64,
    part: u8,
    data: Box<[u8; HANDSHAKE_V2_HALF]>,
}

// ---------------------------------------------------------------------
// Sessions and the unfinished handshake. Memory only.

/// One session: both directions, its age, and the two counts spec 02 and
/// spec 03 keep for a current session.
struct Session {
    /// A number unique within this [`Pair`], so a slot can be recognized
    /// after the slots have changed.
    id: u64,
    send: SessionSend,
    recv: SessionRecv,
    /// The timer reading when the endpoint computed the secrets.
    born: Duration,
    /// Datagrams sent in a row with none opened in this session.
    run: u64,
    /// When the first datagram of the run was sent.
    run_began: Duration,
    /// An answer the application waits for stayed away in this run.
    unanswered: bool,
    /// The session debt of spec 03.
    debt: u64,
    /// Set at initiator completion: a session datagram must be sent at once.
    owes_first: bool,
}

/// A pending initiation: the ephemeral key(s), the Noise state after message
/// 1, and the sealed packet(s) once released.
struct Initiation {
    id: u64,
    e: Box<StaticSecret>,
    kem_dk: Option<Box<DecapsulationKey<MlKem1024>>>,
    noise: NoiseState,
    /// The timer reading when message 1 was sealed.
    started: Duration,
    /// Optional hard deadline for extending this initiation during surgical
    /// direct knocking (capped at `started + SESSION_LIFETIME`).
    keep_alive_until: Option<Duration>,
    packets: Vec<Vec<u8>>,
    /// Whether the endpoint had no current session when it started this
    /// initiation (spec 04, "What current means").
    without_session: bool,
}

impl Initiation {
    fn effective_timeout(&self, default: Duration) -> Duration {
        match self.keep_alive_until {
            Some(until) => until.saturating_sub(self.started).max(default),
            None => default,
        }
    }
}

/// A pending response: the session not yet promoted, the sealed message 2
/// packet(s) once released, and how often it has been sent again.
struct Response {
    session: Session,
    packets: Vec<Vec<u8>>,
    retries: u8,
}

enum Unfinished {
    Initiation(Box<Initiation>),
    Response(Box<Response>),
}

/// Which unfinished handshake an endpoint holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handshake {
    /// Message 1 has been sealed and no valid message 2 has arrived.
    PendingInitiation,
    /// Message 2 has been sealed and no datagram of its session has opened.
    PendingResponse,
}

/// The persisted state of the start gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateState {
    /// An initiation may start whenever the other rules allow.
    Open,
    /// An initiation is under way.
    Pending,
    /// An initiation may start only once the elapsed time has reached the
    /// gate wait.
    Closed,
}

/// The two local time limits of the start gate. Fixed when the pair is
/// created and stored with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    timeout_ms: u64,
    first_wait_ms: u64,
}

impl Config {
    /// `initiation_timeout` is how long an initiation stays pending; it
    /// must be at least 1 millisecond and at most 1 hour. `first_gate_wait`
    /// must be at least as long as the timeout and at least 10
    /// milliseconds. Both are taken in whole milliseconds. Returns `None`
    /// otherwise.
    ///
    /// The 10 milliseconds are there because elapsed gate time is stored in
    /// whole milliseconds and spec 02 has it written at least once per
    /// tenth of the first gate wait: with a shorter wait that tenth would
    /// be less than a millisecond.
    pub fn new(initiation_timeout: Duration, first_gate_wait: Duration) -> Option<Self> {
        let config = Self { timeout_ms: to_ms(initiation_timeout), first_wait_ms: to_ms(first_gate_wait) };
        config.valid().then_some(config)
    }

    fn valid(&self) -> bool {
        (1..=LIFETIME_MS).contains(&self.timeout_ms)
            && self.first_wait_ms >= self.timeout_ms
            && self.first_wait_ms >= MIN_FIRST_WAIT_MS
    }

    /// How long an initiation stays pending.
    pub fn initiation_timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }

    /// The gate wait of a pair whose attempts have not been failing.
    pub fn first_gate_wait(&self) -> Duration {
        Duration::from_millis(self.first_wait_ms)
    }
}

/// How many times `first` must be doubled to give `wait`, the doubling
/// stopping at the largest number there is; `None` if no number of
/// doublings gives it. Counted by doubling, never by shifting, so no stored
/// number can make it wrap. `first` must not be zero: [`Config::valid`]
/// is checked before this is called.
fn doublings(first: u64, wait: u64) -> Option<u64> {
    let (mut w, mut count) = (first, 0u64);
    while w < wait {
        w = w.saturating_mul(2);
        count += 1;
    }
    (w == wait).then_some(count)
}

// ---------------------------------------------------------------------
// What the pair hands out

/// What a [`PendingPacket`] is, so that releasing it can keep the bytes of
/// a handshake message for sending again.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Plain,
    Message1(u64),
    Message2(u64),
}

enum PendingSeals {
    One(PendingSeal),
    Two([PendingSeal; 2]),
}

/// A new sealed datagram (or 2-fragment v2 handshake message) that has its
/// counter(s) and is not yet encrypted.
///
/// [`Pair::release`] (or [`Pair::release_all`]) encrypts it once a snapshot
/// taken after it was sealed has been presented to [`Pair::stored`].
/// Dropping it erases the key(s) and plaintext; the counter(s) stay used.
#[must_use = "store a snapshot of the pair, call `stored`, then `release` this"]
pub struct PendingPacket {
    seals: PendingSeals,
    role: Role,
}

impl fmt::Debug for PendingPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.role {
            Role::Plain => "PendingPacket(datagram)",
            Role::Message1(_) => "PendingPacket(message 1)",
            Role::Message2(_) => "PendingPacket(message 2)",
        })
    }
}

/// Held by every [`Opened`]: a datagram that has opened and whose content
/// has been neither delivered nor dropped. While one exists its pair
/// accepts no other protocol operation. Spec 03 processes the content of a
/// datagram before it tests a debt, and the content may be a message 1
/// whose answer needs the last counter, or a message 2 that changes which
/// session the next datagram is sent in. Dropping it, with the [`Opened`]
/// it belongs to, takes it out of the count.
struct Undelivered(Arc<AtomicU64>);

impl Undelivered {
    fn new(count: &Arc<AtomicU64>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(count))
    }
}

impl Drop for Undelivered {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

enum OpenedInner {
    Sealed(PendingOpen),
    /// The unparsed plaintext of a session datagram, and the change to the
    /// stored state that a snapshot must contain before it is parsed: the
    /// last one a receive made, which is this datagram's own if it raised
    /// `a`.
    Session { opened: SessionOpen, instance: u64, generation: u64, newest_in_current: bool, in_current: bool },
}

/// What spec 04 needs to know about a datagram that has opened, before its
/// content is acted on ("Order of processing"). None of it is content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OpenInfo {
    /// A sealed datagram, as opposed to a session datagram.
    pub(crate) sealed: bool,
    /// Malformed in spec 03's sense.
    pub(crate) malformed: bool,
    /// A sealed datagram of type `0x04` or `0x05`.
    pub(crate) sealed_path: bool,
    /// A sealed datagram that carries a handshake message 1.
    pub(crate) message1: bool,
    /// A sealed datagram that carries a handshake message 2.
    pub(crate) message2: bool,
    /// A well-formed session datagram of the session that is current now
    /// that it has opened, at the highest counter opened in that session
    /// so far.
    pub(crate) newest_in_current: bool,
    /// For a session datagram: whether it opened in the session that is
    /// current now, and the session counter it opened at (spec 05,
    /// "Accepting a Register").
    pub(crate) session: Option<(bool, u64)>,
}

/// The content of a datagram from the peer that has opened, not yet parsed.
///
/// Everything else about the datagram is already done: its tag is consumed,
/// its `ack` applied, and the session bookkeeping of spec 02 and spec 03
/// carried out. [`Pair::deliver`] parses the content and acts on it once a
/// snapshot taken after the datagram opened has been presented to
/// [`Pair::stored`]. Dropping this erases the plaintext and nothing else:
/// the datagram stays consumed and the bookkeeping stays done.
///
/// While it exists the pair accepts no other protocol operation: see the
/// module documentation.
#[must_use = "store a snapshot of the pair, call `stored`, then `deliver` this"]
pub struct Opened {
    inner: OpenedInner,
    undelivered: Undelivered,
}

impl Opened {
    /// The facts spec 04 needs about this datagram. See [`OpenInfo`].
    pub(crate) fn info(&self) -> OpenInfo {
        match &self.inner {
            OpenedInner::Sealed(pending) => OpenInfo {
                sealed: true,
                malformed: pending.malformed(),
                sealed_path: pending.is_sealed_path(),
                message1: pending.is_message1(),
                message2: pending.is_message2(),
                newest_in_current: false,
                session: None,
            },
            OpenedInner::Session { opened, newest_in_current, in_current, .. } => OpenInfo {
                sealed: false,
                malformed: opened.malformed(),
                sealed_path: false,
                message1: false,
                message2: false,
                newest_in_current: *newest_in_current,
                session: Some((*in_current, opened.counter())),
            },
        }
    }
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.inner {
            OpenedInner::Sealed(..) => "Opened(sealed datagram)",
            OpenedInner::Session { .. } => "Opened(session datagram)",
        })
    }
}

/// What became of a packet offered to [`Pair::receive`].
#[derive(Debug)]
pub enum Receipt {
    /// No entry matched, the packet failed to open, or its length was out
    /// of range. Nothing changed and nothing is to be sent.
    Dropped,
    /// The packet opened. Its tag is consumed and everything that follows
    /// from its having opened is done; its content waits in the [`Opened`].
    Opened(Opened),
    /// An earlier [`Opened`] has been neither delivered nor dropped. The
    /// packet was not looked at and nothing changed: offer it again
    /// afterwards.
    Undelivered,
}

/// Where a packet opened in a trial ([`Pair::trial`]): the sealed chain or
/// the session with this identity, with the plaintext already verified.
pub(crate) enum Trial {
    Sealed(Tried),
    Session(u64, Tried),
}

/// What acting on an opened datagram produced.
pub enum Delivered {
    /// Nothing for the caller: a bare acknowledgement, a malformed or
    /// ignored datagram, or a handshake message that caused no reply.
    Nothing,
    /// Application data. Erased when dropped.
    Data(Zeroizing<Vec<u8>>),
    /// The datagram was a message 1 and this endpoint answered it. Store
    /// the pair, release the packet and send it.
    Reply(PendingPacket),
    /// The datagram was the message 2 that completes this endpoint's
    /// initiation. The new session is current, and a session datagram must
    /// be sent at once: [`Pair::send`] if there is data, otherwise
    /// [`Pair::acknowledge`].
    Completed,
    /// A path challenge (type `0x04`) or a path response (type `0x05`) that
    /// arrived in a session datagram, for spec 04 (spec 03, plaintext step
    /// 5). The content is as the datagram carried it, of any length: spec
    /// 04 applies its own length rules. In a sealed datagram these types
    /// are ignored and give [`Delivered::Nothing`].
    Path {
        /// The plaintext type, `0x04` or `0x05`.
        typ: u8,
        /// The content. Erased when dropped.
        content: Zeroizing<Vec<u8>>,
    },
    /// An introduction message (types `0x10` to `0x13`) that arrived in a
    /// sealed datagram, for spec 07 (spec 03, plaintext step 5). The
    /// content is as the datagram carried it, of any length: spec 07
    /// applies its own length rules. In a session datagram these types are
    /// ignored and give [`Delivered::Nothing`].
    Introduction {
        /// The plaintext type, `0x10` to `0x13`.
        typ: u8,
        /// The content. Erased when dropped.
        content: Zeroizing<Vec<u8>>,
    },
    /// A message of spec 05 (types `0x06` to `0x0B`) that arrived in a
    /// session datagram. The content is as the datagram carried it, of any
    /// length: spec 05 applies its own length rules. In a sealed datagram
    /// these types are ignored and give [`Delivered::Nothing`].
    Rendezvous {
        /// The plaintext type, `0x06` to `0x0B`.
        typ: u8,
        /// The content. Erased when dropped.
        content: Zeroizing<Vec<u8>>,
    },
}

/// Prints the kind and the length of application data, never the data.
impl fmt::Debug for Delivered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Delivered::Nothing => f.write_str("Nothing"),
            Delivered::Data(d) => write!(f, "Data({} bytes)", d.len()),
            Delivered::Reply(_) => f.write_str("Reply"),
            Delivered::Completed => f.write_str("Completed"),
            Delivered::Path { typ, content } => write!(f, "Path(type {typ:#04x}, {} bytes)", content.len()),
            Delivered::Introduction { typ, content } => {
                write!(f, "Introduction(type {typ:#04x}, {} bytes)", content.len())
            }
            Delivered::Rendezvous { typ, content } => {
                write!(f, "Rendezvous(type {typ:#04x}, {} bytes)", content.len())
            }
        }
    }
}

/// What [`Pair::send`] did with application data.
#[derive(Debug)]
pub enum Sent {
    /// Sent in the current session. The packet is ready.
    Session(Vec<u8>),
    /// Sealed as a datagram of the sealed chain: there is no current
    /// session and no handshake was started.
    Sealed(PendingPacket),
    /// There is no current session, the peer is believed reachable and the
    /// start gate allowed it, so an initiation was started. This is message
    /// 1. **The data was not sent**: offer it again.
    Initiation(PendingPacket),
}

/// A bare acknowledgement this endpoint must send, from
/// [`Pair::acknowledge`].
#[derive(Debug)]
pub enum Acknowledgement {
    /// In the current session. The packet is ready.
    Session(Vec<u8>),
    /// In the sealed chain. Store the pair, then release it.
    Sealed(PendingPacket),
}

/// Why nothing was sealed or started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// An initiation needs the unfinished-handshake slot to be empty.
    UnfinishedHandshake,
    /// The start gate does not allow an initiation now.
    GateClosed,
    /// The datagram could not be sealed.
    Seal(SealError),
    /// The operating system's random generator failed.
    Random,
    /// A datagram has opened and its [`Opened`] has been neither delivered
    /// nor dropped. Nothing was sealed, sent or started.
    Undelivered,
    /// A datagram has opened and the state it left is not stored, so no new
    /// session datagram is encrypted. No counter was allocated and the run
    /// and the debt are as they were. Store the pair
    /// ([`Pair::to_bytes`], [`Pair::stored`]) and call again.
    StoreFirst,
    /// A path challenge or a path response travels in the current session
    /// only, and there is none.
    NoSession,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::UnfinishedHandshake => f.write_str("a handshake with this peer is unfinished"),
            SendError::GateClosed => f.write_str("the start gate is closed"),
            SendError::Seal(e) => write!(f, "{e}"),
            SendError::Random => f.write_str("random generator failed"),
            SendError::Undelivered => f.write_str("an opened datagram is not yet delivered"),
            SendError::StoreFirst => f.write_str("store the pair first: an opened datagram is not yet stored"),
            SendError::NoSession => f.write_str("there is no current session"),
        }
    }
}

impl std::error::Error for SendError {}

impl From<SealError> for SendError {
    fn from(e: SealError) -> Self {
        SendError::Seal(e)
    }
}

// ---------------------------------------------------------------------
// The pair

/// Everything one endpoint holds for one peer. See the module
/// documentation for how storage and time are supplied.
pub struct Pair {
    record: PairRecord,
    sealed: SealedState,
    config: Config,

    // Persisted handshake fields, written by `to_bytes` beside the chains.
    /// The start gate's state.
    gate: GateState,
    /// The initiation marker `m`: the sealed counter of the last message 1.
    marker: Option<u64>,
    /// The gate wait.
    wait_ms: u64,
    /// The elapsed part of the gate wait. Accrues only while closed.
    elapsed_ms: u64,
    /// `r`: the highest sealed counter of a message 1 this endpoint answered.
    answered: Option<u64>,

    // Memory only.
    current: Option<Session>,
    previous: Option<Session>,
    unfinished: Option<Unfinished>,
    /// Incomplete v2 handshake message 1 fragment awaiting its partner.
    pending_msg1: Option<PendingFrag>,
    /// Incomplete v2 handshake message 2 fragment awaiting its partner.
    pending_msg2: Option<PendingFrag>,
    next_id: u64,
    /// The latest timer reading seen, as it was given.
    clock: Duration,
    /// The timer reading up to which `elapsed_ms` has been counted.
    elapsed_from: Duration,
    /// The value of `elapsed_ms` when a write of it was last asked for.
    elapsed_noted_ms: u64,
    /// The newest change a presented snapshot contained, if any was presented.
    stored_generation: Option<u64>,
    /// The last change to the stored state that a receive made: an open in
    /// the sealed chain, or a session datagram that raised `a`.
    received_generation: u64,
    /// How many datagrams have opened and are neither delivered nor
    /// dropped: 0 or 1. Shared with the [`Undelivered`] each of them holds.
    undelivered: Arc<AtomicU64>,
    /// Set when the run rule discards the current session, until
    /// [`Pair::take_run_discard`] reads it.
    run_discarded: bool,
    /// Set when an initiation that started with no current session ends by
    /// its timeout, until [`Pair::take_initiation_lapse`] reads it.
    initiation_lapsed: bool,
    #[cfg(any(test, feature = "test-vectors"))]
    next_ephemeral: Option<Secret>,
    #[cfg(any(test, feature = "test-vectors"))]
    next_kem_seed: Option<Box<Zeroizing<[u8; MLKEM_SEED_LEN]>>>,
    #[cfg(any(test, feature = "test-vectors"))]
    next_encaps_m: Option<Box<Zeroizing<[u8; MLKEM_SS_LEN]>>>,
}

impl Pair {
    /// Starts the pair state of a freshly paired record, taking the record
    /// and its chain roots. Returns `None` if the roots were already taken,
    /// or if the record is already confirmed.
    ///
    /// A record is confirmed by a datagram that opened, and nothing has
    /// opened in chains that have not started: a confirmed record that
    /// still has its roots is not one this crate produces, and the state
    /// made from it would be refused by [`Self::from_bytes`].
    ///
    /// A new pair has an open gate, no marker, the first gate wait and zero
    /// elapsed time, and no `r`. Store it before use.
    pub fn new(mut record: PairRecord, config: Config) -> Option<Self> {
        if record.state() != State::Unconfirmed {
            return None;
        }
        let sealed = SealedState::from_pair(&mut record)?;
        Some(Self::assemble(record, sealed, config, GateState::Open, None, config.first_wait_ms, 0, None, Duration::ZERO))
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        record: PairRecord,
        sealed: SealedState,
        config: Config,
        gate: GateState,
        marker: Option<u64>,
        wait_ms: u64,
        elapsed_ms: u64,
        answered: Option<u64>,
        now: Duration,
    ) -> Self {
        Self {
            record,
            sealed,
            config,
            gate,
            marker,
            wait_ms,
            elapsed_ms,
            answered,
            current: None,
            previous: None,
            unfinished: None,
            pending_msg1: None,
            pending_msg2: None,
            next_id: 1,
            clock: now,
            elapsed_from: now,
            elapsed_noted_ms: elapsed_ms,
            stored_generation: None,
            received_generation: 0,
            undelivered: Arc::new(AtomicU64::new(0)),
            run_discarded: false,
            initiation_lapsed: false,
            #[cfg(any(test, feature = "test-vectors"))]
            next_ephemeral: None,
            #[cfg(any(test, feature = "test-vectors"))]
            next_kem_seed: None,
            #[cfg(any(test, feature = "test-vectors"))]
            next_encaps_m: None,
        }
    }

    // ----- storage

    /// The pair as bytes, for durable storage: the pair record, the sealed
    /// chains, the start gate (marker, state, wait, elapsed) and `r`, with
    /// a hash of everything at the end. The format is private to this
    /// implementation and is not part of the protocol.
    ///
    /// No session, ephemeral key, Noise state or stored handshake packet is
    /// in the bytes. Present the snapshot to [`Self::stored`] once it is
    /// written.
    pub fn to_bytes(&self) -> Snapshot {
        let inner = self.sealed.to_bytes();
        let hints = self.record.peer_hints();
        let version = self.record.version();
        let fmt = if version == VERSION_V1 { PAIR_FORMAT } else { PAIR_FORMAT_V2 };
        let sum_len = if version == VERSION_V1 { KEY_LEN } else { HASH2_LEN };
        let capacity = 6 + hints.len() + KEY_LEN + 16 + 1 + 9 + 16 + 9 + inner.len() + sum_len;
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        out.push(fmt);
        out.push(direction(self.record.side()));
        out.push(version);
        out.push(u8::from(self.record.state() == State::Confirmed));
        out.push(self.record.peer_caps_as_received());
        out.push(hints.len() as u8);
        out.extend_from_slice(hints);
        out.extend_from_slice(self.record.pair_secret());
        out.extend_from_slice(&self.config.timeout_ms.to_be_bytes());
        out.extend_from_slice(&self.config.first_wait_ms.to_be_bytes());
        out.push(match self.gate {
            GateState::Open => 0,
            GateState::Pending => 1,
            GateState::Closed => 2,
        });
        for counter in [self.marker, self.answered] {
            out.push(u8::from(counter.is_some()));
            out.extend_from_slice(&counter.unwrap_or(0).to_be_bytes());
        }
        out.extend_from_slice(&self.wait_ms.to_be_bytes());
        out.extend_from_slice(&self.elapsed_ms.to_be_bytes());
        out.extend_from_slice(&inner);
        if version == VERSION_V1 {
            let checksum = kdf::hash(&out);
            out.extend_from_slice(&checksum);
        } else {
            let checksum = kdf::hash2(&out);
            out.extend_from_slice(&checksum);
        }
        debug_assert_eq!(out.len(), capacity);
        Snapshot::wrap(out, &inner)
    }

    /// Restores a pair written by [`Self::to_bytes`], at a restart. `now`
    /// is the timer reading at the restart. Returns `None` if the bytes are
    /// not a complete state this module can produce, which the caller must
    /// treat as a partly written record and stop using the pair.
    ///
    /// The restored pair holds no session and no unfinished handshake. A
    /// gate found *pending* becomes *closed*, as spec 02 requires, and the
    /// `a > m` rule is applied at once; elapsed gate time continues from
    /// the value in the bytes.
    ///
    /// Restore only the latest stored state, once, with no other [`Pair`]
    /// of the same record alive.
    pub fn from_bytes(bytes: &[u8], now: Duration) -> Option<Self> {
        let fmt = *bytes.first()?;
        let (expected_version, body) = match fmt {
            PAIR_FORMAT => {
                let body_len = bytes.len().checked_sub(KEY_LEN)?;
                let (body, checksum) = bytes.split_at(body_len);
                if kdf::hash(body)[..] != *checksum {
                    return None;
                }
                (VERSION_V1, body)
            }
            PAIR_FORMAT_V2 => {
                let body_len = bytes.len().checked_sub(HASH2_LEN)?;
                let (body, checksum) = bytes.split_at(body_len);
                if kdf::hash2(body)[..] != *checksum {
                    return None;
                }
                (VERSION_V2, body)
            }
            _ => return None,
        };
        let mut r = Reader(body);
        let mut byte = || Some(r.take(1)?[0]);
        let _ = byte()?;
        let side = match byte()? {
            0x00 => Side::Lo,
            0x01 => Side::Hi,
            _ => return None,
        };
        let version = byte()?;
        let state = match byte()? {
            0 => State::Unconfirmed,
            1 => State::Confirmed,
            _ => return None,
        };
        let caps_peer = byte()?;
        let hints_len = usize::from(byte()?);
        if version != expected_version || hints_len > MAX_HINTS {
            return None;
        }
        let hints_peer = r.take(hints_len)?.to_vec();
        let mut ps = Zeroizing::new([0u8; KEY_LEN]);
        ps.copy_from_slice(r.take(KEY_LEN)?);
        let config = Config { timeout_ms: r.u64()?, first_wait_ms: r.u64()? };
        let gate = match r.take(1)?[0] {
            0 => GateState::Open,
            1 => GateState::Pending,
            2 => GateState::Closed,
            _ => return None,
        };
        let mut optional_counter = || {
            let present = r.take(1)?[0];
            let value = r.u64()?;
            match (present, value) {
                (0, 0) => Some(None),
                (1, v) => Some(Some(v)),
                _ => None,
            }
        };
        let marker = optional_counter()?;
        let answered = optional_counter()?;
        let (wait_ms, elapsed_ms) = (r.u64()?, r.u64()?);
        // Everything left is the sealed state, which checks itself.
        let sealed = SealedState::from_bytes(r.0)?;
        if sealed.version() != version {
            return None;
        }

        let (n, a, h) = (sealed.next_counter(), sealed.acknowledged(), u64::from(sealed.ack_value()));
        // The limits come first: they make the first wait at least 10, and
        // the count of doublings needs a first wait that is not zero.
        if !config.valid() {
            return None;
        }
        // The gate wait is the first wait doubled this many times.
        let doubled = doublings(config.first_wait_ms, wait_ms)?;
        // How many of the peer's sealed counters this endpoint can no longer
        // accept, because they opened or their entries were erased; and the
        // sealed debt. The sealed state has checked itself, so neither is
        // more than `h`.
        let (consumed, debt) = (sealed.consumed(), u64::from(sealed.debt()));
        // Every state this module can produce satisfies all of these. They
        // are conditions on the stored numbers, not a reconstruction of
        // how the state came about. Each line may rely on the ones above
        // it, and none can wrap: the only subtraction, `n - m`, comes after
        // `m < n`.
        let consistent =
            // A marker is a counter this endpoint has used.
            marker.is_none_or(|m| m < n)
            // Without a marker the gate has never left its first state.
            && (marker.is_some() || (gate == GateState::Open && wait_ms == config.first_wait_ms))
            // Elapsed time accrues only while closed, and a closed gate
            // opens at once when `a` is above the marker.
            //
            // An open gate with a marker that `a` has not passed is a state
            // this module produces: completion sets the gate to open
            // whatever `a` is (spec 02, "Start gate"), and a message 2
            // whose `ack` is not above the marker, which only a faulty peer
            // seals, completes like any other. The wait is then whatever it
            // was, doubled or not, until `a` passes the marker. What every
            // path to an open gate with a marker has in common is that a
            // datagram of the peer's has opened: message 2 itself, or the
            // one whose `ack` took `a` above the marker.
            && match gate {
                GateState::Open => elapsed_ms == 0 && (marker.is_none() || h > 0),
                GateState::Pending => marker.is_some() && elapsed_ms == 0,
                GateState::Closed => marker.is_some_and(|m| a <= m),
            }
            // `a` above the marker returns the wait to its first value.
            && marker.is_none_or(|m| a <= m || wait_ms == config.first_wait_ms)
            // `r` is a counter of the peer's that opened here and was
            // answered with a sealed message 2.
            && answered.is_none_or(|c| {
                let min_n = if version == VERSION_V1 { 1 } else { 2 };
                c < h && !sealed.holds_entry(c) && n >= min_n
            })
            // The record is confirmed exactly when a sealed datagram has
            // opened: no session exists before one has, and `Pair::new`
            // takes only an unconfirmed record.
            && (state == State::Confirmed) == (h > 0)
            // An acknowledgement was received only in a datagram that
            // opened.
            //
            // `a` is raised only by `apply_ack`, which has two callers.
            // `SealedState::open` calls it for a sealed datagram that
            // opened, and sets `h` above that datagram's counter in the
            // same call. `Pair::receive` calls it for a session datagram,
            // and a session exists only once `respond` or `complete` has
            // run, each on the content of a sealed datagram that opened.
            // `h` never falls.
            && (a == 0 || h > 0)
            // Each doubling of the wait took an initiation of its own,
            // after an earlier one.
            //
            // The wait changes in two places. `marker_rule` returns it to
            // its first value: no doublings. `start_initiation` doubles it
            // when the gate is closed, and sets the marker to the counter
            // it seals at. The gate is closed only by `close_gate`, whose
            // callers each end an initiation sealed at an earlier counter
            // (`tick` and `discard_sessions` one that is pending, `respond`
            // one that yields, `from_bytes` one whose pending gate was
            // stored), and that earlier counter was the marker. So each
            // doubling moves the marker to a counter above a marker that
            // was already there: after `d` doublings since the wait last
            // had its first value, the marker is at least `d`. An
            // initiation through an open gate only raises it further. A
            // wait that stopped doubling at the largest number was doubled
            // at least as often as counted here.
            && marker.is_none_or(|m| m >= doubled)
            // An answer was sealed at a counter of its own.
            //
            // `answered` is set only in `respond`, straight after it seals
            // message 2, and every seal takes a new counter. That counter
            // is below `n` and is none of the counters a message 1 was
            // sealed at. If it is above the marker, `n` is at least two
            // more than the marker. If it is below, it is among the
            // counters below the marker together with the `doubled` earlier
            // initiations of the argument above, so the marker is above
            // `doubled`.
            && match (marker, answered) {
                (Some(m), Some(_)) => {
                    if version == VERSION_V1 {
                        n - m >= 2 || m > doubled
                    } else {
                        n - m >= 4 || m > doubled
                    }
                }
                _ => true,
            }
            // The answered message 1 is not among the datagrams the debt
            // counts.
            //
            // The debt rises by one in `SealedState::open`, for the counter
            // that opened there, and returns to zero at every seal. The
            // message 1 at `r` opened before `respond` sealed its answer.
            // So what the debt counts are counters that opened after that
            // seal, each a different one and none of them `r`, and all of
            // them, with `r`, are among the consumed.
            && (answered.is_none() || debt < consumed)
            // An open gate whose marker `a` has not passed was opened by a
            // message 2, which is a datagram other than an answered
            // message 1.
            //
            // A gate that has a marker becomes open in two places:
            // `marker_rule`, only with `a` above the marker, and
            // `complete`, on the content of a sealed datagram of type
            // message 2 that opened. `a` never falls, and a new marker is
            // set only with the gate becoming pending. So with the gate
            // open and `a` not above the marker, `complete` ran. Its
            // datagram and the message 1 at `r` are two sealed datagrams
            // that opened here, at two counters.
            && !(gate == GateState::Open && marker.is_some_and(|m| a <= m) && answered.is_some() && consumed < 2)
            // The upper window is used only by control packets, and each
            // kind of control packet leaves a trace.
            //
            // A counter is used in four places. `send` seals application
            // data, and only while `n < a + W`. `start_initiation` seals a
            // message 1 and sets the marker, which is never cleared.
            // `respond` seals a message 2, on the content of a sealed
            // datagram that opened here, so `h` is above zero. And
            // `acknowledge` seals a bare acknowledgement only at a sealed
            // debt of `W / 2`, which counts sealed datagrams that opened
            // here, so again `h` is above zero. `h` never falls. With `h`
            // zero and no marker, every counter used went to application
            // data; `h` zero gives `a` zero (above), so each was sealed at
            // a counter below `W`, and `n` is at most `W`.
            && (h != 0 || marker.is_some() || n <= W)
            // An open gate whose marker `a` has not passed, with nothing
            // sealed since that message 1, still owes for the message 2
            // that opened it.
            //
            // By the argument two conditions up, with the gate open and
            // `a` not above the marker, `complete` ran on a message 2. The
            // initiation it completed was the one sealed at the marker: a
            // later one would have moved the marker. Its datagram opened
            // after that seal, because `initiate` and `send` refuse while
            // an opened datagram is undelivered, so the initiation existed
            // before the datagram was looked at. The datagram was a
            // well-formed sealed datagram of type message 2, so
            // `SealedState::open` raised the debt by one. The debt returns
            // to zero only at a seal, and with `n` one above the marker
            // there has been none since message 1. So the debt is at least
            // one. This holds whatever `ack` the reply carried.
            // In v2, an initiation seals 2 fragments (at `m` and `m + 1`), so
            // `n - m == 2` means nothing else was sealed since message 1.
            && !(gate == GateState::Open
                && marker.is_some_and(|m| {
                    let msg1_len = if version == VERSION_V1 { 1 } else { 2 };
                    a <= m && n - m == msg1_len
                })
                && debt == 0);
        if !consistent {
            return None;
        }

        let stored_generation = sealed.generation();
        let record = PairRecord::from_stored(ps, side, version, caps_peer, hints_peer, state);
        let mut pair = Self::assemble(record, sealed, config, gate, marker, wait_ms, elapsed_ms, answered, now);
        pair.stored_generation = Some(stored_generation);
        pair.received_generation = stored_generation;
        // Handshake state is never persisted, so an initiation that was
        // pending has ended: the gate closes.
        if pair.gate == GateState::Pending {
            pair.close_gate(pair.clock);
        }
        Some(pair)
    }

    /// Tells the pair that `snapshot` has been written to durable storage.
    /// Returns `false`, and changes nothing, if the snapshot was taken from
    /// another pair.
    ///
    /// Everything this pair produced before the snapshot was taken can then
    /// be released or delivered, and if the snapshot contains every
    /// datagram that has opened, session datagrams can be sent again.
    pub fn stored(&mut self, snapshot: &Snapshot) -> bool {
        if snapshot.instance() != self.sealed.instance() {
            return false;
        }
        self.stored_generation = Some(self.stored_generation.map_or(snapshot.generation(), |g| g.max(snapshot.generation())));
        true
    }

    /// Whether the pair has a change that no presented snapshot contains.
    pub fn needs_store(&self) -> bool {
        self.stored_generation.is_none_or(|g| g < self.sealed.generation())
    }

    /// Whether a presented snapshot contains everything a receive has
    /// changed in the stored state: every open in the sealed chain and
    /// every rise of `a`. Until then nothing may be sent that reflects it
    /// (spec 03, "Persistence and copies"), and the `ack` this endpoint
    /// would send is one a restart could take back.
    fn receive_stored(&self) -> bool {
        self.stored_generation.is_some_and(|g| g >= self.received_generation)
    }

    /// Whether a datagram has opened and its [`Opened`] has been neither
    /// delivered nor dropped.
    fn busy(&self) -> bool {
        self.undelivered.load(Ordering::Relaxed) != 0
    }

    /// The wire tags this pair accepts now: those of its sealed chain and
    /// of its current, previous and pending sessions. For the endpoint's
    /// tag table (spec 03, "Tag table"): [`crate::endpoint::Endpoint`]
    /// offers a packet to this pair only if its tag is among these.
    pub(crate) fn accepted_tags(&self) -> impl Iterator<Item = &[u8; 8]> {
        let pending = match &self.unfinished {
            Some(Unfinished::Response(response)) => Some(&response.session),
            _ => None,
        };
        let sessions = [self.current.as_ref(), self.previous.as_ref(), pending];
        self.sealed.accepted_tags().chain(sessions.into_iter().flatten().flat_map(|s| s.recv.accepted_tags()))
    }

    /// A value that changes whenever [`Self::accepted_tags`] does: the
    /// number of datagrams opened in the sealed chain, and for each session
    /// slot the session's identity and the number opened in it. Tags are
    /// added and removed only when a datagram opens or a slot changes.
    pub(crate) fn tag_changes(&self) -> [u64; 7] {
        let pending = match &self.unfinished {
            Some(Unfinished::Response(response)) => Some(&response.session),
            _ => None,
        };
        let mut changes = [self.sealed.tag_changes(), 0, 0, 0, 0, 0, 0];
        for (i, session) in [self.current.as_ref(), self.previous.as_ref(), pending].into_iter().enumerate() {
            if let Some(session) = session {
                changes[1 + 2 * i] = session.id;
                changes[2 + 2 * i] = session.recv.tag_changes();
            }
        }
        changes
    }

    // ----- what the pair holds

    /// The pair record. Its state becomes confirmed when the first datagram
    /// from the peer opens (spec 03, "Confirmation").
    pub fn record(&self) -> &PairRecord {
        &self.record
    }

    /// The time limits this pair was created with.
    pub fn config(&self) -> Config {
        self.config
    }

    /// The next sealed counter this endpoint will use, `n`.
    pub fn next_counter(&self) -> u64 {
        self.sealed.next_counter()
    }

    /// The largest valid acknowledgement received, `a`.
    pub fn acknowledged(&self) -> u64 {
        self.sealed.acknowledged()
    }

    /// The sealed debt (spec 03).
    pub fn sealed_debt(&self) -> u32 {
        self.sealed.debt()
    }

    /// Whether application data can be sealed in the sealed chain now.
    pub fn can_seal_data(&self) -> bool {
        self.sealed.can_seal_data()
    }

    /// Whether two contiguous data-credit datagrams (for a 2-fragment v2
    /// introduction message) can be sealed now.
    pub fn can_seal_data_pair(&self) -> bool {
        self.sealed.can_seal_data_pair()
    }

    /// Whether a handshake message or an owed acknowledgement can be sealed.
    pub fn can_seal_control(&self) -> bool {
        self.sealed.can_seal_control()
    }

    /// Whether a full handshake message (1 packet in v1, 2 fragments in v2)
    /// can be sealed now.
    pub fn can_seal_handshake(&self) -> bool {
        self.sealed.can_seal_handshake()
    }

    /// Padded wire size of one handshake packet (`139` for v1, `840` for v2).
    pub fn handshake_packet_size(&self) -> usize {
        if self.record.version() == VERSION_V1 {
            139
        } else {
            datagram::HANDSHAKE_V2_PACKET
        }
    }

    /// Number of sealed packets per handshake message (`1` for v1, `2` for v2).
    pub fn handshake_packet_count(&self) -> usize {
        if self.record.version() == VERSION_V1 { 1 } else { 2 }
    }

    /// Whether there is a current session.
    pub fn has_session(&self) -> bool {
        self.current.is_some()
    }

    /// Whether a bare acknowledgement is due in the current session: the
    /// session debt is `W / 8` or more, or an initiation has just completed
    /// and nothing has been sent in the new session yet.
    pub fn owes_session_acknowledgement(&self) -> bool {
        self.current.as_ref().is_some_and(|c| c.owes_first || c.debt >= W / 8)
    }

    /// Whether a sealed bare acknowledgement is owed: the sealed debt is
    /// `W / 2` or more (spec 03, "Acknowledging").
    pub fn owes_sealed_acknowledgement(&self) -> bool {
        self.sealed.owes_acknowledgement()
    }

    /// Whether the run rule has discarded a current session since this was
    /// last asked (spec 02, "When a session ends"). Spec 04 gives up the
    /// current address when it does.
    pub fn take_run_discard(&mut self) -> bool {
        core::mem::take(&mut self.run_discarded)
    }

    /// Whether an initiation that was started with no current session has
    /// ended by its timeout since this was last asked. Spec 04 gives up the
    /// current address when it does.
    pub fn take_initiation_lapse(&mut self) -> bool {
        core::mem::take(&mut self.initiation_lapsed)
    }

    /// The earliest timer reading at which [`Self::tick`] has something to
    /// do: a session or a pending response reaches its time limit, an
    /// initiation times out, or, while the start gate is closed, the next
    /// checkpoint for storing elapsed gate time or the moment the elapsed
    /// time reaches the gate wait. `None` if nothing is waiting on time.
    pub fn next_timer(&self) -> Option<Duration> {
        let pending = match &self.unfinished {
            Some(Unfinished::Response(response)) => Some(&response.session),
            _ => None,
        };
        let sessions = [self.current.as_ref(), self.previous.as_ref(), pending];
        let mut times: Vec<Option<Duration>> =
            sessions.into_iter().flatten().map(|s| s.born.checked_add(SESSION_LIFETIME)).collect();
        if let Some(Unfinished::Initiation(initiation)) = &self.unfinished {
            let timeout = initiation.effective_timeout(self.config.initiation_timeout());
            times.push(initiation.started.checked_add(timeout));
        }
        if self.gate == GateState::Closed {
            let after = |ms: u64| self.elapsed_from.checked_add(Duration::from_millis(ms));
            let checkpoint = self.elapsed_noted_ms.saturating_add(self.checkpoint_ms());
            times.push(after(checkpoint.saturating_sub(self.elapsed_ms)));
            if self.elapsed_ms < self.wait_ms {
                times.push(after(self.wait_ms - self.elapsed_ms));
            }
        }
        times.into_iter().flatten().min()
    }

    /// The distance between two checkpoints for storing elapsed gate time:
    /// one tenth of the first gate wait, which is at least one millisecond.
    fn checkpoint_ms(&self) -> u64 {
        self.config.first_wait_ms / 10
    }

    /// Whether there is a previous session.
    pub fn has_previous_session(&self) -> bool {
        self.previous.is_some()
    }

    /// The unfinished handshake, if there is one.
    pub fn unfinished(&self) -> Option<Handshake> {
        self.unfinished.as_ref().map(|u| match u {
            Unfinished::Initiation(_) => Handshake::PendingInitiation,
            Unfinished::Response(_) => Handshake::PendingResponse,
        })
    }

    /// The start gate's state.
    pub fn gate(&self) -> GateState {
        self.gate
    }

    /// The gate wait.
    pub fn gate_wait(&self) -> Duration {
        Duration::from_millis(self.wait_ms)
    }

    /// The elapsed part of the gate wait, as of the last `now` given.
    pub fn gate_elapsed(&self) -> Duration {
        Duration::from_millis(self.elapsed_ms)
    }

    /// The initiation marker `m`.
    pub fn marker(&self) -> Option<u64> {
        self.marker
    }

    /// `r`: the highest sealed counter of a message 1 this endpoint has
    /// answered.
    pub fn answered(&self) -> Option<u64> {
        self.answered
    }

    // ----- time

    /// Applies everything that depends only on time: discards sessions and
    /// a pending response that are 1 hour old, ends an initiation whose
    /// timeout has passed (closing the gate), and counts elapsed gate time.
    /// Every other method that takes `now` does this first.
    pub fn tick(&mut self, now: Duration) {
        // Readings are compared and subtracted as they were given. `now` is
        // not below any reading kept, so no difference here is negative.
        let now = now.max(self.clock);
        self.clock = now;
        let old = |s: &Session| now.saturating_sub(s.born) >= SESSION_LIFETIME;
        if self.current.as_ref().is_some_and(old) {
            self.current = None;
        }
        if self.previous.as_ref().is_some_and(old) {
            self.previous = None;
        }
        let timeout = self.config.initiation_timeout();
        match &self.unfinished {
            Some(Unfinished::Response(response)) if old(&response.session) => self.unfinished = None,
            Some(Unfinished::Initiation(initiation))
                if now.saturating_sub(initiation.started) >= initiation.effective_timeout(timeout) =>
            {
                // The gate closes at the moment the timeout expired, which
                // may be earlier than this call. It is not after `now`, so
                // the sum exists.
                let expired = initiation.started.checked_add(initiation.effective_timeout(timeout)).unwrap_or(now);
                self.initiation_lapsed |= initiation.without_session;
                self.unfinished = None;
                self.pending_msg2 = None;
                self.close_gate(expired);
            }
            _ => {}
        }
        if self.gate == GateState::Closed {
            // Only the interval is put into milliseconds, and only it stops
            // at the largest number. The part of a millisecond left over is
            // not lost: counting resumes from where the whole ones ended.
            let whole_ms = to_ms(now.saturating_sub(self.elapsed_from));
            self.elapsed_ms = self.elapsed_ms.saturating_add(whole_ms);
            self.elapsed_from = self.elapsed_from.saturating_add(Duration::from_millis(whole_ms));
            // Ask for a write at each checkpoint. The checkpoints are fixed:
            // one tenth of the first wait apart, counted from the closure
            // or the restore, wherever the calls in between fell. So the
            // last checkpoint passed is recorded, not the time of this
            // call, and a call that comes before the next checkpoint does
            // not move it.
            let since = self.elapsed_ms - self.elapsed_noted_ms;
            let step = self.checkpoint_ms();
            if since >= step {
                self.elapsed_noted_ms += since - since % step;
                self.sealed.touch();
            }
        }
    }

    /// For an endpoint whose timer does not count suspended time, on
    /// resuming: discards every session and the unfinished handshake. A
    /// pending initiation ends as by its timeout, which closes the gate.
    pub fn discard_sessions(&mut self, now: Duration) {
        self.tick(now);
        self.current = None;
        self.previous = None;
        self.pending_msg1 = None;
        self.pending_msg2 = None;
        if let Some(Unfinished::Initiation(initiation)) = self.unfinished.take() {
            self.initiation_lapsed |= initiation.without_session;
            self.close_gate(self.clock);
        }
    }

    /// The start-gate transition for a timeout, for yielding and for a gate
    /// found pending at startup: the state becomes closed and the `a > m`
    /// rule is applied at once. The gate wait is unchanged. Elapsed time is
    /// zero, as it has been since message 1 was sealed, and counts from `at`.
    fn close_gate(&mut self, at: Duration) {
        self.gate = GateState::Closed;
        self.elapsed_ms = 0;
        self.elapsed_noted_ms = 0;
        self.elapsed_from = at;
        self.sealed.touch();
        self.marker_rule();
    }

    /// The `a > m` rule: with `a` above the stored marker, the gate wait is
    /// its first value, elapsed is zero, and a closed gate is open. A
    /// pending initiation is not ended. Called in the same in-memory change
    /// as whatever raised `a` or closed the gate, so one write holds both.
    ///
    /// Applying it whenever `a > m` holds equals applying it when `a` first
    /// passes `m`: until a new marker is set, nothing else changes the wait
    /// or lets elapsed time accrue.
    fn marker_rule(&mut self) {
        let Some(m) = self.marker else { return };
        if self.sealed.acknowledged() <= m {
            return;
        }
        if self.gate == GateState::Closed || self.wait_ms != self.config.first_wait_ms || self.elapsed_ms != 0 {
            self.wait_ms = self.config.first_wait_ms;
            self.elapsed_ms = 0;
            self.elapsed_noted_ms = 0;
            if self.gate == GateState::Closed {
                self.gate = GateState::Open;
            }
            self.sealed.touch();
        }
    }

    /// Whether the start gate allows an initiation now.
    fn gate_allows(&self) -> bool {
        match self.gate {
            GateState::Open => true,
            GateState::Pending => false,
            GateState::Closed => self.elapsed_ms >= self.wait_ms,
        }
    }

    // ----- handshake

    fn new_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// A fresh ephemeral private key from the operating system.
    ///
    /// The random bytes are read into a heap buffer that is erased on
    /// return, and the key is kept in a box of its own, erased when
    /// dropped. Between the two, `x25519-dalek` offers only a constructor
    /// that takes the 32 bytes by value and returns the key by value, so
    /// the compiler may leave a copy of each on the stack that nothing
    /// erases. The same holds for the by-value scalar inside its
    /// public-key and Diffie-Hellman functions.
    fn ephemeral(&mut self) -> Option<Box<StaticSecret>> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(fixed) = self.next_ephemeral.take() {
            return Some(Box::new(StaticSecret::from(**fixed)));
        }
        let mut seed = blank();
        getrandom::getrandom(&mut seed[..]).ok()?;
        Some(Box::new(StaticSecret::from(**seed)))
    }

    fn ephemeral_kem(&mut self) -> Option<Box<DecapsulationKey<MlKem1024>>> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(seed) = self.next_kem_seed.take() {
            let arr: Seed = seed.as_slice().try_into().expect("64-byte ML-KEM seed");
            return Some(Box::new(DecapsulationKey::<MlKem1024>::from_seed(arr)));
        }
        let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        getrandom::getrandom(&mut seed[..]).ok()?;
        let arr: Seed = seed.as_slice().try_into().expect("64-byte ML-KEM seed");
        Some(Box::new(DecapsulationKey::<MlKem1024>::from_seed(arr)))
    }

    fn fresh_encaps_m(&mut self) -> Option<Zeroizing<[u8; MLKEM_SS_LEN]>> {
        #[cfg(any(test, feature = "test-vectors"))]
        if let Some(m) = self.next_encaps_m.take() {
            return Some(*m);
        }
        let mut m = Zeroizing::new([0u8; MLKEM_SS_LEN]);
        getrandom::getrandom(&mut m[..]).ok()?;
        Some(m)
    }

    /// `psk = KDF(PS, "mdp1 handshake psk", "", 32)` (v1) or
    /// `KDF2(PS, "mdp2 handshake psk", "", 32)` (v2).
    fn psk(&self) -> Secret {
        let mut psk = blank();
        if self.record.version() == VERSION_V1 {
            kdf::kdf(self.record.pair_secret(), LABEL_PSK, b"", &mut psk[..]);
        } else {
            kdf::kdf2(self.record.pair_secret(), LABEL_PSK_V2, b"", &mut psk[..]);
        }
        psk
    }

    /// The prologue: the pair version and the initiator's direction byte.
    fn prologue(&self, initiator: Side) -> [u8; 2] {
        [self.record.version(), direction(initiator)]
    }

    /// Turns the two `Split()` outputs into a session. The first output
    /// belongs to the initiator's direction: the initiator sends with it and
    /// the responder receives with it. The secrets are erased on return.
    fn session(&mut self, secrets: SessionSecrets, initiator: bool) -> Session {
        let version = self.record.version();
        let (send, recv) = if initiator { (&secrets.first, &secrets.second) } else { (&secrets.second, &secrets.first) };
        Session {
            id: self.new_id(),
            send: SessionSend::new_v(version, send),
            recv: SessionRecv::new_v(version, recv),
            born: self.clock,
            run: 0,
            run_began: self.clock,
            unanswered: false,
            debt: 0,
            owes_first: false,
        }
    }

    /// Starts an initiation (spec 02, "Initiator", step 1) if there is no
    /// unfinished handshake and the start gate allows it. Returns message 1
    /// as a sealed datagram to store, release and send.
    ///
    /// The seal that advances the chain also sets the marker to the
    /// packet's counter, the gate to *pending* and elapsed to zero, and
    /// doubles the gate wait if the gate was closed: one snapshot holds all
    /// of it. A current session does not prevent an initiation; when it
    /// completes, that session becomes the previous one. With no current
    /// session, completion leaves a previous session where it is.
    ///
    /// Refused with [`SendError::Undelivered`] while an [`Opened`] exists.
    pub fn initiate(&mut self, now: Duration) -> Result<PendingPacket, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        self.start_initiation(false)
    }

    /// [`Self::initiate`], with message 1 sealed with no padding at all, as
    /// no conformant endpoint seals it (spec 06): a 79-byte packet. For
    /// tests of what a padded endpoint does with a packet of a size spec 06
    /// does not make.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn initiate_unpadded_for_tests(&mut self, now: Duration) -> Result<PendingPacket, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        self.start_initiation(true)
    }

    fn start_initiation(&mut self, unpadded: bool) -> Result<PendingPacket, SendError> {
        if self.unfinished.is_some() {
            return Err(SendError::UnfinishedHandshake);
        }
        if !self.gate_allows() {
            return Err(SendError::GateClosed);
        }
        let e = self.ephemeral().ok_or(SendError::Random)?;
        let psk = self.psk();
        let prologue = self.prologue(self.record.side());
        let counter = self.sealed.next_counter();
        let (noise, kem_dk, seals) = if self.record.version() == VERSION_V1 {
            let (noise, message) = write_message1(&psk, &prologue, PublicKey::from(&*e).as_bytes());
            #[cfg(any(test, feature = "test-vectors"))]
            let seal = if unpadded {
                self.sealed.seal_unpadded_for_tests(0x02, &message)?
            } else {
                self.sealed.seal(Outgoing::Handshake1(&message), 0)?
            };
            #[cfg(not(any(test, feature = "test-vectors")))]
            let seal = {
                let _ = unpadded;
                self.sealed.seal(Outgoing::Handshake1(&message), 0)?
            };
            (NoiseState::V1(noise), None, PendingSeals::One(seal))
        } else {
            let _ = unpadded;
            let dk = self.ephemeral_kem().ok_or(SendError::Random)?;
            let ek_bytes = dk.encapsulation_key().to_bytes();
            let ek_arr: &[u8; MLKEM_EK_LEN] = ek_bytes.as_slice().try_into().expect("ML-KEM-1024 ek length");
            let (noise, message) = write_message1_v2(&psk, &prologue, PublicKey::from(&*e).as_bytes(), ek_arr);
            let pair_seals = self.sealed.seal_handshake_v2(0x02, &message)?;
            (NoiseState::V2(noise), Some(dk), PendingSeals::Two(pair_seals))
        };
        if self.gate == GateState::Closed {
            self.wait_ms = self.wait_ms.saturating_mul(2);
        }
        self.gate = GateState::Pending;
        self.marker = Some(counter);
        self.elapsed_ms = 0;
        self.elapsed_noted_ms = 0;
        let id = self.new_id();
        let without_session = self.current.is_none();
        self.unfinished = Some(Unfinished::Initiation(Box::new(Initiation {
            id,
            e,
            kem_dk,
            noise,
            started: self.clock,
            keep_alive_until: None,
            packets: Vec::new(),
            without_session,
        })));
        Ok(PendingPacket { seals, role: Role::Message1(id) })
    }

    /// The Responder steps for a message 1 delivered at sealed counter `c`.
    /// Works on temporary state and commits only at step 6. Returns the
    /// sealed message 2 if it committed.
    ///
    /// `may_reply` is false when no address may be sent the reply (spec 04,
    /// "A packet that cannot be sent": a new datagram that cannot be sent
    /// anywhere is not made). The message is then ignored where step 4
    /// ignores one that cannot be answered, before anything is committed.
    fn respond(&mut self, c: u64, message: &[u8; HANDSHAKE_LEN], may_reply: bool) -> Option<PendingPacket> {
        // 1. Older than a message 1 already answered.
        if self.answered.is_some_and(|r| c < r) {
            return None;
        }
        // 2. Noise processing. The peer is the initiator.
        let psk = self.psk();
        let prologue = self.prologue(other(self.record.side()));
        let (noise, re) = read_message1(&psk, &prologue, message)?;
        drop(psk);
        // 3. Both sides started at once and this is the lo side.
        let own_pending = matches!(self.unfinished, Some(Unfinished::Initiation(_)));
        if own_pending && self.record.side() == Side::Lo {
            return None;
        }
        // 4. No counter left for the reply, or nowhere to send it.
        if !may_reply || !self.sealed.can_seal_control() {
            return None;
        }
        // 5. `e_r`, message 2 and the session secrets. An all-zero
        // Diffie-Hellman result ends here.
        let e = self.ephemeral()?;
        let (message2, finished) = write_message2(noise, &re, &e)?;
        drop(e);
        // 6. Commit. The seal comes first because it is the only part that
        // can refuse; step 4 and the bound on the padding mean it does not.
        let seal = self.sealed.seal(Outgoing::Handshake2(&message2), 0).ok()?;
        // Drops the pending initiation (the hi side yields) or any earlier
        // pending response, with its secrets, entries and stored packet.
        self.unfinished = None;
        if own_pending {
            self.close_gate(self.clock);
        }
        self.answered = Some(c);
        let session = self.session(finished.secrets, false);
        let id = session.id;
        self.unfinished = Some(Unfinished::Response(Box::new(Response { session, packets: Vec::new(), retries: 0 })));
        Some(PendingPacket { seals: PendingSeals::One(seal), role: Role::Message2(id) })
    }

    fn respond_v2(&mut self, base: u64, message: &[u8; HANDSHAKE_V2_LEN], may_reply: bool) -> Option<PendingPacket> {
        if self.answered.is_some_and(|r| base < r) {
            return None;
        }
        let psk = self.psk();
        let prologue = self.prologue(other(self.record.side()));
        let (noise, re, ek) = read_message1_v2(&psk, &prologue, message)?;
        drop(psk);
        let own_pending = matches!(self.unfinished, Some(Unfinished::Initiation(_)));
        if own_pending && self.record.side() == Side::Lo {
            return None;
        }
        if !may_reply || !self.sealed.can_seal_handshake() {
            return None;
        }
        let e = self.ephemeral()?;
        let encaps_m = self.fresh_encaps_m()?;
        let (message2, finished) = write_message2_v2(noise, &re, &ek, &e, &encaps_m)?;
        drop(e);
        drop(encaps_m);
        let pair_seals = self.sealed.seal_handshake_v2(0x03, &message2).ok()?;
        self.unfinished = None;
        self.pending_msg2 = None;
        if own_pending {
            self.close_gate(self.clock);
        }
        self.answered = Some(base);
        let session = self.session(finished.secrets, false);
        let id = session.id;
        self.unfinished = Some(Unfinished::Response(Box::new(Response { session, packets: Vec::new(), retries: 0 })));
        Some(PendingPacket { seals: PendingSeals::Two(pair_seals), role: Role::Message2(id) })
    }

    /// Initiator steps 3 and 4 for a delivered v1 message 2. Returns whether
    /// the handshake completed.
    fn complete(&mut self, message: &[u8; HANDSHAKE_LEN]) -> bool {
        let Some(Unfinished::Initiation(initiation)) = &self.unfinished else {
            return false;
        };
        let NoiseState::V1(noise) = &initiation.noise else {
            return false;
        };
        let Some(finished) = read_message2(noise, &initiation.e, message) else {
            return false;
        };
        self.install_completed_session(finished)
    }

    fn complete_v2(&mut self, message: &[u8; HANDSHAKE_V2_LEN]) -> bool {
        let Some(Unfinished::Initiation(initiation)) = &self.unfinished else {
            return false;
        };
        let (NoiseState::V2(noise), Some(dk)) = (&initiation.noise, initiation.kem_dk.as_deref()) else {
            return false;
        };
        let Some(finished) = read_message2_v2(noise, &initiation.e, dk, message) else {
            return false;
        };
        self.install_completed_session(finished)
    }

    fn install_completed_session(&mut self, finished: Finished) -> bool {
        // Erases all ephemeral keys and the Noise state.
        self.unfinished = None;
        self.pending_msg2 = None;
        let mut session = self.session(finished.secrets, true);
        session.owes_first = true;
        if let Some(current) = self.current.take() {
            self.previous = Some(current);
        }
        self.current = Some(session);
        self.gate = GateState::Open;
        self.sealed.touch();
        self.marker_rule();
        true
    }

    /// The stored handshake packet(s), to send again when the caller's
    /// retransmission timer fires (1 packet for v1, 2 fragments for v2).
    pub fn resend_all(&mut self, now: Duration) -> Option<Vec<Vec<u8>>> {
        self.tick(now);
        if self.busy() {
            return None;
        }
        match &mut self.unfinished {
            Some(Unfinished::Initiation(initiation)) if !initiation.packets.is_empty() => {
                Some(initiation.packets.clone())
            }
            Some(Unfinished::Response(response)) if response.retries < RESPONSE_RETRIES && !response.packets.is_empty() => {
                let packets = response.packets.clone();
                response.retries += 1;
                Some(packets)
            }
            _ => None,
        }
    }

    /// The stored handshake packet, to send again when the caller's
    /// retransmission timer fires. For v2 pairs, prefer [`Self::resend_all`].
    pub fn resend(&mut self, now: Duration) -> Option<Vec<u8>> {
        self.resend_all(now).and_then(|mut v| v.drain(..1).next())
    }

    // ----- sending

    /// Encrypts a sealed datagram (or both fragments of a v2 handshake
    /// message), once a snapshot taken after it was sealed has been presented
    /// to [`Self::stored`].
    #[allow(clippy::result_large_err)]
    pub fn release_all(&mut self, pending: PendingPacket) -> Result<Vec<Vec<u8>>, PendingPacket> {
        let PendingPacket { seals, role } = pending;
        let Some(stored) = self.stored_generation else {
            return Err(PendingPacket { seals, role });
        };
        let instance = self.sealed.instance();
        let packets = match seals {
            PendingSeals::One(seal) => match seal.release_stored(instance, stored) {
                Ok(packet) => vec![packet],
                Err(seal) => return Err(PendingPacket { seals: PendingSeals::One(seal), role }),
            },
            PendingSeals::Two([s0, s1]) => {
                let p0 = match s0.release_stored(instance, stored) {
                    Ok(p) => p,
                    Err(s0) => return Err(PendingPacket { seals: PendingSeals::Two([s0, s1]), role }),
                };
                let p1 = match s1.release_stored(instance, stored) {
                    Ok(p) => p,
                    Err(s1) => {
                        return Err(PendingPacket { seals: PendingSeals::One(s1), role });
                    }
                };
                vec![p0, p1]
            }
        };
        match (&mut self.unfinished, role) {
            (Some(Unfinished::Initiation(initiation)), Role::Message1(id)) if initiation.id == id => {
                initiation.packets = packets.clone();
            }
            (Some(Unfinished::Response(response)), Role::Message2(id)) if response.session.id == id => {
                response.packets = packets.clone();
            }
            _ => {}
        }
        Ok(packets)
    }

    /// Encrypts a single sealed datagram, once a snapshot taken after it was
    /// sealed has been presented to [`Self::stored`]. Otherwise gives it back.
    #[allow(clippy::result_large_err)]
    pub fn release(&mut self, pending: PendingPacket) -> Result<Vec<u8>, PendingPacket> {
        self.release_all(pending).map(|mut v| v.remove(0))
    }

    /// Bookkeeping after a new datagram was sent in the current session:
    /// the session debt is cleared, the run grows, and the session is
    /// discarded at a run of `W` or when its counter is exhausted.
    fn sent_in_session(&mut self) {
        let Some(current) = &mut self.current else { return };
        current.debt = 0;
        current.owes_first = false;
        if current.run == 0 {
            current.run_began = self.clock;
        }
        current.run += 1;
        if current.run >= W {
            self.run_discarded = true;
        }
        if current.run >= W || current.send.exhausted() {
            self.current = None;
        }
    }

    /// Sends application data with `pad` bytes of padding.
    ///
    /// - With a current session, in that session.
    /// - With none, if the peer is believed `reachable`, the start gate
    ///   allows and a handshake message can be sealed: starts an initiation
    ///   instead and returns message 1. The data is not sent.
    /// - Otherwise as a sealed datagram.
    ///
    /// A pending response is never used to send.
    ///
    /// Refused with [`SendError::Undelivered`] while an [`Opened`] exists.
    /// In a session, refused with [`SendError::StoreFirst`] while a
    /// datagram has opened and the state it left is not stored: the `ack`
    /// a session datagram carries is one more than the highest sealed
    /// counter opened, and it is sent at once, so it must be a stored one.
    /// A refusal allocates no counter and leaves the run and the debt as
    /// they were.
    pub fn send(&mut self, data: &[u8], pad: usize, now: Duration, reachable: bool) -> Result<Sent, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        let (stored, ack) = (self.receive_stored(), self.sealed.ack_value());
        if let Some(current) = &mut self.current {
            if !stored {
                return Err(SendError::StoreFirst);
            }
            let packet = current.send.data(ack, data, pad)?;
            self.sent_in_session();
            return Ok(Sent::Session(packet));
        }
        if reachable && self.unfinished.is_none() && self.gate_allows() && self.sealed.can_seal_handshake() {
            return self.start_initiation(false).map(Sent::Initiation);
        }
        let seal = self.sealed.seal(Outgoing::Data(data), pad)?;
        Ok(Sent::Sealed(PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain }))
    }

    /// The bare acknowledgement this endpoint must send now, if any, with
    /// `pad` bytes of padding. Call after the content of an opened datagram
    /// has been processed, and again until it returns `None`.
    ///
    /// - In the current session, when the session debt is `W / 8` or more,
    ///   or when an initiation has just completed and nothing has been sent
    ///   in the new session yet. Refused with [`SendError::StoreFirst`]
    ///   while a datagram has opened and the state it left is not stored,
    ///   as [`Self::send`] is.
    /// - In the sealed chain, when the sealed debt is `W / 2` or more and a
    ///   counter is left for it.
    ///
    /// `None` while an [`Opened`] exists: the debts rise when a datagram
    /// opens, but spec 03 tests them only after the content has been
    /// processed. If that content is a message 1, the answer carries the
    /// acknowledgement and takes the counter.
    pub fn acknowledge(&mut self, pad: usize, now: Duration) -> Result<Option<Acknowledgement>, SendError> {
        self.tick(now);
        // The content comes before the debt.
        if self.busy() {
            return Ok(None);
        }
        let (stored, ack) = (self.receive_stored(), self.sealed.ack_value());
        if let Some(current) = &mut self.current
            && (current.owes_first || current.debt >= W / 8)
        {
            if !stored {
                return Err(SendError::StoreFirst);
            }
            let packet = current.send.acknowledgement(ack, pad)?;
            self.sent_in_session();
            return Ok(Some(Acknowledgement::Session(packet)));
        }
        if self.sealed.owes_acknowledgement() && self.sealed.can_seal_control() {
            let seal = self.sealed.seal_acknowledgement(pad)?;
            return Ok(Some(Acknowledgement::Sealed(PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain })));
        }
        Ok(None)
    }

    /// Seals the bare acknowledgement this endpoint owes in the sealed
    /// chain (a sealed debt of `W / 2` or more), whatever the session: for
    /// spec 06's request of an owed acknowledgement as a file. Store the
    /// pair, then release the packet.
    ///
    /// Refused with [`SendError::Seal`] ([`SealError::NotOwed`] or
    /// [`SealError::NoCredit`]) and with [`SendError::Undelivered`] while
    /// an [`Opened`] exists.
    pub(crate) fn seal_owed_acknowledgement(&mut self, now: Duration) -> Result<PendingPacket, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        let seal = self.sealed.seal_acknowledgement(0)?;
        Ok(PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain })
    }

    /// Seals an introduction message of spec 07 (type `0x10` to `0x13`) in
    /// the sealed chain, under the data limit `n < a + W`. It is sealed
    /// whether or not there is a current session: sealing one takes
    /// precedence over the rule that an endpoint sends on its current
    /// session (spec 02, "Carrying the messages"). Store the pair, then
    /// release the packet.
    ///
    /// Refused with [`SendError::Undelivered`] while an [`Opened`] exists,
    /// and with [`SendError::Seal`] when there is no data credit.
    pub(crate) fn seal_introduction(&mut self, typ: u8, content: &[u8], now: Duration) -> Result<PendingPacket, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        let seal = self.sealed.seal(Outgoing::Introduction(typ, content), 0)?;
        Ok(PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain })
    }

    /// Seals a 2-fragment v2 introduction message in the sealed chain under
    /// one storage generation.
    pub(crate) fn seal_introduction_pair(
        &mut self,
        typ: u8,
        frag0: &[u8],
        frag1: &[u8],
        now: Duration,
    ) -> Result<PendingPacket, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        let seals = self.sealed.seal_introduction_pair(typ, frag0, frag1)?;
        Ok(PendingPacket { seals: PendingSeals::Two(seals), role: Role::Plain })
    }

    /// The identity of the current session, if there is one. It changes
    /// whenever another session becomes current.
    pub fn current_session_id(&self) -> Option<u64> {
        self.current.as_ref().map(|s| s.id)
    }

    /// Sends a path challenge (type `0x04`) or a path response (type
    /// `0x05`) of spec 04 as a new datagram of the current session, the
    /// only place either travels. It counts as a datagram sent in the
    /// session: it clears the session debt and adds to the run.
    ///
    /// Refused with [`SendError::NoSession`] if there is no current
    /// session, with [`SendError::Undelivered`] while an [`Opened`] exists,
    /// and with [`SendError::StoreFirst`] as [`Self::send`] is.
    pub(crate) fn send_path(&mut self, typ: u8, content: &[u8], now: Duration) -> Result<Vec<u8>, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        let (stored, ack) = (self.receive_stored(), self.sealed.ack_value());
        let Some(current) = &mut self.current else {
            return Err(SendError::NoSession);
        };
        if !stored {
            return Err(SendError::StoreFirst);
        }
        let packet = current.send.path(typ, ack, content)?;
        self.sent_in_session();
        Ok(packet)
    }

    /// Sends a message of spec 05 (types `0x06` to `0x0B`) as a new
    /// datagram of the current session, the only place one travels, with
    /// `pad` bytes of optional padding (a Register only; spec 06). It counts
    /// as a datagram sent in the session, as [`Self::send_path`] does.
    ///
    /// Refused as [`Self::send_path`] is.
    pub(crate) fn send_rendezvous(&mut self, typ: u8, content: &[u8], pad: usize, now: Duration) -> Result<Vec<u8>, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        let (stored, ack) = (self.receive_stored(), self.sealed.ack_value());
        let Some(current) = &mut self.current else {
            return Err(SendError::NoSession);
        };
        if !stored {
            return Err(SendError::StoreFirst);
        }
        let packet = current.send.rendezvous(typ, ack, content, pad)?;
        self.sent_in_session();
        Ok(packet)
    }

    /// Extends the lifetime of a currently pending initiation up to `max_age`
    /// (capped at [`SESSION_LIFETIME`]) so surgical direct knocking can keep
    /// reusing the exact same already-sealed `Message1` without spending extra
    /// sealed counters. Returns `true` if a pending initiation was extended.
    pub(crate) fn extend_pending_initiation(&mut self, _now: Duration, max_age: Duration) -> bool {
        let cap = max_age.min(SESSION_LIFETIME);
        let Some(Unfinished::Initiation(initiation)) = &mut self.unfinished else {
            return false;
        };
        let deadline = initiation.started.saturating_add(cap);
        initiation.keep_alive_until = Some(initiation.keep_alive_until.map_or(deadline, |cur| cur.max(deadline)));
        true
    }

    /// Returns the currently pending initiation's released `Message1` packet
    /// bytes (1 packet for v1, 2 fragments for v2) without consuming a resend
    /// or counter.
    pub(crate) fn pending_message1_packets(&self) -> Option<&[Vec<u8>]> {
        match &self.unfinished {
            Some(Unfinished::Initiation(initiation)) if !initiation.packets.is_empty() => Some(&initiation.packets),
            _ => None,
        }
    }

    /// Returns the first packet of the pending initiation's `Message1`.
    #[allow(dead_code)]
    pub(crate) fn pending_message1_bytes(&self) -> Option<&[u8]> {
        self.pending_message1_packets().and_then(|v| v.first()).map(|p| p.as_slice())
    }

    /// Sends one padded 139-byte bare session acknowledgement as a NAT
    /// keepalive in the current session, spending zero sealed counters.
    pub(crate) fn send_keepalive(&mut self, now: Duration) -> Result<Vec<u8>, SendError> {
        self.tick(now);
        if self.busy() {
            return Err(SendError::Undelivered);
        }
        let (stored, ack) = (self.receive_stored(), self.sealed.ack_value());
        let Some(current) = &mut self.current else {
            return Err(SendError::NoSession);
        };
        if !stored {
            return Err(SendError::StoreFirst);
        }
        let packet = current.send.acknowledgement(ack, 0)?;
        self.sent_in_session();
        Ok(packet)
    }

    /// The run toward the peer: datagrams sent in a row in the current
    /// session with none opened in it (spec 02; spec 05, "Terms"). `None`
    /// with no current session.
    pub fn run(&self) -> Option<u64> {
        self.current.as_ref().map(|c| c.run)
    }

    /// The application waits at `now` for an answer to what it sent in the
    /// current session at `since`. Returns whether it counts as gone
    /// unanswered: both `since` and the start of the run are
    /// [`UNANSWERED`](crate::rendezvous::UNANSWERED) ago or earlier.
    pub(crate) fn expects_answer(&mut self, since: Duration, now: Duration) -> bool {
        self.tick(now);
        let now = self.clock;
        let Some(current) = &mut self.current else { return false };
        current.unanswered |= current.run > 0 && now.saturating_sub(since.max(current.run_began)) >= crate::rendezvous::UNANSWERED;
        current.unanswered
    }

    /// Whether [`Self::expects_answer`] returned true in the current session
    /// and no datagram of it has opened since.
    pub(crate) fn is_unanswered(&self) -> bool {
        self.current.as_ref().is_some_and(|c| c.unanswered)
    }

    // ----- receiving

    /// Where [`Self::receive`] at `now` would open `packet`, and its
    /// plaintext, with nothing changed: the pair's time is not advanced,
    /// and a session or a pending response that has reached its hour at
    /// `now` opens nothing, as after [`Self::tick`]. The endpoint asks this
    /// first, so that a packet that does not open causes no work at all
    /// (spec 05 check 48; spec 06, rule 7), and gives the result to
    /// [`Self::receive_tried`], so that a packet that opens is verified
    /// once (spec 05: one AEAD operation for each outer packet).
    pub(crate) fn trial(&self, packet: &[u8], now: Duration) -> Option<Trial> {
        if self.busy() {
            return None;
        }
        let now = now.max(self.clock);
        let live = |s: &&Session| now.saturating_sub(s.born) < SESSION_LIFETIME;
        let pending = match &self.unfinished {
            Some(Unfinished::Response(response)) => Some(&response.session),
            _ => None,
        };
        if let Some(tried) = self.sealed.trial(packet) {
            return Some(Trial::Sealed(tried));
        }
        [self.current.as_ref(), self.previous.as_ref(), pending]
            .into_iter()
            .flatten()
            .filter(live)
            .find_map(|s| Some(Trial::Session(s.id, s.recv.trial(packet)?)))
    }

    /// Offers a received packet to the pair: to the sealed chain, then to
    /// the current, the previous and the pending session.
    ///
    /// If it opens, everything that follows from a datagram having opened
    /// is done before this returns, in the order of spec 03:
    ///
    /// - its tag is consumed, its `ack` is applied (with the `a > m` rule
    ///   of the start gate in the same change) and the pair record is
    ///   confirmed;
    /// - for a sealed datagram, the sealed debt is counted, in that same
    ///   change;
    /// - for a well-formed session datagram, a pending response it belongs
    ///   to is promoted; if its session is then the current one, the run
    ///   restarts, the previous session is erased and the session debt is
    ///   counted;
    /// - the session that opened it is discarded if its counters are
    ///   exhausted.
    ///
    /// What is left, in the [`Opened`], is the content, which waits for the
    /// write: see [`Self::deliver`]. Until that [`Opened`] is delivered or
    /// dropped, another packet is not looked at ([`Receipt::Undelivered`]).
    pub fn receive(&mut self, packet: &[u8], now: Duration) -> Receipt {
        self.receive_inner(packet, now, None)
    }

    /// [`Self::receive`], with what [`Self::trial`] found for the same
    /// packet: where its entry is still there, the plaintext already
    /// verified is used, and the AEAD operation is not made again. What
    /// opens, and what follows, is as for `receive`.
    pub(crate) fn receive_tried(&mut self, packet: &[u8], now: Duration, trial: Trial) -> Receipt {
        self.receive_inner(packet, now, Some(trial))
    }

    fn receive_inner(&mut self, packet: &[u8], now: Duration, trial: Option<Trial>) -> Receipt {
        self.tick(now);
        if self.busy() {
            return Receipt::Undelivered;
        }
        let (sealed_tried, mut session_tried) = match trial {
            Some(Trial::Sealed(tried)) => (Some(tried), None),
            Some(Trial::Session(id, tried)) => (None, Some((id, tried))),
            None => (None, None),
        };
        if let Received::Opened(pending) = self.sealed.open_tried(packet, sealed_tried) {
            self.confirm();
            self.marker_rule();
            self.received_generation = self.sealed.generation();
            return Receipt::Opened(self.hold(OpenedInner::Sealed(pending)));
        }
        let pending_session = match &mut self.unfinished {
            Some(Unfinished::Response(response)) => Some(&mut response.session),
            _ => None,
        };
        let mut found = None;
        for session in [self.current.as_mut(), self.previous.as_mut(), pending_session].into_iter().flatten() {
            let tried = session_tried.take_if(|(id, _)| *id == session.id).map(|(_, tried)| tried);
            if let Received::Opened(opened) = session.recv.open_tried(packet, tried) {
                found = Some((session.id, opened));
                break;
            }
        }
        let Some((session, opened)) = found else {
            return Receipt::Dropped;
        };
        // Plaintext step 1. `a` is persisted if it rose: the content is
        // held back until a snapshot with the raised `a` has been
        // presented, and so is every new session datagram.
        let before = self.sealed.generation();
        self.sealed.apply_ack(opened.ack());
        self.confirm();
        self.marker_rule();
        if self.sealed.generation() != before {
            self.received_generation = self.sealed.generation();
        }
        // Plaintext steps 2 to 5, except acting on the content. A malformed
        // datagram is dropped before any bookkeeping.
        if !opened.malformed() {
            self.opened_in_session(session, opened.adds_debt());
        }
        // Spec 02, "When a session ends": either direction's counter
        // exhausted. Whatever the datagram was, it used its counter.
        self.discard_if_exhausted(session);
        // For spec 04's rule 1: a well-formed datagram of the session that
        // is current now, at the highest counter opened in it so far.
        let in_current = self.current.as_ref().is_some_and(|c| c.id == session);
        let newest_in_current = opened.newest() && !opened.malformed() && in_current;
        let inner = OpenedInner::Session {
            opened,
            instance: self.sealed.instance(),
            generation: self.received_generation,
            newest_in_current,
            in_current,
        };
        Receipt::Opened(self.hold(inner))
    }

    /// Wraps the content of a datagram that has just opened, and counts it
    /// as undelivered until the wrapper is delivered or dropped.
    fn hold(&self, inner: OpenedInner) -> Opened {
        Opened { inner, undelivered: Undelivered::new(&self.undelivered) }
    }

    /// Opening any datagram from the peer confirms the pair record.
    fn confirm(&mut self) {
        if self.record.state() == State::Unconfirmed {
            self.record.mark_confirmed();
            self.sealed.touch();
        }
    }

    /// Spec 03, plaintext steps 3 to 5, for a well-formed datagram that
    /// has just opened in session `id`: everything but acting on its
    /// content. Called by [`Self::receive`] before it returns.
    fn opened_in_session(&mut self, id: u64, adds_debt: bool) {
        // Step 3: bookkeeping that depends on the datagram having opened.
        if matches!(&self.unfinished, Some(Unfinished::Response(r)) if r.session.id == id) {
            // Promotion: the current and the previous session are erased,
            // the pending session becomes current, message 2 is erased.
            if let Some(Unfinished::Response(response)) = self.unfinished.take() {
                self.previous = None;
                self.current = Some(response.session);
            }
        }
        // A datagram of the previous session does none of what follows.
        if let Some(current) = &mut self.current
            && current.id == id
        {
            // The run restarts, and the first datagram opened in the
            // current session erases the previous one.
            current.run = 0;
            current.unanswered = false;
            self.previous = None;
            // Steps 4 and 5: the session debt, for the current session only.
            if adds_debt {
                current.debt += 1;
            }
        }
    }

    /// Discards session `id`, in whichever slot it is, if the last counter
    /// of its receiving direction has opened. A pending response goes with
    /// its stored message 2.
    fn discard_if_exhausted(&mut self, id: u64) {
        let spent = |s: &Session| s.id == id && s.recv.exhausted();
        if self.current.as_ref().is_some_and(spent) {
            self.current = None;
        }
        if self.previous.as_ref().is_some_and(spent) {
            self.previous = None;
        }
        if matches!(&self.unfinished, Some(Unfinished::Response(r)) if spent(&r.session)) {
            self.unfinished = None;
        }
    }

    /// Parses the content of an opened datagram and acts on it, once a
    /// snapshot taken after it opened has been presented to
    /// [`Self::stored`]. Otherwise gives it back. A session datagram that
    /// did not raise `a` changed nothing that is stored and needs no new
    /// snapshot.
    ///
    /// This is where application data is handed over, a message 1 is
    /// answered and a message 2 completes an initiation. Nothing else
    /// depends on it: what the datagram did by opening was done in
    /// [`Self::receive`].
    pub fn deliver(&mut self, opened: Opened, now: Duration) -> Result<Delivered, Opened> {
        self.deliver_reply(opened, now, true)
    }

    /// [`Self::deliver`], for an endpoint that applies spec 04. With
    /// `may_reply` false a message 1 is not answered: no address may be
    /// sent the reply, and a datagram that cannot be sent is not made
    /// (spec 04, "A packet that cannot be sent"). Nothing else differs.
    pub(crate) fn deliver_reply(&mut self, opened: Opened, now: Duration, may_reply: bool) -> Result<Delivered, Opened> {
        self.tick(now);
        let Opened { inner, undelivered } = opened;
        let Some(stored) = self.stored_generation else {
            return Err(Opened { inner, undelivered });
        };
        match inner {
            OpenedInner::Sealed(pending) => match pending.release_stored(self.sealed.instance(), stored) {
                Ok((counter, content)) => {
                    // The content is processed first; only then can the
                    // sealed debt be tested, or anything else be sealed.
                    let delivered = self.act_on_sealed(counter, content, may_reply);
                    drop(undelivered);
                    Ok(delivered)
                }
                Err(pending) => Err(Opened { inner: OpenedInner::Sealed(pending), undelivered }),
            },
            OpenedInner::Session { opened, instance, generation, newest_in_current, in_current } => {
                if instance == self.sealed.instance() && stored >= generation {
                    // Only now is the rest of the plaintext parsed.
                    Ok(match opened.content() {
                        Content::Data(data) => Delivered::Data(data),
                        // Spec 03, plaintext step 5: types `0x04` and
                        // `0x05` in a session datagram go to spec 04.
                        Content::Path { typ, content } => Delivered::Path { typ, content },
                        // Types `0x06` to `0x0B` in a session datagram go
                        // to spec 05.
                        Content::Rendezvous { typ, content } => Delivered::Rendezvous { typ, content },
                        _ => Delivered::Nothing,
                    })
                } else {
                    let inner = OpenedInner::Session { opened, instance, generation, newest_in_current, in_current };
                    Err(Opened { inner, undelivered })
                }
            }
        }
    }

    fn assemble_frag(slot: &mut Option<PendingFrag>, counter: u64, part: u8, data: Box<[u8; HANDSHAKE_V2_HALF]>) -> Option<(u64, [u8; HANDSHAKE_V2_LEN])> {
        let base = if part == 0 { counter } else { counter.checked_sub(1)? };
        if let Some(prev) = slot.as_ref()
            && prev.base == base
            && prev.part != part
        {
            let prev = slot.take().expect("checked");
            let mut full = [0u8; HANDSHAKE_V2_LEN];
            if part == 1 {
                full[..HANDSHAKE_V2_HALF].copy_from_slice(&prev.data[..]);
                full[HANDSHAKE_V2_HALF..].copy_from_slice(&data[..]);
            } else {
                full[..HANDSHAKE_V2_HALF].copy_from_slice(&data[..]);
                full[HANDSHAKE_V2_HALF..].copy_from_slice(&prev.data[..]);
            }
            return Some((base, full));
        }
        if slot.as_ref().is_none_or(|prev| base >= prev.base) {
            *slot = Some(PendingFrag { base, part, data });
        }
        None
    }

    fn act_on_sealed(&mut self, counter: u64, content: Content, may_reply: bool) -> Delivered {
        match content {
            Content::Data(data) => Delivered::Data(data),
            Content::Handshake1(message) => {
                self.respond(counter, &message, may_reply).map_or(Delivered::Nothing, Delivered::Reply)
            }
            Content::Handshake2(message) if self.complete(&message) => Delivered::Completed,
            Content::Handshake1Frag { part, data } => {
                if let Some((base, message)) = Self::assemble_frag(&mut self.pending_msg1, counter, part, data) {
                    self.respond_v2(base, &message, may_reply).map_or(Delivered::Nothing, Delivered::Reply)
                } else {
                    Delivered::Nothing
                }
            }
            Content::Handshake2Frag { part, data } => {
                if let Some((_base, message)) = Self::assemble_frag(&mut self.pending_msg2, counter, part, data)
                    && self.complete_v2(&message)
                {
                    Delivered::Completed
                } else {
                    Delivered::Nothing
                }
            }
            Content::Introduction { typ, content } => Delivered::Introduction { typ, content },
            _ => Delivered::Nothing,
        }
    }

    // ----- for tests

    /// Makes the next handshake of this pair use `e` as its ephemeral
    /// private key. Exists only to reproduce test vectors.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_next_ephemeral_for_tests(&mut self, e: [u8; KEY_LEN]) {
        self.next_ephemeral = Some(Box::new(Zeroizing::new(e)));
    }

    /// Makes the next v2 initiation use `seed` as its ML-KEM-1024 key seed.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_next_kem_seed_for_tests(&mut self, seed: [u8; MLKEM_SEED_LEN]) {
        self.next_kem_seed = Some(Box::new(Zeroizing::new(seed)));
    }

    /// Makes the next v2 response use `m` as its ML-KEM-1024 encaps randomness.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn set_next_encaps_m_for_tests(&mut self, m: [u8; MLKEM_SS_LEN]) {
        self.next_encaps_m = Some(Box::new(Zeroizing::new(m)));
    }

    /// Seals a datagram of any plaintext type, with content of the test's
    /// choosing, in the sealed chain. For tests of what a receiver does
    /// with a type this endpoint never seals, such as `0x04` in a sealed
    /// datagram.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_type_for_tests(&mut self, typ: u8, content: &[u8]) -> Result<PendingPacket, SendError> {
        let seal = self.sealed.seal_type_for_tests(typ, content)?;
        Ok(PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain })
    }

    /// Sends a datagram of any plaintext type, with content of the test's
    /// choosing, in the current session, with the bookkeeping of any
    /// datagram sent there. For tests of what a receiver does with it.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn session_type_for_tests(&mut self, typ: u8, content: &[u8], now: Duration) -> Result<Vec<u8>, SendError> {
        self.tick(now);
        let ack = self.sealed.ack_value();
        let current = self.current.as_mut().ok_or(SendError::NoSession)?;
        let packet = current.send.seal_type_for_tests(typ, ack, content)?;
        debug_assert!(packet.len() >= MIN_PACKET);
        self.sent_in_session();
        Ok(packet)
    }

    /// Seals a datagram of any plaintext type with no padding at all, as no
    /// conformant endpoint does (spec 06), in the sealed chain. For tests
    /// that a receiver opens a packet of any size.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn seal_unpadded_for_tests(&mut self, typ: u8, content: &[u8]) -> Result<PendingPacket, SendError> {
        let seal = self.sealed.seal_unpadded_for_tests(typ, content)?;
        Ok(PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain })
    }

    /// Sends a datagram of any plaintext type with no padding at all in the
    /// current session, with the bookkeeping of any datagram sent there.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn session_unpadded_for_tests(&mut self, typ: u8, content: &[u8], now: Duration) -> Result<Vec<u8>, SendError> {
        self.tick(now);
        let ack = self.sealed.ack_value();
        let current = self.current.as_mut().ok_or(SendError::NoSession)?;
        let packet = current.send.seal_unpadded_for_tests(typ, ack, content)?;
        self.sent_in_session();
        Ok(packet)
    }

    /// Sends a malformed datagram in the current session: a bare
    /// acknowledgement that has content. For tests.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn session_malformed_for_tests(&mut self, now: Duration) -> Result<Vec<u8>, SendError> {
        self.session_type_for_tests(0x00, b"x", now)
    }

    /// The number of AEAD attempts this pair's receive states have made:
    /// the sealed chain and the sessions it holds now. For tests that show
    /// an unknown tag costs none.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn aead_attempts_for_tests(&self) -> u64 {
        let pending = match &self.unfinished {
            Some(Unfinished::Response(response)) => Some(&response.session),
            _ => None,
        };
        let sessions = [self.current.as_ref(), self.previous.as_ref(), pending];
        self.sealed.aead_attempts() + sessions.into_iter().flatten().map(|s| s.recv.aead_attempts()).sum::<u64>()
    }

    /// The identities of the current, the previous and the pending session,
    /// so tests can check the slots by identity.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn session_ids_for_tests(&self) -> [Option<u64>; 3] {
        let pending = match &self.unfinished {
            Some(Unfinished::Response(response)) => Some(response.session.id),
            _ => None,
        };
        [self.current.as_ref().map(|s| s.id), self.previous.as_ref().map(|s| s.id), pending]
    }
}

/// Prints counters and states, never key material.
impl fmt::Debug for Pair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pair")
            .field("side", &self.record.side())
            .field("n", &self.sealed.next_counter())
            .field("a", &self.sealed.acknowledged())
            .field("gate", &self.gate)
            .field("marker", &self.marker)
            .field("answered", &self.answered)
            .field("current", &self.current.is_some())
            .field("previous", &self.previous.is_some())
            .field("unfinished", &self.unfinished())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{Ceremony, VERSION_V1 as VERSION};

    const NAME: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
    const T0: Duration = Duration::from_secs(1_000);

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../tests/vectors/handshake-01.json")).unwrap()
    }

    fn hex32(v: &serde_json::Value) -> [u8; 32] {
        hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
    }

    fn public(e: &[u8; 32]) -> [u8; 32] {
        *PublicKey::from(&StaticSecret::from(*e)).as_bytes()
    }

    /// Spec 02 check 2, Noise half: every value of both handshakes in
    /// `tests/vectors/handshake-01.json`, which was computed by
    /// `tests/vectors/gen_handshake_vector.py`: one with a lo initiator and
    /// one, under `hi_initiator`, with a hi initiator. The packets are
    /// compared in `tests/handshake.rs`.
    #[test]
    fn noise_matches_vector() {
        let top = vector();
        let mut psk = [0u8; 32];
        kdf::kdf(&hex32(&top["ps"]), LABEL_PSK, b"", &mut psk);
        assert_eq!(hex::encode(psk), top["psk"].as_str().unwrap());
        // The first `Split()` output is the initiator's direction.
        let cases = [(&top, Side::Lo, "ss_lo", "ss_hi"), (&top["hi_initiator"], Side::Hi, "ss_hi", "ss_lo")];
        for (v, initiator_side, first, second) in cases {
            let prologue = [VERSION, direction(initiator_side)];
            assert_eq!(hex::encode(prologue), v["prologue"].as_str().unwrap());
            let (e_i, e_r) = (hex32(&v["e_i_private"]), hex32(&v["e_r_private"]));
            assert_eq!(hex::encode(public(&e_i)), v["e_i_public"].as_str().unwrap());
            assert_eq!(hex::encode(public(&e_r)), v["e_r_public"].as_str().unwrap());

            let (initiator, message1) = write_message1(&psk, &prologue, &public(&e_i));
            assert_eq!(hex::encode(message1), v["noise_message_1"].as_str().unwrap());
            let (responder, re) = read_message1(&psk, &prologue, &message1).unwrap();
            assert_eq!(re, public(&e_i));
            let (message2, at_responder) = write_message2(responder, &re, &StaticSecret::from(e_r)).unwrap();
            assert_eq!(hex::encode(message2), v["noise_message_2"].as_str().unwrap());
            let at_initiator = read_message2(&initiator, &StaticSecret::from(e_i), &message2).unwrap();
            for end in [&at_responder, &at_initiator] {
                assert_eq!(hex::encode(end.hash), v["handshake_hash"].as_str().unwrap());
                assert_eq!(hex::encode(&end.secrets.first[..]), v[first].as_str().unwrap());
                assert_eq!(hex::encode(&end.secrets.second[..]), v[second].as_str().unwrap());
            }
        }
        assert_ne!(top["prologue"], top["hi_initiator"]["prologue"]);
    }

    fn snow_builder<'a>(psk: &'a [u8; 32], prologue: &'a [u8; 2]) -> snow::Builder<'a> {
        snow::Builder::new(NAME.parse().unwrap()).psk(0, psk).prologue(prologue)
    }

    /// The hand-written Noise against the `snow` crate, with the same psk,
    /// prologue and fixed ephemeral keys on both: the two messages, the
    /// handshake hash and the raw `Split()` outputs are equal byte for byte.
    #[test]
    fn noise_matches_snow_with_fixed_ephemerals() {
        assert_eq!(NAME.as_bytes(), NOISE_NAME);
        for (seed, prologue) in [(1u8, [VERSION, 0x00]), (2, [VERSION, 0x01]), (3, [7, 0x01])] {
            let psk = kdf::hash(&[seed, 0]);
            let (e_i, e_r) = (kdf::hash(&[seed, 1]), kdf::hash(&[seed, 2]));
            let mut snow_i =
                snow_builder(&psk, &prologue).fixed_ephemeral_key_for_testing_only(&e_i).build_initiator().unwrap();
            let mut snow_r =
                snow_builder(&psk, &prologue).fixed_ephemeral_key_for_testing_only(&e_r).build_responder().unwrap();
            let (mut m1, mut m2, mut payload) = ([0u8; 128], [0u8; 128], [0u8; 128]);
            let len1 = snow_i.write_message(&[], &mut m1).unwrap();
            assert_eq!(snow_r.read_message(&m1[..len1], &mut payload).unwrap(), 0);
            let len2 = snow_r.write_message(&[], &mut m2).unwrap();
            assert_eq!(snow_i.read_message(&m2[..len2], &mut payload).unwrap(), 0);
            assert!(snow_i.is_handshake_finished() && snow_r.is_handshake_finished());

            let (ours_i, message1) = write_message1(&psk, &prologue, &public(&e_i));
            assert_eq!(message1[..], m1[..len1], "message 1");
            let (ours_r, re) = read_message1(&psk, &prologue, &message1).unwrap();
            let (message2, at_responder) = write_message2(ours_r, &re, &StaticSecret::from(e_r)).unwrap();
            assert_eq!(message2[..], m2[..len2], "message 2");
            let at_initiator = read_message2(&ours_i, &StaticSecret::from(e_i), &message2).unwrap();

            let (first, second) = snow_i.dangerously_get_raw_split();
            assert_eq!((first, second), snow_r.dangerously_get_raw_split());
            assert_ne!(first, second);
            for end in [&at_initiator, &at_responder] {
                assert_eq!(end.hash[..], *snow_i.get_handshake_hash());
                assert_eq!(end.hash[..], *snow_r.get_handshake_hash());
                assert_eq!((**end.secrets.first, **end.secrets.second), (first, second));
            }
        }
    }

    /// Interoperation with `snow` choosing its own random ephemeral keys:
    /// our initiator with its responder, and its initiator with our
    /// responder.
    #[test]
    fn noise_interoperates_with_snow() {
        let psk = kdf::hash(b"interop psk");
        let prologue = [VERSION, 0x01];
        let mut payload = [0u8; 128];

        // Our initiator, snow's responder.
        let e_i = kdf::hash(b"interop e_i");
        let (ours, message1) = write_message1(&psk, &prologue, &public(&e_i));
        let mut snow_r = snow_builder(&psk, &prologue).build_responder().unwrap();
        assert_eq!(snow_r.read_message(&message1, &mut payload).unwrap(), 0);
        let mut m2 = [0u8; 128];
        let len2 = snow_r.write_message(&[], &mut m2).unwrap();
        assert_eq!(len2, HANDSHAKE_LEN);
        let end = read_message2(&ours, &StaticSecret::from(e_i), &m2[..len2]).unwrap();
        assert_eq!((**end.secrets.first, **end.secrets.second), snow_r.dangerously_get_raw_split());
        assert_eq!(end.hash[..], *snow_r.get_handshake_hash());

        // Snow's initiator, our responder.
        let mut snow_i = snow_builder(&psk, &prologue).build_initiator().unwrap();
        let mut m1 = [0u8; 128];
        let len1 = snow_i.write_message(&[], &mut m1).unwrap();
        assert_eq!(len1, HANDSHAKE_LEN);
        let (ours, re) = read_message1(&psk, &prologue, &m1[..len1]).unwrap();
        let (message2, end) = write_message2(ours, &re, &StaticSecret::from(kdf::hash(b"interop e_r"))).unwrap();
        assert_eq!(snow_i.read_message(&message2, &mut payload).unwrap(), 0);
        assert_eq!((**end.secrets.first, **end.secrets.second), snow_i.dangerously_get_raw_split());
        assert_eq!(end.hash[..], *snow_i.get_handshake_hash());

        // Snow refuses what this implementation refuses: another psk,
        // another prologue.
        let (_, message1) = write_message1(&kdf::hash(b"other psk"), &prologue, &public(&e_i));
        assert!(snow_builder(&psk, &prologue).build_responder().unwrap().read_message(&message1, &mut payload).is_err());
        assert!(read_message1(&psk, &prologue, &message1).is_none());
        let (_, message1) = write_message1(&psk, &[VERSION, 0x00], &public(&e_i));
        assert!(snow_builder(&psk, &prologue).build_responder().unwrap().read_message(&message1, &mut payload).is_err());
        assert!(read_message1(&psk, &prologue, &message1).is_none());
    }

    #[test]
    fn the_noise_nonce_is_little_endian() {
        assert_eq!(noise_nonce(0), [0u8; 12]);
        assert_eq!(noise_nonce(0x0102), [0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0]);
    }

    // ----- a small harness over two pairs, for the checks below, which
    // need to seal handshake messages of the test's own making.

    fn config() -> Config {
        Config::new(Duration::from_secs(10), Duration::from_secs(60)).unwrap()
    }

    /// Two freshly paired v1 endpoints, `(lo, hi)` (for existing v1 unit tests).
    fn pairs() -> (Pair, Pair) {
        let mut a = Ceremony::start_v1(0, b"").unwrap();
        let mut b = Ceremony::start_v1(0, b"hint").unwrap();
        let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
        let (ra, rb) = (a.complete(&pb).unwrap(), b.complete(&pa).unwrap());
        let (a, b) = (Pair::new(ra, config()).unwrap(), Pair::new(rb, config()).unwrap());
        if a.record.side() == Side::Lo { (a, b) } else { (b, a) }
    }

    fn store(p: &mut Pair) {
        let snapshot = p.to_bytes();
        assert!(p.stored(&snapshot));
    }

    fn release(p: &mut Pair, pending: PendingPacket) -> Vec<u8> {
        store(p);
        p.release(pending).unwrap()
    }

    fn deliver(p: &mut Pair, packet: &[u8]) -> Option<Delivered> {
        match p.receive(packet, T0) {
            Receipt::Opened(opened) => {
                store(p);
                Some(p.deliver(opened, T0).unwrap())
            }
            Receipt::Dropped => None,
            Receipt::Undelivered => panic!("an earlier datagram is undelivered"),
        }
    }

    /// Seals handshake content of the test's choosing in `p`'s chain.
    fn seal_raw(p: &mut Pair, out: Outgoing<'_>) -> Vec<u8> {
        let seal = p.sealed.seal(out, 0).unwrap();
        release(p, PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain })
    }

    fn sealed_data(p: &mut Pair, data: &[u8]) -> Vec<u8> {
        match p.send(data, 0, T0, false).unwrap() {
            Sent::Sealed(pending) => release(p, pending),
            other => panic!("expected a sealed datagram, got {other:?}"),
        }
    }

    fn reply(delivered: Option<Delivered>) -> PendingPacket {
        match delivered {
            Some(Delivered::Reply(pending)) => pending,
            other => panic!("expected a reply, got {other:?}"),
        }
    }

    /// Everything a failed message must leave unchanged: `r`, the
    /// unfinished handshake, the gate and its marker, the session slots
    /// and the next sealed counter.
    type Fingerprint = ((Option<u64>, Option<Handshake>), (GateState, Option<u64>), [Option<u64>; 3], u64);

    fn fingerprint(p: &Pair) -> Fingerprint {
        ((p.answered, p.unfinished()), (p.gate, p.marker), p.session_ids_for_tests(), p.next_counter())
    }

    /// Spec 02 check 3. In this module because the forged messages need the
    /// Noise functions and the pair secret.
    #[test]
    fn check_03_wrong_psk_version_or_direction_fails_noise_processing() {
        let (mut lo, mut hi) = pairs();
        let e = public(&[9u8; 32]);
        let good_psk = lo.psk();
        let good = lo.prologue(Side::Lo);
        let forged: Vec<[u8; HANDSHAKE_LEN]> = vec![
            write_message1(&kdf::hash(b"wrong psk"), &good, &e).1,
            write_message1(&good_psk, &[VERSION + 1, good[1]], &e).1,
            write_message1(&good_psk, &[VERSION, direction(Side::Hi)], &e).1,
        ];
        // With nothing pending at hi, with hi's own initiation pending, and
        // with a response pending at hi.
        for stage in 0..3 {
            if stage == 1 {
                let m1 = hi.initiate(T0).unwrap();
                let _ = release(&mut hi, m1);
                assert_eq!(hi.unfinished(), Some(Handshake::PendingInitiation));
            }
            if stage == 2 {
                // hi's initiation yields to a genuine message 1 from lo.
                let m1 = lo.initiate(T0).unwrap();
                let m1 = release(&mut lo, m1);
                let _unsent_message_2 = reply(deliver(&mut hi, &m1));
                assert_eq!(hi.unfinished(), Some(Handshake::PendingResponse));
            }
            let before = fingerprint(&hi);
            for message in &forged {
                let packet = seal_raw(&mut lo, Outgoing::Handshake1(message));
                assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Nothing)), "stage {stage}");
                assert_eq!(before, fingerprint(&hi), "stage {stage}");
                assert!(!hi.has_session());
                // Each adds to the sealed debt like any well-formed
                // datagram, and the debt is far from W / 2.
                assert!(hi.acknowledge(0, T0).unwrap().is_none());
            }
        }

        // The only datagram failed messages can cause is the bare
        // acknowledgement spec 03 requires at a sealed debt of W / 2.
        let (mut lo, mut hi) = pairs();
        for i in 0..W / 2 {
            assert!(hi.acknowledge(0, T0).unwrap().is_none(), "before message {i}");
            let packet = seal_raw(&mut lo, Outgoing::Handshake1(&forged[0]));
            assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Nothing)));
        }
        assert!(matches!(hi.acknowledge(0, T0).unwrap(), Some(Acknowledgement::Sealed(_))));
        assert!(hi.acknowledge(0, T0).unwrap().is_none());
        assert_eq!((hi.answered, hi.unfinished()), (None, None));
    }

    /// A Noise message 1 for `e_public` whose payload is `payload`.
    fn message1_with_payload(psk: &[u8; 32], prologue: &[u8; 2], e_public: &[u8; 32], payload: &[u8]) -> Vec<u8> {
        let mut state = Symmetric::start(prologue);
        state.mix_key_and_hash(psk);
        state.mix_hash(e_public);
        state.mix_key(e_public);
        let mut message = e_public.to_vec();
        message.extend_from_slice(&state.encrypt_and_hash(payload));
        message
    }

    /// Spec 02 check 4, first half. In this module because it needs a Noise
    /// message with a payload, which the public API cannot make. Such a
    /// message is longer than 48 bytes, so inside a sealed datagram spec 03
    /// already drops it as malformed; the Noise functions refuse it too.
    #[test]
    fn check_04_a_non_empty_payload_is_rejected() {
        let psk = kdf::hash(b"psk");
        let prologue = [VERSION, 0x00];
        let (e_i, e_r) = ([5u8; 32], [6u8; 32]);
        let empty = message1_with_payload(&psk, &prologue, &public(&e_i), &[]);
        assert_eq!(empty[..], write_message1(&psk, &prologue, &public(&e_i)).1[..]);
        assert!(read_message1(&psk, &prologue, &empty).is_some());
        for payload in [&[0u8][..], &[1, 2, 3]] {
            let message = message1_with_payload(&psk, &prologue, &public(&e_i), payload);
            // It authenticates, so snow accepts it and returns the payload...
            let mut out = [0u8; 64];
            let mut snow_r = snow_builder(&psk, &prologue).build_responder().unwrap();
            assert_eq!(snow_r.read_message(&message, &mut out).unwrap(), payload.len());
            // ...and this implementation rejects it.
            assert!(read_message1(&psk, &prologue, &message).is_none());
        }
        assert!(read_message1(&psk, &prologue, &empty[..47]).is_none());

        // The same for message 2, made by snow with a payload.
        let (initiator, message1) = write_message1(&psk, &prologue, &public(&e_i));
        let mut out = [0u8; 64];
        let mut m2 = [0u8; 128];
        let mut snow_r =
            snow_builder(&psk, &prologue).fixed_ephemeral_key_for_testing_only(&e_r).build_responder().unwrap();
        snow_r.read_message(&message1, &mut out).unwrap();
        let len = snow_r.write_message(b"x", &mut m2).unwrap();
        assert_eq!(len, HANDSHAKE_LEN + 1);
        assert!(read_message2(&initiator, &StaticSecret::from(e_i), &m2[..len]).is_none());
        let mut snow_r =
            snow_builder(&psk, &prologue).fixed_ephemeral_key_for_testing_only(&e_r).build_responder().unwrap();
        snow_r.read_message(&message1, &mut out).unwrap();
        let len = snow_r.write_message(&[], &mut m2).unwrap();
        assert!(read_message2(&initiator, &StaticSecret::from(e_i), &m2[..len]).is_some());
    }

    /// Spec 02 check 4, second half. In this module because the message 1
    /// must authenticate under the real psk while carrying a low-order key.
    #[test]
    fn check_04_an_all_zero_diffie_hellman_result_creates_nothing() {
        // Low-order points: zero, one, and a point of order 8.
        let low_order: [[u8; 32]; 3] = [
            [0u8; 32],
            core::array::from_fn(|i| u8::from(i == 0)),
            hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800").unwrap().try_into().unwrap(),
        ];
        for point in low_order {
            // Nothing pending at the responder.
            let (mut lo, mut hi) = pairs();
            let message = write_message1(&lo.psk(), &lo.prologue(Side::Lo), &point).1;
            // It passes Noise processing: only the Diffie-Hellman step stops it.
            assert!(read_message1(&hi.psk(), &hi.prologue(Side::Lo), &message).is_some());
            let packet = seal_raw(&mut lo, Outgoing::Handshake1(&message));
            assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Nothing)));
            assert_eq!((hi.answered, hi.unfinished(), hi.next_counter()), (None, None, 0));
            assert!(!hi.has_session());

            // The hi side's own initiation is pending: it does not yield.
            let m1 = hi.initiate(T0).unwrap();
            let _ = release(&mut hi, m1);
            let before = fingerprint(&hi);
            let packet = seal_raw(&mut lo, Outgoing::Handshake1(&message));
            assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Nothing)));
            assert_eq!(before, fingerprint(&hi));
            assert_eq!((hi.answered, hi.unfinished(), hi.gate), (None, Some(Handshake::PendingInitiation), GateState::Pending));

            // A message 2 with such a key leaves an initiation pending.
            let mut forged = [0u8; HANDSHAKE_LEN];
            forged[..32].copy_from_slice(&point);
            let packet = seal_raw(&mut lo, Outgoing::Handshake2(&forged));
            assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Nothing)));
            assert_eq!(before, fingerprint(&hi));
        }
    }

    /// Spec 02 check 8. In this module because the failing message 2 must
    /// be sealed in the responder's chain with content of the test's making.
    #[test]
    fn check_08_a_failed_message_2_leaves_the_initiation_able_to_complete() {
        let (mut lo, mut hi) = pairs();
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let genuine = reply(deliver(&mut hi, &m1));
        let genuine = release(&mut hi, genuine);
        // Arbitrary bytes, and a well-made message 2 that answers another
        // initiation, each sealed by the responder after the genuine one.
        let (psk, prologue) = (hi.psk(), hi.prologue(Side::Lo));
        let other_e = public(&[1; 32]);
        let (state, re) = read_message1(&psk, &prologue, &write_message1(&psk, &prologue, &other_e).1).unwrap();
        let other = write_message2(state, &re, &StaticSecret::from([2u8; 32])).unwrap().0;
        for content in [[0x5au8; HANDSHAKE_LEN], other] {
            let before = fingerprint(&lo);
            let packet = seal_raw(&mut hi, Outgoing::Handshake2(&content));
            assert!(matches!(deliver(&mut lo, &packet), Some(Delivered::Nothing)));
            assert_eq!(before, fingerprint(&lo));
            assert_eq!((lo.unfinished(), lo.gate), (Some(Handshake::PendingInitiation), GateState::Pending));
            assert!(!lo.has_session());
        }
        assert!(matches!(deliver(&mut lo, &genuine), Some(Delivered::Completed)));
        assert!(lo.has_session() && lo.unfinished().is_none());
        assert_eq!(lo.gate, GateState::Open);
    }

    /// Spec 02 "When a session ends": a session whose send counter is
    /// exhausted is discarded. Needs the counter, which is not public.
    #[test]
    fn an_exhausted_session_counter_discards_the_session() {
        let (mut lo, mut hi) = pairs();
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let m2 = reply(deliver(&mut hi, &m1));
        let m2 = release(&mut hi, m2);
        assert!(matches!(deliver(&mut lo, &m2), Some(Delivered::Completed)));
        lo.current.as_mut().unwrap().send.set_counter_for_tests(u64::from(u32::MAX) - 1);
        assert!(matches!(lo.send(b"second last", 0, T0, false), Ok(Sent::Session(_))));
        assert!(lo.has_session());
        assert!(matches!(lo.send(b"last", 0, T0, false), Ok(Sent::Session(_))));
        assert!(!lo.has_session(), "discarded with the last counter allocated");
    }

    /// Spec 03 check 18. In this module because it needs an endpoint one
    /// counter short of `a + 2W`, which only raw seals can produce: every
    /// datagram the public API lets the peer open would raise `a`.
    #[test]
    fn spec_03_check_18_message_2_takes_the_place_of_the_acknowledgement() {
        for answered in [true, false] {
            let (mut lo, mut hi) = pairs();
            while hi.next_counter() < 2 * W - 1 {
                let _lost = seal_raw(&mut hi, Outgoing::Handshake1(&[0; HANDSHAKE_LEN]));
            }
            // One short of the debt at which an acknowledgement is owed.
            for _ in 0..W / 2 - 1 {
                let packet = sealed_data(&mut lo, b"x");
                assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Data(_))));
                assert!(hi.acknowledge(0, T0).unwrap().is_none());
            }
            assert_eq!(u64::from(hi.sealed_debt()), W / 2 - 1);
            assert_eq!((hi.next_counter(), hi.acknowledged()), (2 * W - 1, 0), "one counter remains");
            if answered {
                // The datagram that brings the debt to W / 2 is a message 1
                // the endpoint must answer: it seals message 2 and no bare
                // acknowledgement.
                let m1 = lo.initiate(T0).unwrap();
                let m1 = release(&mut lo, m1);
                let m2 = reply(deliver(&mut hi, &m1));
                assert_eq!((hi.sealed_debt(), hi.next_counter()), (0, 2 * W));
                assert!(hi.acknowledge(0, T0).unwrap().is_none());
                // The answer carries the acknowledgement.
                let m2 = release(&mut hi, m2);
                assert!(matches!(deliver(&mut lo, &m2), Some(Delivered::Completed)));
                assert_eq!(lo.acknowledged(), W / 2);
            } else {
                // The contrast: a message 1 that is not answered leaves the
                // debt, and the last counter goes to a bare acknowledgement.
                let forged = write_message1(&kdf::hash(b"wrong psk"), &lo.prologue(Side::Lo), &public(&[9; 32])).1;
                let packet = seal_raw(&mut lo, Outgoing::Handshake1(&forged));
                assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Nothing)));
                assert_eq!(u64::from(hi.sealed_debt()), W / 2);
                assert!(matches!(hi.acknowledge(0, T0).unwrap(), Some(Acknowledgement::Sealed(_))));
                assert_eq!((hi.sealed_debt(), hi.next_counter()), (0, 2 * W));
            }
        }
    }

    /// Spec 03, "Acknowledging": the content of a datagram is processed
    /// before its debt is tested. The sealed debt rises when the datagram
    /// opens, so `acknowledge` called between `receive` and `deliver` must
    /// not spend the last counter on a bare acknowledgement: the content
    /// may be a message 1, whose answer needs it. QA finding H7.
    #[test]
    fn no_bare_acknowledgement_while_an_opened_datagram_is_undelivered() {
        let (mut lo, mut hi) = pairs();
        while hi.next_counter() < 2 * W - 1 {
            let _lost = seal_raw(&mut hi, Outgoing::Handshake1(&[0; HANDSHAKE_LEN]));
        }
        for _ in 0..W / 2 - 1 {
            let packet = sealed_data(&mut lo, b"x");
            assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Data(_))));
        }
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let Receipt::Opened(opened) = hi.receive(&m1, T0) else { panic!("message 1 did not open") };
        store(&mut hi);
        assert_eq!(u64::from(hi.sealed_debt()), W / 2, "the debt is already at the threshold");
        assert_eq!((hi.next_counter(), hi.acknowledged()), (2 * W - 1, 0), "one counter remains");
        // Asked too early, the pair seals nothing, however often.
        for _ in 0..3 {
            assert!(hi.acknowledge(0, T0).unwrap().is_none());
        }
        assert_eq!(hi.next_counter(), 2 * W - 1);
        // So message 1 is answered, and the answer is the acknowledgement.
        let Delivered::Reply(m2) = hi.deliver(opened, T0).unwrap() else { panic!("message 1 was not answered") };
        assert_eq!((hi.sealed_debt(), hi.next_counter()), (0, 2 * W));
        assert!(hi.acknowledge(0, T0).unwrap().is_none());
        let m2 = release(&mut hi, m2);
        assert!(matches!(deliver(&mut lo, &m2), Some(Delivered::Completed)));

        // The acknowledgement is held back only while the datagram is
        // undelivered: one that `deliver` gave back still holds it, and one
        // that is delivered or dropped does not.
        for dropped in [true, false] {
            let (mut lo, mut hi) = pairs();
            for _ in 0..W / 2 - 1 {
                let packet = sealed_data(&mut lo, b"x");
                assert!(matches!(deliver(&mut hi, &packet), Some(Delivered::Data(_))));
            }
            let packet = sealed_data(&mut lo, b"the last");
            let Receipt::Opened(opened) = hi.receive(&packet, T0) else { panic!("did not open") };
            assert_eq!(u64::from(hi.sealed_debt()), W / 2);
            assert!(hi.acknowledge(0, T0).unwrap().is_none());
            let opened = hi.deliver(opened, T0).expect_err("the open is not stored yet");
            assert!(hi.acknowledge(0, T0).unwrap().is_none(), "given back, it is still undelivered");
            if dropped {
                drop(opened);
            } else {
                store(&mut hi);
                assert!(matches!(hi.deliver(opened, T0), Ok(Delivered::Data(_))));
            }
            assert!(matches!(hi.acknowledge(0, T0).unwrap(), Some(Acknowledgement::Sealed(_))), "dropped: {dropped}");
            assert!(hi.acknowledge(0, T0).unwrap().is_none());
        }
    }

    /// Spec 02, "Start gate": "Completion sets the state to open", whatever
    /// `a` is. A genuine message 2 whose datagram carries an `ack` that is
    /// not above the marker (only a faulty peer seals one) completes the
    /// handshake and leaves an open gate, a marker `a` has not passed and
    /// the wait as it was. That state is written, and `from_bytes` accepts
    /// it. QA finding H6.
    #[test]
    fn completion_opens_the_gate_whatever_the_acknowledgement() {
        let first = config().first_wait_ms;
        let (mut lo, mut hi) = pairs();
        // One attempt times out and the next goes through the closed gate,
        // so the wait is doubled and the marker is 1.
        drop(lo.initiate(T0).unwrap());
        lo.tick(T0 + Duration::from_secs(10));
        let e_i = [7u8; 32];
        lo.set_next_ephemeral_for_tests(e_i);
        let m1 = lo.initiate(T0 + Duration::from_secs(70)).unwrap();
        let m1 = release(&mut lo, m1);
        assert_eq!((lo.marker, lo.wait_ms, lo.gate), (Some(1), first * 2, GateState::Pending));

        // The message 2 that answers it, in a datagram whose `ack` is 0.
        let (psk, prologue) = (hi.psk(), hi.prologue(Side::Lo));
        let (state, re) = read_message1(&psk, &prologue, &write_message1(&psk, &prologue, &public(&e_i)).1).unwrap();
        let message2 = write_message2(state, &re, &StaticSecret::from([8u8; 32])).unwrap().0;
        let seal = hi.sealed.seal_message2_with_ack_for_tests(&message2, 0);
        let faulty = release(&mut hi, PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain });
        assert!(matches!(deliver(&mut lo, &faulty), Some(Delivered::Completed)));
        assert!(lo.has_session() && lo.unfinished().is_none());
        assert_eq!((lo.acknowledged(), lo.marker), (0, Some(1)), "a has not passed the marker");
        assert_eq!((lo.gate, lo.wait_ms, lo.elapsed_ms), (GateState::Open, first * 2, 0));
        // The open gate is a change to write, and what is written restores.
        assert!(lo.needs_store());
        let restored = Pair::from_bytes(&lo.to_bytes(), T0).expect("a state this module produced");
        assert_eq!((restored.gate, restored.wait_ms, restored.elapsed_ms), (GateState::Open, first * 2, 0));
        assert!(restored.gate_allows());
        // Time adds nothing to an open gate.
        lo.tick(T0 + Duration::from_secs(1_000));
        assert_eq!((lo.gate, lo.wait_ms, lo.elapsed_ms), (GateState::Open, first * 2, 0));

        // When `a` does pass the marker, the wait returns to its first
        // value. Here the peer opens message 1 after all; its reply
        // acknowledges 2, and completes nothing.
        let genuine = reply(deliver(&mut hi, &m1));
        let genuine = release(&mut hi, genuine);
        assert!(matches!(deliver(&mut lo, &genuine), Some(Delivered::Nothing)));
        assert_eq!((lo.acknowledged(), lo.gate, lo.wait_ms, lo.elapsed_ms), (2, GateState::Open, first, 0));
        assert!(Pair::from_bytes(&lo.to_bytes(), T0).is_some());
    }

    /// Responder step 4, and "Both sides start at once": a hi side that
    /// cannot seal a reply ignores message 1 and keeps its own initiation.
    /// Needs raw seals to use up the counters.
    #[test]
    fn a_responder_with_no_counter_left_keeps_its_initiation() {
        let (mut lo, mut hi) = pairs();
        let own = hi.initiate(T0).unwrap();
        let own = release(&mut hi, own);
        while hi.can_seal_control() {
            let _lost = seal_raw(&mut hi, Outgoing::Handshake1(&[0; HANDSHAKE_LEN]));
        }
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let before = fingerprint(&hi);
        assert!(matches!(deliver(&mut hi, &m1), Some(Delivered::Nothing)));
        assert_eq!(before, fingerprint(&hi));
        assert_eq!((hi.unfinished(), hi.gate, hi.answered), (Some(Handshake::PendingInitiation), GateState::Pending, None));
        assert_eq!(hi.resend(T0), Some(own), "it keeps sending its own message 1");
    }

    /// Recomputes the trailing hash after a test has edited stored bytes.
    fn rehash(bytes: &mut [u8]) {
        let body = bytes.len() - KEY_LEN;
        let checksum = kdf::hash(&bytes[..body]);
        bytes[body..].copy_from_slice(&checksum);
    }

    fn fresh_record(side: Side) -> PairRecord {
        loop {
            let mut a = Ceremony::start_v1(0, b"").unwrap();
            let b = Ceremony::start_v1(0, b"").unwrap();
            let record = a.complete(b.payload().unwrap()).unwrap();
            if record.side() == side {
                return record;
            }
        }
    }

    /// A lo pair with marker 3, a pending gate and `a` = 3, and a hi pair
    /// with `r` = 3, three opened datagrams and no marker.
    fn marked() -> (Pair, Pair) {
        let (mut lo, mut hi) = pairs();
        for _ in 0..3 {
            let p = sealed_data(&mut lo, b"x");
            deliver(&mut hi, &p).unwrap();
        }
        let p = sealed_data(&mut hi, b"y");
        deliver(&mut lo, &p).unwrap();
        assert_eq!((lo.next_counter(), lo.acknowledged()), (3, 3));
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let m2 = reply(deliver(&mut hi, &m1));
        let _ = release(&mut hi, m2);
        assert_eq!((lo.marker, lo.gate, hi.answered, hi.marker), (Some(3), GateState::Pending, Some(3), None));
        (lo, hi)
    }

    /// `from_bytes` refuses every state this module cannot produce, and no
    /// stored number can make it panic. Needs the private fields.
    #[test]
    fn from_bytes_refuses_impossible_states() {
        let restores = |p: &Pair| Pair::from_bytes(&p.to_bytes(), T0).is_some();
        let first = config().first_wait_ms;
        let (lo, hi) = marked();
        assert!(restores(&lo) && restores(&hi));

        type Edit = Box<dyn Fn(&mut Pair, &mut Pair)>;
        let broken: Vec<(&str, Edit)> = vec![
            ("marker at n", Box::new(|lo, _| lo.marker = Some(4))),
            ("pending with no marker", Box::new(|lo, _| lo.marker = None)),
            ("pending with elapsed time", Box::new(|lo, _| lo.elapsed_ms = 1)),
            ("open with elapsed time", Box::new(|lo, _| (lo.gate, lo.elapsed_ms) = (GateState::Open, 1))),
            ("closed with no marker", Box::new(|_, hi| hi.gate = GateState::Closed)),
            ("a doubled wait with no marker", Box::new(|_, hi| hi.wait_ms *= 2)),
            ("a wait that is no doubling", Box::new(move |lo, _| lo.wait_ms = first * 3)),
            ("a wait below the first", Box::new(move |lo, _| lo.wait_ms = first - 1)),
            ("closed with a above the marker", Box::new(|lo, _| (lo.gate, lo.marker) = (GateState::Closed, Some(2)))),
            ("a doubled wait with a above the marker", Box::new(|lo, _| (lo.wait_ms, lo.marker) = (lo.wait_ms * 2, Some(2)))),
            ("r at h", Box::new(|_, hi| hi.answered = Some(4))),
            ("r at an unopened counter", Box::new(|_, hi| hi.answered = Some(200))),
            ("unconfirmed with opened datagrams", Box::new(|lo, _| lo.record = fresh_record(lo.record.side()))),
            ("a timeout of zero", Box::new(|lo, _| lo.config.timeout_ms = 0)),
            (
                "a timeout over an hour",
                Box::new(|lo, _| {
                    lo.config = Config { timeout_ms: LIFETIME_MS + 1, first_wait_ms: LIFETIME_MS + 1 };
                    lo.wait_ms = LIFETIME_MS + 1;
                }),
            ),
            (
                "a first wait below ten milliseconds",
                Box::new(|lo, _| {
                    lo.config = Config { timeout_ms: 5, first_wait_ms: 9 };
                    lo.wait_ms = 9;
                }),
            ),
            (
                "a first wait below the timeout",
                Box::new(|lo, _| {
                    lo.config.first_wait_ms = lo.config.timeout_ms - 1;
                    lo.wait_ms = lo.config.first_wait_ms;
                }),
            ),
        ];
        for (what, edit) in &broken {
            let (mut lo, mut hi) = marked();
            edit(&mut lo, &mut hi);
            assert!(!(restores(&lo) && restores(&hi)), "{what}");
        }
        // An open gate with a marker and nothing ever opened from the peer:
        // a gate that has left its first state opens again only by a
        // message 2 that opened or an `ack` that passed the marker.
        let (mut lo, _) = pairs();
        drop(lo.initiate(T0).unwrap());
        assert_eq!((lo.marker, lo.gate, lo.sealed.ack_value()), (Some(0), GateState::Pending, 0));
        assert!(restores(&lo));
        lo.gate = GateState::Open;
        assert!(!restores(&lo), "open with a marker and nothing opened");
        // With something opened, an open gate whose marker `a` has not
        // passed, and a doubled wait with it, is a state this module
        // produces: see `completion_opens_the_gate_whatever_the_acknowledgement`.
        let (mut lo, _) = marked();
        assert_eq!((lo.acknowledged(), lo.marker), (3, Some(3)));
        (lo.gate, lo.wait_ms) = (GateState::Open, first * 8);
        // The initiation at the marker is the last thing sealed, so the
        // message 2 that opened the gate is still owed for (confirmation
        // round, S3): with no debt the state is refused.
        assert_eq!((lo.next_counter(), lo.sealed_debt()), (4, 0));
        assert!(!restores(&lo), "open below the marker with nothing owed");
        lo.sealed.set_debt_for_tests(1);
        assert!(restores(&lo));
        // Edits that describe states the module can reach are accepted: a
        // doubled wait and a closed gate with elapsed time, while `a` is
        // not above the marker.
        let (mut lo, _) = marked();
        assert_eq!((lo.acknowledged(), lo.marker), (3, Some(3)));
        (lo.wait_ms, lo.gate, lo.elapsed_ms) = (first * 4, GateState::Closed, 77);
        assert!(restores(&lo));
        // The marker is 3, so the wait was doubled at most 3 times. A wait
        // that stopped doubling at the largest number took 49 doublings:
        // `the_gate_wait_saturates` reaches it, and it restores there.
        lo.wait_ms = first * 8;
        assert!(restores(&lo), "three doublings and a marker of 3");
        lo.wait_ms = first * 16;
        assert!(!restores(&lo), "four doublings and a marker of 3");
        lo.wait_ms = u64::MAX;
        assert!(!restores(&lo), "a wait at the largest number and a marker of 3");

        // An answered counter with nothing sealed.
        let (mut lo, mut hi) = pairs();
        let p = sealed_data(&mut lo, b"x");
        deliver(&mut hi, &p).unwrap();
        hi.answered = Some(0);
        assert!(!restores(&hi));

        // Crafted bytes. The header is: format, side, version, state, caps,
        // hints length, hints, PS, then the numbers.
        let (lo, hi) = marked();
        let good = lo.to_bytes().to_vec();
        assert!(Pair::from_bytes(&good, T0).is_some());
        let numbers = 6 + lo.record.peer_hints().len() + KEY_LEN;
        // timeout, first wait, gate (1), marker flag (1), marker, r flag
        // (1), r, wait, elapsed: each 8-byte number at extreme values.
        for offset in [numbers, numbers + 8, numbers + 18, numbers + 27, numbers + 35, numbers + 43] {
            for value in [u64::MAX, u64::MAX - 1, 1 << 63, 1 << 40] {
                let mut bytes = good.clone();
                bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
                rehash(&mut bytes);
                // None of these is a state the module can reach. A gate
                // wait at the largest number is one only with a marker of
                // 49 or more, and this marker is 3.
                assert!(Pair::from_bytes(&bytes, T0).is_none(), "offset {offset} value {value}");
            }
        }
        // A wrong value in each one-byte field.
        let one_byte = [(0, 2u8), (1, 2), (2, 0), (2, 2), (3, 0), (3, 2), (5, 65), (5, 255), (numbers + 16, 3), (numbers + 17, 2), (numbers + 26, 2)];
        for (offset, value) in one_byte {
            let mut bytes = good.clone();
            bytes[offset] = value;
            rehash(&mut bytes);
            assert!(Pair::from_bytes(&bytes, T0).is_none(), "offset {offset} value {value}");
        }
        // A marker value under the "no marker" flag.
        let mut bytes = hi.to_bytes().to_vec();
        let at = 6 + hi.record.peer_hints().len() + KEY_LEN + 17;
        assert_eq!(bytes[at], 0);
        bytes[at + 8] = 1;
        rehash(&mut bytes);
        assert!(Pair::from_bytes(&bytes, T0).is_none());
        // Truncation at every length, with and without a matching hash.
        for cut in 0..good.len() {
            let mut bytes = good[..cut].to_vec();
            assert!(Pair::from_bytes(&bytes, T0).is_none(), "cut at {cut}");
            if cut >= KEY_LEN {
                rehash(&mut bytes);
                assert!(Pair::from_bytes(&bytes, T0).is_none(), "cut at {cut}, rehashed");
            }
        }
        let mut extra = good.clone();
        extra.push(0);
        assert!(Pair::from_bytes(&extra, T0).is_none());
        // The helper itself produces acceptable bytes when nothing is wrong.
        let mut bytes = good.clone();
        rehash(&mut bytes);
        assert!(Pair::from_bytes(&bytes, T0).is_some());

        assert_eq!((doublings(60_000, 60_000), doublings(60_000, 120_000), doublings(1, 1 << 63)), (Some(0), Some(1), Some(63)));
        // 60 000 doubled 48 times is still below the largest number, and
        // the 49th doubling stops there.
        assert_eq!((doublings(60_000, 60_000 << 48), doublings(60_000, u64::MAX)), (Some(48), Some(49)));
        assert_eq!((doublings(60_000, 60_001), doublings(60_000, 59_999), doublings(60_000, 0)), (None, None, None));
        assert_eq!((doublings(u64::MAX, u64::MAX), doublings(u64::MAX - 1, u64::MAX)), (Some(0), Some(1)));
    }

    /// The gate wait stops doubling at the largest number instead of
    /// wrapping, and elapsed time stops there too. The wait gets there the
    /// only way there is: one initiation through a closed gate for each
    /// doubling, 49 of them from a first wait of one minute.
    #[test]
    fn the_gate_wait_saturates() {
        let (mut lo, _) = pairs();
        let first = config().first_wait_ms;
        let mut now = T0;
        drop(lo.initiate(now).unwrap());
        let mut doubled = 0u32;
        while lo.wait_ms < u64::MAX {
            now += Duration::from_secs(10);
            lo.tick(now);
            assert_eq!((lo.gate, lo.elapsed_ms), (GateState::Closed, 0));
            // The whole wait must run, however long it has become.
            now += Duration::from_millis(lo.wait_ms);
            assert_eq!(lo.initiate(now - Duration::from_millis(1)).unwrap_err(), SendError::GateClosed);
            let before = lo.wait_ms;
            drop(lo.initiate(now).unwrap());
            doubled += 1;
            assert_eq!(lo.wait_ms, before.saturating_mul(2));
            assert_eq!(doublings(first, lo.wait_ms), Some(u64::from(doubled)));
            assert!(Pair::from_bytes(&lo.to_bytes(), now).is_some(), "after {doubled} doublings");
        }
        assert_eq!((doubled, lo.marker, lo.next_counter()), (49, Some(49), 50));
        for _ in 0..2 {
            now += Duration::from_secs(20);
            lo.tick(now);
            assert_eq!(lo.gate, GateState::Closed);
            lo.elapsed_ms = u64::MAX;
            lo.tick(now + Duration::from_secs(1));
            assert_eq!(lo.elapsed_ms, u64::MAX);
            assert!(Pair::from_bytes(&lo.to_bytes(), now).is_some(), "closed, with elapsed time at the largest number");
            drop(lo.initiate(now).unwrap());
            assert_eq!(lo.wait_ms, u64::MAX);
            assert!(Pair::from_bytes(&lo.to_bytes(), now).is_some());
        }
    }

    // ----- second QA pass

    /// A whole handshake with every packet delivered: `i` initiates, `r`
    /// answers and, on `i`'s first session datagram, promotes.
    fn handshake(i: &mut Pair, r: &mut Pair) {
        let m1 = i.initiate(T0).unwrap();
        let m1 = release(i, m1);
        let m2 = reply(deliver(r, &m1));
        let m2 = release(r, m2);
        assert!(matches!(deliver(i, &m2), Some(Delivered::Completed)));
        let Some(Acknowledgement::Session(first)) = i.acknowledge(0, T0).unwrap() else {
            panic!("a session datagram at once")
        };
        assert!(matches!(deliver(r, &first), Some(Delivered::Nothing)));
        assert!(i.has_session() && r.has_session() && r.unfinished().is_none());
    }

    fn session_data(p: &mut Pair, data: &[u8]) -> Vec<u8> {
        match p.send(data, 0, T0, false).unwrap() {
            Sent::Session(packet) => packet,
            other => panic!("expected a session datagram, got {other:?}"),
        }
    }

    /// The last session counter, `2^32 - 1`.
    const LAST: u64 = u32::MAX as u64;

    /// Second QA pass, R2, first case. A session whose receive counter is
    /// exhausted is discarded in whichever slot it is: here the previous
    /// one, with a lower counter still unopened.
    #[test]
    fn r2_a_previous_session_is_discarded_when_its_last_counter_opens() {
        let (mut lo, mut hi) = pairs();
        handshake(&mut lo, &mut hi);
        // The last three counters of hi's direction.
        hi.current.as_mut().unwrap().send.set_counter_for_tests(LAST - 2);
        lo.current.as_mut().unwrap().recv.set_window_for_tests(LAST - 2);
        let last_three: Vec<Vec<u8>> = (0..3).map(|_| session_data(&mut hi, b"near the end")).collect();
        assert!(!hi.has_session(), "the sender discards it with the last counter allocated");
        // lo opens the second of them: the first stays unopened below it.
        assert!(matches!(deliver(&mut lo, &last_three[1]), Some(Delivered::Data(_))));
        let old = lo.session_ids_for_tests()[0];
        assert!(old.is_some());

        // A new initiation completes, so that session is now the previous.
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let m2 = reply(deliver(&mut hi, &m1));
        let m2 = release(&mut hi, m2);
        assert!(matches!(deliver(&mut lo, &m2), Some(Delivered::Completed)));
        let new = lo.session_ids_for_tests()[0];
        assert_eq!(lo.session_ids_for_tests(), [new, old, None]);

        // Its last counter opens, before anything opened in the new one.
        let Receipt::Opened(opened) = lo.receive(&last_three[2], T0) else { panic!("did not open") };
        assert_eq!(lo.session_ids_for_tests(), [new, None, None], "discarded when its last counter opened");
        assert!(matches!(lo.deliver(opened, T0), Ok(Delivered::Data(_))), "the datagram itself is delivered");
        // The lower counter that never opened cannot open now.
        assert!(matches!(lo.receive(&last_three[0], T0), Receipt::Dropped));
        // The current session's run was not restarted by any of this: the
        // one datagram sent in it is still the whole run.
        assert!(lo.acknowledge(0, T0).unwrap().is_some());
        assert_eq!(lo.current.as_ref().unwrap().run, 1);
    }

    /// Second QA pass, R2, second case. A malformed datagram promotes
    /// nothing, restarts no run and adds no debt, but it has used its
    /// counter: at the last counter the session is discarded all the same.
    #[test]
    fn r2_a_malformed_datagram_at_the_last_counter_discards_the_session() {
        // In the current session. First the contrast, away from the end.
        let (mut lo, mut hi) = pairs();
        handshake(&mut lo, &mut hi);
        let _lost = session_data(&mut lo, b"lost");
        assert_eq!((lo.current.as_ref().unwrap().run, lo.current.as_ref().unwrap().debt), (2, 0));
        let early = hi.current.as_mut().unwrap().send.seal_malformed_for_tests(0).unwrap();
        assert!(matches!(deliver(&mut lo, &early), Some(Delivered::Nothing)));
        assert!(lo.has_session());
        assert_eq!((lo.current.as_ref().unwrap().run, lo.current.as_ref().unwrap().debt), (2, 0), "no run restart, no debt");

        let (mut lo, mut hi) = pairs();
        handshake(&mut lo, &mut hi);
        hi.current.as_mut().unwrap().send.set_counter_for_tests(LAST - 1);
        lo.current.as_mut().unwrap().recv.set_window_for_tests(LAST - 1);
        let good = session_data(&mut hi, b"second last");
        let malformed = hi.current.as_mut().unwrap().send.seal_malformed_for_tests(0).unwrap();
        assert!(matches!(deliver(&mut lo, &good), Some(Delivered::Data(_))));
        assert!(lo.has_session());
        let Receipt::Opened(opened) = lo.receive(&malformed, T0) else { panic!("did not open") };
        assert!(!lo.has_session(), "the last counter is used: the session is gone");
        assert!(matches!(lo.deliver(opened, T0), Ok(Delivered::Nothing)));
        assert!(matches!(lo.send(b"x", 0, T0, false), Ok(Sent::Sealed(_))), "nothing is sent on it");

        // A well-formed datagram at the last counter is delivered, and the
        // session is discarded as well.
        let (mut lo, mut hi) = pairs();
        handshake(&mut lo, &mut hi);
        hi.current.as_mut().unwrap().send.set_counter_for_tests(LAST);
        lo.current.as_mut().unwrap().recv.set_window_for_tests(LAST);
        let last = session_data(&mut hi, b"the last");
        assert!(matches!(deliver(&mut lo, &last), Some(Delivered::Data(_))));
        assert!(!lo.has_session());

        // In the pending session: malformed, so no promotion; exhausted, so
        // the pending response is discarded with its stored message 2.
        for well_formed in [false, true] {
            let (mut lo, mut hi) = pairs();
            let m1 = lo.initiate(T0).unwrap();
            let m1 = release(&mut lo, m1);
            let m2 = reply(deliver(&mut hi, &m1));
            let m2 = release(&mut hi, m2);
            assert!(matches!(deliver(&mut lo, &m2), Some(Delivered::Completed)));
            lo.current.as_mut().unwrap().send.set_counter_for_tests(LAST);
            let Some(Unfinished::Response(response)) = &mut hi.unfinished else { panic!("no pending response") };
            response.session.recv.set_window_for_tests(LAST);
            let packet = if well_formed {
                session_data(&mut lo, b"the last")
            } else {
                lo.current.as_mut().unwrap().send.seal_malformed_for_tests(0).unwrap()
            };
            assert!(hi.resend(T0).is_some(), "message 2 is still stored");
            let Receipt::Opened(opened) = hi.receive(&packet, T0) else { panic!("did not open") };
            assert_eq!(hi.session_ids_for_tests(), [None, None, None], "well formed: {well_formed}");
            assert_eq!(hi.unfinished(), None);
            drop(opened);
            assert!(hi.resend(T0).is_none(), "the stored message 2 went with it");
        }
    }

    /// Second QA pass, R4: a session datagram refused because an open is
    /// not stored allocates no counter and leaves the run and the debt as
    /// they were.
    #[test]
    fn r4_a_refused_session_datagram_allocates_nothing() {
        let (mut lo, mut hi) = pairs();
        handshake(&mut lo, &mut hi);
        let state = |p: &Pair| (p.current.as_ref().unwrap().run, p.current.as_ref().unwrap().debt);
        // hi has sent two datagrams in the session, at counters 0 and 1;
        // then it has opened three.
        for with_debt in [false, true] {
            if with_debt {
                for _ in 0..3 {
                    let p = session_data(&mut lo, b"x");
                    deliver(&mut hi, &p).unwrap();
                }
            } else {
                for _ in 0..2 {
                    let _lost = session_data(&mut hi, b"lost");
                }
            }
            let before = state(&hi);
            assert_eq!(before, if with_debt { (0, 3) } else { (2, 0) });
            // A sealed datagram opens at hi and is not stored.
            let sealed = seal_raw(&mut lo, Outgoing::Data(b"sealed"));
            let Receipt::Opened(opened) = hi.receive(&sealed, T0) else { panic!("did not open") };
            drop(opened);
            assert!(hi.needs_store());
            for _ in 0..3 {
                assert_eq!(hi.send(b"refused", 0, T0, false).unwrap_err(), SendError::StoreFirst);
                assert!(hi.acknowledge(0, T0).unwrap().is_none(), "nothing is owed in the session");
            }
            assert_eq!(state(&hi), before, "the run and the debt are as they were");
            // The next datagram, once stored, is at the next counter.
            let next = if with_debt { 3 } else { 2 };
            store(&mut hi);
            let packet = session_data(&mut hi, b"sent");
            assert!(lo.current.as_ref().unwrap().recv.has_entry(next));
            deliver(&mut lo, &packet).unwrap();
            assert!(!lo.current.as_ref().unwrap().recv.has_entry(next), "no counter was allocated by a refusal");
        }
    }

    /// Second QA pass, R5: the reviewer's witness states. Each is a state
    /// this module produced with the one change the witness makes, and each
    /// is refused beside a neighbour that is accepted.
    #[test]
    fn from_bytes_refuses_the_witness_states() {
        let restores = |p: &Pair| Pair::from_bytes(&p.to_bytes(), T0).is_some();
        let first = config().first_wait_ms;

        // `n=1, a=1, h=0`: an acknowledgement, and nothing ever opened.
        let (mut lo, _) = pairs();
        let _unsent = sealed_data(&mut lo, b"x");
        assert!(restores(&lo));
        assert!(lo.sealed.apply_ack(1));
        assert_eq!((lo.next_counter(), lo.acknowledged(), lo.sealed.ack_value()), (1, 1, 0));
        assert!(!restores(&lo), "a = 1 with h = 0");

        // `n=1, m=0`, pending, the wait doubled: counter 0 is the first
        // initiation, and only a later one can go through a closed gate.
        let (mut lo, _) = pairs();
        drop(lo.initiate(T0).unwrap());
        assert_eq!((lo.next_counter(), lo.marker, lo.gate), (1, Some(0), GateState::Pending));
        assert!(restores(&lo));
        lo.wait_ms = first * 2;
        assert!(!restores(&lo), "one doubling with a marker of 0");

        // `n=1, m=0, r=0, h=1, a=0`, pending, no debt: one outgoing counter
        // for both a message 1 and a message 2.
        let (mut lo, mut hi) = pairs();
        drop(lo.initiate(T0).unwrap());
        let p = sealed_data(&mut hi, b"y");
        deliver(&mut lo, &p).unwrap();
        lo.sealed.set_debt_for_tests(0);
        assert_eq!((lo.next_counter(), lo.marker, lo.sealed.ack_value(), lo.acknowledged()), (1, Some(0), 1, 0));
        assert!(restores(&lo));
        lo.answered = Some(0);
        assert!(!restores(&lo), "message 1 and message 2 at one counter");
        // With a second counter used there is room for both.
        let _unsent = sealed_data(&mut lo, b"x");
        assert_eq!(lo.next_counter(), 2);
        assert!(restores(&lo));

        // `n=2, m=1, r=0, h=1, a=0`, open: the one datagram that opened was
        // the answered message 1, so no message 2 opened this gate.
        let (mut lo, mut hi) = pairs();
        let _unsent = sealed_data(&mut lo, b"x");
        drop(lo.initiate(T0).unwrap());
        let p = sealed_data(&mut hi, b"y");
        deliver(&mut lo, &p).unwrap();
        lo.sealed.set_debt_for_tests(0);
        lo.answered = Some(0);
        assert_eq!((lo.next_counter(), lo.marker, lo.sealed.ack_value(), lo.acknowledged()), (2, Some(1), 1, 0));
        assert!(restores(&lo), "pending, these numbers are consistent");
        lo.gate = GateState::Open;
        assert!(!restores(&lo), "open, with no datagram that can have been message 2");
        // A second datagram of the peer's is room for one.
        let p = sealed_data(&mut hi, b"y");
        deliver(&mut lo, &p).unwrap();
        assert_eq!((lo.sealed.ack_value(), lo.sealed_debt()), (2, 1));
        assert!(restores(&lo));

        // `r=0, h=1` with a sealed debt of 1: sealing the answer cleared
        // the debt, and nothing has opened since.
        let (mut lo, mut hi) = pairs();
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let _m2 = reply(deliver(&mut hi, &m1));
        assert_eq!((hi.answered, hi.sealed.ack_value(), hi.sealed_debt()), (Some(0), 1, 0));
        assert!(restores(&hi));
        hi.sealed.set_debt_for_tests(1);
        assert!(!restores(&hi), "a debt of 1 with only the answered message 1 opened");
        // The same debt with no answer is a state the module produces.
        let (mut lo, mut hi) = pairs();
        let p = sealed_data(&mut lo, b"x");
        deliver(&mut hi, &p).unwrap();
        assert_eq!((hi.answered, hi.sealed.ack_value(), hi.sealed_debt()), (None, 1, 1));
        assert!(restores(&hi));
    }

    /// Whether what `p` would write restores, and what the restart leaves
    /// restores again.
    #[track_caller]
    fn restores(p: &Pair, what: &str) {
        let Some(restored) = Pair::from_bytes(&p.to_bytes(), T0) else { panic!("{what}: {p:?} does not restore") };
        assert!(Pair::from_bytes(&restored.to_bytes(), T0).is_some(), "{what}: after a restart, {restored:?}");
    }

    /// Receives and delivers a packet that must open, checking that the
    /// state restores after the receive and after the delivery.
    #[track_caller]
    fn step(p: &mut Pair, packet: &[u8], now: Duration, what: &str) -> Delivered {
        let Receipt::Opened(opened) = p.receive(packet, now) else { panic!("{what}: did not open") };
        restores(p, what);
        store(p);
        let delivered = p.deliver(opened, now).unwrap();
        restores(p, what);
        delivered
    }

    /// Second QA pass, R5: `from_bytes` accepts every state the module
    /// produces. The pairs are driven through the extreme histories the
    /// added conditions are about, and the state is restored at every step.
    #[test]
    fn every_state_of_a_legitimate_history_restores() {
        let first = config().first_wait_ms;
        let ten = Duration::from_secs(10);

        // A. The first initiation; then timeouts and doublings until the
        // wait stops at the largest number, and on until no counter is
        // left: 128 initiations with nothing acknowledged.
        let (mut lo, mut hi) = pairs();
        restores(&lo, "fresh");
        let mut now = T0;
        let pending = lo.initiate(now).unwrap();
        restores(&lo, "the first initiation");
        let mut m1s = vec![release(&mut lo, pending)];
        loop {
            now += ten;
            lo.tick(now);
            assert_eq!(lo.gate, GateState::Closed);
            restores(&lo, "timed out");
            now += Duration::from_millis(lo.wait_ms);
            lo.tick(now);
            assert_eq!(lo.elapsed_ms, lo.wait_ms);
            restores(&lo, "the wait has run");
            match lo.initiate(now) {
                Ok(pending) => {
                    restores(&lo, "through the closed gate");
                    m1s.push(release(&mut lo, pending));
                }
                Err(e) => {
                    assert_eq!(e, SendError::Seal(SealError::NoCredit));
                    break;
                }
            }
        }
        assert_eq!((lo.next_counter(), lo.acknowledged(), lo.marker, lo.wait_ms), (2 * W, 0, Some(2 * W - 1), u64::MAX));
        restores(&lo, "no counter left");
        // The peer opens the newest message 1 first and answers it: its
        // window jumps, and `r` is 127. The older ones then open below `r`,
        // and their debt is settled by bare acknowledgements.
        let Delivered::Reply(m2) = step(&mut hi, &m1s[127], now, "message 1 at counter 127") else { panic!("no reply") };
        let m2 = release(&mut hi, m2);
        assert_eq!((hi.answered, hi.sealed.ack_value(), hi.next_counter()), (Some(127), 128, 1));
        restores(&hi, "answered at 127");
        let mut bare = 0;
        for c in (63..127).rev() {
            assert!(matches!(step(&mut hi, &m1s[c], now, "an older message 1"), Delivered::Nothing));
            if let Some(Acknowledgement::Sealed(pending)) = hi.acknowledge(0, now).unwrap() {
                restores(&hi, "a bare acknowledgement sealed");
                let _ = release(&mut hi, pending);
                bare += 1;
            }
        }
        assert_eq!(bare, 2);
        assert!(matches!(hi.receive(&m1s[62], now), Receipt::Dropped));
        // The answer reaches an initiator that gave up. Its `ack` passes
        // the marker: the gate opens and the wait is the first one again.
        assert!(matches!(step(&mut lo, &m2, now, "an answer after the timeout"), Delivered::Nothing));
        assert_eq!((lo.acknowledged(), lo.gate, lo.wait_ms, lo.elapsed_ms), (2 * W, GateState::Open, first, 0));

        // B. A yield: the hi side's own message 1 at counter 0, its answer
        // at counter 1. Then the answer is lost, the response expires, and
        // the hi side goes through its closed gate with a doubling.
        let (mut lo, mut hi) = pairs();
        let from_lo = lo.initiate(T0).unwrap();
        let from_lo = release(&mut lo, from_lo);
        let from_hi = hi.initiate(T0).unwrap();
        let from_hi = release(&mut hi, from_hi);
        let Delivered::Reply(m2) = step(&mut hi, &from_lo, T0, "a yield") else { panic!("no reply") };
        let _lost = release(&mut hi, m2);
        assert_eq!((hi.gate, hi.marker, hi.answered, hi.next_counter()), (GateState::Closed, Some(0), Some(0), 2));
        restores(&hi, "yielded");
        assert!(matches!(step(&mut lo, &from_hi, T0, "the lo side ignores"), Delivered::Nothing));
        let mut now = T0 + SESSION_LIFETIME;
        for doubled in 1..=4u64 {
            hi.tick(now);
            restores(&hi, "closed after a yield");
            drop(hi.initiate(now).unwrap());
            assert_eq!((hi.marker, hi.wait_ms, hi.answered), (Some(doubled + 1), first << doubled, Some(0)));
            restores(&hi, "through the gate after a yield");
            now += ten;
            hi.tick(now);
            now += Duration::from_millis(hi.wait_ms);
        }

        // C. A message 1 answered at the endpoint's counter 0, and then its
        // own initiations from counter 1 on, each through the closed gate:
        // the marker is always one more than the number of doublings.
        let (mut lo, mut hi) = pairs();
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let Delivered::Reply(m2) = step(&mut hi, &m1, T0, "message 1 at counter 0") else { panic!("no reply") };
        let m2 = release(&mut hi, m2);
        assert_eq!((hi.answered, hi.marker, hi.next_counter()), (Some(0), None, 1));
        assert!(matches!(step(&mut lo, &m2, T0, "completion"), Delivered::Completed));
        let Some(Acknowledgement::Session(first_datagram)) = lo.acknowledge(0, T0).unwrap() else { panic!("no datagram") };
        assert!(matches!(step(&mut hi, &first_datagram, T0, "promotion"), Delivered::Nothing));
        assert!(hi.has_session());
        let mut now = T0;
        drop(hi.initiate(now).unwrap());
        restores(&hi, "an initiation after an answer");
        for doubled in 1..=6u64 {
            now += ten;
            hi.tick(now);
            restores(&hi, "timed out, with an answer");
            now += Duration::from_millis(hi.wait_ms);
            drop(hi.initiate(now).unwrap());
            assert_eq!((hi.marker, hi.wait_ms, hi.answered, hi.next_counter()), (Some(doubled + 1), first << doubled, Some(0), doubled + 2));
            restores(&hi, "a doubling, with an answer");
        }

        // D. Completion by a message 2 whose `ack` is not above the marker,
        // at an endpoint that has also answered a message 1: an open gate,
        // a doubled wait, and exactly the two datagrams that account for
        // them.
        let (mut lo, mut hi) = pairs();
        handshake(&mut hi, &mut lo);
        assert_eq!((lo.answered, lo.next_counter(), lo.acknowledged()), (Some(0), 1, 1));
        let mut now = T0;
        drop(lo.initiate(now).unwrap());
        now += ten;
        lo.tick(now);
        assert_eq!(lo.gate, GateState::Closed);
        restores(&lo, "closed, with a session");
        now += Duration::from_millis(first);
        let e_i = [7u8; 32];
        lo.set_next_ephemeral_for_tests(e_i);
        let pending = lo.initiate(now).unwrap();
        let _lost = release(&mut lo, pending);
        assert_eq!((lo.marker, lo.wait_ms, lo.answered, lo.next_counter()), (Some(2), first * 2, Some(0), 3));
        let (psk, prologue) = (hi.psk(), hi.prologue(Side::Lo));
        let (state, re) = read_message1(&psk, &prologue, &write_message1(&psk, &prologue, &public(&e_i)).1).unwrap();
        let message2 = write_message2(state, &re, &StaticSecret::from([8u8; 32])).unwrap().0;
        let seal = hi.sealed.seal_message2_with_ack_for_tests(&message2, 0);
        let faulty = release(&mut hi, PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain });
        assert!(matches!(step(&mut lo, &faulty, now, "completion with a low ack"), Delivered::Completed));
        assert_eq!((lo.gate, lo.acknowledged(), lo.marker, lo.wait_ms), (GateState::Open, 1, Some(2), first * 2));
        assert_eq!((lo.sealed.ack_value(), lo.sealed.consumed(), lo.sealed_debt()), (2, 2, 1));
        restores(&lo, "open below the marker, with an answer");

        // E. Confirmation round, S2: nothing has opened and no initiation
        // was ever sealed, so every counter went to application data. All
        // `W` of them restore, and the module refuses to seal another.
        let (mut lo, _) = pairs();
        for _ in 0..W {
            let _unsent = sealed_data(&mut lo, b"x");
            restores(&lo, "data with nothing opened");
        }
        assert_eq!((lo.next_counter(), lo.sealed.ack_value(), lo.marker), (W, 0, None));
        assert_eq!(lo.send(b"x", 0, T0, false).unwrap_err(), SendError::Seal(SealError::NoCredit));
        // The upper window is then reached only by an initiation, which
        // leaves its marker.
        drop(lo.initiate(T0).unwrap());
        assert_eq!((lo.next_counter(), lo.marker), (W + 1, Some(W)));
        restores(&lo, "an initiation in the upper window");

        // F. Confirmation round, S3: an initiation that is the last thing
        // sealed, completed by a message 2 whose `ack` is not above the
        // marker. The message 2 is owed for: the debt is one, through
        // everything the session then carries, until the next seal.
        let (mut lo, mut hi) = pairs();
        let e_i = [7u8; 32];
        lo.set_next_ephemeral_for_tests(e_i);
        let pending = lo.initiate(T0).unwrap();
        let _lost = release(&mut lo, pending);
        let (psk, prologue) = (hi.psk(), hi.prologue(Side::Lo));
        let (state, re) = read_message1(&psk, &prologue, &write_message1(&psk, &prologue, &public(&e_i)).1).unwrap();
        let message2 = write_message2(state, &re, &StaticSecret::from([8u8; 32])).unwrap().0;
        let seal = hi.sealed.seal_message2_with_ack_for_tests(&message2, 0);
        let faulty = release(&mut hi, PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain });
        assert!(matches!(step(&mut lo, &faulty, T0, "completion at n = m + 1"), Delivered::Completed));
        assert_eq!((lo.gate, lo.next_counter(), lo.marker, lo.acknowledged()), (GateState::Open, 1, Some(0), 0));
        assert_eq!(lo.sealed_debt(), 1, "the completing message 2 is counted");
        assert!(matches!(lo.acknowledge(0, T0).unwrap(), Some(Acknowledgement::Session(_))));
        let _in_session = session_data(&mut lo, b"x");
        assert_eq!(lo.sealed_debt(), 1, "a session datagram clears no sealed debt");
        restores(&lo, "open below the marker, the initiation sealed last");
        let _unsent = seal_raw(&mut lo, Outgoing::Data(b"x"));
        assert_eq!((lo.sealed_debt(), lo.next_counter()), (0, 2));
        restores(&lo, "and after the next seal");
    }

    /// Confirmation round, S2 and S3: the reviewer's two witness states are
    /// refused, each beside a neighbour this module produces.
    #[test]
    fn from_bytes_refuses_the_confirmation_witnesses() {
        let restores = |p: &Pair| Pair::from_bytes(&p.to_bytes(), T0).is_some();

        // S2: `n = 65, a = h = 0`, no marker, no answer, no debt. With
        // nothing opened and no initiation, only data was sealed, and data
        // stops at `W`.
        let (mut lo, _) = pairs();
        for _ in 0..W {
            let _unsent = sealed_data(&mut lo, b"x");
        }
        assert!(restores(&lo), "W data datagrams");
        let _unsent = seal_raw(&mut lo, Outgoing::Handshake1(&[0; HANDSHAKE_LEN]));
        assert_eq!((lo.next_counter(), lo.acknowledged(), lo.sealed.ack_value(), lo.marker), (W + 1, 0, 0, None));
        assert!(!restores(&lo), "a counter in the upper window that nothing accounts for");
        // The same numbers with the marker an initiation leaves restore.
        lo.marker = Some(W);
        lo.gate = GateState::Pending;
        assert!(restores(&lo));
        // And so they do once a datagram has opened: the peer's `ack` then
        // limits what was sealed, as the sealed state checks.
        let (mut lo, mut hi) = pairs();
        let p = sealed_data(&mut hi, b"y");
        deliver(&mut lo, &p).unwrap();
        for _ in 0..W {
            let _unsent = sealed_data(&mut lo, b"x");
        }
        lo.sealed.set_debt_for_tests(W as u32 / 2);
        let _bare = lo.acknowledge(0, T0).unwrap().expect("an acknowledgement is owed");
        assert_eq!((lo.next_counter(), lo.sealed.ack_value(), lo.marker), (W + 1, 1, None));
        assert!(restores(&lo), "the upper window used by an acknowledgement");

        // S3: `n = 1, m = 0, a = 0, h = 1`, open, no debt. The gate was
        // opened by a message 2, which is owed for until the next seal.
        let (mut lo, mut hi) = pairs();
        let e_i = [7u8; 32];
        lo.set_next_ephemeral_for_tests(e_i);
        let pending = lo.initiate(T0).unwrap();
        let _lost = release(&mut lo, pending);
        let (psk, prologue) = (hi.psk(), hi.prologue(Side::Lo));
        let (state, re) = read_message1(&psk, &prologue, &write_message1(&psk, &prologue, &public(&e_i)).1).unwrap();
        let message2 = write_message2(state, &re, &StaticSecret::from([8u8; 32])).unwrap().0;
        let seal = hi.sealed.seal_message2_with_ack_for_tests(&message2, 0);
        let faulty = release(&mut hi, PendingPacket { seals: PendingSeals::One(seal), role: Role::Plain });
        assert!(matches!(deliver(&mut lo, &faulty), Some(Delivered::Completed)));
        assert_eq!((lo.next_counter(), lo.marker, lo.acknowledged(), lo.sealed.ack_value()), (1, Some(0), 0, 1));
        assert_eq!((lo.gate, lo.sealed_debt()), (GateState::Open, 1));
        assert!(restores(&lo), "the state the module produces: a debt of one");
        lo.sealed.set_debt_for_tests(0);
        assert!(!restores(&lo), "the same with no debt");
        // With a seal after message 1 there is something that cleared it.
        let _unsent = seal_raw(&mut lo, Outgoing::Data(b"x"));
        assert_eq!((lo.next_counter(), lo.sealed_debt()), (2, 0));
        assert!(restores(&lo));
        // And while the gate is pending, no message 2 has opened it yet.
        let (mut lo, _) = pairs();
        drop(lo.initiate(T0).unwrap());
        assert_eq!((lo.gate, lo.next_counter(), lo.marker, lo.sealed_debt()), (GateState::Pending, 1, Some(0), 0));
        assert!(restores(&lo));
    }

    /// Second QA pass, the unconfirmed note under R5. A pair is started
    /// only from an unconfirmed record that has its roots: nothing in the
    /// crate confirms a record except a datagram that opened in a pair, and
    /// a record rebuilt from stored state has no roots. A confirmed record
    /// with roots would make a state `from_bytes` refuses, so `new` refuses
    /// the record.
    #[test]
    fn a_pair_starts_only_from_an_unconfirmed_record() {
        let mut record = fresh_record(Side::Lo);
        assert!(record.chain_roots_for_tests().is_some());
        record.mark_confirmed();
        assert!(Pair::new(record, config()).is_none(), "confirmed, with its roots");

        let pair = Pair::new(fresh_record(Side::Hi), config()).unwrap();
        assert_eq!(pair.record.state(), State::Unconfirmed);
        let written = pair.to_bytes();
        let restored = Pair::from_bytes(&written, T0).expect("a fresh pair restores");
        // The record of a restored pair has no roots, confirmed or not.
        let Pair { record, .. } = restored;
        assert!(record.chain_roots_for_tests().is_none());
        assert!(Pair::new(record, config()).is_none());
    }

    /// Second QA pass, R8, which is deferred: until an endpoint keeps the
    /// tag table, the pair can at least say which tags it accepts.
    #[test]
    fn the_pair_lists_the_wire_tags_it_accepts() {
        let has = |p: &Pair, packet: &[u8]| p.accepted_tags().any(|tag| tag[..] == packet[..8]);
        let (mut lo, mut hi) = pairs();
        assert_eq!(hi.accepted_tags().count() as u64, 2 * W);
        let packet = sealed_data(&mut lo, b"x");
        assert!(has(&hi, &packet) && !has(&lo, &packet), "the receiver's table, not the sender's");
        deliver(&mut hi, &packet).unwrap();
        assert!(!has(&hi, &packet), "accepted once");
        assert_eq!(hi.accepted_tags().count() as u64, 2 * W);

        // A pending session and a current one each add `W` tags.
        let m1 = lo.initiate(T0).unwrap();
        let m1 = release(&mut lo, m1);
        let m2 = reply(deliver(&mut hi, &m1));
        let m2 = release(&mut hi, m2);
        assert_eq!(hi.accepted_tags().count() as u64, 3 * W);
        assert!(matches!(deliver(&mut lo, &m2), Some(Delivered::Completed)));
        assert_eq!(lo.accepted_tags().count() as u64, 3 * W);
        let in_session = session_data(&mut lo, b"x");
        assert!(has(&hi, &in_session) && !has(&lo, &in_session));
        deliver(&mut hi, &in_session).unwrap();
        assert!(!has(&hi, &in_session));
        assert_eq!(hi.accepted_tags().count() as u64, 3 * W, "one tag gone, one added at the top");
    }

    fn pairs_v2() -> (Pair, Pair) {
        let mut a = Ceremony::start(0, b"").unwrap();
        let (rb, answer) = Ceremony::respond(a.payload().unwrap(), 0, b"hint").unwrap();
        let ra = a.complete(answer.payload()).unwrap();
        (Pair::new(ra, config()).unwrap(), Pair::new(rb, config()).unwrap())
    }

    #[test]
    fn v2_pqnoise_handshake_out_of_order_and_persistence() {
        let (mut lo, mut hi) = pairs_v2();
        assert_eq!((lo.record().version(), hi.record().version()), (VERSION_V2, VERSION_V2));
        assert_eq!(lo.handshake_packet_size(), datagram::HANDSHAKE_V2_PACKET);
        assert_eq!(lo.handshake_packet_count(), 2);

        // Initiate v2 handshake -> 2 fragments of 840 bytes each.
        let pending1 = lo.initiate(T0).unwrap();
        store(&mut lo);
        let m1 = lo.release_all(pending1).unwrap();
        assert_eq!(m1.len(), 2);
        assert_eq!(m1[0].len(), datagram::HANDSHAKE_V2_PACKET);
        assert_eq!(m1[1].len(), datagram::HANDSHAKE_V2_PACKET);
        assert_eq!(lo.next_counter(), 2);

        // Deliver fragment 1 BEFORE fragment 0!
        assert!(matches!(deliver(&mut hi, &m1[1]), Some(Delivered::Nothing)));
        let m2_pending = reply(deliver(&mut hi, &m1[0]));
        store(&mut hi);
        let m2 = hi.release_all(m2_pending).unwrap();
        assert_eq!(m2.len(), 2);
        assert_eq!(hi.next_counter(), 2);
        assert_eq!(hi.answered(), Some(0));

        // Deliver message 2 fragment 1 BEFORE fragment 0!
        assert!(matches!(deliver(&mut lo, &m2[1]), Some(Delivered::Nothing)));
        assert!(matches!(deliver(&mut lo, &m2[0]), Some(Delivered::Completed)));
        assert!(lo.has_session());

        // Exchange session data both ways under CTX key-committing AEAD + BLAKE2b-512.
        let s_lo = session_data(&mut lo, b"pq-hello");
        assert!(matches!(deliver(&mut hi, &s_lo), Some(Delivered::Data(d)) if &d[..] == b"pq-hello"));
        assert!(hi.has_session());
        let s_hi = session_data(&mut hi, b"pq-world");
        assert!(matches!(deliver(&mut lo, &s_hi), Some(Delivered::Data(d)) if &d[..] == b"pq-world"));

        // Both v2 pair states round-trip through PAIR_FORMAT_V2.
        let lo_bytes = lo.to_bytes();
        assert_eq!(lo_bytes[0], PAIR_FORMAT_V2);
        let lo_r = Pair::from_bytes(&lo_bytes, T0).expect("lo v2 restores");
        assert_eq!(lo_r.record().version(), VERSION_V2);
        let hi_bytes = hi.to_bytes();
        assert_eq!(hi_bytes[0], PAIR_FORMAT_V2);
        let hi_r = Pair::from_bytes(&hi_bytes, T0).expect("hi v2 restores");
        assert_eq!(hi_r.record().version(), VERSION_V2);
    }
}
