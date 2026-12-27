//! In-person pairing, spec 01.
//!
//! Two endpoints each start a [`Ceremony`], give each other its payload over
//! an authentic channel, and each call [`Ceremony::complete`] to obtain the
//! same [`PairRecord`].
//!
//! This module never touches a network. Moving a payload is the caller's
//! job, and the caller must meet both conditions of the spec:
//!
//! - the channel is authentic: each person knows the payload came unaltered
//!   from the other person's device, for this ceremony;
//! - the channel is not a network bearer. A QR code, a carried file or a
//!   cable that carries no network qualify. An IP link, including one over
//!   a direct cable, and any radio link do not, even if authenticated.

use core::fmt;

use ml_kem::{B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, Seed};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::kdf::{self, HASH2_LEN, KEY_LEN};

/// Legacy classical pair version (X25519 / BLAKE2s-256 / ChaCha20-Poly1305).
pub const VERSION_V1: u8 = 1;
/// Post-quantum hybrid pair version (X25519 + ML-KEM-1024 / BLAKE2b-512 / CTX ChaCha20-Poly1305).
pub const VERSION_V2: u8 = 2;
/// The default pair version this implementation creates and requires.
pub const VERSION: u8 = VERSION_V2;
/// Length of a FIPS 203 ML-KEM-1024 encapsulation key in bytes.
pub const MLKEM_EK_LEN: usize = 1568;
/// Length of a FIPS 203 ML-KEM-1024 ciphertext in bytes.
pub const MLKEM_CT_LEN: usize = 1568;
/// Length of a FIPS 203 ML-KEM-1024 key-generation seed `(d || z)` in bytes.
pub const MLKEM_SEED_LEN: usize = 64;
/// Length of a FIPS 203 ML-KEM-1024 shared secret in bytes.
pub const MLKEM_SS_LEN: usize = 32;
/// Role byte for a v2 pairing Offer payload.
pub const ROLE_OFFER: u8 = 0x00;
/// Role byte for a v2 pairing Answer payload.
pub const ROLE_ANSWER: u8 = 0x01;
/// Largest `hints` field a payload may carry, in bytes.
pub const MAX_HINTS: usize = 64;
/// Capability flag: the endpoint accepts inbound packets.
pub const CAP_ACCEPTS_INBOUND: u8 = 0b001;
/// Capability flag: the endpoint will relay for mutual peers.
pub const CAP_WILL_RELAY: u8 = 0b010;
/// Capability flag: the endpoint will hold datagrams for absent peers.
pub const CAP_WILL_HOLD: u8 = 0b100;

pub(crate) const CAPS_DEFINED: u8 = CAP_ACCEPTS_INBOUND | CAP_WILL_RELAY | CAP_WILL_HOLD;
/// Length of a v1 payload with no hints.
pub(crate) const HEADER_LEN: usize = 36;
/// Length of a v2 Offer or Answer payload with no hints:
/// `version_max (1) || caps (1) || role (1) || E (32) || ek_or_ct (1568) || len16(hints)`.
pub(crate) const HEADER_LEN_V2: usize = 1 + 1 + 1 + KEY_LEN + MLKEM_EK_LEN + 2;
/// Longest v1 text form: a 100-byte payload in unpadded base64url.
#[cfg(test)]
const MAX_TEXT_LEN_V1: usize = (HEADER_LEN + MAX_HINTS).div_ceil(3) * 4 - 2;
/// Longest v2 text form: a 1669-byte payload in unpadded base64url.
pub const MAX_TEXT_LEN_V2: usize = ((HEADER_LEN_V2 + MAX_HINTS) * 4).div_ceil(3);
/// Longest text form accepted by [`Ceremony::complete_text`] or [`Ceremony::complete_or_respond_text`].
const MAX_TEXT_LEN: usize = MAX_TEXT_LEN_V2;
/// Largest raw v2 pairing payload with maximum hints.
pub const MAX_PAYLOAD_V2: usize = HEADER_LEN_V2 + MAX_HINTS;

pub(crate) const LABEL_PAIR_SECRET: &str = "mdp1 pair secret";
pub(crate) const LABEL_SEAL_CHAIN: &str = "mdp1 seal chain";
pub(crate) const LABEL_PAIR_SECRET_V2: &str = "mdp2 pair secret";
pub(crate) const LABEL_SEAL_CHAIN_V2: &str = "mdp2 seal chain";

/// Why a received payload was rejected. The ceremony stays open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Wrong length, truncated, or carrying trailing bytes.
    Length,
    /// `hints` longer than [`MAX_HINTS`].
    HintsTooLong,
    /// `E` has its high bit set or encodes a value of `2^255 - 19` or more.
    NonCanonicalKey,
    /// `E` equals this endpoint's own.
    OwnKey,
    /// The agreed version is one this endpoint does not support (or was downgraded below v2).
    UnsupportedVersion,
    /// The Diffie-Hellman result was all zero.
    ZeroSharedSecret,
    /// The text form was not canonical unpadded base64url.
    Text,
    /// The ML-KEM-1024 encapsulation key failed FIPS 203 modulus validation.
    InvalidKemKey,
    /// The v2 payload role byte did not match the expected Offer or Answer role.
    WrongRole,
}

/// Failure of [`Ceremony::complete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The received payload was rejected; another may be offered.
    Rejected(Reject),
    /// The ceremony already produced its record or was ended.
    CeremonyEnded,
}

/// Failure of [`Ceremony::start`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    /// `caps` has a bit outside the three defined flags.
    ReservedCaps,
    /// `hints` longer than [`MAX_HINTS`].
    HintsTooLong,
    /// The operating system's random generator failed.
    Random,
}

/// Failure of [`Ceremony::respond`] or [`Ceremony::respond_text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespondError {
    /// Failed to start the responder half (reserved caps, long hints, or RNG failure).
    Start(StartError),
    /// The received Offer payload was rejected.
    Rejected(Reject),
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reject::Length => "payload length is wrong",
            Reject::HintsTooLong => "hints exceed 64 bytes",
            Reject::NonCanonicalKey => "public key is not canonical",
            Reject::OwnKey => "public key is this endpoint's own",
            Reject::UnsupportedVersion => "agreed version is not supported",
            Reject::ZeroSharedSecret => "shared secret is all zero",
            Reject::Text => "text is not canonical unpadded base64url",
            Reject::InvalidKemKey => "ML-KEM-1024 encapsulation key is invalid",
            Reject::WrongRole => "pairing payload role does not match",
        })
    }
}

impl fmt::Display for RespondError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RespondError::Start(s) => write!(f, "{s}"),
            RespondError::Rejected(r) => write!(f, "offer rejected: {r}"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Rejected(r) => write!(f, "payload rejected: {r}"),
            Error::CeremonyEnded => f.write_str("ceremony has ended"),
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StartError::ReservedCaps => "reserved capability bits must be zero",
            StartError::HintsTooLong => "hints exceed 64 bytes",
            StartError::Random => "random generator failed",
        })
    }
}

impl std::error::Error for Reject {}
impl std::error::Error for Error {}
impl std::error::Error for StartError {}
impl std::error::Error for RespondError {}

/// Which of the two sides of a pair this endpoint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The endpoint whose `E` compared lower.
    Lo,
    /// The endpoint whose `E` compared higher.
    Hi,
}

/// Whether the peer has been shown to hold the pair secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No authenticated message from the peer has been accepted yet.
    Unconfirmed,
    /// A message authenticated under the peer's side keys was accepted.
    Confirmed,
}

/// The two chain roots created at pairing: `lo` starts the chain of
/// datagrams sent by the lo side, `hi` that of the hi side.
///
/// Each root is derived into its own heap allocation and stays there until
/// it is erased: handing a root on moves a pointer, never the key.
pub(crate) struct ChainRoots {
    pub(crate) lo: Box<Zeroizing<[u8; KEY_LEN]>>,
    pub(crate) hi: Box<Zeroizing<[u8; KEY_LEN]>>,
}

/// The output of a completed pairing.
pub struct PairRecord {
    ps: Zeroizing<[u8; KEY_LEN]>,
    /// The chain roots of the lo and hi directions. Held only until the
    /// datagram module takes them to start its chains.
    roots: Option<ChainRoots>,
    side: Side,
    version: u8,
    caps_peer: u8,
    hints_peer: Vec<u8>,
    state: State,
}

impl PairRecord {
    /// The pair secret `PS`. Never a traffic key: other modules derive
    /// their keys from it. Not public, so a caller cannot use it directly.
    pub(crate) fn pair_secret(&self) -> &[u8; KEY_LEN] {
        &self.ps
    }

    /// Hands over the chain roots, once. The record keeps no copy: a root
    /// must not outlive the first use of its chain.
    pub(crate) fn take_chain_roots(&mut self) -> Option<ChainRoots> {
        self.roots.take()
    }

    /// The chain roots, while the record still holds them: for storing a
    /// candidate record of spec 07 before it is installed.
    pub(crate) fn chain_roots(&self) -> Option<&ChainRoots> {
        self.roots.as_ref()
    }

    /// A fresh unconfirmed record from the outputs of a derivation, with
    /// its chain roots: spec 07's candidate pair record, which has exactly
    /// the fields of a record made in person.
    pub(crate) fn from_derivation(
        ps: Zeroizing<[u8; KEY_LEN]>,
        roots: ChainRoots,
        side: Side,
        version: u8,
        caps_peer: u8,
        hints_peer: Vec<u8>,
    ) -> Self {
        Self { ps, roots: Some(roots), side, version, caps_peer, hints_peer, state: State::Unconfirmed }
    }

    /// The chain roots `(lo, hi)`, for comparing against test vectors only.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn chain_roots_for_tests(&self) -> Option<([u8; KEY_LEN], [u8; KEY_LEN])> {
        self.roots.as_ref().map(|r| (**r.lo, **r.hi))
    }

    /// The pair secret, for comparing against test vectors only.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn pair_secret_for_tests(&self) -> &[u8; KEY_LEN] {
        &self.ps
    }

    /// This endpoint's side of the pair.
    pub fn side(&self) -> Side {
        self.side
    }

    /// The agreed pair version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The peer's address hints, opaque to pairing.
    pub fn peer_hints(&self) -> &[u8] {
        &self.hints_peer
    }

    /// Whether the peer has been confirmed.
    pub fn state(&self) -> State {
        self.state
    }

    /// The peer's capability flags with reserved bits cleared.
    pub fn peer_caps(&self) -> u8 {
        self.caps_peer & CAPS_DEFINED
    }

    /// Marks the record confirmed. Called by the handshake and datagram
    /// modules when they accept a message under the peer's side keys.
    pub(crate) fn mark_confirmed(&mut self) {
        self.state = State::Confirmed;
    }

    /// The peer's capability flags exactly as received, for storage.
    pub(crate) fn peer_caps_as_received(&self) -> u8 {
        self.caps_peer
    }

    /// Rebuilds a record from the fields the handshake module stored with
    /// its pair state. The chain roots are not among them: they were taken
    /// when the chains started and exist nowhere afterwards.
    pub(crate) fn from_stored(
        ps: Zeroizing<[u8; KEY_LEN]>,
        side: Side,
        version: u8,
        caps_peer: u8,
        hints_peer: Vec<u8>,
        state: State,
    ) -> Self {
        Self { ps, roots: None, side, version, caps_peer, hints_peer, state }
    }
}

impl fmt::Debug for PairRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairRecord")
            .field("ps", &"<secret>")
            .field("side", &self.side)
            .field("version", &self.version)
            .field("peer_caps", &self.peer_caps())
            .field("hints_peer", &self.hints_peer)
            .field("state", &self.state)
            .finish()
    }
}

/// The Answer payload produced when responding to a v2 post-quantum Offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingAnswer {
    payload: Vec<u8>,
}

impl PairingAnswer {
    /// The raw Answer payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The Answer payload as canonical unpadded base64url text.
    pub fn text(&self) -> String {
        base64url_encode(&self.payload)
    }
}

/// Result of [`Ceremony::complete_or_respond`] or [`Ceremony::complete_or_respond_text`].
#[derive(Debug)]
pub enum CeremonyOutcome {
    /// Completed as Offerer (or v1 peer); no reply payload needs to be returned.
    Paired(PairRecord),
    /// Responded to the peer's v2 Offer as Responder; show `answer` back to
    /// the peer so they can complete their half.
    PairedWithAnswer {
        /// The derived v2 pair record (`Side::Hi`).
        record: PairRecord,
        /// The v2 Answer payload to deliver back over the authentic channel.
        answer: PairingAnswer,
    },
}

enum CeremonyInner {
    V1 {
        e: StaticSecret,
        payload: Vec<u8>,
    },
    V2Offer {
        e: StaticSecret,
        dk: Box<DecapsulationKey<MlKem1024>>,
        payload: Vec<u8>,
        caps: u8,
        hints: Vec<u8>,
    },
}

impl CeremonyInner {
    fn payload(&self) -> &[u8] {
        match self {
            CeremonyInner::V1 { payload, .. } | CeremonyInner::V2Offer { payload, .. } => payload,
        }
    }
}

/// One pairing ceremony: fresh ephemeral key material, at most one pair record.
///
/// By default, [`Ceremony::start`] creates a **version 2** hybrid post-quantum
/// Offer (`X25519 + ML-KEM-1024`). Legacy v1 ceremonies are opt-in via
/// [`Ceremony::start_v1`].
pub struct Ceremony {
    /// `None` once the ceremony has produced its record or been ended.
    open: Option<CeremonyInner>,
}

impl Ceremony {
    /// Starts a version 2 hybrid post-quantum Offer ceremony with fresh
    /// X25519 and ML-KEM-1024 keys from the operating system's CSPRNG.
    pub fn start(caps: u8, hints: &[u8]) -> Result<Self, StartError> {
        if caps & !CAPS_DEFINED != 0 {
            return Err(StartError::ReservedCaps);
        }
        if hints.len() > MAX_HINTS {
            return Err(StartError::HintsTooLong);
        }
        let e = {
            let mut seed = Zeroizing::new([0u8; KEY_LEN]);
            getrandom::getrandom(&mut seed[..]).map_err(|_| StartError::Random)?;
            StaticSecret::from(*seed)
        };
        let dk = {
            let mut kem_seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
            getrandom::getrandom(&mut kem_seed[..]).map_err(|_| StartError::Random)?;
            let seed_arr: Seed = kem_seed.as_slice().try_into().expect("64-byte ML-KEM seed");
            Box::new(DecapsulationKey::<MlKem1024>::from_seed(seed_arr))
        };
        Ok(Self::from_parts_v2(e, dk, VERSION_V2, caps, hints))
    }

    /// Starts a legacy version 1 (classical X25519) ceremony.
    ///
    /// Use only for backwards compatibility with v1 peers or v1 test vectors.
    pub fn start_v1(caps: u8, hints: &[u8]) -> Result<Self, StartError> {
        if caps & !CAPS_DEFINED != 0 {
            return Err(StartError::ReservedCaps);
        }
        if hints.len() > MAX_HINTS {
            return Err(StartError::HintsTooLong);
        }
        let e = {
            let mut seed = Zeroizing::new([0u8; KEY_LEN]);
            getrandom::getrandom(&mut seed[..]).map_err(|_| StartError::Random)?;
            StaticSecret::from(*seed)
        };
        Ok(Self::from_parts_v1(e, VERSION_V1, caps, hints))
    }

    /// Builds a legacy v1 ceremony from a fixed key, with no validation of
    /// `version_max` or `caps`. Exists only to reproduce v1 test vectors.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn from_test_inputs(e: [u8; KEY_LEN], version_max: u8, caps: u8, hints: &[u8]) -> Self {
        assert!(hints.len() <= MAX_HINTS);
        Self::from_parts_v1(StaticSecret::from(e), version_max, caps, hints)
    }

    /// Builds a v2 Offer ceremony from fixed X25519 and ML-KEM-1024 seeds,
    /// with no validation of `version_max` or `caps`. For v2 test vectors only.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn from_test_inputs_v2(
        e: [u8; KEY_LEN],
        kem_seed: [u8; MLKEM_SEED_LEN],
        version_max: u8,
        caps: u8,
        hints: &[u8],
    ) -> Self {
        assert!(hints.len() <= MAX_HINTS);
        let seed_arr: Seed = kem_seed.as_slice().try_into().expect("64-byte ML-KEM seed");
        let dk = Box::new(DecapsulationKey::<MlKem1024>::from_seed(seed_arr));
        Self::from_parts_v2(StaticSecret::from(e), dk, version_max, caps, hints)
    }

    fn from_parts_v1(e: StaticSecret, version_max: u8, caps: u8, hints: &[u8]) -> Self {
        let public = PublicKey::from(&e);
        let payload = build_payload(public.as_bytes(), version_max, caps, hints);
        Self { open: Some(CeremonyInner::V1 { e, payload }) }
    }

    fn from_parts_v2(
        e: StaticSecret,
        dk: Box<DecapsulationKey<MlKem1024>>,
        version_max: u8,
        caps: u8,
        hints: &[u8],
    ) -> Self {
        let public = PublicKey::from(&e);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let ek_arr: &[u8; MLKEM_EK_LEN] = ek_bytes.as_slice().try_into().expect("ML-KEM-1024 ek length");
        let payload = build_offer_v2(public.as_bytes(), ek_arr, version_max, caps, hints);
        Self { open: Some(CeremonyInner::V2Offer { e, dk, payload, caps, hints: hints.to_vec() }) }
    }

    /// Responds to a peer's v2 Offer payload, producing both the Responder's
    /// [`PairRecord`] (`Side::Hi`) and the [`PairingAnswer`] to return.
    pub fn respond(offer_payload: &[u8], caps: u8, hints: &[u8]) -> Result<(PairRecord, PairingAnswer), RespondError> {
        if caps & !CAPS_DEFINED != 0 {
            return Err(RespondError::Start(StartError::ReservedCaps));
        }
        if hints.len() > MAX_HINTS {
            return Err(RespondError::Start(StartError::HintsTooLong));
        }
        let e = {
            let mut seed = Zeroizing::new([0u8; KEY_LEN]);
            getrandom::getrandom(&mut seed[..]).map_err(|_| RespondError::Start(StartError::Random))?;
            StaticSecret::from(*seed)
        };
        let encaps_m = {
            let mut m = Zeroizing::new([0u8; MLKEM_SS_LEN]);
            getrandom::getrandom(&mut m[..]).map_err(|_| RespondError::Start(StartError::Random))?;
            m
        };
        respond_with_keys(offer_payload, &e, &encaps_m, VERSION_V2, caps, hints).map_err(RespondError::Rejected)
    }

    /// Responds to a peer's v2 Offer in canonical unpadded base64url text form.
    pub fn respond_text(offer_text: &str, caps: u8, hints: &[u8]) -> Result<(PairRecord, PairingAnswer), RespondError> {
        if offer_text.len() > MAX_TEXT_LEN_V2 {
            return Err(RespondError::Rejected(Reject::Text));
        }
        let bytes = base64url_decode(offer_text).ok_or(RespondError::Rejected(Reject::Text))?;
        Self::respond(&bytes, caps, hints)
    }

    /// Deterministic v2 Responder helper for reproducing test vectors only.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn respond_from_test_inputs_v2(
        offer: &[u8],
        e: [u8; KEY_LEN],
        encaps_m: [u8; MLKEM_SS_LEN],
        version_max: u8,
        caps: u8,
        hints: &[u8],
    ) -> Result<(PairRecord, PairingAnswer), Reject> {
        assert!(hints.len() <= MAX_HINTS);
        let secret = StaticSecret::from(e);
        respond_with_keys(offer, &secret, &encaps_m, version_max, caps, hints)
    }

    /// This endpoint's payload, exactly as it must be given to the peer.
    /// `None` once the ceremony has ended: a payload is good for one pairing
    /// and must no longer be shown.
    pub fn payload(&self) -> Option<&[u8]> {
        self.open.as_ref().map(CeremonyInner::payload)
    }

    /// The payload as canonical unpadded base64url text, while the ceremony
    /// is open.
    pub fn payload_text(&self) -> Option<String> {
        self.payload().map(base64url_encode)
    }

    /// Whether the ceremony is a legacy v1 ceremony.
    pub fn is_v1(&self) -> bool {
        matches!(self.open, Some(CeremonyInner::V1 { .. }))
    }

    /// Whether the ceremony can still produce a record.
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Completes the ceremony with the peer's payload bytes.
    ///
    /// For a v2 Offer ceremony, `peer_payload` must be a valid v2 Answer; v1
    /// payloads are rejected with [`Reject::UnsupportedVersion`].
    ///
    /// A rejected payload leaves the ceremony open. A success ends it: the
    /// ephemeral keys are erased and any later call returns
    /// [`Error::CeremonyEnded`].
    pub fn complete(&mut self, peer_payload: &[u8]) -> Result<PairRecord, Error> {
        let inner = self.open.as_ref().ok_or(Error::CeremonyEnded)?;
        let (d, caps_peer, hints_peer) = match inner {
            CeremonyInner::V1 { e, payload } => {
                let d = derive(e, payload, peer_payload).map_err(Error::Rejected)?;
                (d, peer_payload[1], peer_payload[HEADER_LEN..].to_vec())
            }
            CeremonyInner::V2Offer { e, dk, payload, .. } => {
                let d = derive_v2_offerer(e, dk, payload, peer_payload).map_err(Error::Rejected)?;
                (d, peer_payload[1], peer_payload[HEADER_LEN_V2..].to_vec())
            }
        };
        self.open = None; // drops and zeroizes all ephemeral keys
        Ok(PairRecord {
            ps: d.ps,
            roots: Some(d.roots),
            side: d.side,
            version: d.version,
            caps_peer,
            hints_peer,
            state: State::Unconfirmed,
        })
    }

    /// Completes the ceremony with the peer's payload in text form.
    pub fn complete_text(&mut self, peer_text: &str) -> Result<PairRecord, Error> {
        if self.open.is_none() {
            return Err(Error::CeremonyEnded);
        }
        if peer_text.len() > MAX_TEXT_LEN {
            return Err(Error::Rejected(Reject::Text));
        }
        let bytes = base64url_decode(peer_text).ok_or(Error::Rejected(Reject::Text))?;
        self.complete(&bytes)
    }

    /// Completes a v2 ceremony whether the peer gave an Answer (finishing as
    /// Offerer) or an Offer (automatically responding as Responder and
    /// returning the [`PairingAnswer`] to show back). Rejects v1 payloads
    /// with [`Reject::UnsupportedVersion`] on a v2 ceremony.
    pub fn complete_or_respond(&mut self, peer_payload: &[u8]) -> Result<CeremonyOutcome, Error> {
        let inner = self.open.as_ref().ok_or(Error::CeremonyEnded)?;
        match inner {
            CeremonyInner::V1 { .. } => self.complete(peer_payload).map(CeremonyOutcome::Paired),
            CeremonyInner::V2Offer { payload: own_payload, caps, hints, .. } => {
                // Reject obvious downgrade or short payloads cleanly before inspecting role.
                if peer_payload.is_empty() {
                    return Err(Error::Rejected(Reject::Length));
                }
                if peer_payload[0] < VERSION_V2 {
                    return Err(Error::Rejected(Reject::UnsupportedVersion));
                }
                if peer_payload.len() < HEADER_LEN_V2 {
                    return Err(Error::Rejected(Reject::Length));
                }
                match peer_payload[2] {
                    ROLE_ANSWER => self.complete(peer_payload).map(CeremonyOutcome::Paired),
                    ROLE_OFFER => {
                        // Guard against scanning our own Offer QR code.
                        if peer_payload[3..3 + KEY_LEN] == own_payload[3..3 + KEY_LEN] {
                            return Err(Error::Rejected(Reject::OwnKey));
                        }
                        let (caps, hints) = (*caps, hints.clone());
                        let (record, answer) = match Self::respond(peer_payload, caps, &hints) {
                            Ok(pair) => pair,
                            Err(RespondError::Rejected(r)) => return Err(Error::Rejected(r)),
                            Err(RespondError::Start(_)) => return Err(Error::Rejected(Reject::ZeroSharedSecret)),
                        };
                        self.open = None; // drops and zeroizes own offer secrets
                        Ok(CeremonyOutcome::PairedWithAnswer { record, answer })
                    }
                    _ => Err(Error::Rejected(Reject::WrongRole)),
                }
            }
        }
    }

    /// Text form of [`Self::complete_or_respond`].
    pub fn complete_or_respond_text(&mut self, peer_text: &str) -> Result<CeremonyOutcome, Error> {
        if self.open.is_none() {
            return Err(Error::CeremonyEnded);
        }
        if peer_text.len() > MAX_TEXT_LEN {
            return Err(Error::Rejected(Reject::Text));
        }
        let bytes = base64url_decode(peer_text).ok_or(Error::Rejected(Reject::Text))?;
        self.complete_or_respond(&bytes)
    }

    /// Ends the ceremony without a record and erases all ephemeral keys.
    pub fn end(&mut self) {
        self.open = None;
    }
}

struct Derivation {
    version: u8,
    side: Side,
    ps: Zeroizing<[u8; KEY_LEN]>,
    roots: ChainRoots,
    /// Intermediate values, kept only so the known-answer test can compare them.
    #[cfg(test)]
    trace: Trace,
}

#[cfg(test)]
struct Trace {
    k: Zeroizing<[u8; KEY_LEN]>,
    transcript: Vec<u8>,
    prk: Zeroizing<[u8; KEY_LEN]>,
}

fn derive(e: &StaticSecret, own: &[u8], peer: &[u8]) -> Result<Derivation, Reject> {
    let peer_e = validate(peer)?;
    let own_e = &own[2..34];

    let version = own[0].min(peer[0]);
    if version != VERSION_V1 {
        return Err(Reject::UnsupportedVersion);
    }

    // Byte-string order, first byte most significant; not X25519 integer order.
    let side = match own_e.cmp(&peer_e[..]) {
        core::cmp::Ordering::Less => Side::Lo,
        core::cmp::Ordering::Greater => Side::Hi,
        core::cmp::Ordering::Equal => return Err(Reject::OwnKey),
    };

    // `k` is erased when it goes out of scope.
    let k = e.diffie_hellman(&PublicKey::from(peer_e));
    if !k.was_contributory() {
        return Err(Reject::ZeroSharedSecret);
    }

    let (lo, hi) = match side {
        Side::Lo => (own, peer),
        Side::Hi => (peer, own),
    };
    let mut transcript = Vec::with_capacity(5 + lo.len() + hi.len());
    transcript.push(version);
    transcript.extend_from_slice(&(lo.len() as u16).to_be_bytes());
    transcript.extend_from_slice(lo);
    transcript.extend_from_slice(&(hi.len() as u16).to_be_bytes());
    transcript.extend_from_slice(hi);

    let prk = kdf::extract(&kdf::hash(&transcript), k.as_bytes());
    let mut ps = Zeroizing::new([0u8; KEY_LEN]);
    kdf::kdf(&prk, LABEL_PAIR_SECRET, b"", &mut ps[..]);
    // The chain roots are siblings of `PS` under `prk`, never its children:
    // once `prk` is erased, nothing kept can recompute a root.
    let mut roots = ChainRoots {
        lo: Box::new(Zeroizing::new([0u8; KEY_LEN])),
        hi: Box::new(Zeroizing::new([0u8; KEY_LEN])),
    };
    kdf::kdf(&prk, LABEL_SEAL_CHAIN, &[0x00], &mut roots.lo[..]);
    kdf::kdf(&prk, LABEL_SEAL_CHAIN, &[0x01], &mut roots.hi[..]);

    Ok(Derivation {
        version,
        side,
        ps,
        roots,
        #[cfg(test)]
        trace: Trace { k: Zeroizing::new(*k.as_bytes()), transcript, prk },
    })
}

fn derive_v2_offerer(
    e: &StaticSecret,
    dk: &DecapsulationKey<MlKem1024>,
    own_offer: &[u8],
    peer_answer: &[u8],
) -> Result<Derivation, Reject> {
    let (peer_e, ct_bytes) = validate_answer_v2(peer_answer)?;
    let own_e: &[u8] = &own_offer[3..3 + KEY_LEN];
    if own_e == peer_e {
        return Err(Reject::OwnKey);
    }
    let version = own_offer[0].min(peer_answer[0]);
    if version < VERSION_V2 {
        return Err(Reject::UnsupportedVersion);
    }
    let ss_cl = e.diffie_hellman(&PublicKey::from(peer_e));
    if !ss_cl.was_contributory() {
        return Err(Reject::ZeroSharedSecret);
    }
    let ct: Ciphertext<MlKem1024> = ct_bytes.as_slice().try_into().map_err(|_| Reject::Length)?;
    let ss_pq = Zeroizing::new(dk.decapsulate(&ct));
    derive_v2_common(own_offer, peer_answer, Side::Lo, ss_pq.as_slice(), ss_cl.as_bytes())
}

fn respond_with_keys(
    offer_payload: &[u8],
    e: &StaticSecret,
    encaps_m: &[u8; MLKEM_SS_LEN],
    version_max: u8,
    caps: u8,
    hints: &[u8],
) -> Result<(PairRecord, PairingAnswer), Reject> {
    let (peer_e, ek) = validate_offer_v2(offer_payload)?;
    let own_pub = PublicKey::from(e);
    if own_pub.as_bytes() == &peer_e {
        return Err(Reject::OwnKey);
    }
    let version = version_max.min(offer_payload[0]);
    if version < VERSION_V2 {
        return Err(Reject::UnsupportedVersion);
    }
    let ss_cl = e.diffie_hellman(&PublicKey::from(peer_e));
    if !ss_cl.was_contributory() {
        return Err(Reject::ZeroSharedSecret);
    }
    let m_arr: B32 = encaps_m.as_slice().try_into().expect("32-byte encaps randomness");
    let (ct, ss_pq) = ek.encapsulate_deterministic(&m_arr);
    let ss_pq = Zeroizing::new(ss_pq);
    let ct_arr: &[u8; MLKEM_CT_LEN] = ct.as_slice().try_into().expect("ML-KEM-1024 ct length");
    let own_answer = build_answer_v2(own_pub.as_bytes(), ct_arr, version_max, caps, hints);
    let d = derive_v2_common(offer_payload, &own_answer, Side::Hi, ss_pq.as_slice(), ss_cl.as_bytes())?;
    let record = PairRecord {
        ps: d.ps,
        roots: Some(d.roots),
        side: d.side,
        version: d.version,
        caps_peer: offer_payload[1],
        hints_peer: offer_payload[HEADER_LEN_V2..].to_vec(),
        state: State::Unconfirmed,
    };
    Ok((record, PairingAnswer { payload: own_answer }))
}

fn derive_v2_common(
    offer: &[u8],
    answer: &[u8],
    side: Side,
    ss_pq: &[u8],
    ss_cl: &[u8],
) -> Result<Derivation, Reject> {
    let mut transcript = Vec::with_capacity(5 + offer.len() + answer.len());
    transcript.push(VERSION_V2);
    transcript.extend_from_slice(&(offer.len() as u16).to_be_bytes());
    transcript.extend_from_slice(offer);
    transcript.extend_from_slice(&(answer.len() as u16).to_be_bytes());
    transcript.extend_from_slice(answer);

    let salt = kdf::hash2(&transcript);
    let mut ikm = Zeroizing::new([0u8; MLKEM_SS_LEN + KEY_LEN]);
    ikm[..MLKEM_SS_LEN].copy_from_slice(ss_pq);
    ikm[MLKEM_SS_LEN..].copy_from_slice(ss_cl);
    let prk = kdf::extract2(&salt, &ikm[..]);
    drop(ikm);

    let mut ps = Zeroizing::new([0u8; KEY_LEN]);
    kdf::kdf2(&prk[..], LABEL_PAIR_SECRET_V2, b"", &mut ps[..]);
    let mut roots = ChainRoots {
        lo: Box::new(Zeroizing::new([0u8; KEY_LEN])),
        hi: Box::new(Zeroizing::new([0u8; KEY_LEN])),
    };
    kdf::kdf2(&prk[..], LABEL_SEAL_CHAIN_V2, &[0x00], &mut roots.lo[..]);
    kdf::kdf2(&prk[..], LABEL_SEAL_CHAIN_V2, &[0x01], &mut roots.hi[..]);

    #[cfg(test)]
    let trace = Trace {
        k: Zeroizing::new({
            let mut k = [0u8; KEY_LEN];
            k.copy_from_slice(ss_cl);
            k
        }),
        transcript,
        prk: Zeroizing::new({
            let mut p = [0u8; KEY_LEN];
            p.copy_from_slice(&prk[..KEY_LEN]);
            p
        }),
    };
    let _ = HASH2_LEN;
    Ok(Derivation {
        version: VERSION_V2,
        side,
        ps,
        roots,
        #[cfg(test)]
        trace,
    })
}

/// `version_max (1) || caps (1) || E (32) || len16(hints)`. The caller
/// keeps `hints` within [`MAX_HINTS`].
pub(crate) fn build_payload(public: &[u8; KEY_LEN], version_max: u8, caps: u8, hints: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(HEADER_LEN + hints.len());
    payload.push(version_max);
    payload.push(caps);
    payload.extend_from_slice(public);
    payload.extend_from_slice(&(hints.len() as u16).to_be_bytes());
    payload.extend_from_slice(hints);
    payload
}

/// `version_max (1) || caps (1) || 0x00 (1) || E_o (32) || ek_o (1568) || len16(hints)`.
pub(crate) fn build_offer_v2(
    public: &[u8; KEY_LEN],
    ek: &[u8; MLKEM_EK_LEN],
    version_max: u8,
    caps: u8,
    hints: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(HEADER_LEN_V2 + hints.len());
    payload.push(version_max);
    payload.push(caps);
    payload.push(ROLE_OFFER);
    payload.extend_from_slice(public);
    payload.extend_from_slice(ek);
    payload.extend_from_slice(&(hints.len() as u16).to_be_bytes());
    payload.extend_from_slice(hints);
    payload
}

/// `version_max (1) || caps (1) || 0x01 (1) || E_r (32) || ct_r (1568) || len16(hints)`.
pub(crate) fn build_answer_v2(
    public: &[u8; KEY_LEN],
    ct: &[u8; MLKEM_CT_LEN],
    version_max: u8,
    caps: u8,
    hints: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(HEADER_LEN_V2 + hints.len());
    payload.push(version_max);
    payload.push(caps);
    payload.push(ROLE_ANSWER);
    payload.extend_from_slice(public);
    payload.extend_from_slice(ct);
    payload.extend_from_slice(&(hints.len() as u16).to_be_bytes());
    payload.extend_from_slice(hints);
    payload
}

/// Checks a v2 Offer payload format, canonical X25519 key, and FIPS 203
/// ML-KEM-1024 encapsulation key validity.
pub(crate) fn validate_offer_v2(payload: &[u8]) -> Result<([u8; KEY_LEN], EncapsulationKey<MlKem1024>), Reject> {
    if payload.is_empty() {
        return Err(Reject::Length);
    }
    if payload[0] < VERSION_V2 {
        return Err(Reject::UnsupportedVersion);
    }
    if payload.len() < HEADER_LEN_V2 {
        return Err(Reject::Length);
    }
    let hints_len = u16::from_be_bytes([payload[HEADER_LEN_V2 - 2], payload[HEADER_LEN_V2 - 1]]) as usize;
    if hints_len > MAX_HINTS {
        return Err(Reject::HintsTooLong);
    }
    if payload.len() != HEADER_LEN_V2 + hints_len {
        return Err(Reject::Length);
    }
    if payload[2] != ROLE_OFFER {
        return Err(Reject::WrongRole);
    }
    let mut e = [0u8; KEY_LEN];
    e.copy_from_slice(&payload[3..3 + KEY_LEN]);
    if !is_canonical(&e) {
        return Err(Reject::NonCanonicalKey);
    }
    let ek_slice = &payload[3 + KEY_LEN..3 + KEY_LEN + MLKEM_EK_LEN];
    let ek_key = ek_slice.try_into().map_err(|_| Reject::InvalidKemKey)?;
    let ek = EncapsulationKey::<MlKem1024>::new(&ek_key).map_err(|_| Reject::InvalidKemKey)?;
    Ok((e, ek))
}

/// Checks a v2 Answer payload format and canonical X25519 key.
pub(crate) fn validate_answer_v2(payload: &[u8]) -> Result<([u8; KEY_LEN], [u8; MLKEM_CT_LEN]), Reject> {
    if payload.is_empty() {
        return Err(Reject::Length);
    }
    if payload[0] < VERSION_V2 {
        return Err(Reject::UnsupportedVersion);
    }
    if payload.len() < HEADER_LEN_V2 {
        return Err(Reject::Length);
    }
    let hints_len = u16::from_be_bytes([payload[HEADER_LEN_V2 - 2], payload[HEADER_LEN_V2 - 1]]) as usize;
    if hints_len > MAX_HINTS {
        return Err(Reject::HintsTooLong);
    }
    if payload.len() != HEADER_LEN_V2 + hints_len {
        return Err(Reject::Length);
    }
    if payload[2] != ROLE_ANSWER {
        return Err(Reject::WrongRole);
    }
    let mut e = [0u8; KEY_LEN];
    e.copy_from_slice(&payload[3..3 + KEY_LEN]);
    if !is_canonical(&e) {
        return Err(Reject::NonCanonicalKey);
    }
    let mut ct = [0u8; MLKEM_CT_LEN];
    ct.copy_from_slice(&payload[3 + KEY_LEN..3 + KEY_LEN + MLKEM_CT_LEN]);
    Ok((e, ct))
}

/// Checks the v1 payload format and returns its `E`: the length rule and the
/// canonical-`E` rule of spec 01, unchanged. Spec 07 v1 validates a received
/// payload with exactly this.
pub(crate) fn validate(payload: &[u8]) -> Result<[u8; KEY_LEN], Reject> {
    if payload.len() < HEADER_LEN {
        return Err(Reject::Length);
    }
    let hints_len = u16::from_be_bytes([payload[34], payload[35]]) as usize;
    if hints_len > MAX_HINTS {
        return Err(Reject::HintsTooLong);
    }
    if payload.len() != HEADER_LEN + hints_len {
        return Err(Reject::Length);
    }
    let mut e = [0u8; KEY_LEN];
    e.copy_from_slice(&payload[2..34]);
    if !is_canonical(&e) {
        return Err(Reject::NonCanonicalKey);
    }
    Ok(e)
}

/// True unless the high bit is set or the little-endian value is at least
/// `2^255 - 19`. Inspects the raw bytes, before any X25519 processing.
pub(crate) fn is_canonical(e: &[u8; KEY_LEN]) -> bool {
    if e[31] & 0x80 != 0 {
        return false;
    }
    // p = 2^255 - 19 is ed ff .. ff 7f in little-endian.
    let at_or_above_p = e[31] == 0x7f && e[1..31].iter().all(|&b| b == 0xff) && e[0] >= 0xed;
    !at_or_above_p
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        let chars = [n >> 18, n >> 12, n >> 6, n].map(|v| B64[(v & 63) as usize] as char);
        out.extend(&chars[..chunk.len() + 1]);
    }
    out
}

/// Decodes canonical unpadded base64url. Returns `None` unless re-encoding
/// the result reproduces the input exactly.
fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let input = text.as_bytes();
    if input.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 2);
    for chunk in input.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let v = B64.iter().position(|&a| a == c)? as u32;
            n |= v << (18 - 6 * i);
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..chunk.len() - 1]);
    }
    (base64url_encode(&out) == text).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(json: &str, name: &str) -> String {
        let key = format!("\"{name}\": ");
        let rest = &json[json.find(&key).expect("field present") + key.len()..];
        let rest = rest.trim_start_matches('"');
        let end = rest.find(['"', ',', '\n']).expect("field end");
        rest[..end].to_string()
    }

    fn bytes(json: &str, name: &str) -> Vec<u8> {
        hex::decode(field(json, name)).expect("hex")
    }

    /// Spec 01 check 2: every intermediate value of the published vector,
    /// which was computed by `tests/vectors/gen_pairing_vector.py`.
    #[test]
    fn known_answer_vector_intermediates() {
        let v = include_str!("../../../tests/vectors/pairing-01.json");
        let a_private: [u8; 32] = bytes(v, "a_private").try_into().unwrap();
        let b_private: [u8; 32] = bytes(v, "b_private").try_into().unwrap();
        let (pa, pb) = (bytes(v, "a_payload"), bytes(v, "b_payload"));

        // The implementation derives the same public keys as the vector.
        let (a_secret, b_secret) = (StaticSecret::from(a_private), StaticSecret::from(b_private));
        assert_eq!(PublicKey::from(&a_secret).as_bytes()[..], pa[2..34]);
        assert_eq!(PublicKey::from(&b_secret).as_bytes()[..], pb[2..34]);

        let da = derive(&a_secret, &pa, &pb).unwrap();
        let db = derive(&b_secret, &pb, &pa).unwrap();
        for d in [&da, &db] {
            assert_eq!(d.version.to_string(), field(v, "version"));
            assert_eq!(d.trace.k[..], bytes(v, "k")[..]);
            assert_eq!(d.trace.transcript, bytes(v, "transcript"));
            assert_eq!(kdf::hash(&d.trace.transcript)[..], bytes(v, "salt")[..]);
            assert_eq!(d.trace.prk[..], bytes(v, "extract")[..]);
            assert_eq!(d.ps[..], bytes(v, "ps")[..]);
            assert_eq!(d.roots.lo[..], bytes(v, "root_lo")[..]);
            assert_eq!(d.roots.hi[..], bytes(v, "root_hi")[..]);
        }
        assert_eq!(da.side, Side::Lo);
        assert_eq!(db.side, Side::Hi);
        assert_eq!(field(v, "a_side"), "lo");

        // The vector is only useful if the two orders disagree.
        let le = |p: &[u8]| p[2..34].iter().rev().copied().collect::<Vec<u8>>();
        assert!(pa[2..34] < pb[2..34]);
        assert!(le(&pa) > le(&pb));
    }

    #[test]
    fn longest_text_is_exactly_the_cap() {
        let c1 = Ceremony::start_v1(0, &[0u8; MAX_HINTS]).unwrap();
        assert_eq!(c1.payload_text().unwrap().len(), MAX_TEXT_LEN_V1);
        let c2 = Ceremony::start(0, &[0u8; MAX_HINTS]).unwrap();
        assert_eq!(c2.payload_text().unwrap().len(), MAX_TEXT_LEN_V2);
    }

    #[test]
    fn v2_pq_pairing_agrees_and_rejects_v1_downgrade() {
        let mut offerer = Ceremony::start(CAP_ACCEPTS_INBOUND, b"abcd").unwrap();
        let offer = offerer.payload().unwrap().to_vec();
        assert_eq!(offer.len(), HEADER_LEN_V2 + 4);
        assert_eq!((offer[0], offer[2]), (VERSION_V2, ROLE_OFFER));

        // Anti-downgrade: v2 ceremony rejects v1 payload.
        let v1_peer = Ceremony::start_v1(CAP_ACCEPTS_INBOUND, b"").unwrap();
        assert_eq!(
            offerer.complete(v1_peer.payload().unwrap()).unwrap_err(),
            Error::Rejected(Reject::UnsupportedVersion)
        );
        assert!(offerer.is_open());

        // Responder produces Answer and PairRecord (Side::Hi, version 2).
        let (rec_r, answer) = Ceremony::respond(&offer, CAP_WILL_RELAY, b"ef").unwrap();
        assert_eq!(answer.payload().len(), HEADER_LEN_V2 + 2);
        assert_eq!((answer.payload()[0], answer.payload()[2]), (VERSION_V2, ROLE_ANSWER));
        assert_eq!((rec_r.version(), rec_r.side()), (VERSION_V2, Side::Hi));

        // Offerer completes with Answer and derives identical PS and chain roots.
        let rec_o = offerer.complete(answer.payload()).unwrap();
        assert_eq!((rec_o.version(), rec_o.side()), (VERSION_V2, Side::Lo));
        assert_eq!(rec_o.pair_secret_for_tests(), rec_r.pair_secret_for_tests());
        assert_eq!(rec_o.chain_roots_for_tests(), rec_r.chain_roots_for_tests());
        assert_eq!(rec_o.peer_hints(), b"ef");
        assert_eq!(rec_r.peer_hints(), b"abcd");
        assert!(!offerer.is_open());
    }

    #[test]
    fn v2_complete_or_respond_handles_both_roles() {
        let mut a = Ceremony::start(0, b"").unwrap();
        let mut b = Ceremony::start(0, b"").unwrap();
        let offer_a = a.payload().unwrap().to_vec();
        // B scans A's Offer -> responds automatically!
        let (rec_b, answer) = match b.complete_or_respond(&offer_a).unwrap() {
            CeremonyOutcome::PairedWithAnswer { record, answer } => (record, answer),
            CeremonyOutcome::Paired(_) => panic!("expected answer"),
        };
        // A scans B's Answer -> finishes!
        let rec_a = match a.complete_or_respond(answer.payload()).unwrap() {
            CeremonyOutcome::Paired(record) => record,
            CeremonyOutcome::PairedWithAnswer { .. } => panic!("expected final paired"),
        };
        assert_eq!(rec_a.pair_secret_for_tests(), rec_b.pair_secret_for_tests());
        assert_eq!(rec_a.chain_roots_for_tests(), rec_b.chain_roots_for_tests());
        assert_eq!((rec_a.side(), rec_b.side()), (Side::Lo, Side::Hi));
    }

    #[test]
    fn canonical_boundaries() {
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        assert!(!is_canonical(&p), "p itself");
        p[0] = 0xec;
        assert!(is_canonical(&p), "p - 1");
        p[0] = 0xff;
        assert!(!is_canonical(&p), "2^255 - 1");
        let mut high = [0u8; 32];
        high[31] = 0x80;
        assert!(!is_canonical(&high), "high bit");
        assert!(is_canonical(&[0u8; 32]), "zero is canonical; DH rejects it");
    }

    #[test]
    fn base64url_round_trips_every_length() {
        for len in 0..80usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            let text = base64url_encode(&data);
            assert!(!text.contains('='));
            assert_eq!(base64url_decode(&text).as_deref(), Some(&data[..]));
        }
    }

    #[test]
    fn base64url_matches_rfc_4648_vectors() {
        for (plain, enc) in [("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg")] {
            assert_eq!(base64url_encode(plain.as_bytes()), enc);
        }
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
    }
}
