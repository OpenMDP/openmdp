//! Spec 01 (pairing) checks, through the public API only.
//! Each test names the check in `spec/01-pairing.md` it covers.

use mdp::pairing::{
    CAP_ACCEPTS_INBOUND, CAP_WILL_HOLD, CAP_WILL_RELAY, Ceremony, Error, MAX_HINTS, Reject, Side,
    StartError, State,
};

const VECTOR: &str = include_str!("../../../tests/vectors/pairing-01.json");

fn field(name: &str) -> String {
    let key = format!("\"{name}\": \"");
    let rest = &VECTOR[VECTOR.find(&key).expect("field present") + key.len()..];
    rest[..rest.find('"').unwrap()].to_string()
}

fn vec_bytes(name: &str) -> Vec<u8> {
    hex::decode(field(name)).unwrap()
}

fn pair() -> (Ceremony, Ceremony) {
    (
        Ceremony::start_v1(CAP_ACCEPTS_INBOUND, b"").unwrap(),
        Ceremony::start_v1(CAP_WILL_RELAY | CAP_WILL_HOLD, &[9u8; 12]).unwrap(),
    )
}

/// A syntactically valid payload around the given key bytes.
fn payload_with_key(e: [u8; 32]) -> Vec<u8> {
    let mut p = vec![1, 0];
    p.extend_from_slice(&e);
    p.extend_from_slice(&[0, 0]);
    p
}

#[test]
fn check_01_mutual_exchange_agrees() {
    let (mut a, mut b) = pair();
    let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
    let ra = a.complete(&pb).unwrap();
    let rb = b.complete(&pa).unwrap();
    assert_eq!(ra.pair_secret_for_tests(), rb.pair_secret_for_tests());
    assert_eq!(ra.chain_roots_for_tests(), rb.chain_roots_for_tests());
    assert!(ra.chain_roots_for_tests().is_some());
    assert_ne!(ra.side(), rb.side());
    assert_eq!((ra.version(), rb.version()), (1, 1));
    assert_eq!(ra.peer_hints(), &[9u8; 12]);
    assert_eq!(rb.peer_caps(), CAP_ACCEPTS_INBOUND);
    assert_eq!(ra.state(), State::Unconfirmed);
}

#[test]
fn check_02_known_answer_vector() {
    let a_private: [u8; 32] = vec_bytes("a_private").try_into().unwrap();
    let b_private: [u8; 32] = vec_bytes("b_private").try_into().unwrap();
    let (pa, pb) = (vec_bytes("a_payload"), vec_bytes("b_payload"));
    let mut a = Ceremony::from_test_inputs(a_private, pa[0], pa[1], &pa[36..]);
    let mut b = Ceremony::from_test_inputs(b_private, pb[0], pb[1], &pb[36..]);
    assert_eq!(a.payload().unwrap(), &pa[..]);
    assert_eq!(b.payload().unwrap(), &pb[..]);
    let ra = a.complete(&pb).unwrap();
    let rb = b.complete(&pa).unwrap();
    assert_eq!(ra.pair_secret_for_tests()[..], vec_bytes("ps")[..]);
    assert_eq!(rb.pair_secret_for_tests()[..], vec_bytes("ps")[..]);
    let (lo, hi) = ra.chain_roots_for_tests().unwrap();
    assert_eq!(lo[..], vec_bytes("root_lo")[..]);
    assert_eq!(hi[..], vec_bytes("root_hi")[..]);
    assert_eq!(rb.chain_roots_for_tests(), Some((lo, hi)));
    // The roots are siblings of the pair secret, and all three differ.
    assert_ne!(lo, hi);
    assert_ne!(lo[..], ra.pair_secret_for_tests()[..]);
    assert_eq!((ra.side(), rb.side()), (Side::Lo, Side::Hi));
}

#[test]
fn check_03_every_ceremony_has_a_new_key() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let mut c = Ceremony::start_v1(0, b"").unwrap();
        assert!(seen.insert(c.payload().unwrap()[2..34].to_vec()));
        c.end(); // a ceremony started after an ended one is also fresh
    }
}

#[test]
fn check_04_encodings_hold_the_payload_and_nothing_else() {
    let hints = [3u8; 7];
    let c = Ceremony::start_v1(CAP_WILL_HOLD, &hints).unwrap();
    let p = c.payload().unwrap();
    assert_eq!(p.len(), 36 + hints.len());
    assert_eq!((p[0], p[1]), (1, CAP_WILL_HOLD));
    assert_eq!(&p[34..36], &[0, 7]);
    assert_eq!(&p[36..], &hints);
    // The text form decodes to exactly the payload: completing with it
    // gives the same secret as completing with the bytes.
    let mut x = Ceremony::start_v1(0, b"").unwrap();
    let mut y = Ceremony::from_test_inputs([5u8; 32], 1, 0, b"");
    let mut y2 = Ceremony::from_test_inputs([5u8; 32], 1, 0, b"");
    let (px, px_text) = (x.payload().unwrap().to_vec(), x.payload_text().unwrap());
    let _ = x.complete(y.payload().unwrap()).unwrap();
    let from_bytes = y.complete(&px).unwrap();
    let from_text = y2.complete_text(&px_text).unwrap();
    assert_eq!(from_bytes.pair_secret_for_tests(), from_text.pair_secret_for_tests());
}

#[test]
fn check_05_any_changed_bit_breaks_agreement() {
    let a_private: [u8; 32] = vec_bytes("a_private").try_into().unwrap();
    let b_private: [u8; 32] = vec_bytes("b_private").try_into().unwrap();
    let (pa, pb) = (vec_bytes("a_payload"), vec_bytes("b_payload"));
    let honest = vec_bytes("ps");

    // B's payload is altered on its way to A; B keeps its own copy.
    for bit in 0..pb.len() * 8 {
        let mut tampered = pb.clone();
        tampered[bit / 8] ^= 1 << (bit % 8);
        let mut a = Ceremony::from_test_inputs(a_private, pa[0], pa[1], &pa[36..]);
        let mut b = Ceremony::from_test_inputs(b_private, pb[0], pb[1], &pb[36..]);
        let rb = b.complete(&pa).unwrap();
        assert_eq!(rb.pair_secret_for_tests()[..], honest[..]);
        match a.complete(&tampered) {
            Ok(ra) => assert_ne!(ra.pair_secret_for_tests(), rb.pair_secret_for_tests(), "bit {bit}"),
            Err(Error::Rejected(_)) => {}
            Err(e) => panic!("bit {bit}: {e}"),
        }
    }
}

#[test]
fn check_05_changed_version_max_with_same_agreed_version() {
    let (mut a, mut b) = pair();
    let pa = a.payload().unwrap().to_vec();
    let mut pb_seen_by_a = b.payload().unwrap().to_vec();
    pb_seen_by_a[0] = 7; // min(1, 7) is still 1
    let ra = a.complete(&pb_seen_by_a).unwrap();
    let rb = b.complete(&pa).unwrap();
    assert_eq!((ra.version(), rb.version()), (1, 1));
    assert_ne!(ra.pair_secret_for_tests(), rb.pair_secret_for_tests());
}

#[test]
fn check_06_version_agreement() {
    let (mut a, b) = pair();
    let mut higher = b.payload().unwrap().to_vec();
    higher[0] = 200;
    assert_eq!(a.complete(&higher).unwrap().version(), 1);

    let (mut a, b) = pair();
    let mut zero = b.payload().unwrap().to_vec();
    zero[0] = 0;
    assert_eq!(a.complete(&zero).unwrap_err(), Error::Rejected(Reject::UnsupportedVersion));
    assert!(a.is_open());
}

#[test]
fn check_07_malformed_payloads_are_rejected() {
    let (mut a, b) = pair();
    let good = b.payload().unwrap().to_vec();
    let own = a.payload().unwrap().to_vec();
    let reject = |c: &mut Ceremony, p: &[u8], why: Reject| {
        assert_eq!(c.complete(p).unwrap_err(), Error::Rejected(why), "{why:?}");
        assert!(c.is_open());
    };

    reject(&mut a, &good[..35], Reject::Length);
    reject(&mut a, &[], Reject::Length);
    reject(&mut a, &good[..good.len() - 1], Reject::Length); // truncated hints
    let mut trailing = good.clone();
    trailing.push(0);
    reject(&mut a, &trailing, Reject::Length);

    let mut long = good[..34].to_vec();
    long.extend_from_slice(&65u16.to_be_bytes());
    long.extend_from_slice(&[0u8; 65]);
    reject(&mut a, &long, Reject::HintsTooLong);

    let mut high_bit = good.clone();
    high_bit[33] |= 0x80;
    reject(&mut a, &high_bit, Reject::NonCanonicalKey);

    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    reject(&mut a, &payload_with_key(p), Reject::NonCanonicalKey);

    reject(&mut a, &own, Reject::OwnKey);

    // Low-order points: canonical encodings whose DH result is all zero.
    reject(&mut a, &payload_with_key([0u8; 32]), Reject::ZeroSharedSecret);
    let mut one = [0u8; 32];
    one[0] = 1;
    reject(&mut a, &payload_with_key(one), Reject::ZeroSharedSecret);

    // Boundary sizes that must be accepted.
    let max = Ceremony::start_v1(0, &[1u8; MAX_HINTS]).unwrap();
    assert_eq!(a.complete(max.payload().unwrap()).unwrap().peer_hints().len(), MAX_HINTS);
    let mut a2 = Ceremony::start_v1(0, b"").unwrap();
    let empty = Ceremony::start_v1(0, b"").unwrap();
    assert!(a2.complete(empty.payload().unwrap()).unwrap().peer_hints().is_empty());
}

#[test]
fn check_08_text_must_be_canonical() {
    let (mut a, b) = pair();
    let good = b.payload_text().unwrap();
    let bad = |c: &mut Ceremony, t: &str| {
        assert_eq!(c.complete_text(t).unwrap_err(), Error::Rejected(Reject::Text), "{t:?}");
        assert!(c.is_open());
    };
    bad(&mut a, &format!("{good}="));
    bad(&mut a, &format!(" {good}"));
    bad(&mut a, &format!("{good}\n"));
    bad(&mut a, &good.replacen(|c: char| c.is_ascii_alphanumeric(), "+", 1));
    bad(&mut a, &good.replacen(|c: char| c.is_ascii_alphanumeric(), "/", 1));
    bad(&mut a, &format!("{good}A")); // length 1 mod 4 is impossible
    // b's payload is 48 bytes, a multiple of 3, so its text has no partial
    // final group. Use payloads with one and two trailing bytes for that.
    for hint_len in [1usize, 2] {
        let c = Ceremony::start_v1(0, &vec![0xaa; hint_len]).unwrap();
        let text = c.payload_text().unwrap();
        let last = text.chars().last().unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let index = alphabet.find(last).unwrap();
        // Setting the lowest bit leaves non-zero unused bits in the last character.
        let altered = alphabet.as_bytes()[index | 1] as char;
        assert_ne!(altered, last);
        bad(&mut a, &format!("{}{altered}", &text[..text.len() - 1]));
    }
    assert!(a.complete_text(&good).is_ok());
}

#[test]
fn check_09_reserved_caps_bits() {
    // Own payload never has them set.
    assert_eq!(Ceremony::start_v1(0b1000, b"").err(), Some(StartError::ReservedCaps));
    assert_eq!(Ceremony::start_v1(0x80, b"").err(), Some(StartError::ReservedCaps));
    // A peer payload with them set is accepted and read as if they were clear...
    let (mut a, mut b) = pair();
    let pa = a.payload().unwrap().to_vec();
    let mut pb = b.payload().unwrap().to_vec();
    pb[1] |= 0xf8;
    let ra = a.complete(&pb).unwrap();
    assert_eq!(ra.peer_caps(), CAP_WILL_RELAY | CAP_WILL_HOLD);
    // ...but they enter the transcript as received, so B, who sent them
    // clear, derives a different secret.
    let rb = b.complete(&pa).unwrap();
    assert_ne!(ra.pair_secret_for_tests(), rb.pair_secret_for_tests());
}

#[test]
fn check_10_ceremony_survives_a_rejected_payload() {
    let (mut a, mut b) = pair();
    let (pa, pb) = (a.payload().unwrap().to_vec(), b.payload().unwrap().to_vec());
    assert!(a.complete(b"https://example.com/not-a-payload").is_err());
    assert!(a.complete_text("not base64url!").is_err());
    assert_eq!(a.payload().unwrap(), &pa[..], "the payload being shown is unchanged");
    let ra = a.complete(&pb).unwrap();
    let rb = b.complete(&pa).unwrap();
    assert_eq!(ra.pair_secret_for_tests(), rb.pair_secret_for_tests());
}

#[test]
fn check_08_overlong_text_is_rejected_before_decoding() {
    let (mut a, _) = pair();
    let huge = "A".repeat(4 * 1024 * 1024);
    assert_eq!(a.complete_text(&huge).unwrap_err(), Error::Rejected(Reject::Text));
    assert!(a.is_open());
}

#[test]
fn check_11_one_record_per_ceremony() {
    let (mut a, b) = pair();
    let pb = b.payload().unwrap().to_vec();
    let c = Ceremony::start_v1(0, b"").unwrap();
    let (pc, pc_text) = (c.payload().unwrap().to_vec(), c.payload_text().unwrap());
    assert!(a.complete(&pb).is_ok());
    assert!(!a.is_open());
    assert_eq!(a.complete(&pb).unwrap_err(), Error::CeremonyEnded);
    assert_eq!(a.complete(&pc).unwrap_err(), Error::CeremonyEnded);
    assert_eq!(a.complete_text(&pc_text).unwrap_err(), Error::CeremonyEnded);
    // `complete` takes `&mut self`, so two completions cannot run at once.

    let mut ended = Ceremony::start_v1(0, b"").unwrap();
    ended.end();
    assert_eq!(ended.complete(&pb).unwrap_err(), Error::CeremonyEnded);
}

#[test]
fn check_11_payload_is_withdrawn_when_the_ceremony_ends() {
    let (mut a, b) = pair();
    let pb = b.payload().unwrap().to_vec();
    a.complete(&pb).unwrap();
    assert!(a.payload().is_none() && a.payload_text().is_none());
    let mut ended = Ceremony::start_v1(0, b"").unwrap();
    ended.end();
    assert!(ended.payload().is_none());
}

#[test]
fn check_12_pairing_code_has_no_network_access() {
    // Pairing must never send or listen on a network bearer. The module is
    // pure computation; this guards against a later edit adding I/O to it.
    let source = include_str!("../src/pairing.rs");
    for needle in ["std::net", "UdpSocket", "TcpStream", "TcpListener", "tokio"] {
        assert!(!source.contains(needle), "pairing.rs mentions {needle}");
    }
}

#[test]
fn start_rejects_long_hints() {
    assert_eq!(Ceremony::start_v1(0, &[0u8; MAX_HINTS + 1]).err(), Some(StartError::HintsTooLong));
}

#[test]
fn check_15_label_is_not_serialized() {
    let label = b"mdp1 pair secret";
    let (mut a, b) = pair();
    let has = |hay: &[u8]| hay.windows(label.len()).any(|w| w == label);
    assert!(!has(a.payload().unwrap()));
    assert!(!has(a.payload_text().unwrap().as_bytes()));
    let r = a.complete(b.payload().unwrap()).unwrap();
    assert!(!format!("{r:?}").contains("mdp1"));
}
