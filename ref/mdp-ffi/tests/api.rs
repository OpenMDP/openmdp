//! What the node refuses, where it opens its store, and what a pairing
//! does with a bad payload. The two table tests at the end bind nothing:
//! a pairing payload is never put on a network (spec 01, "The channel").

mod common;

use std::path::{Path, PathBuf};

use common::*;
use mdp_ffi::{Node, NodeError, NodeEvent, PairingOffer};

/// A configuration that cannot work is refused before anything is opened.
#[test]
fn a_bad_configuration_is_refused() {
    let dir = scratch("config");
    let refused = |change: &dyn Fn(&mut mdp_ffi::NodeConfig)| {
        let mut config = config(&dir, "a", Some(std::net::Ipv4Addr::new(192, 0, 2, 1)));
        change(&mut config);
        match Node::start(config, Recorder::new()) {
            Err(NodeError::Config { .. }) => {}
            Err(other) => panic!("not a configuration error: {other}"),
            Ok(_) => panic!("started"),
        }
    };
    refused(&|c| c.initiation_timeout_ms = 0);
    refused(&|c| c.gate_wait_ms = c.initiation_timeout_ms - 1);
    refused(&|c| c.bind_address = Some("0.0.0.0".into()));
    refused(&|c| c.bind_address = Some("::1".into()));
    refused(&|c| c.bind_address = Some("not an address".into()));
    refused(&|c| c.port_file = format!("{}/port", c.store_dir));
    refused(&|c| c.port_file = String::new());
    // Relative store paths, or with `file://` left on.
    refused(&|c| c.store_dir = "a-store".into());
    refused(&|c| c.store_dir = format!("file://{}", c.store_dir));
    refused(&|c| c.store_root = Some("root".into()));
    // A relative port file would resolve against the working directory.
    refused(&|c| c.port_file = "a.port".into());
    refused(&|c| c.port_file = format!("file://{}", c.port_file));
    // Nothing was created.
    assert!(!dir.join("a-store").exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// With `store_root`, the store opens inside that root (as in a mobile
/// sandbox, gap S1) and is refused outside it.
#[test]
fn the_store_opens_within_its_root() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("root");
    let mut inside = config(&dir, "a", Some(ip));
    inside.store_root = Some(dir.to_string_lossy().into_owned());
    let recorder = Recorder::new();
    let node = Node::start(inside, recorder.clone()).unwrap();
    assert!(recorder.wait(WAIT, |e| matches!(e, mdp_ffi::NodeEvent::Ready { .. })).is_some(), "{}", recorder.shown());
    node.stop();
    assert!(dir.join("a-store").is_dir());

    let mut outside = config(&dir, "b", Some(ip));
    outside.store_root = Some(dir.join("elsewhere").to_string_lossy().into_owned());
    assert!(matches!(Node::start(outside, Recorder::new()), Err(NodeError::Store { .. })));
    let _ = std::fs::remove_dir_all(dir);
}

/// A rejected payload leaves the pairing open, so a wrong scan does not
/// spoil it; with no pairing open there is nothing to complete; a
/// cancelled pairing cannot be completed.
///
/// Spec 01, checks 6, 7 and 10 (review confirmation 17, C2 and C3). Neither
/// node has a route, so neither has a socket, and the only way between them
/// is a file. While both offers are out, A is handed its own key in its own
/// payload, in a different valid payload (one hint byte more) and as text,
/// B's text as raw bytes (the raw entry point takes no text), and B's
/// payload with `version_max` 0, as bytes and as canonical text: each is
/// rejected, nothing is said and nothing stored, and no pair is made (A's
/// two preliminary rejections, text that is not base64url and 10 zero
/// bytes, are held to the same snapshot, taken before them: review
/// confirmation 22, C6). B is handed A's text with a space,
/// a line break or `=` added. Both ceremonies then complete with the
/// exact payloads, and a file each way opens on its first presentation,
/// and opens nothing on its second: so each record was made
/// under the key its offer showed, in the ceremony the person started, not
/// in one replaced after a rejection (a silent restart, at a lower version
/// or not, would leave the two records unable to talk). The removed pair
/// stays removed after a restart.
#[test]
fn a_pairing_survives_a_bad_payload() {
    let dir = scratch("pairing");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let config_a = config(&dir, "a", None);
    let a = start_no_route(&dir, "a", ra.clone());
    let b = start_no_route(&dir, "b", rb.clone());
    assert_eq!(a.pairing_complete_text("AAAA".into()), Err(NodeError::NoCeremony));

    let offer_a = a.pairing_start_v1().unwrap();
    assert!(offer_a.payload.len() >= 36);
    // Every file under the scratch root, before A's first rejection: each
    // of A's nine rejections below, the two preliminary ones included,
    // leaves them as they were (review confirmation 22, C6).
    let files = stored(&dir);
    assert!(matches!(a.pairing_complete_text("not base64url!".into()), Err(NodeError::PayloadRejected { .. })));
    assert!(stored(&dir) == files, "not base64url: stored something");
    assert!(matches!(a.pairing_complete_bytes(vec![0; 10]), Err(NodeError::PayloadRejected { .. })));
    assert!(stored(&dir) == files, "10 zero bytes: stored something");

    let offer_b = b.pairing_start_v1().unwrap();
    assert!(stored(&dir) == files, "B's start stored something");
    let mut zero = offer_b.payload.clone();
    zero[0] = 0;
    let own_other = with_hints(&offer_a.payload, &[7]);
    assert!(acceptable(&own_other) && own_other != offer_a.payload);
    let text_bytes = offer_b.text.as_bytes().to_vec();
    assert!(!acceptable(&text_bytes), "B's text, as bytes, is no payload");
    let rejected: [(&str, Completion); 7] = [
        // Spec 01: "Reject if they are equal" (the two `E`), whatever the
        // rest of the payload holds.
        ("its own payload", &|| a.pairing_complete_bytes(offer_a.payload.clone())),
        ("its own E with a hint byte more", &|| a.pairing_complete_bytes(own_other.clone())),
        ("its own E with a hint byte more, as text", &|| a.pairing_complete_text(b64(&own_other))),
        ("its own text", &|| a.pairing_complete_text(offer_a.text.clone())),
        // The raw bytes of a QR code are not text: no fallback to it.
        ("B's text as raw bytes", &|| a.pairing_complete_bytes(text_bytes.clone())),
        // No supported version; no automatic retry at a lower one.
        ("B's payload with version_max 0", &|| a.pairing_complete_bytes(zero.clone())),
        // The same as canonical text: the text path does not promote it to a
        // supported version either (review confirmation 21, C6).
        ("B's version_max 0 as canonical text", &|| a.pairing_complete_text(b64(&zero))),
    ];
    for (what, complete) in rejected {
        let answer = complete();
        assert!(matches!(answer, Err(NodeError::PayloadRejected { .. })), "{what}: {answer:?}");
        assert!(stored(&dir) == files, "{what}: stored something");
        assert!(a.status().unwrap().peers.is_empty(), "{what}: a pair");
    }
    let end = fence(&a, &ra, 0);
    assert!(!ra.since(0).iter().any(|e| matches!(e, NodeEvent::Paired { .. })), "{}", ra.shown());
    assert_eq!(ra.since(0).last(), Some(&end));

    // The bytes of a QR code work as the text does.
    assert_eq!(a.pairing_complete_bytes(offer_b.payload).map(|r| r.peer), Ok(1));
    // The text exactly as given (spec 01, "Encodings"): each of these
    // differs from the exact text in one way only (review confirmation 16,
    // C1), each is rejected and the pairing stays open; the exact text
    // completes it. Every class of the rule: `pairing_text_is_taken_exactly_as_given`.
    for bad in [format!(" {}", offer_a.text), format!("{}\n", offer_a.text), format!("{}=", offer_a.text)] {
        assert!(matches!(b.pairing_complete_text(bad), Err(NodeError::PayloadRejected { .. })));
    }
    assert_eq!(b.pairing_complete_text(offer_a.text.clone()).map(|r| r.peer), Ok(1));
    // One pairing gives one pair.
    assert_eq!(a.pairing_complete_text(offer_a.text), Err(NodeError::NoCeremony));

    // The same ceremonies on both sides: a file each way opens once, with
    // its line (review confirmation 17, C2), and opens nothing when it is
    // presented again (review confirmation 22, C5). No socket: only the file.
    let to_b = file_out_once(&a, &ra, 1, "same ceremony".into()).unwrap();
    read_opens(&b, &rb, &to_b, Some(filed(1, "same ceremony")));
    let to_a = file_out_once(&b, &rb, 1, "same ceremony, back".into()).unwrap();
    read_opens(&a, &ra, &to_a, Some(filed(1, "same ceremony, back")));
    read_nothing(&b, &rb, &to_b);
    read_nothing(&a, &ra, &to_a);

    b.pairing_start_v1().unwrap();
    b.pairing_cancel();
    assert_eq!(b.pairing_complete_text("AAAA".into()), Err(NodeError::NoCeremony));

    // Removal, and an unknown pair.
    assert_eq!(a.set_holders(7, vec![1]), Ok(false));
    assert_eq!(a.remove_pair(1), Ok(true));
    // Spec 01: "Dropping a pairing is deleting the pair record": the state
    // file is gone, not left damaged (review confirmation 18, C11).
    assert!(!pair_file(&dir, 1).exists(), "the pair record is still stored");
    assert_eq!(a.remove_pair(1), Ok(false));
    assert!(a.status().unwrap().peers.is_empty());

    a.stop();
    assert_eq!(a.status(), Err(NodeError::NotRunning));
    a.stop();
    drop(a);
    // Removed means deleted: not there after a restart either (review
    // confirmation 17, section D).
    let r = Recorder::new();
    let again = Node::start_with_route_probe(config_a, r.clone(), Box::new(|_| None)).unwrap();
    assert!(again.status().unwrap().peers.is_empty());
    // Nothing left to load, so nothing refused either (review confirmation
    // 18, C11).
    assert!(r.wait(WAIT, |e| *e == NodeEvent::Ready { pairs: vec![], refused: vec![] }).is_some(), "{}", r.shown());
    drop((again, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// A completion to try.
type Completion<'a> = &'a dyn Fn() -> Result<mdp_ffi::PairingResult, NodeError>;

/// A change made to a payload on its one delivery.
type Change = Box<dyn Fn(&[u8]) -> Vec<u8>>;

// The text rule and the payload rule of spec 01, decided by the test's own
// code, not the core's (fix round 18 for review confirmation 16).

/// The base64url alphabet (RFC 4648, section 5).
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The longest payload, 36 + 64 bytes, is 134 characters of text.
const LONGEST_TEXT: usize = 134;

/// `2^255 - 19`, little-endian: an `E` at or above it is not canonical.
const P: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// Base64url without padding.
fn b64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// Base64url without padding, decoded leniently: the unused bits of the
/// last character are dropped. `None` for a character outside the
/// alphabet or a length no byte count gives.
fn b64_lenient(text: &str) -> Option<Vec<u8>> {
    let values: Vec<u32> = text.chars().map(|c| ALPHABET.iter().position(|a| char::from(*a) == c).map(|v| v as u32)).collect::<Option<_>>()?;
    if values.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for quad in values.chunks(4) {
        let n = quad.iter().enumerate().fold(0u32, |n, (i, v)| n | (v << (18 - 6 * i)));
        for i in 0..quad.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// Spec 01, "Encodings", Text: the bytes, only if "it decodes and
/// re-encoding the decoded bytes reproduces the input exactly".
fn b64_strict(text: &str) -> Option<Vec<u8>> {
    b64_lenient(text).filter(|bytes| b64(bytes) == text)
}

/// Spec 01, "Pairing payload": at least 36 bytes, `L` at most 64, exactly
/// `36 + L` bytes, and `E` canonical (high bit clear, below `2^255 - 19`).
fn payload_format_ok(p: &[u8]) -> bool {
    if p.len() < 36 {
        return false;
    }
    let l = usize::from(u16::from_be_bytes([p[34], p[35]]));
    if l > 64 || p.len() != 36 + l {
        return false;
    }
    let e = &p[2..34];
    let at_least_p = (0..32).rev().find(|&i| e[i] != P[i]).is_none_or(|i| e[i] > P[i]);
    e[31] & 0x80 == 0 && !at_least_p
}

/// What spec 01 accepts, as far as this test decides it: the format, a
/// supported version (`version_max` at least 1, check 6), and not one of
/// the small-order `E` the tables use (0 and 1, whose `K` is all zero,
/// check 7). The other conditions of acceptance (`E` not the receiver's
/// own) are not met by any payload these tests build.
fn acceptable(p: &[u8]) -> bool {
    let small = |e: &[u8]| e[1..].iter().all(|b| *b == 0) && e[0] <= 1;
    payload_format_ok(p) && p[0] >= 1 && !small(&p[2..34])
}

/// The offer's version, caps and `E`, with these hints (opaque to pairing:
/// spec 01 says a receiver must not reject a payload for their content).
fn with_hints(offer: &[u8], hints: &[u8]) -> Vec<u8> {
    let mut p = offer[..34].to_vec();
    p.extend_from_slice(&(hints.len() as u16).to_be_bytes());
    p.extend_from_slice(hints);
    p
}

/// Four valid payloads from one genuine offer: the offer itself (36 bytes,
/// no hints: no route), one of 40 bytes whose text has `-` and `_` and 4
/// unused bits, the longest (100 bytes), one of 38 bytes (2 unused bits).
fn valid_payloads(offer: &PairingOffer) -> [Vec<u8>; 4] {
    let valid = [
        offer.payload.clone(),
        with_hints(&offer.payload, &[0xfb, 0xff, 0xbf, 0x00]),
        with_hints(&offer.payload, &[0; 64]),
        with_hints(&offer.payload, &[0; 2]),
    ];
    let texts: Vec<String> = valid.iter().map(|p| b64(p)).collect();
    // The test's own encoder agrees with the node's text for the offer.
    assert_eq!(texts[0], offer.text);
    assert_eq!(texts.iter().map(String::len).collect::<Vec<_>>(), [48, 54, LONGEST_TEXT, 51]);
    assert!(texts[1].contains("-_-_"), "{}", texts[1]);
    for (p, t) in valid.iter().zip(&texts) {
        assert!(payload_format_ok(p), "{p:?}");
        assert_eq!(b64_strict(t).as_deref(), Some(&p[..]), "{t}");
    }
    valid
}

/// Two nodes with no route, so with no socket: nothing here is on a
/// network. B's offer is the genuine payload; A receives. A's start events
/// are recorded before this returns (`start_no_route` fences it; review
/// confirmation 17, C7).
fn no_route_pair(dir: &Path) -> (Node, std::sync::Arc<Recorder>, PairingOffer) {
    let ra = Recorder::new();
    let a = start_no_route(dir, "a", ra.clone());
    let b = start_no_route(dir, "b", Recorder::new());
    let offer = b.pairing_start_v1().unwrap();
    b.pairing_cancel();
    drop(b);
    (a, ra, offer)
}

/// The state file of `peer` in A's store (`ref/mdp/src/store.rs`: `pair-`,
/// the handle, `.state`): the one file a completed ceremony leaves (spec
/// 01, check 13).
fn pair_file(root: &Path, peer: u64) -> PathBuf {
    root.join("a-store").join(format!("pair-{peer}.state"))
}

/// One ceremony at A: `bad` gives `PayloadRejected`, says nothing, stores
/// nothing and adds no pair; the ceremony stays open, so `exact` then
/// pairs, said once as `Paired`. Spec 01, check 13: the storage the
/// ceremony wrote holds nothing at all while it has no record, and then
/// the pair record and nothing else: every file under the scratch root
/// (the store and beside it) is compared with a snapshot taken before the
/// ceremony began, and the only difference at the end is the new pair's
/// state file, not empty (review confirmation 17, C5).
fn refused_then_paired(
    a: &Node,
    ra: &Recorder,
    root: &Path,
    what: &str,
    bad: impl FnOnce() -> Result<mdp_ffi::PairingResult, NodeError>,
    exact: impl FnOnce() -> Result<mdp_ffi::PairingResult, NodeError>,
) {
    let (files, pairs) = (stored(root), a.status().unwrap().peers.len());
    let own = a.pairing_start_v1().unwrap();
    let mark = ra.mark();
    let refused = bad();
    assert!(matches!(refused, Err(NodeError::PayloadRejected { .. })), "{what}: {refused:?}");
    // Nothing stored and no pair right after the rejection, before any
    // other completion could clear what it left (review confirmation 23,
    // C6); checked again below, after the own-key rejection too.
    assert!(stored(root) == files, "{what}: rejection left data in storage");
    assert_eq!(a.status().unwrap().peers.len(), pairs, "{what}: rejection installed a pair");
    // The same ceremony, under the same key, is still open: A's own offer
    // is still its own `E`, so it is rejected ("Reject if they are equal").
    // Had the rejection replaced the ceremony with a fresh key, this offer
    // would be a valid peer's and would pair (review confirmation 18, C3).
    let again = a.pairing_complete_bytes(own.payload);
    assert!(matches!(again, Err(NodeError::PayloadRejected { .. })), "{what}: the original key is no longer A's: {again:?}");
    let end = fence(a, ra, mark);
    assert_eq!(ra.since(mark), [end], "{what}: said something");
    assert_eq!(a.status().unwrap().peers.len(), pairs, "{what}: a pair");
    assert!(stored(root) == files, "{what}: stored something");

    let mark = ra.mark();
    let peer = exact().unwrap_or_else(|e| panic!("{what}: the exact payload: {e}")).peer;
    let end = fence(a, ra, mark);
    assert_eq!(ra.since(mark), [NodeEvent::Paired { peer }, end], "{what}");
    assert_eq!(a.status().unwrap().peers.len(), pairs + 1, "{what}");
    let mut after = stored(root);
    assert!(matches!(after.remove(&pair_file(root, peer)), Some(Ok(bytes)) if !bytes.is_empty()), "{what}: the pair is not stored");
    let key_path = root.join("a-store").join("address.key");
    if !files.contains_key(&key_path) {
        let _ = after.remove(&key_path);
    }
    assert!(after == files, "{what}: completion changed storage other than the new pair record");
    new_pair(a, peer, false, false, what);
}

/// Spec 01, check 14: a new record is unconfirmed; check 9: the peer's
/// caps read as bit 1 (will relay) and bit 2 (will hold) alone. Spec 01,
/// "Pairing payload": a hint carries no authority, and one the addresses
/// spec cannot parse is ignored: the payloads these tests build have no
/// hints, opaque ones (`fb ff bf 00`) or zero bytes, so the new pair has
/// no candidate and no current address (review confirmation 17, C6).
fn new_pair(a: &Node, peer: u64, will_relay: bool, will_hold: bool, what: &str) {
    let status = peer_status(&a.status().unwrap(), peer);
    assert_eq!((status.confirmed, status.will_relay, status.will_hold), (false, will_relay, will_hold), "{what}");
    assert!(status.candidates.is_empty() && status.current_address.is_none(), "{what}: {status:?}");
}

/// A class of text that spec 01 ("Encodings", Text) rejects, with the
/// obvious repair a lenient reader would make.
#[derive(Debug, Clone, Copy)]
enum Class {
    Padding,
    WhiteSpace,
    OutsideTheAlphabet,
    StandardAlphabet,
    UnusedBits,
    ImpossibleLength,
    OverTheLongest,
}

impl Class {
    fn repair(self, text: &str) -> String {
        match self {
            Class::Padding => text.trim_end_matches('=').into(),
            Class::WhiteSpace => text.chars().filter(|c| !c.is_whitespace()).collect(),
            Class::OutsideTheAlphabet => text
                .chars()
                .map(|c| if ('\u{ff01}'..='\u{ff5e}').contains(&c) { char::from_u32(c as u32 - 0xfee0).unwrap() } else { c })
                .filter(|c| c.is_ascii() && ALPHABET.contains(&(*c as u8)))
                .collect(),
            Class::StandardAlphabet => text.replace('+', "-").replace('/', "_"),
            Class::UnusedBits => b64(&b64_lenient(text).unwrap()),
            Class::ImpossibleLength => text[..text.len() - 1].into(),
            Class::OverTheLongest => text[..LONGEST_TEXT].into(),
        }
    }
}

/// Spec 01, "Encodings", Text, through `pairing_complete_text`: one case
/// per class the rule excludes (`=`, white space at the start, the end and
/// inside, a line break included, a character outside the alphabet, the
/// standard `+` and `/`, non-zero unused bits, an impossible length, text
/// longer than the longest payload). Each case is built so that the
/// obvious repair gives the exact valid text, and the test's own decoder
/// rejects it. Each gives `PayloadRejected`, says nothing, stores nothing
/// and leaves the ceremony open: the exact text then pairs (spec 01
/// checks 8 and 10). review confirmation 16, C1, and the whole rule.
#[test]
fn pairing_text_is_taken_exactly_as_given() {
    let dir = scratch("pairing-text");
    let (a, ra, offer) = no_route_pair(&dir);
    let [t0, t1, t2, t3] = valid_payloads(&offer).map(|p| b64(&p));
    let mid = |t: &str, s: &str| format!("{}{s}{}", &t[..24], &t[24..]);
    let last = |t: &str, c: char| format!("{}{c}", &t[..t.len() - 1]);
    assert!(t0.starts_with('A') && t1.ends_with("AA") && t3.ends_with('A'));

    use Class::*;
    let cases = [
        (Padding, &t0, format!("{t0}=")),
        (Padding, &t1, format!("{t1}==")),
        (Padding, &t3, format!("{t3}=")),
        (WhiteSpace, &t0, format!(" {t0}")),
        (WhiteSpace, &t0, format!("\t{t0}")),
        (WhiteSpace, &t0, format!("{t0}\n")),
        (WhiteSpace, &t0, format!("{t0}\r\n")),
        (WhiteSpace, &t0, format!("{t0} ")),
        (WhiteSpace, &t0, mid(&t0, " ")),
        (WhiteSpace, &t0, mid(&t0, "\n")),
        (WhiteSpace, &t2, format!("{}\n{}", &t2[..76], &t2[76..])),
        (WhiteSpace, &t0, format!("\u{a0}{t0}")),
        (OutsideTheAlphabet, &t0, mid(&t0, ".")),
        (OutsideTheAlphabet, &t0, format!("{t0}\0")),
        (OutsideTheAlphabet, &t0, mid(&t0, "\u{200b}")),
        (OutsideTheAlphabet, &t0, format!("\u{ff21}{}", &t0[1..])),
        (StandardAlphabet, &t1, t1.replace('-', "+")),
        (StandardAlphabet, &t1, t1.replace('_', "/")),
        (UnusedBits, &t1, last(&t1, 'B')),
        (UnusedBits, &t1, last(&t1, 'I')),
        (UnusedBits, &t3, last(&t3, 'B')),
        (ImpossibleLength, &t0, format!("{t0}A")),
        (OverTheLongest, &t2, format!("{t2}AA")),
        (OverTheLongest, &t2, format!("{t2}AAAA")),
        (OverTheLongest, &t2, format!("{t2}{}", "A".repeat(4000))),
    ];
    for (class, exact, bad) in cases {
        let what = format!("{class:?} {bad:?}");
        assert_eq!(class.repair(&bad), *exact, "{what}: the obvious repair");
        assert_eq!(b64_strict(&bad).filter(|p| acceptable(p)), None, "{what}: the test's own decoder");
        refused_then_paired(&a, &ra, &dir, &what, || a.pairing_complete_text(bad.clone()), || a.pairing_complete_text(exact.clone()));
    }
    // Canonical text whose decoded payload has a byte more than `36 + L`,
    // within the text limit: rejected for the payload, not the alphabet
    // ("A decoded QR code, text or file contains the payload and nothing
    // else"; review confirmation 18, C12).
    let extra = [&offer.payload[..], &[0]].concat();
    let extra_text = b64(&extra);
    assert_eq!(b64_strict(&extra_text).as_deref(), Some(&extra[..]), "canonical text");
    assert!(extra_text.len() < LONGEST_TEXT && !acceptable(&extra));
    refused_then_paired(&a, &ra, &dir, "a decoded trailing byte", || a.pairing_complete_text(extra_text.clone()), || {
        a.pairing_complete_text(offer.text.clone())
    });
    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 01, "Pairing payload", through `pairing_complete_bytes` (the raw
/// bytes of a QR code): the length rule (under 36 bytes, truncated,
/// trailing bytes, `L` above 64, `L` not the hints' length) and an `E`
/// that is not canonical (high bit set; `2^255 - 19` and above), each
/// decided by the test's own check. Each gives `PayloadRejected`, says
/// nothing, stores nothing and leaves the ceremony open: the valid
/// payload it was made from then pairs (spec 01 checks 7 and 10). So does
/// a payload of the right format with `version_max` 0 or an `E` of small
/// order (checks 6 and 7). Hints of 0, 2, 4 and 64 bytes are accepted, and
/// so are `version_max` 2 and any `caps`, read with bits 3 to 7 clear
/// (checks 6 and 9). Every new pair is unconfirmed (check 14). Each
/// rejected case is also given as its canonical text, to
/// `pairing_complete_text`, with the same result: the text path decodes
/// exactly and repairs nothing (review confirmation 22, C2).
#[test]
fn pairing_bytes_are_taken_exactly_as_given() {
    let dir = scratch("pairing-bytes");
    let (a, ra, offer) = no_route_pair(&dir);
    let [p0, p1, p2, p3] = valid_payloads(&offer);
    let changed = |p: &[u8], at: usize, byte: u8| {
        let mut p = p.to_vec();
        p[at] = byte;
        p
    };
    let with_e = |e: [u8; 32]| {
        let mut p = p0.clone();
        p[2..34].copy_from_slice(&e);
        p
    };
    let mut above_p = P;
    above_p[0] += 1;
    let mut top = P;
    top[0] = 0xff;
    // `p + 9`: reduced mod p it is the base point, which pairs (the
    // stand-in of `a_pairing_payload_on_a_network_is_not_taken`), so a
    // reader that reduced `E` instead of rejecting it would accept this
    // one (review confirmation 17, C4).
    let mut p9 = P;
    p9[0] += 9;
    let mut one = [0; 32];
    one[0] = 1;

    let cases = [
        ("empty", &p0, vec![]),
        ("one byte", &p0, p0[..1].to_vec()),
        ("35 bytes", &p0, p0[..35].to_vec()),
        ("truncated", &p1, p1[..39].to_vec()),
        ("the longest, truncated", &p2, p2[..99].to_vec()),
        ("a trailing byte", &p0, [&p0[..], &[0]].concat()),
        ("a trailing byte after 2 hints", &p3, [&p3[..], &[0]].concat()),
        ("the longest and a byte", &p2, [&p2[..], &[0]].concat()),
        ("L of 1, no hints", &p0, changed(&p0, 35, 1)),
        ("L of 3, 4 hint bytes", &p1, changed(&p1, 35, 3)),
        ("hints of 65 bytes", &p2, with_hints(&p0, &[0; 65])),
        ("L of 256 + 64", &p2, changed(&p2, 34, 1)),
        ("E with its high bit set", &p0, changed(&p0, 33, p0[33] | 0x80)),
        ("E = 2^255 - 19", &p0, with_e(P)),
        ("E = 2^255 - 18", &p0, with_e(above_p)),
        ("E = 2^255 - 1", &p0, with_e(top)),
        ("E = p + the base point", &p0, with_e(p9)),
        // Format-valid, and rejected all the same (spec 01, checks 6 and
        // 7): no supported version, and an `E` of small order, whose `K`
        // is all zero.
        ("version_max 0", &p0, changed(&p0, 0, 0)),
        ("E = 0", &p0, with_e([0; 32])),
        ("E = 1", &p0, with_e(one)),
    ];
    for (what, exact, bad) in cases {
        assert!(!acceptable(&bad), "{what}: the test's own check");
        refused_then_paired(&a, &ra, &dir, what, || a.pairing_complete_bytes(bad.clone()), || a.pairing_complete_bytes(exact.clone()));
        // The same bytes as canonical text: the text path decodes exactly
        // and then applies the same payload rule, with no repair of its own
        // (a high bit of `E` cleared, a length trimmed): review confirmation
        // 22, C2.
        refused_then_paired(
            &a,
            &ra,
            &dir,
            &format!("{what}, canonical text"),
            || a.pairing_complete_text(b64(&bad)),
            || a.pairing_complete_text(b64(exact)),
        );
    }

    // Accepted as they are (spec 01, checks 6 and 9): a higher
    // `version_max`, and any `caps`, bits 3 to 7 read as clear.
    let accepted = [
        ("version_max 2", changed(&p0, 0, 2), false, false),
        ("caps bits 3 to 7", changed(&p0, 1, 0xf8), false, false),
        ("caps: accepts inbound", changed(&p0, 1, 0x01), false, false),
        ("caps: will relay", changed(&p0, 1, 0x02), true, false),
        ("caps: will hold", changed(&p0, 1, 0x04), false, true),
        ("caps: every bit", changed(&p0, 1, 0xff), true, true),
    ];
    let mut made = Vec::new();
    for (what, payload, will_relay, will_hold) in accepted {
        assert!(acceptable(&payload), "{what}: the test's own check");
        a.pairing_start_v1().unwrap();
        let mark = ra.mark();
        let peer = a.pairing_complete_bytes(payload).unwrap_or_else(|e| panic!("{what}: {e}")).peer;
        let end = fence(&a, &ra, mark);
        assert_eq!(ra.since(mark), [NodeEvent::Paired { peer }, end], "{what}");
        new_pair(&a, peer, will_relay, will_hold, what);
        made.push(peer);
    }
    // Spec 01, "Confirmation": an unconfirmed pair may be registered with a
    // holder; the pair made from `version_max` 2 (unconfirmed) takes the one
    // that will relay only, then the one that will hold only (each
    // unconfirmed too), as its holder (review confirmation 17, section D;
    // confirmation 21, C2: index 3 is the relay-only pair, 4 the hold-only).
    let fresh = made[0];
    for holder in [made[3], made[4]] {
        assert_eq!(a.set_holders(fresh, vec![holder]), Ok(true));
        let status = peer_status(&a.status().unwrap(), fresh);
        assert_eq!((status.holders, status.confirmed), (vec![holder], false));
    }
    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 01, "Pairing payload" and "Ceremony", for the payload the node
/// offers: `version_max` 1, `caps` 0 (a phone neither relays nor holds;
/// bits 3 to 7 clear, check 9), no hints with no route, a canonical `E`,
/// and the text the base64url of the bytes. Every ceremony draws a new `E`
/// (check 3): one started while another is open (which ends it), one
/// started after a cancel, one started after a pair was made. Ceremonies
/// that make no record store nothing (check 13). Two completions at once
/// make one pair (check 11). Nothing here has a socket.
#[test]
fn every_pairing_offer_is_fresh_and_makes_one_pair() {
    let dir = scratch("pairing-offer");
    let (a, ra, offer_b) = no_route_pair(&dir);
    let files = stored(&dir);
    let mut keys = vec![offer_b.payload[2..34].to_vec()];
    let mut offered = |offer: PairingOffer| {
        let p = &offer.payload;
        assert_eq!((p.len(), p[0], p[1], &p[34..36]), (36, 1, 0, &[0u8, 0][..]), "{p:?}");
        assert!(acceptable(p), "{p:?}");
        assert_eq!(b64(p), offer.text);
        assert!(!keys.contains(&p[2..34].to_vec()), "an E drawn twice");
        keys.push(p[2..34].to_vec());
    };
    offered(a.pairing_start_v1().unwrap());
    offered(a.pairing_start_v1().unwrap());
    // The first ceremony was replaced and the second cancelled: each has
    // ended, with no record, and left nothing in storage (spec 01, check
    // 13), checked at once, before another starts (review confirmation 17,
    // C5).
    assert!(stored(&dir) == files, "a replaced ceremony stored something");
    a.pairing_cancel();
    assert_eq!(a.pairing_complete_bytes(offer_b.payload.clone()), Err(NodeError::NoCeremony));
    assert!(stored(&dir) == files, "a cancelled ceremony stored something");
    offered(a.pairing_start_v1().unwrap());
    assert!(stored(&dir) == files, "a ceremony with no record stored something");
    assert!(a.status().unwrap().peers.is_empty());

    // Two completions of the open ceremony at once, by text and by bytes,
    // with two different valid payloads (B's, and B's with a hint byte
    // added), so that coalescing repeated input cannot pass for one record
    // per ceremony (review confirmation 19, C9).
    let other = with_hints(&offer_b.payload, &[7]);
    assert!(acceptable(&other) && other != offer_b.payload);
    let a_ref = &a;
    let mark = ra.mark();
    let (by_text, by_bytes) = std::thread::scope(|s| {
        let by_text = s.spawn(|| a.pairing_complete_text(offer_b.text.clone()));
        let by_bytes = s.spawn(move || a_ref.pairing_complete_bytes(other));
        (by_text.join().unwrap(), by_bytes.join().unwrap())
    });
    let peer = match (by_text, by_bytes) {
        (Ok(res), Err(NodeError::NoCeremony)) | (Err(NodeError::NoCeremony), Ok(res)) => res.peer,
        other => panic!("not one pair: {other:?}"),
    };
    let end = fence(&a, &ra, mark);
    assert_eq!(ra.since(mark), [NodeEvent::Paired { peer }, end], "{}", ra.shown());
    assert_eq!(a.status().unwrap().peers.len(), 1);
    offered(a.pairing_start_v1().unwrap());
    a.pairing_cancel();
    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 01, "The channel" and check 12: bytes shaped as a payload that
/// come as a packet over a network bearer (here loopback UDP, from a
/// plain socket, with a ceremony open) produce no reply and no pair
/// record, say nothing, change no status and store nothing; the ceremony
/// stays open. What goes on the socket is only a stand-in that no
/// ceremony generated: 36 bytes, `version_max` 1, caps 0, `L` 0 and an
/// `E` the test chooses (the X25519 base point, 9), and its base64url
/// text. The test's own check shows it is a valid payload, and it pairs
/// when given by hand. The live ceremonies' payloads never go on any
/// network ("A payload generated by this in-person ceremony MUST NOT be
/// sent on a network bearer"): A and B pair by the in-process calls only,
/// and the pair appears in the window of those calls, not before; a file
/// from B (no socket) then opens at A, so A's record and B's come from the
/// same ceremony, the one A's offer showed (review confirmation 21, C7). Only
/// loopback is bound.
///
/// After the 2 s of silence, and before the control, A's whole status and
/// every file under the scratch root are as before the stand-ins, C's
/// record and state file included (review confirmation 18, C2). A positive
/// control shows that this socket can reach A's receive path (not that each
/// stand-in did: one later delivery cannot show that): A is paired
/// beforehand with C (no route, so offline), and the same socket then sends
/// A a sealed datagram C wrote as a file and that never opened anywhere: it
/// is delivered, from the socket's address. Only that delivery, and C's
/// record, change (review confirmation 17, C7). That nothing is sent or
/// listened for by the pairing is by review (`rule-table-ffi.txt`), not
/// shown by this socket.
#[test]
fn a_pairing_payload_on_a_network_is_not_taken() {
    let dir = scratch("pairing-udp");
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(std::net::Ipv4Addr::LOCALHOST)), ra.clone()).unwrap();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", ra.shown());
    let to = a.status().unwrap().bound.unwrap();
    let rb = Recorder::new();
    let b = start_no_route(&dir, "b", rb.clone());
    let rc = Recorder::new();
    let c = start_no_route(&dir, "c", rc.clone());
    let (c_at_a, a_at_c) = pair_nodes(&a, &c);
    let control = file_out_once(&c, &rc, a_at_c, "the control".into()).unwrap();
    drop(c);
    fence(&a, &ra, ra.mark());
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    let silent = |answer: &std::io::Result<(usize, std::net::SocketAddr)>| {
        matches!(answer, Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    };

    // The stand-in, and its text, each a valid payload by the test's own
    // check.
    let mut stand_in = vec![1, 0];
    let mut base_point = [0u8; 32];
    base_point[0] = 9;
    stand_in.extend_from_slice(&base_point);
    stand_in.extend_from_slice(&[0, 0]);
    let stand_in_text = b64(&stand_in);
    assert!(acceptable(&stand_in));
    assert_eq!(b64_strict(&stand_in_text).as_deref(), Some(&stand_in[..]));

    let offer_a = a.pairing_start_v1().unwrap();
    let offer_b = b.pairing_start_v1().unwrap();
    for e in [&offer_a.payload[2..34], &offer_b.payload[2..34]] {
        assert_ne!(e, &base_point[..], "a ceremony drew the stand-in's E");
    }
    // C's record at A (and its state file) may change with the control:
    // everything else may not.
    let without_c = |mut status: mdp_ffi::NodeStatus| {
        status.peers.retain(|p| p.peer != c_at_a);
        status
    };
    let c_file = dir.join("a-store").join(format!("pair-{c_at_a}.state"));
    let without_c_file = |mut files: std::collections::BTreeMap<PathBuf, Result<Vec<u8>, u64>>| {
        files.remove(&c_file);
        files
    };
    let (files, status) = (stored(&dir), a.status().unwrap());
    let mark = ra.mark();
    for packet in [&stand_in[..], stand_in_text.as_bytes()] {
        socket.send_to(packet, &to).unwrap();
    }
    let mut buffer = [0u8; 2048];
    let answer = socket.recv_from(&mut buffer);
    assert!(silent(&answer), "a reply, or not 2 s of silence: {answer:?}");
    // Before the control: nothing at all has changed, C's record and its
    // state file included (review confirmation 18, C2).
    assert_eq!(a.status().unwrap(), status, "the status changed before the control");
    assert!(stored(&dir) == files, "stored something before the control");
    let from = socket.local_addr().unwrap().to_string();
    let by_udp = NodeEvent::Delivered {
        peer: c_at_a,
        data: b"the control".to_vec(),
        text: "the control".into(),
        from: Some(from),
        via_inferred: mdp_ffi::Via::Direct,
    };
    // One datagram, best effort (spec 03): sent again, the same bytes, a
    // bounded number of times until it is delivered; a copy that comes
    // after one opened is dropped as a replay, so it is delivered once at
    // most (the window below holds exactly one delivery).
    let mut sent = 0;
    loop {
        socket.send_to(&control, &to).unwrap();
        sent += 1;
        let wait = if sent < OFFERS { OFFER_EVERY } else { WAIT };
        if ra.wait_from(mark, wait, |e| *e == by_udp).is_some() {
            break;
        }
        assert!(sent < OFFERS, "the control did not arrive:\n{}", ra.shown());
    }
    let end = fence(&a, &ra, mark);
    assert_eq!(ra.since(mark), [by_udp, end], "{}", ra.shown());
    assert_eq!(without_c(a.status().unwrap()), without_c(status), "the status changed");
    assert_eq!(a.status().unwrap().peers.len(), 1, "only C");
    assert!(without_c_file(stored(&dir)) == without_c_file(files), "stored something");

    // The ceremonies were open all along: A and B pair by hand, in process,
    // and A's pair is made in the window of that call.
    let mark = ra.mark();
    let b_at_a = a.pairing_complete_bytes(offer_b.payload).unwrap().peer;
    let end = fence(&a, &ra, mark);
    assert_eq!(ra.since(mark), [NodeEvent::Paired { peer: b_at_a }, end], "{}", ra.shown());
    assert_eq!(b.pairing_complete_text(offer_a.text).map(|r| r.peer), Ok(1));
    // A's ceremony kept the key its offer showed (no input from the network
    // replaced it): B's record, made from that offer, and A's record of B
    // talk, a file from B opening at A with its line (spec 01, "Neither
    // operation supplies input to the other"; review confirmation 21, C7).
    let proof = file_out_once(&b, &rb, 1, "original in-person offer".into()).unwrap();
    read_opens(&a, &ra, &proof, Some(filed(b_at_a, "original in-person offer")));
    // The stand-in itself pairs when it is given by hand (it is a valid
    // payload, not one the node failed to read).
    a.pairing_start_v1().unwrap();
    let mark = ra.mark();
    let fake = a.pairing_complete_bytes(stand_in).unwrap().peer;
    // Spec 06: a packet handed to a ceremony is rejected "unless its bytes
    // happen to be a valid payload, in which case the ceremony fails to
    // confirm": the stand-in's record is unconfirmed (review confirmation
    // 23, C8).
    assert!(!peer_status(&a.status().unwrap(), fake).confirmed);
    let end = fence(&a, &ra, mark);
    assert_eq!(ra.since(mark), [NodeEvent::Paired { peer: fake }, end], "{}", ra.shown());
    // And so does its text, given by hand (review confirmation 17, C7).
    a.pairing_start_v1().unwrap();
    let mark = ra.mark();
    let by_text = a.pairing_complete_text(stand_in_text).unwrap().peer;
    let end = fence(&a, &ra, mark);
    assert_eq!(ra.since(mark), [NodeEvent::Paired { peer: by_text }, end], "{}", ra.shown());
    assert_eq!(a.status().unwrap().peers.len(), 4);
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 01, checks 5 and 9 (review confirmation 17, C1): "Reserved `caps`
/// bits are hashed as received, never cleared first", and "Changing one bit
/// of one payload on one delivery yields different `PS` on the two
/// endpoints, or a rejection. This includes a changed `version_max` that
/// leaves the agreed version unchanged." The wrapper must hand the core
/// the payload exactly as given, for the transcript too, not only for the
/// flags it reads. Two nodes with no route (no socket: the only way between
/// them is a file) pair, each ceremony fresh, with B's payload changed on
/// its one delivery to A: caps bit 3 set (a reserved bit), `version_max` 1
/// made 3 (one bit; the agreed version stays 1), or an opaque hint added
/// (`fb ff bf 00`: one a reader cannot parse, so it adds no candidate). Each
/// changed payload is valid by the test's own check, and A accepts it as a
/// new unconfirmed pair, as B accepts A's unchanged payload. Then a file B
/// writes for A opens nothing at A, and one A writes for B opens nothing at
/// B: the two records do not work together, and neither is confirmed. The
/// unchanged control pairs the same way and both files open, each on its
/// first presentation, and open nothing when presented again. Through
/// both of A's entry points: the raw bytes and their text. The cases also
/// change the defined bits 0 (accepts inbound), 1 (will relay) and 2 (will
/// hold) on A's delivery only: A's new pair shows bits 1 and 2 as
/// delivered, B's shows them clear, and the records do not work together
/// (review confirmation 22, C3).
#[test]
fn one_changed_delivery_makes_records_that_do_not_work_together() {
    let dir = scratch("pairing-transcript");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = start_no_route(&dir, "a", ra.clone());
    let b = start_no_route(&dir, "b", rb.clone());
    let flip = |at: usize, bit: u8| {
        move |p: &[u8]| {
            let mut p = p.to_vec();
            p[at] ^= bit;
            p
        }
    };
    let mut cases: Vec<(&str, Change)> = vec![
        ("unchanged", Box::new(|p: &[u8]| p.to_vec())),
        ("caps bit 3 set", Box::new(flip(1, 0x08))),
        ("version_max 1 made 3", Box::new(flip(0, 0x02))),
        ("an opaque hint added", Box::new(|p: &[u8]| with_hints(p, &[0xfb, 0xff, 0xbf, 0x00]))),
    ];
    // Every other reserved bit, one at a time (review confirmation 18, C4).
    for (name, bit) in [("caps bit 4 set", 0x10), ("caps bit 5 set", 0x20), ("caps bit 6 set", 0x40), ("caps bit 7 set", 0x80)] {
        cases.push((name, Box::new(flip(1, bit))));
    }
    // A defined bit that no status shows: "accepts inbound", bit 0 (review
    // confirmation 19, C8). A wrapper that cleared it before the core would
    // pass every `new_pair` check, and is caught only by the transcript.
    cases.push(("accepts inbound bit changed", Box::new(flip(1, 0x01))));
    // The two defined bits a status shows, each changed on A's delivery
    // only: A's record reads the bit as delivered and B's as B offered, and
    // the transcripts differ, by bytes and by text (review confirmation 22,
    // C3). A text path that dropped a bit would make records that work
    // together, and show the bit clear.
    cases.push(("will relay bit changed", Box::new(flip(1, 0x02))));
    cases.push(("will hold bit changed", Box::new(flip(1, 0x04))));
    for (what, change) in &cases {
        for text in [false, true] {
            let what = format!("{what}, {}", if text { "as text" } else { "as bytes" });
            let offer_a = a.pairing_start_v1().unwrap();
            let offer_b = b.pairing_start_v1().unwrap();
            let delivered = change(&offer_b.payload);
            assert!(acceptable(&delivered), "{what}: the test's own check");
            let unchanged = delivered == offer_b.payload;
            let caps = delivered[1];
            let b_at_a = if text { a.pairing_complete_text(b64(&delivered)) } else { a.pairing_complete_bytes(delivered) }
                .unwrap_or_else(|e| panic!("{what}: {e}"))
                .peer;
            let a_at_b = b.pairing_complete_bytes(offer_a.payload).unwrap().peer;
            new_pair(&a, b_at_a, caps & 2 != 0, caps & 4 != 0, &what);
            new_pair(&b, a_at_b, false, false, &what);

            let to_a = file_out_once(&b, &rb, a_at_b, format!("{what}, to A")).unwrap();
            let to_b = file_out_once(&a, &ra, b_at_a, format!("{what}, to B")).unwrap();
            if unchanged {
                read_opens(&a, &ra, &to_a, Some(filed(b_at_a, &format!("{what}, to A"))));
                read_opens(&b, &rb, &to_b, Some(filed(a_at_b, &format!("{what}, to B"))));
                // Presented again, each opens nothing (review confirmation
                // 22, C5).
                read_nothing(&a, &ra, &to_a);
                read_nothing(&b, &rb, &to_b);
            } else {
                read_nothing(&a, &ra, &to_a);
                read_nothing(&b, &rb, &to_b);
            }
            let confirmed = (peer_status(&a.status().unwrap(), b_at_a).confirmed, peer_status(&b.status().unwrap(), a_at_b).confirmed);
            assert_eq!(confirmed, (unchanged, unchanged), "{what}");
        }
    }
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

/// Spec 01, "Pairing payload": an endpoint's own hints are its own
/// first-hand address candidates, and "A hint carries no authority: the
/// peer treats it only as a place to send a first handshake attempt". A,
/// bound to this machine's LAN address, offers exactly its bound address:
/// the offered bytes are checked, not only what B makes of them (review
/// confirmation 18, C5): `L` is 8 and the hints are one entry of spec 04
/// ("entry = kind (1) || alen (1) || addr (alen)", kind `0x01` for UDP over
/// IPv4, `alen` 6, the address then the port, big-endian), written here
/// from the spec, and the text is the base64url of those bytes. B (no
/// route) completes with A's payload, in process (no payload on any
/// network), and holds that address as A's one candidate, not as a current
/// address, and the record is unconfirmed (review confirmation 17, C6). A
/// completes with B's payload, and a file each way then opens once, with
/// its line: a payload with a nonempty hint, taken unchanged, makes two
/// records that work together (review confirmation 18, C4). On the LAN:
/// loopback addresses are never hints (spec 04).
#[test]
fn a_node_offers_its_own_address_as_a_hint_and_nothing_more() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("pairing-hints");
    let (ra, rb) = (Recorder::new(), Recorder::new());
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();
    assert!(ra.wait(WAIT, |e| matches!(e, NodeEvent::Ready { .. })).is_some(), "{}", ra.shown());
    let b = start_no_route(&dir, "b", rb.clone());
    let bound: std::net::SocketAddr = a.status().unwrap().bound.unwrap().parse().unwrap();
    let own = a.pairing_start_v1().unwrap();
    let entry = [&[0x01, 6][..], &ip.octets(), &bound.port().to_be_bytes()].concat();
    assert_eq!(&own.payload[34..36], &[0, 8], "L: {:?}", own.payload);
    assert_eq!(&own.payload[36..], &entry[..], "the hints: {:?}", own.payload);
    assert_eq!(b64(&own.payload), own.text);
    let offer_b = b.pairing_start_v1().unwrap();
    let peer = b.pairing_complete_bytes(own.payload).unwrap().peer;
    let s = peer_status(&b.status().unwrap(), peer);
    assert!(s.current_address.is_none() && !s.confirmed, "{s:?}");
    assert_eq!(s.candidates.iter().map(|c| c.address.as_str()).collect::<Vec<_>>(), [bound.to_string().as_str()], "{s:?}");
    let b_at_a = a.pairing_complete_bytes(offer_b.payload).unwrap().peer;
    let to_a = file_out_once(&b, &rb, peer, "with A's hint, to A".into()).unwrap();
    read_opens(&a, &ra, &to_a, Some(filed(b_at_a, "with A's hint, to A")));
    let to_b = file_out_once(&a, &ra, b_at_a, "with A's hint, to B".into()).unwrap();
    read_opens(&b, &rb, &to_b, Some(filed(peer, "with A's hint, to B")));
    // Presented again, each opens nothing (review confirmation 22, C5).
    read_nothing(&a, &ra, &to_a);
    read_nothing(&b, &rb, &to_b);
    drop((a, b));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn v2_pq_pairing_encrypted_store_and_anti_downgrade() {
    let dir = scratch("v2-pq-enc");
    let ra = std::sync::Arc::new(Recorder::default());
    let rb = std::sync::Arc::new(Recorder::default());
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];

    // Wrong-length store_key is rejected with NodeError::Config.
    let mut bad_cfg = config(&dir, "bad", None);
    bad_cfg.store_key = Some(vec![0u8; 16]);
    assert!(matches!(
        Node::start_with_route_probe(bad_cfg, ra.clone(), Box::new(|_| None)),
        Err(NodeError::Config { .. })
    ));

    let mut cfg_a = config(&dir, "a", None);
    cfg_a.store_key = Some(key_a.to_vec());
    let mut cfg_b = config(&dir, "b", None);
    cfg_b.store_key = Some(key_b.to_vec());
    let a = Node::start_with_route_probe(cfg_a.clone(), ra.clone(), Box::new(|_| None)).unwrap();
    let b = Node::start_with_route_probe(cfg_b, rb.clone(), Box::new(|_| None)).unwrap();

    // Default pairing is v2 PQ (Offer -> Answer) and rejects v1 payloads.
    let offer_a = a.pairing_start().unwrap();
    assert!(offer_a.payload.len() >= 1605);
    let legacy_v1 = b.pairing_start_v1().unwrap();
    assert!(matches!(a.pairing_complete_bytes(legacy_v1.payload), Err(NodeError::PayloadRejected { .. })));

    // B still has a pairing open: it must end it before it answers A's.
    assert!(matches!(b.pairing_respond_bytes(offer_a.payload.clone()), Err(NodeError::Pairing { .. })));
    // Both show an Offer and each takes the other's: refused, not "paired".
    let offer_b = b.pairing_start().unwrap();
    assert!(matches!(a.pairing_complete_bytes(offer_b.payload), Err(NodeError::PayloadRejected { .. })));
    assert!(matches!(b.pairing_complete_text(offer_a.text.clone()), Err(NodeError::PayloadRejected { .. })));
    assert!(a.status().unwrap().peers.is_empty() && b.status().unwrap().peers.is_empty());
    b.pairing_cancel();
    let res_b = b.pairing_respond_bytes(offer_a.payload).unwrap();
    let answer = res_b.answer.expect("v2 responder returns Answer");
    let res_a = a.pairing_complete_bytes(answer.payload).unwrap();
    assert!(res_a.answer.is_none());
    assert_eq!(peer_status(&a.status().unwrap(), res_a.peer).version, 2);
    assert_eq!(peer_status(&b.status().unwrap(), res_b.peer).version, 2);

    // No address.key touches disk when store_key is supplied, and state is encrypted.
    let store_a = dir.join("a-store");
    assert!(!store_a.join("address.key").exists());
    assert!(std::fs::read(store_a.join("pair-1.state")).unwrap().starts_with(b"MDP2ENC\x01"));

    // Reopening with the wrong master key refuses the encrypted pair.
    drop((a, b));
    let mut wrong_cfg = cfg_a.clone();
    wrong_cfg.store_key = Some(vec![0x99u8; 32]);
    let rw = std::sync::Arc::new(Recorder::default());
    let a_wrong = Node::start_with_route_probe(wrong_cfg, rw.clone(), Box::new(|_| None)).unwrap();
    assert!(a_wrong.status().unwrap().peers.is_empty());
    drop(a_wrong);

    // Reopening with the right master key restores the v2 pair cleanly.
    let rok = std::sync::Arc::new(Recorder::default());
    let a_ok = Node::start_with_route_probe(cfg_a, rok, Box::new(|_| None)).unwrap();
    assert_eq!(peer_status(&a_ok.status().unwrap(), 1).version, 2);
    drop(a_ok);
    let _ = std::fs::remove_dir_all(dir);
}
