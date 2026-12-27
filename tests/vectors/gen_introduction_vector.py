"""Independent known-answer vector for spec 07 (introduction).

Uses only the Python standard library: X25519 is the RFC 7748 reference
ladder, HKDF is written out over hmac + hashlib.blake2s. It shares no code
with the Rust implementation in ref/.

The vector covers spec 07 check 2 (the derivation, the commit and the code,
chosen so that the code has a leading zero), check 3 (the spec 01
derivation of the same payloads, and f changed alone) and check 26 (a
capability bit of the second endpoint's payload changed in transit). It
also gives the content of each of the seven messages for fixed
identifiers.

  python gen_introduction_vector.py           print the vector, change nothing
  python gen_introduction_vector.py --write   also rewrite introduction_vector.json
"""
import hashlib
import hmac
import json
import os
import sys

P = 2**255 - 19
A24 = 121665


def _clamp(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    kk = _clamp(k)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


def blake2s(x: bytes) -> bytes:
    return hashlib.blake2s(x).digest()


def hmac_blake2s(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def extract(salt: bytes, ikm: bytes, mac=hmac_blake2s) -> bytes:
    return mac(salt, ikm)


def expand(key: bytes, info: bytes, n: int, mac=hmac_blake2s) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = mac(key, t + info + bytes([i]))
        out += t
        i += 1
    return out[:n]


def kdf(key: bytes, label: bytes, context: bytes, n: int) -> bytes:
    return expand(key, label + b"\x00" + context, n)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def self_check() -> None:
    """Known answers from the RFCs, so a broken primitive cannot produce a vector."""
    h = bytes.fromhex
    # RFC 7748 section 6.1: public keys and shared secret.
    a = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    pa, pb = x25519(a, BASE), x25519(b, BASE)
    assert pa.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert pb.hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    assert x25519(a, pb).hex() == shared and x25519(b, pa).hex() == shared
    # RFC 5869 test case 1, running the same loops over SHA-256.
    prk = extract(h("000102030405060708090a0b0c"), h("0b" * 22), hmac_sha256)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = expand(prk, h("f0f1f2f3f4f5f6f7f8f9"), 42, hmac_sha256)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    # BLAKE2s-256 of the empty string (RFC 7693).
    assert blake2s(b"").hex() == "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"


def len16(x: bytes) -> bytes:
    return len(x).to_bytes(2, "big") + x


def payload(version_max: int, caps: int, e_pub: bytes, hints: bytes) -> bytes:
    return bytes([version_max, caps]) + e_pub + len16(hints)


def derive(own_sk: bytes, own: bytes, peer: bytes, f):
    """Spec 07 derivation for the endpoint that holds own_sk and sent own.

    f is the transcript's last byte, or None for the spec 01 transcript.
    """
    own_e, peer_e = own[2:34], peer[2:34]
    version = min(own[0], peer[0])
    assert version == 1 and own_e != peer_e
    k = x25519(own_sk, peer_e)
    assert any(k)
    lo, hi = (own, peer) if own_e < peer_e else (peer, own)
    transcript = bytes([version]) + len16(lo) + len16(hi)
    if f is not None:
        transcript += bytes([f])
    salt = blake2s(transcript)
    prk = extract(salt, k)
    code_bytes = kdf(prk, b"mdp1 intro code", b"", 8)
    value = int.from_bytes(code_bytes, "big") % 1_000_000
    return {
        "k": k,
        "transcript": transcript,
        "salt": salt,
        "prk": prk,
        "ps": kdf(prk, b"mdp1 pair secret", b"", 32),
        "root_lo": kdf(prk, b"mdp1 seal chain", b"\x00", 32),
        "root_hi": kdf(prk, b"mdp1 seal chain", b"\x01", 32),
        "code_bytes": code_bytes,
        "code_value": value,
        "code": "%06d" % value,
    }


def main() -> None:
    args = sys.argv[1:]
    if args not in ([], ["--write"]):
        sys.exit(__doc__)
    self_check()

    # The first endpoint A sends a payload with one IPv4 hint
    # (192.168.1.5:8080); the second endpoint B one with the
    # accepts-inbound and will-relay flags and an IPv4 hint of its own.
    hints_first = bytes.fromhex("0106c0a801051f90")
    hints_second = bytes.fromhex("01060a0000071f91")
    # Deterministic private keys; search until the code has a leading zero.
    i = 0
    while True:
        sk_first = blake2s(b"mdp introduction vector 01 first" + bytes([i]))
        sk_second = blake2s(b"mdp introduction vector 01 second" + bytes([i]))
        e_first, e_second = x25519(sk_first, BASE), x25519(sk_second, BASE)
        p_first = payload(1, 0x01, e_first, hints_first)
        p_second = payload(1, 0x03, e_second, hints_second)
        first_is_lo = e_first < e_second
        f = 0x00 if first_is_lo else 0x01
        d = derive(sk_first, p_first, p_second, f)
        if d["code_value"] < 100_000:
            break
        i += 1

    d_second = derive(sk_second, p_second, p_first, f)
    for name in ("k", "transcript", "prk", "ps", "root_lo", "root_hi", "code_bytes", "code"):
        assert d[name] == d_second[name], name
    assert d["code"][0] == "0"

    commit = blake2s(p_first)
    # Check 3: the spec 01 derivation of the same payloads and keys, and f
    # changed alone.
    d_pairing = derive(sk_first, p_first, p_second, None)
    d_flipped = derive(sk_first, p_first, p_second, f ^ 1)
    assert d_pairing["ps"] != d["ps"] and d_flipped["ps"] != d["ps"]
    assert d_flipped["root_lo"] != d["root_lo"] and d_flipped["root_hi"] != d["root_hi"]
    # Check 26: the second endpoint's will-relay bit cleared in transit, key
    # unchanged. The first endpoint derives from the changed payload.
    p_second_changed = bytes([p_second[0], p_second[1] ^ 0x02]) + p_second[2:]
    d_changed = derive(sk_first, p_first, p_second_changed, f)
    assert d_changed["ps"] != d["ps"]

    id_first = bytes.fromhex("a1a2a3a4a5a6a7a8")
    id_second = bytes.fromhex("b1b2b3b4b5b6b7b8")
    messages = {
        "offer_first": id_first,
        "commit": id_first + commit,
        "offer_second": id_second + commit,
        "up_second": id_second + p_second,
        "down_first": id_first + p_second,
        "up_first": id_first + p_first,
        "down_second": id_second + p_first,
    }

    vec = {
        "description": "spec 07 introduction known-answer vector 01",
        "first_private": sk_first.hex(),
        "second_private": sk_second.hex(),
        "first_payload": p_first.hex(),
        "second_payload": p_second.hex(),
        "first_side": "lo" if first_is_lo else "hi",
        "f": f,
        "version": 1,
        "commit": commit.hex(),
        "k": d["k"].hex(),
        "transcript": d["transcript"].hex(),
        "salt": d["salt"].hex(),
        "extract": d["prk"].hex(),
        "ps": d["ps"].hex(),
        "root_lo": d["root_lo"].hex(),
        "root_hi": d["root_hi"].hex(),
        "code_bytes": d["code_bytes"].hex(),
        "code_value": d["code_value"],
        "code": d["code"],
        "ps_spec01": d_pairing["ps"].hex(),
        "ps_f_flipped": d_flipped["ps"].hex(),
        "root_lo_f_flipped": d_flipped["root_lo"].hex(),
        "root_hi_f_flipped": d_flipped["root_hi"].hex(),
        "second_payload_caps_changed": p_second_changed.hex(),
        "ps_caps_changed_at_first": d_changed["ps"].hex(),
        "id_first": id_first.hex(),
        "id_second": id_second.hex(),
        "messages": {name: m.hex() for name, m in messages.items()},
    }
    print(json.dumps(vec, indent=2))
    if args == ["--write"]:
        out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "introduction_vector.json")
        with open(out, "w", newline="\n") as f_out:
            json.dump(vec, f_out, indent=2)
            f_out.write("\n")


if __name__ == "__main__":
    main()
