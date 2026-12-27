"""Independent known-answer vector for spec 01 (pairing).

Uses only the Python standard library: X25519 is the RFC 7748 reference
ladder, HKDF is written out over hmac + hashlib.blake2s. It shares no code
with the Rust implementation in ref/.

  python gen_pairing_vector.py           print the vector, change nothing
  python gen_pairing_vector.py --write   also rewrite pairing-01.json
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
    # RFC 7748 section 5.2, second vector: the u-coordinate has its high bit set.
    k = h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
    u = h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
    assert x25519(k, u).hex() == "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    # RFC 5869 test case 1, running the same loops over SHA-256.
    prk = extract(h("000102030405060708090a0b0c"), h("0b" * 22), hmac_sha256)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = expand(prk, h("f0f1f2f3f4f5f6f7f8f9"), 42, hmac_sha256)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def len16(x: bytes) -> bytes:
    return len(x).to_bytes(2, "big") + x


def payload(version_max: int, caps: int, e_pub: bytes, hints: bytes) -> bytes:
    return bytes([version_max, caps]) + e_pub + len16(hints)


def main() -> None:
    args = sys.argv[1:]
    if args not in ([], ["--write"]):
        sys.exit(__doc__)
    self_check()

    # Deterministic private keys; search until byte-string order and
    # little-endian integer order of the two public keys disagree.
    i = 0
    while True:
        sk_a = blake2s(b"mdp pairing vector 01 a" + bytes([i]))
        sk_b = blake2s(b"mdp pairing vector 01 b" + bytes([i]))
        ea, eb = x25519(sk_a, BASE), x25519(sk_b, BASE)
        string_a_lo = ea < eb
        int_a_lo = int.from_bytes(ea, "little") < int.from_bytes(eb, "little")
        if string_a_lo != int_a_lo:
            break
        i += 1

    pa = payload(1, 0x01, ea, b"")
    # B: higher version_max, a reserved caps bit set (0x80), opaque hints.
    pb = payload(2, 0x82, eb, bytes.fromhex("c0a801051f90"))

    k_a, k_b = x25519(sk_a, eb), x25519(sk_b, ea)
    assert k_a == k_b and any(k_a)

    version = min(pa[0], pb[0])
    p_lo, p_hi = (pa, pb) if ea < eb else (pb, pa)
    transcript = bytes([version]) + len16(p_lo) + len16(p_hi)
    salt = blake2s(transcript)
    prk = extract(salt, k_a)
    ps = kdf(prk, b"mdp1 pair secret", b"", 32)
    root_lo = kdf(prk, b"mdp1 seal chain", b"\x00", 32)
    root_hi = kdf(prk, b"mdp1 seal chain", b"\x01", 32)

    vec = {
        "description": "spec 01 pairing known-answer vector 01",
        "a_private": sk_a.hex(),
        "b_private": sk_b.hex(),
        "a_payload": pa.hex(),
        "b_payload": pb.hex(),
        "a_side": "lo" if ea < eb else "hi",
        "b_side": "hi" if ea < eb else "lo",
        "version": version,
        "k": k_a.hex(),
        "transcript": transcript.hex(),
        "salt": salt.hex(),
        "extract": prk.hex(),
        "ps": ps.hex(),
        "root_lo": root_lo.hex(),
        "root_hi": root_hi.hex(),
    }
    print(json.dumps(vec, indent=2))
    if args == ["--write"]:
        out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pairing-01.json")
        with open(out, "w", newline="\n") as f:
            json.dump(vec, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
