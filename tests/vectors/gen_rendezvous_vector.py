"""Independent known-answer vector for spec 05 (rendezvous), check 1.

The rendezvous tag of a pair is

    T = KDF(PS, "mdp1 rendezvous tag", "", 16)

where KDF is HKDF-Expand (RFC 5869) with HMAC over BLAKE2s-256 and
info = label || 0x00 || context (spec 00). HKDF is written out here over
Python's hmac and hashlib.blake2s. Shares no code with the Rust
implementation in ref/, and no imports with the other generators.

Two pair secrets are used: the PS of pairing-01.json, and the PS of
introduction_vector.json, so that two different pairs give two different
tags.

  python gen_rendezvous_vector.py           print the vector, change nothing
  python gen_rendezvous_vector.py --write   also rewrite rendezvous_vector.json
"""
import hashlib
import hmac
import json
import os
import sys

LABEL = b"mdp1 rendezvous tag"


def hmac_blake2s(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.blake2s).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac_blake2s(prk, block + info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def kdf(key: bytes, label: bytes, context: bytes, length: int) -> bytes:
    return hkdf_expand(key, label + b"\x00" + context, length)


def self_check() -> None:
    # RFC 5869 structure with a known HMAC-BLAKE2s output: the first block
    # of HKDF-Expand is HMAC(prk, info || 0x01).
    prk = bytes(range(32))
    assert kdf(prk, b"a", b"b", 16) == hmac_blake2s(prk, b"a\x00b\x01")[:16]
    assert kdf(prk, b"a", b"b", 40)[:32] == hmac_blake2s(prk, b"a\x00b\x01")
    # Label and context are separated.
    assert kdf(prk, b"ab", b"c", 16) != kdf(prk, b"a", b"bc", 16)


def main() -> None:
    args = sys.argv[1:]
    if args not in ([], ["--write"]):
        sys.exit(__doc__)
    self_check()
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "pairing-01.json")) as f:
        ps_1 = bytes.fromhex(json.load(f)["ps"])
    with open(os.path.join(here, "introduction_vector.json")) as f:
        ps_2 = bytes.fromhex(json.load(f)["ps"])
    tag_1, tag_2 = kdf(ps_1, LABEL, b"", 16), kdf(ps_2, LABEL, b"", 16)
    assert tag_1 != tag_2
    vec = {
        "description": "spec 05 rendezvous tag known-answer vector",
        "label": LABEL.decode(),
        "ps": ps_1.hex(),
        "tag": tag_1.hex(),
        "ps_2": ps_2.hex(),
        "tag_2": tag_2.hex(),
    }
    print(json.dumps(vec, indent=2))
    if args == ["--write"]:
        with open(os.path.join(here, "rendezvous_vector.json"), "w", newline="\n") as f:
            json.dump(vec, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
