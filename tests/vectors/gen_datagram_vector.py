"""Independent known-answer vector for spec 03 (datagram and wire tags).

Standard library only. ChaCha20-Poly1305 is written out from RFC 8439 and
checked against that RFC's own test vector before anything is produced.
Shares no code with the Rust implementation in ref/.

  python gen_datagram_vector.py           print the vector, change nothing
  python gen_datagram_vector.py --write   also rewrite datagram-01.json
"""
import hashlib
import hmac
import json
import os
import struct
import sys

MASK = 0xFFFFFFFF


def _rotl(v: int, c: int) -> int:
    return ((v << c) & MASK) | (v >> (32 - c))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    init = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
    init += [counter] + list(struct.unpack("<3I", nonce))
    s = init[:]
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12); _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14); _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15); _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13); _quarter(s, 3, 4, 9, 14)
    return struct.pack("<16I", *[(s[i] + init[i]) & MASK for i in range(16)])


def chacha20(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], block))
    return bytes(out)


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    return b"\x00" * (-len(x) % 16)


def seal(key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20(key, 1, nonce, pt)
    mac_data = ad + _pad16(ad) + ct + _pad16(ct) + struct.pack("<QQ", len(ad), len(ct))
    return ct + poly1305(otk, mac_data)


def hmac_blake2s(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()


def kdf(key: bytes, label: bytes, context: bytes, n: int) -> bytes:
    info = label + b"\x00" + context
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac_blake2s(key, t + info + bytes([i]))
        out += t
        i += 1
    return out[:n]


def self_check() -> None:
    """RFC 8439 section 2.8.2, the AEAD test vector."""
    h = bytes.fromhex
    key = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = h("070000004041424344454647")
    ad = h("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    out = seal(key, nonce, ad, pt)
    assert out[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"

    # A plaintext of exactly 64 bytes: one whole ChaCha20 block and a
    # multiple of 16, so the Poly1305 padding is empty. The expected output
    # was computed with two outside libraries (OpenSSL through Python's
    # `cryptography` 45.0.2, and Node.js 22 `crypto`), which agreed.
    out = seal(bytes(range(32)), bytes(range(100, 112)), bytes(range(200, 208)), bytes(range(64)))
    assert out.hex() == (
        "3410b9c99ca07055f3d71f74fe84d69c60d780278b45fdbade26eca9e62fd2ec"
        "ea9890c38b1f6c54b7c6e0c6c48ec6e7f4eabd2e2b5e00de6686d1ad388b6fce"
        "d68d74bf269bdffee98c5a1d50eb1f3e")


def plaintext(typ: int, ack: int, content: bytes, pad: int) -> bytes:
    return bytes([typ]) + struct.pack(">IH", ack, len(content)) + content + b"\x00" * pad


def chain(root: bytes, count: int):
    ck, out = root, []
    for _ in range(count):
        out.append({"tag": kdf(ck, b"mdp1 seal tag", b"", 8).hex(),
                    "key": kdf(ck, b"mdp1 seal key", b"", 32).hex()})
        ck = kdf(ck, b"mdp1 seal next", b"", 32)
    return out


def main() -> None:
    args = sys.argv[1:]
    if args not in ([], ["--write"]):
        sys.exit(__doc__)
    self_check()

    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "pairing-01.json")) as f:
        pairing = json.load(f)
    root_lo, root_hi = bytes.fromhex(pairing["root_lo"]), bytes.fromhex(pairing["root_hi"])
    lo, hi = chain(root_lo, 3), chain(root_hi, 3)

    # One sealed packet: the lo side's counter 0, application data, 5 bytes of padding.
    pt = plaintext(0x01, 0, b"hello", 5)
    tag0, key0 = bytes.fromhex(lo[0]["tag"]), bytes.fromhex(lo[0]["key"])
    sealed_packet = tag0 + seal(key0, b"\x00" * 12, tag0, pt)

    # A second sealed packet, longer than one ChaCha20 block and with a
    # non-zero ack: the hi side's counter 1, 200 bytes of data, ack 3,
    # 9 bytes of padding.
    pt2 = plaintext(0x01, 3, bytes(range(200)), 9)
    tag1, key1 = bytes.fromhex(hi[1]["tag"]), bytes.fromhex(hi[1]["key"])
    sealed_packet_2 = tag1 + seal(key1, b"\x00" * 12, tag1, pt2)

    # One session packet: direction 0x00, counter 300, with ack 7.
    ss = hashlib.blake2s(b"mdp datagram vector 01 session secret lo").digest()
    sk = kdf(ss, b"mdp1 session key", b"", 32)
    stk = kdf(ss, b"mdp1 session tag key", b"", 32)
    n = 300
    stag = kdf(stk, b"mdp1 session tag", struct.pack(">Q", n), 8)
    session_pt = plaintext(0x01, 7, b"session data", 0)
    session_packet = stag + seal(sk, b"\x00" * 4 + struct.pack(">Q", n), stag, session_pt)

    vec = {
        "description": "spec 03 datagram known-answer vector 01",
        "root_lo": root_lo.hex(),
        "root_hi": root_hi.hex(),
        "lo": lo,
        "hi": hi,
        "sealed_plaintext": pt.hex(),
        "sealed_packet": sealed_packet.hex(),
        "sealed_plaintext_2": pt2.hex(),
        "sealed_packet_2": sealed_packet_2.hex(),
        "session_secret": ss.hex(),
        "session_key": sk.hex(),
        "session_tag_key": stk.hex(),
        "session_counter": n,
        "session_tag": stag.hex(),
        "session_plaintext": session_pt.hex(),
        "session_packet": session_packet.hex(),
    }
    print(json.dumps(vec, indent=2))
    if args == ["--write"]:
        with open(os.path.join(here, "datagram-01.json"), "w", newline="\n") as f:
            json.dump(vec, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
