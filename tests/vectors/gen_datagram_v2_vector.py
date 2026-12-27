"""Independent known-answer vector for MDP v2 spec 03 (BLAKE2b-512 seal chain + CTX key-committing AEAD).

Pure Python stdlib only: RFC 8439 ChaCha20 + Poly1305 and Chan-Rogaway CTX
committing tag over BLAKE2b-512. Shares no code with `ref/`.

  python gen_datagram_v2_vector.py --write
"""
import json
import os
import struct
import sys

from gen_pairing_v2_vector import blake2b, kdf2


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _quarter(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    w = list(state)
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12); _quarter(w, 1, 5, 9, 13)
        _quarter(w, 2, 6, 10, 14); _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15); _quarter(w, 1, 6, 11, 12)
        _quarter(w, 2, 7, 8, 13); _quarter(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, initial_counter: int = 1) -> bytes:
    out = bytearray(len(data))
    for blk in range((len(data) + 63) // 64):
        ks = chacha20_block(key, initial_counter + blk, nonce)
        start = blk * 64
        chunk = data[start : start + 64]
        for i, b in enumerate(chunk):
            out[start + i] = b ^ ks[i]
    return bytes(out)


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i : i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def ctx_aead_seal(key: bytes, nonce: bytes, ad: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, nonce, plaintext, 1)
    mac_input = ad + _pad16(ad) + ct + _pad16(ct) + struct.pack("<QQ", len(ad), len(ct))
    t_poly = poly1305_mac(otk, mac_input)
    t_commit = blake2b(b"mdp2 aead ctx\x00" + key + nonce + struct.pack(">Q", len(ad)) + ad + t_poly)[:16]
    return ct, t_poly, t_commit


def self_check() -> None:
    # RFC 8439 Section 2.8.2 AEAD test vector (check ChaCha20 + Poly1305 match RFC 8439).
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    ad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you "
        b"only one tip for the future, sunscreen would be it."
    )
    ct, t_poly, _ = ctx_aead_seal(key, nonce, ad, pt)
    assert t_poly.hex() == "1ae10b594f09e26a7e902ecbd0600691", t_poly.hex()
    assert ct[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"


def generate() -> dict:
    self_check()
    root_lo = bytes.fromhex("a1" * 32)
    chain_steps = []
    ck = root_lo
    for idx in range(3):
        tag = kdf2(ck, b"mdp2 seal tag", b"", 8)
        key = kdf2(ck, b"mdp2 seal key", b"", 32)
        chain_steps.append({"n": idx, "ck": ck.hex(), "tag": tag.hex(), "key": key.hex()})
        ck = kdf2(ck, b"mdp2 seal next", b"", 32)

    aead_key = chain_steps[0]["key"]
    aead_key_b = bytes.fromhex(aead_key)
    aead_nonce = bytes(12)
    ad = bytes.fromhex(chain_steps[0]["tag"])
    plaintext = b"\x03\x00\x00\x00\x00\x00\x05hello" + b"\x00" * (139 - 31 - 5)
    ct, t_poly, t_commit = ctx_aead_seal(aead_key_b, aead_nonce, ad, plaintext)

    ss = bytes.fromhex("b2" * 32)
    sk = kdf2(ss, b"mdp2 session key", b"", 32)
    stk = kdf2(ss, b"mdp2 session tag key", b"", 32)
    stag0 = kdf2(stk, b"mdp2 session tag", (0).to_bytes(8, "big"), 8)
    stag1 = kdf2(stk, b"mdp2 session tag", (1).to_bytes(8, "big"), 8)

    return {
        "spec": "03-datagram-v2",
        "root_lo": root_lo.hex(),
        "chain_steps": chain_steps,
        "ctx_aead": {
            "key": aead_key,
            "nonce": aead_nonce.hex(),
            "ad": ad.hex(),
            "plaintext": plaintext.hex(),
            "ciphertext": ct.hex(),
            "t_poly": t_poly.hex(),
            "t_commit": t_commit.hex(),
            "packet": (ad + ct + t_commit).hex(),
        },
        "session": {
            "ss": ss.hex(),
            "session_key": sk.hex(),
            "session_tag_key": stk.hex(),
            "tag_0": stag0.hex(),
            "tag_1": stag1.hex(),
        },
    }


def main() -> None:
    vec = generate()
    out = json.dumps(vec, indent=2) + "\n"
    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(__file__), "datagram-v2.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
        print(f"wrote {path} ({len(out)} bytes)")
    else:
        print(out)


if __name__ == "__main__":
    main()
