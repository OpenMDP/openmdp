"""Independent known-answer vector for spec 02 (handshake), check 2.

Standard library only. X25519 is written out from RFC 7748 and
ChaCha20-Poly1305 from RFC 8439; both are checked against those RFCs' own
test vectors before anything is produced. Noise NNpsk0 is written out from
revision 34 of the Noise specification. Shares no code with the Rust
implementation in ref/, and no imports with the other generators.

The exchange, between the two endpoints of pairing-01.json:

  1. lo seals application data at its sealed counter 0, and hi opens it.
  2. lo starts a handshake: message 1 at lo's sealed counter 1.
  3. hi answers: message 2 at hi's sealed counter 0, acknowledging 2.
  4. lo completes and sends data in the session at session counter 0.
  5. hi opens it, promotes the session, and sends data in it at counter 0.

A second exchange, under "hi_initiator", starts from the same two freshly
paired endpoints with the roles the other way round, so that the prologue
and the assignment of the two Split() outputs to directions are pinned for
a hi initiator too:

  1. hi starts a handshake: message 1 at hi's sealed counter 0.
  2. lo answers: message 2 at lo's sealed counter 0, acknowledging 1.
  3. hi completes and sends data in the session at session counter 0.
  4. lo opens it, promotes the session, and sends data in it at counter 0.

Every packet is padded as spec 06 says: one that would be shorter than
139 bytes is padded with zeros to exactly 139, and only application data
may carry more (the "optional_padding" of each data packet). So both
handshake messages are 139 bytes, and so is every data packet here but
the one whose optional padding takes it past 139.

  python gen_handshake_vector.py           print the vector, change nothing
  python gen_handshake_vector.py --write   also rewrite handshake-01.json
"""
import hashlib
import hmac
import json
import os
import struct
import sys

MASK = 0xFFFFFFFF

# ---------------------------------------------------------------- X25519

P = 2 ** 255 - 19
A24 = 121665


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 section 5: the Montgomery ladder."""
    scalar = bytearray(k)
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    kn = int.from_bytes(scalar, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (kn >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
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
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")

# ------------------------------------------------------ ChaCha20-Poly1305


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


# ------------------------------------------------------------- MDP KDF


def blake2s(data: bytes) -> bytes:
    return hashlib.blake2s(data).digest()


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


# --------------------------------------------------------------- Noise

NOISE_NAME = b"Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s"


def noise_hkdf(ck: bytes, ikm: bytes, count: int):
    """Noise section 4.3."""
    temp = hmac_blake2s(ck, ikm)
    outs, prev = [], b""
    for i in range(1, count + 1):
        prev = hmac_blake2s(temp, prev + bytes([i]))
        outs.append(prev)
    return outs


class Symmetric:
    """Noise SymmetricState with its CipherState."""

    def __init__(self, prologue: bytes):
        # The name is longer than HASHLEN, so h is its hash.
        assert len(NOISE_NAME) > 32
        self.h = blake2s(NOISE_NAME)
        self.ck = self.h
        self.k = None
        self.n = 0
        self.mix_hash(prologue)

    def mix_hash(self, data: bytes) -> None:
        self.h = blake2s(self.h + data)

    def mix_key(self, ikm: bytes) -> None:
        self.ck, self.k = noise_hkdf(self.ck, ikm, 2)
        self.n = 0

    def mix_key_and_hash(self, ikm: bytes) -> None:
        self.ck, temp_h, self.k = noise_hkdf(self.ck, ikm, 3)
        self.mix_hash(temp_h)
        self.n = 0

    def encrypt_and_hash(self, payload: bytes) -> bytes:
        assert self.k is not None
        # Noise's ChaChaPoly nonce: 4 zero bytes, then n little-endian.
        nonce = b"\x00" * 4 + struct.pack("<Q", self.n)
        ct = seal(self.k, nonce, self.h, payload)
        self.n += 1
        self.mix_hash(ct)
        return ct

    def split(self):
        return noise_hkdf(self.ck, b"", 2)


def nnpsk0(psk: bytes, prologue: bytes, e_i: bytes, e_r: bytes):
    """Both messages, the handshake hash and the two Split() outputs.

    The initiator's and the responder's computations are the same sequence
    of operations on the same values, so one state stands for both.
    """
    e_i_pub, e_r_pub = x25519(e_i, BASE), x25519(e_r, BASE)
    s = Symmetric(prologue)
    # -> psk, e
    s.mix_key_and_hash(psk)
    s.mix_hash(e_i_pub)
    s.mix_key(e_i_pub)          # because the handshake uses a psk
    message1 = e_i_pub + s.encrypt_and_hash(b"")
    # <- e, ee
    s.mix_hash(e_r_pub)
    s.mix_key(e_r_pub)
    dh = x25519(e_r, e_i_pub)
    assert dh == x25519(e_i, e_r_pub) and any(dh)
    s.mix_key(dh)
    message2 = e_r_pub + s.encrypt_and_hash(b"")
    first, second = s.split()
    return {"e_i_public": e_i_pub, "e_r_public": e_r_pub, "dh": dh, "message1": message1,
            "message2": message2, "hash": s.h, "first": first, "second": second}


# ---------------------------------------------------------- self-checks


def self_check() -> None:
    h = bytes.fromhex
    # RFC 7748 section 5.2, both X25519 vectors.
    assert x25519(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                  h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex() == \
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    assert x25519(h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                  h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")).hex() == \
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    # RFC 7748 section 5.2, one iteration and 1000 iterations.
    k = u = BASE
    k, u = x25519(k, u), k
    assert k.hex() == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
    for _ in range(999):
        k, u = x25519(k, u), k
    assert k.hex() == "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
    # RFC 7748 section 6.1, Diffie-Hellman.
    a = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    assert x25519(a, BASE).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert x25519(b, BASE).hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    assert x25519(a, x25519(b, BASE)).hex() == \
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

    # RFC 8439 section 2.8.2, the AEAD test vector.
    key = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = h("070000004041424344454647")
    ad = h("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    out = seal(key, nonce, ad, pt)
    assert out[:16].hex() == "d31a8d34648e60db7b86afbc53ef7ec2"
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"
    # An empty plaintext with 32 bytes of associated data, the shape of
    # every AEAD operation inside this handshake. The expected tag was
    # computed with OpenSSL through Python's `cryptography` package.
    out = seal(bytes(range(32)), b"\x00" * 12, bytes(range(64, 96)), b"")
    assert out.hex() == EMPTY_PLAINTEXT_TAG


EMPTY_PLAINTEXT_TAG = "98a0e61ef3f8c16fd08d8643f4620a3f"

# ------------------------------------------------------------- datagrams


# Spec 06, "Padding": the floor, and the size of everything a packet adds
# around its content (8 bytes of wire tag, 7 of header, 16 of AEAD tag).
FLOOR = 139
OVERHEAD = 8 + 7 + 16


def plaintext(typ: int, ack: int, content: bytes, optional: int = 0) -> bytes:
    """A plaintext padded as spec 06 says: `optional` bytes of optional
    padding (application data only), or zeros up to the floor if that is
    more."""
    assert optional == 0 or typ == 0x01
    pad = max(optional, FLOOR - OVERHEAD - len(content))
    return bytes([typ]) + struct.pack(">IH", ack, len(content)) + content + b"\x00" * pad


def sealed_packet(root: bytes, counter: int, pt: bytes) -> bytes:
    ck = root
    for _ in range(counter):
        ck = kdf(ck, b"mdp1 seal next", b"", 32)
    tag = kdf(ck, b"mdp1 seal tag", b"", 8)
    key = kdf(ck, b"mdp1 seal key", b"", 32)
    return tag + seal(key, b"\x00" * 12, tag, pt)


def session_packet(ss: bytes, n: int, pt: bytes) -> bytes:
    sk = kdf(ss, b"mdp1 session key", b"", 32)
    stk = kdf(ss, b"mdp1 session tag key", b"", 32)
    stag = kdf(stk, b"mdp1 session tag", struct.pack(">Q", n), 8)
    # Spec 03's session nonce is big-endian, unlike the Noise nonce above.
    return stag + seal(sk, b"\x00" * 4 + struct.pack(">Q", n), stag, pt)


def hi_initiator(version: int, psk: bytes, root_lo: bytes, root_hi: bytes) -> dict:
    """The second exchange: the hi side initiates, from fresh chains."""
    # The hi side initiates: direction byte 0x01.
    prologue = bytes([version, 0x01])
    e_i = blake2s(b"mdp handshake vector 01 hi initiator ephemeral")
    e_r = blake2s(b"mdp handshake vector 01 lo responder ephemeral")
    noise = nnpsk0(psk, prologue, e_i, e_r)
    assert len(noise["message1"]) == 48 and len(noise["message2"]) == 48
    # The first Split() output is ss[d] for the initiator's direction d = 1.
    ss_hi, ss_lo = noise["first"], noise["second"]
    assert ss_hi != ss_lo

    # Optional padding of the data packets: lo's 3 bytes are below the
    # floor, which pads the packet to 139 all the same.
    pad = {"session_hi": 0, "session_lo": 3}
    # 1. Message 1 at hi's sealed counter 0; hi has opened nothing.
    m1_plain = plaintext(0x02, 0, noise["message1"])
    m1_packet = sealed_packet(root_hi, 0, m1_plain)
    # 2. Message 2 at lo's sealed counter 0; lo has opened hi's 0.
    m2_plain = plaintext(0x03, 1, noise["message2"])
    m2_packet = sealed_packet(root_lo, 0, m2_plain)
    # 3. hi's first session datagram, in hi's direction; hi has opened lo's
    # sealed counter 0.
    s_hi_plain = plaintext(0x01, 1, b"first from hi, the initiator", pad["session_hi"])
    s_hi_packet = session_packet(ss_hi, 0, s_hi_plain)
    # 4. lo's first session datagram, in lo's direction.
    s_lo_plain = plaintext(0x01, 1, b"first from lo, the responder", pad["session_lo"])
    s_lo_packet = session_packet(ss_lo, 0, s_lo_plain)
    return {
        "initiator": "hi",
        "prologue": prologue.hex(),
        "e_i_private": e_i.hex(),
        "e_i_public": noise["e_i_public"].hex(),
        "e_r_private": e_r.hex(),
        "e_r_public": noise["e_r_public"].hex(),
        "dh": noise["dh"].hex(),
        "noise_message_1": noise["message1"].hex(),
        "noise_message_2": noise["message2"].hex(),
        "handshake_hash": noise["hash"].hex(),
        "ss_hi": ss_hi.hex(),
        "ss_lo": ss_lo.hex(),
        "optional_padding": pad,
        "message_1_counter": 0,
        "message_1_plaintext": m1_plain.hex(),
        "message_1_packet": m1_packet.hex(),
        "message_2_counter": 0,
        "message_2_plaintext": m2_plain.hex(),
        "message_2_packet": m2_packet.hex(),
        "session_hi_content": b"first from hi, the initiator".hex(),
        "session_hi_plaintext": s_hi_plain.hex(),
        "session_hi_packet": s_hi_packet.hex(),
        "session_lo_content": b"first from lo, the responder".hex(),
        "session_lo_plaintext": s_lo_plain.hex(),
        "session_lo_packet": s_lo_packet.hex(),
    }


def main() -> None:
    args = sys.argv[1:]
    if args not in ([], ["--write"]):
        sys.exit(__doc__)
    self_check()

    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "pairing-01.json")) as f:
        pairing = json.load(f)
    assert pairing["a_side"] == "lo" and pairing["version"] == 1
    ps = bytes.fromhex(pairing["ps"])
    root_lo, root_hi = bytes.fromhex(pairing["root_lo"]), bytes.fromhex(pairing["root_hi"])

    psk = kdf(ps, b"mdp1 handshake psk", b"", 32)
    # The lo side initiates: version 1, direction byte 0x00.
    prologue = bytes([pairing["version"], 0x00])
    e_i = blake2s(b"mdp handshake vector 01 initiator ephemeral")
    e_r = blake2s(b"mdp handshake vector 01 responder ephemeral")
    noise = nnpsk0(psk, prologue, e_i, e_r)
    assert len(noise["message1"]) == 48 and len(noise["message2"]) == 48
    # The first Split() output is ss[d] for the initiator's direction d = 0.
    ss_lo, ss_hi = noise["first"], noise["second"]

    # 1. lo's sealed counter 0: data, acknowledging nothing.
    # Optional padding of the data packets: hi's 120 bytes take its packet
    # past the floor, to 31 + 13 + 120 = 164 bytes.
    pad = {"data": 0, "session_lo": 0, "session_hi": 120}
    data_packet = sealed_packet(root_lo, 0, plaintext(0x01, 0, b"before the handshake", pad["data"]))
    # 2. Message 1 at lo's sealed counter 1; lo has opened nothing.
    m1_plain = plaintext(0x02, 0, noise["message1"])
    m1_packet = sealed_packet(root_lo, 1, m1_plain)
    # 3. Message 2 at hi's sealed counter 0; hi has opened lo's 0 and 1.
    m2_plain = plaintext(0x03, 2, noise["message2"])
    m2_packet = sealed_packet(root_hi, 0, m2_plain)
    # 4. lo's first session datagram; lo has opened hi's sealed counter 0.
    s_lo_plain = plaintext(0x01, 1, b"first from lo", pad["session_lo"])
    s_lo_packet = session_packet(ss_lo, 0, s_lo_plain)
    # 5. hi's first session datagram.
    s_hi_plain = plaintext(0x01, 2, b"first from hi", pad["session_hi"])
    s_hi_packet = session_packet(ss_hi, 0, s_hi_plain)

    vec = {
        "description": "spec 02 handshake known-answer vector 01",
        "ps": ps.hex(),
        "root_lo": root_lo.hex(),
        "root_hi": root_hi.hex(),
        "psk": psk.hex(),
        "initiator": "lo",
        "prologue": prologue.hex(),
        "e_i_private": e_i.hex(),
        "e_i_public": noise["e_i_public"].hex(),
        "e_r_private": e_r.hex(),
        "e_r_public": noise["e_r_public"].hex(),
        "dh": noise["dh"].hex(),
        "noise_message_1": noise["message1"].hex(),
        "noise_message_2": noise["message2"].hex(),
        "handshake_hash": noise["hash"].hex(),
        "ss_lo": ss_lo.hex(),
        "ss_hi": ss_hi.hex(),
        "optional_padding": pad,
        "data_content": b"before the handshake".hex(),
        "data_counter": 0,
        "data_packet": data_packet.hex(),
        "message_1_counter": 1,
        "message_1_plaintext": m1_plain.hex(),
        "message_1_packet": m1_packet.hex(),
        "message_2_counter": 0,
        "message_2_plaintext": m2_plain.hex(),
        "message_2_packet": m2_packet.hex(),
        "session_lo_content": b"first from lo".hex(),
        "session_lo_plaintext": s_lo_plain.hex(),
        "session_lo_packet": s_lo_packet.hex(),
        "session_hi_content": b"first from hi".hex(),
        "session_hi_plaintext": s_hi_plain.hex(),
        "session_hi_packet": s_hi_packet.hex(),
    }
    assert [len(p) for p in (data_packet, m1_packet, m2_packet, s_lo_packet)] == [FLOOR] * 4
    assert len(s_hi_packet) == OVERHEAD + len(b"first from hi") + 120 == 164
    vec["hi_initiator"] = hi_initiator(pairing["version"], psk, root_lo, root_hi)
    print(json.dumps(vec, indent=2))
    if args == ["--write"]:
        with open(os.path.join(here, "handshake-01.json"), "w", newline="\n") as f:
            json.dump(vec, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
