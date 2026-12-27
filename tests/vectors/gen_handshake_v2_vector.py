"""Independent known-answer vector for MDP v2 spec 02 (Noise_PQNNpsk0_25519+MLKEM1024_ChaChaPoly_BLAKE2b).

Uses only Python stdlib + local `mlkem1024.py`, `gen_pairing_v2_vector.py`, and
`gen_datagram_v2_vector.py`. Shares no code with `ref/`.

  python gen_handshake_v2_vector.py --write
"""
import json
import os
import struct
import sys

from gen_datagram_v2_vector import ctx_aead_seal, self_check as check_aead
from gen_pairing_vector import BASE, self_check as check_v1, x25519
from gen_pairing_v2_vector import blake2b, hmac_blake2b, kdf2
import mlkem1024

NOISE_NAME = b"Noise_PQNNpsk0_25519+MLKEM1024_ChaChaPoly_BLAKE2b"


def noise_hkdf2(ck: bytes, ikm: bytes, num_outputs: int) -> list[bytes]:
    temp = hmac_blake2b(ck, ikm)
    out = []
    prev = b""
    for i in range(1, num_outputs + 1):
        prev = hmac_blake2b(temp, prev + bytes([i]))
        out.append(prev)
    return out


class SymmetricV2:
    def __init__(self, prologue: bytes) -> None:
        self.h = NOISE_NAME + b"\x00" * (64 - len(NOISE_NAME))
        self.ck = self.h
        self.k = b"\x00" * 32
        self.mix_hash(prologue)

    def mix_hash(self, data: bytes) -> None:
        self.h = blake2b(self.h + data)

    def mix_key(self, ikm: bytes) -> None:
        ck, temp_k = noise_hkdf2(self.ck, ikm, 2)
        self.ck = ck
        self.k = temp_k[:32]

    def mix_key_and_hash(self, ikm: bytes) -> None:
        ck, temp_h, temp_k = noise_hkdf2(self.ck, ikm, 3)
        self.ck = ck
        self.mix_hash(temp_h)
        self.k = temp_k[:32]

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        nonce = struct.pack("<4xQ", 0)
        ct, _, tag = ctx_aead_seal(self.k, nonce, self.h, plaintext)
        sealed = ct + tag
        self.mix_hash(sealed)
        return sealed

    def split(self) -> tuple[bytes, bytes]:
        o1, o2 = noise_hkdf2(self.ck, b"", 2)
        return o1[:32], o2[:32]


def generate() -> dict:
    check_v1()
    check_aead()
    mlkem1024.self_check()

    ps = bytes.fromhex("55" * 32)
    psk = kdf2(ps, b"mdp2 handshake psk", b"", 32)
    # Lo initiator -> prologue = [2, 0]
    prologue = bytes([2, 0])
    e_i = bytes.fromhex("11" * 32)
    kem_seed_i = bytes(range(0x10, 0x50))
    e_r = bytes.fromhex("22" * 32)
    encaps_m_r = bytes(range(0x90, 0xB0))

    e_i_pub = x25519(e_i, BASE)
    e_r_pub = x25519(e_r, BASE)
    ek_i, dk_i = mlkem1024.keygen(kem_seed_i)

    s = SymmetricV2(prologue)
    s.mix_key_and_hash(psk)
    s.mix_hash(e_i_pub)
    s.mix_key(e_i_pub)
    s.mix_hash(ek_i)
    s.mix_key(ek_i)
    tag1 = s.encrypt_and_hash(b"")
    msg1 = e_i_pub + ek_i + tag1
    assert len(msg1) == 1616

    s.mix_hash(e_r_pub)
    s.mix_key(e_r_pub)
    ss_cl = x25519(e_r, e_i_pub)
    assert ss_cl == x25519(e_i, e_r_pub)
    s.mix_key(ss_cl)
    ct_r, ss_pq = mlkem1024.encaps(ek_i, encaps_m_r)
    assert mlkem1024.decaps(dk_i, ct_r) == ss_pq
    s.mix_hash(ct_r)
    s.mix_key(ct_r)
    s.mix_key(ss_pq)
    tag2 = s.encrypt_and_hash(b"")
    msg2 = e_r_pub + ct_r + tag2
    assert len(msg2) == 1616

    k_first, k_second = s.split()
    return {
        "spec": "02-handshake-v2",
        "noise_name": NOISE_NAME.decode("ascii"),
        "ps": ps.hex(),
        "psk": psk.hex(),
        "prologue": prologue.hex(),
        "e_i": e_i.hex(),
        "kem_seed_i": kem_seed_i.hex(),
        "e_r": e_r.hex(),
        "encaps_m_r": encaps_m_r.hex(),
        "msg1": msg1.hex(),
        "msg2": msg2.hex(),
        "ss_cl": ss_cl.hex(),
        "ss_pq": ss_pq.hex(),
        "h_final": s.h.hex(),
        "k_first": k_first.hex(),
        "k_second": k_second.hex(),
    }


def main() -> None:
    vec = generate()
    out = json.dumps(vec, indent=2) + "\n"
    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(__file__), "handshake-v2.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
        print(f"wrote {path} ({len(out)} bytes)")
    else:
        print(out)


if __name__ == "__main__":
    main()
