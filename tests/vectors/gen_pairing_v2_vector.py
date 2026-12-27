"""Independent known-answer vector for MDP v2 spec 01 (hybrid X25519 + ML-KEM-1024 pairing).

Uses only the Python standard library plus local `mlkem1024.py` and X25519/HKDF
helpers. Shares no code with `ref/`.

  python gen_pairing_v2_vector.py --write
"""
import hashlib
import hmac
import json
import os
import sys

from gen_pairing_vector import BASE, len16, self_check as check_v1, x25519
import mlkem1024


def blake2b(x: bytes) -> bytes:
    return hashlib.blake2b(x, digest_size=64).digest()


def hmac_blake2b(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2b).digest()


def extract2(salt: bytes, ikm: bytes) -> bytes:
    return hmac_blake2b(salt, ikm)


def expand2(key: bytes, info: bytes, n: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac_blake2b(key, t + info + bytes([i]))
        out += t
        i += 1
    return out[:n]


def kdf2(key: bytes, label: bytes, context: bytes, n: int) -> bytes:
    return expand2(key, label + b"\x00" + context, n)


def build_offer(version_max: int, caps: int, e_pub: bytes, ek: bytes, hints: bytes) -> bytes:
    return bytes([version_max, caps, 0x00]) + e_pub + ek + len16(hints)


def build_answer(version_max: int, caps: int, e_pub: bytes, ct: bytes, hints: bytes) -> bytes:
    return bytes([version_max, caps, 0x01]) + e_pub + ct + len16(hints)


def generate() -> dict:
    check_v1()
    mlkem1024.self_check()

    e_o = bytes.fromhex("10" * 32)
    kem_seed_o = bytes(range(0x20, 0x60))
    e_r = bytes.fromhex("33" * 32)
    encaps_m_r = bytes(range(0x70, 0x90))
    caps_o = 0b001
    caps_r = 0b111
    hints_o = bytes.fromhex("0106c00002011000")
    hints_r = bytes.fromhex("0106c00002022000")

    e_o_pub = x25519(e_o, BASE)
    e_r_pub = x25519(e_r, BASE)
    ek_o, dk_o = mlkem1024.keygen(kem_seed_o)
    ct_r, ss_pq = mlkem1024.encaps(ek_o, encaps_m_r)
    assert mlkem1024.decaps(dk_o, ct_r) == ss_pq

    ss_cl = x25519(e_o, e_r_pub)
    assert ss_cl == x25519(e_r, e_o_pub)

    offer = build_offer(2, caps_o, e_o_pub, ek_o, hints_o)
    answer = build_answer(2, caps_r, e_r_pub, ct_r, hints_r)
    transcript = bytes([2]) + len16(offer) + len16(answer)
    salt = blake2b(transcript)
    ikm = ss_pq + ss_cl
    prk = extract2(salt, ikm)
    ps = kdf2(prk, b"mdp2 pair secret", b"", 32)
    root_lo = kdf2(prk, b"mdp2 seal chain", b"\x00", 32)
    root_hi = kdf2(prk, b"mdp2 seal chain", b"\x01", 32)
    rendezvous_tag = kdf2(ps, b"mdp2 rendezvous tag", b"", 16)
    lan_key = blake2b(rendezvous_tag)
    lan_out = kdf2(lan_key, b"mdp2 lan channel", b"", 8)
    lan_group = f"239.{192 + (lan_out[0] % 63)}.{lan_out[1]}.{max(lan_out[2], 1)}"
    lan_port_lo = 49152 + (int.from_bytes(lan_out[3:5], "big") % 8192) * 2
    lan_port_hi = lan_port_lo + 1

    return {
        "spec": "01-pairing-v2",
        "suite": "X25519+MLKEM1024/HKDF-BLAKE2b-512",
        "e_o": e_o.hex(),
        "kem_seed_o": kem_seed_o.hex(),
        "e_r": e_r.hex(),
        "encaps_m_r": encaps_m_r.hex(),
        "caps_o": caps_o,
        "caps_r": caps_r,
        "hints_o": hints_o.hex(),
        "hints_r": hints_r.hex(),
        "offer": offer.hex(),
        "answer": answer.hex(),
        "ss_pq": ss_pq.hex(),
        "ss_cl": ss_cl.hex(),
        "transcript": transcript.hex(),
        "salt": salt.hex(),
        "prk": prk.hex(),
        "ps": ps.hex(),
        "root_lo": root_lo.hex(),
        "root_hi": root_hi.hex(),
        "rendezvous_tag": rendezvous_tag.hex(),
        "lan_group": lan_group,
        "lan_port_lo": lan_port_lo,
        "lan_port_hi": lan_port_hi,
    }


def main() -> None:
    vec = generate()
    out = json.dumps(vec, indent=2) + "\n"
    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(__file__), "pairing-v2.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
        print(f"wrote {path} ({len(out)} bytes)")
    else:
        print(out)


if __name__ == "__main__":
    main()
