"""Independent known-answer vector for MDP v2 spec 07 (PQ-hybrid introduction with anti-grinding commitment).

Uses only Python stdlib + local `mlkem1024.py` and `gen_pairing_v2_vector.py`.
Shares no code with `ref/`.

  python gen_introduction_v2_vector.py --write
"""
import json
import os
import sys

from gen_pairing_vector import BASE, len16, self_check as check_v1, x25519
from gen_pairing_v2_vector import blake2b, build_answer, build_offer, extract2, kdf2
import mlkem1024


def generate() -> dict:
    check_v1()
    mlkem1024.self_check()

    e_a = bytes.fromhex("31" * 32)
    kem_seed_a = bytes(range(0x41, 0x81))
    r_a = bytes.fromhex("51" * 32)
    e_b = bytes.fromhex("61" * 32)
    encaps_m_b = bytes(range(0x71, 0x91))
    caps_a = 1
    caps_b = 2
    hints_a = bytes.fromhex("09" * 8)
    hints_b = bytes.fromhex("07" * 6)

    e_a_pub = x25519(e_a, BASE)
    e_b_pub = x25519(e_b, BASE)
    ek_a, dk_a = mlkem1024.keygen(kem_seed_a)
    ct_b, ss_pq = mlkem1024.encaps(ek_a, encaps_m_b)
    assert mlkem1024.decaps(dk_a, ct_b) == ss_pq
    ss_cl = x25519(e_a, e_b_pub)
    assert ss_cl == x25519(e_b, e_a_pub)

    payload_a = build_offer(2, caps_a, e_a_pub, ek_a, hints_a)
    commit_a = blake2b(payload_a + r_a)
    payload_b = build_answer(2, caps_b, e_b_pub, ct_b, hints_b)

    f = 0x00
    transcript = bytes([2]) + len16(payload_a) + len16(payload_b) + r_a + bytes([f])
    salt = blake2b(transcript)
    prk = extract2(salt, ss_pq + ss_cl)
    ps = kdf2(prk, b"mdp2 pair secret", b"", 32)
    root_lo = kdf2(prk, b"mdp2 seal chain", b"\x00", 32)
    root_hi = kdf2(prk, b"mdp2 seal chain", b"\x01", 32)
    code_bytes = kdf2(prk, b"mdp2 intro code", b"", 8)
    code_value = int.from_bytes(code_bytes, "big") % 1_000_000
    code = f"{code_value:06d}"

    return {
        "spec": "07-introduction-v2",
        "e_a": e_a.hex(),
        "kem_seed_a": kem_seed_a.hex(),
        "r_a": r_a.hex(),
        "e_b": e_b.hex(),
        "encaps_m_b": encaps_m_b.hex(),
        "caps_a": caps_a,
        "caps_b": caps_b,
        "hints_a": hints_a.hex(),
        "hints_b": hints_b.hex(),
        "payload_a": payload_a.hex(),
        "commit_a": commit_a.hex(),
        "payload_b": payload_b.hex(),
        "ss_pq": ss_pq.hex(),
        "ss_cl": ss_cl.hex(),
        "f": f,
        "transcript": transcript.hex(),
        "salt": salt.hex(),
        "prk": prk.hex(),
        "ps": ps.hex(),
        "root_lo": root_lo.hex(),
        "root_hi": root_hi.hex(),
        "code_bytes": code_bytes.hex(),
        "code_value": code_value,
        "code": code,
    }


def main() -> None:
    vec = generate()
    out = json.dumps(vec, indent=2) + "\n"
    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(__file__), "introduction-v2.json")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
        print(f"wrote {path} ({len(out)} bytes)")
    else:
        print(out)


if __name__ == "__main__":
    main()
