"""Independent vectors for spec 08 (messages), check 11.

Written from the spec alone. Shares no code with the Rust implementation in
ref/, and no imports with the other generators.

  python gen_messages_vector.py           print the vector, change nothing
  python gen_messages_vector.py --write   also rewrite messages_vector.json
"""
import hashlib
import json
import os
import struct
import sys

PART = 1100


def data(seed: str, length: int) -> bytes:
    """`length` bytes anyone can make again: SHAKE-128 of the seed."""
    return hashlib.shake_128(seed.encode()).digest(length)


def message(name: str, seed: str, length: int) -> dict:
    ident = data("id " + seed, 16)
    content = data(seed, length)
    body = bytes([len(name)]) + name.encode("ascii") + content
    pieces = [body[i : i + PART] for i in range(0, len(body), PART)]
    parts = [
        b"\x02\x01" + ident + struct.pack(">HH", i, len(pieces)) + piece
        for i, piece in enumerate(pieces)
    ]
    return {
        "name": name,
        "id": ident.hex(),
        "data": content.hex(),
        "parts": [p.hex() for p in parts],
    }


def incomplete(parts: int, arrived: list) -> dict:
    ident = data("receipt %d" % parts, 16)
    bitmap = bytearray((parts + 7) // 8)
    for i in arrived:
        bitmap[i // 8] |= 1 << (i % 8)
    return {
        "id": ident.hex(),
        "parts": parts,
        "arrived": arrived,
        "receipt": (b"\x02\x02" + ident + b"\x00" + bytes(bitmap)).hex(),
    }


def final(status: int, reason=None) -> dict:
    ident = data("final %d %s" % (status, reason), 16)
    detail = b"" if reason is None else bytes([reason])
    return {
        "id": ident.hex(),
        "status": status,
        "reason": reason,
        "receipt": (b"\x02\x02" + ident + bytes([status]) + detail).hex(),
    }


def vector() -> dict:
    name = "com.example.chat"
    head = 1 + len(name)
    return {
        "spec": "08-messages.md, check 11",
        "messages": [
            message("a", "empty", 0),
            message(name, "short", 25),
            message(name, "one part exactly", PART - head),
            message(name, "one byte more", PART + 1 - head),
            message("a-b_c.9" + "z" * 57, "longest name", 2500),
        ],
        "incomplete": [
            incomplete(2, [0]),
            incomplete(8, [7]),
            incomplete(9, [1, 8]),
            incomplete(100, list(range(0, 100, 3))),
            incomplete(256, [0, 255]),
        ],
        "final": [final(1), final(2, 1), final(2, 2)],
    }


if __name__ == "__main__":
    text = json.dumps(vector(), indent=2) + "\n"
    if "--write" in sys.argv[1:]:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "messages_vector.json")
        with open(path, "w", encoding="ascii", newline="\n") as f:
            f.write(text)
    else:
        print(text, end="")
