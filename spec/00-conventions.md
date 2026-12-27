# MDP spec 00: Conventions

Status: **draft 5, MDP v2 (`mdp2`) post-quantum hybrid suite added with legacy v1 (`mdp1`) opt-in** · 2026-12-22

This file fixes the notation, the cryptographic suite and the key-derivation rule that every other spec file uses. `THESIS.md` is the authority on scope: nothing in `spec/` may add a mechanism the thesis does not name.

## Requirement words

MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Every MUST is meant to be checkable by a test in `tests/`.

## Suite

MDP version 1 has exactly one suite. There is no algorithm negotiation.

| Function | Algorithm | Reference |
| --- | --- | --- |
| Diffie-Hellman | X25519 | RFC 7748 |
| Hash | BLAKE2s, 32-byte output | RFC 7693 |
| KDF | HKDF with HMAC (RFC 2104) over BLAKE2s-256, block size 64. BLAKE2s keyed mode is not used. | RFC 5869 |
| Randomness | The operating system's CSPRNG | |

A future suite is a new pair version (see spec 01), not an option inside version 1.

## MDP version 2 (`mdp2`) post-quantum hybrid suite

MDP version 2 is the **default** suite, with strict anti-downgrade (`min_version = 2`). Legacy version 1 (`mdp1`) remains strictly opt-in for existing v1 pairs on disk, v1 test vectors, and legacy APIs.

| Function | Algorithm | Reference |
| --- | --- | --- |
| Classical DH | X25519 | RFC 7748 |
| Post-quantum KEM | ML-KEM-1024 (`ek` 1,568 B, `ct` 1,568 B, `ss` 32 B, 64-B seed persistence) | FIPS 203 (Category 5 / CNSA 2.0) |
| Hash | BLAKE2b-512, 64-byte output, pure-Rust state zeroized on drop and compress | RFC 7693 |
| KDF | HKDF with HMAC over BLAKE2b-512 (block size 128 B): `extract2`, `kdf2`, `noise_hkdf2` | RFC 5869 |
| AEAD | Key-committing CTX ChaCha20-Poly1305 (`mdp2 aead ctx\0`; see spec 03) | RFC 8439 + Chan–Rogaway CTX |
| Randomness | The operating system's CSPRNG | |

Notation for v2:

- `H2(x)` is BLAKE2b-512 of `x` (64 bytes).
- `Extract2(salt, ikm)` is HMAC-BLAKE2b-512 with key `salt` over `ikm` (64-byte PRK).
- `KDF2(key, label, context, n)` is HKDF-Expand over BLAKE2b-512 with `info = label || 0x00 || context`, output length `n`.
- Domain separation labels use the prefix `mdp2 ` (distinct from `mdp1 `) and are never serialized on the wire.
- Published independent pure-Python v2 test vectors live in `tests/vectors/pairing-v2.json`, `tests/vectors/datagram-v2.json`, `tests/vectors/handshake-v2.json`, and `tests/vectors/introduction-v2.json`.

A primitive is listed here only once a spec file uses it.

## Notation

- `a || b` is byte concatenation.
- `len16(x)` is the length of `x` as a 2-byte big-endian integer, followed by `x`.
- Protocol integer fields are big-endian. Cryptographic inputs and outputs keep their own specified encoding; X25519 values use the RFC 7748 encoding.
- `H(x)` is BLAKE2s-256 of `x`.
- `KDF(key, label, context, n)` is HKDF-Expand(PRK = `key`, info = `label || 0x00 || context`, L = `n`). `key` is a 32-byte pseudorandom value: the output of `Extract`, or a 32-byte output of an earlier `KDF`.
- `Extract(salt, ikm)` is HKDF-Extract, that is HMAC-BLAKE2s-256 with key `salt` over `ikm`.
- `DH(sk, pk)` is X25519. An all-zero output MUST abort the operation.

## Labels

Every derived key has a distinct ASCII label of the form `mdp1 <purpose>`. Labels are inputs to the KDF only. A label MUST NOT be serialized as a field of any packet, pairing payload or stored file (core rule 4).

Each spec file lists the labels it defines. A label MUST NOT be reused for a second purpose.

## Sides

Every pair has two sides, **lo** and **hi**, fixed at pairing (spec 01). Sides exist so that the two directions of a pair never share a key or a counter. They carry no meaning of client or server, and either side may start any exchange.

## Clocks

No rule in `spec/` may depend on two endpoints agreeing on the time (core rule 8). A rule may use an endpoint's own monotonic timer for local limits, such as how long it waits before retransmitting.

## Secrets at rest

How an endpoint stores pair records is outside the protocol, with one exception: spec 03 forbids restoring, cloning or backing up a pair record, because reusing a counter breaks the encryption. An implementation MUST erase ephemeral private keys and intermediate secrets from the memory it controls as soon as the step that needs them completes.

## Spec files

| File | Mechanism |
| --- | --- |
| 00 | Conventions |
| 01 | Pairing |
| 02 | Handshake |
| 03 | Datagram and wire tags |
| 04 | Addresses and mobility |
| 05 | Rendezvous, relay and holding |
| 06 | Bearers |
| 07 | Introduction |
