# MDP spec 03: Datagram and wire tags

Status: **draft 6, MDP v2 (`mdp2`) CTX key-committing AEAD, BLAKE2b-512 chains, and encrypted pair storage (`MDP2ENC\x01`) added** · 2026-12-22

The sealed datagram is the base unit of MDP (core rule 6). This file defines what every MDP packet looks like, how a receiver finds the right key with one lookup, how a datagram is sealed with no live session so that it can wait in transit, and how the two ends of a pair stay synchronized.

Uses spec 00 for notation and spec 01 for the pair record. Session secrets come from spec 02.

## Requirements this file must meet

| From the thesis | Consequence here |
| --- | --- |
| Rule 2, known peers only | A packet whose tag is not in the receiver's table is dropped with no reply and no cryptographic work. |
| Rule 3, pairwise identity | Every key and tag derives from one pair's key material. Nothing links two pairs. |
| Rule 4, nothing recognizable | A packet has no cleartext field that identifies the protocol. Padding sits inside the encryption. This file does not hide packet sizes or timing. |
| Rule 5, bearer independence | A packet is a byte string. Nothing here depends on what carries it. |
| Rule 6, datagram first | A datagram can be sealed and opened with no handshake and no live path. |
| Rule 8, no clocks | Freshness comes from counters. Each tag is accepted once. |
| "A stolen device must not unlock recorded traffic" | A sealed key is used once and erased, and nothing kept on the device can derive it again. The exact extent of this is stated under "What a seized device reveals". |
| "The carrier cannot read it, and any change to it is detected" | Every datagram is AEAD-sealed; the tag is authenticated with it. |

## AEAD

This file adds one primitive to the suite of spec 00:

| Function | Algorithm | Reference |
| --- | --- | --- |
| AEAD | ChaCha20-Poly1305, 96-bit nonce, 128-bit tag | RFC 8439 |

`Seal(k, nonce, ad, pt)` returns ciphertext followed by the 16-byte authentication tag. `Open` is the inverse and fails if authentication fails.

## Directions

A pair has two directions. The direction byte `d` is `0x00` for datagrams sent by the lo side and `0x01` for datagrams sent by the hi side. Every key, tag and counter below belongs to one direction. An endpoint sends with its own side's direction and receives with the other's.

## Packet

Every MDP packet is:

```
packet = tag (8) || sealed
```

`tag` is the **wire tag**. `sealed` is AEAD output. Nothing else is in a packet: no version, no type, no length.

A packet is at least 31 and at most 1200 bytes. A received packet outside those limits is dropped before the table is consulted.

This file defines the packet an endpoint hands to a bearer. What a bearer does to carry it is spec 06.

## Tag table

An endpoint keeps one table from wire tag to entries. An entry names its pair, the receive state that owns it (the pair's sealed chain, or one particular session), a counter and a key.

On receiving a packet an endpoint:

1. Looks up the first 8 bytes. If there is no entry, it drops the packet. It sends nothing and does no cryptographic work.
2. Tries `Open` with the entry's key. If that fails, it drops the packet and sends nothing. The entry and all other state stay as they were. If several entries share the tag, it tries each.
3. On success, reads the `ack` field and computes the new `a` (plaintext step 1), and decides, without acting on the content, whether the plaintext is well formed and whether it is a bare acknowledgement (plaintext steps 2 and 4). For a sealed datagram it then commits, in one atomic write, the removal of that entry, the updated receive state, `a`, and the sealed debt, raised by one if the datagram is well formed and not a bare acknowledgement. For a session datagram it removes the entry, updates the session's receive state, and persists `a` if it rose; the session itself is never persisted. A tag is accepted once.
4. Only then parses the rest of the plaintext and acts on it.

The table holds tags the endpoint expects to receive. An endpoint does not keep the tags it sends.

## Plaintext

Both kinds of datagram carry the same plaintext:

```
plaintext = type (1) || ack (4) || length (2) || content || padding
```

- `type`: what `content` is.

  | Value | Content |
  | --- | --- |
  | `0x00` | Nothing. A **bare acknowledgement**. `length` MUST be 0. |
  | `0x01` | Application data. |
  | `0x02` | Handshake message 1 (spec 02). Sealed datagrams only; `length` MUST be 48. |
  | `0x03` | Handshake message 2 (spec 02). Sealed datagrams only; `length` MUST be 48. |
  | `0x04` | Path challenge (spec 04). Session datagrams only. |
  | `0x05` | Path response (spec 04). Session datagrams only. |
  | `0x06` | Register (spec 05). Session datagrams only. |
  | `0x07` | Seek (spec 05). Session datagrams only. |
  | `0x08` | Meet (spec 05). Session datagrams only. |
  | `0x09` | Forward (spec 05). Session datagrams only. |
  | `0x0A` | Deposit (spec 05). Session datagrams only. |
  | `0x0B` | Deliver (spec 05). Session datagrams only. |
  | `0x10` | Introduction offer (spec 07). Sealed datagrams only. |
  | `0x11` | Introduction commit (spec 07). Sealed datagrams only. |
  | `0x12` | Introduction payload up (spec 07). Sealed datagrams only. |
  | `0x13` | Introduction payload down (spec 07). Sealed datagrams only. |

  Other values are reserved for later spec files.
- `ack`: a 4-byte big-endian integer, one more than the highest sealed counter the sender has opened from the peer, or 0 if it has opened none. It always refers to sealed counters, in session datagrams too.
- `length`: a 2-byte big-endian integer, the length of `content`.
- `padding`: zero or more bytes, all zero.

A sender MAY add any amount of padding within the packet limit. How much is decided per bearer (spec 06).

A receiver handles an opened plaintext in this order:

1. If `ack` is no greater than the endpoint's own next sealed counter, `a` becomes the larger of `a` and `ack`. Otherwise `ack` is ignored.
2. The datagram is **malformed** if `length` runs past the plaintext, any padding byte is non-zero, `length` is not 0 for type `0x00`, or `length` is not 48 for type `0x02` or `0x03`. A malformed datagram is dropped here: it adds no debt and nothing is delivered.
3. Session bookkeeping that depends on a datagram having opened (spec 02: promotion, the run count, erasing a previous session) is done now, whatever the type.
4. A bare acknowledgement ends here. It adds no debt.
5. Every other well-formed datagram counts once toward a debt (see "Acknowledging"): a sealed datagram toward the sealed debt, already recorded in the commit; a session datagram toward the session debt, and only if its session is the current one after step 3. Then: type `0x01` is delivered to the application; type `0x02` or `0x03` in a sealed datagram is delivered to spec 02; type `0x04` or `0x05` in a session datagram is delivered to spec 04, whose length rules do not change what is malformed; type `0x06` to `0x0B` in a session datagram is delivered to spec 05, whose length and service rules do not change what is malformed either; type `0x10` to `0x13` in a sealed datagram is delivered to spec 07, whose length rules do not change what is malformed either; a reserved type, `0x02`, `0x03` or `0x10` to `0x13` in a session datagram, or `0x04` to `0x0B` in a sealed datagram, is ignored.

The largest `content` is 1169 bytes. A datagram that is to travel through a mutual peer (spec 05) has `content` and `padding` of at most 1122 bytes together, so that its packet is at most 1153 bytes. The content of a Deliver (spec 05) is itself a packet: the endpoint receives it as it receives any packet, from the table lookup on, with no source address (spec 04).

## Sealed datagrams

A sealed datagram needs only the pair record. It can be created while the peer is unreachable, carried by any bearer, held by a mutual peer, and opened later.

### Sealed chain

The pair record holds one **chain root** per direction, created at pairing (spec 01). The pair secret `PS` cannot derive them. A root is the first chain key; it is replaced by the advancing chain state on first use and is not kept.

```
ck[0]   = chain root of direction d
tag[n]  = KDF(ck[n], "mdp1 seal tag", "", 8)
key[n]  = KDF(ck[n], "mdp1 seal key", "", 32)
ck[n+1] = KDF(ck[n], "mdp1 seal next", "", 32)
```

`n` is the **sealed counter**, from 0 to `2^32 - 2`. An endpoint never derives or allocates a counter beyond that, and computes every limit below without wrapping. A direction that has used its last counter cannot send again; the pair must be made again.

```
packet = tag[n] || Seal(key[n], nonce = 12 zero bytes, ad = tag[n], plaintext)
```

Each key seals exactly one plaintext.

### Sending

The sender keeps, per pair: the next counter `n`, the chain key `ck[n]`, and `a`, the largest valid `ack` it has received (0 at first).

To send, it computes `tag[n]` and `key[n]`, advances to `ck[n+1]`, persists the advanced state in one atomic write, erases `ck[n]`, seals, erases `key[n]`, and only then releases the packet.

`W` is 64. The sender obeys two limits:

- A datagram of type `0x01`, of type `0x10` to `0x13`, or of any reserved type, may be sent only if `n < a + W`.
- A bare acknowledgement or a handshake message may be sent only if `n < a + 2W`.

The second window exists so that an endpoint that has used all its data credit can still acknowledge what it receives and can still start or answer a handshake.

A packet already sealed may be sent again unchanged where another rule says so. That uses no counter.

### Receiving

The receiver keeps, per pair: `h`, one more than the highest sealed counter it has opened (0 at first); the chain key at the first counter it has not yet derived; and one table entry, holding `tag[n]` and `key[n]`, for each counter it can still accept.

When a sealed datagram at counter `c` opens, the receiver removes its entry and, if `c + 1` is greater than `h`, sets `h` to `c + 1`. Then:

- It adds entries so that every counter from `h` to `h + 2W - 1` it has not opened has one, as far as the last legal counter. Entries are only ever added at the top.
- Of the entries that remain below `h`, it keeps the `W` highest and erases the others for good. An opened or erased counter never gets an entry again.
- It never keeps a chain key from which the key of an opened or erased counter could be derived.

A datagram opens only if its counter has an entry when it arrives. Delivery is best effort.

### Acknowledging

An endpoint keeps two debts per peer.

**Sealed debt** is the number of well-formed sealed datagrams, other than bare acknowledgements, that it has opened since it last sealed a new datagram to that peer. It is persisted: it rises in the receive commit and is cleared in the commit that seals a new datagram.

- Sealing any new datagram to the peer clears the sealed debt, because the datagram carries the current `ack`. A packet sent again unchanged carries the `ack` it was sealed with and clears nothing. A session datagram does not clear it: the peer may have lost that session.
- When the sealed debt is `W / 2` or more, the endpoint MUST seal a bare acknowledgement as soon as it can. It seals a bare acknowledgement at no other time.
- At `n = a + 2W` it cannot seal. The debt stays, and is tested again whenever `a` rises and after a restart.

**Session debt** belongs to the current session. It is the number of well-formed datagrams of that session, other than bare acknowledgements, opened while it is current since the endpoint last sent a new datagram in it. Datagrams of the previous session add no debt.

- Sending any new datagram in the session clears it.
- When the session debt is `W / 8` or more, the endpoint MUST send a bare acknowledgement in that session. This uses no sealed counter.

The content of a datagram is processed before its debt is tested. If processing it seals or sends a new datagram, that datagram clears the debt, and no separate acknowledgement is sent. This matters when the datagram is a handshake message: the answer carries the acknowledgement, and no counter is spent on a bare one.

Opening a bare acknowledgement adds no debt, so two endpoints never acknowledge each other without end.

### When sending stops

- At `n = a + W` only bare acknowledgements and handshake messages can be sealed. Data can be sealed again once `n < a + W`.
- At `n = a + 2W` nothing new can be sealed. Packets already sealed can still be delivered, and any datagram from the peer that carries a larger `ack` restores credit.

A sender whose acknowledgements were lost can obtain a larger `ack` from any datagram the peer newly seals, or by a handshake, when spec 02 allows it to start one: message 1 may use the upper window, and the answer carries the peer's `ack`. No state is lost while it waits.

A direction cannot recover by itself if no packet it has outstanding can still reach the peer and raise the peer's `h`, and no larger `ack` can be obtained. A session cannot acknowledge counters the peer never opened, and nothing in MDP resynchronizes a sealed chain. Silence alone does not prove this state has been reached. The remedy is to pair again in person. An implementation SHOULD warn the user while credit remains.

## Session datagrams

A completed handshake (spec 02) gives each direction a 32-byte session secret `ss[d]`. From it:

```
sk[d]     = KDF(ss[d], "mdp1 session key", "", 32)
stk[d]    = KDF(ss[d], "mdp1 session tag key", "", 32)
stag[d,n] = KDF(stk[d], "mdp1 session tag", n as 8 bytes big-endian, 8)
```

`n` is the **session counter** of that direction, from 0 to `2^32 - 1`.

```
packet = stag[d,n] || Seal(sk[d], nonce, ad = stag[d,n], plaintext)
nonce  = 4 zero bytes || n as 8 bytes big-endian
```

The nonce is written in full because it differs from the layout Noise uses inside the handshake.

A session's receive state starts with entries for counters 0 to `W - 1`. When a session datagram opens, the receiver removes its entry, adds entries so that the `W` counters above the highest opened each have one, as far as the last legal counter, keeps the `W` highest of the entries that remain below, and discards the others for good. A discarded counter never gets an entry again, although the session's keys could recompute it.

There is no session credit limit. In each direction of a session the sender allocates counters one by one from 0, one for every new datagram including bare acknowledgements, and sends nothing more in that direction after allocating `2^32 - 1`. A session whose sender has run more than `W` ahead of everything the receiver opened cannot be recovered. Spec 02 discards it after `W` sent in a row with none opened, or, while the peer's datagrams still arrive, at the session's time limit.

Session keys, tags and counters are never written to persistent storage. They do not survive a restart.

## Persistence and copies

Sealed keys are safe only if no counter is ever used twice and no erased key can be recovered. An endpoint may keep pair records only on a platform that gives it three things: sole ownership of the stored state, storage that cannot be rolled back to an earlier state without the endpoint noticing, and a way to make superseded secrets unreadable.

- The sender's advanced state is one atomic write, completed before the packet is released. The receiver's removed entry, new window and `a` are one atomic write, completed before the plaintext is acted on or anything is sent in response.
- A pair record MUST NOT be restored from an earlier copy, cloned to a second device, or used by two writers. It MUST be stored where the platform's backup and device-transfer features do not copy it. Two copies of one sender state seal different plaintexts under one key and nonce, which exposes both and lets an attacker forge.
- An endpoint that detects that its pair state was restored, copied or only partly written MUST stop using that pair. The remedy is to pair again.
- Erasing a key means it can no longer be read from the endpoint's storage. Where storage may keep overwritten data, an implementation can meet this by keeping pair state encrypted under a key it replaces whenever it erases.

## What a seized device reveals

- A sealed datagram is protected once its key, and every chain key that could derive it, has been erased at both ends. The sender erases at once. The receiver erases when it opens the datagram or drops its entry.
- A receiver holds the keys of up to `3W` sealed counters it has not yet opened. A device seized today can open a recording of those. That is unavoidable: the receiver must be able to open them tomorrow with no one's help.
- A session's recordings are protected once both ends have erased that session's secrets (spec 02). While either end holds them, they are not.
- `PS` reveals no sealed key and no session key.

## Confirmation

Opening any sealed or session datagram from the peer confirms the pair record (spec 01). An endpoint's own packet, returned to it, does not open: its key belongs to the other direction.

## What this file does not do

- No retransmission, ordering or fragmentation of application data.
- No hiding of packet size, timing, or the fact that a packet was sent twice. Unpadded, a bare acknowledgement is 31 bytes and a handshake message 79. Padding policy is spec 06.
- No multi-hop routing. How a sealed datagram reaches its peer is specs 04 and 05.

## Labels defined here

| Label | Use |
| --- | --- |
| `mdp1 seal tag` | Wire tag of a sealed datagram |
| `mdp1 seal key` | AEAD key of a sealed datagram |
| `mdp1 seal next` | Next chain key |
| `mdp1 session key` | AEAD key of a session direction |
| `mdp1 session tag key` | Tag key of a session direction |
| `mdp1 session tag` | Wire tag of a session datagram |

The label `mdp1 seal chain` is defined in spec 01.

## Checks

Checks of erasure cover the implementation's own storage and buffers. They cannot show that storage hardware or the operating system kept no copy. Checks of progress name the packets that must be delivered.

1. A sealed datagram made by one endpoint opens on the other with the same type and content, with no handshake and nothing sent in the other direction beforehand.
2. The implementation reproduces the published vectors: from two chain roots, the first three tags and keys of each direction and one sealed packet with padding; from two session secrets, a session packet at a counter above 255.
3. A packet with an unknown tag, or of 30 bytes, or of 1201 bytes, produces no reply and no AEAD operation.
4. A sealed packet that opened once is dropped when presented again, including after a restart.
5. Changing any bit of a valid packet makes it fail to open, produces no reply, and leaves the entry in place so the unaltered packet still opens.
6. An endpoint's own packet, returned to it, is dropped.
7. With two entries forced to share a tag, the packet opens under the right one and the other entry is unchanged.
8. From a fresh window, any `W` consecutive sealed datagrams delivered in any order, with nothing else delivered between them, all open. With counter 127 opened first from `h = 0`, counters 63 to 126 still open and counter 0 does not; after 126 then opens, counter 62 still does not.
9. After sealed datagram `n` is sent, the sender's stored state can derive neither `ck[n]` nor `key[n]`; the same for the receiver after it opens `n`, including when lower counters are still outstanding. No chain root remains in a pair record once its chain has been used.
10. (By review of the derivations.) No chain root, sealed key or sealed tag is a function of `PS`.
11. A crash injected before the sender's write, between the write and the release, and after the release never leads to a counter being used twice. A crash injected on the receiver before its write leaves the packet still acceptable; after its write, the consumption and the new `a` are both recorded and the datagram is not acted on twice.
12. From fresh state, with data counter 0 lost and counters 1 to 63 delivered in order, then the resulting acknowledgement delivered, the sender can seal data counter 64.
13. At `n = a + W` a sender refuses type `0x01`. At any `n` it seals no bare acknowledgement while its sealed debt is below `W / 2`, and seals one when the debt is `W / 2`. At `n = a + 2W` it seals nothing. When a larger `ack` arrives it regains exactly the credit the two limits allow. A stale or repeated `ack`, or one above the endpoint's own next counter, does not change `a`.
14. Two endpoints that each send `W` datagrams while apart, then receive each other's, can each seal data again once it has received an acknowledgement that makes its own `n < a + W`.
15. From fresh state, with nothing else sent by the receiver, opening the 32nd consecutive sealed data datagram makes the receiver seal a bare acknowledgement, and opening the first 31 does not.
16. With `a` fixed, an endpoint never seals at or beyond `a + 2W`. While everything an endpoint sends is dropped and the peer sends `4W` data datagrams, the endpoint seals at most 2 bare acknowledgements per `W` of them.
17. Opening a bare acknowledgement adds no debt. A packet sent again unchanged does not clear the sealed debt, and nor does a session datagram.
18. When the datagram that brings the sealed debt to `W / 2` is a message 1 that spec 02 requires the endpoint to answer, and one counter remains, the endpoint seals message 2 and no bare acknowledgement.
19. A sealed debt that reaches `W / 2` while the endpoint is at `a + 2W` is settled when `a` next rises. A receiver that crashes after its commit and before acting on the datagram still holds the raised debt after restart and seals the acknowledgement it owes.
20. A session receiver sends a bare acknowledgement in the session at a session debt of `W / 8`. In a fresh current session, with each of 64 consecutive data datagrams delivered before the next is sent, every second such acknowledgement dropped and the others delivered at once, the sender never reaches a run of `W`. Eight datagrams of the previous session cause no acknowledgement.
21. A datagram with non-zero padding, a `length` past the end, type `0x00` with content, or a handshake type with a length other than 48, is consumed, has its `ack` applied, adds no debt and delivers nothing. A datagram of reserved type, and a session datagram of type `0x02` with length 48, is consumed, has its `ack` applied, adds debt and delivers nothing.
22. No packet over 1200 bytes is produced, at the largest content and with padding.
23. Session counters in each direction start at 0 and rise by one for each new datagram; no two datagrams of a session direction share a counter. Session keys and counters are absent from persistent storage, and a restarted endpoint holds no session. A session receiver that discarded a counter's entry does not accept that counter later.
24. Pair state is stored where the platform's backup and device transfer do not copy it. A partly written pair state, and a pair state the platform reports as restored or copied, stops the pair.
25. No label of this file appears as a field of any packet.

## Version 2 (`mdp2`) datagrams, CTX AEAD, and encrypted storage

### Key-committing CTX AEAD

Version 2 replaces bare Poly1305 tags with the Chan–Rogaway **CTX** commitment over ChaCha20-Poly1305, with **zero wire overhead** (tag remains 16 bytes):

```
tag_poly = ChaCha20Poly1305_Tag(key, nonce, ad, plaintext)
tag_ctx  = H2("mdp2 aead ctx\0" || key || nonce || len64_be(len(ad)) || ad || tag_poly)[..16]
```

On open, `tag_ctx` is recomputed and compared in constant time; mismatches fail before releasing any plaintext. This prevents multi-key / invisible-salamander attacks against colliding keys.

### v2 chain and session labels (BLAKE2b-512)

All v2 derivations use `KDF2` (HKDF-BLAKE2b-512):

| Label | Use |
| --- | --- |
| `mdp2 aead ctx\0` | CTX key-committing AEAD tag commitment |
| `mdp2 seal tag` | Wire tag of a v2 sealed datagram (8 bytes) |
| `mdp2 seal key` | AEAD key of a v2 sealed datagram (32 bytes) |
| `mdp2 seal next` | Next v2 chain key (32 bytes) |
| `mdp2 session key` | AEAD key of a v2 session direction (32 bytes) |
| `mdp2 session tag key` | Tag key of a v2 session direction (32 bytes) |
| `mdp2 session tag` | Wire tag of a v2 session datagram (8 bytes) |

`STATE_FORMAT_V2` persists v2 pair state (`version = 2`). Independent test vector: `tests/vectors/datagram-v2.json`.

### Encrypted pair storage at rest (`FileStore`)

`pair-N.state` files written by `ref/mdp`'s `FileStore` are encrypted at rest with the envelope:

```
MDP2ENC\x01 (8) || nonce (12) || CTX-AEAD(state_key, nonce, "MDP2ENC\x01", state_bytes)
```

- `state_key = KDF2(root_key, "mdp2 store state", "", 32)` (and `address.key` uses `"mdp2 store address"`).
- By default, `FileStore::open` derives `root_key` from `address.key` (upgrading legacy plaintext state files on open and rotating `address.key` once the store becomes empty of `.state`/`.addr`/`.item` files).
- When opened with an explicit 32-byte key (`FileStore::open_encrypted` / `open_within_encrypted`), plaintext state files are refused.
- On Unix, the store opens its `lock` file with `O_NOFOLLOW` to block planted symlink attacks.
- `FileStore::remove_refused_pair` allows callers to erase a damaged/refused pair record's state file.
