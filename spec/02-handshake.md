# MDP spec 02: Handshake

Status: **draft 7, MDP v2 (`mdp2`) `Noise_PQNNpsk0_25519+MLKEM1024_ChaChaPoly_BLAKE2b` handshake with 2×840-byte fragmentation added** · 2026-12-22

The handshake is the fast case. When two paired endpoints have a live path, it gives them session secrets that come from a fresh Diffie-Hellman exchange authenticated by the pair secret. Once a session has ended and both ends have erased its secrets, nothing on either device can decrypt a recording of it.

The handshake is two messages of the Noise Protocol Framework pattern `NNpsk0`, used without modification. Each message travels as the content of an ordinary sealed datagram (spec 03). The handshake therefore has no packet format, tag or counter of its own.

Uses spec 00 for notation, spec 01 for the pair record and spec 03 for sealed datagrams, directions, acknowledgements and session datagrams.

## Requirements this file must meet

| From the thesis | Consequence here |
| --- | --- |
| "The stored secret authenticates a fresh Diffie-Hellman exchange" | Noise `NNpsk0`: two ephemeral keys, with a key derived from `PS` as the pre-shared key. |
| "The first packet is a sealed datagram, checked with one table lookup and one AEAD verification before any Diffie-Hellman operation. A packet that fails gets no reply." | Message 1 is a sealed datagram. Spec 03's table lookup and `Open` come first. |
| Rule 2, known peers only | Only the paired peer can produce a sealed datagram that opens. |
| Rule 4, nothing recognizable | A handshake packet is a sealed datagram like any other, with the ephemeral public keys inside the encryption. Its size and its repetition when retried are not hidden here. |
| Rule 8, no clocks | Replay is stopped by spec 03: a sealed tag is accepted once. Timers are local and need not agree. |
| Rule 9, versions per pair | The pair version is bound into the handshake. No version is sent. |

## Noise parameters

- Protocol name: `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`, as defined by revision 34 of the Noise specification.
- Pre-shared key: `psk = KDF(PS, "mdp1 handshake psk", "", 32)`.
- Prologue: `version (1) || d (1)`, the pair version and the **initiator's** direction byte, the same two bytes on both sides.
- Pattern:

```
NNpsk0:
  -> psk, e
  <- e, ee
```

- Both handshake payloads are empty, and a receiver MUST reject a message whose payload is not empty.

Noise message 1 is the initiator's ephemeral public key followed by a 16-byte authentication tag: 48 bytes. Noise message 2 is the responder's ephemeral public key followed by a 16-byte tag: 48 bytes. Public keys are sent in the RFC 7748 encoding.

An all-zero Diffie-Hellman result aborts the handshake (spec 00).

## Session secrets

When Noise `Split()` runs, it derives two 32-byte keys in a fixed order and would use them to initialize two cipher states. MDP takes those two keys themselves, before any library reorders them into "send" and "receive":

- the first is `ss[d]`, for the initiator's direction `d`;
- the second is `ss[1 - d]`, for the responder's direction.

Spec 03 derives session keys and tags from them. A 32-byte output of `Split()` is a valid key for spec 00's `KDF`. Each side erases its ephemeral private key and the Noise handshake state as soon as it has the two secrets.

## Carrying the messages

- **Message 1** is the content of a sealed datagram of type `0x02`.
- **Message 2** is the content of a sealed datagram of type `0x03`.

Each uses the sender's next sealed counter and may use the upper window (`n < a + 2W`), so a handshake is possible when an endpoint has no credit left for application data. Sealing a handshake message takes precedence over the rule that an endpoint sends on its current session. Spec 07 introduction messages also use sealed datagrams in preference to the current session; they use only the data window.

A sealed datagram that waits in transit can deliver a handshake message late. The rules below make that harmless.

## Sessions an endpoint holds

Per pair an endpoint holds at most:

- one **current** session, the only one it sends on;
- one **previous** session, which it only receives on;
- one unfinished handshake: either a **pending initiation** or a **pending response**, never both.

Every session and every unfinished handshake has the time limit given under "When a session ends".

## Initiator

An endpoint starts an initiation only if it has no unfinished handshake with that peer and the start gate below allows it.

1. Generate `e_i`. Build Noise message 1. Seal it as a type `0x02` datagram at the next sealed counter `m`. The same atomic write that advances the chain persists `m` as the **initiation marker**, sets the persisted gate state to *pending* and sets the elapsed gate time to zero. Keep the packet bytes and the handshake state in memory only.
2. Send the packet. While the initiation is pending, send the **same bytes** again as often as needed. A retry never uses a new counter or a new ephemeral key.
3. On delivery of a type `0x03` content while the initiation is pending: process it as Noise message 2 on a copy of the handshake state. If that fails, discard the copy; the pending state is unchanged. If it succeeds, the handshake is complete.
4. On completion: compute the session secrets; the current session, if any, becomes previous, replacing any older previous session, which is erased; if there is no current session, an existing previous session stays; the new session becomes current; set the gate state to *open*; send a session datagram at once, a bare acknowledgement if there is nothing else to send.

The previous session is erased when the first datagram of the current session opens.

Only a valid message 2 completes an initiation. An acknowledgement, whatever its value, does not end a pending initiation.

A pending initiation ends without completing, and its ephemeral key and handshake state are erased, when:

- the endpoint yields under "Both sides start at once";
- a local timeout chosen by the implementation, no longer than 1 hour, expires;
- the endpoint restarts. Handshake state is never persisted.

A type `0x03` content delivered when no initiation is pending is ignored.

### Start gate

Without a gate, an endpoint whose peer is away, or whose packets are all being dropped, would spend one sealed counter per attempt until it had none left. The gate makes attempts rarer the longer they keep failing.

An endpoint persists, per pair: the marker `m`; a gate state, one of *open*, *pending* or *closed*; the **gate wait**; and the **elapsed** part of it. A new pair starts *open*, with no marker, the first gate wait and zero elapsed. The first gate wait is at least as long as the initiation timeout.

- **Sealing message 1** sets the state to *pending*, the marker to its counter, and elapsed to zero.
- **Completion** sets the state to *open*.
- **Timeout, yielding at Responder step 6, and finding the state *pending* at startup** set the state to *closed*. The `a > m` rule is then applied at once.
- **`a > m`:** whenever an acknowledgement first takes `a` above the stored marker, the endpoint persists, in the same write as the acknowledgement, the first gate wait and zero elapsed; a *closed* gate becomes *open*. A pending initiation is not ended by this.
- **Elapsed** time accrues only while the state is *closed*, on a timer that keeps counting while the device is suspended. The endpoint writes it at least once per tenth of the first gate wait, and after a restart continues from the last value written.
- While *open*, the endpoint may start an initiation whenever the other rules allow.
- While *closed*, the endpoint may start an initiation only once elapsed has reached the gate wait. Starting it doubles the gate wait in the same atomic write that seals the new message 1. Elapsed reaching the gate wait does not by itself send anything or change the wait.

The gate applies to the next initiation only. It never delays a reply.

Attempts started through the gate cost one counter each time the outage roughly doubles in length. An attempt is possible only while `n < a + 2W`.

Three consequences follow, and none can be removed without a clock or a server:

- After a long outage, an endpoint that has nothing else to send may wait about as long as the outage lasted before it next tries. Any datagram from the peer that raises `a` above the marker opens a closed gate at once.
- An endpoint that keeps losing power before it writes its elapsed time can postpone its next attempt indefinitely.
- If both ends reach `n = a + 2W` and no packet still in transit can raise either `a`, restoring the path does not restore the pair. Spec 03 describes this state. Reaching it through gate attempts alone takes `W` doublings of the first gate wait.

While the gate is closed the endpoint still sends sealed application data within its credit, still answers the peer's initiations, and still acknowledges.

## Responder

An endpoint keeps, per pair, `r`: the highest sealed counter of a message 1 it has answered (none at first). `r` is persisted.

On delivery of a type `0x02` content at sealed counter `c` (spec 03 has already authenticated it and consumed its tag), the endpoint works on temporary state and commits nothing until step 6:

1. If `c` is below `r`, ignore it. A message 1 older than one already answered never replaces anything.
2. Process the content as Noise message 1. If Noise processing fails, ignore it.
3. If an initiation is pending and this endpoint is the lo side, ignore the message and keep sending its own message 1 (see "Both sides start at once").
4. If the endpoint cannot seal a reply (`n = a + 2W`), ignore the message.
5. Generate `e_r`, build Noise message 2 and compute the session secrets. If the Diffie-Hellman result is all zero, ignore the message.
6. Commit: if an initiation is pending (this endpoint is the hi side), end it and apply the start-gate transition for yielding in this commit; erase any earlier pending response with its secrets, entries and stored packet; seal message 2 as a type `0x03` datagram, persisting `r = c` in the same atomic write that advances the chain; keep the packet bytes; install the new session as the **pending response**; erase `e_r` and the handshake state. Then send the packet.
7. Send the same bytes again on a local timer, at most 8 times, while this response is pending. Running out of retries proves nothing about delivery.
8. When a datagram of the pending session opens, **promote** it: the current session, if any, and any previous session are erased; the pending session becomes current; the stored message 2 is erased.

A responder never sends on a pending session. Until promotion it sends on its current session if it has one and sealed datagrams otherwise.

A second copy of message 1 finds no table entry and is dropped with no reply, like any consumed tag. Message 2 is sent again only by the responder's own timer.

A pending response and its stored message 2 do not survive a restart.

## Both sides start at once

If a valid message 1 is delivered while the receiving endpoint's own initiation is pending:

- The **lo** side ignores it (Responder step 3) and keeps sending its own message 1.
- The **hi** side yields, but only if it reaches Responder step 6 and commits a reply. Then it ends its own initiation and answers. If it stops at step 4 or 5, it keeps its initiation.

Yielding closes the start gate like a timeout and leaves the gate wait unchanged. The gate concerns only the hi side's next initiation, not the reply it is committing.

A message 1 that is delivered after the receiving endpoint's initiation has completed or ended goes through the ordinary Responder steps. If it is answered and its sender no longer holds that initiation, the response is never promoted; it occupies the unfinished-handshake slot until a newer message 1 replaces it or its time limit passes.

## Agreement

Two messages and best-effort delivery cannot guarantee that both ends hold the same current session at every moment.

- If the responder commits a reply, the initiator completes, and a datagram of that session opens at the responder while the response is still pending and the session is still current at the initiator, both ends then have that session current.
- If no matching message 2 opens while the initiation is pending, that initiation does not complete, and the responder's pending response is replaced or expires. No session results.
- If the initiator completes and its first session datagrams are all lost, the initiator sends on a session the responder holds only as pending. The responder still opens those datagrams when they arrive. If none opens while the response is pending, the responder does not promote it, and the initiator's session ends by the ordinary rules.
- If both sides start at once, the lo side's message 1 is lost with all its retries, and the hi side's message 1 is delivered while the lo side's initiation is pending, the lo side ignores it. Neither initiation produces a session; both time out and the start gate governs the next attempt. If the hi side's message 1 is delivered only after the lo side's initiation has ended, it follows the ordinary Responder steps; only step 6 produces a reply.
- If it is answered, a message 1 delivered after its sender gave up produces a pending response that is never promoted.
- A responder that restarts after sealing message 2 has lost the pending response; for the initiator this is the same as a lost message 2, unless message 2 arrives, in which case the initiator completes and holds a session the responder has discarded, until the ordinary rules end it.

In every case each end sends only on a session whose keys the other end holds or held, and no end ever accepts a datagram it cannot authenticate. A failed handshake never invalidates the pair record. What can require pairing again is running out of sealed credit at both ends, described under "Start gate" and in spec 03.

## When a session ends

An endpoint discards a session, whether current, previous or pending, erasing its secrets, its table entries, its timers and any stored message 2, when:

- the rules above replace or erase it;
- either direction's session counter is exhausted;
- **it is 1 hour old**, counted from when the endpoint computed its secrets, by a timer of the endpoint that keeps counting while the device is suspended. An endpoint that cannot count suspended time discards its sessions when it resumes;
- for a current session: the endpoint has sent `W` datagrams in it in a row without opening one in it (the **run rule**). The run restarts whenever a datagram of that session opens. Opening a datagram of the previous session does not restart it;
- the endpoint restarts.

The two ends compute the secrets at different moments, so they discard at different moments. A datagram sent on a session the other end has just discarded is lost; delivery is best effort.

An endpoint with something to send and no current session starts a handshake if it believes the peer is reachable and the start gate allows, and sends sealed datagrams otherwise. Application data offered while the pair has no current session is sealed (spec 03), within its credit, whether or not an initiation is pending or is started by the same offer; where the sealed datagram is sent is specs 04 and 05. Spec 04 defines reachability.

The time limit bounds what a device seized while running can reveal: at most the last hour of session traffic with each peer.

## Confirmation

Opening the sealed datagram that carries message 1 or message 2 confirms the pair record, as opening any datagram does (spec 03).

## What this file does not do

- It does not decide which address to send to, or validate a path. That is spec 04.
- It does not carry application data in the handshake.
- It does not resynchronize a sealed chain. A direction that cannot seal can carry no handshake message.

## Labels defined here

| Label | Use |
| --- | --- |
| `mdp1 handshake psk` | Noise pre-shared key |

## Checks

Checks of erasure cover the implementation's own storage and buffers. Checks of progress name the packets that must be delivered.

1. Two paired endpoints complete a handshake, hold equal session secrets assigned to directions as specified, and both have the session current after the initiator's first session datagram is delivered. Tested for a lo initiator and a hi initiator.
2. The implementation reproduces a published vector: `PS`, both chain roots, the sealed counters used, both ephemeral private keys, the prologue, both sealed packets with their padding, both session secrets, and the first session packet in each direction.
3. Message 1 made with a wrong `psk`, a wrong version or the wrong direction byte fails Noise processing, creates no session and leaves `r` and any pending initiation or response unchanged. The only datagram it can cause is the acknowledgement spec 03 requires.
4. A message with a non-empty payload is rejected. A message 1 whose ephemeral key gives an all-zero Diffie-Hellman result creates no session, leaves `r` unchanged, and does not make a pending initiation yield.
5. A second copy of message 1 causes nothing to be sent. A second copy of message 2 changes nothing.
6. An endpoint's own message 1, returned to it, is dropped.
7. Retries of message 1 are byte-identical and use one sealed counter however many are sent.
8. A message 2 that fails Noise processing leaves the pending initiation able to complete with the genuine one.
9. Message 2 delivered after a later datagram from the responder completes the handshake, provided its table entry and the initiation still exist when it arrives.
10. If the original message 2 is lost, a retry that opens while the matching initiation is pending completes it. The responder sends at most 8 retries, and none after promotion, replacement, expiry or restart.
11. Until promotion the responder sends on its current session, or sealed datagrams if it has none, and never on the pending session.
12. A message 1 at a sealed counter below `r` does not change `r`, does not replace any session or unfinished handshake, and causes no message 2, including when it arrives while a newer response is pending.
13. When both sides start at once and the lo side's message 1, the hi side's message 2 and one datagram of the new session are delivered while both keep their state, both ends have the lo side's session current. With the lo side's message 1 and all its retries lost and the hi side's message 1 delivered while the lo side is still pending, no session results and neither end holds a pending response. With the hi side's message 1 delivered after the lo side's initiation ended, the ordinary Responder steps apply and only step 6 produces a reply.
14. A message 1 from a hi side that then yielded, delivered after the lo side completed, goes through Responder steps 1 to 6. If it is answered, the pending response is never used to send and never becomes current. If the lo side has already answered a later message 1, it is ignored at step 1.
15. With the peer silent, an endpoint restarted 200 times inside a gate wait seals nothing on account of the restarts, and elapsed time continues from the last value written. An attempt started when the wait has run in full commits the new marker, the doubled wait and the chain advance in one write, including when a restart falls between that write and the release of message 1.
16. At `n = a + W`, with a closed gate whose elapsed time has reached the gate wait and no unfinished handshake, an endpoint with something to send, no current session and a peer it believes reachable starts an initiation by itself. It completes if the peer commits the matching reply and that reply opens while the initiation is pending. Across restarts the same holds once saved elapsed time plus the current run reaches the gate wait; repeated loss of power before a write can postpone the attempt indefinitely.
17. Elapsed time reaching the gate wait neither seals a packet nor changes the wait. Starting an attempt through a closed gate doubles the wait. Sealing message 1 sets elapsed to zero. Yielding closes the gate and leaves the wait unchanged, so a hi side forced to yield repeatedly seals one reply per yield and no initiation until its wait has elapsed or an acknowledgement takes `a` above its marker, which opens the gate. `a` rising above the marker returns the wait to its first value and elapsed to zero, opens a closed gate, and does not end a pending initiation. A handshake that completes leaves the wait at its first value when the acknowledgement in the completing reply takes `a` above the marker; completion by itself opens the gate and does not change the wait.
18. After a handshake, neither side holds an ephemeral private key or Noise handshake state, and no unfinished handshake state is ever in persistent storage. A current session, a previous session, a pending response and a pending initiation are each gone 1 hour after they began, counting time spent suspended, and after a restart.
19. Session slots, checked by identity: initiator completion with a current session makes it previous and erases the older previous session, and with no current session leaves an existing previous session in place; the first datagram opened in the new current session erases the previous one; responder promotion erases both the old current and the previous session; opening a datagram of the previous session neither promotes it nor restarts the current session's run.
20. An endpoint that sends `W` session datagrams in a row and opens none in that session discards the session.
21. With both endpoints at `n = a + W`, the gate open, no unfinished handshake, and message 1, message 2 and one session datagram each opened before the state it needs expires, the handshake completes as in check 1.
22. No label of this file appears as a field of any packet.

## Version 2 (`mdp2`) PQ-hybrid handshake

For v2 pairs, MDP replaces `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` with the post-quantum hybrid handshake:

- Protocol name: `Noise_PQNNpsk0_25519+MLKEM1024_ChaChaPoly_BLAKE2b`
- Pre-shared key: `psk = KDF2(PS, "mdp2 handshake psk", "", 32)`
- Hash & HKDF: BLAKE2b-512 (`H2`, `noise_hkdf2`)
- AEAD: CTX key-committing ChaCha20-Poly1305 (`mdp2 aead ctx\0`, spec 03)
- Message 1 (`1,616` bytes): `e_i (32) || ek_i (1,568) || aead_tag (16)` (ML-KEM-1024 ephemeral encapsulation key validated per FIPS 203).
- Message 2 (`1,616` bytes): `e_r (32) || ct_r (1,568) || aead_tag (16)` (ML-KEM-1024 encapsulation to `ek_i` mixed into the symmetric chaining key alongside `DH(e_r, e_i)`).

### Two-fragment carriage

Because `1,616` bytes exceeds the `1,169`-byte single-packet content limit, each v2 handshake message is split into two equal `808`-byte halves (`HANDSHAKE_V2_HALF = 808`), each prefixed with a 1-byte part index (`0x00` or `0x01`) for `809` bytes of content and sealed as an **`840`-byte** packet (`8 + 7 + 809 + 16`):

- Fits inside the `1,200`-byte UDP MTU and the `1,153`-byte holder relay inner-packet limit.
- Each fragment uses its own sealed counter (two consecutive counters per handshake message).
- Receivers buffer and reassemble fragments **out of order** before running Noise processing.
- Retries resend both sealed fragment packets byte-for-byte without consuming additional counters.

Independent test vector: `tests/vectors/handshake-v2.json`.

### Labels defined for v2

| Label | Use |
| --- | --- |
| `mdp2 handshake psk` | v2 Noise pre-shared key |
