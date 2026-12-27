# MDP spec 04: Addresses and mobility

Status: **draft 4, MDP v2 (`mdp2`) probe limit updated for 2-fragment Message 1** · 2026-12-22

A pair secret names a peer. It does not say where the peer is. This file defines how an endpoint writes an address down, which addresses it keeps for each peer, how it decides an address is safe to send to, and what it does when either end moves.

Uses spec 00 for notation, spec 01 for the pair record and its hints, spec 02 for sessions and the handshake, spec 03 for packets, plaintext types and the meaning of "opens", and spec 06 for what a bearer is.

## Requirements this file must meet

| From the thesis | Consequence here |
| --- | --- |
| Rule 1, zero servers | No address, hostname, lookup or port number is named. An endpoint learns addresses only from its own peers and its own system. |
| Rule 2, known peers only | No packet that fails to open changes address state or causes anything to be sent. An unauthenticated packet, including a network error report, changes nothing. |
| Rule 4, nothing recognizable | Both control messages are plaintext inside the AEAD of an ordinary session datagram. No cleartext is added. Their sizes and timing are not hidden here. |
| Rule 5, bearer independence | An address is a bearer kind and bytes that only that bearer interprets. Only UDP over IPv4 and IPv6 is made concrete. |
| Rule 7, islands are normal | An unreachable peer is a state. Every failure in this file is silent and leaves the pair usable. |
| Rule 8, no clocks | Freshness of a validation comes from a random nonce. Timers are local. |
| "Each peer reads the source address off an authenticated packet and echoes it back" | A path response carries the address its challenge arrived from. This file makes no use of the echo; spec 05 may. |
| "A short list of candidate addresses per peer, local and observed" | At most 8 candidates per pair: the peer's hints, and the addresses packets have opened from. |
| "A peer adopts the new address only after a fresh challenge and response on that path" | One address per pair is **current**. An address becomes current only when a response that returns the nonce of a challenge sent to it opens from it. |
| "Until then it sends at most three times what it received from that address" | The three-times allowance, for every address a packet has opened from. Application data is never sent to an address that is not current. |
| "After landing on a new network, an endpoint tells the peers it has active sessions with" | On a local change, a challenge from the new network to each peer the endpoint has a current session with and a current address for. |
| "Hints are first-hand only, probes are small and bounded, failure is silent" | An endpoint's hints hold only addresses it established locally. It sends only to its own candidates for that pair. An address nothing has been received from gets at most 3 handshake message 1 packets per run of the endpoint as cold probes, and, under spec 05's rendezvous probe, at most 3 packets for each Meet the endpoint accepts naming it. |
| Stored addresses are an audit trail, to be kept minimal, optional and encrypted at rest | At most one address per pair is persisted beyond the pairing hints, and that is optional. |

## Address

```
entry = kind (1) || alen (1) || addr (alen)
```

| `kind` | Bearer | `alen` | `addr` |
| --- | --- | --- | --- |
| `0x01` | UDP over IPv4 | 6 | IPv4 address (4) `\|\|` UDP port (2, big-endian) |
| `0x02` | UDP over IPv6 | 18 | IPv6 address (16) `\|\|` UDP port (2, big-endian) |

Other kinds are reserved for spec 06. `alen` lets a reader skip a kind it does not know.

Two addresses are the same address when their `kind` and `addr` bytes are equal.

An IPv4 source address that a socket reports in IPv4-mapped IPv6 form is first rewritten as kind `0x01`. Every test below is applied to the result, so that one address has one encoding.

An address is **unusable** if any of these holds:

- its kind is unknown to the endpoint, or its `alen` is wrong for its kind;
- its port is zero;
- it is the unspecified address;
- it is a multicast address, the IPv4 limited broadcast address, or an address the endpoint's own system identifies as a broadcast address. One probe to such an address reaches many hosts;
- it is an IPv4-mapped IPv6 address in encoded form, as kind `0x02`;
- it is an IPv6 link-local address. It means nothing without an interface, and the encoding has no place for one.

An endpoint never sends to an unusable address, never keeps one as a candidate and never encodes one. It does not enable broadcast sending on a socket.

A packet has a **source address** when an addressed bearer delivered it directly and reported where it came from (spec 06). A packet that reached the endpoint any other way, such as one read from a file, has none. A packet with no source address, or with an unusable one, gives this file nothing: no candidate, no `rx`, no recency, no destination for a reply and no validation success. Spec 03 handles it as it handles any packet.

## Hints

The `hints` field of a pairing payload (spec 01) is zero or more entries, one after another, at most 64 bytes in all. That is room for eight entries of kind `0x01` or three of kind `0x02`.

An endpoint's own hints hold only addresses the endpoint established locally: an address of one of its own network interfaces, with the port of the socket on which it will receive that peer's packets (spec 06).

An endpoint MUST NOT put into its hints an address it did not establish locally: a candidate it learned for any peer, any other address of another endpoint, or an address it knows only because a peer reported it in a path response or a hint. The test is where the endpoint learned the address, not its bytes: an address the endpoint established locally is not forbidden merely because a peer reported or hinted the same bytes. Hints are optional: an endpoint MAY send none, and anyone who sees the payload sees them (spec 01).

A reader parses hints from the left and never fails:

1. If fewer than 2 bytes remain, or `alen` runs past the end, it stops. Entries already read are kept.
2. An entry with an unusable address, with a loopback address or an IPv4 address in 0.0.0.0/8, or equal to an earlier entry is skipped.
3. It keeps at most 8 entries.

A hint carries no authority. It is a place to try, under the send limit below.

## State per pair

| State | Kept | Meaning |
| --- | --- | --- |
| Candidate list | Memory | At most 8 addresses of the peer. |
| Per candidate: `rx`, `tx` | Memory | Bytes of packets that opened from it, and bytes sent to it under the three-times allowance, while it is not current. |
| Per candidate: `probes` | Memory | The number of cold probes sent to it, 0 to 3. |
| Recency | Memory | The order, among the candidates a packet has opened from, in which each last had one open. An order of at most 8 entries, not a time and not a counter. |
| Current address | Memory | At most one candidate, the validated one. |
| Validation attempt | Memory | At most one: a nonce, a target address, and a timer. |
| Last address | Persisted, optional | The address that was most recently current. |
| `hints_peer` | Persisted (spec 01) | The peer's hints from pairing. |

`hints_peer` belongs to the pair record of spec 01. Nothing else in this table takes part in the atomic writes of spec 03, and losing any of that other state never loses a pair record, a counter or a key. What losing it can cost is stated under "What this file does not do".

### Candidates

A **candidate** is an address the endpoint may send packets for this pair to. An address enters the list in exactly three ways:

- at startup and at pairing: the persisted last address first, then the entries of `hints_peer` in order. Only distinct usable entries are loaded, and loading stops at eight in all. With eight distinct usable hints and a usable last address distinct from all eight, the eighth hint is not loaded;
- when a packet for this pair **opens from** it: the address is the packet's source address, `Open` succeeded (spec 03, step 2), and the packet is eligible for step 2 under "Order of processing". An address already in the list is not added again;
- by a rule of spec 05.

Wherever this file says a packet opens from an address, it means all three conditions.

Nothing an endpoint is told inside a datagram adds a candidate here: an address in a path response becomes no one's candidate on that account.

The limit of 8 is the largest number of entries a 64-byte hint can hold.

When the list is full and an address must be added, the endpoint removes one entry that is neither the current address nor the target of the validation attempt:

- the one least recent in the recency order, among those entries from which a packet has opened;
- if there is none, the never-heard entry latest in startup order: the last hint first, the last address last. A never-heard entry that spec 05 created counts as loaded after every hint, so it is removed before any hint.

A never-heard entry is thus removed only when every other removable entry is never-heard too, so packets replayed from forged sources displace each other before they displace what the endpoint knew first-hand. An address that was once current and has since stopped being current is in the recency order and can be displaced by more recent sources.

Within this file an address that has left the list returns only when a packet opens from it, and so returns with no cold probe (see "The send limit").

An endpoint MUST NOT send a packet for a pair to any address that is not in that pair's candidate list.

### What "current" means

The **current address** is the one address the endpoint has validated for the peer and not since given up. It is where application data goes.

An address stops being current, and becomes an ordinary candidate with `rx`, `tx` and `probes` at zero, when:

- another address of the pair is validated;
- spec 02's run rule discards the current session (`W` datagrams sent in a row and none opened);
- a pending initiation, started with no current session, ends by its timeout;
- the endpoint restarts. The current address is never persisted as current;
- a handshake message 1 of the pair opens after arriving through a holder (spec 05, "Giving up the direct path"). No other packet without a source address has this effect.

A session reaching its time limit does not change the current address. Nor does a failed validation attempt, and nor does a change of the endpoint's own local address.

## The send limit

An endpoint may send any packet to the current address.

To any other candidate it may send a packet only under one of three allowances:

- **Three times received.** After the packet, `tx` is at most `3 × rx`. `rx` counts the full size of every packet that opened from that address, and `tx` the full size of every packet sent to it under this allowance, since its entry was created or last stopped being current.
- **Cold probe.** No packet has opened from the address since its entry was created or last stopped being current (`rx` is zero), the packet is a handshake message 1 (spec 02), and fewer than 3 packets have been sent to the address under this allowance since its entry was created or last stopped being current. These sends are not counted in `tx`.
- **Rendezvous probe** (spec 05). No packet has opened from the address since its entry was created or last stopped being current (`rx` is zero), the address is the pair's rendezvous candidate, or was when the validation attempt now targeting it started, the packet is a handshake message 1 or a path challenge, and fewer than 3 packets have been sent to the address under this allowance since the latest Meet that named it was accepted. These sends are not counted in `tx`. When an accepted Meet names an address, its cold probes are counted as spent until it next stops being current, and an address that becomes current, or stops being current, stops being the rendezvous candidate and keeps no rendezvous probe.

No two of them apply to the same address at once. As soon as a packet opens from an address, the cold probe and the rendezvous probe end for it, and a message 1 sent to it is counted in `tx` like any other packet.

`rx`, `tx`, `3 × rx` and `tx` plus the size of a packet are computed exactly, in arithmetic that cannot wrap. Recency is an order of at most 8 entries and cannot wrap.

**How this reads the thesis.** The thesis says that until a path is validated an endpoint "sends at most three times what it received from that address". That sentence governs an address a packet has opened from, and the three-times allowance implements it without exception. An address nothing has been received from is the thesis's separate case, "probes are small and bounded", and the cold probe implements that. The factor 3 is the thesis's, and is the limit QUIC uses for the same purpose.

Only a packet that opens from an address, in the sense given under "Candidates", is counted, so a stranger cannot raise an allowance by sending from a forged address. A copy of a packet that already opened does not open again and adds nothing.

The cold probe and spec 05's rendezvous probe are the only ways anything reaches an address the endpoint has never heard from. The cold probe is limited to message 1 because that is what spec 01 promises a hint is for, and to 3 packets so that the probe survives two lost packets. The count belongs to the address, not to one message 1: a later initiation gets no new probes.

**What the cold probe bounds.** A list holds at most 8 never-heard entries, and within this file a never-heard entry is created only when the list is loaded. So:

- an address the endpoint never hears from receives at most 3 message 1 packets per run of the endpoint as cold probes, 3 × 139 = 417 bytes, a message 1 being 139 bytes (spec 06);
- a pair sends at most 8 × 3 = 24 such packets per run, 24 × 139 = 3,336 bytes;
- an address that was validated and then stopped being current receives 3 more each time that happens.

A run is the time from one start of the endpoint to the next. These bounds are in packets.

Spec 02's start gate does not bound probes. It makes attempts rarer only while they fail, and a peer that acknowledges without answering keeps it open. The bound is the count above and nothing else.

**What this costs.** Once the 3 probes to an address are spent and nothing has opened from it, nothing more is sent to it under this file's allowances. When no candidate of a pair may be sent a message 1, the endpoint is silent toward that peer on this bearer until a packet from the peer opens, the endpoint restarts, or a Meet of spec 05 gives an address a rendezvous probe. Two endpoints that have both spent their probes for each other, and that both keep running, do not find each other again with this file alone, even after the path between them returns. That is spec 05's work.

The same holds when the allowance of an address that has been heard from is spent, since such an address gets no cold probe. If all three sends of a message 2 are lost, the responder has spent the 417 bytes its 139-byte message 1 allowed, the initiator has spent its 3 probes on an address it has not heard from, and neither may send the other a message 1 until one of them restarts. With the padding of spec 06, one failed attempt after a handshake leaves an initiator at 417 of 417 bytes, where neither a second attempt nor a message 1 fits.

A packet the limit forbids is not sent to that address. Nothing is reported to the peer.

### Where each packet goes

| Packet | Sent to | Allowance if that address is not current |
| --- | --- | --- |
| Application data (type `0x01`) | The current address. With no current address it is not sent on an addressed bearer. | None: never sent |
| Introduction message (types `0x10` to `0x13`, spec 07) | The current address. With no current address it is not sent on an addressed bearer. | None: never sent |
| Bare acknowledgement | The current address. With none, where spec 05's table under "What an endpoint sends through a holder" sends it for its carriage, sealed or session, if a holder there will take it, and then no candidate; otherwise the candidate most recent in the recency order. | Three times received |
| Handshake message 1 | The current address. With none, every candidate of a bearer the endpoint can send on now. | Cold probe or rendezvous probe where `rx` is zero; three times received otherwise |
| Handshake message 2 | The address its message 1 opened from. If that message 1 had no source address, or the address is no longer a candidate, message 2 is not sent on an addressed bearer. | Three times received |
| Path challenge | The target of the validation attempt. | Rendezvous probe where `rx` is zero; three times received otherwise |
| Path response | The address its challenge opened from. | Three times received |

So a packet that opens from a new address draws at most three times its own size toward that address, in control messages only, and moves no application data. Authentication proves the peer made the packet. It does not prove the peer is at the address the packet came from: a packet can be captured, held and sent on from a forged source.

Whether a datagram that cannot be sent here travels another way is specs 05 and 06. For a pair with no current address, the table under "What an endpoint sends through a holder" in spec 05 says which packets go through a holder.

### A packet that cannot be sent

The limit is tested before a packet is made.

A new datagram that no rule of this file lets be sent to any address, and that no other bearer will take, is not made: it uses no sealed or session counter, clears no debt and does not count toward the run rule of spec 02. A holder that will take the packet in a Forward or a Deposit (spec 05) is another bearer in this sense.

With no current address, where a holder will take it as a Deposit and a counter is available, an owed sealed acknowledgement is sealed as a bare acknowledgement and deposited, before and in addition to any message 1 (spec 05, "An owed acknowledgement"). Otherwise a sealed acknowledgement owed under spec 03 that cannot be sent stays owed, is tested again whenever a packet for the pair opens, and counts as something to send for spec 02. With no current session, a peer believed reachable and a start gate that allows it, the endpoint therefore starts a handshake, and message 1 carries the acknowledgement and clears the debt. Spec 03's "as soon as it can" means as soon as some address or bearer will take the packet.

An introduction message of spec 07 that has not yet been sent also counts as something to send for spec 02. It is not made until it can be sent, and it waits in spec 07's state, not in this file's.

A session acknowledgement that cannot be sent keeps its debt until one can be sent or the session ends.

A packet already sealed (a message 1 or a message 2 being sent again) is not sent to an address the limit forbids at that moment. It is not held; the next resend is tested when it falls due.

This file queues nothing. On UDP alone, application data offered while the pair has no current address is not made, and where spec 02 says an endpoint "sends sealed datagrams", it sends those this file gives a destination.

### Retransmission

Control messages retransmit; application data does not.

For a message 1 and a message 2, the wait before the first resend to an address is at least 1 second, and each later wait is at least twice the one before. MDP measures no round-trip time, and 1 second is the customary first wait where none is known. The number of sends is bounded by the send limit and by spec 02 (message 2: at most 8 resends). To the current address a message 1 may be resent, at these waits, until its initiation ends.

Path challenges follow the fixed times given under "Running an attempt".

## Control messages

This file defines two plaintext types (spec 03):

| Type | Content | `length` |
| --- | --- | --- |
| `0x04` | **Path challenge**: `nonce (8)` | 8 |
| `0x05` | **Path response**: `nonce (8) \|\| observed`, where `observed` is empty or one address entry | 8, or `10 + alen` |

Both are sent in session datagrams only. An endpoint MUST NOT seal either type, and one that arrives in a sealed datagram is ignored. Two reasons:

- A sealed counter is finite and cannot be recovered (spec 03). A path matters only while both ends are live, and that is what a session is. Session counters cost nothing.
- A sealed datagram can wait in transit. A challenge answered tomorrow proves nothing about the path today.

A challenge is valid if its `length` is 8. A response is valid if its content is a nonce followed by nothing, or by exactly one whole entry: `kind`, `alen` and `alen` bytes, with nothing after. Anything else is of invalid form and is ignored. These rules are applied here, after spec 03's own handling. An invalid form does not by itself make a datagram malformed in spec 03's sense. Debt is counted only as spec 03 specifies for the datagram's carriage and session.

Unpadded, a challenge is a 39-byte packet and a response is 39, 47 (IPv4 `observed`) or 59 (IPv6 `observed`) bytes.

### Path challenge

`nonce` is 8 bytes from the CSPRNG, drawn once per validation attempt and used for one target address. Eight bytes is the size QUIC uses for the same purpose. The nonce is not a secret from the peer, who decrypts it. It stops a peer that can forge a source address, but cannot see what is sent to that address, from answering blind: over `q` guesses the chance of success is at most `q / 2^64`.

### Path response

When a valid path challenge opens from an address in a session datagram, the endpoint sends one path response in its current session, if it has one, to the address the challenge opened from, if the send limit allows. Otherwise no response is sent and none is queued.

Unpadded, the limit always allows it: the challenge itself added 39 to `rx` and so 117 to the allowance, and a response is at most 59 bytes.

`nonce` is copied from the challenge. `observed` is the address the challenge opened from, as an entry; it is empty if that address has no encoding.

An endpoint sends a response for no other reason, so it sends at most one per challenge that opens.

The receiver of a response does not examine the entry in `observed`. A response of valid form counts for its nonce whatever the entry holds.

## Order of processing

When a packet for a pair opens, the endpoint acts in this order:

1. Spec 03 commits the receipt (its step 3).
2. The packet's source address is added to the candidate list if it is absent, moves to the front of the recency order and, if it is not current, has the packet's size added to its `rx`. This is done for every eligible packet, whatever its type, including a bare acknowledgement.
3. Spec 03 does its session bookkeeping (promotion, the run count) and the content is acted on. A path challenge draws its response here. A path response is tested against the validation attempt here.
4. Rule 1 of "When an attempt starts" is evaluated. A response therefore leaves before the challenge of an attempt that the same packet starts.
5. Both debts of spec 03 are tested, each independently.

A packet that opens is **eligible** unless one of these holds:

- it has no source address, or an unusable one;
- its datagram is malformed in spec 03's sense;
- it carries a path challenge or a path response of invalid form;
- it carries a path challenge or a path response in a sealed datagram.

For a packet that is not eligible, address processing is skipped: step 2, step 4 and the path actions of step 3. It adds no candidate, no `rx` and no recency, draws no response, gives no validation success and starts no attempt. Spec 03's receipt, its handling of the content and both debt tests are unaffected. Spec 05 gives a packet with no source address two effects on address state, and no others: a handshake message 1 that arrived through a holder ends the current address, and a packet that makes a session current can start spec 05's second attempt.

The send limit, the current session and the run rule are tested again at every send.

## Validation

An endpoint holds at most one validation attempt per pair. An attempt starts only if the send limit allows its first challenge.

Validation shows that the target could return a packet during the exchange. It does not show who owns the address, that the address will stay reachable, or that nothing in between is forwarding.

### When an attempt starts

1. **A packet from elsewhere.** A packet opens from an address that is not current, no attempt is in progress, the endpoint holds a current session once the packet is processed, and the packet is either
   - a session datagram of the current session whose counter is the highest opened in that session so far, or
   - the message 2 that completed a handshake.

   The target is that address. The counter condition keeps a late packet from an address the peer has left from pulling validation back to it. While an attempt is in progress, a packet from a second address starts nothing.
2. **This endpoint moved.** The endpoint's own system reports a local change. For each pair with a current session and a current address, an attempt starts with the current address as its target, and it ends any attempt in progress for that pair. This is how an endpoint tells its peers it has moved: the challenge arrives from the new address, and rule 1 runs at the peer. A pair with no current session is told nothing. A pair with a current session and no current address is not told by rule 2; rule 3 serves it when it has data.
3. **Data is waiting.** The application offers a datagram, or an introduction message of spec 07 is waiting to be sent, for a pair that has a current session, no current address and no attempt in progress, and the send limit allows a challenge to the candidate most recent in the recency order. The target is that candidate. The offered datagram is not sent on an addressed bearer; a waiting introduction message stays waiting, and spec 07 says when it is tested again. If no challenge fits, nothing starts, and the pair stays silent on this bearer until a packet opens from the peer. When spec 02 ends the session, a message 1 goes only where the send limit allows, which may be nowhere.

Spec 05 starts an attempt in two further cases, both toward a pair's rendezvous candidate and both only if the send limit allows the first challenge: when a Meet is accepted for a pair that has a current session and no attempt in progress; and, after rule 1 has been evaluated, when a session becomes current for a pair that has no current address and no attempt in progress, and whose rendezvous candidate has not been heard from and has rendezvous probes left. A packet with no source address never starts an attempt under rule 1; a session it makes current can start this second one. A Meet ends no attempt.

A **local change** is a change of the local address or port from which the endpoint sends a pair's packets. A system report that changes neither is ignored for that pair.

After completing a handshake as initiator, the session datagram spec 02 requires "at once" is the first challenge when rule 1 starts an attempt, and a bare acknowledgement otherwise. If neither may be sent, none is made.

### Running an attempt

The endpoint draws a nonce. It sends up to 3 path challenges to the target, at 0, 1 and 3 seconds after the attempt starts. Each is a new session datagram, in the session that is current at that moment, with the same nonce. The attempt ends at 7 seconds.

The times are elapsed time on a local monotonic timer that keeps counting while the device is suspended. A challenge whose time passed during suspension is not sent on resume. A challenge that the send limit forbids when its time comes, or that falls due when the endpoint has no current session, is not sent. Either counts as one of the three.

The attempt **succeeds** when a path response whose nonce equals the attempt's nonce opens, in a session datagram of the pair, from the target address. A response that opens from any other address, or that has no source address, validates nothing. Only the peer can read the nonce, and it was sent to the target alone. On success:

- the target becomes the current address, if it is not already;
- the attempt is erased, and its remaining challenges are not sent.

The attempt **fails** when it reaches 7 seconds without success, or when the endpoint restarts. Failure erases the attempt and changes nothing else. Nothing is sent and nothing is reported to the peer. A failed attempt adds no allowance. A later packet can start a new attempt, with a new nonce, under rule 1.

A response that does not match the nonce and the target of an attempt in progress has no validation effect. Ordinary receipt processing, and the rule 1 test that follows it, still apply to the packet that carried it.

### After a handshake, both ends validate

With no padding and an IPv4 `observed`, between two endpoints that hold no current address for each other:

| Step | Initiator | Responder |
| --- | --- | --- |
| 1 | Sends message 1 (79) to its candidates, as cold probes. | Message 1 opens: `rx` 79, allowance 237. Sends message 2 (79): `tx` 79. |
| 2 | Message 2 opens: `rx` 79, allowance 237. Completes. Rule 1 starts an attempt; sends a challenge (39): `tx` 39. | |
| 3 | | The challenge opens and promotes the session: `rx` 118, allowance 354. Sends a response (47): `tx` 126. Rule 1 starts an attempt; sends a challenge (39): `tx` 165. |
| 4 | The response opens from the target: the responder's address is current. The responder's challenge opens; sends a response (47) to the current address. | The response opens from the target: the initiator's address is current. |

With an IPv6 `observed` the responder's `tx` after step 3 is 177. If the responder sent message 2 three times before the challenge opened, its `tx` is 237 + 59 + 39 = 335, still within 354.

If the initiator's challenge or its response is lost, the initiator, while its attempt has not succeeded, sends again at 1 and 3 seconds. The three challenges alone cost 117 bytes, within 237.

The same exchange between endpoints that already hold each other's address as current sends no challenge: no packet opens from an address that is not current.

### What one challenge pays for

A challenge that opens from a new address, with nothing else opened from it, gives an allowance of 3 × 39 = 117 bytes. A response (47 or 59) and one challenge (39) use 86 or 98. So a challenge from a new address leaves the receiver room to answer and to send one challenge of its own. A second challenge would bring the total to 125 or 137 bytes, against an allowance of 117, and is sent only once another packet has opened from that address.

Padded under spec 06 the challenge is 139 bytes and gives 417: a response and a challenge use 278, a second challenge fits (417), and a third (556) is sent only once another packet has opened from that address.

## Moving

**The endpoint that moves** starts an attempt under rule 2 as soon as it can send from the new network. It keeps sending to the peer's current address, which stays current. If its challenges go unanswered, nothing changes: the session ends by the ordinary rules of spec 02, and the next message 1 goes where the send limit allows.

An endpoint whose address changes without its system reporting it, as when a NAT assigns a new mapping, starts nothing. Its next packet reaches the peer from the new address and rule 1 runs there. If it is silent, the peer cannot reach it until it sends.

**The peer** sees a packet open from an address that is not current. It keeps sending application data to the current address. It answers a challenge at the new address and starts its own attempt there, both within three times what opened from it. When the attempt succeeds the new address is current and the old one is an ordinary candidate. Application data sent in between goes to the old address and is lost if the endpoint has left it; delivery is best effort.

With no padding and an IPv4 `observed`, A moves and B stays:

1. A sends a challenge (39) from its new address to B's current address. No limit applies.
2. It opens at B from the new address: `rx` 39, allowance 117. B sends a response (47) and, under rule 1, a challenge (39): `tx` 86.
3. B's response opens at A from the target. A's attempt succeeds and A sends no more challenges. B's challenge opens at A; A sends a response (47) to B's current address.
4. A's response opens at B from the target. A's new address is current at B.

No handshake is needed and no sealed counter is used.

One lost packet:

- **A's challenge is lost.** A sends again at 1 second, and the exchange runs from step 1.
- **B's response is lost.** B's challenge still arrives and A answers it, so B validates. A's second challenge, at 1 second, then opens at B from an address that is current there, and its response completes A's attempt.
- **B's challenge, or A's response to it, is lost.** A's attempt has succeeded or will, and A sends no more challenges. B's challenges at 1 and 3 seconds would bring `tx` to 125, above 117, and are not sent unless another packet has opened from the new address by then. If A sends nothing more, B's attempt fails at 7 seconds and the old address stays current at B. A later packet that opens from the new address can pay for a challenge whose time has not yet come, or can start a new attempt if rule 1 applies after the attempt has ended. One that opens after the last challenge time, at 3 seconds, and before the attempt ends, at 7, does neither. Until a validation succeeds, B's application data goes to the old address for as long as it stays current. If a run rule discards the session, recovery by a handshake depends on the ordinary conditions: reachability, the send limit, the start gate and delivery.

Padded under spec 06 every packet above is 139 bytes. B's response and challenge use 278 of 417, so B's challenge at 1 second fits (417) and the one at 3 seconds (556) does not: B's attempt fails only if neither of those two challenges draws a response that reaches B.

## The observed address

An endpoint behind NAT cannot know the address others see. A path response tells it: `observed` is the address its challenge arrived from.

An endpoint does not use the `observed` field in this file and keeps nothing from it. An observed address is a peer's claim, not a fact. On its authority no address is put in hints, which hold only addresses the endpoint established locally, none is made a candidate, none is stored and nothing is sent. Spec 05 may use it.

## Believing a peer is reachable

Spec 02 starts a handshake only when the endpoint "believes the peer is reachable". That is defined as:

> The pair has an address to which this file would send a handshake message 1 now, on a bearer the endpoint can send on now: the current address, or, with none, a candidate the send limit allows.

It is local state and uses no clock. With no current address it is true while some candidate has a cold probe or a rendezvous probe left, or has been heard from and has room for a message 1 within three times received. Spec 05 additionally permits belief in reachability when a usable live relay can take message 1 now. With no rendezvous probe and no such relay, it is false for a pair with no hints until a packet first opens from the peer, false once every probe is spent and nothing has opened, and false when the only candidates left are heard ones with no room for a message 1.

The belief can be wrong, and nothing here corrects it. When it is false, or the gate is closed, the endpoint starts no handshake, and "A packet that cannot be sent" says what becomes of the datagrams spec 02 would have it send instead.

## What is persisted

An endpoint MAY persist, per pair, the address that was most recently current. It persists nothing else from this file: no other candidate, no counter, no nonce, no observed address.

If it is persisted, the last address is stored encrypted at rest, outside the pair state that spec 03 writes atomically, so that a lost or partly written copy of it costs only the address and never stops the pair. It is erased with the pair record. An endpoint MUST offer a way to run without persisting it.

After a restart an endpoint has no current address and no attempt. Its candidates are the last address and the usable entries of `hints_peer`, none of them heard from, each with its 3 cold probes.

## What only a packet that opens can do

Address state for a pair changes only when a packet for that pair opens and is eligible under "Order of processing", when a local timer fires, when the endpoint sends a packet this file permits, when it starts or pairs, when the application offers a datagram or an introduction message of spec 07 is waiting (rule 3 of "When an attempt starts"), or when the endpoint's own system reports a local change. Spec 05 also lets a session that a packet with no source address made current start its second attempt. It adds two more cases, each caused by a packet that opened: a Meet, which is a packet of another pair, can add a candidate for this pair and start an attempt toward it; and a handshake message 1 of this pair that arrived through a holder ends the current address. An unauthenticated message from the network, such as an ICMP error, MUST NOT add or remove a candidate, change the current address, end a validation attempt or cause a packet to be sent.

## What an observer or an attacker on the path can still do

- **See the flow.** Every direct exchange is a visible flow between two addresses (thesis, "Does not hold").
- **Recognize the exchange.** The sizes are fixed where no padding is added: a session start is 79, 79, 39, then 47 or 59 with 39, then 47 or 59. The times are fixed: challenges at 0, 1 and 3 seconds and nothing after 7. A local change sends a challenge to every peer the endpoint has a session with and an address for, at once.
- **Link a peer's addresses.** The same sealed message 1 goes, byte for byte, to every candidate that may receive it, so an observer near the sender learns that those addresses belong to one peer.
- **Confirm the protocol.** By holding one genuine session datagram and sending it from an address it controls, an attacker receives a challenge there when rule 1 applies. One packet is enough.
- **Insert itself, or a victim.** An attacker who can see what this endpoint sends, forward it from another address and forge source addresses can make the endpoint validate an address of the attacker's choosing: its own, or a third party's. It forwards the challenge to the real peer and returns the answer with the chosen address as its source. Application data then goes to that address without limit for as long as the attacker keeps the session fed. It cannot read or alter the data. QUIC has the same limit.
- **Draw a bounded reflection.** By holding a genuine packet and sending it from a forged source, it makes the receiver send at most three times that packet's size to the forged address, once for each packet it holds. The forged address becomes a candidate that has been heard from, so it receives no cold probe.
- **Displace heard candidates.** Packets replayed from forged sources fill the candidate list and remove the least recently heard entries. They do not remove the current address, the target of an attempt, or a never-heard entry while a removable heard one remains.

## What this file does not do

- No path when both ends have moved, or when both sit behind NAT. Neither can reach the other with this file alone; that is spec 05. Sending at once from both sides to open two NATs is spec 05.
- No renewal of cold probes. Once they are spent and nothing has opened, the endpoint is silent toward that peer on this bearer until the peer sends first, the endpoint restarts, or a Meet of spec 05 gives an address a rendezvous probe.
- No renewal of the three-times allowance in this file. Once what a heard address allows is spent, nothing more goes to it, a message 1 included, until another packet opens from it or the endpoint restarts.
- No second attempt after a failed first one after a handshake. With the padding of spec 06, the initiator's three challenges spend all that its message 2 allowed (417 of 417).
- No reachability at a hint or a last address after the endpoint it names restarts on a new port. After a restart, stored addresses are candidates, never current; if both ends restart on new ports, neither can reach the other with this file alone.
- No check, after this endpoint moves, that the peer's current address still reaches the peer. If that address names a different host on the new network, that host receives what this endpoint sends there, sealed and unreadable, until the run rule of spec 02 ends the session.
- No repair when the challenges a peer can afford toward a moved endpoint are lost. The peer keeps the old address until a later packet from the moved endpoint pays for or starts another challenge and that validation succeeds.
- No use of the observed address. An endpoint behind NAT hints only its local addresses.
- No STUN or TURN, no lookup of any kind, no hostname.
- No address announced inside a message in this file. A peer's address is learned from its hints and from where its packets come from, never from what it says later. A Meet of spec 05 names an address a holder validated; it becomes a candidate and nothing more.
- No keepalive. A NAT mapping that expires while both ends are silent is found only when the endpoint behind it next sends.
- No detection that an idle path has died, other than spec 02's run rule.
- No queue. A datagram that cannot be sent is not made.
- No path MTU discovery. Packets are at most 1200 bytes (spec 03).
- No multipath and no choice between working paths. One address is current; a local address is not preferred over a public one.
- No address privacy. A peer sees the address an endpoint sends from, and hints reveal whatever the endpoint puts in them.
- No IPv6 link-local addresses, and no pairing hint at a loopback address.
- No hiding of the size or timing of a challenge and response. Padding policy is spec 06.

## Labels defined here

None. This file derives no key.

## Checks

Each becomes a test in `tests/`. Sizes are as padded under spec 06; a packet a check delivers at a size spec 06 does not make is one the test seals. Time is injected by the test. Unless a check names spec 05, its fixture has no holder, no Meet and no rendezvous candidate.

1. The hint parser accepts entries of kind `0x01` with `alen` 6 and kind `0x02` with `alen` 18; skips an unknown kind using its `alen`; skips a known kind with a wrong `alen`, a duplicate, each unusable address (port zero, unspecified, multicast, IPv4 limited broadcast, a broadcast address of a local network, IPv4-mapped IPv6, IPv6 link-local), a loopback address and an IPv4 address in 0.0.0.0/8; stops at a truncated entry and keeps the entries before it; keeps at most 8; and never returns an error for any input of 0 to 64 bytes.
2. An endpoint's own hints are at most 64 bytes and contain only its own interface addresses with the port of the socket on which it will receive that peer's packets. An address the endpoint learned as a candidate for a peer, and did not establish locally, never appears in its hints for another pairing. An address received in a path response is not in the hints on that account, and an interface address is not left out because a path response reported, or a peer's hint held, the same bytes.
3. An IPv4 source reported by a dual-stack socket in IPv4-mapped form is rewritten as kind `0x01` before any test, and is recorded and echoed as kind `0x01`.
4. A candidate list never exceeds 8 and holds no address twice. At startup it holds the last address, then the usable entries of `hints_peer` in order; with eight distinct usable hints and a usable last address distinct from all eight, the eighth hint is absent; with a last address equal to one of them, all eight hints are present. With 8 entries and a packet opening from a ninth address, the entry removed is the least recently heard of the heard entries, or, if none of the removable entries was heard, a never-heard entry that spec 05 created, then the last-loaded hint, with the last address removed only when no hint remains; it is never the current address or the attempt's target.
5. A packet with an unknown tag, a packet that fails to open, a second copy of a packet that opened, and an ICMP error each leave the candidate list, `rx`, recency, the current address and any attempt unchanged and cause nothing to be sent.
6. An endpoint never sends a packet for a pair to an address outside that pair's candidate list, including an address held for another pair and an address received in a path response.
7. With no accepted Meet, no current address and candidates never heard from, a message 1 is sent to each candidate at most 3 times in all, with the first resend no sooner than 1 second and the second no sooner than 2 seconds after that, and nothing else is sent to them except under spec 05's rendezvous probe. A later initiation in the same run, with a newly sealed message 1, sends nothing to a candidate that has had 3. After a restart each loaded candidate may again receive 3, and so may an address that has stopped being current. To the current address a message 1 is resent at these waits until its initiation ends.
8. After one 79-byte packet opens from an address that is not current, the endpoint sends at most 237 bytes to it, and a message 1 sent to it is counted in that total. After one 31-byte packet opens from an address never heard from before, the endpoint sends at most 93 bytes to it and no cold probe.
9. With a current address, a session datagram that opens from another address does not change where application data is sent, before or after the attempt it starts fails.
10. With no current address, application data is not sent on an addressed bearer and, if no other bearer takes it, no datagram is made for it; with no holder that spec 05 sends it to, a bare acknowledgement goes to the most recently heard candidate and only within three times received.
11. A message 2 is sent only to the address its message 1 opened from. To an address that is not current, with a 139-byte message 1 and nothing else opened, it is sent at most 3 times, no sooner than 1 second and then 2 seconds apart. It is not sent on an addressed bearer if its message 1 had no source address, or once that address has left the candidate list.
12. A new datagram with no permitted destination is not made: the sealed counter, the session counter, both debts and the run count are unchanged. An endpoint that restarts with a sealed debt of `W / 2` and no heard candidate seals no bare acknowledgement and keeps the debt; with a candidate that has a cold probe left and an open gate, it starts a handshake, and sealing message 1 clears the debt. A session acknowledgement the limit forbids is not sent and its debt stays.
13. Types `0x04` and `0x05` are never sealed. One that opens in a sealed datagram causes no response, no validation success and no attempt; its source is not inserted, credited or moved in recency on that account. Spec 03 consumes it, applies its `ack` and counts its sealed debt as usual.
14. A challenge of `length` other than 8, and a response of `length` 9, of `length` 10 with `alen` not zero, or with bytes after its entry, is of invalid form: it draws no response, validates nothing and starts no attempt, and its source is not inserted, credited or moved in recency on that account. An invalid form does not by itself make the datagram malformed under spec 03; debt is counted only as spec 03 specifies for its carriage and session, so eight such datagrams of the current session from the current address draw a session acknowledgement and eight of the previous session draw none. A response whose entry is of an unknown kind, or of a known kind with the wrong `alen`, or names an unusable address, counts for its nonce.
15. A challenge that opens in a session datagram from an address draws exactly one response, in the current session, to that address, carrying the same nonce and that address as `observed`; the challenge is counted in `rx` before the response is tested. A challenge with no source address, and one that opens when the endpoint has no current session, draws none, and none is sent later.
16. Nonces come from the CSPRNG, one independent draw per attempt. (By review of the source; the test does not require that draws differ.)
17. An attempt sends at most 3 challenges, as distinct session datagrams with one nonce, at 0, 1 and 3 seconds, and none after it succeeds. It ends at 7 seconds; if it has not succeeded, the current address is unchanged and nothing is sent. A challenge the send limit forbids at its time is not sent then or later. With the device suspended from 0.5 to 5 seconds, no challenge is sent on resume. With the device suspended past 7 seconds, the attempt has ended on resume.
18. A response with the attempt's nonce that opens from the target makes the target current. A response with another nonce, from another address, with no source address, or arriving after the attempt ended gives no validation success. Receipt processing and rule 1 are tested separately, under their ordinary conditions: with no attempt in progress, a response that opens from an address that is not current, at the highest counter of the current session, is credited and starts an attempt toward that address.
19. A session datagram whose counter is below the highest opened in the current session, any datagram of the previous session, and a malformed datagram each start no attempt. The source of the malformed datagram is not inserted, credited or moved in recency.
20. With an attempt in progress, a packet from a second address starts none, and a response to the attempt's nonce from its target still succeeds. With a current session and a current address, a local change during an attempt replaces it with one toward the current address; a response to the first nonce then does not validate its former target.
21. With a current session, no current address and no attempt, a datagram offered by the application starts an attempt toward the most recently heard candidate if a 139-byte challenge fits its allowance, and the offered datagram is not sent on an addressed bearer. If no challenge fits, nothing is sent. Fixture: after a handshake in which the initiator's three challenges are lost, it has `rx` 139 and `tx` 417. A datagram offered after 7 seconds starts no attempt and sends nothing, since a challenge would bring `tx` to 556. If a further 139-byte sealed datagram of the peer, delivered by the test from that candidate, opens after 7 seconds, `rx` is 278, and an offer then starts an attempt whose first challenge brings `tx` to 556 of 834. In a separate run, its first challenge is delivered at once, while the responder still holds the pending session, and then the response, the responder's challenge and the response to that are delivered in order before the next challenge time: both ends validate and the initiator sends no second challenge.
22. Two endpoints with no current address for each other complete a handshake and each holds the other's address as current after the four steps under "After a handshake, both ends validate", with every packet 139 bytes, `rx` and `tx` as spec 06 gives them under "What the floor does to the send limit", and no step exceeding its allowance. The initiator's first session datagram is a path challenge.
23. A handshake between endpoints that already hold each other's address as current sends no challenge.
24. Milestone 1: with a session and current addresses on both sides, one endpoint's local address changes and its system reports it. It sends a challenge to the peer's current address from the new address. The peer answers, validates the new address with its own challenge, and then sends application data to the new address and none to the old. No handshake is needed and no sealed counter is used. With 10 ms of delay each way, immediate processing, and only the mover's first challenge or only the peer's response lost, both attempts succeed within 2 seconds of the move. If both of the peer's challenges, at 0 and 1 seconds, are lost and the mover sends nothing more, the peer's attempt fails and the old address stays current. A packet that opens from the new address at 4 seconds into that attempt sends no challenge and starts no attempt. After the attempt has ended, a session datagram from the new address at the highest counter of the current session starts an attempt, which succeeds if its challenge and the matching response are delivered in time.
25. The same with the report suppressed: the endpoint's next session datagram from the new address starts the peer's attempt, and the result is the same.
26. After one 139-byte challenge opens from a new address and nothing else does, the endpoint sends one response and one challenge to it, 278 bytes, a second challenge at 1 second (417 bytes in all), and none at 3 seconds. After one more packet opens from that address, the challenge due next is sent.
27. With an address that is current and stays current throughout, one session datagram captured and first delivered from a different, never-heard source address draws at most three times its size in all toward that address while it is not current, counting every packet sent there (challenges, a response, acknowledgements). No message 1 goes there in this fixture. After the attempt fails the current address is unchanged. With no current address, a message 1 to a heard candidate spends the same allowance: after one 139-byte session datagram opens from a never-heard address, one 139-byte challenge is sent to it, and the session ends before the next challenge time, a 139-byte message 1 started with an open gate is sent to it (278 of 417) and is not a cold probe.
28. A local change sends a challenge only to peers with both a current session and a current address. A system report that changes neither the local address nor the port used for a pair sends nothing for that pair.
29. The current address stops being current when another address validates, when the run rule discards the current session, when a pending initiation started with no current session times out, on restart, and when a handshake message 1 of the pair opens after arriving through a holder (spec 05); it does not when a session reaches its time limit, when an attempt fails or when the local address changes. On each of the five, `rx`, `tx` and `probes` of that entry are zero.
30. "Believes the peer is reachable" is true with a current address on a bearer that can send now; with no current address, true exactly when some candidate on such a bearer has a cold probe or a rendezvous probe left, or has been heard from and has at least the size of a message 1 left within three times received, or a usable relay holder can take this message 1 now (spec 05). With no holder in use it is false for a new pair with empty hints, true for a new pair with one usable hint, false once that hint has had 3 probes and nothing has opened, true again when a packet of at least 47 bytes opens from the peer, and false when the only candidates are on a bearer that is down. When it is false no message 1 is sealed.
31. With persistence enabled, storage holds at most one address per pair beyond `hints_peer`, not readable in the clear, and deleting the pair removes it. With it disabled, storage holds none. Apart from `hints_peer`, no candidate other than the last address, and no `rx`, `tx`, nonce or observed address, is ever in storage. A torn write of the last address leaves the pair usable.
32. After a restart there is no current address and no attempt; the candidates are the last address and the usable entries of `hints_peer`, each never heard and with no probe spent.
33. No address is added to candidates, hints or storage, or sent to, on the authority of an `observed` field.
34. No packet is sent to an unusable address, and no socket has broadcast sending enabled.
35. A packet delivered with no source address, or from an unusable one, adds no candidate, changes no `rx` or recency, draws no response, completes no attempt and starts none under rule 1. Spec 03 handles it as usual.
36. With `rx` forced to `2^32` and beyond, `3 × rx` and `tx` plus a packet size are exact: an affordable packet is sent and one over the allowance is not.
37. Two endpoints that have completed check 22, with last-address persistence enabled at both, both restart, each keeping its IP address and binding the port it had (spec 06), so that the last address each persisted still reaches the other. When either then has something to send, it sends message 1 to the stored address as a cold probe, and the two complete a handshake and validate as in check 22.
38. (By review.) This file names no address, hostname, port number or service, and adds no cleartext field to any packet.

## What this file relies on in other spec files

- **Spec 02** needs no change of text for this file. This file gives lower bounds to the local timer of its message 2 resends ("Retransmission"), defines "believes the peer is reachable", reads "something to send" as including a sealed acknowledgement that is owed and cannot be sent, and reads "sends sealed datagrams" as subject to "A packet that cannot be sent".
- **Spec 03** lists types `0x04` and `0x05` in its type table as session-datagram types and delivers them to this file after its own bookkeeping. Their length rules are applied here, so a wrong length is "ignored", not "malformed". Debt is counted only as spec 03 specifies for the datagram's carriage and session.
- **Spec 05** must state that a packet that was relayed, held or carried has no source address for the purposes of this file. A carrier's outer address is never the originator's candidate or receive credit, and any candidate spec 05 adds needs its own provenance under spec 05. Spec 05 must specify its own start for a rendezvous and inherits no cold probe from this file. Spec 05 may use the `observed` field. What spec 05 adds to this file is marked where it appears: the rendezvous probe in the send limit, the place of its entries in the removal order, a fifth way an address stops being current, two starts of an attempt, the relay holder as a destination and as a reason to believe a peer reachable, and the deposit of an owed sealed acknowledgement.
- **Spec 06** must choose padding so that a path response and a path challenge together stay within three times the size of one challenge; must bound the size of a message 1, since cold probes are limited in packets, not bytes; and must not leave the challenge, the response and the sequence after a handshake at sizes that tell them apart from other packets. Its UDP rules on ports, sockets and network errors are what the hints, the last address and "What only a packet that opens can do" rely on.

## Version 2 (`mdp2`) probe budget

Because a v2 PQ-hybrid handshake Message 1 is split into two `840`-byte fragments (spec 02), v2 pairs set both the cold-probe and rendezvous-probe budgets to **`6` packets** (`COLD_PROBES_V2 = 6`, `RENDEZVOUS_PROBES_V2 = 6`), preserving 3 full Message 1 attempts per address. Legacy v1 pairs retain `3` packets (`COLD_PROBES = 3`, `RENDEZVOUS_PROBES = 3`).
