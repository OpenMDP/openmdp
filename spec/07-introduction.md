# MDP spec 07: Introduction

Status: **draft 4, MDP v2 (`mdp2`) PQ-hybrid 2-fragment introduction with blinding-nonce commitment added (default; v1 opt-in)** · 2026-12-22

An introduction pairs two endpoints that cannot meet. An endpoint already paired with both relays one fresh public key in each direction, and the two derive a pair record exactly as spec 01 does. Each then shows a six-digit code and a role: one person reads the code out, the other checks the code they hear, over a channel the introducer does not control. Only after its own person reports a match does a device start using the pair.

This file defines the messages, the order that stops the introducer from choosing keys to fit a code, the code and the role shown with it, what each of the two people sees and must do, and the limits on what any of the three endpoints can make another spend.

Uses spec 00 for notation, spec 01 for the pairing payload, its validation and the pair record, spec 02 for when a handshake starts, spec 03 for sealed datagrams and plaintext types, and spec 04 for hints and for where a packet may be sent.

## Requirements this file must meet

| From the thesis | Consequence here |
| --- | --- |
| Rule 1, zero servers | The introducer is an ordinary peer of both endpoints. Nothing else takes part. |
| Rule 2, known peers only | Every message travels on a pair that already exists: introducer to endpoint, endpoint to introducer. An endpoint sends nothing to the other until it has installed its own pair record, and answers nothing from the other before that. |
| Rule 3, pairwise identity | Each endpoint generates a key pair for one introduction and uses it for one Diffie-Hellman operation. Leg identifiers are independent random draws, scoped to their pair and to whether the endpoint started the introduction or was offered it, and are erased when the introduction ends. An endpoint validating a received key consults nothing outside the entry it belongs to. |
| Rule 4, nothing recognizable | Every message is plaintext inside an ordinary sealed datagram. No cleartext is added. Sizes are not hidden here. |
| Rule 6, datagram first | Messages are sealed datagrams, so an introduction proceeds when the three endpoints are never online together. |
| Rule 8, no clocks | An introduction ends by each endpoint's own timer. No time is exchanged. |
| Rule 9, versions per pair | The new pair's version is fixed as in spec 01 and bound into its secret. |
| "A mutual peer relays fresh public keys ... so an honest introducer never holds the resulting secret" | The introducer forwards two public payloads and one hash. It never holds a private key, the Diffie-Hellman result, or the code. |
| "The two compare a short code over any other channel, which exposes an introducer who swapped the keys" | Six decimal digits derived with the pair secret, shown with the endpoint's role. One endpoint commits to its payload before it sees the other's, so a swap passes the comparison with probability at most `10^-6 + 2^-64` per attempt, and an attempt that could pass and fails leaves a code at the first endpoint that the second never matches. How this reads the thesis is stated under "The code". |
| "Hints are first-hand only" | Each endpoint writes its own hints into its own payload. The code covers them. |
| "Stored addresses and introduction records are an audit trail" · "Keep them minimal, optional and encrypted at rest" | Storing an unfinished introduction is optional and encrypted. After local installation an endpoint retains only the pair record; the introducer's final retry expires separately. |
| "A peer you chose to trust can betray you" | The code shows that two devices hold the same keys. It does not show whose devices they are. |
| Protocol versus application | The protocol supplies the exchange, the code with its role, and three inputs: accept, refuse, comparison result. When to offer or accept, and what a person is told about the other party, is the application's. |

## Roles

- The **introducer** `C` holds confirmed pair records with two different peers and starts the introduction.
- The **first** endpoint `A` is offered the introduction first. It commits to its payload before it sees the other's. Its person reads the code out.
- The **second** endpoint `B` is offered the introduction only after `A` has accepted. Its person checks the code they hear.

`C` decides which of its two peers is first. `A` and `B` hold no pair record for each other, as far as the protocol can tell: two endpoints that are already paired cannot be recognized as such (rule 3), and an introduction between them produces a second, independent pair.

A **leg** is one of `C`'s two pairs, used for this introduction. Each leg has its own **introduction identifier** `id`: 8 bytes that `C` draws from the CSPRNG, independently for each leg, not a shared introduction identifier. Two independent draws are equal with probability `2^-64`, and nothing depends on their being different. An `id` only tells the two ends of a leg which introduction a message belongs to. Since a leg carries one introduction at a time, an `id` has no other live `id` to collide with; it distinguishes a late message of an introduction that is gone from the present one unless the `id` is reused. Reuse of an `id` from the past is not detected.

## Messages

This file defines four plaintext types (spec 03). The numbers start at `0x10`: spec 04 uses `0x04` and `0x05`, and `0x06` to `0x0F` are left for specs 05 and 06.

| Type | Name | Direction on a leg | Content | `length` |
| --- | --- | --- | --- | --- |
| `0x10` | **Offer** | introducer to endpoint | `id (8)`, or `id (8) \|\| commit (32)` | 8 or 40 |
| `0x11` | **Commit** | endpoint to introducer | `id (8) \|\| commit (32)` | 40 |
| `0x12` | **Payload up** | endpoint to introducer | `id (8) \|\| payload` | 44 to 108 |
| `0x13` | **Payload down** | introducer to endpoint | `id (8) \|\| payload` | 44 to 108 |

An offer of length 8 makes its receiver the first endpoint. An offer of length 40 makes its receiver the second and carries the first endpoint's commitment.

The two payload types differ only in direction. They are separate so that a message is never ambiguous between an introduction an endpoint started and one it was offered, whatever `id` values the peer chooses. A type `0x11` or `0x12` is matched only against an introduction this endpoint started; a type `0x10` or `0x13` only against an entry this endpoint was offered.

`payload` is a pairing payload in the format of spec 01: `version_max (1) || caps (1) || E (32) || len16(hints)`, 36 to 100 bytes. It is generated by the introduction, never by an in-person ceremony, and an in-person ceremony never takes one as input (spec 01, "The channel").

Spec 03 delivers a well-formed sealed datagram of one of these types to this file after its own handling of `ack`, receive state and debt. A message whose `length` is not one listed is ignored here; spec 03 has by then counted it as any well-formed datagram. The length rule is this file's only test of form at this layer: a payload message of a listed length goes on to spec 01's validation, which can still reject it.

Unpadded, an offer is a 39-byte or 71-byte packet, a commit is 71 bytes, and a payload message is 75 to 139 bytes.

### Sealed datagrams only

All four types are sent in sealed datagrams. An endpoint MUST NOT send one in a session datagram, and one that arrives in a session datagram is ignored by this file. Three reasons:

- An introduction outlives sessions. A session lasts at most an hour and needs both ends live (spec 02); an introduction has to pass between three endpoints that may never be online together (rule 6). A sealed datagram waits, and can be held or carried like any other (spec 05).
- A sealed packet can be sent again unchanged at no cost, and a second copy never opens (spec 03). So these messages need no retransmission counter and no rule for duplicates.
- The cost in sealed counters is small and fixed: 2 for the first endpoint, 1 for the second and 4 for the introducer, per introduction.

Spec 03 lists the four types as sealed-datagram types under the data limit: one may be sealed only if `n < a + W`. They use ordinary data credit, and none is reserved for them or for other data: an endpoint at `n = a + W − 1` that seals one can seal no application data until `a` rises. The upper window is not available to them. Sealing one takes precedence over the rule that an endpoint sends on its current session, as for handshake messages (spec 02).

A sealed introduction packet is sent where application data may be sent (spec 04): to the current address, and otherwise not on an addressed bearer.

A message of this file that waits (next paragraph) counts, for spec 02, as something to send, as application data offered for the pair does: with no current session it starts a handshake if the peer is believed reachable and the start gate allows, and with a current session and no current address it is data waiting (spec 04, rule 3 of "When an attempt starts"). It is sealed only when it can be sent. A message that can be sealed and sent at once is sealed and sent, and starts no handshake: only a message that waits counts. A packet kept for resending starts nothing.

So a message **waits**, unsealed, while the endpoint has no credit for it or spec 04 gives it no destination and no other bearer will take it. A waiting message uses no counter. While it waits, the endpoint tests whether it can be sealed and sent, and whether rule 3 of spec 04 applies, when the wait begins and again whenever a packet for the pair opens, a session for the pair becomes current, or a validation attempt for the pair ends. When a handshake starts on its account is spec 02's rule, under spec 02's start gate. Nothing is lost while a message waits, except time toward the time limit.

A handshake started this way spends sealed counters of spec 02, one for message 1 and one for the peer's message 2, beyond the counts above.

### Sending again

An endpoint seals each message of an introduction exactly once. It MUST NOT seal the same message a second time, including after a restart that lost the packet: a committed send without its ciphertext is lost, never resealed.

It MAY keep the sealed packet, in memory or, if it persists the entry, stored with the entry, and send the same bytes again. An entry whose packet was lost stays as it is and ends at its time limit. The wait before the first resend is at least 1 second and each later wait at least twice the one before (spec 04, "Retransmission"); the wait MAY return to 1 second when a new session with that peer becomes current. A resend goes only where spec 04 lets the packet go at that moment, and one that falls due with no current address is not sent then.

It stops, and erases the packet, when the next message of the same introduction opens from that peer, or at this endpoint's time limit for the introduction, or when the application removes the entry. The last message an endpoint seals on a leg has no next message and is resent until the time limit: the first endpoint's payload up, until its entry is removed, and the introducer's payload down to the second endpoint. Completing its part does not make the introducer erase the packet of step 4. `a` is not used: it shows that some datagram opened, not this one. With waits that double from 1 second a packet is sent about 20 times in 7 days. Each return to 1 second adds at most 12 sends in the hour that follows.

Delivery is best effort. An introduction whose message is lost in every copy ends at its time limit, and the introducer's application may start another.

## The exchange

```
C -> A   0x10 offer          id_a
A -> C   0x11 commit         id_a, commit        A's application accepted
C -> B   0x10 offer          id_b, commit
B -> C   0x12 payload up     id_b, payload_B     B's application accepted
C -> A   0x13 payload down   id_a, payload_B
A -> C   0x12 payload up     id_a, payload_A     sent with no further input; A's code is shown
C -> B   0x13 payload down   id_b, payload_A     B's code is shown
```

```
commit = H(payload_A)
```

`A` is bound to `payload_A` before it sees `payload_B`, and `B` sends `payload_B` before it sees `payload_A`. `payload_A` contains a fresh public key, so the commitment tells nobody what the payload is. That order is the defence against an introducer who substitutes keys; the analysis is under "What an introducer who swaps keys can do".

### Introducer

`C` starts an introduction only on its application's input, naming two different pairs. Both pair records MUST be `confirmed`. `C` MUST NOT have more than 1 introduction in progress with any one peer; the peer would ignore a second. A start input that would break either rule is refused and starts nothing.

`C` draws `id_a` and `id_b` and then acts once on each of these, in this order:

1. At the start: an offer of length 8 to `A`.
2. When a commit with `id_a` opens from `A`: an offer of length 40 to `B`, carrying that commit.
3. When a payload up with `id_b` opens from `B`: a payload down to `A` with `id_a` and the same payload bytes.
4. When a payload up with `id_a` opens from `A`: a payload down to `B` with `id_b` and the same payload bytes. When it is sealed, `C`'s part is complete.

Each message is sealed as soon as it can be sent ("Sealed datagrams only"). A message that does not fit the step `C` is waiting at is ignored. Each step happens at most once.

`C` MUST forward a commit and a payload byte for byte. It MUST NOT add, remove or change a hint, a flag or any other byte, and it does not interpret a payload beyond its length.

`C` holds a commit or a payload only between opening it and sealing its forward. It erases each as soon as the forward is sealed. A sealed packet kept for resending cannot be read by `C`: its key was erased when it was sealed (spec 03). When its part is complete, `C` erases both identifiers and everything else it held for the introduction except the **final retry** on the destination pair, the pair with `B`: the sealed bytes of the packet of step 4, its resend schedule and the time left for it, with neither introduction identifier nor a reference to the other pair. `C` keeps it only to resend. The introduction is then no longer in progress, so `C` may start another with either peer while a final retry is still held: each completed introduction can leave one final retry on its destination pair until its time limit, and the limit of 1 in progress does not bound how many are held. When the introduction ends at `C` in any other way, `C` erases everything.

An introduction ends at `C` at its time limit, at a restart if `C` does not persist it, and when either of the two pair records is deleted. A final retry is erased at its time limit, at a restart if `C` does not persist it, and when its destination pair record is deleted. A restart of `C` cancels nothing at `A` or `B`.

`C` is never told whether the two endpoints compared codes, what the code was, or whether either installed the pair. An endpoint that later registers the new pair's rendezvous tag with `C` (spec 05) gives `C` evidence that it installed the pair, and matching registrations from both show `C` that both did; no message of this file reports it. This file tells the introducer's application nothing after the start, and gives it no input to end an introduction. An offer that `A` or `B` ignored, because it still held an entry from `C`, is therefore an introduction that stays in progress at `C` until `C`'s time limit, and blocks another with that peer for as long.

### Endpoint: entries

An endpoint keeps, per pair, at most 1 **entry** for an introduction offered by that peer. An entry is created when an offer opens and is in one of these states:

| State | Holds | Meaning |
| --- | --- | --- |
| `offered` | `id`, the role; the commit, if second; a recorded acceptance, if one is waiting | Waiting for the application to accept or refuse, or accepted and waiting to seal. |
| `committed` (first only) | `id`, own `e`, own payload | Commit sealed. Waiting for the other payload. |
| `answered` (second only) | `id`, own `e`, own payload, the commit | Own payload sealed. Waiting for the committed payload. |
| `derived` | `id`, the role, the candidate pair record, the code; at the first endpoint, until its payload up is sealed, also its own payload and a mark that the send is pending | Waiting for the comparison result. A first entry whose send is pending is waiting to seal, and its code is withheld. |
| `spent` | `id` | Ended by a fault. Holds no secret and accepts nothing. |

An offer is ignored, and creates no entry, if the pair already has an entry. It is dropped, not queued.

Every entry is keyed by the pair it arrived on and its `id`, and keeps that key in every state, `derived` and `spent` included. The endpoint gives the application one **handle** per entry, never reused for another entry within one run of the endpoint. A handle is not promised to differ from one given in an earlier run; after a restart the application is told again of each entry still held, with its current handle ("Before and after the comparison"). Every notification names the handle, and every input names one. An input for a handle whose entry is gone, or that does not apply in the entry's state, is ignored.

An entry is removed, with everything it holds, only:

- by the application's input: a refusal, at any state, a comparison result, or deletion of the pair record the entry arrived on;
- at its time limit;
- at a restart, if the endpoint does not persist it, or at a resume on an endpoint that cannot count suspended time.

A spent entry therefore keeps its place until its time limit unless the application removes it or a restart or resume of the kinds just listed does. So does an offer nobody answers. Nothing an introducer sends can free a place.

The limit of 1 bounds what one peer can make an endpoint hold to one `id` and one commit. It also means an endpoint holds at most one code per introducing pair at a time, so the code two people compare belongs to the one introduction each accepted on that pair. An introducer here is one pair; several devices of one person are several introducers ("What an introducer who swaps keys can do"). An introducer introduces one pair to a given peer at a time. An offer that is not answered holds the place until it is refused or reaches its time limit.

### Endpoint: steps

**Accepting.** An entry leaves `offered` only on the application's input. The endpoint MUST NOT accept an offer without the application's input. Whether the application asks a person is the application's; the bound under "What an introducer who swaps keys can do" depends on it. On acceptance the endpoint generates a fresh X25519 key pair `(e, E)` and builds its payload exactly as spec 01 describes, with its own first-hand hints as spec 04 defines them; hints are optional and MAY be empty. Then:

- the first endpoint seals a commit with `commit = H(payload)`, and the entry becomes `committed`;
- the second endpoint seals a payload up carrying its payload, and the entry becomes `answered`.

If the message cannot be sealed yet, the acceptance waits and nothing is generated until it can. The entry stays `offered` with the acceptance recorded in it; a refusal still removes it; if the entry is persisted, so is the recorded acceptance. A recorded acceptance is consumed once: a second acceptance input for the entry changes nothing and queues nothing. Refusal, expiry or deletion of the pair cancels the pending work.

`(e, E)` is used for this one introduction, for at most one Diffie-Hellman operation, and for nothing else. It MUST be drawn fresh from the CSPRNG. Fresh local keys are exclusive to the operation that generated them.

**First endpoint, on a payload down** for an entry in `committed`: it validates the received payload and derives (see below). On success the entry becomes `derived` with its send pending: it holds the candidate record, the code and its own payload, and `e` is erased. The endpoint seals a payload up carrying its own payload as soon as it can. No application input is needed: consent was given at acceptance. Until that seal is committed the code is withheld from the application, the entry takes no comparison result, and the candidate stays inert; a refusal in that interval removes the entry and nothing is sealed. Once the write that seals the payload up is complete, the endpoint gives the application the code and the role, and then releases the packet.

So the first endpoint's code is available to its application before the introducer can learn the key that code depends on. The protocol cannot promise that a person has looked at it by then.

**Second endpoint, on a payload down** for an entry in `answered`: it checks that `H` of the received payload equals the commit in the entry, then validates and derives. On success the entry becomes `derived`, `e` is erased, and the application is given the code and the role.

With an honest introducer following the seven-message order, the first endpoint reaches a code before the second can; its code is shown first, by however long two deliveries through the introducer take. A dishonest introducer can run the two legs in another order ("What an introducer who swaps keys can do").

**Faults.** If the received payload fails validation, if the derivation rejects it, or, for the second endpoint, if it does not match the commit, the entry becomes `spent`: `e`, the payloads and the commit are erased, and nothing is sent. Unlike a pairing ceremony (spec 01), an introduction does not continue after a rejected payload. In person a rejection is usually a mis-scan; here every payload comes from one authenticated introducer, and a second try would let it test payloads against a key the endpoint has already committed to.

A payload down for an entry in any other state, or for an `id` with no entry, is ignored. An endpoint therefore accepts at most one payload per introduction.

**Refusing.** A refusal removes the entry and sends nothing. See "Consent and refusal".

**Storage and order.** These rules hold whether or not an entry is persisted; for an unpersisted entry "commit" means the change to the entry in memory together with any write spec 03 requires.

- The endpoint handles one event for an entry at a time, to completion: a message, an application input, or the time limit.
- A step that seals a datagram is committed in the same atomic write that advances the chain (spec 03).
- An entry takes one payload down. Before anything that depends on it is released (the first endpoint's own payload, or a code at either endpoint), the outcome is committed, and the private key is erased or the entry is ended. In particular the first endpoint records that it has taken a payload down, and erases `e`, before its own payload or its code leaves it, so no fault or restart can make it reveal one payload against two.
- A first entry that is `derived` with its send pending holds its own payload and the pending mark, never `e`, and is stored so if it is stored.
- A fault commits the erasure before the application is told.
- A match is two writes, in this order: the first stores one fresh `unconfirmed` pair record, the second removes the entry with its candidate. The new pair is used only once both have succeeded. If the first fails, no pair record is installed and the entry is removed with its candidate; if the second fails, the new pair record is removed again before anything is sealed or opened under it. At startup, before it runs, an endpoint removes, without a notice, every `derived` entry whose candidate has the `PS` and the `side` of a pair record it has loaded, as the remnant of a crash between the two writes, and stores that removal whether or not it persists entries; if it cannot store it, it does not start. A candidate MUST NOT initialize a pair record a second time or write over an installed one: that would return a chain to its roots and use a sealed counter twice (spec 03). One case is left open: after a crash between the two writes, if the new pair's stored state is then refused as damaged at the next start (spec 03, "Persistence and copies"), the entry is not seen as a remnant, and the introduction can be confirmed a second time.
- A message lost between spec 03's receipt write and this file's handling of its content is lost; that datagram cannot open again. The introduction then ends at its time limit.
- If, after a restart, an endpoint cannot establish an entry's safe next step from what it stored, it erases the entry's secrets and the entry is `spent`. It does not resume it.
- Damage to the pair state itself is spec 03's ("Persistence and copies"). This file changes nothing in spec 03's write order.

## Deriving the pair record

Validation of a received payload is spec 01's, unchanged: the length rule and the canonical-`E` rule. The derivation is spec 01's with one more transcript byte and one more output:

```
version    = min(version_max_own, version_max_peer)
             Reject if the endpoint does not support this version.
side       = lo if own E < peer E, compared as 32-byte strings, first byte most significant.
             hi if own E > peer E. Reject if they are equal.
K          = DH(e, E_peer)
             Reject if K is all zero.
f          = 0x00 if the lo endpoint is the first endpoint, 0x01 if the hi endpoint is
transcript = version (1) || len16(payload_lo) || len16(payload_hi) || f (1)
prk        = Extract(H(transcript), K)
PS         = KDF(prk, "mdp1 pair secret", "", 32)
root_lo    = KDF(prk, "mdp1 seal chain", 0x00, 32)
root_hi    = KDF(prk, "mdp1 seal chain", 0x01, 32)
code       = KDF(prk, "mdp1 intro code", "", 8), as a big-endian integer, modulo 1 000 000
```

The only equality test on the received `E` is the one above, against this entry's own `E`. An endpoint MUST NOT consult any other pair record, pairing ceremony or introduction entry when it validates a received payload. A test against keys held elsewhere would make what an endpoint holds elsewhere visible to the introducer, through whether the first endpoint goes on to reveal its payload, and two peers could use it to learn that their two pairs end at one device (rule 3). Two different pair records do not establish that their owners are different devices; see "What this file does not do".

`f` does two things. A spec 01 transcript ends with `payload_hi`, so no introduction transcript equals a pairing transcript, and a payload made for one cannot produce a record in the other. And the two endpoints must agree on who committed: endpoints that disagree derive from different transcripts, so their secrets differ, and their codes differ except by chance.

The endpoint erases `e` and `K` as soon as `prk` is computed, and `prk` as soon as the four outputs (`PS`, both chain roots and the code) are computed, or when the derivation rejects.

The **candidate pair record** is `PS`, the two chain roots, `side`, `version`, `caps_peer` and `hints_peer`, as in spec 01. It is not yet a pair record: see "Before and after the comparison".

## The code

The code is six decimal digits. An endpoint gives it to the application as a string of exactly six ASCII digits `0` to `9`, with leading zeros, and never as a number. An application MUST show all six, in that order, in two groups of three: `042 917`.

Each endpoint shows with its code whether it was first or second; the first endpoint's display reads "say this code", the second's "check the code you hear". The comparison succeeds only if the digits are equal and exactly one of the two was first.

- **Digits, not words.** Digits need no word list, and so no list to translate, version or get wrong.
- **Six.** For one fixed substituted comparison the chance of equal digits is at most `10^-6 + 2^-64`. Every attempt needs an acceptance at each end, and every attempt that could pass ends, when it fails, with a code at the first endpoint that the second never matches. Six digits can be read aloud in one breath.
- **Eight bytes reduced modulo a million.** `2^64 = 18 446 744 073 709 × 10^6 + 551 616`, so `2^64` is not a multiple of a million: each of the 551 616 lowest values has `18 446 744 073 710` preimages and each of the other 448 384 has one fewer. The lowest values are each slightly more likely than the rest: probability `ceil(2^64 / 1 000 000) / 2^64 = 18 446 744 073 710 / 2^64`, approximately `1.000 000 000 000 024 × 10^-6`, above one in a million by exactly `(1 − 551 616 / 10^6) × 2^-64 = 0.448384 × 2^-64` and below `10^-6 + 2^-64`.
- **Derived from `prk`.** The code depends on the Diffie-Hellman result, so an introducer that relays honestly cannot compute it, and it is bound to both whole payloads: both keys, both `version_max` values, both capability bytes, both sets of hints.
- **A role with it.** The endpoint already knows its role from the length of its offer, and `f` binds it into the secret. Showing it adds nothing to any message. It is what makes a run in which the introducer told both endpoints the same role unable to pass.

The code is not a secret between the two people and is not a password. Nothing is unlocked by knowing it, and an eavesdropper who hears it gains nothing. What the comparison needs is authenticity: each person must be sure that the code they are told is the one the other person's own device is showing, now.

The introducer is the adversary the code exists for. So:

- the comparison channel must not be one the introducer can alter. A message relayed through `C`, a group chat `C` runs, or `C` reading the codes out to each side proves nothing;
- no message this file defines carries the code or any secret output of the derivation. Before a local match the candidate is inert; the application receives the code for comparison only. Comparing through a channel the introducer can alter removes the check.

A voice call in which the two recognize each other, or meeting later, is such a channel. The choice is the application's and the people's.

**How this reads the thesis.** The thesis says the two "compare a short code over any other channel, which exposes an introducer who swapped the keys". Here the short code is the six digits, and the role is the instruction for comparing them: who says and who checks. The sentence is met in this sense: a swap passes the comparison at most about one time in a million per attempt, and every attempt that could have passed shows a code at the first endpoint, so one that fails leaves that code unmatched, which the people can see. It is not met in the sense that every act of a dishonest introducer is shown to someone: an introducer can abandon an attempt at any step, and the second endpoint may then show nothing.

**What the role check does and does not carry.** The protocol supplies the role and the instruction. It cannot make a person check it. The probability bound per attempt does not depend on the role check; only the visibility of a failed attempt does. Two people who compare digits and ignore the roles are still protected by the bound, and lose the guarantee that a failed swap leaves anything on a screen.

### What the two people see and do

With an honest introducer following the seven-message order:

| Moment | At the first endpoint | At the second endpoint |
| --- | --- | --- |
| Offer | The application says that this peer offers an introduction, with whatever the application knows about the other party. The person accepts or refuses. | The same, and only after the first has accepted. |
| After accepting | Nothing more until a code. | Nothing more until a code. |
| Code | Six digits and "say this code". Shown first. | Six digits and "check the code you hear". Shown later, by two deliveries through the introducer. |
| Comparison | Reads the six digits to the other person, over a channel the introducer cannot alter and on which the two recognize each other. | Checks them against the six digits on their own screen. |
| Result | Presses "match" or "no match" on their own device. | The same, on their own device. |
| An entry ends with no match | Told that the introduction failed. | Told that the introduction failed. |

For the intended comparison, the attribution of attempts and the visibility of failures, the two people must check five things:

1. the six digits are equal;
2. exactly one screen says "say this code" and the other "check the code you hear";
3. each code is for the introduction to this other person, from the same introducer, named before they accepted;
4. they compare over a channel the introducer cannot alter, on which they recognize each other;
5. they treat an introduction that ends with a code on one side and none on the other, or with two codes that differ, as a failed attempt and not a delay, and count it.

The bound also assumes that neither application gives the comparison result, or removes entries, without a person.

### What an introducer who swaps keys can do

Every message of an introduction is sealed under one of `C`'s pairs, so nobody but `C` can read or change one. The attacker considered here is `C` itself, or whoever controls `C`'s device.

To sit in the middle, `C` gives `A` a payload of its own in place of `B`'s, and `B` a payload and commitment of its own in place of `A`'s. `A` then shares a secret with `C` and shows `code_A`; `B` shares another with `C` and shows `code_B`. `C` can compute both. It succeeds if they are equal. `C` can run the two legs in either order:

- **`B` first.** `C` must send `B` a commitment before `B` sends `payload_B`, so `C`'s substitute for `payload_A` is fixed before `C` knows `E_B`. Once `B` answers, `C` knows `code_B`, before `B` shows it. It must now send `A` a substitute for `payload_B` before `A` reveals `payload_A`, so it chooses without knowing `E_A`, on which `code_A` depends.
- **`A` first.** `C` must send `A` its substitute for `payload_B` before `A` reveals, so it is fixed without knowing `E_A`. `A` shows `code_A` and then reveals, and `C` knows `code_A`. It must now commit to its substitute for `payload_A` before `B` sends `payload_B`, so that choice is fixed without knowing `E_B`, on which `code_B` depends.

In both orders the second code is a value `C` cannot compute until after its last free choice.

Telling both endpoints they are first changes nothing. Telling both that they are second does not raise the probability per attempt, but a second endpoint reveals its key before it shows its code. So `C` learns both codes before either is shown, can complete the attempt only when they are equal, and can otherwise leave both entries waiting. A failed swap then shows no code anywhere. The role check under "The code" closes this: both screens say "check the code you hear", and a comparison in which nobody was first does not succeed. With both first, both screens say "say this code", and it does not succeed either.

**Per attempt, `C` succeeds undetected with probability at most `10^-6 + 2^-64`**, provided `C` cannot find two payloads with one BLAKE2s hash or learn a payload from its hash, and cannot predict the output of the KDF on an input that contains a fresh public key it has not seen. For one entry at each endpoint, no amount of computation improves this.

Without the commitment, `C` would see both honest payloads before choosing its own and could try key pairs offline until the codes matched: about a million X25519 operations. That is why the exchange has seven messages and not four.

With opposite roles, an attempt that `C` completes fails if the digits differ, and leaves two codes that differ. With equal roles even equal digits fail. `C` need not complete an attempt: it always learns a second endpoint's code before that endpoint shows it, and it may stop at any step. With the role check, every attempt in which `C` has any chance of success has a first endpoint, and before `C` can evaluate the substitution from that endpoint's released payload, the endpoint has given its code and role to its application. So an attempt that could pass, and that `C` abandons after evaluating it, leaves a code at the first endpoint that the second never matches; the second application may or may not already have a code. The application reports an accepted introduction that ends without a code, or whose code was never matched, as a failed introduction, not as a delay.

A new attempt needs a new acceptance at each endpoint whose key `C` wants replaced, because an entry accepts one payload, its key is used once, and an endpoint holds one entry per pair. Here `C` is one pair at each endpoint. Several devices of one person, each paired with both endpoints, are several introducers: their entries at one endpoint can be live at the same time, and for them together the count is the number of pairs of a first and a second entry live at the same time, at most `n_A × n_B`. Item 3 under "What the two people see and do" holds for them only if the application names the introducing device, not only its owner.

An attempt is one entry at a first endpoint and one at a second, live at the same time, and each endpoint's entries from `C` follow one another. Suppose the two endpoints accepted `n_A` and `n_B` introductions to each other from `C`. If either count is zero there are no attempts. Otherwise at most `n_A + n_B − 1` such attempts exist: the first needs an acceptance at each end, and every later one needs at least one new acceptance. `C` then succeeds with probability at most `(n_A + n_B − 1) × (10^-6 + 2^-64)`: one in a million when each accepted one. An entry ends before its time limit only on the application's input, at a restart of an endpoint that does not persist it, or at a resume on an endpoint that cannot count suspended time; each restart of an endpoint that persists it brings the limit an hour nearer ("Time limit"). `C` learns that an endpoint which accepts by itself has a free place when that endpoint answers an offer. So against an endpoint whose application asks a person before accepting, attempts happen at the speed people accept them. Against two endpoints whose applications accept by themselves, that keep running, count suspended time and are given no input, every entry lasts its full 7 days. At most 2 entries at each endpoint then meet a half-open 7-day interval, so `C` gets at most `2 + 2 − 1 = 3` attempts in any 7 days; and each endpoint takes at most one new entry per 7 days, each adding at most one attempt, so at most 2 per 7 days over time. Each refusal, comparison result, restart, or resume on an endpoint that cannot count suspended time gives it at most one more; a restart need not free a place. Where those conditions do not hold, count acceptances, not weeks.

Four things the bound does not cover:

- **Which introduction a code belongs to.** Nothing links an entry at one endpoint to an entry at the other, so an introducer can choose afterwards which entries to complete. The limit of one entry per pair leaves it one choice per acceptance at each end. The bound is per pair of people who each accepted an introduction to the other, from the same introducer, named before they accepted. An application that names the other party only after a code is shown lets an introducer pair any of its peers it made first with any it made second whose codes collide: with `F` such peers made first and `S` made second, `F × S` pairs are live at once, at most `floor(P²/4)` for `P = F + S`, and, as each peer's entries follow one another, up to three times as many in any 7 days when every entry lasts its full 7 days. For 500 of each, one such batch is 250 000 pairs and holds at least one collision with probability about `1 − e^(−250 000 × 10^-6) = 1 − e^(−0.25)`, about 0.22.
- **An application that confirms by itself.** The comparison input is the application's to give. An application that gives it without a person comparing has removed the check, and the protocol cannot tell.
- **An application that removes entries by itself.** Every place freed without a person, by refusing a faulted, spent or waiting entry automatically, is one more attempt. An application that accepts by itself and also clears by itself gives the introducer as many attempts as it cares to make, about a million for a match.
- **The wrong person.** `C` can relay honestly between `A` and a device other than the one `A`'s owner expects. The codes on those two devices match. Comparing with the intended person, over a channel on which that person is recognized, is what detects this; the code alone does not.

An introducer who changes a payload without replacing the key, for example to alter hints, gains nothing it can steer. The commitment binds the opening only to the digest the second endpoint actually received; it does not authenticate where that digest came from, so `C` can change the first endpoint's payload if it changes the commitment it forwards to fit, and can change the second's freely. In every such case the two endpoints derive from different transcripts. Their secrets differ and the pair never confirms. A different transcript changes the input to the derivation, not necessarily its six digits: the two codes are equal with probability about one in a million, which `C` cannot influence, because it holds neither private key and can compute neither code.

### What the two endpoints can do to the code

Neither can choose it. The first is committed before it sees the other key. The second sees only a hash before it sends its own. Nothing in this file depends on that, since each is entitled to pair with the other; it is stated so that no later use of the code assumes more than "both devices hold the same record".

## Before and after the comparison

A candidate pair record in a `derived` entry is inert. Until the comparison result is given, the endpoint MUST NOT:

- add any tag of the candidate record to the tag table;
- seal, send or open anything under it;
- add its hints to any candidate list, or send anything to them;
- register anything derived from it with any peer (spec 05).

So an unverified introduction never causes a packet to be sent or accepted on the new pair. Three reasons. A pair that worked before the comparison would be, in the case the code exists for, a working pair with the introducer in the middle. An application handed a working pair and a flag would have to enforce the flag itself, and the split between protocol and application exists so that every application gets the safe version. And the hints in a candidate record were relayed by the introducer: nothing is sent to them until the code that covers them has been compared.

The application of an introduced endpoint is told, each time with the entry's handle:

- that an offer arrived, and on which pair;
- that the entry reached `derived`, the code, and whether this endpoint was first or second; at the first endpoint, only once its payload up is sealed;
- that the entry became `spent`: a fault. The entry still holds its place;
- that the entry was removed at its time limit.

An endpoint that persists entries tells the application again, after a restart, of each entry it still holds, in its present state, withholding a first endpoint's code while its send is pending. Before any release of a recovered first endpoint's payload up, a resend included, it gives that entry's code and role to the application: the order under "Endpoint: steps" holds for a recovered packet as for the original.

The application gives three inputs: accept, refuse, and the **comparison result**, which is "match" or "no match". "Match" means the digits were equal and exactly one of the two endpoints was first.

- **Match.** The candidate becomes a pair record exactly as spec 01 defines it, with `state = unconfirmed`. The entry and the code are erased. From here on nothing distinguishes the pair from one made in person: the record has the same fields, no field says how it was made or who introduced it, and it becomes `confirmed` by the same rule.
- **No match.** The entry and the candidate are erased. Nothing is sent to anyone, including the introducer.

An endpoint MUST NOT turn a candidate into a pair record in any other way. The code is not kept after the entry is removed. A comparison result is taken only for a live `derived` entry whose code has been given to the application; one given after the entry has ended installs nothing. The application is told when an entry ends.

The gate is local. Installation at one endpoint does not imply installation or confirmation at the other. The two give their results at different moments, and one may never give it. An endpoint that has installed the pair sends into silence until the other installs it too, because the other has no tag for those packets and drops them (spec 03). Handshake messages sent into that silence spend spec 04's cold probes, which return only when a packet from the peer opens or the endpoint restarts. If the endpoint that installs first spends them and the other holds no usable hint for it, neither can reach the other until the first restarts. Each record confirms only when its own endpoint opens a datagram that authenticates under the peer's side keys, as in spec 01. Data sealed in the gap consumes credit. A packet that arrives before the other end installs is dropped; one delayed until after it installs may open. Credit follows spec 03: `ack` is one more than the highest sealed counter opened, not a receipt for each lower packet. An endpoint that exhausts its windows with no higher acknowledgement attainable may not recover. If the other candidate is gone, by expiry, refusal or "no match", the remaining record may never confirm; its user may delete it and pair again. Silence is not grounds for automatic deletion (spec 01). An application SHOULD wait for `confirmed` before sending data it cares about.

### What differs from pairing in person

1. The payloads cross `C`'s two pairs inside sealed datagrams, not an authentic channel.
2. One endpoint commits to its payload before the other sends.
3. The transcript has one more byte, `f`.
4. The derivation has one more output, the code.
5. The record is created only on the comparison result.
6. A rejected payload ends the introduction.

Everything else is spec 01: the payload format and its validation, `version`, `side`, `K`, `PS`, both chain roots, the capability flags, the hints, the pair record and confirmation. The two operations stay apart: an introduction generates its own payload and takes input only from its own sealed messages, and neither it nor an in-person ceremony supplies input to the other.

## Consent and refusal

Both endpoints must accept. `C` cannot make `A` generate a key, seal a datagram or hold a candidate record without `A`'s application accepting, and the same for `B`. An introducer that follows the exchange does not offer the introduction to the second endpoint until the first has accepted.

**A refusal is silence.** There is no decline message.

- An explicit decline would tell `C` that the offer was seen and turned down. A refusal produces no reply of this file, and an offer need not receive an acknowledgement: one opened offer adds one to spec 03's sealed debt and need not cause anything to be sent. `C` cannot tell a refusal from an offer nobody has looked at, or from an application that never shows such offers.
- `C` could pass a decline on to the other endpoint, or invent one. It carries no authority, so it would be a message whose only effect is to save `C` some memory.
- What silence costs is bounded: `C`, and an endpoint that already accepted, keep their state until their own time limit.

What `C` learns from an introduction that goes ahead: that `A` accepted (a commit arrives), that `B` accepted, both fresh public keys, both capability bytes and both sets of hints. Hints are seen by the introducer and by the other endpoint, whoever it is, before any code is compared. An endpoint that does not want an unverified party to see an address leaves it out of its hints.

Before it accepts, an endpoint learns that `C` offered the introduction and which role the offer assigns. A second offer contains a digest; only if `C` followed the exchange does it imply that a first endpoint accepted. The endpoint learns nothing about the other party from the protocol. What `C`'s application says about them is the application's. So is whether a peer may be listed to others, "which that peer must opt into" (thesis, "Protocol versus application"). The protocol's part is that neither endpoint's payload leaves it before its own application accepts.

## Time limit

Each endpoint ends its own part of an introduction 7 days after it began, by its own timer, counting time spent suspended. For an introduced endpoint an entry begins when its offer opens; for the introducer, when the application starts the introduction. An introducer MAY use a shorter limit for its own part. An introduced endpoint MUST NOT remove an entry, in any state, before 7 days have elapsed on its timer, except on the application's input, at a restart that did not persist it, or at a resume on an endpoint that cannot count suspended time. An entry an introducer simply abandons would otherwise free its place early, and the count of attempts would go with it.

The three timers start at different moments and need not agree. Seven days allows four deliveries across two pairs and a conversation between two people, among devices that are each online only now and then.

For a persisted entry, the timer is the elapsed time stored with it ("What is persisted"), which each restart moves forward by at least an hour. A persisted entry therefore ends after at most 7 days of counted time and at most 168 restarts, and can end before 7 days have really passed. Time a device spends powered off is not counted.

An endpoint that cannot count suspended time ends its introductions when it resumes. No message announces an expiry.

Once a pair record is installed, no timer of this file applies to it. Spec 01 forbids deleting an unconfirmed record because time has passed.

## What each endpoint can make another spend

Limits are per pair and per live introduction.

| Who | Against | Can cause | Bound |
| --- | --- | --- | --- |
| Introducer | Endpoint, no acceptance | Memory | One entry per pair: an `id`, a role and at most a 32-byte commit. An offer that arrives while the pair has an entry is dropped after opening, not queued. |
| | | Sealed counters | None of this file. Each opened offer adds to spec 03's sealed debt, as any datagram from a peer does. |
| | | Prompts to a person | Not bounded here. Each refusal frees the place, and the next offer is a new prompt. Limiting them is the application's. |
| | | Key generation, Diffie-Hellman | None. |
| | Endpoint, per acceptance | Sealed counters | 2 if first, 1 if second, from ordinary data credit. A handshake a waiting message starts costs what spec 02 says, under its start gate. |
| | | Cryptographic work | One key generation, at most one Diffie-Hellman operation, and the validation and derivation of one payload. |
| | | Memory | The entry, and one kept packet of 139 bytes if the endpoint keeps packets. |
| | | Time | Until the time limit. A fault leaves a spent entry for the rest of it. |
| | | Probes to an address it chose | None before the comparison result. After a match on swapped keys, spec 04's cold-probe limit. |
| Introduced endpoint | Introducer | Sealed counters | 2 per leg, 4 per introduction, each sealed at most once, and only for an introduction the introducer's application started. |
| | | Memory | Per introduction in progress: one commit or payload awaiting forwarding, and at most one kept packet of 139 bytes per leg if it keeps packets. In addition, each completed introduction may leave one final retry of 139 bytes on its destination pair until its time limit. One in progress per peer does not bound that backlog: two introductions to one second peer completed within a minute, and a third started, hold 3 × 139 = 417 bytes for that peer. |
| | The other endpoint | A wasted acceptance | By never revealing, or by a payload that fails: one entry until the time limit. |
| Anyone else | Any of the three | Nothing | A message of this file opens only under a pair's sealed chain. A copy of one does not open (spec 03). |

The one-entry limit does not bound, in total, the offers an introducer can make an endpoint authenticate and acknowledge, the notifications those cause, or the resends an endpoint receives. Each is a datagram from a known peer and costs what any such datagram costs.

**Replay.** A sealed datagram opens once, so nobody outside a pair can replay an introduction message. The introducer can seal a new message with old content. An offer that arrives while the pair has an entry is ignored, an offer that arrives when it has none is a new offer needing a new acceptance and a new key, and a payload down for an entry that has already taken one is ignored.

**Late messages.** An offer that opens for the first time after its sender has finished or forgotten the introduction still creates an entry, with its own 7 days, if the pair has none. Any other message is handled only against a live introduction or entry with that `id` that is waiting at the matching step. One for an introduction that is gone, because it expired, was refused or was lost in a restart, is ignored.

## What is persisted

An endpoint MAY persist its introduction entries, and an introducer its introductions in progress. If it does:

- an entry is stored inside the stored state of the pair it arrived on, encrypted at rest, and is erased with that pair record;
- an introducer stores an introduction once, encrypted at rest, with both pair references, both `id`s, the step it waits at, a commit or payload it has not yet forwarded, and any kept packet. It is erased when either pair record is deleted;
- an introducer MAY store a final retry, encrypted at rest, inside the stored state of its destination pair, with its resend schedule and the time left for it and nothing else. It is erased with that pair record or at its time limit;
- elapsed time toward the time limit is stored with them, written at least once an hour and at every startup; each restart adds at least one hour to every persisted entry's elapsed time, and to every persisted introduction's;
- the rules under "Storage and order" apply to every write, and a step that seals a datagram is in the same atomic write as the chain advance on that pair;
- an entry whose stored state does not establish its safe next step is `spent`, and an introduction in that condition at an introducer is ended.

An endpoint MUST offer a way to run without persisting them. A restart removes only the restarting endpoint's unpersisted state. Packets already released can still arrive, and another endpoint may still finish its part. A new start is needed only if the parties want to repeat an introduction that did not finish.

After an entry ends, or an introduction ends at the introducer without completing, an endpoint MUST NOT keep anything from it in persistent storage except, after a match, the pair record. No identifier, payload, commit, code, or note of which peer was the introducer remains. After its part is complete the introducer keeps only the final retry, if it keeps one, and erases it when the destination pair is deleted or at its time limit. The introducer keeps nothing once its time limit has passed: no record that it introduced these two peers. An application may keep its own history; that is the application's decision (thesis, "What history is kept on the device").

A seized device gives up what its entries hold: in `offered`, that this peer offered an introduction and which role; in `committed` or `answered`, also the private key and the payload; in `derived`, the candidate record and the code, with the capability byte and hints of an endpoint that is not yet a peer; in `spent`, an `id`. A seized introducer gives up which two of its peers it is introducing, while the introduction is in progress; a final retry shows only that a sealed packet for that one peer is still being resent. Encryption at rest does not protect an unlocked device.

## First contact

After a match an endpoint holds an unconfirmed pair record whose `hints_peer` came from the other endpoint's payload. From here spec 04 applies without change: the hints become candidates, the endpoint believes the peer reachable if one is usable, a first handshake message goes to each under the cold-probe limit, and every path is validated by challenge.

The hints are first-hand. Each endpoint wrote its own, `C` forwarded them inside the payload, and the code covers every byte. No message of this file carries an address of `C`'s knowledge.

**Rendezvous after an introduction.** Two introduced endpoints are often both behind NAT, and then hints alone will not connect them. They have a mutual peer by construction: `C`. Rendezvous and relay through it are spec 05. This file sends nothing for that purpose and defines no message for it. Spec 05 decides that an unconfirmed record may register a rendezvous tag, so after a match each endpoint may register the new pair's tag with holders it chooses, and two endpoints behind NAT can confirm through a mutual peer. `C` serves them only if its flags and policy allow and both choose it; since neither keeps a note of who introduced it, that choice is the application's.

## What this file does not do

- It does not verify who a person is, or that the introducer described either party truthfully.
- It does not carry a name, a note or any description of the other party. That travels as application data, and the bound depends on the application naming the other party before a person accepts.
- It does not make a person check the role, or compare at all.
- It does not show every failed attempt. Before `C` can evaluate a substitution using a first endpoint's released payload, that endpoint has given its code and role to its application. `C` may stop at any step; the other application may or may not already have a code, and an introducer that told both endpoints they were second can stop with no code anywhere. A missing or unmatched code at the end is reported as a failed introduction, not as a delay.
- It does not renew cold probes spent before the other endpoint installed. An endpoint that installs first and starts a handshake can spend spec 04's 3 probes to each hint while the other has no tag for them. If the other then holds no usable hint for it, both hold installed records that cannot reach each other until the first restarts ("Before and after the comparison").
- It does not tell the introducer how the introduction ended, or tell the introducer's application anything after the start.
- It does not let an introducer end an introduction early, other than by deleting a pair.
- It does not introduce through more than one endpoint, introduce more than two endpoints at once, or form a group. An introducer introduces one pair to a given peer at a time.
- It does not rate, remember or revoke introducers. A pair made by introduction does not depend on the introducer afterwards, and deleting the introducer's pair record does not affect it.
- It does not detect that two endpoints were already paired.
- It does not detect that an endpoint is being introduced to itself. An endpoint handed its own payload across two pairs derives two candidates whose codes match only each other, and a comparison with the person named for either introduction never confirms them. An application that reports "match" for both anyway holds both halves of one pair, and for that pair spec 03's statement that an endpoint's own packet does not open no longer holds. Nothing is sent on such a pair before that input.
- It does not hide from the introducer that the two were introduced, or their hints.
- It does not hide the sizes or timing of its messages. Padding policy is spec 06.
- It does not hide that a packet was sent again. A kept packet carries the same tag for as long as it is resent, up to the time limit, including after the sender's address changes.
- It does not start a handshake for a packet it has already sealed. A kept packet goes only to the current address. If the peer has left that address, or the sender has restarted and has none, the resends are not delivered until other traffic gives the pair a current address again, and the introduction may reach its time limit first.
- It does not recover a lost message other than by sending the same packet again. An introduction that loses every copy of one message ends at its time limit and is started again.

## Labels defined here

| Label | Use |
| --- | --- |
| `mdp1 intro code` | The short code |

The labels `mdp1 pair secret` and `mdp1 seal chain` are defined in spec 01 and used here for the same purposes.

## Checks

Each becomes a test in `tests/`. Sizes are as padded under spec 06. Time is injected by the test. Checks of erasure cover the implementation's own storage and buffers. Checks of progress name the datagrams that must be delivered.

1. Milestone 4: with `C` paired and confirmed with `A` and `B`, an introduction in which all seven messages are delivered gives `A` and `B` equal `PS`, equal chain roots, opposite `side`, equal `version` and equal codes, with `A` reporting the role first and `B` second. After both give "match", a sealed datagram from `A` that opens at `B` confirms `B`'s record, and one from `B` that opens at `A` confirms `A`'s; neither record is confirmed by the other's installation or by anything else. Tested with the lo endpoint first and with the hi endpoint first.
2. The derivation reproduces a published vector: both private keys, both payloads, which endpoint is first, the commit, `K`, the transcript, the `Extract` output, `PS`, both chain roots, the 8 code bytes, the six digits and the six-character string given to the application. The vector is chosen so that the code has a leading zero.
3. For the same two payloads and keys, the introduction derivation and the spec 01 derivation give different `PS`. Changing `f` alone changes `PS` and both roots.
4. The introduction completes when the three endpoints are never all online at the same moment, and when no two are, with each of the seven sealed datagrams handed to a carrier and delivered later, credit available at each sender, and no session at any point.
5. Three endpoints, each restarted, on UDP only, with no session, no current address and no other traffic, and with hints or last addresses that reach: `C`'s waiting offer starts a handshake with `A`, is sealed only once `A`'s address is current, and the introduction runs to both codes with every later message handled the same way. No message of this file is sealed while it has no destination. With a current session and no current address, a waiting message starts an attempt under rule 3 of spec 04 when a challenge fits. A packet kept for resending starts no handshake and no attempt.
6. Types `0x10` to `0x13` are never sent in a session datagram. One that opens in a session datagram creates no entry, changes no entry and causes nothing to be sent by this file; spec 03's bookkeeping for the datagram is unchanged.
7. At this file's layer, an offer of length other than 8 or 40, a commit of length other than 40, and a payload message of length 43 or 109 is ignored and changes no entry. Payload messages of length 44 and 108 pass the length rule and go on to spec 01's validation, which decides them.
8. A type `0x12` is never matched against an entry the endpoint holds as an introduced endpoint, and a type `0x13` never against an introduction it started, including when the peer has chosen an equal `id` for both.
9. `A` and `B` send each other nothing, and neither holds a tag of the other in its table, at any point before its own comparison result. A packet sealed under the candidate record and delivered before that result draws no reply and no operation under a candidate key; with its tag absent from the whole table there is no AEAD operation at all.
10. With an entry in `derived`, no tag, candidate address or installed record has been added on behalf of the candidate; the endpoint's existing pairs, the one with the introducer included, undergo their normal processing. On "match" a spec 01 pair record appears with `state = unconfirmed` and the entry is gone, the record written before the entry's removal. On "no match" nothing appears, the entry is gone and nothing is sent.
11. A pair record made by introduction has exactly the fields of spec 01 and no other, and passes spec 01 check 14.
12. An entry leaves `offered` only on the application's input. With no input, an endpoint that has opened an offer generates no key, seals nothing but the acknowledgements spec 03 requires, and removes the entry at the time limit.
13. A refusal, at each state, removes the entry and causes no datagram. The packets an endpoint sends after an offer it never answers are the same as after an offer it refused, and neither case requires an acknowledgement to be sent.
14. Each acceptance draws a new `(e, E)` from the CSPRNG.
15. A second offer on a pair that has an entry, in any state including `spent`, creates no entry and is not queued. A second acceptance input for an entry whose acceptance is recorded or already acted on generates no key and seals nothing.
16. The first endpoint, given a payload down that fails validation or derivation (each case of spec 01 check 7 that passes this file's message length rule, including an `E` equal to the entry's own), seals no payload up, reports no code, and the entry becomes `spent`. A second payload down for the same `id`, valid or not, is ignored. A payload down whose `E` equals a key the endpoint holds in an entry of another pair, or in an open in-person ceremony, is handled exactly as any other valid payload.
17. The second endpoint, given a payload down whose hash is not the commit, derives nothing and the entry becomes `spent`. Given the committed payload after that, it still derives nothing.
18. The first endpoint at `n = a + W`, or with no destination for the packet, that takes a valid payload down: the entry is `derived` with its send pending, holds no `e`, no code is given to the application, a comparison result is not taken, and a refusal removes the entry with nothing sealed. Once it can seal, one write seals the payload up and clears the mark; the code and the role first are then given to the application; the packet is released after that. The second endpoint is given its code and the role second when it derives.
19. Crash injection at both endpoints and at the introducer, with persistence enabled: before and after each write, on steps that seal, on steps that seal nothing (the second endpoint's derivation, a fault, a removal), on a first entry with its send pending, and between spec 03's receipt write and this file's handling. In every case: the first endpoint never releases its payload or its code against two different payloads down; no message is sealed twice; a send whose packet was lost is not resealed; a fault leaves no `e`; an entry whose next step cannot be established is `spent`.
20. Crash injection around "match": the pair record is written first and the removal of the entry second. After a crash before the first write the endpoint holds the entry with its candidate and no pair record; after one between the two writes it starts with the pair record and no entry, the remnant's removal stored before it runs, or it does not start; after both, it holds the pair record and no entry. A failed first write installs no pair record, and after a failed second write the new pair record is removed before anything is sealed or opened under it. A candidate never writes over a pair record whose chain has advanced.
21. A spent entry holds no key, payload or commit, holds the pair's one place, is reported to the application when it becomes spent, and is removed only under the removal rules tested in check 35: at 7 days or on the application's input and not before, except at a restart that did not persist it or at a resume on an endpoint that cannot count suspended time. Nothing the introducer sends removes it.
22. The role reported with a code is first exactly when the entry's offer had length 8. The code is given as six ASCII digits.
23. An introducer running a substitution with arbitrary chosen payloads, in either order of legs, has fixed every payload it sends to an endpoint before that endpoint's key is in any datagram the introducer has opened. (By review of the message order, and by a test that the first endpoint's payload is absent from everything it seals before it takes a payload down.)
24. Over repeated substituted runs with one first and one second endpoint and fresh keys, all completed regardless of their digits, the two codes are equal at a rate consistent with one in a million. If the introducer stops after opening the first endpoint's payload up and never supplies the second endpoint's opening, only the first application reports a code. (Statistical; run with a reduced modulus in a test build to make the rate measurable. The sample measures one pair of legs; it is not evidence about an introducer that chooses among entries.)
25. An introducer that tells both endpoints they are first, or both that they are second, produces no two entries with equal `PS`, and any codes reported carry the same role at both endpoints. A both-second run that the introducer supplies neither opening for reports no code at either endpoint.
26. Changing a capability bit of the second endpoint's payload in transit, with its key unchanged, gives the two endpoints different derivation inputs and, in the test vector, different `PS`. Changing one bit of the first endpoint's payload, with the commitment forwarded unchanged, makes the second's entry `spent`.
27. The introducer forwards a commit and a payload byte for byte, including reserved capability bits, hints it cannot parse and a payload spec 01 would reject.
28. The introducer starts an introduction only between two different pairs that are both `confirmed`, and holds at most 1 in progress per peer; a start input that breaks either rule starts nothing. Deleting either pair ends the introduction and erases what `C` holds for it.
29. The introducer acts on a commit, a payload up from the second endpoint and a payload up from the first only in that order and once each. Any of them arriving at another step, or with an unknown `id`, causes nothing to be sealed.
30. No endpoint seals a message of an introduction twice. Per introduction the first endpoint seals at most 2 datagrams of this file, the second at most 1 and the introducer at most 4. A resend is byte-identical, uses no counter, goes only to the current address, and comes no sooner than 1 second after the previous send with each wait at least double, except that the wait may return to 1 second when a new session becomes current. It stops once the next message of that introduction opens, when the entry is removed, or at the time limit, and not because `a` passed the packet's counter. The first endpoint's payload up and the introducer's payload down to the second endpoint are resent until then; with no return to 1 second a packet is sent at most 20 times in 7 days.
31. A message that cannot be sealed at `n = a + W` waits. Once data credit and a permitted destination are both available it is sealed once, and it is not made while either is missing: at `a = 1`, `n = 64` with no permitted destination nothing is sealed. Nothing is generated for an acceptance that is waiting. No message of this file is sealed in the upper window.
32. After the introducer's part is complete, its storage and buffers hold nothing of the introduction but the final retry on its destination pair (the sealed bytes, the resend schedule and the time left), with no introduction identifier and no reference to the other pair; after its time limit, or once the destination pair is deleted, nothing, and no record that the two peers were introduced. At no point does the introducer hold a secret of the introduced pair: `e`, `K`, `prk`, `PS`, a chain root or a code.
33. No plaintext of types `0x10` to `0x13` contains the code or any output of `prk`. (By inspection of field sources and of decoded test messages: no field of an introduction message is populated from the code or from a secret output of the derivation. A byte search of the plaintexts is not the test, since six ASCII digits can occur by chance in a public key or a hint.)
34. After an endpoint's entry is removed, by match, no match, refusal or time limit, its storage holds nothing of the introduction except, after a match, the pair record. Its buffers for `e`, `K`, `prk` and the code are zeroed.
35. Every entry and every introduction in progress is gone when 7 days have elapsed on its timer, counting time spent suspended. No entry of an introduced endpoint is removed sooner except on the application's input, at a restart that did not persist it, or at a resume on an endpoint that cannot count suspended time. No datagram is sent on expiry. An installed pair record survives any advance of the timer.
36. With persistence disabled, storage never holds an entry and a restart ends every introduction at that endpoint. With it enabled, entries are not readable in the clear and are removed with their pair record; elapsed time is written at least hourly and at startup; each restart adds at least one hour, so an entry restarted 168 times is gone, and one restarted every 50 minutes is gone within 7 days of counted running time. After a restart the application is told of each entry still held, with no code for a first entry whose send is pending; a recovered first endpoint's payload up is not released, as a resend or otherwise, before that entry's code and role have been given to the application.
37. An introduced endpoint puts in its payload only hints that pass spec 04 check 2. The hints an endpoint stores as `hints_peer` after a match are byte for byte those the other endpoint sent.
38. After a match, first contact follows spec 04: a handshake message 1 to each usable hint at most 3 times, and nothing else, until a packet opens.
39. A message of this file delivered a second time causes nothing. A commit or payload message for an `id` whose entry or introduction is gone, or that is not waiting at the matching step, causes nothing. An offer first delivered after its introducer has ended the introduction creates an entry if the pair has none.
40. Every notification carries the entry's handle, and no handle is used for two entries within one run of the endpoint. An accept, refuse or comparison result for a handle whose entry is gone, a comparison result for an entry that is not `derived` or whose code has not been given, and a result given after the entry reached its time limit, change nothing and install nothing.
41. No label of this file appears as a field of any packet.
42. (By review.) No message of this file is sent outside a sealed datagram of an existing pair, no message of this file carries an address of the introducer's knowledge, and this file names no address, hostname, port or service.

## What this file relies on in other spec files

- **Spec 01** scopes its rule against network bearers to payloads of its own in-person ceremony, in "The channel", its rule 4 row and both sentences of its check 12, and states that neither operation supplies input to the other. Its behaviour is unchanged, and no lookup from a ceremony into an introduction, or back, is added. The sentence that an introduction "MUST produce a pair record of the form defined here" stands.
- **Spec 02** notes that introduction messages are sealed in preference to the current session and use only the data window. This file reads spec 02's "something to send" as including a message of this file that waits, and not one that can be sealed and sent at once; spec 02's text on that point is unchanged.
- **Spec 03** lists `0x10` to `0x13` in its type table as sealed-datagram types, keeps them under the data limit `n < a + W`, delivers them to this file after its own handling, and ignores them in a session datagram. Their length rules are applied here, so a wrong length is "ignored", not "malformed", and still adds debt. Spec 03's write order is unchanged.
- **Spec 04** sends an introduction message as it sends application data, to the current address and never to an address that is not current, and treats a waiting introduction message as data waiting under rule 3 of "When an attempt starts".
- **Spec 05** answers the question under "First contact": an unconfirmed record may register its rendezvous tag. It lets a sealed introduction datagram be deposited like any other when it is first sent, a holder that will take it being another bearer in the sense of "Sealed datagrams only". Whether a packet kept for resending may be deposited again is not decided; as this file reads, a resend goes only to the current address.
- **Spec 06** must choose padding for the four message sizes, which otherwise mark an introduction and the first endpoint to an observer of either leg, and, by equal lengths on the two legs, link the two introduced endpoints to an observer of both. The first endpoint also answers a payload down with no human delay. A kept packet, padded, is 139 bytes; keeping one is optional.

## Open points

None blocks implementation. The confirmation round closed the point on the count of attempts: the figure of 3 in any 7 days is now stated for endpoints that keep running, with every early end listed. One accepted cost stays on record:

1. **A kept packet starts nothing.** After a restart of an endpoint that persists its entries, a message it had already sealed and not delivered waits for other traffic to give the pair a current address. With no other traffic the introduction reaches its time limit. When the packet is the first endpoint's payload up, the result is a code at the first endpoint and none at the second, which the people see, and count, as they would an abandoned attempt. This is the stated cost of counting only messages that wait as something to send.

## Version 2 (`mdp2`) PQ-hybrid introduction

Version 2 introductions are the default (`allow_legacy_v1_introductions = false`); legacy v1 introduction Offers are ignored unless explicitly opted in.

### Wire format

Because v2 payloads carry an ML-KEM-1024 encapsulation key or ciphertext (`1,568` bytes), multi-message payloads are split across two fragments:

- **OfferFirst (`0x10`, 9 B):** `id (8) || 0x02 (1)`.
- **Fragmented message (`0x10` OfferSecond, `0x11` CommitPub, `0x12` Up, `0x13` Down):**
  `id (8) || 0x02 (1) || part (1: 0x00 or 0x01) || total_len_be (2) || chunk`.
  - Body sizes: `1,605..=1,669` B for `Up`/`Down` (`payload_A_pub` or `payload_B`), `1,669..=1,733` B for `CommitPub`/`OfferSecond` (`payload_A_pub || commit_A`).
  - Header overhead is `12` B (`HEADER_V2_FRAG = 12`). Fragments are strictly distinguished from v1 payloads by total content length exceeding `MAX_PAYLOAD` (`100` B).
- **Reveal (`0x12` RevealUp, `0x13` RevealDown, 42 B):** `id (8) || 0x02 (1) || 0x02 (1) || r_A (32)` (`PART_REVEAL_V2 = 0x02`, `CONTENT_V2_REVEAL = 42`).

### Blinding-nonce commitment and derivation

- First endpoint `A` draws a 32-byte blinding nonce `r_A` and commits to:
  `commit_A = H2(payload_A_pub || r_A)` (64 bytes, BLAKE2b-512).
- `A` sends `CommitPub` (`payload_A_pub || commit_A`) up to `C` (note: `payload_A_pub` uses `ROLE_OFFER = 0x00`, ML-KEM `dk_A` is persisted strictly as a 64-byte `Seed` while waiting).
- After `B` receives `OfferSecond` and returns `payload_B` (encapsulating to `ek_A`), `C` forwards `payload_B` down to `A`. `A` derives, seals `RevealUp(r_A)`, withholds the code until sealed, then reveals `r_A`.
- `B` checks `H2(payload_A_pub || r_A) == commit_A` in constant time before deriving.
- Derivation uses `K = DH(e_own, E_peer) || ss_kem`, transcript with `f` byte (`0x00` if `lo` is first, `0x01` if `hi` is first), `Extract2`/`KDF2` (BLAKE2b-512), `"mdp2 pair secret"`, `"mdp2 seal chain"`, and `"mdp2 intro code"` (8 B big-endian mod `1_000_000`).

Independent test vector: `tests/vectors/introduction-v2.json`.

### Labels defined for v2

| Label | Use |
| --- | --- |
| `mdp2 intro code` | Six-digit v2 introduction verification code (8 bytes mod `1,000,000`) |
