# MDP spec 05: Rendezvous, relay and holding

Status: **draft 4, MDP v2 (`mdp2`) 16-byte rendezvous tag label and 840-byte handshake relay fit noted** · 2026-12-22

Two paired endpoints that cannot reach each other directly use a third endpoint that is paired with both. This file defines the three things that third endpoint does for them: it tells each where it last saw the other (rendezvous), it forwards their packets live when no direct path opens (relay), and it stores their sealed datagrams while one of them is away (holding).

The third endpoint is an ordinary endpoint. It is never required, it holds no secret of the pair it serves, and everything it is asked travels inside the session datagrams of its own two pairs. To the pair it serves it is a bearer with no addresses: it moves a packet and says nothing about where the packet came from.

Uses spec 00 for notation, spec 01 for the pair record and capability flags, spec 02 for sessions, the handshake, the start gate and the run rule, spec 03 for packets, plaintext types and the meaning of "opens", and spec 04 for addresses, candidates, the send limit and validation.

## Requirements this file must meet

| From the thesis | Consequence here |
| --- | --- |
| Rule 1, zero servers | A holder is any peer whose flags and local policy allow it. No message names a holder, and nothing fails permanently because a holder is missing. |
| Rule 2, known peers only | Every message is a session datagram of an existing pair. A holder consults its table of rendezvous tags only after a packet from one of its own peers has opened. A stranger's packet is handled by spec 03 alone. |
| Rule 3, pairwise identity | The rendezvous tag is derived from one pair secret and names that pair only. What it links is stated under "What a holder learns and can do". |
| Rule 4, nothing recognizable | No cleartext is added. Tags, addresses and carried packets are plaintext inside the AEAD of ordinary session datagrams. Sizes and timing are not hidden here. |
| Rule 5, bearer independence | A carried packet is a spec 03 packet, unchanged. The pair it belongs to treats the holder as a bearer without addresses. |
| Rule 6, datagram first | A sealed datagram can be left with a holder and opened later. A session is needed only between an endpoint and the holder, never between the two ends. |
| Rule 7, islands are normal | Every refusal and every limit is silence. A pair with no holder keeps working as spec 04 leaves it. |
| Rule 8, no clocks | The tag is static. Every lifetime is a local timer. Each end sends when a message arrives, not at a time. |
| "A tag derived from the pair secret names a peer to third parties ... knowing the tag is the authorization to ask" | A 16-byte tag. A holder names an address, forwards and delivers under a tag only for a peer that has registered it. A Deposit carries its tag and needs no registration. |
| "A mutual peer holding the tag tells each side where it last saw the other, and both send at once" | Seek and Meet. The address is the one the holder itself validated for that peer. Each end sends when its Meet opens. |
| "A peer adopts the new address only after a fresh challenge and response on that path" | An address from a holder is only a candidate. It becomes current by spec 04's validation and in no other way. |
| "Hints are first-hand only, probes are small and bounded, failure is silent" | A holder reports only an address it validated itself. An endpoint sends at most 3 small packets to a never-heard address for each Meet it accepts, and it accepts Meets from one holder, and for one pair, at waits that double while nothing comes of them. |
| "When no direct path opens, a mutual peer forwards the ciphertext" | Forward and Deliver, used only while the pair has no current address. |
| "When the recipient is absent, a mutual peer holds the datagram until it appears" | Deposit, with quotas and a lifetime. |
| "The carrier cannot read it, and any change to it is detected" | A holder handles spec 03 packets of a pair whose keys it does not have. Nothing here encrypts with a key derived from `PS`. |
| "It drops out once they connect" | An endpoint forwards nothing through a holder for a pair that has a current address. The two exceptions are stated under "What an endpoint sends through a holder". |
| Capability flags: will relay, will hold | An endpoint asks only peers whose flags say so. The flags promise nothing; the holder's local policy decides. |
| A seized device exposes local history; keep it minimal, optional and encrypted at rest | Registrations are memory only. Storing held datagrams across a restart is optional and encrypted. |
| Owner decision, answering the thesis's open question on multi-hop carry: one hop | A message of this file is sent only on a direct path and is ignored if it arrived through a holder. |

Several thesis sentences are met only in part. "How this file meets the thesis, and where it does not" lists each.

## Terms

- A **holder** is a peer that an endpoint asks for any service of this file. In examples it is `C`.
- The two ends of the pair being served are `A` and `B`. Each is the other's **counterpart** at the holder.
- `T` is the pair's rendezvous tag.
- The **run** toward a peer is spec 02's count for the current session with that peer: datagrams sent in it in a row with none opened in it. Every datagram counts, whatever it carries.

## Rendezvous tag

```
T = KDF(PS, "mdp1 rendezvous tag", "", 16)
```

Both ends compute the same `T`. It locates; it encrypts nothing and authenticates nothing (spec 01, "Pair record").

**Static.** `T` does not change for the life of the pair, and is the same at every holder. A changing tag is not possible under the rules:

- Two ends can agree on a changing value only from a clock, which rule 8 forbids, or from counters, and the counters of a pair that has lost contact are exactly the ones that have drifted.
- Rotation would hide nothing from a holder. The holder sees which of its peers registers each value, so it links the old tag to the new one through the peer.
- A tag that differed per holder would need a name for the holder that both ends know, and no such name exists (rule 3).

The cost of a static tag is stated under "What a holder learns and can do".

**Sixteen bytes.** Only a holder's own peers can present a tag at all. A peer that guesses values registers its guesses; a guess is useful only if it equals a tag another peer registers there. With `N` tags registered at a holder, `q` guesses include a registered tag with probability at most `q × N / 2^128`. With `N = 2^20` and `q = 2^64` that is `2^-44`. The length is chosen so that this does not depend on any rate limit. The figure bounds guessing only. It says nothing about a tag that was disclosed: see "A party that knows a tag".

`T` is never a wire tag and never appears outside the AEAD of a session datagram. An end need not persist it: it is derived from the pair record. A holder keeps the tags registered with it in memory, and a held item it persists contains its tag.

## Constants

| Name | Value | Reason |
| --- | --- | --- |
| Tag length | 16 bytes | Above. |
| `REG_MAX` | 64 distinct tags per peer at one holder | The largest power of two whose whole set fits one datagram (64 × 16 = 1024 of 1169 content bytes), so a set is replaced by one message and never left half replaced. |
| `REG_LIFE` | 120 seconds | A registration says "this peer was at this address a moment ago". Two minutes bounds how long a holder goes on naming, and forwarding to, an endpoint that has gone silent, and lets an endpoint that refreshes every 30 seconds lose two refreshes in a row. |
| Refresh | at most `REG_LIFE / 4` = 30 seconds apart (SHOULD) | See `REG_LIFE`. Whether that keeps a NAT mapping open depends on the NAT; an endpoint behind one that forgets sooner refreshes more often at its own cost. |
| `MEET_WAIT` | 30 seconds, per tag, at the holder | Longer than a validation attempt with all its resends (7 seconds, spec 04), so two rendezvous of one pair do not overlap. |
| Seeks | at most 3 per pair and holder in any `MEET_WAIT` | The number of sends spec 04 gives a challenge. |
| `MEET_FIRST` | 15 seconds, per pair and per holder, at an endpoint; doubles | Half of `MEET_WAIT`, so that the second Meet of a rendezvous an honest holder repeats 30 seconds later is not refused because of delay. |
| Rendezvous probe | 3 packets per accepted Meet | The number spec 04 uses for a cold probe: the probe survives two lost packets. |
| Relay run limit | `W / 2` = 32 | Half of the run that makes spec 02 discard a session, so the Meets and Delivers of this file can never by themselves end the holder's session with their recipient. |
| Usable run limit | `W / 4` = 16 | Twice the `W / 8` at which a live holder acknowledges (spec 03), so a holder that answers is unusable for no more than about one round trip when one acknowledgement is lost, and one that has gone is left after 16 sends. |
| Inner limit | 1153 bytes | Arithmetic under "Sizes". |
| `HOLD_TAG` | 64 packets per tag and depositor | `W`: the most data datagrams a sender can have sealed and unacknowledged (spec 03's data limit `n < a + W`). It matches the data window; it is not a proof that every held packet still opens, nor that a larger backlog would be useless. |
| `HOLD_PEER` | 256 packets per depositing peer | Four full buckets. A judgment; it bounds one peer's use of a holder to 256 × 1153 = 295,168 bytes. |
| `HOLD_TOTAL` | 4096 packets by default; local | Sixteen peers at their full quota, 4096 × 1153 = 4,722,688 bytes. A judgment; a holder MAY set any finite value. |
| `HOLD_LIFE` | 7 days | The time limit spec 07 uses for an exchange between endpoints that are online only now and then. A judgment. |

`W` is 64 (spec 03).

**Time.** Every time in this file is elapsed time on the party's own monotonic timer, which keeps counting while the device is suspended. A party that cannot count suspended time treats, when it resumes, every registration it holds and every Register it sent as older than `REG_LIFE`, forgets its relay holders, and lets its meet waits run only on time it did count. What it does with held items is stated under "Holding".

## Messages

This file defines six plaintext types (spec 03). Spec 04 uses `0x04` and `0x05`, and spec 07 starts at `0x10`.

| Type | Name | Direction | Content | `length` |
| --- | --- | --- | --- | --- |
| `0x06` | **Register** | endpoint to holder | `k` tags of 16 bytes, `0 ≤ k ≤ 64` | `16 × k` |
| `0x07` | **Seek** | endpoint to holder | `tag (16)` | 16 |
| `0x08` | **Meet** | holder to endpoint | `tag (16) \|\| entry`, one address entry of spec 04 | 24 (IPv4) or 36 (IPv6) |
| `0x09` | **Forward** | endpoint to holder | `tag (16) \|\| inner` | 47 to 1169 |
| `0x0A` | **Deposit** | endpoint to holder | `tag (16) \|\| inner` | 47 to 1169 |
| `0x0B` | **Deliver** | holder to endpoint | `inner` | 31 to 1153 |

`inner` is one whole packet of the pair being served: a spec 03 packet of 31 to 1153 bytes, carried byte for byte.

A message whose `length` is not one listed, a Register whose `length` is not a multiple of 16, and a Meet whose content is not a tag followed by exactly one whole entry (`kind`, `alen` and `alen` bytes, nothing after) is of invalid form and is ignored. These rules are applied here, after spec 03's own handling: a wrong length does not make the datagram malformed in spec 03's sense, and debt is counted as spec 03 specifies. A message of valid form is not thereby served: every service below has its own conditions.

Unpadded, a Register is a packet of `31 + 16 × k` bytes (47 for one tag, 1055 for 64), a Seek is 47, a Meet is 55 or 67, a Forward or Deposit is `inner + 47` (78 to 1200), and a Deliver is `inner + 31` (62 to 1184). Spec 06 pads each of these but the Deliver to at least 139 bytes. Every byte count in this file is an unpadded MDP packet size unless it says otherwise, except in the traces and the checks, which give sizes as padded under spec 06; none is a limit on what a bearer adds around a packet.

### Session datagrams only, on a direct path only

All six types are sent in session datagrams. An endpoint MUST NOT seal one, and one that arrives in a sealed datagram is ignored. Three reasons:

- **A holder spends no sealed counter for anyone.** Sealed counters are finite and credit is `W` (spec 03). If a holder sealed what it forwards, one of its peers could use up the holder's credit toward another. Session counters cost nothing that lasts.
- **A registration is about now.** It records where a peer is, and a sealed datagram can arrive tomorrow or from a file.
- **One hop.** A sealed message of this file could itself be left with another holder.

An endpoint sends a message of this file only in its current session with the receiving peer, only to that peer's current address (spec 04), and never as the `inner` of a Forward or Deposit. A message of this file that opens in a packet with no source address, or an unusable one, is ignored. So a message of this file never travels through a holder, and an endpoint that reaches a peer only through a holder cannot use that peer as a holder. A new session with a holder is not by itself enough: nothing of this file is sent to it until its address is current too.

No message of this file is ever answered with an error. Every refusal, every limit and every failed test below is silence, and the sender cannot tell them apart.

"Nothing is sent" in this file means that this file causes no packet. What specs 02 to 04 do with any datagram that opens (acknowledgements, session bookkeeping, address processing of the outer packet) is unchanged: eight ignored messages of this file in the current session still draw the session acknowledgement spec 03 requires.

## Who is asked

An endpoint chooses holders among its own peers, per pair, by local policy. The protocol does not tell an endpoint which of its peers are paired with its counterpart, and it cannot (rule 3). Two ends meet at a holder only if both chose it. An application that knows a mutual peer, such as the introducer of spec 07, can say so.

`caps_peer` (spec 01) limits what an endpoint may ask:

| The peer's flags | May be sent to it |
| --- | --- |
| Bit 1 (will relay) or bit 2 (will hold) | Register, Seek |
| Bit 1 (will relay) | Forward |
| Bit 2 (will hold) | Deposit |

An endpoint MUST NOT send a Register, Seek, Forward or Deposit to a peer whose flags do not allow it. The table restricts requests to a holder. It does not restrict a holder's Meet or Deliver to the peer it serves, whatever that peer's own flags. The flags were read at pairing and promise nothing: a holder serves or does not by its own policy at that moment, every service below is subject to that policy, and silence is its only refusal. Bit 0 (accepts inbound) is not used here.

Registration needs no further permission: an endpoint may register a pair's tag with any peer whose flags allow it. Registering every pair's tag with every such peer is conformant; it tells each of them how many tags the endpoint registers and gives each of them every tag, with what that allows ("A party that knows a tag"). An endpoint SHOULD register a pair's tag with no more holders than it needs for that pair.

An endpoint does not register a pair's tag with that pair's own peer.

A holder is **usable for a tag** at an endpoint when all of these hold: the endpoint has a current session with it and a current address for it; the endpoint's latest Register to it named the tag and was sent less than `REG_LIFE` ago; and the endpoint's run toward it is below `W / 4`. This is the endpoint's own belief. It never means that the holder received the Register, kept it, or gave the endpoint a place.

A holder MUST NOT give a tag, an address or a carried packet it received under this file to anyone except as this file directs: an address in a Meet to the counterpart, a packet in a Deliver to the counterpart. It MUST NOT register a tag it was given with any peer, or use it for anything but the lookups below.

## Registration

### What an endpoint sends

A Register carries the whole set of tags the endpoint wants that holder to know, and replaces whatever set the holder had from it. A Register with no tags withdraws them all. There is no other way to withdraw. An endpoint sends an empty Register only to withdraw a set it sent, never periodically.

An endpoint sends a Register with at least one tag to a holder:

- when its session with the holder and the holder's address are both current, including the moment the second of the two becomes so;
- when the set for that holder changes;
- after a local change (spec 04), as soon as it can send;
- otherwise at intervals of its own choosing, which SHOULD be no longer than 30 seconds while it wants to stay registered.

A Register with at least one tag that is due counts as something to send for spec 02, so an endpoint whose session with a holder has ended starts a handshake with it under the ordinary rules, on a direct path. This file adds no other keepalive.

A suspended endpoint does not refresh and is not expected to; its places end, and it registers again when it resumes.

Staying registered is what lets an idle endpoint behind NAT be found: each refresh keeps its mapping toward the holder open. The cost is one small packet per holder per refresh, a new session with each holder about once an hour, and a holder that knows continuously that the endpoint is there. A handshake one side starts costs two sealed counters between the two; one that both start at once, with the hi side yielding, costs three. Sending the same bytes again uses no counter.

### What a holder keeps

Per peer `X`, in memory only:

- the set of tags `X` holds a place for, at most `REG_MAX` distinct tags;
- `reg_addr`, the source address of the latest accepted Register from `X`;
- the time of that Register, on the holder's own timer;
- the session counter of the latest Register accepted in the holder's current session with `X`.

Per tag: the peers that hold a place for it, at most two, and the time the holder last sent Meets for it. The record of a tag is erased when its last place ends, and its time of last Meets with it.

The limit is 64 distinct places per peer. This file states no size in bytes for a registration.

**Accepting a Register.** A Register from `X` is accepted only if it is of valid form, opens in a packet with a usable source address, and opens in the holder's current session with `X` at a session counter above that of every Register already accepted in that session. Any other is ignored. So a Register that arrives late, out of order, or in a session that is no longer current restores nothing. This includes the Registers an endpoint sends on its former session while it still holds as pending a session the holder began: if the holder's first datagrams in that session are lost and it sends nothing more, the endpoint's places end after `REG_LIFE`, and it is registered again only once a datagram of the new session opens at it or its pending response ends (spec 02).

**A tag has two places.** When a Register from `X` is accepted, the holder:

1. ends `X`'s place for every tag not in the new list;
2. for each tag in the list, in order: keeps `X`'s place if it has one; gives `X` a place if fewer than two peers hold one for that tag; otherwise skips the tag;
3. sets `reg_addr`, restarts the timer and records the counter.

A tag listed twice counts once. A skipped tag is tried again at every later Register that lists it. `X` is not told that a tag was skipped.

All of `X`'s places end when `REG_LIFE` passes with no Register accepted from `X`, when the holder restarts, or when the holder deletes its pair record for `X`. They do not end because the session with `X` is replaced. Registrations are never written to persistent storage.

**Present.** `X` is present for a tag when all of these hold at the holder: `X` holds a place for the tag; the holder has a current session with `X`; the holder has a current address for `X`; that address equals `reg_addr`.

`X` **appears** for a tag at each moment it is present for the tag and either a Register naming the tag has just been accepted, or `reg_addr` has just become `X`'s current address by spec 04's validation. Every accepted refresh from a present peer is therefore an appearance.

So everything a holder does toward `X` under this file goes to an address the holder validated itself by challenge and response, from which a Register opened less than two minutes ago.

**After the endpoint restarts.** For up to `REG_LIFE` after an endpoint restarts, a holder may still count it present: a Forward for it becomes a Deliver in a session it no longer holds, which it drops at the table lookup, and a Seek draws a Meet that names its former address. Its first Register that the holder accepts after the restart ends this.

## Rendezvous

### Seek

An endpoint MAY send a Seek for a pair to a holder usable for its tag when it has something to send to the pair's peer (spec 02) and no working direct exchange with that peer: no current address for the pair, or no current session, or a current session in which what it sends to the current address is going unanswered. It SHOULD NOT send one while datagrams of the pair's current session are opening from the pair's current address. A Seek or a Meet that opens, and a Register that is due, are not something to send to the pair's peer for this purpose: none of them causes a Seek.

It sends at most 3 Seeks for that pair to that holder in any `MEET_WAIT`: the second no sooner than 1 second after the first, the third no sooner than 2 seconds after the second, and none after a Meet for the pair from that holder has been accepted, or refused only by a meet wait, in that time.

Nothing is awaited, and the absence of a Meet tells the seeker nothing about presence or service: the Seek or the Meet may have been lost, the counterpart may not be present there, or the holder would not or could not act.

### What the holder does

When a Seek for tag `T` from `X` is of valid form and opens in a session datagram from a usable source address, the holder sends Meets only if all of these hold:

1. `X` is present for `T`;
2. exactly one other peer `Y` holds a place for `T`, and `Y` is present for `T`;
3. at least `MEET_WAIT` has passed on the holder's timer since it last sent Meets for `T`, or it has no time of last Meets for `T`;
4. the holder's run toward `X` and its run toward `Y` are both below `W / 2`;
5. its local policy allows it.

It then sends `Meet(T, current address of Y)` to `X` and `Meet(T, current address of X)` to `Y`, each in its current session with the receiver and to the receiver's current address, one directly after the other with no wait between. It sends both or neither. One 47-byte Seek therefore draws two packets, 110 bytes in all for IPv4 addresses and 134 for IPv6, one of them to a peer that did not ask.

The address in a Meet is always the named peer's current address at the holder, and equals its `reg_addr`. A holder MUST NOT put any other address in a Meet: not a hint, not a candidate that is not current, not an address from a path response's `observed` field, not an address it was told in any message. That is what "first-hand" means here: the holder saw that peer's packets open from the address and had its own challenge answered from it (spec 04).

A holder sends a Meet for no other reason. It sends none when a registration arrives, changes or lapses.

The 30 seconds between Meets for a tag hold while the tag stays registered. When its last place ends the time is forgotten with the record.

### What an endpoint does with a Meet

An endpoint **accepts** a Meet only if all of these hold.

1. It opened in a session datagram, in a packet with a usable source address, from a holder that is usable for the tag (so the endpoint itself registered that tag there within `REG_LIFE`).
2. The tag is the rendezvous tag of one of the endpoint's pair records. That pair is the one the Meet is for.
3. The entry is of a kind the endpoint knows with the right `alen`, is not unusable (spec 04), and is not a loopback address or an IPv4 address in 0.0.0.0/8.
4. The **meet waits** allow it, both the pair's and the holder's: for each, no Meet has been accepted under it since the endpoint started, or at least that wait has passed since the last one accepted under it.

A Meet that fails condition 1, 2 or 3 is ignored and changes nothing. A Meet that meets conditions 1 to 3 and is refused only by condition 4 changes nothing except this, and stops further Seeks as "Seek" says: if the pair has no relay holder that is usable now and the holder's flags have bit 1, that holder becomes the pair's relay holder (see "Relay").

**The two meet waits.** Both are kept in memory.

- The **pair's wait** counts the Meets accepted for that pair, from all holders together. It stops a change of holder from getting round the wait.
- The **holder's wait** counts the Meets accepted from that holder, for all of the endpoint's pairs together. It stops a change of tag from getting round the wait.

Each starts at `MEET_FIRST` and doubles each time a Meet is accepted under it, except the first since the endpoint started. Neither has a ceiling.

- The pair's wait returns to `MEET_FIRST` when a validation attempt of the pair succeeds toward a target that was not the pair's current address when the attempt started.
- The holder's wait returns to `MEET_FIRST` when the address named in the Meet most recently accepted from that holder becomes the current address of the pair that Meet was for.

So with no such return, the n-th Meet accepted under one wait in one run of the endpoint comes no sooner than `15 × (2^(n-1) - 1)` seconds after the first: 0, 15, 45, 105, 225 seconds and so on. In `t` seconds that is at most `1 + floor(log2(t / 15 + 1))` Meets: 8 in an hour (the 8th at 1,905 seconds, the 9th not before 3,825), 13 in a day (the 13th at 15 × 4,095 = 61,425 seconds, the 14th not before 15 × 8,191 = 122,865), 22 in a year (the 22nd at 15 × 2,097,151 = 31,457,265 of 31,536,000 seconds).

**What the waits cost.** Two pairs of one endpoint that rendezvous at the same holder are served one after the other: the second pair's Meet is refused by the holder's wait, and that pair takes the holder as its relay holder if it relays. A pair whose rendezvous keeps failing, for example because one end sits behind a NAT that gives a port per destination, is tried more and more rarely for as long as the endpoint runs: after 13 accepted Meets the wait is 15 × 2^12 = 61,440 seconds, about 17 hours, and after 20 it is 15 × 2^19 seconds, 91 days. Only a successful validation or a restart of the endpoint shortens it. Until then the pair has the relay, where a holder offers it, and holding. The holder's wait grows with the same Meets and returns only when the address named in that holder's latest accepted Meet becomes current, so while such a pair keeps being met at a holder, every other pair of the endpoint is refused rendezvous at that holder too, and has only that holder's relay, holding, and other holders. A counterpart that seeks and never lets a validation succeed can cause this on purpose. The two ends' waits are independent: a Meet accepted by one end and refused by the other is a probe wasted and a wait doubled.

On accepting a Meet that names address `X` for a pair, the endpoint:

1. Makes `X` the pair's **rendezvous candidate** (below).
2. If the holder's flags have bit 1, makes that holder the pair's relay holder (see "Relay").
3. If a validation attempt of the pair is in progress, does nothing more on account of this Meet, now or when the attempt ends: neither step 4 nor step 5 is carried out or deferred. The attempt keeps its target, its nonce, its schedule and its allowance. A Meet never ends or replaces a validation.
4. Otherwise, if the pair has a current session: starts a validation attempt (spec 04) whose target is `X`, if the send limit allows its first challenge. Its challenges go at spec 04's times, 0, 1 and 3 seconds.
5. Otherwise, the pair having no current session: treats the Meet as something to send for spec 02. If an initiation is pending, its message 1 is sent to `X` now, if the send limit allows. If none is pending and spec 02 allows one to start (no unfinished handshake, the start gate allows, and a counter is available), the endpoint starts one, and its message 1 is sent to `X` and wherever else spec 04 and "Relay" send it. If neither, nothing is sent to `X` on account of this Meet.

The destination and the size of a packet are settled before it is made. A Meet never bypasses the start gate, never causes a second initiation while one is unfinished, and never causes a new sealed counter to be used except by an initiation spec 02 would allow anyway. When both ends start at once, spec 02's rule for that case decides: the lo side's initiation stands and the hi side answers it.

### The rendezvous candidate and the rendezvous probe

A pair has at most one rendezvous candidate. It is an entry of the pair's candidate list (spec 04, "Candidates": the third way an address enters).

- If `X` is not in the list, an entry is created for it with `rx` and `tx` at zero and its cold probes spent. If the list is full, spec 04's removal rule makes room first; if that rule can remove nothing, `X` is not added and nothing is sent to it.
- If `X` is already in the list, no entry is added. That entry is now the rendezvous candidate and keeps its `rx` and `tx`; its cold probes are counted as spent until it next stops being current (spec 04).
- An entry that this file created, that has stopped being the rendezvous candidate, and from which no packet has opened is removed: at once if it is not the target of a validation attempt, and otherwise when that attempt ends. An entry this file did not create, such as a hint a Meet named, is never removed on this account. Removal gives nothing back: an address named again later gets a new entry with no cold probe.
- In spec 04's removal rule, a never-heard entry that this file created counts as loaded after every hint. It is the first never-heard entry removed.
- The rendezvous candidate is never persisted on that account. When it becomes current it stops being the rendezvous candidate; from then on spec 04 alone governs it, as the last address and, once it stops being current, with the cold probes spec 04 gives such an address. The same holds for an address that was already current when a Meet named it: when an address stops being current, any rendezvous designation and rendezvous allowance for it ends, including one kept for the target of an attempt. That ends no validation attempt, and spec 04's ordinary accounting then applies.

The **rendezvous probe** is a third allowance beside the two of spec 04's send limit. An endpoint may send a packet to a candidate that is not current under it only if:

- the candidate is the pair's rendezvous candidate, or was when the validation attempt now targeting it started, and no packet has opened from it since its entry was created or last stopped being current (`rx` is zero);
- the packet is a handshake message 1 or a path challenge;
- fewer than 3 packets have been sent to it under this allowance since the latest Meet that named it was accepted.

These sends are not counted in `tx`. As soon as a packet opens from the address, the rendezvous probe ends for it and three times received governs every send to it, exactly as for a cold probe. A rendezvous candidate from which a packet has opened gets nothing under this allowance: an address with `rx` 79 and `tx` 237 is sent nothing more, whatever Meet names it. Resends of a message 1 under this allowance keep spec 04's waits: at least 1 second before the first, then at least twice the one before.

So one accepted Meet draws at most 3 packets toward the address it names when nothing has opened from that address, and nothing beyond three times received when something has: 3 × 79 = 237 bytes of unpadded message 1, or 3 × 39 = 117 bytes of challenge. A hint that a Meet names gets these 3 in place of the cold probes it has left; cold probes already sent to it stay sent. The allowance is counted in packets, as the cold probe is: spec 06 makes a message 1 and a path challenge 139 bytes each, so 3 are 417. Each later accepted Meet that names a never-heard address gives it 3 more; the two meet waits are the only bound on how often.

**A second start.** Besides step 4 above, a validation attempt toward the rendezvous candidate starts when a session of the pair becomes current while the pair has no current address, no attempt is in progress once spec 04's rule 1 has been evaluated, no packet has opened from the rendezvous candidate, and it has rendezvous probes left. This is what lets two ends that completed a handshake through a holder try the direct path with packets that cost no sealed counter.

A challenge that falls due when no allowance covers it is not sent and counts as one of the three, as spec 04 says.

### What rendezvous does and does not achieve

Each end acts when its own Meet opens, not at a shared instant. Each end's first packet opens its own NAT toward the other. Whichever packet arrives second finds the way open; the resends cover a first packet that arrived too early or was lost. From the first packet that opens, spec 04 runs unchanged: the address has been heard from, three times received applies, a handshake completes or a challenge is answered, and each end makes the other's address current only when a response to its own challenge opens from it.

It fails, silently, when:

- either NAT gives the endpoint a different public port toward each destination, and the other end's NAT or firewall admits packets only from an address and port the endpoint has sent to. The holder then reports a port the counterpart cannot use. If a packet does get through from an address nobody named, spec 04 handles it as any packet from a new address; this file adds nothing for that case;
- the two ends are behind the same NAT and it does not route between its own public ports. Their pairing hints may still work;
- an end has no session, no pending initiation and may not start one. It sends nothing, so its NAT stays closed to the other end;
- an end has a validation attempt in progress when its Meet opens. It notes the candidate and sends nothing to it;
- one end's meet wait refuses the Meet. That end does not probe, but takes the holder as its relay holder if it has none usable and the holder relays;
- one of the two Meets is lost. The other end probes alone.

Direct success needs the packets to arrive, and so does every fallback. Where the holder relays, relay can carry the handshake when the message 1 that needs an answer opens first through a usable relay holder and its reply and a datagram of the new session arrive in time. A message 1 that opens first from an address can leave even an available relay unused for that initiation ("What an endpoint sends through a holder"). A holder that only holds gives no live path: the pair has held datagrams and nothing else until a rendezvous succeeds.

## Relay

### Sizes

A session datagram's packet is its content plus 31 bytes: 8 of wire tag, 7 of `type`, `ack` and `length`, 16 of AEAD tag. So content is at most 1200 − 31 = 1169 bytes (spec 03). A Forward's content is the 16-byte tag and the inner packet, so:

- an inner packet is at most 1169 − 16 = **1153 bytes**;
- the content and padding of an inner datagram are together at most 1153 − 31 = **1122 bytes**, against 1169 on a direct path.

There is no fragmentation. A packet of more than 1153 bytes is not sent through a holder; if nothing else will take it, it is not made (spec 04, "A packet that cannot be sent"). An application that wants its datagrams able to travel through a mutual peer keeps their content to 1122 bytes, and nothing tells it at sealing time which way a datagram will go.

Padding of an inner packet (spec 03) is chosen before it is sealed, for the routes it is meant for, and stays within 1153. A packet that is stored or pending is never trimmed and never sealed again: a message 1 sealed at more than 1153 bytes has no route through a holder for as long as its initiation lasts.

A Deliver has no tag: the inner packet's own wire tag tells the receiver which pair it belongs to. A holder sends a Deliver with no padding of its own. Its packet is `inner + 31` bytes, at most 1184, and at least 16 bytes smaller than the Forward or Deposit that brought the same inner packet.

### What the holder does

When a Forward for tag `T` from `X` is of valid form and opens in a session datagram from a usable source address, the holder sends one Deliver only if all of these hold:

1. `X` holds a place for `T`;
2. exactly one other peer `Y` holds a place for `T`, and `Y` is present for `T`;
3. the holder's local policy allows it;
4. the holder's run toward `Y` is below `W / 2`.

The Deliver carries the inner bytes unchanged, in the holder's current session with `Y`, to `Y`'s current address. Otherwise the Forward is dropped. Nothing is kept either way, and nothing is sent to `X`.

A holder does not inspect, open or alter an inner packet. It checks the envelope only: the rules on what may be forwarded or deposited bind the endpoint that sends it, and a holder cannot tell a sealed datagram from a session datagram or a handshake message. It cannot read an inner packet of a pair whose keys it does not have. It sends at most one Deliver per Forward.

**What forwarding can cost the holder, and the recipient.**

- Sealed counters: none, toward anyone.
- Bandwidth: one packet out per packet in, at least 16 bytes smaller.
- The holder's session with `Y`: every Meet and every Deliver is tested against the run toward its recipient, which counts everything the holder sends `Y`. Meets and Delivers alone therefore bring that run to 32 and never to 64, and no peer can make the holder discard its session with another by what this file sends. The holder's other traffic to `Y` can still end that session under spec 02.
- Toward a `Y` that has gone silent: at most 32 Delivers, 32 × 1184 = 37,888 bytes, and then nothing until a datagram from `Y` opens in that session.
- Toward a `Y` that is there, this file sets no bound of rate or volume. `Y` acknowledges every eighth datagram (spec 03, session debt), which restarts the run, so the holder sends one packet for each packet the other place-holder sends it, at that sender's rate, until the holder's own policy or `Y`'s Register stops it. `Y` pays one AEAD operation for each outer packet and one acknowledgement per eight.
- `Y` receives packets only at an address the holder validated, and only while its own Register is less than `REG_LIFE` old. `Y` stops it by sending a Register that omits the tag: once that Register is accepted the holder releases nothing more for the tag to `Y`. Packets already released are not recalled.

A holder MAY apply any lower limit of rate or volume, per tag, per peer or in total. This file sets no minimum service.

### What an endpoint sends through a holder

The **relay holder** of a pair is a holder with bit 1 in its flags that is usable for the pair's tag. A pair has at most one. It is set by the most recent of these events, in the order the endpoint processed the packets that caused them:

- a Meet for the pair from that holder is accepted;
- a Meet for the pair from that holder is refused only by a meet wait while the pair has no relay holder usable now;
- a session datagram or a handshake message of the pair opens after arriving through that holder ("Receiving through a holder").

A holder that is not usable for the tag, or has no bit 1, never qualifies. A sealed datagram that is not a handshake message sets nothing: it may have waited for days and says nothing about where the counterpart is now.

The relay holder is memory only. It is forgotten when spec 02's run rule discards the pair's current session, when a pending initiation of the pair that started with no current session ends by its timeout, and when the endpoint restarts. It is tested for "usable for the tag" at every send.

While a pair has **no current address**, its packets go through holders as follows.

| Packet of the pair | Through a holder |
| --- | --- |
| Handshake message 1 | Forward to the relay holder: when it is sealed, when the pair gains a relay holder while its initiation is pending, and at spec 04's resend waits until the initiation ends. |
| Session datagram carrying application data or a bare acknowledgement | Forward to the relay holder. |
| Path challenge, path response | Never. They test a path, and a holder is not a path with an address. |
| Sealed datagram that is not a handshake message | Deposit with each holder usable for the tag whose flags have bit 2 (see "Holding"). If there is none, Forward to the relay holder. |

Where this table names a holder that will take the packet, the packet goes there and not to a candidate, except that a handshake message 1 also goes where spec 04 sends it. Rule 3 of spec 04 still starts its attempt; the offered datagram that rule 3 does not send on an addressed bearer is forwarded. A bare acknowledgement goes to a candidate, as spec 04 says, only when no holder will take it under this table.

One rule applies whatever the pair's current address:

| Packet of the pair | Through a holder |
| --- | --- |
| Handshake message 2 | If the copy of its message 1 that opened arrived through a holder: Forward to that holder, if it is usable for the tag and its flags have bit 1, tested at each send; at most 8 resends, at spec 04's waits. Otherwise as spec 04 says. |

The first copy of a message 1 to open decides where its message 2 goes. A later copy is a consumed tag and changes nothing (spec 03). So when the same message 1 travels directly and through a holder, the reply follows whichever arrived first, and if that path does not work in the reply's direction the handshake fails, at every opening of the start gate at which the same copy wins.

While a pair **has a current address**, an endpoint MUST NOT send a Forward for it, except that message 2. This is how the holder drops out: neither end tells it anything, and it simply stops being handed packets. Its registrations stay, so that the pair can be found again when it next loses its path. The other thing a holder may be handed for a pair with a current address is the deposited copy of a sealed datagram ("Deposit").

With no relay holder, or one that is not usable now, nothing is forwarded, and the packet is not made unless another rule gives it a destination.

**What "usable" costs.** A holder stops being usable when 16 datagrams in a row have gone to it with none opened from it. A live holder acknowledges every eighth, so the run seldom passes 8; but an endpoint that hands one holder 16 or more Forwards or Deposits before any acknowledgement returns finds it unusable until one does, and what it would have sent there meanwhile is not made.

### Receiving through a holder

A Deliver is taken if it opens in a session datagram, in a packet with a usable source address, with a `length` of 31 to 1153. Its content is then handed to spec 03 as a received packet **with no source address**. The outer packet's source address is the holder's and counts, under spec 04, for the pair with the holder only.

For the pair the inner packet opens for, it follows that the packet adds no candidate, no `rx` and no recency, draws no path response, gives no validation success and starts no attempt under spec 04's rule 1 (spec 04, "Address"). If it makes a session current, "A second start" can apply: that is a start of this file, caused by the session becoming current and not by an address. Spec 03 handles it as any packet: an inner packet with an unknown wire tag costs a table lookup; one whose tag matches costs the AEAD operation, and if it opens, whatever its content costs by any route (a commit to storage for a sealed datagram, the responder steps for a message 1). An inner packet that carries a message of this file is ignored like any message of this file with no source address.

Any peer may send a Deliver; the endpoint does not check that it asked. A packet of a pair **arrived through a holder**, for the rules of this file, only if it was the content of a Deliver and the peer that sent the Deliver is usable for that pair's tag at that moment. A packet delivered by any other peer is still opened and acted on by spec 03. It sets no relay holder, gives nothing up, and is not a route for a reply.

**A message 1 with nowhere to send the reply.** A message 1 that opens with no source address is answered only if it arrived through a holder whose flags have bit 1. Otherwise its message 2 has no destination, on an addressed bearer or through a holder, and under spec 04 ("A packet that cannot be sent") is not made: the endpoint treats the message 1 as it treats one it cannot seal a reply to (spec 02, Responder step 4). There is no responder commit: `r` and any pending initiation are unchanged and no message 2 is sealed. What spec 03 did when the packet opened stands: the receipt, confirmation, the debt, the gate's transition if its `ack` took `a` above the marker, and any acknowledgement that is owed.

**Giving up the direct path.** When a well-formed handshake message 1 of a pair opens and it arrived through a holder, the pair's current address, if it has one, stops being current, as spec 04 describes under "What 'current' means" (`rx`, `tx` and `probes` return to zero). This happens whatever spec 02 then does with the message. The counterpart forwards a message 1 only while it has no current address for this endpoint. That describes the counterpart's state when it forwarded the message, not what either address reaches now: a message 1 delivered late gives up an address that may work.

No other packet that arrives through a holder has this effect: not a session datagram, not a message 2, not any other sealed datagram.

What this leaves open is stated here and not repaired. While two ends share a session, one end can hold a current address that no longer reaches the other while the other, holding none, sends through the holder. The relayed datagrams open in the session and restart the first end's run, so spec 02's run rule never ends that session, and everything the first end sends goes to the dead address. This lasts until the session ends at the other end, by its own run rule (64 datagrams sent with none opened, since nothing reaches it) or by the session's time limit of an hour, and a later message 1 of that end arrives through the holder. Only then is the address given up; the end of a session alone repairs nothing.

A holder can cause the address to be given up once for each genuine message 1 it was handed, by delivering it late. A packet that then opens directly from the counterpart can start a new attempt under spec 04's rule 1.

### A handshake through a holder

Messages 1 and 2 are sealed datagrams and are forwarded like any packet. With `A` and `B` holding no current address for each other and `C` the relay holder of both:

1. `A` seals message 1 once and sends the same bytes to its candidates as spec 04 allows, to the rendezvous candidate under the rendezvous probe, and to `C` in a Forward. One sealed counter.
2. `C` sends it to `B` in a Deliver. `B` processes it under spec 02. It has no source address, so spec 04 gives message 2 no address; `B` sends message 2 to `C` in a Forward, because that is where the message 1 that opened came from.
3. `A` completes. The session datagram spec 02 requires at once is a bare acknowledgement, forwarded through `C`. `B` promotes the session when it opens.
4. Each end, if it has a rendezvous candidate with probes left, starts an attempt toward it ("A second start"). If a response opens from the target, that address becomes current, and from then on that end forwards nothing through `C`.

**Believing a peer is reachable** (spec 04) is true, in addition to spec 04's own cases, when the pair has no current address and has a relay holder that is usable now and can take this message 1 (it is at most 1153 bytes). A holder that would take only a Deposit is no such reason. A rendezvous candidate with rendezvous probes left makes the belief true under spec 04's own definition, now that the rendezvous probe is part of the send limit. The belief waives nothing: the start gate, the limit of one unfinished handshake and the sealed credit of spec 03 apply as always.

A relay holder exists only after a Meet, or a relayed packet of the pair, has come from that holder. A holder that lies can make itself a pair's relay holder whenever the pair has none usable; what that costs the endpoint is the initiations the start gate allows, as for any peer that does not answer. By a Meet the endpoint accepts it can also take the relay from another holder ("Can do").

## Holding

### Deposit

Only sealed datagrams wait. A session datagram is useless once its session is gone, at most an hour later (spec 02).

An endpoint MUST NOT deposit a session datagram or a handshake message.

Application data offered for a pair that has no current session is sealed (spec 03) whether or not an initiation of the pair is pending or is started by the same offer, within its credit, and is then sent as the table under "What an endpoint sends through a holder" and spec 04 direct. A pending initiation does not stop a Deposit, and a Deposit starts no initiation.

- While the pair has no current address, the sealed datagram is deposited as that table says.
- While the pair has a current address and no current session, the endpoint SHOULD also deposit it. The direct copy and the deposited copy are the same bytes, use one sealed counter, and the second to arrive is dropped as a consumed tag (spec 03). The sender cannot know that the recipient has gone; it knows only that it has no session. This copy is the second exception to "an endpoint sends nothing through a holder for a pair that has a current address", and it shows each holder that receives it one more packet of the pair.

The same packet may be deposited with several holders. That uses no further counter.

**An owed acknowledgement.** When an endpoint owes a sealed acknowledgement (spec 03: a sealed debt of `W / 2` or more) and the pair has no current address, it seals a bare acknowledgement and deposits it with each holder usable for the tag whose flags have bit 2, before, and in addition to, any message 1 the debt would start. A message 1 sealed after it carries the `ack` current when it is sealed, which may be the same value. The debt is not left to a message 1, which may not be deposited and reaches a counterpart only if it is there. This costs one counter of the upper window, which spec 03 keeps for acknowledgements. With no such holder, the acknowledgement goes as the table says, or stays owed as spec 04 says.

### What the holder does

When a Deposit for tag `T` from `X` is of valid form and opens in a session datagram from a usable source address, the holder stores the inner packet only if all of these hold. `X` need not hold a place for `T`: a Deposit that overtakes its Register, or follows one that was lost, is stored all the same.

1. The holder's local policy allows holding.
2. The same bytes are not already held under `T` from `X`.
3. Either `X` already has `HOLD_TAG` packets held under `T`, in which case the oldest of those is erased and this one takes its place; or `X`'s packets held under all tags number fewer than `HOLD_PEER` and the holder's whole store fewer than `HOLD_TOTAL`.

Otherwise the Deposit is dropped and nothing is erased. Nothing is sent to `X` in any case.

A stored item is: the tag, which peer deposited it, the inner bytes, its place in the holder's order of arrival, and the time it has been held. The item does not record who it is for.

| Limit | Packets | Bytes of inner packet, at most |
| --- | --- | --- |
| Per tag and depositor | 64 | 64 × 1153 = 73,792 |
| Per depositing peer | 256 | 256 × 1153 = 295,168 |
| Whole store, default | 4096 | 4096 × 1153 = 4,722,688 |

At the first limit the depositor's own oldest packet makes room, so a depositor decides what its bucket holds, and a replacement is made even when the store is full, since it does not grow. At the other two the new packet is dropped: one peer's deposits never displace another's. A depositor is not told which happened: an endpoint that deposits for five absent peers at one holder, 64 packets each, has the first packet for the fifth dropped at 4 × 64 = 256, with its sealed counter spent.

An item is erased when it is released in a Deliver, when it has been held for `HOLD_LIFE`, when it is displaced, or when the holder deletes its pair record for the depositor. A holder MUST NOT keep an item for more than `HOLD_LIFE` of time held and MAY erase one sooner. Time held runs on the holder's own timer and counts time spent suspended; a holder that cannot count suspended time erases its store when it resumes. For an item kept across restarts, time held is what "The holder's restart" says: it does not count time the holder was off.

**What stops storage abuse.** Only a paired peer can deposit, and only up to 256 packets; a stranger can store nothing. Every item leaves within 7 days of time held. The whole store is bounded by a number the holder sets. A peer that knows a tag and holds no place can leave packets for the place-holders of that tag within its own quota: at most 64 of its 256 under one tag.

### Delivery

When a peer `Y` appears for one or more tags ("Registration"), the holder takes the items held under those tags that `Y` did not deposit, in its order of arrival across all of them, and for each one tests again that `Y` is present for the item's tag, that the item has not expired, that policy allows, and that the run toward `Y` is below `W / 2`. If so it sends the item to `Y` in a Deliver and erases it as the packet is released. Items it did not send stay, and are tried when `Y` next appears.

The order is the order in which the items reached this holder. It is not the order of their counters, and it says nothing about packets that travelled another way.

Delivery is triggered only by `Y` appearing, never by the arrival of a Deposit. A deposited packet therefore waits for the recipient's next appearance for its tag, by an accepted Register or by the validation of the registered address, even when the recipient is present; each release still needs presence, policy and room in the run. For a recipient that stays present and refreshes on time, that is its next refresh, up to 30 seconds. In exchange, every release is to a peer that is present: at an address the holder validated, with an accepted Register less than `REG_LIFE` old. It is not a fresh round trip for each release. For traffic between two ends that are both there, relay is the fast path. A `Y` that is there acknowledges every eighth Deliver, which restarts the run, so a backlog can go out in one appearance; a burst that outruns the acknowledgements stops at 32 and the rest waits for the next appearance. Lost refreshes delay delivery without limit.

An item goes to the first place-holder for its tag, other than its depositor, that appears. The holder cannot tell whether that peer is the end the depositor meant ("A party that knows a tag").

Delivery is attempted once. A Deliver packet lost on the way to `Y` is not sent again, because the holder cannot tell: spec 03's acknowledgements count sealed datagrams, not session datagrams.

**No receipt.** There is no per-item receipt. The depositor is told nothing: not that the packet was stored, not that it was delivered, not that it expired. Any datagram the recipient newly makes carries a cumulative acknowledgement of the highest sealed counter it has opened, not of every lower counter: a recipient that opened counter 1 and not counter 0 answers with `ack` 2. A stored packet opens only while its receive entry exists at the recipient (spec 03 keeps the `W` highest unopened counters below the highest opened). Loss, eviction, expiry, reordering and a holder's restart can consume the sender's credit exactly as losses on other bearers can. A missing holder does not invalidate a pair record or repair exhausted credit: a sender whose 64 deposits are all lost has `n = a + W` and can seal no more data until an acknowledgement reaches it some other way. The recipient's acknowledgement returns as "An owed acknowledgement" says.

### The holder's restart

A holder MAY keep held items across a restart. If it does:

- they are stored encrypted at rest, outside the pair state that spec 03 writes atomically, so that a lost or partly written store costs only the items and never stops a pair;
- an item is erased with the depositor's pair record;
- the time each item has been held is stored with it, written at least once an hour and at every startup; each restart adds at least one hour to every persisted item's time held. An item therefore lasts at most 7 days of counted time and at most 168 restarts, and can outlast 7 days of real time by however long the holder was off;
- an item is erased from the store as its Deliver is released. A crash between the two can release an item twice; if the first copy opened at the recipient, the second cannot open there.

A holder MUST offer a way to run without persisting them. Then a restart empties the store, and the depositors are not told.

Registrations do not survive a restart in either case. After one, a persisted item waits until its recipient next appears.

## Unconfirmed pair records

An endpoint may register the tag of an unconfirmed pair record, and use every service of this file for it, exactly as for a confirmed one. This answers the question spec 01 and spec 07 leave here.

- An unconfirmed record is the product of a ceremony its user completed (spec 01) or of a code comparison its user affirmed (spec 07). Spec 01 already lets it send a first handshake message or sealed datagram. This file gives those packets one more way to travel and gives the record nothing else.
- If only one device completed the ceremony, nobody else can derive `T`. Registering it shows the holder one more tag, uses one of the endpoint's 64, and matches nothing.
- Forbidding it would mean that two endpoints that are both behind NAT, which is the usual case after an introduction and common after pairing in person, could never exchange the first packet that confirms them.

The candidate pair record of an unfinished introduction is not a pair record, and spec 07 forbids registering anything derived from it.

**After an introduction.** The introducer serves as the holder of the two endpoints it introduced only if its flags and policy allow and only if both choose it; neither keeps a note of who introduced it, so that choice is the application's. Registering the new pair's tag with the introducer gives it evidence that the registering end installed the pair, and matching registrations from both ends show it that both did. Spec 07's statement that the introducer is never told how an introduction ended holds only while neither end registers the tag with it. A sealed introduction message may be deposited like any sealed datagram when it is first sent; at 139 bytes it is within the inner limit. Whether a packet kept for resending is deposited again is spec 07's to say; as spec 07 reads, a resend goes only to the current address.

## How this file reads specs 02, 03 and 04

- **Source address.** A packet that was relayed or held has no source address for the pair it belongs to. A holder's address is never the counterpart's candidate, receive credit or recency.
- **Candidates.** This file adds exactly one kind of candidate, the rendezvous candidate, whose provenance is a Meet accepted from a holder the endpoint itself registered with. It gets no cold probe.
- **Send limit.** The rendezvous probe is a third allowance: 3 packets per accepted Meet, message 1 or path challenge only, to the rendezvous candidate or to a former one that is the target of an attempt started while it was the candidate, while nothing has opened from it. Three times received is untouched. Application data still goes on an addressed bearer only to the current address.
- **Validation.** Two more starts ("What an endpoint does with a Meet", step 4; "A second start"). Success is spec 04's and only spec 04's: a response with the attempt's nonce, opening from the target.
- **Current address.** One more way to stop being current ("Giving up the direct path").
- **Reachable.** One more case ("A handshake through a holder").
- **A packet that cannot be sent.** A holder that will take the packet in a Forward or a Deposit counts as "another bearer" in spec 04's sentence. A message 2 with no destination is not made.
- **Something to send** (spec 02): a Register with at least one tag that is due, toward the holder; an accepted Meet for a pair with no current session, toward the counterpart.
- **Sealed counters.** A holder uses none for any service. An end uses, per rendezvous, none if it has a session or a pending initiation and one otherwise (its message 1, which the start gate governs), and the hi side one more for its message 2 when both started; per handshake through a holder, the ones spec 02 already counts; per deposit, none beyond the datagram itself, however many holders receive it.
- **Credit.** All six messages are session datagrams, which have no credit limit (spec 03). They add session debt like any session datagram and are acknowledged in the session.
- **The observed address** (spec 04) is not used by this file. A holder reports what it validated, not what it was told.
- **Sessions.** An end's session with a holder and its session with the counterpart are unrelated. The run rule applies to each as spec 02 states; a datagram handed to a holder in a Forward counts as sent in the pair's session, and the Forward that carries it counts in the run toward the holder.

## What each party can make another spend

| Who | Against | Can cause | Bound |
| --- | --- | --- | --- |
| A stranger | Anyone | A table lookup; an AEAD verification if it presents a wire tag the receiver expects | Spec 03's. No rendezvous tag is looked up, no state of this file changes and nothing is sent for a packet that did not open. |
| A peer `X` of a holder | The holder | Memory for registrations | 64 distinct tags, gone 120 seconds after `X`'s last accepted Register. A longer Register is ignored whole. |
| | | Memory for held packets | 256 packets, at most 295,168 bytes of inner packet, each for at most 7 days of time held, under any tags. |
| | | Sealed counters | None. |
| | | Packets sent to `X` itself | Meets: one per tag per 30 seconds while the tag stays registered. Delivers: only packets another peer forwarded or deposited under a tag `X` holds a place for. |
| | Its counterpart `Y`, through the holder | A Meet | One per tag per 30 seconds while the tag stays registered, at most 67 bytes, only for a tag `Y` registered too, and only while the holder's run toward `Y` is below 32. |
| | | Probes from `Y` | At most 3 packets per Meet `Y` accepts, at `Y`'s doubling waits, toward the address at which the holder validated `X`. |
| | | `Y`'s address | Each Meet names it. A registered peer can seek every 30 seconds and so follow where `Y` is and when, without `Y` having sent it anything. |
| | | Delivers | One per Forward, never larger, at `X`'s rate while `Y` is there. At most 32 in a row, 37,888 bytes, once nothing more opens from `Y` at the holder. `Y` pays one AEAD operation for the outer packet, and for the inner packet what that packet would cost by any route. |
| | | Loss of the direct path | Only with a genuine message 1, which only the true counterpart can make, once per message 1. |
| A peer that guesses tags | The holder's other peers | A match | `q × N / 2^128` over `q` guesses against `N` registered tags. |
| A peer given a tag by one end | The other end | What a counterpart can (the rows above) | "A party that knows a tag". |
| A holder | An endpoint that registered with it | Probes to an address of the holder's choosing | Below. |
| | | Sealed counters | At most one initiation per opening of the start gate, as for any peer that does not answer (spec 02). |
| | | A candidate slot | One rendezvous candidate per pair; a former one can stay while it is the target of an attempt. |
| | | A hint's cold probes | Naming a hint in a Meet the endpoint accepts spends the cold probes that hint has left; it gets the 3 rendezvous probes of that Meet in their place. |
| | | The pair's relay | By a Meet the endpoint accepts, a holder with bit 1 becomes the relay holder in place of another; what the endpoint then forwards goes to it. |
| | | The end of a direct path | Once per genuine message 1 it was handed, by delivering it late. |
| | | AEAD work | One operation per Deliver it sends, as any peer can cause with any session datagram, and what the inner packet costs. |

**What a lying holder can make an endpoint send.** A holder that makes no validation succeed can make an endpoint that registered with it send, toward addresses of the holder's choosing from which nothing has opened, at most 3 packets for each Meet the endpoint accepts from it, and the holder's wait admits at most 13 Meets in the first day of a run of the endpoint, for all of the endpoint's pairs together. That is 13 × 3 = 39 packets per day per endpoint: 39 × 79 = 3,081 bytes if every one is an unpadded message 1, 39 × 39 = 1,521 if every one is a path challenge, and 39 × 139 = 5,421 for either as padded under spec 06. These are ceilings on the earliest schedule, with the first Meet at the start of the run: on that schedule the second day adds 1 Meet and 3 packets, and a year totals 22 Meets and 66 packets. For any other timing the formula applies to the run: `t` seconds after the first accepted Meet, at most `1 + floor(log2(t / 15 + 1))` have been accepted, so a holder that waits a day before its first Meet gets its 13 on the second day. Toward an address a packet has opened from it gets nothing beyond three times received. None of this limits what the endpoint sends to other addresses on account of an initiation the Meet started; that is spec 04's and the start gate's.

This figure does not multiply by the number of tags the endpoint registered with that holder. It multiplies by:

- the number of holders the endpoint registered with, each of which has its own wait, though no pair accepts more than the same 13 Meets from all holders together;
- the number of the holder's own peers, when it aims all of them at one address: `P` peers together send that address at most `P × 39` packets in the first day;
- the number of runs of the endpoint, since a restart starts both waits again: the bound is summed over runs and is not a bound per day of the wall clock. An endpoint restarted every 60 seconds accepts Meets at 0, 15 and 45 seconds of each run. A holder cannot cause a restart.

The holder's own 30 seconds between Meets is a rule for an honest holder and bounds nothing here.

**When a wait is returned to 15 seconds.** The figures above assume that neither wait returns to `MEET_FIRST`. Each return needs a validation to succeed:

- A holder can make one succeed by itself only by naming an address of its own in a Meet the endpoint accepts and passing the pair's challenge and response between the two ends through it ("Can do"). The address it named then becomes current and both waits return to 15 seconds.
- The pair's own peer can return the pair's wait, with no position on the path, by sending from a new address and answering the challenge. It cannot return the holder's wait unless the holder named that address in its latest accepted Meet.
- One device paired with the endpoint twice, once as the peer and once as the holder, can do both.

In each case a return of the holder's wait takes an accepted Meet of its own, so the fastest cycle is: a Meet naming the victim address, accepted 15 seconds after the last (the wait becomes 30); a Meet naming an address that validates, accepted 30 seconds later (the wait becomes 60, then returns to 15); and so on. That is one probe of 3 packets toward the victim every 45 seconds per holder: 86,400 / 45 = 1,920 probes and 5,760 packets in a steady day, 5,760 × 39 = 224,640 bytes as challenges, 5,760 × 79 = 455,040 as unpadded message 1, 5,760 × 139 = 800,640 for either as padded under spec 06. The first day of a run can hold one probe more, 1,921, because the first Meet does not double the wait (victim Meets at 0 and 15 seconds, then every 45 from 60 to 86,370). These figures count what goes to the victim address and leave out what goes to the address that validates. Each cycle costs the holder at least two Meets to the endpoint (110 bytes) and, when it relays the validation itself, the challenge and response it passes on (86 more). Within one run no wait is ever shorter than 15 seconds, so one accepted Meet and 3 packets per 15 seconds per holder, and per pair, is a ceiling on all Meets together under any collusion; across restarts there is no such spacing. All of these parties are peers the endpoint chose. Neither a Meet nor a return of a wait gives any address a cold probe.

## What a holder learns and can do

**Learns:**

- that two of its peers registered the same tag. If both are honest ends, that they share a pair. It does not learn the pair secret: `T` is a one-way function of `PS`, and no other key of the pair can be computed from it;
- how many tags each peer registers with it. Tags are values the peer chose to send: 64 of them are not evidence of 64 pairs, and an unpadded Register shows the count to an observer too;
- when each registered peer is there, and at what address. As their peer it sees their address anyway; registration makes the observation continuous;
- when one seeks the other;
- for everything it forwards or holds: which service was asked, in which direction, the number, sizes and times of the packets, whether two inner packets are the same bytes, and whether the traffic was live or stored.

**Links across holders.** The tag is the same everywhere. Two holders that compare what they hold learn that the same value was registered at both. If the registrants are honest ends, that links the pair across the two holders; equality alone does not say which of one holder's two registrants is which of the other's, and does not prove that a registrant is an end. Spec 01 notes the like of an address given to two peers. An endpoint limits this by choosing which holders see which tags.

**A party that knows a tag** can use it at any holder it is paired with. A tag is known to the two ends and to every holder either of them registered it with. Such a holder `D`, if it is itself a peer of a holder `C` where an end of the pair registers, can register the tag at `C`. If it gets one of the two places, which it can whenever one end's registration has lapsed (for a suspended phone, two minutes after it sleeps), then for as long as it keeps refreshing:

- a Seek gives it the other end's current address and shows it when that end is there, although that end need not be its peer;
- that end's rendezvous probes, forwarded packets and held datagrams are sent to `D`, which cannot read them, and the held ones are erased at `C` as they are sent, so the true end never receives them and their sealed counters are spent;
- the true end is skipped at every Register and cannot tell.

Without a place, `D` can still deposit packets under the tag, within its quota. A delivered packet is looked up like any other: junk does not open, and a genuine packet of the pair that `D` copied and that has not yet opened does. The protocol cannot tell the registrants apart, because proving knowledge of the pair secret to a holder would need a key the holder can check. So a tag is as private as the least trustworthy holder either end gave it to, and one end's choice of holder decides who can locate the other end. A place shows that a peer of the holder possesses `T`. It does not show that the peer is an end of the pair.

**Can do:**

- drop, delay or reorder anything it carries, or deliver a held packet at a moment of its choosing within the time the recipient can still open it;
- replay: a second copy of a packet that opened does not open (spec 03);
- refuse or forget a registration, send no Meet, or erase a deposit, with no sign to anyone;
- name a false address in a Meet, or send a Meet when no counterpart exists, within the bound above;
- aim the rendezvous probe at any usable address, including one inside the endpoint's own network that only the endpoint can reach;
- name an address it controls in one Meet or in both and pass the two ends' packets between them through it. Each end so named then validates that address as its direct path, stops forwarding and stops seeking, and the holder sees the size and time of every packet for as long as the path lasts, without the limits of the relay. It still reads nothing. Spec 04 says that validation does not show that nothing in between is forwarding;
- make itself a pair's relay holder: when the pair has none usable, by any Meet that passes conditions 1 to 3; otherwise by a Meet the endpoint accepts, which takes the relay from the other holder until a packet of the pair next arrives through that one. While it stays the relay holder and usable, what the endpoint forwards goes to it. With nothing opening in the pair's session, the sends left before a run of 64 end that session; where datagrams still open in it there is no such bound;
- spend the cold probes of a hint by naming it;
- end a pair's use of its direct path by delivering late a genuine message 1 it was asked to forward. A direct packet can then start a new validation.

**Cannot do:** read an inner packet of a pair it is not an end of; change one without detection by the pair's AEAD; make a packet the pair will open; make an endpoint treat an address as current unless a response to the endpoint's own challenge opens from that address; end a validation attempt; make an endpoint use a sealed counter beyond what the start gate and spec 03's acknowledgement rule allow.

## How this file meets the thesis, and where it does not

Each sentence below is the thesis's. None is reworded there; this section is where the difference is stated.

| Thesis sentence | Met | Not met |
| --- | --- | --- |
| "C learns that two of its peers share a tag and nothing more" | `C` never learns the pair secret or any key, and reads nothing it carries. | `C` also learns how many tags each peer registers, when each is there and at what address, who seeks whom and when, and the number, size, timing and direction of everything it relays or holds ("Learns"). |
| "it drops out once they connect" | An end with a current address forwards nothing through `C`. | Registrations stay, so `C` keeps seeing both ends at each refresh. A message 2 answering a relayed message 1, and the deposited copy of a sealed datagram sent with no session, still pass through `C`. A `C` that named its own address in both Meets never drops out. One end can stay on the relay while the other holds a dead address ("Giving up the direct path"). |
| "Damage stays one hop wide. A seized device exposes its own peers and nothing beyond them" | A seized end exposes its own pair records. A holder holds no secret of the pairs it serves. | A dishonest or seized holder of one end of a pair can, through a second holder it is paired with, learn the address and presence of the other end, which is not its peer, and take the datagrams held for it ("A party that knows a tag"). A seized running holder shows which of its peers share tags. |
| "two peers cannot link an endpoint by its keys" | No key is shared between pairs. | Two holders given the same tag can link its registrations by the tag, and so the pair if the registrants are its ends. The thesis itself has the tag registered with peers; the endpoint chooses which. |
| "A wrong or lying peer then costs a few small packets and cannot multiply across the network" | With no wait returned and no restart, one holder draws at most 39 rendezvous-probe packets from an endpoint in the first 24 hours after its first Meet, whatever number of tags it holds; on the earliest schedule the second day adds at most 3. | The bound is summed over the holders an endpoint chose, over a holder's own peers and over the endpoint's runs, and a holder that validates an address of its own between probes draws up to 5,760 packets toward the other address in a steady day and 5,763 in the first day of a run, not counting what goes to the address that validates ("What a lying holder can make an endpoint send"). |
| "both send at once" | The two Meets leave the holder one directly after the other, and each end sends when its Meet opens. | There is no shared instant. An end sends nothing when its start gate is closed with no initiation pending, when a meet wait refuses the Meet, when a validation is in progress, or when its Meet is lost. |
| "When no direct path opens, a mutual peer forwards the ciphertext" | Forward and Deliver, for a pair with no current address and a holder that relays. | A handshake whose message 1 arrived directly and whose reply cannot return directly is not retried through the holder until a relayed copy arrives first. |
| "When the recipient is absent, a mutual peer holds the datagram until it appears" and "Needs both ends online together: No" | A sealed datagram is deposited from the moment its sender has no session with the recipient. | Data sent in a session to a peer that has just gone is not held. A held datagram is kept for at most 7 days of counted time and within the quotas, is lost when a holder that does not persist restarts, is delivered once, and opens only while the recipient still has its receive entry. |
| "Control messages retransmit" | A Seek is sent up to 3 times. Handshake messages keep spec 04's resends through a holder. | A Meet and a Deliver are sent once. A Register is repeated only by the next refresh. |
| Open questions "Holding quotas" and "Multi-hop carry" | Answered: the quotas and lifetime under "Constants"; one hop through a mutual peer, in version 1. | |

## What an observer can see

- An endpoint that stays registered sends each of its holders a packet at regular intervals whose unpadded size, `31 + 16k`, shows how many tags it registers there, and completes a handshake with each of them about once an hour.
- A Deliver leaves a holder just after a Forward arrives and is 16 bytes smaller. An observer of both links can pair them and so learn which two endpoints the holder is relaying between.
- A rendezvous is one to three small packets to the holder, one small packet from it to each end, and within a moment a packet from each end to an address it had not been sending to.
- The same sealed message 1 goes, byte for byte, to candidates and inside a Forward. Inside the Forward it is encrypted again and cannot be matched.

Padding and timing are spec 06.

## What is persisted, and what a seized device reveals

| Party | Memory only | Persisted |
| --- | --- | --- |
| An end | Which tags it last registered with each holder and when; per pair, the rendezvous candidate and its probe count, the pair's meet wait and the time of the last Meet accepted under it, the relay holder, the times of its Seeks per holder; per holder, the holder's meet wait, the time of the last Meet accepted under it and the pair and address that Meet named | Nothing from this file. Which peers it uses as holders is local policy and is stored, if at all, as the application decides. |
| A holder | Registrations: tags, places, `reg_addr`, timers, Register counters, the time of the last Meets per tag | Held items, optionally and encrypted: tag, depositor, inner packet, order, time held. |

A seized end reveals nothing through this file beyond its pair records, from which every tag can be computed. Seized while running, it also shows which holders it uses for which pairs, its candidates and its timers.

A holder seized while running reveals, for the last two minutes, which of its peers hold a place for which tag and at what address, and so which of its own peers registered the same tag. That is more than a list of its peers, and it is the same fact the holder learns in service. A holder's stored items reveal, for each, a tag, which peer deposited it, its size and how long it has waited. An item names no recipient, but that is not anonymity: an unlocked holder can join the tag and depositor of a stored item to its live registrations. A holder that does not persist the store reveals none of that once it is off.

## Five traces

Sizes are as padded under spec 06. `A` is the lo side. `C` validated `A` at 198.51.100.7:40001 and `B` at 203.0.113.9:50002. Unless a trace says otherwise both ends are registered with `C` and present, each refreshes every 30 seconds, and every wait is fresh.

**1. Both behind NATs that keep one public port per socket and admit packets only from an address and port the endpoint has sent to. `C` holds and does not relay.** `A` and `B` have no session, no current address and no usable hints for each other.

1. `A`'s application offers 100 bytes. `A` does not believe `B` reachable, so it seals the datagram at counter 0 (packet 131, padded to 139) and deposits it with `C` (186). It sends `C` a Seek (139).
2. `C`'s runs toward both are below 32. It sends `A` a Meet naming 203.0.113.9:50002 and `B` a Meet naming 198.51.100.7:40001 (139 each).
3. Each accepts: its first Meet from `C` and for the pair. Each creates the rendezvous candidate (`rx` 0, no cold probe, 3 rendezvous probes) and, having no session and an open gate, starts an initiation. `A` seals message 1 at counter 1 and sends it (139, probe 1 of 3); `B` seals message 1 at counter 0 and sends it (139, probe 1 of 3). Suppose `A`'s Meet opens 40 ms before `B`'s: `A`'s first message 1 reaches `B`'s NAT before `B` has sent and is dropped; `B`'s reaches `A` after `A` has sent and passes.
4. `B`'s message 1 opens at `A` from 203.0.113.9:50002: `rx` 139, allowance 417, and the rendezvous probe ends for that address. `A` is lo with an initiation pending and ignores its content. At 1 second `A` resends its message 1 (`tx` 139 of 417). It opens at `B`: `rx` 139. `B` is hi: its message 2 has a destination, so it yields and sends message 2 at counter 1 (139; `tx` 139 of 417).
5. Message 2 opens at `A`: `rx` 278, allowance 834. `A` completes; rule 1 of spec 04 starts an attempt and the first session datagram is a challenge (139; `tx` 278). It opens at `B` and promotes the session: `rx` 278, allowance 834. `B` sends a response (139; `tx` 278) and its own challenge (139; `tx` 417). The response opens at `A` from the target: `B`'s address is current, and both of `A`'s waits return to 15 seconds. `A` answers `B`'s challenge (139), and `A`'s address is current at `B`. From the first challenge the sequence is spec 04's "After a handshake, both ends validate"; the byte counts before it differ because the lo side credited two sealed packets.
6. Data flows as session datagrams between the two addresses. Neither end forwards. At `B`'s next Register `C` delivers the deposited datagram (170); counter 0 still has its entry at `B`, below the opened counter 1, and opens.
7. Sealed counters: `A` two (the datagram and message 1), `B` two (message 1 and message 2), `C` none. `B`'s start gate, closed by yielding, opens when `A`'s challenge carries `ack` 2, above its marker 0.

**2. `B`'s NAT gives a new port per destination; `A`'s is as in trace 1; `C` relays and holds.**

1. As trace 1 through step 3, and each end also makes `C` its relay holder and sends its message 1 to `C` in a Forward (139 + 47 = 186).
2. No direct packet arrives: `A` probes 50002, a port `B`'s NAT opened only toward `C`, and `B`'s probes leave from another port, which `A`'s NAT has never been sent to.
3. `C` delivers each message 1 (139 + 31 = 170). At `A`, lo and pending, `B`'s is ignored by spec 02; it arrived through a holder, and `A` has no current address to give up. At `B`, hi, `A`'s message 1 has a route for its reply (`C` is usable and relays), so `B` yields and sends message 2 to `C` in a Forward (186); `C` delivers it (170).
4. `A` completes and sends a bare acknowledgement through `C` (139 + 47 = 186 in, 170 out). `B` promotes. Each end has sent one of its 3 rendezvous probes, so each starts an attempt toward its rendezvous candidate ("A second start") and sends challenges at 0 and 1 seconds; the third has no probe left and is not sent. All are lost and the attempts end at 7 seconds, changing nothing.
5. Application data flows as session datagrams of at most 1122 content bytes, each in a Forward of at most 1200 and a Deliver of at most 1184. Each end acknowledges every eighth datagram in its session with `C`, and `C` does the same, so every run stays near 8. `C` uses session counters only. The deposited datagram arrives at `B`'s next Register.
6. Five minutes later, with no Seek sent since step 1, `B` moves to a network whose NAT keeps one port per socket. It registers from there, and `C` validates it at 203.0.113.77:61000. `A`, still sending with no direct exchange, seeks. `C` sends both Meets. Each end accepts: 300 seconds have passed since its first accepted Meet and both waits were 15; they become 30. `A`'s former rendezvous candidate, never heard from, is removed and 203.0.113.77:61000 takes its place with 3 probes; `B`'s candidate is the same address as before and gets 3 new probes. Each has a session and no attempt in progress, so each starts an attempt.
7. `A`'s first challenge (probe 1 of 3) reaches `B`'s NAT before `B` has sent and is lost. `B`'s first challenge, sent a moment later, passes `A`'s NAT and opens at `A`: `rx` 139, allowance 417. `A` answers (139; `tx` 139); its own attempt is in progress, so rule 1 starts nothing. The response opens at `B` from the target: `A`'s address is current at `B`, `B`'s waits return to 15, and `B` forwards nothing more. `A`'s challenge at 1 second (`tx` 278 of 417) opens at `B` and is answered; `B`'s address is current at `A`. Between the two validations `B` sent directly and `A` through `C`; nothing that arrived through `C` changed an address. No Forward is sent after this.

**3. `B` is away for two days.** `A` has no session and no current address for `B`. `C` holds.

1. `A`'s Seeks draw nothing. `A` has no relay holder and no candidate the send limit allows, so it does not believe `B` reachable. Over the first day its application offers 64 datagrams of 100 bytes. Each is sealed (counters 0 to 63, packets of 131 padded to 139) and deposited (186).
2. `C` stores them under `T` from `A`: 64 of 64 in the bucket, 64 of 256 for `A`, 64 × 139 = 8,896 bytes. `A` is at `n = a + W` and seals no 65th datagram: the application's next offer is not made. Had `a` risen by another route, a 65th deposit would have replaced counter 0 in the bucket.
3. At 172,800 of 604,800 seconds `B` completes a handshake with `C` and sends a Register naming `T` (139). When `C`'s validation of `B`'s address succeeds, `B` appears. `C` sends the items in the order they arrived (170 each). If `B`'s acknowledgements return as they go, all 64 leave; if `C` sends faster than they return, 32 leave and the rest go at `B`'s next Register.
4. Each opens at `B` with no source address; nothing about `A`'s address changes at `B`. `B`'s window had entries 0 to 127, so every one opens in any order. At the 32nd, `B`'s sealed debt is `W / 2`: it seals a bare acknowledgement (its counter 0, `ack` 32 if they came in order; packet 139) and deposits it with `C` (186). At the 64th it deposits a second (`ack` 64).
5. At `A`'s next Register after each, `C` delivers it (170). `a` at `A` becomes 64 and `A` can seal data again.
6. If one Deliver was lost on the way to `B`, that datagram is gone and nobody is told: `C` has erased it. `B` then opens 63, deposits one bare acknowledgement at its 32nd opening and is left with a debt of 31, so no second one is made. Its `ack` is one above the highest counter open when it was sealed; a gap below that counter is not acknowledged one by one, and `A`'s `a` stays at that value until `A` opens a datagram from `B` that carries a larger `ack`; a session datagram carries one too. If `C` restarted in between without a persisted store, step 3 delivers nothing, nobody is told, and `A` stays at `n = a + W` until an acknowledgement reaches it some other way.

**4. `C` lies for a day.** `A` has registered 64 tags with `C`, which relays.

1. At 0 seconds `C` sends 64 Meets, one per tag, all naming a victim `V` (64 × 139 = 8,896 bytes). The first is accepted: `A` sends `V` 3 packets (417 bytes as message 1, at 0, 1 and 3 seconds). The other 63 are refused by the holder's wait alone; each of those pairs takes `C` as its relay holder if it had none, and nothing goes to `V`.
2. `C` goes on sending. The holder's wait admits Meets at 15, 45, 105, 225, 465, 945, 1,905, 3,825, 7,665, 15,345, 30,705 and 61,425 seconds, whichever pair each names: 13 in the day, 39 packets, at most 5,421 bytes.
3. Every attempt and every initiation toward `V` fails. Nothing returns a wait. The initiations `A` starts on these Meets are the ones the start gate allows.
4. With 1,000 peers like `A`, `C` aims 39,000 packets at `V` in the day.

**5. Restarts, and a path that dies.**

- **`C` restarts during trace 2, step 5.** It loses its sessions, its registrations and, unless it persists them, its held items. No packet of the sessions it erased opens at it. `A`'s run toward `C` rises with each Forward and Register; at 16, `C` is no longer usable, and `A` makes no further Forward or Deposit for it (from a run of zero and with only refreshes, after about 8 minutes). `A`'s session with `C` ends when the run reaches 64, about 32 minutes after the restart if only Registers at 30 seconds are sent, or sooner at its hour. The Register that is then due is something to send, and no more: `A` registers again only after a new handshake on a direct path and a validation of `C`'s address, and neither is certain if `C` came back on another port. Until both ends are present again the pair has no path through `C`, and nobody is told. Datagrams the application offers meanwhile are not made unless another holder or an address will take them.
- **`A` restarts during trace 2, step 5.** For up to 120 seconds `C` still counts `A` present and turns `B`'s Forwards into Delivers that `A` drops at its table lookup. `B`'s old session ends when its run reaches 64, or sooner by any other rule of spec 02. `A` handshakes with `C`, registers, and has no relay holder until a Meet from `C`, or a session datagram or handshake message of the pair arriving through `C`, sets one; if all of that succeeds, its message 1 goes through `C` and trace 2 resumes from step 3.
- **`B` restarts during trace 3 after step 4.** Its pair state was committed as each datagram opened (spec 03), so nothing opens twice and its debt survives.
- **A direct path dies.** After trace 1, with a `C` that also relays, `B` moves behind a NAT that gives a port per destination. Its challenges from the new network do not pass `A`'s NAT, and `A`'s address stays current at `B`. Both ends still hold current addresses, so neither forwards, and what each sends is lost. Each may seek; the Meets start attempts that fail. Suppose `A` sends more: when its run reaches 64 its session ends, `B`'s address is given up and its relay holder is forgotten. `A`'s next Seek draws a Meet, accepted or refused by a wait, that makes `C` its relay holder; its pending or next message 1 goes through `C`. When that message 1 opens at `B`, `B` gives up `A`'s address, answers through `C`, and the pair continues as in trace 2. Up to 64 datagrams from `A`, and whatever `B` sent meanwhile, are lost.

## What this file does not do

- No carrying beyond one hop. A holder serves two of its own peers. It never passes a tag, an address or a packet to another holder, and a message of this file that arrived through a holder is ignored.
- No discovery of mutual peers. The protocol does not tell two ends which holder they share.
- No guarantee of any service. A holder may refuse, forget or drop at any time, silently.
- No sign that a registration exists. An endpoint cannot tell that a holder restarted, never received its Register, or skipped its tag. It stops using a holder after 16 datagrams unanswered (8 minutes of Registers alone), and its session with that holder ends under spec 02's run rule after 64 (32 minutes of Registers alone); until then what it forwards or deposits there may be dropped. Depositing the same packet with a second holder is the only remedy this file has.
- No receipt, no delivery report and no second attempt at delivery.
- No way to withdraw a deposit.
- No holding of what was sent in a session. While a pair has a current session its application data travels as session datagrams, which nobody holds. Application data sent to a peer that has gone away without the sender knowing is lost until spec 02 ends the session. With nothing opening in the session that is at most the sends left before a run of 64, or fewer before the hour. Where datagrams still open in it, as when the counterpart relays, the run restarts and more than 64 can be lost before the hour. Application data is held only from the moment its sender has no session with the recipient, and not when the sender has a session and no way to send on it. This concerns application data; an introduction message is sealed whatever the session (spec 02).
- No ceiling on the meet waits. A pair whose rendezvous keeps failing is tried more and more rarely until a validation succeeds or the endpoint restarts.
- No retry of a rendezvous by the holder, and no deferred attempt at an end whose validation was in progress when its Meet opened.
- No second route for a message 2. It follows the first copy of its message 1.
- No repair when one end holds a dead current address and the other relays, before the other end's session ends ("Giving up the direct path").
- No traversal of a NAT that gives a different port per destination, and no port prediction.
- No use of the `observed` field of spec 04, and no telling an endpoint its own public address.
- No keepalive between the two ends. A direct path that goes quiet is found dead as spec 04 describes.
- No hiding of the pair from the holder, of the peer graph from two holders that collude, or of relaying from an observer of both links. The thesis puts being hard to stop before being hard to map.
- No protection of a tag against anyone who was given it, and no proof to a holder that a registrant is an end of the pair.
- No fragmentation. A packet over 1153 bytes does not travel through a holder.
- No reputation, payment, or accounting between endpoints and holders.
- No choice between holders by quality, and no use of two relay holders at once.
- No file bearer. Carrying a sealed datagram on a file is spec 06.

## Labels defined here

| Label | Use |
| --- | --- |
| `mdp1 rendezvous tag` | The rendezvous tag of a pair |

## Checks

Each becomes a test in `tests/`. Sizes are as padded under spec 06; a packet a check delivers at a size spec 06 does not make is one the test seals. Time is injected by the test. "Nothing is sent" means that this file causes no packet; the acknowledgements and address processing of specs 02 to 04 are measured separately and are as those files say.

1. Two paired endpoints derive equal `T`, and `T` reproduces a published vector from `PS`. Two different pairs of one endpoint give different tags.
2. (By review of the derivations.) `T` is used as no key, and no key that encrypts is derived from `PS` in this file. The label is serialized nowhere.
3. Types `0x06` to `0x0B` are never sealed. Each, opening in a sealed datagram, changes no state of this file and causes nothing to be sent; spec 03 consumes it and counts its debt as usual.
4. None of the six types is acted on when it opens in a session datagram whose packet has no source address, including one that was itself the content of a Deliver: no request is served and no reply is taken. What the opening of that inner packet does by other rules is tested separately: spec 03's receipt, the relay holder set by a session datagram that arrived through a holder, and a second start when it makes a session current.
5. An endpoint sends a message of this file only in its current session with the receiving peer and only to that peer's current address. With a current session and no current address for a holder, none is sent; a Register is sent at the moment the address becomes current. None is ever the inner packet of a Forward or Deposit.
6. An endpoint sends no Register or Seek to a peer with neither bit 1 nor bit 2, no Forward to a peer without bit 1, and no Deposit to a peer without bit 2. A holder sends a Meet and a Deliver to a peer whose flags are zero. An endpoint sends no Register naming a pair's tag to that pair's own peer.
7. A Register of length 15, 17 or 1040, a Seek of length other than 16, a Meet of length 23, of length 24 with `alen` 18, or with a byte after its entry, a Forward or Deposit of length 46, and a Deliver of length 30 or 1154 is of invalid form, is ignored and changes nothing. A Register of length 0 and of length 1024, a Forward of length 47 and of length 1169, and a Deliver of length 31 and of length 1153 pass the form rules and are then subject to the conditions of their service.
8. A Register replaces the peer's whole set: a tag absent from the new list loses its place at once, and a Register of length 0 leaves the peer with none. A tag listed twice takes one place. A Register at a session counter below one already accepted in the session, and a Register that opens in the previous session, are ignored: with `Register(T)` at counter 20 and an empty Register at counter 21 opening in the order 21, 20, the peer has no place, its timer is not restarted and nothing is delivered. Places survive the replacement of the session.
9. A third peer registering a tag that two others hold places for gets no place for it and places for the other tags in the same Register. When one of the two lapses, the third peer's next Register gives it the place.
10. All of a peer's places are gone 120 seconds after its last accepted Register, counting from the holder's timer, and after a restart of the holder. No registration is ever in persistent storage. When a tag's last place ends, its record and its time of last Meets are gone.
11. Presence: with a place and a current session, a peer whose current address at the holder differs from `reg_addr`, or which has no current address, is not present. It is present as soon as `reg_addr` is validated, and that moment is an appearance. Each accepted Register naming the tag from a present peer is an appearance.
12. A holder suspended for 121 seconds finds no peer present on resume, sends no Meet and delivers nothing until a new Register is accepted. An endpoint that cannot count suspended time treats every holder as not usable on resume and has no relay holder.
13. A Seek draws two Meets exactly when the seeker and exactly one other place-holder are both present, no Meets were sent for that tag in the last 30 seconds, the holder's runs toward both are below 32, and policy allows. In each of these cases it draws nothing, to either peer: the seeker holds no place; no counterpart; the counterpart not present; a second Seek, from either end, 29 seconds after the first; the run toward the counterpart at 32; the run toward the seeker at 32, tested with a Seek that opens in the previous session, since one that opens in the current session has restarted that run. With both runs at 31, both Meets are sent.
14. Each Meet names the other peer's current address at the holder, encoded as spec 04 encodes it, and that address equals its `reg_addr`. With a peer whose hints, other candidates and last received `observed` field all differ from its current address, none of those appears in a Meet. The two Meets leave with nothing sent between them.
15. A holder sends no Meet on a Register, on a lapse, or at any time other than on a Seek.
16. An endpoint sends at most 3 Seeks for a pair to a holder in any 30 seconds, the second no sooner than 1 second after the first and the third no sooner than 2 seconds after the second, and none in that time after a Meet for the pair from that holder was accepted or was refused only by a meet wait. It sends none to a holder that is not usable for the tag, none for a pair with nothing to send to its peer, and none because a Seek or a Meet opened or a Register fell due.
17. An endpoint ignores a Meet, with no change at all: from a peer it has not sent a Register naming that tag within 120 seconds; for a tag of none of its pairs; with an unknown kind, a wrong `alen`, an unusable address, a loopback address or an address in 0.0.0.0/8.
18. With no validation in between, Meets for one pair from one holder offered every second are accepted at 0, 15, 45 and 105 seconds and at no other time before 225. Meets for one pair from two holders share the pair's wait. Meets for 64 pairs from one holder share the holder's wait: of 64 offered at once, one is accepted. The pair's wait returns to 15 seconds when an attempt succeeds toward a target that was not current when it started, and not when the target was. The holder's wait returns to 15 seconds when the address named in the latest Meet accepted from that holder becomes current for that Meet's pair, and not when any other address does. After a restart the first Meet is accepted at once.
19. A Meet that meets conditions 1 to 3 and is refused only by a meet wait adds no candidate, changes no wait and sends nothing to the address it names. If the pair has no relay holder usable now and the holder has bit 1, the holder becomes the relay holder; if the pair has a usable relay holder, or the holder has no bit 1, nothing changes.
20. An accepted Meet makes its address the pair's rendezvous candidate. The list still holds at most 8 and no address twice. A previous rendezvous candidate that this file created and that was never heard from is removed, at once or, if it is an attempt's target, when the attempt ends; one that has been heard from stays as an ordinary candidate; a hint that was named stays, with no cold probe left. With the list full of never-heard entries, the entry this file created is removed before any hint.
21. To a rendezvous candidate from which nothing has opened, an endpoint sends at most 3 packets per accepted Meet, each a message 1 or a path challenge, and nothing else, including no cold probe; a hint named in a Meet before any cold probe was sent to it receives 3 packets in all, not 6. A rendezvous candidate that became current and then stops being current is an ordinary candidate with spec 04's 3 cold probes and no rendezvous probe. The result is the same when the Meet was accepted while the named address was already current. A message 1 is resent to it no sooner than 1 second and then 2 seconds later. After one 139-byte packet opens from it, further sends are counted under three times received (at most 417 bytes), and a later accepted Meet naming it adds nothing: with `rx` 139 and `tx` 417, nothing is sent. A later accepted Meet naming a never-heard address gives it 3 more.
22. With a current session, no attempt in progress and a first challenge the send limit allows, an accepted Meet starts an attempt toward its address with challenges at 0, 1 and 3 seconds; with `rx` 139 and `tx` 417 at that address none starts. With an attempt in progress, the Meet is accepted and its address becomes the rendezvous candidate, and the attempt keeps its target, nonce and schedule; a target that was the rendezvous candidate when the attempt started keeps its unused rendezvous probes while nothing has opened from it. At each scheduled challenge the current session and the send limit are tested again: with no session no challenge is made. Neither an attempt toward the Meet's address nor an initiation starts then or when the first ends, including when the pair's session ended during the attempt. The address becomes current only when a response with the attempt's nonce opens from it; a Meet alone never changes the current address and never moves application data.
23. With no current session: a pending initiation's message 1 is sent to the Meet's address, byte for byte the bytes already sealed, using no counter. With none pending and the gate open, one initiation starts. With the gate closed and its wait not elapsed, or with a response pending, nothing is sealed and nothing is sent to the address.
24. A holder with which an endpoint registered 64 tags, sending it a Meet every second for an hour for every tag, each naming a different address, with no counterpart, draws at most 8 accepted Meets in all (0 to 1,905 seconds), at most 3 packets to each of 8 addresses, and at most the initiations the start gate allows. Over a day it draws at most 13 accepted Meets and 39 packets to the addresses named.
25. Milestone 2, direct: two endpoints behind separate NATs that keep one public port per socket and admit only an address and port they have sent to, with no usable hints, each with a session to a third endpoint, reach current addresses for each other after one Seek, as in trace 1, with the byte counts of that trace and no step over its allowance. The same holds with any one of these lost: the Seek (the second Seek, a second later, draws the Meets), either end's first message 1, message 2 (its resend), a challenge or a response. With one Meet lost, the end that received its Meet probes alone and no address becomes current. The third endpoint seals nothing.
26. When a session of a pair becomes current with no current address, no attempt in progress and a rendezvous candidate that has probes left and has not been heard from, an attempt toward it starts and sends no more challenges than the probes left. With no probes left none starts.
27. No Forward packet exceeds 1200 bytes. A Deliver is `inner + 31` bytes with no padding of the holder's, at most 1184. A sealed or session datagram whose packet would exceed 1153 bytes is not sent through a holder, and if nothing else will take it, no counter is used. A packet already sealed is never trimmed or sealed again to fit.
28. A holder turns a Forward into exactly one Deliver carrying the same inner bytes, to the counterpart's current address in the current session, exactly when the sender holds a place, exactly one other place-holder is present, the run toward it is below 32 and policy allows. It keeps nothing, sends nothing to the sender, and seals nothing.
29. With the recipient silent, a holder sends at most 32 Meets and Delivers together for any number of Seeks and Forwards, and its session with the recipient is not discarded on that account. One datagram opening from the recipient lets them resume. With policy allowing, the recipient present throughout and its acknowledgements keeping the run below 32 at each release, 1,000 Forwards draw 1,000 Delivers.
30. After a recipient's Register omitting the tag is accepted, the holder releases no further Deliver for that tag to it.
31. A pair with a current address sends no Forward, except a message 2 whose message 1 arrived through a holder. A path challenge and a path response are never sent in a Forward.
32. With no current address and a relay holder: a session datagram carrying application data or a bare acknowledgement goes in a Forward and to no candidate; a message 1 goes in a Forward and where spec 04 sends it, and is forwarded at once when the pair gains a relay holder while the initiation is pending; a sealed datagram that is not a handshake message goes in a Deposit to each usable holder with bit 2 and, with none, in a Forward. With no relay holder a bare acknowledgement goes as spec 04 says. With a relay holder toward which the run is 16, nothing is forwarded.
33. The inner packet of a Deliver is processed by spec 03 as a packet with no source address: for the pair it opens for, no candidate, `rx` or recency changes, no path response is sent and no attempt starts under spec 04's rule 1, and the holder's address is not added to that pair's candidates. An inner packet with an unknown tag causes no AEAD operation and nothing sent. An inner packet with a matching tag that fails to open changes no state.
34. A packet of a pair delivered by a peer that is not usable for that pair's tag opens as usual, sets no relay holder and gives up no address. A message 1 that came that way, or through a holder without bit 1, is not answered: no message 2 is sealed, `r` is unchanged, and a hi side with a pending initiation keeps it. Its `ack` is applied as spec 03 says, and a closed gate opens if that takes `a` above the marker.
35. The first copy of a message 1 to open decides the route of message 2: when the relayed copy opens first, message 2 goes in a Forward to that holder, at most 9 times in all, and is not sent to an address; when the direct copy opens first, message 2 goes to that address as spec 04 says and no Forward is sent. The other copy changes nothing.
36. Milestone 2, relay: with every direct packet between the two ends dropped, they complete a handshake through the third endpoint and exchange application data of 1122 content bytes in both directions, as in trace 2. Each end uses one sealed counter for its message 1 and the hi side one for message 2; the third endpoint uses none. The same holds with any one Forward or Deliver of a handshake message lost, by its resend. When direct packets are later let through and a Seek is sent at a time both ends' meet waits allow, both reach current addresses and no further Forward is sent.
37. A well-formed message 1 that arrives through a holder makes the pair's current address stop being current with `rx`, `tx` and `probes` at zero, including when spec 02 ignores the message (a lo side with an initiation pending; a counter below `r`). A session datagram at the highest counter of the current session, a message 2, and any other sealed datagram arriving through a holder do not; nor does a message 1 delivered by a peer that is not usable for the tag.
38. The relay holder is set by the latest of: an accepted Meet, a Meet refused only by a wait when there is none usable, and a session datagram or handshake message that arrived through a holder; never by a sealed datagram that is not a handshake message, and never to a holder without bit 1. It is forgotten when the run rule discards the pair's session, when an initiation started with no current session times out, and on restart. With none, no message 1 is forwarded and the pair is believed reachable only as spec 04 says; with no current address, a usable relay holder that can take this message 1 now is enough to believe the peer reachable.
39. An endpoint deposits no session datagram and no handshake message. Application data offered with no current session is sealed and deposited while an initiation is pending and when the offer itself starts one. One sealed packet deposited with two holders uses one sealed counter. With a current address and no current session, the same bytes go to the address and, where the endpoint follows the SHOULD, in a Deposit.
40. A holder stores a Deposit from a peer whether or not that peer holds a place for its tag. A second Deposit of the same bytes under the same tag from the same peer stores nothing. The 65th under one tag from one peer erases that peer's oldest under that tag, including when the store is at its total limit. With 256 held for one peer, a further Deposit under another tag is dropped and nothing of another peer's is erased. With the store at its total limit, a Deposit that would add an item is dropped. In every case nothing is sent to the depositor.
41. A held item is gone when its time held reaches 7 days, counting suspended time, and when the depositor's pair record is deleted.
42. Milestone 3: with the recipient absent, sealed datagrams deposited two days before it registers are delivered in order of arrival when it appears, open at the recipient, and are then absent from the holder. Nothing is delivered when a Deposit arrives, including when the recipient is present; with the holder willing, the recipient present throughout and the run below 32, it is delivered at the recipient's next appearance, which is its next accepted Register. There is no receipt from the holder. The depositor regains credit only when a datagram from the recipient that carries a larger `ack` opens at it; a smaller one never lowers its `a`. A Deliver lost on the way is not sent again.
43. An item is not delivered to the peer that deposited it. One appearance for two tags releases their items in the holder's order of arrival across both. With 40 items waiting, the run at zero and no acknowledgement returning, one appearance sends 32 and the next accepted Register from the recipient lets the rest go. An item whose recipient withdrew the tag before release stays.
44. A recipient with no current address for the pair, whose sealed debt reaches 32 while held datagrams open, seals a bare acknowledgement and deposits it with each usable holder that holds, whether or not it also starts a handshake; with 64 delivered in order it deposits two, carrying `ack` 32 and 64; with one of the 64 lost it deposits one.
45. With persistence disabled, a holder writes no held item to persistent storage and a restart empties the store. With it enabled, items are not readable in the clear, survive a restart and are delivered at the recipient's next appearance; time held is written at least hourly and at startup; each restart adds at least one hour, so an item restarted 168 times is gone. A crash between the release of a Deliver and the erasure of its item releases it again after the restart, and a copy that already opened at the recipient does not open again. A torn write of the store leaves every pair usable.
46. An endpoint with an unconfirmed pair record registers its tag, accepts a Meet for it and sends message 1 under the rendezvous probe; the record becomes confirmed when the first packet of the peer opens, including one that arrived through a holder. Nothing derived from a candidate record of spec 07 is registered.
47. A holder never sends a tag, an address or an inner packet to any peer other than a holder of a place for that tag, and never includes a tag it was given in a Register of its own. (By review, and by a test that searches everything a holder sends in a full run of the five traces.)
48. A packet from an endpoint with no pair record at the holder, including one that contains a registered tag in any position, causes no lookup of rendezvous tags and nothing sent. With an unknown wire tag it causes no AEAD operation; with a wire tag the holder expects and a body that fails to open, it changes no state.
49. A holder is usable for a tag only while the endpoint's run toward it is below 16. After a holder restarts, an endpoint that sends it only Registers every 30 seconds makes no Forward or Deposit for it from the 16th unanswered datagram, and uses no sealed counter for a datagram that then has no other destination.
50. Nothing of this file is in an end's persistent storage after any of the five traces.
51. (By review.) This file names no address, hostname, port or service, adds no cleartext field to any packet, and no rule depends on two endpoints agreeing on a time.

## What this file relies on in other spec files

- **Spec 01**, "Confirmation", says that an unconfirmed record may register its rendezvous tag. The meaning of the flags for this file is the table under "Who is asked"; spec 01's own definition of bits 1 and 2 is unchanged.
- **Spec 02** says that application data offered with no current session is sealed whether or not an initiation is pending. This file reads "something to send" as including a due Register with at least one tag and an accepted Meet, reads the run of a session as a number an endpoint may test, and reads Responder step 4 as covering a reply that has no destination. Spec 02's text on those three points is unchanged.
- **Spec 03** lists types `0x06` to `0x0B` in its type table as session-datagram types and delivers them to this file after its own bookkeeping. Their length rules are applied here, so a wrong length is "ignored", not "malformed". It notes the 1122-byte limit for a datagram that is to travel through a mutual peer, and that the content of a Deliver is received as a packet.
- **Spec 04** names the rendezvous probe as a third allowance of the send limit; places a never-heard entry of this file first in its removal order; lists a relayed message 1 as a fifth way an address stops being current; points to the two starts of an attempt defined here; uses this file's destination for a bare acknowledgement with no current address, by its carriage, before the most recently heard candidate; reads rule 3's offered datagram as "not sent on an addressed bearer"; counts a holder as another bearer and has an owed sealed acknowledgement deposited; and adds the relay holder case to "Believing a peer is reachable".
- **Spec 06** must choose padding for the six message sizes; must say whether the 16-byte difference between a Forward and its Deliver, the size of a Register (`31 + 16k` shows the number of tags) and the regular refresh are to be hidden; must bound the size of a message 1, since the rendezvous probe is limited in packets as the cold probe is; must leave a Deliver without padding of the holder's and have inner padding chosen before sealing, with content and padding together at most 1122 bytes; and its file bearer must treat a packet as this file does: no source address.
- **Spec 07**, "First contact", records that the hook is answered here, and that registering the new pair's tag with the introducer is evidence to it of installation. Spec 07 has still to say whether a packet kept for resending may be deposited again; as it reads, it is not.
- **`THESIS.md`** marks the open questions "Holding quotas" and "Multi-hop carry" as resolved by this file. No other thesis sentence is changed; "How this file meets the thesis, and where it does not" states each reading.

## Version 2 (`mdp2`) rendezvous notes

- **Rendezvous tag:** For v2 pairs, `T = KDF2(PS, "mdp2 rendezvous tag", "", 16)` (16 bytes, using HKDF-BLAKE2b-512; 128-bit quantum/Grover preimage margin; v1 uses `"mdp1 rendezvous tag"`).
- **Relay & holding fit:** Each v2 handshake Message 1 / Message 2 fragment is `840` bytes on the wire (spec 02), fitting cleanly inside the `1,153`-byte holder inner-packet limit (`Forward`/`Deposit` = `887` B, `Deliver` = `871` B) with no additional splitting.
- **Rendezvous probe budget:** `6` packets for v2 pairs (3 full 2-fragment Message 1 attempts; see spec 04).

### Labels defined for v2

| Label | Use |
| --- | --- |
| `mdp2 rendezvous tag` | v2 pair rendezvous tag (16 bytes, BLAKE2b-512) |
