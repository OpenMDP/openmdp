# MDP spec 08: Messages (optional layer)

Status: **draft 2, ready to implement** · 2026-12-27

This file defines one way to send whole messages over MDP: splitting, confirming, resending and naming the application a message is for. Two programs that both use it can exchange messages whatever language each is written in.

It is optional and sits above the core. A message datagram is ordinary application data (spec 03, type `0x01`). Nothing in specs 00 to 07 changes, and an endpoint that does not use this file is still a complete MDP endpoint. The owner approved it as an addition on 2026-12-27. The thesis already places reliable delivery outside the core and allows it above.

## Requirements this file must meet

1. A message arrives whole or not at all.
2. A message is offered to the application once for as long as the receiver remembers its id, whatever is lost, repeated or reordered.
3. The sender learns that the receiving application took the message, or refused it, once an answer can travel. "What can wait" lists when it cannot.
4. Every message datagram can travel through a mutual peer (spec 05).
5. The layer never by itself ends a session, and its parts and receipts never use up the sealed credit of a pair. Handshakes that it asks for do use that credit: see "What can wait".
6. What a peer can make a receiver store is bounded.
7. No clock is compared between the two ends (core rule 8).

## Terms

- **Message:** an application name and 0 or more bytes of data.
- **Body:** the bytes that are split into parts.
- **Part:** a piece of a body, carried in one datagram.
- **Receipt:** the receiver's answer about one message.
- **Unfinished:** a message the sender has started, has not cancelled, and for which it has no final receipt.
- **Run:** spec 02's count for the current session: datagrams of any kind sent in it in a row with none opened in it.
- `n` and `a`: the sender's next sealed counter, and the largest acknowledgement it has received (spec 03).

## Constants

| Name | Value | Reason |
| --- | --- | --- |
| Format | `0x02` | `0x01` is used by an older private format. |
| `PART` | 1100 bytes | 1122 (the most that fits through a mutual peer, spec 05) less the 22-byte header. |
| `PARTS_MAX` | 256 parts | A body of at most 281,600 bytes, and a receipt bitmap of at most 32 bytes. A judgment. |
| `WINDOW` | 12 parts per peer | Below `W / 4` = 16, the run at which a holder stops being usable (spec 05), and above the 8 new parts that draw a receipt. |
| Quiet run | 32 | `W / 2`: half the run at which spec 02 discards a session. |
| Quiet probe | 3 minutes | At most 20 in the hour a session lasts: 32 + 20 = 52, below `W`. |
| Offline parts | 32 parts per message | A body of at most 35,200 bytes. |
| Offline credit | 40 for parts, 48 for final receipts | Limits on `n - a`. Above the 32 at which spec 03 makes a silent peer acknowledge, and 16 below the 64 at which the application can seal nothing. |
| `OPEN_MAX` | 8 messages per peer that are not yet accepted or refused | At most 2,252,800 bytes of parts per peer. A judgment. |
| `UNFINISHED_MAX` | 64 messages per peer | A sender keeps at most 18,022,400 bytes of bodies per peer. |
| `REMEMBER` | the last 1024 finished ids per peer | See "Repeats". |

`W` is 64 (spec 03). Integers are big-endian. Every time in this file is measured on the endpoint's own timer.

## Body

```
body = name_length (1) || name || data
```

`name` is the **application name**: 1 to 64 bytes from `a-z`, `0-9`, `.`, `-` and `_`. It says which application at the receiver the message is for. There is no registry. A developer SHOULD use a name under a domain they control, such as `com.example.chat`, so that two applications do not pick the same one.

The length of `data` is what remains of the body. Its meaning belongs to the application. With a one-byte name it is at most 281,598 bytes, and at most 35,198 where there is no session.

## Datagrams

The first byte of the content is the format and the second the kind.

```
Part    = 0x02 || 0x01 || id (16) || part (2) || parts (2) || bytes
Receipt = 0x02 || 0x02 || id (16) || status (1) || detail
```

- `id`: 16 bytes from the operating system's CSPRNG, new for every message. A resend uses the same id.
- `parts`: the number of parts, 1 to `PARTS_MAX`. `part` counts from 0 and is less than `parts`.
- `bytes`: every part but the last carries exactly `PART` bytes. The last carries 1 to `PART`. The body is the parts in order of `part`.

| `status` | Meaning | `detail` |
| --- | --- | --- |
| `0` | Incomplete | A bitmap of `ceil(parts / 8)` bytes. Bit `i mod 8` (lowest first) of byte `floor(i / 8)` is 1 if part `i` has arrived. Unused bits are 0. |
| `1` | Accepted | None |
| `2` | Refused | A 1-byte reason |

Accepted and Refused are **final**. The reasons are `1` (not wanted) and `2` (too large). A receiver MUST use reason `1` both for an application name it does not know and for one that does not take messages from this peer. A sender treats an unknown reason as `1`. An application that is installed and not running is not unknown: its message waits.

Content and padding together are at most 1122 bytes for every datagram of this layer.

A datagram whose first byte is not `0x02` is not of this layer and is left to the application. Other application data on the same pair MUST NOT begin with `0x02`. A datagram that begins with `0x02` and breaks a rule of this section, or has an unknown kind or status, is dropped without an answer. The sender of a message tests the length and unused bits of its bitmap. A receipt for a message that is not unfinished is ignored.

Both ends must have chosen this layer. Nothing detects whether a peer uses it: an endpoint whose peer does not gets no receipts.

## Sending

A sender keeps at most `UNFINISHED_MAX` unfinished messages per peer. A body that needs more than `PARTS_MAX` parts is refused to the application and nothing is sent.

A part or receipt counts as sent or sealed only if the endpoint made a datagram for it. A part that was not made is offered again after the wait.

Only the latest receipt for a message counts. An earlier one no longer does, so what a receiver has lost is sent again.

**The wait** is kept for each message. It is 2 seconds at first and doubles at each resend to at most 60 seconds. It returns to 2 seconds only when a receipt shows a part as arrived that no receipt had shown, or when a session becomes current. It starts again when a receipt for the message arrives.

A message that must survive a restart of the sender is stored, with its id and its place in the order of messages started, before its first part is sent. After a restart the sender treats it as not yet sent. The same data sent under a new id is a new message and can be offered twice. An implementation that does not store messages MUST say so.

### With a current session

The sender sends parts of its `OPEN_MAX` oldest unfinished messages only.

1. It sends the parts that the latest receipt for the message does not show, lowest first. Of the parts it has already sent in the current session, it sends at most `WINDOW` again in any 2 seconds, over all messages and besides those of rule 3.
2. At most `WINDOW` parts per peer, over all messages, may be **outstanding**. A part is outstanding from the moment it is sent in the current session until a receipt shows it as arrived, its message ends or is cancelled, or a receipt for its message arrives 2 seconds or more after it was sent. An outstanding part is sent again only by rule 3.
3. If no receipt for a message arrives within the wait, the sender sends one part of it again: the lowest that the latest receipt does not show, or part 0 if that receipt shows them all. This part may be sent when the window is full.
4. While the run is 32 or more, the sender sends one part every 3 minutes, over all messages, chosen as in rule 3, and nothing else of this layer, until the run restarts. The first goes 3 minutes after the run reached 32.

### With no current session

An absent peer cannot answer, and each datagram costs a sealed counter.

1. A part is sealed only while `n < a + 40`, and a final receipt only while `n < a + 48`. A message of more than 32 parts waits for a session. Parts of the oldest message go first. The parts of a message need not all fit at once.
2. Each part is sealed once. After the wait it may be sealed again if `a` is greater than the counter it was last sealed at and no final receipt has arrived. The peer has then opened that datagram or a later one, so a part or the receipt was lost, or the application has not taken the message. Parts not yet sealed go first, then those sealed longest ago.
3. The bitmap of an earlier receipt is not used, because no new one can correct it.
4. An unfinished message, or one waiting to start, counts as something to send to the peer (spec 02), whether or not a part may be sealed. The endpoint therefore starts a handshake, and seeks (spec 05), when those files allow. Doing so seals no part.

When a session becomes current, the sender follows "With a current session" within all its limits. Of each message among its `OPEN_MAX` oldest that it has sealed parts of, it first sends one part, chosen as in rule 3, and sends the others only when a receipt for the message arrives or by rule 3.

### Ending

- A final receipt ends the message. The sender tells the application which one it was.
- The application may cancel. The sender then sends no more of that message. The receiver may still have accepted it.
- The layer never gives up by itself, and says so to the application as "waiting", not as an error (core rule 7).

### What can wait

- **The peer restarted or left.** A message can wait until the sender's session ends, at most an hour after it began, before it is sent in a new session or left with a holder.
- **No session, and the peer seals nothing.** A lost part or receipt is repaired only after `a` rises. A sender that has used its offline credit also waits for that. Spec 03 makes a silent peer acknowledge only after it has opened 32 datagrams, and the peer's own handshake message clears that count even if it is lost. The message then waits until the peer sends something or a session exists. One datagram from the peer may not be enough to repair a message of many parts.
- **More than 32 parts and never a session.** The message waits for ever.
- **No session, and an application that does not take its messages.** Each acknowledgement that passes a part can let the sender seal it again after the wait. Where the peer opens 32 or more parts each time, these repeats themselves draw the next acknowledgement, so the sealing can go on while the messages are not taken, at first after 2 seconds and later at most once a minute for each part. A lost acknowledgement can stop it.
- **No path for longer than a session, and no mutual peer.** How two ends find each other again is the work of specs 02 and 04, and the layer adds nothing to it. For as long as those files leave both ends silent, the message waits.
- **Handshakes that go on without success.** Each handshake that this layer asks for costs 2 sealed counters in version 2. While no acknowledgement passes the last attempt, each new one through spec 02's closed start gate doubles the wait for the next. The gate does not limit their number. Where a holder keeps reporting the peer as present, no handshake completes and nothing opens that raises `a` enough, they can take `n - a` from 40 to 64 and above. In simulated runs it stood at 64 after 6 hours in the fastest case, where the peer had a message too, and after 3 days in the others. The application can then seal nothing until `n - a` is below 64 again. In a session, once there is one, it can still send. In the runs with a fault of 7 days, the next handshake came 4.4 days after the path returned, and the messages then finished. The return of the path alone does not promise a handshake: specs 02 to 04 decide when one starts.
- **A peer that is also a holder.** The run is shared with everything else sent in the session, such as the Registers of spec 05. If that peer goes away, the parts of this layer can make the run end the session sooner than Registers alone would. The end by the run also gives up the peer's address (spec 04). If the path returns only after that and there is no mutual peer, the message waits for as long as specs 02 and 04 leave both ends silent, although the outage was shorter than an hour.

## Receiving

A part is tested in this order.

1. Its form, by "Datagrams".
2. If its id is remembered as finished, the final receipt is owed again.
3. If the message is open and `parts` differs from the entry's, or the part has arrived before with other bytes, the datagram is dropped and the first one kept.
4. A receiver may set a lower size limit than `PARTS_MAX`. It refuses a larger message on its first part, reason `2`. This needs no entry.
5. A part of a new message opens an entry, if fewer than `OPEN_MAX` are open for the peer. If none is free, the incomplete entry that has gone longest without a new part is erased, if that is 10 minutes or more, and the new one opened. Otherwise the part is dropped without an answer, and the sender's later resend tries again.

When every part has arrived, the body is checked. A malformed body, and a name that "Datagrams" says to refuse, is refused with reason `1` and not offered. Any other message is offered to its application **with its id**, once: a repeat that arrives while the application decides does not offer it again.

An entry stays open until the message is accepted or refused, also while a complete message waits for its application.

**Accepted is sent only after the application has taken the message.** Taking means that the application has made the whole message its own. To take each message once, that write is keyed by peer and id, and is one transaction with the record that the message was accepted. Where the application has its own store, it stores the peer and id with the message in one transaction. After a crash it can be offered the message again. It recognises the id and reports the message as taken, without taking it again. Without either, a message can also be taken twice after a crash.

### When a receipt is sent

| Event | Receipt |
| --- | --- |
| The message is accepted or refused | Final |
| A part of a finished message arrives | The same final one |
| A part of an open message that has already arrived arrives again, while the receiver has a current session | Incomplete |
| A new part arrives that does not complete the message, while the receiver has a current session, and 8 new parts have arrived since the message's last receipt, or none has been made for it in the last second | Incomplete |

A datagram causes at most one receipt. A receipt is never answered. An Incomplete receipt that cannot be made is dropped.

A **final** receipt is owed until it is made. At most one is owed for each message at a time. It is made as soon as the limits under "Sending" allow, and again only for a part that arrived after it was last made. It is no longer owed when its outcome is forgotten ("Repeats"). If a restart lost the outcome, the sender may still be waiting, and its resend is then a new message to the receiver. With no current session only final receipts are sent.

## Repeats

A receiver remembers the ids and outcomes of the last `REMEMBER` finished messages per peer, in the order they finished. A repeat does not renew one. An implementation may keep more, up to a limit of its own.

A sender MUST NOT start a new message to a peer while an unfinished one is older than the last 512 messages it started to that peer. An id is therefore still remembered whenever its sender resends it, unless the receiver lost its memory in a restart.

This does not cover a copy that arrives late. A datagram sealed with no session can be kept by a holder for 7 days or longer, and in a file for any time. If the receiver has forgotten the outcome before it arrives, its message can be offered again. An application that cannot bear this puts its own number in its data.

The memory MUST survive a restart if the application needs each message once. An implementation that keeps it only in RAM MUST say that a message can be offered twice after a restart.

## Order

Messages may be offered in any order. An application that needs an order puts a number in its data, takes each message when it is offered, and puts them in order itself. Eight messages left waiting for an earlier one keep that one out.

## Several applications on one endpoint

A pair has one writer (spec 03, "Persistence and copies"). Applications that share a pair therefore share one endpoint, for example in one local program that serves them all, and the application name says which of them a message is for. How they talk to that program is local and not part of this file.

The name is not a permission. Any program that can use the endpoint can send under any name.

Eight messages that one application leaves waiting stop the messages of the others from that peer. A program that serves several applications avoids this by storing messages and taking them itself. In a session, a ninth message also waits at the sender until one of the eight before it ends, even if the receiver has taken them all and only their final receipts were lost.

## What each party can see and do

- **An observer** sees more datagrams for a longer message, and resends. The header is inside the encryption.
- **A mutual peer** that relays or holds sees the number, size and time of packets, as for any application data. A burst of 12 parts leaves a peer that is also a holder usable if its run was below 4.
- **The peer** learns the application name and that the application took the message. "Accepted" is the peer's statement and proves nothing more. It tells the sender that the receiver was running, which some applications will not want to show their user. Equal refusal reasons do not hide how long an answer took, or that another name was accepted.
- **A hostile peer** can fill `OPEN_MAX` entries of its own and no other peer's. It can draw one receipt per part, and by false bitmaps make a sender repeat parts, at most `WINDOW` in 2 seconds besides those of rule 3. The limits on memory are per peer.

## What this file does not do

- No streams, order, priorities or progress across messages.
- No groups. A message goes to one peer.
- No files larger than `PARTS_MAX` parts. An application cuts them into several messages.
- No commands. Receiving a message runs nothing.

## Checks

1. Each message datagram is at most 1122 bytes of content and padding, for every body size from 2 bytes to the largest.
2. A body of `PART`, `PART + 1` and `PARTS_MAX * PART` bytes arrives unchanged. One byte more is refused to the application.
3. With 30% loss from a fixed schedule, repeats and reordering, at most 64 messages unfinished at once and a session that lasts, each of 1000 messages is offered exactly once and its receipt ends it, with an application that takes at once and with one that takes 3 seconds later. A message of 100 parts under way is taken once, also when the receiver loses its open entries in the session, and when the receiver restarts and a new session follows.
4. With the receiver gone and nothing else in the session, a sender makes at most 52 datagrams of this layer in the hour and the session is not ended by its run. After an outage of 3 and of 30 seconds in a session, a message of 40 parts each way finishes in the same session, at most 4 minutes after the path returns.
5. With no session, no part is sealed at `n >= a + 40` and no receipt at `n >= a + 48`, with both ends sending 60 messages at once, with messages started and cancelled, with a sender that restarts, and with a refused message of 32 parts. The application can still seal in all these cases.
6. A message sent through a holder to an absent peer is offered once, and its receipt ends it. With one of 32 deposits lost and ten later messages from the sender, all finish. With nothing later, the message waits, and two later messages from the peer end the wait. With one of 32 final receipts lost and ten later messages from the sender, all finish and none is offered twice.
7. A lost final receipt is repeated and the message is not offered again, also when a receipt had shown every part, and after a restart when the memory is stored.
8. An unknown application name and an unwanted one give the same status and reason.
9. A ninth message is dropped while eight are open, and arrives after one ends. With eight that never complete, it arrives after 10 minutes.
10. For each fault for which "Datagrams" or receiving rule 3 says that a datagram is dropped, and which a receiver can detect from the content and its own message state, reading that content requests no part or receipt and changes no message state. A well-formed part that completes a malformed body is refused with reason `1` and not offered. What the core's opening of its datagram allows, such as an owed final receipt when `a` rises, still happens. A peer that sends 100 bitmaps a second, all parts shown and none shown in turn, draws at most `WINDOW` repeats in 2 seconds besides those of rule 3.
11. Test vectors made by an independent Python program are read and written byte for byte by every language package.
12. Two online ends with no session and only a message of 33 parts waiting get a session, and the message finishes.
13. A 256-part message in a session, with no loss, parts in order, a round trip below 2 seconds and an application that takes at once, is sent in at most 300 parts.
14. Parts sealed with no session, as many as the credit allows, are unanswered when a session starts: all their messages finish and the session is not ended by its run.
