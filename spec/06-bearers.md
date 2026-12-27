# MDP spec 06: Bearers

Status: **draft 6, MDP v2 (`mdp2`) LAN channel label, 840-byte handshake fragments, and QR Version 30-L capacity noted** · 2026-12-22

A bearer is whatever carries a packet from one endpoint to another. This file says what the rest of MDP needs from a bearer, defines the two bearers that version 1 has (UDP, and a file), sets how much padding a packet carries, and says what happens on a bearer that cannot carry a full packet.

Uses spec 01 for the pairing payload, spec 02 for sessions and the handshake, spec 03 for the packet, its padding field and the meaning of "opens", spec 04 for addresses and the send limit, and spec 05 for the holder, which is a bearer to the pair it serves.

## Requirements this file must meet

### From the thesis

| From the thesis | Consequence here |
| --- | --- |
| Rule 1, zero servers | No address, hostname or port is named. No bearer needs a third party that the specification names. |
| Rule 2, known peers only | A bearer never replies by itself. Whether anything is sent in return is decided by specs 02 to 05, after a packet opens. A network error report changes nothing. A file that does not open changes nothing and causes nothing to be sent. |
| Rule 3, pairwise identity | A bearer learns no identity. A file shows no pair, and two files of one pair cannot be linked by their bytes. No address kind or name is shared between pairs. |
| Rule 4, nothing recognizable | A bearer adds no byte of its own to a packet: no header, length, magic value or version. No port is fixed and no file name is fixed. What sizes and timing still show is stated under "What an observer or an examiner can tell". |
| Rule 5, bearer independence | The core sees a bearer only through the four things under "What a bearer is". A sealed packet is the same bytes on every bearer. |
| Rule 6, datagram first | A sealed datagram can be written to a file and opened later, with no session and no live path. **Bent in one place:** while the pair has a current session, application data is not written to a file, and that can last up to the rest of the session's hour ("Writing"). The owner accepted this cost. |
| Rule 7, islands are normal | The file bearer needs no network. Every refusal here is a state the application is told of, never a failure of the pair. |
| Rule 8, no clocks | Nothing here depends on a time of day. A file's timestamps belong to the file system and are never read. |
| Rule 9, no head | A file carries no version. The pair's version is the pair record's (spec 01). |
| Decision: carried inside UDP on IP networks | UDP is the first bearer. |
| Decision: no identifiers on the wire; datagrams travel inside ordinary-looking traffic | The first half is met. **The second half is not met by version 1**, as the thesis records in that decision row. A UDP payload and a file are bare bytes that look random from the first byte, which is the case the thesis rejects. See "Ordinary-looking traffic". |
| Limit: "A network operator can block it ... bearers must be many and replaceable" | The interface is the same for every bearer, so one can replace another. Version 1 has two, and only one of them crosses a network. |
| Milestone 3: "A second bearer, a file on a USB stick, carries the same datagram" | The file bearer. The file holds the same bytes that went to the holder. |
| Open question "Datagram format", resolved 2026-12-01: "A packet is never split" | A packet that does not fit is not sent on that bearer. Nothing is split. See "A bearer with a smaller limit". |

### From the other spec files

Every sentence in specs 01 to 05 and 07 that leaves something to this file is listed, with where it is answered.

| From | What this file owes | Answer |
| --- | --- | --- |
| Spec 01, "Encodings": "Where the payload ends is set by the bearer" | Where a pairing payload ends on a file or a cable | On a file: the payload is the whole file ("A pairing payload on a file"). On a cable: **not defined in version 1**; no milestone needs it. |
| Spec 01, "The channel": network bearers | Which bearers are network bearers | UDP is. The file is not. ("The bearers of version 1") |
| Spec 03, "Plaintext": "How much is decided per bearer" | The padding policy | "Padding". |
| Spec 03 and the thesis open question | A bearer with a smaller limit | No splitting. |
| Spec 04: a bound on the size of a message 1 | Cold probes are limited in packets, not bytes | A message 1 is exactly 139 bytes. |
| Spec 04: a path response and a path challenge together within three times one challenge | Padding must not break the send limit | Each is 139 bytes: 278 against 417. |
| Spec 04: padding "must not leave the challenge, the response and the sequence after a handshake at sizes that tell them apart from other packets" | The sizes 79, 79, 39, 47 or 59 mark a session start | **Met.** All six packets are 139 bytes, the size of every other small packet, so no size tells them apart. The exchange is still six packets of one size at fixed times, and that is not hidden. |
| Spec 04: which bearers are addressed and give a source address; address kinds for other bearers | | UDP is addressed and gives one. The file and the holder are not and give none. No new address kind is defined. |
| Spec 04: UDP rules on ports, sockets and network errors | | "UDP", unchanged. |
| Spec 05: padding for its six message sizes | | Seek and Meet are 139 bytes, as is a Register of up to 6 tags without optional padding. Forward, Deposit and Deliver are stated under "Padding". |
| Spec 05: say whether the 16-byte difference between a Forward and its Deliver, the size of a Register, and the regular refresh are hidden | | The 16-byte difference: **not hidden.** A Register: without optional padding, counts up to 6 share a size and counts from 7 have distinct sizes; optional padding can conceal the count. The refresh: **not hidden**; this file hides no timing. |
| Spec 05: bound a message 1; leave a Deliver without padding of the holder's; inner padding chosen before sealing, content and padding at most 1122 bytes | | "Padding", rules 3 and 4. |
| Spec 05: the file bearer treats a packet as spec 05 does: no source address | | "A file", rule 4. |
| Spec 07: padding for its four message sizes, and so the size of a kept packet | Sizes mark an introduction and link its two legs | All four are 139 bytes on both legs, and so is a kept packet. That the first endpoint answers with no human delay is timing and is **not hidden**. |

## What a bearer is

A bearer is whatever carries datagrams: UDP, a tunnel inside another protocol, a radio link, a file (thesis glossary).

The rest of MDP needs four things from a bearer and assumes nothing else about it.

1. **Send.** It takes one packet (spec 03: a byte string of 31 to 1200 bytes) and, if it is an addressed bearer, the address to send it to (spec 04).
2. **Receive.** It delivers one packet, exactly as sent, with the address it came from if the bearer is addressed and reports one, and with no source address otherwise.
3. **Addressed or not.** An addressed bearer has addresses in the sense of spec 04: a kind and bytes that only that bearer interprets. A bearer that is not addressed has no candidates, no current address and no send limit, and gives no packet a source address.
4. **Its limit.** The largest packet it carries, from 31 to 1200 bytes. The limit is known before a packet is made.

A bearer may lose, repeat, delay and reorder packets. It must deliver a packet whole or not at all, and must know where one packet ends and the next begins. It adds nothing to a packet and removes nothing from it.

A bearer never decides whether to send. Specs 02 to 05 decide that, and this file says for each bearer when it **will take** a packet (spec 04, "A packet that cannot be sent").

### The bearers of version 1

| Bearer | Defined in | Addressed | Source address | Limit | Will take a packet | Network bearer (spec 01) |
| --- | --- | --- | --- | --- | --- | --- |
| UDP over IPv4 or IPv6 | This file | Yes, kinds `0x01` and `0x02` | Yes | 1200 | When spec 04's send limit allows the address | Yes |
| A holder | Spec 05 | No | No | 1153 | As spec 05 says | Not applicable: a pairing payload is never a packet |
| A file | This file | No | No | 1200 | Only when the application asks for a file | No |

Spec 05 already treats a holder as a bearer without addresses, and nothing here changes it. It is listed so that the three can be compared.

No other bearer is defined, and no address kind other than `0x01` and `0x02`.

## UDP

This section defines address kinds `0x01` (UDP over IPv4) and `0x02` (UDP over IPv6) of spec 04.

1. **One packet per payload.** A UDP payload is exactly one MDP packet and nothing else. There is no framing, header, length or trailer. An endpoint MUST NOT place two packets in one payload or split one packet across payloads.
2. **The whole payload is the packet.** A receiver keeps UDP message boundaries and hands the complete payload to spec 03. A payload under 31 or over 1200 bytes is dropped before the tag table is consulted, with no reply. A receive that was truncated is dropped: the receiver uses the system's truncation report, or a buffer large enough to tell 1200 bytes from more than 1200. It never tries a prefix, a suffix or a second packet inside a payload.
3. **No fixed port.** This specification assigns no port number, and an implementation MUST NOT contain a default one. An endpoint binds to a port its user configured; failing that, to the port it had before a restart, if it keeps one and the port is free; failing that, to a port chosen by its operating system. A hint or a stored address that names this endpoint stops working when its port changes. An endpoint that wants to be found at them after a restart binds the same port again.
4. **Send from where it receives.** A packet for a peer leaves from the local address and port on which the endpoint receives, or would receive, that peer's packets at that address family. A NAT forwards return traffic only to the port the outbound packet left from. How many sockets an endpoint opens is its own choice; one socket for all peers is conformant. The port in an endpoint's own hints is the port of the socket on which it will receive that peer's packets.
5. **Source address.** The address reported to spec 04 for a received packet is the source IP address and source UDP port of the payload that carried it.
6. **Size.** With base IP headers and no options or extension headers, a 1200-byte packet makes an IPv6 packet of 1248 bytes (40 + 8 + 1200), inside the 1280 bytes every IPv6 link must carry, and an IPv4 packet of 1228 bytes (20 + 8 + 1200). This file does nothing for a path that cannot carry that.
7. **Network errors.** An error a socket reports because of a message from the network, such as a reset reported after an ICMP error, is ignored: the socket stays open and bound to the same port, and it is not a local change for spec 04.

A receiver applies no test of size other than rule 2. It does not test for the padding of this file.

## A file

A sealed datagram can cross a gap that no network crosses: on removable storage carried by hand, or as a file sent by any means that moves files. This section defines that bearer. It is not addressed, it works in one direction at a time, and it carries nothing back.

The endpoint never touches a file system. To write, it gives the application one packet as a byte string. To read, the application gives it a byte string. Everything below that speaks of a file, a name, a medium, reading or writing describes what the application, or the part of an implementation that stands between the endpoint and the file system, does with those byte strings; this file calls that part the reader or the writer.

### The container

There is none.

1. **One packet per file.** The whole content of a file is exactly one MDP packet and nothing else. There is no header, length, count, checksum, trailer or line ending, and nothing identifies the file as MDP. A writer MUST NOT place two packets in one file or split one packet across files. Several packets are several files.
2. **The whole file is the packet.** A reader takes the complete content of a file as one packet and hands it to spec 03. A file under 31 or over 1200 bytes is dropped before the tag table is consulted. A reader never tries a prefix, a suffix or a second packet inside a file. A reader need read no more than 1201 bytes of a file to know that it is too long, and need not pass the endpoint more.
3. **No name.** This specification assigns no file name, prefix, extension, directory name or media type, and an endpoint MUST NOT contain or require one. A name comes from the application or its user; a scheme an application uses to make names is as visible on the medium as a fixed name would be. A reader MUST NOT use a file's name, its timestamps or any other property of the file system to decide anything: two files with the same content are treated alike.
4. **No source address.** A packet read from a file has no source address (spec 04, "Address"). It adds no candidate, no `rx` and no recency, draws no path response, gives no validation success and starts no attempt under spec 04's rule 1. If it makes a session current (a message 2 that completes a pending initiation, or a session datagram that promotes a pending response), spec 05's "A second start" applies as it does to any packet with no source address. It is not a packet that "arrived through a holder" (spec 05): it sets no relay holder and gives up no address.

**Why one packet per file.** A file of several packets needs a way to find where each ends. Packets differ in length and nothing in a packet says how long it is, so the lengths would have to be written beside the packets, in the clear, where a reader with no key can use them to pass over packets that are not for it. One packet per file reuses an existing boundary and needs no framing. The file system already records where a file ends. Using it costs nothing and adds no byte. It is also what UDP rule 1 and spec 01 ("the payload bytes and nothing else") already do.

The cost is real and is stated: `n` datagrams are `n` files, and the number of files, their sizes and their names are visible to anyone who looks at the medium. An application that wants one object can put the files in an archive of its own choosing. That is outside this protocol, and the archive is then what an examiner sees.

### Writing

Only a sealed datagram that is not a handshake message is written to a file. A session datagram is useless once its session has gone, at most an hour later (spec 02), and a handshake message 1 read from a file is not answered (spec 05, "A message 1 with nowhere to send the reply"), so its sealed counter would be spent for nothing.

5. An endpoint MUST NOT hand the file bearer a session datagram or a handshake message.

The protocol does not decide what goes into a file. The application does, by one of two requests for a pair:

- **Data, with a file.** The application offers a datagram for the pair and asks for it as a file. If the pair has no current session, the datagram is sealed as specs 02 and 03 say for any application data offered with no session, within its data credit (`n < a + W`), with the padding of this file. The endpoint hands the packet to the application, and the application stores it as the whole content of a file. The same packet is also sent wherever specs 04 and 05 send that sealed datagram: to the current address, in a Deposit, in a Forward, or nowhere. All of these are the same bytes and use one sealed counter. The offer is an offer of application data like any other: with no current session it can start a handshake (spec 02), whose message 1 uses a counter of its own and goes where specs 04 and 05 send it. Asking for a file adds a destination; it removes none.
- **An owed acknowledgement, as a file.** The application asks for a file for the pair and offers no data. If the endpoint's sealed debt is `W / 2` or more and a counter is available (spec 03), it seals the bare acknowledgement it owes and hands that packet over. Otherwise it hands over nothing: the reason is nothing owed if sealed debt is below `W / 2`, and no credit if the debt is owed but no sealed counter is available.

A request can be refused for three reasons, and the endpoint tells the application which of the three it was: a current session, no credit, or nothing owed.

At these two moments, and at no other, the file bearer will take a packet in the sense of spec 04. So a datagram offered with a file is made even when no address and no holder would take it, and one offered without a file is governed by specs 04 and 05 alone. An endpoint never writes a file because a packet could not be sent another way.

6. The file bearer takes a packet only at a request of the application for that pair. An endpoint MUST NOT hand it a packet at any other time.

**Data offered with a file while the pair has a current session is refused.** Spec 02 sends application data on the current session, and a session datagram may not be written. The endpoint seals nothing, sends nothing on the session on account of this offer, and tells the application that the reason is a current session. The request for an owed acknowledgement is not refused on this account: a bare sealed acknowledgement is sealed whatever the session (spec 03).

The session ends as spec 02 says and in no other way: at one hour from its start; when the endpoint has sent 64 datagrams in it with none opened, which a refused offer does not count toward, and which cannot happen at all while the pair has no current address and no relay holder, since nothing is then sent; when the endpoint restarts, which ends its sessions with every peer; or at a resume, on a device that cannot count suspended time. So after a peer leaves, a file for it can be refused for up to an hour, and the application learns that the wait is over only by offering again. This file does not change spec 02 to shorten it. This bends core rule 6, "A live session is the fast case, not the foundation": a session, live or dead, can keep a sealed datagram from being written to a file for up to the rest of its hour. The owner accepted this cost.

When the datagram cannot be sealed for lack of credit, nothing is handed over and the application is told that the reason is no credit, as for any offer.

Once a packet has been handed over, the endpoint does not keep it. The application may store the file once or many times, on one medium or several. Each copy is the same packet, and only the first to be opened counts (spec 03). A write that fails leaves the application holding the bytes, and it may write them again. If the endpoint stops after the write that advanced its counter and before the application has the bytes, the counter is spent and the packet is lost, as a packet lost on any bearer is (spec 03, check 11); the application offers the data again and it is sealed at a new counter.

### Reading

The application hands the endpoint the content of a file. The endpoint handles it as rule 2 says and then as spec 03 handles any received packet.

7. **A file that does not open changes nothing.** A file that is too short or too long, a file whose first 8 bytes are no tag the endpoint expects, and a file whose tag matches and whose content fails to open each cause no change of any state, no packet on any bearer and no write to the medium. The endpoint tells the application only that nothing opened. It does not say which of the three it was.
8. **A reader never changes the medium.** The endpoint does not delete, rename, move, mark or rewrite a file it was given, whether it opened or not. Deleting a file after reading it is the application's decision.
9. **Order.** Files have no order. The endpoint processes each byte string as it is handed over, with spec 03's lookup and window at that moment. Order can matter: opening counter 127 first from `h` = 0 erases the entries of counters 0 to 62 (spec 03).
10. **Duplicates.** A file read twice, two copies of one file, and a file whose packet already arrived by another bearer do not open again: the opening consumed the matching entry. If another live entry has the same tag, its verification fails (spec 03). The reverse holds too: a packet that a holder delivers after the same bytes were read from a file is dropped.

A file that opens is processed as any packet with no source address. Spec 03 commits the receipt before the content is acted on, applies the `ack`, counts the debt, and delivers application data to the application. If opening it brings the sealed debt to `W / 2`, the acknowledgement is owed and is sent when some bearer will take it: at once in a Deposit where spec 05 says so, to an address where spec 04 allows it, or as a file when the application asks. So reading a file can cause a packet on a network, but only a file that opened can, and only the paired peer can make a packet that opens.

### No acknowledgement path

The file bearer needs no way back. A reader is not required to answer, and a writer learns nothing from writing.

Credit still needs a way back in the end. Spec 03 lets an endpoint seal application data only while `n < a + W`. A pair that exchanges files in one direction only, with nothing ever returning from the reader by any bearer, carries at most `W` = 64 datagrams and then stops: the writer is at `n = a + W` and is refused. An `ack` covers what the reader opened, not what the writer wrote. Any sealed or session datagram of the reader's that later opens at the writer restores credit as far as the reader has opened the writer's datagrams, by whatever bearer they came. Files that were lost before they were read are acknowledged by nothing. The writer's credit then returns only when a later packet of the writer's opens at the reader and the reader acknowledges that: over a network a handshake message 1 does it (spec 03, "When sending stops"); by file only a bare acknowledgement can, and the writer may seal one only when it owes one, after 32 of the reader's datagrams have opened at it. A pair that has only the file bearer and loses `W` files in each direction cannot recover and must pair again (spec 03).

### A pairing payload on a file

A pairing payload (spec 01) is not a packet and this bearer does not carry it. The two are separate operations that the application starts, and the endpoint never guesses which one a file is for.

- When a pairing payload is given on a file, the payload is the whole content of the file. It ends where the file ends. Spec 01's own test then applies: exactly `36 + L` bytes.
- The file is an authentic channel only as spec 01 says: carried by hand, from a known source, made for this ceremony. A file that arrived by a network is not one.
- A pairing payload handed to the reader of this section is a file of 36 to 100 bytes whose first 8 bytes are no expected tag, and is dropped. A packet handed to a ceremony is rejected by spec 01 unless its bytes happen to be a valid payload, in which case the ceremony fails to confirm.
- Where a payload ends on a cable is not defined here.

### A hostile file

Anyone can write a file. What each kind costs the reader:

| File | Cost to the reader | Effect |
| --- | --- | --- |
| Longer than 1200 bytes, of any size | Reading 1201 bytes | None. |
| Shorter than 31 bytes, or cut short | A table lookup if 31 bytes or more remain; a failed AEAD operation for each entry with that tag, if the tag is expected | None. The entry stays, so the whole packet still opens later (spec 03, step 2). |
| Random bytes, or a packet of a pair the reader is not in | A table lookup | None. |
| A million such files | A million reads and lookups | None. How many files an endpoint is handed is the application's decision; the endpoint keeps nothing per file. |
| A tag the reader expects, followed by other bytes | A failed AEAD operation for each entry with that tag | None. Making it needs the expected tag, which the genuine packet shows. |
| A copy of a genuine packet already opened | A table lookup and failed verification for any remaining entry with that tag | None. |
| A copy of a genuine packet not yet opened, written by a third party who captured it | What that packet costs by any route | It opens, once, and its content is the peer's and cannot be altered. The third party chose the moment, and so the order and the route: a high counter opened first can erase the entries of up to 63 lower counters still in transit (spec 03), and a message 1 read from a file is not answered, so the copy that would have been answered is dropped as a consumed tag. A replay of the same packet over UDP from a forged source can do as much. |
| A captured genuine handshake message 1 | The receipt of spec 03 | It opens and is not answered: it has no source address and did not arrive through a holder (spec 05). No Diffie-Hellman operation, no responder commit. |
| A captured genuine handshake message 2 | The receipt of spec 03 and the Noise processing | If the reader's initiation is pending, it completes. The session becomes current, the reader sends the session datagram spec 02 requires at once, and spec 05's second start can apply. Otherwise it is ignored (spec 02). |
| A captured session datagram | As any packet | It opens only while its session and its entry still exist. Types `0x04` to `0x0B` with no source address are ignored (specs 04 and 05). |
| A captured introduction message (types `0x10` to `0x13`) | As any packet | It opens, and spec 07 acts on it as it would by any bearer: spec 07 does not test a source address. |
| A file the reader's own endpoint wrote | A table lookup | None: an endpoint holds no tag of its own direction (spec 03). |

A file is data. Nothing in it is interpreted except as spec 03 interprets a packet.

## Padding

Spec 03 lets a sender add zero bytes after the content, inside the encryption, and leaves the amount to this file. A receiver cannot be told the amount in advance and accepts any (spec 03). So padding is a rule for senders only: a receiver opens whatever arrives and tests no size. Two endpoints still need it to work together, because spec 04's send limit counts real sizes: an endpoint that pads cannot answer one that does not, since its 139-byte response is over the 117 bytes that a 39-byte challenge from a new address allows. An endpoint that does not pad as this file says is not conformant. The rules below are requirements, for this reason and those given after them.

`FLOOR` is **139 bytes**.

1. **The floor.** Every packet an endpoint makes is at least `FLOOR` bytes. A packet that would be shorter is padded to exactly `FLOOR`.
2. **Nothing above the floor, except data and a Register.** A packet whose unpadded size is over `FLOOR` carries no padding. A packet whose unpadded size is `FLOOR` or less carries exactly the padding of rule 1. The two exceptions: an endpoint MAY add more padding to a packet that carries application data (type `0x01`) or a Register (type `0x06`), up to the limit of the bearers it is meant for.
3. **Chosen once, before sealing.** The padding of a packet is fixed when it is sealed and is part of its bytes on every bearer. A packet is never trimmed, padded again or sealed again for another bearer (spec 05, "Sizes"). The content and padding of a datagram that is to travel through a holder are together at most 1122 bytes.
4. **A Deliver has none.** A holder adds no padding to a Deliver (spec 05). A Deliver is the one packet rule 1 does not cover: its size is `inner + 31`, whatever the inner packet's size.

These rules bind every packet an endpoint makes, whichever bearer it goes to. They are not per bearer because a sealed packet is not: the same bytes can go to an address, into a Forward or a Deposit, and into a file, and which of them is not always known at sealing.

| Bearer | What the bearer adds | What the packet already has | Level |
| --- | --- | --- | --- |
| UDP | Nothing | Rules 1 to 3 | MUST |
| A holder: the inner packet | Nothing | Rules 1 to 3, within 1153 bytes | MUST |
| A holder: the Forward or Deposit around it | Nothing beyond rule 1; `inner + 47` is over `FLOOR` whenever the inner packet is at the floor | Rule 1 | MUST |
| A holder: the Deliver | Nothing | Nothing (rule 4) | MUST NOT pad (spec 05) |
| A file | Nothing | Rules 1 to 3, as sealed | MUST |

**Why 139.** It is the size of the largest packet whose format is fixed: a payload message of spec 07 with 64 bytes of hints, `8 + 7 + 16 + 8 + 100`. Every message of specs 02, 04, 05 and 07 whose length does not depend on a count or on a carried packet fits in it, and none of them is then longer than another:

| Packet | Unpadded | Padded |
| --- | --- | --- |
| Bare acknowledgement | 31 | 139 |
| Path challenge; path response | 39; 39, 47 or 59 | 139 |
| Handshake message 1 or 2 | 79 | 139 |
| Seek; Meet | 47; 55 or 67 | 139 |
| Introduction offer; commit; payload | 39 or 71; 71; 75 to 139 | 139 |
| Register of `k` tags | `31 + 16k` | 139 for `k` up to 6 (127 unpadded); `31 + 16k` from `k` = 7 (143) |
| Application data of `c` content bytes | `31 + c` | 139 for `c` up to 108; `31 + c` above |
| Forward or Deposit of an inner packet | `inner + 47` | 186 for an inner packet at the floor |
| Deliver of an inner packet | `inner + 31` | 170 for an inner packet at the floor; never padded |

A smaller floor would leave the introduction's payload messages longer than its other messages, which is the mark spec 07 asks this file to remove. A larger floor costs every small packet more and hides nothing further that this file sets out to hide.

**Why these are requirements and not advice.**

- Specs 04 and 05 bound what an endpoint can be made to send in packets, and say that the bound in bytes waits for this file. Rule 2 gives it: a handshake message 1 is exactly 139 bytes. A bound that an implementation may ignore is not one.
- The send limit of spec 04 is tested against real sizes. The sequences of spec 04 fit because every control packet is the same size (below). An endpoint that padded a response more than a challenge would find its own response forbidden.
- Padding hides what a packet is only if both ends do it. A 47-byte reply shows that the packet before it was a challenge, whatever size that packet was.

### What the floor does to the send limit

An eligible 139-byte opening at a noncurrent address adds 417 bytes of allowance, enough for three 139-byte control packets.

- **One challenge from a new address** (spec 04, "What one challenge pays for"): `rx` 139, allowance 417. A response and a challenge are 278. Spec 04's constraint is met: 278 ≤ 417. A second challenge brings the total to 417 and fits; a third (556) does not. Unpadded, the second did not fit (125 against 117).
- **Moving** (spec 04, "Moving"): the peer of the endpoint that moved is in the case above. If its first challenge is lost, its challenge at 1 second brings `tx` to 417 and is sent; the one at 3 seconds (556) is not. Unpadded, it could send no challenge after the first (125 against 117).
- **After a handshake** (spec 04, "After a handshake, both ends validate"): the responder has `rx` 139 after message 1 and sends message 2 (`tx` 139 of 417). The initiator has `rx` 139 after message 2 and sends a challenge (`tx` 139 of 417). The challenge opens at the responder: `rx` 278, allowance 834; it sends a response and a challenge (`tx` 417). If the responder had sent message 2 three times first, its `tx` is 417 + 278 = 695, within 834. The initiator's three challenges are 417, within 417.
- **A failed first attempt leaves nothing.** An initiator whose three challenges all went unanswered has `rx` 139 and `tx` 417. Unpadded it had `rx` 79 and `tx` 117 and could afford a second attempt (spec 04, check 21). Padded it cannot send that address anything, a message 1 included, until another packet opens from it. This is a cost of the floor: the ratio of a challenge to a handshake message was 39 to 79 and is now 1 to 1.

One sequence that can complete unpadded cannot start padded: the second validation attempt after a failed first (spec 04, check 21). After a handshake whose three challenges are all lost, both ends have spent what one packet allowed, and with no holder neither can send the other anything until one of them restarts or a packet from the peer opens. The other nominal worked exchanges complete padded. Checks 21, 24 and 26 state the changed validation counts for their fixtures. In other loss and retry cases, compute the count from the actual byte allowance: for example, a responder that sent message 2 three times before the initiator's challenge opened can still send its challenge at 1 second (`tx` 834 of 834), where unpadded it could not (362 or 374 against 354).

No build has a way to turn the padding of this file off. The checks of specs 04, 05 and 07, the milestone checks among them, are run once, with it, and state their sizes as padded under this file.

### What the bound on message 1 gives the other files

| Figure | Unpadded | With no bound (1200) | With this file |
| --- | --- | --- | --- |
| Spec 04: cold probes to one address per run | 3 × 79 = 237 | 3,600 | 3 × 139 = 417 |
| Spec 04: cold probes for one pair per run | 24 × 79 = 1,896 | 28,800 | 24 × 139 = 3,336 |
| Spec 05: one accepted Meet | 237 | 3,600 | 417 |
| Spec 05: a lying holder, first day of a run, no wait returned | 39 × 79 = 3,081 | 46,800 | 39 × 139 = 5,421 |
| Spec 05: a lying holder that returns the waits, a steady day | 5,760 × 79 = 455,040 | 6,912,000 | 5,760 × 139 = 800,640 |
| Spec 05: one Seek and the two Meets it draws | 47 in, 110, 122 or 134 out | | 139 in, 278 out |

A path challenge is also 139 bytes, so the figures spec 05 gives for challenges (1,521 and 224,640) become the same as those for message 1. The spec 05 figures keep spec 05's qualifications: each counts what goes to a named address from which nothing has opened, not everything a Meet starts; each is per holder and per run of the endpoint, on the earliest schedule; and each multiplies by the holders an endpoint chose, by a holder's own peers and by restarts. An unpadded Seek of 47 bytes from a non-conformant peer would still draw two Meets of 139.

### What padding hides, and what it does not

It hides sizes, and only some.

**Hidden from an observer of a link:**

- which of the fixed-format messages a small packet is: a handshake message, an acknowledgement, a challenge, a response, a Seek, a Meet, an introduction message, or data of up to 108 bytes;
- whether a Meet names an IPv4 or an IPv6 address (a path response names the address it is sent to, whose family the IP header already shows);
- how many tags a Register carries, up to 6;
- how many bytes of hints an introduction payload carries, and so the equal lengths that linked the two legs of an introduction.

**Not hidden:**

- **Timing.** Nothing in this file delays, batches or adds a packet. The handshake's resends, the challenges at 0, 1 and 3 seconds, the Register every 30 seconds, a Deliver that follows a Forward, and an introducer that answers at once are all as visible as before.
- **The number and direction of packets.** A session start is still two packets and then four.
- **That a small packet is exactly 139 bytes.** The floor replaces several sizes by one. A flow whose small packets are all 139 bytes is a pattern to anyone who has this specification. Padding makes the messages alike; it does not make the protocol look like something else.
- **The size of anything over the floor.** Application data of more than 108 content bytes shows its exact length unless the application pads it. A Register of 7 or more tags shows the number unless it is padded further. Register and data lengths are exact only in the absence of optional padding.
- **Relaying.** A Forward or Deposit is `max(139, inner + 47)` bytes and its Deliver is `inner + 31` bytes: 186 and 170 for an inner packet at the floor. Sizes do not determine types: application data of 139 or 155 content bytes makes direct packets of 170 and 186 too. The holder's legs are correlated by time and by a length difference of at least 16, exactly 16 when the incoming wrapper has no padding. A Deliver cannot be padded (spec 05), so this file does not pad the Forward to match.
- **A packet sent twice.** The same bytes are the same bytes.
- **Anything from the holder.** A holder sees every inner packet's size.

**What it costs.** Up to 108 bytes on each small packet: a bare acknowledgement grows from 31 to 139 bytes. A session acknowledges every eighth datagram, so on a stream of full packets the cost is about 1 percent; on a stream of small ones the floor is most of the traffic.

## A bearer with a smaller limit

A bearer carries the packets that fit its limit and no others. Nothing is split, by the bearer or by the core.

- A packet larger than a bearer's limit is not sent on that bearer. If no other bearer will take it, it is not made (spec 04, "A packet that cannot be sent").
- The limit is known before a packet is made (the fourth item of the interface). In version 1 there are two: 1200 bytes, and 1153 through a holder. An application that wants a datagram able to travel through a holder keeps its content to 1122 bytes (spec 05).
- A packet already sealed is never cut to fit (rule 3 of "Padding").

**Why no splitting.** This is the rule spec 05 already has: a holder is a bearer with a limit of 1153 bytes, and a larger packet does not travel through it. One rule for every bearer is less than two. Splitting a packet needs a header on each piece that says which packet it belongs to and where, which a bearer may not add (rule 4), or a second kind of plaintext with its own counters and its own store of pieces at the receiver, which is a reassembly protocol. The thesis names neither. Spec 03 already leaves the splitting of application data to the application, which knows what a piece means.

**What then cannot cross.** In version 1 both bearers of this file carry 1200 bytes, so the only smaller limit is the holder's.

## Ordinary-looking traffic

The thesis decides that datagrams "travel inside ordinary-looking traffic", because a wire that looks like pure noise can be filtered as easily as one with a header. It names tunnels inside WebRTC, QUIC or TLS, a local network and Bluetooth as possible bearers.

Version 1 does not do this, and no part of this file should be read as doing it.

- A UDP payload of this file is an 8-byte tag that looks random followed by AEAD output. From the first byte it is the "bare random bytes" the thesis rejects.
- A file of this bearer is the same bytes.
- Padding changes sizes. It does not give a packet the shape of another protocol.

The four milestones need UDP and a file and nothing else, so nothing else is specified. A later bearer is a later file. Nothing in specs 02 to 05 or 07 needs to change for it: they see a bearer only through the interface under "What a bearer is".

## What an observer or an examiner can tell

**Of a UDP flow:** everything spec 04 lists under "What an observer or an attacker on the path can still do", with the sizes replaced by those of "Padding". The flow is recognizable as MDP by an observer who has this specification: payloads with no structure, small ones of exactly 139 bytes, in the patterns of specs 04 and 05.

**Of a file,** by someone who holds the medium and has this specification:

- its length, from 31 to 1200 bytes and 139 or more if a conformant endpoint made it, and that every byte looks random. There is nothing to parse. From the medium alone a file cannot be shown to be an MDP packet; the parties listed below can show it. A medium that holds several files of exactly 139 random-looking bytes is a strong hint that it is one;
- its name, its place on the medium, its timestamps and the number of such files. These belong to the file system and the application. A name that says who a file is for says it to everyone;
- not which pair it belongs to, who wrote it, who it is for, its counter, its type, or whether two files are for the same pair. Each datagram has its own tag (spec 03);
- that two files are the same packet, if they are;
- nothing of its content, unless they also hold the recipient's device with the packet's entry still in it (below). Once the recipient has opened the packet, or its window has moved past it, the key is erased at both ends (spec 03), and a copy left on the medium can be opened by no one.

**By someone who also sees more:**

- An observer of the writer's network who recorded a sealed datagram sent to an address can match a file to it byte for byte, and so tie the medium to that flow. A copy inside a Deposit is encrypted again and cannot be matched on the wire.
- An observer of the writer's network sees whatever else the same offer caused, at the moment the file was made: the sealed bytes to an address, a Deposit or Forward to a holder, and the message 1 packets of a handshake the offer started. Writing a file is not silent on the network unless the pair has no candidate the send limit allows and no usable holder.
- A holder that was given the same packet in a Deposit can match a file to it, and so learns that the file belongs to that tag and that depositor.
- Whoever moves a file across a network (a mail, storage or messaging service) sees its length, when it moved and between which accounts, and can match it byte for byte with a copy on a medium, in a recorded flow or at a holder. That ties the pair to those accounts.
- A recipient's device seized before it read the file can open it: a receiver holds the keys of counters it has not yet opened (spec 03, "What a seized device reveals").

**About the reader:**

- The protocol writes nothing to the medium. An operating system may record that a file was read, and an application that deletes the files it opened shows which files were for this reader. Both are outside the protocol.
- A file that opens can cause a packet on a network soon after: an owed acknowledgement, or whatever the application does with the content. Someone who watches the reader's network and knows when the medium arrived can connect the two. A file that does not open causes nothing.

## Milestone 3, walked

`A` is the lo side. `A` and `B` are paired and have exchanged nothing since: `n` = 0 and `a` = 0 at `A`, and `B`'s window has entries for `A`'s counters 0 to 127. `C` is paired with both and holds (bit 2). `B` is away. `B`'s pairing payload carried no hints, so `A` has no candidate for `B`. `A` has no session and no relay holder for `B`, has registered the pair's tag `T` with `C`, and `C` is usable for `T` at `A`.

1. `A`'s application offers 100 bytes for `B` and asks for a file. `A` has no session with `B`, so the datagram is sealed: counter 0, unpadded 131 bytes, padded to 139 (rule 1). `A`'s state advances to `n` = 1 in one write, and then the packet is released three ways as the same bytes: to no address (there is no current address); to `C` in a Deposit of 139 + 47 = 186 bytes (spec 05); and to the application, which stores it as a file of 139 bytes named as the user likes.
2. The application offers 1169 bytes and asks for a file. The packet would be 1200 bytes: no padding (rule 2), and too large for a holder (1153). The file bearer will take it, so it is made: counter 1, `n` = 2. It goes to the file, 1200 bytes, and nowhere else. `C` now holds one packet under `T` from `A`; the medium holds two files.
3. `A` has no candidate and no relay holder for `B`, so it does not believe `B` reachable and starts no handshake. It has used 2 of its 64 data credits.
4. A day later `B`'s user plugs the medium in, and `B`'s application hands both files to the endpoint. `B` has no session with `A` and has heard nothing from `C` yet. The application handed over counter 0's file first, and it opens first. The receipt is committed: the entry is removed, `h` = 1, the forward range is 1 to 128, the sealed debt is 1. The 100 bytes are delivered to the application. Then counter 1: `h` = 2, the forward range is 2 to 129, the debt is 2, and 1169 bytes are delivered.
5. Neither packet had a source address. `B` has no candidate for `A` on their account, no `rx`, no current address and no session. The debt of 2 is below 32, so no acknowledgement is owed. `B` sends nothing. The files are still on the medium; `B`'s application deletes them or not.
6. Had `B` opened counter 1 first: `h` = 2, and counter 0 keeps its entry, as one of the `W` highest unopened counters below `h`. It still opens. With two files the order does not matter; order matters only when the files span more than `W` counters.
7. A day after that `B` reaches `C`, completes a handshake, registers `T`, and appears. `C` sends the held packet in a Deliver of 139 + 31 = 170 bytes. The Deliver opens in `B`'s session with `C` and is counted there as any session datagram of that session (spec 03). `B` hands the 139 inner bytes to spec 03 with no source address. Their tag has no entry: counter 0 was consumed in step 4. The inner packet is dropped at the lookup with no AEAD operation, nothing is sent on its account, and no state of the pair of `A` and `B` changes (rule 10).
8. Had the holder's copy arrived first, the file of 139 bytes would have been the one dropped, in the same way, and the file of 1200 bytes would still open.
9. `A` still has `a` = 0. It learns that anything arrived only when a datagram of `B`'s opens at `A`: `B`'s first sealed datagram to `A`, by any bearer, carries `ack` = 2. If `B`'s application wants to answer by file, it offers data with a file, and that datagram carries the `ack`. A request for an owed acknowledgement alone yields nothing here, because the debt is 2, and the application is told that nothing is owed.

The same datagram crossed by two bearers, `C` learned nothing from the file, the file showed no one which pair it was for, and the second copy changed nothing.

## What this file does not do

- No bearer other than UDP and a file. Tunnels inside WebRTC, QUIC or TLS, local networks, Bluetooth, radio links and a QR code are later files, each of which has to meet the interface here. None is designed here, and no address kind is reserved for any of them beyond what spec 04 already reserves.
- No ordinary-looking traffic. Version 1's packets and files are bare random-looking bytes.
- No hiding of timing, of the number or direction of packets, of sizes above the floor, or of relaying.
- No splitting and no reassembly. A packet that does not fit a bearer does not cross it.
- No path MTU discovery and no rule on IP fragmentation.
- No container for several packets in one file, and no archive format.
- No file name, extension, directory layout or media type.
- No discovery of media, no watching of a directory, and no automatic reading or writing of files. The application starts each.
- No deletion, and no record on the medium that a file was read.
- No acknowledgement, receipt or return path on the file bearer, and no repair of credit used up by files that were never read.
- No file of application data for a pair that has a current session, and none for a handshake message, a session datagram or an introduction message. Spec 07's messages are made by its own state and are not offered with a file.
- No carrying of a pairing payload as a packet, and no rule for a pairing payload on a cable.
- No way to turn the padding of this file off, in any build.
- No new plaintext type, key or label.

## Labels defined here

None. This file derives no key and defines no plaintext type.

## Checks

Each becomes a test in `tests/`. Checks 1 to 6 are the reviewed UDP checks.

1. Every UDP payload an endpoint sends is one packet of 31 to 1200 bytes with no byte before or after it, and a received payload is passed to spec 03 unchanged.
2. A payload of 30 bytes, of 1201 bytes, or holding two valid packets end to end produces no reply and opens nothing. A 1201-byte payload whose first 1200 bytes are a valid packet opens nothing, whatever the size of the receive buffer.
3. With no port configured and no kept port, an endpoint requests a port from the operating system. The source contains no port constant. An endpoint that keeps its port binds to it again after a restart while it is free.
4. Packets an endpoint sends to a peer leave from the local address and port on which it receives that peer's packets. Tested on a host with two local addresses of one family, with the peer's packets arriving at the one the system would not choose by default.
5. The address reported for a received packet equals the source address and port of its payload.
6. An ICMP port-unreachable aimed at the endpoint's socket leaves the socket open on the same port and causes no packet and no change of spec 04 state.
7. A file an endpoint's packet is stored in holds that packet and no other byte: its length equals the packet's length, from 31 to 1200. Two datagrams offered with a file yield two packets, never one object.
8. For the reader and writer of the reference implementation: a file of 30 bytes, of 1201 bytes, of 5,000,000 bytes, or holding two valid packets end to end opens nothing, changes no state and sends nothing; for the last three the reader reads no more than 1201 bytes. A 1201-byte file whose first 1200 bytes are a valid packet opens nothing. The endpoint itself, given a byte string of 30 or of 1201 bytes, opens nothing and changes no state.
9. By code review, the endpoint assigns no file name, prefix, extension, directory name or media type for packet files. For the reader and writer of the reference implementation: the same content opens, or fails to open, identically under any name, in any directory and with any timestamps, each case starting from the same receiver state.
10. A packet read from a file adds no candidate, changes no `rx` or recency, draws no path response, completes no attempt, starts none under spec 04's rule 1, sets no relay holder and gives up no current address. A handshake message 1 read from a file is consumed by spec 03 and is not answered: no message 2 is sealed and `r` is unchanged. A message 2 read from a file while its initiation is pending completes the handshake. If the pair then has no current address and a rendezvous candidate with probes left, an attempt toward it starts as spec 05's check 26 says.
11. The file bearer is handed only sealed datagrams of type `0x00` or `0x01`. Data offered with a file while the pair has a current session seals nothing, sends nothing on the session and tells the application that the reason is a current session. With no application request, no packet is handed to the file bearer, including when a datagram has no other destination and is therefore not made.
12. Data offered with a file, for a pair with no session, no candidate the send limit allows, and no holder, so that no handshake starts, is sealed and handed over, and uses one counter. After the packet is handed over, the endpoint's storage and buffers hold neither its bytes nor its key. With a usable holder that holds, the same bytes also go in a Deposit and one counter is used. A datagram whose packet is 1154 to 1200 bytes goes to the file and in no Deposit. At `n = a + W`, data offered with a file hands over nothing, uses no counter and tells the application that the reason is no credit.
13. For a pair with no session, no candidate the send limit allows and no usable holder: a request for an owed acknowledgement hands over one bare acknowledgement of 139 bytes when the sealed debt is `W / 2` or more and a counter is available, and hands over nothing and tells the application that nothing is owed when the debt is below `W / 2`. The same holds while the pair has a current session.
14. A file of random bytes, a file that is a packet of another pair, and a file with an expected tag and an altered body each open nothing, change no state, cause no packet on any bearer and no write to the medium, and are reported to the application in the same way. The unaltered packet still opens afterwards. A known tag miss and a forced tag collision are separate fixtures.
15. For the reader and writer of the reference implementation: after any read, whether or not it opened, the file is byte for byte as it was and no file has been added, removed or renamed by the endpoint.
16. A file read twice opens once. A packet read from a file and then delivered by a holder, and a packet delivered by a holder and then read from a file, each open once; the second, as a file or as the inner packet of a Deliver, does not open or cause a send; on a known tag miss it causes no AEAD operation, and on a collision ordinary lookup and verification apply; what the outer Deliver does in the holder's session is tested separately. Handed files for counters 0 and 1 of one pair, an endpoint opens both in either order. From `h` = 0, handed a file for counter 127 that the test sealed and then files for counters 0 to 62, it opens counter 127 and none of 0 to 62.
17. Every packet an endpoint makes, other than a Deliver, is at least 139 bytes. A bare acknowledgement, a path challenge, a path response with an empty, an IPv4 and an IPv6 `observed`, a handshake message 1 and 2, a Seek, a Meet of each address kind, each introduction message with hints of 0 and of 64 bytes, a Register of 1 and of 6 tags, and application data of 0 and of 108 bytes are each exactly 139 bytes when no optional padding is added. With no optional padding, a Register of 7 tags is 143 bytes and application data of 109 bytes is 140. Every padding byte is zero and inside the AEAD. A Forward and a Deposit are `max(139, inner + 47)` bytes: 186 for an inner packet of 139. A Deliver is `inner + 31` bytes. No build has a setting that changes the padding of this file.
18. The sequence of spec 04's "After a handshake, both ends validate" completes with `rx` and `tx` of 139, 278 and 417 as given under "What the floor does to the send limit", and no step exceeds its allowance. After one 139-byte challenge opens from a new address, with nothing else sent to that address, the endpoint sends a response and two challenges, 417 bytes, and no third challenge. After a move in which the peer's first challenge is lost, the peer sends its challenge at 1 second (`tx` 417 of 417) and none at 3 seconds. An initiator whose three challenges were unanswered, with `rx` 139, sends that address nothing more.
19. No handshake message 1 is larger than 139 bytes, on any bearer and inside any Forward. Three cold probes to one address are 417 bytes.
20. A packet sealed once is byte for byte the same in a UDP payload, as the inner packet of a Forward or Deposit, and in a file. No packet is padded again, trimmed or sealed again for a bearer. A datagram meant for a holder has content and padding of at most 1122 bytes.
21. A packet larger than a bearer's limit is not sent on it and is not split. If no other bearer will take it, no counter is used.
22. An endpoint receives and opens a packet of any size from 31 to 1200 bytes with any amount of valid padding, including a 31-byte bare acknowledgement and a 79-byte message 1 that the test seals. It applies no test for the floor. Opening is checked separately from what the content then does.
23. A pairing payload given as a file is accepted only if the whole file is a valid payload of `36 + L` bytes. The same file handed to the packet reader opens nothing. A packet of 139 bytes or more handed to a ceremony is rejected by spec 01's length rule and produces no pair record.
24. Milestone 3: the nine steps of "Milestone 3, walked" run as written, with the sizes, counters, windows and debts given there; the effects of the outer Deliver in step 7 are measured separately from those of its inner packet.
25. (By review.) This file assigns no address, hostname, port, file name or service, adds no cleartext byte to any packet on any bearer, and no rule depends on a time of day.

## What this file relies on in other spec files

- **Spec 01** needs no change. Its sentence "Where the payload ends is set by the bearer (spec 06)" is answered for a file; for a cable it stays open.
- **Spec 02** needs no change. This file reads "sends on its current session" as leaving no application data for the file bearer while a session is current; a bare sealed acknowledgement is not affected.
- **Spec 03** needs no change. "A sender MAY add any amount of padding within the packet limit. How much is decided per bearer (spec 06)" is now decided: the amount is this file's, for every bearer. Its statement that unpadded a bare acknowledgement is 31 bytes and a handshake message 79 stands.
- **Spec 04**: its sentence that this file "must not leave the challenge, the response and the sequence after a handshake at fixed sizes" now ends "at sizes that tell them apart from other packets" (owner decision, 2026-12-01). Its bound on cold probes is 417 and 3,336 bytes. Its checks state padded sizes. Three of its worked statements have a different count padded, and say so: a second challenge to a new address fits (check 26); a second validation attempt after a failed first does not (check 21), so no second attempt follows a failed first one after a handshake; the peer of a moved endpoint can afford its challenge at 1 second (check 24). A request for a file counts as a bearer that will take the packet in "A packet that cannot be sent". Rule 4 and check 10 here agree with its "Order of processing".
- **Spec 05**: its three sentences "until spec 06 bounds the size of a message 1" now give 417 bytes per Meet, 5,421 for the first day and 800,640 for a steady day, with its qualifications. Its traces and checks state padded sizes. Its "No file bearer" bullet is answered here, and rule 4 inherits its "A second start".
- **Spec 07**: a kept packet, and a final retry, is 139 bytes. Its checks state padded sizes. Its messages are not written to files; one read from a file is acted on as one from any bearer.
- **`THESIS.md`** records in its decision row on identifiers that the four milestones meet only the first half, and marks splitting resolved (2026-12-01).

## Version 2 (`mdp2`) bearer notes

- **Handshake fragment size.** Each v2 PQ-hybrid handshake message is carried as two `840`-byte sealed packets (spec 02), fitting within the `1,200`-byte UDP limit, the `1,153`-byte holder relay limit, and the file bearer's `1,200`-byte limit.
- **LAN discovery channel.** For v2 pairs, RFC 2365 private LAN discovery derives its multicast group and mirrored ports using domain-separation label `"mdp2 lan channel"` (v1 uses `"mdp1 lan channel"`).
- **QR code capacity.** A v2 pairing Offer or Answer (`1,605` to `1,669` bytes, spec 01) fits in a single byte-mode QR code at error-correction level `L` (Version 30-L for 0 hints; higher versions up to 64 hints). Clients switch error correction to `L` for payloads above 400 bytes and keep `M` for short v1 payloads.
