# MDP: Mutual Datagram Protocol — Thesis

Nov 30, 2026

## Thesis

An application that needs servers needs someone to pay for them, and whoever pays ends up shaping the product. MDP removes the servers: devices exchange sealed datagrams only with peers they already share a secret with, using nothing but each other. That makes it a third choice beside TCP and UDP.

The premise is the author's: the need to monetize is the most corrosive force in social media. An audience, or influence, should not be something money alone can buy. The consequence is technical: an application with no infrastructure bill has no forced reason to monetize, and no operator exists to sell reach.

MDP is that foundation and nothing more: a protocol, not a platform or an app. The test of both the name and the design is that an engineer can ask "TCP, UDP or MDP?" and mean it.

## What MDP is

MDP, the Mutual Datagram Protocol, delivers sealed datagrams between two endpoints that share a secret, wherever those endpoints currently are.

"Mutual" carries two meanings. The relationship is mutual: both ends hold the secret and both agreed to it. And every job a server would do is done by a mutual peer, an endpoint paired with both parties.

| Property | TCP | UDP | MDP |
| --- | --- | --- | --- |
| Addressed to | An IP address and port | An IP address and port | A peer you share a secret with |
| Unit | Byte stream | Datagram | Sealed datagram |
| Delivery | Reliable and ordered | Best effort | Best effort; may be held and carried |
| Who can reach you | Anyone | Anyone | Known peers only; others get silence |
| Survives an address change | No | No | Yes |
| Needs both ends online together | Yes | Yes | No |
| Finding a peer that moved | Left to the application, usually solved with servers | Left to the application, usually solved with servers | Built in, done by mutual peers |

To an application, MDP is a peer of TCP and UDP: it is what you open instead of a TCP or UDP socket. On the wire it is carried, not native.

```mermaid
flowchart TD
    APP["Application chooses a transport"]
    TCP["TCP<br/>Reliable stream to an address"]
    UDP["UDP<br/>Datagrams to an address"]
    MDP["MDP<br/>Sealed datagrams to a known peer"]
    IP["IP network"]
    BEARER["Any bearer<br/>UDP over an IP network<br/>Tunnels inside WebRTC, QUIC or TLS<br/>Local network or Bluetooth<br/>A file or a QR code"]
    APP --> TCP
    APP --> UDP
    APP --> MDP
    TCP --> IP
    UDP --> IP
    MDP --> BEARER
```

On IP networks MDP travels inside UDP. Elsewhere it travels over any link that can move a datagram.

## Core rules

Nine rules define MDP. Every later design choice has to satisfy all of them, and each is written so it can be checked.

1. **Zero servers.** The specification names no address, hostname, DNS lookup, bootstrap list, relay service, push service, certificate authority or time server. No endpoint is required, special or trusted.
2. **Known peers only.** An endpoint exchanges datagrams only with peers it shares a secret with. Anything else gets no reply at all.
3. **Pairwise identity.** No global identifier exists. Each relationship has its own secrets, and names are local labels.
4. **Nothing recognizable on the wire.** No magic bytes, version banner, stable identifier, service name or fixed port. The name MDP never appears in a packet.
5. **Bearer independence.** The core never assumes what carries it. A datagram may cross UDP, a radio link or a USB stick.
6. **Datagram first.** The base unit is a sealed datagram that can wait. A live session is the fast case, not the foundation.
7. **Islands are normal.** A disconnected group keeps working. "Peer unreachable" is a state, not an error.
8. **No clocks.** Freshness comes from counters and nonces. Nothing depends on two devices agreeing on the time.
9. **No head.** No update authority and no mandatory upgrade exist. Versions are negotiated per pair, and the specification stays small enough to reimplement.

## How it works

Two endpoints pair once, then find each other again for as long as both keep the secret. The design, in the order it happens:

1. **Pair.** First contact is physical. Two endpoints exchange key material in person, and each stores a pair secret with separate keys per direction.
2. **Handshake.** The stored secret authenticates a fresh Diffie-Hellman exchange, and sessions are discarded after a fixed time, so a stolen device cannot decrypt a recording of any session that has ended. The first packet is a sealed datagram, checked with one table lookup and one AEAD verification before any Diffie-Hellman operation. A packet that fails gets no reply.
3. **Send.** Each datagram is encrypted and authenticated, and carries a rotating tag derived from key material established at pairing and a counter. A key that seals a waiting datagram is used once and erased, and the stored pair secret cannot derive it again. The receiver precomputes the next few tags per peer, so finding the right key is one lookup. An observer sees no stable identifier.
4. **Learn addresses.** An endpoint behind NAT does not know its public address. Each peer reads the source address off an authenticated packet and echoes it back. An endpoint keeps a short list of candidate addresses per peer, local and observed.
5. **Move.** After landing on a new network, an endpoint tells the peers it has active sessions with. A peer adopts the new address only after a fresh challenge and response on that path. Until then it sends at most three times what it received from that address.
6. **Meet again through a mutual peer.** When both ends moved, or one sits behind NAT, neither can reach the other directly. Both register a rendezvous tag, derived from their pair secret, with peers willing to hold it. A mutual peer holding the tag tells each side where it last saw the other, and both send at once.
7. **Relay and carry.** When no direct path opens, a mutual peer forwards the ciphertext. When the recipient is absent, a mutual peer holds the datagram until it appears. The carrier cannot read it, and any change to it is detected.

```mermaid
sequenceDiagram
    participant A as Endpoint A (moved)
    participant C as Mutual peer C
    participant B as Endpoint B (moved)
    A->>C: 1. Registers the rendezvous tag
    B->>C: 2. Registers the same tag
    C->>A: 3. Where it last saw B
    C->>B: 3. Where it last saw A
    A-->>B: 4. Both send at once, which opens both NATs
    B-->>A: 4. Both send at once, which opens both NATs
    A->>B: 5. Challenge and response, then datagrams flow directly
```

C learns that two of its peers share a tag and nothing more. It never holds their secret, and it drops out once they connect.

A new peer can also be added without meeting. A mutual peer relays fresh public keys between two of its peers, so an honest introducer never holds the resulting secret. The two compare a short code over any other channel, which exposes an introducer who swapped the keys.

## Decisions and reasons

Thirteen choices are settled. Each is listed with its reason and with what it replaced.

| Choice | Reason | Rejected |
| --- | --- | --- |
| **Carried inside UDP** on IP networks | TCP ties a connection to one address pair and resists NAT traversal. Most NATs and firewalls drop a new IP protocol number. | TCP; a native IP protocol |
| **A sealed datagram is the base unit** | A session needs both ends online with a live path at the same moment. A datagram can cross gaps. | A tunnel or session as the primitive |
| **Best-effort delivery** in the core; control messages retransmit; reliable streams are optional above | A transport that retransmits, run over a layer that also retransmits, makes two timers fight. | Reliable delivery in the core |
| **Pairwise secrets only** | One compromised relationship exposes no other, and two peers cannot link an endpoint by its keys. | One global identity key per device |
| **A tag derived from the pair secret** names a peer to third parties | Identity stays pairwise, and knowing the tag is the authorization to ask. | A global device identifier |
| **Addresses are observed by peers** and validated by challenge before use | A device behind NAT cannot know its public address. An unvalidated claim can aim traffic at a victim. | Self-declared addresses |
| **Hints are first-hand only**, probes are small and bounded, failure is silent | A wrong or lying peer then costs a few small packets and cannot multiply across the network. | Forwarding hearsay; replying to unauthenticated packets |
| **Counters and nonces** give freshness | No time server exists, and a microcontroller may start with no clock. | Timestamps |
| **The stored secret authenticates an ephemeral exchange** | A stolen device must not unlock recorded traffic. | The stored secret as the traffic key |
| **The introducer relays public keys**, and a short code confirms | An introducer that creates the secret holds a copy for every pair it introduces. | The introducer hands out the secret |
| **No identifiers on the wire**; datagrams travel inside ordinary-looking traffic | A recognizable wire can be filtered, and so can one that looks like pure noise ([USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi)). The four milestones meet the first half only: their bearers, UDP and a file, carry bare random-looking bytes, and ordinary-looking traffic is left to later bearers (`spec/06-bearers.md`). | A fixed header or magic number; bare random bytes |
| **Hard to stop before hard to map** | Indirection can be added later as relaying. Bearer independence has to be in the core from the start. | Hiding the peer graph first |
| **The name is MDP and is never transmitted** | It reads beside TCP and UDP, and it costs nothing to change because no packet carries it. | A brand word as the name |

## What MDP guarantees and what it does not

MDP makes stopping it cost effort per endpoint. It does not make stopping it impossible, because whoever controls a network or a device can always stop it there.

### Holds by construction

- **Nothing to seize.** No server, registry, bootstrap list or index exists.
- **Nothing to crawl.** Endpoints are silent to strangers and have no global identifier, so an outsider cannot enumerate them.
- **Damage stays one hop wide.** A seized device exposes its own peers and nothing beyond them.
- **Carriers cannot read content.** A relaying or holding peer handles only ciphertext.
- **No infrastructure bill.** Every function is performed by the participants' own devices.

### Does not hold

| Limit | Why | Consequence |
| --- | --- | --- |
| A network operator can block it | Any bearer can be filtered | Bearers must be many and replaceable |
| A network operator can map it | Every direct link is a visible flow between two addresses | Content is hidden; who talks to whom is not. Flow records plus one seized device let a state walk the graph |
| Two endpoints that both block inbound traffic cannot start alone | They need a third endpoint both can reach, or a shared local network | Some peers must be reachable: a home router that opens a port, or a public address |
| A backgrounded phone app goes dark | Mobile systems suspend it, and push services are servers | On phones, reconnecting on wake is the common case |
| A seized device exposes local history | Stored addresses and introduction records are an audit trail | Keep them minimal, optional and encrypted at rest |
| A peer you chose to trust can betray you | The protocol authenticates keys, not people | Whether a person is who they claim stays a human judgment |

### Limits of the thesis itself

- Infrastructure cost is one reason applications monetize. It is not the only one.
- Money can still pay real people to post or forward. MDP removes the seller of reach, not the buyer.
- Server platforms provide discovery, moderation at scale and always-on phone delivery. Whether people accept losing those is unproven.

## Protocol versus application

The protocol supplies mechanisms that must be identical everywhere, and applications supply policy.

| In the protocol | In applications |
| --- | --- |
| Pairing and the handshake | Who a user chooses to pair with |
| Tags, datagrams and address validation | Names, aliases and profiles |
| Rendezvous, relay and holding by mutual peers | Whether a peer may be listed to others, which that peer must opt into |
| The introduce primitive and its short code | When to offer or accept an introduction |
| Capability flags: accepts inbound, will relay, will hold | Feeds, groups, resharing and moderation |
| Counters and replay protection | What history is kept on the device |

The split exists so every application gets the safe version of each mechanism, and a pairing made in one application works in another.

## Prior art

No single mechanism in MDP is new. The combination and the hard rules are.

| Existing work | What it already does | Where MDP differs |
| --- | --- | --- |
| WireGuard, QUIC connection migration, IKEv2 MOBIKE | Keep a secure session alive when an address changes | MDP needs no reachable server end and no live session |
| [Host Identity Protocol](https://www.rfc-editor.org/subjects/hip/) with [rendezvous servers](https://rfc-editor.org/rfc/rfc8004) | Separates identity from address and keeps mobile hosts reachable through rendezvous servers | MDP has no global identity and no designated rendezvous server |
| ICE, the NAT traversal used by WebRTC | Gathers local and observed addresses and opens a path through NAT | MDP gets observed addresses and signaling from peers, with no STUN or TURN service |
| Noise Protocol Framework | Handshake patterns for parties that already hold each other's keys | Used as a building block, not replaced |
| [Briar](https://code.briarproject.org/briar/briar/wikis/A-Quick-Overview-of-the-Protocol-Stack) | Pairs in person, [introduces contacts through a contact](https://code.briarproject.org/briar/briar-spec/-/raw/master/clients/Introduction-Client.md), runs no message servers | Briar's transports are Tor, Wi-Fi and Bluetooth, so its internet reach depends on Tor |
| Secure Scuttlebutt | Offline-first social feeds gossiped between peers | It uses global key identities, and relay servers for internet reach |
| [DTN Bundle Protocol](https://rfc-editor.org/rfc/rfc9171) | Stores, carries and forwards data across gaps | MDP carries only between paired peers and has no global endpoint names |
| Friend-to-friend networks | Connect only to peers the user trusts | MDP is a transport for any application, not a storage or publishing network |

MDP belongs to the friend-to-friend class of networks. Its distinguishing rules are strictly pairwise identity, zero designated infrastructure, and datagrams that can wait.

## Open questions

Eleven design problems were open when this thesis was written. Six are now resolved and marked below. The other five remain open.

- [x] Pairing ceremony: a QR code, a short code with a password-authenticated exchange, or local network discovery? **Resolved 2026-11-30:** one method, a mutual exchange of fresh public keys over a channel the two people control (QR codes, a cable, a carried file). A short code was reviewed and dropped: on a shared network it requires replying to strangers, which rule 2 forbids, and on a private link the key exchange already works without it. See `spec/01-pairing.md`.
- [x] Datagram format: the field layout, the maximum size, and how a large payload is split across small bearers. **Resolved 2026-11-30; splitting resolved 2026-12-01:** a packet is an 8-byte tag plus sealed content, 31 to 1200 bytes; see `spec/03-datagram.md`. A packet is never split: a bearer does not carry a packet larger than its limit; see `spec/06-bearers.md`.
- [x] Tag window: how many future tags to precompute, and how two peers recover when their counters drift apart. **Resolved 2026-11-30:** a window of 64, with every datagram carrying an acknowledgement that keeps the two ends inside each other's windows. Two ends that both run out of credit with nothing in transit cannot recover and must pair again; see `spec/03-datagram.md`.
- [x] Holding quotas: how much a peer stores for others, for how long, and what stops storage abuse. **Resolved 2026-11-30:** a holder keeps at most 64 packets per rendezvous tag and depositing peer, 256 per depositing peer and a total it sets itself (4096 by default), each for at most 7 days. Only a paired peer can deposit, and one peer's deposits never displace another's; see `spec/05-rendezvous.md`.
- [x] Multi-hop carry: one hop through mutual peers only, or further, and with what limit? **Resolved 2026-11-30:** one hop through a mutual peer only, in version 1; see `spec/05-rendezvous.md`.
- [x] One person, several devices: one identity across devices, or each device paired separately? **Resolved 2026-11-30:** each device pairs separately. Linking devices into a person is an application concern.
- [ ] Lost or stolen device: how peers learn to drop a pairing when no global revocation exists.
- [ ] Groups: how an application builds many-party messaging from pairwise links.
- [ ] Phones: how much reachability is acceptable while the app is in the background.
- [ ] Reliable streams: write a small stream layer, or carry an existing one inside MDP datagrams?
- [ ] Reference language: one portable core in C or Rust, or a faster prototype first?

## Starting the project

Four milestones prove the thesis in order of risk, each on real devices.

1. **Two endpoints, one network.** Pair by pasted key material, complete the handshake, exchange sealed datagrams over UDP, and survive one side changing its address.
2. **A mutual peer.** Add a third endpoint. Two endpoints behind separate NATs find each other through it by rendezvous tag, with relay as the fallback.
3. **Datagrams that wait.** The mutual peer holds a datagram for an absent endpoint and delivers it later. A second bearer, a file on a USB stick, carries the same datagram.
4. **Introduction.** One endpoint introduces two of its peers, and they confirm a short code.

Milestone 1 needed the pairing, datagram format and tag window questions answered; they are. Each milestone ends with a test that fails if a core rule is broken.

A starting layout for the `MDP/` folder:

| Path | Holds |
| --- | --- |
| `THESIS.md` | This document |
| `spec/` | One file per mechanism: conventions, pairing, handshake, datagram and wire tags, addresses and mobility, rendezvous with relay and holding, bearers, introduction |
| `ref/` | The reference implementation |
| `tests/` | One check per core rule |

## Glossary

Fourteen terms carry fixed meanings in this document.

| Term | Meaning |
| --- | --- |
| Bearer | Whatever carries datagrams: UDP, a tunnel inside another protocol, a radio link, a file |
| Datagram | A self-contained sealed message that needs no connection and may wait in transit |
| Endpoint | Anything that holds pair secrets: a device-wide service or a single application |
| Holder | A peer that stores rendezvous tags or waiting datagrams for others |
| Introduction | Pairing two endpoints remotely through a mutual peer |
| Island | A group of endpoints cut off from the rest but still working among themselves |
| Mutual peer | An endpoint paired with both of two other endpoints |
| Pair secret | Key material shared by exactly two endpoints, with separate keys per direction |
| Pairing | The exchange that creates a pair secret, in person or by introduction |
| Peer | An endpoint this endpoint is paired with; also called a known peer |
| Relay | A mutual peer forwarding ciphertext live between two endpoints |
| Rendezvous tag | A value two peers derive from their pair secret and register with others so they can be found |
| Short code | A few digits or words both endpoints display after an introduction, compared to detect interference |
| Wire tag | A rotating value on each datagram that tells the receiver which pair secret applies |

## Sources

- [How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi), USENIX Security 2023
- [Briar Introduction Client specification](https://code.briarproject.org/briar/briar-spec/-/raw/master/clients/Introduction-Client.md)
- [Briar: a quick overview of the protocol stack](https://code.briarproject.org/briar/briar/wikis/A-Quick-Overview-of-the-Protocol-Stack)
- [RFC 8004: Host Identity Protocol Rendezvous Extension](https://rfc-editor.org/rfc/rfc8004)
- [RFC 9171: Bundle Protocol Version 7](https://rfc-editor.org/rfc/rfc9171)
