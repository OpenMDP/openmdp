/**
 * The shapes the app receives from the MDP node.
 *
 * They are the app's view of the types generated from `ref/mdp-ffi` into
 * `modules/react-native-mdp` (same names, same fields), with two changes
 * made in one place, `src/mdp/node.ts`:
 * - integers are `number`, not `bigint` (peer handles, ids and counters stay
 *   far below 2^53), except an introduction's handle, which is a random
 *   64-bit number and is kept exact as a decimal string;
 * - an event is `{ type, ...fields }`, not the generated `{ tag, inner }`, so
 *   a `switch (event.type)` narrows it.
 *
 * Event names match `mdp-demo`'s (`ref/mdp/src/bin/mdp-demo.rs`), so app logs
 * and PC logs read alike.
 */

/** A peer, as the node names it: a number with no meaning outside this device. */
export type PeerHandle = number;

/** An introduction in progress, as the node names it: a random 64-bit number, as a decimal string. */
export type IntroHandle = string;

/** The node's id for one line handed to `send`; its outcome arrives as an event. */
export type SendId = number;

/** "address:port", IPv4 or IPv6. */
export type SocketAddress = string;

/** Who says the six digits aloud and who checks them (spec 07). */
export type IntroRole = 'say' | 'check';

/**
 * How a line reached this device. `direct`, `relay` and `held` are inferred,
 * not reported by the core (core-api.md, gap V1); `file` is known: the line
 * came from a file the person opened (`MdpNode.fileIn`, spec 06).
 */
export type Via = 'direct' | 'relay' | 'held' | 'file';

/** Every event the node reports through `NodeListener.onEvent`. */
export type NodeEvent =
  | { type: 'Bound'; addr: SocketAddress; keptPort: boolean }
  | { type: 'Ready'; pairs: PeerHandle[]; refused: PeerHandle[] }
  | { type: 'Paired'; peer: PeerHandle }
  | { type: 'Sent'; peer: PeerHandle; id: SendId }
  | { type: 'NotSent'; peer: PeerHandle; id: SendId; reason: string; waits: boolean }
  | { type: 'HandshakeStarted'; peer: PeerHandle }
  | { type: 'Session'; peer: PeerHandle }
  | { type: 'SessionEnded'; peer: PeerHandle }
  | { type: 'Validated'; peer: PeerHandle; addr: SocketAddress }
  | { type: 'Delivered'; peer: PeerHandle; text: string; from?: SocketAddress; viaInferred: Via }
  | { type: 'FileWritten'; peer: PeerHandle; len: number }
  | { type: 'FileRefused'; peer: PeerHandle; reason: string }
  | { type: 'FileRead'; opened: boolean }
  | { type: 'Stopped'; peer: PeerHandle }
  | { type: 'Holder'; peer: PeerHandle; holders: PeerHandle[] }
  | { type: 'IntroOffered'; peer: PeerHandle; handle: IntroHandle }
  | { type: 'IntroCode'; peer: PeerHandle; handle: IntroHandle; code: string; role: IntroRole; instruction: string }
  | { type: 'IntroEnded'; peer: PeerHandle; handle: IntroHandle; why: string }
  | { type: 'IntroInstalled'; handle: IntroHandle; peer: PeerHandle }
  | { type: 'Rebound'; addr: SocketAddress }
  | { type: 'NoRoute' }
  | { type: 'Resumed' }
  | { type: 'EventsDropped'; count: number }
  | { type: 'Error'; what: string };

export type NodeEventType = NodeEvent['type'];

/** One candidate address of a peer, with its counters (as `mdp-demo`'s `/status`). */
export type CandidateStatus = {
  address: SocketAddress;
  rx: number;
  tx: number;
  coldProbes: number;
  rendezvousProbes: number;
};

/** One peer in `Node.status()`. Carries no name: names are the app's, kept in its settings. */
export type PeerStatus = {
  peer: PeerHandle;
  /** Protocol version (`2` for post-quantum hybrid X25519 + ML-KEM-1024, `1` for legacy). */
  version: number;
  confirmed: boolean;
  willRelay: boolean;
  /** The peer offered to hold for this device (the will-hold flag). */
  willHold: boolean;
  session: boolean;
  handshakePending: boolean;
  currentAddress?: SocketAddress;
  believedReachable: boolean;
  /** Storage failed for the pair; it is stopped. */
  stopped: boolean;
  /** The holders chosen for this pair. */
  holders: PeerHandle[];
  /** Those of them usable now. */
  usableHolders: PeerHandle[];
  /** The holder currently relaying for this pair, if any. */
  relayHolder?: PeerHandle;
  sealedNext: number;
  sealedAcknowledged: number;
  sent: number;
  delivered: number;
  handshakes: number;
  sessions: number;
  validated: number;
  /** Lines waiting in the outbox. */
  waiting: number;
  candidates: CandidateStatus[];
};

/** What `Node.status()` returns. */
export type NodeStatus = {
  /** The bound address and port, or none while there is no route. */
  bound?: SocketAddress;
  followsRoute: boolean;
  peers: PeerStatus[];
  heldForOthers: number;
  eventsDropped: number;
};

/** What the node does for its peers as a holder (spec 05). The node does not store it: given at every start. */
export type ServicePolicy = {
  /** Forward packets between two peers that cannot reach each other. */
  relay: boolean;
  /** Keep packets for a peer that is away. Off erases what is held at once, also at a start. */
  hold: boolean;
  /** The most items held in all; lowering it erases the newest over it at once. */
  maxHeldItems: number;
  /** Held items are also stored, so that a restart keeps them. */
  keepAcrossRestart: boolean;
  /** The most bytes forwarded in an hour, for all peers and for each. None: no limit. */
  relayBytesPerHour?: number;
  relayBytesPerHourPerPeer?: number;
};

/** What `Node.serviceStatus()` and `Node.setServices()` return. The counts are of this run. */
export type ServiceStatus = {
  /** The policy in force. */
  policy: ServicePolicy;
  heldItems: number;
  heldBytes: number;
  registeredPeers: number;
  relayedPackets: number;
  relayedBytes: number;
  /** Packets dropped because of a limit on forwarding. */
  relayRefused: number;
  itemsTaken: number;
  itemsReleased: number;
  /** Stored items could not be read or erased: none is taken until a restart. */
  holdingFailed: boolean;
};

/** What `Node.pairingStart()` returns. The ceremony's secrets stay in Rust. */
export type PairingOffer = {
  /** The raw payload, for a byte-mode QR code (spec 01, "Encodings"). */
  payload: Uint8Array;
  /** The same payload as text, for typing by hand. */
  text: string;
};

/** What `Node.pairingCompleteText()` / `pairingCompleteBytes()` returns.
 * For v2 PQ pairing, when this device scanned the peer's Offer, `answer` must
 * be displayed back to the other device so it can finish pairing. */
export type PairingResult = {
  peer: PeerHandle;
  answer?: PairingOffer;
};
