/**
 * The one place the app talks to `@openmdp/react-native`: the TypeScript bindings
 * that uniffi-bindgen-react-native generates from `ref/mdp-ffi`.
 *
 * `startMdpNode` starts the Rust node and returns an `MdpNode`: the same
 * commands with the app's types (`./types.ts`). Everything that crosses is
 * converted here and nowhere else: `bigint` to `number` (an introduction's
 * handle, which can exceed 2^53, to a decimal string), the generated
 * `{ tag, inner }` enums to `{ type, ...fields }`, and a `NodeError` to an
 * `Error` with a readable message.
 *
 * Threads. `onEvent` runs on the JS thread; the node's dispatcher thread
 * waits while it runs, its driver thread never does, so a slow `onEvent`
 * delays later events but not the network. Commands are synchronous: each
 * waits for one round of the driver's loop (about 100 ms at most).
 */
import {
  FileRefusal,
  IntroRole as RustIntroRole,
  Node,
  NodeError,
  NodeEvent as RustNodeEvent,
  NotSentReason,
  type ServicePolicy as RustServicePolicy,
} from '@openmdp/react-native';

import type { IntroHandle, NodeEvent, NodeStatus, PairingOffer, PairingResult, PeerHandle, SendId, ServicePolicy, ServiceStatus, Via } from './types';

/** The commands the app gives the node. Mirrors `Node` in `ref/mdp-ffi`. */
export interface MdpNode {
  stop(): void;
  status(): NodeStatus;
  pairingStart(): PairingOffer;
  pairingStartV1(): PairingOffer;
  pairingCompleteText(text: string): PairingResult;
  /** The raw bytes a QR code carried (spec 01, "Encodings"). */
  pairingCompleteBytes(payload: Uint8Array): PairingResult;
  pairingCancel(): void;
  send(peer: PeerHandle, text: string): SendId;
  setHolders(peer: PeerHandle, holders: PeerHandle[]): boolean;
  acceptIntroduction(handle: IntroHandle): boolean;
  refuseIntroduction(handle: IntroHandle): boolean;
  compareIntroduction(handle: IntroHandle, matched: boolean): PeerHandle | undefined;
  removePair(peer: PeerHandle): boolean;
  /**
   * A line as a file (spec 06): the packet to store as the whole content of
   * one file. Throws, with the reason, if the node hands over none (for
   * example `CurrentSession`: the pair has a session; offer again later).
   */
  fileOut(peer: PeerHandle, text: string): Uint8Array;
  /** The content of a file: whether it opened. Its line arrives as a `Delivered` event (`viaInferred: 'file'`). */
  fileIn(content: Uint8Array): boolean;
  networkChanged(): void;
  /**
   * Changes what this device serves its peers as a holder, and returns what
   * results. What the policy no longer allows to be held is erased by then.
   */
  setServices(policy: ServicePolicy): ServiceStatus;
  serviceStatus(): ServiceStatus;
}

/** A v2 Offer as text: its first three bytes are 2, the flags, 0 (spec 01). */
const OFFER_TEXT = /^Ag[AEIMQUYc]A/;

/** Called by the node for every event, in order. */
export type OnNodeEvent = (event: NodeEvent) => void;

/** Where the node keeps its files: absolute paths, from `mdp-platform`. */
export type NodeFiles = {
  /** The pair store (secrets). Created by the store itself. */
  storeDir: string;
  /** The sandbox directory that holds it: the store syncs no directory above (gap S1). */
  storeRoot: string;
  /** An app file outside the store: the UDP port kept across restarts. */
  portFile: string;
};

/** `mdp-demo`'s handshake timers, so the phone and the PC behave alike. */
const INITIATION_TIMEOUT_MS = 30_000n;
const GATE_WAIT_MS = 60_000n;

/**
 * Opens the store, binds and starts the node, serving its peers as a holder
 * by `policy` from the start. The policy decides what becomes of the
 * messages an earlier run held: one that does not keep them erases them.
 * With relay and hold off this is `Node.start`. Throws if any of it fails.
 */
export function startMdpNode(files: NodeFiles, onEvent: OnNodeEvent, policy: ServicePolicy): MdpNode {
  const node = call(() =>
    Node.startWithServices(
      { ...files, initiationTimeoutMs: INITIATION_TIMEOUT_MS, gateWaitMs: GATE_WAIT_MS, allowLegacyV1Introductions: false },
      toRustPolicy(policy),
      { onEvent: (event) => onEvent(toEvent(event)) },
    ),
  );
  const big = BigInt;
  return {
    stop: () => node.stop(),
    status: () => numbers(call(() => node.status())) as NodeStatus,
    pairingStart: () => {
      const offer = call(() => node.pairingStart());
      return { payload: new Uint8Array(offer.payload), text: offer.text };
    },
    pairingStartV1: () => {
      const offer = call(() => node.pairingStartV1());
      return { payload: new Uint8Array(offer.payload), text: offer.text };
    },
    pairingCompleteText: (text) => {
      const res = call(() => {
        if (!OFFER_TEXT.test(text)) return node.pairingCompleteText(text);
        node.pairingCancel(); // One side shows an Offer, the other answers it.
        return node.pairingRespondText(text);
      });
      return {
        peer: Number(res.peer),
        answer: res.answer ? { payload: new Uint8Array(res.answer.payload), text: res.answer.text } : undefined,
      };
    },
    pairingCompleteBytes: (payload) => {
      const res = call(() => {
        if (payload[0] !== 2 || payload[2] !== 0) return node.pairingCompleteBytes(payload.slice().buffer);
        node.pairingCancel();
        return node.pairingRespondBytes(payload.slice().buffer);
      });
      return {
        peer: Number(res.peer),
        answer: res.answer ? { payload: new Uint8Array(res.answer.payload), text: res.answer.text } : undefined,
      };
    },
    pairingCancel: () => node.pairingCancel(),
    send: (peer, text) => Number(call(() => node.send(big(peer), text))),
    setHolders: (peer, holders) => call(() => node.setHolders(big(peer), holders.map(big))),
    acceptIntroduction: (handle) => call(() => node.acceptIntroduction(big(handle))),
    refuseIntroduction: (handle) => call(() => node.refuseIntroduction(big(handle))),
    compareIntroduction: (handle, matched) => {
      const peer = call(() => node.compareIntroduction(big(handle), matched));
      return peer === undefined ? undefined : Number(peer);
    },
    removePair: (peer) => call(() => node.removePair(big(peer))),
    fileOut: (peer, text) => new Uint8Array(call(() => node.fileOut(big(peer), text))),
    fileIn: (content) => call(() => node.fileIn(content.slice().buffer)),
    networkChanged: () => node.networkChanged(),
    setServices: (next) => numbers(call(() => node.setServices(toRustPolicy(next)))) as ServiceStatus,
    serviceStatus: () => numbers(call(() => node.serviceStatus())) as ServiceStatus,
  };
}

/** The byte limits are 64-bit in the bindings; the number of items is not. */
function toRustPolicy(policy: ServicePolicy): RustServicePolicy {
  const big = (n: number | undefined) => (n === undefined ? undefined : BigInt(n));
  return {
    ...policy,
    relayBytesPerHour: big(policy.relayBytesPerHour),
    relayBytesPerHourPerPeer: big(policy.relayBytesPerHourPerPeer),
  };
}

/** The bindings' `Via` is a numeric enum in this order. */
const VIA: Via[] = ['direct', 'relay', 'held', 'file'];

function toEvent(event: RustNodeEvent): NodeEvent {
  // An introduction's handle is random over 64 bits: a `number` would round
  // it, so it goes straight to a decimal string and never through `Number`.
  const fields: Record<string, unknown> = Object.fromEntries(
    Object.entries('inner' in event ? event.inner : {}).map(([key, v]) => [
      key,
      key === 'handle' && typeof v === 'bigint' ? v.toString() : numbers(v),
    ]),
  );
  // Enums are numbers in the bindings and words in the app.
  if (RustNodeEvent.Delivered.instanceOf(event)) {
    fields.viaInferred = VIA[event.inner.viaInferred];
    delete fields.data; // The same bytes as `text`; the app shows text only.
  }
  if (RustNodeEvent.IntroCode.instanceOf(event)) {
    fields.role = event.inner.role === RustIntroRole.First ? 'say' : 'check';
  }
  if (RustNodeEvent.NotSent.instanceOf(event)) {
    fields.reason = NotSentReason[event.inner.reason];
  }
  if (RustNodeEvent.FileRefused.instanceOf(event)) {
    fields.reason = FileRefusal[event.inner.reason];
  }
  return { type: event.tag, ...fields } as NodeEvent;
}

/** A copy of `value` with every `bigint` made a `number`. */
function numbers(value: unknown): unknown {
  if (typeof value === 'bigint') return Number(value);
  if (Array.isArray(value)) return value.map(numbers);
  if (value instanceof ArrayBuffer || value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([key, v]) => [key, numbers(v)]));
}

/** Runs a node call; a `NodeError` comes out as an `Error` that says what failed. */
function call<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (NodeError.FileRefused.instanceOf(e)) {
      throw new Error(`no file: ${FileRefusal[e.inner.reason]}`);
    }
    if (NodeError.instanceOf(e)) {
      const detail = 'inner' in e ? Object.values(e.inner).join(' ') : '';
      throw new Error(detail ? `${e.tag}: ${detail}` : e.tag);
    }
    throw e;
  }
}
