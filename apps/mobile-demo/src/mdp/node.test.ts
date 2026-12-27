/**
 * `node.ts`: everything that crosses between the generated bindings and the
 * app. The bindings' types are the generated ones (`mdp_ffi.ts`); only the
 * native library is faked, by replacing `Node.startWithServices`.
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import {
  FileRefusal,
  IntroRole,
  Node,
  NodeError,
  NodeEvent as RustNodeEvent,
  NotSentReason,
  Via,
} from '@openmdp/react-native';

import { type MdpNode, startMdpNode } from './node';
import type { NodeEvent, ServicePolicy } from './types';

jest.mock('@openmdp/react-native', () => jest.requireActual('../../modules/react-native-mdp/src/generated/mdp_ffi'));

/** Above 2^53: a `number` would round it. */
const BIG_HANDLE = 2n ** 63n + 12345n;
const BIG_HANDLE_TEXT = '9223372036854788153';

const POLICY_OFF: ServicePolicy = {
  relay: false,
  hold: false,
  maxHeldItems: 512,
  keepAcrossRestart: true,
  relayBytesPerHour: 10_000_000,
  relayBytesPerHourPerPeer: 5_000_000,
};

type Fake = Record<string, jest.Mock<(...args: any[]) => any>>;

let fake: Fake;
let listener: { onEvent: (event: unknown) => void };
let events: NodeEvent[];
let node: MdpNode;
let startArgs: unknown[];

beforeEach(() => {
  fake = {};
  for (const name of [
    'stop',
    'status',
    'pairingStart',
    'pairingStartV1',
    'pairingCompleteText',
    'pairingCompleteBytes',
    'pairingCancel',
    'send',
    'setHolders',
    'acceptIntroduction',
    'refuseIntroduction',
    'compareIntroduction',
    'removePair',
    'fileOut',
    'fileIn',
    'networkChanged',
    'setServices',
    'serviceStatus',
  ]) {
    fake[name] = jest.fn();
  }
  jest.spyOn(Node, 'startWithServices').mockImplementation(((config: unknown, policy: unknown, l: typeof listener) => {
    startArgs = [config, l, policy];
    listener = l;
    return fake;
  }) as any);
  events = [];
  node = startMdpNode({ storeDir: '/s/mdp', storeRoot: '/s', portFile: '/f/port' }, (e) => events.push(e), POLICY_OFF);
});

const deliver = (event: unknown): NodeEvent => {
  listener.onEvent(event);
  return events.at(-1)!;
};

describe('start', () => {
  it("passes the files and mdp-demo's handshake timers", () => {
    expect(startArgs[0]).toEqual({
      storeDir: '/s/mdp',
      storeRoot: '/s',
      portFile: '/f/port',
      initiationTimeoutMs: 30_000n,
      gateWaitMs: 60_000n,
      allowLegacyV1Introductions: false,
    });
  });

  it('a start that fails throws a readable error', () => {
    jest.spyOn(Node, 'startWithServices').mockImplementation(() => {
      throw new NodeError.Store({ what: 'cannot open /s/mdp' });
    });
    expect(() => startMdpNode({ storeDir: '', storeRoot: '', portFile: '' }, () => {}, POLICY_OFF)).toThrow(
      new Error('Store: cannot open /s/mdp'),
    );
  });
});

describe('events (toEvent)', () => {
  it("keeps an introduction's 64-bit handle exact, as a decimal string", () => {
    const e = deliver(new RustNodeEvent.IntroOffered({ peer: 2n, handle: BIG_HANDLE }));
    expect(e).toEqual({ type: 'IntroOffered', peer: 2, handle: BIG_HANDLE_TEXT });
  });

  it("never passes an introduction's handle through Number, not even on the way (R11)", () => {
    const RealNumber = Number;
    const seen: unknown[] = [];
    globalThis.Number = new Proxy(RealNumber, {
      apply: (target, self, args: unknown[]) => {
        seen.push(args[0]);
        return Reflect.apply(target, self, args);
      },
    });
    try {
      deliver(new RustNodeEvent.IntroOffered({ peer: 2n, handle: BIG_HANDLE }));
      deliver(new RustNodeEvent.IntroInstalled({ handle: BIG_HANDLE, peer: 9n }));
    } finally {
      globalThis.Number = RealNumber;
    }
    expect(seen).toContain(2n);
    expect(seen).not.toContain(BIG_HANDLE);
  });

  it('turns every other bigint into a number, so the event can be logged as JSON', () => {
    const e = deliver(new RustNodeEvent.Ready({ pairs: [1n, 2n], refused: [5n] }));
    expect(e).toEqual({ type: 'Ready', pairs: [1, 2], refused: [5] });
    expect(() => JSON.stringify(e)).not.toThrow();
    expect(deliver(new RustNodeEvent.Sent({ peer: 3n, id: 40n }))).toEqual({ type: 'Sent', peer: 3, id: 40 });
  });

  it.each([
    [Via.Direct, 'direct'],
    [Via.Relay, 'relay'],
    [Via.Held, 'held'],
    [Via.File, 'file'],
  ])('maps Via %s to %s and drops the raw data', (via, word) => {
    const e = deliver(
      new RustNodeEvent.Delivered({ peer: 2n, data: new ArrayBuffer(2), text: 'hi', from: '10.0.0.2:4000', viaInferred: via }),
    );
    expect(e).toEqual({ type: 'Delivered', peer: 2, text: 'hi', from: '10.0.0.2:4000', viaInferred: word });
  });

  it('gives the first endpoint the role "say" and the second "check" (spec 07)', () => {
    const code = (role: IntroRole) =>
      deliver(new RustNodeEvent.IntroCode({ peer: 2n, handle: BIG_HANDLE, code: '123456', role, instruction: 'x' }));
    expect(code(IntroRole.First)).toEqual({
      type: 'IntroCode',
      peer: 2,
      handle: BIG_HANDLE_TEXT,
      code: '123456',
      role: 'say',
      instruction: 'x',
    });
    expect(code(IntroRole.Second)).toMatchObject({ role: 'check' });
  });

  it("names a NotSent reason and a FileRefused reason by the bindings' words", () => {
    expect(deliver(new RustNodeEvent.NotSent({ peer: 2n, id: 7n, reason: NotSentReason.OutboxFull, waits: false }))).toEqual({
      type: 'NotSent',
      peer: 2,
      id: 7,
      reason: 'OutboxFull',
      waits: false,
    });
    expect(deliver(new RustNodeEvent.NotSent({ peer: 2n, id: 8n, reason: NotSentReason.NoAddress, waits: true }))).toMatchObject({
      reason: 'NoAddress',
      waits: true,
    });
    expect(deliver(new RustNodeEvent.FileRefused({ peer: 2n, reason: FileRefusal.CurrentSession }))).toEqual({
      type: 'FileRefused',
      peer: 2,
      reason: 'CurrentSession',
    });
  });

  it('an event with no fields is just its type', () => {
    expect(deliver(new RustNodeEvent.NoRoute())).toEqual({ type: 'NoRoute' });
  });

  it('IntroInstalled keeps its handle exact and the new peer a number', () => {
    expect(deliver(new RustNodeEvent.IntroInstalled({ handle: BIG_HANDLE, peer: 9n }))).toEqual({
      type: 'IntroInstalled',
      handle: BIG_HANDLE_TEXT,
      peer: 9,
    });
  });
});

describe('status (numbers)', () => {
  it('turns nested bigints into numbers and keeps the rest as it is', () => {
    const buffer = new ArrayBuffer(1);
    fake.status.mockReturnValue({
      bound: '10.0.0.1:5000',
      followsRoute: true,
      heldForOthers: 1n,
      eventsDropped: 0n,
      extra: buffer,
      none: null,
      peers: [
        {
          peer: 3n,
          currentAddress: undefined,
          relayHolder: 7n,
          holders: [7n, 8n],
          candidates: [{ address: '10.0.0.2:4000', rx: 5n, tx: 6n }],
        },
      ],
    });
    const status = node.status() as unknown as Record<string, any>;
    expect(status.heldForOthers).toBe(1);
    expect(status.extra).toBe(buffer);
    expect(status.none).toBeNull();
    expect(status.peers[0]).toEqual({
      peer: 3,
      currentAddress: undefined,
      relayHolder: 7,
      holders: [7, 8],
      candidates: [{ address: '10.0.0.2:4000', rx: 5, tx: 6 }],
    });
    expect('currentAddress' in status.peers[0]).toBe(true);
    expect(() => JSON.stringify(status)).not.toThrow();
  });
});

describe('errors (call)', () => {
  it('a NodeError comes out as "<Tag>: <detail>"', () => {
    fake.pairingCompleteText.mockImplementation(() => {
      throw new NodeError.PayloadRejected({ reason: 'bad length' });
    });
    expect(() => node.pairingCompleteText('abc')).toThrow(new Error('PayloadRejected: bad length'));
  });

  it('a NodeError with no detail comes out as its tag', () => {
    fake.send.mockImplementation(() => {
      throw new NodeError.Busy();
    });
    expect(() => node.send(2, 'x')).toThrow(new Error('Busy'));
  });

  it('a file refusal comes out as "no file: <reason>"', () => {
    fake.fileOut.mockImplementation(() => {
      throw new NodeError.FileRefused({ reason: FileRefusal.CurrentSession });
    });
    expect(() => node.fileOut(2, 'x')).toThrow(new Error('no file: CurrentSession'));
  });

  it('anything else passes through unchanged', () => {
    const other = new TypeError('other');
    fake.removePair.mockImplementation(() => {
      throw other;
    });
    let thrown: unknown;
    try {
      node.removePair(2);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBe(other);
  });
});

describe('commands', () => {
  it('pairingStart returns the payload bytes and the text', () => {
    fake.pairingStart.mockReturnValue({ payload: new Uint8Array([0, 255, 7]).buffer, text: 'abc' });
    const offer = node.pairingStart();
    expect(Array.from(offer.payload)).toEqual([0, 255, 7]);
    expect(offer.text).toBe('abc');
  });

  it('pairingStartV1 returns the legacy payload bytes and text', () => {
    fake.pairingStartV1.mockReturnValue({ payload: new Uint8Array([4, 5]).buffer, text: 'v1-offer' });
    const offer = node.pairingStartV1();
    expect(Array.from(offer.payload)).toEqual([4, 5]);
    expect(offer.text).toBe('v1-offer');
    expect(fake.pairingStartV1).toHaveBeenCalledTimes(1);
  });

  it('pairingCompleteText passes the text untouched (D6)', () => {
    fake.pairingCompleteText.mockReturnValue({ peer: 4n, answer: undefined });
    expect(node.pairingCompleteText(' a b\n')).toEqual({ peer: 4, answer: undefined });
    expect(fake.pairingCompleteText).toHaveBeenCalledWith(' a b\n');
  });

  it('pairingCompleteBytes passes exactly the scanned bytes, also from a view into a larger buffer (spec 01)', () => {
    fake.pairingCompleteBytes.mockReturnValue({ peer: 5n, answer: undefined });
    const view = new Uint8Array([9, 1, 2, 3, 9]).subarray(1, 4);
    expect(node.pairingCompleteBytes(view)).toEqual({ peer: 5, answer: undefined });
    const passed = fake.pairingCompleteBytes.mock.calls[0][0] as ArrayBuffer;
    expect(passed).toBeInstanceOf(ArrayBuffer);
    expect(Array.from(new Uint8Array(passed))).toEqual([1, 2, 3]);
  });

  it('pairingCompleteBytes maps a v2 responder answer to Uint8Array and text', () => {
    fake.pairingCompleteBytes.mockReturnValue({
      peer: 6n,
      answer: { payload: new Uint8Array([9, 8, 7]).buffer, text: 'answer-6' },
    });
    const res = node.pairingCompleteBytes(new Uint8Array([1, 2]));
    expect(res.peer).toBe(6);
    expect(res.answer).toBeDefined();
    expect(Array.from(res.answer!.payload)).toEqual([9, 8, 7]);
    expect(res.answer!.text).toBe('answer-6');
  });

  it('fileIn passes exactly the file bytes', () => {
    fake.fileIn.mockReturnValue(true);
    const view = new Uint8Array([9, 4, 5, 9]).subarray(1, 3);
    expect(node.fileIn(view)).toBe(true);
    expect(Array.from(new Uint8Array(fake.fileIn.mock.calls[0][0] as ArrayBuffer))).toEqual([4, 5]);
  });

  it('fileOut returns the packet bytes', () => {
    fake.fileOut.mockReturnValue(new Uint8Array([1, 2]).buffer);
    expect(Array.from(node.fileOut(3, 'x'))).toEqual([1, 2]);
    expect(fake.fileOut).toHaveBeenCalledWith(3n, 'x');
  });

  it('send and setHolders pass handles as bigints and return numbers', () => {
    fake.send.mockReturnValue(12n);
    expect(node.send(3, 'hello')).toBe(12);
    expect(fake.send).toHaveBeenCalledWith(3n, 'hello');
    fake.setHolders.mockReturnValue(true);
    expect(node.setHolders(3, [7, 8])).toBe(true);
    expect(fake.setHolders).toHaveBeenCalledWith(3n, [7n, 8n]);
    fake.removePair.mockReturnValue(false);
    expect(node.removePair(3)).toBe(false);
    expect(fake.removePair).toHaveBeenCalledWith(3n);
  });

  it('introduction commands give the 64-bit handle back exact', () => {
    fake.acceptIntroduction.mockReturnValue(true);
    fake.refuseIntroduction.mockReturnValue(true);
    expect(node.acceptIntroduction(BIG_HANDLE_TEXT)).toBe(true);
    expect(node.refuseIntroduction(BIG_HANDLE_TEXT)).toBe(true);
    expect(fake.acceptIntroduction.mock.calls[0][0]).toBe(BIG_HANDLE);
    expect(fake.refuseIntroduction.mock.calls[0][0]).toBe(BIG_HANDLE);
  });

  it('compareIntroduction returns the new peer as a number, or nothing on no match', () => {
    fake.compareIntroduction.mockReturnValueOnce(9n).mockReturnValueOnce(undefined);
    expect(node.compareIntroduction(BIG_HANDLE_TEXT, true)).toBe(9);
    expect(node.compareIntroduction(BIG_HANDLE_TEXT, false)).toBeUndefined();
    expect(fake.compareIntroduction.mock.calls[0]).toEqual([BIG_HANDLE, true]);
    expect(fake.compareIntroduction.mock.calls[1]).toEqual([BIG_HANDLE, false]);
  });

  it('stop, pairingCancel and networkChanged reach the node', () => {
    node.pairingCancel();
    node.networkChanged();
    node.stop();
    expect(fake.pairingCancel).toHaveBeenCalledTimes(1);
    expect(fake.networkChanged).toHaveBeenCalledTimes(1);
    expect(fake.stop).toHaveBeenCalledTimes(1);
  });
});

describe('serving as a holder', () => {
  /** What the bindings take and give: the byte limits and the counts are `bigint`, the number of items is not. */
  const rustPolicy = { ...POLICY_OFF, relayBytesPerHour: 10_000_000n, relayBytesPerHourPerPeer: 5_000_000n };
  const rustStatus = {
    policy: { ...rustPolicy, relay: true, hold: true },
    heldItems: 3n,
    heldBytes: 900n,
    registeredPeers: 2n,
    relayedPackets: 4n,
    relayedBytes: 1200n,
    relayRefused: 1n,
    itemsTaken: 5n,
    itemsReleased: 2n,
    holdingFailed: false,
  };
  const status = {
    policy: { ...POLICY_OFF, relay: true, hold: true },
    heldItems: 3,
    heldBytes: 900,
    registeredPeers: 2,
    relayedPackets: 4,
    relayedBytes: 1200,
    relayRefused: 1,
    itemsTaken: 5,
    itemsReleased: 2,
    holdingFailed: false,
  };

  it('the start is given the policy, off or on', () => {
    expect(startArgs[2]).toEqual(rustPolicy);
    startMdpNode({ storeDir: '', storeRoot: '', portFile: '' }, () => {}, { ...POLICY_OFF, relay: true, hold: true });
    expect(startArgs[2]).toEqual({ ...rustPolicy, relay: true, hold: true });
  });

  it('setServices and serviceStatus convert both ways; no limit stays no limit, 0 stays 0', () => {
    fake.setServices.mockReturnValue(rustStatus);
    fake.serviceStatus.mockReturnValue(rustStatus);
    expect(node.setServices({ ...POLICY_OFF, relayBytesPerHour: undefined, relayBytesPerHourPerPeer: 0 })).toEqual(status);
    expect(fake.setServices).toHaveBeenCalledWith({ ...rustPolicy, relayBytesPerHour: undefined, relayBytesPerHourPerPeer: 0n });
    expect(node.serviceStatus()).toEqual(status);
  });
});
