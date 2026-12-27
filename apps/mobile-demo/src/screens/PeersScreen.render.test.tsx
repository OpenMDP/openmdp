/**
 * The Peers screen mounted on the real state store: an introduction that
 * ends off-screen stays listed as failed (R8, spec 07), warnings show (R13,
 * R14, R17), a failed status read is not "not running" (R15), and the bound
 * address is the newest one known (R15). Presses delivered after another
 * screen was opened on top: `PeersScreen.shown.render.test.tsx`, with a
 * store of its own.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { Root, TestInstance } from 'test-renderer';

import type { NodeStatus, PeerStatus, ServiceStatus } from '../mdp/types';
import type { ScreenProps } from '../navigation';
import { buttonsOf } from '../testing/buttons';

type Store = typeof import('../state/store');
/** Each test loads a store of its own, with the React, renderer and screen that use it: the tests hold in any order. */
let act: typeof import('react').act;
let applyNodeEvent: Store['applyNodeEvent'];
let setHolderChoice: Store['setHolderChoice'];
let setIntroStage: Store['setIntroStage'];
let setNodeError: Store['setNodeError'];
let setPeerName: Store['setPeerName'];
let setServiceStatus: Store['setServiceStatus'];
let setServingNotRead: Store['setServingNotRead'];
let setStatus: Store['setStatus'];
let setWarning: Store['setWarning'];

jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

const STATUS: NodeStatus = { bound: '10.0.0.1:5000', followsRoute: true, peers: [], heldForOthers: 0, eventsDropped: 0 };

let root: Root;
let navigate: jest.Mock;
/** Whether Peers is shown, as React Navigation reports it at a press (`navigation.isFocused()`). */
let focused: boolean;

beforeEach(async () => {
  jest.resetModules();
  ({ act } = jest.requireActual<typeof import('react')>('react'));
  ({ applyNodeEvent, setHolderChoice, setIntroStage, setNodeError, setPeerName, setServiceStatus, setServingNotRead, setStatus, setWarning } =
    jest.requireActual<Store>('../state/store'));
  const { PeersScreen } = jest.requireActual<typeof import('./PeersScreen')>('./PeersScreen');
  const { createRoot } = jest.requireActual<typeof import('test-renderer')>('test-renderer');
  navigate = jest.fn();
  focused = true;
  root = createRoot();
  const props = { navigation: { navigate, isFocused: () => focused }, route: { key: 'Peers', name: 'Peers' } } as unknown as ScreenProps<'Peers'>;
  await act(async () => root.render(<PeersScreen {...props} />));
});

afterEach(async () => {
  await act(async () => root.unmount());
});

/** Each test changes its store inside `act`. */
const change = (f: () => void) => act(async () => f());

function text(node: TestInstance | string): string {
  return typeof node === 'string' ? node : node.children.map(text).join('');
}

const textOf = (label: string) =>
  root.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true }).map(text);

const allText = () => text(root.container);

describe('Peers screen', () => {
  it('an accepted introduction that ends while the person is elsewhere stays listed, as failed (R8)', async () => {
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'h1' }));
    expect(textOf('Review introduction h1')).toEqual(['Peer 2 offers to introduce you to someone.']);
    await change(() => setIntroStage('h1', 'accepted'));
    await change(() => applyNodeEvent({ type: 'IntroEnded', peer: 2, handle: 'h1', why: 'time_limit' }));
    expect(textOf('Review introduction h1')).toEqual(['Introduction from Peer 2 failed: time_limit.']);
  });

  it('an introduction the person answered is not listed (refused, no match, installed)', async () => {
    for (const [handle, stage] of [['h2', 'refused'], ['h3', 'noMatch']] as const) {
      await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle }));
      await change(() => setIntroStage(handle, stage));
      expect(textOf(`Review introduction ${handle}`)).toEqual([]);
    }
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'h4' }));
    await change(() => applyNodeEvent({ type: 'IntroInstalled', handle: 'h4', peer: 9 }));
    expect(textOf('Review introduction h4')).toEqual([]);
  });

  it('shows warnings, and a failed status read as a warning, not as a stopped node (R13, R15)', async () => {
    await change(() => setStatus(STATUS));
    await change(() => setWarning('status', 'Status unavailable: Busy'));
    await change(() => setWarning('service', 'Background running unavailable: x'));
    expect(textOf('Warnings')).toEqual(['Status unavailable: Busy · Background running unavailable: x']);
    expect(allText()).toContain('Node running');
    expect(allText()).not.toContain('Node not running');
    await change(() => setStatus(STATUS));
    expect(textOf('Warnings')).toEqual(['Background running unavailable: x']);
  });

  it('the bound address shown is the newest: a NoRoute after a status read wins (R15)', async () => {
    await change(() => setStatus(STATUS));
    expect(allText()).toContain('Bound: 10.0.0.1:5000');
    await change(() => applyNodeEvent({ type: 'NoRoute' }));
    expect(allText()).toContain('Bound: not bound');
  });

  it('an introduction whose outcome cannot be known stays listed as unavailable, not failed (C4)', async () => {
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'h5' }));
    await change(() => setIntroStage('h5', 'unknown', 'the node no longer has this introduction open'));
    expect(textOf('Review introduction h5')).toEqual(['Introduction from Peer 2: outcome unavailable.']);
  });

  it('a saved holder choice the node does not report shows as a warning, with the name, until a status read reports it (C8, K3, L5)', async () => {
    const status = (holders: number[]) => ({
      followsRoute: true,
      heldForOthers: 0,
      eventsDropped: 0,
      peers: [{ peer: 2, holders } as unknown as PeerStatus],
    });
    await change(() => {
      setStatus(status([]));
      setPeerName(2, 'Laptop');
      setPeerName(7, 'Box');
      setHolderChoice(2, 7);
    });
    expect(textOf('Warnings')[0]).toContain('Holder choice not confirmed for Laptop: the node reports none');
    await change(() => setStatus(status([7])));
    expect(textOf('Warnings').join('')).not.toContain('Holder choice not confirmed');
    await change(() => setHolderChoice(2, undefined));
    expect(textOf('Warnings')[0]).toContain('Holder choice not confirmed for Laptop: the node reports Box');
    await change(() => setStatus(status([])));
    expect(textOf('Warnings').join('')).not.toContain('Holder choice not confirmed');
  });

  it('a node that stopped for good says so, and that it is not bound (C1)', async () => {
    await change(() => setStatus(STATUS));
    expect(allText()).toContain('Bound: 10.0.0.1:5000');
    await change(() => setNodeError('NotRunning'));
    expect(allText()).toContain('Node not running: NotRunning');
    expect(allText()).toContain('Bound: not bound');
  });

  it('says which peers offered to forward or hold, as offered at pairing; a peer that offered nothing has no such line', async () => {
    const peer = (n: number, willRelay: boolean, willHold: boolean) => ({ peer: n, willRelay, willHold, holders: [] }) as unknown as PeerStatus;
    await change(() => setStatus({ ...STATUS, peers: [peer(2, true, true), peer(3, false, false)] }));
    expect(textOf('Open chat with Peer 2')[0]).toContain('Offered when you paired: to forward and hold for you (may have changed since)');
    expect(textOf('Open chat with Peer 3')[0]).not.toContain('Offered');
  });

  it('says that the setting for holding could not be read (H8, H13)', async () => {
    expect(textOf('Holding setting not read')).toEqual([]);
    await change(() => setServingNotRead());
    expect(textOf('Holding setting not read')[0]).toContain('could not be read and was taken as off');
  });

  it('a line that came through a holder is said to be forwarded, one word for it everywhere (H9)', async () => {
    await change(() => applyNodeEvent({ type: 'Delivered', peer: 2, text: 'x', viaInferred: 'relay' }));
    expect(textOf('Open chat with Peer 2')[0]).toContain('last line came: forwarded (inferred)');
  });

  it('says that holding has stopped while the node reports it, and opens Hold for peers', async () => {
    const services = (holdingFailed: boolean, hold = true) => ({ policy: { hold }, holdingFailed }) as unknown as ServiceStatus;
    await change(() => setServiceStatus(services(false)));
    expect(textOf('Holding stopped')).toEqual([]);
    await change(() => setServiceStatus(services(true)));
    expect(textOf('Holding stopped')[0]).toMatch(/^Holding has stopped: .*Restart the app/);
    await change(() => setServiceStatus(services(true, false))); // With holding off (H7).
    expect(textOf('Holding stopped')[0]).toMatch(/^Holding is off\. The node could not verify .*Force stop the app/);
    await change(() => buttonsOf(root.container).find((b) => b.label === 'Hold messages for my peers')!.press());
    expect(navigate.mock.calls).toEqual([['Serving']]);
  });
});
