/**
 * `runtime.ts`: the node starts once, saved holder choices are applied again
 * at every start (gap R1), and nothing that fails on the way stops the rest.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';

import type { NetworkChangeEvent } from '../../modules/mdp-platform';
import type { MdpNode, OnNodeEvent } from './node';
import type { ServicePolicy, ServiceStatus } from './types';

jest.mock('./node', () => ({ startMdpNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => ({
  getPaths: jest.fn(() => ({ storeDir: '/nb/mdp', storeRoot: '/nb', settingsDir: '/files/settings' })),
  getNetworkType: jest.fn(() => 'wifi'),
  addNetworkChangeListener: jest.fn(),
  startEndpointService: jest.fn(),
  stopEndpointService: jest.fn(),
  readSettings: jest.fn(() => null),
  writeSettings: jest.fn(),
}));

type Mocked<T> = { [K in keyof T]: jest.Mock<any> };
type Platform = Mocked<typeof import('../../modules/mdp-platform')>;

let platform: Platform;
let startMdpNode: jest.Mock<(files: unknown, onEvent: OnNodeEvent, policy: ServicePolicy) => MdpNode>;
let runtime: typeof import('./runtime');
let store: typeof import('../state/store');
let node: Mocked<MdpNode>;

const STATUS = { followsRoute: true, peers: [], heldForOthers: 0, eventsDropped: 0 };

/** The policies of the default setting, off, and of the same turned on. */
const OFF: ServicePolicy = {
  relay: false,
  hold: false,
  maxHeldItems: 512,
  keepAcrossRestart: true,
  relayBytesPerHour: 10_000_000,
  relayBytesPerHourPerPeer: 5_000_000,
};
const ON: ServicePolicy = { ...OFF, relay: true, hold: true };
const SERVING_ON = { on: true, keepAcrossRestart: true, maxHeld: 512, relayMbPerHour: 10, relayMbPerHourPerPeer: 5 };

const services = (policy: ServicePolicy, change: Partial<ServiceStatus> = {}): ServiceStatus => ({
  policy,
  heldItems: 0,
  heldBytes: 0,
  registeredPeers: 0,
  relayedPackets: 0,
  relayedBytes: 0,
  relayRefused: 0,
  itemsTaken: 0,
  itemsReleased: 0,
  holdingFailed: false,
  ...change,
});

/** The node's inventory event, which the saved holder choices wait for (gap R1). */
function ready(pairs: number[]) {
  startMdpNode.mock.calls[0][1]({ type: 'Ready', pairs, refused: [] });
}

beforeEach(() => {
  jest.useFakeTimers();
  jest.spyOn(console, 'log').mockImplementation(() => {});
  jest.spyOn(console, 'warn').mockImplementation(() => {});
  jest.spyOn(console, 'error').mockImplementation(() => {});
  jest.resetModules();
  platform = jest.requireMock<Platform>('../../modules/mdp-platform');
  platform.addNetworkChangeListener.mockImplementation(() => ({ remove: jest.fn() }));
  startMdpNode = jest.requireMock<{ startMdpNode: typeof startMdpNode }>('./node').startMdpNode;
  node = {
    setHolders: jest.fn(() => true),
    status: jest.fn(() => STATUS),
    networkChanged: jest.fn(),
    serviceStatus: jest.fn(() => services(OFF)),
    setServices: jest.fn(),
  } as unknown as Mocked<MdpNode>;
  startMdpNode.mockReturnValue(node as unknown as MdpNode);
  store = jest.requireActual<typeof import('../state/store')>('../state/store');
  runtime = jest.requireActual<typeof import('./runtime')>('./runtime');
});

afterEach(() => {
  jest.useRealTimers();
  jest.restoreAllMocks();
});

describe('startNode', () => {
  it('starts the node once per JS runtime', () => {
    runtime.startNode();
    runtime.startNode();
    expect(startMdpNode).toHaveBeenCalledTimes(1);
    expect(startMdpNode.mock.calls[0][0]).toEqual({ storeDir: '/nb/mdp', storeRoot: '/nb', portFile: '/files/settings/port' });
    expect(runtime.getNode()).toBe(node);
  });

  it('applies every saved holder choice again, for the right pair, once the node reports its pairs (gap R1)', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: { 2: 7, 3: 8 } }));
    runtime.startNode();
    expect(node.setHolders).not.toHaveBeenCalled();
    ready([2, 3, 7, 8]);
    startMdpNode.mock.calls[0][1]({ type: 'Paired', peer: 9 }); // Only Ready applies them.
    expect(node.setHolders).toHaveBeenCalledTimes(2);
    expect(node.setHolders).toHaveBeenCalledWith(2, [7]);
    expect(node.setHolders).toHaveBeenCalledWith(3, [8]);
  });

  it('a cleared holder choice is not applied', () => {
    store.setHolderChoice(5, undefined);
    runtime.startNode();
    ready([5]);
    expect(node.setHolders).not.toHaveBeenCalled();
  });

  it('a saved choice whose pair or holder the node does not have is dropped, never given to the node (C9)', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: { 2: 7, 3: 8, 4: 2 } }));
    runtime.startNode();
    ready([2, 3, 7]);
    expect(node.setHolders).toHaveBeenCalledTimes(1);
    expect(node.setHolders).toHaveBeenCalledWith(2, [7]);
    expect(store.getState().holderChoice).toEqual({ 2: 7 });
  });

  it('a holder choice that fails does not stop the rest of the start (O11)', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: { 2: 7, 3: 8 } }));
    node.setHolders.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    runtime.startNode();
    ready([2, 3, 7, 8]);
    expect(node.setHolders).toHaveBeenCalledWith(3, [8]);
    expect(platform.startEndpointService).toHaveBeenCalledTimes(1);
    expect(node.status).toHaveBeenCalledTimes(1);
    expect(platform.addNetworkChangeListener).toHaveBeenCalledTimes(1);
    expect(store.getState().nodeError).toBeUndefined();
  });

  it('a node that does not start shows why, and getNode says so', () => {
    startMdpNode.mockImplementation(() => {
      throw new Error('Store: in use');
    });
    runtime.startNode();
    expect(store.getState().nodeError).toBe('Store: in use');
    expect(() => runtime.getNode()).toThrow('the node is not running: Store: in use');
    expect(platform.startEndpointService).not.toHaveBeenCalled();
  });

  it('feeds node events to the state store', () => {
    runtime.startNode();
    const onEvent = startMdpNode.mock.calls[0][1];
    onEvent({ type: 'Paired', peer: 4 });
    expect(store.getState().peers[4]).toBeDefined();
    expect(store.getState().log).toHaveLength(1);
  });

  it('reads the status now and every 3 s; a failed read is a warning until the next good one, not a stop (O10, R15)', () => {
    runtime.startNode();
    expect(store.getState().status).toBe(STATUS);
    node.status.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    jest.advanceTimersByTime(3_000);
    expect(store.getState().warnings).toEqual({ status: 'Status unavailable: Busy' });
    expect(store.getState().nodeError).toBeUndefined();
    expect(platform.stopEndpointService).not.toHaveBeenCalled();
    jest.advanceTimersByTime(3_000);
    expect(node.status).toHaveBeenCalledTimes(3);
    expect(store.getState().warnings).toEqual({});
  });

  it('a node that stopped for good: polling, network monitoring and the service stop, lines no longer wait (R14, R9)', () => {
    runtime.startNode();
    const subscription = platform.addNetworkChangeListener.mock.results[0].value as { remove: jest.Mock };
    store.addOutgoingLine(2, 1, 'line');
    node.status.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    jest.advanceTimersByTime(3_000);
    expect(store.getState().nodeError).toBe('NotRunning');
    expect(store.getState().chats[2][0].state).toBe('unknown');
    expect(platform.stopEndpointService).toHaveBeenCalledTimes(1);
    expect(subscription.remove).toHaveBeenCalledTimes(1);
    expect(jest.getTimerCount()).toBe(0); // The polling timer itself is gone, not only idle.
    jest.advanceTimersByTime(30_000);
    expect(node.status).toHaveBeenCalledTimes(2);
  });

  it("an Error event is checked with a status read at once, also with the timers paused: the driver's last word stops everything, once (L8)", () => {
    runtime.startNode();
    const onEvent = startMdpNode.mock.calls[0][1];
    const subscription = platform.addNetworkChangeListener.mock.results[0].value as { remove: jest.Mock };
    // An ordinary Error: the node still runs; nothing stops.
    onEvent({ type: 'Error', what: 'a file for peer 2 was made after the caller gave up' });
    expect(node.status).toHaveBeenCalledTimes(2);
    expect(store.getState().nodeError).toBeUndefined();
    expect(platform.stopEndpointService).not.toHaveBeenCalled();
    // The driver failed: its Error, then NotRunning. No timer runs (the app is in the background).
    node.status.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    onEvent({ type: 'Error', what: 'driver stopped unexpectedly' });
    expect(store.getState().nodeError).toBe('NotRunning');
    expect(platform.stopEndpointService).toHaveBeenCalledTimes(1);
    expect(subscription.remove).toHaveBeenCalledTimes(1);
    // A later Error, or the timer, does not stop it again.
    onEvent({ type: 'Error', what: 'driver stopped unexpectedly' });
    jest.advanceTimersByTime(30_000);
    expect(node.status).toHaveBeenCalledTimes(3);
    expect(platform.stopEndpointService).toHaveBeenCalledTimes(1);
  });

  it("events lost (EventsDropped) are checked with a status read at once too: the driver's Error may be among them (M8)", () => {
    runtime.startNode();
    const onEvent = startMdpNode.mock.calls[0][1];
    // Lost while the node still runs: nothing stops.
    onEvent({ type: 'Resumed' }); // Other events read nothing.
    expect(node.status).toHaveBeenCalledTimes(1);
    onEvent({ type: 'EventsDropped', count: 3 });
    expect(node.status).toHaveBeenCalledTimes(2);
    expect(store.getState().nodeError).toBeUndefined();
    expect(platform.stopEndpointService).not.toHaveBeenCalled();
    // The driver failed and its Error was lost: only EventsDropped arrives, in the background (no timer).
    node.status.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    onEvent({ type: 'EventsDropped', count: 1 });
    expect(store.getState().nodeError).toBe('NotRunning');
    expect(platform.stopEndpointService).toHaveBeenCalledTimes(1);
  });

  it('Android 13+: the driver stops while the notification question is open: the Error stops it, and the service never starts (L8)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    jest.spyOn(rn.Platform, 'Version', 'get').mockReturnValue(34);
    let answer!: (value: string) => void;
    jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise((resolve) => (answer = resolve)) as never);
    runtime.startNode();
    node.status.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    startMdpNode.mock.calls[0][1]({ type: 'Error', what: 'driver stopped unexpectedly' });
    answer('granted');
    await Promise.resolve();
    await Promise.resolve();
    expect(store.getState().nodeError).toBe('NotRunning');
    expect(platform.startEndpointService).not.toHaveBeenCalled();
    expect(platform.stopEndpointService).toHaveBeenCalledTimes(1);
  });

  it('a node already stopped at the first read stops at once, and a service that will not stop does not escape', () => {
    node.status.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    platform.stopEndpointService.mockImplementationOnce(() => {
      throw new Error('no context');
    });
    expect(() => runtime.startNode()).not.toThrow();
    expect(store.getState().nodeError).toBe('NotRunning');
    jest.advanceTimersByTime(30_000);
    expect(node.status).toHaveBeenCalledTimes(1);
  });

  it('passes network changes to the node and the network type to the store', () => {
    runtime.startNode();
    expect(store.getState().networkType).toBe('wifi');
    const listener = platform.addNetworkChangeListener.mock.calls[0][0] as (e: NetworkChangeEvent) => void;
    listener({ reason: 'available', networkType: 'cellular' } as NetworkChangeEvent);
    expect(store.getState().networkType).toBe('cellular');
    expect(node.networkChanged).toHaveBeenCalledTimes(1);
  });

  it('a saved holder choice the node does not take (no such pair) is dropped from the settings (R16)', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: { 2: 7, 3: 8 } }));
    node.setHolders.mockImplementation((pair: number) => pair !== 2);
    runtime.startNode();
    ready([2, 3, 7, 8]);
    expect(store.getState().holderChoice[2]).toBeUndefined();
    expect(store.getState().holderChoice[3]).toBe(8);
    expect(JSON.parse(platform.writeSettings.mock.calls.at(-1)![0] as string).holders).toEqual({ 3: 8 });
  });

  it('settings that cannot be read do not stop the start (R13)', () => {
    platform.readSettings.mockImplementation(() => {
      throw new Error('EACCES');
    });
    expect(() => runtime.startNode()).not.toThrow();
    expect(startMdpNode).toHaveBeenCalledTimes(1);
    expect(store.getState().warnings.settingsLoad).toBe('Settings not loaded: EACCES. Changes this run are not saved.');
  });

  it('a saved choice the node answers Busy for stays saved, is not dropped, and is not confirmed until the node reports it (C8, K3)', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: { 2: 7 } }));
    node.status.mockReturnValue({ ...STATUS, peers: [{ peer: 2, holders: [], usableHolders: [] }] });
    node.setHolders.mockImplementation(() => {
      throw new Error('Busy');
    });
    runtime.startNode();
    ready([2, 7]);
    expect(store.getState().holderChoice).toEqual({ 2: 7 });
    expect(platform.writeSettings).not.toHaveBeenCalled(); // The saved file keeps the choice.
    const pair = () => store.getState().status!.peers[0];
    expect(store.holderConfirmed(7, pair())).toBe(false);
    node.status.mockReturnValue({ ...STATUS, peers: [{ peer: 2, holders: [7], usableHolders: [] }] });
    jest.advanceTimersByTime(3_000);
    expect(store.holderConfirmed(7, pair())).toBe(true);
  });

  it('a saved choice the node takes at start is confirmed at once, not only at the next status read', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: { 2: 7 } }));
    node.status.mockReturnValue({ ...STATUS, peers: [{ peer: 2, holders: [], usableHolders: [] }] });
    runtime.startNode();
    ready([2, 7]);
    expect(store.getState().status!.peers[0].holders).toEqual([7]);
  });

  it('Android 13+: a node that stops while the notification question is open never starts the service (C1)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    jest.spyOn(rn.Platform, 'Version', 'get').mockReturnValue(34);
    let answer!: (value: string) => void;
    jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise((resolve) => (answer = resolve)) as never);
    node.status.mockReturnValueOnce({ ...STATUS, bound: '10.0.0.1:5000' });
    runtime.startNode();
    expect(store.getState().boundAddress).toBe('10.0.0.1:5000');
    node.status.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    jest.advanceTimersByTime(3_000);
    answer('granted');
    await Promise.resolve();
    await Promise.resolve();
    expect(platform.startEndpointService).not.toHaveBeenCalled();
    expect(store.getState().boundAddress).toBeUndefined();
    expect(store.getState().status).toBeUndefined();
    expect(() => runtime.getNode()).toThrow('the node is not running: NotRunning');
  });

  it('a call that says the node has stopped for good ends it for every screen at once, before the next status read (C1)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    jest.spyOn(rn.Platform, 'Version', 'get').mockReturnValue(34);
    let answer!: (value: string) => void;
    jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise((resolve) => (answer = resolve)) as never);
    runtime.startNode();
    expect(runtime.getNode()).toBeDefined();
    store.setNodeError('NotRunning');
    expect(() => runtime.getNode()).toThrow('the node is not running: NotRunning');
    answer('granted');
    await Promise.resolve();
    await Promise.resolve();
    expect(platform.startEndpointService).not.toHaveBeenCalled();
  });

  it('Android 13+: a node still running when the question is answered starts the service', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    jest.spyOn(rn.Platform, 'Version', 'get').mockReturnValue(34);
    let answer!: (value: string) => void;
    jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise((resolve) => (answer = resolve)) as never);
    runtime.startNode();
    expect(platform.startEndpointService).not.toHaveBeenCalled();
    answer('granted');
    await Promise.resolve();
    await Promise.resolve();
    expect(platform.startEndpointService).toHaveBeenCalledTimes(1);
  });

  it('paths that cannot be read are a node that did not start, not a crash (R13)', () => {
    platform.getPaths.mockImplementationOnce(() => {
      throw new Error('ReactContextLost');
    });
    expect(() => runtime.startNode()).not.toThrow();
    expect(startMdpNode).not.toHaveBeenCalled();
    expect(store.getState().nodeError).toBe('ReactContextLost');
  });

  it('network monitoring that fails is a warning; the node runs and is polled (R13)', () => {
    platform.getNetworkType.mockImplementationOnce(() => {
      throw new Error('no connectivity service');
    });
    platform.addNetworkChangeListener.mockImplementationOnce(() => {
      throw new Error('no callback');
    });
    expect(() => runtime.startNode()).not.toThrow();
    expect(store.getState().warnings).toEqual({ network: 'Network monitoring unavailable: no callback' });
    expect(store.getState().nodeError).toBeUndefined();
    expect(platform.addNetworkChangeListener).toHaveBeenCalledTimes(1);
    jest.advanceTimersByTime(3_000);
    expect(node.status).toHaveBeenCalledTimes(2);
  });

  it('a foreground service that does not start is a warning, not an escaped error (R14)', () => {
    platform.startEndpointService.mockImplementationOnce(() => {
      throw new Error('ForegroundServiceStartNotAllowedException');
    });
    runtime.startNode();
    expect(store.getState().warnings.service).toBe('Background running unavailable: ForegroundServiceStartNotAllowedException');
    expect(store.getState().nodeError).toBeUndefined();
  });

  it('Android 13+: a notification request that throws still starts the service (R14)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    jest.spyOn(rn.Platform, 'Version', 'get').mockReturnValue(34);
    const request = jest.spyOn(rn.PermissionsAndroid, 'request').mockRejectedValue(new Error('no activity'));
    runtime.startNode();
    await Promise.resolve();
    await Promise.resolve();
    expect(request).toHaveBeenCalledTimes(1);
    expect(platform.startEndpointService).toHaveBeenCalledTimes(1);
    expect(store.getState().warnings.service).toBeUndefined();
  });

  it('keeps names and holder choices saved from the start', () => {
    runtime.startNode();
    store.setPeerName(2, 'Laptop');
    expect(platform.writeSettings).toHaveBeenCalledTimes(1);
  });
});

describe('Hold messages for my peers, at the start and while running', () => {
  const settings = (serving: unknown) => platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: {}, serving }));

  it('an install that never set it starts with everything off, and its settings file is not touched', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: { 2: 'Laptop' }, holders: {} }));
    runtime.startNode();
    expect(startMdpNode.mock.calls[0][2]).toEqual(OFF);
    expect(store.getState().servingNotRead).toBe(false);
    expect(platform.writeSettings).not.toHaveBeenCalled();
  });

  it('on, the start itself is given the saved setting: a start with it off would erase what is held', () => {
    settings({ ...SERVING_ON, maxHeld: 64, relayMbPerHour: 3, relayMbPerHourPerPeer: 2, keepAcrossRestart: false });
    runtime.startNode();
    expect(startMdpNode.mock.calls[0][2]).toEqual({
      relay: true,
      hold: true,
      maxHeldItems: 64,
      keepAcrossRestart: false,
      relayBytesPerHour: 3_000_000,
      relayBytesPerHourPerPeer: 2_000_000,
    });
  });

  it('turned off and saved, the start is given it off', () => {
    settings({ ...SERVING_ON, on: false });
    runtime.startNode();
    expect(startMdpNode.mock.calls[0][2]).toEqual(OFF);
  });

  it('unreadable settings request an off start and set the notice flag', () => {
    platform.readSettings.mockImplementation(() => {
      throw new Error('EIO');
    });
    runtime.startNode();
    expect(startMdpNode.mock.calls[0][2]).toEqual(OFF);
    expect(store.getState().servingNotRead).toBe(true);
  });

  it('on, its status is read with every status; off, once, and then no more', () => {
    settings(SERVING_ON);
    node.serviceStatus.mockReturnValue(services(ON, { heldItems: 2 }));
    runtime.startNode();
    expect(store.getState().services?.heldItems).toBe(2);
    node.serviceStatus.mockReturnValue(services(ON, { heldItems: 3 }));
    jest.advanceTimersByTime(3_000);
    expect(store.getState().services?.heldItems).toBe(3);
    store.setServing({ ...SERVING_ON, on: false });
    node.serviceStatus.mockReturnValue(services(OFF));
    jest.advanceTimersByTime(3_000); // The node still said on: read until it says off.
    expect(node.serviceStatus).toHaveBeenCalledTimes(3);
    jest.advanceTimersByTime(9_000);
    expect(node.serviceStatus).toHaveBeenCalledTimes(3);
  });

  it('on, and off with no answer to either: the poll asks the node again, and shows that it is still on (A1)', () => {
    const { changeServing } = jest.requireActual<typeof import('../screens/ServingScreen')>('../screens/ServingScreen');
    runtime.startNode();
    expect(node.serviceStatus).toHaveBeenCalledTimes(1);
    let actual = services(OFF);
    node.serviceStatus.mockImplementation(() => actual);
    node.setServices.mockImplementationOnce((policy: ServicePolicy) => {
      actual = services(policy, { heldItems: 1 });
      throw new Error('Busy');
    });
    changeServing(SERVING_ON);
    node.setServices.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    changeServing({ ...SERVING_ON, on: false });
    jest.advanceTimersByTime(3_000);
    expect(node.serviceStatus).toHaveBeenCalledTimes(2);
    expect(store.getState().services).toEqual(actual);
    expect(actual.policy.hold).toBe(true);
  });

  it.each([{ type: 'Error', what: 'storage' }, { type: 'EventsDropped', count: 1 }] as const)(
    'off and confirmed, then %p: the node is asked again whether holding failed (A11)',
    (event) => {
      runtime.startNode();
      node.serviceStatus.mockReturnValue(services(OFF, { holdingFailed: true }));
      startMdpNode.mock.calls[0][1](event);
      expect(node.serviceStatus).toHaveBeenCalledTimes(2);
      expect(store.getState().services?.holdingFailed).toBe(true);
    },
  );

  it('off, but holding has failed: it is read on, so the notice stays true', () => {
    node.serviceStatus.mockReturnValue(services(OFF, { holdingFailed: true }));
    runtime.startNode();
    jest.advanceTimersByTime(3_000);
    expect(node.serviceStatus).toHaveBeenCalledTimes(2);
    expect(store.getState().services?.holdingFailed).toBe(true);
  });

  it('a read that fails is a warning until the next good one; a node that stopped is a stopped node', () => {
    settings(SERVING_ON);
    node.serviceStatus.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    runtime.startNode();
    expect(store.getState().warnings).toEqual({ serving: 'Holding status unavailable: Busy' });
    jest.advanceTimersByTime(3_000);
    expect(store.getState().warnings).toEqual({});
    node.serviceStatus.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    jest.advanceTimersByTime(3_000);
    expect(store.getState().nodeError).toBe('NotRunning');
    expect(store.getState().services).toBeUndefined();
    expect(platform.stopEndpointService).toHaveBeenCalledTimes(1);
  });
});
