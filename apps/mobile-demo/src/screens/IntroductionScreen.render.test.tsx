/**
 * The Introduction screen mounted on the real state store, with the node
 * faked: nothing is answered without a tap (spec 07, "Consent and refusal";
 * C13), each tap gives exactly its own answer, the code shows with its role
 * and the five checks in spec 07's words (C5), and an outcome that cannot be
 * known is not claimed either way (C4), also when Accept or Refuse fails
 * (K4); Match sends nothing, and says why, while no new pair may be made
 * (K6, L1), and the refused press is spent: only a new tap tries again (U2);
 * a Match that got no answer (Busy, and only Busy) says the new peer would
 * show unnamed, and no name is carried to a later installation (S7, T1, T2,
 * U3, U4); with no node nothing is sent (U3); an answer delivered twice acts
 * once and keeps what the first recorded (T4), and one made for an entry the
 * node has replaced since, at the same stage, does nothing (U5); the name
 * typed and a refusal belong to one comparison: a new code starts with
 * neither (V3); a press delivered after the person left the screen does
 * nothing (X2, X3: every screen).
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { Root, TestInstance } from 'test-renderer';

import type { ScreenProps } from '../navigation';
import type { PeerStatus } from '../mdp/types';

type Store = typeof import('../state/store');
/** Each test loads a store of its own, with the React, renderer, helpers and screen that use it: the tests hold in any order. */
let act: typeof import('react').act;
let createRoot: typeof import('test-renderer').createRoot;
let buttonsOf: typeof import('../testing/buttons').buttonsOf;
let isDisabled: typeof import('../testing/buttons').isDisabled;
let tapButton: typeof import('../testing/buttons').tapButton;
let applyNodeEvent: Store['applyNodeEvent'];
let getState: Store['getState'];
let peerName: Store['peerName'];
let removePeer: Store['removePeer'];
let setNodeError: Store['setNodeError'];
let setPeerName: Store['setPeerName'];
let setStatus: Store['setStatus'];
let checks: typeof import('./IntroductionScreen').checks;
let IntroductionScreen: typeof import('./IntroductionScreen').IntroductionScreen;

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => ({ readSettings: jest.fn(), writeSettings: jest.fn() }));
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

let root: Root | undefined;
let node: Record<'acceptIntroduction' | 'refuseIntroduction' | 'compareIntroduction', jest.Mock<any>>;
let goBack: jest.Mock;

beforeEach(() => {
  jest.resetModules();
  ({ act } = jest.requireActual<typeof import('react')>('react'));
  ({ createRoot } = jest.requireActual<typeof import('test-renderer')>('test-renderer'));
  ({ buttonsOf, isDisabled, tapButton } = jest.requireActual<typeof import('../testing/buttons')>('../testing/buttons'));
  ({ applyNodeEvent, getState, peerName, removePeer, setNodeError, setPeerName, setStatus } = jest.requireActual<Store>('../state/store'));
  ({ checks, IntroductionScreen } = jest.requireActual<typeof import('./IntroductionScreen')>('./IntroductionScreen'));
  // The node's list of its pairs at start: new pairs may be made from here (settings permitting).
  applyNodeEvent({ type: 'Ready', pairs: [], refused: [] });
  node = {
    acceptIntroduction: jest.fn(() => true),
    refuseIntroduction: jest.fn(() => true),
    compareIntroduction: jest.fn((_handle: string, matched: boolean) => (matched ? 9 : undefined)),
  };
  jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockReturnValue(node);
  goBack = jest.fn();
});

afterEach(async () => {
  if (root) await act(async () => root!.unmount());
  root = undefined;
});

/** Whether the visit mounted last is shown, as React Navigation reports it at a press (`navigation.isFocused()`). */
let visit: { focused: boolean };

async function mount(handle: string) {
  root = createRoot();
  const shown = { focused: true };
  visit = shown;
  const props = {
    navigation: { goBack, isFocused: () => shown.focused },
    route: { key: 'I', name: 'Introduction', params: { handle } },
  } as unknown as ScreenProps<'Introduction'>;
  await act(async () => root!.render(<IntroductionScreen {...props} />));
}

/** Leaves the screen and comes back to it. */
async function awayAndBack(handle: string) {
  await act(async () => root!.unmount());
  await mount(handle);
}

const change = (f: () => void) => act(async () => f());

const byLabel = (label: string): TestInstance[] =>
  root!.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true });

function text(n: TestInstance | string): string {
  return typeof n === 'string' ? n : n.children.map(text).join('');
}

const allText = () => text(root!.container);

const disabled = (label: string) => isDisabled(byLabel(label)[0]);
/** A tap: refused on a disabled button, as the device refuses it. */
const tap = (label: string) => tapButton(byLabel(label)[0], label);

async function typeName(value: string) {
  await act(async () => byLabel('Name for the new peer')[0].props.onChangeText(value));
}

const calls = () => node.acceptIntroduction.mock.calls.length + node.refuseIntroduction.mock.calls.length + node.compareIntroduction.mock.calls.length;

const CONTROLS = ['Accept introduction', 'Refuse introduction', 'Codes match', 'Codes do not match'];

/** A status read listing these pairs, idle. */
const statusOf = (peers: number[]) => ({
  followsRoute: true,
  heldForOthers: 0,
  eventsDropped: 0,
  peers: peers.map(
    (peer): PeerStatus => ({
      peer,
      version: 2,
      confirmed: true,
      willRelay: false,
      willHold: false,
      session: false,
      handshakePending: false,
      believedReachable: false,
      stopped: false,
      holders: [],
      usableHolders: [],
      sealedNext: 0,
      sealedAcknowledged: 0,
      sent: 0,
      delivered: 0,
      handshakes: 0,
      sessions: 0,
      validated: 0,
      waiting: 0,
      candidates: [],
    }),
  ),
});

/** An offer from `peer` (2 unless said), accepted, then its code: the screen at the comparison. */
async function comparing(handle: string, role: 'say' | 'check' = 'say', peer = 2) {
  await change(() => applyNodeEvent({ type: 'IntroOffered', peer, handle }));
  await mount(handle);
  await tap('Accept introduction');
  const instruction = role === 'say' ? 'say this code' : 'check the code you hear';
  await change(() => applyNodeEvent({ type: 'IntroCode', peer, handle, code: '001027', role, instruction }));
  node.acceptIntroduction.mockClear();
}

describe('nothing without a tap (C13)', () => {
  for (const role of ['say', 'check'] as const) {
    it(`offer, away and back, code (${role}): no command until a tap; code, role and five checks shown`, async () => {
      const handle = `consent-${role}`;
      await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle }));
      await mount(handle);
      await awayAndBack(handle);
      expect(calls()).toBe(0);
      expect(allText()).toContain('Peer 2 offers to introduce you to someone.');
      await tap('Accept introduction');
      expect(node.acceptIntroduction.mock.calls).toEqual([[handle]]);
      const instruction = role === 'say' ? 'say this code' : 'check the code you hear';
      await change(() => applyNodeEvent({ type: 'IntroCode', peer: 2, handle, code: '001027', role, instruction }));
      await awayAndBack(handle);
      expect(calls()).toBe(1);
      expect(byLabel('Introduction code 001027').map(text)).toEqual(['001 027']);
      expect(byLabel('Introduction role').map(text)).toEqual([instruction]);
      for (const check of checks('Peer 2')) expect(allText()).toContain(check);
      expect(disabled('Codes match')).toBe(true);
      expect(disabled('Codes do not match')).toBe(false);
      expect(getState().peers[9]).toBeUndefined();
    });
  }
});

describe('each tap gives exactly its answer (C13)', () => {
  it('Refuse: refuseIntroduction(handle) only, and the refusal shown', async () => {
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'r' }));
    await mount('r');
    await tap('Refuse introduction');
    expect(node.refuseIntroduction.mock.calls).toEqual([['r']]);
    expect(calls()).toBe(1);
    expect(allText()).toContain('You refused. Nothing was sent; Peer 2 is not told.');
  });

  it('Match, once a name is typed: compareIntroduction(handle, true) only; installed and named at once, event or not (C4)', async () => {
    await comparing('m');
    await typeName(' New one ');
    expect(disabled('Codes match')).toBe(false);
    await tap('Codes match');
    expect(node.compareIntroduction.mock.calls).toEqual([['m', true]]);
    expect(calls()).toBe(1);
    expect(getState().names[9]).toBe('New one');
    expect(getState().intros.m).toMatchObject({ stage: 'installed', newPeer: 9 });
    expect(allText()).toContain('Paired with New one.');
    for (const gone of CONTROLS) expect(byLabel(gone)).toHaveLength(0);
    // The event arrives later: nothing changes.
    await change(() => applyNodeEvent({ type: 'IntroInstalled', handle: 'm', peer: 9 }));
    expect(allText()).toContain('Paired with New one.');
  });

  it('No match: compareIntroduction(handle, false) only; no peer, no name', async () => {
    await comparing('n', 'check');
    const { names, peers } = getState();
    await tap('Codes do not match');
    expect(node.compareIntroduction.mock.calls).toEqual([['n', false]]);
    expect(calls()).toBe(1);
    expect(getState().names).toBe(names);
    expect(getState().peers).toBe(peers);
    expect(allText()).toContain('The introduction failed: the codes did not match.');
  });
});

describe('a press delivered after the person left does nothing (X2, X3: every screen)', () => {
  /** Back: React Navigation removes the route (no longer shown), then the screen goes; then every saved press is delivered. */
  async function leaveThenDeliver(presses: (() => unknown)[]) {
    visit.focused = false;
    await act(async () => root!.unmount());
    root = undefined;
    await act(async () => {
      for (const p of presses) p();
    });
  }

  it('Accept and Refuse, saved while shown: no answer, and the offer stays open for a later visit', async () => {
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'x1' }));
    await mount('x1');
    const buttons = buttonsOf(root!.container);
    expect(buttons.map((b) => b.label)).toEqual(['Accept introduction', 'Refuse introduction']);
    await leaveThenDeliver(buttons.map((b) => b.press));
    expect(calls()).toBe(0);
    expect(getState().intros.x1.stage).toBe('offered');
  });

  it('Match (with a name typed) and No match, saved while shown: no comparison, and it stays open', async () => {
    await comparing('x2');
    await typeName('Desk');
    const buttons = buttonsOf(root!.container);
    expect(buttons.map((b) => b.label)).toEqual(['Codes match', 'Codes do not match']);
    expect(disabled('Codes match')).toBe(false);
    const names = getState().names;
    await leaveThenDeliver(buttons.map((b) => b.press));
    expect(calls()).toBe(0);
    expect(getState().intros.x2.stage).toBe('comparing');
    expect(getState().names).toBe(names);
  });

  it('Back to peers, saved while shown: no navigation', async () => {
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'x3' }));
    await mount('x3');
    await tap('Refuse introduction');
    const buttons = buttonsOf(root!.container);
    expect(buttons.map((b) => b.label)).toEqual(['Back to peers']);
    await leaveThenDeliver(buttons.map((b) => b.press));
    expect(goBack).not.toHaveBeenCalled();
  });
});

describe('an outcome that cannot be known is not claimed (C4)', () => {
  it('an offer the node no longer has open (false): no controls, and not said to have failed', async () => {
    node.acceptIntroduction.mockReturnValue(false);
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'f' }));
    await mount('f');
    await tap('Accept introduction');
    expect(allText()).toContain('Introduction outcome unavailable: the node no longer has this introduction open.');
    for (const gone of CONTROLS) expect(byLabel(gone)).toHaveLength(0);
    expect(byLabel('Back to peers')).toHaveLength(1);
  });

  it('a refusal the node no longer takes (false) says the same', async () => {
    node.refuseIntroduction.mockReturnValue(false);
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'rf' }));
    await mount('rf');
    await tap('Refuse introduction');
    expect(allText()).toContain('Introduction outcome unavailable: the node no longer has this introduction open.');
  });

  it('a match that returns no new pair: nothing was installed, said so, no controls', async () => {
    node.compareIntroduction.mockReturnValue(undefined);
    await comparing('u');
    await typeName('X');
    const { names, peers } = getState();
    await tap('Codes match');
    expect(allText()).toContain('Introduction outcome unavailable: the node no longer has this introduction open; nothing was installed.');
    for (const gone of CONTROLS) expect(byLabel(gone)).toHaveLength(0);
    expect(getState().names).toBe(names);
    expect(getState().peers).toBe(peers);
  });

  it('a comparison that fails (Busy) may have been taken: unknown, not "nothing was installed", and not retried', async () => {
    node.compareIntroduction.mockImplementation(() => {
      throw new Error('Busy');
    });
    await comparing('b');
    await typeName('X');
    await tap('Codes match');
    expect(allText()).toContain(
      'Introduction outcome unavailable: the answer may not have been taken: Busy; if it was taken, the new peer appears in Peers as Peer <number>, without the name typed here.',
    );
    expect(allText()).not.toContain('Nothing was installed');
    for (const gone of CONTROLS) expect(byLabel(gone)).toHaveLength(0);
    expect(node.compareIntroduction).toHaveBeenCalledTimes(1);
  });

  it('an Accept that fails (Busy) may have been taken: unavailable, no controls, not retried; a later code still opens the comparison (K4)', async () => {
    node.acceptIntroduction.mockImplementation(() => {
      throw new Error('Busy');
    });
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'ta' }));
    await mount('ta');
    await tap('Accept introduction');
    expect(allText()).toContain('Introduction outcome unavailable: the answer may not have been taken: Busy.');
    expect(allText()).not.toContain('offers to introduce you');
    for (const gone of CONTROLS) expect(byLabel(gone)).toHaveLength(0);
    expect(calls()).toBe(1);
    await change(() => applyNodeEvent({ type: 'IntroCode', peer: 2, handle: 'ta', code: '654321', role: 'check', instruction: 'check the code you hear' }));
    expect(byLabel('Introduction code 654321')).toHaveLength(1);
    expect(calls()).toBe(1);
  });

  it('a Refuse that fails (Busy) may have been taken: unavailable, no Accept left, not retried (K4)', async () => {
    node.refuseIntroduction.mockImplementation(() => {
      throw new Error('Busy');
    });
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'tr' }));
    await mount('tr');
    await tap('Refuse introduction');
    expect(allText()).toContain('Introduction outcome unavailable: the answer may not have been taken: Busy.');
    expect(allText()).not.toContain('You refused');
    for (const gone of CONTROLS) expect(byLabel(gone)).toHaveLength(0);
    expect(calls()).toBe(1);
  });

  it('while no new pair may be made (settings not saved, and not savable now), Match sends nothing and says why; once they can be saved, the press that was refused, delivered again, still sends nothing; a new tap of Match goes ahead, with the name typed then, after the settings are on disk (K6, L1, M10, T4, U2)', async () => {
    const writeSettings = jest.requireMock<{ writeSettings: jest.Mock<any> }>('../../modules/mdp-platform').writeSettings;
    writeSettings.mockImplementation(() => {
      throw new Error('disk full');
    });
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    await comparing('k');
    await change(() => setPeerName(9, 'Not saved'));
    await typeName('X');
    /** The Match press made now, delivered again below: refused, it is spent (U2). */
    const match = saved('Codes match');
    await change(() => match());
    expect(byLabel('Match unavailable').map(text)[0]).toMatch(/^Match unavailable: the settings could not be saved \(disk full\)/);
    expect(calls()).toBe(0);
    expect(getState().intros.k.stage).toBe('comparing');
    await typeName('Y'); // The person edits the name after being told Match was not done.
    // The same screen, the same comparison: the settings can be saved now.
    writeSettings.mockReset();
    let disk: string | undefined;
    writeSettings.mockImplementation((text: string) => {
      disk = text;
    });
    /** The settings the app holds before the match: on disk before the node installs anything (N8). */
    const requested = JSON.stringify({ names: getState().names, holders: {} });
    expect(JSON.parse(requested).names[9]).toBe('Not saved');
    let diskAtCompare: string | undefined;
    node.compareIntroduction.mockImplementation((_handle: string, matched: boolean) => {
      diskAtCompare = disk;
      return matched ? 9 : undefined;
    });
    expect(disabled('Codes match')).toBe(false);
    await change(() => match()); // The refused press, delivered again: not the person's retry.
    expect(calls()).toBe(0);
    expect(writeSettings).not.toHaveBeenCalled();
    await tap('Codes match'); // The person taps Match again.
    expect(writeSettings).toHaveBeenCalledTimes(1);
    expect(diskAtCompare).toBe(requested);
    expect(writeSettings.mock.invocationCallOrder[0]).toBeLessThan(node.compareIntroduction.mock.invocationCallOrder[0]);
    expect(node.compareIntroduction.mock.calls).toEqual([['k', true]]);
    expect(getState().names[9]).toBe('Y');
    expect(byLabel('Match unavailable')).toHaveLength(0);
  });

  it('while no new pair may be made, No match still answers (K6, L1)', async () => {
    const writeSettings = jest.requireMock<{ writeSettings: jest.Mock<any> }>('../../modules/mdp-platform').writeSettings;
    writeSettings.mockImplementation(() => {
      throw new Error('disk full');
    });
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    await comparing('k');
    await change(() => setPeerName(9, 'Not saved either'));
    await typeName('X');
    await tap('Codes match');
    expect(byLabel('Match unavailable')).toHaveLength(1);
    await tap('Codes do not match');
    expect(node.compareIntroduction.mock.calls).toEqual([['k', false]]);
    writeSettings.mockReset();
  });

  it('events lost while waiting for the code: the wait ends as unavailable; a code that comes later opens the comparison', async () => {
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'w' }));
    await mount('w');
    await tap('Accept introduction');
    expect(allText()).toContain('Accepted. Waiting for the code');
    await change(() => applyNodeEvent({ type: 'EventsDropped', count: 4 }));
    expect(allText()).toContain('Introduction outcome unavailable: node events were lost while it waited for the code.');
    await change(() => applyNodeEvent({ type: 'IntroCode', peer: 2, handle: 'w', code: '123456', role: 'say', instruction: 'say this code' }));
    expect(byLabel('Introduction code 123456')).toHaveLength(1);
  });

  const BUSY_MATCH =
    'Introduction outcome unavailable: the answer may not have been taken: Busy; if it was taken, the new peer appears in Peers as Peer <number>, without the name typed here.';

  /** A Match with this name that got no answer (Busy); then the screen is left. */
  async function matchWithoutAnswer(handle: string, name: string, introducer = 2) {
    node.compareIntroduction.mockImplementation(() => {
      throw new Error('Busy');
    });
    await comparing(handle, 'say', introducer);
    await typeName(name);
    await tap('Codes match');
    expect(allText()).toContain(BUSY_MATCH);
    await act(async () => root!.unmount());
    root = undefined;
  }

  it('a Match that got no answer says the new peer, if installed, shows unnamed; its IntroInstalled after the screen was left installs it as Peer <n>, with no name carried over (S7)', async () => {
    await matchWithoutAnswer('bn', ' Kitchen ');
    await change(() => applyNodeEvent({ type: 'IntroInstalled', handle: 'bn', peer: 11 }));
    expect(getState().names[11]).toBeUndefined();
    expect(getState().intros.bn).toEqual({ handle: 'bn', peer: 2, stage: 'installed', newPeer: 11, code: '001027', role: 'say', instruction: 'say this code', why: expect.any(String) });
    expect(getState().peers[11]).toBeDefined();
    await mount('bn');
    expect(allText()).toContain('Paired with Peer 11.');
    expect(node.compareIntroduction).toHaveBeenCalledTimes(1);
  });

  it('with no node (its lookup throws), Match sends nothing and says the node is not running, with no note on a new peer (U3)', async () => {
    await comparing('nl');
    await typeName('Lamp');
    jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockImplementationOnce(() => {
      throw new Error('the node is not running: not started');
    });
    await tap('Codes match');
    expect(calls()).toBe(0);
    expect(getState().intros.nl).toMatchObject({ stage: 'unknown', why: 'the node is not running' });
    expect(allText()).toContain('Introduction outcome unavailable: the node is not running.');
    expect(allText()).not.toContain('appears in Peers');
  });

  it('a Match that fails other than Busy (NotRunning) may not have been taken, with no note on a new peer: only Busy leaves it unanswered (U3)', async () => {
    node.compareIntroduction.mockImplementationOnce(() => {
      throw new Error('NotRunning');
    });
    await comparing('nb');
    await typeName('Lamp');
    await tap('Codes match');
    expect(node.compareIntroduction).toHaveBeenCalledTimes(1);
    expect(getState().intros.nb).toMatchObject({ stage: 'unknown', why: 'the answer may not have been taken: NotRunning' });
    expect(allText()).not.toContain('appears in Peers');
  });

  it('a No match that got no answer says only that it may not have been taken: it makes no new peer either way (S7)', async () => {
    node.compareIntroduction.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    await comparing('nn');
    await typeName('Lamp');
    await tap('Codes do not match');
    expect(getState().intros.nn).toMatchObject({ stage: 'unknown', why: 'the answer may not have been taken: Busy' });
    expect(allText()).not.toContain('appears in Peers');
  });

  it('the old pair 5, its notice lost, removed before the Match; the new pair takes 5: it is on Peers, unnamed, as Peer 5 (T1, U4, V4)', async () => {
    // The introducer, 2, is a pair announced in this run (V4).
    await change(() => applyNodeEvent({ type: 'Paired', peer: 2 }));
    // Since Ready (no 5), the old pair 5's Paired was lost: only a status read shows it.
    expect(getState().peers[5]).toBeUndefined();
    await change(() => applyNodeEvent({ type: 'EventsDropped', count: 1 }));
    await change(() => setStatus(statusOf([2, 5])));
    expect(getState().peers[5]).toBeDefined();
    await change(() => removePeer(5, true)); // Its announcement still owed: a notice for 5 cannot be told apart.
    expect(getState().removed[5]).toBe(1);
    await matchWithoutAnswer('t1', 'Kitchen');
    await change(() => applyNodeEvent({ type: 'IntroInstalled', handle: 't1', peer: 5 })); // The new pair's notice, the only one.
    // It paid the old pair's owed announcement: only logged, no row from it (V4).
    expect(getState().removed[5]).toBe(0);
    expect(getState().peers[5]).toBeUndefined();
    await change(() => setStatus(statusOf([2, 5]))); // The next status read: the new pair 5.
    expect(getState().peers[5]).toBeDefined();
    expect(peerName(getState().names, 5)).toBe('Peer 5');
    expect(node.compareIntroduction).toHaveBeenCalledTimes(1);
  });

  it('the introducer removed after the Match, before the new pair\'s notice: the installation names nothing, neither the name of its own Match nor that of an earlier Match that got no answer (T2, AD2)', async () => {
    // AD2: an earlier Match, from introducer 2, with Kitchen typed, got no answer.
    await change(() => applyNodeEvent({ type: 'Paired', peer: 2 }));
    await matchWithoutAnswer('first', 'Kitchen', 2);
    // T2: the Match, from introducer 3, then 3 removed before the new pair's notice comes.
    await change(() => applyNodeEvent({ type: 'Paired', peer: 3 }));
    await matchWithoutAnswer('t2', 'Desk', 3);
    await change(() => removePeer(3, true));
    expect(getState().intros.t2).toBeUndefined();
    await change(() => applyNodeEvent({ type: 'IntroInstalled', handle: 't2', peer: 14 }));
    expect(getState().names[14]).toBeUndefined();
    expect(getState().peers[14]).toBeDefined();
    expect(Object.values(getState().names)).not.toContain('Kitchen');
    expect(Object.values(getState().names)).not.toContain('Desk');
    expect(node.compareIntroduction.mock.calls).toEqual([['first', true], ['t2', true]]);
  });

  /** The `onPress` the button with this label has now, to call later, as a press delivered again or late would be. */
  function saved(label: string): () => void {
    let fiber = byLabel(label)[0].unstable_fiber;
    while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
    return fiber!.memoizedProps.onPress;
  }

  it('a Match press delivered twice, the first answered with the new pair: one comparison; the second neither sends nor overwrites what the first recorded (T4)', async () => {
    await comparing('d1');
    await typeName('Kitchen');
    const match = saved('Codes match');
    await change(() => match());
    await change(() => match());
    expect(node.compareIntroduction.mock.calls).toEqual([['d1', true]]);
    expect(getState().intros.d1).toMatchObject({ stage: 'installed', newPeer: 9 });
    expect(getState().names[9]).toBe('Kitchen');
    expect(allText()).toContain('Paired with Kitchen.');
    expect(allText()).not.toContain('nothing was installed');
  });

  it('a Match press delivered twice, the first without an answer (Busy): one comparison; the outcome stays unavailable, not "nothing was installed" (T4)', async () => {
    node.compareIntroduction.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    await comparing('d2');
    await typeName('Kitchen');
    const match = saved('Codes match');
    await change(() => match());
    await change(() => match());
    expect(node.compareIntroduction).toHaveBeenCalledTimes(1);
    expect(allText()).toContain(BUSY_MATCH);
    expect(allText()).not.toContain('nothing was installed');
  });

  it('a Match press made for one code, delivered after the node replaced the entry with another code at the same stage: nothing sent, the new code stays; the new comparison starts with no name, so a new tap answers it once, with the name typed for it (U5, V3)', async () => {
    await comparing('d4');
    await typeName('Kitchen');
    const match = saved('Codes match'); // Made while 001 027 was shown.
    await change(() => applyNodeEvent({ type: 'IntroCode', peer: 2, handle: 'd4', code: '654321', role: 'check', instruction: 'check the code you hear' }));
    expect(getState().intros.d4.stage).toBe('comparing');
    await change(() => match());
    expect(calls()).toBe(0);
    expect(byLabel('Introduction code 654321')).toHaveLength(1);
    // The name typed for 001 027 is not this comparison's (V3).
    expect(byLabel('Name for the new peer')[0].props.value).toBe('');
    expect(disabled('Codes match')).toBe(true);
    expect(byLabel('Match unavailable')).toHaveLength(0);
    await typeName('Desk');
    await tap('Codes match');
    expect(node.compareIntroduction.mock.calls).toEqual([['d4', true]]);
    expect(getState().names[9]).toBe('Desk');
  });

  it('a Match refused by the settings check for one code: once the node gives another code, that refusal is not shown beside it, and the name typed is gone; for the same comparison renewed, both stay (V3)', async () => {
    const writeSettings = jest.requireMock<{ writeSettings: jest.Mock<any> }>('../../modules/mdp-platform').writeSettings;
    writeSettings.mockImplementation(() => {
      throw new Error('disk full');
    });
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    await comparing('v3');
    await change(() => setPeerName(9, 'Not saved'));
    await typeName('Kitchen');
    await tap('Codes match');
    // The refused Match renewed the entry for the same comparison: its name and refusal stay.
    expect(byLabel('Match unavailable')).toHaveLength(1);
    expect(byLabel('Name for the new peer')[0].props.value).toBe('Kitchen');
    await change(() => applyNodeEvent({ type: 'IntroCode', peer: 2, handle: 'v3', code: '654321', role: 'say', instruction: 'say this code' }));
    expect(byLabel('Introduction code 654321')).toHaveLength(1);
    expect(byLabel('Match unavailable')).toHaveLength(0);
    expect(byLabel('Name for the new peer')[0].props.value).toBe('');
    expect(disabled('Codes match')).toBe(true);
    expect(calls()).toBe(0);
    writeSettings.mockReset();
  });

  it('an Accept press delivered twice accepts once and stays accepted (T4)', async () => {
    await change(() => applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: 'd3' }));
    await mount('d3');
    const accept = saved('Accept introduction');
    await change(() => accept());
    await change(() => accept());
    expect(node.acceptIntroduction.mock.calls).toEqual([['d3']]);
    expect(getState().intros.d3.stage).toBe('accepted');
  });

  it('a node that stops for good during the comparison: the controls go', async () => {
    await comparing('s');
    await change(() => setNodeError('NotRunning'));
    expect(allText()).toContain('Introduction outcome unavailable: the node is not running.');
    for (const gone of CONTROLS) expect(byLabel(gone)).toHaveLength(0);
    expect(calls()).toBe(0);
  });
});

describe('the five checks, in spec 07\'s words (C5)', () => {
  it('item 3 asks for the same introducer on both sides, and names this device\'s', () => {
    expect(checks('Laptop')).toEqual([
      'The six digits are equal.',
      'Exactly one screen says "say this code" and the other "check the code you hear".',
      'Each code is for the introduction to this other person, from the same introducer, named before you accepted (on this device: Laptop).',
      'You compare over a channel the introducer cannot alter, on which you recognize each other.',
      'An introduction that ends with a code on one side and none on the other, or with two codes that differ, is a failed attempt, not a delay: count it.',
    ]);
  });
});
