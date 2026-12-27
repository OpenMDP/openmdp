/**
 * Holder setup mounted on the real state store, with a status that lists the
 * pairs: a saved choice the node does not report (a command at start or by
 * hand that got no answer, `Busy`) shows beside what the node reports, and
 * its Use or Clear stays enabled (C8, L5), until a status read reports it
 * (K3); every pair has its row, also one with no holder to choose (K11);
 * an unconfirmed change is retired by the status read that confirms it, also
 * when nothing renders between that read and a stop, and never by a local
 * edit of the status (P3); it is said again when the person comes back to
 * the screen before that read, and a newer Use or Clear replaces it (Q2);
 * a press delivered after the screen left, or after its pair or holder was
 * removed, sends and saves nothing, while a fresh one for a holder offered
 * now still does (V1), also one delivered between Back and the screen's
 * unmount, with React Navigation's own stack (W1), and a Clear pressed while
 * enabled for a pair removed since (W6).
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { createNavigationContainerRef, NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { act } from 'react';
import { createRoot, type Root, type TestInstance } from 'test-renderer';

import { isDisabled, tapButton } from '../testing/buttons';
import type { NodeStatus, PeerStatus } from '../mdp/types';
import type { RootStackParamList, ScreenProps } from '../navigation';
import { askHolder, getState, removePeer, setHolderChoice, setHoldersApplied, setNodeError, setSettings, settingsWithout, setStatus } from '../state/store';
import { HoldersScreen, offeredNow } from './HoldersScreen';

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

const pair = (peer: number, change: Partial<PeerStatus>): PeerStatus =>
  ({ peer, willHold: false, holders: [], usableHolders: [], ...change }) as PeerStatus;

let root: Root;
/** The screen's focus as React Navigation reports it at a press (`navigation.isFocused()`). */
let focused: boolean;
/** Holder setup on top of the stack: focused until the test leaves it. */
function screen() {
  focused = true;
  const props = { navigation: { isFocused: () => focused }, route: { key: 'Holders', name: 'Holders' } };
  return <HoldersScreen {...(props as unknown as ScreenProps<'Holders'>)} />;
}
let setHolders: jest.Mock<(pair: number, holders: number[]) => boolean>;

beforeEach(async () => {
  setHolders = jest.fn(() => true);
  jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockReturnValue({ setHolders });
  askHolder(undefined); // No unconfirmed change left by an earlier test in the shared store.
  root = createRoot();
  await act(async () => root.render(screen()));
});

afterEach(async () => {
  await act(async () => root.unmount());
});

const byLabel = (label: string): TestInstance[] =>
  root.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true });

function text(n: TestInstance | string): string {
  return typeof n === 'string' ? n : n.children.map(text).join('');
}

const disabled = (label: string) => isDisabled(byLabel(label)[0]);
const tap = (label: string) => tapButton(byLabel(label)[0], label);

const USE = 'Use Peer 7 as holder for Peer 2';
const CLEAR = 'Clear holder for Peer 2';

const statusWith = (holders: number[]): NodeStatus => ({
  followsRoute: true,
  heldForOthers: 0,
  eventsDropped: 0,
  peers: [pair(2, { holders }), pair(7, { willHold: true })],
});

const busy = () =>
  setHolders.mockImplementationOnce(() => {
    throw new Error('Busy');
  });

describe('a saved holder choice the node does not report (C8)', () => {
  it('shows as not confirmed, with what the node reports; Use applies it; then it shows as chosen', async () => {
    // As at start: the choice loaded, the node answered Busy, the status shows no holder for pair 2.
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, 7);
    });
    expect(text(root.container)).toContain('Holder: Peer 7 (not confirmed: the node reports none)');
    expect(disabled(USE)).toBe(false);
    await tap(USE);
    expect(setHolders).toHaveBeenCalledWith(2, [7]);
    expect(text(root.container)).toContain('Holder: Peer 7 (not usable yet)');
    expect(disabled(USE)).toBe(true);
  });
});

describe('a status read confirms a choice answered Busy (K3)', () => {
  it('once a read lists the chosen holder for the pair, the choice shows as applied, with no tap', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, 7);
    });
    expect(text(root.container)).toContain('Holder: Peer 7 (not confirmed: the node reports none)');
    await act(async () => setStatus(statusWith([7])));
    expect(text(root.container)).toContain('Holder: Peer 7 (not usable yet)');
    expect(text(root.container)).not.toContain('not confirmed');
    expect(disabled(USE)).toBe(true);
    expect(setHolders).not.toHaveBeenCalled();
  });
});

describe('Use or Clear that gets no answer (Busy) is not a definite "not changed" (L5)', () => {
  it('Use, Busy, then the node applies it: not confirmed until a read reports it, then chosen; sent once', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    busy();
    await tap(USE);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    expect(text(root.container)).not.toContain('Not changed');
    expect(getState().holderChoice[2]).toBe(7);
    expect(text(root.container)).toContain('Holder: Peer 7 (not confirmed: the node reports none)');
    expect(disabled(USE)).toBe(false);
    await act(async () => setStatus(statusWith([7])));
    expect(text(root.container)).toContain('Holder: Peer 7 (not usable yet)');
    expect(text(root.container)).not.toContain('Holder change not confirmed'); // Confirmed now, with no tap (M4).
    expect(disabled(CLEAR)).toBe(false);
    expect(setHolders).toHaveBeenCalledTimes(1);
  });

  it('Clear, Busy, then the node applies it: not confirmed while it still reports the holder, then none', async () => {
    await act(async () => {
      setStatus(statusWith([7]));
      setHolderChoice(2, 7);
    });
    busy();
    await tap(CLEAR);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    expect(getState().holderChoice[2]).toBeUndefined();
    expect(text(root.container)).toContain('Holder: none (not confirmed: the node reports Peer 7)');
    expect(disabled(CLEAR)).toBe(false);
    await act(async () => setStatus(statusWith([])));
    expect(text(root.container)).toContain('Holder: none');
    expect(text(root.container)).not.toContain('not confirmed: the node');
    expect(text(root.container)).not.toContain('Holder change not confirmed'); // Confirmed now, with no tap (M4).
    expect(disabled(CLEAR)).toBe(true);
    expect(setHolders).toHaveBeenCalledTimes(1);
  });

  it('Use, Busy, and the node never applies it: still not confirmed; Use sends it again only on a tap', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    busy();
    await tap(USE);
    await act(async () => setStatus(statusWith([])));
    expect(text(root.container)).toContain('Holder: Peer 7 (not confirmed: the node reports none)');
    expect(text(root.container)).toContain('Holder change not confirmed: Busy'); // Still not confirmed: still said.
    expect(setHolders).toHaveBeenCalledTimes(1);
    await tap(USE);
    expect(setHolders).toHaveBeenCalledTimes(2);
    expect(text(root.container)).toContain('Holder: Peer 7 (not usable yet)');
    expect(text(root.container)).not.toContain('Holder change not confirmed');
  });
});

describe('a definite refusal is not an unconfirmed change (M4)', () => {
  it('Not changed stays, whatever a later status read reports', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    setHolders.mockReturnValueOnce(false);
    await tap(USE);
    expect(text(root.container)).toContain('Not changed: the node has no such pair; nothing chosen');
    await act(async () => setStatus(statusWith([7])));
    expect(text(root.container)).toContain('Not changed: the node has no such pair; nothing chosen');
  });

  it('an unconfirmed change goes only when the read reports it for that pair', async () => {
    await act(async () => {
      setStatus({ ...statusWith([]), peers: [...statusWith([]).peers, pair(3, { holders: [7] })] });
      setHolderChoice(2, undefined);
    });
    busy();
    await tap(USE);
    await act(async () => setStatus({ ...statusWith([]), peers: [...statusWith([]).peers, pair(3, { holders: [7] })] }));
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
  });
});

describe('an unconfirmed change is retired by the first status after it that confirms it, and only by that (N5)', () => {
  it('Use, Busy, a read confirms it, then the node stops (no status): the message does not come back', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    busy();
    await tap(USE);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    await act(async () => setStatus(statusWith([7])));
    expect(text(root.container)).not.toContain('Holder change not confirmed');
    await act(async () => setNodeError('NotRunning'));
    expect(getState().status).toBeUndefined();
    expect(text(root.container)).not.toContain('Holder change not confirmed');
  });

  it('a status from before the command that already reports the holder asked for does not hide its Busy; the next read does', async () => {
    const before = statusWith([7]);
    await act(async () => {
      setStatus(before);
      setHolderChoice(2, 8); // Saved 8, the node reports 7: Use 7 is enabled.
    });
    expect(disabled(USE)).toBe(false);
    busy();
    await tap(USE);
    expect(getState().status).toBe(before);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    await act(async () => setStatus(statusWith([7])));
    expect(text(root.container)).not.toContain('Holder change not confirmed');
  });
});

describe('the status read itself retires an unconfirmed change, not a render or a local edit (P3)', () => {
  it('Use, Busy, then a read that confirms it and a stop before the screen renders again: the message goes for good', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    busy();
    await tap(USE);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    await act(async () => {
      setStatus(statusWith([7]));
      setNodeError('NotRunning');
    });
    expect(getState().status).toBeUndefined();
    expect(text(root.container)).not.toContain('Holder change not confirmed');
  });

  it('a local edit of the status (another pair applied) neither confirms it, even when the edited status reports it; a read does; a local edit after that does not bring it back', async () => {
    await act(async () => {
      setStatus(statusWith([7]));
      setHolderChoice(2, 8); // Saved 8, the node reports 7: Use 7 is enabled.
    });
    busy();
    await tap(USE);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    const before = getState().status;
    await act(async () => setHoldersApplied(7, [])); // A new status object, made here: pair 2 still reported with 7.
    expect(getState().status).not.toBe(before);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    await act(async () => setStatus(statusWith([7])));
    expect(text(root.container)).not.toContain('Holder change not confirmed');
    await act(async () => setHoldersApplied(2, []));
    expect(text(root.container)).not.toContain('Holder change not confirmed');
  });
});

describe('an unconfirmed change is said until a read confirms it, also after leaving and coming back (Q2)', () => {
  /** Leaves Holder setup and opens it again: a new screen on the same store. */
  async function reopen() {
    await act(async () => root.unmount());
    root = createRoot();
    await act(async () => root.render(screen()));
  }

  it('saved 8, the node reports 7, Use 7 gets Busy; leave and come back with no read: the message is there; the matching read removes it', async () => {
    await act(async () => {
      setStatus(statusWith([7]));
      setHolderChoice(2, 8);
    });
    busy();
    await tap(USE);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    await reopen();
    // The row looks confirmed from the status of before the tap; the message still says it is not.
    expect(text(root.container)).toContain('Holder: Peer 7 (not usable yet)');
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    await act(async () => setStatus(statusWith([7])));
    expect(text(root.container)).not.toContain('Holder change not confirmed');
    await reopen();
    expect(text(root.container)).not.toContain('Holder change not confirmed');
  });

  it('a newer Use or Clear replaces it: taken, or refused for good; it does not come back after leaving', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    busy();
    await tap(USE);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    setHolders.mockReturnValueOnce(false);
    await tap(CLEAR);
    expect(text(root.container)).toContain('Not changed: the node has no such pair; nothing chosen');
    expect(text(root.container)).not.toContain('Holder change not confirmed');
    await reopen();
    expect(text(root.container)).not.toContain('Holder change not confirmed');
    busy();
    await tap(USE);
    expect(text(root.container)).toContain('Holder change not confirmed: Busy');
    await tap(CLEAR);
    expect(text(root.container)).not.toContain('Holder change not confirmed');
    await reopen();
    expect(text(root.container)).not.toContain('Holder change not confirmed');
  });
});

describe('every pair has its row (K11)', () => {
  it('a pair with no holder to choose: Holder: none, and Clear disabled', async () => {
    await act(async () => setStatus({ followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [pair(4, {})] }));
    expect(text(root.container)).toContain('No peer has offered to hold. Pair with a holder first.');
    expect(text(root.container)).toContain('Holder: none');
    expect(disabled('Clear holder for Peer 4')).toBe(true);
    await expect(tap('Clear holder for Peer 4')).rejects.toThrow('is disabled');
  });
});

describe('a Use or Clear press delivered late acts only for a choice offered now, on the screen shown (V1)', () => {
  /** The `onPress` the button with this label has now, to call later, as a press delivered late would be. */
  function saved(label: string): () => void {
    let fiber = byLabel(label)[0].unstable_fiber;
    while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
    return fiber!.memoizedProps.onPress;
  }

  /** Leaves Holder setup: React Navigation removes the route (no longer focused), then the screen goes. */
  async function leave() {
    focused = false;
    await act(async () => root.unmount());
  }
  async function open() {
    root = createRoot();
    await act(async () => root.render(screen()));
  }

  /** What Remove pair does for `peer` once the node answered: the settings without it, then its removal. */
  const removed = (peer: number) =>
    act(async () => {
      setSettings(settingsWithout(getState(), peer));
      removePeer(peer, true);
    });

  it('Use 7 for 2 saved, the screen left, 7 removed (its choice forgotten), then the press: no command, and 7 not chosen again; a fresh Use for a holder offered now still works', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    const use = saved(USE);
    await tap(USE);
    expect(getState().holderChoice[2]).toBe(7);
    await leave();
    await removed(7);
    expect(getState().holderChoice[2]).toBeUndefined();
    await act(async () => use());
    expect(setHolders).toHaveBeenCalledTimes(1);
    expect(getState().holderChoice[2]).toBeUndefined();
    // A new pair 7 that offers to hold: a fresh button for it works.
    await act(async () => setStatus(statusWith([])));
    await open();
    await tap(USE);
    expect(setHolders.mock.calls).toEqual([[2, [7]], [2, [7]]]);
    expect(getState().holderChoice[2]).toBe(7);
  });

  it('on the screen still shown, a Use made before 7 was removed: no command, no choice', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    const use = saved(USE);
    await removed(7);
    await act(async () => use());
    expect(setHolders).not.toHaveBeenCalled();
    expect(getState().holderChoice[2]).toBeUndefined();
  });

  it('on the screen still shown, a Clear pressed while enabled (2 has holder 7) and delivered after 2 was removed: no command, and no choice for 2 (W6)', async () => {
    await act(async () => {
      setStatus(statusWith([7]));
      setHolderChoice(2, 7);
    });
    expect(disabled(CLEAR)).toBe(false);
    const clear = saved(CLEAR);
    await removed(2);
    await act(async () => clear());
    expect(setHolders).not.toHaveBeenCalled();
    expect(2 in getState().holderChoice).toBe(false);
  });

  it('a holder that no longer offers to hold: no command; once the node reports it offering again, the choice is offered now and the press goes ahead; a pair is never offered as its own holder', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    const use = saved(USE);
    await act(async () => setStatus({ ...statusWith([]), peers: [pair(2, {}), pair(7, { willHold: false })] }));
    await act(async () => use());
    expect(setHolders).not.toHaveBeenCalled();
    expect(getState().holderChoice[2]).toBeUndefined();
    await act(async () => setStatus({ ...statusWith([]), peers: [pair(2, { willHold: true }), pair(7, { willHold: true })] }));
    expect(offeredNow(2, 2)).toBe(false);
    expect(offeredNow(2, 7)).toBe(true);
    expect(offeredNow(2, 8)).toBe(false);
    expect(offeredNow(3, undefined)).toBe(false);
    expect(offeredNow(2, undefined)).toBe(true);
    await act(async () => use());
    expect(setHolders.mock.calls).toEqual([[2, [7]]]);
  });

  it('in Strict Mode (effects run, are cleaned up, and run again on mount) the screen shown still acts: a tap sends once', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    await leave();
    root = createRoot({ isStrictMode: true });
    await act(async () => root.render(screen()));
    await tap(USE);
    expect(setHolders.mock.calls).toEqual([[2, [7]]]);
    expect(getState().holderChoice[2]).toBe(7);
  });

  it('a press delivered after the screen left, with nothing else changed: no command', async () => {
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    const use = saved(USE);
    await leave();
    await act(async () => use());
    expect(setHolders).not.toHaveBeenCalled();
    expect(getState().holderChoice[2]).toBeUndefined();
    await open();
  });
  it('Back (the header arrow or Android Back) removes the route before the screen unmounts: a Use enabled and saved, delivered in between, sends and saves nothing; neither pair nor holder changed (W1)', async () => {
    await act(async () => root.unmount());
    await act(async () => {
      setStatus(statusWith([]));
      setHolderChoice(2, undefined);
    });
    // React Navigation's own native stack, Holder setup above Peers, as the app has it.
    const Stack = createNativeStackNavigator<RootStackParamList>();
    const Peers = () => null;
    const nav = createNavigationContainerRef<RootStackParamList>();
    root = createRoot();
    await act(async () =>
      root.render(
        <NavigationContainer ref={nav} initialState={{ routes: [{ name: 'Peers' }, { name: 'Holders' }] }}>
          <Stack.Navigator>
            <Stack.Screen name="Peers" component={Peers} />
            <Stack.Screen name="Holders" component={HoldersScreen} />
          </Stack.Navigator>
        </NavigationContainer>,
      ),
    );
    expect(disabled(USE)).toBe(false);
    const use = saved(USE);
    let mounted = false;
    await act(async () => {
      nav.goBack(); // What the header arrow and Android Back do.
      mounted = byLabel('Holder setup screen').length === 1; // Not unmounted yet: React has not rendered the removal.
      use();
    });
    expect(mounted).toBe(true);
    expect(byLabel('Holder setup screen')).toEqual([]);
    expect(setHolders).not.toHaveBeenCalled();
    expect(getState().holderChoice[2]).toBeUndefined();
    expect(offeredNow(2, 7)).toBe(true); // The choice was still offered: only leaving stopped it.
  });
});
