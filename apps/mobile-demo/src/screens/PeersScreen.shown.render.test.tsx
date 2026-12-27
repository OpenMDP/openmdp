/**
 * The Peers screen mounted on a store of its own (this file's): a press
 * delivered after another screen was opened on top opens nothing (X2, X3:
 * every screen); a peer's row saved before its pair was removed opens
 * nothing once Peers is shown again (Y1), also once a new pair has its
 * number and a name (Z1); an introduction's row saved before the entry left
 * the list opens nothing, and one still listed opens it (Z2). Each case
 * arranges the rows it presses, with numbers and handles of its own, so it
 * holds alone and in any order.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { act } from 'react';
import { createRoot, type Root } from 'test-renderer';

import { buttonsOf } from '../testing/buttons';
import type { ScreenProps } from '../navigation';
import { applyNodeEvent, getState, removePeer, setIntroStage, setPeerName, setSettings, settingsWithout } from '../state/store';
import { PeersScreen } from './PeersScreen';

jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

let root: Root;
let navigate: jest.Mock;
/** Whether Peers is shown, as React Navigation reports it at a press (`navigation.isFocused()`). */
let focused: boolean;

beforeEach(async () => {
  navigate = jest.fn();
  focused = true;
  root = createRoot();
  const props = { navigation: { navigate, isFocused: () => focused }, route: { key: 'Peers', name: 'Peers' } } as unknown as ScreenProps<'Peers'>;
  await act(async () => root.render(<PeersScreen {...props} />));
});

afterEach(async () => {
  await act(async () => root.unmount());
});

/** The handler the button or row with this label has now, to call later, as a press already on its way would be. */
function saved(label: string): () => unknown {
  const found = buttonsOf(root.container).find((b) => b.label === label);
  if (!found) throw new Error(`nothing labelled ${label}`);
  return found.press;
}

describe('a press delivered after another screen was opened on top (X2, X3: every screen)', () => {
  it('every button and row, saved while shown: opens nothing; shown again, a press opens its screen', async () => {
    await act(async () => {
      applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] });
      applyNodeEvent({ type: 'IntroOffered', peer: 2, handle: '17' });
    });
    const buttons = buttonsOf(root.container);
    const labels = buttons.map((b) => b.label);
    expect(labels.slice(0, 3)).toEqual(['Pair a new peer', 'Holder setup', 'Status and log']);
    expect(labels).toContain('Review introduction 17');
    expect(labels).toContain('Open chat with Peer 2');
    focused = false; // Another screen on top (Chat, say): Peers is not shown.
    await act(async () => {
      for (const b of buttons) b.press();
    });
    expect(navigate).not.toHaveBeenCalled();
    focused = true; // Back on Peers.
    await act(async () => buttons[0].press());
    expect(navigate.mock.calls).toEqual([['Pair']]);
  });
});

describe("a peer's row opens Chat only for the pair it was made for, while it is current at the press (Y1, Z1)", () => {
  it("the row of 5, saved while shown, then 5's Chat on top, 5 removed there, and Peers shown again: the saved row opens nothing; 2's row, saved with it, opens 2's Chat", async () => {
    await act(async () => {
      applyNodeEvent({ type: 'Paired', peer: 2 });
      applyNodeEvent({ type: 'Paired', peer: 5 });
    });
    const row5 = saved('Open chat with Peer 5');
    const row2 = saved('Open chat with Peer 2');
    focused = false; // 5's Chat on top.
    await act(async () => removePeer(5, true)); // Remove pair, confirmed in that Chat.
    focused = true; // Back on Peers.
    expect(buttonsOf(root.container).map((b) => b.label)).not.toContain('Open chat with Peer 5');
    await act(async () => row5());
    expect(navigate).not.toHaveBeenCalled();
    await act(async () => row2());
    expect(navigate.mock.calls).toEqual([['Chat', { peer: 2, incarnation: 0 }]]);
  });

  it("the row of Laptop (8), saved while shown; Laptop removed in its Chat; a new pair given 8 and named Tablet; Peers shown again: Laptop's saved row opens nothing, Tablet's row opens Tablet's Chat, and 3's row, saved with Laptop's, opens 3's Chat (Z1)", async () => {
    await act(async () => {
      applyNodeEvent({ type: 'Paired', peer: 3 });
      applyNodeEvent({ type: 'Paired', peer: 8 });
      setPeerName(8, 'Laptop');
    });
    const laptop = saved('Open chat with Laptop');
    const row3 = saved('Open chat with Peer 3');
    focused = false; // Laptop's Chat on top.
    await act(async () => {
      setSettings(settingsWithout(getState(), 8)); // Remove pair, confirmed in that Chat: the settings first,
      removePeer(8, true); // then the pair.
    });
    // The person pairs another device (Pair, on top of Peers): the node gives it 8, and the person names it.
    await act(async () => {
      applyNodeEvent({ type: 'Paired', peer: 8 });
      setPeerName(8, 'Tablet');
    });
    focused = true; // Back on Peers.
    const labels = buttonsOf(root.container).map((b) => b.label);
    expect(labels).toContain('Open chat with Tablet');
    expect(labels).not.toContain('Open chat with Laptop');
    await act(async () => laptop());
    expect(navigate).not.toHaveBeenCalled();
    await act(async () => saved('Open chat with Tablet')());
    await act(async () => row3());
    expect(navigate.mock.calls).toEqual([
      ['Chat', { peer: 8, incarnation: 1 }],
      ['Chat', { peer: 3, incarnation: 0 }],
    ]);
  });
});

describe("an introduction's row opens it only while it is still listed at the press (Z2)", () => {
  it('saved while shown: one refused since and one gone with its removed introducer open nothing; one ended since, still listed, opens (spec 07: an ended entry is told as failed)', async () => {
    await act(async () => {
      applyNodeEvent({ type: 'Paired', peer: 4 });
      applyNodeEvent({ type: 'Paired', peer: 9 });
      applyNodeEvent({ type: 'IntroOffered', peer: 4, handle: '31' });
      applyNodeEvent({ type: 'IntroOffered', peer: 4, handle: '32' });
      applyNodeEvent({ type: 'IntroOffered', peer: 9, handle: '33' });
    });
    const [refused, ended, gone] = ['31', '32', '33'].map((h) => saved(`Review introduction ${h}`));
    focused = false; // Introduction 31 on top, then 9's Chat.
    await act(async () => {
      setIntroStage('31', 'refused'); // Refuse, on the Introduction screen.
      applyNodeEvent({ type: 'IntroEnded', peer: 4, handle: '32', why: 'the introducer gave up' });
      removePeer(9, true); // 9 removed in its Chat: its introductions go with it.
    });
    focused = true; // Back on Peers.
    const labels = buttonsOf(root.container).map((b) => b.label);
    expect(labels).toContain('Review introduction 32');
    expect(labels).not.toContain('Review introduction 31');
    expect(labels).not.toContain('Review introduction 33');
    await act(async () => {
      refused();
      gone();
    });
    expect(navigate).not.toHaveBeenCalled();
    await act(async () => ended());
    expect(navigate.mock.calls).toEqual([['Introduction', { handle: '32' }]]);
  });
});
