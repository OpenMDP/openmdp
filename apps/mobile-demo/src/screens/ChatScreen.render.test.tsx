/**
 * The Chat screen mounted: a packet held after a failed file write is
 * written again only for the same draft (R6, spec 06 "Writing"); a removal
 * saves the settings without the pair first and removes nothing if that
 * fails, and says what is known when the node does not erase it or does
 * not answer (R17, C15, L3, with the real settings subscription); an opened
 * file is not said to have a line here (C6); a failed file operation leaves
 * no earlier result (C10); one file operation at a time (K7); a sealing
 * that timed out says the line may have gone (K10); a file operation's
 * result does not clear a send's failure (L9); a file read the node did not
 * answer is not said to have failed (Q4); a file picked before the screen
 * was left is still opened, its line and FileRead kept (V2), and handed to
 * the node again when picked again (W3); while it is being opened, a Chat
 * visited again starts no file operation either (W2), and refuses a tap on
 * either button (X4); a picker closed with nothing picked says nothing and
 * hands the node nothing (X5); a press of any button delivered after the
 * person left Chat starts nothing: no pick, seal, share, send or removal
 * (X2).
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { act } from 'react';
import { Alert } from 'react-native';
import { createRoot, type Root, type TestInstance } from 'test-renderer';

import { buttonsOf, isDisabled, tapButton } from '../testing/buttons';
import type { ScreenProps } from '../navigation';
import { DEFAULT_SERVING } from '../state/serving';
import { keepSettingsSaved, whyNoNewPair } from '../state/settings';
import type { ServiceStatus } from '../mdp/types';
import { applyNodeEvent, getState, pairRef, peerName, removePeer, setHolderChoice, setPeerName, setServiceStatus, setServing, setServingNotRead, setSettings, setStatus, settingsWithout } from '../state/store';
import { ChatScreen } from './ChatScreen';

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => ({
  shareDatagram: jest.fn(),
  pickFile: jest.fn(),
  readSettings: jest.fn(() => null),
  writeSettings: jest.fn(),
}));

type Platform = {
  shareDatagram: jest.Mock<(packet: Uint8Array) => string>;
  pickFile: jest.Mock<() => Promise<Uint8Array | null>>;
  readSettings: jest.Mock<() => string | null>;
  writeSettings: jest.Mock<(text: string) => void>;
};

// The app's own settings subscription, on the shared store, for every test here.
keepSettingsSaved();
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

let root: Root;
let node: Record<string, jest.Mock<any>>;
let shareDatagram: jest.Mock<(packet: Uint8Array) => string>;
let platform: Platform;
let alert: jest.Spied<typeof Alert.alert>;
let goBack: jest.Mock;

beforeEach(async () => {
  let n = 0;
  node = {
    fileOut: jest.fn(() => new Uint8Array([++n])),
    fileIn: jest.fn(() => true),
    removePair: jest.fn(() => false),
    send: jest.fn(() => 1),
  };
  jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockReturnValue(node);
  platform = jest.requireMock<Platform>('../../modules/mdp-platform');
  for (const f of [platform.shareDatagram, platform.pickFile, platform.writeSettings]) f.mockReset();
  shareDatagram = platform.shareDatagram;
  alert = jest.spyOn(Alert, 'alert').mockImplementation(() => {});
  goBack = jest.fn();
  root = createRoot();
  await act(async () => root.render(<ChatScreen {...chatWith(2)} />));
});

/** Whether the Chat visit rendered last is shown, as React Navigation reports it at a press (`navigation.isFocused()`). */
let visit: { focused: boolean };

/** The props of the Chat screen for a peer: a new visit, for the pair with that number now (as its Peers row gives), shown until the test leaves it. */
const chatWith = (peer: number) => {
  const shown = { focused: true };
  visit = shown;
  return {
    navigation: { goBack, isFocused: () => shown.focused },
    route: { key: `Chat-${peer}`, name: 'Chat', params: pairRef(peer) },
  } as unknown as ScreenProps<'Chat'>;
};

/** Back out of Chat: React Navigation removes the route (no longer shown), then the screen goes. */
async function leave() {
  visit.focused = false;
  await act(async () => root.unmount());
}

afterEach(async () => {
  await act(async () => root.unmount());
  jest.restoreAllMocks();
});

const byLabel = (label: string): TestInstance[] =>
  root.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true });

const press = (label: string) => tapButton(byLabel(label)[0], label);

/** The button's handler as the screen has it now, to call later, as a tap already on its way would. */
const handler = (label: string) => {
  let fiber = byLabel(label)[0].unstable_fiber;
  while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
  return fiber!.memoizedProps.onPress as () => void;
};
const disabled = (label: string) => isDisabled(byLabel(label)[0]);

async function type(value: string) {
  await act(async () => byLabel('Message text')[0].props.onChangeText(value));
}

const textOf = (label: string) => byLabel(label).map(text);

function text(node: TestInstance | string): string {
  return typeof node === 'string' ? node : node.children.map(text).join('');
}

const failOnce = () =>
  shareDatagram.mockImplementationOnce(() => {
    throw new Error('disk full');
  });

describe('Write as file after a failed write (R6)', () => {
  it('with the draft unchanged, writes the same packet again: the line is sealed once', async () => {
    failOnce().mockReturnValue('00');
    await type('hello');
    await press('Write line as file');
    await press('Write line as file');
    expect(node.fileOut).toHaveBeenCalledTimes(1);
    expect(shareDatagram.mock.calls[1][0]).toBe(shareDatagram.mock.calls[0][0]);
  });

  it('with the draft changed, even back to the same text, seals it anew', async () => {
    failOnce().mockReturnValue('00');
    await type('hello');
    await press('Write line as file');
    await type('hello!');
    await type('hello');
    await press('Write line as file');
    expect(node.fileOut).toHaveBeenCalledTimes(2);
  });
});

describe('Remove pair, the question (H2, A3)', () => {
  const erased = 'Any messages Peer 2 left here for others are erased too, and are not delivered from here.';

  it.each([
    ['an install that never set holding for peers', undefined, false],
    ['one that has it off, and nothing held that is known', DEFAULT_SERVING, true],
  ])('%s', async (_, serving, said) => {
    setServing(serving);
    await press('Remove pair');
    setServing(undefined);
    const question = alert.mock.calls[0][1]!;
    expect(question).toContain('The pair is erased from this device');
    expect(question.includes(erased)).toBe(said);
  });

  it('nor set, but storage of an earlier run failed: said (B3)', async () => {
    setServiceStatus({ holdingFailed: true } as ServiceStatus);
    await press('Remove pair');
    setServiceStatus(undefined);
    expect(alert.mock.calls[0][1]).toContain(erased);
  });
});

describe('Remove pair: the settings without it are saved first (R17, C15, L3)', () => {
  const removeAndConfirm = async () => {
    await press('Remove pair');
    const buttons = alert.mock.calls[0][2]!;
    await act(async () => buttons.find((b) => b.text === 'Remove')!.onPress!());
  };
  /** The order of settings writes and removals. */
  let order: string[];

  beforeEach(async () => {
    order = [];
    platform.writeSettings.mockImplementation((text) => {
      order.push(`write ${JSON.stringify(JSON.parse(text).names)}`);
    });
    node.removePair.mockImplementation(() => {
      order.push('removePair');
      return true;
    });
    await act(async () => {
      applyNodeEvent({ type: 'Ready', pairs: [2, 3], refused: [] });
      setPeerName(2, 'Laptop');
      setHolderChoice(3, 2);
    });
    order = [];
  });

  it('the settings write fails: nothing is removed or forgotten, and the reason shows', async () => {
    platform.writeSettings.mockImplementation(() => {
      throw new Error('disk full');
    });
    await removeAndConfirm();
    expect(node.removePair).not.toHaveBeenCalled();
    expect(goBack).not.toHaveBeenCalled();
    expect(getState().names[2]).toBe('Laptop');
    expect(getState().holderChoice[3]).toBe(2);
    expect(text(root.container)).toContain(
      'Not done: Not removed: saving the settings without this pair failed: disk full. The pair and its labels are unchanged in this run; its saved labels may already have changed.',
    );
  });

  it('the removal write replaced the file and then failed (a directory sync): not removed, and the labels are said to be unchanged here but maybe not on disk (N7)', async () => {
    let disk = '';
    platform.writeSettings.mockImplementation((text) => {
      disk = text; // The rename is done ...
      throw new Error('fsync failed'); // ... and the sync after it fails.
    });
    await removeAndConfirm();
    expect(JSON.parse(disk)).toEqual({ names: {}, holders: {} }); // The disk may already lack both labels.
    expect(node.removePair).not.toHaveBeenCalled();
    expect(goBack).not.toHaveBeenCalled();
    expect(getState().names[2]).toBe('Laptop');
    expect(getState().holderChoice[3]).toBe(2);
    expect(text(root.container)).toContain(
      'Not done: Not removed: saving the settings without this pair failed: fsync failed. The pair and its labels are unchanged in this run; its saved labels may already have changed.',
    );
  });

  it('a node that is not running: no command can be given, so nothing is forgotten, written or removed, and the reason shows (M3)', async () => {
    await act(async () => applyNodeEvent({ type: 'Delivered', peer: 2, text: 'kept', viaInferred: 'direct' }));
    jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockImplementation(() => {
      throw new Error('the node is not running: NotRunning');
    });
    const chat = getState().chats[2];
    await removeAndConfirm();
    expect(order).toEqual([]); // No settings write, no removal.
    expect(node.removePair).not.toHaveBeenCalled();
    expect(getState().names[2]).toBe('Laptop');
    expect(getState().holderChoice[3]).toBe(2);
    expect(getState().chats[2]).toBe(chat);
    expect(chat.at(-1)!.text).toBe('kept');
    expect(goBack).not.toHaveBeenCalled();
    expect(alert).toHaveBeenCalledTimes(1); // The confirmation only.
    expect(text(root.container)).toContain('Not done: the node is not running: NotRunning');
  });

  it('erased: the settings were saved before the removal; no dialog', async () => {
    await removeAndConfirm();
    expect(order).toEqual(['write {}', 'removePair']);
    expect(getState().names[2]).toBeUndefined();
    expect(getState().holderChoice[3]).toBeUndefined();
    expect(goBack).toHaveBeenCalledTimes(1);
    expect(alert).toHaveBeenCalledTimes(1); // The confirmation only.
  });

  it('storage could not erase it: the dialog says it may load again, unnamed (the settings were saved first)', async () => {
    node.removePair.mockImplementation(() => false);
    await removeAndConfirm();
    expect(alert).toHaveBeenLastCalledWith(
      'Pair removed for now',
      'Storage could not erase the pair with Laptop. It is gone from this run but may load again after the app restarts, as Peer 2 with no name and no holder choices.',
    );
  });

  it('no answer (Busy), the node erases it later, the number is taken again: the new pair inherits no name or choice, nothing is repeated, no erasure claimed (L3)', async () => {
    await act(async () => applyNodeEvent({ type: 'Delivered', peer: 2, text: 'old', viaInferred: 'direct' }));
    node.removePair.mockImplementation(() => {
      order.push('removePair');
      throw new Error('Busy');
    });
    await removeAndConfirm();
    expect(order).toEqual(['write {}', 'removePair']);
    expect(alert).toHaveBeenLastCalledWith('Removal outcome unknown', expect.stringMatching(/^The node did not answer the removal of the pair with Laptop \(Busy\)/));
    expect(goBack).toHaveBeenCalledTimes(1);
    expect(getState().chats[2]).toBeUndefined();
    // The driver erases it after all; a status read no longer lists it; a new pair takes 2.
    await act(async () => setStatus({ followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [] }));
    expect(whyNoNewPair()).toBeUndefined();
    await act(async () => applyNodeEvent({ type: 'Paired', peer: 2 }));
    expect(peerName(getState().names, 2)).toBe('Peer 2');
    expect(getState().holderChoice).toEqual({});
    expect(JSON.parse(platform.writeSettings.mock.calls.at(-1)![0] as string)).toEqual({ names: {}, holders: {} });
    expect(node.removePair).toHaveBeenCalledTimes(1);
  });

  it('no answer (Busy): a pair that stays keeps the holders the node last reported for it, the removed one among them, until a status read says otherwise (N6)', async () => {
    const survivor = { peer: 3, willHold: false, session: true, holders: [2], usableHolders: [2], relayHolder: 2 };
    await act(async () =>
      setStatus({ followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [{ peer: 2, willHold: true, holders: [], usableHolders: [] }, survivor] as never }),
    );
    node.removePair.mockImplementation(() => {
      throw new Error('Busy');
    });
    await removeAndConfirm();
    expect(getState().status?.peers.map((p) => p.peer)).toEqual([3]);
    expect(getState().status?.peers[0]).toEqual(survivor);
    // The next read decides: the node did carry it out.
    await act(async () =>
      setStatus({ followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [{ ...survivor, holders: [], usableHolders: [], relayHolder: undefined }] as never }),
    );
    expect(getState().status?.peers[0].holders).toEqual([]);
    expect(getState().status?.peers[0].relayHolder).toBeUndefined();
  });

  it('answered (erased): a pair that stays loses the removed one as holder at once (N6, M5)', async () => {
    const survivor = { peer: 3, willHold: false, session: true, holders: [2], usableHolders: [2], relayHolder: 2 };
    await act(async () =>
      setStatus({ followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [{ peer: 2, willHold: true, holders: [], usableHolders: [] }, survivor] as never }),
    );
    await removeAndConfirm();
    expect(getState().status?.peers).toEqual([{ ...survivor, holders: [], usableHolders: [], relayHolder: undefined }]);
  });

  it('answered false (storage could not erase it): gone from this run, so a pair that stays loses it as holder at once, and the dialog says so (P6)', async () => {
    const survivor = { peer: 3, willHold: false, session: true, holders: [2], usableHolders: [2], relayHolder: 2 };
    await act(async () =>
      setStatus({ followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [{ peer: 2, willHold: true, holders: [], usableHolders: [] }, survivor] as never }),
    );
    node.removePair.mockReturnValueOnce(false);
    await removeAndConfirm();
    expect(getState().status?.peers).toEqual([{ ...survivor, holders: [], usableHolders: [], relayHolder: undefined }]);
    expect(alert).toHaveBeenLastCalledWith('Pair removed for now', expect.stringMatching(/^Storage could not erase the pair with Laptop/));
  });
});

describe('Open file (C6)', () => {
  it('a file that opens with no line (an acknowledgement) says only that it opened, and adds no line anywhere', async () => {
    platform.pickFile.mockResolvedValue(new Uint8Array([1, 2, 3]));
    const chats = getState().chats;
    await press('Open datagram file');
    expect(node.fileIn).toHaveBeenCalledTimes(1);
    expect(textOf('File result')).toEqual(['File opened.']);
    expect(getState().chats).toBe(chats);
  });

  it('the same data file opened twice: its line once, then "Nothing opened." (K12)', async () => {
    platform.pickFile.mockResolvedValue(new Uint8Array([4]));
    node.fileIn
      .mockImplementationOnce(() => {
        applyNodeEvent({ type: 'Delivered', peer: 4, text: 'once', viaInferred: 'file' });
        return true;
      })
      .mockImplementationOnce(() => false);
    await press('Open datagram file');
    expect(textOf('File result')).toEqual(['File opened.']);
    await press('Open datagram file');
    expect(textOf('File result')).toEqual(['Nothing opened.']);
    expect(getState().chats[4].map((l) => l.text)).toEqual(['once']);
    // Both times the very bytes picked (L10).
    expect(node.fileIn.mock.calls).toEqual([[new Uint8Array([4])], [new Uint8Array([4])]]);
  });

  it("another peer's file opened from this chat: its line goes to that peer's chat, once, after the lines already there, and none here, whose lines stay too, whatever earlier tests left in either chat (AC1, AD1)", async () => {
    platform.pickFile.mockResolvedValue(new Uint8Array([1]));
    node.fileIn.mockImplementation(() => {
      applyNodeEvent({ type: 'Delivered', peer: 3, text: 'from B', viaInferred: 'file' });
      return true;
    });
    // The Chat open here is for pair 32, announced now: a number no other test of this file uses, so no earlier
    // test's removal of 2 (its tombstone drops 2's lines) decides what this chat can hold.
    await act(async () => applyNodeEvent({ type: 'Paired', peer: 32 }));
    await act(async () => root.unmount());
    root = createRoot();
    await act(async () => root.render(<ChatScreen {...chatWith(32)} />));
    // Each chat has a line before the pick, also when this test runs alone (AD1): a delivery that replaced the
    // writer's history, or a pick that cleared the open chat, would lose it.
    await act(async () => {
      applyNodeEvent({ type: 'Delivered', peer: 32, text: 'keep in A', viaInferred: 'direct' });
      applyNodeEvent({ type: 'Delivered', peer: 3, text: 'keep in B', viaInferred: 'direct' });
    });
    // The store is shared by the tests of this file: what is in either chat before the pick is kept, not assumed empty.
    const before3 = [...(getState().chats[3] ?? [])];
    const before32 = [...(getState().chats[32] ?? [])];
    expect(before3.at(-1)).toMatchObject({ text: 'keep in B' });
    expect(before32.at(-1)).toMatchObject({ text: 'keep in A' });
    await press('Open datagram file');
    expect(getState().chats[3]).toEqual([...before3, expect.objectContaining({ text: 'from B', state: 'received', via: 'file' })]);
    expect(getState().chats[32]).toEqual(before32);
    expect(textOf('File result')).toEqual(['File opened.']);
  });
});

describe('a file read the node did not answer (Busy) is not said to have failed (Q4)', () => {
  /** What the screen must say: written out here, not taken from the screen's own constant (S5). */
  const UNKNOWN = ['File opening outcome unavailable: the node returned no result. The file may already have opened.'];

  it('fileIn throws Busy, then the line and FileRead come: one call, the line once, and no definite failure', async () => {
    platform.pickFile.mockResolvedValue(new Uint8Array([6]));
    node.fileIn.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    await press('Open datagram file');
    expect(textOf('File result')).toEqual(UNKNOWN);
    expect(textOf('File error')).toEqual([]);
    expect(text(root.container)).not.toContain('Not done');
    // The node read it after all (the wrapper's file_in: the line, then FileRead opened).
    await act(async () => {
      applyNodeEvent({ type: 'Delivered', peer: 6, text: 'late', viaInferred: 'file' });
      applyNodeEvent({ type: 'FileRead', opened: true });
    });
    expect(node.fileIn).toHaveBeenCalledTimes(1); // Nothing retried.
    expect(getState().chats[6].map((l) => l.text)).toEqual(['late']);
    expect(textOf('File result')).toEqual(UNKNOWN);
    expect(text(root.container)).not.toContain('Not done');
  });

  it('a picker error and a file that did not open are said as before', async () => {
    platform.pickFile.mockResolvedValueOnce(new Uint8Array([7])).mockRejectedValueOnce(new Error('cannot read the file'));
    node.fileIn.mockReturnValueOnce(false);
    await press('Open datagram file');
    expect(textOf('File result')).toEqual(['Nothing opened.']);
    await press('Open datagram file');
    expect(textOf('File error')).toEqual(['Not done: cannot read the file']);
  });

  it('another failure of fileIn (the node not running) is still said as not done', async () => {
    platform.pickFile.mockResolvedValue(new Uint8Array([8]));
    node.fileIn.mockImplementationOnce(() => {
      throw new Error('NotRunning');
    });
    await press('Open datagram file');
    expect(textOf('File error')).toEqual(['Not done: NotRunning']);
    expect(textOf('File result')).toEqual([]);
  });
});

describe('a file operation that fails leaves no earlier result (C10)', () => {
  it('write A, then a failed write of B: no "Wrote file" for A, the failure, and B kept in the input', async () => {
    shareDatagram.mockReturnValueOnce('aa');
    await type('A');
    await press('Write line as file');
    expect(textOf('File result')[0]).toMatch(/^Wrote file aa/);
    failOnce();
    await type('B');
    await press('Write line as file');
    expect(textOf('File result')).toEqual([]);
    expect(text(root.container)).toContain('Not done: disk full');
    expect(byLabel('Message text')[0].props.value).toBe('B');
  });

  it('a file opened, then a read that fails: no "File opened." left', async () => {
    platform.pickFile.mockResolvedValueOnce(new Uint8Array([1])).mockRejectedValueOnce(new Error('cannot read the file'));
    await press('Open datagram file');
    expect(textOf('File result')).toEqual(['File opened.']);
    await press('Open datagram file');
    expect(textOf('File result')).toEqual([]);
    expect(textOf('File error')).toEqual(['Not done: cannot read the file']);
  });
});

describe('one file operation at a time (K7)', () => {
  /** A picker whose answer the test gives later. */
  function pendingPick() {
    let settle!: { resolve: (bytes: Uint8Array | null) => void; reject: (e: Error) => void };
    platform.pickFile.mockReturnValueOnce(
      new Promise<Uint8Array | null>((resolve, reject) => {
        settle = { resolve, reject };
      }),
    );
    return () => settle;
  }

  it('while a file is being opened, Open and Write are off and start nothing; the read that ends frees them', async () => {
    const answer = pendingPick();
    await type('A');
    await press('Open datagram file');
    expect(disabled('Open datagram file')).toBe(true);
    expect(disabled('Write line as file')).toBe(true);
    await expect(press('Open datagram file')).rejects.toThrow('is disabled');
    await expect(press('Write line as file')).rejects.toThrow('is disabled');
    expect(platform.pickFile).toHaveBeenCalledTimes(1);
    expect(node.fileOut).not.toHaveBeenCalled();
    await act(async () => answer().resolve(new Uint8Array([1])));
    expect(textOf('File result')).toEqual(['File opened.']);
    expect(disabled('Open datagram file')).toBe(false);
    expect(disabled('Write line as file')).toBe(false);
  });

  it('a tap that reaches a handler before the buttons turn off starts nothing (K7)', async () => {
    const answer = pendingPick();
    await type('A');
    // The handlers as the screen had them before the open began.
    const [open, write] = [handler('Open datagram file'), handler('Write line as file')];
    await press('Open datagram file');
    await act(async () => {
      open();
      write();
    });
    expect(platform.pickFile).toHaveBeenCalledTimes(1);
    expect(node.fileOut).not.toHaveBeenCalled();
    await act(async () => answer().resolve(null));
  });

  it('a read that fails frees them too, and only its own failure shows', async () => {
    const answer = pendingPick();
    await type('A');
    await press('Open datagram file');
    await act(async () => answer().reject(new Error('cannot read the file: not read within 30 s')));
    expect(textOf('File result')).toEqual([]);
    expect(textOf('File error')).toEqual(['Not done: cannot read the file: not read within 30 s']);
    expect(disabled('Open datagram file')).toBe(false);
    shareDatagram.mockReturnValueOnce('aa');
    await press('Write line as file');
    expect(textOf('File result')[0]).toMatch(/^Wrote file aa/);
  });

  it('a read that times out with a blank input: Open is enabled again, but Write stays off for the blank input and refuses a tap (Y2, Z4)', async () => {
    const answer = pendingPick();
    await type('   ');
    await press('Open datagram file');
    await act(async () => answer().reject(new Error('cannot read the file: not read within 30 s')));
    expect(textOf('File error')).toEqual(['Not done: cannot read the file: not read within 30 s']);
    expect(disabled('Open datagram file')).toBe(false);
    expect(disabled('Write line as file')).toBe(true);
    await expect(press('Write line as file')).rejects.toThrow('is disabled');
    expect(node.fileOut).not.toHaveBeenCalled();
  });

  it('a file picked before the Chat screen was left is still handed to the node, once: the person picked it, and what opens is delivered (spec 06, "Reading"); its line shows in the chat and its FileRead in the log; picked again, the node gets it again and opens nothing (V2, W3)', async () => {
    // 2 and 21 are pairs: the writer's chat is a current pair's.
    const status = { followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [2, 21].map((peer) => ({ peer, willHold: false, holders: [], usableHolders: [] })) };
    await act(async () => setStatus(status as never));
    const answer = pendingPick();
    await press('Open datagram file');
    await leave(); // Back out of Chat while the provider reads.
    node.fileIn.mockImplementationOnce(() => {
      // The wrapper's file_in: the line it carried, then FileRead.
      applyNodeEvent({ type: 'Delivered', peer: 21, text: 'by hand', viaInferred: 'file' });
      applyNodeEvent({ type: 'FileRead', opened: true });
      return true;
    });
    await act(async () => answer().resolve(new Uint8Array([9])));
    expect(node.fileIn.mock.calls).toEqual([[new Uint8Array([9])]]);
    expect(getState().log.at(-1)?.event).toEqual({ type: 'FileRead', opened: true });
    // A new visit, to the chat of the peer who wrote it: the line is there, marked file; the same file again opens nothing (spec 06, rule 10).
    root = createRoot();
    await act(async () => root.render(<ChatScreen {...chatWith(21)} />));
    expect(text(root.container)).toContain('← by hand  [file]');
    expect(textOf('File result')).toEqual([]); // The departed visit's result is not this one's.
    platform.pickFile.mockResolvedValueOnce(new Uint8Array([9]));
    node.fileIn.mockImplementationOnce(() => false);
    await press('Open datagram file');
    // Handed to the node again: whether it opens is the node's to say (spec 06, "Reading"), not the app's to remember.
    expect(node.fileIn.mock.calls).toEqual([[new Uint8Array([9])], [new Uint8Array([9])]]);
    expect(textOf('File result')).toEqual(['Nothing opened.']);
    expect(getState().chats[21].map((l) => l.text)).toEqual(['by hand']);
  });

  it('a file still being opened when the person leaves Chat and opens a Chat again from Peers: there both Open and Write are off and refuse a tap, and even direct invocation of their disabled handlers starts nothing, until that read ends, which frees them (W2, X4)', async () => {
    // 2 and 3 are pairs: Peers offers a row for each.
    const status = { followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [2, 3].map((peer) => ({ peer, willHold: false, holders: [], usableHolders: [] })) };
    await act(async () => setStatus(status as never));
    const answer = pendingPick();
    await press('Open datagram file');
    await leave(); // Back out of Chat while the picker is open or the provider reads.
    root = createRoot();
    await act(async () => root.render(<ChatScreen {...chatWith(3)} />)); // Another Chat, before the first read ends.
    await type('A');
    expect(disabled('Open datagram file')).toBe(true);
    expect(disabled('Write line as file')).toBe(true);
    await expect(press('Open datagram file')).rejects.toThrow('is disabled');
    await expect(press('Write line as file')).rejects.toThrow('is disabled');
    const [open, write] = [handler('Open datagram file'), handler('Write line as file')];
    await act(async () => {
      open();
      write();
    });
    expect(platform.pickFile).toHaveBeenCalledTimes(1);
    expect(node.fileOut).not.toHaveBeenCalled();
    expect(shareDatagram).not.toHaveBeenCalled();
    await act(async () => answer().resolve(new Uint8Array([1])));
    expect(node.fileIn.mock.calls).toEqual([[new Uint8Array([1])]]);
    expect(textOf('File result')).toEqual([]); // The first visit's result is not this one's.
    expect(disabled('Open datagram file')).toBe(false);
    expect(disabled('Write line as file')).toBe(false);
    shareDatagram.mockReturnValueOnce('aa');
    await press('Write line as file');
    expect(textOf('File result')[0]).toMatch(/^Wrote file aa/);
  });
});

describe('a sealing that timed out (K10)', () => {
  it('Busy from fileOut: no bytes, the line may have gone: said so, the draft kept, nothing written or retried', async () => {
    node.fileOut.mockImplementation(() => {
      throw new Error('Busy');
    });
    await type('hello');
    await press('Write line as file');
    // The words the README gives, not the constant the screen uses (L10).
    expect(textOf('File error')).toEqual([
      'Not done: Busy. No file bytes were returned. The line may already have been sent; offering it again may deliver it twice.',
    ]);
    expect(byLabel('Message text')[0].props.value).toBe('hello');
    expect(shareDatagram).not.toHaveBeenCalled();
    expect(node.fileOut).toHaveBeenCalledTimes(1);
  });

  it('a write that fails after the bytes came back says only its own failure; the same bytes are written again', async () => {
    failOnce().mockReturnValue('00');
    await type('hello');
    await press('Write line as file');
    expect(textOf('File error')).toEqual(['Not done: disk full']);
    await press('Write line as file');
    expect(node.fileOut).toHaveBeenCalledTimes(1);
    expect(textOf('File result')[0]).toMatch(/^Wrote file 00/);
  });

  it('another refusal is not said to have gone', async () => {
    node.fileOut.mockImplementation(() => {
      throw new Error('no file: NoCredit');
    });
    await type('hello');
    await press('Write line as file');
    expect(textOf('File error')).toEqual(['Not done: no file: NoCredit']);
  });
});

describe('a send failure and a file operation (L9)', () => {
  it("a send that fails while a file is being opened: the open's success does not clear the send's failure", async () => {
    let settle!: (bytes: Uint8Array | null) => void;
    platform.pickFile.mockReturnValueOnce(new Promise<Uint8Array | null>((resolve) => (settle = resolve)));
    node.send.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    await press('Open datagram file');
    await type('hello');
    await press('Send line');
    expect(textOf('File error')).toEqual([]);
    expect(text(root.container)).toContain('Not done: NotRunning');
    await act(async () => settle(new Uint8Array([1])));
    expect(textOf('File result')).toEqual(['File opened.']);
    expect(text(root.container)).toContain('Not done: NotRunning');
    expect(byLabel('Message text')[0].props.value).toBe('hello');
  });

  it("a file write that succeeds does not clear a send's failure either; a file failure shows apart", async () => {
    node.send.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    await type('hello');
    await press('Send line');
    shareDatagram.mockReturnValueOnce('aa');
    await press('Write line as file');
    expect(textOf('File result')[0]).toMatch(/^Wrote file aa/);
    expect(text(root.container)).toContain('Not done: NotRunning');
    expect(textOf('File error')).toEqual([]);
  });

  it("a send that succeeds does not clear a file failure (M11)", async () => {
    await type('hello');
    failOnce();
    await press('Write line as file');
    expect(textOf('File error')).toEqual(['Not done: disk full']);
    await press('Send line'); // The draft stayed; it is sent.
    expect(node.send).toHaveBeenCalledWith(2, 'hello');
    expect(textOf('File error')).toEqual(['Not done: disk full']);
  });

  it('a file failure and a send failure before either succeeds: both show, each in its place (M11)', async () => {
    node.send.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    await type('hello');
    failOnce();
    await press('Write line as file');
    await press('Send line');
    expect(textOf('File error')).toEqual(['Not done: disk full']);
    expect(text(root.container)).toContain('Not done: NotRunning');
  });
});

describe('a picker closed with nothing picked (X5)', () => {
  it('after a file that opened: the node gets nothing more, no result and no error show, and Open is enabled again', async () => {
    platform.pickFile.mockResolvedValueOnce(new Uint8Array([1]));
    await press('Open datagram file');
    expect(textOf('File result')).toEqual(['File opened.']);
    const handed = node.fileIn.mock.calls.length;
    let close!: (bytes: Uint8Array | null) => void;
    platform.pickFile.mockReturnValueOnce(new Promise<Uint8Array | null>((resolve) => (close = resolve)));
    await press('Open datagram file');
    expect(disabled('Open datagram file')).toBe(true);
    await act(async () => close(null)); // The person closed the picker.
    expect(node.fileIn).toHaveBeenCalledTimes(handed);
    expect(textOf('File result')).toEqual([]);
    expect(textOf('File error')).toEqual([]);
    expect(disabled('Open datagram file')).toBe(false);
  });
});

describe('a press delivered after the person left Chat starts nothing (X2)', () => {
  it('Open and Write as file, enabled and saved, then Back with no file operation pending, then delivered: no pick, no seal, no share, and no file operation waits', async () => {
    await type('hello');
    expect(disabled('Open datagram file')).toBe(false);
    expect(disabled('Write line as file')).toBe(false);
    const [open, write] = [handler('Open datagram file'), handler('Write line as file')];
    await leave();
    await act(async () => {
      open();
      write();
    });
    expect(platform.pickFile).not.toHaveBeenCalled();
    expect(node.fileOut).not.toHaveBeenCalled();
    expect(shareDatagram).not.toHaveBeenCalled();
    expect(getState().openingFile).toBe(false);
    // A new visit opens a file as usual.
    root = createRoot();
    await act(async () => root.render(<ChatScreen {...chatWith(2)} />));
    platform.pickFile.mockResolvedValueOnce(new Uint8Array([1]));
    await press('Open datagram file');
    expect(platform.pickFile).toHaveBeenCalledTimes(1);
    expect(textOf('File result')).toEqual(['File opened.']);
  });

  it("every button, and the removal dialog's Remove, saved while enabled and delivered after Back: nothing is sent, sealed, shared, picked, saved or removed, no dialog opens and nothing navigates", async () => {
    await act(async () => applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] }));
    await type('hello');
    await press('Remove pair'); // The dialog, while shown; its Remove is not pressed yet.
    const removeInDialog = alert.mock.calls[0][2]!.find((b) => b.text === 'Remove')!.onPress!;
    const buttons = buttonsOf(root.container);
    expect(buttons.map((b) => b.label).sort()).toEqual(['Open datagram file', 'Remove pair', 'Send line', 'Write line as file']);
    for (const b of buttons) expect(disabled(b.label)).toBe(false);
    const writes = platform.writeSettings.mock.calls.length;
    await leave();
    await act(async () => {
      for (const b of buttons) b.press();
      removeInDialog();
    });
    for (const f of Object.values(node)) expect(f).not.toHaveBeenCalled();
    expect(platform.pickFile).not.toHaveBeenCalled();
    expect(shareDatagram).not.toHaveBeenCalled();
    expect(platform.writeSettings).toHaveBeenCalledTimes(writes);
    expect(alert).toHaveBeenCalledTimes(1); // The dialog opened while shown, only.
    expect(goBack).not.toHaveBeenCalled();
    expect(getState().peers[2]).toBeDefined();
  });
});

describe('a Chat whose pair is gone says so and acts on nothing (Z1, Z3, AA2, AA3, AB3)', () => {
  it("Laptop (12) removed while its Chat is still shown: at once the Chat says the pair was removed and offers no input or button (AA2), and every press saved before, and the removal dialog's Remove, acts on nothing while 12 is unlisted (AB3); then a new pair given 12 and named Tablet, with a line: it still shows nothing of Tablet; every press saved before, and the removal dialog's Remove, sends, seals, picks, saves and removes nothing; Tablet's own Chat, opened fresh, shows Tablet and sends to 12 (AA3)", async () => {
    await act(async () => {
      applyNodeEvent({ type: 'Paired', peer: 12 });
      setPeerName(12, 'Laptop');
    });
    await act(async () => root.unmount());
    root = createRoot();
    await act(async () => root.render(<ChatScreen {...chatWith(12)} />));
    expect(text(root.container)).toContain('Chat with Laptop');
    await type('hello');
    await press('Remove pair'); // The dialog; its Remove is not pressed yet.
    const removeInDialog = alert.mock.calls[0][2]!.find((b) => b.text === 'Remove')!.onPress!;
    const buttons = buttonsOf(root.container);
    expect(buttons.map((b) => b.label).sort()).toEqual(['Open datagram file', 'Remove pair', 'Send line', 'Write line as file']);
    // Laptop goes (the settings first, then the pair), and a new pair is given 12; the Chat is still shown.
    await act(async () => {
      setSettings(settingsWithout(getState(), 12));
      removePeer(12, true);
    });
    // At once, before any new pair has the number (AA2).
    expect(textOf('Chat gone')).toEqual(['This pair was removed. Nothing here acts on it.']);
    expect(byLabel('Message text')).toHaveLength(0);
    expect(buttonsOf(root.container)).toEqual([]);
    // While the number is unlisted and the Chat is still shown, every press saved before, and the dialog's Remove,
    // acts on nothing (AB3).
    const writesAbsent = platform.writeSettings.mock.calls.length;
    await act(async () => {
      for (const b of buttons) b.press();
      removeInDialog();
    });
    for (const f of Object.values(node)) expect(f).not.toHaveBeenCalled();
    expect(platform.pickFile).not.toHaveBeenCalled();
    expect(shareDatagram).not.toHaveBeenCalled();
    expect(platform.writeSettings).toHaveBeenCalledTimes(writesAbsent);
    expect(alert).toHaveBeenCalledTimes(1); // The dialog opened for Laptop, only.
    expect(goBack).not.toHaveBeenCalled();
    await act(async () => {
      applyNodeEvent({ type: 'Paired', peer: 12 });
      setPeerName(12, 'Tablet');
      applyNodeEvent({ type: 'Delivered', peer: 12, text: 'from Tablet', viaInferred: 'direct' });
    });
    expect(textOf('Chat gone')).toEqual(['This pair was removed. Nothing here acts on it.']);
    expect(text(root.container)).not.toContain('Tablet');
    expect(buttonsOf(root.container)).toEqual([]);
    const writes = platform.writeSettings.mock.calls.length;
    await act(async () => {
      for (const b of buttons) b.press();
      removeInDialog();
    });
    for (const f of Object.values(node)) expect(f).not.toHaveBeenCalled();
    expect(platform.pickFile).not.toHaveBeenCalled();
    expect(shareDatagram).not.toHaveBeenCalled();
    expect(platform.writeSettings).toHaveBeenCalledTimes(writes);
    expect(alert).toHaveBeenCalledTimes(1); // The dialog opened for Laptop, only.
    expect(goBack).not.toHaveBeenCalled();
    expect(getState().names[12]).toBe('Tablet');
    expect(getState().peers[12]).toBeDefined();
    // Tablet's own Chat, opened fresh (as its Peers row gives it now), is Tablet's and acts (AA3).
    await act(async () => root.unmount());
    root = createRoot();
    await act(async () => root.render(<ChatScreen {...chatWith(12)} />));
    expect(text(root.container)).toContain('Chat with Tablet');
    expect(text(root.container)).toContain('from Tablet');
    await type('for Tablet');
    await press('Send line');
    expect(node.send.mock.calls).toEqual([[12, 'for Tablet']]);
  });
});

// Last: nothing ends this in a run.
describe('settings that could not be read at start', () => {
  it('Remove pair says that messages left here are erased: an earlier run may have held some (B3)', async () => {
    await act(async () => setServingNotRead());
    await press('Remove pair');
    expect(alert.mock.calls[0][1]).toContain('Any messages Peer 2 left here for others are erased too');
  });
});
