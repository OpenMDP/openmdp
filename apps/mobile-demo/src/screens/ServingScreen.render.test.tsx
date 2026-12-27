/**
 * Hold for peers mounted on the real state store and settings, with the
 * settings file and the node faked. The fake node has its own state
 * (`actual`), so what the screen says is compared with what the node does,
 * and "saved" is what was written to the file.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { act } from 'react';
import { Alert } from 'react-native';
import { createRoot, type Root, type TestInstance } from 'test-renderer';

import type { ServicePolicy, ServiceStatus } from '../mdp/types';
import type { ScreenProps } from '../navigation';
import { DEFAULT_SERVING, HOLDING_FAILED, OLD_NOT_ERASED, policyOf, SETTING_NOT_READ } from '../state/serving';
import { keepSettingsSaved } from '../state/settings';
import { applyNodeEvent, getState, setNodeError, setPeerName, setServiceStatus, setServing, setServingNotRead, setStatus, setWarning } from '../state/store';
import { buttonsOf, tapButton } from '../testing/buttons';
import { ServingScreen } from './ServingScreen';

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => ({ readSettings: jest.fn(() => null), writeSettings: jest.fn() }));
const { writeSettings } = jest.requireMock<{ writeSettings: jest.Mock<(text: string) => void> }>('../../modules/mdp-platform');
keepSettingsSaved(); // As the app does, on the shared store.
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

const ON = { ...DEFAULT_SERVING, on: true };
const report = (policy: ServicePolicy, change: Partial<ServiceStatus> = {}): ServiceStatus => ({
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

let root: Root;
let focused: boolean;
let alert: jest.Spied<typeof Alert.alert>;
let getNode: jest.Mock<any>;
/** What the fake node does now, whatever the app last read of it. */
let actual: ServiceStatus;
let setServices: jest.Mock<(policy: ServicePolicy) => ServiceStatus>;
let serviceStatus: jest.Mock<() => ServiceStatus>;

beforeEach(() => {
  jest.spyOn(console, 'warn').mockImplementation(() => {});
  alert = jest.spyOn(Alert, 'alert').mockImplementation(() => {});
  setServices = jest.fn((policy: ServicePolicy) => (actual = report(policy)));
  serviceStatus = jest.fn(() => actual);
  getNode = jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode;
  getNode.mockReset().mockReturnValue({ setServices, serviceStatus });
  writeSettings.mockReset();
});

afterEach(async () => {
  await act(async () => root.unmount());
  jest.restoreAllMocks();
});

/** The screen, with this setting saved and the node reporting it. */
async function open(serving = DEFAULT_SERVING, change: Partial<ServiceStatus> = {}) {
  focused = true;
  root = createRoot();
  const props = { navigation: { isFocused: () => focused }, route: { key: 'Serving', name: 'Serving' } } as unknown as ScreenProps<'Serving'>;
  await act(async () => {
    setServing(serving);
    setServiceStatus((actual = report(policyOf(serving), change)));
    root.render(<ServingScreen {...props} />);
  });
  writeSettings.mockClear();
}

/** The setting as last written to the file. */
const onFile = () => JSON.parse(writeSettings.mock.calls.at(-1)![0]).serving;
/** The next write fails. */
const failWrite = () =>
  writeSettings.mockImplementationOnce(() => {
    throw new Error('ENOSPC');
  });
/** The next change gets no answer; the node takes it, or not. */
const busy = (taken: boolean) =>
  setServices.mockImplementationOnce((policy) => {
    if (taken) actual = report(policy);
    throw new Error('Busy');
  });
/** What the next poll does (`runtime.ts`). */
const poll = () => act(async () => setServiceStatus(serviceStatus()));

const byLabel = (label: string): TestInstance[] =>
  root.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true });
function text(n: TestInstance | string): string {
  return typeof n === 'string' ? n : n.children.map(text).join('');
}
const textOf = (label: string) => byLabel(label).map(text);
const allText = () => text(root.container);
const tap = (label: string) => tapButton(byLabel(label)[0], label);
const type = (label: string, value: string) =>
  act(async () => (byLabel(label)[0].props.onChangeText as (t: string) => void)(value));
/** Presses the last dialog's button. */
const answer = (button: string) =>
  act(async () => {
    const found = alert.mock.calls.at(-1)![2]!.find((b) => b.text === button);
    if (!found) throw new Error(`no button ${button}`);
    found.onPress?.();
  });

const SETTING = (on: string) => `Hold messages for my peers: ${on}`;
const UNCONFIRMED = ' (not confirmed by the node)';
const ASK_OFF = 'Turn off and erase any held messages?';

describe('turning it on and off', () => {
  it('on: saved, and relay and hold go to the running node, with keeping after a restart; no question', async () => {
    await open();
    expect(textOf('Holding setting')).toEqual([SETTING('off')]);
    await tap('Turn on holding');
    expect(actual.policy).toEqual(policyOf(ON));
    expect(actual.policy).toMatchObject({ relay: true, hold: true, keepAcrossRestart: true });
    expect(onFile()).toEqual(ON);
    expect(textOf('Holding setting')).toEqual([SETTING('on')]);
    expect(alert).not.toHaveBeenCalled();
  });

  it('off always asks, also with nothing held when last read, and does nothing until the person agrees (A2)', async () => {
    await open(ON);
    await tap('Turn off holding');
    expect(alert.mock.calls[0].slice(0, 2)).toEqual([
      ASK_OFF,
      'Erased messages cannot be delivered from here, and those who left them are not told.',
    ]);
    await answer('Cancel');
    expect(setServices).not.toHaveBeenCalled();
    expect(writeSettings).not.toHaveBeenCalled();
    await tap('Turn off holding');
    await answer('Turn off and erase');
    expect(actual.policy.hold).toBe(false);
    expect(onFile()).toEqual(DEFAULT_SERVING);
    expect(textOf('Holding setting')).toEqual([SETTING('off')]);
  });

  it('an answer to an old question does nothing once the setting has changed (A2)', async () => {
    await open(ON);
    await tap('Turn off holding');
    const agree = alert.mock.calls[0][2]!.find((b) => b.text === 'Turn off and erase')!.onPress!;
    await tap('Do not keep held messages after a restart');
    await act(async () => agree());
    expect(actual.policy).toMatchObject({ hold: true, keepAcrossRestart: false });
    expect(onFile().on).toBe(true);
  });

  it('on with no answer, then off with none: the report from before both confirms nothing; only a later answer does (A1)', async () => {
    await open();
    busy(true);
    await tap('Turn on holding');
    expect(textOf('Holding setting')).toEqual([SETTING('on') + UNCONFIRMED]);
    busy(false);
    await tap('Turn off holding');
    expect(alert).toHaveBeenCalledTimes(1); // Not known: it may be on.
    await answer('Turn off and erase');
    expect(onFile().on).toBe(false);
    expect(textOf('Holding setting')).toEqual([SETTING('off') + UNCONFIRMED]);
    expect(allText()).not.toContain('Nothing is held or forwarded');
    await poll(); // The node is still on.
    expect(textOf('Holding setting')).toEqual([SETTING('off') + UNCONFIRMED]);
    await tap('Send the holding setting again');
    expect(alert).toHaveBeenCalledTimes(2);
    await answer('Turn off and erase');
    expect(actual.policy.hold).toBe(false);
    expect(textOf('Holding setting')).toEqual([SETTING('off')]);
    expect(byLabel('Send the holding setting again')).toEqual([]);
  });

  it('on, and anything but off, is not sent to the node if it was not saved, and says so (A4)', async () => {
    await open();
    failWrite();
    await tap('Turn on holding');
    expect(setServices).not.toHaveBeenCalled();
    expect(textOf('Holding setting')).toEqual([SETTING('off')]);
    expect(textOf('Holding change outcome')).toEqual([
      'Not changed now: the save is not confirmed (ENOSPC). The next start uses whatever is saved then.',
    ]);
    await tap('Turn on holding');
    expect(textOf('Holding change outcome')).toEqual([]); // Gone after a change that was made (H13).
    setServices.mockClear();
    failWrite();
    await type('Most messages held', '600');
    await tap('Save holding limits');
    expect(setServices).not.toHaveBeenCalled();
    expect(getState().serving).toEqual(ON);
  });

  it('off is sent to the node also if it was not saved, and that is said until a write succeeds (A4)', async () => {
    await open(ON);
    failWrite();
    failWrite(); // It tries twice.
    await tap('Turn off holding');
    await answer('Turn off and erase');
    expect(actual.policy.hold).toBe(false);
    expect(textOf('Holding setting')).toEqual([SETTING('off')]);
    expect(textOf('Holding setting save not confirmed')).toEqual([
      'Turning off was asked for, but the save is not confirmed (ENOSPC). The next start may be on again.',
    ]);
    await act(async () => setPeerName(2, 'Laptop')); // Any write is the whole file.
    expect(onFile().on).toBe(false);
    expect(textOf('Holding setting save not confirmed')).toEqual([]);
  });

  it('off, neither saved nor answered: nothing says that it is off (B1)', async () => {
    await open(ON);
    failWrite();
    failWrite();
    busy(false);
    await tap('Turn off holding');
    await answer('Turn off and erase');
    expect(actual.policy.hold).toBe(true);
    expect(textOf('Holding setting')).toEqual([SETTING('off') + UNCONFIRMED]);
    expect(textOf('Holding setting save not confirmed')).toEqual(['Turning off was asked for, but the save is not confirmed (ENOSPC). The next start may be on again.']);
  });

  it.each([
    ['a limit', { maxHeld: 9 }, async () => {
      await type('Most messages held', '9');
      await tap('Save holding limits');
    }],
    ['keeping', { keepAcrossRestart: false }, () => tap('Do not keep held messages after a restart')],
  ])('off with no answer, then an edit of %s that cannot be saved: not taken over, and not sent (B2)', async (_, edit, press) => {
    await open(ON);
    busy(false);
    await tap('Turn off holding');
    await answer('Turn off and erase');
    setServices.mockClear();
    failWrite();
    failWrite();
    await press();
    await answer('Turn off and erase');
    expect(getState().serving).toEqual(DEFAULT_SERVING);
    expect(setServices).not.toHaveBeenCalled();
    expect(textOf('Holding change outcome')[0]).toMatch(/^Not changed/);
    writeSettings.mockReset();
    await press(); // Saved, the same edit is taken over.
    await answer('Turn off and erase');
    expect(onFile()).toEqual({ ...DEFAULT_SERVING, ...edit });
  });

  it('off, not saved at first and saved by the second try: no warning', async () => {
    await open(ON);
    failWrite();
    await tap('Turn off holding');
    await answer('Turn off and erase');
    expect(onFile().on).toBe(false);
    expect(textOf('Holding setting save not confirmed')).toEqual([]);
  });

  it('keeping after a restart can be turned off, and does not ask: nothing is erased now', async () => {
    await open(ON, { heldItems: 5 });
    await tap('Do not keep held messages after a restart');
    expect(alert).not.toHaveBeenCalled();
    expect(actual.policy).toMatchObject({ hold: true, keepAcrossRestart: false });
    expect(onFile()).toEqual({ ...ON, keepAcrossRestart: false });
    expect(textOf('Keep setting')).toEqual(['Keep held messages after a restart: off']);
    busy(false);
    await tap('Keep held messages after a restart');
    await poll();
    expect(textOf('Keep setting')).toEqual(['Keep held messages after a restart: on' + UNCONFIRMED]); // The node still does not store them (D2).
  });
});

describe('limits', () => {
  const last = (n: number) => `Last reported limits: ${n} messages; forwarding 10 MB an hour for all peers, 5 MB an hour for each.`;

  it('typed limits are saved and reach the node', async () => {
    await open(ON);
    await type('Most messages held', '600');
    await type('Forward for all peers, MB an hour', '20');
    await type('Forward for each peer, MB an hour', '4');
    await tap('Save holding limits');
    expect(alert).not.toHaveBeenCalled();
    expect(actual.policy).toMatchObject({ maxHeldItems: 600, relayBytesPerHour: 20_000_000, relayBytesPerHourPerPeer: 4_000_000 });
    expect(onFile()).toEqual({ ...ON, maxHeld: 600, relayMbPerHour: 20, relayMbPerHourPerPeer: 4 });
  });

  it('while it is off they are only saved, and it stays off', async () => {
    await open();
    await type('Most messages held', '64');
    await tap('Save holding limits');
    expect(setServices).not.toHaveBeenCalled();
    expect(onFile()).toEqual({ ...DEFAULT_SERVING, maxHeld: 64 });
  });

  it('saving the untouched defaults on an install that never set this leaves it so (D5)', async () => {
    await open();
    await act(async () => setServing(undefined));
    writeSettings.mockClear();
    await tap('Save holding limits');
    expect(getState().serving).toBeUndefined();
    expect(writeSettings).not.toHaveBeenCalled();
    await type('Most messages held', '8');
    await tap('Save holding limits');
    expect(onFile()).toEqual({ ...DEFAULT_SERVING, maxHeld: 8 });
  });

  it('while it is off and they cannot be saved: not changed, and nothing said of a next start that is on', async () => {
    await open();
    await type('Most messages held', '64');
    failWrite();
    await tap('Save holding limits');
    expect(getState().serving).toEqual(DEFAULT_SERVING);
    expect(textOf('Holding setting save not confirmed')).toEqual([]);
    expect(textOf('Holding change outcome')[0]).toMatch(/^Not changed/);
    await type('Most messages held', '512'); // The setting as it is, already off: this is not turning it off either.
    failWrite();
    await tap('Save holding limits');
    expect(textOf('Holding setting save not confirmed')).toEqual([]);
    expect(textOf('Holding change outcome')[0]).toMatch(/^Not changed/);
  });

  it('one that cannot be used is refused, and nothing changes', async () => {
    await open(ON);
    await type('Most messages held', '0');
    await tap('Save holding limits');
    expect(textOf('Holding change outcome')).toEqual(['Not changed: Most messages held must be a whole number from 1 to 4,096']);
    expect(setServices).not.toHaveBeenCalled();
    expect(writeSettings).not.toHaveBeenCalled();
  });

  it('a lower number of messages always asks, also with nothing held; sent again with no answer, it asks again (A2)', async () => {
    await open(ON);
    await type('Most messages held', '9');
    await tap('Save holding limits');
    expect(alert.mock.calls[0][0]).toBe('Hold at most 9 messages, and erase any over that?');
    expect(setServices).not.toHaveBeenCalled();
    busy(false);
    await answer('Erase');
    expect(onFile().maxHeld).toBe(9);
    await tap('Send the holding setting again');
    expect(alert).toHaveBeenCalledTimes(2);
    expect(setServices).toHaveBeenCalledTimes(1);
    await answer('Erase');
    expect(actual.policy.maxHeldItems).toBe(9);
  });

  it('the fields start from the saved limits, and those the node reported are shown (H5)', async () => {
    await open({ ...ON, maxHeld: 77, relayMbPerHour: 1_200, relayMbPerHourPerPeer: 3 });
    const fields = ['Most messages held', 'Forward for all peers, MB an hour', 'Forward for each peer, MB an hour'];
    expect(fields.map((label) => byLabel(label)[0].props.value)).toEqual(['77', '1200', '3']);
    expect(textOf('Limits')).toEqual(['Last reported limits: 77 messages; forwarding 1,200 MB an hour for all peers, 3 MB an hour for each.']);
    expect(textOf('Limits differ')).toEqual([]);
  });

  it('a limit typed, and one not agreed to, is marked as not saved, and the one reported stays shown', async () => {
    await open(ON);
    await type('Most messages held', '9');
    expect(textOf('Limits differ')).toEqual(['These differ from the limits asked for. Press Save limits.']);
    await tap('Save holding limits');
    await answer('Cancel');
    expect(textOf('Limits differ')).toHaveLength(1);
    expect(textOf('Limits')).toEqual([last(512)]);
    await tap('Save holding limits');
    await answer('Erase');
    expect(textOf('Limits differ')).toEqual([]);
    expect(textOf('Limits')).toEqual([last(9)]);
  });

  it('with no answer to a change, none is said to be the node\'s until it reports again (A10)', async () => {
    await open(ON);
    busy(true);
    await type('Most messages held', '600');
    await tap('Save holding limits');
    expect(textOf('Limits')).toEqual([last(600).replace('Last reported limits', 'Limits asked for')]);
    await poll();
    expect(textOf('Limits')).toEqual([last(600)]);
  });
});

describe('what it shows', () => {
  it('current use, with units', async () => {
    await open(ON, { heldItems: 1, heldBytes: 700, registeredPeers: 2, relayedPackets: 1_500, relayedBytes: 1_250_000, relayRefused: 4 });
    expect(textOf('Held')).toEqual(['Held: 1 message, 700 bytes']);
    expect(textOf('Peers registered')).toEqual(['Peers registered: 2']);
    expect(textOf('Forwarded')).toEqual(['Forwarded since the app started: 1,500 packets, 1.3 MB']);
    expect(textOf('Dropped by the limit')).toEqual(['Dropped by the forwarding limit: 4 packets']);
  });

  it('the failure notice, only while the node says so, with what to do', async () => {
    await open(ON);
    expect(textOf('Holding stopped')).toEqual([]);
    await act(async () => setServiceStatus(report(policyOf(ON), { holdingFailed: true })));
    expect(textOf('Holding stopped')).toEqual([HOLDING_FAILED]);
    expect(textOf('Held')).toEqual(['Held in storage: unknown']); // Not "0 messages" (A8).
    expect(HOLDING_FAILED).toContain('takes no new messages');
    expect(HOLDING_FAILED).toContain('Restart the app');
  });

  it('the failure notice with holding off: storage may not be empty; not that forwarding goes on, nor that nothing is held (H7, H13, A8)', async () => {
    await open(DEFAULT_SERVING, { holdingFailed: true });
    expect(textOf('Holding stopped')).toEqual([OLD_NOT_ERASED]);
    expect(OLD_NOT_ERASED).toContain('could not verify that its storage is empty');
    expect(allText()).not.toContain('forwarding go on');
    expect(allText()).not.toContain('Nothing is held');
  });

  it.each([
    ['status', 'Status unavailable: Busy', () => setStatus({ followsRoute: true, peers: [], heldForOthers: 0, eventsDropped: 0 })],
    ['serving', 'Holding status unavailable: Busy', () => setServiceStatus(actual)],
  ] as const)('a failed %s read: the counts are said not to be up to date, until a good read of the same (H6)', async (topic, why, read) => {
    await open(ON, { heldItems: 3 });
    expect(textOf('Use not up to date')).toEqual([]);
    await act(async () => setWarning(topic, why));
    expect(textOf('Use not up to date')).toEqual([`Not up to date. ${why}`]);
    await act(async () => read());
    expect(textOf('Use not up to date')).toEqual([]);
  });

  it('a sleep the node could not time: held messages may be lost, said whatever the setting is when it is reported (H10, A9)', async () => {
    await open(ON);
    await tap('Turn off holding');
    busy(false);
    await answer('Turn off and erase'); // Off is asked for, and the node is still on.
    expect(textOf('Held messages may be lost')).toEqual([]);
    await act(async () => applyNodeEvent({ type: 'Resumed' }));
    expect(textOf('Held messages may be lost')).toEqual([
      'The node reported a sleep it could not time. Any messages it was holding then may have been lost.',
    ]);
  });

  it('what a person needs to decide, and where the rest is (A12 to A14)', async () => {
    await open();
    for (const said of [
      'A holder cannot read messages',
      'which of its peers seem to be paired with each other, when each is there and at what address',
      'the number, sizes and times of their messages',
      'It can tell each of the two the other\'s address',
      'can lose, delay or refuse messages, and nobody is told',
      'still counts the other peer as connected is not held',
      'erased after 7 days at most, often sooner. Time while this app is stopped does not count, but each restart counts as an hour',
      'at most 64 different ones under one pair tag (another then replaces its oldest there) and 256 in all',
      'must pair again first if this was off when that pairing began',
      'Peers are not told when you turn this off',
      'only while this app runs and the device is awake',
      'only over a direct path to each peer',
      'README has the complete account',
    ]) {
      expect(allText()).toContain(said);
    }
  });

  it('a setting that could not be read at start is said, with nothing claimed of what became of messages (A8)', async () => {
    await open();
    expect(textOf('Holding setting not read')).toEqual([]);
    await act(async () => setServingNotRead());
    expect(textOf('Holding setting not read')).toEqual([SETTING_NOT_READ]);
    expect(SETTING_NOT_READ).toContain('unless storage fails');
  });
});

describe('a press delivered after the person left (every screen)', () => {
  it('no button changes, asks or saves anything, nor does a dialog answered then', async () => {
    await open(ON, { heldItems: 2 });
    await tap('Turn off holding');
    const buttons = buttonsOf(root.container);
    focused = false;
    await act(async () => buttons.forEach((b) => b.press()));
    await answer('Turn off and erase');
    expect(alert).toHaveBeenCalledTimes(1);
    expect(setServices).not.toHaveBeenCalled();
    expect(writeSettings).not.toHaveBeenCalled();
  });
});

// Last: a node that stopped stays stopped, in this file's store too.
describe('a node that is not running', () => {
  it('found so by a change: the save stands and decides the next start, and nothing offers to send it again (A5, B5)', async () => {
    await open(ON);
    let written: boolean | undefined;
    setServices.mockImplementationOnce(() => {
      written = onFile().on; // Saved before the node is told.
      throw new Error('NotRunning');
    });
    await tap('Turn off holding');
    await answer('Turn off and erase');
    expect(written).toBe(false);
    expect(writeSettings).toHaveBeenCalledTimes(1);
    expect(getState().serving?.on).toBe(false);
    expect(getState().nodeError).toBe('NotRunning');
    expect(textOf('Holding change outcome')).toEqual(['Saved for the next start. The node is not running.']);
    expect(byLabel('Holding not running')).toHaveLength(1);
    expect(byLabel('Send the holding setting again')).toEqual([]);
  });

  it('is said, with no old use; the setting can still be saved for the next start (H8, H13, A5)', async () => {
    await open();
    await act(async () => setNodeError('Store: in use'));
    getNode.mockImplementation(() => {
      throw new Error('the node is not running: Store: in use');
    });
    expect(textOf('Holding not running')).toEqual(['The node is not running: nothing is taken, delivered or forwarded now.']);
    expect(byLabel('Send the holding setting again')).toEqual([]);
    expect(allText()).not.toContain('Held:');
    await tap('Turn on holding');
    await answer('Erase');
    expect(onFile()).toEqual(ON);
    expect(textOf('Holding change outcome')).toEqual(['Saved for the next start. The node is not running.']);
    expect(getState().nodeError).toBe('Store: in use'); // Why it does not run is kept.
  });
});
