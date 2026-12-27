/**
 * The settings file: names and holder choices survive a restart, a damaged
 * file or entry is ignored, and a failed write does not escape. A removal
 * saves the settings without the pair before anything is removed; no new
 * pair is made until the node's list of its pairs at start is applied and
 * the file holds what the app holds (L1, L3, K6).
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';

jest.mock('../../modules/mdp-platform', () => ({
  readSettings: jest.fn(),
  writeSettings: jest.fn(),
}));

type Platform = { readSettings: jest.Mock<() => string | null>; writeSettings: jest.Mock<(text: string) => void> };

let platform: Platform;
let store: typeof import('./store');
let settings: typeof import('./settings');

beforeEach(() => {
  jest.resetModules();
  platform = jest.requireMock<Platform>('../../modules/mdp-platform');
  store = jest.requireActual<typeof import('./store')>('./store');
  settings = jest.requireActual<typeof import('./settings')>('./settings');
});

const saved = () => JSON.parse(platform.writeSettings.mock.calls.at(-1)![0]);

describe('loadSettings', () => {
  it('reads names and the holder of each pair (pair -> holder)', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: { 2: 'Laptop' }, holders: { 2: 7 } }));
    settings.loadSettings();
    expect(store.getState().names).toEqual({ 2: 'Laptop' });
    expect(store.getState().holderChoice).toEqual({ 2: 7 });
  });

  it('does nothing without a file', () => {
    platform.readSettings.mockReturnValue(null);
    settings.loadSettings();
    expect(store.getState().names).toEqual({});
  });

  it('ignores a file that is not JSON', () => {
    platform.readSettings.mockReturnValue('{not json');
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    settings.loadSettings();
    expect(store.getState().names).toEqual({});
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });

  it('ignores entries of the wrong type and keys that are not peer handles (O11)', () => {
    platform.readSettings.mockReturnValue(
      JSON.stringify({
        names: { 2: 'Laptop', 3: {}, x: 'bad', '4.5': 'bad', 6: 7 },
        holders: { 2: 7, 3: null, x: 1, 4: 'five', 5: 1.5, '-1': 2 },
      }),
    );
    settings.loadSettings();
    expect(store.getState().names).toEqual({ 2: 'Laptop' });
    expect(store.getState().holderChoice).toEqual({ 2: 7 });
  });

  it('takes no entries from a map that is not a JSON object (R16)', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: 'abc', holders: [7, 8] }));
    settings.loadSettings();
    expect(store.getState().names).toEqual({});
    expect(store.getState().holderChoice).toEqual({});
  });

  it('takes no negative holder, and no key beyond exact numbers or with a leading zero (R16)', () => {
    platform.readSettings.mockReturnValue(
      JSON.stringify({
        names: { 0: 'Zero', '9007199254740993': 'Big', '03': 'Lead' },
        holders: { 2: -1, 3: 0, '9007199254740993': 4, '04': 4 },
      }),
    );
    settings.loadSettings();
    expect(store.getState().names).toEqual({ 0: 'Zero' });
    expect(store.getState().holderChoice).toEqual({ 3: 0 });
  });

  it('a file that cannot be read is ignored and said, and does not escape (R13)', () => {
    platform.readSettings.mockImplementation(() => {
      throw new Error('EACCES');
    });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    expect(() => settings.loadSettings()).not.toThrow();
    expect(store.getState().warnings).toEqual({ settingsLoad: 'Settings not loaded: EACCES. Changes this run are not saved.' });
    warn.mockRestore();
  });

  it('a damaged file is said too', () => {
    platform.readSettings.mockReturnValue('{not json');
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    settings.loadSettings();
    expect(store.getState().warnings.settingsLoad).toMatch(/^Settings not loaded: /);
    warn.mockRestore();
  });

  it('an existing empty file is a damaged file, said as one, not "no file" (C7)', () => {
    platform.readSettings.mockReturnValue('');
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    settings.loadSettings();
    expect(store.getState().warnings.settingsLoad).toMatch(/^Settings not loaded: /);
    expect(store.getState().warnings.settingsLoad).not.toMatch(/not saved/);
    warn.mockRestore();
  });
});

describe('a settings file that could not be read is never replaced in that run (C7)', () => {
  beforeEach(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    platform.readSettings.mockImplementation(() => {
      throw new Error('EIO');
    });
    settings.loadSettings();
    settings.keepSettingsSaved();
  });

  it('a change after the failed read writes nothing over the old file, and says it is not saved', () => {
    store.setPeerName(2, 'Laptop');
    store.setHolderChoice(2, 7);
    expect(platform.writeSettings).not.toHaveBeenCalled();
    expect(store.getState().names).toEqual({ 2: 'Laptop' });
    expect(store.getState().warnings).toEqual({
      settingsLoad: 'Settings not loaded: EIO. Changes this run are not saved.',
      settingsSave: 'Settings not saved: they could not be read at start. This change holds only until the app restarts.',
    });
  });

  it('no new pair is made in that run, also after Ready: a name saved for a number the node no longer has cannot be removed (K6)', () => {
    store.applyNodeEvent({ type: 'Ready', pairs: [], refused: [] });
    expect(settings.whyNoNewPair()).toBe(settings.NOT_READ);
    expect(platform.writeSettings).not.toHaveBeenCalled();
  });

  it('no pair is removed in that run: forgetting its name cannot be saved, and nothing is forgotten', () => {
    store.setPeerName(3, 'Phone');
    expect(() => settings.forgetPeer(3)).toThrow(`Not removed: ${settings.NOT_READ}`);
    expect(store.getState().names).toEqual({ 3: 'Phone' });
    expect(platform.writeSettings).not.toHaveBeenCalled();
  });
});

describe('names and holder choices for pairs the node does not have (C9)', () => {
  beforeEach(() => settings.keepSettingsSaved());

  it("keeps a refused pair's name (its files and handle stay) and a choice whose pair and holder both exist", () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: { 2: 'Laptop', 4: 'Tablet' }, holders: { 2: 3 } }));
    settings.loadSettings();
    const before = platform.writeSettings.mock.calls.length;
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 3], refused: [4] });
    expect(store.getState().names).toEqual({ 2: 'Laptop', 4: 'Tablet' });
    expect(store.getState().holderChoice).toEqual({ 2: 3 });
    expect(platform.writeSettings.mock.calls.length).toBe(before); // Nothing dropped: nothing written.
  });
});

describe('the settings file across runs, with writes that fail (C9, K6, K12, L1, L3)', () => {
  /** The settings file, kept across restarts: what each run reads and writes. */
  let disk: string | null;
  /** Whether a write fails now (`disk full`). */
  let full: boolean;

  /** Starts the app's settings as `runtime.ts` does: read the file, then keep it saved. */
  function startRun() {
    platform = jest.requireMock<Platform>('../../modules/mdp-platform');
    platform.readSettings.mockImplementation(() => disk);
    platform.writeSettings.mockImplementation((text) => {
      if (full) throw new Error('disk full');
      disk = text;
    });
    store = jest.requireActual<typeof import('./store')>('./store');
    settings = jest.requireActual<typeof import('./settings')>('./settings');
    settings.loadSettings();
    settings.keepSettingsSaved();
  }

  function restart() {
    jest.resetModules();
    startRun();
  }

  const OLD = JSON.stringify({ names: { 2: 'Laptop', 5: 'Old phone' }, holders: { 2: 5, 5: 2 } });

  beforeEach(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    disk = OLD;
    full = false;
    startRun();
  });

  it('a removal saves the settings without the pair first, then forgets it here', () => {
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    const writes = platform.writeSettings.mock.calls.length;
    settings.forgetPeer(5);
    expect(JSON.parse(disk!)).toEqual({ names: { 2: 'Laptop' }, holders: {} });
    expect(store.getState().names).toEqual({ 2: 'Laptop' });
    expect(store.getState().holderChoice).toEqual({});
    expect(platform.writeSettings.mock.calls.length).toBe(writes + 1); // Written once, not again by the subscription.
    expect(settings.whyNoNewPair()).toBeUndefined();
  });

  it('a removal whose settings write fails forgets nothing and must not go ahead; the file and the app keep the name (L3, K6)', () => {
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    full = true;
    expect(() => settings.forgetPeer(5)).toThrow(
      'Not removed: saving the settings without this pair failed: disk full. The pair and its labels are unchanged in this run; its saved labels may already have changed.',
    );
    expect(disk).toBe(OLD);
    expect(store.getState().names).toEqual({ 2: 'Laptop', 5: 'Old phone' });
    expect(store.getState().holderChoice).toEqual({ 2: 5, 5: 2 });
  });

  it('a name saved for a number the node no longer has: pruned at Ready; while that is not saved, across three runs and two failed writes, no new pair; then a reused number is unnamed (L1)', () => {
    // Run 1: the node no longer has 5 (say, the file came back after a crash). Its prune is not saved.
    full = true;
    expect(settings.whyNoNewPair()).toBe(settings.NOT_READY); // Before Ready, nothing.
    store.applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] });
    expect(store.getState().names).toEqual({ 2: 'Laptop' });
    expect(disk).toBe(OLD);
    expect(settings.whyNoNewPair()).toMatch(/^the settings could not be saved \(disk full\)/); // Pair and Match ask this.
    // Run 2: the same file; the prune fails again.
    restart();
    expect(store.getState().names).toEqual({ 2: 'Laptop', 5: 'Old phone' });
    expect(settings.whyNoNewPair()).toBe(settings.NOT_READY);
    store.applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] });
    expect(disk).toBe(OLD);
    expect(settings.whyNoNewPair()).toMatch(/^the settings could not be saved/);
    // Run 3: the same file; this time the write succeeds.
    restart();
    full = false;
    store.applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] });
    expect(JSON.parse(disk!)).toEqual({ names: { 2: 'Laptop' }, holders: {} });
    expect(settings.whyNoNewPair()).toBeUndefined();
    // A new pair takes 5; it is not named, now or after a restart.
    store.applyNodeEvent({ type: 'Paired', peer: 5 });
    expect(store.peerName(store.getState().names, 5)).toBe('Peer 5');
    restart();
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    expect(store.getState().names).toEqual({ 2: 'Laptop' });
    expect(store.getState().holderChoice).toEqual({});
  });

  it('a prune not saved at Ready is saved when a new pair is asked for, and then allowed (L1)', () => {
    full = true;
    store.applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] });
    expect(store.getState().warnings.settingsSave).toMatch(/^Settings not saved: disk full/);
    full = false;
    expect(settings.whyNoNewPair()).toBeUndefined();
    expect(JSON.parse(disk!)).toEqual({ names: { 2: 'Laptop' }, holders: {} });
    expect(store.getState().warnings.settingsSave).toBeUndefined();
  });

  it('a write that replaced the file and then threw (its check, or the directory sync): the removal writes again, and a reused number is unnamed after a restart (M1, M2)', () => {
    disk = JSON.stringify({ names: { 2: 'Laptop' }, holders: {} });
    restart();
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    platform.writeSettings.mockImplementationOnce((text) => {
      disk = text; // The rename is done ...
      throw new Error('fsync failed'); // ... and the step after it fails.
    });
    store.setPeerName(5, 'Old');
    expect(JSON.parse(disk!).names).toEqual({ 2: 'Laptop', 5: 'Old' });
    expect(store.getState().warnings.settingsSave).toMatch(/^Settings not saved: fsync failed/);
    // Remove 5: the settings without it are what the file held before the failed write; written all the same.
    settings.forgetPeer(5);
    expect(JSON.parse(disk!)).toEqual({ names: { 2: 'Laptop' }, holders: {} });
    expect(store.getState().warnings.settingsSave).toBeUndefined();
    // A new pair takes 5; after a restart it is unnamed.
    expect(settings.whyNoNewPair()).toBeUndefined();
    restart();
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    expect(store.peerName(store.getState().names, 5)).toBe('Peer 5');
  });

  it('after such a write, a change back that fails too: a new pair is asked for, and the file is written again first (M1)', () => {
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    platform.writeSettings.mockImplementationOnce((text) => {
      disk = text; // Replaced, then the check after the rename failed.
      throw new Error('the settings file was not replaced');
    });
    store.setPeerName(2, 'Laptop 2');
    full = true;
    store.setPeerName(2, 'Laptop'); // Back to what the file held at start; this write fails before anything.
    expect(JSON.parse(disk!).names).toEqual({ 2: 'Laptop 2', 5: 'Old phone' });
    full = false;
    expect(settings.whyNoNewPair()).toBeUndefined();
    expect(disk).toBe(OLD);
  });

  it('with the file as the app holds it, asking for a new pair writes nothing', () => {
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    const writes = platform.writeSettings.mock.calls.length;
    store.setPeerName(2, 'Laptop 2');
    expect(platform.writeSettings.mock.calls.length).toBe(writes + 1);
    expect(settings.whyNoNewPair()).toBeUndefined();
    expect(platform.writeSettings.mock.calls.length).toBe(writes + 1);
  });

  it('a file read at start is not taken as on disk for good: the first new pair asked for in a run writes it, once (N1)', () => {
    disk = JSON.stringify({ names: { 2: 'Laptop' }, holders: {} });
    restart();
    store.applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] });
    expect(platform.writeSettings).not.toHaveBeenCalled(); // Ready dropped nothing.
    expect(settings.whyNoNewPair()).toBeUndefined();
    expect(platform.writeSettings.mock.calls).toEqual([[disk]]);
    expect(settings.whyNoNewPair()).toBeUndefined();
    expect(platform.writeSettings).toHaveBeenCalledTimes(1);
  });

  it('a prune seen on disk but not synced (its directory sync failed), then a restart of the app alone: the next new pair is allowed only once the pruned file is on disk for good (N1)', () => {
    /** What survives a power loss; `disk` is what a read sees. */
    let durable: string | null = OLD;
    const writeDurably = (text: string) => {
      disk = text;
      durable = text;
    };
    platform.writeSettings.mockImplementation((text) => {
      disk = text; // Renamed: the next run reads it ...
      throw new Error('fsync failed'); // ... but the directory's sync failed: not on disk for good.
    });
    store.applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] }); // Prunes 5.
    const pruned = disk;
    expect(JSON.parse(pruned!)).toEqual({ names: { 2: 'Laptop' }, holders: {} });
    expect(durable).toBe(OLD);
    // The app restarts (no power loss): it reads the pruned file; Ready drops nothing.
    restart();
    platform.writeSettings.mockImplementation((text) => {
      if (full) throw new Error('disk full');
      writeDurably(text);
    });
    store.applyNodeEvent({ type: 'Ready', pairs: [2], refused: [] });
    expect(durable).toBe(OLD);
    full = true;
    expect(settings.whyNoNewPair()).toMatch(/^the settings could not be saved \(disk full\)/); // Not on disk for good: no new pair.
    full = false;
    expect(settings.whyNoNewPair()).toBeUndefined();
    expect(durable).toBe(pruned); // Allowed only with the pruned file on disk for good.
    // A new pair takes 5, unnamed; then a power loss: what survives names no 5.
    store.applyNodeEvent({ type: 'Paired', peer: 5 });
    disk = durable;
    restart();
    store.applyNodeEvent({ type: 'Ready', pairs: [2, 5], refused: [] });
    expect(store.peerName(store.getState().names, 5)).toBe('Peer 5');
  });

  it('no file at start: the first new pair writes one, and goes ahead', () => {
    disk = null;
    restart();
    store.applyNodeEvent({ type: 'Ready', pairs: [], refused: [] });
    expect(settings.whyNoNewPair()).toBeUndefined();
    expect(JSON.parse(disk!)).toEqual({ names: {}, holders: {} });
  });
});

describe('keepSettingsSaved', () => {
  beforeEach(() => settings.keepSettingsSaved());

  it('saves a name change alone, and names survive a restart', () => {
    store.setPeerName(2, 'Laptop');
    expect(platform.writeSettings).toHaveBeenCalledTimes(1);
    expect(saved()).toEqual({ names: { 2: 'Laptop' }, holders: {} });
  });

  it('saves a holder change alone, leaving out cleared choices', () => {
    store.setHolderChoice(2, 7);
    store.setHolderChoice(3, 7);
    store.setHolderChoice(3, undefined);
    expect(platform.writeSettings).toHaveBeenCalledTimes(3);
    expect(saved()).toEqual({ names: {}, holders: { 2: 7 } });
  });

  it('does not write when nothing it keeps changed', () => {
    store.setNetworkType('wifi');
    store.applyNodeEvent({ type: 'Paired', peer: 2 });
    expect(platform.writeSettings).not.toHaveBeenCalled();
  });

  it('a failed write does not escape into the action that changed a name (O11)', () => {
    platform.writeSettings.mockImplementation(() => {
      throw new Error('disk full');
    });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    expect(() => store.setPeerName(2, 'Laptop')).not.toThrow();
    expect(store.getState().names).toEqual({ 2: 'Laptop' });
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });

  it('a failed write is said until a later change is saved, and is not retried on other changes (R17)', () => {
    platform.writeSettings.mockImplementationOnce(() => {
      throw new Error('disk full');
    });
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    store.setPeerName(2, 'Laptop');
    expect(store.getState().warnings).toEqual({
      settingsSave: 'Settings not saved: disk full. The change may or may not survive a restart.',
    });
    store.applyNodeEvent({ type: 'Paired', peer: 2 });
    expect(platform.writeSettings).toHaveBeenCalledTimes(1);
    store.setPeerName(3, 'Phone');
    expect(platform.writeSettings).toHaveBeenCalledTimes(2);
    expect(saved()).toEqual({ names: { 2: 'Laptop', 3: 'Phone' }, holders: {} });
    expect(store.getState().warnings).toEqual({});
    warn.mockRestore();
  });

  it('forgetting a removed pair saves settings without its name and its holder choices', () => {
    store.setPeerName(2, 'Laptop');
    store.setPeerName(3, 'Phone');
    store.setHolderChoice(2, 3);
    store.setHolderChoice(3, 4);
    settings.forgetPeer(3);
    expect(saved()).toEqual({ names: { 2: 'Laptop' }, holders: {} });
  });

  it('a later write that succeeds ends the warning of an earlier one that failed; after a failed write the file is not taken to hold anything, so the next save writes (M1)', () => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    platform.writeSettings.mockImplementationOnce(() => {
      throw new Error('disk full');
    });
    store.setPeerName(2, 'Laptop');
    expect(store.getState().warnings.settingsSave).toMatch(/^Settings not saved/);
    store.setPeerName(2, 'Laptop'); // The same text as nothing on disk yet: written now.
    expect(store.getState().warnings.settingsSave).toBeUndefined();
    store.setPeerName(3, 'Phone');
    platform.writeSettings.mockImplementationOnce(() => {
      throw new Error('disk full');
    });
    store.setPeerName(3, 'Tablet');
    expect(store.getState().warnings.settingsSave).toMatch(/^Settings not saved/);
    // Back to what the file held before the failed write: it may hold Tablet now, so it is written.
    store.setPeerName(3, 'Phone');
    expect(platform.writeSettings).toHaveBeenCalledTimes(5);
    expect(saved()).toEqual({ names: { 2: 'Laptop', 3: 'Phone' }, holders: {} });
    expect(store.getState().warnings.settingsSave).toBeUndefined();
  });

  it('round trip: what is saved loads back the same', () => {
    store.setPeerName(2, 'Laptop');
    store.setHolderChoice(2, 7);
    const text = platform.writeSettings.mock.calls.at(-1)![0];
    jest.resetModules();
    const platform2 = jest.requireMock<Platform>('../../modules/mdp-platform');
    const store2 = jest.requireActual<typeof import('./store')>('./store');
    const settings2 = jest.requireActual<typeof import('./settings')>('./settings');
    platform2.readSettings.mockReturnValue(text);
    settings2.loadSettings();
    expect(store2.getState().names).toEqual({ 2: 'Laptop' });
    expect(store2.getState().holderChoice).toEqual({ 2: 7 });
  });
});

describe('the setting for holding for peers', () => {
  const ON = { on: true, keepAcrossRestart: false, maxHeld: 100, relayMbPerHour: 8, relayMbPerHourPerPeer: 4 };

  it('a file without it is off, and a change of a name adds nothing to the file', () => {
    platform.readSettings.mockReturnValue(JSON.stringify({ names: {}, holders: {} }));
    settings.loadSettings();
    settings.keepSettingsSaved();
    expect(store.servingOf(store.getState()).on).toBe(false);
    expect(store.getState().servingNotRead).toBe(false);
    store.setPeerName(2, 'Laptop');
    expect(saved()).toEqual({ names: { 2: 'Laptop' }, holders: {} });
  });

  it('is saved when it changes, read back as it was, and kept when a pair is removed', () => {
    platform.readSettings.mockReturnValue(null);
    settings.loadSettings();
    settings.keepSettingsSaved();
    store.setPeerName(2, 'Laptop');
    store.setServing(ON);
    expect(saved()).toEqual({ names: { 2: 'Laptop' }, holders: {}, serving: ON });
    settings.forgetPeer(2);
    expect(saved()).toEqual({ names: {}, holders: {}, serving: ON });
    // Every write after the first preserves the policy, including its choice not to keep messages across a restart.
    expect(platform.writeSettings.mock.calls.map(([text]) => JSON.parse(text).serving)).toEqual([undefined, ON, ON]);
    expect(store.getState().serving).toEqual(ON);

    const file = platform.writeSettings.mock.calls.at(-1)![0];
    jest.resetModules();
    const store2 = jest.requireActual<typeof import('./store')>('./store');
    // A fresh registry has a fresh mock: it reads what was written.
    jest.requireMock<Platform>('../../modules/mdp-platform').readSettings.mockReturnValue(file);
    jest.requireActual<typeof import('./settings')>('./settings').loadSettings();
    expect(store2.getState().serving).toEqual(ON);
  });

  it.each([
    ['its entry is damaged', JSON.stringify({ names: {}, holders: {}, serving: { on: 'yes' } })],
    ['its entry is on, and one limit is not a number', JSON.stringify({ names: {}, holders: {}, serving: { ...ON, relayMbPerHour: 'x' } })],
    ['its entry is on, and does not say how many messages (A6)', JSON.stringify({ names: {}, holders: {}, serving: { ...ON, maxHeld: undefined } })],
    ['its entry is on, and does not say whether to keep them (A6)', JSON.stringify({ names: {}, holders: {}, serving: { ...ON, keepAcrossRestart: undefined } })],
    ['its entry is on, with more for one peer than for all', JSON.stringify({ names: {}, holders: {}, serving: { ...ON, relayMbPerHourPerPeer: 9 } })],
    ['its entry is off, and one limit cannot be used (B13)', JSON.stringify({ names: {}, holders: {}, serving: { ...ON, on: false, relayMbPerHourPerPeer: 0 } })],
    ['the file is an object without what every file of this app has (A7)', '{}'],
    ['the file has names and no holders (A7)', JSON.stringify({ names: {} })],
    ['the file is damaged', '{not json'],
    // Valid JSON, and not an object (H4).
    ...['[]', '5', '"x"', 'true', 'null'].map((text) => [`the file holds ${text}`, text]),
  ])('%s: off, and said', (_, text) => {
    platform.readSettings.mockReturnValue(text);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    settings.loadSettings();
    expect(store.getState().serving).toBeUndefined(); // The defaults, off, are what the screen shows.
    expect(store.getState().servingNotRead).toBe(true);
    warn.mockRestore();
  });

  it('a file that is not a JSON object is said to be damaged (H4)', () => {
    platform.readSettings.mockReturnValue('[]');
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    settings.loadSettings();
    expect(store.getState().warnings.settingsLoad).toBe('Settings not loaded: not a JSON object');
    warn.mockRestore();
  });

  it('saveServing takes a change over only once it is written; a write that failed is made again by the next change (A4)', () => {
    platform.readSettings.mockReturnValue(null);
    settings.loadSettings();
    settings.keepSettingsSaved();
    platform.writeSettings.mockImplementationOnce(() => {
      throw new Error('ENOSPC');
    });
    expect(() => settings.saveServing(ON)).toThrow('ENOSPC');
    expect(store.getState().serving).toBeUndefined();
    settings.saveServing(ON);
    expect(store.getState().serving).toEqual(ON);
    expect(platform.writeSettings).toHaveBeenCalledTimes(2); // Once each: taking it over writes nothing more.
    expect(saved().serving).toEqual(ON);
  });

  it('in a run whose file could not be read it cannot be saved, and the file is not touched (A4)', () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    platform.readSettings.mockImplementation(() => {
      throw new Error('EIO');
    });
    settings.loadSettings();
    settings.keepSettingsSaved();
    expect(() => settings.saveServing(ON)).toThrow('the settings could not be read at start');
    expect(platform.writeSettings).not.toHaveBeenCalled();
    expect(store.getState().serving).toBeUndefined();
    warn.mockRestore();
  });
});
