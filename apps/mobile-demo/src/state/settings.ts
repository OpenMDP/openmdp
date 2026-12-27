/**
 * The app's own settings: the names the person gave peers, the holder
 * chosen for each pair, and whether and how this device holds messages for
 * its peers (`./serving.ts`). They live in `settings.json` in `mdp-platform`'s
 * settings directory, outside the pair store, and are written whenever they
 * change.
 *
 * The core keeps holder choices in memory only (core-api.md, gap R1), so the
 * app applies the saved ones again after every start (`src/mdp/runtime.ts`).
 *
 * Names and choices are keyed by peer handle, and a new pair may get the
 * handle of one removed. So the file must never name a handle the node no
 * longer has when a new pair is made:
 * - a removal saves the settings without the pair first, and the pair is
 *   removed only if that save succeeded (`forgetPeer`);
 * - at start, the node's list of its pairs (`Ready`) drops every other name
 *   and choice (`store.ts`), and no new pair is made until that list is
 *   applied and the file holds what the app holds (`whyNoNewPair`).
 * Both rely on the file only as written in this run: what a write that
 * returned left there is on disk for good (`writeSettings`), as long as the
 * storage honours `fsync`. A file read at start is not taken as that: a
 * write of an earlier run may have been seen but not synced (its directory's
 * sync failed), so the first save of a run writes it again.
 */
import { readSettings, writeSettings } from '../../modules/mdp-platform';
import type { PeerHandle } from '../mdp/types';
import { readServing, type ServingSettings } from './serving';
import {
  getState,
  type SavedSettings,
  setHolderChoice,
  setPeerName,
  setServing,
  setServingNotRead,
  setSettings,
  settingsWithout,
  setWarning,
  subscribeToState,
} from './store';

/** The file's shape. Keys are peer handles as strings (JSON object keys). */
type Settings = {
  names: Record<string, string>;
  holders: Record<string, PeerHandle>;
  /** Only once the person changed it: absent is off. */
  serving?: ServingSettings;
};

/**
 * Whether the file may be replaced. Not after a read that failed: the file
 * may still hold every name and choice, and a write of this run's few would
 * erase them. Until the app restarts, changes then live in memory only.
 */
let replaceable = true;

/**
 * The text the file is known to hold for good: what this run last wrote.
 * `undefined`: nothing written yet in this run (what was read at start may
 * not be on disk for good: a power loss may still take it back), or the
 * last write threw (the file may hold the old text or the new).
 */
let onDisk: string | undefined;

/** Why no pair is removed, and no new pair made, in a run whose settings could not be read. */
export const NOT_READ =
  'the settings could not be read at start, so a name or holder choice saved for a pair number cannot be removed from them. Restart the app first';

/** Why no new pair is made before the node has listed its pairs. */
export const NOT_READY =
  'the node has not yet listed the pairs it has (Ready), so a name saved for a number it no longer has may still stand: a new pair could take that number. Try again in a moment, or restart the app';

/**
 * Reads the settings file into the state store. A file that cannot be read
 * is left alone for this run (warning `Settings not loaded: <why>. Changes
 * this run are not saved.`), and no pair is removed or made in it; a
 * damaged one (empty, or not a JSON object) is ignored and replaced at the next change
 * (warning `Settings not loaded: <why>`); so is every entry that is not a
 * peer handle with a name or a holder.
 *
 * If the file cannot be read or is damaged, or the entry for holding for
 * peers is, holding is off in this run. The node then erases what an earlier
 * run held, so that is said (`servingNotRead`).
 */
export function loadSettings() {
  let text: string | null;
  try {
    text = readSettings();
  } catch (e) {
    console.warn(`mdp: settings file not read: ${e}`);
    replaceable = false;
    setServingNotRead();
    setWarning('settingsLoad', `Settings not loaded: ${message(e)}. Changes this run are not saved.`);
    return;
  }
  if (text === null) return; // No file yet.
  try {
    const parsed: unknown = JSON.parse(text);
    if (!isObject(parsed)) throw new Error('not a JSON object');
    const saved = parsed as Partial<Record<keyof Settings, unknown>>;
    for (const [peer, name] of Object.entries(record(saved.names))) {
      if (isHandle(peer) && typeof name === 'string') setPeerName(Number(peer), name);
    }
    for (const [pair, holder] of Object.entries(record(saved.holders))) {
      if (isHandle(pair) && isHandleNumber(holder)) setHolderChoice(Number(pair), holder);
    }
    // This app always writes names and holders: a file without them is damaged, not one from before the setting.
    if (saved.serving !== undefined || !isObject(saved.names) || !isObject(saved.holders)) {
      const serving = readServing(saved.serving);
      if (serving) setServing(serving);
      else setServingNotRead();
    }
  } catch (e) {
    console.warn(`mdp: settings file ignored: ${e}`);
    setServingNotRead();
    setWarning('settingsLoad', `Settings not loaded: ${message(e)}`);
  }
}

/**
 * Writes the settings file every time a name, a holder choice or the setting
 * for holding for peers changes. A write that fails says so (warning `Settings not saved: <why>. The change
 * may or may not survive a restart.`: the file may have been replaced before
 * the step that failed) until a later write succeeds: each write is the
 * whole file, so that one saves this change too. After a failed read nothing
 * is written, and each change says it holds only until the app restarts.
 */
export function keepSettingsSaved() {
  let { names, holderChoice, serving } = getState();
  subscribeToState(() => {
    const s = getState();
    if (s.names === names && s.holderChoice === holderChoice && s.serving === serving) return;
    ({ names, holderChoice, serving } = s);
    if (!replaceable) {
      setWarning('settingsSave', 'Settings not saved: they could not be read at start. This change holds only until the app restarts.');
      return;
    }
    try {
      save(s);
    } catch (e) {
      console.warn(`mdp: settings not saved: ${e}`);
      setWarning('settingsSave', `Settings not saved: ${message(e)}. The change may or may not survive a restart.`);
    }
  });
}

/** Saves a changed setting for holding for peers, and only then takes it over here. Throws, with nothing changed here, if it is not saved. */
export function saveServing(serving: ServingSettings) {
  if (!replaceable) throw new Error('the settings could not be read at start');
  save({ ...getState(), serving });
  setServing(serving);
}

/**
 * Before a pair is removed: saves the settings without its name and holder
 * choices, and only then forgets them here. Throws if they cannot be saved;
 * then the pair must not be removed (a new pair could take its number, and
 * the saved name with it). Nothing is forgotten here then; the file may
 * already hold the settings without them (the write may have failed after
 * replacing it), so the next save writes the app's settings again.
 */
export function forgetPeer(peer: PeerHandle) {
  if (!replaceable) throw new Error(`Not removed: ${NOT_READ}`);
  const next = settingsWithout(getState(), peer);
  try {
    save(next);
  } catch (e) {
    throw new Error(`Not removed: saving the settings without this pair failed: ${message(e)}. The pair and its labels are unchanged in this run; its saved labels may already have changed.`);
  }
  setSettings(next);
}

/**
 * Why no new pair (a pairing, or a match) may be made now, or `undefined`.
 * A new pair may take a number of a pair the node no longer has; a name or
 * holder choice still saved for that number would be given to it. So the
 * node's list of its pairs must have pruned them (`Ready`), and the file
 * must hold what the app holds: if a write failed since, it is written now,
 * and if that fails too, no new pair is made.
 */
export function whyNoNewPair(): string | undefined {
  if (!getState().ready) return NOT_READY;
  if (!replaceable) return NOT_READ;
  try {
    save(getState());
    return undefined;
  } catch (e) {
    console.warn(`mdp: settings not saved: ${e}`);
    return `the settings could not be saved (${message(e)}): one for a pair number the node no longer has may still stand, and a new pair could take that number. Try again, or restart the app`;
  }
}

/**
 * Writes the settings, unless this run has already written them; a failure
 * throws. A write that throws may still have replaced the file (the rename
 * done, then its check or a directory's sync failing), so what the file
 * holds is unknown from the attempt on, and the next save writes again.
 */
function save(s: SavedSettings) {
  const text = JSON.stringify(toSettings(s));
  if (text !== onDisk) {
    onDisk = undefined;
    writeSettings(text);
    onDisk = text;
  }
  if (getState().warnings.settingsSave) setWarning('settingsSave', undefined);
  if (getState().warnings.servingSave) setWarning('servingSave', undefined);
}

/** A JSON object: not an array, not `null`, not a string. */
function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The entries of a JSON object; anything else has none. */
function record(value: unknown): Record<string, unknown> {
  return isObject(value) ? value : {};
}

/** A JSON key that is a peer handle: a decimal number with no leading zero, exact as a `number`. */
function isHandle(key: string): boolean {
  return /^(0|[1-9]\d*)$/.test(key) && Number.isSafeInteger(Number(key));
}

/** A value that is a peer handle: a whole number, not negative, exact as a `number`. */
function isHandleNumber(value: unknown): value is PeerHandle {
  return Number.isSafeInteger(value) && (value as number) >= 0;
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function toSettings(s: SavedSettings): Settings {
  const holders: Settings['holders'] = {};
  for (const [pair, holder] of Object.entries(s.holderChoice)) {
    if (holder !== undefined) holders[pair] = holder;
  }
  return s.serving ? { names: s.names, holders, serving: s.serving } : { names: s.names, holders };
}
