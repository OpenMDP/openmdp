/**
 * The app's state: everything the screens show.
 *
 * It changes in two ways only:
 * - `applyNodeEvent`, called for every event the node reports (the node's
 *   listener feeds it; see `src/mdp/runtime.ts`), and `setStatus`, the
 *   node's status read every few seconds;
 * - a few local actions (a line typed but not yet confirmed, a peer's name,
 *   a holder choice, the network type the platform reports).
 *
 * Screens read it with `useAppState(selector)`. It is a plain module with
 * `useSyncExternalStore`, no library, so the data flow can be read in one file.
 *
 * Message history is memory only (architecture.md, "Screens"). Peer names,
 * holder choices and the setting for holding for peers are saved in the
 * settings file (`./settings.ts`), which a
 * removal writes before the pair is removed.
 */
import { useSyncExternalStore } from 'react';

import type { NetworkType } from '../../modules/mdp-platform';
import type { IntroHandle, IntroRole, NodeEvent, NodeStatus, PeerHandle, PeerStatus, SendId, ServiceStatus, SocketAddress, Via } from '../mdp/types';
import { DEFAULT_SERVING, type ServingSettings } from './serving';

/**
 * `file`: a line we wrote as a file (spec 06); where the file goes is the person's.
 * `unknown`: a line that was waiting when events were lost or the node stopped:
 * its outcome may never arrive (the wrapper's events are best effort).
 */
export type LineState = 'waiting' | 'sent' | 'notSent' | 'received' | 'file' | 'unknown';

export type ChatLine = {
  /** Unique within the chat; used as the list key. */
  key: string;
  text: string;
  state: LineState;
  /** For lines we sent: the node's id, to match `Sent` / `NotSent`. */
  sendId?: SendId;
  /** For `notSent`, and `waiting` after a try: why, as the node said. */
  reason?: string;
  /** For received lines: how the line came (inferred, except `file`). */
  via?: Via;
  at: number;
};

export type PeerView = {
  peer: PeerHandle;
  session: boolean;
  stopped: boolean;
  currentAddress?: SocketAddress;
  /** How the last line from this peer came (inferred). */
  lastPath?: Via;
  lastSeen?: number;
};

/**
 * Where an introduction stands. The node reports `offered`, `comparing`,
 * `ended` and `installed`; the person's own answers (`accepted`, `refused`,
 * `noMatch`, and `installed` from a match the node took) are recorded here,
 * since the node sends nothing for them. `unknown`: the outcome cannot be
 * known here (the node no longer has the entry open, did not answer, or
 * stopped, or its notice may be among events lost); `why` says which. A
 * later code from the node still opens the comparison.
 */
export type IntroStage = 'offered' | 'accepted' | 'refused' | 'comparing' | 'noMatch' | 'ended' | 'installed' | 'unknown';

export type IntroView = {
  handle: IntroHandle;
  /** The peer offering the introduction. */
  peer: PeerHandle;
  stage: IntroStage;
  code?: string;
  role?: IntroRole;
  /** The core's words for the role: "say this code" or "check the code you hear". */
  instruction?: string;
  why?: string;
  newPeer?: PeerHandle;
};

export type LogEntry = { at: number; event: NodeEvent };

/** A holder change asked for a pair (that holder, or none), and what Holder setup says of it while it is not confirmed. */
export type HolderAsk = { pair: PeerHandle; holder: PeerHandle | undefined; text: string };

export type WarningTopic = 'status' | 'settingsLoad' | 'settingsSave' | 'network' | 'service' | 'serving' | 'servingSave';

export type AppState = {
  /** From `Bound` and `Rebound`, cleared by `NoRoute`, and from every status read: the newest wins. */
  boundAddress?: SocketAddress;
  /** The node's last status, read every few seconds. */
  status?: NodeStatus;
  /** Why the node is not running: it did not start, or it stopped for good. */
  nodeError?: string;
  /**
   * Problems that do not stop the node, by topic, shown on the Peers screen:
   * a failed status read, settings not loaded or not saved, network
   * monitoring or the background service unavailable.
   */
  warnings: Partial<Record<WarningTopic, string>>;
  /** Pairs the node refused at start, stored damaged (`Ready.refused`): pair again. */
  refused: PeerHandle[];
  networkType: NetworkType;
  peers: Record<PeerHandle, PeerView>;
  names: Record<PeerHandle, string>;
  /**
   * The holder the person chose for each pair (a peer with the will-hold
   * flag), if any: saved, and applied at every start. Whether the node has
   * it is what the node reports (`status`, `holderConfirmed`).
   */
  holderChoice: Record<PeerHandle, PeerHandle | undefined>;
  /**
   * The last holder change by hand that got no answer (`Busy`), until a
   * status read confirms it (`setStatus`), the next change by hand replaces
   * it, or the removal of its pair or of its holder supersedes it
   * (`removePeer`): Holder setup shows its text until then, also after the
   * person left the screen and came back.
   */
  holderAsked?: HolderAsk;
  /** "Hold messages for my peers", once the person changed anything of it (`servingOf` gives the default until then): saved. */
  serving?: ServingSettings;
  /** The saved setting could not be read at start, so this run started with holding off. */
  servingNotRead: boolean;
  /** The node reported a sleep it could not time (`Resumed`), which erases what it holds, on an install that ever set the setting. */
  heldMayBeLost: boolean;
  /** What the node last reported of its work as a holder. None after a command it did not answer, or an event that may mean a change, until it answers again. */
  services?: ServiceStatus;
  /**
   * The node's list of its pairs at start (`Ready`) has been applied: names
   * and holder choices are kept only for pairs it has. Until then no new
   * pair is made (`settings.ts`, `whyNoNewPair`).
   */
  ready: boolean;
  /**
   * Pairs whose installation the node has announced in this run: in `Ready`,
   * or by their own `Paired` or `IntroInstalled`. A pair seen only in a
   * status read may still have its announcement queued.
   */
  announced: PeerHandle[];
  /**
   * Pairs removed in this run, each with how many announcements of removed
   * pairs with that handle may still be queued. A queued event of a removed
   * pair is logged but not shown: a new pair may get the same handle. The
   * events are in order, so those announcements come first and are only
   * logged; the next one is a new pair's, and its events show from there.
   * Outcomes of lines sent since (`Sent`, `NotSent`) apply by their own send
   * id, which only a current chat can hold; such an outcome also ends the
   * tombstone, since every event of the removed pair came before it.
   */
  removed: Record<PeerHandle, number>;
  /**
   * Which pair holding each number is the one listed now (`PairRef`): how
   * many times the number has left `peers` in this run, by a removal
   * (`removePeer`) or a status read that no longer lists it (`setStatus`).
   * Never lowered: a number that comes back is another listing, maybe
   * another pair (the node gives a new pair one above the highest number in
   * use or stored, so a removed highest number is the next pair's).
   */
  incarnation: Record<PeerHandle, number>;
  chats: Record<PeerHandle, ChatLine[]>;
  intros: Record<IntroHandle, IntroView>;
  log: LogEntry[];
  /**
   * A file is being opened (picker or read; `ChatScreen`'s `openDatagram`):
   * no other file operation starts until it ends, in whatever Chat visit,
   * since the read goes on after the person leaves Chat.
   */
  openingFile: boolean;
};

const LOG_LIMIT = 1000;

let state: AppState = {
  networkType: 'other',
  warnings: {},
  refused: [],
  peers: {},
  names: {},
  holderChoice: {},
  servingNotRead: false,
  heldMayBeLost: false,
  ready: false,
  announced: [],
  removed: {},
  incarnation: {},
  chats: {},
  intros: {},
  log: [],
  openingFile: false,
};

const subscribers = new Set<() => void>();

function setState(next: AppState) {
  state = next;
  subscribers.forEach((notify) => notify());
}

export function subscribeToState(notify: () => void) {
  subscribers.add(notify);
  return () => subscribers.delete(notify);
}

export function getState(): AppState {
  return state;
}

/**
 * Reads part of the state and re-renders when that part changes. The selector
 * must return something already in the state (not a new object or array),
 * or the component re-renders forever; derive lists with `useMemo` instead.
 */
export function useAppState<T>(selector: (s: AppState) => T): T {
  return useSyncExternalStore(subscribeToState, () => selector(state));
}

// ---------------------------------------------------------------------------
// Node events
// ---------------------------------------------------------------------------

/** Received lines get their own counter: keys stay unique however long the log is. */
let receivedLines = 0;

export function applyNodeEvent(event: NodeEvent, at = Date.now()) {
  const s = state;
  const log = [...s.log, { at, event }].slice(-LOG_LIMIT);
  setState({ ...reduce(s, event, at), log });
}

function reduce(s: AppState, e: NodeEvent, at: number): AppState {
  // A queued event of a pair removed since: its handle may be a new pair's.
  // An outcome is matched by its send id, which only a line of a current chat has.
  if ('peer' in e && e.peer in s.removed && !['Paired', 'IntroInstalled', 'Sent', 'NotSent'].includes(e.type)) return s;
  // A node that stopped for good: a queued event cannot make it bound, or open an introduction.
  if (s.nodeError && (e.type === 'Bound' || e.type === 'Rebound' || e.type === 'IntroOffered' || e.type === 'IntroCode')) return s;
  switch (e.type) {
    case 'Bound':
    case 'Rebound':
      return { ...s, boundAddress: e.addr };
    case 'NoRoute':
      return { ...s, boundAddress: undefined };
    case 'Ready': {
      // The node's first inventory. A saved name or holder choice for a handle it
      // does not have is left from a pair erased while the settings were not
      // saved: a new pair may get that handle, so it goes (a refused pair keeps
      // its files, and so its handle and name).
      const named = [...e.pairs, ...e.refused];
      const names = only(s.names, (p) => named.includes(p));
      const holderChoice = only(s.holderChoice, (p, h) => e.pairs.includes(p) && (h === undefined || e.pairs.includes(h)));
      return e.pairs.reduce(announce, { ...s, refused: e.refused, names, holderChoice, ready: true });
    }
    case 'Paired':
      return announce(s, e.peer);
    case 'Session':
      // A session may be made current by a packet read from a file (spec 06, "A file": no recency), and `Session`
      // does not say how it came, so it does not make the peer seen; a validated address or a line does.
      return updatePeer(s, e.peer, { session: true });
    case 'SessionEnded':
      return updatePeer(s, e.peer, { session: false });
    case 'Validated':
      return updatePeer(s, e.peer, { currentAddress: e.addr, lastSeen: at });
    case 'Stopped':
      return updatePeer(s, e.peer, { stopped: true });
    case 'Delivered': {
      // The line is dated when it arrived. A file says nothing of where or when its writer is (spec 06, "A file": no
      // source address, no recency), and a forwarded or held line only that a holder was there (spec 05): none of these makes the peer seen.
      const line: ChatLine = { key: `in-${receivedLines++}`, text: e.text, state: 'received', via: e.viaInferred, at };
      const seen = e.viaInferred === 'direct' ? { lastSeen: at } : {};
      const withPeer = updatePeer(s, e.peer, { lastPath: e.viaInferred, ...seen, stopped: false });
      return { ...withPeer, chats: { ...s.chats, [e.peer]: [...(s.chats[e.peer] ?? []), line] } };
    }
    case 'Sent':
      return outcome(s, e.peer, e.id, { state: 'sent' });
    case 'NotSent':
      // A line that waits (no session or address yet) stays "waiting"; the node offers it again.
      // Not once the node has stopped for good: that was said before it stopped.
      // It still shows the events are in order: past it, a removed handle's events are a current pair's.
      if (s.nodeError && e.waits) return e.peer in s.removed && s.chats[e.peer]?.some((l) => l.sendId === e.id) ? current(s, e.peer) : s;
      return outcome(s, e.peer, e.id, { state: e.waits ? 'waiting' : 'notSent', reason: e.reason });
    case 'IntroOffered':
      return setIntro(s, { handle: e.handle, peer: e.peer, stage: 'offered' });
    case 'IntroCode':
      return setIntro(s, {
        ...s.intros[e.handle],
        handle: e.handle,
        peer: e.peer,
        stage: 'comparing',
        code: e.code,
        role: e.role,
        instruction: e.instruction,
      });
    case 'IntroEnded':
      return setIntro(s, { ...s.intros[e.handle], handle: e.handle, peer: e.peer, stage: 'ended', why: e.why });
    case 'IntroInstalled': {
      const intro = s.intros[e.handle];
      const withIntro = intro ? setIntro(s, { ...intro, stage: 'installed', newPeer: e.peer }) : s;
      return announce(withIntro, e.peer);
    }
    case 'EventsDropped':
      // A lost event may have been a line's outcome: no waiting line can be said to wait.
      // It may have ended an introduction waiting for its code (a code itself is never lost).
      return introsUnknown(outcomesUnknown(s), ['accepted'], 'node events were lost while it waited for the code');
    case 'Resumed':
      return s.serving ? { ...s, heldMayBeLost: true } : s;
    case 'HandshakeStarted':
    case 'Holder':
    case 'FileWritten':
    case 'FileRefused':
    case 'FileRead':
    case 'Error':
      return s; // Shown in the log only.
    default:
      return s; // An event this app does not know: in the log only.
  }
}

function updatePeer(s: AppState, peer: PeerHandle, change: Partial<PeerView>): AppState {
  const current: PeerView = s.peers[peer] ?? { peer, session: false, stopped: false };
  return { ...s, peers: { ...s.peers, [peer]: { ...current, ...change } } };
}

/** The entries of `record` that `keep` keeps; the same object if it keeps them all (nothing to save). */
function only<T>(record: Record<PeerHandle, T>, keep: (peer: PeerHandle, value: T) => boolean): Record<PeerHandle, T> {
  const kept = Object.entries(record).filter(([p, v]) => keep(Number(p), v));
  return kept.length === Object.keys(record).length ? record : Object.fromEntries(kept);
}

/**
 * The node announces an installed pair (`Ready`, `Paired`, `IntroInstalled`):
 * on Peers. For a handle removed in this run, an announcement still owed to
 * a removed pair is only logged; after those, the handle is a new pair's and
 * its events show again. Nothing of the old pair is left to inherit:
 * `removePeer` dropped its view and chat, and its queued events were not shown.
 */
function announce(s: AppState, peer: PeerHandle): AppState {
  const owed = s.removed[peer];
  if (owed !== undefined && owed > 0) return { ...s, removed: { ...s.removed, [peer]: owed - 1 } };
  return current(s, peer);
}

/** The handle is a current pair's: its tombstone ends, and it is on Peers. */
function current(s: AppState, peer: PeerHandle): AppState {
  const { [peer]: _ended, ...removed } = s.removed;
  return updatePeer({ ...s, removed, announced: [...s.announced.filter((p) => p !== peer), peer] }, peer, {});
}

/**
 * A line's outcome (`Sent`, `NotSent`), applied by its send id. If the line
 * is in the chat of a handle removed in this run, it was sent after that
 * removal (`removePeer` dropped the old chat; send ids are unique in a run),
 * so the events are in order: every event of the removed pair came before
 * this one, and the handle's events from here on are the current pair's.
 * An id with no line here ends nothing.
 */
function outcome(s: AppState, peer: PeerHandle, id: SendId, change: Partial<ChatLine>): AppState {
  const updated = updateLine(s, peer, id, change);
  const ours = s.chats[peer]?.some((l) => l.sendId === id) ?? false;
  return peer in s.removed && ours ? current(updated, peer) : updated;
}

function updateLine(s: AppState, peer: PeerHandle, id: SendId, change: Partial<ChatLine>): AppState {
  const lines = s.chats[peer];
  if (!lines) return s;
  return {
    ...s,
    chats: { ...s.chats, [peer]: lines.map((l) => (l.sendId === id ? { ...l, ...change } : l)) },
  };
}

function setIntro(s: AppState, intro: IntroView): AppState {
  return { ...s, intros: { ...s.intros, [intro.handle]: intro } };
}

/** Every waiting line becomes `unknown`; a later `Sent` or `NotSent` for it still applies. */
function outcomesUnknown(s: AppState): AppState {
  const chats: AppState['chats'] = {};
  for (const [peer, lines] of Object.entries(s.chats)) {
    chats[Number(peer)] = lines.map((l) => (l.state === 'waiting' ? { ...l, state: 'unknown' as const, reason: undefined } : l));
  }
  return { ...s, chats };
}

/** Every introduction at one of `stages` becomes `unknown`, with why. */
function introsUnknown(s: AppState, stages: IntroStage[], why: string): AppState {
  const intros = Object.fromEntries(
    Object.entries(s.intros).map(([h, i]) => [h, stages.includes(i.stage) ? { ...i, stage: 'unknown' as const, why } : i]),
  );
  return { ...s, intros };
}

// ---------------------------------------------------------------------------
// Local actions
// ---------------------------------------------------------------------------

/** A line handed to the node; it shows as "waiting" until `Sent` or `NotSent`. */
export function addOutgoingLine(peer: PeerHandle, sendId: SendId, text: string) {
  const line: ChatLine = { key: `out-${sendId}`, text, state: 'waiting', sendId, at: Date.now() };
  setState({ ...state, chats: { ...state.chats, [peer]: [...(state.chats[peer] ?? []), line] } });
}

/** A line written as a file: it shows as "written as file"; nothing more is known of it. */
let fileLines = 0;

export function addFileLine(peer: PeerHandle, text: string) {
  const line: ChatLine = { key: `file-${fileLines++}`, text, state: 'file', at: Date.now() };
  setState({ ...state, chats: { ...state.chats, [peer]: [...(state.chats[peer] ?? []), line] } });
}

/** The person's own answer to an introduction (accept, refuse, no match), or `unknown` with why. */
export function setIntroStage(handle: IntroHandle, stage: IntroStage, why?: string) {
  const intro = state.intros[handle];
  if (intro) setState(setIntro(state, { ...intro, stage, why }));
}

/**
 * A match the node took: it returned the new pair's handle, so the pair is
 * installed, whether or not its `IntroInstalled` event arrives. The peer's
 * row comes from that event or the next status read.
 */
export function setIntroInstalled(handle: IntroHandle, newPeer: PeerHandle) {
  const intro = state.intros[handle];
  if (intro) setState(setIntro(state, { ...intro, stage: 'installed', newPeer }));
}

export function setPeerName(peer: PeerHandle, name: string) {
  setState({ ...state, names: { ...state.names, [peer]: name } });
}

/** The person's holder choice for a pair (or none), saved; what the node has is in its status. */
export function setHolderChoice(peer: PeerHandle, holder: PeerHandle | undefined) {
  setState({ ...state, holderChoice: { ...state.holderChoice, [peer]: holder } });
}

/**
 * A holder change by hand got no answer (`Busy`): it may or may not have
 * been carried out. Only a status read confirms it (`setStatus`); a local
 * edit of the last status (`setHoldersApplied`, `removePeer`) is not a read.
 * `undefined`: a newer change by hand replaces it, whatever its outcome.
 */
export function askHolder(asked: HolderAsk | undefined) {
  setState({ ...state, holderAsked: asked });
}

/**
 * The node answered `true` to `setHolders(pair, holders)`: the pair's holders
 * are now exactly these, newer than the last status read, which is updated
 * to say so until the next one.
 */
export function setHoldersApplied(pair: PeerHandle, holders: PeerHandle[]) {
  if (!state.status) return;
  const peers = state.status.peers.map((p) => (p.peer === pair ? withHolders(p, holders) : p));
  setState({ ...state, status: { ...state.status, peers } });
}

/**
 * A pair's status with its holders now `holders`: of those usable and the
 * relaying one, only what is still among them stays (none is made up; the
 * next status read says the rest).
 */
function withHolders(p: PeerStatus, holders: PeerHandle[]): PeerStatus {
  const relayHolder = p.relayHolder !== undefined && holders.includes(p.relayHolder) ? p.relayHolder : undefined;
  return { ...p, holders, usableHolders: p.usableHolders.filter((h) => holders.includes(h)), relayHolder };
}

/** The person's setting for holding for peers, or the default (off). */
export function servingOf(s: AppState): ServingSettings {
  return s.serving ?? DEFAULT_SERVING;
}

/** The person's setting for holding for peers, saved (`undefined`: never changed); what the node does is in `services`. */
export function setServing(serving: ServingSettings | undefined) {
  setState({ ...state, serving });
}

/** The setting could not be read at start (`settings.ts`). */
export function setServingNotRead() {
  setState({ ...state, servingNotRead: true });
}

/** What the node reports of its work as a holder (`undefined`: no longer known); ends an earlier failed read's warning. */
export function setServiceStatus(services: ServiceStatus | undefined) {
  const { serving: _read, ...warnings } = state.warnings;
  setState({ ...state, services, warnings });
}

/** What the settings file keeps: names, holder choices, and the setting for holding for peers. */
export type SavedSettings = Pick<AppState, 'names' | 'holderChoice' | 'serving'>;

/**
 * The settings without a peer: its name, its holder choice, and every choice
 * of it as holder for another pair (the core drops it from those holder sets
 * itself when the pair goes). A removal saves these first (`settings.ts`,
 * `forgetPeer`).
 */
export function settingsWithout(s: SavedSettings, peer: PeerHandle): SavedSettings {
  const { [peer]: _gone, ...names } = s.names;
  const holderChoice: AppState['holderChoice'] = {};
  for (const [pair, holder] of Object.entries(s.holderChoice)) {
    if (Number(pair) !== peer && holder !== peer) holderChoice[Number(pair)] = holder;
  }
  return s.serving ? { names, holderChoice, serving: s.serving } : { names, holderChoice };
}

/** Replaces the names and holder choices at once (`settings.ts`, after they are saved). */
export function setSettings({ names, holderChoice }: SavedSettings) {
  setState({ ...state, names, holderChoice });
}

/**
 * Forgets what the app shows of a peer whose pair was removed (or whose
 * removal was asked for: an answer that timed out may still be carried out):
 * its view, chat and introductions. Its name and holder choices were
 * forgotten and saved before (`settings.ts`, `forgetPeer`). Events of the
 * old pair still queued are not shown (`removed`), its own announcement
 * among them if the node has not announced it yet.
 *
 * `answered`: the node answered the removal (`true` or `false`), so it no
 * longer has the pair in this run and has dropped it from the other pairs'
 * holders; their last status says so too. A removal that got no answer
 * (`Busy`) may not have happened: the other pairs keep what the node last
 * reported (holders, usable holders, relay) until its next status read.
 *
 * Either way the person's removal supersedes a holder change still
 * unconfirmed (`holderAsked`) for that pair or naming it as holder: the
 * choice it asked for was forgotten with the pair (`settingsWithout`), and
 * the number may be a new pair's next. Retiring it confirms nothing.
 *
 * A reference made for the pair (`PairRef`: a Peers row, a Chat, their
 * presses) no longer matches, whatever pair takes the number next.
 */
export function removePeer(peer: PeerHandle, answered: boolean) {
  const { [peer]: _view, ...peers } = state.peers;
  const { [peer]: _chat, ...chats } = state.chats;
  const intros = Object.fromEntries(Object.entries(state.intros).filter(([, i]) => i.peer !== peer));
  setState({
    ...state,
    peers,
    chats,
    announced: state.announced.filter((p) => p !== peer),
    removed: { ...state.removed, [peer]: (state.removed[peer] ?? 0) + (state.announced.includes(peer) ? 0 : 1) },
    incarnation: leaving([peer]),
    intros,
    holderAsked: state.holderAsked?.pair === peer || state.holderAsked?.holder === peer ? undefined : state.holderAsked,
    // Its row goes; once the node answered, it goes as a holder of the pairs that stay too (the core drops it from their holder sets).
    status: state.status && {
      ...state.status,
      peers: state.status.peers
        .filter((p) => p.peer !== peer)
        .map((p) => (answered ? withHolders(p, p.holders.filter((h) => h !== peer)) : p)),
    },
  });
}

/**
 * A status read. It ends an earlier failed read's warning, gives the bound
 * address, and is the truth on which pairs exist: an event lost on the way
 * (`Paired`) cannot hide a pair, and an event still queued for a pair
 * removed since (`Delivered`) cannot bring its row and chat back. It is also
 * the truth on which holders each pair has (`holderConfirmed`): a read that
 * reports the holder change still unconfirmed (`holderAsked`) for its pair
 * confirms it, for good; one that no longer lists the pair leaves nothing to
 * confirm, and retires it too. (Reads are synchronous calls: each was made
 * after any command already answered.)
 */
export function setStatus(status: NodeStatus) {
  const peers: AppState['peers'] = {};
  const chats: AppState['chats'] = {};
  for (const { peer } of status.peers) {
    peers[peer] = state.peers[peer] ?? { peer, session: false, stopped: false };
    if (state.chats[peer]) chats[peer] = state.chats[peer];
  }
  const { status: _read, ...warnings } = state.warnings;
  const asked = state.holderAsked;
  const now = asked && status.peers.find((p) => p.peer === asked.pair);
  const settled = asked && (!now || holderConfirmed(asked.holder, now));
  const incarnation = leaving(Object.values(state.peers).map((p) => p.peer).filter((p) => !(p in peers)));
  setState({ ...state, status, boundAddress: status.bound, peers, chats, warnings, holderAsked: settled ? undefined : asked, incarnation });
}

/** `incarnation` once these numbers have left `peers`: a reference made for the pair each had no longer matches. */
function leaving(left: PeerHandle[]): AppState['incarnation'] {
  if (left.length === 0) return state.incarnation;
  const incarnation = { ...state.incarnation };
  for (const peer of left) incarnation[peer] = (incarnation[peer] ?? 0) + 1;
  return incarnation;
}

/**
 * One pair as a screen refers to it: its number, and which pair holding that
 * number (`AppState.incarnation`). A Peers row, a Chat route and every press
 * made for them carry one, and act only while it is current (`isCurrent`): a
 * reference made for a pair never matches another pair given its number
 * later, in this run (the store starts empty with each run).
 */
export type PairRef = { peer: PeerHandle; incarnation: number };

/** The reference for the pair listed now under `peer` (from `incarnation`, the state's by default). */
export function pairRef(peer: PeerHandle, incarnation: AppState['incarnation'] = state.incarnation): PairRef {
  return { peer, incarnation: incarnation[peer] ?? 0 };
}

/** Whether `ref` still names the pair it was made for: its number has not left `peers` since. */
export function isCurrent(ref: PairRef, s: AppState = state): boolean {
  return (s.incarnation[ref.peer] ?? 0) === ref.incarnation;
}

/**
 * The node did not start, or stopped for good: why. No waiting line still
 * waits, no open introduction waits for an answer, and nothing says the
 * node is bound or has a path (no status). Names, chats and outcomes stay.
 */
export function setNodeError(nodeError: string) {
  const stopped = introsUnknown(outcomesUnknown(state), ['offered', 'accepted', 'comparing'], 'the node is not running');
  setState({ ...stopped, nodeError, boundAddress: undefined, status: undefined, services: undefined });
}

/** Sets or clears (`undefined`) the warning on one topic. */
export function setWarning(topic: WarningTopic, text: string | undefined) {
  const { [topic]: _old, ...rest } = state.warnings;
  setState({ ...state, warnings: text === undefined ? rest : { ...rest, [topic]: text } });
}

export function setOpeningFile(openingFile: boolean) {
  setState({ ...state, openingFile });
}

export function setNetworkType(networkType: NetworkType) {
  setState({ ...state, networkType });
}

export function clearLog() {
  setState({ ...state, log: [] });
}

/**
 * Whether the node has the person's holder choice for a pair: exactly that
 * holder, or none for no choice. Otherwise a choice is not confirmed (a
 * command that failed, `Busy`, may or may not have been carried out; or one
 * at start that has not been applied yet): Holder setup and Peers show both.
 */
export function holderConfirmed(chosen: PeerHandle | undefined, p: PeerStatus): boolean {
  return chosen === undefined ? p.holders.length === 0 : p.holders.length === 1 && p.holders[0] === chosen;
}

/** The holders the node reports for a pair, by name, or `none`. */
export function reportedHolders(names: AppState['names'], p: PeerStatus): string {
  return p.holders.length === 0 ? 'none' : p.holders.map((h) => peerName(names, h)).join(', ');
}

/** The name the person gave a peer, or a neutral fallback. */
export function peerName(names: AppState['names'], peer: PeerHandle): string {
  return names[peer] ?? `Peer ${peer}`;
}

/** How a line came, as the screens say it: the node's `relay` is "forwarded" to the person. */
export function viaText(via: Via): string {
  return via === 'relay' ? 'forwarded' : via;
}

/**
 * The path to a peer now, from the node's status. A session with a current
 * address is direct. A session with no current address goes through the
 * pair's relay holder, if it has one. `relayHolder` alone says nothing about
 * the path: the core reports it whenever the pair has a holder usable for
 * relaying, also while the session is direct.
 * (How each received line came is a separate, inferred marker: `ChatLine.via`.)
 */
export function pathNow(names: AppState['names'], p: PeerStatus | undefined): string {
  if (!p) return 'unknown';
  if (!p.session) return p.handshakePending ? 'no session (handshake running)' : 'no session';
  if (p.currentAddress !== undefined) return 'direct';
  if (p.relayHolder !== undefined) return `forwarding route via ${peerName(names, p.relayHolder)}`;
  return 'session, no current address';
}
