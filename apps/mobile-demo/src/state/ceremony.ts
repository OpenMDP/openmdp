/**
 * The pairing ceremony's one owner (spec 01, "Ceremony": "A ceremony starts
 * when an endpoint generates `(e, E)` and ends when its pair record is
 * stored or the user ends it").
 *
 * The node holds at most one ceremony (a new one ends the one before), and
 * so does this module: `held`, the one open now. A screen asks for one
 * (`beginCeremony`) and gets a handle. Everything made for that handle (a
 * typed change, Pair, a scan, a camera question, Stop, Cancel) asks
 * `isOpen` first, or goes through `completeCeremony`, which asks it: it acts
 * only while that very handle is the one held and the node has not stopped
 * for good. So an input made for an earlier ceremony, or for this one after
 * it ended, does nothing, whenever it arrives.
 *
 * A ceremony ends here, once, whatever ends it, and its handle keeps how
 * (`Outcome`, which the screen shows): its record stored (`paired`: the offer
 * stays on screen for the other device, spec 01: each endpoint gives its
 * payload to the other, in either order); a completion that failed; the
 * person ending it (Cancel, or leaving the screen by any route:
 * `endCeremony`); another ceremony asked for while it is held (`REPLACED`,
 * as the node ends it). The screen going without an outcome (an effect run again,
 * or unmounting) only lets it go (`releaseCeremony`). Every end of a held
 * ceremony that did not pair cancels it on the node, once; a handle that is
 * no longer held cancels nothing, so it can never cancel a newer ceremony.
 */
import { useSyncExternalStore } from 'react';

import type { MdpNode } from '../mdp/node';
import { getNode } from '../mdp/runtime';
import type { PairingOffer, PairingResult, PeerHandle } from '../mdp/types';
import { whyNoNewPair } from './settings';
import { getState } from './store';

/** A ceremony: its offer and the node that holds it, or why none started. */
export type Ceremony = { readonly offer?: PairingOffer; readonly node?: MdpNode; readonly error?: string };

/** How a ceremony ended: paired (its record is stored; with `answer` when
 * acting as a v2 PQ responder whose Answer QR must be shown back to the Offer
 * creator), or ended, with what to say. */
export type Outcome = { paired: PeerHandle; answer?: PairingOffer } | { ended: string };

/**
 * A completion that got no answer (`Busy`: none within 5 s). Unlike an offer
 * (`pairing_start`), nothing undoes a completion the node finishes after the
 * app gave up: it may store the pair and announce it (`Paired`) later. So
 * the pairing ends here, but is not said to have failed.
 */
export const OUTCOME_UNKNOWN =
  'Pairing outcome unavailable: the node did not answer; the pair may have been stored. Check Peers before pairing again.';

export const notPaired = (why: string) => `Not paired: ${why}`;

/**
 * A ceremony ended because another was asked for: the node holds one at a
 * time. Said before the new one is tried, which may not start.
 */
export const REPLACED = 'Pairing ended: another pairing was requested.';

/** The ceremony open now, if any: the only one any input may act for. */
let held: Ceremony | undefined;
const outcomes = new WeakMap<Ceremony, Outcome>();
const listeners = new Set<() => void>();

/**
 * Starts a ceremony. If none can start (the node is not running, or busy, or
 * no new pair may be made now: `whyNoNewPair`), says why instead of
 * throwing: a throw while rendering would close the app. No offer is shown
 * then, so the other device cannot pair with one this device would not
 * complete. With an offer comes the node that holds the ceremony, to cancel
 * it there: the node may have stopped for good by then, and `getNode()`
 * would throw.
 */
export function startPairing(): Ceremony {
  try {
    const node = getNode();
    const blocked = whyNoNewPair();
    if (blocked) return { error: blocked };
    return { offer: node.pairingStart(), node };
  } catch (e) {
    return { error: message(e) };
  }
}

/**
 * A screen's ceremony, given the one it had (`prev`, when React runs its
 * effect again): `prev` itself if it has ended for good (paired or ended:
 * its outcome stays on screen) or the node has stopped for good (no other
 * can start; the screen says why it ended); otherwise a new one, which is
 * held from now on. A ceremony still held (another screen's) ends first,
 * here, as the node ends it (`REPLACED`): its view takes it from its
 * outcome, and its code goes, also if the new one does not start.
 */
export function beginCeremony(prev?: Ceremony): Ceremony {
  if (prev && (outcomes.has(prev) || getState().nodeError)) return prev;
  if (held) endCeremony(held, REPLACED);
  const started = startPairing();
  if (started.offer) held = started;
  return started;
}

/** Whether input made for `c` may act: `c` is the ceremony held now, and the node has not stopped for good (read now). */
export function isOpen(c: Ceremony): boolean {
  return held === c && !getState().nodeError;
}

/**
 * Completes `c` with what was read for it (`pair`), if it is open. A pair
 * ends it, paired. A rejected payload leaves it open: its refusal is
 * returned, to say. Any other failure ends it (`refusal`).
 */
export function completeCeremony(c: Ceremony, pair: () => PairingResult, hint?: string): string | undefined {
  if (!isOpen(c)) return undefined;
  try {
    const result = pair();
    held = undefined; // Its record is stored: the node has ended it; nothing to cancel.
    settle(c, { paired: result.peer, answer: result.answer });
  } catch (e) {
    const failed = refusal(e, hint);
    if (!failed.ended) return failed.said;
    endCeremony(c, failed.said);
  }
  return undefined;
}

/** Ends `c`, if it is open, saying why: on the node at once, and for every input made for it. */
export function endCeremony(c: Ceremony, said: string) {
  if (!isOpen(c)) return;
  releaseCeremony(c);
  settle(c, { ended: said });
}

/** Lets `c` go, if it is held (the screen goes, or runs its effect again): cancelled on the node, once. */
export function releaseCeremony(c: Ceremony) {
  if (held !== c) return;
  held = undefined;
  c.node?.pairingCancel(); // Only a started ceremony comes with its node.
}

/** How `c` ended, if it has; the component renders again when it does. */
export function useOutcome(c: Ceremony): Outcome | undefined {
  return useSyncExternalStore(subscribe, () => outcomes.get(c));
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function settle(c: Ceremony, outcome: Outcome) {
  outcomes.set(c, outcome);
  listeners.forEach((listener) => listener());
}

/**
 * What a failed completion means, and what to say. A rejected payload
 * leaves the ceremony open: the person can scan or type again. Any other
 * failure ends it, and this device's code with it: a displayed payload is
 * good for exactly one pairing (spec 01, "Ceremony"). Each is `Not paired`,
 * except a completion that got no answer: its outcome is not known
 * (`OUTCOME_UNKNOWN`). `hint` only explains a rejected payload; the node
 * has already decided.
 */
export function refusal(e: unknown, hint?: string): { said: string; ended: boolean } {
  const reason = message(e);
  if (reason === 'Busy') return { said: OUTCOME_UNKNOWN, ended: true };
  const rejected = reason.startsWith('PayloadRejected');
  return { said: notPaired(hint && rejected ? `${reason} (${hint})` : reason), ended: !rejected };
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
