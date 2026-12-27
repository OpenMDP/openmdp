/**
 * Holder setup: for each pair, which holder (if any) keeps datagrams for it
 * while this device is away and relays when a direct path fails. Only peers
 * whose pairing flags say they hold can be chosen. The core keeps the choice
 * in memory only (core-api.md, gap R1), so the app saves it and applies it
 * again at each start (`src/mdp/runtime.ts`).
 *
 * The saved choice is the person's; what the node has is what its status
 * reports. Where the two differ (a command that got no answer, `Busy`, may
 * or may not have been carried out), both are shown until they agree.
 *
 * A Use or Clear acts only while the screen is shown (`whileShown`, as on
 * every screen), and only for a choice it offers now (`offeredNow`): a
 * press delivered late does nothing.
 */
import { useMemo, useState } from 'react';

import { getNode } from '../mdp/runtime';
import type { PeerHandle } from '../mdp/types';
import type { ScreenProps } from '../navigation';
import {
  askHolder,
  getState,
  holderConfirmed,
  peerName,
  reportedHolders,
  setHolderChoice,
  setHoldersApplied,
  useAppState,
} from '../state/store';
import { Button, ButtonRow, Line, Screen, Section, whileShown } from '../ui/components';

/** How a change that got no answer is said; the node's status may confirm it later. */
export const NOT_CONFIRMED = 'Holder change not confirmed';

/**
 * Gives the node a holder choice (or none) and saves it as the person's.
 * `false`: the node has no such pair, and nothing is chosen. A call that got
 * no answer (`Busy`) may still be carried out: the choice is saved, said to
 * be not confirmed (`askHolder`, with what to say, kept in the store until a
 * status read confirms it), and not sent again; the node's status shows
 * whether it took it. A node that stopped (`NotRunning`: the command was
 * dropped, and a stopped node keeps no holder) took nothing, so nothing is
 * saved. Any earlier unconfirmed change is replaced: this is the newer
 * decision. Throws with what to show.
 */
export function chooseHolder(pair: PeerHandle, holder: PeerHandle | undefined) {
  askHolder(undefined);
  const holders = holder === undefined ? [] : [holder];
  let node;
  try {
    node = getNode();
  } catch (e) {
    throw new Error(`Not changed: ${message(e)}`);
  }
  let taken: boolean;
  try {
    taken = node.setHolders(pair, holders);
  } catch (e) {
    if (message(e) === 'NotRunning') throw new Error('Not changed: the node is not running');
    const text = `${NOT_CONFIRMED}: ${message(e)}`;
    setHolderChoice(pair, holder);
    askHolder({ pair, holder, text });
    throw new Error(text);
  }
  if (!taken) throw new Error('Not changed: the node has no such pair; nothing chosen');
  setHolderChoice(pair, holder);
  setHoldersApplied(pair, holders);
}

/**
 * Whether Holder setup offers this choice now: the node's last status lists
 * the pair, and, for a holder, lists it as another pair that offers to hold.
 * The core takes any holder number for a pair it has, and a removed number
 * may be a new pair's next: a press for a choice no longer offered (made
 * before the pair or the holder was removed) must not send or save it.
 */
export function offeredNow(pair: PeerHandle, holder: PeerHandle | undefined): boolean {
  const peers = getState().status?.peers ?? [];
  const listed = (peer: PeerHandle) => peers.find((p) => p.peer === peer);
  return listed(pair) !== undefined && (holder === undefined || (holder !== pair && listed(holder)?.willHold === true));
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function HoldersScreen({ navigation }: ScreenProps<'Holders'>) {
  const names = useAppState((s) => s.names);
  const choice = useAppState((s) => s.holderChoice);
  const status = useAppState((s) => s.status);
  /** The holder change by hand still not confirmed by a status read, if any, with what to say (`setStatus` retires it). */
  const unconfirmed = useAppState((s) => s.holderAsked);
  /** Why the last Use or Clear was not done (a definite refusal: it stays while the screen does). */
  const [refused, setRefused] = useState<string>();
  const pairs = useMemo(() => status?.peers ?? [], [status]);
  // The will-hold flag came with the peer's pairing payload; the node reports it.
  const willHold = useMemo(() => pairs.filter((p) => p.willHold).map((p) => p.peer), [pairs]);

  // A press acts only while this screen is shown and only for a choice it
  // offers now: a press delivered after the screen left, or after the pair or
  // the holder was removed, sends and saves nothing.
  const choose = whileShown(navigation)((pair: PeerHandle, holder: PeerHandle | undefined) => {
    if (!offeredNow(pair, holder)) return;
    try {
      chooseHolder(pair, holder);
      setRefused(undefined);
    } catch (e) {
      const text = message(e);
      setRefused(text.startsWith(NOT_CONFIRMED) ? undefined : text);
    }
  });

  // A change that got no answer is said, from the store, until the first
  // status read after it that has exactly what was asked for that pair
  // (`setStatus`, which sees every read, also one followed by a stop before
  // this renders), or the next Use or Clear: its message then goes for good,
  // also if a later status (or none, once the node stopped) differs, or a
  // local edit of the status follows. Leaving the screen does not end it.
  const shown = refused ?? unconfirmed?.text;

  return (
    <Screen title="Holder setup" label="Holder setup screen">
      {willHold.length === 0 && <Line muted>No peer has offered to hold. Pair with a holder first.</Line>}
      {shown && <Line>{shown}</Line>}
      {pairs.map((p) => {
        const pair = p.peer;
        const chosen = choice[pair];
        // The saved choice against the node's report: a choice whose command
        // got no answer, or one not yet applied at start, is not confirmed
        // until the node reports it; Use or Clear sends it again.
        const confirmed = holderConfirmed(chosen, p);
        const candidates = willHold.filter((h) => h !== pair);
        return (
          <Section key={pair} title={peerName(names, pair)}>
            <Line muted>
              Holder: {chosen === undefined ? 'none' : peerName(names, chosen)}
              {!confirmed
                ? ` (not confirmed: the node reports ${reportedHolders(names, p)})`
                : chosen !== undefined
                  ? ` (${p.usableHolders.includes(chosen) ? 'usable now' : 'not usable yet'})`
                  : ''}
            </Line>
            <ButtonRow>
              {candidates.map((h) => (
                <Button
                  key={h}
                  title={`Use ${peerName(names, h)}`}
                  label={`Use ${peerName(names, h)} as holder for ${peerName(names, pair)}`}
                  onPress={() => choose(pair, h)}
                  disabled={chosen === h && confirmed}
                />
              ))}
              <Button
                title="Clear"
                label={`Clear holder for ${peerName(names, pair)}`}
                onPress={() => choose(pair, undefined)}
                disabled={chosen === undefined && confirmed}
              />
            </ButtonRow>
          </Section>
        );
      })}
    </Screen>
  );
}
