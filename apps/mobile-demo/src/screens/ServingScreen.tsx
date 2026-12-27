/**
 * Hold for peers: this device as a holder for its peers (spec 05). One
 * setting turns relay and hold on together; the rest are its limits, what
 * the node last reported, and what a person needs to know to decide. The
 * complete account is in the app's README, "This device as a holder".
 *
 * The setting is the app's: saved in its settings file and given to the node
 * at every start (`src/mdp/runtime.ts`). A change here goes to the running
 * node with `setServices`, which erases at once what the new setting does
 * not allow to be held. So a change that may erase messages asks first.
 */
import { useState } from 'react';
import { Alert } from 'react-native';

import { getNode } from '../mdp/runtime';
import type { ScreenProps } from '../navigation';
import {
  counted,
  formatBytes,
  formatCount,
  holdingFailedText,
  type Limits,
  limitsText,
  parseLimits,
  policyOf,
  servingConfirmed,
  type ServingSettings,
  SETTING_NOT_READ,
} from '../state/serving';
import { saveServing } from '../state/settings';
import { getState, servingOf, setNodeError, setServiceStatus, setServing, setWarning, useAppState } from '../state/store';
import { Button, ButtonRow, Field, Line, Screen, Section, whileShown } from '../ui/components';

/**
 * Saves a changed setting, then gives it to the node: the save decides what
 * the next start does, whatever becomes of the call. A change that cannot be
 * saved is not made, and this throws with what to show. Only turning off, with
 * no other edit, goes to the node all the same, with a warning.
 *
 * A call with no answer (`Busy`) may still be carried out: what the node
 * reported before no longer counts, and the setting shows as not confirmed
 * until the node reports it. `NotRunning` is final: the node has stopped.
 */
export function changeServing(next: ServingSettings) {
  const before = servingOf(getState());
  const stop = JSON.stringify(next) === JSON.stringify({ ...before, on: false });
  // Off, and the node has said so: only the app has to know of a change (of a limit).
  const send = next.on || !servingConfirmed(next, getState().services);
  // Nothing is changed or asked of the node, on an install that never set this: it stays so.
  if (stop && !send && !getState().serving && !getState().servingNotRead) return;
  try {
    saveServing(next);
  } catch (e) {
    if (!stop || !(before.on || send)) {
      throw new Error(`Not changed now: the save is not confirmed (${message(e)}). The next start uses whatever is saved then.`);
    }
    setWarning('servingSave', `Turning off was asked for, but the save is not confirmed (${message(e)}). The next start may be on again.`);
    setServing(next); // Tries the save once more (`keepSettingsSaved`), which ends the warning if it succeeds.
  }
  if (!send) return;
  try {
    setServiceStatus(getNode().setServices(policyOf(next)));
  } catch (e) {
    setServiceStatus(undefined);
    if (!notRunning(e)) {
      console.warn(`mdp: holding setting not confirmed: ${message(e)}`);
      return;
    }
    if (!getState().nodeError) setNodeError(message(e));
    if (!getState().warnings.servingSave) throw new Error('Saved for the next start. The node is not running.');
  }
}

function notRunning(e: unknown): boolean {
  return message(e) === 'NotRunning' || message(e).startsWith('the node is not running');
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const typedOf = (s: Limits) => ({
  maxHeld: String(s.maxHeld),
  relayMbPerHour: String(s.relayMbPerHour),
  relayMbPerHourPerPeer: String(s.relayMbPerHourPerPeer),
});

export function ServingScreen({ navigation }: ScreenProps<'Serving'>) {
  const serving = useAppState(servingOf);
  const status = useAppState((s) => s.services);
  const notRead = useAppState((s) => s.servingNotRead);
  const notSaved = useAppState((s) => s.warnings.servingSave);
  const mayBeLost = useAppState((s) => s.heldMayBeLost);
  /** Why the numbers shown are old, if they are. */
  const stale = useAppState((s) => s.warnings.status ?? s.warnings.serving);
  const nodeError = useAppState((s) => s.nodeError);
  const [typed, setTyped] = useState(() => typedOf(serving));
  /** Why the last change was not made, or not made now. */
  const [outcome, setOutcome] = useState<string>();
  const shown = whileShown(navigation);
  const confirmed = servingConfirmed(serving, status);
  const limitsTyped = (Object.keys(typed) as (keyof Limits)[]).some((key) => Number(typed[key]) !== serving[key]);

  const apply = shown((next: ServingSettings) => {
    try {
      changeServing(next);
      setOutcome(undefined);
    } catch (e) {
      setOutcome(message(e));
    }
  });

  /**
   * Makes the change. It asks first if the node holds messages, or may, and
   * the change turns that off or lowers its limit: about the change, not a
   * number, since a message may come at any moment until the node makes it.
   */
  const change = shown((wanted: Partial<ServingSettings>) => {
    const before = servingOf(getState());
    const next = { ...before, ...wanted };
    const now = getState().services?.policy;
    if (now && !(now.hold && (!next.on || next.maxHeld < now.maxHeldItems))) {
      apply(next);
      return;
    }
    Alert.alert(
      next.on ? `Hold at most ${counted(next.maxHeld, 'message')}, and erase any over that?` : 'Turn off and erase any held messages?',
      `${next.on ? 'The newest are erased. ' : ''}Erased messages cannot be delivered from here, and those who left them are not told.`,
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: next.on ? 'Erase' : 'Turn off and erase',
          style: 'destructive',
          // The answer is to this question only: not once the setting has changed since.
          onPress: () => servingOf(getState()) === before && apply(next),
        },
      ],
    );
  });

  const saveLimits = shown(() => {
    let limits: Limits;
    try {
      limits = parseLimits(typed);
    } catch (e) {
      setOutcome(`Not changed: ${message(e)}`);
      return;
    }
    change(limits);
  });

  const field = (key: keyof Limits, label: string) => (
    <>
      <Line>{label}</Line>
      <Field label={label} value={typed[key]} onChangeText={(text) => setTyped((t) => ({ ...t, [key]: text }))} keyboardType="number-pad" />
    </>
  );

  return (
    <Screen title="Hold for peers" label="Hold for peers screen">
      <Line label="Holding setting">
        Hold messages for my peers: {serving.on ? 'on' : 'off'}
        {confirmed ? '' : ' (not confirmed by the node)'}
      </Line>
      <Line muted>
        On, this device passes messages between two of your peers that cannot reach each other, and keeps messages for one that is away.
      </Line>
      {notSaved && <Line label="Holding setting save not confirmed">{notSaved}</Line>}
      {notRead && <Line label="Holding setting not read">{SETTING_NOT_READ}</Line>}
      {status?.holdingFailed && <Line label="Holding stopped">{holdingFailedText(status)}</Line>}
      {mayBeLost && (
        <Line label="Held messages may be lost">
          The node reported a sleep it could not time. Any messages it was holding then may have been lost.
        </Line>
      )}
      {outcome && <Line label="Holding change outcome">{outcome}</Line>}
      {nodeError && <Line label="Holding not running">The node is not running: nothing is taken, delivered or forwarded now.</Line>}
      <ButtonRow>
        {serving.on ? (
          <Button title="Turn off" label="Turn off holding" onPress={() => change({ on: false })} />
        ) : (
          <Button title="Turn on" label="Turn on holding" onPress={() => change({ on: true })} />
        )}
        {!nodeError && !confirmed && <Button title="Send again" label="Send the holding setting again" onPress={() => change({})} />}
      </ButtonRow>

      <Section title="After a restart">
        <Line label="Keep setting">
          Keep held messages after a restart: {serving.keepAcrossRestart ? 'on' : 'off'}
          {serving.on && !confirmed ? ' (not confirmed by the node)' : ''}
        </Line>
        <Line muted>
          On, they are also stored on this device, encrypted. Off, a restart of the app loses them, and those who left them are not told.
        </Line>
        <ButtonRow>
          {serving.keepAcrossRestart ? (
            <Button title="Do not keep" label="Do not keep held messages after a restart" onPress={() => change({ keepAcrossRestart: false })} />
          ) : (
            <Button title="Keep" label="Keep held messages after a restart" onPress={() => change({ keepAcrossRestart: true })} />
          )}
        </ButtonRow>
      </Section>

      <Section title="Limits">
        {status?.policy.hold ? (
          <Line label="Limits">Last reported limits: {limitsText(status.policy)}.</Line>
        ) : (
          <Line label="Limits">Limits asked for: {limitsText(policyOf(serving))}.</Line>
        )}
        {field('maxHeld', 'Most messages held')}
        <Line muted>
          A line of chat is one message; some messages carry no line. One peer can leave at most 64 different
          ones under one pair tag (another then replaces its oldest there) and 256 in all. Others over a limit are dropped, and nobody is told.
        </Line>
        {field('relayMbPerHour', 'Forward for all peers, MB an hour')}
        {field('relayMbPerHourPerPeer', 'Forward for each peer, MB an hour')}
        <Line muted>
          What is over the limit is dropped, and nobody is told. This device uses more than twice as much data as it forwards, and more for
          held messages, which these limits do not count.
        </Line>
        {limitsTyped && <Line label="Limits differ">These differ from the limits asked for. Press Save limits.</Line>}
        <ButtonRow>
          <Button title="Save limits" label="Save holding limits" onPress={saveLimits} />
        </ButtonRow>
      </Section>

      <Section title="Last reported use">
        {!status ? (
          <Line muted>No current report from the node.</Line>
        ) : !serving.on && confirmed && !status.holdingFailed ? (
          <Line muted>Nothing is held or forwarded while this is off.</Line>
        ) : (
          <>
            {stale && <Line label="Use not up to date">Not up to date. {stale}</Line>}
            <Line label="Held">
              {status.holdingFailed
                ? 'Held in storage: unknown'
                : `Held: ${counted(status.heldItems, 'message')}, ${formatBytes(status.heldBytes)}`}
            </Line>
            <Line label="Peers registered">Peers registered: {formatCount(status.registeredPeers)}</Line>
            <Line label="Forwarded">
              Forwarded since the app started: {counted(status.relayedPackets, 'packet')}, {formatBytes(status.relayedBytes)}
            </Line>
            <Line label="Dropped by the limit">Dropped by the forwarding limit: {counted(status.relayRefused, 'packet')}</Line>
          </>
        )}
      </Section>

      <Section title="Who can use this device">
        <Line muted>
          Two peers that are paired with each other can use it when both are paired with this device and choose it as their holder. A peer
          must pair again first if this was off when that pairing began.
        </Line>
        <Line muted>
          It works only while this app runs and the device is awake, and only over a direct path to each peer, which mobile data often
          lacks. It uses battery and data.
        </Line>
        <Line muted>
          A line sent while the sender&apos;s device still counts the other peer as connected is not held, even if that peer has gone. A held message
          is erased after 7 days at most, often sooner. Time while this app is stopped does not count, but each restart counts as an hour or more.
        </Line>
        <Line muted>Peers are not told when you turn this off. What they leave here is then lost.</Line>
      </Section>

      <Section title="What a holder learns and can do">
        <Line muted>
          A holder cannot read messages. It learns which of its peers seem to be paired with each other, when each is there and at what
          address, and the number, sizes and times of their messages. It can tell each of the two the other&apos;s address.
        </Line>
        <Line muted>
          It can lose, delay or refuse messages, and nobody is told. It can give a false address, or pass a connection that looks direct
          through itself.
        </Line>
        <Line muted>
          This is true of this device for your peers, and of a peer that holds for you. The app&apos;s README has the complete account, under
          &quot;What a holder learns and can do&quot;.
        </Line>
      </Section>
    </Screen>
  );
}
