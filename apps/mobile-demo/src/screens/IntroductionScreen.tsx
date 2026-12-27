/**
 * Introduction (spec 07): a peer offers to introduce this device to someone.
 *
 * Nothing here happens by itself: the person accepts or refuses the offer,
 * and the person, after comparing the code aloud, presses "match" or
 * "no match". An app that answers for the person removes the check.
 * A refusal sends nothing (spec 07, "Consent and refusal").
 *
 * The screen says only what is known. A match the node took is installed,
 * event or not. An answer the node no longer takes (`false`, or no new pair
 * for a match), an answer that failed (it may or may not have been taken),
 * or a node that stopped, leaves the outcome unknown: the controls go, and
 * nothing is said to be installed or failed that may not be. None of it is
 * retried. A Match that got no answer may still install the pair (the
 * wrapper's `Busy`: no answer within 5 s; the driver still acts on the
 * command): the screen then, and only then, says that the new peer would
 * show in Peers as `Peer <number>`. With no node, no answer is sent: the
 * node is not running. The name typed for it is not kept: the app cannot tell
 * which later installation, if any, is that Match's.
 *
 * An answer acts only for the entry as shown when its button was made: a
 * press delivered again, or late, once the entry changed, does nothing, so
 * it can neither send a second answer nor overwrite what the first one
 * recorded. Every press also acts only while this screen is shown
 * (`whileShown`): one delivered after the person left does nothing.
 *
 * A match makes a new pair: if no new pair may be made now (`whyNoNewPair`),
 * Match sends nothing and says why; the person may tap it again (that press
 * itself is spent), or answer no match.
 *
 * The name typed and that refusal belong to one comparison (`Comparison`):
 * a new code for the introduction starts with neither.
 */
import { useState } from 'react';
import { StyleSheet, Text } from 'react-native';

import type { MdpNode } from '../mdp/node';
import { getNode } from '../mdp/runtime';
import type { ScreenProps } from '../navigation';
import { whyNoNewPair } from '../state/settings';
import { getState, type IntroView, peerName, setIntroInstalled, setIntroStage, setPeerName, useAppState } from '../state/store';
import { Button, ButtonRow, Field, Line, Screen, Section, whileShown } from '../ui/components';

/** Why an answer left the outcome unknown: the node no longer has the entry open. */
const NOT_OPEN = 'the node no longer has this introduction open';

/** Why an answer was not sent: there is no node to send it to (as `setNodeError` says). */
const NOT_RUNNING = 'the node is not running';

/** Added when a Match got no answer (`Busy`): what the person then sees if the node took it. */
const UNNAMED_IF_TAKEN = '; if it was taken, the new peer appears in Peers as Peer <number>, without the name typed here';

/**
 * The five checks of spec 07 ("What the two people see and do"), in its
 * words, said to the person. The third names this device's introducer: the
 * other person checks theirs named the same one.
 */
export function checks(introducer: string): string[] {
  return [
    'The six digits are equal.',
    'Exactly one screen says "say this code" and the other "check the code you hear".',
    `Each code is for the introduction to this other person, from the same introducer, named before you accepted (on this device: ${introducer}).`,
    'You compare over a channel the introducer cannot alter, on which you recognize each other.',
    'An introduction that ends with a code on one side and none on the other, or with two codes that differ, is a failed attempt, not a delay: count it.',
  ];
}

export function IntroductionScreen({ route, navigation }: ScreenProps<'Introduction'>) {
  const { handle } = route.params;
  const intro = useAppState((s) => s.intros[handle]);
  const names = useAppState((s) => s.names);

  if (!intro) {
    return (
      <Screen title="Introduction" label="Introduction screen">
        <Line muted>This introduction is no longer open.</Line>
      </Screen>
    );
  }

  const introducer = peerName(names, intro.peer);
  const shown = whileShown(navigation);
  // Every answer is the person's, for the entry as shown now: once the entry
  // changed, a press made for it (delivered again, or late) does nothing. With
  // no node, nothing is sent. A command that fails may still be carried out by
  // the node: its outcome is unknown, and it is not offered again; only one
  // that got no answer (Busy) adds `ifBusy`.
  const answer: Answer = (f, ifBusy = '') => shown(() => {
    if (getState().intros[handle] !== intro) return;
    let node: MdpNode;
    try {
      node = getNode();
    } catch {
      setIntroStage(handle, 'unknown', NOT_RUNNING);
      return;
    }
    try {
      f(node);
    } catch (e) {
      const why = e instanceof Error ? e.message : String(e);
      setIntroStage(handle, 'unknown', `the answer may not have been taken: ${why}${why === 'Busy' ? ifBusy : ''}`);
    }
  });
  const accept = answer((node) => {
    if (node.acceptIntroduction(handle)) setIntroStage(handle, 'accepted');
    else setIntroStage(handle, 'unknown', NOT_OPEN);
  });
  const refuse = answer((node) => {
    if (node.refuseIntroduction(handle)) setIntroStage(handle, 'refused');
    else setIntroStage(handle, 'unknown', NOT_OPEN);
  });
  const back = <Button title="Back to peers" label="Back to peers" onPress={shown(() => navigation.goBack())} />;

  return (
    <Screen title="Introduction" label="Introduction screen">
      {intro.stage === 'offered' && (
        <Section title="Offer">
          <Line>{introducer} offers to introduce you to someone.</Line>
          <ButtonRow>
            <Button title="Accept" label="Accept introduction" onPress={accept} />
            <Button title="Refuse" label="Refuse introduction" onPress={refuse} />
          </ButtonRow>
        </Section>
      )}

      {intro.stage === 'accepted' && <Line>Accepted. Waiting for the code; keep this screen open.</Line>}

      {intro.stage === 'comparing' && intro.code && (
        <Comparison
          key={JSON.stringify([handle, intro.peer, intro.code, intro.role])}
          intro={intro}
          code={intro.code}
          introducer={introducer}
          answer={answer}
        />
      )}

      {intro.stage === 'installed' && (
        <Section title="Done">
          <Line>Paired with {intro.newPeer !== undefined ? peerName(names, intro.newPeer) : 'the new peer'}.</Line>
          {back}
        </Section>
      )}

      {intro.stage === 'refused' && (
        <Section title="Refused">
          <Line>You refused. Nothing was sent; {introducer} is not told.</Line>
          {back}
        </Section>
      )}

      {(intro.stage === 'noMatch' || intro.stage === 'ended') && (
        <Section title="Failed">
          <Line>
            The introduction failed{intro.stage === 'noMatch' ? ': the codes did not match' : `: ${intro.why ?? 'no reason given'}`}.
            Nothing was installed.
          </Line>
          {back}
        </Section>
      )}

      {intro.stage === 'unknown' && (
        <Section title="Outcome unavailable">
          <Line>Introduction outcome unavailable: {intro.why ?? 'no reason given'}.</Line>
          {back}
        </Section>
      )}
    </Screen>
  );
}

/** Makes a button's handler that gives one answer for the entry as shown now (`IntroductionScreen`). */
type Answer = (f: (node: MdpNode) => void, ifBusy?: string) => () => void;

/**
 * One comparison: its code, role and checks, the name typed for the new
 * peer, and why its Match last sent nothing. The name and the refusal belong
 * to the comparison they were given for: the form is keyed by it (handle,
 * introducer, code, role), so a new code for the same introduction starts
 * with no name and no refusal. An entry renewed for the same comparison (a
 * Match refused by the settings check) keeps both.
 */
function Comparison({ intro, code, introducer, answer }: { intro: IntroView; code: string; introducer: string; answer: Answer }) {
  const { handle } = intro;
  const [newName, setNewName] = useState('');
  /** Why the last Match made no new pair, and sent nothing. */
  const [blocked, setBlocked] = useState<string>();
  const compare = (matched: boolean) =>
    answer((node) => {
      const why = matched ? whyNoNewPair() : undefined;
      setBlocked(why);
      if (why) {
        // Nothing sent: the comparison stays open, as a new entry, so this
        // press is spent; only a new tap, with the name typed then, tries again.
        setIntroStage(handle, 'comparing');
        return;
      }
      const peer = node.compareIntroduction(handle, matched);
      if (!matched) {
        setIntroStage(handle, 'noMatch');
      } else if (peer === undefined) {
        setIntroStage(handle, 'unknown', `${NOT_OPEN}; nothing was installed`);
      } else {
        setIntroInstalled(handle, peer);
        setPeerName(peer, newName.trim());
      }
    }, matched ? UNNAMED_IF_TAKEN : '');

  return (
    <Section title="Compare the code">
      <Text style={styles.code} accessibilityLabel={`Introduction code ${code}`}>
        {code.slice(0, 3)} {code.slice(3)}
      </Text>
      <Text style={styles.role} accessibilityLabel="Introduction role">
        {intro.instruction ?? (intro.role === 'say' ? 'say this code' : 'check the code you hear')}
      </Text>
      <Line>Before you press a button, check all five:</Line>
      {checks(introducer).map((check, i) => (
        <Line key={i}>
          {i + 1}. {check}
        </Line>
      ))}
      <Field
        label="Name for the new peer"
        placeholder="Name for the new peer (needed for match)"
        value={newName}
        onChangeText={setNewName}
      />
      {blocked && <Line label="Match unavailable">Match unavailable: {blocked}.</Line>}
      <ButtonRow>
        <Button title="Match" label="Codes match" onPress={compare(true)} disabled={!newName.trim()} />
        <Button title="No match" label="Codes do not match" onPress={compare(false)} />
      </ButtonRow>
    </Section>
  );
}

const styles = StyleSheet.create({
  code: { fontSize: 40, fontWeight: '700', letterSpacing: 4, textAlign: 'center' },
  role: { fontSize: 18, fontWeight: '600', textAlign: 'center' },
});
