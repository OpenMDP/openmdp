/**
 * Pair: show this device's payload, read the other device's, name the peer.
 *
 * Spec 01 needs an authentic channel: the payload must come from the other
 * device's own live screen. So this screen has no share button, no copy
 * button (this device's text is not selectable; the field for the other
 * device's text offers no copy, cut or paste menu) and never sends a
 * payload over a network (architecture.md, "Pairing by QR code"). The QR code is one
 * byte-mode segment of the raw payload bytes; the scanner hands back the
 * raw bytes of the code it reads, never decoded text (spec 01, "Encodings").
 * The text form is for typing by hand.
 *
 * The ceremony's life is not this screen's: `state/ceremony.ts` owns it.
 * The screen asks for one on entry (and again if React runs its effect
 * again before it ended: Strict Mode, Fast Refresh), lets it go when it
 * goes, and ends it, at once, when the person ends it: Cancel, or leaving
 * by any route (the header's back arrow, Android Back), which React
 * Navigation announces before the screen goes (`beforeRemove`). What acts on
 * the ceremony asks the owner first: a completion (Pair, a scan) goes
 * through it, and the camera is asked for, and Cancel acts, only while it is
 * open (`isOpen`). Input made for another ceremony, or for this one once it
 * ended, does nothing.
 *
 * Everything shown for one ceremony (the input, the scanner, a refusal) is
 * one component, keyed by its offer: a new offer gets new ones, empty, with
 * the scanner off (spec 01, "The channel": the payload the other device
 * offered "for this ceremony"), and what was made for the old ones goes
 * nowhere. Once the ceremony has ended that component shows only its
 * outcome, which only the owner sets: a late edit, camera error or Stop
 * changes nothing shown, and a scanner callback acts only for the scanner
 * on now (`useScanner`). Once this device has paired, its own code
 * stays on screen next to the naming step: the other device may not have
 * read it yet (spec 01, "Ceremony": each endpoint gives its payload to the
 * other, in either order). Once the ceremony ended otherwise (a failure,
 * Cancel, a node stopped for good), the code goes: it is good for that one
 * ceremony only.
 *
 * Every press acts only while this screen is shown (`whileShown`): one
 * delivered after the person left does nothing. This is what stops a Save
 * name delivered late, after the ceremony it named a peer for has ended: the
 * ceremony owner cannot, since naming comes after the pairing completed.
 */
import { useEffect, useRef, useState } from 'react';
import { Platform, StyleSheet } from 'react-native';

import { QrScanner } from '../../modules/mdp-platform';
import { getNode } from '../mdp/runtime';
import type { PairingOffer, PairingResult } from '../mdp/types';
import type { ScreenProps } from '../navigation';
import {
  beginCeremony,
  type Ceremony,
  completeCeremony,
  endCeremony,
  isOpen,
  notPaired,
  releaseCeremony,
  useOutcome,
} from '../state/ceremony';
import { setPeerName, useAppState } from '../state/store';
import { Button, ButtonRow, Field, Line, Screen, Section, whileShown } from '../ui/components';
import { QrCode } from '../ui/QrCode';
import { useScanner } from '../ui/scanner';

/** Added to a refusal of typed text that has whitespace in it. */
const WHITESPACE_HINT = 'it has a space or line break in it; spec 01 takes the text only exactly as shown';

/** When the scanner cannot run: the camera did not start, or asking for it failed. */
export const CAMERA_UNAVAILABLE = "Camera unavailable; type the other device's text instead.";

/** The person ended the ceremony: Cancel, or leaving the screen. */
export const CANCELLED = 'Pairing cancelled.';

/** Why the camera did not give a scanner: said until the camera gives one, or other input replaces it. */
const NO_CAMERA_PERMISSION = notPaired('the camera permission was not given; type the text instead');
const NO_CAMERA = notPaired(CAMERA_UNAVAILABLE);

export function PairScreen({ navigation }: ScreenProps<'Pair'>) {
  const [ceremony, setCeremony] = useState<Ceremony>();
  /** This visit's ceremony, for the effect when React runs it again, and for leaving. */
  const visit = useRef<Ceremony>(undefined);

  // One ceremony per visit, asked for on entry and let go on leaving, in
  // one effect, so the offer shown is always the one the owner holds for
  // this screen. Run again, the effect keeps a ceremony that ended (its
  // outcome stays on screen) and replaces one still open.
  useEffect(() => {
    const c = beginCeremony(visit.current);
    visit.current = c;
    setCeremony(c);
    return () => releaseCeremony(c);
  }, []);

  // Leaving by any route ends the ceremony before the screen goes: the
  // person ends it (spec 01, "Ceremony"), and nothing still on its way acts.
  useEffect(
    () =>
      navigation.addListener('beforeRemove', () => {
        if (visit.current) endCeremony(visit.current, CANCELLED);
      }),
    [navigation],
  );

  if (!ceremony) {
    return (
      <Screen title="Pair a device" label="Pair screen">
        <Line muted>Starting pairing…</Line>
      </Screen>
    );
  }

  if (!ceremony.offer) {
    return (
      <Screen title="Pair a device" label="Pair screen">
        <Line label="Pairing refused">Cannot pair now: {ceremony.error}</Line>
      </Screen>
    );
  }

  // A view of its own per offer: what was typed, scanned or refused for one is not for another.
  return <Pairing key={ceremony.offer.text} ceremony={ceremony} offer={ceremony.offer} navigation={navigation} />;
}

/** One ceremony on screen: open (code, scanner, field), paired (code, naming step), or ended (why). */
function Pairing({
  ceremony,
  offer,
  navigation,
}: {
  ceremony: Ceremony;
  offer: PairingOffer;
  navigation: ScreenProps<'Pair'>['navigation'];
}) {
  const outcome = useOutcome(ceremony);
  // A node that stops for good ends a ceremony it has not completed.
  const nodeError = useAppState((s) => s.nodeError);
  const [typed, setTyped] = useState('');
  /** The scanner (`scanner.on`: the one shown now, a new token each time it is turned on, or `undefined`: off). */
  const scanner = useScanner();
  const scanning = scanner.on;
  /** Why the last attempt did not pair while the ceremony stays open (a rejected payload, the camera), as shown. */
  const [refused, setRefused] = useState<string>();
  const [name, setName] = useState('');
  const shown = whileShown(navigation);

  /** Completes this ceremony with what was read, if it is still open; a rejected payload is said. */
  const complete = (pair: () => PairingResult, hint?: string) => {
    const said = completeCeremony(ceremony, pair, hint);
    if (said) setRefused(said);
  };

  /** Asks for the camera; the answer acts only while this ceremony is open and the request not dropped. */
  const startScanning = () =>
    scanner.start(
      () => isOpen(ceremony),
      () => setRefused(NO_CAMERA_PERMISSION),
      () => setRefused(NO_CAMERA),
      // A scanner now: an earlier camera refusal no longer holds (a rejected payload's reason stays).
      () => setRefused((said) => (said === NO_CAMERA_PERMISSION || said === NO_CAMERA ? undefined : said)),
    );

  const ownCode = (
    <Section title="This device's code">
      <QrCode bytes={offer.payload} size={260} label="Own pairing QR code" />
      <Line muted>As text, for typing by hand on the other device:</Line>
      <Line label="Own pairing text">{offer.text}</Line>
    </Section>
  );

  // Paired here. For v2 PQ pairing when this phone scanned the peer's Offer,
  // `outcome.answer` MUST be displayed back to the other phone so it can
  // finish pairing.
  if (outcome && 'paired' in outcome) {
    const shownOffer = outcome.answer ?? offer;
    const isAnswer = outcome.answer !== undefined;
    const displaySection = (
      <Section title={isAnswer ? 'Answer code for the other device' : "This device's code"}>
        <QrCode bytes={shownOffer.payload} size={260} label={isAnswer ? 'Pairing answer QR code' : 'Own pairing QR code'} />
        <Line muted>As text, for typing by hand on the other device:</Line>
        <Line label={isAnswer ? 'Pairing answer text' : 'Own pairing text'}>{shownOffer.text}</Line>
      </Section>
    );
    return (
      <Screen title="Paired" label="Pair screen">
        <Line>
          {isAnswer
            ? 'Show this Answer code to the other phone to finish pairing.'
            : 'Paired. Let the other device read this offer before leaving.'}
        </Line>
        {displaySection}
        <Line>Give this peer a name; only this device sees it.</Line>
        <Field label="Name for the paired peer" placeholder="Name" value={name} onChangeText={setName} />
        <Button
          title={isAnswer ? 'Done & save name' : 'Save name'}
          label="Save peer name"
          disabled={!name.trim()}
          onPress={shown(() => {
            setPeerName(outcome.paired, name.trim());
            navigation.goBack();
          })}
        />
      </Screen>
    );
  }

  // Ended without a pair (a failure, Cancel, leaving), or by a node that
  // stopped for good: nothing here can complete it any more, and its code is
  // gone with it, so only the reason and the way out stay.
  if (outcome || nodeError) {
    return (
      <Screen title="Pair a device" label="Pair screen">
        <Line label="Pairing ended">This pairing has ended, and this code with it. Go back and start a new one.</Line>
        <Line label="Pairing refused">{outcome ? outcome.ended : notPaired(`the node is not running: ${nodeError}`)}</Line>
        <Button title="Cancel" label="Cancel pairing" onPress={shown(() => navigation.goBack())} />
      </Screen>
    );
  }

  return (
    <Screen title="Pair a device" label="Pair screen">
      <Line>{"Scan only from the other device's own screen, never from a photo, a chat or a shared screen."}</Line>

      {ownCode}

      <Section title="The other device's code">
        {scanning ? (
          <>
            <QrScanner
              style={styles.scanner}
              accessibilityLabel="QR scanner"
              onScan={(bytes) => {
                if (scanner.owns(scanning)) complete(() => getNode().pairingCompleteBytes(bytes));
              }}
              onCameraError={() => {
                if (!scanner.owns(scanning)) return;
                scanner.off();
                setRefused(NO_CAMERA);
              }}
            />
            <Button
              title="Stop scanning"
              label="Stop scanning"
              onPress={shown(() => {
                if (scanner.owns(scanning)) scanner.off();
              })}
            />
          </>
        ) : (
          <Button title="Scan a code" label="Scan the other device's code" onPress={shown(() => void startScanning())} />
        )}
        <Field
          label="Other device's payload text"
          placeholder="Or type the other device's text"
          value={typed}
          onChangeText={(text) => {
            setTyped(text);
            setRefused(undefined);
          }}
          // Input hygiene, not trimming: ask the keyboard to add nothing
          // (no capitals, corrections, suggestions, autofill, or the space
          // a picked suggestion brings). On Android, "visible-password"
          // is the input type keyboards honour for "no suggestions" (and
          // treat as a password field). Spec 01, "The channel": no copy,
          // cut or paste menu, so the app offers no way to copy a payload
          // out to another app or paste one in from it. The text stays
          // visible (no secureTextEntry): the person must check it
          // against the other screen, character by character.
          contextMenuHidden
          autoCapitalize="none"
          autoCorrect={false}
          spellCheck={false}
          autoComplete="off"
          importantForAutofill="no"
          textContentType="none"
          keyboardType={Platform.OS === 'android' ? 'visible-password' : 'default'}
        />
        {refused && <Line label="Pairing refused">{refused}</Line>}
        <ButtonRow>
          <Button
            title="Pair"
            label="Pair with typed text"
            // Spec 01, "Encodings": the text goes to the node exactly as
            // typed (D6). A space or line break anywhere in it, even at
            // either end, is the receiver's to reject, and the wrapper
            // does; the refusal shows above and the pairing stays open.
            onPress={shown(() =>
              complete(() => getNode().pairingCompleteText(typed), /\s/.test(typed) ? WHITESPACE_HINT : undefined),
            )}
            disabled={typed.length === 0}
          />
          <Button
            title="Cancel"
            label="Cancel pairing"
            onPress={shown(() => {
              // The person ends this ceremony at once, then goes: nothing still
              // on its way can complete it. A Cancel made for another
              // ceremony, or pressed again, does nothing.
              if (!isOpen(ceremony)) return;
              endCeremony(ceremony, CANCELLED);
              navigation.goBack();
            })}
          />
        </ButtonRow>
      </Section>
    </Screen>
  );
}

const styles = StyleSheet.create({
  scanner: { height: 280, borderRadius: 6, overflow: 'hidden' },
});
