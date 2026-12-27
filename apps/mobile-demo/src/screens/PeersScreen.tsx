/**
 * Peers: every paired peer, the node's own address, and the way to every
 * other screen. A press acts only while this screen is shown (`whileShown`),
 * and a row only for what it was made for, as it is at the press. A peer's
 * row carries its pair (`PairRef`) and opens that pair's Chat only while it
 * is current: a row made before its pair was removed (from its Chat, on top
 * of this screen) and delivered after the person came back opens nothing,
 * also once a new pair has the same number. An introduction's row opens it
 * only while it is still listed here: one refused, or gone with its
 * introducer, since, opens nothing.
 */
import { useMemo } from 'react';

import type { ScreenProps } from '../navigation';
import { holdingFailedText, offerOf, SETTING_NOT_READ } from '../state/serving';
import { getState, holderConfirmed, type IntroView, isCurrent, pairRef, pathNow, peerName, reportedHolders, useAppState, viaText } from '../state/store';
import { Button, ButtonRow, Line, Row, Screen, Section, whileShown } from '../ui/components';

/**
 * Introductions listed here: the open ones, the ones the node ended (spec
 * 07: an entry that ends with no match is told as failed, also when it ends
 * while the person is on another screen), and the ones whose outcome is
 * unknown.
 */
const LISTED_INTRO = ['offered', 'accepted', 'comparing', 'ended', 'unknown'];

const listed = (intro: IntroView | undefined) => intro !== undefined && LISTED_INTRO.includes(intro.stage);

/** What an introduction's row says. */
export function introRow(intro: IntroView, introducer: string): string {
  if (intro.stage === 'ended') return `Introduction from ${introducer} failed: ${intro.why ?? 'no reason given'}.`;
  if (intro.stage === 'unknown') return `Introduction from ${introducer}: outcome unavailable.`;
  return `${introducer} offers to introduce you to someone.`;
}

export function PeersScreen({ navigation }: ScreenProps<'Peers'>) {
  const boundAddress = useAppState((s) => s.boundAddress);
  const status = useAppState((s) => s.status);
  const nodeError = useAppState((s) => s.nodeError);
  const networkType = useAppState((s) => s.networkType);
  const peers = useAppState((s) => s.peers);
  const intros = useAppState((s) => s.intros);
  const names = useAppState((s) => s.names);
  const refused = useAppState((s) => s.refused);
  const warnings = useAppState((s) => s.warnings);
  const holderChoice = useAppState((s) => s.holderChoice);
  const incarnation = useAppState((s) => s.incarnation);
  const services = useAppState((s) => s.services);
  const servingNotRead = useAppState((s) => s.servingNotRead);
  const shown = whileShown(navigation);

  const peerList = useMemo(() => Object.values(peers).sort((a, b) => a.peer - b.peer), [peers]);
  const offers = useMemo(() => Object.values(intros).filter(listed), [intros]);
  // A saved holder choice the node does not report (Holder setup shows the same).
  const unconfirmed = useMemo(
    () =>
      (status?.peers ?? [])
        .filter((p) => !holderConfirmed(holderChoice[p.peer], p))
        .map((p) => `Holder choice not confirmed for ${peerName(names, p.peer)}: the node reports ${reportedHolders(names, p)}`),
    [status, holderChoice, names],
  );
  const warningText = [...Object.values(warnings), ...unconfirmed].join(' · ');

  return (
    <Screen title="Peers" label="Peers screen">
      <Line muted>
        Bound: {boundAddress ?? 'not bound'} · network: {networkType}
      </Line>
      <Line muted>
        {nodeError
          ? `Node not running: ${nodeError}`
          : status
            ? `Node running · ${status.peers.length} pairs · ${status.followsRoute ? 'follows the route' : 'fixed address'}`
            : 'Node starting'}
      </Line>
      {warningText !== '' && (
        <Line muted label="Warnings">
          {warningText}
        </Line>
      )}
      {servingNotRead && <Line label="Holding setting not read">{SETTING_NOT_READ}</Line>}
      {services?.holdingFailed && <Line label="Holding stopped">{holdingFailedText(services)}</Line>}

      <ButtonRow>
        <Button title="Pair" label="Pair a new peer" onPress={shown(() => navigation.navigate('Pair'))} />
        <Button title="Holders" label="Holder setup" onPress={shown(() => navigation.navigate('Holders'))} />
        <Button title="Status" label="Status and log" onPress={shown(() => navigation.navigate('Status'))} />
        <Button title="Hold for peers" label="Hold messages for my peers" onPress={shown(() => navigation.navigate('Serving'))} />
      </ButtonRow>

      {offers.length > 0 && (
        <Section title="Introductions">
          {offers.map((intro) => (
            <Row
              key={intro.handle}
              label={`Review introduction ${intro.handle}`}
              onPress={whileShown(navigation, () => listed(getState().intros[intro.handle]))(() =>
                navigation.navigate('Introduction', { handle: intro.handle }),
              )}
            >
              <Line>{introRow(intro, peerName(names, intro.peer))}</Line>
            </Row>
          ))}
        </Section>
      )}

      <Section title="Paired peers">
        {refused.length > 0 && (
          <Line muted label="Refused pairs">
            Refused as damaged at start: {refused.map((p) => peerName(names, p)).join(', ')}. Pair again.
          </Line>
        )}
        {peerList.length === 0 && <Line muted>No peers yet. Pair with one first.</Line>}
        {peerList.map((p) => {
          const now = status?.peers.find((s) => s.peer === p.peer);
          const pair = pairRef(p.peer, incarnation);
          const offer = now && offerOf(now);
          return (
            <Row
              key={p.peer}
              label={`Open chat with ${peerName(names, p.peer)}`}
              onPress={whileShown(navigation, () => isCurrent(pair))(() => navigation.navigate('Chat', pair))}
            >
              <Line>{peerName(names, p.peer)}</Line>
              <Line muted>
                path: {pathNow(names, now)}
                {now?.stopped || p.stopped ? ' · stopped: pair again' : ''}
                {now && !now.confirmed ? ' · not yet confirmed' : ''}
              </Line>
              <Line muted>
                last line came: {p.lastPath ? `${viaText(p.lastPath)}${p.lastPath === 'file' ? '' : ' (inferred)'}` : 'none yet'} · last seen: {formatTime(p.lastSeen)}
              </Line>
              {offer && <Line muted>{offer}</Line>}
            </Row>
          );
        })}
      </Section>
    </Screen>
  );
}

function formatTime(at: number | undefined): string {
  return at === undefined ? 'never' : new Date(at).toLocaleTimeString();
}
