/**
 * Status and log: what `mdp-demo`'s `/status` shows, per peer, and every node
 * event with its time. The log holds no secret; it does hold the text of lines.
 *
 * "Export log" writes the event log, and nothing else, as a JSON-lines file
 * and opens the share sheet with it. A pairing payload is never an event, so
 * it can never leave this way.
 *
 * A press acts only while this screen is shown (`whileShown`).
 */
import { Alert } from 'react-native';

import { shareLog } from '../../modules/mdp-platform';
import type { ScreenProps } from '../navigation';
import { clearLog, getState, peerName, useAppState } from '../state/store';
import { Button, ButtonRow, Line, Screen, Section, whileShown } from '../ui/components';

/**
 * One JSON object per line: the time, then the event as the node reported
 * it. A file that cannot be written or shared is said, not thrown.
 */
export function exportLog() {
  try {
    const lines = getState().log.map(({ at, event }) => JSON.stringify({ at: new Date(at).toISOString(), ...event }));
    shareLog(`mdp-log-${new Date().toISOString().replace(/[:.]/g, '-')}.jsonl`, lines.map((line) => `${line}\n`).join(''));
  } catch (e) {
    Alert.alert('Log not exported', e instanceof Error ? e.message : String(e));
  }
}

export function StatusScreen({ navigation }: ScreenProps<'Status'>) {
  const log = useAppState((s) => s.log);
  const names = useAppState((s) => s.names);
  const status = useAppState((s) => s.status);
  const nodeError = useAppState((s) => s.nodeError);
  const boundAddress = useAppState((s) => s.boundAddress);
  const shown = whileShown(navigation);

  return (
    <Screen title="Status and log" label="Status screen">
      <Section title="Node">
        <Line>Bound: {boundAddress ?? 'not bound'}</Line>
        {nodeError && <Line>Not running: {nodeError}</Line>}
        {status && (
          <Line muted>
            follows the route: {status.followsRoute ? 'yes' : 'no'} · held for others: {status.heldForOthers} · events
            dropped: {status.eventsDropped}
          </Line>
        )}
      </Section>

      {status?.peers.map((p) => (
        <Section key={p.peer} title={`${peerName(names, p.peer)} (peer ${p.peer})`}>
          <Line muted>
            session: {p.session ? 'yes' : 'no'} · reachable: {p.believedReachable ? 'yes' : 'no'} · stopped:{' '}
            {p.stopped ? 'yes' : 'no'} · waiting: {p.waiting}
          </Line>
          <Line muted>
            confirmed: {p.confirmed ? 'yes' : 'no'} · forwards: {p.willRelay ? 'yes' : 'no'} · holds: {p.willHold ? 'yes' : 'no'} ·
            handshakes {p.handshakes} · sessions {p.sessions} · sent {p.sent} · delivered {p.delivered} · validated{' '}
            {p.validated}
          </Line>
          <Line muted>current: {p.currentAddress ?? 'none'}</Line>
          {p.candidates.map((c) => (
            <Line key={c.address} muted>
              candidate {c.address} rx {c.rx} tx {c.tx} probes {c.coldProbes}+{c.rendezvousProbes}
            </Line>
          ))}
          <Line muted>
            holders: {p.holders.length ? p.holders.map((h) => peerName(names, h)).join(', ') : 'none'}
            {p.usableHolders.length ? ` · usable: ${p.usableHolders.map((h) => peerName(names, h)).join(', ')}` : ''}
            {p.relayHolder !== undefined ? ` · forwarding holder: ${peerName(names, p.relayHolder)}` : ''}
          </Line>
        </Section>
      ))}

      {__DEV__ && (
        <Button title="QR round trip (debug)" label="QR round trip test" onPress={shown(() => navigation.navigate('QrTest'))} />
      )}

      <Section title={`Event log (${log.length})`}>
        <ButtonRow>
          <Button title="Export" label="Export log" onPress={shown(exportLog)} disabled={log.length === 0} />
          <Button title="Clear" label="Clear log" onPress={shown(clearLog)} disabled={log.length === 0} />
        </ButtonRow>
        {log.map((entry, i) => (
          <Line key={i} muted>
            {clock(entry.at)} {JSON.stringify(entry.event)}
          </Line>
        ))}
      </Section>
    </Screen>
  );
}

/** Local time of day with milliseconds, as 19:42:26.573. (The exported file has ISO times, UTC.) */
function clock(at: number): string {
  const d = new Date(at);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, '0')}`;
}
