/**
 * The Pair screen mounted, with an open ceremony, when the node stops for
 * good and the screen's effect then runs again (Fast Refresh; here an
 * `Activity` hidden and shown): the pairing stays ended, with its reason and
 * Cancel, and no ceremony is asked for again (N4); a camera answer that
 * comes after the stop turns nothing on (P2). In a file of its own: the
 * stop stays in the shared store (one screen on one node per case, L10).
 */
import { afterEach, expect, it, jest } from '@jest/globals';
import { act, Activity } from 'react';
import { createRoot, type Root, type TestInstance } from 'test-renderer';

import { tapButton } from '../testing/buttons';
import type { ScreenProps } from '../navigation';
import { applyNodeEvent, setNodeError } from '../state/store';
import { PairScreen } from './PairScreen';

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => ({ QrScanner: () => null, readSettings: jest.fn(), writeSettings: jest.fn() }));
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

let root: Root | undefined;

afterEach(async () => {
  if (root) await act(async () => root!.unmount());
  root = undefined;
});

const byLabel = (label: string): TestInstance[] =>
  root!.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true });

function text(node: TestInstance | string): string {
  return typeof node === 'string' ? node : node.children.map(text).join('');
}

it('an open pairing ended by a node that stopped stays ended when the effect runs again, and a camera answered after the stop turns nothing on: its reason and Cancel, no new ceremony (N4, P2)', async () => {
  const rn = jest.requireActual<typeof import('react-native')>('react-native');
  jest.replaceProperty(rn.Platform, 'OS', 'android');
  let answer!: (value: string) => void;
  jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise((resolve) => (answer = resolve)) as never);
  const node = {
    pairingStart: jest.fn(() => ({ payload: new Uint8Array([1]), text: 'offer-1' })),
    pairingCancel: jest.fn(),
  };
  const getNode = jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode;
  getNode.mockReturnValue(node);
  applyNodeEvent({ type: 'Ready', pairs: [], refused: [] });
  const props = { navigation: { goBack: jest.fn(), addListener: jest.fn(() => () => {}), isFocused: () => true }, route: { key: 'Pair', name: 'Pair' } } as unknown as ScreenProps<'Pair'>;
  const view = (mode: 'visible' | 'hidden') => (
    <Activity mode={mode}>
      <PairScreen {...props} />
    </Activity>
  );
  root = createRoot();
  await act(async () => root!.render(view('visible')));
  expect(byLabel('Own pairing text').map(text)).toEqual(['offer-1']);
  await tapButton(byLabel("Scan the other device's code")[0]); // The camera is asked for; no answer yet.
  // The node stops for good: from now on it cannot be reached.
  getNode.mockImplementation(() => {
    throw new Error('the node is not running: NotRunning');
  });
  await act(async () => setNodeError('NotRunning'));
  const ended = () => {
    expect(byLabel('Pairing ended')).toHaveLength(1);
    expect(byLabel('Pairing refused').map(text)).toEqual(['Not paired: the node is not running: NotRunning']);
    expect(byLabel('Cancel pairing')).toHaveLength(1);
  };
  ended();
  await act(async () => answer('granted'));
  ended();
  expect(byLabel('QR scanner')).toHaveLength(0);
  await act(async () => root!.render(view('hidden')));
  await act(async () => root!.render(view('visible')));
  ended();
  expect(text(root.container)).not.toContain('Cannot pair now');
  expect(node.pairingStart).toHaveBeenCalledTimes(1);
  expect(getNode).toHaveBeenCalledTimes(1); // No new ceremony was asked for.
});
