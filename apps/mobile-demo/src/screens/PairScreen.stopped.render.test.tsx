/**
 * The Pair screen mounted, after this device has paired, when the node then
 * stops for good (K9): the screen keeps the offer the other device may still
 * need, and the naming step. In a file of its own: the stop stays in the
 * shared store, and the case of an open ceremony that a stop ends is in
 * PairScreen.render.test.tsx (one screen on one node per case, L10).
 */
import { afterEach, expect, it, jest } from '@jest/globals';
import { act } from 'react';
import { createRoot, type Root, type TestInstance } from 'test-renderer';

import { tapButton } from '../testing/buttons';
import type { ScreenProps } from '../navigation';
import { applyNodeEvent, getState, setNodeError } from '../state/store';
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

it('a screen already paired keeps its code and the naming step when the node stops', async () => {
  const node = {
    pairingStart: jest.fn(() => ({ payload: new Uint8Array([1]), text: 'offer-1' })),
    pairingCancel: jest.fn(),
    pairingCompleteText: jest.fn(() => 4),
  };
  jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockReturnValue(node);
  applyNodeEvent({ type: 'Ready', pairs: [], refused: [] });
  expect(getState().nodeError).toBeUndefined();
  root = createRoot();
  const props = { navigation: { goBack: jest.fn(), addListener: jest.fn(() => () => {}), isFocused: () => true }, route: { key: 'Pair', name: 'Pair' } } as unknown as ScreenProps<'Pair'>;
  await act(async () => root!.render(<PairScreen {...props} />));
  await act(async () => byLabel("Other device's payload text")[0].props.onChangeText('ab'));
  await tapButton(byLabel('Pair with typed text')[0]);
  await act(async () => setNodeError('NotRunning'));
  expect(byLabel('Pairing ended')).toHaveLength(0);
  expect(byLabel('Own pairing text').map(text)).toEqual(['offer-1']);
  expect(byLabel('Save peer name')).toHaveLength(1);
  expect(node.pairingStart).toHaveBeenCalledTimes(1);
});
