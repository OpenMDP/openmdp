/**
 * The Status screen mounted: the bound address is the newest one known, so
 * a `NoRoute` after a status read is not hidden by that read (R15); a failed
 * status read is not "Not running"; a press delivered after the person
 * left does nothing (X2, X3: every screen).
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { act } from 'react';
import { createRoot, type Root, type TestInstance } from 'test-renderer';

import { buttonsOf } from '../testing/buttons';
import type { ScreenProps } from '../navigation';
import { applyNodeEvent, getState, setStatus, setWarning } from '../state/store';
import { StatusScreen } from './StatusScreen';

jest.mock('../../modules/mdp-platform', () => ({ shareLog: jest.fn() }));
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

let root: Root;
let navigate: jest.Mock;
/** Whether Status is shown, as React Navigation reports it at a press (`navigation.isFocused()`). */
let focused: boolean;

beforeEach(async () => {
  root = createRoot();
  navigate = jest.fn();
  focused = true;
  const props = { navigation: { navigate, isFocused: () => focused }, route: { key: 'Status', name: 'Status' } } as unknown as ScreenProps<'Status'>;
  await act(async () => root.render(<StatusScreen {...props} />));
});

afterEach(async () => {
  await act(async () => root.unmount());
});

function text(node: TestInstance | string): string {
  return typeof node === 'string' ? node : node.children.map(text).join('');
}

describe('Status screen', () => {
  it('shows the newest bound address, and a failed read is not a stopped node (R15)', async () => {
    await act(async () => setStatus({ bound: '10.0.0.1:5000', followsRoute: true, peers: [], heldForOthers: 0, eventsDropped: 0 }));
    expect(text(root.container)).toContain('Bound: 10.0.0.1:5000');
    await act(async () => applyNodeEvent({ type: 'NoRoute' }));
    await act(async () => setWarning('status', 'Status unavailable: Busy'));
    expect(text(root.container)).toContain('Bound: not bound');
    expect(text(root.container)).not.toContain('Not running');
  });
});

describe('a press delivered after the person left Status (X2, X3: every screen)', () => {
  it('Export, Clear and the QR round trip, saved while shown: nothing is shared or cleared, nothing opens', async () => {
    await act(async () => applyNodeEvent({ type: 'NoRoute' }));
    const buttons = buttonsOf(root.container);
    expect(buttons.map((b) => b.label).sort()).toEqual(['Clear log', 'Export log', 'QR round trip test']);
    const log = getState().log;
    expect(log.length).toBeGreaterThan(0);
    focused = false; // Back: the route removed.
    await act(async () => {
      for (const b of buttons) b.press();
    });
    expect(jest.requireMock<{ shareLog: jest.Mock }>('../../modules/mdp-platform').shareLog).not.toHaveBeenCalled();
    expect(getState().log).toBe(log);
    expect(navigate).not.toHaveBeenCalled();
  });
});
