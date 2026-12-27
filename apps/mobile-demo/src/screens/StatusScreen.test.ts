/**
 * Export log: a log that cannot be written or shared is said, not thrown
 * out of the button's handler (R18).
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import { Alert } from 'react-native';

jest.mock('../../modules/mdp-platform', () => ({ shareLog: jest.fn() }));

let status: typeof import('./StatusScreen');
let store: typeof import('../state/store');
let shareLog: jest.Mock<(fileName: string, text: string) => void>;

beforeEach(() => {
  jest.resetModules();
  shareLog = jest.requireMock<{ shareLog: typeof shareLog }>('../../modules/mdp-platform').shareLog;
  store = jest.requireActual<typeof import('../state/store')>('../state/store');
  status = jest.requireActual<typeof import('./StatusScreen')>('./StatusScreen');
});

describe('exportLog', () => {
  it('writes one JSON line per event, with its time, every event in order (C15)', () => {
    store.applyNodeEvent({ type: 'Resumed' }, 0);
    store.applyNodeEvent({ type: 'Paired', peer: 2 }, 1500);
    status.exportLog();
    const [fileName, text] = shareLog.mock.calls[0];
    expect(fileName).toMatch(/^mdp-log-.*[.]jsonl$/);
    expect(text).toBe(
      '{"at":"1970-01-01T00:00:00.000Z","type":"Resumed"}\n{"at":"1970-01-01T00:00:01.500Z","type":"Paired","peer":2}\n',
    );
  });

  it('a log that cannot be exported is said, not thrown (R18)', () => {
    const alert = jest.spyOn(Alert, 'alert').mockImplementation(() => {});
    shareLog.mockImplementation(() => {
      throw new Error('cannot remove the previous export');
    });
    expect(() => status.exportLog()).not.toThrow();
    expect(alert).toHaveBeenCalledWith('Log not exported', 'cannot remove the previous export');
    alert.mockRestore();
  });
});
