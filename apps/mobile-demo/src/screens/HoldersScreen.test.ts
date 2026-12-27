/**
 * Holder setup: a choice the node does not take is not recorded (R16); one
 * that gets no answer is saved and said not confirmed (L5); one a stopped
 * node dropped (`NotRunning`) is not saved (W5).
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));

let holders: typeof import('./HoldersScreen');
let store: typeof import('../state/store');
let setHolders: jest.Mock<(pair: number, holders: number[]) => boolean>;

beforeEach(() => {
  jest.resetModules();
  setHolders = jest.fn(() => true);
  jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockReturnValue({ setHolders });
  store = jest.requireActual<typeof import('../state/store')>('../state/store');
  holders = jest.requireActual<typeof import('./HoldersScreen')>('./HoldersScreen');
});

describe('chooseHolder', () => {
  it('records a choice the node took, and a cleared one as none', () => {
    holders.chooseHolder(2, 7);
    expect(setHolders).toHaveBeenLastCalledWith(2, [7]);
    expect(store.getState().holderChoice).toEqual({ 2: 7 });
    holders.chooseHolder(2, undefined);
    expect(setHolders).toHaveBeenLastCalledWith(2, []);
    expect(store.getState().holderChoice).toEqual({ 2: undefined });
  });

  it('a choice the node did not take (no such pair) is refused and not recorded (R16)', () => {
    setHolders.mockReturnValue(false);
    expect(() => holders.chooseHolder(2, 7)).toThrow('Not changed: the node has no such pair; nothing chosen');
    expect(store.getState().holderChoice).toEqual({});
  });

  it('a choice that got no answer (Busy) is saved as the person\'s, said not confirmed, and not sent again (L5)', () => {
    setHolders.mockImplementation(() => {
      throw new Error('Busy');
    });
    expect(() => holders.chooseHolder(2, 7)).toThrow('Holder change not confirmed: Busy');
    expect(store.getState().holderChoice).toEqual({ 2: 7 });
    // For a status read to confirm (P3), with what to say until then (Q2).
    expect(store.getState().holderAsked).toEqual({ pair: 2, holder: 7, text: 'Holder change not confirmed: Busy' });
    expect(() => holders.chooseHolder(2, undefined)).toThrow('Holder change not confirmed: Busy');
    expect(store.getState().holderChoice).toEqual({ 2: undefined });
    expect(store.getState().holderAsked).toEqual({ pair: 2, holder: undefined, text: 'Holder change not confirmed: Busy' });
    expect(setHolders).toHaveBeenCalledTimes(2);
  });

  it('a newer change by hand replaces an unconfirmed one, whatever its outcome: taken, refused, or the node not running (Q2)', () => {
    const runtime = jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime');
    const busyOnce = () =>
      setHolders.mockImplementationOnce(() => {
        throw new Error('Busy');
      });
    busyOnce();
    expect(() => holders.chooseHolder(2, 7)).toThrow('Holder change not confirmed: Busy');
    holders.chooseHolder(3, 7);
    expect(store.getState().holderAsked).toBeUndefined();
    busyOnce();
    expect(() => holders.chooseHolder(2, 7)).toThrow('Holder change not confirmed: Busy');
    setHolders.mockReturnValueOnce(false);
    expect(() => holders.chooseHolder(3, 7)).toThrow('Not changed');
    expect(store.getState().holderAsked).toBeUndefined();
    busyOnce();
    expect(() => holders.chooseHolder(2, 7)).toThrow('Holder change not confirmed: Busy');
    runtime.getNode.mockImplementationOnce(() => {
      throw new Error('the node is not running: NotRunning');
    });
    expect(() => holders.chooseHolder(3, 7)).toThrow('Not changed: the node is not running');
    expect(store.getState().holderAsked).toBeUndefined();
  });

  it('a node not running: nothing chosen', () => {
    jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockImplementation(() => {
      throw new Error('the node is not running: NotRunning');
    });
    expect(() => holders.chooseHolder(2, 7)).toThrow('Not changed: the node is not running: NotRunning');
    expect(store.getState().holderChoice).toEqual({});
  });

  it('the node found, but the command dropped because it stopped (NotRunning): a definite refusal; the saved choice unchanged and nothing left unconfirmed (W5)', () => {
    store.setHolderChoice(2, 5);
    setHolders.mockImplementation(() => {
      throw new Error('NotRunning');
    });
    expect(() => holders.chooseHolder(2, 7)).toThrow(new Error('Not changed: the node is not running'));
    expect(() => holders.chooseHolder(2, undefined)).toThrow(new Error('Not changed: the node is not running'));
    expect(setHolders.mock.calls).toEqual([[2, [7]], [2, []]]);
    expect(store.getState().holderChoice).toEqual({ 2: 5 });
    expect(store.getState().holderAsked).toBeUndefined();
  });

  it('a choice the node took is what the status says for that pair at once', () => {
    store.setStatus({ followsRoute: true, heldForOthers: 0, eventsDropped: 0, peers: [{ peer: 2, holders: [], usableHolders: [] } as never] });
    holders.chooseHolder(2, 7);
    expect(store.getState().status!.peers[0].holders).toEqual([7]);
  });
});
