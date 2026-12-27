/**
 * The pairing ceremony's owner: starting one without crashing (O6), which
 * failures end it (O7, P4), and its life in one place: one held at a time;
 * input acts only for the one held and open; the person's end, a
 * completion and a stopped node end it once; a handle no longer held
 * cancels nothing, so it cannot cancel a newer ceremony (spec 01,
 * "Ceremony": it ends "when its pair record is stored or the user ends it").
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => ({ readSettings: jest.fn(), writeSettings: jest.fn() }));

let owner: typeof import('./ceremony');
let store: typeof import('./store');
let getNode: jest.Mock<any>;

beforeEach(() => {
  jest.resetModules();
  getNode = jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode;
  store = jest.requireActual<typeof import('./store')>('./store');
  owner = jest.requireActual<typeof import('./ceremony')>('./ceremony');
  store.applyNodeEvent({ type: 'Ready', pairs: [], refused: [] });
});

describe('startPairing (O6)', () => {
  it('before the node has listed its pairs (Ready), starts no ceremony and says why (L1)', () => {
    jest.resetModules();
    getNode = jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode;
    const fresh = jest.requireActual<typeof import('./ceremony')>('./ceremony');
    const settings = jest.requireActual<typeof import('./settings')>('./settings');
    const pairingStart = jest.fn();
    getNode.mockReturnValue({ pairingStart });
    expect(fresh.startPairing()).toEqual({ error: settings.NOT_READY });
    expect(pairingStart).not.toHaveBeenCalled();
  });

  it('returns the offer when the ceremony starts, and the node that holds it (C1: cancelled there)', () => {
    const offer = { payload: new Uint8Array([1]), text: 'abc' };
    const node = { pairingStart: () => offer };
    getNode.mockReturnValue(node);
    const started = owner.startPairing();
    expect(started).toEqual({ offer, node });
    expect(started.node).toBe(node);
  });

  it('returns why, instead of throwing, when the node is not running', () => {
    getNode.mockImplementation(() => {
      throw new Error('the node is not running: Store: in use');
    });
    expect(owner.startPairing()).toEqual({ error: 'the node is not running: Store: in use' });
  });

  it('returns why, instead of throwing, when the node refuses to start a ceremony', () => {
    getNode.mockReturnValue({
      pairingStart: () => {
        throw new Error('Busy');
      },
    });
    expect(owner.startPairing()).toEqual({ error: 'Busy' });
  });
});

describe('refusal (O7)', () => {
  it('a rejected payload leaves the ceremony open, with the hint', () => {
    expect(owner.refusal(new Error('PayloadRejected: bad'), 'it has a space')).toEqual({
      said: 'Not paired: PayloadRejected: bad (it has a space)',
      ended: false,
    });
    expect(owner.refusal(new Error('PayloadRejected: bad'))).toEqual({ said: 'Not paired: PayloadRejected: bad', ended: false });
  });

  it('any other failure ends the ceremony, and the hint is not added', () => {
    for (const reason of ['Pairing: cannot store', 'NoCeremony', 'NotRunning']) {
      expect(owner.refusal(new Error(reason), 'it has a space')).toEqual({ said: `Not paired: ${reason}`, ended: true });
    }
  });

  it('a completion that got no answer (Busy) ends the ceremony here, but is not said to have failed: the node may still store the pair (P4)', () => {
    expect(owner.refusal(new Error('Busy'), 'it has a space')).toEqual({ said: owner.OUTCOME_UNKNOWN, ended: true });
    expect(owner.OUTCOME_UNKNOWN).toBe(
      'Pairing outcome unavailable: the node did not answer; the pair may have been stored. Check Peers before pairing again.',
    );
  });

  it('a thrown value that is not an Error is shown as text', () => {
    expect(owner.refusal('odd')).toEqual({ said: 'Not paired: odd', ended: true });
  });
});

describe('one owner of the ceremony (S1-S3)', () => {
  /** A node whose ceremonies are numbered offers. */
  function nodeWithOffers() {
    let n = 0;
    const node = {
      pairingStart: jest.fn(() => {
        n += 1;
        return { payload: new Uint8Array([n]), text: `offer-${n}` };
      }),
      pairingCancel: jest.fn(),
    };
    getNode.mockReturnValue(node);
    return node;
  }

  it('holds the ceremony it started: open for input; letting it go cancels it on the node once; a handle let go cancels nothing more', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    expect(a.offer?.text).toBe('offer-1');
    expect(owner.isOpen(a)).toBe(true);
    owner.releaseCeremony(a);
    expect(owner.isOpen(a)).toBe(false);
    owner.releaseCeremony(a);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });

  it('an older handle let go after a newer ceremony started cancels nothing: the node keeps the newer one, which stays open (T5: the old completion is not run)', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    const b = owner.beginCeremony(a); // The node ended A when B started.
    expect(b).not.toBe(a);
    expect(owner.isOpen(a)).toBe(false);
    const cancelledBeforeB = node.pairingCancel.mock.calls.length;
    owner.releaseCeremony(a);
    owner.endCeremony(a, 'Pairing cancelled.');
    const stale = jest.fn(() => ({ peer: 7 }));
    expect(owner.completeCeremony(a, stale)).toBeUndefined();
    expect(stale).not.toHaveBeenCalled();
    expect(node.pairingCancel).toHaveBeenCalledTimes(cancelledBeforeB);
    expect(owner.isOpen(b)).toBe(true);
  });

  it('a newer ceremony replaces one still held: the old one ends first, said, cancelled once and before the new one starts; its view gets the outcome (T3)', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    const b = owner.beginCeremony(); // Another screen asks while A is held: no release between them.
    expect(b.offer?.text).toBe('offer-2');
    expect(owner.isOpen(a)).toBe(false);
    expect(owner.isOpen(b)).toBe(true);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    expect(node.pairingCancel.mock.invocationCallOrder[0]).toBeLessThan(node.pairingStart.mock.invocationCallOrder[1]);
    // A keeps its outcome: asked for again (its effect run again), it stays and starts nothing.
    expect(owner.beginCeremony(a)).toBe(a);
    expect(node.pairingStart).toHaveBeenCalledTimes(2);
    owner.releaseCeremony(a);
    owner.endCeremony(a, 'Pairing cancelled.');
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    expect(owner.isOpen(b)).toBe(true);
    const pair = jest.fn(() => ({ peer: 7 }));
    owner.completeCeremony(b, pair);
    expect(pair).toHaveBeenCalledTimes(1);
    expect(owner.isOpen(b)).toBe(false);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });

  it('a replacement that cannot start still ends the one held: no apparently live old handle (T3)', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    node.pairingStart.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    expect(owner.beginCeremony()).toEqual({ error: 'Busy' });
    expect(owner.isOpen(a)).toBe(false);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    expect(owner.beginCeremony(a)).toBe(a); // Ended for good: kept.
  });

  it('the person ends it: cancelled on the node at once and once, closed to input, and its outcome kept with what to say', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    const pair = jest.fn(() => ({ peer: 7 }));
    owner.endCeremony(a, 'Pairing cancelled.');
    owner.endCeremony(a, 'something else');
    owner.releaseCeremony(a);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    expect(owner.isOpen(a)).toBe(false);
    expect(owner.completeCeremony(a, pair)).toBeUndefined();
    expect(pair).not.toHaveBeenCalled();
    // Asked for again (its effect run again): the ended ceremony stays, and none starts.
    expect(owner.beginCeremony(a)).toBe(a);
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
  });

  it('a completion stores the pair: paired, closed to input, nothing to cancel; asked for again, it stays', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    const pair = jest.fn(() => ({ peer: 7 }));
    expect(owner.completeCeremony(a, pair)).toBeUndefined();
    expect(owner.completeCeremony(a, pair)).toBeUndefined();
    owner.endCeremony(a, 'Pairing cancelled.');
    owner.releaseCeremony(a);
    expect(pair).toHaveBeenCalledTimes(1);
    expect(node.pairingCancel).not.toHaveBeenCalled();
    expect(owner.isOpen(a)).toBe(false);
    expect(owner.beginCeremony(a)).toBe(a);
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
  });

  it('a v2 responder completion preserves the answer on the outcome', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    const answer = { payload: new Uint8Array([1, 2, 3]), text: 'answer-1' };
    expect(owner.completeCeremony(a, () => ({ peer: 9, answer }))).toBeUndefined();
    expect(owner.isOpen(a)).toBe(false);
    expect(node.pairingCancel).not.toHaveBeenCalled();
    // Verify the outcome exposed via useOutcome carries both peer and answer.
    const { createRoot } = jest.requireActual<typeof import('test-renderer')>('test-renderer');
    const React = jest.requireActual<typeof import('react')>('react');
    let seen: ReturnType<typeof owner.useOutcome>;
    const Probe = () => {
      seen = owner.useOutcome(a);
      return null;
    };
    const root = createRoot();
    React.act(() => {
      root.render(React.createElement(Probe));
    });
    expect(seen).toEqual({ paired: 9, answer });
    React.act(() => {
      root.unmount();
    });
  });

  it('a rejected payload is returned to say, and the ceremony stays open; any other failure ends it, cancelled once', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    const said = owner.completeCeremony(
      a,
      () => {
        throw new Error('PayloadRejected');
      },
      'hint',
    );
    expect(said).toBe('Not paired: PayloadRejected (hint)');
    expect(owner.isOpen(a)).toBe(true);
    expect(node.pairingCancel).not.toHaveBeenCalled();
    expect(
      owner.completeCeremony(a, () => {
        throw new Error('Pairing: cannot store');
      }),
    ).toBeUndefined();
    expect(owner.isOpen(a)).toBe(false);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    owner.releaseCeremony(a);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    expect(owner.beginCeremony(a)).toBe(a);
  });

  it('a node that stops for good closes it to input at once; asked for again, it stays (no other can start); leaving still cancels it on its node', () => {
    const node = nodeWithOffers();
    const a = owner.beginCeremony();
    store.setNodeError('NotRunning');
    expect(owner.isOpen(a)).toBe(false);
    const pair = jest.fn(() => ({ peer: 7 }));
    expect(owner.completeCeremony(a, pair)).toBeUndefined();
    owner.endCeremony(a, 'Pairing cancelled.'); // Not the person's: the stop ended it.
    expect(pair).not.toHaveBeenCalled();
    expect(owner.beginCeremony(a)).toBe(a);
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
    owner.releaseCeremony(a);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });

  it('a ceremony that could not start is never held: nothing to end or cancel; asked for again, it is tried again', () => {
    const node = nodeWithOffers();
    node.pairingStart.mockImplementationOnce(() => {
      throw new Error('Busy');
    });
    const a = owner.beginCeremony();
    expect(a).toEqual({ error: 'Busy' });
    expect(owner.isOpen(a)).toBe(false);
    owner.endCeremony(a, 'Pairing cancelled.');
    owner.releaseCeremony(a);
    expect(node.pairingCancel).not.toHaveBeenCalled();
    const b = owner.beginCeremony(a);
    expect(b.offer?.text).toBe('offer-1');
    expect(owner.isOpen(b)).toBe(true);
  });
});
