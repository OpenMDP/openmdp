/**
 * The state store: every rule the screens rely on, one test each.
 * The store is a module singleton, so each test loads a fresh copy.
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';

import type { NodeEvent, NodeStatus, PeerStatus } from '../mdp/types';

let store: typeof import('./store');

beforeEach(() => {
  jest.resetModules();
  store = jest.requireActual<typeof import('./store')>('./store');
});

const state = () => store.getState();
const apply = (event: NodeEvent, at = 1000) => store.applyNodeEvent(event, at);

function peerStatus(change: Partial<PeerStatus>): PeerStatus {
  return {
    peer: 3,
    version: 2,
    confirmed: true,
    willRelay: false,
    willHold: false,
    session: false,
    handshakePending: false,
    believedReachable: false,
    stopped: false,
    holders: [],
    usableHolders: [],
    sealedNext: 0,
    sealedAcknowledged: 0,
    sent: 0,
    delivered: 0,
    handshakes: 0,
    sessions: 0,
    validated: 0,
    waiting: 0,
    candidates: [],
    ...change,
  };
}

function nodeStatus(peers: PeerStatus[]): NodeStatus {
  return { followsRoute: true, peers, heldForOthers: 0, eventsDropped: 0 };
}

describe('pathNow (D1)', () => {
  it('says unknown without a status for the peer', () => {
    expect(store.pathNow({}, undefined)).toBe('unknown');
  });

  it('says no session when the pair has none', () => {
    expect(store.pathNow({}, peerStatus({ session: false }))).toBe('no session');
  });

  it('says a handshake is running when the pair has no session yet', () => {
    expect(store.pathNow({}, peerStatus({ session: false, handshakePending: true }))).toBe(
      'no session (handshake running)',
    );
  });

  it('calls a session with a current address direct', () => {
    expect(store.pathNow({}, peerStatus({ session: true, currentAddress: '10.0.0.2:4000' }))).toBe('direct');
  });

  it('calls a session with a current address direct even when the pair has a relay holder', () => {
    const p = peerStatus({ session: true, currentAddress: '10.0.0.2:4000', relayHolder: 7 });
    expect(store.pathNow({ 7: 'Hub' }, p)).toBe('direct');
  });

  it('does not let the relay holder alone decide: no session is no session', () => {
    expect(store.pathNow({}, peerStatus({ session: false, relayHolder: 7 }))).toBe('no session');
  });

  it('names the relay holder for a session with no current address', () => {
    const p = peerStatus({ peer: 3, session: true, relayHolder: 7 });
    expect(store.pathNow({ 3: 'Phone', 7: 'Hub' }, p)).toBe('forwarding route via Hub');
    expect(store.pathNow({}, p)).toBe('forwarding route via Peer 7');
  });

  it('says so for a session with neither an address nor a relay holder', () => {
    expect(store.pathNow({}, peerStatus({ session: true }))).toBe('session, no current address');
  });
});

describe('peerName', () => {
  it('shows the name the person gave', () => {
    expect(store.peerName({ 4: 'Laptop' }, 4)).toBe('Laptop');
  });

  it('falls back to Peer <n> for an unnamed peer', () => {
    expect(store.peerName({ 4: 'Laptop' }, 5)).toBe('Peer 5');
  });
});

describe('node events', () => {
  it('Bound and Rebound set the bound address; NoRoute clears it', () => {
    apply({ type: 'Bound', addr: '10.0.0.1:5000', keptPort: true });
    expect(state().boundAddress).toBe('10.0.0.1:5000');
    apply({ type: 'Rebound', addr: '10.0.0.9:5000' });
    expect(state().boundAddress).toBe('10.0.0.9:5000');
    apply({ type: 'NoRoute' });
    expect(state().boundAddress).toBeUndefined();
  });

  it('Ready lists the loaded pairs, not the refused ones, and keeps the refused ones apart', () => {
    apply({ type: 'Ready', pairs: [1, 2], refused: [5] });
    expect(Object.keys(state().peers).map(Number).sort()).toEqual([1, 2]);
    expect(state().refused).toEqual([5]);
  });

  it('Ready that drops no name or holder choice keeps the very same records (nothing changed, nothing to save)', () => {
    store.setPeerName(1, 'One');
    store.setHolderChoice(1, 2);
    const { names, holderChoice } = state();
    apply({ type: 'Ready', pairs: [1, 2], refused: [] });
    expect(state().names).toBe(names);
    expect(state().holderChoice).toBe(holderChoice);
  });

  it('Paired puts the new pair on Peers', () => {
    apply({ type: 'Paired', peer: 4 });
    expect(state().peers[4]).toEqual({ peer: 4, session: false, stopped: false });
  });

  it('Session, Validated, SessionEnded and Stopped update the peer; a Session for a peer never seen leaves last seen never (spec 06, "A file": no recency) (AB2)', () => {
    apply({ type: 'Session', peer: 2 }, 50);
    expect(state().peers[2]).toMatchObject({ session: true });
    expect(state().peers[2].lastSeen).toBeUndefined();
    apply({ type: 'Validated', peer: 2, addr: '10.0.0.2:4000' }, 60);
    expect(state().peers[2]).toMatchObject({ currentAddress: '10.0.0.2:4000', lastSeen: 60 });
    apply({ type: 'SessionEnded', peer: 2 });
    expect(state().peers[2].session).toBe(false);
    apply({ type: 'Stopped', peer: 2 });
    expect(state().peers[2].stopped).toBe(true);
  });

  it('Delivered adds a received line with the marker the node gave, and updates the peer; a line from a file does not make the peer seen (spec 06, "A file": no recency) (Z6)', () => {
    apply({ type: 'Delivered', peer: 2, text: 'on the network', viaInferred: 'direct' }, 40);
    expect(state().peers[2]).toMatchObject({ lastPath: 'direct', lastSeen: 40 });
    apply({ type: 'Stopped', peer: 2 });
    apply({ type: 'Delivered', peer: 2, text: 'from a file', viaInferred: 'file' }, 70);
    const line = state().chats[2][1];
    expect(line).toMatchObject({ text: 'from a file', state: 'received', via: 'file', at: 70 });
    expect(state().peers[2]).toMatchObject({ lastPath: 'file', lastSeen: 40, stopped: false });
    expect(state().log.at(-1)?.at).toBe(70);
    apply({ type: 'Delivered', peer: 2, text: 'held', viaInferred: 'held' }, 90);
    expect(state().chats[2][2]).toMatchObject({ via: 'held', at: 90 });
    expect(state().peers[2]).toMatchObject({ lastPath: 'held', lastSeen: 40 }); // Only a holder was there (spec 05, B14).
    apply({ type: 'Delivered', peer: 2, text: 'forwarded', viaInferred: 'relay' }, 95);
    expect(state().peers[2]).toMatchObject({ lastPath: 'relay', lastSeen: 40 }); // The same (C5).
  });

  it('a session made current by a file does not make the peer seen: Session carries no source (spec 06, "A file": no recency) (AA1)', () => {
    apply({ type: 'Ready', pairs: [6], refused: [] }, 30);
    apply({ type: 'Validated', peer: 6, addr: '10.0.0.6:4000' }, 40);
    expect(state().peers[6].lastSeen).toBe(40);
    // A message 2 read from a file completes the pending initiation: Session, then FileRead.
    apply({ type: 'Session', peer: 6 }, 70);
    apply({ type: 'FileRead', opened: true }, 70);
    expect(state().peers[6].session).toBe(true);
    expect(state().peers[6].lastSeen).toBe(40);
  });

  it('a session made current for a listed pair never seen (a message 2 read from a file) leaves last seen never (spec 06, "A file": no recency) (AC2)', () => {
    apply({ type: 'Ready', pairs: [8], refused: [] }, 30);
    apply({ type: 'Session', peer: 8 }, 70);
    expect(state().peers[8].session).toBe(true);
    expect(state().peers[8].lastSeen).toBeUndefined();
  });

  it('a line from a file does not make a peer never seen on the network seen: last seen stays never (spec 06, "A file") (AA4)', () => {
    apply({ type: 'Ready', pairs: [7], refused: [] }, 30);
    apply({ type: 'Delivered', peer: 7, text: 'only by file', viaInferred: 'file' }, 70);
    expect(state().peers[7].lastSeen).toBeUndefined();
    expect(state().peers[7].lastPath).toBe('file');
    expect(state().chats[7][0].at).toBe(70);
  });

  it('shows received lines in arrival order', () => {
    apply({ type: 'Delivered', peer: 2, text: 'one', viaInferred: 'direct' });
    apply({ type: 'Delivered', peer: 2, text: 'two', viaInferred: 'relay' });
    apply({ type: 'Delivered', peer: 2, text: 'three', viaInferred: 'direct' });
    expect(state().chats[2].map((l) => l.text)).toEqual(['one', 'two', 'three']);
  });

  it('gives two lines received in the same millisecond different keys (O9)', () => {
    apply({ type: 'Delivered', peer: 2, text: 'a', viaInferred: 'held' }, 5);
    apply({ type: 'Delivered', peer: 2, text: 'b', viaInferred: 'held' }, 5);
    const [a, b] = state().chats[2];
    expect(a.key).not.toBe(b.key);
  });

  it('keeps received-line keys unique once the log is full (O9)', () => {
    for (let i = 0; i < 1001; i++) apply({ type: 'Resumed' }, i);
    apply({ type: 'Delivered', peer: 2, text: 'a', viaInferred: 'held' }, 9);
    apply({ type: 'Delivered', peer: 2, text: 'b', viaInferred: 'held' }, 9);
    apply({ type: 'Delivered', peer: 3, text: 'c', viaInferred: 'held' }, 9);
    const keys = [...state().chats[2], ...state().chats[3]].map((l) => l.key);
    expect(new Set(keys).size).toBe(3);
  });

  it('IntroOffered waits for the person: stage offered, never accepted (spec 07)', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: '18446744073709551615' });
    expect(state().intros['18446744073709551615']).toEqual({ handle: '18446744073709551615', peer: 2, stage: 'offered' });
  });

  it('IntroCode shows the code for comparison; nothing is installed before Match (spec 07)', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    store.setIntroStage('h', 'accepted');
    apply({ type: 'IntroCode', peer: 2, handle: 'h', code: '123456', role: 'say', instruction: 'say this code' });
    expect(state().intros.h).toEqual({
      handle: 'h',
      peer: 2,
      stage: 'comparing',
      code: '123456',
      role: 'say',
      instruction: 'say this code',
    });
  });

  it('IntroEnded shows the introduction as ended, with why, never again as an offer', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    apply({ type: 'IntroEnded', peer: 2, handle: 'h', why: 'timed out' });
    expect(state().intros.h).toMatchObject({ stage: 'ended', why: 'timed out', peer: 2 });
  });

  it('IntroInstalled names the new peer, not the introducer, and puts it on Peers', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    apply({ type: 'IntroInstalled', handle: 'h', peer: 9 });
    expect(state().intros.h).toMatchObject({ stage: 'installed', newPeer: 9, peer: 2 });
    expect(state().peers[9]).toEqual({ peer: 9, session: false, stopped: false });
  });

  it('IntroInstalled for an unknown introduction still puts the new peer on Peers', () => {
    apply({ type: 'IntroInstalled', handle: 'x', peer: 9 });
    expect(state().intros).toEqual({});
    expect(state().peers[9]).toBeDefined();
  });

  it('an event type this app does not know changes nothing but the log (O8)', () => {
    apply({ type: 'Paired', peer: 4 });
    const before = state();
    apply({ type: 'SomethingNew', peer: 4 } as unknown as NodeEvent);
    const after = state();
    expect({ ...after, log: before.log }).toEqual(before);
    expect(after.log).toHaveLength(2);
    expect(after.peers).toBe(before.peers);
  });

  it('log-only events change nothing but the log: every one of them', () => {
    apply({ type: 'Paired', peer: 4 });
    store.addOutgoingLine(4, 1, 'line');
    const before = state();
    const logOnly: NodeEvent[] = [
      { type: 'HandshakeStarted', peer: 4 },
      { type: 'Holder', peer: 4, holders: [1] },
      { type: 'FileWritten', peer: 4, len: 139 },
      { type: 'FileRefused', peer: 4, reason: 'NothingOwed' },
      { type: 'FileRead', opened: true },
      { type: 'Resumed' },
      { type: 'Error', what: 'x' },
    ];
    for (const event of logOnly) apply(event);
    expect({ ...state(), log: before.log }).toEqual(before);
    expect(state().log).toHaveLength(1 + logOnly.length);
  });

  it('IntroCode changes no peer and no chat: nothing is installed before Match (spec 07)', () => {
    apply({ type: 'Paired', peer: 2 });
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    const { peers, chats } = state();
    apply({ type: 'IntroCode', peer: 2, handle: 'h', code: '001027', role: 'check', instruction: 'check the code you hear' });
    expect(state().peers).toBe(peers);
    expect(state().chats).toBe(chats);
    expect(state().intros.h.code).toBe('001027');
  });
});

describe('lost events and a stopped node (R9)', () => {
  beforeEach(() => {
    store.addOutgoingLine(2, 1, 'waits');
    store.addOutgoingLine(2, 2, 'sent');
    store.addOutgoingLine(3, 3, 'waits too');
    store.addOutgoingLine(3, 4, 'dropped');
    store.addFileLine(2, 'by file');
    apply({ type: 'Delivered', peer: 2, text: 'in', viaInferred: 'direct' });
    apply({ type: 'Sent', peer: 2, id: 2 });
    apply({ type: 'NotSent', peer: 3, id: 3, reason: 'NoAddress', waits: true });
    apply({ type: 'NotSent', peer: 3, id: 4, reason: 'TooLong', waits: false });
  });

  const states = (peer: number) => state().chats[peer].map((l) => l.state);

  it('EventsDropped makes every waiting line unknown, in every chat, and no other line', () => {
    apply({ type: 'EventsDropped', count: 3 });
    expect(states(2)).toEqual(['unknown', 'sent', 'file', 'received']);
    expect(states(3)).toEqual(['unknown', 'notSent']);
    expect(state().chats[3][0].reason).toBeUndefined();
  });

  it('a later outcome for an unknown line still applies', () => {
    apply({ type: 'EventsDropped', count: 1 });
    apply({ type: 'Sent', peer: 2, id: 1 });
    apply({ type: 'NotSent', peer: 3, id: 3, reason: 'NoAddress', waits: true });
    expect(states(2)[0]).toBe('sent');
    expect(states(3)[0]).toBe('waiting');
  });

  it('a node that stopped for good leaves no line waiting', () => {
    store.setNodeError('NotRunning');
    expect(states(2)).toEqual(['unknown', 'sent', 'file', 'received']);
    expect(states(3)).toEqual(['unknown', 'notSent']);
  });

  it('a stale nonfinal outcome cannot make a line wait again after the node stopped; a final one still applies (C2)', () => {
    store.addOutgoingLine(4, 9, 'queued');
    apply({ type: 'NotSent', peer: 4, id: 9, reason: 'NoAddress', waits: true });
    expect(state().chats[4][0].state).toBe('waiting');
    store.setNodeError('NotRunning');
    expect(state().chats[4][0].state).toBe('unknown');
    apply({ type: 'NotSent', peer: 4, id: 9, reason: 'NoAddress', waits: true });
    expect(state().chats[4][0].state).toBe('unknown');
    apply({ type: 'Sent', peer: 4, id: 9 });
    expect(state().chats[4][0].state).toBe('sent');
  });

  it('a final NotSent still applies after the node stopped (C2)', () => {
    store.setNodeError('NotRunning');
    apply({ type: 'NotSent', peer: 2, id: 1, reason: 'Stopped', waits: false });
    expect(state().chats[2][0]).toMatchObject({ state: 'notSent', reason: 'Stopped' });
  });
});

describe('a node that stopped for good (C1)', () => {
  it('says it is not bound and has no path; names, chats and outcomes stay', () => {
    apply({ type: 'Bound', addr: '10.0.0.1:5000', keptPort: true });
    store.setStatus({ ...nodeStatus([peerStatus({ peer: 2, session: true, currentAddress: '10.0.0.2:5000' })]), bound: '10.0.0.1:5000' });
    store.setPeerName(2, 'Laptop');
    store.addOutgoingLine(2, 1, 'done');
    apply({ type: 'Sent', peer: 2, id: 1 });
    store.setNodeError('NotRunning');
    expect(state().boundAddress).toBeUndefined();
    expect(state().status).toBeUndefined();
    expect(store.pathNow(state().names, state().status?.peers.find((p) => p.peer === 2))).toBe('unknown');
    expect(state().names).toEqual({ 2: 'Laptop' });
    expect(state().chats[2][0].state).toBe('sent');
    expect(state().peers[2]).toBeDefined();
  });

  it('a queued Bound or Rebound does not make it bound again', () => {
    store.setNodeError('NotRunning');
    apply({ type: 'Rebound', addr: '10.0.0.7:5000' });
    apply({ type: 'Bound', addr: '10.0.0.7:5000', keptPort: true });
    expect(state().boundAddress).toBeUndefined();
    expect(state().log).toHaveLength(2);
  });
});

describe('status reads (R10, R15)', () => {
  it('a pair whose Paired event was lost shows once the status has it', () => {
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    expect(state().peers[5]).toEqual({ peer: 5, session: false, stopped: false });
  });

  it('keeps what events said about current peers, and their chats', () => {
    apply({ type: 'Delivered', peer: 5, text: 'hi', viaInferred: 'direct' }, 40);
    const chat = state().chats[5];
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    expect(state().peers[5]).toMatchObject({ lastPath: 'direct', lastSeen: 40 });
    expect(state().chats[5]).toBe(chat);
  });

  it('a queued event for a removed pair does not bring back its row or chat; it is logged (C3)', () => {
    apply({ type: 'Ready', pairs: [5, 6], refused: [] });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 }), peerStatus({ peer: 6 })]));
    store.removePeer(5, true);
    apply({ type: 'Delivered', peer: 5, text: 'late', viaInferred: 'direct' });
    apply({ type: 'Session', peer: 5 });
    apply({ type: 'IntroEnded', peer: 5, handle: 'h', why: 'time_limit' });
    expect(state().peers[5]).toBeUndefined();
    expect(state().chats[5]).toBeUndefined();
    expect(state().intros).toEqual({});
    expect(state().log.map((l) => l.event.type).slice(-3)).toEqual(['Delivered', 'Session', 'IntroEnded']);
  });

  it("removal, a late delivery, reuse of the handle, a status read: the new pair's row has none of the old lines (C3)", () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    apply({ type: 'Delivered', peer: 5, text: 'old', viaInferred: 'direct' }, 10);
    store.removePeer(5, true);
    apply({ type: 'Delivered', peer: 5, text: 'old, late', viaInferred: 'held' }, 20);
    apply({ type: 'Paired', peer: 5 });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    expect(state().peers[5]).toEqual({ peer: 5, session: false, stopped: false });
    expect(state().chats[5]).toBeUndefined();
    apply({ type: 'Delivered', peer: 5, text: 'new', viaInferred: 'direct' }, 30);
    expect(state().chats[5].map((l) => l.text)).toEqual(['new']);
  });

  it('a status read alone restores a removed handle as a row, but its old queued lines stay unshown until Paired (C3)', () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    store.removePeer(5, true);
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    expect(state().peers[5]).toEqual({ peer: 5, session: false, stopped: false });
    apply({ type: 'Delivered', peer: 5, text: 'old, late', viaInferred: 'direct' });
    expect(state().chats[5]).toBeUndefined();
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'new', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['new']);
  });

  it('a handle reused by an introduction starts again too (C3)', () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    apply({ type: 'Delivered', peer: 5, text: 'old', viaInferred: 'direct' });
    store.removePeer(5, true);
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    apply({ type: 'IntroInstalled', handle: 'h', peer: 5 });
    expect(state().peers[5]).toEqual({ peer: 5, session: false, stopped: false });
    expect(state().intros.h).toMatchObject({ stage: 'installed', newPeer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'new', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['new']);
  });

  it('an announcement still owed to a removed pair is only logged: poll, removal, its own late Paired and line, then a new pair with that handle (K2)', () => {
    apply({ type: 'Ready', pairs: [], refused: [] });
    // Pair 5 installed; its Paired is still queued when a status read shows it, and the person removes it.
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.removePeer(5, true);
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'old', viaInferred: 'direct' });
    expect(state().peers[5]).toBeUndefined();
    expect(state().chats[5]).toBeUndefined();
    expect(state().log.map((l) => l.event.type).slice(-2)).toEqual(['Paired', 'Delivered']);
    // A new pair gets handle 5: its own Paired, then its line.
    apply({ type: 'Paired', peer: 5 });
    expect(state().peers[5]).toEqual({ peer: 5, session: false, stopped: false });
    expect(state().chats[5]).toBeUndefined();
    apply({ type: 'Delivered', peer: 5, text: 'new', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['new']);
  });

  it("the same for an introduction: the removed pair's late IntroInstalled marks its introduction, nothing more (K2)", () => {
    apply({ type: 'Ready', pairs: [2], refused: [] });
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    store.setStatus(nodeStatus([peerStatus({ peer: 2 }), peerStatus({ peer: 5 })]));
    store.removePeer(5, true);
    apply({ type: 'IntroInstalled', handle: 'h', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'old', viaInferred: 'direct' });
    expect(state().intros.h).toMatchObject({ stage: 'installed', newPeer: 5 });
    expect(state().peers[5]).toBeUndefined();
    expect(state().chats[5]).toBeUndefined();
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'new', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['new']);
  });

  it("a new pair whose announcement was lost: a delivery before an outcome of its own line stays unshown, one after shows; the old pair's outcome ends nothing (K2, L4)", () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    store.addOutgoingLine(5, 3, 'to the old pair');
    store.removePeer(5, true);
    apply({ type: 'Sent', peer: 5, id: 3 });
    expect(state().chats[5]).toBeUndefined();
    expect(state().removed).toEqual({ 5: 0 }); // No line of a current chat has id 3.
    // A new pair takes handle 5; its Paired is lost.
    apply({ type: 'EventsDropped', count: 1 });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.addOutgoingLine(5, 11, 'hi');
    store.addOutgoingLine(5, 12, 'there');
    apply({ type: 'Delivered', peer: 5, text: 'whose?', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['hi', 'there']);
    // The outcome of a line sent after the removal: every event of the old pair came before it.
    apply({ type: 'Sent', peer: 5, id: 11 });
    expect(state().removed).toEqual({});
    apply({ type: 'NotSent', peer: 5, id: 12, reason: 'NoSession', waits: true });
    apply({ type: 'Delivered', peer: 5, text: 'reply', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => [l.text, l.state, l.reason])).toEqual([
      ['hi', 'sent', undefined],
      ['there', 'waiting', 'NoSession'],
      ['reply', 'received', undefined],
    ]);
  });

  it("an old pair's Paired lost, the replacement's Paired taken as the one owed: a NotSent for the replacement's own line ends the tombstone; its reply shows (L4)", () => {
    apply({ type: 'Ready', pairs: [], refused: [] });
    // Old pair 5: its Paired is lost; a status read shows it; the person removes it (one announcement owed).
    apply({ type: 'EventsDropped', count: 1 });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.removePeer(5, true);
    // A replacement takes 5: its genuine Paired pays the supposed debt.
    apply({ type: 'Paired', peer: 5 });
    expect(state().removed).toEqual({ 5: 0 });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.addOutgoingLine(5, 20, 'hello');
    apply({ type: 'Delivered', peer: 5, text: 'before', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['hello']);
    apply({ type: 'NotSent', peer: 5, id: 20, reason: 'TooLong', waits: false });
    apply({ type: 'Delivered', peer: 5, text: 'reply', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => [l.text, l.state])).toEqual([
      ['hello', 'notSent'],
      ['reply', 'received'],
    ]);
    expect(state().announced).toEqual([5]);
  });

  it("a nonfinal outcome of a line sent since, queued after the node stopped, still ends the tombstone: the line stays unknown, and the next delivery shows (M7)", () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    store.removePeer(5, true);
    // A new pair takes 5; its Paired is lost. A line is sent to it.
    apply({ type: 'EventsDropped', count: 1 });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.addOutgoingLine(5, 30, 'hi');
    // The node stops before the dispatcher reaches the line's NotSent (waits) and a genuine reply.
    store.setNodeError('NotRunning');
    apply({ type: 'NotSent', peer: 5, id: 30, reason: 'NoSession', waits: true });
    expect(state().removed).toEqual({});
    apply({ type: 'Delivered', peer: 5, text: 'reply', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => [l.text, l.state])).toEqual([
      ['hi', 'unknown'],
      ['reply', 'received'],
    ]);
  });

  it('after the node stopped, a nonfinal outcome with no line of a current chat ends no tombstone (M7)', () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    store.addOutgoingLine(5, 31, 'to the old pair');
    store.removePeer(5, true);
    store.setNodeError('NotRunning');
    apply({ type: 'NotSent', peer: 5, id: 31, reason: 'NoSession', waits: true });
    expect(state().removed).toEqual({ 5: 0 });
    apply({ type: 'Delivered', peer: 5, text: 'old', viaInferred: 'direct' });
    expect(state().chats[5]).toBeUndefined();
  });

  it('after the node stopped, a nonfinal outcome for a handle never removed announces nothing (M7)', () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    store.addOutgoingLine(5, 32, 'hi');
    store.setNodeError('NotRunning');
    const before = state();
    apply({ type: 'NotSent', peer: 5, id: 32, reason: 'NoSession', waits: true });
    expect(state().announced).toBe(before.announced);
    expect(state().peers).toBe(before.peers);
  });

  it('an outcome for a handle never removed ends nothing and announces nothing', () => {
    apply({ type: 'Ready', pairs: [5, 6], refused: [] });
    store.removePeer(6, true);
    store.addOutgoingLine(5, 1, 'hi');
    const announced = state().announced;
    apply({ type: 'Sent', peer: 5, id: 1 });
    expect(state().removed).toEqual({ 6: 0 });
    expect(state().announced).toBe(announced);
  });

  it('a handle removed, taken by a new pair, and removed again before that pair is announced: its announcement is owed too (K2)', () => {
    apply({ type: 'Ready', pairs: [5], refused: [] });
    store.removePeer(5, true);
    // A new pair takes 5; a status read shows it before its Paired, and the person removes it too.
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.removePeer(5, true);
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'second pair', viaInferred: 'direct' });
    expect(state().peers[5]).toBeUndefined();
    expect(state().chats[5]).toBeUndefined();
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'third pair', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['third pair']);
  });

  it('two removals of a handle whose announcements are both still queued: both are owed (K2)', () => {
    apply({ type: 'Ready', pairs: [], refused: [] });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.removePeer(5, true);
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    store.removePeer(5, true);
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'second pair', viaInferred: 'direct' });
    expect(state().chats[5]).toBeUndefined();
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 5, text: 'third pair', viaInferred: 'direct' });
    expect(state().chats[5].map((l) => l.text)).toEqual(['third pair']);
  });

  it("a new pair's announcement ends only its own handle's tombstone (K2)", () => {
    apply({ type: 'Ready', pairs: [5, 6], refused: [] });
    store.removePeer(5, true);
    store.removePeer(6, true);
    apply({ type: 'Paired', peer: 5 });
    apply({ type: 'Delivered', peer: 6, text: 'old, late', viaInferred: 'direct' });
    expect(state().peers[6]).toBeUndefined();
    expect(state().chats[6]).toBeUndefined();
  });

  it('Paired for a handle never removed keeps what is known of it', () => {
    apply({ type: 'Delivered', peer: 5, text: 'kept', viaInferred: 'direct' }, 40);
    apply({ type: 'Paired', peer: 5 });
    expect(state().peers[5]).toMatchObject({ lastPath: 'direct', lastSeen: 40 });
    expect(state().chats[5]).toHaveLength(1);
  });

  it('the bound address is the newest of events and status reads', () => {
    apply({ type: 'Bound', addr: '10.0.0.1:5000', keptPort: true });
    store.setStatus({ ...nodeStatus([]), bound: '10.0.0.1:5000' });
    apply({ type: 'NoRoute' });
    expect(state().boundAddress).toBeUndefined();
    apply({ type: 'Rebound', addr: '10.0.0.7:5000' });
    store.setStatus({ ...nodeStatus([]), bound: '10.0.0.8:5000' });
    expect(state().boundAddress).toBe('10.0.0.8:5000');
    store.setStatus(nodeStatus([]));
    expect(state().boundAddress).toBeUndefined();
  });
});

describe('line outcomes', () => {
  it('Sent marks only the line with that id sent', () => {
    store.addOutgoingLine(2, 10, 'first');
    store.addOutgoingLine(2, 11, 'second');
    apply({ type: 'Sent', peer: 2, id: 11 });
    expect(state().chats[2].map((l) => l.state)).toEqual(['waiting', 'sent']);
  });

  it('NotSent for a line that waits keeps it waiting, with the reason', () => {
    store.addOutgoingLine(2, 10, 'first');
    apply({ type: 'NotSent', peer: 2, id: 10, reason: 'NoAddress', waits: true });
    expect(state().chats[2][0]).toMatchObject({ state: 'waiting', reason: 'NoAddress' });
  });

  it('NotSent for a dropped line marks it not sent, with the reason', () => {
    store.addOutgoingLine(2, 10, 'first');
    store.addOutgoingLine(2, 12, 'other');
    apply({ type: 'NotSent', peer: 2, id: 10, reason: 'TooLong', waits: false });
    expect(state().chats[2][0]).toMatchObject({ state: 'notSent', reason: 'TooLong' });
    expect(state().chats[2][1].state).toBe('waiting');
    expect(state().chats[2][1].reason).toBeUndefined();
  });

  it('an outcome for a chat that does not exist changes nothing', () => {
    store.addOutgoingLine(2, 10, 'first');
    const chats = state().chats;
    apply({ type: 'Sent', peer: 3, id: 10 });
    expect(state().chats).toBe(chats);
  });

  it('an outcome applies only in its own chat, also when two chats have a line with that id', () => {
    store.addOutgoingLine(2, 1, 'to two');
    store.addOutgoingLine(3, 1, 'to three');
    apply({ type: 'Sent', peer: 2, id: 1 });
    expect(state().chats[2][0].state).toBe('sent');
    expect(state().chats[3][0].state).toBe('waiting');
  });

  it('a waiting line takes its final outcome later', () => {
    store.addOutgoingLine(2, 10, 'first');
    apply({ type: 'NotSent', peer: 2, id: 10, reason: 'NoCredit', waits: true });
    apply({ type: 'Sent', peer: 2, id: 10 });
    expect(state().chats[2][0].state).toBe('sent');
  });

  it('a line written as a file shows as written', () => {
    store.addFileLine(2, 'by file');
    store.addFileLine(2, 'again');
    const [a, b] = state().chats[2];
    expect(a).toMatchObject({ text: 'by file', state: 'file' });
    expect(a.key).not.toBe(b.key);
  });
});

describe('the log', () => {
  it('keeps the newest 1000 events', () => {
    for (let i = 0; i < 1005; i++) apply({ type: 'EventsDropped', count: i }, i);
    const log = state().log;
    expect(log).toHaveLength(1000);
    expect(log[0].at).toBe(5);
    expect(log[999].at).toBe(1004);
  });

  it('clearLog empties it', () => {
    apply({ type: 'Resumed' });
    store.clearLog();
    expect(state().log).toEqual([]);
  });
});

describe('one identity for a pair on screen: a PairRef matches the pair it was made for, never a later pair with its number (Y1, Z1, Z3)', () => {
  it('made for 5, it matches until 5 is removed, and not the new pair that then takes 5; the new pair has its own, which events and status reads leave current, until it is removed in turn', () => {
    apply({ type: 'Paired', peer: 2 });
    apply({ type: 'Paired', peer: 5 });
    const old = store.pairRef(5);
    const two = store.pairRef(2);
    expect(old).toEqual({ peer: 5, incarnation: 0 });
    expect(store.isCurrent(old)).toBe(true);
    store.removePeer(5, true);
    expect(store.isCurrent(old)).toBe(false);
    apply({ type: 'Paired', peer: 5 }); // A new pair is given 5.
    expect(state().peers[5]).toBeDefined();
    expect(store.isCurrent(old)).toBe(false);
    const now = store.pairRef(5);
    expect(now).toEqual({ peer: 5, incarnation: 1 });
    apply({ type: 'Delivered', peer: 5, text: 'hi', viaInferred: 'direct' });
    store.setStatus(nodeStatus([peerStatus({ peer: 2 }), peerStatus({ peer: 5 })]));
    expect(store.isCurrent(now)).toBe(true);
    expect(store.isCurrent(old)).toBe(false);
    expect(store.isCurrent(two)).toBe(true); // Another number is not touched.
    // Removed again, and 5 given to a third pair: neither earlier reference matches it.
    store.removePeer(5, true);
    apply({ type: 'Paired', peer: 5 });
    expect(store.pairRef(5)).toEqual({ peer: 5, incarnation: 2 });
    expect(store.isCurrent(now)).toBe(false);
    expect(store.isCurrent(old)).toBe(false);
  });

  it('a removal that got no answer (Busy) ends it too, also when the node keeps the pair and lists it again', () => {
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    const old = store.pairRef(5);
    store.removePeer(5, false);
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    expect(state().peers[5]).toBeDefined();
    expect(store.isCurrent(old)).toBe(false);
    expect(store.isCurrent(store.pairRef(5))).toBe(true);
  });

  it('a status read that no longer lists a number ends it, once; a later read listing the number again does not bring it back', () => {
    store.setStatus(nodeStatus([peerStatus({ peer: 2 }), peerStatus({ peer: 5 })]));
    const [two, five] = [store.pairRef(2), store.pairRef(5)];
    store.setStatus(nodeStatus([peerStatus({ peer: 2 })]));
    store.setStatus(nodeStatus([peerStatus({ peer: 2 })]));
    expect(store.isCurrent(five)).toBe(false);
    expect(store.isCurrent(two)).toBe(true);
    store.setStatus(nodeStatus([peerStatus({ peer: 2 }), peerStatus({ peer: 5 })]));
    expect(store.isCurrent(five)).toBe(false);
    expect(store.pairRef(5)).toEqual({ peer: 5, incarnation: 1 });
  });
});

describe('removePeer (after forgetPeer saved the settings without the peer)', () => {
  beforeEach(() => {
    apply({ type: 'Ready', pairs: [1, 2, 3], refused: [] });
    store.setPeerName(1, 'One');
    store.setPeerName(2, 'Two');
    store.setHolderChoice(1, 3); // pair 1 uses 3
    store.setHolderChoice(2, 1); // pair 2 uses 1
    store.setHolderChoice(3, 2); // pair 3 uses 2
    apply({ type: 'Delivered', peer: 1, text: 'hi', viaInferred: 'direct' });
    apply({ type: 'Delivered', peer: 2, text: 'yo', viaInferred: 'direct' });
    apply({ type: 'IntroOffered', peer: 1, handle: 'from-1' });
    apply({ type: 'IntroOffered', peer: 2, handle: 'from-2' });
    store.setStatus(nodeStatus([peerStatus({ peer: 1 }), peerStatus({ peer: 2 })]));
    store.removePeer(1, true);
  });

  it('forgets the peer and its chat; its name and holder choices are the settings\' to forget (forgetPeer, first)', () => {
    expect(state().peers[1]).toBeUndefined();
    expect(state().chats[1]).toBeUndefined();
    expect(state().chats[2]).toHaveLength(1);
    expect(state().names).toEqual({ 1: 'One', 2: 'Two' });
    expect(state().holderChoice).toEqual({ 1: 3, 2: 1, 3: 2 });
  });

  it("drops the removed introducer's introductions and keeps the others", () => {
    expect(Object.keys(state().intros)).toEqual(['from-2']);
  });

  it('takes the peer out of the status at once', () => {
    expect(state().status?.peers.map((p) => p.peer)).toEqual([2]);
  });

  it('takes it out as a holder of the pairs that stay: holders, usable and relaying (M5)', () => {
    store.setStatus(
      nodeStatus([
        peerStatus({ peer: 2, session: true, holders: [3, 4], usableHolders: [3, 4], relayHolder: 3 }),
        peerStatus({ peer: 3 }),
        peerStatus({ peer: 5, holders: [4], usableHolders: [4], relayHolder: 4 }),
      ]),
    );
    store.removePeer(3, true);
    expect(state().status?.peers.map((p) => [p.peer, p.holders, p.usableHolders, p.relayHolder])).toEqual([
      [2, [4], [4], undefined],
      [5, [4], [4], 4],
    ]);
    expect(store.pathNow({}, state().status!.peers[0])).toBe('session, no current address');
  });

  it('a removal that got no answer (Busy) leaves the pairs that stay as the node last reported them; its row still goes, and the next status read decides (N6)', () => {
    const before = peerStatus({ peer: 2, session: true, holders: [3], usableHolders: [3], relayHolder: 3 });
    store.setStatus(nodeStatus([before, peerStatus({ peer: 3 })]));
    store.removePeer(3, false);
    expect(state().status?.peers).toEqual([before]);
    expect(store.pathNow({}, state().status!.peers[0])).toBe('forwarding route via Peer 3');
    expect(state().peers[3]).toBeUndefined();
    expect(3 in state().removed).toBe(true);
    // The node did not carry it out: its next read still lists 3 as the holder, and 3 itself.
    store.setStatus(nodeStatus([before, peerStatus({ peer: 3 })]));
    expect(state().status?.peers[0].holders).toEqual([3]);
    expect(state().status?.peers.map((p) => p.peer)).toEqual([2, 3]);
  });
});

describe('a holder change that got no answer (askHolder) is confirmed by a status read only (P3)', () => {
  beforeEach(() => {
    store.setStatus(nodeStatus([peerStatus({ peer: 2 }), peerStatus({ peer: 7, willHold: true })]));
    store.askHolder({ pair: 2, holder: 7, text: 'Holder change not confirmed: Busy' });
  });

  it('a read that reports that holder for that pair retires it', () => {
    expect(state().holderAsked).toEqual({ pair: 2, holder: 7, text: 'Holder change not confirmed: Busy' });
    store.setStatus(nodeStatus([peerStatus({ peer: 2, holders: [7] })]));
    expect(state().holderAsked).toBeUndefined();
  });

  it('a read that reports it for another pair, or another holder, does not', () => {
    const asked = state().holderAsked;
    store.setStatus(nodeStatus([peerStatus({ peer: 2, holders: [8] }), peerStatus({ peer: 3, holders: [7] })]));
    expect(state().holderAsked).toBe(asked);
  });

  it('a local edit of the status that reports it is not a read: it stays; a cleared holder asked is confirmed by a read with none', () => {
    const asked = state().holderAsked;
    store.setHoldersApplied(2, [7]);
    store.removePeer(5, true);
    expect(state().status?.peers[0].holders).toEqual([7]);
    expect(state().holderAsked).toBe(asked);
    store.askHolder({ pair: 2, holder: undefined, text: 'Holder change not confirmed: Busy' });
    store.setStatus(nodeStatus([peerStatus({ peer: 2, holders: [] })]));
    expect(state().holderAsked).toBeUndefined();
  });

  it('a read that no longer lists the pair leaves nothing to confirm: it retires it (Q2)', () => {
    store.setStatus(nodeStatus([peerStatus({ peer: 7, willHold: true })]));
    expect(state().holderAsked).toBeUndefined();
  });

  it('the removal of the holder it names supersedes it, answered or not: later reads that list the pair with no holders do not bring it back (S4)', () => {
    for (const answered of [true, false]) {
      store.setStatus(nodeStatus([peerStatus({ peer: 2 }), peerStatus({ peer: 7, willHold: true })]));
      store.askHolder({ pair: 2, holder: 7, text: 'Holder change not confirmed: Busy' });
      store.removePeer(7, answered);
      expect(state().holderAsked).toBeUndefined();
      store.setStatus(nodeStatus([peerStatus({ peer: 2, holders: [] })]));
      expect(state().holderAsked).toBeUndefined();
    }
  });

  it('the removal of its pair supersedes it, also if a new pair takes the number before any read (S4)', () => {
    store.removePeer(2, true);
    expect(state().holderAsked).toBeUndefined();
    apply({ type: 'Paired', peer: 2 }); // A new pair with the same number.
    store.setStatus(nodeStatus([peerStatus({ peer: 2 }), peerStatus({ peer: 7, willHold: true })]));
    expect(state().holderAsked).toBeUndefined();
  });

  it('the removal of another pair leaves it as it is', () => {
    const asked = state().holderAsked;
    store.removePeer(5, false);
    store.removePeer(8, true);
    expect(state().holderAsked).toBe(asked);
  });

  it('a newer change by hand replaces it (askHolder(undefined)), and it is not brought back by a later read (Q2)', () => {
    store.askHolder(undefined);
    expect(state().holderAsked).toBeUndefined();
    store.setStatus(nodeStatus([peerStatus({ peer: 2 })]));
    expect(state().holderAsked).toBeUndefined();
  });
});

describe('settingsWithout', () => {
  it("leaves out the peer's name, its own holder choice and every choice of it as holder; changes nothing else", () => {
    const before = { names: { 1: 'One', 2: 'Two' }, holderChoice: { 1: 3, 2: 1, 3: 2, 4: undefined } };
    expect(store.settingsWithout(before, 1)).toEqual({ names: { 2: 'Two' }, holderChoice: { 3: 2, 4: undefined } });
    expect(before).toEqual({ names: { 1: 'One', 2: 'Two' }, holderChoice: { 1: 3, 2: 1, 3: 2, 4: undefined } });
    expect(state().names).toEqual({});
  });

  it('setSettings replaces both at once', () => {
    store.setPeerName(9, 'Nine');
    store.setSettings({ names: { 2: 'Two' }, holderChoice: { 2: 3 } });
    expect(state().names).toEqual({ 2: 'Two' });
    expect(state().holderChoice).toEqual({ 2: 3 });
  });
});

describe('node status and errors', () => {
  it('a status read clears an earlier failed read, and only that warning (O10, R15)', () => {
    store.setWarning('status', 'Status unavailable: Busy');
    store.setWarning('network', 'Network monitoring unavailable: x');
    store.setStatus(nodeStatus([]));
    expect(state().warnings).toEqual({ network: 'Network monitoring unavailable: x' });
    expect(state().nodeError).toBeUndefined();
  });

  it('a node that stopped for good says so after a status', () => {
    store.setStatus(nodeStatus([]));
    store.setNodeError('NotRunning');
    expect(state().nodeError).toBe('NotRunning');
  });

  it('setWarning sets and clears one topic and leaves the others (R13, R14, R17)', () => {
    store.setWarning('settingsLoad', 'a');
    store.setWarning('service', 'b');
    store.setWarning('settingsLoad', undefined);
    expect(state().warnings).toStrictEqual({ service: 'b' });
  });

  it('a match the node took is installed, whether or not its IntroInstalled arrives; a later one changes nothing (C4)', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    apply({ type: 'IntroCode', peer: 2, handle: 'h', code: '001027', role: 'say', instruction: 'say this code' });
    store.setIntroInstalled('h', 7);
    store.setIntroInstalled('nope', 8);
    expect(state().intros.h).toMatchObject({ stage: 'installed', newPeer: 7 });
    expect(state().intros.nope).toBeUndefined();
    const before = state().intros;
    apply({ type: 'IntroInstalled', handle: 'h', peer: 7 });
    expect(state().intros.h).toEqual(before.h);
    expect(state().peers[7]).toBeDefined();
  });

  it('lost events: an accepted introduction waiting for its code says its outcome is unavailable; others keep their stage (C4)', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: 'a' });
    apply({ type: 'IntroOffered', peer: 3, handle: 'o' });
    apply({ type: 'IntroOffered', peer: 4, handle: 'c' });
    apply({ type: 'IntroCode', peer: 4, handle: 'c', code: '001027', role: 'check', instruction: 'check the code you hear' });
    store.setIntroStage('a', 'accepted');
    apply({ type: 'EventsDropped', count: 2 });
    expect(state().intros.a).toMatchObject({ stage: 'unknown', why: 'node events were lost while it waited for the code' });
    expect(state().intros.o.stage).toBe('offered');
    expect(state().intros.c.stage).toBe('comparing');
    // A code is never lost: one that comes later opens the comparison.
    apply({ type: 'IntroCode', peer: 2, handle: 'a', code: '123456', role: 'say', instruction: 'say this code' });
    expect(state().intros.a.stage).toBe('comparing');
  });

  it('a node that stopped for good: every open introduction says its outcome is unavailable, and no new one opens (C4)', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: 'o' });
    apply({ type: 'IntroOffered', peer: 3, handle: 'a' });
    apply({ type: 'IntroOffered', peer: 4, handle: 'c' });
    apply({ type: 'IntroOffered', peer: 5, handle: 'i' });
    store.setIntroStage('a', 'accepted');
    apply({ type: 'IntroCode', peer: 4, handle: 'c', code: '001027', role: 'check', instruction: 'check the code you hear' });
    store.setIntroInstalled('i', 9);
    store.setNodeError('NotRunning');
    for (const h of ['o', 'a', 'c']) expect(state().intros[h]).toMatchObject({ stage: 'unknown', why: 'the node is not running' });
    expect(state().intros.i.stage).toBe('installed');
    apply({ type: 'IntroOffered', peer: 6, handle: 'late' });
    apply({ type: 'IntroCode', peer: 3, handle: 'a', code: '123456', role: 'say', instruction: 'say this code' });
    expect(state().intros.late).toBeUndefined();
    expect(state().intros.a.stage).toBe('unknown');
  });

  it('a holder choice is confirmed only when the node reports exactly that holder for the pair, or none for no choice (C8, K3, L5)', () => {
    const p = (holders: number[]) => peerStatus({ peer: 2, holders });
    expect(store.holderConfirmed(7, p([7]))).toBe(true);
    expect(store.holderConfirmed(7, p([]))).toBe(false);
    expect(store.holderConfirmed(7, p([8]))).toBe(false);
    expect(store.holderConfirmed(7, p([7, 8]))).toBe(false);
    expect(store.holderConfirmed(undefined, p([]))).toBe(true);
    expect(store.holderConfirmed(undefined, p([7]))).toBe(false);
    expect(store.reportedHolders({ 7: 'Box' }, p([7, 8]))).toBe('Box, Peer 8');
    expect(store.reportedHolders({}, p([]))).toBe('none');
  });

  it("a holder command the node took is the newest word on that pair's holders, until the next status read", () => {
    store.setHoldersApplied(2, [7]); // No status yet: nothing to update.
    expect(state().status).toBeUndefined();
    store.setStatus(nodeStatus([peerStatus({ peer: 2, holders: [] }), peerStatus({ peer: 3, holders: [8] })]));
    store.setHoldersApplied(2, [7]);
    expect(state().status?.peers.map((p) => [p.peer, p.holders])).toEqual([
      [2, [7]],
      [3, [8]],
    ]);
    store.setStatus(nodeStatus([peerStatus({ peer: 2, holders: [] })]));
    expect(state().status?.peers[0].holders).toEqual([]);
  });

  it('a holder taken away is taken from usable and relaying too; none is made up (M5)', () => {
    const relaying = peerStatus({ peer: 2, session: true, holders: [7], usableHolders: [7], relayHolder: 7 });
    store.setStatus(nodeStatus([relaying]));
    expect(store.pathNow({}, state().status!.peers[0])).toBe('forwarding route via Peer 7');
    store.setHoldersApplied(2, []); // Clear.
    const [cleared] = state().status!.peers;
    expect([cleared.holders, cleared.usableHolders, cleared.relayHolder]).toEqual([[], [], undefined]);
    expect(store.pathNow({}, cleared)).toBe('session, no current address');
    store.setStatus(nodeStatus([relaying]));
    store.setHoldersApplied(2, [7, 8]); // Kept, and one more: 8 is not usable or relaying until the node says so.
    const [more] = state().status!.peers;
    expect([more.holders, more.usableHolders, more.relayHolder]).toEqual([[7, 8], [7], 7]);
    store.setHoldersApplied(2, [8]); // Another instead.
    const [other] = state().status!.peers;
    expect([other.holders, other.usableHolders, other.relayHolder]).toEqual([[8], [], undefined]);
  });

  it("the node's list of its pairs at start is applied only at Ready (L1)", () => {
    expect(state().ready).toBe(false);
    apply({ type: 'Paired', peer: 5 });
    store.setStatus(nodeStatus([peerStatus({ peer: 5 })]));
    expect(state().ready).toBe(false);
    apply({ type: 'Ready', pairs: [5], refused: [] });
    expect(state().ready).toBe(true);
  });

  it('setIntroStage records the person\'s answer and ignores an unknown handle', () => {
    apply({ type: 'IntroOffered', peer: 2, handle: 'h' });
    store.setIntroStage('h', 'refused');
    store.setIntroStage('nope', 'accepted');
    expect(state().intros).toEqual({ h: { handle: 'h', peer: 2, stage: 'refused' } });
  });

  it('notifies subscribers on every change', () => {
    const notify = jest.fn();
    const unsubscribe = store.subscribeToState(notify);
    store.setNetworkType('wifi');
    unsubscribe();
    store.setNetworkType('cellular');
    expect(notify).toHaveBeenCalledTimes(1);
    expect(state().networkType).toBe('cellular');
  });
});
