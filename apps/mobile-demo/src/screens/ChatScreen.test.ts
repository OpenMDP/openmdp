/**
 * The Chat screen's logic: the marker after each line, and writing a line
 * as a file (spec 06, "A file").
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';

import type { ChatLine } from '../state/store';

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => ({ shareDatagram: jest.fn(), pickFile: jest.fn(), readSettings: jest.fn(), writeSettings: jest.fn() }));

let chat: typeof import('./ChatScreen');
let store: typeof import('../state/store');
let fileOut: jest.Mock<(peer: number, text: string) => Uint8Array>;
let shareDatagram: jest.Mock<(packet: Uint8Array) => string>;

beforeEach(() => {
  jest.resetModules();
  fileOut = jest.fn(() => new Uint8Array([1, 2, 3]));
  jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockReturnValue({ fileOut });
  shareDatagram = jest.requireMock<{ shareDatagram: typeof shareDatagram }>('../../modules/mdp-platform').shareDatagram;
  store = jest.requireActual<typeof import('../state/store')>('../state/store');
  chat = jest.requireActual<typeof import('./ChatScreen')>('./ChatScreen');
});

const line = (change: Partial<ChatLine>): ChatLine => ({ key: 'k', text: 't', state: 'sent', at: 0, ...change });

describe('marker', () => {
  it('marks a line from a file "file": known, not inferred', () => {
    expect(chat.marker(line({ state: 'received', via: 'file' }))).toBe('file');
  });

  it('marks the other received lines as inferred', () => {
    expect(chat.marker(line({ state: 'received', via: 'held' }))).toBe('held, inferred');
    expect(chat.marker(line({ state: 'received', via: 'relay' }))).toBe('forwarded, inferred');
    expect(chat.marker(line({ state: 'received' }))).toBe('unknown, inferred');
  });

  it('shows why a line waits or was not sent', () => {
    expect(chat.marker(line({ state: 'waiting' }))).toBe('waiting');
    expect(chat.marker(line({ state: 'waiting', reason: 'NoAddress' }))).toBe('waiting: NoAddress');
    expect(chat.marker(line({ state: 'notSent', reason: 'TooLong' }))).toBe('not sent: TooLong');
    expect(chat.marker(line({ state: 'notSent' }))).toBe('not sent: no reason given');
  });

  it('marks sent lines and lines written as files', () => {
    expect(chat.marker(line({ state: 'sent' }))).toBe('sent');
    expect(chat.marker(line({ state: 'file' }))).toBe('written as file');
  });

  it('marks a line whose outcome was lost as unknown, not waiting (R9)', () => {
    expect(chat.marker(line({ state: 'unknown' }))).toBe('outcome unknown');
  });
});

describe('writeLineAsFile', () => {
  it('seals the line, shares the packet as a file, then shows the line as written', () => {
    shareDatagram.mockReturnValue('0123456789abcdef');
    const said = chat.writeLineAsFile(2, 'hello', 'Laptop', { current: undefined });
    expect(fileOut).toHaveBeenCalledWith(2, 'hello');
    expect(Array.from(shareDatagram.mock.calls[0][0])).toEqual([1, 2, 3]);
    expect(store.getState().chats[2]).toMatchObject([{ text: 'hello', state: 'file' }]);
    expect(said).toBe('Wrote file 0123456789abcdef (3 bytes) for Laptop: send it by any means; it opens once.');
  });

  it('a file that could not be written shows no line as written (O14, spec 06 "Writing")', () => {
    shareDatagram.mockImplementation(() => {
      throw new Error('no activity');
    });
    expect(() => chat.writeLineAsFile(2, 'hello', 'Laptop', { current: undefined })).toThrow('no activity');
    expect(store.getState().chats[2]).toBeUndefined();
  });

  it('writing again after a failed write writes the same bytes, sealed once (R6, spec 06 "Writing")', () => {
    const held: { current: import('./ChatScreen').HeldPacket | undefined } = { current: undefined };
    shareDatagram.mockImplementationOnce(() => {
      throw new Error('disk full');
    });
    expect(() => chat.writeLineAsFile(2, 'hello', 'Laptop', held)).toThrow('disk full');
    expect(held.current).toEqual({ peer: 2, text: 'hello', packet: new Uint8Array([1, 2, 3]) });
    shareDatagram.mockReturnValue('00');
    chat.writeLineAsFile(2, 'hello', 'Laptop', held);
    expect(fileOut).toHaveBeenCalledTimes(1);
    expect(shareDatagram.mock.calls[1][0]).toBe(shareDatagram.mock.calls[0][0]);
    expect(held.current).toBeUndefined();
    expect(store.getState().chats[2]).toMatchObject([{ text: 'hello', state: 'file' }]);
  });

  it('a held packet is not written for another line or another peer', () => {
    const packet = new Uint8Array([9]);
    shareDatagram.mockReturnValue('00');
    chat.writeLineAsFile(2, 'other', 'Laptop', { current: { peer: 2, text: 'hello', packet } });
    chat.writeLineAsFile(2, 'hello', 'Laptop', { current: { peer: 3, text: 'hello', packet } });
    expect(fileOut).toHaveBeenCalledTimes(2);
    expect(Array.from(shareDatagram.mock.calls[0][0])).toEqual([1, 2, 3]);
    expect(Array.from(shareDatagram.mock.calls[1][0])).toEqual([1, 2, 3]);
  });

  it('a refused write shares nothing and shows nothing', () => {
    fileOut.mockImplementation(() => {
      throw new Error('no file: CurrentSession');
    });
    expect(() => chat.writeLineAsFile(2, 'hello', 'Laptop', { current: undefined })).toThrow('no file: CurrentSession');
    expect(shareDatagram).not.toHaveBeenCalled();
    expect(store.getState().chats[2]).toBeUndefined();
  });
});

describe('what a removal that was not fully carried out says (R17, L3)', () => {
  it('storage could not erase it: it may load again, with no name and no holder choices (saved before the removal)', () => {
    expect(chat.notErased('Laptop', 2)).toBe(
      'Storage could not erase the pair with Laptop. It is gone from this run but may load again after the app restarts, as Peer 2 with no name and no holder choices.',
    );
  });

  it('no answer: erasure not claimed, nothing repeated, and what shows if the node keeps the pair', () => {
    expect(chat.removalUnknown('Laptop', 2, 'Busy')).toBe(
      'The node did not answer the removal of the pair with Laptop (Busy); it may still erase the pair, or keep it. Its name and holder choices are forgotten, and the removal is not repeated. If the node keeps the pair, it shows again as Peer 2; its new lines show once a line you send it is answered, or after the app restarts.',
    );
  });
});
