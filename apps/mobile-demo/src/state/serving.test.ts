/** `serving.ts`: the policy made of the setting, typed limits, how numbers are shown, and what a peer offered. */
import { describe, expect, it } from '@jest/globals';

import type { ServiceStatus } from '../mdp/types';
import { counted, DEFAULT_SERVING, formatBytes, formatCount, offerOf, parseLimits, policyOf, servingConfirmed } from './serving';

const statusOf = (policy: ServiceStatus['policy']) => ({ policy }) as ServiceStatus;

describe('the policy', () => {
  it('is off by default, with keeping after a restart ready for when it is turned on', () => {
    expect(DEFAULT_SERVING.on).toBe(false);
    expect(DEFAULT_SERVING.keepAcrossRestart).toBe(true);
    expect(policyOf(DEFAULT_SERVING)).toMatchObject({ relay: false, hold: false });
  });

  it('on is relay and hold together, with 1 MB as 1,000,000 bytes', () => {
    expect(policyOf({ on: true, keepAcrossRestart: false, maxHeld: 7, relayMbPerHour: 3, relayMbPerHourPerPeer: 2 })).toEqual({
      relay: true,
      hold: true,
      maxHeldItems: 7,
      keepAcrossRestart: false,
      relayBytesPerHour: 3_000_000,
      relayBytesPerHourPerPeer: 2_000_000,
    });
  });

  it('is confirmed only by a node that reports all of it; off, by one that serves nothing', () => {
    const on = { ...DEFAULT_SERVING, on: true };
    expect(servingConfirmed(on, undefined)).toBe(false);
    expect(servingConfirmed(on, statusOf(policyOf(on)))).toBe(true);
    expect(servingConfirmed(on, statusOf(policyOf(DEFAULT_SERVING)))).toBe(false);
    expect(servingConfirmed(on, statusOf(policyOf({ ...on, relayMbPerHour: 11 })))).toBe(false);
    expect(servingConfirmed(DEFAULT_SERVING, statusOf(policyOf(on)))).toBe(false);
    expect(servingConfirmed(DEFAULT_SERVING, statusOf(policyOf({ ...DEFAULT_SERVING, maxHeld: 9 })))).toBe(true);
  });
});

describe('typed limits', () => {
  const typed = { maxHeld: '512', relayMbPerHour: '10', relayMbPerHourPerPeer: '5' };

  it('are whole numbers in range', () => {
    expect(parseLimits({ ...typed, maxHeld: ' 4096 ' })).toEqual({ maxHeld: 4096, relayMbPerHour: 10, relayMbPerHourPerPeer: 5 });
  });

  it.each(['', '0', '-1', '1.5', '1e3', 'many', '4097'])('%p messages is refused', (maxHeld) => {
    expect(() => parseLimits({ ...typed, maxHeld })).toThrow('Most messages held must be a whole number from 1 to 4,096');
  });

  it('a limit for each peer above the one for all is refused', () => {
    expect(() => parseLimits({ ...typed, relayMbPerHourPerPeer: '11' })).toThrow('cannot be more than the limit for all peers');
    expect(parseLimits({ ...typed, relayMbPerHourPerPeer: '10' }).relayMbPerHourPerPeer).toBe(10);
  });
});

describe('numbers', () => {
  it.each([
    [0, '0 bytes'],
    [1, '1 byte'],
    [999, '999 bytes'],
    [1_000, '1.0 kB'],
    [1_153, '1.2 kB'],
    [999_949, '999.9 kB'],
    [999_950, '1.0 MB'],
    [10_000_000, '10.0 MB'],
    [1_234_567_890, '1,234.6 MB'],
  ])('%d bytes is %s', (n, text) => expect(formatBytes(n)).toBe(text));

  it.each([
    [0, '0'],
    [999, '999'],
    [1_000, '1,000'],
    [1_234_567, '1,234,567'],
  ])('%d is %s', (n, text) => expect(formatCount(n)).toBe(text));

  it('counts one and many', () => {
    expect([counted(0, 'message'), counted(1, 'message'), counted(2, 'message')]).toEqual(['0 messages', '1 message', '2 messages']);
  });
});

describe('what a peer offered', () => {
  it.each([
    [{ willRelay: true, willHold: true }, 'Offered when you paired: to forward and hold for you (may have changed since)'],
    [{ willRelay: true, willHold: false }, 'Offered when you paired: to forward for you (may have changed since)'],
    [{ willRelay: false, willHold: true }, 'Offered when you paired: to hold for you (may have changed since)'],
    [{ willRelay: false, willHold: false }, undefined],
  ])('%p', (flags, text) => expect(offerOf(flags)).toBe(text));
});
