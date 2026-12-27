/**
 * "Hold messages for my peers": this device as a holder (spec 05). What the
 * person sets, what the node is given for it, and how numbers are shown.
 *
 * The node does not store its policy. The app keeps the setting in its
 * settings file (`./settings.ts`), gives it at every start
 * (`src/mdp/runtime.ts`), since a start with holding off erases what an
 * earlier run held, and gives a change while running with `setServices`
 * (`src/screens/ServingScreen.tsx`).
 */
import type { ServicePolicy, ServiceStatus } from '../mdp/types';

/** The setting as the person sees it and as it is saved. */
export type ServingSettings = {
  /** Relay and hold, both or neither. */
  on: boolean;
  /** Held messages are also stored, so that a restart keeps them. */
  keepAcrossRestart: boolean;
  /** The most messages held, for all peers together. */
  maxHeld: number;
  /** The most forwarded in an hour, in MB (1,000,000 bytes), for all peers together. */
  relayMbPerHour: number;
  /** The same for what one peer asks to have forwarded. */
  relayMbPerHourPerPeer: number;
};

/**
 * Off until the person turns it on. The rest are judgments for a phone that
 * carries lines of chat, not measurements:
 *
 * - Keep after a restart: on. A phone's app is stopped often, and without it
 *   each stop loses what others left here, and they are not told.
 * - 512 messages. The node never holds more than 256 for one peer, so two
 *   peers that fill their share fit. At most 1,153 bytes each, that is under
 *   0.6 MB, and each is a file the node writes again at least once an hour.
 *   (The wrapper's own default, 4096, suits a machine on mains power.)
 * - 10 MB an hour for all peers, 5 MB for each. 5 MB is over 4,300 packets
 *   of the largest size, more than one a second for a whole hour, and one
 *   peer cannot use up the whole. The wrapper's default is no limit, which
 *   on mobile data would leave the cost to the peers. The limit counts a
 *   forwarded packet once, without what is added around it; the device
 *   receives it and sends it, so its own data use is more than twice that:
 *   over 20 MB in an hour at the limit.
 */
export const DEFAULT_SERVING: ServingSettings = {
  on: false,
  keepAcrossRestart: true,
  maxHeld: 512,
  relayMbPerHour: 10,
  relayMbPerHourPerPeer: 5,
};

export const MB = 1_000_000;
/** The core's own total (`HOLD_TOTAL`), as the most the app offers. */
export const MAX_HELD = 4096;
export const MAX_MB = 10_000;

/** What the node is given for a setting. */
export function policyOf(s: ServingSettings): ServicePolicy {
  return {
    relay: s.on,
    hold: s.on,
    maxHeldItems: s.maxHeld,
    keepAcrossRestart: s.keepAcrossRestart,
    relayBytesPerHour: s.relayMbPerHour * MB,
    relayBytesPerHourPerPeer: s.relayMbPerHourPerPeer * MB,
  };
}

/** Whether the policy the node reports is the person's setting. Off, the limits have no effect and are not compared. */
export function servingConfirmed(s: ServingSettings, status: ServiceStatus | undefined): boolean {
  if (!status) return false;
  const [asked, has] = [policyOf(s), status.policy];
  if (!s.on) return !has.relay && !has.hold;
  return (Object.keys(asked) as (keyof ServicePolicy)[]).every((key) => asked[key] === has[key]);
}

const isWhole = (value: unknown, max: number): value is number =>
  Number.isSafeInteger(value) && (value as number) >= 1 && (value as number) <= max;

/**
 * The setting from the settings file, or `undefined` if any part of it
 * cannot be used: a guess could store or forward more than the person allowed.
 */
export function readServing(saved: unknown): ServingSettings | undefined {
  if (typeof saved !== 'object' || saved === null) return undefined;
  const s = saved as ServingSettings;
  const usable =
    typeof s.on === 'boolean' &&
    typeof s.keepAcrossRestart === 'boolean' &&
    isWhole(s.maxHeld, MAX_HELD) &&
    isWhole(s.relayMbPerHour, MAX_MB) &&
    isWhole(s.relayMbPerHourPerPeer, s.relayMbPerHour);
  return usable ? s : undefined;
}

export type Limits = Pick<ServingSettings, 'maxHeld' | 'relayMbPerHour' | 'relayMbPerHourPerPeer'>;

/** The limits as typed. Throws with what to show if one cannot be used. */
export function parseLimits(typed: Record<keyof Limits, string>): Limits {
  const whole = (text: string, what: string, max: number) => {
    const value = /^\d+$/.test(text.trim()) ? Number(text.trim()) : NaN;
    if (!isWhole(value, max)) throw new Error(`${what} must be a whole number from 1 to ${formatCount(max)}`);
    return value;
  };
  const limits = {
    maxHeld: whole(typed.maxHeld, 'Most messages held', MAX_HELD),
    relayMbPerHour: whole(typed.relayMbPerHour, 'The limit for all peers', MAX_MB),
    relayMbPerHourPerPeer: whole(typed.relayMbPerHourPerPeer, 'The limit for each peer', MAX_MB),
  };
  if (limits.relayMbPerHourPerPeer > limits.relayMbPerHour) {
    throw new Error('The limit for each peer cannot be more than the limit for all peers');
  }
  return limits;
}

/** Shown on Hold for peers and on Peers while the node says holding has failed closed: with holding on, and with it off. */
export const HOLDING_FAILED =
  'Holding has stopped: stored messages could not be read or erased, so this device does not know what its storage still keeps. It takes no new messages to hold until the app restarts. Your own chats and forwarding go on. Restart the app: force stop it in the system settings, then open it again.';

export const OLD_NOT_ERASED =
  'Holding is off. The node could not verify that its storage is empty. Force stop the app in the system settings, then open it again to try again.';

export function holdingFailedText(status: ServiceStatus): string {
  return status.policy.hold ? HOLDING_FAILED : OLD_NOT_ERASED;
}

/** Shown on Hold for peers and on Peers when the saved setting could not be read at start. */
export const SETTING_NOT_READ =
  'The saved setting "Hold messages for my peers" could not be read and was taken as off. A start with it off erases messages held earlier, unless storage fails.';

/** The limits of a policy, for the screen. */
export function limitsText(p: ServicePolicy): string {
  const mb = (bytes: number | undefined) => (bytes === undefined ? 'no limit' : `${formatCount(bytes / MB)} MB an hour`);
  return `${counted(p.maxHeldItems, 'message')}; forwarding ${mb(p.relayBytesPerHour)} for all peers, ${mb(p.relayBytesPerHourPerPeer)} for each`;
}

/** A whole number with commas: 12,345. */
export function formatCount(n: number): string {
  return String(n).replace(/\B(?=(\d{3})+$)/g, ',');
}

/** `1 message`, `2 messages`. */
export function counted(n: number, one: string, many = `${one}s`): string {
  return `${formatCount(n)} ${n === 1 ? one : many}`;
}

/** Bytes in decimal units, as the limits are: exact below 1,000, then one decimal. */
export function formatBytes(bytes: number): string {
  if (bytes < 1_000) return counted(bytes, 'byte');
  // From 999,950 on, one decimal would round to 1000.0 kB.
  if (bytes < 999_950) return `${(bytes / 1_000).toFixed(1)} kB`;
  const [whole, tenths] = (bytes / MB).toFixed(1).split('.');
  return `${formatCount(Number(whole))}.${tenths} MB`;
}

/** What a peer said when the pair was made, for a peer that offered anything; it is never told of a change since. */
export function offerOf(p: { willRelay?: boolean; willHold?: boolean }): string | undefined {
  const offered = [p.willRelay && 'forward', p.willHold && 'hold'].filter(Boolean).join(' and ');
  return offered === '' ? undefined : `Offered when you paired: to ${offered} for you (may have changed since)`;
}
