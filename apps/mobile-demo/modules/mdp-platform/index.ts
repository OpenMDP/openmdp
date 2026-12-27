/**
 * mdp-platform: the few things the MDP node needs from the phone's OS.
 *
 * - `getPaths()`: where the pair store and the app's settings live.
 * - `readSettings()` / `writeSettings()`: the app's settings file, read and
 *   replaced whole (atomically).
 * - `startEndpointService()` / `stopEndpointService()`: on Android, a
 *   foreground service with the notification "MDP endpoint running", so the
 *   node keeps running in the background; stopped when the node stops for
 *   good. Both do nothing on iOS.
 * - `addNetworkChangeListener()`: the default network changed; the app tells
 *   the node to re-probe its address (`Node.network_changed()`).
 * - `QrScanner`: a camera view that reads QR codes and reports the raw bytes
 *   of a code that is one non-empty byte-mode segment and nothing else, no
 *   ECI (spec 01, "Encodings"), and says when the camera cannot start;
 *   `decodeQrImage()` runs the same decoder on an image file, to test it.
 * - `shareLog()`: hands an event log to the share sheet as a file.
 * - `shareDatagram()` / `pickFile()`: the file bearer (spec 06, "A file").
 *   A datagram's packet goes to the share sheet as the whole content of one
 *   file with a random name; a file picked with the document picker is read
 *   (at most 1201 bytes, never changed) for `Node.fileIn`.
 *   Nothing here can send a pairing payload anywhere: only logs and datagram
 *   files leave through the share sheet.
 *
 * Android: Kotlin, in `android/`. iOS: Swift, in `ios/` (not built yet; the
 * scanner, `decodeQrImage`, `shareLog`, `shareDatagram` and `pickFile` have
 * no iOS side yet: step 14).
 * Backup exclusion is set at build time by this module's config plugin
 * (`app.plugin.js`).
 */
import type { EventSubscription } from 'expo';

import MdpPlatform from './src/MdpPlatformModule';
import type { NetworkChangeEvent, NetworkType, PlatformPaths, QrScannerProps } from './src/MdpPlatform.types';

export type { NetworkChangeEvent, NetworkType, PlatformPaths, QrScannerProps };
export { QrScanner } from './src/QrScanner';

export function getPaths(): PlatformPaths {
  return MdpPlatform.getPaths();
}

/**
 * The settings file's text (recovered from the backup an interrupted write
 * can leave), or `null` only if neither exists. Throws if the file cannot be
 * looked at or read (no access, an I/O error): that is not "no file".
 */
export function readSettings(): string | null {
  return MdpPlatform.readSettings();
}

/**
 * Replaces the settings file with `text`, atomically and durably (Android's
 * `AtomicFile`, each step checked: the new file synced, the file read back
 * as `text`, then the settings directory, `filesDir` and the directory
 * above it synced, so the rename and the directories' own entries survive a
 * power loss). Throws if any step fails; the file may then hold the old text
 * or `text`. Once it returns, `text` is on disk for good, as long as the
 * storage honours `fsync`.
 */
export function writeSettings(text: string): void {
  MdpPlatform.writeSettings(text);
}

export function startEndpointService(): void {
  MdpPlatform.startEndpointService();
}

export function stopEndpointService(): void {
  MdpPlatform.stopEndpointService();
}

export function getNetworkType(): NetworkType {
  return MdpPlatform.getNetworkType();
}

export function addNetworkChangeListener(
  listener: (event: NetworkChangeEvent) => void,
): EventSubscription {
  return MdpPlatform.addListener('onNetworkChange', listener);
}

/**
 * Writes `text` to a file named `fileName` and opens the share sheet with
 * it. Throws if an earlier export cannot be removed first, or if the file
 * cannot be written or shared.
 */
export function shareLog(fileName: string, text: string): void {
  MdpPlatform.shareLog(fileName, text);
}

/**
 * Writes `packet` as the whole content of a new file with a random,
 * meaningless name (spec 06 assigns none) and opens the share sheet with it.
 * Returns the file's name, for the log. Throws if the file cannot be
 * written (a partly written file is removed) or shared.
 */
export function shareDatagram(packet: Uint8Array): string {
  return MdpPlatform.shareDatagram(Array.from(packet));
}

/**
 * Lets the person pick a file with the system's document picker and returns
 * its first 1201 bytes (enough to tell a packet from a longer file: spec 06,
 * rule 2), or `null` if none was picked. The file is not changed. Rejects
 * (`ERR_PICK_BUSY`) while an earlier picker is still open or its file is
 * still being read, and (`ERR_READ`) a read that has not ended within 30 s:
 * it is rejected at 30 s and cancelled, and bytes that come later are
 * dropped. If the provider ignores the cancellation, further opens are
 * refused until it returns or the process restarts.
 */
export async function pickFile(): Promise<Uint8Array | null> {
  const bytes = await MdpPlatform.pickFile();
  return bytes ? Uint8Array.from(bytes) : null;
}

/** The raw bytes of the QR code in an image file, or `null` if it has none. For tests. */
export function decodeQrImage(path: string): Uint8Array | null {
  const bytes = MdpPlatform.decodeQrImage(path);
  return bytes ? Uint8Array.from(bytes) : null;
}
