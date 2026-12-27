/** What an MDP endpoint needs from the phone, next to the node itself. Android only for now. */
import type { StyleProp, ViewStyle } from 'react-native';

import NativeScanner from './MdpQrScannerNativeComponent';
import Platform from './NativeMdpPlatform';

/** Absolute paths, with no `file://`. */
export type PlatformPaths = {
  /** For `NodeConfig.storeDir`: never backed up. The node creates it itself. */
  storeDir: string;
  /** For `NodeConfig.storeRoot`: the directory that holds `storeDir`. */
  storeRoot: string;
  /** For files of the app's own, such as `NodeConfig.portFile`. */
  settingsDir: string;
};

export type NetworkType = 'wifi' | 'cellular' | 'ethernet' | 'vpn' | 'other' | 'none';

export type NetworkChangeEvent = {
  reason: 'available' | 'lost' | 'linkPropertiesChanged';
  networkType: NetworkType;
};

export function getPaths(): PlatformPaths {
  return Platform.getPaths();
}

/** The settings file's text, or `null` if there is none yet. Throws if it cannot be read. */
export function readSettings(): string | null {
  return Platform.readSettings();
}

/** Replaces the settings file whole. Once it returns, the text is on disk, also through a power loss. */
export function writeSettings(text: string): void {
  Platform.writeSettings(text);
}

/**
 * Keeps the app's process, and so its node, running in the background, with
 * a notification that says `title`. Call it while the app is on screen.
 */
export function startEndpointService(title?: string): void {
  Platform.startEndpointService(title ?? null);
}

export function stopEndpointService(): void {
  Platform.stopEndpointService();
}

export function getNetworkType(): NetworkType {
  return Platform.getNetworkType() as NetworkType;
}

let watchers = 0;

/** The default network changed: call `node.networkChanged()`. */
export function addNetworkChangeListener(listener: (event: NetworkChangeEvent) => void): { remove(): void } {
  const subscription = Platform.onNetworkChange((event) => listener(event as NetworkChangeEvent));
  if (watchers++ === 0) Platform.startWatchingNetwork();
  let active = true;
  return {
    remove() {
      if (!active) return;
      active = false;
      subscription.remove();
      if (--watchers === 0) Platform.stopWatchingNetwork();
    },
  };
}

/** The raw bytes of the QR code in an image file, or `null` if it has none. */
export function decodeQrImage(path: string): Uint8Array | null {
  const bytes = Platform.decodeQrImage(path);
  return bytes ? Uint8Array.from(bytes) : null;
}

export type QrScannerProps = {
  /** A code's raw bytes, for `pairingRespondBytes` or `pairingCompleteBytes`. The same code twice in a row is reported once. */
  onScan: (bytes: Uint8Array) => void;
  /** The camera cannot start: nothing will be scanned. */
  onCameraError?: () => void;
  style?: StyleProp<ViewStyle>;
  accessibilityLabel?: string;
};

/** A camera view that reads QR codes. Ask for the camera permission first. */
export function QrScanner({ onScan, onCameraError, ...props }: QrScannerProps) {
  return (
    <NativeScanner
      {...props}
      onScan={(e) => onScan(Uint8Array.from(e.nativeEvent.bytes))}
      onCameraError={() => onCameraError?.()}
    />
  );
}
