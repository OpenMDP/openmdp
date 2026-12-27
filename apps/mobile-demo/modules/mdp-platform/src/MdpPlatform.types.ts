import type { StyleProp, ViewStyle } from 'react-native';

/** Where the app keeps its files. All paths are absolute, with no `file://` scheme. */
export type PlatformPaths = {
  /**
   * The pair store's directory: `noBackupFilesDir/mdp` on Android,
   * `Application Support/mdp` on iOS. Not created by the platform module:
   * the store creates it itself, with mode 0700.
   */
  storeDir: string;
  /** The directory that holds `storeDir`, excluded from backups. */
  storeRoot: string;
  /** The app's own settings (peer names, holder choices), outside the store. */
  settingsDir: string;
};

export type NetworkType = 'wifi' | 'cellular' | 'ethernet' | 'vpn' | 'other' | 'none';

export type NetworkChangeEvent = {
  /** What the platform reported: a default network appeared, was lost, or its addresses changed. */
  reason: 'available' | 'lost' | 'linkPropertiesChanged';
  networkType: NetworkType;
};

export type MdpPlatformEvents = {
  onNetworkChange: (event: NetworkChangeEvent) => void;
};

/** What the QR scanner reports: the raw bytes of the code's one byte-mode segment. */
export type ScanEvent = { bytes: number[] };

export type QrScannerProps = {
  /** Called once per code seen (a code seen again in a row is not reported again). */
  onScan: (bytes: Uint8Array) => void;
  /** Called if the camera cannot start (no usable back camera, for one): nothing will be scanned. */
  onCameraError?: () => void;
  style?: StyleProp<ViewStyle>;
  accessibilityLabel?: string;
};
