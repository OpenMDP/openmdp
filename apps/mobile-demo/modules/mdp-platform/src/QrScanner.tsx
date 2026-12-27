import { requireNativeView } from 'expo';
import type { NativeSyntheticEvent } from 'react-native';

import type { QrScannerProps, ScanEvent } from './MdpPlatform.types';

type NativeProps = Omit<QrScannerProps, 'onScan' | 'onCameraError'> & {
  onScan: (event: NativeSyntheticEvent<ScanEvent>) => void;
  onCameraError?: () => void;
};

const NativeScanner = requireNativeView<NativeProps>('MdpPlatform');

/**
 * A camera preview that reads QR codes and reports each one's raw bytes
 * (Android: `MdpScannerView.kt`). Ask for the camera permission first.
 */
export function QrScanner({ onScan, onCameraError, ...props }: QrScannerProps) {
  return (
    <NativeScanner
      {...props}
      onScan={(e) => onScan(Uint8Array.from(e.nativeEvent.bytes))}
      onCameraError={() => onCameraError?.()}
    />
  );
}
