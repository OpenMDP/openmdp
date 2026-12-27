/**
 * Debug builds only: the QR round trip of architecture.md ("Pairing by QR
 * code") with a test payload, the 256 bytes 0x00 to 0xFF, which no text
 * decoding survives.
 *
 * - The code drawn here is decoded by a raw-bytes reader on a PC from a
 *   screenshot.
 * - "Decode test image" runs the app's own decoder on an image put at
 *   `files/settings/qr-test.png` (with `adb ... run-as`).
 * - "Scan a test code" runs the camera scanner.
 * Each result says whether exactly the 256 test bytes came back. A result
 * comes only from the scanner on now (`useScanner`, as on Pair): a scan,
 * camera error or Stop of a test scan already stopped does nothing. A
 * press acts only while this screen is shown (`whileShown`).
 */
import { useState } from 'react';
import { StyleSheet } from 'react-native';

import { decodeQrImage, getPaths, QrScanner } from '../../modules/mdp-platform';
import type { ScreenProps } from '../navigation';
import { Button, ButtonRow, Line, Screen, whileShown } from '../ui/components';
import { QrCode } from '../ui/QrCode';
import { useScanner } from '../ui/scanner';

const TEST_BYTES = Uint8Array.from({ length: 256 }, (_, i) => i);

function verdict(bytes: Uint8Array | null): string {
  if (!bytes) return 'no QR code that is one byte segment and nothing else found';
  const same = bytes.length === TEST_BYTES.length && bytes.every((b, i) => b === TEST_BYTES[i]);
  return same ? 'PASS: 256 bytes, exactly 0x00..0xFF' : `FAIL: ${bytes.length} bytes, not the test bytes`;
}

export function QrTestScreen({ navigation }: ScreenProps<'QrTest'>) {
  const shown = whileShown(navigation);
  const [result, setResult] = useState<string>();
  const scanner = useScanner();
  /** The test scan on now (its token), or `undefined`. */
  const scanning = scanner.on;

  const decodeImage = () => {
    try {
      setResult(`image: ${verdict(decodeQrImage(`${getPaths().settingsDir}/qr-test.png`))}`);
    } catch (e) {
      setResult(`image: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const scan = () =>
    void scanner.start(
      () => true,
      () => setResult('camera: permission not given'),
      (e) => setResult(`camera: ${e instanceof Error ? e.message : String(e)}`),
    );

  return (
    <Screen title="QR round trip (debug)" label="QR test screen">
      <QrCode bytes={TEST_BYTES} size={330} label="Test QR code" />
      <ButtonRow>
        <Button title="Decode test image" label="Decode test image" onPress={shown(decodeImage)} />
        <Button
          title={scanning ? 'Stop scanning' : 'Scan a test code'}
          label={scanning ? 'Stop test scan' : 'Scan a test code'}
          onPress={shown(
            scanning
              ? () => {
                  if (scanner.owns(scanning)) scanner.off();
                }
              : scan,
          )}
        />
      </ButtonRow>
      {scanning && (
        <QrScanner
          style={styles.scanner}
          accessibilityLabel="QR scanner"
          onScan={(bytes) => {
            if (scanner.owns(scanning)) setResult(`camera: ${verdict(bytes)}`);
          }}
          onCameraError={() => {
            if (!scanner.owns(scanning)) return;
            scanner.off();
            setResult('camera: unavailable');
          }}
        />
      )}
      {result && <Line label="QR test result">{result}</Line>}
    </Screen>
  );
}

const styles = StyleSheet.create({
  scanner: { height: 280 },
});
