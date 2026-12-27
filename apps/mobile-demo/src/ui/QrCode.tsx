/**
 * A QR code for raw bytes, as spec 01 ("Encodings") requires of a pairing
 * payload: one byte-mode segment holding exactly the bytes, no ECI. The
 * `qrcode` package builds the matrix (it adds no ECI unless asked); this
 * draws it with plain views, one per run of dark modules, on a white quiet
 * zone of four modules.
 */
import { useMemo } from 'react';
import { PixelRatio, StyleSheet, View } from 'react-native';
import { create } from 'qrcode';

const QUIET = 4;

/** The code for `bytes`: one byte-mode segment holding exactly them, no ECI.
 * Uses error correction level 'L' for large v2 post-quantum payloads (> 400 B)
 * so a 1,605–1,669 B payload fits in a single QR Version 30-L code. */
export function qrCode(bytes: Uint8Array) {
  return create([{ data: bytes, mode: 'byte' }], { errorCorrectionLevel: bytes.length > 400 ? 'L' : 'M' });
}

export function QrCode({ bytes, size, label }: { bytes: Uint8Array; size: number; label: string }) {
  const matrix = useMemo(() => qrCode(bytes).modules, [bytes]);
  const count = matrix.size + 2 * QUIET;
  // Whole device pixels per module, so every edge is sharp for a camera.
  const cell = Math.max(1, Math.floor(PixelRatio.getPixelSizeForLayoutSize(size) / count)) / PixelRatio.get();

  const runs = useMemo(() => {
    const out: { row: number; col: number; length: number }[] = [];
    for (let row = 0; row < matrix.size; row++) {
      for (let col = 0; col < matrix.size; col++) {
        if (!matrix.get(row, col)) continue;
        const start = col;
        while (col + 1 < matrix.size && matrix.get(row, col + 1)) col++;
        out.push({ row, col: start, length: col - start + 1 });
      }
    }
    return out;
  }, [matrix]);

  return (
    <View style={[styles.code, { width: cell * count, height: cell * count }]} accessibilityLabel={label}>
      {runs.map(({ row, col, length }) => (
        <View
          key={`${row}:${col}`}
          style={[styles.dark, { top: (row + QUIET) * cell, left: (col + QUIET) * cell, width: length * cell, height: cell }]}
        />
      ))}
    </View>
  );
}

const styles = StyleSheet.create({
  code: { backgroundColor: '#fff', alignSelf: 'center' },
  dark: { position: 'absolute', backgroundColor: '#000' },
});
