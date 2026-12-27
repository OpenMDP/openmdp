/**
 * Spec 01, "Encodings": a pairing payload's QR code is one byte-mode segment
 * holding exactly the payload bytes, with no ECI.
 */
import { describe, expect, it } from '@jest/globals';

import { qrCode } from './QrCode';

describe('qrCode', () => {
  it('is one byte-mode segment holding exactly the bytes 0x00..0xFF', () => {
    const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
    const code = qrCode(bytes);
    expect(code.segments).toHaveLength(1);
    const [segment] = code.segments as unknown as { mode: { id: string }; data: Uint8Array }[];
    expect(segment.mode.id).toBe('Byte');
    expect(Array.from(segment.data)).toEqual(Array.from(bytes));
  });

  it('keeps a short payload exact, with error correction M', () => {
    const bytes = new Uint8Array([0, 10, 13, 32, 255]);
    const code = qrCode(bytes);
    const [segment] = code.segments as unknown as { mode: { id: string }; data: Uint8Array }[];
    expect(Array.from(segment.data)).toEqual([0, 10, 13, 32, 255]);
    expect(code.errorCorrectionLevel.bit).toBe(0);
  });

  it('uses error correction L for a v2 post-quantum offer payload (1605 bytes)', () => {
    const bytes = Uint8Array.from({ length: 1605 }, (_, i) => i & 0xff);
    const code = qrCode(bytes);
    expect(code.segments).toHaveLength(1);
    const [segment] = code.segments as unknown as { mode: { id: string }; data: Uint8Array }[];
    expect(segment.mode.id).toBe('Byte');
    expect(Array.from(segment.data)).toEqual(Array.from(bytes));
    // qrcode errorCorrectionLevel bits: L = 1, M = 0, Q = 3, H = 2.
    expect(code.errorCorrectionLevel.bit).toBe(1);
  });
});
