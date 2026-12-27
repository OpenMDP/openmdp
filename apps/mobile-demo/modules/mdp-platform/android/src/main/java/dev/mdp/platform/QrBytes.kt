package dev.mdp.platform

import android.graphics.Bitmap
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.ResultMetadataType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Reads a pairing payload out of a QR code: the raw bytes of its byte-mode
 * segment, never a decoded string (spec 01, "Encodings"). A payload is
 * arbitrary bytes (a public key among them), so a scanner that hands back
 * text would corrupt it. That is why the app has its own scanner: the
 * common React Native scanners return text only.
 *
 * A code counts only if its data is exactly one non-empty byte-mode
 * segment, with no ECI and no other segment (spec 01, "Encodings").
 * Whether those bytes are a valid payload is the node's to decide.
 */
object QrBytes {
  private val hints = mapOf(DecodeHintType.TRY_HARDER to true)

  /** The byte segment's bytes, or `null` if there is no QR code that is exactly one. */
  fun decode(source: LuminanceSource): ByteArray? {
    val result = try {
      QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints)
    } catch (_: ReaderException) {
      return null
    }
    @Suppress("UNCHECKED_CAST")
    val segments = result.resultMetadata?.get(ResultMetadataType.BYTE_SEGMENTS) as? List<ByteArray>
    val bytes = segments?.singleOrNull() ?: return null
    // A payload is never empty, and an empty segment is where the two
    // character-count widths below could both seem to fit.
    if (bytes.isEmpty()) return null
    // BYTE_SEGMENTS lists byte segments only: an ECI or another segment
    // next to this one would not show there. So check the data codewords
    // (ZXing's `rawBytes`) themselves.
    val raw = result.rawBytes ?: return null
    return if (onlyByteSegment(raw, bytes.size)) bytes else null
  }

  /**
   * Whether the data codewords `raw` are one byte-mode segment of `n` bytes
   * and nothing else: the mode indicator 0100, the character count, the
   * bytes, then a terminator (0000) or the end of the data.
   */
  private fun onlyByteSegment(raw: ByteArray, n: Int): Boolean {
    fun bits(from: Int, count: Int): Int? {
      if (from + count > raw.size * 8) return null
      var v = 0
      for (i in from until from + count) v = (v shl 1) or ((raw[i / 8].toInt() shr (7 - i % 8)) and 1)
      return v
    }
    if (bits(0, 4) != 0b0100) return false
    // The character count is 8 bits in versions 1 to 9 and 16 bits in 10 to 40.
    return listOf(8, 16).any { cc -> bits(4, cc) == n && bits(4 + cc + 8 * n, 4).let { it == null || it == 0 } }
  }

  /** The same, from a still image (used to test the decoder on a known image). */
  fun decode(bitmap: Bitmap): ByteArray? {
    val pixels = IntArray(bitmap.width * bitmap.height)
    bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
    return decode(RGBLuminanceSource(bitmap.width, bitmap.height, pixels))
  }
}
