//! Hash and key derivation from spec 00.
//!
//! `H` is BLAKE2s-256. `Extract` and `KDF` are HKDF (RFC 5869) with HMAC
//! (RFC 2104) over BLAKE2s-256. BLAKE2s keyed mode is not used.

use blake2::{Blake2s256, Digest};
use zeroize::{Zeroize, Zeroizing};

/// Output length of `H`, and the length of every key in version 1.
pub const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 64;

/// Output length of `H2` (BLAKE2b-512) used in version 2.
pub const HASH2_LEN: usize = 64;
const BLOCK2_LEN: usize = 128;

/// `H(x)`: BLAKE2s-256.
pub fn hash(x: &[u8]) -> [u8; KEY_LEN] {
    Blake2s256::digest(x).into()
}

/// HMAC (RFC 2104) over BLAKE2s-256, written out so that every buffer this
/// function owns is erased as soon as it has been used: the padded key
/// blocks, the inner hash, and the digests, which are written straight into
/// erasing buffers. The hash crate's own internal state is not erased.
///
/// The result is written into `out`, where the caller will keep it, so a
/// derived key is never returned by value and moved.
fn hmac_into(key: &[u8], parts: &[&[u8]], out: &mut [u8; KEY_LEN]) {
    let mut ipad = Zeroizing::new([0u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0u8; BLOCK_LEN]);
    {
        let mut block = Zeroizing::new([0u8; BLOCK_LEN]);
        if key.len() > BLOCK_LEN {
            let mut hasher = Blake2s256::new();
            hasher.update(key);
            hasher.finalize_into((&mut block[..KEY_LEN]).into());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        for i in 0..BLOCK_LEN {
            ipad[i] = block[i] ^ 0x36;
            opad[i] = block[i] ^ 0x5c;
        }
    }

    let mut inner = Blake2s256::new();
    inner.update(&ipad[..]);
    drop(ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_out = Zeroizing::new([0u8; KEY_LEN]);
    inner.finalize_into((&mut inner_out[..]).into());

    let mut outer = Blake2s256::new();
    outer.update(&opad[..]);
    drop(opad);
    outer.update(&inner_out[..]);
    drop(inner_out);
    outer.finalize_into((&mut out[..]).into());
}

/// `Extract(salt, ikm)`: HKDF-Extract.
pub fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hmac_into(salt, &[ikm], &mut out);
    out
}

/// `KDF(key, label, context, n)`: HKDF-Expand with
/// `info = label || 0x00 || context`, filling `out`.
///
/// # Panics
///
/// Panics if `out` is longer than `255 * 32` bytes, the HKDF limit.
pub fn kdf(key: &[u8; KEY_LEN], label: &str, context: &[u8], out: &mut [u8]) {
    assert!(out.len() <= 255 * KEY_LEN, "HKDF output too long");
    let mut previous = Zeroizing::new([0u8; KEY_LEN]);
    let mut block = Zeroizing::new([0u8; KEY_LEN]);
    for (i, chunk) in out.chunks_mut(KEY_LEN).enumerate() {
        let counter = [(i + 1) as u8];
        let prefix: &[u8] = if i == 0 { &[] } else { &previous[..] };
        hmac_into(key, &[prefix, label.as_bytes(), &[0u8], context, &counter], &mut block);
        chunk.copy_from_slice(&block[..chunk.len()]);
        previous.copy_from_slice(&block[..]);
    }
}

/// The `HKDF(chaining_key, input_key_material, num_outputs)` of the Noise
/// specification (revision 34, section 4.3), for spec 02:
///
/// ```text
/// temp_key = HMAC(chaining_key, input_key_material)
/// output1  = HMAC(temp_key, 0x01)
/// output2  = HMAC(temp_key, output1 || 0x02)
/// output3  = HMAC(temp_key, output2 || 0x03)
/// ```
///
/// This is HKDF with an empty `info`. [`kdf`] cannot express it, because
/// its `info` always holds the `0x00` that separates label from context.
/// Each output is written where the caller will keep it.
///
/// # Panics
///
/// Panics unless one, two or three outputs are asked for.
pub(crate) fn noise_hkdf(chaining_key: &[u8; KEY_LEN], ikm: &[u8], outputs: &mut [&mut [u8; KEY_LEN]]) {
    assert!((1..=3).contains(&outputs.len()), "Noise HKDF gives one to three outputs");
    let mut temp_key = Zeroizing::new([0u8; KEY_LEN]);
    hmac_into(chaining_key, &[ikm], &mut temp_key);
    let mut previous = Zeroizing::new([0u8; KEY_LEN]);
    for (i, output) in outputs.iter_mut().enumerate() {
        let counter = [(i + 1) as u8];
        let prefix: &[u8] = if i == 0 { &[] } else { &previous[..] };
        hmac_into(&temp_key[..], &[prefix, &counter], output);
        previous.copy_from_slice(&output[..]);
    }
}

// ---------------------------------------------------------------------
// Version 2: zeroizing BLAKE2b-512 (RFC 7693) and HKDF-HMAC-BLAKE2b-512

const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Pure-Rust RFC 7693 BLAKE2b-512 state that zeroizes all internal buffers
/// and compression temporaries before returning or dropping.
struct ZeroizingBlake2b512 {
    h: [u64; 8],
    t: [u64; 2],
    buf: [u8; BLOCK2_LEN],
    buflen: usize,
}

impl ZeroizingBlake2b512 {
    fn new() -> Self {
        let mut h = BLAKE2B_IV;
        // Parameter block word 0: digest_len=64, key_len=0, fanout=1, depth=1.
        h[0] ^= 0x0101_0040;
        Self { h, t: [0, 0], buf: [0u8; BLOCK2_LEN], buflen: 0 }
    }

    fn add_len(&mut self, inc: u64) {
        let (lo, carry) = self.t[0].overflowing_add(inc);
        self.t[0] = lo;
        if carry {
            self.t[1] = self.t[1].wrapping_add(1);
        }
    }

    fn compress(&mut self, last: bool) {
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        if last {
            v[14] = !v[14];
        }
        let mut m = [0u64; 16];
        for (i, chunk) in self.buf.chunks_exact(8).enumerate() {
            m[i] = u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
        }
        #[inline(always)]
        fn mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }
        for s in &BLAKE2B_SIGMA {
            mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
        v.zeroize();
        m.zeroize();
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buflen == BLOCK2_LEN {
                self.add_len(BLOCK2_LEN as u64);
                self.compress(false);
                self.buflen = 0;
            }
            let take = (BLOCK2_LEN - self.buflen).min(input.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&input[..take]);
            self.buflen += take;
            input = &input[take..];
        }
    }

    fn finalize_into(mut self, out: &mut [u8; HASH2_LEN]) {
        self.add_len(self.buflen as u64);
        self.buf[self.buflen..].zeroize();
        self.compress(true);
        for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
            chunk.copy_from_slice(&self.h[i].to_le_bytes());
        }
        // `Drop` zeroizes `self.h`, `self.t`, `self.buf`, `self.buflen`.
    }
}

impl Drop for ZeroizingBlake2b512 {
    fn drop(&mut self) {
        self.h.zeroize();
        self.t.zeroize();
        self.buf.zeroize();
        self.buflen.zeroize();
    }
}

/// `H2(x)`: BLAKE2b-512 with zeroized internal state.
pub fn hash2(x: &[u8]) -> [u8; HASH2_LEN] {
    let mut out = [0u8; HASH2_LEN];
    let mut h = ZeroizingBlake2b512::new();
    h.update(x);
    h.finalize_into(&mut out);
    out
}

/// `H2(parts...)`: BLAKE2b-512 over concatenated slices, returning a zeroizing
/// buffer so secret-dependent hashes are erased on drop.
pub fn hash2_parts(parts: &[&[u8]]) -> Zeroizing<[u8; HASH2_LEN]> {
    let mut out = Zeroizing::new([0u8; HASH2_LEN]);
    let mut h = ZeroizingBlake2b512::new();
    for part in parts {
        h.update(part);
    }
    h.finalize_into(&mut out);
    out
}

/// HMAC (RFC 2104) over zeroizing BLAKE2b-512 (block size 128, digest 64).
fn hmac2_into(key: &[u8], parts: &[&[u8]], out: &mut [u8; HASH2_LEN]) {
    let mut ipad = Zeroizing::new([0u8; BLOCK2_LEN]);
    let mut opad = Zeroizing::new([0u8; BLOCK2_LEN]);
    {
        let mut block = Zeroizing::new([0u8; BLOCK2_LEN]);
        if key.len() > BLOCK2_LEN {
            let mut hasher = ZeroizingBlake2b512::new();
            hasher.update(key);
            let mut digested = Zeroizing::new([0u8; HASH2_LEN]);
            hasher.finalize_into(&mut digested);
            block[..HASH2_LEN].copy_from_slice(&digested[..]);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        for i in 0..BLOCK2_LEN {
            ipad[i] = block[i] ^ 0x36;
            opad[i] = block[i] ^ 0x5c;
        }
    }

    let mut inner = ZeroizingBlake2b512::new();
    inner.update(&ipad[..]);
    drop(ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_out = Zeroizing::new([0u8; HASH2_LEN]);
    inner.finalize_into(&mut inner_out);

    let mut outer = ZeroizingBlake2b512::new();
    outer.update(&opad[..]);
    drop(opad);
    outer.update(&inner_out[..]);
    drop(inner_out);
    outer.finalize_into(out);
}

/// `Extract2(salt, ikm)`: HKDF-Extract over HMAC-BLAKE2b-512.
pub fn extract2(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; HASH2_LEN]> {
    let mut out = Zeroizing::new([0u8; HASH2_LEN]);
    hmac2_into(salt, &[ikm], &mut out);
    out
}

/// `KDF2(key, label, context, n)`: HKDF-Expand over HMAC-BLAKE2b-512 with
/// `info = label || 0x00 || context`, filling `out`.
///
/// # Panics
///
/// Panics if `out` is longer than `255 * 64` bytes, the HKDF limit.
pub fn kdf2(key: &[u8], label: &str, context: &[u8], out: &mut [u8]) {
    assert!(out.len() <= 255 * HASH2_LEN, "HKDF-BLAKE2b output too long");
    let mut previous = Zeroizing::new([0u8; HASH2_LEN]);
    let mut block = Zeroizing::new([0u8; HASH2_LEN]);
    for (i, chunk) in out.chunks_mut(HASH2_LEN).enumerate() {
        let counter = [(i + 1) as u8];
        let prefix: &[u8] = if i == 0 { &[] } else { &previous[..] };
        hmac2_into(key, &[prefix, label.as_bytes(), &[0u8], context, &counter], &mut block);
        chunk.copy_from_slice(&block[..chunk.len()]);
        previous.copy_from_slice(&block[..]);
    }
}

/// Noise `HKDF(chaining_key, ikm, num_outputs)` over HMAC-BLAKE2b-512 for v2
/// PQNoise handshakes (spec 02).
///
/// # Panics
///
/// Panics unless one, two or three outputs are asked for.
pub(crate) fn noise_hkdf2(chaining_key: &[u8; HASH2_LEN], ikm: &[u8], outputs: &mut [&mut [u8; HASH2_LEN]]) {
    assert!((1..=3).contains(&outputs.len()), "Noise HKDF gives one to three outputs");
    let mut temp_key = Zeroizing::new([0u8; HASH2_LEN]);
    hmac2_into(chaining_key, &[ikm], &mut temp_key);
    let mut previous = Zeroizing::new([0u8; HASH2_LEN]);
    for (i, output) in outputs.iter_mut().enumerate() {
        let counter = [(i + 1) as u8];
        let prefix: &[u8] = if i == 0 { &[] } else { &previous[..] };
        hmac2_into(&temp_key[..], &[prefix, &counter], output);
        previous.copy_from_slice(&output[..]);
    }
}

/// Version-dispatched KDF: `mdp1 <suffix>` over HKDF-BLAKE2s-256 for v1,
/// `mdp2 <suffix>` over HKDF-BLAKE2b-512 for v2.
#[allow(dead_code)]
pub(crate) fn kdf_versioned(version: u8, key: &[u8; KEY_LEN], suffix: &str, context: &[u8], out: &mut [u8]) {
    if version == 1 {
        let label = format!("mdp1 {suffix}");
        kdf(key, &label, context, out);
    } else {
        let label = format!("mdp2 {suffix}");
        kdf2(key, &label, context, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let mut out = [0u8; KEY_LEN];
        hmac_into(key, parts, &mut out);
        out
    }

    fn hmac2(key: &[u8], parts: &[&[u8]]) -> [u8; HASH2_LEN] {
        let mut out = [0u8; HASH2_LEN];
        hmac2_into(key, parts, &mut out);
        out
    }

    #[test]
    fn hash_matches_rfc_7693_empty_input() {
        assert_eq!(
            hex::encode(hash(b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
    }

    #[test]
    fn hmac_matches_python_hmac_blake2s() {
        // hmac.new(key, msg, hashlib.blake2s).hexdigest() for these inputs.
        assert_eq!(
            hex::encode(&hmac(b"key", &[b"The quick brown fox ", b"jumps over the lazy dog"])[..]),
            "f93215bb90d4af4c3061cd932fb169fb8bb8a91d0b4022baea1271e1323cd9a0"
        );
        let long_key = [0xaau8; 100];
        assert_eq!(
            hex::encode(&hmac(&long_key, &[b"msg"])[..]),
            "64192ffa718e85e52bac5e8a85ae5cb500c0fb5eb96a422499e803a7e0f4fc1e"
        );
    }

    #[test]
    fn noise_hkdf_matches_python_hmac_blake2s() {
        // t = HMAC(ck, ikm); o1 = HMAC(t, 01); o2 = HMAC(t, o1 || 02);
        // o3 = HMAC(t, o2 || 03), with Python's hmac and hashlib.blake2s.
        let ck: [u8; KEY_LEN] = core::array::from_fn(|i| i as u8);
        let (mut a, mut b, mut c) = ([0u8; KEY_LEN], [0u8; KEY_LEN], [0u8; KEY_LEN]);
        noise_hkdf(&ck, b"input key material", &mut [&mut a, &mut b, &mut c]);
        assert_eq!(hex::encode(a), "93e2a65883e34ac95485f5d0aa4b09163a4e944dab8cf9406d3a138e362851c6");
        assert_eq!(hex::encode(b), "dd6fae42afdb2a41170f44dc5b885ec4cfd17c8dd324d38b390c548630dd0a83");
        assert_eq!(hex::encode(c), "4125e0adfa9b7e736615e99dde6f3f0b64b949d8b480e82cab2e685dc286e45d");
        // Empty input key material, two outputs: what `Split()` computes.
        noise_hkdf(&ck, b"", &mut [&mut a, &mut b]);
        assert_eq!(hex::encode(a), "7a38c34bf2b8738d7374ca77c44ecb309a11d2b2528304fa86052c365e722624");
        assert_eq!(hex::encode(b), "1a17621f346abdc520746a9fb64d8eb03231d674fc15687537b0780fd9c060fd");
    }

    #[test]
    fn kdf_multi_block_extends_single_block() {
        let key = [7u8; KEY_LEN];
        let mut short = [0u8; 32];
        let mut long = [0u8; 80];
        kdf(&key, "mdp1 test", b"ctx", &mut short);
        kdf(&key, "mdp1 test", b"ctx", &mut long);
        assert_eq!(short[..], long[..32]);
        assert_ne!(long[..32], long[32..64]);
    }

    #[test]
    fn label_and_context_are_separated() {
        let key = [7u8; KEY_LEN];
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        kdf(&key, "ab", b"c", &mut a);
        kdf(&key, "a", b"bc", &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn blake2b_matches_rfc7693_and_blake2_crate() {
        assert_eq!(
            hex::encode(hash2(b"")),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        assert_eq!(
            hex::encode(hash2(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        for len in [0usize, 1, 63, 64, 127, 128, 129, 255, 256, 257, 1000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let reference: [u8; HASH2_LEN] = blake2::Blake2b512::digest(&data).into();
            assert_eq!(hash2(&data), reference, "mismatch at len={len}");
            assert_eq!(
                *hash2_parts(&[&data[..len / 2], &data[len / 2..]]),
                reference,
                "hash2_parts mismatch at len={len}"
            );
        }
    }

    #[test]
    fn hmac2_matches_python_hmac_blake2b() {
        assert_eq!(
            hex::encode(hmac2(b"key", &[b"The quick brown fox ", b"jumps over the lazy dog"])),
            "92294f92c0dfb9b00ec9ae8bd94d7e7d8a036b885a499f149dfe2fd2199394aaaf6b8894a1730cccb2cd050f9bcf5062a38b51b0dab33207f8ef35ae2c9df51b"
        );
        let long_key = [0xaau8; 200];
        assert_eq!(
            hex::encode(hmac2(&long_key, &[b"msg"])),
            "258db3ea8840fdb8b6445a7daaa7084d4080cee65fe4123a7d54875f96309d887993b76663c6fe20458e1c2846230aa64871ca370ea3034c8cce15a7fbe2b967"
        );
    }

    #[test]
    fn noise_hkdf2_matches_python_hmac_blake2b() {
        let ck: [u8; HASH2_LEN] = core::array::from_fn(|i| i as u8);
        let (mut a, mut b, mut c) = ([0u8; HASH2_LEN], [0u8; HASH2_LEN], [0u8; HASH2_LEN]);
        noise_hkdf2(&ck, b"input key material", &mut [&mut a, &mut b, &mut c]);
        assert_eq!(
            hex::encode(a),
            "a94ec1ceaa5ac0280eafc97980003e4019176e4bf7c914c45fb0bbda0b22a9954d01f3697bbf32817ed0fccbf6dd1ebd24c0b05611051e63dc56e131af4f7c10"
        );
        assert_eq!(
            hex::encode(b),
            "f9d83f6c5d34695529eb8e35c8a2ed78658092e7c3b38fdf0cea2a2096b6f6e542af644e298508f37da08860db285a8ad4b604c1f160f23356df6b28c183508d"
        );
        assert_eq!(
            hex::encode(c),
            "bb6f14b645bac5dd79c98ce583e3357b43b431c22400c9b79d690c1d2fe2d391ab8372b0b08553b56e802dc6badace75398c1b8a973d0aab18d857d431c3a48f"
        );
        noise_hkdf2(&ck, b"", &mut [&mut a, &mut b]);
        assert_eq!(
            hex::encode(a),
            "03be0946afb62e33dcc2e8cb76dfad47663d284d81c0bde963f32a283dede221be2b9e3a86fa82934234d2a6ed331fb664a3e670252b9454da9ed2567b435e11"
        );
        assert_eq!(
            hex::encode(b),
            "8481b385940ea1ddc1e37243d34e6a00d9e35fe86844b75be2f9d084efcbf4a9d18c764645baf5262707efcb490c9ddfcc81c78ff75e1e727428f05b9fee857f"
        );
    }

    #[test]
    fn kdf2_multi_block_and_separation() {
        let key = [9u8; HASH2_LEN];
        let mut short = [0u8; 32];
        let mut long = [0u8; 140];
        kdf2(&key, "mdp2 test", b"ctx", &mut short);
        kdf2(&key, "mdp2 test", b"ctx", &mut long);
        assert_eq!(short[..], long[..32]);
        assert_ne!(long[..64], long[64..128]);
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        kdf2(&key, "ab", b"c", &mut a);
        kdf2(&key, "a", b"bc", &mut b);
        assert_ne!(a, b);
    }
}
