"""Pure-Python FIPS 203 ML-KEM-1024 reference implementation (stdlib only).

Used by MDP v2 independent test vector generators so they share zero code with
the Rust `ml-kem` crate in `ref/`.

Parameters (FIPS 203 Table 2, ML-KEM-1024):
  n = 256, q = 3329, k = 4, eta1 = 2, eta2 = 2, du = 11, dv = 5
  ek = 1568 B, dk = 3168 B, ct = 1568 B, seed = 64 B, ss = 32 B
"""
import hashlib
import hmac

N = 256
Q = 3329
K = 4
ETA1 = 2
ETA2 = 2
DU = 11
DV = 5

EK_LEN = 384 * K + 32          # 1568
DK_PKE_LEN = 384 * K           # 1536
DK_LEN = 768 * K + 96          # 3168
CT_LEN = 32 * (DU * K + DV)    # 1568
SEED_LEN = 64
SS_LEN = 32


def _bit_rev_7(x: int) -> int:
    r = 0
    for i in range(7):
        r = (r << 1) | ((x >> i) & 1)
    return r


ZETAS = [pow(17, _bit_rev_7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bit_rev_7(i) + 1, Q) for i in range(128)]


def _h(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _j(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def _g(data: bytes) -> tuple[bytes, bytes]:
    out = hashlib.sha3_512(data).digest()
    return out[:32], out[32:]


def _prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _compress(d: int, x: int) -> int:
    return (((x << d) + Q // 2) // Q) & ((1 << d) - 1)


def _decompress(d: int, y: int) -> int:
    return (Q * y + (1 << (d - 1))) >> d


def _bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for j in range(8):
            bits.append((byte >> j) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i >> 3] |= bit << (i & 7)
    return bytes(out)


def byte_encode(d: int, f: list[int]) -> bytes:
    bits: list[int] = []
    mask = (1 << d) - 1 if d < 12 else 0xFFFF
    for a in f:
        v = a & mask
        for j in range(d):
            bits.append((v >> j) & 1)
    return _bits_to_bytes(bits)


def byte_decode(d: int, data: bytes) -> list[int]:
    bits = _bytes_to_bits(data)
    m = (1 << d) if d < 12 else Q
    out = []
    for i in range(N):
        val = 0
        for j in range(d):
            val |= bits[i * d + j] << j
        out.append(val % m)
    return out


def byte_decode_12_strict(data: bytes) -> list[int]:
    """FIPS 203 ByteDecode_12 with modulus check (< q) for ek validation."""
    bits = _bytes_to_bits(data)
    out = []
    for i in range(N):
        val = 0
        for j in range(12):
            val |= bits[i * 12 + j] << j
        if val >= Q:
            raise ValueError(f"coefficient {val} >= {Q}")
        out.append(val)
    return out


def sample_ntt(rho: bytes, i: int, j: int) -> list[int]:
    # Request plenty of bytes from SHAKE-128 (3 bytes yields ~1.58 valid coeffs; 840 B is almost always enough, loop to be exact).
    buf = hashlib.shake_128(rho + bytes([i, j])).digest(1024)
    a: list[int] = []
    pos = 0
    while len(a) < N:
        if pos + 3 > len(buf):
            buf = hashlib.shake_128(rho + bytes([i, j])).digest(len(buf) * 2)
        b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def sample_poly_cbd(eta: int, b: bytes) -> list[int]:
    bits = _bytes_to_bits(b)
    f = []
    for i in range(N):
        base = 2 * i * eta
        x = sum(bits[base : base + eta])
        y = sum(bits[base + eta : base + 2 * eta])
        f.append((x - y) % Q)
    return f


def ntt(f: list[int]) -> list[int]:
    a = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def ntt_inv(f_hat: list[int]) -> list[int]:
    a = list(f_hat)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
        length *= 2
    return [(x * 3303) % Q for x in a]


def multiply_ntts(f_hat: list[int], g_hat: list[int]) -> list[int]:
    h_hat = [0] * N
    for i in range(128):
        a0, a1 = f_hat[2 * i], f_hat[2 * i + 1]
        b0, b1 = g_hat[2 * i], g_hat[2 * i + 1]
        gamma = GAMMAS[i]
        h_hat[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        h_hat[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h_hat


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _kpke_keygen(d: bytes) -> tuple[bytes, bytes]:
    rho, sigma = _g(d + bytes([K]))
    n_ctr = 0
    a_hat = [[sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]
    s = []
    for _ in range(K):
        s.append(sample_poly_cbd(ETA1, _prf(ETA1, sigma, n_ctr)))
        n_ctr += 1
    e = []
    for _ in range(K):
        e.append(sample_poly_cbd(ETA1, _prf(ETA1, sigma, n_ctr)))
        n_ctr += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(K):
        acc = e_hat[i]
        for j in range(K):
            acc = _poly_add(acc, multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)
    ek_pke = b"".join(byte_encode(12, p) for p in t_hat) + rho
    dk_pke = b"".join(byte_encode(12, p) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    if len(ek_pke) != EK_LEN:
        raise ValueError("bad ek length")
    t_hat = [byte_decode_12_strict(ek_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    rho = ek_pke[384 * K :]
    n_ctr = 0
    a_hat = [[sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]
    y = []
    for _ in range(K):
        y.append(sample_poly_cbd(ETA1, _prf(ETA1, r, n_ctr)))
        n_ctr += 1
    e1 = []
    for _ in range(K):
        e1.append(sample_poly_cbd(ETA2, _prf(ETA2, r, n_ctr)))
        n_ctr += 1
    e2 = sample_poly_cbd(ETA2, _prf(ETA2, r, n_ctr))
    y_hat = [ntt(p) for p in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _poly_add(acc, multiply_ntts(a_hat[j][i], y_hat[j]))
        u.append(_poly_add(ntt_inv(acc), e1[i]))
    mu = [_decompress(1, bit) for bit in byte_decode(1, m)]
    acc = [0] * N
    for j in range(K):
        acc = _poly_add(acc, multiply_ntts(t_hat[j], y_hat[j]))
    v = _poly_add(_poly_add(ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode(DU, [_compress(DU, x) for x in poly]) for poly in u)
    c2 = byte_encode(DV, [_compress(DV, x) for x in v])
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, c: bytes) -> bytes:
    u_len = 32 * DU * K
    c1, c2 = c[:u_len], c[u_len:]
    u = [[_decompress(DU, x) for x in byte_decode(DU, c1[32 * DU * i : 32 * DU * (i + 1)])] for i in range(K)]
    v = [_decompress(DV, x) for x in byte_decode(DV, c2)]
    s_hat = [byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    acc = [0] * N
    for j in range(K):
        acc = _poly_add(acc, multiply_ntts(s_hat[j], ntt(u[j])))
    w = _poly_sub(v, ntt_inv(acc))
    return byte_encode(1, [_compress(1, x) for x in w])


def keygen(seed: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 ML-KEM.KeyGen_internal(d, z) where seed = d(32) || z(32)."""
    if len(seed) != SEED_LEN:
        raise ValueError("seed must be 64 bytes")
    d, z = seed[:32], seed[32:]
    ek_pke, dk_pke = _kpke_keygen(d)
    ek = ek_pke
    dk = dk_pke + ek + _h(ek) + z
    assert len(ek) == EK_LEN and len(dk) == DK_LEN
    return ek, dk


def encaps(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 ML-KEM.Encaps_internal(ek, m). Returns (ct, ss)."""
    if len(ek) != EK_LEN or len(m) != 32:
        raise ValueError("bad ek or m length")
    k_val, r = _g(m + _h(ek))
    ct = _kpke_encrypt(ek, m, r)
    assert len(ct) == CT_LEN and len(k_val) == SS_LEN
    return ct, k_val


def decaps(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 ML-KEM.Decaps_internal(dk, ct) with implicit rejection."""
    if len(dk) != DK_LEN or len(ct) != CT_LEN:
        raise ValueError("bad dk or ct length")
    dk_pke = dk[:DK_PKE_LEN]
    ek_pke = dk[DK_PKE_LEN : DK_PKE_LEN + EK_LEN]
    h = dk[DK_PKE_LEN + EK_LEN : DK_PKE_LEN + EK_LEN + 32]
    z = dk[DK_PKE_LEN + EK_LEN + 32 :]
    m_prime = _kpke_decrypt(dk_pke, ct)
    k_prime, r_prime = _g(m_prime + h)
    k_bar = _j(z + ct)
    c_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    return k_prime if hmac.compare_digest(ct, c_prime) else k_bar


def self_check() -> None:
    seed = bytes(range(SEED_LEN))
    m = bytes(range(0x80, 0xA0))
    ek, dk = keygen(seed)
    ct, ss_e = encaps(ek, m)
    ss_d = decaps(dk, ct)
    assert ss_e == ss_d, "encaps/decaps mismatch"
    bad_ct = bytearray(ct)
    bad_ct[0] ^= 1
    ss_rej = decaps(dk, bytes(bad_ct))
    assert ss_rej == _j(seed[32:] + bytes(bad_ct)), "implicit rejection mismatch"
    assert ss_rej != ss_e


if __name__ == "__main__":
    self_check()
    print("mlkem1024.py self-check passed")
