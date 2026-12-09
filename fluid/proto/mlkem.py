"""
mlkem.py: ML-KEM (FIPS 203), pure Python, hashlib only.

RESEARCH CODE. Correctness has been tested against the NIST ACVP vectors, but:
  * it is NOT constant time (Python integers, branches) → no side-channel protection;
  * it does not wipe memory.
In production an audited implementation (e.g. liboqs, BoringSSL) must be used.

The algorithm numbers are the same as in FIPS 203 (August 2024).
"""
import hashlib, secrets

Q, N_, ZETA = 3329, 256, 17
PARAMS = {  # k, eta1, eta2, du, dv
    "ML-KEM-512":  (2, 3, 2, 10, 4),
    "ML-KEM-768":  (3, 2, 2, 10, 4),
    "ML-KEM-1024": (4, 2, 2, 11, 5),
}

# ---------------------------------------------------------------- symmetric primitives (4.1)
def H(s): return hashlib.sha3_256(s).digest()
def J(s): return hashlib.shake_256(s).digest(32)
def G(s):
    d = hashlib.sha3_512(s).digest()
    return d[:32], d[32:]
def PRF(eta, s, b): return hashlib.shake_256(s + bytes([b])).digest(64 * eta)

# ---------------------------------------------------------------- NTT constants (4.3)
def _bitrev7(i): return int(f"{i:07b}"[::-1], 2)
ZETAS = [pow(ZETA, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * _bitrev7(i) + 1, Q) for i in range(128)]

# ---------------------------------------------------------------- encoding (4.2.1)
def bits_to_bytes(b):
    out = bytearray(len(b) // 8)
    for i, bit in enumerate(b):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)

def bytes_to_bits(B):
    return [(B[i // 8] >> (i % 8)) & 1 for i in range(8 * len(B))]

def byte_encode(F, d):                                  # Alg. 5
    b = []
    for a in F:
        b.extend((a >> j) & 1 for j in range(d))
    return bits_to_bytes(b)

def byte_decode(B, d):                                  # Alg. 6
    b = bytes_to_bits(B)
    m = (1 << d) if d < 12 else Q
    return [sum(b[i * d + j] << j for j in range(d)) % m for i in range(N_)]

def compress(x, d): return ((x << d) + Q // 2) // Q % (1 << d)
def decompress(y, d): return (y * Q + (1 << (d - 1))) >> d

# ---------------------------------------------------------------- sampling (4.2.2)
def sample_ntt(B):                                      # Alg. 7
    xof = hashlib.shake_128(B).digest(840)              # extended if it is not enough
    a, j, pos = [], 0, 0
    while j < N_:
        if pos + 3 > len(xof):
            xof = hashlib.shake_128(B).digest(2 * len(xof))
        C = xof[pos:pos + 3]; pos += 3
        d1 = C[0] + 256 * (C[1] % 16)
        d2 = C[1] // 16 + 16 * C[2]
        if d1 < Q:
            a.append(d1); j += 1
        if d2 < Q and j < N_:
            a.append(d2); j += 1
    return a

def sample_cbd(B, eta):                                 # Alg. 8
    b = bytes_to_bits(B)
    f = []
    for i in range(N_):
        x = sum(b[2 * i * eta + j] for j in range(eta))
        y = sum(b[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f

# ---------------------------------------------------------------- NTT (4.3)
def ntt(f):                                             # Alg. 9
    f = list(f); i = 1; ln = 128
    while ln >= 2:
        for start in range(0, N_, 2 * ln):
            z = ZETAS[i]; i += 1
            for j in range(start, start + ln):
                t = z * f[j + ln] % Q
                f[j + ln] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        ln //= 2
    return f

def intt(f):                                            # Alg. 10
    f = list(f); i = 127; ln = 2
    while ln <= 128:
        for start in range(0, N_, 2 * ln):
            z = ZETAS[i]; i -= 1
            for j in range(start, start + ln):
                t = f[j]
                f[j] = (t + f[j + ln]) % Q
                f[j + ln] = z * (f[j + ln] - t) % Q
        ln *= 2
    return [x * 3303 % Q for x in f]

def mul_ntt(f, g):                                      # Alg. 11, 12
    h = [0] * N_
    for i in range(128):
        a0, a1, b0, b1, gm = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1], GAMMAS[i]
        h[2 * i] = (a0 * b0 + a1 * b1 * gm) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h

def padd(f, g): return [(x + y) % Q for x, y in zip(f, g)]
def psub(f, g): return [(x - y) % Q for x, y in zip(f, g)]

# ---------------------------------------------------------------- K-PKE (5)
def _matrix(rho, k):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]

def kpke_keygen(d, ps):                                 # Alg. 13
    k, eta1, _, _, _ = PARAMS[ps]
    rho, sigma = G(d + bytes([k]))
    A = _matrix(rho, k); n = 0
    s = []
    for _ in range(k):
        s.append(sample_cbd(PRF(eta1, sigma, n), eta1)); n += 1
    e = []
    for _ in range(k):
        e.append(sample_cbd(PRF(eta1, sigma, n), eta1)); n += 1
    sh, eh = [ntt(x) for x in s], [ntt(x) for x in e]
    th = []
    for i in range(k):
        acc = eh[i]
        for j in range(k):
            acc = padd(acc, mul_ntt(A[i][j], sh[j]))
        th.append(acc)
    ek = b"".join(byte_encode(t, 12) for t in th) + rho
    dk = b"".join(byte_encode(x, 12) for x in sh)
    return ek, dk

def kpke_encrypt(ek, m, r, ps):                         # Alg. 14
    k, eta1, eta2, du, dv = PARAMS[ps]
    th = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
    rho = ek[384 * k:]
    A = _matrix(rho, k); n = 0
    y = []
    for _ in range(k):
        y.append(sample_cbd(PRF(eta1, r, n), eta1)); n += 1
    e1 = []
    for _ in range(k):
        e1.append(sample_cbd(PRF(eta2, r, n), eta2)); n += 1
    e2 = sample_cbd(PRF(eta2, r, n), eta2)
    yh = [ntt(x) for x in y]
    u = []
    for i in range(k):
        acc = [0] * N_
        for j in range(k):
            acc = padd(acc, mul_ntt(A[j][i], yh[j]))   # Â^T
        u.append(padd(intt(acc), e1[i]))
    mu = [decompress(b, 1) for b in byte_decode(m, 1)]
    acc = [0] * N_
    for i in range(k):
        acc = padd(acc, mul_ntt(th[i], yh[i]))
    v = padd(padd(intt(acc), e2), mu)
    c1 = b"".join(byte_encode([compress(x, du) for x in ui], du) for ui in u)
    c2 = byte_encode([compress(x, dv) for x in v], dv)
    return c1 + c2

def kpke_decrypt(dk, c, ps):                            # Alg. 15
    k, _, _, du, dv = PARAMS[ps]
    c1, c2 = c[:32 * du * k], c[32 * du * k:]
    u = [[decompress(x, du) for x in byte_decode(c1[32 * du * i:32 * du * (i + 1)], du)]
         for i in range(k)]
    v = [decompress(x, dv) for x in byte_decode(c2, dv)]
    sh = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(k)]
    acc = [0] * N_
    for i in range(k):
        acc = padd(acc, mul_ntt(sh[i], ntt(u[i])))
    w = psub(v, intt(acc))
    return byte_encode([compress(x, 1) for x in w], 1)

# ---------------------------------------------------------------- ML-KEM (6, 7)
def keygen_internal(d, z, ps):                          # Alg. 16
    ek, dkp = kpke_keygen(d, ps)
    return ek, dkp + ek + H(ek) + z

def encaps_internal(ek, m, ps):                         # Alg. 17
    K, r = G(m + H(ek))
    return K, kpke_encrypt(ek, m, r, ps)

def decaps_internal(dk, c, ps):                         # Alg. 18
    k = PARAMS[ps][0]
    dkp, ekp = dk[:384 * k], dk[384 * k:768 * k + 32]
    h, z = dk[768 * k + 32:768 * k + 64], dk[768 * k + 64:]
    m2 = kpke_decrypt(dkp, c, ps)
    K2, r2 = G(m2 + h)
    Kbar = J(z + c)
    c2 = kpke_encrypt(ekp, m2, r2, ps)
    return K2 if c2 == c else Kbar                      # implicit rejection

def check_ek(ek, ps):                                   # 7.2 input check
    k = PARAMS[ps][0]
    if len(ek) != 384 * k + 32:
        return False
    for i in range(k):
        blk = ek[384 * i:384 * (i + 1)]
        if byte_encode(byte_decode(blk, 12), 12) != blk:
            return False
    return True

def check_dk(dk, ps):                                   # 7.3 input check
    k = PARAMS[ps][0]
    if len(dk) != 768 * k + 96:
        return False
    return H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]

def keygen(ps="ML-KEM-768"):                            # Alg. 19
    return keygen_internal(secrets.token_bytes(32), secrets.token_bytes(32), ps)

def encaps(ek, ps="ML-KEM-768"):                        # Alg. 20
    if not check_ek(ek, ps):
        raise ValueError("invalid encapsulation key")
    return encaps_internal(ek, secrets.token_bytes(32), ps)

def decaps(dk, c, ps="ML-KEM-768"):                     # Alg. 21
    k, _, _, du, dv = PARAMS[ps]
    if len(c) != 32 * (du * k + dv) or not check_dk(dk, ps):
        raise ValueError("invalid input")
    return decaps_internal(dk, c, ps)
