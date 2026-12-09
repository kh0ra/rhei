"""
rhei.py: Rhei, a dialectic KEM with an adaptive threshold (prototype v0.2)

In every epoch the session secret S is shared with k_x-of-n Shamir; each share is
encapsulated under a structurally different KEM family. k_x is computed by a
deterministic rule from chained status bulletins signed by a board of authorities:
the smallest usable threshold whose residual break depth is still tau*. The Hedge
learner of v0.1 is kept as a baseline only.

RESEARCH CODE. The ML-KEM component is real (FIPS 203, NIST ACVP 240/240).
FrodoKEM, sntrup761, HQC and Classic McEliece are real components through liboqs
(oqs_components.py; official vectors in check/kat_oqs.py). The isogeny component is
abstracted as an ideal KEM. With RHEI_IDEAL=1 the liboqs components become ideal too.
Not constant time.
"""
from __future__ import annotations
import hashlib, itertools, math, os, secrets
from dataclasses import dataclass, field
import mlkem, hashsig

IDEAL_ONLY = os.environ.get("RHEI_IDEAL") == "1"
if not IDEAL_ONLY:
    try:
        import oqs_components
    except ImportError as missing:
        raise ImportError(
            "liboqs-python not found. Run with the project virtual environment for real "
            "components (../.venv/bin/python), or set RHEI_IDEAL=1 for ideal components only."
        ) from missing

# ------------------------------------------------------------------ helpers
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
def encode(*parts):
    out = bytearray()
    for p in parts:
        if isinstance(p, (bytes, bytearray)):
            tag, body = b"b", bytes(p)
        elif isinstance(p, bool):
            raise TypeError("bool is not an encodable hash input")
        elif isinstance(p, int):
            tag, body = b"i", str(p).encode("ascii")
        elif isinstance(p, str):
            tag, body = b"s", p.encode("utf-8")
        elif isinstance(p, (tuple, list)):
            tag, body = b"l", encode(*p)
        else:
            raise TypeError(f"not an encodable hash input: {type(p).__name__}")
        out += tag + len(body).to_bytes(8, "big") + body
    return bytes(out)
def shake(*parts, n=32):
    return hashlib.shake_256(encode(*parts)).digest(n)
class ShakeStream:
    def __init__(self, seed):
        self._xof = hashlib.shake_256(seed)
        self._offset = 0
    def read(self, length):
        out = self._xof.digest(self._offset + length)[self._offset:]
        self._offset += length
        return out
def sha3(*parts):
    return hashlib.sha3_256(encode(*parts)).digest()

# ------------------------------------------------------------------ GF(256) Shamir
def _gmul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a <<= 1
        if a & 0x100: a ^= 0x11B
        b >>= 1
    return r
def _ginv(a):
    r = 1
    for _ in range(254): r = _gmul(r, a)
    return r
def shamir_split(secret, t, n, coeffs=None):
    if coeffs is None:
        coeffs = [secrets.token_bytes(len(secret)) for _ in range(t - 1)]
    out = []
    for j in range(1, n + 1):
        s, xp = bytearray(secret), 1
        for co in coeffs:
            xp = _gmul(xp, j)
            for q in range(len(s)): s[q] ^= _gmul(co[q], xp)
        out.append(bytes(s))
    return out
def shamir_recover(pts):
    xs = list(pts); L = len(pts[xs[0]]); out = bytearray(L)
    for xi in xs:
        num = den = 1
        for xj in xs:
            if xj != xi: num = _gmul(num, xj); den = _gmul(den, xi ^ xj)
        lam = _gmul(num, _ginv(den))
        for q in range(L): out[q] ^= _gmul(pts[xi][q], lam)
    return bytes(out)

# ------------------------------------------------------------------ component KEMs
BREAK_LOG = []   # simulation: encapsulated keys of broken families go to the adversary

class MLKEMComponent:
    real = True
    def __init__(self, ps="ML-KEM-768"): self.name = ps
    def keygen(self): return mlkem.keygen(self.name)
    def encaps(self, pk): return mlkem.encaps(pk, self.name)
    def decaps(self, sk, c): return mlkem.decaps(sk, c, self.name)
    def encaps_derand(self, pk, read):
        if not mlkem.check_ek(pk, self.name):
            raise ValueError("invalid encapsulation key")
        return mlkem.encaps_internal(pk, read(32), self.name)

class IdealComponent:
    """Ideal KEM: the encapsulated key is known only to the sk holder unless the family is broken."""
    real = False
    _store = {}
    def __init__(self, name): self.name = name
    def keygen(self):
        h = secrets.token_bytes(16); return h, h
    def encaps(self, pk):
        K, c = secrets.token_bytes(32), secrets.token_bytes(32)
        IdealComponent._store[(pk, c)] = K
        return K, c
    def decaps(self, sk, c):
        return IdealComponent._store.get((sk, c), shake(b"reject", sk, c))  # implicit rejection
    def encaps_derand(self, pk, read):
        coins = read(32)
        K, c = shake(b"ideal-key", pk, coins), shake(b"ideal-ct", pk, coins)
        IdealComponent._store[(pk, c)] = K
        return K, c

def _liboqs_component(name):
    return IdealComponent(name) if IDEAL_ONLY else oqs_components.OQSComponent(name)

# Structure axis: the kill set of each family (known discovery events)
PORTFOLIO = [
    (MLKEMComponent("ML-KEM-768"), {"generic-lattice", "module/cyclic-structure"}),
    (_liboqs_component("FrodoKEM-976-SHAKE"), {"generic-lattice"}),
    (_liboqs_component("sntrup761"), {"generic-lattice", "NTRU-Prime-structure"}),
    (_liboqs_component("HQC-3"), {"generic-code", "quasi-cyclic-code"}),
    (_liboqs_component("Classic-McEliece-460896"), {"generic-code", "Goppa-distinguisher"}),
    (IdealComponent("isogeny"),     {"isogeny-structure"}),
]

def hit(kill_sets, discoveries):
    found = set(discoveries)
    return {i for i, kills in enumerate(kill_sets) if kills & found}

def residual_depth(kill_sets, broken, k):
    events = sorted(set().union(*kill_sets))
    already = set(broken)
    for size in range(0, len(events) + 1):
        for D in itertools.combinations(events, size):
            if len(already | hit(kill_sets, D)) >= k:
                return size
    return math.inf

def tau_k(kill_sets, k):
    """Threshold break depth: the size of the smallest discovery set that hits the kill
    sets of at least k families (brute force; for small portfolios)."""
    return residual_depth(kill_sets, (), k)

class NoSafeThreshold(RuntimeError):
    pass

def depth_threshold(kill_sets, broken, unavailable, tau_star):
    cap = len(kill_sets) - len(set(unavailable))
    for k in range(1, cap + 1):
        if residual_depth(kill_sets, broken, k) >= tau_star:
            return k
    raise NoSafeThreshold(
        f"no usable threshold has residual depth {tau_star}: {len(set(broken))} broken, {cap} usable")

def margin_threshold(n, k_min, mu, broken_count, unavailable_count):
    cap = n - unavailable_count
    k = max(k_min, broken_count + mu + 1)
    if k > cap:
        raise NoSafeThreshold(
            f"no usable threshold keeps margin {mu}: {broken_count} broken, {cap} usable")
    return k

# ------------------------------------------------------------------ Rhei KEM
@dataclass
class RheiCiphertext:
    x: int
    k: int
    parts: list          # [(c_i, body_i) or None]
    tag: bytes

def _bind(x, k, parts):
    """The key and the tag are bound to the KEM ciphertexts (c_i), not to the share
    bodies: a corrupted body only yields a wrong share and is filtered out by the tag
    search; because the c_i are bound, the component mix-and-match attack is closed."""
    return sha3(b"rhei-ct", x, k, *[p[0] for p in parts])

def rhei_encaps(comps, pks, x, k):
    n = len(comps)
    S = secrets.token_bytes(32)
    shares = shamir_split(S, k, n)
    parts = []
    for i, (comp, pk) in enumerate(zip(comps, pks)):
        K_i, c_i = comp.encaps(pk)
        BREAK_LOG.append((x, comp.name, K_i, c_i))
        body = xor(shares[i], shake(b"rhei-share", x, i, k, n, K_i))
        parts.append((c_i, body))
    h = _bind(x, k, parts)
    key = shake(b"rhei-key", S, h)
    tag = sha3(b"rhei-tag", S, h)[:16]
    return key, RheiCiphertext(x, k, parts, tag)

def rhei_decaps(comps, sks, ct: RheiCiphertext, unavailable=frozenset(), policy=None):
    """Recovers the shares from the reachable components and tries k-subsets until one
    verifies the tag (robust decoding that filters out corrupted shares)."""
    n = len(comps)
    if policy is not None and (ct.x, ct.k) != tuple(policy):
        raise ValueError("rejected: ciphertext does not match the epoch policy")
    full = [p for p in ct.parts]
    if any(p is None for p in full):
        raise ValueError("missing component ciphertext: transport error, retransmission needed")
    h = _bind(ct.x, ct.k, full)
    shares = {}
    for i, (comp, sk) in enumerate(zip(comps, sks)):
        if i in unavailable:
            continue
        c_i, body = full[i]
        K_i = comp.decaps(sk, c_i)
        shares[i + 1] = xor(body, shake(b"rhei-share", ct.x, i, ct.k, n, K_i))
    if len(shares) < ct.k:
        raise ValueError(f"not enough healthy components: {len(shares)} < k={ct.k}")
    for sub in itertools.combinations(sorted(shares), ct.k):
        S = shamir_recover({j: shares[j] for j in sub})
        if sha3(b"rhei-tag", S, h)[:16] == ct.tag:
            return shake(b"rhei-key", S, h)
    raise ValueError("no k-subset verified the tag")

# ------------------------------------------------------------------ Rhei KEM, CCA variant
@dataclass
class RheiCcaCiphertext:
    x: int
    k: int
    parts: list
    check: bytes

def _cca_context(comps, pks, x, k):
    keys = [part for comp, pk in zip(comps, pks) for part in (comp.name, pk)]
    return encode(b"rhei-cca", x, k, len(comps), sha3(b"rhei-cca-pk", keys))

def _cca_key(context, m, ct):
    return shake(b"rhei-cca-key", context, m, [part for pair in ct.parts for part in pair], ct.check)

def rhei_cca_encrypt(comps, pks, x, k, m):
    n = len(comps)
    context = _cca_context(comps, pks, x, k)
    coefficients = ShakeStream(encode(b"rhei-cca-coefficients", context, m))
    shares = shamir_split(m, k, n, [coefficients.read(len(m)) for _ in range(k - 1)])
    parts = []
    for i, (comp, pk) in enumerate(zip(comps, pks)):
        coins = ShakeStream(encode(b"rhei-cca-coins", context, m, i))
        K_i, c_i = comp.encaps_derand(pk, coins.read)
        parts.append((c_i, xor(shares[i], shake(b"rhei-cca-share", context, i, c_i, K_i))))
    return RheiCcaCiphertext(x, k, parts, shake(b"rhei-cca-check", context, m))

def rhei_cca_encaps(comps, pks, x, k):
    m = secrets.token_bytes(32)
    ct = rhei_cca_encrypt(comps, pks, x, k, m)
    return _cca_key(_cca_context(comps, pks, x, k), m, ct), ct

def _is_plain_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

def _is_cca_ciphertext(ct, n):
    return (_is_plain_int(ct.x) and _is_plain_int(ct.k) and 1 <= ct.k <= n
            and isinstance(ct.check, bytes) and len(ct.check) == 32
            and isinstance(ct.parts, (list, tuple)) and len(ct.parts) == n
            and all(isinstance(part, (list, tuple)) and len(part) == 2
                    and isinstance(part[0], bytes) and isinstance(part[1], bytes)
                    and len(part[1]) == 32 for part in ct.parts))

def rhei_cca_decaps(comps, pks, sks, ct: RheiCcaCiphertext, unavailable=frozenset(), policy=None):
    n = len(comps)
    if not _is_cca_ciphertext(ct, n):
        raise ValueError("rejected: malformed ciphertext")
    if policy is not None and (ct.x, ct.k) != tuple(policy):
        raise ValueError("rejected: ciphertext does not match the epoch policy")
    skipped = set(unavailable) & set(range(n))
    if n - len(skipped) < ct.k:
        raise ValueError(f"not enough healthy components: {n - len(skipped)} < k={ct.k}")
    context = _cca_context(comps, pks, ct.x, ct.k)
    shares = {}
    for i, (comp, sk) in enumerate(zip(comps, sks)):
        if i in skipped:
            continue
        c_i, body = ct.parts[i]
        try:
            K_i = comp.decaps(sk, c_i)
        except (ValueError, RuntimeError):
            continue
        shares[i + 1] = xor(body, shake(b"rhei-cca-share", context, i, c_i, K_i))
    tried = set()
    for subset in itertools.combinations(sorted(shares), ct.k):
        m = shamir_recover({j: shares[j] for j in subset})
        if m in tried:
            continue
        tried.add(m)
        if shake(b"rhei-cca-check", context, m) != ct.check:
            continue
        if rhei_cca_encrypt(comps, pks, ct.x, ct.k, m) == ct:
            return _cca_key(context, m, ct)
    raise ValueError("rejected: no candidate re-encrypts to this ciphertext")

# ------------------------------------------------------------------ authority signals
class Authorities:
    """t-of-N authority board; every signal needs t distinct hash-based signatures."""
    def __init__(self, N=3, t=2, height=6):
        self.signers = [hashsig.Signer(height) for _ in range(N)]
        self.roots = [s.root for s in self.signers]
        self.t = t
    def issue(self, sig_type, comp_idx, x, who=None):
        msg = sha3(b"rhei-signal", sig_type, comp_idx, x)
        idxs = who if who is not None else range(self.t)
        return {"type": sig_type, "component": comp_idx, "x": x,
                "signatures": [(j, self.signers[j].sign(msg)) for j in idxs]}

def verify_signal(sig, roots, t):
    msg = sha3(b"rhei-signal", sig["type"], sig["component"], sig["x"])
    good = {j for j, s in sig.get("signatures", [])
            if 0 <= j < len(roots) and hashsig.verify(roots[j], msg, s)}
    return len(good) >= t

GENESIS = sha3(b"rhei-bulletin-genesis")

def bulletin_digest(x, broken, unavailable, previous):
    return sha3(b"rhei-bulletin", x, tuple(sorted(broken)), tuple(sorted(unavailable)), previous)

def sign_bulletin(authorities, x, broken, unavailable, previous, who=None):
    digest = bulletin_digest(x, broken, unavailable, previous)
    signers = who if who is not None else range(authorities.t)
    return {"x": x, "broken": tuple(sorted(broken)), "unavailable": tuple(sorted(unavailable)),
            "previous": previous,
            "signatures": [(j, authorities.signers[j].sign(digest)) for j in signers]}

class BulletinChain:
    def __init__(self, roots, t):
        self.roots, self.t = roots, t
        self.head, self.bulletins = GENESIS, []

    def accept(self, bulletin):
        digest = bulletin_digest(bulletin["x"], bulletin["broken"], bulletin["unavailable"],
                                 bulletin["previous"])
        signers = {j for j, s in bulletin["signatures"]
                   if 0 <= j < len(self.roots) and hashsig.verify(self.roots[j], digest, s)}
        if (bulletin["x"] != len(self.bulletins) + 1 or bulletin["previous"] != self.head
                or len(signers) < self.t):
            return False
        self.bulletins.append(bulletin)
        self.head = digest
        return True

    def status(self, x):
        bulletin = self.bulletins[x - 1]
        return set(bulletin["broken"]), set(bulletin["unavailable"])

# ------------------------------------------------------------------ learned threshold
@dataclass
class ThresholdLearner:
    """Hedge (multiplicative weights); experts k in {k_min..n}.
    Loss: secrecy  alpha*[b+mu >= k]  +  availability  beta*[f > n-k], normalised to [0,1].
    b: number of verified breaks, f: number of verified deprecations or scheme failures,
    mu: safety margin for undisclosed breaks."""
    n: int
    k_min: int
    T: int
    alpha: float = 3.0
    beta: float = 1.0
    mu: int = 1
    w: dict = field(default_factory=dict)
    def __post_init__(self):
        self.ks = list(range(self.k_min, self.n + 1))
        self.w = {k: 1.0 for k in self.ks}
        self.eta = math.sqrt(8 * math.log(len(self.ks)) / self.T)
    def loss(self, k, b, f):
        return (self.alpha * (b + self.mu >= k) + self.beta * (f > self.n - k)) / (self.alpha + self.beta)
    def choose(self, coin: bytes, f_known: int):
        tot = sum(self.w.values())
        u = int.from_bytes(sha3(b"rhei-coin", coin)[:8], "big") / 2**64 * tot
        acc = 0.0
        for k in self.ks:
            acc += self.w[k]
            if u <= acc: break
        cap = self.n - f_known                 # known unhealthy families: feasibility
        if cap < self.k_min:
            raise RuntimeError(f"security floor cannot be met: healthy {cap} < k_min {self.k_min}")
        return min(k, cap)
    def update(self, b, f):
        for k in self.ks:
            self.w[k] *= math.exp(-self.eta * self.loss(k, b, f))
        m = max(self.w.values())
        for k in self.ks: self.w[k] /= m
