"""
rhei.py — Rhei: öğrenen eşikli diyalektik KEM (prototip v0.1)

Her epokta oturum sırrı S, k_x-de-n Shamir ile paylaşılır; her pay yapısı farklı
bir KEM ailesiyle kapsüllenir. k_x, kimliği doğrulanmış sinyallerle güncellenen
bir çevrimiçi öğrenme algoritmasıyla (Hedge) seçilir ve hiçbir zaman güvenlik
tabanı k_min'in altına inmez.

ARAŞTIRMA KODUDUR. ML-KEM bileşeni gerçektir (FIPS 203, NIST ACVP 240/240).
FrodoKEM, sntrup761, HQC ve Classic McEliece liboqs üzerinden gerçek bileşendir
(oqs_components.py; resmî vektörler check/kat_oqs.py). İzojeni bileşeni ideal KEM
olarak soyutlanmıştır. RHEI_IDEAL=1 verilirse liboqs bileşenleri de ideal olur.
Sabit zamanlı değildir.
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
            "liboqs-python bulunamadı. Gerçek bileşenler için proje sanal ortamıyla çalıştırın "
            "(../.venv/bin/python); yalnız ideal bileşenlerle çalışmak için RHEI_IDEAL=1 verin."
        ) from missing

# ------------------------------------------------------------------ yardımcılar
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
def shake(*parts, n=32):
    m = hashlib.shake_256()
    for p in parts:
        m.update(p if isinstance(p, bytes) else repr(p).encode())
    return m.digest(n)
def sha3(*parts):
    m = hashlib.sha3_256()
    for p in parts:
        m.update(p if isinstance(p, bytes) else repr(p).encode())
    return m.digest()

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
def shamir_split(secret, t, n):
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

# ------------------------------------------------------------------ bileşen KEM'ler
BREAK_LOG = []   # simülasyon: kırılmış ailelerin kapsüllenen anahtarları saldırgana gider

class MLKEMComponent:
    real = True
    def __init__(self, ps="ML-KEM-768"): self.name = ps
    def keygen(self): return mlkem.keygen(self.name)
    def encaps(self, pk): return mlkem.encaps(pk, self.name)
    def decaps(self, sk, c): return mlkem.decaps(sk, c, self.name)

class IdealComponent:
    """İdeal KEM: kapsüllenen anahtar, aile kırılmadıkça yalnızca sk sahibine açıktır."""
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
        return IdealComponent._store.get((sk, c), shake(b"ret", sk, c))  # örtük ret

def _liboqs_component(name):
    return IdealComponent(name) if IDEAL_ONLY else oqs_components.OQSComponent(name)

# Yapı ekseni: her ailenin öldürücü kümesi (bilinen keşif olayları)
PORTFOLIO = [
    (MLKEMComponent("ML-KEM-768"), {"genel-kafes", "modül/devirli-yapı"}),
    (_liboqs_component("FrodoKEM-976-SHAKE"), {"genel-kafes"}),
    (_liboqs_component("sntrup761"), {"genel-kafes", "NTRU-Prime-yapısı"}),
    (_liboqs_component("HQC-3"), {"genel-kod", "yarı-devirli-kod"}),
    (_liboqs_component("Classic-McEliece-460896"), {"genel-kod", "Goppa-ayırt-edici"}),
    (IdealComponent("izojeni"),     {"izojeni-yapısı"}),
]

def tau_k(kill_sets, k):
    """Eşikli kırılma derinliği: en az k ailenin öldürücü kümesini vuran en küçük
    keşif kümesinin boyutu (kaba kuvvet; küçük portföyler için)."""
    events = sorted(set().union(*kill_sets))
    for size in range(0, len(events) + 1):
        for D in itertools.combinations(events, size):
            if sum(1 for K in kill_sets if K & set(D)) >= k:
                return size
    return math.inf

# ------------------------------------------------------------------ Rhei KEM
@dataclass
class RheiCiphertext:
    x: int
    k: int
    parts: list          # [(c_i, body_i) ya da None]
    tag: bytes

def _bind(x, k, parts):
    """Anahtar ve etiket, KEM şifreli metinlerine (c_i) bağlanır, pay gövdelerine
    değil: bozuk bir gövde yalnızca yanlış bir pay üretir ve etiket aramasında
    elenir; c_i'ler bağlı olduğu için bileşen karıştırma saldırısı kapalıdır."""
    return sha3(b"rhei-ct", x, k, *[p[0] for p in parts])

def rhei_encaps(comps, pks, x, k):
    n = len(comps)
    S = secrets.token_bytes(32)
    shares = shamir_split(S, k, n)
    parts = []
    for i, (comp, pk) in enumerate(zip(comps, pks)):
        K_i, c_i = comp.encaps(pk)
        BREAK_LOG.append((x, comp.name, K_i, c_i))
        body = xor(shares[i], shake(b"rhei-pay", x, i, k, n, K_i))
        parts.append((c_i, body))
    h = _bind(x, k, parts)
    key = shake(b"rhei-key", S, h)
    tag = sha3(b"rhei-tag", S, h)[:16]
    return key, RheiCiphertext(x, k, parts, tag)

def rhei_decaps(comps, sks, ct: RheiCiphertext, unavailable=frozenset()):
    """Erişilebilir bileşenlerden payları çıkarır; etiketi tutan bir k-altkümesi
    bulana dek dener (bozuk payları ayıklayan sağlam çözme)."""
    n = len(comps)
    full = [p for p in ct.parts]
    if any(p is None for p in full):
        raise ValueError("eksik bileşen metni: taşıma hatası, yeniden gönderim gerekir")
    h = _bind(ct.x, ct.k, full)
    shares = {}
    for i, (comp, sk) in enumerate(zip(comps, sks)):
        if i in unavailable:
            continue
        c_i, body = full[i]
        K_i = comp.decaps(sk, c_i)
        shares[i + 1] = xor(body, shake(b"rhei-pay", ct.x, i, ct.k, n, K_i))
    if len(shares) < ct.k:
        raise ValueError(f"yetersiz sağlıklı bileşen: {len(shares)} < k={ct.k}")
    for sub in itertools.combinations(sorted(shares), ct.k):
        S = shamir_recover({j: shares[j] for j in sub})
        if sha3(b"rhei-tag", S, h)[:16] == ct.tag:
            return shake(b"rhei-key", S, h)
    raise ValueError("hiçbir k-altkümesi etiketi doğrulamadı")

# ------------------------------------------------------------------ yetkili sinyaller
class Authorities:
    """t-de-N yetkili kurul; her sinyal t farklı hash tabanlı imza ister."""
    def __init__(self, N=3, t=2, height=6):
        self.signers = [hashsig.Signer(height) for _ in range(N)]
        self.roots = [s.root for s in self.signers]
        self.t = t
    def issue(self, sig_type, comp_idx, x, who=None):
        msg = sha3(b"rhei-sinyal", sig_type, comp_idx, x)
        idxs = who if who is not None else range(self.t)
        return {"tür": sig_type, "bileşen": comp_idx, "x": x,
                "imzalar": [(j, self.signers[j].sign(msg)) for j in idxs]}

def verify_signal(sig, roots, t):
    msg = sha3(b"rhei-sinyal", sig["tür"], sig["bileşen"], sig["x"])
    good = {j for j, s in sig.get("imzalar", [])
            if 0 <= j < len(roots) and hashsig.verify(roots[j], msg, s)}
    return len(good) >= t

# ------------------------------------------------------------------ öğrenen eşik
@dataclass
class ThresholdLearner:
    """Hedge (çarpımsal ağırlıklar) — uzmanlar k ∈ {k_min..n}.
    Kayıp: gizlilik  α·[b+μ ≥ k]  +  erişilebilirlik  β·[f > n−k], [0,1]'e normalize.
    b: doğrulanmış kırılma sayısı, f: doğrulanmış kullanım dışı/şema hatası sayısı,
    μ: açıklanmamış kırılmalar için güvenlik payı."""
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
        u = int.from_bytes(sha3(b"rhei-zar", coin)[:8], "big") / 2**64 * tot
        acc = 0.0
        for k in self.ks:
            acc += self.w[k]
            if u <= acc: break
        cap = self.n - f_known                 # bilinen sağlıksız aileler: uygulanabilirlik
        if cap < self.k_min:
            raise RuntimeError(f"güvenlik tabanı karşılanamıyor: sağlıklı {cap} < k_min {self.k_min}")
        return min(k, cap)
    def update(self, b, f):
        for k in self.ks:
            self.w[k] *= math.exp(-self.eta * self.loss(k, b, f))
        m = max(self.w.values())
        for k in self.ks: self.w[k] /= m
