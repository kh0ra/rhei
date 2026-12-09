"""
fluid_proto.py — Akışkan Katmanlı Anahtar Kurulumu, referans protokol (v0.1)

ARAŞTIRMA REFERANSIDIR, ÜRETİM KODU DEĞİLDİR.
- Yol kanalları ideal kanal olarak soyutlanır (Tanım 3.4); gerçek PQ KEM yok.
- Kimlik doğrulama (Varsayım 3.5) soyut "imza" ile modellenir.
- Amaç: mesaj akışını, epok mantığını, günlüğü ve tespit/iptal katmanlarını
  çalıştırılabilir ve sınanabilir kılmak.
"""
from __future__ import annotations
import hashlib, secrets
import hashsig
import mlkem
from dataclasses import dataclass, field

# ------------------------------------------------------------------ parametreler
APP, MACK, G = 32, 32, 16          # K = app | mac | onay şeridi G
ELL = APP + MACK + G               # blok uzunluğu (bayt)
EK = 32                            # düğüm payı doğrulaması için yol eki (düğüm başına)
P127 = (1 << 127) - 1              # tek kullanımlık polinom MAC alanı

def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def xor_all(chunks, n):
    out = bytes(n)
    for c in chunks:
        out = xor(out, c)
    return out

def h(*parts) -> bytes:
    m = hashlib.sha3_256()
    for p in parts:
        m.update(p if isinstance(p, bytes) else repr(p).encode())
    return m.digest()

# ------------------------------------------------------------------ tek kullanımlık MAC (Wegman–Carter)
def mac(key32: bytes, msg: bytes) -> int:
    a = int.from_bytes(key32[:16], "big") % P127
    b = int.from_bytes(key32[16:], "big") % P127
    acc, x = 0, 1
    for i in range(0, len(msg), 15):
        x = (x * a) % P127
        acc = (acc + int.from_bytes(msg[i:i + 15], "big") * x) % P127
    return (acc + b) % P127

# ------------------------------------------------------------------ saldırgan ve kanallar
@dataclass
class Adversary:
    recorded_paths: set = field(default_factory=set)   # (yol, epok) — kayıt
    broken_families: set = field(default_factory=set)  # bir gün kırılan aileler
    hubs: set = field(default_factory=set)              # (düğüm, epok) — ele geçirilmiş
    tamper: dict = field(default_factory=dict)          # (düğüm, epok) -> fark (XOR)
    modify: set = field(default_factory=set)            # (yol, epok): etkin değiştirme
    corrupt_B: set = field(default_factory=set)         # sınama kancası: B'nin F'si bozulur
    view: list = field(default_factory=list)

KEM_STATS = {"gerçek": 0, "ideal": 0}

class PathChannel:
    """Yol kanalı (Yapı 8.1). Aile bir ML-KEM parametre setiyse GERÇEK kanal:
    alıcı taze geçici anahtar üretir, gönderici kapsüller, pay SHAKE256(K) ile
    maskelenir, alıcı açar ve geçici gizli anahtarı siler. Diğer aileler (HQC,
    McEliece, FrodoKEM) burada ideal kanal olarak soyut kalır.
    Sızıntı kuralı her iki durumda da Tanım 4.2'dir: kaydedildi ∧ ailesi kırıldı."""
    def __init__(self, idx, adv: Adversary, family_of):
        self.idx, self.adv, self.family_of = idx, adv, family_of

    @staticmethod
    def _mask(K, epoch, idx, n):
        return hashlib.shake_256(b"yol-maskesi" + K + epoch.to_bytes(8, "big")
                                 + idx.to_bytes(4, "big")).digest(n)

    def send(self, epoch, payload):
        fam = self.family_of(self.idx, epoch)
        recorded = (self.idx, epoch) in self.adv.recorded_paths
        if fam in mlkem.PARAMS:
            ek, dk = mlkem.keygen(fam)                          # alıcı, taze
            K, c = mlkem.encaps(ek, fam)                        # gönderici
            wire = c + xor(payload, self._mask(K, epoch, self.idx, len(payload)))
            if (self.idx, epoch) in self.adv.modify:            # etkin saldırgan
                wire = wire[:-1] + bytes([wire[-1] ^ 1])
            if recorded:
                self.adv.view.append(("wire", self.idx, epoch, wire))
            clen = len(c)
            K2 = mlkem.decaps(dk, wire[:clen], fam)             # alıcı
            del dk                                              # Gereklilik 3.6
            out = xor(wire[clen:], self._mask(K2, epoch, self.idx, len(payload)))
            KEM_STATS["gerçek"] += 1
        else:
            out = payload
            if (self.idx, epoch) in self.adv.modify:
                out = bytes([out[0] ^ 1]) + out[1:]
            KEM_STATS["ideal"] += 1
        if recorded and fam in self.adv.broken_families:
            self.adv.view.append(("path", self.idx, epoch, payload))
        return out

@dataclass
class Hub:
    idx: int
    bond: int = 500
    pad_A: list = field(default_factory=list)   # A ile önceden paylaşılmış şerit
    pad_B: list = field(default_factory=list)   # B ile önceden paylaşılmış şerit
    commits: dict = field(default_factory=dict)

    def relay(self, epoch, ct_from_A, adv: Adversary):
        """DSKE tarzı aktarım: A şeridiyle aç, B şeridiyle yeniden şifrele."""
        pa, pb = self.pad_A.pop(0), self.pad_B.pop(0)
        adv.view.append(("net", self.idx, epoch, ct_from_A))   # ağ dinleyicisi
        plain = xor(ct_from_A, pa)                              # u || etiket
        u, tag = plain[:-16], plain[-16:]
        self.last_u = u                                         # yalnızca sınama için
        if (self.idx, epoch) in adv.hubs:
            adv.view.append(("hub", self.idx, epoch, u))
        delta = adv.tamper.get((self.idx, epoch))
        if delta is not None:
            u = xor(u, delta)
        self.commits[epoch] = h(u)            # iletilen değerin taahhüdü
        out = xor(u + tag, pb)                                  # etiket de şeridin içinde
        adv.view.append(("net", self.idx, epoch, out))
        return out, pb

# ------------------------------------------------------------------ günlük (yalnızca ekleme)
class Log:
    def __init__(self):
        self.entries = []                     # (epok, taraf, oturum_kimliği, G)
        self.revoked = set()
        self._rev_votes = {}
    def post(self, epoch, party, sid, g):
        self.entries.append((epoch, party, sid, g))
    def at(self, epoch):
        return [e for e in self.entries if e[0] == epoch]
    def vote_revoke(self, identity, voter, t_rev):
        s = self._rev_votes.setdefault(identity, set()); s.add(voter)
        if len(s) >= t_rev:
            self.revoked.add(identity)

# ------------------------------------------------------------------ taraf durumu ve zincir (Yapı 5.1)
@dataclass
class PartyState:
    name: str
    c: int
    R: list                                   # R[1..c], R[0] kullanılmaz
    epoch: int = 0
    sessions: set = field(default_factory=set)
    signer: object = None                     # hashsig.Signer (isteğe bağlı)

    def compute(self, F: bytes):
        """v0.3 onay kuralı: yeni durumu hesapla ama uygulama."""
        c, blk = self.c, [F[t * ELL:(t + 1) * ELL] for t in range(self.c + 1)]
        K = xor(blk[0], self.R[1]) if c >= 1 else blk[0]
        newR = [b""] + [bytes(ELL)] * c
        for t in range(1, c):
            newR[t] = xor(blk[t], self.R[t + 1])
        if c >= 1:
            newR[c] = blk[c]
        return K, newR

    def commit(self, newR):
        self.R = newR                         # eski durum ancak onaydan sonra silinir
        self.epoch += 1

    def step(self, F: bytes):
        c, blk = self.c, [F[t * ELL:(t + 1) * ELL] for t in range(self.c + 1)]
        K = xor(blk[0], self.R[1]) if c >= 1 else blk[0]
        newR = [b""] + [bytes(ELL)] * c
        for t in range(1, c):
            newR[t] = xor(blk[t], self.R[t + 1])
        if c >= 1:
            newR[c] = blk[c]
        self.R = newR                         # eski durum silinir (Gereklilik 3.6)
        self.epoch += 1
        return K

def split_key(K, newR=None):
    """Üçüncü öğe günlüğe yazılan onay değeridir.
    v0.4: C = G ⊕ H(app ‖ mac ‖ yeni durum)[:16]. G tek kullanımlık şerit gibi
    davrandığı için C bilgi-kuramsal olarak hiçbir şey sızdırmaz; ayrışmayı hem
    anahtarda hem de bir sonraki durumda hemen yakalar (Düzeltme 6)."""
    app, mk, g = K[:APP], K[APP:APP + MACK], K[APP + MACK:]
    state = b"".join(newR[1:]) if newR else b""
    conf = xor(g, h("onay", app, mk, state)[:16])
    return app, mk, conf

# ------------------------------------------------------------------ bir epok
class Abort(Exception):
    pass

def run_epoch(A: PartyState, B: PartyState, paths, hubs, adv, log,
              initiator="A", sid=None):
    """Bir anahtar değişimi. Döner: (K_A, K_B). Doğrulama hatasında Abort."""
    if initiator in log.revoked or B.name in log.revoked:
        raise Abort(f"iptal edilmiş kimlik: {initiator}")
    if A.epoch != B.epoch:
        raise Abort(f"epok uyuşmazlığı A={A.epoch} B={B.epoch} (çatal)")
    x, width = A.epoch + 1, (A.c + 1) * ELL
    sid = sid or secrets.token_hex(8)
    m = len(hubs)

    # 1) yol payları, iki yönlü katkı (Not 5.5) + düğüm doğrulama eki
    sA = [secrets.token_bytes(width) for _ in paths]
    sB = [secrets.token_bytes(width) for _ in paths]
    eks = [secrets.token_bytes(EK * m) for _ in paths]
    got_sA, got_sB, got_ek = [], [], []
    signed = A.signer is not None and B.signer is not None
    for i, (ch, a, b, e) in enumerate(zip(paths, sA, sB, eks)):
        for sender, receiver, payload, d in ((A, B, a + e, "AB"), (B, A, b, "BA")):
            sig = sender.signer.sign(h("yol", x, i, d) + payload) if signed else None
            got = ch.send(x, payload)
            if signed and not hashsig.verify(sender.signer.root, h("yol", x, i, d) + got, sig):
                raise Abort(f"yol {i} imzası geçersiz (epok {x}, {d})")
            if d == "AB":
                got_sA.append(got[:width]); got_ek.append(got[width:])
            else:
                got_sB.append(got)
    ek_A = xor_all(eks, EK * m)                  # A'nın gönderdiği ekler
    ek_B = xor_all(got_ek, EK * m)               # B'nin aldığı ekler
    kappas_A = [ek_A[j * EK:(j + 1) * EK] for j in range(m)]
    kappas = [ek_B[j * EK:(j + 1) * EK] for j in range(m)]

    # 2) düğüm payları, MAC'li (Yapı 5.8)
    u_sent, u_recv = [], []
    for j, hub in enumerate(hubs):
        u = secrets.token_bytes(width)
        tag = mac(kappas_A[j], h(j, x) + u).to_bytes(16, "big")
        ct = xor(u + tag, hub.pad_A[0])                         # v0.2: etiket şifreli
        out, pb = hub.relay(x, ct, adv)
        plain = xor(out, pb)
        u_b, tag_b = plain[:width], plain[width:]
        if mac(kappas[j], h(j, x) + u_b).to_bytes(16, "big") != tag_b:
            raise Abort(f"düğüm {j} payı doğrulanamadı (epok {x})")
        u_sent.append(u); u_recv.append(u_b)

    # 3) taze malzeme
    F_A = xor_all(sA + got_sB + u_sent, width)
    F_B = xor_all(got_sA + sB + u_recv, width)
    if x in adv.corrupt_B:
        F_B = bytes([F_B[0] ^ 1]) + F_B[1:]
    if x in getattr(adv, "corrupt_B_future", set()):   # yalnızca son blok (ileri durum)
        pos = A.c * ELL
        F_B = F_B[:pos] + bytes([F_B[pos] ^ 1]) + F_B[pos + 1:]
    (K_A, nR_A), (K_B, nR_B) = A.compute(F_A), B.compute(F_B)

    # 4) günlük: kanıt bloğu + oturum kimliği; onay kuralı (v0.3)
    g_A, g_B = split_key(K_A, nR_A)[2], split_key(K_B, nR_B)[2]
    log.post(x, initiator, sid, g_A); log.post(x, B.name, sid, g_B)
    if g_A != g_B:
        raise Abort(f"onay değeri C uyuşmazlığı (epok {x}): durum korunuyor")
    A.commit(nR_A); B.commit(nR_B)
    A.sessions.add(sid) if initiator == A.name else None
    return K_A, K_B, F_A

def audit_hub(hub: Hub, epoch, received_u, p_draw: float, seed: bytes, slash=200):
    """Teslim denetimi (Yapı 10.1): taahhüt ≠ makbuz ⇒ kesinti."""
    if int.from_bytes(h(seed, hub.idx, epoch)[:4], "big") / 2**32 >= p_draw:
        return None
    if hub.commits.get(epoch) != h(received_u):
        hub.bond -= slash
        return "kesildi"
    return "temiz"

def check_fork(log: Log, party: str, my_sessions: set, upto: int):
    """Taraf, kendi katılmadığı bir oturumu ya da çelişen G'yi arar."""
    alarms = []
    for ep in range(1, upto + 1):
        entries = log.at(ep)
        mine = [e for e in entries if e[1] == party]
        for e in mine:
            if e[2] not in my_sessions:
                alarms.append(f"epok {ep}: katılmadığım oturum {e[2]}")
        by_sid = {}
        for e in entries:
            by_sid.setdefault(e[2], set()).add(e[3])
        for sid, gs in by_sid.items():
            if len(gs) > 1:
                alarms.append(f"epok {ep}: oturum {sid} için çelişen G")
    return alarms


# ------------------------------------------------------------------ eşikli varyant (Sonuç 9.3)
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

def shamir_split(secret: bytes, t: int, n: int):
    """GF(256) üzerinde bayt başına t-de-n Shamir. Pay j, x = j+1 noktası."""
    coeffs = [secrets.token_bytes(len(secret)) for _ in range(t - 1)]
    shares = []
    for j in range(1, n + 1):
        out = bytearray(secret)
        xp = 1
        for co in coeffs:
            xp = _gmul(xp, j)
            for k in range(len(out)): out[k] ^= _gmul(co[k], xp)
        shares.append(bytes(out))
    return shares

def shamir_recover(pts: dict, t: int):
    """pts: {x: pay}; herhangi t nokta ile x = 0'daki değeri bulur."""
    xs = list(pts)[:t]
    if len(xs) < t:
        raise Abort(f"yetersiz pay: {len(pts)} < {t}")
    L = len(pts[xs[0]]); out = bytearray(L)
    for xi in xs:
        num = den = 1
        for xj in xs:
            if xj != xi: num = _gmul(num, xj); den = _gmul(den, xi ^ xj)
        lam = _gmul(num, _ginv(den))
        for k in range(L): out[k] ^= _gmul(pts[xi][k], lam)
    return bytes(out)

def run_epoch_threshold(A, B, N, t, drop=frozenset(), leak=frozenset()):
    """N kimlik doğrulamalı kanal; her taraf kendi bileşenini t-de-N paylaştırır.
    drop: susturulan kanallar, leak: saldırganın dinlediği kanallar.
    Döner: (K_A, K_B, saldırganın gördüğü paylar)."""
    if A.epoch != B.epoch:
        raise Abort("epok uyuşmazlığı")
    width = (A.c + 1) * ELL
    SA, SB = secrets.token_bytes(width), secrets.token_bytes(width)
    shA, shB = shamir_split(SA, t, N), shamir_split(SB, t, N)
    recvB = {j + 1: shA[j] for j in range(N) if j not in drop}
    recvA = {j + 1: shB[j] for j in range(N) if j not in drop}
    seen = {"A": {j + 1: shA[j] for j in leak}, "B": {j + 1: shB[j] for j in leak}}
    F_A = xor(SA, shamir_recover(recvA, t))
    F_B = xor(shamir_recover(recvB, t), SB)
    (K_A, nA), (K_B, nB) = A.compute(F_A), B.compute(F_B)
    if split_key(K_A, nA)[2] != split_key(K_B, nB)[2]:
        raise Abort("onay değeri C uyuşmazlığı")
    A.commit(nA); B.commit(nB)
    return K_A, K_B, seen, (SA, SB)
