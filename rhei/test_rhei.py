"""Rhei sınamaları ve 600 epokluk simülasyon: python3 test_rhei.py"""
import math, random, secrets, time
import rhei
from rhei import (PORTFOLIO, tau_k, rhei_encaps, rhei_decaps, Authorities,
                  verify_signal, ThresholdLearner, shamir_recover, xor, shake, sha3)

comps = [c for c, _ in PORTFOLIO]
kills = [k for _, k in PORTFOLIO]
names = [c.name for c in comps]
n = len(comps)
real_count = sum(c.real for c in comps)

def section(t): print(f"\n=== {t} ===")

section("0. Bileşenler")
if rhei.IDEAL_ONLY:
    print(f"  {real_count} gerçek, {n - real_count} ideal (RHEI_IDEAL=1: liboqs bileşenleri ATLANDI)")
else:
    print(f"  {real_count} gerçek, {n - real_count} ideal (liboqs {rhei.oqs_components.LIBOQS_VERSION})")
    ours, theirs = comps[0], rhei.oqs_components.OQSComponent("ML-KEM-768")
    for _ in range(10):
        pk_o, sk_o = ours.keygen()
        K_t, c_t = theirs.encaps(pk_o)
        pk_t, sk_t = theirs.keygen()
        K_o, c_o = ours.encaps(pk_t)
        assert ours.decaps(sk_o, c_t) == K_t and theirs.decaps(sk_t, c_o) == K_o
    print("  mlkem.py ile liboqs ML-KEM-768 iki yönde 10/10 uyumlu")
assert real_count == (1 if rhei.IDEAL_ONLY else n - 1)

# ---------------------------------------------------------------- 1. eşikli kırılma derinliği
section("1. Eşikli kırılma derinliği τ_k (portföy: " + ", ".join(names) + ")")
taus = {k: tau_k(kills, k) for k in range(1, n + 1)}
for k, t in taus.items():
    print(f"  k={k}: bu eşiği aşmak için en az {t} bağımsız keşif gerekir")
TAU_TARGET = 2
K_MIN = min(k for k, t in taus.items() if t >= TAU_TARGET)
print(f"  → τ ≥ {TAU_TARGET} için güvenlik tabanı k_min = {K_MIN}")
assert all(taus[k] <= taus[k + 1] for k in range(1, n))      # τ_k monoton

# ---------------------------------------------------------------- 2. doğruluk ve sağlamlık
section("2. Doğruluk, sağlam çözme, yetersiz bileşen")
keys = [c.keygen() for c in comps]
pks, sks = [k[0] for k in keys], [k[1] for k in keys]
for k in range(K_MIN, n + 1):
    K1, ct = rhei_encaps(comps, pks, 1, k)
    assert rhei_decaps(comps, sks, ct) == K1
    for down in range(0, n - k + 1):                          # n−k sağlıksız bileşen tolere
        assert rhei_decaps(comps, sks, ct, unavailable=frozenset(range(down))) == K1
    try:
        rhei_decaps(comps, sks, ct, unavailable=frozenset(range(n - k + 1)))
        raise AssertionError("fazla kayıpta çözüldü")
    except ValueError:
        pass
K1, ct = rhei_encaps(comps, pks, 2, 4)
c0, b0 = ct.parts[2]
ct.parts[2] = (c0, bytes([b0[0] ^ 0xFF]) + b0[1:])           # bir pay bozuldu
assert rhei_decaps(comps, sks, ct) == K1
print(f"  k ∈ {{{K_MIN}..{n}}}: anahtar eşit; n−k sağlıksız bileşen tolere; n−k+1'de ret")
print("  bozuk bir pay: etiket doğrulamalı sağlam çözme doğru anahtarı buldu")

# ---------------------------------------------------------------- 3. gizlilik (kırılmış aile sayısı)
section("3. Gizlilik: k−1 kırık aile yetmez, k aile yeter")
def adversary_shares(ct, broken):
    got = {}
    for (x, name, K_i, c_i) in rhei.BREAK_LOG:
        if x == ct.x and name in broken:
            i = names.index(name)
            if ct.parts[i][0] == c_i:
                got[i + 1] = xor(ct.parts[i][1], shake(b"rhei-pay", ct.x, i, ct.k, n, K_i))
    return got
rhei.BREAK_LOG.clear()
K1, ct = rhei_encaps(comps, pks, 3, 4)
h = rhei._bind(ct.x, ct.k, ct.parts)
for nb in (3, 4):
    got = adversary_shares(ct, set(names[:nb]))
    ok = False
    if len(got) >= ct.k:
        S = shamir_recover(dict(list(got.items())[:ct.k]))
        ok = shake(b"rhei-key", S, h) == K1
    print(f"  {nb} aile kırık (k=4): saldırgan {len(got)} pay görüyor, anahtarı buldu mu: {ok}")
    assert ok == (nb >= 4)
print("  (k−1 payla Shamir, sırrın her değerini eşit olası bırakır; kanıt belgede)")

# ---------------------------------------------------------------- 4. yetkili sinyaller
section("4. Yetkili sinyaller: 2-de-3 hash tabanlı imza")
auth = Authorities(N=3, t=2, height=7)
good = auth.issue("kırıldı", 0, 150)
one = auth.issue("kırıldı", 0, 150, who=[0])
forged = {"tür": "arıza", "bileşen": 5, "x": 10, "imzalar": []}
tampered = dict(good); tampered["bileşen"] = 3
res = [verify_signal(s, auth.roots, 2) for s in (good, one, forged, tampered)]
print(f"  geçerli: {res[0]} | tek imza: {res[1]} | imzasız sahte: {res[2]} | bileşeni değiştirilmiş: {res[3]}")
assert res == [True, False, False, False]

# ---------------------------------------------------------------- 5. simülasyon
section("5. 600 epok: kırılmalar, kullanım dışı kalma, ağ saldırganı")
T = 600
secret_broken = {1: {names[1]}, 500: {names[2]}}     # saldırganın gizli kırdıkları
public_events = {150: ("kırıldı", 0), 300: ("kullanım-dışı", 4), 420: ("kırıldı", 3)}

def run(policy, net_seed, forge, drop_rate, real_crypto=False, k_min=K_MIN):
    rng = random.Random(net_seed)
    L = ThresholdLearner(n=n, k_min=k_min, T=T, mu=2)
    b_set, f_set, true_broken = set(), set(), set()
    ks, losses, viol, retrans, epoch_ok = [], [], 0, 0, 0
    sig_cache = {x: auth.issue(t, i, x) for x, (t, i) in public_events.items()} if policy == "rhei" else {}
    for x in range(1, T + 1):
        for e, s in secret_broken.items():
            if x == e: true_broken |= s
        # sinyaller
        if x in public_events:
            t_, i = public_events[x]
            sig = sig_cache.get(x) or {"tür": t_, "bileşen": i, "x": x, "imzalar": []}
            if policy != "rhei" or verify_signal(sig, auth.roots, 2):
                (b_set if t_ == "kırıldı" else f_set).add(i)
                if t_ == "kırıldı": true_broken.add(names[i])
        # ağ saldırganı: sahte arıza iddiaları + düşürmeler
        fake_f = forge if policy != "rhei" else 0                # rhei imzasız iddiaları reddeder
        dropped = sum(rng.random() < drop_rate for _ in range(n))
        f_seen = len(f_set) + fake_f + (dropped if policy == "naive-ağ" else 0)
        coin = sha3(b"isaret", x)
        try:
            k = L.choose(coin, min(f_seen, n))
        except RuntimeError:
            k = k_min
        ks.append(k)
        if len(true_broken) >= k: viol += 1
        retrans += dropped                                        # rhei: taşıma hatası = yeniden gönder
        if real_crypto and x % 10 == 0:
            K1, ct = rhei_encaps(comps, pks, x, k)
            if rhei_decaps(comps, sks, ct, unavailable=frozenset(f_set)) == K1:
                epoch_ok += 1
        losses.append({kk: L.loss(kk, len(b_set), len(f_set)) for kk in L.ks})
        L.update(len(b_set), min(f_seen, n))
    return ks, losses, viol, retrans, epoch_ok

t0 = time.time()
ks_A, losses, viol_A, retr, ok_A = run("rhei", 1, forge=0, drop_rate=0.0, real_crypto=True)
ks_B, _, viol_B, _, _ = run("rhei", 2, forge=0, drop_rate=0.5)
ks_C, _, viol_C, _, _ = run("rhei", 3, forge=0, drop_rate=0.9)
print(f"  Rhei, üç farklı ağ saldırganı (düşürme %0/%50/%90): eşik dizileri aynı mı: "
      f"{ks_A == ks_B == ks_C}")
assert ks_A == ks_B == ks_C

ks_N, _, viol_N, _, _ = run("naive", 4, forge=2, drop_rate=0.0)
ks_Z, _, viol_Z, _, _ = run("naive", 5, forge=5, drop_rate=0.0, k_min=1)
def seg(ks, a, b): return sorted(set(ks[a - 1:b]))
print(f"  {'politika':34s} {'k (1-149)':10s} {'k (420-499)':12s} {'k (500-600)':12s} gizlilik ihlali")
for lbl, ks, v in [("Rhei (yalnız imzalı sinyal, taban 4)", ks_A, viol_A),
                   ("Naif (imzasız iddiaya inanır, taban 4)", ks_N, viol_N),
                   ("Naif, tabansız (k_min=1)", ks_Z, viol_Z)]:
    print(f"  {lbl:34s} {str(seg(ks,1,149)):10s} {str(seg(ks,420,499)):12s} {str(seg(ks,500,600)):12s} {v} epok")
assert viol_A == 0 and viol_N > 0 and viol_Z > viol_N

# pişmanlık
m = len(range(K_MIN, n + 1))
alg = sum(l[k] if k in l else 1.0 for l, k in zip(losses, ks_A))
best_k = min(range(K_MIN, n + 1), key=lambda kk: sum(l[kk] for l in losses))
best = sum(l[best_k] for l in losses)
bound = math.sqrt(T * math.log(m) / 2)
print(f"  pişmanlık: Rhei kaybı {alg:.1f}, en iyi sabit k={best_k} kaybı {best:.1f}, "
      f"fark {alg - best:.1f} ≤ Hedge sınırı √(T·ln m/2) = {bound:.1f}")
print(f"  gerçek kriptografiyle çalıştırılan epok: {ok_A}/{T // 10} başarılı "
      f"({real_count} gerçek bileşen), süre {time.time() - t0:.1f} sn")
assert alg - best <= bound + 1e-9 and ok_A == T // 10
print("\nTÜM SINAMALAR GEÇTİ")
