"""v0.2 yeni teoremlerinin sayısal sınamaları."""
import itertools, random
from fractions import Fraction as Fr
rng = random.Random(3)

# --- T1: polinom MAC tek kullanımlık sahtecilik sınırı  ε ≤ L/p ---------------
p, L = 31, 3
worst = Fr(0)
for dvec in itertools.product(range(p), repeat=L):
    if not any(dvec): continue
    for dt in range(p):
        roots = sum(1 for a in range(p) if (sum(dvec[i] * pow(a, i + 1, p) for i in range(L)) - dt) % p == 0)
        worst = max(worst, Fr(roots, p))
print(f"T1 MAC: en kötü sahtecilik {worst} ≤ L/p = {Fr(L, p)} :", worst <= Fr(L, p))

# --- T2: iç çarpım çıkarıcı: tek bit sapma ve çok bitli (GF(2^N)) SD sınırı -------
N = 6; MOD = 0b1000011          # x^6 + x + 1, GF(2^6) ilkel
def gmul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        b >>= 1; a <<= 1
        if a & (1 << N): a ^= MOD
    return r
ip = lambda x, y: bin(x & y).count("1") & 1
ok1 = ok2 = True; maxr1 = maxr2 = 0
for _ in range(300):
    k1, k2 = rng.randint(3, 6), rng.randint(3, 6)
    S = rng.sample(range(64), 2 ** k1); T = rng.sample(range(64), 2 ** k2)
    bias = abs(sum((-1) ** ip(x, y) for x in S for y in T)) / (len(S) * len(T))
    b1 = 2 ** ((N - k1 - k2) / 2); maxr1 = max(maxr1, bias / b1); ok1 &= bias <= b1 + 1e-12
    m = 2; alpha = 2
    cnt = [0] * 4
    for x in S:
        for y in T:
            z = ip(x, y) | (ip(x, gmul(alpha, y)) << 1); cnt[z] += 1
    tot = len(S) * len(T); sd = 0.5 * sum(abs(c / tot - 1 / 4) for c in cnt)
    b2 = 2 ** ((m + N - k1 - k2) / 2 - 1); maxr2 = max(maxr2, sd / b2); ok2 &= sd <= b2 + 1e-12
print(f"T2 çıkarıcı: tek bit sınırı tutuyor {ok1} (en kötü oran {maxr1:.3f}); "
      f"çok bit SD sınırı tutuyor {ok2} (en kötü oran {maxr2:.3f})")

# --- T3: dayanıklılık–gizlilik: Shamir t = n - D, GF(7), n = 4 -------------------
q, n, D = 7, 4, 1; t = n - D
def shares(sec, coeffs): return [(sec + sum(c * pow(i, j + 1, q) for j, c in enumerate(coeffs))) % q for i in range(1, n + 1)]
dist = {}
for sec in range(q):
    for co in itertools.product(range(q), repeat=t - 1):
        sh = shares(sec, co)
        for Lset in itertools.combinations(range(n), t - 1):
            dist.setdefault((Lset, sec), {}).setdefault(tuple(sh[i] for i in Lset), 0)
            dist[(Lset, sec)][tuple(sh[i] for i in Lset)] += 1
secret_ok = all(dist[(Ls, 0)] == dist[(Ls, s)] for (Ls, s) in dist)
def recon(pts):
    tot = 0
    for i, (xi, yi) in enumerate(pts):
        num = den = 1
        for j, (xj, _) in enumerate(pts):
            if i != j: num = num * (-xj) % q; den = den * (xi - xj) % q
        tot = (tot + yi * num * pow(den, q - 2, q)) % q
    return tot
rec_ok = all(recon([(i + 1, shares(s, co)[i]) for i in Q]) == s
             for s in range(q) for co in itertools.product(range(q), repeat=t - 1)
             for Q in itertools.combinations(range(n), t))
leak_ok = rec_ok   # L = t = n - D kanal dinleyen saldırgan, B'nin yaptığı gibi çözer
print(f"T3 sınır: L={t-1} gizli {secret_ok}; herhangi {t} payla çözülüyor {rec_ok}; "
      f"L+D = n olunca saldırgan da çözer {leak_ok}")

# --- T4: kaydırma argümanı, eşikli düğümler (Shamir) + zincir, küçük tüketici -----
# c=0, 1 yol, 3 düğüm (t=2 / GF(5)); bozuk düğüm kümesi < t ise anahtar görüşten bağımsız
q, m, th = 5, 3, 2
viol = 0; checked = 0
for C in [(), (0,), (1,), (2,), (0, 1)]:
    for pathleak in (True, False):
        table = {}
        for s_path in range(q):
            for U in range(q):
                for a1 in range(q):
                    sh = [(U + a1 * (j + 1)) % q for j in range(m)]
                    K = (s_path + U) % q
                    view = (s_path if pathleak else None, tuple(sh[j] for j in C))
                    table.setdefault(view, [0] * q)[K] += 1
        indep = all(len(set(v)) == 1 for v in table.values())
        should = (not pathleak) or len(C) < th
        checked += 1
        if should and not indep: viol += 1
        if not should and indep: viol += 1
print(f"T4 eşikli düğüm + Teorem 6.1: {checked} durum, ihlal {viol}")

# --- T5: teminat başa baş:  B ≥ r(1-p)/p  ⇔  sürekli hile beklenen kârı ≤ 0 --------
for p_ in (0.05, 0.1, 0.3):
    r = 1.0; B = r * (1 - p_) / p_
    exp_gain = sum((1 - p_) ** k * p_ * (k * r) for k in range(0, 5000))  # yakalanana dek kazanç
    print(f"T5 p={p_}: beklenen kazanç {exp_gain:.4f} = r(1-p)/p {r*(1-p_)/p_:.4f}; teminat bunu karşılıyor")
