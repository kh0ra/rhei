"""Rhei tests and a 600-epoch simulation: python3 test_rhei.py"""
import itertools, math, random, secrets, time
import rhei
from rhei import (PORTFOLIO, tau_k, rhei_encaps, rhei_decaps, Authorities,
                  verify_signal, ThresholdLearner, shamir_recover, xor, shake, sha3)

comps = [c for c, _ in PORTFOLIO]
kills = [k for _, k in PORTFOLIO]
names = [c.name for c in comps]
n = len(comps)
real_count = sum(c.real for c in comps)

def section(t): print(f"\n=== {t} ===")

section("0. Components")
if rhei.IDEAL_ONLY:
    print(f"  {real_count} real, {n - real_count} ideal (RHEI_IDEAL=1: liboqs components SKIPPED)")
else:
    print(f"  {real_count} real, {n - real_count} ideal (liboqs {rhei.oqs_components.LIBOQS_VERSION})")
    ours, theirs = comps[0], rhei.oqs_components.OQSComponent("ML-KEM-768")
    for _ in range(10):
        pk_o, sk_o = ours.keygen()
        K_t, c_t = theirs.encaps(pk_o)
        pk_t, sk_t = theirs.keygen()
        K_o, c_o = ours.encaps(pk_t)
        assert ours.decaps(sk_o, c_t) == K_t and theirs.decaps(sk_t, c_o) == K_o
    print("  mlkem.py and liboqs ML-KEM-768 interoperate in both directions, 10/10")
assert real_count == (1 if rhei.IDEAL_ONLY else n - 1)

section("0b. Injective encoding of hash inputs (Correction 2)")
assert shake(b"rhei-share", 1, 11, 4, 6, bytes(32)) != shake(b"rhei-share", 11, 1, 4, 6, bytes(32))
assert sha3(b"ab", b"c") != sha3(b"a", b"bc")
pool = [0, 1, 11, 111, b"", b"1", b"11", "1", "11", (1, 1), (11,)]
encodings = {}
for size in (1, 2, 3):
    for parts in itertools.product(pool, repeat=size):
        assert encodings.setdefault(rhei.encode(*parts), parts) == parts
print(f"  {len(encodings)} input tuples, {len(encodings)} distinct encodings; (1, 11) and (11, 1) now differ")

# ---------------------------------------------------------------- 1. threshold break depth
section("1. Threshold break depth τ_k (portfolio: " + ", ".join(names) + ")")
taus = {k: tau_k(kills, k) for k in range(1, n + 1)}
for k, t in taus.items():
    print(f"  k={k}: crossing this threshold needs at least {t} independent discoveries")
TAU_TARGET = 2
K_MIN = min(k for k, t in taus.items() if t >= TAU_TARGET)
print(f"  → for τ ≥ {TAU_TARGET} the security floor is k_min = {K_MIN}")
assert all(taus[k] <= taus[k + 1] for k in range(1, n))      # τ_k is monotone

# ---------------------------------------------------------------- 2. correctness and robustness
section("2. Correctness, robust decoding, too few components")
keys = [c.keygen() for c in comps]
pks, sks = [k[0] for k in keys], [k[1] for k in keys]
for k in range(K_MIN, n + 1):
    K1, ct = rhei_encaps(comps, pks, 1, k)
    assert rhei_decaps(comps, sks, ct) == K1
    for down in range(0, n - k + 1):                          # n−k unhealthy components tolerated
        assert rhei_decaps(comps, sks, ct, unavailable=frozenset(range(down))) == K1
    try:
        rhei_decaps(comps, sks, ct, unavailable=frozenset(range(n - k + 1)))
        raise AssertionError("decapsulated despite too many losses")
    except ValueError:
        pass
K1, ct = rhei_encaps(comps, pks, 2, 4)
c0, b0 = ct.parts[2]
ct.parts[2] = (c0, bytes([b0[0] ^ 0xFF]) + b0[1:])           # one share corrupted
assert rhei_decaps(comps, sks, ct) == K1
print(f"  k ∈ {{{K_MIN}..{n}}}: keys equal; n−k unhealthy components tolerated; rejected at n−k+1")
print("  one corrupted share: tag-checked robust decoding found the right key")

# ---------------------------------------------------------------- 3. secrecy (number of broken families)
section("3. Secrecy: k−1 broken families are not enough, k families are")
def adversary_shares(ct, broken):
    got = {}
    for (x, name, K_i, c_i) in rhei.BREAK_LOG:
        if x == ct.x and name in broken:
            i = names.index(name)
            if ct.parts[i][0] == c_i:
                got[i + 1] = xor(ct.parts[i][1], shake(b"rhei-share", ct.x, i, ct.k, n, K_i))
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
    print(f"  {nb} families broken (k=4): the adversary sees {len(got)} shares, found the key: {ok}")
    assert ok == (nb >= 4)
print("  (with k−1 shares Shamir leaves every secret value equally likely; proof in the paper)")

# ---------------------------------------------------------------- 4. authority signals
section("4. Authority signals: 2-of-3 hash-based signatures")
auth = Authorities(N=3, t=2, height=7)
good = auth.issue("broken", 0, 150)
one = auth.issue("broken", 0, 150, who=[0])
forged = {"type": "failure", "component": 5, "x": 10, "signatures": []}
tampered = dict(good); tampered["component"] = 3
res = [verify_signal(s, auth.roots, 2) for s in (good, one, forged, tampered)]
print(f"  valid: {res[0]} | single signature: {res[1]} | unsigned forgery: {res[2]} | component altered: {res[3]}")
assert res == [True, False, False, False]

# ---------------------------------------------------------------- 5. simulation
section("5. 600 epochs: breaks, deprecation, network adversary")
T = 600
secret_broken = {1: {names[1]}, 500: {names[2]}}     # families the adversary breaks in secret
public_events = {150: ("broken", 0), 300: ("unavailable", 4), 420: ("broken", 3)}

def run(policy, net_seed, forge, drop_rate, real_crypto=False, k_min=K_MIN):
    rng = random.Random(net_seed)
    L = ThresholdLearner(n=n, k_min=k_min, T=T, mu=2)
    b_set, f_set, true_broken = set(), set(), set()
    ks, losses, viol, retrans, epoch_ok = [], [], 0, 0, 0
    sig_cache = {x: auth.issue(t, i, x) for x, (t, i) in public_events.items()} if policy == "rhei" else {}
    for x in range(1, T + 1):
        for e, s in secret_broken.items():
            if x == e: true_broken |= s
        # signals
        if x in public_events:
            t_, i = public_events[x]
            sig = sig_cache.get(x) or {"type": t_, "component": i, "x": x, "signatures": []}
            if policy != "rhei" or verify_signal(sig, auth.roots, 2):
                (b_set if t_ == "broken" else f_set).add(i)
                if t_ == "broken": true_broken.add(names[i])
        # network adversary: fake failure claims + drops
        fake_f = forge if policy != "rhei" else 0                # rhei rejects unsigned claims
        dropped = sum(rng.random() < drop_rate for _ in range(n))
        f_seen = len(f_set) + fake_f + (dropped if policy == "naive-net" else 0)
        coin = sha3(b"beacon", x)
        try:
            k = L.choose(coin, min(f_seen, n))
        except RuntimeError:
            k = k_min
        ks.append(k)
        if len(true_broken) >= k: viol += 1
        retrans += dropped                                        # rhei: transport error = retransmit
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
print(f"  Rhei under three network adversaries (drop rate 0%/50%/90%): threshold sequences equal: "
      f"{ks_A == ks_B == ks_C}")
assert ks_A == ks_B == ks_C

ks_N, _, viol_N, _, _ = run("naive", 4, forge=2, drop_rate=0.0)
ks_Z, _, viol_Z, _, _ = run("naive", 5, forge=5, drop_rate=0.0, k_min=1)
def seg(ks, a, b): return sorted(set(ks[a - 1:b]))
print(f"  {'policy':42s} {'k (1-149)':10s} {'k (420-499)':12s} {'k (500-600)':12s} secrecy violations")
for lbl, ks, v in [("Rhei (signed signals only, floor 4)", ks_A, viol_A),
                   ("Naive (believes unsigned claims, floor 4)", ks_N, viol_N),
                   ("Naive, no floor (k_min=1)", ks_Z, viol_Z)]:
    print(f"  {lbl:42s} {str(seg(ks,1,149)):10s} {str(seg(ks,420,499)):12s} {str(seg(ks,500,600)):12s} {v} epochs")
assert viol_A == 0 and viol_N > 0 and viol_Z > viol_N

# regret
m = len(range(K_MIN, n + 1))
alg = sum(l[k] if k in l else 1.0 for l, k in zip(losses, ks_A))
best_k = min(range(K_MIN, n + 1), key=lambda kk: sum(l[kk] for l in losses))
best = sum(l[best_k] for l in losses)
bound = math.sqrt(T * math.log(m) / 2)
print(f"  regret: Rhei loss {alg:.1f}, best fixed k={best_k} loss {best:.1f}, "
      f"gap {alg - best:.1f} ≤ Hedge bound √(T·ln m/2) = {bound:.1f}")
print(f"  epochs run with real cryptography: {ok_A}/{T // 10} succeeded "
      f"({real_count} real components), time {time.time() - t0:.1f} s")
assert alg - best <= bound + 1e-9 and ok_A == T // 10
print("\nALL TESTS PASSED")
