"""Rhei tests and a 600-epoch simulation: python3 test_rhei.py"""
import functools, itertools, math, random, secrets, time
import rhei
from rhei import (PORTFOLIO, tau_k, rhei_encaps, rhei_decaps, Authorities,
                  verify_signal, ThresholdLearner, shamir_recover, xor, shake, sha3,
                  GENESIS, BulletinChain, NoSafeThreshold, bulletin_digest, depth_threshold,
                  hit, margin_threshold, residual_depth, sign_bulletin)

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

# ---------------------------------------------------------------- 4. authority signals and bulletins
section("4. Authority signals and chained bulletins: 2-of-3 hash-based signatures")
auth = Authorities(N=3, t=2, height=7)
good = auth.issue("broken", 0, 150)
one = auth.issue("broken", 0, 150, who=[0])
forged = {"type": "failure", "component": 5, "x": 10, "signatures": []}
tampered = dict(good); tampered["component"] = 3
res = [verify_signal(s, auth.roots, 2) for s in (good, one, forged, tampered)]
print(f"  signal  valid: {res[0]} | single signature: {res[1]} | unsigned forgery: {res[2]} | component altered: {res[3]}")
assert res == [True, False, False, False]

chain = BulletinChain(auth.roots, 2)
first = sign_bulletin(auth, 1, {0}, set(), GENESIS)
second = sign_bulletin(auth, 2, {0}, {4}, bulletin_digest(1, {0}, set(), GENESIS))
lone = sign_bulletin(auth, 1, set(), set(), GENESIS, who=[0])
unsigned = {"x": 1, "broken": (), "unavailable": (0, 1), "previous": GENESIS, "signatures": []}
altered = dict(first); altered["broken"] = ()
accepted = {
    "single signature": chain.accept(lone),
    "unsigned forgery": chain.accept(unsigned),
    "status altered": chain.accept(altered),
    "epoch skipped": chain.accept(second),
    "valid epoch 1": chain.accept(first),
    "replay of epoch 1": chain.accept(first),
    "valid epoch 2": chain.accept(second),
}
print("  bulletin  " + " | ".join(f"{label}: {ok}" for label, ok in accepted.items()))
assert [label for label, ok in accepted.items() if ok] == ["valid epoch 1", "valid epoch 2"]
assert chain.status(2) == ({0}, {4})

# ---------------------------------------------------------------- 5. threshold rules
section("5. Threshold rules: residual depth versus the flat margin")
TAU_STAR = TAU_TARGET
MU = TAU_STAR - 1
assert depth_threshold(kills, set(), set(), TAU_STAR) == K_MIN == margin_threshold(n, K_MIN, MU, 0, 0)
mceliece = {names.index("Classic-McEliece-460896")}
k_depth = depth_threshold(kills, mceliece, set(), TAU_STAR)
k_flat = margin_threshold(n, K_MIN, MU, len(mceliece), 0)
after_lattice = mceliece | hit(kills, {"generic-lattice"})
print(f"  nothing broken: both rules choose k={K_MIN}")
print(f"  McEliece announced broken: depth rule k={k_depth}, flat margin k={k_flat}; one further "
      f"discovery (generic lattice) breaks {len(after_lattice)} families in total")
assert (k_depth, k_flat) == (5, 4) and residual_depth(kills, mceliece, k_flat) == 1
assert k_flat <= len(after_lattice) < k_depth
try:
    depth_threshold(kills, {0, 3}, {4, 5}, TAU_STAR)
    raise AssertionError("started without the required depth")
except NoSafeThreshold as alarm:
    print(f"  two broken, two unavailable: epoch refused ({alarm})")

# ---------------------------------------------------------------- 6. simulation
section("6. 600 epochs: discoveries, deprecation, network adversary")
T = 600
PUBLIC_DISCOVERIES = {150: "module/cyclic-structure", 420: "quasi-cyclic-code"}
DEPRECATIONS = {300: names.index("Classic-McEliece-460896")}
SECRET_PAPER = {1: "quasi-cyclic-code", 500: "NTRU-Prime-structure"}
SECRET_LATTICE = {1: "quasi-cyclic-code", 425: "generic-lattice"}

def public_status(x):
    discoveries = {d for e, d in PUBLIC_DISCOVERIES.items() if e <= x}
    return hit(kills, discoveries), {i for e, i in DEPRECATIONS.items() if e <= x}

def truly_broken(secret, x):
    public = {d for e, d in PUBLIC_DISCOVERIES.items() if e <= x}
    return hit(kills, public | {d for e, d in secret.items() if e <= x})

@functools.lru_cache(maxsize=None)
def cached_depth_threshold(broken, unavailable):
    return depth_threshold(kills, broken, unavailable, TAU_STAR)

t0 = time.time()
board = Authorities(N=3, t=2, height=10)
bulletins, previous = [], GENESIS
for x in range(1, T + 1):
    broken, unavailable = public_status(x)
    bulletins.append(sign_bulletin(board, x, broken, unavailable, previous))
    previous = bulletin_digest(x, broken, unavailable, previous)
signals = {150: board.issue("broken", 0, 150), 300: board.issue("unavailable", 4, 300),
           420: board.issue("broken", 3, 420)}

def run(policy, secret, seed=0, withhold=0.0, drop=0.0, replay=False, suppressed=(), real_crypto=False):
    rng = random.Random(seed)
    chain = BulletinChain(board.roots, 2)
    learner = ThresholdLearner(n=n, k_min=K_MIN, T=T, mu=2)
    heard_broken, heard_unavailable = set(), set()
    out = {"ks": {}, "violations": 0, "stalled": 0, "refused": 0, "real_ok": 0, "replays": 0,
           "retransmissions": 0, "loss": 0.0}
    for x in range(1, T + 1):
        out["retransmissions"] += sum(rng.random() < drop for _ in range(n))
        if policy in ("rhei", "flat1", "flat3", "hedge"):
            if replay and chain.bulletins and rng.random() < 0.2:
                out["replays"] += 1
                assert not chain.accept(rng.choice(chain.bulletins))
            if rng.random() >= withhold:
                while len(chain.bulletins) < x:
                    y = len(chain.bulletins) + 1
                    assert chain.accept(bulletins[y - 1])
                    if y < x:
                        b_y, f_y = chain.status(y)
                        learner.update(len(b_y), len(f_y))
            if len(chain.bulletins) < x:
                out["stalled"] += 1
                continue
            broken, unavailable = chain.status(x)
            try:
                if policy == "rhei":
                    k = cached_depth_threshold(frozenset(broken), frozenset(unavailable))
                elif policy == "hedge":
                    k = learner.choose(sha3(b"beacon", x), len(unavailable))
                else:
                    k = margin_threshold(n, K_MIN, int(policy[4:]), len(broken), len(unavailable))
            except NoSafeThreshold:
                out["refused"] += 1
                continue
            finally:
                learner.update(len(broken), len(unavailable))
        elif policy == "naive":
            broken, unavailable = public_status(x)
            claimed = max(len(unavailable), n - K_MIN)
            k = learner.choose(sha3(b"beacon", x), claimed)
            learner.update(len(broken), claimed)
        else:
            signal = signals.get(x)
            if signal and x not in suppressed and verify_signal(signal, board.roots, 2):
                (heard_broken if signal["type"] == "broken" else heard_unavailable).add(signal["component"])
            broken, unavailable = set(heard_broken), set(heard_unavailable)
            k = cached_depth_threshold(frozenset(broken), frozenset(unavailable))
        out["ks"][x] = k
        out["violations"] += len(truly_broken(secret, x)) >= k
        out["loss"] += learner.loss(k, *map(len, public_status(x)))
        if real_crypto and x % 10 == 0:
            key, ct = rhei_encaps(comps, pks, x, k)
            out["real_ok"] += rhei_decaps(comps, sks, ct, unavailable=frozenset(unavailable)) == key
    return out

reference = run("rhei", SECRET_PAPER, real_crypto=True)
assert reference["stalled"] == 0 and reference["violations"] == 0 and reference["real_ok"] == T // 10
for policy in ("rhei", "hedge"):
    calm = run(policy, SECRET_PAPER)
    attacked = [run(policy, SECRET_PAPER, seed=s, withhold=w, drop=d, replay=True)
                for s, w, d in ((1, 0.1, 0.5), (2, 0.3, 0.9), (3, 0.6, 0.9))]
    for result in attacked:
        assert result["stalled"] > 0 and result["replays"] > 0
        assert all(k == calm["ks"][x] for x, k in result["ks"].items())
    print(f"  {policy}: under three network adversaries every started epoch uses the reference threshold; "
          f"stalled epochs {[r['stalled'] for r in attacked]}, replayed bulletins rejected "
          f"{sum(r['replays'] for r in attacked)}/{sum(r['replays'] for r in attacked)}")
assert all(r["violations"] == 0 for r in [run("rhei", SECRET_PAPER, seed=4, withhold=0.5)])

def seg(ks, a, b): return sorted({ks[x] for x in range(a, b + 1) if x in ks})
rows = [("Rhei v0.2: depth rule, fresh bulletins", "rhei", {}),
        ("flat margin rule (mu=1), fresh bulletins", "flat1", {}),
        ("flat margin rule (mu=3), fresh bulletins", "flat3", {}),
        ("Hedge (v0.1 learner), fresh bulletins", "hedge", {}),
        ("v0.1 learner believing unsigned claims", "naive", {}),
        ("depth rule, signals without freshness", "unfresh", {"suppressed": (420,)})]
results = {}
for label, secret in (("each discovery breaks one family", SECRET_PAPER),
                      ("one discovery breaks three families", SECRET_LATTICE)):
    print(f"  scenario: {label}")
    print(f"    {'policy':42s} {'k (1-149)':10s} {'k (150-419)':12s} {'k (420-600)':12s} "
          f"{'violations':11s} refused")
    for name, policy, options in rows:
        result = results[(label, policy)] = run(policy, secret, **options)
        ks = result["ks"]
        print(f"    {name:42s} {str(seg(ks, 1, 149)):10s} {str(seg(ks, 150, 419)):12s} "
              f"{str(seg(ks, 420, 600)):12s} {result['violations']:<11d} {result['refused']}")
single, burst = "each discovery breaks one family", "one discovery breaks three families"
assert all(results[(single, policy)]["violations"] == 0 for _, policy, _ in rows)
for scenario in (single, burst):
    assert (results[(scenario, "rhei")]["violations"], results[(scenario, "rhei")]["refused"]) == (0, 0)
    assert (results[(scenario, "flat3")]["violations"], results[(scenario, "flat3")]["refused"]) == (0, T - 419)
assert results[(burst, "flat1")]["violations"] == T - 424
assert results[(burst, "naive")]["violations"] == T - 424
assert results[(burst, "unfresh")]["violations"] == T - 424
assert 0 < results[(burst, "hedge")]["violations"] < T - 424

m = len(range(K_MIN, n + 1))
bound = math.sqrt(T * math.log(m) / 2)
hedge = ThresholdLearner(n=n, k_min=K_MIN, T=T, mu=2)
hedge_loss = results[(single, "hedge")]["loss"]
rule_loss = sum(hedge.loss(margin_threshold(n, K_MIN, hedge.mu, len(b), len(f)), len(b), len(f))
                for b, f in map(public_status, range(1, T + 1)))
print(f"  v0.1 loss (mu={hedge.mu}) over {T} epochs: Hedge {hedge_loss:.1f}, margin rule with the same mu "
      f"{rule_loss:.1f}; Hedge bound √(T·ln m/2) = {bound:.1f}")
print(f"  epochs run with real cryptography: {reference['real_ok']}/{T // 10} succeeded "
      f"({real_count} real components), time {time.time() - t0:.1f} s")
assert rule_loss == 0 and 0 < hedge_loss <= bound
print("\nALL TESTS PASSED")
