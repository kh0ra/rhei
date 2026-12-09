"""Rhei tests and a 600-epoch simulation: python3 test_rhei.py"""
import copy, dataclasses, functools, itertools, math, random, secrets, time
import rhei
from rhei import (PORTFOLIO, tau_k, rhei_encaps, rhei_decaps, Authorities,
                  verify_signal, ThresholdLearner, shamir_recover, xor, shake, sha3,
                  GENESIS, BulletinChain, NoSafeThreshold, bulletin_digest, depth_threshold,
                  hit, margin_threshold, residual_depth, sign_bulletin,
                  rhei_cca_decaps, rhei_cca_encaps, rhei_cca_encrypt,
                  coverage, share_points, weighted_threshold)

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

def truncated(signatures):
    return [(j, (s[0], [], s[2], s[3])) for j, s in signatures]
forged_bulletin = {"x": 3, "broken": (), "unavailable": (), "previous": chain.head,
                   "signatures": truncated(second["signatures"])}
forged_signal = dict(good, component=3, signatures=truncated(good["signatures"]))
assert not chain.accept(forged_bulletin) and not verify_signal(forged_signal, auth.roots, 2)
print("  truncated signatures copied from published ones: forged bulletin and forged signal rejected")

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
SECRET_SINGLE = {1: "quasi-cyclic-code", 425: "NTRU-Prime-structure"}
SECRET_BURST = {1: "quasi-cyclic-code", 425: "generic-lattice"}

def public_status(x):
    discoveries = {d for e, d in PUBLIC_DISCOVERIES.items() if e <= x}
    return hit(kills, discoveries), {i for e, i in DEPRECATIONS.items() if e <= x}

def discoveries_held(secret, x):
    return ({d for e, d in PUBLIC_DISCOVERIES.items() if e <= x}
            | {d for e, d in secret.items() if e <= x})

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

def hostile_bulletin(chain, rng):
    y = len(chain.bulletins) + 1
    kind = rng.choice(("replay", "single key", "truncated signatures", "fork", "future"))
    if kind == "single key":
        return kind, sign_bulletin(board, y, (), (), chain.head, who=[2])
    if kind == "future" and y < T:
        return kind, bulletins[y]
    if not chain.bulletins:
        return None, None
    if kind == "replay":
        return kind, rng.choice(chain.bulletins)
    if kind == "truncated signatures":
        return kind, {"x": y, "broken": (), "unavailable": (), "previous": chain.head,
                      "signatures": truncated(chain.bulletins[-1]["signatures"])}
    if kind == "fork":
        return kind, sign_bulletin(board, y - 1, (), (), chain.bulletins[-1]["previous"], who=[2])
    return None, None

def run(policy, secret, seed=0, withhold=0.0, hostile=False, suppressed=(), real_crypto=False):
    rng = random.Random(seed)
    chain = BulletinChain(board.roots, 2)
    learner = ThresholdLearner(n=n, k_min=K_MIN, T=T, mu=2)
    heard_broken, heard_unavailable = set(), set()
    broken_by_the_end = hit(kills, discoveries_held(secret, T))
    out = {"ks": {}, "leaks": 0, "exposed_later": 0, "covered": 0, "stalled": 0, "refused": 0,
           "real_ok": 0, "hostile": 0, "loss": 0.0}
    for x in range(1, T + 1):
        if policy in ("rhei", "flat1", "flat3", "hedge"):
            if hostile and rng.random() < 0.2:
                kind, forged = hostile_bulletin(chain, rng)
                if forged is not None:
                    out["hostile"] += 1
                    assert not chain.accept(forged), kind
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
        out["leaks"] += len(hit(kills, discoveries_held(secret, x))) >= k
        out["exposed_later"] += len(broken_by_the_end) >= k
        if policy == "rhei":
            unannounced = {d for d in discoveries_held(secret, T) if not hit(kills, {d}) <= broken}
            if len(unannounced) <= TAU_STAR - 1:
                assert len(broken | broken_by_the_end) < k
                out["covered"] += 1
        out["loss"] += learner.loss(k, *map(len, public_status(x)))
        if real_crypto and x % 10 == 0:
            key, ct = rhei_encaps(comps, pks, x, k)
            out["real_ok"] += rhei_decaps(comps, sks, ct, unavailable=frozenset(unavailable),
                                          policy=(x, k)) == key
    return out

reference = run("rhei", SECRET_SINGLE, real_crypto=True)
assert reference["stalled"] == 0 and reference["leaks"] == 0 and reference["real_ok"] == T // 10
for policy in ("rhei", "hedge"):
    calm = run(policy, SECRET_SINGLE)
    attacked = [run(policy, SECRET_SINGLE, seed=s, withhold=w, hostile=True)
                for s, w in ((1, 0.1), (2, 0.3), (3, 0.6))]
    for result in attacked:
        assert result["stalled"] > 0 and result["hostile"] > 0
        assert all(k == calm["ks"][x] for x, k in result["ks"].items())
    hostile_total = sum(r["hostile"] for r in attacked)
    print(f"  {policy}: under three network adversaries every started epoch uses the reference threshold; "
          f"stalled epochs {[r['stalled'] for r in attacked]}; replayed, forked, future, single-key and "
          f"truncated-signature bulletins rejected {hostile_total}/{hostile_total}")

def seg(ks, a, b): return sorted({ks[x] for x in range(a, b + 1) if x in ks})
rows = [("Rhei v0.2: depth rule, fresh bulletins", "rhei", {}),
        ("flat margin rule (mu=1), fresh bulletins", "flat1", {}),
        ("flat margin rule (mu=3), fresh bulletins", "flat3", {}),
        ("Hedge (v0.1 learner), fresh bulletins", "hedge", {}),
        ("v0.1 learner believing unsigned claims", "naive", {}),
        ("depth rule, signals without freshness", "unfresh", {"suppressed": (420,)})]
single = {policy: run(policy, SECRET_SINGLE, **options) for _, policy, options in rows}
burst = {policy: run(policy, SECRET_BURST, **options) for _, policy, options in rows}
print("  scenario: the secret discovery of epoch 425 breaks three families (generic lattice)")
print(f"    {'policy':42s} {'k (1-149)':10s} {'k (150-419)':12s} {'k (420-600)':12s} "
      f"{'leaks at use':13s} {'exposed by the end':19s} refused")
for name, policy, _ in rows:
    result = burst[policy]
    ks = result["ks"]
    print(f"    {name:42s} {str(seg(ks, 1, 149)):10s} {str(seg(ks, 150, 419)):12s} "
          f"{str(seg(ks, 420, 600)):12s} {result['leaks']:<13d} {result['exposed_later']:<19d} {result['refused']}")
too_low = sum(burst["unfresh"]["ks"][x] < burst["rhei"]["ks"][x] for x in range(1, T + 1))
print(f"  suppressing the one valid signal of epoch 420 leaves the threshold too low in {too_low} epochs")
print(f"  scenario where that discovery breaks one family (NTRU Prime structure): no policy leaks, "
      f"at use or by the end; the flat margin with mu=3 still refuses {single['flat3']['refused']} epochs")
print(f"  residual depth theorem: its hypothesis holds in {single['rhei']['covered']} and "
      f"{burst['rhei']['covered']} epochs of the two scenarios; none of them is exposed, also by the end")
assert all(result["leaks"] == 0 and result["exposed_later"] == 0 for result in single.values())
assert single["flat3"]["refused"] == T - 419 and single["rhei"]["refused"] == 0
expected = {"rhei": (0, 419, 0), "flat1": (T - 424, T, 0), "flat3": (0, 149, T - 419),
            "naive": (T - 424, T, 0), "unfresh": (T - 424, T, 0)}
for policy, numbers in expected.items():
    assert (burst[policy]["leaks"], burst[policy]["exposed_later"], burst[policy]["refused"]) == numbers, policy
assert 0 < burst["hedge"]["leaks"] < T - 424 and too_low == T - 419
assert single["rhei"]["covered"] == burst["rhei"]["covered"] == T - 419

m = len(range(K_MIN, n + 1))
bound = math.sqrt(T * math.log(m) / 2)
hedge = ThresholdLearner(n=n, k_min=K_MIN, T=T, mu=2)
hedge_loss = single["hedge"]["loss"]
rule_loss = sum(hedge.loss(margin_threshold(n, K_MIN, hedge.mu, len(b), len(f)), len(b), len(f))
                for b, f in map(public_status, range(1, T + 1)))
print(f"  v0.1 loss (mu={hedge.mu}) over {T} epochs: Hedge {hedge_loss:.1f}, margin rule with the same mu "
      f"{rule_loss:.1f}; Hedge bound √(T·ln m/2) = {bound:.1f}")
print(f"  epochs run with real cryptography: {reference['real_ok']}/{T // 10} succeeded "
      f"({real_count} real components), time {time.time() - t0:.1f} s")
assert rule_loss == 0 and 0 < hedge_loss <= bound

# ---------------------------------------------------------------- 7. CCA variant
section("7. CCA variant: re-encryption check with explicit rejection")
t0 = time.time()

def cca_open(ct, **options):
    try:
        return rhei_cca_decaps(comps, pks, sks, ct, **options)
    except ValueError:
        return None

def flipped(data):
    return bytes([data[0] ^ 1]) + data[1:]

def with_part(ct, index, part):
    changed = copy.deepcopy(ct)
    changed.parts[index] = part
    return changed

for k in range(K_MIN, n + 1):
    key, ct = rhei_cca_encaps(comps, pks, 7, k)
    for down in itertools.combinations(range(n), n - k):
        assert cca_open(ct, unavailable=frozenset(down)) == key
    assert cca_open(ct, unavailable=frozenset(range(n - k + 1))) is None
print(f"  k in {{{K_MIN}..{n}}}: keys equal for every set of n-k unavailable components; rejected at n-k+1")

key, ct = rhei_cca_encaps(comps, pks, 8, 4)
mutants = []
for i, (c_i, body) in enumerate(ct.parts):
    mutants += [with_part(ct, i, (flipped(c_i), body)), with_part(ct, i, (c_i, flipped(body)))]
mutants += [dataclasses.replace(ct, check=flipped(ct.check)), dataclasses.replace(ct, x=ct.x + 1),
            dataclasses.replace(ct, k=5), dataclasses.replace(ct, k=3)]
_, other = rhei_cca_encaps(comps, pks, 8, 4)
mutants += [with_part(ct, i, other.parts[i]) for i in range(n)]
for unavailable in (frozenset(), frozenset({0, 1}), frozenset({4, 5})):
    assert all(cca_open(mutant, unavailable=unavailable) is None for mutant in mutants)
assert cca_open(ct) == key
print(f"  {len(mutants)} modified ciphertexts (every c_i, every body, check value, epoch, threshold, "
      f"spliced components): all rejected under three availability sets")

cpa_key, cpa_ct = rhei_encaps(comps, pks, 8, 4)
c2, b2 = cpa_ct.parts[2]
cpa_ct.parts[2] = (c2, flipped(b2))
assert rhei_decaps(comps, sks, cpa_ct) == cpa_key and cca_open(with_part(ct, 2, (ct.parts[2][0], flipped(ct.parts[2][1])))) is None
print("  the same corrupted body: tolerated by the CPA variant, rejected by the CCA variant")

assert cca_open(ct, policy=(8, 4)) == key and cca_open(ct, policy=(8, 5)) is None and cca_open(ct, policy=(9, 4)) is None
assert cca_open(ct, unavailable=frozenset({10, 11, 12})) == key
malformed = [dataclasses.replace(ct, k=True), dataclasses.replace(ct, x=1.5),
             dataclasses.replace(ct, check="0" * 32), with_part(ct, 0, (None, ct.parts[0][1])),
             with_part(ct, 0, (ct.parts[0][0], "0" * 32)), dataclasses.replace(ct, parts=ct.parts[:-1])]
assert all(cca_open(bad) is None for bad in malformed)
replaced_pk, replaced_sk = comps[1].keygen()
try:
    rhei_cca_decaps(comps, pks[:1] + [replaced_pk] + pks[2:], sks[:1] + [replaced_sk] + sks[2:], ct)
    raise AssertionError("accepted under a substituted public key")
except ValueError:
    pass
print(f"  epoch policy (x, k) enforced; a substituted component key pair and {len(malformed)} "
      f"malformed inputs are rejected")

class FailingDecaps:
    def __init__(self, inner):
        self.inner, self.name, self.real = inner, inner.name, inner.real
    def decaps(self, sk, c):
        return bytes(len(self.inner.decaps(sk, c)))
    def encaps_derand(self, pk, read):
        return self.inner.encaps_derand(pk, read)
faulty = comps[:2] + [FailingDecaps(comps[2])] + comps[3:]
assert rhei_cca_decaps(faulty, pks, sks, ct) == key
try:
    rhei_cca_decaps(faulty, pks, sks, ct, unavailable=frozenset({0, 1}))
    raise AssertionError("decapsulated with fewer than k correct shares")
except ValueError:
    pass
print("  one failing component decapsulation is absorbed while more than k shares are available")

messages = [secrets.token_bytes(32) for _ in range(3)]
honest = {m: rhei_cca_encrypt(comps, pks, 9, 4, m) for m in messages}
assert all(rhei_cca_encrypt(comps, pks, 9, 4, m) == ct_m for m, ct_m in honest.items())
def simulated_open(candidate, unavailable):
    if n - len(unavailable) < candidate.k:
        return None
    for m, ct_m in honest.items():
        if ct_m == candidate:
            return rhei._cca_key(rhei._cca_context(comps, pks, candidate.x, candidate.k), m, candidate)
    return None
first, second = honest[messages[0]], honest[messages[1]]
pool = list(honest.values())
for i, (c_i, body) in enumerate(first.parts):
    pool += [with_part(first, i, (flipped(c_i), body)), with_part(first, i, (c_i, flipped(body))),
             with_part(first, i, second.parts[i])]
pool += [dataclasses.replace(first, check=second.check), dataclasses.replace(first, k=5)]
cases = 0
for candidate in pool:
    for unavailable in (frozenset(), frozenset({1, 3}), frozenset({0, 1, 2})):
        assert cca_open(candidate, unavailable=unavailable) == simulated_open(candidate, unavailable)
        cases += 1
print(f"  simulator without secret keys agrees with real decapsulation in {cases}/{cases} cases "
      f"({len(pool)} ciphertexts, 3 availability sets); time {time.time() - t0:.1f} s")

section("8. Weighted shares: weights (1, 1, 0, 1, 1, 2) from the allocation game")
t0 = time.time()
WEIGHTS = [1, 1, 0, 1, 1, 2]
TOTAL = sum(WEIGHTS)
POINTS = share_points(WEIGHTS)

def weight_of(families):
    return sum(WEIGHTS[i] for i in families)

def opened(decaps, *args, **options):
    try:
        return decaps(*args, **options)
    except ValueError:
        return None

assert rhei_cca_encrypt(comps, pks, 9, 4, messages[0], weights=[1] * n) == honest[messages[0]]
assert rhei._cca_context(comps, pks, 9, 4, WEIGHTS) != rhei._cca_context(comps, pks, 9, 4)
every_down = [frozenset(down) for size in range(n + 1) for down in itertools.combinations(range(n), size)]
for k in (3, 5):
    key, ct = rhei_encaps(comps, pks, 20 + k, k, weights=WEIGHTS)
    assert ct.parts[2] == (b"", b"") and [len(body) for _, body in ct.parts] == [32 * w for w in WEIGHTS]
    for down in every_down:
        expected = key if TOTAL - weight_of(down) >= k else None
        assert opened(rhei_decaps, comps, sks, ct, unavailable=down, weights=WEIGHTS) == expected
    key, ct = rhei_cca_encaps(comps, pks, 30 + k, k, weights=WEIGHTS)
    assert ct.parts[2] == (b"", b"")
    for down in every_down:
        expected = key if TOTAL - weight_of(down) >= k else None
        assert cca_open(ct, unavailable=down, weights=WEIGHTS) == expected
opening = sum(TOTAL - weight_of(down) >= 5 for down in every_down)
print(f"  {TOTAL} shares, k in {{3, 5}}, CPA and CCA: for each of the {len(every_down)} unavailable sets "
      f"the key is recovered exactly when the remaining weight reaches k ({opening} sets for k=5)")

k_w = weighted_threshold(kills, WEIGHTS, (), (), 3)
rhei.BREAK_LOG.clear()
key, ct = rhei_encaps(comps, pks, 40, k_w, weights=WEIGHTS)
h = rhei._bind(ct.x, ct.k, ct.parts)

def weighted_adversary_shares(ct, families):
    got = {}
    for (x, name, K_i, c_i) in rhei.BREAK_LOG:
        i = names.index(name)
        if x == ct.x and i in families and ct.parts[i][0] == c_i:
            for t, p in enumerate(POINTS[i]):
                mask = shake(b"rhei-share", ct.x, p - 1, ct.k, TOTAL, K_i)
                got[p] = xor(ct.parts[i][1][32 * t:32 * (t + 1)], mask)
    return got

events = sorted(set().union(*kills))
worst = 0
for size in range(3):
    for discoveries in itertools.combinations(events, size):
        got = weighted_adversary_shares(ct, hit(kills, discoveries))
        assert len(got) == weight_of(hit(kills, discoveries)) <= k_w - 1
        assert not got or shake(b"rhei-key", shamir_recover(got), h) != key
        worst = max(worst, len(got))
groups = hit(kills, {"generic-lattice", "generic-code", "isogeny-structure"})
got = weighted_adversary_shares(ct, groups)
assert len(got) == TOTAL and shake(b"rhei-key", shamir_recover(dict(list(got.items())[:k_w])), h) == key
print(f"  tau*=3 gives k={k_w}: every set of at most 2 discoveries yields at most {worst} = k-1 shares "
      f"and misses the key; the three group discoveries yield {len(got)} shares and find it")

key, ct = rhei_cca_encaps(comps, pks, 50, 3, weights=WEIGHTS)
mutants = []
for i, (c_i, body) in enumerate(ct.parts):
    if not WEIGHTS[i]:
        mutants += [with_part(ct, i, (b"\x00", b"")), with_part(ct, i, (b"", bytes(32)))]
        continue
    mutants.append(with_part(ct, i, (flipped(c_i), body)))
    mutants += [with_part(ct, i, (c_i, body[:32 * t] + flipped(body[32 * t:]))) for t in range(WEIGHTS[i])]
mutants += [dataclasses.replace(ct, check=flipped(ct.check)), dataclasses.replace(ct, x=ct.x + 1),
            dataclasses.replace(ct, k=ct.k + 1), dataclasses.replace(ct, k=ct.k - 1)]
_, other = rhei_cca_encaps(comps, pks, 50, 3, weights=WEIGHTS)
mutants += [with_part(ct, i, other.parts[i]) for i in range(n) if WEIGHTS[i]]
malformed = [dataclasses.replace(ct, k=True), dataclasses.replace(ct, x=1.5),
             dataclasses.replace(ct, check="0" * 32), dataclasses.replace(ct, k=0),
             dataclasses.replace(ct, k=TOTAL + 1), with_part(ct, 0, (None, ct.parts[0][1])),
             with_part(ct, 5, (ct.parts[5][0], ct.parts[5][1][:32])),
             with_part(ct, 5, (ct.parts[5][0], ct.parts[5][1] + bytes(32))),
             dataclasses.replace(ct, parts=ct.parts[:-1])]
for unavailable in (frozenset(), frozenset({0, 1}), frozenset({2}), frozenset({5})):
    assert all(cca_open(bad, unavailable=unavailable, weights=WEIGHTS) is None for bad in mutants + malformed)
assert cca_open(ct, weights=WEIGHTS) == key
foreign = [[1] * n, [2, 1, 0, 1, 1, 1], [1, 1, 0, 1, 2, 1], [0, 1, 1, 1, 1, 2]]
assert all(cca_open(ct, weights=weights) is None for weights in foreign)
unit_key, unit_ct = rhei_cca_encaps(comps, pks, 50, 3)
assert cca_open(unit_ct, weights=WEIGHTS) is None
print(f"  {len(mutants)} modified ciphertexts (every c_i, every share of every body, the empty part of "
      f"the family without shares, check value, epoch, threshold, spliced components) and "
      f"{len(malformed)} malformed inputs: all rejected under four availability sets; "
      f"{len(foreign)} other weight vectors and a unit-weight ciphertext rejected")
for intact, intact_key, weights in ((ct, key, WEIGHTS), (unit_ct, unit_key, None)):
    assert cca_open(dataclasses.replace(intact, parts=[list(part) for part in intact.parts]), weights=weights) == intact_key
    assert cca_open(dataclasses.replace(intact, parts=tuple(intact.parts)), weights=weights) == intact_key
print("  Correction 10: intact ciphertexts whose parts are lists or a tuple are accepted, weighted and unit")

faulty = comps[:5] + [FailingDecaps(comps[5])]
assert rhei_cca_decaps(faulty, pks, sks, ct, weights=WEIGHTS) == key
assert opened(rhei_cca_decaps, faulty, pks, sks, ct, unavailable=frozenset({0, 1}), weights=WEIGHTS) is None
key, ct = rhei_encaps(comps, pks, 60, 3, weights=WEIGHTS)
c5, b5 = ct.parts[5]
ct.parts[5] = (c5, b5[:32] + flipped(b5[32:]))
assert rhei_decaps(comps, sks, ct, weights=WEIGHTS) == key
print("  a failing heavy family (two shares) is absorbed by the CCA variant while the others carry k; "
      "the CPA core absorbs one corrupted share of it")

key, ct = rhei_encaps(comps, pks, 61, 4)
assert rhei_decaps(comps, sks, with_part(ct, 3, (ct.parts[3][0], ct.parts[3][1][:31]))) == key
bad_inputs = [dataclasses.replace(ct, parts=ct.parts[:-1]), dataclasses.replace(ct, k=0),
              dataclasses.replace(ct, k=True), dataclasses.replace(ct, x=1.5),
              dataclasses.replace(ct, tag="0" * 16), with_part(ct, 0, (ct.parts[0][0],))]
assert all(opened(rhei_decaps, comps, sks, bad) is None for bad in bad_inputs)
for k in (0, n + 1, True):
    for encapsulate in (lambda: rhei_encaps(comps, pks, 62, k),
                        lambda: rhei_cca_encrypt(comps, pks, 62, k, bytes(32))):
        try:
            encapsulate()
            raise AssertionError("encapsulated with an invalid threshold")
        except ValueError:
            pass
for bad in ([1] * (n - 1), [1, 1, 0, 1, 1, -2], [True] * n, [0] * n, [250, 6, 0, 0, 0, 0], [1.0] * n, "111111"):
    for call in (lambda: rhei_encaps(comps, pks, 63, 1, weights=bad),
                 lambda: weighted_threshold(kills, bad, (), (), 1)):
        try:
            call()
            raise AssertionError("accepted an invalid weight vector")
        except ValueError:
            pass
print(f"  unit weights (Correction 9): a short body is tolerated and {len(bad_inputs)} malformed CPA "
      f"ciphertexts are rejected instead of raising IndexError; thresholds 0, n+1 and True and seven "
      f"invalid weight vectors are refused")
crowd = [rhei.IdealComponent(f"crowd-{i}") for i in range(256)]
crowd_pks = [component.keygen()[0] for component in crowd]
for call in (lambda: rhei_encaps(crowd, crowd_pks, 64, 2),
             lambda: rhei_cca_encrypt(crowd, crowd_pks, 64, 2, bytes(32)),
             lambda: rhei.share_weights(None, 256)):
    try:
        call()
        raise AssertionError("accepted more than 255 components")
    except ValueError:
        pass
assert len(rhei.share_weights(None, 255)) == 255
print("  Correction 12: more than 255 components are refused at unit weights, as for explicit weights")

class CountedSubsets:
    def __init__(self, limit): self.left = limit
    def combinations(self, items, size):
        for subset in itertools.combinations(items, size):
            self.left -= 1
            assert self.left >= 0, "minimal_family_sets walks subsets of sizes that cannot hold a minimal set"
            yield subset

def all_sizes_minimal_sets(weights, families, k):
    return [subset for size in range(1, len(families) + 1) for subset in itertools.combinations(families, size)
            if sum(weights[i] for i in subset) >= k
            and all(sum(weights[i] for i in subset) - weights[i] < k for i in subset)]

rng = random.Random(14)
compared = 0
for _ in range(300):
    count = rng.randrange(1, 8)
    weights = [rng.randrange(0, 4) for _ in range(count)]
    families = sorted(rng.sample(range(count), rng.randrange(1, count + 1)))
    for k in range(1, sum(weights) + 2):
        assert list(rhei.minimal_family_sets(weights, families, k)) == all_sizes_minimal_sets(weights, families, k)
        compared += 1
saved = rhei.itertools
rhei.itertools = CountedSubsets(1)
try:
    assert list(rhei.minimal_family_sets([1] * 40, list(range(40)), 40)) == [tuple(range(40))]
    rhei.itertools = CountedSubsets(41 * 40 // 2 + 1)
    assert len(list(rhei.minimal_family_sets([1] * 41, list(range(41)), 39))) == 41 * 40 // 2
finally:
    rhei.itertools = saved
print(f"  Correction 14: the minimal sets are the same, in the same order, as a walk over every subset "
      f"({compared} random cases), and with unit weights only the subsets of size k are visited (n = 40 and 41)")

def starts(weights, down, tau, broken=()):
    try:
        weighted_threshold(kills, weights, broken, down, tau)
        return True
    except NoSafeThreshold:
        return False

def threshold_or_none(weights, broken, tau):
    try:
        return weighted_threshold(kills, weights, broken, (), tau)
    except NoSafeThreshold:
        return None

table = {}
print("  availability for the example portfolio (one unavailable family; all 64 unavailable sets):")
for label, weights in (("unit weights", [1] * n), ("weights (1,1,0,1,1,2)", WEIGHTS)):
    for tau in (2, 3):
        k = weighted_threshold(kills, weights, (), (), tau)
        row = ["start" if starts(weights, {i}, tau) else "refuse" for i in range(n)]
        starting = sum(starts(weights, down, tau) for down in every_down)
        table[label, tau] = (k, row, starting)
        print(f"    {label:22s} tau*={tau}: k={k} of {sum(weights)}; " +
              ", ".join(f"{names[i]} {row[i]}" for i in range(n)) + f"; {starting}/64 sets start")
assert table["unit weights", 3] == (6, ["refuse"] * 6, 1)
assert table["weights (1,1,0,1,1,2)", 3] == (5, ["start"] * 5 + ["refuse"], 10)
assert table["unit weights", 2] == (4, ["start"] * 6, 22)
assert table["weights (1,1,0,1,1,2)", 2] == (3, ["start"] * 6, 40)
assert [coverage(WEIGHTS, kills, d) for d in (1, 2)] == [2, 4] and [coverage([1] * n, kills, d) for d in (1, 2)] == [3, 5]
assert all(weighted_threshold(kills, [1] * n, broken, (), 2) == depth_threshold(kills, broken, (), 2)
           for broken in ({0}, {4}, {0, 3}))
unit_only = {tau: [sorted(down) for down in every_down if starts([1] * n, down, tau) and not starts(WEIGHTS, down, tau)]
             for tau in (1, 2, 3)}
assert unit_only == {1: [[0, 1, 3, 4, 5]], 2: [], 3: []}
assert sum(starts([1] * n, down, 1) for down in every_down) == 63 and sum(starts(WEIGHTS, down, 1) for down in every_down) == 62
after_module = [weighted_threshold(kills, weights, {0}, (), tau) for tau in (2, 3) for weights in ([1] * n, WEIGHTS)]
assert after_module == [4, 4, 6, 6]
print("  unit weights start an epoch that the weights refuse only at tau*=1, when every family except "
      "sntrup761 (weight 0) is unavailable (63 and 62 of 64 sets start); with ML-KEM announced broken "
      "both need k=4 at tau*=2 and k=6 at tau*=3")
after_break = {names[b]: [(threshold_or_none([1] * n, {b}, tau), threshold_or_none(WEIGHTS, {b}, tau))
                          for tau in (2, 3)] for b in range(n)}
assert after_break == {"ML-KEM-768": [(4, 4), (6, 6)], "FrodoKEM-976-SHAKE": [(4, 4), (6, 6)],
                       "sntrup761": [(4, 3), (6, 5)], "HQC-3": [(5, 4), (6, 6)],
                       "Classic-McEliece-460896": [(5, 4), (6, 6)], "isogeny": [(5, 5), (None, None)]}
assert all(sum(starts(WEIGHTS, down, tau, {b}) for down in every_down)
           >= sum(starts([1] * n, down, tau, {b}) for down in every_down) for b in range(n) for tau in (2, 3))
recomputed = [0, 2, 0, 1, 1, 2]
assert [threshold_or_none(recomputed, {0}, tau) for tau in (2, 3)] == [3, 5]
assert [sum(starts(recomputed, down, tau, {0}) for down in every_down) for tau in (2, 3)] == [40, 12]
print("  after one announced break the weights keep a lower threshold for sntrup761 (both depths) and for "
      "HQC-3 or Classic McEliece at tau*=2, and never start fewer of the 64 unavailable sets; weights "
      "recomputed after the ML-KEM break, (0,2,0,1,1,2), need k=3 at tau*=2 and k=5 at tau*=3")
print(f"  time {time.time() - t0:.1f} s")

section("9. Board governance: one Byzantine authority that double-signs")
t0 = time.time()
LOG = [("broken", "Goppa-distinguisher")]

def status_of(prefix):
    return hit(kills, {name for kind, name in prefix if kind == "broken"}), set()

class HonestAuthority:
    def __init__(self, board, index):
        self.board, self.index, self.signed = board, index, {}
    def sign(self, x, prefix, previous):
        broken, unavailable = status_of(prefix)
        digest = bulletin_digest(x, broken, unavailable, previous)
        if self.signed.setdefault(x, digest) != digest:
            return None
        return self.index, self.board.signers[self.index].sign(digest)

def one_epoch(board, byzantine, lagging, byzantine_views):
    prefixes = {"current": LOG, "stale": []}
    signatures = {"current": [], "stale": []}
    for j in range(len(board.signers)):
        if j == byzantine:
            continue
        authority = HonestAuthority(board, j)
        view, other = ("stale", "current") if j in lagging else ("current", "stale")
        signatures[view].append(authority.sign(1, prefixes[view], GENESIS))
        assert authority.sign(1, prefixes[other], GENESIS) is None
    for view in byzantine_views:
        broken, unavailable = status_of(prefixes[view])
        signatures[view].append((byzantine, board.signers[byzantine].sign(
            bulletin_digest(1, broken, unavailable, GENESIS))))
    accepted = {}
    for view, prefix in prefixes.items():
        broken, unavailable = status_of(prefix)
        candidate = {"x": 1, "broken": tuple(sorted(broken)), "unavailable": tuple(sorted(unavailable)),
                     "previous": GENESIS, "signatures": signatures[view]}
        chain = BulletinChain(board.roots, board.t)
        accepted[view] = chain.accept(candidate) and depth_threshold(kills, *chain.status(1), 2)
    return accepted

def every_behaviour(board, byzantine):
    honest_authorities = [j for j in range(len(board.signers)) if j != byzantine]
    return {(lagging, views): one_epoch(board, byzantine, set(lagging), views)
            for size in range(len(honest_authorities) + 1)
            for lagging in itertools.combinations(honest_authorities, size)
            for views in ((), ("current",), ("stale",), ("current", "stale"))}

outcomes = every_behaviour(Authorities(N=4, t=3, height=6), 3)
assert not any(all(result.values()) for result in outcomes.values())
assert all(result == {"current": 5, "stale": False} for (lagging, _), result in outcomes.items() if not lagging)
stalled = sum(not any(result.values()) for result in outcomes.values())
stale_wins = sum(bool(result["stale"]) for result in outcomes.values())
assert (len(outcomes), stalled, stale_wins) == (32, 12, 10)
print(f"  3-of-4 board, authority 3 Byzantine: in all {len(outcomes)} behaviours (which honest authorities "
      f"lag behind the log, which bulletins the Byzantine one signs) at most one bulletin of the epoch is "
      f"valid; with a common log prefix the current one is valid and gives k=5 even if the Byzantine "
      f"authority withholds; with lagging authorities {stalled} behaviours stall and in {stale_wins} the "
      f"unique valid bulletin is the stale one (k=4)")
default = every_behaviour(Authorities(N=3, t=2, height=6), 2)
forks = [behaviour for behaviour, result in default.items() if all(result.values())]
assert forks == [((0,), ("current", "stale")), ((1,), ("current", "stale"))]
assert all(default[fork] == {"current": 5, "stale": 4} for fork in forks)
assert not any(all(result.values()) for (lagging, _), result in default.items() if not lagging)
print(f"  default 2-of-3 board, authority 2 Byzantine: no fork while the honest authorities share the log "
      f"prefix; when one of them lags and the Byzantine one signs both, two valid bulletins of the same "
      f"epoch exist ({len(forks)} of {len(default)} behaviours) and two parties start the epoch with k=5 "
      f"and k=4; time {time.time() - t0:.1f} s")
print("\nALL TESTS PASSED")
