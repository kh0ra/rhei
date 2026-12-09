"""Faithful Python mirror of the general Lean v0.2 theorems (including truncated Nat subtraction)."""
import itertools, random
sub = lambda a, b: max(a - b, 0)                      # Lean Nat subtraction

def Rstate(F, c, x, t):
    if x == 0 or t == 0: return 0
    return (F(x, t) ^ Rstate(F, c, x - 1, t + 1)) if t <= c else 0
def Kchain(F, c, x): return F(x, 0) ^ Rstate(F, c, sub(x, 1), 1)
def terms(F, x, t, k): return [] if k == 0 else [F(x, t)] + terms(F, sub(x, 1), t + 1, k - 1)
def bx(l):
    r = 0
    for b in l: r ^= b
    return r

rng = random.Random(7); n = 0
for _ in range(400):
    tab = {}
    F = lambda a, b: tab.setdefault((a, b), rng.randint(0, 1))
    for c in range(0, 5):
        # rstate_closed
        for k in range(0, 6):
            for x in range(0, 9):
                for t in range(1, 8):
                    if t + k == c + 1 and k <= x:
                        assert Rstate(F, c, x, t) == bx(terms(F, x, t, k)); n += 1
        # kchain_closed
        for e in range(c + 1, c + 7):
            assert Kchain(F, c, e) == bx(terms(F, e, 0, c + 1)); n += 1
        # flip_terms, kchain_flip, key_hit/miss, rstate_flip
        x0, t0, d = rng.randint(0, 9), rng.randint(0, 6), 1
        Fp = lambda a, b: F(a, b) ^ (d if (a, b) == (x0, t0) else 0)
        for k in range(0, 6):
            for x in range(0, 9):
                if k <= x + 1:
                    for t in range(0, 7):
                        hit = t <= t0 < t + k and x0 + t0 == x + t
                        assert bx(terms(Fp, x, t, k)) == bx(terms(F, x, t, k)) ^ (d if hit else 0); n += 1
        for e in range(c + 1, c + 9):
            hit = t0 <= c and x0 + t0 == e
            assert Kchain(Fp, c, e) == Kchain(F, c, e) ^ (d if hit else 0); n += 1
        for s in range(1, c + 2):
            for y in range(sub(c + 1, s), 12):
                hit = s <= t0 < s + (c + 1 - s) and x0 + t0 == y + s
                assert Rstate(Fp, c, y, s) == Rstate(F, c, y, s) ^ (d if hit else 0); n += 1
                if hit: assert x0 <= y < x0 + t0                       # reading of Corollary 5.3
print(f"Lean v0.2 statements: correct in {n} cases")

# Boundary check: are the hypotheses really necessary? (steady-state condition c < e)
tab = {}; F = lambda a, b: tab.setdefault((a, b), 1)
bad = [(c, e) for c in range(1, 4) for e in range(1, c + 1) if Kchain(F, c, e) != bx(terms(F, e, 0, c + 1))]
print("without c < e the closed form fails (hypothesis needed):", bool(bad), bad[:3])
