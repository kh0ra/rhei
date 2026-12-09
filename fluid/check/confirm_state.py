"""Theorem 6.1 with the v0.4 confirmation value C^y = G^y ⊕ H(K̂^y, R^y) in the view: exhaustive check.
Block = (app bit, G bit). View: leaked shares, all C values, app keys of non-target epochs,
endpoint exposures. If the condition holds, K̂^e must be independent of the view."""
import itertools, random, hashlib
from collections import defaultdict
Hb = lambda *a: hashlib.sha3_256(repr(a).encode()).digest()[0] & 1

def run(c, epochs, nch, trials, seed):
    rng = random.Random(seed); ok = viol = dep = ncond = 0
    W = c + 1
    nbits = epochs * nch * W * 2
    for _ in range(trials):
        leak = {x: [rng.random() < 0.5 for _ in range(nch)] for x in range(1, epochs + 1)}
        E = {x for x in range(1, epochs + 1) if rng.random() < 0.2}
        e = rng.randint(1, epochs)
        T = {x: (x in E) or all(leak[x]) for x in leak}
        cond = any((not T[x]) and not any(y in E for y in range(x + 1, e + 1))
                   for x in range(max(1, e - c), e + 1))
        tab = defaultdict(lambda: [0, 0])
        for bits in itertools.product((0, 1), repeat=nbits):
            it = iter(bits)
            sh = {x: [[(next(it), next(it)) for _ in range(W)] for _ in range(nch)] for x in leak}
            F = {}
            for x in sh:
                F[x] = [tuple(0 for _ in range(2)) for _ in range(W)]
                F[x] = [(0, 0)] * W
                for s_ in sh[x]:
                    F[x] = [(F[x][t][0] ^ s_[t][0], F[x][t][1] ^ s_[t][1]) for t in range(W)]
            R = {0: [(0, 0)] * (c + 1)}; K = {}; C = {}
            for x in range(1, epochs + 1):
                p = R[x - 1]
                K[x] = (F[x][0][0] ^ (p[1][0] if c else 0), F[x][0][1] ^ (p[1][1] if c else 0))
                cur = [(0, 0)] * (c + 1)
                for t in range(1, c):
                    cur[t] = (F[x][t][0] ^ p[t + 1][0], F[x][t][1] ^ p[t + 1][1])
                if c: cur[c] = F[x][c]
                R[x] = cur
                C[x] = K[x][1] ^ Hb(K[x][0], tuple(cur[1:]))
            v = [C[x] for x in range(1, epochs + 1)]
            for x in range(1, epochs + 1):
                for k in range(nch):
                    if leak[x][k] or x in E: v.append(tuple(sh[x][k]))
                if x in E: v += [K[x], tuple(R[x - 1]), tuple(R[x])]
                if x != e: v.append(K[x][0])
            tab[tuple(v)][K[e][0]] += 1
        indep = all(a == b for a, b in tab.values())
        if cond:
            ncond += 1; ok += indep; viol += (not indep)
        else:
            dep += (not indep)
    return dict(c=c, epochs=epochs, channels=nch, cond_true=ncond, verified=ok, violations=viol)
for args in [(1, 3, 1, 40, 1), (2, 3, 1, 30, 2), (1, 2, 2, 40, 3)]:  # 2^24 states exceed the memory limit
    print(run(*args))
