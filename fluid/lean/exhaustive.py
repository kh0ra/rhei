"""Exhaustive check for Theorem 6.1 (small parameters, l = 1 bit).
For every random adversary structure: if the condition holds, it verifies by counting
that K^e, for every value of the view, is exactly half 0 and half 1."""
import itertools, random, sys
from collections import defaultdict

def run(c, epochs, n, m, trials, seed):
    rng = random.Random(seed)
    nsh = n + m                      # number of channels (paths + hubs)
    width = c + 1                    # blocks per share (l = 1)
    nbits = epochs * nsh * width
    ok = viol = cond_true = cond_false = dep_when_false = 0
    for _ in range(trials):
        # leak[x][k]: does channel k leak in epoch x
        leak = [[rng.random() < 0.6 for _ in range(nsh)] for _ in range(epochs + 1)]
        E = {x for x in range(1, epochs + 1) if rng.random() < 0.2}
        e = rng.randint(1, epochs)
        T = {x: (x in E) or all(leak[x]) for x in range(1, epochs + 1)}
        cond = any((not T[x]) and not any((y in E) for y in range(x + 1, e + 1))
                   for x in range(max(1, e - c), e + 1))
        table = defaultdict(lambda: [0, 0])
        for bits in itertools.product((0, 1), repeat=nbits):
            it = iter(bits)
            sh = {x: [[next(it) for _ in range(width)] for _ in range(nsh)]
                  for x in range(1, epochs + 1)}
            F = {x: [0] * width for x in sh}
            for x in sh:
                for s in sh[x]:
                    for t in range(width):
                        F[x][t] ^= s[t]
            R = {0: [0] * (c + 1)}   # R[x][t], t = 1..c ; index 0 is unused
            K = {}
            for x in range(1, epochs + 1):
                prev = R[x - 1]
                K[x] = F[x][0] ^ (prev[1] if c >= 1 else 0)
                cur = [0] * (c + 1)
                for t in range(1, c):
                    cur[t] = F[x][t] ^ prev[t + 1]
                if c >= 1:
                    cur[c] = F[x][c]
                R[x] = cur
            view = []
            for x in range(1, epochs + 1):
                for k in range(nsh):
                    if leak[x][k] or x in E:
                        view.append(tuple(sh[x][k]))
                if x in E:
                    view.append(('K', K[x]))
                    view.append(tuple(R[x - 1])); view.append(tuple(R[x]))
                if x != e:
                    view.append(('Ko', K[x]))
            table[tuple(view)][K[e]] += 1
        indep = all(a == b for a, b in table.values())
        if cond:
            cond_true += 1
            if indep: ok += 1
            else: viol += 1
        else:
            cond_false += 1
            if not indep: dep_when_false += 1
    return dict(c=c, epochs=epochs, n=n, m=m, cond_true=cond_true, verified=ok,
                violations=viol, cond_false=cond_false, dependent=dep_when_false)

if __name__ == '__main__':
    print(run(c=0, epochs=3, n=2, m=1, trials=60, seed=1))
    print(run(c=1, epochs=3, n=2, m=0, trials=60, seed=2))
    print(run(c=1, epochs=4, n=2, m=0, trials=40, seed=3))
    print(run(c=2, epochs=3, n=2, m=0, trials=25, seed=4))
    print(run(c=1, epochs=3, n=1, m=1, trials=60, seed=5))
