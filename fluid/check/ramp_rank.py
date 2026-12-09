import itertools
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "proto"))
os.environ.setdefault("FLUID_IDEAL", "1")
import fluid_proto as fp

EXP, LOG = [0] * 510, [0] * 256
value = 1
for exponent in range(255):
    EXP[exponent] = EXP[exponent + 255] = value
    LOG[value] = exponent
    value ^= value << 1
    if value & 0x100:
        value ^= 0x11B
MUL = [[0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]] for b in range(256)] for a in range(256)]


def inverse(a):
    return EXP[255 - LOG[a]]


def gpow(a, j):
    if j == 0:
        return 1
    return 0 if a == 0 else EXP[LOG[a] * j % 255]


class Span:
    def __init__(self, dim):
        self.dim, self.pivots = dim, []

    def copy(self):
        other = Span(self.dim)
        other.pivots = list(self.pivots)
        return other

    def add(self, row):
        if len(row) != self.dim:
            raise ValueError("row of the wrong length")
        row = list(row)
        for col, pivot in self.pivots:
            if row[col]:
                scale = MUL[row[col]]
                row = [x ^ scale[y] for x, y in zip(row, pivot)]
        col = next((i for i, x in enumerate(row) if x), None)
        if col is None:
            return False
        scale = MUL[inverse(row[col])]
        self.pivots.append((col, [scale[x] for x in row]))
        return True


def rank(rows, dim):
    span = Span(dim)
    return sum(span.add(row) for row in rows)


def solve(matrix, vector):
    size = len(matrix)
    if len(vector) != size or any(len(row) != size for row in matrix):
        raise ValueError("square system expected")
    rows = [list(row) + [v] for row, v in zip(matrix, vector)]
    for col in range(size):
        pivot = next(i for i in range(col, size) if rows[i][col])
        rows[col], rows[pivot] = rows[pivot], rows[col]
        scale = MUL[inverse(rows[col][col])]
        rows[col] = [scale[x] for x in rows[col]]
        for i in range(size):
            if i != col and rows[i][col]:
                factor = MUL[rows[i][col]]
                rows[i] = [x ^ factor[y] for x, y in zip(rows[i], rows[col])]
    return [row[-1] for row in rows]


def evaluate(coefficients, x):
    acc = 0
    for c in reversed(coefficients):
        acc = MUL[acc][x] ^ c
    return acc


def relations(points, recover_from, used, subset):
    rows = [[gpow(points[i], j) for j in range(recover_from)] for i in subset]
    return rank(rows, recover_from) - rank([row[used:] for row in rows], recover_from - used)


def sharing_statements(points, recover_from, used, tally):
    privacy = recover_from - used
    for size in range(len(points) + 1):
        for subset in itertools.combinations(range(len(points)), size):
            found = relations(points, recover_from, used, subset)
            assert found == min(used, max(0, size - privacy)), (points, recover_from, used, subset, found)
            if size <= privacy:
                tally["private"] += 1
            if size == privacy + 1:
                tally["one relation"] += 1
            if size >= recover_from:
                rows = [[gpow(points[i], j) for j in range(recover_from)] for i in subset]
                assert rank(rows, recover_from) == recover_from
                tally["determined"] += 1
            tally["subsets"] += 1


def part_sharing():
    tally = dict.fromkeys(["subsets", "private", "one relation", "determined"], 0)
    parameters = 0
    for n in range(1, 9):
        for recover_from in range(1, n + 1):
            for used in range(1, recover_from + 1):
                sharing_statements(list(range(1, n + 1)), recover_from, used, tally)
                parameters += 1
    rng = random.Random(5)
    for _ in range(300):
        n = rng.randint(1, 7)
        recover_from = rng.randint(1, n)
        sharing_statements(rng.sample(range(1, 256), n), recover_from, rng.randint(1, recover_from), tally)
        parameters += 1
    print(f"sharing: {parameters} parameter sets (points 1..N for N <= 8, and 300 random sets of "
          f"distinct nonzero points), {tally['subsets']} share subsets")
    print(f"  at most `privacy` shares: used blocks jointly uniform in all {tally['private']} subsets")
    print(f"  privacy + 1 shares: exactly one linear relation in all {tally['one relation']} subsets")
    print(f"  at least recover_from shares: all coefficients determined in all {tally['determined']} subsets")


def part_points():
    leaks = repeats = 0
    for recover_from in range(2, 8):
        for used in range(1, recover_from):
            points = [0] + list(range(1, recover_from + 1))
            assert relations(points, recover_from, used, [0]) == 1
            leaks += 1
            twice = [1, 1] + list(range(2, recover_from))
            rows = [[gpow(x, j) for j in range(recover_from)] for x in twice]
            assert rank(rows, recover_from) < recover_from
            repeats += 1
    print(f"points: a zero point leaks one relation from a single share in {leaks} of {leaks} "
          f"parameter sets with privacy >= 1; a repeated point leaves {repeats} of {repeats} sets "
          f"of recover_from shares undetermined (both hypotheses are needed)")


def part_counting():
    points = [1, 2, 3]
    single = [dict() for _ in points]
    pair = {}
    for c0 in range(256):
        for z in range(256):
            shares = [c0 ^ MUL[z][a] for a in points]
            for i in range(len(points)):
                single[i][(c0, shares[i])] = single[i].get((c0, shares[i]), 0) + 1
            for i, j in itertools.combinations(range(len(points)), 2):
                assert pair.setdefault((i, j, shares[i], shares[j]), c0) == c0
    assert all(len(table) == 65536 and set(table.values()) == {1} for table in single)
    alpha, per_share, given_c1 = 2, {}, {}
    for c0 in range(256):
        for c1 in range(256):
            share = c0 ^ MUL[alpha][c1]
            per_share.setdefault(share, []).append(c0)
            assert given_c1.setdefault((share, c1), c0) == c0
    assert all(sorted(c0s) == list(range(256)) for c0s in per_share.values())
    print("counting over GF(2^8): recover_from 2, used 1: one share leaves the block uniform "
          "(65536 equally likely pairs per point), two shares determine it")
    print("  recover_from 2, used 2: one share leaves each block uniform on its own, but "
          "together with the other block it determines it (one relation, blocks fall together)")


def part_implementation():
    rng = random.Random(11)
    width, recovered, detected, silent = 2, 0, 0, 0
    for n in range(1, 8):
        for recover_from in range(1, n + 1):
            for used in range(1, recover_from + 1):
                blocks = [bytes(rng.randrange(256) for _ in range(width)) for _ in range(used)]
                shares = fp.ramp_split(blocks, n, recover_from)
                assert len(shares) == n and all(len(s) == width for s in shares)
                for k in range(width):
                    vandermonde = [[gpow(x, j) for j in range(recover_from)] for x in range(1, recover_from + 1)]
                    coefficients = solve(vandermonde, [shares[x - 1][k] for x in range(1, recover_from + 1)])
                    assert coefficients[:used] == [block[k] for block in blocks]
                    assert all(evaluate(coefficients, x) == shares[x - 1][k] for x in range(1, n + 1))
                subsets = list(itertools.combinations(range(n), recover_from))
                for subset in rng.sample(subsets, min(len(subsets), 6)):
                    assert fp.ramp_recover({i + 1: shares[i] for i in subset}, recover_from, used) == blocks
                    recovered += 1
                    victim = rng.choice(subset)
                    bad = {i + 1: shares[i] for i in subset}
                    bad[victim + 1] = bytes([bad[victim + 1][0] ^ 1]) + bad[victim + 1][1:]
                    assert fp.ramp_recover(bad, recover_from, used) != blocks
                    silent += 1
                for size in range(recover_from + 1, n + 1):
                    subset = rng.sample(range(n), size)
                    for victim in subset:
                        bad = {i + 1: shares[i] for i in subset}
                        bad[victim + 1] = bytes([bad[victim + 1][0] ^ rng.randrange(1, 256)]) + bad[victim + 1][1:]
                        try:
                            fp.ramp_recover(bad, recover_from, used)
                            raise AssertionError("a modified share was accepted despite an extra share")
                        except fp.Abort:
                            detected += 1
    rejected = 0
    blocks = [b"ab", b"cd"]
    shares = fp.ramp_split(blocks, 5, 3)
    cases = [
        (ValueError, lambda: fp.ramp_split(blocks, 256, 3)),
        (ValueError, lambda: fp.ramp_split(blocks, 5, 1)),
        (ValueError, lambda: fp.ramp_split(blocks, 2, 3)),
        (ValueError, lambda: fp.ramp_split([], 5, 3)),
        (ValueError, lambda: fp.ramp_split([b"ab", b"c"], 5, 3)),
        (ValueError, lambda: fp.ramp_recover({0: shares[0], 2: shares[1], 3: shares[2]}, 3, 2)),
        (ValueError, lambda: fp.ramp_recover({1: shares[0], 2: shares[1], 256: shares[2]}, 3, 2)),
        (ValueError, lambda: fp.ramp_recover({1: shares[0], 2: shares[1], 3: shares[2]}, 3, 4)),
        (fp.Abort, lambda: fp.ramp_recover({1: shares[0], 2: shares[1]}, 3, 2)),
        (fp.Abort, lambda: fp.ramp_recover({1: shares[0], 2: shares[1], 3: shares[2][:1]}, 3, 2)),
        (fp.Abort, lambda: fp.ramp_recover({1: shares[0], 2: shares[1], 3: shares[2] + b"x"}, 3, 2)),
    ]
    for error, action in cases:
        try:
            action()
            raise AssertionError("invalid input accepted")
        except error:
            rejected += 1
    print(f"implementation (fluid_proto.py): shares equal the model polynomial at points 1..N for "
          f"N <= 7; {recovered} recoveries from recover_from shares correct; {detected} of {detected} "
          f"modified shares rejected when an extra share was present; {silent} modifications without "
          f"an extra share changed the output undetected (as expected); {rejected} of {len(cases)} "
          f"invalid inputs rejected")


def chain_model(epochs, c, block, n, recover_from, used, trials, seed, tally):
    rng = random.Random(seed)
    width = (c + 1) * block
    size, privacy = width // used, recover_from - used
    dim = epochs * 2 * size * recover_from

    def at(party, x, offset):
        return ((x - 1) * 2 + party) * size * recover_from + offset * recover_from

    def fresh(x, b):
        row = [0] * dim
        for party in (0, 1):
            row[at(party, x, b % size) + b // size] = 1
        return row

    def total(rows):
        out = [0] * dim
        for row in rows:
            out = [a ^ b for a, b in zip(out, row)]
        return out

    def shares(x, i):
        rows = []
        for party in (0, 1):
            for offset in range(size):
                row = [0] * dim
                for j in range(recover_from):
                    row[at(party, x, offset) + j] = gpow(i, j)
                rows.append(row)
        return rows

    def key(e):
        return [total(fresh(e - t, t * block + l) for t in range(min(c, e - 1) + 1)) for l in range(block)]

    def state(x, t):
        if x == 0:
            return []
        return [total(fresh(x - s, (t + s) * block + l) for s in range(min(c - t, x - 1) + 1))
                for l in range(block)]

    for _ in range(trials):
        leak = {x: rng.sample(range(1, n + 1), rng.randint(0, n)) for x in range(1, epochs + 1)}
        exposed = {x for x in range(1, epochs + 1) if rng.random() < 0.15}
        base = Span(dim)
        for x in range(1, epochs + 1):
            for i in (range(1, n + 1) if x in exposed else leak[x]):
                for row in shares(x, i):
                    base.add(row)
            if x in exposed:
                for row in key(x) + [r for t in range(1, c + 1) for r in state(x - 1, t) + state(x, t)]:
                    base.add(row)
        for e in range(1, epochs + 1):
            view = base.copy()
            for other in range(1, epochs + 1):
                if other != e:
                    for row in key(other):
                        view.add(row)
            free = sum(view.add(row) for row in key(e))
            holds = any(x not in exposed and len(leak[x]) <= privacy
                        and not any(y in exposed for y in range(x + 1, e + 1))
                        for x in range(max(1, e - c), e + 1))
            if holds:
                assert free == block, (epochs, c, block, n, recover_from, used, leak, exposed, e)
                tally["holds"] += 1
            else:
                tally["fails"] += 1
                tally["dependent"] += free < block


def part_chain():
    tally = dict.fromkeys(["holds", "fails", "dependent"], 0)
    settings = [(3, 0, 1, 4, 3, 1), (3, 1, 1, 4, 3, 2), (3, 1, 2, 4, 4, 2), (3, 2, 1, 4, 4, 3),
                (4, 2, 2, 4, 3, 2), (3, 1, 2, 5, 4, 4), (4, 1, 1, 3, 3, 1), (3, 2, 2, 5, 5, 3),
                (4, 2, 1, 6, 5, 3), (4, 1, 2, 6, 4, 2), (4, 3, 1, 5, 5, 4), (5, 2, 1, 4, 4, 3)]
    trials = 300
    for seed, setting in enumerate(settings):
        chain_model(*setting, trials=trials, seed=seed, tally=tally)
    print(f"chain (Corollary 9.4(b), linear part of the view): {len(settings)} parameter sets, "
          f"{trials * len(settings)} random adversary structures; the condition holds in "
          f"{tally['holds']} (structure, target) cases and the key is uniform given the view in all "
          f"of them; of the {tally['fails']} other cases {tally['dependent']} have a dependent key")


if __name__ == "__main__":
    assert all(MUL[a][b] == fp._gmul(a, b) for a in range(256) for b in range(256))
    print("field: GF(2^8) tables agree with fluid_proto._gmul on all 65536 pairs")
    part_sharing()
    part_points()
    part_counting()
    part_implementation()
    part_chain()
    print("RAMP CHECKS PASSED")
