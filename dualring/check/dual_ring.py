import itertools
import math
import random
from collections import Counter

TERNARY = (-1, 0, 1)
PAIRS = ((4, 5), (4, 7))


def trim(a):
    a = list(a)
    while a and a[-1] == 0:
        a.pop()
    return a


def reduce_monic(a, f, q=None):
    a = list(a)
    degree = len(f) - 1
    for i in range(len(a) - 1, degree - 1, -1):
        lead = a[i]
        if lead:
            for j in range(degree + 1):
                a[i - degree + j] -= lead * f[j]
                if q:
                    a[i - degree + j] %= q
    a = a[:degree] + [0] * max(0, degree - len(a))
    return [c % q for c in a] if q else a


def multiply(a, b, f, q):
    product = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                product[i + j] = (product[i + j] + x * y) % q
    return reduce_monic(product, f, q)


def poly_gcd(a, b, q):
    a, b = trim([c % q for c in a]), trim([c % q for c in b])
    while b:
        inverse = pow(b[-1], -1, q)
        while len(a) >= len(b):
            factor = a[-1] * inverse % q
            shift = len(a) - len(b)
            for i, c in enumerate(b):
                a[shift + i] = (a[shift + i] - factor * c) % q
            a = trim(a)
            if not a:
                break
        a, b = b, a
    return a


def power_of_x(exponent, f, q):
    result, base = [1], [0, 1]
    while exponent:
        if exponent & 1:
            result = multiply(result, base, f, q)
        base = multiply(base, base, f, q)
        exponent >>= 1
    return result


def irreducible_of_prime_degree(f, q):
    degree = len(f) - 1
    x = [0, 1] + [0] * (degree - 2)
    frobenius = power_of_x(q, f, q)
    if len(poly_gcd(f, trim([(u - v) % q for u, v in zip(frobenius, x)]) or [0], q)) != 1:
        return False
    return power_of_x(q ** degree, f, q) == x


def first_modulus(n, p):
    f2 = [-1, -1] + [0] * (p - 2) + [1]
    q = 2 * n + 1
    while True:
        if all(q % d for d in range(2, int(q ** 0.5) + 1)) and irreducible_of_prime_degree([c % q for c in f2], q):
            return q
        q += 2 * n


def rank_mod(rows, q):
    rows = [list(r) for r in rows]
    rank = 0
    for column in range(len(rows[0])):
        pivot = next((i for i in range(rank, len(rows)) if rows[i][column] % q), None)
        if pivot is None:
            continue
        rows[rank], rows[pivot] = rows[pivot], rows[rank]
        inverse = pow(rows[rank][column], -1, q)
        rows[rank] = [c * inverse % q for c in rows[rank]]
        for i in range(len(rows)):
            if i != rank and rows[i][column] % q:
                factor = rows[i][column]
                rows[i] = [(c - factor * d) % q for c, d in zip(rows[i], rows[rank])]
        rank += 1
    return rank


def chain_count(n, p, s):
    total = 1
    for j in range(n):
        a, b = s[j], s[j + n]
        if j < p - n:
            c = s[j + 2 * n]
            total *= sum(1 for u in range(-2, 3) for v in range(-2, 3)
                         if a + u in TERNARY and b + u + v in TERNARY and c + v in TERNARY)
        else:
            total *= 3 - abs(a - b)
    return total


def check_pair(n, p, rng):
    assert n < p < 2 * n
    q = first_modulus(n, p)
    size = n + p
    f1 = [1] + [0] * (n - 1) + [1]
    f2 = [-1, -1] + [0] * (p - 2) + [1]
    glued = [0] * (size + 1)
    for i, x in enumerate(f1):
        for j, y in enumerate(f2):
            glued[i + j] += x * y
    roots = [x for x in range(q) if (pow(x, n, q) + 1) % q == 0]
    assert len(roots) == n and len(poly_gcd(f1, f2, q)) == 1

    def project(a):
        return reduce_monic(a, f1, q), reduce_monic(a, f2, q)

    basis = [[int(i == j) for i in range(size)] for j in range(size)]
    assert rank_mod([sum(project(e), []) for e in basis], q) == size
    products = 0
    for _ in range(200):
        a, b = ([rng.randrange(q) for _ in range(size)] for _ in range(2))
        whole = project(multiply(a, b, glued, q))
        parts = (multiply(project(a)[0], project(b)[0], f1, q), multiply(project(a)[1], project(b)[1], f2, q))
        assert whole == parts
        products += 1

    largest = [0, 0]
    fibres = [Counter(), Counter()]
    small = list(itertools.product(TERNARY, repeat=size))
    for e in small:
        images = (tuple(reduce_monic(e, f1)), tuple(reduce_monic(e, f2)))
        for side in (0, 1):
            largest[side] = max(largest[side], max(abs(c) for c in images[side]))
            fibres[side][images[side]] += 1
    assert largest == [3, 3]
    assert all(fibres[0][tuple(reduce_monic(s, f1))] == chain_count(n, p, s) for s in small)
    total_bits = size * math.log2(3)
    left = [sum(count * math.log2(count) for count in side.values()) / len(small) for side in fibres]

    samples = 0
    for _ in range(100):
        s, e = ([rng.choice(TERNARY) for _ in range(size)] for _ in range(2))
        a = [rng.randrange(q) for _ in range(size)]
        b = [(u + v) % q for u, v in zip(multiply(a, s, glued, q), e)]
        for side, f in ((0, f1), (1, f2)):
            expected = [(u + v) % q for u, v in zip(multiply(project(a)[side], reduce_monic(s, f, q), f, q),
                                                    reduce_monic(e, f, q))]
            assert project(b)[side] == expected
            assert max(abs(c) for c in reduce_monic(e, f)) <= 3
        samples += 1

    unique = 0
    trials = 60
    for _ in range(trials):
        s = [rng.choice(TERNARY) for _ in range(n)]
        pairs = []
        for _ in range(3):
            a = [rng.randrange(q) for _ in range(n)]
            e = [rng.choice(TERNARY) for _ in range(n)]
            pairs.append((a, [(u + v) % q for u, v in zip(multiply(a, s, f1, q), e)]))
        fits = [candidate for candidate in itertools.product(TERNARY, repeat=n)
                if all(all(((u - v + 1) % q) <= 2 for u, v in zip(b, multiply(a, list(candidate), f1, q)))
                       for a, b in pairs)]
        assert tuple(s) in fits
        unique += len(fits) == 1
    print(f"n = {n}, p = {p}, q = {q}: x^{n}+1 has {len(roots)} roots, x^{p}-x-1 is irreducible, the two are "
          f"coprime; the projection map has rank {size} and respects {products} random products; over all "
          f"{len(small)} ternary elements both reductions expand the largest coefficient to exactly "
          f"{largest[0]} and {largest[1]}")
    print(f"  glued samples: {samples} random samples project to samples of each ring with error at most 3")
    print(f"  fibres of ternary secrets: {len(fibres[0])} residues modulo x^{n}+1 (the product formula holds "
          f"for all {len(small)} secrets, largest fibre {max(fibres[0].values())}), {len(fibres[1])} residues "
          f"modulo x^{p}-x-1 (largest fibre {max(fibres[1].values())}); of {total_bits:.2f} bits of a uniform "
          f"secret, {left[0]:.2f} stay unknown given the first projection and {left[1]:.2f} given the second")
    print(f"  common secret: from three samples of the first ring alone the secret is among the candidates in "
          f"{trials}/{trials} trials and is the only candidate in {unique}")
    return q, len(small), max(fibres[0].values()), max(fibres[1].values()), round(left[0], 2), round(left[1], 2), unique


def check_mixed(rng):
    q, size = 17, 7
    code = [1] + [0] * (size - 1) + [1]
    lattice = [-1, -1] + [0] * (size - 2) + [1]
    modulus = 2 * q
    glued = [next(c for c in range(modulus) if c % 2 == u % 2 and c % q == v % q) for u, v in zip(code, lattice)]
    assert [c % 2 for c in glued] == code and [c % q for c in glued] == [c % q for c in lattice]
    checked = 0
    for _ in range(200):
        s = [rng.choice(TERNARY) if rng.random() < 0.4 else 0 for _ in range(size)]
        e = [rng.choice(TERNARY) if rng.random() < 0.3 else 0 for _ in range(size)]
        a = [rng.randrange(modulus) for _ in range(size)]
        b = [(u + v) % modulus for u, v in zip(multiply(a, s, glued, modulus), e)]
        low = [(u + v) % 2 for u, v in zip(multiply([c % 2 for c in a], [c % 2 for c in s], code, 2), [c % 2 for c in e])]
        high = [(u + v) % q for u, v in zip(multiply([c % q for c in a], [c % q for c in s], lattice, q), [c % q for c in e])]
        assert [c % 2 for c in b] == low and [c % q for c in b] == high
        assert [c % 2 for c in s] == [int(c != 0) for c in s]
        assert sum(c % 2 for c in e) == sum(1 for c in e if c)
        checked += 1
    print(f"mixed characteristic, modulus {modulus}, degree {size}: {checked} sparse ternary samples reduce modulo 2 "
          f"to an equation over the code ring and modulo {q} to an equation over the lattice ring; the reduction "
          f"of the secret modulo 2 is the indicator of its support")
    return checked


def main():
    rng = random.Random(2026)
    observed = [check_pair(n, p, rng) for n, p in PAIRS] + [check_mixed(rng)]
    assert observed == EXPECTED, observed
    print("DUAL RING CHECKS PASSED")


EXPECTED = [(89, 19683, 189, 41, 5.15, 2.85, 60), (641, 177147, 1029, 41, 7.66, 2.85, 60), 200]

if __name__ == "__main__":
    main()
