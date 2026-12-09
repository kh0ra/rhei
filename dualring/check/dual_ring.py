import cmath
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


def path_count(n, p, s):
    ways = {0: 1}
    for k in range(n):
        step = Counter()
        for previous, count in ways.items():
            for h in range(-2, 3):
                if s[p + k] + h in TERNARY and s[k] - h - previous in TERNARY:
                    step[h] += count
        ways = step
    return sum(count for last, count in ways.items() if s[n] - last in TERNARY)


def hermite(rows):
    rows = [list(r) for r in rows]
    size = len(rows)
    for column in range(size):
        while True:
            active = sorted((r for r in range(column, size) if rows[r][column]), key=lambda r: abs(rows[r][column]))
            if len(active) <= 1:
                break
            for r in active[1:]:
                factor = rows[r][column] // rows[active[0]][column]
                rows[r] = [x - factor * y for x, y in zip(rows[r], rows[active[0]])]
        pivot = next(r for r in range(column, size) if rows[r][column])
        rows[column], rows[pivot] = rows[pivot], rows[column]
        if rows[column][column] < 0:
            rows[column] = [-x for x in rows[column]]
    return rows


def residue_class(vector, basis):
    vector = list(vector)
    for i, row in enumerate(basis):
        factor = vector[i] // row[i]
        vector = [x - factor * y for x, y in zip(vector, row)]
    return tuple(vector)


def solve_mod(rows, values, q):
    unknowns = len(rows[0])
    table = [[c % q for c in row] + [value % q] for row, value in zip(rows, values)]
    rank = 0
    for column in range(unknowns):
        pivot = next((i for i in range(rank, len(table)) if table[i][column]), None)
        if pivot is None:
            return None
        table[rank], table[pivot] = table[pivot], table[rank]
        inverse = pow(table[rank][column], -1, q)
        table[rank] = [c * inverse % q for c in table[rank]]
        for i in range(len(table)):
            if i != rank and table[i][column]:
                factor = table[i][column]
                table[i] = [(c - factor * d) % q for c, d in zip(table[i], table[rank])]
        rank += 1
    if any(row[-1] for row in table[rank:]):
        return None
    return [table[i][-1] for i in range(unknowns)]


def log2_resultant(n, p):
    total = 0.0
    for j in range(n):
        zeta = cmath.exp(1j * math.pi * (2 * j + 1) / n)
        total += math.log2(abs(zeta ** (p - n) + zeta + 1))
    return total


def opposed_exponents(limit):
    n = 2
    while n <= limit:
        for p in range(n + 1, 2 * n):
            if all(p % d for d in range(2, int(p ** 0.5) + 1)):
                yield n, p
        n *= 2


def exact_division(a, f):
    a = list(a)
    degree = len(f) - 1
    quotient = [0] * (len(a) - degree)
    for i in range(len(a) - 1, degree - 1, -1):
        quotient[i - degree] = a[i]
        for j in range(degree + 1):
            a[i - degree + j] -= quotient[i - degree] * f[j]
    assert not any(a)
    return quotient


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
    assert all(fibres[1][tuple(reduce_monic(s, f2))] == path_count(n, p, s) for s in small)
    middle = {}
    for s in small:
        assert middle.setdefault(tuple(reduce_monic(s, f2)), s[n + 1:p]) == s[n + 1:p]
    for side, f in ((0, f1), (1, f2)):
        degree = len(f) - 1
        for s in small:
            upper = [0] * degree + list(s[degree:])
            assert reduce_monic(s, f) == [u + v for u, v in zip(s[:degree], reduce_monic(upper, f))]
    quotients = {}
    for s in small:
        remainder = reduce_monic(s, f1)
        quotient = exact_division([u - v for u, v in zip(s, remainder + [0] * p)], f1)
        assert len(quotient) == p and max(abs(c) for c in quotient) <= 2
        assert quotient == [s[n + j] - s[2 * n + j] if j < p - n else s[n + j] for j in range(p)]
        assert [quotient[j] + remainder[j] for j in range(n)] == list(s[:n])
        assert quotients.setdefault(s[n:], tuple(quotient)) == tuple(quotient)
    assert len(set(quotients.values())) == len(quotients) == 3 ** p
    total_bits = size * math.log2(3)
    left = [sum(count * math.log2(count) for count in side.values()) / len(small) for side in fibres]
    mutual = total_bits - left[0] - left[1]

    ideal = hermite([reduce_monic([0] * i + f2, f1) for i in range(n)])
    resultant = math.prod(ideal[i][i] for i in range(n))
    assert resultant == round(2 ** log2_resultant(n, p)) > 1
    classes = Counter()
    for s in small:
        first = residue_class(reduce_monic(s, f1), ideal)
        assert first == residue_class(reduce_monic(reduce_monic(s, f2), f1), ideal)
        classes[first] += 1
    assert len(classes) == resultant
    shared = -sum(count / len(small) * math.log2(count / len(small)) for count in classes.values())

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
        first = reduce_monic(s, f1)
        quotient = exact_division([u - v for u, v in zip(s, first + [0] * p)], f1)
        a2, b2 = project(a)[1], project(b)[1]
        shifted = [(u - v) % q for u, v in zip(b2, multiply(a2, [c % q for c in first], f2, q))]
        fresh = multiply(a2, [c % q for c in f1], f2, q)
        assert shifted == [(u + v) % q for u, v in zip(multiply(fresh, [c % q for c in quotient], f2, q),
                                                       reduce_monic(e, f2, q))]
        a1, b1 = project(a)[0], project(b)[0]
        error_first = reduce_monic(e, f1)
        assert [c % q for c in error_first] == [(u - v) % q for u, v in
                                                zip(b1, multiply(a1, [c % q for c in first], f1, q))]
        error_quotient = exact_division([u - v for u, v in zip(e, error_first + [0] * p)], f1)
        assert max(abs(c) for c in error_quotient) <= 2
        residual = [(u + v) % q for u, v in zip(multiply(a2, [c % q for c in quotient], f2, q),
                                                [c % q for c in error_quotient])]
        assert [(u - v) % q for u, v in zip(shifted, [c % q for c in error_first] + [0] * (p - n))] == \
            multiply([c % q for c in f1], residual, f2, q)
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
    print(f"  the two projections are dependent: their mutual information is {mutual:.2f} bits; both determine "
          f"the secret modulo the ideal generated by the two polynomials over the integers, a ring with "
          f"{resultant} elements (the resultant), which carries {shared:.2f} bits of a uniform ternary secret; "
          f"the count along one path gives the fibre of the second projection for all {len(small)} secrets")
    print(f"  common secret: from three samples of the first ring alone the secret is among the candidates in "
          f"{trials}/{trials} trials and is the only candidate in {unique}")
    return (q, len(small), max(fibres[0].values()), max(fibres[1].values()), round(left[0], 2), round(left[1], 2),
            unique, round(mutual, 2), resultant, round(shared, 2))


def check_mixed(rng):
    q, size = 17, 7
    code = [1] + [0] * (size - 1) + [1]
    lattice = [-1, -1] + [0] * (size - 2) + [1]
    modulus = 2 * q
    glued = [next(c for c in range(modulus) if c % 2 == u % 2 and c % q == v % q) for u, v in zip(code, lattice)]
    assert [c % 2 for c in glued] == code and [c % q for c in glued] == [c % q for c in lattice]
    monomials = [[int(i == j) for i in range(size)] for j in range(size)]

    def sample(s):
        e = [rng.choice(TERNARY) if rng.random() < 0.3 else 0 for _ in range(size)]
        a = [rng.randrange(modulus) for _ in range(size)]
        return a, [(u + v) % modulus for u, v in zip(multiply(a, s, glued, modulus), e)], e

    def clean_equations(a, b, secret_bits):
        product = multiply([c % 2 for c in a], secret_bits, code, 2)
        error_support = [(u - v) % 2 for u, v in zip(b, product)]
        columns = [multiply([c % q for c in a], monomial, lattice, q) for monomial in monomials]
        return error_support, [([columns[j][k] for j in range(size)], b[k] % q)
                               for k in range(size) if not error_support[k]]

    checked = recovered = 0
    for _ in range(200):
        s = [rng.choice(TERNARY) if rng.random() < 0.4 else 0 for _ in range(size)]
        a, b, e = sample(s)
        low = [(u + v) % 2 for u, v in zip(multiply([c % 2 for c in a], [c % 2 for c in s], code, 2), [c % 2 for c in e])]
        high = [(u + v) % q for u, v in zip(multiply([c % q for c in a], [c % q for c in s], lattice, q), [c % q for c in e])]
        assert [c % 2 for c in b] == low and [c % q for c in b] == high
        assert [c % 2 for c in s] == [int(c != 0) for c in s]
        assert sum(c % 2 for c in e) == sum(1 for c in e if c)
        checked += 1
        error_support, equations = clean_equations(a, b, [c % 2 for c in s])
        assert error_support == [int(c != 0) for c in e]
        support = [j for j in range(size) if s[j]]
        if not support:
            recovered += 1
            continue
        solution = solve_mod([[row[j] for j in support] for row, _ in equations], [value for _, value in equations], q) \
            if equations else None
        recovered += solution == [s[j] % q for j in support]

    independent = single = single_without_error = by_signs = 0
    for _ in range(200):
        bits = [int(rng.random() < 0.4) for _ in range(size)]
        small = [rng.choice(TERNARY) for _ in range(size)]
        s = [next(c for c in range(modulus) if c % 2 == u and c % q == v % q) for u, v in zip(bits, small)]
        equations = []
        for index in range(2):
            a, b, e = sample(s)
            error_support, clean = clean_equations(a, b, bits)
            assert error_support == [int(c != 0) for c in e]
            equations += clean
            if index == 0:
                assert len(clean) == size - sum(error_support)
                alone = solve_mod([row for row, _ in clean], [value for _, value in clean], q) if clean else None
                single += alone == [c % q for c in small]
                single_without_error += not any(e)
                assert (alone is not None) <= (not any(e))
                columns = [multiply([c % q for c in a], monomial, lattice, q) for monomial in monomials]
                rows = [[columns[j][k] for j in range(size)] for k in range(size)]
                places = [k for k in range(size) if error_support[k]]
                candidates = []
                for signs in itertools.product((1, -1), repeat=len(places)):
                    guess = [0] * size
                    for k, sign in zip(places, signs):
                        guess[k] = sign
                    found = solve_mod(rows, [(u - v) % q for u, v in zip(b, guess)], q)
                    if found is not None and all(c in (0, 1, q - 1) for c in found):
                        candidates.append(found)
                assert len(candidates) <= 2 ** len(places)
                by_signs += candidates == [[c % q for c in small]]
        solution = solve_mod([row for row, _ in equations], [value for _, value in equations], q) if equations else None
        independent += solution == [c % q for c in small]
    print(f"mixed characteristic, modulus {modulus}, degree {size}: {checked} sparse ternary samples reduce modulo 2 "
          f"to an equation over the code ring and modulo {q} to an equation over the lattice ring; the reduction "
          f"of the secret modulo 2 is the indicator of its support")
    print(f"  once the code side is solved, the support of the error is known and the clean coordinates are exact "
          f"linear equations: one sample gives the whole secret in {recovered}/{checked} trials; with a secret "
          f"whose two sides are independent and a common error, two samples give the lattice side in "
          f"{independent}/200 trials; one sample gives it from the error-free equations alone in {single}/200, "
          f"only when the error is zero ({single_without_error} trials), and in {by_signs}/200 when the signs of "
          f"the error on its known support are tried and the ternary candidate is kept")
    return checked, recovered, independent, single, single_without_error, by_signs


def hidden_bits(n, p):
    pair = sum(math.log2(3 - abs(a - b)) for a in TERNARY for b in TERNARY) / 9
    triple = sum(math.log2(sum(1 for u in range(-2, 3) for v in range(-2, 3)
                               if a + u in TERNARY and b + u + v in TERNARY and c + v in TERNARY))
                 for a in TERNARY for b in TERNARY for c in TERNARY) / 27
    return (2 * n - p) * pair + (p - n) * triple


def check_resultants():
    values = {pair: log2_resultant(*pair) for pair in opposed_exponents(64)}
    smallest = min(values, key=values.get)
    assert all(value > 1 for value in values.values())
    large = log2_resultant(512, 761)
    assert large < 512 * math.log2(3)
    assert round(log2_resultant(4, 6), 6) == 0
    hidden = hidden_bits(512, 761)
    assert (round(hidden_bits(4, 5), 2), round(hidden_bits(4, 7), 2)) == (5.15, 7.66)
    print(f"resultants: for all {len(values)} pairs of exponents with n up to 64 the product exceeds 2 in floating "
          f"point; the smallest is {round(2 ** values[smallest])} at {smallest}; for (512, 761) it has "
          f"{large:.1f} bits, below the bound of {512 * math.log2(3):.1f}; for the even exponent pair (4, 6) "
          f"it is 1")
    print(f"entropy left by the first projection of a uniform ternary secret, from the chain formula: "
          f"{hidden:.1f} of {1273 * math.log2(3):.1f} bits for (512, 761); a uniform ternary polynomial of "
          f"degree below 761 has {761 * math.log2(3):.1f}")
    return len(values), round(2 ** values[smallest]), smallest, round(large, 1), round(hidden, 1)


def main():
    rng = random.Random(2026)
    observed = [check_pair(n, p, rng) for n, p in PAIRS] + [check_mixed(rng), check_resultants()]
    assert observed == EXPECTED, observed
    print("DUAL RING CHECKS PASSED")


EXPECTED = [(89, 19683, 189, 41, 5.15, 2.85, 60, 6.26, 17, 4.09),
            (641, 177147, 1029, 41, 7.66, 2.85, 60, 6.92, 9, 3.17), (200, 198, 200, 49, 50, 198),
            (30, 5, (2, 3), 240.1, 810.8)]

if __name__ == "__main__":
    main()
