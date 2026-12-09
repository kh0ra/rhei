import collections
import itertools
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import scythe


def rank(rows, prime):
    rows = [list(row) for row in rows]
    count = 0
    for column in range(len(rows[0]) if rows else 0):
        pivot = next((r for r in range(count, len(rows)) if rows[r][column] % prime), None)
        if pivot is None:
            continue
        rows[count], rows[pivot] = rows[pivot], rows[count]
        inverse = pow(rows[count][column], prime - 2, prime)
        rows[count] = [value * inverse % prime for value in rows[count]]
        for r in range(count + 1, len(rows)):
            if rows[r][column] % prime:
                factor = rows[r][column]
                rows[r] = [(a - factor * b) % prime for a, b in zip(rows[r], rows[count])]
        count += 1
    return count


def check_ramp(prime, max_paths):
    cases = 0
    for paths in range(1, max_paths + 1):
        for silenced in range(paths):
            width = paths - silenced
            table = [(vector, scythe.ramp_split(vector, (), paths, prime))
                     for vector in itertools.product(range(prime), repeat=width)]
            for delivered in itertools.combinations(range(paths), width):
                for vector, shares in table:
                    points = {i + 1: shares[i] for i in delivered}
                    assert tuple(scythe.ramp_recover(points, width, 0, prime)) == vector
            for privacy in range(width + 1):
                length = width - privacy
                for leaked in itertools.combinations(range(paths), privacy):
                    pairs = {(tuple(shares[i] for i in leaked), vector[:length]) for vector, shares in table}
                    assert len(pairs) == prime ** width
                    cases += 1
                for leaked in itertools.combinations(range(paths), privacy + 1):
                    views = collections.defaultdict(set)
                    for vector, shares in table:
                        views[tuple(shares[i] for i in leaked)].add(vector[:length])
                    assert length == 0 or all(len(prefixes) < prime ** length for prefixes in views.values())
    return cases


def check_chain_enumeration():
    prime, paths, depth, epochs = 5, 3, 1, 2
    coefficient_sets = list(itertools.product(range(prime), repeat=3))
    cases = 0
    for good in itertools.product([True, False], repeat=epochs):
        for taps in itertools.product(range(paths), repeat=epochs):
            if any(tap and not fine for tap, fine in zip(taps, good)):
                continue
            protected = scythe.protected_epochs(good, depth)
            seen = collections.defaultdict(list)
            for coefficients in itertools.product(coefficient_sets, repeat=epochs):
                view, keys, state = [], [], [(0,)] * depth
                for x in range(epochs):
                    first, second, coin = coefficients[x]
                    shares = scythe.ramp_split((first, second), (coin,), paths, prime)
                    view.append((shares[taps[x]],) if good[x] else tuple(shares))
                    key, state = scythe.chain_step(state, [(first,), (second,)], prime)
                    keys.append(key)
                seen[tuple(view)].append(keys)
            for outcomes in seen.values():
                secret = collections.Counter(tuple(keys[e - 1] for e in protected) for keys in outcomes)
                assert len(secret) == prime ** len(protected) and len(set(secret.values())) == 1
                for e in range(1, epochs + 1):
                    assert e in protected or len({keys[e - 1] for keys in outcomes}) == 1
            cases += 1
    return cases


def chain_rows(prime, paths, width, length, depth, good, taps):
    epochs = len(good)
    total = epochs * width
    view = []
    for x in range(epochs):
        for point in (taps[x] if good[x] else range(1, paths + 1)):
            row = [0] * total
            for j in range(width):
                row[x * width + j] = pow(point, j, prime)
            view.append(row)
    keys = {}
    for e in range(1, epochs + 1):
        keys[e] = []
        for symbol in range(length):
            row = [0] * total
            for back in range(min(depth, e - 1) + 1):
                row[(e - 1 - back) * width + back * length + symbol] = 1
            keys[e].append(row)
    return view, keys


def check_chain_rank(prime, epochs, rng):
    cases = 0
    for paths in range(3, 7):
        for silenced in range(2):
            width = paths - silenced
            for depth in range(3):
                for privacy in range(width):
                    length = (width - privacy) // (depth + 1)
                    if length == 0:
                        continue
                    assert scythe.capacity(paths, silenced, privacy, depth) >= length
                    for good in itertools.product([True, False], repeat=epochs):
                        taps = [rng.sample(range(1, paths + 1), privacy) for _ in range(epochs)]
                        view, keys = chain_rows(prime, paths, width, length, depth, good, taps)
                        protected = scythe.protected_epochs(good, depth)
                        secret = [row for e in protected for row in keys[e]]
                        exposed = [row for e in keys if e not in protected for row in keys[e]]
                        base = rank(view, prime)
                        assert rank(view + secret, prime) == base + len(secret)
                        assert rank(view + exposed, prime) == base
                        cases += 1
    return cases


def check_over_rate(prime):
    paths, width, depth, good = 4, 4, 1, (True, False, True, False)
    assert scythe.capacity(paths, 0, 1, depth) < 2
    view, keys = chain_rows(prime, paths, width, 2, depth, good, [[1]] * len(good))
    secret = [row for e in scythe.protected_epochs(good, depth) for row in keys[e]]
    assert rank(view + secret, prime) < rank(view, prime) + len(secret)


def linear_schemes(prime, paths, silenced, leak_sets, length, coins):
    width = length + coins
    key_rows = [[int(j == i) for j in range(width)] for i in range(length)]
    found = 0
    for entries in itertools.product(range(prime), repeat=paths * width):
        matrix = [list(entries[i * width:(i + 1) * width]) for i in range(paths)]
        if not all(rank([matrix[i] for i in delivered] + key_rows, prime)
                   == rank([matrix[i] for i in delivered], prime)
                   for delivered in itertools.combinations(range(paths), paths - silenced)):
            continue
        if all(rank([matrix[i] for i in leaked] + key_rows, prime)
               == rank([matrix[i] for i in leaked], prime) + length for leaked in leak_sets):
            found += 1
    return found


def check_converse():
    assert scythe.capacity(3, 1, 1) == 1 and scythe.capacity(4, 1, 1) == 2
    assert linear_schemes(2, 3, 1, [(0,)], 2, 2) == 0 and linear_schemes(3, 3, 1, [(0,)], 2, 1) == 0
    assert linear_schemes(2, 4, 1, [(0,), (1,)], 3, 1) == 0
    return (linear_schemes(2, 3, 1, [(0,)], 1, 1), linear_schemes(3, 3, 1, [(0,)], 1, 1),
            linear_schemes(2, 4, 1, [(0,), (1,)], 2, 2))


def check_used_symbols(prime, max_paths):
    cases = 0
    for paths in range(1, max_paths + 1):
        for width in range(1, paths + 1):
            unit = [[int(j == i) for j in range(width)] for i in range(width)]
            for used in range(1, width + 1):
                for size in range(paths + 1):
                    for leaked in itertools.combinations(range(1, paths + 1), size):
                        view = [[pow(x, j, prime) for j in range(width)] for x in leaked]
                        relations = rank(view, prime) + used - rank(view + unit[:used], prime)
                        assert relations == max(0, min(size, width) - (width - used))
                        if size <= width - used:
                            for target in range(used):
                                others = [unit[i] for i in range(used) if i != target]
                                assert rank(view + others + [unit[target]], prime) == rank(view + others, prime) + 1
                        cases += 1
    return cases


def tier_schemes(prime, paths, recorded, leak, everlasting, dividend):
    units = [[int(j == i) for j in range(paths)] for i in range(paths)]
    found = 0
    for entries in itertools.product(range(prime), repeat=(everlasting + dividend) * paths):
        keys = [list(entries[k * paths:(k + 1) * paths]) for k in range(everlasting + dividend)]
        if not all(rank([units[i] for i in leaked] + keys, prime) == leak + everlasting + dividend
                   for leaked in itertools.combinations(range(paths), leak)):
            continue
        if all(rank([units[i] for i in read] + keys[everlasting:] + keys[:everlasting], prime)
               == rank([units[i] for i in read] + keys[everlasting:], prime) + everlasting
               for read in itertools.combinations(range(paths), recorded)):
            found += 1
    return found


def subspaces(dimension, length):
    for pivots in itertools.combinations(range(length), dimension):
        free = [[column for column in range(pivot + 1, length) if column not in pivots] for pivot in pivots]
        for bits in itertools.product(*(itertools.product(range(2), repeat=len(columns)) for columns in free)):
            basis = []
            for pivot, columns, values in zip(pivots, free, bits):
                row = [0] * length
                row[pivot] = 1
                for column, value in zip(columns, values):
                    row[column] = value
                basis.append(row)
            yield basis


def tier_pairs(paths, width, recorded, leak, everlasting, dividend):
    total = paths * width
    units = [[int(j == i) for j in range(total)] for i in range(total)]
    views = {size: [[units[path * width + k] for path in chosen for k in range(width)]
                    for chosen in itertools.combinations(range(paths), size)] for size in (leak, recorded)}
    payers = list(subspaces(dividend, total))
    found = 0
    for lasting in subspaces(everlasting, total):
        for paying in payers:
            keys = lasting + paying
            if all(rank(view + keys, 2) == len(view) + len(keys) for view in views[leak]) \
               and all(rank(view + paying + lasting, 2) == rank(view + paying, 2) + everlasting
                       for view in views[recorded]):
                found += 1
    return found


def check_tiers():
    assert tier_schemes(2, 3, 2, 1, 1, 0) > 0 and tier_schemes(3, 3, 2, 1, 1, 0) > 0
    assert tier_schemes(2, 3, 2, 1, 1, 1) == 0 and tier_schemes(3, 3, 2, 1, 1, 1) == 0
    assert tier_schemes(3, 4, 2, 1, 2, 1) == 0 and tier_schemes(3, 4, 2, 1, 1, 2) == 0
    assert tier_schemes(3, 4, 2, 1, 1, 1) > 0 and tier_schemes(3, 4, 2, 1, 2, 0) > 0
    assert scythe.capacity(3, 0, 2) == 1 and scythe.capacity(3, 0, 1) == 2
    assert tier_pairs(3, 2, 2, 1, 1, 2) > 0 and tier_pairs(3, 2, 2, 1, 2, 0) > 0 and tier_pairs(3, 2, 2, 1, 0, 4) > 0
    assert tier_pairs(3, 2, 2, 1, 1, 3) == 0 and tier_pairs(3, 2, 2, 1, 2, 1) == 0


def burst_schemes(prime, paths, leak, length):
    total = 2 * paths
    units = [[int(j == i) for j in range(total)] for i in range(total)]
    first, second = units[:paths], units[paths:]
    leaks = list(itertools.combinations(range(paths), leak))
    found = 0
    for head in itertools.product(range(prime), repeat=length * paths):
        key_one = [list(head[k * paths:(k + 1) * paths]) + [0] * paths for k in range(length)]
        for tail in itertools.product(range(prime), repeat=length * total):
            key_two = [list(tail[k * total:(k + 1) * total]) for k in range(length)]
            keys = key_one + key_two
            if all(rank([first[i] for i in one] + second + keys, prime) == leak + paths + 2 * length
                   and all(rank([first[i] for i in one] + [second[i] for i in two] + keys, prime)
                           == 2 * leak + 2 * length for two in leaks)
                   for one in leaks) \
               and all(rank(first + [second[i] for i in two] + keys, prime)
                       == rank(first + [second[i] for i in two] + key_one, prime) + length for two in leaks):
                found += 1
    return found


def check_burst_converse():
    assert scythe.capacity(2, 0, 0, 1) == 1 and scythe.capacity(3, 0, 1, 1) == 1
    assert burst_schemes(2, 2, 0, 1) > 0 and burst_schemes(3, 2, 0, 1) > 0 and burst_schemes(2, 3, 1, 1) > 0
    assert burst_schemes(2, 2, 0, 2) == 0 and burst_schemes(2, 3, 1, 2) == 0


def is_mds(matrix, prime):
    return all(rank([[row[j] for j in chosen] for row in matrix], prime) == len(matrix)
               for chosen in itertools.combinations(range(len(matrix[0])), len(matrix)))


def check_streaming(prime):
    cases = 0
    for budget in range(5):
        for uses in range(budget + 1, min(prime, budget + 5) + 1):
            rows = scythe.streaming_generator(budget, uses, prime)
            assert [len(row) for row in rows] == list(range(budget + 1, uses + 1))
            for time in range(uses + 1):
                assert len(scythe.streaming_keys(rows, [0] * time, prime)) == max(0, time - budget)
            for time in range(budget + 1, uses + 1):
                assert is_mds([row + [0] * (time - len(row)) for row in rows[:time - budget]], prime)
                cases += 1
    return cases


def check_streaming_enumeration():
    prime, budget, uses = 5, 2, 4
    rows = scythe.streaming_generator(budget, uses, prime)
    for recorded in itertools.combinations(range(uses), budget):
        pairs = {(tuple(symbols[i] for i in recorded), tuple(scythe.streaming_keys(rows, symbols, prime)))
                 for symbols in itertools.product(range(prime), repeat=uses)}
        assert len(pairs) == prime ** uses
    return prime ** uses


if __name__ == "__main__":
    ramp = check_ramp(5, 4) + check_ramp(7, 4)
    print(f"ramp scheme: {ramp} leak sets, every prefix secret, every delivered set recovers (exhaustive)")
    at_bound = check_converse()
    print(f"converse on structures that are not thresholds: no linear scheme above n - s - lambda; "
          f"{at_bound} schemes at the bound")
    print(f"chain, enumeration: {check_chain_enumeration()} leak patterns over all 15625 coin choices")
    chain = check_chain_rank(7, 5, random.Random(2026))
    print(f"chain, rank test: {chain} parameter and burst patterns, protected keys uniform, others exposed")
    check_over_rate(7)
    print("one chain instance above the rate bound leaks (the converse itself is proved, not tested)")
    used = check_used_symbols(5, 4) + check_used_symbols(7, 5)
    print(f"used symbols: {used} leak sets; jointly secret exactly while leaks <= unused coefficients, "
          f"and then each one stays secret when all the others are known")
    check_burst_converse()
    print("burst converse: with 2 and 3 paths and two epochs no linear scheme exceeds the rate bound")
    check_tiers()
    print("tiers: no linear scheme beyond the line of separate sharings (3 and 4 paths with one symbol "
          "per path over F_2 and F_3; 3 paths with two symbols per path over F_2, all pairs of key "
          "subspaces); points on the line exist, a mixed one included")
    stream = sum(check_streaming(prime) for prime in (7, 11, 13))
    print(f"streaming generator: {stream} prefixes are MDS and causal")
    print(f"streaming, enumeration: {check_streaming_enumeration()} inputs, keys independent of any 2 recorded")
    print("SECRECY CHECKS PASSED")
