import itertools
import math
from fractions import Fraction


def clauses(kills):
    if isinstance(kills, str):
        raise TypeError("a kill set must be a collection of discoveries or clauses, not a single string")
    found = [frozenset(clause) if isinstance(clause, (set, frozenset, tuple, list)) else frozenset([clause])
             for clause in kills]
    if not all(found):
        raise ValueError("a clause must name at least one discovery")
    return found


def hit(kill_sets, discoveries):
    if isinstance(discoveries, str):
        raise TypeError("discoveries must be a collection of names, not a single string")
    found = set(discoveries)
    return {family for family, kills in enumerate(kill_sets)
            if any(clause <= found for clause in clauses(kills))}


def events(kill_sets):
    return sorted(set().union(*(clause for kills in kill_sets for clause in clauses(kills))))


def coverage(loads, kill_sets, d):
    if len(loads) != len(kill_sets):
        raise ValueError("one load per family is required")
    names = events(kill_sets)
    return max(sum(loads[family] for family in hit(kill_sets, chosen))
               for chosen in itertools.combinations(names, min(d, len(names))))


def worst_case_leaks(loads, kill_sets, recorded, d):
    return min(recorded, coverage(loads, kill_sets, d))


def capacity(paths, silenced, leaks, burst=0):
    return Fraction(max(0, paths - silenced - leaks), burst + 1)


def allocations(paths, families):
    if families == 1:
        yield (paths,)
        return
    for first in range(paths + 1):
        for rest in allocations(paths - first, families - 1):
            yield (first,) + rest


def maximal_hit_sets(kill_sets, d):
    names = events(kill_sets)
    found = {frozenset(hit(kill_sets, chosen))
             for chosen in itertools.combinations(names, min(d, len(names)))}
    return sorted((s for s in found if not any(s < other for other in found)), key=sorted)


def best_allocation(paths, kill_sets, d):
    deepest = len(events(kill_sets))
    targets = [maximal_hit_sets(kill_sets, depth) for depth in range(min(d, deepest), deepest + 1)]
    return min(allocations(paths, len(kill_sets)),
               key=lambda loads: (tuple(max(sum(loads[family] for family in chosen) for chosen in sets)
                                        for sets in targets),
                                  sum(load * load for load in loads), loads))


def packing_optimum(rows, variables, bounds=None, scales=None):
    slack = len(rows)
    bounds = bounds or [1] * slack
    scales = scales or [1] * slack
    if len(bounds) != slack or len(scales) != slack or any(bound < 0 for bound in bounds):
        raise ValueError("one nonnegative bound and one scale per row are required")
    tableau = [[Fraction(scales[i]) * int(j in row) for j in range(variables)]
               + [Fraction(int(i == k)) for k in range(slack)] + [Fraction(bounds[i])]
               for i, row in enumerate(rows)]
    objective = [Fraction(-1)] * variables + [Fraction(0)] * (slack + 1)
    basis = list(range(variables, variables + slack))
    while True:
        entering = next((j for j in range(variables + slack) if objective[j] < 0), None)
        if entering is None:
            break
        ratios = [(tableau[i][-1] / tableau[i][entering], basis[i], i)
                  for i in range(slack) if tableau[i][entering] > 0]
        if not ratios:
            raise ValueError("unbounded packing problem: some family is never hit")
        leaving = min(ratios)[2]
        pivot = tableau[leaving][entering]
        tableau[leaving] = [value / pivot for value in tableau[leaving]]
        for i in range(slack):
            if i != leaving and tableau[i][entering] != 0:
                factor = tableau[i][entering]
                tableau[i] = [a - factor * b for a, b in zip(tableau[i], tableau[leaving])]
        factor = objective[entering]
        objective = [a - factor * b for a, b in zip(objective, tableau[leaving])]
        basis[leaving] = entering
    primal = [Fraction(0)] * variables
    for i, column in enumerate(basis):
        if column < variables:
            primal[column] = tableau[i][-1]
    return objective[-1], primal, objective[variables:variables + slack]


def game_value(kill_sets, d):
    families = len(kill_sets)
    sets = maximal_hit_sets(kill_sets, d)
    never = [family for family in range(families) if not any(family in chosen for chosen in sets)]
    if never:
        return Fraction(0), [Fraction(int(family in never), len(never)) for family in range(families)]
    optimum, primal, _ = packing_optimum(sets, families)
    return 1 / optimum, [z / optimum for z in primal]


def universal_weight(kill_sets):
    rows, scales = [], []
    for d in range(1, len(events(kill_sets)) + 1):
        value, _ = game_value(kill_sets, d)
        if value == 0:
            raise ValueError("some family cannot be broken at this depth; no common scale")
        for chosen in maximal_hit_sets(kill_sets, d):
            rows.append(chosen)
            scales.append(1 / value)
    optimum, primal, _ = packing_optimum(rows, len(kill_sets), scales=scales)
    return optimum, [z / optimum for z in primal]


def cost_per_symbol(costs, kill_sets, d):
    families = len(kill_sets)
    if len(costs) != families or any(cost <= 0 for cost in costs):
        raise ValueError("one positive cost per family is required")
    sets = maximal_hit_sets(kill_sets, d)
    if any(len(chosen) == families for chosen in sets):
        return math.inf, None
    rows = [{index for index, chosen in enumerate(sets) if family not in chosen} for family in range(families)]
    optimum, _, loads = packing_optimum(rows, len(sets), bounds=costs)
    return optimum, loads


def fractional_hitting_number(kill_sets):
    optimum, _, dual = packing_optimum(maximal_hit_sets(kill_sets, 1), len(kill_sets))
    return optimum, dual


def hitting_number(kill_sets):
    names = events(kill_sets)
    for size in range(len(names) + 1):
        if any(len(hit(kill_sets, chosen)) == len(kill_sets)
               for chosen in itertools.combinations(names, size)):
            return size
    return math.inf


def surviving(kill_sets, announced):
    dead = hit(kill_sets, announced)
    return [family for family in range(len(kill_sets)) if family not in dead]


def epoch_design(paths, silenced, recorded, d, kill_sets, announced=()):
    alive = surviving(kill_sets, announced)
    if not alive:
        leaks = min(recorded, paths)
        return {"loads": {}, "leaks": leaks, "capacity": capacity(paths, silenced, leaks)}
    remaining = [kill_sets[family] for family in alive]
    loads = best_allocation(paths, remaining, d)
    leaks = worst_case_leaks(loads, remaining, recorded, d)
    return {"loads": dict(zip(alive, loads)), "leaks": leaks, "capacity": capacity(paths, silenced, leaks)}


def durability(paths, silenced, recorded, loads, kill_sets):
    deepest = len(events(kill_sets))
    profile = []
    for index in range(max(0, paths - silenced)):
        tolerated = paths - silenced - 1 - index
        if recorded <= tolerated or coverage(loads, kill_sets, deepest) <= tolerated:
            profile.append(math.inf)
        else:
            profile.append(max(d for d in range(deepest + 1) if coverage(loads, kill_sets, d) <= tolerated))
    return profile


def poisson_tail(mean, d):
    return max(0.0, 1.0 - sum(math.exp(-mean) * mean ** j / math.factorial(j) for j in range(d + 1)))


def design_depth(mean, epsilon, held=0, limit=64):
    for d in range(held, limit):
        if poisson_tail(mean, d - held) <= epsilon:
            return d
    raise ValueError("no depth below the limit meets the target")


def require_prime(prime):
    if prime < 2 or any(prime % k == 0 for k in range(2, math.isqrt(prime) + 1)):
        raise ValueError("the modulus must be prime")


def solve(matrix, vector, prime):
    require_prime(prime)
    size = len(matrix)
    rows = [list(row) + [value] for row, value in zip(matrix, vector)]
    for column in range(size):
        pivot = next((r for r in range(column, size) if rows[r][column] % prime), None)
        if pivot is None:
            raise ValueError("singular system")
        rows[column], rows[pivot] = rows[pivot], rows[column]
        inverse = pow(rows[column][column], prime - 2, prime)
        rows[column] = [value * inverse % prime for value in rows[column]]
        for r in range(size):
            if r != column and rows[r][column] % prime:
                factor = rows[r][column]
                rows[r] = [(a - factor * b) % prime for a, b in zip(rows[r], rows[column])]
    return [row[-1] for row in rows]


def ramp_split(secret, coins, shares, prime):
    require_prime(prime)
    if prime <= shares:
        raise ValueError("the field must have more elements than there are shares")
    coefficients = list(secret) + list(coins)
    return [sum(c * pow(point, j, prime) for j, c in enumerate(coefficients)) % prime
            for point in range(1, shares + 1)]


def ramp_recover(points, secret_length, privacy, prime):
    needed = secret_length + privacy
    xs = sorted(points)
    if len(xs) < needed:
        raise ValueError(f"not enough shares: {len(xs)} < {needed}")
    matrix = [[pow(x, j, prime) for j in range(needed)] for x in xs[:needed]]
    coefficients = solve(matrix, [points[x] for x in xs[:needed]], prime)
    if any(sum(c * pow(x, j, prime) for j, c in enumerate(coefficients)) % prime != points[x] % prime
           for x in xs[needed:]):
        raise ValueError("the shares do not lie on one polynomial of the stated degree")
    return coefficients[:secret_length]


def chain_step(state, fresh, prime):
    depth = len(fresh) - 1
    if len(state) != depth or len({len(block) for block in [*fresh, *state]}) != 1:
        raise ValueError("state and fresh blocks must have matching shapes")
    add = lambda a, b: tuple((x + y) % prime for x, y in zip(a, b))
    key = add(fresh[0], state[0]) if depth else tuple(fresh[0])
    new_state = [add(fresh[t], state[t]) for t in range(1, depth)] + ([tuple(fresh[depth])] if depth else [])
    return key, new_state


def protected_epochs(good, burst):
    return [e for e in range(1, len(good) + 1)
            if any(good[x - 1] for x in range(max(1, e - burst), e + 1))]


def streaming_generator(budget, uses, prime):
    require_prime(prime)
    if prime < uses:
        raise ValueError("the field must have at least as many elements as there are symbols")
    return [[math.prod(i - t for t in range(length, uses)) % prime for i in range(length)]
            for length in range(budget + 1, uses + 1)]


def streaming_keys(rows, symbols, prime):
    return [sum(g * y for g, y in zip(row, symbols)) % prime for row in rows if len(row) <= len(symbols)]
