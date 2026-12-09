import itertools
import math
import os
import random
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "..", "rhei"))
os.environ["RHEI_IDEAL"] = "1"
import scythe
import rhei


def subsets_up_to(names, size):
    return [chosen for k in range(size + 1) for chosen in itertools.combinations(names, k)]


def all_configurations(families, universe):
    subsets = [frozenset(chosen) for size in range(1, universe + 1)
               for chosen in itertools.combinations(range(universe), size)]
    return itertools.product(subsets, repeat=families)


def check_configuration(kill_sets, allocation_paths):
    families, names = len(kill_sets), scythe.events(kill_sets)
    tau = scythe.hitting_number(kill_sets)
    tau_star, cover = scythe.fractional_hitting_number(kill_sets)
    singles = scythe.maximal_hit_sets(kill_sets, 1)
    _, matching, _ = scythe.packing_optimum(singles, families)
    assert sum(cover) == sum(matching) == tau_star <= tau
    assert min(cover) >= 0 and min(matching) >= 0
    assert all(sum(weight for weight, chosen in zip(cover, singles) if family in chosen) >= 1
               for family in range(families))
    assert all(sum(matching[family] for family in scythe.hit(kill_sets, [name])) <= 1 for name in names)
    previous = Fraction(0)
    for d in range(len(names) + 1):
        value, weights = scythe.game_value(kill_sets, d)
        assert sum(weights) == 1 and min(weights) >= 0
        assert value == max(sum(weights[family] for family in scythe.hit(kill_sets, chosen))
                            for chosen in subsets_up_to(names, d))
        if d:
            sets = scythe.maximal_hit_sets(kill_sets, d)
            optimum, _, mixed = scythe.packing_optimum(sets, families)
            assert min(mixed) >= 0 and sum(mixed) == optimum == 1 / value
            assert all(sum(weight for weight, chosen in zip(mixed, sets) if family in chosen) >= 1
                       for family in range(families))
        assert previous <= value
        assert (value == 1) == (d >= tau)
        assert d >= tau or value <= 1 - Fraction(1, families)
        assert not 1 <= d <= tau or Fraction(d, tau) <= value <= min(1, d / tau_star)
        assert d != 1 or value == 1 / tau_star
        previous = value
        if allocation_paths:
            for paths in range(1, allocation_paths + 1):
                best = min(scythe.coverage(loads, kill_sets, d) for loads in scythe.allocations(paths, families))
                assert scythe.coverage(scythe.best_allocation(paths, kill_sets, d), kill_sets, d) == best
                assert paths * value <= best <= paths * value + families - 1


def check_leak_lemma(kill_sets, rng):
    families, names = len(kill_sets), scythe.events(kill_sets)
    paths = rng.randrange(1, 6)
    binding = [rng.randrange(families) for _ in range(paths)]
    loads = [binding.count(family) for family in range(families)]
    for recorded in range(paths + 1):
        for d in range(len(names) + 1):
            brute = max(len([path for path in tapped if binding[path] in scythe.hit(kill_sets, chosen)])
                        for tapped in subsets_up_to(range(paths), recorded)
                        for chosen in subsets_up_to(names, d))
            assert brute == scythe.worst_case_leaks(loads, kill_sets, recorded, d)


def check_remarks(kill_sets, rng):
    families, names = len(kill_sets), scythe.events(kill_sets)
    tau = scythe.hitting_number(kill_sets)
    loads = [rng.randrange(1, 4) for _ in range(families)]
    for d in range(len(names) + 1):
        assert (scythe.coverage(loads, kill_sets, d) == sum(loads)) == (d >= tau)
        reached = scythe.coverage([1] * families, kill_sets, d)
        for k in range(1, families + 1):
            assert (reached >= k) == (rhei.tau_k(kill_sets, k) <= d)


def check_dividend():
    cases = 0
    for paths in range(1, 8):
        for silenced in range(paths + 1):
            for recorded in range(paths + 1):
                for covered in range(paths + 1):
                    floor = scythe.capacity(paths, silenced, recorded)
                    total = scythe.capacity(paths, silenced, min(recorded, covered))
                    assert total - floor == max(0, min(recorded, paths - silenced) - covered)
                    cases += 1
    return cases


def check_general(kill_sets, rng):
    families, names = len(kill_sets), scythe.events(kill_sets)
    tau = scythe.hitting_number(kill_sets)
    previous = Fraction(0)
    for d in range(len(names) + 1):
        value, weights = scythe.game_value(kill_sets, d)
        assert sum(weights) == 1 and min(weights) >= 0
        assert value == max(sum(weights[family] for family in scythe.hit(kill_sets, chosen))
                            for chosen in subsets_up_to(names, d))
        if value:
            sets = scythe.maximal_hit_sets(kill_sets, d)
            optimum, _, mixed = scythe.packing_optimum(sets, families)
            assert min(mixed) >= 0 and sum(mixed) == optimum == 1 / value
            assert all(sum(weight for weight, chosen in zip(mixed, sets) if family in chosen) >= 1
                       for family in range(families))
        assert previous <= value and (value == 1) == (d >= tau)
        previous = value
        for paths in range(1, 4):
            best = min(scythe.coverage(loads, kill_sets, d) for loads in scythe.allocations(paths, families))
            assert paths * value <= best <= paths * value + families - 1
    check_leak_lemma(kill_sets, rng)


def check_costs(kill_sets, rng):
    families = len(kill_sets)
    costs = [rng.randrange(1, 9) for _ in range(families)]
    tau = scythe.hitting_number(kill_sets)
    for d in range(len(scythe.events(kill_sets)) + 1):
        optimum, loads = scythe.cost_per_symbol(costs, kill_sets, d)
        if d >= tau:
            assert optimum == math.inf and loads is None
            continue
        sets = scythe.maximal_hit_sets(kill_sets, d)
        rows = [{index for index, chosen in enumerate(sets) if family not in chosen} for family in range(families)]
        _, packing, _ = scythe.packing_optimum(rows, len(sets), bounds=costs)
        assert min(loads) >= 0 and sum(cost * load for cost, load in zip(costs, loads)) == optimum
        assert all(sum(loads[family] for family in range(families) if family not in chosen) >= 1 for chosen in sets)
        assert min(packing) >= 0 and sum(packing) == optimum
        assert all(sum(packing[index] for index in rows[family]) <= costs[family] for family in range(families))
        flat, _ = scythe.cost_per_symbol([1] * families, kill_sets, d)
        assert flat == 1 / (1 - scythe.game_value(kill_sets, d)[0])


def check_universal():
    example = [frozenset([0]), frozenset([1, 2]), frozenset([1, 3]), frozenset([2, 3])]
    ratio, weights = scythe.universal_weight(example)
    assert ratio == Fraction(19, 20) and weights == [Fraction(7, 19)] + [Fraction(4, 19)] * 3
    assert [scythe.game_value(example, d)[0] for d in (1, 2)] == [Fraction(2, 5), Fraction(3, 4)]
    optimal = {}
    for d in (1, 2):
        table = {loads: scythe.coverage(loads, example, d) for loads in scythe.allocations(20, 4)}
        optimal[d] = {loads for loads, covered in table.items() if covered == min(table.values())}
    assert optimal[1] == {(8, 4, 4, 4)} and optimal[2] == {(5, 5, 5, 5)}
    assert scythe.universal_weight([set(kills) for _, kills in rhei.PORTFOLIO])[0] == 1


def check_hybrid_example():
    hybrids = [{("generic-lattice", "generic-code")}, {("generic-lattice", "isogeny-structure")},
               {("generic-code", "isogeny-structure")}]
    plain = [{"generic-lattice"}, {"generic-code"}, {"isogeny-structure"}]
    assert [scythe.game_value(hybrids, d)[0] for d in range(4)] == [0, 0, Fraction(1, 3), 1]
    assert [scythe.game_value(plain, d)[0] for d in range(4)] == [0, Fraction(1, 3), Fraction(2, 3), 1]
    assert scythe.hitting_number(hybrids) == scythe.hitting_number(plain) == 3


def check_rhei_rule(kill_sets, rng):
    families = len(kill_sets)
    broken = {family for family in range(families) if rng.random() < 0.3}
    unbroken = [int(family not in broken) for family in range(families)]
    for tau_star in range(1, 4):
        expected = len(broken) + scythe.coverage(unbroken, kill_sets, tau_star - 1) + 1
        try:
            assert rhei.depth_threshold(kill_sets, broken, (), tau_star) == expected
        except rhei.NoSafeThreshold:
            assert expected > families


def check_examples():
    portfolio = [set(kills) for _, kills in rhei.PORTFOLIO]
    assert scythe.hitting_number(portfolio) == 3 and scythe.fractional_hitting_number(portfolio)[0] == 3
    assert [scythe.game_value(portfolio, d)[0] for d in range(4)] == [0, Fraction(1, 3), Fraction(2, 3), 1]
    assert [scythe.coverage([1] * 6, portfolio, d) for d in (1, 2)] == [3, 5]
    best = scythe.best_allocation(6, portfolio, 1)
    assert [scythe.coverage(best, portfolio, d) for d in (1, 2)] == [2, 4]
    disjoint = [{family} for family in range(5)]
    assert [scythe.game_value(disjoint, d)[0] for d in range(6)] == [Fraction(d, 5) for d in range(6)]
    triangle = [{0, 1}, {1, 2}, {0, 2}]
    assert scythe.hitting_number(triangle) == 2
    assert scythe.fractional_hitting_number(triangle)[0] == Fraction(3, 2)
    assert [scythe.game_value(triangle, d)[0] for d in range(3)] == [0, Fraction(2, 3), 1]
    witness = portfolio + [set()]
    assert scythe.hitting_number(witness) == math.inf
    assert scythe.game_value(witness, 3) == (0, [0] * 6 + [1])
    return best


if __name__ == "__main__":
    rng = random.Random(2026)
    exhaustive = sampled = leak_cases = allocation_cases = split = hybrid_cases = 0
    for families, universe in [(1, 1), (1, 3), (2, 2), (2, 3), (3, 2), (3, 3), (4, 3)]:
        for kill_sets in all_configurations(families, universe):
            check_configuration(list(kill_sets), allocation_paths=4)
            check_rhei_rule(list(kill_sets), rng)
            check_remarks(list(kill_sets), rng)
            check_costs(list(kill_sets), rng)
            split += scythe.universal_weight(list(kill_sets))[0] < 1
            if families <= 3:
                check_leak_lemma(list(kill_sets), rng)
                leak_cases += 1
            exhaustive += 1
            allocation_cases += 1
    for _ in range(300):
        universe = rng.randrange(4, 7)
        kill_sets = [frozenset(rng.sample(range(universe), rng.randrange(1, 4)))
                     for _ in range(rng.randrange(4, 7))]
        check_configuration(kill_sets, allocation_paths=3 if sampled < 100 else 0)
        check_rhei_rule(kill_sets, rng)
        check_remarks(kill_sets, rng)
        if sampled < 100:
            check_leak_lemma(kill_sets, rng)
            leak_cases += 1
            allocation_cases += 1
        sampled += 1
    for _ in range(150):
        universe = rng.randrange(3, 6)
        kill_sets = [frozenset(frozenset(rng.sample(range(universe), rng.randrange(1, 3)))
                               for _ in range(rng.randrange(1, 3)))
                     for _ in range(rng.randrange(2, 5))]
        check_general(kill_sets, rng)
        check_costs(kill_sets, rng)
        hybrid_cases += 1
    check_universal()
    check_hybrid_example()
    print(f"kill-set configurations: {exhaustive} exhaustive and {sampled} random")
    print("  fractional hitting number: matching and cover certificates agree (all)")
    print("  game value: allocation and adversary certificates agree for every depth (all)")
    print("  bounds: d/tau <= v_d <= d/tau_f, v_1 = 1/tau_f, v_d = 1 exactly when d >= tau (all)")
    print(f"  integer allocations within families - 1 of paths times the game value ({allocation_cases})")
    print(f"  leak count by brute force over recorded sets and discoveries equals min(r, cov_d) ({leak_cases})")
    print("  coverage reaches every path exactly when d >= tau; cov_d(1) >= k exactly when tau_k <= d (all)")
    print("  Rhei depth rule: threshold equals broken + cov_(tau*-1) + 1 (all)")
    print(f"  dividend identity of the capacity corollary: {check_dividend()} parameter choices")
    print(f"  cost per key symbol: packing and covering certificates agree ({exhaustive + hybrid_cases})")
    assert split == 0
    print(f"  one allocation is optimal at every depth in all {exhaustive} exhaustive configurations "
          f"(at most 3 discoveries); a counterexample with 4 discoveries is verified separately")
    print(f"hybrid components: {hybrid_cases} random clause structures (game value, integer bound, leak count)")
    print(f"Rhei portfolio: tau = tau_f = 3, best 6-path allocation {check_examples()}")
    print("ALLOCATION CHECKS PASSED")
