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
import hndl
import rhei


def subsets_up_to(names, size):
    return [chosen for k in range(size + 1) for chosen in itertools.combinations(names, k)]


def all_configurations(families, universe):
    subsets = [frozenset(chosen) for size in range(1, universe + 1)
               for chosen in itertools.combinations(range(universe), size)]
    return itertools.product(subsets, repeat=families)


def check_configuration(kill_sets, allocation_paths):
    families, names = len(kill_sets), hndl.events(kill_sets)
    tau = hndl.hitting_number(kill_sets)
    tau_star, cover = hndl.fractional_hitting_number(kill_sets)
    singles = hndl.maximal_hit_sets(kill_sets, 1)
    _, matching, _ = hndl.packing_optimum(singles, families)
    assert sum(cover) == sum(matching) == tau_star <= tau
    assert min(cover) >= 0 and min(matching) >= 0
    assert all(sum(weight for weight, chosen in zip(cover, singles) if family in chosen) >= 1
               for family in range(families))
    assert all(sum(matching[family] for family in hndl.hit(kill_sets, [name])) <= 1 for name in names)
    previous = Fraction(0)
    for d in range(len(names) + 1):
        value, weights = hndl.game_value(kill_sets, d)
        assert sum(weights) == 1 and min(weights) >= 0
        assert value == max(sum(weights[family] for family in hndl.hit(kill_sets, chosen))
                            for chosen in subsets_up_to(names, d))
        if d:
            sets = hndl.maximal_hit_sets(kill_sets, d)
            optimum, _, mixed = hndl.packing_optimum(sets, families)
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
                best = min(hndl.coverage(loads, kill_sets, d) for loads in hndl.allocations(paths, families))
                assert hndl.coverage(hndl.best_allocation(paths, kill_sets, d), kill_sets, d) == best
                assert paths * value <= best <= paths * value + families - 1


def check_leak_lemma(kill_sets, rng):
    families, names = len(kill_sets), hndl.events(kill_sets)
    paths = rng.randrange(1, 6)
    binding = [rng.randrange(families) for _ in range(paths)]
    loads = [binding.count(family) for family in range(families)]
    for recorded in range(paths + 1):
        for d in range(len(names) + 1):
            brute = max(len([path for path in tapped if binding[path] in hndl.hit(kill_sets, chosen)])
                        for tapped in subsets_up_to(range(paths), recorded)
                        for chosen in subsets_up_to(names, d))
            assert brute == hndl.worst_case_leaks(loads, kill_sets, recorded, d)


def check_remarks(kill_sets, rng):
    families, names = len(kill_sets), hndl.events(kill_sets)
    tau = hndl.hitting_number(kill_sets)
    loads = [rng.randrange(1, 4) for _ in range(families)]
    for d in range(len(names) + 1):
        assert (hndl.coverage(loads, kill_sets, d) == sum(loads)) == (d >= tau)
        reached = hndl.coverage([1] * families, kill_sets, d)
        for k in range(1, families + 1):
            assert (reached >= k) == (rhei.tau_k(kill_sets, k) <= d)


def check_dividend():
    cases = 0
    for paths in range(1, 8):
        for silenced in range(paths + 1):
            for recorded in range(paths + 1):
                for covered in range(paths + 1):
                    floor = hndl.capacity(paths, silenced, recorded)
                    total = hndl.capacity(paths, silenced, min(recorded, covered))
                    assert total - floor == max(0, min(recorded, paths - silenced) - covered)
                    cases += 1
    return cases


def check_rhei_rule(kill_sets, rng):
    families = len(kill_sets)
    broken = {family for family in range(families) if rng.random() < 0.3}
    unbroken = [int(family not in broken) for family in range(families)]
    for tau_star in range(1, 4):
        expected = len(broken) + hndl.coverage(unbroken, kill_sets, tau_star - 1) + 1
        try:
            assert rhei.depth_threshold(kill_sets, broken, (), tau_star) == expected
        except rhei.NoSafeThreshold:
            assert expected > families


def check_examples():
    portfolio = [set(kills) for _, kills in rhei.PORTFOLIO]
    assert hndl.hitting_number(portfolio) == 3 and hndl.fractional_hitting_number(portfolio)[0] == 3
    assert [hndl.game_value(portfolio, d)[0] for d in range(4)] == [0, Fraction(1, 3), Fraction(2, 3), 1]
    assert [hndl.coverage([1] * 6, portfolio, d) for d in (1, 2)] == [3, 5]
    best = hndl.best_allocation(6, portfolio, 1)
    assert [hndl.coverage(best, portfolio, d) for d in (1, 2)] == [2, 4]
    disjoint = [{family} for family in range(5)]
    assert [hndl.game_value(disjoint, d)[0] for d in range(6)] == [Fraction(d, 5) for d in range(6)]
    triangle = [{0, 1}, {1, 2}, {0, 2}]
    assert hndl.hitting_number(triangle) == 2
    assert hndl.fractional_hitting_number(triangle)[0] == Fraction(3, 2)
    assert [hndl.game_value(triangle, d)[0] for d in range(3)] == [0, Fraction(2, 3), 1]
    witness = portfolio + [set()]
    assert hndl.hitting_number(witness) == math.inf
    assert hndl.game_value(witness, 3) == (0, [0] * 6 + [1])
    return best


if __name__ == "__main__":
    rng = random.Random(2026)
    exhaustive = sampled = leak_cases = allocation_cases = 0
    for families, universe in [(1, 1), (1, 3), (2, 2), (2, 3), (3, 2), (3, 3), (4, 3)]:
        for kill_sets in all_configurations(families, universe):
            check_configuration(list(kill_sets), allocation_paths=4)
            check_rhei_rule(list(kill_sets), rng)
            check_remarks(list(kill_sets), rng)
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
    print(f"kill-set configurations: {exhaustive} exhaustive and {sampled} random")
    print("  fractional hitting number: matching and cover certificates agree (all)")
    print("  game value: allocation and adversary certificates agree for every depth (all)")
    print("  bounds: d/tau <= v_d <= d/tau_f, v_1 = 1/tau_f, v_d = 1 exactly when d >= tau (all)")
    print(f"  integer allocations within families - 1 of paths times the game value ({allocation_cases})")
    print(f"  leak count by brute force over recorded sets and discoveries equals min(r, cov_d) ({leak_cases})")
    print("  coverage reaches every path exactly when d >= tau; cov_d(1) >= k exactly when tau_k <= d (all)")
    print("  Rhei depth rule: threshold equals broken + cov_(tau*-1) + 1 (all)")
    print(f"  dividend identity of the capacity corollary: {check_dividend()} parameter choices")
    print(f"Rhei portfolio: tau = tau_f = 3, best 6-path allocation {check_examples()}")
    print("ALLOCATION CHECKS PASSED")
