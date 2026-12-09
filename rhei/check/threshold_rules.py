import itertools
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
os.environ.setdefault("RHEI_IDEAL", "1")

from rhei import (PORTFOLIO, NoSafeThreshold, depth_threshold, hit, margin_threshold,
                  residual_depth, tau_k)


def subsets(items):
    items = list(items)
    for size in range(len(items) + 1):
        yield from itertools.combinations(items, size)


def floor_for(kill_sets, tau_star):
    reaching = [k for k in range(1, len(kill_sets) + 1) if tau_k(kill_sets, k) >= tau_star]
    return min(reaching) if reaching else None


def check_portfolio(kill_sets, tau_star):
    n = len(kill_sets)
    events = sorted(set().union(*kill_sets))
    k_min = floor_for(kill_sets, tau_star)
    started = refused = stricter = 0
    chosen = {}
    for broken in subsets(range(n)):
        for unavailable in subsets(range(n)):
            b, cap = len(broken), n - len(unavailable)
            try:
                k = depth_threshold(kill_sets, broken, unavailable, tau_star)
            except NoSafeThreshold:
                assert all(residual_depth(kill_sets, broken, c) < tau_star for c in range(1, cap + 1))
                refused += 1
                continue
            started += 1
            chosen[(broken, unavailable)] = k
            assert k <= cap
            for size in range(tau_star):
                for discoveries in itertools.combinations(events, size):
                    assert len(set(broken) | hit(kill_sets, discoveries)) < k
            assert k == 1 or residual_depth(kill_sets, broken, k - 1) < tau_star
            flat = max(k_min, b + tau_star)
            assert k >= flat
            stricter += k > flat
            if flat <= cap:
                assert margin_threshold(n, k_min, tau_star - 1, b, len(unavailable)) == flat
    for (broken, unavailable), k in chosen.items():
        for extra in range(n):
            larger = tuple(sorted(set(broken) | {extra}))
            if (larger, unavailable) in chosen:
                assert chosen[(larger, unavailable)] >= k
    return started, refused, stricter


def check_depth_is_monotone(kill_sets):
    n = len(kill_sets)
    for broken in subsets(range(n)):
        depths = [residual_depth(kill_sets, broken, k) for k in range(1, n + 1)]
        assert depths == sorted(depths)
        assert all(depth <= k - len(broken) or k <= len(broken)
                   for k, depth in zip(range(1, n + 1), depths))
        for extra in range(n):
            more = set(broken) | {extra}
            assert all(residual_depth(kill_sets, more, k) <= residual_depth(kill_sets, broken, k)
                       for k in range(1, n + 1))


def random_portfolio(rng):
    events = [f"e{j}" for j in range(rng.randint(2, 5))]
    return [set(rng.sample(events, rng.randint(1, min(2, len(events))))) for _ in range(rng.randint(2, 5))]


def main():
    paper = [kills for _, kills in PORTFOLIO]
    disjoint = [{f"only-{i}"} for i in range(6)]
    check_depth_is_monotone(paper)
    for label, kill_sets, depths in (("paper portfolio", paper, (1, 2, 3)),
                                     ("disjoint kill sets", disjoint, (1, 2, 3))):
        for tau_star in depths:
            started, refused, stricter = check_portfolio(kill_sets, tau_star)
            print(f"{label:20s} tau*={tau_star}: {started} configurations start, {refused} refuse; "
                  f"depth rule stricter than the flat margin in {stricter}")
            if label == "disjoint kill sets":
                assert stricter == 0
    rng = random.Random(2026)
    cases = 0
    for _ in range(300):
        kill_sets = random_portfolio(rng)
        check_depth_is_monotone(kill_sets)
        for tau_star in (1, 2):
            if floor_for(kill_sets, tau_star) is not None:
                check_portfolio(kill_sets, tau_star)
                cases += 1
    print(f"random portfolios: {cases} (portfolio, tau*) cases checked")
    print("THRESHOLD RULE CHECKS PASSED")


if __name__ == "__main__":
    main()
