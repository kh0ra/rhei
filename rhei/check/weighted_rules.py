import itertools
import math
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
os.environ.setdefault("RHEI_IDEAL", "1")

import mlkem
import rhei
from rhei import (PORTFOLIO, NoSafeThreshold, coverage, depth_threshold, hit, minimal_family_sets,
                  weighted_threshold)

UNIT_WEIGHT_DIGEST = "a0212598329e1c57b51568206d3bd26ce153918abcab4fe20ceec3c5c3f683be"
EXAMPLE_WEIGHTS = [1, 1, 0, 1, 1, 2]


def subsets(items):
    items = list(items)
    for size in range(len(items) + 1):
        yield from itertools.combinations(items, size)


def unit_weight_digest():
    stream = rhei.ShakeStream(b"rhei-unit-weight-kat")
    original = secrets.token_bytes
    secrets.token_bytes = stream.read
    try:
        comps = [rhei.MLKEMComponent("ML-KEM-768")] + [
            rhei.IdealComponent(name) for name in
            ("FrodoKEM-976-SHAKE", "sntrup761", "HQC-3", "Classic-McEliece-460896", "isogeny")]
        ek, dk = mlkem.keygen_internal(bytes(32), bytes([1]) * 32, "ML-KEM-768")
        pks = [ek] + [bytes([i]) * 16 for i in range(1, 6)]
        sks = [dk] + pks[1:]
        out = []
        for x, k in ((1, 4), (2, 6), (3, 1)):
            key, ct = rhei.rhei_encaps(comps, pks, x, k)
            assert rhei.rhei_decaps(comps, sks, ct) == key
            out += [key, ct.x, ct.k, ct.parts, ct.tag]
            m = rhei.shake(b"kat-message", x, k)
            cca = rhei.rhei_cca_encrypt(comps, pks, x, k, m)
            cca_key = rhei._cca_key(rhei._cca_context(comps, pks, x, k), m, cca)
            assert rhei.rhei_cca_decaps(comps, pks, sks, cca) == cca_key
            out += [cca_key, cca.parts, cca.check]
        return rhei.sha3(b"rhei-unit-weight-kat", out).hex()
    finally:
        secrets.token_bytes = original


def configurations(families, events):
    kill_sets = [set(chosen) for chosen in subsets(f"e{j}" for j in range(events))]
    for chosen in itertools.product(kill_sets, repeat=families):
        yield [set(kills) for kills in chosen]


def weight_vectors(families, largest):
    for weights in itertools.product(range(largest + 1), repeat=families):
        if sum(weights):
            yield list(weights)


def discovery_hits(kill_sets, depth):
    events = sorted(set().union(*kill_sets))
    return [(size, hit(kill_sets, discoveries))
            for size in range(depth + 1) for discoveries in itertools.combinations(events, size)]


def brute_force_threshold(weights, broken, unavailable, tau_star, hits):
    usable = sum(weights) - sum(weights[i] for i in unavailable)
    reachable = [sum(weights[i] for i in set(broken) | families)
                 for size, families in hits if size <= tau_star - 1]
    for k in range(1, usable + 1):
        if all(weight < k for weight in reachable):
            return k
    return None


def rule_or_none(kill_sets, weights, broken, unavailable, tau_star):
    try:
        return weighted_threshold(kill_sets, weights, broken, unavailable, tau_star)
    except NoSafeThreshold:
        return None


def depth_or_none(kill_sets, broken, unavailable, tau_star):
    try:
        return depth_threshold(kill_sets, broken, unavailable, tau_star)
    except NoSafeThreshold:
        return None


def check_rule(kill_sets, weights, depths, unavailable_sets, hits):
    cases = 0
    for broken in subsets(range(len(kill_sets))):
        for tau_star in depths:
            for unavailable in unavailable_sets:
                expected = brute_force_threshold(weights, broken, unavailable, tau_star, hits)
                assert rule_or_none(kill_sets, weights, broken, unavailable, tau_star) == expected, \
                    (kill_sets, weights, broken, unavailable, tau_star)
                cases += 1
    return cases


def check_unit_weights(kill_sets, depths):
    n = len(kill_sets)
    cases = 0
    for broken in subsets(range(n)):
        for unavailable in subsets(range(n)):
            for tau_star in depths:
                assert (rule_or_none(kill_sets, [1] * n, broken, unavailable, tau_star)
                        == depth_or_none(kill_sets, broken, unavailable, tau_star))
                cases += 1
    return cases


def check_decoder(weights, every_available_set):
    n = len(weights)
    families = list(range(n))
    cases = tight = 0
    for k in range(1, sum(weights) + 1):
        for available in (subsets(families) if every_available_set else [tuple(families)]):
            found = list(minimal_family_sets(weights, list(available), k))
            definition = [chosen for chosen in subsets(available) if chosen
                          and sum(weights[i] for i in chosen) >= k
                          and all(sum(weights[i] for i in chosen) - weights[i] < k for i in chosen)]
            assert found == definition
            assert bool(found) == (sum(weights[i] for i in available) >= k)
            assert not any(set(a) < set(b) for a in found for b in found)
            positive = sum(1 for i in available if weights[i] > 0)
            assert len(found) <= math.comb(positive, positive // 2)
            tight += len(found) == math.comb(positive, positive // 2) and positive > 0
            if all(weights[i] == 1 for i in available):
                assert found == list(itertools.combinations(available, k))
            cases += 1
    return cases, tight


def main():
    started = time.time()
    scythe_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "scythe")
    sys.path.insert(0, os.path.abspath(scythe_dir))
    import scythe

    digest = unit_weight_digest()
    assert digest == UNIT_WEIGHT_DIGEST, digest
    print(f"unit weights reproduce the v0.2 ciphertexts and keys byte for byte (digest {digest[:16]})")

    rule_cases = unit_cases = coverage_cases = configurations_seen = 0
    for families in (1, 2, 3):
        for kill_sets in configurations(families, 3):
            configurations_seen += 1
            hits = discovery_hits(kill_sets, 3)
            all_unavailable = list(subsets(range(families)))
            for weights in weight_vectors(families, 2 if families == 3 else 3):
                rule_cases += check_rule(kill_sets, weights, (1, 2, 3, 4), all_unavailable, hits)
            for weights in weight_vectors(families, 3):
                for d in range(4):
                    assert coverage(weights, kill_sets, d) == scythe.coverage(weights, kill_sets, d)
                    coverage_cases += 1
            unit_cases += check_unit_weights(kill_sets, (1, 2, 3))
    print(f"(a) weighted rule = brute force: {rule_cases} cases on {configurations_seen} kill-set "
          f"configurations (up to 3 families, 3 discoveries, empty kill sets included), weights up to 3")
    print(f"(b) unit weights = depth_threshold: {unit_cases} cases on the same configurations")

    paper = [set(kills) for _, kills in PORTFOLIO]
    disjoint = [{f"only-{i}"} for i in range(6)]
    for kill_sets in (paper, disjoint):
        unit_cases += check_unit_weights(kill_sets, (1, 2, 3))
    hits = discovery_hits(paper, 2)
    portfolio_cases = 0
    for weights in weight_vectors(6, 2):
        portfolio_cases += check_rule(paper, weights, (1, 2, 3), [()], hits)
        for d in range(4):
            assert coverage(weights, paper, d) == scythe.coverage(weights, paper, d)
            coverage_cases += 1
    every_unavailable = list(subsets(range(6)))
    for weights in ([1] * 6, EXAMPLE_WEIGHTS):
        portfolio_cases += check_rule(paper, weights, (1, 2, 3), every_unavailable, hits)
    print(f"    paper and disjoint portfolios: {unit_cases} unit-weight cases in total; paper portfolio "
          f"with every weight vector in {{0,1,2}}^6: {portfolio_cases} cases")
    print(f"(c) coverage = scythe.coverage ({os.path.relpath(os.path.abspath(scythe_dir))}): "
          f"{coverage_cases} cases")

    decoder_cases = tight = 0
    for families, largest, every in ((1, 3, True), (2, 3, True), (3, 3, True), (4, 3, True),
                                     (5, 3, False), (6, 2, False)):
        for weights in weight_vectors(families, largest):
            cases, equal = check_decoder(weights, every)
            decoder_cases += cases
            tight += equal
    print(f"(d) minimal family sets: {decoder_cases} cases; they exist exactly when the available "
          f"weight reaches k, form an antichain, never exceed C(a, a//2) (attained in {tight} cases), "
          f"and are the k-subsets for unit weights")

    rows = {}
    for label, weights in (("unit", [1] * 6), ("example", EXAMPLE_WEIGHTS)):
        for tau_star in (2, 3):
            k = weighted_threshold(paper, weights, (), (), tau_star)
            single = ["start" if rule_or_none(paper, weights, (), {i}, tau_star) else "refuse"
                      for i in range(6)]
            rows[label, tau_star] = (k, single)
            print(f"    portfolio, {label} weights {weights}, tau*={tau_star}: k={k}; one unavailable "
                  f"family: {' '.join(single)}")
    assert [coverage(EXAMPLE_WEIGHTS, paper, d) for d in range(4)] == [0, 2, 4, 6]
    assert [coverage([1] * 6, paper, d) for d in range(4)] == [0, 3, 5, 6]
    assert rows["unit", 3] == (6, ["refuse"] * 6)
    assert rows["example", 3] == (5, ["start"] * 5 + ["refuse"])
    assert rows["unit", 2] == (4, ["start"] * 6) and rows["example", 2] == (3, ["start"] * 6)
    print(f"time {time.time() - started:.1f} s")
    print("WEIGHTED RULE CHECKS PASSED")


if __name__ == "__main__":
    main()
