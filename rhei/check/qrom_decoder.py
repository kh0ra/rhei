import copy
import dataclasses
import itertools
import math
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
os.environ.setdefault("RHEI_IDEAL", "1")

import rhei
from cca_simulator import mutate
from rhei import IdealComponent, rhei_cca_decaps, rhei_cca_encrypt, shake, shamir_recover, xor

EPOCHS = (1, 2)
TRIALS = 150
FAILURE_RATE = 64
NEVER_FAILING_COUNTS = (24241, 18759)
FAILING_COUNTS = (46438, 4427, 700)
BOUND_NUMBERS = (30.0, 53.2, -3.9, 11.1, -131.4, -131.2, 20.2, 27.7, 91.3)
TIGHT_NUMBERS = (30.0, 53.6, -1.7, 13.3, -96.0, -94.0, 68.3, -329.8, 64.5, 68.4, -29.0, -28.5)


class WrongKeyComponent(IdealComponent):
    def fails(self, c):
        return c[0] < FAILURE_RATE

    def decaps(self, sk, c):
        K = super().decaps(sk, c)
        return shake(b"failure", sk, c) if self.fails(c) else K


class RaisingComponent(IdealComponent):
    def fails(self, c):
        return c[0] < FAILURE_RATE

    def decaps(self, sk, c):
        if self.fails(c):
            raise ValueError("decapsulation error")
        return super().decaps(sk, c)


def fixed_decaps(comps, pks, sks, ct, contexts):
    n = len(comps)
    if not rhei._is_cca_ciphertext(ct, [1] * n) or (ct.x, ct.k) not in contexts:
        return None
    ct = rhei.RheiCcaCiphertext(ct.x, ct.k, [tuple(part) for part in ct.parts], ct.check)
    context = rhei._cca_context(comps, pks, ct.x, ct.k)
    shares = {}
    for i in range(ct.k):
        c_i, body = ct.parts[i]
        try:
            K_i = comps[i].decaps(sks[i], c_i)
        except (ValueError, RuntimeError):
            return None
        shares[i + 1] = xor(body, shake(b"rhei-cca-share", context, i, c_i, K_i))
    m = shamir_recover(shares)
    if rhei_cca_encrypt(comps, pks, ct.x, ct.k, m) != ct:
        return None
    return rhei._cca_key(context, m, ct)


def search_with_secret_keys(comps, pks, sks, ct, contexts):
    n = len(comps)
    if not rhei._is_cca_ciphertext(ct, [1] * n) or (ct.x, ct.k) not in contexts:
        return None
    ct = rhei.RheiCcaCiphertext(ct.x, ct.k, [tuple(part) for part in ct.parts], ct.check)
    context = rhei._cca_context(comps, pks, ct.x, ct.k)
    shares = {}
    for i in range(n):
        c_i, body = ct.parts[i]
        try:
            K_i = comps[i].decaps(sks[i], c_i)
        except (ValueError, RuntimeError):
            continue
        shares[i + 1] = xor(body, shake(b"rhei-cca-share", context, i, c_i, K_i))
    for subset in itertools.combinations(sorted(shares), ct.k):
        m = shamir_recover({j: shares[j] for j in subset})
        if rhei_cca_encrypt(comps, pks, ct.x, ct.k, m) == ct:
            return m
    return None


def specified_decaps(comps, pks, sks, ct, unavailable, contexts):
    if not rhei._is_cca_ciphertext(ct, [1] * len(comps)) or (ct.x, ct.k) not in contexts:
        return None
    try:
        return rhei_cca_decaps(comps, pks, sks, ct, unavailable=unavailable)
    except ValueError:
        return None


def subsets(n):
    return [frozenset(u) for size in range(n + 1) for u in itertools.combinations(range(n), size)]


def source_of(comps, pks, candidate, messages):
    if not rhei._is_cca_ciphertext(candidate, [1] * len(comps)):
        return None
    normal = rhei.RheiCcaCiphertext(candidate.x, candidate.k, [tuple(p) for p in candidate.parts],
                                    candidate.check)
    for m in messages:
        if rhei_cca_encrypt(comps, pks, normal.x, normal.k, m) == normal:
            return m
    return None


def compare(comps, k, rng, failing=None):
    n = len(comps)
    pks = sks = [rng.randbytes(16) for _ in comps]
    contexts = {(x, threshold) for x in EPOCHS for threshold in range(1, n + 1)}
    counts = {"cases": 0, "accepted": 0, "differ": 0, "bad_valid": 0, "only_fixed": 0,
              "only_specified": 0}
    for _ in range(TRIALS):
        x = rng.choice(EPOCHS)
        messages = [rng.randbytes(32), rng.randbytes(32)]
        base, donor = (rhei_cca_encrypt(comps, pks, x, k, m) for m in messages)
        elsewhere = rhei_cca_encrypt(comps, pks, rng.choice(EPOCHS), rng.randint(1, n), messages[0])
        assert specified_decaps(comps, pks, sks, base, {n, n + 5}, contexts) == \
            specified_decaps(comps, pks, sks, base, set(), contexts)
        for candidate in (base, elsewhere, mutate(base, donor, rng)):
            source = source_of(comps, pks, candidate, messages)
            bad = (source is not None and failing is not None
                   and comps[failing].fails(candidate.parts[failing][0]))
            counts["bad_valid"] += bad
            reference = fixed_decaps(comps, pks, sks, candidate, contexts)
            if source is not None and not bad:
                assert reference is not None
            if source is None:
                assert reference is None
            in_range = isinstance(candidate.k, int) and 1 <= candidate.k <= n
            for unavailable in subsets(n):
                outcome = specified_decaps(comps, pks, sks, candidate, unavailable, contexts)
                if not in_range or n - len(unavailable) < candidate.k:
                    assert outcome is None
                    continue
                counts["cases"] += 1
                counts["accepted"] += outcome is not None
                if outcome != reference:
                    assert bad and (outcome is None or reference is None)
                    assert search_with_secret_keys(comps, pks, sks, candidate, contexts) == source
                    counts["differ"] += 1
                    counts["only_fixed"] += outcome is None
                    counts["only_specified"] += reference is None
    return counts


def check_never_failing(rng):
    total = {"cases": 0, "accepted": 0}
    for n, k in ((3, 1), (3, 2), (3, 3), (4, 2), (4, 3), (5, 3), (5, 4)):
        comps = [IdealComponent(f"ideal-{i}") for i in range(n)]
        counts = compare(comps, k, rng)
        assert counts["differ"] == 0 and 0 < counts["accepted"] < counts["cases"]
        for name in total:
            total[name] += counts[name]
    assert (total["cases"], total["accepted"]) == NEVER_FAILING_COUNTS
    print(f"components that never fail: the specified decoder (every set of skipped components) and the "
          f"fixed decoder agree in {total['cases']}/{total['cases']} cases "
          f"({total['accepted']} accepted)")


def check_failing(rng):
    total = {"cases": 0, "differ": 0, "bad_valid": 0, "only_fixed": 0, "only_specified": 0}
    for faulty in (WrongKeyComponent, RaisingComponent):
        for n, k in ((4, 2), (5, 3)):
            for position in (0, n - 1):
                comps = [IdealComponent(f"ideal-{i}") for i in range(n)]
                comps[position] = faulty(f"faulty-{position}")
                counts = compare(comps, k, rng, failing=position)
                assert counts["differ"] > 0 and counts["bad_valid"] > 0
                for name in total:
                    total[name] += counts[name]
    assert total["only_fixed"] > 0 and total["only_specified"] > 0
    assert (total["cases"], total["differ"], total["bad_valid"]) == FAILING_COUNTS
    print(f"one component failing on {FAILURE_RATE}/256 of its random tapes (a wrong key or an error, "
          f"inside or outside the fixed set): the decoders differ in {total['differ']} of "
          f"{total['cases']} cases, every one of them on the encryption of a failing plaintext "
          f"({total['bad_valid']} such ciphertexts); the fixed decoder alone accepts in "
          f"{total['only_fixed']} of them, the specified decoder alone in {total['only_specified']}; in every one "
          f"a search over the k-subsets with the secret keys returns the failing plaintext")


def rank_gf256(rows):
    rows = [list(row) for row in rows]
    rank = 0
    for column in range(len(rows[0])):
        pivot = next((r for r in range(rank, len(rows)) if rows[r][column]), None)
        if pivot is None:
            continue
        rows[rank], rows[pivot] = rows[pivot], rows[rank]
        inverse = rhei._ginv(rows[rank][column])
        rows[rank] = [rhei._gmul(value, inverse) for value in rows[rank]]
        for r in range(len(rows)):
            if r != rank and rows[r][column]:
                factor = rows[r][column]
                rows[r] = [a ^ rhei._gmul(factor, b) for a, b in zip(rows[r], rows[rank])]
        rank += 1
    return rank


def check_spread():
    exhaustive = 0
    for k, n in ((2, 1), (2, 3), (3, 2), (3, 4)):
        images = {tuple(rhei.shamir_split(b"\x5a", k, n, [bytes([value]) for value in coefficients]))
                  for coefficients in itertools.product(range(256), repeat=k - 1)}
        assert len(images) == 256 ** (k - 1)
        exhaustive += len(images)
    largest = 64
    for k in range(2, largest + 1):
        rows = []
        for j in range(1, k):
            row, power = [], 1
            for _ in range(1, k):
                power = rhei._gmul(power, j)
                row.append(power)
            rows.append(row)
        assert rank_gf256(rows) == k - 1
    print(f"spreadness: the coefficients are determined by the first k - 1 shares; exhaustive for one-byte "
          f"secrets with k = 2 and 3 ({exhaustive} coefficient tuples, all with distinct share vectors) and "
          f"by the rank of the matrix of powers for every k up to {largest}")


def log2_sum(logs):
    top = max(logs)
    return top + math.log2(sum(2.0 ** (value - top) for value in logs))


def terms(n, log_qg, log_qh, log_qd, log_contexts, kappas, gamma, log_delta):
    log_q = log2_sum([log_qg, math.log2(3) + log_qh, 1 + log_qd])
    log_evaluations = log2_sum([log_qg, 1 + log_qh]) + log_qd
    log_big_q = log2_sum([math.log2(2 * n + 1) + log_qh, math.log2(2 * n) + log_evaluations])
    log_epsilon = log2_sum([1 + log_big_q - kappa / 2 for kappa in kappas] + [-256.0])
    mask = log_contexts + 2 + log_q + log_epsilon / 2
    failure = log_contexts + math.log2(48) + 2 * log_q + log_delta / 2
    spread = log_contexts + math.log2(48) + log_q + (log_q + log_qd) / 2 - gamma / 4
    return {"q": log_q, "Q": log_big_q, "mask": mask, "failure": failure, "spread": spread}


def tight_terms(n, log_qg, log_qh, log_qd, log_contexts, kappas, k_min):
    log_q1 = log2_sum([log_qg, math.log2(3) + log_qh, log_qd])
    log_big_q = log2_sum([math.log2(2 * n + 1) + log_qh, math.log2(2 * n) + log_q1 + log_qd])
    log_epsilon = log2_sum([1 + log_big_q - kappa / 2 for kappa in kappas] + [-256.0])
    front = 1 + log_contexts
    candidates = math.comb(n, n // 2)
    return {
        "q1": log_q1,
        "Q": log_big_q,
        "mask": front + 3 + log_q1 + log_epsilon / 2,
        "mask_pseudorandom": front + 3 + log_q1 - 128.0,
        "failure_coefficient": front + math.log2(152) + 2 * math.log2(2.0 ** log_q1 + 1),
        "spread": front + math.log2(12) + log_qd + log2_sum([log_qg, 1 + log_qh, 2 + log_qd]) - 128.0 * k_min,
        "search_coefficient": math.log2(304) + 2 * math.log2(2.0 ** log_qg + candidates * 2.0 ** log_qd + 2),
    }


def largest_equal_count(name, n, kappas, gamma):
    low, high = 0.0, 256.0
    for _ in range(60):
        middle = (low + high) / 2
        value = terms(n, middle, middle, middle, 0.0, kappas, gamma, -math.inf)[name]
        low, high = (middle, high) if value < 0 else (low, middle)
    return low


def check_bound():
    n, k_min, wide, narrow = 6, 3, [256] * 4, [192, 256, 256, 256]
    gamma = 256 * k_min
    example = terms(n, 28, 28, 20, 0.0, narrow, gamma, -math.inf)
    example_wide = terms(n, 28, 28, 20, 0.0, wide, gamma, -math.inf)
    delta_needed = -2 * (math.log2(48) + 2 * example["q"])
    limits = (largest_equal_count("mask", n, narrow, gamma), largest_equal_count("mask", n, wide, gamma),
              largest_equal_count("spread", n, wide, gamma))
    observed = tuple(round(value, 1) for value in (
        example["q"], example["Q"], example_wide["mask"], example["mask"], example["spread"],
        delta_needed) + limits)
    assert observed == BOUND_NUMBERS, observed
    assert terms(n, 28, 28, 20, 20.0, narrow, gamma, -math.inf)["mask"] - example["mask"] == 20.0
    print(f"size of the bound of the first theorem, n = 6, one context with k = 3, q_G = q_H = 2^28, "
          f"q_D = 2^20 (q = 2^{observed[0]}), N = (q_G + 2 q_H) q_D, Q = 2^{observed[1]}: first term "
          f"2^{observed[2]} with 256-bit shared secrets and 2^{observed[3]} with one of 192 bits; last term "
          f"2^{observed[4]}; middle term below 1 only if delta < 2^{observed[5]}")
    print(f"all three query counts equal to t: first term below 1 up to t = 2^{observed[6]} (192 bits) "
          f"or 2^{observed[7]} (256 bits), last term up to t = 2^{observed[8]}")
    tight, tight_wide = (tight_terms(n, 28, 28, 20, 0.0, kappas, k_min) for kappas in (narrow, wide))
    plain_pseudorandom = 2 + example["q"] - 128.0
    total_coefficient = log2_sum([tight["failure_coefficient"], tight["search_coefficient"]])
    observed_tight = tuple(round(value, 1) for value in (
        tight["q1"], tight["Q"], tight_wide["mask"], tight["mask"], plain_pseudorandom,
        tight["mask_pseudorandom"], tight["failure_coefficient"], tight["spread"],
        tight["search_coefficient"], total_coefficient,
        1 + 3 + tight["q1"] + (math.log2(len(wide)) - 128.0) / 2,
        1 + 3 + tight["q1"] + (math.log2(2 * len(wide)) - 128.0) / 2))
    assert observed_tight == TIGHT_NUMBERS, observed_tight
    print(f"second theorem, same example (q_1 = 2^{observed_tight[0]}, N' = q_1 q_D, Q = 2^{observed_tight[1]}): "
          f"first term 2^{observed_tight[2]} with 256-bit shared secrets and 2^{observed_tight[3]} with one of "
          f"192 bits; with pseudorandom masks and all advantages zero the first term is 2^{observed_tight[4]} "
          f"in the first theorem and 2^{observed_tight[5]} in the second; second term 2^{observed_tight[6]} "
          f"delta; third term 2^{observed_tight[7]}")
    print(f"decoder as specified: additional term 2^{observed_tight[8]} delta; both terms in delta together "
          f"2^{observed_tight[9]} delta; with an advantage of 2^-128 against each of the {len(wide)} unbroken "
          f"components the first term of the second theorem is 2^{observed_tight[10]}, and "
          f"2^{observed_tight[11]} if each mask has that advantage as well")


def main():
    rng = random.Random(2026)
    check_never_failing(rng)
    check_failing(rng)
    check_spread()
    check_bound()
    print("QROM DECODER CHECKS PASSED")


if __name__ == "__main__":
    main()
