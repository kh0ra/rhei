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


class FailingComponent(IdealComponent):
    def fails(self, c):
        return c[0] < FAILURE_RATE

    def decaps(self, sk, c):
        K = super().decaps(sk, c)
        return shake(b"failure", sk, c) if self.fails(c) else K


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
    keys = [comp.keygen() for comp in comps]
    pks, sks = [pair[0] for pair in keys], [pair[1] for pair in keys]
    contexts = {(x, threshold) for x in EPOCHS for threshold in range(1, n + 1)}
    counts = {"cases": 0, "accepted": 0, "differ": 0, "bad_valid": 0}
    for _ in range(TRIALS):
        x = rng.choice(EPOCHS)
        messages = [rng.randbytes(32), rng.randbytes(32)]
        base, donor = (rhei_cca_encrypt(comps, pks, x, k, m) for m in messages)
        for candidate in (base, mutate(base, donor, rng)):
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
                    assert bad
                    counts["differ"] += 1
    return counts


def check_never_failing(rng):
    total = {"cases": 0, "accepted": 0}
    for n, k in ((3, 1), (3, 2), (3, 3), (4, 2), (4, 3), (5, 3), (5, 4)):
        comps = [IdealComponent(f"ideal-{i}") for i in range(n)]
        counts = compare(comps, k, rng)
        assert counts["differ"] == 0 and 0 < counts["accepted"] < counts["cases"]
        for name in total:
            total[name] += counts[name]
    print(f"components that never fail: the specified decoder (every set of skipped components) and the "
          f"fixed decoder agree in {total['cases']}/{total['cases']} cases "
          f"({total['accepted']} accepted)")


def check_failing(rng):
    total = {"cases": 0, "differ": 0, "bad_valid": 0}
    for n, k in ((4, 2), (5, 3)):
        comps = [FailingComponent("failing-0")] + [IdealComponent(f"ideal-{i}") for i in range(1, n)]
        counts = compare(comps, k, rng, failing=0)
        assert counts["differ"] > 0 and counts["bad_valid"] > 0
        for name in total:
            total[name] += counts[name]
    print(f"one component failing on {FAILURE_RATE}/256 of its random tapes: the decoders differ in "
          f"{total['differ']} of {total['cases']} cases, every one of them on the encryption of a "
          f"failing plaintext ({total['bad_valid']} such ciphertexts)")


def log2_sum(logs):
    top = max(logs)
    return top + math.log2(sum(2.0 ** (value - top) for value in logs))


def terms(log_q, log_qd, log_big_q, log_contexts, kappas, gamma, log_delta):
    log_epsilon = log2_sum([1 + log_big_q - kappa / 2 for kappa in kappas] + [-256.0])
    mask = log_contexts + 2 + log_q + log_epsilon / 2
    failure = log_contexts + math.log2(48) + 2 * log_q + log_delta / 2
    spread = log_contexts + math.log2(48) + log_q + (log_q + log_qd) / 2 - gamma / 4
    return mask, failure, spread


def largest_log_q(term_index, kappas):
    low, high = 0.0, 256.0
    for _ in range(60):
        middle = (low + high) / 2
        value = terms(middle, middle, middle, 0.0, kappas, 256, -math.inf)[term_index]
        low, high = (middle, high) if value < 0 else (low, middle)
    return low


def check_bound():
    wide, narrow = [256] * 4, [192, 256, 256, 256]
    at_30 = terms(30, 20, 30, 0.0, narrow, 256, -math.inf)
    at_30_wide = terms(30, 20, 30, 0.0, wide, 256, -math.inf)
    limit_mask_narrow = largest_log_q(0, narrow)
    limit_mask_wide = largest_log_q(0, wide)
    limit_spread = largest_log_q(2, wide)
    delta_needed = -2 * (math.log2(48) + 2 * 30)
    assert round(at_30[0], 1) == -0.5 and round(at_30_wide[0], 1) == -15.5
    assert round(at_30[2], 1) == -3.4
    assert round(limit_mask_narrow, 1) == 30.3 and round(limit_mask_wide, 1) == 40.3
    assert round(limit_spread, 1) == 29.2
    assert round(delta_needed, 1) == -131.2
    factor = terms(30, 20, 30, 20.0, narrow, 256, -math.inf)[0] - at_30[0]
    assert factor == 20.0
    print(f"size of the bound, one context, q = Q = 2^30, q_D = 2^20: mask term 2^{at_30[0]:.1f} with a "
          f"192-bit shared secret and 2^{at_30_wide[0]:.1f} with 256 bits; spreadness term "
          f"2^{at_30[2]:.1f}; failure term below 1 only if delta < 2^{delta_needed:.1f}")
    print(f"all query counts equal to q: terms stay below 1 up to q = 2^{limit_spread:.1f} (spreadness), "
          f"2^{limit_mask_narrow:.1f} (mask, 192 bits), 2^{limit_mask_wide:.1f} (mask, 256 bits)")


def main():
    rng = random.Random(2026)
    check_never_failing(rng)
    check_failing(rng)
    check_bound()
    print("QROM DECODER CHECKS PASSED")


if __name__ == "__main__":
    main()
