import copy
import dataclasses
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
os.environ.setdefault("RHEI_IDEAL", "1")

import rhei
from rhei import IdealComponent, rhei_cca_decaps, rhei_cca_encrypt

EPOCH = 1
QUERIED_MESSAGES = 6
TRIALS = 400


def flip_random_bit(data, rng):
    if not data:
        return b"\x00"
    position = rng.randrange(len(data) * 8)
    changed = bytearray(data)
    changed[position // 8] ^= 1 << (position % 8)
    return bytes(changed)


def mutate(base, donor, rng):
    candidate = copy.deepcopy(base)
    for _ in range(rng.randint(0, 3)):
        index = rng.randrange(len(candidate.parts))
        c_i, body = candidate.parts[index]
        move = rng.choice(("ciphertext", "body", "splice", "check", "threshold", "epoch"))
        if move == "ciphertext":
            candidate.parts[index] = (flip_random_bit(c_i, rng), body)
        elif move == "body":
            candidate.parts[index] = (c_i, flip_random_bit(body, rng))
        elif move == "splice":
            candidate.parts[index] = donor.parts[index]
        elif move == "check":
            candidate = dataclasses.replace(candidate, check=donor.check)
        elif move == "threshold":
            candidate = dataclasses.replace(candidate, k=candidate.k + rng.choice((-1, 1)))
        else:
            candidate = dataclasses.replace(candidate, x=candidate.x + 1)
    return candidate


def check(weights, k, rng):
    n, total = len(weights), sum(weights)
    comps = [IdealComponent(f"ideal-{i}") for i in range(n)]
    keys = [comp.keygen() for comp in comps]
    pks, sks = [pair[0] for pair in keys], [pair[1] for pair in keys]
    queried = [rng.randbytes(32) for _ in range(QUERIED_MESSAGES)]
    honest = {m: rhei_cca_encrypt(comps, pks, EPOCH, k, m, weights) for m in queried}
    assert len({(tuple(ct.parts), ct.check) for ct in honest.values()}) == len(honest)

    def simulated(candidate, unavailable):
        if (len(candidate.parts) != n or not 1 <= candidate.k <= total
                or total - sum(weights[i] for i in unavailable) < candidate.k):
            return None
        for m in queried:
            if rhei_cca_encrypt(comps, pks, candidate.x, candidate.k, m, weights) == candidate:
                context = rhei._cca_context(comps, pks, candidate.x, candidate.k, weights)
                return rhei._cca_key(context, m, candidate)
        return None

    def real(candidate, unavailable):
        try:
            return rhei_cca_decaps(comps, pks, sks, candidate, unavailable=unavailable, weights=weights)
        except ValueError:
            return None

    accepted = 0
    for _ in range(TRIALS):
        candidate = mutate(honest[rng.choice(queried)], honest[rng.choice(queried)], rng)
        unavailable = frozenset(rng.sample(range(n), rng.randint(0, n - 1)))
        outcome = real(candidate, unavailable)
        assert outcome == simulated(candidate, unavailable)
        accepted += outcome is not None
    return accepted


def main():
    rng = random.Random(2026)
    for n, k in ((3, 2), (4, 2), (4, 3), (5, 3), (5, 4), (6, 4)):
        accepted = check([1] * n, k, rng)
        assert 0 < accepted < TRIALS
        print(f"n={n} k={k}: simulator without secret keys agrees with decapsulation in "
              f"{TRIALS}/{TRIALS} trials ({accepted} accepted, {TRIALS - accepted} rejected)")
    for weights, k in (((1, 1, 0, 1, 1, 2), 3), ((1, 1, 0, 1, 1, 2), 5), ((2, 1), 2), ((3, 1, 1), 3),
                       ((1, 2, 2), 4)):
        accepted = check(list(weights), k, rng)
        assert 0 < accepted < TRIALS
        print(f"weights {weights} k={k}: simulator without secret keys agrees with decapsulation in "
              f"{TRIALS}/{TRIALS} trials ({accepted} accepted, {TRIALS - accepted} rejected)")
    print("CCA SIMULATOR CHECKS PASSED")


if __name__ == "__main__":
    main()
