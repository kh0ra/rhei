import itertools

LARGEST_BOARD = 7
HONEST_CHOICES = ("X", "Y", "")
BYZANTINE_CHOICES = ("X", "Y", "XY", "")


def counts(honest, byzantine):
    x = sum(choice == "X" for choice in honest) + sum("X" in choice for choice in byzantine)
    y = sum(choice == "Y" for choice in honest) + sum("Y" in choice for choice in byzantine)
    return x, y


def two_valid_possible(N, f, t, honest_choices):
    return any(min(counts(honest, byzantine)) >= t
               for honest in itertools.product(honest_choices, repeat=N - f)
               for byzantine in itertools.product(BYZANTINE_CHOICES, repeat=f))


def always_valid(N, f, t):
    return all(counts(["X"] * (N - f), byzantine)[0] >= t
               for byzantine in itertools.product(BYZANTINE_CHOICES, repeat=f))


def main():
    cases = 0
    for N in range(1, LARGEST_BOARD + 1):
        for f in range(N + 1):
            for t in range(1, N + 2):
                safe_alone = not two_valid_possible(N, f, t, HONEST_CHOICES)
                safe_with_log = not two_valid_possible(N, f, t, ("X", ""))
                live = always_valid(N, f, t)
                assert safe_alone == (2 * t > N + f), (N, f, t)
                assert safe_with_log == (t > f), (N, f, t)
                assert live == (t <= N - f), (N, f, t)
                if safe_alone and t <= N:
                    assert 2 * (t - f) > N - f
                cases += 1
            both = [t for t in range(1, N + 2) if 2 * t > N + f and t <= N - f]
            assert bool(both) == (N >= 3 * f + 1)
            assert both == list(range((N + f) // 2 + 1, N - f + 1))
            with_log = [t for t in range(1, N + 2) if t > f and t <= N - f]
            assert bool(with_log) == (N >= 2 * f + 1)
    print(f"{cases} (N, f, t) cases with N <= {LARGEST_BOARD}: every signing behaviour of the honest "
          f"authorities (one bulletin each) and of the Byzantine ones enumerated")
    print("  two valid bulletins of one epoch are impossible exactly when 2t > N + f")
    print("  if the honest authorities sign the same bulletin, exactly when t > f")
    print("  a valid bulletin exists whatever the Byzantine authorities do exactly when t <= N - f")
    print("  both bounds together admit some t exactly when N >= 3f + 1, namely "
          "floor((N + f)/2) + 1 <= t <= N - f; with the common log, N >= 2f + 1 suffices")
    for N in range(1, LARGEST_BOARD + 1):
        f = (N - 1) // 3
        both = [t for t in range(1, N + 1) if 2 * t > N + f and t <= N - f]
        print(f"  N={N}: tolerates f={f} without relying on the log, with t in {both}")
    tolerance = {}
    for N, t in ((3, 2), (4, 3)):
        alone = max((f for f in range(N + 1) if not two_valid_possible(N, f, t, HONEST_CHOICES)), default=-1)
        with_log = max((f for f in range(N + 1) if not two_valid_possible(N, f, t, ("X", ""))), default=-1)
        live = max((f for f in range(N + 1) if always_valid(N, f, t)), default=-1)
        tolerance[N, t] = (alone, with_log, live)
        print(f"  {t}-of-{N} board: unique bulletins against f <= {alone} on its own, f <= {with_log} "
              f"with the common log; a valid bulletin against f <= {live}")
    assert tolerance == {(3, 2): (0, 1, 1), (4, 3): (1, 2, 1)}
    print("BOARD RULE CHECKS PASSED")


if __name__ == "__main__":
    main()
