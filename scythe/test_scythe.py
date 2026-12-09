import math
import os
import random
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "rhei"))
os.environ["RHEI_IDEAL"] = "1"
import scythe
import rhei

NAMES = [component.name for component, _ in rhei.PORTFOLIO]
KILL_SETS = [set(kills) for _, kills in rhei.PORTFOLIO]
PRIME = 257
PATHS, SILENCED, RECORDED, EPOCHS = 12, 2, 9, 600
PUBLIC = {150: "module/cyclic-structure", 420: "quasi-cyclic-code"}
SIZES = {"ML-KEM-768": (1184, 1088), "FrodoKEM-976-SHAKE": (15632, 15792), "sntrup761": (1158, 1039),
         "HQC-3": (4514, 8978), "Classic-McEliece-460896": (524160, 156)}
SECRET = {1: "quasi-cyclic-code", 425: "generic-lattice"}


def expect_failure(action, error=ValueError):
    try:
        action()
    except error:
        return
    raise AssertionError("expected a failure")


def scenario_capacity(rng):
    design = scythe.epoch_design(PATHS, SILENCED, RECORDED, 2, KILL_SETS)
    length, privacy = int(design["capacity"]), design["leaks"]
    assert (length, privacy) == (2, 8)
    for _ in range(200):
        key = [rng.randrange(PRIME) for _ in range(length)]
        coins = [rng.randrange(PRIME) for _ in range(privacy)]
        shares = scythe.ramp_split(key, coins, PATHS, PRIME)
        delivered = rng.sample(range(PATHS), PATHS - SILENCED)
        assert scythe.ramp_recover({i + 1: shares[i] for i in delivered}, length, privacy, PRIME) == key
    short = {i + 1: shares[i] for i in range(PATHS - SILENCED - 1)}
    expect_failure(lambda: scythe.ramp_recover(short, length, privacy, PRIME))
    shares = scythe.ramp_split(key, coins[:-1] + [1], PATHS, PRIME)
    everything = {i + 1: share for i, share in enumerate(shares)}
    assert scythe.ramp_recover(everything, length, privacy, PRIME) == key
    expect_failure(lambda: scythe.ramp_recover(everything, length, privacy - 1, PRIME))
    expect_failure(lambda: scythe.ramp_recover({**everything, 1: (shares[0] + 1) % PRIME}, length, privacy, PRIME))
    expect_failure(lambda: scythe.ramp_split(key, coins, PATHS, 255))
    expect_failure(lambda: scythe.hit(KILL_SETS, "generic-lattice"), TypeError)
    expect_failure(lambda: scythe.hit(["generic-lattice"], ["generic-lattice"]), TypeError)
    expect_failure(lambda: scythe.hit([{()}], []))
    expect_failure(lambda: scythe.coverage([1] * 5, KILL_SETS, 1))
    expect_failure(lambda: scythe.cost_per_symbol([1] * 5 + [0], KILL_SETS, 1))
    loads = {NAMES[family]: load for family, load in design["loads"].items()}
    print(f"[1] epoch capacity: {PATHS} paths, {SILENCED} silenced, {RECORDED} recorded, depth 2")
    print(f"    loads {loads}")
    print(f"    worst-case leaks {privacy}, key {length} symbols; 200/200 recovered, {len(short)} shares refused")


def scenario_allocation():
    print("[2] allocation against an adversary that records every path (leaking paths)")
    print("    paths  depth  one per family  optimal  game value")
    for paths in (6, 12):
        for d in (1, 2):
            uniform = scythe.coverage([paths // 6] * 6, KILL_SETS, d)
            best = scythe.coverage(scythe.best_allocation(paths, KILL_SETS, d), KILL_SETS, d)
            value, _ = scythe.game_value(KILL_SETS, d)
            assert best == paths * value < uniform
            print(f"    {paths:<6} {d:<6} {uniform:<15} {best:<8} {value}")


def scenario_usage():
    loads = scythe.best_allocation(PATHS, KILL_SETS, 1)
    profile = scythe.durability(PATHS, SILENCED, RECORDED, loads, KILL_SETS)
    assert profile == [math.inf, 2, 1, 1, 1, 1, 0, 0, 0, 0]
    print(f"[3] discoveries survived by an epoch key that uses 1, 2, ..., {len(profile)} symbols")
    print(f"    {profile}")


def uniform_loads(alive):
    base, extra = divmod(PATHS, len(alive))
    return {family: base + int(position < extra) for position, family in enumerate(alive)}


def plan(announced, depth, uniform):
    if not uniform:
        design = scythe.epoch_design(PATHS, SILENCED, RECORDED, depth, KILL_SETS, announced)
        return design["loads"], design["leaks"], PATHS - SILENCED - design["leaks"]
    alive = scythe.surviving(KILL_SETS, announced)
    loads = uniform_loads(alive)
    privacy = scythe.worst_case_leaks([loads[family] for family in alive],
                                    [KILL_SETS[family] for family in alive], RECORDED, depth)
    return loads, privacy, PATHS - SILENCED - privacy


def timeline(depth, uniform, final):
    plans, produced, exposed, relations, covered = {}, 0, 0, 0, 0
    for x in range(1, EPOCHS + 1):
        announced = frozenset(name for epoch, name in PUBLIC.items() if epoch <= x)
        if announced not in plans:
            plans[announced] = plan(announced, depth, uniform)
        loads, privacy, length = plans[announced]
        actual = min(RECORDED, sum(load for family, load in loads.items() if KILL_SETS[family] & final))
        known = min(length, max(0, actual - privacy))
        assert length - known >= PATHS - SILENCED - RECORDED
        if len(final - announced) <= depth:
            assert known == 0
            covered += 1
        produced += length
        exposed += length if known else 0
        relations += known
    return produced, exposed, relations, covered


def scenario_timeline():
    final = set(PUBLIC.values()) | set(SECRET.values())
    everything = set().union(*KILL_SETS)
    policies = [("depth 3 (everlasting only)", 3, False), ("depth 2", 2, False), ("depth 1", 1, False),
                ("depth 1, spread evenly", 1, True), ("depth 0 (nothing breaks)", 0, False)]
    expected = [(600, 0, 0, 600, 0), (1200, 0, 0, 451, 1200), (3600, 2514, 838, 181, 3600),
                (2400, 1676, 838, 181, 2400), (6000, 6000, 3238, 0, 6000)]
    print(f"[4] {EPOCHS} epochs; public discoveries at {sorted(PUBLIC)}, secret ones at {sorted(SECRET)}")
    print("    policy                      produced  in exposed epochs  relations  covered  if all break")
    for (name, depth, uniform), wanted in zip(policies, expected):
        produced, exposed, relations, covered = timeline(depth, uniform, final)
        worst = timeline(depth, uniform, everything)[1]
        assert worst == (0 if depth >= 3 else produced)
        assert (produced, exposed, relations, covered, worst) == wanted, (name, produced, exposed, relations, covered, worst)
        print(f"    {name:<27} {produced:<9} {exposed:<18} {relations:<10} {covered:<8} {worst}")
    print("    when every family falls, only the policy within the everlasting capacity keeps its keys")


def scenario_chain(rng):
    paths, silenced, privacy, depth, epochs = 6, 1, 2, 2, 30
    length = int(scythe.capacity(paths, silenced, privacy, depth))
    bad = {5, 6, 12, 13, 14, 20, 21, 22, 23}
    good = [x not in bad for x in range(1, epochs + 1)]
    sender = receiver = [(0,) * length] * depth
    known, exposed = {}, []
    for x in range(1, epochs + 1):
        fresh = [tuple(rng.randrange(PRIME) for _ in range(length)) for _ in range(depth + 1)]
        secret = [symbol for block in fresh for symbol in block]
        shares = scythe.ramp_split(secret, [rng.randrange(PRIME) for _ in range(privacy)], paths, PRIME)
        delivered = rng.sample(range(paths), paths - silenced)
        recovered = scythe.ramp_recover({i + 1: shares[i] for i in delivered}, len(secret), privacy, PRIME)
        blocks = [tuple(recovered[t * length:(t + 1) * length]) for t in range(depth + 1)]
        sent_key, sender = scythe.chain_step(sender, fresh, PRIME)
        received_key, receiver = scythe.chain_step(receiver, blocks, PRIME)
        assert sent_key == received_key
        if not good[x - 1]:
            known[x] = fresh
        first = max(1, x - depth)
        if all(epoch in known for epoch in range(first, x + 1)):
            guess = tuple(sum(known[x - back][back][symbol] for back in range(x - first + 1)) % PRIME
                          for symbol in range(length))
            assert guess == sent_key
            exposed.append(x)
    protected = scythe.protected_epochs(good, depth)
    assert exposed == [x for x in range(1, epochs + 1) if x not in protected] == [14, 22, 23]
    expect_failure(lambda: scythe.chain_step(sender[:1], fresh, PRIME))
    expect_failure(lambda: scythe.chain_step(sender, fresh[:-1] + [fresh[-1] + (0,)], PRIME))
    print(f"[5] chain of depth {depth}: {epochs} epochs, {len(bad)} fully recorded; keys agree in {epochs}/{epochs}")
    print(f"    exposed epochs {exposed} as predicted; rate {length} symbol per epoch instead of {depth + 1}")


def scenario_streaming(rng):
    budget, uses = 40, 100
    rows = scythe.streaming_generator(budget, uses, PRIME)
    symbols = [rng.randrange(PRIME) for _ in range(uses)]
    times = (40, 41, 70, 100)
    counts = [len(scythe.streaming_keys(rows, symbols[:time], PRIME)) for time in times]
    assert counts == [0, 1, 30, 60]
    tapes = [list(range(budget)), list(range(uses - budget, uses))]
    tapes += [rng.sample(range(uses), budget) for _ in range(6)]
    for tape in tapes:
        unseen = [i for i in range(uses) if i not in tape]
        scythe.solve([[row[i] if i < len(row) else 0 for i in unseen] for row in rows], [0] * len(rows), PRIME)
    print(f"[6] total recording budget {budget} of {uses} symbols: keys ready at times {times}: {counts}")
    print(f"    {len(rows)} keys independent of each of {len(tapes)} tapes (first, last, random)")


def scenario_lifetime(rng):
    print("[7] design depth for a secrecy lifetime (expected number of discoveries mu)")
    print("    mu     eps=0.05  eps=0.01")
    table = {mean: (scythe.design_depth(mean, 0.05), scythe.design_depth(mean, 0.01)) for mean in (0.1, 0.5, 1.0, 2.0, 4.0)}
    assert table == {0.1: (1, 1), 0.5: (2, 3), 1.0: (3, 4), 2.0: (5, 6), 4.0: (8, 9)}
    for mean, (loose, strict) in table.items():
        print(f"    {mean:<6} {loose:<9} {strict}")
    assert scythe.design_depth(1.0, 0.05, held=1) == 4
    loads = scythe.best_allocation(PATHS, KILL_SETS, 1)
    names, trials, mean = scythe.events(KILL_SETS), 20000, 1.0
    print(f"    {trials} sampled futures with mu = {mean}: depth, bound, observed exposure")
    for d in (0, 1, 2):
        privacy = scythe.worst_case_leaks(loads, KILL_SETS, RECORDED, d)
        exposed = 0
        for _ in range(trials):
            arrivals, clock = 0, rng.expovariate(1.0)
            while clock <= mean:
                arrivals, clock = arrivals + 1, clock + rng.expovariate(1.0)
            found = rng.sample(names, min(arrivals, len(names)))
            leaks = min(RECORDED, sum(loads[family] for family in scythe.hit(KILL_SETS, found)))
            assert arrivals > d or leaks <= privacy
            exposed += leaks > privacy
        bound = scythe.poisson_tail(mean, d)
        assert exposed / trials <= bound + 4 * math.sqrt(bound * (1 - bound) / trials)
        print(f"    {d}      {bound:.4f}  {exposed / trials:.4f}")


def scenario_costs():
    real = [index for index, name in enumerate(NAMES) if name in SIZES]
    costs = [sum(SIZES[NAMES[index]]) for index in real]
    kills = [KILL_SETS[index] for index in real]
    price, loads = scythe.cost_per_symbol(costs, kills, 1)
    chosen = {NAMES[real[position]]: int(load) for position, load in enumerate(loads) if load}
    assert price == 15689 and chosen == {"sntrup761": 1, "HQC-3": 1}
    assert scythe.cost_per_symbol(costs, kills, 2)[0] == math.inf
    even = Fraction(sum(costs), len(real) - scythe.coverage([1] * len(real), kills, 1))
    assert even == Fraction(573701, 2)
    print("[8] bytes of public key and ciphertext per key symbol and epoch, five real families, depth 1")
    print(f"    cheapest allocation {chosen}: {price}; one path per family: {float(even):.1f}")
    print("    depth 2 needs a third group of families: no real component offers one today")


def scenario_structures():
    hybrids = [{("generic-lattice", "generic-code")}, {("generic-lattice", "isogeny-structure")},
               {("generic-code", "isogeny-structure")}]
    values = [scythe.game_value(hybrids, d)[0] for d in range(4)]
    assert values == [0, 0, Fraction(1, 3), 1]
    example = [frozenset([0]), frozenset([1, 2]), frozenset([1, 3]), frozenset([2, 3])]
    ratio, weights = scythe.universal_weight(example)
    assert ratio == Fraction(19, 20)
    assert scythe.best_allocation(20, example, 1) == (8, 4, 4, 4) and scythe.best_allocation(20, example, 2) == (5, 5, 5, 5)
    print(f"[9] three hybrid pairs: fraction read by 0..3 discoveries {[str(v) for v in values]}")
    print(f"    no allocation fits every depth: best for depth 1 is (8, 4, 4, 4), for depth 2 (5, 5, 5, 5); "
          f"best compromise is within a factor {1 / ratio} of both")


if __name__ == "__main__":
    rng = random.Random(2026)
    scenario_capacity(rng)
    scenario_allocation()
    scenario_usage()
    scenario_timeline()
    scenario_chain(rng)
    scenario_streaming(rng)
    scenario_lifetime(rng)
    scenario_costs()
    scenario_structures()
    print("ALL TESTS PASSED")
