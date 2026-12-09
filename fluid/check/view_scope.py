import hashlib
import random
from collections import Counter, defaultdict


def chain_views(key_bits, pad_bits, leaking_channel):
    key_mask, pad_mask = (1 << key_bits) - 1, (1 << pad_bits) - 1
    width = 2 * (key_bits + pad_bits)
    confirm = {(key, state_key, state_pad):
               hashlib.sha3_256(b"confirm" + bytes([key, state_key, state_pad])).digest()[0] & pad_mask
               for key in range(key_mask + 1) for state_key in range(key_mask + 1)
               for state_pad in range(pad_mask + 1)}

    def blocks(material):
        key0 = material & key_mask
        pad0 = (material >> key_bits) & pad_mask
        key1 = (material >> (key_bits + pad_bits)) & key_mask
        pad1 = material >> (2 * key_bits + pad_bits)
        return key0, pad0, key1, pad1

    secret_part_only, whole_key = defaultdict(Counter), defaultdict(Counter)
    outcomes = 0
    for leaked in range(1 << width) if leaking_channel else (None,):
        for hidden in range(1 << width):
            key0, pad0, state_key, state_pad = blocks(hidden ^ (leaked or 0))
            c1 = pad0 ^ confirm[(key0, state_key, state_pad)]
            for second in range(1 << width):
                fresh_key, fresh_pad, next_key, next_pad = blocks(second)
                target = fresh_key ^ state_key
                c2 = fresh_pad ^ state_pad ^ confirm[(target, next_key, next_pad)]
                view = (leaked, c1, c2, second, key0)
                secret_part_only[view][target] += 1
                whole_key[view + (pad0,)][target] += 1
                outcomes += 1
    every_view = (1 << width if leaking_channel else 1) * (1 << (2 * pad_bits + width + key_bits))
    assert outcomes == every_view << key_bits and len(secret_part_only) == every_view
    return outcomes, secret_part_only, whole_key, key_mask + 1


def double_confirmation(key_bits, pad_bits):
    key_mask, pad_mask = (1 << key_bits) - 1, (1 << pad_bits) - 1
    width = 2 * (key_bits + pad_bits)
    confirm = {(key, state_key, state_pad):
               hashlib.sha3_256(b"confirm" + bytes([key, state_key, state_pad])).digest()[0] & pad_mask
               for key in range(key_mask + 1) for state_key in range(key_mask + 1)
               for state_pad in range(pad_mask + 1)}

    def blocks(material):
        return (material & key_mask, (material >> key_bits) & pad_mask,
                (material >> (key_bits + pad_bits)) & key_mask, material >> (2 * key_bits + pad_bits))

    agreed, doubled = defaultdict(Counter), defaultdict(Counter)
    for hidden in range(1 << width):
        key0, pad0, state_key, state_pad = blocks(hidden)
        c1 = pad0 ^ confirm[(key0, state_key, state_pad)]
        for first in range(1 << width):
            fresh_key, fresh_pad, next_key, next_pad = blocks(first)
            target = fresh_key ^ state_key
            c_first = fresh_pad ^ state_pad ^ confirm[(target, next_key, next_pad)]
            for second in range(1 << width):
                other_key, other_pad, other_next_key, other_next_pad = blocks(second)
                c_second = other_pad ^ state_pad ^ confirm[(other_key ^ state_key, other_next_key, other_next_pad)]
                view = (c1, key0, first, c_first, second, c_second)
                (agreed if first == second else doubled)[view][target] += 1
    return agreed, doubled, key_mask + 1


def toy(key_bits, pad_bits, depth):
    block = key_bits + 2 * pad_bits
    key_mask, pad_mask = (1 << key_bits) - 1, (1 << pad_bits) - 1

    def cut(value):
        return value & key_mask, (value >> key_bits) & pad_mask, (value >> (key_bits + pad_bits)) & pad_mask

    table = [[[hashlib.sha3_256(b"confirm" + bytes([party, key]) + state.to_bytes(2, "big")).digest()[0] & pad_mask
               for state in range(1 << depth * block)] for key in range(key_mask + 1)] for party in (0, 1)]
    return block, cut, table, key_mask + 1


def two_pads(key_bits, pad_bits, samples, rng):
    block, cut, table, values = toy(key_bits, pad_bits, 1)
    views = skewed = drawn = 0
    while drawn < samples:
        first, second = rng.randrange(1 << 2 * block), rng.randrange(1 << 2 * block)
        if first == second:
            continue
        drawn += 1
        (key_a, pad_a, _), next_a = cut(first), first >> block
        (key_b, _, pad_b), next_b = cut(second), second >> block
        posterior = defaultdict(Counter)
        for hidden in range(1 << 2 * block):
            (key0, a0, b0), state = cut(hidden), hidden >> block
            key1, a1, b1 = cut(state)
            target = key_a ^ key1
            view = (key0, a0 ^ table[0][key0][state], b0 ^ table[1][key0][state],
                    pad_a ^ a1 ^ table[0][target][next_a], pad_b ^ b1 ^ table[1][key_b ^ key1][next_b])
            posterior[view][target] += 1
        views += len(posterior)
        skewed += non_uniform(posterior, values)
    return views, skewed


def lost_epoch(key_bits, pad_bits, samples, rng, lost_step):
    block, cut, table, values = toy(key_bits, pad_bits, 2)
    low = (1 << block) - 1
    views = skewed = drawn = 0
    while drawn < samples:
        first, second, third = (rng.randrange(1 << 3 * block) for _ in range(3))
        if first == second:
            continue
        drawn += 1
        posterior = defaultdict(Counter)
        for hidden in range(1 << 3 * block):
            (key0, a0, b0), state = cut(hidden), hidden >> block
            block1, block2 = state & low, state >> block
            view = [key0, a0 ^ table[0][key0][state], b0 ^ table[1][key0][state]]
            for party, material in ((0, first), (1, second)):
                key, tentative = cut(material ^ block1), (material >> block) ^ block2
                view.append(key[1 + party] ^ table[party][key[0]][tentative])
            if lost_step:
                key, state = cut(third ^ block2), third >> block
            else:
                key, state = cut(third ^ block1), (third >> block) ^ block2
            view += [key[1] ^ table[0][key[0]][state], key[2] ^ table[1][key[0]][state]]
            posterior[tuple(view)][key[0]] += 1
        views += len(posterior)
        skewed += non_uniform(posterior, values)
    return views, skewed


def non_uniform(posteriors, values):
    return sum(1 for counts in posteriors.values() if len(counts) != values or len(set(counts.values())) != 1)


def main():
    print("toy chain of Construction 5.1 with c = 1 and two epochs, every outcome enumerated: in epoch 1 one "
          "share stays hidden, epoch 2 is a full leak, the target is Khat^2; the view holds the leaked shares, "
          "C^1, C^2 and either (a) Khat^1 or (b) the whole key K^1 = (Khat^1, G^1)")
    total = Counter()
    for key_bits, pad_bits, leaking_channel in [(2, 2, False), (1, 1, True), (2, 1, True), (1, 2, True)]:
        outcomes, secret_part_only, whole_key, values = chain_views(key_bits, pad_bits, leaking_channel)
        skewed_a, skewed_b = non_uniform(secret_part_only, values), non_uniform(whole_key, values)
        assert skewed_a == 0, (key_bits, pad_bits, leaking_channel)
        assert skewed_b > 0, (key_bits, pad_bits, leaking_channel)
        total.update(a_views=len(secret_part_only), a_skewed=skewed_a, b_views=len(whole_key), b_skewed=skewed_b)
        channels = "one leaking and one hidden channel" if leaking_channel else "one hidden channel"
        print(f"Khat {key_bits} bits, G {pad_bits} bits, epoch 1 over {channels}: {outcomes} outcomes; "
              f"(a) {len(secret_part_only)} views, {skewed_a} with a non-uniform posterior of Khat^2; "
              f"(b) {len(whole_key)} views, {skewed_b} with a non-uniform posterior of Khat^2")
    print(f"total: (a) {total['a_skewed']} of {total['a_views']} views non-uniform with Khat^1 in the view; "
          f"(b) {total['b_skewed']} of {total['b_views']} views non-uniform with the whole K^1 in the view")
    print("the same chain with two confirmation values in the target epoch, both computed from the state "
          "left by epoch 1 and from fresh material that the adversary knows: (c) the same material (the "
          "parties agree), (d) different material (an impersonated counterpart, or a repeated attempt)")
    for key_bits, pad_bits in [(1, 1), (2, 1), (1, 2)]:
        agreed, doubled, values = double_confirmation(key_bits, pad_bits)
        skewed_c, skewed_d = non_uniform(agreed, values), non_uniform(doubled, values)
        assert skewed_c == 0 and skewed_d > 0, (key_bits, pad_bits)
        total.update(c_views=len(agreed), c_skewed=skewed_c, d_views=len(doubled), d_skewed=skewed_d)
        print(f"Khat {key_bits} bits, G {pad_bits} bits: (c) {len(agreed)} views, {skewed_c} with a non-uniform "
              f"posterior of Khat^2; (d) {len(doubled)} views, {skewed_d} with a non-uniform posterior of Khat^2")
    print(f"total: (c) {total['c_skewed']} of {total['c_views']} views non-uniform when the epoch is agreed; "
          f"(d) {total['d_skewed']} of {total['d_views']} views non-uniform with two different confirmation values")
    assert (total["a_views"], total["b_skewed"], total["b_views"]) == (215040, 336528, 389440)
    assert (total["c_views"], total["d_skewed"], total["d_views"]) == (3200, 301056, 345984)
    print("one confirmation pad per party and the lost-epoch step (Construction 5.1 since version 0.6), "
          "exhaustive over the hidden material for sampled known material (seeded generator): (e) c = 1, "
          "the two parties write their values in the target epoch from the same state and from different "
          "known material; (f) c = 2, both parties write a value, the epoch is lost, the next epoch "
          "commits and is the target; (g) as (f) but without the lost-epoch step, the epoch is repeated "
          "with the old state")
    rng = random.Random(6)
    for key_bits, pad_bits, pairs, triples in [(1, 1, 600, 200), (2, 1, 300, 50), (1, 2, 100, 8)]:
        views_e, skewed_e = two_pads(key_bits, pad_bits, pairs, rng)
        views_f, skewed_f = lost_epoch(key_bits, pad_bits, triples, rng, True)
        views_g, skewed_g = lost_epoch(key_bits, pad_bits, triples, rng, False)
        assert skewed_e == 0 and skewed_f == 0 and skewed_g > 0, (key_bits, pad_bits)
        total.update(e_views=views_e, f_views=views_f, g_views=views_g, g_skewed=skewed_g)
        print(f"Khat {key_bits} bits, pads {pad_bits} bits each: (e) {pairs} samples, {views_e} views, "
              f"{skewed_e} non-uniform; (f) {triples} samples, {views_f} views, {skewed_f} non-uniform; "
              f"(g) {triples} samples, {views_g} views, {skewed_g} non-uniform")
    assert (total["e_views"], total["f_views"], total["g_skewed"], total["g_views"]) == (89600, 103936, 85856, 102368)
    print(f"total: (e) 0 of {total['e_views']} views non-uniform with one pad per party; (f) 0 of "
          f"{total['f_views']} views non-uniform after a lost epoch; (g) {total['g_skewed']} of "
          f"{total['g_views']} views non-uniform when the epoch is repeated with the old state")
    print("VIEW SCOPE CHECKS PASSED")


if __name__ == "__main__":
    main()
