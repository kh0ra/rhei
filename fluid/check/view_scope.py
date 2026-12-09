import hashlib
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
    print("VIEW SCOPE CHECKS PASSED")


if __name__ == "__main__":
    main()
