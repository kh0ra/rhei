import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import oqs
from oqs_components import deterministic_rng
from rhei import ShakeStream


def _gf_mul(a, b):
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return product


def _gf_inv(a):
    power = 1
    for _ in range(254):
        power = _gf_mul(power, a)
    return power if a else 0


def _rotl8(value, shift):
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


def _sbox_entry(a):
    inverse = _gf_inv(a)
    return inverse ^ _rotl8(inverse, 1) ^ _rotl8(inverse, 2) ^ _rotl8(inverse, 3) ^ _rotl8(inverse, 4) ^ 0x63


SBOX = [_sbox_entry(a) for a in range(256)]


def aes256_round_keys(key):
    words = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = [SBOX[temp[1]] ^ rcon, SBOX[temp[2]], SBOX[temp[3]], SBOX[temp[0]]]
            rcon = _gf_mul(rcon, 2)
        elif i % 8 == 4:
            temp = [SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - 8], temp)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(15)]


def aes256_encrypt_block(round_keys, block):
    state = [b ^ k for b, k in zip(block, round_keys[0])]
    for round_index in range(1, 15):
        state = [SBOX[b] for b in state]
        state = [state[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if round_index != 14:
            mixed = []
            for column in range(4):
                a = state[4 * column:4 * column + 4]
                mixed += [
                    _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3),
                    _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2),
                ]
            state = mixed
        state = [b ^ k for b, k in zip(state, round_keys[round_index])]
    return bytes(state)


class NistCtrDrbg:
    def __init__(self, entropy):
        self._round_keys = aes256_round_keys(bytes(32))
        self._counter = 0
        self._update(entropy)

    def _block(self):
        self._counter = (self._counter + 1) % (1 << 128)
        return aes256_encrypt_block(self._round_keys, self._counter.to_bytes(16, "big"))

    def _update(self, provided=None):
        temp = b"".join(self._block() for _ in range(3))
        if provided is not None:
            temp = bytes(a ^ b for a, b in zip(temp, provided))
        self._round_keys = aes256_round_keys(temp[:32])
        self._counter = int.from_bytes(temp[32:], "big")

    def read(self, length):
        out = b""
        while len(out) < length:
            out += self._block()
        self._update()
        return out[:length]


class HqcShakePrng(ShakeStream):
    def __init__(self, entropy):
        super().__init__(entropy + b"\x00")


PRNGS = {"nist-ctr-drbg": NistCtrDrbg, "hqc-shake256": HqcShakePrng}


def self_check():
    fips197_key = bytes(range(32))
    fips197_plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    fips197_cipher = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    assert aes256_encrypt_block(aes256_round_keys(fips197_key), fips197_plain) == fips197_cipher
    first_nist_seed = "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1"
    assert NistCtrDrbg(bytes(range(48))).read(48).hex().upper() == first_nist_seed


def kat_block(name, count, seed, prng_class):
    with deterministic_rng(prng_class(seed).read):
        with oqs.KeyEncapsulation(name) as kem:
            public_key = kem.generate_keypair()
            secret_key = kem.export_secret_key()
            ciphertext, shared_secret = kem.encap_secret(public_key)
            assert kem.decap_secret(ciphertext) == shared_secret
    fields = (("count", str(count)), ("seed", seed.hex().upper()), ("pk", public_key.hex().upper()),
              ("sk", secret_key.hex().upper()), ("ct", ciphertext.hex().upper()),
              ("ss", shared_secret.hex().upper()))
    return "".join(f"{key} = {value}\n" for key, value in fields)


def sha256_hex(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def decapsulation_vectors(path):
    current = {}
    for line in open(path, encoding="ascii"):
        key, value = line.rstrip("\n").split(" = ", 1)
        current[key] = bytes.fromhex(value) if key != "count" else int(value)
        if key == "ss":
            yield current
            current = {}


def decapsulates_to_official_secret(name, vector):
    with oqs.KeyEncapsulation(name, vector["sk"]) as kem:
        return kem.decap_secret(vector["ct"]) == vector["ss"]


def run(reference_dir):
    self_check()
    reference = json.load(open(os.path.join(reference_dir, "digests.json")))["families"]
    total = passed = 0
    all_own_kats_match = True
    for name, entry in sorted(reference.items()):
        prng_class = PRNGS[entry["prng"]]
        master = prng_class(bytes(range(48)))
        blocks = [kat_block(name, count, master.read(48), prng_class)
                  for count in range(len(entry["blocks"]))]
        own_kat_matches = (sha256_hex(blocks[0]) == entry["liboqs_single"]
                           and sha256_hex("\n".join(blocks)) == entry["liboqs_all"])
        all_own_kats_match &= own_kat_matches
        if entry["official_matches_liboqs"]:
            mode = "full regeneration"
            checks = [sha256_hex(block) == expected for block, expected in zip(blocks, entry["blocks"])]
        else:
            mode = "decapsulation"
            checks = [decapsulates_to_official_secret(name, vector)
                      for vector in decapsulation_vectors(os.path.join(reference_dir, entry["decaps_file"]))]
        print(f"{name:26s} official vectors ({mode}): {sum(checks)}/{len(checks)} | "
              f"liboqs own KAT: {'match' if own_kat_matches else 'MISMATCH'}")
        total += len(checks)
        passed += sum(checks)
    print(f"liboqs {oqs.oqs_version()} | TOTAL {passed}/{total}")
    return passed == total and all_own_kats_match


if __name__ == "__main__":
    sys.exit(0 if run(os.path.join(HERE, "kat")) else 1)
