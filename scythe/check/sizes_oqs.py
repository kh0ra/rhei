import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import oqs
import test_scythe

if __name__ == "__main__":
    for name, (public_key, ciphertext) in test_scythe.SIZES.items():
        with oqs.KeyEncapsulation(name) as kem:
            observed = (kem.details["length_public_key"], kem.details["length_ciphertext"])
        assert observed == (public_key, ciphertext), (name, observed)
    print(f"SIZES MATCH liboqs {oqs.oqs_version()}: {len(test_scythe.SIZES)} families")
