"""
interop_kyberpy.py: tests our mlkem.py and kyber-py against each other.

Run (in the proto/ folder inside fluid-v04.zip):
    python3.11 interop_kyberpy.py
(run it with whichever Python kyber-py was installed into; the pip warning points to python3.11.)

Three tests:
  1. kyber-py generates a key  → we encapsulate → kyber-py decapsulates
  2. we generate a key         → kyber-py encapsulates → we decapsulate
  3. (if available) deterministic generation from the same seeds: are the keys byte-for-byte identical
"""
import secrets
import mlkem
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

SETS = {"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
N = 25

for name, kp in SETS.items():
    ok1 = ok2 = 0
    for _ in range(N):
        ek, dk = kp.keygen()                       # kyber-py key
        K, c = mlkem.encaps(ek, name)              # our encapsulation
        ok1 += kp.decaps(dk, c) == K               # kyber-py decapsulates

        ek2, dk2 = mlkem.keygen(name)              # our key
        K2, c2 = kp.encaps(ek2)                    # kyber-py encapsulates
        ok2 += mlkem.decaps(dk2, c2, name) == K2   # we decapsulate

    det = "skipped (kyber-py has no internal function)"
    fn = getattr(kp, "_keygen_internal", None)
    if fn:
        same = 0
        for _ in range(N):
            d, z = secrets.token_bytes(32), secrets.token_bytes(32)
            same += fn(d, z) == mlkem.keygen_internal(d, z, name)
        det = f"{same}/{N}"

    print(f"{name:12s} kyber-py→us→kyber-py {ok1}/{N} | us→kyber-py→us {ok2}/{N} | "
          f"deterministic same key {det}")
