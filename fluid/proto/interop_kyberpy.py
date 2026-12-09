"""
interop_kyberpy.py — bizim mlkem.py ile kyber-py'yi birbirine karşı sınar.

Çalıştırma (fluid-v04.zip içindeki proto/ klasöründe):
    python3.11 interop_kyberpy.py
(kyber-py hangi Python'a kurulduysa onunla çalıştır; pip uyarısı python3.11'i gösteriyor.)

Üç sınama:
  1. kyber-py anahtar üretir  → biz kapsülleriz → kyber-py açar
  2. biz anahtar üretiriz      → kyber-py kapsüller → biz açarız
  3. (varsa) aynı tohumlarla deterministik üretim: anahtarlar bayt bayt aynı mı
"""
import secrets
import mlkem
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

SETS = {"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
N = 25

for name, kp in SETS.items():
    ok1 = ok2 = 0
    for _ in range(N):
        ek, dk = kp.keygen()                       # kyber-py anahtarı
        K, c = mlkem.encaps(ek, name)              # bizim kapsülleme
        ok1 += kp.decaps(dk, c) == K               # kyber-py açar

        ek2, dk2 = mlkem.keygen(name)              # bizim anahtar
        K2, c2 = kp.encaps(ek2)                    # kyber-py kapsüller
        ok2 += mlkem.decaps(dk2, c2, name) == K2   # biz açarız

    det = "atlandı (kyber-py iç fonksiyonu yok)"
    fn = getattr(kp, "_keygen_internal", None)
    if fn:
        same = 0
        for _ in range(N):
            d, z = secrets.token_bytes(32), secrets.token_bytes(32)
            same += fn(d, z) == mlkem.keygen_internal(d, z, name)
        det = f"{same}/{N}"

    print(f"{name:12s} kyber-py→biz→kyber-py {ok1}/{N} | biz→kyber-py→biz {ok2}/{N} | "
          f"deterministik aynı anahtar {det}")
