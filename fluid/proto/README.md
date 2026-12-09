# Referans protokol (v0.4)

ARAŞTIRMA KODUDUR; üretimde kullanılmaz (sabit zamanlı değil, yan kanal korumasız).

| Dosya | İçerik |
|---|---|
| `fluid_proto.py` | Zincir, yol/düğüm kanalları, MAC, onay kuralı, günlük, çatal tespiti, iptal, denetim, eşikli Shamir |
| `mlkem.py` | ML-KEM (FIPS 203) 512/768/1024, yalnızca `hashlib`; NIST ACVP 240/240 |
| `hashsig.py` | Lamport + Merkle durumlu hash tabanlı imza, yalnızca `hashlib` |
| `test_scenarios.py` | 15 senaryo sınaması |

```sh
python3 test_scenarios.py                          # 15 senaryo
python3 -I ../check/mlkem_acvp.py ../check/acvp .  # NIST resmî vektörleri
```

Gerçek olanlar: ML-KEM yol kanalları, hash tabanlı imzalar, MAC, Shamir.
Soyut olanlar: HQC / Classic McEliece / FrodoKEM yolları (ideal kanal), günlük
(yerel liste), ağ.
