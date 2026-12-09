# Rhei v0.1 — öğrenen eşikli diyalektik KEM

ARAŞTIRMA KODUDUR; üretimde kullanılmaz.

| Dosya | İçerik |
|---|---|
| `rhei_v0_1.pdf` / `.tex` | Tanım, algoritmalar, teoremler ve kanıtlar |
| `rhei.py` | Prototip: Shamir + bileşen KEM'ler + öğrenen eşik + yetkili sinyaller |
| `test_rhei.py` | Sınamalar ve 600 epokluk simülasyon |
| `mlkem.py`, `hashsig.py` | Gerçek ML-KEM (FIPS 203) ve hash tabanlı imza |

```sh
python3 test_rhei.py
```

Gerçek: ML-KEM-768, imzalar, Shamir. İdeal (soyut): FrodoKEM, sntrup761, HQC,
Classic McEliece, izojeni.
