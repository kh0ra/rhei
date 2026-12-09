# Rhei v0.1: öğrenen eşikli diyalektik KEM

ARAŞTIRMA KODUDUR; üretimde kullanılmaz (sabit zamanlı değil, yan kanal korumasız).

| Dosya | İçerik |
|---|---|
| `rhei_v0_1.pdf` / `.tex` | Tanım, algoritmalar, teoremler ve kanıtlar |
| `rhei.py` | Prototip: Shamir + bileşen KEM'ler + öğrenen eşik + yetkili sinyaller |
| `oqs_components.py` | liboqs bileşen sarmalayıcısı ve belirlenimci rastgelelik bağlamı |
| `test_rhei.py` | Sınamalar ve 600 epokluk simülasyon |
| `check/kat_oqs.py` | liboqs bileşenlerinin resmî KAT vektörleriyle sınaması |
| `check/kat/` | Vektör özetleri ve kaynakları (`KAYNAK.md`) |
| `mlkem.py`, `hashsig.py` | Gerçek ML-KEM (FIPS 203) ve hash tabanlı imza |

## Kurulum

liboqs 0.16.0 ve depo kökünde bir sanal ortam gerekir:

```sh
brew install liboqs
python3 -m venv .venv
.venv/bin/python -m pip install liboqs-python
```

## Çalıştırma

| Komut (`rhei/` içinde) | Beklenen |
|---|---|
| `../.venv/bin/python test_rhei.py` | TÜM SINAMALAR GEÇTİ (5 gerçek, 1 ideal bileşen) |
| `../.venv/bin/python check/kat_oqs.py` | TOPLAM 310/310 |
| `RHEI_IDEAL=1 python3 test_rhei.py` | liboqs olmadan: TÜM SINAMALAR GEÇTİ (1 gerçek, 5 ideal) |

Gerçek: ML-KEM-768 (`mlkem.py`), FrodoKEM-976-SHAKE, sntrup761, HQC-3 ve
Classic-McEliece-460896 (liboqs 0.16.0), imzalar, Shamir. İdeal (soyut): izojeni.
`RHEI_IDEAL=1` verilmeden liboqs bulunamazsa sınama bilerek hata verir; gerçek bileşenler
sessizce atlanmaz.
