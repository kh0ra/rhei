# Bileşen KEM'lerin resmî test vektörleri

ARAŞTIRMA KODUDUR; üretimde kullanılmaz.

`../kat_oqs.py`, liboqs 0.16.0 bileşenlerini ailelerin kendi yayımladığı bilinen yanıt
sınamalarıyla (KAT) karşılaştırır. Vektör dosyaları büyük olduğu için depoda dosyaların
kendisi değil, betikle çıkarılmış blok özetleri durur (`ozetler.json`). Bir blok, resmî
dosyadaki `count, seed, pk, sk, ct, ss` satırlarının altısıdır; özet bu altı satırın
SHA-256 değeridir. Hiçbir özet elle yazılmadı; hepsi `../kat_ozet_cikar.py` çıktısıdır.

| Aile (liboqs adı) | Resmî kaynak | Kayıt | Sınama biçimi |
|---|---|---|---|
| FrodoKEM-976-SHAKE | FrodoKEM ekibinin deposu `microsoft/PQCrypto-LWEKE`, commit `a2f9dec`, `FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` | 100 | tam yeniden üretim |
| HQC-3 | HQC ekibinin deposu `gitlab.com/pqc-hqc/hqc`, commit `161cd4f`, `kats/ref/hqc-3/PQCkemKAT_4602.rsp` | 100 | tam yeniden üretim |
| Classic-McEliece-460896 | `classic.mceliece.org`, dördüncü tur KAT arşivi `mceliece-kat-20221023.tar.gz`, `KAT/kem/mceliece460896/kat_kem.rsp` | 10 | tam yeniden üretim |
| sntrup761 | `ntruprime.cr.yp.to`, üçüncü tur başvuru paketi `ntruprime-20201007`, `KAT/kem/sntrup761/kat_kem.rsp` | 100 | kapsül açma |

Tam adresler ve indirilen her dosyanın SHA-256 özeti `ozetler.json` içindedir
(`kaynak`, `indirilen_sha256`).

## Sınama biçimleri

**Tam yeniden üretim.** KAT üreticisinin rastgelelik kaynağı Python'da yeniden kuruldu
(NIST AES-256 CTR-DRBG; HQC için SHAKE256 tabanlı üreteç) ve liboqs'a bağlandı. Anahtar
üretimi ve kapsülleme, resmî dosyadaki `pk`, `sk`, `ct`, `ss` değerlerini bayt bayt
yeniden üretir; kapsül açma aynı `ss` değerini verir.

**Kapsül açma.** liboqs 0.16.0'daki sntrup761 (OpenSSH'nin `sntrup761.c` dosyası),
rastgele baytları başvuru kodundan farklı bir düzende tüketir. Aynı tohum bu yüzden aynı
anahtarı vermez ve resmî dosya bit düzeyinde yeniden üretilemez. Bunun yerine resmî 100
`(sk, ct)` çifti liboqs ile açılır ve sonuç resmî `ss` ile karşılaştırılır
(`sntrup761_acma.rsp`, resmî dosyadan betikle kesilmiştir). Streamlined NTRU Prime'da
kapsül açma yeniden şifreleme denetimi içerdiği için bu sınama şifreleme çekirdeğini de
kapsar. Anahtar üretimi ve kapsüllemenin rastgele örnekleme yolu resmî vektörle değil,
liboqs'un kendi yayımlı KAT özetiyle sınanır.

**liboqs öz KAT.** Her aile için üretilen blokların özeti, liboqs 0.16.0 deposundaki
`tests/KATs/kem/kats.json` değerleriyle de karşılaştırılır. Classic McEliece için ilk
blok ayrıca PQClean `META.yml` dosyasındaki `nistkat-sha256` değeriyle aynıdır. Üç
ailede resmî dosya, liboqs özeti ve bizim üretimimiz üçü birden örtüşür.

## Çalıştırma

```sh
cd rhei && ../.venv/bin/python check/kat_oqs.py
```

Beklenen son satır: `liboqs 0.16.0 | TOPLAM 310/310`.

## Özetleri resmî dosyalardan yeniden çıkarma

```sh
mkdir kat-indir && cd kat-indir
curl -fLo frodo976shake.rsp https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/a2f9dec8917ccc3464b3378d46b140fa7353320d/FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp
curl -fLo hqc3.rsp https://gitlab.com/pqc-hqc/hqc/-/raw/161cd4fdf6b4a5198cf40b3a1243f9f27f13e03d/kats/ref/hqc-3/PQCkemKAT_4602.rsp
curl -fLo sntrup761.rsp.html https://ntruprime.cr.yp.to/nist/ntruprime-20201007/KAT/kem/sntrup761/kat_kem.rsp.html
curl -fLo mceliece-kat-20221023.tar.gz https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz
curl -fLo liboqs-kats.json https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.16.0/tests/KATs/kem/kats.json
curl -fLo pqclean-mceliece460896-META.yml https://raw.githubusercontent.com/PQClean/PQClean/1eacfdafc15ddc5d5759d0b85b4cef26627df181/crypto_kem/mceliece460896/META.yml
cd .. && python3 -I rhei/check/kat_ozet_cikar.py kat-indir rhei/check/kat
```

NTRU Prime sitesi dosyayı yalnızca HTML sayfası olarak sunar; betik sayfanın `<pre>`
gövdesini alır. Sayfa, dosyanın ilk başlık satırını gezinti satırına çevirdiği için
gövde özgün dosyadan 16 bayt kısadır; `count` blokları etkilenmez.
