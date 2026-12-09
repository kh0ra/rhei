# Official test vectors for the component KEMs

RESEARCH CODE; not for production use.

`../kat_oqs.py` checks the liboqs 0.16.0 components against the known answer tests
(KATs) published by each family. The vector files are large, so the repository keeps
block digests extracted by script (`digests.json`) instead of the files themselves. A
block is the six lines `count, seed, pk, sk, ct, ss` of the official file; its digest is
the SHA-256 of those six lines. No digest was typed by hand; all of them are output of
`../kat_extract_digests.py`.

| Family (liboqs name) | Official source | Entries | Check |
|---|---|---|---|
| FrodoKEM-976-SHAKE | FrodoKEM team repository `microsoft/PQCrypto-LWEKE`, commit `a2f9dec`, `FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` | 100 | full regeneration |
| HQC-3 | HQC team repository `gitlab.com/pqc-hqc/hqc`, commit `161cd4f`, `kats/ref/hqc-3/PQCkemKAT_4602.rsp` | 100 | full regeneration |
| Classic-McEliece-460896 | `classic.mceliece.org`, round 4 KAT archive `mceliece-kat-20221023.tar.gz`, `KAT/kem/mceliece460896/kat_kem.rsp` | 10 | full regeneration |
| sntrup761 | `ntruprime.cr.yp.to`, round 3 submission package `ntruprime-20201007`, `KAT/kem/sntrup761/kat_kem.rsp` | 100 | decapsulation |

Full URLs and the SHA-256 of every downloaded file are in `digests.json` (`source`,
`download_sha256`).

## Kinds of check

**Full regeneration.** The random source of the KAT generator is rebuilt in Python (the
NIST AES-256 CTR-DRBG; for HQC its SHAKE256-based generator) and plugged into liboqs. Key
generation and encapsulation then reproduce the `pk`, `sk`, `ct` and `ss` values of the
official file byte for byte, and decapsulation returns the same `ss`.

**Decapsulation.** The sntrup761 code in liboqs 0.16.0 (OpenSSH's `sntrup761.c`) consumes
random bytes in a different order than the reference code. The same seed therefore does
not give the same key and the official file cannot be regenerated bit for bit. Instead,
the 100 official `(sk, ct)` pairs are decapsulated with liboqs and compared with the
official `ss` (`sntrup761_decaps.rsp`, cut from the official file by script).
Decapsulation in Streamlined NTRU Prime includes a re-encryption check, so this test also
covers the encryption core. The random sampling path of key generation and encapsulation
is checked against liboqs's own published KAT digest, not against the official vectors.

**liboqs own KAT.** For every family the digest of the generated blocks is also compared
with `tests/KATs/kem/kats.json` in the liboqs 0.16.0 repository. For Classic McEliece the
first block additionally equals `nistkat-sha256` in PQClean's `META.yml`. For three
families the official file, the liboqs digest and our own run all agree.

## Running

```sh
cd rhei && ../.venv/bin/python check/kat_oqs.py
```

Expected last line: `liboqs 0.16.0 | TOTAL 310/310`.

## Re-extracting the digests from the official files

```sh
mkdir kat-download && cd kat-download
curl -fLo frodo976shake.rsp https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/a2f9dec8917ccc3464b3378d46b140fa7353320d/FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp
curl -fLo hqc3.rsp https://gitlab.com/pqc-hqc/hqc/-/raw/161cd4fdf6b4a5198cf40b3a1243f9f27f13e03d/kats/ref/hqc-3/PQCkemKAT_4602.rsp
curl -fLo sntrup761.rsp.html https://ntruprime.cr.yp.to/nist/ntruprime-20201007/KAT/kem/sntrup761/kat_kem.rsp.html
curl -fLo mceliece-kat-20221023.tar.gz https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz
curl -fLo liboqs-kats.json https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.16.0/tests/KATs/kem/kats.json
curl -fLo pqclean-mceliece460896-META.yml https://raw.githubusercontent.com/PQClean/PQClean/1eacfdafc15ddc5d5759d0b85b4cef26627df181/crypto_kem/mceliece460896/META.yml
cd .. && python3 -I rhei/check/kat_extract_digests.py kat-download rhei/check/kat
```

The NTRU Prime site serves the file only as an HTML page; the script takes the `<pre>`
body of that page. The page turns the first header line of the file into a navigation
line, so the body is 16 bytes shorter than the original file; the `count` blocks are not
affected.
