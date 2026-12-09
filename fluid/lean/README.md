# Fluid — Lean 4 kanıtları (L1–L4, v0.2)

Akışkan Katmanlı Anahtar Kurulumu biçimsel modelinin cebirsel çekirdeği.
Mathlib **gerekmez** (import yok → saniyeler içinde derlenir).

## Durum

Bu dosya **bu oturumda derlenmedi**: sanal ortam, indirilen Lean ikilisini
çalıştırmayı güvenlik gerekçesiyle engelledi. Kaynak burada yazıldı ve her
ifadenin matematiksel doğruluğu ayrıca Python ile tüketici/örnek sınamayla
teyit edildi (`../check/exhaustive.py` + inline kontroller). Geriye yalnızca
Lean sözdizimi denetimi kaldı.

## Derleme

Lean 4 kuruluysa (elan ile):

```sh
lean Fluid.lean
```

Hata yoksa çıktı boştur ve bütün kanıtlar geçmiştir. Aksiyom denetimi için
dosyanın sonundaki `#print axioms` satırlarını etkinleştir; `sorryAx`
görünmemeli (dosyada `sorry` yoktur).

Lean kurulu değilse:

```sh
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh
elan default stable
```

## İçerik

| Ad | Karşılığı | Yöntem |
|---|---|---|
| `xor_cancel`, `xor_inj`, `xor_surj` | L1 — XOR grubu (Önsav 2.3) | `cases <;> rfl` |
| `bigxor`, `bigxor_append` | Birleşim homomorfizmi (Önsav 2.4) | tümevarım + `cases` |
| `Rstate`, `Kchain` | Zincir (Yapı 5.1) | tanım |
| `key_inj`, `key_surj`, `key_unique_preimage` | L4-çekirdek (Teorem 6.1 sonucu) | L1'den |
| `decomp_c2_t0/t1/t2` | L2 ayrışımı, c=2 | `decide` |
| `independence_c2` | L3 bağımsızlığı, örnek | `decide` |
| `example … Kchain Fex …` | tanım → kapalı form kontrolü | `decide` |

v0.2: genel L2/L3/L4 eklendi — `terms`, `rstate_closed`, `kchain_closed`,
`flip_terms`, `kchain_flip`, `key_hit`, `key_miss`, `rstate_flip` (keyfi `c`,
kararlı durum `c < e`). Hepsi `../check/lean_mirror.py` ile, Lean'in `Nat`
kesik çıkarmasının birebir aynası üzerinde 754 000 durumda sınandı.
Derlemede bir taktik takılırsa en olası yerler: `rstate_closed` içindeki
`simp [Rstate, hc]` ve `h2 := rfl` (tanım açılımı). Hatayı geri gönder.
