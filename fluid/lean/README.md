# Fluid: Lean 4 kanıtları (L1, L2, L3, L4; v0.3)

Akışkan Katmanlı Anahtar Kurulumu biçimsel modelinin cebirsel çekirdeği.
Mathlib **gerekmez** (import yok, saniyeler içinde derlenir).

ARAŞTIRMA KODUDUR; üretimde kullanılmaz.

## Durum

**Lean 4.36.0 ile derlendi** (9 Aralık 2026, `elan default stable`). Hata ve uyarı
yok. `#print axioms` dökümünde `sorryAx` görünmüyor; dosyada `sorry` yoktur.

| Teoremler | Kullandığı aksiyomlar |
|---|---|
| `xor_*`, `bigxor_*`, `key_inj`, `key_surj`, `key_unique_preimage`, `decomp_c2_*`, `independence_c2` | hiç |
| `rstate_closed`, `kchain_closed` | `propext`, `Quot.sound` |
| `flip_terms`, `kchain_flip`, `key_hit`, `key_miss`, `rstate_flip` | `propext`, `Classical.choice`, `Quot.sound` |

Bunlar Lean'in standart üç aksiyomudur; `omega` ve `by_cases` üzerinden gelir.

## İlk derlemede bulunan hata (Fluid Düzeltme 7)

Dosya v0.2'de derleyicisiz yazılmıştı. İlk derleme 24 hata verdi; kök neden üçtü:

1. **Operatör önceliği.** Lean 4'te `^^` (öncelik 33), `=` (öncelik 50) işaretinden
   gevşek bağlanır. Parantezsiz yazılmış on ifade bu yüzden amaçlanandan farklı
   ayrışıyordu: `(x ^^ y) ^^ y = x`, Lean'de `(x ^^ y) ^^ (y = x)` demekti. Üçü
   (`xor_cancel`, `xor_surj`, `key_surj`) bu yanlış anlamla hatasız kanıtlanıyordu;
   yani "derlenen" teorem kâğıttaki önermeyi söylemiyordu. On ifade parantezlendi:
   `xor_cancel`, `xor_inj`, `xor_surj`, `bigxor_cons`, `bigxor_append`, `key_inj`,
   `key_surj`, `decomp_c2_t0`, `decomp_c2_t1`, `decomp_c2_t2`.
2. **`∃!` gösterimi** çekirdek Lean'de yok (Mathlib'den gelir). On birinci ifade olan
   `key_unique_preimage` açık biçimde yazıldı:
   `∃ β, (β ^^ q) = z ∧ ∀ β', (β' ^^ q) = z → β' = β`.
3. **Bölüm değişkenleri.** Güncel Lean, yalnızca kanıtta geçen bölüm varsayımlarını
   teoreme kendiliğinden katmaz. Flip bölümüne `include hF hd` eklendi.

Genel L2, L3, L4 teoremlerinin (`rstate_closed`, `kchain_closed`, `flip_terms`,
`kchain_flip`, `key_hit`, `key_miss`, `rstate_flip`) ifadeleri baştan parantezliydi ve
**değişmedi**; onlarda yalnızca taktikler düzeldi (`decide` öncesi `revert`,
`rstate_closed` taban durumunda `omega`, `flip_terms` içinde eşitlik yönü,
`if_pos`/`if_neg` yerine `ite_eq_left`/`ite_eq_right`).

Ders: Python aynası (`../check/lean_mirror.py`) amaçlanan önermeyi sınar, Lean'in
gerçekte ayrıştırdığı önermeyi değil. İkisinin aynı olduğunu ancak derleyici söyler.

## Derleme

```sh
lean Fluid.lean
```

Çıktı yalnızca aksiyom dökümüdür; hata ya da uyarı satırı olmamalıdır. Lean kurulu
değilse:

```sh
brew install elan-init
elan default stable
```

## İçerik

| Ad | Karşılığı | Yöntem |
|---|---|---|
| `xor_cancel`, `xor_inj`, `xor_surj` | L1: XOR grubu (Önsav 2.3) | `cases <;> rfl` |
| `bigxor`, `bigxor_append` | Birleşim homomorfizmi (Önsav 2.4) | tümevarım + `cases` |
| `Rstate`, `Kchain` | Zincir (Yapı 5.1) | tanım |
| `key_inj`, `key_surj`, `key_unique_preimage` | L4 çekirdeği (Teorem 6.1 sonucu) | L1'den |
| `decomp_c2_t0/t1/t2` | L2 ayrışımı, c=2 | `revert` + `decide` |
| `independence_c2` | L3 bağımsızlığı, örnek | `revert` + `decide` |
| `example … Kchain Fex …` | tanımdan kapalı forma iniş | `decide` |
| `terms`, `rstate_closed`, `kchain_closed` | L2 genel (keyfi `c`, kararlı durum `c < e`) | tümevarım + `omega` |
| `flip_terms`, `kchain_flip`, `key_hit`, `key_miss`, `rstate_flip` | L3 ve L4 genel | tümevarım + `omega` |

Genel teoremlerin ifadeleri ayrıca `../check/lean_mirror.py` ile, Lean'in `Nat` kesik
çıkarmasının birebir aynası üzerinde 754 000 durumda sınandı.

Not: `decomp_c2_t0` ve `independence_c2` biçim olarak `X = X` önermeleridir; içerik
taşıyan bağımsızlık sonucu genel `key_miss` ve `rstate_flip` teoremleridir.
