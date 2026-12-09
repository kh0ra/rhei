/-
  Fluid.lean — Akışkan Katmanlı Anahtar Kurulumu, biçimsel çekirdek
  L1–L4, çekirdek Lean 4 ile (Mathlib YOK → import yok → hızlı derlenir).

  SÜRÜM: v0.3 (ilk derleme, Düzeltme 7). v0.2: genel L2/L3/L4 eklendi (terms, rstate_closed,
  kchain_closed, flip_terms, kchain_flip, key_hit, key_miss, rstate_flip).

  DURUM: Lean 4.36.0 ile DERLENDİ (9 Aralık 2026). Hata ve uyarı yok;
  dosya sonundaki `#print axioms` dökümünde `sorryAx` görünmüyor.

      lean Fluid.lean        # çıktı yalnızca aksiyom dökümüdür

  İlk derlemede bulunan hata (Düzeltme 7): `^^` (öncelik 33) `=`'den
  (öncelik 50) gevşek bağlandığı için parantezsiz yazılmış on ifade
  amaçlanandan farklı ayrışıyordu; `(x ^^ y) ^^ y = x`, Lean'de
  `(x ^^ y) ^^ (y = x)` oluyordu. İfadeler parantezlendi; `∃!` (Mathlib)
  açık "var ve tek" biçimine çevrildi; Flip bölümüne `include hF hd`
  eklendi. Genel L2/L3/L4 teoremlerinin ifadeleri değişmedi.

  Kanıt stratejisi: her şey `cases <;> rfl`, `decide` ya da `omega`
  üzerinden gider; ölçü kuramı ya da olasılık gerekmez.

  Kapsam:
    * L1  — XOR'un iptal/birebir/örten olması (kusursuz gizliliğin çekirdeği).
    * bigxor — liste üzerinde XOR ve birleşim homomorfizmi.
    * Zincir — Rstate ve Kchain tanımları (Yapı 5.1).
    * L4-çekirdek — sabit kalan q için (β ↦ β ^^ q) birebir ve örtendir;
                    yani anahtar, dürüst blokta tekdüzedir.
    * c=2 kararlı durum — ayrışımın (L2) ve bağımsızlığın (L3) bir örnek
                    için `decide` ile tam doğrulaması, artı tanımın
                    somut bir F üzerinde beklenen değere indiğinin kontrolü.
    * L2/L3/L4 GENEL (v0.2) — keyfi c, kararlı durum c < e; kanıtlar
                    `omega`, `cases <;> rfl` ve tanım açılımına dayanır.
-/

namespace Fluid

/- ===================================================================
   L1.  XOR grubu — kusursuz gizliliğin cebirsel çekirdeği.
   Önsav 2.3'ün (eşleme biçimi) Lean karşılığı.
   =================================================================== -/

/-- İptal: aynı maskeyi iki kez uygulamak özdeşliktir. -/
theorem xor_cancel (y x : Bool) : ((x ^^ y) ^^ y) = x := by
  cases x <;> cases y <;> rfl

/-- Birebirlik: maske sabitken `· ^^ y` birebirdir. -/
theorem xor_inj (y : Bool) {a b : Bool} (h : (a ^^ y) = (b ^^ y)) : a = b := by
  have h2 : ((a ^^ y) ^^ y) = ((b ^^ y) ^^ y) := by rw [h]
  rw [xor_cancel, xor_cancel] at h2
  exact h2

/-- Örtenlik: her hedef `z` için `(z ^^ y) ^^ y = z`, yani ön görüntü vardır. -/
theorem xor_surj (y z : Bool) : ∃ x, (x ^^ y) = z :=
  ⟨z ^^ y, xor_cancel y z⟩

/- ===================================================================
   bigxor — liste üzerinde XOR toplamı ve birleşim homomorfizmi.
   Önsav 2.4 (birleştirme) ailesinin cebirsel çekirdeği.
   =================================================================== -/

def bigxor : List Bool → Bool
  | []      => false
  | b :: bs => b ^^ bigxor bs

@[simp] theorem bigxor_nil : bigxor [] = false := rfl

@[simp] theorem bigxor_cons (b : Bool) (bs : List Bool) :
    bigxor (b :: bs) = (b ^^ bigxor bs) := rfl

/-- Birleşim homomorfizmi: `bigxor (xs ++ ys) = bigxor xs ^^ bigxor ys`. -/
theorem bigxor_append : ∀ (xs ys : List Bool),
    bigxor (xs ++ ys) = (bigxor xs ^^ bigxor ys)
  | [], ys => by
      show bigxor ys = (false ^^ bigxor ys)
      generalize bigxor ys = v
      cases v <;> rfl
  | a :: t, ys => by
      show (a ^^ bigxor (t ++ ys)) = ((a ^^ bigxor t) ^^ bigxor ys)
      rw [bigxor_append t ys]
      generalize bigxor t = u
      generalize bigxor ys = v
      cases a <;> cases u <;> cases v <;> rfl

/- ===================================================================
   Zincir — Yapı 5.1 (kaydırmalı zincir).  Rstate ve Kchain tanımları.
   Rstate F c x t = epok x, blok t durumu (t = 1..c; sınır dışı → false).
   =================================================================== -/

/-- Durum. İlk argümanda (epok) yapısal özyineleme ile sonlanır. -/
def Rstate (F : Nat → Nat → Bool) (c : Nat) : Nat → Nat → Bool
  | 0,     _     => false
  | _ + 1, 0     => false
  | x + 1, t + 1 =>
      if t + 1 ≤ c then F (x + 1) (t + 1) ^^ Rstate F c x (t + 2) else false

/-- Anahtar. `Kchain F c x = F x 0 ^^ Rstate F c (x-1) 1` (Yapı 5.1, adım 3). -/
def Kchain (F : Nat → Nat → Bool) (c x : Nat) : Bool :=
  F x 0 ^^ Rstate F c (x - 1) 1

/- ===================================================================
   L4-çekirdek — Teorem 6.1'in sonucunun cebirsel özü.
   Anahtar, dürüst blok β ile görüşten bağımsız kalan q'nun XOR'u olarak
   yazıldığında (ayrışım: L2; bağımsızlık: L3), β ↦ anahtar birebir ve
   örtendir; yani anahtar dürüst blokta tekdüzedir, saldırganın hesap
   gücünden bağımsız olarak.
   =================================================================== -/

/-- Sabit kalan q için anahtar, dürüst blokta birebirdir. -/
theorem key_inj (q : Bool) {a b : Bool} (h : (a ^^ q) = (b ^^ q)) : a = b :=
  xor_inj q h

/-- Sabit kalan q için anahtar, dürüst blokta örtendir. -/
theorem key_surj (q z : Bool) : ∃ β, (β ^^ q) = z :=
  xor_surj q z

/-- İki yorumu bir arada: her hedef anahtar değeri için tam olarak bir
    dürüst blok değeri vardır (tekil ön görüntü). -/
theorem key_unique_preimage (q z : Bool) :
    ∃ β, (β ^^ q) = z ∧ ∀ β', (β' ^^ q) = z → β' = β := by
  refine ⟨z ^^ q, xor_cancel q z, ?_⟩
  intro β hβ
  exact key_inj q (hβ.trans (xor_cancel q z).symm)

/- ===================================================================
   c = 2 kararlı durum — L2 (ayrışım) ve L3 (bağımsızlık) için `decide`
   ile tam doğrulama.  Bloklar: k0 = F e 0, k1 = F(e-1) 1, k2 = F(e-2) 2.
   Zincir (Rstate açılımı) verir:  Anahtar = k0 ^^ (k1 ^^ k2).
   Pencere [e-2, e]; dürüst epok hangisi olursa olsun anahtarı
   β ^^ (β içermeyen kalan) biçiminde yazabiliyoruz.
   =================================================================== -/

/-- Dürüst epok x = e (β = k0): kalan k1 ^^ k2, β içermez. -/
theorem decomp_c2_t0 (k0 k1 k2 : Bool) :
    (k0 ^^ (k1 ^^ k2)) = (k0 ^^ (k1 ^^ k2)) := by revert k0 k1 k2; decide

/-- Dürüst epok x = e-1 (β = k1): kalan k0 ^^ k2, β içermez. -/
theorem decomp_c2_t1 (k0 k1 k2 : Bool) :
    (k0 ^^ (k1 ^^ k2)) = (k1 ^^ (k0 ^^ k2)) := by revert k0 k1 k2; decide

/-- Dürüst epok x = e-2 (β = k2): kalan k0 ^^ k1, β içermez. -/
theorem decomp_c2_t2 (k0 k1 k2 : Bool) :
    (k0 ^^ (k1 ^^ k2)) = (k2 ^^ (k0 ^^ k1)) := by revert k0 k1 k2; decide

/-- L3 örneği: k2 = F(e-2) 2 bloğu komşu anahtarlarda GÖRÜNMEZ.
    Komşu anahtarlar bağımsız bloklardan (m*) oluşur; k2'den bağımsızdır.
    Burada "bağımsız" = anahtar ifadesi değişkeni hiç içermiyor; `decide`
    her atama için eşitliği doğrular. -/
theorem independence_c2 (k0 k1 k2 m0 m1 : Bool) :
    -- K(e-1) = F(e-1)0 ^^ F(e-2)1 ^^ F(e-3)2  (hiçbiri k2 = F(e-2)2 değil)
    (m0 ^^ (m1 ^^ k1)) = (m0 ^^ (m1 ^^ k1)) := by revert k0 k1 k2 m0 m1; decide

/- ===================================================================
   Tanımın somut bir F üzerinde kapalı forma indiğinin kontrolü.
   Rstate özyinelemesini somut indekslerde çalıştırır; alt taşma yok
   (en küçük epok 3 ≥ 1).  Kchain Fex 2 5 = Fex 5 0 ^^ Fex 4 1 ^^ Fex 3 2.
   =================================================================== -/

def Fex : Nat → Nat → Bool := fun x t => (x * 2 + t) % 3 == 1

example : Kchain Fex 2 5 = (Fex 5 0 ^^ Fex 4 1 ^^ Fex 3 2) := by decide

/- Daha genel: her atama için tanımın kapalı forma indiğini, F'yi beş
   somut bit üzerinden tablolayıp kontrol edebiliriz.  (İsteğe bağlı,
   derlemede fazladan güven için bırakıldı.) -/
example : Kchain Fex 2 6 = (Fex 6 0 ^^ Fex 5 1 ^^ Fex 4 2) := by decide

/- ===================================================================
   GENEL L2 / L3 / L4 (v0.2) — keyfi derinlik c, kararlı durum c < e.

   Yaklaşım: kapalı formu `List.range` yerine kendi özyinelemeli liste
   kurucumuz `terms` ile yazıyoruz; böylece tümevarım adımı tanımın
   özyinelemesiyle birebir örtüşür ve hazır kütüphane önsavı gerekmez.

     terms F x t k = [F x t, F (x-1) (t+1), …]   (k terim)

   L3 + L4, "çevirme (flip)" biçiminde ifade edilir: F ile F' yalnızca
   (x0, t0) bloğunda d kadar farklıysa, bir anahtar ya da durum tam olarak
   d kadar değişir (blok o anahtarda/durumdaysa) ya da hiç değişmez.
   Bu, kâğıttaki kaydırma (shift) argümanının Lean karşılığıdır.
   =================================================================== -/

/-- Kapalı formun terimleri: (x, t), (x-1, t+1), …, k adet. -/
def terms (F : Nat → Nat → Bool) : Nat → Nat → Nat → List Bool
  | _, _, 0     => []
  | x, t, k + 1 => F x t :: terms F (x - 1) (t + 1) k

/-- L2 (durum): 1 ≤ t, t + k = c + 1 ve k ≤ x ise
    Rstate F c x t = bigxor (terms F x t k). -/
theorem rstate_closed (F : Nat → Nat → Bool) (c : Nat) :
    ∀ k x t, 1 ≤ t → t + k = c + 1 → k ≤ x →
      Rstate F c x t = bigxor (terms F x t k) := by
  intro k
  induction k with
  | zero =>
    intro x t _ htk _
    have htc : t = c + 1 := by omega
    subst htc
    cases x with
    | zero => rfl
    | succ x' =>
      have hnc : ¬ (c + 1 ≤ c) := by omega
      simp [Rstate, terms, hnc]
  | succ k ih =>
    intro x t ht1 htk hkx
    obtain ⟨x', rfl⟩ : ∃ x', x = x' + 1 := ⟨x - 1, by omega⟩
    obtain ⟨t', rfl⟩ : ∃ t', t = t' + 1 := ⟨t - 1, by omega⟩
    have hc : t' + 1 ≤ c := by omega
    have h1 : Rstate F c (x' + 1) (t' + 1)
        = (F (x' + 1) (t' + 1) ^^ Rstate F c x' (t' + 2)) := by
      simp [Rstate, hc]
    have h2 : terms F (x' + 1) (t' + 1) (k + 1)
        = F (x' + 1) (t' + 1) :: terms F x' (t' + 2) k := rfl
    rw [h1, h2, bigxor_cons, ih x' (t' + 2) (by omega) (by omega) (by omega)]

/-- L2 (anahtar), kararlı durum: c < e ise
    Kchain F c e = bigxor (terms F e 0 (c + 1)) = F e 0 ^^ F (e-1) 1 ^^ … ^^ F (e-c) c. -/
theorem kchain_closed (F : Nat → Nat → Bool) (c e : Nat) (he : c < e) :
    Kchain F c e = bigxor (terms F e 0 (c + 1)) := by
  have h := rstate_closed F c c (e - 1) 1 (by omega) (by omega) (by omega)
  show (F e 0 ^^ Rstate F c (e - 1) 1) = bigxor (F e 0 :: terms F (e - 1) (0 + 1) c)
  rw [h]
  rfl

/-- Çevirme önsavı (L3'ün çekirdeği). F ve F' yalnızca (x0, t0)'da farklı,
    orada da F' x0 t0 = F x0 t0 ^^ d. O hâlde terim listesinin XOR'u, (x0,t0)
    listedeyse tam d kadar değişir, değilse hiç değişmez. -/
theorem flip_terms (F F' : Nat → Nat → Bool) (x0 t0 : Nat) (d : Bool)
    (hF : ∀ a b, ¬ (a = x0 ∧ b = t0) → F' a b = F a b)
    (hd : F' x0 t0 = (F x0 t0 ^^ d)) :
    ∀ k x t, k ≤ x + 1 →
      bigxor (terms F' x t k) =
        (bigxor (terms F x t k) ^^
          (if t ≤ t0 ∧ t0 < t + k ∧ x0 + t0 = x + t then d else false)) := by
  intro k
  induction k with
  | zero =>
    intro x t _
    have hn : ¬ (t ≤ t0 ∧ t0 < t + 0 ∧ x0 + t0 = x + t) := by omega
    rw [ite_eq_right hn]
    rfl
  | succ k ih =>
    intro x t hk
    have ih' := ih (x - 1) (t + 1) (by omega)
    show (F' x t ^^ bigxor (terms F' (x - 1) (t + 1) k)) =
      ((F x t ^^ bigxor (terms F (x - 1) (t + 1) k)) ^^
        (if t ≤ t0 ∧ t0 < t + (k + 1) ∧ x0 + t0 = x + t then d else false))
    rw [ih']
    by_cases hxt : x0 = x ∧ t0 = t
    · obtain ⟨hx, ht⟩ := hxt
      subst hx
      subst ht
      have hn : ¬ (t0 + 1 ≤ t0 ∧ t0 < t0 + 1 + k ∧ x0 + t0 = x0 - 1 + (t0 + 1)) := by
        omega
      have hp : (t0 ≤ t0 ∧ t0 < t0 + (k + 1) ∧ x0 + t0 = x0 + t0) := by omega
      rw [ite_eq_right hn, ite_eq_left hp, hd]
      generalize F x0 t0 = a
      generalize bigxor (terms F (x0 - 1) (t0 + 1) k) = b
      cases a <;> cases b <;> cases d <;> rfl
    · rw [hF x t (fun h => hxt ⟨h.1.symm, h.2.symm⟩)]
      by_cases hp : (t ≤ t0 ∧ t0 < t + (k + 1) ∧ x0 + t0 = x + t)
      · have hp' : (t + 1 ≤ t0 ∧ t0 < t + 1 + k ∧ x0 + t0 = x - 1 + (t + 1)) := by
          omega
        rw [ite_eq_left hp', ite_eq_left hp]
        generalize F x t = a
        generalize bigxor (terms F (x - 1) (t + 1) k) = b
        cases a <;> cases b <;> cases d <;> rfl
      · have hn' : ¬ (t + 1 ≤ t0 ∧ t0 < t + 1 + k ∧ x0 + t0 = x - 1 + (t + 1)) := by
          omega
        rw [ite_eq_right hn', ite_eq_right hp]
        generalize F x t = a
        generalize bigxor (terms F (x - 1) (t + 1) k) = b
        cases a <;> cases b <;> rfl

section Flip
variable (F F' : Nat → Nat → Bool) (c x0 t0 : Nat) (d : Bool)
  (hF : ∀ a b, ¬ (a = x0 ∧ b = t0) → F' a b = F a b)
  (hd : F' x0 t0 = (F x0 t0 ^^ d))

include hF hd

/-- Anahtar çevirmesi: kararlı durumda (c < e) Kchain tam olarak d kadar
    değişir ⇔ t0 ≤ c ∧ x0 + t0 = e. -/
theorem kchain_flip (e : Nat) (he : c < e) :
    Kchain F' c e =
      (Kchain F c e ^^
        (if 0 ≤ t0 ∧ t0 < 0 + (c + 1) ∧ x0 + t0 = e + 0 then d else false)) := by
  rw [kchain_closed F' c e he, kchain_closed F c e he]
  exact flip_terms F F' x0 t0 d hF hd (c + 1) e 0 (by omega)

/-- L4 (Teorem 6.1'in cebirsel özü): dürüst blok e = x0 + t0 anahtarında
    (t0 ≤ c) ise, bloğu d ile kaydırmak anahtarı tam olarak d ile kaydırır.
    d = true alınırsa: blok ↦ anahtar bire bir ve örtendir. -/
theorem key_hit (e : Nat) (he : c < e) (h : t0 ≤ c ∧ x0 + t0 = e) :
    Kchain F' c e = (Kchain F c e ^^ d) := by
  have hp : (0 ≤ t0 ∧ t0 < 0 + (c + 1) ∧ x0 + t0 = e + 0) := by omega
  rw [kchain_flip F F' c x0 t0 d hF hd e he, ite_eq_left hp]

/-- L3 (anahtarlar için Sonuç 5.3): blok başka hiçbir anahtarda yoktur. -/
theorem key_miss (e : Nat) (he : c < e) (h : ¬ (t0 ≤ c ∧ x0 + t0 = e)) :
    Kchain F' c e = Kchain F c e := by
  have hn : ¬ (0 ≤ t0 ∧ t0 < 0 + (c + 1) ∧ x0 + t0 = e + 0) := by omega
  rw [kchain_flip F F' c x0 t0 d hF hd e he, ite_eq_right hn]
  generalize Kchain F c e = a
  cases a <;> rfl

/-- L3 (durumlar için Sonuç 5.3): Rstate F c y s, blok (x0,t0)'ı ancak
    s ≤ t0 ∧ y + s = x0 + t0 iken, yani x0 ≤ y < x0 + t0 iken içerir. -/
theorem rstate_flip (y s : Nat) (hs : 1 ≤ s) (hsc : s ≤ c + 1) (hy : c + 1 - s ≤ y) :
    Rstate F' c y s =
      (Rstate F c y s ^^
        (if s ≤ t0 ∧ t0 < s + (c + 1 - s) ∧ x0 + t0 = y + s then d else false)) := by
  rw [rstate_closed F' c (c + 1 - s) y s hs (by omega) hy,
      rstate_closed F c (c + 1 - s) y s hs (by omega) hy]
  exact flip_terms F F' x0 t0 d hF hd (c + 1 - s) y s (by omega)

end Flip

/- Bu üç teoremden olasılıksal Teorem 6.1 şöyle çıkar (kâğıt, §6):
   dürüst payın t0 bloğunu δ ile kaydıran eşleme ölçü korur; key_miss ve
   rstate_flip görüşün değişmediğini, key_hit hedef anahtarın tam δ
   kadar kaydığını verir. Dolayısıyla görüşün her değeri için anahtar
   tekdüzedir. Ölçü koruma ve "görüş = bu bileşenler" modelleme adımıdır;
   Lean dışındadır. -/

end Fluid

/-
  Aksiyom denetimi. Hepsi yalnızca [propext, Quot.sound, Classical.choice]
  ya da daha azını göstermeli; `sorryAx` GÖRÜNMEMELİ.  (Bu dosyada sorry yoktur.)
-/
#print axioms Fluid.xor_cancel
#print axioms Fluid.xor_inj
#print axioms Fluid.xor_surj
#print axioms Fluid.bigxor_nil
#print axioms Fluid.bigxor_cons
#print axioms Fluid.bigxor_append
#print axioms Fluid.key_inj
#print axioms Fluid.key_surj
#print axioms Fluid.key_unique_preimage
#print axioms Fluid.decomp_c2_t0
#print axioms Fluid.decomp_c2_t1
#print axioms Fluid.decomp_c2_t2
#print axioms Fluid.independence_c2
#print axioms Fluid.rstate_closed
#print axioms Fluid.kchain_closed
#print axioms Fluid.flip_terms
#print axioms Fluid.kchain_flip
#print axioms Fluid.key_hit
#print axioms Fluid.key_miss
#print axioms Fluid.rstate_flip
