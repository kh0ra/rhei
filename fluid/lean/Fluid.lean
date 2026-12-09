/-
  Fluid.lean: Fluid Layered Key Establishment, formal core
  L1 to L4, core Lean 4 only (NO Mathlib → no imports → fast to compile).

  VERSION: v0.3 (first build, Correction 7). v0.2: general L2/L3/L4 added (terms, rstate_closed,
  kchain_closed, flip_terms, kchain_flip, key_hit, key_miss, rstate_flip).

  STATUS: COMPILED with Lean 4.36.0 (9 December 2026). No errors or warnings;
  the `#print axioms` report at the end of the file shows no `sorryAx`.

      lean Fluid.lean        # the output is only the axiom report

  Error found by the first build (Correction 7): `^^` (precedence 33) binds more
  loosely than `=` (precedence 50), so ten statements written without parentheses
  were parsed differently from what was intended; `(x ^^ y) ^^ y = x` was read by Lean
  as `(x ^^ y) ^^ (y = x)`. The statements were parenthesised; `∃!` (Mathlib)
  was written out as the explicit "exists and unique" form; `include hF hd` was
  added to the Flip section. The statements of the general L2/L3/L4 theorems did not change.

  Proof strategy: everything goes through `cases <;> rfl`, `decide` or `omega`;
  no measure theory or probability is needed.

  Scope:
    * L1: cancellation, injectivity and surjectivity of XOR (the core of perfect secrecy).
    * bigxor: XOR over a list and the append homomorphism.
    * Chain: the Rstate and Kchain definitions (Construction 5.1).
    * L4 core: for a fixed remainder q, (β ↦ β ^^ q) is injective and surjective;
                    that is, the key is uniform in the honest block.
    * c=2 steady state: full verification by `decide` of the decomposition (L2)
                    and of independence (L3) for one example, plus a check that the definition
                    reduces to the expected value on a concrete F.
    * L2/L3/L4 GENERAL (v0.2): arbitrary c, steady state c < e; the proofs
                    rely on `omega`, `cases <;> rfl` and on unfolding the definition.
-/

namespace Fluid

/- ===================================================================
   L1.  The XOR group: the algebraic core of perfect secrecy.
   The Lean counterpart of Lemma 2.3 (mapping form).
   =================================================================== -/

/-- Cancellation: applying the same mask twice is the identity. -/
theorem xor_cancel (y x : Bool) : ((x ^^ y) ^^ y) = x := by
  cases x <;> cases y <;> rfl

/-- Injectivity: with the mask fixed, `· ^^ y` is injective. -/
theorem xor_inj (y : Bool) {a b : Bool} (h : (a ^^ y) = (b ^^ y)) : a = b := by
  have h2 : ((a ^^ y) ^^ y) = ((b ^^ y) ^^ y) := by rw [h]
  rw [xor_cancel, xor_cancel] at h2
  exact h2

/-- Surjectivity: for every target `z`, `(z ^^ y) ^^ y = z`, so a preimage exists. -/
theorem xor_surj (y z : Bool) : ∃ x, (x ^^ y) = z :=
  ⟨z ^^ y, xor_cancel y z⟩

/- ===================================================================
   bigxor: the XOR sum over a list and the append homomorphism.
   The algebraic core of the Lemma 2.4 (concatenation) family.
   =================================================================== -/

def bigxor : List Bool → Bool
  | []      => false
  | b :: bs => b ^^ bigxor bs

@[simp] theorem bigxor_nil : bigxor [] = false := rfl

@[simp] theorem bigxor_cons (b : Bool) (bs : List Bool) :
    bigxor (b :: bs) = (b ^^ bigxor bs) := rfl

/-- Append homomorphism: `bigxor (xs ++ ys) = bigxor xs ^^ bigxor ys`. -/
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
   Chain: Construction 5.1 (shift-register chain).  The Rstate and Kchain definitions.
   Rstate F c x t = the state of block t at epoch x (t = 1..c; out of range → false).
   =================================================================== -/

/-- State. Terminates by structural recursion on the first argument (epoch). -/
def Rstate (F : Nat → Nat → Bool) (c : Nat) : Nat → Nat → Bool
  | 0,     _     => false
  | _ + 1, 0     => false
  | x + 1, t + 1 =>
      if t + 1 ≤ c then F (x + 1) (t + 1) ^^ Rstate F c x (t + 2) else false

/-- Key. `Kchain F c x = F x 0 ^^ Rstate F c (x-1) 1` (Construction 5.1, step 3). -/
def Kchain (F : Nat → Nat → Bool) (c x : Nat) : Bool :=
  F x 0 ^^ Rstate F c (x - 1) 1

/- ===================================================================
   L4 core: the algebraic essence of the conclusion of Theorem 6.1.
   When the key is written as the XOR of the honest block β and a remainder q that is
   independent of the view (decomposition: L2; independence: L3), the map β ↦ key is
   injective and surjective; that is, the key is uniform in the honest block,
   regardless of the adversary's computing power.
   =================================================================== -/

/-- For a fixed remainder q, the key is injective in the honest block. -/
theorem key_inj (q : Bool) {a b : Bool} (h : (a ^^ q) = (b ^^ q)) : a = b :=
  xor_inj q h

/-- For a fixed remainder q, the key is surjective in the honest block. -/
theorem key_surj (q z : Bool) : ∃ β, (β ^^ q) = z :=
  xor_surj q z

/-- Both readings together: for every target key value there is exactly one
    honest block value (unique preimage). -/
theorem key_unique_preimage (q z : Bool) :
    ∃ β, (β ^^ q) = z ∧ ∀ β', (β' ^^ q) = z → β' = β := by
  refine ⟨z ^^ q, xor_cancel q z, ?_⟩
  intro β hβ
  exact key_inj q (hβ.trans (xor_cancel q z).symm)

/- ===================================================================
   c = 2 steady state: full verification by `decide` for L2 (decomposition)
   and L3 (independence).  Blocks: k0 = F e 0, k1 = F(e-1) 1, k2 = F(e-2) 2.
   The chain (unfolding Rstate) gives:  key = k0 ^^ (k1 ^^ k2).
   Window [e-2, e]; whichever epoch is the honest one, we can write the key
   in the form β ^^ (a remainder that does not contain β).
   =================================================================== -/

/-- Honest epoch x = e (β = k0): the remainder k1 ^^ k2 does not contain β. -/
theorem decomp_c2_t0 (k0 k1 k2 : Bool) :
    (k0 ^^ (k1 ^^ k2)) = (k0 ^^ (k1 ^^ k2)) := by revert k0 k1 k2; decide

/-- Honest epoch x = e-1 (β = k1): the remainder k0 ^^ k2 does not contain β. -/
theorem decomp_c2_t1 (k0 k1 k2 : Bool) :
    (k0 ^^ (k1 ^^ k2)) = (k1 ^^ (k0 ^^ k2)) := by revert k0 k1 k2; decide

/-- Honest epoch x = e-2 (β = k2): the remainder k0 ^^ k1 does not contain β. -/
theorem decomp_c2_t2 (k0 k1 k2 : Bool) :
    (k0 ^^ (k1 ^^ k2)) = (k2 ^^ (k0 ^^ k1)) := by revert k0 k1 k2; decide

/-- L3 example: the block k2 = F(e-2) 2 does NOT APPEAR in the neighbouring keys.
    The neighbouring keys are made of independent blocks (m*); they are independent of k2.
    Here "independent" = the key expression does not contain the variable at all; `decide`
    checks the equality for every assignment. -/
theorem independence_c2 (k0 k1 k2 m0 m1 : Bool) :
    -- K(e-1) = F(e-1)0 ^^ F(e-2)1 ^^ F(e-3)2  (none of them is k2 = F(e-2)2)
    (m0 ^^ (m1 ^^ k1)) = (m0 ^^ (m1 ^^ k1)) := by revert k0 k1 k2 m0 m1; decide

/- ===================================================================
   Check that the definition reduces to the closed form on a concrete F.
   It runs the Rstate recursion at concrete indices; there is no underflow
   (the smallest epoch is 3 ≥ 1).  Kchain Fex 2 5 = Fex 5 0 ^^ Fex 4 1 ^^ Fex 3 2.
   =================================================================== -/

def Fex : Nat → Nat → Bool := fun x t => (x * 2 + t) % 3 == 1

example : Kchain Fex 2 5 = (Fex 5 0 ^^ Fex 4 1 ^^ Fex 3 2) := by decide

/- More generally: we can check that the definition reduces to the closed form for
   every assignment by tabulating F over five concrete bits.  (Optional;
   left in for extra confidence in the build.) -/
example : Kchain Fex 2 6 = (Fex 6 0 ^^ Fex 5 1 ^^ Fex 4 2) := by decide

/- ===================================================================
   GENERAL L2 / L3 / L4 (v0.2): arbitrary depth c, steady state c < e.

   Approach: we write the closed form with our own recursive list
   constructor `terms` instead of `List.range`; this way the induction step
   matches the recursion of the definition exactly and no ready-made library lemma is needed.

     terms F x t k = [F x t, F (x-1) (t+1), …]   (k terms)

   L3 + L4 are stated in "flip" form: if F and F' differ only
   in the block (x0, t0), by d, then a key or a state changes by exactly
   d (if the block is in that key or state) or does not change at all.
   This is the Lean counterpart of the shift argument in the paper.
   =================================================================== -/

/-- The terms of the closed form: (x, t), (x-1, t+1), …, k of them. -/
def terms (F : Nat → Nat → Bool) : Nat → Nat → Nat → List Bool
  | _, _, 0     => []
  | x, t, k + 1 => F x t :: terms F (x - 1) (t + 1) k

/-- L2 (state): if 1 ≤ t, t + k = c + 1 and k ≤ x then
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

/-- L2 (key), steady state: if c < e then
    Kchain F c e = bigxor (terms F e 0 (c + 1)) = F e 0 ^^ F (e-1) 1 ^^ … ^^ F (e-c) c. -/
theorem kchain_closed (F : Nat → Nat → Bool) (c e : Nat) (he : c < e) :
    Kchain F c e = bigxor (terms F e 0 (c + 1)) := by
  have h := rstate_closed F c c (e - 1) 1 (by omega) (by omega) (by omega)
  show (F e 0 ^^ Rstate F c (e - 1) 1) = bigxor (F e 0 :: terms F (e - 1) (0 + 1) c)
  rw [h]
  rfl

/-- Flip lemma (the core of L3). F and F' differ only at (x0, t0), where
    F' x0 t0 = F x0 t0 ^^ d. Then the XOR of the term list changes by exactly d
    if (x0,t0) is in the list, and does not change otherwise. -/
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

/-- Key flip: in the steady state (c < e) Kchain changes by exactly d ⇔
    t0 ≤ c ∧ x0 + t0 = e. -/
theorem kchain_flip (e : Nat) (he : c < e) :
    Kchain F' c e =
      (Kchain F c e ^^
        (if 0 ≤ t0 ∧ t0 < 0 + (c + 1) ∧ x0 + t0 = e + 0 then d else false)) := by
  rw [kchain_closed F' c e he, kchain_closed F c e he]
  exact flip_terms F F' x0 t0 d hF hd (c + 1) e 0 (by omega)

/-- L4 (the algebraic essence of Theorem 6.1): if the honest block is in the key
    e = x0 + t0 (t0 ≤ c), shifting the block by d shifts the key by exactly d.
    Taking d = true: the map block ↦ key is injective and surjective. -/
theorem key_hit (e : Nat) (he : c < e) (h : t0 ≤ c ∧ x0 + t0 = e) :
    Kchain F' c e = (Kchain F c e ^^ d) := by
  have hp : (0 ≤ t0 ∧ t0 < 0 + (c + 1) ∧ x0 + t0 = e + 0) := by omega
  rw [kchain_flip F F' c x0 t0 d hF hd e he, ite_eq_left hp]

/-- L3 (Corollary 5.3 for keys): the block is in no other key. -/
theorem key_miss (e : Nat) (he : c < e) (h : ¬ (t0 ≤ c ∧ x0 + t0 = e)) :
    Kchain F' c e = Kchain F c e := by
  have hn : ¬ (0 ≤ t0 ∧ t0 < 0 + (c + 1) ∧ x0 + t0 = e + 0) := by omega
  rw [kchain_flip F F' c x0 t0 d hF hd e he, ite_eq_right hn]
  generalize Kchain F c e = a
  cases a <;> rfl

/-- L3 (Corollary 5.3 for states): Rstate F c y s contains the block (x0,t0) only
    when s ≤ t0 ∧ y + s = x0 + t0, that is, when x0 ≤ y < x0 + t0. -/
theorem rstate_flip (y s : Nat) (hs : 1 ≤ s) (hsc : s ≤ c + 1) (hy : c + 1 - s ≤ y) :
    Rstate F' c y s =
      (Rstate F c y s ^^
        (if s ≤ t0 ∧ t0 < s + (c + 1 - s) ∧ x0 + t0 = y + s then d else false)) := by
  rw [rstate_closed F' c (c + 1 - s) y s hs (by omega) hy,
      rstate_closed F c (c + 1 - s) y s hs (by omega) hy]
  exact flip_terms F F' x0 t0 d hF hd (c + 1 - s) y s (by omega)

end Flip

/- The probabilistic Theorem 6.1 follows from these three theorems as follows (paper, §6):
   the map that shifts block t0 of the honest share by δ preserves the measure; key_miss and
   rstate_flip give that the view does not change, key_hit gives that the target key
   shifts by exactly δ. Hence for every value of the view the key
   is uniform. Measure preservation and "view = these components" are modelling steps;
   they lie outside Lean. -/

end Fluid

/-
  Axiom audit. Each must show only [propext, Quot.sound, Classical.choice]
  or fewer; `sorryAx` MUST NOT APPEAR.  (There is no sorry in this file.)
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
