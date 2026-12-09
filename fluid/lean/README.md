# Fluid: Lean 4 proofs (L1, L2, L3, L4; v0.3)

The algebraic core of the formal model of Fluid Layered Key Establishment.
Mathlib is **not** needed (no imports, compiles in seconds). Lemma, construction and
theorem numbers below refer to the paper `../fluid_layered_key_establishment_v0_6_en.pdf`
(Turkish edition `../akiskan_katmanli_model_v0_6.pdf`).

RESEARCH CODE; not for production use.

## Status

**Compiles with Lean 4.36.0** (9 December 2026, `elan default stable`). No errors and no
warnings. The `#print axioms` report shows no `sorryAx`; the file contains no `sorry`.

| Theorems | Axioms used |
|---|---|
| `xor_*`, `bigxor_*`, `key_inj`, `key_surj`, `key_unique_preimage`, `decomp_c2_*`, `independence_c2` | none |
| `rstate_closed`, `kchain_closed` | `propext`, `Quot.sound` |
| `flip_terms`, `kchain_flip`, `key_hit`, `key_miss`, `rstate_flip` | `propext`, `Classical.choice`, `Quot.sound` |

These are Lean's three standard axioms; they come in through `omega` and `by_cases`.

## The error found by the first build (Fluid Correction 7)

The v0.2 file was written without a compiler. The first build produced 24 errors with
three root causes:

1. **Operator precedence.** In Lean 4, `^^` (precedence 33) binds more loosely than `=`
   (precedence 50). Ten statements written without parentheses were therefore parsed
   differently from what was intended: `(x ^^ y) ^^ y = x` meant `(x ^^ y) ^^ (y = x)`
   to Lean. Three of them (`xor_cancel`, `xor_surj`, `key_surj`) were proved without
   error under that wrong reading, so the "compiled" theorem did not say what the paper
   says. Ten statements were parenthesised: `xor_cancel`, `xor_inj`, `xor_surj`,
   `bigxor_cons`, `bigxor_append`, `key_inj`, `key_surj`, `decomp_c2_t0`, `decomp_c2_t1`,
   `decomp_c2_t2`.
2. **The `exists!` notation** is not in core Lean (it comes from Mathlib). The eleventh
   statement, `key_unique_preimage`, was written out explicitly:
   `exists b, (b ^^ q) = z /\ forall b', (b' ^^ q) = z -> b' = b`.
3. **Section variables.** Current Lean does not add section hypotheses to a theorem when
   they appear only in its proof. `include hF hd` was added to the Flip section.

The statements of the general L2, L3 and L4 theorems (`rstate_closed`, `kchain_closed`,
`flip_terms`, `kchain_flip`, `key_hit`, `key_miss`, `rstate_flip`) were parenthesised
from the start and **did not change**; only their tactics were fixed (`revert` before
`decide`, `omega` in the base case of `rstate_closed`, the direction of an equality in
`flip_terms`, `ite_eq_left`/`ite_eq_right` instead of `if_pos`/`if_neg`).

Lesson: the Python mirror (`../check/lean_mirror.py`) tests the intended statement, not
the statement Lean actually parsed. Only the compiler can tell whether the two agree.

## Building

```sh
lean Fluid.lean
```

The output is the axiom report only; there must be no error or warning lines. If Lean is
not installed:

```sh
brew install elan-init
elan default stable
```

## Contents

| Name | Counterpart | Method |
|---|---|---|
| `xor_cancel`, `xor_inj`, `xor_surj` | L1: the XOR group (Lemma 2.2) | `cases <;> rfl` |
| `bigxor`, `bigxor_append` | Concatenation homomorphism (Lemma 2.4) | induction + `cases` |
| `Rstate`, `Kchain` | The chain (Construction 5.1) | definition |
| `key_inj`, `key_surj`, `key_unique_preimage` | Core of L4 (consequence of Theorem 6.1) | from L1 |
| `decomp_c2_t0/t1/t2` | L2 decomposition, c=2 | `revert` + `decide` |
| `independence_c2` | L3 independence, an instance | `revert` + `decide` |
| `example ... Kchain Fex ...` | the definition reduces to the closed form | `decide` |
| `terms`, `rstate_closed`, `kchain_closed` | L2 in general (any `c`, steady state `c < e`) | induction + `omega` |
| `flip_terms`, `kchain_flip`, `key_hit`, `key_miss`, `rstate_flip` | L3 and L4 in general | induction + `omega` |

The statements of the general theorems were also tested in 754 000 cases with
`../check/lean_mirror.py`, an exact mirror of Lean's truncated `Nat` subtraction.

Note: `decomp_c2_t0` and `independence_c2` have the form `X = X`; the independence
result with content is the general pair `key_miss` and `rstate_flip`.
