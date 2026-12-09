# The dual-ring core v0.1.3: one secret in two opposed rings

This is research material and is not for production use. The note defines a problem
and proves elementary facts about it. It proves no absolute hardness statement, only
that each projection alone is as hard as the plain problem of its ring when the
coefficients of the secret and of the errors are independent, and proposes no
parameters.

| File | Contents |
|---|---|
| `dualring_v0_1_en.pdf` / `.tex` | The note: definitions, what follows from them, the verdict and the open problems |
| `dualring_v0_1.pdf` / `.tex` | The same note in Turkish |
| `check/dual_ring.py` | Checks the algebra on toy parameters (pure Python) |

## Running

| Command (from the repository root) | Expected |
|---|---|
| `python3 dualring/check/dual_ring.py` | last line `DUAL RING CHECKS PASSED` (about 6 s) |

## The note in short

"One secret in two rings with opposed algebra" has two readings.

- A common secret, visible in both rings, is a weakest link: it is at most as hard to
  find as in the easier ring. In the mixed form, where one side is a code ring and the
  other a lattice ring, whoever solves the code side learns where the errors are. The
  lattice secret then follows by linear algebra: usually from one sample when the
  secret is common, from two samples when its two sides are independent, and from one
  sample up to the signs of the error, that is, at most 2^w candidates for an error of
  weight w and usually a single one when the lattice secret is small.
- A glued secret lives in the product of the two rings and each ring sees a
  projection. Telling samples from noise needs only one projection. When the
  coefficients of the secret and of the errors are independent, each projection alone
  is as hard as the plain problem of its ring. But the two projections of a small
  secret are dependent: both show it modulo the ideal that the two polynomials
  generate over the integers, a ring that always has more than one element (17 and 9
  elements on the toy pairs, 240 bits for the exponents 512 and 761), and on the toy
  pairs they share 6 to 7 of 14 to 17 bits. After one ring has fallen, the other faces
  the problem of its ring with a secret and errors of reduced entropy (about two
  thirds remain for the exponents 512 and 761); whether it holds is open.

For the purpose of the project, protection against the fall of one algebraic structure,
the glued form can at best do what a combiner with independent keys (Rhei) already does
without a new assumption, and the literature has a single-secret problem with a proof
of that kind (middle-product learning with errors).

Three independent reviews on the day the note was written found eight things to
correct, two of them in sentences that an earlier correction had added; the release
notes at the top of the note list them. The file names keep `v0_1`.
