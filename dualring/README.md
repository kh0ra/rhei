# The dual-ring core v0.1.1: one secret in two opposed rings

This is research material and is not for production use. The note defines a problem
and proves elementary facts about it. It makes no hardness claim and proposes no
parameters.

| File | Contents |
|---|---|
| `dualring_v0_1_en.pdf` / `.tex` | The note: definitions, what follows from them, the verdict and the open problems |
| `dualring_v0_1.pdf` / `.tex` | The same note in Turkish |
| `check/dual_ring.py` | Checks the algebra on toy parameters (pure Python) |

## Running

| Command (from the repository root) | Expected |
|---|---|
| `python3 dualring/check/dual_ring.py` | last line `DUAL RING CHECKS PASSED` (about 5 s) |

## The note in short

"One secret in two rings with opposed algebra" has two readings.

- A common secret, visible in both rings, is a weakest link: it is at most as hard to
  find as in the easier ring. In the mixed form, where one side is a code ring and the
  other a lattice ring, whoever solves the code side has the lattice secret by linear
  algebra, because a sparse error shows where the equations are exact. This holds even
  when the two sides of the secret are independent, as long as the error is common.
- A glued secret lives in the product of the two rings and each ring sees a
  projection. Telling samples from noise needs only one projection. Each projection
  alone is as hard as the plain problem of its ring, but the two projections are
  dependent: both show the secret modulo the ideal that the two polynomials generate
  over the integers, and on the toy pairs they share 6 to 7 of 14 to 17 bits. Whether
  anything survives the fall of one ring is open.

For the purpose of the project, protection against the fall of one algebraic structure,
the glued form can at best do what a combiner with independent keys (Rhei) already does
without a new assumption, and the literature has a single-secret problem with a proof
of that kind (middle-product learning with errors). The note lists what is open; every
hardness question is.

Version 0.1.1 corrects four errors of version 0.1 that an independent review found on
the day the note was written; the release notes at the top of the note list them. The
file names keep `v0_1`.
