# The dual-ring core v0.1: one secret in two opposed rings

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
| `python3 dualring/check/dual_ring.py` | last line `DUAL RING CHECKS PASSED` (about 2 s) |

## The note in short

"One secret in two rings with opposed algebra" has two readings, and they behave in
opposite ways.

- A common secret, visible in both rings, is a weakest link: it is at most as hard to
  find as in the easier ring. In the mixed form, where one side is a code ring and the
  other a lattice ring, the code side shows the support of the secret.
- A glued secret lives in the product of the two rings and each ring sees a
  projection. Telling samples from noise needs only one projection; rebuilding the
  secret is done by solving both. One projection leaves part of a small secret
  undetermined, and the note counts how much.

For the purpose of the project, protection against the fall of one algebraic structure,
the glued form does what a combiner with independent keys does (Rhei), which needs no
new assumption. The note lists what is open; every hardness question is.
