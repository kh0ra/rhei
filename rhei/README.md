# Rhei v0.3.1: a dialectic KEM with an adaptive threshold

RESEARCH CODE; not for production use (not constant time, no side-channel protection).

Version 0.3 adds optional share weights (a family may carry several shares or none),
the weighted threshold rule, and the conditions under which the authority board yields
unique and existing bulletins. With the default unit weights the ciphertexts and keys
are those of version 0.2, byte for byte.
Version 0.3.1 extends what the paper says in the quantum random oracle model. There are
two bounds for the chosen-ciphertext variant with a fixed decoder, derived from
published theorems, and a bound for the decoder as specified that also holds when
components can fail to decapsulate. All of them are for a finite set of contexts fixed
in advance and for unit weights. With the mask function modelled as a random oracle the
first term of the bounds is empty at realistic query counts; with the mask assumed to be
pseudorandom the bounds say something (the paper's example, at 2^28 oracle queries of
each kind and 2^20 decapsulation queries: 2^-94 + 2^68.4 delta when the advantages
against the components are zero, and 2^-29 when each of them is 2^-128, because they
enter under a square root). The search for minimal sets of families no longer walks
every subset (Correction 14). The file names keep `v0_3`.

| File | Contents |
|---|---|
| `rhei_v0_3_en.pdf` / `.tex` | Definitions, algorithms, theorems and proofs |
| `rhei_v0_3.pdf` / `.tex` | The same paper in Turkish |
| `rhei.py` | Prototype: Shamir + component KEMs (CPA and CCA variants, optional share weights), signed bulletins, threshold rules |
| `oqs_components.py` | liboqs component wrapper and the deterministic randomness context |
| `test_rhei.py` | Tests and a 600-epoch simulation |
| `check/kat_oqs.py` | Checks the liboqs components against the official KAT vectors |
| `check/threshold_rules.py` | Exhaustive check of the threshold rule theorems on small portfolios |
| `check/weighted_rules.py` | Exhaustive check of the weighted threshold rule, the decoder over families, and byte identity of unit weights with v0.2 |
| `check/cca_simulator.py` | Randomised check that CCA decapsulation can be simulated without secret keys |
| `check/board_rules.py` | Exhaustive check of the board arithmetic (unique and existing bulletins, N >= 3f + 1) |
| `check/qrom_decoder.py` | Compares the specified CCA decoder (every set of skipped components) with the fixed decoder of the quantum random oracle statement, with and without a failing component; checks that a search with the secret keys opens every ciphertext on which the decoders differ, and that the shares determine the coefficients of the sharing; evaluates the size of the bounds |
| `check/kat/` | Vector digests and their sources (`SOURCES.md`) |
| `mlkem.py`, `hashsig.py` | Real ML-KEM (FIPS 203) and hash-based signatures |

## Setup

liboqs 0.16.0 and a virtual environment at the repository root are required:

```sh
brew install liboqs
python3 -m venv .venv
.venv/bin/python -m pip install liboqs-python
```

## Running

| Command (inside `rhei/`) | Expected |
|---|---|
| `../.venv/bin/python test_rhei.py` | ALL TESTS PASSED (5 real components, 1 ideal) |
| `../.venv/bin/python check/kat_oqs.py` | TOTAL 310/310 |
| `python3 check/threshold_rules.py` | THRESHOLD RULE CHECKS PASSED |
| `python3 check/weighted_rules.py [scythe directory]` | WEIGHTED RULE CHECKS PASSED (about 20 s; the coverage is cross-checked against `../scythe/scythe.py` unless another directory is given) |
| `python3 check/cca_simulator.py` | CCA SIMULATOR CHECKS PASSED |
| `python3 check/board_rules.py` | BOARD RULE CHECKS PASSED |
| `python3 check/qrom_decoder.py` | QROM DECODER CHECKS PASSED (about 30 s; the pinned counts assume the `random` stream of CPython 3.9 or later) |
| `RHEI_IDEAL=1 python3 test_rhei.py` | without liboqs: ALL TESTS PASSED (1 real, 5 ideal) |

Real: ML-KEM-768 (`mlkem.py`), FrodoKEM-976-SHAKE, sntrup761, HQC-3 and
Classic-McEliece-460896 (liboqs 0.16.0), the signatures, Shamir. Ideal (abstract): the
isogeny slot. Without `RHEI_IDEAL=1` the tests fail on purpose when liboqs is missing;
real components are never skipped silently.
