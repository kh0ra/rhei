# Rhei v0.3: a dialectic KEM with an adaptive threshold

RESEARCH CODE; not for production use (not constant time, no side-channel protection).

Version 0.3 adds optional share weights (a family may carry several shares or none),
the weighted threshold rule, and the conditions under which the authority board yields
unique and existing bulletins. With the default unit weights the ciphertexts and keys
are those of version 0.2, byte for byte.
It also gives what can be said in the quantum random oracle model: a bound for the
chosen-ciphertext variant with a fixed decoder, derived from a published theorem, which
covers the decoder as specified only when no component can fail to decapsulate. The
general case is open, and the bound is too weak to give a security level: with a
192-bit shared secret among the unbroken components it is already empty at about 2^20
queries of each kind.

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
| `check/qrom_decoder.py` | Compares the specified CCA decoder (every set of skipped components) with the fixed decoder of the quantum random oracle statement, with and without a failing component; evaluates the size of the bound |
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
| `python3 check/weighted_rules.py [hndl directory]` | WEIGHTED RULE CHECKS PASSED (about 20 s; the coverage is cross-checked against `../hndl/hndl.py` unless another directory is given) |
| `python3 check/cca_simulator.py` | CCA SIMULATOR CHECKS PASSED |
| `python3 check/board_rules.py` | BOARD RULE CHECKS PASSED |
| `python3 check/qrom_decoder.py` | QROM DECODER CHECKS PASSED (about 30 s; the pinned counts assume the `random` stream of CPython 3.9 or later) |
| `RHEI_IDEAL=1 python3 test_rhei.py` | without liboqs: ALL TESTS PASSED (1 real, 5 ideal) |

Real: ML-KEM-768 (`mlkem.py`), FrodoKEM-976-SHAKE, sntrup761, HQC-3 and
Classic-McEliece-460896 (liboqs 0.16.0), the signatures, Shamir. Ideal (abstract): the
isogeny slot. Without `RHEI_IDEAL=1` the tests fail on purpose when liboqs is missing;
real components are never skipped silently.
