# Reference protocol (v0.5)

This is research code and is not for production use (it is not constant time and has no side-channel protection).

The paper is `../fluid_layered_key_establishment_v0_5_en.pdf` (Turkish edition
`../akiskan_katmanli_model_v0_5.pdf`); numbers in the code refer to it. On a real
path the prototype signs messages M1 and M2 of the paper: the receiver signs the
ephemeral public key, the sender signs the ciphertext with the masked share
(Correction 10 of the paper).

| File | Contents |
|---|---|
| `fluid_proto.py` | Chain, path and hub channels, MAC, commit rule, log, fork detection, revocation, audit, threshold Shamir, ramp sharing over GF(2^8), binding of paths to families from an allocation |
| `mlkem.py` | ML-KEM (FIPS 203) 512/768/1024, `hashlib` only; NIST ACVP 240/240 |
| `oqs_components.py` | liboqs wrapper: FrodoKEM-976-SHAKE, sntrup761, HQC-3, Classic-McEliece-460896 |
| `hashsig.py` | Lamport + Merkle stateful hash-based signature, `hashlib` only |
| `test_scenarios.py` | 21 scenario tests |
| `interop_kyberpy.py` | Cross-test of `mlkem.py` against kyber-py |

Copy pairs: `mlkem.py`, `hashsig.py` and `oqs_components.py` are byte-identical copies
of the files with the same names in `../../rhei/`. Change them there and copy them here.

## Running

The real liboqs components need liboqs 0.16.0 and the virtual environment at the
repository root (setup in `../../rhei/README.md`).

| Command (inside `fluid/proto/`) | Expected |
|---|---|
| `../../.venv/bin/python test_scenarios.py` | 21 `[PASS]`, liboqs paths real (2.5 to 4 minutes) |
| `FLUID_IDEAL=1 python3 test_scenarios.py` | 21 `[PASS]` without liboqs, liboqs families ideal |
| `python3 ../check/ramp_rank.py` | `RAMP CHECKS PASSED` (rank checks of the ramp variant) |
| `python3 -I ../check/mlkem_acvp.py ../check/acvp .` | `TOTAL 240/240` (official NIST vectors) |
| `python3.11 interop_kyberpy.py` (a Python with kyber-py) | 25/25 three times per row |

The allocation scenario imports `../../hndl/hndl.py` (pure Python).

Without `FLUID_IDEAL=1`, importing `fluid_proto.py` raises an `ImportError` when
liboqs-python is missing: real components are never replaced silently. With
`FLUID_IDEAL=1` the liboqs families become ideal channels; ML-KEM stays real.

Real components: ML-KEM path channels (`mlkem.py`); FrodoKEM-976-SHAKE, sntrup761,
HQC-3 and Classic-McEliece-460896 path channels (liboqs 0.16.0); hash-based
signatures, MAC, Shamir and ramp sharing.
Abstract components: a family without an implementation (for example an isogeny slot)
is an ideal channel; the log (a local list); the network.
