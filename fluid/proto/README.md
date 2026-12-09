# Reference protocol (v0.5.2)

This is research code and is not for production use (it is not constant time and has no side-channel protection).

The paper is `../fluid_layered_key_establishment_v0_5_en.pdf` (Turkish edition
`../akiskan_katmanli_model_v0_5.pdf`); numbers in the code refer to it. On a real
path the prototype signs messages M1 and M2 of the paper: the receiver signs the
ephemeral public key, the sender signs the ciphertext with the masked share
(Correction 10 of the paper). A real path costs four one-time signatures per epoch,
two for each party (one M1 as receiver, one M2 as sender); an ideal path costs two.
A `hashsig.Signer` of height 7 has 128 one-time keys; when a signer is exhausted the
exchange aborts with the state unchanged.

| File | Contents |
|---|---|
| `fluid_proto.py` | Chain, path and hub channels, MAC, commit rule, log, fork detection, revocation, audit, threshold Shamir, ramp sharing over GF(2^8), binding of paths to families from an allocation |
| `mlkem.py` | ML-KEM (FIPS 203) 512/768/1024, `hashlib` only; NIST ACVP 240/240 |
| `oqs_components.py` | liboqs wrapper: FrodoKEM-976-SHAKE, sntrup761, HQC-3, Classic-McEliece-460896 |
| `hashsig.py` | Lamport + Merkle stateful hash-based signature, `hashlib` only |
| `test_scenarios.py` | 25 scenario tests |
| `interop_kyberpy.py` | Cross-test of `mlkem.py` against kyber-py |

Copy pairs: `mlkem.py`, `hashsig.py` and `oqs_components.py` are byte-identical copies
of the files with the same names in `../../rhei/`. Change them there and copy them here.

## Running

The real liboqs components need liboqs 0.16.0 and the virtual environment at the
repository root (setup in `../../rhei/README.md`).

| Command (inside `fluid/proto/`) | Expected |
|---|---|
| `../../.venv/bin/python test_scenarios.py` | 25 `[PASS]`, liboqs paths real (146 s to 188 s in three runs) |
| `FLUID_IDEAL=1 python3 test_scenarios.py` | 25 `[PASS]` without liboqs, liboqs families ideal |
| `python3 ../check/ramp_rank.py` | `RAMP CHECKS PASSED` (rank, detection and two-sharing checks of the ramp variant) |
| `python3 ../check/view_scope.py` | `VIEW SCOPE CHECKS PASSED` (scope of the view, Correction 12 of the paper) |
| `python3 -I ../check/mlkem_acvp.py ../check/acvp .` | `TOTAL 240/240` (official NIST vectors) |
| `python3.11 interop_kyberpy.py` (a Python with kyber-py) | 25/25 three times per row |

The allocation scenario imports `../../scythe/scythe.py` (pure Python).

Without `FLUID_IDEAL=1`, importing `fluid_proto.py` raises an `ImportError` when
liboqs-python is missing: real components are never replaced silently. With
`FLUID_IDEAL=1` the liboqs families become ideal channels; ML-KEM stays real.
A family name that is not an ML-KEM parameter set, not a liboqs family and not listed
in `IDEAL_FAMILIES` (the isogeny slot) raises a `ValueError`, so a misspelled family
does not become an ideal channel.

Adversary of the simulation: `recorded_paths`, `broken_families`, `hubs`, `tamper`
(a malicious hub), `modify` (a bit flip on a path) and `replace_key` (the ephemeral
public key of a real path is replaced in transit). In the ramp harness
(`run_epoch_ramp`) the `tamper` argument modifies shares in the A to B direction only.
The delivery audit commits to the ciphertext a hub sends on, never to the share
(Correction 13 of the paper); it does not detect a hub that modifies the share, which
the tag catches (Correction 18), and `h` encodes every part with a type byte and its
length (Correction 16).

`run_epoch` returns the whole keys, confirmation pad included, and the fresh material,
because the scenarios compare them. An application would be given only the secret part
of a key (Definition 4.5 of the paper).

Real components: ML-KEM path channels (`mlkem.py`); FrodoKEM-976-SHAKE, sntrup761,
HQC-3 and Classic-McEliece-460896 path channels (liboqs 0.16.0); hash-based
signatures, MAC, Shamir and ramp sharing.
Abstract components: the isogeny slot, which has no implementation and is an ideal
channel in every mode; the channels of the threshold and ramp variants (abstract
authenticated channels); the log (a local list); the network.
