# Reference protocol (v0.6.4)

This is research code and is not for production use (it is not constant time and has no side-channel protection).

The paper is `../fluid_layered_key_establishment_v0_6_en.pdf` (Turkish edition
`../akiskan_katmanli_model_v0_6.pdf`); numbers in the code refer to it. On a real
path the prototype signs messages M1 and M2 of the paper: the receiver signs the
ephemeral public key, the sender signs the ciphertext with the masked share
(Correction 10 of the paper). A real path costs four one-time signatures per epoch,
two for each party (one M1 as receiver, one M2 as sender); an ideal path costs two.
A `hashsig.Signer` of height 7 has 128 one-time keys; when a signer is exhausted the
exchange aborts with the state unchanged.

Since version 0.6 a key block has 96 bytes: 32 (application key), 32 (MAC key) and one
16-byte confirmation pad for each party. Each party writes its own confirmation value to
the log and compares the value of its counterpart with what it computes from its own key
and state (Construction 5.1 of the paper). Since version 0.6.1 the epoch number is part
of the hash input of a confirmation value. A check that fails before the confirmation
aborts the exchange with the state unchanged. A confirmation mismatch does not: each
party takes the step that its own comparison gives (commit, or the lost-epoch step with
zero fresh material), except that a party with a record for the epoch in its name that it
did not write takes the lost-epoch step also when its comparison succeeds. The counters
advance, and `run_epoch` raises `Abort` with a message that names the cause (a mismatch,
such a record, or both) and the parties for which the epoch is lost. The exception has an attribute
`keys` with the key of each party that committed and `None` for a party that lost the
epoch. `read_log` lets a party that did not take part in an exchange take the lost-epoch
step when the log holds a record for its next epoch in the name of A or of B. It
reports every record in the log in the name of the party that the party did not write,
whatever its epoch, and each of them once; `check_fork` lists them all, or those up to an
epoch that the caller gives. A party keeps
the records that it wrote (epoch, session identifier, value); a record in its name that
is not one of them is a record that it did not write, also when it repeats a session
identifier that the party knows. A party that finds such a record in the log for the
epoch of an exchange does not commit that exchange, even if its comparison succeeds
(Definition 4.6 of the paper); the other party decides from its own comparison. The
message does not say which record it was or which cause applies to which party. The session
identifier is a hash of a nonce of each party (128 bits each) and the epoch number; the
`sid` argument of `run_epoch` is the nonce of the initiator, so a caller cannot choose the
identifier.

| File | Contents |
|---|---|
| `fluid_proto.py` | Chain, path and hub channels, MAC, commit rule, log, fork detection, revocation, audit, threshold Shamir, ramp sharing over GF(2^8), sharing of a hub MAC key over the paths, signed hub relay with a commitment to the pad difference and its verdict, binding of paths to families from an allocation |
| `mlkem.py` | ML-KEM (FIPS 203) 512/768/1024, `hashlib` only; NIST ACVP 240/240 |
| `oqs_components.py` | liboqs wrapper: FrodoKEM-976-SHAKE, sntrup761, HQC-3, Classic-McEliece-460896 |
| `hashsig.py` | Lamport + Merkle stateful hash-based signature, `hashlib` only |
| `test_scenarios.py` | 32 scenario tests |
| `interop_kyberpy.py` | Cross-test of `mlkem.py` against kyber-py |

Copy pairs: `mlkem.py`, `hashsig.py` and `oqs_components.py` are byte-identical copies
of the files with the same names in `../../rhei/`. Change them there and copy them here.

## Running

The real liboqs components need liboqs 0.16.0 and the virtual environment at the
repository root (setup in `../../rhei/README.md`).

| Command (inside `fluid/proto/`) | Expected |
|---|---|
| `../../.venv/bin/python test_scenarios.py` | 32 `[PASS]`, liboqs paths real (450 s in one run, with other jobs on the machine) |
| `FLUID_IDEAL=1 python3 test_scenarios.py` | 32 `[PASS]` without liboqs, liboqs families ideal |
| `python3 ../check/ramp_rank.py` | `RAMP CHECKS PASSED` (rank, detection and two-sharing checks of the ramp variant; rank check of the MAC key sharing, Proposition 9.6) |
| `python3 ../check/view_scope.py` | `VIEW SCOPE CHECKS PASSED` (scope of the view, Correction 12 of the paper; one pad per party and lost epochs, Remark 6.9) |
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
public key of a real path is replaced in transit). Test hooks flip one bit of the fresh
material of B: `corrupt_B` (application key), `corrupt_B_pad` (confirmation pad of A)
and `corrupt_B_future` (last block). In the ramp harness
(`run_epoch_ramp`) the `tamper` argument modifies shares in the A to B direction only.
The delivery audit commits to the ciphertext a hub sends on, never to the share
(Correction 13 of the paper); it does not detect a hub that modifies the share, which
the tag catches (Correction 18), and `h` encodes every part with a type byte and its
length (Correction 16).

`run_epoch` returns the whole keys, confirmation pads included, and the fresh material,
because the scenarios compare them. An application would be given only the secret part
of a key (Definition 4.5 of the paper).

Real components: ML-KEM path channels (`mlkem.py`); FrodoKEM-976-SHAKE, sntrup761,
HQC-3 and Classic-McEliece-460896 path channels (liboqs 0.16.0); hash-based
signatures, MAC, Shamir and ramp sharing.
Abstract components: the isogeny slot, which has no implementation and is an ideal
channel in every mode; the channels of the threshold and ramp variants (abstract
authenticated channels); the log (a local list that does not authenticate its records
and has no counterpart field, because it holds the records of one pair; both parties act
inside one function call, and a party compares the value that its counterpart computed,
not a record that it reads from the log); the network.

A `Hub` can be given a `hashsig.Signer`. When A, B and the hub have signers, A signs the
ciphertext that it sends to the hub and the hub signs that ciphertext together with the
one it sends on (Construction 12.7 of the paper). `Hub.pledge()` commits to the XOR of
every pair of pad slices, and `relay_verdict` returns `guilty`, `innocent` or
`no evidence` from the two signed ciphertexts and the list of commitments: it takes the
commitment of the slice that the signatures name, and evidence for a slice without a
commitment is no evidence. Pad slices are numbered in the order of use and not by epoch,
because an aborted exchange consumes a slice; a message that the hub refuses consumes
its slice as well, and the digest of the delivery audit is stored for each slice
(`audit_hub` takes the slice index). The prototype runs the relay from A to B only, and
the label of that direction is part of the commitment and of the signed messages. It
keeps both pads of a hub inside the `Hub` object: the sender reads the counter and the
next pad of the hub, and the receiver decrypts with the pad that the relay returns. So
the rule of Construction 12.7 for the receiver (decrypt with the slice that the
signatures name, and never use that slice or an earlier one again) is not implemented.
A hub
whose signer is exhausted aborts the exchange with the state unchanged. The verdict is
relative to the commitment: a hub that pledged a false difference is found innocent for
the relay that matches the pledge (the tag then fails at the receiver) and guilty for a
faithful relay; the scenario shows both (Proposition 12.8(e) of the paper).

`share_mac_key` and `recover_mac_key` share the MAC key of a hub over the paths with a
threshold (Construction 5.6 of the paper) and are exercised by a scenario of their own.
`run_epoch_threshold` and `run_epoch_ramp` do not use paths and hubs, so the two-way hub
relay of that construction is not run.
