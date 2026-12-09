# rhei-kem: the Rhei KEM combiner in Rust

Research code: not audited, not for production use. It is not a constant-time
implementation as a whole; only this crate's own handling of secret values is written
without secret-dependent branches, secret-indexed memory access and early exits. The
section "Security scope" says exactly what that covers and what it does not.

This crate ports the KEM layer of Rhei v0.2 from the Python reference `rhei/rhei.py`
(paper: `rhei/rhei_v0_2_en.tex`). The Python code is the specification; byte-for-byte
interoperability with it is the acceptance test, and it holds in both directions (see
"Interoperability").

## What is implemented

| Module | Contents | Python counterpart |
|---|---|---|
| `src/encoding.rs` | `Item`, `encode`, `shake`, `sha3`, `ShakeStream` | `encode`, `shake`, `sha3`, `ShakeStream` |
| `src/shamir.rs` | `gf_mul`, `gf_inv`, `split`, `recover` over GF(2^8) | `_gmul`, `_ginv`, `shamir_split`, `shamir_recover` |
| `src/oqs.rs` | `Component`: key generation, encapsulation, decapsulation and derandomised encapsulation through liboqs | `OQSComponent`, `MLKEMComponent`, `deterministic_rng` |
| `src/lib.rs` | CPA core `encaps` / `decaps`; CCA variant `cca_encrypt`, `cca_encaps`, `cca_decaps` | `rhei_encaps`, `rhei_decaps`, `rhei_cca_encrypt`, `rhei_cca_encaps`, `rhei_cca_decaps` |

- Encoding: every hash input is a type tag (`b`, `i`, `s`, `l`), an 8 byte big-endian
  length and the body; integers in decimal ASCII, strings in UTF-8, lists recursively.
  Items are streamed into the hasher, so no temporary buffer holds secret inputs.
- Shamir: field polynomial 0x11B, the share of component `i` (0-based) sits at `x = i + 1`.
- Components: ML-KEM-768, FrodoKEM-976-SHAKE, sntrup761, HQC-3 and
  Classic-McEliece-460896 (`oqs::COMPONENTS`), in any subset and any order (at most 255).
  The isogeny slot of the Python portfolio is an in-process ideal object and is not
  ported. Derandomised encapsulation installs a randombytes callback that reads from a
  caller-supplied reader, exactly as `oqs_components.py` does, and switches liboqs back
  to its system source afterwards.
- CPA core: tag-based robust decoding over the k-subsets of the available components.
- CCA variant: the context binds `(x, k, n)` and all component names and public keys;
  coefficients, component coins and the check value come from SHAKE256 streams of
  `(context, m)`; decapsulation re-encrypts and compares the whole ciphertext and
  rejects explicitly. Input validation, the optional `(x, k)` policy and unavailable
  components behave as in Python.

Public API in short:

```rust
let comps: Vec<Component> = COMPONENTS.iter().map(|n| Component::new(n)).collect::<Result<_, _>>()?;
let (pk, sk) = comps[0].keypair()?;
let (key, ct) = cca_encaps(&comps, &pks, x, k)?;
let key = cca_decaps(&comps, &pks, &sks, &ct, &unavailable, Some((x, k)))?;
let (key, ct) = cca_encrypt(&comps, &pks, x, k, &m)?;
let (key, ct) = encaps(&comps, &pks, x, k)?;
let key = decaps(&comps, &sks, &ct, &unavailable, None)?;
```

`SharedKey` is 32 bytes, compares in constant time and is wiped on drop; `Error` names
the reason for a failure (`Malformed`, `PolicyMismatch`, `NotEnoughComponents`,
`Rejected`, `InvalidLength`, `Liboqs`, ...).

## Requirements

- Rust 1.85 or newer (tested with rustc 1.95.0 on arm64 macOS).
- liboqs 0.16.0 from Homebrew: `brew install liboqs`. `build.rs` adds
  `/opt/homebrew/lib` to the link path; set `LIBOQS_LIB_DIR` for another location.
  The crate declares the few liboqs functions it needs by hand (no bindgen, no vendored
  build) and mirrors `struct OQS_KEM` of the 0.16.0 header field by field. A unit test
  checks the linked version and reads every field for the five components (method
  name, NIST level, IND-CCA flag, the six lengths, the five function pointers), so a
  different liboqs layout fails the tests loudly.
- Crates: `sha3` 0.11 (SHAKE256, SHA3-256, with its `zeroize` feature), `subtle`,
  `zeroize`; for tests and the example only `hex` and `serde_json`.
- For the interoperability tools: the repository virtual environment `.venv` with
  liboqs-python 0.16.0.2 (see `rhei/README.md`).

## Build and test

Run inside `rust/rhei-kem`:

| Command | Expected last lines |
|---|---|
| `cargo build` | `Finished` with no warnings |
| `cargo test` | `test result: ok. 13 passed` (unit), `5 passed` (interop), `7 passed` (combiner), doc-tests `0 passed` |
| `cargo clippy --all-targets` | `Finished` with no warnings |

`cargo test` takes about 20 seconds in a debug build on an Apple M-series machine; most
of it is the CCA decapsulations, each of which re-encrypts every k-subset.

The combiner tests mirror `rhei/test_rhei.py`: CPA and CCA round trips for every `k` and
every set of `n - k` unavailable components; robust CPA decoding of a corrupted body;
rejection of every single-byte mutation class of the Python tests (each `c_i`, each
body, the check value, the epoch, the threshold up and down, parts spliced from another
ciphertext, the check value of another ciphertext) under three availability sets; the
`(x, k)` policy; out-of-range unavailable indices; malformed shapes; a substituted key
pair; a failing component absorbed while `k` good shares remain (wrong key, wrong key
length, liboqs error status); a reordered subset of three components; and the keyless
simulator of the Python tests agreeing with real decapsulation in 60 cases.

## Interoperability

`tools/vectors.py` reads and writes one JSON schema: the five component key pairs
(stored once, shared by all cases), CPA and CCA cases with their keys, and for the
Python file also hash and Shamir vectors.

Python to Rust (the committed file `tests/vectors/python_vectors.json`, 1.75 MB, was
made this way; the key set is random, so regenerating changes the file):

```sh
../../.venv/bin/python tools/vectors.py generate
cargo test --test interop
```

The generator checks its own file and ends with
`rust/rhei-kem/tools/vectors.py -> Python: 11/11 cases decapsulate to the recorded keys, 5/5 CCA ciphertexts re-created byte for byte`.
The Rust test decapsulates all 11 Python ciphertexts (5 CCA, 6 CPA) to the Python keys
and re-creates every Python CCA ciphertext byte for byte from `m` and the public keys,
which shows that the derandomised encapsulation consumes the SHAKE streams in the same
order as Python, also for ML-KEM-768, where Python uses its own `mlkem.py`. The
parameter choices are k = 3, 4, 5 of n = 5, k = 3 with components 1 and 4 unavailable,
k = 2 over the reordered subset (HQC-3, ML-KEM-768, sntrup761) with one unavailable, and
for CPA one ciphertext with a corrupted body.

Rust to Python:

```sh
cargo run --example interop
../../.venv/bin/python tools/vectors.py check target/interop/rust_vectors.json
```

The example generates fresh keys in Rust, writes the same parameter choices plus one
CCA case with a random `m`, and prints `wrote 12 cases to target/interop/rust_vectors.json`.
The check prints one line per case and ends with
`rust/rhei-kem/examples/interop.rs -> Python: 12/12 cases decapsulate to the recorded keys, 5/5 CCA ciphertexts re-created byte for byte`;
it exits with status 1 on any difference.

## Security scope

What this crate's own code does:

- No branch, early exit or memory access depends on a secret value. GF(2^8)
  multiplication is shift-and-add with masks and inversion is a fixed exponentiation
  (the Lagrange coefficients only involve the public share indices anyway).
- Decapsulation visits every k-subset of the available components, in the order of
  Python's `itertools.combinations`, does the same work for each (CPA: interpolation
  and tag; CCA: interpolation, full deterministic re-encryption and comparison) and
  keeps the first accepted candidate with `subtle` conditional assignment.
- A component whose decapsulation reports an error is masked out of every subset by a
  `subtle::Choice` instead of being removed, so the number of subsets does not depend on
  that status.
- Tags, re-encrypted ciphertexts (including the check value) and `SharedKey` values are
  compared with `subtle`.
- `S`, `m`, coefficients, shares, recovered candidates, masks, component shared secrets
  and secret keys, and the output key are wiped on drop (`zeroize`); the SHAKE and SHA3
  states and buffers are wiped by the `sha3` `zeroize` feature.

What it does not cover:

- The component KEMs inside liboqs. In particular the CCA re-encryption runs each
  component's encapsulation on coins derived from a candidate `m`, and some components
  sample by rejection, so their running time can depend on those coins. This crate
  relies on liboqs here and has not analysed or measured it.
- The allocator (memory freed without `zeroize` is not wiped), the compiler (masks are
  not guaranteed to stay branch-free under every optimisation, and moves of arrays can
  leave stack copies that `zeroize` cannot reach), the CPU, the `keccak` and `subtle`
  crates, and the OpenSSL or system random source used through liboqs.
- Measurements: no timing measurements were made. The only instruction-level check was
  done once on arm64 with rustc 1.95.0 in release mode, through `#[inline(never)]`
  wrappers in a throwaway crate: `gf_mul`, and a 32-byte loop of the same shape as the
  inner loops of `split` and `recover` (secret byte times public field element),
  compiled without conditional branches and without loads indexed by data; `gf_inv`
  had one conditional branch, the counter of its fixed 7-step loop. The rest of the
  crate was not inspected at the instruction level.
- Temporary hash outputs that are not secrets by themselves (the binding hash `h`, the
  32-byte digest the CPA tag is cut from, re-encrypted ciphertexts) are ordinary values
  and are not wiped.

Secret-dependent control flow that remains in this crate, and why:

1. The final branch of `decaps` and `cca_decaps` between returning the key and
   returning `Rejected`. The result itself reveals it.
2. The CPA core returns `Error::Liboqs` when any available component's decapsulation
   reports an error, as `rhei_decaps` raises; it decides this after decapsulating all
   components. The only liboqs 0.16.0 decapsulation error seen for these components is
   ML-KEM's FIPS 203 check of the receiver's own secret key; for a tampered ciphertext
   of the right length all five return success with an implicit-rejection key (tested
   with one flipped byte per component). The CPA core is not meant to resist chosen
   ciphertexts in any case.
3. `Component::decaps`, the public single-component helper, returns an error when liboqs
   does; the combiner's CCA path uses the masked status instead.
4. Errors from re-encryption inside the subset search stop the search. For these
   components encapsulation fails only on an invalid public key, which is public.

Timing differences that remain, and why they concern public information:

- The number of subsets, `C(|available|, k)`, depends on the unavailable set (an input)
  and on `k` (part of the ciphertext).
- A ciphertext part or secret key of the wrong length is skipped (CCA) or refused (CPA)
  before liboqs is called; lengths are public.
- Format, policy and availability checks run on public inputs only.
- Which subset succeeds no longer changes the work done by this crate. The Python
  reference returns at the first subset that verifies and skips repeated candidates, so
  its running time reveals which components produced a correct share. For honestly
  generated ciphertexts that is public, except when a component suffers a decryption
  failure, and an adversary who can provoke and observe decryption failures of one
  component learns about that component's secret key. The liboqs part of the work can
  still vary with the coins of each candidate, as stated above.

The randombytes callback of liboqs is process-global. Every liboqs call made by this
crate (key generation, encapsulation, decapsulation, random bytes) holds one global
lock, and the callback reads its reader from a thread-local slot. Other code in the same
process that calls liboqs directly is not covered by that lock; if it draws random bytes
on another thread while a derandomised encapsulation is running, the callback finds no
reader on that thread and aborts the process instead of returning bytes that are not
random.

## Differences from the Python reference

The keys and ciphertexts are the same on every input that both accept; these are the
remaining differences:

1. The isogeny ideal component, the threshold rules, bulletins, signatures, the
   simulation and the Hedge learner are not ported; only the KEM layer is.
2. Epochs are `u64` and `k` is `usize`; Python accepts any integer (also negative
   epochs). Bodies and check values are `[u8; 32]` and the CPA tag is `[u8; 16]`, so
   wrong lengths cannot be represented.
3. The CPA core validates `1 <= k <= n` and `n` parts (`Error::Malformed`); Python
   raises an exception or fails the tag check on such input. Both reject.
4. `encaps`, `cca_encrypt` and `cca_encaps` refuse `k` outside `1..=n` and key lists
   whose length differs from the component list (`Error::InvalidArguments`); Python
   zips silently and would produce ciphertexts that no decapsulation accepts.
5. The subset search has no early exit and does not skip repeated candidates; a failing
   component is masked instead of removed. The separate check-value comparison of
   Python is part of the full ciphertext comparison, because the re-encrypted
   ciphertext contains the check value. The result is the same on every input: the key
   of the first subset in `itertools.combinations` order that passes, or a rejection.
6. Re-encryption errors abort the CCA search at the first subset, whereas Python only
   meets them for candidates that pass the check value. Both end in a rejection.
7. ML-KEM-768 runs through liboqs, not through `mlkem.py`. Keys, ciphertexts and the
   derandomised encapsulation are byte compatible (interoperability tests), and liboqs
   refuses the same invalid encapsulation and decapsulation keys as `mlkem.py` (unit
   test).
8. Fresh randomness (`S`, coefficients, `m`) comes from liboqs `OQS_randombytes` (the
   OpenSSL or system source) instead of Python's `secrets`.
9. `cca_encrypt` returns the key together with the ciphertext; Python computes it
   separately with `_cca_key`. `ShakeStream::new` takes the items and hashes their
   encoding; every Python call site passes `encode(...)` as the seed, so the streams are
   the same.
10. Errors are an enum instead of `ValueError` and `RuntimeError`. When several checks
    fail at once, the first error reported can differ from the Python message.
11. Python's simulation side effect `BREAK_LOG` is not ported.
