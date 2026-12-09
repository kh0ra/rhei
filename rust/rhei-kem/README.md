# rhei-kem: the Rhei KEM combiner in Rust

Research code: not audited, not for production use. It is not a constant-time
implementation as a whole; only this crate's own handling of secret values is written
without secret-dependent branches, secret-indexed memory access and early exits. The
section "Security scope" says exactly what that covers and what it does not.

This crate ports the KEM layer of Rhei from the Python reference `rhei/rhei.py`
(paper: `rhei/rhei_v0_3_en.tex`). It was written against version 0.2 of the reference
and now follows version 0.3: unit share weights and the weighted variants of the
section "Weighted shares" of the paper. The Python code is the specification;
byte-for-byte interoperability with it is the acceptance test, and it holds in both
directions, at unit weights and for the weight vectors listed under "Interoperability".

## What is implemented

Unit weights and weighted shares. At unit weights every component carries exactly one
share: `n` components, `n` shares, `k`-of-`n`. With a weight vector `w` (`n`
non-negative integers whose sum `W` is between 1 and 255, the `weights` argument of the
reference) component `i`, called a family in the paper, carries `w_i` shares of one
`k`-of-`W` sharing: the shares at the points `o_i + 1` to `o_i + w_i`, where `o_i` is
the sum of the weights before it (`share_points`). A family encapsulates once and masks
each of its shares from that one KEM key, with the share index in the hash input; its
body is the concatenation of its `w_i` blocks of 32 bytes. A family of weight 0 sends
an empty component ciphertext and an empty body: nothing is encapsulated under its
public key, although the CCA context still binds that key. The
functions without `_weighted` in their name are the unit-weight API of the first
version of this crate; they call the weighted functions with all weights equal to one,
which is `weights=None` in the reference.

| Module | Contents | Python counterpart |
|---|---|---|
| `src/encoding.rs` | `Item`, `encode`, `shake`, `sha3`, `ShakeStream` | `encode`, `shake`, `sha3`, `ShakeStream` |
| `src/shamir.rs` | `gf_mul`, `gf_inv`, `split`, `recover` over GF(2^8) | `_gmul`, `_ginv`, `shamir_split`, `shamir_recover` |
| `src/oqs.rs` | `Component`: key generation, encapsulation, decapsulation and derandomised encapsulation through liboqs | `OQSComponent`, `MLKEMComponent`, `deterministic_rng` |
| `src/lib.rs` | CPA core `encaps` / `decaps`; CCA variant `cca_encrypt`, `cca_encaps`, `cca_decaps`; each of the five also as `*_weighted` with a weight vector | `rhei_encaps`, `rhei_decaps`, `rhei_cca_encrypt`, `rhei_cca_encaps`, `rhei_cca_decaps` with and without `weights`; `share_weights`, `share_points`, `minimal_family_sets`, `_check_threshold`, `_open_shares`, `_candidates`, `_is_cpa_ciphertext`, `_is_cca_ciphertext`, `_cca_context`, `_cca_key` |

- Encoding: every hash input is a type tag (`b`, `i`, `s`, `l`), an 8 byte big-endian
  length and the body; integers in decimal ASCII, strings in UTF-8, lists recursively.
  Items are streamed into the hasher, so no temporary buffer holds secret inputs.
- Shamir: field polynomial 0x11B, share number `j` (0-based, counted over all families
  in order) sits at `x = j + 1`; at unit weights that is the share of component `j`.
- Components: ML-KEM-768, FrodoKEM-976-SHAKE, sntrup761, HQC-3 and
  Classic-McEliece-460896 (`oqs::COMPONENTS`), in any subset and any order. The limit
  is on the shares, between 1 and 255 in total: at unit weights at least one and at
  most 255 components, with a weight vector any number of components. The isogeny slot
  of the Python portfolio is an in-process ideal object and is not ported.
  `Component::new` accepts every spelling of a name that liboqs accepts (liboqs ignores
  letter case) and keeps the canonical name that liboqs reports; `Component::name`
  returns it and the CCA context binds it.
- Derandomised encapsulation installs a randombytes callback that reads from a
  caller-supplied reader, as `oqs_components.py` does, and switches liboqs to its
  `system` source afterwards. "Security scope" gives the rules for such a reader and
  the consequence for the random source of the host program.
- CPA core: tag-based robust decoding over the minimal sets of available families that
  carry `k` shares; at unit weights these are the k-subsets of the available
  components. A family that cannot be opened (a secret key or component ciphertext of
  the wrong length, a liboqs error, a body that is not `32 * w_i` bytes long) is left
  out, and the key is still returned when the remaining families verify the tag, as in
  version 0.3 of the reference.
- CCA variant: the context binds `(x, k, n)`, all component names and public keys, and
  the weight vector when it is not all ones, so a unit-weight context is the one of
  version 0.2; coefficients, component coins and the check value come from SHAKE256
  streams of `(context, m)`; decapsulation re-encrypts and compares the whole
  ciphertext and rejects explicitly. Input validation, the optional `(x, k)` policy and
  unavailable components follow Python, with the exceptions listed under "Differences
  from the Python reference".
- Decoding with weights: a set of families is minimal for `k` if it carries at least
  `k` shares and loses that property when any one family is removed. The candidates
  are the minimal sets of the available families, by size and then lexicographically
  (the order of `minimal_family_sets`), and each candidate is the interpolation at the
  first `k` points of its set.
- Cost of decapsulation: the search has no cap. The reference has none either, but it
  returns at the first set that verifies, while this crate always visits every set. At
  unit weights it visits all `C(a, k)` subsets of the `a` available components. With
  weights it visits the minimal sets among the `a` available families of positive
  weight, at most `C(a, floor(a/2))` of them (Sperner's theorem, see the lemma
  "Decoding over families" of the paper). To find them it walks the subsets of every
  size `s` that can hold a minimal set (the `s` heaviest families reach `k` and the
  `s - 1` lightest stay below `k`) and adds up their weights, which costs neither an
  interpolation nor a hash. The CPA core does one interpolation and one tag hash per
  visited set, the CCA variant one interpolation and one derandomised encapsulation
  per family of positive weight per visited set. This is meant for small `n`, as in
  the reference: the portfolio has five components, so at most `C(5, 2) = 10` sets. Up
  to 255 shares are accepted, and nothing stops a call such as `n = 40`, `k = 20` at
  unit weights, which means about 1.4e11 subsets. The threshold `k` is read from the
  ciphertext, so for a ciphertext from an untrusted source pass `policy` (the expected
  epoch and threshold): it is checked before the search starts. A caller that accepts
  many families should also bound the number of sets itself.

Public API in short:

```rust
let comps: Vec<Component> = COMPONENTS.iter().map(|n| Component::new(n)).collect::<Result<_, _>>()?;
let (pk, sk) = comps[0].keypair()?;
let (key, ct) = cca_encaps(&comps, &pks, x, k)?;
let key = cca_decaps(&comps, &pks, &sks, &ct, &unavailable, Some((x, k)))?;
let (key, ct) = cca_encrypt(&comps, &pks, x, k, &m)?;
let (key, ct) = encaps(&comps, &pks, x, k)?;
let key = decaps(&comps, &sks, &ct, &unavailable, None)?;

let weights = [2, 1, 1, 0, 1];
let (key, ct) = cca_encaps_weighted(&comps, &pks, x, k, &weights)?;
let key = cca_decaps_weighted(&comps, &pks, &sks, &ct, &unavailable, Some((x, k)), &weights)?;
let (key, ct) = cca_encrypt_weighted(&comps, &pks, x, k, &m, &weights)?;
let (key, ct) = encaps_weighted(&comps, &pks, x, k, &weights)?;
let key = decaps_weighted(&comps, &sks, &ct, &unavailable, None, &weights)?;
```

The unit-weight functions use `Ciphertext`, `CcaCiphertext` and `Part`, whose body is
`[u8; 32]`. The weighted functions use `WeightedCiphertext`, `WeightedCcaCiphertext`
and `WeightedPart`, whose body is a `Vec<u8>` of `32 * w_i` bytes;
`WeightedPart::default()` is the empty part of a family of weight 0. `unavailable`
lists indices of components (families) in both. In the weighted functions `unavailable`
and `weights` are both slices of `usize`, so the compiler does not catch a swapped
pair. `SharedKey` is 32 bytes, is compared
with `subtle` and is wiped on drop; `Error` names the reason for a failure
(`UnsupportedLiboqs`, `UnknownComponent`, `InvalidArguments`, `Malformed`,
`PolicyMismatch`, `NotEnoughComponents`, `Rejected`, `InvalidLength`, `Liboqs`,
`RandomSource`).

## Requirements

- Rust: built and tested with rustc 1.95.0 and cargo 1.95.0 on arm64 macOS, and with
  no other toolchain or platform. `Cargo.toml` carries `rust-version = "1.85"` (the
  first release with edition 2024); that lower bound was never tried.
- liboqs 0.16.0 from Homebrew: `brew install liboqs`. `build.rs` adds
  `/opt/homebrew/lib` to the link path; set `LIBOQS_LIB_DIR` for another location.
  The crate declares the few liboqs functions it needs by hand (no bindgen, no vendored
  build) and mirrors the data fields of `struct OQS_KEM` of the 0.16.0 header. Every
  buffer handed to liboqs is sized from the length fields of that struct.
  - At run time: the library is resolved when the program starts, so the crate checks
    it once, at its first call into liboqs. If `OQS_version()` is not exactly `0.16.0`,
    `Component::new` returns `Error::UnsupportedLiboqs` for every name. No component
    can then exist, so key generation, encapsulation and decapsulation are never
    called with buffers sized from a struct of another layout.
    `oqs::liboqs_version()` still reports the version that was found. Only the version
    string is compared: a library that reports 0.16.0 with another struct layout is
    not detected.
  - In the tests: `struct_layout_reads_the_known_sizes` checks, on the machine where
    the tests run, the size of the struct (112 bytes) and, for the five components,
    the fields that are read: the method name, the NIST level, the IND-CCA flag and
    the six lengths against known values, and the version string pointer against
    null. It detects a wrong offset of one of those fields on that machine. It says
    nothing about the five function pointers that end the struct: the crate never
    calls through them (it calls the exported `OQS_KEM_*` functions), mirrors them as
    one opaque array of five pointers, and would not notice if they were ordered
    differently.
- Crates: `sha3` 0.11 (SHAKE256, SHA3-256, with its `zeroize` feature), `subtle`,
  `zeroize`; for the tests and the interoperability example only `hex` and
  `serde_json`. The timing example needs no further crate.
- For the interoperability tools: the repository virtual environment `.venv` with
  liboqs-python 0.16.0.2 (see `rhei/README.md`).

## Build and test

Run inside `rust/rhei-kem`:

| Command | Expected |
|---|---|
| `cargo build` | `Finished` with no warnings |
| `cargo test` | `test result: ok. 19 passed` (unit), `6 passed` (interop), `16 passed` (combiner), doc-tests `0 passed` |
| `cargo test --release` | the same counts |
| `cargo clippy --all-targets` | `Finished` with no warnings |
| `cargo fmt --check` | no output, exit status 0 |

`cargo test` takes about 25 seconds in a debug build on an Apple M-series machine and
about 15 in a release build: most of it is spent inside liboqs, in the CCA
decapsulations, each of which re-encrypts every candidate set.

`cargo run --release --example timing` is not a test. It measures running times,
prints t statistics and always exits with status 0; "Timing experiment" under
"Security scope" describes it and records two runs.

The unit tests cover the encoding, GF(2^8) and Shamir, the liboqs wrapper (the struct
layout described above, round trips and wrong lengths, deterministic derandomised
encapsulation, eight threads sharing the callback, the supported-version flag, the
re-entry check of the lock) and the search: the order of `itertools.combinations`, the
first accepted usable subset, no subset at all when fewer than `k` indices are given,
the minimal family sets of four cases (three weight vectors, one of them with two
thresholds) in the order that `minimal_family_sets` of the reference printed for them
when the test was written,
exactly the k-subsets at unit weights, one set for 255 unit weights with `k = 255`,
and the interpolation of a set at its first `k` points.

The combiner tests (`tests/rhei.rs`) follow the unit-weight CCA tests of
`rhei/test_rhei.py` and add cases of their own, among them five tests of the weighted
functions; the weighted tests of the Python file were not ported one by one. They
cover:

- CPA round trips for every `k` and every set of at most `n - k` unavailable
  components, and CCA round trips for every `k` and every set of exactly `n - k`;
- robust CPA decoding of a corrupted body;
- rejection of every single-byte mutation class of the Python tests (each `c_i`, each
  body, the check value, the epoch, the threshold up and down, parts spliced from
  another ciphertext, the check value of another ciphertext) under three availability
  sets, each with its exact error: `Rejected`, or `NotEnoughComponents` when fewer
  than `k` components are available;
- the `(x, k)` policy; out-of-range and repeated unavailable indices, `usize::MAX`
  included; malformed shapes;
- a substituted key pair; a failing component (wrong key, wrong key length, liboqs
  error status) absorbed by both variants while `k` good shares remain, and `Rejected`
  from both when it is one of exactly `k` available components;
- a reordered subset of three components;
- the keyless simulator of the Python tests agreeing with real decapsulation in 60
  cases;
- the canonical component name for a lower-case spelling, and the same CCA ciphertext
  through either spelling;
- empty component lists, key lists of the wrong length and 256 components, all
  `InvalidArguments`, next to a CPA round trip with 255 components;
- hostile ciphertexts that must be refused without a panic, for both variants
  (`k = 0`, `k = usize::MAX`, `x = u64::MAX`, no parts, an empty component
  ciphertext), each with its exact error;
- weighted round trips, CPA and CCA, for the weights (1,1,0,1,1) with `k = 3` and
  (2,1,1,0,1) with `k = 4`: every minimal family set as the only available families
  (four sets and three sets), `NotEnoughComponents` when one more family of the set is
  taken away, bodies of `32 * w_i` bytes and the empty part of the family of weight 0;
- a heavy family (weight 2 of `W = 5`, `k = 4`): unavailable, it takes both shares
  with it and both variants report `NotEnoughComponents`, while any other single
  family may be unavailable; with a secret key of the wrong length it gives `Rejected`
  in both variants, and a light family with such a key is skipped;
- weighted bodies: the CPA core skips a family whose body has the wrong length and
  ignores a stray body of the family of weight 0; the CCA variant calls both
  `Malformed`, and also a non-empty component ciphertext of that family; a corrupted
  second block of the heavy family is `Rejected` by both;
- weight vectors that the reference refuses (wrong length, all zero, sum 256, an entry
  of `usize::MAX`), for all five weighted functions; thresholds outside `1..=W`
  (`InvalidArguments` from `encaps_weighted` and `cca_encrypt_weighted`, `Malformed`
  from the two decapsulations); `W = 255` with `k = 255` accepted; 256 components
  refused at unit weights and accepted when three of them have weight 1 and the
  others weight 0;
- explicit unit weights: `cca_encrypt_weighted` gives the bytes and the key of
  `cca_encrypt` for `k = 1, 3, 5`, each API opens the ciphertexts of the other, and
  another weight vector changes the check value and the key.

## Interoperability

`tools/vectors.py` reads and writes one JSON schema: the five component key pairs
(stored once, shared by all cases), CPA and CCA cases with their keys, and for the
unit-weight Python file also hash and Shamir vectors. A case with a `weights` entry is
a weighted case; a case without one uses unit weights.

Python to Rust (the two committed files were made this way; the key sets are random,
so regenerating changes the files):

```sh
../../.venv/bin/python tools/vectors.py generate
../../.venv/bin/python tools/vectors.py generate-weighted
cargo test --test interop
```

`generate` writes `tests/vectors/python_vectors.json` (1.75 MB, unit weights; the
committed file was not regenerated when the weighted variants were added). The
generator checks its own file and ends with
`rust/rhei-kem/tools/vectors.py -> Python: 11/11 cases decapsulate to the recorded keys, 5/5 CCA ciphertexts re-created byte for byte`.
With version 0.3 of the reference,
`tools/vectors.py check tests/vectors/python_vectors.json` prints the same line for the
committed file. The Rust test decapsulates all 11 Python ciphertexts (5 CCA, 6 CPA) to
the Python keys and re-creates every Python CCA ciphertext byte for byte from `m` and
the public keys, which shows that the derandomised encapsulation consumes the SHAKE
streams in the same order as Python, also for ML-KEM-768, where Python uses its own
`mlkem.py`. The parameter choices are k = 3, 4, 5 of n = 5, k = 3 with components 1
and 4 unavailable, k = 2 over the reordered subset (HQC-3, ML-KEM-768, sntrup761) with
one unavailable, and for CPA one more ciphertext with a corrupted body.

`generate-weighted` writes `tests/vectors/python_weighted_vectors.json` (1.6 MB, with
a key set of its own) and ends with
`rust/rhei-kem/tools/vectors.py -> Python: 9/9 cases decapsulate to the recorded keys, 4/4 CCA ciphertexts re-created byte for byte`.
Its 9 cases, 4 CCA and 5 CPA, are over the five components:

- weights (1,1,0,1,1) with k = 3, with nothing unavailable (x = 20) and with family 1
  unavailable (x = 21), and weights (2,1,1,0,1) with k = 4, with nothing unavailable
  (x = 22) and with family 2 unavailable (x = 23): one CCA case each, and one CPA case
  each at epoch x + 100;
- one CPA case with weights (2,2,0,0,1), k = 3 and family 4 unavailable (x = 130),
  whose body of family 1 is corrupted in its second block. The only minimal set is
  families 0 and 1, which carry four shares, so this ciphertext opens only if the
  decoder interpolates at the first three points, as `_candidates` does.

The Rust test decapsulates the 9 weighted ciphertexts to the Python keys and
re-creates the 4 CCA ciphertexts byte for byte from `m`, the public keys and the
weights, the empty parts of the families of weight 0 included.

Rust to Python:

```sh
cargo run --example interop
../../.venv/bin/python tools/vectors.py check target/interop/rust_vectors.json
```

The example generates fresh keys in Rust, decapsulates every case itself before it
records it, and writes 22 cases to one file. 13 of them use unit weights, 6 CCA and
7 CPA:

- for each of the five parameter choices above, at epochs x = 8 to 12, one CCA case
  made with `cca_encrypt` from a recorded `m` (SHAKE256 of a label and the epoch), and
  one CPA case at epoch x + 100;
- one CCA case made with `cca_encaps` (x = 13, k = 3, component 2 unavailable), whose
  random `m` is not recorded, so Python can decapsulate it but cannot re-create it, and
  its CPA companion at x = 113;
- one CPA case whose body of part 2 is corrupted after encapsulation (x = 120, k = 4,
  nothing unavailable), which Python has to open by robust decoding.

The other 9 are weighted, 4 CCA and 5 CPA, with the parameters of the Python weighted
file: the CCA cases are made with `cca_encrypt_weighted` from a recorded `m`, and the
last CPA case has the corrupted second block.

It prints `wrote 22 cases to target/interop/rust_vectors.json`. The check prints one
line per case and ends with
`rust/rhei-kem/examples/interop.rs -> Python: 22/22 cases decapsulate to the recorded keys, 9/9 CCA ciphertexts re-created byte for byte`
(9 of the 10 CCA cases carry an `m`); it exits with status 1 on any difference.

## Security scope

What this crate's own code does:

- In the share arithmetic and in the search, no branch, early exit or memory access
  depends on a secret value, apart from the cases listed below under
  "Secret-dependent control flow that remains". GF(2^8)
  multiplication is shift-and-add with masks and inversion is a fixed exponentiation
  (the Lagrange coefficients only involve the public share indices anyway).
- Decapsulation visits every minimal set of the available families of positive weight,
  in the order of `minimal_family_sets` of the reference (at unit weights: every
  k-subset of the available components, in the order of Python's
  `itertools.combinations`), does the same work for each (CPA: interpolation and tag;
  CCA: interpolation, full deterministic re-encryption and comparison) and keeps the
  first accepted candidate with `subtle` conditional assignment.
- A family whose decapsulation reports an error is masked out of every set that
  contains it by a `subtle::Choice` instead of being removed, in both variants, so the
  sets that are visited do not depend on that status. The mask covers all shares of
  the family at once: they come from one KEM key.
- Tags, re-encrypted ciphertexts (including the check value) and `SharedKey` values are
  compared with `subtle`.
- `S`, `m`, coefficients, shares, the working copies of shares that are masked into the
  ciphertext bodies, recovered candidates, masks, component shared secrets and secret
  keys, and the output key are wiped on drop (`zeroize`); the SHAKE and SHA3 states and
  buffers are wiped by the `sha3` `zeroize` feature.

What "the same work for each candidate" means with weights. The candidates are the
minimal family sets. Each of them costs one interpolation at exactly `k` points (the
first `k` points of the set, so a set that carries more than `k` shares costs no
more), one test (the tag, or the re-encryption of every family of positive weight
followed by the comparison) and one conditional assignment. Which sets are visited,
how many there are and which points each uses follow from the weight vector, from `k`
and from the unavailable set, which are public; they do not follow from which families
hold correct shares, and the search does not stop at the first candidate that passes.
A family unmasks as many blocks as its weight, which is public as well. The work is
therefore not the same for two different weight vectors or two different unavailable
sets, only for two ciphertexts under the same ones.

What it does not cover:

- The component KEMs inside liboqs. In particular the CCA re-encryption runs each
  component's encapsulation on coins derived from a candidate `m`, and some components
  sample by rejection, so their running time can depend on those coins. This crate
  relies on liboqs here and has not analysed or measured it.
- The allocator (memory freed without `zeroize` is not wiped), the compiler (masks are
  not guaranteed to stay branch-free under every optimisation, and moves of arrays can
  leave stack copies that `zeroize` cannot reach), the CPU, the `keccak` and `subtle`
  crates, and the OpenSSL or system random source used through liboqs.
- Measurements: there is one timing experiment (see "Timing experiment" below, with
  its limits) and one instruction-level inspection. The inspection was done once by
  hand when the crate was written (arm64, rustc 1.95.0, release mode), through
  `#[inline(never)]` wrappers in a throwaway crate: `gf_mul`,
  and a 32-byte loop of the same shape as the inner loops of `split` and `recover`
  (secret byte times public field element), compiled without conditional branches and
  without loads indexed by data; `gf_inv` had one conditional branch, the counter of
  its fixed 7-step loop. That throwaway crate is not in the repository and no test or
  build step repeats the inspection, so the statement describes that one build and is
  not re-checked when the code, the compiler or the target changes. The rest of the
  crate was not inspected at the instruction level.
- Temporary hash outputs that are not secrets by themselves (the binding hash `h`, the
  32-byte digest the CPA tag is cut from, re-encrypted ciphertexts) are ordinary values
  and are not wiped.

Secret-dependent control flow that remains in this crate, and why:

1. The final branch of `decaps` and `cca_decaps`, and of their weighted forms, between
   returning the key and returning `Rejected`. The result itself reveals it.
2. `Component::decaps`, the public single-component helper, returns an error when liboqs
   does. The combiner uses the masked status instead, in the CCA variant and, since it
   follows version 0.3, in the CPA core as well (the CPA core used to return
   `Error::Liboqs` after decapsulating all components). The only liboqs 0.16.0
   decapsulation error seen for these components is ML-KEM's FIPS 203 check of the
   receiver's own secret key; for a tampered ciphertext of the right length all five
   return success with an implicit-rejection key (tested with one flipped byte per
   component). The CPA core is not meant to resist chosen ciphertexts in any case.
3. Errors from re-encryption inside the search stop the search. For these components
   encapsulation fails only on an invalid public key, which is public.

Timing differences that remain, and why they concern public information:

- The number of candidate sets depends on the weights and on the unavailable set
  (inputs) and on `k` (part of the ciphertext); at unit weights it is
  `C(|available|, k)`. It is not capped (see "What is implemented").
- A family whose component ciphertext, secret key or, in the CPA core, body has the
  wrong length is not handed to liboqs and is masked like a failing one; lengths are
  public.
- Format, policy and availability checks run on public inputs only.
- Which set of families succeeds does not change the sequence of operations of this
  crate: every set is visited (a unit test counts the visits), and the timing
  experiment below detected no difference in its cases (b) and (c). The
  Python reference returns at the first set that verifies and skips repeated
  candidates, so its running time reveals which components produced a correct share.
  For honestly generated ciphertexts that is public, except when a component suffers a
  decryption failure, and an adversary who can provoke and observe decryption failures
  of one component learns about that component's secret key. The liboqs part of the
  work can still vary with the coins of each candidate, as stated above.

### Timing experiment

`examples/timing.rs` measures whether the running time depends on which shares are
correct, in the style of the dudect method: two classes of inputs, measured in one
randomly interleaved order (a shuffle drawn from SHAKE256 of a seed, with the same
number of measurements in both classes), `std::time::Instant` around each measured
call, and Welch's t statistic on the two sets of running times. The statistic is
computed twice: on all measurements, and without the slowest 5% (everything above the
95th percentile of the two classes taken together). `|t| > 4.5`, the usual dudect
threshold, on either of the two counts as a difference. The input of a measurement is
prepared before the clock starts, in the same buffer and by the same code for both
classes; 200 unrecorded measurements come first.

| | First class | Second class | Per class |
|---|---|---|---|
| (a) | `shamir::recover` at five points on all-zero shares | the same on fresh random shares | 100000 measurements of 64 calls each |
| (b) | CPA `decaps` of an intact ciphertext: the first subset verifies | the same ciphertext with the first byte of the body of family 0 inverted: the six subsets with family 0 fail and the seventh verifies | 30000 calls |
| (c) | `cca_decaps` of an intact ciphertext with the right keys: the first subset verifies | the same call with the first byte of the secret key of family 0 inverted: family 0 opens to a wrong share and the seventh subset verifies | 10000 calls |
| (d) | `cca_decaps` of an intact ciphertext: accepted | the same ciphertext with the first byte of the check value inverted: `Rejected` | 10000 calls |

(b), (c) and (d) use the unit-weight functions with `k = 3` over five ML-KEM-768 key
pairs, so ten subsets. ML-KEM-768 is the cheapest component of the portfolio, which
makes this crate's share of the running time as large as it can be; the real
portfolio of five different components was not measured. (c) cannot be built from a
corrupted body: the CCA variant compares the whole re-encrypted ciphertext, bodies
included, and rejects, which is what (d) measures. Its wrong share therefore comes
from the receiver's key. With that one byte inverted liboqs still reports success
(the example asserts it), and the key it returns, the implicit-rejection key of
ML-KEM, leads to a wrong share: the example also asserts that the first subset alone
is rejected in the second class of (b) and of (c). (d) is the positive control. Its
two classes run the same search on the same candidates and differ only in the public
final branch (item 1 above): the accepting call derives the key with one more
SHAKE256 pass over the ciphertext.

Two runs on 10 December 2026, `cargo run --release --example timing -- 1` and
`cargo run --release --example timing -- 2` (the argument is the seed; a run takes
about 65 seconds): Apple M4 Max (Mac16,5, 12 performance and 4 efficiency cores),
macOS 27.2.1 (Darwin 27.2.0, arm64), rustc 1.95.0, liboqs 0.16.0 from Homebrew, on AC
power, with other processes running (load average between 3.7 and 5.0). Times are
means in nanoseconds, first class then second class; t is positive when the first
class is slower; the standard error is that of the difference of the two means, in
nanoseconds; "cropped" is without the slowest 5%.

| | Run | Mean times | t, all | Standard error, all | t, cropped | Standard error, cropped |
|---|---|---|---|---|---|---|
| (a) | 1 | 31095, 31091 | +0.42 | 7.8 | +0.37 | 4.6 |
| (a) | 2 | 31070, 31064 | +0.78 | 8.1 | -0.52 | 4.7 |
| (b) | 1 | 129070, 129055 | +0.41 | 38.5 | +0.75 | 26.7 |
| (b) | 2 | 129539, 129491 | +1.21 | 39.5 | +1.25 | 27.0 |
| (c) | 1 | 1223251, 1223258 | -0.02 | 311.1 | +1.27 | 190.8 |
| (c) | 2 | 1232137, 1231394 | +1.57 | 473.5 | +0.36 | 221.9 |
| (d) | 1 | 1222074, 1215660 | +23.81 | 269.4 | +28.03 | 199.8 |
| (d) | 2 | 1227096, 1220735 | +15.03 | 423.3 | +24.99 | 213.0 |

What this shows:

- In (a), (b) and (c) no difference was detected in either run: `|t|` is at most 1.57,
  against the threshold of 4.5.
- (d) shows a difference in both runs: accepting is 5.3 to 6.4 microseconds slower
  than rejecting, about 0.5% of 1.2 milliseconds, with t between 15 and 28. The method
  does detect a difference of that size in `cca_decaps` at this number of
  measurements.
- A difference reaches the threshold at about 4.5 standard errors. In these runs that
  is 21 to 36 ns per measurement in (a) (about 0.1% of 64 calls, or 0.3 to 0.6 ns per
  call of 0.49 microseconds), 120 to 180 ns in (b) (about 0.1% of 129 microseconds)
  and 0.9 to 2.1 microseconds in (c) (at most 0.2% of 1.2 milliseconds). A search that
  returned at the first subset that verifies would skip nine of the ten interpolations
  and tests in the first class of (b) and of (c).
- Control for (b) and (c). The example was run once more, with seed 1 and on a loaded
  machine, against a copy of the crate in which the search returns at the first set
  that verifies. Without the slowest 5%, (b) gave t = -123.3 (a difference of 3.1
  microseconds) and (c) gave t = -937.3 (0.72 milliseconds). On all measurements (c)
  gave t = -52.2, and (b), with outliers from the load, t = -1.44. So the method
  detects such an early exit, in (b) through the cropped statistic.

What it does not show:

- It is evidence about this crate's own code, as compiled here, on this machine and
  for these inputs. It is not a proof. A difference smaller than the figures above,
  one that needs other inputs (other fixed values, other `k`, other unavailable sets),
  or one that appears with another compiler, optimisation level or CPU is not
  excluded.
- It says nothing about liboqs internals. In (b) and (d) liboqs runs on the same
  inputs in both classes. In (c) it does not: the secret key of family 0 differs in
  one byte and six of the ten candidates are re-encrypted with other coins, so a
  difference in (c) could also have come from liboqs; none was seen for ML-KEM-768.
  FrodoKEM-976-SHAKE, sntrup761, HQC-3 and Classic-McEliece-460896 were not measured.
- The weighted functions were measured only through the unit-weight functions, which
  call them with all weights equal to one. No other weight vector was measured.
- A family whose decapsulation reports an error, which is masked out of the search,
  was not measured: in (c) liboqs reports success.
- The machine was not idle and the process was not pinned to a core. Random
  interleaving protects the comparison against drift, not against a loss of
  sensitivity from the extra noise.

### The reader of a derandomised encapsulation

`Component::encaps_derand` runs the caller's reader inside liboqs, through an
`extern "C"` callback, while the global lock is held. Two rules follow; the combiner's
own readers (SHAKE256 streams) keep both.

- The reader must not panic. A Rust panic cannot unwind through the callback frame, so
  the process aborts (`panic in a function that cannot unwind`).
- The reader must not call into this crate: no `Component` method, no combiner
  function, no `liboqs_version`, and it must not drop a `Component`. The lock is not
  reentrant, and such a call used to hang. Now every entry into liboqs first looks at
  the calling thread's reader slot and panics with
  `liboqs entered from an encaps_derand reader`; inside the callback that panic aborts
  the process as well.

A drop guard clears the reader slot and switches liboqs back to the system source if
`encaps_derand` is ever left by unwinding. With the current code nothing unwinds
through it (a panic in the reader aborts before it gets that far), so the guard is a
second line of defence.

What is tested: the check in the lock helper, by a unit test that sets the slot on a
scratch thread, enters the helper and expects that panic. What is not tested: the two
aborts and the unwinding path of the guard. A test of an abort has to kill its own
process, or a child process, which on macOS leaves a crash report on every run; and
the guard's path cannot be reached without a hook that would exist only for the test.

### The liboqs random source

The randombytes callback of liboqs is process-global. Every liboqs call made by this
crate (key generation, encapsulation, decapsulation, random bytes) holds one global
lock, and the callback reads its reader from a thread-local slot. Other code in the same
process that calls liboqs directly is not covered by that lock; if it draws random bytes
on another thread while a derandomised encapsulation is running, the callback finds no
reader on that thread and aborts the process instead of returning bytes that are not
random.

After a derandomised encapsulation the crate selects the `system` source of liboqs, not
the source that was in use before: liboqs has no function that tells which one that
was. A host program that selected another source (`OQS_randombytes_switch_algorithm`
with `OpenSSL`, or its own `OQS_randombytes_custom_algorithm` callback) therefore finds
liboqs on the system source after the first `Component::encaps_derand`, `cca_encrypt`,
`cca_encaps` or `cca_decaps`, for the rest of the process, and has to select its source
again if it needs it. The same holds for a liboqs build whose default is not the system
source; which default the Homebrew build has was not checked. If the switch itself
fails, `encaps_derand` returns `Error::RandomSource`.

## Invariants behind the unsafe code

`src/oqs.rs` is the only file with `unsafe`. `unsafe impl Send for Component`,
`unsafe impl Sync for Component` and the raw reader pointer are sound only as long as
the following hold; a change that breaks one of them breaks that soundness.

1. The KEM pointer is valid from `OQS_KEM_new` until `Drop`. `Component::new` checks it
   for null; the field is private and is never handed out, copied or replaced;
   `OQS_KEM_free` is called exactly once, in `Drop`. The crate only reads the struct
   behind the pointer (the name once, the four lengths), and the liboqs functions it
   calls take it as `const OQS_KEM *`.
2. Every call into liboqs holds the global lock: the initialisation with the version
   check, `OQS_KEM_new`, `OQS_KEM_free`, key generation, encapsulation, decapsulation,
   `OQS_randombytes` and the two functions that change the random source. Reading a
   length or the name through the pointer is not a call and takes no lock. This is what
   lets one `Component` be used from several threads (`Sync`) and be dropped on another
   thread (`Send`) without any assumption about the thread safety of liboqs.
3. The thread-local reader slot is non-null only inside the lock window of
   `encaps_derand`, on the thread that runs it. It is set after the lock is taken and
   cleared before the lock is released: by the explicit restore on the normal path, by
   the drop guard on an unwinding path. While it is set it points to the reader in the
   stack frame of that `encaps_derand` call, so the pointer never outlives its target,
   and the callback is the only code that dereferences it.
4. Nothing calls into the crate from a reader. A nested call would take the lock a
   second time, and a nested `encaps_derand` would also overwrite the slot. The lock
   helper enforces this by panicking when the slot is set (see "The reader of a
   derandomised encapsulation").

## Differences from the Python reference

Compared with version 0.3 of `rhei/rhei.py`, at unit weights and with weights. The keys
and ciphertexts are the same on every input that both accept; these are the remaining
differences:

1. Not ported: the isogeny ideal component, the threshold rules (`depth_threshold`,
   `margin_threshold`, `coverage`, `weighted_threshold`), bulletins, signatures, the
   simulation, the Hedge learner and the `BREAK_LOG` side effect of `rhei_encaps`. Only
   the KEM layer is ported.
2. Types. `cca_encrypt` takes a message of exactly 32 bytes; the Python function
   accepts any length. Epochs are `u64`, and `k` and the weights are `usize`; Python accepts any
   integer as an epoch (negative, or above 2^64 - 1). Check values are `[u8; 32]`, the
   CPA tag is `[u8; 16]` and every part has both of its fields, so some inputs that
   Python has to judge cannot be written down here: a tag or check value of another
   length (Python: malformed), a part that is `None` (Python CPA:
   `missing component ciphertext`), parts given as lists instead of tuples (accepted by
   Python since version 0.3) and a negative weight.
3. Two sets of functions. Python has one ciphertext type per variant and an optional
   `weights` argument. This crate keeps the unit-weight functions and types of its
   first version (`Part` with a `[u8; 32]` body, in which a body of another length
   cannot be written down) next to the `*_weighted` functions, which take a weight
   vector and `WeightedPart` with a `Vec<u8>` body. The weighted functions judge a body
   of the wrong length as Python does: malformed in the CCA variant, a skipped family
   in the CPA core.
4. List lengths. Both refuse a weight vector whose length is not `n` or whose sum is
   not between 1 and 255, hence also an empty component list and more than 255
   components at unit weights (Python 0.3: `share_weights`), and both refuse `k`
   outside `1..=W` at encapsulation (`_check_threshold`); here these are
   `Error::InvalidArguments`. All functions here also refuse a public or secret key
   list whose length differs from the component list, with the same error. Python
   still zips the lists silently: surplus keys are ignored; with too few public keys
   `rhei_encaps` returns a ciphertext with too few parts, which its own decapsulation
   rejects as malformed for the same component list; with too few secret keys
   `rhei_decaps` and `rhei_cca_decaps` never open the components past the end of the
   list and still return the key when `k` shares remain; with too few public keys
   `rhei_cca_decaps` computes another context and rejects.
5. A family that cannot be opened in the CPA core. Both skip it (its decapsulation
   fails, or its body is not `32 * w_i` bytes long) and both return the key when the
   remaining families verify the tag. They differ in the error when too few shares
   remain: Python counts the shares it could open and raises
   `not enough healthy components`; this crate counts the shares of the available
   families before it opens anything (`NotEnoughComponents`), as the CCA variant does
   on both sides, and masks a family that fails to open, so it ends in `Rejected`.
   Reporting what Python reports would need a branch on the decapsulation status.
6. Search. Python returns at the first set that verifies and, in the CCA variant,
   skips repeated candidates and compares the check value before it re-encrypts. This
   crate visits every minimal set of the available families, masks the sets that
   contain a family that failed to open, and compares the whole re-encrypted
   ciphertext, which contains the check value. The result is the same on every input:
   the key of the first set in the order of `minimal_family_sets` that passes, or a
   rejection.
7. Re-encryption errors abort the CCA search here at the first set, whereas Python
   only meets them for a candidate that passes the check value. Both end in an error.
8. Sizes walked by the search: no difference since version 0.3.1 of the reference.
   Both skip a size that cannot hold a minimal set, which changes neither the sets nor
   their order and leaves exactly size `k` at unit weights. (Version 0.3 of the
   reference walked every size; this port is where that was noticed.)
9. Component names. liboqs matches names without regard to letter case.
   `Component::new` accepts every spelling that liboqs accepts and stores the canonical
   name that liboqs reports (`"ml-kem-768"` gives a component named `ML-KEM-768`), so
   the CCA context, which binds the names, does not depend on the caller's spelling
   (combiner test). Python accepts the canonical spelling only: for `ml-kem-768`
   `mlkem.py` raises `KeyError`, and for `hqc-3` liboqs-python raises
   `MechanismNotSupportedError` (tried by hand once, not part of a test).
10. ML-KEM-768 runs through liboqs, not through `mlkem.py`. Keys, ciphertexts and the
    derandomised encapsulation are byte compatible (interoperability tests). For
    invalid keys the unit test `ml_kem_checks_its_inputs_like_mlkem_py` makes exactly
    two probes through liboqs: an encapsulation key whose first coefficient is 4095,
    which is not reduced modulo q (`encaps` and `encaps_derand` return
    `Error::Liboqs`), and a decapsulation key with one flipped bit in its stored hash
    of the encapsulation key (`decaps` returns `Error::Liboqs`). `mlkem.py` raises
    `ValueError` on the same two inputs (tried by hand once; the test suite does not
    run `mlkem.py`). No other invalid key was compared.
11. Fresh randomness (`S`, coefficients, `m`) comes from liboqs `OQS_randombytes`
    instead of Python's `secrets`, from whichever source liboqs is on at that moment
    (see "The liboqs random source").
12. `cca_encrypt` returns the key together with the ciphertext; Python's
    `rhei_cca_encrypt` returns the ciphertext only and the key comes from `_cca_key`.
    `ShakeStream::new` takes the items and hashes their encoding; every Python call
    site passes `encode(...)` as the seed, so the streams are the same.
13. Errors are an enum instead of `ValueError` and `RuntimeError`. When several checks
    fail at once, the first error reported can differ from the Python message; items
    5 and 7 name the known cases.

Two differences of the first version of this crate are gone now that it follows
version 0.3: the CPA core checks the shape of a ciphertext before the policy, as
Python does, and it skips a component whose decapsulation fails instead of returning
`Error::InvalidLength` or `Error::Liboqs`.
