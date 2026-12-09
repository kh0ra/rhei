# rhei-kem: the Rhei KEM combiner in Rust

Research code: not audited, not for production use. It is not a constant-time
implementation as a whole; only this crate's own handling of secret values is written
without secret-dependent branches, secret-indexed memory access and early exits. The
section "Security scope" says exactly what that covers and what it does not.

This crate ports the KEM layer of Rhei from the Python reference `rhei/rhei.py`
(paper: `rhei/rhei_v0_3_en.tex`). It was written against version 0.2 of the reference
and is described and checked here against version 0.3, with unit share weights only:
the weighted variants that version 0.3 added are not ported. The Python code is the
specification; byte-for-byte interoperability with it is the acceptance test, and at
unit weights it holds in both directions (see "Interoperability").

## What is implemented

Unit weights only. Every component carries exactly one share: `n` components, `n`
shares, `k`-of-`n`. Version 0.3 of the reference added optional share weights (the
`weights` argument of `rhei_encaps`, `rhei_decaps`, `rhei_cca_encrypt`,
`rhei_cca_encaps` and `rhei_cca_decaps`, with `share_weights`, `share_points` and
`minimal_family_sets`: a component can carry several shares or none). Those weighted
variants are not ported. This crate corresponds to `weights=None`, which is the same
as all weights equal to one, and that is the only setting in which the two
implementations are compared.

| Module | Contents | Python counterpart |
|---|---|---|
| `src/encoding.rs` | `Item`, `encode`, `shake`, `sha3`, `ShakeStream` | `encode`, `shake`, `sha3`, `ShakeStream` |
| `src/shamir.rs` | `gf_mul`, `gf_inv`, `split`, `recover` over GF(2^8) | `_gmul`, `_ginv`, `shamir_split`, `shamir_recover` |
| `src/oqs.rs` | `Component`: key generation, encapsulation, decapsulation and derandomised encapsulation through liboqs | `OQSComponent`, `MLKEMComponent`, `deterministic_rng` |
| `src/lib.rs` | CPA core `encaps` / `decaps`; CCA variant `cca_encrypt`, `cca_encaps`, `cca_decaps` | `rhei_encaps`, `rhei_decaps`, `rhei_cca_encrypt`, `rhei_cca_encaps`, `rhei_cca_decaps`, each with `weights=None` |

- Encoding: every hash input is a type tag (`b`, `i`, `s`, `l`), an 8 byte big-endian
  length and the body; integers in decimal ASCII, strings in UTF-8, lists recursively.
  Items are streamed into the hasher, so no temporary buffer holds secret inputs.
- Shamir: field polynomial 0x11B, the share of component `i` (0-based) sits at `x = i + 1`.
- Components: ML-KEM-768, FrodoKEM-976-SHAKE, sntrup761, HQC-3 and
  Classic-McEliece-460896 (`oqs::COMPONENTS`), in any subset and any order, at least
  one and at most 255. The isogeny slot of the Python portfolio is an in-process ideal
  object and is not ported. `Component::new` accepts every spelling of a name that
  liboqs accepts (liboqs ignores letter case) and keeps the canonical name that liboqs
  reports; `Component::name` returns it and the CCA context binds it.
- Derandomised encapsulation installs a randombytes callback that reads from a
  caller-supplied reader, as `oqs_components.py` does, and switches liboqs to its
  `system` source afterwards. "Security scope" gives the rules for such a reader and
  the consequence for the random source of the host program.
- CPA core: tag-based robust decoding over the k-subsets of the available components.
- CCA variant: the context binds `(x, k, n)` and all component names and public keys;
  coefficients, component coins and the check value come from SHAKE256 streams of
  `(context, m)`; decapsulation re-encrypts and compares the whole ciphertext and
  rejects explicitly. Input validation, the optional `(x, k)` policy and unavailable
  components follow Python, with the exceptions listed under "Differences from the
  Python reference".
- Cost of decapsulation: the search visits all `C(a, k)` subsets of the `a` available
  components and has no cap, exactly as the reference has none. The CPA core does one
  interpolation and one tag hash per subset, the CCA variant one interpolation and `n`
  derandomised encapsulations per subset. This is meant for small `n`, as in the
  reference: the portfolio has five components, so at most `C(5, 2) = 10` subsets. Up
  to 255 components are accepted, and nothing stops a call such as `n = 40`, `k = 20`,
  which means about 1.4e11 subsets. A cap was left out on purpose, because the two
  implementations would then disagree on such inputs.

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
the reason for a failure (`UnsupportedLiboqs`, `UnknownComponent`, `InvalidArguments`,
`Malformed`, `PolicyMismatch`, `NotEnoughComponents`, `Rejected`, `InvalidLength`,
`Liboqs`, `RandomSource`).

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
  `zeroize`; for tests and the example only `hex` and `serde_json`.
- For the interoperability tools: the repository virtual environment `.venv` with
  liboqs-python 0.16.0.2 (see `rhei/README.md`).

## Build and test

Run inside `rust/rhei-kem`:

| Command | Expected |
|---|---|
| `cargo build` | `Finished` with no warnings |
| `cargo test` | `test result: ok. 16 passed` (unit), `5 passed` (interop), `11 passed` (combiner), doc-tests `0 passed` |
| `cargo test --release` | the same counts |
| `cargo clippy --all-targets` | `Finished` with no warnings |
| `cargo fmt --check` | no output, exit status 0 |

`cargo test` takes about 20 seconds on an Apple M-series machine, in a debug build and
in a release build alike: most of it is spent inside liboqs, in the CCA
decapsulations, each of which re-encrypts every k-subset.

The unit tests cover the encoding, GF(2^8) and Shamir, the liboqs wrapper (the struct
layout described above, round trips and wrong lengths, deterministic derandomised
encapsulation, eight threads sharing the callback, the supported-version flag, the
re-entry check of the lock) and the subset enumeration: the order of
`itertools.combinations`, the first accepted usable subset, and no subset at all when
fewer than `k` indices are given.

The combiner tests (`tests/rhei.rs`) follow the unit-weight CCA tests of
`rhei/test_rhei.py` and add cases of their own; the weighted tests that version 0.3
added to the Python file have no counterpart here. They cover:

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
- a substituted key pair; a failing component absorbed by the CCA variant while `k`
  good shares remain (wrong key, wrong key length, liboqs error status), next to what
  the CPA core returns in the same three situations;
- a reordered subset of three components;
- the keyless simulator of the Python tests agreeing with real decapsulation in 60
  cases;
- the canonical component name for a lower-case spelling, and the same CCA ciphertext
  through either spelling;
- empty component lists, key lists of the wrong length and 256 components, all
  `InvalidArguments`, next to a CPA round trip with 255 components;
- hostile ciphertexts that must be refused without a panic, for both variants
  (`k = 0`, `k = usize::MAX`, `x = u64::MAX`, no parts, an empty component
  ciphertext), each with its exact error.

## Interoperability

`tools/vectors.py` reads and writes one JSON schema: the five component key pairs
(stored once, shared by all cases), CPA and CCA cases with their keys, and for the
Python file also hash and Shamir vectors. All cases use unit weights.

Python to Rust (the committed file `tests/vectors/python_vectors.json`, 1.75 MB, was
made this way; the key set is random, so regenerating changes the file):

```sh
../../.venv/bin/python tools/vectors.py generate
cargo test --test interop
```

The generator checks its own file and ends with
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

Rust to Python:

```sh
cargo run --example interop
../../.venv/bin/python tools/vectors.py check target/interop/rust_vectors.json
```

The example generates fresh keys in Rust, decapsulates every case itself before it
records it, and writes 13 cases, 6 CCA and 7 CPA:

- for each of the five parameter choices above, at epochs x = 8 to 12, one CCA case
  made with `cca_encrypt` from a recorded `m` (SHAKE256 of a label and the epoch), and
  one CPA case at epoch x + 100;
- one CCA case made with `cca_encaps` (x = 13, k = 3, component 2 unavailable), whose
  random `m` is not recorded, so Python can decapsulate it but cannot re-create it, and
  its CPA companion at x = 113;
- one CPA case whose body of part 2 is corrupted after encapsulation (x = 120, k = 4,
  nothing unavailable), which Python has to open by robust decoding.

It prints `wrote 13 cases to target/interop/rust_vectors.json`. The check prints one
line per case and ends with
`rust/rhei-kem/examples/interop.rs -> Python: 13/13 cases decapsulate to the recorded keys, 5/5 CCA ciphertexts re-created byte for byte`
(5 of the 6 CCA cases carry an `m`); it exits with status 1 on any difference.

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
- `S`, `m`, coefficients, shares, the working copies of shares that are masked into the
  ciphertext bodies, recovered candidates, masks, component shared secrets and secret
  keys, and the output key are wiped on drop (`zeroize`); the SHAKE and SHA3 states and
  buffers are wiped by the `sha3` `zeroize` feature.

What it does not cover:

- The component KEMs inside liboqs. In particular the CCA re-encryption runs each
  component's encapsulation on coins derived from a candidate `m`, and some components
  sample by rejection, so their running time can depend on those coins. This crate
  relies on liboqs here and has not analysed or measured it.
- The allocator (memory freed without `zeroize` is not wiped), the compiler (masks are
  not guaranteed to stay branch-free under every optimisation, and moves of arrays can
  leave stack copies that `zeroize` cannot reach), the CPU, the `keccak` and `subtle`
  crates, and the OpenSSL or system random source used through liboqs.
- Measurements: no timing measurements were made. There was one instruction-level
  inspection, done once by hand when the crate was written (arm64, rustc 1.95.0,
  release mode), through `#[inline(never)]` wrappers in a throwaway crate: `gf_mul`,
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

1. The final branch of `decaps` and `cca_decaps` between returning the key and
   returning `Rejected`. The result itself reveals it.
2. The CPA core returns `Error::Liboqs` when any available component's decapsulation
   reports an error; it decides this after decapsulating all components. Version 0.2
   of `rhei_decaps` raised in that case; version 0.3 skips the component instead
   (difference 5 below). The only liboqs 0.16.0 decapsulation error seen for these
   components is ML-KEM's FIPS 203 check of the receiver's own secret key; for a
   tampered ciphertext of the right length all five return success with an
   implicit-rejection key (tested with one flipped byte per component). The CPA core
   is not meant to resist chosen ciphertexts in any case.
3. `Component::decaps`, the public single-component helper, returns an error when liboqs
   does; the combiner's CCA path uses the masked status instead.
4. Errors from re-encryption inside the subset search stop the search. For these
   components encapsulation fails only on an invalid public key, which is public.

Timing differences that remain, and why they concern public information:

- The number of subsets, `C(|available|, k)`, depends on the unavailable set (an input)
  and on `k` (part of the ciphertext). It is not capped (see "What is implemented").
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

Compared with version 0.3 of `rhei/rhei.py` at unit weights. The keys and ciphertexts
are the same on every input that both accept; these are the remaining differences:

1. Not ported: share weights (the `weights` arguments, `share_weights`,
   `share_points`, `minimal_family_sets`, `weighted_threshold`), the isogeny ideal
   component, the threshold rules, bulletins, signatures, the simulation, the Hedge
   learner and the `BREAK_LOG` side effect of `rhei_encaps`. Only the unit-weight KEM
   layer is ported.
2. Types. Epochs are `u64` and `k` is `usize`; Python accepts any integer as an epoch
   (negative, or above 2^64 - 1). Bodies and check values are `[u8; 32]`, the CPA tag
   is `[u8; 16]` and every part has both of its fields, so some inputs that Python has
   to judge cannot be written down here: a body, tag or check value of another length
   (Python: malformed, except that the CPA core skips a component whose body has
   another length), a part that is `None` (Python CPA: `missing component ciphertext`)
   and parts given as lists instead of tuples (accepted by Python since version 0.3).
3. Shape of a ciphertext. Both refuse `k` outside `1..=n` and a number of parts other
   than `n` as malformed, in the CPA core as well (Python 0.3: `_is_cpa_ciphertext`
   and `_is_cca_ciphertext`; here `Error::Malformed`). Version 0.2 of the CPA core did
   not validate the shape; that difference is gone. One difference of order remains:
   `decaps` checks the policy before the shape and Python checks the shape first, so a
   CPA ciphertext that fails both is `PolicyMismatch` here and malformed there.
   `cca_decaps` checks the shape first, as Python does.
4. Threshold and list lengths. Both refuse `k` outside `1..=n` at encapsulation
   (Python 0.3: `_check_threshold`; here `Error::InvalidArguments`). All five functions
   here (`encaps`, `cca_encrypt`, `cca_encaps`, `decaps`, `cca_decaps`) also refuse an
   empty component list, more than 255 components, and a public or secret key list
   whose length differs from the component list, with `Error::InvalidArguments`.
   Python does not check the number of components when `weights` is `None`, and it
   still zips the lists silently: surplus keys are ignored; with too few public keys
   `rhei_encaps` returns a ciphertext with too few parts, which its own decapsulation
   rejects as malformed for the same component list; with too few secret keys
   `rhei_decaps` and `rhei_cca_decaps` never open the components past the end of the
   list and still return the key when `k` shares remain; with too few public keys
   `rhei_cca_decaps` computes another context and rejects.
5. A failing component in the CPA core. Version 0.3 of `rhei_decaps` skips a component
   whose decapsulation raises `ValueError` or `RuntimeError` (`_open_shares`) and still
   returns the key when `k` healthy shares remain; version 0.2 let the exception
   propagate. This crate still behaves like version 0.2: `decaps` returns
   `Error::InvalidLength` when a secret key or a ciphertext part of an available
   component has the wrong length, and `Error::Liboqs` when liboqs reports an error for
   one. So a valid CPA ciphertext opened with one broken secret key is accepted by
   Python 0.3 and refused here. The CCA variant absorbs a failing component on both
   sides.
6. Subset search. Python 0.3 enumerates the minimal sets of components that carry `k`
   shares; at unit weights these are the k-subsets of the opened components in
   `itertools.combinations` order, as in version 0.2. Python returns at the first
   subset that verifies and, in the CCA variant, skips repeated candidates and compares
   the check value before it re-encrypts. This crate visits every subset of the
   available components, masks the subsets that contain a failing component, and
   compares the whole re-encrypted ciphertext, which contains the check value. The
   result is the same on every input: the key of the first subset in that order that
   passes, or a rejection.
7. Re-encryption errors abort the CCA search here at the first subset, whereas Python
   only meets them for a candidate that passes the check value. Both end in an error.
8. Counting available components. Both ignore repeated and out-of-range indices in the
   unavailable set. This crate counts the available components before it opens
   anything (`NotEnoughComponents`), as Python's CCA variant does; Python's CPA core
   counts the shares it could open, so a component that fails to open also counts as
   missing there (see 5).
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
    3, 5, 7 and 8 name the known cases.
