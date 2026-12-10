# Rhei: research on key establishment under diversified assumptions

Three research papers and one short note, with their reference code and checks, and
one Rust crate.
The common idea: do not rest a key on one hardness assumption. Spread it over
structurally different families and over several paths, and say exactly how many
discoveries, recordings and failures the key survives.

This is research code and is not for production use. It is not constant time and has
no side-channel protection. The papers are not peer reviewed.

The work is predominantly AI-generated, in the terms of the Generative AI Policy of the
IACR. AI systems (the models Claude Fable 5.2 and Claude Opus 5.5 of Anthropic, used
through the agent Claude Code) produced the papers, the code and the reviews that the
release notes mention; the author posed the questions, set the direction and decided
between alternatives. No independent human expert has checked the proofs. Every paper
says so on its first page.

## Contents

| Directory | Paper | What it is |
|---|---|---|
| `fluid/` | Fluid Layered Key Establishment, version 0.6.7 | Two parties derive a key over several network paths bound to different KEM families and over relay hubs with one-time pads; a shift-register chain carries secrecy across epochs. |
| `rhei/` | Rhei, version 0.3.1 | A KEM combiner: the session secret is shared with a threshold scheme over several KEM families, and the threshold follows signed status bulletins about broken families. |
| `scythe/` | Scythe (harvest now, decrypt later), version 0.2.4 | A model of an adversary who records traffic today and breaks families later: how many key symbols stay secret for ever, and how to allocate paths to families. |
| `dualring/` | The dual-ring core, version 0.1.3 | A short note that defines the problem of one secret in two rings with opposed algebra and proves what follows from the definition: a common secret is a weakest link; the two projections of a glued secret are dependent, and whether it survives the fall of one ring is open. No absolute hardness claim. |
| `rust/rhei-kem/` | none | A Rust port of the KEM layer of Rhei, with unit weights and with weighted shares, that matches the Python reference byte for byte; it includes a timing experiment. |

Every paper exists in English and in Turkish with the same statements:

| Paper | English | Turkish |
|---|---|---|
| Fluid | `fluid/fluid_layered_key_establishment_v0_6_en.pdf` | `fluid/akiskan_katmanli_model_v0_6.pdf` |
| Rhei | `rhei/rhei_v0_3_en.pdf` | `rhei/rhei_v0_3.pdf` |
| Scythe | `scythe/scythe_v0_2_en.pdf` | `scythe/scythe_v0_2.pdf` |
| The dual-ring core | `dualring/dualring_v0_1_en.pdf` | `dualring/dualring_v0_1.pdf` |

The LaTeX sources are next to the PDFs. The version on the title page of a paper can
be ahead of the number in its file name.

## How to read the papers

Every statement carries a status tag: Proved, Known, Tested, Lean, Assumption or Open.
"Tested" means that a program in this repository checks the statement, exhaustively on
small parameters or numerically; the papers quote the counts those programs print.
Errors found after a version was written are listed as numbered corrections in the
release notes at the start of each paper.

## Setup

Python 3 is enough for the checks that use no external library. The real KEM
components other than ML-KEM come from liboqs 0.16.0:

```sh
brew install liboqs
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

The Lean files need Lean 4 (4.36.0 was used). The Rust crate needs a Rust toolchain and
the same liboqs.

## Running the checks

| Command | Needs | What it runs |
|---|---|---|
| `make check-pure` | Python 3 | Fluid: official ML-KEM vectors, the scenarios with ideal channels in place of the liboqs families, the ramp and view checks and the mirror of the Lean statements. Rhei with ideal liboqs families: tests and the threshold, simulator, weighted rule, board and decoder checks. Scythe: secrecy, allocation and scenario checks. Dual-ring note: the algebra on toy parameters. |
| `make check` | the virtual environment, Lean | Everything above, the Fluid scenarios and the Rhei tests with real components, the official vectors of the liboqs components, the component sizes, and the Lean files. |
| `make check-interop KYBER_PYTHON=/path/to/python` | a Python with kyber-py | ML-KEM of this repository against kyber-py. |
| `make check-rust` | Rust, liboqs, the virtual environment | The tests of the crate and the interoperability check with the Python reference in both directions. |
| `make check-tamarin` | Tamarin 1.12.0, Maude | The fifteen proved lemmas of the symbolic model of Fluid (about one minute). The lemmas on key secrecy are not established and are not part of the target; see `fluid/formal/README.md`. |

A target passes when `make` exits with status 0. The expected last line of each
program is listed in the README of its directory: `fluid/proto/README.md`,
`fluid/formal/README.md`, `rhei/README.md`, `scythe/README.md`, `dualring/README.md` and
`rust/rhei-kem/README.md`.

The workflow in `.github/workflows/checks.yml` runs `make check-pure` when it is
started by hand.

## Layout

| Path | Contents |
|---|---|
| `fluid/proto/` | Reference protocol, ML-KEM (FIPS 203), hash-based signatures, scenarios |
| `fluid/check/`, `fluid/lean/` | Vector and rank checks; Lean 4 statements of the core lemmas |
| `fluid/formal/` | Bounded symbolic model of the protocol for the Tamarin prover, with its results and limits |
| `rhei/rhei.py`, `rhei/test_rhei.py` | Prototype of the combiner and its tests with a 600-epoch simulation |
| `rhei/check/` | Official vectors and exhaustive checks of the rules and of the decoders |
| `scythe/scythe.py`, `scythe/test_scythe.py` | Model code of Scythe and its scenarios |
| `scythe/check/`, `scythe/lean/` | Exhaustive secrecy and allocation checks; Lean 4 arithmetic core |
| `dualring/` | The dual-ring note and its check |
| `rust/rhei-kem/` | The Rust crate with its tests and interoperability tools |
| `eprint/` | Titles, abstracts, categories and keywords of the English editions for a submission to the IACR Cryptology ePrint Archive, generated from the papers; what the archive asks for |

## License

Copyright 2026 Baturalp Güvenç.

The code in this repository (Python, Rust, Lean, the Tamarin model and the build files)
is licensed under the Apache License, Version 2.0; see `LICENSE`.

The papers, that is the `.tex` sources and the `.pdf` files in `fluid/`, `rhei/`,
`scythe/` and `dualring/`, are licensed under Creative Commons Attribution 4.0
International (CC BY 4.0): https://creativecommons.org/licenses/by/4.0/

The official test vectors under `fluid/check/acvp/` are third-party material and are
not covered by these licenses.
