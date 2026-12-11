# Scythe v0.2.4: harvest now, decrypt later, everlasting key capacity

RESEARCH CODE; not for production use (not constant time, no side-channel protection).

Scythe is a model of the adversary that records traffic today and reads it when the key
encapsulation family falls. Two budgets: it records at most `r` of the `n` paths of an
epoch, and over time it obtains at most `d` discoveries, each of which breaks every
family whose kill set contains it. The note connects the multi-path layer of Fluid
(`../fluid`) with the kill sets and the threshold rule of Rhei (`../rhei`).

| File | Contents |
|---|---|
| `scythe_v0_2_en.pdf` / `.tex` | Definitions, theorems and proofs |
| `scythe_v0_2.pdf` / `.tex` | The same paper in Turkish |
| `scythe.py` | The model: coverage (also for hybrid components), capacity, allocation game, price of a key symbol, ramp scheme, chain, streaming generator, lifetime |
| `test_scythe.py` | Nine scenarios, including a 600-epoch timeline on the portfolio of Rhei |
| `check/secrecy_exhaustive.py` | Exhaustive and rank-based checks of the secrecy theorems on small fields |
| `check/allocation_game.py` | Exhaustive check of the allocation theorems on small kill-set configurations |
| `check/sizes_oqs.py` | Compares the component sizes used for prices with liboqs |
| `lean/Scythe.lean` | Lean 4 proofs of the arithmetic core (see `lean/README.md`) |
| `submission/scythe_submission.pdf` / `.tex` | The submission edition: the English paper with an introduction in front and the release notes as an appendix; the theorem numbers are those of the paper. Generated, do not edit by hand |
| `submission/introduction.tex` | The introduction of the submission edition |
| `submission/make_submission.py` | Builds the submission edition from `scythe_v0_2_en.tex`; `make check-submission` fails when the edition is out of date |

## Running

No dependencies beyond Python 3 and the `rhei/` directory next to this one (the
portfolio and the depth rule are imported from `rhei.py` in ideal mode, so liboqs is
not needed).

| Command (from the repository root) | Expected |
|---|---|
| `python3 scythe/check/secrecy_exhaustive.py` | SECRECY CHECKS PASSED |
| `python3 scythe/check/allocation_game.py` | ALLOCATION CHECKS PASSED |
| `python3 scythe/test_scythe.py` | ALL TESTS PASSED |
| `.venv/bin/python scythe/check/sizes_oqs.py` | SIZES MATCH liboqs 0.16.0: 5 families (needs liboqs, see `../rhei/README.md`) |
| `lean scythe/lean/Scythe.lean` | twelve axiom lines, no sorryAx |

## Main results

1. A path leaks only if it was recorded and its family is broken, so the worst-case
   number of leaking paths is `min(r, cov_d(a))`, and the key capacity of an epoch with
   `s` silenced paths is `n - s - min(r, cov_d(a))` symbols (zero if this is negative).
   The part `n - s - r` is everlasting; the rest lasts until the discoveries exceed `d`.
2. What protects a key symbol is the number of coefficients of the sharing that are
   left unused, not its position: all symbols used from one sharing fall together, so
   keys with different lifetimes need separate sharings, and separate sharings are
   optimal: `E / C_inf + V / C_d <= w`.
3. Binding paths to families is a zero-sum game. For one discovery its value is one
   over the fractional hitting number of the kill sets. One share per family is not
   optimal: in the portfolio of Rhei one discovery reads half of the paths instead of a
   third.
4. Tolerating `c` consecutive lost epochs costs a factor `c + 1` in rate, and the chain
   of Fluid meets this bound when one party sends.
5. Under a total recording budget of `M` symbols exactly `t - M` everlasting key
   symbols exist after `t` transmitted symbols, by a causal Reed-Solomon construction.
6. If discoveries arrive as a Poisson process, a key protected at depth `d` outlives a
   lifetime `L` except with probability `P[Poisson(rate * L) > d]`.
7. Extensions: hybrid components (a family falls only when several discoveries meet),
   the price of a key symbol in bytes (15689 bytes per epoch at depth 1 with sntrup761
   and HQC-3, against 286850.5 with one path per family), and an example in which no
   allocation is optimal at every depth.

## Limits

The recording budget counts whole symbols, not arbitrary functions of the traffic; the
kill sets and the arrival rate of discoveries are assumptions; `best_allocation` is a
brute-force search meant for small portfolios. See the last section of the paper.
Independent reviews led to eight corrections (versions 0.1.1, 0.2.1, 0.2.2 and
0.2.3); they are listed in the release notes of the paper. Discovery names must be strings or integers:
a tuple or set inside a kill set is read as a clause.
