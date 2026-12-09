# Lean 4 core of the harvest-now-decrypt-later note

RESEARCH CODE; not for production use.

`Hndl.lean` checks the arithmetic skeleton of the note with Lean 4 (no Mathlib). It
compiles with Lean 4.36.0 without errors or warnings; every theorem depends on at most
`propext` and `Quot.sound`, and none on `sorryAx`.

| Theorem | Statement of the note |
|---|---|
| `leak_count` | a leak count bounded by the recording budget and by the coverage is bounded by their minimum |
| `no_dividend_when_all_break`, `recording_irrelevant`, `dividend` | parts (a), (b) and (c) of the capacity corollary |
| `everlasting_floor` | the everlasting capacity never exceeds the capacity |
| `used_symbols_safe`, `relations_known` | used key symbols fit the capacity exactly while the leaks stay within the unused coefficients; beyond that the number of known relations is the excess |
| `tight_bound` | a positive rate with any burst tolerance and any number of symbols per path implies the tight bound of Fluid, silenced plus leaking paths below the number of paths |
| `sum_ge`, `sum_le`, `later_terms_average_less` | in a nonincreasing sequence the later terms average at most as much as the earlier ones |
| `tier_line` | the trade-off between an everlasting key and a dividend key, in cross-multiplied form, for natural numbers |

Not formalised: the secrecy of the ramp scheme (Vandermonde matrices over a finite
field), linear programming duality for the allocation game, and the entropy arguments
of the converses. For those the note gives proofs and the programs in `../check/` give
exhaustive checks on small parameters. `tier_line` takes as hypotheses the two entropy
inequalities that the proof of the note derives, and it is stated for natural numbers:
rational values follow by clearing denominators, real values are not formalised.

## Running

```sh
brew install elan-init
elan default stable
lean hndl/lean/Hndl.lean
```

Expected: twelve lines of the form `'Hndl.x' depends on axioms: [propext, Quot.sound]`
and no error. When the machine is offline, elan may first print a notice that it could
not query the latest release.
