# Fluid: symbolic model in Tamarin

Research code. This is a bounded symbolic model of a research protocol, written to find
modelling errors and to check a few properties by machine. It is not a certification of
the protocol, and a verified lemma says nothing outside the model described here.

Tools: Tamarin 1.12.0, Maude 3.5.1.

The model follows version 0.6.2 of the paper
(`../fluid_layered_key_establishment_v0_6_en.pdf`) for the confirmation step: one
confirmation pad per party, the epoch number in the confirmation hash, commit and lost
epoch (Construction 5.1 and Definition 4.6). The hub messages are signed as in
Construction 12.7, with one relay per epoch and without the commitments. Everything else
is left out or simplified; the sections below say how.

## Files

| File | Content |
|---|---|
| `fluid.spthy` | the theory: rules, restrictions, lemmas (it has no comments; this file is its documentation) |
| `fluid.oracle` | goal ranking for the proof search (Python 3) |
| `run.sh` | runs each lemma in its own prover process with a time limit and prints one line per lemma |

## Commands

From the repository root, `make check-tamarin` runs the fifteen proved lemmas of the
default instance and expects the line `TAMARIN: 15 of 15 lemmas verified` (about one
minute).

From this directory:

```
./run.sh 600
./run.sh 600 "-DTHREE"
./run.sh 600 "-DXORSHARES"
./run.sh 1500 "" secret_A_key chain_secret
```

The first argument is the time limit per lemma in seconds, the second the flags of the
instance, the rest an optional list of lemmas (default: all lemmas of the instance,
including those that do not finish). `JOBS` sets the number of parallel prover processes
(default 8), `THREADS` the threads per process (default 1). `run.sh` copies the theory
and the oracle to `$TMPDIR/fluid-formal/` and works there. The command behind each line
is

```
tamarin-prover +RTS -N1 -RTS FLAGS --quiet --heuristic=o --oraclename=fluid.oracle --prove=LEMMA fluid.spthy
```

## What is modelled

Parties A and B with long-term signing keys, one network path, one hub H, chain depth
c = 1, two epochs (three with the flag `THREE`).

| Message | Model |
|---|---|
| M1, B to A | signed (epoch, fresh ephemeral public key): the receiver of the path signs its key |
| M2, A to B | signed (epoch, `aenc(<p, e>, ephemeral key)`): the KEM of the path is asymmetric encryption under a fresh ephemeral key |
| M3, A to H | signed (epoch, `<u, tag> xor padA`) |
| M3, H to B | signed (epoch, `<u, tag> xor padB`) |
| M4, log | signed (epoch, name, confirmation value), one record per party |

`p` is the path share, `u` the hub share, `e` the extension that keys the tag, and
`tag = h('tag', e, epoch, u)` stands for the one-time MAC of Construction 5.4.

Fresh material and coordinates. The fresh material of an epoch is `f = mix(p, u)`. The
function `mix` is free: an ideal combiner, `f` is known only to who knows both shares.
With the flag `XORSHARES` the material is `f = p xor u`. The six coordinates of `f` are
the free unary functions `s0, a0, b0` (block 0: secret part, pad of A, pad of B) and
`s1, a1, b1` (block 1, the next state). With the material `fp` of the last committed
epoch as state:

```
khat(f, fp)     = s0(f) xor s1(fp)
padA(f, fp)     = a0(f) xor a1(fp)
padB(f, fp)     = b0(f) xor b1(fp)
state(f)        = <s1(f), a1(f), b1(f)>
confP(x, f, fp) = padP(f, fp) xor h('confirm', P, x, khat(f, fp), state(f))
```

So the chain (fresh block 0 plus state block), the confirmation pads and the one-time
pads of the hub use the built-in XOR theory. A state fact carries `fp` as a handle; only
its block 1 coordinates are used or revealed. The empty state (start, or after a lost
epoch) is the public constant `'nil'`: its coordinates are public terms, which for the
adversary is the same as the all-zero state of the paper.

Rules.

- `Setup`: keys, one pair of pads per epoch, one relay token per epoch for the hub.
- `B_start`: B opens the epoch with a fresh ephemeral key (M1).
- `A_send`: A checks M1, draws `p`, `u`, `e`, sends M2 and M3 and publishes its
  confirmation value at once (A is the sender of both shares).
- `Hub_relay`: once per epoch, for a message signed by A, the hub removes the pad of A
  and adds the pad of B. The rule outputs the pad difference `padA xor padB` in clear and
  the relayed message only inside the signature of the hub. The adversary delivered the
  input, so the pad difference gives it exactly the relayed message; writing it this way
  keeps received variables out of clear outputs.
- `B_unmask`, `B_recv`: B checks the signature of the hub, removes its pad, checks the
  signature of A, decrypts, checks the tag, computes the key and publishes its
  confirmation value. Removing the pad is a rule of its own so that no rule matches a
  pattern under XOR on its left-hand side.
- `A_commit`, `B_commit`: the party reads the signed value of its counterpart, equal to
  its own computation; the new state is `f`, the secret part is the key of the epoch.
- `A_lost`, `B_lost`: a party that published may give up at any time (timeout or
  mismatch). `A_lost_idle`, `B_lost_wait`: a party that did not publish takes the step
  when it reads a signed record of the epoch under the name of A or B. In all four the
  state becomes empty (the chain step with zero fresh material, for c = 1).

Receivers match on the signature alone. Every honest signer publishes the signed message
next to the signature, so the adversary has the message whenever it has the signature.
Tamarin's message derivation check reports these matches (variables `pkE`, `c`, `e`,
`p` in `A_send`, `Hub_relay`, `B_unmask`, `B_recv`, `A_lost_idle`, `B_lost_wait`); the
summary therefore shows `WARNING: 1 wellformedness check failed!`. This is the only
wellformedness report of the file.

Adversary: the Dolev-Yao network, plus

| Rule | Paper | Reveals |
|---|---|---|
| `Reveal_path` | recorded path whose family is broken | the ephemeral KEM secret of an epoch |
| `Reveal_hub` | compromised hub | both pads of an epoch and the signing key of the hub |
| `Reveal_sig` | signing key alone | the signing key of A or of B |
| `Compromise_idle` | endpoint compromise | the state of A at the start of an epoch and its signing key |
| `Compromise_pending` | endpoint compromise | every coordinate of the fresh material of the epoch, the whole key (secret part and both pads) and the signing key of A |

A reveal may happen at any time, also after the epoch.

Instances.

| Flag | Instance |
|---|---|
| none | two epochs, shares combined by `mix`, B accepts any term as a share |
| `THREE` | three epochs, and the lemmas on the lost epoch |
| `XORSHARES` | shares combined by XOR; B then accepts only atomic values (fresh names) as shares, which keeps the XOR unification small |

## Restrictions

| Restriction | Justification |
|---|---|
| `setup_once` | the bounded instance has one pair of parties and one hub |
| `once_start`, `once_send`, `once_recv` | a party runs each epoch once. This already follows from the linear state facts of the model (a state fact is consumed by the step); the restrictions state it for the prover and remove no behaviour |

## Proof search

The default goal ranking of Tamarin does not finish on this model. `fluid.oracle` orders
the goals: for the `link_` lemmas state facts first; for the other lemmas the facts that
fix the main protocol step, then knowledge goals on fresh names, ciphertexts and sums,
then signatures, and at the end the history of the parties and the reveal actions. The
agreement lemmas and `secret_epoch_key` use slightly different orders, chosen by lemma
name. For the `exec_` lemmas and five helper lemmas the oracle leaves the default order.
An oracle only orders proof goals; it cannot make a false lemma provable.

Helper lemmas are marked `[reuse]`: Tamarin proves each one and then uses it in the
proofs of the lemmas that follow it in the file. Only proved lemmas carry the mark. The
two helper lemmas `secret_A_key` and `secret_A_state` are not proved and are not marked,
so no lemma of the file is reported as verified on unproved ground.

## Results

Runs of 10 December 2026 on the final file, six prover processes with one thread each.
The fifteen lemmas below are verified in all three instances; the table gives the number
of proof steps. On the default instance each lemma took 17 to 33 seconds and the whole
run about one minute; the instance `THREE` took 102 seconds and `XORSHARES` 60 seconds.

| Lemma | Statement in words | Steps: default, `THREE`, `XORSHARES` |
|---|---|---|
| `exec_two_epochs` | an honest run exists in which A and B commit epochs 1 and 2 with equal keys, without reveal and without lost epoch | 36, 36, 38 |
| `agree_B_with_A` | if B commits an epoch then A published in that epoch with the same key, the same fresh material and the same two shares, unless the signing key of A was revealed before | 16, 24, 41 |
| `agree_A_with_B` | if A commits an epoch then B published in that epoch with the same key and the same fresh material, unless the signing key of B was revealed before | 28, 48, 33 |
| `sk_secret` | a signing key of A or B is known only after its reveal | 20, 28, 20 |
| `hubsk_secret` | the signing key of the hub is known only after a hub reveal | 4, 5, 4 |
| `ek_secret` | the ephemeral secret of epoch x is known only after the path reveal of x | 29, 41, 29 |
| `pad_a_secret` | the pad of A of epoch x is known only after the hub reveal of x | 64, 98, 69 |
| `pad_b_secret` | the pad of B of epoch x is known only after the hub reveal of x | 22, 32, 22 |
| `origin_m1` | the ephemeral key that A answers was published by B in that epoch, unless the signing key of B was revealed before | 56, 92, 57 |
| `origin_m2` | the path share and the extension that B accepts were sent by A in that epoch to the ephemeral key of B, unless the signing key of A was revealed before | 55, 87, 110 |
| `hub_share_secret` | the hub share that A sends in epoch x is known only after the hub reveal of x (no condition on signing keys) | 11, 16, 12 |
| `path_share_secret` | the path share that A sends in epoch x is known only after the path reveal of x, unless the signing key of B was revealed before A sent | 33, 58, 34 |
| `link_first` | the state of a party is empty in epoch 1 | 7, 7, 7 |
| `link_commit` | the state of a party is the fresh material of the epoch it committed last | 27, 120, 27 |
| `link_lost` | the state of a party is empty after a lost epoch | 53, 147, 53 |

Not established. None of the following lemmas is proved or refuted, and nothing is
claimed from them.

| Lemma | Statement in words | Runs |
|---|---|---|
| `secret_A_key` | the key that A computes in epoch x is secret unless both channels of x are revealed, or A is compromised in x, or the signing key of B was revealed before A sent | no result within 420 s on the final file and within 1500 s earlier |
| `secret_A_state` | the secret coordinate of the state that A computes in epoch x is secret under the same conditions, also excluding a compromise of A in the next epoch | the same |
| `secret_epoch_key` | the key that a party commits in epoch x is secret unless the path and the hub of x are both revealed, or A is compromised in x, or a signing key was revealed before the commit | no result within 420 s on the final file |
| `chain_secret` | a party that commits epochs 1 and 2: the key of epoch 2 is secret although every channel of epoch 2 may be revealed, if epoch 1 has an unrevealed channel, no signing key was revealed before the commit of epoch 1 and A is not compromised in epochs 1 and 2 | no result within 1500 s |
| `sanity_all_channels`, `exec_attack_all_channels` | attack expected: the chain lemma without any condition on the channels, and its existence form | no result within 1500 s and 480 s |
| `sanity_endpoint`, `exec_attack_endpoint` | attack expected: the chain lemma without the condition on a compromise in epoch 1, and its existence form | no result within 1500 s and 480 s |
| `two_values_need_leak` | if A and B publish values computed from different fresh material in one epoch, then the signing key of A was revealed before, or the path and the hub of that epoch were both revealed before | no result within 1500 s |
| `lost_then_secret` (`THREE`) | epoch 2 is lost for both parties and both commit epoch 3 with the same key: this key is secret if epoch 3 has an unrevealed channel, A is not compromised in epoch 3 and the signing key of A was not revealed before the commits | no result within 1500 s |
| `exec_lost_impersonation`, `exec_lost_two_values` (`THREE`) | the two lost-epoch scenarios exist, and epoch 3 then commits on both sides | no result within 1500 s |
| `sanity_share_order`, `exec_share_swap` (`XORSHARES`) | attack expected: A commits although B received the two shares on swapped channels | no result within 1500 s and 480 s |

The runs with the limits of 1500 s and 480 s were made while the model was written, on
states of the file in which `secret_A_key` and `secret_A_state` were still marked
`[reuse]`; no rule has changed since. With those marks Tamarin printed
`secret_epoch_key (all-traces): verified (76 steps)`. That proof rested on the two
unproved helper lemmas, so the marks were removed, and on the final file the lemma does
not finish.

Proof search on this model is slow where the adversary has to derive an XOR sum: for each
such goal Tamarin explores deconstruction chains from every message.

## What the model does not cover

- Hashing, signatures and encryption are ideal. The model cannot distinguish
  information-theoretic from computational secrecy, so the perfect secrecy of
  Theorem 6.1 and its bound `2 a eps_conf` are out of its reach. A verified secrecy lemma
  would mean: no symbolic derivation of the key exists.
- One-time pad reuse and the leak of a hash relation (Correction 17 of the paper) are
  visible only if the adversary can cancel pads by XOR. Here the confirmation pads are
  XOR coordinates, so the cancellation exists in the model, but no lemma tests it: a
  lemma with an XOR term in its formula is rejected by Tamarin as malformed, and the
  test rule that would be needed instead was not written.
- The coordinate functions are free. The model does not know that the coordinates of an
  XOR of two strings are the XOR of their coordinates, so relations between keys that
  come from shifting a share by a known difference (Remark 5.5) are invisible. For the
  same reason the pads of the hub cover the pair `<u, tag>` as one term and a ciphertext
  cannot be changed bit by bit.
- In the default instance the shares are combined by an ideal combiner, not by XOR. The
  instance `XORSHARES` uses XOR and restricts B to atomic shares.
- Endpoint compromise is modelled for A only. When the parties agree, B holds the same
  values; the other secrets of B are covered by `Reveal_sig` and `Reveal_path`. A
  compromise reveals coordinates, not the share terms, and not the extension `e`. The
  remaining hub pads that a compromise exposes (Definition 4.2(b)) are expressed by
  `Reveal_hub`, which a lemma has to list for the later epochs.
- One path in one direction (A sends, B receives), one hub, depth 1, two or three epochs.
- No session identifier, no nonces, no counterpart field in the record; the detection of
  active use (Theorem 11.2), revocation, the audit of the hub and the commitments and
  pad slices of the attributable relay are not modelled.
- The log is the network: a record is a signed message. One party may commit an epoch
  that the other loses. A commit does not require that the log holds no forged record in
  the name of the party (Definition 4.6), and a party does not take the first record only.
- Decryption under the wrong key fails explicitly. A KEM with implicit rejection returns
  a pseudorandom share instead.
- The thresholds, the ramp variant, family rotation, the randomness subsystem and the
  economics (bond, betrayal reward) are not modelled.

## What the modelling work showed

Checked by a verified lemma:

- `hub_share_secret` has no condition on signing keys: the hub share is protected by
  the pads alone. The leakage predicate of the paper counts every epoch in which a party
  is impersonated as a full leak; for the hub share this is more than the model needs,
  so the predicate is on the safe side.
- Agreement is on the fresh material, not on the shares, when only the key of the
  counterpart is trusted: `agree_A_with_B` holds for the material, and for the two
  shares only in the direction `agree_B_with_A`.

Found by reading while modelling, not checked by a lemma, with what version 0.6.2 of the
paper says about each:

- Records. The model signs the log records. The record format of the paper had no
  signature, although its statements speak of records written under a stolen signing
  key. Version 0.6.2 says that a record is signed by the party that it names.
- One stolen key. The remark on why one pad per party is needed (Remark 6.9, case (1))
  said that an adversary with a stolen signing key takes the place of each party towards
  the other. With M1 signed by the receiver and M2 by the sender, one key replaces the
  messages of one party only. Two different values in one epoch need the signing key of
  a sender, or a forged hub share (path and hub of the epoch revealed, Remark 7.5), which
  needs no signing key of a party. Version 0.6.2 words the case in this way. The lemma
  `two_values_need_leak` states it for the model; its proof search did not finish.
- Timeouts. "The record of the counterpart does not appear in time" is a local timeout,
  so one party can commit an epoch that the other declares lost. The paper says so
  (Proposition 7.3(c) and the item on lost epochs in its section on what remains open).
- M2. The signature of the sender covers the ciphertext, not the ephemeral public key.
  The binding to the receiver rests on the failure of decapsulation under another key.
  With implicit rejection the receiver obtains a pseudorandom share and only the tag of
  a hub share rejects it; with no hub the receiver writes a confirmation value computed
  from its state and that share, and the epoch is lost.
- Depth 1. For c = 1 a lost epoch empties the state, so a relation between the two
  confirmation values of a lost epoch concerns a block that is discarded. The pad of
  each party matters from c = 2 on, which this model does not reach.
- Shares and their sum. Version 0.6 defined agreement by the shares, but a confirmation
  value depends on their XOR only. Since version 0.6.1 a matched comparison is defined by
  the secret part and the state, which is what a confirmation value can confirm.
