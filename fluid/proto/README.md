# Reference protocol (v0.4.1)

This is research code and is not for production use (it is not constant time and has no side-channel protection).

| File | Contents |
|---|---|
| `fluid_proto.py` | Chain, path and hub channels, MAC, commit rule, log, fork detection, revocation, audit, threshold Shamir |
| `mlkem.py` | ML-KEM (FIPS 203) 512/768/1024, `hashlib` only; NIST ACVP 240/240 |
| `hashsig.py` | Lamport + Merkle stateful hash-based signature, `hashlib` only |
| `test_scenarios.py` | 16 scenario tests |

```sh
python3 test_scenarios.py                          # 16 scenarios
python3 -I ../check/mlkem_acvp.py ../check/acvp .  # official NIST vectors
```

Real components: ML-KEM path channels, hash-based signatures, MAC, Shamir.
Abstract components: HQC / Classic McEliece / FrodoKEM paths (ideal channel), the log
(a local list), the network.
