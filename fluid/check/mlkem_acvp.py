"""Tests mlkem.py against the official ML-KEM vectors of NIST ACVP-Server.
Usage: python3 -I mlkem_acvp.py check/acvp proto
Vectors: github.com/usnistgov/ACVP-Server, gen-val/json-files/ML-KEM-*-FIPS203"""
import json, sys, os
base, proto = sys.argv[1], sys.argv[2]
sys.path.insert(0, proto)
import mlkem

def _load(*names):
    for n in names:
        f = os.path.join(base, n)
        if os.path.exists(f):
            return json.load(open(f))
    raise FileNotFoundError(names)
kg = _load("ML-KEM-keyGen-FIPS203/internalProjection.json", "ML-KEM-keyGen-internalProjection.json")
ed = _load("ML-KEM-encapDecap-FIPS203/internalProjection.json", "ML-KEM-encapDecap-internalProjection.json")
hx = bytes.fromhex
stats = {}
def rec(name, ok):
    s = stats.setdefault(name, [0, 0]); s[0] += ok; s[1] += 1

for g in kg["testGroups"]:
    ps = g["parameterSet"]
    for t in g["tests"]:
        ek, dk = mlkem.keygen_internal(hx(t["d"]), hx(t["z"]), ps)
        rec(f"keyGen {ps}", ek == hx(t["ek"]) and dk == hx(t["dk"]))

for g in ed["testGroups"]:
    ps, fn = g["parameterSet"], g["function"]
    for t in g["tests"]:
        if fn == "encapsulation":
            K, c = mlkem.encaps_internal(hx(t["ek"]), hx(t["m"]), ps)
            rec(f"encaps {ps}", K == hx(t["k"]) and c == hx(t["c"]))
        elif fn == "decapsulation":
            K = mlkem.decaps_internal(hx(t["dk"]), hx(t["c"]), ps)
            rec(f"decaps {ps}", K == hx(t["k"]))
        elif fn == "encapsulationKeyCheck":
            rec(f"ekCheck {ps}", mlkem.check_ek(hx(t["ek"]), ps) == t["testPassed"])
        elif fn == "decapsulationKeyCheck":
            rec(f"dkCheck {ps}", mlkem.check_dk(hx(t["dk"]), ps) == t["testPassed"])

tot = ok = 0
for k, (a, n) in sorted(stats.items()):
    print(f"{k:24s} {a}/{n}"); ok += a; tot += n
print(f"TOTAL {ok}/{tot}")
sys.exit(0 if ok == tot else 1)
