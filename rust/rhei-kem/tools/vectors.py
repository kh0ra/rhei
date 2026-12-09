import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "rhei"))

import oqs_components
import rhei

COMPONENTS = [comp for comp, _ in rhei.PORTFOLIO if comp.real]
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "python_vectors.json"
FULL = [0, 1, 2, 3, 4]
PARAMETERS = [
    (8, 3, FULL, []),
    (9, 4, FULL, []),
    (10, 5, FULL, []),
    (11, 3, FULL, [1, 4]),
    (12, 2, [3, 0, 2], [0]),
]
HASH_INPUTS = [
    [b"rhei-share", 1, 11, 4, 6, bytes(32)],
    [b"rhei-share", 11, 1, 4, 6, bytes(32)],
    [],
    [b"", 0, 2**64 - 1, "", "ML-KEM-768", chr(252) + chr(0x4E2D)],
    [[], [b"a", [1, "b", [b""]]], (11,), (1, 1)],
]


def json_item(value):
    if isinstance(value, bytes):
        return {"bytes": value.hex()}
    if isinstance(value, int):
        return {"int": value}
    if isinstance(value, str):
        return {"str": value}
    return {"list": [json_item(inner) for inner in value]}


def hash_vector(items):
    stream = rhei.ShakeStream(rhei.encode(*items))
    return {
        "items": [json_item(item) for item in items],
        "encoding": rhei.encode(*items).hex(),
        "shake": rhei.shake(*items, n=100).hex(),
        "sha3": rhei.sha3(*items).hex(),
        "stream": [stream.read(length).hex() for length in (5, 0, 70, 136, 1)],
    }


def shamir_vector():
    secret = secrets.token_bytes(32)
    coefficients = [secrets.token_bytes(32) for _ in range(2)]
    return {
        "secret": secret.hex(),
        "coefficients": [c.hex() for c in coefficients],
        "shares": [s.hex() for s in rhei.shamir_split(secret, 3, 5, coefficients)],
    }


def selection(keys, order):
    return [COMPONENTS[i] for i in order], [keys[i][0] for i in order], [keys[i][1] for i in order]


def hex_parts(parts):
    return [[c.hex(), body.hex()] for c, body in parts]


def byte_parts(parts):
    return [(bytes.fromhex(c), bytes.fromhex(body)) for c, body in parts]


def cca_case(keys, x, k, order, unavailable):
    comps, pks, sks = selection(keys, order)
    m = secrets.token_bytes(32)
    ct = rhei.rhei_cca_encrypt(comps, pks, x, k, m)
    key = rhei._cca_key(rhei._cca_context(comps, pks, x, k), m, ct)
    assert rhei.rhei_cca_decaps(comps, pks, sks, ct, unavailable=frozenset(unavailable)) == key
    return {"variant": "cca", "x": x, "k": k, "components": order, "unavailable": unavailable,
            "m": m.hex(), "parts": hex_parts(ct.parts), "check": ct.check.hex(), "key": key.hex()}


def cpa_case(keys, x, k, order, unavailable, corrupt=None):
    comps, pks, sks = selection(keys, order)
    key, ct = rhei.rhei_encaps(comps, pks, x, k)
    if corrupt is not None:
        c, body = ct.parts[corrupt]
        ct.parts[corrupt] = (c, bytes([body[0] ^ 0xFF]) + body[1:])
    assert rhei.rhei_decaps(comps, sks, ct, unavailable=frozenset(unavailable)) == key
    return {"variant": "cpa", "x": x, "k": k, "components": order, "unavailable": unavailable,
            "parts": hex_parts(ct.parts), "tag": ct.tag.hex(), "key": key.hex()}


def generate(path):
    assert [comp.name for comp in COMPONENTS] == [
        "ML-KEM-768", "FrodoKEM-976-SHAKE", "sntrup761", "HQC-3", "Classic-McEliece-460896"]
    keys = [comp.keygen() for comp in COMPONENTS]
    cases = [cca_case(keys, *parameters) for parameters in PARAMETERS]
    cases += [cpa_case(keys, x + 100, k, order, unavailable) for x, k, order, unavailable in PARAMETERS]
    cases.append(cpa_case(keys, 120, 4, FULL, [], corrupt=2))
    data = {
        "generator": "rust/rhei-kem/tools/vectors.py",
        "liboqs": oqs_components.LIBOQS_VERSION,
        "components": [{"name": comp.name, "public_key": pk.hex(), "secret_key": sk.hex()}
                       for comp, (pk, sk) in zip(COMPONENTS, keys)],
        "hashes": [hash_vector(items) for items in HASH_INPUTS],
        "shamir": shamir_vector(),
        "cases": cases,
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=1) + "\n")
    print(f"wrote {len(cases)} cases to {path}")


def open_case(case, keys):
    comps, pks, sks = selection(keys, case["components"])
    parts = byte_parts(case["parts"])
    unavailable = frozenset(case["unavailable"])
    if case["variant"] == "cca":
        ct = rhei.RheiCcaCiphertext(case["x"], case["k"], parts, bytes.fromhex(case["check"]))
        key = rhei.rhei_cca_decaps(comps, pks, sks, ct, unavailable=unavailable)
        recreated = "m" in case and rhei.rhei_cca_encrypt(comps, pks, case["x"], case["k"], bytes.fromhex(case["m"])) == ct
        return key, recreated
    ct = rhei.RheiCiphertext(case["x"], case["k"], parts, bytes.fromhex(case["tag"]))
    return rhei.rhei_decaps(comps, sks, ct, unavailable=unavailable), False


def check(path):
    data = json.loads(Path(path).read_text())
    names = [component["name"] for component in data["components"]]
    assert names == [comp.name for comp in COMPONENTS], names
    keys = [(bytes.fromhex(c["public_key"]), bytes.fromhex(c["secret_key"])) for c in data["components"]]
    matched = recreated = 0
    for case in data["cases"]:
        try:
            key, same = open_case(case, keys)
            verdict = "key matches" if key.hex() == case["key"] else "key differs"
        except ValueError as rejection:
            key, same, verdict = None, False, f"rejected ({rejection})"
        matched += key is not None and key.hex() == case["key"]
        recreated += same
        extra = ", ciphertext re-created byte for byte" if same else ""
        print(f"  {case['variant']} x={case['x']} k={case['k']} components={case['components']} "
              f"unavailable={case['unavailable']}: {verdict}{extra}")
    with_m = sum("m" in case for case in data["cases"])
    print(f"{data['generator']} -> Python: {matched}/{len(data['cases'])} cases decapsulate to the recorded keys, "
          f"{recreated}/{with_m} CCA ciphertexts re-created byte for byte")
    return matched == len(data["cases"]) and recreated == with_m


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "generate":
        path = sys.argv[2] if len(sys.argv) == 3 else DEFAULT_OUTPUT
        generate(path)
        sys.exit(0 if check(path) else 1)
    if len(sys.argv) == 3 and sys.argv[1] == "check":
        sys.exit(0 if check(sys.argv[2]) else 1)
    sys.exit("usage: vectors.py generate [FILE] | vectors.py check FILE")


if __name__ == "__main__":
    main()
