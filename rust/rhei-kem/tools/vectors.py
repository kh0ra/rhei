import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "rhei"))

import oqs_components
import rhei

COMPONENTS = [comp for comp, _ in rhei.PORTFOLIO if comp.real]
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "tests" / "vectors" / "python_vectors.json"
WEIGHTED_OUTPUT = DEFAULT_OUTPUT.with_name("python_weighted_vectors.json")
FULL = [0, 1, 2, 3, 4]
PARAMETERS = [
    (8, 3, FULL, []),
    (9, 4, FULL, []),
    (10, 5, FULL, []),
    (11, 3, FULL, [1, 4]),
    (12, 2, [3, 0, 2], [0]),
]
WEIGHTED_PARAMETERS = [
    (20, 3, [1, 1, 0, 1, 1], []),
    (21, 3, [1, 1, 0, 1, 1], [1]),
    (22, 4, [2, 1, 1, 0, 1], []),
    (23, 4, [2, 1, 1, 0, 1], [2]),
]
FIRST_POINTS = (130, 3, [2, 2, 0, 0, 1], [4])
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


def with_weights(case, weights):
    return case if weights is None else {**case, "weights": weights}


def cca_case(keys, x, k, order, unavailable, weights=None):
    comps, pks, sks = selection(keys, order)
    m = secrets.token_bytes(32)
    ct = rhei.rhei_cca_encrypt(comps, pks, x, k, m, weights)
    key = rhei._cca_key(rhei._cca_context(comps, pks, x, k, weights), m, ct)
    assert rhei.rhei_cca_decaps(comps, pks, sks, ct, unavailable=frozenset(unavailable), weights=weights) == key
    return with_weights({"variant": "cca", "x": x, "k": k, "components": order, "unavailable": unavailable,
                         "m": m.hex(), "parts": hex_parts(ct.parts), "check": ct.check.hex(), "key": key.hex()},
                        weights)


def cpa_case(keys, x, k, order, unavailable, corrupt=None, weights=None):
    comps, pks, sks = selection(keys, order)
    key, ct = rhei.rhei_encaps(comps, pks, x, k, weights)
    if corrupt is not None:
        part, at = corrupt
        c, body = ct.parts[part]
        ct.parts[part] = (c, body[:at] + bytes([body[at] ^ 0xFF]) + body[at + 1:])
    assert rhei.rhei_decaps(comps, sks, ct, unavailable=frozenset(unavailable), weights=weights) == key
    return with_weights({"variant": "cpa", "x": x, "k": k, "components": order, "unavailable": unavailable,
                         "parts": hex_parts(ct.parts), "tag": ct.tag.hex(), "key": key.hex()}, weights)


def unit_cases(keys):
    cases = [cca_case(keys, *parameters) for parameters in PARAMETERS]
    cases += [cpa_case(keys, x + 100, k, order, unavailable) for x, k, order, unavailable in PARAMETERS]
    cases.append(cpa_case(keys, 120, 4, FULL, [], corrupt=(2, 0)))
    return cases


def weighted_cases(keys):
    cases = [cca_case(keys, x, k, FULL, unavailable, weights=weights)
             for x, k, weights, unavailable in WEIGHTED_PARAMETERS]
    cases += [cpa_case(keys, x + 100, k, FULL, unavailable, weights=weights)
              for x, k, weights, unavailable in WEIGHTED_PARAMETERS]
    x, k, weights, unavailable = FIRST_POINTS
    cases.append(cpa_case(keys, x, k, FULL, unavailable, corrupt=(1, 32), weights=weights))
    return cases


def generate(path, weighted):
    assert [comp.name for comp in COMPONENTS] == [
        "ML-KEM-768", "FrodoKEM-976-SHAKE", "sntrup761", "HQC-3", "Classic-McEliece-460896"]
    keys = [comp.keygen() for comp in COMPONENTS]
    data = {
        "generator": "rust/rhei-kem/tools/vectors.py",
        "liboqs": oqs_components.LIBOQS_VERSION,
        "components": [{"name": comp.name, "public_key": pk.hex(), "secret_key": sk.hex()}
                       for comp, (pk, sk) in zip(COMPONENTS, keys)],
    }
    if weighted:
        data["cases"] = weighted_cases(keys)
    else:
        data["hashes"] = [hash_vector(items) for items in HASH_INPUTS]
        data["shamir"] = shamir_vector()
        data["cases"] = unit_cases(keys)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=1) + "\n")
    print(f"wrote {len(data['cases'])} cases to {path}")


def open_case(case, keys):
    comps, pks, sks = selection(keys, case["components"])
    parts = byte_parts(case["parts"])
    unavailable = frozenset(case["unavailable"])
    weights = case.get("weights")
    if case["variant"] == "cca":
        ct = rhei.RheiCcaCiphertext(case["x"], case["k"], parts, bytes.fromhex(case["check"]))
        key = rhei.rhei_cca_decaps(comps, pks, sks, ct, unavailable=unavailable, weights=weights)
        recreated = "m" in case and rhei.rhei_cca_encrypt(
            comps, pks, case["x"], case["k"], bytes.fromhex(case["m"]), weights) == ct
        return key, recreated
    ct = rhei.RheiCiphertext(case["x"], case["k"], parts, bytes.fromhex(case["tag"]))
    return rhei.rhei_decaps(comps, sks, ct, unavailable=unavailable, weights=weights), False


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
        weights = f" weights={case['weights']}" if "weights" in case else ""
        print(f"  {case['variant']} x={case['x']} k={case['k']}{weights} components={case['components']} "
              f"unavailable={case['unavailable']}: {verdict}{extra}")
    with_m = sum("m" in case for case in data["cases"])
    print(f"{data['generator']} -> Python: {matched}/{len(data['cases'])} cases decapsulate to the recorded keys, "
          f"{recreated}/{with_m} CCA ciphertexts re-created byte for byte")
    return matched == len(data["cases"]) and recreated == with_m


def main():
    outputs = {"generate": DEFAULT_OUTPUT, "generate-weighted": WEIGHTED_OUTPUT}
    if len(sys.argv) in (2, 3) and sys.argv[1] in outputs:
        path = sys.argv[2] if len(sys.argv) == 3 else outputs[sys.argv[1]]
        generate(path, weighted=sys.argv[1] == "generate-weighted")
        sys.exit(0 if check(path) else 1)
    if len(sys.argv) == 3 and sys.argv[1] == "check":
        sys.exit(0 if check(sys.argv[2]) else 1)
    sys.exit("usage: vectors.py generate [FILE] | vectors.py generate-weighted [FILE] | vectors.py check FILE")


if __name__ == "__main__":
    main()
