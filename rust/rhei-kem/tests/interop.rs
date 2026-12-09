use std::sync::OnceLock;

use rhei_kem::encoding::{Item, ShakeStream, encode, sha3, shake};
use rhei_kem::oqs::{Component, SecretKey};
use rhei_kem::shamir::{Share, recover, split};
use rhei_kem::{
    CcaCiphertext, Ciphertext, Part, WeightedCcaCiphertext, WeightedCiphertext, WeightedPart,
    cca_decaps, cca_decaps_weighted, cca_encrypt, cca_encrypt_weighted, decaps, decaps_weighted,
};
use serde_json::Value;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/python_vectors.json"
);
const WEIGHTED_VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/python_weighted_vectors.json"
);

struct Vectors {
    data: Value,
    names: Vec<String>,
    pks: Vec<Vec<u8>>,
    sks: Vec<SecretKey>,
}

fn load(path: &str) -> Vectors {
    let data: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let components = data["components"].as_array().unwrap();
    let names = components
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect();
    let pks = components.iter().map(|c| bytes(&c["public_key"])).collect();
    let sks = components
        .iter()
        .map(|c| SecretKey::new(bytes(&c["secret_key"])))
        .collect();
    Vectors {
        data,
        names,
        pks,
        sks,
    }
}

fn vectors() -> &'static Vectors {
    static LOADED: OnceLock<Vectors> = OnceLock::new();
    LOADED.get_or_init(|| load(VECTORS))
}

fn weighted_vectors() -> &'static Vectors {
    static LOADED: OnceLock<Vectors> = OnceLock::new();
    LOADED.get_or_init(|| load(WEIGHTED_VECTORS))
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn array<const L: usize>(value: &Value) -> [u8; L] {
    bytes(value).try_into().unwrap()
}

fn indices(value: &Value) -> Vec<usize> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as usize)
        .collect()
}

fn parts(value: &Value) -> Vec<Part> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| Part {
            c: bytes(&pair[0]),
            body: array(&pair[1]),
        })
        .collect()
}

fn weighted_parts(value: &Value) -> Vec<WeightedPart> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| WeightedPart {
            c: bytes(&pair[0]),
            body: bytes(&pair[1]),
        })
        .collect()
}

fn cases_of(v: &'static Vectors, variant: &str) -> Vec<&'static Value> {
    v.data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["variant"] == variant)
        .collect()
}

fn cases(variant: &str) -> Vec<&'static Value> {
    cases_of(vectors(), variant)
}

struct Selection {
    comps: Vec<Component>,
    pks: Vec<&'static [u8]>,
    sks: Vec<SecretKey>,
    unavailable: Vec<usize>,
}

fn select_from(v: &'static Vectors, case: &Value) -> Selection {
    let order = indices(&case["components"]);
    Selection {
        comps: order
            .iter()
            .map(|&i| Component::new(&v.names[i]).unwrap())
            .collect(),
        pks: order.iter().map(|&i| v.pks[i].as_slice()).collect(),
        sks: order.iter().map(|&i| v.sks[i].clone()).collect(),
        unavailable: indices(&case["unavailable"]),
    }
}

fn select(case: &Value) -> Selection {
    select_from(vectors(), case)
}

enum Owned {
    Bytes(Vec<u8>),
    Int(u64),
    Str(String),
    List(Vec<Owned>),
}

impl Owned {
    fn parse(value: &Value) -> Owned {
        let (kind, inner) = value.as_object().unwrap().iter().next().unwrap();
        match kind.as_str() {
            "bytes" => Owned::Bytes(bytes(inner)),
            "int" => Owned::Int(inner.as_u64().unwrap()),
            "str" => Owned::Str(inner.as_str().unwrap().to_owned()),
            "list" => Owned::List(inner.as_array().unwrap().iter().map(Owned::parse).collect()),
            other => panic!("unknown item kind {other}"),
        }
    }

    fn item(&self) -> Item<'_> {
        match self {
            Owned::Bytes(b) => Item::Bytes(b),
            Owned::Int(v) => Item::Int(*v),
            Owned::Str(s) => Item::Str(s),
            Owned::List(list) => Item::List(list.iter().map(Owned::item).collect()),
        }
    }
}

#[test]
fn vectors_come_from_the_expected_portfolio() {
    let v = vectors();
    assert_eq!(v.data["liboqs"], "0.16.0");
    assert_eq!(v.names, rhei_kem::oqs::COMPONENTS);
    assert_eq!((cases("cca").len(), cases("cpa").len()), (5, 6));
}

#[test]
fn encoding_shake_sha3_and_stream_match_python() {
    for vector in vectors().data["hashes"].as_array().unwrap() {
        let owned: Vec<Owned> = vector["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(Owned::parse)
            .collect();
        let items: Vec<Item> = owned.iter().map(Owned::item).collect();
        assert_eq!(encode(&items), bytes(&vector["encoding"]));
        let mut out = vec![0u8; 100];
        shake(&items, &mut out);
        assert_eq!(out, bytes(&vector["shake"]));
        assert_eq!(sha3(&items).to_vec(), bytes(&vector["sha3"]));
        let mut stream = ShakeStream::new(&items);
        for expected in vector["stream"].as_array().unwrap().iter().map(bytes) {
            let mut read = vec![0u8; expected.len()];
            stream.read(&mut read);
            assert_eq!(read, expected);
        }
    }
}

#[test]
fn shamir_split_matches_python_and_recovers() {
    let vector = &vectors().data["shamir"];
    let secret: [u8; 32] = array(&vector["secret"]);
    let coefficients: Vec<Share> = vector["coefficients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Share::new(array(c)))
        .collect();
    let shares = split(&secret, &coefficients, 5);
    let expected: Vec<Vec<u8>> = vector["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(bytes)
        .collect();
    assert_eq!(
        shares.iter().map(|s| s.to_vec()).collect::<Vec<_>>(),
        expected
    );
    assert_eq!(
        *recover(&[(2, &*shares[1]), (4, &*shares[3]), (5, &*shares[4])]),
        secret
    );
}

#[test]
fn python_cca_ciphertexts_decapsulate_and_are_recreated_byte_for_byte() {
    for case in cases("cca") {
        let s = select(case);
        let (x, k) = (
            case["x"].as_u64().unwrap(),
            case["k"].as_u64().unwrap() as usize,
        );
        let ct = CcaCiphertext {
            x,
            k,
            parts: parts(&case["parts"]),
            check: array(&case["check"]),
        };
        let key = cca_decaps(&s.comps, &s.pks, &s.sks, &ct, &s.unavailable, Some((x, k))).unwrap();
        assert_eq!(key.as_bytes().to_vec(), bytes(&case["key"]), "x={x}");
        let (again_key, again) = cca_encrypt(&s.comps, &s.pks, x, k, &array(&case["m"])).unwrap();
        assert_eq!(again, ct, "x={x}");
        assert_eq!(again_key, key, "x={x}");
    }
}

#[test]
fn python_cpa_ciphertexts_decapsulate() {
    for case in cases("cpa") {
        let s = select(case);
        let (x, k) = (
            case["x"].as_u64().unwrap(),
            case["k"].as_u64().unwrap() as usize,
        );
        let ct = Ciphertext {
            x,
            k,
            parts: parts(&case["parts"]),
            tag: array(&case["tag"]),
        };
        let key = decaps(&s.comps, &s.sks, &ct, &s.unavailable, Some((x, k))).unwrap();
        assert_eq!(key.as_bytes().to_vec(), bytes(&case["key"]), "x={x}");
    }
}

#[test]
fn python_weighted_ciphertexts_decapsulate_and_cca_is_recreated_byte_for_byte() {
    let v = weighted_vectors();
    assert_eq!(v.data["liboqs"], "0.16.0");
    assert_eq!(v.names, rhei_kem::oqs::COMPONENTS);
    let (cca, cpa) = (cases_of(v, "cca"), cases_of(v, "cpa"));
    assert_eq!((cca.len(), cpa.len()), (4, 5));
    for case in cca {
        let s = select_from(v, case);
        let weights = indices(&case["weights"]);
        assert!(weights.iter().any(|&weight| weight != 1));
        let (x, k) = (
            case["x"].as_u64().unwrap(),
            case["k"].as_u64().unwrap() as usize,
        );
        let ct = WeightedCcaCiphertext {
            x,
            k,
            parts: weighted_parts(&case["parts"]),
            check: array(&case["check"]),
        };
        let policy = Some((x, k));
        let key = cca_decaps_weighted(
            &s.comps,
            &s.pks,
            &s.sks,
            &ct,
            &s.unavailable,
            policy,
            &weights,
        )
        .unwrap();
        assert_eq!(key.as_bytes().to_vec(), bytes(&case["key"]), "x={x}");
        let m = array(&case["m"]);
        let (again_key, again) =
            cca_encrypt_weighted(&s.comps, &s.pks, x, k, &m, &weights).unwrap();
        assert_eq!(again, ct, "x={x}");
        assert_eq!(again_key, key, "x={x}");
    }
    for case in cpa {
        let s = select_from(v, case);
        let weights = indices(&case["weights"]);
        assert!(weights.iter().any(|&weight| weight != 1));
        let (x, k) = (
            case["x"].as_u64().unwrap(),
            case["k"].as_u64().unwrap() as usize,
        );
        let ct = WeightedCiphertext {
            x,
            k,
            parts: weighted_parts(&case["parts"]),
            tag: array(&case["tag"]),
        };
        let key = decaps_weighted(
            &s.comps,
            &s.sks,
            &ct,
            &s.unavailable,
            Some((x, k)),
            &weights,
        )
        .unwrap();
        assert_eq!(key.as_bytes().to_vec(), bytes(&case["key"]), "x={x}");
    }
}
