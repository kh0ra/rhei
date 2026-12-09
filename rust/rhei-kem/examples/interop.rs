use std::path::PathBuf;

use rhei_kem::encoding::{Item, shake};
use rhei_kem::oqs::{COMPONENTS, Component, SecretKey, liboqs_version};
use rhei_kem::{
    Part, WeightedPart, cca_decaps, cca_decaps_weighted, cca_encaps, cca_encrypt,
    cca_encrypt_weighted, decaps, decaps_weighted, encaps, encaps_weighted,
};
use serde_json::{Value, json};

const FULL: &[usize] = &[0, 1, 2, 3, 4];
const PARAMETERS: [(u64, usize, &[usize], &[usize]); 5] = [
    (8, 3, FULL, &[]),
    (9, 4, FULL, &[]),
    (10, 5, FULL, &[]),
    (11, 3, FULL, &[1, 4]),
    (12, 2, &[3, 0, 2], &[0]),
];
const WEIGHTED: [(u64, usize, &[usize], &[usize]); 4] = [
    (20, 3, &[1, 1, 0, 1, 1], &[]),
    (21, 3, &[1, 1, 0, 1, 1], &[1]),
    (22, 4, &[2, 1, 1, 0, 1], &[]),
    (23, 4, &[2, 1, 1, 0, 1], &[2]),
];
const FIRST_POINTS: (u64, usize, &[usize], &[usize]) = (130, 3, &[2, 2, 0, 0, 1], &[4]);

fn parts_json(parts: &[Part]) -> Value {
    parts
        .iter()
        .map(|part| json!([hex::encode(&part.c), hex::encode(part.body)]))
        .collect()
}

fn weighted_parts_json(parts: &[WeightedPart]) -> Value {
    parts
        .iter()
        .map(|part| json!([hex::encode(&part.c), hex::encode(&part.body)]))
        .collect()
}

fn message(x: u64) -> [u8; 32] {
    let mut m = [0u8; 32];
    shake(&[Item::Bytes(b"rust-interop-m"), Item::Int(x)], &mut m);
    m
}

fn main() {
    let path = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "target/interop/rust_vectors.json".into()),
    );
    let portfolio: Vec<Component> = COMPONENTS
        .iter()
        .map(|name| Component::new(name).unwrap())
        .collect();
    let keys: Vec<(Vec<u8>, SecretKey)> = portfolio
        .iter()
        .map(|comp| comp.keypair().unwrap())
        .collect();
    let mut cases = Vec::new();
    let mut run = |x: u64,
                   k: usize,
                   order: &[usize],
                   unavailable: &[usize],
                   m: Option<[u8; 32]>| {
        let comps: Vec<Component> = order
            .iter()
            .map(|&i| Component::new(COMPONENTS[i]).unwrap())
            .collect();
        let pks: Vec<&[u8]> = order.iter().map(|&i| keys[i].0.as_slice()).collect();
        let sks: Vec<SecretKey> = order.iter().map(|&i| keys[i].1.clone()).collect();
        let (key, ct) = match m {
            Some(m) => cca_encrypt(&comps, &pks, x, k, &m).unwrap(),
            None => cca_encaps(&comps, &pks, x, k).unwrap(),
        };
        assert_eq!(
            cca_decaps(&comps, &pks, &sks, &ct, unavailable, None).as_ref(),
            Ok(&key)
        );
        let mut case = json!({"variant": "cca", "x": x, "k": k, "components": order, "unavailable": unavailable,
            "parts": parts_json(&ct.parts), "check": hex::encode(ct.check), "key": hex::encode(key.as_bytes())});
        if let Some(m) = m {
            case["m"] = json!(hex::encode(m));
        }
        cases.push(case);
        let (key, ct) = encaps(&comps, &pks, x + 100, k).unwrap();
        assert_eq!(
            decaps(&comps, &sks, &ct, unavailable, None).as_ref(),
            Ok(&key)
        );
        cases.push(json!({"variant": "cpa", "x": x + 100, "k": k, "components": order, "unavailable": unavailable,
            "parts": parts_json(&ct.parts), "tag": hex::encode(ct.tag), "key": hex::encode(key.as_bytes())}));
    };
    for (x, k, order, unavailable) in PARAMETERS {
        run(x, k, order, unavailable, Some(message(x)));
    }
    run(13, 3, FULL, &[2], None);
    let (pks, sks): (Vec<&[u8]>, Vec<SecretKey>) = keys
        .iter()
        .map(|(pk, sk)| (pk.as_slice(), sk.clone()))
        .unzip();
    let (key, mut ct) = encaps(&portfolio, &pks, 120, 4).unwrap();
    ct.parts[2].body[0] ^= 0xff;
    assert_eq!(decaps(&portfolio, &sks, &ct, &[], None).as_ref(), Ok(&key));
    cases.push(json!({"variant": "cpa", "x": 120, "k": 4, "components": FULL, "unavailable": [],
        "parts": parts_json(&ct.parts), "tag": hex::encode(ct.tag), "key": hex::encode(key.as_bytes())}));
    for (x, k, weights, unavailable) in WEIGHTED {
        let m = message(x);
        let (key, ct) = cca_encrypt_weighted(&portfolio, &pks, x, k, &m, weights).unwrap();
        assert_eq!(
            cca_decaps_weighted(&portfolio, &pks, &sks, &ct, unavailable, None, weights).as_ref(),
            Ok(&key)
        );
        cases.push(json!({"variant": "cca", "x": x, "k": k, "weights": weights, "components": FULL,
            "unavailable": unavailable, "m": hex::encode(m), "parts": weighted_parts_json(&ct.parts),
            "check": hex::encode(ct.check), "key": hex::encode(key.as_bytes())}));
        let (key, ct) = encaps_weighted(&portfolio, &pks, x + 100, k, weights).unwrap();
        assert_eq!(
            decaps_weighted(&portfolio, &sks, &ct, unavailable, None, weights).as_ref(),
            Ok(&key)
        );
        cases.push(
            json!({"variant": "cpa", "x": x + 100, "k": k, "weights": weights, "components": FULL,
            "unavailable": unavailable, "parts": weighted_parts_json(&ct.parts),
            "tag": hex::encode(ct.tag), "key": hex::encode(key.as_bytes())}),
        );
    }
    let (x, k, weights, unavailable) = FIRST_POINTS;
    let (key, mut ct) = encaps_weighted(&portfolio, &pks, x, k, weights).unwrap();
    ct.parts[1].body[32] ^= 0xff;
    assert_eq!(
        decaps_weighted(&portfolio, &sks, &ct, unavailable, None, weights).as_ref(),
        Ok(&key)
    );
    cases.push(
        json!({"variant": "cpa", "x": x, "k": k, "weights": weights, "components": FULL,
        "unavailable": unavailable, "parts": weighted_parts_json(&ct.parts),
        "tag": hex::encode(ct.tag), "key": hex::encode(key.as_bytes())}),
    );
    let data = json!({
        "generator": "rust/rhei-kem/examples/interop.rs",
        "liboqs": liboqs_version(),
        "components": COMPONENTS.iter().zip(&keys).map(|(name, (pk, sk))| {
            json!({"name": name, "public_key": hex::encode(pk), "secret_key": hex::encode(&sk[..])})
        }).collect::<Value>(),
        "cases": cases,
    });
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&path, serde_json::to_string_pretty(&data).unwrap() + "\n").unwrap();
    println!(
        "wrote {} cases to {}",
        data["cases"].as_array().unwrap().len(),
        path.display()
    );
}
