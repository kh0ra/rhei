use std::sync::OnceLock;

use rhei_kem::oqs::{COMPONENTS, Component, SecretKey};
use rhei_kem::{
    CcaCiphertext, Ciphertext, Error, Part, SharedKey, WeightedCcaCiphertext, WeightedCiphertext,
    WeightedPart, cca_decaps, cca_decaps_weighted, cca_encaps, cca_encaps_weighted, cca_encrypt,
    cca_encrypt_weighted, decaps, decaps_weighted, encaps, encaps_weighted,
};

const N: usize = 5;

struct Portfolio {
    comps: Vec<Component>,
    pks: Vec<Vec<u8>>,
    sks: Vec<SecretKey>,
}

fn portfolio() -> &'static Portfolio {
    static PORTFOLIO: OnceLock<Portfolio> = OnceLock::new();
    PORTFOLIO.get_or_init(|| {
        let comps: Vec<Component> = COMPONENTS
            .iter()
            .map(|name| Component::new(name).unwrap())
            .collect();
        let (pks, sks) = comps.iter().map(|comp| comp.keypair().unwrap()).unzip();
        Portfolio { comps, pks, sks }
    })
}

fn open(ct: &CcaCiphertext, unavailable: &[usize]) -> Result<SharedKey, Error> {
    let p = portfolio();
    cca_decaps(&p.comps, &p.pks, &p.sks, ct, unavailable, None)
}

fn combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
    (0u32..1 << n)
        .filter(|mask| mask.count_ones() as usize == k)
        .map(|mask| (0..n).filter(|&i| mask & (1 << i) != 0).collect())
        .collect()
}

fn flipped(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[0] ^= 1;
    out
}

fn with_part(ct: &CcaCiphertext, index: usize, part: Part) -> CcaCiphertext {
    let mut changed = ct.clone();
    changed.parts[index] = part;
    changed
}

fn mutants(ct: &CcaCiphertext, other: &CcaCiphertext) -> Vec<CcaCiphertext> {
    let mut out = Vec::new();
    for (i, part) in ct.parts.iter().enumerate() {
        out.push(with_part(
            ct,
            i,
            Part {
                c: flipped(&part.c),
                body: part.body,
            },
        ));
        let mut body = part.body;
        body[0] ^= 1;
        out.push(with_part(
            ct,
            i,
            Part {
                c: part.c.clone(),
                body,
            },
        ));
        out.push(with_part(ct, i, other.parts[i].clone()));
    }
    let mut check = ct.check;
    check[0] ^= 1;
    out.push(CcaCiphertext {
        check,
        ..ct.clone()
    });
    out.push(CcaCiphertext {
        check: other.check,
        ..ct.clone()
    });
    out.push(CcaCiphertext {
        x: ct.x + 1,
        ..ct.clone()
    });
    out.push(CcaCiphertext {
        k: ct.k + 1,
        ..ct.clone()
    });
    out.push(CcaCiphertext {
        k: ct.k - 1,
        ..ct.clone()
    });
    out
}

#[test]
fn cpa_round_trip_tolerates_lost_components_and_a_corrupted_body() {
    let p = portfolio();
    for k in 1..=N {
        let (key, ct) = encaps(&p.comps, &p.pks, 1, k).unwrap();
        for down in 0..=N - k {
            for unavailable in combinations(N, down) {
                let result = decaps(&p.comps, &p.sks, &ct, &unavailable, None);
                assert_eq!(
                    result.as_ref(),
                    Ok(&key),
                    "k={k} unavailable={unavailable:?}"
                );
            }
        }
        let too_many: Vec<usize> = (0..=N - k).collect();
        assert_eq!(
            decaps(&p.comps, &p.sks, &ct, &too_many, None).err(),
            Some(Error::NotEnoughComponents)
        );
    }
    let (key, mut ct) = encaps(&p.comps, &p.pks, 2, 4).unwrap();
    ct.parts[2].body[0] ^= 0xff;
    assert_eq!(decaps(&p.comps, &p.sks, &ct, &[], None).as_ref(), Ok(&key));
    ct.parts[2].c[0] ^= 1;
    assert_eq!(
        decaps(&p.comps, &p.sks, &ct, &[], None).err(),
        Some(Error::Rejected)
    );
}

#[test]
fn cca_round_trip_for_every_set_of_n_minus_k_unavailable_components() {
    let p = portfolio();
    for k in 1..=N {
        let (key, ct) = cca_encaps(&p.comps, &p.pks, 7, k).unwrap();
        for down in combinations(N, N - k) {
            assert_eq!(
                open(&ct, &down).as_ref(),
                Ok(&key),
                "k={k} unavailable={down:?}"
            );
        }
        let too_many: Vec<usize> = (0..=N - k).collect();
        assert_eq!(
            open(&ct, &too_many).err(),
            Some(Error::NotEnoughComponents),
            "k={k}"
        );
    }
}

#[test]
fn cca_rejects_every_mutation_class_under_three_availability_sets() {
    let p = portfolio();
    let (key, ct) = cca_encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let (_, other) = cca_encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let mutants = mutants(&ct, &other);
    assert_eq!(mutants.len(), 3 * N + 5);
    for unavailable in [vec![], vec![0, 1], vec![3, 4]] {
        for (index, mutant) in mutants.iter().enumerate() {
            let expected = if N - unavailable.len() < mutant.k {
                Error::NotEnoughComponents
            } else {
                Error::Rejected
            };
            assert_eq!(
                open(mutant, &unavailable).err(),
                Some(expected),
                "mutant {index}, unavailable={unavailable:?}"
            );
        }
        assert_eq!(open(&ct, &unavailable).as_ref(), Ok(&key));
    }
    let (cpa_key, mut cpa_ct) = encaps(&p.comps, &p.pks, 8, 3).unwrap();
    cpa_ct.parts[2].body[0] ^= 1;
    assert_eq!(
        decaps(&p.comps, &p.sks, &cpa_ct, &[], None).as_ref(),
        Ok(&cpa_key)
    );
    assert_eq!(open(&mutants[3 * 2 + 1], &[]).err(), Some(Error::Rejected));
}

#[test]
fn policy_out_of_range_indices_and_malformed_inputs() {
    let p = portfolio();
    let (key, ct) = cca_encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let with_policy = |policy| cca_decaps(&p.comps, &p.pks, &p.sks, &ct, &[], policy);
    assert_eq!(with_policy(Some((8, 3))).as_ref(), Ok(&key));
    assert_eq!(with_policy(Some((8, 4))).err(), Some(Error::PolicyMismatch));
    assert_eq!(with_policy(Some((9, 3))).err(), Some(Error::PolicyMismatch));
    assert_eq!(open(&ct, &[10, 11, 12]).as_ref(), Ok(&key));

    let mut short = ct.clone();
    short.parts.pop();
    for malformed in [
        short,
        CcaCiphertext { k: 0, ..ct.clone() },
        CcaCiphertext {
            k: N + 1,
            ..ct.clone()
        },
    ] {
        assert_eq!(open(&malformed, &[]).err(), Some(Error::Malformed));
    }
    let mut wrong_length = ct.clone();
    wrong_length.parts[0].c.push(0);
    assert_eq!(open(&wrong_length, &[]).err(), Some(Error::Rejected));

    let (cpa_key, cpa_ct) = encaps(&p.comps, &p.pks, 8, 3).unwrap();
    assert_eq!(
        decaps(&p.comps, &p.sks, &cpa_ct, &[], Some((8, 3))).as_ref(),
        Ok(&cpa_key)
    );
    assert_eq!(
        decaps(&p.comps, &p.sks, &cpa_ct, &[], Some((8, 4))).err(),
        Some(Error::PolicyMismatch)
    );
    let mut cpa_short = cpa_ct.clone();
    cpa_short.parts.pop();
    assert_eq!(
        decaps(&p.comps, &p.sks, &cpa_short, &[], None).err(),
        Some(Error::Malformed)
    );

    assert_eq!(
        encaps(&p.comps, &p.pks, 1, 0).err(),
        Some(Error::InvalidArguments)
    );
    assert_eq!(
        cca_encaps(&p.comps, &p.pks, 1, N + 1).err(),
        Some(Error::InvalidArguments)
    );
    assert_eq!(
        cca_encaps(&p.comps, &p.pks[1..], 1, 2).err(),
        Some(Error::InvalidArguments)
    );
    assert_eq!(
        cca_decaps(&p.comps, &p.pks, &p.sks[1..], &ct, &[], None).err(),
        Some(Error::InvalidArguments)
    );
}

#[test]
fn substituted_key_pair_is_rejected_and_one_failing_component_is_absorbed() {
    let p = portfolio();
    let (key, ct) = cca_encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let (fresh_pk, fresh_sk) = p.comps[1].keypair().unwrap();
    let mut pks = p.pks.clone();
    let mut sks = p.sks.clone();
    pks[1] = fresh_pk;
    sks[1] = fresh_sk;
    assert_eq!(
        cca_decaps(&p.comps, &pks, &sks, &ct, &[], None).err(),
        Some(Error::Rejected)
    );

    let (_, foreign_sk) = p.comps[2].keypair().unwrap();
    let mut truncated_sk = p.sks[2].clone();
    truncated_sk.pop();
    let mut bad_hash_sk = p.sks[0].clone();
    bad_hash_sk[3 * 384 + 1184] ^= 1;
    let (cpa_key, cpa_ct) = encaps(&p.comps, &p.pks, 8, 3).unwrap();
    for (index, failing, others) in [
        (2, foreign_sk, [0, 1]),
        (2, truncated_sk, [0, 1]),
        (0, bad_hash_sk, [1, 2]),
    ] {
        let mut sks = p.sks.clone();
        sks[index] = failing;
        let result = cca_decaps(&p.comps, &p.pks, &sks, &ct, &[], None);
        assert_eq!(result.as_ref(), Ok(&key), "component {index}");
        let result = cca_decaps(&p.comps, &p.pks, &sks, &ct, &others, None);
        assert_eq!(result.err(), Some(Error::Rejected), "component {index}");
        let cpa = decaps(&p.comps, &sks, &cpa_ct, &[], None);
        assert_eq!(cpa.as_ref(), Ok(&cpa_key), "component {index}");
        let cpa = decaps(&p.comps, &sks, &cpa_ct, &others, None);
        assert_eq!(cpa.err(), Some(Error::Rejected), "component {index}");
    }
}

#[test]
fn any_subset_and_order_of_the_components_works_and_the_order_is_bound() {
    let p = portfolio();
    let order = [3, 0, 2];
    let comps: Vec<Component> = order
        .iter()
        .map(|&i| Component::new(COMPONENTS[i]).unwrap())
        .collect();
    let pks: Vec<&[u8]> = order.iter().map(|&i| p.pks[i].as_slice()).collect();
    let sks: Vec<SecretKey> = order.iter().map(|&i| p.sks[i].clone()).collect();
    let (key, ct) = cca_encaps(&comps, &pks, 4, 2).unwrap();
    for down in combinations(3, 1) {
        assert_eq!(
            cca_decaps(&comps, &pks, &sks, &ct, &down, None).as_ref(),
            Ok(&key)
        );
    }
    let (cpa_key, cpa_ct) = encaps(&comps, &pks, 4, 2).unwrap();
    assert_eq!(
        decaps(&comps, &sks, &cpa_ct, &[1], None).as_ref(),
        Ok(&cpa_key)
    );

    let swapped: Vec<Component> = [0, 3, 2]
        .iter()
        .map(|&i| Component::new(COMPONENTS[i]).unwrap())
        .collect();
    let swapped_pks = [pks[1], pks[0], pks[2]];
    let swapped_sks = vec![sks[1].clone(), sks[0].clone(), sks[2].clone()];
    let swapped_ct = CcaCiphertext {
        parts: vec![
            ct.parts[1].clone(),
            ct.parts[0].clone(),
            ct.parts[2].clone(),
        ],
        ..ct.clone()
    };
    let result = cca_decaps(&swapped, &swapped_pks, &swapped_sks, &swapped_ct, &[], None);
    assert_eq!(result.err(), Some(Error::Rejected));
}

#[test]
fn keyless_simulator_agrees_with_real_decapsulation() {
    let p = portfolio();
    let honest: Vec<(SharedKey, CcaCiphertext)> = (1..=3u8)
        .map(|byte| cca_encrypt(&p.comps, &p.pks, 9, 3, &[byte; 32]).unwrap())
        .collect();
    for (byte, (key, ct)) in (1..=3u8).zip(&honest) {
        let (again_key, again) = cca_encrypt(&p.comps, &p.pks, 9, 3, &[byte; 32]).unwrap();
        assert_eq!((&again_key, &again), (key, ct));
    }
    let (first, second) = (&honest[0].1, &honest[1].1);
    let mut pool: Vec<CcaCiphertext> = honest.iter().map(|(_, ct)| ct.clone()).collect();
    for (i, part) in first.parts.iter().enumerate() {
        pool.push(with_part(
            first,
            i,
            Part {
                c: flipped(&part.c),
                body: part.body,
            },
        ));
        let mut body = part.body;
        body[0] ^= 1;
        pool.push(with_part(
            first,
            i,
            Part {
                c: part.c.clone(),
                body,
            },
        ));
        pool.push(with_part(first, i, second.parts[i].clone()));
    }
    pool.push(CcaCiphertext {
        check: second.check,
        ..first.clone()
    });
    pool.push(CcaCiphertext {
        k: 4,
        ..first.clone()
    });
    let mut cases = 0;
    for candidate in &pool {
        for unavailable in [vec![], vec![1, 3], vec![0, 1, 2]] {
            let simulated = (N - unavailable.len() >= candidate.k)
                .then(|| {
                    honest
                        .iter()
                        .find(|(_, ct)| ct == candidate)
                        .map(|(key, _)| key)
                })
                .flatten();
            assert_eq!(
                open(candidate, &unavailable).ok().as_ref(),
                simulated,
                "case {cases}"
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 3 * (3 + 3 * N + 2));
}

#[test]
fn a_component_reports_the_canonical_name_whatever_the_spelling() {
    let p = portfolio();
    assert_eq!(Component::new("ml-kem-768").unwrap().name(), "ML-KEM-768");
    let respelled: Vec<Component> = COMPONENTS
        .iter()
        .map(|name| Component::new(&name.to_lowercase()).unwrap())
        .collect();
    assert_eq!(
        respelled.iter().map(Component::name).collect::<Vec<_>>(),
        COMPONENTS
    );
    let m = [7u8; 32];
    let canonical = cca_encrypt(&p.comps, &p.pks, 3, 3, &m).unwrap();
    assert_eq!(
        cca_encrypt(&respelled, &p.pks, 3, 3, &m).unwrap(),
        canonical
    );
}

#[test]
fn empty_oversized_and_mismatched_lists_are_invalid_arguments() {
    let p = portfolio();
    let invalid = Some(Error::InvalidArguments);
    let m = [5u8; 32];
    let (_, ct) = cca_encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let (_, cpa_ct) = encaps(&p.comps, &p.pks, 8, 3).unwrap();

    assert_eq!(encaps::<Vec<u8>>(&[], &[], 8, 1).err(), invalid);
    assert_eq!(cca_encaps::<Vec<u8>>(&[], &[], 8, 1).err(), invalid);
    assert_eq!(cca_encrypt::<Vec<u8>>(&[], &[], 8, 1, &m).err(), invalid);
    assert_eq!(decaps(&[], &[], &cpa_ct, &[], None).err(), invalid);
    assert_eq!(
        cca_decaps::<Vec<u8>>(&[], &[], &[], &ct, &[], None).err(),
        invalid
    );

    assert_eq!(encaps(&p.comps, &p.pks[1..], 8, 3).err(), invalid);
    assert_eq!(encaps(&p.comps[1..], &p.pks, 8, 3).err(), invalid);
    assert_eq!(cca_encrypt(&p.comps, &p.pks[1..], 8, 3, &m).err(), invalid);
    assert_eq!(cca_encrypt(&p.comps[1..], &p.pks, 8, 3, &m).err(), invalid);
    assert_eq!(
        decaps(&p.comps, &p.sks[1..], &cpa_ct, &[], None).err(),
        invalid
    );
    assert_eq!(
        decaps(&p.comps[1..], &p.sks, &cpa_ct, &[], None).err(),
        invalid
    );
    assert_eq!(
        cca_decaps(&p.comps, &p.pks[1..], &p.sks, &ct, &[], None).err(),
        invalid
    );
    assert_eq!(
        cca_decaps(&p.comps, &p.pks, &p.sks[1..], &ct, &[], None).err(),
        invalid
    );
    assert_eq!(
        cca_decaps(&p.comps[1..], &p.pks, &p.sks, &ct, &[], None).err(),
        invalid
    );

    let many: Vec<Component> = (0..256)
        .map(|_| Component::new(COMPONENTS[0]).unwrap())
        .collect();
    let pks = vec![p.pks[0].as_slice(); 256];
    let sks = vec![p.sks[0].clone(); 256];
    assert_eq!(encaps(&many, &pks, 8, 3).err(), invalid);
    assert_eq!(cca_encaps(&many, &pks, 8, 3).err(), invalid);
    assert_eq!(decaps(&many, &sks, &cpa_ct, &[], None).err(), invalid);
    assert_eq!(cca_decaps(&many, &pks, &sks, &ct, &[], None).err(), invalid);
    let (key, widest) = encaps(&many[..255], &pks[..255], 8, 255).unwrap();
    assert_eq!(
        decaps(&many[..255], &sks[..255], &widest, &[], None).as_ref(),
        Ok(&key)
    );
}

#[test]
fn repeated_and_out_of_range_unavailable_indices_do_not_count() {
    let p = portfolio();
    let (key, ct) = cca_encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let (cpa_key, cpa_ct) = encaps(&p.comps, &p.pks, 8, 3).unwrap();
    for unavailable in [vec![0, 0, 0], vec![usize::MAX], vec![4, usize::MAX, 4, N]] {
        assert_eq!(
            open(&ct, &unavailable).as_ref(),
            Ok(&key),
            "{unavailable:?}"
        );
        let cpa = decaps(&p.comps, &p.sks, &cpa_ct, &unavailable, None);
        assert_eq!(cpa.as_ref(), Ok(&cpa_key), "{unavailable:?}");
    }
    assert_eq!(
        open(&ct, &[0, 0, 1, 1, 2]).err(),
        Some(Error::NotEnoughComponents)
    );
}

#[test]
fn hostile_ciphertexts_are_refused_without_a_panic() {
    let p = portfolio();
    let (_, ct) = cca_encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let mut without_c = ct.clone();
    without_c.parts[0].c.clear();
    for (label, hostile, expected) in [
        (
            "k = 0",
            CcaCiphertext { k: 0, ..ct.clone() },
            Error::Malformed,
        ),
        (
            "k = usize::MAX",
            CcaCiphertext {
                k: usize::MAX,
                ..ct.clone()
            },
            Error::Malformed,
        ),
        (
            "x = u64::MAX",
            CcaCiphertext {
                x: u64::MAX,
                ..ct.clone()
            },
            Error::Rejected,
        ),
        (
            "no parts",
            CcaCiphertext {
                parts: Vec::new(),
                ..ct.clone()
            },
            Error::Malformed,
        ),
        ("empty component ciphertext", without_c, Error::Rejected),
    ] {
        assert_eq!(open(&hostile, &[]).err(), Some(expected), "CCA, {label}");
    }

    let (_, cpa_ct) = encaps(&p.comps, &p.pks, 8, 3).unwrap();
    let mut cpa_without_c = cpa_ct.clone();
    cpa_without_c.parts[0].c.clear();
    for (label, hostile, expected) in [
        (
            "k = 0",
            Ciphertext {
                k: 0,
                ..cpa_ct.clone()
            },
            Error::Malformed,
        ),
        (
            "k = usize::MAX",
            Ciphertext {
                k: usize::MAX,
                ..cpa_ct.clone()
            },
            Error::Malformed,
        ),
        (
            "x = u64::MAX",
            Ciphertext {
                x: u64::MAX,
                ..cpa_ct.clone()
            },
            Error::Rejected,
        ),
        (
            "no parts",
            Ciphertext {
                parts: Vec::new(),
                ..cpa_ct.clone()
            },
            Error::Malformed,
        ),
        ("empty component ciphertext", cpa_without_c, Error::Rejected),
    ] {
        assert_eq!(
            decaps(&p.comps, &p.sks, &hostile, &[], None).err(),
            Some(expected),
            "CPA, {label}"
        );
    }
}

const WEIGHTED: [(&[usize], usize, usize); 2] =
    [(&[1, 1, 0, 1, 1], 3, 4), (&[2, 1, 1, 0, 1], 4, 3)];

fn minimal_family_sets(weights: &[usize], k: usize) -> Vec<Vec<usize>> {
    (1u32..1 << weights.len())
        .map(|mask| {
            (0..weights.len())
                .filter(|&i| mask & (1 << i) != 0)
                .collect::<Vec<usize>>()
        })
        .filter(|set| {
            let total: usize = set.iter().map(|&i| weights[i]).sum();
            total >= k && set.iter().all(|&i| total - weights[i] < k)
        })
        .collect()
}

fn lifted(parts: &[Part]) -> Vec<WeightedPart> {
    parts
        .iter()
        .map(|part| WeightedPart {
            c: part.c.clone(),
            body: part.body.to_vec(),
        })
        .collect()
}

#[test]
fn weighted_round_trip_when_one_minimal_family_set_is_all_that_is_available() {
    let p = portfolio();
    for (weights, k, minimal_sets) in WEIGHTED {
        let (key, ct) = encaps_weighted(&p.comps, &p.pks, 11, k, weights).unwrap();
        let (cca_key, cca_ct) = cca_encaps_weighted(&p.comps, &p.pks, 11, k, weights).unwrap();
        for (i, &weight) in weights.iter().enumerate() {
            for part in [&ct.parts[i], &cca_ct.parts[i]] {
                assert_eq!(part.body.len(), 32 * weight, "{weights:?} family {i}");
                assert_eq!(part.c.is_empty(), weight == 0, "{weights:?} family {i}");
            }
        }
        let sets = minimal_family_sets(weights, k);
        assert_eq!(sets.len(), minimal_sets, "{weights:?}");
        for set in sets {
            let mut down: Vec<usize> = (0..N).filter(|i| !set.contains(i)).collect();
            let cpa = decaps_weighted(&p.comps, &p.sks, &ct, &down, None, weights);
            assert_eq!(cpa.as_ref(), Ok(&key), "{weights:?} only {set:?}");
            let cca = cca_decaps_weighted(&p.comps, &p.pks, &p.sks, &cca_ct, &down, None, weights);
            assert_eq!(cca.as_ref(), Ok(&cca_key), "{weights:?} only {set:?}");
            for &member in &set {
                down.push(member);
                let cpa = decaps_weighted(&p.comps, &p.sks, &ct, &down, None, weights);
                assert_eq!(cpa.err(), Some(Error::NotEnoughComponents), "{set:?}");
                let cca =
                    cca_decaps_weighted(&p.comps, &p.pks, &p.sks, &cca_ct, &down, None, weights);
                assert_eq!(cca.err(), Some(Error::NotEnoughComponents), "{set:?}");
                down.pop();
            }
        }
    }
}

#[test]
fn an_unavailable_heavy_family_takes_all_its_shares_with_it() {
    let p = portfolio();
    let weights = [2, 1, 1, 0, 1];
    let (key, ct) = encaps_weighted(&p.comps, &p.pks, 12, 4, &weights).unwrap();
    let (cca_key, cca_ct) = cca_encaps_weighted(&p.comps, &p.pks, 12, 4, &weights).unwrap();
    let cpa = |sks: &[SecretKey], down: &[usize]| {
        decaps_weighted(&p.comps, sks, &ct, down, None, &weights)
    };
    let cca = |sks: &[SecretKey], down: &[usize]| {
        cca_decaps_weighted(&p.comps, &p.pks, sks, &cca_ct, down, None, &weights)
    };
    for other in 1..N {
        assert_eq!(cpa(&p.sks, &[other]).as_ref(), Ok(&key), "{other}");
        assert_eq!(cca(&p.sks, &[other]).as_ref(), Ok(&cca_key), "{other}");
    }
    assert_eq!(cpa(&p.sks, &[0]).err(), Some(Error::NotEnoughComponents));
    assert_eq!(cca(&p.sks, &[0]).err(), Some(Error::NotEnoughComponents));

    let mut heavy_fails = p.sks.clone();
    heavy_fails[0].pop();
    assert_eq!(cpa(&heavy_fails, &[]).err(), Some(Error::Rejected));
    assert_eq!(cca(&heavy_fails, &[]).err(), Some(Error::Rejected));
    let mut light_fails = p.sks.clone();
    light_fails[1].pop();
    assert_eq!(cpa(&light_fails, &[]).as_ref(), Ok(&key));
    assert_eq!(cca(&light_fails, &[]).as_ref(), Ok(&cca_key));
    assert_eq!(cpa(&light_fails, &[2]).err(), Some(Error::Rejected));
    assert_eq!(cca(&light_fails, &[2]).err(), Some(Error::Rejected));
}

#[test]
fn the_cpa_core_skips_a_family_that_the_cca_variant_calls_malformed() {
    let p = portfolio();
    let weights = [2, 1, 1, 0, 1];
    let (key, ct) = encaps_weighted(&p.comps, &p.pks, 15, 4, &weights).unwrap();
    let (cca_key, cca_ct) = cca_encaps_weighted(&p.comps, &p.pks, 15, 4, &weights).unwrap();
    let cpa = |ct: &WeightedCiphertext| decaps_weighted(&p.comps, &p.sks, ct, &[], None, &weights);
    let cca = |ct: &WeightedCcaCiphertext| {
        cca_decaps_weighted(&p.comps, &p.pks, &p.sks, ct, &[], None, &weights)
    };
    assert_eq!(cpa(&ct).as_ref(), Ok(&key));
    assert_eq!(cca(&cca_ct).as_ref(), Ok(&cca_key));

    let mut short_light = ct.clone();
    short_light.parts[1].body.pop();
    assert_eq!(cpa(&short_light).as_ref(), Ok(&key));
    let mut short_heavy = ct.clone();
    short_heavy.parts[0].body.truncate(32);
    assert_eq!(cpa(&short_heavy).err(), Some(Error::Rejected));
    let mut second_block = ct.clone();
    second_block.parts[0].body[32] ^= 1;
    assert_eq!(cpa(&second_block).err(), Some(Error::Rejected));
    let mut stray_body = ct.clone();
    stray_body.parts[3].body.push(0);
    assert_eq!(cpa(&stray_body).as_ref(), Ok(&key));
    let mut stray_c = ct.clone();
    stray_c.parts[3].c.push(0);
    assert_eq!(cpa(&stray_c).err(), Some(Error::Rejected));

    let mut short_light = cca_ct.clone();
    short_light.parts[1].body.pop();
    let mut stray_body = cca_ct.clone();
    stray_body.parts[3].body.push(0);
    let mut stray_c = cca_ct.clone();
    stray_c.parts[3].c.push(0);
    for malformed in [short_light, stray_body, stray_c] {
        assert_eq!(cca(&malformed).err(), Some(Error::Malformed));
    }
    let mut second_block = cca_ct.clone();
    second_block.parts[0].body[32] ^= 1;
    assert_eq!(cca(&second_block).err(), Some(Error::Rejected));
}

#[test]
fn weight_vectors_and_thresholds_the_reference_refuses_are_refused() {
    let p = portfolio();
    let invalid = Some(Error::InvalidArguments);
    let m = [3u8; 32];
    let weights = [2, 1, 1, 0, 1];
    let (_, ct) = encaps_weighted(&p.comps, &p.pks, 13, 4, &weights).unwrap();
    let (_, cca_ct) = cca_encaps_weighted(&p.comps, &p.pks, 13, 4, &weights).unwrap();
    let refused: [&[usize]; 6] = [
        &[],
        &[1, 1, 1, 1],
        &[1, 1, 1, 1, 1, 1],
        &[0, 0, 0, 0, 0],
        &[251, 2, 1, 1, 1],
        &[usize::MAX, 1, 0, 0, 1],
    ];
    for bad in refused {
        let cpa = encaps_weighted(&p.comps, &p.pks, 13, 1, bad);
        assert_eq!(cpa.err(), invalid, "{bad:?}");
        let cca = cca_encaps_weighted(&p.comps, &p.pks, 13, 1, bad);
        assert_eq!(cca.err(), invalid, "{bad:?}");
        let cca = cca_encrypt_weighted(&p.comps, &p.pks, 13, 1, &m, bad);
        assert_eq!(cca.err(), invalid, "{bad:?}");
        let cpa = decaps_weighted(&p.comps, &p.sks, &ct, &[], None, bad);
        assert_eq!(cpa.err(), invalid, "{bad:?}");
        let cca = cca_decaps_weighted(&p.comps, &p.pks, &p.sks, &cca_ct, &[], None, bad);
        assert_eq!(cca.err(), invalid, "{bad:?}");
    }
    for k in [0, 6, usize::MAX] {
        let cpa = encaps_weighted(&p.comps, &p.pks, 13, k, &weights);
        assert_eq!(cpa.err(), invalid, "k={k}");
        let cca = cca_encrypt_weighted(&p.comps, &p.pks, 13, k, &m, &weights);
        assert_eq!(cca.err(), invalid, "k={k}");
        let moved = WeightedCiphertext { k, ..ct.clone() };
        let cpa = decaps_weighted(&p.comps, &p.sks, &moved, &[], None, &weights);
        assert_eq!(cpa.err(), Some(Error::Malformed), "k={k}");
        let moved = WeightedCcaCiphertext {
            k,
            ..cca_ct.clone()
        };
        let cca = cca_decaps_weighted(&p.comps, &p.pks, &p.sks, &moved, &[], None, &weights);
        assert_eq!(cca.err(), Some(Error::Malformed), "k={k}");
    }

    let widest = [251, 1, 1, 1, 1];
    let (key, ct) = encaps_weighted(&p.comps, &p.pks, 13, 255, &widest).unwrap();
    assert_eq!(
        decaps_weighted(&p.comps, &p.sks, &ct, &[], None, &widest).as_ref(),
        Ok(&key)
    );

    let many: Vec<Component> = (0..256)
        .map(|_| Component::new(COMPONENTS[0]).unwrap())
        .collect();
    let pks = vec![p.pks[0].as_slice(); 256];
    let sks = vec![p.sks[0].clone(); 256];
    assert_eq!(
        encaps_weighted(&many, &pks, 13, 2, &[1; 256]).err(),
        invalid
    );
    let mut sparse = [0; 256];
    for family in [0, 100, 255] {
        sparse[family] = 1;
    }
    let (key, ct) = cca_encaps_weighted(&many, &pks, 13, 2, &sparse).unwrap();
    assert_eq!(
        cca_decaps_weighted(&many, &pks, &sks, &ct, &[100], None, &sparse).as_ref(),
        Ok(&key)
    );
}

#[test]
fn explicit_unit_weights_equal_the_default_byte_for_byte() {
    let p = portfolio();
    let unit = [1; N];
    let m = [6u8; 32];
    for k in [1, 3, N] {
        let (key, ct) = cca_encrypt(&p.comps, &p.pks, 14, k, &m).unwrap();
        let (weighted_key, weighted) =
            cca_encrypt_weighted(&p.comps, &p.pks, 14, k, &m, &unit).unwrap();
        let same = WeightedCcaCiphertext {
            x: ct.x,
            k: ct.k,
            parts: lifted(&ct.parts),
            check: ct.check,
        };
        assert_eq!(weighted, same, "k={k}");
        assert_eq!(weighted_key, key, "k={k}");
        let opened = cca_decaps_weighted(&p.comps, &p.pks, &p.sks, &same, &[], None, &unit);
        assert_eq!(opened.as_ref(), Ok(&key), "k={k}");
        let (other_key, other) =
            cca_encrypt_weighted(&p.comps, &p.pks, 14, k, &m, &[1, 1, 1, 1, 2]).unwrap();
        assert_ne!(other.check, ct.check, "k={k}");
        assert_ne!(other_key, key, "k={k}");
    }

    let (key, ct) = encaps(&p.comps, &p.pks, 14, 3).unwrap();
    let same = WeightedCiphertext {
        x: ct.x,
        k: ct.k,
        parts: lifted(&ct.parts),
        tag: ct.tag,
    };
    assert_eq!(
        decaps_weighted(&p.comps, &p.sks, &same, &[4], None, &unit).as_ref(),
        Ok(&key)
    );
    let (key, weighted) = encaps_weighted(&p.comps, &p.pks, 14, 3, &unit).unwrap();
    let same = Ciphertext {
        x: weighted.x,
        k: weighted.k,
        parts: weighted
            .parts
            .iter()
            .map(|part| Part {
                c: part.c.clone(),
                body: part.body.as_slice().try_into().unwrap(),
            })
            .collect(),
        tag: weighted.tag,
    };
    assert_eq!(
        decaps(&p.comps, &p.sks, &same, &[0], None).as_ref(),
        Ok(&key)
    );
}
