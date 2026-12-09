use std::hint::black_box;
use std::time::{Duration, Instant};

use rhei_kem::encoding::{Item, ShakeStream};
use rhei_kem::oqs::{Component, SecretKey};
use rhei_kem::shamir::recover;
use rhei_kem::{Error, cca_decaps, cca_encaps, decaps, encaps};

const COMPONENT: &str = "ML-KEM-768";
const FAMILIES: usize = 5;
const THRESHOLD_K: usize = 3;
const ALL_BUT_THE_FIRST_SUBSET: [usize; 2] = [3, 4];
const RECOVER_PER_CLASS: usize = 100_000;
const RECOVER_CALLS_PER_MEASUREMENT: usize = 64;
const CPA_PER_CLASS: usize = 30_000;
const CCA_PER_CLASS: usize = 10_000;
const WARM_UP: usize = 200;
const KEPT_PERCENT: usize = 95;
const DUDECT_THRESHOLD: f64 = 4.5;
const TOGGLE: [u8; 2] = [0x00, 0xff];

fn below(random: &mut ShakeStream, bound: usize) -> usize {
    let mut bytes = [0u8; 8];
    random.read(&mut bytes);
    (u64::from_le_bytes(bytes) % bound as u64) as usize
}

fn interleaved_classes(per_class: usize, random: &mut ShakeStream) -> Vec<usize> {
    let mut classes: Vec<usize> = (0..2 * per_class).map(|i| i % 2).collect();
    for last in (1..classes.len()).rev() {
        classes.swap(last, below(random, last + 1));
    }
    classes
}

fn mean_and_squared_error(times: &[f64]) -> (f64, f64) {
    let count = times.len() as f64;
    let mean = times.iter().sum::<f64>() / count;
    let variance = times.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / (count - 1.0);
    (mean, variance / count)
}

fn difference_and_standard_error(times: &[Vec<f64>; 2]) -> (f64, f64) {
    let (mean_0, error_0) = mean_and_squared_error(&times[0]);
    let (mean_1, error_1) = mean_and_squared_error(&times[1]);
    (mean_0 - mean_1, (error_0 + error_1).sqrt())
}

fn without_the_slowest(times: &[Vec<f64>; 2]) -> [Vec<f64>; 2] {
    let mut pooled: Vec<f64> = times.iter().flatten().copied().collect();
    pooled.sort_by(f64::total_cmp);
    let limit = pooled[pooled.len() * KEPT_PERCENT / 100 - 1];
    [0, 1].map(|class| {
        times[class]
            .iter()
            .copied()
            .filter(|&t| t <= limit)
            .collect()
    })
}

fn experiment(
    label: &str,
    per_class: usize,
    random: &mut ShakeStream,
    mut measure: impl FnMut(usize, &mut ShakeStream) -> Duration,
) {
    let classes = interleaved_classes(per_class, random);
    for &class in &classes[..WARM_UP] {
        measure(class, random);
    }
    let mut times = [Vec::with_capacity(per_class), Vec::with_capacity(per_class)];
    for class in classes {
        times[class].push(measure(class, random).as_nanos() as f64);
    }
    let kept = without_the_slowest(&times);
    let (mean_0, _) = mean_and_squared_error(&times[0]);
    let (mean_1, _) = mean_and_squared_error(&times[1]);
    let (difference, error) = difference_and_standard_error(&times);
    let (kept_difference, kept_error) = difference_and_standard_error(&kept);
    let (t_all, t_kept) = (difference / error, kept_difference / kept_error);
    let (kept_0, kept_1) = (kept[0].len(), kept[1].len());
    let cropped_percent = 100 - KEPT_PERCENT;
    let verdict = if t_all.abs().max(t_kept.abs()) > DUDECT_THRESHOLD {
        "yes"
    } else {
        "no"
    };
    println!(
        "{label}: {per_class} per class, mean {mean_0:.0} ns and {mean_1:.0} ns; all measurements: difference {difference:+.1} ns, standard error {error:.1} ns, t = {t_all:+.2}; without the slowest {cropped_percent}% ({kept_0} and {kept_1} kept): difference {kept_difference:+.1} ns, standard error {kept_error:.1} ns, t = {t_kept:+.2}; |t| > {DUDECT_THRESHOLD}: {verdict}"
    );
}

fn main() {
    let seed: u64 = std::env::args()
        .nth(1)
        .map_or(1, |arg| arg.parse().unwrap());
    let mut random = ShakeStream::new(&[Item::Bytes(b"rhei-kem timing"), Item::Int(seed)]);
    println!(
        "seed {seed}, {FAMILIES} x {COMPONENT}, k = {THRESHOLD_K}, t = (mean of the first class - mean of the second) / standard error"
    );

    let mut shares = [[0u8; 32]; FAMILIES];
    experiment(
        "(a) recover on zero shares and on random shares",
        RECOVER_PER_CLASS,
        &mut random,
        |class, random| {
            for share in shares.iter_mut() {
                random.read(share);
                for byte in share.iter_mut() {
                    *byte &= TOGGLE[class];
                }
            }
            let points: Vec<(u8, &[u8; 32])> = (1u8..).zip(&shares).collect();
            let start = Instant::now();
            for _ in 0..RECOVER_CALLS_PER_MEASUREMENT {
                black_box(recover(black_box(&points)));
            }
            start.elapsed()
        },
    );

    let comps: Vec<Component> = (0..FAMILIES)
        .map(|_| Component::new(COMPONENT).unwrap())
        .collect();
    let (pks, mut sks): (Vec<Vec<u8>>, Vec<SecretKey>) =
        comps.iter().map(|comp| comp.keypair().unwrap()).unzip();

    let (key, intact) = encaps(&comps, &pks, 1, THRESHOLD_K).unwrap();
    let mut probe = intact.clone();
    probe.parts[0].body[0] ^= TOGGLE[1];
    assert_eq!(
        decaps(&comps, &sks, &probe, &ALL_BUT_THE_FIRST_SUBSET, None).err(),
        Some(Error::Rejected)
    );
    experiment(
        "(b) decaps when the first subset verifies and when the body of the first family is corrupted",
        CPA_PER_CLASS,
        &mut random,
        |class, _| {
            probe.parts[0].body[0] = intact.parts[0].body[0] ^ TOGGLE[class];
            let start = Instant::now();
            let opened = decaps(&comps, &sks, &probe, &[], None);
            let elapsed = start.elapsed();
            assert_eq!(opened.as_ref(), Ok(&key));
            elapsed
        },
    );

    let (key, intact) = cca_encaps(&comps, &pks, 2, THRESHOLD_K).unwrap();
    let right_byte = sks[0][0];
    sks[0][0] = right_byte ^ TOGGLE[1];
    assert!(comps[0].decaps(&sks[0], &intact.parts[0].c).is_ok());
    assert_eq!(
        cca_decaps(&comps, &pks, &sks, &intact, &ALL_BUT_THE_FIRST_SUBSET, None).err(),
        Some(Error::Rejected)
    );
    experiment(
        "(c) cca_decaps when the first subset verifies and when the first family opens to a wrong share",
        CCA_PER_CLASS,
        &mut random,
        |class, _| {
            sks[0][0] = right_byte ^ TOGGLE[class];
            let start = Instant::now();
            let opened = cca_decaps(&comps, &pks, &sks, &intact, &[], None);
            let elapsed = start.elapsed();
            assert_eq!(opened.as_ref(), Ok(&key));
            elapsed
        },
    );
    sks[0][0] = right_byte;

    let mut probe = intact.clone();
    experiment(
        "(d) cca_decaps accepting and rejecting (check value corrupted)",
        CCA_PER_CLASS,
        &mut random,
        |class, _| {
            probe.check[0] = intact.check[0] ^ TOGGLE[class];
            let start = Instant::now();
            let opened = cca_decaps(&comps, &pks, &sks, &probe, &[], None);
            let elapsed = start.elapsed();
            assert_eq!(opened.err(), [None, Some(Error::Rejected)][class]);
            elapsed
        },
    );
}
