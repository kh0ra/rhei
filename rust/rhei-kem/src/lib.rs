use std::fmt;
use std::ops::Range;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use encoding::Item::{self, Bytes, Int, List, Str};
use encoding::{ShakeStream, encode, sha3, shake};
use oqs::{Component, SecretKey, random_bytes};
use shamir::Share;

pub mod encoding;
pub mod oqs;
pub mod shamir;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedLiboqs,
    UnknownComponent,
    InvalidLength,
    Liboqs,
    RandomSource,
    InvalidArguments,
    Malformed,
    PolicyMismatch,
    NotEnoughComponents,
    Rejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::UnsupportedLiboqs => {
                "the linked liboqs is not version 0.16.0, the only one this crate supports"
            }
            Error::UnknownComponent => "liboqs does not provide this component",
            Error::InvalidLength => "key or ciphertext has the wrong length",
            Error::Liboqs => "liboqs reported an error",
            Error::RandomSource => "could not switch liboqs back to the system random source",
            Error::InvalidArguments => "invalid arguments",
            Error::Malformed => "rejected: malformed ciphertext",
            Error::PolicyMismatch => "rejected: ciphertext does not match the epoch policy",
            Error::NotEnoughComponents => "not enough healthy components",
            Error::Rejected => "rejected: no candidate verified",
        })
    }
}

impl std::error::Error for Error {}

pub struct SharedKey([u8; 32]);

impl SharedKey {
    fn derive(items: &[Item]) -> Self {
        let mut key = SharedKey([0; 32]);
        shake(items, &mut key.0);
        key
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SharedKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ConstantTimeEq for SharedKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SharedKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SharedKey {}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedKey(..)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub c: Vec<u8>,
    pub body: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub x: u64,
    pub k: usize,
    pub parts: Vec<Part>,
    pub tag: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CcaCiphertext {
    pub x: u64,
    pub k: usize,
    pub parts: Vec<Part>,
    pub check: [u8; 32],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WeightedPart {
    pub c: Vec<u8>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeightedCiphertext {
    pub x: u64,
    pub k: usize,
    pub parts: Vec<WeightedPart>,
    pub tag: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeightedCcaCiphertext {
    pub x: u64,
    pub k: usize,
    pub parts: Vec<WeightedPart>,
    pub check: [u8; 32],
}

fn unit_weights(comps: &[Component]) -> Vec<usize> {
    vec![1; comps.len()]
}

fn weighted_parts(parts: &[Part]) -> Vec<WeightedPart> {
    parts
        .iter()
        .map(|part| WeightedPart {
            c: part.c.clone(),
            body: part.body.to_vec(),
        })
        .collect()
}

fn unit_parts(parts: Vec<WeightedPart>) -> Result<Vec<Part>, Error> {
    parts
        .into_iter()
        .map(|part| {
            let body: [u8; 32] = part.body.try_into().map_err(|_| Error::Malformed)?;
            Ok(Part { c: part.c, body })
        })
        .collect()
}

fn share_total(comps: &[Component], key_counts: &[usize], weights: &[usize]) -> Result<u8, Error> {
    let total = weights.iter().try_fold(0u8, |sum, &weight| {
        sum.checked_add(u8::try_from(weight).ok()?)
    });
    let one_per_family = key_counts
        .iter()
        .chain([&weights.len()])
        .all(|&count| count == comps.len());
    match total {
        Some(total) if total > 0 && one_per_family => Ok(total),
        _ => Err(Error::InvalidArguments),
    }
}

fn check_threshold(total: u8, k: usize) -> Result<(), Error> {
    if (1..=usize::from(total)).contains(&k) {
        Ok(())
    } else {
        Err(Error::InvalidArguments)
    }
}

fn check_shape(total: u8, k: usize, parts: usize, families: usize) -> Result<(), Error> {
    if (1..=usize::from(total)).contains(&k) && parts == families {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

fn check_blocks(parts: &[WeightedPart], weights: &[usize]) -> Result<(), Error> {
    let one_block_per_share = parts
        .iter()
        .zip(weights)
        .all(|(part, &weight)| part.body.len() == 32 * weight && (weight > 0 || part.c.is_empty()));
    if one_block_per_share {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

fn check_policy(policy: Option<(u64, usize)>, x: u64, k: usize) -> Result<(), Error> {
    match policy {
        Some(expected) if expected != (x, k) => Err(Error::PolicyMismatch),
        _ => Ok(()),
    }
}

fn share_ranges(weights: &[usize]) -> Vec<Range<usize>> {
    let mut next = 0;
    weights
        .iter()
        .map(|&weight| {
            let first = next;
            next += weight;
            first..next
        })
        .collect()
}

fn reachable_shares(weights: &[usize], unavailable: &[usize]) -> usize {
    weights
        .iter()
        .enumerate()
        .filter(|(family, _)| !unavailable.contains(family))
        .map(|(_, &weight)| weight)
        .sum()
}

fn random_block() -> Share {
    let mut block = Zeroizing::new([0u8; 32]);
    random_bytes(&mut *block);
    block
}

fn mask(body: &mut [u8; 32], items: &[Item]) {
    let mut pad = Zeroizing::new([0u8; 32]);
    shake(items, &mut *pad);
    for (byte, p) in body.iter_mut().zip(pad.iter()) {
        *byte ^= p;
    }
}

fn masked_body(
    shares: &[Share],
    points: Range<usize>,
    pad: impl Fn(&mut [u8; 32], u64),
) -> Vec<u8> {
    let mut body = Vec::with_capacity(32 * points.len());
    for index in points {
        let mut block = Zeroizing::new(*shares[index]);
        pad(&mut block, index as u64);
        body.extend_from_slice(&*block);
    }
    body
}

struct Slot {
    x: u8,
    share: Share,
    usable: Choice,
}

fn open_shares(
    comps: &[Component],
    sks: &[SecretKey],
    parts: &[WeightedPart],
    weights: &[usize],
    unavailable: &[usize],
    unmask: impl Fn(&mut [u8; 32], u64, &[u8], &[u8]),
) -> (Vec<Slot>, Vec<usize>) {
    let mut slots = Vec::new();
    let mut opened = Vec::new();
    for (family, points) in share_ranges(weights).into_iter().enumerate() {
        if points.is_empty() || unavailable.contains(&family) {
            continue;
        }
        let part = &parts[family];
        let opening = (part.body.len() == 32 * points.len())
            .then(|| comps[family].decaps_with_status(&sks[family], &part.c).ok())
            .flatten();
        let usable = opening
            .as_ref()
            .map_or(Choice::from(0), |(_, decapsulated)| *decapsulated);
        opened.push(points.len());
        for (block, index) in points.enumerate() {
            let mut share = Zeroizing::new([0u8; 32]);
            if let Some((shared, _)) = &opening {
                share.copy_from_slice(&part.body[32 * block..32 * (block + 1)]);
                unmask(&mut share, index as u64, &part.c, shared);
            }
            slots.push(Slot {
                x: index as u8 + 1,
                share,
                usable,
            });
        }
    }
    (slots, opened)
}

fn for_each_subset(
    len: usize,
    k: usize,
    mut visit: impl FnMut(&[usize]) -> Result<(), Error>,
) -> Result<(), Error> {
    if len < k {
        return Ok(());
    }
    let mut subset: Vec<usize> = (0..k).collect();
    loop {
        visit(&subset)?;
        let Some(i) = (0..k).rev().find(|&i| subset[i] < len - k + i) else {
            return Ok(());
        };
        subset[i] += 1;
        for j in i + 1..k {
            subset[j] = subset[j - 1] + 1;
        }
    }
}

fn for_each_minimal_set(
    weights: &[usize],
    k: usize,
    mut visit: impl FnMut(&[usize]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut ascending = weights.to_vec();
    ascending.sort_unstable();
    for size in 1..=weights.len() {
        let heaviest: usize = ascending[weights.len() - size..].iter().sum();
        let lightest_without_one: usize = ascending[..size - 1].iter().sum();
        if heaviest < k || lightest_without_one >= k {
            continue;
        }
        for_each_subset(weights.len(), size, |set| {
            let total: usize = set.iter().map(|&family| weights[family]).sum();
            if total >= k && set.iter().all(|&family| total - weights[family] < k) {
                visit(set)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn first_accepted(
    slots: &[Slot],
    weights: &[usize],
    k: usize,
    mut accept: impl FnMut(&[u8; 32]) -> Result<Choice, Error>,
) -> Result<(Choice, Share), Error> {
    let families = share_ranges(weights);
    let mut found = Choice::from(0);
    let mut chosen = Zeroizing::new([0u8; 32]);
    for_each_minimal_set(weights, k, |set| {
        let members: Vec<&Slot> = set
            .iter()
            .flat_map(|&family| &slots[families[family].clone()])
            .take(k)
            .collect();
        let points: Vec<(u8, &[u8; 32])> =
            members.iter().map(|slot| (slot.x, &*slot.share)).collect();
        let usable = members
            .iter()
            .fold(Choice::from(1), |all, slot| all & slot.usable);
        let candidate = shamir::recover(&points);
        let accepted = usable & accept(&candidate)? & !found;
        for (byte, value) in chosen.iter_mut().zip(candidate.iter()) {
            byte.conditional_assign(value, accepted);
        }
        found |= accepted;
        Ok(())
    })?;
    Ok((found, chosen))
}

fn bind(x: u64, k: usize, parts: &[WeightedPart]) -> [u8; 32] {
    let mut items = vec![Bytes(b"rhei-ct"), Int(x), Int(k as u64)];
    items.extend(parts.iter().map(|part| Bytes(&part.c)));
    sha3(&items)
}

pub fn encaps_weighted<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
    weights: &[usize],
) -> Result<(SharedKey, WeightedCiphertext), Error> {
    let total = share_total(comps, &[pks.len()], weights)?;
    check_threshold(total, k)?;
    let secret = random_block();
    let coefficients: Vec<Share> = (1..k).map(|_| random_block()).collect();
    let shares = shamir::split(&secret, &coefficients, total);
    let mut parts = Vec::with_capacity(comps.len());
    for ((comp, pk), points) in comps.iter().zip(pks).zip(share_ranges(weights)) {
        if points.is_empty() {
            parts.push(WeightedPart::default());
            continue;
        }
        let (shared, c) = comp.encaps(pk.as_ref())?;
        let body = masked_body(&shares, points, |block, index| {
            mask(
                block,
                &[
                    Bytes(b"rhei-share"),
                    Int(x),
                    Int(index),
                    Int(k as u64),
                    Int(total.into()),
                    Bytes(&shared),
                ],
            )
        });
        parts.push(WeightedPart { c, body });
    }
    let h = bind(x, k, &parts);
    let key = SharedKey::derive(&[Bytes(b"rhei-key"), Bytes(&*secret), Bytes(&h)]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&sha3(&[Bytes(b"rhei-tag"), Bytes(&*secret), Bytes(&h)])[..16]);
    Ok((key, WeightedCiphertext { x, k, parts, tag }))
}

pub fn encaps<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
) -> Result<(SharedKey, Ciphertext), Error> {
    let (key, ct) = encaps_weighted(comps, pks, x, k, &unit_weights(comps))?;
    let parts = unit_parts(ct.parts)?;
    let tag = ct.tag;
    Ok((key, Ciphertext { x, k, parts, tag }))
}

pub fn decaps_weighted(
    comps: &[Component],
    sks: &[SecretKey],
    ct: &WeightedCiphertext,
    unavailable: &[usize],
    policy: Option<(u64, usize)>,
    weights: &[usize],
) -> Result<SharedKey, Error> {
    let total = share_total(comps, &[sks.len()], weights)?;
    check_shape(total, ct.k, ct.parts.len(), comps.len())?;
    check_policy(policy, ct.x, ct.k)?;
    if reachable_shares(weights, unavailable) < ct.k {
        return Err(Error::NotEnoughComponents);
    }
    let h = bind(ct.x, ct.k, &ct.parts);
    let (slots, opened) = open_shares(
        comps,
        sks,
        &ct.parts,
        weights,
        unavailable,
        |block, index, _, shared| {
            mask(
                block,
                &[
                    Bytes(b"rhei-share"),
                    Int(ct.x),
                    Int(index),
                    Int(ct.k as u64),
                    Int(total.into()),
                    Bytes(shared),
                ],
            )
        },
    );
    let (found, secret) = first_accepted(&slots, &opened, ct.k, |secret| {
        Ok(sha3(&[Bytes(b"rhei-tag"), Bytes(secret), Bytes(&h)])[..16].ct_eq(&ct.tag))
    })?;
    if bool::from(found) {
        Ok(SharedKey::derive(&[
            Bytes(b"rhei-key"),
            Bytes(&*secret),
            Bytes(&h),
        ]))
    } else {
        Err(Error::Rejected)
    }
}

pub fn decaps(
    comps: &[Component],
    sks: &[SecretKey],
    ct: &Ciphertext,
    unavailable: &[usize],
    policy: Option<(u64, usize)>,
) -> Result<SharedKey, Error> {
    let ct = WeightedCiphertext {
        x: ct.x,
        k: ct.k,
        parts: weighted_parts(&ct.parts),
        tag: ct.tag,
    };
    decaps_weighted(comps, sks, &ct, unavailable, policy, &unit_weights(comps))
}

fn cca_context<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
    weights: &[usize],
) -> Vec<u8> {
    let keys: Vec<Item> = comps
        .iter()
        .zip(pks)
        .flat_map(|(comp, pk)| [Str(comp.name()), Bytes(pk.as_ref())])
        .collect();
    let digest = sha3(&[Bytes(b"rhei-cca-pk"), List(keys)]);
    let mut items = vec![
        Bytes(b"rhei-cca"),
        Int(x),
        Int(k as u64),
        Int(comps.len() as u64),
        Bytes(&digest),
    ];
    if weights.iter().any(|&weight| weight != 1) {
        items.push(List(
            weights.iter().map(|&weight| Int(weight as u64)).collect(),
        ));
    }
    encode(&items)
}

fn cca_ciphertext<P: AsRef<[u8]>>(
    context: &[u8],
    comps: &[Component],
    pks: &[P],
    weights: &[usize],
    x: u64,
    k: usize,
    m: &[u8; 32],
) -> Result<WeightedCcaCiphertext, Error> {
    let mut coefficient_stream =
        ShakeStream::new(&[Bytes(b"rhei-cca-coefficients"), Bytes(context), Bytes(m)]);
    let coefficients: Vec<Share> = (1..k)
        .map(|_| {
            let mut coefficient = Zeroizing::new([0u8; 32]);
            coefficient_stream.read(&mut *coefficient);
            coefficient
        })
        .collect();
    let total = u8::try_from(weights.iter().sum::<usize>()).map_err(|_| Error::InvalidArguments)?;
    let shares = shamir::split(m, &coefficients, total);
    let mut parts = Vec::with_capacity(comps.len());
    for (family, ((comp, pk), points)) in
        comps.iter().zip(pks).zip(share_ranges(weights)).enumerate()
    {
        if points.is_empty() {
            parts.push(WeightedPart::default());
            continue;
        }
        let mut coins = ShakeStream::new(&[
            Bytes(b"rhei-cca-coins"),
            Bytes(context),
            Bytes(m),
            Int(family as u64),
        ]);
        let (shared, c) = comp.encaps_derand(pk.as_ref(), &mut |out: &mut [u8]| coins.read(out))?;
        let body = masked_body(&shares, points, |block, index| {
            mask(
                block,
                &[
                    Bytes(b"rhei-cca-share"),
                    Bytes(context),
                    Int(index),
                    Bytes(&c),
                    Bytes(&shared),
                ],
            )
        });
        parts.push(WeightedPart { c, body });
    }
    let mut check = [0u8; 32];
    shake(
        &[Bytes(b"rhei-cca-check"), Bytes(context), Bytes(m)],
        &mut check,
    );
    Ok(WeightedCcaCiphertext { x, k, parts, check })
}

fn cca_key(context: &[u8], m: &[u8; 32], ct: &WeightedCcaCiphertext) -> SharedKey {
    let pieces: Vec<Item> = ct
        .parts
        .iter()
        .flat_map(|part| [Bytes(&part.c), Bytes(&part.body)])
        .collect();
    SharedKey::derive(&[
        Bytes(b"rhei-cca-key"),
        Bytes(context),
        Bytes(m),
        List(pieces),
        Bytes(&ct.check),
    ])
}

fn same_ciphertext(a: &WeightedCcaCiphertext, b: &WeightedCcaCiphertext) -> Choice {
    let mut same = a.x.ct_eq(&b.x)
        & a.k.ct_eq(&b.k)
        & a.check.ct_eq(&b.check)
        & a.parts.len().ct_eq(&b.parts.len());
    for (p, q) in a.parts.iter().zip(&b.parts) {
        same &= p.c.ct_eq(&q.c) & p.body.ct_eq(&q.body);
    }
    same
}

pub fn cca_encrypt_weighted<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
    m: &[u8; 32],
    weights: &[usize],
) -> Result<(SharedKey, WeightedCcaCiphertext), Error> {
    let total = share_total(comps, &[pks.len()], weights)?;
    check_threshold(total, k)?;
    let context = cca_context(comps, pks, x, k, weights);
    let ct = cca_ciphertext(&context, comps, pks, weights, x, k, m)?;
    Ok((cca_key(&context, m, &ct), ct))
}

pub fn cca_encrypt<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
    m: &[u8; 32],
) -> Result<(SharedKey, CcaCiphertext), Error> {
    let (key, ct) = cca_encrypt_weighted(comps, pks, x, k, m, &unit_weights(comps))?;
    let parts = unit_parts(ct.parts)?;
    let check = ct.check;
    Ok((key, CcaCiphertext { x, k, parts, check }))
}

pub fn cca_encaps_weighted<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
    weights: &[usize],
) -> Result<(SharedKey, WeightedCcaCiphertext), Error> {
    cca_encrypt_weighted(comps, pks, x, k, &random_block(), weights)
}

pub fn cca_encaps<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
) -> Result<(SharedKey, CcaCiphertext), Error> {
    cca_encrypt(comps, pks, x, k, &random_block())
}

pub fn cca_decaps_weighted<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    sks: &[SecretKey],
    ct: &WeightedCcaCiphertext,
    unavailable: &[usize],
    policy: Option<(u64, usize)>,
    weights: &[usize],
) -> Result<SharedKey, Error> {
    let total = share_total(comps, &[pks.len(), sks.len()], weights)?;
    check_shape(total, ct.k, ct.parts.len(), comps.len())?;
    check_blocks(&ct.parts, weights)?;
    check_policy(policy, ct.x, ct.k)?;
    if reachable_shares(weights, unavailable) < ct.k {
        return Err(Error::NotEnoughComponents);
    }
    let context = cca_context(comps, pks, ct.x, ct.k, weights);
    let (slots, opened) = open_shares(
        comps,
        sks,
        &ct.parts,
        weights,
        unavailable,
        |block, index, c, shared| {
            mask(
                block,
                &[
                    Bytes(b"rhei-cca-share"),
                    Bytes(&context),
                    Int(index),
                    Bytes(c),
                    Bytes(shared),
                ],
            )
        },
    );
    let (found, m) = first_accepted(&slots, &opened, ct.k, |m| {
        let rebuilt = cca_ciphertext(&context, comps, pks, weights, ct.x, ct.k, m)?;
        Ok(same_ciphertext(&rebuilt, ct))
    })?;
    if bool::from(found) {
        Ok(cca_key(&context, &m, ct))
    } else {
        Err(Error::Rejected)
    }
}

pub fn cca_decaps<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    sks: &[SecretKey],
    ct: &CcaCiphertext,
    unavailable: &[usize],
    policy: Option<(u64, usize)>,
) -> Result<SharedKey, Error> {
    let ct = WeightedCcaCiphertext {
        x: ct.x,
        k: ct.k,
        parts: weighted_parts(&ct.parts),
        check: ct.check,
    };
    let weights = unit_weights(comps);
    cca_decaps_weighted(comps, pks, sks, &ct, unavailable, policy, &weights)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsets_come_in_itertools_combinations_order() {
        let mut seen = Vec::new();
        for_each_subset(5, 3, |subset| {
            seen.push(subset.to_vec());
            Ok(())
        })
        .unwrap();
        let expected: Vec<Vec<usize>> = (0..5)
            .flat_map(|a| (a + 1..5).flat_map(move |b| (b + 1..5).map(move |c| vec![a, b, c])))
            .collect();
        assert_eq!(seen, expected);
        for (len, k) in [(1, 1), (5, 1), (5, 5), (7, 4)] {
            let mut count = 0;
            for_each_subset(len, k, |_| {
                count += 1;
                Ok(())
            })
            .unwrap();
            let binomial = (0..k).fold(1, |acc, i| acc * (len - i) / (i + 1));
            assert_eq!(count, binomial, "C({len}, {k})");
        }
    }

    #[test]
    fn no_subset_is_visited_when_there_are_fewer_indices_than_k() {
        for (len, k) in [(0, 1), (2, 3), (4, usize::MAX)] {
            let mut visited = 0;
            for_each_subset(len, k, |_| {
                visited += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(visited, 0, "C({len}, {k})");
        }
    }

    #[test]
    fn every_minimal_set_is_tested_even_after_one_was_accepted() {
        let slots: Vec<Slot> = (0..5u8)
            .map(|i| Slot {
                x: i + 1,
                share: Zeroizing::new([i; 32]),
                usable: Choice::from(u8::from(i != 1)),
            })
            .collect();
        let mut calls = 0;
        let (found, _) = first_accepted(&slots, &[1; 5], 3, |_| {
            calls += 1;
            Ok(Choice::from(1))
        })
        .unwrap();
        assert!(bool::from(found));
        assert_eq!(calls, 10);
    }

    #[test]
    fn the_first_accepted_usable_subset_wins_whatever_comes_later() {
        let slots: Vec<Slot> = (0..5u8)
            .map(|i| Slot {
                x: i + 1,
                share: Zeroizing::new(std::array::from_fn(|q| {
                    (q as u8).wrapping_mul(37) ^ i.wrapping_mul(101)
                })),
                usable: Choice::from(u8::from(i != 1)),
            })
            .collect();
        let mut candidates = Vec::new();
        for_each_subset(5, 3, |subset| {
            let points: Vec<(u8, &[u8; 32])> = subset
                .iter()
                .map(|&s| (slots[s].x, &*slots[s].share))
                .collect();
            candidates.push((subset.to_vec(), *shamir::recover(&points)));
            Ok(())
        })
        .unwrap();
        let wanted: Vec<[u8; 32]> = [0, 4, 9].iter().map(|&j| candidates[j].1).collect();
        assert!(candidates[0].0.contains(&1) && !candidates[4].0.contains(&1));
        let (found, chosen) = first_accepted(&slots, &[1; 5], 3, |c| {
            Ok(Choice::from(u8::from(wanted.contains(c))))
        })
        .unwrap();
        assert!(bool::from(found));
        assert_eq!(*chosen, candidates[4].1);
        let (found, _) = first_accepted(&slots, &[1; 5], 3, |_| Ok(Choice::from(0))).unwrap();
        assert!(!bool::from(found));
    }

    fn minimal_sets(weights: &[usize], k: usize) -> Vec<Vec<usize>> {
        let mut sets = Vec::new();
        for_each_minimal_set(weights, k, |set| {
            sets.push(set.to_vec());
            Ok(())
        })
        .unwrap();
        sets
    }

    #[test]
    fn minimal_family_sets_come_in_the_order_of_the_reference() {
        assert_eq!(
            minimal_sets(&[2, 1, 1, 0, 1], 4),
            [vec![0, 1, 2], vec![0, 1, 4], vec![0, 2, 4]]
        );
        assert_eq!(minimal_sets(&[3, 1, 1, 1], 3), [vec![0], vec![1, 2, 3]]);
        assert_eq!(
            minimal_sets(&[2, 2, 1], 3),
            [vec![0, 1], vec![0, 2], vec![1, 2]]
        );
        assert_eq!(minimal_sets(&[2, 2, 1], 6), Vec::<Vec<usize>>::new());
        let mut k_subsets = Vec::new();
        for_each_subset(5, 3, |subset| {
            k_subsets.push(subset.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(minimal_sets(&[1; 5], 3), k_subsets);
        assert_eq!(minimal_sets(&[1; 255], 255), [(0..255).collect::<Vec<_>>()]);
    }

    #[test]
    fn a_minimal_set_is_interpolated_at_its_first_k_points() {
        let secret = [9u8; 32];
        let coefficients: Vec<Share> = (1..3u8).map(|c| Zeroizing::new([c; 32])).collect();
        let recovers_with_broken_slot = |broken: usize| {
            let slots: Vec<Slot> = shamir::split(&secret, &coefficients, 4)
                .into_iter()
                .zip(1u8..)
                .map(|(mut share, x)| {
                    share[0] ^= u8::from(usize::from(x) == broken + 1);
                    Slot {
                        x,
                        share,
                        usable: Choice::from(1),
                    }
                })
                .collect();
            let (found, chosen) =
                first_accepted(&slots, &[2, 2], 3, |candidate| Ok(candidate.ct_eq(&secret)))
                    .unwrap();
            bool::from(found) && *chosen == secret
        };
        assert!(recovers_with_broken_slot(3));
        assert!(!recovers_with_broken_slot(2));
    }
}
