use std::fmt;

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

fn share_count(comps: &[Component], key_counts: &[usize]) -> Result<u8, Error> {
    let n = u8::try_from(comps.len()).map_err(|_| Error::InvalidArguments)?;
    if n == 0 || key_counts.iter().any(|&count| count != comps.len()) {
        return Err(Error::InvalidArguments);
    }
    Ok(n)
}

fn check_threshold(n: u8, k: usize) -> Result<(), Error> {
    if (1..=usize::from(n)).contains(&k) {
        Ok(())
    } else {
        Err(Error::InvalidArguments)
    }
}

fn check_shape(n: u8, k: usize, parts: usize) -> Result<(), Error> {
    if (1..=usize::from(n)).contains(&k) && parts == usize::from(n) {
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

fn available(n: u8, unavailable: &[usize]) -> Vec<usize> {
    (0..usize::from(n))
        .filter(|i| !unavailable.contains(i))
        .collect()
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

struct Slot {
    x: u8,
    share: Share,
    usable: Choice,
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

fn first_accepted(
    slots: &[Slot],
    k: usize,
    mut accept: impl FnMut(&[u8; 32]) -> Result<Choice, Error>,
) -> Result<(Choice, Share), Error> {
    let mut found = Choice::from(0);
    let mut chosen = Zeroizing::new([0u8; 32]);
    for_each_subset(slots.len(), k, |subset| {
        let points: Vec<(u8, &[u8; 32])> = subset
            .iter()
            .map(|&s| (slots[s].x, &*slots[s].share))
            .collect();
        let usable = subset
            .iter()
            .fold(Choice::from(1), |all, &s| all & slots[s].usable);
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

fn bind(x: u64, k: usize, parts: &[Part]) -> [u8; 32] {
    let mut items = vec![Bytes(b"rhei-ct"), Int(x), Int(k as u64)];
    items.extend(parts.iter().map(|part| Bytes(&part.c)));
    sha3(&items)
}

pub fn encaps<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
) -> Result<(SharedKey, Ciphertext), Error> {
    let n = share_count(comps, &[pks.len()])?;
    check_threshold(n, k)?;
    let secret = random_block();
    let coefficients: Vec<Share> = (1..k).map(|_| random_block()).collect();
    let shares = shamir::split(&secret, &coefficients, n);
    let mut parts = Vec::with_capacity(comps.len());
    for (i, ((comp, pk), share)) in comps.iter().zip(pks).zip(&shares).enumerate() {
        let (shared, c) = comp.encaps(pk.as_ref())?;
        let mut body = Zeroizing::new(**share);
        mask(
            &mut body,
            &[
                Bytes(b"rhei-share"),
                Int(x),
                Int(i as u64),
                Int(k as u64),
                Int(n.into()),
                Bytes(&shared),
            ],
        );
        parts.push(Part { c, body: *body });
    }
    let h = bind(x, k, &parts);
    let key = SharedKey::derive(&[Bytes(b"rhei-key"), Bytes(&*secret), Bytes(&h)]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&sha3(&[Bytes(b"rhei-tag"), Bytes(&*secret), Bytes(&h)])[..16]);
    Ok((key, Ciphertext { x, k, parts, tag }))
}

pub fn decaps(
    comps: &[Component],
    sks: &[SecretKey],
    ct: &Ciphertext,
    unavailable: &[usize],
    policy: Option<(u64, usize)>,
) -> Result<SharedKey, Error> {
    let n = share_count(comps, &[sks.len()])?;
    check_policy(policy, ct.x, ct.k)?;
    check_shape(n, ct.k, ct.parts.len())?;
    let indices = available(n, unavailable);
    if indices.len() < ct.k {
        return Err(Error::NotEnoughComponents);
    }
    let h = bind(ct.x, ct.k, &ct.parts);
    let mut all_decapsulated = Choice::from(1);
    let mut slots = Vec::with_capacity(indices.len());
    for &i in &indices {
        let part = &ct.parts[i];
        let (shared, ok) = comps[i].decaps_with_status(&sks[i], &part.c)?;
        all_decapsulated &= ok;
        let mut share = Zeroizing::new(part.body);
        mask(
            &mut share,
            &[
                Bytes(b"rhei-share"),
                Int(ct.x),
                Int(i as u64),
                Int(ct.k as u64),
                Int(n.into()),
                Bytes(&shared),
            ],
        );
        slots.push(Slot {
            x: i as u8 + 1,
            share,
            usable: Choice::from(1),
        });
    }
    if !bool::from(all_decapsulated) {
        return Err(Error::Liboqs);
    }
    let (found, secret) = first_accepted(&slots, ct.k, |secret| {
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

fn cca_context<P: AsRef<[u8]>>(comps: &[Component], pks: &[P], x: u64, k: usize) -> Vec<u8> {
    let keys: Vec<Item> = comps
        .iter()
        .zip(pks)
        .flat_map(|(comp, pk)| [Str(comp.name()), Bytes(pk.as_ref())])
        .collect();
    let digest = sha3(&[Bytes(b"rhei-cca-pk"), List(keys)]);
    encode(&[
        Bytes(b"rhei-cca"),
        Int(x),
        Int(k as u64),
        Int(comps.len() as u64),
        Bytes(&digest),
    ])
}

fn cca_ciphertext<P: AsRef<[u8]>>(
    context: &[u8],
    comps: &[Component],
    pks: &[P],
    n: u8,
    x: u64,
    k: usize,
    m: &[u8; 32],
) -> Result<CcaCiphertext, Error> {
    let mut coefficient_stream =
        ShakeStream::new(&[Bytes(b"rhei-cca-coefficients"), Bytes(context), Bytes(m)]);
    let coefficients: Vec<Share> = (1..k)
        .map(|_| {
            let mut coefficient = Zeroizing::new([0u8; 32]);
            coefficient_stream.read(&mut *coefficient);
            coefficient
        })
        .collect();
    let shares = shamir::split(m, &coefficients, n);
    let mut parts = Vec::with_capacity(comps.len());
    for (i, ((comp, pk), share)) in comps.iter().zip(pks).zip(&shares).enumerate() {
        let mut coins = ShakeStream::new(&[
            Bytes(b"rhei-cca-coins"),
            Bytes(context),
            Bytes(m),
            Int(i as u64),
        ]);
        let (shared, c) = comp.encaps_derand(pk.as_ref(), &mut |out: &mut [u8]| coins.read(out))?;
        let mut body = Zeroizing::new(**share);
        mask(
            &mut body,
            &[
                Bytes(b"rhei-cca-share"),
                Bytes(context),
                Int(i as u64),
                Bytes(&c),
                Bytes(&shared),
            ],
        );
        parts.push(Part { c, body: *body });
    }
    let mut check = [0u8; 32];
    shake(
        &[Bytes(b"rhei-cca-check"), Bytes(context), Bytes(m)],
        &mut check,
    );
    Ok(CcaCiphertext { x, k, parts, check })
}

fn cca_key(context: &[u8], m: &[u8; 32], ct: &CcaCiphertext) -> SharedKey {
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

fn same_ciphertext(a: &CcaCiphertext, b: &CcaCiphertext) -> Choice {
    let mut same = a.x.ct_eq(&b.x)
        & a.k.ct_eq(&b.k)
        & a.check.ct_eq(&b.check)
        & a.parts.len().ct_eq(&b.parts.len());
    for (p, q) in a.parts.iter().zip(&b.parts) {
        same &= p.c.ct_eq(&q.c) & p.body.ct_eq(&q.body);
    }
    same
}

pub fn cca_encrypt<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
    m: &[u8; 32],
) -> Result<(SharedKey, CcaCiphertext), Error> {
    let n = share_count(comps, &[pks.len()])?;
    check_threshold(n, k)?;
    let context = cca_context(comps, pks, x, k);
    let ct = cca_ciphertext(&context, comps, pks, n, x, k, m)?;
    Ok((cca_key(&context, m, &ct), ct))
}

pub fn cca_encaps<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    x: u64,
    k: usize,
) -> Result<(SharedKey, CcaCiphertext), Error> {
    cca_encrypt(comps, pks, x, k, &random_block())
}

pub fn cca_decaps<P: AsRef<[u8]>>(
    comps: &[Component],
    pks: &[P],
    sks: &[SecretKey],
    ct: &CcaCiphertext,
    unavailable: &[usize],
    policy: Option<(u64, usize)>,
) -> Result<SharedKey, Error> {
    let n = share_count(comps, &[pks.len(), sks.len()])?;
    check_shape(n, ct.k, ct.parts.len())?;
    check_policy(policy, ct.x, ct.k)?;
    let indices = available(n, unavailable);
    if indices.len() < ct.k {
        return Err(Error::NotEnoughComponents);
    }
    let context = cca_context(comps, pks, ct.x, ct.k);
    let slots: Vec<Slot> = indices
        .iter()
        .map(|&i| {
            let part = &ct.parts[i];
            let mut share = Zeroizing::new(part.body);
            let usable = match comps[i].decaps_with_status(&sks[i], &part.c) {
                Ok((shared, ok)) => {
                    mask(
                        &mut share,
                        &[
                            Bytes(b"rhei-cca-share"),
                            Bytes(&context),
                            Int(i as u64),
                            Bytes(&part.c),
                            Bytes(&shared),
                        ],
                    );
                    ok
                }
                Err(_) => Choice::from(0),
            };
            Slot {
                x: i as u8 + 1,
                share,
                usable,
            }
        })
        .collect();
    let (found, m) = first_accepted(&slots, ct.k, |m| {
        let rebuilt = cca_ciphertext(&context, comps, pks, n, ct.x, ct.k, m)?;
        Ok(same_ciphertext(&rebuilt, ct))
    })?;
    if bool::from(found) {
        Ok(cca_key(&context, &m, ct))
    } else {
        Err(Error::Rejected)
    }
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
        let (found, chosen) = first_accepted(&slots, 3, |c| {
            Ok(Choice::from(u8::from(wanted.contains(c))))
        })
        .unwrap();
        assert!(bool::from(found));
        assert_eq!(*chosen, candidates[4].1);
        let (found, _) = first_accepted(&slots, 3, |_| Ok(Choice::from(0))).unwrap();
        assert!(!bool::from(found));
    }
}
