use zeroize::Zeroizing;

pub type Share = Zeroizing<[u8; 32]>;

pub fn gf_mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut product) = (a, b, 0u8);
    for _ in 0..8 {
        product ^= a & (b & 1).wrapping_neg();
        a = (a << 1) ^ (0x1b & (a >> 7).wrapping_neg());
        b >>= 1;
    }
    product
}

pub fn gf_inv(a: u8) -> u8 {
    let (mut power, mut inverse) = (a, 1u8);
    for _ in 0..7 {
        power = gf_mul(power, power);
        inverse = gf_mul(inverse, power);
    }
    inverse
}

pub fn split(secret: &[u8; 32], coefficients: &[Share], n: u8) -> Vec<Share> {
    (1..=n)
        .map(|x| {
            let mut share = Zeroizing::new([0u8; 32]);
            share.copy_from_slice(secret);
            let mut power = 1u8;
            for coefficient in coefficients {
                power = gf_mul(power, x);
                for (byte, c) in share.iter_mut().zip(coefficient.iter()) {
                    *byte ^= gf_mul(*c, power);
                }
            }
            share
        })
        .collect()
}

pub fn recover(points: &[(u8, &[u8; 32])]) -> Share {
    let mut secret = Zeroizing::new([0u8; 32]);
    for &(xi, share) in points {
        let (mut numerator, mut denominator) = (1u8, 1u8);
        for &(xj, _) in points {
            if xj != xi {
                numerator = gf_mul(numerator, xj);
                denominator = gf_mul(denominator, xi ^ xj);
            }
        }
        let lagrange = gf_mul(numerator, gf_inv(denominator));
        for (byte, s) in secret.iter_mut().zip(share.iter()) {
            *byte ^= gf_mul(*s, lagrange);
        }
    }
    secret
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_mul(mut a: u16, mut b: u16) -> u8 {
        let mut product = 0u16;
        while b != 0 {
            if b & 1 == 1 {
                product ^= a;
            }
            a <<= 1;
            if a & 0x100 != 0 {
                a ^= 0x11b;
            }
            b >>= 1;
        }
        product as u8
    }

    #[test]
    fn multiplication_matches_the_python_loop_on_all_pairs() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(gf_mul(a, b), reference_mul(a.into(), b.into()), "{a} * {b}");
            }
        }
    }

    #[test]
    fn inverse_is_a_to_the_254_and_inverts_every_nonzero_element() {
        assert_eq!(gf_inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "{a}");
            let slow = (0..254).fold(1u8, |acc, _| reference_mul(acc.into(), a.into()));
            assert_eq!(gf_inv(a), slow, "{a}");
        }
    }

    #[test]
    fn every_k_subset_recovers_the_secret() {
        let secret: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        for n in 1..=7u8 {
            for k in 1..=n {
                let coefficients: Vec<Share> = (0..k - 1)
                    .map(|t| {
                        Zeroizing::new(std::array::from_fn(|i| {
                            t.wrapping_mul(31) ^ (i as u8).wrapping_mul(13) ^ 5
                        }))
                    })
                    .collect();
                let shares = split(&secret, &coefficients, n);
                for mask in 1u32..(1 << n) {
                    if mask.count_ones() != u32::from(k) {
                        continue;
                    }
                    let points: Vec<(u8, &[u8; 32])> = (0..n)
                        .filter(|&j| mask & (1 << j) != 0)
                        .map(|j| (j + 1, &*shares[usize::from(j)]))
                        .collect();
                    assert_eq!(*recover(&points), secret, "n={n} k={k} mask={mask:b}");
                }
            }
        }
    }
}
