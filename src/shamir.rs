use std::collections::BTreeSet;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    Seed,
    error::{Error, Result},
};

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Share {
    pub x: u8,
    pub value: Seed,
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        let high = a >> 7;
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(high));
        b >>= 1;
    }
    product
}

fn gf_pow(mut a: u8, mut exponent: u8) -> u8 {
    let mut result = 1u8;
    for _ in 0..8 {
        let candidate = gf_mul(result, a);
        let mask = 0u8.wrapping_sub(exponent & 1);
        result = (result & !mask) | (candidate & mask);
        a = gf_mul(a, a);
        exponent >>= 1;
    }
    result
}

fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        Err(Error::InvalidShare)
    } else {
        Ok(gf_pow(a, 254))
    }
}

/// Splits a 32-byte seed. `random` must contain `(threshold - 1) * 32` bytes.
pub fn split(secret: &Seed, threshold: u8, count: u8, random: &[u8]) -> Result<Vec<Share>> {
    if threshold < 2
        || threshold > count
        || count == 0
        || random.len() != usize::from(threshold - 1) * 32
    {
        return Err(Error::InvalidShare);
    }
    let mut shares = Vec::with_capacity(count as usize);
    for x in 1..=count {
        let mut value = [0u8; 32];
        for byte in 0..32 {
            let mut y = secret[byte];
            let mut power = x;
            for degree in 0..usize::from(threshold - 1) {
                y ^= gf_mul(random[degree * 32 + byte], power);
                power = gf_mul(power, x);
            }
            value[byte] = y;
        }
        shares.push(Share { x, value });
    }
    Ok(shares)
}

pub fn reconstruct(shares: &[Share], threshold: u8) -> Result<Seed> {
    if shares.len() < threshold as usize {
        return Err(Error::Threshold {
            got: shares.len(),
            required: threshold as usize,
        });
    }
    let selected = &shares[..threshold as usize];
    let unique: BTreeSet<_> = selected.iter().map(|s| s.x).collect();
    if unique.len() != selected.len() || unique.contains(&0) {
        return Err(Error::DuplicateId);
    }
    let mut secret = [0u8; 32];
    for (i, share) in selected.iter().enumerate() {
        let mut coefficient = 1u8;
        for (j, other) in selected.iter().enumerate() {
            if i != j {
                coefficient = gf_mul(coefficient, gf_mul(other.x, gf_inv(other.x ^ share.x)?));
            }
        }
        for (out, value) in secret.iter_mut().zip(share.value) {
            *out ^= gf_mul(value, coefficient);
        }
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn any_threshold_subset_recovers_seed() {
        let secret = [0x42; 32];
        let shares = split(&secret, 3, 5, &[0x11; 64]).unwrap();
        assert_eq!(
            reconstruct(
                &[shares[0].clone(), shares[2].clone(), shares[4].clone()],
                3
            )
            .unwrap(),
            secret
        );
        assert!(reconstruct(&shares[..2], 3).is_err());
    }
}
