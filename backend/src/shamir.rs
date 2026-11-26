//! Shamir sharing over GF(2^8) with hash-based share verification.
//!
//! Plain Shamir reconstruction cannot tell a forged share from a valid one:
//! any `threshold` points define a polynomial. The functions in this module
//! therefore come in two layers. [`split_at`] and [`reconstruct`] are the bare
//! arithmetic. [`commit`], [`verify_share`] and [`reconstruct_verified`] bind
//! every share and the secret itself to commitments published by the dealer,
//! so a forged share, an inconsistent dealing, or a wrong subset is rejected
//! instead of producing a silently wrong secret. [`ReconstructionPlan`] is
//! [`reconstruct_verified`] for a party that reconstructs many secrets from
//! the same holders and has already checked each share as it arrived.

use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    Digest, Seed,
    crypto::hash,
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

/// Splits a 32-byte seed into one share per entry of `xs`. Every `x` must be
/// non-zero and unique. `random` must contain `(threshold - 1) * 32` bytes of
/// fresh secret randomness; reusing it across secrets breaks secrecy.
pub fn split_at(secret: &Seed, threshold: u8, xs: &[u8], random: &[u8]) -> Result<Vec<Share>> {
    let unique: BTreeSet<u8> = xs.iter().copied().collect();
    if threshold < 2
        || usize::from(threshold) > xs.len()
        || unique.len() != xs.len()
        || unique.contains(&0)
        || random.len() != usize::from(threshold - 1) * 32
    {
        return Err(Error::InvalidShare);
    }
    let mut shares = Vec::with_capacity(xs.len());
    for &x in xs {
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

/// Splits a 32-byte seed into shares at `x = 1..=count`.
pub fn split(secret: &Seed, threshold: u8, count: u8, random: &[u8]) -> Result<Vec<Share>> {
    if count == 0 {
        return Err(Error::InvalidShare);
    }
    let xs: Vec<u8> = (1..=count).collect();
    split_at(secret, threshold, &xs, random)
}

/// Lagrange interpolation of the polynomial through `points`, evaluated at
/// `at`. The caller guarantees unique non-zero abscissae.
fn interpolate(points: &[Share], at: u8) -> Result<Seed> {
    let mut out = [0u8; 32];
    for (i, share) in points.iter().enumerate() {
        let mut coefficient = 1u8;
        for (j, other) in points.iter().enumerate() {
            if i != j {
                coefficient = gf_mul(
                    coefficient,
                    gf_mul(other.x ^ at, gf_inv(other.x ^ share.x)?),
                );
            }
        }
        for (byte, value) in out.iter_mut().zip(share.value) {
            *byte ^= gf_mul(value, coefficient);
        }
    }
    Ok(out)
}

fn check_abscissae(shares: &[Share]) -> Result<()> {
    let unique: BTreeSet<_> = shares.iter().map(|share| share.x).collect();
    if unique.len() != shares.len() || unique.contains(&0) {
        return Err(Error::DuplicateId);
    }
    Ok(())
}

/// Bare interpolation from the first `threshold` shares. This function does
/// not and cannot authenticate its inputs: a forged share yields a wrong
/// secret without an error. Protocol code must call [`reconstruct_verified`].
pub fn reconstruct(shares: &[Share], threshold: u8) -> Result<Seed> {
    if threshold == 0 || shares.len() < threshold as usize {
        return Err(Error::Threshold {
            got: shares.len(),
            required: threshold as usize,
        });
    }
    let selected = &shares[..threshold as usize];
    check_abscissae(selected)?;
    interpolate(selected, 0)
}

/// Commitments a dealer publishes for one shared secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareCommitments {
    /// Commitment to the secret itself.
    pub secret: Digest,
    /// One commitment per share, keyed by the share abscissa.
    pub shares: BTreeMap<u8, Digest>,
}

fn framed_context(context: &[u8]) -> Result<[u8; 2]> {
    u16::try_from(context.len())
        .map(u16::to_le_bytes)
        .map_err(|_| Error::InvalidShare)
}

/// Commitment to one share under a caller-chosen, domain-separating context.
/// A share of a uniformly random polynomial is itself uniform, so the hash
/// hides it; binding follows from second-preimage resistance.
pub fn share_commitment(context: &[u8], share: &Share) -> Result<Digest> {
    Ok(hash(&[
        b"EPICWSN-v1/share-commit",
        &framed_context(context)?,
        context,
        &[share.x],
        &share.value,
    ]))
}

/// Commitment to the shared secret. Only meaningful for high-entropy secrets.
pub fn secret_commitment(context: &[u8], secret: &Seed) -> Result<Digest> {
    Ok(hash(&[
        b"EPICWSN-v1/secret-commit",
        &framed_context(context)?,
        context,
        secret,
    ]))
}

/// Builds the dealer's commitments for a secret and its shares.
pub fn commit(context: &[u8], secret: &Seed, shares: &[Share]) -> Result<ShareCommitments> {
    check_abscissae(shares)?;
    let mut committed = BTreeMap::new();
    for share in shares {
        committed.insert(share.x, share_commitment(context, share)?);
    }
    Ok(ShareCommitments {
        secret: secret_commitment(context, secret)?,
        shares: committed,
    })
}

/// Checks one share against the dealer's commitment for its abscissa.
pub fn verify_share(context: &[u8], share: &Share, commitments: &ShareCommitments) -> Result<()> {
    match commitments.shares.get(&share.x) {
        Some(expected) if *expected == share_commitment(context, share)? => Ok(()),
        _ => Err(Error::InvalidShare),
    }
}

/// Reconstructs a secret and fails closed unless
///
/// 1. every supplied share matches the dealer's commitment for its abscissa,
/// 2. at least `threshold` distinct shares are supplied,
/// 3. every share beyond the first `threshold` lies on the same polynomial, and
/// 4. the reconstructed secret matches the dealer's secret commitment.
///
/// Check 1 catches a forged or corrupted share. Checks 3 and 4 catch a dealer
/// that distributed shares of more than one polynomial.
pub fn reconstruct_verified(
    context: &[u8],
    shares: &[Share],
    threshold: u8,
    commitments: &ShareCommitments,
) -> Result<Seed> {
    if threshold < 2 || shares.len() < usize::from(threshold) {
        return Err(Error::Threshold {
            got: shares.len(),
            required: usize::from(threshold),
        });
    }
    check_abscissae(shares)?;
    for share in shares {
        verify_share(context, share, commitments)?;
    }
    let (basis, extra) = shares.split_at(usize::from(threshold));
    let mut secret = interpolate(basis, 0)?;
    for share in extra {
        let mut expected = interpolate(basis, share.x)?;
        let consistent = expected == share.value;
        expected.zeroize();
        if !consistent {
            secret.zeroize();
            return Err(Error::InvalidShare);
        }
    }
    if secret_commitment(context, &secret)? != commitments.secret {
        secret.zeroize();
        return Err(Error::InvalidShare);
    }
    Ok(secret)
}

/// Lagrange coefficients for reconstructing secrets that were all shared at
/// one ordered set of abscissae.
///
/// An aggregator reconstructs many secrets in an epoch, and the shares of
/// every one of them come from the same holders. The coefficients of the
/// interpolation depend on the abscissae alone, so computing them once and
/// applying them to each secret gives the same result as interpolating each
/// secret afresh, at a small fraction of the cost.
///
/// The first `threshold` abscissae are the interpolation basis. For every
/// further abscissa the plan holds the coefficients that evaluate the
/// interpolated polynomial there, so that a surplus share can be checked
/// against it.
#[derive(Debug, Clone)]
pub struct ReconstructionPlan {
    threshold: u8,
    xs: Vec<u8>,
    /// Coefficients that evaluate the polynomial at zero: the secret.
    at_zero: Vec<u8>,
    /// For each abscissa beyond the basis, the coefficients that evaluate
    /// the polynomial there.
    at_surplus: Vec<Vec<u8>>,
}

impl ReconstructionPlan {
    /// `xs` are the abscissae of the shares, in the order in which the
    /// shares will be supplied. They must be distinct and non-zero, and
    /// there must be at least `threshold` of them.
    pub fn new(xs: &[u8], threshold: u8) -> Result<Self> {
        if threshold < 2 || xs.len() < usize::from(threshold) {
            return Err(Error::Threshold {
                got: xs.len(),
                required: usize::from(threshold),
            });
        }
        let unique: BTreeSet<u8> = xs.iter().copied().collect();
        if unique.len() != xs.len() || unique.contains(&0) {
            return Err(Error::DuplicateId);
        }
        let (basis, surplus) = xs.split_at(usize::from(threshold));
        // 1 / prod_{j != i} (x_j - x_i), once per basis point.
        let mut inverse_denominators = Vec::with_capacity(basis.len());
        for (i, x) in basis.iter().enumerate() {
            let mut denominator = 1u8;
            for (j, other) in basis.iter().enumerate() {
                if i != j {
                    denominator = gf_mul(denominator, other ^ x);
                }
            }
            inverse_denominators.push(gf_inv(denominator)?);
        }
        let coefficients = |at: u8| -> Vec<u8> {
            basis
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    let mut numerator = 1u8;
                    for (j, other) in basis.iter().enumerate() {
                        if i != j {
                            numerator = gf_mul(numerator, other ^ at);
                        }
                    }
                    gf_mul(numerator, inverse_denominators[i])
                })
                .collect()
        };
        Ok(Self {
            threshold,
            at_zero: coefficients(0),
            at_surplus: surplus.iter().map(|x| coefficients(*x)).collect(),
            xs: xs.to_vec(),
        })
    }

    /// The abscissae this plan was built for, in order.
    pub fn abscissae(&self) -> &[u8] {
        &self.xs
    }

    fn evaluate(coefficients: &[u8], basis: &[Share]) -> Seed {
        let mut out = [0u8; 32];
        for (share, coefficient) in basis.iter().zip(coefficients) {
            for (byte, value) in out.iter_mut().zip(share.value) {
                *byte ^= gf_mul(value, *coefficient);
            }
        }
        out
    }

    /// Reconstructs a secret from shares at exactly the plan's abscissae,
    /// in the plan's order, and fails closed unless every share beyond the
    /// basis lies on the interpolated polynomial and the secret matches the
    /// dealer's commitment to it.
    ///
    /// These are checks 2 to 4 of [`reconstruct_verified`]. Check 1, of each
    /// share against the dealer's commitment for its abscissa, is the
    /// caller's: it names the holder of a forged share, and an aggregator
    /// makes it when a share arrives.
    ///
    /// What `Ok(s)` means, whether or not check 1 was made: `s` is the value
    /// the commitment `secret` binds, and every supplied point lies on one
    /// polynomial of degree below the threshold through `s`. The secret
    /// returned therefore does not depend on check 1. What `Ok` does not
    /// mean is that each share is the one the dealer committed to: shares
    /// altered together so that they still interpolate to the committed
    /// secret pass, and so does a point of the polynomial that the dealer
    /// never dealt. Only check 1 excludes those, and only check 1 can say
    /// which holder supplied a wrong share.
    pub fn reconstruct(&self, context: &[u8], shares: &[Share], secret: &Digest) -> Result<Seed> {
        if shares.len() != self.xs.len()
            || shares.iter().zip(&self.xs).any(|(share, x)| share.x != *x)
        {
            return Err(Error::InvalidShare);
        }
        let (basis, extra) = shares.split_at(usize::from(self.threshold));
        let mut reconstructed = Self::evaluate(&self.at_zero, basis);
        for (share, coefficients) in extra.iter().zip(&self.at_surplus) {
            let mut expected = Self::evaluate(coefficients, basis);
            let consistent = expected == share.value;
            expected.zeroize();
            if !consistent {
                reconstructed.zeroize();
                return Err(Error::InvalidShare);
            }
        }
        if secret_commitment(context, &reconstructed)? != *secret {
            reconstructed.zeroize();
            return Err(Error::InvalidShare);
        }
        Ok(reconstructed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: &[u8] = b"shamir-unit-test";

    fn dealt() -> (Seed, Vec<Share>, ShareCommitments) {
        let secret = [0x42; 32];
        let random: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let shares = split(&secret, 3, 5, &random).unwrap();
        let commitments = commit(CONTEXT, &secret, &shares).unwrap();
        (secret, shares, commitments)
    }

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

    #[test]
    fn explicit_abscissae_match_member_identifiers() {
        let secret = [0x5a; 32];
        let shares = split_at(&secret, 2, &[7, 19, 64], &[0x33; 32]).unwrap();
        assert_eq!(
            shares.iter().map(|share| share.x).collect::<Vec<_>>(),
            [7, 19, 64]
        );
        assert_eq!(reconstruct(&shares[1..], 2).unwrap(), secret);
        assert_eq!(
            split_at(&secret, 2, &[7, 7], &[0x33; 32]),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            split_at(&secret, 2, &[0, 7], &[0x33; 32]),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn verified_reconstruction_accepts_every_honest_subset() {
        let (secret, shares, commitments) = dealt();
        for skip in 0..5 {
            let subset: Vec<Share> = shares
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != skip)
                .map(|(_, share)| share.clone())
                .collect();
            assert_eq!(
                reconstruct_verified(CONTEXT, &subset, 3, &commitments).unwrap(),
                secret
            );
        }
    }

    #[test]
    fn forged_share_is_rejected_by_verified_reconstruction() {
        let (secret, shares, commitments) = dealt();
        let mut forged = shares[2].clone();
        forged.value[0] ^= 0xff;
        let tampered = [shares[0].clone(), forged.clone(), shares[4].clone()];
        // The bare arithmetic cannot detect the forgery and returns a wrong
        // secret. This is the behaviour the commitments exist to prevent.
        assert_ne!(reconstruct(&tampered, 3).unwrap(), secret);
        assert_eq!(
            verify_share(CONTEXT, &forged, &commitments),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            reconstruct_verified(CONTEXT, &tampered, 3, &commitments),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn share_moved_to_another_abscissa_or_context_is_rejected() {
        let (_, shares, commitments) = dealt();
        let mut moved = shares[0].clone();
        moved.x = shares[1].x;
        assert_eq!(
            verify_share(CONTEXT, &moved, &commitments),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            verify_share(b"another-epoch", &shares[0], &commitments),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn inconsistent_dealing_is_rejected() {
        // A dealer that commits to shares of two different polynomials.
        let secret = [0x42; 32];
        let honest = split(&secret, 3, 5, &[0x11; 64]).unwrap();
        let other = split(&[0x99; 32], 3, 5, &[0x77; 64]).unwrap();
        let mixed = vec![
            honest[0].clone(),
            honest[1].clone(),
            honest[2].clone(),
            other[3].clone(),
        ];
        let commitments = commit(CONTEXT, &secret, &mixed).unwrap();
        assert_eq!(
            reconstruct_verified(CONTEXT, &mixed, 3, &commitments),
            Err(Error::InvalidShare)
        );
        // The same dealer is caught by the secret commitment when the
        // inconsistent share falls inside the interpolation basis.
        let basis = vec![other[3].clone(), honest[0].clone(), honest[1].clone()];
        assert_eq!(
            reconstruct_verified(CONTEXT, &basis, 3, &commitments),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn verified_reconstruction_enforces_threshold_and_distinct_shares() {
        let (_, shares, commitments) = dealt();
        assert!(matches!(
            reconstruct_verified(CONTEXT, &shares[..2], 3, &commitments),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));
        let duplicated = [shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert_eq!(
            reconstruct_verified(CONTEXT, &duplicated, 3, &commitments),
            Err(Error::DuplicateId)
        );
    }

    fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        crate::crypto::xof(&[b"shamir-plan-test", &seed.to_le_bytes()], &mut out);
        out
    }

    /// The plan is the same function as [`reconstruct_verified`] on shares
    /// that match their commitments: for every threshold, every count of
    /// shares and abscissae in any order, both return the secret.
    #[test]
    fn a_plan_reconstructs_what_verified_reconstruction_does() {
        for case in 0..200u64 {
            let bytes = pseudo_random(case, 8);
            let members = 2 + usize::from(bytes[0] % 31);
            let threshold = 2 + bytes[1] % (members as u8 - 1);
            // Distinct non-zero abscissae in a scrambled order.
            let mut xs: Vec<u8> = (1..=64u8).collect();
            let order = pseudo_random(case ^ 0xa5a5, 64);
            xs.sort_by_key(|x| order[usize::from(*x) - 1]);
            xs.truncate(members);
            let secret: Seed = pseudo_random(case ^ 0x1111, 32).try_into().unwrap();
            let random = pseudo_random(case ^ 0x2222, usize::from(threshold - 1) * 32);
            let shares = split_at(&secret, threshold, &xs, &random).unwrap();
            let commitments = commit(CONTEXT, &secret, &shares).unwrap();
            let supplied = usize::from(threshold)
                + usize::from(bytes[2]) % (members - usize::from(threshold) + 1);
            let shares = &shares[..supplied];
            let plan = ReconstructionPlan::new(&xs[..supplied], threshold).unwrap();
            assert_eq!(plan.abscissae(), &xs[..supplied]);
            assert_eq!(
                plan.reconstruct(CONTEXT, shares, &commitments.secret)
                    .unwrap(),
                secret,
                "case {case}"
            );
            assert_eq!(
                reconstruct_verified(CONTEXT, shares, threshold, &commitments).unwrap(),
                secret
            );
        }
    }

    /// One plan serves every secret shared at the same abscissae.
    #[test]
    fn one_plan_serves_many_secrets() {
        let xs = [3u8, 9, 17, 40, 64, 1, 22];
        let plan = ReconstructionPlan::new(&xs, 4).unwrap();
        for case in 0..32u64 {
            let secret: Seed = pseudo_random(case, 32).try_into().unwrap();
            let shares = split_at(&secret, 4, &xs, &pseudo_random(case ^ 0x77, 96)).unwrap();
            let commitment = secret_commitment(CONTEXT, &secret).unwrap();
            assert_eq!(
                plan.reconstruct(CONTEXT, &shares, &commitment).unwrap(),
                secret
            );
        }
    }

    /// The plan does not check shares against their commitments. A single
    /// wrong share in any position is refused all the same, whether it
    /// falls in the basis (the secret commitment fails) or beyond it (the
    /// polynomial check fails).
    #[test]
    fn a_plan_refuses_a_wrong_share_in_any_position() {
        let (secret, shares, commitments) = dealt();
        let xs: Vec<u8> = shares.iter().map(|share| share.x).collect();
        let plan = ReconstructionPlan::new(&xs, 3).unwrap();
        assert_eq!(
            plan.reconstruct(CONTEXT, &shares, &commitments.secret)
                .unwrap(),
            secret
        );
        for position in 0..shares.len() {
            for bit in [0usize, 100, 255] {
                let mut forged = shares.clone();
                forged[position].value[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(
                    plan.reconstruct(CONTEXT, &forged, &commitments.secret),
                    Err(Error::InvalidShare),
                    "position {position}, bit {bit}"
                );
            }
        }
        // With exactly a threshold of shares there is no polynomial check,
        // and the secret commitment alone refuses the forgery.
        let exact = ReconstructionPlan::new(&xs[..3], 3).unwrap();
        let mut forged = shares[..3].to_vec();
        forged[1].value[7] ^= 0x80;
        assert_eq!(
            exact.reconstruct(CONTEXT, &forged, &commitments.secret),
            Err(Error::InvalidShare)
        );
        // A secret commitment of another dealing, or another context.
        let other = secret_commitment(CONTEXT, &[0x43; 32]).unwrap();
        assert_eq!(
            plan.reconstruct(CONTEXT, &shares, &other),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            plan.reconstruct(b"another-context", &shares, &commitments.secret),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn a_plan_refuses_an_inconsistent_dealing() {
        // The dealer of `inconsistent_dealing_is_rejected`: three shares of
        // one polynomial and a fourth of another, all committed.
        let secret = [0x42; 32];
        let honest = split(&secret, 3, 5, &[0x11; 64]).unwrap();
        let other = split(&[0x99; 32], 3, 5, &[0x77; 64]).unwrap();
        let commitment = secret_commitment(CONTEXT, &secret).unwrap();
        let beyond = vec![
            honest[0].clone(),
            honest[1].clone(),
            honest[2].clone(),
            other[3].clone(),
        ];
        let plan = ReconstructionPlan::new(&[1, 2, 3, 4], 3).unwrap();
        assert_eq!(
            plan.reconstruct(CONTEXT, &beyond, &commitment),
            Err(Error::InvalidShare)
        );
        let inside = vec![
            other[3].clone(),
            honest[0].clone(),
            honest[1].clone(),
            honest[2].clone(),
        ];
        let plan = ReconstructionPlan::new(&[4, 1, 2, 3], 3).unwrap();
        assert_eq!(
            plan.reconstruct(CONTEXT, &inside, &commitment),
            Err(Error::InvalidShare)
        );
    }

    /// What the plan does not promise. With abscissae 1, 2 and 3 and a
    /// threshold of three, every coefficient at zero is one, so exchanging
    /// two share values still interpolates to the secret. The plan returns
    /// the committed secret; only the check of each share against its own
    /// commitment, which the caller makes, sees the exchange.
    #[test]
    fn a_plan_returns_the_committed_secret_and_does_not_vouch_for_each_share() {
        let secret = [0x42; 32];
        let shares = split(&secret, 3, 3, &[0x11; 64]).unwrap();
        let commitments = commit(CONTEXT, &secret, &shares).unwrap();
        let mut exchanged = shares.clone();
        let first = exchanged[0].value;
        exchanged[0].value = exchanged[1].value;
        exchanged[1].value = first;
        let plan = ReconstructionPlan::new(&[1, 2, 3], 3).unwrap();
        assert_eq!(
            plan.reconstruct(CONTEXT, &exchanged, &commitments.secret)
                .unwrap(),
            secret
        );
        assert_eq!(
            reconstruct_verified(CONTEXT, &exchanged, 3, &commitments),
            Err(Error::InvalidShare)
        );
    }

    /// Shares must come in the plan's order even where another order would
    /// interpolate to the same secret.
    #[test]
    fn a_plan_refuses_its_own_abscissae_in_another_order() {
        let secret = [0x42; 32];
        let shares = split(&secret, 3, 3, &[0x11; 64]).unwrap();
        let commitment = secret_commitment(CONTEXT, &secret).unwrap();
        let plan = ReconstructionPlan::new(&[1, 2, 3], 3).unwrap();
        let reordered = vec![shares[1].clone(), shares[0].clone(), shares[2].clone()];
        assert_eq!(
            plan.reconstruct(CONTEXT, &reordered, &commitment),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            plan.reconstruct(CONTEXT, &shares, &commitment).unwrap(),
            secret
        );
    }

    #[test]
    fn a_plan_accepts_only_its_own_abscissae_in_its_own_order() {
        let (_, shares, commitments) = dealt();
        let xs: Vec<u8> = shares.iter().map(|share| share.x).collect();
        let plan = ReconstructionPlan::new(&xs[..4], 3).unwrap();
        // Too few, too many, reordered, or another holder's share.
        for supplied in [
            shares[..3].to_vec(),
            shares.clone(),
            vec![
                shares[1].clone(),
                shares[0].clone(),
                shares[2].clone(),
                shares[3].clone(),
            ],
            vec![
                shares[0].clone(),
                shares[1].clone(),
                shares[2].clone(),
                shares[4].clone(),
            ],
        ] {
            assert_eq!(
                plan.reconstruct(CONTEXT, &supplied, &commitments.secret),
                Err(Error::InvalidShare)
            );
        }
    }

    #[test]
    fn a_plan_enforces_threshold_and_distinct_abscissae() {
        assert!(matches!(
            ReconstructionPlan::new(&[1, 2], 3),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));
        assert!(matches!(
            ReconstructionPlan::new(&[1, 2, 3], 1),
            Err(Error::Threshold { .. })
        ));
        assert!(matches!(
            ReconstructionPlan::new(&[1, 2, 2], 3),
            Err(Error::DuplicateId)
        ));
        assert!(matches!(
            ReconstructionPlan::new(&[1, 0, 2], 3),
            Err(Error::DuplicateId)
        ));
    }
}
