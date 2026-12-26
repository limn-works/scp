//! The 3-of-5 Shamir split of a next-set scalar over GF(2^8)
//! (`09-security-model.md` §9.7.4.1 item 4, "The Shamir split").
//!
//! Each share is `SHAMIR_SHARE_BYTES` bytes: version 0x01, x from 1 to 5,
//! and the 32 values at x of the degree-2 polynomials whose constant terms
//! are the scalar's bytes. Field multiplication is constant-time
//! shift-and-add under the reduction polynomial 0x11B, and indexes no table
//! by a secret byte; the only values this module inverts are the public x
//! values, for the Lagrange coefficients at 0.

use rand::RngCore as _;
use zeroize::Zeroizing;

use crate::traits::{ArtifactRefusal, SHAMIR_SHARE_BYTES, SHAMIR_SHARE_COUNT, SHAMIR_THRESHOLD};

/// The share format's version byte.
const VERSION: u8 = 0x01;

/// The width of the scalar a split carries.
const SCALAR_BYTES: usize = 32;

/// The CSPRNG bytes one split draws: the 32 first-degree coefficients, then
/// the 32 second-degree ones.
pub const COEFFICIENT_BYTES: usize = 2 * SCALAR_BYTES;

/// One share, wiped on drop.
pub type Share = Zeroizing<[u8; SHAMIR_SHARE_BYTES]>;

/// Splits `secret` under coefficients drawn from the operating system's
/// CSPRNG (`09-security-model.md` §9.7.4.1 item 4, "Randomness").
///
/// # Errors
///
/// The [`rand::Error`] of a CSPRNG that cannot fill the coefficients.
pub fn split(secret: &[u8; SCALAR_BYTES]) -> Result<[Share; SHAMIR_SHARE_COUNT], rand::Error> {
    let mut coefficients = Zeroizing::new([0u8; COEFFICIENT_BYTES]);
    rand::rngs::OsRng.try_fill_bytes(coefficients.as_mut())?;
    Ok(split_with(secret, &coefficients))
}

/// Splits `secret` under `coefficients`: byte i of the secret is the
/// constant term of `s_i + a1_i·x + a2_i·x^2`, where `a1` is the first 32
/// coefficient bytes and `a2` the last 32 (spec 25 §25.40, Vector 142).
/// [`split`] is the one production caller; it passes CSPRNG bytes.
pub fn split_with(
    secret: &[u8; SCALAR_BYTES],
    coefficients: &[u8; COEFFICIENT_BYTES],
) -> [Share; SHAMIR_SHARE_COUNT] {
    let (first, second) = coefficients.split_at(SCALAR_BYTES);
    let mut shares: [Share; SHAMIR_SHARE_COUNT] =
        std::array::from_fn(|_| Zeroizing::new([0u8; SHAMIR_SHARE_BYTES]));
    for (share, x) in shares.iter_mut().zip(1u8..) {
        let x_squared = gf_mul(x, x);
        let (header, y) = share.split_at_mut(2);
        header.copy_from_slice(&[VERSION, x]);
        for (((value, byte), a1), a2) in y.iter_mut().zip(secret).zip(first).zip(second) {
            *value = byte ^ gf_mul(*a1, x) ^ gf_mul(*a2, x_squared);
        }
    }
    shares
}

/// Reconstructs the secret from three shares by Lagrange interpolation at 0.
/// The array type makes fewer or more than three shares unrepresentable.
///
/// # Errors
///
/// - [`ArtifactRefusal::Version`] for a share whose version byte is not 0x01.
/// - [`ArtifactRefusal::ShareXOutOfRange`] for a share whose x is 0 or above 5.
/// - [`ArtifactRefusal::DuplicateShareX`] when two shares carry one x.
pub fn combine(
    shares: &[Share; SHAMIR_THRESHOLD],
) -> Result<Zeroizing<[u8; SCALAR_BYTES]>, ArtifactRefusal> {
    let mut xs = [0u8; SHAMIR_THRESHOLD];
    for (x, share) in xs.iter_mut().zip(shares) {
        let [version, share_x, ..] = **share;
        if version != VERSION {
            return Err(ArtifactRefusal::Version);
        }
        if !(1..=5).contains(&share_x) {
            return Err(ArtifactRefusal::ShareXOutOfRange);
        }
        *x = share_x;
    }
    let [x0, x1, x2] = xs;
    if x0 == x1 || x0 == x2 || x1 == x2 {
        return Err(ArtifactRefusal::DuplicateShareX);
    }
    let mut secret = Zeroizing::new([0u8; SCALAR_BYTES]);
    for (share, weight) in shares.iter().zip(lagrange_at_zero(xs)) {
        for (byte, y) in secret.iter_mut().zip(&share[2..]) {
            *byte ^= gf_mul(*y, weight);
        }
    }
    Ok(secret)
}

/// The Lagrange coefficient of each share at 0: the product over the other
/// shares of `x_m / (x_m - x_j)`, where subtraction in GF(2^8) is XOR. The
/// x values are public and pairwise distinct, so no denominator is 0.
fn lagrange_at_zero(xs: [u8; SHAMIR_THRESHOLD]) -> [u8; SHAMIR_THRESHOLD] {
    let mut weights = [1u8; SHAMIR_THRESHOLD];
    for (j, (weight, &x_j)) in weights.iter_mut().zip(&xs).enumerate() {
        for (m, &x_m) in xs.iter().enumerate() {
            if m != j {
                *weight = gf_mul(*weight, gf_mul(x_m, gf_inv(x_m ^ x_j)));
            }
        }
    }
    weights
}

/// GF(2^8) multiplication under 0x11B: eight rounds of mask-and-XOR, with no
/// branch and no table lookup on either operand.
const fn gf_mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut product = 0u8;
    let mut round = 0;
    while round < 8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
        round += 1;
    }
    product
}

/// The GF(2^8) inverse as `a^254`, for the public x differences only.
const fn gf_inv(a: u8) -> u8 {
    let mut result = 1u8;
    let mut exponent = 0;
    while exponent < 254 {
        result = gf_mul(result, a);
        exponent += 1;
    }
    result
}

#[cfg(test)]
mod tests {
    //! Known answers from spec 25 §25.40, Vector 142, and FIPS 197 §4.2.

    use proptest::prelude::*;
    use zeroize::Zeroizing;

    use super::{COEFFICIENT_BYTES, Share, combine, gf_inv, gf_mul, split, split_with};
    use crate::traits::ArtifactRefusal;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// §25.2's tertiary scalar, Vector 142's secret.
    const SCALAR: &str = "55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f";
    /// Vector 142's coefficients, `a1` then `a2`.
    const COEFFICIENTS: &str = concat!(
        "9bf0d9839f84abcfa848c478e401f3424742779eb0e0df2e94b892efd9027300",
        "1b7be3f89738e61e1478ed21967790f441929b361734a69003e2b7afc9f170cd",
    );
    /// Vector 142's five shares.
    const SHARES: [&str; 5] = [
        "0101d59ab796ac33f641b2cebfcb9432bfef77f1f0259a28bcb18627a16c70a5bd82",
        "0102141d853deb7c436d15959ce65b815720e0dba8721af7ce252eb35163c0bb8356",
        "01039496bf46e3c00ebca9a5b5bf29f73496e60b44dabd23b79bb9e97423d048809b",
        "0104a40d76ce5d04c37ac304f94ff871fe930ad1a88ea03c1a7447097fa30dd7282b",
        "010524864cb555b88eab7f34d0168a079d250c01442607e863cad0535ae31d242be6",
    ];

    fn array<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
        let bytes = hex::decode(text)?;
        <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| "fixture length".into())
    }

    fn share(text: &str) -> Result<Share, Box<dyn std::error::Error>> {
        Ok(Zeroizing::new(array(text)?))
    }

    fn vector_shares() -> Result<[Share; 5], Box<dyn std::error::Error>> {
        Ok([
            share(SHARES[0])?,
            share(SHARES[1])?,
            share(SHARES[2])?,
            share(SHARES[3])?,
            share(SHARES[4])?,
        ])
    }

    #[test]
    fn shamir_matches_vector_142() -> TestResult {
        let scalar = array::<32>(SCALAR)?;
        let shares = split_with(&scalar, &array::<COEFFICIENT_BYTES>(COEFFICIENTS)?);
        for (made, expected) in shares.iter().zip(SHARES) {
            assert_eq!(hex::encode(made.as_ref()), expected);
        }
        let [_, two, _, four, five] = vector_shares()?;
        assert_eq!(*combine(&[two, four, five])?, scalar);
        Ok(())
    }

    /// FIPS 197 §4.2 prints {57} • {83} = {c1} and {57} • {13} = {fe}.
    #[test]
    fn gf_mul_matches_fips_197() {
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        assert_eq!(gf_mul(0x57, 0x13), 0xFE);
        assert_eq!(gf_mul(0x83, 0x57), 0xC1);
    }

    #[test]
    fn every_nonzero_element_has_its_inverse() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "{a:#04x}");
        }
    }

    #[test]
    fn split_draws_fresh_coefficients() -> TestResult {
        let scalar = array::<32>(SCALAR)?;
        let shares = split(&scalar)?;
        // Zero coefficients would make every share's y equal the scalar.
        assert!(shares.iter().any(|share| share[2..] != scalar[..]));
        let [one, _, three, _, five] = shares;
        assert_eq!(*combine(&[one, three, five])?, scalar);
        Ok(())
    }

    #[test]
    fn combine_refuses_a_version_other_than_1() -> TestResult {
        let [one, two, three, ..] = vector_shares()?;
        let mut bad = three;
        bad[0] = 0x02;
        assert_eq!(combine(&[one, two, bad]), Err(ArtifactRefusal::Version));
        Ok(())
    }

    #[test]
    fn combine_refuses_x_0_and_x_6() -> TestResult {
        for x in [0u8, 6] {
            let [one, two, three, ..] = vector_shares()?;
            let mut bad = three;
            bad[1] = x;
            assert_eq!(
                combine(&[one, two, bad]),
                Err(ArtifactRefusal::ShareXOutOfRange),
                "x {x}"
            );
        }
        Ok(())
    }

    #[test]
    fn combine_refuses_two_shares_with_one_x() -> TestResult {
        let [one, two, _, _, five] = vector_shares()?;
        let copy = Zeroizing::new(*one);
        assert_eq!(
            combine(&[one, copy, two]),
            Err(ArtifactRefusal::DuplicateShareX)
        );
        let mut relabelled = five;
        relabelled[1] = 2;
        let [one, two, ..] = vector_shares()?;
        assert_eq!(
            combine(&[one, two, relabelled]),
            Err(ArtifactRefusal::DuplicateShareX)
        );
        Ok(())
    }

    proptest! {
        /// Every set of three of the five shares, in every order, reconstructs
        /// the scalar (`09-security-model.md` §9.7.4.1 item 4).
        #[test]
        fn any_three_of_five_reconstruct(
            scalar in any::<[u8; 32]>(),
            coefficients in proptest::collection::vec(any::<u8>(), COEFFICIENT_BYTES),
        ) {
            let coefficients = <[u8; COEFFICIENT_BYTES]>::try_from(coefficients.as_slice())
                .map_err(|_| TestCaseError::fail("coefficient length"))?;
            let shares = split_with(&scalar, &coefficients);
            for (a, b, c) in [
                (0, 1, 2), (0, 1, 3), (0, 1, 4), (0, 2, 3), (0, 2, 4),
                (0, 3, 4), (1, 2, 3), (1, 2, 4), (1, 3, 4), (2, 3, 4),
            ] {
                let pick = |i: usize| shares.get(i).map(|s| Zeroizing::new(**s));
                let (Some(x), Some(y), Some(z)) = (pick(a), pick(b), pick(c)) else {
                    return Err(TestCaseError::fail("share index"));
                };
                let forward = combine(&[x.clone(), y.clone(), z.clone()])
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert_eq!(*forward, scalar);
                let backward = combine(&[z, x, y])
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert_eq!(*backward, scalar);
            }
        }
    }
}
