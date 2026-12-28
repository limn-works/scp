use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn unhex(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    (0..hex.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&hex[i..i + 2], 16)?))
        .collect()
}

/// RFC 5869 Appendix A.1 and A.3 (HKDF-SHA-256): the published PRK and OKM,
/// with a salt and info, and with both empty.
#[test]
fn rfc_5869_sha256_cases() -> TestResult {
    let ikm = [0x0b_u8; 22];
    let cases = [
        (
            unhex("000102030405060708090a0b0c")?,
            unhex("f0f1f2f3f4f5f6f7f8f9")?,
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            Vec::new(),
            Vec::new(),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    ];
    for (salt, info, prk, okm) in cases {
        let derived = hkdf_sha256_extract(&salt, &ikm)?;
        assert!(derived.as_slice() == unhex(prk)?.as_slice(), "PRK differs");
        let mut out = vec![0u8; 42];
        hkdf_sha256_expand(derived.as_slice(), &[&info], &mut out)?;
        assert!(out == unhex(okm)?, "OKM differs");
        // Info split into parts is the same info.
        let parts: [&[u8]; 2] = info.split_at(info.len() / 2).into();
        let mut split = vec![0u8; 42];
        hkdf_sha256_expand(derived.as_slice(), &parts, &mut split)?;
        assert!(split == out, "split info differs");
    }
    Ok(())
}

/// HKDF-SHA-384 over RFC 5869 A.1's inputs with L = 100 (three blocks), the
/// values Python's `hmac` module computes; RFC 5869 publishes no SHA-384 case.
#[test]
fn sha384_case_across_blocks() -> TestResult {
    let prk = hkdf_sha384_extract(&unhex("000102030405060708090a0b0c")?, &[0x0b; 22])?;
    assert!(
        prk.as_slice()
            == unhex("704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade")?.as_slice(),
        "PRK differs"
    );
    let mut okm = vec![0u8; 100];
    hkdf_sha384_expand(prk.as_slice(), &[&unhex("f0f1f2f3f4f5f6f7f8f9")?], &mut okm)?;
    assert!(
        okm == unhex(
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a68c6ce5d56116a52005b3f122b88b39b7251fcd6c44d3ef25f20ed96802bf1b2c1d98bf74"
        )?,
        "OKM differs"
    );
    Ok(())
}

/// RFC 4231 test cases 2 and 6 (HMAC, RFC 2104): a short key, and a key
/// longer than the SHA-384 block, which HMAC hashes first.
#[test]
fn rfc_4231_hmac_cases() -> TestResult {
    let tag = hmac_sha256(b"Jefe", &[b"what do ya ", b"want for nothing?"])?;
    assert!(
        tag.as_slice()
            == unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")?
                .as_slice(),
        "tag differs"
    );
    let tag = hmac_sha384(b"Jefe", &[b"what do ya want for nothing?"])?;
    assert!(
        tag.as_slice()
            == unhex("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649")?.as_slice(),
        "tag differs"
    );
    let tag = hmac_sha384(
        &[0xaa; 131],
        &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
    )?;
    assert!(
        tag.as_slice()
            == unhex("4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952")?.as_slice(),
        "tag differs"
    );
    Ok(())
}

/// Expand refuses a PRK under `HashLen` and an output over `255 · HashLen`,
/// and accepts the longest output.
#[test]
fn expand_bounds() -> TestResult {
    let mut out = vec![0u8; 32];
    assert_eq!(
        hkdf_sha256_expand(&[1; 31], &[], &mut out),
        Err(KdfError::PrkTooShort)
    );
    assert_eq!(
        hkdf_sha384_expand(&[1; 47], &[], &mut out),
        Err(KdfError::PrkTooShort)
    );
    let mut long = vec![0u8; 255 * 48 + 1];
    assert_eq!(
        hkdf_sha384_expand(&[1; 48], &[], &mut long),
        Err(KdfError::OutputTooLong)
    );
    long.pop();
    hkdf_sha384_expand(&[1; 48], &[], &mut long)?;
    let mut empty = [0u8; 0];
    hkdf_sha256_expand(&[1; 32], &[], &mut empty)?;
    Ok(())
}
