//! RFC 8785 JSON Canonicalization Scheme (JCS).
//!
//! JCS is the canonicalization scheme for challenge preimages
//! (`trust::challenge`), outlet-registration and outlet-invocation hashing
//! (`context::outlets`), and the other structured-hash paths that call
//! [`to_vec`] / [`to_string`] here.
//!
//! # Scope
//!
//! JCS is **not** universal — each signed structure's spec row assigns a
//! serialization per field. `trust::attestation::canonical_attestation_bytes`
//! uses JCS for the `claim` field (§9.5.2 Attestation row 5: compact JSON)
//! and `rmp_serde::to_vec_named` (`MessagePack`, named keys) for `evidence`
//! and `revocation_status`, which the §9.5.2 note explicitly sanctions for
//! those two fields. `IdentityLinkAttestation::canonical_signing_bytes` is
//! governed by a separate spec row (§3 identity, domain
//! `SCP-IDENTITY-LINK-ATTESTATION-V1:`) that mandates `MessagePack` for its
//! `claim`, `evidence`, and `revocation_status` sub-structures. The
//! scheme-per-field decisions are documented on those functions; this module
//! governs the JCS paths.
//!
//! # I-JSON
//!
//! [`to_vec`] and [`to_string`] are the only general canonicalization paths
//! in the workspace, and both run `require_i_json` first, so no JCS preimage
//! or hash can carry a number whose canonical bytes also stand for another
//! number. One path writes RFC 8785 bytes without them:
//! `context::key_positions` writes each key position's element directly, so
//! that `key_positions_hash` has no error path. Its types refuse every
//! integer above 2^53 − 1 when the position is written ([`SafeInteger`]), and
//! every string it writes is an identifier or lowercase hex, which RFC 8785
//! writes unescaped; a test asserts its bytes equal [`to_vec`]'s under
//! [`IntegerBound::Safe`]. Every one of the three takes the [`IntegerBound`] its caller's
//! spec row names, and none applies a bound its caller did not name. A typed
//! `u64` field whose values can exceed 2^53 must be string-encoded, as
//! `economy::types::Amount` is.

/// Serializes a value to canonical JSON bytes per RFC 8785, after
/// `require_i_json` accepts it under `bound`.
///
/// # Errors
///
/// Returns an error string if serialization fails, or if the value carries a
/// number that `require_i_json` rejects under `bound`.
pub fn to_vec(value: &impl serde::Serialize, bound: IntegerBound) -> Result<Vec<u8>, String> {
    serde_json_canonicalizer::to_vec(&i_json_value(value, bound)?).map_err(|e| e.to_string())
}

/// Serializes a value to a canonical JSON string per RFC 8785, after
/// `require_i_json` accepts it under `bound`.
///
/// # Errors
///
/// Returns an error string if serialization fails, or if the value carries a
/// number that `require_i_json` rejects under `bound`.
pub fn to_string(value: &impl serde::Serialize, bound: IntegerBound) -> Result<String, String> {
    serde_json_canonicalizer::to_string(&i_json_value(value, bound)?).map_err(|e| e.to_string())
}

/// The JSON value of `value`, after `require_i_json` accepts it under
/// `bound`.
fn i_json_value(
    value: &impl serde::Serialize,
    bound: IntegerBound,
) -> Result<serde_json::Value, String> {
    let json = serde_json::to_value(value).map_err(|e| e.to_string())?;
    require_i_json(&json, bound).map_err(|v| v.to_string())?;
    Ok(json)
}

/// The largest integer magnitude an I-JSON number may carry: 2^53.
///
/// RFC 8785 writes every number as an IEEE-754 double. Integers up to 2^53 are
/// exact doubles; above it two distinct integers can share one double, so they
/// canonicalize to the same bytes.
pub const I_JSON_MAX_INTEGER: u64 = 1 << 53;

/// The largest integer magnitude RFC 7493 §2.2 admits: 2^53 − 1.
///
/// `05-contexts.md` §5.9.1, "The I-JSON bound on `action_bytes`", holds every
/// integer of a `GovernanceAction` to the range −(2^53 − 1) to 2^53 − 1, and
/// §5.12.3.5 holds every integer of a context's genesis parameters to the same
/// range.
pub const I_JSON_SAFE_MAX_INTEGER: u64 = (1 << 53) - 1;

/// A `u64` of at most [`I_JSON_SAFE_MAX_INTEGER`], the [`IntegerBound::Safe`]
/// range: a value RFC 8785 writes exactly and no other value shares.
///
/// [`Self::new`] is its only constructor, so a field of this type holds a
/// value every canonical form admits, checked when the value is written and
/// not when it is hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeInteger(u64);

impl SafeInteger {
    /// `value`, when it is at most [`I_JSON_SAFE_MAX_INTEGER`].
    ///
    /// # Errors
    ///
    /// [`UnsafeInteger`] for a value above [`I_JSON_SAFE_MAX_INTEGER`].
    pub const fn new(value: u64) -> Result<Self, UnsafeInteger> {
        if value > I_JSON_SAFE_MAX_INTEGER {
            Err(UnsafeInteger { value })
        } else {
            Ok(Self(value))
        }
    }

    /// The value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A value above [`I_JSON_SAFE_MAX_INTEGER`], which [`SafeInteger::new`]
/// refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{value} is above 2^53 - 1")]
pub struct UnsafeInteger {
    /// The refused value.
    pub value: u64,
}

/// The integer range a JCS value is checked against, which every caller of
/// [`to_vec`], [`to_string`] and `require_i_json` names.
///
/// `09-security-model.md` §9.5.2 bounds an attestation `claim` at
/// [`Exact`](Self::Exact), and `27-attestations.md` §27.3.2 quotes it;
/// `05-contexts.md` §5.9.1 bounds a `GovernanceAction` and §5.12.3.5 general
/// rule 3 bounds a context's genesis parameters, and every value of their
/// kinds that §5.13.3 hashes, at [`Safe`](Self::Safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegerBound {
    /// Magnitude at most 2^53 ([`I_JSON_MAX_INTEGER`]).
    Exact,
    /// Magnitude at most 2^53 − 1 ([`I_JSON_SAFE_MAX_INTEGER`]).
    Safe,
}

impl IntegerBound {
    /// The largest integer magnitude the bound admits.
    #[must_use]
    pub const fn max(self) -> u64 {
        match self {
            Self::Exact => I_JSON_MAX_INTEGER,
            Self::Safe => I_JSON_SAFE_MAX_INTEGER,
        }
    }

    /// [`max`](Self::max) as a double. Both values are exact doubles.
    const fn max_f64(self) -> f64 {
        match self {
            Self::Exact => 9_007_199_254_740_992.0,
            Self::Safe => 9_007_199_254_740_991.0,
        }
    }

    /// The bound as the error text writes it.
    const fn name(self) -> &'static str {
        match self {
            Self::Exact => "2^53",
            Self::Safe => "2^53 - 1",
        }
    }
}

/// A JSON value that breaks the I-JSON numeric constraint (RFC 7493 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("I-JSON violation at {path}: {reason}")]
pub struct IJsonViolation {
    /// RFC 6901 JSON Pointer to the offending number (`""` is the root), with
    /// every character of an object key that is not printable ASCII written
    /// as its Rust escape (`\n`, `\u{1b}`), so a key the value's author
    /// chose cannot place control characters in a log line.
    pub path: String,
    /// What the number breaks.
    pub reason: String,
}

/// Rejects a value whose RFC 8785 canonical bytes could stand for another value.
///
/// Walks `value` at every depth and fails on the first number that is:
/// - an integer of magnitude above `bound` ([`I_JSON_MAX_INTEGER`] for
///   [`IntegerBound::Exact`], [`I_JSON_SAFE_MAX_INTEGER`] for
///   [`IntegerBound::Safe`]), whether held as an integer or as an integral
///   double;
/// - a double that is not finite.
///
/// RFC 8785 serializes numbers as ES6 doubles, so integers above 2^53 are not
/// injective: `9007199254740993` and `9007199254740992` canonicalize to the
/// same bytes, and a signature over one covers the other. [`to_vec`] and
/// [`to_string`] call this on every value they canonicalize. The
/// `Attestation.claim` field (`09-security-model.md` §9.5.2), a challenge
/// case's `input` and `expected`, a challenge response's `result` (spec 07
/// §7.3.4), and a `GovernanceAction` (`05-contexts.md` §5.9.1) also call it
/// directly, to report the violation as their own typed error.
///
/// # Errors
///
/// Returns [`IJsonViolation`] naming the JSON Pointer of the first number that
/// is not finite or whose integer magnitude exceeds `bound`.
pub(crate) fn require_i_json(
    value: &serde_json::Value,
    bound: IntegerBound,
) -> Result<(), IJsonViolation> {
    let mut path = String::new();
    walk_i_json(value, &mut path, bound)
}

fn walk_i_json(
    value: &serde_json::Value,
    path: &mut String,
    bound: IntegerBound,
) -> Result<(), IJsonViolation> {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::String(_) => {
            Ok(())
        }
        serde_json::Value::Number(n) => check_number(n, path, bound),
        serde_json::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let len = path.len();
                path.push('/');
                path.push_str(&i.to_string());
                walk_i_json(item, path, bound)?;
                path.truncate(len);
            }
            Ok(())
        }
        serde_json::Value::Object(members) => {
            for (key, item) in members {
                let len = path.len();
                path.push('/');
                push_pointer_key(path, key);
                walk_i_json(item, path, bound)?;
                path.truncate(len);
            }
            Ok(())
        }
    }
}

/// Appends `key` as one RFC 6901 reference token: `~` becomes `~0` and `/`
/// becomes `~1` (RFC 6901 §3), and every other character that is not
/// printable ASCII becomes its Rust escape, because the key comes from the
/// value's author and the path reaches error text.
fn push_pointer_key(path: &mut String, key: &str) {
    for c in key.chars() {
        match c {
            '~' => path.push_str("~0"),
            '/' => path.push_str("~1"),
            ' '..='~' => path.push(c),
            _ => path.extend(c.escape_default()),
        }
    }
}

fn check_number(
    n: &serde_json::Number,
    path: &str,
    bound: IntegerBound,
) -> Result<(), IJsonViolation> {
    let violation = |reason: String| IJsonViolation {
        path: path.to_owned(),
        reason,
    };
    let name = bound.name();
    if let Some(u) = n.as_u64() {
        if u > bound.max() {
            return Err(violation(format!("integer {u} has magnitude above {name}")));
        }
        return Ok(());
    }
    if let Some(i) = n.as_i64() {
        if i.unsigned_abs() > bound.max() {
            return Err(violation(format!("integer {i} has magnitude above {name}")));
        }
        return Ok(());
    }
    let Some(f) = n.as_f64() else {
        return Err(violation(format!("number {n} is not an IEEE-754 double")));
    };
    if !f.is_finite() {
        return Err(violation(format!("number {n} is not finite")));
    }
    // Both bounds are exact doubles, so the comparison is exact.
    if f.fract() == 0.0 && f.abs() > bound.max_f64() {
        return Err(violation(format!(
            "integral number {n} has magnitude above {name}"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod i_json_tests {
    use super::*;

    #[test]
    fn accepts_integers_at_2_53_in_both_signs() {
        require_i_json(
            &serde_json::json!(9_007_199_254_740_992_u64),
            IntegerBound::Exact,
        )
        .unwrap();
        require_i_json(
            &serde_json::json!(-9_007_199_254_740_992_i64),
            IntegerBound::Exact,
        )
        .unwrap();
        require_i_json(
            &serde_json::json!({"a": [1, 2.5, null, "x", true]}),
            IntegerBound::Exact,
        )
        .unwrap();
    }

    #[test]
    fn rejects_integer_beyond_2_53_at_depth_with_pointer() {
        let err = require_i_json(
            &serde_json::json!({"a/b": [0, {"n": 9_007_199_254_740_993_u64}]}),
            IntegerBound::Exact,
        )
        .unwrap_err();
        assert_eq!(err.path, "/a~1b/1/n");
    }

    #[test]
    fn rejects_negative_integer_beyond_2_53() {
        let err = require_i_json(
            &serde_json::json!([-9_007_199_254_740_993_i64]),
            IntegerBound::Exact,
        )
        .unwrap_err();
        assert_eq!(err.path, "/0");
    }

    #[test]
    fn rejects_integral_double_beyond_2_53() {
        let err = require_i_json(&serde_json::json!({"x": 1e20}), IntegerBound::Exact).unwrap_err();
        assert_eq!(err.path, "/x");
        // A fractional double is the double it parsed to: accepted.
        require_i_json(&serde_json::json!(0.1), IntegerBound::Exact).unwrap();
        // 2^53 held as a double is still exact.
        require_i_json(
            &serde_json::json!(9_007_199_254_740_992.0_f64),
            IntegerBound::Exact,
        )
        .unwrap();
    }

    /// RFC 7493 §2.2: under [`IntegerBound::Safe`], 2^53 − 1 passes in both
    /// signs and 2^53 fails in both signs, as an integer and as a double.
    #[test]
    fn safe_bound_rejects_2_53_and_accepts_2_53_minus_1() {
        let safe = IntegerBound::Safe;
        require_i_json(&serde_json::json!(9_007_199_254_740_991_u64), safe).unwrap();
        require_i_json(&serde_json::json!(-9_007_199_254_740_991_i64), safe).unwrap();
        require_i_json(&serde_json::json!(9_007_199_254_740_991.0_f64), safe).unwrap();
        for (value, path) in [
            (serde_json::json!({"p": 9_007_199_254_740_992_u64}), "/p"),
            (serde_json::json!({"n": -9_007_199_254_740_992_i64}), "/n"),
            (serde_json::json!({"d": 9_007_199_254_740_992.0_f64}), "/d"),
        ] {
            let err = require_i_json(&value, safe).unwrap_err();
            assert_eq!(err.path, path);
            // The exact bound admits the same value.
            require_i_json(&value, IntegerBound::Exact).unwrap();
        }
    }

    /// The bound a caller names reaches an integer inside an array: 2^53 at
    /// `/a/0` passes the exact bound and fails the safe one there.
    #[test]
    fn safe_bound_reaches_integers_inside_arrays() {
        let value = serde_json::json!({"a": [9_007_199_254_740_992_u64]});
        require_i_json(&value, IntegerBound::Exact).unwrap();
        let err = require_i_json(&value, IntegerBound::Safe).unwrap_err();
        assert_eq!(err.path, "/a/0");
        assert!(to_vec(&value, IntegerBound::Safe).is_err());
        assert!(to_string(&value, IntegerBound::Safe).is_err());
    }

    /// An object key's control characters reach the pointer only escaped, and
    /// `~` and `/` keep their RFC 6901 escapes.
    #[test]
    fn pointer_escapes_keys_the_value_author_chose() {
        let value = serde_json::json!({"x\n\u{1b}/~é": 1e300});
        let err = require_i_json(&value, IntegerBound::Exact).unwrap_err();
        assert_eq!(err.path, "/x\\n\\u{1b}~1~0\\u{e9}");
        assert!(!err.to_string().contains(['\n', '\u{1b}']), "{err}");
    }

    /// The hazard the check exists for: both values canonicalize identically
    /// under the raw canonicalizer.
    #[test]
    fn values_the_check_rejects_collide_under_jcs() {
        let a = serde_json::json!(9_007_199_254_740_992_u64);
        let b = serde_json::json!(9_007_199_254_740_993_u64);
        assert_eq!(
            serde_json_canonicalizer::to_vec(&a).unwrap(),
            serde_json_canonicalizer::to_vec(&b).unwrap()
        );
        assert!(require_i_json(&a, IntegerBound::Exact).is_ok());
        assert!(require_i_json(&b, IntegerBound::Exact).is_err());
    }

    /// Both canonicalization entry points refuse a number beyond 2^53, at any
    /// depth and from a typed value, and still accept 2^53 itself.
    #[test]
    fn canonicalization_refuses_numbers_beyond_2_53() {
        #[derive(serde::Serialize)]
        struct Typed {
            count: u64,
        }

        let err = to_vec(
            &serde_json::json!({"n": 9_007_199_254_740_993_u64}),
            IntegerBound::Exact,
        )
        .unwrap_err();
        assert!(err.contains("/n") && err.contains("2^53"), "{err}");
        assert!(
            to_string(
                &serde_json::json!([[-9_007_199_254_740_993_i64]]),
                IntegerBound::Exact
            )
            .is_err()
        );
        assert!(
            to_vec(
                &Typed {
                    count: (1 << 53) + 1
                },
                IntegerBound::Exact
            )
            .is_err()
        );
        assert_eq!(
            to_vec(&Typed { count: 1 << 53 }, IntegerBound::Exact).unwrap(),
            b"{\"count\":9007199254740992}".to_vec()
        );
    }

    /// No module of this crate calls the canonicalizer except through
    /// [`to_vec`] and [`to_string`], so no canonicalization skips the I-JSON
    /// check. `scp-protocol` is the only workspace crate that declares the
    /// canonicalizer as a dependency.
    #[test]
    fn only_this_module_calls_the_canonicalizer() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        let mut stack = vec![src];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && !path.ends_with("src/jcs.rs")
                    && std::fs::read_to_string(&path).unwrap().lines().any(|l| {
                        !l.trim_start().starts_with("//")
                            && l.contains("serde_json_canonicalizer::")
                    })
                {
                    offenders.push(path);
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "canonicalize through crate::jcs: {offenders:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests — RFC 8785 conformance
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// `SafeInteger::new` admits 2^53 − 1 and refuses 2^53, the bound
    /// `IntegerBound::Safe` names, not `IntegerBound::Exact`'s.
    #[test]
    fn safe_integer_admits_two_to_the_fifty_third_minus_one_only() {
        assert_eq!(
            SafeInteger::new(I_JSON_SAFE_MAX_INTEGER).map(SafeInteger::get),
            Ok(I_JSON_SAFE_MAX_INTEGER)
        );
        assert_eq!(
            SafeInteger::new(I_JSON_MAX_INTEGER),
            Err(UnsafeInteger {
                value: I_JSON_MAX_INTEGER
            })
        );
        assert_eq!(SafeInteger::new(0).map(SafeInteger::get), Ok(0));
    }

    /// RFC 8785 §3.2.3 — object keys sorted by Unicode code point order.
    #[test]
    fn key_sorting() {
        let value = serde_json::json!({
            "z": 1,
            "a": 2,
            "m": 3
        });
        let canonical = to_string(&value, IntegerBound::Exact).unwrap();
        assert_eq!(canonical, r#"{"a":2,"m":3,"z":1}"#);
    }

    /// RFC 8785 §3.2.3 — nested objects are also key-sorted.
    #[test]
    fn nested_key_sorting() {
        let value = serde_json::json!({
            "b": {"z": 1, "a": 2},
            "a": 1
        });
        let canonical = to_string(&value, IntegerBound::Exact).unwrap();
        assert_eq!(canonical, r#"{"a":1,"b":{"a":2,"z":1}}"#);
    }

    /// RFC 8785 §3.2.2.3 — integers serialize without trailing zeros or
    /// decimal points.
    #[test]
    fn integer_serialization() {
        let value = serde_json::json!(42);
        let canonical = to_string(&value, IntegerBound::Exact).unwrap();
        assert_eq!(canonical, "42");
    }

    /// RFC 8785 §3.2.2.3 — floating point numbers use the shortest ES6
    /// representation. An integral double above 2^53 such as `1e20` is
    /// outside I-JSON, so it has no canonical form here.
    #[test]
    fn float_serialization() {
        assert_eq!(
            to_string(&serde_json::json!(1.0e-7), IntegerBound::Exact).unwrap(),
            "1e-7"
        );
        assert_eq!(
            to_string(&serde_json::json!(0.000_001), IntegerBound::Exact).unwrap(),
            "0.000001"
        );
        assert_eq!(
            to_string(&serde_json::json!(1.5e-300), IntegerBound::Exact).unwrap(),
            "1.5e-300"
        );
        let err = to_string(&serde_json::json!(1.0e20), IntegerBound::Exact).unwrap_err();
        assert!(err.contains("2^53"), "{err}");
    }

    /// RFC 8785 §3.2.2.3 — negative zero becomes positive zero.
    #[test]
    fn negative_zero_becomes_zero() {
        // serde_json parses -0.0 as -0.0 but JCS requires "0".
        let value: serde_json::Value = serde_json::from_str("-0.0").unwrap();
        let canonical = to_string(&value, IntegerBound::Exact).unwrap();
        assert_eq!(canonical, "0");
    }

    /// RFC 8785 §3.2.2.1 — strings use minimal escaping.
    #[test]
    fn string_escaping() {
        let value = serde_json::json!("hello\nworld");
        let canonical = to_string(&value, IntegerBound::Exact).unwrap();
        assert_eq!(canonical, r#""hello\nworld""#);
    }

    /// RFC 8785 §3.2.4 — arrays preserve element order.
    #[test]
    fn array_order_preserved() {
        let value = serde_json::json!([3, 1, 2]);
        let canonical = to_string(&value, IntegerBound::Exact).unwrap();
        assert_eq!(canonical, "[3,1,2]");
    }

    /// `to_vec` produces the same bytes as `to_string` encoded as UTF-8.
    #[test]
    fn to_vec_matches_to_string() {
        let value = serde_json::json!({"key": "value", "num": 123});
        let vec_result = to_vec(&value, IntegerBound::Exact).unwrap();
        let str_result = to_string(&value, IntegerBound::Exact).unwrap();
        assert_eq!(vec_result, str_result.as_bytes());
    }

    /// Struct with derived Serialize uses JCS-compliant output.
    #[test]
    fn struct_serialization() {
        #[derive(serde::Serialize)]
        struct Example {
            z_field: u32,
            a_field: String,
        }
        let value = Example {
            z_field: 1,
            a_field: "hello".to_owned(),
        };
        let canonical = to_string(&value, IntegerBound::Exact).unwrap();
        // serde serializes struct fields in declaration order, but JCS
        // re-sorts by key name.
        assert_eq!(canonical, r#"{"a_field":"hello","z_field":1}"#);
    }

    /// Every finite double parses back to the same bits and survives a JCS
    /// round trip. `serde_json`'s default parser is off by an ULP on some
    /// 17-digit inputs; the workspace pins `float_roundtrip`, and a grader
    /// comparing outputs by JCS equality depends on it.
    #[test]
    fn float_round_trip_is_exact() {
        // A fixed xorshift sequence of bit patterns, so a failure reproduces.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut checked = 0;
        while checked < 20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let x = f64::from_bits(state);
            // JCS writes -0 as 0, and I-JSON refuses integral values above
            // 2^53, so neither is a round-trip case.
            if !x.is_finite()
                || x == 0.0
                || (x.fract() == 0.0 && x.abs() >= 9_007_199_254_740_992.0)
            {
                continue;
            }
            checked += 1;
            let text = format!("{x:e}");
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed.as_f64().unwrap().to_bits(), x.to_bits(), "{text}");
            let canonical = to_string(&parsed, IntegerBound::Exact).unwrap();
            let back: serde_json::Value = serde_json::from_str(&canonical).unwrap();
            assert_eq!(back.as_f64().unwrap().to_bits(), x.to_bits(), "{canonical}");
        }
    }
}
