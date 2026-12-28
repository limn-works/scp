//! The one conversion from a bridge's invocation-caveats record to the core
//! [`InvocationCaveats`], shared by the `PyO3`, napi-rs and `UniFFI` bridges.
//!
//! Each bridge copies its own record (a Python dict, a JS object, a `UniFFI`
//! record) field for field into [`CaveatsInput`] and calls
//! [`invocation_caveats`], so every bridge refuses the same inputs with the
//! same codes and none drops, defaults or widens a field
//! (`07-trust-validation-and-capabilities.md` §7.3.8, "Caller-supplied caveats
//! at mint"):
//!
//! - an amount, `valid_from`, `valid_until` and `max_calls` cross as `u64`;
//! - each mask crosses as an unsigned integer, and the core newtype's
//!   `from_bits` decides it, so a bit outside the mask's width refuses with
//!   `SCP-OUTLET-6114` and the mask's slug;
//! - `input_schema` crosses as the JSON text of the schema;
//! - each target DID passes [`validate_did`].
//!
//! The mint limits and the `origin_kind` checks run in the core mint, which
//! receives the converted set unchanged.

use scp_protocol::context::outlets::OutletKind;
use scp_protocol::economy::types::Amount;
use scp_protocol::trust::caveats::{
    CaveatMintError, DaysOfWeekMask, HoursOfDayMask, InvocationCaveats, RateWindow,
};

use crate::error_codes as codes;
use crate::validate::validate_did;

/// The wire names of the twelve §7.3.8 caveat fields, in the order of the
/// spec's `InvocationCaveats` block.
///
/// A bridge whose record can carry other keys (a Python dict) refuses any key
/// outside this list with [`unknown_caveat_field`].
pub const CAVEAT_FIELD_NAMES: [&str; 12] = [
    "amount_max_per_call",
    "amount_max_cumulative",
    "valid_from",
    "valid_until",
    "hours_of_day",
    "days_of_week",
    "max_calls",
    "rate_window",
    "input_schema",
    "allowed_adapters",
    "allowed_target_dids",
    "origin_kind",
];

/// [`CAVEAT_FIELD_NAMES`] in the camelCase the JS bridge receives, in the
/// same order.
pub const CAVEAT_FIELD_NAMES_CAMEL: [&str; 12] = [
    "amountMaxPerCall",
    "amountMaxCumulative",
    "validFrom",
    "validUntil",
    "hoursOfDay",
    "daysOfWeek",
    "maxCalls",
    "rateWindow",
    "inputSchema",
    "allowedAdapters",
    "allowedTargetDids",
    "originKind",
];

/// Refuses a caveats key outside `known` with `SCP-VALID-7005`.
///
/// `known` is a bridge's spelling of the twelve field names, or of a nested
/// record's; every bridge refuses with the same typed error
/// ([`unknown_caveat_field`] for the `snake_case` spelling).
///
/// # Errors
///
/// [`CaveatsInputError::Invalid`] naming the first unknown key.
pub fn refuse_unknown_caveat_keys<'a>(
    keys: impl IntoIterator<Item = &'a str>,
    known: &[&str],
) -> Result<(), CaveatsInputError> {
    for key in keys {
        if !known.contains(&key) {
            return Err(CaveatsInputError::Invalid {
                message: format!(
                    "caveats: unknown field {key:?}; the fields are {}",
                    known.join(", ")
                ),
                code: codes::VALID_7005,
            });
        }
    }
    Ok(())
}

/// The twelve §7.3.8 caveat fields as a bridge receives them, before the core
/// types check them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaveatsInput {
    /// Per-invocation economic ceiling, in the context currency's smallest unit.
    pub amount_max_per_call: Option<u64>,
    /// Cumulative ceiling across invocations, in the smallest unit.
    pub amount_max_cumulative: Option<u64>,
    /// Unix seconds before which the token is not valid.
    pub valid_from: Option<u64>,
    /// Unix seconds after which the token is not valid.
    pub valid_until: Option<u64>,
    /// 24-bit UTC-hour mask; bits 24 and above refuse.
    pub hours_of_day: Option<u32>,
    /// 7-bit weekday mask (bit 0 Sunday); bits 7 and above refuse.
    pub days_of_week: Option<u32>,
    /// Absolute invocation cap.
    pub max_calls: Option<u64>,
    /// Sliding-window rate cap as `(max, window_secs)`.
    pub rate_window: Option<(u32, u32)>,
    /// The JSON text of a JSON Schema narrowing the parent's `input_schema`.
    pub input_schema: Option<String>,
    /// Payment adapter identifiers the invocation may use.
    pub allowed_adapters: Option<Vec<String>>,
    /// Peer DIDs a cross-context invocation may target.
    pub allowed_target_dids: Option<Vec<String>>,
    /// The Query/Action amplification pin.
    pub origin_kind: Option<OutletKind>,
}

/// Why [`invocation_caveats`] refused a bridge's caveats record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaveatsInputError {
    /// A §7.3.8 mint-time check refused the value: a mask with a bit outside
    /// its width. A bridge reports it as
    /// [`scp_protocol::crypto::ucan::UcanError::CaveatMintLimit`], code
    /// `SCP-OUTLET-6114`.
    MintLimit(CaveatMintError),
    /// The record is malformed: an unknown field, a field of the wrong type,
    /// schema text that is not JSON, or a target that is not a DID.
    Invalid {
        /// What failed, naming the field.
        message: String,
        /// The `SCP-VALID-*` code a bridge reports.
        code: &'static str,
    },
}

impl std::fmt::Display for CaveatsInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MintLimit(err) => write!(f, "{err}"),
            Self::Invalid { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for CaveatsInputError {}

/// The refusal for a caveats key outside [`CAVEAT_FIELD_NAMES`].
#[must_use]
pub fn unknown_caveat_field(key: &str) -> CaveatsInputError {
    CaveatsInputError::Invalid {
        message: format!(
            "caveats: unknown field {key:?}; the fields are {}",
            CAVEAT_FIELD_NAMES.join(", ")
        ),
        code: codes::VALID_7005,
    }
}

/// The refusal for a caveats field whose value has the wrong type.
#[must_use]
pub fn invalid_caveat_field(field: &str, expected: &str) -> CaveatsInputError {
    CaveatsInputError::Invalid {
        message: format!("caveats.{field} must be {expected}"),
        code: codes::VALID_7005,
    }
}

/// Converts a bridge's caveats record to the core [`InvocationCaveats`],
/// carrying every field across unchanged.
///
/// # Errors
///
/// [`CaveatsInputError::MintLimit`] with
/// [`CaveatMintError::HoursOfDayHighBitsSet`] or
/// [`CaveatMintError::DaysOfWeekHighBitSet`] for a mask with a bit outside its
/// width; [`CaveatsInputError::Invalid`] with `SCP-VALID-7002` for
/// `input_schema` text that is not JSON, and with `SCP-VALID-7005` for an
/// allowed target that is not a DID.
pub fn invocation_caveats(input: CaveatsInput) -> Result<InvocationCaveats, CaveatsInputError> {
    let hours_of_day = input
        .hours_of_day
        .map(|bits| {
            HoursOfDayMask::from_bits(bits).ok_or(CaveatsInputError::MintLimit(
                CaveatMintError::HoursOfDayHighBitsSet { bits },
            ))
        })
        .transpose()?;
    let days_of_week = input
        .days_of_week
        .map(|bits| {
            u8::try_from(bits)
                .ok()
                .and_then(DaysOfWeekMask::from_bits)
                .ok_or_else(|| {
                    CaveatsInputError::MintLimit(CaveatMintError::DaysOfWeekHighBitSet {
                        bits: u8::try_from(bits).unwrap_or(u8::MAX),
                    })
                })
        })
        .transpose()?;
    let input_schema = input
        .input_schema
        .map(|text| {
            serde_json::from_str::<serde_json::Value>(&text).map_err(|e| {
                CaveatsInputError::Invalid {
                    message: format!("caveats.input_schema is not JSON: {e}"),
                    code: codes::VALID_7002,
                }
            })
        })
        .transpose()?;
    let allowed_target_dids = input
        .allowed_target_dids
        .map(|dids| {
            dids.into_iter()
                .map(|did| {
                    validate_did(&did).map_err(|e| CaveatsInputError::Invalid {
                        message: format!("caveats.allowed_target_dids: {e}"),
                        code: codes::VALID_7005,
                    })?;
                    Ok(scp_did::DID::from(did))
                })
                .collect::<Result<Vec<_>, CaveatsInputError>>()
        })
        .transpose()?;
    Ok(InvocationCaveats {
        amount_max_per_call: input.amount_max_per_call.map(Amount::new),
        amount_max_cumulative: input.amount_max_cumulative.map(Amount::new),
        valid_from: input.valid_from,
        valid_until: input.valid_until,
        hours_of_day,
        days_of_week,
        max_calls: input.max_calls,
        rate_window: input
            .rate_window
            .map(|(max, window_secs)| RateWindow { max, window_secs }),
        input_schema,
        allowed_adapters: input.allowed_adapters,
        allowed_target_dids,
        origin_kind: input.origin_kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn every_field() -> CaveatsInput {
        CaveatsInput {
            amount_max_per_call: Some(100),
            amount_max_cumulative: Some(u64::MAX),
            valid_from: Some(1_000),
            valid_until: Some(4_000_000_000),
            hours_of_day: Some(0x00FF_FFFF),
            days_of_week: Some(0x7F),
            max_calls: Some(50),
            rate_window: Some((10, 60)),
            input_schema: Some(r#"{"type":"object","maxLength":64}"#.to_owned()),
            allowed_adapters: Some(vec!["x402".to_owned()]),
            allowed_target_dids: Some(vec!["did:dht:target".to_owned()]),
            origin_kind: Some(OutletKind::Query),
        }
    }

    /// Every one of the twelve fields reaches the core set with its value, and
    /// the set's `nb` wire form decodes back to the same set.
    #[test]
    fn every_field_crosses_unchanged_and_round_trips_the_nb_wire_form() -> TestResult {
        let caveats = invocation_caveats(every_field())?;
        assert_eq!(
            caveats,
            InvocationCaveats {
                amount_max_per_call: Some(Amount::new(100)),
                amount_max_cumulative: Some(Amount::new(u64::MAX)),
                valid_from: Some(1_000),
                valid_until: Some(4_000_000_000),
                hours_of_day: HoursOfDayMask::from_bits(0x00FF_FFFF),
                days_of_week: DaysOfWeekMask::from_bits(0x7F),
                max_calls: Some(50),
                rate_window: Some(RateWindow {
                    max: 10,
                    window_secs: 60,
                }),
                input_schema: Some(serde_json::json!({ "type": "object", "maxLength": 64 })),
                allowed_adapters: Some(vec!["x402".to_owned()]),
                allowed_target_dids: Some(vec![scp_did::DID::from("did:dht:target")]),
                origin_kind: Some(OutletKind::Query),
            }
        );
        let wire = serde_json::to_string(&caveats)?;
        let decoded: InvocationCaveats = serde_json::from_str(&wire)?;
        assert_eq!(decoded, caveats);
        let keys = serde_json::from_str::<serde_json::Value>(&wire)?
            .as_object()
            .map(serde_json::Map::len);
        assert_eq!(keys, Some(12));
        Ok(())
    }

    /// The camelCase names are the `nb` wire keys, so the JS bridge's key
    /// check admits exactly the twelve fields the token carries.
    #[test]
    fn the_camel_case_names_are_the_nb_wire_keys() -> TestResult {
        let wire = serde_json::to_value(invocation_caveats(every_field())?)?;
        let mut keys: Vec<&str> = wire
            .as_object()
            .map(|object| object.keys().map(String::as_str).collect())
            .unwrap_or_default();
        keys.sort_unstable();
        let mut names = CAVEAT_FIELD_NAMES_CAMEL.to_vec();
        names.sort_unstable();
        assert_eq!(keys, names);
        Ok(())
    }

    #[test]
    fn a_key_outside_the_known_names_refuses_with_valid_7005() {
        assert_eq!(
            refuse_unknown_caveat_keys(["maxCalls", "maxCall"], &CAVEAT_FIELD_NAMES_CAMEL).map_err(
                |err| match err {
                    CaveatsInputError::Invalid { code, .. } => code,
                    CaveatsInputError::MintLimit(_) => "mint",
                }
            ),
            Err(codes::VALID_7005)
        );
        assert_eq!(
            refuse_unknown_caveat_keys(["maxCalls"], &CAVEAT_FIELD_NAMES_CAMEL),
            Ok(())
        );
    }

    #[test]
    fn an_absent_record_field_stays_absent() -> TestResult {
        assert_eq!(
            invocation_caveats(CaveatsInput::default())?,
            InvocationCaveats::empty()
        );
        Ok(())
    }

    #[test]
    fn an_hour_bit_past_23_refuses_with_its_mint_slug() {
        let err = invocation_caveats(CaveatsInput {
            hours_of_day: Some(0x0100_0000),
            ..CaveatsInput::default()
        });
        assert_eq!(
            err,
            Err(CaveatsInputError::MintLimit(
                CaveatMintError::HoursOfDayHighBitsSet { bits: 0x0100_0000 }
            ))
        );
        assert_eq!(
            CaveatMintError::HoursOfDayHighBitsSet { bits: 0 }.code(),
            scp_protocol::context::outlets::error_codes::CODE_AUTHORIZATION_ATTENUATION
        );
    }

    #[test]
    fn a_day_bit_past_6_refuses_with_its_mint_slug() {
        for (bits, reported) in [(0x80, 0x80_u8), (0x1FF, u8::MAX)] {
            let err = invocation_caveats(CaveatsInput {
                days_of_week: Some(bits),
                ..CaveatsInput::default()
            });
            assert_eq!(
                err,
                Err(CaveatsInputError::MintLimit(
                    CaveatMintError::DaysOfWeekHighBitSet { bits: reported }
                ))
            );
        }
    }

    #[test]
    fn schema_text_that_is_not_json_refuses() {
        let err = invocation_caveats(CaveatsInput {
            input_schema: Some("{not json".to_owned()),
            ..CaveatsInput::default()
        });
        assert!(
            matches!(err, Err(CaveatsInputError::Invalid { code, .. }) if code == codes::VALID_7002),
            "{err:?}"
        );
    }

    #[test]
    fn a_target_that_is_not_a_did_refuses() {
        let err = invocation_caveats(CaveatsInput {
            allowed_target_dids: Some(vec!["peer".to_owned()]),
            ..CaveatsInput::default()
        });
        assert!(
            matches!(err, Err(CaveatsInputError::Invalid { code, .. }) if code == codes::VALID_7005),
            "{err:?}"
        );
    }

    #[test]
    fn an_unknown_field_names_the_twelve() {
        let err = unknown_caveat_field("max_spend");
        assert!(
            matches!(
                &err,
                CaveatsInputError::Invalid { message, code }
                    if *code == codes::VALID_7005
                        && message.contains("max_spend")
                        && message.contains("origin_kind")
            ),
            "{err:?}"
        );
    }
}
