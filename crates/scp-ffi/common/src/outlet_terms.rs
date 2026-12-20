//! The one conversion from a bridge's outlet definition to the
//! `OutletRegistrationTerms` spec 05 §5.4.1 defines.
//!
//! Each bridge lifts its host values (a napi object, a `UniFFI` record, a
//! Python dict) into [`OutletTermsInput`] and calls [`outlet_terms`]; the
//! checks, their order and their error text and codes live here once. Every
//! field of the input is a required field, so the compiler holds each bridge
//! to supplying every term.

use scp_protocol::context::outlets::{
    ContextReadAreas, MessageTemplate, OutletCost, OutletKind, OutletRegistrationTerms,
    OutletSchema, OutletTestVector,
};
use scp_protocol::economy::{Amount, CurrencyCode};

use crate::error_codes as codes;
use crate::validate::{json_value_type_name, validate_outlet_terms_strings};

/// Why a bridge's outlet definition does not convert to registration terms:
/// the message and the `SCP-VALID-*` code each bridge reports unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletInputError {
    /// What was refused and why.
    pub message: String,
    /// The stable error code: `SCP-VALID-7035` for the input schema and every
    /// §5.4.1 bound, `SCP-VALID-7036` for the output and aggregate schemas,
    /// `SCP-VALID-7037` for the test vectors, `SCP-VALID-7038` for the
    /// implementation hash, and `SCP-VALID-7000` for an operator-authored
    /// string the bridge filter refuses.
    pub code: &'static str,
}

impl OutletInputError {
    const fn new(code: &'static str, message: String) -> Self {
        Self { message, code }
    }
}

impl std::fmt::Display for OutletInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for OutletInputError {}

/// One of the three JSON Schemas an outlet definition carries (§5.4.1,
/// §5.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutletSchemaInput {
    /// `input_schema`, refused with `SCP-VALID-7035`.
    Input,
    /// `output_schema`, refused with `SCP-VALID-7036`.
    Output,
    /// `aggregate_schema`, refused with `SCP-VALID-7036`.
    Aggregate,
}

impl OutletSchemaInput {
    const fn code(self) -> &'static str {
        match self {
            Self::Input => codes::VALID_7035,
            Self::Output | Self::Aggregate => codes::VALID_7036,
        }
    }

    const fn field(self) -> &'static str {
        match self {
            Self::Input => "input_schema",
            Self::Output => "output_schema",
            Self::Aggregate => "aggregate_schema",
        }
    }
}

/// A schema a bridge received as JSON text, parsed.
///
/// # Errors
///
/// [`OutletInputError`] with the schema's code when `text` is not JSON.
pub fn schema_from_json_text(
    part: OutletSchemaInput,
    text: &str,
) -> Result<serde_json::Value, OutletInputError> {
    serde_json::from_str(text)
        .map_err(|e| OutletInputError::new(part.code(), format!("invalid {}: {e}", part.field())))
}

/// Test vectors a bridge received as JSON text, parsed; absent text is no
/// test vectors.
///
/// # Errors
///
/// [`OutletInputError`] with `SCP-VALID-7037` when `text` is not a JSON
/// array of test vectors.
pub fn test_vectors_from_json_text(
    text: Option<&str>,
) -> Result<Vec<OutletTestVector>, OutletInputError> {
    text.map_or_else(
        || Ok(Vec::new()),
        |text| {
            serde_json::from_str(text).map_err(|e| {
                OutletInputError::new(codes::VALID_7037, format!("invalid test_vectors: {e}"))
            })
        },
    )
}

/// An outlet's per-invocation cost as a bridge received it (§5.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletCostInput {
    /// The amount in the currency's smallest unit.
    pub amount: u64,
    /// The currency code, 3 or 4 printable ASCII characters (spec 19
    /// §19.15.1).
    pub currency: String,
    /// The payment recipient.
    pub payee: String,
    /// The pricing formula of a dynamically priced outlet (§19.4).
    pub cost_formula: Option<String>,
}

/// An outlet definition as a bridge received it, every term required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutletTermsInput {
    /// The outlet's human-readable name; the outlet id derives from it.
    pub name: String,
    /// What the outlet does.
    pub description: String,
    /// Query or Action (§5.4.2).
    pub kind: OutletKind,
    /// The areas of context content the executor reads.
    pub reads_context: ContextReadAreas,
    /// The §5.3.1 capabilities the executor exercises, in any order.
    pub declared_capabilities: Vec<String>,
    /// The input JSON Schema, a JSON object.
    pub input_schema: serde_json::Value,
    /// The output JSON Schema, a JSON object.
    pub output_schema: serde_json::Value,
    /// A streaming outlet's aggregate JSON Schema, a JSON object when present.
    pub aggregate_schema: Option<serde_json::Value>,
    /// The SHA-256 of the implementation artifact, 32 bytes.
    pub implementation_hash: Vec<u8>,
    /// Known input-output pairs.
    pub test_vectors: Vec<OutletTestVector>,
    /// The operator's identifier text.
    pub operator_did: String,
    /// The per-invocation cost, absent for a free outlet.
    pub cost: Option<OutletCostInput>,
    /// The wire-time message catalog as `(key, template)` pairs, in the
    /// operator's order.
    pub message_catalog: Vec<(String, String)>,
}

/// The registration terms `input` defines, registered at `registered_at`
/// (Unix seconds).
///
/// Every §5.4.1 bound is checked by `OutletRegistrationTerms::try_new`, which
/// also sorts the declared capabilities, and every operator-authored string
/// passes the bridge filter.
///
/// # Errors
///
/// [`OutletInputError`] naming the first term refused, with the code
/// [`OutletInputError::code`] documents.
pub fn outlet_terms(
    input: OutletTermsInput,
    registered_at: u64,
) -> Result<OutletRegistrationTerms, OutletInputError> {
    let OutletTermsInput {
        name,
        description,
        kind,
        reads_context,
        declared_capabilities,
        input_schema,
        output_schema,
        aggregate_schema,
        implementation_hash,
        test_vectors,
        operator_did,
        cost,
        message_catalog,
    } = input;
    for (part, schema) in [
        (OutletSchemaInput::Input, Some(&input_schema)),
        (OutletSchemaInput::Output, Some(&output_schema)),
        (OutletSchemaInput::Aggregate, aggregate_schema.as_ref()),
    ] {
        if let Some(schema) = schema.filter(|schema| !schema.is_object()) {
            return Err(OutletInputError::new(
                part.code(),
                format!(
                    "invalid {}: expected a JSON object, got {}",
                    part.field(),
                    json_value_type_name(schema)
                ),
            ));
        }
    }
    let implementation_hash =
        crate::validate::expect_fixed_bytes::<32>(&implementation_hash, "implementation_hash")
            .map_err(|message| OutletInputError::new(codes::VALID_7038, message))?;
    let bound = |message: String| OutletInputError::new(codes::VALID_7035, message);
    let message_catalog = message_catalog
        .into_iter()
        .map(|(key, template)| {
            MessageTemplate::try_new(key, template)
                .map_err(|e| bound(format!("invalid message_catalog entry: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let cost = cost
        .map(|cost| {
            let OutletCostInput {
                amount,
                currency,
                payee,
                cost_formula,
            } = cost;
            let currency = CurrencyCode::from_code(&currency)
                .map_err(|e| bound(format!("invalid cost currency {currency:?}: {e}")))?;
            Ok(OutletCost {
                amount: Amount(amount),
                currency,
                payee: payee.into(),
                cost_formula,
            })
        })
        .transpose()?;
    let terms = OutletRegistrationTerms {
        outlet_id: crate::outlet_id::generate_outlet_id(&name),
        kind,
        reads_context,
        declared_capabilities,
        name,
        description,
        schema: OutletSchema {
            input_schema,
            output_schema,
            aggregate_schema,
        },
        implementation_hash,
        test_vectors,
        operator_did: operator_did.into(),
        cost,
        message_catalog,
        registered_at,
    };
    validate_outlet_terms_strings(&terms)
        .map_err(|e| OutletInputError::new(codes::VALID_7000, e.message))?;
    OutletRegistrationTerms::try_new(terms)
        .map_err(|e| bound(format!("invalid outlet definition: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> OutletTermsInput {
        OutletTermsInput {
            name: "Weather".to_owned(),
            description: "Forecasts".to_owned(),
            kind: OutletKind::Action,
            reads_context: ContextReadAreas::MESSAGES.union(ContextReadAreas::MEMBERSHIP),
            declared_capabilities: vec!["outlet:register".to_owned(), "messages:read".to_owned()],
            input_schema: serde_json::json!({"type": "object"}),
            output_schema: serde_json::json!({"type": "object", "title": "out"}),
            aggregate_schema: Some(serde_json::json!({"type": "object", "title": "agg"})),
            implementation_hash: vec![0xab; 32],
            test_vectors: vec![OutletTestVector {
                input: serde_json::json!({"q": 1}),
                expected_output: serde_json::json!({"r": 2}),
                description: "one".to_owned(),
            }],
            operator_did: "did:dht:operator".to_owned(),
            cost: Some(OutletCostInput {
                amount: 7,
                currency: "EUR".to_owned(),
                payee: "did:dht:payee".to_owned(),
                cost_formula: Some("per_call".to_owned()),
            }),
            message_catalog: vec![
                ("rate.limited".to_owned(), "Slow down".to_owned()),
                ("busy".to_owned(), "Try later".to_owned()),
            ],
        }
    }

    /// Every input term reaches the terms unchanged, but for the outlet id
    /// the name derives, the declared capabilities sorted, and the clock
    /// reading given.
    #[test]
    fn every_term_reaches_the_terms() -> Result<(), String> {
        let terms = outlet_terms(input(), 1_700_000_000).map_err(|e| e.to_string())?;
        let expected = OutletRegistrationTerms {
            outlet_id: "outlet-weather".to_owned(),
            kind: OutletKind::Action,
            reads_context: ContextReadAreas::MESSAGES.union(ContextReadAreas::MEMBERSHIP),
            declared_capabilities: vec!["messages:read".to_owned(), "outlet:register".to_owned()],
            name: "Weather".to_owned(),
            description: "Forecasts".to_owned(),
            schema: OutletSchema {
                input_schema: serde_json::json!({"type": "object"}),
                output_schema: serde_json::json!({"type": "object", "title": "out"}),
                aggregate_schema: Some(serde_json::json!({"type": "object", "title": "agg"})),
            },
            implementation_hash: [0xab; 32],
            test_vectors: input().test_vectors,
            operator_did: "did:dht:operator".into(),
            cost: Some(OutletCost {
                amount: Amount(7),
                currency: CurrencyCode::from_code("EUR").map_err(|e| e.to_string())?,
                payee: "did:dht:payee".into(),
                cost_formula: Some("per_call".to_owned()),
            }),
            message_catalog: vec![
                MessageTemplate::try_new("rate.limited", "Slow down").map_err(|e| e.to_string())?,
                MessageTemplate::try_new("busy", "Try later").map_err(|e| e.to_string())?,
            ],
            registered_at: 1_700_000_000,
        };
        assert_eq!(terms, expected);
        Ok(())
    }

    /// The code of the refusal `edit` draws from `outlet_terms`, `None` when
    /// it admits the edited input.
    fn refused(edit: impl FnOnce(&mut OutletTermsInput)) -> Option<&'static str> {
        let mut input = input();
        edit(&mut input);
        outlet_terms(input, 1).err().map(|e| e.code)
    }

    type InputEdit = Box<dyn FnOnce(&mut OutletTermsInput)>;

    #[test]
    fn each_refusal_carries_its_code() {
        let cases: [(&str, InputEdit, &str); 12] = [
            (
                "input schema",
                Box::new(|i| i.input_schema = serde_json::json!([])),
                codes::VALID_7035,
            ),
            (
                "output schema",
                Box::new(|i| i.output_schema = serde_json::json!(1)),
                codes::VALID_7036,
            ),
            (
                "aggregate schema",
                Box::new(|i| i.aggregate_schema = Some(serde_json::Value::Null)),
                codes::VALID_7036,
            ),
            (
                "hash",
                Box::new(|i| i.implementation_hash = vec![0; 31]),
                codes::VALID_7038,
            ),
            (
                "currency",
                Box::new(|i| i.cost.iter_mut().for_each(|c| c.currency = "E".to_owned())),
                codes::VALID_7035,
            ),
            (
                "catalog key",
                Box::new(|i| i.message_catalog[0].0 = "Bad Key".to_owned()),
                codes::VALID_7035,
            ),
            (
                "capability",
                Box::new(|i| i.declared_capabilities.push("outlet_call:*".to_owned())),
                codes::VALID_7035,
            ),
            (
                "Query cost",
                Box::new(|i| i.kind = OutletKind::Query),
                codes::VALID_7035,
            ),
            (
                "template filter",
                Box::new(|i| i.message_catalog[1].1 = "<script>".to_owned()),
                codes::VALID_7000,
            ),
            (
                "vector description filter",
                Box::new(|i| i.test_vectors[0].description = "a\u{7}".to_owned()),
                codes::VALID_7000,
            ),
            (
                "cost formula filter",
                Box::new(|i| {
                    i.cost
                        .iter_mut()
                        .for_each(|c| c.cost_formula = Some("a&b".to_owned()));
                }),
                codes::VALID_7000,
            ),
            (
                "payee",
                Box::new(|i| i.cost.iter_mut().for_each(|c| c.payee = "payee".to_owned())),
                codes::VALID_7000,
            ),
        ];
        for (name, edit, code) in cases {
            assert_eq!(refused(edit), Some(code), "{name}");
        }
    }

    #[test]
    fn text_parsers_carry_their_codes() {
        assert_eq!(
            schema_from_json_text(OutletSchemaInput::Input, "{").map_err(|e| e.code),
            Err(codes::VALID_7035)
        );
        assert_eq!(
            schema_from_json_text(OutletSchemaInput::Aggregate, "{").map_err(|e| e.code),
            Err(codes::VALID_7036)
        );
        assert_eq!(
            test_vectors_from_json_text(Some("{}")).map_err(|e| e.code),
            Err(codes::VALID_7037)
        );
        assert_eq!(test_vectors_from_json_text(None), Ok(Vec::new()));
        assert_eq!(
            schema_from_json_text(OutletSchemaInput::Output, "{\"a\":1e2}"),
            Ok(serde_json::json!({"a": 100.0}))
        );
    }
}
