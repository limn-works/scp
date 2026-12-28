//! Schema-based outlet integrity verification and scheduling.
//!
//! Extends the exact-match [`verify_outlet`](scp_protocol::context::outlets::verify_outlet) with
//! schema-based verification that checks structural compatibility (same keys,
//! compatible types) rather than exact value equality.
//!
//! Also provides [`VerificationScheduler`] for periodic re-verification
//! with configurable intervals per outlet.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use scp_clock::Clock;
use scp_protocol::context::outlets::{
    OutletError, OutletId, OutletRegistry, OutletVerificationResult, VectorResult,
};

// ---------------------------------------------------------------------------
// Schema compatibility checking
// ---------------------------------------------------------------------------

/// Checks whether an actual JSON value is structurally compatible with an
/// expected value's schema.
///
/// "Compatible" means:
/// - Same JSON type (object, array, string, number, boolean, null).
/// - For objects: all keys in the expected value are present in the actual
///   value, and each corresponding value is recursively compatible.
/// - For arrays: if the expected array is non-empty, each element in the
///   actual array is compatible with the first element of the expected array
///   (treating the first element as the element schema).
///
/// This is intentionally loose: extra keys in the actual output are allowed,
/// and values need only match types -- not exact contents.
#[must_use]
pub fn schema_compatible(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Object(exp_map), Value::Object(act_map)) => {
            for (key, exp_val) in exp_map {
                match act_map.get(key) {
                    Some(act_val) => {
                        if !schema_compatible(exp_val, act_val) {
                            return false;
                        }
                    }
                    None => return false,
                }
            }
            true
        }
        (Value::Array(exp_arr), Value::Array(act_arr)) => {
            if exp_arr.is_empty() {
                return true;
            }
            let element_schema = &exp_arr[0];
            act_arr
                .iter()
                .all(|act_elem| schema_compatible(element_schema, act_elem))
        }
        (Value::String(_), Value::String(_))
        | (Value::Number(_), Value::Number(_))
        | (Value::Bool(_), Value::Bool(_))
        | (Value::Null, Value::Null) => true,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// verify_outlet_integrity
// ---------------------------------------------------------------------------

/// Schema-based verification result for a single test vector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaVectorResult {
    /// The test vector description.
    pub description: String,
    /// Whether the actual output is schema-compatible with the expected output.
    pub passed: bool,
    /// If failed, the actual output (for diagnostics).
    pub actual_output: Option<Value>,
    /// If failed, a description of the schema mismatch.
    pub mismatch_detail: Option<String>,
}

/// Result of schema-based outlet integrity verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaVerificationResult {
    /// The outlet that was verified.
    pub outlet_id: OutletId,
    /// Per-vector results.
    pub vector_results: Vec<SchemaVectorResult>,
    /// Overall integrity assessment: true if all vectors passed.
    pub integrity_ok: bool,
}

/// Verifies a outlet's integrity using schema-based output comparison.
///
/// Unlike [`verify_outlet`](scp_protocol::context::outlets::verify_outlet) which requires exact value
/// equality, this function checks that the actual output is *structurally
/// compatible* with the expected output: same keys, compatible types,
/// recursive matching. Extra keys in the actual output are allowed.
///
/// Returns a [`SchemaVerificationResult`] with detailed per-vector results.
/// It produces no trust record: a `ChallengeVerification` is signed by its
/// verifier over a challenge request (spec 07 §7.3.4), which this local check
/// does not have.
///
/// # Errors
///
/// Returns [`OutletError::OutletNotFound`] if the outlet is not in the registry.
pub fn verify_outlet_integrity<F>(
    registry: &OutletRegistry,
    outlet_id: &str,
    executor: F,
) -> Result<SchemaVerificationResult, OutletError>
where
    F: Fn(&Value) -> Value,
{
    let registration = registry
        .get(outlet_id)
        .ok_or_else(|| OutletError::OutletNotFound {
            outlet_id: outlet_id.to_owned(),
        })?;

    let mut vector_results = Vec::with_capacity(registration.test_vectors.len());

    for vector in &registration.test_vectors {
        let actual_output = executor(&vector.input);
        let passed = schema_compatible(&vector.expected_output, &actual_output);

        let mismatch_detail = if passed {
            None
        } else {
            Some(format!(
                "schema mismatch: expected structure like {}, got {}",
                serde_json::to_string(&vector.expected_output).unwrap_or_default(),
                serde_json::to_string(&actual_output).unwrap_or_default(),
            ))
        };

        vector_results.push(SchemaVectorResult {
            description: vector.description.clone(),
            passed,
            actual_output: if passed { None } else { Some(actual_output) },
            mismatch_detail,
        });
    }

    let passed_count = vector_results.iter().filter(|r| r.passed).count();
    let integrity_ok = passed_count == vector_results.len();

    let schema_result = SchemaVerificationResult {
        outlet_id: outlet_id.to_owned(),
        vector_results,
        integrity_ok,
    };

    Ok(schema_result)
}

/// Converts a [`SchemaVerificationResult`] to a [`OutletVerificationResult`]
/// for backward compatibility with the existing exact-match API.
#[must_use]
pub fn schema_result_to_outlet_result(
    result: &SchemaVerificationResult,
) -> OutletVerificationResult {
    OutletVerificationResult {
        outlet_id: result.outlet_id.clone(),
        vector_results: result
            .vector_results
            .iter()
            .map(|r| VectorResult {
                description: r.description.clone(),
                passed: r.passed,
                actual_output: r.actual_output.clone(),
            })
            .collect(),
        integrity_ok: result.integrity_ok,
    }
}

// ---------------------------------------------------------------------------
// Outlet verification scheduling
// ---------------------------------------------------------------------------

/// A scheduled verification entry for a outlet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutletVerificationSchedule {
    /// The outlet to verify.
    pub outlet_id: OutletId,
    /// Verification interval in seconds.
    pub interval_secs: u64,
    /// Unix timestamp (seconds) of the last verification, or None if never
    /// verified on schedule.
    pub last_verified_at: Option<u64>,
    /// Unix timestamp (seconds) of the next scheduled verification.
    pub next_verification_at: u64,
}

/// Manager for periodic outlet verification schedules.
///
/// Tracks per-outlet verification intervals and determines which outlets are
/// due for re-verification. The caller is responsible for actually executing
/// the verifications -- this type only tracks scheduling state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerificationScheduler {
    /// Scheduled verification entries keyed by outlet ID.
    schedules: HashMap<OutletId, OutletVerificationSchedule>,
}

impl VerificationScheduler {
    /// Creates a new empty scheduler.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schedules: HashMap::new(),
        }
    }

    /// Schedules periodic verification for a outlet.
    ///
    /// If the outlet already has a schedule, it is replaced. The first
    /// verification is due immediately (at now).
    ///
    pub fn schedule_outlet_verification(
        &mut self,
        outlet_id: &str,
        interval_secs: u64,
        clock: &dyn Clock,
    ) -> &OutletVerificationSchedule {
        let now = clock.now_secs();
        let schedule = OutletVerificationSchedule {
            outlet_id: outlet_id.to_owned(),
            interval_secs,
            last_verified_at: None,
            next_verification_at: now,
        };
        let key = outlet_id.to_owned();
        self.schedules.insert(key.clone(), schedule);
        &self.schedules[&key]
    }

    /// Removes the verification schedule for a outlet.
    ///
    /// Returns true if a schedule was removed.
    pub fn unschedule_outlet_verification(&mut self, outlet_id: &str) -> bool {
        self.schedules.remove(outlet_id).is_some()
    }

    /// Returns the schedule for a outlet, if any.
    #[must_use]
    pub fn get_schedule(&self, outlet_id: &str) -> Option<&OutletVerificationSchedule> {
        self.schedules.get(outlet_id)
    }

    /// Returns all outlet IDs that are due for verification at the given
    /// timestamp.
    #[must_use]
    pub fn outlets_due_at(&self, now: u64) -> Vec<OutletId> {
        self.schedules
            .values()
            .filter(|s| now >= s.next_verification_at)
            .map(|s| s.outlet_id.clone())
            .collect()
    }

    /// Returns all outlet IDs that are currently due for verification.
    #[must_use]
    pub fn outlets_due_now(&self, clock: &dyn Clock) -> Vec<OutletId> {
        let now = clock.now_secs();
        self.outlets_due_at(now)
    }

    /// Records that a outlet was verified at the given timestamp, advancing
    /// the next verification time.
    pub fn record_verification(&mut self, outlet_id: &str, verified_at: u64) {
        if let Some(schedule) = self.schedules.get_mut(outlet_id) {
            schedule.last_verified_at = Some(verified_at);
            schedule.next_verification_at = verified_at + schedule.interval_secs;
        }
    }

    /// Returns the number of scheduled outlets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.schedules.len()
    }

    /// Returns true if no outlets are scheduled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schedules.is_empty()
    }

    /// Returns an iterator over all schedules.
    pub fn schedules(&self) -> impl Iterator<Item = &OutletVerificationSchedule> {
        self.schedules.values()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_clock::Clock;
    use scp_did::DID;
    use scp_protocol::context::outlets::{OutletRegistrationTerms, OutletSchema, OutletTestVector};
    use serde_json::json;

    fn make_registry(outlet_id: &str, test_vectors: Vec<OutletTestVector>) -> OutletRegistry {
        let mut registry = OutletRegistry::new();
        let reg = OutletRegistrationTerms {
            outlet_id: outlet_id.to_owned(),
            kind: scp_protocol::context::outlets::OutletKind::Action,
            reads_context: scp_protocol::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: format!("Test Outlet {outlet_id}"),
            description: "A test outlet".to_owned(),
            schema: OutletSchema {
                input_schema: json!({"type": "object"}),
                output_schema: json!({"type": "object"}),
                aggregate_schema: None,
            },
            implementation_hash: [0u8; 32],
            test_vectors,
            operator_did: DID::from("did:dht:operator123"),
            cost: None,
            registered_at: 0,
            message_catalog: Vec::new(),
        };
        registry.insert(reg);
        registry
    }

    #[test]
    fn compatible_same_object_structure() {
        let expected = json!({"name": "Alice", "age": 30});
        let actual = json!({"name": "Bob", "age": 25, "extra": true});
        assert!(schema_compatible(&expected, &actual));
    }

    #[test]
    fn incompatible_missing_key() {
        let expected = json!({"name": "Alice", "age": 30});
        let actual = json!({"name": "Bob"});
        assert!(!schema_compatible(&expected, &actual));
    }

    #[test]
    fn incompatible_type_mismatch() {
        let expected = json!({"name": "Alice", "age": 30});
        let actual = json!({"name": "Bob", "age": "thirty"});
        assert!(!schema_compatible(&expected, &actual));
    }

    #[test]
    fn compatible_nested_objects() {
        let expected = json!({"user": {"name": "A", "id": 1}});
        let actual = json!({"user": {"name": "B", "id": 2, "email": "b@b.com"}});
        assert!(schema_compatible(&expected, &actual));
    }

    #[test]
    fn compatible_arrays_same_element_types() {
        let expected = json!({"items": [{"id": 1, "name": "x"}]});
        let actual = json!({"items": [{"id": 2, "name": "y"}, {"id": 3, "name": "z"}]});
        assert!(schema_compatible(&expected, &actual));
    }

    #[test]
    fn compatible_empty_expected_array() {
        let expected = json!({"items": []});
        let actual = json!({"items": [1, 2, 3]});
        assert!(schema_compatible(&expected, &actual));
    }

    #[test]
    fn incompatible_array_element_type() {
        let expected = json!({"items": [1]});
        let actual = json!({"items": ["one", "two"]});
        assert!(!schema_compatible(&expected, &actual));
    }

    #[test]
    fn compatible_scalars() {
        assert!(schema_compatible(&json!("a"), &json!("b")));
        assert!(schema_compatible(&json!(1), &json!(999)));
        assert!(schema_compatible(&json!(true), &json!(false)));
        assert!(schema_compatible(&Value::Null, &Value::Null));
    }

    #[test]
    fn incompatible_scalar_type_mismatch() {
        assert!(!schema_compatible(&json!("a"), &json!(1)));
        assert!(!schema_compatible(&json!(1), &json!(true)));
        assert!(!schema_compatible(&json!(null), &json!(0)));
    }

    #[test]
    fn verify_integrity_all_pass() {
        let vectors = vec![OutletTestVector {
            input: json!({"x": 1}),
            expected_output: json!({"result": 42, "status": "ok"}),
            description: "basic test".to_owned(),
        }];
        let registry = make_registry("calc", vectors);

        let result = verify_outlet_integrity(
            &registry,
            "calc",
            |_input| json!({"result": 99, "status": "done", "extra_field": true}),
        )
        .unwrap();

        assert!(result.integrity_ok);
        assert_eq!(result.vector_results.len(), 1);
        assert!(result.vector_results[0].passed);
    }

    #[test]
    fn verify_integrity_schema_mismatch() {
        let vectors = vec![OutletTestVector {
            input: json!({"x": 1}),
            expected_output: json!({"result": 42}),
            description: "expects number".to_owned(),
        }];
        let registry = make_registry("calc", vectors);

        let result = verify_outlet_integrity(
            &registry,
            "calc",
            |_input| json!({"result": "not a number"}),
        )
        .unwrap();

        assert!(!result.integrity_ok);
        assert!(!result.vector_results[0].passed);
        assert!(result.vector_results[0].mismatch_detail.is_some());
    }

    #[test]
    fn verify_integrity_outlet_not_found() {
        let registry = OutletRegistry::new();

        let err = verify_outlet_integrity(&registry, "missing", |_| json!({})).unwrap_err();

        match err {
            OutletError::OutletNotFound { outlet_id } => assert_eq!(outlet_id, "missing"),
            other => panic!("expected OutletNotFound, got: {other}"),
        }
    }

    #[test]
    fn verify_integrity_multiple_vectors_pass() {
        let vectors = vec![
            OutletTestVector {
                input: json!({}),
                expected_output: json!({"a": 1}),
                description: "pass".to_owned(),
            },
            OutletTestVector {
                input: json!({}),
                expected_output: json!({"a": 1}),
                description: "also pass".to_owned(),
            },
        ];
        let registry = make_registry("multi", vectors);

        let result = verify_outlet_integrity(&registry, "multi", |_| json!({"a": 1})).unwrap();

        assert!(result.integrity_ok);
    }

    #[test]
    fn schema_result_conversion() {
        let schema_result = SchemaVerificationResult {
            outlet_id: "t1".to_owned(),
            vector_results: vec![
                SchemaVectorResult {
                    description: "ok".to_owned(),
                    passed: true,
                    actual_output: None,
                    mismatch_detail: None,
                },
                SchemaVectorResult {
                    description: "fail".to_owned(),
                    passed: false,
                    actual_output: Some(json!("bad")),
                    mismatch_detail: Some("type mismatch".to_owned()),
                },
            ],
            integrity_ok: false,
        };
        let outlet_result = schema_result_to_outlet_result(&schema_result);
        assert_eq!(outlet_result.outlet_id, "t1");
        assert!(!outlet_result.integrity_ok);
        assert_eq!(outlet_result.vector_results.len(), 2);
        assert!(outlet_result.vector_results[0].passed);
        assert!(!outlet_result.vector_results[1].passed);
    }

    #[test]
    fn schedule_and_check_due() {
        let clock = scp_clock::SystemClock;
        let mut scheduler = VerificationScheduler::new();
        assert!(scheduler.is_empty());

        let schedule = scheduler.schedule_outlet_verification("outlet-a", 300, &clock);
        assert_eq!(schedule.outlet_id, "outlet-a");
        assert_eq!(schedule.interval_secs, 300);
        assert!(schedule.last_verified_at.is_none());

        assert_eq!(scheduler.len(), 1);

        let due = scheduler.outlets_due_now(&clock);
        assert!(due.contains(&"outlet-a".to_owned()));
    }

    #[test]
    fn record_verification_advances_schedule() {
        let clock = scp_clock::SystemClock;
        let mut scheduler = VerificationScheduler::new();
        scheduler.schedule_outlet_verification("outlet-b", 600, &clock);

        let now = clock.now_secs();
        scheduler.record_verification("outlet-b", now);

        let schedule = scheduler.get_schedule("outlet-b").unwrap();
        assert_eq!(schedule.last_verified_at, Some(now));
        assert_eq!(schedule.next_verification_at, now + 600);

        let due = scheduler.outlets_due_at(now);
        assert_eq!(due, [] as [String; 0]);

        let due_later = scheduler.outlets_due_at(now + 600);
        assert!(due_later.contains(&"outlet-b".to_owned()));
    }

    #[test]
    fn unschedule_removes_entry() {
        let clock = scp_clock::SystemClock;
        let mut scheduler = VerificationScheduler::new();
        scheduler.schedule_outlet_verification("outlet-c", 100, &clock);
        assert_eq!(scheduler.len(), 1);

        assert!(scheduler.unschedule_outlet_verification("outlet-c"));
        assert!(scheduler.is_empty());
        assert!(!scheduler.unschedule_outlet_verification("outlet-c"));
    }

    #[test]
    fn reschedule_replaces_existing() {
        let clock = scp_clock::SystemClock;
        let mut scheduler = VerificationScheduler::new();
        scheduler.schedule_outlet_verification("outlet-d", 100, &clock);
        scheduler.schedule_outlet_verification("outlet-d", 500, &clock);

        assert_eq!(scheduler.len(), 1);
        let schedule = scheduler.get_schedule("outlet-d").unwrap();
        assert_eq!(schedule.interval_secs, 500);
    }

    #[test]
    fn multiple_outlets_due() {
        let clock = scp_clock::SystemClock;
        let mut scheduler = VerificationScheduler::new();
        scheduler.schedule_outlet_verification("t1", 100, &clock);
        scheduler.schedule_outlet_verification("t2", 200, &clock);
        scheduler.schedule_outlet_verification("t3", 300, &clock);

        let due = scheduler.outlets_due_now(&clock);
        assert_eq!(due.len(), 3);

        let now = clock.now_secs();
        scheduler.record_verification("t1", now);
        scheduler.record_verification("t2", now);

        let due = scheduler.outlets_due_at(now);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0], "t3");
    }
}
