//! The challenge operations the three bridges share (spec 07 §7.3.4,
//! ADR-017).
//!
//! The challenger's attempt ledger lives in the supervisor
//! ([`Supervisor::dispatch_challenge_create`] and its siblings): every
//! request and record is signed inside a ledger turn, through the
//! challenger's custody signer, so the ledger state and the signature never
//! diverge. These operations parse the caller's JSON, run the checks that
//! need no ledger state, authenticate a response before any lease, run the
//! evaluators, and hand each step to the ledger.
//!
//! Evaluator outlets are bridge state (the registry and the host
//! handlers), so each bridge implements [`EvaluatorHost`], the lookup of that
//! state, and grades through [`SharedEvaluatorInvoker`], which holds the
//! evaluator rules. A bridge cannot supply its own invoker.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scp_clock::SystemClock;
use scp_core::context::ContextError;
use scp_core::context::actor::signer::CommandSigner;
use scp_core::context::supervisor::{
    BeginOutcome, ChallengeLedgerError, GradedAttempt, Supervisor,
};
use scp_core::store::ProtocolRepository;
use scp_did::DID;

use crate::error_codes::{
    CTX_2000, IDENT_1033, TrustFailureClass, admission_error_code, trust_error_code,
    trust_error_message,
};
use scp_platform::traits::Storage;
use scp_protocol::context::outlets::error_codes::SLUG_ECONOMIC_BUDGET_EXCEEDED;
use scp_protocol::context::outlets::registry::OutletRegistry;
use scp_protocol::context::outlets::{
    OutletId, has_outlet_invocation_capability, sha256_json, validate_value_against_schema,
};
use scp_protocol::trust::attestation::ActiveKeyResolver;
use scp_protocol::trust::schema_gate::schema_verdict;
use scp_protocol::trust::{
    AdmissionCheck, AdmissionError, AuthenticatedResponse, CHALLENGE_GRADING_BUDGET_SECS,
    CapabilityDefinitionSource, CapabilityUri, CaseResult, ChallengePolicy, ChallengeRequest,
    ChallengeResponse, ChallengeVerification, ChallengeVerifications, ExpectedOutput,
    GradingCapacityCause, MAX_CHALLENGE_RESPONSE_BYTES, NewChallenge, PolicyPick,
    ProtocolOnlyDefinitions, SchemaGate, SchemaVerdict, TestCase, TestOutput, TrustError,
    authenticate_challenge_response, challenge_request_unsigned, challenge_response_unsigned,
    check_challenge_json_bounds, grade,
};
use serde_json::Value;
use tokio::sync::OwnedSemaphorePermit;

use crate::resolvers::{
    BlockingResolutionFailed, IdentityBackedDidResolver, instance_active_key_resolver,
    run_blocking_resolution,
};

/// The per-case reason of a `CustomEval` case whose evaluator ran and
/// returned no verdict, or whose input the evaluator refuses.
pub const EVALUATOR_FAILED_REASON: &str = "evaluator_failed";

/// The caller-supplied JSON argument of a challenge operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonInput {
    /// `test_cases_json`: a JSON array of `TestCase`.
    TestCases,
    /// `challenge_json`: a signed `ChallengeRequest`.
    Challenge,
    /// `response_json`: a signed `ChallengeResponse`.
    Response,
    /// `outputs_json`: a JSON array of `TestOutput`.
    Outputs,
    /// `agent_capabilities_json`: a JSON array of capability URIs.
    AgentCapabilities,
    /// `challenge_verifications_json`: a JSON array of
    /// `ChallengeVerification`.
    ChallengeVerifications,
}

impl JsonInput {
    /// The bridge error code a malformed argument of this kind reports:
    /// `SCP-VALID-7002` for the challenge arguments, and the admission
    /// check's own `SCP-VALID-7074` and `SCP-VALID-7075`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TestCases | Self::Challenge | Self::Response | Self::Outputs => {
                crate::error_codes::VALID_7002
            }
            Self::AgentCapabilities => crate::error_codes::VALID_7074,
            Self::ChallengeVerifications => crate::error_codes::VALID_7075,
        }
    }
}

impl std::fmt::Display for JsonInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TestCases => "test_cases_json",
            Self::Challenge => "challenge_json",
            Self::Response => "response_json",
            Self::Outputs => "outputs_json",
            Self::AgentCapabilities => "agent_capabilities_json",
            Self::ChallengeVerifications => "challenge_verifications_json",
        })
    }
}

/// Why a challenge operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ChallengeOpError {
    /// A caller-supplied JSON argument does not decode to its type. The
    /// bridge reports [`JsonInput::code`].
    #[error("failed to parse {input}: {reason}")]
    MalformedJson {
        /// Which argument failed to decode.
        input: JsonInput,
        /// The decoder's message.
        reason: String,
    },
    /// The protocol or the challenger's ledger refused the operation.
    #[error(transparent)]
    Trust(#[from] TrustError),
    /// The runtime could not complete it: a signer that refused, timed out
    /// or is not Ed25519, a persistence failure, an unknown or busy context.
    #[error(transparent)]
    Context(#[from] ContextError),
    /// The admission check refused the agent.
    #[error(transparent)]
    Admission(#[from] AdmissionError),
    /// The blocking resolution task panicked or was cancelled.
    #[error(transparent)]
    Blocking(#[from] BlockingResolutionFailed),
    /// A DID, context id or result argument is refused before the operation
    /// runs; `code` is the argument's code, the same on every bridge.
    #[error("{message}")]
    InvalidArgument {
        /// The bridge error code.
        code: &'static str,
        /// What is wrong with the argument.
        message: String,
    },
    /// This instance has no DID resolver, so `operation` cannot resolve a
    /// key. The bridge reports `SCP-IDENT-1033`.
    #[error("DID resolver not initialized — create an identity before calling {operation}")]
    ResolverMissing {
        /// The operation that needed the resolver.
        operation: &'static str,
    },
}

/// `SCP-VALID-7013` for an invalid DID argument of a challenge operation.
///
/// # Errors
///
/// [`ChallengeOpError::InvalidArgument`] when `did` is not a valid DID.
pub fn validate_challenge_did(did: &str) -> Result<(), ChallengeOpError> {
    crate::validate::validate_did(did).map_err(|e| ChallengeOpError::InvalidArgument {
        code: crate::error_codes::VALID_7013,
        message: e.message,
    })
}

/// `SCP-VALID-7011` for an invalid context id argument of a challenge
/// operation.
///
/// # Errors
///
/// [`ChallengeOpError::InvalidArgument`] when `context_id` is not valid.
pub fn validate_challenge_context_id(context_id: &str) -> Result<(), ChallengeOpError> {
    crate::validate::validate_context_id(context_id).map_err(|e| {
        ChallengeOpError::InvalidArgument {
            code: crate::error_codes::VALID_7011,
            message: e.message,
        }
    })
}

/// A serialized challenge-operation result; `SCP-VALID-7015` when it did not
/// serialize.
///
/// # Errors
///
/// [`ChallengeOpError::InvalidArgument`] carrying the serializer's message.
pub fn challenge_json(
    what: &str,
    serialized: serde_json::Result<String>,
) -> Result<String, ChallengeOpError> {
    serialized.map_err(|e| ChallengeOpError::InvalidArgument {
        code: crate::error_codes::VALID_7015,
        message: format!("failed to serialize {what}: {e}"),
    })
}

/// The instance's DID resolver, which `operation` needs.
///
/// # Errors
///
/// [`ChallengeOpError::ResolverMissing`] when the instance has none.
pub fn required_did_resolver(
    resolver: Option<Arc<crate::IdentityBackedDidResolver>>,
    operation: &'static str,
) -> Result<Arc<crate::IdentityBackedDidResolver>, ChallengeOpError> {
    resolver.ok_or(ChallengeOpError::ResolverMissing { operation })
}

/// How a bridge reports a [`ChallengeOpError`].
#[derive(Debug)]
pub enum ChallengeFailure {
    /// Report `code` as an error of `class`, with `message`.
    Coded {
        /// The bridge error code.
        code: &'static str,
        /// The bridge error class.
        class: TrustFailureClass,
        /// The message.
        message: String,
    },
    /// Report the runtime error through the bridge's `ContextError`
    /// conversion, which also carries a custody failure's kind.
    Context(ContextError),
}

impl ChallengeOpError {
    /// The code, class and message every bridge reports for this failure:
    /// a JSON argument that does not parse takes its argument's code, a
    /// protocol or ledger refusal [`trust_error_code`], an admission refusal
    /// [`admission_error_code`], and a failed blocking task `SCP-CTX-2000`.
    /// A runtime failure goes to the bridge's `ContextError` conversion.
    #[must_use]
    pub fn code_and_class(self) -> ChallengeFailure {
        let coded = |code, class, message| ChallengeFailure::Coded {
            code,
            class,
            message,
        };
        match self {
            Self::MalformedJson { input, .. } => coded(
                input.code(),
                TrustFailureClass::Validation,
                self.to_string(),
            ),
            // A class-arm refusal is a crypto failure: the bridge reports
            // it as the `ContextError::ClassArm` it carries
            // (`SCP-CRYPTO-4074`), the code and class every other class-arm
            // rejection has.
            Self::Trust(TrustError::ChallengeRequestClassArm(arm)) => {
                ChallengeFailure::Context(ContextError::from(arm))
            }
            Self::Trust(e) => coded(
                trust_error_code(&e),
                TrustFailureClass::Validation,
                trust_error_message(&e),
            ),
            Self::Context(e) => ChallengeFailure::Context(e),
            Self::Admission(e) => {
                let (code, class) = admission_error_code(&e);
                coded(
                    code,
                    class,
                    format!("capability admission verification failed: {e}"),
                )
            }
            Self::Blocking(e) => coded(CTX_2000, TrustFailureClass::Context, e.to_string()),
            Self::InvalidArgument { code, message } => {
                coded(code, TrustFailureClass::Validation, message)
            }
            Self::ResolverMissing { .. } => {
                coded(IDENT_1033, TrustFailureClass::Identity, self.to_string())
            }
        }
    }
}

impl From<ChallengeLedgerError> for ChallengeOpError {
    fn from(error: ChallengeLedgerError) -> Self {
        match error {
            ChallengeLedgerError::Trust(e) => Self::Trust(e),
            ChallengeLedgerError::Context(e) => Self::Context(e),
        }
    }
}

/// Decodes `$json` as the argument `$input`, naming it on failure.
macro_rules! decode {
    ($input:expr, $json:expr) => {
        serde_json::from_str($json).map_err(|e| ChallengeOpError::MalformedJson {
            input: $input,
            reason: e.to_string(),
        })
    };
}

// ---------------------------------------------------------------------------
// Evaluators
// ---------------------------------------------------------------------------

/// A host evaluator handler: the same shape as every bridge's outlet
/// handler.
pub type EvaluatorHandler = Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>;

/// What one `CustomEval` case's evaluator produced (spec 07 §7.3.4 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluatorOutcome {
    /// The evaluator ran and returned a well-formed verdict.
    Verdict {
        /// Whether the case passed.
        passed: bool,
        /// The evaluator's reason.
        reason: String,
    },
    /// The evaluator ran and returned no verdict, or refused the subject's
    /// output as input: the case fails with this reason.
    CaseFailed(String),
    /// The evaluator could not run, or its settlement failed after a
    /// verdict: a challenger fault, which uses no attempt.
    Unavailable(String),
    /// The evaluator context's reserve refused the call for its rate limit
    /// or its budget before the evaluator ran: a capacity refusal, which
    /// records neither an attempt nor a fault (spec 07 §7.3.4 step 3).
    CapacityRefused {
        /// Which limit refused the call.
        cause: GradingCapacityCause,
        /// The reserve's refusal.
        reason: String,
    },
}

pub use stamp::{CaseCompletion, Stamped};

/// The instant at which an evaluated case's outcome was reached.
///
/// The class of a late outcome must not depend on which future observes it
/// first: the grading budget's timer or the case loop. So the task that
/// reaches an outcome (the evaluator pipeline task, the schema check on the
/// blocking pool) stamps it when it reaches it, and both observers classify
/// it by that stamp against the deadline (spec 07 §7.3.4 step 3).
mod stamp {
    use std::sync::{Mutex, PoisonError};

    use tokio::time::Instant;

    /// An outcome and the instant it was reached. Only
    /// [`CaseCompletion::finish`] makes one, so no observer can stamp an
    /// outcome with the instant it happened to observe it.
    #[derive(Debug, Clone)]
    pub struct Stamped<T> {
        completed_at: Instant,
        value: T,
    }

    impl<T> Stamped<T> {
        /// When the outcome was reached.
        #[must_use]
        pub const fn completed_at(&self) -> Instant {
            self.completed_at
        }

        /// The outcome.
        #[must_use]
        pub fn into_value(self) -> T {
            self.value
        }
    }

    /// Where the task that reaches a case's outcome records it with its
    /// instant, for the grader to read when the budget expires first.
    #[derive(Debug)]
    pub struct CaseCompletion<T> {
        slot: Mutex<Option<Stamped<T>>>,
    }

    impl<T> Default for CaseCompletion<T> {
        fn default() -> Self {
            Self {
                slot: Mutex::new(None),
            }
        }
    }

    impl<T: Clone> CaseCompletion<T> {
        /// Stamps `value` with the current instant and records it, both
        /// under the slot's lock: a [`read`](Self::read) that takes the lock
        /// first sees no outcome, and any outcome recorded after that read
        /// is stamped after it.
        pub fn finish(&self, value: T) -> Stamped<T> {
            let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
            let stamped = Stamped {
                completed_at: Instant::now(),
                value,
            };
            *slot = Some(stamped.clone());
            stamped
        }

        /// The recorded outcome, if the task has reached one.
        pub fn read(&self) -> Option<Stamped<T>> {
            self.slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }
}

/// The bridge side of a `CustomEval` evaluator: the lookup of the outlet
/// registry and the host handlers the bridge keeps for an evaluator context.
///
/// Each bridge implements it once over its own state and passes it to
/// [`SharedEvaluatorInvoker::new`]; the evaluator rules live only in the
/// invoker.
pub trait EvaluatorHost: Send + Sync {
    /// A snapshot of the evaluator context's outlet registry; `None` when
    /// the bridge serves no such context.
    fn registry(&self, evaluator_context_id: &str) -> Option<OutletRegistry>;

    /// The host handler registered for `outlet_id` in the evaluator context;
    /// `None` when the bridge serves no such context or holds no handler for
    /// the outlet.
    fn handler(&self, evaluator_context_id: &str, outlet_id: &OutletId)
    -> Option<EvaluatorHandler>;
}

/// The one evaluator invoker every bridge grades through.
///
/// It reads the registry and the handler from the bridge's
/// [`EvaluatorHost`] and applies the shared create-time check and the
/// shared invocation rules, so no bridge can register, check, or run an
/// evaluator differently.
pub struct SharedEvaluatorInvoker<'a> {
    sup: &'a Arc<Supervisor>,
    host: &'a dyn EvaluatorHost,
}

impl<'a> SharedEvaluatorInvoker<'a> {
    /// An invoker over `host`'s evaluator state, checking membership and
    /// running evaluators through `sup`.
    #[must_use]
    pub fn new(sup: &'a Arc<Supervisor>, host: &'a dyn EvaluatorHost) -> Self {
        Self { sup, host }
    }

    /// Create-time check: the outlet is registered in the evaluator
    /// context, a host handler is present, and `challenger` is a member
    /// whose role grants the outlet invocation permission.
    ///
    /// # Errors
    ///
    /// [`TrustError::EvaluatorUnavailable`] naming the first check that
    /// fails.
    pub async fn check_registered(
        &self,
        evaluator_context_id: &str,
        outlet_id: &OutletId,
        challenger: &DID,
    ) -> Result<(), TrustError> {
        let registry = self.host.registry(evaluator_context_id);
        let has_handler = self.host.handler(evaluator_context_id, outlet_id).is_some();
        check_evaluator_registered(
            self.sup,
            evaluator_context_id,
            registry.as_ref(),
            has_handler,
            challenger,
            outlet_id,
        )
        .await
    }

    /// Runs the evaluator on `call.input` within `call.remaining`, holding
    /// `call.permit` until the handler returns, and sets `call.started` when
    /// the evaluator starts. The outcome carries the instant it was reached,
    /// which `call.completion` also records.
    pub async fn invoke(&self, call: EvaluatorCall<'_>) -> Stamped<EvaluatorOutcome> {
        let registry = self.host.registry(call.evaluator_context_id);
        let handler = self.host.handler(call.evaluator_context_id, call.outlet_id);
        invoke_evaluator_outlet(self.sup, registry.as_ref(), handler, call).await
    }
}

/// One evaluator invocation.
///
/// It names the outlet in its evaluator context, the challenger invoking
/// it, the case input, the time left in the grading budget, the grading
/// permit the handler holds until it returns, the flag that records
/// whether the evaluator started, and the slot that records its outcome.
pub struct EvaluatorCall<'a> {
    /// The context the evaluator outlet is registered in.
    pub evaluator_context_id: &'a str,
    /// The evaluator outlet.
    pub outlet_id: &'a OutletId,
    /// The challenger, invoking the outlet as a member of the context.
    pub challenger: &'a DID,
    /// The case and the subject's output.
    pub input: Value,
    /// The time left in the attempt's grading budget.
    pub remaining: Duration,
    /// The challenger's grading permit.
    pub permit: Arc<OwnedSemaphorePermit>,
    /// Set when the evaluator starts, after the economy reserve. The grader
    /// owns it, so a budget that expires mid-call can tell a reserve that
    /// never finished (a fault) from an evaluator that ran (a failed case).
    pub started: Arc<AtomicBool>,
    /// Records the outcome with the instant it was reached. The grader owns
    /// it, so a budget that expires before the case loop observes the
    /// outcome still classifies it by when it was reached.
    pub completion: Arc<CaseCompletion<EvaluatorOutcome>>,
}

/// The body of [`SharedEvaluatorInvoker::check_registered`].
///
/// `registry` is the bridge's outlet registry of the evaluator context
/// (`None` when the bridge serves no such context) and `has_handler`
/// whether a host handler is registered for `outlet_id`. Membership and the
/// permission are read from the supervisor's live role state.
///
/// # Errors
///
/// [`TrustError::EvaluatorUnavailable`] naming the first check that fails.
async fn check_evaluator_registered(
    sup: &Supervisor,
    evaluator_context_id: &str,
    registry: Option<&OutletRegistry>,
    has_handler: bool,
    challenger: &DID,
    outlet_id: &OutletId,
) -> Result<(), TrustError> {
    let unavailable = |reason: String| TrustError::EvaluatorUnavailable {
        context_id: evaluator_context_id.to_owned(),
        outlet_id: outlet_id.clone(),
        reason,
    };
    let registry =
        registry.ok_or_else(|| unavailable("the evaluator context is not open".to_owned()))?;
    let registration = registry
        .get(outlet_id)
        .ok_or_else(|| unavailable("the outlet is not registered".to_owned()))?;
    if !has_handler {
        return Err(unavailable("no host handler is registered".to_owned()));
    }
    let role_state = sup
        .get_role_state_checked(evaluator_context_id)
        .await
        .map_err(|e| unavailable(format!("the role state cannot be read: {e}")))?
        .ok_or_else(|| unavailable("the evaluator context is not registered".to_owned()))?;
    if !has_outlet_invocation_capability(
        &role_state,
        challenger.as_ref(),
        outlet_id,
        registration.kind,
    ) {
        return Err(unavailable(format!(
            "{challenger} holds no permission to invoke the outlet"
        )));
    }
    Ok(())
}

/// A verdict an evaluator returns: an object of exactly `passed` (a
/// boolean) and `reason` (a string).
struct EvaluatorVerdict {
    passed: bool,
    reason: String,
}

/// Reads `output` as a verdict; any other key, or a missing one, is no
/// verdict.
fn parse_verdict(output: &Value) -> Option<EvaluatorVerdict> {
    let object = output.as_object()?;
    if object.len() != 2 {
        return None;
    }
    Some(EvaluatorVerdict {
        passed: object.get("passed")?.as_bool()?,
        reason: object.get("reason")?.as_str()?.to_owned(),
    })
}

/// The body of [`SharedEvaluatorInvoker::invoke`].
///
/// It runs `handler` as the executor of
/// [`Supervisor::invoke_outlet_with_economy`] on a blocking thread that
/// holds `call.permit`, with `call.challenger` as the invoker.
///
/// The phase of a failure decides its class:
/// - a rate-limit or budget refusal by the reserve, before the executor
///   started, is [`EvaluatorOutcome::CapacityRefused`] (see
///   [`capacity_cause`]);
/// - no handler, no registration, a refused spawn, or any other error
///   before the executor started (the context state, the permission, a
///   payment refusal) is [`EvaluatorOutcome::Unavailable`];
/// - an input larger than `MAX_CHALLENGE_RESPONSE_BYTES`, or one the
///   evaluator's input schema refuses, is [`EvaluatorOutcome::CaseFailed`],
///   checked before the reserve because the input carries the subject's
///   output;
/// - an error after the executor started with no well-formed verdict (a
///   handler error, a panic, a timeout, an output the output schema
///   refuses) is [`EvaluatorOutcome::CaseFailed`];
/// - an error after the handler returned a well-formed verdict (the
///   settlement) is [`EvaluatorOutcome::Unavailable`], and the verdict is
///   discarded: the challenger's own settlement never decides a subject's
///   case.
///
/// The economy pipeline runs on its own task on the supervisor's task
/// tracker. A reserve holds budget, a rate-limit slot, and any escrow until
/// its settle runs, so dropping the pipeline between the two would leak
/// them; the task carries it to its settle when the grading budget expires
/// or the caller is dropped, and a supervisor shutdown waits for that
/// settle before storage closes.
async fn invoke_evaluator_outlet(
    sup: &Arc<Supervisor>,
    registry: Option<&OutletRegistry>,
    handler: Option<EvaluatorHandler>,
    call: EvaluatorCall<'_>,
) -> Stamped<EvaluatorOutcome> {
    let EvaluatorCall {
        evaluator_context_id,
        outlet_id,
        challenger,
        input,
        remaining,
        permit,
        started,
        completion,
    } = call;
    let unavailable = |reason: String| completion.finish(EvaluatorOutcome::Unavailable(reason));
    let Some(registry) = registry else {
        return unavailable("the evaluator context is not open".to_owned());
    };
    let Some(registration) = registry.get(outlet_id) else {
        return unavailable("the outlet is not registered".to_owned());
    };
    let Some(handler) = handler else {
        return unavailable("no host handler is registered".to_owned());
    };
    if !evaluator_input_admissible(&input, &registration.schema.input_schema) {
        let failed = EvaluatorOutcome::CaseFailed(EVALUATOR_FAILED_REASON.to_owned());
        return completion.finish(failed);
    }
    let output_schema = registration.schema.output_schema.clone();
    let captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let executor = {
        let started = Arc::clone(&started);
        let captured = Arc::clone(&captured);
        move |input: Value| {
            started.store(true, Ordering::SeqCst);
            async move {
                let output = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    handler(input)
                })
                .await
                .map_err(|e| format!("evaluator handler task failed: {e}"))??;
                if let Ok(mut slot) = captured.lock() {
                    *slot = Some(output.clone());
                }
                Ok(output)
            }
        }
    };
    let timeout_ms = pipeline_timeout_ms(remaining);
    // The pipeline task classifies and stamps its own result, so the
    // instant a late outcome was reached does not depend on when the grader
    // observes it.
    let spawned = sup.spawn_evaluator_pipeline({
        let pipeline_sup = Arc::clone(sup);
        let evaluator_context_id = evaluator_context_id.to_owned();
        let registry = registry.clone();
        let outlet_id = outlet_id.clone();
        let challenger = challenger.clone();
        let (started, captured) = (Arc::clone(&started), Arc::clone(&captured));
        let output_schema = output_schema.clone();
        let completion = Arc::clone(&completion);
        async move {
            let result = pipeline_sup
                .invoke_outlet_with_economy(
                    &evaluator_context_id,
                    &registry,
                    &outlet_id,
                    input,
                    &challenger,
                    None,
                    None,
                    Some(timeout_ms),
                    || Ok(()),
                    executor,
                )
                .await
                .map(|invocation| invocation.output);
            completion.finish(classify_evaluator_result(
                Ok(result),
                &started,
                &captured,
                &output_schema,
            ))
        }
    });
    let pipeline = match spawned {
        Ok(pipeline) => pipeline,
        Err(e) => return unavailable(format!("the evaluator pipeline did not start: {e}")),
    };
    join_evaluator_pipeline(pipeline, &started, &captured, &output_schema, &completion).await
}

/// Awaits the evaluator pipeline task `pipeline` and returns the outcome it
/// stamped.
///
/// A pipeline that panicked reached no outcome of its own, so the join
/// classifies the panic by `started` (see [`classify_evaluator_result`]) and
/// stamps it when it observes the panic.
async fn join_evaluator_pipeline(
    pipeline: tokio::task::JoinHandle<Stamped<EvaluatorOutcome>>,
    started: &AtomicBool,
    captured: &Mutex<Option<Value>>,
    output_schema: &Value,
    completion: &CaseCompletion<EvaluatorOutcome>,
) -> Stamped<EvaluatorOutcome> {
    match pipeline.await {
        Ok(stamped) => stamped,
        Err(e) => completion.finish(classify_evaluator_result(
            Err(e),
            started,
            captured,
            output_schema,
        )),
    }
}

/// Whether an evaluator input may be sent: within
/// `MAX_CHALLENGE_RESPONSE_BYTES`, valid against the outlet's input schema,
/// and hashable as canonical JSON.
fn evaluator_input_admissible(input: &Value, input_schema: &Value) -> bool {
    serde_json::to_vec(input).is_ok_and(|bytes| bytes.len() <= MAX_CHALLENGE_RESPONSE_BYTES)
        && validate_value_against_schema(input, input_schema).is_ok()
        && sha256_json(input).is_ok()
}

/// The evaluator pipeline's own timeout for the `remaining` budget, in
/// whole milliseconds, at least one.
///
/// Rounded up, so the pipeline's own timer never fires before the grading
/// deadline: a call cut short by the budget must reach `eval_case` at or
/// after the deadline, where it is expired.
fn pipeline_timeout_ms(remaining: Duration) -> u32 {
    let remaining_ms = remaining.as_millis().saturating_add(u128::from(
        !remaining.subsec_nanos().is_multiple_of(1_000_000),
    ));
    u32::try_from(remaining_ms).unwrap_or(u32::MAX).max(1)
}

/// Classifies an evaluator pipeline's result by the phase it failed in: see
/// [`invoke_evaluator_outlet`].
fn classify_evaluator_result(
    joined: Result<Result<Value, ContextError>, tokio::task::JoinError>,
    started: &AtomicBool,
    captured: &Mutex<Option<Value>>,
    output_schema: &Value,
) -> EvaluatorOutcome {
    let result = match joined {
        Ok(result) => result,
        // A pipeline that panicked before the handler started never ran the
        // evaluator; one that panicked after it reached no settled verdict.
        Err(e) if !started.load(Ordering::SeqCst) => {
            return EvaluatorOutcome::Unavailable(format!("the evaluator task failed: {e}"));
        }
        Err(_) => return EvaluatorOutcome::CaseFailed(EVALUATOR_FAILED_REASON.to_owned()),
    };
    match result {
        Ok(output) => parse_verdict(&output).map_or_else(
            || EvaluatorOutcome::CaseFailed(EVALUATOR_FAILED_REASON.to_owned()),
            |v| EvaluatorOutcome::Verdict {
                passed: v.passed,
                reason: v.reason,
            },
        ),
        Err(e) if !started.load(Ordering::SeqCst) => capacity_cause(&e).map_or_else(
            || EvaluatorOutcome::Unavailable(e.to_string()),
            |cause| EvaluatorOutcome::CapacityRefused {
                cause,
                reason: e.to_string(),
            },
        ),
        Err(e) => {
            let verdict_returned = captured
                .lock()
                .ok()
                .and_then(|slot| slot.clone())
                .is_some_and(|output| {
                    parse_verdict(&output).is_some()
                        && validate_value_against_schema(&output, output_schema).is_ok()
                        && sha256_json(&output).is_ok()
                });
            if verdict_returned {
                EvaluatorOutcome::Unavailable(format!(
                    "the evaluator returned a verdict and its settlement failed: {e}"
                ))
            } else {
                EvaluatorOutcome::CaseFailed(EVALUATOR_FAILED_REASON.to_owned())
            }
        }
    }
}

/// The capacity limit behind a reserve refusal, for an error raised before
/// the evaluator started; `None` for every other error, which is a fault.
///
/// The list is positive: the reserve's hard rate limit
/// ([`ContextError::RateLimited`]) and its budget refusal (an outlet error
/// with slug `economic.budget-exceeded`, raised for a missing budget, an
/// unpriceable call, and an exhausted one). A payment refusal, a spending
/// capability refusal, and an inactive context stay faults.
fn capacity_cause(error: &ContextError) -> Option<GradingCapacityCause> {
    match error {
        ContextError::RateLimited { .. } => Some(GradingCapacityCause::EvaluatorRateLimit),
        ContextError::Outlet(surface) if surface.slug == SLUG_ECONOMIC_BUDGET_EXCEEDED => {
            Some(GradingCapacityCause::EvaluatorBudget)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

/// The arguments of [`create_challenge`] a caller chooses.
#[derive(Debug, Clone)]
pub struct CreateChallenge {
    /// The challenger, an identity this instance hosts.
    pub verifier: DID,
    /// The subject.
    pub subject: DID,
    /// The capability URI under test, in canonical form.
    pub capability_uri: String,
    /// A JSON array of `TestCase`, with their answers.
    pub test_cases_json: String,
    /// `expires_at - created_at`, in `1..=MAX_CHALLENGE_WINDOW_SECS`.
    pub window_secs: u64,
    /// The context the challenge is administered in.
    pub context_id: String,
    /// Fewer retries or a longer cooldown than the definition's; a field
    /// left absent takes the definition's value.
    pub policy: PolicyPick,
    /// The context of the `CustomEval` evaluator outlets; required when a
    /// case is `CustomEval`.
    pub evaluator_context_id: Option<String>,
}

/// Builds a challenge and records it in the challenger's ledger (spec 07
/// §7.3.4 step 1).
///
/// The cases are the challenger-written test cases, and the returned request
/// is the one the ledger signed with the challenger's `#active` key through
/// `signer`.
///
/// Checks, in order: the signer is Ed25519 (before any custody call); the
/// cases parse; [`ChallengePolicy::resolve`] (the definition, the
/// ungradable standards, the policy limits); [`challenge_request_unsigned`]
/// (the parties, the suite rules, the minimum, the schema gate, the
/// window); every `CustomEval` outlet is registered in
/// `evaluator_context_id` and invocable by the challenger; then the ledger.
///
/// # Errors
///
/// - [`ChallengeOpError::Context`] when the signer is not Ed25519, the
///   supervisor has no clock, or the ledger cannot persist or sign.
/// - [`ChallengeOpError::MalformedJson`] when the cases do not parse.
/// - [`ChallengeOpError::Trust`] for every protocol and ledger refusal,
///   including [`TrustError::EvaluatorUnavailable`].
pub async fn create_challenge(
    sup: &Supervisor,
    signer: &CommandSigner,
    args: CreateChallenge,
    invoker: &SharedEvaluatorInvoker<'_>,
    defs: &dyn CapabilityDefinitionSource,
) -> Result<ChallengeRequest, ChallengeOpError> {
    signer.require_ed25519()?;
    let test_cases: Vec<TestCase> = decode!(JsonInput::TestCases, &args.test_cases_json)?;
    let policy = ChallengePolicy::resolve(defs, &args.capability_uri, args.policy)?;
    let evaluator_outlets: Vec<OutletId> = test_cases
        .iter()
        .filter_map(|case| match &case.expected {
            ExpectedOutput::CustomEval {
                evaluator_outlet_id,
            } => Some(evaluator_outlet_id.clone()),
            _ => None,
        })
        .collect();
    let verifier = args.verifier.clone();
    let (unsigned, answer_key) = challenge_request_unsigned(NewChallenge {
        verifier: args.verifier,
        subject: args.subject,
        test_cases,
        created_at: sup.now_secs()?,
        window_secs: args.window_secs,
        context_id: args.context_id,
        policy,
    })?;
    for outlet_id in &evaluator_outlets {
        let Some(evaluator_context_id) = args.evaluator_context_id.as_deref() else {
            return Err(TrustError::EvaluatorUnavailable {
                context_id: String::new(),
                outlet_id: outlet_id.clone(),
                reason: "a CustomEval case needs an evaluator context".to_owned(),
            }
            .into());
        };
        invoker
            .check_registered(evaluator_context_id, outlet_id, &verifier)
            .await?;
    }
    Ok(sup
        .dispatch_challenge_create(
            verifier.as_ref(),
            unsigned,
            answer_key,
            args.evaluator_context_id,
            signer.clone(),
        )
        .await?)
}

// ---------------------------------------------------------------------------
// Respond
// ---------------------------------------------------------------------------

/// Builds the subject's response to the signed request in `request_json`
/// from the outputs in `outputs_json`, and signs it with the subject's
/// `#active` key through `signer` (spec 07 §7.3.4 step 2).
///
/// `resolver` resolves the challenger's key to check the request
/// signature; its lookups block, so the check runs on a blocking thread.
///
/// # Errors
///
/// - [`ChallengeOpError::Context`] when the signer is not Ed25519 (before
///   any resolution or custody call), or the custody failure from signing.
/// - [`ChallengeOpError::Trust`] with `ResponseTooLarge` when the request
///   is larger than `MAX_CHALLENGE_RESPONSE_BYTES` or nested too deep.
/// - [`ChallengeOpError::MalformedJson`] naming the first argument that
///   does not decode.
/// - [`ChallengeOpError::Trust`] for every refusal of
///   [`challenge_response_unsigned`].
/// - [`ChallengeOpError::Blocking`] when the resolution task fails.
pub async fn respond_to_challenge<R>(
    signer: &CommandSigner,
    resolver: Arc<R>,
    subject: String,
    request_json: &str,
    outputs_json: &str,
    attempt: u32,
) -> Result<ChallengeResponse, ChallengeOpError>
where
    R: ActiveKeyResolver + Send + Sync + 'static,
{
    signer.require_ed25519()?;
    check_challenge_json_bounds(request_json.as_bytes())?;
    let request: ChallengeRequest = decode!(JsonInput::Challenge, request_json)?;
    let outputs: Vec<TestOutput> = decode!(JsonInput::Outputs, outputs_json)?;
    let unsigned = run_blocking_resolution(move |_scope| {
        challenge_response_unsigned(
            &request,
            &subject,
            attempt,
            outputs,
            resolver.as_ref(),
            &SystemClock,
        )
    })
    .await??;
    let signature = signer
        .sign_bounded_ed25519(&unsigned.signing_digest())
        .await?;
    Ok(unsigned.with_subject_signature(signature.to_vec()))
}

/// The composite counterpart of [`respond_to_challenge`], beside it with no
/// production caller until SCP-406 swaps the call site.
///
/// The request's composite signature verifies under the challenger's
/// current `#active` key, read from `verifier`, the challenger's resolved
/// key state. The response's preimage `P` is signed whole under
/// `SCP-ACTIVE-SIGNATURE-V1` through `signer`, never its digest `D_r`
/// (`09-security-model.md` §9.5, §9.7.1). `request_json` is a
/// [`CompositeChallengeRequest`](scp_protocol::trust::challenge_composite::CompositeChallengeRequest),
/// and the answer a
/// [`CompositeChallengeResponse`](scp_protocol::trust::challenge_composite::CompositeChallengeResponse)
/// carrying the 4,732-byte signature field; main's Ed25519
/// [`ChallengeRequest`] and [`ChallengeResponse`] stay with
/// [`respond_to_challenge`].
///
/// # Errors
///
/// - [`ChallengeOpError::Context`] with the custody failure from signing.
/// - [`ChallengeOpError::Trust`] with `ResponseTooLarge` for an oversized
///   request, and every refusal of
///   `scp_protocol::trust::challenge_composite::challenge_response_unsigned_composite`.
/// - [`ChallengeOpError::MalformedJson`] naming the first argument that
///   does not decode.
pub async fn respond_to_challenge_composite(
    signer: &scp_core::context::actor::composite_signer::CompositeCommandSigner,
    verifier: &scp_kel::ResolvedState,
    subject: &str,
    request_json: &str,
    outputs_json: &str,
    attempt: u32,
) -> Result<scp_protocol::trust::challenge_composite::CompositeChallengeResponse, ChallengeOpError>
{
    use scp_protocol::trust::challenge_composite::{
        CompositeChallengeRequest, CompositeChallengeResponse, challenge_response_preimage,
        challenge_response_unsigned_composite,
    };

    check_challenge_json_bounds(request_json.as_bytes())?;
    let request: CompositeChallengeRequest = decode!(JsonInput::Challenge, request_json)?;
    let outputs: Vec<TestOutput> = decode!(JsonInput::Outputs, outputs_json)?;
    let unsigned = challenge_response_unsigned_composite(
        &request,
        subject,
        attempt,
        outputs,
        verifier,
        std::time::SystemTime::now(),
        &SystemClock,
    )?;
    let preimage = challenge_response_preimage(unsigned.response())?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeChallengeResponse::new(
        unsigned.response().clone(),
        signature,
    ))
}

// ---------------------------------------------------------------------------
// Grade
// ---------------------------------------------------------------------------

/// A graded attempt, as [`grade_response`] returns it.
#[derive(Debug, Clone)]
pub struct GradeResult {
    /// The signed record.
    pub record: ChallengeVerification,
    /// The per-case results, never signed.
    pub reasons: Vec<CaseResult>,
    /// Why the record could not be written to the bridge's trust store,
    /// when it could not. The record is signed and the attempt is used
    /// either way.
    pub trust_store_error: Option<TrustStoreWriteError>,
}

/// A failed write of a graded record to the bridge's trust store, with the
/// code every other trust-store write failure reports
/// ([`TrustError::StoreError`] through [`trust_error_code`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustStoreWriteError {
    /// The bridge error code.
    pub code: &'static str,
    /// The message.
    pub message: String,
}

impl TrustStoreWriteError {
    fn from_store_error(e: &scp_core::store::StoreError) -> Self {
        let e = TrustError::StoreError {
            reason: format!("graded challenge record not written: {e}"),
        };
        Self {
            code: trust_error_code(&e),
            message: trust_error_message(&e),
        }
    }
}

/// Grades the subject's response in `response_json` to the request in
/// `request_json` and returns the record the challenger's ledger signed
/// (spec 07 §7.3.4 steps 3 and 4). `verifier` is the challenger.
///
/// Steps, in order:
/// 1. the signer is Ed25519, and the raw request and response each fit
///    [`check_challenge_json_bounds`];
/// 2. the request and response decode;
/// 3. the ledger holds the challenge with this request digest and subject,
///    and, once it is closed, an attempt graded from this response (read
///    only, before any resolution);
/// 4. [`authenticate_challenge_response`] on a blocking thread, so a forged
///    response takes no lease and records no fault;
/// 5. Begin: a resubmitted attempt returns its stored record and takes no
///    permit, otherwise the caller holds the grading lease;
/// 6. one of the challenger's grading permits; with none free, the lease is
///    released and the grading refused with `GradingCapacityExhausted`;
/// 7. the cases run one at a time within `CHALLENGE_GRADING_BUDGET_SECS`
///    for the whole attempt; a case the budget cuts off after its evaluator
///    started, and every later case, fails with `budget_exceeded`;
/// 8. a capacity refusal by an evaluator's reserve releases the lease and
///    refuses with `GradingCapacityExhausted`, recording nothing; a stored
///    schema the gate refuses, an unavailable evaluator, or a budget that
///    expired before the evaluator in progress started, is a fault, which
///    uses no attempt and restarts the cooldown; otherwise the ledger signs
///    the record and commits it;
/// 9. the record is written to `repo`, whose failure is returned as
///    [`GradeResult::trust_store_error`].
///
/// # Errors
///
/// - [`ChallengeOpError::Context`] when the signer is not Ed25519, or the
///   ledger cannot persist or sign.
/// - [`ChallengeOpError::MalformedJson`] naming the argument that does not
///   decode.
/// - [`ChallengeOpError::Trust`] for every protocol refusal, every ledger
///   refusal, and every recorded fault.
/// - [`ChallengeOpError::Blocking`] when the resolution task fails.
pub async fn grade_response<R, S>(
    grader: &Grader<'_, R>,
    repo: &Arc<ProtocolRepository<S>>,
    verifier: &DID,
    request_json: &str,
    response_json: &str,
) -> Result<GradeResult, ChallengeOpError>
where
    R: ActiveKeyResolver + Send + Sync + 'static,
    S: Storage + 'static,
{
    grade_response_within(
        grader,
        repo,
        verifier,
        (request_json, response_json),
        Duration::from_secs(CHALLENGE_GRADING_BUDGET_SECS),
    )
    .await
}

/// What a bridge grades with: the supervisor that holds the challenger's
/// ledger, the challenger's signer, the instance's DID resolver, and the
/// bridge's evaluator invoker.
pub struct Grader<'a, R> {
    /// The supervisor that holds the challenger's ledger.
    pub sup: &'a Supervisor,
    /// The challenger's `#active` key, which signs the record.
    pub signer: &'a CommandSigner,
    /// The instance's DID resolver, which authenticates the response.
    pub resolver: Arc<R>,
    /// The bridge's evaluator invoker, which runs `CustomEval` cases.
    pub invoker: &'a SharedEvaluatorInvoker<'a>,
}

/// [`grade_response`] with the grading budget as a parameter, so a test
/// can prove the budget is total per attempt without waiting a minute.
async fn grade_response_within<R, S>(
    grader: &Grader<'_, R>,
    repo: &Arc<ProtocolRepository<S>>,
    verifier: &DID,
    (request_json, response_json): (&str, &str),
    budget: Duration,
) -> Result<GradeResult, ChallengeOpError>
where
    R: ActiveKeyResolver + Send + Sync + 'static,
    S: Storage + 'static,
{
    let Grader {
        sup,
        signer,
        resolver,
        invoker,
    } = grader;
    let (sup, signer, invoker) = (*sup, *signer, *invoker);
    let resolver = Arc::clone(resolver);
    signer.require_ed25519()?;
    check_challenge_json_bounds(request_json.as_bytes())?;
    check_challenge_json_bounds(response_json.as_bytes())?;
    let request: ChallengeRequest = decode!(JsonInput::Challenge, request_json)?;
    let response: ChallengeResponse = decode!(JsonInput::Response, response_json)?;
    let challenger = verifier.as_ref();
    sup.dispatch_challenge_lookup(challenger, &request, &response)
        .await?;
    let auth = {
        let challenger = challenger.to_owned();
        run_blocking_resolution(move |_scope| {
            authenticate_challenge_response(request, response, &challenger, resolver.as_ref())
        })
        .await??
    };
    let auth = Arc::new(auth);
    let lease = match sup
        .dispatch_challenge_begin_grade(challenger, Arc::clone(&auth))
        .await?
    {
        BeginOutcome::Stored(stored) => return Ok(store_graded(repo, *stored).await),
        BeginOutcome::Lease(lease) => lease,
    };
    let permit = match sup.challenge_grading_permit(challenger).await {
        Ok(permit) => Arc::new(permit),
        Err(refusal) => {
            return Err(
                release_lease(sup, challenger, &auth, lease.lease_id, refusal.into()).await,
            );
        }
    };
    let deadline = crate::deadline::deadline_after(budget);
    let mut evaluated = CaseVerdicts::new(deadline);
    let run = async {
        let case_run = CaseRun {
            evaluator_context_id: lease.evaluator_context_id.as_deref(),
            challenger: verifier,
            invoker,
            permit: &permit,
        };
        evaluate_cases(&auth, &lease.answer_key, &case_run, &mut evaluated).await;
    };
    // On expiry every case after the in-flight one has no verdict, so
    // `grade` fails it with `budget_exceeded`; so does the in-flight case
    // when its evaluator started. An evaluator that had not started was
    // still in its reserve: challenger state, so a fault.
    //
    // The budget has one deadline, and each case's outcome carries the
    // instant it was reached. An outcome reached before the deadline keeps
    // its class whether the case loop or this timer observes it first; one
    // reached at or after it stops the run with the case in flight, and
    // the expiry rules decide it.
    if tokio::time::timeout_at(deadline, run).await.is_err() || evaluated.in_flight.is_some() {
        evaluated.expire_in_flight();
    }
    if let Some(cause) = evaluated.capacity.take() {
        let refusal = TrustError::GradingCapacityExhausted {
            challenger: challenger.to_owned(),
            cause,
        };
        return Err(release_lease(sup, challenger, &auth, lease.lease_id, refusal.into()).await);
    }
    if let Some(fault) = evaluated.fault.take() {
        sup.dispatch_challenge_fault(challenger, Arc::clone(&auth), lease.lease_id, fault.clone())
            .await?;
        return Err(fault.into());
    }
    let outcome = grade(
        &auth,
        &lease.answer_key,
        &evaluated.evals,
        &evaluated.schemas,
    );
    let committed = sup
        .dispatch_challenge_commit(challenger, auth, lease.lease_id, outcome, signer.clone())
        .await?;
    Ok(store_graded(repo, committed).await)
}

/// Releases the grading lease of a capacity refusal and returns `refusal`,
/// or the release's own error when the release fails: a lease that cannot
/// be released is reported, never dropped, and it lapses at its deadline.
async fn release_lease(
    sup: &Supervisor,
    challenger: &str,
    auth: &Arc<AuthenticatedResponse>,
    lease_id: u64,
    refusal: ChallengeOpError,
) -> ChallengeOpError {
    match sup
        .dispatch_challenge_release(challenger, Arc::clone(auth), lease_id)
        .await
    {
        Ok(()) => refusal,
        Err(release) => {
            tracing::error!(
                challenger,
                error = %release,
                refusal = %refusal,
                "grading lease not released after a capacity refusal"
            );
            release.into()
        }
    }
}

/// The verdicts gathered for one attempt, and what stopped it.
struct CaseVerdicts {
    /// The grading budget's deadline. Every outcome is classified against
    /// this one instant, the grading timer's, so no call site supplies its
    /// own.
    deadline: tokio::time::Instant,
    evals: BTreeMap<usize, CaseResult>,
    schemas: BTreeMap<usize, SchemaVerdict>,
    /// A challenger fault: `SchemaRejected` or `EvaluatorUnavailable`.
    fault: Option<TrustError>,
    /// A capacity refusal by an evaluator's reserve.
    capacity: Option<GradingCapacityCause>,
    /// The case in progress, cleared when its outcome, reached before the
    /// budget's deadline, is recorded.
    in_flight: Option<InFlight>,
}

/// The case in progress: its index and the check running it.
struct InFlight {
    index: usize,
    check: InFlightCheck,
}

/// The check running an in-flight case, and the slot its task records the
/// outcome in.
enum InFlightCheck {
    /// A `SchemaMatch` validation on the blocking pool.
    Schema(Arc<CaseCompletion<Result<SchemaVerdict, TrustError>>>),
    /// A `CustomEval` evaluator call, and whether its evaluator started.
    Eval {
        context_id: String,
        outlet_id: OutletId,
        started: Arc<AtomicBool>,
        completion: Arc<CaseCompletion<EvaluatorOutcome>>,
    },
}

impl CaseVerdicts {
    /// No verdicts yet, under a budget that ends at `deadline`.
    const fn new(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            evals: BTreeMap::new(),
            schemas: BTreeMap::new(),
            fault: None,
            capacity: None,
            in_flight: None,
        }
    }

    /// Applies a budget expiry to the case in flight (spec 07 §7.3.4
    /// step 3).
    ///
    /// An outcome its task reached before the deadline keeps its class, as
    /// if the case loop had recorded it. Otherwise the expiry rules decide:
    /// an evaluator that had not started is a fault; a started evaluator or
    /// a schema check leaves its case without a verdict, which `grade` fails
    /// with `budget_exceeded`.
    fn expire_in_flight(&mut self) {
        let Some(InFlight { index, check }) = self.in_flight.take() else {
            return;
        };
        let deadline = self.deadline;
        match check {
            InFlightCheck::Schema(completion) => {
                if let Some(done) = completion.read().filter(|d| d.completed_at() < deadline) {
                    let _ = apply_schema(index, done.into_value(), self);
                }
            }
            InFlightCheck::Eval {
                context_id,
                outlet_id,
                started,
                completion,
            } => {
                if let Some(done) = completion.read().filter(|d| d.completed_at() < deadline) {
                    let _ = apply_eval(index, done.into_value(), (&context_id, &outlet_id), self);
                } else if self.fault.is_none()
                    && self.capacity.is_none()
                    && !started.load(Ordering::SeqCst)
                {
                    self.fault = Some(TrustError::EvaluatorUnavailable {
                        context_id,
                        outlet_id,
                        reason: "the grading budget expired before the evaluator started"
                            .to_owned(),
                    });
                }
            }
        }
    }
}

/// How one attempt runs its evaluated cases: the evaluator context, the
/// challenger, the bridge's invoker, and the grading permit.
struct CaseRun<'a> {
    evaluator_context_id: Option<&'a str>,
    challenger: &'a DID,
    invoker: &'a SharedEvaluatorInvoker<'a>,
    permit: &'a Arc<OwnedSemaphorePermit>,
}

/// Validates `output` against a `SchemaMatch` case's schema on the blocking
/// pool, holding `permit`, and records the result in `completion` with the
/// instant the validation reached it.
///
/// A schema the gate refuses is a challenger fault; a validation that
/// panicked did not accept the output, and is stamped when the join
/// observes the panic.
async fn schema_case(
    permit: Arc<OwnedSemaphorePermit>,
    test_id: &str,
    schema: &Value,
    output: &Value,
    completion: Arc<CaseCompletion<Result<SchemaVerdict, TrustError>>>,
) -> Stamped<Result<SchemaVerdict, TrustError>> {
    let (id, schema, output) = (test_id.to_owned(), schema.clone(), output.clone());
    let task_completion = Arc::clone(&completion);
    let verdict = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let verdict = SchemaGate::admit(&id, &schema)
            .map(|validator| schema_verdict(&validator, &output))
            .map_err(|e| TrustError::SchemaRejected {
                test_id: id,
                reason: e.to_string(),
            });
        task_completion.finish(verdict)
    })
    .await;
    verdict.unwrap_or_else(|_| completion.finish(Ok(SchemaVerdict::Fail)))
}

/// Runs every `SchemaMatch` and `CustomEval` case of the attempt, one at a
/// time, filling `out`. It stops at the first fault.
async fn evaluate_cases(
    auth: &AuthenticatedResponse,
    answer_key: &scp_protocol::trust::AnswerKey,
    run: &CaseRun<'_>,
    out: &mut CaseVerdicts,
) {
    let cases = &auth.request().test_cases;
    let outputs = &auth.response().outputs;
    for (i, ((expected, case), output)) in answer_key
        .expected()
        .iter()
        .zip(cases)
        .zip(outputs)
        .enumerate()
    {
        let checked = matches!(
            expected,
            ExpectedOutput::SchemaMatch { .. } | ExpectedOutput::CustomEval { .. }
        );
        // A check never starts at or after the deadline: the budget expiry
        // fails this case and every later one with `budget_exceeded`.
        if checked && tokio::time::Instant::now() >= out.deadline {
            return;
        }
        match expected {
            ExpectedOutput::SchemaMatch { schema } => {
                let completion = Arc::new(CaseCompletion::default());
                out.in_flight = Some(InFlight {
                    index: i,
                    check: InFlightCheck::Schema(Arc::clone(&completion)),
                });
                let verdict = schema_case(
                    Arc::clone(run.permit),
                    &case.test_id,
                    schema,
                    &output.output,
                    completion,
                )
                .await;
                if record_schema(i, verdict, out).is_break() {
                    return;
                }
            }
            ExpectedOutput::CustomEval {
                evaluator_outlet_id,
            } => {
                if eval_case(i, case, &output.output, evaluator_outlet_id, run, out)
                    .await
                    .is_break()
                {
                    return;
                }
            }
            ExpectedOutput::ExactMatch { .. }
            | ExpectedOutput::ContainsAll { .. }
            | ExpectedOutput::ContainsNone { .. } => {}
        }
    }
}

/// Runs one `CustomEval` case through the invoker and records its verdict,
/// its fault or its capacity refusal in `out`. Breaks when the attempt
/// stops at this case.
async fn eval_case(
    i: usize,
    case: &scp_protocol::trust::ChallengeCase,
    output: &Value,
    evaluator_outlet_id: &OutletId,
    run: &CaseRun<'_>,
    out: &mut CaseVerdicts,
) -> ControlFlow<()> {
    let CaseRun {
        evaluator_context_id,
        challenger,
        invoker,
        permit,
    } = *run;
    let Some(context_id) = evaluator_context_id else {
        out.fault = Some(TrustError::EvaluatorUnavailable {
            context_id: String::new(),
            outlet_id: evaluator_outlet_id.clone(),
            reason: "the challenge names no evaluator context".to_owned(),
        });
        return ControlFlow::Break(());
    };
    let input = serde_json::json!({
        "case": {
            "test_id": case.test_id,
            "input": case.input,
            "category": case.category,
            "weight": case.weight,
        },
        "output": output,
    });
    let remaining = out
        .deadline
        .saturating_duration_since(tokio::time::Instant::now());
    let started = Arc::new(AtomicBool::new(false));
    let completion = Arc::new(CaseCompletion::default());
    out.in_flight = Some(InFlight {
        index: i,
        check: InFlightCheck::Eval {
            context_id: context_id.to_owned(),
            outlet_id: evaluator_outlet_id.clone(),
            started: Arc::clone(&started),
            completion: Arc::clone(&completion),
        },
    });
    let outcome = invoker
        .invoke(EvaluatorCall {
            evaluator_context_id: context_id,
            outlet_id: evaluator_outlet_id,
            challenger,
            input,
            remaining,
            permit: Arc::clone(permit),
            started,
            completion,
        })
        .await;
    record_eval(i, outcome, (context_id, evaluator_outlet_id), out)
}

/// Records one `SchemaMatch` result in `out` by the instant it was
/// reached; breaks when the attempt stops at this case.
///
/// A result reached at or after the deadline stops the run with the case in
/// flight, and the grader expires it: the schema check had started, so the
/// case and every later one fail with `budget_exceeded`. One reached before
/// it keeps its class (see [`apply_schema`]).
fn record_schema(
    i: usize,
    verdict: Stamped<Result<SchemaVerdict, TrustError>>,
    out: &mut CaseVerdicts,
) -> ControlFlow<()> {
    if verdict.completed_at() >= out.deadline {
        return ControlFlow::Break(());
    }
    out.in_flight = None;
    apply_schema(i, verdict.into_value(), out)
}

/// Records a `SchemaMatch` result reached before the deadline: a refused
/// stored schema is the challenger's fault and stops the attempt; a verdict
/// is the case's.
fn apply_schema(
    i: usize,
    verdict: Result<SchemaVerdict, TrustError>,
    out: &mut CaseVerdicts,
) -> ControlFlow<()> {
    match verdict {
        Err(fault) => {
            out.fault = Some(fault);
            ControlFlow::Break(())
        }
        Ok(verdict) => {
            out.schemas.insert(i, verdict);
            ControlFlow::Continue(())
        }
    }
}

/// Records one `CustomEval` outcome in `out` by the instant it was
/// reached; breaks when the attempt stops at this case. `evaluator` is the
/// evaluator context and outlet.
///
/// An outcome reached at or after the deadline is a budget expiry: the
/// in-flight marker stays set, the run stops, and the grader expires the
/// call by whether its evaluator started. One reached before it keeps its
/// class (see [`apply_eval`]).
fn record_eval(
    i: usize,
    outcome: Stamped<EvaluatorOutcome>,
    evaluator: (&str, &OutletId),
    out: &mut CaseVerdicts,
) -> ControlFlow<()> {
    if outcome.completed_at() >= out.deadline {
        return ControlFlow::Break(());
    }
    out.in_flight = None;
    apply_eval(i, outcome.into_value(), evaluator, out)
}

/// Records a `CustomEval` outcome reached before the deadline by its class:
/// a capacity refusal is no fault and uses no attempt, an unavailable
/// evaluator is the challenger's fault, and a verdict or a failed case is
/// the case's.
fn apply_eval(
    i: usize,
    outcome: EvaluatorOutcome,
    (context_id, evaluator_outlet_id): (&str, &OutletId),
    out: &mut CaseVerdicts,
) -> ControlFlow<()> {
    match outcome {
        EvaluatorOutcome::CapacityRefused { cause, reason } => {
            tracing::info!(
                context_id,
                outlet_id = %evaluator_outlet_id,
                %cause,
                reason,
                "evaluator reserve refused the call for capacity"
            );
            out.capacity = Some(cause);
            ControlFlow::Break(())
        }
        EvaluatorOutcome::Unavailable(reason) => {
            out.fault = Some(TrustError::EvaluatorUnavailable {
                context_id: context_id.to_owned(),
                outlet_id: evaluator_outlet_id.clone(),
                reason,
            });
            ControlFlow::Break(())
        }
        EvaluatorOutcome::Verdict { passed, reason } => {
            out.evals.insert(
                i,
                CaseResult {
                    passed,
                    reason: Some(reason),
                },
            );
            ControlFlow::Continue(())
        }
        EvaluatorOutcome::CaseFailed(reason) => {
            out.evals.insert(
                i,
                CaseResult {
                    passed: false,
                    reason: Some(reason),
                },
            );
            ControlFlow::Continue(())
        }
    }
}

/// Writes a graded attempt's record to the bridge's trust store. A write
/// failure is logged and returned, never raised: the record is signed and
/// the attempt used either way, and a resubmit writes it again.
async fn store_graded<S: Storage + 'static>(
    repo: &Arc<ProtocolRepository<S>>,
    graded: GradedAttempt,
) -> GradeResult {
    let GradedAttempt { record, reasons } = graded;
    let trust_store_error = repo
        .store_trust_challenge_result(&record.context_id, &record)
        .await
        .err()
        .map(|e| {
            tracing::warn!(
                verification_id = %hex::encode(record.verification_id),
                error = %e,
                "graded challenge record not written to the trust store"
            );
            TrustStoreWriteError::from_store_error(&e)
        });
    GradeResult {
        record,
        reasons,
        trust_store_error,
    }
}

// ---------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------

/// Checks the agent `subject_did` against the live capability requirements
/// of `context_id` (spec 07 §7.3.4.4), as context governance set them.
///
/// Each record is verified against its challenger's `#active` key through
/// `resolver`; with none, a supplied record fails closed with
/// [`AdmissionError::VerificationUnavailable`].
///
/// # Errors
///
/// - [`ChallengeOpError::MalformedJson`] naming the argument that does not
///   decode.
/// - [`ChallengeOpError::Context`] when the context's requirements cannot
///   be read: an unknown, crashed, poisoned or busy context never reads as
///   an empty list.
/// - [`ChallengeOpError::Admission`] when the agent does not meet them.
/// - [`ChallengeOpError::Blocking`] when the resolution task fails.
pub async fn check_capability_requirements(
    sup: &Supervisor,
    resolver: Option<Arc<IdentityBackedDidResolver>>,
    context_id: String,
    subject_did: String,
    agent_capabilities_json: &str,
    challenge_verifications_json: &str,
) -> Result<(), ChallengeOpError> {
    let capabilities: Vec<CapabilityUri> =
        decode!(JsonInput::AgentCapabilities, agent_capabilities_json)?;
    let records: ChallengeVerifications = decode!(
        JsonInput::ChallengeVerifications,
        challenge_verifications_json
    )?;
    let requirements = sup.capability_requirements_checked(&context_id).await?;
    run_blocking_resolution(move |scope| {
        scp_protocol::trust::check_capability_requirements(
            &requirements,
            &capabilities,
            &records,
            &AdmissionCheck {
                context_id: &context_id,
                subject_did: &subject_did,
                resolver: instance_active_key_resolver(scope, resolver.as_ref()),
                // The instance holds no other definition source: the
                // protocol rows of spec 07 §7.3.4.3 are the only definitions
                // any party can obtain until a definer fetch path ships, and
                // an identifier-scoped URI fails closed with
                // `CapabilityDefinitionUnavailable` rather than reading as a
                // default. Create grades against the same source.
                definitions: &ProtocolOnlyDefinitions,
                clock: &SystemClock,
            },
        )
    })
    .await??;
    Ok(())
}

#[cfg(test)]
#[path = "challenge_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "challenge_composite_tests.rs"]
mod composite_tests;
