//! The refusal every bridge gives for an outlet that has no handler.
//!
//! An outlet registration is metadata. The code that answers an invocation is
//! a handler attached separately, so an outlet can be registered and still have
//! nothing to run. Answering such an invocation with a success value would
//! report work that was not done (persistence spec §17.17, `sdk-common.md`
//! §Stub and Placeholder Policy), so every invocation path refuses it.

use crate::error_codes::OUTLET_6036;

/// Returns `handler`, or the refusal for an outlet that has none.
///
/// Call it before the invocation UCAN is validated, because validation records
/// the token's nonce and a refused call must not spend the token. The refusal
/// is the `(code, message)` pair each bridge wraps in its own error type.
///
/// # Errors
///
/// Returns [`OUTLET_6036`] and a message naming the outlet and the context when
/// `handler` is `None`.
pub fn require_handler<H>(
    handler: Option<H>,
    outlet_id: &str,
    context_id: &str,
) -> Result<H, (&'static str, String)> {
    handler.ok_or_else(|| {
        (
            OUTLET_6036,
            format!("outlet '{outlet_id}' in context '{context_id}' has no registered handler"),
        )
    })
}
