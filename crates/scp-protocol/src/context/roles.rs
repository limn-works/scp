//! Capability ceiling, role definitions, and role assignment for SCP contexts.
//!
//! This module implements the UCAN-based capability model from ADR-009 in
//! `.docs/adrs/phase-2.md`. Every action in a context requires a valid UCAN
//! capability token. The capability ceiling bounds the maximum set of operations
//! possible in a context, and roles define subsets of the ceiling that specific
//! agents can exercise.
//!
//! # Types
//!
//! - [`Capability`] -- Enumeration of all protocol-defined capabilities.
//! - [`CapabilityCeiling`] -- Immutable set of capabilities declared at context
//!   creation.
//! - [`RoleDefinition`] -- Named role mapping to a capability subset.
//! - [`UcanToken`] -- Lightweight UCAN token representation minted at role
//!   assignment and signer grant (spec §7.2.1). See the type docs for why it
//!   carries no per-token signature.
//! - [`ContextRoleState`] -- A context's roles, assignments, signer grants,
//!   suspensions, and ceiling, from which every capability answer is derived
//!   (spec §7.2.2).
//! - [`RoleError`] -- Error type for role and capability operations.
//!
//! # Built-in Roles
//!
//! Built-in roles are always available in every context:
//! - `admin` -- all capabilities in the ceiling.
//! - `moderator` -- `MessagesRead`, `MessagesWrite`, `OutletQueryAll`,
//!   `OutletCallAll`, `MemberRemove`, `GovernancePropose` (§5.9 elected
//!   moderators).
//! - `member` -- `MessagesRead`, `MessagesWrite`, `OutletQueryAll`,
//!   `OutletCallAll`.
//! - `observer` -- `MessagesRead` only.
//!
//! Broadcast-specific roles:
//! - `author` -- `MessagesWrite`, `MessagesRead`, `OutletQueryAll`,
//!   `OutletCallAll`.
//! - `subscriber` -- `MessagesRead` only.
//!
//! Custom roles are defined at context creation with arbitrary capability
//! subsets of the ceiling.
//!
//! See ADR-009 in `.docs/adrs/phase-2.md` for the full specification.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use scp_clock::Clock;

use super::ContextError;
use super::governance::{GovernanceModelConfig, GovernancePolicyError};
use super::params::{CeilingPolicy, ContextMode, ContextParams};
use crate::crypto::ucan::nonce::generate_nonce;

// ---------------------------------------------------------------------------
// OutletId
// ---------------------------------------------------------------------------

/// Identifier for an outlet registered within a context.
///
/// This is a simple string type alias. The full `OutletRegistrationTerms` type is
/// defined in `params.rs`; this type identifies a specific outlet for
/// capability scoping (e.g., `OutletCall(outlet_id)`, `OutletQuery(outlet_id)`).
pub type OutletId = String;

// ---------------------------------------------------------------------------
// Capability
// ---------------------------------------------------------------------------

/// A single protocol-defined capability within an SCP context.
///
/// Capabilities define the atomic operations a participant can perform.
/// Every action in a context requires a valid UCAN token scoped to the
/// corresponding capability. Capabilities are mode-agnostic: `MessagesRead`
/// and `MessagesWrite` apply to both Encrypted and Broadcast context modes.
///
/// See ADR-009 acceptance criterion 1 and spec sections 5.3, 5.5, 7.2.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub enum Capability {
    /// Read messages in the context.
    MessagesRead,
    /// Write (send) messages in the context.
    MessagesWrite,
    /// Invoke a specific registered Query (read-only) outlet, identified by
    /// [`OutletId`] (§5.4.2).
    OutletQuery(OutletId),
    /// Invoke any registered Query outlet in the context (§5.4.2).
    OutletQueryAll,
    /// Invoke a specific registered Action (mutating) outlet, identified by
    /// [`OutletId`] (§5.4.2).
    OutletCall(OutletId),
    /// Invoke any registered Action outlet in the context (§5.4.2).
    OutletCallAll,
    /// Register new outlets in the context.
    OutletRegister,
    /// Invite new members to the context.
    MemberInvite,
    /// Remove members from the context.
    MemberRemove,
    /// Assign roles to members.
    RoleAssign,
    /// Propose governance actions.
    GovernancePropose,
    /// Vote on governance proposals.
    GovernanceVote,
    /// Close the context.
    ContextClose,
    /// Create child contexts with this context as parent (spec section 5.13).
    ChildContextCreate,
    /// Cross-context outlet interface exposure (spec section 6.2).
    OutletInterface,
    /// Real-time voice communication via delegated media transport (spec section 10.9.1).
    MediaVoice,
    /// Real-time video communication via delegated media transport (spec section 10.9.1).
    MediaVideo,
    /// Screen sharing via delegated media transport (spec section 10.9.1).
    MediaScreenShare,
    /// Ban a member from the context, revoking all access permanently (spec section 5.3).
    /// Gates the `Revoke` governance action.
    MemberBan,
    /// Edit context operational metadata (spec section 5.7, §5.3.1).
    MetadataEdit,
    /// Context-specific custom capability.
    Custom(String),
}

/// Validates an outlet-stem suffix against §5.4.2.1 step 2.
///
/// Returns `Some(suffix.to_owned())` if `suffix` matches the regex
/// `^[a-z0-9_-]{1,128}$`. Returns `None` for the empty string, suffixes
/// longer than 128 bytes, suffixes containing characters outside
/// `[a-z0-9_-]` (uppercase, colons, dots, etc.), or any other shape.
///
/// The wildcard `*` is NOT handled here — exact-name match handles it.
/// This helper is for the parameterized `outlet_query:{id}` /
/// `outlet_call:{id}` form only.
///
/// # Spec reference
///
/// `.docs/specs/05-contexts.md` §5.4.2.1 UCAN Capability Stem Parser
/// (step 2: opaque suffix with `outlet_id` validation). Identical bounds
/// must apply across every bridge per the parser-differential guard.
fn parse_outlet_suffix(suffix: &str) -> Option<String> {
    is_outlet_id(suffix).then(|| suffix.to_owned())
}

/// Whether `outlet_id` matches `^[a-z0-9_-]{1,128}$`, the one `outlet_id`
/// grammar (§5.4.1, §5.4.2.1 step 2): a capability's suffix and a
/// registration's `outlet_id` both read it.
pub(crate) fn is_outlet_id(outlet_id: &str) -> bool {
    // Length in bytes: every accepted character is one byte in UTF-8, so
    // `len()` matches the regex's `{1,128}` quantifier.
    (1..=MAX_OUTLET_ID_LENGTH).contains(&outlet_id.len())
        && outlet_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl Capability {
    /// Creates a capability from a string name, applying strict validation
    /// for parameterized stems.
    ///
    /// Returns `None` if the input fails the §5.4.2.1 two-step parser for
    /// the `outlet_query:` / `outlet_call:` stems (or their SDK-facing
    /// `outlet:query:` / `outlet:call:` aliases), if it uses the deleted
    /// `outlet:invoke:` / `outlet_invoke:` stem (hard break per ADR-049 §1
    /// and SCP-OUT-014), or if it parses any pre-rename `tool:invoke:` /
    /// `tool_invoke:` legacy form. Otherwise returns `Some(capability)`.
    ///
    /// # Recognized exact names
    ///
    /// User-facing colon form (spec §5.3.1 table): `"messages:read"`,
    /// `"messages:write"`, `"outlet:query:*"`, `"outlet:call:*"`,
    /// `"outlet:register"`, `"member:invite"`, `"member:remove"`,
    /// `"role:assign"`, `"governance:propose"`, `"governance:vote"`,
    /// `"context:close"`, `"context:child:create"`, `"outlet:interface"`,
    /// `"media:voice"`, `"media:video"`, `"media:screen_share"`,
    /// `"member:ban"`, `"metadata:edit"`.
    ///
    /// It ALSO recognizes the **UCAN wire form** (the `{resource}:{action}`
    /// output of [`ucan_capability_name`](Self::ucan_capability_name), §7.3.4)
    /// for the multi-segment built-ins whose spelling differs from colon form:
    /// `"outlet_query:*"` (== `OutletQueryAll`), `"outlet_call:*"`
    /// (== `OutletCallAll`), and `"context_child:create"` (== `ChildContextCreate`).
    /// Recognizing these is what lets a
    /// context's STORED ceiling (kept in canonical UCAN form) round-trip back to
    /// the proper built-in enum.
    ///
    /// # Parameterized prefixes (strict — §5.4.2.1)
    ///
    /// - `"outlet:query:{id}"` and `"outlet_query:{id}"` parse as
    ///   [`OutletQuery(id)`](Self::OutletQuery).
    /// - `"outlet:call:{id}"` and `"outlet_call:{id}"` parse as
    ///   [`OutletCall(id)`](Self::OutletCall).
    ///
    /// The suffix after the stem prefix must be the literal wildcard `*` or
    /// match the regex `^[a-z0-9_-]{1,128}$`. Suffixes that contain a colon
    /// (`outlet_query:call:foo`), are empty (`outlet_query:`), use uppercase
    /// (`outlet_query:FOO`), or exceed the 128-byte length bound all return
    /// `None`. This is the parser-differential guard required by spec
    /// §5.4.2.1 step 2.
    ///
    /// # Custom prefix
    ///
    /// Names starting with `"custom:"` parse as `Custom(remainder)`. Anything
    /// else (with no recognized prefix) maps to `Custom(name)`.
    ///
    /// # Hard-break prefixes (always `None`)
    ///
    /// - `"outlet:invoke:..."` / `"outlet_invoke:..."` — deleted in
    ///   SCP-OUT-014 (no transitional alias, ADR-049 §1).
    /// - `"tool:invoke:..."` / `"tool_invoke:..."` — pre-rename legacy form
    ///   removed in SCP-OUT-002 (no transitional alias).
    /// - `"tool:register"`, `"tool:interface"` — pre-rename legacy form.
    ///
    /// [`name`](Self::name) and [`Display`](std::fmt::Display) always emit the
    /// canonical colon form, so `new(name())` and `new(to_string())` round-trip.
    #[must_use]
    pub fn new(name: impl AsRef<str>) -> Option<Self> {
        let n = name.as_ref();
        // Hard-break forms must NEVER parse — checked before any prefix
        // splitting so a `outlet_invoke:foo` cannot reach the Custom
        // catch-all below (ADR-049 §1, SCP-OUT-014).
        if n.starts_with("outlet:invoke:") || n.starts_with("outlet_invoke:") {
            return None;
        }
        if n.starts_with("tool:invoke:") || n.starts_with("tool_invoke:") {
            return None;
        }
        if matches!(
            n,
            "tool:register" | "tool:interface" | "tool_register" | "tool_interface"
        ) {
            return None;
        }

        match n {
            // Built-in categories. Each arm lists the user-facing colon spelling
            // (spec §5.3.1 table) AND, for the multi-segment built-ins, the
            // equivalent UCAN wire spelling (the underscore-joined-resource output
            // of `ucan_capability_name`, §7.3.4) — the two spellings of the SAME
            // enumerated category. No valid custom collides: the custom grammar is
            // kebab-only (no `_` in the resource, §5.3.1.1).
            "messages:read" => Some(Self::MessagesRead),
            "messages:write" => Some(Self::MessagesWrite),
            "outlet:query:*" | "outlet_query:*" => Some(Self::OutletQueryAll),
            "outlet:call:*" | "outlet_call:*" => Some(Self::OutletCallAll),
            "outlet:register" => Some(Self::OutletRegister),
            "member:invite" => Some(Self::MemberInvite),
            "member:remove" => Some(Self::MemberRemove),
            "role:assign" => Some(Self::RoleAssign),
            "governance:propose" => Some(Self::GovernancePropose),
            "governance:vote" => Some(Self::GovernanceVote),
            "context:close" => Some(Self::ContextClose),
            "context:child:create" | "context_child:create" => Some(Self::ChildContextCreate),
            "outlet:interface" => Some(Self::OutletInterface),
            "media:voice" => Some(Self::MediaVoice),
            "media:video" => Some(Self::MediaVideo),
            "media:screen_share" => Some(Self::MediaScreenShare),
            "member:ban" => Some(Self::MemberBan),
            "metadata:edit" => Some(Self::MetadataEdit),
            // Strict §5.4.2.1 parser for the four valid outlet-stem prefixes.
            // The wildcard `*` form is matched as an exact name above; the
            // remaining suffix must satisfy `parse_outlet_suffix`. Invalid
            // suffixes return `None` rather than falling back to Custom —
            // this is what distinguishes `outlet_query:call:foo` (parser-
            // differential rejection) from a Custom capability.
            _ if n.starts_with("outlet:query:") => {
                parse_outlet_suffix(&n["outlet:query:".len()..]).map(Self::OutletQuery)
            }
            _ if n.starts_with("outlet_query:") => {
                parse_outlet_suffix(&n["outlet_query:".len()..]).map(Self::OutletQuery)
            }
            _ if n.starts_with("outlet:call:") => {
                parse_outlet_suffix(&n["outlet:call:".len()..]).map(Self::OutletCall)
            }
            _ if n.starts_with("outlet_call:") => {
                parse_outlet_suffix(&n["outlet_call:".len()..]).map(Self::OutletCall)
            }
            // Custom prefix and bare custom names. The Custom catch-all is
            // unreachable for outlet-stem inputs because the four prefixes
            // above (and the hard-break checks at the top) already cover
            // every `outlet:` / `outlet_` shape.
            _ => Some(n.strip_prefix("custom:").map_or_else(
                || Self::Custom(n.to_owned()),
                |custom_name| Self::Custom(custom_name.to_owned()),
            )),
        }
    }

    /// The capability's colon form of the §5.3.1 table and the §5.3.1.1
    /// grammar: the one form every hash, wire and signed-bytes path writes
    /// (`05-contexts.md` §5.13.3 rule 4, §5.4.1 `declared_capabilities`).
    ///
    /// For [`OutletQuery`](Self::OutletQuery) and [`OutletCall`](Self::OutletCall)
    /// variants, includes the outlet ID (e.g. `"outlet:query:my_outlet"`,
    /// `"outlet:call:my_outlet"`). For [`Custom`](Self::Custom) variants,
    /// returns the `{resource}:{action}` name itself (e.g. `"payments:read"`,
    /// not `"custom:payments:read"`).
    ///
    /// **Note:** This differs from [`Display`](std::fmt::Display) for Custom
    /// variants — Display prefixes `"custom:"` for disambiguation in logs, and
    /// no hash, wire or signed path reads it. Both `new(name())` and
    /// `new(to_string())` roundtrip correctly.
    #[must_use]
    pub fn name(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::MessagesRead => std::borrow::Cow::Borrowed("messages:read"),
            Self::MessagesWrite => std::borrow::Cow::Borrowed("messages:write"),
            Self::OutletQuery(id) => std::borrow::Cow::Owned(format!("outlet:query:{id}")),
            Self::OutletQueryAll => std::borrow::Cow::Borrowed("outlet:query:*"),
            Self::OutletCall(id) => std::borrow::Cow::Owned(format!("outlet:call:{id}")),
            Self::OutletCallAll => std::borrow::Cow::Borrowed("outlet:call:*"),
            Self::OutletRegister => std::borrow::Cow::Borrowed("outlet:register"),
            Self::MemberInvite => std::borrow::Cow::Borrowed("member:invite"),
            Self::MemberRemove => std::borrow::Cow::Borrowed("member:remove"),
            Self::RoleAssign => std::borrow::Cow::Borrowed("role:assign"),
            Self::GovernancePropose => std::borrow::Cow::Borrowed("governance:propose"),
            Self::GovernanceVote => std::borrow::Cow::Borrowed("governance:vote"),
            Self::ContextClose => std::borrow::Cow::Borrowed("context:close"),
            Self::ChildContextCreate => std::borrow::Cow::Borrowed("context:child:create"),
            Self::OutletInterface => std::borrow::Cow::Borrowed("outlet:interface"),
            Self::MediaVoice => std::borrow::Cow::Borrowed("media:voice"),
            Self::MediaVideo => std::borrow::Cow::Borrowed("media:video"),
            Self::MediaScreenShare => std::borrow::Cow::Borrowed("media:screen_share"),
            Self::MemberBan => std::borrow::Cow::Borrowed("member:ban"),
            Self::MetadataEdit => std::borrow::Cow::Borrowed("metadata:edit"),
            Self::Custom(name) => std::borrow::Cow::Borrowed(name.as_str()),
        }
    }

    /// Returns the `(resource, action)` pair for UCAN capability URIs.
    ///
    /// The canonical user-facing format uses colons (e.g., `"outlet:call:*"`),
    /// but UCAN URIs use `{resource}:{action}` where `resource` is a single
    /// underscore-joined token. This method bridges the two formats:
    ///
    /// - `outlet:query:*`          -> `("outlet_query", "*")`
    /// - `outlet:query:calculator` -> `("outlet_query", "calculator")`
    /// - `outlet:call:*`           -> `("outlet_call", "*")`
    /// - `outlet:call:calculator`  -> `("outlet_call", "calculator")`
    /// - `context:child:create`    -> `("context_child", "create")`
    /// - `messages:write`          -> `("messages", "write")`
    /// - `context:close`           -> `("context", "close")`
    /// - `role:assign`             -> `("role", "assign")`
    ///
    /// The returned strings are suitable for constructing
    /// [`CapabilityUri`](crate::crypto::ucan::capability::CapabilityUri) values
    /// and for building ceiling string sets (`{resource}:{action}`).
    ///
    /// See §5.4.2.1 for the outlet stem parser semantics.
    #[must_use]
    pub fn ucan_resource_action(&self) -> (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>) {
        match self {
            Self::MessagesRead => (
                std::borrow::Cow::Borrowed("messages"),
                std::borrow::Cow::Borrowed("read"),
            ),
            Self::MessagesWrite => (
                std::borrow::Cow::Borrowed("messages"),
                std::borrow::Cow::Borrowed("write"),
            ),
            Self::OutletQuery(id) => (
                std::borrow::Cow::Borrowed("outlet_query"),
                std::borrow::Cow::Borrowed(id.as_str()),
            ),
            Self::OutletQueryAll => (
                std::borrow::Cow::Borrowed("outlet_query"),
                std::borrow::Cow::Borrowed("*"),
            ),
            Self::OutletCall(id) => (
                std::borrow::Cow::Borrowed("outlet_call"),
                std::borrow::Cow::Borrowed(id.as_str()),
            ),
            Self::OutletCallAll => (
                std::borrow::Cow::Borrowed("outlet_call"),
                std::borrow::Cow::Borrowed("*"),
            ),
            Self::OutletRegister => (
                std::borrow::Cow::Borrowed("outlet"),
                std::borrow::Cow::Borrowed("register"),
            ),
            Self::MemberInvite => (
                std::borrow::Cow::Borrowed("member"),
                std::borrow::Cow::Borrowed("invite"),
            ),
            Self::MemberRemove => (
                std::borrow::Cow::Borrowed("member"),
                std::borrow::Cow::Borrowed("remove"),
            ),
            Self::RoleAssign => (
                std::borrow::Cow::Borrowed("role"),
                std::borrow::Cow::Borrowed("assign"),
            ),
            Self::GovernancePropose => (
                std::borrow::Cow::Borrowed("governance"),
                std::borrow::Cow::Borrowed("propose"),
            ),
            Self::GovernanceVote => (
                std::borrow::Cow::Borrowed("governance"),
                std::borrow::Cow::Borrowed("vote"),
            ),
            Self::ContextClose => (
                std::borrow::Cow::Borrowed("context"),
                std::borrow::Cow::Borrowed("close"),
            ),
            Self::ChildContextCreate => (
                std::borrow::Cow::Borrowed("context_child"),
                std::borrow::Cow::Borrowed("create"),
            ),
            Self::OutletInterface => (
                std::borrow::Cow::Borrowed("outlet"),
                std::borrow::Cow::Borrowed("interface"),
            ),
            Self::MediaVoice => (
                std::borrow::Cow::Borrowed("media"),
                std::borrow::Cow::Borrowed("voice"),
            ),
            Self::MediaVideo => (
                std::borrow::Cow::Borrowed("media"),
                std::borrow::Cow::Borrowed("video"),
            ),
            Self::MediaScreenShare => (
                std::borrow::Cow::Borrowed("media"),
                std::borrow::Cow::Borrowed("screen_share"),
            ),
            Self::MemberBan => (
                std::borrow::Cow::Borrowed("member"),
                std::borrow::Cow::Borrowed("ban"),
            ),
            Self::MetadataEdit => (
                std::borrow::Cow::Borrowed("metadata"),
                std::borrow::Cow::Borrowed("edit"),
            ),
            Self::Custom(name) => {
                // Custom capabilities use the `{resource}:{action}` form. Split on
                // the last colon to separate resource from action.
                if let Some((resource, action)) = name.rsplit_once(':') {
                    (
                        std::borrow::Cow::Owned(resource.replace(':', "_")),
                        std::borrow::Cow::Borrowed(action),
                    )
                } else {
                    // No colon. Well-formed ceiling entries are validated at
                    // context creation (`validate_ceiling_entry`, spec §5.3.1.1),
                    // so a no-colon custom can NEVER reach this point as a stored
                    // ceiling entry — it is rejected up front with
                    // `InvalidCeilingCategory`. This branch therefore never
                    // synthesizes the silent `name → name:*` wildcard that
                    // previously widened a no-colon custom: a defensive fallback
                    // maps the whole token to BOTH resource and action (a
                    // concrete, non-wildcard `name:name`), so even if a no-colon
                    // custom is constructed directly (e.g. in a test or via the
                    // raw enum), it can match only that one exact capability and
                    // can never grant `name:*`.
                    (
                        std::borrow::Cow::Borrowed(name.as_str()),
                        std::borrow::Cow::Borrowed(name.as_str()),
                    )
                }
            }
        }
    }

    /// Whether this capability covers `other` under the relation the
    /// capability ceiling grants by (§5.3.1): the two are equal, or this is
    /// the `{resource}:*` wildcard of `other`'s resource, so `outlet:call:*`
    /// covers `outlet:call:treasury` and `payments:*` covers
    /// `payments:refund`. The relation compares UCAN resource and action
    /// (§7.3.4), the form [`CapabilityUri::is_within_ceiling`](crate::crypto::ucan::capability::CapabilityUri::is_within_ceiling)
    /// reads.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        let (resource, action) = self.ucan_resource_action();
        let (other_resource, other_action) = other.ucan_resource_action();
        resource == other_resource && (action == other_action || action == "*")
    }

    /// Returns the UCAN capability name string in `{resource}:{action}` format.
    ///
    /// This is the format used in capability ceiling sets and
    /// [`CapabilityUri::capability_name()`](crate::crypto::ucan::capability::CapabilityUri::capability_name).
    /// Unlike [`name()`](Self::name) which returns the canonical user-facing
    /// colon format, this returns the UCAN-internal format with underscores
    /// for multi-segment resources.
    ///
    /// # Examples
    ///
    /// ```
    /// use scp_protocol::context::roles::Capability;
    ///
    /// assert_eq!(Capability::OutletCallAll.ucan_capability_name(), "outlet_call:*");
    /// assert_eq!(Capability::OutletQueryAll.ucan_capability_name(), "outlet_query:*");
    /// assert_eq!(Capability::MessagesWrite.ucan_capability_name(), "messages:write");
    /// assert_eq!(Capability::ChildContextCreate.ucan_capability_name(), "context_child:create");
    /// ```
    #[must_use]
    pub fn ucan_capability_name(&self) -> String {
        let (resource, action) = self.ucan_resource_action();
        format!("{resource}:{action}")
    }

    /// Validates this capability as a ceiling entry against the ceiling-entry
    /// grammar (spec §5.3.1.1).
    ///
    /// Built-in variants are well-formed by construction (they correspond to
    /// rows of the §5.3.1 table). [`OutletQuery`](Self::OutletQuery),
    /// [`OutletCall`](Self::OutletCall), and [`Custom`](Self::Custom) variants
    /// carry caller-supplied text, so they are
    /// reconstructed to their user-facing entry string ([`name`](Self::name)) and
    /// validated via [`validate_ceiling_entry`]. This is the enum-form entry point
    /// onto the single canonical string validator, so a malformed custom (e.g. a
    /// no-colon `Custom("payments")` or `Custom("*:*")`) is rejected at ceiling
    /// construction rather than silently widened or stored.
    ///
    /// # No privileged-built-in collision (the sole authoritative mechanism, §5.3.1.1)
    ///
    /// A [`Custom`](Self::Custom) wraps an arbitrary string that an untrusted peer
    /// can put on the wire (`Capability` derives a plain `Deserialize` with no
    /// normalization, so `{"Custom":"outlet:call:*"}` deserializes verbatim). Such
    /// a `Custom` projects through [`ucan_capability_name`](Self::ucan_capability_name)
    /// onto the EXACT canonical UCAN form of a privileged built-in — e.g.
    /// `Custom("outlet:call:*")` → `"outlet_call:*"` (== [`OutletCallAll`](Self::OutletCallAll))
    /// — so a non-conformant `Custom` could masquerade as "call any outlet" if it
    /// reached the stored ceiling. Plain grammar validation
    /// ([`validate_ceiling_entry`]) does NOT catch this: it early-accepts a built-in's
    /// COLON spelling (`outlet:call:*`, `outlet:call:{id}`) and otherwise applies only
    /// the custom `{resource}:{action}` grammar, neither of which distinguishes a
    /// masquerading custom from a legitimate one.
    ///
    /// The sound, spelling-agnostic enforcement — and the **single authoritative
    /// mechanism** for §5.3.1.1 "No privileged-built-in collision" — is to re-resolve
    /// the `Custom` string through the canonical parser [`Capability::new`]: if it
    /// resolves to ANY non-[`Custom`](Self::Custom) variant, the string names a
    /// built-in in SOME spelling (colon OR UCAN form, including the parameterized
    /// `OutletQuery(id)` / `OutletCall(id)` family for any concrete `outlet_id`)
    /// and the `Custom` is
    /// rejected. A legitimate custom (`Custom("payments:read")`) re-resolves back to a
    /// `Custom` and proceeds to grammar validation. This covers EVERY built-in
    /// spelling by construction — the parser is the single authority on "what string
    /// is a built-in" — rather than enumerating forbidden spellings. It is applied
    /// here, at the point a `Custom` value is admitted, because that is the only place
    /// a masquerading `Custom` (including one materialized directly from untrusted
    /// deserialized bytes that never passed through the colon parser at create time)
    /// can enter the stored ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`CeilingEntryError::InvalidCeilingCategory`] if this capability
    /// would be a malformed ceiling entry, or if it is a [`Custom`](Self::Custom)
    /// whose string names a built-in capability in any spelling (§5.3.1.1).
    pub fn validate_as_ceiling_entry(&self) -> Result<(), CeilingEntryError> {
        match self {
            // A `Custom` carries an arbitrary, untrusted string. Before applying the
            // custom grammar, reject any `Custom` that names a built-in in ANY
            // spelling: re-resolve through the canonical parser and reject unless it
            // round-trips back to a `Custom`. This is closed by construction over
            // every built-in spelling (colon AND UCAN form, including the
            // parameterized `outlet:query:{id}` / `outlet:call:{id}` family) because
            // `Capability::new` is the single authority on which strings are
            // built-ins — see the "No privileged-built-in collision" doc section
            // above (§5.3.1.1). A string the parser hard-rejects (`None`, e.g. a
            // deleted `outlet:invoke:*` stem) is likewise rejected here: it is not a
            // legitimate custom and must never enter the stored ceiling.
            Self::Custom(name) => {
                if !matches!(Self::new(name), Some(Self::Custom(_))) {
                    return Err(CeilingEntryError::invalid(
                        name,
                        "custom ceiling entry names a built-in capability (it resolves to a \
                         built-in variant in its colon or canonical UCAN spelling), or names a \
                         deleted/invalid stem the parser rejects; a custom must not masquerade \
                         as a privileged built-in (§5.3.1.1 no privileged-built-in collision)",
                    ));
                }
                validate_ceiling_entry(name)
            }
            // `OutletQuery(id)` / `OutletCall(id)` carry caller-supplied text —
            // route through the canonical string grammar using their user-facing
            // entry form. Built-in variants are well-formed by construction.
            Self::OutletQuery(_) | Self::OutletCall(_) => {
                validate_ceiling_entry(self.name().as_ref())
            }
            _ => Ok(()),
        }
    }
}

/// The log form of a capability: [`Capability::name`], with a `custom:`
/// prefix on a [`Capability::Custom`]. No hash, wire or signed path reads it;
/// those read [`Capability::name`].
impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MessagesRead => write!(f, "messages:read"),
            Self::MessagesWrite => write!(f, "messages:write"),
            Self::OutletQuery(id) => write!(f, "outlet:query:{id}"),
            Self::OutletQueryAll => write!(f, "outlet:query:*"),
            Self::OutletCall(id) => write!(f, "outlet:call:{id}"),
            Self::OutletCallAll => write!(f, "outlet:call:*"),
            Self::OutletRegister => write!(f, "outlet:register"),
            Self::MemberInvite => write!(f, "member:invite"),
            Self::MemberRemove => write!(f, "member:remove"),
            Self::RoleAssign => write!(f, "role:assign"),
            Self::GovernancePropose => write!(f, "governance:propose"),
            Self::GovernanceVote => write!(f, "governance:vote"),
            Self::ContextClose => write!(f, "context:close"),
            Self::ChildContextCreate => write!(f, "context:child:create"),
            Self::OutletInterface => write!(f, "outlet:interface"),
            Self::MediaVoice => write!(f, "media:voice"),
            Self::MediaVideo => write!(f, "media:video"),
            Self::MediaScreenShare => write!(f, "media:screen_share"),
            Self::MemberBan => write!(f, "member:ban"),
            Self::MetadataEdit => write!(f, "metadata:edit"),
            Self::Custom(name) => write!(f, "custom:{name}"),
        }
    }
}

// ---------------------------------------------------------------------------
// CapabilityCeiling
// ---------------------------------------------------------------------------

/// The capability ceiling for an SCP context.
///
/// Declared at context creation (spec section 5.3). Under the `immutable`
/// ceiling policy it never changes; under `governed`, a `ModifyCeiling`
/// replaces it (§5.3.2). The ceiling bounds the maximum set of operations any
/// participant can perform: every capability check masks a member's role and
/// signer grant with the ceiling in effect (§5.3.2 step 8). Role permission sets must be subsets of the
/// ceiling. Members see the ceiling before joining -- it is part of the
/// opt-in contract (spec section 5.7).
///
/// See ADR-009 acceptance criterion 1.
///
/// # Well-formedness is a construction *and* deserialization invariant
///
/// Every entry in a `CapabilityCeiling` is well-formed per the ceiling-entry
/// grammar (spec §5.3.1.1) — this is guaranteed BY THE TYPE, not by callers
/// remembering to validate. There are exactly two ways a value of this type can
/// come into existence in production, and both route through
/// [`validate_entries`](Self::validate_entries):
///
/// 1. **In-process construction.** The whole-ceiling writers
///    ([`ContextRoleState::new`], [`ContextRoleState::set_ceiling`]) call
///    [`validate_entries`](Self::validate_entries) before storing, so a malformed
///    ceiling built with [`new`](Self::new) is rejected at the write.
/// 2. **Deserialization (the FROM-BYTES path).** `Deserialize` is implemented via
///    `#[serde(try_from = "CapabilityCeilingRaw")]`: the raw set is parsed first,
///    then [`TryFrom`] runs [`validate_entries`](Self::validate_entries) and
///    REJECTS the whole deserialization on the first malformed entry. This closes
///    every untrusted byte loader by construction —
///    `serde_json::from_str::<CapabilityCeiling>(malformed)` returns `Err`, and so
///    does any struct that embeds one (e.g. [`ContextRoleState`], the signed
///    context-export snapshot decoded by `rmp_serde::from_slice`). No per-loader
///    re-validation is required: a signature authenticates an export's ORIGIN, not
///    the WELL-FORMEDNESS of its payload, but the type now refuses to even
///    materialize a malformed ceiling from bytes.
///
/// Serialization is unchanged — the field still emits a content-sorted array via
/// [`serde_sorted_set`](crate::serde_util::serde_sorted_set), so the signed
/// export digest is byte-stable and a valid ceiling round-trips to an identical
/// value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CapabilityCeilingRaw")]
pub struct CapabilityCeiling {
    /// The set of capabilities permitted in this context.
    ///
    /// Serialized in a deterministic (content-sorted) order so the signed
    /// context-export digest is reproducible (§23.16.8, ADR-050).
    ///
    /// PRIVATE (`pub(crate)`) — ADR-049 §9: the ceiling is a downward-authorization
    /// Class-S surface (a ceiling tightening that a coalesce-window rollback
    /// re-widens silently re-grants authority the caller observed as narrowed).
    /// Privatizing the backing set forces every cross-crate read through the
    /// inspection methods ([`Self::contains`], [`Self::iter`], [`Self::intersect`],
    /// [`Self::to_ucan_string_set`]) and every whole-ceiling WRITE through a named,
    /// greppable mutator ([`ContextRoleState::set_ceiling`]) that lives only behind
    /// a whole `&mut ContextRoleState` (post-migration, reachable only inside a
    /// fail-closed-persisting combinator). No best-effort view exposes a `&mut` to
    /// it.
    #[serde(with = "crate::serde_util::serde_sorted_set")]
    pub(crate) capabilities: HashSet<Capability>,
}

/// Raw, UNVALIDATED deserialization mirror of [`CapabilityCeiling`].
///
/// This is the `#[serde(try_from)]` source type: serde deserializes the wire
/// bytes into this struct (which carries NO well-formedness guarantee), then
/// [`TryFrom<CapabilityCeilingRaw> for CapabilityCeiling`] runs
/// [`CapabilityCeiling::validate_entries`] and rejects a malformed ceiling. It is
/// PRIVATE and exists ONLY as the deserialization waypoint — no code constructs
/// or stores a `CapabilityCeilingRaw`, so the validated [`CapabilityCeiling`]
/// remains the single materializable form from bytes.
#[derive(Deserialize)]
struct CapabilityCeilingRaw {
    #[serde(with = "crate::serde_util::serde_sorted_set")]
    capabilities: HashSet<Capability>,
}

impl TryFrom<CapabilityCeilingRaw> for CapabilityCeiling {
    type Error = CeilingEntryError;

    /// Validates every deserialized entry against the ceiling-entry grammar
    /// (spec §5.3.1.1) before producing a [`CapabilityCeiling`]. A malformed
    /// entry fails the whole deserialization with [`CeilingEntryError`].
    fn try_from(raw: CapabilityCeilingRaw) -> Result<Self, Self::Error> {
        let ceiling = Self {
            capabilities: raw.capabilities,
        };
        ceiling.validate_entries()?;
        Ok(ceiling)
    }
}

impl CapabilityCeiling {
    /// `capability_ceiling`'s RFC 8785 form (`05-contexts.md` §5.13.3 rule
    /// 4): a JSON array holding each entry once as the JSON string of its
    /// colon form, in ascending order of the strings' UTF-8 bytes. A
    /// baseline's `capability_ceiling` field and `ceiling_hash` hash these
    /// bytes; the serde form of this type is not that form.
    ///
    /// Entries are never merged: a member rejects a ceiling that repeats an
    /// entry (rule 4), so a ceiling in which two entries share a colon form
    /// has no form, and two different ceilings never share one.
    ///
    /// # Errors
    ///
    /// [`CeilingFormError::CustomNamesBuiltIn`] for a `Custom` entry whose
    /// string names a built-in in any spelling (§5.3.1.1);
    /// [`CeilingFormError::CustomParsesToNothing`] for a `Custom` entry
    /// whose string the capability parser refuses;
    /// [`CeilingFormError::RepeatedName`] when two entries share a colon
    /// form; [`CeilingFormError::NoRfc8785Form`] when the canonicalizer
    /// refuses the array.
    pub fn rfc8785_form(&self) -> Result<Vec<u8>, CeilingFormError> {
        let mut names: Vec<String> = Vec::with_capacity(self.capabilities.len());
        for capability in &self.capabilities {
            if let Capability::Custom(name) = capability {
                match Capability::new(name) {
                    Some(Capability::Custom(_)) => {}
                    Some(_) => {
                        return Err(CeilingFormError::CustomNamesBuiltIn { name: name.clone() });
                    }
                    None => {
                        return Err(CeilingFormError::CustomParsesToNothing { name: name.clone() });
                    }
                }
            }
            names.push(capability.name().into_owned());
        }
        names.sort_unstable();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(CeilingFormError::RepeatedName {
                name: pair[0].clone(),
            });
        }
        crate::jcs::to_vec(&names, crate::jcs::IntegerBound::Safe)
            .map_err(|_| CeilingFormError::NoRfc8785Form)
    }

    /// Creates a new capability ceiling from an iterator of capabilities.
    #[must_use]
    pub fn new(capabilities: impl IntoIterator<Item = Capability>) -> Self {
        Self {
            capabilities: capabilities.into_iter().collect(),
        }
    }

    /// Returns `true` if the given capability is within the ceiling.
    ///
    /// This is the core ceiling check used during UCAN validation and role
    /// definition. `OutletQuery(id)` is considered within the ceiling if either
    /// `OutletQuery(id)` or `OutletQueryAll` is in the ceiling. Likewise
    /// `OutletCall(id)` is implied by `OutletCallAll`. The two classes are
    /// disjoint: `OutletQueryAll` does NOT cover `OutletCall(id)` and
    /// `OutletCallAll` does NOT cover `OutletQuery(id)` (query ≠ call, §5.4.2).
    #[must_use]
    pub fn contains(&self, capability: &Capability) -> bool {
        if self.capabilities.contains(capability) {
            return true;
        }
        // OutletQuery(id) is implicitly allowed if OutletQueryAll is in the ceiling.
        if let Capability::OutletQuery(_) = capability {
            return self.capabilities.contains(&Capability::OutletQueryAll);
        }
        // OutletCall(id) is implicitly allowed if OutletCallAll is in the ceiling.
        if let Capability::OutletCall(_) = capability {
            return self.capabilities.contains(&Capability::OutletCallAll);
        }
        false
    }

    /// The capabilities of `capabilities` this ceiling does not admit: each
    /// one that neither [`Self::contains`] admits nor an entry of the ceiling
    /// [`Capability::covers`] (§5.3.1), so `outlet:call:*` and `payments:*`
    /// admit `outlet:call:x` and `payments:refund`. A child's ceiling lies
    /// within a parent's exactly when this returns nothing for it
    /// (`05-contexts.md` §5.13.1, §5.13.2 item 2 (a)).
    ///
    /// Coverage decides only over entries of the §5.3.1.1 grammar: an entry,
    /// or an asked capability, that fails
    /// [`Capability::validate_as_ceiling_entry`] is admitted only by an equal
    /// entry. [`Self::new`] checks no entry, and `covers` compares UCAN
    /// projections that an unchecked string can forge, so an unchecked
    /// `governance:*` would otherwise cover `governance:vote`, `member:*` the
    /// built-in `member:ban`, and `prefix:*` the malformed `prefix`.
    #[must_use]
    pub fn uncovered(&self, capabilities: &[Capability]) -> Vec<Capability> {
        let covering: Vec<&Capability> = self
            .capabilities
            .iter()
            .filter(|entry| entry.validate_as_ceiling_entry().is_ok())
            .collect();
        capabilities
            .iter()
            .filter(|capability| {
                !self.contains(capability)
                    && (capability.validate_as_ceiling_entry().is_err()
                        || !covering.iter().any(|entry| entry.covers(capability)))
            })
            .cloned()
            .collect()
    }

    /// Returns `true` if all capabilities in the given set are within the ceiling.
    #[must_use]
    pub fn contains_all(&self, capabilities: &HashSet<Capability>) -> bool {
        capabilities.iter().all(|cap| self.contains(cap))
    }

    /// Returns `true` if the ceiling has no capabilities.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }

    /// Returns the number of capabilities in the ceiling.
    #[must_use]
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    /// Iterates the capabilities permitted by this ceiling (read-only).
    ///
    /// Replaces direct `ceiling.capabilities.iter()` field access now that the
    /// backing set is private (ADR-049 §9). A shared iterator cannot mutate the
    /// downward-auth ceiling, so it raises no fail-closed obligation.
    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.capabilities.iter()
    }

    /// Returns the set-intersection of this ceiling with `other` as a plain
    /// capability set (read-only over both ceilings).
    ///
    /// Replaces direct `a.capabilities.intersection(&b.capabilities)` field
    /// access (e.g. child-ceiling inheritance, §5.13.1) now that the backing set
    /// is private (ADR-049 §9).
    #[must_use]
    pub fn intersect(&self, other: &Self) -> HashSet<Capability> {
        self.capabilities
            .intersection(&other.capabilities)
            .cloned()
            .collect()
    }

    /// Returns the capabilities as UCAN-formatted string names.
    ///
    /// Each capability is converted to its UCAN wire-format name via
    /// [`Capability::ucan_capability_name`]. Useful for passing ceilings
    /// to UCAN mint/delegate operations.
    #[must_use]
    pub fn to_ucan_string_set(&self) -> HashSet<String> {
        self.capabilities
            .iter()
            .map(Capability::ucan_capability_name)
            .collect()
    }

    /// Validates every entry in this ceiling against the ceiling-entry grammar
    /// (spec §5.3.1.1). Called at context creation so a malformed entry cannot be
    /// stored; the first malformed entry short-circuits with its error.
    ///
    /// # Errors
    ///
    /// Returns [`CeilingEntryError::InvalidCeilingCategory`] for the first entry
    /// that is not a recognized built-in category nor a well-formed custom
    /// capability.
    pub fn validate_entries(&self) -> Result<(), CeilingEntryError> {
        for cap in &self.capabilities {
            cap.validate_as_ceiling_entry()?;
        }
        Ok(())
    }
}

/// Returns a fixed set of eleven capabilities.
///
/// The set is messages read and write, outlet register, query-all and
/// call-all, role assign, member invite and remove, governance propose and
/// vote, and context close. It is not every [`Capability`]: it leaves out child-context creation, outlet interfaces,
/// voice, video and screen-share media, member ban, metadata edit,
/// and custom capabilities.
///
/// No create substitutes it for an undeclared ceiling: the runtime rejects a
/// create whose ceiling is empty, and the NAPI and `PyO3` `context_create`
/// paths reject an absent, null, or empty one, each with
/// [`ContextError::CeilingRequired`](crate::context::ContextError::CeilingRequired)
/// (`.docs/standards/construction.md` M2).
#[must_use]
pub fn default_ceiling() -> CapabilityCeiling {
    CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::OutletRegister,
        Capability::OutletQueryAll,
        Capability::OutletCallAll,
        Capability::RoleAssign,
        Capability::MemberInvite,
        Capability::MemberRemove,
        Capability::GovernancePropose,
        Capability::GovernanceVote,
        Capability::ContextClose,
    ])
}

// ---------------------------------------------------------------------------
// Ceiling-entry grammar (spec §5.3.1.1)
// ---------------------------------------------------------------------------

/// Maximum byte length of a single ceiling entry string (spec §5.3.1.1 / §9.1A
/// "String field validation"). Entries exceeding this cap are rejected.
pub const MAX_CEILING_ENTRY_LENGTH: usize = 256;

/// Maximum byte length of an `outlet_id` in a parameterized
/// `outlet:query:{outlet_id}` / `outlet:call:{outlet_id}` built-in entry (spec
/// §5.4.1 `OutletRegistrationTerms.outlet_id`, `max 128 chars`).
pub(crate) const MAX_OUTLET_ID_LENGTH: usize = 128;

/// The exhaustive set of non-parameterized built-in capability category strings
/// (spec §5.3.1 table). These are matched exactly and case-sensitively. The
/// parameterized `outlet:query:{outlet_id}` / `outlet:call:{outlet_id}` and the
/// resource wildcards `outlet:query:*` / `outlet:call:*` are validated
/// separately (see [`validate_ceiling_entry`]).
const BUILTIN_CEILING_CATEGORIES: &[&str] = &[
    "messages:read",
    "messages:write",
    "outlet:register",
    "outlet:query:*",
    "outlet:call:*",
    "member:invite",
    "member:remove",
    "member:ban",
    "role:assign",
    "media:voice",
    "media:video",
    "media:screen_share",
    "outlet:interface",
    "context:child:create",
    "governance:propose",
    "governance:vote",
    "context:close",
    "metadata:edit",
];

/// Why [`CapabilityCeiling::rfc8785_form`] refused a ceiling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CeilingFormError {
    /// A `Custom` entry names a built-in capability in some spelling
    /// (§5.3.1.1), so its colon form would be the built-in's.
    #[error("custom ceiling entry {name:?} names a built-in capability")]
    CustomNamesBuiltIn {
        /// The entry's string.
        name: String,
    },
    /// A `Custom` entry's string is one the capability parser refuses (a
    /// retired or malformed stem), so no member's reader admits the entry.
    #[error("custom ceiling entry {name:?} is no capability the parser admits")]
    CustomParsesToNothing {
        /// The entry's string.
        name: String,
    },
    /// Two entries share one colon form (§5.13.3 rule 4: a member rejects
    /// a ceiling that repeats an entry).
    #[error("two ceiling entries share the colon form {name:?}")]
    RepeatedName {
        /// The shared colon form.
        name: String,
    },
    /// The canonicalizer refused the array of colon forms.
    #[error("capability ceiling has no RFC 8785 form")]
    NoRfc8785Form,
}

/// Error produced when a ceiling entry is not well-formed per the
/// ceiling-entry grammar (spec §5.3.1.1).
///
/// Surfaced at EVERY ceiling write — context creation
/// ([`ContextRoleState::new`]) and the whole-ceiling mutator
/// ([`ContextRoleState::set_ceiling`]) — so a malformed entry causes the write to
/// fail and can never be stored in a [`CapabilityCeiling`] by construction. The
/// single variant carries the spec-named `InvalidCeilingCategory` semantics plus
/// the offending entry and a human-readable reason for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CeilingEntryError {
    /// A ceiling entry is neither a recognized built-in category (spec §5.3.1)
    /// nor a well-formed custom capability (spec §5.3.1.1). This is the
    /// protocol's `InvalidCeilingCategory` error.
    #[error("InvalidCeilingCategory: ceiling entry {entry:?} is malformed ({reason})")]
    InvalidCeilingCategory {
        /// The offending ceiling entry, exactly as supplied.
        entry: String,
        /// Why the entry is malformed (which grammar rule it violated).
        reason: String,
    },
}

impl CeilingEntryError {
    /// Constructs an [`Self::InvalidCeilingCategory`] for `entry` with `reason`.
    fn invalid(entry: &str, reason: impl Into<String>) -> Self {
        Self::InvalidCeilingCategory {
            entry: entry.to_owned(),
            reason: reason.into(),
        }
    }
}

/// The exhaustive list of non-parameterized built-in [`Capability`] variants.
///
/// Single source of truth for "which capabilities are built-ins" — the
/// parameterized [`Capability::OutletQuery`] / [`Capability::OutletCall`] and
/// [`Capability::Custom`] carry caller text and are validated through the
/// grammar, so they are deliberately
/// excluded here. Used by [`validate_ucan_ceiling_string`] to recognize the
/// canonical UCAN-form spelling of every built-in (its
/// [`Capability::ucan_capability_name`]). Adding a built-in variant is a compile
/// error here only if this list is matched exhaustively; it is kept aligned with
/// the enum by the `builtin_capabilities_list_is_exhaustive` test.
const BUILTIN_CAPABILITIES: &[Capability] = &[
    Capability::MessagesRead,
    Capability::MessagesWrite,
    Capability::OutletQueryAll,
    Capability::OutletCallAll,
    Capability::OutletRegister,
    Capability::MemberInvite,
    Capability::MemberRemove,
    Capability::RoleAssign,
    Capability::GovernancePropose,
    Capability::GovernanceVote,
    Capability::ContextClose,
    Capability::ChildContextCreate,
    Capability::OutletInterface,
    Capability::MediaVoice,
    Capability::MediaVideo,
    Capability::MediaScreenShare,
    Capability::MemberBan,
    Capability::MetadataEdit,
];

/// Validates a ceiling entry supplied in **UCAN wire form**
/// (`{resource}:{action}`, the output of [`Capability::ucan_capability_name`])
/// against the ceiling-entry grammar (spec §5.3.1.1).
///
/// This is the import-path counterpart to [`validate_ceiling_entry`]. The two
/// validators recognize the SAME set of capabilities but accept DIFFERENT
/// spellings, because the two paths carry different vocabularies:
///
/// - [`validate_ceiling_entry`] validates **user-facing colon form** (e.g.
///   `outlet:call:*`, `context:child:create`) — what `create_context` /
///   `ModifyCeiling` receive, where built-ins resolve to enum variants via
///   [`Capability::new`] and skip the string grammar entirely.
/// - This function validates **UCAN form** (e.g. `outlet_call:*`,
///   `context_child:create`) — what a context's stored ceiling string set and a
///   signed export snapshot carry. A built-in's UCAN spelling can contain `_`
///   (from a multi-segment resource), which the kebab grammar in
///   [`validate_ceiling_entry`] deliberately forbids for *custom* entries, so a
///   UCAN-form built-in must be recognized as a built-in rather than parsed as a
///   custom.
///
/// A UCAN-form entry is well-formed iff it is **exactly one** of:
/// 1. the [`Capability::ucan_capability_name`] of a non-parameterized built-in
///    ([`BUILTIN_CAPABILITIES`]);
/// 2. a parameterized `outlet_query:{outlet_id}` / `outlet_call:{outlet_id}`
///    whose `outlet_id` is a non-empty `[a-z0-9_-]` token (spec §5.4.1) —
///    `outlet_query:*` / `outlet_call:*` are already covered by rule 1 via
///    [`Capability::OutletQueryAll`] / [`Capability::OutletCallAll`];
/// 3. a well-formed custom `{resource}:{action}` accepted by the shared
///    [`validate_custom_ceiling_entry`] grammar core.
///
/// Every built-in UCAN form is recognized by rule 1 BEFORE the custom grammar
/// core is reached, so a legitimate built-in is never misclassified as a custom on
/// this path. The import path stores raw UCAN strings verbatim with no `Custom`
/// wrapper, so the §5.3.1.1 collision rule (which guards `Custom` values) has no
/// surface here.
///
/// # Errors
///
/// Returns [`CeilingEntryError::InvalidCeilingCategory`] if `entry` is not a
/// well-formed UCAN-form ceiling entry.
pub fn validate_ucan_ceiling_string(entry: &str) -> Result<(), CeilingEntryError> {
    // Length cap + character sanitization (§9.1A), shared with the colon-form
    // validator so both reject oversize/control/HTML/whitespace identically.
    validate_ceiling_entry_charset(entry)?;

    // 1. Built-in UCAN spelling — exact match against every built-in's
    //    `ucan_capability_name()`.
    if BUILTIN_CAPABILITIES
        .iter()
        .any(|c| c.ucan_capability_name() == entry)
    {
        return Ok(());
    }

    // 2. Parameterized `outlet_query:{outlet_id}` / `outlet_call:{outlet_id}`
    //    (UCAN form). The `*` wildcards are built-ins handled above; here
    //    `outlet_id` is a concrete id and MUST NOT contain `*`.
    if let Some(outlet_id) = entry
        .strip_prefix("outlet_query:")
        .or_else(|| entry.strip_prefix("outlet_call:"))
    {
        if outlet_id.len() > MAX_OUTLET_ID_LENGTH {
            return Err(CeilingEntryError::invalid(
                entry,
                format!("outlet_id exceeds maximum length of {MAX_OUTLET_ID_LENGTH} bytes"),
            ));
        }
        if is_outlet_id_token(outlet_id) {
            return Ok(());
        }
        return Err(CeilingEntryError::invalid(
            entry,
            "outlet_id must be a non-empty [a-z0-9_-] token (no '*', no ':', no whitespace)",
        ));
    }

    // 3. Custom capability: a valid custom's UCAN form equals its colon form
    //    (single colon, kebab resource — no conversion-introduced `_`), so the
    //    shared custom grammar accepts it verbatim. We call the custom core
    //    directly (NOT `validate_ceiling_entry`) so a non-canonical COLON-form
    //    built-in (e.g. `outlet:call:*`, `context:child:create`) is rejected on
    //    the UCAN/import path — the stored vocabulary is strictly UCAN form, and
    //    accepting a colon-form built-in here would let an import store a spelling
    //    that diverges from the canonical form every gate check matches against.
    validate_custom_ceiling_entry(entry)
}

/// Shared length-cap + character-sanitization prelude for BOTH ceiling-entry
/// validators ([`validate_ceiling_entry`] colon form and
/// [`validate_ucan_ceiling_string`] UCAN form), per §9.1A string-field
/// validation. Rejects, before any structural parse: an entry exceeding
/// [`MAX_CEILING_ENTRY_LENGTH`] bytes, any control character
/// (U+0000–U+001F / U+007F–U+009F), any whitespace, and any HTML-special
/// character (`< > & " '`). Both validators MUST reject these identically, so
/// the check lives in one place.
///
/// # Errors
///
/// Returns [`CeilingEntryError::InvalidCeilingCategory`] if `entry` is oversize
/// or contains a forbidden character.
fn validate_ceiling_entry_charset(entry: &str) -> Result<(), CeilingEntryError> {
    if entry.len() > MAX_CEILING_ENTRY_LENGTH {
        return Err(CeilingEntryError::invalid(
            entry,
            format!(
                "exceeds maximum length of {MAX_CEILING_ENTRY_LENGTH} bytes (got {} bytes)",
                entry.len()
            ),
        ));
    }
    for ch in entry.chars() {
        if ch.is_control() {
            return Err(CeilingEntryError::invalid(
                entry,
                "contains a control character (U+0000–U+001F / U+007F–U+009F)",
            ));
        }
        if ch.is_whitespace() {
            return Err(CeilingEntryError::invalid(entry, "contains whitespace"));
        }
        if matches!(ch, '<' | '>' | '&' | '"' | '\'') {
            return Err(CeilingEntryError::invalid(
                entry,
                "contains an HTML-special character (< > & \" ')",
            ));
        }
    }
    Ok(())
}

/// Returns `true` if every byte of `token` is in the kebab-case charset
/// `[a-z0-9-]` and `token` is non-empty (spec §5.3.1.1). No `:`, no `*`, no
/// whitespace, no uppercase — the charset is exact and closed.
fn is_kebab_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Returns `true` if every byte of `outlet_id` is in the §5.4.1 `outlet_id`
/// charset `[a-z0-9_-]` and `outlet_id` is non-empty. Differs from
/// [`is_kebab_token`] by also permitting `_` (underscore), per §5.4.1.
fn is_outlet_id_token(outlet_id: &str) -> bool {
    !outlet_id.is_empty()
        && outlet_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// The capability `name` names when `name` is its colon form
/// ([`Capability::name`], §5.3.1) and a ceiling admits it as an entry
/// (§5.3.1.1); `None` for an alias such as `custom:payments:read` or
/// `outlet_query:*`, a misspelling, a name that parses to no capability, a
/// custom name that spells a built-in, and a name holding a control,
/// whitespace or HTML-special character. A declared capability, a policy's
/// `capabilities_any` entry and a role's capability in the §5.13.3 value are
/// each one, so none admits a name a ceiling refuses.
pub(crate) fn canonical_capability(name: &str) -> Option<Capability> {
    Capability::new(name).filter(|capability| {
        capability.name() == name && capability.validate_as_ceiling_entry().is_ok()
    })
}

/// Validates a single ceiling entry string against the ceiling-entry grammar.
///
/// This (spec §5.3.1.1) is the SINGLE canonical definition of "well-formed
/// ceiling entry"; every construction and bridge path routes through it (via
/// [`Capability::validate_as_ceiling_entry`] for enum-form entries) so a
/// malformed entry can never be stored.
///
/// A well-formed entry is **exactly one** of:
/// 1. a built-in category — exact, case-sensitive match against the §5.3.1
///    table (including parameterized `outlet:query:{outlet_id}` /
///    `outlet:call:{outlet_id}` and the resource wildcards `outlet:query:*` /
///    `outlet:call:*`);
/// 2. a custom `{resource}:{action}` — exactly one colon; both tokens non-empty
///    kebab-case `[a-z0-9-]+`;
/// 3. an explicit resource wildcard `{resource}:*` — `{resource}` kebab-case;
///    the action segment is the single literal `*`.
///
/// Everything else is rejected with [`CeilingEntryError::InvalidCeilingCategory`]:
/// single-token customs (no colon, e.g. `payments`), a stray `*` anywhere except
/// as a whole action segment (`*:*`, `*:read`, `pay*ments`, `payments:wr*`),
/// more than one colon (`payments:read:write`), empty resource/action, characters
/// outside the kebab charset, whitespace, control characters
/// (U+0000–U+001F / U+007F–U+009F), HTML-special characters (`< > & " '`), and
/// strings exceeding [`MAX_CEILING_ENTRY_LENGTH`] bytes. There is **no implicit
/// or silent wildcard** — a wildcard must be written explicitly as `:*`.
///
/// This validator checks **grammar only**. The §5.3.1.1 "No privileged-built-in
/// collision" rule is enforced separately, by canonical resolution at the point a
/// `Custom` value is admitted ([`Capability::validate_as_ceiling_entry`]).
///
/// # Errors
///
/// Returns [`CeilingEntryError::InvalidCeilingCategory`] if `entry` is not
/// well-formed per the ceiling-entry grammar (§5.3.1.1).
pub(crate) fn validate_ceiling_entry(entry: &str) -> Result<(), CeilingEntryError> {
    // Length cap + character sanitization (§9.1A), shared with the UCAN-form
    // validator so both reject oversize/control/HTML/whitespace identically.
    validate_ceiling_entry_charset(entry)?;

    // 1. Built-in categories: exact, case-sensitive match.
    if BUILTIN_CEILING_CATEGORIES.contains(&entry) {
        return Ok(());
    }

    // 1b. Parameterized built-in: `outlet:query:{outlet_id}` /
    // `outlet:call:{outlet_id}` (the `*` forms are in the table above). The
    // outlet_id follows §5.4.1's charset/length (allows `_`).
    if let Some(outlet_id) = entry
        .strip_prefix("outlet:query:")
        .or_else(|| entry.strip_prefix("outlet:call:"))
    {
        // `outlet:query:*` / `outlet:call:*` already matched as built-ins above;
        // here outlet_id is a concrete id and MUST NOT contain a `*`.
        if outlet_id.len() > MAX_OUTLET_ID_LENGTH {
            return Err(CeilingEntryError::invalid(
                entry,
                format!("outlet_id exceeds maximum length of {MAX_OUTLET_ID_LENGTH} bytes"),
            ));
        }
        if is_outlet_id_token(outlet_id) {
            return Ok(());
        }
        return Err(CeilingEntryError::invalid(
            entry,
            "outlet_id must be a non-empty [a-z0-9_-] token (no '*', no ':', no whitespace)",
        ));
    }

    // 2 & 3. Custom capability — delegated to the shared custom-grammar core so
    // the colon-form (this function) and the UCAN-form
    // ([`validate_ucan_ceiling_string`]) validators apply ONE definition of a
    // well-formed custom entry.
    validate_custom_ceiling_entry(entry)
}

/// Reads a capability ceiling from its wire strings (§5.3.1, §5.3.1.1;
/// `05-contexts.md` §5.12.3.5 rule 4), in their order: each string is the
/// colon form of exactly the capability it parses to, and that capability
/// passes [`Capability::validate_as_ceiling_entry`]. `c`'s `ceiling` and
/// role capabilities, and a baseline's `capability_ceiling`, read through
/// this one function.
///
/// # Errors
///
/// The position, from 0, of the first string that is not a well-formed
/// ceiling entry's colon form.
pub(crate) fn read_ceiling<'a>(
    entries: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<Capability>, usize> {
    entries
        .into_iter()
        .enumerate()
        .map(|(index, text)| {
            Capability::new(text)
                .filter(|capability| capability.name() == text)
                .filter(|capability| capability.validate_as_ceiling_entry().is_ok())
                .ok_or(index)
        })
        .collect()
}

/// Validates the CUSTOM `{resource}:{action}` portion of the ceiling-entry
/// grammar (spec §5.3.1.1) — the rules shared by [`validate_ceiling_entry`]
/// (colon form) and [`validate_ucan_ceiling_string`] (UCAN form) once the
/// built-in and parameterized `outlet_query` / `outlet_call` spellings have been excluded by the
/// caller. A well-formed custom entry has EXACTLY ONE colon, a non-empty
/// kebab-case `[a-z0-9-]+` resource, and an action that is either a kebab-case
/// token or the single literal `*` (explicit wildcard). There is no silent
/// widening — a no-colon token is rejected, not widened to a wildcard.
///
/// Note: a well-formed custom's UCAN spelling is byte-identical to its colon
/// spelling (the resource is single-segment, so no `:`→`_` conversion occurs),
/// which is why both validators can share this core.
///
/// This function performs the ceiling-entry **grammar** checks, plus the §5.3.1.1
/// "No built-in-resource wildcard shadow" rule (a custom `{resource}:*` whose
/// `{resource}` is a built-in resource token is rejected — see the inline comment
/// at that check). The separate §5.3.1.1 "No privileged-built-in collision" rule
/// (a custom that *names* a built-in in some spelling) is NOT enforced here: it is
/// enforced by canonical resolution at the point a `Custom` value is admitted — see
/// [`Capability::validate_as_ceiling_entry`], which re-resolves the string through
/// [`Capability::new`] and rejects anything that does not round-trip back to a
/// `Custom`.
///
/// # Errors
///
/// Returns [`CeilingEntryError::InvalidCeilingCategory`] if `entry` is not a
/// well-formed custom ceiling entry, or if it is a `{resource}:*` wildcard whose
/// `{resource}` is the resource token of a built-in capability (§5.3.1.1).
fn validate_custom_ceiling_entry(entry: &str) -> Result<(), CeilingEntryError> {
    let Some((resource, action)) = entry.split_once(':') else {
        return Err(CeilingEntryError::invalid(
            entry,
            "single-token custom (no colon); a custom capability must be \
             resource:action and is never silently widened to a wildcard",
        ));
    };

    // More than one colon is malformed (e.g. `payments:read:write`).
    if action.contains(':') {
        return Err(CeilingEntryError::invalid(
            entry,
            "more than one colon; a custom ceiling entry has exactly one colon",
        ));
    }

    // The resource token is always a kebab-case token (never `*`).
    if !is_kebab_token(resource) {
        return Err(CeilingEntryError::invalid(
            entry,
            "resource must be a non-empty kebab-case [a-z0-9-] token (no '*', no whitespace)",
        ));
    }

    // The action is either the single literal `*` (explicit wildcard) or a
    // kebab-case token. A `*` as a substring (e.g. `wr*`) is never accepted.
    if !(action == "*" || is_kebab_token(action)) {
        return Err(CeilingEntryError::invalid(
            entry,
            "action must be a non-empty kebab-case [a-z0-9-] token or the single literal '*'",
        ));
    }

    // §5.3.1.1 "No built-in-resource wildcard shadow": a custom shape-3 wildcard
    // `{resource}:*` whose `{resource}` is the resource token of any built-in is
    // rejected. Unlike the no-collision rule (enforced by canonical resolution in
    // `Capability::validate_as_ceiling_entry`), this rule IS enforced here in the
    // grammar core and IS reachable/load-bearing on the UCAN-import path: a raw
    // peer-export string like `member:*` flows `validate_ucan_ceiling_string` ->
    // rule 3 -> here, never wrapped in a `Custom` and never re-resolved. Such a
    // wildcard does not name a built-in (there is no `member:*` variant), so
    // canonical resolution cannot catch it; yet ceiling wildcard coverage
    // (`CapabilityUri::is_within_ceiling`: `ceiling.contains("{resource}:*")`) would
    // let it silently grant the privileged built-in actions in that family (e.g.
    // `member:ban`, which gates governance `Revoke`). The reserved set is the
    // built-in resource tokens under the SAME `{resource}` projection
    // `is_within_ceiling` matches against (`Capability::ucan_resource_action().0`),
    // so this is closed-by-construction over `BUILTIN_CAPABILITIES` — not a denylist.
    if action == "*"
        && BUILTIN_CAPABILITIES
            .iter()
            .any(|c| c.ucan_resource_action().0.as_ref() == resource)
    {
        return Err(CeilingEntryError::invalid(
            entry,
            "custom resource wildcard shadows a built-in capability family \
             (§5.3.1.1 no built-in-resource wildcard shadow)",
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// check_ceiling (free function)
// ---------------------------------------------------------------------------

/// Returns `true` if the given capability is within the ceiling.
///
/// This is the top-level convenience function called during every UCAN
/// validation and at role definition time. Delegates to
/// [`CapabilityCeiling::contains`].
///
/// See ADR-009 acceptance criterion 6.
#[must_use]
pub fn check_ceiling(ceiling: &CapabilityCeiling, capability: &Capability) -> bool {
    ceiling.contains(capability)
}

// ---------------------------------------------------------------------------
// RoleDefinition
// ---------------------------------------------------------------------------

/// Definition of a role within an SCP context.
///
/// A role maps a name to a set of capabilities that are a subset of the
/// context's capability ceiling. Roles are defined at context creation or
/// via role management operations. Built-in roles (`admin`, `member`,
/// `observer`) are always available.
///
/// See ADR-009 acceptance criterion 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDefinition {
    /// The role name (e.g., `"admin"`, `"member"`, `"observer"`).
    pub name: String,
    /// The set of capabilities granted to participants with this role.
    /// Must be a subset of the context's capability ceiling.
    ///
    /// Serialized in a deterministic (content-sorted) order so the signed
    /// context-export digest is reproducible (§23.16.8, ADR-050).
    #[serde(with = "crate::serde_util::serde_sorted_set")]
    pub capabilities: HashSet<Capability>,
}

impl RoleDefinition {
    /// Creates a new role definition.
    ///
    /// # Errors
    ///
    /// Returns [`RoleError::CapabilityOutsideCeiling`] if any capability in
    /// the role is not within the provided ceiling.
    pub fn new(
        name: impl Into<String>,
        capabilities: HashSet<Capability>,
        ceiling: &CapabilityCeiling,
    ) -> Result<Self, RoleError> {
        let name = name.into();
        validate_role_name(&name)?;
        for cap in &capabilities {
            if !ceiling.contains(cap) {
                return Err(RoleError::CapabilityOutsideCeiling {
                    role: name,
                    capability: cap.clone(),
                });
            }
        }
        Ok(Self { name, capabilities })
    }

    /// Creates a role definition without ceiling validation.
    ///
    /// Used internally for built-in role constructors where the capabilities
    /// are derived from the ceiling itself.
    fn new_unchecked(name: impl Into<String>, capabilities: HashSet<Capability>) -> Self {
        Self {
            name: name.into(),
            capabilities,
        }
    }
}

// ---------------------------------------------------------------------------
// Built-in role constructors
// ---------------------------------------------------------------------------

/// Returns the `admin` built-in role definition.
///
/// The admin role grants all capabilities in the ceiling. This is the most
/// privileged role -- context creators are typically assigned admin.
///
/// See ADR-009 acceptance criterion 2.
#[must_use]
pub fn builtin_admin(ceiling: &CapabilityCeiling) -> RoleDefinition {
    RoleDefinition::new_unchecked("admin", ceiling.capabilities.clone())
}

/// Returns the `member` built-in role definition.
///
/// Members can read and write messages and invoke any registered Query or
/// Action outlet. Capabilities are intersected with the ceiling -- if a
/// capability is not in the ceiling, it is not granted.
///
/// See ADR-009 acceptance criterion 2 and §5.5.1 / §5.4.2.
#[must_use]
pub fn builtin_member(ceiling: &CapabilityCeiling) -> RoleDefinition {
    let desired = HashSet::from([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::OutletQueryAll,
        Capability::OutletCallAll,
    ]);
    let capabilities = desired
        .into_iter()
        .filter(|cap| ceiling.contains(cap))
        .collect();
    RoleDefinition::new_unchecked("member", capabilities)
}

/// Returns the `moderator` built-in role definition.
///
/// Moderators can read/write messages, invoke Query and Action outlets,
/// remove members, and propose governance actions. This fills the gap
/// between `member` (no moderation power) and `admin` (full control).
/// Referenced in §5.9 as "elected moderators" governance pattern.
/// Capabilities are intersected with the ceiling.
///
/// See ADR-009 acceptance criterion 2 and §5.5.1 / §5.4.2.
#[must_use]
pub fn builtin_moderator(ceiling: &CapabilityCeiling) -> RoleDefinition {
    let desired = HashSet::from([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::OutletQueryAll,
        Capability::OutletCallAll,
        Capability::MemberRemove,
        Capability::GovernancePropose,
    ]);
    let capabilities = desired
        .into_iter()
        .filter(|cap| ceiling.contains(cap))
        .collect();
    RoleDefinition::new_unchecked("moderator", capabilities)
}

/// Returns the `observer` built-in role definition.
///
/// Observers can only read messages. The capability is intersected with the
/// ceiling.
///
/// See ADR-009 acceptance criterion 2.
#[must_use]
pub fn builtin_observer(ceiling: &CapabilityCeiling) -> RoleDefinition {
    let desired = HashSet::from([Capability::MessagesRead]);
    let capabilities = desired
        .into_iter()
        .filter(|cap| ceiling.contains(cap))
        .collect();
    RoleDefinition::new_unchecked("observer", capabilities)
}

/// Returns the `author` role definition, a built-in role of a broadcast
/// context only (spec 05 §5.5.1).
///
/// Authors can write and read messages and invoke any registered Query or
/// Action outlet. Designed for one-to-many publishing scenarios
/// (spec section 5.14). Capabilities are intersected with the ceiling.
///
/// See ADR-009 acceptance criterion 2 and §5.5.1 / §5.4.2.
#[must_use]
pub fn builtin_author(ceiling: &CapabilityCeiling) -> RoleDefinition {
    let desired = HashSet::from([
        Capability::MessagesWrite,
        Capability::MessagesRead,
        Capability::OutletQueryAll,
        Capability::OutletCallAll,
    ]);
    let capabilities = desired
        .into_iter()
        .filter(|cap| ceiling.contains(cap))
        .collect();
    RoleDefinition::new_unchecked("author", capabilities)
}

/// Returns the `subscriber` role definition of a broadcast context.
///
/// Subscribers can only read messages. The capability is intersected with the
/// ceiling.
// Stub — see SCP-227: a subscriber holds no role (spec 05 §5.6.1); this
// built-in exists while the shipped subscribe path assigns it.
#[must_use]
pub fn builtin_subscriber(ceiling: &CapabilityCeiling) -> RoleDefinition {
    let desired = HashSet::from([Capability::MessagesRead]);
    let capabilities = desired
        .into_iter()
        .filter(|cap| ceiling.contains(cap))
        .collect();
    RoleDefinition::new_unchecked("subscriber", capabilities)
}

/// Returns all standard built-in role definitions for a given ceiling.
///
/// Includes `admin`, `moderator`, `member`, and `observer`.
#[must_use]
pub fn builtin_roles(ceiling: &CapabilityCeiling) -> Vec<RoleDefinition> {
    vec![
        builtin_admin(ceiling),
        builtin_moderator(ceiling),
        builtin_member(ceiling),
        builtin_observer(ceiling),
    ]
}

/// Returns the built-in roles of a broadcast context beyond [`builtin_roles`].
///
/// They are `author` (spec 05 §5.5.1) and `subscriber`, which
/// [`builtin_subscriber`] keeps under its stub, each over `ceiling`. An
/// encrypted context holds neither.
#[must_use]
pub fn builtin_broadcast_roles(ceiling: &CapabilityCeiling) -> Vec<RoleDefinition> {
    vec![builtin_author(ceiling), builtin_subscriber(ceiling)]
}

// ---------------------------------------------------------------------------
// UcanToken
// ---------------------------------------------------------------------------

/// Lightweight role-capability token minted at role assignment and signer
/// grant (spec §7.2.1).
///
/// This is a deliberately distinct type from the JWT-encoded
/// [`crate::crypto::ucan::UcanToken`] (`header`/`payload`/`signature`/
/// `encoded`) that the Tier-1 11-step pipeline consumes. It carries the core
/// UCAN claim fields — `iss` (context creator), `aud` (member), `att`
/// (capability attestations), `nnc` (nonce) — and **intentionally carries no
/// signature.**
///
/// The missing signature is a complete design decision, **not a stub or a
/// deferral.** These tokens are never serialized as bearer credentials (the
/// MLS leaf credential's `ucan_token` is `None` in all production paths),
/// never cross a trust boundary, and are structurally incapable of entering
/// the Tier-1 pipeline — there is no conversion from this type into the JWT
/// `crypto::ucan::UcanToken`, so a role token can never anchor a delegation
/// chain or be presented at a token-presentation boundary. Their authority is
/// grounded in the *signed governance action* that performs the role
/// assignment (context creation for the creator's admin role; the signed
/// `AddMember`/`AssignRole` governance action thereafter) and in the signed
/// context snapshot (ADR-050) when role state is synced. Each member derives
/// its own cache locally from those signed events, so a capability cannot be
/// forged by presenting a token; a per-token signature would be redundant.
///
/// Do NOT "complete" this by adding an Ed25519 signature: it would duplicate
/// the governance signature that already authorizes the assignment and serve
/// no validation path. See spec §7.2.1–§7.2.2 and ADR-009 acceptance
/// criterion 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcanToken {
    /// Issuer DID -- the context creator who delegates the capability.
    pub iss: String,
    /// Audience DID -- the member who receives the capability.
    pub aud: String,
    /// Attestations -- list of capability attestation strings.
    /// Format: `scp:ctx:{context_id}/{capability}`.
    pub att: Vec<UcanAttestation>,
    /// Unique nonce preventing token replay (spec section 9.5).
    pub nnc: String,
}

/// A single UCAN attestation entry.
///
/// Each attestation grants a specific capability within a context.
/// Format follows ADR-009: `with` = `scp:ctx:{context_id}/{capability}`,
/// `can` = `"invoke"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcanAttestation {
    /// Resource URI: `scp:ctx:{context_id}/{capability}`.
    pub with: String,
    /// Action: always `"invoke"` in the current protocol version.
    pub can: String,
}

// ---------------------------------------------------------------------------
// RoleError
// ---------------------------------------------------------------------------

/// Errors produced by role and capability operations.
///
/// Covers role validation failures, ceiling violations, and assignment errors.
/// See ADR-009 for the error conditions.
#[derive(Debug, thiserror::Error)]
pub enum RoleError {
    /// A role definition includes a capability that is not in the context's
    /// capability ceiling.
    #[error("role \"{role}\" includes capability {capability} which is outside the ceiling")]
    CapabilityOutsideCeiling {
        /// The role that contains the offending capability.
        role: String,
        /// The capability that exceeds the ceiling.
        capability: Capability,
    },

    /// The requested role does not exist in the context's role definitions.
    #[error("role \"{0}\" not found in context")]
    RoleNotFound(String),

    /// The assigner does not have the `RoleAssign` capability.
    #[error("assigner \"{0}\" does not have RoleAssign capability")]
    AssignerNotAuthorized(String),

    /// The member is not a participant in the context.
    #[error("member \"{0}\" is not in the context")]
    MemberNotInContext(String),

    /// A custom role name is invalid (empty, too long, or contains invalid
    /// characters).
    #[error("invalid role name: {0}")]
    InvalidRoleName(String),

    /// A custom role holds a capability with no canonical form: reading its
    /// colon form ([`Capability::name`]) back through the §5.3.1 parser does
    /// not give the capability, as for `OutletQuery("Search")` or
    /// `OutletQuery("*")` beside `OutletQueryAll`, so the role has no
    /// `05-contexts.md` §5.13.3 value with one form per capability.
    #[error(
        "role \"{role}\" holds capability {capability:?}, whose colon form names no capability or names another one (a role capability has one canonical form, 05-contexts.md §5.13.3)"
    )]
    NonCanonicalCapability {
        /// The role that holds the capability.
        role: String,
        /// The capability.
        capability: Capability,
    },

    /// Two genesis custom roles share a name (`05-contexts.md` §5.13.3,
    /// "Governance state": a member rejects a value that repeats a role
    /// name).
    #[error("role name {0:?} is defined twice")]
    DuplicateRoleName(String),

    /// A custom role takes the name of a built-in role, which spec 05
    /// §5.12.3.5 reserves in either mode.
    #[error("'{name}' is a reserved built-in role name")]
    ReservedRoleName {
        /// The reserved name the custom role took.
        name: String,
    },

    /// A context lifecycle error occurred during role assignment.
    #[error("context error: {0}")]
    Context(#[from] ContextError),

    /// A ceiling entry supplied at context creation is not a recognized built-in
    /// category nor a well-formed custom capability (spec §5.3.1.1). Surfaces the
    /// protocol's `InvalidCeilingCategory` error so a malformed entry can never be
    /// stored in the ceiling.
    #[error(transparent)]
    InvalidCeilingCategory(#[from] CeilingEntryError),
}

impl RoleError {
    /// The [`ContextError`] a refused [`ContextRoleState::add_signer`] reports:
    /// the [`ContextError`] it carries (a ceiling without `GovernanceVote` is
    /// [`ContextError::CeilingExcludesSignerCapability`]),
    /// [`ContextError::MemberNotFound`] for an absent member, and
    /// [`ContextError::MembershipFailed`] otherwise.
    #[must_use]
    pub fn into_signer_error(self) -> ContextError {
        match self {
            Self::Context(err) => err,
            Self::MemberNotInContext(member) => ContextError::MemberNotFound(member),
            other => ContextError::MembershipFailed(other.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// RoleAssignment
// ---------------------------------------------------------------------------

/// Tracks a member's assigned role and corresponding UCAN tokens.
///
/// Used internally to maintain the mapping of members to roles within a
/// context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleAssignment {
    /// The member's DID string.
    pub member_did: String,
    /// The name of the assigned role.
    pub role_name: String,
    /// The UCAN tokens minted for this assignment.
    pub tokens: Vec<UcanToken>,
}

// ---------------------------------------------------------------------------
// ContextRoleState
// ---------------------------------------------------------------------------

/// The most signers a `Threshold` context's signer set holds
/// (`09-security-model.md` §9.18.6).
pub const MAX_SIGNERS: usize = 64;

/// Why a [`RoleStateRecord`] did not become a [`ContextRoleState`].
///
/// The record breaks a rule that its context's genesis params or governance
/// model set, so import and restore refuse it before any state is built from
/// it (`05-contexts.md` §5.3.2 step 8,
/// `07-trust-validation-and-capabilities.md` §7.2.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoleStateError {
    /// An `assignments` entry is keyed by an identifier other than its own
    /// `member_did`, so a lookup by that member would find another member's
    /// role.
    #[error("assignment keyed {key} names member {member_did}")]
    AssignmentKeyMismatch {
        /// The map key.
        key: String,
        /// The assignment's own `member_did`.
        member_did: String,
    },
    /// An assignment names a role that the genesis params do not define. Role
    /// definitions are derived from genesis, so a record cannot add one.
    #[error("assignment of {member_did} names undefined role {role_name}")]
    AssignmentRoleUndefined {
        /// The assigned member.
        member_did: String,
        /// The role the assignment names.
        role_name: String,
    },
    /// An assignment, a suspension or a block names an identifier that is not
    /// a member.
    #[error("{entry} names {member_did}, who is not a member")]
    EntryForNonMember {
        /// `"assignment"`, `"suspension"` or `"block"`.
        entry: &'static str,
        /// The identifier the entry names.
        member_did: String,
    },
    /// The signer set is not empty under a governance model that has no
    /// signers.
    #[error("{count} signers under a governance model that has none")]
    SignersOutsideModel {
        /// The number of signers the record holds.
        count: usize,
    },
    /// A `Threshold` context's signer set is empty or above [`MAX_SIGNERS`].
    #[error("a Threshold context holds {count} signers, outside 1..={MAX_SIGNERS}")]
    SignerCountOutOfRange {
        /// The number of signers the record holds.
        count: usize,
    },
    /// A `Threshold` context's threshold is outside `1..=` its signer count.
    #[error("threshold {threshold} is outside 1..={signers}")]
    ThresholdOutOfRange {
        /// The stored threshold.
        threshold: u32,
        /// The signer set's size.
        signers: usize,
    },
    /// A context whose model has no threshold stores a non-zero one.
    #[error("threshold {threshold} stored under a governance model that has none")]
    ThresholdOutsideModel {
        /// The stored threshold.
        threshold: u32,
    },
    /// Under an immutable ceiling policy, the stored ceiling differs from the
    /// genesis ceiling.
    #[error("the stored ceiling differs from the immutable genesis ceiling")]
    CeilingDiffersFromGenesis,
    /// The genesis params define a role or a ceiling entry that context
    /// creation refuses, so no role definition can be derived from them.
    #[error("the genesis params define an invalid role or ceiling: {0}")]
    GenesisRolesInvalid(String),
    /// The record names a context other than the snapshot that carries it.
    #[error("the role-state record names context {record}, the snapshot {snapshot}")]
    ContextIdMismatch {
        /// The record's `context_id`.
        record: String,
        /// The carrying snapshot's `context_id`.
        snapshot: String,
    },
    /// The stored ceiling breaks the ceiling-entry grammar (spec 05 §5.3.1.1).
    #[error("the stored ceiling is malformed: {0}")]
    CeilingMalformed(String),
    /// A `Threshold` model names one signer more than once.
    #[error("the Threshold model names signer {did} more than once")]
    DuplicateSigner {
        /// The repeated signer.
        did: String,
    },
    /// A `Threshold` model lists its signers out of ascending order of their
    /// text forms' UTF-8 bytes (spec 05 §5.13.3).
    #[error("the Threshold model lists signer {did} out of ascending order")]
    UnsortedSigners {
        /// The first signer out of order.
        did: String,
    },
    /// A genesis `SingleAdmin` policy names an admin other than the creator
    /// (spec 05 §5.13.3: "At creation, `admin_did` is the `creator_did`").
    #[error("the genesis SingleAdmin policy names admin {admin}, not the creator {creator}")]
    GenesisAdminNotCreator {
        /// The policy's `admin_did`.
        admin: String,
        /// The context's creator.
        creator: String,
    },
    /// The stored governance model configuration differs from the one the
    /// genesis params and the role state determine.
    #[error("the stored governance model configuration differs in its {field}")]
    GovernanceConfigDiffers {
        /// `"model"`, `"admin"`, `"signers"` or `"threshold"`.
        field: &'static str,
    },
    /// The record names no admin.
    #[error("the role-state record names no admin")]
    AdminMissing,
    /// The record holds signers under a ceiling without `GovernanceVote`,
    /// which [`ContextRoleState::check_signer_ceiling`] refuses.
    #[error("the role-state record holds signers under a ceiling without governance:vote")]
    SignerCeilingLacksVote,
}

/// The stored form of a [`ContextRoleState`], the one a `ContextSnapshot`
/// carries (persistence and the signed export).
///
/// It holds no role definitions: no `GovernanceAction` defines, changes or
/// removes a role (`05-contexts.md` §5.13.3), so
/// [`ContextRoleState::from_record`] derives them from the genesis params and
/// no byte sequence can carry a definition the genesis params lack. Decoding
/// refuses an unknown field, so bytes that carry `role_definitions` or a
/// per-member signer grant do not decode. Decoding checks only the ceiling's
/// grammar; [`ContextRoleState::from_record`] checks every other rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleStateRecord {
    /// The context's unique identifier.
    pub context_id: String,
    /// The DID of the context creator (UCAN root issuer).
    pub creator_did: String,
    /// The capability ceiling in effect.
    pub ceiling: CapabilityCeiling,
    /// Role assignments: member DID -> assignment.
    pub assignments: HashMap<String, RoleAssignment>,
    /// Member DIDs, serialized content-sorted (§23.16.8, ADR-050).
    #[serde(with = "crate::serde_util::serde_sorted_set")]
    pub members: HashSet<String>,
    /// The signer set (ADR-031 §6).
    pub signers: BTreeSet<String>,
    /// The context's admin (ADR-031 §2, §6): the creator until a
    /// `TransferAdmin` names another.
    pub admin: String,
    /// Suspended capabilities per member DID, each set content-sorted.
    #[serde(with = "crate::serde_util::serde_sorted_set_map")]
    pub suspended_capabilities: HashMap<String, HashSet<Capability>>,
    /// Full blocks per member DID: the capabilities restored since the block,
    /// each set content-sorted.
    #[serde(with = "crate::serde_util::serde_sorted_set_map")]
    pub blocked: HashMap<String, HashSet<Capability>>,
}

/// The signer set and the ceiling that [`ContextRoleState::snapshot_signers`]
/// read.
///
/// Opaque, so [`ContextRoleState::restore_signers`] can only put back a pair
/// the state itself held, which [`ContextRoleState::check_signer_ceiling`]
/// accepted. A crate outside `scp-protocol` cannot build one:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::roles::{Capability, CapabilityCeiling, SignerSetSnapshot};
/// let _ = SignerSetSnapshot {
///     signers: std::collections::BTreeSet::from(["did:dht:mallory".to_owned()]),
///     ceiling: CapabilityCeiling::new([Capability::GovernanceVote]),
/// };
/// ```
///
/// The control compiles:
///
/// ```
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let snapshot = state.snapshot_signers();
/// state.restore_signers(snapshot);
/// assert_eq!(state.signers().len(), 0);
/// ```
#[derive(Debug, Clone)]
pub struct SignerSetSnapshot {
    signers: BTreeSet<String>,
    ceiling: CapabilityCeiling,
}

/// Encapsulates the role-related state for a context.
///
/// # What a member holds
///
/// A member holds capability `c` exactly when four conditions hold: no full
/// block of the member denies `c`; its context's ceiling in effect contains
/// `c`; no suspension of the member denies `c`; and either its assigned role's
/// genesis definition contains `c`, or `c` is in [`SIGNER_CAPABILITIES`] and
/// the member is in the signer set (`05-contexts.md` §5.3.2 step 8,
/// `07-trust-validation-and-capabilities.md` §7.2.2, ADR-031 §6).
/// [`Self::member_has_capability`] computes that answer from the stored
/// inputs on every call; no derived capability set and no per-member signer
/// grant is stored. A ceiling change rewrites no role and no signer set, so a
/// later raise of the ceiling restores what a role or the signer set gives.
///
/// `role_definitions` and `assignments` are private, so code outside this
/// module reads them through [`Self::role_definition`] and
/// [`Self::assignment`] and writes them only through this type's methods. A
/// crate outside `scp-protocol` cannot name the fields:
///
/// ```compile_fail,E0616
/// let state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let _ = state.role_definitions.len();
/// ```
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// state.assignments.clear();
/// ```
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// state.signers.clear();
/// ```
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// state.members.insert("did:dht:alice".to_owned());
/// ```
///
/// The ceiling, the admin, the suspensions and the blocks are private too,
/// so no crate outside `scp-protocol` widens the ceiling, names another
/// admin, or lifts a suspension or a block past this type's methods:
///
/// ```compile_fail,E0616
/// use scp_protocol::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
/// let mut state = ContextRoleState::empty_for_test();
/// state.ceiling = CapabilityCeiling::new([Capability::GovernancePropose]);
/// ```
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// state.admin = "did:dht:mallory".to_owned();
/// ```
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// state.suspended_capabilities.clear();
/// ```
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// state.blocked.clear();
/// ```
///
/// No crate outside `scp-protocol` builds the type with a struct literal,
/// even from a state it holds, so every state comes from [`Self::new`],
/// [`Self::from_genesis`] or [`Self::from_record`], each of which checks the
/// ceiling and the roles:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
/// let _ = ContextRoleState {
///     ceiling: CapabilityCeiling::new([Capability::GovernancePropose]),
///     ..ContextRoleState::empty_for_test()
/// };
/// ```
///
/// The control compiles, so each failure above comes from the field and not
/// from the setup:
///
/// ```
/// use scp_protocol::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
/// let _ = CapabilityCeiling::new([Capability::GovernancePropose]);
/// let state = ContextRoleState::empty_for_test();
/// assert!(state.ceiling().is_empty());
/// assert!(state.admin().is_empty());
/// assert!(state.suspended_for("did:dht:alice").is_none());
/// assert!(!state.is_blocked("did:dht:alice"));
/// ```
///
/// ```
/// let state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// assert_eq!(state.role_definitions().count(), 0);
/// assert_eq!(state.assignments().count(), 0);
/// assert!(!state.is_signer("did:dht:alice"));
/// assert!(!state.is_member("did:dht:alice"));
/// ```
///
/// The type is not serialized: [`Self::to_record`] produces the stored
/// [`RoleStateRecord`], and [`Self::from_record`] rebuilds the state from one
/// and the genesis params, refusing a record that breaks their rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextRoleState {
    /// The context's unique identifier.
    pub context_id: String,
    /// The DID of the context creator (UCAN root issuer).
    pub creator_did: String,
    /// The capability ceiling in effect.
    ///
    /// PRIVATE (`pub(crate)`) — ADR-049 §9 downward-authorization Class-S field.
    /// Cross-crate reads go through [`Self::ceiling`]; the whole-ceiling WRITE
    /// goes through [`Self::set_ceiling`].
    pub(crate) ceiling: CapabilityCeiling,
    /// Every role definition, keyed by role name: the built-in roles over the
    /// genesis ceiling plus the genesis custom roles. Written only by
    /// [`Self::new`] and [`Self::from_record`] (and the fixture writer),
    /// because no `GovernanceAction` defines, changes, or removes a role
    /// (`05-contexts.md` §5.13.3).
    role_definitions: HashMap<String, RoleDefinition>,
    /// Current role assignments: member DID -> assignment.
    assignments: HashMap<String, RoleAssignment>,
    /// Set of member DIDs currently in the context.
    ///
    /// PRIVATE (`pub(crate)`): a member that the signer set names holds the
    /// [`SIGNER_CAPABILITIES`], and the admin acts only while it is a member,
    /// so an insert can grant. Its writers are [`Self::new`] (the creator, for
    /// [`Self::from_genesis`]), [`Self::admit`], [`Self::remove_member`],
    /// [`Self::from_record`], and, under `test` or the `testing` feature,
    /// `empty_for_test_with_ceiling`, `insert_member_for_test`,
    /// `insert_admin_for_test` and this module's unit tests. Cross-crate reads go through
    /// [`Self::members`] and [`Self::is_member`].
    pub(crate) members: HashSet<String>,
    /// The signer set (ADR-031 §6): the `signers` of a `Threshold` model,
    /// empty under every other model. A member in it holds the
    /// [`SIGNER_CAPABILITIES`] the ceiling in effect contains.
    ///
    /// PRIVATE (`pub(crate)`) — ADR-049 §9 Class-S field. Written only by
    /// [`Self::add_signer`], [`Self::remove_signer`] and
    /// [`Self::restore_signers`], each reached through a whole
    /// `&mut ContextRoleState` inside a fail-closed combinator.
    pub(crate) signers: BTreeSet<String>,
    /// The context's admin (ADR-031 §2, §6): the creator at genesis, changed
    /// only by [`Self::transfer_admin`]. It is the `admin_did` of a
    /// `SingleAdmin` governance policy, the one copy a governance engine reads
    /// through [`Self::governance_roster`]. Like a signer, an admin that leaves
    /// stays named here, and acts only while it is a member.
    ///
    /// PRIVATE (`pub(crate)`) — ADR-049 §9 Class-S field.
    pub(crate) admin: String,
    /// Suspended capabilities per member DID. A member whose DID appears here
    /// is denied the listed capabilities even if its role or the signer set
    /// gives them.
    ///
    /// PRIVATE (`pub(crate)`) — ADR-049 §9 downward-authorization Class-S field. A
    /// suspension GROW that a coalesce-window rollback loses re-grants a
    /// capability the caller observed as denied. Cross-crate reads go through
    /// [`Self::suspended_for`]. The inherent GROW mutators
    /// ([`Self::suspend_capabilities`], [`Self::suspend_all`]) are `pub`, so the
    /// caller persists the GROW fail-closed before ack (see those methods' docs).
    pub(crate) suspended_capabilities: HashMap<String, HashSet<Capability>>,
    /// Full blocks per member DID (`SuspendAccess`): a blocked member holds
    /// only the capabilities its entry lists, those a `RestoreAccess` named
    /// since the block, and only when every other condition holds.
    ///
    /// PRIVATE (`pub(crate)`) — ADR-049 §9 downward-authorization Class-S
    /// field, under the same GROW discipline as `suspended_capabilities`.
    pub(crate) blocked: HashMap<String, HashSet<Capability>>,
}

/// The membership inputs of a capability answer: who is a member, which role
/// each member holds, and who is in the signer set.
///
/// [`ContextRoleState`] keeps them as a member set, a map of role assignments
/// and a signer set; the governance state of
/// `07-trust-validation-and-capabilities.md` §7.3.1.1 keeps them as a map of
/// members to role names and its governance configuration's signers. Each
/// supplies a roster, so [`HeldCapabilities::holds`] decides every capability
/// answer for both.
pub(crate) trait MemberRoster {
    /// Whether `member_did` is a member.
    fn is_member(&self, member_did: &str) -> bool;

    /// The name of the role `member_did` holds, or `None` when it holds none.
    fn role_of(&self, member_did: &str) -> Option<&str>;

    /// Whether `did` is in the signer set, member or not.
    fn is_signer(&self, did: &str) -> bool;
}

/// The roster of a [`ContextRoleState`]: its member set, its role
/// assignments and its signer set.
#[derive(Clone, Copy)]
struct AssignedRoster<'a> {
    members: &'a HashSet<String>,
    assignments: &'a HashMap<String, RoleAssignment>,
    signers: &'a BTreeSet<String>,
}

impl MemberRoster for AssignedRoster<'_> {
    fn is_member(&self, member_did: &str) -> bool {
        self.members.contains(member_did)
    }

    fn role_of(&self, member_did: &str) -> Option<&str> {
        self.assignments
            .get(member_did)
            .map(|assignment| assignment.role_name.as_str())
    }

    fn is_signer(&self, did: &str) -> bool {
        self.signers.contains(did)
    }
}

/// Shared read over the inputs of a capability answer. [`ContextRoleState`],
/// [`ContextRoleClassCParts`] and the governance state each build one, so the
/// three answer every query by the same code.
#[derive(Clone, Copy)]
pub(crate) struct HeldCapabilities<'a, R> {
    /// The capability ceiling in effect.
    pub(crate) ceiling: &'a CapabilityCeiling,
    /// Every role definition, keyed by role name.
    pub(crate) role_definitions: &'a HashMap<String, RoleDefinition>,
    /// The members, their roles and the signer set.
    pub(crate) roster: R,
    /// Suspended capabilities per member.
    pub(crate) suspended: &'a HashMap<String, HashSet<Capability>>,
    /// Full blocks per member: the capabilities restored since the block.
    pub(crate) blocked: &'a HashMap<String, HashSet<Capability>>,
}

impl<R: MemberRoster> HeldCapabilities<'_, R> {
    /// The capabilities `member_did`'s assigned role's definition lists, or
    /// none when the member holds no assignment.
    fn role_capabilities(&self, member_did: &str) -> Option<&HashSet<Capability>> {
        self.roster
            .role_of(member_did)
            .and_then(|role_name| self.role_definitions.get(role_name))
            .map(|role| &role.capabilities)
    }

    /// Whether `member_did` is a member in the signer set.
    fn member_signer(&self, member_did: &str) -> bool {
        self.roster.is_member(member_did) && self.roster.is_signer(member_did)
    }

    /// Whether `member_did`'s role or its place in the signer set gives
    /// `capability`, without the ceiling, a block or a suspension applied.
    fn granted(&self, member_did: &str, capability: &Capability) -> bool {
        self.role_capabilities(member_did)
            .is_some_and(|caps| caps.contains(capability))
            || SIGNER_CAPABILITIES.contains(capability) && self.member_signer(member_did)
    }

    /// The union of `member_did`'s role capabilities and the signer
    /// capabilities its place in the signer set gives, without the ceiling, a
    /// block or a suspension applied.
    pub(crate) fn granted_set(&self, member_did: &str) -> HashSet<Capability> {
        let mut caps = self
            .role_capabilities(member_did)
            .cloned()
            .unwrap_or_default();
        if self.member_signer(member_did) {
            caps.extend(SIGNER_CAPABILITIES.iter().cloned());
        }
        caps
    }

    /// Whether a full block of `member_did` denies `capability`: the member is
    /// blocked and no `RestoreAccess` since the block named `capability`.
    fn blocked_denies(&self, member_did: &str, capability: &Capability) -> bool {
        self.blocked
            .get(member_did)
            .is_some_and(|restored| !restored.contains(capability))
    }

    /// The `05-contexts.md` §5.3.2 step 8 and
    /// `07-trust-validation-and-capabilities.md` §7.2.2 rule; the block is
    /// checked first.
    pub(crate) fn holds(&self, member_did: &str, capability: &Capability) -> bool {
        !self.blocked_denies(member_did, capability)
            && self.ceiling.contains(capability)
            && !self
                .suspended
                .get(member_did)
                .is_some_and(|suspended| suspended.contains(capability))
            && self.granted(member_did, capability)
    }

    /// Every capability [`Self::holds`] answers true for.
    fn effective(&self, member_did: &str) -> HashSet<Capability> {
        let mut caps = self.granted_set(member_did);
        caps.retain(|cap| self.holds(member_did, cap));
        caps
    }
}

// ---------------------------------------------------------------------------
// Suspension, restoration and block transitions
//
// `07-trust-validation-and-capabilities.md` §7.2.2 states one rule for each.
// `ContextRoleState` and the governance state both call these functions, so
// neither keeps a second copy.
// ---------------------------------------------------------------------------

/// Adds `capabilities` to `member_did`'s suspended set and reports whether
/// the set grew (`SuspendCapability`, and the suspensions `RevokeAccess`
/// writes).
///
/// # Errors
///
/// [`RoleError::MemberNotInContext`] when `roster` does not hold
/// `member_did` as a member; nothing is written.
pub(crate) fn suspend_member(
    roster: &impl MemberRoster,
    suspended: &mut HashMap<String, HashSet<Capability>>,
    member_did: &str,
    capabilities: impl IntoIterator<Item = Capability>,
) -> Result<bool, RoleError> {
    if !roster.is_member(member_did) {
        return Err(RoleError::MemberNotInContext(member_did.to_owned()));
    }
    let entry = suspended.entry(member_did.to_owned()).or_default();
    let before = entry.len();
    entry.extend(capabilities);
    Ok(entry.len() != before)
}

/// Restores `capabilities` for `member_did` (`RestoreAccess`): removes them
/// from its suspended set, dropping a set that empties, and, when the member
/// is blocked, lifts the block for exactly these capabilities.
pub(crate) fn restore_member(
    suspended: &mut HashMap<String, HashSet<Capability>>,
    blocked: &mut HashMap<String, HashSet<Capability>>,
    member_did: &str,
    capabilities: &[Capability],
) {
    if let Some(set) = suspended.get_mut(member_did) {
        for cap in capabilities {
            set.remove(cap);
        }
        if set.is_empty() {
            suspended.remove(member_did);
        }
    }
    if let Some(restored) = blocked.get_mut(member_did) {
        restored.extend(capabilities.iter().cloned());
    }
}

/// Blocks `member_did` (`SuspendAccess`): a new block replaces an earlier one
/// and its restorations.
///
/// # Errors
///
/// [`RoleError::MemberNotInContext`] when `roster` does not hold
/// `member_did` as a member; nothing is written.
pub(crate) fn block_member(
    roster: &impl MemberRoster,
    blocked: &mut HashMap<String, HashSet<Capability>>,
    member_did: &str,
) -> Result<(), RoleError> {
    if !roster.is_member(member_did) {
        return Err(RoleError::MemberNotInContext(member_did.to_owned()));
    }
    blocked.insert(member_did.to_owned(), HashSet::new());
    Ok(())
}

/// The `AddSigner` rule (ADR-031 §6): `member_did` is a member, is not
/// already a signer, the signer set holds fewer than [`MAX_SIGNERS`], and the
/// ceiling in effect contains `GovernanceVote`, because §2 of ADR-031 requires
/// every signer to be able to vote.
///
/// # Errors
///
/// [`RoleError::MemberNotInContext`], or [`RoleError::Context`] carrying
/// [`ContextError::PermissionDenied`] for a member already in the set,
/// [`ContextError::LimitExceeded`] at [`MAX_SIGNERS`], or
/// [`ContextError::CeilingExcludesSignerCapability`].
pub(crate) fn check_signer_addition(
    roster: &impl MemberRoster,
    signer_count: usize,
    member_did: &str,
    ceiling: &CapabilityCeiling,
) -> Result<(), RoleError> {
    if !roster.is_member(member_did) {
        return Err(RoleError::MemberNotInContext(member_did.to_owned()));
    }
    if roster.is_signer(member_did) {
        return Err(ContextError::PermissionDenied(format!(
            "DID is already a signer: {member_did}"
        ))
        .into());
    }
    if signer_count >= MAX_SIGNERS {
        return Err(ContextError::LimitExceeded(format!(
            "threshold signer limit of {MAX_SIGNERS} exceeded"
        ))
        .into());
    }
    ContextRoleState::check_signer_ceiling(true, ceiling)?;
    Ok(())
}

/// The `Threshold` signer and threshold counts (ADR-031 §6): from one to
/// [`MAX_SIGNERS`] signers and a threshold from one to that count.
///
/// # Errors
///
/// [`RoleStateError::SignerCountOutOfRange`] or
/// [`RoleStateError::ThresholdOutOfRange`].
pub(crate) fn check_threshold_counts(signers: usize, threshold: u32) -> Result<(), RoleStateError> {
    if signers == 0 || signers > MAX_SIGNERS {
        return Err(RoleStateError::SignerCountOutOfRange { count: signers });
    }
    if threshold == 0 || usize::try_from(threshold).map_or(true, |t| t > signers) {
        return Err(RoleStateError::ThresholdOutOfRange { threshold, signers });
    }
    Ok(())
}

/// The role definitions a context of `mode` with genesis ceiling `ceiling`
/// and genesis custom roles `custom_roles` holds: the built-in roles of `mode`
/// over `ceiling` (spec 05 §5.5.1: [`builtin_roles`], and in a broadcast
/// context [`builtin_broadcast_roles`] too), then each custom role, which must
/// have a valid name, lie within `ceiling`, and name no role defined before it.
///
/// # Errors
///
/// [`RoleError::InvalidCeilingCategory`], [`RoleError::InvalidRoleName`],
/// [`RoleError::CapabilityOutsideCeiling`] or
/// [`RoleError::DuplicateRoleName`].
pub(crate) fn genesis_role_definitions(
    mode: ContextMode,
    ceiling: &CapabilityCeiling,
    custom_roles: Vec<RoleDefinition>,
) -> Result<HashMap<String, RoleDefinition>, RoleError> {
    // Ceiling-entry grammar enforcement (spec §5.3.1.1): every
    // context-creation path routes through this function.
    ceiling.validate_entries()?;
    for role in &custom_roles {
        CustomRoleName::try_from(role.name.as_str())?;
        validate_role_definition(role, ceiling)?;
    }
    let mode_roles = match mode {
        ContextMode::Encrypted => Vec::new(),
        ContextMode::Broadcast => builtin_broadcast_roles(ceiling),
    };
    let mut definitions = HashMap::new();
    for role in builtin_roles(ceiling)
        .into_iter()
        .chain(mode_roles)
        .chain(custom_roles)
    {
        if let Some(earlier) = definitions.insert(role.name.clone(), role) {
            return Err(RoleError::DuplicateRoleName(earlier.name));
        }
    }
    Ok(definitions)
}

impl ContextRoleState {
    /// Creates a new `ContextRoleState` with an empty signer set.
    ///
    /// The built-in roles of `mode` are automatically added to the role
    /// definitions.
    /// The creator is automatically assigned the `admin` role. Production
    /// creation goes through [`Self::from_genesis`], which also seeds the
    /// signer set.
    ///
    /// # Errors
    ///
    /// Returns [`RoleError::InvalidCeilingCategory`] for a malformed ceiling
    /// entry, [`RoleError::InvalidRoleName`] for a bad custom role name,
    /// [`RoleError::ReservedRoleName`] for a custom role named for a built-in
    /// role, and [`RoleError::CapabilityOutsideCeiling`] if any custom role
    /// definition includes capabilities outside the ceiling.
    pub fn new(
        context_id: impl Into<String>,
        creator_did: impl Into<String>,
        mode: ContextMode,
        ceiling: CapabilityCeiling,
        custom_roles: Vec<RoleDefinition>,
        clock: &dyn Clock,
    ) -> Result<Self, RoleError> {
        let creator_did = creator_did.into();
        let role_definitions = genesis_role_definitions(mode, &ceiling, custom_roles)?;
        let mut state = Self {
            context_id: context_id.into(),
            creator_did: creator_did.clone(),
            ceiling,
            role_definitions,
            assignments: HashMap::new(),
            members: HashSet::from([creator_did.clone()]),
            signers: BTreeSet::new(),
            admin: creator_did.clone(),
            suspended_capabilities: HashMap::new(),
            blocked: HashMap::new(),
        };
        // Auto-assign creator as admin. `builtin_roles` always defines
        // `admin`, so the lookup cannot miss.
        state
            .class_c_parts()
            .system_assign_role(&creator_did, "admin", clock)?;
        Ok(state)
    }

    /// The role state a context holds at genesis: [`Self::new`] over the
    /// mode, the genesis ceiling and the custom `roles` of `params`, with the
    /// signer set that its `Threshold` model names. Context creation and Welcome join
    /// both build their role state here, so a decoded record's derived
    /// definitions equal what creation built.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], and [`RoleError::Context`] carrying
    /// [`ContextError::RoleStateRejected`] when the governance model breaks
    /// [`Self::check_genesis_signers`] or [`Self::check_genesis_admin`], or
    /// [`ContextError::CeilingExcludesSignerCapability`] when it names signers
    /// and the genesis ceiling breaks [`Self::check_signer_ceiling`].
    pub fn from_genesis(
        context_id: impl Into<String>,
        creator_did: impl Into<String>,
        params: &ContextParams,
        clock: &dyn Clock,
    ) -> Result<Self, RoleError> {
        let creator_did = creator_did.into();
        Self::check_genesis_signers(&params.governance)
            .and_then(|()| Self::check_genesis_admin(&params.governance, &creator_did))
            .map_err(|e| RoleError::Context(ContextError::RoleStateRejected(e)))?;
        let ceiling = CapabilityCeiling::new(params.ceiling.iter().cloned());
        Self::check_signer_ceiling(Self::model_names_signers(&params.governance), &ceiling)?;
        let mut state = Self::new(
            context_id,
            creator_did,
            params.mode,
            ceiling,
            params.roles.clone(),
            clock,
        )?;
        state.signers = params
            .governance
            .signers()
            .iter()
            .map(|did| did.as_ref().to_owned())
            .collect();
        Ok(state)
    }

    /// The stored form of this state, without its role definitions.
    #[must_use]
    pub fn to_record(&self) -> RoleStateRecord {
        RoleStateRecord {
            context_id: self.context_id.clone(),
            creator_did: self.creator_did.clone(),
            ceiling: self.ceiling.clone(),
            assignments: self.assignments.clone(),
            members: self.members.clone(),
            signers: self.signers.clone(),
            admin: self.admin.clone(),
            suspended_capabilities: self.suspended_capabilities.clone(),
            blocked: self.blocked.clone(),
        }
    }

    /// Rebuilds a state from its stored `record`, the carrying snapshot's
    /// `context_id` and stored `threshold`, and its context's genesis
    /// `params`, deriving the role definitions from `params` and refusing a
    /// record that breaks a rule `params` or its governance model sets. The
    /// signer and threshold rules are [`Self::check_signer_rules`], the ones
    /// creation applies.
    ///
    /// # Errors
    ///
    /// - [`RoleStateError::ContextIdMismatch`] when the record names another
    ///   context.
    /// - [`RoleStateError::CeilingMalformed`] for a stored ceiling that breaks
    ///   the ceiling-entry grammar.
    /// - [`RoleStateError::GenesisRolesInvalid`] when `params` define a role or
    ///   ceiling entry that context creation refuses.
    /// - [`RoleStateError::AssignmentKeyMismatch`] and
    ///   [`RoleStateError::AssignmentRoleUndefined`] for an assignment keyed by
    ///   another member or naming a role the genesis params do not define.
    /// - [`RoleStateError::EntryForNonMember`] for an assignment, suspension or
    ///   block of a non-member.
    /// - Every error of [`Self::check_signer_rules`] for the signer set and
    ///   `threshold`.
    /// - [`RoleStateError::SignerCeilingLacksVote`] for signers under a
    ///   ceiling that [`Self::check_signer_ceiling`] refuses.
    /// - [`RoleStateError::AdminMissing`] for a record that names no admin.
    /// - [`RoleStateError::CeilingDiffersFromGenesis`] for a stored ceiling
    ///   that differs from an immutable genesis ceiling.
    pub fn from_record(
        record: RoleStateRecord,
        context_id: &str,
        threshold: u32,
        params: &ContextParams,
    ) -> Result<Self, RoleStateError> {
        if record.context_id != context_id {
            return Err(RoleStateError::ContextIdMismatch {
                record: record.context_id,
                snapshot: context_id.to_owned(),
            });
        }
        record
            .ceiling
            .validate_entries()
            .map_err(|e| RoleStateError::CeilingMalformed(e.to_string()))?;
        let genesis_ceiling = CapabilityCeiling::new(params.ceiling.iter().cloned());
        let role_definitions =
            genesis_role_definitions(params.mode, &genesis_ceiling, params.roles.clone())
                .map_err(|e| RoleStateError::GenesisRolesInvalid(e.to_string()))?;
        for (key, assignment) in &record.assignments {
            if *key != assignment.member_did {
                return Err(RoleStateError::AssignmentKeyMismatch {
                    key: key.clone(),
                    member_did: assignment.member_did.clone(),
                });
            }
            if !role_definitions.contains_key(&assignment.role_name) {
                return Err(RoleStateError::AssignmentRoleUndefined {
                    member_did: assignment.member_did.clone(),
                    role_name: assignment.role_name.clone(),
                });
            }
        }
        for (entry, keys) in [
            ("assignment", record.assignments.keys().collect::<Vec<_>>()),
            ("suspension", record.suspended_capabilities.keys().collect()),
            ("block", record.blocked.keys().collect()),
        ] {
            if let Some(stranger) = keys.into_iter().find(|did| !record.members.contains(*did)) {
                return Err(RoleStateError::EntryForNonMember {
                    entry,
                    member_did: stranger.clone(),
                });
            }
        }
        Self::check_signer_rules(&params.governance, record.signers.len(), threshold)?;
        Self::check_signer_ceiling(!record.signers.is_empty(), &record.ceiling)
            .map_err(|_| RoleStateError::SignerCeilingLacksVote)?;
        if record.admin.is_empty() {
            return Err(RoleStateError::AdminMissing);
        }
        if params.ceiling_policy == CeilingPolicy::Immutable && record.ceiling != genesis_ceiling {
            return Err(RoleStateError::CeilingDiffersFromGenesis);
        }
        Ok(Self {
            context_id: record.context_id,
            creator_did: record.creator_did,
            ceiling: record.ceiling,
            role_definitions,
            assignments: record.assignments,
            members: record.members,
            signers: record.signers,
            admin: record.admin,
            suspended_capabilities: record.suspended_capabilities,
            blocked: record.blocked,
        })
    }

    /// The genesis role rules of `params`, the ones [`Self::from_genesis`]
    /// and [`Self::from_record`] apply: the ceiling-entry grammar, and a valid
    /// name and a definition inside the genesis ceiling for each custom role.
    /// `validate_params` calls it, so a Welcome join refuses such params
    /// before it consumes its `KeyPackage`.
    ///
    /// # Errors
    ///
    /// [`RoleError::InvalidCeilingCategory`], [`RoleError::InvalidRoleName`],
    /// [`RoleError::ReservedRoleName`] or
    /// [`RoleError::CapabilityOutsideCeiling`].
    pub fn check_genesis_roles(params: &ContextParams) -> Result<(), RoleError> {
        genesis_role_definitions(
            params.mode,
            &CapabilityCeiling::new(params.ceiling.iter().cloned()),
            params.roles.clone(),
        )
        .map(|_| ())
    }

    /// The signer and threshold rules of `model`, the one rule set that
    /// context creation, Welcome join, import and restore apply (ADR-031 §6):
    /// a `Threshold` model holds from one to [`MAX_SIGNERS`] distinct signers
    /// and a threshold from one to that count; every other model holds no
    /// signer and a zero threshold.
    ///
    /// # Errors
    ///
    /// [`RoleStateError::SignerCountOutOfRange`],
    /// [`RoleStateError::SignersOutsideModel`],
    /// [`RoleStateError::ThresholdOutOfRange`] or
    /// [`RoleStateError::ThresholdOutsideModel`].
    pub fn check_signer_rules(
        model: &GovernanceModelConfig,
        signers: usize,
        threshold: u32,
    ) -> Result<(), RoleStateError> {
        match model {
            GovernanceModelConfig::Threshold { .. } => check_threshold_counts(signers, threshold)?,
            GovernanceModelConfig::SingleAdmin { .. }
            | GovernanceModelConfig::Majority { .. }
            | GovernanceModelConfig::Unanimity { .. } => {
                if signers != 0 {
                    return Err(RoleStateError::SignersOutsideModel { count: signers });
                }
                if threshold != 0 {
                    return Err(RoleStateError::ThresholdOutsideModel { threshold });
                }
            }
        }
        Ok(())
    }

    /// The Threshold ceiling rule (ADR-031 §6, `07-trust-validation-and-capabilities.md`
    /// §7.2.2): a role state whose signer set is non-empty holds a ceiling
    /// that contains `GovernanceVote`, so its signers can always vote and the
    /// context can always govern. Every writer of the ceiling or the signer
    /// set applies it ([`Self::from_genesis`], [`Self::from_record`],
    /// [`Self::set_ceiling`], [`Self::add_signer`],
    /// [`Self::restore_signers`]), and so do creation's params validation and
    /// the `ModifyCeiling` model check, so no other site states the rule.
    ///
    /// # Errors
    ///
    /// [`ContextError::CeilingExcludesSignerCapability`] when `has_signers`
    /// and `ceiling` lacks `GovernanceVote`.
    pub fn check_signer_ceiling(
        has_signers: bool,
        ceiling: &CapabilityCeiling,
    ) -> Result<(), ContextError> {
        if has_signers && !ceiling.contains(&Capability::GovernanceVote) {
            return Err(ContextError::CeilingExcludesSignerCapability);
        }
        Ok(())
    }

    /// Whether `model` names a signer, the `has_signers` that
    /// [`Self::check_signer_ceiling`] reads for a genesis declaration.
    #[must_use]
    pub const fn model_names_signers(model: &GovernanceModelConfig) -> bool {
        matches!(model, GovernanceModelConfig::Threshold { signers, .. } if !signers.is_empty())
    }

    /// [`Self::check_signer_rules`] over the signer list and threshold a
    /// genesis `model` names, refusing a repeated signer first, so creation
    /// and Welcome join refuse every model a later restore would refuse.
    ///
    /// # Errors
    ///
    /// [`RoleStateError::DuplicateSigner`],
    /// [`RoleStateError::UnsortedSigners`], or an error of
    /// [`Self::check_signer_rules`].
    pub fn check_genesis_signers(model: &GovernanceModelConfig) -> Result<(), RoleStateError> {
        let GovernanceModelConfig::Threshold {
            threshold, signers, ..
        } = model
        else {
            return Self::check_signer_rules(model, 0, 0);
        };
        let mut distinct: BTreeSet<&scp_did::DID> = BTreeSet::new();
        if let Some(repeated) = signers.iter().find(|&did| !distinct.insert(did)) {
            return Err(RoleStateError::DuplicateSigner {
                did: repeated.as_ref().to_owned(),
            });
        }
        Self::check_signer_rules(model, distinct.len(), *threshold)?;
        // Creation writes the signers sorted, and the decoder refuses any
        // other order; a model built in memory meets the same rule here.
        match model.check_signer_order() {
            Ok(()) => Ok(()),
            Err(
                GovernancePolicyError::UnsortedSigners { did }
                | GovernancePolicyError::RepeatedSigner { did },
            ) => Err(RoleStateError::UnsortedSigners { did }),
        }
    }

    /// Spec 05 §5.13.3: "At creation, `admin_did` is the `creator_did`". The
    /// role state's admin starts as the creator, so a genesis `SingleAdmin`
    /// policy naming anyone else would commit, in `governance_policy_hash`,
    /// an admin the context does not use. Creation and Welcome join both
    /// build their role state through [`Self::from_genesis`], which applies
    /// this check.
    ///
    /// # Errors
    ///
    /// [`RoleStateError::GenesisAdminNotCreator`] when `model` is
    /// `SingleAdmin` and its `admin_did` is not `creator_did`.
    pub fn check_genesis_admin(
        model: &GovernanceModelConfig,
        creator_did: &str,
    ) -> Result<(), RoleStateError> {
        match model {
            GovernanceModelConfig::SingleAdmin { admin_did }
                if admin_did.as_ref() != creator_did =>
            {
                Err(RoleStateError::GenesisAdminNotCreator {
                    admin: admin_did.as_ref().to_owned(),
                    creator: creator_did.to_owned(),
                })
            }
            GovernanceModelConfig::SingleAdmin { .. }
            | GovernanceModelConfig::Threshold { .. }
            | GovernanceModelConfig::Majority { .. }
            | GovernanceModelConfig::Unanimity { .. } => Ok(()),
        }
    }

    /// The admin, the signer set and `threshold` as a governance engine reads
    /// them (ADR-031 §6): the admin and whether it is a member, every signer,
    /// and the signers that hold `GovernanceVote` under the capability answer
    /// of [`Self::member_has_capability`], so a signer that is not a member,
    /// is suspended or blocked from voting, or sits under a ceiling without
    /// `GovernanceVote` neither votes nor counts (`07-trust-validation-and-capabilities.md`
    /// §7.3.1.1), and the members that hold `GovernanceVote` under the same
    /// answer, the voters of a `Majority` or `Unanimity` model (spec 05
    /// §5.13.3). The runtime builds this for each engine call from the
    /// context's stored threshold.
    #[must_use]
    pub fn governance_roster(
        &self,
        threshold: u32,
    ) -> crate::context::governance::GovernanceRoster {
        let did = |s: &String| scp_did::DID::from(s.as_str());
        let held = self.held();
        crate::context::governance::GovernanceRoster {
            admin: Some(did(&self.admin)),
            admin_is_member: self.members.contains(&self.admin),
            signers: self.signers.iter().map(did).collect(),
            voting: self
                .signers
                .iter()
                .filter(|s| held.holds(s, &Capability::GovernanceVote))
                .map(did)
                .collect(),
            vote_holders: {
                let mut holders: Vec<scp_did::DID> = self
                    .members
                    .iter()
                    .filter(|m| held.holds(m, &Capability::GovernanceVote))
                    .map(did)
                    .collect();
                holders.sort();
                holders
            },
            threshold,
        }
    }

    /// The context's admin (ADR-031 §2): the creator until a `TransferAdmin`
    /// names another.
    #[must_use]
    pub fn admin(&self) -> &str {
        &self.admin
    }

    /// Names `member_did` the context's admin (`TransferAdmin`). The caller
    /// persists the change fail-closed, as for every Class-S field.
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`] when `member_did` is not a member;
    /// nothing is written.
    pub fn transfer_admin(&mut self, member_did: &str) -> Result<(), RoleError> {
        if !self.members.contains(member_did) {
            return Err(RoleError::MemberNotInContext(member_did.to_owned()));
        }
        member_did.clone_into(&mut self.admin);
        Ok(())
    }

    /// Construct an EMPTY `ContextRoleState` skeleton (ADR-049 §9). `#[doc(hidden)]`
    /// — a test-fixture constructor, exposed `pub` so cross-crate test fixtures
    /// can build the skeleton now that the fields are private. Production
    /// construction goes through [`Self::from_genesis`]; this empty shape
    /// defines no role, holds no member, and grants nothing. Compiled only
    /// under `test` or the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[must_use]
    pub fn empty_for_test() -> Self {
        Self::empty_for_test_with_ceiling(CapabilityCeiling::new(std::iter::empty()))
    }

    /// The [`Self::empty_for_test`] skeleton holding `ceiling`, for a fixture
    /// whose genesis params name that ceiling: restore refuses a stored
    /// ceiling that differs from an immutable genesis ceiling, so a persisted
    /// fixture carries the genesis one. `#[doc(hidden)]`; compiled only under
    /// `test` or the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[must_use]
    pub fn empty_for_test_with_ceiling(ceiling: CapabilityCeiling) -> Self {
        Self {
            context_id: String::new(),
            creator_did: String::new(),
            ceiling,
            role_definitions: HashMap::new(),
            assignments: HashMap::new(),
            members: HashSet::new(),
            signers: BTreeSet::new(),
            admin: String::new(),
            suspended_capabilities: HashMap::new(),
            blocked: HashMap::new(),
        }
    }

    const fn roster(&self) -> AssignedRoster<'_> {
        AssignedRoster {
            members: &self.members,
            assignments: &self.assignments,
            signers: &self.signers,
        }
    }

    const fn held(&self) -> HeldCapabilities<'_, AssignedRoster<'_>> {
        HeldCapabilities {
            ceiling: &self.ceiling,
            role_definitions: &self.role_definitions,
            roster: self.roster(),
            suspended: &self.suspended_capabilities,
            blocked: &self.blocked,
        }
    }

    /// Returns `true` exactly when `member_did` holds `capability`: no full
    /// block denies it, the ceiling in effect contains it, no suspension
    /// denies it, and the member's role definition or its place in the signer
    /// set gives it (type docs).
    #[must_use]
    pub fn member_has_capability(&self, member_did: &str, capability: &Capability) -> bool {
        self.held().holds(member_did, capability)
    }

    /// Every capability `member_did` holds under [`Self::member_has_capability`].
    #[must_use]
    pub fn effective_capabilities(&self, member_did: &str) -> HashSet<Capability> {
        self.held().effective(member_did)
    }

    /// The genesis definition of role `name`, not masked by the ceiling.
    #[must_use]
    pub fn role_definition(&self, name: &str) -> Option<&RoleDefinition> {
        self.role_definitions.get(name)
    }

    /// Every role definition, not masked by the ceiling, in no fixed order.
    pub fn role_definitions(&self) -> impl Iterator<Item = &RoleDefinition> {
        self.role_definitions.values()
    }

    /// `member_did`'s role assignment, if it holds one.
    #[must_use]
    pub fn assignment(&self, member_did: &str) -> Option<&RoleAssignment> {
        self.assignments.get(member_did)
    }

    /// Every role assignment, in no fixed order.
    pub fn assignments(&self) -> impl Iterator<Item = &RoleAssignment> {
        self.assignments.values()
    }

    /// The member set, in no fixed order.
    #[must_use]
    pub const fn members(&self) -> &HashSet<String> {
        &self.members
    }

    /// Whether `did` is a member.
    #[must_use]
    pub fn is_member(&self, did: &str) -> bool {
        self.members.contains(did)
    }

    /// Checks that `role_name` is defined and returns the admission of
    /// `member_did` under it, for [`Self::admit`]. Admission runs this before
    /// its irreversible step (the MLS add), so the admission that follows
    /// cannot fail (spec 05 §5.3.2 step 8).
    ///
    /// # Errors
    ///
    /// [`RoleError::RoleNotFound`]; nothing is written.
    pub fn check_admission(
        &self,
        member_did: &str,
        role_name: &str,
    ) -> Result<Admission, RoleError> {
        let role = self
            .role_definitions
            .get(role_name)
            .ok_or_else(|| RoleError::RoleNotFound(role_name.to_owned()))?
            .clone();
        Ok(Admission {
            member_did: member_did.to_owned(),
            role,
        })
    }

    /// Admits the member `admission` names: adds it to the member set and
    /// assigns the role [`Self::check_admission`] found, minting a token for
    /// each of the role's capabilities the ceiling in effect contains. It
    /// cannot fail. Admission writes nothing for a signer: a member the signer
    /// set names holds its signer capabilities from this moment (ADR-031 §6).
    ///
    /// # §9 caller obligation (ADR-049 §9)
    ///
    /// A member insert can give signer capabilities, so the caller holds the
    /// whole `&mut` only inside a fail-closed-persisting combinator.
    pub fn admit(&mut self, admission: Admission, clock: &dyn Clock) -> Vec<UcanToken> {
        let Admission { member_did, role } = admission;
        self.members.insert(member_did.clone());
        self.class_c_parts()
            .apply_assignment(&member_did, &role, clock)
    }

    /// Adds `member_did` to the member set with no role, for a test fixture.
    /// Compiled only under `test` or the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    pub fn insert_member_for_test(&mut self, member_did: impl Into<String>) {
        self.members.insert(member_did.into());
    }

    /// Adds `admin_did` to the member set and names it the admin, as genesis
    /// does for the creator, for a test fixture. Compiled only under `test` or
    /// the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    pub fn insert_admin_for_test(&mut self, admin_did: impl Into<String>) {
        let admin_did = admin_did.into();
        self.members.insert(admin_did.clone());
        self.admin = admin_did;
    }

    /// Whether `did` is in the signer set, member or not.
    #[must_use]
    pub fn is_signer(&self, did: &str) -> bool {
        self.signers.contains(did)
    }

    /// The signer set, in sorted order.
    #[must_use]
    pub fn signers(&self) -> impl ExactSizeIterator<Item = &String> {
        self.signers.iter()
    }

    /// Adds `member_did` to the signer set (ADR-031 §6, `AddSigner`).
    ///
    /// Checked before any write: the member must be in the context, must not
    /// already be a signer, the set must hold fewer than [`MAX_SIGNERS`], and
    /// the ceiling in effect must contain `GovernanceVote`, because §2 of
    /// ADR-031 requires every signer to be able to vote.
    ///
    /// # §9 caller obligation (ADR-049 §9)
    ///
    /// The signer set is Class S: the caller holds the whole `&mut` only inside
    /// a fail-closed-persisting combinator.
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`], or [`RoleError::Context`] carrying
    /// [`ContextError::CeilingExcludesSignerCapability`],
    /// [`ContextError::PermissionDenied`] for a member already in the set, or
    /// [`ContextError::LimitExceeded`] at [`MAX_SIGNERS`]. Nothing is written.
    pub fn add_signer(&mut self, member_did: &str) -> Result<(), RoleError> {
        check_signer_addition(
            &self.roster(),
            self.signers.len(),
            member_did,
            &self.ceiling,
        )?;
        self.signers.insert(member_did.to_owned());
        Ok(())
    }

    /// Removes `did` from the signer set (`RemoveSigner`,
    /// `RemoveInactiveSigner`) and reports whether it was there. A
    /// governance capability the member's role gives stays held.
    pub fn remove_signer(&mut self, did: &str) -> bool {
        self.signers.remove(did)
    }

    /// Reads the signer set and the ceiling for a later
    /// [`Self::restore_signers`].
    #[must_use]
    pub fn snapshot_signers(&self) -> SignerSetSnapshot {
        SignerSetSnapshot {
            signers: self.signers.clone(),
            ceiling: self.ceiling.clone(),
        }
    }

    /// Puts back the signer set and the ceiling `snapshot` read, for a
    /// fail-closed combinator that restores its Class-S state when its
    /// persist fails. The pair is one this state held, so it meets
    /// [`Self::check_signer_ceiling`]; restoring the signer set alone could
    /// pair it with a ceiling lowered after the snapshot.
    pub fn restore_signers(&mut self, snapshot: SignerSetSnapshot) {
        self.signers = snapshot.signers;
        self.ceiling = snapshot.ceiling;
    }

    /// Adds `role` to the role definitions of a test fixture.
    ///
    /// Compiled only under `test` or the `testing` feature. It refuses a role
    /// whose capabilities the ceiling in effect does not contain, so a fixture
    /// cannot define a right its ceiling never allowed.
    ///
    /// # Errors
    ///
    /// [`RoleError::CapabilityOutsideCeiling`] for the first capability outside
    /// the ceiling; the state is unchanged.
    #[cfg(any(test, feature = "testing"))]
    pub fn define_role_for_test(&mut self, role: RoleDefinition) -> Result<(), RoleError> {
        validate_role_definition(&role, &self.ceiling)?;
        self.role_definitions.insert(role.name.clone(), role);
        Ok(())
    }

    /// Fixture writer: gives `member_did` the capabilities `capabilities`
    /// besides those its current role gives, by assigning it a role named
    /// `fixture:<member_did>` that lists both.
    ///
    /// Compiled only under `test` or the `testing` feature, which the
    /// runtime's `outlet-capability-test-grant` seam enables. It never widens
    /// the ceiling: it refuses a capability the ceiling in effect does not
    /// contain and a non-member, before any write. A role
    /// named this way is not a genesis role, so a state holding one does not
    /// survive a [`Self::to_record`] and [`Self::from_record`] round trip:
    /// restore refuses it with [`RoleStateError::AssignmentRoleUndefined`].
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`] or
    /// [`RoleError::CapabilityOutsideCeiling`]; nothing is written.
    #[cfg(any(test, feature = "testing"))]
    pub fn assign_fixture_capabilities(
        &mut self,
        member_did: &str,
        capabilities: &[Capability],
        clock: &dyn Clock,
    ) -> Result<Vec<UcanToken>, RoleError> {
        let name = format!("fixture:{member_did}");
        if !self.members.contains(member_did) {
            return Err(RoleError::MemberNotInContext(member_did.to_owned()));
        }
        if let Some(outside) = capabilities.iter().find(|cap| !self.ceiling.contains(cap)) {
            return Err(RoleError::CapabilityOutsideCeiling {
                role: name,
                capability: outside.clone(),
            });
        }
        let mut granted = self
            .held()
            .role_capabilities(member_did)
            .cloned()
            .unwrap_or_default();
        granted.extend(capabilities.iter().cloned());
        self.role_definitions.insert(
            name.clone(),
            RoleDefinition {
                name: name.clone(),
                capabilities: granted,
            },
        );
        self.class_c_parts()
            .system_assign_role(member_did, &name, clock)
    }

    /// Suspends specific capabilities for a member.
    ///
    /// The capabilities are added to the member's suspended set. While
    /// suspended, `member_has_capability` returns `false` for these
    /// capabilities even if the member's role grants them.
    ///
    /// # §9 caller obligation (ADR-049 §9 — downward-auth GROW)
    ///
    /// This is a DOWNWARD-AUTHORIZATION GROW: a coalesce-window crash that rolled
    /// it back would re-grant a capability the caller observed as denied. The
    /// CALLER MUST persist the resulting `suspended_capabilities` GROW
    /// **fail-closed before ack**: hold the `&mut ContextRoleState` only inside a
    /// fail-closed-persisting combinator, or use the consequence-only role view.
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`] when `member_did` is not a member, so
    /// no writer stores a suspension that a restore refuses; nothing is
    /// written.
    pub fn suspend_capabilities(
        &mut self,
        member_did: &str,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Result<(), RoleError> {
        self.class_c_parts()
            .suspend(member_did, capabilities)
            .map(|_| ())
    }

    /// Restores capabilities for a member (`RestoreAccess`): removes them from
    /// the member's suspended set and, when the member is blocked, lifts the
    /// block for exactly these capabilities. An empty suspended set is removed.
    pub fn restore_capabilities(&mut self, member_did: &str, capabilities: &[Capability]) {
        restore_member(
            &mut self.suspended_capabilities,
            &mut self.blocked,
            member_did,
            capabilities,
        );
    }

    /// Whether `restore_capabilities(member_did, capabilities)` would lift
    /// anything: a listed capability is suspended, or the member is blocked
    /// and a listed capability is not yet restored since the block.
    #[must_use]
    pub fn restores_anything(&self, member_did: &str, capabilities: &[Capability]) -> bool {
        capabilities.iter().any(|cap| self.denies(member_did, cap))
    }

    /// Whether a suspension or a block denies `capability` to `member_did`,
    /// whatever its role, the signer set and the ceiling give.
    #[must_use]
    pub fn denies(&self, member_did: &str, capability: &Capability) -> bool {
        self.suspended_capabilities
            .get(member_did)
            .is_some_and(|set| set.contains(capability))
            || self.held().blocked_denies(member_did, capability)
    }

    /// Blocks a member (`SuspendAccess`, the H10 `SuspendAll` escalation): a
    /// deny-all marker that [`Self::member_has_capability`] checks first. It
    /// denies every capability, including one a later role change, signer-set
    /// change or ceiling raise gives, until a [`Self::restore_capabilities`]
    /// names it. A new block replaces an earlier one and its restorations.
    ///
    /// # §9 caller obligation (ADR-049 §9 — downward-auth GROW)
    ///
    /// Like [`Self::suspend_capabilities`], the CALLER MUST persist the resulting
    /// GROW **fail-closed before ack**.
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`] when `member_did` is not a member;
    /// nothing is written.
    pub fn suspend_all(&mut self, member_did: &str) -> Result<(), RoleError> {
        self.class_c_parts().block(member_did)
    }

    /// Whether `member_did` is blocked.
    #[must_use]
    pub fn is_blocked(&self, member_did: &str) -> bool {
        self.blocked.contains_key(member_did)
    }

    /// Read-only access to the capability ceiling in effect (ADR-049 §9
    /// downward-auth Class-S — the backing field is private).
    #[must_use]
    pub const fn ceiling(&self) -> &CapabilityCeiling {
        &self.ceiling
    }

    /// Replace the WHOLE capability ceiling (ADR-049 §9 downward-auth Class-S
    /// mutator), run only behind a whole `&mut ContextRoleState` inside a
    /// fail-closed-persisting combinator.
    ///
    /// The replacement rewrites no role definition, assignment, signer set,
    /// block or suspension. [`Self::member_has_capability`] reads the new
    /// ceiling on its next call, so a lowering denies every removed capability
    /// at once and a later raise restores what a role or the signer set gives
    /// (`05-contexts.md` §5.3.2 step 8).
    ///
    /// Every entry is validated against the ceiling-entry grammar (spec
    /// §5.3.1.1) before the replacement is stored; a rejected write leaves the
    /// prior ceiling unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`RoleError::InvalidCeilingCategory`] if any entry of
    /// `ceiling` is not a recognized built-in category nor a well-formed custom
    /// capability, and [`RoleError::Context`] carrying
    /// [`ContextError::CeilingExcludesSignerCapability`] when the signer set
    /// is non-empty and `ceiling` breaks [`Self::check_signer_ceiling`]. The
    /// receiver is not mutated on error.
    pub fn set_ceiling(&mut self, ceiling: CapabilityCeiling) -> Result<(), RoleError> {
        ceiling.validate_entries()?;
        Self::check_signer_ceiling(!self.signers.is_empty(), &ceiling)?;
        self.ceiling = ceiling;
        Ok(())
    }

    /// Read-only access to a member's suspended-capability set, if any (ADR-049 §9
    /// downward-auth Class-S — the backing map is private).
    #[must_use]
    pub fn suspended_for(&self, member_did: &str) -> Option<&HashSet<Capability>> {
        self.suspended_capabilities.get(member_did)
    }

    /// Mint and apply a system-level role assignment over `self`; see
    /// [`ContextRoleClassCParts::system_assign_role`].
    ///
    /// # Errors
    ///
    /// Returns [`RoleError::MemberNotInContext`] if the member is not in the
    /// context, or [`RoleError::RoleNotFound`] if the role doesn't exist.
    pub fn system_assign_role(
        &mut self,
        member_did: &str,
        role_name: &str,
        clock: &dyn Clock,
    ) -> Result<Vec<UcanToken>, RoleError> {
        self.class_c_parts()
            .system_assign_role(member_did, role_name, clock)
    }

    /// Canonical teardown of ALL per-DID role state on member removal (spec §5.6.1
    /// clean-teardown). Drops the DID from `members`, `assignments`, the
    /// downward-auth `suspended_capabilities`, AND `blocked`. Returns `true` if
    /// the DID was present in `members`. The signer set is governance state
    /// and keeps the DID; a non-member holds no signer capability.
    ///
    /// Per-DID state owned OUTSIDE this struct — the runtime
    /// `read_exclusion_list`, the access-key store, MLS sequence counters, and
    /// pseudonym routing — is NOT touched here; each caller drops those inline.
    ///
    /// # §9 caller obligation (ADR-049 §9 — downward-auth)
    ///
    /// A member removal is a downward-authorization transition, so callers MUST
    /// invoke this inside their fail-closed-persisting combinator.
    pub fn remove_member(&mut self, member_did: &str) -> bool {
        let was_member = self.members.remove(member_did);
        self.assignments.remove(member_did);
        self.suspended_capabilities.remove(member_did);
        self.blocked.remove(member_did);
        was_member
    }

    /// Destructure `self` into DISJOINT field references for the cross-crate
    /// field-granular role views (ADR-049 §9). See [`ContextRoleClassCParts`].
    pub fn class_c_parts(&mut self) -> ContextRoleClassCParts<'_> {
        let Self {
            context_id,
            creator_did,
            ceiling,
            role_definitions,
            assignments,
            members,
            signers,
            admin: _,
            suspended_capabilities,
            blocked,
        } = self;
        ContextRoleClassCParts {
            context_id,
            creator_did,
            ceiling,
            role_definitions,
            assignments,
            members,
            signers,
            suspended_capabilities,
            blocked,
        }
    }
}

/// DISJOINT field references over a [`ContextRoleState`], the cross-crate seam
/// for `scp-runtime`'s field-granular Class-C / consequence role views
/// (ADR-049 §9).
///
/// Produced by [`ContextRoleState::class_c_parts`]. `context_id`,
/// `creator_did`, `ceiling`, `members` and `signers` are shared `&`: a member
/// the signer set names holds the signer capabilities, so a member insert can
/// grant, and only [`ContextRoleState::admit`] (behind a whole `&mut`) writes
/// one. `suspended_capabilities` and `blocked` are private `&mut`, written
/// only by [`Self::suspend`] and [`Self::block`], which refuse a non-member,
/// under ADR-049 §9's GROW discipline: the consuming view decides whether it
/// exposes a GROW, and a suspension or block only denies.
///
/// `role_definitions` is a private shared `&`, and `assignments` is a private
/// `&mut`, so a holder writes a role only through
/// [`Self::system_assign_role`], which applies this type's checks. A crate
/// outside `scp-protocol` cannot name them:
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let parts = state.class_c_parts();
/// parts.assignments.clear();
/// ```
///
/// ```compile_fail,E0616
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let parts = state.class_c_parts();
/// let _ = parts.role_definitions.len();
/// ```
///
/// The signer set and the member set arrive shared, so a holder cannot write
/// them:
///
/// ```compile_fail,E0596
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let parts = state.class_c_parts();
/// parts.signers.clear();
/// ```
///
/// ```compile_fail,E0596
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let parts = state.class_c_parts();
/// parts.members.insert("did:dht:alice".to_owned());
/// ```
///
/// The control compiles:
///
/// ```
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let parts = state.class_c_parts();
/// assert!(parts.members.is_empty());
/// assert!(parts.signers.is_empty());
/// assert!(parts.assignment("did:dht:alice").is_none());
/// ```
///
/// A crate outside `scp-protocol` cannot build one with a struct literal,
/// even from parts it holds, so every one comes from
/// [`ContextRoleState::class_c_parts`] or [`Self::reborrow`]:
///
/// ```compile_fail,E0451
/// let mut state = scp_protocol::context::roles::ContextRoleState::empty_for_test();
/// let _ = scp_protocol::context::roles::ContextRoleClassCParts {
///     context_id: "another-context",
///     ..state.class_c_parts()
/// };
/// ```
pub struct ContextRoleClassCParts<'a> {
    /// Shared `&` to the context identifier (structural identity, stable).
    pub context_id: &'a str,
    /// Shared `&` to the creator DID (structural identity, stable).
    pub creator_did: &'a str,
    /// Shared `&` to the capability ceiling in effect — DOWNWARD-AUTH Class-S,
    /// read-only (ceiling modifications are fail-closed governance, §5.3.2).
    pub ceiling: &'a CapabilityCeiling,
    /// Shared `&` to every role definition; no holder writes a definition.
    role_definitions: &'a HashMap<String, RoleDefinition>,
    /// `&mut` to the role assignments, written only by
    /// [`Self::system_assign_role`].
    assignments: &'a mut HashMap<String, RoleAssignment>,
    /// Shared `&` to the member DID set; only [`ContextRoleState::admit`] and
    /// [`ContextRoleState::remove_member`] write it.
    pub members: &'a HashSet<String>,
    /// Shared `&` to the signer set — Class-S, read-only through the seam.
    pub signers: &'a BTreeSet<String>,
    /// `&mut` to the per-member suspension map. DOWNWARD-AUTH Class-S. The
    /// consuming runtime view decides the surface: the general-purpose
    /// `RoleStateClassCMut` exposes a read only, and the consequence-only
    /// `ConsequenceRoleStateMut` exposes the GROW, persisted fail-closed by its
    /// caller.
    suspended_capabilities: &'a mut HashMap<String, HashSet<Capability>>,
    /// `&mut` to the per-member block map, under the same discipline as
    /// `suspended_capabilities`.
    blocked: &'a mut HashMap<String, HashSet<Capability>>,
}

impl ContextRoleClassCParts<'_> {
    const fn roster(&self) -> AssignedRoster<'_> {
        AssignedRoster {
            members: self.members,
            assignments: &*self.assignments,
            signers: self.signers,
        }
    }

    const fn held(&self) -> HeldCapabilities<'_, AssignedRoster<'_>> {
        HeldCapabilities {
            ceiling: self.ceiling,
            role_definitions: self.role_definitions,
            roster: self.roster(),
            suspended: &*self.suspended_capabilities,
            blocked: &*self.blocked,
        }
    }

    /// Reborrows every reference for a shorter lifetime.
    pub const fn reborrow(&mut self) -> ContextRoleClassCParts<'_> {
        ContextRoleClassCParts {
            context_id: self.context_id,
            creator_did: self.creator_did,
            ceiling: self.ceiling,
            role_definitions: self.role_definitions,
            assignments: &mut *self.assignments,
            members: self.members,
            signers: self.signers,
            suspended_capabilities: &mut *self.suspended_capabilities,
            blocked: &mut *self.blocked,
        }
    }

    /// See [`ContextRoleState::member_has_capability`].
    #[must_use]
    pub fn member_has_capability(&self, member_did: &str, capability: &Capability) -> bool {
        self.held().holds(member_did, capability)
    }

    /// See [`ContextRoleState::effective_capabilities`].
    #[must_use]
    pub fn effective_capabilities(&self, member_did: &str) -> HashSet<Capability> {
        self.held().effective(member_did)
    }

    /// See [`ContextRoleState::assignment`].
    #[must_use]
    pub fn assignment(&self, member_did: &str) -> Option<&RoleAssignment> {
        self.assignments.get(member_did)
    }

    /// Every member's suspended capabilities.
    #[must_use]
    pub const fn suspended_capabilities(&self) -> &HashMap<String, HashSet<Capability>> {
        self.suspended_capabilities
    }

    /// See [`ContextRoleState::role_definition`].
    #[must_use]
    pub fn role_definition(&self, name: &str) -> Option<&RoleDefinition> {
        self.role_definitions.get(name)
    }

    /// Blocks `member_did`; see [`ContextRoleState::suspend_all`].
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`] when `member_did` is not a member;
    /// nothing is written.
    pub fn block(&mut self, member_did: &str) -> Result<(), RoleError> {
        let roster = AssignedRoster {
            members: self.members,
            assignments: &*self.assignments,
            signers: self.signers,
        };
        block_member(&roster, self.blocked, member_did)
    }

    /// Suspends `capabilities` for `member_did` and reports whether the
    /// member's suspended set grew; see
    /// [`ContextRoleState::suspend_capabilities`].
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`] when `member_did` is not a member;
    /// nothing is written.
    pub fn suspend(
        &mut self,
        member_did: &str,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Result<bool, RoleError> {
        let roster = AssignedRoster {
            members: self.members,
            assignments: &*self.assignments,
            signers: self.signers,
        };
        suspend_member(
            &roster,
            self.suspended_capabilities,
            member_did,
            capabilities,
        )
    }

    /// Mint and apply a system-level role assignment (ADR-049 §9). Bypasses the
    /// `RoleAssign` check, for the governance consequence engine and the
    /// membership paths.
    ///
    /// The role stays assignable when its genesis definition exceeds the ceiling
    /// in effect: the assignee holds only what the ceiling contains, and a token
    /// is minted only for each capability the ceiling contains
    /// (`07-trust-validation-and-capabilities.md` §7.2.1, §7.3.1.1 step 2). The
    /// member's place in the signer set is kept (ADR-031 §6 amendment), and
    /// every suspension and block of the member stays
    /// (`07-trust-validation-and-capabilities.md` §7.2.2).
    ///
    /// # Errors
    ///
    /// [`RoleError::MemberNotInContext`] if the member is absent;
    /// [`RoleError::RoleNotFound`] if the role is undefined. Neither mutates.
    pub fn system_assign_role(
        &mut self,
        member_did: &str,
        role_name: &str,
        clock: &dyn Clock,
    ) -> Result<Vec<UcanToken>, RoleError> {
        if !self.members.contains(member_did) {
            return Err(RoleError::MemberNotInContext(member_did.to_owned()));
        }
        let role_def = self
            .role_definitions
            .get(role_name)
            .ok_or_else(|| RoleError::RoleNotFound(role_name.to_owned()))?
            .clone();
        Ok(self.apply_assignment(member_did, &role_def, clock))
    }

    /// Assigns `role` to `member_did`, a member, minting a token for each of
    /// its capabilities the ceiling in effect contains. It writes only the
    /// assignment, so every suspension and block stays. It cannot fail.
    fn apply_assignment(
        &mut self,
        member_did: &str,
        role: &RoleDefinition,
        clock: &dyn Clock,
    ) -> Vec<UcanToken> {
        let ceiling = self.ceiling;
        let tokens = mint_role_tokens(
            self.context_id,
            self.creator_did,
            member_did,
            role.capabilities.iter().filter(|cap| ceiling.contains(cap)),
            clock,
        );
        self.assignments.insert(
            member_did.to_owned(),
            RoleAssignment {
                member_did: member_did.to_owned(),
                role_name: role.name.clone(),
                tokens: tokens.clone(),
            },
        );
        tokens
    }
}

/// A checked admission of one member under one defined role.
///
/// [`ContextRoleState::check_admission`] makes it before an irreversible step
/// and [`ContextRoleState::admit`], which cannot fail, consumes it. It carries
/// the role's definition, so the admission needs no lookup that could miss.
/// A crate outside `scp-protocol` cannot build one, so every admission names
/// a role the state defines:
///
/// ```compile_fail,E0451
/// let _ = scp_protocol::context::roles::Admission {
///     member_did: "did:dht:mallory".to_owned(),
///     role: unimplemented!(),
/// };
/// ```
///
/// The control compiles:
///
/// ```
/// fn _admits(admission: scp_protocol::context::roles::Admission) -> String {
///     admission.member_did().to_owned()
/// }
/// ```
#[derive(Debug)]
#[must_use]
pub struct Admission {
    member_did: String,
    role: RoleDefinition,
}

impl Admission {
    /// The member this admission admits.
    #[must_use]
    pub fn member_did(&self) -> &str {
        &self.member_did
    }

    /// The name of the role this admission assigns.
    #[must_use]
    pub fn role_name(&self) -> &str {
        &self.role.name
    }
}

/// The capabilities a member's place in the signer set can give (ADR-031 §6):
/// `GovernanceVote` and `GovernancePropose`, each only while the ceiling in
/// effect contains it.
pub const SIGNER_CAPABILITIES: [Capability; 2] =
    [Capability::GovernancePropose, Capability::GovernanceVote];

// ---------------------------------------------------------------------------
// assign_role
// ---------------------------------------------------------------------------

/// Assigns a role to a member within a context.
///
/// Validates that the assigner holds `RoleAssign` (ceiling-masked, as every
/// capability check is), then applies
/// [`ContextRoleClassCParts::system_assign_role`]: the member must be in the
/// context and the role must exist, and a role whose definition exceeds the
/// ceiling in effect is assigned with its capabilities masked.
///
/// See ADR-009 acceptance criterion 3.
///
/// # Errors
///
/// - [`RoleError::AssignerNotAuthorized`] if the assigner lacks `RoleAssign`.
/// - [`RoleError::MemberNotInContext`] if the member is not in the context.
/// - [`RoleError::RoleNotFound`] if the role name is not defined.
pub fn assign_role(
    state: &mut ContextRoleState,
    member_did: &str,
    role_name: &str,
    assigner_did: &str,
    clock: &dyn Clock,
) -> Result<Vec<UcanToken>, RoleError> {
    if !state.member_has_capability(assigner_did, &Capability::RoleAssign) {
        return Err(RoleError::AssignerNotAuthorized(assigner_did.to_owned()));
    }
    state.system_assign_role(member_did, role_name, clock)
}

/// System-level role assignment that bypasses the `RoleAssign` capability check.
///
/// Used by the governance consequence engine when demoting a member. All other
/// checks (member existence, role existence) still apply.
///
/// # Errors
///
/// Returns [`RoleError::MemberNotInContext`] if the member is not in the
/// context, or [`RoleError::RoleNotFound`] if the role doesn't exist.
#[doc(hidden)]
pub fn system_assign_role(
    state: &mut ContextRoleState,
    member_did: &str,
    role_name: &str,
    clock: &dyn Clock,
) -> Result<Vec<UcanToken>, RoleError> {
    state.system_assign_role(member_did, role_name, clock)
}

// ---------------------------------------------------------------------------
// Role name validation (M3)
// ---------------------------------------------------------------------------

/// Maximum length of a custom role name in bytes.
///
/// Role names are stored in `ContextSnapshot` and serialized into event log
/// entries. 64 bytes is generous for any practical role name while preventing
/// unbounded growth.
pub const MAX_ROLE_NAME_LENGTH: usize = 64;

/// Built-in role names that custom roles MUST NOT shadow, in either mode.
///
/// Spec 05 §5.12.3.5 reserves `admin`, `moderator`, `member`, `observer` and
/// `author`: the built-in roles of both modes (§5.5.1). Custom roles using
/// these names would collide with built-in role constructors, causing
/// ambiguous role resolution.
const RESERVED_ROLE_NAMES: &[&str] = &[
    "admin",
    "moderator",
    "member",
    "observer",
    "author",
    // Stub — see SCP-227: a subscriber holds no role (spec 05 §5.6.1); this
    // built-in exists while the shipped subscribe path assigns it.
    "subscriber",
];

/// The built-in role names of a context's mode (spec 05 §5.5.1): `admin`,
/// `moderator`, `member` and `observer` in an encrypted context, and those
/// four and `author` in a broadcast context. A genesis role names one of
/// these or a role of the genesis `c`'s `roles` (`05-contexts.md` §5.16.6
/// check 3). `subscriber` is none of them: a subscriber holds no role
/// (§5.6.1).
pub(crate) const fn mode_role_names(mode: ContextMode) -> &'static [&'static str] {
    match mode {
        ContextMode::Encrypted => &["admin", "moderator", "member", "observer"],
        ContextMode::Broadcast => &["admin", "moderator", "member", "observer", "author"],
    }
}

/// A custom role name, one that [`validate_role_name`] accepts.
///
/// It is 1 to [`MAX_ROLE_NAME_LENGTH`] bytes of `[a-z0-9_-]` that name no
/// built-in role (`05-contexts.md` §5.12.3.5 `roles` row). Genesis and the
/// §5.13.3 value decoder each build one per custom role, so both apply one
/// rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustomRoleName(String);

impl CustomRoleName {
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for CustomRoleName {
    type Error = RoleError;

    fn try_from(name: &str) -> Result<Self, RoleError> {
        validate_role_name(name)?;
        Ok(Self(name.to_owned()))
    }
}

/// Whether `name` names a built-in role, the roles every context defines
/// beside its custom roles.
pub(crate) fn is_builtin_role_name(name: &str) -> bool {
    RESERVED_ROLE_NAMES.contains(&name)
}

/// Validates a custom role name.
///
/// Role names MUST:
/// - Be non-empty.
/// - Not exceed [`MAX_ROLE_NAME_LENGTH`] bytes.
/// - Not collide with reserved built-in role names.
/// - Contain only lowercase ASCII letters, digits, hyphens, and underscores
///   (`[a-z0-9_-]`), and not start or end with a hyphen or underscore.
///
/// # Errors
///
/// Returns [`RoleError::ReservedRoleName`] for a reserved name and
/// [`RoleError::InvalidRoleName`] for every other validation failure.
pub fn validate_role_name(name: &str) -> Result<(), RoleError> {
    if name.is_empty() {
        return Err(RoleError::InvalidRoleName(
            "role name must not be empty".into(),
        ));
    }

    if name.len() > MAX_ROLE_NAME_LENGTH {
        return Err(RoleError::InvalidRoleName(format!(
            "role name exceeds maximum length of {MAX_ROLE_NAME_LENGTH} bytes (got {} bytes)",
            name.len()
        )));
    }

    if RESERVED_ROLE_NAMES.contains(&name) {
        return Err(RoleError::ReservedRoleName {
            name: name.to_owned(),
        });
    }

    // Format: lowercase ASCII letters, digits, hyphens, underscores.
    // Must not start or end with hyphen/underscore.
    let first = name.as_bytes()[0];
    if first == b'-' || first == b'_' {
        return Err(RoleError::InvalidRoleName(format!(
            "'{name}' must not start with a hyphen or underscore"
        )));
    }

    let last = name.as_bytes()[name.len() - 1];
    if last == b'-' || last == b'_' {
        return Err(RoleError::InvalidRoleName(format!(
            "'{name}' must not end with a hyphen or underscore"
        )));
    }

    for ch in name.chars() {
        if !matches!(ch, 'a'..='z' | '0'..='9' | '-' | '_') {
            return Err(RoleError::InvalidRoleName(format!(
                "'{name}' contains invalid character '{ch}' (only lowercase ASCII letters, digits, hyphens, and underscores allowed)"
            )));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// validate_role_definition
// ---------------------------------------------------------------------------

/// Validates that each of a role definition's capabilities has one canonical
/// form and lies within the ceiling.
///
/// This is called at context creation time and when custom roles are added.
///
/// # Errors
///
/// Returns [`RoleError::NonCanonicalCapability`] if a capability's colon form
/// does not read back as that capability (`05-contexts.md` §5.13.3), and
/// [`RoleError::CapabilityOutsideCeiling`] if any capability in the role is
/// not within the ceiling.
pub fn validate_role_definition(
    role: &RoleDefinition,
    ceiling: &CapabilityCeiling,
) -> Result<(), RoleError> {
    for cap in &role.capabilities {
        if canonical_capability(&cap.name()).as_ref() != Some(cap) {
            return Err(RoleError::NonCanonicalCapability {
                role: role.name.clone(),
                capability: cap.clone(),
            });
        }
        if !ceiling.contains(cap) {
            return Err(RoleError::CapabilityOutsideCeiling {
                role: role.name.clone(),
                capability: cap.clone(),
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Mints one UCAN token per capability in `capabilities`.
///
/// Each token follows the ADR-009 format: `iss` = creator DID, `aud` = member
/// DID, `att` = capability attestation, `nnc` = unique nonce. These tokens
/// intentionally carry no per-token signature — see the [`UcanToken`] type docs.
///
/// Its one caller, [`ContextRoleClassCParts::system_assign_role`], passes only
/// the capabilities of a role's definition that the ceiling in effect
/// contains, so no token attests a capability outside the ceiling.
fn mint_role_tokens<'c>(
    context_id: &str,
    creator_did: &str,
    member_did: &str,
    capabilities: impl IntoIterator<Item = &'c Capability>,
    clock: &dyn Clock,
) -> Vec<UcanToken> {
    capabilities
        .into_iter()
        .map(|cap| {
            let (resource, action) = cap.ucan_resource_action();
            let att = UcanAttestation {
                with: format!("scp:ctx:{context_id}/{resource}:{action}"),
                can: action.into_owned(),
            };
            UcanToken {
                iss: creator_did.to_owned(),
                aud: member_did.to_owned(),
                att: vec![att],
                nnc: generate_nonce(clock),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// `rfc8785_form` never merges two entries into one name (§5.13.3 rule
    /// 4): a `Custom` spelled as a built-in, beside that built-in or alone,
    /// is refused, so neither ceiling shares the built-in-only ceiling's
    /// form; the built-in alone has its form.
    #[test]
    fn rfc8785_form_refuses_custom_sharing_a_built_in_name() {
        let refusal = Err(CeilingFormError::CustomNamesBuiltIn {
            name: "messages:read".to_owned(),
        });
        let beside = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("messages:read".to_owned()),
        ]);
        assert_eq!(beside.len(), 2);
        assert_eq!(beside.rfc8785_form(), refusal);
        let alone = CapabilityCeiling::new([Capability::Custom("messages:read".to_owned())]);
        assert_eq!(alone.rfc8785_form(), refusal);
        assert_eq!(
            CapabilityCeiling::new([Capability::MessagesRead]).rfc8785_form(),
            Ok(br#"["messages:read"]"#.to_vec())
        );
    }

    /// A `Custom` whose string the parser refuses is refused under its own
    /// label, not as one that names a built-in.
    #[test]
    fn rfc8785_form_refuses_custom_the_parser_refuses() {
        assert_eq!(Capability::new("tool:register"), None);
        assert_eq!(
            CapabilityCeiling::new([Capability::Custom("tool:register".to_owned())]).rfc8785_form(),
            Err(CeilingFormError::CustomParsesToNothing {
                name: "tool:register".to_owned(),
            })
        );
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Creates a standard ceiling with common capabilities for testing.
    fn test_ceiling() -> CapabilityCeiling {
        CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCallAll,
            Capability::OutletRegister,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
            Capability::GovernancePropose,
            Capability::GovernanceVote,
            Capability::ContextClose,
            Capability::ChildContextCreate,
        ])
    }

    /// Creates a minimal ceiling with only messaging capabilities.
    fn minimal_ceiling() -> CapabilityCeiling {
        CapabilityCeiling::new([Capability::MessagesRead, Capability::MessagesWrite])
    }

    // -----------------------------------------------------------------------
    // Capability enum
    // -----------------------------------------------------------------------

    /// `uncovered` returns each capability neither an equal entry, an
    /// `outlet:*:*` wildcard of `contains`, nor a `{resource}:*` entry
    /// covers (§5.3.1), in input order.
    #[test]
    fn ceiling_uncovered_reads_wildcard_coverage() {
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::OutletCallAll,
            Capability::new("payments:*").expect("a capability name"),
        ]);
        let asked = [
            Capability::MessagesRead,
            Capability::new("outlet:call:x").expect("a capability name"),
            Capability::new("payments:refund").expect("a capability name"),
            Capability::MessagesWrite,
            Capability::new("outlet:query:x").expect("a capability name"),
            Capability::new("ledger:refund").expect("a capability name"),
        ];
        assert_eq!(
            ceiling.uncovered(&asked),
            vec![
                Capability::MessagesWrite,
                Capability::new("outlet:query:x").expect("a capability name"),
                Capability::new("ledger:refund").expect("a capability name"),
            ]
        );
        assert!(ceiling.uncovered(&[]).is_empty());
    }

    /// An entry outside the §5.3.1.1 grammar covers only an equal capability,
    /// and an asked capability outside it is covered only by an equal entry:
    /// `CapabilityCeiling::new` checks neither, and `covers` compares UCAN
    /// projections an unchecked string forges. A valid `payments:*` still
    /// covers `payments:refund`.
    #[test]
    fn ceiling_uncovered_refuses_coverage_by_entries_outside_the_grammar() {
        let custom = |name: &str| Capability::Custom(name.to_owned());
        for (entry, asked) in [
            (custom("governance:*"), Capability::GovernanceVote),
            (custom("context:child:*"), Capability::ChildContextCreate),
            (custom("member:*"), Capability::MemberBan),
            (custom("prefix:*"), custom("prefix")),
            (custom("prefix:*"), custom("prefix:")),
        ] {
            assert!(
                entry.covers(&asked),
                "non-vacuity: {entry:?} projects onto {asked:?}"
            );
            let ceiling = CapabilityCeiling::new([entry.clone()]);
            assert_eq!(
                ceiling.uncovered(std::slice::from_ref(&asked)),
                vec![asked.clone()],
                "{entry:?} must not cover {asked:?}"
            );
            assert!(
                ceiling.uncovered(std::slice::from_ref(&entry)).is_empty(),
                "{entry:?} still admits itself"
            );
        }
        let payments = CapabilityCeiling::new([custom("payments:*")]);
        assert!(payments.uncovered(&[custom("payments:refund")]).is_empty());
    }

    #[test]
    fn capability_variants_are_distinct() {
        let caps = vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCall("outlet-1".to_owned()),
            Capability::OutletCallAll,
            Capability::OutletRegister,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
            Capability::GovernancePropose,
            Capability::GovernanceVote,
            Capability::ContextClose,
            Capability::ChildContextCreate,
            Capability::Custom("custom-1".to_owned()),
        ];
        for (i, a) in caps.iter().enumerate() {
            for (j, b) in caps.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b, "variants at index {i} and {j} should differ");
                }
            }
        }
    }

    #[test]
    fn capability_clone_preserves_equality() {
        let cap = Capability::OutletCall("my-outlet".to_owned());
        let cloned = cap.clone();
        assert_eq!(cap, cloned);
    }

    #[test]
    fn capability_hash_consistent_with_equality() {
        use std::hash::{Hash, Hasher};
        let cap1 = Capability::Custom("test".to_owned());
        let cap2 = Capability::Custom("test".to_owned());
        let mut h1 = std::collections::hash_map::DefaultHasher::new();
        let mut h2 = std::collections::hash_map::DefaultHasher::new();
        cap1.hash(&mut h1);
        cap2.hash(&mut h2);
        assert_eq!(h1.finish(), h2.finish());
    }

    #[test]
    fn capability_display_formats() {
        assert_eq!(format!("{}", Capability::MessagesRead), "messages:read");
        assert_eq!(format!("{}", Capability::MessagesWrite), "messages:write");
        assert_eq!(
            format!("{}", Capability::OutletCall("foo".to_owned())),
            "outlet:call:foo"
        );
        assert_eq!(format!("{}", Capability::OutletCallAll), "outlet:call:*");
        assert_eq!(
            format!("{}", Capability::OutletQuery("foo".to_owned())),
            "outlet:query:foo"
        );
        assert_eq!(format!("{}", Capability::OutletQueryAll), "outlet:query:*");
        assert_eq!(format!("{}", Capability::OutletRegister), "outlet:register");
        assert_eq!(format!("{}", Capability::MemberInvite), "member:invite");
        assert_eq!(format!("{}", Capability::MemberRemove), "member:remove");
        assert_eq!(format!("{}", Capability::RoleAssign), "role:assign");
        assert_eq!(
            format!("{}", Capability::GovernancePropose),
            "governance:propose"
        );
        assert_eq!(format!("{}", Capability::GovernanceVote), "governance:vote");
        assert_eq!(format!("{}", Capability::ContextClose), "context:close");
        assert_eq!(
            format!("{}", Capability::ChildContextCreate),
            "context:child:create"
        );
        assert_eq!(
            format!("{}", Capability::Custom("x".to_owned())),
            "custom:x"
        );
    }

    #[test]
    fn capability_display_new_roundtrip() {
        // All standard variants must roundtrip through Display → new.
        let standard_caps = vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCall("my-outlet".to_owned()),
            Capability::OutletCallAll,
            Capability::OutletRegister,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
            Capability::GovernancePropose,
            Capability::GovernanceVote,
            Capability::ContextClose,
            Capability::ChildContextCreate,
            Capability::OutletInterface,
            Capability::MediaVoice,
            Capability::MediaVideo,
            Capability::MediaScreenShare,
            Capability::MemberBan,
            Capability::MetadataEdit,
        ];
        for cap in &standard_caps {
            let displayed = cap.to_string();
            let roundtripped = Capability::new(&displayed);
            assert_eq!(
                Some(cap.clone()),
                roundtripped,
                "Display→new roundtrip failed for {cap:?} (displayed as {displayed:?})"
            );
        }

        // Custom variants must also roundtrip through Display → new.
        // This was a bug: Display output "custom:my-cap" but new() didn't
        // strip the "custom:" prefix, creating Custom("custom:my-cap").
        //
        // Note: Custom names starting with "custom:" are ambiguous through
        // new() — the prefix is always stripped. Avoid such names.
        let custom_caps = vec![
            Capability::Custom("my-cap".to_owned()),
            Capability::Custom("x".to_owned()),
            Capability::Custom("some:nested:name".to_owned()),
            Capability::Custom(String::new()),
        ];
        for cap in &custom_caps {
            let displayed = cap.to_string();
            let roundtripped = Capability::new(&displayed);
            assert_eq!(
                Some(cap.clone()),
                roundtripped,
                "Display→new roundtrip failed for {cap:?} (displayed as {displayed:?})"
            );
        }

        // name() → new() roundtrip: name() returns the raw name (no prefix
        // for Custom), and new() falls through to Custom(...) for unrecognized
        // names, so the roundtrip holds.
        for cap in standard_caps.iter().chain(&custom_caps) {
            let via_name = Capability::new(cap.name());
            assert_eq!(
                Some(cap.clone()),
                via_name,
                "name()→new() roundtrip failed for {cap:?} (name = {:?})",
                cap.name()
            );
        }
    }

    #[test]
    fn capability_serialization_roundtrip() {
        let caps = vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCall("search".to_owned()),
            Capability::OutletCallAll,
            Capability::MemberBan,
            Capability::Custom("my-cap".to_owned()),
        ];
        for cap in &caps {
            let json = serde_json::to_string(cap).unwrap();
            let deserialized: Capability = serde_json::from_str(&json).unwrap();
            assert_eq!(cap, &deserialized, "roundtrip failed for {cap:?}");
        }
    }

    #[test]
    fn member_ban_capability_new_and_name() {
        let cap = Capability::new("member:ban").expect("known capability");
        assert_eq!(cap, Capability::MemberBan);
        assert_eq!(cap.name(), "member:ban");
        assert_eq!(format!("{cap}"), "member:ban");
    }

    // -----------------------------------------------------------------------
    // CapabilityCeiling
    // -----------------------------------------------------------------------

    #[test]
    fn ceiling_new_creates_from_iterator() {
        let ceiling = CapabilityCeiling::new([Capability::MessagesRead, Capability::MessagesWrite]);
        assert_eq!(ceiling.len(), 2);
        assert!(!ceiling.is_empty());
    }

    #[test]
    fn ceiling_empty() {
        let ceiling = CapabilityCeiling::new(std::iter::empty());
        assert!(ceiling.is_empty());
        assert_eq!(ceiling.len(), 0);
    }

    #[test]
    fn ceiling_contains_direct_capability() {
        let ceiling = test_ceiling();
        assert!(ceiling.contains(&Capability::MessagesRead));
        assert!(ceiling.contains(&Capability::RoleAssign));
    }

    #[test]
    fn ceiling_does_not_contain_absent_capability() {
        let ceiling = minimal_ceiling();
        assert!(!ceiling.contains(&Capability::RoleAssign));
        assert!(!ceiling.contains(&Capability::MemberInvite));
    }

    #[test]
    fn ceiling_outlet_call_all_implies_specific_call() {
        let ceiling = CapabilityCeiling::new([Capability::OutletCallAll, Capability::MessagesRead]);
        assert!(ceiling.contains(&Capability::OutletCall("any-outlet".to_owned())));
        assert!(ceiling.contains(&Capability::OutletCall("another-outlet".to_owned())));
    }

    #[test]
    fn ceiling_specific_call_does_not_imply_all() {
        let ceiling = CapabilityCeiling::new([
            Capability::OutletCall("specific-outlet".to_owned()),
            Capability::MessagesRead,
        ]);
        assert!(ceiling.contains(&Capability::OutletCall("specific-outlet".to_owned())));
        assert!(!ceiling.contains(&Capability::OutletCall("other-outlet".to_owned())));
        assert!(!ceiling.contains(&Capability::OutletCallAll));
    }

    #[test]
    fn ceiling_contains_all_succeeds_for_subset() {
        let ceiling = test_ceiling();
        let subset = HashSet::from([Capability::MessagesRead, Capability::MessagesWrite]);
        assert!(ceiling.contains_all(&subset));
    }

    #[test]
    fn ceiling_contains_all_fails_for_superset() {
        let ceiling = minimal_ceiling();
        let superset = HashSet::from([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::RoleAssign,
        ]);
        assert!(!ceiling.contains_all(&superset));
    }

    #[test]
    fn ceiling_dedup_duplicates() {
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesRead,
            Capability::MessagesWrite,
        ]);
        assert_eq!(ceiling.len(), 2);
    }

    // -----------------------------------------------------------------------
    // check_ceiling (free function)
    // -----------------------------------------------------------------------

    #[test]
    fn check_ceiling_returns_true_for_present_capability() {
        let ceiling = test_ceiling();
        assert!(check_ceiling(&ceiling, &Capability::MessagesRead));
    }

    #[test]
    fn check_ceiling_returns_false_for_absent_capability() {
        let ceiling = minimal_ceiling();
        assert!(!check_ceiling(&ceiling, &Capability::ContextClose));
    }

    #[test]
    fn check_ceiling_outlet_call_all_covers_specific() {
        let ceiling = CapabilityCeiling::new([Capability::OutletCallAll]);
        assert!(check_ceiling(
            &ceiling,
            &Capability::OutletCall("test-outlet".to_owned())
        ));
    }

    // -----------------------------------------------------------------------
    // RoleDefinition
    // -----------------------------------------------------------------------

    #[test]
    fn role_definition_new_validates_against_ceiling() {
        let ceiling = minimal_ceiling();
        let caps = HashSet::from([Capability::MessagesRead]);
        let result = RoleDefinition::new("reader", caps, &ceiling);
        assert!(result.is_ok());
        let role = result.unwrap();
        assert_eq!(role.name, "reader");
    }

    #[test]
    fn role_definition_new_rejects_capability_outside_ceiling() {
        let ceiling = minimal_ceiling();
        let caps = HashSet::from([Capability::MessagesRead, Capability::RoleAssign]);
        let result = RoleDefinition::new("bad-role", caps, &ceiling);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, RoleError::CapabilityOutsideCeiling { ref role, .. } if role == "bad-role")
        );
    }

    #[test]
    fn role_definition_serialization_roundtrip() {
        let ceiling = test_ceiling();
        let caps = HashSet::from([Capability::MessagesRead, Capability::MessagesWrite]);
        let role = RoleDefinition::new("custom", caps, &ceiling).unwrap();
        let json = serde_json::to_string(&role).unwrap();
        let deserialized: RoleDefinition = serde_json::from_str(&json).unwrap();
        assert_eq!(role, deserialized);
    }

    // -----------------------------------------------------------------------
    // Built-in roles
    // -----------------------------------------------------------------------

    #[test]
    fn builtin_admin_has_all_ceiling_capabilities() {
        let ceiling = test_ceiling();
        let admin = builtin_admin(&ceiling);
        assert_eq!(admin.name, "admin");
        assert_eq!(admin.capabilities, ceiling.capabilities);
    }

    #[test]
    fn builtin_member_has_expected_capabilities() {
        let ceiling = test_ceiling();
        let member = builtin_member(&ceiling);
        assert_eq!(member.name, "member");
        assert!(member.capabilities.contains(&Capability::MessagesRead));
        assert!(member.capabilities.contains(&Capability::MessagesWrite));
        assert!(member.capabilities.contains(&Capability::OutletCallAll));
        assert_eq!(member.capabilities.len(), 3);
    }

    #[test]
    fn builtin_observer_has_messages_read_only() {
        let ceiling = test_ceiling();
        let observer = builtin_observer(&ceiling);
        assert_eq!(observer.name, "observer");
        assert!(observer.capabilities.contains(&Capability::MessagesRead));
        assert_eq!(observer.capabilities.len(), 1);
    }

    #[test]
    fn builtin_moderator_has_expected_capabilities() {
        let ceiling = test_ceiling();
        let moderator = builtin_moderator(&ceiling);
        assert_eq!(moderator.name, "moderator");
        assert!(moderator.capabilities.contains(&Capability::MessagesRead));
        assert!(moderator.capabilities.contains(&Capability::MessagesWrite));
        assert!(moderator.capabilities.contains(&Capability::OutletCallAll));
        assert!(moderator.capabilities.contains(&Capability::MemberRemove));
        assert!(
            moderator
                .capabilities
                .contains(&Capability::GovernancePropose)
        );
        assert_eq!(moderator.capabilities.len(), 5);
    }

    #[test]
    fn builtin_moderator_respects_ceiling() {
        // If GovernancePropose is not in the ceiling, moderator should not have it.
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCallAll,
            Capability::MemberRemove,
        ]);
        let moderator = builtin_moderator(&ceiling);
        assert!(
            !moderator
                .capabilities
                .contains(&Capability::GovernancePropose)
        );
        assert_eq!(moderator.capabilities.len(), 4);
    }

    #[test]
    fn builtin_author_has_expected_capabilities() {
        let ceiling = test_ceiling();
        let author = builtin_author(&ceiling);
        assert_eq!(author.name, "author");
        assert!(author.capabilities.contains(&Capability::MessagesWrite));
        assert!(author.capabilities.contains(&Capability::MessagesRead));
        assert!(author.capabilities.contains(&Capability::OutletCallAll));
        assert_eq!(author.capabilities.len(), 3);
    }

    #[test]
    fn builtin_subscriber_has_messages_read_only() {
        let ceiling = test_ceiling();
        let subscriber = builtin_subscriber(&ceiling);
        assert_eq!(subscriber.name, "subscriber");
        assert!(subscriber.capabilities.contains(&Capability::MessagesRead));
        assert_eq!(subscriber.capabilities.len(), 1);
    }

    #[test]
    fn builtin_member_respects_ceiling() {
        // If OutletCallAll / OutletQueryAll are not in the ceiling, member should not have them.
        let ceiling = CapabilityCeiling::new([Capability::MessagesRead, Capability::MessagesWrite]);
        let member = builtin_member(&ceiling);
        assert!(!member.capabilities.contains(&Capability::OutletCallAll));
        assert_eq!(member.capabilities.len(), 2);
    }

    #[test]
    fn builtin_roles_returns_four_roles() {
        let ceiling = test_ceiling();
        let roles = builtin_roles(&ceiling);
        assert_eq!(roles.len(), 4);
        let names: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"admin"));
        assert!(names.contains(&"moderator"));
        assert!(names.contains(&"member"));
        assert!(names.contains(&"observer"));
    }

    #[test]
    fn builtin_broadcast_roles_returns_two_roles() {
        let ceiling = test_ceiling();
        let roles = builtin_broadcast_roles(&ceiling);
        assert_eq!(roles.len(), 2);
        let names: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"author"));
        assert!(names.contains(&"subscriber"));
    }

    // -----------------------------------------------------------------------
    // UcanToken
    // -----------------------------------------------------------------------

    #[test]
    fn ucan_token_serialization_roundtrip() {
        let token = UcanToken {
            iss: "did:dht:creator".to_owned(),
            aud: "did:dht:member".to_owned(),
            att: vec![UcanAttestation {
                with: "scp:ctx:ctx-1/messages:read".to_owned(),
                can: "invoke".to_owned(),
            }],
            nnc: "1708646400000-aabbccdd".to_owned(),
        };
        let json = serde_json::to_string(&token).unwrap();
        let deserialized: UcanToken = serde_json::from_str(&json).unwrap();
        assert_eq!(token, deserialized);
    }

    // -----------------------------------------------------------------------
    // ContextRoleState
    // -----------------------------------------------------------------------

    #[test]
    fn context_role_state_new_creates_with_builtins() {
        let ceiling = test_ceiling();
        let state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Creator is a member.
        assert!(state.members.contains("did:dht:creator"));

        // Creator is assigned admin role.
        let assignment = state.assignments.get("did:dht:creator").unwrap();
        assert_eq!(assignment.role_name, "admin");

        // The built-in roles of an encrypted context are available.
        assert!(state.role_definitions.contains_key("admin"));
        assert!(state.role_definitions.contains_key("moderator"));
        assert!(state.role_definitions.contains_key("member"));
        assert!(state.role_definitions.contains_key("observer"));
    }

    /// The role state creation and a Welcome join build for a context of
    /// `mode` over [`test_ceiling`] with no custom role.
    fn mode_genesis_state(mode: ContextMode) -> ContextRoleState {
        let params = ContextParams {
            mode,
            ceiling: test_ceiling().iter().cloned().collect(),
            ..ContextParams::for_test_by(&scp_did::DID::from("did:dht:creator"))
        };
        ContextRoleState::from_genesis(
            "ctx-mode",
            "did:dht:creator",
            &params,
            &scp_clock::SystemClock,
        )
        .unwrap()
    }

    /// Spec 05 §5.5.1: an encrypted context has the four built-in roles and
    /// no `author`, so assigning `author` fails as for any undefined role.
    #[test]
    fn encrypted_context_has_no_author_role() {
        let mut state = mode_genesis_state(ContextMode::Encrypted);
        let mut names: Vec<&str> = state.role_definitions().map(|r| r.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["admin", "member", "moderator", "observer"]);
        assert!(state.role_definition("subscriber").is_none());
        let err = state
            .system_assign_role("did:dht:creator", "author", &scp_clock::SystemClock)
            .unwrap_err();
        assert!(
            matches!(&err, RoleError::RoleNotFound(name) if name == "author"),
            "got {err}"
        );
    }

    /// Spec 05 §5.5.1: a broadcast context has the four built-in roles and
    /// `author`, whose capabilities are its row's within the ceiling.
    #[test]
    fn broadcast_context_has_author_role() {
        let mut state = mode_genesis_state(ContextMode::Broadcast);
        let author = state.role_definition("author").expect("author is built in");
        assert_eq!(
            author.capabilities,
            HashSet::from([
                Capability::MessagesWrite,
                Capability::MessagesRead,
                Capability::OutletCallAll,
            ]),
            "the author row intersected with a ceiling that holds no OutletQueryAll"
        );
        for name in ["admin", "moderator", "member", "observer"] {
            assert!(state.role_definition(name).is_some(), "{name}");
        }
        state
            .system_assign_role("did:dht:creator", "author", &scp_clock::SystemClock)
            .expect("a broadcast context defines author");
    }

    /// Spec 05 §5.12.3.5: a custom role named for a built-in role is
    /// rejected with `ReservedRoleName` in either mode, by the genesis check
    /// creation and a Welcome join run.
    #[test]
    fn roles_rejects_builtin_name() {
        for mode in [ContextMode::Encrypted, ContextMode::Broadcast] {
            for name in [
                "admin",
                "moderator",
                "member",
                "observer",
                "author",
                "subscriber",
            ] {
                let params = ContextParams {
                    mode,
                    ceiling: test_ceiling().iter().cloned().collect(),
                    roles: vec![RoleDefinition::new_unchecked(
                        name,
                        HashSet::from([Capability::MessagesRead]),
                    )],
                    ..ContextParams::for_test()
                };
                let err = ContextRoleState::check_genesis_roles(&params).unwrap_err();
                assert!(
                    matches!(&err, RoleError::ReservedRoleName { name: n } if n == name),
                    "{mode:?} {name}: got {err}"
                );
            }
        }
    }

    #[test]
    fn context_role_state_new_with_custom_role() {
        let ceiling = test_ceiling();
        let custom = RoleDefinition::new(
            "content-mod",
            HashSet::from([
                Capability::MessagesRead,
                Capability::MessagesWrite,
                Capability::MemberRemove,
            ]),
            &ceiling,
        )
        .unwrap();

        let state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![custom],
            &scp_clock::SystemClock,
        )
        .unwrap();
        assert!(state.role_definitions.contains_key("content-mod"));
        let mod_role = state.role_definitions.get("content-mod").unwrap();
        assert_eq!(mod_role.capabilities.len(), 3);
    }

    #[test]
    fn context_role_state_new_rejects_invalid_custom_role() {
        let ceiling = minimal_ceiling();
        let bad_custom = RoleDefinition::new_unchecked(
            "overpowered",
            HashSet::from([Capability::MessagesRead, Capability::RoleAssign]),
        );

        let result = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![bad_custom],
            &scp_clock::SystemClock,
        );
        assert!(result.is_err());
    }

    #[test]
    fn context_role_state_creator_has_all_ceiling_capabilities() {
        let ceiling = test_ceiling();
        let state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling.clone(),
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        for cap in &ceiling.capabilities {
            assert!(
                state.member_has_capability("did:dht:creator", cap),
                "creator should have capability {cap:?}"
            );
        }
    }

    #[test]
    fn context_role_state_non_member_has_no_capabilities() {
        let ceiling = test_ceiling();
        let state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        assert!(!state.member_has_capability("did:dht:nobody", &Capability::MessagesRead));
    }

    // -----------------------------------------------------------------------
    // assign_role
    // -----------------------------------------------------------------------

    #[test]
    fn assign_role_succeeds_for_authorized_assigner() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Add a member to the context.
        state.members.insert("did:dht:alice".to_owned());

        let result = assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        );
        assert!(result.is_ok());

        let tokens = result.unwrap();
        // member role has 3 capabilities -> 3 tokens.
        assert_eq!(tokens.len(), 3);

        // Alice should now have member capabilities.
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:alice", &Capability::OutletCallAll));
    }

    #[test]
    fn assign_role_masks_role_definition_outside_ceiling() {
        // Spec §7.3.1.1 step 2 and §7.2.1: a role whose definition exceeds the
        // ceiling in effect stays assignable; its assignee holds only what the
        // ceiling contains, and no token attests a capability outside it.
        //
        // Use `test_ceiling` (which includes RoleAssign) so the creator-admin
        // passes the step-1 authorization check; the role then carries a Custom
        // capability that is NOT in the ceiling.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        // Inject a role whose capability set exceeds the ceiling.
        let out_of_ceiling = Capability::Custom("not-in-ceiling".to_owned());
        let smuggled = RoleDefinition::new_unchecked(
            "smuggled",
            [Capability::MessagesWrite, out_of_ceiling.clone()]
                .into_iter()
                .collect(),
        );
        state
            .role_definitions
            .insert("smuggled".to_owned(), smuggled);

        let tokens = assign_role(
            &mut state,
            "did:dht:alice",
            "smuggled",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .expect("a role above the ceiling stays assignable");

        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(!state.member_has_capability("did:dht:alice", &out_of_ceiling));
        assert_eq!(
            tokens.len(),
            1,
            "one token, for the in-ceiling capability only"
        );
        assert!(tokens[0].att[0].with.ends_with("messages:write"));
        assert_eq!(
            state
                .assignment("did:dht:alice")
                .map(|a| a.role_name.as_str()),
            Some("smuggled")
        );
    }

    #[test]
    fn system_assign_role_masks_role_definition_outside_ceiling() {
        // The system (governance) path bypasses the RoleAssign check but never
        // the ceiling: the out-of-ceiling capability is neither held nor minted.
        let ceiling = minimal_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        let smuggled = RoleDefinition::new_unchecked(
            "smuggled",
            [Capability::MessagesWrite, Capability::ContextClose]
                .into_iter()
                .collect(),
        );
        state
            .role_definitions
            .insert("smuggled".to_owned(), smuggled);

        let tokens = system_assign_role(
            &mut state,
            "did:dht:alice",
            "smuggled",
            &scp_clock::SystemClock,
        )
        .expect("a role above the ceiling stays assignable");

        assert!(!state.member_has_capability("did:dht:alice", &Capability::ContextClose));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(
            tokens
                .iter()
                .all(|t| !t.att[0].with.ends_with("context:close")),
            "no token attests the out-of-ceiling capability"
        );
    }

    #[test]
    fn assign_role_fails_for_unauthorized_assigner() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Add members.
        state.members.insert("did:dht:alice".to_owned());
        state.members.insert("did:dht:bob".to_owned());

        // Assign alice as member (no RoleAssign capability).
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Alice tries to assign bob -- should fail.
        let result = assign_role(
            &mut state,
            "did:dht:bob",
            "member",
            "did:dht:alice",
            &scp_clock::SystemClock,
        );
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            RoleError::AssignerNotAuthorized(ref did) if did == "did:dht:alice"
        ));
    }

    #[test]
    fn assign_role_fails_for_nonexistent_member() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        let result = assign_role(
            &mut state,
            "did:dht:nobody",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        );
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            RoleError::MemberNotInContext(ref did) if did == "did:dht:nobody"
        ));
    }

    #[test]
    fn assign_role_fails_for_nonexistent_role() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        let result = assign_role(
            &mut state,
            "did:dht:alice",
            "nonexistent",
            "did:dht:creator",
            &scp_clock::SystemClock,
        );
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            RoleError::RoleNotFound(ref name) if name == "nonexistent"
        ));
    }

    #[test]
    fn assign_role_replaces_previous_assignment() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        // Assign as member first.
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));

        // Reassign as observer.
        assign_role(
            &mut state,
            "did:dht:alice",
            "observer",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));

        let assignment = state.assignments.get("did:dht:alice").unwrap();
        assert_eq!(assignment.role_name, "observer");
    }

    #[test]
    fn assign_role_keeps_suspensions() {
        // A role assignment writes only the assignment
        // (`07-trust-validation-and-capabilities.md` §7.2.2): a suspension
        // of a capability the new role does not grant stays, so a later
        // assignment back to a role that grants it does not lift it.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-b5-keep",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        // Start Alice as member (grants MessagesWrite, GovernanceVote, etc).
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Suspend Alice's GovernanceVote capability.
        state
            .suspend_capabilities("did:dht:alice", [Capability::GovernanceVote])
            .unwrap();
        assert!(
            state
                .suspended_capabilities
                .get("did:dht:alice")
                .unwrap()
                .contains(&Capability::GovernanceVote)
        );

        // Demote Alice to observer (which only grants MessagesRead).
        assign_role(
            &mut state,
            "did:dht:alice",
            "observer",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        assert!(
            state
                .suspended_capabilities
                .get("did:dht:alice")
                .is_some_and(|s| s.contains(&Capability::GovernanceVote)),
            "a role assignment must keep a suspension the new role does not grant"
        );

        // Back to member, which grants GovernanceVote: the suspension still
        // denies it.
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();
        assert!(
            !state.member_has_capability("did:dht:alice", &Capability::GovernanceVote),
            "two role changes must not lift a suspension"
        );
    }

    #[test]
    fn assign_role_retains_suspensions_still_granted_by_new_role() {
        // Reassigning to a role that still grants the suspended
        // capability must keep the suspension in place: a banned
        // voter promoted to admin is still banned from voting.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-b5-retain",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        // Start Alice as member.
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Suspend GovernanceVote.
        state
            .suspend_capabilities("did:dht:alice", [Capability::GovernanceVote])
            .unwrap();

        // Promote Alice to admin (which also grants GovernanceVote).
        assign_role(
            &mut state,
            "did:dht:alice",
            "admin",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // The GovernanceVote suspension must still be in place.
        assert!(
            state
                .suspended_capabilities
                .get("did:dht:alice")
                .is_some_and(|s| s.contains(&Capability::GovernanceVote)),
            "suspension must persist across role change when new role still grants the capability"
        );
        assert!(
            !state.member_has_capability("did:dht:alice", &Capability::GovernanceVote),
            "member_has_capability must still block the suspended capability"
        );
    }

    #[test]
    fn assign_role_keeps_mixed_suspensions() {
        // A suspension the new role does not grant and one it still grants
        // both stay (`07-trust-validation-and-capabilities.md` §7.2.2).
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-b5-mixed",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Suspend BOTH GovernanceVote (not granted by observer) AND
        // MessagesRead (still granted by observer).
        state
            .suspend_capabilities(
                "did:dht:alice",
                [Capability::GovernanceVote, Capability::MessagesRead],
            )
            .unwrap();

        // Demote to observer.
        assign_role(
            &mut state,
            "did:dht:alice",
            "observer",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        let suspended = state
            .suspended_capabilities
            .get("did:dht:alice")
            .expect("both suspensions must stay after the role change");
        assert!(suspended.contains(&Capability::GovernanceVote));
        assert!(suspended.contains(&Capability::MessagesRead));
    }

    #[test]
    fn assign_role_mints_correct_token_format() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        let tokens = assign_role(
            &mut state,
            "did:dht:alice",
            "observer",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        assert_eq!(tokens.len(), 1);
        let token = &tokens[0];
        assert_eq!(token.iss, "did:dht:creator");
        assert_eq!(token.aud, "did:dht:alice");
        assert_eq!(token.att.len(), 1);
        assert_eq!(token.att[0].with, "scp:ctx:ctx-1/messages:read");
        assert_eq!(token.att[0].can, "read");
        assert!(!token.nnc.is_empty());
        // Verify nonce format: {millis}-{hex}.
        assert!(token.nnc.contains('-'));
    }

    #[test]
    fn assign_role_admin_grants_all_ceiling_capabilities() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling.clone(),
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        let tokens = assign_role(
            &mut state,
            "did:dht:alice",
            "admin",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Admin gets all ceiling capabilities.
        assert_eq!(tokens.len(), ceiling.len());

        for cap in &ceiling.capabilities {
            assert!(
                state.member_has_capability("did:dht:alice", cap),
                "admin should have capability {cap:?}"
            );
        }
    }

    #[test]
    fn assign_role_custom_role() {
        let ceiling = test_ceiling();
        let custom = RoleDefinition::new(
            "content-mod",
            HashSet::from([
                Capability::MessagesRead,
                Capability::MessagesWrite,
                Capability::MemberRemove,
            ]),
            &ceiling,
        )
        .unwrap();

        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![custom],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        let tokens = assign_role(
            &mut state,
            "did:dht:alice",
            "content-mod",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();
        assert_eq!(tokens.len(), 3);
        assert!(state.member_has_capability("did:dht:alice", &Capability::MemberRemove));
    }

    // `suspended_capabilities` fold must check the exact capability
    // being queried, so suspending one capability blocks only that
    // capability — other gates remain passable.

    #[test]
    fn suspension_blocks_only_the_exact_capability() {
        // Suspend MessagesWrite. MessagesRead and GovernanceVote
        // must remain passable.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-b2-precise",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();
        state.members.insert("did:dht:alice".to_owned());
        // Use admin so alice has all ceiling capabilities (incl. GovernanceVote/Propose).
        assign_role(
            &mut state,
            "did:dht:alice",
            "admin",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Sanity: admin has all four before suspension.
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernanceVote));
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernancePropose));

        // Suspend only MessagesWrite.
        state
            .suspend_capabilities("did:dht:alice", [Capability::MessagesWrite])
            .unwrap();

        // Only MessagesWrite is blocked. Everything else still passes.
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernanceVote));
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernancePropose));
    }

    #[test]
    fn suspension_blocks_custom_capability_without_escalating() {
        // Suspending a `Capability::Custom` must block the exact
        // capability and leave standard variants passable —
        // surgical, not an escalation to "write access revoked".
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-b2-custom",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();
        state.members.insert("did:dht:alice".to_owned());
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Grant a custom capability by injecting it directly into the
        // member's capability set (roles.rs doesn't add custom
        // capabilities via the standard role flow but the fold must
        // handle them correctly if someone does).
        let custom = Capability::Custom("outlet:call:calculator".to_owned());
        state.ceiling.capabilities.insert(custom.clone());
        state
            .assign_fixture_capabilities(
                "did:dht:alice",
                std::slice::from_ref(&custom),
                &scp_clock::SystemClock,
            )
            .unwrap();
        assert!(state.member_has_capability("did:dht:alice", &custom));

        // Suspend the custom capability.
        state
            .suspend_capabilities("did:dht:alice", [custom.clone()])
            .unwrap();

        // The custom capability is blocked; standard ones remain passable.
        assert!(!state.member_has_capability("did:dht:alice", &custom));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
    }

    #[test]
    fn suspension_of_mixed_standard_and_custom_capabilities() {
        // Suspending a set containing both a standard variant AND a
        // custom string must block both surgically without affecting
        // unrelated capabilities.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-b2-mixed",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();
        state.members.insert("did:dht:alice".to_owned());
        // Use admin so alice has GovernanceVote/GovernancePropose.
        assign_role(
            &mut state,
            "did:dht:alice",
            "admin",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();
        let custom = Capability::Custom("payments:approve".to_owned());
        state.ceiling.capabilities.insert(custom.clone());
        state
            .assign_fixture_capabilities(
                "did:dht:alice",
                std::slice::from_ref(&custom),
                &scp_clock::SystemClock,
            )
            .unwrap();

        state
            .suspend_capabilities(
                "did:dht:alice",
                [Capability::GovernanceVote, custom.clone()],
            )
            .unwrap();

        // Both suspended capabilities are blocked.
        assert!(!state.member_has_capability("did:dht:alice", &Capability::GovernanceVote));
        assert!(!state.member_has_capability("did:dht:alice", &custom));
        // Unrelated capabilities remain passable.
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernancePropose));
    }

    #[test]
    fn restoring_capability_lifts_the_suspension() {
        // restore_capabilities removes entries from the suspended set
        // and drops the whole entry if empty. After restore, the gate
        // passes again.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-b2-restore",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();
        state.members.insert("did:dht:alice".to_owned());
        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();
        state
            .suspend_capabilities("did:dht:alice", [Capability::MessagesWrite])
            .unwrap();
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));

        state.restore_capabilities("did:dht:alice", &[Capability::MessagesWrite]);
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(
            !state.suspended_capabilities.contains_key("did:dht:alice"),
            "empty suspension set should be removed after full restore"
        );
    }

    // -----------------------------------------------------------------------
    // validate_role_definition
    // -----------------------------------------------------------------------

    #[test]
    fn validate_role_definition_succeeds_for_valid_subset() {
        let ceiling = test_ceiling();
        let role =
            RoleDefinition::new_unchecked("custom", HashSet::from([Capability::MessagesRead]));
        assert!(validate_role_definition(&role, &ceiling).is_ok());
    }

    #[test]
    fn validate_role_definition_fails_for_capability_outside_ceiling() {
        let ceiling = minimal_ceiling();
        let role = RoleDefinition::new_unchecked(
            "bad",
            HashSet::from([Capability::MessagesRead, Capability::ContextClose]),
        );
        let result = validate_role_definition(&role, &ceiling);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            RoleError::CapabilityOutsideCeiling { ref role, ref capability }
                if role == "bad" && *capability == Capability::ContextClose
        ));
    }

    // -----------------------------------------------------------------------
    // Ceiling immutability
    // -----------------------------------------------------------------------

    #[test]
    fn ceiling_immutability_error_variant_exists() {
        // Verify the ContextError::CeilingImmutable variant exists and has
        // the correct error message. This is defined in mod.rs but the
        // roles module depends on it.
        let err = ContextError::CeilingImmutable;
        assert_eq!(
            format!("{err}"),
            "capability ceiling is immutable and cannot be modified"
        );
    }

    // -----------------------------------------------------------------------
    // RoleError display messages
    // -----------------------------------------------------------------------

    #[test]
    fn role_error_display_messages() {
        let err = RoleError::CapabilityOutsideCeiling {
            role: "test".to_owned(),
            capability: Capability::RoleAssign,
        };
        assert!(format!("{err}").contains("test"));
        assert!(format!("{err}").contains("role:assign"));

        let err = RoleError::RoleNotFound("ghost".to_owned());
        assert!(format!("{err}").contains("ghost"));

        let err = RoleError::AssignerNotAuthorized("did:dht:bad".to_owned());
        assert!(format!("{err}").contains("did:dht:bad"));

        let err = RoleError::MemberNotInContext("did:dht:nobody".to_owned());
        assert!(format!("{err}").contains("did:dht:nobody"));
    }

    // -----------------------------------------------------------------------
    // Nonce uniqueness
    // -----------------------------------------------------------------------

    #[test]
    fn generated_nonces_are_unique() {
        let nonces: Vec<String> = (0..100)
            .map(|_| generate_nonce(&scp_clock::SystemClock))
            .collect();
        let unique: HashSet<&String> = nonces.iter().collect();
        assert_eq!(
            nonces.len(),
            unique.len(),
            "all generated nonces should be unique"
        );
    }

    #[test]
    fn nonce_format_is_valid() {
        let nonce = generate_nonce(&scp_clock::SystemClock);
        let parts: Vec<&str> = nonce.splitn(2, '-').collect();
        assert_eq!(parts.len(), 2, "nonce should have timestamp-hex format");
        // Timestamp part should be a valid number.
        assert!(
            parts[0].parse::<u128>().is_ok(),
            "timestamp portion should be numeric"
        );
        // Hex part should be 32 hex characters (16 bytes).
        assert_eq!(parts[1].len(), 32, "random hex should be 32 characters");
        assert!(
            parts[1].chars().all(|c| c.is_ascii_hexdigit()),
            "random portion should be hex"
        );
    }

    // -----------------------------------------------------------------------
    // Mode-agnostic capabilities
    // -----------------------------------------------------------------------

    #[test]
    fn messages_capabilities_work_in_both_modes() {
        // MessagesRead and MessagesWrite are mode-agnostic per ADR-009.
        // Verify they appear in both standard and broadcast role sets.
        let ceiling = test_ceiling();

        let member = builtin_member(&ceiling);
        let author = builtin_author(&ceiling);
        let observer = builtin_observer(&ceiling);
        let subscriber = builtin_subscriber(&ceiling);

        // Standard roles.
        assert!(member.capabilities.contains(&Capability::MessagesRead));
        assert!(member.capabilities.contains(&Capability::MessagesWrite));
        assert!(observer.capabilities.contains(&Capability::MessagesRead));

        // Broadcast roles use the same capability variants.
        assert!(author.capabilities.contains(&Capability::MessagesRead));
        assert!(author.capabilities.contains(&Capability::MessagesWrite));
        assert!(subscriber.capabilities.contains(&Capability::MessagesRead));
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn empty_ceiling_admin_has_no_capabilities() {
        let ceiling = CapabilityCeiling::new(std::iter::empty());
        let admin = builtin_admin(&ceiling);
        assert!(admin.capabilities.is_empty());
    }

    #[test]
    fn empty_ceiling_member_has_no_capabilities() {
        let ceiling = CapabilityCeiling::new(std::iter::empty());
        let member = builtin_member(&ceiling);
        assert!(member.capabilities.is_empty());
    }

    #[test]
    fn ceiling_with_custom_capability() {
        // Custom ceiling entries are well-formed `{resource}:{action}` per
        // §5.3.1.1 (no bare single-token customs).
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("special:action".to_owned()),
        ]);
        assert!(ceiling.contains(&Capability::Custom("special:action".to_owned())));
        assert!(!ceiling.contains(&Capability::Custom("other:action".to_owned())));
    }

    // -----------------------------------------------------------------------
    // Ceiling-entry grammar (spec §5.3.1.1)
    // -----------------------------------------------------------------------

    #[test]
    fn ceiling_entry_accepts_wellformed_custom_and_wildcard() {
        // Custom `{resource}:{action}` and explicit `{resource}:*` wildcard.
        validate_ceiling_entry("payments:approve").unwrap();
        validate_ceiling_entry("payments:*").unwrap();
        validate_ceiling_entry("a-b-c:d-e-f").unwrap();
        validate_ceiling_entry("r0:a0").unwrap();
    }

    #[test]
    fn ceiling_entry_accepts_builtin_categories() {
        for entry in [
            "messages:read",
            "messages:write",
            "outlet:register",
            "outlet:query:*",
            "outlet:call:*",
            "outlet:query:calc",
            "outlet:call:calc",
            "member:invite",
            "member:remove",
            "member:ban",
            "role:assign",
            "media:voice",
            "media:video",
            "media:screen_share",
            "outlet:interface",
            "context:child:create",
            "governance:propose",
            "governance:vote",
            "context:close",
            "metadata:edit",
        ] {
            validate_ceiling_entry(entry)
                .unwrap_or_else(|e| panic!("built-in {entry:?} must be accepted: {e}"));
        }
    }

    #[test]
    fn ceiling_entry_rejects_single_token_custom() {
        // No colon, no action → malformed; never widened to `payments:*`.
        assert!(matches!(
            validate_ceiling_entry("payments"),
            Err(CeilingEntryError::InvalidCeilingCategory { .. })
        ));
    }

    #[test]
    fn ceiling_entry_rejects_stray_wildcards() {
        for entry in [
            "*:*",
            "*:read",
            "pay*ments",
            "payments:wr*",
            "*",
            "*:approve",
        ] {
            assert!(
                matches!(
                    validate_ceiling_entry(entry),
                    Err(CeilingEntryError::InvalidCeilingCategory { .. })
                ),
                "entry {entry:?} must be rejected"
            );
        }
    }

    #[test]
    fn ceiling_entry_rejects_multi_colon() {
        assert!(matches!(
            validate_ceiling_entry("payments:read:write"),
            Err(CeilingEntryError::InvalidCeilingCategory { .. })
        ));
    }

    #[test]
    fn ceiling_entry_rejects_empty_segments() {
        for entry in ["payments:", ":read", ":", ""] {
            assert!(
                matches!(
                    validate_ceiling_entry(entry),
                    Err(CeilingEntryError::InvalidCeilingCategory { .. })
                ),
                "entry {entry:?} must be rejected"
            );
        }
    }

    #[test]
    fn ceiling_entry_rejects_bad_charset_and_whitespace() {
        for entry in [
            "Payments:approve",  // uppercase
            "payments:Approve",  // uppercase action
            "pay ments:approve", // internal whitespace
            "payments:appr ove",
            "payments :approve",
            "pay_ments:approve", // underscore not in custom kebab charset
            "payments:appr_ove",
            "payménts:approve", // non-ASCII
        ] {
            assert!(
                matches!(
                    validate_ceiling_entry(entry),
                    Err(CeilingEntryError::InvalidCeilingCategory { .. })
                ),
                "entry {entry:?} must be rejected"
            );
        }
    }

    #[test]
    fn ceiling_entry_rejects_control_and_html_chars() {
        for entry in [
            "payments:appr\u{0000}ove",
            "payments:appr\u{001f}ove",
            "payments:appr\u{007f}ove",
            "payments:appr\u{009f}ove",
            "payments:<approve>",
            "payments:appr&ove",
            "payments:appr\"ove",
            "payments:appr'ove",
        ] {
            assert!(
                matches!(
                    validate_ceiling_entry(entry),
                    Err(CeilingEntryError::InvalidCeilingCategory { .. })
                ),
                "entry {entry:?} must be rejected"
            );
        }
    }

    #[test]
    fn ceiling_entry_rejects_oversize() {
        // 256 bytes is the cap; build a 257-byte well-charset entry.
        let resource = "r";
        let action = "a".repeat(MAX_CEILING_ENTRY_LENGTH); // r:aaa... → 1+1+256 = 258 bytes
        let entry = format!("{resource}:{action}");
        assert!(entry.len() > MAX_CEILING_ENTRY_LENGTH);
        assert!(matches!(
            validate_ceiling_entry(&entry),
            Err(CeilingEntryError::InvalidCeilingCategory { .. })
        ));
        // A 256-byte entry at the boundary is accepted (well-formed kebab).
        let at_cap = format!("r:{}", "a".repeat(MAX_CEILING_ENTRY_LENGTH - 2));
        assert_eq!(at_cap.len(), MAX_CEILING_ENTRY_LENGTH);
        validate_ceiling_entry(&at_cap).unwrap();
    }

    #[test]
    fn ceiling_entry_rejects_outlet_stem_with_stray_wildcard() {
        // `outlet:query:*` / `outlet:call:*` are the only wildcard outlet
        // built-ins; an embedded `*` in the outlet_id is malformed, as is an
        // empty outlet_id.
        for bad in [
            "outlet:call:ca*lc",
            "outlet:call:",
            "outlet:query:ca*lc",
            "outlet:query:",
        ] {
            assert!(
                matches!(
                    validate_ceiling_entry(bad),
                    Err(CeilingEntryError::InvalidCeilingCategory { .. })
                ),
                "outlet stem {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn capability_validate_as_ceiling_entry_rejects_malformed_custom() {
        // Enum-form entry point onto the canonical validator.
        assert!(
            Capability::Custom("payments".to_owned())
                .validate_as_ceiling_entry()
                .is_err()
        );
        assert!(
            Capability::Custom("*:*".to_owned())
                .validate_as_ceiling_entry()
                .is_err()
        );
        assert!(
            Capability::Custom("payments:approve".to_owned())
                .validate_as_ceiling_entry()
                .is_ok()
        );
        assert!(
            Capability::Custom("payments:*".to_owned())
                .validate_as_ceiling_entry()
                .is_ok()
        );
        // Built-ins are always well-formed.
        assert!(Capability::MessagesRead.validate_as_ceiling_entry().is_ok());
        assert!(
            Capability::OutletCallAll
                .validate_as_ceiling_entry()
                .is_ok()
        );
        assert!(
            Capability::OutletCall("calc".to_owned())
                .validate_as_ceiling_entry()
                .is_ok()
        );
        assert!(
            Capability::OutletCall("ca*lc".to_owned())
                .validate_as_ceiling_entry()
                .is_err()
        );
    }

    /// `Capability::new` recognizes a built-in in EITHER its colon spelling or
    /// its UCAN wire spelling, always yielding the proper built-in variant (never
    /// a `Custom` lookalike) — the multi-segment built-ins whose UCAN form differs
    /// from colon form (`outlet_query:*`, `outlet_call:*`, `outlet_call:{id}`,
    /// `context_child:create`) plus a representative sample of the
    /// identical-spelling built-ins. Without this, a context's STORED (canonical
    /// UCAN-form) ceiling re-parses to a `Custom` and fails re-validation
    /// (`InvalidCeilingCategory: outlet_call:* is malformed`), breaking context
    /// creation / outlet flow / cross-bridge parity.
    #[test]
    fn capability_new_parses_builtin_colon_and_ucan_spellings() {
        // Colon spelling → built-in variant.
        assert_eq!(
            Capability::new("outlet:call:*"),
            Some(Capability::OutletCallAll)
        );
        assert_eq!(
            Capability::new("outlet:query:*"),
            Some(Capability::OutletQueryAll)
        );
        assert_eq!(
            Capability::new("context:child:create"),
            Some(Capability::ChildContextCreate)
        );
        assert_eq!(
            Capability::new("outlet:call:calc"),
            Some(Capability::OutletCall("calc".to_owned()))
        );
        assert_eq!(
            Capability::new("outlet:query:calc"),
            Some(Capability::OutletQuery("calc".to_owned()))
        );

        // UCAN wire spelling → the SAME built-in variant (not a Custom).
        assert_eq!(
            Capability::new("outlet_call:*"),
            Some(Capability::OutletCallAll)
        );
        assert_eq!(
            Capability::new("outlet_query:*"),
            Some(Capability::OutletQueryAll)
        );
        assert_eq!(
            Capability::new("context_child:create"),
            Some(Capability::ChildContextCreate)
        );
        assert_eq!(
            Capability::new("outlet_call:calc"),
            Some(Capability::OutletCall("calc".to_owned()))
        );

        // Identical-spelling built-ins parse the same either way.
        assert_eq!(
            Capability::new("messages:read"),
            Some(Capability::MessagesRead)
        );
        assert_eq!(
            Capability::new("media:screen_share"),
            Some(Capability::MediaScreenShare)
        );

        // Every built-in's UCAN form round-trips back to its variant, so the
        // canonical STORED ceiling form re-parses to the proper enum.
        for cap in BUILTIN_CAPABILITIES {
            let ucan = cap.ucan_capability_name();
            assert_eq!(
                Capability::new(&ucan).as_ref(),
                Some(cap),
                "UCAN form {ucan:?} must parse back to {cap:?}"
            );
        }
    }

    /// A built-in supplied in EITHER spelling is a valid ceiling entry; a
    /// malformed custom is rejected in either parse. Mirrors the create-path
    /// `Capability::new(entry).validate_as_ceiling_entry()` the bridges run, and
    /// pins the regression: the canonical UCAN spellings (`outlet_call:*`,
    /// `outlet_query:*`, `context_child:create`, `outlet_call:{id}`)
    /// and the user-facing colon spellings must BOTH pass; underscore-resource
    /// customs and stray-wildcard / multi-colon customs must still fail.
    #[test]
    fn ceiling_entry_accepts_builtin_either_spelling_rejects_malformed_custom() {
        for good in [
            // Colon spellings (spec §5.3.1 table / SDK input).
            "messages:read",
            "outlet:call:*",
            "outlet:query:*",
            "outlet:call:calc",
            "outlet:query:calc",
            "context:child:create",
            "media:screen_share",
            // UCAN wire spellings (canonical stored form).
            "outlet_call:*",
            "outlet_query:*",
            "outlet_call:calc",
            "context_child:create",
            // Well-formed customs.
            "payments:approve",
            "payments:*",
        ] {
            Capability::new(good)
                .unwrap_or_else(|| panic!("ceiling entry {good:?} must parse"))
                .validate_as_ceiling_entry()
                .unwrap_or_else(|e| panic!("ceiling entry {good:?} must be accepted: {e}"));
        }

        for bad in [
            "payments",            // no-colon custom
            "*:*",                 // stray wildcard resource
            "*:read",              // stray wildcard resource
            "payments:read:write", // multi-colon custom
            "pay_ments:approve",   // underscore resource is NOT a valid custom
        ] {
            let cap = Capability::new(bad)
                .unwrap_or_else(|| panic!("custom {bad:?} must still parse to a Custom"));
            assert!(
                cap.validate_as_ceiling_entry().is_err(),
                "ceiling entry {bad:?} must be rejected"
            );
        }

        // Stray `*` in an outlet_id makes the whole stem UNPARSEABLE (the strict
        // §5.4.2.1 parser returns `None`), so these never even reach
        // `validate_as_ceiling_entry`.
        for unparseable in ["outlet_call:ca*lc", "outlet:call:ca*lc"] {
            assert_eq!(
                Capability::new(unparseable),
                None,
                "outlet stem {unparseable:?} with a stray '*' must fail the parser"
            );
        }
    }

    /// `BUILTIN_CAPABILITIES` must list every non-parameterized built-in variant
    /// (everything except `OutletQuery(_)` / `OutletCall(_)` and `Custom(_)`). An
    /// exhaustive match makes a newly-added built-in a compile error here, forcing
    /// it into the list so `validate_ucan_ceiling_string` recognizes its UCAN
    /// spelling.
    #[test]
    fn builtin_capabilities_list_is_exhaustive() {
        fn assert_listed(cap: &Capability) {
            // Exhaustive match: a new variant breaks compilation here.
            match cap {
                Capability::OutletQuery(_) | Capability::OutletCall(_) | Capability::Custom(_) => {
                    // Parameterized / custom — deliberately NOT in the built-in list.
                }
                Capability::MessagesRead
                | Capability::MessagesWrite
                | Capability::OutletQueryAll
                | Capability::OutletCallAll
                | Capability::OutletRegister
                | Capability::MemberInvite
                | Capability::MemberRemove
                | Capability::RoleAssign
                | Capability::GovernancePropose
                | Capability::GovernanceVote
                | Capability::ContextClose
                | Capability::ChildContextCreate
                | Capability::OutletInterface
                | Capability::MediaVoice
                | Capability::MediaVideo
                | Capability::MediaScreenShare
                | Capability::MemberBan
                | Capability::MetadataEdit => {
                    assert!(
                        BUILTIN_CAPABILITIES.contains(cap),
                        "built-in {cap:?} missing from BUILTIN_CAPABILITIES"
                    );
                }
            }
        }
        for cap in BUILTIN_CAPABILITIES {
            assert_listed(cap);
        }
        assert_eq!(
            BUILTIN_CAPABILITIES.len(),
            18,
            "BUILTIN_CAPABILITIES should hold all 18 non-parameterized built-ins"
        );
    }

    /// `validate_ucan_ceiling_string` accepts the canonical UCAN spelling of
    /// every built-in (including the underscore forms `outlet_query:*`,
    /// `outlet_call:*`, `context_child:create`) plus parameterized
    /// outlet invokes and well-formed customs — and rejects malformed entries and
    /// non-canonical COLON-form built-ins.
    #[test]
    fn validate_ucan_ceiling_string_accepts_canonical_and_rejects_malformed() {
        // Every built-in's UCAN form round-trips through the UCAN validator.
        for cap in BUILTIN_CAPABILITIES {
            let ucan = cap.ucan_capability_name();
            validate_ucan_ceiling_string(&ucan)
                .unwrap_or_else(|e| panic!("built-in UCAN form {ucan:?} must validate: {e}"));
        }
        // Parameterized outlet invoke + well-formed customs.
        validate_ucan_ceiling_string("outlet_call:calc").unwrap();
        validate_ucan_ceiling_string("outlet_query:calc").unwrap();
        validate_ucan_ceiling_string("payments:approve").unwrap();
        validate_ucan_ceiling_string("billing:*").unwrap();

        // Malformed entries are rejected.
        for bad in [
            "payments",                // no colon
            "*:*",                     // stray wildcard resource
            "a:b:c",                   // multi-colon custom
            "custom_payments:approve", // underscore-resource custom (historical bug spelling)
            "outlet:call:*",           // non-canonical COLON-form built-in
            "context:child:create",    // non-canonical COLON-form built-in
        ] {
            assert!(
                validate_ucan_ceiling_string(bad).is_err(),
                "UCAN-form validator must reject {bad:?}"
            );
        }
    }

    /// The enum-form entry point: a `Custom` carrying a built-in's spelling
    /// (`messages:read`, which the custom grammar alone would accept) is rejected.
    /// The rejection comes from the `validate_as_ceiling_entry` re-resolution
    /// check — `Capability::new("messages:read")` resolves to the `MessagesRead`
    /// variant (not a `Custom`) — which is the sole authoritative §5.3.1.1 "No
    /// privileged-built-in collision" mechanism, so the reason is the "names a
    /// built-in" §5.3.1.1 guard. (A `Custom("messages:read")` is constructed only
    /// by bypassing `new`, e.g. via untrusted deserialization — exactly the surface
    /// this guard defends.)
    #[test]
    fn validate_as_ceiling_entry_rejects_custom_colliding_with_builtin() {
        let err = Capability::Custom("messages:read".to_owned())
            .validate_as_ceiling_entry()
            .expect_err("Custom(\"messages:read\") names the MessagesRead built-in");
        let CeilingEntryError::InvalidCeilingCategory { entry, reason } = err;
        assert_eq!(entry, "messages:read");
        assert!(
            reason.contains("names a built-in") && reason.contains("§5.3.1.1"),
            "rejection must be the §5.3.1.1 built-in-collision guard (reason was {reason:?})"
        );
    }

    /// A non-colliding well-formed custom is still accepted on BOTH validators —
    /// the collision backstop must not over-reject. `payments:read` and `payments:*`
    /// do not project onto any built-in.
    #[test]
    fn ceiling_entry_accepts_noncolliding_custom_on_both_validators() {
        for good in ["payments:read", "payments:*"] {
            validate_ceiling_entry(good)
                .unwrap_or_else(|e| panic!("colon-form custom {good:?} must be accepted: {e}"));
            validate_ucan_ceiling_string(good)
                .unwrap_or_else(|e| panic!("UCAN-form custom {good:?} must be accepted: {e}"));
        }
    }

    /// The bridge-connector capability is deleted (Track BR), so `bridging` and
    /// `bridging:*` name no built-in: the no-colon `bridging` parses to a `Custom`
    /// that the ceiling grammar rejects, and `bridging:*` is an ordinary custom
    /// wildcard, never a built-in.
    #[test]
    fn bridging_names_no_builtin_capability() {
        assert!(
            !BUILTIN_CAPABILITIES
                .iter()
                .any(|c| c.name().starts_with("bridging")
                    || c.ucan_capability_name().starts_with("bridging")),
            "no built-in capability may use the deleted `bridging` resource"
        );
        assert_eq!(
            Capability::new("bridging:*"),
            Some(Capability::Custom("bridging:*".to_owned()))
        );
        assert_eq!(
            Capability::new("bridging"),
            Some(Capability::Custom("bridging".to_owned()))
        );
        assert!(
            Capability::Custom("bridging".to_owned())
                .validate_as_ceiling_entry()
                .is_err(),
            "no-colon `bridging` is a malformed custom ceiling entry"
        );
    }

    /// A built-in's own UCAN string is accepted as a BUILT-IN by the UCAN-form
    /// validator (matched by rule 1 BEFORE the shared custom grammar core is
    /// reached), so a legitimate built-in is never misclassified as a custom on the
    /// UCAN/import path. `context_child:create`, whose underscore resource the
    /// custom grammar rejects, is the worked example.
    #[test]
    fn validate_ucan_ceiling_string_accepts_builtin_form_not_false_rejected() {
        validate_ucan_ceiling_string("context_child:create")
            .expect("built-in UCAN form `context_child:create` must be accepted on the UCAN path");
        // Every built-in's UCAN form likewise validates (early-exclusion by rule 1).
        for cap in BUILTIN_CAPABILITIES {
            let ucan = cap.ucan_capability_name();
            validate_ucan_ceiling_string(&ucan).unwrap_or_else(|e| {
                panic!("built-in UCAN form {ucan:?} must be accepted on the UCAN path: {e}")
            });
        }
    }

    /// §5.3.1.1 HIGH-severity regression: a `Custom` whose string is the COLON
    /// spelling of the privileged `outlet:call:*` built-in must be rejected by the
    /// enum-form entry point. The colon spelling early-accepts inside
    /// [`validate_ceiling_entry`] (`outlet:call:*` is in
    /// [`BUILTIN_CEILING_CATEGORIES`]), so plain grammar validation would let it
    /// through; the rejection here comes from the `validate_as_ceiling_entry`
    /// re-resolution check (the string resolves to [`Capability::OutletCallAll`],
    /// not a `Custom`). Without this guard, `Custom("outlet:call:*")` would store
    /// `outlet_call:*` — "call any Action outlet" — onto the ceiling fed to UCAN
    /// minting. The reason text is asserted so the test proves the §5.3.1.1 guard
    /// rejected it.
    #[test]
    fn validate_as_ceiling_entry_rejects_custom_naming_outlet_call_all_builtin() {
        let err = Capability::Custom("outlet:call:*".to_owned())
            .validate_as_ceiling_entry()
            .expect_err("Custom(\"outlet:call:*\") names the OutletCallAll built-in");
        let CeilingEntryError::InvalidCeilingCategory { entry, reason } = err;
        assert_eq!(entry, "outlet:call:*");
        assert!(
            reason.contains("names a built-in") && reason.contains("§5.3.1.1"),
            "rejection must be the §5.3.1.1 built-in-collision guard (reason was {reason:?})"
        );
    }

    /// §5.3.1.1 HIGH-severity regression: a `Custom` naming the parameterized
    /// `outlet:call:{outlet_id}` built-in family (here `outlet:call:calc`) must be
    /// rejected. The colon spelling early-accepts as a parameterized built-in inside
    /// [`validate_ceiling_entry`] (rule 1b), so plain grammar validation would let it
    /// through; the rejection comes from the `validate_as_ceiling_entry` re-resolution
    /// check (the string resolves to `Capability::OutletCall("calc")`, not a
    /// `Custom`). Confirms the parameterized family is covered for a concrete
    /// `outlet_id`.
    #[test]
    fn validate_as_ceiling_entry_rejects_custom_naming_parameterized_outlet_call_builtin() {
        let err = Capability::Custom("outlet:call:calc".to_owned())
            .validate_as_ceiling_entry()
            .expect_err("Custom(\"outlet:call:calc\") names the OutletCall(id) built-in family");
        let CeilingEntryError::InvalidCeilingCategory { entry, reason } = err;
        assert_eq!(entry, "outlet:call:calc");
        assert!(
            reason.contains("names a built-in") && reason.contains("§5.3.1.1"),
            "rejection must be the §5.3.1.1 built-in-collision guard (reason was {reason:?})"
        );
    }

    /// The §5.3.1.1 guard covers EVERY built-in spelling a `Custom` could carry —
    /// not just `outlet:call:*` and `messages:read`. For every built-in, both its
    /// user-facing colon spelling ([`Capability::name`]) and its canonical UCAN
    /// spelling ([`Capability::ucan_capability_name`]), wrapped in a `Custom`, must
    /// be rejected by the re-resolution backstop. This is the general property the
    /// HIGH finding demanded: the check applies regardless of which grammar arm the
    /// string would otherwise match.
    #[test]
    fn validate_as_ceiling_entry_rejects_custom_naming_any_builtin_either_spelling() {
        // Non-parameterized built-ins, both spellings.
        for cap in BUILTIN_CAPABILITIES {
            for spelling in [cap.name().into_owned(), cap.ucan_capability_name()] {
                let result = Capability::Custom(spelling.clone()).validate_as_ceiling_entry();
                let Err(CeilingEntryError::InvalidCeilingCategory { reason, .. }) = result else {
                    panic!("Custom({spelling:?}) names built-in {cap:?} and must be rejected");
                };
                assert!(
                    reason.contains("names a built-in"),
                    "Custom({spelling:?}) must be rejected by the §5.3.1.1 guard \
                     (reason was {reason:?})"
                );
            }
        }
        // Parameterized `OutletQuery(id)` / `OutletCall(id)` families, both
        // spellings, for a concrete id.
        for outlet in [
            Capability::OutletCall("calc".to_owned()),
            Capability::OutletQuery("calc".to_owned()),
        ] {
            for spelling in [outlet.name().into_owned(), outlet.ucan_capability_name()] {
                assert!(
                    Capability::Custom(spelling.clone())
                        .validate_as_ceiling_entry()
                        .is_err(),
                    "Custom({spelling:?}) names the parameterized outlet built-in and must be \
                     rejected"
                );
            }
        }
    }

    /// §5.3.1.1 "No built-in-resource wildcard shadow": a custom shape-3 wildcard
    /// `{resource}:*` whose `{resource}` is a built-in resource token is rejected on
    /// EVERY validation surface — the enum entry point, the raw UCAN-import validator,
    /// and the deserialize boundary. Without this, `member:*` (which does NOT resolve
    /// to a built-in, so the collision rule misses it) would be stored and, via ceiling
    /// wildcard coverage, silently grant the privileged built-in actions in that family
    /// (e.g. `member:ban`, which gates governance `Revoke`). Driven from
    /// `BUILTIN_CAPABILITIES` (closed-by-construction), restricted to the kebab resource
    /// tokens a custom can actually spell.
    #[test]
    fn ceiling_rejects_custom_wildcard_shadowing_builtin_resource() {
        use std::collections::BTreeSet;
        let mut shadowable: BTreeSet<String> = BTreeSet::new();
        for cap in BUILTIN_CAPABILITIES {
            let resource = cap.ucan_resource_action().0.into_owned();
            // A custom resource is kebab `[a-z0-9-]`; built-in resources containing
            // `_` (e.g. `outlet_query`, `outlet_call`, `context_child`) can never be
            // spelled by a custom, so they are not reachable shadow targets. The
            // `outlet` resource (from `OutletRegister` / `OutletInterface`) IS kebab
            // and therefore shadowable.
            if is_kebab_token(&resource) {
                shadowable.insert(resource);
            }
        }
        for expected in [
            "member",
            "messages",
            "media",
            "outlet",
            "role",
            "governance",
            "context",
            "metadata",
        ] {
            assert!(
                shadowable.contains(expected),
                "expected built-in resource {expected:?} in shadowable set {shadowable:?}"
            );
        }
        for resource in &shadowable {
            let wildcard = format!("{resource}:*");
            // No shadowable resource has a `{r}:*` built-in UCAN form (the only
            // `*` built-ins, `outlet_query:*` and `outlet_call:*`, have underscore
            // resources a custom cannot spell), so the wildcard-shadow rule catches
            // every one of them on every surface.
            assert!(
                !BUILTIN_CAPABILITIES
                    .iter()
                    .any(|c| c.ucan_capability_name() == wildcard),
                "{wildcard:?} unexpectedly names a built-in UCAN form"
            );

            // Enum entry point.
            let err = Capability::Custom(wildcard.clone())
                .validate_as_ceiling_entry()
                .expect_err("custom wildcard over a built-in resource must be rejected");
            let CeilingEntryError::InvalidCeilingCategory { reason, .. } = err;
            assert!(
                reason.contains("shadows a built-in"),
                "rejection of {wildcard:?} must be the wildcard-shadow rule (reason {reason:?})"
            );

            // UCAN-import raw string.
            assert!(
                validate_ucan_ceiling_string(&wildcard).is_err(),
                "UCAN-import validator must reject wildcard-shadow {wildcard:?}"
            );

            // Deserialize boundary: a `Custom` wrapper is always rejected (the wrapper
            // is the masquerade surface, regardless of which §5.3.1.1 rule fires).
            let bad = CapabilityCeiling::new([Capability::Custom(wildcard.clone())]);
            let json = serde_json::to_string(&bad).expect("serialize unchecked value");
            let parsed: Result<CapabilityCeiling, _> = serde_json::from_str(&json);
            assert!(
                parsed.is_err(),
                "deserializing a ceiling with a Custom {wildcard:?} must fail; got {parsed:?}"
            );
        }
    }

    /// The wildcard-shadow rule MUST NOT over-reject: a custom NON-wildcard action
    /// under a built-in resource (shape 2) grants only itself via exact match and is
    /// accepted; a custom wildcard over a NON-built-in resource is accepted.
    #[test]
    fn ceiling_accepts_nonshadowing_customs() {
        for good in ["member:promote", "messages:archive", "governance:draft"] {
            Capability::Custom(good.to_owned())
                .validate_as_ceiling_entry()
                .unwrap_or_else(|e| {
                    panic!("custom action {good:?} under a built-in resource must be accepted: {e}")
                });
        }
        for good in ["payments:*", "a-b-c:*", "billing:*"] {
            Capability::Custom(good.to_owned())
                .validate_as_ceiling_entry()
                .unwrap_or_else(|e| {
                    panic!("custom wildcard {good:?} over a non-built-in resource must be accepted: {e}")
                });
            assert!(
                validate_ucan_ceiling_string(good).is_ok(),
                "UCAN-import validator must accept non-shadowing wildcard {good:?}"
            );
        }
    }

    /// The untrusted-bytes backstop: a [`CapabilityCeiling`] DESERIALIZED from JSON
    /// carrying a `Custom` that names a privileged built-in (`outlet:call:*` and the
    /// parameterized `outlet:call:calc`) is REJECTED at the `#[serde(try_from)]` /
    /// `validate_entries` boundary. This is the exact attack surface the HIGH finding
    /// described: `Capability` derives a plain `Deserialize` with no normalization,
    /// so `{"Custom":"outlet:call:*"}` deserializes verbatim; the type-level
    /// validating `Deserialize` must refuse to materialize it. `member:ban` is
    /// included so the deserialize guard is shown to catch the whole family — like
    /// the other masquerade strings, it is rejected by the `validate_as_ceiling_entry`
    /// re-resolution check (`Capability::new("member:ban")` resolves to the
    /// `MemberBan` built-in), not by the custom grammar (which `member:ban` satisfies).
    #[test]
    fn ceiling_deserialize_rejects_custom_naming_builtin() {
        for masquerade in ["outlet:call:*", "outlet:call:calc", "member:ban"] {
            // `CapabilityCeiling::new` does NOT validate (validation happens at the
            // write/deserialize boundary), so this constructs the exact bytes a
            // non-conformant peer could sign and export.
            let bad = CapabilityCeiling::new([
                Capability::MessagesRead,
                Capability::Custom(masquerade.to_owned()),
            ]);
            let json = serde_json::to_string(&bad).expect("serialize unchecked value");
            // Sanity: the malformed entry really is on the wire verbatim as a Custom.
            assert!(
                json.contains(&format!("\"Custom\":\"{masquerade}\"")),
                "expected verbatim {{\"Custom\":{masquerade:?}}} in {json}"
            );
            let result: Result<CapabilityCeiling, _> = serde_json::from_str(&json);
            assert!(
                result.is_err(),
                "deserializing a ceiling with a Custom naming the {masquerade:?} built-in must \
                 fail at the type boundary; got {result:?}"
            );
        }
    }

    /// The §5.3.1.1 guard must NOT over-reject: a legitimate custom whose string is
    /// not a built-in in any spelling re-resolves back to a `Custom` and is accepted
    /// on both the enum entry point and the raw-string validators. `payments:read`
    /// and `payments:*` do not name or project onto any built-in.
    #[test]
    fn validate_as_ceiling_entry_accepts_legitimate_custom_not_a_builtin() {
        for good in ["payments:read", "payments:*"] {
            Capability::Custom(good.to_owned())
                .validate_as_ceiling_entry()
                .unwrap_or_else(|e| panic!("legitimate Custom({good:?}) must be accepted: {e}"));
            // The raw-string validators agree (no false reject on either path).
            validate_ceiling_entry(good)
                .unwrap_or_else(|e| panic!("colon-form custom {good:?} must be accepted: {e}"));
            validate_ucan_ceiling_string(good)
                .unwrap_or_else(|e| panic!("UCAN-form custom {good:?} must be accepted: {e}"));
        }
    }

    #[test]
    fn ceiling_validate_entries_rejects_first_malformed() {
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments".to_owned()),
        ]);
        assert!(matches!(
            ceiling.validate_entries(),
            Err(CeilingEntryError::InvalidCeilingCategory { .. })
        ));
    }

    #[test]
    fn context_role_state_new_rejects_malformed_ceiling_entry() {
        // End-to-end: context creation fails (does not store) a malformed entry.
        let clock = scp_clock::SystemClock;
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments".to_owned()),
        ]);
        let result = ContextRoleState::new(
            "ctx-1",
            "did:scp:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &clock,
        );
        assert!(matches!(
            result,
            Err(RoleError::InvalidCeilingCategory(
                CeilingEntryError::InvalidCeilingCategory { .. }
            ))
        ));
    }

    #[test]
    fn context_role_state_new_accepts_wellformed_custom_ceiling() {
        let clock = scp_clock::SystemClock;
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments:approve".to_owned()),
            Capability::Custom("billing:*".to_owned()),
            Capability::OutletCall("calc".to_owned()),
        ]);
        ContextRoleState::new(
            "ctx-1",
            "did:scp:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &clock,
        )
        .unwrap();
    }

    #[test]
    fn set_ceiling_rejects_malformed_entry_and_leaves_prior_unchanged() {
        // Construction invariant: `set_ceiling` validates the WHOLE replacement
        // against the ceiling-entry grammar before storing, so a malformed
        // `CapabilityCeiling` can never be stored via the mutation path either.
        let clock = scp_clock::SystemClock;
        let initial = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments:approve".to_owned()),
        ]);
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:scp:creator",
            ContextMode::Encrypted,
            initial.clone(),
            vec![],
            &clock,
        )
        .unwrap();

        for malformed in [
            Capability::Custom("payments".to_owned()), // no colon
            Capability::Custom("*:*".to_owned()),      // stray wildcard resource
            Capability::Custom("a:b:c".to_owned()),    // multi-colon (3 segments)
        ] {
            let bad = CapabilityCeiling::new([Capability::MessagesRead, malformed]);
            assert!(matches!(
                state.set_ceiling(bad),
                Err(RoleError::InvalidCeilingCategory(
                    CeilingEntryError::InvalidCeilingCategory { .. }
                ))
            ));
            // Fail-closed: the prior ceiling is left UNCHANGED on a rejected write.
            assert_eq!(state.ceiling(), &initial);
        }
    }

    #[test]
    fn set_ceiling_accepts_wellformed_replacement() {
        let clock = scp_clock::SystemClock;
        let initial = CapabilityCeiling::new([Capability::MessagesRead]);
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:scp:creator",
            ContextMode::Encrypted,
            initial,
            vec![],
            &clock,
        )
        .unwrap();

        let replacement = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments:approve".to_owned()),
            Capability::Custom("billing:*".to_owned()),
            Capability::OutletCall("calc".to_owned()),
        ]);
        state.set_ceiling(replacement.clone()).unwrap();
        assert_eq!(state.ceiling(), &replacement);
    }

    #[test]
    fn ceiling_mint_and_validate_agree_on_custom_action() {
        // Mint-side: ucan string set for a well-formed custom `{resource}:{action}`.
        let cap = Capability::Custom("payments:approve".to_owned());
        let ceiling = CapabilityCeiling::new([cap.clone()]);
        let ucan_set = ceiling.to_ucan_string_set();
        // Validate-side: a UCAN capability URI for the same {resource}:{action}
        // is within the ceiling.
        let uri =
            crate::crypto::ucan::capability::CapabilityUri::new("ctx-1", "payments", "approve");
        assert!(uri.is_within_ceiling(&ucan_set));
        // Mint-side enum check agrees: the exact capability is in the ceiling.
        assert!(ceiling.contains(&cap));
    }

    #[test]
    fn ceiling_mint_and_validate_agree_on_wildcard() {
        // Explicit `{resource}:*` wildcard.
        let cap = Capability::Custom("payments:*".to_owned());
        let ceiling = CapabilityCeiling::new([cap]);
        let ucan_set = ceiling.to_ucan_string_set();
        // Validate-side: a concrete action under the wildcard resource is covered.
        let uri =
            crate::crypto::ucan::capability::CapabilityUri::new("ctx-1", "payments", "refund");
        assert!(uri.is_within_ceiling(&ucan_set));
        // A different resource is NOT covered (no resource wildcard).
        let other =
            crate::crypto::ucan::capability::CapabilityUri::new("ctx-1", "billing", "refund");
        assert!(!other.is_within_ceiling(&ucan_set));
    }

    #[test]
    fn ceiling_serialization_roundtrip() {
        let ceiling = test_ceiling();
        let json = serde_json::to_string(&ceiling).unwrap();
        let deserialized: CapabilityCeiling = serde_json::from_str(&json).unwrap();
        assert_eq!(ceiling, deserialized);
    }

    /// A well-formed custom ceiling round-trips through serialize → deserialize
    /// to the identical value — the validating `Deserialize` (via
    /// `#[serde(try_from)]`) is transparent to valid ceilings.
    #[test]
    fn ceiling_deserialize_accepts_and_roundtrips_wellformed_custom() {
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments:approve".to_owned()),
            Capability::Custom("billing:*".to_owned()),
            Capability::OutletCall("calc".to_owned()),
        ]);
        let json = serde_json::to_string(&ceiling).unwrap();
        let deserialized: CapabilityCeiling = serde_json::from_str(&json).unwrap();
        assert_eq!(
            ceiling, deserialized,
            "a well-formed ceiling must deserialize to an identical value"
        );
    }

    /// TYPE-LEVEL invariant: `serde_json::from_str::<CapabilityCeiling>` REJECTS a
    /// ceiling carrying a malformed entry at DESERIALIZE time — so no untrusted
    /// byte loader (import, restore, any future loader) can ever materialize a
    /// malformed ceiling. The malformed value is built via the unchecked
    /// constructor + test mutator (simulating a non-conformant peer's serialized
    /// bytes), serialized, then deserialized.
    #[test]
    fn ceiling_deserialize_rejects_malformed_entry() {
        for malformed in [
            Capability::Custom("payments".to_owned()),      // no colon
            Capability::Custom("*:*".to_owned()),           // stray wildcard resource
            Capability::Custom("a:b:c".to_owned()),         // multi-colon (3 segments)
            Capability::Custom("bad\u{7f}:cap".to_owned()), // control character
        ] {
            // `CapabilityCeiling::new` does NOT validate (validation happens at the
            // write/deserialize boundary), so this constructs the malformed value a
            // non-conformant peer could serialize.
            let bad = CapabilityCeiling::new([Capability::MessagesRead, malformed.clone()]);
            let json = serde_json::to_string(&bad).unwrap();
            let result: Result<CapabilityCeiling, _> = serde_json::from_str(&json);
            assert!(
                result.is_err(),
                "deserializing a ceiling with malformed entry {malformed:?} must fail; got {result:?}"
            );
        }
    }

    /// The TYPE-LEVEL invariant holds for `MessagePack` too, not just JSON: the
    /// signed context-export snapshot is decoded via `rmp_serde::from_slice`, so
    /// the validating `Deserialize` (`#[serde(try_from)]`) must reject a malformed
    /// ceiling in BOTH the array (`to_vec`) and named-map (`to_vec_named`)
    /// `MessagePack` encodings.
    #[test]
    fn ceiling_deserialize_rejects_malformed_entry_msgpack() {
        let bad = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments".to_owned()), // no colon — malformed
        ]);

        let array_bytes = rmp_serde::to_vec(&bad).expect("serialize (array) a value");
        let array_result: Result<CapabilityCeiling, _> = rmp_serde::from_slice(&array_bytes);
        assert!(
            array_result.is_err(),
            "rmp_serde (array) must reject a malformed ceiling at deserialize"
        );

        let named_bytes = rmp_serde::to_vec_named(&bad).expect("serialize (named) a value");
        let named_result: Result<CapabilityCeiling, _> = rmp_serde::from_slice(&named_bytes);
        assert!(
            named_result.is_err(),
            "rmp_serde (named) must reject a malformed ceiling at deserialize"
        );

        // And a well-formed ceiling still round-trips through MessagePack.
        let good = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("payments:approve".to_owned()),
        ]);
        let good_bytes = rmp_serde::to_vec_named(&good).expect("serialize a valid ceiling");
        let decoded: CapabilityCeiling =
            rmp_serde::from_slice(&good_bytes).expect("a valid ceiling round-trips via msgpack");
        assert_eq!(good, decoded);
    }

    /// The validating `Deserialize` propagates through any struct that EMBEDS a
    /// `CapabilityCeiling`: a `ContextRoleState` carrying a malformed ceiling is
    /// rejected at deserialize (covering the signed context-export snapshot, which
    /// embeds a `ContextRoleState`). No per-field re-validation is needed.
    #[test]
    fn context_role_state_deserialize_rejects_malformed_ceiling() {
        let clock = scp_clock::SystemClock;
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:scp:creator",
            ContextMode::Encrypted,
            CapabilityCeiling::new([Capability::MessagesRead]),
            vec![],
            &clock,
        )
        .unwrap();
        // Inject a malformed entry into the backing set (this test module can
        // name the private field), simulating a corrupt serialized snapshot.
        state
            .ceiling
            .capabilities
            .insert(Capability::Custom("payments".to_owned()));
        let json = serde_json::to_string(&state.to_record()).unwrap();
        let result: Result<RoleStateRecord, _> = serde_json::from_str(&json);
        assert!(
            result.is_err(),
            "deserializing a RoleStateRecord with a malformed ceiling must fail; got a value"
        );

        // And a well-formed ContextRoleState still deserializes.
        let good = ContextRoleState::new(
            "ctx-1",
            "did:scp:creator",
            ContextMode::Encrypted,
            CapabilityCeiling::new([
                Capability::MessagesRead,
                Capability::Custom("payments:approve".to_owned()),
            ]),
            vec![],
            &clock,
        )
        .unwrap();
        let good_json = serde_json::to_string(&good.to_record()).unwrap();
        let _: RoleStateRecord = serde_json::from_str(&good_json)
            .expect("a well-formed RoleStateRecord must deserialize");
    }

    #[test]
    fn multiple_role_assignments_tracked_independently() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());
        state.members.insert("did:dht:bob".to_owned());

        assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();
        assign_role(
            &mut state,
            "did:dht:bob",
            "observer",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Alice is member.
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        // Bob is observer -- no write.
        assert!(!state.member_has_capability("did:dht:bob", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:bob", &Capability::MessagesRead));
    }

    // -----------------------------------------------------------------------
    // MessagePack roundtrip -- SCP-PERSIST-001
    // -----------------------------------------------------------------------

    /// SCP-PERSIST-001: `ContextRoleState` survives `MessagePack` roundtrip.
    #[test]
    fn context_role_state_msgpack_roundtrip() {
        let ceiling = test_ceiling();
        let custom = RoleDefinition::new(
            "content-mod",
            HashSet::from([
                Capability::MessagesRead,
                Capability::MessagesWrite,
                Capability::MemberRemove,
            ]),
            &ceiling,
        )
        .unwrap();

        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![custom],
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Add a second member with a non-admin role.
        state.members.insert("did:dht:alice".to_owned());
        assign_role(
            &mut state,
            "did:dht:alice",
            "content-mod",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Serialize to MessagePack.
        let bytes =
            rmp_serde::to_vec(&state.to_record()).expect("RoleStateRecord serialization failed");
        assert!(!bytes.is_empty());

        // Deserialize back; the custom role is a genesis role of these params.
        let record: RoleStateRecord =
            rmp_serde::from_slice(&bytes).expect("RoleStateRecord deserialization failed");
        let params = ContextParams {
            ceiling: state.ceiling().iter().cloned().collect(),
            roles: state
                .role_definition("content-mod")
                .into_iter()
                .cloned()
                .collect(),
            ..ContextParams::for_test()
        };
        let decoded = ContextRoleState::from_record(record, "ctx-1", 0, &params).expect("rebuild");

        assert_eq!(state, decoded);
    }

    // -----------------------------------------------------------------------
    // validate_role_name (M3)
    // -----------------------------------------------------------------------

    #[test]
    fn validate_role_name_accepts_valid_names() {
        assert!(validate_role_name("custom-role").is_ok());
        assert!(validate_role_name("my-role-1").is_ok());
        assert!(validate_role_name("role123").is_ok());
        assert!(validate_role_name("a").is_ok());
        assert!(validate_role_name("role_with_underscores").is_ok());
    }

    #[test]
    fn validate_role_name_rejects_empty() {
        let err = validate_role_name("").unwrap_err();
        assert!(matches!(err, RoleError::InvalidRoleName(_)));
    }

    #[test]
    fn validate_role_name_rejects_too_long() {
        let long_name = "a".repeat(MAX_ROLE_NAME_LENGTH + 1);
        let err = validate_role_name(&long_name).unwrap_err();
        assert!(
            matches!(&err, RoleError::InvalidRoleName(msg) if msg.contains("maximum length")),
            "expected max length error, got: {err}"
        );
    }

    #[test]
    fn validate_role_name_rejects_reserved_names() {
        for name in &[
            "admin",
            "moderator",
            "member",
            "observer",
            "author",
            "subscriber",
        ] {
            let err = validate_role_name(name).unwrap_err();
            assert!(
                matches!(&err, RoleError::ReservedRoleName { name: n } if n == name),
                "expected reserved name error for '{name}', got: {err}"
            );
        }
    }

    #[test]
    fn validate_role_name_rejects_uppercase() {
        let err = validate_role_name("Admin").unwrap_err();
        assert!(matches!(err, RoleError::InvalidRoleName(_)));
    }

    #[test]
    fn validate_role_name_rejects_leading_hyphen() {
        let err = validate_role_name("-leading").unwrap_err();
        assert!(matches!(err, RoleError::InvalidRoleName(_)));
    }

    #[test]
    fn validate_role_name_rejects_trailing_underscore() {
        let err = validate_role_name("trailing_").unwrap_err();
        assert!(matches!(err, RoleError::InvalidRoleName(_)));
    }

    #[test]
    fn validate_role_name_rejects_spaces() {
        let err = validate_role_name("has space").unwrap_err();
        assert!(matches!(err, RoleError::InvalidRoleName(_)));
    }

    #[test]
    fn role_definition_new_validates_name() {
        let ceiling = test_ceiling();
        let caps = HashSet::from([Capability::MessagesRead]);
        let err = RoleDefinition::new("admin", caps, &ceiling).unwrap_err();
        assert!(
            matches!(&err, RoleError::ReservedRoleName { .. }),
            "expected reserved name error, got: {err}"
        );
    }

    #[test]
    fn context_role_state_rejects_reserved_custom_role() {
        let ceiling = test_ceiling();
        let custom =
            RoleDefinition::new_unchecked("member", HashSet::from([Capability::MessagesRead]));
        let err = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![custom],
            &scp_clock::SystemClock,
        )
        .unwrap_err();
        assert!(
            matches!(&err, RoleError::ReservedRoleName { .. }),
            "expected reserved name error, got: {err}"
        );
    }

    // -----------------------------------------------------------------------
    // ucan_resource_action (#1293)
    // -----------------------------------------------------------------------

    #[test]
    fn ucan_resource_action_outlet_call_all() {
        let (resource, action) = Capability::OutletCallAll.ucan_resource_action();
        assert_eq!(resource.as_ref(), "outlet_call");
        assert_eq!(action.as_ref(), "*");

        let (resource, action) = Capability::OutletQueryAll.ucan_resource_action();
        assert_eq!(resource.as_ref(), "outlet_query");
        assert_eq!(action.as_ref(), "*");
    }

    #[test]
    fn ucan_resource_action_outlet_call_specific() {
        let cap = Capability::OutletCall("calculator".to_owned());
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "outlet_call");
        assert_eq!(action.as_ref(), "calculator");

        let cap = Capability::OutletQuery("calculator".to_owned());
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "outlet_query");
        assert_eq!(action.as_ref(), "calculator");
    }

    #[test]
    fn ucan_resource_action_messages() {
        let (resource, action) = Capability::MessagesRead.ucan_resource_action();
        assert_eq!(resource.as_ref(), "messages");
        assert_eq!(action.as_ref(), "read");

        let (resource, action) = Capability::MessagesWrite.ucan_resource_action();
        assert_eq!(resource.as_ref(), "messages");
        assert_eq!(action.as_ref(), "write");
    }

    #[test]
    fn ucan_resource_action_context_close() {
        let (resource, action) = Capability::ContextClose.ucan_resource_action();
        assert_eq!(resource.as_ref(), "context");
        assert_eq!(action.as_ref(), "close");
    }

    #[test]
    fn ucan_resource_action_child_context_create() {
        let (resource, action) = Capability::ChildContextCreate.ucan_resource_action();
        assert_eq!(resource.as_ref(), "context_child");
        assert_eq!(action.as_ref(), "create");
    }

    #[test]
    fn ucan_resource_action_role_assign() {
        let (resource, action) = Capability::RoleAssign.ucan_resource_action();
        assert_eq!(resource.as_ref(), "role");
        assert_eq!(action.as_ref(), "assign");
    }

    #[test]
    fn ucan_resource_action_from_name_string() {
        // Parsing from the canonical colon name produces the correct UCAN pair.
        let cap = Capability::new("outlet:call:*").expect("valid wildcard");
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "outlet_call");
        assert_eq!(action.as_ref(), "*");
    }

    #[test]
    fn ucan_resource_action_outlet_call_specific_from_name() {
        let cap = Capability::new("outlet:call:calculator").expect("valid call");
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "outlet_call");
        assert_eq!(action.as_ref(), "calculator");
    }

    #[test]
    fn ucan_capability_name_format() {
        assert_eq!(
            Capability::OutletCallAll.ucan_capability_name(),
            "outlet_call:*"
        );
        assert_eq!(
            Capability::OutletQueryAll.ucan_capability_name(),
            "outlet_query:*"
        );
        assert_eq!(
            Capability::MessagesWrite.ucan_capability_name(),
            "messages:write"
        );
        assert_eq!(
            Capability::ChildContextCreate.ucan_capability_name(),
            "context_child:create"
        );
        assert_eq!(
            Capability::OutletCall("calc".to_owned()).ucan_capability_name(),
            "outlet_call:calc"
        );
        assert_eq!(
            Capability::OutletRegister.ucan_capability_name(),
            "outlet:register"
        );
    }

    #[test]
    fn ucan_resource_action_custom_with_colons() {
        let cap = Capability::Custom("some:nested:name".to_owned());
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "some_nested");
        assert_eq!(action.as_ref(), "name");
    }

    #[test]
    fn ucan_resource_action_custom_no_colons_does_not_widen_to_wildcard() {
        // Regression: a no-colon custom MUST NOT be silently widened to
        // `{name}:*` (spec §5.3.1.1 — "no implicit or silent wildcard"). Such an
        // entry is rejected at context creation (see
        // `ceiling_entry_rejects_single_token_custom`); the residual
        // `ucan_resource_action` fallback maps it to the concrete, non-wildcard
        // `name:name` so even a directly-constructed no-colon custom can never
        // grant `name:*`.
        let cap = Capability::Custom("single".to_owned());
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "single");
        assert_ne!(
            action.as_ref(),
            "*",
            "no-colon custom must not widen to '*'"
        );
        assert_eq!(action.as_ref(), "single");
    }

    #[test]
    fn ucan_resource_action_custom_simple_colon() {
        let cap = Capability::Custom("foo:bar".to_owned());
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "foo");
        assert_eq!(action.as_ref(), "bar");
    }

    #[test]
    fn ucan_resource_action_all_standard_variants() {
        // Every standard variant must produce a non-empty resource and action.
        let caps = vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCall("test".to_owned()),
            Capability::OutletCallAll,
            Capability::OutletRegister,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
            Capability::GovernancePropose,
            Capability::GovernanceVote,
            Capability::ContextClose,
            Capability::ChildContextCreate,
            Capability::OutletInterface,
            Capability::MediaVoice,
            Capability::MediaVideo,
            Capability::MediaScreenShare,
            Capability::MemberBan,
            Capability::MetadataEdit,
        ];
        for cap in &caps {
            let (resource, action) = cap.ucan_resource_action();
            assert!(!resource.is_empty(), "empty resource for {cap:?}");
            assert!(!action.is_empty(), "empty action for {cap:?}");
            // Resource must not contain colons (UCAN uses underscores).
            assert!(
                !resource.contains(':'),
                "resource for {cap:?} contains colon: {resource}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Regression tests — consequence enforcement is per-context opt-in and
    // app-level only (spec §7.3.7). A `SuspendAll` consequence MUST NOT
    // remove the target from the context membership set (that would be an
    // `RemoveMember` governance action, O(N), MLS-level) and MUST block every
    // capability including governance participation. These tests pin that
    // contract so a future refactor cannot accidentally escalate a
    // consequence-tier suspension into a membership-destroying action.
    // -----------------------------------------------------------------------

    /// `suspend_all` MUST NOT remove the member from
    /// `ContextRoleState.members` or clear their role assignment. The suspension is an overlay in
    /// `suspended_capabilities`; the underlying role state is intact and
    /// can be reversed by `restore_capabilities`. This is the protocol-
    /// level analogue of "MLS membership preserved" at the spec layer
    /// (§7.3.7, §5.9) — the crypto provider's MLS group is never touched
    /// by a consequence path.
    #[test]
    fn consequence_suspend_all_preserves_membership_and_roles() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-suspend-membership",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Add alice and give her the member role so she has concrete
        // capabilities to suspend.
        state.members.insert("did:dht:alice".to_owned());
        let _ = assign_role(
            &mut state,
            "did:dht:alice",
            "member",
            "did:dht:creator",
            &scp_clock::SystemClock,
        )
        .expect("creator can assign member role");

        // Sanity — alice is a member and has role-granted caps before suspension.
        assert!(state.members.contains("did:dht:alice"));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        let pre_caps = state.effective_capabilities("did:dht:alice");
        assert!(!pre_caps.is_empty(), "alice has role-granted capabilities");

        // Apply the consequence.
        state.suspend_all("did:dht:alice").unwrap();

        // Membership set: UNCHANGED. A consequence does not destroy
        // membership.
        assert!(
            state.members.contains("did:dht:alice"),
            "consequence SuspendAll must not remove the subject from members; \
             that is a RemoveMember governance action"
        );

        // Role-granted capability set: UNCHANGED. Suspension is an overlay
        // in `suspended_capabilities`, not a role mutation — so the
        // underlying capability set survives and `restore_capabilities`
        // can reverse it.
        assert_eq!(
            state
                .assignment("did:dht:alice")
                .map(|a| a.role_name.as_str()),
            Some("member"),
            "consequence SuspendAll must not purge the member's role — it \
             overlays suspensions, not mutates roles"
        );

        // Every capability alice was granted via her role is now gated by
        // the suspension check.
        for cap in &pre_caps {
            assert!(
                !state.member_has_capability("did:dht:alice", cap),
                "capability {cap:?} should be blocked after SuspendAll"
            );
        }
    }

    /// `suspend_all` MUST block governance participation capabilities
    /// (`GovernancePropose`, `GovernanceVote`) so a suspended member
    /// cannot submit proposals or vote. This pins the §7.3.7 contract
    /// that `SuspendAll` is a full app-level gate block — not just
    /// messaging, but every capability the member holds.
    #[test]
    fn consequence_suspend_all_blocks_governance_participation() {
        let ceiling = CapabilityCeiling {
            capabilities: std::collections::HashSet::from([
                Capability::MessagesRead,
                Capability::MessagesWrite,
                Capability::GovernancePropose,
                Capability::GovernanceVote,
            ]),
        };
        let mut state = ContextRoleState::new(
            "ctx-governance-suspension",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        // Creator is admin and has the full ceiling. Precondition: the
        // creator can propose and vote.
        assert!(state.member_has_capability("did:dht:creator", &Capability::GovernancePropose));
        assert!(state.member_has_capability("did:dht:creator", &Capability::GovernanceVote));
        assert!(state.member_has_capability("did:dht:creator", &Capability::MessagesWrite));

        // Apply the consequence against the creator (standing in for a
        // policy-violating participant).
        state.suspend_all("did:dht:creator").unwrap();

        // Governance participation is blocked.
        assert!(
            !state.member_has_capability("did:dht:creator", &Capability::GovernancePropose),
            "SuspendAll must block governance:propose — suspended members cannot submit proposals"
        );
        assert!(
            !state.member_has_capability("did:dht:creator", &Capability::GovernanceVote),
            "SuspendAll must block governance:vote — suspended members cannot vote"
        );
        // And messaging is also blocked, for completeness.
        assert!(
            !state.member_has_capability("did:dht:creator", &Capability::MessagesWrite),
            "SuspendAll must block messages:write"
        );
        // But the subject is still a context member (spec §7.3.7: app-level
        // consequence, not a membership action).
        assert!(
            state.members.contains("did:dht:creator"),
            "SuspendAll must preserve membership — that's what RemoveMember is for"
        );
    }

    // -----------------------------------------------------------------------
    // remove_member (spec §5.6.1 clean teardown)
    // -----------------------------------------------------------------------

    #[test]
    fn remove_member_clears_all_per_did_role_state() {
        // Spec §5.6.1: removing a member drops members, assignments,
        // suspended_capabilities AND blocked for that DID, and keeps its place
        // in the signer set, which is governance state.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());
        state
            .system_assign_role("did:dht:alice", "member", &scp_clock::SystemClock)
            .unwrap();
        // Suspend a capability the role grants, so a dangling suspension is
        // possible if removal does not clear it.
        state
            .suspend_capabilities("did:dht:alice", [Capability::MessagesWrite])
            .unwrap();
        state.add_signer("did:dht:alice").unwrap();
        state.suspend_all("did:dht:alice").unwrap();

        // Preconditions: present in all four per-identity maps and the set.
        assert!(state.members.contains("did:dht:alice"));
        assert!(state.assignments.contains_key("did:dht:alice"));
        assert!(state.suspended_for("did:dht:alice").is_some());
        assert!(state.is_blocked("did:dht:alice"));
        assert!(state.is_signer("did:dht:alice"));

        let was_member = state.remove_member("did:dht:alice");
        assert!(
            was_member,
            "remove_member returns true for a present member"
        );

        // Postconditions: absent from ALL four maps, including the
        // pub(crate) suspended_capabilities (the dangling-suspension fix).
        assert!(!state.members.contains("did:dht:alice"));
        assert!(!state.assignments.contains_key("did:dht:alice"));
        assert!(
            state.suspended_for("did:dht:alice").is_none(),
            "remove_member MUST clear the suspended_capabilities entry (spec §5.6.1)"
        );
        assert!(!state.is_blocked("did:dht:alice"));
        assert!(
            state.is_signer("did:dht:alice"),
            "the signer set is governance state and survives removal"
        );
        assert!(
            !state.member_has_capability("did:dht:alice", &Capability::GovernanceVote),
            "a removed signer holds no signer capability"
        );
    }

    #[test]
    fn remove_member_returns_was_present() {
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        state.members.insert("did:dht:alice".to_owned());

        // Present -> true.
        assert!(state.remove_member("did:dht:alice"));
        // Idempotent no-op when absent -> false.
        assert!(!state.remove_member("did:dht:alice"));
        // Never-present DID -> false.
        assert!(!state.remove_member("did:dht:nobody"));
    }

    #[test]
    fn remove_then_readmit_same_did_has_no_stale_suspension() {
        // Core regression (spec §5.6.1): a re-admitted same-DID member is a fresh
        // admission and MUST NOT inherit a phantom suspension from a prior tenure.
        let ceiling = test_ceiling();
        let mut state = ContextRoleState::new(
            "ctx-1",
            "did:dht:creator",
            ContextMode::Encrypted,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();

        // First tenure: join, get the member role, then suspend a granted cap.
        state.members.insert("did:dht:alice".to_owned());
        state
            .system_assign_role("did:dht:alice", "member", &scp_clock::SystemClock)
            .unwrap();
        state
            .suspend_capabilities("did:dht:alice", [Capability::MessagesWrite])
            .unwrap();
        assert!(
            !state.member_has_capability("did:dht:alice", &Capability::MessagesWrite),
            "suspension denies the capability during the first tenure"
        );

        // Remove.
        assert!(state.remove_member("did:dht:alice"));

        // Re-admit the SAME DID with the SAME role.
        state.members.insert("did:dht:alice".to_owned());
        state
            .system_assign_role("did:dht:alice", "member", &scp_clock::SystemClock)
            .unwrap();

        // The re-admitted member holds the capability their new role grants —
        // no phantom suspension survived the removal.
        assert!(
            state.member_has_capability("did:dht:alice", &Capability::MessagesWrite),
            "re-admitted same-DID member MUST NOT inherit a phantom suspension (spec §5.6.1)"
        );
    }

    // -----------------------------------------------------------------------
    // SCP-OUT-014 — split outlet stems, strict §5.4.2.1 parser, attenuation
    // -----------------------------------------------------------------------

    #[test]
    fn out014_capability_new_returns_some_for_outlet_query_id() {
        // Capability::new("outlet:query:{outlet_id}") returns Some(OutletQuery(..)).
        assert_eq!(
            Capability::new("outlet:query:my-outlet"),
            Some(Capability::OutletQuery("my-outlet".to_owned()))
        );
        assert_eq!(
            Capability::new("outlet:query:lookup_users"),
            Some(Capability::OutletQuery("lookup_users".to_owned()))
        );
    }

    #[test]
    fn out014_capability_new_returns_some_for_outlet_call_id() {
        // Capability::new("outlet:call:{outlet_id}") returns Some(OutletCall(..)).
        assert_eq!(
            Capability::new("outlet:call:send_payment"),
            Some(Capability::OutletCall("send_payment".to_owned()))
        );
    }

    #[test]
    fn out014_capability_new_wildcards_round_trip_both_forms() {
        // Capability::new("outlet:query:*") / "outlet:call:*" return the wildcard
        // variants. Both wire (`outlet_query:*`) and SDK (`outlet:query:*`) forms
        // are accepted.
        assert_eq!(
            Capability::new("outlet:query:*"),
            Some(Capability::OutletQueryAll)
        );
        assert_eq!(
            Capability::new("outlet_query:*"),
            Some(Capability::OutletQueryAll)
        );
        assert_eq!(
            Capability::new("outlet:call:*"),
            Some(Capability::OutletCallAll)
        );
        assert_eq!(
            Capability::new("outlet_call:*"),
            Some(Capability::OutletCallAll)
        );
    }

    #[test]
    fn out014_capability_new_returns_none_for_outlet_invoke_hard_break() {
        // Capability::new("outlet:invoke:{outlet_id}") returns None (hard break,
        // ADR-049 §1 / SCP-OUT-014 — no transitional alias).
        assert_eq!(Capability::new("outlet:invoke:foo"), None);
        assert_eq!(Capability::new("outlet:invoke:*"), None);
        assert_eq!(Capability::new("outlet_invoke:foo"), None);
        assert_eq!(Capability::new("outlet_invoke:*"), None);
    }

    #[test]
    fn out014_capability_new_returns_none_for_pre_rename_tool_forms() {
        // The pre-rename `outlet:*` legacy forms are removed with no transitional
        // alias (SCP-OUT-002 / SCP-OUT-014).
        assert_eq!(Capability::new("tool:invoke:foo"), None);
        assert_eq!(Capability::new("tool:invoke:*"), None);
        assert_eq!(Capability::new("tool_invoke:foo"), None);
        assert_eq!(Capability::new("tool_invoke:*"), None);
        assert_eq!(Capability::new("tool:register"), None);
        assert_eq!(Capability::new("tool:interface"), None);
    }

    #[test]
    fn out014_capability_new_returns_none_for_inner_colon_in_suffix() {
        // A colon inside the outlet_id (an extra segment) is a parser-differential
        // rejection, NOT a Custom fallback.
        assert_eq!(Capability::new("outlet_query:call:foo"), None);
        assert_eq!(Capability::new("outlet:query:call:foo"), None);
        assert_eq!(Capability::new("outlet_call:invoke:bar"), None);
        assert_eq!(Capability::new("outlet:call:do:something"), None);
    }

    #[test]
    fn out014_capability_new_returns_none_for_empty_suffix() {
        assert_eq!(Capability::new("outlet_query:"), None);
        assert_eq!(Capability::new("outlet:query:"), None);
        assert_eq!(Capability::new("outlet_call:"), None);
        assert_eq!(Capability::new("outlet:call:"), None);
    }

    #[test]
    fn out014_capability_new_returns_none_for_uppercase_suffix() {
        assert_eq!(Capability::new("outlet_query:FOO"), None);
        assert_eq!(Capability::new("outlet:call:Bar"), None);
        assert_eq!(Capability::new("outlet_call:abcDEF"), None);
    }

    #[test]
    fn out014_capability_new_returns_none_for_oversized_suffix() {
        // A 129-char suffix returns None; 128 chars (the bound) MUST parse.
        let oversized: String = "a".repeat(129);
        let input = format!("outlet_query:{oversized}");
        assert_eq!(Capability::new(&input), None);
        let max: String = "a".repeat(128);
        let ok = format!("outlet_query:{max}");
        assert_eq!(Capability::new(&ok), Some(Capability::OutletQuery(max)));
    }

    #[test]
    fn out014_capability_new_rejects_non_ascii_and_punctuation() {
        // Defense-in-depth: characters outside [a-z0-9_-] reject.
        assert_eq!(Capability::new("outlet_query:hello world"), None);
        assert_eq!(Capability::new("outlet_call:foo.bar"), None);
        assert_eq!(Capability::new("outlet_query:foo/bar"), None);
        assert_eq!(Capability::new("outlet_query:foo+bar"), None);
        assert_eq!(Capability::new("outlet_query:héllo"), None); // non-ASCII
    }

    #[test]
    fn out014_ucan_wire_form_uses_underscore() {
        // UCAN wire form is `outlet_query:{id}` / `outlet_call:{id}`.
        let cap = Capability::OutletQuery("calc".to_owned());
        let (resource, action) = cap.ucan_resource_action();
        assert_eq!(resource.as_ref(), "outlet_query");
        assert_eq!(action.as_ref(), "calc");
        assert_eq!(cap.ucan_capability_name(), "outlet_query:calc");

        let cap2 = Capability::OutletCall("send".to_owned());
        assert_eq!(cap2.ucan_capability_name(), "outlet_call:send");
    }

    #[test]
    fn out014_sdk_form_uses_colon() {
        // SDK-facing display form is `outlet:query:{id}` / `outlet:call:{id}`.
        let cap = Capability::OutletQuery("calc".to_owned());
        assert_eq!(cap.name().as_ref(), "outlet:query:calc");
        assert_eq!(format!("{cap}"), "outlet:query:calc");

        let cap2 = Capability::OutletCall("send".to_owned());
        assert_eq!(cap2.name().as_ref(), "outlet:call:send");
    }

    #[test]
    fn out014_round_trip_capability_new_to_display() {
        // The SDK-facing colon form round-trips through Display.
        let originals = [
            Capability::OutletQuery("my-outlet".to_owned()),
            Capability::OutletQueryAll,
            Capability::OutletCall("send_log".to_owned()),
            Capability::OutletCallAll,
        ];
        for cap in &originals {
            let displayed = cap.to_string();
            let reparsed = Capability::new(&displayed);
            assert_eq!(
                reparsed.as_ref(),
                Some(cap),
                "round-trip failed for {cap:?}"
            );
        }
    }

    #[test]
    fn out014_round_trip_wire_form_through_new() {
        // The wire form `outlet_query:{id}` must also round-trip through new().
        let pairs = [
            (
                "outlet_query:my-outlet",
                Capability::OutletQuery("my-outlet".to_owned()),
            ),
            ("outlet_query:*", Capability::OutletQueryAll),
            (
                "outlet_call:send_payment",
                Capability::OutletCall("send_payment".to_owned()),
            ),
            ("outlet_call:*", Capability::OutletCallAll),
        ];
        for (wire, expected) in &pairs {
            let parsed = Capability::new(wire);
            assert_eq!(
                parsed.as_ref(),
                Some(expected),
                "wire form {wire:?} did not parse to {expected:?}"
            );
        }
    }

    #[test]
    fn out014_attenuation_query_all_to_query_specific_is_valid() {
        // parent(OutletQueryAll) → child(OutletQuery(x)) is valid.
        // CapabilityCeiling::contains is the protocol-level subset check.
        let ceiling = CapabilityCeiling::new([Capability::OutletQueryAll]);
        assert!(ceiling.contains(&Capability::OutletQuery("any-outlet".to_owned())));
        assert!(ceiling.contains(&Capability::OutletQuery("other".to_owned())));
        assert!(ceiling.contains(&Capability::OutletQueryAll));
    }

    #[test]
    fn out014_attenuation_query_all_does_not_grant_call() {
        // parent(OutletQueryAll) → child(OutletCall(x)) is REJECTED (cross-class).
        let ceiling = CapabilityCeiling::new([Capability::OutletQueryAll]);
        assert!(!ceiling.contains(&Capability::OutletCall("any-outlet".to_owned())));
        assert!(!ceiling.contains(&Capability::OutletCallAll));
    }

    #[test]
    fn out014_attenuation_call_all_does_not_grant_query() {
        // Mirror: parent(OutletCallAll) → child(OutletQuery(x)) is REJECTED.
        let ceiling = CapabilityCeiling::new([Capability::OutletCallAll]);
        assert!(!ceiling.contains(&Capability::OutletQuery("any-outlet".to_owned())));
        assert!(!ceiling.contains(&Capability::OutletQueryAll));
    }

    /// The §5.4.2.1 parse fixture every bridge replays
    /// (`tests/conformance/vectors/outlet_capability_parse.json`). This test
    /// holds the fixture to the canonical parser; the bridge parity harness
    /// (`bindings/python/tests/bridge_parity`) holds each bridge to the same
    /// fixture.
    const OUTLET_CAPABILITY_PARSE_FIXTURE: &str =
        include_str!("../../../../tests/conformance/vectors/outlet_capability_parse.json");

    #[test]
    fn capability_parse_fixture_matches_the_canonical_parser() {
        let fixture: serde_json::Value =
            serde_json::from_str(OUTLET_CAPABILITY_PARSE_FIXTURE).expect("fixture is JSON");
        let cases = fixture["cases"]
            .as_array()
            .expect("fixture has a cases array");
        for kind in ["outlet", "none", "not_outlet"] {
            assert!(
                cases.iter().any(|c| c["parse"] == kind),
                "the fixture holds a {kind} case"
            );
        }
        let query_all = CapabilityCeiling::new([Capability::OutletQueryAll]);
        let call_all = CapabilityCeiling::new([Capability::OutletCallAll]);
        for case in cases {
            let name = case["name"].as_str().expect("case name");
            let input = case["input"].as_str().expect("case input");
            let parsed = Capability::new(input);
            match case["parse"].as_str().expect("case parse") {
                "outlet" => {
                    let id = case["outlet_id"].as_str().expect("case outlet_id");
                    let (expected, own_family, other_family) =
                        match (case["family"].as_str().expect("case family"), id) {
                            ("query", "*") => (Capability::OutletQueryAll, &query_all, &call_all),
                            ("query", _) => (
                                Capability::OutletQuery(id.to_owned()),
                                &query_all,
                                &call_all,
                            ),
                            ("call", "*") => (Capability::OutletCallAll, &call_all, &query_all),
                            ("call", _) => {
                                (Capability::OutletCall(id.to_owned()), &call_all, &query_all)
                            }
                            (family, _) => panic!("{name}: unknown family {family:?}"),
                        };
                    assert_eq!(parsed.as_ref(), Some(&expected), "{name}: {input:?}");
                    assert_eq!(
                        Some(expected.to_string().as_str()),
                        case["canonical"].as_str(),
                        "{name}: canonical form"
                    );
                    // Query and call are disjoint families (§5.4.2): a ceiling
                    // of one family's wildcard admits the row and a ceiling of
                    // the other's does not.
                    assert!(own_family.contains(&expected), "{name}: own family");
                    assert!(!other_family.contains(&expected), "{name}: other family");
                }
                "none" => assert_eq!(parsed, None, "{name}: {input:?} must not parse"),
                "not_outlet" => {
                    // §5.4.2.1 step 1: admitted as neither stem.
                    assert!(
                        !matches!(
                            parsed,
                            Some(
                                Capability::OutletQuery(_)
                                    | Capability::OutletQueryAll
                                    | Capability::OutletCall(_)
                                    | Capability::OutletCallAll
                            )
                        ),
                        "{name}: {input:?} parsed as an outlet capability"
                    );
                    if let Some(parsed) = &parsed {
                        assert!(!query_all.contains(parsed), "{name}: query family");
                        assert!(!call_all.contains(parsed), "{name}: call family");
                    }
                }
                other => panic!("{name}: unknown parse {other:?}"),
            }
        }
    }

    #[test]
    fn out014_capability_uri_matches_rejects_cross_class() {
        // The UCAN-layer attenuation check (CapabilityUri::matches) MUST reject
        // cross-class because the resource strings differ.
        use crate::crypto::ucan::capability::CapabilityUri;
        let parent_query_all = CapabilityUri::new("ctx-1", "outlet_query", "*");
        let child_call_specific = CapabilityUri::new("ctx-1", "outlet_call", "outlet");
        assert!(
            !parent_query_all.matches(&child_call_specific),
            "outlet_query:* must NOT match outlet_call:outlet — cross-class attenuation"
        );

        let parent_call_all = CapabilityUri::new("ctx-1", "outlet_call", "*");
        let child_query_specific = CapabilityUri::new("ctx-1", "outlet_query", "outlet");
        assert!(
            !parent_call_all.matches(&child_query_specific),
            "outlet_call:* must NOT match outlet_query:outlet — cross-class attenuation"
        );

        // Same-class attenuation MUST succeed.
        let parent_query_all = CapabilityUri::new("ctx-1", "outlet_query", "*");
        let child_query_specific = CapabilityUri::new("ctx-1", "outlet_query", "outlet");
        assert!(
            parent_query_all.matches(&child_query_specific),
            "outlet_query:* MUST match outlet_query:outlet — same-class wildcard"
        );
    }

    #[test]
    fn out014_no_outlet_invoke_variant_remains() {
        // The Capability enum does NOT have variants OutletInvoke / OutletInvokeAll.
        // Enforced statically by the enum definition; also verified by construction
        // that the deleted forms cannot be produced by the parser.
        for input in [
            "outlet:invoke:*",
            "outlet:invoke:any",
            "outlet_invoke:*",
            "outlet_invoke:any",
        ] {
            assert_eq!(
                Capability::new(input),
                None,
                "deleted stem {input:?} must not parse"
            );
        }
    }

    #[test]
    fn out014_role_defaults_double_grant_query_and_call() {
        // A query-capable role can BOTH query and call: member / moderator /
        // author role defaults grant both `OutletQueryAll` AND `OutletCallAll`
        // when the ceiling permits them.
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletQueryAll,
            Capability::OutletCallAll,
            Capability::MemberRemove,
            Capability::GovernancePropose,
        ]);
        for role in [
            builtin_member(&ceiling),
            builtin_moderator(&ceiling),
            builtin_author(&ceiling),
        ] {
            assert!(
                role.capabilities.contains(&Capability::OutletQueryAll),
                "role {:?} must grant OutletQueryAll",
                role.name
            );
            assert!(
                role.capabilities.contains(&Capability::OutletCallAll),
                "role {:?} must grant OutletCallAll",
                role.name
            );
        }
    }

    // -----------------------------------------------------------------------
    // Ceiling bounds every held capability (spec 05 §5.3.2 step 8, 07 §7.2.2)
    // -----------------------------------------------------------------------

    /// A state whose creator is admin and `did:dht:alice` holds the `member`
    /// role, under `test_ceiling`.
    fn state_with_member() -> ContextRoleState {
        let mut state = ContextRoleState::new(
            "ctx-ceiling",
            "did:dht:creator",
            ContextMode::Encrypted,
            test_ceiling(),
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();
        state.members.insert("did:dht:alice".to_owned());
        state
            .system_assign_role("did:dht:alice", "member", &scp_clock::SystemClock)
            .unwrap();
        state
    }

    fn ceiling_without(state: &ContextRoleState, removed: &[Capability]) -> CapabilityCeiling {
        CapabilityCeiling::new(
            state
                .ceiling()
                .iter()
                .filter(|cap| !removed.contains(cap))
                .cloned(),
        )
    }

    /// A ceiling that drops a capability denies it at once, whether a role
    /// or the signer set gives it. The signer-set case drops
    /// `GovernancePropose`: a `Threshold` ceiling always keeps
    /// `GovernanceVote`, because creation and `ModifyCeiling` refuse one
    /// without it.
    #[test]
    fn lowered_ceiling_denies_held_capability() {
        let mut state = state_with_member();
        state.add_signer("did:dht:alice").unwrap();
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernancePropose));
        assert!(state.member_has_capability("did:dht:creator", &Capability::ContextClose));

        let lowered = ceiling_without(
            &state,
            &[
                Capability::MessagesWrite,
                Capability::GovernancePropose,
                Capability::ContextClose,
            ],
        );
        state.set_ceiling(lowered).unwrap();

        // A role grant, a signer capability, and an admin's role grant are each
        // denied the moment the ceiling drops them.
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(!state.member_has_capability("did:dht:alice", &Capability::GovernancePropose));
        assert!(!state.member_has_capability("did:dht:creator", &Capability::ContextClose));
        assert!(
            !state
                .effective_capabilities("did:dht:alice")
                .contains(&Capability::MessagesWrite)
        );
        // A capability the ceiling still contains stays held.
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernanceVote));
    }

    #[test]
    fn widened_ceiling_restores_role_capability() {
        let mut state = state_with_member();
        state.add_signer("did:dht:alice").unwrap();
        let full = state.ceiling().clone();
        state
            .set_ceiling(ceiling_without(
                &state,
                &[Capability::MessagesWrite, Capability::GovernancePropose],
            ))
            .unwrap();
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(!state.member_has_capability("did:dht:alice", &Capability::GovernancePropose));

        state.set_ceiling(full).unwrap();
        assert!(
            state.member_has_capability("did:dht:alice", &Capability::MessagesWrite),
            "a raise restores what the role gives: set_ceiling rewrote no role"
        );
        assert!(
            state.member_has_capability("did:dht:alice", &Capability::GovernancePropose),
            "a raise restores what the signer set gives"
        );
    }

    /// A role above a lowered ceiling stays assignable through both paths; the
    /// assignee holds only what the ceiling contains and no token attests more.
    #[test]
    fn role_above_lowered_ceiling_stays_assignable_on_both_paths() {
        for checked in [true, false] {
            let mut state = state_with_member();
            state.members.insert("did:dht:bob".to_owned());
            state
                .set_ceiling(ceiling_without(&state, &[Capability::MessagesWrite]))
                .unwrap();
            let tokens = if checked {
                assign_role(
                    &mut state,
                    "did:dht:bob",
                    "member",
                    "did:dht:creator",
                    &scp_clock::SystemClock,
                )
            } else {
                system_assign_role(&mut state, "did:dht:bob", "member", &scp_clock::SystemClock)
            }
            .expect("a role above the ceiling stays assignable");
            assert!(!state.member_has_capability("did:dht:bob", &Capability::MessagesWrite));
            assert!(state.member_has_capability("did:dht:bob", &Capability::MessagesRead));
            assert!(
                tokens
                    .iter()
                    .all(|t| !t.att[0].with.ends_with("messages:write")),
                "checked={checked}: no token attests a capability outside the ceiling"
            );
        }
    }

    /// Genesis params of a `Threshold` context naming `signers`, over
    /// `ceiling`, under `policy`, with the custom roles `roles`.
    fn threshold_params(
        ceiling: Vec<Capability>,
        signers: &[&str],
        policy: CeilingPolicy,
        roles: Vec<RoleDefinition>,
    ) -> ContextParams {
        ContextParams {
            ceiling,
            ceiling_policy: policy,
            roles,
            governance: GovernanceModelConfig::Threshold {
                signers: signers
                    .iter()
                    .map(|s| scp_did::DID((*s).to_owned()))
                    .collect(),
                threshold: 1,
                voting_window_secs: 86_400,
            },
            ..ContextParams::for_test()
        }
    }

    /// A genesis signer holds no signer capability before admission;
    /// once admitted it holds `GovernanceVote` and, while the ceiling lacks
    /// `GovernancePropose`, not the proposal right, which a raise restores;
    /// it holds neither once it leaves. (A `Threshold` ceiling always holds
    /// `GovernanceVote`: creation and `ModifyCeiling` refuse one without it.)
    #[test]
    fn signer_set_member_holds_propose_only_under_ceiling() {
        let full: Vec<Capability> = test_ceiling().iter().cloned().collect();
        let proposeless: Vec<Capability> = full
            .iter()
            .filter(|c| **c != Capability::GovernancePropose)
            .cloned()
            .collect();
        let params = threshold_params(
            proposeless,
            &["did:dht:alice"],
            CeilingPolicy::Governed,
            vec![],
        );
        let mut state = ContextRoleState::from_genesis(
            "ctx-signer-set",
            "did:dht:creator",
            &params,
            &scp_clock::SystemClock,
        )
        .unwrap();
        assert!(state.is_signer("did:dht:alice"));
        assert!(!state.member_has_capability("did:dht:alice", &Capability::GovernanceVote));

        state.members.insert("did:dht:alice".to_owned());
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernanceVote));
        assert!(
            !state.member_has_capability("did:dht:alice", &Capability::GovernancePropose),
            "the ceiling lacks propose, so the admitted signer does not hold it"
        );

        state
            .set_ceiling(CapabilityCeiling::new(full.iter().cloned()))
            .unwrap();
        assert!(state.member_has_capability("did:dht:alice", &Capability::GovernancePropose));

        state.remove_member("did:dht:alice");
        for cap in [Capability::GovernanceVote, Capability::GovernancePropose] {
            assert!(!state.member_has_capability("did:dht:alice", &cap), "{cap}");
        }
    }

    /// Spec 07 §7.3.1.1: the `Threshold` voting set is the signers that hold
    /// `GovernanceVote`, so a signer that is not a member, whose vote is
    /// suspended, or that is blocked neither votes nor cosigns, and the
    /// roster names the role state's admin.
    #[test]
    fn governance_roster_votes_only_signers_holding_governance_vote() {
        let full: Vec<Capability> = test_ceiling().iter().cloned().collect();
        let params = threshold_params(
            full,
            &[
                "did:dht:alice",
                "did:dht:bob",
                "did:dht:carol",
                "did:dht:dave",
            ],
            CeilingPolicy::Governed,
            vec![],
        );
        let mut state = ContextRoleState::from_genesis(
            "ctx-roster",
            "did:dht:creator",
            &params,
            &scp_clock::SystemClock,
        )
        .unwrap();
        for did in ["did:dht:alice", "did:dht:bob", "did:dht:carol"] {
            state.members.insert(did.to_owned());
        }
        state
            .suspend_capabilities("did:dht:bob", [Capability::GovernanceVote])
            .unwrap();
        state.class_c_parts().block("did:dht:carol").unwrap();

        let roster = state.governance_roster(2);
        assert_eq!(roster.signers.len(), 4);
        assert_eq!(
            roster.voting,
            vec![scp_did::DID::from("did:dht:alice")],
            "Bob is suspended, Carol is blocked and Dave is not a member"
        );
        assert_eq!(roster.admin, Some(scp_did::DID::from("did:dht:creator")));
        assert!(roster.admin_is_member);
    }

    #[test]
    fn set_ceiling_without_governance_vote_refused_while_signers_exist() {
        let mut state = state_with_member();
        state.add_signer("did:dht:alice").unwrap();
        let before = state.clone();
        let refused = state
            .set_ceiling(ceiling_without(&state, &[Capability::GovernanceVote]))
            .unwrap_err();
        assert!(
            matches!(
                refused,
                RoleError::Context(ContextError::CeilingExcludesSignerCapability)
            ),
            "got {refused:?}"
        );
        assert_eq!(state, before, "no write on refusal");

        assert!(state.remove_signer("did:dht:alice"));
        state
            .set_ceiling(ceiling_without(&state, &[Capability::GovernanceVote]))
            .expect("with no signer, a ceiling without governance:vote is accepted");
    }

    #[test]
    fn restore_signers_puts_back_the_ceiling_with_the_set() {
        let mut state = state_with_member();
        state.add_signer("did:dht:alice").unwrap();
        let before = state.clone();
        let snapshot = state.snapshot_signers();
        assert!(state.remove_signer("did:dht:alice"));
        state
            .set_ceiling(ceiling_without(&state, &[Capability::GovernanceVote]))
            .unwrap();
        state.restore_signers(snapshot);
        assert_eq!(state, before);
        assert!(state.ceiling().contains(&Capability::GovernanceVote));
    }

    #[test]
    fn add_signer_refuses_before_any_write() {
        let mut state = state_with_member();
        let before = state.clone();
        state
            .set_ceiling(ceiling_without(&state, &[Capability::GovernanceVote]))
            .unwrap();
        let voteless = state.clone();
        assert!(matches!(
            state
                .add_signer("did:dht:alice")
                .unwrap_err()
                .into_signer_error(),
            ContextError::CeilingExcludesSignerCapability
        ));
        assert_eq!(state, voteless, "no write on refusal");

        let mut state = before;
        assert!(matches!(
            state.add_signer("did:dht:stranger"),
            Err(RoleError::MemberNotInContext(_))
        ));
        state.add_signer("did:dht:alice").unwrap();
        assert!(matches!(
            state
                .add_signer("did:dht:alice")
                .unwrap_err()
                .into_signer_error(),
            ContextError::PermissionDenied(_)
        ));
        for i in 0..MAX_SIGNERS - 1 {
            let did = format!("did:dht:s{i}");
            state.members.insert(did.clone());
            state.add_signer(&did).unwrap();
        }
        state.members.insert("did:dht:one-too-many".to_owned());
        assert!(matches!(
            state
                .add_signer("did:dht:one-too-many")
                .unwrap_err()
                .into_signer_error(),
            ContextError::LimitExceeded(_)
        ));
        assert_eq!(state.signers().len(), MAX_SIGNERS);
    }

    #[test]
    fn role_change_keeps_signer_and_remove_signer_keeps_role_capabilities() {
        let mut state = state_with_member();
        state.add_signer("did:dht:alice").unwrap();
        state
            .system_assign_role("did:dht:alice", "observer", &scp_clock::SystemClock)
            .unwrap();
        assert!(
            state.member_has_capability("did:dht:alice", &Capability::GovernanceVote),
            "a role change keeps the member's place in the signer set"
        );

        // The admin role gives GovernanceVote; leaving the signer set keeps it.
        state
            .system_assign_role("did:dht:alice", "admin", &scp_clock::SystemClock)
            .unwrap();
        assert!(state.remove_signer("did:dht:alice"));
        assert!(!state.is_signer("did:dht:alice"));
        assert!(
            state.member_has_capability("did:dht:alice", &Capability::GovernanceVote),
            "leaving the signer set keeps what the role gives"
        );
        assert!(!state.remove_signer("did:dht:alice"));
    }

    /// A suspension of a capability the ceiling then drops keeps it denied, and
    /// in-ceiling capabilities the role gives stay held.
    #[test]
    fn suspended_out_of_ceiling_stays_denied() {
        let mut state = state_with_member();
        state
            .suspend_capabilities("did:dht:alice", [Capability::MessagesWrite])
            .unwrap();
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        state
            .set_ceiling(ceiling_without(&state, &[Capability::MessagesWrite]))
            .unwrap();
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.member_has_capability("did:dht:alice", &Capability::MessagesRead));
    }

    /// A concrete `OutletCall(id)` held under an `OutletCallAll` ceiling is
    /// denied once the ceiling drops `OutletCallAll`.
    #[test]
    fn outlet_call_wildcard_under_lowered_ceiling() {
        let mut state = state_with_member();
        let calc = Capability::OutletCall("calc".to_owned());
        state
            .assign_fixture_capabilities(
                "did:dht:alice",
                std::slice::from_ref(&calc),
                &scp_clock::SystemClock,
            )
            .unwrap();
        assert!(state.member_has_capability("did:dht:alice", &calc));
        state
            .set_ceiling(ceiling_without(&state, &[Capability::OutletCallAll]))
            .unwrap();
        assert!(!state.ceiling().contains(&calc));
        assert!(!state.member_has_capability("did:dht:alice", &calc));
        assert!(
            !state
                .effective_capabilities("did:dht:alice")
                .contains(&calc)
        );
    }

    /// A block is a deny-all marker: a later ceiling raise, signer-set change
    /// or promotion gives the blocked member nothing, and a restoration lifts
    /// it for exactly the capabilities it names.
    #[test]
    fn full_block_denies_rights_that_arrive_later() {
        let mut state = state_with_member();
        let full = state.ceiling().clone();
        state
            .set_ceiling(ceiling_without(&state, &[Capability::MessagesWrite]))
            .unwrap();
        state.suspend_all("did:dht:alice").unwrap();
        assert!(state.is_blocked("did:dht:alice"));

        state.set_ceiling(full).unwrap();
        state.add_signer("did:dht:alice").unwrap();
        state
            .system_assign_role("did:dht:alice", "admin", &scp_clock::SystemClock)
            .unwrap();
        assert!(
            state.effective_capabilities("did:dht:alice").is_empty(),
            "nothing arriving after the block escapes it"
        );
        assert!(
            state.is_blocked("did:dht:alice"),
            "a role change keeps the block"
        );

        assert!(state.restores_anything("did:dht:alice", &[Capability::MessagesRead]));
        state.restore_capabilities("did:dht:alice", &[Capability::MessagesRead]);
        assert_eq!(
            state.effective_capabilities("did:dht:alice"),
            HashSet::from([Capability::MessagesRead])
        );
        assert!(!state.restores_anything("did:dht:alice", &[Capability::MessagesRead]));

        // A new block replaces the restorations of the earlier one.
        state.suspend_all("did:dht:alice").unwrap();
        assert!(state.effective_capabilities("did:dht:alice").is_empty());
    }

    /// `suspend_all` blocks; a later raise of the ceiling does not lift it.
    #[test]
    fn suspend_all_survives_a_ceiling_raise() {
        let mut state = state_with_member();
        let full = state.ceiling().clone();
        state
            .set_ceiling(ceiling_without(&state, &[Capability::MessagesWrite]))
            .unwrap();
        state.suspend_all("did:dht:alice").unwrap();
        state.set_ceiling(full).unwrap();
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MessagesWrite));
        assert!(state.effective_capabilities("did:dht:alice").is_empty());
    }

    /// The fixture writer refuses a capability the ceiling lacks and a
    /// non-member before any write, and gives an in-ceiling capability on top
    /// of the member's role.
    #[test]
    fn fixture_capabilities_refuse_out_of_ceiling() {
        let mut state = state_with_member();
        let before = state.clone();
        assert!(matches!(
            state.assign_fixture_capabilities(
                "did:dht:alice",
                &[Capability::MessagesRead, Capability::MediaVoice],
                &scp_clock::SystemClock,
            ),
            Err(RoleError::CapabilityOutsideCeiling { .. })
        ));
        assert!(matches!(
            state.assign_fixture_capabilities(
                "did:dht:stranger",
                &[Capability::MessagesRead],
                &scp_clock::SystemClock,
            ),
            Err(RoleError::MemberNotInContext(_))
        ));
        assert_eq!(state, before, "all or nothing: nothing was written");
        assert!(!state.member_has_capability("did:dht:alice", &Capability::MediaVoice));

        state
            .assign_fixture_capabilities(
                "did:dht:alice",
                &[Capability::RoleAssign],
                &scp_clock::SystemClock,
            )
            .unwrap();
        assert!(state.member_has_capability("did:dht:alice", &Capability::RoleAssign));
        assert!(
            state.member_has_capability("did:dht:alice", &Capability::MessagesWrite),
            "the member keeps what its role gave"
        );
    }

    // --- Stored record: derived definitions and validation ------------------

    /// A Threshold state built from genesis with a custom role, alice a
    /// member signer, bob a member under the custom role.
    /// At creation a `SingleAdmin` policy's admin is the creator (spec 05
    /// §5.13.3): genesis refuses params naming anyone else, which covers the
    /// create path and a Welcome join alike.
    #[test]
    fn genesis_refuses_a_single_admin_policy_naming_another_admin() {
        let params = ContextParams {
            ceiling: test_ceiling().iter().cloned().collect(),
            ..ContextParams::for_test_by(&scp_did::DID::from("did:dht:mallory"))
        };
        let err = ContextRoleState::from_genesis(
            "ctx-admin",
            "did:dht:creator",
            &params,
            &scp_clock::SystemClock,
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                RoleError::Context(ContextError::RoleStateRejected(RoleStateError::GenesisAdminNotCreator { admin, creator }))
                    if admin == "did:dht:mallory" && creator == "did:dht:creator"
            ),
            "{err:?}"
        );
        assert!(
            ContextRoleState::from_genesis(
                "ctx-admin",
                "did:dht:mallory",
                &params,
                &scp_clock::SystemClock,
            )
            .is_ok()
        );
    }

    /// The `Majority` and `Unanimity` voters are the members holding
    /// `GovernanceVote` (spec 05 §5.13.3): the roster lists exactly them,
    /// sorted, and assigning a member a role that holds the vote, as an
    /// executed `ChangeRole` does, makes that member a voter.
    #[test]
    fn vote_holders_are_the_members_holding_governance_vote() {
        let ceiling: Vec<Capability> = test_ceiling().iter().cloned().collect();
        let voter = RoleDefinition::new(
            "voter",
            HashSet::from([Capability::MessagesRead, Capability::GovernanceVote]),
            &test_ceiling(),
        )
        .unwrap();
        for governance in [
            GovernanceModelConfig::Majority {
                voting_window_secs: 86_400,
                min_participation_bps: 5_000,
            },
            GovernanceModelConfig::Unanimity {
                voting_window_secs: 86_400,
            },
        ] {
            let params = ContextParams {
                ceiling: ceiling.clone(),
                roles: vec![voter.clone()],
                governance,
                ..ContextParams::for_test()
            };
            let mut state = ContextRoleState::from_genesis(
                "ctx-vote-holders",
                "did:dht:creator",
                &params,
                &scp_clock::SystemClock,
            )
            .unwrap();
            for did in ["did:dht:zed", "did:dht:bob"] {
                state.members.insert(did.to_owned());
            }
            let holders = |s: &ContextRoleState| s.governance_roster(0).vote_holders;
            assert_eq!(holders(&state), vec![scp_did::DID::from("did:dht:creator")]);

            state
                .system_assign_role("did:dht:zed", "voter", &scp_clock::SystemClock)
                .unwrap();
            assert_eq!(
                holders(&state),
                vec![
                    scp_did::DID::from("did:dht:creator"),
                    scp_did::DID::from("did:dht:zed"),
                ]
            );
        }
    }

    fn genesis_state(policy: CeilingPolicy) -> (ContextRoleState, ContextParams) {
        let ceiling: Vec<Capability> = test_ceiling().iter().cloned().collect();
        let custom = RoleDefinition::new(
            "scribe",
            HashSet::from([Capability::MessagesWrite]),
            &test_ceiling(),
        )
        .unwrap();
        let params = threshold_params(ceiling, &["did:dht:alice"], policy, vec![custom]);
        let mut state = ContextRoleState::from_genesis(
            "ctx-record",
            "did:dht:creator",
            &params,
            &scp_clock::SystemClock,
        )
        .unwrap();
        for did in ["did:dht:alice", "did:dht:bob"] {
            state.members.insert(did.to_owned());
        }
        state
            .system_assign_role("did:dht:bob", "scribe", &scp_clock::SystemClock)
            .unwrap();
        (state, params)
    }

    /// Encodes `state` as a JSON record, applies `corrupt`, and rebuilds it.
    fn rebuild_corrupted(
        state: &ContextRoleState,
        params: &ContextParams,
        corrupt: impl FnOnce(&mut serde_json::Value),
    ) -> Result<ContextRoleState, String> {
        let mut value = serde_json::to_value(state.to_record()).unwrap();
        corrupt(&mut value);
        let record: RoleStateRecord = serde_json::from_value(value).map_err(|e| e.to_string())?;
        ContextRoleState::from_record(record, &state.context_id, stored_threshold(params), params)
            .map_err(|e| format!("{e:?}"))
    }

    /// The threshold a context of `params` stores: the `Threshold` model's,
    /// and zero under every other model.
    fn stored_threshold(params: &ContextParams) -> u32 {
        params.governance.threshold()
    }

    /// A record of another context, and a record whose ceiling breaks the
    /// ceiling-entry grammar (spec §5.3.1.1), are refused. The ceiling is
    /// built through `CapabilityCeiling::new`, which does not validate, as an
    /// in-memory export or snapshot can carry it without crossing the
    /// validating `Deserialize`.
    #[test]
    fn from_record_refuses_another_context_and_a_malformed_ceiling() {
        let (state, params) = genesis_state(CeilingPolicy::Governed);
        let threshold = stored_threshold(&params);
        let err = ContextRoleState::from_record(state.to_record(), "ctx-other", threshold, &params)
            .unwrap_err();
        assert!(
            matches!(err, RoleStateError::ContextIdMismatch { ref snapshot, .. } if snapshot == "ctx-other"),
            "{err:?}"
        );
        let mut record = state.to_record();
        record.ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::Custom("outlet:call:*".to_owned()),
        ]);
        let err = ContextRoleState::from_record(record, &state.context_id, threshold, &params)
            .unwrap_err();
        assert!(
            matches!(err, RoleStateError::CeilingMalformed(_)),
            "{err:?}"
        );
        assert!(
            ContextRoleState::from_record(state.to_record(), &state.context_id, threshold, &params)
                .is_ok(),
            "the control record rebuilds"
        );
    }

    /// Creation refuses a repeated signer and more than 64 signers, as a
    /// restore of such a record would (ADR-031 §6).
    #[test]
    fn genesis_refuses_a_repeated_signer_and_65_signers() {
        let repeated = threshold_params(
            test_ceiling().iter().cloned().collect(),
            &["did:dht:alice", "did:dht:alice"],
            CeilingPolicy::Governed,
            vec![],
        );
        let mut repeated = repeated;
        if let GovernanceModelConfig::Threshold { threshold, .. } = &mut repeated.governance {
            *threshold = 2;
        }
        let err = ContextRoleState::from_genesis(
            "ctx-dup",
            "did:dht:creator",
            &repeated,
            &scp_clock::SystemClock,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                RoleError::Context(crate::context::ContextError::RoleStateRejected(
                    RoleStateError::DuplicateSigner { .. }
                ))
            ),
            "{err:?}"
        );
        // Zero-padded, so the list is in ascending order as creation writes it.
        let many: Vec<String> = (0..=MAX_SIGNERS)
            .map(|i| format!("did:dht:s{i:03}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let too_many = threshold_params(
            test_ceiling().iter().cloned().collect(),
            &many,
            CeilingPolicy::Governed,
            vec![],
        );
        assert!(matches!(
            ContextRoleState::check_genesis_signers(&too_many.governance),
            Err(RoleStateError::SignerCountOutOfRange { count }) if count == MAX_SIGNERS + 1
        ));
        assert!(
            ContextRoleState::from_genesis(
                "ctx-many",
                "did:dht:creator",
                &too_many,
                &scp_clock::SystemClock
            )
            .is_err()
        );
        let at_limit = threshold_params(
            test_ceiling().iter().cloned().collect(),
            &many[..MAX_SIGNERS],
            CeilingPolicy::Governed,
            vec![],
        );
        assert!(ContextRoleState::check_genesis_signers(&at_limit.governance).is_ok());
    }

    /// The genesis custom role is a definition after creation and after a
    /// record round trip, and the record carries no definition.
    #[test]
    fn record_derives_role_definitions_from_genesis() {
        let (state, params) = genesis_state(CeilingPolicy::Immutable);
        assert!(state.role_definition("scribe").is_some());
        let value = serde_json::to_value(state.to_record()).unwrap();
        assert!(value.get("role_definitions").is_none());
        let rebuilt = rebuild_corrupted(&state, &params, |_| {}).unwrap();
        assert_eq!(rebuilt, state);
        let bytes = rmp_serde::to_vec_named(&state.to_record()).unwrap();
        let record: RoleStateRecord = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(
            ContextRoleState::from_record(
                record,
                &state.context_id,
                stored_threshold(&params),
                &params
            )
            .unwrap(),
            state
        );
    }

    /// Each rule of `from_record`, one corruption per rule, each refused, with
    /// the uncorrupted record as the control.
    #[test]
    fn record_refuses_each_inconsistent_input() {
        type Corruption = Box<dyn FnOnce(&mut serde_json::Value)>;
        let (state, params) = genesis_state(CeilingPolicy::Immutable);
        let cases: Vec<(&str, Corruption)> = vec![
            (
                "unknown field",
                Box::new(|v| v["role_definitions"] = serde_json::json!({})),
            ),
            (
                "unknown field",
                Box::new(|v| v["capability_grants"] = serde_json::json!({})),
            ),
            (
                "AssignmentRoleUndefined",
                Box::new(|v| v["assignments"]["did:dht:bob"]["role_name"] = "ghost".into()),
            ),
            (
                "AssignmentKeyMismatch",
                Box::new(|v| {
                    v["assignments"]["did:dht:bob"]["member_did"] = "did:dht:mallory".into();
                }),
            ),
            (
                "EntryForNonMember { entry: \"assignment\"",
                Box::new(|v| {
                    let mut a = v["assignments"]["did:dht:bob"].clone();
                    a["member_did"] = "did:dht:mallory".into();
                    v["assignments"]["did:dht:mallory"] = a;
                }),
            ),
            (
                "EntryForNonMember { entry: \"suspension\"",
                Box::new(|v| {
                    v["suspended_capabilities"]["did:dht:mallory"] =
                        serde_json::json!(["MessagesRead"]);
                }),
            ),
            (
                "EntryForNonMember { entry: \"block\"",
                Box::new(|v| v["blocked"]["did:dht:mallory"] = serde_json::json!([])),
            ),
            (
                "SignerCountOutOfRange",
                Box::new(|v| v["signers"] = serde_json::json!([])),
            ),
            (
                "CeilingDiffersFromGenesis",
                Box::new(|v| {
                    v["ceiling"]["capabilities"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|c| c != "MessagesWrite");
                }),
            ),
        ];
        for (expected, corrupt) in cases {
            let err = rebuild_corrupted(&state, &params, corrupt).unwrap_err();
            assert!(err.contains(expected), "expected {expected}, got {err}");
        }
        assert!(rebuild_corrupted(&state, &params, |_| {}).is_ok());

        // A signer set under a model that has none.
        let mut single = params;
        single.governance = GovernanceModelConfig::SingleAdmin {
            admin_did: scp_did::DID::from(state.creator_did.as_str()),
        };
        let err = rebuild_corrupted(&state, &single, |_| {}).unwrap_err();
        assert!(err.contains("SignersOutsideModel"), "{err}");
    }

    /// Under a governed ceiling policy a lowered ceiling decodes, and every
    /// read masks the role capability it dropped.
    #[test]
    fn decoded_role_above_ceiling_is_masked() {
        let (state, params) = genesis_state(CeilingPolicy::Governed);
        let decoded = rebuild_corrupted(&state, &params, |v| {
            let caps = v["ceiling"]["capabilities"].as_array_mut().unwrap();
            let before = caps.len();
            caps.retain(|c| c != "MessagesWrite");
            assert_eq!(caps.len() + 1, before, "the corruption removed one entry");
        })
        .unwrap();
        assert!(
            decoded
                .role_definition("scribe")
                .unwrap()
                .capabilities
                .contains(&Capability::MessagesWrite)
        );
        assert!(!decoded.member_has_capability("did:dht:bob", &Capability::MessagesWrite));
    }

    // --- Property test: the invariant after every public operation ----------

    const DIDS: [&str; 3] = ["did:dht:creator", "did:dht:alice", "did:dht:bob"];
    const ROLES: [&str; 6] = ["admin", "member", "observer", "author", "custom", "ghost"];

    fn universe() -> Vec<Capability> {
        vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::RoleAssign,
            Capability::GovernanceVote,
            Capability::GovernancePropose,
            Capability::ContextClose,
            Capability::OutletCallAll,
            Capability::OutletCall("calc".to_owned()),
            Capability::OutletQueryAll,
            Capability::OutletQuery("calc".to_owned()),
            Capability::Custom("app:x".to_owned()),
        ]
    }

    #[derive(Debug, Clone)]
    enum Op {
        Admit(usize),
        SystemAssign(usize, usize),
        Assign(usize, usize, usize),
        AddSigner(usize),
        RemoveSigner(usize),
        SetCeiling(Vec<usize>),
        Suspend(usize, Vec<usize>),
        PartsSuspend(usize, Vec<usize>),
        SuspendAll(usize),
        Restore(usize, Vec<usize>),
        Remove(usize),
        Adversarial(usize, usize),
        RoundTripJson,
        RoundTripRmp,
    }

    fn op() -> impl proptest::strategy::Strategy<Value = Op> {
        use proptest::prelude::*;
        let did = 0..DIDS.len();
        let role = 0..ROLES.len();
        let caps = proptest::collection::vec(0..universe().len(), 0..4);
        prop_oneof![
            did.clone().prop_map(Op::Admit),
            (did.clone(), role.clone()).prop_map(|(m, r)| Op::SystemAssign(m, r)),
            (did.clone(), did.clone(), role).prop_map(|(a, m, r)| Op::Assign(a, m, r)),
            did.clone().prop_map(Op::AddSigner),
            did.clone().prop_map(Op::RemoveSigner),
            caps.clone().prop_map(Op::SetCeiling),
            (did.clone(), caps.clone()).prop_map(|(m, c)| Op::Suspend(m, c)),
            (did.clone(), caps.clone()).prop_map(|(m, c)| Op::PartsSuspend(m, c)),
            did.clone().prop_map(Op::SuspendAll),
            (did.clone(), caps).prop_map(|(m, c)| Op::Restore(m, c)),
            did.clone().prop_map(Op::Remove),
            (0..ADVERSARIAL_KINDS, did).prop_map(|(k, m)| Op::Adversarial(k, m)),
            Just(Op::RoundTripJson),
            Just(Op::RoundTripRmp),
        ]
    }

    /// Reference model of spec 05 §5.3.2 step 8 and spec 07 §7.2.2, written
    /// from the spec text with none of the type's helpers.
    #[derive(Default)]
    struct Model {
        ceiling: HashSet<Capability>,
        roles: HashMap<String, HashSet<Capability>>,
        members: HashSet<String>,
        assignment: HashMap<String, String>,
        signers: HashSet<String>,
        suspended: HashMap<String, HashSet<Capability>>,
        blocked: HashMap<String, HashSet<Capability>>,
    }

    impl Model {
        /// Records a suspension of `caps` for `member`.
        fn suspend(&mut self, member: &str, caps: Vec<Capability>) {
            self.suspended
                .entry(member.to_owned())
                .or_default()
                .extend(caps);
        }

        fn ceiling_has(&self, cap: &Capability) -> bool {
            self.ceiling.contains(cap)
                || matches!(cap, Capability::OutletCall(_))
                    && self.ceiling.contains(&Capability::OutletCallAll)
                || matches!(cap, Capability::OutletQuery(_))
                    && self.ceiling.contains(&Capability::OutletQueryAll)
        }

        fn signer_caps(&self, m: &str) -> HashSet<Capability> {
            if self.members.contains(m) && self.signers.contains(m) {
                HashSet::from([Capability::GovernanceVote, Capability::GovernancePropose])
            } else {
                HashSet::new()
            }
        }

        fn granted(&self, m: &str) -> HashSet<Capability> {
            let mut caps = self
                .assignment
                .get(m)
                .and_then(|r| self.roles.get(r))
                .cloned()
                .unwrap_or_default();
            caps.extend(self.signer_caps(m));
            caps
        }

        fn has(&self, m: &str, cap: &Capability) -> bool {
            if let Some(restored) = self.blocked.get(m)
                && !restored.contains(cap)
            {
                return false;
            }
            self.ceiling_has(cap)
                && !self.suspended.get(m).is_some_and(|s| s.contains(cap))
                && self.granted(m).contains(cap)
        }

        fn assign(&mut self, m: &str, role: &str) -> bool {
            if !self.members.contains(m) || !self.roles.contains_key(role) {
                return false;
            }
            // A role assignment writes only the assignment; every suspension
            // and block stays (`07-trust-validation-and-capabilities.md`
            // §7.2.2).
            self.assignment.insert(m.to_owned(), role.to_owned());
            true
        }

        /// Whether a record of this state rebuilds: every assignment,
        /// suspension and block names a member, and the Threshold signer set
        /// is not empty.
        fn record_rebuilds(&self) -> bool {
            self.assignment
                .keys()
                .chain(self.suspended.keys())
                .chain(self.blocked.keys())
                .all(|m| self.members.contains(m))
                && !self.signers.is_empty()
        }
    }

    const ADVERSARIAL_KINDS: usize = 7;

    /// Breaks one rule of `from_record` in a record's JSON; every kind is
    /// refused whatever the state.
    fn corrupt(value: &mut serde_json::Value, kind: usize, m: usize) {
        let mallory = "did:dht:mallory";
        match kind {
            0 => value["role_definitions"] = serde_json::json!({}),
            1 => value["capability_grants"] = serde_json::json!({ DIDS[m]: ["GovernanceVote"] }),
            2 => {
                value["assignments"][mallory] =
                    serde_json::json!({"member_did": mallory, "role_name": "admin", "tokens": []});
            }
            3 => value["suspended_capabilities"][mallory] = serde_json::json!([]),
            4 => value["blocked"][mallory] = serde_json::json!([]),
            5 => {
                value["assignments"][DIDS[m]] =
                    serde_json::json!({"member_did": DIDS[m], "role_name": "ghost", "tokens": []});
            }
            _ => value["signers"] = serde_json::json!([]),
        }
    }

    fn pick(idx: &[usize]) -> Vec<Capability> {
        let u = universe();
        idx.iter().map(|i| u[*i].clone()).collect()
    }

    fn apply(state: &mut ContextRoleState, model: &mut Model, params: &ContextParams, op: &Op) {
        let clock = scp_clock::SystemClock;
        match op {
            Op::Admit(m) => {
                state.insert_member_for_test(DIDS[*m]);
                model.members.insert(DIDS[*m].to_owned());
            }
            Op::SystemAssign(m, r) => {
                let ok = state
                    .system_assign_role(DIDS[*m], ROLES[*r], &clock)
                    .is_ok();
                assert_eq!(ok, model.assign(DIDS[*m], ROLES[*r]), "{op:?}");
            }
            Op::Assign(a, m, r) => {
                let authorized = model.has(DIDS[*a], &Capability::RoleAssign);
                let ok = assign_role(state, DIDS[*m], ROLES[*r], DIDS[*a], &clock).is_ok();
                let expected = authorized && model.assign(DIDS[*m], ROLES[*r]);
                assert_eq!(ok, expected, "{op:?}");
            }
            Op::AddSigner(m) => {
                let ok = state.add_signer(DIDS[*m]).is_ok();
                let expected = model.members.contains(DIDS[*m])
                    && !model.signers.contains(DIDS[*m])
                    && model.ceiling_has(&Capability::GovernanceVote);
                assert_eq!(ok, expected, "{op:?}");
                if expected {
                    model.signers.insert(DIDS[*m].to_owned());
                }
            }
            Op::RemoveSigner(m) => {
                // The runtime keeps at least `threshold` (1) signers.
                if model.signers.len() > 1 {
                    let was = state.remove_signer(DIDS[*m]);
                    assert_eq!(was, model.signers.remove(DIDS[*m]), "{op:?}");
                }
            }
            Op::SetCeiling(caps) => {
                let caps = pick(caps);
                let before = state.clone();
                let ok = state
                    .set_ceiling(CapabilityCeiling::new(caps.iter().cloned()))
                    .is_ok();
                let expected =
                    model.signers.is_empty() || caps.contains(&Capability::GovernanceVote);
                assert_eq!(ok, expected, "{op:?}");
                assert!(ok || *state == before, "a refused ceiling writes nothing");
                if ok {
                    model.ceiling = caps.into_iter().collect();
                }
            }
            Op::Suspend(m, caps) => {
                let caps = pick(caps);
                let ok = state
                    .suspend_capabilities(DIDS[*m], caps.iter().cloned())
                    .is_ok();
                assert_eq!(ok, model.members.contains(DIDS[*m]), "{op:?}");
                if ok {
                    model.suspend(DIDS[*m], caps);
                }
            }
            Op::PartsSuspend(m, caps) => {
                let caps = pick(caps);
                let ok = state
                    .class_c_parts()
                    .suspend(DIDS[*m], caps.iter().cloned())
                    .is_ok();
                assert_eq!(ok, model.members.contains(DIDS[*m]), "{op:?}");
                if ok {
                    model.suspend(DIDS[*m], caps);
                }
            }
            Op::SuspendAll(m) => {
                let ok = state.suspend_all(DIDS[*m]).is_ok();
                assert_eq!(ok, model.members.contains(DIDS[*m]), "{op:?}");
                if ok {
                    model.blocked.insert(DIDS[*m].to_owned(), HashSet::new());
                }
            }
            Op::Restore(m, caps) => {
                let caps = pick(caps);
                state.restore_capabilities(DIDS[*m], &caps);
                if let Some(s) = model.suspended.get_mut(DIDS[*m]) {
                    s.retain(|c| !caps.contains(c));
                    if s.is_empty() {
                        model.suspended.remove(DIDS[*m]);
                    }
                }
                if let Some(restored) = model.blocked.get_mut(DIDS[*m]) {
                    restored.extend(caps);
                }
            }
            Op::Remove(m) => {
                state.remove_member(DIDS[*m]);
                model.members.remove(DIDS[*m]);
                model.assignment.remove(DIDS[*m]);
                model.suspended.remove(DIDS[*m]);
                model.blocked.remove(DIDS[*m]);
            }
            Op::Adversarial(..) | Op::RoundTripJson | Op::RoundTripRmp => {
                apply_record(state, model, params, op);
            }
        }
    }

    /// The record operations of [`apply`]: an adversarial decode and the two
    /// round trips.
    fn apply_record(state: &mut ContextRoleState, model: &Model, params: &ContextParams, op: &Op) {
        match op {
            Op::Adversarial(kind, m) => {
                let mut value = serde_json::to_value(state.to_record()).unwrap();
                corrupt(&mut value, *kind, *m);
                let rebuilt = serde_json::from_value::<RoleStateRecord>(value)
                    .map_err(|e| e.to_string())
                    .and_then(|r| {
                        ContextRoleState::from_record(
                            r,
                            &state.context_id,
                            stored_threshold(params),
                            params,
                        )
                        .map_err(|e| e.to_string())
                    });
                assert!(rebuilt.is_err(), "{op:?} was accepted");
            }
            Op::RoundTripJson | Op::RoundTripRmp => {
                let record = if matches!(op, Op::RoundTripJson) {
                    let json = serde_json::to_string(&state.to_record()).unwrap();
                    serde_json::from_str::<RoleStateRecord>(&json).unwrap()
                } else {
                    let bytes = rmp_serde::to_vec_named(&state.to_record()).unwrap();
                    rmp_serde::from_slice::<RoleStateRecord>(&bytes).unwrap()
                };
                match ContextRoleState::from_record(
                    record,
                    &state.context_id,
                    stored_threshold(params),
                    params,
                ) {
                    Ok(rebuilt) => {
                        assert!(model.record_rebuilds(), "{op:?} accepted a broken record");
                        assert_eq!(&rebuilt, state);
                        *state = rebuilt;
                    }
                    Err(e) => assert!(!model.record_rebuilds(), "{op:?} refused: {e}"),
                }
            }
            _ => unreachable!("apply handles {op:?}"),
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        /// After every operation, in any order and from a starting ceiling
        /// that can be narrower than a role, `member_has_capability` equals
        /// the reference model for every member and capability, the
        /// field-granular seam agrees, and no role definition has changed.
        #[test]
        fn held_capabilities_match_independent_model(
            broadcast in proptest::bool::ANY,
            start in proptest::collection::vec(0..universe().len(), 0..6),
            ops in proptest::collection::vec(op(), 1..40)
        ) {
            let custom = RoleDefinition::new(
                "custom",
                HashSet::from([
                    Capability::MessagesWrite,
                    Capability::OutletCall("calc".to_owned()),
                    Capability::OutletQuery("calc".to_owned()),
                    Capability::Custom("app:x".to_owned()),
                ]),
                &CapabilityCeiling::new(universe()),
            )
            .unwrap();
            let mode = if broadcast {
                ContextMode::Broadcast
            } else {
                ContextMode::Encrypted
            };
            let params = ContextParams {
                mode,
                ..threshold_params(
                    universe(),
                    &[DIDS[1]],
                    CeilingPolicy::Governed,
                    vec![custom.clone()],
                )
            };
            let mut state = ContextRoleState::from_genesis(
                "ctx-prop",
                DIDS[0],
                &params,
                &scp_clock::SystemClock,
            )
            .unwrap();
            // The genesis signer needs a ceiling with `GovernanceVote`.
            let mut start = pick(&start);
            start.push(Capability::GovernanceVote);
            state
                .set_ceiling(CapabilityCeiling::new(start.iter().cloned()))
                .unwrap();
            let mut roles: HashMap<String, HashSet<Capability>> = HashMap::from([
                ("custom".to_owned(), custom.capabilities),
            ]);
            // The model's built-in roles follow spec 05 §5.5.1: a broadcast
            // context also holds `author`, and an encrypted one does not.
            let mut builtins = builtin_roles(&CapabilityCeiling::new(universe()));
            if broadcast {
                builtins.extend(builtin_broadcast_roles(&CapabilityCeiling::new(universe())));
            }
            for role in builtins {
                roles.insert(role.name, role.capabilities);
            }
            let mut model = Model {
                ceiling: start.into_iter().collect(),
                roles,
                members: HashSet::from([DIDS[0].to_owned()]),
                assignment: HashMap::from([(DIDS[0].to_owned(), "admin".to_owned())]),
                signers: HashSet::from([DIDS[1].to_owned()]),
                ..Model::default()
            };
            let roles_at_start: HashMap<String, HashSet<Capability>> = state
                .role_definitions()
                .map(|r| (r.name.clone(), r.capabilities.clone()))
                .collect();
            for op in &ops {
                apply(&mut state, &mut model, &params, op);
                for m in DIDS {
                    for cap in universe() {
                        let expected = model.has(m, &cap);
                        proptest::prop_assert_eq!(
                            state.member_has_capability(m, &cap),
                            expected,
                            "after {:?}: {} {}",
                            op,
                            m,
                            cap
                        );
                        proptest::prop_assert_eq!(
                            state.class_c_parts().member_has_capability(m, &cap),
                            expected
                        );
                        proptest::prop_assert_eq!(
                            state.effective_capabilities(m).contains(&cap),
                            expected
                        );
                    }
                }
                let roles_now: HashMap<String, HashSet<Capability>> = state
                    .role_definitions()
                    .map(|r| (r.name.clone(), r.capabilities.clone()))
                    .collect();
                proptest::prop_assert_eq!(&roles_now, &roles_at_start);
                // No accepted operation leaves a record that a restore
                // refuses: the record rebuilds to this state (spec 05
                // §5.3.2 step 8).
                let rebuilt = ContextRoleState::from_record(
                    state.to_record(),
                    &state.context_id,
                    stored_threshold(&params),
                    &params,
                );
                proptest::prop_assert_eq!(
                    rebuilt.as_ref().ok(),
                    Some(&state),
                    "after {:?}: {:?}",
                    op,
                    rebuilt.as_ref().err()
                );
            }
        }
    }

    /// Each mode's names are the `name`s of its built-in role definitions:
    /// [`builtin_roles`] in an encrypted context, and those and
    /// [`builtin_author`] in a broadcast context, with no `subscriber`.
    #[test]
    fn mode_role_names_are_the_built_in_roles() {
        let ceiling = test_ceiling();
        let encrypted: Vec<String> = builtin_roles(&ceiling)
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(
            mode_role_names(ContextMode::Encrypted),
            encrypted.as_slice()
        );
        let mut broadcast = encrypted;
        broadcast.push(builtin_author(&ceiling).name);
        assert_eq!(
            mode_role_names(ContextMode::Broadcast),
            broadcast.as_slice()
        );
        assert!(!mode_role_names(ContextMode::Broadcast).contains(&"subscriber"));
    }
}
