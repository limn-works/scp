//! MCP server implementation for SCP contexts.
//!
//! Exposes SCP context tools to MCP-compatible models via JSON-RPC 2.0. The
//! server handles:
//!
//! - **Tool listing** (`tools/list`) with capability filtering -- only tools
//!   the agent's role permits are listed.
//! - **Tool invocation** (`tools/call`) -- parses context namespace, validates
//!   UCAN capabilities, validates input/output against schemas, attaches
//!   provenance, and routes through SCP tool invocation.
//! - **Resource listing** (`resources/list`) -- exposes context event streams,
//!   members, and tools as MCP resources.
//! - **Resource reading** (`resources/read`) -- returns current state of a
//!   resource.
//! - **Resource subscriptions** (`resources/subscribe` /
//!   `resources/unsubscribe`) -- backed by the runtime's context event
//!   broadcast channel (`Supervisor::subscribe_events`). A transport-level
//!   pump feeds each [`ContextEvent`] to
//!   [`McpServer::notifications_for_event`], which emits
//!   `notifications/resources/updated` for every subscribed resource the
//!   event invalidates.
//! - **MCP lifecycle** (`initialize`, `notifications/initialized`, `ping`).
//! - **Dynamic updates** -- emits `notifications/tools/list_changed` when a
//!   `tools/call`, or a [`ContextEvent`] that `affected_resources` classes
//!   as a membership, capability or lifecycle change, changes the
//!   capability-filtered tool set. When such a comparison cannot read the
//!   agent's view of a served context (its tools, or whether one of its
//!   resources is readable), it sends the notice to a client that holds a
//!   recorded view of that context, listed in this session, or subscribes to
//!   its `tools` resource. When the server cannot read which contexts it
//!   serves, it sends the notice only for a context that a list or subscribe
//!   response or an earlier event found served, and nothing for any other
//!   context. Any other event runs no comparison, so it sends the notice only
//!   on such a failed read. When the pump's broadcast receiver lags, it sends
//!   the notice and resynchronizes through
//!   [`McpServer::lagged_resync_notifications`]. A `tools/call` queues its
//!   notifications, and the transport drains them with
//!   [`McpServer::take_pending_notifications`]. A change that no compared
//!   [`ContextEvent`] reports and no `tools/call` causes sends no
//!   notification: the agent token reaching its expiry, its nonce passing
//!   the five-minute freshness window of ADR-016 Step 9, a caveat time box
//!   closing, a revocation of that token, and an outlet registration or
//!   removal.
//!
//! The server uses trait-based abstractions ([`ContextProvider`]) so it can
//! be tested independently of the full SCP stack.
//!
//! See ADR-015 in `.docs/adrs/phase-3.md` for the full design.

use std::collections::{HashMap, HashSet};

use scp_core::context::membership::ContextEvent;
use scp_core::context::outlets::validate_value_against_schema;
use scp_core::context::roles::{Capability, ContextRoleState};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::namespace::{
    BUILTIN_TOOLS, BuiltinTool, ContextId, context_tool_definition, parse_namespaced_tool,
};
use crate::protocol::{
    self, ClientCapabilities, ContentItem, InitializeParams, InitializeResult, JsonRpcError,
    JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, RequestId, ResourceContent,
    ResourceDefinition, ResourceServerCapability, ResourcesListResult, ResourcesReadResult,
    ResourcesSubscribeParams, ServerCapabilities, ServerInfo, ToolDefinition, ToolServerCapability,
    ToolsCallParams, ToolsCallResult, ToolsListResult,
};
use crate::translator::{OutletKind, format_mcp_tool_name, parse_mcp_tool_name};

// ---------------------------------------------------------------------------
// MCP protocol version
// ---------------------------------------------------------------------------

/// The MCP protocol version this server supports.
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Server name reported during initialization.
const SERVER_NAME: &str = "scp-mcp";

/// Server version reported during initialization.
const SERVER_VERSION: &str = "0.1.0";

// ---------------------------------------------------------------------------
// Resource URI constants
// ---------------------------------------------------------------------------

/// URI scheme for SCP resources.
const RESOURCE_SCHEME: &str = "scp://";

/// The MCP resources SCP exposes for a context (ADR-015 AC3).
///
/// The set is closed: `scp://{ctx}/events`, `scp://{ctx}/members` and
/// `scp://{ctx}/tools` are the only resources this server serves. Modelling it
/// as an enum rather than a `&str` suffix means "unknown resource type" is a
/// *parse* failure that cannot reach a handler, every `match` over it is
/// exhaustive, and there is no place left for a stringly-typed authorization
/// name to be synthesized from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceKind {
    /// `scp://{ctx}/events` — the context event stream (count + Merkle root).
    Events,
    /// `scp://{ctx}/members` — the member list and role assignments.
    Members,
    /// `scp://{ctx}/tools` — the capability-filtered tool list.
    Tools,
}

/// Every [`ResourceKind`], for iteration.
const RESOURCE_KINDS: [ResourceKind; 3] = [
    ResourceKind::Events,
    ResourceKind::Members,
    ResourceKind::Tools,
];

impl ResourceKind {
    /// Returns the URI path segment for this resource.
    #[must_use]
    pub const fn uri_suffix(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Members => "members",
            Self::Tools => "tools",
        }
    }

    /// Parses a URI path segment into a [`ResourceKind`].
    ///
    /// Returns `None` for any segment outside the closed set.
    #[must_use]
    pub fn from_uri_suffix(suffix: &str) -> Option<Self> {
        RESOURCE_KINDS
            .into_iter()
            .find(|k| k.uri_suffix() == suffix)
    }

    /// Returns the full `scp://{context_id}/{suffix}` URI for this resource.
    #[must_use]
    pub fn uri(self, context_id: &str) -> String {
        format!("{RESOURCE_SCHEME}{context_id}/{}", self.uri_suffix())
    }

    /// Decides whether `agent` may read this resource of `context_id`, given
    /// the context's current role state.
    ///
    /// Every bridge's [`ContextProvider::validate_resource_access`] calls this
    /// function with the role state it read from the actor, so the rule has one
    /// definition:
    ///
    /// - [`Self::Events`] and [`Self::Members`] require `messages:read`. Per
    ///   the contexts spec's role table (§5.5.1, Default Role Set) an
    ///   `observer`, whose sole capability is `messages:read`, "can see all
    ///   content and membership", so that grant is the authority to read the
    ///   event stream and the roster.
    /// - [`Self::Tools`] requires membership only. Its contents are the
    ///   capability-filtered tool list, so a member with no tool capabilities
    ///   reads `[]` instead of a denial.
    ///
    /// # Errors
    ///
    /// Returns a message naming the requirement the agent lacks, so a caller
    /// acting on it grants the requirement that decides the outcome.
    pub fn check_access(
        self,
        role_state: &ContextRoleState,
        agent: &str,
        context_id: &str,
    ) -> Result<(), String> {
        let missing = match self {
            Self::Events | Self::Members => (!role_state
                .member_has_capability(agent, &Capability::MessagesRead))
            .then_some("messages:read"),
            Self::Tools => (!role_state.members().contains(agent)).then_some("membership"),
        };
        missing.map_or(Ok(()), |requirement| {
            Err(format!(
                "agent lacks {requirement} in context '{context_id}' — required to read \
                 scp://{context_id}/{}",
                self.uri_suffix()
            ))
        })
    }

    /// Human-readable label used in `resources/list`.
    const fn display_name(self) -> &'static str {
        match self {
            Self::Events => "Events",
            Self::Members => "Members",
            Self::Tools => "Tools",
        }
    }

    /// One-line description used in `resources/list`.
    const fn description(self) -> &'static str {
        match self {
            Self::Events => "Event stream for context",
            Self::Members => "Member list for context",
            Self::Tools => "Tool list for context",
        }
    }
}

impl BuiltinTool {
    /// Decides whether `agent` may use this built-in tool in `context_id`,
    /// given the context's current role state (ADR-015 criterion 1).
    ///
    /// Every bridge's [`ContextProvider::validate_builtin_access`] calls this
    /// function with the role state it read from the actor, so the rule has
    /// one definition:
    ///
    /// - [`Self::SendMessage`] requires `messages:write`, the grant the
    ///   context's own send path checks (contexts spec §5.5.1, Default Role
    ///   Set).
    /// - [`Self::ReadMessages`] and [`Self::ListMembers`] require
    ///   `messages:read`, the grant [`ResourceKind::Members`] and
    ///   [`ResourceKind::Events`] require, because an `observer`, whose sole
    ///   capability is `messages:read`, "can see all content and membership".
    ///
    /// # Errors
    ///
    /// Returns a message naming the capability the agent lacks.
    pub fn check_call(
        self,
        role_state: &ContextRoleState,
        agent: &str,
        context_id: &str,
    ) -> Result<(), String> {
        let (capability, label) = match self {
            Self::SendMessage => (Capability::MessagesWrite, "messages:write"),
            Self::ReadMessages | Self::ListMembers => (Capability::MessagesRead, "messages:read"),
        };
        if role_state.member_has_capability(agent, &capability) {
            Ok(())
        } else {
            Err(format!(
                "agent lacks {label} in context '{context_id}' — required to call \
                 {context_id}/{}",
                self.tool_name()
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Provenance type
// ---------------------------------------------------------------------------

/// Provenance metadata attached to tool invocation results.
///
/// Records who invoked the tool, in which context, via which tool, so every
/// result is traceable to its source.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolProvenance {
    /// The DID of the agent that invoked the tool.
    pub invoked_by: String,
    /// The context in which the tool was invoked.
    pub context_id: String,
    /// The tool that was invoked.
    pub tool_name: String,
}

// ---------------------------------------------------------------------------
// Trait: ContextProvider
// ---------------------------------------------------------------------------

/// Describes an outlet available in a context, as seen by the MCP server.
///
/// Simplified view of `scp-core`'s outlet registration record — just what the
/// MCP layer needs for listing and invocation. Kept in SCP vocabulary
/// internally; the MCP boundary translation to `tool` is handled by
/// [`crate::translator`].
#[derive(Debug, Clone)]
pub struct ContextOutletInfo {
    /// The outlet id (without context prefix). This is the SCP `outlet_id`;
    /// the MCP-facing `tool.name` is derived from `(kind, outlet_id)` by the
    /// translator before it reaches the wire.
    pub name: String,
    /// Human-readable description.
    pub description: Option<String>,
    /// JSON Schema for the outlet's input parameters.
    pub input_schema: Value,
    /// JSON Schema for the outlet's output.
    pub output_schema: Option<Value>,
    /// Whether this outlet requires admin privileges.
    pub admin_only: bool,
    /// Outlet classification (§5.4.2). `Query` surfaces to MCP as
    /// `query.{outlet_id}`; `Action` surfaces as `call.{outlet_id}`. This is the
    /// canonical [`OutletKind`] enum (SCP-OUT-011); bridges populate it directly
    /// from the outlet registry's `kind`. Absence defaults to `Action`
    /// (fail-safe per §5.4.2).
    pub kind: OutletKind,
}

/// Describes a member of a context.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MemberInfo {
    /// The member's DID.
    pub did: String,
    /// The member's role (e.g., "admin", "member").
    pub role: String,
}

/// What a [`ContextProvider::validate_capability`] answer is for.
///
/// A UCAN check records the token's nonce (ADR-016 Step 9), and a recorded
/// nonce fails every later check of the same token as a replay. The server
/// holds one agent token for its lifetime, so that token authorizes one
/// outlet run: only the check a provider's
/// [`ContextProvider::invoke_outlet`] makes just before it dispatches the
/// outlet may record it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityCheck {
    /// Decides what the agent sees (`tools/list`, `scp://{ctx}/tools` and the
    /// notification pump's view) and refuses a `tools/call` before its input
    /// is validated. The provider checks the nonce and records nothing.
    Probe,
    /// Authorizes the outlet run that [`ContextProvider::invoke_outlet`]
    /// dispatches next, after every refusal that runs no outlet. The provider
    /// records the nonce during the check. A UCAN validator records it at
    /// ADR-016 Step 9 and can still refuse at a later step (revocation,
    /// expiry, a caveat time box), so a refused Invoke check may have spent
    /// the token too.
    Invoke,
}

/// Why a [`ContextProvider`] gate refused access.
///
/// `tools/list` and `resources/list` leave a [`Self::Denied`] or
/// [`Self::Unsupported`] item out of a successful response, and answer an
/// [`Self::Unreadable`] one with an error, so a failed read never reaches the
/// client as a shorter list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessRefusal {
    /// The agent lacks the grant. The message names what it lacks.
    Denied(String),
    /// This server cannot run the operation, whatever grant the agent holds.
    /// The message names what is missing.
    Unsupported(String),
    /// The provider could not read the state that decides the grant, such as
    /// the context's role state, so it cannot say whether the agent holds it.
    Unreadable(String),
}

impl std::fmt::Display for AccessRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(msg) | Self::Unsupported(msg) | Self::Unreadable(msg) => f.write_str(msg),
        }
    }
}

/// Why [`ContextProvider::invoke_outlet`] returned no output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutletInvokeError {
    /// The [`CapabilityCheck::Invoke`] check refused the run. No outlet ran,
    /// but the check may have recorded the agent token's nonce before it
    /// refused, so the token may be spent.
    Refused(AccessRefusal),
    /// The provider refused the call before that check, or the outlet failed
    /// after it. The message says which.
    Failed(String),
}

impl From<String> for OutletInvokeError {
    fn from(msg: String) -> Self {
        Self::Failed(msg)
    }
}

impl std::fmt::Display for OutletInvokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Failed(msg) => f.write_str(msg),
        }
    }
}

/// Trait abstracting the server's access to SCP contexts, tools, and
/// capabilities.
///
/// Implementations bridge to the real SCP runtime; the trait boundary allows
/// the server to be tested with mock providers.
pub trait ContextProvider: Send + Sync {
    /// Returns the IDs of all contexts the agent currently participates in.
    ///
    /// # Errors
    ///
    /// Returns a message when the provider cannot read whether the agent
    /// participates in a configured context. A failed read must never be
    /// reported as non-participation: the server would then answer
    /// `tools/list` and `resources/list` with an empty list and announce the
    /// context as removed.
    fn active_context_ids(&self) -> Result<Vec<ContextId>, String>;

    /// Returns the agent's role in the given context (e.g., `"admin"`,
    /// `"member"`), or `None` when the agent holds no role there.
    ///
    /// # Errors
    ///
    /// Returns a message when the provider cannot read the context's role
    /// state. A failed read must never be reported as `None`: the server
    /// would then hide every `admin_only` outlet from an admin agent and
    /// still answer `tools/list` as a success.
    fn agent_role(&self, context_id: &str) -> Result<Option<String>, String>;

    /// Returns the agent's DID.
    fn agent_did(&self) -> &str;

    /// Returns the context-registered tools for a context.
    ///
    /// Does not include built-in tools (those are generated by the server).
    ///
    /// # Errors
    ///
    /// Returns an error message when the provider cannot read the context's
    /// outlet registry. An empty `Ok` vector means the registry holds no
    /// outlets; a failed read must never be reported as one.
    fn context_tools(&self, context_id: &str) -> Result<Vec<ContextOutletInfo>, String>;

    /// Validates whether the agent has the UCAN capability to invoke the
    /// given tool in the given context.
    ///
    /// `tool_name` is always an SCP *outlet id* or a [`BuiltinTool`] name —
    /// never a resource URI or any other namespace. Resource authorization has
    /// its own method ([`Self::validate_resource_access`]) precisely because
    /// funnelling both through one stringly-typed call is what let
    /// `resources/read` gate on a `resource:{kind}` capability that exists in
    /// no ceiling, no role catalogue and no UCAN stem — denying every client
    /// unconditionally on every bridge.
    ///
    /// `check` says what the answer is for. A [`CapabilityCheck::Probe`]
    /// changes no state, so `tools/list`, `scp://{ctx}/tools` and the
    /// notification pump's view can ask as often as they need.
    ///
    /// Returns `Ok(())` if permitted.
    ///
    /// # Errors
    ///
    /// Returns [`AccessRefusal::Denied`] if the agent lacks the required
    /// capability, [`AccessRefusal::Unsupported`] if this provider cannot run
    /// the tool whatever the agent holds, and [`AccessRefusal::Unreadable`] if
    /// the provider cannot read the state that decides it.
    fn validate_capability(
        &self,
        context_id: &str,
        tool_name: &str,
        check: CapabilityCheck,
    ) -> Result<(), AccessRefusal>;

    /// Validates whether the agent may read a context resource
    /// (`scp://{context_id}/{kind}`).
    ///
    /// This is a distinct authorization axis from [`Self::validate_capability`]
    /// and MUST be answered from real context state, not stubbed:
    ///
    /// - [`ResourceKind::Events`] and [`ResourceKind::Members`] project the
    ///   context's event stream and roster. Per the contexts spec's role
    ///   table (§5.5.1, Default Role Set) an `observer` — whose only
    ///   capability is `messages:read` — "can see all content and
    ///   membership", so `Capability::MessagesRead` is the grant these two
    ///   require.
    /// - [`ResourceKind::Tools`] needs no separate grant: its *contents* are
    ///   the same capability-filtered list `tools/list` returns, so an agent
    ///   with no tool capabilities reads an empty array rather than being
    ///   denied. Implementations should return `Ok(())` for it whenever the
    ///   agent participates in the context.
    ///
    /// [`ResourceKind::check_access`] states that rule once; an implementation
    /// reads the context's current role state and passes it to that function.
    ///
    /// The server calls this method only through its one resource-access
    /// predicate, which gates `resources/list`, `resources/read`,
    /// `resources/subscribe` **and** notification delivery, so a client can
    /// never hold a subscription to a resource it cannot read (which would be
    /// an activity oracle over denied state).
    ///
    /// # Errors
    ///
    /// Returns [`AccessRefusal::Denied`] if the agent may not read the
    /// resource, [`AccessRefusal::Unsupported`] if this provider cannot serve
    /// it whatever the agent holds, and [`AccessRefusal::Unreadable`] if the
    /// provider cannot read the context's role state.
    fn validate_resource_access(
        &self,
        context_id: &str,
        resource: ResourceKind,
    ) -> Result<(), AccessRefusal>;

    /// Validates whether the agent may use a built-in tool
    /// (`{context_id}/send_message`, `{context_id}/read_messages`,
    /// `{context_id}/list_members`).
    ///
    /// A built-in tool is a context operation, not an outlet, so this check
    /// reads no outlet registry and no UCAN token: an implementation reads the
    /// context's current role state and passes it to
    /// [`BuiltinTool::check_call`]. The server lists a built-in tool only
    /// when this check passes, and runs one only after it passes.
    ///
    /// # Errors
    ///
    /// Returns [`AccessRefusal::Denied`] if the agent lacks the capability
    /// [`BuiltinTool::check_call`] names or does not take part in the
    /// context, [`AccessRefusal::Unsupported`] if this provider cannot run the
    /// tool whatever the agent holds, and [`AccessRefusal::Unreadable`] if the
    /// provider cannot read the context's role state.
    fn validate_builtin_access(
        &self,
        context_id: &str,
        tool: BuiltinTool,
    ) -> Result<(), AccessRefusal>;

    /// Sends `content` to `context_id` as the agent, through the same send
    /// path the SDK's context send takes: the context's actor checks the
    /// sender's `messages:write` capability, encrypts the message and
    /// publishes it.
    ///
    /// # Errors
    ///
    /// Returns a message when the provider cannot reach the context or the
    /// send path refuses or fails.
    fn send_message(&self, context_id: &str, content: &str) -> Result<(), String>;

    /// Invokes a tool and returns its output as a JSON value.
    ///
    /// The implementation is responsible for schema validation and execution.
    /// It makes every refusal that runs no outlet (an input the schema
    /// rejects, an unknown outlet, an exhausted rate limit) first, then calls
    /// [`Self::validate_capability`] with [`CapabilityCheck::Invoke`], and
    /// dispatches the outlet only when that check passes. The Invoke check
    /// records the agent token's nonce, so a refusal made after it would
    /// spend the token without running an outlet.
    ///
    /// # Errors
    ///
    /// Returns [`OutletInvokeError::Refused`] when the Invoke check refuses
    /// the run, and [`OutletInvokeError::Failed`] when the provider refuses
    /// the call before that check or the outlet fails.
    fn invoke_outlet(
        &self,
        context_id: &str,
        tool_name: &str,
        arguments: Value,
    ) -> Result<Value, OutletInvokeError>;

    /// Returns the current members of a context.
    ///
    /// # Errors
    ///
    /// Returns an error message when the provider cannot read the context's
    /// roster. A failed read must never be reported as an empty roster.
    fn context_members(&self, context_id: &str) -> Result<Vec<MemberInfo>, String>;

    /// Returns recent events for a context as a JSON value.
    ///
    /// # Errors
    ///
    /// Returns an error message when the provider cannot read the context's
    /// event log. A failed read must never be reported as an empty log.
    fn context_events(&self, context_id: &str) -> Result<Value, String>;
}

// ---------------------------------------------------------------------------
// McpServer
// ---------------------------------------------------------------------------

/// An MCP server that exposes SCP context tools to MCP-compatible models.
///
/// Wraps a [`ContextProvider`] and handles JSON-RPC 2.0 request routing,
/// capability filtering, tool invocation, resource listing, and MCP lifecycle.
pub struct McpServer<P: ContextProvider> {
    /// The context provider backing this server.
    provider: P,
    /// Whether the client has completed the MCP initialize handshake.
    initialized: bool,
    /// Client capabilities received during initialization.
    client_capabilities: Option<ClientCapabilities>,
    /// Active resource subscriptions (URIs).
    subscriptions: HashSet<String>,
    /// Contexts that a `tools/list`, `resources/list` or successful
    /// `resources/subscribe` response, or a pump evaluation, found served, and
    /// whose removal the client has not yet been told about.
    ///
    /// [`Self::notifications_for_event`] reads it when an event arrives for a
    /// context that `active_context_ids()` no longer returns. Every bridge
    /// provider answers from the actor's role state, and the actor applies a
    /// membership change or a close before it emits the event that announces
    /// it, so the live set alone cannot tell "the event
    /// that removed a context this client listed" from "an event for a
    /// context this client never saw". A `Mutex` because the pump holds
    /// `&self`.
    served_contexts: std::sync::Mutex<HashSet<ContextId>>,
    /// The [`ContextView`] of each served context as the client last saw
    /// it: `tools/list` writes the tools half, `resources/list` the readable
    /// half, and a pump evaluation both halves (see [`Self::record_view`]).
    /// A list response that omits a recorded context, and a broadcast lag,
    /// set both halves to `None` ([`ContextView::UNKNOWN`]); a view that
    /// cannot be read when it is first recorded starts from that record.
    ///
    /// [`Self::notifications_for_event`] sends the `tools/list_changed` +
    /// `resources/list_changed` pair and the `scp://{ctx}/tools` update only
    /// when the context's current view differs from this record, or, with no
    /// record, when the client listed or subscribes to `scp://{ctx}/tools`
    /// (see [`Self::refresh_view`]). Another
    /// member's join, departure or revocation leaves this agent's view
    /// unchanged, so a member denied `scp://{ctx}/members` does not learn
    /// from those notifications when the roster changes. A `Mutex` because the
    /// pump holds `&self`.
    client_views: std::sync::Mutex<HashMap<ContextId, ContextView>>,
    /// Whether this session's client has listed: `tools/list` or
    /// `resources/list` read the served set. A context with no recorded view
    /// then changed for the client (it joined the served set after the list,
    /// or its view could not be read), while a client that never listed holds
    /// no list any event could make stale. Atomic because the pump holds
    /// `&self`.
    client_listed: std::sync::atomic::AtomicBool,
    /// Whether a real runtime event source is wired to this server.
    ///
    /// Set only by `McpServer::wired_pair`, which is the *only* constructor
    /// that yields a [`ContextEventPump`] — so the flag cannot be
    /// true without the machinery that honours it existing, and cannot be
    /// false while that machinery exists. It decides every promise this server
    /// makes that only the pump can keep: `resources.subscribe`,
    /// `resources.listChanged` and `tools.listChanged` at `initialize`, and
    /// whether `resources/subscribe` is accepted.
    event_source_wired: bool,
    /// Notifications a `tools/call` produced that the transport has not yet
    /// sent. A transport drains them with [`Self::take_pending_notifications`]
    /// after each [`Self::handle_request`], under the same lock.
    pending_notifications: Vec<JsonRpcNotification>,
}

/// The receiving half of a wired [`ContextEvent`] source, produced together
/// with the server it feeds.
///
/// **Pairing holds by construction.** One crate-private constructor is the only
/// way to obtain a server that advertises `resources.subscribe: true`, and
/// it always hands back the pump alongside it — there is no setter that could
/// produce the flag without the pump, or the pump without the flag.
/// [`McpServer::with_optional_event_source`] folds the two into a single
/// [`McpServerForTransport`] value so a wired server and its pump are one thing,
/// consumed atomically by a transport ([`run_stdio`](crate::stdio::run_stdio) /
/// [`run_sse`](crate::sse::run_sse)): a wired server cannot be transported
/// without its pump, and there is no seam at which a caller could pair one
/// server's flag with another server's pump. Only
/// `McpServer::with_event_source` hands a caller a bare pump, and it compiles
/// only under `cfg(test)` or the `testing` feature, so no production caller can
/// drop a pump unspawned. The `#[must_use]` below warns only when a caller
/// discards the pump as a statement; binding it to a name such as `_pump` and
/// dropping it raises no warning.
#[must_use = "hand this to a transport (run_stdio / run_sse) — dropping it leaves \
              resources.subscribe advertised with nothing delivering notifications"]
pub struct ContextEventPump {
    rx: broadcast::Receiver<(String, ContextEvent)>,
}

impl ContextEventPump {
    /// Consumes the pump, yielding the underlying receiver for a transport's
    /// delivery loop.
    pub(crate) fn into_receiver(self) -> broadcast::Receiver<(String, ContextEvent)> {
        self.rx
    }
}

impl std::fmt::Debug for ContextEventPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContextEventPump")
    }
}

/// A fully-built [`McpServer`] bound for a transport, carrying its
/// [`ContextEventPump`] iff it advertises `resources.subscribe`.
///
/// This is the single value [`McpServer::with_optional_event_source`] returns
/// and the single value [`run_stdio`](crate::stdio::run_stdio) /
/// [`run_sse`](crate::sse::run_sse) consume. Folding "the server (with its
/// advertisement flag)" and "the pump that honours the advertisement" into one
/// enum makes the invariant **advertised ⟺ pump present** hold *by
/// construction*:
///
/// - `TransportBundle::Wired` holds a server whose `event_source_wired` flag
///   is `true` *and* the pump — produced together by one constructor.
/// - `TransportBundle::Unwired` holds a server whose flag is `false` and no
///   pump.
///
/// No transport or downstream (cross-crate) caller can separate a server's
/// `resources.subscribe` advertisement from its delivery pump: the advertisement
/// rides the server's `event_source_wired` *field* while the pump rides the
/// `TransportBundle` *variant*, and [`McpServer::with_optional_event_source`]
/// is the sole builder that ties the two together. The bundle is an opaque
/// struct whose one field is `pub(crate)`, so a caller outside `scp-mcp` can
/// neither assemble one by hand nor destructure one to take the wired server
/// out; `into_parts` is `pub(crate)` and the transports are its only
/// consumers. (A public enum with `#[non_exhaustive]` variants would not do:
/// another crate can still destructure such a variant with
/// `Wired { 0: server, .. }`.) Within `scp-mcp`, the field⟺variant
/// correspondence is established at that single construction site — not
/// enforced by the type system — and cross-checked by a `debug_assert!` in
/// `into_parts`. The transports perform no runtime pairing check: on
/// production paths the bundle is only ever built at the one site
/// ([`McpServer::with_optional_event_source`]) that keeps field and variant in
/// sync — the sole hand-constructions are `#[cfg(test)]`, which that
/// `debug_assert!` covers.
///
/// A caller in another crate cannot reach the field:
///
/// ```compile_fail,E0616
/// fn take_server<P: scp_mcp::server::ContextProvider>(
///     bundle: scp_mcp::server::McpServerForTransport<P>,
/// ) {
///     let _ = bundle.0;
/// }
/// ```
#[must_use = "hand this to a transport (run_stdio / run_sse) — dropping it leaves \
              a wired server's pump unspawned and resources.subscribe advertised \
              with nothing delivering notifications"]
pub struct McpServerForTransport<P: ContextProvider>(pub(crate) TransportBundle<P>);

/// The two shapes an [`McpServerForTransport`] can hold. Crate-private, so no
/// caller outside `scp-mcp` can build or take apart either shape.
pub(crate) enum TransportBundle<P: ContextProvider> {
    /// A server with no event source: advertises `resources.subscribe: false`
    /// and carries no pump.
    Unwired(McpServer<P>),
    /// A server wired to a live event source: advertises
    /// `resources.subscribe: true` and carries the pump that delivers its
    /// notifications.
    Wired(McpServer<P>, ContextEventPump),
}

impl<P: ContextProvider> McpServerForTransport<P> {
    /// Splits the bundle into the server and its optional pump for a transport's
    /// delivery loop. `Some` exactly when the server advertises subscriptions.
    ///
    /// Crate-internal: the transports are the only consumers, and keeping the
    /// single `match` here is what lets `run_stdio`/`run_sse` take the bundle as
    /// one atomic argument.
    pub(crate) fn into_parts(self) -> (McpServer<P>, Option<ContextEventPump>) {
        match self.0 {
            TransportBundle::Unwired(server) => {
                // Defense-in-depth: the field⟺variant correspondence is
                // established at the sole construction site
                // (`with_optional_event_source`), not by the type system. Trip an
                // internal mis-wrap in any debug/test build at zero release cost.
                debug_assert!(
                    !server.event_source_wired(),
                    "Unwired bundle must hold a server that does not advertise resources.subscribe"
                );
                (server, None)
            }
            TransportBundle::Wired(server, pump) => {
                debug_assert!(
                    server.event_source_wired(),
                    "Wired bundle must hold a server that advertises resources.subscribe"
                );
                (server, Some(pump))
            }
        }
    }
}

impl<P: ContextProvider> std::fmt::Debug for McpServerForTransport<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            TransportBundle::Unwired(_) => f.write_str("McpServerForTransport::Unwired"),
            TransportBundle::Wired(..) => f.write_str("McpServerForTransport::Wired"),
        }
    }
}

impl<P: ContextProvider> McpServer<P> {
    /// Creates an MCP server with **no** event source.
    ///
    /// Such a server advertises `resources.subscribe: false`,
    /// `resources.listChanged: false` and `tools.listChanged: false`, and
    /// rejects `resources/subscribe` with a typed error. There is no method
    /// that flips those flags afterwards — to serve subscriptions, construct
    /// with [`Self::with_optional_event_source`] instead.
    #[must_use]
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            initialized: false,
            client_capabilities: None,
            subscriptions: HashSet::new(),
            served_contexts: std::sync::Mutex::new(HashSet::new()),
            client_views: std::sync::Mutex::new(HashMap::new()),
            client_listed: std::sync::atomic::AtomicBool::new(false),
            // Fail closed: no event source, no promises that need one.
            event_source_wired: false,
            pending_notifications: Vec::new(),
        }
    }

    /// Creates an MCP server wired to a live [`ContextEvent`] source, together
    /// with the [`ContextEventPump`] a transport must drive.
    ///
    /// `rx` comes from
    /// [`Supervisor::subscribe_events`](scp_core::context::supervisor::Supervisor::subscribe_events).
    /// Because the flag and the pump are produced by this one call, the server
    /// is structurally unable to advertise a subscription it cannot deliver:
    /// there is no setter to desynchronize them.
    ///
    /// Prefer [`Self::with_optional_event_source`], which returns the
    /// transport-ready bundle. This lower-level constructor returns the server
    /// and its pump as two values that no transport accepts, so a caller holding
    /// the server could answer `resources/subscribe` through
    /// [`Self::handle_request`] with nothing delivering notifications. It is
    /// therefore public only under this crate's `testing` feature, which the
    /// bridges enable for their own unit tests and no shipped artifact
    /// resolves. Every other build does not compile it, and
    /// `wired_pair` is the crate-private constructor there.
    #[cfg(any(test, feature = "testing"))]
    pub fn with_event_source(
        provider: P,
        rx: broadcast::Receiver<(String, ContextEvent)>,
    ) -> (Self, ContextEventPump) {
        Self::wired_pair(provider, rx)
    }

    /// Builds the wired server and its pump. The one place the
    /// `event_source_wired` flag is set to `true`.
    fn wired_pair(
        provider: P,
        rx: broadcast::Receiver<(String, ContextEvent)>,
    ) -> (Self, ContextEventPump) {
        let server = Self {
            provider,
            initialized: false,
            client_capabilities: None,
            subscriptions: HashSet::new(),
            served_contexts: std::sync::Mutex::new(HashSet::new()),
            client_views: std::sync::Mutex::new(HashMap::new()),
            client_listed: std::sync::atomic::AtomicBool::new(false),
            event_source_wired: true,
            pending_notifications: Vec::new(),
        };
        (server, ContextEventPump { rx })
    }

    /// Creates an MCP server from an *optional* event source, returning the
    /// transport-ready [`McpServerForTransport`] bundle.
    ///
    /// Convenience for bridge code holding
    /// `Option<broadcast::Receiver<(String, ContextEvent)>>` from
    /// `Supervisor::subscribe_events()`: `Some` yields
    /// `TransportBundle::Wired` (server-with-flag-true paired with its pump);
    /// `None` routes to [`Self::new`] and yields `TransportBundle::Unwired`
    /// (server-with-flag-false, no pump). The advertised capability and the pump
    /// that honours it travel as one value, so a transport cannot receive one
    /// without the other.
    pub fn with_optional_event_source(
        provider: P,
        rx: Option<broadcast::Receiver<(String, ContextEvent)>>,
    ) -> McpServerForTransport<P> {
        match rx {
            Some(rx) => {
                let (server, pump) = Self::wired_pair(provider, rx);
                McpServerForTransport(TransportBundle::Wired(server, pump))
            }
            None => McpServerForTransport(TransportBundle::Unwired(Self::new(provider))),
        }
    }

    /// Returns whether a real runtime event source is wired to this server.
    ///
    /// This is the single bit behind `resources.subscribe`,
    /// `resources.listChanged` and `tools.listChanged`.
    #[must_use]
    pub const fn event_source_wired(&self) -> bool {
        self.event_source_wired
    }

    /// Returns a reference to the underlying context provider.
    #[must_use]
    pub const fn provider(&self) -> &P {
        &self.provider
    }

    /// Returns whether the MCP handshake has completed.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    // -----------------------------------------------------------------------
    // Top-level request dispatch
    // -----------------------------------------------------------------------

    /// Handles an incoming JSON-RPC request and returns a response.
    ///
    /// Routes to the appropriate handler based on the `method` field.
    /// Notifications (`initialized`) return `None` (no response expected).
    pub fn handle_request(&mut self, request: &JsonRpcRequest) -> Option<JsonRpcResponse> {
        // Pre-initialization guard: only `initialize` and `ping` are allowed
        // before the server has completed the initialization handshake.
        if !self.initialized
            && request.method.as_str() != protocol::METHOD_INITIALIZE
            && request.method.as_str() != protocol::METHOD_PING
        {
            return Some(JsonRpcResponse::error(
                request.id.clone(),
                JsonRpcError {
                    code: protocol::INVALID_REQUEST,
                    message: "server not initialized: send initialize first".to_owned(),
                    data: None,
                },
            ));
        }

        match request.method.as_str() {
            protocol::METHOD_INITIALIZE => Some(self.handle_initialize(request)),
            protocol::METHOD_INITIALIZED => {
                self.handle_initialized();
                None // Notification -- no response.
            }
            protocol::METHOD_PING => Some(self.handle_ping(request)),
            protocol::METHOD_TOOLS_LIST => Some(self.handle_tools_list(request)),
            protocol::METHOD_TOOLS_CALL => Some(self.handle_tools_call(request)),
            protocol::METHOD_RESOURCES_LIST => Some(self.handle_resources_list(request)),
            protocol::METHOD_RESOURCES_READ => Some(self.handle_resources_read(request)),
            protocol::METHOD_RESOURCES_SUBSCRIBE => Some(self.handle_resources_subscribe(request)),
            protocol::METHOD_RESOURCES_UNSUBSCRIBE => {
                Some(self.handle_resources_unsubscribe(request))
            }
            _ => Some(JsonRpcResponse::error(
                request.id.clone(),
                JsonRpcError {
                    code: protocol::METHOD_NOT_FOUND,
                    message: format!("unknown method: {}", request.method),
                    data: None,
                },
            )),
        }
    }

    // -----------------------------------------------------------------------
    // MCP lifecycle handlers
    // -----------------------------------------------------------------------

    /// Handles the `initialize` request.
    fn handle_initialize(&mut self, request: &JsonRpcRequest) -> JsonRpcResponse {
        let params: InitializeParams = match parse_params(request.params.as_ref()) {
            Ok(p) => p,
            Err(resp) => return with_id(resp, request.id.clone()),
        };

        self.client_capabilities = Some(params.capabilities);
        self.initialized = true;

        // Every advertised capability below is *derived* from
        // `event_source_wired`, never asserted. `notifications/tools/list_changed`
        // and `notifications/resources/list_changed` are advertised iff wired. The
        // pump (through `notifications_for_event` on a live event and through
        // `lagged_resync_notifications` after a broadcast lag) and the queue a
        // `tools/call` fills produce them, and both return nothing on an unwired
        // server, so without an event source they can never be sent, and
        // claiming otherwise is the same false guarantee `resources.subscribe:
        // true` used to make. A wired server sends them only for a change a
        // `ContextEvent` or a `tools/call` reveals; `METHOD_RESOURCES_LIST_CHANGED`
        // names the changes that send none.
        let wired = self.event_source_wired;
        let result = InitializeResult {
            protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            capabilities: ServerCapabilities {
                tools: Some(ToolServerCapability {
                    list_changed: wired,
                }),
                resources: Some(ResourceServerCapability {
                    subscribe: wired,
                    list_changed: wired,
                }),
            },
            server_info: ServerInfo {
                name: SERVER_NAME.to_owned(),
                version: Some(SERVER_VERSION.to_owned()),
            },
        };

        match serde_json::to_value(&result) {
            Ok(v) => JsonRpcResponse::success(request.id.clone(), v),
            Err(e) => internal_error(request.id.clone(), &e.to_string()),
        }
    }

    /// Handles the `notifications/initialized` notification.
    // Instance method signature kept for consistency with other handle_* methods
    // in the dispatch table; will use `self` for metrics/logging.
    #[allow(clippy::unused_self, clippy::missing_const_for_fn)]
    fn handle_initialized(&self) {
        // The client confirms it received the initialize response.
        // No action needed beyond what `handle_initialize` already did.
    }

    /// Handles the `ping` request.
    // Instance method signature kept for consistency with other handle_* methods
    // in the dispatch table; will use `self` for metrics/logging.
    #[allow(clippy::unused_self)]
    fn handle_ping(&self, request: &JsonRpcRequest) -> JsonRpcResponse {
        JsonRpcResponse::success(
            request.id.clone(),
            Value::Object(serde_json::Map::default()),
        )
    }

    // -----------------------------------------------------------------------
    // Tool listing
    // -----------------------------------------------------------------------

    /// Returns the capability-filtered tool definitions for one context.
    ///
    /// Single source for both `tools/list` and the `scp://{ctx}/tools`
    /// resource, so the resource can never surface a tool the agent is not
    /// permitted to see (which would make the resource a capability oracle
    /// over `tools/list`).
    ///
    /// # Errors
    ///
    /// Returns the provider's message when it cannot read the agent's role
    /// or the context's outlet registry, so neither caller reports a failed
    /// read as an agent without a role or a context with no outlets.
    fn visible_tools(&self, context_id: &str) -> Result<Vec<ToolDefinition>, String> {
        let agent_is_admin = self
            .provider
            .agent_role(context_id)?
            .as_deref()
            .is_some_and(|r| r == "admin");

        let mut tools: Vec<ToolDefinition> = Vec::new();

        // Built-in tools -- available to participants that hold the
        // capability `BuiltinTool::check_call` names.
        for builtin in BUILTIN_TOOLS {
            if self.builtin_granted(context_id, *builtin)? {
                tools.push(builtin.to_tool_definition(context_id));
            }
        }

        // Context-registered outlets -- filtered by capability. Names are
        // kind-projected per §8.5 (Query → `query.{id}`, Action → `call.{id}`)
        // so MCP-consuming models can distinguish them lexically.
        for outlet_info in self.provider.context_tools(context_id)? {
            // Skip admin-only outlets for non-admin agents.
            if outlet_info.admin_only && !agent_is_admin {
                continue;
            }

            // Validate capability against the outlet_id (SCP-internal name).
            // The kind prefix is an MCP-facing display concern, not part of
            // the authorization check.
            if self.capability_granted(context_id, &outlet_info.name)? {
                let mcp_name = format_mcp_tool_name(outlet_info.kind, &outlet_info.name);
                tools.push(context_tool_definition(
                    context_id,
                    &mcp_name,
                    outlet_info.description.as_deref(),
                    outlet_info.input_schema.clone(),
                ));
            }
        }

        Ok(tools)
    }

    /// Whether the provider grants `tool_name` in `context_id`.
    ///
    /// # Errors
    ///
    /// Returns the provider's message when it cannot read the state that
    /// decides the grant, so a list built from the answer never omits a tool
    /// because of a failed read.
    fn capability_granted(&self, context_id: &str, tool_name: &str) -> Result<bool, String> {
        match self
            .provider
            .validate_capability(context_id, tool_name, CapabilityCheck::Probe)
        {
            Ok(()) => Ok(true),
            Err(AccessRefusal::Denied(_) | AccessRefusal::Unsupported(_)) => Ok(false),
            Err(AccessRefusal::Unreadable(msg)) => Err(msg),
        }
    }

    /// Whether the agent may use `builtin` in `context_id`.
    ///
    /// `read_messages` is never granted, because no provider can read a
    /// context's message history: see [`Self::run_builtin`].
    ///
    /// # Errors
    ///
    /// Returns the provider's message when it cannot read the state that
    /// decides the grant.
    fn builtin_granted(&self, context_id: &str, builtin: BuiltinTool) -> Result<bool, String> {
        if builtin_unavailable(builtin).is_some() {
            return Ok(false);
        }
        match self.provider.validate_builtin_access(context_id, builtin) {
            Ok(()) => Ok(true),
            Err(AccessRefusal::Denied(_) | AccessRefusal::Unsupported(_)) => Ok(false),
            Err(AccessRefusal::Unreadable(msg)) => Err(msg),
        }
    }

    /// Handles `tools/list` -- returns all tools the agent can access across
    /// all active contexts, filtered by capability.
    fn handle_tools_list(&self, request: &JsonRpcRequest) -> JsonRpcResponse {
        let (served, listed_before) = match self.record_served_contexts() {
            Ok(recorded) => recorded,
            Err(msg) => return internal_error(request.id.clone(), &msg),
        };
        let mut tools: Vec<ToolDefinition> = Vec::new();
        let mut listed: Vec<(&ContextId, Value)> = Vec::new();
        for context_id in &served {
            match self.visible_tools(context_id) {
                Ok(visible) => {
                    if let Ok(value) = serde_json::to_value(&visible) {
                        listed.push((context_id, value));
                    }
                    tools.extend(visible);
                }
                Err(msg) => return internal_error(request.id.clone(), &msg),
            }
        }
        // Record the tools half of each context's view only, because this
        // response carries no resource list.
        for (context_id, value) in listed {
            self.record_view(&served, context_id, listed_before, |view| {
                view.tools = Some(value);
            });
        }

        let result = ToolsListResult {
            tools,
            next_cursor: None,
        };

        match serde_json::to_value(&result) {
            Ok(v) => JsonRpcResponse::success(request.id.clone(), v),
            Err(e) => internal_error(request.id.clone(), &e.to_string()),
        }
    }

    // -----------------------------------------------------------------------
    // Tool invocation
    // -----------------------------------------------------------------------

    /// Handles `tools/call` -- parses context namespace, validates membership
    /// and capability, validates input against schema, invokes the tool,
    /// validates output, and attaches provenance.
    // Five sequential validation phases (namespace parse, membership, UCAN,
    // input schema, output schema) plus invocation and provenance attachment
    // form a linear pipeline that reads worse when split across functions.
    #[allow(clippy::too_many_lines)]
    fn handle_tools_call(&mut self, request: &JsonRpcRequest) -> JsonRpcResponse {
        let params: ToolsCallParams = match parse_params(request.params.as_ref()) {
            Ok(p) => p,
            Err(resp) => return with_id(resp, request.id.clone()),
        };

        // Parse namespace: context_id/tool_name.
        let (context_id, mcp_tool_name) = match parse_namespaced_tool(&params.name) {
            Ok(parsed) => parsed,
            Err(e) => {
                return JsonRpcResponse::error(
                    request.id.clone(),
                    JsonRpcError {
                        code: protocol::INVALID_PARAMS,
                        message: e.to_string(),
                        data: None,
                    },
                );
            }
        };

        // Kind-prefix stripping per §8.5: MCP tool.name may carry a
        // `query.` / `call.` prefix projected from the outlet kind. The
        // authorization layer works with the SCP outlet_id, so strip the
        // prefix before validation and invocation. An unrecognized prefix
        // falls back to using the full name as the outlet_id with kind =
        // Action (fail-safe default per AC14).
        // The recovered kind is intentionally unused here: this MCP handler is
        // kind-agnostic and defers the Query/Action enforcement difference to
        // the runtime authorization gate — the ReadOnlyInvocation guard
        // (SCP-OUT-013) plus the split UCAN stems (SCP-OUT-014), which resolve
        // kind from the registry. It is NOT recorded in provenance. Note an
        // inbound (caller-derived) kind is advisory only; the authoritative kind
        // is the registry's — see the SECURITY note in translator.rs.
        //
        // A built-in tool is selected by an exact match on the raw name,
        // decided here, before the prefix is stripped: `call.send_message`
        // and `query.send_message` always name an outlet, never a built-in,
        // and no outlet id may equal a built-in name (§5.4.1, reserved outlet
        // ids), so a listed outlet's call can never reach a built-in.
        let builtin = BuiltinTool::from_tool_name(mcp_tool_name);
        let (_outlet_kind, owned_outlet_id) = parse_mcp_tool_name(mcp_tool_name);
        let tool_name: &str = owned_outlet_id.as_str();

        // Verify caller is a member of the target context.
        let served = match self.provider.active_context_ids() {
            Ok(served) => served,
            Err(msg) => return internal_error(request.id.clone(), &msg),
        };
        if !served.iter().any(|id| id == &context_id) {
            return JsonRpcResponse::error(
                request.id.clone(),
                JsonRpcError {
                    code: protocol::INTERNAL_ERROR,
                    message: format!(
                        "membership check failed: caller is not a member of context {context_id}"
                    ),
                    data: None,
                },
            );
        }

        // A built-in tool is a context operation: it runs through its own
        // check and its own provider call, never through an outlet.
        if let Some(builtin) = builtin {
            return self.handle_builtin_call(request, context_id, builtin, &params.arguments);
        }

        // Validate UCAN capability. A probe refuses an agent that may not call
        // the tool before its input is examined; it records no nonce, so a
        // call refused below leaves the agent token unspent. The recording
        // Invoke check runs inside `invoke_outlet`, after the provider's own
        // refusals and just before the outlet it authorizes.
        if let Some(refused) =
            self.capability_refusal(request, &context_id, tool_name, CapabilityCheck::Probe)
        {
            return refused;
        }

        // Validate input against schema. A registry the provider cannot read
        // refuses the call: skipping validation would run the outlet on
        // arguments nothing checked.
        let input_schema = match self.find_input_schema(&context_id, tool_name) {
            Ok(schema) => schema,
            Err(msg) => return internal_error(request.id.clone(), &msg),
        };
        if let Some(schema) = input_schema
            && let Err(msg) = validate_value_against_schema(&params.arguments, &schema)
        {
            return JsonRpcResponse::error(
                request.id.clone(),
                JsonRpcError {
                    code: protocol::INVALID_PARAMS,
                    message: format!("schema validation failed: {msg}"),
                    data: None,
                },
            );
        }

        // Invoke the tool.
        let invoked = self
            .provider
            .invoke_outlet(&context_id, tool_name, params.arguments);
        // An outlet run appends to the log behind `scp://{ctx}/events`, and
        // the Invoke check spent the agent token, which empties the tool view.
        // A refused Invoke check may have spent it too: a UCAN validator
        // records the nonce at ADR-016 Step 9 and can refuse at a later step.
        // No `ContextEvent` reports either change, so this queues what the
        // pump would send for one, whatever the call returned. A call that ran
        // no outlet and spent nothing costs the client one spurious read.
        let notifications = self.notifications_for(&context_id, OUTLET_RUN_AFFECTS);
        self.pending_notifications.extend(notifications);
        match invoked {
            Ok(output) => {
                // Validate output against schema if available. A registry the
                // provider cannot read withholds the output: returning it
                // would skip the output check.
                let output_schema = match self.find_output_schema(&context_id, tool_name) {
                    Ok(schema) => schema,
                    Err(msg) => return internal_error(request.id.clone(), &msg),
                };
                if let Some(out_schema) = output_schema
                    && let Err(msg) = validate_value_against_schema(&output, &out_schema)
                {
                    return JsonRpcResponse::error(
                        request.id.clone(),
                        JsonRpcError {
                            code: protocol::TOOL_EXECUTION_ERROR,
                            message: format!("output schema validation failed: {msg}"),
                            data: None,
                        },
                    );
                }

                // Attach provenance.
                let provenance = ToolProvenance {
                    invoked_by: self.provider.agent_did().to_owned(),
                    context_id,
                    tool_name: tool_name.to_owned(),
                };
                tool_result_response(request, &output, &provenance)
            }
            Err(OutletInvokeError::Refused(refusal)) => refusal_response(request, refusal),
            Err(OutletInvokeError::Failed(msg)) => JsonRpcResponse::error(
                request.id.clone(),
                JsonRpcError {
                    code: protocol::TOOL_EXECUTION_ERROR,
                    message: msg,
                    data: None,
                },
            ),
        }
    }

    /// Handles a `tools/call` for a built-in tool: checks the agent's grant
    /// with [`ContextProvider::validate_builtin_access`], validates the
    /// arguments against the tool's input schema, runs the tool, and returns
    /// its output with provenance, as an outlet call does.
    fn handle_builtin_call(
        &mut self,
        request: &JsonRpcRequest,
        context_id: ContextId,
        builtin: BuiltinTool,
        arguments: &Value,
    ) -> JsonRpcResponse {
        if let Some(reason) = builtin_unavailable(builtin) {
            return refusal_response(request, AccessRefusal::Unsupported(reason));
        }
        if let Err(refusal) = self.provider.validate_builtin_access(&context_id, builtin) {
            return refusal_response(request, refusal);
        }
        if let Err(msg) = validate_value_against_schema(arguments, &builtin.input_schema()) {
            return JsonRpcResponse::error(
                request.id.clone(),
                JsonRpcError {
                    code: protocol::INVALID_PARAMS,
                    message: format!("schema validation failed: {msg}"),
                    data: None,
                },
            );
        }
        let output = match self.run_builtin(&context_id, builtin, arguments) {
            Ok(output) => output,
            Err(msg) => {
                return JsonRpcResponse::error(
                    request.id.clone(),
                    JsonRpcError {
                        code: protocol::TOOL_EXECUTION_ERROR,
                        message: msg,
                        data: None,
                    },
                );
            }
        };
        if builtin == BuiltinTool::SendMessage {
            // A sent message appends to the log behind `scp://{ctx}/events`.
            let notifications = self.notifications_for(&context_id, MESSAGE_SEND_AFFECTS);
            self.pending_notifications.extend(notifications);
        }
        let provenance = ToolProvenance {
            invoked_by: self.provider.agent_did().to_owned(),
            context_id,
            tool_name: builtin.tool_name().to_owned(),
        };
        tool_result_response(request, &output, &provenance)
    }

    /// Runs a built-in tool whose grant and input already passed.
    ///
    /// # Errors
    ///
    /// Returns the provider's message when the operation fails.
    fn run_builtin(
        &self,
        context_id: &str,
        builtin: BuiltinTool,
        arguments: &Value,
    ) -> Result<Value, String> {
        match builtin {
            BuiltinTool::SendMessage => {
                let content = arguments
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "send_message requires a string `content`".to_owned())?;
                self.provider.send_message(context_id, content)?;
                Ok(serde_json::json!({"sent": true}))
            }
            BuiltinTool::ListMembers => {
                let members = self.provider.context_members(context_id)?;
                serde_json::to_value(&members).map_err(|e| e.to_string())
            }
            BuiltinTool::ReadMessages => Err(builtin_unavailable(builtin).unwrap_or_default()),
        }
    }

    // -----------------------------------------------------------------------
    // Resource handlers
    // -----------------------------------------------------------------------

    /// Handles `resources/list` -- returns SCP context resources (events,
    /// members, tools) for all active contexts.
    ///
    /// Only resources the agent is actually authorized to read are listed.
    /// Listing a URI that `resources/read` then denies would advertise a
    /// resource the server cannot serve — the same class of false guarantee as
    /// advertising an undeliverable subscription — and would leak the
    /// existence of denied state.
    fn handle_resources_list(&self, request: &JsonRpcRequest) -> JsonRpcResponse {
        let mut resources: Vec<ResourceDefinition> = Vec::new();

        let (served, listed_before) = match self.record_served_contexts() {
            Ok(recorded) => recorded,
            Err(msg) => return internal_error(request.id.clone(), &msg),
        };
        let mut listed: Vec<(&ContextId, Vec<ResourceKind>)> = Vec::new();
        for context_id in &served {
            let mut readable = Vec::new();
            for kind in RESOURCE_KINDS {
                match self.resource_access(&served, context_id, kind) {
                    Ok(()) => {}
                    Err(ResourceDenial::Unreadable(msg)) => {
                        return internal_error(request.id.clone(), &msg);
                    }
                    Err(
                        ResourceDenial::NotParticipant
                        | ResourceDenial::Denied(_)
                        | ResourceDenial::Unsupported(_),
                    ) => continue,
                }
                readable.push(kind);
                resources.push(ResourceDefinition {
                    uri: kind.uri(context_id),
                    name: format!("{context_id} {}", kind.display_name()),
                    description: Some(format!("{} {context_id}", kind.description())),
                    mime_type: Some("application/json".to_owned()),
                });
            }
            listed.push((context_id, readable));
        }
        // Record the readable half of each context's view only, because this
        // response carries no tool list.
        for (context_id, readable) in listed {
            self.record_view(&served, context_id, listed_before, |view| {
                view.readable = Some(readable);
            });
        }

        let result = ResourcesListResult {
            resources,
            next_cursor: None,
        };

        match serde_json::to_value(&result) {
            Ok(v) => JsonRpcResponse::success(request.id.clone(), v),
            Err(e) => internal_error(request.id.clone(), &e.to_string()),
        }
    }

    /// The single authorization predicate for every resource operation.
    ///
    /// `resources/list` ([`Self::handle_resources_list`]), `resources/read`
    /// and `resources/subscribe` (both through [`Self::authorize_resource`]),
    /// and notification delivery ([`Self::notifications_for_event`] and
    /// [`Self::lagged_resync_notifications`]) all call this function, so the
    /// set of resources a client can subscribe to is exactly the set it can
    /// read. Any looser subscribe gate would hand the client an
    /// activity/timing oracle over state it is denied.
    ///
    /// `served` is the caller's `active_context_ids()` answer. The function
    /// checks participation first, so a non-participant learns only "not
    /// found", never whether a capability would have been granted.
    fn resource_access(
        &self,
        served: &[ContextId],
        context_id: &str,
        kind: ResourceKind,
    ) -> Result<(), ResourceDenial> {
        if !served.iter().any(|c| c == context_id) {
            return Err(ResourceDenial::NotParticipant);
        }
        self.provider
            .validate_resource_access(context_id, kind)
            .map_err(|refusal| match refusal {
                AccessRefusal::Denied(msg) => ResourceDenial::Denied(msg),
                AccessRefusal::Unsupported(msg) => ResourceDenial::Unsupported(msg),
                AccessRefusal::Unreadable(msg) => ResourceDenial::Unreadable(msg),
            })
    }

    /// Applies [`Self::resource_access`] to a `resources/read` or
    /// `resources/subscribe` request and turns a denial into its JSON-RPC
    /// error response. On success, returns the served contexts the check
    /// read, so a caller needs no second, separately failing read.
    fn authorize_resource(
        &self,
        uri: &str,
        context_id: &str,
        kind: ResourceKind,
        request_id: &RequestId,
    ) -> Result<Vec<ContextId>, Box<JsonRpcResponse>> {
        let served = self
            .provider
            .active_context_ids()
            .map_err(|msg| Box::new(internal_error(request_id.clone(), &msg)))?;
        self.resource_access(&served, context_id, kind)
            .map_err(|denial| match denial {
                ResourceDenial::NotParticipant => Box::new(resource_not_found(
                    request_id.clone(),
                    uri,
                    format!("not a participant in context: {context_id}"),
                )),
                ResourceDenial::Denied(msg) => Box::new(JsonRpcResponse::error(
                    request_id.clone(),
                    JsonRpcError {
                        code: protocol::CAPABILITY_DENIED,
                        message: msg,
                        data: Some(serde_json::json!({ "uri": uri })),
                    },
                )),
                ResourceDenial::Unsupported(msg) => Box::new(JsonRpcResponse::error(
                    request_id.clone(),
                    JsonRpcError {
                        code: protocol::CAPABILITY_UNSUPPORTED,
                        message: msg,
                        data: Some(serde_json::json!({ "uri": uri })),
                    },
                )),
                ResourceDenial::Unreadable(msg) => {
                    Box::new(internal_error(request_id.clone(), &msg))
                }
            })?;
        Ok(served)
    }

    /// Handles `resources/read` -- returns the current state of a resource.
    fn handle_resources_read(&self, request: &JsonRpcRequest) -> JsonRpcResponse {
        let params: protocol::ResourcesReadParams = match parse_params(request.params.as_ref()) {
            Ok(p) => p,
            Err(resp) => return with_id(resp, request.id.clone()),
        };

        let (context_id, kind) = match parse_resource_uri(&params.uri) {
            Ok(parsed) => parsed,
            Err(msg) => return resource_not_found(request.id.clone(), &params.uri, msg),
        };

        if let Err(resp) = self.authorize_resource(&params.uri, &context_id, kind, &request.id) {
            return *resp;
        }

        let content_text = match kind {
            ResourceKind::Events => match self.provider.context_events(&context_id) {
                Ok(events) => serde_json::to_string(&events),
                Err(msg) => return internal_error(request.id.clone(), &msg),
            },
            ResourceKind::Members => match self.provider.context_members(&context_id) {
                Ok(members) => serde_json::to_string(&members),
                Err(msg) => return internal_error(request.id.clone(), &msg),
            },
            // Capability-filtered, exactly as `tools/list` is — this resource
            // must not become a side channel that names tools the agent may
            // not invoke.
            ResourceKind::Tools => match self.visible_tools(&context_id) {
                Ok(visible) => {
                    let names: Vec<String> = visible.into_iter().map(|t| t.name).collect();
                    serde_json::to_string(&names)
                }
                Err(msg) => return internal_error(request.id.clone(), &msg),
            },
        };

        match content_text {
            Ok(text) => {
                let result = ResourcesReadResult {
                    contents: vec![ResourceContent {
                        uri: params.uri,
                        mime_type: Some("application/json".to_owned()),
                        text: Some(text),
                        blob: None,
                    }],
                };
                match serde_json::to_value(&result) {
                    Ok(v) => JsonRpcResponse::success(request.id.clone(), v),
                    Err(e) => internal_error(request.id.clone(), &e.to_string()),
                }
            }
            Err(e) => internal_error(request.id.clone(), &e.to_string()),
        }
    }

    /// Handles `resources/subscribe` -- registers a subscription for resource
    /// updates.
    ///
    /// Authorization is **identical** to `resources/read`
    /// ([`Self::authorize_resource`]): participation in the named context plus
    /// the provider's resource grant. A looser subscribe gate would let a
    /// client hold a live subscription to a resource it cannot read and learn,
    /// from notification timing alone, that denied state is changing.
    fn handle_resources_subscribe(&mut self, request: &JsonRpcRequest) -> JsonRpcResponse {
        if let Some(resp) = self.reject_if_subscriptions_unwired(request) {
            return resp;
        }

        let params: ResourcesSubscribeParams = match parse_params(request.params.as_ref()) {
            Ok(p) => p,
            Err(resp) => return with_id(resp, request.id.clone()),
        };

        let (context_id, kind) = match parse_resource_uri(&params.uri) {
            Ok(parsed) => parsed,
            Err(msg) => return resource_not_found(request.id.clone(), &params.uri, msg),
        };

        let served = match self.authorize_resource(&params.uri, &context_id, kind, &request.id) {
            Ok(served) => served,
            Err(resp) => return *resp,
        };

        self.subscriptions.insert(params.uri);
        // A successful subscribe tells the client the context is served, as a
        // list response does, so the event that later removes the context
        // must announce the removal. Without this entry, a client that
        // subscribed without listing would keep a filtered subscription and
        // never learn that it stopped delivering.
        self.served_contexts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(context_id.clone());
        // The subscribe response carries neither list, so it overwrites no
        // recorded half, and it records a view only in a session that has not
        // listed. There the client holds no cached list that can go stale, and
        // the recorded view lets the next event announce a change. A session
        // that listed and has no view recorded for this context listed before
        // the context joined the served set, or could not read its view then,
        // so its cached lists lack or misstate the context; recording the
        // current view would make the pump's next event for the context
        // silent. A view that cannot be read is recorded as
        // `ContextView::UNKNOWN`, which makes the next event notify.
        if !self.client_listed.load(std::sync::atomic::Ordering::SeqCst) {
            self.record_view(&served, &context_id, false, |_| {});
        }

        JsonRpcResponse::success(
            request.id.clone(),
            Value::Object(serde_json::Map::default()),
        )
    }

    /// Handles `resources/unsubscribe` -- cancels a resource subscription.
    ///
    /// Idempotent on a server with an event source: unsubscribing from a
    /// well-formed `scp://` resource URI that is not currently subscribed
    /// succeeds. A URI that `parse_resource_uri` rejects gets
    /// `RESOURCE_NOT_FOUND`, and a server with no event source answers every
    /// unsubscribe with `METHOD_NOT_FOUND`. The MCP spec defines no distinct
    /// "not subscribed" error, and a client retrying an unsubscribe after a
    /// dropped response must not see a spurious failure.
    fn handle_resources_unsubscribe(&mut self, request: &JsonRpcRequest) -> JsonRpcResponse {
        if let Some(resp) = self.reject_if_subscriptions_unwired(request) {
            return resp;
        }

        let params: protocol::ResourcesUnsubscribeParams =
            match parse_params(request.params.as_ref()) {
                Ok(p) => p,
                Err(resp) => return with_id(resp, request.id.clone()),
            };

        // Validate the URI format so a malformed URI is reported rather than
        // silently treated as "nothing to remove".
        if let Err(msg) = parse_resource_uri(&params.uri) {
            return resource_not_found(request.id.clone(), &params.uri, msg);
        }

        self.subscriptions.remove(&params.uri);

        JsonRpcResponse::success(
            request.id.clone(),
            Value::Object(serde_json::Map::default()),
        )
    }

    /// Rejects a subscription request when no event source is wired.
    ///
    /// Returns `METHOD_NOT_FOUND`, matching the `resources.subscribe: false`
    /// this server advertised at `initialize`: the capability is honestly
    /// absent, and a client that ignores the advertisement gets a typed error
    /// rather than a success that never produces a notification.
    fn reject_if_subscriptions_unwired(&self, request: &JsonRpcRequest) -> Option<JsonRpcResponse> {
        if self.event_source_wired {
            return None;
        }
        Some(JsonRpcResponse::error(
            request.id.clone(),
            JsonRpcError {
                code: protocol::METHOD_NOT_FOUND,
                message: format!(
                    "{} is not supported: this server advertises \
                     resources.subscribe=false because no context event source is wired",
                    request.method
                ),
                data: None,
            },
        ))
    }

    // -----------------------------------------------------------------------
    // Dynamic context update notifications
    // -----------------------------------------------------------------------

    /// Returns whether the given resource URI currently has an active
    /// subscription.
    #[must_use]
    pub fn is_subscribed(&self, uri: &str) -> bool {
        self.subscriptions.contains(uri)
    }

    /// Returns the number of active resource subscriptions.
    #[must_use]
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    /// Resets every piece of per-session state.
    ///
    /// Called when a transport session ends. The next client must complete its
    /// own `initialize` handshake and re-register its subscriptions rather than
    /// inheriting the previous session's — a client that skipped the handshake
    /// would never learn which capabilities this server advertises, and one
    /// that inherited a subscription registry would receive updates it never
    /// asked for.
    ///
    /// `served_contexts` and `client_views` are cleared too: they record which
    /// contexts *this* client was told about, so a context the previous
    /// client listed must not produce a removal notice for a client that never
    /// listed it.
    ///
    /// `event_source_wired` is deliberately *not* reset: it describes the
    /// server's wiring, not the session.
    pub fn reset_session(&mut self) {
        self.subscriptions.clear();
        self.pending_notifications.clear();
        self.initialized = false;
        self.client_capabilities = None;
        self.served_contexts
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.client_views
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        *self.client_listed.get_mut() = false;
    }

    /// Removes and returns the notifications that `tools/call` requests
    /// queued. A transport sends them after the response of the request that
    /// queued them, under the lock it holds for [`Self::handle_request`].
    pub fn take_pending_notifications(&mut self) -> Vec<JsonRpcNotification> {
        std::mem::take(&mut self.pending_notifications)
    }

    /// Creates a `notifications/tools/list_changed` notification.
    #[must_use]
    pub fn tools_list_changed_notification() -> JsonRpcNotification {
        JsonRpcNotification::new(protocol::METHOD_TOOLS_LIST_CHANGED, None)
    }

    /// Creates a `notifications/resources/list_changed` notification.
    #[must_use]
    pub fn resources_list_changed_notification() -> JsonRpcNotification {
        JsonRpcNotification::new(protocol::METHOD_RESOURCES_LIST_CHANGED, None)
    }

    /// Creates a `notifications/resources/updated` notification for `uri`.
    #[must_use]
    pub fn resource_updated_notification(uri: &str) -> JsonRpcNotification {
        JsonRpcNotification::new(
            protocol::METHOD_RESOURCES_UPDATED,
            Some(serde_json::json!({ "uri": uri })),
        )
    }

    /// Maps a runtime [`ContextEvent`] to the MCP notifications that must be
    /// pushed to the connected client.
    ///
    /// Returns one `notifications/resources/updated` per *subscribed* resource
    /// URI that the event invalidates, plus `notifications/tools/list_changed`
    /// and `notifications/resources/list_changed` when the event changes the
    /// visible tool set / the served resource set.
    ///
    /// # Only this agent's own view
    ///
    /// For a membership or lifecycle event, the server compares the context's
    /// current view (the capability-filtered tools and the readable
    /// resource kinds) with the view it recorded when it last told the client
    /// about the context. It sends the list-changed pair and the
    /// `scp://{ctx}/tools` update only when the two differ, or when the event
    /// removed the context. Another member's join, departure or revocation
    /// leaves the view unchanged and sends none of them, so a member denied
    /// `scp://{ctx}/members` cannot time roster changes through the tools
    /// resource, whose only requirement is membership. With no view recorded,
    /// a session whose client has not listed records the current view and
    /// sends nothing, because it holds no list to re-read (see
    /// [`Self::refresh_view`]). A subscribe in such a session records the
    /// view, or [`ContextView::UNKNOWN`] when the view cannot be read, so an
    /// event after it compares against that record.
    ///
    /// # Re-authorization on every emission
    ///
    /// Each candidate URI is re-checked through the same
    /// `resource_access` predicate that admitted the subscription.
    /// Capabilities are revocable mid-session — `CapabilitiesSuspended`,
    /// `ReadAccessRevoked` and `MemberLeft` are all in the classifier below —
    /// so a subscription registered while authorized must stop delivering the
    /// moment it is not. Without this the subscription would outlive the grant
    /// and become exactly the activity oracle the subscribe gate prevents.
    ///
    /// The subscription is *filtered*, not dropped: suspension is reversible
    /// (a governance `RestoreAccess`, which the pump sees as
    /// `GovernanceActionExecuted` and, for the read capability,
    /// `ReadAccessRestored`) and MCP has no
    /// server-initiated unsubscribe notification, so silently forgetting the
    /// registration would leave a client permanently stale after restoration
    /// with no way to learn it must re-subscribe.
    ///
    /// Events for contexts this server does not serve produce no notifications,
    /// with one exception. When a membership or lifecycle event arrives for a
    /// context that a list or subscribe response or an earlier event found
    /// served and `active_context_ids()` no longer returns, that event is the
    /// one that removed the context. The server then sends the
    /// `tools/list_changed` + `resources/list_changed` pair once, so the
    /// client drops the context from its cached lists and learns that a
    /// subscription on it has stopped delivering.
    ///
    /// When `active_context_ids()` fails, the server forgets no context and
    /// sends only that pair, and only for a context a list or subscribe
    /// response or an earlier event found served, so the client's re-list
    /// surfaces the failure.
    #[must_use]
    pub fn notifications_for_event(
        &self,
        context_id: &str,
        event: &ContextEvent,
    ) -> Vec<JsonRpcNotification> {
        self.notifications_for(context_id, affected_resources(event))
    }

    /// The notifications for a change to `context_id` that invalidates the
    /// `affected` resources. [`Self::notifications_for_event`] describes the
    /// rules.
    fn notifications_for(
        &self,
        context_id: &str,
        affected: AffectedResources,
    ) -> Vec<JsonRpcNotification> {
        // A server that advertised none of the pump-backed capabilities must
        // produce none of their notifications, even if some caller hands it an
        // event anyway. This makes "advertised ⟺ emittable" total rather than
        // relying on the pump being the only caller.
        if !self.event_source_wired {
            return Vec::new();
        }

        // When the provider cannot read whether the agent still takes part,
        // the event is neither a change to a served context nor the one that
        // removed it. `served_contexts` stays as it is. A client that was told
        // about this context receives the list-changed pair, and its re-list
        // reports the read failure instead of a stale list. No
        // `resources/updated` goes out, because a subscription cannot be
        // re-authorized without the served set.
        let Ok(served) = self.provider.active_context_ids() else {
            let listed = self
                .served_contexts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(context_id);
            return if listed {
                vec![
                    Self::tools_list_changed_notification(),
                    Self::resources_list_changed_notification(),
                ]
            } else {
                Vec::new()
            };
        };
        let serves_context = served.iter().any(|c| c == context_id);
        let was_served = {
            let mut served = self
                .served_contexts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if serves_context {
                !served.insert(context_id.to_owned())
            } else if affected.tools {
                // This event is the membership or lifecycle transition that
                // removed the context: announce it once below, then forget
                // the context so later events on it stay silent.
                served.remove(context_id)
            } else {
                false
            }
        };
        if !serves_context && !was_served {
            return Vec::new();
        }

        // A membership or lifecycle event changes this client's lists only
        // when it changes this agent's view of the context, or removes the
        // context. The events in the `tools` class include other members'
        // joins, departures and revocations, which leave the view unchanged.
        let view_changed = affected.tools
            && if serves_context {
                self.refresh_view(&served, context_id)
            } else {
                self.client_views
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(context_id);
                true
            };

        let mut out = Vec::new();

        for (changed, kind) in [
            (affected.events, ResourceKind::Events),
            (affected.members, ResourceKind::Members),
            (view_changed, ResourceKind::Tools),
        ] {
            // A context that is no longer served has no readable resources,
            // so only the list-changed pair below goes out for it.
            if !changed || !serves_context {
                continue;
            }
            let uri = kind.uri(context_id);
            if !self.subscriptions.contains(&uri) {
                continue;
            }
            if self.resource_access(&served, context_id, kind).is_err() {
                continue;
            }
            out.push(Self::resource_updated_notification(&uri));
        }

        if view_changed {
            // The pair goes out only when this agent's own tool list, its
            // readable resource kinds, or its served set changed, so it
            // reveals only a change the client can read by re-listing.
            out.push(Self::tools_list_changed_notification());
            out.push(Self::resources_list_changed_notification());
        }

        out
    }

    /// Returns `active_context_ids()` and records each returned context in
    /// `served_contexts`, because the response built from it puts that
    /// context in the client's cached `tools/list` or `resources/list`.
    /// Also returns whether the client had listed in this session before this
    /// call, which [`Self::record_view`] needs.
    ///
    /// # Errors
    ///
    /// Returns the provider's message when it cannot read participation; no
    /// context is recorded then.
    ///
    /// A context recorded as served that `active` omits left the served set
    /// without the pump evaluating its removal event (a broadcast lag dropped
    /// it, or `active_context_ids()` failed when it arrived). This response
    /// omits it, so the view recorded for it no longer describes the client's
    /// cache, and both halves are set to `None`: on the agent's return, no
    /// current view equals that record, so the list-changed pair goes out. The
    /// context stays in `served_contexts`, because a list of the other kind
    /// cached earlier may still carry it, and a removal event that arrives
    /// after this response must still announce it.
    fn record_served_contexts(&self) -> Result<(Vec<ContextId>, bool), String> {
        let active = self.provider.active_context_ids()?;
        let listed_before = self
            .client_listed
            .swap(true, std::sync::atomic::Ordering::SeqCst);
        for (context_id, view) in self
            .client_views
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter_mut()
        {
            if !active.contains(context_id) {
                *view = ContextView::UNKNOWN;
            }
        }
        self.served_contexts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(active.iter().cloned());
        Ok((active, listed_before))
    }

    /// Applies `listed` to the [`ContextView`] recorded for `context_id`.
    /// `listed` writes the half of the view that a response just gave the
    /// client, and nothing else.
    ///
    /// When no view is recorded and the client had not listed in this
    /// session before (`listed_before` is false), the client holds no list of
    /// this context, so this first records the provider's current view and
    /// then applies `listed`. A half recorded that way cannot hide a change
    /// from the client, because the client has no cached list of that half.
    /// When the current view cannot be read, [`ContextView::UNKNOWN`] is
    /// recorded before `listed` applies, so the half this response did not
    /// carry stays `None`, no current view equals the record, and the next
    /// event notifies.
    ///
    /// When no view is recorded and the client had listed before, every list
    /// it cached before this response predates the context's entry into the
    /// served set, or could not read the context's view, so a cached list of
    /// the other kind lacks or misstates the context. The half this response
    /// did not carry is then recorded as `None`, which no current view equals,
    /// so the next event for the context sends the list-changed pair. When the
    /// client never listed that other kind, the pair goes out once more than
    /// needed, which over-notifies and hides nothing.
    ///
    /// A handler must never overwrite a half its response did not carry: the
    /// pump compares the recorded view with the current one, so a half
    /// refreshed without the client re-reading it would suppress the
    /// list-changed pair for a change the client never saw.
    fn record_view(
        &self,
        served: &[ContextId],
        context_id: &str,
        listed_before: bool,
        listed: impl FnOnce(&mut ContextView),
    ) {
        let recorded = self
            .client_views
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(context_id);
        let fresh = if recorded {
            None
        } else if listed_before {
            Some(ContextView::UNKNOWN)
        } else {
            Some(
                self.context_view(served, context_id)
                    .unwrap_or(ContextView::UNKNOWN),
            )
        };
        let mut views = self
            .client_views
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(view) = fresh {
            views.insert(context_id.to_owned(), view);
        }
        if let Some(view) = views.get_mut(context_id) {
            listed(view);
        }
    }

    /// Reads `context_id`'s current [`ContextView`], records it in
    /// `client_views`, and returns whether the client must be told its view
    /// changed.
    ///
    /// With a view recorded, that is whether the current view differs from
    /// it. With none recorded, it is whether the client listed in this
    /// session or subscribes to the context's `tools` resource: a context it
    /// listed has a recorded view unless the context joined the served set
    /// after that list or its view could not be read. A subscribe in a session
    /// that has not listed records a view, so a subscribed context has none
    /// only after an event removed it; the subscription survives that removal
    /// filtered, and the context's return must tell the client its `tools`
    /// resource is readable again. A client with neither holds nothing to
    /// re-read, so the first event of such a session records the view and
    /// stays silent. When the view cannot be read, the change cannot be ruled
    /// out, so a client that holds a view, a list or a `tools` subscription
    /// is told; the recorded view is kept, so the next readable event compares
    /// against what the client last saw rather than against nothing.
    fn refresh_view(&self, served: &[ContextId], context_id: &str) -> bool {
        let current = self.context_view(served, context_id);
        let holds_cache = self.client_listed.load(std::sync::atomic::Ordering::SeqCst)
            || self
                .subscriptions
                .contains(&ResourceKind::Tools.uri(context_id));
        let mut views = self
            .client_views
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match current {
            Some(view) => views
                .insert(context_id.to_owned(), view.clone())
                .map_or(holds_cache, |recorded| recorded != view),
            None => holds_cache || views.contains_key(context_id),
        }
    }

    /// Reads what `context_id` contributes to this client's `tools/list` and
    /// `resources/list`, or `None` when the provider cannot read it.
    fn context_view(&self, served: &[ContextId], context_id: &str) -> Option<ContextView> {
        let tools = serde_json::to_value(self.visible_tools(context_id).ok()?).ok()?;
        let mut readable = Vec::new();
        for kind in RESOURCE_KINDS {
            match self.resource_access(served, context_id, kind) {
                Ok(()) => readable.push(kind),
                Err(ResourceDenial::Unreadable(_)) => return None,
                Err(
                    ResourceDenial::NotParticipant
                    | ResourceDenial::Denied(_)
                    | ResourceDenial::Unsupported(_),
                ) => {}
            }
        }
        Some(ContextView {
            tools: Some(tools),
            readable: Some(readable),
        })
    }

    /// Builds the notifications a client needs after the pump's broadcast
    /// receiver reported [`RecvError::Lagged`](tokio::sync::broadcast::error::RecvError::Lagged).
    ///
    /// The dropped events are gone — nothing can reconstruct which resources
    /// they touched — so instead of falling silent (which would strand the
    /// client on stale state with no signal to re-read), the pump *over-notifies*:
    /// one `notifications/resources/list_changed` (the served resource set may
    /// have changed) and one `notifications/tools/list_changed` (the
    /// capability-filtered tool list may have changed — the dropped events could
    /// include a membership, lifecycle or capability transition that changed
    /// this agent's view of a context),
    /// plus one `notifications/resources/updated` per still-authorized
    /// subscription. A lagged client then re-reads exactly the resources — and
    /// the tool list — it cares about. Emitting `tools/list_changed` here is
    /// oracle-safe: `tools/list` is capability-filtered on re-read, so it names
    /// nothing the agent may not invoke.
    ///
    /// Each subscribed URI is re-authorized through the same
    /// `resource_access` predicate [`Self::notifications_for_event`]
    /// applies, so a subscription whose grant
    /// was revoked during the lag delivers nothing: the lag path cannot become
    /// the activity oracle the subscribe gate prevents. Delivery is best-effort
    /// but never silent.
    #[must_use]
    pub fn lagged_resync_notifications(&self) -> Vec<JsonRpcNotification> {
        // A server with no event source advertised none of the pump-backed
        // capabilities and can hold no subscriptions, so there is nothing to
        // resync. (The pump only exists on a wired server; this guard keeps the
        // "advertised ⟺ emittable" invariant total.)
        if !self.event_source_wired {
            return Vec::new();
        }

        // Over-notify on the two list-changed channels the pump advertises: the
        // dropped events may include one that changed this agent's view of a
        // context, and the pump never evaluated them, so it signals both.
        //
        // Emitting them unconditionally — unlike the per-URI re-authorization
        // below — is deliberate: list-changed signals are content-free, and the
        // re-read they prompt is capability-filtered at request time. A lag
        // tells the client that the pump fell behind, not which kind of event
        // it dropped.
        let mut out = vec![
            Self::resources_list_changed_notification(),
            Self::tools_list_changed_notification(),
        ];

        // The dropped events may have changed or removed a context's view
        // without the pump recording it, so no recorded view still describes
        // the client's cache. Each is set to `None` in both halves, which no
        // current view equals: the next membership or lifecycle event on the
        // context sends the list-changed pair, and a later list or pump
        // evaluation records the halves the client reads again.
        for view in self
            .client_views
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values_mut()
        {
            *view = ContextView::UNKNOWN;
        }

        // Without the served set no subscription can be re-authorized, so a
        // failed participation read sends only the list-changed pair above.
        let Ok(served) = self.provider.active_context_ids() else {
            return out;
        };
        for uri in &self.subscriptions {
            let Ok((context_id, kind)) = parse_resource_uri(uri) else {
                continue;
            };
            if self.resource_access(&served, &context_id, kind).is_err() {
                continue;
            }
            out.push(Self::resource_updated_notification(uri));
        }

        out
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    /// The `tools/call` error response for a `check` the provider refuses:
    /// `CAPABILITY_DENIED` for a denial, `CAPABILITY_UNSUPPORTED` for an
    /// operation this provider cannot run, an internal error for a failed
    /// read, and `None` when the check passes.
    fn capability_refusal(
        &self,
        request: &JsonRpcRequest,
        context_id: &str,
        tool_name: &str,
        check: CapabilityCheck,
    ) -> Option<JsonRpcResponse> {
        self.provider
            .validate_capability(context_id, tool_name, check)
            .err()
            .map(|refusal| refusal_response(request, refusal))
    }

    /// Finds the input schema of a context-registered outlet. A built-in
    /// tool's schema never comes from here: `handle_builtin_call` checks it,
    /// and `tool_name` is an outlet id, which no built-in name equals.
    ///
    /// # Errors
    ///
    /// Returns the provider's message when it cannot read the outlet
    /// registry, so `tools/call` refuses the call instead of skipping input
    /// validation.
    fn find_input_schema(
        &self,
        context_id: &str,
        tool_name: &str,
    ) -> Result<Option<Value>, String> {
        Ok(self
            .provider
            .context_tools(context_id)?
            .iter()
            .find(|t| t.name == tool_name)
            .map(|t| t.input_schema.clone()))
    }

    /// Finds the output schema for a tool (context-registered only; built-ins
    /// have no output schema).
    ///
    /// # Errors
    ///
    /// Returns the provider's message when it cannot read the outlet
    /// registry, so `tools/call` refuses the output instead of skipping
    /// output validation.
    fn find_output_schema(
        &self,
        context_id: &str,
        tool_name: &str,
    ) -> Result<Option<Value>, String> {
        Ok(self
            .provider
            .context_tools(context_id)?
            .iter()
            .find(|t| t.name == tool_name)
            .and_then(|t| t.output_schema.clone()))
    }
}

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

/// Parses the `params` field of a JSON-RPC request into the expected type.
///
/// Returns the parsed value or a JSON-RPC error response (without an ID --
/// caller must attach the ID).
fn parse_params<T: serde::de::DeserializeOwned>(
    params: Option<&Value>,
) -> Result<T, Box<JsonRpcResponse>> {
    let value = params
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::default()));

    serde_json::from_value(value).map_err(|e| {
        Box::new(JsonRpcResponse::error(
            RequestId::Number(0), // Placeholder -- caller replaces.
            JsonRpcError {
                code: protocol::INVALID_PARAMS,
                message: format!("invalid params: {e}"),
                data: None,
            },
        ))
    })
}

/// Replaces the ID on a placeholder error response.
// Accepts Box<JsonRpcResponse> to pair with parse_params which returns
// Box<JsonRpcResponse> as the error type to avoid clippy::result_large_err.
#[allow(clippy::boxed_local)]
fn with_id(response: Box<JsonRpcResponse>, id: RequestId) -> JsonRpcResponse {
    let mut resp = *response;
    resp.id = id;
    resp
}

/// Creates a `-32002` resource-not-found response.
///
/// The MCP specification's example for this code carries the offending URI in
/// `data`, so a client handling several outstanding resource requests can tell
/// which one failed without correlating on the message text.
fn resource_not_found(id: RequestId, uri: &str, message: String) -> JsonRpcResponse {
    JsonRpcResponse::error(
        id,
        JsonRpcError {
            code: protocol::RESOURCE_NOT_FOUND,
            message,
            data: Some(serde_json::json!({ "uri": uri })),
        },
    )
}

/// Why the server's resource-access predicate refused a resource.
enum ResourceDenial {
    /// The context is not in the provider's `active_context_ids()`.
    NotParticipant,
    /// The provider's [`ContextProvider::validate_resource_access`] refused,
    /// with its message.
    Denied(String),
    /// The provider cannot serve the resource whatever the agent holds, with
    /// its message.
    Unsupported(String),
    /// The provider could not read the state that decides access, with its
    /// message.
    Unreadable(String),
}

/// What one served context contributes to a client's `tools/list` and
/// `resources/list`: the capability-filtered tool definitions, and the
/// resource kinds the agent may read.
///
/// In a recorded view, `None` marks a half the client has not listed since
/// the context joined its served set, or a half whose value could not be
/// read when it was recorded. A current view has both halves, so it
/// never equals a record with a `None` half, and the next event for the
/// context sends the list-changed pair.
#[derive(Debug, Clone, PartialEq)]
struct ContextView {
    /// The serialized [`McpServer::visible_tools`] answer.
    tools: Option<Value>,
    /// The kinds [`McpServer::resource_access`] admits, in [`RESOURCE_KINDS`]
    /// order.
    readable: Option<Vec<ResourceKind>>,
}

impl ContextView {
    /// A record no current view equals: the client's cache of this context
    /// is unknown, so the next membership or lifecycle event notifies.
    const UNKNOWN: Self = Self {
        tools: None,
        readable: None,
    };
}

/// Creates an internal error response.
fn internal_error(id: RequestId, message: &str) -> JsonRpcResponse {
    JsonRpcResponse::error(
        id,
        JsonRpcError {
            code: protocol::INTERNAL_ERROR,
            message: format!("internal error: {message}"),
            data: None,
        },
    )
}

/// The `tools/call` error response for a capability `refusal`:
/// `CAPABILITY_DENIED` for a denial, `CAPABILITY_UNSUPPORTED` for an operation
/// this server cannot run, and an internal error for a failed read.
fn refusal_response(request: &JsonRpcRequest, refusal: AccessRefusal) -> JsonRpcResponse {
    match refusal {
        AccessRefusal::Unreadable(msg) => internal_error(request.id.clone(), &msg),
        AccessRefusal::Unsupported(msg) => JsonRpcResponse::error(
            request.id.clone(),
            JsonRpcError {
                code: protocol::CAPABILITY_UNSUPPORTED,
                message: msg,
                data: None,
            },
        ),
        AccessRefusal::Denied(msg) => JsonRpcResponse::error(
            request.id.clone(),
            JsonRpcError {
                code: protocol::CAPABILITY_DENIED,
                message: msg,
                data: None,
            },
        ),
    }
}

/// Which of a context's MCP resources a [`ContextEvent`] invalidates.
///
/// Crate-internal: the fields name resource URIs that only [`ResourceKind`]
/// knows how to build, so this type is not something an external caller can act
/// on. Exposing it publicly would invite consumers to reconstruct those URIs by
/// hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AffectedResources {
    /// `scp://{ctx}/events` -- the context event stream.
    pub(crate) events: bool,
    /// `scp://{ctx}/members` -- the member list and role assignments.
    pub(crate) members: bool,
    /// `scp://{ctx}/tools` -- the capability-filtered tool list.
    pub(crate) tools: bool,
}

/// The resources a `send_message` call invalidates: the sent message appends
/// to the event log.
const MESSAGE_SEND_AFFECTS: AffectedResources = AffectedResources {
    events: true,
    members: false,
    tools: false,
};

/// Why this server cannot run `builtin` whatever the agent holds, or `None`
/// when it can.
///
/// `read_messages` needs a read of the context's decrypted message history,
/// and no runtime path keeps one: a bridge delivers each received message
/// once, to the SDK's receive stream, and stores none. The server therefore
/// never lists `read_messages` and answers a call with
/// `CAPABILITY_UNSUPPORTED`.
fn builtin_unavailable(builtin: BuiltinTool) -> Option<String> {
    match builtin {
        // Stub — see SCP-048
        BuiltinTool::ReadMessages => Some(
            "read_messages is unavailable: no runtime path keeps a context's message \
             history"
                .to_owned(),
        ),
        BuiltinTool::SendMessage | BuiltinTool::ListMembers => None,
    }
}

/// The `tools/call` success response carrying `output` as text content and
/// `provenance` under `_meta`.
fn tool_result_response(
    request: &JsonRpcRequest,
    output: &Value,
    provenance: &ToolProvenance,
) -> JsonRpcResponse {
    let content_text = match serde_json::to_string(output) {
        Ok(s) => s,
        Err(e) => return internal_error(request.id.clone(), &e.to_string()),
    };
    let tool_result = ToolsCallResult {
        content: vec![ContentItem::Text { text: content_text }],
        is_error: false,
    };
    match serde_json::to_value(&tool_result) {
        Ok(Value::Object(mut obj)) => {
            if let Ok(prov_val) = serde_json::to_value(provenance) {
                let mut meta = serde_json::Map::new();
                meta.insert("provenance".to_owned(), prov_val);
                obj.insert("_meta".to_owned(), Value::Object(meta));
            }
            JsonRpcResponse::success(request.id.clone(), Value::Object(obj))
        }
        Ok(v) => JsonRpcResponse::success(request.id.clone(), v),
        Err(e) => internal_error(request.id.clone(), &e.to_string()),
    }
}

/// The resources a `tools/call` that reaches its Invoke check invalidates:
/// its outlet run appends to the event log, and the Invoke check, whether it
/// passed or refused after recording the nonce, spent the agent token, which
/// removes every outlet from the tool view.
const OUTLET_RUN_AFFECTS: AffectedResources = AffectedResources {
    events: true,
    members: false,
    tools: true,
};

/// Classifies a [`ContextEvent`] by which MCP resources it invalidates.
///
/// **Bias: over-notify, never under-notify.** MCP clients respond to
/// `notifications/resources/updated` by re-reading the resource, so a spurious
/// notification costs one extra read, while a missed notification leaves the
/// client permanently stale. Where a variant's effect on the member list or
/// the capability-filtered tool list is ambiguous, it is classified as
/// affecting them.
///
/// `events` is true for every variant. `scp://{ctx}/events` reports the
/// entry count and Merkle root of the actor's event log, and a `ContextEvent`
/// does not say whether the transition behind it appended a log entry, so the
/// classifier notifies on every variant. A variant that appended no entry costs
/// the client one read that returns the same count and root.
///
/// The match is exhaustive (no wildcard) so that adding a `ContextEvent`
/// variant fails to compile until its resource impact is decided — the same
/// discipline `strip_event_payload` uses in `scp-runtime`.
#[must_use]
pub(crate) const fn affected_resources(event: &ContextEvent) -> AffectedResources {
    // Changes the member list / role assignments AND the agent's
    // capability-filtered tool list.
    let members_and_tools = AffectedResources {
        events: true,
        members: true,
        tools: true,
    };
    // Changes the member list only (key/block-list state, not capabilities).
    let members_only = AffectedResources {
        events: true,
        members: true,
        tools: false,
    };
    // Data-plane / plumbing events: the event stream only.
    let events_only = AffectedResources {
        events: true,
        members: false,
        tools: false,
    };

    match event {
        // -- Membership, capability and lifecycle changes ------------------
        ContextEvent::MemberJoined { .. }
        | ContextEvent::MemberLeft { .. }
        | ContextEvent::ReadAccessRevoked { .. }
        | ContextEvent::ReadAccessRestored { .. }
        | ContextEvent::WriteAccessRevoked { .. }
        | ContextEvent::WriteAccessRestored { .. }
        | ContextEvent::CapabilitiesSuspended { .. }
        | ContextEvent::GovernanceActionExecuted { .. }
        | ContextEvent::ConsequenceTriggered { .. }
        | ContextEvent::ConsequenceEnforced { .. }
        | ContextEvent::ContextMigrationStarted { .. }
        | ContextEvent::ContextTombstoned { .. }
        | ContextEvent::SystemClose { .. }
        | ContextEvent::Expired
        | ContextEvent::ExpiryFailed { .. } => members_and_tools,

        // -- Member-state changes that do not alter the visible tool set ---
        ContextEvent::MemberBlocked { .. }
        | ContextEvent::MemberUnblocked { .. }
        | ContextEvent::AuthorBlocked { .. }
        | ContextEvent::AccessKeyRevoked { .. }
        | ContextEvent::AccessKeyRestored { .. } => members_only,

        // -- Event-stream-only ---------------------------------------------
        ContextEvent::MessageSent { .. }
        | ContextEvent::MessageReceived { .. }
        | ContextEvent::ContentKeysRotated { .. }
        | ContextEvent::GovernanceProposalCreated { .. }
        | ContextEvent::GovernanceVoteCast { .. }
        | ContextEvent::GovernanceVoteWithdrawn { .. }
        | ContextEvent::ProposalTimedOut { .. }
        | ContextEvent::DeadlockDetected { .. }
        | ContextEvent::AppBound { .. }
        | ContextEvent::AppUnbound { .. }
        | ContextEvent::DegradedMode { .. }
        | ContextEvent::WelcomeGenerated { .. }
        | ContextEvent::BufferOverflow { .. }
        | ContextEvent::SequenceGapDetected { .. }
        | ContextEvent::CheckpointCosignatureRequired { .. }
        | ContextEvent::ContextMigrationProposed { .. }
        | ContextEvent::ContextMigrationCancelled { .. }
        | ContextEvent::PaymentCaptureFailed { .. }
        | ContextEvent::PaymentReceived { .. }
        | ContextEvent::CommitBroadcastPending { .. }
        | ContextEvent::CommitBroadcastSucceeded { .. }
        | ContextEvent::CommitBroadcastFailed { .. }
        | ContextEvent::SenderKeyDistributionPending { .. }
        | ContextEvent::SenderKeyDistributionFailed { .. }
        | ContextEvent::SenderKeyRotationPending { .. }
        | ContextEvent::EquivocationDetected { .. }
        | ContextEvent::PseudonymAnnounced { .. }
        | ContextEvent::PseudonymRotationDue { .. }
        | ContextEvent::PseudonymAnnouncementPending { .. }
        | ContextEvent::LocalPseudonymRotated { .. } => events_only,
    }
}

/// Parses a resource URI into `(context_id, kind)`.
///
/// Expected format: `scp://{context_id}/{kind}` where `kind` is one of
/// [`ResourceKind`]'s suffixes. An unrecognized suffix fails here rather than
/// downstream, so no handler ever sees a resource type it has no arm for.
fn parse_resource_uri(uri: &str) -> Result<(String, ResourceKind), String> {
    let stripped = uri.strip_prefix(RESOURCE_SCHEME).ok_or_else(|| {
        format!("invalid resource URI: expected {RESOURCE_SCHEME} prefix, got {uri}")
    })?;

    let slash_pos = stripped
        .find('/')
        .ok_or_else(|| format!("invalid resource URI: missing resource type in {uri}"))?;

    let context_id = &stripped[..slash_pos];
    let resource_type = &stripped[slash_pos + 1..];

    if context_id.is_empty() {
        return Err(format!("invalid resource URI: empty context ID in {uri}"));
    }

    if resource_type.is_empty() {
        return Err(format!(
            "invalid resource URI: empty resource type in {uri}"
        ));
    }

    let kind = ResourceKind::from_uri_suffix(resource_type)
        .ok_or_else(|| format!("unknown resource type: {resource_type}"))?;

    Ok((context_id.to_owned(), kind))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::protocol::{JSONRPC_VERSION, METHOD_INITIALIZE, METHOD_PING};

    // -----------------------------------------------------------------------
    // Mock ContextProvider
    // -----------------------------------------------------------------------

    /// Mock provider for testing. Configurable contexts, tools, and capabilities.
    struct MockProvider {
        contexts: Vec<ContextId>,
        agent_did: String,
        roles: Vec<(String, String)>,               // (context_id, role)
        tools: Vec<(String, ContextOutletInfo)>,    // (context_id, tool)
        denied_capabilities: Vec<(String, String)>, // (context_id, tool_name)
        /// Tools this provider cannot run whatever the agent holds, as
        /// `(context_id, tool_name)`.
        unsupported_capabilities: Vec<(String, String)>,
        /// Resources the agent may NOT read, as `(context_id, kind)`.
        denied_resources: Vec<(String, ResourceKind)>,
        /// Resources this provider cannot serve whatever the agent holds, as
        /// `(context_id, kind)`.
        unsupported_resources: Vec<(String, ResourceKind)>,
        invoke_result: Result<Value, String>,
        members: Vec<(String, MemberInfo)>,
        events: Value,
        /// Contexts whose tools, members and events the provider cannot read.
        unreadable: Vec<String>,
        /// Whether the provider fails to read which contexts the agent takes
        /// part in.
        participation_unreadable: bool,
        /// Contexts whose role state the provider cannot read, while every
        /// other read of them succeeds.
        unreadable_roles: Vec<String>,
        /// Every `validate_capability` call's purpose, in call order.
        checks: std::sync::Mutex<Vec<CapabilityCheck>>,
        /// Whether and where an Invoke check refuses the run.
        invoke_refusal: InvokeRefusal,
        /// Whether a passing Invoke check records the agent token's nonce, as
        /// the bridges' context actor does. Off by default, so a
        /// test can make several calls.
        single_use_token: bool,
        /// Whether a passing Invoke check recorded the nonce. Every later
        /// check then fails the token as a replay.
        token_spent: std::sync::atomic::AtomicBool,
        /// Every `send_message` call, as `(context_id, content)`.
        sent: std::sync::Mutex<Vec<(String, String)>>,
    }

    /// Where the mock's Invoke check refuses the run.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum InvokeRefusal {
        /// The check passes.
        None,
        /// The check refuses before it records the nonce, as a concurrent
        /// call that spent the token first makes it do.
        BeforeRecord,
        /// The check records the nonce and then refuses, as a UCAN validator
        /// does when a revocation, expiry or caveat time box refuses the
        /// token after ADR-016 Step 9.
        AfterRecord,
    }

    impl MockProvider {
        fn read(&self, context_id: &str) -> Result<(), String> {
            if self.unreadable.iter().any(|c| c == context_id) {
                return Err(format!("context '{context_id}' could not be read"));
            }
            Ok(())
        }
    }

    impl Default for MockProvider {
        fn default() -> Self {
            Self {
                contexts: vec!["ctx_a".to_owned(), "ctx_b".to_owned()],
                agent_did: "did:dht:agent123".to_owned(),
                roles: vec![
                    ("ctx_a".to_owned(), "admin".to_owned()),
                    ("ctx_b".to_owned(), "member".to_owned()),
                ],
                tools: Vec::new(),
                denied_capabilities: Vec::new(),
                unsupported_capabilities: Vec::new(),
                denied_resources: Vec::new(),
                unsupported_resources: Vec::new(),
                invoke_result: Ok(serde_json::json!({"status": "ok"})),
                members: vec![
                    (
                        "ctx_a".to_owned(),
                        MemberInfo {
                            did: "did:dht:alice".to_owned(),
                            role: "admin".to_owned(),
                        },
                    ),
                    (
                        "ctx_a".to_owned(),
                        MemberInfo {
                            did: "did:dht:bob".to_owned(),
                            role: "member".to_owned(),
                        },
                    ),
                ],
                events: serde_json::json!([]),
                unreadable: Vec::new(),
                participation_unreadable: false,
                unreadable_roles: Vec::new(),
                checks: std::sync::Mutex::new(Vec::new()),
                invoke_refusal: InvokeRefusal::None,
                single_use_token: false,
                token_spent: std::sync::atomic::AtomicBool::new(false),
                sent: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    /// The `echo` outlet registered in `ctx_a`, the tool the outlet-path
    /// tests call: built-in tools never reach `validate_capability` or
    /// `invoke_outlet`.
    fn echo_tool() -> Vec<(String, ContextOutletInfo)> {
        vec![(
            "ctx_a".to_owned(),
            ContextOutletInfo {
                name: "echo".to_owned(),
                description: None,
                input_schema: serde_json::json!({"type": "object"}),
                output_schema: None,
                admin_only: false,
                kind: OutletKind::Action,
            },
        )]
    }

    impl ContextProvider for MockProvider {
        fn active_context_ids(&self) -> Result<Vec<ContextId>, String> {
            if self.participation_unreadable {
                return Err("participation could not be read".to_owned());
            }
            Ok(self.contexts.clone())
        }

        fn agent_role(&self, context_id: &str) -> Result<Option<String>, String> {
            if self.unreadable_roles.iter().any(|c| c == context_id) {
                return Err(format!("role state of '{context_id}' could not be read"));
            }
            Ok(self
                .roles
                .iter()
                .find(|(cid, _)| cid == context_id)
                .map(|(_, role)| role.clone()))
        }

        fn agent_did(&self) -> &str {
            &self.agent_did
        }

        fn context_tools(&self, context_id: &str) -> Result<Vec<ContextOutletInfo>, String> {
            self.read(context_id)?;
            Ok(self
                .tools
                .iter()
                .filter(|(cid, _)| cid == context_id)
                .map(|(_, tool)| tool.clone())
                .collect())
        }

        fn validate_capability(
            &self,
            context_id: &str,
            tool_name: &str,
            check: CapabilityCheck,
        ) -> Result<(), AccessRefusal> {
            self.checks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(check);
            self.read(context_id).map_err(AccessRefusal::Unreadable)?;
            if self
                .denied_capabilities
                .iter()
                .any(|(cid, tn)| cid == context_id && tn == tool_name)
            {
                return Err(AccessRefusal::Denied(format!(
                    "capability denied: {tool_name} in {context_id}"
                )));
            }
            if self
                .unsupported_capabilities
                .iter()
                .any(|(cid, tn)| cid == context_id && tn == tool_name)
            {
                return Err(AccessRefusal::Unsupported(format!(
                    "outlet invocation unavailable: {tool_name} in {context_id}"
                )));
            }
            if self.token_spent.load(std::sync::atomic::Ordering::SeqCst)
                || (check == CapabilityCheck::Invoke
                    && self.invoke_refusal == InvokeRefusal::BeforeRecord)
            {
                return Err(AccessRefusal::Denied("token replay".to_owned()));
            }
            if check == CapabilityCheck::Invoke
                && (self.single_use_token || self.invoke_refusal == InvokeRefusal::AfterRecord)
            {
                self.token_spent
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if check == CapabilityCheck::Invoke && self.invoke_refusal == InvokeRefusal::AfterRecord
            {
                return Err(AccessRefusal::Denied("token expired".to_owned()));
            }
            Ok(())
        }

        fn invoke_outlet(
            &self,
            context_id: &str,
            tool_name: &str,
            _arguments: Value,
        ) -> Result<Value, OutletInvokeError> {
            self.validate_capability(context_id, tool_name, CapabilityCheck::Invoke)
                .map_err(OutletInvokeError::Refused)?;
            Ok(self.invoke_result.clone()?)
        }

        fn validate_resource_access(
            &self,
            context_id: &str,
            resource: ResourceKind,
        ) -> Result<(), AccessRefusal> {
            self.read(context_id).map_err(AccessRefusal::Unreadable)?;
            if self
                .unsupported_resources
                .iter()
                .any(|(cid, kind)| cid == context_id && *kind == resource)
            {
                return Err(AccessRefusal::Unsupported(format!(
                    "resource unavailable: {} in {context_id}",
                    resource.uri_suffix()
                )));
            }
            if self
                .denied_resources
                .iter()
                .any(|(cid, kind)| cid == context_id && *kind == resource)
            {
                Err(AccessRefusal::Denied(format!(
                    "resource access denied: {} in {context_id}",
                    resource.uri_suffix()
                )))
            } else {
                Ok(())
            }
        }

        fn validate_builtin_access(
            &self,
            context_id: &str,
            tool: BuiltinTool,
        ) -> Result<(), AccessRefusal> {
            self.read(context_id).map_err(AccessRefusal::Unreadable)?;
            let name = tool.tool_name();
            if self
                .denied_capabilities
                .iter()
                .any(|(cid, tn)| cid == context_id && tn == name)
            {
                return Err(AccessRefusal::Denied(format!(
                    "capability denied: {name} in {context_id}"
                )));
            }
            if self
                .unsupported_capabilities
                .iter()
                .any(|(cid, tn)| cid == context_id && tn == name)
            {
                return Err(AccessRefusal::Unsupported(format!(
                    "built-in unavailable: {name} in {context_id}"
                )));
            }
            Ok(())
        }

        fn send_message(&self, context_id: &str, content: &str) -> Result<(), String> {
            self.read(context_id)?;
            self.sent
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((context_id.to_owned(), content.to_owned()));
            Ok(())
        }

        fn context_members(&self, context_id: &str) -> Result<Vec<MemberInfo>, String> {
            self.read(context_id)?;
            Ok(self
                .members
                .iter()
                .filter(|(cid, _)| cid == context_id)
                .map(|(_, m)| m.clone())
                .collect())
        }

        fn context_events(&self, context_id: &str) -> Result<Value, String> {
            self.read(context_id)?;
            Ok(self.events.clone())
        }
    }

    // -----------------------------------------------------------------------
    // Helper: build JSON-RPC requests
    // -----------------------------------------------------------------------

    fn make_request(method: &str, params: Option<Value>) -> JsonRpcRequest {
        JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            method: method.to_owned(),
            params,
            id: RequestId::Number(1),
        }
    }

    fn init_params() -> Value {
        serde_json::json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "test-client" }
        })
    }

    /// Creates an `McpServer` that has already completed initialization.
    fn initialized_server(provider: MockProvider) -> McpServer<MockProvider> {
        let mut server = McpServer::new(provider);
        let req = make_request(METHOD_INITIALIZE, Some(init_params()));
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
        server
    }

    /// An initialized server with a runtime event source wired, as a transport
    /// would do when it holds a real `ContextEvent` receiver.
    fn subscribing_server(provider: MockProvider) -> McpServer<MockProvider> {
        let (mut server, pump) = McpServer::with_event_source(provider, test_event_source());
        // The pump would go to a transport; these tests drive
        // `notifications_for_event` directly, so hold it rather than drop it.
        std::mem::forget(pump);
        let req = make_request(METHOD_INITIALIZE, Some(init_params()));
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
        server
    }

    /// A live `ContextEvent` receiver standing in for `Supervisor::subscribe_events`.
    ///
    /// The sender is leaked so the channel stays open for the test's lifetime;
    /// these tests exercise `McpServer`, not delivery.
    fn test_event_source() -> broadcast::Receiver<(String, ContextEvent)> {
        let (tx, rx) = broadcast::channel(16);
        std::mem::forget(tx);
        rx
    }

    // -----------------------------------------------------------------------
    // ResourceKind::check_access — the one resource-authorization rule
    // -----------------------------------------------------------------------

    /// The events and members resources require `messages:read`, which a
    /// suspension withdraws; the tools resource requires membership only.
    #[test]
    fn check_access_requires_messages_read_for_events_and_members_and_membership_for_tools() {
        let reader = "reader";
        let member = "member-without-messages-read";
        let suspended = "suspended-reader";
        let outsider = "outsider";
        let mut role_state = ContextRoleState::empty_for_test();
        for agent in [reader, member, suspended] {
            role_state.insert_member_for_test(agent.to_owned());
        }
        role_state
            .set_ceiling(scp_core::context::roles::CapabilityCeiling::new([
                Capability::MessagesRead,
            ]))
            .expect("well-formed ceiling");
        for agent in [reader, suspended] {
            role_state
                .assign_fixture_capabilities(
                    agent,
                    &[Capability::MessagesRead],
                    &scp_clock::SystemClock,
                )
                .unwrap();
        }
        role_state
            .suspend_capabilities(suspended, [Capability::MessagesRead])
            .expect("a member");

        for kind in [ResourceKind::Events, ResourceKind::Members] {
            assert!(kind.check_access(&role_state, reader, "ctx").is_ok());
            for denied in [member, suspended, outsider] {
                let err = kind.check_access(&role_state, denied, "ctx").unwrap_err();
                assert!(err.contains("messages:read"), "{denied}: {err}");
            }
        }
        for agent in [reader, member, suspended] {
            assert!(
                ResourceKind::Tools
                    .check_access(&role_state, agent, "ctx")
                    .is_ok()
            );
        }
        let err = ResourceKind::Tools
            .check_access(&role_state, outsider, "ctx")
            .unwrap_err();
        assert!(err.contains("membership"), "{err}");
    }

    // -----------------------------------------------------------------------
    // MCP lifecycle tests
    // -----------------------------------------------------------------------

    #[test]
    fn initialize_returns_server_info_and_capabilities() {
        let mut server = McpServer::new(MockProvider::default());
        let req = make_request(METHOD_INITIALIZE, Some(init_params()));
        let resp = server.handle_request(&req).unwrap();

        assert!(resp.error.is_none());
        let result = resp.result.unwrap();
        assert_eq!(result["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(result["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(result["serverInfo"]["version"], SERVER_VERSION);
        // `notifications/tools/list_changed` has two emitters — the event
        // pump and the queue a `tools/call` fills — and neither sends
        // anything on an unwired server, so it must not advertise it either.
        assert!(
            !result["capabilities"]["tools"]["listChanged"]
                .as_bool()
                .unwrap()
        );
        assert!(
            !result["capabilities"]["resources"]["listChanged"]
                .as_bool()
                .unwrap()
        );
        // No event source wired, so the subscription capability is honestly
        // advertised as absent.
        assert!(
            !result["capabilities"]["resources"]["subscribe"]
                .as_bool()
                .unwrap()
        );
        assert!(server.is_initialized());
    }

    #[test]
    fn initialized_notification_returns_none() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(protocol::METHOD_INITIALIZED, None);
        let resp = server.handle_request(&req);
        assert!(resp.is_none());
    }

    #[test]
    fn pre_initialization_guard_rejects_tools_list() {
        let mut server = McpServer::new(MockProvider::default());
        let req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::INVALID_REQUEST);
        assert!(err.message.contains("not initialized"));
    }

    #[test]
    fn pre_initialization_guard_allows_ping() {
        let mut server = McpServer::new(MockProvider::default());
        let req = make_request(METHOD_PING, None);
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
    }

    #[test]
    fn ping_returns_empty_object() {
        let mut server = McpServer::new(MockProvider::default());
        let req = make_request(METHOD_PING, None);
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
        assert!(resp.result.unwrap().is_object());
    }

    #[test]
    fn unknown_method_returns_method_not_found() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request("unknown/method", None);
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::METHOD_NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // tools/list tests
    // -----------------------------------------------------------------------

    #[test]
    fn tools_list_returns_builtin_tools_for_all_contexts() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();

        // 2 contexts x 2 available built-in tools = 4.
        assert_eq!(tools.len(), 4, "got {tools:?}");

        // Check namespacing. `read_messages` has no backend, so it is never
        // listed.
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"ctx_a/send_message"));
        assert!(!names.contains(&"ctx_a/read_messages"));
        assert!(names.contains(&"ctx_a/list_members"));
        assert!(names.contains(&"ctx_b/send_message"));
        assert!(!names.contains(&"ctx_b/read_messages"));
        assert!(names.contains(&"ctx_b/list_members"));
    }

    #[test]
    fn tools_list_includes_context_registered_tools() {
        let provider = MockProvider {
            tools: vec![(
                "ctx_a".to_owned(),
                ContextOutletInfo {
                    name: "guide_assistant".to_owned(),
                    description: Some("Guide the assistant".to_owned()),
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: None,
                    admin_only: false,
                    kind: OutletKind::Action,
                },
            )],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert!(
            tools
                .iter()
                .any(|t| t["name"].as_str().unwrap() == "ctx_a/call.guide_assistant")
        );
    }

    #[test]
    fn tools_list_filters_admin_only_tools_for_member_role() {
        let provider = MockProvider {
            tools: vec![
                (
                    "ctx_b".to_owned(),
                    ContextOutletInfo {
                        name: "admin_tool".to_owned(),
                        description: Some("Admin only".to_owned()),
                        input_schema: serde_json::json!({"type": "object"}),
                        output_schema: None,
                        admin_only: true,
                        kind: OutletKind::Action,
                    },
                ),
                (
                    "ctx_b".to_owned(),
                    ContextOutletInfo {
                        name: "member_tool".to_owned(),
                        description: Some("For all".to_owned()),
                        input_schema: serde_json::json!({"type": "object"}),
                        output_schema: None,
                        admin_only: false,
                        kind: OutletKind::Action,
                    },
                ),
            ],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

        // ctx_b has member role -- admin_tool should be filtered out.
        assert!(!names.contains(&"ctx_b/call.admin_tool"));
        assert!(names.contains(&"ctx_b/call.member_tool"));
    }

    #[test]
    fn tools_list_admin_sees_admin_tools() {
        let provider = MockProvider {
            tools: vec![(
                "ctx_a".to_owned(),
                ContextOutletInfo {
                    name: "admin_tool".to_owned(),
                    description: Some("Admin only".to_owned()),
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: None,
                    admin_only: true,
                    kind: OutletKind::Action,
                },
            )],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        // ctx_a has admin role -- admin_tool should be visible.
        assert!(
            tools
                .iter()
                .any(|t| t["name"].as_str().unwrap() == "ctx_a/call.admin_tool")
        );
    }

    /// A failed role read fails `tools/list` and the `tools` resource
    /// instead of hiding the admin agent's `admin_only` outlets behind a
    /// successful answer.
    #[test]
    fn unreadable_role_fails_tool_listing_not_hides_admin_tools() {
        let provider = MockProvider {
            tools: vec![(
                "ctx_a".to_owned(),
                ContextOutletInfo {
                    name: "admin_tool".to_owned(),
                    description: Some("Admin only".to_owned()),
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: None,
                    admin_only: true,
                    kind: OutletKind::Action,
                },
            )],
            unreadable_roles: vec!["ctx_a".to_owned()],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);

        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&list).unwrap();
        assert!(resp.result.is_none(), "tools/list must not read as success");
        assert_eq!(
            resp.error
                .expect("tools/list must fail when the role is unreadable")
                .code,
            protocol::INTERNAL_ERROR
        );

        let read = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({ "uri": "scp://ctx_a/tools" })),
        );
        let resp = server.handle_request(&read).unwrap();
        assert!(
            resp.result.is_none(),
            "the tools resource must not read as success"
        );
        assert_eq!(
            resp.error
                .expect("the tools resource must fail when the role is unreadable")
                .code,
            protocol::INTERNAL_ERROR
        );
    }

    #[test]
    fn tools_list_filters_by_ucan_capability() {
        let provider = MockProvider {
            denied_capabilities: vec![("ctx_a".to_owned(), "send_message".to_owned())],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

        // send_message denied in ctx_a.
        assert!(!names.contains(&"ctx_a/send_message"));
        // But still available in ctx_b.
        assert!(names.contains(&"ctx_b/send_message"));
    }

    /// Listing asks the provider only for probes, which record no UCAN nonce.
    /// A `tools/call` makes one probe and leaves the recording Invoke check to
    /// `invoke_outlet`, which this mock makes as the trait contract requires.
    /// A listing, or a call refused for its input, that recorded the agent
    /// token's nonce would fail every later check of that token as a replay.
    #[test]
    fn only_tools_call_asks_for_an_invoke_check() {
        let mut server = initialized_server(MockProvider {
            tools: echo_tool(),
            ..MockProvider::default()
        });
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());
        let read = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/tools"})),
        );
        assert!(server.handle_request(&read).unwrap().error.is_none());
        let checks = std::mem::take(&mut *server.provider.checks.lock().unwrap());
        assert_ne!(checks, [] as [CapabilityCheck; 0]);
        assert!(checks.iter().all(|c| *c == CapabilityCheck::Probe));

        let call = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/echo",
                "arguments": {"content": "hello"}
            })),
        );
        assert!(server.handle_request(&call).unwrap().error.is_none());
        assert_eq!(
            std::mem::take(&mut *server.provider.checks.lock().unwrap()),
            vec![CapabilityCheck::Probe, CapabilityCheck::Invoke]
        );

        let bad_input = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/echo",
                "arguments": "not an object"
            })),
        );
        let err = server.handle_request(&bad_input).unwrap().error.unwrap();
        assert_eq!(err.code, protocol::INVALID_PARAMS);
        assert_eq!(
            *server.provider.checks.lock().unwrap(),
            vec![CapabilityCheck::Probe],
            "a call refused for its input must not reach the recording check"
        );
    }

    /// A tool the provider cannot run whatever the agent holds stays out of
    /// `tools/list`, and a `tools/call` for it answers
    /// `CAPABILITY_UNSUPPORTED`, not `CAPABILITY_DENIED`: a denial tells the
    /// client a grant would help, and no grant helps here. The refusal comes
    /// from the Probe, so no Invoke check runs.
    #[test]
    fn unsupported_tool_is_unlisted_and_its_call_answers_capability_unsupported() {
        let provider = MockProvider {
            unsupported_capabilities: vec![("ctx_a".to_owned(), "send_message".to_owned())],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        let result = server.handle_request(&list).unwrap().result.unwrap();
        let names: Vec<&str> = result["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(!names.contains(&"ctx_a/send_message"));
        assert!(names.contains(&"ctx_b/send_message"));
        server.provider.checks.lock().unwrap().clear();

        let err = server
            .handle_request(&builtin_send_call())
            .unwrap()
            .error
            .unwrap();
        assert_eq!(err.code, protocol::CAPABILITY_UNSUPPORTED);
        assert!(err.message.contains("built-in unavailable"));
        assert!(
            server.provider.checks.lock().unwrap().is_empty(),
            "a built-in tool never asks for an outlet check"
        );
    }

    /// A resource the provider cannot serve stays out of `resources/list`,
    /// and `resources/read` and `resources/subscribe` answer it with
    /// `CAPABILITY_UNSUPPORTED`.
    #[test]
    fn unsupported_resource_is_unlisted_and_answers_capability_unsupported() {
        let provider = MockProvider {
            unsupported_resources: vec![("ctx_a".to_owned(), ResourceKind::Events)],
            ..MockProvider::default()
        };
        let mut server = subscribing_server(provider);
        let list = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let result = server.handle_request(&list).unwrap().result.unwrap();
        let uris: Vec<&str> = result["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["uri"].as_str().unwrap())
            .collect();
        assert!(!uris.contains(&"scp://ctx_a/events"));
        assert!(uris.contains(&"scp://ctx_a/members"));
        for method in [
            protocol::METHOD_RESOURCES_READ,
            protocol::METHOD_RESOURCES_SUBSCRIBE,
        ] {
            let req = make_request(
                method,
                Some(serde_json::json!({"uri": "scp://ctx_a/events"})),
            );
            let err = server.handle_request(&req).unwrap().error.unwrap();
            assert_eq!(err.code, protocol::CAPABILITY_UNSUPPORTED, "{method}");
        }
    }

    fn builtin_send_call() -> JsonRpcRequest {
        make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/send_message",
                "arguments": {"content": "hello"}
            })),
        )
    }

    /// A `tools/call` for the `echo` outlet of [`echo_tool`].
    fn outlet_call() -> JsonRpcRequest {
        make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/echo",
                "arguments": {"content": "hello"}
            })),
        )
    }

    /// An outlet whose id spells a built-in name, which registration refuses
    /// (§5.4.1, reserved outlet ids); the mock lists it anyway, so the test
    /// shows the server still routes its prefixed call to the outlet path.
    fn outlet_named_send_message() -> Vec<(String, ContextOutletInfo)> {
        vec![(
            "ctx_a".to_owned(),
            ContextOutletInfo {
                name: "send_message".to_owned(),
                description: Some("submit the record for review".to_owned()),
                input_schema: serde_json::json!({"type": "object"}),
                output_schema: None,
                admin_only: false,
                kind: OutletKind::Action,
            },
        )]
    }

    /// `call.send_message` names an outlet: the server strips the kind prefix
    /// only after it decided the raw name selects no built-in, so the call
    /// reaches the outlet path (its probe and its Invoke check) and publishes
    /// nothing to the context.
    #[test]
    fn a_call_prefixed_builtin_name_reaches_the_outlet_path_and_sends_nothing() {
        let mut server = initialized_server(MockProvider {
            tools: outlet_named_send_message(),
            ..Default::default()
        });
        let resp = server
            .handle_request(&make_request(
                protocol::METHOD_TOOLS_CALL,
                Some(serde_json::json!({
                    "name": "ctx_a/call.send_message",
                    "arguments": {"content": "the customer record"}
                })),
            ))
            .unwrap();
        assert!(resp.error.is_none(), "{resp:?}");
        assert!(server.provider.sent.lock().unwrap().is_empty());
        assert_eq!(
            *server.provider.checks.lock().unwrap(),
            vec![CapabilityCheck::Probe, CapabilityCheck::Invoke],
            "the call must run the outlet's own checks"
        );
    }

    /// Only the exact, case-sensitive built-in name selects a built-in: a
    /// case or whitespace variant, or a kind-prefixed built-in name, takes
    /// the outlet path (a built-in makes no capability check, an outlet call
    /// a probe and an Invoke check) and sends nothing.
    #[test]
    fn a_case_or_whitespace_variant_of_a_builtin_name_selects_nothing() {
        for name in [
            "ctx_a/Send_Message",
            "ctx_a/SEND_MESSAGE",
            "ctx_a/ send_message",
            "ctx_a/send_message ",
            "ctx_a/query.list_members",
        ] {
            let mut server = initialized_server(MockProvider::default());
            let _ = server
                .handle_request(&make_request(
                    protocol::METHOD_TOOLS_CALL,
                    Some(serde_json::json!({
                        "name": name,
                        "arguments": {"content": "hello"}
                    })),
                ))
                .unwrap();
            assert!(
                server.provider.sent.lock().unwrap().is_empty(),
                "{name} sent a message"
            );
            assert_eq!(
                *server.provider.checks.lock().unwrap(),
                vec![CapabilityCheck::Probe, CapabilityCheck::Invoke],
                "{name} must take the outlet path"
            );
        }
    }

    /// An Invoke check that refuses inside `invoke_outlet` answers
    /// `CAPABILITY_DENIED`, as a refused probe does. The server still re-reads
    /// the agent's view, so a check that records the nonce and then refuses
    /// (a UCAN refused at revocation, expiry or a caveat time box after
    /// ADR-016 Step 9) queues the tool view change its spent token causes.
    #[test]
    fn refused_invoke_check_answers_capability_denied_and_queues_view_change() {
        for invoke_refusal in [InvokeRefusal::BeforeRecord, InvokeRefusal::AfterRecord] {
            let spent = invoke_refusal == InvokeRefusal::AfterRecord;
            let mut server = subscribing_server(MockProvider {
                invoke_refusal,
                tools: echo_tool(),
                ..MockProvider::default()
            });
            let list = make_request(protocol::METHOD_TOOLS_LIST, None);
            let listed = server.handle_request(&list).unwrap();
            assert_ne!(
                listed.result.unwrap()["tools"]
                    .as_array()
                    .unwrap()
                    .as_slice(),
                [] as [Value; 0]
            );
            subscribe(&mut server, "scp://ctx_a/events");
            subscribe(&mut server, "scp://ctx_a/tools");
            let err = server
                .handle_request(&outlet_call())
                .unwrap()
                .error
                .expect("a refused Invoke check must refuse the call");
            assert_eq!(err.code, protocol::CAPABILITY_DENIED);
            let queued = server.take_pending_notifications();
            let updated: Vec<&str> = queued
                .iter()
                .filter(|n| n.method == protocol::METHOD_RESOURCES_UPDATED)
                .map(|n| n.params.as_ref().unwrap()["uri"].as_str().unwrap())
                .collect();
            // The tool view is re-read, so only a check that spent the token
            // changes it; a refusal that recorded nothing leaves it as listed.
            let expected = if spent {
                vec!["scp://ctx_a/events", "scp://ctx_a/tools"]
            } else {
                vec!["scp://ctx_a/events"]
            };
            assert_eq!(updated, expected);
            assert_eq!(
                queued
                    .iter()
                    .any(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED),
                spent,
                "a refusal after the record spent the token, so the client must re-list"
            );
            if spent {
                let relisted = server.handle_request(&list).unwrap();
                let result = relisted.result.unwrap();
                let names: Vec<&str> = result["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["name"].as_str().unwrap())
                    .collect();
                assert!(
                    !names
                        .iter()
                        .any(|n| n.starts_with("ctx_a/call.echo") || *n == "ctx_a/echo"),
                    "the refused check spent the token, so the view lost every outlet: {names:?}"
                );
                assert!(
                    names.contains(&"ctx_a/send_message"),
                    "a built-in tool needs no token, so the spent token leaves it listed"
                );
            }
        }
    }

    /// A `tools/call` changes `scp://{ctx}/events` and, by spending the agent
    /// token, the tool view. No `ContextEvent` reports either change, so the
    /// call queues the notifications a subscriber and a lister need.
    #[test]
    fn tools_call_queues_events_update_and_tool_view_change() {
        let mut server = subscribing_server(MockProvider {
            single_use_token: true,
            tools: echo_tool(),
            ..MockProvider::default()
        });
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());
        subscribe(&mut server, "scp://ctx_a/events");
        subscribe(&mut server, "scp://ctx_a/tools");

        assert!(
            server
                .handle_request(&outlet_call())
                .unwrap()
                .error
                .is_none()
        );
        let queued = server.take_pending_notifications();
        let updated: Vec<&str> = queued
            .iter()
            .filter(|n| n.method == protocol::METHOD_RESOURCES_UPDATED)
            .map(|n| n.params.as_ref().unwrap()["uri"].as_str().unwrap())
            .collect();
        assert_eq!(updated, vec!["scp://ctx_a/events", "scp://ctx_a/tools"]);
        assert!(
            queued
                .iter()
                .any(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED)
        );
        assert!(
            server.take_pending_notifications().is_empty(),
            "taking the queue empties it"
        );
    }

    /// An unwired server advertised no notifications, so a `tools/call`
    /// queues none.
    #[test]
    fn unwired_tools_call_queues_nothing() {
        let mut server = initialized_server(MockProvider {
            tools: echo_tool(),
            ..MockProvider::default()
        });
        assert!(
            server
                .handle_request(&outlet_call())
                .unwrap()
                .error
                .is_none()
        );
        assert!(server.take_pending_notifications().is_empty());
    }

    // -----------------------------------------------------------------------
    // tools/call tests
    // -----------------------------------------------------------------------

    #[test]
    fn tools_call_invokes_and_returns_result_with_provenance() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/send_message",
                "arguments": {"content": "hello"}
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);

        let result = resp.result.unwrap();
        // Check content.
        let content = result["content"].as_array().unwrap();
        assert_ne!(content.as_slice(), [] as [Value; 0]);

        // Check provenance.
        let provenance = &result["_meta"]["provenance"];
        assert_eq!(provenance["invoked_by"], "did:dht:agent123");
        assert_eq!(provenance["context_id"], "ctx_a");
        assert_eq!(provenance["tool_name"], "send_message");
        assert_eq!(
            *server.provider.sent.lock().unwrap(),
            vec![("ctx_a".to_owned(), "hello".to_owned())],
            "send_message runs the provider's send, not an outlet"
        );
        assert!(server.provider.checks.lock().unwrap().is_empty());
    }

    /// `list_members` returns the provider's roster as the call's output.
    #[test]
    fn list_members_returns_the_context_roster() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({"name": "ctx_a/list_members", "arguments": {}})),
        );
        let result = server.handle_request(&req).unwrap().result.unwrap();
        let text = result["content"][0]["text"].as_str().unwrap();
        let members: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            members,
            serde_json::json!([
                {"did": "did:dht:alice", "role": "admin"},
                {"did": "did:dht:bob", "role": "member"},
            ])
        );
        assert_eq!(result["_meta"]["provenance"]["tool_name"], "list_members");
    }

    /// `read_messages` has no backend: a call answers
    /// `CAPABILITY_UNSUPPORTED` before the provider is asked anything.
    #[test]
    fn read_messages_answers_capability_unsupported() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({"name": "ctx_a/read_messages", "arguments": {}})),
        );
        let err = server.handle_request(&req).unwrap().error.unwrap();
        assert_eq!(err.code, protocol::CAPABILITY_UNSUPPORTED);
        assert!(err.message.contains("message history"), "{}", err.message);
    }

    /// A built-in tool the provider denies is unlisted, and its call answers
    /// `CAPABILITY_DENIED` without running the send.
    #[test]
    fn denied_builtin_is_unlisted_and_its_call_sends_nothing() {
        let mut server = initialized_server(MockProvider {
            denied_capabilities: vec![("ctx_a".to_owned(), "send_message".to_owned())],
            ..MockProvider::default()
        });
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        let result = server.handle_request(&list).unwrap().result.unwrap();
        assert!(
            !result["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "ctx_a/send_message")
        );
        let err = server
            .handle_request(&builtin_send_call())
            .unwrap()
            .error
            .unwrap();
        assert_eq!(err.code, protocol::CAPABILITY_DENIED);
        assert!(server.provider.sent.lock().unwrap().is_empty());
    }

    /// `send_message` requires `messages:write`; `list_members` and
    /// `read_messages` require `messages:read`.
    #[test]
    fn builtin_check_call_names_the_capability_each_tool_requires() {
        let writer = "writer";
        let reader = "reader";
        let mut role_state = ContextRoleState::empty_for_test();
        for agent in [writer, reader] {
            role_state.insert_member_for_test(agent.to_owned());
        }
        role_state
            .set_ceiling(scp_core::context::roles::CapabilityCeiling::new([
                Capability::MessagesRead,
                Capability::MessagesWrite,
            ]))
            .expect("well-formed ceiling");
        role_state
            .assign_fixture_capabilities(
                writer,
                &[Capability::MessagesWrite],
                &scp_clock::SystemClock,
            )
            .unwrap();
        role_state
            .assign_fixture_capabilities(
                reader,
                &[Capability::MessagesRead],
                &scp_clock::SystemClock,
            )
            .unwrap();

        assert!(
            BuiltinTool::SendMessage
                .check_call(&role_state, writer, "ctx")
                .is_ok()
        );
        let err = BuiltinTool::SendMessage
            .check_call(&role_state, reader, "ctx")
            .unwrap_err();
        assert!(err.contains("messages:write"), "{err}");
        for tool in [BuiltinTool::ListMembers, BuiltinTool::ReadMessages] {
            assert!(tool.check_call(&role_state, reader, "ctx").is_ok());
            let err = tool.check_call(&role_state, writer, "ctx").unwrap_err();
            assert!(err.contains("messages:read"), "{err}");
        }
    }

    #[test]
    fn tools_call_rejects_invalid_namespace() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "no_slash_here",
                "arguments": {}
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::INVALID_PARAMS);
    }

    #[test]
    fn tools_call_rejects_denied_capability() {
        let provider = MockProvider {
            denied_capabilities: vec![("ctx_a".to_owned(), "send_message".to_owned())],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/send_message",
                "arguments": {"content": "hello"}
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::CAPABILITY_DENIED);
    }

    #[test]
    fn tools_call_validates_input_schema() {
        let mut server = initialized_server(MockProvider::default());
        // send_message requires {"type": "object"} input; send a string.
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/send_message",
                "arguments": "not an object"
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::INVALID_PARAMS);
        assert!(err.message.contains("schema validation failed"));
    }

    #[test]
    fn tools_call_validates_output_schema() {
        let provider = MockProvider {
            tools: vec![(
                "ctx_a".to_owned(),
                ContextOutletInfo {
                    name: "typed_tool".to_owned(),
                    description: None,
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: Some(serde_json::json!({"type": "object"})),
                    admin_only: false,
                    kind: OutletKind::Action,
                },
            )],
            // Return a string instead of an object.
            invoke_result: Ok(serde_json::json!("not an object")),
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/typed_tool",
                "arguments": {}
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::TOOL_EXECUTION_ERROR);
        assert!(err.message.contains("output schema validation failed"));
    }

    #[test]
    fn tools_call_returns_execution_error() {
        let provider = MockProvider {
            invoke_result: Err("tool crashed".to_owned()),
            tools: echo_tool(),
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/echo",
                "arguments": {"content": "hello"}
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::TOOL_EXECUTION_ERROR);
        assert!(err.message.contains("tool crashed"));
    }

    #[test]
    fn tools_call_rejects_non_member_context() {
        // Agent only belongs to ctx_a and ctx_b, not ctx_x.
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_x/send_message",
                "arguments": {"content": "hello"}
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::INTERNAL_ERROR);
        assert!(err.message.contains("membership check failed"));
        assert!(err.message.contains("ctx_x"));
    }

    #[test]
    fn tools_call_result_is_not_error_flag() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/send_message",
                "arguments": {"content": "hello"}
            })),
        );
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        assert!(!result["isError"].as_bool().unwrap_or(true));
    }

    // -----------------------------------------------------------------------
    // resources/list tests
    // -----------------------------------------------------------------------

    #[test]
    fn resources_list_returns_three_resources_per_context() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let resources = result["resources"].as_array().unwrap();

        // 2 contexts x 3 resources = 6.
        assert_eq!(resources.len(), 6);

        let uris: Vec<&str> = resources
            .iter()
            .map(|r| r["uri"].as_str().unwrap())
            .collect();
        assert!(uris.contains(&"scp://ctx_a/events"));
        assert!(uris.contains(&"scp://ctx_a/members"));
        assert!(uris.contains(&"scp://ctx_a/tools"));
        assert!(uris.contains(&"scp://ctx_b/events"));
        assert!(uris.contains(&"scp://ctx_b/members"));
        assert!(uris.contains(&"scp://ctx_b/tools"));
    }

    #[test]
    fn resources_list_includes_mime_type() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let resources = result["resources"].as_array().unwrap();

        for resource in resources {
            assert_eq!(resource["mimeType"], "application/json");
        }
    }

    // -----------------------------------------------------------------------
    // resources/read tests
    // -----------------------------------------------------------------------

    #[test]
    fn resources_read_returns_members() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/members"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
        let result = resp.result.unwrap();
        let contents = result["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], "scp://ctx_a/members");

        let text = contents[0]["text"].as_str().unwrap();
        let members: Vec<MemberInfo> = serde_json::from_str(text).unwrap();
        assert_eq!(members.len(), 2);
    }

    #[test]
    fn resources_read_returns_events() {
        let provider = MockProvider {
            events: serde_json::json!([{"type": "message", "content": "hi"}]),
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/events"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
        let result = resp.result.unwrap();
        let text = result["contents"][0]["text"].as_str().unwrap();
        let events: Value = serde_json::from_str(text).unwrap();
        assert!(events.is_array());
        assert_eq!(events.as_array().unwrap().len(), 1);
    }

    #[test]
    fn resources_read_returns_tools() {
        let provider = MockProvider {
            tools: vec![(
                "ctx_a".to_owned(),
                ContextOutletInfo {
                    name: "my_tool".to_owned(),
                    description: None,
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: None,
                    admin_only: false,
                    kind: OutletKind::Action,
                },
            )],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/tools"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
        let result = resp.result.unwrap();
        let text = result["contents"][0]["text"].as_str().unwrap();
        let tools: Vec<String> = serde_json::from_str(text).unwrap();
        // The resource carries the same names `tools/list` publishes — the
        // namespaced, kind-projected MCP tool names a client can actually call
        // — so the two surfaces cannot disagree about what exists.
        assert!(
            tools.contains(&"ctx_a/call.my_tool".to_owned()),
            "tools resource must carry callable MCP names, got: {tools:?}"
        );
    }

    #[test]
    fn resources_read_rejects_invalid_uri() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "http://invalid/events"})),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::RESOURCE_NOT_FOUND);
    }

    #[test]
    fn resources_read_rejects_unknown_context() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://unknown_ctx/events"})),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::RESOURCE_NOT_FOUND);
        assert!(err.message.contains("not a participant in context"));
        // The MCP spec's -32002 example carries the offending URI in `data`.
        assert_eq!(
            err.data.as_ref().unwrap()["uri"],
            "scp://unknown_ctx/events"
        );
    }

    #[test]
    fn resources_read_rejects_unknown_resource_type() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/unknown"})),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::RESOURCE_NOT_FOUND);
    }

    #[test]
    fn resources_read_rejects_denied_resource_access() {
        let provider = MockProvider {
            denied_resources: vec![("ctx_a".to_owned(), ResourceKind::Members)],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/members"})),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::CAPABILITY_DENIED);
    }

    #[test]
    fn resources_read_succeeds_with_valid_ucan_and_membership() {
        // Default provider has ctx_a as active and no denied capabilities.
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/members"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none(), "unexpected error: {:?}", resp.error);
        let result = resp.result.unwrap();
        let contents = result["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], "scp://ctx_a/members");
    }

    // -----------------------------------------------------------------------
    // resources/subscribe tests
    // -----------------------------------------------------------------------

    /// Subscribes `server` to `uri`, asserting the request succeeded.
    fn subscribe(server: &mut McpServer<MockProvider>, uri: &str) {
        let req = make_request(
            protocol::METHOD_RESOURCES_SUBSCRIBE,
            Some(serde_json::json!({ "uri": uri })),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none(), "subscribe to {uri} failed: {resp:?}");
    }

    /// An event `affected_resources` classifies as changing the event stream,
    /// the member list and the tool set: the class of every membership and
    /// lifecycle transition. Context expiry carries no fields.
    fn members_and_tools_event() -> ContextEvent {
        ContextEvent::Expired
    }

    /// An event `affected_resources` classifies as changing the event stream
    /// only, as a message does.
    fn events_only_event() -> ContextEvent {
        ContextEvent::ContentKeysRotated { reason: None }
    }

    // -----------------------------------------------------------------------
    // Resource authorization: subscribe and read share one predicate
    // -----------------------------------------------------------------------

    /// The `resources/subscribe` gate must be exactly the `resources/read`
    /// gate. Before this fix, subscribe checked only URI shape, resource type
    /// and participation, so a client denied `resources/read` on a resource
    /// could still hold a live subscription to it and learn — from the timing
    /// of every `notifications/resources/updated` — that the denied state was
    /// changing.
    #[test]
    fn capability_denied_client_cannot_subscribe() {
        let provider = MockProvider {
            denied_resources: vec![("ctx_a".to_owned(), ResourceKind::Members)],
            ..MockProvider::default()
        };
        let mut server = subscribing_server(provider);

        // Baseline: `resources/read` denies this resource.
        let read = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/members"})),
        );
        assert_eq!(
            server.handle_request(&read).unwrap().error.unwrap().code,
            protocol::CAPABILITY_DENIED
        );

        // `resources/subscribe` must deny it identically.
        let sub = make_request(
            protocol::METHOD_RESOURCES_SUBSCRIBE,
            Some(serde_json::json!({"uri": "scp://ctx_a/members"})),
        );
        let err = server
            .handle_request(&sub)
            .unwrap()
            .error
            .expect("subscribe must not succeed for a resource read denies");
        assert_eq!(err.code, protocol::CAPABILITY_DENIED);
        assert_eq!(err.data.as_ref().unwrap()["uri"], "scp://ctx_a/members");
        assert!(
            !server.is_subscribed("scp://ctx_a/members"),
            "a denied subscribe must not register a subscription"
        );

        // A resource the same client IS allowed to read still works, so the
        // gate is per-resource rather than a blanket denial.
        subscribe(&mut server, "scp://ctx_a/events");
    }

    /// Capabilities are revocable mid-session. A subscription registered while
    /// authorized must stop delivering the moment authorization is withdrawn,
    /// otherwise it outlives the grant and becomes the same activity oracle.
    #[test]
    fn revoked_resource_access_stops_notification_delivery() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/members");
        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .iter()
                .any(|n| n.method == protocol::METHOD_RESOURCES_UPDATED),
            "precondition: an authorized subscription delivers"
        );

        // Revoke access, as `CapabilitiesSuspended` / `ReadAccessRevoked`
        // would at the provider.
        let mut revoked = MockProvider::default();
        revoked
            .denied_resources
            .push(("ctx_a".to_owned(), ResourceKind::Members));
        let mut server = subscribing_server(revoked);
        server
            .subscriptions
            .insert("scp://ctx_a/members".to_owned());

        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .iter()
                .all(|n| n.method != protocol::METHOD_RESOURCES_UPDATED),
            "a revoked subscription must stop delivering"
        );
        assert!(
            server.is_subscribed("scp://ctx_a/members"),
            "the registration is filtered, not forgotten — suspension is \
             reversible and MCP has no server-initiated unsubscribe"
        );
    }

    /// On a broadcast lag the pump must NOT fall silent: it over-notifies so a
    /// lagged client re-reads. `lagged_resync_notifications` returns one
    /// `resources/list_changed`, one `tools/list_changed`, plus one
    /// `resources/updated` per still-authorized subscription.
    #[test]
    fn lagged_resync_over_notifies_every_authorized_subscription() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");
        subscribe(&mut server, "scp://ctx_a/members");

        let notifs = server.lagged_resync_notifications();

        assert!(
            notifs
                .iter()
                .any(|n| n.method == protocol::METHOD_RESOURCES_LIST_CHANGED),
            "a lagged client must be told its resource list may be stale"
        );
        let updated: Vec<&str> = notifs
            .iter()
            .filter(|n| n.method == protocol::METHOD_RESOURCES_UPDATED)
            .filter_map(|n| n.params.as_ref()?.get("uri")?.as_str())
            .collect();
        assert!(updated.contains(&"scp://ctx_a/events"));
        assert!(updated.contains(&"scp://ctx_a/members"));
        assert_eq!(updated.len(), 2, "one updated per subscription, no more");
    }

    /// A lag can hide the membership/lifecycle/capability events that invalidate
    /// the capability-filtered tool list, so the resync must also emit
    /// `tools/list_changed` — otherwise a client that lags during membership or
    /// capability churn keeps a stale `tools/list` with no signal to re-read it.
    /// The normal path (`notifications_for_event`) always pairs
    /// `tools/list_changed` with `resources/list_changed`; the lag path must not
    /// drop that pairing. `tools/list` is capability-filtered on re-read, so the
    /// over-notification is oracle-safe.
    #[test]
    fn lagged_resync_signals_tools_list_changed() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");

        let notifs = server.lagged_resync_notifications();

        assert!(
            notifs
                .iter()
                .any(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED),
            "a lagged client must be told its tool list may be stale — a lag can \
             hide the very membership/capability events that invalidate it"
        );
        // Exactly one, paired with the single resources/list_changed.
        assert_eq!(
            notifs
                .iter()
                .filter(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED)
                .count(),
            1,
            "one tools/list_changed on the resync, no more"
        );
    }

    /// The lag path re-authorizes each subscription, so a subscription whose
    /// grant was revoked during the lag delivers nothing — it must not become
    /// the activity oracle the subscribe gate prevents.
    #[test]
    fn lagged_resync_filters_a_revoked_subscription() {
        let mut revoked = MockProvider::default();
        revoked
            .denied_resources
            .push(("ctx_a".to_owned(), ResourceKind::Members));
        let mut server = subscribing_server(revoked);
        // Register both directly (subscribe() would reject the denied one).
        server.subscriptions.insert("scp://ctx_a/events".to_owned());
        server
            .subscriptions
            .insert("scp://ctx_a/members".to_owned());

        let notifs = server.lagged_resync_notifications();
        let updated: Vec<&str> = notifs
            .iter()
            .filter(|n| n.method == protocol::METHOD_RESOURCES_UPDATED)
            .filter_map(|n| n.params.as_ref()?.get("uri")?.as_str())
            .collect();

        assert_eq!(
            updated,
            vec!["scp://ctx_a/events"],
            "the revoked members subscription must not resync"
        );
    }

    /// An unwired server has no pump and can hold no subscriptions, so a lag it
    /// could never observe produces nothing.
    #[test]
    fn unwired_server_lagged_resync_is_empty() {
        let server = initialized_server(MockProvider::default());
        assert!(server.lagged_resync_notifications().is_empty());
    }

    /// `resources/list` must not advertise a URI that `resources/read` denies.
    #[test]
    fn resources_list_omits_unauthorized_resources() {
        let provider = MockProvider {
            denied_resources: vec![("ctx_a".to_owned(), ResourceKind::Members)],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let uris: Vec<String> = resp.result.unwrap()["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["uri"].as_str().unwrap().to_owned())
            .collect();

        assert!(!uris.contains(&"scp://ctx_a/members".to_owned()));
        assert!(uris.contains(&"scp://ctx_a/events".to_owned()));
        assert!(uris.contains(&"scp://ctx_b/members".to_owned()));
    }

    // -----------------------------------------------------------------------
    // Fail-closed: no event source wired
    // -----------------------------------------------------------------------

    /// `tools.listChanged` was the sibling field of the same struct literal as
    /// `resources.subscribe` and stayed hard-coded `true` — the identical false
    /// guarantee, since the only production emitter of
    /// `notifications/tools/list_changed` is the event pump.
    #[test]
    fn unwired_server_advertises_list_changed_false() {
        let mut server = McpServer::new(MockProvider::default());
        let resp = server
            .handle_request(&make_request(METHOD_INITIALIZE, Some(init_params())))
            .unwrap();
        let caps = resp.result.unwrap();

        assert!(
            !caps["capabilities"]["tools"]["listChanged"]
                .as_bool()
                .unwrap(),
            "no event source means no tools/list_changed can ever be sent"
        );
        assert!(
            !caps["capabilities"]["resources"]["listChanged"]
                .as_bool()
                .unwrap()
        );
        assert!(
            !caps["capabilities"]["resources"]["subscribe"]
                .as_bool()
                .unwrap()
        );

        // And an unwired server can indeed never emit one, whoever calls.
        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .is_empty(),
            "an unwired server must emit no pump-backed notification at all"
        );
    }

    /// A wired server advertises all three, because the pump exists to keep
    /// every one of them.
    #[test]
    fn wired_server_advertises_all_pump_backed_capabilities() {
        let (mut server, pump) =
            McpServer::with_event_source(MockProvider::default(), test_event_source());
        std::mem::forget(pump);
        let resp = server
            .handle_request(&make_request(METHOD_INITIALIZE, Some(init_params())))
            .unwrap();
        let caps = resp.result.unwrap();

        for path in ["subscribe", "listChanged"] {
            assert!(
                caps["capabilities"]["resources"][path].as_bool().unwrap(),
                "resources.{path} must be advertised on a wired server"
            );
        }
        assert!(
            caps["capabilities"]["tools"]["listChanged"]
                .as_bool()
                .unwrap()
        );
    }

    #[test]
    fn unwired_server_advertises_subscribe_false() {
        let server = initialized_server(MockProvider::default());
        assert!(!server.event_source_wired());
    }

    #[test]
    fn unwired_server_rejects_subscribe_instead_of_silently_accepting() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_SUBSCRIBE,
            Some(serde_json::json!({"uri": "scp://ctx_a/events"})),
        );
        let resp = server.handle_request(&req).unwrap();

        let err = resp
            .error
            .expect("an unwired server must not report success for subscribe");
        assert_eq!(err.code, protocol::METHOD_NOT_FOUND);
        assert_eq!(server.subscription_count(), 0);
    }

    #[test]
    fn unwired_server_rejects_unsubscribe() {
        let mut server = initialized_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_UNSUBSCRIBE,
            Some(serde_json::json!({"uri": "scp://ctx_a/events"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert_eq!(resp.error.unwrap().code, protocol::METHOD_NOT_FOUND);
    }

    #[test]
    fn wired_server_advertises_subscribe_true() {
        let (mut server, pump) =
            McpServer::with_event_source(MockProvider::default(), test_event_source());
        std::mem::forget(pump);
        let req = make_request(METHOD_INITIALIZE, Some(init_params()));
        let resp = server.handle_request(&req).unwrap();

        assert!(
            resp.result.unwrap()["capabilities"]["resources"]["subscribe"]
                .as_bool()
                .unwrap(),
            "a server with a wired event source must advertise the capability"
        );
    }

    // -----------------------------------------------------------------------
    // resources/subscribe behaviour (event source wired)
    // -----------------------------------------------------------------------

    #[test]
    fn resources_subscribe_succeeds() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");
        assert!(server.is_subscribed("scp://ctx_a/events"));
        assert_eq!(server.subscription_count(), 1);
    }

    #[test]
    fn resources_subscribe_rejects_invalid_uri() {
        let mut server = subscribing_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_SUBSCRIBE,
            Some(serde_json::json!({"uri": "invalid"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_some());
        assert_eq!(server.subscription_count(), 0);
    }

    #[test]
    fn resources_subscribe_rejects_context_the_agent_is_not_in() {
        let mut server = subscribing_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_SUBSCRIBE,
            Some(serde_json::json!({"uri": "scp://ctx_stranger/events"})),
        );
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.expect("must reject a non-participant context");
        assert_eq!(err.code, protocol::RESOURCE_NOT_FOUND);
        assert!(err.message.contains("not a participant"), "{}", err.message);
        assert_eq!(server.subscription_count(), 0);
    }

    #[test]
    fn resources_subscribe_rejects_unknown_resource_type() {
        let mut server = subscribing_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_SUBSCRIBE,
            Some(serde_json::json!({"uri": "scp://ctx_a/secrets"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_some());
        assert_eq!(server.subscription_count(), 0);
    }

    #[test]
    fn resources_unsubscribe_removes_the_subscription() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");

        let req = make_request(
            protocol::METHOD_RESOURCES_UNSUBSCRIBE,
            Some(serde_json::json!({"uri": "scp://ctx_a/events"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_none());
        assert!(!server.is_subscribed("scp://ctx_a/events"));

        // And no notification is produced for it any more.
        assert!(
            server
                .notifications_for_event("ctx_a", &events_only_event())
                .is_empty()
        );
    }

    #[test]
    fn resources_unsubscribe_is_idempotent() {
        let mut server = subscribing_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_UNSUBSCRIBE,
            Some(serde_json::json!({"uri": "scp://ctx_a/events"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(
            resp.error.is_none(),
            "unsubscribing an unsubscribed URI must succeed"
        );
    }

    #[test]
    fn resources_unsubscribe_rejects_invalid_uri() {
        let mut server = subscribing_server(MockProvider::default());
        let req = make_request(
            protocol::METHOD_RESOURCES_UNSUBSCRIBE,
            Some(serde_json::json!({"uri": "nonsense"})),
        );
        let resp = server.handle_request(&req).unwrap();
        assert!(resp.error.is_some());
    }

    #[test]
    fn reset_session_drops_everything() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");
        subscribe(&mut server, "scp://ctx_b/members");
        assert_eq!(server.subscription_count(), 2);

        server.reset_session();

        assert_eq!(server.subscription_count(), 0);
        assert!(
            !server.is_initialized(),
            "the next client must complete its own handshake"
        );
        assert!(
            server
                .notifications_for_event("ctx_a", &events_only_event())
                .is_empty()
        );
    }

    // -----------------------------------------------------------------------
    // Event -> notification mapping
    // -----------------------------------------------------------------------

    #[test]
    fn subscribed_event_stream_receives_resources_updated() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");

        let notifs = server.notifications_for_event("ctx_a", &events_only_event());

        assert_eq!(notifs.len(), 1);
        assert_eq!(notifs[0].method, protocol::METHOD_RESOURCES_UPDATED);
        assert_eq!(
            notifs[0].params.as_ref().unwrap()["uri"],
            "scp://ctx_a/events"
        );
    }

    #[test]
    fn unsubscribed_resource_produces_no_resources_updated() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());

        // With nothing subscribed, an events-only change is entirely silent.
        assert!(
            server
                .notifications_for_event("ctx_a", &events_only_event())
                .is_empty()
        );

        // The listed client's view changes: it loses a built-in tool. A
        // membership event then emits the list-changed pair (gated on the
        // client having listed, not on a subscription) but no
        // `resources/updated`, because no resource is subscribed.
        server
            .provider
            .denied_capabilities
            .push(("ctx_a".to_owned(), BUILTIN_TOOLS[0].tool_name().to_owned()));
        let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
        let methods: Vec<&str> = notifs.iter().map(|n| n.method.as_str()).collect();
        assert_eq!(
            methods,
            vec![
                protocol::METHOD_TOOLS_LIST_CHANGED,
                protocol::METHOD_RESOURCES_LIST_CHANGED,
            ],
            "the view change is announced and no resources/updated is sent without a subscription"
        );
    }

    #[test]
    fn event_for_another_context_does_not_notify() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");

        // Same event, different context — the URI does not match.
        assert!(
            server
                .notifications_for_event("ctx_b", &events_only_event())
                .is_empty()
        );
    }

    #[test]
    fn members_and_tools_event_updates_events_and_members_but_events_only_does_not() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");
        subscribe(&mut server, "scp://ctx_a/members");

        let uris = |notifs: &[JsonRpcNotification]| -> Vec<String> {
            notifs
                .iter()
                .filter(|n| n.method == protocol::METHOD_RESOURCES_UPDATED)
                .map(|n| {
                    n.params.as_ref().unwrap()["uri"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };

        // A membership or lifecycle transition invalidates both the event
        // stream and the member list.
        let joined = server.notifications_for_event("ctx_a", &members_and_tools_event());
        assert_eq!(
            uris(&joined),
            vec!["scp://ctx_a/events", "scp://ctx_a/members"]
        );

        // An events-only event, such as a message, invalidates the event
        // stream alone.
        let sent = server.notifications_for_event("ctx_a", &events_only_event());
        assert_eq!(uris(&sent), vec!["scp://ctx_a/events"]);
    }

    #[test]
    fn capability_changing_event_emits_tools_list_changed() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());

        // The agent loses a built-in tool. No resource subscription is
        // needed: tools/list_changed is gated on the advertised capability,
        // not on a subscription.
        server
            .provider
            .denied_capabilities
            .push(("ctx_a".to_owned(), BUILTIN_TOOLS[0].tool_name().to_owned()));
        let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
        assert!(
            notifs
                .iter()
                .any(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED),
            "a change to the agent's capability-filtered tool list must be announced"
        );

        // An events-only event, such as a message, does not change the tool
        // set.
        let sent = server.notifications_for_event("ctx_a", &events_only_event());
        assert!(
            !sent
                .iter()
                .any(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED)
        );
    }

    /// `METHOD_RESOURCES_LIST_CHANGED` documents that only a membership,
    /// capability or lifecycle event runs the view comparison. A view change
    /// that coincides with an events-only event goes unannounced until the
    /// next compared event, which announces it.
    #[test]
    fn only_a_compared_event_announces_a_view_change() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());

        server
            .provider
            .denied_capabilities
            .push(("ctx_a".to_owned(), BUILTIN_TOOLS[0].tool_name().to_owned()));
        let list_changed = |notifs: &[JsonRpcNotification]| -> Vec<String> {
            notifs
                .iter()
                .filter(|n| {
                    n.method == protocol::METHOD_TOOLS_LIST_CHANGED
                        || n.method == protocol::METHOD_RESOURCES_LIST_CHANGED
                })
                .map(|n| n.method.clone())
                .collect()
        };

        let sent = server.notifications_for_event("ctx_a", &events_only_event());
        assert!(
            list_changed(&sent).is_empty(),
            "an events-only event runs no comparison: {sent:?}"
        );

        let expired = server.notifications_for_event("ctx_a", &members_and_tools_event());
        assert_eq!(
            list_changed(&expired),
            vec![
                protocol::METHOD_TOOLS_LIST_CHANGED.to_owned(),
                protocol::METHOD_RESOURCES_LIST_CHANGED.to_owned(),
            ]
        );
    }

    /// A member denied `messages:read` cannot read `scp://ctx_a/members`, so
    /// the membership events of other members must not reach it through the
    /// tools resource or the list-changed pair. Those events leave its tool
    /// list and its readable resources unchanged.
    #[test]
    fn roster_change_that_leaves_the_view_unchanged_is_silent() {
        let mut provider = MockProvider::default();
        for kind in [ResourceKind::Events, ResourceKind::Members] {
            provider.denied_resources.push(("ctx_a".to_owned(), kind));
        }
        let mut server = subscribing_server(provider);
        subscribe(&mut server, "scp://ctx_a/tools");

        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .is_empty(),
            "another member's join changes nothing this agent can read"
        );

        // The agent's own messages:read is restored: its readable resources
        // change, so it is told to re-list.
        server.provider.denied_resources.clear();
        let methods: Vec<String> = server
            .notifications_for_event("ctx_a", &members_and_tools_event())
            .into_iter()
            .map(|n| n.method)
            .collect();
        assert!(
            methods.contains(&protocol::METHOD_RESOURCES_LIST_CHANGED.to_owned())
                && methods.contains(&protocol::METHOD_TOOLS_LIST_CHANGED.to_owned())
                && methods.contains(&protocol::METHOD_RESOURCES_UPDATED.to_owned()),
            "a change to the agent's own view must be announced, got: {methods:?}"
        );

        // The same view again: silent.
        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .is_empty(),
            "an unchanged view must not produce the list-changed pair or a tools update"
        );
    }

    /// With no view recorded, a session whose client never listed holds no
    /// list to re-read, so another member's join stays silent, in the first
    /// session and after `reset_session`. A client that listed is told when
    /// a context joins its served set after that list.
    #[test]
    fn roster_change_before_any_list_is_silent() {
        let mut provider = MockProvider::default();
        for kind in [ResourceKind::Events, ResourceKind::Members] {
            provider.denied_resources.push(("ctx_a".to_owned(), kind));
        }
        let mut server = subscribing_server(provider);
        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .is_empty(),
            "a client that never listed must not learn when the roster changed"
        );

        server.reset_session();
        let init = make_request(METHOD_INITIALIZE, Some(init_params()));
        assert!(server.handle_request(&init).unwrap().error.is_none());
        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .is_empty(),
            "a reconnect must not re-arm the roster timing signal"
        );

        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());
        server.provider.contexts.push("ctx_new".to_owned());
        assert!(
            list_changed_pair_sent(
                &server.notifications_for_event("ctx_new", &members_and_tools_event())
            ),
            "a context that joined the served set after the list must be announced"
        );
    }

    /// A view that cannot be read is announced once, and the recorded view
    /// stays: the next readable event compares against what the client last
    /// saw, so an unchanged view is silent rather than announced again.
    #[test]
    fn unreadable_view_is_announced_once_and_keeps_the_recorded_view() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/tools");

        server.provider.unreadable.push("ctx_a".to_owned());
        assert!(
            list_changed_pair_sent(
                &server.notifications_for_event("ctx_a", &members_and_tools_event())
            ),
            "a change that cannot be ruled out must be announced"
        );

        server.provider.unreadable.clear();
        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .is_empty(),
            "the view the client last saw is unchanged, so the next event is silent"
        );
    }

    /// A subscribe in a session that has not listed, made while the view
    /// cannot be read, records `ContextView::UNKNOWN`, so the next event
    /// sends the list-changed pair, whether or not the view reads by then, and
    /// a `tools` subscription also gets the `scp://{ctx}/tools` update. An
    /// unchanged view after that sends neither.
    ///
    /// The `members` and `events` cases are the ones that fail without the
    /// `UNKNOWN` record: `refresh_view` notifies a `tools` subscription on its
    /// own, but a session that neither listed nor subscribed to `tools` gets
    /// the pair only from a recorded view. For those two kinds the pair goes
    /// out to a client that holds no list, which over-notifies and hides
    /// nothing; a context that returns after a removal has no record and stays
    /// silent for them, as
    /// `return_after_removal_notifies_a_tools_subscription_in_an_unlisted_session`
    /// pins.
    #[test]
    fn subscribe_without_a_list_while_the_view_is_unreadable_notifies_next_event() {
        let tools_uri = "scp://ctx_a/tools";
        for subscribed in [tools_uri, "scp://ctx_a/members", "scp://ctx_a/events"] {
            for still_unreadable in [false, true] {
                let mut server = subscribing_server(MockProvider::default());
                // The role read fails, so `visible_tools` and the view fail,
                // while the subscribed resource, which needs membership only,
                // stays readable.
                server.provider.unreadable_roles.push("ctx_a".to_owned());
                subscribe(&mut server, subscribed);
                if !still_unreadable {
                    server.provider.unreadable_roles.clear();
                }

                let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
                assert!(
                    list_changed_pair_sent(&notifs),
                    "{subscribed}, unreadable={still_unreadable}: the list-changed pair must \
                     go out, got: {notifs:?}"
                );
                let tools_updated = |notifs: &[JsonRpcNotification]| {
                    notifs.iter().any(|n| {
                        n.method == protocol::METHOD_RESOURCES_UPDATED
                            && n.params.as_ref().and_then(|p| p.get("uri"))
                                == Some(&serde_json::json!(tools_uri))
                    })
                };
                assert_eq!(
                    tools_updated(&notifs),
                    subscribed == tools_uri,
                    "{subscribed}, unreadable={still_unreadable}: resources/updated for \
                     {tools_uri} goes to a tools subscription only, got: {notifs:?}"
                );

                server.provider.unreadable_roles.clear();
                let _ = server.notifications_for_event("ctx_a", &members_and_tools_event());
                let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
                assert!(
                    !tools_updated(&notifs)
                        && notifs.iter().all(|n| {
                            n.method != protocol::METHOD_TOOLS_LIST_CHANGED
                                && n.method != protocol::METHOD_RESOURCES_LIST_CHANGED
                        }),
                    "{subscribed}, unreadable={still_unreadable}: an unchanged view must send \
                     no list-changed notice and no tools update, got: {notifs:?}"
                );
            }
        }
    }

    fn list_changed_pair_sent(notifs: &[JsonRpcNotification]) -> bool {
        let methods: Vec<&str> = notifs.iter().map(|n| n.method.as_str()).collect();
        methods.contains(&protocol::METHOD_TOOLS_LIST_CHANGED)
            && methods.contains(&protocol::METHOD_RESOURCES_LIST_CHANGED)
    }

    /// The actor applies a capability change before the pump sees its event,
    /// so a request can be served in between. A `resources/list` or a
    /// `resources/subscribe` in that window gives the client no tool list,
    /// and must leave the tool change for the pump to announce.
    #[test]
    fn a_request_without_the_tool_list_does_not_absorb_a_tool_change() {
        for absorb in ["resources/list", "resources/subscribe"] {
            let mut server = subscribing_server(MockProvider::default());
            let list = make_request(protocol::METHOD_TOOLS_LIST, None);
            assert!(server.handle_request(&list).unwrap().error.is_none());

            // The grant changes before the pump evaluates its event.
            server
                .provider
                .denied_capabilities
                .push(("ctx_a".to_owned(), BUILTIN_TOOLS[0].tool_name().to_owned()));
            if absorb == "resources/list" {
                let req = make_request(protocol::METHOD_RESOURCES_LIST, None);
                assert!(server.handle_request(&req).unwrap().error.is_none());
            } else {
                subscribe(&mut server, "scp://ctx_a/events");
            }

            let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
            assert!(
                list_changed_pair_sent(&notifs),
                "{absorb} must not absorb a tool change the client never re-read"
            );
        }
    }

    /// A session that listed holds a cached tool list. A context that joined
    /// the served set after that list has no recorded view, and a
    /// `resources/subscribe` for it must not record one: the pump's event for
    /// the join must still announce the context the cached list lacks.
    #[test]
    fn a_subscribe_after_a_list_does_not_absorb_a_context_the_list_lacks() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());

        // The actor applies the join before the pump evaluates its event.
        server.provider.contexts.push("ctx_new".to_owned());
        subscribe(&mut server, "scp://ctx_new/events");

        assert!(
            list_changed_pair_sent(
                &server.notifications_for_event("ctx_new", &members_and_tools_event())
            ),
            "a subscribe must not absorb a context the client's cached list lacks"
        );
    }

    /// A session that listed one kind holds a cached list of that kind. A
    /// context that joined the served set after that list has no recorded
    /// view, and a list of the other kind must record only the half it
    /// carried: the pump's event for the join must still announce the
    /// context the earlier list lacks. Runs both orders.
    #[test]
    fn a_list_of_the_other_kind_does_not_absorb_a_context_the_first_list_lacks() {
        for (first, second) in [
            (protocol::METHOD_TOOLS_LIST, protocol::METHOD_RESOURCES_LIST),
            (protocol::METHOD_RESOURCES_LIST, protocol::METHOD_TOOLS_LIST),
        ] {
            let mut server = subscribing_server(MockProvider::default());
            let req = make_request(first, None);
            assert!(server.handle_request(&req).unwrap().error.is_none());

            // The actor applies the join before the pump evaluates its event.
            server.provider.contexts.push("ctx_new".to_owned());
            let req = make_request(second, None);
            assert!(server.handle_request(&req).unwrap().error.is_none());

            assert!(
                list_changed_pair_sent(
                    &server.notifications_for_event("ctx_new", &members_and_tools_event())
                ),
                "{second} must not absorb a context the client's cached {first} lacks"
            );
        }
    }

    /// The mirror case: a `tools/list` gives the client no resource list, so
    /// it must leave a change to the readable resource kinds for the pump to
    /// announce.
    #[test]
    fn a_tool_list_does_not_absorb_a_readable_resource_change() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_RESOURCES_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());

        server
            .provider
            .denied_resources
            .push(("ctx_a".to_owned(), ResourceKind::Members));
        let tools = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&tools).unwrap().error.is_none());

        let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
        assert!(
            list_changed_pair_sent(&notifs),
            "tools/list must not absorb a resource change the client never re-read"
        );
    }

    /// A list response records the half it carried, so a later event that
    /// changes nothing the client holds stays silent.
    #[test]
    fn an_event_after_both_lists_with_no_change_is_silent() {
        let mut server = subscribing_server(MockProvider::default());
        for method in [protocol::METHOD_TOOLS_LIST, protocol::METHOD_RESOURCES_LIST] {
            let req = make_request(method, None);
            assert!(server.handle_request(&req).unwrap().error.is_none());
        }
        assert!(
            !list_changed_pair_sent(
                &server.notifications_for_event("ctx_a", &members_and_tools_event())
            ),
            "an unchanged view must not produce the list-changed pair"
        );
    }

    #[test]
    fn tools_list_changed_not_emitted_for_unserved_context() {
        let server = subscribing_server(MockProvider::default());
        let notifs = server.notifications_for_event("ctx_not_served", &members_and_tools_event());
        assert!(
            notifs.is_empty(),
            "an event for a context this server does not serve must be silent"
        );
    }

    /// The bridges apply a removal (the agent's own `MemberLeft`, a close, a
    /// tombstone, an expiry) before the pump evaluates the event announcing
    /// it, so `active_context_ids()` already omits the context. The client's
    /// cached `tools/list` and `resources/list` still name it, so the event
    /// that removed it must send the list-changed pair, and later events on
    /// that context must stay silent.
    #[test]
    fn removal_event_for_listed_context_emits_list_changed_pair() {
        let removal_events = [
            ContextEvent::ContextTombstoned {
                destination_context_id: "ctx_a_successor".to_owned(),
                migration_proposal_id: [7; 32],
            },
            ContextEvent::Expired,
        ];
        for removal in removal_events {
            let mut server = subscribing_server(MockProvider::default());
            subscribe(&mut server, "scp://ctx_a/members");
            let list = make_request(protocol::METHOD_RESOURCES_LIST, None);
            assert!(server.handle_request(&list).unwrap().error.is_none());

            // The bridge has already applied the removal.
            server.provider.contexts.retain(|c| c != "ctx_a");

            let notifs = server.notifications_for_event("ctx_a", &removal);
            let methods: Vec<&str> = notifs.iter().map(|n| n.method.as_str()).collect();
            assert_eq!(
                methods,
                vec![
                    protocol::METHOD_TOOLS_LIST_CHANGED,
                    protocol::METHOD_RESOURCES_LIST_CHANGED
                ],
                "{removal:?} removed a listed context: the client must be told to \
                 re-list, and no resources/updated may name the removed context"
            );

            assert!(
                server
                    .notifications_for_event("ctx_a", &members_and_tools_event())
                    .is_empty(),
                "after announcing the removal once, events on the removed context \
                 must stay silent"
            );
        }
    }

    /// `tools/list` also puts a context in the client's cache, so a removal
    /// after `tools/list` alone sends the pair too.
    #[test]
    fn removal_event_after_tools_list_emits_list_changed_pair() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());
        server.provider.contexts.retain(|c| c != "ctx_b");

        let notifs = server.notifications_for_event("ctx_b", &ContextEvent::Expired);
        assert!(
            notifs
                .iter()
                .any(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED)
                && notifs
                    .iter()
                    .any(|n| n.method == protocol::METHOD_RESOURCES_LIST_CHANGED),
            "got: {notifs:?}"
        );
    }

    /// Whether `notifs` holds the `tools/list_changed` +
    /// `resources/list_changed` pair.
    fn has_list_changed_pair(notifs: &[JsonRpcNotification]) -> bool {
        notifs
            .iter()
            .any(|n| n.method == protocol::METHOD_TOOLS_LIST_CHANGED)
            && notifs
                .iter()
                .any(|n| n.method == protocol::METHOD_RESOURCES_LIST_CHANGED)
    }

    /// The agent's removal event for `ctx_b` never reaches the pump, and the
    /// client re-lists without `ctx_b`. When the agent returns with the same
    /// role, the client must be told, because its cached lists lack `ctx_b`.
    /// The next event, with the view unchanged since that announcement, stays
    /// silent.
    #[test]
    fn return_after_unevaluated_departure_and_relist_emits_list_changed_pair() {
        let mut server = subscribing_server(MockProvider::default());
        for method in [protocol::METHOD_TOOLS_LIST, protocol::METHOD_RESOURCES_LIST] {
            let list = make_request(method, None);
            assert!(server.handle_request(&list).unwrap().error.is_none());
        }
        server.provider.contexts.retain(|c| c != "ctx_b");
        for method in [protocol::METHOD_TOOLS_LIST, protocol::METHOD_RESOURCES_LIST] {
            let list = make_request(method, None);
            assert!(server.handle_request(&list).unwrap().error.is_none());
        }
        server.provider.contexts.push("ctx_b".to_owned());

        let notifs = server.notifications_for_event("ctx_b", &members_and_tools_event());
        assert!(
            has_list_changed_pair(&notifs),
            "the client re-listed without ctx_b, so its return must be announced; got: {notifs:?}"
        );
        let again = server.notifications_for_event("ctx_b", &members_and_tools_event());
        assert!(
            !has_list_changed_pair(&again),
            "the view is unchanged since the announcement; got: {again:?}"
        );
    }

    /// A re-list that still carries a context keeps its recorded view, so an
    /// event that leaves the view unchanged stays silent.
    #[test]
    fn relist_that_keeps_context_leaves_view_and_stays_silent() {
        let mut server = subscribing_server(MockProvider::default());
        for _ in 0..2 {
            for method in [protocol::METHOD_TOOLS_LIST, protocol::METHOD_RESOURCES_LIST] {
                let list = make_request(method, None);
                assert!(server.handle_request(&list).unwrap().error.is_none());
            }
        }

        let notifs = server.notifications_for_event("ctx_b", &members_and_tools_event());
        assert!(
            !has_list_changed_pair(&notifs),
            "ctx_b's view is what the client listed; got: {notifs:?}"
        );
    }

    /// A broadcast lag may have dropped the event that changed or removed a
    /// context's view, so after the resync the next membership or lifecycle
    /// event on a listed context sends the list-changed pair even when the
    /// view equals the one recorded before the lag.
    #[test]
    fn lagged_resync_invalidates_recorded_views() {
        let mut server = subscribing_server(MockProvider::default());
        for method in [protocol::METHOD_TOOLS_LIST, protocol::METHOD_RESOURCES_LIST] {
            let list = make_request(method, None);
            assert!(server.handle_request(&list).unwrap().error.is_none());
        }
        assert!(
            !has_list_changed_pair(
                &server.notifications_for_event("ctx_b", &members_and_tools_event())
            ),
            "before the lag, an unchanged view stays silent"
        );

        let _ = server.lagged_resync_notifications();
        let notifs = server.notifications_for_event("ctx_b", &members_and_tools_event());
        assert!(
            has_list_changed_pair(&notifs),
            "after a lag no recorded view describes the client's cache; got: {notifs:?}"
        );
    }

    /// A successful subscribe tells the client the context is served, so a
    /// client that subscribed without ever listing is told when the context
    /// is removed, and learns its filtered subscription stopped delivering.
    /// `Expired` stands for every event in the membership and lifecycle
    /// class, which includes the agent's own `MemberLeft`.
    #[test]
    fn removal_event_after_subscribe_without_list_emits_list_changed_pair() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/members");
        server.provider.contexts.retain(|c| c != "ctx_a");

        let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
        let methods: Vec<&str> = notifs.iter().map(|n| n.method.as_str()).collect();
        assert_eq!(
            methods,
            vec![
                protocol::METHOD_TOOLS_LIST_CHANGED,
                protocol::METHOD_RESOURCES_LIST_CHANGED
            ],
            "a subscribed but never-listed context was removed: the client must \
             be told, and no resources/updated may name the removed context"
        );
        assert!(
            !server
                .client_views
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key("ctx_a"),
            "the removal must drop the view the subscribe recorded"
        );
        assert!(
            server
                .notifications_for_event("ctx_a", &members_and_tools_event())
                .is_empty(),
            "after announcing the removal once, events on the removed context \
             must stay silent"
        );
    }

    /// A subscription survives the removal of its context, filtered, so in a
    /// session that never listed, the context's return tells a client that
    /// subscribes to its `tools` resource that the resource is readable
    /// again. A client that subscribes only to another kind holds no tool list
    /// or list cache, so the return sends no `tools` update and no
    /// list-changed pair.
    #[test]
    fn return_after_removal_notifies_a_tools_subscription_in_an_unlisted_session() {
        let tools_uri = "scp://ctx_a/tools";
        for (subscribed, expect_tools_notice) in [(tools_uri, true), ("scp://ctx_a/members", false)]
        {
            let mut server = subscribing_server(MockProvider::default());
            subscribe(&mut server, subscribed);
            server.provider.contexts.retain(|c| c != "ctx_a");
            let removal = server.notifications_for_event("ctx_a", &members_and_tools_event());
            assert!(has_list_changed_pair(&removal), "got: {removal:?}");

            server.provider.contexts.push("ctx_a".to_owned());
            let notifs = server.notifications_for_event("ctx_a", &members_and_tools_event());
            let tools_updated = notifs.iter().any(|n| {
                n.method == protocol::METHOD_RESOURCES_UPDATED
                    && n.params
                        .as_ref()
                        .and_then(|p| p.get("uri"))
                        .and_then(Value::as_str)
                        == Some(tools_uri)
            });
            assert_eq!(
                tools_updated, expect_tools_notice,
                "subscribed to {subscribed}: resources/updated for {tools_uri}; got: {notifs:?}"
            );
            assert_eq!(
                has_list_changed_pair(&notifs),
                expect_tools_notice,
                "subscribed to {subscribed}: list-changed pair; got: {notifs:?}"
            );
        }
    }

    /// The contexts a previous session listed belong to that session's cache.
    /// After `reset_session`, a client that never listed the context must not
    /// be told about its removal.
    #[test]
    fn removal_of_context_listed_by_previous_session_is_silent() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());

        server.reset_session();
        let init = make_request(METHOD_INITIALIZE, Some(init_params()));
        assert!(server.handle_request(&init).unwrap().error.is_none());
        server.provider.contexts.retain(|c| c != "ctx_b");

        let notifs = server.notifications_for_event("ctx_b", &ContextEvent::Expired);
        assert!(
            notifs.is_empty(),
            "the new session never listed ctx_b, so its removal must be silent; got: {notifs:?}"
        );
    }

    /// A data-plane event on a context that is no longer served announces
    /// nothing: it neither removed the context nor changed a readable
    /// resource.
    #[test]
    fn non_removal_event_for_unserved_listed_context_is_silent() {
        let mut server = subscribing_server(MockProvider::default());
        let list = make_request(protocol::METHOD_RESOURCES_LIST, None);
        assert!(server.handle_request(&list).unwrap().error.is_none());
        server.provider.contexts.retain(|c| c != "ctx_a");

        assert!(
            server
                .notifications_for_event("ctx_a", &events_only_event())
                .is_empty()
        );
    }

    /// A provider that cannot read a context reports an error for every read
    /// of it. Before this, each bridge answered a failed read with an empty
    /// roster, a `{"event_count": 0}` log or an empty tool list, all as
    /// success.
    #[test]
    fn unreadable_context_reads_are_errors_not_empty_success() {
        let provider = MockProvider {
            unreadable: vec!["ctx_a".to_owned()],
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);

        for kind in ["events", "members", "tools"] {
            let uri = format!("scp://ctx_a/{kind}");
            let req = make_request(
                protocol::METHOD_RESOURCES_READ,
                Some(serde_json::json!({ "uri": uri })),
            );
            let resp = server.handle_request(&req).unwrap();
            assert!(resp.result.is_none(), "{uri} must not read as success");
            assert_eq!(
                resp.error.expect("unreadable context must error").code,
                protocol::INTERNAL_ERROR,
                "{uri}"
            );
        }

        let list = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&list).unwrap();
        assert_eq!(
            resp.error
                .expect("tools/list must not omit an unreadable context")
                .code,
            protocol::INTERNAL_ERROR
        );

        // `active_context_ids` read the context as served, so only the
        // per-resource gate reads fail here.
        let list = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let resp = server.handle_request(&list).unwrap();
        assert_eq!(
            resp.error
                .expect("resources/list must not omit an unreadable context")
                .code,
            protocol::INTERNAL_ERROR
        );

        // A failed capability read is not a capability denial.
        let call = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({ "name": "ctx_a/some_outlet", "arguments": {} })),
        );
        let resp = server.handle_request(&call).unwrap();
        assert_eq!(
            resp.error
                .expect("tools/call must fail on an unreadable context")
                .code,
            protocol::INTERNAL_ERROR
        );
    }

    /// `tools/list` and `resources/list` leave out a tool or a resource the
    /// provider denies, and still answer with success.
    #[test]
    fn denied_items_are_left_out_of_a_successful_list() {
        let mut provider = MockProvider::default();
        provider
            .denied_resources
            .push(("ctx_a".to_owned(), ResourceKind::Members));
        let mut server = initialized_server(provider);

        let list = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let result = server.handle_request(&list).unwrap().result.unwrap();
        let uris: Vec<&str> = result["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["uri"].as_str().unwrap())
            .collect();
        assert!(!uris.contains(&"scp://ctx_a/members"), "{uris:?}");
        assert!(uris.contains(&"scp://ctx_a/events"), "{uris:?}");
    }

    #[test]
    fn affected_resources_classification() {
        // Every event is part of the event stream.
        assert!(affected_resources(&events_only_event()).events);
        assert!(affected_resources(&members_and_tools_event()).events);

        // Membership and lifecycle transitions hit members and the
        // capability-filtered tools.
        let joined = affected_resources(&members_and_tools_event());
        assert!(joined.members && joined.tools);

        // An events-only event, such as a message, changes neither the member
        // list nor the tool list.
        let sent = affected_resources(&events_only_event());
        assert!(!sent.members && !sent.tools);
    }

    /// A failed participation read is an error on every request that needs
    /// it, never an empty list or "not a participant", and an event that
    /// arrives during the failure leaves the served set as it was.
    #[test]
    fn unreadable_participation_is_an_error_not_an_empty_list() {
        let mut server = subscribing_server(MockProvider::default());
        subscribe(&mut server, "scp://ctx_a/events");
        let listed = make_request(protocol::METHOD_TOOLS_LIST, None);
        assert!(server.handle_request(&listed).unwrap().error.is_none());

        server.provider.participation_unreadable = true;
        for (method, params) in [
            (protocol::METHOD_TOOLS_LIST, None),
            (protocol::METHOD_RESOURCES_LIST, None),
            (
                protocol::METHOD_RESOURCES_READ,
                Some(serde_json::json!({"uri": "scp://ctx_a/events"})),
            ),
            (
                protocol::METHOD_RESOURCES_SUBSCRIBE,
                Some(serde_json::json!({"uri": "scp://ctx_a/members"})),
            ),
            (
                protocol::METHOD_TOOLS_CALL,
                Some(serde_json::json!({"name": "ctx_a/calc", "arguments": {}})),
            ),
        ] {
            let req = make_request(method, params);
            let err = server
                .handle_request(&req)
                .unwrap()
                .error
                .unwrap_or_else(|| panic!("{method} must fail when participation is unreadable"));
            assert_eq!(err.code, protocol::INTERNAL_ERROR, "{method}: {err:?}");
        }

        // The event is neither a served-context update nor a removal: the
        // client gets the list-changed pair and no `resources/updated`.
        let methods = |notifs: Vec<JsonRpcNotification>| -> Vec<String> {
            notifs.into_iter().map(|n| n.method).collect()
        };
        assert_eq!(
            methods(server.notifications_for_event("ctx_a", &events_only_event())),
            vec![
                protocol::METHOD_TOOLS_LIST_CHANGED.to_owned(),
                protocol::METHOD_RESOURCES_LIST_CHANGED.to_owned(),
            ]
        );
        assert!(
            server
                .notifications_for_event("ctx_not_listed", &members_and_tools_event())
                .is_empty()
        );

        // Once the read recovers, ctx_a is still served and still listed.
        server.provider.participation_unreadable = false;
        assert_eq!(
            methods(server.notifications_for_event("ctx_a", &events_only_event())),
            vec![protocol::METHOD_RESOURCES_UPDATED.to_owned()]
        );
        server.provider.contexts.retain(|c| c != "ctx_a");
        assert_eq!(
            methods(server.notifications_for_event("ctx_a", &members_and_tools_event())),
            vec![
                protocol::METHOD_TOOLS_LIST_CHANGED.to_owned(),
                protocol::METHOD_RESOURCES_LIST_CHANGED.to_owned(),
            ],
            "the failed read must not have forgotten that the client listed ctx_a"
        );
    }

    // -----------------------------------------------------------------------
    // Notifications
    // -----------------------------------------------------------------------

    #[test]
    fn tools_list_changed_notification_has_correct_method() {
        let notif = McpServer::<MockProvider>::tools_list_changed_notification();
        assert_eq!(notif.method, protocol::METHOD_TOOLS_LIST_CHANGED);
        assert_eq!(notif.jsonrpc, JSONRPC_VERSION);
    }

    // -----------------------------------------------------------------------
    // Resource URI parsing
    // -----------------------------------------------------------------------

    #[test]
    fn parse_resource_uri_valid() {
        let (ctx, rtype) = parse_resource_uri("scp://context_a/events").unwrap();
        assert_eq!(ctx, "context_a");
        assert_eq!(rtype, ResourceKind::Events);
    }

    #[test]
    fn parse_resource_uri_rejects_bad_scheme() {
        let err = parse_resource_uri("http://ctx/events").unwrap_err();
        assert!(err.contains("expected scp://"));
    }

    #[test]
    fn parse_resource_uri_rejects_missing_resource_type() {
        let err = parse_resource_uri("scp://ctx_only").unwrap_err();
        assert!(err.contains("missing resource type"));
    }

    #[test]
    fn parse_resource_uri_rejects_empty_context() {
        let err = parse_resource_uri("scp:///events").unwrap_err();
        assert!(err.contains("empty context ID"));
    }

    #[test]
    fn parse_resource_uri_rejects_empty_resource_type() {
        let err = parse_resource_uri("scp://ctx/").unwrap_err();
        assert!(err.contains("empty resource type"));
    }

    // -----------------------------------------------------------------------
    // Input/output validation (delegates to scp_core shared validation)
    // -----------------------------------------------------------------------

    #[test]
    fn shared_validation_accepts_matching_type() {
        let schema = serde_json::json!({"type": "object"});
        let input = serde_json::json!({"key": "value"});
        assert!(validate_value_against_schema(&input, &schema).is_ok());
    }

    #[test]
    fn shared_validation_rejects_type_mismatch() {
        let schema = serde_json::json!({"type": "object"});
        let input = serde_json::json!("string value");
        assert!(validate_value_against_schema(&input, &schema).is_err());
    }

    #[test]
    fn shared_validation_passes_when_no_type_constraint() {
        let schema = serde_json::json!({});
        let input = serde_json::json!(42);
        assert!(validate_value_against_schema(&input, &schema).is_ok());
    }

    #[test]
    fn shared_validation_rejects_non_object_schema() {
        let schema = serde_json::json!("not an object");
        let input = serde_json::json!(42);
        assert!(validate_value_against_schema(&input, &schema).is_err());
    }

    // -----------------------------------------------------------------------
    // ToolProvenance serialization
    // -----------------------------------------------------------------------

    #[test]
    fn tool_provenance_serialization_roundtrip() {
        let prov = ToolProvenance {
            invoked_by: "did:dht:alice".to_owned(),
            context_id: "ctx_a".to_owned(),
            tool_name: "send_message".to_owned(),
        };
        let json = serde_json::to_string(&prov).unwrap();
        let parsed: ToolProvenance = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.invoked_by, "did:dht:alice");
        assert_eq!(parsed.context_id, "ctx_a");
        assert_eq!(parsed.tool_name, "send_message");
    }

    // -----------------------------------------------------------------------
    // End-to-end: full lifecycle
    // -----------------------------------------------------------------------

    #[test]
    fn full_lifecycle_initialize_list_call() {
        let mut server = McpServer::new(MockProvider::default());

        // 1. Initialize.
        let init_req = make_request(METHOD_INITIALIZE, Some(init_params()));
        let init_resp = server.handle_request(&init_req).unwrap();
        assert!(init_resp.error.is_none());

        // 2. Initialized notification.
        let notif_req = make_request(protocol::METHOD_INITIALIZED, None);
        assert!(server.handle_request(&notif_req).is_none());

        // 3. List tools.
        let list_req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let list_resp = server.handle_request(&list_req).unwrap();
        assert!(list_resp.error.is_none());
        let tools = list_resp.result.unwrap()["tools"].as_array().unwrap().len();
        assert_eq!(tools, 4);

        // 4. Call a tool.
        let call_req = make_request(
            protocol::METHOD_TOOLS_CALL,
            Some(serde_json::json!({
                "name": "ctx_a/send_message",
                "arguments": {"content": "hello world"}
            })),
        );
        let call_resp = server.handle_request(&call_req).unwrap();
        assert!(call_resp.error.is_none());

        // 5. List resources.
        let res_req = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let res_resp = server.handle_request(&res_req).unwrap();
        assert!(res_resp.error.is_none());

        // 6. Read a resource.
        let read_req = make_request(
            protocol::METHOD_RESOURCES_READ,
            Some(serde_json::json!({"uri": "scp://ctx_a/members"})),
        );
        let read_resp = server.handle_request(&read_req).unwrap();
        assert!(read_resp.error.is_none());

        // 7. Ping.
        let ping_req = make_request(METHOD_PING, None);
        let ping_resp = server.handle_request(&ping_req).unwrap();
        assert!(ping_resp.error.is_none());
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn tools_list_with_no_contexts_returns_empty() {
        let provider = MockProvider {
            contexts: Vec::new(),
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(protocol::METHOD_TOOLS_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.as_slice(), [] as [Value; 0]);
    }

    #[test]
    fn resources_list_with_no_contexts_returns_empty() {
        let provider = MockProvider {
            contexts: Vec::new(),
            ..MockProvider::default()
        };
        let mut server = initialized_server(provider);
        let req = make_request(protocol::METHOD_RESOURCES_LIST, None);
        let resp = server.handle_request(&req).unwrap();
        let result = resp.result.unwrap();
        let resources = result["resources"].as_array().unwrap();
        assert_eq!(resources.as_slice(), [] as [Value; 0]);
    }

    #[test]
    fn tools_call_with_missing_params_returns_error() {
        let mut server = initialized_server(MockProvider::default());
        // tools/call with no params -- missing "name" field.
        let req = make_request(protocol::METHOD_TOOLS_CALL, None);
        let resp = server.handle_request(&req).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, protocol::INVALID_PARAMS);
    }

    #[test]
    fn response_ids_match_request_ids() {
        let mut server = initialized_server(MockProvider::default());
        let mut req = make_request(METHOD_PING, None);
        req.id = RequestId::String("my-unique-id".to_owned());
        let resp = server.handle_request(&req).unwrap();
        assert_eq!(resp.id, RequestId::String("my-unique-id".to_owned()));
    }
}
