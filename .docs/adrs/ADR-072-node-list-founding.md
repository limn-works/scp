# ADR-072: Founding the Node-List Context and Changing Its List

**Status:** Accepted 2026-12-27. The team lead of the identity workstream ruled each decision below between 2026-12-25 and 2026-12-27 on the node-list founding design. Alec answered "Allow an empty pointer list yes" on 2026-12-25 to the question whether the SDK may exist with no built-in pointer so that the first setup can run on it, and wrote the same day "It's Just me here.", so Limn founds the node-list context with one operator. **Amends:** ADR-063, the inception-derived identity key-event log, in its paragraph "Nodes as a governed list".

**Spec:** `09-security-model.md` §9.6.3 (Node List Authentication: "The record", "The list and its change", "The acceptance procedure", "The fetch", "The operators' duty"), §9.6.4 (First-Contact Trust Bootstrapping), §9.7.4.2 ("The rules" and "The publication probe"), §9.13 (Transport Security Requirements), §9.18.2 and §9.18.17; `03-identity.md` §3.10.1, §3.10.2, §3.10.5, §3.10.10 and §3.10.11; `05-contexts.md` §5.9 invariant 5, §5.9.1, §5.12.3.5, §5.13.3 "Governance state", §5.16.2 "Start" and §5.16.5 "Host assignment"; `07-trust-validation-and-capabilities.md` §7.3.1.1; `10-infrastructure-and-self-hosting.md` §10.12.6; `18-addressability-and-deployment.md` §18.5.1. The founding steps are `.docs/runbooks/node-list-founding.md`.

## Context

`09-security-model.md` §9.6.3 defined the `NodeListRecord`, the procedure under which a party accepts it, and the routing id a party fetches it from. Four gaps kept any party from founding a node-list context on production code.

- **No operation changed the list.** The record had a `sequence` that rose "on each later record", and no text named the act that produced a later record, so no story could build the producer.
- **No text named the first list.** A node-list context's genesis held no list, and the running context had no source for its first publication targets.
- **`create` refused every identity before any list existed.** `09-security-model.md` §9.7.4.2 refused an inception when the SDK held no accepted node list. The node-list context's operators need identities before its genesis can name them, the genesis hash commits to those identities, and the pointer carries that genesis hash, so no operator identity could exist.
- **The pointer had no absent state.** `NODE_LIST_POINTER` was a release constant with a value, and a value exists only after a founding, which ran on a build that would need the value first.

An adversarial read of the first design found that a record a running context host-signs proves only that a host computer signed it: a party that controls the host computer, or a governance outcome the operators never saw, could publish a list every client accepts. Every decision below keeps a client's acceptance on signatures by the genesis operators' `#active` keys.

The protocol tenet "The protocol requires no operator; it survives Limn shutting down" requires that any party can found a node-list context from the public source. Alec's ruling of 2026-11-03, "No dns period except for the already built interop to host contexts at domains.", forbids a first launch that depends on DNS. Alec's ruling of 2026-08-17 that ADR-071, a running context is its context's authority, records, "nodes don't get identities and don't act", keeps every signature in this record on an operator's key or a running context's host key, never on a node.

## Options considered

**Which act changes the list.**
1. **(i) A governance action that carries the operators' approvals.** Chosen: decision 1.
2. **(ii) An operator-signed list submitted as its own submission kind, with no governance action.** Rejected: it needs a new submission kind with its own refusals and member checks, and it gives the list a second home beside governance state.
3. **A governance action with no operator approvals** (revision 1's option 1a). Superseded: the adversarial read showed that a host computer's signature, or a governance outcome alone, then produced a record every client accepted.
4. **An operator-signed submission that the running context executes with no vote** (1b). Rejected: a second authority path beside governance, and members could not require a vote.
5. **A host-surface call with no signature** (1c). Rejected: authority would rest on control of the host computer, which `05-contexts.md` §5.16.1 does not identify, and Alec's ruling that a context acts under its operator's authority, never the node's, excludes it.
6. **The list as application content** (1d). Rejected: no member checks application payloads, so a list change would bypass the context's governance model while it changes every client's trust root.
7. **The list fixed at genesis, with a change re-founding the context** (1e). Rejected: ADR-063 entry 25 replaced the release boundary as the place where a leaked operator key is replaced, and a re-founding per change would ship a new release per change.

**Where the first list comes from.**
1. **(2a) A genesis `ContextParams` member.** Chosen: decision 2.
2. **(2b) No genesis value, with the first `SetNodeList` producing record 1.** Rejected: the context exists with no list until a governance round runs, and a joiner before that round reads no list in the parameters.
3. **(2c) The running context reads the bootstrap set from the pointer its own host build carries.** Rejected: at founding no pointer exists, and the context's publication targets would depend on its host's SDK version.
4. **(2d) Every bootstrap URL is a list entry, and the running context publishes to entries only.** Rejected: dropping an entry that an older release names as a bootstrap URL strands that release's first-launch parties.

**How the first operators create identities.**
1. **(3a) `create` accepts an identity that names its own nodes.** Chosen: decision 3.
2. **(3b) A founding-only mode of `create` that takes URLs for the inception alone.** Rejected: the operators' later events still have to reach the bootstrap nodes, so it is decision 3 plus a second mode.
3. **(3c) A production `NodeNetwork` built from a pointer the founder supplies at run time.** Rejected: `03-identity.md` §3.10.10 makes `NodeNetwork::new(storage, client)` take no URL, no list and no pointer, and at founding the pointer's `genesis_hash` does not exist.
4. **(3d) Founding on a `testing`-feature build.** Rejected: the root `AGENTS.md` rule "No dev/test-only stand-ins in production" forbids it, and the founding identities stay in production.
5. **(3e) Operators created under a predecessor node-list network.** Not available for a first founding, which has no predecessor; it remains the path for replacing an operator ("Operator changes" of §9.6.3).
6. **(3f) Lift the refusal entirely when no list is held.** Rejected: an empty publication set means keys for an event no party can read, which is the reason `09-security-model.md` §9.7.4.2 "The rules" gives for the refusal.

**The pointer's value.**
1. **(4a) The pointer admits absence, and a release gate refuses a release without one.** Chosen: decision 4.
2. **(4b) The constant and every reader of it land only in the founding change.** Rejected as circular: the founding runs `create` and `add_host_key`, so that code has to be on main before the change the founding feeds.
3. **(4c) A cargo feature that compiles a pointer-less build for founders only.** Rejected: a second shipped build configuration and two construction patterns for one type, which the root `AGENTS.md` rule "Agent-first API design" forbids; decision 4's release gate gives releases the same guarantee.
4. **(4d) The pointer from run-time configuration.** Rejected by `03-identity.md` §3.10.10, as for 3c.
5. **(4e) The pointer fetched from a domain over HTTPS.** Rejected by Alec's ruling "No dns period except for the already built interop to host contexts at domains."

## Decision

1. **The operators' approvals decide which list a client accepts, and governance orders and records each change** (`09-security-model.md` §9.6.3, "The list and its change"). The list in force is the `node_list` field of the node-list context's governance state, `{entries, bootstrap}`. The governance action `SetNodeList { sequence, entries, bootstrap }` replaces it whole. Each operator's member client displays the sequence, the entries and the bootstrap URLs on the device that holds the operator's `#active` key, signs `approval_digest` after the person confirms, and posts the `list_approval` sealed under its join-time key at the head route. The running context executes the action only in a Commit later than the Commit that recorded it, only when the governance model approved it, `sequence` is one higher than the list in force, and it holds approvals from at least `operator_threshold` distinct operators. The executing Commit carries a `NodeListApproved` leaf with those approvals, and every member checks them (`07-trust-validation-and-capabilities.md` §7.3.1.1). A client accepts a record only when at least `operator_threshold` of its `list_approval`s verify under `#active` keys `Current` at the client's adopted state, and the host `record_sig`s step 2 already required verify beside them. A host computer's signature alone therefore produces no acceptable record, and no governance outcome produces one that the operators did not sign.
2. **The first list is a genesis parameter.** The `ContextParams` member `node_list` holds `null` for every context except a node-list context (`05-contexts.md` §5.12.3.5). The running context publishes record 1 at its `Found` start, once it holds `operator_threshold` approvals of the genesis list, to every bootstrap URL and every entry.
3. **`create` accepts an identity that names its own nodes** (`03-identity.md` §3.10.5, §3.10.10; `09-security-model.md` §9.7.4.2 "The rules"). `IdentityConfig` gains the required field `own_nodes`, which may be empty. An inception's publication set is `own_nodes` together with the fallback set, and `create` publishes the inception there and then a service record whose `SCPNode` entries are `own_nodes`, so every later event, KeyPackage set and service record reaches the same nodes. Only the inception's refusal changes: a reveal-authorized event is still refused when no list is held. While no list is held, the probe is a non-retained PUBLISH with a 60-second `blob_ttl` at a routing id drawn from the CSPRNG and a QUERY there, and it proves reachability from the creator's network position only.
4. **The pointer admits absence** (`09-security-model.md` §9.6.4). A build that carries no pointer fetches no list and holds none, which is the state `18-addressability-and-deployment.md` §18.5.1 defines for a first-launch party that reaches no bootstrap node. An SDK release carries a pointer. Its `bootstrap` equals the genesis bootstrap set. Its `min_list_sequence` is the sequence a member client of the node-list context verified on the chain, never a value read from a record a node served. Its `genesis_hash` changes only with a re-founding entry in the founding runbook. No client sequence bound is needed: every acceptable record carries `#active` approvals over its own `sequence`, a `Compromised` mark makes that record fail step 2, and step 3 then drops the record and its floor.
5. **Bootstrap URLs are public address literals, and the genesis bootstrap set is fixed** (`09-security-model.md` §9.6.3, "The record"). Every first launch dials a bootstrap URL before it holds any signed record, so a host name there would make every first launch depend on DNS. A public address literal is an address literal that the Endpoint refusal of ADR-004, the SCP native relay protocol, judged by `check_global` with no NAT64 network-specific prefix, does not refuse; a list entry names no local address literal, and a host name in an entry goes to the dial-time address rule of `09-security-model.md` §9.13. A `SetNodeList` whose `bootstrap` omits a genesis bootstrap URL is refused, and a client refuses a record whose bootstrap URLs omit one of the pointer's. A bootstrap URL added after genesis serves as a fetch source through the held record, and a later `SetNodeList` can drop it, because governance state holds the URLs and a rule that forbade removal would make permanent every URL a key thief added. `09-security-model.md` §9.13 admits `ws://` for the pointer's bootstrap URLs and for the URLs of an accepted record.
6. **The caps follow from the governance action's size.** `MAX_NODE_URL_BYTES` is 128, `MAX_NODE_LIST_ENTRIES` is 16 and `MAX_BOOTSTRAP_NODES` is 15 (`09-security-model.md` §9.18.17), so a `SetNodeList` at the largest sequence with 16 entries and 15 bootstrap URLs of 128 bytes takes 8,100 bytes of the 8,192 that `MAX_GOVERNANCE_ACTION_BYTES` allows. A list holds at least `FIRST_CONTACT_FLOOR` entries and at least one bootstrap URL.
7. **Bootstrap nodes serve the operators' logs.** A resolver resolving an operator of the node-list context also queries every bootstrap URL of the pointer and of the held record, and those nodes count toward neither the first-contact floor nor the fallback set (`03-identity.md` §3.10.2). Each operator names every bootstrap URL as an `SCPNode` entry of its service record, so its events and the context's address record reach the bootstrap nodes. A running context's start check 2 resolves its leaf operator through its host SDK instance's `IdentityBackend` from at least three nodes, each read to exhaustion, and the host's own node store counts as none of the three (`05-contexts.md` §5.16.2).
8. **An `#active` rotation carries a duty for every context** (`05-contexts.md` §5.16.5, "Host assignment"). A rotation or a compromise mark voids every host assignment the old `#active` key signed, because a signature carries no time. The operator then signs a new host assignment with the new key for every context it operates, and each running context appends it in a host-change record. In the node-list context the operator also signs a new `list_approval` of the list in force, and the running context re-signs the record at the same `sequence` with no governance Commit.

## Consequences

- Limn founds the node-list context with one operator identity and `operator_threshold` 1; the protocol text takes any operator set and any governance model.
- Who runs the bootstrap nodes and how many run at founding are operating choices. The founding runbook leaves how many nodes run, and what happens if the operator stops, for the founder to fill in at the ceremony.
- Any party can found its own node-list context from the public source on a build with no pointer, and a pointer-less build is an honest absent state, not a stand-in.
- A genesis bootstrap set of 15 URLs leaves no room for a URL added later, and changing the genesis set means re-founding the context.

## Acceptance criteria

The stories that implement this record, in `.docs/prds/main.json`:

- SCP-408, `create` with own nodes (decision 3).
- SCP-409, the optional release pointer and the release gate (decisions 4 and 7).
- SCP-410, the `node_list` genesis member and governance-state field (decisions 2, 5 and 6).
- SCP-411, `SetNodeList`, its approvals and its leaf (decisions 1, 5 and 6).
- SCP-412, the producer that builds, signs and publishes each record (decisions 1, 2 and 8).
- SCP-413, the pointer's value, set from the founding ceremony (decision 4).
- SCP-414, accepting a node-list record by its operators' approvals and its bootstrap rules (decisions 1 and 5).

RCTX-019, recording a host change and replacing the context leaf, in `.docs/prds/running-context.json`, carries decision 8's duty for every context.
