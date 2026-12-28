# Runbook: founding the node-list context

**Scope.** This runbook founds the node-list context whose genesis hash an SDK release carries in `NODE_LIST_POINTER`, and records each later re-founding. ADR-072, founding the node-list context and changing its list (`.docs/adrs/ADR-072-node-list-founding.md`), states why each step runs as it does, and `09-security-model.md` §9.6.3 and §9.6.4 state the rules each step meets. Limn runs the founding with one operator identity, O, and an `operator_threshold` of 1. The protocol takes any operator set, so a founder with more operators runs steps 1 and 2 once per operator and collects one approval per operator in step 5.

Every step runs on production code: no step uses `NodeNetwork::with_pointer`, the `testing` feature, a backend the caller supplies, or a placeholder value.

## Inputs the founder fills in at the ceremony

The founder writes each value below at the ceremony, before step 0. No part of the SDK, the specs or the stories decides either value.

- **How many nodes Limn runs at founding:** ______. At least three, the first-contact floor (`FIRST_CONTACT_FLOOR`, `09-security-model.md` §9.18.17); the founding design recommends five.
- **What happens if the operator stops:** ______. The last list stays valid and anyone may re-found, under the tenet "The protocol requires no operator; it survives Limn shutting down"; no code reads the answer.

## Steps

0. **Start the bootstrap nodes.** Limn starts the number of `scp-node` servers the first input names, at `ws://` URLs B1 to Bk whose hosts are public address literals (`09-security-model.md` §9.6.3, "The record"): an address literal that `check_global` in `crates/scp-protocol/src/node/address.rs` does not refuse. Each URL is in canonical form, ends in `/scp/v1`, and is at most `MAX_NODE_URL_BYTES` (128) bytes. k is at most `MAX_BOOTSTRAP_NODES` (15), and B1 to Bk become the genesis bootstrap set, which no later act changes. A node needs no identity and holds no key.
1. **Create the operator identity.** O runs a computer SDK build whose `NODE_LIST_POINTER` is absent and calls `create` with an `IdentityConfig` whose `own_nodes` is B1 to Bk (`03-identity.md` §3.10.10). `create` probes B1 to Bk with a non-retained PUBLISH and a QUERY (`09-security-model.md` §9.7.4.2, "The publication probe"), generates the keys, publishes the inception to B1 to Bk, and publishes a service record whose `SCPNode` entries are B1 to Bk. The founder records O's identifier under "Founder identifiers" below.
2. **List O's host key.** O's host computer generates a host key for O, and O runs `add_host_key`. The `KeyState` reaches B1 to Bk through O's publication set.
3. **Build and sign the genesis.** O builds a genesis with one operator, O, `operator_threshold` 1, `SingleAdmin` governance under O, and a `ContextParams` member `node_list` of `{entries: E, bootstrap: [B1 … Bk]}`, where E holds from `FIRST_CONTACT_FLOOR` (3) to `MAX_NODE_LIST_ENTRIES` (16) node URLs, none of whose hosts is a local address literal (`05-contexts.md` §5.12.3.5). O supplies the member through the SDK create call, `context_create` (`contextCreate` in TypeScript, Swift and Kotlin), with explicit params and no `template_id`, in the create params member `node_list` (`nodeList`) (`.docs/standards/sdk-common.md` §A node list in the create params). O signs the genesis, and `create_context` starts the running context in `Found` mode.
4. **Found start.** The running context resolves O through its host SDK instance's `IdentityBackend` from B1 to Bk, each read to exhaustion, and the host's own node store counts as none of the three nodes start check 2 needs (`05-contexts.md` §5.16.2, "Start"). The running context founds the MLS group and publishes its address record to B1 to Bk.
5. **Approve and publish record 1.** O's member client displays sequence 1, the entries E and the bootstrap URLs B1 to Bk on the device that holds O's `#active` key. After O confirms, it signs the `list_approval` and posts it to the running context. The running context host-signs record 1 and publishes it to every URL of B1 to Bk and E (`09-security-model.md` §9.6.3, "The list and its change").
6. **Compare the genesis hash and set the pointer.** The founding device displays the node-list context's `genesis_hash`. The founding change sets `NODE_LIST_POINTER` to `{genesis_hash, bootstrap: [B1 … Bk], min_list_sequence: 1}` and adds record 1's bytes as a fixture. Its test pins O's identifier and recomputes `genesis_hash` from the fixture. The founder compares the hash the founding device displayed with the constant in the change, byte for byte, and the pull request body records that comparison. The founder does not merge the change when the two differ.
7. **Check a first launch.** A party on the release that carries the pointer fetches record 1 over `ws://` from B1 to Bk, checks the commitment, resolves O from B1 to Bk, verifies O's approval and the host signatures, and adopts E (`09-security-model.md` §9.6.3, "The acceptance procedure").

## After an `#active` rotation

When O later runs `rotate_active`, for a routine rotation or after a compromise, O signs a new host assignment and a new `list_approval` of the list in force with the new `#active` key. The running context appends the assignment in a host-change record and republishes the current record, re-signed at the same `sequence` (`05-contexts.md` §5.16.5, "Host assignment"; `09-security-model.md` §9.6.3, "The operators' duty"). Until O does both, clients drop the record, because the rotation voids the assignment and the approval the old key signed.

## What the bootstrap nodes keep

Every bootstrap node keeps O's key-event log, O's KeyPackage sets and the current node-list record. A first-launch party reads the operators and the record only from the bootstrap nodes (`09-security-model.md` §9.6.3, step 2), and a node may stop holding a record on its operator's terms, so Limn configures each bootstrap node it runs to hold those records and not evict them for other routing ids' records. When every bootstrap node drops them, no first-launch party can accept a record.

## Founder identifiers

The founder writes O's identifier here at step 1, in its 56-byte text form (`03-identity.md` §3.1). The founding change's test pins exactly the identifiers this section lists.

- O: ______

## Re-founding entries

A later change to the pointer's `genesis_hash` adds one entry here, and the release gate refuses a release whose `genesis_hash` differs from the previous release's when no entry names both values. Re-founding is the only way to replace an operator or change the genesis bootstrap set (`09-security-model.md` §9.6.3, "Operator changes"). Each entry is one line in this form, with each hash in lowercase hexadecimal:

```
- YYYY-MM-DD: genesis_hash <old 64 hex characters> -> <new 64 hex characters>; reason: <one sentence>
```

No entry exists yet.
