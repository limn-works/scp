/**
 * Type-level tests for shared type definitions.
 *
 * These tests verify that the type definitions compile correctly and
 * can be instantiated with valid data. They serve as compile-time
 * verification rather than runtime tests.
 */

import { describe, expect, it } from "bun:test";
import { GovernanceError, UnknownGovernanceOutcomeError, ValidationError } from "../src/errors";
import { __constructScpWithNativeForTests, type SCP } from "../src/scp";
import type {
  AddressResolution,
  Checkpoint,
  ContextParams,
  DIDDocument,
  Event,
  EventClaim,
  GovernanceActionResult,
  GovernancePolicy,
  MemberRole,
  Message,
  OutletDefinition,
  OutletRegistrationRule,
  ParticipationFact,
  ParticipationProfile,
  ParticipationThreshold,
  Proof,
  ProposalStatus,
  RejectionReason,
  RequireParticipation,
  ResolutionPath,
  SiteConfig,
  TransportStatus,
  TrustLevel,
  UcanToken,
} from "../src/types";
import {
  BUILT_IN_ROLES,
  Capabilities,
  checkProposalResponse,
  encodeOutletRegistrationPolicy,
  governanceActionResultFromBridge,
  memberRoleFromBridge,
  outletCall,
  outletQuery,
  proposalStatusFromBridge,
  rejectionReasonFromBridge,
  validateAdmission,
  validateBroadcastKeyHex,
  validateSiteConfig,
} from "../src/types";
import { mockContext } from "./mock-bridge";

describe("Capability strings", () => {
  it("exposes canonical outlet capability constants", () => {
    expect(Capabilities.OUTLET_QUERY_ALL).toBe("outlet:query:*");
    expect(Capabilities.OUTLET_CALL_ALL).toBe("outlet:call:*");
    expect(Capabilities.OUTLET_REGISTER).toBe("outlet:register");
    expect(Capabilities.OUTLET_INTERFACE).toBe("outlet:interface");
    expect(Capabilities.MESSAGES_READ).toBe("messages:read");
    expect(Capabilities.MESSAGES_WRITE).toBe("messages:write");
  });

  it("builds parameterised outlet:call capability strings", () => {
    expect(outletCall("calculator")).toBe("outlet:call:calculator");
  });

  it("builds parameterised outlet:query capability strings", () => {
    expect(outletQuery("calculator")).toBe("outlet:query:calculator");
  });
});

describe("type definitions", () => {
  it("EventClaim requires the head the caller supplies", () => {
    const inclusion: EventClaim = {
      type: "inclusion",
      leafIndex: 0,
      treeSize: 1,
      root: "ab".repeat(32),
    };
    const absence: EventClaim = {
      type: "absence",
      event: "97",
      treeSize: 1,
      root: "ab".repeat(32),
    };
    // @ts-expect-error `root` is required: the verifier never takes the prover's root (ADR-011 criterion 5).
    const rootless: EventClaim = { type: "inclusion", leafIndex: 0, treeSize: 1 };
    // @ts-expect-error `treeSize` is required.
    const sizeless: EventClaim = { type: "absence", event: "97", root: "ab".repeat(32) };
    const indexed: EventClaim = {
      type: "absence",
      // @ts-expect-error an absence claim names event bytes, not a leaf index.
      leafIndex: 0,
      treeSize: 1,
      root: "ab".repeat(32),
    };
    expect([inclusion, absence, rootless, sizeless, indexed]).toHaveLength(5);
  });

  it("ContextParams has required ceiling field", () => {
    const params: ContextParams = {
      ceiling: ["messages:read", "messages:write"],
      governance: { model: "single_admin" },
      epochRetention: 8,
      outletRegistrationPolicy: { rules: [] },
    };
    expect(params.ceiling).toHaveLength(2);
  });

  it("ContextParams rejects an omitted ceiling at compile time", () => {
    // Type-level: the typecheck fails if `ceiling` becomes optional again,
    // because the directive below would then be unused. The real-addon test
    // in real-napi.test.ts checks the runtime rejection.
    // @ts-expect-error `ceiling` is required (construction.md M2).
    const params: ContextParams = {
      mode: "Encrypted",
      governance: { model: "single_admin" },
      epochRetention: 8,
      outletRegistrationPolicy: { rules: [] },
    };
    expect(params.ceiling).toBeUndefined();
  });

  it("ContextParams rejects an omitted governance policy at compile time", () => {
    // Type-level, as above: governance is a required choice with no default
    // (construction.md, spec 05 §5.13.3).
    // @ts-expect-error `governance` is required.
    const params: ContextParams = { ceiling: ["messages:read"] };
    expect(params.governance).toBeUndefined();
  });

  it("GovernancePolicy threshold requires every field at compile time", () => {
    const policy: GovernancePolicy = {
      model: "threshold",
      signers: ["did:dht:a"],
      threshold: 1,
      votingWindowSecs: 86_400,
    };
    expect(policy.model).toBe("threshold");
    // @ts-expect-error a threshold policy without its voting window is refused.
    const missing: GovernancePolicy = { model: "threshold", signers: ["did:dht:a"], threshold: 1 };
    expect(missing.model).toBe("threshold");
  });

  it("ContextParams accepts all optional fields", () => {
    const params: ContextParams = {
      ceiling: ["messages:read"],
      ttlSeconds: 300,
      memoryScope: "ephemeral",
      governance: { model: "single_admin" },
      epochRetention: 8,
      outletRegistrationPolicy: { rules: [] },
      mode: "Encrypted",
      ceilingPolicy: "immutable",
    };
    expect(params.ttlSeconds).toBe(300);
    expect(params.memoryScope).toBe("ephemeral");
  });

  it("Message has all required fields", () => {
    const msg: Message = {
      senderDid: "did:dht:z6MkTest",
      content: "hello",
      timestamp: Date.now() / 1000,
      sequence: 1,
      contextId: "ctx-test",
    };
    expect(msg.senderDid).toBe("did:dht:z6MkTest");
  });

  it("DIDDocument has all required fields", () => {
    const doc: DIDDocument = {
      id: "did:dht:z6MkTest",
      verificationMethods: [
        {
          id: "did:dht:z6MkTest#key-0",
          type: "Ed25519VerificationKey2020",
          controller: "did:dht:z6MkTest",
          publicKeyMultibase: "z6Mk...",
        },
      ],
      authentication: ["did:dht:z6MkTest#key-0"],
      assertionMethods: [],
      alsoKnownAs: [],
      serviceEndpoints: [],
      hasAgentKey: false,
    };
    expect(doc.verificationMethods).toHaveLength(1);
  });

  it("OutletDefinition has all required fields", () => {
    const def: OutletDefinition = {
      name: "calculator",
      description: "Simple calculator",
      kind: "Action",
      readsContext: new Set(),
      declaredCapabilities: [],
      messageCatalog: [],
      implementationHash: new Uint8Array(32).fill(0xab),
      inputSchema: { type: "object" },
      outputSchema: { type: "object" },
      operator: "did:dht:z6MkTest",
    };
    expect(def.name).toBe("calculator");
    expect(def.kind).toBe("Action");
  });

  it("UcanToken has all required fields", () => {
    const token: UcanToken = {
      id: "ucan-123",
      encoded: "eyJ...",
      issuer: "did:dht:z6MkIssuer",
      audience: "did:dht:z6MkAudience",
      capabilities: ["messages:read"],
    };
    expect(token.capabilities).toHaveLength(1);
  });

  it("TransportStatus represents connected state", () => {
    const status: TransportStatus = {
      connected: true,
      relayUrl: "wss://relay.example.com",
      latencyMs: 42,
    };
    expect(status.connected).toBe(true);
  });

  it("TransportStatus represents disconnected state", () => {
    const status: TransportStatus = {
      connected: false,
      relayUrl: null,
      latencyMs: null,
    };
    expect(status.connected).toBe(false);
  });

  it("Event has all required fields", () => {
    const event: Event = {
      eventType: "MessageSent",
      actorDid: "did:dht:z6MkTest",
      timestamp: Date.now() / 1000,
      payload: { content: "hello" },
      sequence: 1,
    };
    expect(event.eventType).toBe("MessageSent");
  });

  it("Proof has all required fields", () => {
    const proof: Proof = {
      verified: true,
      proofType: "inclusion",
      details: { path: [] },
    };
    expect(proof.verified).toBe(true);
  });

  // -- Address Resolution types (§22.2.1, §22.7) ---------------------------

  it("TrustLevel accepts all simple variants", () => {
    const levels: TrustLevel[] = [
      { kind: "DirectExchange" },
      { kind: "LocalPetname" },
      { kind: "DomainVerified" },
      { kind: "AttestationVerified" },
      { kind: "HandleRegistryVerified" },
    ];
    expect(levels).toHaveLength(5);
  });

  it("TrustLevel MultiLayerCorroborated carries sources", () => {
    const level: TrustLevel = {
      kind: "MultiLayerCorroborated",
      sources: [
        { layer: "Petname", source: "local", sourceId: null, resolvedAt: 1700000000 },
        { layer: "Domain", source: "example.com", sourceId: null, resolvedAt: 1700000000 },
      ],
    };
    expect(level.kind).toBe("MultiLayerCorroborated");
    if (level.kind === "MultiLayerCorroborated") {
      expect(level.sources).toHaveLength(2);
    }
  });

  it("ResolutionPath has all required fields", () => {
    const path: ResolutionPath = {
      layer: "HandleRegistry",
      source: "cooking-community",
      sourceId: "ctx-disc-1",
      resolvedAt: 1700000000,
    };
    expect(path.layer).toBe("HandleRegistry");
    expect(path.source).toBe("cooking-community");
    expect(path.sourceId).toBe("ctx-disc-1");
    expect(path.resolvedAt).toBe(1700000000);
  });

  it("ResolutionPath allows null sourceId", () => {
    const path: ResolutionPath = {
      layer: "Domain",
      source: "dht",
      sourceId: null,
      resolvedAt: 1700000000,
    };
    expect(path.sourceId).toBeNull();
  });

  it("AddressResolution Identity variant has all fields", () => {
    const resolution: AddressResolution = {
      type: "Identity",
      did: "did:dht:z6MkAlice",
      trustLevel: { kind: "HandleRegistryVerified" },
      resolutionPath: {
        layer: "HandleRegistry",
        source: "cooking-community",
        sourceId: "ctx-disc-1",
        resolvedAt: 1700000000,
      },
    };
    expect(resolution.type).toBe("Identity");
    if (resolution.type === "Identity") {
      expect(resolution.did).toBe("did:dht:z6MkAlice");
      expect(resolution.trustLevel.kind).toBe("HandleRegistryVerified");
      expect(resolution.resolutionPath.layer).toBe("HandleRegistry");
    }
  });

  it("AddressResolution Context variant has all fields", () => {
    const resolution: AddressResolution = {
      type: "Context",
      contextId: "a1b2c3d4e5f6",
      relayUrls: ["wss://relay.example.com/scp/v1"],
      mode: "broadcast",
      trustLevel: { kind: "DomainVerified" },
      resolutionPath: {
        layer: "Domain",
        source: "dht",
        sourceId: null,
        resolvedAt: 1700000000,
      },
    };
    expect(resolution.type).toBe("Context");
    if (resolution.type === "Context") {
      expect(resolution.contextId).toBe("a1b2c3d4e5f6");
      expect(resolution.relayUrls).toEqual(["wss://relay.example.com/scp/v1"]);
      expect(resolution.mode).toBe("broadcast");
      expect(resolution.trustLevel.kind).toBe("DomainVerified");
      expect(resolution.resolutionPath.layer).toBe("Domain");
    }
  });

  it("AddressResolution Context variant allows null mode", () => {
    const resolution: AddressResolution = {
      type: "Context",
      contextId: "deadbeef",
      relayUrls: [],
      mode: null,
      trustLevel: { kind: "HandleRegistryVerified" },
      resolutionPath: {
        layer: "HandleRegistry",
        source: "handle_registry",
        sourceId: "disc-ctx-1",
        resolvedAt: 1700000000,
      },
    };
    if (resolution.type === "Context") {
      expect(resolution.mode).toBeNull();
    }
  });

  // -- Participation types (§7.3.2.1, SCP-BA-004) ----------------------------

  it("ParticipationFact accepts all 7 variants", () => {
    const facts: ParticipationFact[] = [
      "ParticipationDuration",
      "GovernanceActionsAgainst",
      "GovernanceActionsBy",
      "OutletInvocationCount",
      "ContextCreationCount",
      "RoleProgressionCount",
      "AttestationCount",
    ];
    expect(facts).toHaveLength(7);
  });

  it("ParticipationThreshold accepts all 5 operator variants", () => {
    const thresholds: ParticipationThreshold[] = [
      { GreaterThan: 10 },
      { LessThan: 5 },
      { AtLeast: 100 },
      { AtMost: 50 },
      { Equals: 42 },
    ];
    expect(thresholds).toHaveLength(5);
  });

  it("ParticipationProfile has all required fields", () => {
    const profile: ParticipationProfile = {
      subjectDid: "did:dht:z6MkAlice",
      participationDurationSecs: 3600,
      governanceActionsAgainst: 2,
      governanceActionsBy: 5,
      outletInvocationCount: 10,
      outletInvocationCountAnchored: false,
      contextCreationCount: 3,
      roleProgressionCount: 1,
      attestationCount: 7,
      updatedAt: 1700000000,
      eventLogRoot: new Array(32).fill(0),
      signerPublicKey: new Array(32).fill(1),
      signature: new Array(64).fill(2),
    };
    expect(profile.subjectDid).toBe("did:dht:z6MkAlice");
    expect(profile.participationDurationSecs).toBe(3600);
    expect(profile.governanceActionsAgainst).toBe(2);
    expect(profile.governanceActionsBy).toBe(5);
    expect(profile.outletInvocationCount).toBe(10);
    expect(profile.outletInvocationCountAnchored).toBe(false);
    expect(profile.contextCreationCount).toBe(3);
    expect(profile.roleProgressionCount).toBe(1);
    expect(profile.attestationCount).toBe(7);
    expect(profile.updatedAt).toBe(1700000000);
    expect(profile.eventLogRoot).toHaveLength(32);
    expect(profile.signerPublicKey).toHaveLength(32);
    expect(profile.signature).toHaveLength(64);
  });

  it("RequireParticipation has all required fields", () => {
    const requirement: RequireParticipation = {
      fact: "ParticipationDuration",
      threshold: { AtLeast: 100 },
      maxAgeSecs: 3600,
      minContexts: 1,
    };
    expect(requirement.fact).toBe("ParticipationDuration");
    expect(requirement.maxAgeSecs).toBe(3600);
    expect(requirement.minContexts).toBe(1);
  });

  it("RequireParticipation with GreaterThan threshold", () => {
    const requirement: RequireParticipation = {
      fact: "OutletInvocationCount",
      threshold: { GreaterThan: 50 },
      maxAgeSecs: 7200,
      minContexts: 3,
    };
    expect(requirement.fact).toBe("OutletInvocationCount");
    expect(requirement.maxAgeSecs).toBe(7200);
    expect(requirement.minContexts).toBe(3);
  });

  // -- SiteConfig types (§18.11.12) -----------------------------------------

  it("SiteConfig with only hostname (defaults)", () => {
    const config: SiteConfig = {
      hostname: "mysite.example.com",
    };
    expect(config.hostname).toBe("mysite.example.com");
    expect(config.indexPath).toBeUndefined();
    expect(config.maxAssetsPerDeploy).toBeUndefined();
    expect(config.maxDeploySizeBytes).toBeUndefined();
    expect(config.deployRetentionCount).toBeUndefined();
    expect(config.cspOverride).toBeUndefined();
  });

  it("SiteConfig with all fields", () => {
    const config: SiteConfig = {
      hostname: "cdn.example.com",
      indexPath: "/home.html",
      maxAssetsPerDeploy: 5000,
      maxDeploySizeBytes: 268435456,
      deployRetentionCount: 4,
      cspOverride: "default-src 'self'",
    };
    expect(config.hostname).toBe("cdn.example.com");
    expect(config.indexPath).toBe("/home.html");
    expect(config.maxAssetsPerDeploy).toBe(5000);
    expect(config.maxDeploySizeBytes).toBe(268435456);
    expect(config.deployRetentionCount).toBe(4);
    expect(config.cspOverride).toBe("default-src 'self'");
  });

  it("Checkpoint is a flat always-signed shape with a required signature", () => {
    // The NAPI runtime signs the checkpoint in-process, so the
    // SDK surface is a flat checkpoint carrying a required hex `signature` —
    // matching the Python (`SignedCheckpoint`), Swift, and Kotlin SDKs. The
    // field set (contextId, senderDid, merkleRoot, eventCount, epoch,
    // timestamp, signature) mirrors those SDKs.
    const checkpoint: Checkpoint = {
      contextId: "ctx-test",
      senderDid: "did:dht:z6MkTest",
      merkleRoot: "deadbeef",
      eventCount: 3,
      epoch: 7,
      timestamp: 1700000000,
      signature: "a".repeat(128),
    };
    expect(checkpoint.contextId).toBe("ctx-test");
    expect(checkpoint.senderDid).toBe("did:dht:z6MkTest");
    expect(checkpoint.merkleRoot).toBe("deadbeef");
    expect(checkpoint.eventCount).toBe(3);
    expect(checkpoint.epoch).toBe(7);
    expect(checkpoint.timestamp).toBe(1700000000);
    expect(checkpoint.signature).toMatch(/^[0-9a-f]{128}$/);
  });
});

// ---------------------------------------------------------------------------
// SiteConfig validation
// ---------------------------------------------------------------------------

describe("validateSiteConfig", () => {
  it("accepts valid config with hostname only", () => {
    expect(() => validateSiteConfig({ hostname: "example.com" })).not.toThrow();
  });

  it("accepts valid config with all fields", () => {
    expect(() =>
      validateSiteConfig({
        hostname: "cdn.example.com",
        indexPath: "/home.html",
        maxAssetsPerDeploy: 5000,
        maxDeploySizeBytes: 268435456,
        deployRetentionCount: 4,
        cspOverride: "default-src 'self'",
      }),
    ).not.toThrow();
  });

  it("rejects empty hostname", () => {
    expect(() => validateSiteConfig({ hostname: "" })).toThrow("hostname must not be empty");
  });

  it("rejects hostname exceeding 253 characters", () => {
    const longHostname = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(63)}.e`;
    expect(() => validateSiteConfig({ hostname: longHostname })).toThrow(
      "hostname exceeds 253 characters",
    );
  });

  it("rejects hostname label with invalid characters", () => {
    expect(() => validateSiteConfig({ hostname: "bad_host.com" })).toThrow(
      "hostname label contains invalid characters",
    );
  });

  it("rejects hostname label starting with hyphen", () => {
    expect(() => validateSiteConfig({ hostname: "-bad.com" })).toThrow(
      "hostname label starts or ends with '-'",
    );
  });

  it("rejects hostname label ending with hyphen", () => {
    expect(() => validateSiteConfig({ hostname: "bad-.com" })).toThrow(
      "hostname label starts or ends with '-'",
    );
  });

  it("accepts hostname with hyphens in middle", () => {
    expect(() => validateSiteConfig({ hostname: "my-site.example.com" })).not.toThrow();
  });

  it("accepts single-label hostname", () => {
    expect(() => validateSiteConfig({ hostname: "localhost" })).not.toThrow();
  });

  it("rejects deployRetentionCount of 0", () => {
    expect(() => validateSiteConfig({ hostname: "example.com", deployRetentionCount: 0 })).toThrow(
      "deployRetentionCount must be an integer between 1 and 8",
    );
  });

  it("rejects deployRetentionCount of 9", () => {
    expect(() => validateSiteConfig({ hostname: "example.com", deployRetentionCount: 9 })).toThrow(
      "deployRetentionCount must be an integer between 1 and 8",
    );
  });

  it("accepts deployRetentionCount of 1", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", deployRetentionCount: 1 }),
    ).not.toThrow();
  });

  it("accepts deployRetentionCount of 8", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", deployRetentionCount: 8 }),
    ).not.toThrow();
  });

  it("rejects CSP with unsafe-eval", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "script-src 'unsafe-eval'" }),
    ).toThrow("CSP must not contain 'unsafe-eval'");
  });

  it("rejects CSP with unsafe-inline", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "style-src 'unsafe-inline'" }),
    ).toThrow("CSP must not contain 'unsafe-inline'");
  });

  it("rejects CSP with unsafe-hashes", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "script-src 'unsafe-hashes'" }),
    ).toThrow("CSP must not contain 'unsafe-hashes'");
  });

  it("rejects CSP with bare wildcard", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "default-src *" }),
    ).toThrow("CSP must not contain bare wildcard '*'");
  });

  it("allows CSP with subdomain wildcard", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "default-src *.example.com" }),
    ).not.toThrow();
  });

  it("rejects CSP with data: source", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "img-src data:" }),
    ).toThrow("CSP must not contain 'data:' source");
  });

  it("rejects CSP with blob: source", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "worker-src blob:" }),
    ).toThrow("CSP must not contain 'blob:' source");
  });

  it("accepts valid CSP", () => {
    expect(() =>
      validateSiteConfig({
        hostname: "example.com",
        cspOverride: "default-src 'self'; script-src 'nonce-abc123'",
      }),
    ).not.toThrow();
  });

  it("rejects CSP with case-variant unsafe-eval", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", cspOverride: "script-src 'Unsafe-Eval'" }),
    ).toThrow("CSP must not contain 'unsafe-eval'");
  });

  it("rejects maxAssetsPerDeploy of 0", () => {
    expect(() => validateSiteConfig({ hostname: "example.com", maxAssetsPerDeploy: 0 })).toThrow(
      "maxAssetsPerDeploy must be a positive integer",
    );
  });

  it("rejects maxDeploySizeBytes of -1", () => {
    expect(() => validateSiteConfig({ hostname: "example.com", maxDeploySizeBytes: -1 })).toThrow(
      "maxDeploySizeBytes must be a positive integer",
    );
  });

  it("accepts maxAssetsPerDeploy of 1", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", maxAssetsPerDeploy: 1 }),
    ).not.toThrow();
  });

  it("accepts maxDeploySizeBytes of 1", () => {
    expect(() =>
      validateSiteConfig({ hostname: "example.com", maxDeploySizeBytes: 1 }),
    ).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// Admission validation
// ---------------------------------------------------------------------------

describe("validateAdmission", () => {
  it("accepts Open", () => {
    expect(() => validateAdmission("Open")).not.toThrow();
  });

  it("accepts Gated", () => {
    expect(() => validateAdmission("Gated")).not.toThrow();
  });

  it("accepts lowercase open", () => {
    expect(() => validateAdmission("open")).not.toThrow();
  });

  it("accepts lowercase gated", () => {
    expect(() => validateAdmission("gated")).not.toThrow();
  });

  it("rejects invalid admission", () => {
    expect(() => validateAdmission("closed")).toThrow("admission must be");
  });

  it("rejects empty admission", () => {
    expect(() => validateAdmission("")).toThrow("admission must be");
  });
});

// ---------------------------------------------------------------------------
// BroadcastKeyHex validation
// ---------------------------------------------------------------------------

describe("validateBroadcastKeyHex", () => {
  it("accepts valid 64-char hex string", () => {
    expect(() => validateBroadcastKeyHex("ab".repeat(32))).not.toThrow();
  });

  it("accepts uppercase hex", () => {
    expect(() => validateBroadcastKeyHex("AB".repeat(32))).not.toThrow();
  });

  it("rejects too short", () => {
    expect(() => validateBroadcastKeyHex("abcd")).toThrow(
      "broadcastKeyHex must be exactly 64 hex characters",
    );
  });

  it("rejects too long", () => {
    expect(() => validateBroadcastKeyHex("ab".repeat(33))).toThrow(
      "broadcastKeyHex must be exactly 64 hex characters",
    );
  });

  it("rejects invalid characters", () => {
    expect(() => validateBroadcastKeyHex("zz".repeat(32))).toThrow(
      "broadcastKeyHex must be exactly 64 hex characters",
    );
  });

  it("rejects empty string", () => {
    expect(() => validateBroadcastKeyHex("")).toThrow(
      "broadcastKeyHex must be exactly 64 hex characters",
    );
  });
});

// Names every bridge emits, copied from the name functions in
// crates/scp-ffi/common/src/governance_result.rs. Listed here as literals so a
// test reads each name a bridge sends, not the list under test.
const RUST_ACTION_RESULT_NAMES = [
  "MemberAdded",
  "MemberRemoved",
  "RoleChanged",
  "OutletRegistered",
  "OutletRemoved",
  "CeilingModified",
  "ContextClosed",
  "TtlExtended",
  "PruningPolicyModified",
  "AdminTransferred",
  "SignerAdded",
  "SignerRemoved",
  "ThresholdModified",
  "ChildContextCreated",
  "OutletInterfaceEstablished",
  "MemberReset",
  "ConflictResolved",
  "ContextPromoted",
  "MemberSuspended",
  "AccessRevoked",
  "AccessRestored",
  "ContentKeysRotated",
  "GovernanceReconfigured",
  "SubscriberBanned",
  "SubscriberUnbanned",
  "Executed",
  "MigrationProposed",
  "MigrationCancelled",
  "ContextTombstoned",
];
const RUST_PROPOSAL_STATUS_NAMES = [
  "Pending",
  "Approved",
  "Rejected",
  "Expired",
  "Cancelled",
  "Invalidated",
];
const RUST_REJECTION_REASON_NAMES = [
  "AdminRejected",
  "MajorityRejected",
  "UnanimityBroken",
  "ApprovalImpossible",
  "InsufficientParticipation",
];

function expectGov11040(run: () => unknown, raw?: string): void {
  let caught: unknown;
  try {
    run();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(UnknownGovernanceOutcomeError);
  expect(caught).toBeInstanceOf(GovernanceError);
  const err = caught as UnknownGovernanceOutcomeError;
  expect(err.code).toBe("SCP-GOV-11040");
  if (raw !== undefined) {
    expect(err.rawOutcome).toBe(raw);
  }
}

describe("governance names from a bridge", () => {
  it("parses every action result name", () => {
    for (const name of RUST_ACTION_RESULT_NAMES) {
      expect(governanceActionResultFromBridge(name)).toBe(name as GovernanceActionResult);
    }
  });

  it("parses every proposal status name", () => {
    for (const name of RUST_PROPOSAL_STATUS_NAMES) {
      expect(proposalStatusFromBridge(name)).toBe(name as ProposalStatus);
    }
  });

  it("parses every rejection reason name", () => {
    for (const name of RUST_REJECTION_REASON_NAMES) {
      expect(rejectionReasonFromBridge(name)).toBe(name as RejectionReason);
    }
  });

  it("throws SCP-GOV-11040 for a name it does not carry", () => {
    for (const parse of [
      governanceActionResultFromBridge,
      proposalStatusFromBridge,
      rejectionReasonFromBridge,
    ]) {
      for (const raw of ["SomethingThisSdkDoesNotKnow", "", " Executed", "executed"]) {
        expectGov11040(() => parse(raw), raw);
      }
    }
  });
});

describe("checkProposalResponse", () => {
  it("returns a response whose names it knows", () => {
    for (const body of [
      { proposal_id: "ab", status: "Approved", execution_result: "RoleChanged" },
      { proposal_id: "ab", status: "Pending", execution_result: null },
      { status: "Rejected", reason: "UnanimityBroken", rejector: "did:dht:zA" },
      { status: "Invalidated", reason: "proposer removed" },
      { status: "Cancelled" },
    ]) {
      const raw = JSON.stringify(body);
      expect(checkProposalResponse(raw)).toBe(raw);
    }
  });

  it("throws SCP-GOV-11040 for a response it cannot read", () => {
    for (const raw of [
      JSON.stringify({ status: "Approved", execution_result: "SomethingNew" }),
      JSON.stringify({ status: "SomethingNew" }),
      JSON.stringify({ status: "Rejected", reason: "SomethingNew" }),
      JSON.stringify({ status: "Rejected" }),
      JSON.stringify({ status: "Invalidated" }),
      JSON.stringify({ execution_result: "Executed" }),
      JSON.stringify({ status: "Approved", execution_result: 7 }),
      "not json",
      "[]",
    ]) {
      expectGov11040(() => checkProposalResponse(raw));
    }
  });
});

describe("SCP governance wrappers", () => {
  const scpReturning = (method: string, raw: string): SCP =>
    __constructScpWithNativeForTests({ [method]: async () => raw });

  it("contextExecuteGovernanceAction returns a typed outcome", async () => {
    const scp = scpReturning("contextExecuteGovernanceAction", "MemberSuspended");
    expect(await scp.contextExecuteGovernanceAction(mockContext(scp), "ab")).toBe(
      "MemberSuspended",
    );
  });

  it("contextExecuteGovernanceAction throws SCP-GOV-11040 for an unknown outcome", async () => {
    const scp = scpReturning("contextExecuteGovernanceAction", "SomethingNew");
    const err = await scp
      .contextExecuteGovernanceAction(mockContext(scp), "ab")
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UnknownGovernanceOutcomeError);
    expect((err as UnknownGovernanceOutcomeError).code).toBe("SCP-GOV-11040");
  });

  it("propose, approve, reject, withdraw, and modify-requirements check every name", async () => {
    const ok = JSON.stringify({ status: "Pending" });
    const cases: [string, (scp: SCP) => Promise<string>, string][] = [
      [
        "contextGovernancePropose",
        (scp) => scp.contextGovernancePropose(mockContext(scp), "{}", "did:dht:zA"),
        JSON.stringify({ status: "Approved", execution_result: "SomethingNew" }),
      ],
      [
        "contextGovernanceApprove",
        (scp) => scp.contextGovernanceApprove(mockContext(scp), "ab", "did:dht:zA"),
        JSON.stringify({ status: "SomethingNew" }),
      ],
      [
        "contextGovernanceReject",
        (scp) => scp.contextGovernanceReject(mockContext(scp), "ab", "did:dht:zA"),
        JSON.stringify({ status: "SomethingNew" }),
      ],
      [
        "contextGovernanceWithdraw",
        (scp) => scp.contextGovernanceWithdraw(mockContext(scp), "ab", "did:dht:zA"),
        JSON.stringify({ status: "SomethingNew" }),
      ],
    ];
    for (const [method, call, bad] of cases) {
      const err = await call(scpReturning(method, bad)).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(UnknownGovernanceOutcomeError);
      expect((err as UnknownGovernanceOutcomeError).code).toBe("SCP-GOV-11040");
      expect(await call(scpReturning(method, ok))).toBe(ok);
    }
  });
});

describe("memberRoleFromBridge", () => {
  // The five names `RESERVED_ROLE_NAMES` in
  // `crates/scp-protocol/src/context/roles.rs` reserves, as bridges report them.
  const rustReservedRoleNames = ["admin", "moderator", "member", "observer", "author"];

  it("names author as a built-in role and subscriber as a custom one", () => {
    expect(memberRoleFromBridge("author")).toBe("Author");
    // A subscriber holds no role (spec 05 §5.6.1), so "subscriber" is an
    // ordinary custom role name.
    expect(memberRoleFromBridge("subscriber")).toEqual({ kind: "Custom", name: "subscriber" });
  });

  it("parses every reserved name to the built-in role of that name", () => {
    expect(rustReservedRoleNames.map(memberRoleFromBridge)).toEqual([...BUILT_IN_ROLES]);
  });

  it("reports a governance-defined role as Custom carrying its name", () => {
    const role: MemberRole = memberRoleFromBridge("night-shift-reviewer");
    expect(role).toEqual({ kind: "Custom", name: "night-shift-reviewer" });
  });

  it("throws SCP-GOV-11040 for a name that is neither built in nor a valid custom name", () => {
    for (const raw of ["Author", "My-role", "", "-lead", "a b", "x".repeat(65)]) {
      let err: unknown;
      try {
        memberRoleFromBridge(raw);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(UnknownGovernanceOutcomeError);
      expect((err as UnknownGovernanceOutcomeError).code).toBe("SCP-GOV-11040");
      expect((err as UnknownGovernanceOutcomeError).rawOutcome).toBe(raw);
    }
  });
});

describe("SCP.contextMemberRole", () => {
  const scpReturning = (raw: string | null): SCP =>
    __constructScpWithNativeForTests({ contextMemberRole: async () => raw });
  const roleFor = (raw: string | null) => {
    const scp = scpReturning(raw);
    return scp.contextMemberRole(mockContext(scp), "did:dht:zA");
  };

  it("returns the parsed role", async () => {
    expect(await roleFor("author")).toBe("Author");
    expect(await roleFor("subscriber")).toEqual({ kind: "Custom", name: "subscriber" });
    expect(await roleFor("night-shift-reviewer")).toEqual({
      kind: "Custom",
      name: "night-shift-reviewer",
    });
  });

  it("returns null for a non-member", async () => {
    expect(await roleFor(null)).toBeNull();
  });

  it("throws SCP-GOV-11040 for a malformed role name", async () => {
    const err = await roleFor("Admin").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UnknownGovernanceOutcomeError);
    expect((err as UnknownGovernanceOutcomeError).code).toBe("SCP-GOV-11040");
  });
});

describe("encodeOutletRegistrationPolicy", () => {
  const rule: OutletRegistrationRule = {
    requires: "Vote",
    changes: ["Add"],
    updatedFields: [],
    kinds: [],
    readsAny: ["event_log", "outlet_registry"],
    capabilitiesAny: [],
    priceAbove: { currency: "USD", amount: 18_446_744_073_709_551_615n },
    payeeDiffers: false,
    dynamicPrice: false,
    operatorNotIn: null,
  };

  it("writes the wire names, the reads_context bits and the amount's decimal string", () => {
    const [wire] = encodeOutletRegistrationPolicy({ rules: [rule] }).rules;
    expect(wire?.reads_any).toBe(0x02 | 0x08);
    expect(wire?.price_above).toEqual({ amount: "18446744073709551615", currency: "USD" });
    expect(Object.keys(wire ?? {})).toEqual([
      "capabilities_any",
      "changes",
      "dynamic_price",
      "kinds",
      "operator_not_in",
      "payee_differs",
      "price_above",
      "reads_any",
      "requires",
      "updated_fields",
    ]);
  });

  it("refuses an amount outside u64 and an unknown read area with SCP-VALID-7000", () => {
    const refused: OutletRegistrationRule[] = [
      { ...rule, priceAbove: { currency: "USD", amount: 18_446_744_073_709_551_616n } },
      { ...rule, priceAbove: { currency: "USD", amount: -1n } },
      { ...rule, priceAbove: { currency: "USD", amount: 1000 as unknown as bigint } },
      { ...rule, readsAny: ["messages", "inbox" as unknown as "messages"] },
    ];
    for (const r of refused) {
      let caught: unknown;
      try {
        encodeOutletRegistrationPolicy({ rules: [r] });
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(ValidationError);
      expect((caught as ValidationError).code).toBe("SCP-VALID-7000");
    }
  });
});
