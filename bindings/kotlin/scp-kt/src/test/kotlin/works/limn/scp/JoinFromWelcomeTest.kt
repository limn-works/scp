// JoinFromWelcomeTest.kt — SDK-wrapper tests for the ADR-049 Phase 2J /
// FFI-02 Option A membership handshake ops: SCP.reserveKeyPackage (joiner
// step 1), SCP.inviteMember (creator seals the signed invitation), and
// SCP.contextJoinFromWelcome (joiner step 2, opens the sealed bundle).
//
// The Kotlin SDK forwards 1:1 to the generated UniFFI `Scp` object: reserve
// returns the generated `ReservedKeyPackage` record unchanged, invite returns
// the native `InviteMemberOutcome` sealed class (a single `Sealed` case
// carrying the `bundle` + `delivered`; a voting-governed context throws), and
// join takes the native `SealedInvitation` record and returns the opaque
// `ContextHandle`. There is no client-side guard layer — custody,
// DID/context-id validation, bundle open/verify, and single-use consume all
// live in the Rust core, so these tests exercise the real bridge.
//
// This suite covers what the SDK surface can prove end-to-end through real FFI:
//   - reserve mints a real single-use KeyPackage for a locally-custodied
//     identity (non-empty reservation id + non-empty PUBLIC bytes),
//   - reserve fails closed for a DID-only (non-custodied) identity,
//   - inviteMember on a SingleAdmin context seals a real bundle for a reserved
//     invitee KeyPackage (happy path — reachable via real FFI: the invite
//     routes through the actor's governance gate, which enforces only the
//     admin's `governance:propose` capability),
//   - inviteMember fails closed for a non-custodied inviter DID, and
//   - join fails closed for a DID-only joiner at the pseudonym-derivation
//     seam BEFORE the single-use KeyPackage is consumed.
// These mirror the Python reference (tests/test_join_from_welcome.py) and the
// TypeScript SDK (tests/context-join-from-welcome.test.ts).
//
// All tests require the compiled UniFFI cdylib. A cdylib that is absent or fails
// to load throws `UnsatisfiedLinkError` from the first native call and fails the
// test.
//
// Provenance: ADR-049 Phase 2J; FFI-02 Option A. Kotlin SDK slice.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.InviteMemberOutcome
import uniffi.scp.MemoryScope
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import uniffi.scp.SealedInvitation
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalCoroutinesApi::class)
class JoinFromWelcomeTest {
    companion object {
        /** Canonical missing-key-material code (spec §17, ADR-048). */
        private const val MISSING_KEY_MATERIAL_CODE = "SCP-IDENT-1054"

        /**
         * Length in bytes of an MLKEM1024-P384 HPKE encapsulation, the KEM that
         * seals an invitation to the invitee KeyPackage's wrapping key (spec 09
         * §9.5): 1,568 ML-KEM bytes, then an uncompressed P-384 point.
         */
        private const val HPKE_ENCAPSULATED_KEY_BYTES = 1665

        /** The offset of the encapsulation's P-384 point. */
        private const val ENC_POINT_OFFSET = 1568

        /** The SEC1 tag of an uncompressed point. */
        private const val SEC1_UNCOMPRESSED_TAG: Byte = 0x04

        /** A syntactically-valid 64-hex context id (ADR-056). */
        private const val HEX_CONTEXT_ID =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

        private const val CREATOR_DID = "did:key:z6MkKotlin2jCreatorAbc"
    }

    private fun shutdownBridge(): CoroutineBridge =
        CoroutineBridge(
            nativeBindings = ConformanceStubBindings(),
            ioDispatcher = Dispatchers.IO,
            cpuDispatcher = Dispatchers.Default,
        )

    // Encrypted SingleAdmin params. inviteMember routes the add through the
    // actor's governance gate, which enforces ONLY the proposer's
    // `governance:propose` capability before auto-executing the unilateral
    // SingleAdmin add. The SingleAdmin creator holds every capability in the
    // declared ceiling, so the ceiling below declares `governance:propose`; a
    // ceiling without it cannot invite (mirrors the PyO3 reference
    // `test_invite_member_seals_for_single_admin_context`).
    private fun makeInviteParams(): ContextParams =
        ContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling =
                listOf(
                    "messages:read",
                    "messages:write",
                    "role:assign",
                    "member:invite",
                    "member:remove",
                    "governance:propose",
                    "governance:vote",
                    "context:close",
                ),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
            memoryScope = MemoryScope.EPHEMERAL,
            ttlSeconds = 3600uL,
            promotable = false,
            minProtocolVersion = 0.toUShort(),
            maxChainDepth = null,
            maxNestingDepth = null,
            sessionCap = null,
            economicPolicy = null,
            consequenceRulesJson = null,
            allowAutomaticAccessRevocation = false,
            capabilityRequirementsJson = null,
            pseudonymRotation = null,
        )

    // ── reserveKeyPackage — real UniFFI bridge ────────────────────────────

    @Test
    fun `reserveKeyPackage returns a reservation and non-empty public bytes`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                val joiner = scp.identityCreateInMemory()

                val reservation = scp.reserveKeyPackage(joiner)

                assertTrue(
                    reservation.reservationId.isNotEmpty(),
                    "reservation id must be non-empty",
                )
                // Only the PUBLIC KeyPackage bytes cross the FFI boundary.
                assertTrue(
                    reservation.keyPackagePublic.isNotEmpty(),
                    "public KeyPackage bytes must be non-empty",
                )
            } finally {
                scp.shutdown(shutdownBridge(), 1.seconds)
            }
        }
    }

    @Test
    fun `reserveKeyPackage rejects a DID-only non-custodied identity`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                // Reloading a created identity yields a DID-only handle with no
                // retained key material — reserve must fail closed (the same
                // trust model as contextCreate).
                val custodied = scp.identityCreateInMemory()
                val loaded = scp.identityLoad(custodied.did())

                try {
                    scp.reserveKeyPackage(loaded)
                    fail("expected reserveKeyPackage to reject a non-custodied identity")
                } catch (e: ScpException.Identity) {
                    assertEquals(
                        MISSING_KEY_MATERIAL_CODE,
                        e.code,
                        "expected SCP-IDENT-1054 for a non-custodied identity",
                    )
                }
            } finally {
                scp.shutdown(shutdownBridge(), 1.seconds)
            }
        }
    }

    // ── inviteMember — real UniFFI bridge ─────────────────────────────────

    @Test
    fun `inviteMember seals a real bundle for a reserved invitee KeyPackage`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                val creator = scp.identityCreateInMemory()
                val invitee = scp.identityCreateInMemory()

                // Encrypted SingleAdmin context whose admin holds
                // governance:propose (the only capability the invite gate
                // enforces) — so the invite is AUTHORIZED by the actor's
                // capability-checked governance gate (a missing capability would
                // reject earlier with a Permission error).
                val ctx = scp.contextCreate(creator, makeInviteParams())

                // The invitee reserves a single-use KeyPackage (declares the
                // 0xFF02 context-binding extension) and hands the PUBLIC bytes
                // to the creator out of band.
                val reservation = scp.reserveKeyPackage(invitee)

                // The creator seals the bundle to the invitee's #active key,
                // which the runtime resolves from the invitee's DID document.
                // `inviteMember` returns the sealed
                // bundle, which is the same wire type the joiner passes to
                // `contextJoinFromWelcome`.
                val outcome =
                    scp.inviteMember(
                        identity = creator,
                        contextId = ctx.contextId(),
                        inviteeDid = invitee.did(),
                        inviteeKeyPackage = reservation.keyPackagePublic,
                    )

                // The outcome carries a SealedInvitation `bundle` whose fields
                // are exactly the `contextJoinFromWelcome` `sealed` parameter
                // shape, so the caller re-boxes nothing. Mirrors the PyO3
                // reference assertions in
                // `bindings/python/tests/test_join_from_welcome.py`
                // (`test_invite_member_seals_for_single_admin_context`). The
                // two-instance JOIN runs in the PyO3 bridge's
                // `invite_then_join_across_two_instances_*` tests and the
                // TypeScript "reserve → invite → join handshake": one instance
                // cannot self-join its own context, because first-writer-wins
                // rejects a second actor for the same context id.
                val sealedOutcome = outcome as InviteMemberOutcome.Sealed
                val sealed = sealedOutcome.bundle
                assertEquals(
                    ctx.contextId(),
                    sealed.contextId,
                    "the sealed bundle must name the context the invite was issued for",
                )
                assertEquals(
                    creator.did(),
                    sealed.creatorDid,
                    "the sealed bundle must name the inviting creator's DID",
                )
                // The bundle is sealed to the invitee's MLKEM1024-P384 wrapping
                // key, so `enc` is 1,665 bytes ending in an uncompressed point.
                assertEquals(
                    HPKE_ENCAPSULATED_KEY_BYTES,
                    sealed.enc.size,
                    "the HPKE encapsulated key must be 1,665 bytes (MLKEM1024-P384)",
                )
                assertEquals(
                    SEC1_UNCOMPRESSED_TAG,
                    sealed.enc[ENC_POINT_OFFSET],
                    "the encapsulation's P-384 part must be an uncompressed point",
                )
                // `ct = ciphertext || tag`, so real sealing never yields an
                // empty ciphertext.
                assertTrue(
                    sealed.ciphertext.isNotEmpty(),
                    "the sealed Welcome ciphertext must be non-empty",
                )
                // No relay URL was supplied, so the runtime published nothing
                // and the caller delivers the bundle itself.
                assertEquals(
                    false,
                    sealedOutcome.delivered,
                    "with no relay configured the runtime cannot publish the bundle",
                )
            } finally {
                scp.shutdown(shutdownBridge(), 1.seconds)
            }
        }
    }

    @Test
    fun `inviteMember rejects a non-custodied inviter DID`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                val creator = scp.identityCreateInMemory()
                val invitee = scp.identityCreateInMemory()
                val ctx = scp.contextCreate(creator, makeInviteParams())
                val reservation = scp.reserveKeyPackage(invitee)

                // Reloading the creator yields a DID-only handle with no
                // retained key material. The invite is signed under the
                // inviter's `#active` key, so the identity-registry lookup
                // fails closed with SCP-IDENT-1054 before the runtime driver.
                val loadedCreator = scp.identityLoad(creator.did())

                try {
                    scp.inviteMember(
                        identity = loadedCreator,
                        contextId = ctx.contextId(),
                        inviteeDid = invitee.did(),
                        inviteeKeyPackage = reservation.keyPackagePublic,
                    )
                    fail("expected inviteMember to reject a non-custodied inviter")
                } catch (e: ScpException.Identity) {
                    assertEquals(
                        MISSING_KEY_MATERIAL_CODE,
                        e.code,
                        "expected SCP-IDENT-1054 for a non-custodied inviter",
                    )
                }
            } finally {
                scp.shutdown(shutdownBridge(), 1.seconds)
            }
        }
    }

    // ── contextJoinFromWelcome — real UniFFI bridge ───────────────────────

    @Test
    fun `contextJoinFromWelcome rejects a DID-only joiner before consuming the KeyPackage`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                // The joiner's routing pseudonym is DERIVED from its local
                // custody; a DID-only handle hard-fails at the derivation seam
                // BEFORE the single-use KeyPackage is consumed — the bogus
                // reservation id and the sealed bundle's bytes are never
                // reached. contextId / creatorDid are valid and `enc` is a
                // well-formed 1,665-byte MLKEM1024-P384 encapsulation, so the
                // join gets past boundary validation to the custody seam.
                val custodied = scp.identityCreateInMemory()
                val loaded = scp.identityLoad(custodied.did())
                val wellFormedEnc =
                    uniffi.scp
                        .testingMlkem1024p384Encapsulate(
                            uniffi.scp.mlkem1024p384PublicKey(ByteArray(32) { 0x5A }),
                        ).enc

                val sealed =
                    SealedInvitation(
                        contextId = HEX_CONTEXT_ID,
                        creatorDid = CREATOR_DID,
                        enc = wellFormedEnc,
                        ciphertext = "not-a-real-welcome".toByteArray(),
                    )

                try {
                    scp.contextJoinFromWelcome(
                        identity = loaded,
                        sealed = sealed,
                        reservationId = "bogus-reservation-id",
                    )
                    fail("expected contextJoinFromWelcome to reject a non-custodied joiner")
                } catch (e: ScpException.Identity) {
                    assertEquals(
                        MISSING_KEY_MATERIAL_CODE,
                        e.code,
                        "expected SCP-IDENT-1054 at the pseudonym-derivation seam",
                    )
                }
            } finally {
                scp.shutdown(shutdownBridge(), 1.seconds)
            }
        }
    }
}
