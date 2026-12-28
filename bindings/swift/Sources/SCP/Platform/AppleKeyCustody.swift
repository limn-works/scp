import CryptoKit
import Foundation
import Security

// MARK: - PlatformError

/// Errors thrown by the Apple platform key custody adapter.
///
/// Maps to the Rust `PlatformError` enum in `scp-platform/src/error.rs`.
/// All variants carry descriptive messages suitable for logging. Private key
/// material is never included in error messages.
///
/// See ADR-025 for the full Apple platform adapter design and ADR-006 for the
/// `KeyCustody` trait specification.
public nonisolated enum PlatformError: Error, Sendable {
    /// A Keychain operation failed. The associated `OSStatus` is the raw
    /// Security framework status code (e.g. `errSecDuplicateItem = -25299`).
    case keychainError(OSStatus)
    /// The key handle is not present in the Keychain. Either the handle is
    /// invalid or the key was previously destroyed.
    case keyNotFound(String)
    /// A cryptographic operation was attempted with a key of the wrong type.
    /// For example, calling `sign` with a composite signing handle or
    /// `signComposite` with an Ed25519 handle.
    case wrongKeyType(String)
    /// Key destruction was initiated but the Keychain item persisted after
    /// deletion. The associated string is the key handle that could not be
    /// confirmed as destroyed.
    case destructionFailed(String)
    /// Biometric authentication failed or was cancelled by the user. The
    /// Keychain refused to release key material because the biometric check
    /// did not succeed.
    case biometricAuthenticationFailed(String)
    /// A general custody operation failed for reasons other than the variants
    /// above.
    case custodyError(String)
}

nonisolated extension PlatformError: LocalizedError {
    /// Human-readable error description. Safe for logging; no key material.
    public nonisolated var errorDescription: String? {
        switch self {
        case let .keychainError(status):
            "Keychain operation failed with OSStatus \(status)"
        case let .keyNotFound(handle):
            "Key not found for handle '\(handle)'"
        case let .wrongKeyType(detail):
            "Wrong key type: \(detail)"
        case let .destructionFailed(handle):
            "Key destruction failed: item persisted for handle '\(handle)'"
        case let .biometricAuthenticationFailed(detail):
            "Biometric authentication failed: \(detail)"
        case let .custodyError(message):
            "Key custody error: \(message)"
        }
    }
}

// MARK: - KeyType

/// The cryptographic key type managed by ``AppleKeyCustody``.
///
/// Keys are tagged with their type at creation time so that subsequent
/// operations can enforce type safety (e.g. ``AppleKeyCustody/sign(_:data:)``
/// only accepts ``ed25519`` handles). One key serves one purpose: a signing
/// key never decapsulates and a KEM key never signs.
///
/// See ADR-006 for the `KeyType` enum specification and ADR-025 for the Apple
/// platform adapter design.
public nonisolated enum KeyType: String, Sendable, Equatable {
    /// Ed25519 signing key. Used for identity keys and active signing keys.
    /// Private bytes are 32 bytes; public bytes are 32 bytes.
    case ed25519
    /// Composite ML-DSA-87 + ECDSA P-384 signing key (spec 09 §9.5). No Apple
    /// key store signs with the composite, so the Keychain holds its 32-byte
    /// seed, readable only while the device is unlocked (spec 17 §17.8), and
    /// the shared Rust helpers derive the key and sign. Signs only through
    /// ``AppleKeyCustody/signComposite(_:message:context:)``; the public key
    /// is 2,689 bytes.
    case compositeSigning = "composite-signing"
    /// MLKEM1024-P384 HPKE key (ADR-073 decision 7). No Apple key store runs
    /// ML-KEM, so the Keychain holds its 32-byte seed, readable only while
    /// the device is unlocked (spec 17 §17.8), and the shared Rust helpers run
    /// the KEM. Decapsulates only; the public key is 1,665 bytes.
    case hpkeMlKem1024P384 = "hpke-mlkem1024-p384"

    /// Whether the Keychain item of a key of this type holds a 32-byte seed
    /// that spec 17 §17.8 stores readable only while the device is unlocked.
    var holdsSeed: Bool {
        switch self {
        case .ed25519: false
        case .compositeSigning, .hpkeMlKem1024P384: true
        }
    }
}

// MARK: - BiometricPolicy

/// Controls whether biometric authentication (Face ID / Touch ID) is
/// required before the Keychain releases key material for signing,
/// decapsulation and pseudonym derivation.
///
/// See ADR-025 Biometric gating for the design rationale and industry
/// comparison (Signal, WhatsApp).
public nonisolated enum BiometricPolicy: String, Sendable, Equatable {
    /// No biometric gate. An Ed25519 key uses
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so background
    /// operations (relay connections, message processing) can sign while the
    /// device is locked after first unlock. A composite signing or
    /// MLKEM1024-P384 seed uses `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
    /// (spec 17 §17.8).
    case none

    /// Biometric authentication (Face ID / Touch ID) is required every time
    /// `sign`, `signComposite`, `decapsulate` or `derivePseudonym` reads key
    /// material. The Keychain item is created with `SecAccessControl` using
    /// `.biometryCurrentSet`, which ties access to the currently enrolled
    /// biometrics. If biometrics change (e.g., a new fingerprint is enrolled),
    /// existing keys become inaccessible -- triggering key rotation per 9.12.
    ///
    /// If the device has no biometric hardware, the system falls back to
    /// device passcode authentication.
    case required
}

// MARK: - DestructionAttestation

/// Attestation that a key has been destroyed.
///
/// Returned by ``AppleKeyCustody/destroyKey(_:)`` after successful deletion
/// and re-fetch confirmation. For Apple Keychain-backed keys, `method` is
/// always `.softwareOnly` because the key material lives in software (Keychain)
/// rather than a hardware security module.
///
/// See 9.15 of the SCP specification for key destruction requirements and
/// ADR-025 for the rationale behind software-only attestation on Apple platforms.
public nonisolated struct DestructionAttestation: Sendable {
    /// The destruction method. `.softwareOnly` for Keychain keys.
    public nonisolated let method: DestructionMethod
    /// `true` when the re-fetch after deletion confirmed `errSecItemNotFound`.
    public nonisolated let confirmed: Bool

    /// Memberwise initializer.
    public nonisolated init(method: DestructionMethod, confirmed: Bool) {
        self.method = method
        self.confirmed = confirmed
    }
}

/// The mechanism by which key material was destroyed.
///
/// See 9.15 of the SCP specification.
public nonisolated enum DestructionMethod: String, Sendable {
    /// Key material was deleted from software storage (e.g., Apple Keychain).
    /// No hardware destruction guarantee is available.
    case softwareOnly
    /// Key material was destroyed by the hardware security module. Not
    /// applicable to Apple Keychain-backed keys.
    case hardware
}

// MARK: - KeyMetadata

/// Internal metadata stored alongside a Keychain key item.
///
/// Encoded as a compact JSON blob and stored in `kSecAttrLabel`. This allows
/// type-checking, role reporting and public key retrieval without accessing
/// key material (which would trigger biometric prompts on gated keys).
nonisolated struct KeyMetadata: Codable {
    /// The ``KeyType`` of the stored key.
    let keyType: String
    /// Base64-encoded public key bytes in the form ``AppleKeyCustody/publicKey(_:)``
    /// returns (32 bytes for Ed25519, 2,689 for composite signing, 1,665 for
    /// MLKEM1024-P384), stored at generation time. `nil` for legacy items
    /// created before metadata caching was added.
    let publicKeyBase64: String?
    /// The ``KeyRole`` raw value the key was minted in. Required: an item
    /// without it fails to decode, so a role is never guessed.
    let role: String
    /// The custody string `custodyType(_:)` reports for the key, recorded at
    /// mint from the biometric policy it was created under: `"software"` or
    /// `"software_biometric"`. Required, so custody is never derived from the
    /// key type.
    let custodyType: String
}

/// The role a key was minted in, stored in ``KeyMetadata`` and reported as
/// the UniFFI `CustodyKeyRole` from `getPublicKey(keyId:)`.
private nonisolated enum KeyRole: String {
    case identity
    case operational

    init(_ role: CustodyKeyRole) {
        switch role {
        case .identity: self = .identity
        case .operational: self = .operational
        }
    }

    var custodyKeyRole: CustodyKeyRole {
        switch self {
        case .identity: .identity
        case .operational: .operational
        }
    }
}

// MARK: - AppleKeyCustody

/// Apple key custody provider: every key is a `kSecClassGenericPassword`
/// Keychain item holding its 32 private bytes, an Ed25519 private key, a
/// composite signing seed or an MLKEM1024-P384 seed.
///
/// The class conforms to the UniFFI `KeyCustodyProvider` callback interface
/// (`crates/scp-ffi/uniffi/src/lib.rs`), as ADR-025 requires, so an instance
/// passes directly to `identityCreateWithCustody(provider:)` and every other
/// bridge call that takes a provider. The `os_keystore` custody of spec 03
/// §3.2.2 reaches the Keychain through it with no caller glue.
///
/// ## Key ids
///
/// A key id is the canonical decimal form of a random `UInt64`, as
/// `String(n)` writes it, which is the only id shape the bridge accepts.
/// Generation adds the Keychain item without replacing an existing one and
/// draws a fresh id on `errSecDuplicateItem`, so a live key never shares an
/// id. An id that names a destroyed key is drawn again with probability
/// 2^-64 per earlier key.
///
/// ## Key storage
///
/// Each key has one `kSecClassGenericPassword` Keychain item:
/// - `kSecAttrService`: ``AppleKeyCustody/itemService``. Every query the
///   adapter runs carries it, so an item under another service is invisible
///   to it even when its account matches.
/// - `kSecAttrAccount`: `"scp.key.<id>"` where `<id>` is the key id.
/// - `kSecAttrLabel`: JSON-encoded ``KeyMetadata``: type, role, cached
///   public key and custody string.
/// - `kSecAttrGeneric`: the public key bytes, so a key is found by its
///   public key with an exact-match query.
/// - `kSecAttrAccessGroup`: `"\(appIdentifierPrefix).dev.limn.scp"`.
/// - `kSecAttrAccessible`: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
///   for an Ed25519 key, and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
///   for a composite signing or MLKEM1024-P384 seed (spec 17 §17.8, the iOS
///   and macOS row).
/// - `kSecValueData`: the 32-byte Ed25519 private key, or the 32-byte seed.
///   The Keychain encrypts it at rest; no attribute holds it.
///
/// ## Composite signing keys
///
/// No Apple key store signs with the composite of spec 09 §9.5, so a
/// composite signing key is its 32-byte seed. ``signComposite(_:message:context:)``
/// reads the seed, passes it to the bridge's `signWithCompositeSeed`, which
/// derives the key, signs and wipes its own copy, and wipes the local copy
/// before it returns (spec 17 §17.8, "A signing key's seed enters the
/// application's memory"). The public key comes from the bridge's
/// `compositePublicKey` at mint and is cached in the label.
///
/// ## Biometric gating
///
/// When initialized with ``BiometricPolicy/required``, key material is stored
/// with `SecAccessControl` requiring `.biometryCurrentSet` -- Face ID or Touch
/// ID must authenticate before `sign`, `signComposite`, `decapsulate` or
/// `derivePseudonym` can read the Keychain item. `publicKey` and `destroyKey`
/// do NOT require biometric authentication -- `publicKey` reads from the
/// metadata cache (attributes only, no key material access), and `destroyKey`
/// is a cleanup operation. If the device has no biometric hardware, the system
/// falls back to device passcode. See ADR-025 Biometric gating.
///
/// ## Thread safety
///
/// All Keychain operations are synchronous at the `Security.framework` level.
/// This class wraps them in `async` methods so callers can `await` them without
/// blocking a thread. Each operation creates and disposes its own Keychain
/// query dictionary; there is no shared mutable state beyond the Keychain itself.
///
/// ## Concurrency isolation
///
/// `AppleKeyCustody` runs its async operations `@concurrent` (off the main
/// actor) because Keychain I/O must not block the main thread. With Swift 6.2
/// approachable concurrency (`SWIFT_DEFAULT_ACTOR_ISOLATION = MainActor`),
/// using `@concurrent` is the correct way to force background execution.
///
/// See ADR-025 for the full design rationale and 9.15 for key destruction
/// requirements.
public final class AppleKeyCustody: Sendable {
    // MARK: - Configuration

    /// The Keychain access group for all SCP key items.
    ///
    /// The `$(AppIdentifierPrefix)` component (team ID prefix) is expanded at
    /// runtime from the app's provisioning profile. When running in unit-test
    /// or simulator contexts without a provisioning profile, pass an empty
    /// string or omit the access group to use the default keychain.
    private let accessGroup: String?

    /// The biometric authentication policy for key access operations.
    ///
    /// When `.required`, signing, decapsulation and pseudonym derivation
    /// require Face ID / Touch ID before the Keychain releases key material.
    /// When `.none`, keys use the accessibility classes ``BiometricPolicy/none``
    /// names, with no biometric gate.
    ///
    /// See ADR-025 Biometric gating.
    let biometricPolicy: BiometricPolicy

    /// Draws a candidate key id.
    private let newKeyId: @Sendable () -> String

    // MARK: - Keychain item attribute helpers

    /// Returns the `kSecAttrAccount` value for a key handle.
    private nonisolated func account(for handle: String) -> String {
        Self.accountPrefix + handle
    }

    /// The `kSecAttrAccount` prefix every SCP key item carries.
    private nonisolated static let accountPrefix = "scp.key."

    /// The `kSecAttrService` of every generic-password item this adapter
    /// writes, and a term of every query it runs (see ``itemQuery()``).
    nonisolated static let itemService = "dev.limn.scp.key"

    // MARK: - Initialization

    /// Creates a new `AppleKeyCustody` instance.
    ///
    /// - Parameters:
    ///   - accessGroup: The Keychain access group to use for all key
    ///     items. Pass `nil` to use the default Keychain (suitable for unit
    ///     tests and simulator). In production, pass
    ///     `"\(teamId).dev.limn.scp"` where `teamId` is the app's Apple Team ID
    ///     prefix (the `$(AppIdentifierPrefix)` build setting).
    ///   - biometricPolicy: Controls whether biometric authentication is
    ///     required before key access. Defaults to `.none` (no biometric gate),
    ///     preserving the existing behavior. Pass `.required` to gate signing,
    ///     decapsulation and pseudonym derivation behind Face ID / Touch ID.
    ///
    /// See ADR-025 for the access group rationale and Biometric gating for
    /// the biometric policy design.
    public convenience init(accessGroup: String? = nil, biometricPolicy: BiometricPolicy = .none) {
        self.init(
            accessGroup: accessGroup,
            biometricPolicy: biometricPolicy,
            newKeyId: { String(UInt64.random(in: .min ... .max)) }
        )
    }

    /// Creates an instance whose candidate key ids come from `newKeyId`.
    ///
    /// Internal: the public initializer passes random ids. Tests pass an id
    /// source that records every id it hands out, so cleanup and absence
    /// checks name exact ids, since every adapter in the test process shares
    /// one Keychain.
    init(
        accessGroup: String?,
        biometricPolicy: BiometricPolicy,
        newKeyId: @escaping @Sendable () -> String
    ) {
        self.accessGroup = accessGroup
        self.biometricPolicy = biometricPolicy
        self.newKeyId = newKeyId
    }

    // MARK: - Private Keychain helpers

    /// Builds a base Keychain query dictionary for a key handle.
    ///
    /// All operations (add, fetch, delete) start from this base and extend it
    /// with operation-specific keys.
    private nonisolated func baseQuery(for handle: String) -> [String: Any] {
        var query = itemQuery()
        query[kSecAttrAccount as String] = account(for: handle)
        return query
    }

    /// The class, service and access group every SCP key item is stored
    /// under. Every query starts here, so the service is never left out.
    private nonisolated func itemQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.itemService
        ]
        if let group = accessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }

    /// Decodes the ``KeyMetadata`` label from a Keychain attribute dictionary.
    private nonisolated static func metadata(from attrs: [String: Any]) -> KeyMetadata? {
        guard
            let labelString = attrs[kSecAttrLabel as String] as? String,
            let labelData = labelString.data(using: .utf8)
        else { return nil }
        return try? JSONDecoder().decode(KeyMetadata.self, from: labelData)
    }

    /// The ids of every key item this adapter holds whose cached public key
    /// is `publicKey`.
    ///
    /// Matches `kSecAttrGeneric`, which generation sets to the public key,
    /// so the Keychain answers an exact-match query instead of enumerating
    /// every item; an unfiltered `kSecMatchLimitAll` search on the macOS
    /// file keychain ends early when another thread deletes an item mid-scan.
    /// Each match is confirmed against the public key in its decoded
    /// ``KeyMetadata`` label. Reads attributes only, so a biometric-gated
    /// item raises no prompt.
    ///
    /// - Throws: ``PlatformError/keychainError(_:)`` for any Keychain failure
    ///   other than finding no items.
    nonisolated func keyIds(cachingPublicKey publicKey: Data) throws -> [String] {
        var query = itemQuery()
        query[kSecAttrGeneric as String] = publicKey as CFData
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            break
        case errSecItemNotFound:
            return []
        default:
            throw PlatformError.keychainError(status)
        }
        guard let items = result as? [[String: Any]] else {
            throw PlatformError.custodyError("Keychain returned no attribute list")
        }
        return items.compactMap { attrs in
            guard
                let account = attrs[kSecAttrAccount as String] as? String,
                account.hasPrefix(Self.accountPrefix),
                let cached = Self.metadata(from: attrs)?.publicKeyBase64,
                Data(base64Encoded: cached) == publicKey
            else { return nil }
            return String(account.dropFirst(Self.accountPrefix.count))
        }
    }

    /// Reads the ``KeyMetadata`` of `handle` from Keychain attributes.
    ///
    /// Reads `kSecReturnAttributes` only (NOT `kSecReturnData`), so this
    /// does NOT trigger biometric prompts on gated keys.
    private nonisolated func fetchMetadata(for handle: String) throws -> KeyMetadata {
        var query = baseQuery(for: handle)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        switch status {
        case errSecSuccess:
            guard
                let attrs = result as? [String: Any],
                let metadata = Self.metadata(from: attrs)
            else {
                throw PlatformError.custodyError(
                    "Could not decode key metadata for handle '\(handle)'"
                )
            }
            return metadata
        case errSecItemNotFound:
            throw PlatformError.keyNotFound(handle)
        default:
            throw PlatformError.keychainError(status)
        }
    }

    /// Reads the raw 32-byte private key bytes for `handle` from the Keychain.
    ///
    /// - Parameter handle: The key id returned by
    ///   ``generateKeypair(keyType:)``.
    /// - Returns: The raw private key bytes.
    /// - Throws: ``PlatformError/keyNotFound(_:)`` if the item does not exist,
    ///   ``PlatformError/biometricAuthenticationFailed(_:)`` if the user
    ///   cancelled the biometric prompt or authentication failed,
    ///   or ``PlatformError/keychainError(_:)`` for other Keychain failures.
    private nonisolated func fetchPrivateKeyBytes(for handle: String) throws -> Data {
        var query = baseQuery(for: handle)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                throw PlatformError.custodyError(
                    "Keychain returned unexpected data type for handle '\(handle)'"
                )
            }
            return data
        case errSecItemNotFound:
            throw PlatformError.keyNotFound(handle)
        case errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed:
            throw PlatformError.biometricAuthenticationFailed(
                "Biometric authentication failed for handle '\(handle)' (OSStatus \(status))"
            )
        default:
            throw PlatformError.keychainError(status)
        }
    }

    /// Reads the ``KeyType``-tagged metadata label for `handle`.
    ///
    /// Delegates to ``fetchMetadata(for:)`` and extracts the key type.
    /// Does NOT trigger biometric prompts (reads attributes only).
    private nonisolated func fetchKeyType(for handle: String) throws -> KeyType {
        try Self.keyType(of: fetchMetadata(for: handle), handle: handle)
    }

    /// The ``KeyType`` a decoded record names.
    private nonisolated static func keyType(of metadata: KeyMetadata, handle: String) throws -> KeyType {
        guard let keyType = KeyType(rawValue: metadata.keyType) else {
            throw PlatformError.custodyError(
                "Unknown key type '\(metadata.keyType)' for handle '\(handle)'"
            )
        }
        return keyType
    }

    /// Reads the role `handle` was minted in from its metadata label.
    /// Does NOT trigger biometric prompts (reads attributes only).
    private nonisolated func fetchRole(for handle: String) throws -> KeyRole {
        let metadata = try fetchMetadata(for: handle)
        guard let role = KeyRole(rawValue: metadata.role) else {
            throw PlatformError.custodyError(
                "Unknown key role '\(metadata.role)' for handle '\(handle)'"
            )
        }
        return role
    }

    /// A `SecAccessControl` requiring the currently enrolled biometric set.
    /// `.biometryCurrentSet` invalidates access if biometrics change (new
    /// fingerprint enrolled, Face ID reset), which triggers key rotation per
    /// 9.12. Falls back to device passcode on hardware without biometric
    /// sensors.
    private nonisolated func biometricAccessControl(for handle: String) throws -> SecAccessControl {
        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &cfError
        ) else {
            let errorDesc = cfError.map { ($0.takeRetainedValue() as Error).localizedDescription }
                ?? "unknown error"
            throw PlatformError.custodyError(
                "Failed to create biometric access control for handle '\(handle)': \(errorDesc)"
            )
        }
        return accessControl
    }

    /// Stores 32-byte raw private key bytes in the Keychain under `handle`.
    ///
    /// The public key bytes are cached in the ``KeyMetadata`` label so that
    /// ``publicKey(_:)`` can return them without accessing key material
    /// (avoiding biometric prompts on gated keys).
    ///
    /// When ``biometricPolicy`` is `.required`, the item is stored with
    /// `SecAccessControl` requiring `.biometryCurrentSet`. When `.none`, the
    /// item uses the accessibility class ``BiometricPolicy/none`` names for
    /// `keyType`.
    ///
    /// An existing item under `handle` is replaced. Key generation does not
    /// use this method: it must never overwrite a key, so it adds through
    /// ``mintKey(keyType:role:)``.
    ///
    /// - Parameters:
    ///   - bytes: The raw 32-byte private key bytes.
    ///   - handle: The key id that will reference this key.
    ///   - keyType: The ``KeyType`` to tag this item with.
    ///   - role: The role to record for the key's lifetime.
    ///   - publicKeyBytes: The public key bytes to cache in metadata.
    /// - Throws: ``PlatformError/keychainError(_:)`` if the add operation fails.
    nonisolated func storePrivateKeyBytes(
        _ bytes: Data,
        for handle: String,
        keyType: KeyType,
        role: CustodyKeyRole,
        publicKeyBytes: Data
    ) throws {
        let query = try addQuery(
            bytes, for: handle, keyType: keyType, role: role, publicKeyBytes: publicKeyBytes
        )
        let status = SecItemAdd(query as CFDictionary, nil)
        switch status {
        case errSecSuccess:
            break
        case errSecDuplicateItem:
            try replaceExisting(handle: handle, query: query)
        default:
            throw PlatformError.keychainError(status)
        }
    }

    /// Builds the `SecItemAdd` query that stores `bytes` under `handle` with
    /// its metadata label and the access control of ``biometricPolicy``.
    private nonisolated func addQuery(
        _ bytes: Data,
        for handle: String,
        keyType: KeyType,
        role: CustodyKeyRole,
        publicKeyBytes: Data
    ) throws -> [String: Any] {
        var query = baseQuery(for: handle)
        query[kSecAttrLabel as String] = try metadataLabel(
            handle: handle,
            metadata: KeyMetadata(
                keyType: keyType.rawValue,
                publicKeyBase64: publicKeyBytes.base64EncodedString(),
                role: KeyRole(role).rawValue,
                custodyType: softwareCustodyType
            )
        )
        query[kSecAttrGeneric as String] = publicKeyBytes as CFData
        query[kSecValueData as String] = bytes as CFData

        switch biometricPolicy {
        case .none:
            // A composite signing or HPKE seed is readable only while the
            // device is unlocked (spec 17 §17.8, the iOS and macOS row).
            query[kSecAttrAccessible as String] = keyType.holdsSeed
                ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        case .required:
            query[kSecAttrAccessControl as String] = try biometricAccessControl(for: handle)
        }
        return query
    }

    /// Encodes `metadata` as the `kSecAttrLabel` of the item of `handle`;
    /// the one encoder every item's label goes through.
    private nonisolated func metadataLabel(handle: String, metadata: KeyMetadata) throws -> String {
        guard
            let data = try? JSONEncoder().encode(metadata),
            let label = String(data: data, encoding: .utf8)
        else {
            throw PlatformError.custodyError("Failed to encode key metadata for handle '\(handle)'")
        }
        return label
    }

    /// The custody string of a key this instance creates under
    /// ``biometricPolicy``.
    private nonisolated var softwareCustodyType: String {
        switch biometricPolicy {
        case .none: "software"
        case .required: "software_biometric"
        }
    }

    /// Resolves an `errSecDuplicateItem` from storing `query` under `handle`:
    /// the existing item is replaced, so the new bytes and the current
    /// biometric policy apply.
    private nonisolated func replaceExisting(
        handle: String,
        query: [String: Any]
    ) throws {
        let deleteStatus = SecItemDelete(baseQuery(for: handle) as CFDictionary)
        guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else {
            throw PlatformError.keychainError(deleteStatus)
        }
        let retryStatus = SecItemAdd(query as CFDictionary, nil)
        guard retryStatus == errSecSuccess else {
            throw PlatformError.keychainError(retryStatus)
        }
    }

    /// Whether the generic-password item of `handle` is gone.
    private nonisolated func itemAbsent(handle: String) -> Bool {
        var query = baseQuery(for: handle)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound
    }
}

// MARK: - Key minting

extension AppleKeyCustody {
    /// The number of fresh ids ``mintKey(keyType:role:)`` draws before it
    /// gives up. Eight collisions in a row among random 64-bit ids means the
    /// Keychain is not behaving as a store, not bad luck.
    private nonisolated static let mintAttempts = 8

    /// Generates a `keyType` key minted in `role` under a fresh random
    /// decimal `UInt64` id and returns that id.
    ///
    /// The key's 32 private bytes (the Ed25519 private key, the composite
    /// signing seed, or the KEM seed) go into a new generic-password item
    /// under `"scp.key.<id>"`. The add never replaces an existing item:
    /// `errSecDuplicateItem` draws another id, so a live key is never
    /// overwritten and never shares its id. The local copy of the private
    /// bytes is wiped before this returns.
    ///
    /// - Throws: ``PlatformError/keychainError(_:)`` if the add fails,
    ///   ``PlatformError/custodyError(_:)`` if the system random source fails
    ///   or every drawn id is taken, and the bridge helper's `ScpError` if it
    ///   refuses the seed.
    nonisolated func mintKey(keyType: KeyType, role: CustodyKeyRole) throws -> String {
        var privateKeyBytes: Data
        let publicKeyBytes: Data
        switch keyType {
        case .ed25519:
            let signingKey = Curve25519.Signing.PrivateKey()
            privateKeyBytes = signingKey.rawRepresentation
            publicKeyBytes = signingKey.publicKey.rawRepresentation
        case .compositeSigning, .hpkeMlKem1024P384:
            privateKeyBytes = try Self.randomSeed()
            do {
                publicKeyBytes = keyType == .compositeSigning
                    ? try compositePublicKey(seed: privateKeyBytes)
                    : try mlkem1024p384PublicKey(seed: privateKeyBytes)
            } catch {
                privateKeyBytes.resetBytes(in: 0 ..< privateKeyBytes.count)
                throw error
            }
        }
        defer { privateKeyBytes.resetBytes(in: 0 ..< privateKeyBytes.count) }

        for _ in 0 ..< Self.mintAttempts {
            let handle = newKeyId()
            let query = try addQuery(
                privateKeyBytes, for: handle, keyType: keyType, role: role, publicKeyBytes: publicKeyBytes
            )
            let status = SecItemAdd(query as CFDictionary, nil)
            switch status {
            case errSecSuccess:
                return handle
            case errSecDuplicateItem:
                continue
            default:
                throw PlatformError.keychainError(status)
            }
        }
        throw PlatformError.custodyError(
            "No free key id after \(Self.mintAttempts) draws"
        )
    }

    /// A fresh 32-byte seed from the system random source. A draw of 32 zero
    /// bytes, the seed anyone can derive (spec 09 §9.5, "Keys from seeds"),
    /// is drawn again.
    private nonisolated static func randomSeed() throws -> Data {
        var seed = Data(count: 32)
        repeat {
            let status = seed.withUnsafeMutableBytes { buffer -> OSStatus in
                guard let base = buffer.baseAddress else { return errSecAllocate }
                return SecRandomCopyBytes(kSecRandomDefault, 32, base)
            }
            guard status == errSecSuccess else {
                throw PlatformError.custodyError("SecRandomCopyBytes failed (OSStatus \(status))")
            }
        } while seed.allSatisfy {
            $0 == 0
        }
        return seed
    }
}

// MARK: - Software key operations

extension AppleKeyCustody {
    /// Signs `data` with the Ed25519 key `keyHandle`, whose type the caller
    /// has checked, and wipes the local copy of its private bytes.
    nonisolated func signEd25519(_ keyHandle: String, data: Data) throws -> Data {
        var privateKeyBytes = try fetchPrivateKeyBytes(for: keyHandle)
        defer { privateKeyBytes.resetBytes(in: 0 ..< privateKeyBytes.count) }

        do {
            let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: privateKeyBytes)
            return try signingKey.signature(for: data)
        } catch let platformErr as PlatformError {
            throw platformErr
        } catch {
            throw PlatformError.custodyError(
                "Ed25519 signing failed for handle '\(keyHandle)': \(error.localizedDescription)"
            )
        }
    }

    /// Signs `message` whole under the §9.5 context string `context` with the
    /// composite seed of `keyHandle`, whose type the caller has checked, and
    /// wipes the local copy of the seed. The bridge helper derives the key,
    /// signs and wipes its own copies (spec 09 §9.5, "Keys from seeds").
    private nonisolated func signWithSeed(_ keyHandle: String, message: Data, context: String) throws -> Data {
        var seed = try fetchPrivateKeyBytes(for: keyHandle)
        defer { seed.resetBytes(in: 0 ..< seed.count) }
        return try signWithCompositeSeed(seed: seed, message: message, context: context)
    }
}

// MARK: - Pseudonym derivation

extension AppleKeyCustody {
    /// Shared §9.10.4.A derivation: reads the Ed25519 seed of
    /// `identityHandle` and returns the 33-byte compressed pseudonym point
    /// computed by the shared Rust helper. `epoch` is `nil` for the v1
    /// (static) pseudonym. Nothing is stored: a pseudonym has no private key
    /// after this call, so destroying the identity leaves nothing to derive
    /// from.
    nonisolated func derivePseudonymPoint(
        method: String,
        identityHandle: String,
        contextId: Data,
        epoch: UInt64?
    ) throws -> Data {
        let storedType = try fetchKeyType(for: identityHandle)
        switch storedType {
        case .ed25519:
            break
        case .compositeSigning, .hpkeMlKem1024P384:
            throw PlatformError.wrongKeyType(
                "\(method) requires an Ed25519 key; handle '\(identityHandle)' is \(storedType.rawValue)"
            )
        }

        var identitySeed = try fetchPrivateKeyBytes(for: identityHandle)
        defer { identitySeed.resetBytes(in: 0 ..< identitySeed.count) }

        do {
            return try p256SoftwarePseudonymPoint(ikm: identitySeed, contextId: contextId, epoch: epoch)
        } catch let scpErr as ScpError {
            // The shared helper's typed error and code reach the caller
            // unchanged, as in the Kotlin SDK.
            throw scpErr
        } catch {
            throw PlatformError.custodyError(
                "P-256 pseudonym derivation failed: \(error.localizedDescription)"
            )
        }
    }
}

// MARK: - Key custody operations

public extension AppleKeyCustody {
    // MARK: generateKeypair

    /// Generates a key of `keyType` whose 32 private bytes the Apple Keychain
    /// holds: an Ed25519 private key, a composite signing seed or an
    /// MLKEM1024-P384 seed.
    ///
    /// The bytes are stored as a `kSecClassGenericPassword` item. When
    /// ``biometricPolicy`` is `.none`, an Ed25519 item uses
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so background
    /// operations can sign while the device is locked, and a seed item uses
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (spec 17 §17.8). When
    /// `.required`, the item uses `SecAccessControl` with
    /// `.biometryCurrentSet`. All operations retrieve the bytes on demand,
    /// use them in-process and wipe the local copy.
    ///
    /// The key is minted in the operational role. An identity key comes from
    /// the bridge through `generateKeypair(keyType:role:)`, which records the
    /// role the bridge names.
    ///
    /// - Parameter keyType: `"ed25519"`, `"composite-signing"` or
    ///   `"hpke-mlkem1024-p384"`.
    /// - Returns: The key id, a canonical decimal `UInt64` string. Pass this
    ///   to other methods on this instance to perform operations with the key.
    /// - Throws: ``PlatformError/keychainError(_:)`` if the Keychain add fails,
    ///   ``PlatformError/custodyError(_:)`` for an unknown `keyType` string.
    ///
    /// See ADR-025 Key custody and ADR-006 `generate_keypair`.
    @concurrent
    func generateKeypair(keyType: String) async throws -> String {
        guard let parsedType = KeyType(rawValue: keyType) else {
            throw PlatformError.custodyError("Unknown key type '\(keyType)'")
        }
        return try mintKey(keyType: parsedType, role: .operational)
    }

    // MARK: sign

    /// Signs `data` with the Ed25519 key identified by `keyHandle` and returns
    /// the 64-byte Ed25519 signature. The private key bytes are held in memory
    /// only for the duration of this call; they are not cached, logged, or
    /// returned across the FFI boundary.
    ///
    /// - Parameters:
    ///   - keyHandle: The key id of an `"ed25519"` key.
    ///   - data: The bytes to sign.
    /// - Returns: A 64-byte Ed25519 signature.
    /// - Throws: ``PlatformError/wrongKeyType(_:)`` if `keyHandle` refers to
    ///   a composite signing key, which signs through
    ///   ``signComposite(_:message:context:)``, or to an MLKEM1024-P384 key,
    ///   ``PlatformError/keyNotFound(_:)`` if the handle is unknown,
    ///   ``PlatformError/biometricAuthenticationFailed(_:)`` if biometric
    ///   gating is active and authentication fails,
    ///   ``PlatformError/keychainError(_:)`` for Keychain failures,
    ///   ``PlatformError/custodyError(_:)`` if CryptoKit rejects Ed25519 key
    ///   bytes.
    ///
    /// See ADR-025 Key custody and ADR-006 `sign`.
    @concurrent
    func sign(_ keyHandle: String, data: Data) async throws -> Data {
        let storedType = try fetchKeyType(for: keyHandle)
        switch storedType {
        case .ed25519:
            return try signEd25519(keyHandle, data: data)
        case .compositeSigning, .hpkeMlKem1024P384:
            throw PlatformError.wrongKeyType(
                "sign requires an Ed25519 key; handle '\(keyHandle)' is \(storedType.rawValue)"
            )
        }
    }

    // MARK: signComposite

    /// Signs `message` whole with the composite signing key `keyHandle` under
    /// the §9.5 context string `context` and returns the 4,732-byte signature
    /// field (spec 09 §9.5.1).
    ///
    /// Reads the key's 32-byte seed from the Keychain, passes it to the
    /// bridge's `signWithCompositeSeed`, and wipes the local copy before it
    /// returns. No Apple key store signs with the composite, so the seed
    /// enters the application's memory for the duration of the signature
    /// (spec 17 §17.8). A key of any other type is refused before key material
    /// is read.
    ///
    /// - Parameters:
    ///   - keyHandle: The key id of a `"composite-signing"` key.
    ///   - message: The whole message to sign, never a digest of it.
    ///   - context: The §9.5 context string of the key's role (`""` for MLS
    ///     content, `"SCP-ACTIVE-SIGNATURE-V1"` and the like).
    /// - Returns: The 4,732-byte composite signature field.
    /// - Throws: ``PlatformError/keyNotFound(_:)`` if the handle is unknown,
    ///   ``PlatformError/wrongKeyType(_:)`` if it names another key type,
    ///   ``PlatformError/biometricAuthenticationFailed(_:)`` if biometric
    ///   gating is active and authentication fails,
    ///   ``PlatformError/keychainError(_:)`` for Keychain failures, and the
    ///   bridge helper's `ScpError` for a context string §9.5 does not
    ///   register or a seed it refuses.
    @concurrent
    func signComposite(_ keyHandle: String, message: Data, context: String) async throws -> Data {
        let storedType = try fetchKeyType(for: keyHandle)
        switch storedType {
        case .compositeSigning:
            return try signWithSeed(keyHandle, message: message, context: context)
        case .ed25519, .hpkeMlKem1024P384:
            throw PlatformError.wrongKeyType(
                "signComposite requires a composite signing key; handle '\(keyHandle)' is \(storedType.rawValue)"
            )
        }
    }

    // MARK: publicKey

    /// Returns the public key for any key handle: 32 bytes for Ed25519, the
    /// 2,689-byte composite encoding for composite signing, and the 1,665-byte
    /// KEM encoding for MLKEM1024-P384.
    ///
    /// Reads the cached public key from Keychain metadata attributes. This
    /// does NOT access key material and therefore does NOT trigger biometric
    /// prompts on gated keys. Without a cached copy of the expected length,
    /// the key's private bytes are read and the public key derived from them
    /// (legacy items that predate the metadata cache).
    ///
    /// - Parameter keyHandle: The key id returned by
    ///   ``generateKeypair(keyType:)``.
    /// - Returns: The raw public key bytes.
    /// - Throws: ``PlatformError/keyNotFound(_:)`` if the handle is unknown,
    ///   ``PlatformError/keychainError(_:)`` for Keychain failures,
    ///   ``PlatformError/custodyError(_:)`` if the stored key type is unknown
    ///   or the derivation fails.
    ///
    /// See ADR-025 Key custody and ADR-006 `public_key`.
    @concurrent
    func publicKey(_ keyHandle: String) async throws -> Data {
        let metadata = try fetchMetadata(for: keyHandle)
        let keyType = try Self.keyType(of: metadata, handle: keyHandle)

        // Read from metadata cache (attributes only -- no biometric prompt).
        let expectedLength = switch keyType {
        case .ed25519: 32
        case .compositeSigning: 2689
        case .hpkeMlKem1024P384: 1665
        }
        if let pubKeyBase64 = metadata.publicKeyBase64,
           let pubKeyData = Data(base64Encoded: pubKeyBase64),
           pubKeyData.count == expectedLength {
            return pubKeyData
        }

        return try legacyPublicKey(keyHandle) { privateKeyBytes in
            switch keyType {
            case .ed25519:
                try Curve25519.Signing.PrivateKey(rawRepresentation: privateKeyBytes).publicKey.rawRepresentation
            case .compositeSigning:
                try compositePublicKey(seed: privateKeyBytes)
            case .hpkeMlKem1024P384:
                try mlkem1024p384PublicKey(seed: privateKeyBytes)
            }
        }
    }

    /// Derives a public key from the private bytes of a legacy item stored
    /// before metadata caching. Reading the bytes WILL trigger a biometric
    /// prompt if the item is gated.
    private nonisolated func legacyPublicKey(
        _ keyHandle: String,
        derive: (Data) throws -> Data
    ) throws -> Data {
        var privateKeyBytes = try fetchPrivateKeyBytes(for: keyHandle)
        defer { privateKeyBytes.resetBytes(in: 0 ..< privateKeyBytes.count) }
        do {
            return try derive(privateKeyBytes)
        } catch {
            throw PlatformError.custodyError(
                "Public key derivation failed for handle '\(keyHandle)': \(error.localizedDescription)"
            )
        }
    }

    // MARK: destroyKey

    /// Deletes the key `keyHandle` names and returns a destruction
    /// attestation after confirming that it no longer exists. No pseudonym
    /// item exists to delete: a pseudonym is a public point derived on
    /// demand from the identity seed, so once the seed is gone no pseudonym
    /// of this identity can be derived again (§9.10.4.A).
    ///
    /// ## Deletion verification
    ///
    /// Every key is its one generic-password item, so this deletes the item
    /// under the id's account whatever its label records, an undecodable or
    /// retired one included: the custody contract destroys whatever the id
    /// names. After the delete this method re-fetches, and if the re-fetch
    /// finds the item it throws ``PlatformError/destructionFailed(_:)``.
    ///
    /// ## Attestation
    ///
    /// Returns a ``DestructionAttestation`` with `method: .softwareOnly` and
    /// `confirmed: true`. The `.softwareOnly` method reflects that this
    /// adapter observes only the Keychain deletion (ADR-025 criterion 9,
    /// §9.15).
    ///
    /// - Parameter keyHandle: The key id returned by
    ///   ``generateKeypair(keyType:)``.
    /// - Returns: A ``DestructionAttestation`` confirming software deletion.
    /// - Throws: ``PlatformError/keyNotFound(_:)`` if no item exists,
    ///   ``PlatformError/destructionFailed(_:)`` if the item persists after
    ///   deletion, ``PlatformError/keychainError(_:)`` for other Keychain
    ///   failures.
    ///
    /// See ADR-025 Key destruction attestation and 9.15.
    @concurrent
    @discardableResult
    func destroyKey(_ keyHandle: String) async throws -> DestructionAttestation {
        let deleteStatus = SecItemDelete(baseQuery(for: keyHandle) as CFDictionary)
        switch deleteStatus {
        case errSecSuccess:
            break
        case errSecItemNotFound:
            throw PlatformError.keyNotFound(keyHandle)
        default:
            throw PlatformError.keychainError(deleteStatus)
        }

        // Confirm deletion by attempting a re-fetch.
        guard itemAbsent(handle: keyHandle) else {
            // An item is still present -- destruction cannot be confirmed.
            throw PlatformError.destructionFailed(keyHandle)
        }

        return DestructionAttestation(method: .softwareOnly, confirmed: true)
    }

    // MARK: decapsulate

    /// Returns the 32-byte KEM shared secret of `enc` under the
    /// MLKEM1024-P384 HPKE key `keyHandle` (ADR-073 decision 7).
    ///
    /// Reads the key's 32-byte seed from the Keychain, passes it to the shared
    /// Rust helper `mlkem1024p384Decapsulate`, and wipes the local copy. No
    /// Apple key store runs ML-KEM, so the KEM runs in the SDK (spec 17 §17.8).
    /// A key of any other type is refused before key material is touched.
    ///
    /// - Parameters:
    ///   - keyHandle: The key id of an `"hpke-mlkem1024-p384"` key.
    ///   - enc: The 1,665-byte encapsulation.
    /// - Returns: 32-byte shared secret.
    /// - Throws: ``PlatformError/keyNotFound(_:)`` if the handle is unknown,
    ///   ``PlatformError/wrongKeyType(_:)`` if it names another key type,
    ///   ``PlatformError/biometricAuthenticationFailed(_:)`` if biometric
    ///   gating is active and authentication fails,
    ///   ``PlatformError/keychainError(_:)`` for Keychain failures, and
    ///   ``ScpError/Crypto(msg:code:)`` with `SCP-CRYPTO-4076` for an `enc`
    ///   that is not 1,665 bytes or whose P-384 part lacks its uncompressed
    ///   tag, checked before any Keychain item is read. The shared helper
    ///   checks the point itself before it expands the seed.
    @concurrent
    func decapsulate(_ keyHandle: String, enc: Data) async throws -> Data {
        try Self.checkEnc(enc)
        let storedType = try fetchKeyType(for: keyHandle)
        switch storedType {
        case .hpkeMlKem1024P384:
            break
        case .ed25519, .compositeSigning:
            throw PlatformError.wrongKeyType(
                "decapsulate requires an MLKEM1024-P384 key; '\(keyHandle)' is \(storedType.rawValue)"
            )
        }
        var seed = try fetchPrivateKeyBytes(for: keyHandle)
        defer { seed.resetBytes(in: 0 ..< seed.count) }
        return try mlkem1024p384Decapsulate(seed: seed, enc: enc)
    }

    /// The length of an MLKEM1024-P384 `enc`: 1,568 ML-KEM bytes, then a
    /// 97-byte P-384 point (spec §9.5).
    private static let encLength = 1665

    /// The offset of the `enc`'s P-384 point, whose first byte is `0x04`.
    private static let encPointOffset = 1568

    /// Refuses an `enc` that is not 1,665 bytes or whose P-384 part lacks the
    /// uncompressed tag with `SCP-CRYPTO-4076`, the code every custody reports.
    private static func checkEnc(_ enc: Data) throws {
        guard enc.count == encLength,
              enc[enc.startIndex + encPointOffset] == 0x04
        else {
            throw ScpError.Crypto(
                msg: "enc must be \(encLength) bytes ending in an uncompressed P-384 point, got \(enc.count) bytes",
                code: "SCP-CRYPTO-4076"
            )
        }
    }

    // MARK: derivePseudonym

    /// Derives the deterministic, context-scoped P-256 pseudonym of an
    /// Ed25519 identity key (spec §9.10.4.A) and returns its 33-byte
    /// compressed point.
    ///
    /// Reads the Ed25519 seed for `keyHandle` from Keychain (native software
    /// custody keys the recipe on this seed, §9.10.4 native interim), passes
    /// it to the shared Rust helper `p256SoftwarePseudonymPoint`, and wipes
    /// the local copy. The helper runs `pseudonym_secret = HKDF-SHA256(seed,
    /// "scp-pseudonym-secret-v1")`, `context_seed = HMAC-SHA256(
    /// pseudonym_secret, contextId || "scp-pseudonym")`, the FIPS 186-5
    /// A.2.1 reduction to a scalar, and returns the point. No pseudonym key
    /// is stored, and none can sign.
    ///
    /// **CRITICAL:** The HMAC key is derived from the private seed. Keying it
    /// on the public key would be a membership-enumeration oracle: anyone who
    /// knows a member's public key could compute their pseudonym for any
    /// context and check relay subscriptions.
    ///
    /// - Parameters:
    ///   - keyHandle: The handle of the **identity** Ed25519 key.
    ///   - contextId: The raw context ID bytes.
    /// - Returns: The 33-byte SEC1 compressed P-256 point.
    /// - Throws: ``PlatformError/wrongKeyType(_:)`` if `keyHandle` is not an
    ///   Ed25519 key, ``PlatformError/keyNotFound(_:)`` if the handle is
    ///   unknown (including after ``destroyKey(_:)``),
    ///   ``PlatformError/biometricAuthenticationFailed(_:)`` if biometric
    ///   gating is active and authentication fails,
    ///   ``PlatformError/keychainError(_:)`` for Keychain failures. The
    ///   shared Rust helper's error propagates unchanged:
    ///   ``ScpError/Validation(msg:code:)`` with `SCP-VALID-7005` if the seed
    ///   is not 32 bytes. Any other error surfaces as
    ///   ``PlatformError/custodyError(_:)``.
    ///
    /// See spec §9.10.4.A and `derive_pseudonym` in
    /// `scp-crypto/src/pseudonym.rs` for the Rust reference.
    @concurrent
    func derivePseudonym(
        _ keyHandle: String,
        contextId: Data
    ) async throws -> Data {
        try derivePseudonymPoint(
            method: "derivePseudonym",
            identityHandle: keyHandle,
            contextId: contextId,
            epoch: nil
        )
    }

    // MARK: deriveRotatablePseudonym

    /// Derives the deterministic, context-scoped, epoch-rotatable P-256
    /// pseudonym of an Ed25519 identity key (rotation per spec §9.10.4.1,
    /// derivation per §9.10.4.A) and returns its 33-byte compressed point.
    ///
    /// Identical to ``derivePseudonym(_:contextId:)`` except that the
    /// context seed is `HMAC-SHA256(pseudonym_secret,
    /// contextId || BE64(pseudonymEpoch) || "scp-pseudonym-v2")`.
    ///
    /// - Parameters:
    ///   - keyHandle: The handle of the **identity** Ed25519 key.
    ///   - contextId: The raw context ID bytes.
    ///   - pseudonymEpoch: The rotation epoch.
    /// - Returns: The 33-byte SEC1 compressed P-256 point.
    /// - Throws: The same errors as ``derivePseudonym(_:contextId:)``.
    @concurrent
    func deriveRotatablePseudonym(
        _ keyHandle: String,
        contextId: Data,
        pseudonymEpoch: UInt64
    ) async throws -> Data {
        try derivePseudonymPoint(
            method: "deriveRotatablePseudonym",
            identityHandle: keyHandle,
            contextId: contextId,
            epoch: pseudonymEpoch
        )
    }

    // MARK: custodyType

    /// Returns the custody type of the key `keyHandle` names, in the
    /// vocabulary the bridge reads (`KeyCustodyProvider.custody_type`): the
    /// custody string recorded in the key's label at mint, never one derived
    /// from the key type.
    ///
    /// - Every key this adapter mints is recorded as `"software"`, or
    ///   `"software_biometric"` when it was minted under
    ///   ``BiometricPolicy/required`` (ADR-025's `CustodyType.keychain`).
    /// - An id whose record the Keychain does not return, or whose recorded
    ///   custody is neither of those strings, is `"in_memory"`, the weakest
    ///   custody the bridge knows, so no key is reported stronger than it is.
    ///
    /// The lookup reads attributes only and never prompts.
    ///
    /// See ADR-025 criterion 1, Biometric gating, and 17.8 of the SCP
    /// specification.
    ///
    /// - Parameter keyHandle: The key id.
    /// - Returns: `"software"`, `"software_biometric"` or `"in_memory"`.
    nonisolated func custodyType(_ keyHandle: String) -> String {
        guard let recorded = try? fetchMetadata(for: keyHandle).custodyType else { return "in_memory" }
        switch recorded {
        case "software", "software_biometric":
            return recorded
        default:
            return "in_memory"
        }
    }
}

// MARK: - UniFFI KeyCustodyProvider conformance

/// `AppleKeyCustody` as the bridge's `KeyCustodyProvider` (ADR-025): each
/// witness forwards to the Swift-idiomatic method above and converts every
/// failure into the one error type UniFFI accepts from a callback, `ScpError`.
///
/// Error mapping follows the host contract on `KeyCustodyProvider` in
/// `crates/scp-ffi/uniffi/src/lib.rs`:
/// - an `ScpError` from the shared Rust helpers passes through unchanged;
/// - ``PlatformError/keyNotFound(_:)`` becomes `SCP-CRYPTO-4006`, which the
///   bridge reports as key-not-found;
/// - every other failure becomes `SCP-CRYPTO-4060`, the custody error,
///   carrying the adapter's description.
///
/// The adapter holds Ed25519 keys, composite signing seeds and
/// MLKEM1024-P384 seeds in the Keychain.
extension AppleKeyCustody: KeyCustodyProvider {
    /// Code the bridge reports as key-not-found.
    private nonisolated static let keyNotFoundCode = "SCP-CRYPTO-4006"
    /// Code the bridge reports as a custody failure.
    private nonisolated static let custodyErrorCode = "SCP-CRYPTO-4060"

    /// Converts any adapter failure into the `ScpError` the bridge accepts.
    private nonisolated static func providerError(_ error: Error) -> ScpError {
        switch error {
        case let scpError as ScpError:
            scpError
        case let PlatformError.keyNotFound(handle):
            .Crypto(msg: "Key not found for key id '\(handle)'", code: keyNotFoundCode)
        default:
            .Crypto(msg: error.localizedDescription, code: custodyErrorCode)
        }
    }

    /// Runs `body` and rethrows its failure as an `ScpError`.
    private nonisolated static func bridged<T>(_ body: () async throws -> T) async throws -> T {
        do {
            return try await body()
        } catch {
            throw providerError(error)
        }
    }

    public func sign(keyId: String, message: Data) async throws -> Data {
        try await Self.bridged { try await sign(keyId, data: message) }
    }

    public func signComposite(keyId: String, message: Data, context: String) async throws -> Data {
        try await Self.bridged { try await signComposite(keyId, message: message, context: context) }
    }

    public func getPublicKey(keyId: String) async throws -> CustodyPublicKey {
        try await Self.bridged {
            let keyType: CustodyKeyType = switch try fetchKeyType(for: keyId) {
            case .ed25519: .ed25519
            case .compositeSigning: .compositeSigning
            case .hpkeMlKem1024P384: .hpkeMlKem1024P384
            }
            let role = try fetchRole(for: keyId).custodyKeyRole
            let publicKey = try await publicKey(keyId)
            return CustodyPublicKey(keyType: keyType, publicKey: publicKey, role: role)
        }
    }

    public func destroyKey(keyId: String) async throws {
        try await Self.bridged { _ = try await destroyKey(keyId) }
    }

    public func generateKeypair(keyType: CustodyKeyType, role: CustodyKeyRole) async throws -> String {
        try await Self.bridged {
            let adapterType: KeyType = switch keyType {
            case .ed25519: .ed25519
            case .compositeSigning: .compositeSigning
            case .hpkeMlKem1024P384: .hpkeMlKem1024P384
            }
            return try mintKey(keyType: adapterType, role: role)
        }
    }

    public func decapsulate(keyId: String, enc: Data) async throws -> Data {
        try await Self.bridged { try await decapsulate(keyId, enc: enc) }
    }

    public func derivePseudonym(keyId: String, contextId: Data) async throws -> Data {
        try await Self.bridged { try await derivePseudonym(keyId, contextId: contextId) }
    }

    public func deriveRotatablePseudonym(
        keyId: String,
        contextId: Data,
        pseudonymEpoch: UInt64
    ) async throws -> Data {
        try await Self.bridged {
            try await deriveRotatablePseudonym(keyId, contextId: contextId, pseudonymEpoch: pseudonymEpoch)
        }
    }

    public nonisolated func custodyType(keyId: String) -> String {
        custodyType(keyId)
    }
}
