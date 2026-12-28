// The key id source of every custody test that mints through a
// Keychain-backed adapter. It hands `AppleKeyCustody` random canonical
// decimal ids and remembers each one, so a test asserts absence for exactly
// the ids it drew and its suite's `deinit` deletes whatever those ids left in
// the Keychain, whichever path the test exited by.

#if os(iOS) || os(macOS)

    import Foundation
    import os
    @testable import SCP
    import Security

    final class KeyIdRecorder: Sendable {
        private let ids = OSAllocatedUnfairLock<[String]>(initialState: [])

        /// Draws a fresh id and records it.
        func next() -> String {
            let id = String(UInt64.random(in: .min ... .max))
            ids.withLock { $0.append(id) }
            return id
        }

        /// Every id drawn so far, in order.
        var drawn: [String] {
            ids.withLock { $0 }
        }

        /// The adapter tests use: the internal initializer with this
        /// recorder's ids under `policy`.
        func custody(policy: BiometricPolicy = .none) -> AppleKeyCustody {
            AppleKeyCustody(
                accessGroup: nil,
                biometricPolicy: policy,
                newKeyId: { [self] in next() }
            )
        }

        /// Deletes every Keychain item a drawn id names.
        func purge() {
            Self.purge(drawn)
        }

        /// Deletes every generic-password item of each id's account, under
        /// any service. A status other than success is not an error: the
        /// item is already gone or was never writable by this process.
        static func purge(_ handles: [String]) {
            for handle in handles {
                SecItemDelete([
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrAccount as String: "scp.key.\(handle)"
                ] as CFDictionary)
            }
        }

        /// Whether the generic-password item of `handle` exists under the
        /// adapter's service.
        static func itemExists(_ handle: String) -> Bool {
            SecItemCopyMatching([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: AppleKeyCustody.itemService,
                kSecAttrAccount as String: "scp.key.\(handle)",
                kSecMatchLimit as String: kSecMatchLimitOne
            ] as CFDictionary, nil) == errSecSuccess
        }

        /// The attributes of the generic-password item of `handle` under the
        /// adapter's service, or `nil` when there is none. Reads no data.
        static func attributes(_ handle: String) -> [String: Any]? {
            var result: AnyObject?
            let status = SecItemCopyMatching([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: AppleKeyCustody.itemService,
                kSecAttrAccount as String: "scp.key.\(handle)",
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne
            ] as CFDictionary, &result)
            guard status == errSecSuccess else { return nil }
            return result as? [String: Any]
        }

        /// The `kSecValueData` of the generic-password item of `handle` under
        /// the adapter's service, or `nil` when there is none.
        static func storedData(_ handle: String) -> Data? {
            var result: AnyObject?
            let status = SecItemCopyMatching([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: AppleKeyCustody.itemService,
                kSecAttrAccount as String: "scp.key.\(handle)",
                kSecReturnData as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne
            ] as CFDictionary, &result)
            guard status == errSecSuccess else { return nil }
            return result as? Data
        }
    }

#endif // os(iOS) || os(macOS)
