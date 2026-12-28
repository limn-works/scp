//! Transport configuration.
//!
//! [`TransportConfig`] is the configuration struct passed to
//! [`TransportManager`](crate::TransportManager) at initialization. It carries
//! explicit relay URLs, an optional bootstrap domain for `.well-known/scp`
//! discovery, and deduplication cache parameters.

use std::time::Duration;

use crate::profile::TransportProfile;

// ---------------------------------------------------------------------------
// TransportConfig
// ---------------------------------------------------------------------------

/// Default maximum publish jitter in milliseconds for cross-relay fanout
/// decorrelation (§9.10.10, §9.10.11).
///
/// When publishing to multiple relays, a random delay drawn from
/// `[0, max_publish_jitter_ms)` is applied independently to each relay
/// submission after the first. This prevents an observer monitoring multiple
/// relays from correlating that the same message was published simultaneously.
///
/// Set to 0 to disable jitter.
const DEFAULT_MAX_PUBLISH_JITTER_MS: u64 = 200;

/// Default deduplication cache capacity (number of entries).
///
/// See ADR-012 acceptance criterion 3 for the rationale behind 10,000 entries.
const DEFAULT_DEDUP_CACHE_SIZE: usize = 10_000;

/// Default deduplication cache entry TTL (24 hours per spec §9.8.2(b)).
///
/// The spec requires "10,000 envelopes or 24 hours, whichever is larger" for
/// the deduplication sliding window. Entries older than this duration are
/// evicted even if the capacity has not been reached. This prevents stale
/// entries from consuming memory in low-throughput scenarios.
const DEFAULT_DEDUP_CACHE_TTL: Duration = Duration::from_hours(24);

/// Transport layer configuration.
///
/// Passed to [`TransportManager::with_config`](crate::TransportManager::with_config)
/// at initialization. Carries a transport profile for device-class-aware
/// defaults, explicit relay URLs, an optional bootstrap domain for
/// `.well-known/scp` discovery, and deduplication cache parameters.
///
/// # Defaults
///
/// ```rust
/// use scp_transport::config::TransportConfig;
/// use scp_transport::profile::TransportProfile;
/// use std::time::Duration;
///
/// let config = TransportConfig::default();
/// assert!(config.relay_urls.is_empty());
/// assert!(config.bootstrap_domain.is_none());
/// assert_eq!(config.dedup_cache_size, 10_000);
/// assert_eq!(config.dedup_cache_ttl, Duration::from_secs(86_400));
/// assert_eq!(config.max_publish_jitter_ms, 200);
/// // Profile is platform-inferred by default.
/// let _ = config.profile;
/// ```
///
/// See ADR-032 in `.docs/adrs/phase-2.md` for bootstrap design and
/// ADR-036 for transport profile design.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Transport profile controlling device-class-aware connection behavior.
    ///
    /// Determines default values for minimum relay count, maximum connection
    /// count, reconnect backoff range, and cover traffic tier. Inferred from
    /// the platform at initialization via
    /// [`TransportProfile::platform_default`], overridable explicitly.
    ///
    /// See spec section 10.13 and ADR-036 in `.docs/adrs/phase-2.md`.
    pub profile: TransportProfile,

    /// Explicit relay URLs provided at SDK initialization.
    ///
    /// Highest trust level in the bootstrap priority chain (section 18.5.1
    /// level 1). When non-empty, the resolver returns these URLs without
    /// trying lower priority levels.
    pub relay_urls: Vec<String>,

    /// Optional domain for `.well-known/scp` relay discovery.
    ///
    /// When set, the resolver fetches `https://<domain>/.well-known/scp` and
    /// extracts the `relay` field (section 18.3). This is priority level 3
    /// in the bootstrap chain.
    pub bootstrap_domain: Option<String>,

    /// Maximum number of entries in the deduplication cache.
    ///
    /// The dedup cache tracks recently seen [`BlobId`](crate::BlobId) values
    /// to prevent duplicate envelope delivery in merged subscription streams.
    /// Defaults to 10,000 entries (ADR-012 acceptance criterion 3).
    pub dedup_cache_size: usize,

    /// Time-to-live for deduplication cache entries.
    ///
    /// Entries older than this duration are evicted even if the cache has not
    /// reached capacity. Defaults to 24 hours per spec §9.8.2(b). This
    /// prevents stale entries from consuming memory in low-throughput scenarios
    /// and ensures that a slow relay delivering a blob after the LRU entry was
    /// evicted does not bypass deduplication.
    pub dedup_cache_ttl: Duration,

    /// Maximum publish jitter in milliseconds for cross-relay fanout
    /// decorrelation (§9.10.10, §9.10.11).
    ///
    /// When publishing to N relays (N > 1), the first relay receives the
    /// message immediately (zero delay). Each subsequent relay submission is
    /// delayed by a random duration drawn independently from the uniform
    /// distribution `[0, max_publish_jitter_ms)`. This prevents an observer
    /// watching multiple relays from using timing correlation to link
    /// simultaneous publishes to the same sender.
    ///
    /// Defaults to 200ms. Set to 0 to disable jitter (all relays receive
    /// the message without delay).
    ///
    /// Complements relay-side delivery jitter (§9.10.10) which decorrelates
    /// the relay-to-subscriber path. This field decorrelates the
    /// client-to-relay path across multiple relays.
    pub max_publish_jitter_ms: u64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            profile: TransportProfile::platform_default(),
            relay_urls: Vec::new(),
            bootstrap_domain: None,
            dedup_cache_size: DEFAULT_DEDUP_CACHE_SIZE,
            dedup_cache_ttl: DEFAULT_DEDUP_CACHE_TTL,
            max_publish_jitter_ms: DEFAULT_MAX_PUBLISH_JITTER_MS,
        }
    }
}

impl TransportConfig {
    /// Creates a new `TransportConfig` with explicit relay URLs.
    ///
    /// All other fields use their defaults.
    #[must_use]
    pub fn with_relay_urls(relay_urls: Vec<String>) -> Self {
        Self {
            relay_urls,
            ..Self::default()
        }
    }

    /// Creates a new `TransportConfig` with a bootstrap domain.
    ///
    /// All other fields use their defaults.
    #[must_use]
    pub fn with_bootstrap_domain(domain: String) -> Self {
        Self {
            bootstrap_domain: Some(domain),
            ..Self::default()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    use crate::profile::TransportProfile;

    #[test]
    fn transport_config_default_values() {
        let config = TransportConfig::default();
        assert_eq!(config.profile, TransportProfile::platform_default());
        assert_eq!(config.relay_urls, [] as [String; 0]);
        assert!(config.bootstrap_domain.is_none());
        assert_eq!(config.dedup_cache_size, 10_000);
        assert_eq!(config.dedup_cache_ttl, Duration::from_hours(24));
        assert_eq!(config.max_publish_jitter_ms, 200);
    }

    #[test]
    fn transport_config_default_has_platform_inferred_profile() {
        let config = TransportConfig::default();
        // On macOS, platform default is Desktop per §10.13.1.
        #[cfg(target_os = "macos")]
        assert_eq!(config.profile, TransportProfile::Desktop);
        // On any platform, the profile must be a valid variant.
        let _ = config.profile.min_relays();
    }

    #[test]
    fn transport_config_with_relay_urls_preserves_profile() {
        let config = TransportConfig::with_relay_urls(vec!["wss://r.example.com/scp/v1".into()]);
        assert_eq!(config.profile, TransportProfile::platform_default());
    }

    #[test]
    fn transport_config_with_bootstrap_domain_preserves_profile() {
        let config = TransportConfig::with_bootstrap_domain("example.com".into());
        assert_eq!(config.profile, TransportProfile::platform_default());
    }

    #[test]
    fn transport_config_explicit_profile_override() {
        let config = TransportConfig {
            profile: TransportProfile::Server,
            ..TransportConfig::default()
        };
        assert_eq!(config.profile, TransportProfile::Server);
    }

    #[test]
    fn transport_config_with_relay_urls_sets_urls() {
        let urls = vec![
            "wss://relay1.example.com/scp/v1".to_owned(),
            "wss://relay2.example.com/scp/v1".to_owned(),
        ];
        let config = TransportConfig::with_relay_urls(urls.clone());
        assert_eq!(config.relay_urls, urls);
        assert!(config.bootstrap_domain.is_none());
    }

    #[test]
    fn transport_config_with_bootstrap_domain_sets_domain() {
        let config = TransportConfig::with_bootstrap_domain("example.com".to_owned());
        assert_eq!(config.relay_urls, [] as [String; 0]);
        assert_eq!(config.bootstrap_domain.as_deref(), Some("example.com"));
    }
}
