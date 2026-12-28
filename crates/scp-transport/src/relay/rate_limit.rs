//! Shared rate limiting and connection tracking across all transport handlers.
//!
//! All transports share a single publish rate limiter and connection tracker
//! so that a client cannot bypass limits by connecting through multiple
//! transports (spec §10.14.3, ADR-037 AC3).
//!
//! The subscribe rate limiter is per-connection (not shared) per ADR-004.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use super::source_prefix::{Ipv6SourcePrefix, SourcePrefix};

// ---------------------------------------------------------------------------
// Token bucket (shared algorithm)
// ---------------------------------------------------------------------------

/// Single token-bucket implementation used by both publish and subscribe limiters.
///
/// Tokens are replenished lazily on each `check()` call rather than via a
/// background task. The bucket capacity equals `rate_per_second` to allow
/// short bursts up to the per-second rate.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    /// Remaining tokens in this bucket.
    tokens: f64,
    /// Last time tokens were refilled.
    last_refill: Instant,
    /// Tokens replenished per second.
    rate_per_second: f64,
    /// Maximum bucket capacity.
    capacity: f64,
}

impl TokenBucket {
    /// Creates a new token bucket with the given rate and capacity, starting full.
    pub(crate) fn new(rate_per_second: f64, capacity: f64) -> Self {
        Self {
            tokens: capacity,
            last_refill: Instant::now(),
            rate_per_second,
            capacity,
        }
    }

    /// Checks whether a single token is available. Returns `true` if the
    /// operation should proceed, `false` if rate-limited.
    pub(crate) fn check(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = elapsed
            .mul_add(self.rate_per_second, self.tokens)
            .min(self.capacity);
        self.last_refill = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Publish rate limiter (shared across transports)
// ---------------------------------------------------------------------------

/// The source a per-source limit counts one request against (ADR-004
/// `rate_limit_publish` and `ipv6_source_prefix`,
/// `10-infrastructure-and-self-hosting.md` §10.12.4 **Caps**).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateSource {
    /// A connection to one of the node's listeners from this address. The
    /// limiter keys it on the address's source prefix, so the connections of
    /// one IPv4 address, or of one IPv6 `/64` under the default, share one
    /// allowance.
    Address(IpAddr),
    /// A session a bridge node opened to this node. The limiter keys it on
    /// the `source_tag` of the session's `BRIDGE_SESSION_OPEN` on the bridge
    /// connection whose owner ID is `bridge`, so the sessions of one source
    /// prefix on that connection share one allowance, as that prefix's
    /// connections share one at a directly reachable node.
    BridgeSession {
        /// The owner ID of the bridge connection that carries the session.
        bridge: u64,
        /// The session's `source_tag`.
        source_tag: [u8; 16],
    },
}

impl From<IpAddr> for RateSource {
    fn from(ip: IpAddr) -> Self {
        Self::Address(ip)
    }
}

/// The key one token bucket is held under: a source prefix, or a source
/// tag on one bridge connection. A tag names a prefix only on the connection
/// that carried it (§10.12.4 **Source tag**), so the key holds both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RateKey {
    Prefix(SourcePrefix),
    Tag { bridge: u64, source_tag: [u8; 16] },
}

/// The most source tags one bridge connection holds a token bucket for
/// (`10-infrastructure-and-self-hosting.md` §10.12.4 **Caps**).
///
/// The bridge chooses every tag, so without it a bridge could create one bucket per
/// tag it invents; a bucket leaves the count when cleanup evicts it.
pub const SOURCE_TAGS_PER_BRIDGE: usize = 1024;

/// Why [`PublishRateLimiter::admit`] refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RateRefusal {
    /// The source's bucket is empty (ADR-004 `rate_limit_publish`).
    #[error("the source's publish rate is exceeded")]
    Exceeded,
    /// The bridge connection already holds a bucket for
    /// [`SOURCE_TAGS_PER_BRIDGE`] source tags, and the request carries
    /// another (§10.12.4 **Caps**).
    #[error("the bridge connection holds the most source tags a node keeps")]
    SourceTagsExhausted,
}

/// The buckets, and how many each bridge connection's tags hold.
#[derive(Default)]
struct Buckets {
    map: HashMap<RateKey, TokenBucket>,
    tags: HashMap<u64, usize>,
}

/// Shared rate limiter state mapping each source to its token bucket.
///
/// Shared across WebSocket, QUIC, and UDP/DTLS handlers so that one source
/// prefix cannot exceed its publish rate by distributing requests across
/// connections or transports.
///
/// The rate and the IPv6 prefix length are fixed at construction time to
/// ensure consistent behavior regardless of which transport checks first.
#[derive(Clone)]
pub struct PublishRateLimiter {
    inner: Arc<tokio::sync::Mutex<Buckets>>,
    /// Fixed rate per second (set once, used by all transports).
    rate: u32,
    /// The leading bits of an IPv6 source address that key its bucket.
    ipv6_source_prefix: Ipv6SourcePrefix,
}

impl PublishRateLimiter {
    /// Creates a new empty publish rate limiter with the given rate per
    /// source prefix, keying an IPv6 address on its leading
    /// `ipv6_source_prefix` bits (ADR-004).
    #[must_use]
    pub fn new(rate_per_second: u32, ipv6_source_prefix: Ipv6SourcePrefix) -> Self {
        Self {
            inner: Arc::new(tokio::sync::Mutex::new(Buckets::default())),
            rate: rate_per_second,
            ipv6_source_prefix,
        }
    }

    /// Checks whether a publish from `source` is allowed under the token
    /// bucket of its source prefix, or of its session's source tag. Returns
    /// `true` if the publish should proceed, `false` if refused.
    pub async fn check(&self, source: impl Into<RateSource>) -> bool {
        self.admit(source).await.is_ok()
    }

    /// Takes one token from the bucket of `source`'s source prefix, or of
    /// its session's source tag on its bridge connection.
    ///
    /// # Errors
    ///
    /// [`RateRefusal::Exceeded`] when the bucket is empty, and
    /// [`RateRefusal::SourceTagsExhausted`] when the request names a source
    /// tag its bridge connection holds no bucket for and that connection
    /// holds [`SOURCE_TAGS_PER_BRIDGE`] already.
    #[allow(clippy::significant_drop_tightening)]
    pub async fn admit(&self, source: impl Into<RateSource>) -> Result<(), RateRefusal> {
        let key = match source.into() {
            RateSource::Address(ip) => {
                RateKey::Prefix(SourcePrefix::of(ip, self.ipv6_source_prefix))
            }
            RateSource::BridgeSession { bridge, source_tag } => RateKey::Tag { bridge, source_tag },
        };
        let mut held = self.inner.lock().await;
        let Buckets { map, tags } = &mut *held;
        if let RateKey::Tag { bridge, .. } = key
            && !map.contains_key(&key)
        {
            let count = tags.entry(bridge).or_default();
            if *count >= SOURCE_TAGS_PER_BRIDGE {
                return Err(RateRefusal::SourceTagsExhausted);
            }
            *count += 1;
        }
        let rate = f64::from(self.rate);
        let bucket = map
            .entry(key)
            .or_insert_with(|| TokenBucket::new(rate, rate));
        if bucket.check() {
            Ok(())
        } else {
            Err(RateRefusal::Exceeded)
        }
    }

    /// The buckets the limiter holds, for tests.
    #[cfg(test)]
    pub(crate) async fn buckets(&self) -> usize {
        self.inner.lock().await.map.len()
    }

    /// Evicts every bucket last refilled `cutoff` or more before `now`, and
    /// takes each evicted tag bucket off its bridge connection's count.
    fn evict(held: &mut Buckets, now: Instant, cutoff: Duration) -> usize {
        let Buckets { map, tags } = held;
        let before = map.len();
        map.retain(|key, bucket| {
            let keep = now.duration_since(bucket.last_refill) < cutoff;
            if !keep
                && let RateKey::Tag { bridge, .. } = key
                && let Some(count) = tags.get_mut(bridge)
            {
                *count = count.saturating_sub(1);
            }
            keep
        });
        tags.retain(|_, count| *count > 0);
        before - map.len()
    }

    /// Runs the background cleanup task that periodically evicts stale buckets.
    ///
    /// Buckets that haven't been refilled within `cutoff` are removed to
    /// prevent unbounded `HashMap` growth. Run this once for the shared
    /// `PublishRateLimiter` instance.
    pub async fn cleanup_loop(
        &self,
        interval: Duration,
        cutoff: Duration,
        token: CancellationToken,
    ) {
        let mut ticker = tokio::time::interval(interval);

        loop {
            tokio::select! {
                biased;
                () = token.cancelled() => break,
                _ = ticker.tick() => {}
            }

            let now = Instant::now();
            let mut limiter = self.inner.lock().await;
            let evicted = Self::evict(&mut limiter, now, cutoff);
            let remaining = limiter.map.len();
            drop(limiter);
            if evicted > 0 {
                tracing::debug!(evicted, remaining, "rate limiter cleanup complete");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Subscribe rate limiter (per-connection, NOT shared)
// ---------------------------------------------------------------------------

/// Per-connection token-bucket rate limiter for subscribe operations.
///
/// Unlike the publish rate limiter (which is per-IP and shared across
/// connections), the subscribe rate limiter is per-connection per ADR-004.
/// Each connection owns its own bucket — no shared state required.
pub struct SubscribeRateLimiter {
    bucket: TokenBucket,
}

impl SubscribeRateLimiter {
    /// Creates a new subscribe rate limiter with the given per-minute rate.
    #[must_use]
    pub fn new(rate_per_minute: u32) -> Self {
        let capacity = f64::from(rate_per_minute);
        Self {
            bucket: TokenBucket::new(capacity / 60.0, capacity),
        }
    }

    /// Checks whether a subscribe operation is allowed. Returns `true` if the
    /// operation should proceed, `false` if rate-limited.
    pub fn check(&mut self) -> bool {
        self.bucket.check()
    }
}

// ---------------------------------------------------------------------------
// Connection tracker (shared across transports)
// ---------------------------------------------------------------------------

/// Error returned when a connection is rejected due to per-IP limits.
#[derive(Debug)]
pub struct ConnectionLimitExceeded {
    /// The IP address that hit the limit.
    pub ip: IpAddr,
    /// Current connection count for this IP.
    pub current: usize,
    /// Maximum allowed per IP.
    pub max: usize,
}

impl std::fmt::Display for ConnectionLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "connection limit exceeded for {}: {}/{} connections",
            self.ip, self.current, self.max
        )
    }
}

/// Per-IP connection counter, shared across all transport listeners.
///
/// Ensures a single IP cannot hold more than `max_per_ip` connections across
/// all transports combined (WebSocket + QUIC + UDP/DTLS).
pub type ConnectionTracker = Arc<RwLock<HashMap<IpAddr, usize>>>;

/// Creates a new empty connection tracker.
#[must_use]
pub fn new_connection_tracker() -> ConnectionTracker {
    Arc::new(RwLock::new(HashMap::new()))
}

/// Atomically checks the per-IP limit (and optionally the total connection
/// limit) and registers the connection.
///
/// Returns `Ok(())` if the connection is allowed, or a
/// [`ConnectionLimitExceeded`] error if the per-IP budget or the total
/// connection budget is exhausted. Both checks and the increment happen
/// under a single write lock to prevent TOCTOU races.
///
/// Pass `Some(max_total)` to enforce a global connection cap alongside the
/// per-IP cap. Pass `None` to skip the total check (the caller may enforce
/// it separately or not at all).
///
/// # Errors
///
/// Returns [`ConnectionLimitExceeded`] if the per-IP or total connection
/// limit would be exceeded.
pub async fn register_connection(
    tracker: &ConnectionTracker,
    ip: IpAddr,
    max_per_ip: usize,
    max_total: Option<usize>,
) -> Result<(), ConnectionLimitExceeded> {
    let mut t = tracker.write().await;
    register_connection_inner(&mut t, ip, max_per_ip, max_total)
}

/// Inner implementation: operates on an already-locked tracker.
fn register_connection_inner(
    t: &mut HashMap<IpAddr, usize>,
    ip: IpAddr,
    max_per_ip: usize,
    max_total: Option<usize>,
) -> Result<(), ConnectionLimitExceeded> {
    // Check total connection limit.
    if let Some(limit) = max_total {
        let total: usize = t.values().sum();
        if total >= limit {
            return Err(ConnectionLimitExceeded {
                ip,
                current: total,
                max: limit,
            });
        }
    }

    let count = t.entry(ip).or_insert(0);
    if *count >= max_per_ip {
        Err(ConnectionLimitExceeded {
            ip,
            current: *count,
            max: max_per_ip,
        })
    } else {
        *count += 1;
        Ok(())
    }
}

/// Decrements the per-IP connection count. Removes the entry if it reaches 0.
pub async fn unregister_connection(tracker: &ConnectionTracker, ip: IpAddr) {
    let mut t = tracker.write().await;
    if let Some(count) = t.get_mut(&ip) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            t.remove(&ip);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_publish_rate_limiter_limits_across_callers() {
        let limiter = PublishRateLimiter::new(2, Ipv6SourcePrefix::DEFAULT);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();

        // Rate of 2 per second — start with 2 tokens.
        assert!(limiter.check(ip).await);
        assert!(limiter.check(ip).await);
        // Budget exhausted — third call should fail.
        assert!(!limiter.check(ip).await);
    }

    /// Two IPv6 addresses in one /64 share one publish allowance, an address
    /// of another /64 gets its own, and a narrower configured prefix splits
    /// them (ADR-004 `ipv6_source_prefix`).
    #[tokio::test]
    async fn publish_allowance_is_keyed_on_the_ipv6_source_prefix() {
        let limiter = PublishRateLimiter::new(1, Ipv6SourcePrefix::DEFAULT);
        let a: IpAddr = "2001:db8:1:2::a".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::b".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::a".parse().unwrap();
        assert!(limiter.check(a).await);
        assert!(!limiter.check(b).await, "one /64 shares one allowance");
        assert!(limiter.check(other).await, "another /64 gets its own");

        let narrow = PublishRateLimiter::new(1, Ipv6SourcePrefix::new(128).unwrap());
        assert!(narrow.check(a).await);
        assert!(narrow.check(b).await, "a /128 key splits the /64");
    }

    /// Sessions of one `source_tag` on one bridge connection share one
    /// allowance; another tag, another bridge connection, and an address
    /// each get their own (§10.12.4 **Caps**).
    #[tokio::test]
    async fn publish_allowance_of_a_bridge_session_is_keyed_on_its_tag_and_connection() {
        let limiter = PublishRateLimiter::new(1, Ipv6SourcePrefix::DEFAULT);
        let tagged = |bridge, tag| RateSource::BridgeSession {
            bridge,
            source_tag: [tag; 16],
        };
        assert!(limiter.check(tagged(1, 0xA)).await);
        assert!(
            !limiter.check(tagged(1, 0xA)).await,
            "one tag shares one allowance"
        );
        assert!(
            limiter.check(tagged(1, 0xB)).await,
            "another tag gets its own"
        );
        assert!(
            limiter.check(tagged(2, 0xA)).await,
            "another connection's tag is its own"
        );
        assert!(limiter.check("10.0.0.1".parse::<IpAddr>().unwrap()).await);
    }

    /// One bridge connection holds buckets for at most
    /// [`SOURCE_TAGS_PER_BRIDGE`] tags: a further tag is refused with a typed
    /// error, a tag it holds still works, another connection is unaffected,
    /// and an evicted tag frees its place.
    #[tokio::test]
    async fn a_bridge_connection_holds_a_bounded_number_of_source_tags() {
        let limiter = PublishRateLimiter::new(1, Ipv6SourcePrefix::DEFAULT);
        let tag = |bridge, n: usize| RateSource::BridgeSession {
            bridge,
            source_tag: u128::try_from(n).unwrap().to_be_bytes(),
        };
        for n in 0..SOURCE_TAGS_PER_BRIDGE {
            assert_eq!(limiter.admit(tag(1, n)).await, Ok(()));
        }
        assert_eq!(
            limiter.admit(tag(1, SOURCE_TAGS_PER_BRIDGE)).await,
            Err(RateRefusal::SourceTagsExhausted)
        );
        assert_eq!(limiter.buckets().await, SOURCE_TAGS_PER_BRIDGE);
        assert_eq!(limiter.admit(tag(1, 0)).await, Err(RateRefusal::Exceeded));
        assert_eq!(limiter.admit(tag(2, 0)).await, Ok(()));

        let later = Instant::now() + Duration::from_secs(3600);
        let mut held = limiter.inner.lock().await;
        assert_eq!(
            PublishRateLimiter::evict(&mut held, later, Duration::from_secs(60)),
            SOURCE_TAGS_PER_BRIDGE + 1
        );
        assert!(held.tags.is_empty());
        drop(held);
        assert_eq!(limiter.admit(tag(1, SOURCE_TAGS_PER_BRIDGE)).await, Ok(()));
    }

    #[tokio::test]
    async fn shared_connection_tracker_cross_transport() {
        let tracker = new_connection_tracker();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let max_per_ip = 3;

        // Register 3 connections (simulating WS, QUIC, UDP each registering one).
        assert!(
            register_connection(&tracker, ip, max_per_ip, None)
                .await
                .is_ok()
        );
        assert!(
            register_connection(&tracker, ip, max_per_ip, None)
                .await
                .is_ok()
        );
        assert!(
            register_connection(&tracker, ip, max_per_ip, None)
                .await
                .is_ok()
        );

        // 4th connection from same IP should be rejected regardless of transport.
        let err = register_connection(&tracker, ip, max_per_ip, None)
            .await
            .unwrap_err();
        assert_eq!(err.current, 3);
        assert_eq!(err.max, 3);

        // Unregister one — now another should succeed.
        unregister_connection(&tracker, ip).await;
        assert!(
            register_connection(&tracker, ip, max_per_ip, None)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn subscribe_rate_limiter_basic() {
        let mut limiter = SubscribeRateLimiter::new(60); // 60/min = 1/sec
        // Should have full capacity initially.
        for _ in 0..60 {
            assert!(limiter.check());
        }
        // Budget exhausted.
        assert!(!limiter.check());
    }

    #[tokio::test]
    async fn unregister_removes_entry_at_zero() {
        let tracker = new_connection_tracker();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();

        register_connection(&tracker, ip, 10, None).await.unwrap();
        unregister_connection(&tracker, ip).await;

        assert!(!tracker.read().await.contains_key(&ip));
    }
}
