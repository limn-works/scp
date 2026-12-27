//! The one address judgement of ADR-004 **Endpoint refusal**.
//!
//! The `WebPush` endpoint check, every native node dial and the browser
//! client's judgement of an address-literal host share it
//! (`09-security-model.md` §9.13, **Dial-time address rule**). It is pure
//! and compiles for `wasm32-unknown-unknown`, so the browser client calls
//! the function the native node client calls.
//!
//! [`check_global`] refuses each address the IANA IPv4 and IPv6
//! Special-Purpose Address Registries (both as last updated 2025-10-09) mark
//! not globally reachable, N/A or blank, every IPv6 address outside
//! `2000::/3`, multicast, unspecified and 6to4. It judges an IPv4-mapped
//! address, an address under the NAT64 well-known prefix `64:ff9b::/96`, and
//! an address under one of the caller's [`Nat64Prefixes`] by the IPv4
//! address it embeds ([`judged_address`]). A node client passes an empty
//! [`Nat64Prefixes`], so it judges an address under a network-specific prefix
//! as the IPv6 address it is (`18-addressability-and-deployment.md`
//! §18.2.1). The relay's own-address refusal lives in `scp-transport`'s
//! `relay::push_endpoint::check_address`, which calls this module.
//!
//! No error in this module carries an address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Why [`check_global`] or the relay's own-address check refused an address. No variant carries the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AddressRefusal {
    /// The address is one of the relay's own.
    #[error("the address is one of the relay's own addresses")]
    OwnAddress,
    /// The address is unspecified (`0.0.0.0` or `::`).
    #[error("the address is unspecified")]
    Unspecified,
    /// The address is multicast (`224.0.0.0/4` or `ff00::/8`).
    #[error("the address is multicast")]
    Multicast,
    /// The most specific special-purpose registry row that contains the
    /// address marks it not globally reachable.
    #[error("the special-purpose address registry marks the address not globally reachable")]
    NotGloballyReachable,
    /// The most specific special-purpose registry row that contains the
    /// address marks global reachability N/A or leaves it blank.
    #[error("the special-purpose address registry gives the address no global reachability")]
    ReachabilityUndefined,
    /// The IPv6 address lies outside `2000::/3`.
    #[error("the IPv6 address lies outside the global unicast block 2000::/3")]
    OutsideGlobalUnicast,
    /// The address is a 6to4 address (`2002::/16`), which RFC 7526
    /// deprecates.
    #[error("the address is a deprecated 6to4 address")]
    SixToFour,
}

/// The length of an RFC 6052 §2.2 NAT64 prefix, which fixes where the
/// embedded IPv4 address sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nat64PrefixLen {
    /// A `/32` prefix.
    Bits32,
    /// A `/40` prefix.
    Bits40,
    /// A `/48` prefix.
    Bits48,
    /// A `/56` prefix.
    Bits56,
    /// A `/64` prefix.
    Bits64,
    /// A `/96` prefix.
    Bits96,
}

impl Nat64PrefixLen {
    const fn bits(self) -> u8 {
        match self {
            Self::Bits32 => 32,
            Self::Bits40 => 40,
            Self::Bits48 => 48,
            Self::Bits56 => 56,
            Self::Bits64 => 64,
            Self::Bits96 => 96,
        }
    }

    /// The indexes of the four IPv4 octets in the IPv6 address (RFC 6052
    /// §2.2 figure 1). Octet 8, bits 64 to 71, is the `u` octet, which never
    /// carries IPv4 bits.
    const fn octets(self) -> [usize; 4] {
        match self {
            Self::Bits32 => [4, 5, 6, 7],
            Self::Bits40 => [5, 6, 7, 9],
            Self::Bits48 => [6, 7, 9, 10],
            Self::Bits56 => [7, 9, 10, 11],
            Self::Bits64 => [9, 10, 11, 12],
            Self::Bits96 => [12, 13, 14, 15],
        }
    }
}

/// Why [`Nat64Prefix::new`] refused a prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Nat64PrefixError {
    /// RFC 6052 §2.2 allows only lengths 32, 40, 48, 56, 64 and 96.
    #[error("a NAT64 prefix length must be 32, 40, 48, 56, 64 or 96, not {0}")]
    Length(u8),
    /// The network address sets bits past the prefix length.
    #[error("the NAT64 prefix sets bits past its length")]
    HostBits,
}

/// One NAT64 network-specific prefix the relay's network translates (RFC 6052
/// §2.2).
///
/// ADR-004 **Endpoint refusal** judges an address under it by the IPv4
/// address it embeds, because the translator delivers the packet there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nat64Prefix {
    network: u128,
    len: Nat64PrefixLen,
}

impl Nat64Prefix {
    /// The prefix `network/len`.
    ///
    /// # Errors
    ///
    /// [`Nat64PrefixError::Length`] for a length RFC 6052 does not allow, and
    /// [`Nat64PrefixError::HostBits`] when `network` sets a bit past `len`.
    pub const fn new(network: Ipv6Addr, len: u8) -> Result<Self, Nat64PrefixError> {
        let len = match len {
            32 => Nat64PrefixLen::Bits32,
            40 => Nat64PrefixLen::Bits40,
            48 => Nat64PrefixLen::Bits48,
            56 => Nat64PrefixLen::Bits56,
            64 => Nat64PrefixLen::Bits64,
            96 => Nat64PrefixLen::Bits96,
            other => return Err(Nat64PrefixError::Length(other)),
        };
        let network = network.to_bits();
        if network << len.bits() != 0 {
            return Err(Nat64PrefixError::HostBits);
        }
        Ok(Self { network, len })
    }

    /// The IPv4 address `ip` embeds when it lies under this prefix. The `u`
    /// octet is not checked: a translator that ignores it still delivers the
    /// packet to the embedded address.
    const fn embedded(self, ip: Ipv6Addr) -> Option<Ipv4Addr> {
        if !prefix_matches(ip.to_bits(), self.network, self.len.bits()) {
            return None;
        }
        let octets = ip.octets();
        let [a, b, c, d] = self.len.octets();
        Some(Ipv4Addr::new(octets[a], octets[b], octets[c], octets[d]))
    }
}

/// The NAT64 network-specific prefixes the relay operator lists (ADR-004
/// **Endpoint refusal**, PUSH-023).
///
/// The list is empty when the relay's network has no NAT64 translator. No
/// `Default`: the empty list is a choice the operator
/// makes by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nat64Prefixes(Arc<[Nat64Prefix]>);

impl Nat64Prefixes {
    /// The list `prefixes`.
    pub fn new(prefixes: impl IntoIterator<Item = Nat64Prefix>) -> Self {
        Self(prefixes.into_iter().collect())
    }

    /// The IPv4 address `ip` embeds under the first listed prefix that
    /// contains it.
    fn embedded(&self, ip: Ipv6Addr) -> Option<Ipv4Addr> {
        self.0.iter().find_map(|prefix| prefix.embedded(ip))
    }
}

/// What a special-purpose registry row says about global reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Global,
    NotGlobal,
    Undefined,
}

/// The IANA IPv4 Special-Purpose Address Registry, as IANA last updated it on
/// 2025-10-09: `(network, prefix length, Globally Reachable)`.
const IPV4_REGISTRY: &[(Ipv4Addr, u8, Reach)] = &[
    (Ipv4Addr::UNSPECIFIED, 8, Reach::NotGlobal),
    (Ipv4Addr::UNSPECIFIED, 32, Reach::NotGlobal),
    (Ipv4Addr::new(10, 0, 0, 0), 8, Reach::NotGlobal),
    (Ipv4Addr::new(100, 64, 0, 0), 10, Reach::NotGlobal),
    (Ipv4Addr::new(127, 0, 0, 0), 8, Reach::NotGlobal),
    (Ipv4Addr::new(169, 254, 0, 0), 16, Reach::NotGlobal),
    (Ipv4Addr::new(172, 16, 0, 0), 12, Reach::NotGlobal),
    (Ipv4Addr::new(192, 0, 0, 0), 24, Reach::NotGlobal),
    (Ipv4Addr::new(192, 0, 0, 0), 29, Reach::NotGlobal),
    (Ipv4Addr::new(192, 0, 0, 8), 32, Reach::NotGlobal),
    (Ipv4Addr::new(192, 0, 0, 9), 32, Reach::Global),
    (Ipv4Addr::new(192, 0, 0, 10), 32, Reach::Global),
    (Ipv4Addr::new(192, 0, 0, 170), 32, Reach::NotGlobal),
    (Ipv4Addr::new(192, 0, 0, 171), 32, Reach::NotGlobal),
    (Ipv4Addr::new(192, 0, 2, 0), 24, Reach::NotGlobal),
    (Ipv4Addr::new(192, 31, 196, 0), 24, Reach::Global),
    (Ipv4Addr::new(192, 52, 193, 0), 24, Reach::Global),
    (Ipv4Addr::new(192, 88, 99, 0), 24, Reach::Undefined),
    (Ipv4Addr::new(192, 88, 99, 2), 32, Reach::NotGlobal),
    (Ipv4Addr::new(192, 168, 0, 0), 16, Reach::NotGlobal),
    (Ipv4Addr::new(192, 175, 48, 0), 24, Reach::Global),
    (Ipv4Addr::new(198, 18, 0, 0), 15, Reach::NotGlobal),
    (Ipv4Addr::new(198, 51, 100, 0), 24, Reach::NotGlobal),
    (Ipv4Addr::new(203, 0, 113, 0), 24, Reach::NotGlobal),
    (Ipv4Addr::new(240, 0, 0, 0), 4, Reach::NotGlobal),
    (Ipv4Addr::BROADCAST, 32, Reach::NotGlobal),
];

/// The IANA IPv6 Special-Purpose Address Registry, as IANA last updated it on
/// 2025-10-09: `(network, prefix length, Globally Reachable)`. The
/// `::ffff:0:0/96` and `64:ff9b::/96` rows are absent, because
/// [`judged_address`] judges those addresses by the IPv4 address they embed,
/// and `2002::/16` is absent because every 6to4 address is refused.
const IPV6_REGISTRY: &[(Ipv6Addr, u8, Reach)] = &[
    (Ipv6Addr::LOCALHOST, 128, Reach::NotGlobal),
    (Ipv6Addr::UNSPECIFIED, 128, Reach::NotGlobal),
    (
        Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0),
        48,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0),
        64,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0),
        64,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
        23,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
        32,
        Reach::Undefined,
    ),
    (
        Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 1),
        128,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 2),
        128,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 3),
        128,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0),
        48,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0x2001, 3, 0, 0, 0, 0, 0, 0),
        32,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x2001, 4, 0x112, 0, 0, 0, 0, 0),
        48,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x2001, 0x10, 0, 0, 0, 0, 0, 0),
        28,
        Reach::Undefined,
    ),
    (
        Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0),
        28,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x2001, 0x30, 0, 0, 0, 0, 0, 0),
        28,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        32,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0),
        48,
        Reach::Global,
    ),
    (
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        20,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0),
        16,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
        Reach::NotGlobal,
    ),
    (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
        10,
        Reach::NotGlobal,
    ),
];

/// The NAT64 well-known prefix `64:ff9b::/96` (RFC 6052).
const NAT64_PREFIX: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;

/// Whether the top `len` bits of `addr` equal those of `network`.
const fn prefix_matches(addr: u128, network: u128, len: u8) -> bool {
    if len == 0 {
        return true;
    }
    let shift = 128 - len as u32;
    (addr >> shift) == (network >> shift)
}

/// The reachability of the most specific row of `rows` that contains `addr`,
/// widened to 128 bits with `width` the address length in bits; `None` when
/// no row contains it.
fn most_specific<A: Copy>(
    rows: &[(A, u8, Reach)],
    addr: u128,
    width: u8,
    bits: impl Fn(A) -> u128,
) -> Option<Reach> {
    let shift = 128 - u32::from(width);
    rows.iter()
        .filter(|(network, len, _)| prefix_matches(addr << shift, bits(*network) << shift, *len))
        .max_by_key(|(_, len, _)| *len)
        .map(|(_, _, reach)| *reach)
}

const fn reach_to_result(reach: Option<Reach>) -> Result<(), AddressRefusal> {
    match reach {
        None | Some(Reach::Global) => Ok(()),
        Some(Reach::NotGlobal) => Err(AddressRefusal::NotGloballyReachable),
        Some(Reach::Undefined) => Err(AddressRefusal::ReachabilityUndefined),
    }
}

/// The address the rule judges `ip` as.
///
/// That is the IPv4 address an IPv4-mapped address (`::ffff:0:0/96`), an
/// address under the NAT64 well-known prefix (`64:ff9b::/96`) or an address
/// under one of `nat64` embeds, and `ip` itself otherwise.
#[must_use]
pub fn judged_address(ip: IpAddr, nat64: &Nat64Prefixes) -> IpAddr {
    let IpAddr::V6(v6) = ip else {
        return ip;
    };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let bits = v6.to_bits();
    if prefix_matches(bits, NAT64_PREFIX, 96) {
        // The low 32 bits are the embedded IPv4 address; the mask keeps the
        // conversion lossless.
        let embedded = u32::try_from(bits & u128::from(u32::MAX)).unwrap_or(u32::MAX);
        return IpAddr::V4(Ipv4Addr::from_bits(embedded));
    }
    nat64.embedded(v6).map_or(ip, IpAddr::V4)
}

fn check_ipv4(ip: Ipv4Addr) -> Result<(), AddressRefusal> {
    if ip.is_unspecified() {
        return Err(AddressRefusal::Unspecified);
    }
    if ip.is_multicast() {
        return Err(AddressRefusal::Multicast);
    }
    reach_to_result(most_specific(
        IPV4_REGISTRY,
        u128::from(ip.to_bits()),
        32,
        |a: Ipv4Addr| u128::from(a.to_bits()),
    ))
}

fn check_ipv6(ip: Ipv6Addr) -> Result<(), AddressRefusal> {
    if ip.is_unspecified() {
        return Err(AddressRefusal::Unspecified);
    }
    if ip.is_multicast() {
        return Err(AddressRefusal::Multicast);
    }
    if ip.segments()[0] == 0x2002 {
        return Err(AddressRefusal::SixToFour);
    }
    let bits = ip.to_bits();
    reach_to_result(most_specific(IPV6_REGISTRY, bits, 128, Ipv6Addr::to_bits))?;
    if !prefix_matches(bits, 0x2000 << 112, 3) {
        return Err(AddressRefusal::OutsideGlobalUnicast);
    }
    Ok(())
}

/// Applies the ADR-004 address rule, less the relay's own-address refusal,
/// to the address [`judged_address`] names for `ip` under `nat64`.
///
/// # Errors
///
/// The [`AddressRefusal`] naming why `ip` is not a global unicast address;
/// never [`AddressRefusal::OwnAddress`].
pub fn check_global(ip: IpAddr, nat64: &Nat64Prefixes) -> Result<(), AddressRefusal> {
    match judged_address(ip, nat64) {
        IpAddr::V4(v4) => check_ipv4(v4),
        IpAddr::V6(v6) => check_ipv6(v6),
    }
}
