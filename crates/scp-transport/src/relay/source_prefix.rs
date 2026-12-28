//! The source prefix a node keys its per-source limits on, and the source
//! tag a bridge node derives from it (ADR-004 `ipv6_source_prefix`,
//! `10-infrastructure-and-self-hosting.md` §10.12.4 **Caps**).
//!
//! A node keys a per-source limit on an IPv4 source address whole (/32) and
//! on an IPv6 source address by its leading `ipv6_source_prefix` bits. It
//! judges an IPv4-mapped IPv6 address (`::ffff:0:0/96`), which a dual-stack
//! socket reports for an IPv4 peer, by the IPv4 address it maps.

use std::net::IpAddr;

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The leading bits of an IPv6 source address that key every per-source
/// limit (ADR-004 `ipv6_source_prefix`), from 1 to 128.
///
/// The field is private and [`new`](Self::new) refuses a value outside the
/// range, so no `Ipv6SourcePrefix` names a prefix no IPv6 address has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6SourcePrefix(u8);

impl Ipv6SourcePrefix {
    /// The ADR-004 default, 64 bits (/64).
    pub const DEFAULT: Self = Self(64);

    /// A prefix of `bits` leading bits, or `None` outside `1..=128`.
    #[must_use]
    pub const fn new(bits: u8) -> Option<Self> {
        if bits == 0 || bits > 128 {
            return None;
        }
        Some(Self(bits))
    }

    /// The prefix length in bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

impl Default for Ipv6SourcePrefix {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The source prefix of one peer address: its family, its prefix length in
/// bits, and the address with every bit after that length set to zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourcePrefix {
    /// `4` or `6`.
    family: u8,
    /// 32 for IPv4, `ipv6_source_prefix` for IPv6.
    len: u8,
    /// The masked address; the first 4 bytes for IPv4.
    bytes: [u8; 16],
}

impl SourcePrefix {
    /// The source prefix of `ip`: an IPv4 address, or the IPv4 address an
    /// IPv4-mapped IPv6 address maps, keys on its /32 with family 4; any
    /// other IPv6 address keys on its leading `ipv6` bits with family 6.
    #[must_use]
    pub fn of(ip: IpAddr, ipv6: Ipv6SourcePrefix) -> Self {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        let mut bytes = [0u8; 16];
        match ip {
            IpAddr::V4(v4) => {
                bytes[..4].copy_from_slice(&v4.octets());
                Self {
                    family: 4,
                    len: 32,
                    bytes,
                }
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(ipv6.bits()))
                    .unwrap_or(0);
                bytes = (u128::from_be_bytes(v6.octets()) & mask).to_be_bytes();
                Self {
                    family: 6,
                    len: ipv6.bits(),
                    bytes,
                }
            }
        }
    }

    /// The prefix bytes: 4 for IPv4, 16 for IPv6.
    fn prefix(&self) -> &[u8] {
        if self.family == 4 {
            &self.bytes[..4]
        } else {
            &self.bytes
        }
    }

    /// The `source_tag` of this prefix under `tag_key`: the first 16 bytes
    /// of `HMAC-SHA256(tag_key, family || prefix_len || prefix)`
    /// (`10-infrastructure-and-self-hosting.md` §10.12.4 **Source tag**).
    #[must_use]
    pub fn source_tag(&self, tag_key: &[u8; 32]) -> [u8; 16] {
        let mut tag = [0u8; 16];
        // HMAC-SHA256 takes a key of any length, so `new_from_slice` fails
        // on none; the arm keeps the function total.
        let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(tag_key) else {
            return tag;
        };
        mac.update(&[self.family, self.len]);
        mac.update(self.prefix());
        let out = mac.finalize().into_bytes();
        tag.copy_from_slice(&out[..16]);
        tag
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const KEY: [u8; 32] = [0x0B; 32];

    /// The independent oracle: `HMAC-SHA256(key, input)` truncated to 16
    /// bytes, over input bytes written out by the test.
    fn oracle(input: &[u8]) -> [u8; 16] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&KEY).unwrap_or_else(|_| {
            unreachable!("HMAC takes any key length");
        });
        mac.update(input);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&mac.finalize().into_bytes()[..16]);
        tag
    }

    /// The §10.12.4 test vector: with `tag_key` = 32 bytes of `0x0B`, the
    /// IPv4 address 192.0.2.7 tags `HMAC(key, 04 20 c0 00 02 07)[..16]` and
    /// the IPv6 address 2001:db8:1:2:3:4:5:6 under /64 tags
    /// `HMAC(key, 06 40 20 01 0d b8 00 01 00 02 00*8)[..16]`.
    #[test]
    fn source_tags_match_the_hmac_over_family_length_and_prefix() {
        let v4 = SourcePrefix::of(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            Ipv6SourcePrefix::DEFAULT,
        );
        assert_eq!(v4.source_tag(&KEY), oracle(&[4, 32, 192, 0, 2, 7]));
        assert_eq!(
            hex::encode(v4.source_tag(&KEY)),
            "db682de6afef52eb5dbef071fca005da"
        );

        let v6 = SourcePrefix::of(
            IpAddr::V6(
                "2001:db8:1:2:3:4:5:6"
                    .parse::<Ipv6Addr>()
                    .unwrap_or(Ipv6Addr::UNSPECIFIED),
            ),
            Ipv6SourcePrefix::DEFAULT,
        );
        let mut input = vec![6, 64, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02];
        input.extend_from_slice(&[0; 8]);
        assert_eq!(v6.source_tag(&KEY), oracle(&input));
        assert_eq!(
            hex::encode(v6.source_tag(&KEY)),
            "0c863831583a294a310392afaed10667"
        );
    }

    /// An IPv4 peer that a dual-stack socket reports as `::ffff:a.b.c.d`
    /// keys on the same /32, and carries the same `source_tag`, as the same
    /// peer on an IPv4-only socket (§10.12.4 **Caps**).
    #[test]
    fn an_ipv4_mapped_address_keys_as_its_ipv4_address() {
        let v4 = Ipv4Addr::new(192, 0, 2, 7);
        let direct = SourcePrefix::of(IpAddr::V4(v4), Ipv6SourcePrefix::DEFAULT);
        let mapped = SourcePrefix::of(IpAddr::V6(v4.to_ipv6_mapped()), Ipv6SourcePrefix::DEFAULT);
        assert_eq!(direct, mapped);
        assert_eq!(mapped.source_tag(&KEY), oracle(&[4, 32, 192, 0, 2, 7]));
        let other = SourcePrefix::of(
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 8).to_ipv6_mapped()),
            Ipv6SourcePrefix::DEFAULT,
        );
        assert_ne!(mapped, other);
        assert_ne!(mapped.source_tag(&KEY), other.source_tag(&KEY));
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap_or(Ipv6Addr::UNSPECIFIED))
    }

    /// Two addresses in one /64 share a prefix; two /64s do not, unless the
    /// prefix is set to 56 and both lie in one /56.
    #[test]
    fn ipv6_addresses_key_on_their_leading_prefix_bits() {
        let d = Ipv6SourcePrefix::DEFAULT;
        assert_eq!(
            SourcePrefix::of(v6("2001:db8:0:1::1"), d),
            SourcePrefix::of(v6("2001:db8:0:1::2"), d)
        );
        assert_ne!(
            SourcePrefix::of(v6("2001:db8:0:1::1"), d),
            SourcePrefix::of(v6("2001:db8:0:2::1"), d)
        );
        let p56 = Ipv6SourcePrefix::new(56).unwrap_or(d);
        assert_eq!(
            SourcePrefix::of(v6("2001:db8:0:1::1"), p56),
            SourcePrefix::of(v6("2001:db8:0:2::1"), p56)
        );
        assert_eq!(Ipv6SourcePrefix::new(0), None);
        assert_eq!(Ipv6SourcePrefix::new(129), None);
        assert_eq!(
            Ipv6SourcePrefix::new(128).map(Ipv6SourcePrefix::bits),
            Some(128)
        );
        // A /128 keeps every bit.
        let full = Ipv6SourcePrefix::new(128).unwrap_or(d);
        assert_ne!(
            SourcePrefix::of(v6("2001:db8::1"), full),
            SourcePrefix::of(v6("2001:db8::2"), full)
        );
    }

    /// Two tag keys give one prefix two unrelated tags.
    #[test]
    fn one_prefix_under_two_tag_keys_carries_two_tags() {
        let p = SourcePrefix::of(v6("2001:db8::1"), Ipv6SourcePrefix::DEFAULT);
        assert_ne!(p.source_tag(&[1; 32]), p.source_tag(&[2; 32]));
    }
}
