//! The canonical node URL of `09-security-model.md` §9.18.2, and the node
//! URLs a service entry may carry.
//!
//! [`canonical_node_url`] computes the steps of the **Canonical node URL**
//! paragraph of §9.18.2. Push preimages (§9.5.2) and the reserved push routing
//! ID (§10.7.1) end in this form, and `18-addressability-and-deployment.md`
//! §18.2.1 requires every node entry's `serviceEndpoint` to have it, so the
//! function lives beside the DID document that carries those entries.
//! [`NodeUrl`], the node URL of `03-identity.md` §3.10.10, and
//! [`BridgeEndpoint`] hold a URL that passed §18.2.1's URL rules, so an entry
//! built from one cannot fail them.

use crate::document::DidError;

/// Why a node URL has no §9.18.2 canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeUrlError {
    /// The scheme is missing or is neither `ws` nor `wss`.
    #[error("node URL scheme must be ws or wss")]
    UnsupportedScheme,
    /// The URL holds a byte outside printable ASCII (`0x21..=0x7E`).
    #[error("node URL holds a byte outside printable ASCII")]
    InvalidCharacter,
    /// The URL carries a query or a fragment, which a canonical URL never holds.
    #[error("node URL carries a query or fragment")]
    QueryOrFragment,
    /// The authority carries user information (`user@host`).
    #[error("node URL carries user information")]
    UserInfo,
    /// The authority has no host.
    #[error("node URL has no host")]
    MissingHost,
    /// The host holds a character no DNS name or bracketed IPv6 literal
    /// holds, is a bracketed host that is not an IPv6 address, or is a name
    /// that still ends with `.` after §9.18.2 removes one trailing `.`.
    #[error("node URL host is malformed")]
    InvalidHost,
    /// The host is a bracketed IPv4-mapped IPv6 literal (`::ffff:0:0/96`),
    /// a second spelling of an IPv4 address (§9.18.2 step 5).
    #[error("node URL host is an IPv4-mapped IPv6 literal")]
    Ipv4MappedHost,
    /// The port is empty, non-numeric, zero, or above 65535.
    #[error("node URL port is malformed")]
    InvalidPort,
    /// The path still ends with `/` after §9.18.2 removes one trailing `/`,
    /// so canonicalizing the result again would change it.
    #[error("node URL path ends with an empty segment")]
    TrailingEmptySegment,
    /// The path holds a `%`, which would give a byte a second, percent-
    /// encoded spelling (§9.18.2 step 7, RFC 3986 §6.2.2.2).
    #[error("node URL path holds a percent sign")]
    PercentInPath,
    /// A path segment is `.` or `..`, which a URL parser removes before it
    /// dials (§9.18.2 step 7, RFC 3986 §5.2.4).
    #[error("node URL path holds a dot segment")]
    DotSegment,
}

/// Why `18-addressability-and-deployment.md` §18.2.1 rejects a node entry's
/// URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeEntryUrlError {
    /// The URL has no §9.18.2 canonical form.
    #[error(transparent)]
    Canonical(#[from] NodeUrlError),
    /// The canonical path does not end in `/scp/v1` (§18.2.1, ADR-004).
    #[error("node URL canonical path does not end in {SCP_NODE_PATH}")]
    PathNotScpV1,
    /// A tier 3 bridge node URL uses `ws`, but a bridge node is reached
    /// over TLS (`10-infrastructure-and-self-hosting.md` §10.12.7).
    #[error("bridge node URL scheme must be wss")]
    PlaintextBridge,
    /// A `ws` URL whose host is not an address literal: neither an IPv4
    /// dotted quad with no leading zero nor a bracketed IPv6 address
    /// (`18-addressability-and-deployment.md` §18.2.1).
    #[error("ws node URL host must be an address literal")]
    PlaintextHostName,
}

/// The path every node URL's canonical form ends in (§18.2.1, ADR-004).
pub const SCP_NODE_PATH: &str = "/scp/v1";

/// A node's canonical URL (`03-identity.md` §3.10.10 `NodeUrl`): it has a
/// §9.18.2 canonical form, that form's path ends in `/scp/v1`, and a `ws`
/// URL's host is an address literal (§18.2.1).
///
/// [`NodeUrl::new`] is the only constructor, and the value holds the
/// canonical form, so every spelling of one URL yields one value: its
/// scheme and host name in either case, its port with or without leading
/// zeros or written as the scheme's default, and its IPv6 literal in any
/// RFC 4291 text form, which the canonical form writes in RFC 5952's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodeUrl {
    canonical: String,
}

impl NodeUrl {
    /// Canonicalizes `url`, checks its path, and requires a `ws` URL's host
    /// to be an address literal.
    ///
    /// # Errors
    ///
    /// [`DidError::InvalidNodeUrl`] with reason
    /// [`NodeEntryUrlError::Canonical`] when `url` has no §9.18.2 canonical
    /// form (a scheme other than `ws` or `wss`, a query, a fragment, or user
    /// information among the causes), [`NodeEntryUrlError::PathNotScpV1`]
    /// when the canonical path does not end in `/scp/v1`, or
    /// [`NodeEntryUrlError::PlaintextHostName`] when the scheme is `ws` and
    /// the host is not an IPv4 dotted quad or a bracketed IPv6 address.
    pub fn new(url: &str) -> Result<Self, DidError> {
        let endpoint = Self::scp_path(url)?;
        if !endpoint.is_tls() && !is_address_literal(endpoint.host()) {
            return Err(invalid_node_url(url, NodeEntryUrlError::PlaintextHostName));
        }
        Ok(endpoint)
    }

    /// Canonicalizes `url` and checks its path, and no more: a bridge URL
    /// refuses every `ws` URL with its own reason.
    fn scp_path(url: &str) -> Result<Self, DidError> {
        let canonical = canonical_node_url(url).map_err(|e| invalid_node_url(url, e.into()))?;
        let endpoint = Self { canonical };
        if !endpoint.path().ends_with(SCP_NODE_PATH) {
            return Err(invalid_node_url(url, NodeEntryUrlError::PathNotScpV1));
        }
        Ok(endpoint)
    }

    /// The authority of the canonical form `scheme://authority[path]`.
    fn authority(&self) -> &str {
        let after_scheme = self
            .canonical
            .split_once("://")
            .map_or("", |(_, rest)| rest);
        after_scheme
            .find('/')
            .map_or(after_scheme, |i| &after_scheme[..i])
    }

    /// The canonical path. It starts at the first `/` after the authority, so
    /// a host spelled `scp` never passes as the path.
    #[must_use]
    pub fn path(&self) -> &str {
        let after_scheme = self
            .canonical
            .split_once("://")
            .map_or("", |(_, rest)| rest);
        after_scheme.find('/').map_or("", |i| &after_scheme[i..])
    }

    /// The host: a bracketed IPv6 address with its brackets, or the text
    /// before the port.
    #[must_use]
    pub fn host(&self) -> &str {
        let authority = self.authority();
        if authority.starts_with('[') {
            authority
                .find(']')
                .map_or(authority, |end| &authority[..=end])
        } else {
            authority
                .split_once(':')
                .map_or(authority, |(host, _)| host)
        }
    }

    /// The §9.18.2 canonical URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// The port a client dials: the port the canonical form writes, or the
    /// scheme's default port, 443 for `wss` and 80 for `ws`, when it writes
    /// none (§9.18.2 steps 1 and 6).
    #[must_use]
    pub fn port(&self) -> u16 {
        let authority = self.authority();
        let after_host = &authority[self.host().len()..];
        after_host
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .unwrap_or_else(|| if self.is_tls() { 443 } else { 80 })
    }

    /// The address the host names when the host is an address literal
    /// under §18.2.1 (an IPv4 dotted quad, or a bracketed IPv6 address),
    /// or `None` for a host name. A client that resolves no name itself
    /// judges this address before it connects (`09-security-model.md`
    /// §9.13, **Dial-time address rule**).
    #[must_use]
    pub fn address_literal(&self) -> Option<std::net::IpAddr> {
        address_literal(self.host())
    }

    /// Whether the scheme is `wss`. The canonical form lowercases the scheme.
    fn is_tls(&self) -> bool {
        self.canonical.starts_with("wss://")
    }
}

/// A tier 3 bridge node's URL: a [`NodeUrl`] whose scheme is `wss`
/// (`10-infrastructure-and-self-hosting.md` §10.12.7).
///
/// [`BridgeEndpoint::new`] is the only public constructor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BridgeEndpoint(NodeUrl);

impl BridgeEndpoint {
    /// Validates `url` as a [`NodeUrl`] and requires `wss`.
    ///
    /// # Errors
    ///
    /// Every error of [`NodeUrl::new`], and
    /// [`DidError::InvalidNodeUrl`] with reason
    /// [`NodeEntryUrlError::PlaintextBridge`] when the scheme is `ws`.
    pub fn new(url: &str) -> Result<Self, DidError> {
        Self::from_endpoint(NodeUrl::scp_path(url)?)
    }

    /// Requires `endpoint`'s scheme to be `wss`.
    pub(crate) fn from_endpoint(endpoint: NodeUrl) -> Result<Self, DidError> {
        if endpoint.is_tls() {
            Ok(Self(endpoint))
        } else {
            Err(invalid_node_url(
                endpoint.as_str(),
                NodeEntryUrlError::PlaintextBridge,
            ))
        }
    }

    /// The bridge node's endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &NodeUrl {
        &self.0
    }

    /// Consumes the value and returns the bridge node's endpoint.
    #[must_use]
    pub fn into_endpoint(self) -> NodeUrl {
        self.0
    }

    /// The §9.18.2 canonical URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Whether `host` is an address literal under §18.2.1: an IPv4 dotted quad
/// whose four decimal octets are each at most 255 with no leading zero, or a
/// bracketed IPv6 address. `2130706433`, `0x7f.1` and `0177.0.0.1`, which some
/// resolvers read as `127.0.0.1`, are host names.
fn is_address_literal(host: &str) -> bool {
    address_literal(host).is_some()
}

/// The address an address-literal `host` names under §18.2.1, or `None`
/// for a host name.
fn address_literal(host: &str) -> Option<std::net::IpAddr> {
    // The standard IPv4 parser takes exactly four decimal octets and refuses
    // a leading zero, the octal spelling `inet_aton` would accept.
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .map_or_else(
            || {
                host.parse::<std::net::Ipv4Addr>()
                    .ok()
                    .map(std::net::IpAddr::V4)
            },
            |inner| {
                inner
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
                    .map(std::net::IpAddr::V6)
            },
        )
}

/// [`DidError::InvalidNodeUrl`] for `url`, with any user information removed
/// so the error never repeats a credential.
fn invalid_node_url(url: &str, reason: NodeEntryUrlError) -> DidError {
    DidError::InvalidNodeUrl {
        url: without_userinfo(url),
        reason,
    }
}

/// `url` with any `user@` part of its authority removed.
fn without_userinfo(url: &str) -> String {
    let (scheme, rest) = url
        .split_once("://")
        .map_or((None, url), |(scheme, rest)| (Some(scheme), rest));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    scheme.map_or_else(
        || format!("{host}{tail}"),
        |scheme| format!("{scheme}://{host}{tail}"),
    )
}

/// Returns the canonical form of a node's WebSocket URL, computed by the
/// steps of the **Canonical node URL** paragraph of §9.18.2.
///
/// # Errors
///
/// Returns the [`NodeUrlError`] that names the defect.
pub fn canonical_node_url(url: &str) -> Result<String, NodeUrlError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or(NodeUrlError::UnsupportedScheme)?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "wss" => 443,
        "ws" => 80,
        _ => return Err(NodeUrlError::UnsupportedScheme),
    };
    if !rest.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(NodeUrlError::InvalidCharacter);
    }
    if rest.contains(['?', '#']) {
        return Err(NodeUrlError::QueryOrFragment);
    }
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    if authority.contains('@') {
        return Err(NodeUrlError::UserInfo);
    }

    let (host, port) = split_host_port(authority)?;
    let port = match port {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(NodeUrlError::InvalidPort);
            }
            let n: u16 = p.parse().map_err(|_| NodeUrlError::InvalidPort)?;
            if n == 0 {
                return Err(NodeUrlError::InvalidPort);
            }
            (n != default_port).then_some(n)
        }
    };

    let path = path.strip_suffix('/').unwrap_or(path);
    if path.ends_with('/') {
        return Err(NodeUrlError::TrailingEmptySegment);
    }
    if path.contains('%') {
        return Err(NodeUrlError::PercentInPath);
    }
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(NodeUrlError::DotSegment);
    }

    let mut out = String::with_capacity(url.len());
    out.push_str(&scheme);
    out.push_str("://");
    match host {
        Host::Ipv6(ip) => {
            out.push('[');
            out.push_str(&ip.to_string());
            out.push(']');
        }
        Host::Name(name) => out.push_str(&name.to_ascii_lowercase()),
    }
    if let Some(n) = port {
        out.push(':');
        out.push_str(&n.to_string());
    }
    out.push_str(path);
    Ok(out)
}

/// A URL's host: a bracketed IPv6 literal, held as the address so the
/// canonical URL writes its one RFC 5952 text form, or a name.
enum Host<'a> {
    Ipv6(std::net::Ipv6Addr),
    Name(&'a str),
}

/// Splits an authority into its host and its optional port text, and checks
/// the host's characters. A bracketed host must be an IPv6 address other
/// than an IPv4-mapped one (§9.18.2 step 5).
fn split_host_port(authority: &str) -> Result<(Host<'_>, Option<&str>), NodeUrlError> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(NodeUrlError::InvalidHost)?;
        let (host, after) = authority.split_at(end + 1);
        let inner = &host[1..host.len() - 1];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(NodeUrlError::InvalidHost);
        }
        let ip: std::net::Ipv6Addr = inner.parse().map_err(|_| NodeUrlError::InvalidHost)?;
        if ip.to_ipv4_mapped().is_some() {
            return Err(NodeUrlError::Ipv4MappedHost);
        }
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(NodeUrlError::InvalidHost)?),
        };
        return Ok((Host::Ipv6(ip), port));
    }
    let (host, port) = {
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
            || reads_as_ipv4(host)
        {
            return Err(NodeUrlError::InvalidHost);
        }
        (host, port)
    };
    if host.is_empty() {
        return Err(NodeUrlError::MissingHost);
    }
    // One DNS name with or without its trailing root `.` (RFC 1034 §3.1)
    // has one canonical URL; a second trailing `.` would be removed again
    // by the next canonicalization, so it is refused.
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() {
        return Err(NodeUrlError::MissingHost);
    }
    if name.ends_with('.') {
        return Err(NodeUrlError::InvalidHost);
    }
    Ok((Host::Name(name), port))
}

/// Whether a browser reads the name `host` as an IPv4 address that is not
/// an IPv4 dotted quad (§9.18.2 step 5): its last label, after one
/// trailing `.` is removed, is all decimal digits or begins with `0x`. The
/// WHATWG URL parser's "ends in a number" rule then parses it as IPv4
/// (decimal, octal and hexadecimal parts, fewer than four parts), so the
/// browser dials that address with no name lookup.
fn reads_as_ipv4(host: &str) -> bool {
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    let last = name.rsplit('.').next().unwrap_or(name);
    (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
        || last
            .get(..2)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// `18-addressability-and-deployment.md` §18.2.1: a node URL's canonical
    /// path ends in `/scp/v1`, and construction refuses any other path.
    #[test]
    fn node_url_new_accepts_scp_v1_and_refuses_another_path() {
        let url = NodeUrl::new("WSS://Node.Example:443/scp/v1/").unwrap();
        assert_eq!(url.as_str(), "wss://node.example/scp/v1");
        assert_eq!(
            NodeUrl::new("wss://node.example/scp/v2"),
            Err(DidError::InvalidNodeUrl {
                url: "wss://node.example/scp/v2".to_owned(),
                reason: NodeEntryUrlError::PathNotScpV1,
            })
        );
    }

    /// §18.2.1: a `ws` node URL names an address literal; `wss` names any
    /// host; a bridge URL keeps its own reason for every `ws` URL.
    #[test]
    fn a_ws_node_url_names_an_address_literal() {
        for url in [
            "ws://a.example/scp/v1",
            "ws://127.0.0.1.example/scp/v1",
            "ws://localhost:8080/scp/v1",
        ] {
            assert_eq!(
                NodeUrl::new(url),
                Err(DidError::InvalidNodeUrl {
                    url: url.to_owned(),
                    reason: NodeEntryUrlError::PlaintextHostName,
                }),
                "{url}"
            );
        }
        for (url, canonical) in [
            (
                "ws://203.0.113.42:8443/scp/v1",
                "ws://203.0.113.42:8443/scp/v1",
            ),
            ("ws://[2001:DB8::1]/scp/v1", "ws://[2001:db8::1]/scp/v1"),
            ("ws://[2001:db8::1]:80/scp/v1", "ws://[2001:db8::1]/scp/v1"),
            ("ws://0.0.0.0/scp/v1", "ws://0.0.0.0/scp/v1"),
            ("wss://a.example/scp/v1", "wss://a.example/scp/v1"),
        ] {
            assert_eq!(
                NodeUrl::new(url).map(|u| u.as_str().to_owned()),
                Ok(canonical.to_owned()),
                "{url}"
            );
        }
        assert_eq!(
            BridgeEndpoint::new("ws://bridge.example/scp/v1"),
            Err(DidError::InvalidNodeUrl {
                url: "ws://bridge.example/scp/v1".to_owned(),
                reason: NodeEntryUrlError::PlaintextBridge,
            })
        );
    }

    /// §9.18.2 step 5: a name a browser reads as an IPv4 address that is not
    /// a dotted quad has no canonical form, under `wss` and `ws` alike; a
    /// name with a digit in a label that is not the last, and a dotted
    /// quad, keep theirs.
    #[test]
    fn a_numeric_host_spelling_has_no_canonical_form() {
        for host in [
            "2130706433",
            "0x7f.1",
            "0X7F.1",
            "0177.0.0.1",
            "127.1",
            "127.0.0.1.",
            "256.0.0.1",
            "1.2.3",
            "node.0x1",
            "node.example.123",
        ] {
            for scheme in ["wss", "ws"] {
                let url = format!("{scheme}://{host}/scp/v1");
                assert_eq!(
                    NodeUrl::new(&url),
                    Err(DidError::InvalidNodeUrl {
                        url: url.clone(),
                        reason: NodeEntryUrlError::Canonical(NodeUrlError::InvalidHost),
                    }),
                    "{url}"
                );
            }
        }
        for (url, literal) in [
            ("wss://node1.example/scp/v1", None),
            ("wss://1node.example/scp/v1", None),
            ("wss://0xnode.example/scp/v1", None),
            (
                "wss://203.0.113.42/scp/v1",
                Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    203, 0, 113, 42,
                ))),
            ),
            (
                "ws://127.0.0.1:1/scp/v1",
                Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            ),
        ] {
            let node = NodeUrl::new(url).unwrap();
            assert_eq!(node.as_str(), url);
            assert_eq!(node.address_literal(), literal, "{url}");
        }
    }

    /// §9.13: a literal host yields the address it names, IPv6 without its
    /// brackets, and a host name yields none.
    #[test]
    fn address_literal_names_a_literal_host_only() {
        let literal = |url: &str| NodeUrl::new(url).unwrap().address_literal();
        assert_eq!(
            literal("ws://127.0.0.1:1/scp/v1"),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            literal("wss://[64:ff9b::a00:5]/scp/v1"),
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 5
            )))
        );
        assert_eq!(literal("wss://node.example/scp/v1"), None);
        assert_eq!(literal("wss://127.0.0.1.example/scp/v1"), None);
    }

    #[test]
    fn canonical_node_url_applies_section_9_18_2() {
        let cases = [
            ("WSS://Relay.Example:443/", "wss://relay.example"),
            ("wss://relay.example", "wss://relay.example"),
            ("ws://Relay.Example:80", "ws://relay.example"),
            ("ws://relay.example:443", "ws://relay.example:443"),
            ("wss://relay.example:80/", "wss://relay.example:80"),
            ("wss://relay.example:00443", "wss://relay.example"),
            ("wss://relay.example/scp/v1", "wss://relay.example/scp/v1"),
            ("wss://relay.example/Scp/V1/", "wss://relay.example/Scp/V1"),
            ("wss://[2001:DB8::1]:8443/", "wss://[2001:db8::1]:8443"),
            ("wss://[::1]", "wss://[::1]"),
            (
                "wss://[2001:4860:4860:0:0:0:0:8888]",
                "wss://[2001:4860:4860::8888]",
            ),
            ("wss://[2001:0DB8:0000::0001]", "wss://[2001:db8::1]"),
            // RFC 5952 §4.2: the longest run of zero fields is the one `::`
            // replaces, the first of two equal runs, and never one field.
            ("wss://[2001:db8:0:0:1:0:0:1]", "wss://[2001:db8::1:0:0:1]"),
            (
                "wss://[2001:db8:0:1:1:1:1:1]",
                "wss://[2001:db8:0:1:1:1:1:1]",
            ),
            ("wss://[::1.2.3.4]", "wss://[::102:304]"),
            // One DNS name with and without its trailing root `.`.
            ("wss://N.Example./scp/v1", "wss://n.example/scp/v1"),
            ("ws://relay.example.:8080", "ws://relay.example:8080"),
        ];
        for (input, want) in cases {
            let got = canonical_node_url(input).unwrap();
            assert_eq!(got, want, "{input}");
            assert_eq!(canonical_node_url(&got).unwrap(), got, "fixed point");
        }
    }

    /// The rows of the §9.18.2 **Canonical node URL** vector table, in order;
    /// each rejected row maps to the error of the step that rejects it.
    #[test]
    fn canonical_node_url_reproduces_section_9_18_2_vectors() {
        let cases: [(&str, Result<&str, NodeUrlError>); 22] = [
            ("WSS://Relay.Example:443/", Ok("wss://relay.example")),
            ("ws://Relay.Example:80", Ok("ws://relay.example")),
            ("ws://relay.example:443", Ok("ws://relay.example:443")),
            ("wss://relay.example:00443", Ok("wss://relay.example")),
            ("wss://relay.example:08443", Ok("wss://relay.example:8443")),
            (
                "wss://relay.example/Scp/V1/",
                Ok("wss://relay.example/Scp/V1"),
            ),
            ("wss://[2001:DB8::1]:8443/", Ok("wss://[2001:db8::1]:8443")),
            (
                "wss://[2001:4860:4860:0:0:0:0:8888]",
                Ok("wss://[2001:4860:4860::8888]"),
            ),
            ("wss://Relay.Example./", Ok("wss://relay.example")),
            (
                "https://relay.example",
                Err(NodeUrlError::UnsupportedScheme),
            ),
            ("wss://relay.exämple", Err(NodeUrlError::InvalidCharacter)),
            (
                "wss://relay.example/?k=v",
                Err(NodeUrlError::QueryOrFragment),
            ),
            ("wss://u@relay.example", Err(NodeUrlError::UserInfo)),
            ("wss://re*lay", Err(NodeUrlError::InvalidHost)),
            ("wss://127.1", Err(NodeUrlError::InvalidHost)),
            ("wss://[1:2]", Err(NodeUrlError::InvalidHost)),
            ("wss://[::ffff:8.8.8.8]", Err(NodeUrlError::Ipv4MappedHost)),
            ("wss://relay.example..", Err(NodeUrlError::InvalidHost)),
            ("wss://relay.example:0", Err(NodeUrlError::InvalidPort)),
            (
                "wss://relay.example//",
                Err(NodeUrlError::TrailingEmptySegment),
            ),
            (
                "wss://relay.example/%73cp/v1",
                Err(NodeUrlError::PercentInPath),
            ),
            (
                "wss://relay.example/a/../scp/v1",
                Err(NodeUrlError::DotSegment),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(
                canonical_node_url(input).as_deref(),
                want.map(str::to_owned).as_deref(),
                "{input}"
            );
        }
    }

    #[test]
    fn canonical_node_url_rejects_malformed_input() {
        let cases = [
            ("relay.example", NodeUrlError::UnsupportedScheme),
            ("https://relay.example", NodeUrlError::UnsupportedScheme),
            ("://relay.example", NodeUrlError::UnsupportedScheme),
            ("wss://", NodeUrlError::MissingHost),
            ("wss:///path", NodeUrlError::MissingHost),
            ("wss://:443", NodeUrlError::MissingHost),
            ("wss://relay.example?x=1", NodeUrlError::QueryOrFragment),
            ("wss://relay.example/#f", NodeUrlError::QueryOrFragment),
            ("wss://u@relay.example", NodeUrlError::UserInfo),
            ("wss://relay example", NodeUrlError::InvalidCharacter),
            ("wss://relay.exämple", NodeUrlError::InvalidCharacter),
            ("wss://relay.example:", NodeUrlError::InvalidPort),
            ("wss://relay.example:0", NodeUrlError::InvalidPort),
            ("wss://relay.example:65536", NodeUrlError::InvalidPort),
            ("wss://relay.example:44a", NodeUrlError::InvalidPort),
            ("wss://relay.example:1:2", NodeUrlError::InvalidPort),
            ("wss://[::1", NodeUrlError::InvalidHost),
            ("wss://[]", NodeUrlError::InvalidHost),
            ("wss://[::1]x", NodeUrlError::InvalidHost),
            ("wss://re*lay", NodeUrlError::InvalidHost),
            ("wss://relay.example//", NodeUrlError::TrailingEmptySegment),
            ("wss://relay.example../scp/v1", NodeUrlError::InvalidHost),
            ("wss://./scp/v1", NodeUrlError::MissingHost),
            ("wss://relay.example/%73cp/v1", NodeUrlError::PercentInPath),
            ("wss://relay.example/scp%2Fv1", NodeUrlError::PercentInPath),
            ("wss://relay.example/a/../scp/v1", NodeUrlError::DotSegment),
            ("wss://relay.example/./scp/v1", NodeUrlError::DotSegment),
            ("wss://relay.example/scp/v1/.", NodeUrlError::DotSegment),
            ("wss://relay.example/..", NodeUrlError::DotSegment),
        ];
        for (input, want) in cases {
            assert_eq!(canonical_node_url(input), Err(want), "{input}");
        }
    }
}
