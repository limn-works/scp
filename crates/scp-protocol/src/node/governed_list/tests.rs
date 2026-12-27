//! Tests of the node list's rules (`09-security-model.md` §9.6.3 "The
//! record"), one test per rule.

use super::*;
use crate::test_kel::TestResult;

/// `n` entries, each a `wss` URL whose host is a name, in ascending byte
/// order.
fn entries(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("wss://node{i:02}.example.com/scp/v1"))
        .collect()
}

/// `n` bootstrap URLs, each a `ws` URL whose host is a public IPv4 literal,
/// in ascending byte order.
fn bootstrap(n: usize) -> Vec<String> {
    let mut urls: Vec<String> = (0..n)
        .map(|i| format!("ws://8.8.8.{}/scp/v1", i + 1))
        .collect();
    urls.sort_unstable();
    urls
}

/// A URL of exactly `len` bytes: `prefix`, a path of `a`s, and `/scp/v1`.
fn url_of_len(prefix: &str, len: usize) -> String {
    let pad = len - prefix.len() - "/scp/v1".len() - 1;
    format!("{prefix}/{}/scp/v1", "a".repeat(pad))
}

/// The five hosts the story names, each an address literal `check_global`
/// refuses, with the refusal it gives.
const LOCAL_HOSTS: [(&str, AddressRefusal); 5] = [
    // NAT64 well-known prefix over 127.0.0.1.
    ("[64:ff9b::7f00:1]", AddressRefusal::NotGloballyReachable),
    // 6to4 over 127.0.0.1.
    ("[2002:7f00:1::1]", AddressRefusal::SixToFour),
    // Deprecated site-local, outside 2000::/3.
    ("[fec0::1]", AddressRefusal::OutsideGlobalUnicast),
    // Benchmarking, 198.18.0.0/15.
    ("198.18.0.1", AddressRefusal::NotGloballyReachable),
    // IETF protocol assignments, 192.0.0.8/32.
    ("192.0.0.8", AddressRefusal::NotGloballyReachable),
];

#[test]
fn a_list_at_each_bound_is_accepted() -> TestResult {
    for (e, b) in [(3, 1), (16, 15), (3, 15), (16, 1)] {
        let list = NodeList::new(&entries(e), &bootstrap(b))?;
        assert_eq!(list.entries().len(), e);
        assert_eq!(list.bootstrap().len(), b);
    }
    // An entry may be a public address literal, a bootstrap URL an IPv6
    // literal under `wss`.
    let list = NodeList::new(
        &[
            "wss://1.1.1.1/scp/v1".to_owned(),
            "wss://[2001:4860:4860::8888]/scp/v1".to_owned(),
            "wss://node.example.com/scp/v1".to_owned(),
        ],
        &["wss://[2001:4860:4860::8844]/scp/v1".to_owned()],
    )?;
    assert_eq!(
        list.bootstrap()[0].as_str(),
        "wss://[2001:4860:4860::8844]/scp/v1"
    );
    Ok(())
}

#[test]
fn an_entry_longer_than_128_bytes_is_refused() -> TestResult {
    let mut at_limit = entries(2);
    at_limit.push(url_of_len("wss://zz.example.com", MAX_NODE_URL_BYTES));
    assert_eq!(at_limit[2].len(), 128);
    NodeList::new(&at_limit, &bootstrap(1))?;

    let mut over = entries(2);
    over.push(url_of_len("wss://zz.example.com", MAX_NODE_URL_BYTES + 1));
    assert_eq!(
        NodeList::new(&over, &bootstrap(1)),
        Err(NodeListRuleError::TooLong {
            part: NodeListPart::Entries,
            index: 2,
            len: 129,
        })
    );
    Ok(())
}

#[test]
fn a_bootstrap_url_longer_than_128_bytes_is_refused() -> TestResult {
    let at_limit = url_of_len("ws://[2001:4860:4860::8888]:65535", MAX_NODE_URL_BYTES);
    NodeList::new(&entries(3), &[at_limit])?;
    let over = url_of_len("ws://[2001:4860:4860::8888]:65535", MAX_NODE_URL_BYTES + 1);
    assert_eq!(
        NodeList::new(&entries(3), &[over]),
        Err(NodeListRuleError::TooLong {
            part: NodeListPart::Bootstrap,
            index: 0,
            len: 129,
        })
    );
    Ok(())
}

#[test]
fn unsorted_entries_are_refused() {
    let mut unsorted = entries(3);
    unsorted.swap(1, 2);
    assert_eq!(
        NodeList::new(&unsorted, &bootstrap(1)),
        Err(NodeListRuleError::Order {
            part: NodeListPart::Entries,
        })
    );
}

#[test]
fn unsorted_bootstrap_urls_are_refused() {
    let mut unsorted = bootstrap(2);
    unsorted.reverse();
    assert_eq!(
        NodeList::new(&entries(3), &unsorted),
        Err(NodeListRuleError::Order {
            part: NodeListPart::Bootstrap,
        })
    );
}

#[test]
fn a_repeated_entry_is_refused() {
    let mut repeated = entries(3);
    repeated[2] = repeated[1].clone();
    assert_eq!(
        NodeList::new(&repeated, &bootstrap(1)),
        Err(NodeListRuleError::Repeated {
            part: NodeListPart::Entries,
        })
    );
}

#[test]
fn a_repeated_bootstrap_url_is_refused() {
    let mut repeated = bootstrap(2);
    repeated[1] = repeated[0].clone();
    assert_eq!(
        NodeList::new(&entries(3), &repeated),
        Err(NodeListRuleError::Repeated {
            part: NodeListPart::Bootstrap,
        })
    );
}

#[test]
fn fewer_than_three_entries_are_refused() {
    assert_eq!(
        NodeList::new(&entries(2), &bootstrap(1)),
        Err(NodeListRuleError::Count {
            part: NodeListPart::Entries,
            count: 2,
            min: 3,
            max: 16,
        })
    );
}

#[test]
fn more_than_sixteen_entries_are_refused() {
    assert_eq!(
        NodeList::new(&entries(17), &bootstrap(1)),
        Err(NodeListRuleError::Count {
            part: NodeListPart::Entries,
            count: 17,
            min: 3,
            max: 16,
        })
    );
}

#[test]
fn zero_bootstrap_urls_are_refused() {
    assert_eq!(
        NodeList::new(&entries(3), &Vec::new()),
        Err(NodeListRuleError::Count {
            part: NodeListPart::Bootstrap,
            count: 0,
            min: 1,
            max: 15,
        })
    );
}

#[test]
fn more_than_fifteen_bootstrap_urls_are_refused() {
    assert_eq!(
        NodeList::new(&entries(3), &bootstrap(16)),
        Err(NodeListRuleError::Count {
            part: NodeListPart::Bootstrap,
            count: 16,
            min: 1,
            max: 15,
        })
    );
}

#[test]
fn an_entry_host_check_global_refuses_is_refused() {
    for (host, refusal) in LOCAL_HOSTS {
        let mut list = vec![format!("wss://{host}/scp/v1")];
        list.extend(entries(2));
        assert_eq!(
            NodeList::new(&list, &bootstrap(1)),
            Err(NodeListRuleError::LocalEntry { index: 0, refusal }),
            "{host}"
        );
    }
}

#[test]
fn a_bootstrap_host_check_global_refuses_is_refused() {
    for (host, refusal) in LOCAL_HOSTS {
        for scheme in ["ws", "wss"] {
            assert_eq!(
                NodeList::new(&entries(3), &[format!("{scheme}://{host}/scp/v1")]),
                Err(NodeListRuleError::LocalBootstrap { index: 0, refusal }),
                "{scheme}://{host}"
            );
        }
    }
}

#[test]
fn a_bootstrap_host_name_is_refused() {
    assert_eq!(
        NodeList::new(
            &entries(3),
            &[
                "wss://8.8.8.8/scp/v1".to_owned(),
                "wss://boot.example.com/scp/v1".to_owned(),
            ]
        ),
        Err(NodeListRuleError::BootstrapHostName { index: 1 })
    );
}

#[test]
fn a_url_not_written_in_its_canonical_form_is_refused() {
    let mut list = entries(2);
    list.push("wss://Zz.example.com/scp/v1".to_owned());
    assert_eq!(
        NodeList::new(&list, &bootstrap(1)),
        Err(NodeListRuleError::NotCanonical {
            part: NodeListPart::Entries,
            index: 2,
        })
    );
    assert_eq!(
        NodeList::new(&entries(3), &["ws://8.8.8.8:80/scp/v1".to_owned()]),
        Err(NodeListRuleError::NotCanonical {
            part: NodeListPart::Bootstrap,
            index: 0,
        })
    );
}

#[test]
fn a_url_that_is_no_node_url_is_refused() {
    let mut list = entries(2);
    list.push("wss://zz.example.com/scp/v2".to_owned());
    assert!(matches!(
        NodeList::new(&list, &bootstrap(1)),
        Err(NodeListRuleError::NotNodeUrl {
            part: NodeListPart::Entries,
            index: 2,
            source: DidError::InvalidNodeUrl {
                reason: scp_did::NodeEntryUrlError::PathNotScpV1,
                ..
            },
        })
    ));
}

/// The JSON form is `{"bootstrap":[…],"entries":[…]}`, and the
/// deserializer refuses a list that breaks a rule.
#[test]
fn the_json_form_runs_the_rules() -> TestResult {
    let list = NodeList::new(&entries(3), &bootstrap(1))?;
    let json = serde_json::to_string(&list)?;
    assert_eq!(
        json,
        r#"{"bootstrap":["ws://8.8.8.1/scp/v1"],"entries":["wss://node00.example.com/scp/v1","wss://node01.example.com/scp/v1","wss://node02.example.com/scp/v1"]}"#
    );
    assert_eq!(serde_json::from_str::<NodeList>(&json)?, list);
    let local = json.replace("8.8.8.1", "192.0.0.8");
    assert!(serde_json::from_str::<NodeList>(&local).is_err());
    let extra = json.replace(r#"{"bootstrap""#, r#"{"extra":[],"bootstrap""#);
    assert!(serde_json::from_str::<NodeList>(&extra).is_err());
    Ok(())
}

/// The items of `node::address` a production file of this change may name:
/// the judgement and what it takes and returns, never a range.
const ADDRESS_ITEMS: [&str; 4] = [
    "AddressRefusal",
    "Nat64Prefixes",
    "check_global",
    "judged_address",
];

/// The production files of this change, by their text.
const PRODUCTION: [(&str, &str); 4] = [
    ("node/governed_list.rs", include_str!("../governed_list.rs")),
    ("context/params.rs", include_str!("../../context/params.rs")),
    (
        "context/params/wire.rs",
        include_str!("../../context/params/wire.rs"),
    ),
    (
        "context/governance/state.rs",
        include_str!("../../context/governance/state.rs"),
    ),
];

/// Every path a file names, each as its segments: each `use` tree
/// flattened, and every other path of the syntax tree.
#[derive(Default)]
struct Paths(Vec<(Vec<String>, bool)>);

impl Paths {
    /// Each path `tree` imports under `prefix`, a glob as the segment `*`.
    fn use_tree(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        let leaf = |prefix: &[String], last: String| {
            let mut path = prefix.to_vec();
            path.push(last);
            (path, true)
        };
        match tree {
            syn::UseTree::Path(step) => {
                prefix.push(step.ident.to_string());
                self.use_tree(&step.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(name) => self.0.push(leaf(prefix, name.ident.to_string())),
            syn::UseTree::Rename(rename) => self.0.push(leaf(prefix, rename.ident.to_string())),
            syn::UseTree::Glob(_) => self.0.push(leaf(prefix, "*".to_owned())),
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.use_tree(item, prefix);
                }
            }
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for Paths {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.use_tree(&item.tree, &mut Vec::new());
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.0.push((
            path.segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect(),
            false,
        ));
        syn::visit::visit_path(self, path);
    }
}

/// Whether `path` reaches an address type or range: any `std::net` or
/// `core::net` item but `IpAddr`, an `Ipv4Addr` or `Ipv6Addr` however it is
/// reached, the `address` module itself, or an `address` item outside
/// [`ADDRESS_ITEMS`]. A one-segment `address` outside a `use` is a binding.
fn reaches_a_range(path: &[String], imported: bool) -> bool {
    if path
        .iter()
        .any(|seg| seg == "Ipv4Addr" || seg == "Ipv6Addr")
    {
        return true;
    }
    for (at, segment) in path.iter().enumerate() {
        let next = path.get(at + 1).map(String::as_str);
        if segment == "net" && at > 0 && matches!(path[at - 1].as_str(), "std" | "core") {
            return !(next == Some("IpAddr") && path.len() == at + 2);
        }
        if segment == "address" && (imported || path.len() > 1) {
            return !next.is_some_and(|item| ADDRESS_ITEMS.contains(&item) && path.len() == at + 2);
        }
    }
    false
}

/// Each path of `source` that reaches an address type or range.
fn ranges_named(source: &str) -> Result<Vec<String>, syn::Error> {
    let mut paths = Paths::default();
    syn::visit::Visit::visit_file(&mut paths, &syn::parse_file(source)?);
    Ok(paths
        .0
        .into_iter()
        .filter(|(path, imported)| reaches_a_range(path, *imported))
        .map(|(path, _)| path.join("::"))
        .collect())
}

/// The address-literal judgement is `check_global`'s alone: no production
/// file of this change names a `std::net` item but `IpAddr`, an IPv4 or
/// IPv6 address type, or an item of `node::address` but the judgement and
/// what it takes and returns, so none can write an address or a prefix.
/// The check reads parsed syntax, every `use` tree and every path, and the
/// planted sources below each name one way past it and must be refused.
///
/// It decides by names alone: the items a file imports and the paths it
/// writes. It does not decide what a file does with an `IpAddr` it holds,
/// such as a method call (`ip.is_loopback()`) or a `V4` pattern, because
/// telling those apart needs types a syntax tree lacks, and it does not
/// read macro bodies, which carry no parsed path. `node/address.rs` is not
/// parsed, because it is the judgement, nor is `scp-did`'s `node_url.rs`,
/// which parses address literals and judges none.
#[test]
fn no_file_of_this_change_defines_an_address_range() -> TestResult {
    for (name, text) in PRODUCTION {
        assert_eq!(ranges_named(text)?, Vec::<String>::new(), "{name}");
    }
    for planted in [
        "use std::net::Ipv4Addr;",
        "use std::net::{IpAddr, Ipv6Addr};",
        "use std::net::*;",
        "use core::net::SocketAddr;",
        "use super::address;",
        "use super::address::{check_global, IPV4_REGISTRY};",
        "use crate::node::address::*;",
        "fn f() -> bool { std::net::Ipv4Addr::LOCALHOST.is_loopback() }",
        "fn f(ip: scp_did::Ipv6Addr) {}",
        "fn f() { let _ = super::address::prefix_matches; }",
    ] {
        assert!(!ranges_named(planted)?.is_empty(), "{planted}");
    }
    assert_eq!(
        ranges_named(
            "use std::net::IpAddr;\n\
             use super::address::{AddressRefusal, Nat64Prefixes, check_global};\n\
             fn f(address: IpAddr) -> bool { check_global(address, &Nat64Prefixes::new([])).is_ok() }"
        )?,
        Vec::<String>::new()
    );
    Ok(())
}

/// One address written three ways fills no three entries: an IPv4-mapped
/// literal has no node URL (`09-security-model.md` §9.18.2 step 5), so the
/// list is refused at its second entry.
#[test]
fn three_spellings_of_one_address_are_refused() {
    assert!(matches!(
        NodeList::new(
            &[
                "wss://8.8.8.8/scp/v1",
                "wss://[::ffff:8.8.8.8]/scp/v1",
                "wss://[::ffff:808:808]/scp/v1",
            ],
            &["ws://1.1.1.1/scp/v1"],
        ),
        Err(NodeListRuleError::NotNodeUrl {
            part: NodeListPart::Entries,
            index: 1,
            source: DidError::InvalidNodeUrl {
                reason: scp_did::NodeEntryUrlError::Canonical(
                    scp_did::NodeUrlError::Ipv4MappedHost
                ),
                ..
            },
        })
    ));
}

/// Two URLs of one list that name one node, by the address `check_global`
/// judges, the port a client dials and the path, are refused, in either
/// list (§9.6.3 "The record").
#[test]
fn two_urls_naming_one_node_are_refused() -> TestResult {
    // The NAT64 well-known spelling of 8.8.8.8 beside 8.8.8.8.
    assert_eq!(
        NodeList::new(
            &[
                "wss://8.8.8.8/scp/v1",
                "wss://[64:ff9b::808:808]/scp/v1",
                "wss://node.example.com/scp/v1",
            ],
            &["ws://1.1.1.1/scp/v1"],
        ),
        Err(NodeListRuleError::SameNode {
            part: NodeListPart::Entries,
            earlier: 0,
            index: 1,
        })
    );
    // `ws` on port 443 beside `wss` on its default port.
    assert_eq!(
        NodeList::new(
            &[
                "ws://8.8.8.8:443/scp/v1",
                "wss://8.8.8.8/scp/v1",
                "wss://node.example.com/scp/v1",
            ],
            &["ws://1.1.1.1/scp/v1"],
        ),
        Err(NodeListRuleError::SameNode {
            part: NodeListPart::Entries,
            earlier: 0,
            index: 1,
        })
    );
    // A host name with its default port written out is not canonical, so
    // its second spelling never reaches the node check.
    assert_eq!(
        NodeList::new(
            &[
                "wss://node.example.com/scp/v1",
                "wss://node.example.com:443/scp/v1",
                "wss://zz.example.com/scp/v1",
            ],
            &["ws://1.1.1.1/scp/v1"],
        ),
        Err(NodeListRuleError::NotCanonical {
            part: NodeListPart::Entries,
            index: 1,
        })
    );
    assert_eq!(
        NodeList::new(
            &[
                "wss://a.example.com/scp/v1",
                "wss://b.example.com/scp/v1",
                "wss://c.example.com/scp/v1",
            ],
            &["ws://8.8.8.8/scp/v1", "ws://[64:ff9b::808:808]/scp/v1"],
        ),
        Err(NodeListRuleError::SameNode {
            part: NodeListPart::Bootstrap,
            earlier: 0,
            index: 1,
        })
    );
    // One address on two ports, or under two paths, is two nodes.
    let list = NodeList::new(
        &[
            "wss://8.8.8.8/a/scp/v1",
            "wss://8.8.8.8/scp/v1",
            "wss://8.8.8.8:8443/scp/v1",
        ],
        &["ws://1.1.1.1/scp/v1"],
    )?;
    assert_eq!(list.entries().len(), 3);
    Ok(())
}

/// An IPv6 literal has one canonical spelling, RFC 5952's, so a list
/// written with another is refused as not canonical and the two spellings
/// give one `NodeUrl`.
#[test]
fn an_ipv6_literal_has_one_spelling() -> TestResult {
    assert_eq!(
        scp_did::NodeUrl::new("wss://[2001:4860:4860:0:0:0:0:8888]/scp/v1")?,
        scp_did::NodeUrl::new("wss://[2001:4860:4860::8888]/scp/v1")?
    );
    assert_eq!(
        NodeList::new(
            &entries(3),
            &["ws://[2001:4860:4860:0:0:0:0:8888]/scp/v1".to_owned()]
        ),
        Err(NodeListRuleError::NotCanonical {
            part: NodeListPart::Bootstrap,
            index: 0,
        })
    );
    Ok(())
}

/// A host name with its trailing root `.`, a path with a dot segment and a
/// percent-encoded path each have no second spelling of a node URL
/// (`09-security-model.md` §9.18.2 steps 5 and 7), so no list names one
/// node twice through them: the dotted name is the same `NodeUrl` and is
/// not canonical as written, and the two paths are refused.
#[test]
fn a_node_has_one_spelling_in_a_list() -> TestResult {
    assert_eq!(
        scp_did::NodeUrl::new("wss://n.example./scp/v1")?,
        scp_did::NodeUrl::new("wss://n.example/scp/v1")?
    );
    assert_eq!(
        NodeList::new(
            &[
                "wss://n.example./scp/v1",
                "wss://n.example/scp/v1",
                "wss://z.example/scp/v1",
            ],
            &["ws://8.8.8.8/scp/v1"],
        ),
        Err(NodeListRuleError::NotCanonical {
            part: NodeListPart::Entries,
            index: 0,
        })
    );
    for (url, refusal) in [
        (
            "wss://8.8.8.8/a/../scp/v1",
            scp_did::NodeUrlError::DotSegment,
        ),
        (
            "wss://8.8.8.8/%73cp/v1",
            scp_did::NodeUrlError::PercentInPath,
        ),
    ] {
        assert!(
            matches!(
                NodeList::new(
                    &[url, "wss://8.8.8.8/scp/v1", "wss://z.example/scp/v1"],
                    &["ws://8.8.8.8/scp/v1"],
                ),
                Err(NodeListRuleError::NotNodeUrl {
                    part: NodeListPart::Entries,
                    index: 0,
                    source: DidError::InvalidNodeUrl {
                        reason: scp_did::NodeEntryUrlError::Canonical(found),
                        ..
                    },
                }) if found == refusal
            ),
            "{url}"
        );
    }
    Ok(())
}
