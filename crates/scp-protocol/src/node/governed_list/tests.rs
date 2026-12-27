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

/// `git grep` for each way to write an address or a prefix in Rust source
/// over `files`, relative to this crate; `true` when a line matches.
fn defines_an_address(files: &[&str]) -> Result<bool, Box<dyn std::error::Error>> {
    // A path `git grep` does not find matches nothing, so each must exist.
    for file in files {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        if !path.is_file() {
            return Err(format!("{file} is not a file of this crate").into());
        }
    }
    let out = std::process::Command::new("git")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "grep",
            "-n",
            "-E",
            r"Ipv[46]Addr::(new|from)|Nat64Prefix::new\(|prefix_matches|to_bits\(\)",
            "--",
        ])
        .args(files)
        .output()?;
    // `git grep` exits 0 on a match, 1 on none, and above 1 on an error.
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(String::from_utf8_lossy(&out.stderr).into_owned().into()),
    }
}

/// The address-literal judgement is `check_global`'s alone: no production
/// file of this change writes an address or a prefix that could define a
/// range. The judgement's own module, which holds the registry, matches, so
/// the search finds what it looks for.
#[test]
fn no_file_of_this_change_defines_an_address_range() -> TestResult {
    assert!(defines_an_address(&["src/node/address.rs"])?);
    assert!(!defines_an_address(&[
        "src/node/governed_list.rs",
        "src/context/params.rs",
        "src/context/params/wire.rs",
        "src/context/governance/state.rs",
    ])?);
    Ok(())
}
