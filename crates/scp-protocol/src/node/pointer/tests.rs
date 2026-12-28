use super::*;
use crate::node::address::AddressRefusal;
use crate::node::governed_list::NodeListPart;
use scp_did::{DidError, NodeEntryUrlError};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const GENESIS: [u8; 32] = [0x47; 32];

/// `count` public IPv4 literals, `ws://8.8.8.10/scp/v1` upward: each last
/// octet has two digits, so the set is in ascending byte order.
fn public(count: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("ws://8.8.8.{}/scp/v1", 10 + n))
        .collect()
}

fn config(bootstrap: &[&str], min_list_sequence: u64) -> TestResult<NodeListPointerConfig> {
    Ok(NodeListPointerConfig {
        genesis_hash: GENESIS,
        bootstrap: bootstrap
            .iter()
            .map(|url| NodeUrl::new(url))
            .collect::<Result<_, _>>()?,
        min_list_sequence,
    })
}

fn refusal(bootstrap: &[&str], min_list_sequence: u64) -> TestResult<NodeListPointerError> {
    match NodeListPointer::new(config(bootstrap, min_list_sequence)?) {
        Ok(_) => Err("the constructor accepted the pointer".into()),
        Err(error) => Ok(error),
    }
}

/// The build's constant converts under the constructor, field for field,
/// so a literal the constructor refuses fails CI on the change that writes
/// it, and a build with no literal converts to no pointer.
#[test]
fn release_pointer_converts_the_constant() -> TestResult {
    let converted = release_pointer()?;
    assert_eq!(converted.is_some(), NODE_LIST_POINTER.is_some());
    if let (Some(literal), Some(pointer)) = (NODE_LIST_POINTER, converted) {
        assert_eq!(pointer.genesis_hash(), &literal.genesis_hash);
        let urls: Vec<&str> = pointer.bootstrap().iter().map(NodeUrl::as_str).collect();
        assert_eq!(urls, literal.bootstrap);
        assert_eq!(pointer.min_list_sequence(), literal.min_list_sequence);
    }
    Ok(())
}

/// A host name is refused: a first launch would resolve it through DNS.
#[test]
fn a_host_name_bootstrap_is_refused() -> TestResult {
    assert_eq!(
        refusal(&["wss://node.example/scp/v1"], 1)?,
        NodeListPointerError::Bootstrap(NodeListRuleError::BootstrapHostName { index: 0 })
    );
    Ok(())
}

/// Each local address literal is refused with the `check_global` refusal
/// that names it, a NAT64 well-known-prefix address judged as the IPv4
/// address it embeds.
#[test]
fn a_local_address_bootstrap_is_refused() -> TestResult {
    for (url, expected) in [
        (
            "ws://127.0.0.1/scp/v1",
            AddressRefusal::NotGloballyReachable,
        ),
        ("ws://[::1]/scp/v1", AddressRefusal::NotGloballyReachable),
        ("ws://10.0.0.5/scp/v1", AddressRefusal::NotGloballyReachable),
        (
            "ws://169.254.169.254/scp/v1",
            AddressRefusal::NotGloballyReachable,
        ),
        (
            "ws://[64:ff9b::7f00:1]/scp/v1",
            AddressRefusal::NotGloballyReachable,
        ),
    ] {
        assert_eq!(
            refusal(&[url], 1)?,
            NodeListPointerError::Bootstrap(NodeListRuleError::LocalBootstrap {
                index: 0,
                refusal: expected
            }),
            "{url}"
        );
    }
    Ok(())
}

/// The bootstrap refusal for a count of `count`.
const fn count_refusal(count: usize) -> NodeListPointerError {
    NodeListPointerError::Bootstrap(NodeListRuleError::Count {
        part: NodeListPart::Bootstrap,
        count,
        min: 1,
        max: 15,
    })
}

/// The count rule: none and sixteen are refused, one and fifteen build.
#[test]
fn the_bootstrap_count_is_one_to_fifteen() -> TestResult {
    assert_eq!(refusal(&[], 1)?, count_refusal(0));
    let sixteen = public(16);
    let sixteen: Vec<&str> = sixteen.iter().map(String::as_str).collect();
    assert_eq!(refusal(&sixteen, 1)?, count_refusal(16));
    let fifteen = public(15);
    let fifteen: Vec<&str> = fifteen.iter().map(String::as_str).collect();
    let pointer = NodeListPointer::new(config(&fifteen, 1)?)?;
    assert_eq!(pointer.bootstrap().len(), 15);
    let one = NodeListPointer::new(config(&["ws://8.8.8.8/scp/v1"], 1)?)?;
    assert_eq!(one.bootstrap()[0].as_str(), "ws://8.8.8.8/scp/v1");
    assert_eq!(one.genesis_hash(), &GENESIS);
    assert_eq!(one.min_list_sequence(), 1);
    Ok(())
}

/// A URL of 129 bytes is refused, and one of 128 builds.
#[test]
fn a_url_longer_than_the_cap_is_refused() -> TestResult {
    // `ws://8.8.8.8` is 12 bytes and `/scp/v1` 7; the path pads between.
    let of_len = |len: usize| format!("ws://8.8.8.8/{}/scp/v1", "a".repeat(len - 20));
    let long = of_len(129);
    assert_eq!(long.len(), 129);
    assert_eq!(
        refusal(&[&long], 1)?,
        NodeListPointerError::Bootstrap(NodeListRuleError::TooLong {
            part: NodeListPart::Bootstrap,
            index: 0,
            len: 129
        })
    );
    let at_cap = of_len(128);
    assert_eq!(at_cap.len(), 128);
    NodeListPointer::new(config(&[&at_cap], 1)?)?;
    Ok(())
}

/// Two URLs out of order, and one URL twice, are each refused with the
/// node list's own refusal.
#[test]
fn bootstrap_urls_out_of_order_or_repeated_are_refused() -> TestResult {
    assert_eq!(
        refusal(&["ws://8.8.8.9/scp/v1", "ws://8.8.8.8/scp/v1"], 1)?,
        NodeListPointerError::Bootstrap(NodeListRuleError::Order {
            part: NodeListPart::Bootstrap
        })
    );
    assert_eq!(
        refusal(&["ws://8.8.8.8/scp/v1", "ws://8.8.8.8/scp/v1"], 1)?,
        NodeListPointerError::Bootstrap(NodeListRuleError::Repeated {
            part: NodeListPart::Bootstrap
        })
    );
    Ok(())
}

/// The pointer's bootstrap rules are the node list's: for each bootstrap
/// set, the pointer refuses exactly where a node list with that `bootstrap`
/// and valid entries is refused, with the same rule.
#[test]
fn the_pointer_applies_the_node_lists_bootstrap_rules() {
    let entries = [
        "wss://a.example/scp/v1",
        "wss://b.example/scp/v1",
        "wss://c.example/scp/v1",
    ];
    let sets: [&[&str]; 6] = [
        &["ws://8.8.8.8/scp/v1"],
        &["wss://node.example/scp/v1"],
        &["ws://127.0.0.1/scp/v1"],
        &["ws://8.8.8.9/scp/v1", "ws://8.8.8.8/scp/v1"],
        &["ws://8.8.8.8/scp/v1", "ws://8.8.8.8/scp/v1"],
        &["ws://[64:ff9b::808:808]/scp/v1", "ws://8.8.8.8/scp/v1"],
    ];
    for set in sets {
        let list = super::super::governed_list::NodeList::new(&entries, set).map(|_| ());
        let pointer = NodeListPointer::from_release(&ReleasePointer {
            genesis_hash: GENESIS,
            bootstrap: set,
            min_list_sequence: 1,
        })
        .map(|_| ());
        assert_eq!(
            pointer,
            list.map_err(NodeListPointerError::Bootstrap),
            "{set:?}"
        );
    }
}

/// A `min_list_sequence` of 0 is refused; the lowest is 1.
#[test]
fn a_zero_min_list_sequence_is_refused() -> TestResult {
    assert_eq!(
        refusal(&["ws://8.8.8.8/scp/v1"], 0)?,
        NodeListPointerError::MinListSequenceZero
    );
    Ok(())
}

/// The literal form refuses a URL that is no node URL and one not written
/// in its canonical form, and converts a canonical literal.
#[test]
fn the_literal_form_requires_canonical_node_urls() -> TestResult {
    let literal = |bootstrap: &'static [&'static str]| ReleasePointer {
        genesis_hash: GENESIS,
        bootstrap,
        min_list_sequence: 1,
    };
    assert!(matches!(
        NodeListPointer::from_release(&literal(&["ws://8.8.8.8/other"])),
        Err(NodeListPointerError::Bootstrap(
            NodeListRuleError::NotNodeUrl {
                part: NodeListPart::Bootstrap,
                index: 0,
                source: DidError::InvalidNodeUrl {
                    reason: NodeEntryUrlError::PathNotScpV1,
                    ..
                },
            }
        ))
    ));
    assert_eq!(
        NodeListPointer::from_release(&literal(&["WS://8.8.8.8/scp/v1"])),
        Err(NodeListPointerError::Bootstrap(
            NodeListRuleError::NotCanonical {
                part: NodeListPart::Bootstrap,
                index: 0
            }
        ))
    );
    let pointer = NodeListPointer::from_release(&literal(&["ws://8.8.8.8/scp/v1"]))?;
    assert_eq!(pointer.bootstrap()[0].as_str(), "ws://8.8.8.8/scp/v1");
    Ok(())
}

/// The release gate refuses an absent pointer and passes the constructor's
/// refusal through.
#[test]
fn check_release_refuses_absence_and_a_refused_literal() {
    assert_eq!(check_release(None), Err(ReleaseRefusal::Absent));
    let local = ReleasePointer {
        genesis_hash: GENESIS,
        bootstrap: &["ws://10.0.0.5/scp/v1"],
        min_list_sequence: 1,
    };
    assert_eq!(
        check_release(Some(&local)),
        Err(ReleaseRefusal::Pointer(NodeListPointerError::Bootstrap(
            NodeListRuleError::LocalBootstrap {
                index: 0,
                refusal: AddressRefusal::NotGloballyReachable
            }
        )))
    );
}

/// The test constructor skips the two address rules and no other.
#[test]
fn with_any_address_skips_only_the_address_rules() -> TestResult {
    let pointer = NodeListPointer::with_any_address(config(
        &["ws://127.0.0.1:9/scp/v1", "wss://node.example/scp/v1"],
        1,
    )?)?;
    assert_eq!(pointer.bootstrap().len(), 2);
    assert_eq!(
        NodeListPointer::with_any_address(config(&[], 1)?),
        Err(count_refusal(0))
    );
    assert_eq!(
        NodeListPointer::with_any_address(config(&["ws://127.0.0.1:9/scp/v1"], 0)?),
        Err(NodeListPointerError::MinListSequenceZero)
    );
    Ok(())
}
