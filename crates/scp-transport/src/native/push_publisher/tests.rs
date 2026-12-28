//! Tests for [`TransportPushPublisher`]. The tests that run a real `PushRegistrar` against
//! real push-enabled relays are in `crates/scp-testing/tests/integration/push_publisher.rs`,
//! because the registrar is in `scp-runtime-core`, which this crate does not wait for.

use std::error::Error;

use super::*;

type TestResult = Result<(), Box<dyn Error>>;

/// A relay with no bound connection is unreachable, and nothing is sent.
#[tokio::test]
async fn unbound_relay_is_unreachable() -> TestResult {
    let publisher = TransportPushPublisher::new();
    let result = publisher
        .publish("wss://relay.example/scp/v1", [1; 32], vec![1, 2, 3])
        .await;
    assert!(
        matches!(result, Err(PushPublishError::Unreachable { .. })),
        "{result:?}"
    );
    Ok(())
}

/// A URL that is not a relay URL is refused by `unbind` and, at publish
/// time, is unreachable.
#[tokio::test]
async fn invalid_relay_url_is_refused() -> TestResult {
    let publisher = TransportPushPublisher::new();
    assert!(publisher.unbind("not a url").is_err());
    let result = publisher.publish("not a url", [1; 32], Vec::new()).await;
    assert!(
        matches!(result, Err(PushPublishError::Unreachable { .. })),
        "{result:?}"
    );
    Ok(())
}

/// A relay `ERR` keeps its code and text; a transport with no raw-blob path
/// is `Unsupported`, which the registrar does not retry; every other failure
/// is `Unreachable` with sanitized text.
#[test]
fn transport_errors_map_to_publish_errors() {
    let rejected = publish_error(TransportError::RelayRejected {
        code: 4060,
        msg: "bad signature".to_owned(),
    });
    assert!(matches!(
        rejected,
        PushPublishError::Rejected { code: 4060, ref msg } if msg == "bad signature"
    ));
    let unreachable = publish_error(TransportError::SendFailed("down\nforged".to_owned()));
    assert!(matches!(
        unreachable,
        PushPublishError::Unreachable { ref reason } if !reason.contains('\n')
    ));
    assert!(matches!(
        publish_error(TransportError::NotConnected),
        PushPublishError::Unreachable { .. }
    ));
    let unsupported = publish_error(TransportError::NotSupported(
        "no raw publish\nforged".to_owned(),
    ));
    assert!(
        matches!(
            unsupported,
            PushPublishError::Unsupported { ref reason } if !reason.contains('\n')
        ),
        "{unsupported:?}"
    );
}
