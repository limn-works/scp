//! The check-set's tests (`09-security-model.md` §9.7.1; SCP-405 criteria
//! 3, 6 and 7).
//!
//! Every row of a table checks one leaf at both receivers of the fixture,
//! which build their key positions on their own, and asserts that the two
//! give the same verdict and that it is the row's. A forged leaf breaks one
//! check and keeps every other, so the row's error names the check.

use openmls::prelude::{KeyPackage, LeafNode};
use scp_clock::TestClock;
use scp_protocol::context::key_positions::{
    LeafEntry, LeafEntryError, LeafEntryVerdict, LeafSite, StaleCause, check_leaf_entry,
};
use syn::visit::Visit;

use super::test_support::{
    ADD_EPOCH, Break, CONTEXT_LEAF_INDEX, Fixture, Stage, TestResult, V_INDEX, Verdict, W_INDEX,
    X_INDEX, Y_INDEX, Z_INDEX, at_both, at_both_in, minted_key_package, minted_path, minted_update,
};
use super::{
    AddSite, LeafCheck, LeafCheckError, LeafCheckSite, SenderFreshnessError, check_attested_leaf,
    check_leaf_key_state_free, check_sender_freshness,
};
use crate::capability_checks::CapabilityError;
use crate::keypackage_attestation::CLOCK_SKEW_TOLERANCE_SECS;
use crate::leaf_attestation::LeafAttestationDecodeError;

type E = LeafCheckError;

/// The rows every site runs: the key-state-free checks other than check
/// 11, each with the error its break draws.
const KEY_STATE_FREE_ROWS: [(Break, LeafCheckError); 14] = [
    (Break::NoAttestation, E::NoAttestation),
    (
        Break::Algorithm,
        E::Decode(LeafAttestationDecodeError::AlgorithmUnsupported { byte: 0x02 }),
    ),
    (Break::OtherSigner, E::SignatureInvalid),
    (Break::ExpiresAtIssued, E::ExpiresNotAfterIssued),
    (Break::WindowTooLong, E::LifetimeTooLong),
    // Checks 4, 5, 6 and 9 are preimage fields 1 to 5, which §9.5.2 takes
    // from the leaf: a leaf field other than the signed one fails check 3.
    (Break::SignatureKey, E::SignatureInvalid),
    (
        Break::NoF000,
        E::Capability(CapabilityError::MissingProposalType(0xF000)),
    ),
    (Break::EncryptionKey, E::SignatureInvalid),
    (Break::WrappingAbsent, E::WrappingKeyAbsent),
    (Break::WrappingOther, E::SignatureInvalid),
    (Break::CredentialGarbage, E::CredentialNotLeafCredential),
    (Break::CredentialIdentifier, E::SignatureInvalid),
    (Break::CredentialRole, E::RoleMismatch),
    (Break::Binding, E::InitKeyBindingMismatch),
];

const NOT_CURRENT: LeafCheckError =
    E::Entry(LeafEntryError::NotCurrent(StaleCause::NotCurrentInRole));

/// Both receivers' verdict on a creation leaf.
fn creation(f: &Fixture, leaf: &LeafNode) -> Verdict {
    at_both(f, LeafCheckSite::Creation { leaf }, CONTEXT_LEAF_INDEX)
}

/// Both receivers' verdict on a member Add C proposed.
fn add(f: &Fixture, key_package: &KeyPackage, leaf_index: u32) -> Verdict {
    at_both(
        f,
        LeafCheckSite::Add {
            key_package,
            site: AddSite::Add(f.adder()),
        },
        leaf_index,
    )
}

/// Both receivers' verdict on X's replacement leaf, at the `UpdatePath`
/// site when `path` holds and at the Update-proposal site otherwise.
fn replacement(f: &Fixture, path: bool, leaf: &LeafNode, replaced: &LeafNode) -> Verdict {
    replacement_at(f, path, leaf, replaced, X_INDEX)
}

/// [`replacement`] at `leaf_index`.
fn replacement_at(
    f: &Fixture,
    path: bool,
    leaf: &LeafNode,
    replaced: &LeafNode,
    leaf_index: u32,
) -> Verdict {
    let site = if path {
        LeafCheckSite::UpdatePath { leaf, replaced }
    } else {
        LeafCheckSite::UpdateProposal { leaf, replaced }
    };
    at_both(f, site, leaf_index)
}

/// Asserts `verdict` is `expected`, naming the row.
fn row(name: &str, verdict: &Verdict, expected: &Verdict) {
    assert_eq!(verdict, expected, "row {name}");
}

/// The Creation site: the key-state-free checks and check 11 refuse; the
/// Add-only checks do not run; check 1 refuses an `#active` context leaf;
/// the founder's context leaf passes as the context leaf.
#[tokio::test]
async fn check_set_table_creation() -> TestResult {
    let f = Fixture::new().await?;

    row(
        "founded context leaf",
        &creation(&f, &f.context_leaf),
        &Ok(LeafEntryVerdict::ContextLeaf),
    );
    let valid = f.forged_key_package(&f.host, None).await?;
    row(
        "forged control",
        &creation(&f, valid.leaf_node()),
        &Ok(LeafEntryVerdict::ContextLeaf),
    );
    for (broken, error) in KEY_STATE_FREE_ROWS {
        let forged = f.forged_key_package(&f.host, Some(broken)).await?;
        row(
            &format!("{broken:?}"),
            &creation(&f, forged.leaf_node()),
            &Err(error),
        );
    }
    let window = f.forged_key_package(&f.host, Some(Break::Window)).await?;
    row(
        "Window",
        &creation(&f, window.leaf_node()),
        &Err(E::LifetimeWindowMismatch),
    );
    for broken in [Break::InitKey, Break::InitEqualsEncryption] {
        let forged = f.forged_key_package(&f.host, Some(broken)).await?;
        row(
            &format!("{broken:?} runs at Add only"),
            &creation(&f, forged.leaf_node()),
            &Ok(LeafEntryVerdict::ContextLeaf),
        );
    }
    let active = f
        .forged_key_package(&f.host, Some(Break::OtherRole))
        .await?;
    row(
        "active context leaf",
        &creation(&f, active.leaf_node()),
        &Err(E::Entry(LeafEntryError::ActiveAtContextLeaf)),
    );
    Ok(())
}

/// The Add site: the key-state-free checks, checks 11, 7 and 8 refuse,
/// check 1 refuses a leaf with no position, a superseded key and a host
/// leaf outside the context leaf; the minted `KeyPackage` is seated.
#[tokio::test]
async fn check_set_table_add() -> TestResult {
    let f = Fixture::new().await?;

    let (minted, _) = minted_key_package(&f, &scp_clock::SystemClock).await?;
    row(
        "minted",
        &add(&f, &minted, X_INDEX),
        &Ok(LeafEntryVerdict::Seated),
    );
    let valid = f.forged_key_package(&f.x, None).await?;
    row(
        "forged control",
        &add(&f, &valid, X_INDEX),
        &Ok(LeafEntryVerdict::Seated),
    );
    for (broken, error) in KEY_STATE_FREE_ROWS {
        let forged = f.forged_key_package(&f.x, Some(broken)).await?;
        row(
            &format!("{broken:?}"),
            &add(&f, &forged, X_INDEX),
            &Err(error),
        );
        assert_eq!(
            check_leaf_key_state_free(forged.leaf_node()).err(),
            Some(error),
            "row {broken:?}, key-state-free alone"
        );
    }
    for (broken, error) in [
        (Break::Window, E::LifetimeWindowMismatch),
        (Break::InitKey, E::InitKeyMismatch),
        (Break::InitEqualsEncryption, E::InitKeyEqualsEncryptionKey),
        (
            Break::OtherRole,
            E::Entry(LeafEntryError::HostOutsideContextLeaf),
        ),
    ] {
        let forged = f.forged_key_package(&f.x, Some(broken)).await?;
        row(
            &format!("{broken:?}"),
            &add(&f, &forged, X_INDEX),
            &Err(error),
        );
    }
    let no_position = f.y.key_package.clone().ok_or("Y")?;
    let superseded = f.z.key_package.clone().ok_or("Z")?;
    row(
        "no position",
        &add(&f, &no_position, Y_INDEX),
        &Err(E::Entry(LeafEntryError::NoPosition)),
    );
    row(
        "superseded key",
        &add(&f, &superseded, Z_INDEX),
        &Err(NOT_CURRENT),
    );
    let contested = f.w.key_package.clone().ok_or("W")?;
    row(
        "Contested identity",
        &at_both_in(
            &f,
            LeafCheckSite::Add {
                key_package: &contested,
                site: AddSite::Add(f.adder()),
            },
            W_INDEX,
            Stage::Steady,
        ),
        &Err(E::Entry(LeafEntryError::ContestedAdd)),
    );
    Ok(())
}

/// Each Add path maps onto SCP-402's site of the same name: the check-set's
/// verdict on the minted `KeyPackage` is `check_leaf_entry`'s at that site.
#[tokio::test]
async fn add_sites_reach_their_entry_site() -> TestResult {
    let f = Fixture::new().await?;
    let (minted, attestation) = minted_key_package(&f, &scp_clock::SystemClock).await?;
    for receiver in &f.receivers {
        for (site, entry_site) in [
            (AddSite::Add(f.adder()), LeafSite::Add(f.adder())),
            (AddSite::ResetReAdd, LeafSite::ResetReAdd),
            (AddSite::OwnDeviceAdd, LeafSite::OwnDeviceAdd),
            (AddSite::Reseat, LeafSite::Reseat),
        ] {
            let expected = check_leaf_entry(
                &receiver.add,
                &receiver.tree,
                LeafEntry {
                    site: entry_site,
                    role: attestation.role,
                    key: attestation.attested_key(),
                    leaf_index: X_INDEX,
                },
                ADD_EPOCH,
            )
            .map_err(E::Entry);
            let verdict = check_attested_leaf(LeafCheck {
                site: LeafCheckSite::Add {
                    key_package: &minted,
                    site,
                },
                leaf_index: X_INDEX,
                merged: &receiver.add,
                created_tree: &receiver.tree,
                epoch: ADD_EPOCH,
            });
            assert_eq!(verdict, expected, "{site:?}");
        }
    }
    Ok(())
}

/// Check 1 reads the adder's `member:invite` at the `Add` site and at no
/// other: on V's position, which the Add re-attached from a non-empty
/// `presented`, an Add whose proposer lacks `member:invite` is refused, the
/// same Add by C is seated, and a reset re-add, an own-device Add and a
/// re-seat's Add of the same `KeyPackage` are seated.
#[tokio::test]
async fn only_the_add_site_reads_the_adders_member_invite() -> TestResult {
    let f = Fixture::new().await?;
    let key_package = f.v.key_package.clone().ok_or("V")?;
    for (site, expected) in [
        (AddSite::Add(f.adder()), Ok(LeafEntryVerdict::Seated)),
        (
            AddSite::Add(f.adder_without_invite()),
            Err(E::Entry(LeafEntryError::AdderWithoutMemberInvite)),
        ),
        (AddSite::ResetReAdd, Ok(LeafEntryVerdict::Seated)),
        (AddSite::OwnDeviceAdd, Ok(LeafEntryVerdict::Seated)),
        (AddSite::Reseat, Ok(LeafEntryVerdict::Seated)),
    ] {
        let verdict = at_both_in(
            &f,
            LeafCheckSite::Add {
                key_package: &key_package,
                site,
            },
            V_INDEX,
            Stage::Reattach,
        );
        assert_eq!(verdict, expected, "{site:?}");
    }
    Ok(())
}

/// The rows both replacement sites run, after the key-state-free rows:
/// check 11 compares nothing on a leaf with no `Lifetime`, check 4a refuses
/// a kept signer, the replaced leaf must carry a decodable attestation, and
/// check 1 refuses a replacement under another identity.
async fn replacement_table(f: &Fixture, path: bool) -> TestResult {
    let forge = async |subject, broken| {
        if path {
            f.forged_path(subject, broken).await
        } else {
            f.forged_update(subject, broken).await
        }
    };
    let replaced = f.x.leaf()?;

    let (minted, _) = if path {
        minted_path(f).await?
    } else {
        minted_update(f, &scp_clock::SystemClock).await?
    };
    row(
        "minted",
        &replacement(f, path, &minted, replaced),
        &Ok(LeafEntryVerdict::Seated),
    );
    let valid = forge(&f.x, None).await?;
    row(
        "forged control",
        &replacement(f, path, &valid, replaced),
        &Ok(LeafEntryVerdict::Seated),
    );
    for (broken, error) in KEY_STATE_FREE_ROWS {
        let forged = forge(&f.x, Some(broken)).await?;
        row(
            &format!("{broken:?}"),
            &replacement(f, path, &forged, replaced),
            &Err(error),
        );
    }
    let window = forge(&f.x, Some(Break::Window)).await?;
    row(
        "Window on a leaf with no Lifetime",
        &replacement(f, path, &window, replaced),
        &Ok(LeafEntryVerdict::Seated),
    );
    let reused = forge(&f.x, Some(Break::ReuseSigner)).await?;
    row(
        "ReuseSigner",
        &replacement(f, path, &reused, replaced),
        &Err(E::SignatureKeyReused),
    );

    let unattested = f
        .forged_key_package(&f.x, Some(Break::NoAttestation))
        .await?;
    row(
        "replaced leaf not attested",
        &replacement(f, path, &valid, unattested.leaf_node()),
        &Err(E::ReplacedLeafNotAttested),
    );
    let undecodable = f.forged_key_package(&f.x, Some(Break::Algorithm)).await?;
    row(
        "replaced leaf undecodable",
        &replacement(f, path, &valid, undecodable.leaf_node()),
        &Err(E::ReplacedLeafDecode(
            LeafAttestationDecodeError::AlgorithmUnsupported { byte: 0x02 },
        )),
    );
    let other = forge(&f.y, None).await?;
    row(
        "another identity",
        &replacement(f, path, &other, replaced),
        &Err(E::Entry(LeafEntryError::ReplacementChangesIdentity)),
    );
    row(
        "no position",
        &replacement_at(f, path, &other, f.y.leaf()?, Y_INDEX),
        &Err(E::Entry(LeafEntryError::NoPosition)),
    );
    let superseded = forge(&f.z, None).await?;
    row(
        "superseded key",
        &replacement_at(f, path, &superseded, f.z.leaf()?, Z_INDEX),
        &Err(NOT_CURRENT),
    );
    let kept = forge(&f.w, None).await?;
    row(
        "Contested, the replaced leaf's active_key kept",
        &replacement_at(f, path, &kept, f.w.leaf()?, W_INDEX),
        &Ok(LeafEntryVerdict::Seated),
    );
    let changed = forge(&f.w_changed, None).await?;
    row(
        "Contested, the active_key changed",
        &replacement_at(f, path, &changed, f.w.leaf()?, W_INDEX),
        &Err(E::Entry(LeafEntryError::ContestedKeyChange)),
    );
    Ok(())
}

/// The Update-proposal site.
#[tokio::test]
async fn check_set_table_update_proposal() -> TestResult {
    replacement_table(&Fixture::new().await?, false).await
}

/// The `UpdatePath` site.
#[tokio::test]
async fn check_set_table_update_path() -> TestResult {
    replacement_table(&Fixture::new().await?, true).await
}

/// Check 4a at an `UpdatePath` leaf: both receivers refuse a path leaf that
/// keeps the replaced leaf's `signature_key` (SCP-405 criterion 3).
#[tokio::test]
async fn path_reusing_signature_key_is_refused_at_two_receivers() -> TestResult {
    let f = Fixture::new().await?;
    let leaf = f.forged_path(&f.x, Some(Break::ReuseSigner)).await?;
    let replaced = f.x.leaf()?;
    assert_eq!(leaf.signature_key(), replaced.signature_key());
    let verdict = at_both(
        &f,
        LeafCheckSite::UpdatePath {
            leaf: &leaf,
            replaced,
        },
        X_INDEX,
    );
    assert_eq!(verdict, Err(E::SignatureKeyReused));
    Ok(())
}

/// Check 4a at an Update-proposal leaf: both receivers refuse an Update
/// leaf that keeps the replaced leaf's `signature_key` (SCP-405 criterion
/// 3).
#[tokio::test]
async fn update_reusing_signature_key_is_refused_at_two_receivers() -> TestResult {
    let f = Fixture::new().await?;
    let leaf = f.forged_update(&f.x, Some(Break::ReuseSigner)).await?;
    let replaced = f.x.leaf()?;
    assert_eq!(leaf.signature_key(), replaced.signature_key());
    let verdict = at_both(
        &f,
        LeafCheckSite::UpdateProposal {
            leaf: &leaf,
            replaced,
        },
        X_INDEX,
    );
    assert_eq!(verdict, Err(E::SignatureKeyReused));
    Ok(())
}

/// An Update-proposal leaf's and an `UpdatePath` leaf's attestation
/// carries binding byte `0x00` (field 4 is `SHA-256(encryption_key)`), and
/// the receiver seats both: checks 7 and 8 run at Add only (§9.7.1,
/// §9.5.2).
#[tokio::test]
async fn update_leaf_binds_no_init_key_and_passes() -> TestResult {
    let f = Fixture::new().await?;
    for path in [false, true] {
        let (leaf, attestation) = if path {
            minted_path(&f).await?
        } else {
            minted_update(&f, &scp_clock::SystemClock).await?
        };
        assert_eq!(
            attestation.init_key_binding,
            crate::keypackage_attestation::composite::InitKeyBinding::LeafOnly
        );
        assert_eq!(
            replacement(&f, path, &leaf, f.x.leaf()?),
            Ok(LeafEntryVerdict::Seated),
            "path {path}"
        );
    }
    Ok(())
}

/// A receiver applies neither clock part of check 13: a `KeyPackage`
/// minted under a clock years in the past is seated, and an Update minted
/// under a clock past the tolerance ahead is seated too, while the sender
/// refuses both.
#[tokio::test]
async fn receiver_accepts_an_expired_attestation() -> TestResult {
    let f = Fixture::new().await?;
    let now = scp_clock::Clock::now_secs(&scp_clock::SystemClock);
    let past = TestClock::new(now - 3 * 365 * 86_400);
    let (expired, attestation) = minted_key_package(&f, &past).await?;
    assert_eq!(
        check_sender_freshness(&attestation, now),
        Err(SenderFreshnessError::Expired)
    );
    let verdict = at_both(
        &f,
        LeafCheckSite::Add {
            key_package: &expired,
            site: AddSite::Add(f.adder()),
        },
        X_INDEX,
    );
    assert_eq!(verdict, Ok(LeafEntryVerdict::Seated));

    // A day ahead: past the tolerance even after the mint backdates
    // `issued_at` by the lifetime margin.
    let ahead = TestClock::new(now + 86_400);
    const {
        assert!(
            86_400 > CLOCK_SKEW_TOLERANCE_SECS + crate::lifetime::KEY_PACKAGE_LIFETIME_MARGIN_SECS
        );
    }
    let (future, attestation) = minted_update(&f, &ahead).await?;
    assert_eq!(
        check_sender_freshness(&attestation, now),
        Err(SenderFreshnessError::IssuedInFuture)
    );
    let verdict = at_both(
        &f,
        LeafCheckSite::UpdateProposal {
            leaf: &future,
            replaced: f.x.leaf()?,
        },
        X_INDEX,
    );
    assert_eq!(verdict, Ok(LeafEntryVerdict::Seated));
    Ok(())
}

/// Check 13a's two bounds and the instants on each side of them.
#[tokio::test]
async fn sender_freshness_refuses_expired_and_future() -> TestResult {
    let f = Fixture::new().await?;
    let (_, attestation) = minted_key_package(&f, &scp_clock::SystemClock).await?;
    let (issued, expires) = (attestation.issued_at, attestation.expires_at);
    assert_eq!(check_sender_freshness(&attestation, issued), Ok(()));
    assert_eq!(check_sender_freshness(&attestation, expires), Ok(()));
    assert_eq!(
        check_sender_freshness(&attestation, expires + 1),
        Err(SenderFreshnessError::Expired)
    );
    let edge = issued - CLOCK_SKEW_TOLERANCE_SECS;
    assert_eq!(check_sender_freshness(&attestation, edge), Ok(()));
    assert_eq!(
        check_sender_freshness(&attestation, edge - 1),
        Err(SenderFreshnessError::IssuedInFuture)
    );
    assert_eq!(
        check_sender_freshness(&attestation, u64::MAX),
        Err(SenderFreshnessError::Expired)
    );
    Ok(())
}

/// The key-state-free checks read no key position: they accept the leaf of
/// an identity no position names and of an identity whose key is
/// superseded, which check 1 refuses.
#[tokio::test]
async fn key_state_free_checks_read_no_position() -> TestResult {
    let f = Fixture::new().await?;
    for (subject, index, entry) in [
        (&f.y, Y_INDEX, E::Entry(LeafEntryError::NoPosition)),
        (&f.z, Z_INDEX, NOT_CURRENT),
    ] {
        let key_package = subject.key_package.as_ref().ok_or("member")?;
        let attestation = check_leaf_key_state_free(key_package.leaf_node())?;
        assert_eq!(attestation.identifier, subject.identifier);
        let verdict = at_both(
            &f,
            LeafCheckSite::Add {
                key_package,
                site: AddSite::Add(f.adder()),
            },
            index,
        );
        assert_eq!(verdict, Err(entry));
    }
    for (broken, error) in KEY_STATE_FREE_ROWS
        .into_iter()
        .chain([(Break::Window, E::LifetimeWindowMismatch)])
    {
        let forged = f.forged_key_package(&f.y, Some(broken)).await?;
        assert_eq!(
            check_leaf_key_state_free(forged.leaf_node()).err(),
            Some(error),
            "row {broken:?}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Structure
// ---------------------------------------------------------------------------

/// The check-set's source file. The structural test reads this file only,
/// not the functions it calls.
const SOURCE: &str = include_str!("../leaf_checks.rs");

/// The items outside this file that the check-set may name, each by its
/// full path. A path the file names is allowed when it resolves to one of
/// these, or to an item one of these names (`LeafSite::Add`). None is a
/// clock, a resolver, an identity backend, a relay, a transport or a node
/// client.
const ALLOWED: [&str; 22] = [
    "openmls::prelude::BasicCredential",
    "openmls::prelude::KeyPackage",
    "openmls::prelude::LeafNode",
    "openmls::treesync::LeafNodeSource",
    "scp_protocol::context::key_positions::Adder",
    "scp_protocol::context::key_positions::EpochTree",
    "scp_protocol::context::key_positions::LeafEntry",
    "scp_protocol::context::key_positions::LeafEntryError",
    "scp_protocol::context::key_positions::LeafEntryVerdict",
    "scp_protocol::context::key_positions::LeafSite",
    "scp_protocol::context::key_positions::MergedPositions",
    "scp_protocol::context::key_positions::ReplacedLeaf",
    "scp_protocol::context::key_positions::check_leaf_entry",
    "crate::capability_checks::CapabilityError",
    "crate::capability_checks::check_leaf_capabilities",
    "crate::credential::LeafCredential",
    "crate::keypackage_attestation::CLOCK_SKEW_TOLERANCE_SECS",
    "crate::keypackage_attestation::HPKE_PUBLIC_KEY_SIZE",
    "crate::keypackage_attestation::leaf_public_key",
    "crate::keypackage_attestation::composite::CompositeAttestationVerifyError",
    "crate::keypackage_attestation::composite::LeafLifetime",
    "crate::keypackage_attestation::composite::LeafSource",
];

/// Items of `crate::leaf_attestation`, the attestation type the checks
/// decode, which the check-set may name.
const ALLOWED_ATTESTATION: [&str; 2] = [
    "crate::leaf_attestation::LeafAttestation",
    "crate::leaf_attestation::LeafAttestationDecodeError",
];

/// The first segments a path may start with and resolve to no import: the
/// language's own types and prelude names, and `Self`.
const LANGUAGE: [&str; 12] = [
    "Self", "Option", "Some", "None", "Result", "Ok", "Err", "u8", "u16", "u32", "u64", "usize",
];

/// Names in macro bodies and method calls, which carry no resolvable path:
/// a second layer under the allowed set.
const FORBIDDEN: [&str; 10] = [
    "Clock",
    "SystemClock",
    "SystemTime",
    "Instant",
    "Resolver",
    "IdentityBackend",
    "Relay",
    "Transport",
    "NodeClient",
    "now_secs",
];

/// Whether `path` is an allowed item or an item an allowed item names.
fn allowed(path: &str) -> bool {
    ALLOWED.iter().chain(&ALLOWED_ATTESTATION).any(|item| {
        path == *item
            || path
                .strip_prefix(item)
                .is_some_and(|rest| rest.starts_with("::"))
    })
}

/// The paths a source file names that resolve outside the allowed set, and
/// the imports it makes.
#[derive(Default)]
struct Violations {
    /// Each imported name and the full path it stands for.
    imports: Vec<(String, String)>,
    /// The names of the items the file defines.
    defined: Vec<String>,
    found: Vec<String>,
}

impl Violations {
    fn forbidden(&mut self, name: &str) {
        if FORBIDDEN.contains(&name) {
            self.found.push(name.to_owned());
        }
    }

    fn import(&mut self, name: &str, path: &str) {
        if !allowed(path) {
            self.found.push(path.to_owned());
        }
        self.imports.push((name.to_owned(), path.to_owned()));
    }

    fn use_tree(&mut self, prefix: &str, tree: &syn::UseTree) {
        let join = |name: &str| {
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}::{name}")
            }
        };
        match tree {
            syn::UseTree::Path(path) => self.use_tree(&join(&path.ident.to_string()), &path.tree),
            syn::UseTree::Name(name) => {
                let ident = name.ident.to_string();
                self.import(&ident, &join(&ident));
            }
            syn::UseTree::Rename(rename) => {
                self.import(&rename.rename.to_string(), &join(&rename.ident.to_string()));
            }
            syn::UseTree::Glob(_) => self.found.push(join("*")),
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.use_tree(prefix, tree);
                }
            }
        }
    }

    /// Checks one path of an expression, a type or a pattern.
    fn path(&mut self, segments: &[String]) {
        for segment in segments {
            self.forbidden(segment);
        }
        let Some(first) = segments.first() else {
            return;
        };
        if let Some((_, full)) = self.imports.iter().find(|(name, _)| name == first) {
            let full = std::iter::once(full.clone())
                .chain(segments.iter().skip(1).cloned())
                .collect::<Vec<_>>()
                .join("::");
            if !allowed(&full) {
                self.found.push(full);
            }
            return;
        }
        // A single segment that no import names is a local binding, a
        // generic, a prelude name or an item of this file.
        if segments.len() == 1 || self.defined.contains(first) || LANGUAGE.contains(&first.as_str())
        {
            return;
        }
        let full = segments.join("::");
        if !allowed(&full) {
            self.found.push(full);
        }
    }
}

impl<'ast> Visit<'ast> for Violations {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.use_tree("", &item.tree);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        self.path(&segments);
        syn::visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.forbidden(&call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        for token in mac
            .tokens
            .to_string()
            .split(|c: char| !c.is_alphanumeric() && c != '_')
        {
            self.forbidden(token);
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// Whether `attrs` hold `#[cfg(test)]`.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

/// The name an item defines, if it defines one.
fn defined_name(item: &syn::Item) -> Option<String> {
    match item {
        syn::Item::Fn(item) => Some(item.sig.ident.to_string()),
        syn::Item::Struct(item) => Some(item.ident.to_string()),
        syn::Item::Enum(item) => Some(item.ident.to_string()),
        syn::Item::Const(item) => Some(item.ident.to_string()),
        syn::Item::Type(item) => Some(item.ident.to_string()),
        syn::Item::Mod(item) => Some(item.ident.to_string()),
        _ => None,
    }
}

/// The attributes of an item that can carry `#[cfg(test)]`.
fn attrs_of(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Mod(item) => &item.attrs,
        syn::Item::Use(item) => &item.attrs,
        syn::Item::Fn(item) => &item.attrs,
        syn::Item::Impl(item) => &item.attrs,
        _ => &[],
    }
}

/// The violations of `source`'s items other than its `#[cfg(test)]` ones:
/// its imports first, then every path of its other items.
fn violations(source: &str) -> TestResult<Violations> {
    let file = syn::parse_file(source)?;
    let items: Vec<&syn::Item> = file
        .items
        .iter()
        .filter(|item| !test_only(attrs_of(item)))
        .collect();
    let mut violations = Violations {
        defined: items.iter().filter_map(|item| defined_name(item)).collect(),
        ..Violations::default()
    };
    for item in &items {
        if let syn::Item::Use(item) = item {
            violations.visit_item_use(item);
        }
    }
    for item in &items {
        if !matches!(item, syn::Item::Use(_)) {
            violations.visit_item(item);
        }
    }
    Ok(violations)
}

/// The check-set reads no clock, no resolver and no node: every path
/// `leaf_checks.rs` names, in an import, an expression, a type or a
/// pattern, resolves to an item of [`ALLOWED`] or to an item of the file
/// (§9.7.1, "They read no key state and no clock", and check 13's receiver
/// part). The test reads that file only.
#[test]
fn check_set_reads_no_clock_resolver_or_node() -> TestResult {
    let found = violations(SOURCE)?;
    assert!(found.found.is_empty(), "{:?}", found.found);
    assert!(
        found
            .imports
            .iter()
            .any(|(name, _)| name == "check_leaf_entry"),
        "the parse saw the imports: {:?}",
        found.imports
    );
    Ok(())
}

/// The structural check fails on each copy of `leaf_checks.rs` that reaches
/// outside its allowed items: a clock parameter named by path or imported,
/// a clock read, a resolver parameter, a method call on a monotonic clock
/// value, and a parameter of `check_leaf_key_state_free` naming each port.
#[test]
fn check_set_structure_refuses_a_clock_parameter() -> TestResult {
    let signature = "pub fn check_attested_leaf(check: LeafCheck<'_>)";
    let body = "pub fn check_attested_leaf(check: LeafCheck<'_>) -> Result<LeafEntryVerdict, LeafCheckError> {";
    let key_state_free = "pub fn check_leaf_key_state_free(leaf: &LeafNode)";
    for anchor in [signature, body, key_state_free] {
        assert!(SOURCE.contains(anchor), "{anchor}");
    }
    let mut copies = vec![
        SOURCE.replace(
            signature,
            "pub fn check_attested_leaf(check: LeafCheck<'_>, clock: &dyn scp_clock::Clock)",
        ),
        SOURCE
            .replace(
                "use openmls::prelude::",
                "use scp_clock::Wall;\nuse openmls::prelude::",
            )
            .replace(
                signature,
                "pub fn check_attested_leaf(check: LeafCheck<'_>, clock: &dyn Wall)",
            ),
        SOURCE.replace(body, &format!("{body}\n    let _ = check.epoch.now_secs();")),
        SOURCE.replace(body, &format!("{body}\n    let _ = std::time::UNIX_EPOCH.elapsed();")),
        SOURCE.replace(
            signature,
            "pub fn check_attested_leaf(check: LeafCheck<'_>, resolver: &dyn scp_did::DidResolver)",
        ),
        SOURCE.replace(
            body,
            &format!(
                "{body}\n    let clock = scp_clock::SystemMonotonicClock::default();\n    let _ = clock.monotonic_millis();"
            ),
        ),
    ];
    for parameter in [
        "Clock",
        "Resolver",
        "IdentityBackend",
        "Relay",
        "Transport",
        "NodeClient",
    ] {
        copies.push(SOURCE.replace(
            key_state_free,
            &format!("pub fn check_leaf_key_state_free(leaf: &LeafNode, port: &dyn {parameter})"),
        ));
    }
    for (index, copy) in copies.iter().enumerate() {
        assert_ne!(copy, SOURCE, "copy {index} changed nothing");
        assert!(!violations(copy)?.found.is_empty(), "copy {index} passes");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The tree installer (`09-security-model.md` §9.7.1, "a member that installs
// a tree it did not build"; SCP-403)
// ---------------------------------------------------------------------------

/// The installer's leaf scan refuses each key-state-free row at a leaf
/// other than its own, naming that leaf, and checks nothing at its own
/// leaf.
#[tokio::test]
async fn the_installer_refuses_every_key_state_free_row_at_another_leaf() -> TestResult {
    use crate::tree_install::{TreeInstallError, check_other_leaves};
    let f = Fixture::new().await?;
    for (broken, error) in KEY_STATE_FREE_ROWS {
        let forged = f.forged_key_package(&f.y, Some(broken)).await?;
        let leaves = [
            (CONTEXT_LEAF_INDEX, &f.context_leaf),
            (Y_INDEX, forged.leaf_node()),
        ];
        let refused = check_other_leaves(X_INDEX, leaves);
        assert!(
            matches!(
                refused,
                Err(TreeInstallError::LeafCheck { leaf_index: Y_INDEX, error: found })
                    if found == error
            ),
            "row {broken:?}: {refused:?}"
        );
        assert!(
            check_other_leaves(Y_INDEX, leaves).is_ok(),
            "row {broken:?} at the own leaf"
        );
    }
    let valid = f.forged_key_package(&f.y, None).await?;
    assert!(
        check_other_leaves(
            X_INDEX,
            [
                (CONTEXT_LEAF_INDEX, &f.context_leaf),
                (Y_INDEX, valid.leaf_node())
            ]
        )
        .is_ok()
    );
    Ok(())
}

/// X's group with Y's `KeyPackage` forged under `broken` added by X, so the
/// tree holds a leaf other than X's that `broken` breaks.
async fn group_with_forged_leaf(
    f: &Fixture,
    broken: Option<Break>,
) -> TestResult<crate::group::ScpMlsGroup> {
    use crate::attested_mint::{ReplacementMint, commit_with_attested_path, merge_attested_commit};
    use crate::governance_leaf_block::GovernanceLeafBlockInput;
    let mut group = crate::group::ScpMlsGroup::deserialize_state(&f.x_group.serialize_state()?)?;
    let forged = f.forged_key_package(&f.y, broken).await?;
    // The attested-path Commit runs no SCP admission, so the forged leaf
    // reaches the tree as a dishonest committer would place it.
    commit_with_attested_path(
        &mut group,
        &GovernanceLeafBlockInput::empty("ctx:leaf-checks"),
        ReplacementMint {
            wrapping_key: None,
            clock: &scp_clock::SystemClock,
            signer: &f.x.port.signer,
        },
        |builder| builder.propose_adds([forged.clone()]),
    )
    .await?;
    merge_attested_commit(&mut group)?;
    Ok(group)
}

/// Each way an installer comes to hold a group, one per
/// [`crate::tree_install::TreeInstall`] variant.
#[derive(Debug, Clone, Copy)]
enum Kind {
    FirstTime,
    ResetReAdd,
    FastForward,
    ReSeated,
    Loaded,
}

/// Installs `group` as `kind` under the empty positions X's group commits,
/// with no chain fetched and the TTL ended. Each Welcome kind compares them
/// with no rebuilt position, which is what the empty positions record.
fn install_empty(
    group: crate::group::ScpMlsGroup,
    kind: Kind,
) -> TestResult<
    Result<crate::tree_install::TreeInstallOutcome, Box<crate::tree_install::TreeInstallRefusal>>,
> {
    use crate::tree_install::TreeInstall;
    use scp_protocol::context::key_positions::{ContestedBranches, RecordedPositions};
    use scp_protocol::node::chain_fetch::ChainFetch;
    let recorded = RecordedPositions::decode(b"[]").map_err(|e| format!("{e:?}"))?;
    let fetched = ChainFetch::new(&[]).finish();
    let contested = ContestedBranches::default();
    let (recorded, fetched, contested, rebuilt) = (&recorded, &fetched, &contested, &[][..]);
    let input = match kind {
        Kind::FirstTime => TreeInstall::FirstTime {
            recorded,
            rebuilt,
            fetched,
            contested,
            ttl_ended: true,
        },
        Kind::ResetReAdd => TreeInstall::ResetReAdd {
            recorded,
            rebuilt,
            fetched,
            contested,
            ttl_ended: true,
        },
        Kind::FastForward => TreeInstall::FastForward {
            recorded,
            rebuilt,
            fetched,
            contested,
            ttl_ended: true,
        },
        Kind::ReSeated => TreeInstall::ReSeated {
            recorded,
            rebuilt,
            fetched,
            contested,
            ttl_ended: true,
        },
        Kind::Loaded => TreeInstall::Loaded {
            recorded,
            fetched,
            contested,
            ttl_ended: true,
        },
    };
    Ok(crate::tree_install::install_tree(group, input))
}

/// A tree whose leaves all pass installs and writes the epoch's leaf map.
#[tokio::test]
async fn a_valid_tree_installs_with_its_leaf_map() -> TestResult {
    use crate::tree_install::TreeInstallOutcome;
    let f = Fixture::new().await?;
    let group = group_with_forged_leaf(&f, None).await?;
    let epoch = group.epoch()?;
    let outcome = install_empty(group, Kind::FirstTime)?;
    let Ok(TreeInstallOutcome::Installed { group, positions }) = outcome else {
        return Err(format!("not installed: {outcome:?}").into());
    };
    assert_eq!(positions.positions().count(), 0);
    let maps = crate::leaf_map_store::read_leaf_maps(&group)?;
    assert_eq!(maps.epochs().collect::<Vec<_>>(), [epoch]);
    Ok(())
}

/// A tree holding one leaf other than the installer's whose `0xFF03`
/// signature does not verify under its `active_key` is refused with the
/// typed install refusal naming that leaf, and the first-time joiner's
/// refusal carries exactly one message, its self-Remove proposal.
#[tokio::test]
async fn a_first_time_refusal_carries_one_self_remove() -> TestResult {
    use crate::tree_install::TreeInstallError;
    let f = Fixture::new().await?;
    let group = group_with_forged_leaf(&f, Some(Break::OtherSigner)).await?;
    let own = group.own_leaf_index()?.u32();
    let forged_index = group
        .members()?
        .iter()
        .map(|member| member.index.u32())
        .find(|index| *index != own && *index != CONTEXT_LEAF_INDEX)
        .ok_or("no forged leaf")?;
    let Err(refusal) = install_empty(group, Kind::FirstTime)? else {
        return Err("the forged tree installed".into());
    };
    assert!(
        matches!(
            refusal.error,
            TreeInstallError::LeafCheck { leaf_index, error: E::SignatureInvalid }
                if leaf_index == forged_index
        ),
        "{:?}",
        refusal.error
    );
    let message = refusal
        .self_remove
        .ok_or("a first-time refusal sent nothing")??;
    let bytes = tls_codec::Serialize::tls_serialize_detached(&message)?;
    let parsed = crate::wire::parse_mls_message_in(&bytes)?;
    assert!(
        parsed.try_into_protocol_message().is_ok(),
        "the self-Remove is not a group message"
    );
    let mls_error = crate::error::MlsError::from(crate::tree_install::TreeInstallRefusal {
        error: refusal.error,
        self_remove: None,
    });
    assert!(matches!(mls_error, crate::error::MlsError::TreeInstall(_)));
    Ok(())
}

/// A re-add, fast-forward, re-seated or loaded installer's refusal sends
/// nothing.
#[tokio::test]
async fn a_reseated_refusal_carries_none() -> TestResult {
    let f = Fixture::new().await?;
    for kind in [
        Kind::ReSeated,
        Kind::ResetReAdd,
        Kind::FastForward,
        Kind::Loaded,
    ] {
        let group = group_with_forged_leaf(&f, Some(Break::OtherSigner)).await?;
        let Err(refusal) = install_empty(group, kind)? else {
            return Err(format!("{kind:?}: the forged tree installed").into());
        };
        assert!(refusal.self_remove.is_none(), "{kind:?} sent a message");
    }
    Ok(())
}
