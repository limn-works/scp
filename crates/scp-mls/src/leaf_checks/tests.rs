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
    ADD_EPOCH, Break, CONTEXT_LEAF_INDEX, Fixture, TestResult, Verdict, X_INDEX, Y_INDEX, Z_INDEX,
    at_both, minted_key_package, minted_path, minted_update,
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
const KEY_STATE_FREE_ROWS: [(Break, LeafCheckError); 13] = [
    (Break::NoAttestation, E::NoAttestation),
    (
        Break::Algorithm,
        E::Decode(LeafAttestationDecodeError::AlgorithmUnsupported { byte: 0x02 }),
    ),
    (Break::OtherSigner, E::SignatureInvalid),
    (Break::ExpiresAtIssued, E::ExpiresNotAfterIssued),
    (Break::WindowTooLong, E::LifetimeTooLong),
    (Break::SignatureKey, E::LeafSignatureKeyMismatch),
    (
        Break::NoF000,
        E::Capability(CapabilityError::MissingProposalType(0xF000)),
    ),
    (Break::EncryptionKey, E::LeafEncryptionKeyMismatch),
    (Break::WrappingAbsent, E::WrappingKeyAbsent),
    (Break::WrappingOther, E::WrappingKeyMismatch),
    (Break::CredentialGarbage, E::CredentialNotLeafCredential),
    (Break::CredentialIdentifier, E::IdentifierMismatch),
    (Break::CredentialRole, E::RoleMismatch),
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
/// carries `init_key = leaf_encryption_key`, and the receiver seats both:
/// checks 7 and 8 run at Add only (§9.7.1).
#[tokio::test]
async fn update_with_init_key_equal_to_encryption_key_passes() -> TestResult {
    let f = Fixture::new().await?;
    for path in [false, true] {
        let (leaf, attestation) = if path {
            minted_path(&f).await?
        } else {
            minted_update(&f, &scp_clock::SystemClock).await?
        };
        assert_eq!(attestation.init_key, attestation.leaf_encryption_key);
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

/// The check-set's source file.
const SOURCE: &str = include_str!("../leaf_checks.rs");

/// The paths the check-set's items may name, each a whole-segment prefix.
/// None reaches a clock, a resolver, a node or a transport.
const ALLOWED: [&str; 12] = [
    "openmls::prelude::BasicCredential",
    "openmls::prelude::KeyPackage",
    "openmls::prelude::LeafNode",
    "openmls::treesync::LeafNodeSource",
    "scp_protocol::context::key_positions",
    "crate::capability_checks",
    "crate::credential::LeafCredential",
    "crate::keypackage_attestation::CLOCK_SKEW_TOLERANCE_SECS",
    "crate::keypackage_attestation::MAX_KEYPACKAGE_ATTESTATION_LIFETIME",
    "crate::keypackage_attestation::leaf_encryption_key",
    "crate::leaf_attestation",
    "crate::wrapping_extension::SCP_WRAPPING_KEY_EXTENSION_TYPE",
];

/// Names that reach outside the arguments: a clock, a resolver, an identity
/// backend, a node or a transport.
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

/// Paths the check-set names that leave it: a `use` path or a path of two
/// or more segments outside the allowed set, and any segment in
/// [`FORBIDDEN`].
#[derive(Default)]
struct Violations {
    uses: Vec<String>,
    found: Vec<String>,
}

impl Violations {
    fn path(&mut self, segments: &[String]) {
        for segment in segments {
            if FORBIDDEN.contains(&segment.as_str()) {
                self.found.push(segments.join("::"));
            }
        }
    }

    fn import(&mut self, path: &str) {
        let allowed = ALLOWED.iter().any(|prefix| {
            path == *prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with("::"))
        });
        if !allowed {
            self.found.push(path.to_owned());
        }
        self.uses.push(path.to_owned());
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
            syn::UseTree::Name(name) => self.import(&join(&name.ident.to_string())),
            syn::UseTree::Rename(rename) => self.import(&join(&rename.ident.to_string())),
            syn::UseTree::Glob(_) => self.found.push(join("*")),
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.use_tree(prefix, tree);
                }
            }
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
        self.path(&[call.method.to_string()]);
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        for token in mac
            .tokens
            .to_string()
            .split(|c: char| !c.is_alphanumeric() && c != '_')
        {
            self.path(&[token.to_owned()]);
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// The violations of `source`'s items other than its `#[cfg(test)]` ones.
fn violations(source: &str) -> TestResult<Violations> {
    let file = syn::parse_file(source)?;
    let mut violations = Violations::default();
    for item in &file.items {
        let attrs = match item {
            syn::Item::Mod(item) => &item.attrs,
            syn::Item::Use(item) => &item.attrs,
            syn::Item::Fn(item) => &item.attrs,
            _ => &Vec::new(),
        };
        let test_only = attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Ident>()
                    .is_ok_and(|ident| ident == "test")
        });
        if !test_only {
            violations.visit_item(item);
        }
    }
    Ok(violations)
}

/// The check-set reads no clock, no resolver, no node and no transport:
/// every path it imports is in [`ALLOWED`], and no name it uses is in
/// [`FORBIDDEN`] (§9.7.1, "They read no key state and no clock", and check
/// 13's receiver part).
#[test]
fn check_set_reads_no_clock_resolver_or_node() -> TestResult {
    let found = violations(SOURCE)?;
    assert!(found.found.is_empty(), "{:?}", found.found);
    assert!(
        found
            .uses
            .iter()
            .any(|path| path.ends_with("check_leaf_entry")),
        "the parse saw the imports: {:?}",
        found.uses
    );
    Ok(())
}

/// The structural check fails on a copy of `check_attested_leaf` that takes
/// a clock, named by path or imported.
#[test]
fn check_set_structure_refuses_a_clock_parameter() -> TestResult {
    let signature = "pub fn check_attested_leaf(check: LeafCheck<'_>)";
    assert!(SOURCE.contains(signature));
    let by_path = SOURCE.replace(
        signature,
        "pub fn check_attested_leaf(check: LeafCheck<'_>, clock: &dyn scp_clock::Clock)",
    );
    assert!(!violations(&by_path)?.found.is_empty());
    let imported = SOURCE
        .replace(
            "use openmls::prelude::",
            "use scp_clock::Wall;\nuse openmls::prelude::",
        )
        .replace(
            signature,
            "pub fn check_attested_leaf(check: LeafCheck<'_>, clock: &dyn Wall)",
        );
    assert!(!violations(&imported)?.found.is_empty());
    let read = SOURCE.replace(
        "pub fn check_attested_leaf(check: LeafCheck<'_>) -> Result<LeafEntryVerdict, LeafCheckError> {",
        "pub fn check_attested_leaf(check: LeafCheck<'_>) -> Result<LeafEntryVerdict, LeafCheckError> {\n    let _ = check.epoch.now_secs();",
    );
    assert_ne!(read, SOURCE);
    assert!(!violations(&read)?.found.is_empty());
    let key_state_free = "pub fn check_leaf_key_state_free(leaf: &LeafNode)";
    assert!(SOURCE.contains(key_state_free));
    for parameter in [
        "Clock",
        "Resolver",
        "IdentityBackend",
        "Relay",
        "Transport",
        "NodeClient",
    ] {
        let copy = SOURCE.replace(
            key_state_free,
            &format!("pub fn check_leaf_key_state_free(leaf: &LeafNode, port: &dyn {parameter})"),
        );
        assert!(!violations(&copy)?.found.is_empty(), "{parameter}");
    }
    Ok(())
}
