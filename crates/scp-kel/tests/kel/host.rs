//! The host role (`09-security-model.md` §9.7.4.2, "Key role" and the
//! key-state snapshot's order; `05-contexts.md` §5.16.5, "Host key"): the
//! 78-byte `Host` entry the codec writes and reads, and the encoder's
//! refusal of a `host_wrap_key` that disagrees with its entry's role.
//!
//! Every expected byte string here is written out from §9.7.4.2's field
//! order, with keys spec 25 prints (Vectors 41, 109 and 111); none is a value
//! scp-kel produced.

use scp_did::{CustodyType, Identifier, KeyAlgorithm, KeyCondition, KeyEntry, KeyRole};
use scp_kel::{
    BodyError, BodyField, DecodeError, EncodeError, EventPreimage, KeyStateFields,
    KeyStateSnapshot, SignatureForm, SignerGroup, decode_preimage, encode_preimage,
};

use crate::fixtures::{
    TestResult, V41_ACTIVE, V41_DIGEST, V41_IDENTIFIER, V41_ROOT, V41_WITNESS, array, bytes,
    identifier,
};

/// Vector 109's admin host key.
pub const HOST_ADMIN: &str = "03c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e";
/// Vector 111's admin host wrapping key.
pub const HOST_WRAP_ADMIN: &str =
    "03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d6";

/// Where field 10 starts in a `KeyState`'s field bytes naming one root
/// index: fields 1 to 5 (74 bytes), field 6 (`BE32(1) ‖ 0x00`), field 7
/// (`BE32(1) ‖ 0x01`), and the four-byte sentinels of fields 8 and 9.
const KEY_STATE_SNAPSHOT_AT: usize = 74 + 5 + 5 + 4 + 4;

/// Vector 41's snapshot at interval 7200 with Vector 109's admin host key
/// listed `Current` in the `Host` role beside Vector 111's admin host
/// wrapping key, written field by field from §9.7.4.2's snapshot order: 249
/// bytes, of which the `Host` entry takes 78.
const SNAPSHOT_WITH_HOST: &str = concat!(
    // root_threshold, then the key-list count.
    "00000001",
    "00000003",
    // Root member: key, role 0x01, Current, compromised_from 0, Passkey,
    // EcdsaP256Sha256.
    "033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027",
    "01",
    "01",
    "0000000000000000",
    "01",
    "01",
    // `#active`: role 0x02.
    "0223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aea",
    "02",
    "01",
    "0000000000000000",
    "01",
    "01",
    // Host: role 0x03, then its host_wrap_key at entry offset 45.
    "03c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e",
    "03",
    "01",
    "0000000000000000",
    "01",
    "01",
    "03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d6",
    // One witness, the interval 7200, the `Active` service role, no
    // delegator.
    "00000001",
    "575d27a9d81af87b505b07f00c00031382c4ca1f3b9bf03e874f25179e21bcae",
    "00001c20",
    "02",
    "0000000000000000000000000000000000000000000000000000000000000000",
);

const fn listed(key: [u8; 33], role: KeyRole, host_wrap_key: Option<[u8; 33]>) -> KeyEntry {
    KeyEntry {
        key,
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
        host_wrap_key,
    }
}

/// A `KeyState` at sequence 1 of Vector 41's identity carrying `keys`, at
/// interval 7200, signed by root index 0 in the raw form.
fn key_state_with(keys: Vec<KeyEntry>) -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::key_state(KeyStateFields {
        identifier: identifier(V41_IDENTIFIER)?,
        sequence: 1,
        predecessor_digest: array(V41_DIGEST)?,
        root_group: SignerGroup {
            indices: vec![0],
            forms: vec![SignatureForm::Raw],
        },
        key_state: KeyStateSnapshot {
            root_threshold: 1,
            keys,
            witnesses: vec![identifier(V41_WITNESS)?],
            witnessing_interval: 7200,
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        },
        seals: Vec::new(),
    }))
}

/// Vector 41's root and `#active` entries, then the admin host entry.
fn with_host() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    key_state_with(vec![
        listed(array(V41_ROOT)?, KeyRole::RootMember, None),
        listed(array(V41_ACTIVE)?, KeyRole::Active, None),
        listed(
            array(HOST_ADMIN)?,
            KeyRole::Host,
            Some(array(HOST_WRAP_ADMIN)?),
        ),
    ])
}

/// §9.7.4.2: "45 bytes for every role but `Host` and 78 bytes for a `Host`
/// entry", the `Host` entry "then carries its `host_wrap_key`". The encoder
/// writes the hand-assembled snapshot, and the decoder reads that snapshot
/// back to the entry it lists.
#[test]
fn a_host_entry_encodes_as_78_bytes_with_its_wrap_key_after_the_algorithm() -> TestResult {
    let expected = bytes(SNAPSHOT_WITH_HOST)?;
    assert_eq!(expected.len(), 4 + 4 + 45 + 45 + 78 + 4 + 32 + 4 + 1 + 32);
    let preimage = with_host()?;
    let encoded = encode_preimage(&preimage)?;
    let fields = encoded.fields();
    assert_eq!(
        fields.get(KEY_STATE_SNAPSHOT_AT..KEY_STATE_SNAPSHOT_AT + expected.len()),
        Some(expected.as_slice())
    );
    // The field bytes past the snapshot are field 11's `BE32(0)` and field
    // 12's `BE32(0)`, so the snapshot is the only width that changed.
    assert_eq!(
        fields.get(KEY_STATE_SNAPSHOT_AT + expected.len()..),
        Some(&[0u8; 8][..])
    );

    let mut written = fields.get(..KEY_STATE_SNAPSHOT_AT).ok_or("short")?.to_vec();
    written.extend_from_slice(&expected);
    written.extend_from_slice(&[0; 8]);
    let decoded = decode_preimage(&written)?;
    let host = decoded
        .preimage()
        .key_state
        .as_ref()
        .and_then(|snapshot| snapshot.keys.get(2))
        .ok_or("no third entry")?;
    assert_eq!(host.role, KeyRole::Host);
    assert_eq!(host.host_wrap_key, Some(array(HOST_WRAP_ADMIN)?));
    assert_eq!(decoded.preimage(), &preimage);
    Ok(())
}

/// A `Host` entry with no wrap key would encode in 45 bytes, which the
/// decoder reads as a `Host` entry missing 33 bytes.
#[test]
fn encoder_rejects_a_host_entry_without_a_wrap_key() -> TestResult {
    let preimage = key_state_with(vec![
        listed(array(V41_ROOT)?, KeyRole::RootMember, None),
        listed(array(V41_ACTIVE)?, KeyRole::Active, None),
        listed(array(HOST_ADMIN)?, KeyRole::Host, None),
    ])?;
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::HostWrapKeyMismatch {
            entry: 2,
            role: KeyRole::Host,
        })
    );
    Ok(())
}

/// An `#active` entry carrying a wrap key would encode 33 bytes the decoder
/// reads as the start of the next entry.
#[test]
fn encoder_rejects_a_wrap_key_on_an_entry_outside_the_host_role() -> TestResult {
    let preimage = key_state_with(vec![
        listed(array(V41_ROOT)?, KeyRole::RootMember, None),
        listed(
            array(V41_ACTIVE)?,
            KeyRole::Active,
            Some(array(HOST_WRAP_ADMIN)?),
        ),
    ])?;
    assert_eq!(
        encode_preimage(&preimage),
        Err(EncodeError::HostWrapKeyMismatch {
            entry: 1,
            role: KeyRole::Active,
        })
    );
    Ok(())
}

/// Field bytes that end inside the `Host` entry's wrap key: the key-list
/// count passes, because three entries of the 45-byte minimum still fit, and
/// the entry's 33-byte read runs out.
#[test]
fn a_host_entry_cut_inside_its_wrap_key_is_truncated() -> TestResult {
    let encoded = encode_preimage(&with_host()?)?;
    // Fields 1 to 9, the threshold and count, two 45-byte entries, the host
    // entry's first 45 bytes, then 10 of its 33 wrap-key bytes.
    let cut = KEY_STATE_SNAPSHOT_AT + 8 + 45 + 45 + 45 + 10;
    let bytes = encoded.fields().get(..cut).ok_or("short")?;
    assert_eq!(
        decode_preimage(bytes),
        Err(DecodeError::Body(BodyError::Truncated {
            field: BodyField::KeyState,
        }))
    );
    Ok(())
}
