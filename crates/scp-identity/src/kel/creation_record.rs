//! The creation record `identity/creation/{creation_id}`
//! (`17-persistence-and-storage.md` §17.3): the keys one `Identity::create`
//! call has minted and not yet handed to a device record, so no failure,
//! panic or crash leaves a minted key that no call can find.

use std::fmt;

use rand::RngCore;
use scp_did::Identifier;
use scp_kel::constants::MAX_NEXT_SET_SIZE;
use scp_platform::{EncryptedStorage, KeyHandle, NextSetKeyHandle, PlatformError};

use super::IdentityError;
use super::device_record::{Reader, RecordDefect};

/// The record's format version (§17.3).
const FORMAT_VERSION: u8 = 0x01;

/// The prefix every creation record's key carries (§17.3).
pub(super) const CREATION_PREFIX: &str = "identity/creation/";

/// The most next-set handles a creation record holds (`n_next` 0..=32): a
/// generated handle and a probe handle for each member of the largest next
/// set (`MAX_NEXT_SET_SIZE`).
const MAX_NEXT: usize = 2 * MAX_NEXT_SET_SIZE as usize;

/// The width of one next-set entry: the member byte, the 16-byte custody id
/// and a BE64 handle.
const NEXT_ENTRY_BYTES: usize = 1 + 16 + 8;

/// The most root and `#active` handles a creation record holds
/// (`n_keys` 0..=2).
const MAX_KEYS: usize = 2;

/// The 16 random bytes naming one creation record (§17.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CreationId(pub [u8; 16]);

impl CreationId {
    /// Draws 16 bytes from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the source fails, since no
    /// record can then be named.
    pub(super) fn fresh() -> Result<Self, IdentityError> {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|error| {
                tracing::error!(%error, "drawing a creation id failed");
                IdentityError::PersistFailed
            })?;
        Ok(Self(bytes))
    }

    /// Parses the 32 lowercase hexadecimal characters of a record key's last
    /// component, refusing any other text.
    fn parse(text: &str) -> Option<Self> {
        if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut bytes = [0u8; 16];
        hex::decode_to_slice(text, &mut bytes).ok()?;
        Some(Self(bytes))
    }

    /// The storage key of this creation's record.
    fn key(self) -> String {
        format!("{CREATION_PREFIX}{self}")
    }
}

impl fmt::Display for CreationId {
    /// The 32 lowercase hexadecimal characters the record key carries.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// The next-set handles one member has minted (§17.3): its generated
/// handle, and for a copyable member the probe handle its restore minted,
/// both issued by the custody `custody_id` names. A member names at most
/// these two, so a third handle has no representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MemberHandles {
    /// The member's index in `IdentityConfig.next_set`.
    pub(super) member: u8,
    /// `NextSetCustody::custody_id` of the member's custody, which issued
    /// both handles (`09-security-model.md` §9.7.4.1, "Handles and the
    /// custody id").
    pub(super) custody_id: [u8; 16],
    /// The handle the member's `generate` returned.
    pub(super) generated: NextSetKeyHandle,
    /// The handle the member's probe restore returned, once minted.
    pub(super) probe: Option<NextSetKeyHandle>,
}

impl MemberHandles {
    /// The member's handles with its index, the generated one first.
    pub(super) fn handles(&self) -> impl Iterator<Item = (u8, NextSetKeyHandle)> + '_ {
        std::iter::once(self.generated)
            .chain(self.probe)
            .map(|handle| (self.member, handle))
    }
}

/// The handles one creation has minted (§17.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct CreationRecord {
    /// The identifier whose device record `create` is about to write, once
    /// it is; a record naming one whose device record exists is a finished
    /// creation whose delete was interrupted (§17.3, "One record owns a
    /// key").
    pub(super) identifier: Option<Identifier>,
    /// Each next-set member's handles, once generated, in mint order.
    pub(super) next: Vec<MemberHandles>,
    /// `#0`, then `#active`, each once generated.
    pub(super) keys: Vec<KeyHandle>,
}

impl CreationRecord {
    /// Encodes the record in format version 1.
    ///
    /// # Errors
    ///
    /// [`RecordDefect::CountOutOfRange`] where `next` or `keys` holds more
    /// handles than its bound, [`RecordDefect::MemberOutOfRange`] where a
    /// member index is at or above `MAX_NEXT_SET_SIZE`, and
    /// [`RecordDefect::RepeatedMember`] where two entries of `next` name one
    /// member, so a written record always decodes.
    fn encode(&self) -> Result<Vec<u8>, RecordDefect> {
        let mut seen = [false; MAX_NEXT_SET_SIZE as usize];
        for entry in &self.next {
            let slot = seen
                .get_mut(usize::from(entry.member))
                .ok_or(RecordDefect::MemberOutOfRange)?;
            if *slot {
                return Err(RecordDefect::RepeatedMember);
            }
            *slot = true;
        }
        let handles: Vec<(&MemberHandles, NextSetKeyHandle)> = self
            .next
            .iter()
            .flat_map(|entry| entry.handles().map(move |(_, handle)| (entry, handle)))
            .collect();
        let count = |len: usize, bound: usize| {
            u8::try_from(len)
                .ok()
                .filter(|n| usize::from(*n) <= bound)
                .ok_or(RecordDefect::CountOutOfRange)
        };
        let n_next = count(handles.len(), MAX_NEXT)?;
        let n_keys = count(self.keys.len(), MAX_KEYS)?;
        let mut out = Vec::with_capacity(
            1 + 1 + 32 + 1 + handles.len() * NEXT_ENTRY_BYTES + 1 + MAX_KEYS * 8,
        );
        out.push(FORMAT_VERSION);
        match &self.identifier {
            Some(identifier) => {
                out.push(1);
                out.extend_from_slice(identifier.as_bytes());
            }
            None => out.push(0),
        }
        out.push(n_next);
        for (entry, handle) in handles {
            out.push(entry.member);
            out.extend_from_slice(&entry.custody_id);
            out.extend_from_slice(&handle.id().to_be_bytes());
        }
        out.push(n_keys);
        for key in &self.keys {
            out.extend_from_slice(&key.id().to_be_bytes());
        }
        Ok(out)
    }

    /// Decodes a format-version-1 record.
    ///
    /// # Errors
    ///
    /// Every [`RecordDefect`] §17.3 names: the decoder substitutes no
    /// default.
    fn decode(bytes: &[u8]) -> Result<Self, RecordDefect> {
        let mut reader = Reader { bytes };
        let version = reader.u8()?;
        if version != FORMAT_VERSION {
            return Err(RecordDefect::UnknownVersion(version));
        }
        let identifier = match reader.u8()? {
            0 => None,
            1 => Some(Identifier::from_bytes(reader.array()?)),
            _ => return Err(RecordDefect::CountOutOfRange),
        };
        let n_next = usize::from(reader.u8()?);
        if n_next > MAX_NEXT {
            return Err(RecordDefect::CountOutOfRange);
        }
        let mut next: Vec<MemberHandles> = Vec::with_capacity(n_next);
        for _ in 0..n_next {
            let member = reader.u8()?;
            if u32::from(member) >= MAX_NEXT_SET_SIZE {
                return Err(RecordDefect::MemberOutOfRange);
            }
            let custody_id: [u8; 16] = reader.array()?;
            let handle = NextSetKeyHandle::new(u64::from_be_bytes(reader.array()?));
            // The first entry naming a member is its generated handle and the
            // second its probe handle, from the same custody; a third has no
            // representation.
            match next.iter_mut().find(|entry| entry.member == member) {
                None => next.push(MemberHandles {
                    member,
                    custody_id,
                    generated: handle,
                    probe: None,
                }),
                Some(entry) if entry.custody_id != custody_id => {
                    return Err(RecordDefect::CustodyIdMismatch);
                }
                Some(entry) if entry.probe.is_none() => entry.probe = Some(handle),
                Some(_) => return Err(RecordDefect::RepeatedMember),
            }
        }
        let n_keys = usize::from(reader.u8()?);
        if n_keys > MAX_KEYS {
            return Err(RecordDefect::CountOutOfRange);
        }
        let mut keys = Vec::with_capacity(n_keys);
        for _ in 0..n_keys {
            keys.push(KeyHandle::new(u64::from_be_bytes(reader.array()?)));
        }
        if !reader.bytes.is_empty() {
            return Err(RecordDefect::TrailingBytes);
        }
        Ok(Self {
            identifier,
            next,
            keys,
        })
    }
}

/// Logs a store failure and returns SCP-IDENT-1104.
fn persist_failed(what: &str, error: &dyn fmt::Display) -> IdentityError {
    tracing::error!(what, %error, "a creation-record operation failed");
    IdentityError::PersistFailed
}

/// Reads `creation`'s record, `None` where the key holds nothing.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the read fails or the value is not
/// a record.
pub(super) async fn read_creation_record<S: EncryptedStorage>(
    store: &S,
    creation: CreationId,
) -> Result<Option<CreationRecord>, IdentityError> {
    let Some(bytes) = store
        .retrieve(&creation.key())
        .await
        .map_err(|error| persist_failed("read", &error))?
    else {
        return Ok(None);
    };
    CreationRecord::decode(&bytes)
        .map(Some)
        .map_err(|defect| persist_failed("decode", &defect))
}

/// Writes `record` as `creation`'s record, in one put.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the record breaks a bound or the
/// write fails.
pub(super) async fn write_creation_record<S: EncryptedStorage>(
    store: &S,
    creation: CreationId,
    record: &CreationRecord,
) -> Result<(), IdentityError> {
    let bytes = record
        .encode()
        .map_err(|defect| persist_failed("encode", &defect))?;
    store
        .store(&creation.key(), &bytes)
        .await
        .map_err(|error| persist_failed("write", &error))
}

/// Deletes `creation`'s record.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the delete fails.
pub(super) async fn delete_creation_record<S: EncryptedStorage>(
    store: &S,
    creation: CreationId,
) -> Result<(), IdentityError> {
    store
        .delete(&creation.key())
        .await
        .map_err(|error: PlatformError| persist_failed("delete", &error))
}

/// Every creation whose record `store` holds, in key order.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] where the listing fails or a key under
/// the prefix does not end in a creation id, which only a foreign writer
/// produces.
pub(super) async fn list_creations<S: EncryptedStorage>(
    store: &S,
) -> Result<Vec<CreationId>, IdentityError> {
    let keys = store
        .list_keys(CREATION_PREFIX)
        .await
        .map_err(|error| persist_failed("list", &error))?;
    keys.iter()
        .map(|key| {
            key.strip_prefix(CREATION_PREFIX)
                .and_then(CreationId::parse)
                .ok_or_else(|| persist_failed("parse a creation key", key))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const ID: Identifier = Identifier::from_bytes([0x11; 32]);

    /// The custody id the tests give `member`'s custody.
    const fn custody(member: u8) -> [u8; 16] {
        [0xC0 | member; 16]
    }

    fn member(member: u8, generated: u64, probe: Option<u64>) -> MemberHandles {
        MemberHandles {
            member,
            custody_id: custody(member),
            generated: NextSetKeyHandle::new(generated),
            probe: probe.map(NextSetKeyHandle::new),
        }
    }

    /// The identifier, member 0 with its generated handle, and member 1 with
    /// its generated and probe handles, then `#0` and `#active`.
    fn full() -> CreationRecord {
        CreationRecord {
            identifier: Some(ID),
            next: vec![member(0, 5, None), member(1, 6, Some(9))],
            keys: vec![KeyHandle::new(7), KeyHandle::new(8)],
        }
    }

    /// The golden bytes of [`full`]: the identifier after its presence
    /// byte, then each entry as a member byte, the custody id and a BE64
    /// handle, the generated handle before the probe handle (§17.3).
    #[test]
    fn a_full_record_encodes_to_the_golden_bytes() -> TestResult {
        let mut golden = vec![0x01, 1];
        golden.extend_from_slice(&[0x11; 32]);
        golden.push(3);
        for (index, handle) in [(0u8, 5u64), (1, 6), (1, 9)] {
            golden.push(index);
            golden.extend_from_slice(&[0xC0 | index; 16]);
            golden.extend_from_slice(&handle.to_be_bytes());
        }
        golden.push(2);
        golden.extend_from_slice(&7u64.to_be_bytes());
        golden.extend_from_slice(&8u64.to_be_bytes());
        assert_eq!(golden.len(), 1 + 33 + 1 + 3 * 25 + 1 + 16);
        assert_eq!(full().encode()?, golden);
        assert_eq!(CreationRecord::decode(&golden)?, full());
        Ok(())
    }

    #[test]
    fn every_prefix_of_the_creation_round_trips() -> TestResult {
        for record in [
            CreationRecord::default(),
            CreationRecord {
                identifier: None,
                next: vec![member(0, 1, None)],
                keys: vec![],
            },
            CreationRecord {
                identifier: None,
                next: vec![member(0, 1, Some(3))],
                keys: vec![],
            },
            CreationRecord {
                identifier: None,
                next: vec![member(0, 1, None)],
                keys: vec![KeyHandle::new(2)],
            },
            CreationRecord {
                identifier: None,
                ..full()
            },
            full(),
        ] {
            assert_eq!(CreationRecord::decode(&record.encode()?)?, record);
        }
        assert_eq!(CreationRecord::default().encode()?, [0x01, 0, 0, 0]);
        Ok(())
    }

    #[test]
    fn the_decoder_refuses_every_malformed_value() -> TestResult {
        let good = full().encode()?;
        assert_eq!(
            CreationRecord::decode(&[0x02, 0, 0, 0]),
            Err(RecordDefect::UnknownVersion(2))
        );
        assert_eq!(
            CreationRecord::decode(&[0x01, 2, 0, 0]),
            Err(RecordDefect::CountOutOfRange),
            "n_identifier 2"
        );
        assert_eq!(
            CreationRecord::decode(&[0x01, 0, 33, 0]),
            Err(RecordDefect::CountOutOfRange)
        );
        assert_eq!(
            CreationRecord::decode(&[0x01, 0, 0, 3]),
            Err(RecordDefect::CountOutOfRange)
        );
        for len in 0..good.len() {
            assert_eq!(
                CreationRecord::decode(good.get(..len).ok_or("prefix")?),
                Err(RecordDefect::Truncated),
                "a {len}-byte prefix"
            );
        }
        let mut long = good;
        long.push(0);
        assert_eq!(
            CreationRecord::decode(&long),
            Err(RecordDefect::TrailingBytes)
        );
        let three = CreationRecord {
            identifier: None,
            next: vec![],
            keys: vec![KeyHandle::new(1), KeyHandle::new(2), KeyHandle::new(3)],
        };
        assert_eq!(three.encode(), Err(RecordDefect::CountOutOfRange));
        Ok(())
    }

    /// `n_next` `2 × MAX_NEXT_SET_SIZE` is the largest count: a full next
    /// set's members with their probe handles round-trip.
    #[test]
    fn a_full_next_set_with_probes_round_trips() -> TestResult {
        let members = u8::try_from(MAX_NEXT_SET_SIZE)?;
        let record = CreationRecord {
            identifier: None,
            next: (0..members)
                .map(|index| member(index, u64::from(index), Some(100 + u64::from(index))))
                .collect(),
            keys: vec![],
        };
        let bytes = record.encode()?;
        assert_eq!(usize::from(bytes[2]), MAX_NEXT);
        assert_eq!(CreationRecord::decode(&bytes)?, record);
        Ok(())
    }

    /// One entry with `member` and its test custody id, as the decoder
    /// reads it.
    fn entry(index: u8, handle: u64) -> Vec<u8> {
        entry_from(index, custody(index), handle)
    }

    /// One entry with `member` and the custody id `custody_id`.
    fn entry_from(index: u8, custody_id: [u8; 16], handle: u64) -> Vec<u8> {
        let mut bytes = vec![index];
        bytes.extend_from_slice(&custody_id);
        bytes.extend_from_slice(&handle.to_be_bytes());
        bytes
    }

    /// A value with no identifier, `entries` and no root key.
    fn value(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0x01, 0, u8::try_from(entries.len()).unwrap_or(u8::MAX)];
        for entry in entries {
            bytes.extend_from_slice(entry);
        }
        bytes.push(0);
        bytes
    }

    /// A member at or above `MAX_NEXT_SET_SIZE` names no slot (§17.3).
    #[test]
    fn decoder_refuses_a_member_out_of_range() {
        let bound = u8::try_from(MAX_NEXT_SET_SIZE).unwrap_or(u8::MAX);
        assert_eq!(
            CreationRecord::decode(&value(&[entry(bound, 1)])),
            Err(RecordDefect::MemberOutOfRange)
        );
        assert_eq!(
            CreationRecord::decode(&value(&[entry(bound - 1, 1)])).map(|record| record.next),
            Ok(vec![member(bound - 1, 1, None)])
        );
        let record = CreationRecord {
            identifier: None,
            next: vec![member(bound, 1, None)],
            keys: vec![],
        };
        assert_eq!(record.encode(), Err(RecordDefect::MemberOutOfRange));
    }

    /// A member names its generated handle and its probe handle, and a third
    /// entry naming it is refused (§17.3).
    #[test]
    fn decoder_refuses_a_repeated_member() {
        assert_eq!(
            CreationRecord::decode(&value(&[entry(2, 1), entry(2, 4)])).map(|record| record.next),
            Ok(vec![member(2, 1, Some(4))])
        );
        assert_eq!(
            CreationRecord::decode(&value(&[entry(2, 1), entry(2, 4), entry(2, 5)])),
            Err(RecordDefect::RepeatedMember)
        );
        let record = CreationRecord {
            identifier: None,
            next: vec![member(2, 1, None), member(2, 4, None)],
            keys: vec![],
        };
        assert_eq!(record.encode(), Err(RecordDefect::RepeatedMember));
    }

    /// A member's probe handle comes from the custody that issued its
    /// generated handle, so a second entry naming another custody id is
    /// refused (§17.3).
    #[test]
    fn decoder_refuses_a_probe_entry_from_another_custody() {
        assert_eq!(
            CreationRecord::decode(&value(&[entry(2, 1), entry_from(2, custody(3), 4)])),
            Err(RecordDefect::CustodyIdMismatch)
        );
    }

    #[test]
    fn an_id_prints_and_parses_as_32_lowercase_hex() {
        let id = CreationId([0xab; 16]);
        assert_eq!(id.to_string(), "ab".repeat(16));
        assert_eq!(id.key(), format!("identity/creation/{}", "ab".repeat(16)));
        assert_eq!(CreationId::parse(&"ab".repeat(16)), Some(id));
        assert_eq!(CreationId::parse(&"AB".repeat(16)), None, "uppercase");
        assert_eq!(CreationId::parse(&"ab".repeat(15)), None, "short");
        assert_eq!(CreationId::parse(&"zz".repeat(16)), None, "not hex");
        assert!(scp_platform::sanitize_key_component(&id.to_string()).is_ok());
    }

    #[test]
    fn fresh_ids_differ() -> TestResult {
        assert_ne!(CreationId::fresh()?, CreationId::fresh()?);
        Ok(())
    }
}
