//! The service record and the `ServiceRecordFrameV5` frame it travels in at
//! `scp:svc:` (`03-identity.md` §3.10.13, `09-security-model.md` §9.10.12).
//!
//! ```text
//! frame     := 0x05 ‖ identifier (32) ‖ value
//! value     := fields ‖ signature (64)
//! fields    := identifier (32) ‖ BE64(sequence) ‖ entries
//! entries   := BE32(count) ‖ entry*
//! entry     := str(id) ‖ str(type) ‖ str(serviceEndpoint)
//! str       := BE32(len) ‖ bytes
//! signature := ECDSA-P256 over SHA-256("SCP-SERVICE-RECORD-V1:" ‖ fields)
//! ```
//!
//! [`encode_service_record`] is the one encoder of the §3.10.13 preimage and
//! [`decode_service_record`] the one parser of its field bytes; both return
//! an [`EncodedServiceRecord`], the only type that applies the separator, so
//! no caller assembles a preimage by hand. Every entry type,
//! `IdentityPrivateState` included, carries its three strings and nothing
//! after them: a device derives a private-state target's id from the entry's
//! URL (§3.7 "Derivation id", §3.10.13). The entry count is at most
//! `MAX_SERVICE_RECORD_ENTRIES`, and every count and length is bounded by the
//! bytes that remain before any allocation (§9.10.12). A decoder rejects a
//! `value` that does not end exactly where the signature ends, a record whose
//! signed identifier is not the frame's, and a record at sequence `u64::MAX`
//! (§3.10.13: "A reader rejects a record at the maximum representable
//! value"); the encoder refuses to write that sequence.
//!
//! A decoded frame yields its record only through
//! [`ServiceRecordFrame::verify`], so no code reads an entry of a record whose
//! signature it has not checked.

use scp_crypto::p256::{P256Error, P256PublicKey, SIGNATURE_LEN, verify_prehash_strict};
use scp_did::{Identifier, NodeUrl};
use scp_kel::constants::MAX_SERVICE_RECORD_ENTRIES;
use sha2::{Digest, Sha256};

use super::frame::{FramePrefixError, MAX_RECORD_FRAME_VALUE_LEN, join_frame, split_frame};
use crate::bytes::{Reader, put_var};

/// The frame's version byte (§9.10.12).
pub const SERVICE_RECORD_FRAME_VERSION: u8 = 5;

/// `"SCP-SERVICE-RECORD-V1:"`, §9.18.2's separator for the record. Private:
/// [`EncodedServiceRecord`] is the one place that applies it.
const SERVICE_RECORD_SEPARATOR: &str = "SCP-SERVICE-RECORD-V1:";

/// The entry type naming one node that holds the identity's public records
/// (`18-addressability-and-deployment.md` §18.2.1).
pub const SCP_NODE_TYPE: &str = "SCPNode";

/// The entry type naming a node that holds the identity's private state
/// (§3.7, §3.10.13).
pub const IDENTITY_PRIVATE_STATE_TYPE: &str = "IdentityPrivateState";

/// `identifier` (32), `sequence` (8) and the entry count (4).
const RECORD_HEADER_LEN: usize = 44;

/// The fewest bytes one entry occupies: three empty strings.
const MIN_ENTRY_LEN: usize = 12;

/// One entry of a service record: three strings and nothing else
/// (§3.10.13).
///
/// `entry_type` stays a `String`: the signature covers the type's
/// bytes, so a reader re-carries a type it does not know byte for byte, which
/// a closed enum cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEntry {
    /// The entry's `id`.
    pub id: String,
    /// The entry's `type`.
    pub entry_type: String,
    /// The entry's `serviceEndpoint`.
    pub service_endpoint: String,
}

/// A service record, `(identifier, sequence, entries)` (§3.10.13); the type
/// `03-identity.md` §3.10.10's `fallback_set` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    /// The identifier the record names.
    pub identifier: Identifier,
    /// The record's own sequence, unrelated to the key-event log's.
    pub sequence: u64,
    /// The entries, in record order.
    pub entries: Vec<ServiceEntry>,
}

impl ServiceRecord {
    /// The canonical URL of every `SCPNode` entry whose `serviceEndpoint` has
    /// a `09-security-model.md` §9.18.2 canonical form whose path ends in
    /// `/scp/v1`, in record order (`18-addressability-and-deployment.md`
    /// §18.2.1). Every other `SCPNode` entry is skipped, and no entry of
    /// another type is read: §18.2.1's rejection "reaches the entry and not
    /// the record", so the record and its signature check stay as they are.
    #[must_use]
    pub fn node_urls(&self) -> Vec<NodeUrl> {
        self.entries
            .iter()
            .filter(|entry| entry.entry_type == SCP_NODE_TYPE)
            .filter_map(|entry| NodeUrl::new(&entry.service_endpoint).ok())
            .collect()
    }
}

/// A record and its field bytes `identifier ‖ BE64(sequence) ‖ entries`.
///
/// Only [`encode_service_record`] and [`decode_service_record`] build one, so
/// the bytes are always the record's, and the separator is implied and
/// applied only here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedServiceRecord {
    record: ServiceRecord,
    fields: Vec<u8>,
}

impl EncodedServiceRecord {
    /// The record the field bytes encode.
    #[must_use]
    pub const fn record(&self) -> &ServiceRecord {
        &self.record
    }

    /// `identifier ‖ BE64(sequence) ‖ entries`, the frame's `value` before
    /// the signature.
    #[must_use]
    pub fn fields(&self) -> &[u8] {
        &self.fields
    }

    /// `"SCP-SERVICE-RECORD-V1:" ‖ fields`, the §3.10.13 signature preimage.
    #[must_use]
    pub fn signed_preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SERVICE_RECORD_SEPARATOR.len() + self.fields.len());
        out.extend_from_slice(SERVICE_RECORD_SEPARATOR.as_bytes());
        out.extend_from_slice(&self.fields);
        out
    }

    /// `SHA-256(signed_preimage)`, the digest the designated key signs.
    #[must_use]
    pub fn signing_digest(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(SERVICE_RECORD_SEPARATOR.as_bytes())
            .chain_update(&self.fields)
            .finalize()
            .into()
    }
}

/// A service record frame that passed every decoder rule. Its signature is
/// unverified, so it hands out its record only through [`Self::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecordFrame {
    encoded: EncodedServiceRecord,
    signing_digest: [u8; 32],
    signature: [u8; SIGNATURE_LEN],
}

/// Why bytes are not a service record frame, why a record cannot be encoded,
/// or why the record's signature does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceRecordFrameError {
    /// A prefix rule, or an encoded record whose frame `value` would pass
    /// `Max blob size − 33`.
    #[error(transparent)]
    Prefix(#[from] FramePrefixError),
    /// `value` ends before the record header or the signature.
    #[error("service record value ends before its fields and signature")]
    Truncated,
    /// The signed identifier is not the frame's identifier field.
    #[error("service record names an identifier other than the frame's")]
    IdentifierMismatch,
    /// The record's sequence is `u64::MAX`.
    #[error("service record sequence is the maximum value")]
    SequenceExhausted,
    /// The entry count exceeds `MAX_SERVICE_RECORD_ENTRIES`; it carries the
    /// count, saturating at `u32::MAX` on the encoder.
    #[error("service record declares {0} entries, more than the cap")]
    TooManyEntries(u32),
    /// The entry count is within the cap, but its entries' minimum bytes
    /// pass the bytes that remain.
    #[error("service record declares {0} entries, more than its bytes hold")]
    CountPastEnd(u32),
    /// An entry's bytes do not parse: a length past the bytes that remain, a
    /// string that is not UTF-8, or, on the encoder, a string longer than
    /// `u32::MAX` bytes.
    #[error("service record entry {0} does not parse")]
    EntryMalformed(u32),
    /// Bytes remain between the last entry and the signature.
    #[error("service record value does not end where its signature ends")]
    TrailingBytes,
    /// The designated key does not parse, or the signature does not verify
    /// under it.
    #[error("service record signature: {0}")]
    Signature(P256Error),
}

/// Encodes `record` as the §3.10.13 field bytes; the one encoder of the
/// service-record preimage.
///
/// # Errors
///
/// [`ServiceRecordFrameError::SequenceExhausted`] for sequence `u64::MAX`,
/// [`ServiceRecordFrameError::TooManyEntries`] past the cap,
/// [`ServiceRecordFrameError::EntryMalformed`] for a string longer than
/// `u32::MAX` bytes, and [`ServiceRecordFrameError::Prefix`] with
/// [`FramePrefixError::ValueTooLarge`] when the fields and the signature
/// would pass the frame's `value` bound.
pub fn encode_service_record(
    record: &ServiceRecord,
) -> Result<EncodedServiceRecord, ServiceRecordFrameError> {
    if record.sequence == u64::MAX {
        return Err(ServiceRecordFrameError::SequenceExhausted);
    }
    let count = u32::try_from(record.entries.len()).unwrap_or(u32::MAX);
    if count > MAX_SERVICE_RECORD_ENTRIES {
        return Err(ServiceRecordFrameError::TooManyEntries(count));
    }
    let mut fields = Vec::new();
    fields.extend_from_slice(record.identifier.as_bytes());
    fields.extend_from_slice(&record.sequence.to_be_bytes());
    fields.extend_from_slice(&count.to_be_bytes());
    for (index, entry) in (0u32..).zip(&record.entries) {
        for text in [&entry.id, &entry.entry_type, &entry.service_endpoint] {
            put_var(&mut fields, text.as_bytes())
                .ok_or(ServiceRecordFrameError::EntryMalformed(index))?;
        }
    }
    let value_len = fields.len() + SIGNATURE_LEN;
    if value_len > MAX_RECORD_FRAME_VALUE_LEN {
        return Err(FramePrefixError::ValueTooLarge(value_len).into());
    }
    Ok(EncodedServiceRecord {
        record: record.clone(),
        fields,
    })
}

/// `str := BE32(len) ‖ bytes`, read as UTF-8.
fn read_string(reader: &mut Reader<'_>) -> Option<String> {
    String::from_utf8(reader.var()?.to_vec()).ok()
}

fn read_entry(reader: &mut Reader<'_>) -> Option<ServiceEntry> {
    let id = read_string(reader)?;
    let entry_type = read_string(reader)?;
    let service_endpoint = read_string(reader)?;
    Some(ServiceEntry {
        id,
        entry_type,
        service_endpoint,
    })
}

/// Parses §3.10.13 field bytes into the record they encode; the one parser
/// of the field bytes, which the frame decoder calls.
///
/// # Errors
///
/// [`ServiceRecordFrameError`] names the first rule the bytes break, in this
/// order: [`Truncated`](ServiceRecordFrameError::Truncated) before the
/// header ends, [`SequenceExhausted`](ServiceRecordFrameError::SequenceExhausted),
/// [`TooManyEntries`](ServiceRecordFrameError::TooManyEntries) and
/// [`CountPastEnd`](ServiceRecordFrameError::CountPastEnd) before any
/// allocation, [`EntryMalformed`](ServiceRecordFrameError::EntryMalformed),
/// and [`TrailingBytes`](ServiceRecordFrameError::TrailingBytes).
pub fn decode_service_record(
    fields: &[u8],
) -> Result<EncodedServiceRecord, ServiceRecordFrameError> {
    let mut reader = Reader::new(fields);
    let identifier = reader
        .array::<32>()
        .map(Identifier::from_bytes)
        .ok_or(ServiceRecordFrameError::Truncated)?;
    let sequence = reader.be64().ok_or(ServiceRecordFrameError::Truncated)?;
    if sequence == u64::MAX {
        return Err(ServiceRecordFrameError::SequenceExhausted);
    }
    let count = reader.be32().ok_or(ServiceRecordFrameError::Truncated)?;
    if count > MAX_SERVICE_RECORD_ENTRIES {
        return Err(ServiceRecordFrameError::TooManyEntries(count));
    }
    let fits = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(MIN_ENTRY_LEN))
        .is_some_and(|min| min <= reader.remaining());
    if !fits {
        return Err(ServiceRecordFrameError::CountPastEnd(count));
    }
    let mut entries = Vec::new();
    for index in 0..count {
        entries
            .push(read_entry(&mut reader).ok_or(ServiceRecordFrameError::EntryMalformed(index))?);
    }
    if reader.remaining() != 0 {
        return Err(ServiceRecordFrameError::TrailingBytes);
    }
    Ok(EncodedServiceRecord {
        record: ServiceRecord {
            identifier,
            sequence,
            entries,
        },
        fields: fields.to_vec(),
    })
}

impl ServiceRecordFrame {
    /// The identifier the record names, equal to the frame's field.
    #[must_use]
    pub const fn identifier(&self) -> Identifier {
        self.encoded.record.identifier
    }

    /// The record's own sequence, unrelated to the log's.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.encoded.record.sequence
    }

    /// Verifies the signature strictly under `designated`, the 33-byte key a
    /// retained chain designates for the service-record role, and returns the
    /// record only when it verifies.
    ///
    /// # Errors
    ///
    /// [`ServiceRecordFrameError::Signature`] for a key that is not a valid
    /// compressed P-256 point, a signature whose `s` exceeds half the group
    /// order, or a signature that does not verify.
    pub fn verify(&self, designated: &[u8; 33]) -> Result<&ServiceRecord, ServiceRecordFrameError> {
        let key =
            P256PublicKey::from_sec1(designated).map_err(ServiceRecordFrameError::Signature)?;
        verify_prehash_strict(&key, &self.signing_digest, &self.signature)
            .map_err(ServiceRecordFrameError::Signature)?;
        Ok(&self.encoded.record)
    }
}

/// Decodes a service record frame under every decoder rule. The signature is
/// not checked; [`ServiceRecordFrame::verify`] checks it.
///
/// # Errors
///
/// [`ServiceRecordFrameError`] names the first rule the bytes break: the
/// prefix rules, [`Truncated`](ServiceRecordFrameError::Truncated),
/// [`IdentifierMismatch`](ServiceRecordFrameError::IdentifierMismatch) before
/// the rest of the record is read, then every rule of
/// [`decode_service_record`].
pub fn decode_service_record_frame(
    bytes: &[u8],
) -> Result<ServiceRecordFrame, ServiceRecordFrameError> {
    let (identifier, value) = split_frame(bytes, SERVICE_RECORD_FRAME_VERSION)?;
    let Some((fields, signature)) = value
        .len()
        .checked_sub(SIGNATURE_LEN)
        .filter(|at| *at >= RECORD_HEADER_LEN)
        .map(|at| value.split_at(at))
    else {
        return Err(ServiceRecordFrameError::Truncated);
    };
    if fields.first_chunk::<32>() != Some(identifier.as_bytes()) {
        return Err(ServiceRecordFrameError::IdentifierMismatch);
    }
    let encoded = decode_service_record(fields)?;
    let mut sig = [0u8; SIGNATURE_LEN];
    sig.copy_from_slice(signature);
    Ok(ServiceRecordFrame {
        signing_digest: encoded.signing_digest(),
        encoded,
        signature: sig,
    })
}

/// Encodes the frame `0x05 ‖ identifier ‖ fields ‖ signature` from an encoded
/// record and the designated key's signature over its digest.
///
/// Infallible:
/// [`encode_service_record`] already refused a record whose `value` would
/// pass the bound.
#[must_use]
pub fn encode_service_record_frame(
    encoded: &EncodedServiceRecord,
    signature: &[u8; SIGNATURE_LEN],
) -> Vec<u8> {
    let mut value = Vec::with_capacity(encoded.fields.len() + SIGNATURE_LEN);
    value.extend_from_slice(&encoded.fields);
    value.extend_from_slice(signature);
    join_frame(
        SERVICE_RECORD_FRAME_VERSION,
        &encoded.record.identifier,
        &value,
    )
}

#[cfg(test)]
mod tests {
    use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const IDENTIFIER: Identifier = Identifier::from_bytes([9; 32]);

    /// The P-256 group order `n`, big-endian (SEC 2 §2.4.2).
    const P256_ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    fn key(seed: u8) -> P256SecretKey {
        P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
    }

    fn entry(id: &str, entry_type: &str, endpoint: &str) -> ServiceEntry {
        ServiceEntry {
            id: id.into(),
            entry_type: entry_type.into(),
            service_endpoint: endpoint.into(),
        }
    }

    fn entries() -> Vec<ServiceEntry> {
        vec![
            entry("#node-1", SCP_NODE_TYPE, "wss://node.example/scp/v1"),
            entry(
                "#private-state-1",
                IDENTITY_PRIVATE_STATE_TYPE,
                "wss://node.example/scp/v1",
            ),
        ]
    }

    fn record(sequence: u64, entries: Vec<ServiceEntry>) -> ServiceRecord {
        ServiceRecord {
            identifier: IDENTIFIER,
            sequence,
            entries,
        }
    }

    fn signed_frame(
        key: &P256SecretKey,
        record: &ServiceRecord,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let encoded = encode_service_record(record)?;
        let signature = sign_prehash_rfc6979(key, &encoded.signing_digest())?;
        Ok(encode_service_record_frame(&encoded, &signature))
    }

    /// A frame over hand-built field bytes, which no encoder would write.
    fn raw_frame(fields: &[u8]) -> Vec<u8> {
        let mut value = fields.to_vec();
        value.extend_from_slice(&[0; SIGNATURE_LEN]);
        join_frame(SERVICE_RECORD_FRAME_VERSION, &IDENTIFIER, &value)
    }

    /// `identifier ‖ BE64(1) ‖ BE32(count)`.
    fn header(count: u32) -> Vec<u8> {
        let mut fields = IDENTIFIER.as_bytes().to_vec();
        fields.extend_from_slice(&1u64.to_be_bytes());
        fields.extend_from_slice(&count.to_be_bytes());
        fields
    }

    /// Replaces `s` with `n − s`: the high-`s` form of the same signature.
    fn high_s_form(signature: &[u8; SIGNATURE_LEN]) -> [u8; SIGNATURE_LEN] {
        let mut out = *signature;
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let subtrahend = u16::from(signature[32 + i]) + borrow;
            let minuend = u16::from(P256_ORDER[i]);
            let (diff, next) = if minuend >= subtrahend {
                (minuend - subtrahend, 0)
            } else {
                (minuend + 0x100 - subtrahend, 1)
            };
            out[32 + i] = diff.to_le_bytes()[0];
            borrow = next;
        }
        out
    }

    fn node_urls_of(endpoints: &[&str]) -> Vec<String> {
        let entries = endpoints
            .iter()
            .enumerate()
            .map(|(i, url)| entry(&format!("#node-{i}"), SCP_NODE_TYPE, url))
            .collect();
        record(1, entries)
            .node_urls()
            .iter()
            .map(|url| url.as_str().to_owned())
            .collect()
    }

    #[test]
    fn a_record_round_trips_and_verify_yields_it_only_under_its_key() -> TestResult {
        let signer = key(1);
        let original = record(4, entries());
        let decoded = decode_service_record_frame(&signed_frame(&signer, &original)?)?;
        assert_eq!(decoded.identifier(), IDENTIFIER);
        assert_eq!(decoded.sequence(), 4);
        assert_eq!(
            decoded.verify(&signer.public_key().to_compressed())?,
            &original
        );
        assert_eq!(
            decoded.verify(&key(2).public_key().to_compressed()),
            Err(ServiceRecordFrameError::Signature(
                P256Error::VerificationFailed
            ))
        );
        Ok(())
    }

    #[test]
    fn a_record_naming_another_identifier_is_refused() -> TestResult {
        let mut bytes = signed_frame(&key(1), &record(4, entries()))?;
        bytes[1] ^= 1;
        assert_eq!(
            decode_service_record_frame(&bytes),
            Err(ServiceRecordFrameError::IdentifierMismatch)
        );
        Ok(())
    }

    #[test]
    fn the_maximum_sequence_is_refused_by_the_decoder() {
        let mut fields = IDENTIFIER.as_bytes().to_vec();
        fields.extend_from_slice(&u64::MAX.to_be_bytes());
        fields.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)),
            Err(ServiceRecordFrameError::SequenceExhausted)
        );
    }

    #[test]
    fn the_maximum_sequence_is_refused_by_the_encoder() {
        assert_eq!(
            encode_service_record(&record(u64::MAX, entries())),
            Err(ServiceRecordFrameError::SequenceExhausted)
        );
        assert!(encode_service_record(&record(u64::MAX - 1, entries())).is_ok());
    }

    #[test]
    fn a_value_with_bytes_before_the_signature_is_refused() -> TestResult {
        let mut fields = encode_service_record(&record(1, entries()))?
            .fields()
            .to_vec();
        fields.push(0);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)),
            Err(ServiceRecordFrameError::TrailingBytes)
        );
        Ok(())
    }

    #[test]
    fn sixty_four_entries_encode_and_decode() -> TestResult {
        let many: Vec<ServiceEntry> = (0..64)
            .map(|i| {
                entry(
                    &format!("#node-{i}"),
                    SCP_NODE_TYPE,
                    "wss://node.example/scp/v1",
                )
            })
            .collect();
        let signer = key(1);
        let original = record(1, many);
        let decoded = decode_service_record_frame(&signed_frame(&signer, &original)?)?;
        assert_eq!(
            decoded.verify(&signer.public_key().to_compressed())?,
            &original
        );
        Ok(())
    }

    #[test]
    fn sixty_five_entries_refused_by_the_encoder_with_their_count() {
        let many = (0..65)
            .map(|i| {
                entry(
                    &format!("#node-{i}"),
                    SCP_NODE_TYPE,
                    "wss://node.example/scp/v1",
                )
            })
            .collect();
        assert_eq!(
            encode_service_record(&record(1, many)),
            Err(ServiceRecordFrameError::TooManyEntries(65))
        );
    }

    /// A count of 65 over 65 well-formed empty entries: the cap alone refuses
    /// it, before the byte check and before any allocation.
    #[test]
    fn a_count_of_65_refused_as_too_many_entries() {
        let mut fields = header(65);
        fields.extend_from_slice(&[0; 65 * MIN_ENTRY_LEN]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)),
            Err(ServiceRecordFrameError::TooManyEntries(65))
        );
    }

    /// A count of 2 with the bytes of one empty entry: within the cap, past
    /// the bytes, refused before any entry is read.
    #[test]
    fn a_count_within_the_cap_past_the_bytes_refused_as_count_past_end() {
        let mut fields = header(2);
        fields.extend_from_slice(&[0; MIN_ENTRY_LEN]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)),
            Err(ServiceRecordFrameError::CountPastEnd(2))
        );
    }

    #[test]
    fn a_string_length_past_the_bytes_is_refused() {
        let mut fields = header(1);
        fields.extend_from_slice(&u32::MAX.to_be_bytes());
        fields.extend_from_slice(&[0; 8]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)),
            Err(ServiceRecordFrameError::EntryMalformed(0))
        );
    }

    #[test]
    fn a_string_that_is_not_utf8_is_refused() {
        let mut fields = header(1);
        fields.extend_from_slice(&1u32.to_be_bytes());
        fields.push(0xff);
        fields.extend_from_slice(&[0; 8]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)),
            Err(ServiceRecordFrameError::EntryMalformed(0))
        );
    }

    /// An `IdentityPrivateState` entry ends at its endpoint string (§3.10.13):
    /// the encoding carries no derivation id, and 32 bytes after the endpoint
    /// are bytes past the last entry.
    #[test]
    fn a_private_state_entry_carries_no_derivation_id() -> TestResult {
        let only = entries().remove(1);
        let strings: usize = [&only.id, &only.entry_type, &only.service_endpoint]
            .iter()
            .map(|text| 4 + text.len())
            .sum();
        let mut fields = encode_service_record(&record(1, vec![only]))?
            .fields()
            .to_vec();
        assert_eq!(fields.len(), RECORD_HEADER_LEN + strings);
        fields.extend_from_slice(&[3; 32]);
        assert_eq!(
            decode_service_record_frame(&raw_frame(&fields)),
            Err(ServiceRecordFrameError::TrailingBytes)
        );
        Ok(())
    }

    #[test]
    fn a_value_shorter_than_header_and_signature_is_refused() {
        let bytes = join_frame(SERVICE_RECORD_FRAME_VERSION, &Identifier::ZERO, &[0; 107]);
        assert_eq!(
            decode_service_record_frame(&bytes),
            Err(ServiceRecordFrameError::Truncated)
        );
    }

    #[test]
    fn a_high_s_signature_is_refused() -> TestResult {
        let signer = key(1);
        let encoded = encode_service_record(&record(4, entries()))?;
        let signature = sign_prehash_rfc6979(&signer, &encoded.signing_digest())?;
        let frame = encode_service_record_frame(&encoded, &high_s_form(&signature));
        assert_eq!(
            decode_service_record_frame(&frame)?.verify(&signer.public_key().to_compressed()),
            Err(ServiceRecordFrameError::Signature(P256Error::HighS))
        );
        Ok(())
    }

    #[test]
    fn an_invalid_designated_point_is_refused() -> TestResult {
        let decoded = decode_service_record_frame(&signed_frame(&key(1), &record(4, entries()))?)?;
        let mut uncompressed_prefix = key(1).public_key().to_compressed();
        uncompressed_prefix[0] = 0x04;
        assert_eq!(
            decoded.verify(&uncompressed_prefix),
            Err(ServiceRecordFrameError::Signature(
                P256Error::InvalidPointPrefix { len: 33, prefix: 4 }
            ))
        );
        // x = 1 has no y on P-256: 1 − 3 + b is a quadratic non-residue mod p.
        let mut off_curve = [0u8; 33];
        off_curve[0] = 0x02;
        off_curve[32] = 1;
        assert_eq!(
            decoded.verify(&off_curve),
            Err(ServiceRecordFrameError::Signature(
                P256Error::PointNotOnCurve
            ))
        );
        Ok(())
    }

    /// 64 entries, within the cap, whose 4,096-byte endpoints carry the
    /// fields and the signature past the 262,111-byte `value` bound.
    #[test]
    fn a_record_whose_fields_pass_the_frame_bound_is_refused_by_the_encoder() {
        let endpoint = "x".repeat(4_096);
        let many = (0..64)
            .map(|i| entry(&format!("#e{i:02}"), SCP_NODE_TYPE, &endpoint))
            .collect();
        // 44 header bytes, and per entry 12 length bytes, a 4-byte id, a
        // 7-byte type and the endpoint: 44 + 64 × (12 + 4 + 7 + 4,096).
        let fields = 44 + 64 * (12 + 4 + 7 + 4_096);
        assert_eq!(
            encode_service_record(&record(1, many)),
            Err(ServiceRecordFrameError::Prefix(
                FramePrefixError::ValueTooLarge(fields + SIGNATURE_LEN)
            ))
        );
    }

    #[test]
    fn node_urls_skip_a_query() {
        assert_eq!(
            node_urls_of(&["wss://a.example/scp/v1?region=eu", "wss://b.example/scp/v1"]),
            ["wss://b.example/scp/v1"]
        );
    }

    #[test]
    fn node_urls_skip_a_fragment() {
        assert_eq!(
            node_urls_of(&["wss://a.example/scp/v1#top", "wss://b.example/scp/v1"]),
            ["wss://b.example/scp/v1"]
        );
    }

    #[test]
    fn node_urls_skip_user_information() {
        assert_eq!(
            node_urls_of(&["wss://user@a.example/scp/v1", "wss://b.example/scp/v1"]),
            ["wss://b.example/scp/v1"]
        );
    }

    #[test]
    fn node_urls_skip_a_path_other_than_scp_v1() {
        assert_eq!(
            node_urls_of(&["wss://a.example/scp/v2", "wss://b.example/scp/v1"]),
            ["wss://b.example/scp/v1"]
        );
    }

    #[test]
    fn node_urls_return_the_canonical_form() {
        assert_eq!(
            node_urls_of(&["WSS://Node.Example:443/scp/v1/"]),
            ["wss://node.example/scp/v1"]
        );
    }

    /// Record order is kept across a skipped entry, and an
    /// `IdentityPrivateState` entry whose URL passes every rule is not a node
    /// URL.
    #[test]
    fn node_urls_keep_record_order_and_read_no_other_type() {
        let mixed = record(
            1,
            vec![
                entry("#c", SCP_NODE_TYPE, "wss://c.example/scp/v1"),
                entry("#p", IDENTITY_PRIVATE_STATE_TYPE, "wss://p.example/scp/v1"),
                entry("#bad", SCP_NODE_TYPE, "wss://bad.example/x"),
                entry("#a", SCP_NODE_TYPE, "wss://a.example/scp/v1"),
            ],
        );
        let urls = mixed.node_urls();
        let urls: Vec<&str> = urls.iter().map(NodeUrl::as_str).collect();
        assert_eq!(urls, ["wss://c.example/scp/v1", "wss://a.example/scp/v1"]);
    }
}
