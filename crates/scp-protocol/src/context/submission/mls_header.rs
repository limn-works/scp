//! The clear header of an RFC 9420 `MLSMessage` that carries a
//! `PublicMessage` or a `PrivateMessage`, read without an MLS library.
//!
//! Sources: RFC 9420 §6 (`MLSMessage`, `FramedContent`, `PublicMessage`,
//! `PrivateMessage`, `Sender`, `ContentType`, `WireFormat`) and §2.1.2
//! (variable-length sizes); `05-contexts.md` §5.16.5 "Submission", under
//! which a running context reads `content_type` and `authenticated_data`
//! before it decrypts.
//!
//! ```text
//! `MLSMessage`     = uint16 version (mls10 = 1) ‖ uint16 wire_format ‖ body
//! PublicMessage  = opaque group_id<V> ‖ uint64 epoch ‖ Sender sender
//!                  ‖ opaque authenticated_data<V> ‖ uint8 content_type ‖ …
//! PrivateMessage = opaque group_id<V> ‖ uint64 epoch ‖ uint8 content_type
//!                  ‖ opaque authenticated_data<V> ‖ …
//! Sender         = uint8 sender_type ‖ uint32 index   (member 1, external 2)
//!                | uint8 sender_type                  (new_member_proposal 3,
//!                                                      new_member_commit 4)
//! ```
//!
//! The reader stops after `content_type` and `authenticated_data`; the rest
//! of the message is the MLS layer's to parse and authenticate.

use super::Reader;

/// The RFC 9420 `ProtocolVersion` `mls10`.
const MLS10: u16 = 1;

/// The `WireFormat` of an `MLSMessage` that carries framed content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlsWireFormat {
    /// `mls_public_message` (1).
    PublicMessage,
    /// `mls_private_message` (2).
    PrivateMessage,
}

/// The RFC 9420 `ContentType` of framed content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlsContentType {
    /// `application` (1).
    Application,
    /// `proposal` (2).
    Proposal,
    /// `commit` (3).
    Commit,
}

/// The clear fields of an `MLSMessage` that carries framed content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlsMessageHeader<'a> {
    /// Public or private framing.
    pub wire_format: MlsWireFormat,
    /// The MLS group ID.
    pub group_id: &'a [u8],
    /// The epoch the message was sent in.
    pub epoch: u64,
    /// The framed content's type.
    pub content_type: MlsContentType,
    /// The `authenticated_data` the sender's signature covers.
    pub authenticated_data: &'a [u8],
}

/// Why bytes do not open with an `MLSMessage` header this reader accepts.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MlsHeaderError {
    /// The bytes end before the header does.
    #[error("MLSMessage ends inside its header")]
    Truncated,
    /// `version` is not `mls10`.
    #[error("MLSMessage version {0} is not mls10")]
    UnsupportedVersion(u16),
    /// `wire_format` is not a public or a private message.
    #[error("MLSMessage wire_format {0} carries no framed content")]
    UnsupportedWireFormat(u16),
    /// A variable-length size opens with the prefix 0b11, which RFC 9420
    /// §2.1.2 makes invalid.
    #[error("MLSMessage length prefix 0b11 is invalid")]
    InvalidLengthPrefix,
    /// A variable-length size uses more bytes than its value needs, which
    /// RFC 9420 §2.1.2 forbids.
    #[error("MLSMessage length is not minimally encoded")]
    NonMinimalLength,
    /// `content_type` is not application, proposal or commit.
    #[error("MLSMessage content_type {0} is not assigned")]
    UnknownContentType(u8),
    /// A `PublicMessage` sender type is not assigned.
    #[error("MLSMessage sender_type {0} is not assigned")]
    UnknownSenderType(u8),
}

/// An RFC 9420 §2.1.2 variable-length size: one, two or four bytes by the
/// top two bits of the first, each the shortest that holds its value.
fn read_varint(reader: &mut Reader<'_>) -> Result<usize, MlsHeaderError> {
    let first = reader.u8().ok_or(MlsHeaderError::Truncated)?;
    let (len, floor) = match first >> 6 {
        0 => return Ok(usize::from(first)),
        1 => (2, 1 << 6),
        2 => (4, 1 << 14),
        _ => return Err(MlsHeaderError::InvalidLengthPrefix),
    };
    let rest = reader.take(len - 1).ok_or(MlsHeaderError::Truncated)?;
    let value = rest.iter().fold(u32::from(first & 0x3f), |acc, byte| {
        (acc << 8) | u32::from(*byte)
    });
    if value < floor {
        return Err(MlsHeaderError::NonMinimalLength);
    }
    usize::try_from(value).map_err(|_| MlsHeaderError::Truncated)
}

/// `opaque field<V>`: a variable-length size and that many bytes, the size
/// compared with the bytes left before the read.
fn read_opaque<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], MlsHeaderError> {
    let len = read_varint(reader)?;
    reader.take(len).ok_or(MlsHeaderError::Truncated)
}

fn read_content_type(reader: &mut Reader<'_>) -> Result<MlsContentType, MlsHeaderError> {
    match reader.u8().ok_or(MlsHeaderError::Truncated)? {
        1 => Ok(MlsContentType::Application),
        2 => Ok(MlsContentType::Proposal),
        3 => Ok(MlsContentType::Commit),
        other => Err(MlsHeaderError::UnknownContentType(other)),
    }
}

impl MlsMessageHeader<'_> {
    /// Reads the clear header of `mls`: `version`, `wire_format`,
    /// `group_id`, `epoch`, `content_type` and `authenticated_data`, in the
    /// order each framing places them (RFC 9420 §6).
    ///
    /// # Errors
    ///
    /// [`MlsHeaderError`] names the first field that fails.
    pub fn decode(mls: &[u8]) -> Result<MlsMessageHeader<'_>, MlsHeaderError> {
        let mut reader = Reader::new(mls);
        let version = reader
            .array()
            .map(u16::from_be_bytes)
            .ok_or(MlsHeaderError::Truncated)?;
        if version != MLS10 {
            return Err(MlsHeaderError::UnsupportedVersion(version));
        }
        let wire_format = match reader
            .array()
            .map(u16::from_be_bytes)
            .ok_or(MlsHeaderError::Truncated)?
        {
            1 => MlsWireFormat::PublicMessage,
            2 => MlsWireFormat::PrivateMessage,
            other => return Err(MlsHeaderError::UnsupportedWireFormat(other)),
        };
        let group_id = read_opaque(&mut reader)?;
        let epoch = reader.u64().ok_or(MlsHeaderError::Truncated)?;
        let (content_type, authenticated_data) = match wire_format {
            MlsWireFormat::PublicMessage => {
                match reader.u8().ok_or(MlsHeaderError::Truncated)? {
                    1 | 2 => {
                        reader.u32().ok_or(MlsHeaderError::Truncated)?;
                    }
                    3 | 4 => {}
                    other => return Err(MlsHeaderError::UnknownSenderType(other)),
                }
                let authenticated_data = read_opaque(&mut reader)?;
                (read_content_type(&mut reader)?, authenticated_data)
            }
            MlsWireFormat::PrivateMessage => {
                let content_type = read_content_type(&mut reader)?;
                (content_type, read_opaque(&mut reader)?)
            }
        };
        Ok(MlsMessageHeader {
            wire_format,
            group_id,
            epoch,
            content_type,
            authenticated_data,
        })
    }
}
