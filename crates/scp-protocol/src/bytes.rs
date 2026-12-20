//! The crate's one cursor over bytes from outside it and its one
//! length-prefixed writer, for the big-endian framings the specs define:
//! `BE32(len(f)) ‖ f` fields, `BE32` and `BE64` integers, and fixed arrays.
//!
//! Every read returns `None` when fewer bytes remain than it needs, before
//! it allocates, and each codec maps `None` to its own error variant.

/// A cursor over bytes a peer sent. Every read fails closed at the end.
pub struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The next `n` bytes, or `None` when fewer remain.
    pub const fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        match self.bytes.split_at_checked(n) {
            Some((head, rest)) => {
                self.bytes = rest;
                Some(head)
            }
            None => None,
        }
    }

    /// The next `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.bytes.split_first_chunk::<N>()?;
        self.bytes = rest;
        Some(*head)
    }

    /// The next byte.
    pub fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    /// The next four bytes as a big-endian `u32`.
    pub fn be32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// The next eight bytes as a big-endian `u64`.
    pub fn be64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// `BE32(len(f)) ‖ f`: a length, then that many bytes.
    pub fn var(&mut self) -> Option<&'a [u8]> {
        let len = self.be32()?;
        self.take(usize::try_from(len).ok()?)
    }

    /// The bytes not yet read.
    pub const fn rest(&self) -> &'a [u8] {
        self.bytes
    }

    /// How many bytes are not yet read.
    pub const fn remaining(&self) -> usize {
        self.bytes.len()
    }
}

/// `BE32(len)`, or `None` when `len` exceeds `u32::MAX`.
pub fn be32_len(len: usize) -> Option<[u8; 4]> {
    u32::try_from(len).ok().map(u32::to_be_bytes)
}

/// Appends `BE32(len(field)) ‖ field`, or returns `None`, appending nothing,
/// when `len(field)` exceeds `u32::MAX`.
pub fn put_var(out: &mut Vec<u8>, field: &[u8]) -> Option<()> {
    out.extend_from_slice(&be32_len(field.len())?);
    out.extend_from_slice(field);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_each_shape_and_stops_at_the_end() {
        let bytes = [0, 0, 0, 2, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 9, 7];
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.var(), Some(&[0xaa, 0xbb][..]));
        assert_eq!(reader.be64(), Some(9));
        assert_eq!(reader.remaining(), 1);
        assert_eq!(reader.rest(), [7]);
        assert_eq!(reader.be32(), None);
        assert_eq!(reader.array::<1>(), Some([7]));
        assert_eq!(reader.take(1), None);
        assert_eq!(reader.take(0), Some(&[][..]));
    }

    /// A length one past the bytes present is refused; a length equal to
    /// them is read.
    #[test]
    fn var_refuses_a_length_past_the_bytes_present() {
        assert_eq!(Reader::new(&[0, 0, 0, 2, 1]).var(), None);
        assert_eq!(Reader::new(&[0, 0, 0, 1, 1]).var(), Some(&[1][..]));
        assert_eq!(Reader::new(&[0, 0, 0]).var(), None);
    }

    #[test]
    fn put_var_prefixes_the_length() {
        let mut out = vec![0xff];
        assert_eq!(put_var(&mut out, b"ab"), Some(()));
        assert_eq!(out, [0xff, 0, 0, 0, 2, b'a', b'b']);
        assert_eq!(be32_len(usize::from(u16::MAX)), Some([0, 0, 0xff, 0xff]));
    }
}
