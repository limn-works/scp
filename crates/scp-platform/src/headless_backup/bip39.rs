//! BIP39 English mnemonics: the 24-word paper backup of a next-set scalar
//! and the 12-word generated passphrase of an encrypted offline backup
//! (`09-security-model.md` §9.7.4.1 item 4).
//!
//! The entropy is followed by the first `8 * N / 32` bits of its SHA-256,
//! and the result, read as 11-bit indices, most significant bit first, names
//! words of the BIP-0039 English list, joined by single ASCII spaces. The
//! list is `english.txt` beside this file (its source and license are in
//! `english.txt.license`), which `scripts/gen-test-vectors-p256.py` reads too.
//!
//! **The same steps for every word.** A lookup reads all 2,048 list words in
//! their zero-padded 8-byte form and compares or selects with `subtle`, so
//! it takes no branch on the secret word or the secret index. Only the
//! word's length leaves the lookup: a decoded word longer than eight bytes
//! is refused before the scan, and an encoded word is pushed at its length.
//!
//! **Copies this module cannot wipe.** The checksum runs `sha2`'s
//! `Sha256` (0.10), which keeps no `zeroize`. This module overwrites the
//! hasher's 64-byte block buffer after it finalizes, so the entropy and its
//! padding leave that buffer; the compression function's message schedule,
//! a stack array inside `sha2` that holds the entropy's words, stays on the
//! calling thread's stack. The 11-bit indices and the single-byte
//! intermediates live in registers and stack slots this module does not
//! name.

use sha2::{Digest as _, Sha256};
use subtle::{Choice, ConditionallySelectable as _, ConstantTimeEq as _};
use zeroize::Zeroizing;

use crate::traits::ArtifactRefusal;

/// The BIP-0039 English list, one word and a line feed per line.
const ENGLISH: &str = include_str!("english.txt");

/// The number of words in a BIP39 list.
const LIST_LEN: usize = 2048;

/// The longest word of the English list, in bytes.
const LONGEST_WORD: usize = 8;

/// The scalar a paper backup carries.
const PAPER_ENTROPY: usize = 32;

/// The words of a paper backup.
const PAPER_WORDS: usize = 24;

/// Bits per word.
const WORD_BITS: usize = 11;

/// Entropy, then the checksum byte, then two zero bytes so an 11-bit read at
/// the last word's offset stays inside the buffer.
type Bits = Zeroizing<[u8; PAPER_ENTROPY + 3]>;

/// The 12 words of 16 bytes of entropy: a generated passphrase.
pub fn encode_16(entropy: &[u8; 16]) -> Option<Zeroizing<String>> {
    encode(entropy)
}

/// The 24 words of a 32-byte scalar: a paper backup.
pub fn encode_32(entropy: &[u8; PAPER_ENTROPY]) -> Option<Zeroizing<String>> {
    encode(entropy)
}

/// The words of `entropy`, 16 or 32 bytes. `None` only when the compiled-in
/// list does not hold 2,048 words, which the pinned-hash test rules out.
fn encode<const N: usize>(entropy: &[u8; N]) -> Option<Zeroizing<String>> {
    if N != 16 && N != PAPER_ENTROPY {
        return None;
    }
    let mut bits: Bits = Zeroizing::new([0u8; PAPER_ENTROPY + 3]);
    bits.get_mut(..N)?.copy_from_slice(entropy);
    let checksum_bits = N / 4;
    let checksum = checksum_byte(entropy) & (u8::MAX << (8 - checksum_bits));
    *bits.get_mut(N)? = checksum;
    let count = (8 * N + checksum_bits) / WORD_BITS;
    // Sized once, so no reallocation leaves a copy of a word in freed memory.
    let mut words = Zeroizing::new(String::with_capacity(count * (LONGEST_WORD + 1)));
    for position in 0..count {
        if position > 0 {
            words.push(' ');
        }
        let (word, len) = word_at(index_at(&bits, position * WORD_BITS))?;
        for &byte in word.get(..len)? {
            words.push(char::from(byte));
        }
    }
    Some(words)
}

/// The 32-byte scalar of a paper backup. Words split on runs of ASCII
/// whitespace, with no case folding.
///
/// # Errors
///
/// - [`ArtifactRefusal::WordCount`] for a count other than 24.
/// - [`ArtifactRefusal::UnknownWord`] for a word outside the English list.
/// - [`ArtifactRefusal::Checksum`] when the last eight bits differ from the
///   first byte of SHA-256 of the 32 entropy bytes.
pub fn decode_24(words: &str) -> Result<Zeroizing<[u8; PAPER_ENTROPY]>, ArtifactRefusal> {
    if words.split_ascii_whitespace().count() != PAPER_WORDS {
        return Err(ArtifactRefusal::WordCount);
    }
    let mut bits: Bits = Zeroizing::new([0u8; PAPER_ENTROPY + 3]);
    for (position, word) in words.split_ascii_whitespace().enumerate() {
        let index = index_of(word).ok_or(ArtifactRefusal::UnknownWord)?;
        write_index(&mut bits, position * WORD_BITS, index);
    }
    let mut entropy = Zeroizing::new([0u8; PAPER_ENTROPY]);
    entropy.copy_from_slice(&bits[..PAPER_ENTROPY]);
    if checksum_byte(entropy.as_ref()) != bits[PAPER_ENTROPY] {
        return Err(ArtifactRefusal::Checksum);
    }
    Ok(entropy)
}

/// The 11 bits of `bits` starting at bit `offset`.
fn index_at(bits: &Bits, offset: usize) -> usize {
    let byte = |i: usize| usize::from(bits.get(offset / 8 + i).copied().unwrap_or(0));
    let window = (byte(0) << 16) | (byte(1) << 8) | byte(2);
    (window >> (24 - WORD_BITS - offset % 8)) & (LIST_LEN - 1)
}

/// Writes the 11 bits of `index` into `bits` at bit `offset`.
fn write_index(bits: &mut Bits, offset: usize, index: usize) {
    let window = (index & (LIST_LEN - 1)) << (24 - WORD_BITS - offset % 8);
    for (i, shift) in [(0usize, 16u32), (1, 8), (2, 0)] {
        if let Some(slot) = bits.get_mut(offset / 8 + i) {
            *slot |= u8::try_from((window >> shift) & 0xFF).unwrap_or(0);
        }
    }
}

/// The first byte of SHA-256 of `entropy`. The hasher's block buffer holds
/// the entropy and its padding after finalizing, so 63 zero bytes overwrite
/// it before the hasher drops.
fn checksum_byte(entropy: &[u8]) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(entropy);
    let byte = hasher.finalize_reset()[0];
    hasher.update([0u8; 63]);
    byte
}

/// `word` zero-padded to [`LONGEST_WORD`] bytes, and its length; `None`
/// for a word longer than that.
fn padded(word: &str) -> Option<(Zeroizing<[u8; LONGEST_WORD]>, u8)> {
    let bytes = word.as_bytes();
    let len = u8::try_from(bytes.len())
        .ok()
        .filter(|len| usize::from(*len) <= LONGEST_WORD)?;
    let mut out = Zeroizing::new([0u8; LONGEST_WORD]);
    out.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some((out, len))
}

/// The word at `index`, zero-padded, and its length. Every list word is
/// read and selected with `subtle`, so no step branches on `index`.
fn word_at(index: usize) -> Option<(Zeroizing<[u8; LONGEST_WORD]>, usize)> {
    let target = u32::try_from(index).ok()?;
    let mut word = Zeroizing::new([0u8; LONGEST_WORD]);
    let mut len = 0u8;
    let mut found = Choice::from(0);
    let mut count = 0usize;
    for (position, candidate) in ENGLISH.lines().enumerate() {
        let (candidate, candidate_len) = padded(candidate)?;
        let hit = u32::try_from(position).ok()?.ct_eq(&target);
        for (slot, byte) in word.iter_mut().zip(candidate.iter()) {
            slot.conditional_assign(byte, hit);
        }
        len.conditional_assign(&candidate_len, hit);
        found |= hit;
        count += 1;
    }
    (bool::from(found) && count == LIST_LEN).then_some((word, usize::from(len)))
}

/// The index of `word`. Every list word is compared with `subtle` in its
/// zero-padded form, length included, and the index selected without a
/// branch on `word`.
fn index_of(word: &str) -> Option<usize> {
    let (secret, secret_len) = padded(word)?;
    let mut index = 0u32;
    let mut found = Choice::from(0);
    for (position, candidate) in ENGLISH.lines().enumerate() {
        let (candidate, candidate_len) = padded(candidate)?;
        let hit = candidate[..].ct_eq(&secret[..]) & candidate_len.ct_eq(&secret_len);
        index.conditional_assign(&u32::try_from(position).ok()?, hit);
        found |= hit;
    }
    if bool::from(found) {
        usize::try_from(index).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    //! The Trezor reference vectors and the pinned list. Spec 25 Vector 143
    //! (§25.40) is the custody's known answer, in `headless_backup.rs`.

    use sha2::{Digest as _, Sha256};

    use super::{ENGLISH, LIST_LEN, LONGEST_WORD, decode_24, encode, encode_32};
    use crate::traits::ArtifactRefusal;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The SHA-256 `english.txt.license` records for the BIP-0039 file.
    const ENGLISH_SHA256: &str = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

    fn array<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
        let bytes = hex::decode(text)?;
        <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| "fixture length".into())
    }

    #[test]
    fn english_list_is_the_pinned_bip39_file() {
        assert_eq!(hex::encode(Sha256::digest(ENGLISH)), ENGLISH_SHA256);
        let words: Vec<&str> = ENGLISH.lines().collect();
        assert_eq!(words.len(), LIST_LEN);
        assert!(
            words.windows(2).all(|pair| pair[0] < pair[1]),
            "sorted, unique"
        );
        assert!(
            words
                .iter()
                .all(|word| (3..=LONGEST_WORD).contains(&word.len())
                    && word.bytes().all(|b| b.is_ascii_lowercase()))
        );
    }

    /// The 12-word English cases of the Trezor reference vectors,
    /// <https://github.com/trezor/python-mnemonic/blob/master/vectors.json>.
    #[test]
    fn bip39_matches_trezor_12_word_vectors() -> TestResult {
        let cases: [([u8; 16], &str); 6] = [
            (
                [0x00; 16],
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            ),
            (
                [0x7f; 16],
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
            ),
            (
                [0x80; 16],
                "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            ),
            (
                [0xff; 16],
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            ),
            (
                array("9e885d952ad362caeb4efe34a8e91bd2")?,
                "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
            ),
            (
                array("f30f8c1da665478f49b001d94c5fc452")?,
                "vessel ladder alter error federal sibling chat ability sun glass valve picture",
            ),
        ];
        for (entropy, words) in cases {
            assert_eq!(encode(&entropy).as_deref().map(String::as_str), Some(words));
        }
        Ok(())
    }

    /// The 24-word English cases of the Trezor reference vectors.
    #[test]
    fn bip39_matches_trezor_24_word_vectors() -> TestResult {
        let cases: [([u8; 32], &str); 6] = [
            (
                [0x00; 32],
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            ),
            (
                [0x7f; 32],
                "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            ),
            (
                [0x80; 32],
                "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
            ),
            (
                [0xff; 32],
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            ),
            (
                array("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c")?,
                "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
            ),
            (
                array("f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f")?,
                "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
            ),
        ];
        for (entropy, words) in cases {
            assert_eq!(
                encode_32(&entropy).as_deref().map(String::as_str),
                Some(words)
            );
            assert_eq!(*decode_24(words)?, entropy);
        }
        Ok(())
    }

    /// A generated passphrase is 12 words of the list whose last four bits
    /// are the checksum of the first 128, and 1,000 draws are pairwise
    /// distinct and give each of the 128 bits both values
    /// (`09-security-model.md` §9.7.4.1 item 4: at least 128 bits). A sound
    /// generator leaves some bit constant with probability 2^-992.
    #[test]
    fn generated_passphrase_carries_128_bits() -> TestResult {
        let index_of: std::collections::HashMap<&str, usize> = ENGLISH.lines().zip(0..).collect();
        let (mut ever_set, mut always_set) = (0u128, u128::MAX);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let passphrase = crate::headless_backup::encrypted::generate_passphrase()?;
            let words: Vec<&str> = passphrase.split(' ').collect();
            assert_eq!(words.len(), 12);
            let mut bits: super::Bits = zeroize::Zeroizing::new([0u8; 35]);
            for (position, word) in words.iter().enumerate() {
                let index = *index_of.get(word).ok_or("a word outside the list")?;
                super::write_index(&mut bits, position * super::WORD_BITS, index);
            }
            assert_eq!(Sha256::digest(&bits[..16])[0] >> 4, bits[16] >> 4);
            let entropy = u128::from_be_bytes(bits[..16].try_into()?);
            assert!(seen.insert(entropy), "a repeated draw");
            ever_set |= entropy;
            always_set &= entropy;
        }
        assert_eq!(ever_set, u128::MAX, "a bit no draw set");
        assert_eq!(always_set, 0, "a bit every draw set");
        Ok(())
    }

    /// 20,000 draws of the bytes a generated passphrase encodes are pairwise
    /// distinct, so a source of about 25 bits of randomness or fewer repeats.
    /// Encoding is what makes a passphrase slow to draw, so this test draws
    /// the bytes alone.
    #[test]
    fn passphrase_entropy_does_not_repeat() -> TestResult {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..20_000 {
            let entropy = crate::headless_backup::encrypted::passphrase_entropy()?;
            assert!(seen.insert(*entropy), "a repeated draw");
        }
        Ok(())
    }

    #[test]
    fn word_at_reads_the_first_and_last_word() -> TestResult {
        for (index, expected) in [(0, "abandon"), (LIST_LEN - 1, "zoo")] {
            let (word, len) = super::word_at(index).ok_or("an index of the list")?;
            assert_eq!(word.get(..len).ok_or("a length")?, expected.as_bytes());
        }
        assert!(super::word_at(LIST_LEN).is_none());
        Ok(())
    }

    #[test]
    fn index_of_finds_the_first_and_last_word() {
        assert_eq!(super::index_of("abandon"), Some(0));
        assert_eq!(super::index_of("zoo"), Some(LIST_LEN - 1));
        // A list word followed by a zero byte pads to the same eight bytes,
        // and the length comparison refuses it.
        for word in ["abando", "zoo\0", "abandon\0", "abandoned", "Zoo"] {
            assert_eq!(super::index_of(word), None, "{}", word.len());
        }
    }

    /// Spec 25 §25.40 Vector 141's generated passphrase is the 12-word
    /// mnemonic of its `generated_entropy`.
    #[test]
    fn generated_passphrase_matches_vector_141() -> TestResult {
        let entropy: [u8; 16] = hex::decode("1ac4509ab5a773735448b7d35b5350bb")?
            .try_into()
            .map_err(|_| "16 bytes")?;
        let words = super::encode_16(&entropy).ok_or("a mnemonic")?;
        assert_eq!(
            words.as_str(),
            "bracket card chase hero jaguar rifle eye black spy surround stage jazz"
        );
        Ok(())
    }

    /// Re-entered words split on runs of ASCII whitespace.
    #[test]
    fn decode_accepts_any_ascii_whitespace_between_words() -> TestResult {
        let typed = "  zoo\tzoo zoo\n zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo \
                     zoo   zoo zoo zoo zoo vote\r\n";
        assert_eq!(*decode_24(typed)?, [0xff; 32]);
        Ok(())
    }

    #[test]
    fn decode_refuses_23_and_25_words() {
        let words = ["abandon"; 25];
        for count in [23, 25] {
            assert_eq!(
                decode_24(&words[..count].join(" ")),
                Err(ArtifactRefusal::WordCount),
                "{count} words"
            );
        }
    }

    /// One word replaced by a word the list lacks, and by a listed word in
    /// another case.
    #[test]
    fn decode_refuses_an_unknown_word() {
        for stranger in ["abandoned", "Abandon"] {
            let mut words = ["abandon"; 24];
            words[5] = stranger;
            words[23] = "art";
            assert_eq!(
                decode_24(&words.join(" ")),
                Err(ArtifactRefusal::UnknownWord),
                "{stranger}"
            );
        }
    }

    /// "abandon" times 23 and "art" is a valid backup of 32 zero bytes;
    /// "ability" in place of "art" keeps the entropy and changes the
    /// checksum.
    #[test]
    fn decode_refuses_a_checksum_that_does_not_match() {
        let mut words = ["abandon"; 24];
        words[23] = "ability";
        assert_eq!(decode_24(&words.join(" ")), Err(ArtifactRefusal::Checksum));
    }
}
