//! BIP39 English mnemonics: the 24-word paper backup of a next-set scalar
//! and the 12-word generated passphrase of an encrypted offline backup
//! (`09-security-model.md` §9.7.4.1 item 4).
//!
//! The entropy is followed by the first `8 * N / 32` bits of its SHA-256,
//! and the result, read as 11-bit indices, most significant bit first, names
//! words of the BIP-0039 English list, joined by single ASCII spaces. The
//! list is `english.txt` beside this file (its source and license are in
//! `english.txt.license`), which `scripts/gen-test-vectors-p256.py` reads too.
//! Every lookup scans all 2,048 words, so the number of steps a lookup takes
//! does not depend on the word or the index it looks up.

use sha2::{Digest as _, Sha256};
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
    let checksum = Sha256::digest(entropy)[0] & (u8::MAX << (8 - checksum_bits));
    *bits.get_mut(N)? = checksum;
    let count = (8 * N + checksum_bits) / WORD_BITS;
    // Sized once, so no reallocation leaves a copy of a word in freed memory.
    let mut words = Zeroizing::new(String::with_capacity(count * (LONGEST_WORD + 1)));
    for position in 0..count {
        if position > 0 {
            words.push(' ');
        }
        words.push_str(word_at(index_at(&bits, position * WORD_BITS))?);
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
    if Sha256::digest(entropy.as_ref())[0] != bits[PAPER_ENTROPY] {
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

/// The word at `index`, scanning the whole list.
fn word_at(index: usize) -> Option<&'static str> {
    let mut found = None;
    let mut count = 0;
    for (position, word) in ENGLISH.lines().enumerate() {
        if position == index {
            found = Some(word);
        }
        count += 1;
    }
    found.filter(|_| count == LIST_LEN)
}

/// The index of `word`, scanning the whole list.
fn index_of(word: &str) -> Option<usize> {
    let mut found = None;
    for (position, candidate) in ENGLISH.lines().enumerate() {
        if candidate == word {
            found = Some(position);
        }
    }
    found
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
    /// distinct (`09-security-model.md` §9.7.4.1 item 4: at least 128 bits).
    #[test]
    fn generated_passphrase_carries_128_bits() -> TestResult {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let passphrase = crate::headless_backup::encrypted::generate_passphrase()?;
            let words: Vec<&str> = passphrase.split(' ').collect();
            assert_eq!(words.len(), 12);
            let mut bits: super::Bits = zeroize::Zeroizing::new([0u8; 35]);
            for (position, word) in words.iter().enumerate() {
                let index = super::index_of(word).ok_or("a word outside the list")?;
                super::write_index(&mut bits, position * super::WORD_BITS, index);
            }
            assert_eq!(Sha256::digest(&bits[..16])[0] >> 4, bits[16] >> 4);
            assert!(seen.insert(passphrase.to_string()), "a repeated draw");
        }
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
