//! Spec 25's fixtures for the running-context codec tests, held once so a
//! change to a vector's input changes every test that reads it.

use scp_crypto::p256::P256SecretKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::chain::{SignedRecord, SignerRule, sealed};
use super::host_assignment::HostAssignment;
use super::join_key::JoinKey;
use crate::test_kel::TestResult;

/// A record that carries its signers' assignments, as a node-list record
/// does (`09-security-model.md` §9.6.3), for the signer and verifier tests
/// that run before any such record type is built. `digest` stands in for
/// its `record_digest`.
pub(crate) struct CarryingRecord {
    pub(crate) genesis_hash: [u8; 32],
    pub(crate) assignments: Vec<HostAssignment>,
    pub(crate) digest: [u8; 32],
}

impl sealed::Sealed for CarryingRecord {}

impl SignedRecord for CarryingRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::Carried(&self.assignments)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// The specs this crate's tests check the code against, and spec 25's blocks.
///
/// A test reads a spec when it runs, never through `include_str!`: CI runs the
/// binary `main` already compiled on a change that edits only specs, and an
/// included text would be the one `main` held. The module carries its own
/// `#[cfg(test)]`, so the reads sit in a test module the CI's prose routing
/// finds by reading this file. A spec that cannot be read fails the test.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod specs {
    use std::path::{Path, PathBuf};
    use std::sync::LazyLock;

    /// The repository root.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("scp-protocol sits at crates/scp-protocol")
            .to_path_buf()
    }

    /// Spec 09's text.
    pub static SPEC_09: LazyLock<String> = LazyLock::new(|| {
        std::fs::read_to_string(workspace_root().join(".docs/specs/09-security-model.md"))
            .expect("spec 09 is readable")
    });

    /// Spec 25's text, read for vector inputs too long to repeat in a test.
    pub static SPEC_25: LazyLock<String> = LazyLock::new(|| {
        std::fs::read_to_string(workspace_root().join(".docs/specs/25-test-vectors.md"))
            .expect("spec 25 is readable")
    });

    /// The lines under `header` in spec 25 that carry its two-space indent,
    /// joined with the indent removed.
    pub fn spec_block(header: &str) -> super::TestResult<String> {
        let mut lines = SPEC_25.lines().skip_while(|line| *line != header);
        if lines.next().is_none() {
            return Err(format!("spec 25 has no line {header:?}").into());
        }
        Ok(lines
            .map_while(|line| line.strip_prefix("  "))
            .collect::<String>())
    }

    /// [`spec_block`] read as hexadecimal bytes, a leading `0x` dropped.
    pub fn spec_bytes(header: &str) -> super::TestResult<Vec<u8>> {
        let block = spec_block(header)?;
        Ok(hex::decode(block.strip_prefix("0x").unwrap_or(&block))?)
    }
}

pub(crate) use specs::{spec_block, spec_bytes};

/// §25.2 reference scalar, reference key 1.
pub(crate) const REFERENCE_SCALAR: &str =
    "6f0712104c3f61ba04526a822836d3f4a13be12e09a8c3c7586b2da0c795998b";

/// §25.2 secondary scalar, reference key 2.
pub(crate) const SECONDARY_SCALAR: &str =
    "0fed5549df222a5cf0b537e423fbd60875c6fb2b334b381a0c0a6c89eae9ac6a";

/// The P-256 key of a §25.2 scalar.
pub(crate) fn scalar_key(scalar: &str) -> TestResult<P256SecretKey> {
    let bytes: [u8; 32] = hex::decode(scalar)?
        .try_into()
        .map_err(|_| "scalar is not 32 bytes")?;
    Ok(P256SecretKey::from_scalar_bytes(&bytes)?)
}

/// Spec 25 §25.2's fixture `label`: `SHA-256("SCP test vector " ‖ label)`.
pub(crate) fn fixture(label: &str) -> [u8; 32] {
    Sha256::digest(format!("SCP test vector {label}").as_bytes()).into()
}

/// Spec 25 §25.37's fixture "join key", as a join-time key.
pub(crate) fn fixture_key() -> JoinKey {
    JoinKey::from_secret(Zeroizing::new(fixture("join key")))
}

/// Spec 25 Vector 101's `genesis_hash`.
pub(crate) const VECTOR_101_GENESIS_HASH: &str =
    "e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e12";

/// [`VECTOR_101_GENESIS_HASH`] as bytes.
pub(crate) fn vector_101_genesis_hash() -> TestResult<[u8; 32]> {
    Ok(hex::decode(VECTOR_101_GENESIS_HASH)?
        .try_into()
        .map_err(|_| "genesis hash is not 32 bytes")?)
}

/// The P-256 group order n, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `signature` with `s` replaced by `n − s`, the high-S twin that verifies
/// under a lenient check.
pub(crate) fn high_s(signature: &[u8; 64]) -> [u8; 64] {
    let mut out = *signature;
    let mut borrow = 0u16;
    for (at, order) in ORDER.iter().enumerate().rev() {
        let s = u16::from(signature[32 + at]);
        let diff = (u16::from(*order) + 0x100) - s - borrow;
        out[32 + at] = (diff & 0xff) as u8;
        borrow = u16::from(diff < 0x100);
    }
    out
}

/// Spec 25 Vector 111's `params_hash`, SHA-256(`c`).
pub(crate) const VECTOR_111_PARAMS_HASH: &str =
    "6d181b22fcc153b58fc421eb41519b85b60e5520670a5039c14057f57f537504";

/// Spec 25 Vector 111's member assignment, 202 bytes.
pub(crate) const VECTOR_111_MEMBER_ASSIGNMENT: &str = concat!(
    "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca607531",
    "64151f72f2b449b5c9026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918e",
    "b77771e493217b2fbc088881bc913ea4221cf3b6779975b3afe732fb2634549dae0dbdca00f9fbf25289024a49ba51a266cdb9485d2d0ded52795793d20f70a9",
    "9e5d2cdae3366c5cd4a0",
);
/// Spec 25 Vector 111's member `assignment_digest`.
pub(crate) const VECTOR_111_MEMBER_DIGEST: &str =
    "3f28c526241ca5599ae4181761e5c5ce1ceeab4d543a9cd7ece4109edd81ebcd";
/// Spec 25 Vector 111's admin assignment, 202 bytes.
pub(crate) const VECTOR_111_ADMIN_ASSIGNMENT: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485c",
    "e12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3b",
    "b550d50418c4012d6db1559eea0ab0e5d6c5d955103ee7d6b8d12dc84565e291bd2df3448625f404c784492ab90a6c57970a30ac924ee2d75918d5164ec7eecf",
    "f5f7e45b8c35799e2770",
);
/// Spec 25 Vector 111's admin `assignment_digest`.
pub(crate) const VECTOR_111_ADMIN_DIGEST: &str =
    "0013ba5754833d62625e5c2bc0d42e9f6247faf888b955988e60375ff8844fa3";

/// Spec 25 Vector 115's resubmission (kind 0x05), 420 bytes.
pub(crate) const VECTOR_115_RESUBMISSION: &str = concat!(
    "010500e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403",
    "105e12441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f6",
    "5d23910000000000000000000000000000014d010200e84534c48028487af2f5",
    "7f52b971aef3cb6e4c45cd2ac366679da24403105e12142516f4db11b332ec8b",
    "26c5c241726e66993f9e473589bcd0bfff073143cd4000000001000000000000",
    "000000000000000000f60001000220e8956c44dc29827edd260f9db2661d0b3c",
    "d5a4358dc867b7810a4b383b5a61a300000000000000010140635343502d5355",
    "424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80",
    "475018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c4",
    "4298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855208fc5",
    "dbcb5c0697551aea259361686cf8d73de06a699e848d3aa1cd662b77a1ae4040",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "00000000",
);

/// Spec 25 Vector 115's inner submission hash, which a receipt for the
/// resubmission names.
pub(crate) const VECTOR_115_MESSAGE_SUBMISSION_HASH: &str =
    "023ceb914c08ed9909b445c75cdf2362c32ef51d22895183e22e269467e98d6b";

// Spec 25 Vectors 117 and 118 (§25.38), as `scripts/gen-test-vectors-p256.py` prints them.

/// Spec 25 Vector 117's `head_entry_digest`, the fixture "answer head entry".
pub(crate) const VECTOR_117_HEAD_ENTRY_DIGEST: &str =
    "c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a22132793a1f98469";
/// Spec 25 Vector 117's `receipt_digest` of the application message at position 10.
pub(crate) const VECTOR_117_MESSAGE_RECEIPT_DIGEST: &str =
    "aaea0289fdf967b4376554e76f24dbb8df3057ed3b1da07459c33c219f7fc53a";
/// Spec 25 Vector 117's receipt body of the application message.
pub(crate) const VECTOR_117_MESSAGE_RECEIPT_BODY: &str = concat!(
    "000000000000000a023ceb914c08ed9909b445c75cdf2362c32ef51d22895183e22e269467e98d6b00000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35",
    "a0918eb77771e493217b2fbc08757aea42080ae3703729750d66d9d9fa4967346b0804723945d3784f76992bf17962c1261f2ad3545530e54177a98f76c27e26",
    "bfd0c4a8752558ecd3e91ac6e1441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cb",
    "cb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1328acab8d57dd4f138680a474331b6806e0f",
    "ce9f44abb2270170e8bc727e49d3457b4bbcf360ca536b180e5270fb944b9f1e4c18d51b91d2be2453a226b258f4",
);
/// Spec 25 Vector 117's reason-11 `refusal_digest` of the application message.
pub(crate) const VECTOR_117_REFUSAL_11_DIGEST: &str =
    "18eec3ee4bdd64cc5d020015975484ebf2fc652bd96aa10af9a18130af4b94d8";
/// Spec 25 Vector 117's reason-11 refusal body of the application message.
pub(crate) const VECTOR_117_REFUSAL_11_BODY: &str = concat!(
    "023ceb914c08ed9909b445c75cdf2362c32ef51d22895183e22e269467e98d6b0000000000000009c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a",
    "22132793a1f98469000b0000000000000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463e",
    "e3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08a2724cb47763181f1c0bab29df",
    "ce08f4491d7f341fb54b2ef450a7647de8802d3d51ab67741aea953280ece5f3ec68319a011867da672681cda5f20dba61707f441ce1330047569fe7460b3488",
    "20a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae4",
    "6e36190d456fb0e4bd3bb550d50418c4012d6db1146a9b515f11ca689ee92d9573b7f82aaeaf11c9c8b83e5f35a4b4aae046cfdc107cc5b93a9267422d97ad42",
    "1c0f87682d1e007fcfc9e655f7317913ff1e3a6a",
);
/// Spec 25 Vector 117's reason-8 `refusal_digest`, `detail` = `BE64(2)`.
pub(crate) const VECTOR_117_REFUSAL_8_DIGEST: &str =
    "ef07bd57168c38ae3fe6a05cb85280d424dbf8284ebe3b7531c55917906c53ea";
/// Spec 25 Vector 117's reason-8 refusal body.
pub(crate) const VECTOR_117_REFUSAL_8_BODY: &str = concat!(
    "023ceb914c08ed9909b445c75cdf2362c32ef51d22895183e22e269467e98d6b0000000000000009c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a",
    "22132793a1f98469000800000008000000000000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f0",
    "43a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc0830ac83a7f5",
    "84b8c23d6d7da3e5f712c55e939bb388d0bcd36d5f70c67855d67d49fdc3b7d2b6e8ee504dfa5a993a73597ec81f1b34c34b84678bf63ad6360b5c441ce13300",
    "47569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02",
    "a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db15953da4d49fdb05b978f04e87d7bcb52df3a323dac372fdaff38766943e6f6f112804aec",
    "0bae5cafdd9075218c21267ced2975c7785a07667b6a76e75dbaf464",
);
/// Spec 25 Vector 117's `receipt_digest` of the resubmission at position 11, naming the inner hash.
pub(crate) const VECTOR_117_RESUBMISSION_RECEIPT_DIGEST: &str =
    "606147164a65433035cefe0388f82ec7c899be766a2f5c6a1512c91b38e66d81";
/// Spec 25 Vector 117's receipt body of the resubmission.
pub(crate) const VECTOR_117_RESUBMISSION_RECEIPT_BODY: &str = concat!(
    "000000000000000b023ceb914c08ed9909b445c75cdf2362c32ef51d22895183e22e269467e98d6b00000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35",
    "a0918eb77771e493217b2fbc08957dbc83ff4209eddd2e98f5463d59b89d1113a8e20d1bfbbc0dd1b0f5d5a82d6a4649b42a7a1ad201e5c1dd736acd314c193d",
    "2955eb15b0b14348f19505e4ab441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cb",
    "cb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db168b30e3aecf3e65b7ecfa08cc5d30541e24b",
    "d440a52d2f78af0df366b548dad401690aea4d123408efc6f8599ecb18b9537844a0eccdcb034ab18d9948962964",
);
/// Spec 25 Vector 117's reason-11 `refusal_digest` of the resubmission, naming its own hash.
pub(crate) const VECTOR_117_RESUBMISSION_REFUSAL_DIGEST: &str =
    "42e37cb78e4087e6e751b6d8a6aca2ac8497c81b6c09192420271ca953ae20b8";
/// Spec 25 Vector 117's refusal body of the resubmission.
pub(crate) const VECTOR_117_RESUBMISSION_REFUSAL_BODY: &str = concat!(
    "2917e0fce15cf6f73472edcffe1dc1d3c5a77eae26b74adc841775b6d44c9d8d0000000000000009c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a",
    "22132793a1f98469000b0000000000000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463e",
    "e3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08ff6bf61f5e3d04a837a836e4c3",
    "df392100159efe47d28abda44f5c777ec5dc98550515c426be45c5fc87311c4aa1df940382b8f167b4347fcd0b5f3244583923441ce1330047569fe7460b3488",
    "20a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae4",
    "6e36190d456fb0e4bd3bb550d50418c4012d6db127dd1256331b5374ff595e736e14811a3ec06cdca641df54cec58f4278940e1c2c24c032536961aa3c91ce7e",
    "38831b768eca5101efd57dd6f21277c9056d35aa",
);
/// Spec 25 Vector 118's `bridge_target`, Vector 70c's.
pub(crate) const VECTOR_118_BRIDGE_TARGET: &str =
    "94eb996a4f3a053fe478587b4e2360352f1151a0698e660e1287953aeb57a34a";
/// Spec 25 Vector 118's fixture `wrapping_key`.
pub(crate) const VECTOR_118_WRAPPING_KEY: &str =
    "024566b4a28a6958f8a54aa7c861d9da86f9c4735d2377f12cf6ab8025443cb155";
/// Spec 25 Vector 118's direct `route_field`.
pub(crate) const VECTOR_118_DIRECT_ROUTE: &str = concat!(
    "0000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f7631000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a3",
    "0617afa01d",
);
/// Spec 25 Vector 118's direct `address_digest`.
pub(crate) const VECTOR_118_DIRECT_DIGEST: &str =
    "9f28f455b142c14a25df4ccf2a610f001898cf82b7a034234c857aead2aa35a6";
/// Spec 25 Vector 118's direct `address_record`.
pub(crate) const VECTOR_118_DIRECT_RECORD: &str = concat!(
    "e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e12000000000000000100000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9026a67d189fe170b3b647b",
    "4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc088881bc913ea4221cf3b6",
    "779975b3afe732fb2634549dae0dbdca00f9fbf25289024a49ba51a266cdb9485d2d0ded52795793d20f70a99e5d2cdae3366c5cd4a0441ce1330047569fe746",
    "0b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e03",
    "fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1",
    "559eea0ab0e5d6c5d955103ee7d6b8d12dc84565e291bd2df3448625f404c784492ab90a6c57970a30ac924ee2d75918d5164ec7eecff5f7e45b8c35799e2770",
    "000000450000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f7631000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738",
    "768511a30617afa01d00000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150",
    "fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08e997dcb9c03e6ba0783b0824f2cb49ad67b7",
    "5955bbd38180a59a79b7508f5f941e28ed17caaa70a0940888c2a7a7253b58e5164be402765c9f444b1971594639441ce1330047569fe7460b348820a07bdd40",
    "aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d45",
    "6fb0e4bd3bb550d50418c4012d6db11b9293b09faaa1707ce9cfe29bc410f87355f9a84032636be0281d6bdee4a59872cdb9e598a79261b91fe641a8fb4681e1",
    "f4e5c33b9a69a127d7b97134e2b096",
);
/// Spec 25 Vector 118's bridged `route_field`.
pub(crate) const VECTOR_118_BRIDGED_ROUTE: &str = concat!(
    "0000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f76310000004194eb996a4f3a053fe478587b4e2360352f1151a0698e660e12",
    "87953aeb57a34a024566b4a28a6958f8a54aa7c861d9da86f9c4735d2377f12cf6ab8025443cb155",
);
/// Spec 25 Vector 118's bridged `address_digest`.
pub(crate) const VECTOR_118_BRIDGED_DIGEST: &str =
    "3fc439fdb46fbbfce128a9895906215af80428a6179fe04ac208ec36d70bec0a";
/// Spec 25 Vector 118's bridged `address_record`.
pub(crate) const VECTOR_118_BRIDGED_RECORD: &str = concat!(
    "e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e12000000000000000100000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9026a67d189fe170b3b647b",
    "4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc088881bc913ea4221cf3b6",
    "779975b3afe732fb2634549dae0dbdca00f9fbf25289024a49ba51a266cdb9485d2d0ded52795793d20f70a99e5d2cdae3366c5cd4a0441ce1330047569fe746",
    "0b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e03",
    "fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1",
    "559eea0ab0e5d6c5d955103ee7d6b8d12dc84565e291bd2df3448625f404c784492ab90a6c57970a30ac924ee2d75918d5164ec7eecff5f7e45b8c35799e2770",
    "000000680000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f76310000004194eb996a4f3a053fe478587b4e2360352f1151a069",
    "8e660e1287953aeb57a34a024566b4a28a6958f8a54aa7c861d9da86f9c4735d2377f12cf6ab8025443cb15500000002142516f4db11b332ec8b26c5c241726e",
    "66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f83005",
    "9f419b35a0918eb77771e493217b2fbc0822c415b501d6eb3708936359544c5f8e14b1379d32ef824e657aca2177552d681b73d4c12bebd80af3e3335d2b8248",
    "e1de459bddeb9d5845aa7472c1258c10ed441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46d",
    "fb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db197a28969b8403e5a7e0540ecd166",
    "129a6ff813af98a95b3b53692d41b2360fbc202955705a7c6189e2bf4c8aa76314df589464b146a34c5726ebd28721d31f9d",
);

/// Spec 25 Vector 109's host private scalars, which Vector 111's assignments
/// name the public keys of.
const HOST_SCALAR_MEMBER: &str = "b787bf39f3fe57004e8b12dcf73af1b455c35e7a76ae12cd2f700ac3fd2a7ef4";
const HOST_SCALAR_ADMIN: &str = "0faadf2e078d21c26a9c7532546c7261b031835705bb36a3ca8db457921e8c5f";

/// Vector 111's two assignments, member first (ascending bytes), each with
/// its Vector 109 host key.
pub(crate) fn vector_111_signers() -> TestResult<[(HostAssignment, P256SecretKey); 2]> {
    let host = |scalar: &str| -> TestResult<P256SecretKey> {
        let bytes: [u8; 32] = hex::decode(scalar)?
            .try_into()
            .map_err(|_| "a scalar is 32 bytes")?;
        Ok(P256SecretKey::from_scalar_bytes(&bytes)?)
    };
    Ok([
        (
            HostAssignment::decode(&hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?)?,
            host(HOST_SCALAR_MEMBER)?,
        ),
        (
            HostAssignment::decode(&hex::decode(VECTOR_111_ADMIN_ASSIGNMENT)?)?,
            host(HOST_SCALAR_ADMIN)?,
        ),
    ])
}

/// An operator for the acceptance tests: its log, with one host pair
/// installed after its inception, and the seeds of its `#active` key and
/// host pair.
#[derive(Clone)]
pub(crate) struct TestOperator {
    pub(crate) id: crate::test_kel::Identity,
    pub(crate) active: u8,
    pub(crate) host: (u8, u8),
}

impl TestOperator {
    /// Root `seed`, `#active` `seed + 1`, next `seed + 2`, and the host
    /// pair (`seed + 3`, `seed + 4`) installed at sequence 1.
    pub(crate) fn new(seed: u8) -> TestResult<Self> {
        let host = (seed + 3, seed + 4);
        Ok(Self {
            id: crate::test_kel::incept(seed, seed + 1, seed + 2)?.install_hosts(&[host])?,
            active: seed + 1,
            host,
        })
    }

    /// The operator's identifier.
    pub(crate) const fn operator(&self) -> scp_did::Identifier {
        self.id.identifier
    }

    /// The state a resolution of the log accepts.
    pub(crate) fn state(&self) -> TestResult<scp_kel::ResolvedState> {
        self.id.resolved()
    }

    /// The operator's assignment of its host pair at its head in the
    /// context `genesis_hash`, signed by its `#active` key.
    pub(crate) fn assignment(
        &self,
        genesis_hash: &[u8; 32],
        assign_seq: u64,
    ) -> TestResult<HostAssignment> {
        let mut assignment = HostAssignment {
            operator: self.id.identifier,
            assign_seq,
            host_key: crate::test_kel::host_point(self.host.0),
            host_wrap_key: crate::test_kel::host_point(self.host.1),
            key_state_head: self.id.head,
            signature: [0; 64],
        };
        assignment.signature = scp_crypto::p256::sign_prehash_rfc6979(
            &crate::test_kel::key(self.active),
            &assignment.assignment_digest(genesis_hash),
        )?;
        Ok(assignment)
    }

    /// A record signature under the operator's host key over `record` at
    /// `key_state_head`, as a host computer signs one.
    pub(crate) fn sign(
        &self,
        record: &dyn SignedRecord,
        key_state_head: [u8; 32],
    ) -> TestResult<super::chain::ReceivedRecordSig> {
        let sig = super::chain::RecordSig::sign_for_testing(
            record,
            self.id.identifier,
            &crate::test_kel::key(self.host.0),
            key_state_head,
        )?;
        Ok(super::chain::ReceivedRecordSig::decode(&sig.encode())?)
    }
}

/// Two operators in ascending byte order of identifiers.
pub(crate) fn two_operators(first: u8, second: u8) -> TestResult<[TestOperator; 2]> {
    let (a, b) = (TestOperator::new(first)?, TestOperator::new(second)?);
    Ok(if a.operator().as_bytes() < b.operator().as_bytes() {
        [a, b]
    } else {
        [b, a]
    })
}

/// A genesis record of `ops`, given in ascending byte order, each at its
/// log's head and signed by its `#active` key, under
/// [`ContextParams::for_test_by`](super::params::ContextParams::for_test_by)
/// of the first, its admin and leaf operator, with `edit` applied; every
/// other operator a member; `threshold` its `operator_threshold`.
pub(crate) fn signed_genesis(
    ops: &[TestOperator],
    threshold: u32,
    edit: impl FnOnce(&mut super::params::ContextParams),
) -> TestResult<super::genesis::GenesisRecord> {
    use super::genesis::{GenesisOperator, OperatorSet, UnsignedGenesis, UnsignedGenesisFields};
    let creator = ops.first().ok_or("a genesis has an operator")?.operator();
    let mut params =
        super::params::ContextParams::for_test_by(&scp_did::DID::from(creator.to_string()));
    edit(&mut params);
    let identifiers: Vec<scp_did::Identifier> = ops.iter().map(TestOperator::operator).collect();
    let unsigned = UnsignedGenesis::new(UnsignedGenesisFields {
        operator_set: OperatorSet::new(threshold, &identifiers, creator)?,
        params: super::params::GenesisParams::encode(&params)?,
        operators: ops
            .iter()
            .map(|op| GenesisOperator {
                key_state_head: op.id.head,
                role: if op.operator() == creator {
                    "admin"
                } else {
                    "member"
                }
                .to_owned(),
            })
            .collect(),
        creator,
        pair_digest: [0; 32],
        predecessor: None,
        created_at_secs: 1_700_000_000,
        nonce: [0x4e; 32],
    })?;
    let hash = unsigned.genesis_hash();
    let signatures = ops
        .iter()
        .map(|op| scp_crypto::p256::sign_prehash_rfc6979(&crate::test_kel::key(op.active), &hash))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(unsigned.into_record(signatures, None)?)
}
