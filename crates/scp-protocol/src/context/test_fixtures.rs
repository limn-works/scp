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

/// Spec 25's text and its blocks, read for vector inputs too long to repeat
/// in a test. The module carries its own `#[cfg(test)]`, so the spec read
/// sits in a test module the CI's prose routing finds by reading this file.
#[cfg(test)]
pub(crate) mod spec_25 {
    /// Spec 25, read for vector inputs too long to repeat in a test.
    const SPEC_25: &str = include_str!("../../../../.docs/specs/25-test-vectors.md");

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

pub(crate) use spec_25::{spec_block, spec_bytes};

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
    "36fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd04be9cd";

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

/// Spec 25 Vector 111's `c`, 2253 bytes, with one genesis outlet.
pub(crate) const VECTOR_111_C: &str = concat!(
    r#"{"allow_automatic_access_revocation":false,"capability_requirements":[],"ceiling":["govern"#,
    r#"ance:propose","governance:vote","member:invite","member:remove","messages:read","messages:"#,
    r#"write","metadata:edit","outlet:call:*","outlet:query:*","role:assign"],"ceiling_policy":"I"#,
    r#"mmutable","consequence_rules":[],"context_metadata_key":"6163057314473af272271adf55d9ab3f7"#,
    r#"bc984bf470528282e7c1d200ea8eacf","counterparty_policy":"Redacted","economic_policy":null,""#,
    r#"epoch_retention":8,"extensions":[],"governance":{"SingleAdmin":{"admin_did":"scp:iqoocmyai"#,
    r#"5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"}},"max_chain_depth":null,"max_concurrent_inbo"#,
    r#"und_streams_per_invoker":8,"max_concurrent_inbound_streams_per_origin_invoker":16,"max_con"#,
    r#"current_inbound_streams_per_outlet":128,"max_nesting_depth":null,"memory_scope":"Full","me"#,
    r#"tadata_visibility":{"child_context_info":"PreJoin","context_age":"PreJoin","creator_identi"#,
    r#"ty":"PreJoin","description":"PreJoin","economic_policy":"PreJoin","member_count":"PreJoin""#,
    r#","name":"PreJoin","outlet_interface_count":"PreJoin"},"min_protocol_version":null,"mode":""#,
    r#"Encrypted","outlet_registration_policy":{"rules":[]},"outlets":["9faa6b61742d6f75746c65740"#,
    r#"00190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248e5daef9b98eacd3165f"#,
    r#"d9a87d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b7735733732756"#,
    r#"8726e6a746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e95db0188f8b30b9"#,
    r#"adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4209e076ceaf"#,
    r#"246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4c"#,
    r#"f0bffd069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a4454e75b4ae46e36190d456fb0e4b"#,
    r#"d3bb550d50418c4012d6db1c440ff125e9259273fe9d2b1f7287bba7338045914776dd8b30a7568b5383b4daf4"#,
    r#"d7a0f38c5d07dd0bd0f48b874788866b8f9fe9dab0eb2127b2061949efd915610"],"parents":[],"particip"#,
    r#"ation_requirements":[],"predecessor_root":null,"projection_policy":null,"promotion_policy""#,
    r#":"NoPromotion","pseudonym_rotation":null,"roles":[],"session_cap":null,"stream_cancel_ack_"#,
    r#"secs":5,"stream_credit_stall_secs":30,"stream_max_duration_secs":900,"stream_seal_idle_sec"#,
    r#"s":45,"stream_ucan_recheck_secs":10,"stream_window_default":32,"template_id":null,"ttl":36"#,
    r#"00}"#,
);

/// Spec 25 Vector 111's `params_hash`, SHA-256(`c`).
pub(crate) const VECTOR_111_PARAMS_HASH: &str =
    "33b236e726e12dcd1840d31395932800af630e358754e706e78bd259cb43d0fe";

/// Spec 25 Vector 111's member assignment, 202 bytes.
pub(crate) const VECTOR_111_MEMBER_ASSIGNMENT: &str = concat!(
    "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca607531",
    "64151f72f2b449b5c9026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918e",
    "b77771e493217b2fbc08e4030b7046169ab4cd6a835630281eeeac7842bededfe53b5bd21becdccb4096583038f4a880f7569c996e89fe108612052604c30e40",
    "575d6fbec4f2731956f8",
);
/// Spec 25 Vector 111's member `assignment_digest`.
pub(crate) const VECTOR_111_MEMBER_DIGEST: &str =
    "693b38942d27ea1749abe05f3413383024a8a860f41ccd05ed7f7b13517e72fb";
/// Spec 25 Vector 111's admin assignment, 202 bytes.
pub(crate) const VECTOR_111_ADMIN_ASSIGNMENT: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485c",
    "e12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3b",
    "b550d50418c4012d6db148e4748316caee7e63b038e9afec7feb6091b1c045560b6e0014365a6e24b6c1135f8ddab79801500edf361a7db54b59ff4f667e46f4",
    "dec61f62e52a0b6a55c9",
);
/// Spec 25 Vector 111's admin `assignment_digest`.
pub(crate) const VECTOR_111_ADMIN_DIGEST: &str =
    "5dfebc2266bb42f317ca84a8f6824231b1853090ffa1e55c9016e8d9280a8131";

/// Spec 25 Vector 115's resubmission (kind 0x05), 420 bytes.
pub(crate) const VECTOR_115_RESUBMISSION: &str = concat!(
    "01050036fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd0",
    "4be9cd441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f6",
    "5d23910000000000000000000000000000014d01020036fdc5571e7567818d59",
    "a3dec5de6ba1465f22322c24af575034b61fd04be9cd142516f4db11b332ec8b",
    "26c5c241726e66993f9e473589bcd0bfff073143cd4000000001000000000000",
    "000000000000000000f60001000220a66f23318d38b2cc12a20a25bea0845ca7",
    "620695c3eb6c6254dfb7f74a7be19900000000000000010140635343502d5355",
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
    "565be8a9b122195fc604556f9dfe6e047bc3c0d116d9f92d5bbf66778555e3b2";

// Spec 25 Vectors 117 and 118 (§25.38), as `scripts/gen-test-vectors-p256.py` prints them.

/// Spec 25 Vector 117's `head_entry_digest`, the fixture "answer head entry".
pub(crate) const VECTOR_117_HEAD_ENTRY_DIGEST: &str =
    "c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a22132793a1f98469";
/// Spec 25 Vector 117's `receipt_digest` of the application message at position 10.
pub(crate) const VECTOR_117_MESSAGE_RECEIPT_DIGEST: &str =
    "85f4706c573614e2c4b722473191d25113a92715ec0f003af2f52c2b781fd114";
/// Spec 25 Vector 117's receipt body of the application message.
pub(crate) const VECTOR_117_MESSAGE_RECEIPT_BODY: &str = concat!(
    "000000000000000a565be8a9b122195fc604556f9dfe6e047bc3c0d116d9f92d5bbf66778555e3b200000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35",
    "a0918eb77771e493217b2fbc0833249c3321e2019a70014560fa9cea29efca103414138eb6e16730040567cff15ff9a7648492d58f297597395745dc372355fb",
    "031c4dd030556cc1e5b1cedd49441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cb",
    "cb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db159429d82c8f4b1dbb4fab42bd893516f918e",
    "426f61a75fc65f398f7c8ae9de4b22fdce1be49ebe76c4a5f315980353ddc81a5a3fe681bad2f03ab98a28517bb2",
);
/// Spec 25 Vector 117's reason-11 `refusal_digest` of the application message.
pub(crate) const VECTOR_117_REFUSAL_11_DIGEST: &str =
    "ac2e8d9d49cddef030e15eff7dae4ba2746da9fb44b982861c06a0a0fe2d8776";
/// Spec 25 Vector 117's reason-11 refusal body of the application message.
pub(crate) const VECTOR_117_REFUSAL_11_BODY: &str = concat!(
    "565be8a9b122195fc604556f9dfe6e047bc3c0d116d9f92d5bbf66778555e3b20000000000000009c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a",
    "22132793a1f98469000b0000000000000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463e",
    "e3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08b67d735a934b42586aa30edd2b",
    "5588b4eca9e36763226dd28e7b0b7e7c0ef1715b057a307e99c0751521418631515a4d3e5b5594f18f5485187a39e3da32e203441ce1330047569fe7460b3488",
    "20a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae4",
    "6e36190d456fb0e4bd3bb550d50418c4012d6db126f4b10b9fab0c50b63a0e03a7bb0e3d1d9e3f31b19d6566f5119e7c91ff77583e982a654aa6ef92a3c12139",
    "8eb8c3f0b34f952d523316d748595c5668430cce",
);
/// Spec 25 Vector 117's reason-8 `refusal_digest`, `detail` = `BE64(2)`.
pub(crate) const VECTOR_117_REFUSAL_8_DIGEST: &str =
    "6d2db9550cbf86672128e0c4fc145659861dd0ad7d7c72434d7f8b1e5c1bde9f";
/// Spec 25 Vector 117's reason-8 refusal body.
pub(crate) const VECTOR_117_REFUSAL_8_BODY: &str = concat!(
    "565be8a9b122195fc604556f9dfe6e047bc3c0d116d9f92d5bbf66778555e3b20000000000000009c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a",
    "22132793a1f98469000800000008000000000000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f0",
    "43a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08f054fde02b",
    "358a64973aaa0247c2163308a728c3193031456eb2d5eaac07e1f74e93370ecf485c1327181815d4162c9c64db1374e0d558ae0907ea747bd391a7441ce13300",
    "47569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02",
    "a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db12292512d61ff3bf9f92900c7476a7a8ea521358928b63c494cc8269c365046710fc999f8",
    "cd3ca05e47a7f91cedfdb72f3a6cf839c9fb0e988d5efb8be3ac138c",
);
/// Spec 25 Vector 117's `receipt_digest` of the resubmission at position 11, naming the inner hash.
pub(crate) const VECTOR_117_RESUBMISSION_RECEIPT_DIGEST: &str =
    "44c97e552b4e8e892f3c7d02d2b5893afb0915a572fc5b23b8d6ddbe63bbbf17";
/// Spec 25 Vector 117's receipt body of the resubmission.
pub(crate) const VECTOR_117_RESUBMISSION_RECEIPT_BODY: &str = concat!(
    "000000000000000b565be8a9b122195fc604556f9dfe6e047bc3c0d116d9f92d5bbf66778555e3b200000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35",
    "a0918eb77771e493217b2fbc08261a1870683eba67960fcc40845d932ec6e3f86149bb2c179f08fd3c3a55458c434d1f570294a977b1e162bcc3e05f2d6235a3",
    "2f136c35993b32b696efe6ac4b441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cb",
    "cb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db130847e67f11cb6515d0b6d314747f76b7470",
    "7e6a302f37fe08e0ff8a0802c45954d7b25a15d4331fd6469a0f18e73a7aba4646df4352a8f5827a93ae24bc7472",
);
/// Spec 25 Vector 117's reason-11 `refusal_digest` of the resubmission, naming its own hash.
pub(crate) const VECTOR_117_RESUBMISSION_REFUSAL_DIGEST: &str =
    "1b9d40b13c2f40582c27c97ffa95c846349f22aab1208d6db26b99b83e4957f3";
/// Spec 25 Vector 117's refusal body of the resubmission.
pub(crate) const VECTOR_117_RESUBMISSION_REFUSAL_BODY: &str = concat!(
    "d7d9cc46147fd3ca04688fdd6a60584f3fb0aae3ad57bfc97c99b0fdffffce630000000000000009c99f6b44470deb3628c2337c24619bb19667031e1d57bb6a",
    "22132793a1f98469000b0000000000000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463e",
    "e3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08c1548e79da24bbbc03f5a38b06",
    "b6b07f7d93f8d875278185bdfd67635a4a0e515f429c6ab8684d9acf2ca9e26b71d9f7454b04d307a9ac70c50957515c0230d0441ce1330047569fe7460b3488",
    "20a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae4",
    "6e36190d456fb0e4bd3bb550d50418c4012d6db1a9cef4793742232814723005aff665170b712ea83ec8af042ae34291843a2065093af7ea9842947aaac1bd4b",
    "c9e294c0319825a7937efbd19d13a34a6e25668d",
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
    "6242c7a178b94c796f0e203bdc63ff076aaf6033f6e9e6fd841ea3624375f7d0";
/// Spec 25 Vector 118's direct `address_record`.
pub(crate) const VECTOR_118_DIRECT_RECORD: &str = concat!(
    "36fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd04be9cd000000000000000100000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9026a67d189fe170b3b647b",
    "4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08e4030b7046169ab4cd6a",
    "835630281eeeac7842bededfe53b5bd21becdccb4096583038f4a880f7569c996e89fe108612052604c30e40575d6fbec4f2731956f8441ce1330047569fe746",
    "0b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e03",
    "fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1",
    "48e4748316caee7e63b038e9afec7feb6091b1c045560b6e0014365a6e24b6c1135f8ddab79801500edf361a7db54b59ff4f667e46f4dec61f62e52a0b6a55c9",
    "000000450000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f7631000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738",
    "768511a30617afa01d00000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150",
    "fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc0869030c99948e4bf9af217e859ce416cd0fb7",
    "dcd72352adb1fc83b5bd1cdd52620c236b02f36a65b0f9439fa05031f3cf2e81f8bedd0a63ee9724b3ab7a768a79441ce1330047569fe7460b348820a07bdd40",
    "aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d45",
    "6fb0e4bd3bb550d50418c4012d6db1915c6eab43c7f184014b5ddebadd0f37ec9c15f0c1d435ec6e8f5ca99e3e96d643fa903064d86bec230170615d1306e7bd",
    "0fc975c988cfd4d1bba1d50f3199c8",
);
/// Spec 25 Vector 118's bridged `route_field`.
pub(crate) const VECTOR_118_BRIDGED_ROUTE: &str = concat!(
    "0000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f76310000004194eb996a4f3a053fe478587b4e2360352f1151a0698e660e12",
    "87953aeb57a34a024566b4a28a6958f8a54aa7c861d9da86f9c4735d2377f12cf6ab8025443cb155",
);
/// Spec 25 Vector 118's bridged `address_digest`.
pub(crate) const VECTOR_118_BRIDGED_DIGEST: &str =
    "d6d7fb5fab3063b09c73d88c68c5c2048f2f1aacc2b91dfbebb49efd0a1d1b3d";
/// Spec 25 Vector 118's bridged `address_record`.
pub(crate) const VECTOR_118_BRIDGED_RECORD: &str = concat!(
    "36fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd04be9cd000000000000000100000002142516f4db11b332ec8b26c5c241726e66993f9e",
    "473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9026a67d189fe170b3b647b",
    "4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08e4030b7046169ab4cd6a",
    "835630281eeeac7842bededfe53b5bd21becdccb4096583038f4a880f7569c996e89fe108612052604c30e40575d6fbec4f2731956f8441ce1330047569fe746",
    "0b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e03",
    "fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1",
    "48e4748316caee7e63b038e9afec7feb6091b1c045560b6e0014365a6e24b6c1135f8ddab79801500edf361a7db54b59ff4f667e46f4dec61f62e52a0b6a55c9",
    "000000680000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f76310000004194eb996a4f3a053fe478587b4e2360352f1151a069",
    "8e660e1287953aeb57a34a024566b4a28a6958f8a54aa7c861d9da86f9c4735d2377f12cf6ab8025443cb15500000002142516f4db11b332ec8b26c5c241726e",
    "66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f83005",
    "9f419b35a0918eb77771e493217b2fbc08c42bb12cc8f2557a260aef0bd759344ba7722d397b36bb243138d0ef59f6678a240667b9f640beb94535ab67c9d9f9",
    "4838921fc72a0af0189a6f61ebc6d3aeec441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46d",
    "fb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db14aad0a474e9685d925aea04d77dc",
    "421ee6723f9bd0c380269b1f2beeb0ac1dd263b75b282f7bcbaab0d902eb4e83633e41fa06618e5e989054e2734771e3ac83",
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
            host_key: crate::test_kel::point(self.host.0),
            host_wrap_key: crate::test_kel::point(self.host.1),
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
