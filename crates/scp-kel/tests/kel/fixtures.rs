//! Spec 25 §25.26 and §25.29 fixtures shared by the scp-kel integration
//! tests and by scp-client-wasm's cross-target known-answer test.
//!
//! Every hex constant is copied from `.docs/specs/25-test-vectors.md` and
//! names its vector; none is produced by this crate. The preimage builders
//! assemble each vector's fields from the values that vector prints.

use scp_crypto::p256::{P256PublicKey, verify_prehash_strict};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry, KeyRole,
};
use scp_kel::{
    CommitmentRolloverFields, Continuation, EventPreimage, EventUnit, InceptionFields,
    KeyStateFields, KeyStateSnapshot, NamedSigner, ReadUnit, SignatureForm, SignerGroup,
    decode_event, decode_preimage, encode_preimage, prerotation_commitment,
};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Spec 25 Vector 41's preimage (324 bytes, separator included).
pub const V41_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a010000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000100",
    "00000001010000000000000001033b1cac23f45cf1cdfdf0b32f8f777b99166c",
    "1b69649c2295b1517883d47f3027000000010000000100000002033b1cac23f4",
    "5cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f30270101000000",
    "000000000001010223702a648232f2d00713de9289753c2fbd4c4efa7e1e3390",
    "5e3723a412b20aea020100000000000000000101020000000000000000000000",
    "000000000000000000000000000000000000000000000000000100000001421b",
    "e508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb0101",
    "00000001",
);
/// Spec 25 Vector 41's preimage digest D.
pub const V41_DIGEST: &str = "c339ba3c070fc055d1d5818108d2d246097338f745991112a2a170e6d7845e08";
/// Spec 25 Vector 41's identifier.
pub const V41_IDENTIFIER: &str = "ebc1e8772eea5bd4c8c6e7a6f4e741f1e944a585fd40f9bae2e14749355c7e1f";
/// Spec 25 Vector 41's routing id, `SHA-256("scp:did:" || identifier)`.
pub const V41_ROUTING_DID: &str =
    "94eb996a4f3a053fe478587b4e2360352f1151a0698e660e1287953aeb57a34a";
/// Spec 25 Vector 41's service-record routing id, `"scp:svc:"`, which is
/// Vector 48's address.
pub const V41_ROUTING_SVC: &str =
    "c8ca542aacb0f03d558db14b461bf9f529814da927bf034c1330f3fa8c0b86c6";
/// Spec 25 Vector 48's address, `SHA-256("scp:svc:" || identifier)`.
pub const V48_ADDRESS: &str = "c8ca542aacb0f03d558db14b461bf9f529814da927bf034c1330f3fa8c0b86c6";
/// Spec 25 Vector 48's identifier, which is Vector 41's.
pub const V48_IDENTIFIER: &str = "ebc1e8772eea5bd4c8c6e7a6f4e741f1e944a585fd40f9bae2e14749355c7e1f";

/// Spec 25 Vector 41's root-set member 0.
pub const V41_ROOT: &str = "033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027";
/// Spec 25 Vector 47b's point, §25.2's secondary key: Vector 41's `#active`
/// key.
pub const V41_ACTIVE: &str = "0223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aea";

/// Spec 25 Vector 41's raw-form indexed signature over D (64 bytes).
pub const V41_SIGNATURE: &str = concat!(
    "8d5c42a8f3082785c0edf45ab32a83281a6aab252cbad008388a6ea7bf52da05",
    "35819066579126c5f4f369fbbe38e8c1a7be35abc913219e517265455a0e9f59",
);

/// Spec 25 Vector 42's preimage (324 bytes): Vector 41's with form `0x02`.
pub const V42_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a010000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000100",
    "00000001020000000000000001033b1cac23f45cf1cdfdf0b32f8f777b99166c",
    "1b69649c2295b1517883d47f3027000000010000000100000002033b1cac23f4",
    "5cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f30270101000000",
    "000000000001010223702a648232f2d00713de9289753c2fbd4c4efa7e1e3390",
    "5e3723a412b20aea020100000000000000000101020000000000000000000000",
    "000000000000000000000000000000000000000000000000000100000001421b",
    "e508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb0101",
    "00000001",
);
/// Spec 25 Vector 42's preimage digest D.
pub const V42_DIGEST: &str = "bddbda8dc903dd5a11a9db956b04a74c0d5bc6ad1ad7f6b6c4ff1ada88479621";
/// Spec 25 Vector 42's identifier.
pub const V42_IDENTIFIER: &str = "e87a6e5cfe776c9337f22cb176f52e1a74839e52fd4591c297de4f533ad1205a";
/// Spec 25 Vector 42's challenge bytes, `"SCP-KEY-EVENT-V1:" || D` (49 bytes).
pub const V42_CHALLENGE_BYTES: &str = concat!(
    "5343502d4b45592d4556454e542d56313abddbda8dc903dd5a11a9db956b04a7",
    "4c0d5bc6ad1ad7f6b6c4ff1ada88479621",
);
/// Spec 25 Vector 42's challenge, unpadded base64url as clientDataJSON
/// carries it.
pub const V42_CHALLENGE: &str =
    "U0NQLUtFWS1FVkVOVC1WMTq929qNyQPdWhGp25VrBKdMDVvGrRrX9rbE_xraiEeWIQ";
/// Spec 25 Vector 42's authenticatorData (37 bytes): rpIdHash, flags 0x05,
/// signCount 0.
pub const V42_AUTHENTICATOR_DATA: &str = concat!(
    "aee39d05bf6e1cbe288aedd7ead156f1d67399382d7a110e8f6c495d11689d76",
    "0500000000",
);
/// Spec 25 Vector 42's clientDataJSON (155 bytes), as its printed text.
pub const V42_CLIENT_DATA_JSON: &str = concat!(
    r#"{"type":"webauthn.get","challenge":"#,
    r#""U0NQLUtFWS1FVkVOVC1WMTq929qNyQPdWhGp25VrBKdMDVvGrRrX9rbE_xraiEeWIQ","#,
    r#""origin":"https://ctx.network","crossOrigin":false}"#,
);
/// Spec 25 Vector 42's clientDataJSON bytes, as printed in hex.
pub const V42_CLIENT_DATA_JSON_HEX: &str = concat!(
    "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e67",
    "65223a2255304e514c55744657533146566b564f564331574d5471393239714e",
    "795150645768477032355672424b644d4456764772527258397262455f787261",
    "694565574951222c226f726967696e223a2268747470733a2f2f6374782e6e65",
    "74776f726b222c2263726f73734f726967696e223a66616c73657d",
);
/// Spec 25 Vector 42's `SHA-256(clientDataJSON)`.
pub const V42_CLIENT_DATA_HASH: &str =
    "954673a88759289561e0e9152c64aed1666233e25961ada15be51a397e0594fe";
/// Spec 25 Vector 42's relying-party identifier, whose SHA-256 is the
/// `rpIdHash` that opens its authenticatorData.
pub const V42_RP_ID: &str = "ctx.network";
/// Spec 25 Vector 42's signed message (69 bytes),
/// `authenticatorData || SHA-256(clientDataJSON)`.
pub const V42_SIGNED_MESSAGE: &str = concat!(
    "aee39d05bf6e1cbe288aedd7ead156f1d67399382d7a110e8f6c495d11689d76",
    "0500000000954673a88759289561e0e9152c64aed1666233e25961ada15be51a",
    "397e0594fe",
);
/// Spec 25 Vector 42's ECDSA message digest,
/// `SHA-256(authenticatorData || SHA-256(clientDataJSON))`.
pub const V42_SIGNED_DIGEST: &str =
    "afd3f466546cddcfbf34deff180070f3a12436e2b31bf18f5752f17d6758f074";
/// Spec 25 Vector 42's 64-byte low-s signature.
pub const V42_SIGNATURE: &str = concat!(
    "f3741ea8d610913ac86871f7fb17fb5b7cae2b637ca628306d9685133aa46314",
    "3c6821b6b93f2423b675494314d353d2cc7541f6c59c1aa0622145880b2530b5",
);
/// Spec 25 Vector 42's assertion-form indexed signature (264 bytes).
pub const V42_INDEXED_SIGNATURE: &str = concat!(
    "00000025aee39d05bf6e1cbe288aedd7ead156f1d67399382d7a110e8f6c495d",
    "11689d7605000000000000009b7b2274797065223a22776562617574686e2e67",
    "6574222c226368616c6c656e6765223a2255304e514c55744657533146566b56",
    "4f564331574d5471393239714e795150645768477032355672424b644d445676",
    "4772527258397262455f787261694565574951222c226f726967696e223a2268",
    "747470733a2f2f6374782e6e6574776f726b222c2263726f73734f726967696e",
    "223a66616c73657df3741ea8d610913ac86871f7fb17fb5b7cae2b637ca62830",
    "6d9685133aa463143c6821b6b93f2423b675494314d353d2cc7541f6c59c1aa0",
    "622145880b2530b5",
);

/// Spec 25 Vector 47a's point, §25.2's tertiary key.
pub const V47A_POINT: &str = "026fc6523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a670";
/// Spec 25 Vector 47a's commitment.
pub const V47A_COMMITMENT: &str =
    "421be508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb";
/// Spec 25 Vector 47b's point, §25.2's secondary key.
pub const V47B_POINT: &str = "0223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aea";
/// Spec 25 Vector 47b's commitment.
pub const V47B_COMMITMENT: &str =
    "6ae81c4de7106cbed412d5061d235b5d41f648e69e8be1077224cbafd5a6cfcc";

/// Spec 25 Vector 50's new `#active` key, which its `KeyState` installs.
pub const V50_ACTIVE: &str = "03735562d55f046d492378b4befda62446f1ee5cc38e75e707a10965d1a4527236";
/// Spec 25 Vector 50's preimage (325 bytes, separator included).
pub const V50_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a02ebc1e8772eea5bd4c8c6e7a6f4e7",
    "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
    "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08000000000100",
    "000000010100000000000000000000000100000003033b1cac23f45cf1cdfdf0",
    "b32f8f777b99166c1b69649c2295b1517883d47f302701010000000000000000",
    "010103735562d55f046d492378b4befda62446f1ee5cc38e75e707a10965d1a4",
    "5272360201000000000000000001010223702a648232f2d00713de9289753c2f",
    "bd4c4efa7e1e33905e3723a412b20aea02020000000000000000010102000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "01caf80a0c2332b8a2e1454c355f84142f34d24e92b45db3c0948d90adbd7624",
    "8800000000",
);
/// Spec 25 Vector 50's sealed event digest.
pub const V50_SEALED_DIGEST: &str =
    "1c7f9fb5d17d8773900e072f0fea733baf4fc5e2ce240107df69072646e775a2";
/// Spec 25 Vector 50's key-event seal.
pub const V50_SEAL: &str = "caf80a0c2332b8a2e1454c355f84142f34d24e92b45db3c0948d90adbd762488";
/// Spec 25 Vector 50's preimage digest.
pub const V50_DIGEST: &str = "57b6749b7ac3d82303b6bbd246428f7940b9d8fa1313b67ccca095c3b80a8612";
/// Spec 25 Vector 50's raw-form indexed signature, by Vector 41's root
/// member 0.
pub const V50_SIGNATURE: &str = concat!(
    "ebdfe6b86a66e18e03e9b9e95939a6af37520df2c64c7151357d8c48538f9148",
    "74afaea7c871530b5622ce7f5a07a36fcc019c6a23365c3f455afbcbc6286673",
);

/// Spec 25 Vector 114's preimage (436 bytes, separator included): Vector
/// 50's event over Vector 41's snapshot with Vector 109's two host keys
/// listed `Current` in the `Host` role, each beside Vector 111's host
/// wrapping key.
pub const V114_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a02ebc1e8772eea5bd4c8c6e7a6f4e7",
    "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
    "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08000000000100",
    "000000010100000000000000000000000100000004033b1cac23f45cf1cdfdf0",
    "b32f8f777b99166c1b69649c2295b1517883d47f302701010000000000000000",
    "01010223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412",
    "b20aea02010000000000000000010103c68778428c14523e6b1ee0a0e46dfb30",
    "97cbcb385e485ce12908de822877d25e03010000000000000000010103fdeba7",
    "9445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d603ccb2",
    "36e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c90301",
    "00000000000000000101026a67d189fe170b3b647b4102d77cddcafeacd1a3f5",
    "6b8a24f6a3297c8966e55b020000000000000000000000000000000000000000",
    "00000000000000000000000000000001caf80a0c2332b8a2e1454c355f84142f",
    "34d24e92b45db3c0948d90adbd76248800000000",
);
/// Spec 25 Vector 114's preimage digest.
pub const V114_DIGEST: &str = "9bcad22894e8c0aae0d5e2061ab6555789ae2030a90ea2ea3f9902eb88b3bf29";
/// Spec 25 Vector 114's raw-form indexed signature, by Vector 41's root
/// member 0.
pub const V114_SIGNATURE: &str = concat!(
    "d644ad2ee22e236b9d7de30c5bec98e5dc59b8220842d12703e950f9bab10b56",
    "0c32d74ff2ffca8caba2cedd3b3d9f215ba7c2e64a0779479e9fedc1c32fe807",
);
/// Spec 25 Vector 114's admin host key (Vector 109's).
pub const V114_HOST_ADMIN: &str =
    "03c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e";
/// Spec 25 Vector 114's admin host wrapping key (Vector 111's).
pub const V114_HOST_WRAP_ADMIN: &str =
    "03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d6";
/// Spec 25 Vector 114's member host key (Vector 109's).
pub const V114_HOST_MEMBER: &str =
    "03ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9";
/// Spec 25 Vector 114's member host wrapping key (Vector 111's).
pub const V114_HOST_WRAP_MEMBER: &str =
    "026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b";

/// Spec 25 Vector 51's nine keys in table order: root members 0 to 7, then
/// `#active`. Entry `i` carries custody byte `i + 1`.
pub const V51_KEYS: [&str; 9] = [
    "02b86554ca49a9bb429e555454b0e81c69242defbed440f7dde65e3fd8aabdf33d",
    "02f0c2c400b1a26dc597eba50c752ba083ee6f3add7cdbf8049e3024b6c3851e87",
    "02c3d4e2a5c319b9869bef14077411afe34743396ee96376b9e07ce907eceb428b",
    "0278210550385ce3b0449d868909adf411a9531e886d4909063453347d58c2f437",
    "028669c107174e5219e9a66b15c6d2805610135b853eafad7e0c6f513d4f4b02b7",
    "03849d444571033da6292bc75f5561eeed6fc4ee8787400ac6ce9daed756203614",
    "03b8d687792d2f1ccbe5cca25609a949fa39ef2c3c2b50c48aeb0ee954c2b96635",
    "026656dfeb9ed86ebd1e0b2740d52e9a8f4d69fef61d4157f254dce2fbcd3d2144",
    "02db931079de36ba5f17d6450a9e26378b05fc89704c32e6f9bc2ea14597fee282",
];
/// Spec 25 Vector 51's pre-rotation key.
pub const V51_PREROTATION: &str =
    "03f559598152c9e3b313ce1f8c4c606ba94de210265c85490239af871bbadfd52c";
/// Spec 25 Vector 51's rotated `#active` key, which its `KeyState` installs.
pub const V51_NEXT_ACTIVE: &str =
    "034dc2de000c5168d8edc6ecea70b3dccfc5a7607dbc7cb7a96810b9a58b336dbd";
/// Spec 25 Vector 51's inception preimage (870 bytes, separator included).
pub const V51_INCEPTION_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a010000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000100",
    "0000000101000000000000000802b86554ca49a9bb429e555454b0e81c69242d",
    "efbed440f7dde65e3fd8aabdf33d02f0c2c400b1a26dc597eba50c752ba083ee",
    "6f3add7cdbf8049e3024b6c3851e8702c3d4e2a5c319b9869bef14077411afe3",
    "4743396ee96376b9e07ce907eceb428b0278210550385ce3b0449d868909adf4",
    "11a9531e886d4909063453347d58c2f437028669c107174e5219e9a66b15c6d2",
    "805610135b853eafad7e0c6f513d4f4b02b703849d444571033da6292bc75f55",
    "61eeed6fc4ee8787400ac6ce9daed75620361403b8d687792d2f1ccbe5cca256",
    "09a949fa39ef2c3c2b50c48aeb0ee954c2b96635026656dfeb9ed86ebd1e0b27",
    "40d52e9a8f4d69fef61d4157f254dce2fbcd3d21440000000100000001000000",
    "0902b86554ca49a9bb429e555454b0e81c69242defbed440f7dde65e3fd8aabd",
    "f33d01010000000000000000010102f0c2c400b1a26dc597eba50c752ba083ee",
    "6f3add7cdbf8049e3024b6c3851e8701010000000000000000020102c3d4e2a5",
    "c319b9869bef14077411afe34743396ee96376b9e07ce907eceb428b01010000",
    "00000000000003010278210550385ce3b0449d868909adf411a9531e886d4909",
    "063453347d58c2f437010100000000000000000401028669c107174e5219e9a6",
    "6b15c6d2805610135b853eafad7e0c6f513d4f4b02b701010000000000000000",
    "050103849d444571033da6292bc75f5561eeed6fc4ee8787400ac6ce9daed756",
    "20361401010000000000000000060103b8d687792d2f1ccbe5cca25609a949fa",
    "39ef2c3c2b50c48aeb0ee954c2b96635010100000000000000000701026656df",
    "eb9ed86ebd1e0b2740d52e9a8f4d69fef61d4157f254dce2fbcd3d2144010100",
    "00000000000000080102db931079de36ba5f17d6450a9e26378b05fc89704c32",
    "e6f9bc2ea14597fee28202010000000000000000090102000000000000000000",
    "0000000000000000000000000000000000000000000000000000000100000001",
    "6644cc0e3ef3eae7dd1274d305e48fb593acce69ed4e4cefa9c63683174ed0ac",
    "010100000001",
);
/// Spec 25 Vector 51's inception digest.
pub const V51_INCEPTION_DIGEST: &str =
    "adfcbe859765b4b27e5c7668675f5faddc25955c90a45e197b3363800517ce0e";
/// Spec 25 Vector 51's identifier.
pub const V51_IDENTIFIER: &str = "5d3fdf3a3d5321c3c46174053754e3671819d1904ce045c53e8d17d5fc0b6fff";
/// Spec 25 Vector 51's routing id.
pub const V51_ROUTING_DID: &str =
    "050115cd02ad436a43c13bab597480de6519bf3ea7395ce3617ab6b87c8be8fc";
/// Spec 25 Vector 51's preimage (608 bytes, separator included).
pub const V51_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a025d3fdf3a3d5321c3c46174053754",
    "e3671819d1904ce045c53e8d17d5fc0b6fff0000000000000001adfcbe859765",
    "b4b27e5c7668675f5faddc25955c90a45e197b3363800517ce0e000000000100",
    "00000001010000000000000000000000010000000a02b86554ca49a9bb429e55",
    "5454b0e81c69242defbed440f7dde65e3fd8aabdf33d01010000000000000000",
    "010102f0c2c400b1a26dc597eba50c752ba083ee6f3add7cdbf8049e3024b6c3",
    "851e8701010000000000000000020102c3d4e2a5c319b9869bef14077411afe3",
    "4743396ee96376b9e07ce907eceb428b01010000000000000000030102782105",
    "50385ce3b0449d868909adf411a9531e886d4909063453347d58c2f437010100",
    "000000000000000401028669c107174e5219e9a66b15c6d2805610135b853eaf",
    "ad7e0c6f513d4f4b02b701010000000000000000050103849d444571033da629",
    "2bc75f5561eeed6fc4ee8787400ac6ce9daed756203614010100000000000000",
    "00060103b8d687792d2f1ccbe5cca25609a949fa39ef2c3c2b50c48aeb0ee954",
    "c2b96635010100000000000000000701026656dfeb9ed86ebd1e0b2740d52e9a",
    "8f4d69fef61d4157f254dce2fbcd3d2144010100000000000000000801034dc2",
    "de000c5168d8edc6ecea70b3dccfc5a7607dbc7cb7a96810b9a58b336dbd0201",
    "0000000000000000090102db931079de36ba5f17d6450a9e26378b05fc89704c",
    "32e6f9bc2ea14597fee282020200000000000000000901020000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
);
/// Spec 25 Vector 51's preimage digest.
pub const V51_DIGEST: &str = "8a363be926b70756dd8175cce51580db888e00a75666ec53c5b2b67c521ae226";
/// Spec 25 Vector 51's `KeyState` raw-form indexed signature.
pub const V51_SIGNATURE: &str = concat!(
    "c5b370911b378937e14552c11c7e01f1204fdc4a4fb750c4fe6f87d988ca71d6",
    "6a3481fd9add96215603d226ad8cb07b88dd208a9e1efd076c25f3197380b8f3",
);

/// Spec 25 Vector 51's inception signature: root member 0, raw form, over
/// the inception digest.
pub const V51_INCEPTION_SIGNATURE: &str = concat!(
    "f2d571fa56405cbe5ef24c0a42d03edb9b51aec4aa68f3721a575f7b2ca3e512",
    "1f058caf3d39bc65944ce2c8366f97e120aa673cb04205993dbf93c1efb132a9",
);

/// Spec 25 Vector 68's preimage (161 bytes): Vector 53's rollover with
/// field 12 the one byte `0x00`.
pub const V68_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a03ebc1e8772eea5bd4c8c6e7a6f4e7",
    "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
    "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08000000000100",
    "00000001000000000101000000010100000001026fc6523b7b1e22ff3fbce874",
    "0cfbb7cbc816501864bf40f683db69c860d1a670000000000000000000000000",
    "00",
);
/// Spec 25 Vector 68's preimage digest.
pub const V68_DIGEST: &str = "d93c6225f2f078a1d83d511e4f274b8d7339f08fc81b67064967192fd89920df";
/// Spec 25 Vector 68's reveal signature, by the revealed key.
pub const V68_REVEAL_SIGNATURE: &str = concat!(
    "be2fb618e5b9cf5afdbb5304a5d15bc387820dcbe1077463e4afbaf4b7468466",
    "422f840334cb2958638c448747f349e8691e5dfdd165d11e3e34fb798894cbc5",
);
/// Spec 25 Vector 68's standing-root signature, by Vector 41's root member 0.
pub const V68_ROOT_SIGNATURE: &str = concat!(
    "4eb5109e3dfde3c6e39b33d73a5a75003f93d11a282a9ecb4c4d0a7afc679e91",
    "06d6fa1ac35c3abe09923ed3854c44a26386fde31324090ee99bd212a6bac2e3",
);

/// Spec 25 Vector 69's preimage (293 bytes).
pub const V69_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a02ebc1e8772eea5bd4c8c6e7a6f4e7",
    "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
    "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08000000000100",
    "000000010100000000000000000000000100000003033b1cac23f45cf1cdfdf0",
    "b32f8f777b99166c1b69649c2295b1517883d47f302701010000000000000000",
    "010103111dadf2081befb113b3e43ce763df7d1c34b64f01778fb108087894ac",
    "ae761c0201000000000000000001010223702a648232f2d00713de9289753c2f",
    "bd4c4efa7e1e33905e3723a412b20aea02040000000000000001010102000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000",
);
/// Spec 25 Vector 69's preimage digest.
pub const V69_DIGEST: &str = "016f858deec84336cfc39009a5d6657615aed581b71f1ceedec97e567961a465";
/// Spec 25 Vector 69's installed `#active` key.
pub const V69_ACTIVE: &str = "03111dadf2081befb113b3e43ce763df7d1c34b64f01778fb108087894acae761c";
/// Spec 25 Vector 69's root signature, by Vector 41's root member 0.
pub const V69_ROOT_SIGNATURE: &str = concat!(
    "62915cb894ecd2ce91e6012d99eb314be6a1cf39f2615089d2caf0d0feb12ed4",
    "1c2dde3bc7f07bc943467982d68cf0c9521f49257e30ce89c4eec29bc64def21",
);

/// Spec 25 Vector 53's preimage (203 bytes): a `CommitmentRollover` on
/// Vector 41 with a reveal group and a standing-root group.
pub const V53_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a03ebc1e8772eea5bd4c8c6e7a6f4e7",
    "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
    "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08000000000100",
    "00000001000000000101000000010100000001026fc6523b7b1e22ff3fbce874",
    "0cfbb7cbc816501864bf40f683db69c860d1a670000000000000000000000000",
    "0100000001bf945a74e57e4b861cdba9a78df32004adc443e983e957b9aa9749",
    "ade24be4bd010100000001",
);
/// Spec 25 Vector 53's preimage digest.
pub const V53_DIGEST: &str = "ef16305eec79190d222190053ce048cc5f004e94bba8485d3aa513f08ff7e82e";
/// Spec 25 Vector 53's signature field (128 bytes): the reveal group's
/// signature, then the standing-root group's.
pub const V53_SIGNATURE_FIELD: &str = concat!(
    "4fda49685512e50f027dcca8426c9c78d8f73d3d624fc83a4eb3417ed1a0c48b",
    "75b455318897dcbb100c74729cabde09988bcd9978c02021228f964cffd0d87e",
    "604699d1f84362d750b02e5a6c397d567c6ba19ed251a0891c1c165fb48fad75",
    "6974d72d978908245d619355f7764924d5758c1048142b2a6c6568756aa75d98",
);

/// Spec 25 Vector 54's preimage (467 bytes): a `RootRecovery{CoSigns}` on
/// Vector 41 with the reveal, K′ and standing-root groups.
pub const V54_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a04ebc1e8772eea5bd4c8c6e7a6f4e7",
    "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
    "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08010000000100",
    "0000000100000000010000000001010000000101000000010100000001026fc6",
    "523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a6700000",
    "0001034c3e84e8da62f05b0a280d5a0426e24bde13c6fa023c567333bece3bc1",
    "497c53000000010000000100000004034c3e84e8da62f05b0a280d5a0426e24b",
    "de13c6fa023c567333bece3bc1497c53010100000000000000000101026188be",
    "77992cb98024f995da162f844f534e4a7f8fca8dc7b1d0cb4b54ce4c64020100",
    "000000000000000101033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c",
    "2295b1517883d47f30270102000000000000000001010223702a648232f2d007",
    "13de9289753c2fbd4c4efa7e1e33905e3723a412b20aea020200000000000000",
    "0001010200000000000000000000000000000000000000000000000000000000",
    "0000000000000000010000000141def207e7438655edf2766aa2fe0c96ef5f89",
    "8233fb5ba16c56a3f7765aa8bd010100000001",
);
/// Spec 25 Vector 54's preimage digest.
pub const V54_DIGEST: &str = "1435293a636258f073fef1d099fc93579bc35590692410007cdebce8a21a32aa";
/// Spec 25 Vector 54's signature field (192 bytes): the reveal, K′ and
/// standing-root groups' signatures in that order.
pub const V54_SIGNATURE_FIELD: &str = concat!(
    "5f9fa7fae82dfbfce83ff79e0aa55515825f95b934be3e8116b0ceffe9b8a00c",
    "60687affb344e491604c5c7c3c9cbb0525b4968a02098b6cb6067712553c26b8",
    "091d998f4779e52e2b80803dd6539a150aabb3919146fcef6f758badecf32fa6",
    "0f825eb890fd326acc65a4d7e1ad5b58762b8ac930e0dd9ff4c3135fb9b8094e",
    "9853f4b6fc7575984c18e4d7b8e803137c596476351abd737595774fc479949a",
    "61c4abb2b5cd9c9c195aab49a109b479bb94818122d429b579a0f7ab945203ae",
);

/// Spec 25 Vector 55's preimage (457 bytes): a `RootRecovery{Lost}` on
/// Vector 41 with the reveal and K′ groups.
pub const V55_PREIMAGE: &str = concat!(
    "5343502d4b454c2d4556454e542d56313a04ebc1e8772eea5bd4c8c6e7a6f4e7",
    "41f1e944a585fd40f9bae2e14749355c7e1f0000000000000001c339ba3c070f",
    "c055d1d5818108d2d246097338f745991112a2a170e6d7845e08020000000100",
    "00000001000000000101000000010100000001026fc6523b7b1e22ff3fbce874",
    "0cfbb7cbc816501864bf40f683db69c860d1a67000000001026bf1355bb40ab8",
    "6b1f3d2e776e08da67e754a5dfeeb706b67d7483d09451c4ce00000001000000",
    "0100000004026bf1355bb40ab86b1f3d2e776e08da67e754a5dfeeb706b67d74",
    "83d09451c4ce01010000000000000000010103b7fe460356f0d94ff2bb085ed1",
    "6157ae327b7769f2823ca829077110f05fb4a502010000000000000000010103",
    "3b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027",
    "0102000000000000000001010223702a648232f2d00713de9289753c2fbd4c4e",
    "fa7e1e33905e3723a412b20aea02020000000000000000010102000000000000",
    "0000000000000000000000000000000000000000000000000000000000000100",
    "000001cb05862aec3a89bd73c5e2d10a61d6483d945c72036bdf62dd880a9ff7",
    "d4d6f0010100000001",
);
/// Spec 25 Vector 55's preimage digest.
pub const V55_DIGEST: &str = "02bdc9202642a73df918210f8236c7609cbe0ffd2b1f909ba14d4e2ca3db69ad";
/// Spec 25 Vector 55's signature field (128 bytes): the reveal and K′
/// groups' signatures in that order.
pub const V55_SIGNATURE_FIELD: &str = concat!(
    "9a4a671c018b358aaa38ed03679599a92742c2ffeec6cb80f424aa13fce42f2d",
    "28ac61a8ca9508812ab4ed13df39f771899b4ccc39da65adfa12c2d5ea80465f",
    "a50bb861091e32b49a4ab915f92ffa4e31ebb3005d43512ec91009beb3c37d08",
    "05d20bb0c46e4550264e24080515691d128cafe9f42429c2cce43bd63a2aec38",
);

/// The 17-byte `"SCP-KEL-EVENT-V1:"` separator every signed preimage
/// begins with.
pub const SEPARATOR_LEN: usize = 17;

pub fn bytes(hex_text: &str) -> Result<Vec<u8>, hex::FromHexError> {
    hex::decode(hex_text)
}

pub fn array<const N: usize>(hex_text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    Ok(<[u8; N]>::try_from(hex::decode(hex_text)?.as_slice())?)
}

/// One §9.10.12 event unit: `BE32(len)` over a spec 25 signed preimage,
/// the preimage, then the signature field.
pub fn event_unit(
    preimage_hex: &str,
    signature_field_hex: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let preimage = bytes(preimage_hex)?;
    let mut unit = u32::try_from(preimage.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&preimage);
    unit.extend_from_slice(&bytes(signature_field_hex)?);
    Ok(unit)
}

/// The unit at offset 0 of `value`, which must have passed step 4.
pub fn read_unit(value: &[u8]) -> Result<ReadUnit, Box<dyn std::error::Error>> {
    match decode_event(value, 0) {
        EventUnit::Read(read) => Ok(*read),
        stopped => Err(format!("the unit stopped before its walk: {stopped:?}").into()),
    }
}

/// Asserts that `decode_event` reads a spec 25 event's unit whole, with
/// every stage succeeding: the raw preimage is the printed bytes and its
/// digest the printed digest, the walk consumed the whole unit, each walked
/// signature is by its signer's index in its signer's form and re-encodes
/// to the printed signature field, the body re-encodes to the printed
/// bytes, and the header agrees with the body. Returns the decoded
/// preimage.
pub fn assert_event_round_trip(
    preimage_hex: &str,
    digest_hex: &str,
    signature_field_hex: &str,
) -> Result<EventPreimage, Box<dyn std::error::Error>> {
    let unit = event_unit(preimage_hex, signature_field_hex)?;
    let printed = bytes(preimage_hex)?;
    let read = read_unit(&unit)?;
    assert_eq!(read.raw().signed_preimage(), printed.as_slice());
    assert_eq!(read.raw().event_digest(), array::<32>(digest_hex)?);
    let field = read.signature_field().map_err(Clone::clone)?;
    assert_eq!(field.consumed(), unit.len());
    let preimage = read.preimage().map_err(Clone::clone)?;
    assert_eq!(
        encode_preimage(preimage)?.signed_preimage(),
        printed.as_slice()
    );

    let header = read.header();
    assert_eq!(header.kind(), preimage.kind);
    assert_eq!(header.identifier_field(), preimage.identifier);
    assert_eq!(header.sequence(), preimage.sequence);
    assert_eq!(header.predecessor_digest(), &preimage.predecessor_digest);
    assert_eq!(header.standing_root(), preimage.standing_root);
    assert_eq!(header.groups().len(), preimage.signer_groups.len());
    let walked_groups = read.walked_groups().map_err(Clone::clone)?;
    assert_eq!(walked_groups.len(), header.groups().len());
    let mut walked = Vec::new();
    for ((group, signer_group), walked_group) in header
        .groups()
        .iter()
        .zip(&preimage.signer_groups)
        .zip(walked_groups)
    {
        let indices: Vec<u8> = group.signers().iter().map(NamedSigner::index).collect();
        let forms: Vec<SignatureForm> = group.signers().iter().map(NamedSigner::form).collect();
        assert_eq!(indices, signer_group.indices);
        assert_eq!(forms, signer_group.forms);
        assert_eq!(walked_group.group(), group);
        assert_eq!(walked_group.signatures().len(), group.signers().len());
        for (signature, signer) in walked_group.signatures().iter().zip(group.signers()) {
            assert_eq!(signature.index(), signer.index());
            assert_eq!(signature.signature().form(), signer.form());
            walked.extend_from_slice(&signature.signature().to_bytes());
        }
    }
    assert_eq!(walked, bytes(signature_field_hex)?);
    Ok(preimage.clone())
}

pub fn identifier(hex_text: &str) -> Result<Identifier, Box<dyn std::error::Error>> {
    Ok(Identifier::from_bytes(array(hex_text)?))
}

/// A spec 25 preimage's field bytes: the printed bytes after the separator.
pub fn fields(preimage_hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let printed = bytes(preimage_hex)?;
    Ok(printed
        .get(SEPARATOR_LEN..)
        .ok_or("preimage shorter than its separator")?
        .to_vec())
}

/// Asserts a preimage's signed bytes, field bytes and digest against a spec
/// 25 vector, and that the printed field bytes decode back to the preimage
/// with the same signed bytes and digest.
pub fn assert_vector(preimage: &EventPreimage, printed_hex: &str, digest_hex: &str) -> TestResult {
    let printed = bytes(printed_hex)?;
    let field_bytes = fields(printed_hex)?;
    let digest = array::<32>(digest_hex)?;
    let encoded = encode_preimage(preimage)?;
    assert_eq!(encoded.signed_preimage(), printed.as_slice());
    assert_eq!(encoded.fields(), field_bytes.as_slice());
    assert_eq!(encoded.event_digest(), digest);
    let decoded = decode_preimage(&field_bytes)?;
    assert_eq!(decoded.preimage(), preimage);
    assert_eq!(decoded.signed_preimage(), printed.as_slice());
    assert_eq!(decoded.event_digest(), digest);
    Ok(())
}

/// Verifies a spec 25 raw-form indexed signature with the §9.5.1 strict
/// verifier.
pub fn assert_signature(key_hex: &str, digest_hex: &str, signature_hex: &str) -> TestResult {
    let key = P256PublicKey::from_sec1(&bytes(key_hex)?)?;
    verify_prehash_strict(&key, &array(digest_hex)?, &bytes(signature_hex)?)?;
    Ok(())
}

const fn current(key: [u8; 33], role: EntryRole, custody_type: CustodyType) -> KeyEntry {
    KeyEntry {
        key,
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type,
        key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
    }
}

fn raw_root_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        forms: vec![SignatureForm::Raw],
    }
}

/// Vector 41's key-state snapshot: root member 0 and `#active`, both
/// `Passkey`, undelegated.
pub fn v41_snapshot() -> Result<KeyStateSnapshot, Box<dyn std::error::Error>> {
    Ok(KeyStateSnapshot {
        root_threshold: 1,
        keys: vec![
            current(
                array(V41_ROOT)?,
                EntryRole::RootMember,
                CustodyType::Passkey,
            ),
            current(array(V41_ACTIVE)?, EntryRole::Active, CustodyType::Passkey),
        ],
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    })
}

/// Vector 41 (form `Raw`) or Vector 42 (form `WebAuthnAssertion`).
pub fn v41_inception(form: SignatureForm) -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::inception(InceptionFields {
        root_group: SignerGroup {
            indices: vec![0],
            forms: vec![form],
        },
        key_state: v41_snapshot()?,
        continuation: Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![CommitmentEntry {
                commitment: array(V47A_COMMITMENT)?,
                custody_type: CustodyType::Passkey,
                key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
            }],
            next_threshold: 1,
        }),
    }))
}

/// Vector 50's or Vector 114's event: Vector 41's identity at sequence 1,
/// root-signed, with one seal, over `snapshot`.
fn v50_event(snapshot: KeyStateSnapshot) -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::key_state(KeyStateFields {
        identifier: identifier(V41_IDENTIFIER)?,
        sequence: 1,
        predecessor_digest: array(V41_DIGEST)?,
        root_group: raw_root_group(),
        key_state: snapshot,
        seals: vec![array(V50_SEAL)?],
    }))
}

/// Vector 50: rotates `#active` to [`V50_ACTIVE`] and lists Vector 41's
/// `#active` `Superseded` after it.
pub fn v50_key_state() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    let mut snapshot = v41_snapshot()?;
    let old_active = snapshot.keys.pop().ok_or("Vector 41 lists #active")?;
    snapshot.keys.push(current(
        array(V50_ACTIVE)?,
        EntryRole::Active,
        CustodyType::Passkey,
    ));
    snapshot.keys.push(KeyEntry {
        condition: KeyCondition::Superseded,
        ..old_active
    });
    v50_event(snapshot)
}

/// Vector 114: Vector 50's event over Vector 41's snapshot with the admin
/// and the member host keys installed `Current` after its root member and
/// `#active`.
pub fn v114_key_state() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    let mut snapshot = v41_snapshot()?;
    for (key, wrap) in [
        (V114_HOST_ADMIN, V114_HOST_WRAP_ADMIN),
        (V114_HOST_MEMBER, V114_HOST_WRAP_MEMBER),
    ] {
        snapshot.keys.push(current(
            array(key)?,
            EntryRole::Host {
                wrap_key: array(wrap)?,
            },
            CustodyType::Passkey,
        ));
    }
    v50_event(snapshot)
}

const V51_CUSTODY: [CustodyType; 9] = [
    CustodyType::Passkey,
    CustodyType::Fido2Token,
    CustodyType::Hsm,
    CustodyType::SecureEnclave,
    CustodyType::AndroidKeystore,
    CustodyType::EncryptedOfflineBackup,
    CustodyType::ShamirShares,
    CustodyType::PaperBackup,
    CustodyType::Software,
];

/// Vector 51's snapshot: eight root members and `#active`, one per
/// registered custody type. When `rotated`, `#active` is [`V51_NEXT_ACTIVE`]
/// in `Software` custody and the inception's `#active` follows it
/// `Superseded`, as the vector's `KeyState` lists them.
pub fn v51_snapshot(rotated: bool) -> Result<KeyStateSnapshot, Box<dyn std::error::Error>> {
    let mut keys = Vec::new();
    for (index, (key, custody_type)) in V51_KEYS.iter().zip(V51_CUSTODY).enumerate() {
        let role = if index < 8 {
            EntryRole::RootMember
        } else {
            EntryRole::Active
        };
        keys.push(current(array(key)?, role, custody_type));
    }
    if rotated {
        let old_active = keys.pop().ok_or("Vector 51 lists #active")?;
        keys.push(current(
            array(V51_NEXT_ACTIVE)?,
            EntryRole::Active,
            CustodyType::Software,
        ));
        keys.push(KeyEntry {
            condition: KeyCondition::Superseded,
            ..old_active
        });
    }
    Ok(KeyStateSnapshot {
        root_threshold: 1,
        keys,
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    })
}

/// Vector 51's inception, as its text states: the unrotated snapshot, whose
/// eight root members the inception installs 1-of-8, one raw root
/// signature, and one `Passkey` `EcdsaP256Sha256` commitment to the
/// pre-rotation key with next threshold 1.
pub fn v51_inception() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::inception(InceptionFields {
        root_group: raw_root_group(),
        key_state: v51_snapshot(false)?,
        continuation: Continuation::FixesCommitment(FixedCommitment {
            commitments: vec![CommitmentEntry {
                commitment: prerotation_commitment(&array(V51_PREROTATION)?),
                custody_type: CustodyType::Passkey,
                key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
            }],
            next_threshold: 1,
        }),
    }))
}

/// Vector 51's `KeyState` at sequence 1.
pub fn v51_key_state() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::key_state(KeyStateFields {
        identifier: identifier(V51_IDENTIFIER)?,
        sequence: 1,
        predecessor_digest: array(V51_INCEPTION_DIGEST)?,
        root_group: raw_root_group(),
        key_state: v51_snapshot(true)?,
        seals: Vec::new(),
    }))
}

/// Vector 68: an abandoning `CommitmentRollover` at sequence 1 over Vector 41.
pub fn v68_rollover() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::commitment_rollover(
        CommitmentRolloverFields {
            identifier: identifier(V41_IDENTIFIER)?,
            sequence: 1,
            predecessor_digest: array(V41_DIGEST)?,
            reveal_group: raw_root_group(),
            standing_root_group: raw_root_group(),
            revealed_keys: vec![array(V47A_POINT)?],
            continuation: Continuation::Abandons,
        },
    ))
}

/// Vector 69: a `KeyState` at sequence 1 over Vector 41 that keeps the root,
/// installs a new `#active` key, and drops Vector 41's `#active` key as
/// `Compromised{from: 1}`.
pub fn v69_key_state() -> Result<EventPreimage, Box<dyn std::error::Error>> {
    Ok(EventPreimage::key_state(KeyStateFields {
        identifier: identifier(V41_IDENTIFIER)?,
        sequence: 1,
        predecessor_digest: array(V41_DIGEST)?,
        root_group: raw_root_group(),
        key_state: KeyStateSnapshot {
            root_threshold: 1,
            keys: vec![
                current(
                    array(V41_ROOT)?,
                    EntryRole::RootMember,
                    CustodyType::Passkey,
                ),
                current(array(V69_ACTIVE)?, EntryRole::Active, CustodyType::Passkey),
                KeyEntry {
                    condition: KeyCondition::Compromised,
                    compromised_from: 1,
                    ..current(array(V41_ACTIVE)?, EntryRole::Active, CustodyType::Passkey)
                },
            ],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        },
        seals: Vec::new(),
    }))
}
