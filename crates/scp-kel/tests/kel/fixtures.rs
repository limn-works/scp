//! Helpers shared by the scp-kel integration tests and the crate's rank
//! tests: a unit reader, and the round-trip assertion over a
//! decoded event unit (`09-security-model.md` §9.7.4.2).

use scp_crypto::key_id::SigningAlgorithm;
use scp_kel::{EventPreimage, EventUnit, NamedSigner, ReadUnit, decode_event, encode_preimage};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The 17-byte `"SCP-KEL-EVENT-V1:"` separator every signed preimage
/// begins with.
pub const SEPARATOR_LEN: usize = 17;

/// The unit at offset 0 of `value`, which must have passed step 4.
pub fn read_unit(value: &[u8]) -> Result<ReadUnit, Box<dyn std::error::Error>> {
    match decode_event(value, 0) {
        EventUnit::Read(read) => Ok(*read),
        stopped => Err(format!("the unit stopped before its walk: {stopped:?}").into()),
    }
}

/// Asserts that `decode_event` reads `unit` whole, with every stage
/// succeeding: the raw preimage is `signed` and its digest `digest`, the
/// walk consumed the whole unit, each walked signature is by its signer's
/// index under its signer's algorithm and re-encodes to the unit's signature
/// field, the body re-encodes to `signed`, and the header agrees with the
/// body. Returns the decoded preimage.
pub fn assert_event_round_trip(
    unit: &[u8],
    signed: &[u8],
    digest: &[u8; 32],
) -> Result<EventPreimage, Box<dyn std::error::Error>> {
    let read = read_unit(unit)?;
    assert_eq!(read.raw().signed_preimage(), signed);
    assert_eq!(read.raw().event_digest(), *digest);
    let field = read.signature_field().map_err(Clone::clone)?;
    assert_eq!(field.consumed(), unit.len());
    let preimage = read.preimage().map_err(Clone::clone)?;
    assert_eq!(encode_preimage(preimage)?.signed_preimage(), signed);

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
        let algorithms: Vec<SigningAlgorithm> =
            group.signers().iter().map(NamedSigner::algorithm).collect();
        assert_eq!(indices, signer_group.indices);
        assert_eq!(algorithms, signer_group.algorithms);
        assert_eq!(walked_group.group(), group);
        assert_eq!(walked_group.signatures().len(), group.signers().len());
        for (signature, signer) in walked_group.signatures().iter().zip(group.signers()) {
            assert_eq!(signature.index(), signer.index());
            assert_eq!(signature.signature().algorithm(), signer.algorithm());
            walked.extend_from_slice(signature.signature().as_bytes());
        }
    }
    let signature_field = unit
        .get(4 + signed.len()..)
        .ok_or("unit shorter than its signed preimage")?;
    assert_eq!(walked, signature_field);
    Ok(preimage.clone())
}

// ---------------------------------------------------------------------------
// Spec 25's post-quantum key-event vectors (`25-test-vectors.md` §25.26,
// §25.28 Vector 47, §25.29, §25.34 Vector 83), as
// `scripts/gen-test-vectors-p256.py` emits them. `tests/kel/vectors.rs`
// asserts each against the encoder, the decoder and chain validation, and
// `scp-client-wasm`'s `kel_cross_target_kat.rs` asserts them on wasm32.
// ---------------------------------------------------------------------------

/// One key event as spec 25 prints it (§25.26, "How an event is printed").
pub struct EventVector {
    /// Fields 1 to 12, hex.
    pub fields_1_12: &'static str,
    /// SHA-256 of field 13, hex, or `None` where field 13 is `BE32(0)`.
    pub field_13_sha256: Option<&'static str>,
    /// The signed preimage's length, separator included.
    pub signed_len: usize,
    /// The preimage digest, hex.
    pub digest: &'static str,
    /// The encoded length §9.18.17 `MAX_EVENT_BYTES` bounds.
    pub encoded_len: u64,
}

/// Vector 41's inception (§25.26).
pub const V41: EventVector = EventVector {
    fields_1_12: concat!(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000001000000000101000000000000000186fd1095",
        "05b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e853471d000000001",
        "000000010000000286fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c",
        "07d5286e853471d00101000000000000000001014c7c185f114050f9113ee86a",
        "3d07158f1d56889a48a1f4e34e83a28f682486cd020100000000000000000101",
        "0200000000000000000000000000000000000000000000000000000000000000",
        "000000000001000000015674923625bca44cd88531473f99f197f910ed998492",
        "8b517566e7b08423d6e1010200000001",
    ),
    field_13_sha256: Some("3307b9afdf11c65affd99e626805a4ec8293e94a1cabf25e380ef6f3cee72b83"),
    signed_len: 5_703,
    digest: "2c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705bb3f2843ff85292955",
    encoded_len: 10_435,
};

/// Vector 41's identifier, `SHA-256("SCP-KEL-ID-V1:" ‖ signed preimage)`.
pub const V41_IDENTIFIER: &str = "7dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c";

/// `SHA-256("scp:did:" ‖ identifier)` over Vector 41's identifier.
pub const V41_ROUTING_DID: &str =
    "12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a";

/// `SHA-256("scp:svc:" ‖ identifier)` over Vector 41's identifier.
pub const V41_ROUTING_SVC: &str =
    "cce082286969ac9500077a76b7faf91c55e636f4288963ac04fd198188f4e433";

/// Vector 50's `KeyState` (§25.26).
pub const V50: EventVector = EventVector {
    fields_1_12: concat!(
        "027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7",
        "4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705",
        "bb3f2843ff852929550000000001000000000101000000000000000000000001",
        "0000000386fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e",
        "853471d001010000000000000000010151ad04a5703a9617d7dd3e919e1fe0a0",
        "c68dd6c5568e52219022196449aa258c0201000000000000000001014c7c185f",
        "114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd02020000",
        "0000000000000101020000000000000000000000000000000000000000000000",
        "00000000000000000000000001caf80a0c2332b8a2e1454c355f84142f34d24e",
        "92b45db3c0948d90adbd76248800000000",
    ),
    field_13_sha256: Some("40cc11b21af83ea915f506783b5919a4536a54a25fe621d5b057e699ee26ade8"),
    signed_len: 3_015,
    digest: "0dfc9bb758c5bedac2432ec37c4c263b0185b0f44e0c60ae7e64d85927d87d15",
    encoded_len: 7_747,
};

/// The event digest Vector 50 seals.
pub const V50_SEALED_DIGEST: &str =
    "1c7f9fb5d17d8773900e072f0fea733baf4fc5e2ce240107df69072646e775a2";

/// Vector 50's key-event seal.
pub const V50_SEAL: &str = "caf80a0c2332b8a2e1454c355f84142f34d24e92b45db3c0948d90adbd762488";

/// Vector 51's inception (§25.26).
pub const V51_INCEPTION: EventVector = EventVector {
    fields_1_12: concat!(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000001000000000101000000000000000870ad7245",
        "dec0ee933aceb9ce8185864a5a383995d6cd2538c37142a6f66c1a6faaf01613",
        "fe1913051c683ec7dfc608e198fbc7521a5ae4b8a8c7404a17c0218cd75892ab",
        "11c08e062998831ac7951bdafc46cb6873ee80bb1d3a36c8798a5bc50f94c8df",
        "f485f57b61038202c3493699bb59486f42e9647678f26dddb5b0a289406a55e5",
        "c45da5a3e4be91e6efc36afc5cb996549cd7c9eb244339d74d412e26d1bc6114",
        "cb84ceabfaad42445befc4aae12f5a2d8c8ab9276d0086001802f66cd7d135be",
        "6fa6bd84ea8ebf75c677fcc107d5f825f9d00097e63513a475e956d5c57182a6",
        "ba76afe6b93c3ac9f3f85d7706caeff3b3e9dbd8a983c15a11bacb0100000001",
        "000000010000000970ad7245dec0ee933aceb9ce8185864a5a383995d6cd2538",
        "c37142a6f66c1a6f010100000000000000000101aaf01613fe1913051c683ec7",
        "dfc608e198fbc7521a5ae4b8a8c7404a17c0218c010100000000000000000201",
        "d75892ab11c08e062998831ac7951bdafc46cb6873ee80bb1d3a36c8798a5bc5",
        "0101000000000000000003010f94c8dff485f57b61038202c3493699bb59486f",
        "42e9647678f26dddb5b0a289010100000000000000000401406a55e5c45da5a3",
        "e4be91e6efc36afc5cb996549cd7c9eb244339d74d412e260101000000000000",
        "00000501d1bc6114cb84ceabfaad42445befc4aae12f5a2d8c8ab9276d008600",
        "1802f66c010100000000000000000601d7d135be6fa6bd84ea8ebf75c677fcc1",
        "07d5f825f9d00097e63513a475e956d5010100000000000000000701c57182a6",
        "ba76afe6b93c3ac9f3f85d7706caeff3b3e9dbd8a983c15a11bacb0101010000",
        "00000000000008019ec13ebc9dcc79452b1004b9512523ba0e363acc4a1a7ccf",
        "6b8ea4952ca9c453020100000000000000000901020000000000000000000000",
        "000000000000000000000000000000000000000000000000000100000001d866",
        "f503faf69f949d15d96efaff7eada63e8bf43fce4efbe691cc0ad8ace9d70102",
        "00000001",
    ),
    field_13_sha256: Some("0cb1081fb8e3dc9b1b2479bc32ff79b33a577e93f5d63f1ba7bfcd874206673c"),
    signed_len: 25_058,
    digest: "677ba9a8feb1620f2271aba239b4e3a4f914a59e1f219e6d71157844d9d4ef3f",
    encoded_len: 29_790,
};

/// Vector 51's identifier.
pub const V51_IDENTIFIER: &str = "da4f3688500682fdfc07c5c6b8cfbe1fd12aab9bedb9a2f7271f94c4ad8a0ad1";

/// `SHA-256("scp:did:" ‖ identifier)` over Vector 51's identifier.
pub const V51_ROUTING_DID: &str =
    "778d1595008df2996b9728204c2f42b6197a07baf17c4cdf3aa3afa27df035aa";

/// Vector 51's `KeyState` (§25.26).
pub const V51: EventVector = EventVector {
    fields_1_12: concat!(
        "02da4f3688500682fdfc07c5c6b8cfbe1fd12aab9bedb9a2f7271f94c4ad8a0a",
        "d10000000000000001677ba9a8feb1620f2271aba239b4e3a4f914a59e1f219e",
        "6d71157844d9d4ef3f0000000001000000000101000000000000000000000001",
        "0000000a70ad7245dec0ee933aceb9ce8185864a5a383995d6cd2538c37142a6",
        "f66c1a6f010100000000000000000101aaf01613fe1913051c683ec7dfc608e1",
        "98fbc7521a5ae4b8a8c7404a17c0218c010100000000000000000201d75892ab",
        "11c08e062998831ac7951bdafc46cb6873ee80bb1d3a36c8798a5bc501010000",
        "00000000000003010f94c8dff485f57b61038202c3493699bb59486f42e96476",
        "78f26dddb5b0a289010100000000000000000401406a55e5c45da5a3e4be91e6",
        "efc36afc5cb996549cd7c9eb244339d74d412e26010100000000000000000501",
        "d1bc6114cb84ceabfaad42445befc4aae12f5a2d8c8ab9276d0086001802f66c",
        "010100000000000000000601d7d135be6fa6bd84ea8ebf75c677fcc107d5f825",
        "f9d00097e63513a475e956d5010100000000000000000701c57182a6ba76afe6",
        "b93c3ac9f3f85d7706caeff3b3e9dbd8a983c15a11bacb010101000000000000",
        "00000801adc543c9f92cd3a5721d7a785a6ba0172022ab5457c4566bf40451f6",
        "7fa3c9780201000000000000000009019ec13ebc9dcc79452b1004b9512523ba",
        "0e363acc4a1a7ccf6b8ea4952ca9c45302020000000000000000090102000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000",
    ),
    field_13_sha256: Some("79d27610505cf99020adc2bea717548403bf9eb2585d31872da3e01428ce1e4c"),
    signed_len: 3_291,
    digest: "87d3e97cd42ca1963418017c1bd89e7ad5d3fc5b3a08d28af740fd4c9ca876ee",
    encoded_len: 8_023,
};

/// Vector 114's `KeyState` (§25.26).
pub const V114: EventVector = EventVector {
    fields_1_12: concat!(
        "027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7",
        "4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705",
        "bb3f2843ff852929550000000001000000000101000000000000000000000001",
        "0000000586fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e",
        "853471d00101000000000000000001014c7c185f114050f9113ee86a3d07158f",
        "1d56889a48a1f4e34e83a28f682486cd020100000000000000000101c9af40eb",
        "9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f203010000",
        "0000000000000101a5aed69afdd344a7493191fd396ab7558124393ba2e76070",
        "0e898db6e77b294ac779aad7b1aaa91a97c2f147a943a7e881dcbe6c7421660d",
        "e0562655a6f4d6880301000000000000000001012f24b652a40dff908f7de9ba",
        "73e742b7dc5151192b6957fb7b3a13f4a8c1aeee288de90032deab618f828627",
        "05419712896723894cb24460be1adfa07d7fdd53040100000000000000000103",
        "0200000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000",
    ),
    field_13_sha256: Some("b4644569d943f843f22259b74a747fe295d7c540a0e0df4e6cb5e2c08ad6c6a6"),
    signed_len: 5_824,
    digest: "0976b65625372c539fdf0d7ad7340ed1c8789da96967cf825c2de95736cbdc67",
    encoded_len: 10_556,
};

/// The admin host's `host_wrap_key_id`, Vector 155's `wrapping_key_id`.
pub const V114_WRAP_ADMIN: &str =
    "a5aed69afdd344a7493191fd396ab7558124393ba2e760700e898db6e77b294a";

/// Vector 114's 76-byte admin `Host` entry.
pub const V114_HOST_ENTRY_ADMIN: &str = concat!(
    "c9af40eb9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f2",
    "030100000000000000000101a5aed69afdd344a7493191fd396ab7558124393b",
    "a2e760700e898db6e77b294a",
);

/// Vector 114's 44-byte `Device` entry.
pub const V114_DEVICE_ENTRY: &str = concat!(
    "288de90032deab618f82862705419712896723894cb24460be1adfa07d7fdd53",
    "040100000000000000000103",
);

/// Vector 165's fingerprint preimage.
pub const V165_PREIMAGE: &str = concat!(
    "5343502d484f53542d4b45592d46494e4745525052494e542d56313a7dc579c6",
    "0669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74cc9af40eb",
    "9b130ea15cb3a77b70e28e378ad35aa9d4d21d690f42e77606ad52f2a5aed69a",
    "fdd344a7493191fd396ab7558124393ba2e760700e898db6e77b294a",
);

/// Vector 165's 20-byte host-key fingerprint.
pub const V165_FINGERPRINT: &str = "bd69b473426b360e7c5e4c4f2726844111c07ceb";

/// Vector 47a's commitment preimage, over Vector 41's next member.
pub const V47A_PREIMAGE: &str = concat!(
    "5343502d505245524f544154494f4e2d434f4d4d49544d454e542d56313a9fb3",
    "93e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a3e72b602",
    "80db2759e19a69c6f9a8b9840b09",
);

/// Vector 47a's commitment.
pub const V47A_COMMITMENT: &str =
    "5674923625bca44cd88531473f99f197f910ed9984928b517566e7b08423d6e1";

/// Vector 47b's commitment preimage, over Vector 53's next member.
pub const V47B_PREIMAGE: &str = concat!(
    "5343502d505245524f544154494f4e2d434f4d4d49544d454e542d56313aa6b6",
    "9011eeebb267fdb38da21c9173ad86f05c59ba2284410a39e31ea7eca7735032",
    "6231f0b1cd7ec969f49e01a19338",
);

/// Vector 47b's commitment.
pub const V47B_COMMITMENT: &str =
    "22d361dc8dbb1f5b6b1467980863b556eb4e0f6d2f32823c341848e2b5acd600";

/// Vector 53's `CommitmentRollover` (§25.29).
pub const V53: EventVector = EventVector {
    fields_1_12: concat!(
        "037dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7",
        "4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705",
        "bb3f2843ff852929550000000001000000000100000000010200000001010000",
        "00019fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a",
        "3e72b60280db2759e19a69c6f9a8b9840b090000000000000000000000000100",
        "00000122d361dc8dbb1f5b6b1467980863b556eb4e0f6d2f32823c341848e2b5",
        "acd600010200000001",
    ),
    field_13_sha256: None,
    signed_len: 222,
    digest: "eae9e2e1d34874e33c6000f1e36da4f6b2e5c713ace80ccba6dcd58877ba217e",
    encoded_len: 21_178,
};

/// Vector 54's `RootRecovery{CoSigns}` (§25.29).
pub const V54: EventVector = EventVector {
    fields_1_12: concat!(
        "047dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7",
        "4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705",
        "bb3f2843ff852929550100000001000000000100000000010000000001020000",
        "0001010000000101000000019fb393e08013962b4571fcb5573588991e5a955e",
        "0f3131999127848a5d1a3e72b60280db2759e19a69c6f9a8b9840b0900000001",
        "13cae33ba7c42ea2db2193ac00f566f019a55bd7e0469f3c8caa5a45f71e8e15",
        "00000001000000010000000413cae33ba7c42ea2db2193ac00f566f019a55bd7",
        "e0469f3c8caa5a45f71e8e15010100000000000000000101be841f38402134a8",
        "d5b0a1187db65239b7bdf547187ae45f7c31d29fc76f0b6c0201000000000000",
        "0000010186fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e",
        "853471d00102000000000000000001014c7c185f114050f9113ee86a3d07158f",
        "1d56889a48a1f4e34e83a28f682486cd02020000000000000000010102000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0001000000013d986e560d2b7e12e6e7f594487c44d30f03c772db24d1468843",
        "aeffb6f3512b010200000001",
    ),
    field_13_sha256: Some("73abc23144f40574b45d873bf0becef114fa2ac44e8ee22f24b412ec42fc9e4e"),
    signed_len: 5_859,
    digest: "eb324b7915e2378f5e501a4dd6fa9656ed08b8cc8fdbc05c7ec6edb6431236e6",
    encoded_len: 31_547,
};

/// Vector 55's `RootRecovery{Lost}` (§25.29).
pub const V55: EventVector = EventVector {
    fields_1_12: concat!(
        "047dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7",
        "4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705",
        "bb3f2843ff852929550200000001000000000100000000010200000001010000",
        "00019fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a",
        "3e72b60280db2759e19a69c6f9a8b9840b090000000178aa29df574e55ca9938",
        "3693514012ecec8c930c3a1d7fee1ef383df92d95e5100000001000000010000",
        "000478aa29df574e55ca99383693514012ecec8c930c3a1d7fee1ef383df92d9",
        "5e5101010000000000000000010141df5164da9af0ca924d8f1da1214772abe6",
        "cde55a3d28a63f4a5c732e55ab8202010000000000000000010186fd109505b6",
        "c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e853471d0010200000000",
        "0000000001014c7c185f114050f9113ee86a3d07158f1d56889a48a1f4e34e83",
        "a28f682486cd0202000000000000000001010200000000000000000000000000",
        "00000000000000000000000000000000000000000000000100000001e4e44956",
        "92ba4e72f33137bf301f67d831e6c0e259ca14e13661ba14183bdf5d01020000",
        "0001",
    ),
    field_13_sha256: Some("8f4c75130653b9b58e8a633f28083cf66aaf42c4b9465bd749309a6770108398"),
    signed_len: 5_849,
    digest: "06726950207ba5923edb3a2c51bfc2cfa365728442cde48e3253595281958c98",
    encoded_len: 26_805,
};

/// Vector 68's abandoning `CommitmentRollover` (§25.29).
pub const V68: EventVector = EventVector {
    fields_1_12: concat!(
        "037dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7",
        "4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705",
        "bb3f2843ff852929550000000001000000000100000000010200000001010000",
        "00019fb393e08013962b4571fcb5573588991e5a955e0f3131999127848a5d1a",
        "3e72b60280db2759e19a69c6f9a8b9840b0900000000000000000000000000",
    ),
    field_13_sha256: None,
    signed_len: 180,
    digest: "a342a3eae3a8934a243ce280e63bfe520232e0fa70a0e22a86877456ff5fdb26",
    encoded_len: 21_136,
};

/// Vector 69's `KeyState` with a `Compromised` drop (§25.29).
pub const V69: EventVector = EventVector {
    fields_1_12: concat!(
        "027dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e7",
        "4c00000000000000012c1fbf3c71f251f0f74e16fb9cdbd9de6e87d5062db705",
        "bb3f2843ff852929550000000001000000000101000000000000000000000001",
        "0000000386fd109505b6c7acb9f0d558d64a33b47ab14fd46ed80c7c07d5286e",
        "853471d0010100000000000000000101d421badeefdcd77e209d1a15f1f09e5f",
        "e6b918750db4ee963515fa69e53ddd300201000000000000000001014c7c185f",
        "114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd02040000",
        "0000000000010101020000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000",
    ),
    field_13_sha256: Some("baeeae8d69dd4ff027537caf1ed36a42757c15d05b417692771a48a8e20ca70c"),
    signed_len: 2_983,
    digest: "716d573435cd71fd01778db0d7672fea60b3276119ac378b387b8ce552f80a06",
    encoded_len: 7_715,
};

/// Vector 69's 44-byte `Compromised{from: 1}` entry.
pub const V69_COMPROMISED_ENTRY: &str = concat!(
    "4c7c185f114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd",
    "020400000000000000010101",
);

/// Vector 57's text form of Vector 41's identifier.
pub const V57_TEXT: &str = "scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga";

/// Vector 57's rejected uppercase variant.
pub const V57_UPPERCASE: &str = "scp:PXCXTRQGNHBFTMRQJ36I4XWOAPDS675DHWAPYICY3F5LG3CY45GA";

/// Vector 57's rejected padded variant.
pub const V57_PADDED: &str = "scp:pxcxtrqgnhbftmrqj36i4xwoapds675dhwapyicy3f5lg3cy45ga====";

/// Vector 83a's 53-byte probe message, over the nonce 00 through 1f.
pub const V83A_MESSAGE: &str = concat!(
    "5343502d435553544f44592d50524f42452d56313a000102030405060708090a",
    "0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
);

/// Vector 83b's 53-byte probe message, over 32 bytes 5a.
pub const V83B_MESSAGE: &str = concat!(
    "5343502d435553544f44592d50524f42452d56313a5a5a5a5a5a5a5a5a5a5a5a",
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
);
