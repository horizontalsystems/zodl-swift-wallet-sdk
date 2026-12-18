//! The server info that the direct Tor connection hands the SDK keeps the server's post-quantum
//! transparent support.
//!
//! The connection decodes the server's `LightdInfo` with librustzcash's copy of the lightwalletd
//! protocol, and `zcashlc_tor_lwd_conn_get_info` re-encodes it for the SDK, which decodes it with its
//! own copy. A field librustzcash's copy lacks is dropped on the way, as `pq_transparent_support`
//! (field 19) was before zcash_client_backend 0.26.0.

use prost::Message as _;
use zcash_client_backend::proto::service::LightdInfo;

/// The encoding of a `LightdInfo` whose only field is `pq_transparent_support = true`: the key of
/// field 19 as a varint (`19 << 3 = 0x98 0x01`), then the value 1. The SDK's
/// `TorLwdConnInfoTests` decodes these same bytes.
const PQ_TRANSPARENT_SUPPORT_ONLY: [u8; 3] = [0x98, 0x01, 0x01];

/// The flag the server sends survives the Tor connection's decoding and re-encoding.
#[test]
fn the_server_info_keeps_its_post_quantum_transparent_support() {
    let from_server =
        LightdInfo::decode(&PQ_TRANSPARENT_SUPPORT_ONLY[..]).expect("the server's info decodes");

    assert!(from_server.pq_transparent_support);
    assert_eq!(from_server.encode_to_vec(), PQ_TRANSPARENT_SUPPORT_ONLY);
}

/// The flag is kept beside the other fields of a v0.7.0 server's info, and is false when the
/// server does not send it.
#[test]
fn the_flag_is_kept_beside_the_other_fields() {
    let supporting = LightdInfo {
        version: "v0.7.0".to_owned(),
        chain_name: "test".to_owned(),
        block_height: 4_726_100,
        lightwallet_protocol_version: "v0.7.0".to_owned(),
        pq_transparent_support: true,
        ..Default::default()
    };
    let encoded = supporting.encode_to_vec();

    let decoded = LightdInfo::decode(&encoded[..]).expect("the info decodes");
    assert_eq!(decoded, supporting);
    assert!(
        encoded
            .windows(PQ_TRANSPARENT_SUPPORT_ONLY.len())
            .any(|window| window == PQ_TRANSPARENT_SUPPORT_ONLY),
        "field 19 is encoded as true"
    );

    let unsupporting = LightdInfo {
        pq_transparent_support: false,
        ..supporting
    };
    let decoded = LightdInfo::decode(&unsupporting.encode_to_vec()[..]).expect("the info decodes");
    assert!(!decoded.pq_transparent_support);
}
