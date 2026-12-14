//! Test networks shared by the crate's unit tests.

use zcash_client_backend::data_api::testing::TestBuilder;
use zcash_protocol::local_consensus::LocalNetwork;

/// A network on which every network upgrade through NU8 activates the block after Sapling, as
/// upstream's post-quantum tests set it up, so that the wallet can pay a post-quantum P2SH
/// receiver in a version 7 transaction (Orchard is active as well).
pub(crate) fn nu8_network() -> LocalNetwork {
    let after_sapling = TestBuilder::<(), ()>::DEFAULT_NETWORK.sapling.unwrap() + 1;
    LocalNetwork {
        blossom: Some(after_sapling),
        heartwood: Some(after_sapling),
        canopy: Some(after_sapling),
        nu5: Some(after_sapling),
        nu6: Some(after_sapling),
        nu6_1: Some(after_sapling),
        nu6_2: Some(after_sapling),
        nu6_3: Some(after_sapling),
        nu7: Some(after_sapling),
        nu8: Some(after_sapling),
        ..TestBuilder::<(), ()>::DEFAULT_NETWORK
    }
}
