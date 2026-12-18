//! Test networks shared by the crate's unit tests.

use zcash_client_backend::data_api::testing::TestBuilder;
use zcash_protocol::{
    consensus::{NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
};

/// A network on which every network upgrade through NU8 activates the block after Sapling, as
/// upstream's post-quantum tests set it up, so that the wallet can pay a post-quantum P2SH
/// receiver in a version 7 transaction (Orchard is active as well).
pub(crate) fn nu8_network() -> LocalNetwork {
    let base = TestBuilder::<(), ()>::DEFAULT_NETWORK;
    let activation = |upgrade| {
        base.activation_height(upgrade)
            .expect("the test harness's default network activates every upgrade through NU5")
    };
    let sapling = activation(NetworkUpgrade::Sapling);
    LocalNetwork::new(&[
        (
            NetworkUpgrade::Overwinter,
            activation(NetworkUpgrade::Overwinter),
        ),
        (NetworkUpgrade::Sapling, sapling),
        (NetworkUpgrade::Nu8, sapling + 1),
    ])
    .expect("the heights do not go backwards")
}
