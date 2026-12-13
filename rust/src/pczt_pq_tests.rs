//! A PCZT cannot yet carry a post-quantum output, so `zcashlc_create_pczt_from_proposal` refuses
//! a proposal that pays a post-quantum P2SH receiver, and reports the refusal as a classified
//! error instead of the opaque one every other failure becomes.

use std::convert::Infallible;

use zcash_address::{
    ZcashAddress,
    unified::{self, Encoding as _},
};
use zcash_client_backend::{
    data_api::{
        Account as _,
        testing::{AddressType, TestBuilder, TestState},
        wallet::{ConfirmationsPolicy, input_selection::GreedyInputSelector},
    },
    fees::{DustOutputPolicy, StandardFeeRule, standard},
    wallet::OvkPolicy,
    zip321::{Payment, TransactionRequest},
};
use zcash_client_sqlite::{
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
    util::SystemClock,
};
use zcash_primitives::{block::BlockHash, transaction::TxVersion};
use zcash_protocol::{
    ShieldedPool, consensus::Parameters as _, local_consensus::LocalNetwork, value::Zatoshis,
};

use crate::error_report::{ClassifiedError, ErrorKind};

type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

const NOTE_VALUE: u64 = 100_000;
const PAYMENT: u64 = 10_000;

/// A network on which every network upgrade through NU8 activates the block after Sapling, as
/// upstream's post-quantum tests set it up.
fn nu8_network() -> LocalNetwork {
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

/// A wallet on [`nu8_network`] holding one spendable Orchard note of [`NOTE_VALUE`].
fn nu8_wallet() -> TestWallet {
    let mut st: TestWallet = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(nu8_network())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let fvk = orchard::keys::FullViewingKey::from(
        st.test_account()
            .unwrap()
            .usk()
            .orchard()
            .expect("a seed-derived key holds Orchard"),
    );
    let (first, _, _) = st.generate_next_block(
        &fvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(NOTE_VALUE),
    );
    for _ in 0..10 {
        st.generate_empty_block();
    }
    let tip = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(
        first,
        usize::try_from(u32::from(tip) - u32::from(first) + 1).unwrap(),
    );
    st
}

/// The unified address whose only receiver is a post-quantum P2SH receiver.
fn post_quantum_only_address(st: &TestWallet) -> ZcashAddress {
    let ua = unified::Address::try_from_items(
        unified::Revision::R2,
        vec![unified::Uitem::Data(unified::Receiver::PqP2sh(
            unified::PqP2shReceiver::from_parts(unified::PqScheme::BONSAI, [0x5A; 32]),
        ))],
    )
    .expect("a post-quantum P2SH receiver alone is valid at revision 2");
    ZcashAddress::try_from_encoded(&ua.encode(&st.network().network_type()))
        .expect("the address decodes")
}

#[test]
fn a_pczt_for_a_post_quantum_payment_is_refused_as_no_supported_receiver() {
    let mut st = nu8_wallet();
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let encoded = post_quantum_only_address(&st);
    let request = TransactionRequest::new(vec![Payment::without_memo(
        encoded.clone(),
        Zatoshis::const_from_u64(PAYMENT),
    )])
    .unwrap();
    let change_strategy = standard::SingleOutputChangeStrategy::new(
        StandardFeeRule::Zip317,
        None,
        ShieldedPool::Orchard,
        DustOutputPolicy::default(),
    );
    let proposal = st
        .propose_transfer(
            account,
            &GreedyInputSelector::new(),
            &change_strategy,
            request,
            ConfirmationsPolicy::MIN,
        )
        .expect("a normal send to a post-quantum-only address is proposed after NU8");
    assert_eq!(proposal.proposed_version(), Some(TxVersion::V7));

    // The same arguments `zcashlc_create_pczt_from_proposal` passes.
    let target_expiry_height = crate::requested_expiry_height(&network, st.wallet(), &proposal);
    let refusal = zcash_client_backend::data_api::wallet::create_pczt_from_proposal::<
        _,
        _,
        Infallible,
        _,
        Infallible,
        _,
    >(
        st.wallet_mut(),
        &network,
        &SystemClock,
        &mut crate::system_rng(),
        account,
        OvkPolicy::Sender,
        &proposal,
        target_expiry_height,
        zcash_primitives::transaction::builder::BundlePadding::DEFAULT,
    )
    .expect_err("a PCZT cannot carry a post-quantum output");

    let mapped = crate::pczt_creation_error(&refusal);

    let classified = mapped
        .downcast_ref::<ClassifiedError>()
        .expect("the refusal is classified");
    assert_eq!(classified.kind(), ErrorKind::NoSupportedReceivers);
    assert!(!mapped.to_string().contains(&encoded.encode()));
}
