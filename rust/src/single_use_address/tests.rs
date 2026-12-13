//! Tests for [`super::reserve_single_use_address`] against a synthetic wallet.

use zcash_client_backend::{
    data_api::{
        Account as _,
        testing::{TestBuilder, TestState},
    },
    encoding::AddressCodec as _,
};
use zcash_client_sqlite::{
    AccountUuid,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::local_consensus::LocalNetwork;

use super::*;

type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// A wallet with one account that has scanned one empty block, so it knows the chain tip.
fn wallet() -> (TestWallet, AccountUuid) {
    let mut st: TestWallet = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let (height, _) = st.generate_empty_block();
    st.scan_cached_blocks(height, 1);
    let account = st.test_account().unwrap().id();
    (st, account)
}

#[test]
fn a_fresh_reservation_is_in_the_gap() {
    let (mut st, account) = wallet();
    let (_, gap_position, gap_limit) =
        reserve_single_use_address(st.wallet_mut().db_mut(), account).unwrap();
    assert_eq!(gap_position, 0);
    assert!(gap_limit > 0);
}

#[test]
fn reserving_past_the_gap_limit_is_classified() {
    let (mut st, account) = wallet();
    let mut reserved = vec![];
    let error = loop {
        match reserve_single_use_address(st.wallet_mut().db_mut(), account) {
            Ok((addr, _, _)) => reserved.push(addr.encode(st.network())),
            Err(e) => break e,
        }
    };
    assert!(!reserved.is_empty());
    assert!(matches!(error, SingleUseAddressError::GapLimitReached));

    let crossing = error.into_ffi_error();
    let classified = crossing
        .downcast_ref::<ClassifiedError>()
        .expect("the failure is classified");
    assert_eq!(classified.kind(), ErrorKind::GapLimitReached);
    let rendered = format!("{crossing}");
    assert!(
        reserved.iter().all(|a| !rendered.contains(a.as_str())),
        "the message names an address"
    );
}

#[test]
fn any_other_failure_crosses_the_ffi_unclassified_with_its_message() {
    let crossing = SingleUseAddressError::NoAddressReserved.into_ffi_error();
    assert!(crossing.downcast_ref::<ClassifiedError>().is_none());
    assert_eq!(
        crossing.to_string(),
        "Unable to reserve a new one-time-use address"
    );
}
