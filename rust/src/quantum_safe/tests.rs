//! Tests for [`super::quantum_safe_conditions`].
//!
//! The wallets are `zcash_client_backend`'s synthetic test wallets. The wallet database and the
//! parameters the conditions are judged on are separate arguments, so one wallet is judged under
//! several networks: mainnet parameters, and parameters that activate NU8 at chosen heights around
//! the wallet's chain tip for the upgrade rule.

use secrecy::SecretVec;
use zcash_client_backend::data_api::{
    AccountBirthday, AccountPurpose, WalletWrite as _,
    testing::{TestBuilder, TestState},
};
use zcash_client_sqlite::{
    AccountUuid,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::{BlockHeight, Network},
    local_consensus::LocalNetwork,
};

use super::*;
use crate::{custom_network::local_network_from_heights, test_networks::nu8_network};

type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// A wallet on `network` with one seed-derived account that has scanned nothing.
fn unscanned_wallet_on(network: LocalNetwork) -> TestWallet {
    TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(network)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

/// A wallet on [`nu8_network`] that has scanned one empty block, so it knows its chain tip.
fn scanned_wallet() -> TestWallet {
    let mut st = unscanned_wallet_on(nu8_network());
    let (height, _) = st.generate_empty_block();
    st.scan_cached_blocks(height, 1);
    st
}

fn seed_account(st: &TestWallet) -> AccountUuid {
    st.test_account().unwrap().id()
}

fn chain_tip(st: &TestWallet) -> BlockHeight {
    st.wallet()
        .chain_height()
        .unwrap()
        .expect("a scanned wallet has a tip")
}

/// Parameters on which Overwinter and Sapling activate as on [`nu8_network`] and NU8 activates at
/// `nu8`, or never. The upgrades between Sapling and NU8 have no height of their own, so they
/// activate with NU8: network upgrades activate in order, and `nu8` may be the wallet's chain tip,
/// below the height [`nu8_network`] gives them. Only NU8's height decides the upgrade condition.
fn network_with_nu8_at(nu8: Option<BlockHeight>) -> LocalNetwork {
    let base = nu8_network();
    local_network_from_heights(&[
        (
            NetworkUpgrade::Overwinter,
            base.activation_height(NetworkUpgrade::Overwinter),
        ),
        (
            NetworkUpgrade::Sapling,
            base.activation_height(NetworkUpgrade::Sapling),
        ),
        (NetworkUpgrade::Nu8, nu8),
    ])
    .expect("NU8 is never below Sapling here")
}

#[test]
fn a_seed_derived_account_is_a_seed_account() {
    let st = scanned_wallet();
    let conditions =
        quantum_safe_conditions(st.wallet(), &nu8_network(), seed_account(&st)).unwrap();
    assert_eq!(conditions.account_origin(), AccountOrigin::Seed);
}

#[test]
fn an_imported_account_is_not_a_seed_account() {
    let mut st = scanned_wallet();
    // A key from another seed, so that it overlaps no account of the wallet.
    let ufvk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
        &nu8_network(),
        &[7u8; 32],
        zip32::AccountId::ZERO,
    )
    .unwrap()
    .to_unified_full_viewing_key();
    let birthday: AccountBirthday = st.test_account().unwrap().birthday().clone();
    let imported = st
        .wallet_mut()
        .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
        .unwrap();

    let conditions = quantum_safe_conditions(st.wallet(), &nu8_network(), imported.id()).unwrap();

    assert_eq!(conditions.account_origin(), AccountOrigin::Imported);
    assert_eq!(
        quantum_safe_conditions(st.wallet(), &nu8_network(), seed_account(&st))
            .unwrap()
            .account_origin(),
        AccountOrigin::Seed,
        "the seed account of the same wallet still is one"
    );
}

#[test]
fn the_upgrade_is_active_on_a_network_that_has_activated_it_after_a_scanned_block() {
    let st = scanned_wallet();
    let conditions =
        quantum_safe_conditions(st.wallet(), &nu8_network(), seed_account(&st)).unwrap();
    assert_eq!(conditions.upgrade(), UpgradeStatus::Active);
}

#[test]
fn the_upgrade_is_not_active_on_a_network_without_it() {
    let st = scanned_wallet();
    let conditions =
        quantum_safe_conditions(st.wallet(), &network_with_nu8_at(None), seed_account(&st))
            .unwrap();
    assert_eq!(conditions.upgrade(), UpgradeStatus::NotActive);
}

#[test]
fn the_upgrade_is_not_active_on_a_wallet_that_has_not_scanned() {
    let st = unscanned_wallet_on(nu8_network());
    assert_eq!(st.wallet().chain_height().unwrap(), None);
    let conditions =
        quantum_safe_conditions(st.wallet(), &nu8_network(), seed_account(&st)).unwrap();
    assert_eq!(conditions.upgrade(), UpgradeStatus::NotActive);
}

#[test]
fn the_upgrade_is_judged_at_the_block_after_the_chain_tip() {
    let st = scanned_wallet();
    let next = chain_tip(&st) + 1;
    let judged = |nu8: BlockHeight| {
        quantum_safe_conditions(
            st.wallet(),
            &network_with_nu8_at(Some(nu8)),
            seed_account(&st),
        )
        .unwrap()
        .upgrade()
    };
    assert_eq!(
        judged(next),
        UpgradeStatus::Active,
        "activating at the next block is active"
    );
    assert_eq!(
        judged(next - 1),
        UpgradeStatus::Active,
        "activating at the tip is active"
    );
    assert_eq!(
        judged(next + 1),
        UpgradeStatus::NotActive,
        "activating one block after the next is not"
    );
}

/// A wallet on [`nu8_network`] whose chain tip is `tip`: a chain-tip update, with nothing scanned.
fn wallet_with_chain_tip(tip: BlockHeight) -> TestWallet {
    let mut st = unscanned_wallet_on(nu8_network());
    st.wallet_mut().update_chain_tip(tip).unwrap();
    assert_eq!(st.wallet().chain_height().unwrap(), Some(tip));
    st
}

/// Mainnet activates NU8 at 3,685,000, so under mainnet parameters the conditions of a seed account
/// hold from a chain tip of 3,684,999, the tip whose next block is NU8's first. The network is no
/// condition of its own.
#[test]
fn conditions_hold_on_mainnet_once_nu8_is_active() {
    for (tip, upgrade) in [
        (3_684_998, UpgradeStatus::NotActive),
        (3_684_999, UpgradeStatus::Active),
        (3_685_000, UpgradeStatus::Active),
    ] {
        let st = wallet_with_chain_tip(BlockHeight::from_u32(tip));
        let conditions =
            quantum_safe_conditions(st.wallet(), &Network::MainNetwork, seed_account(&st)).unwrap();
        assert_eq!(
            conditions,
            QuantumSafeConditions {
                account_origin: AccountOrigin::Seed,
                upgrade,
            },
            "chain tip {tip}"
        );
    }

    // Through the FFI, on a mainnet wallet whose chain tip is past mainnet's NU8.
    let seed = SecretVec::new(vec![0xA5; 32]);
    let (_dir, path, account) =
        crate::test_support::temp_wallet_db_with_seed_account(crate::NETWORK_ID_MAINNET, &seed);
    let tip = i32::try_from(MAINNET_TIP_PAST_NU8).expect("a height the FFI can carry");
    // SAFETY: the path is valid for its length for the duration of the call.
    let updated = unsafe {
        crate::zcashlc_update_chain_tip(path.as_ptr(), path.len(), tip, crate::NETWORK_ID_MAINNET)
    };
    assert!(updated, "chain tip update");
    assert_eq!(
        conditions_through_ffi(
            &path,
            crate::NETWORK_ID_MAINNET,
            &account.expose_uuid().into_bytes()
        ),
        Some((true, true))
    );
}

/// A mainnet chain tip above both mainnet's NU8 activation and the birthday of the accounts
/// `test_support` creates.
const MAINNET_TIP_PAST_NU8: u32 = 4_200_100;

#[test]
fn an_unknown_account_is_an_error() {
    let st = scanned_wallet();
    let unknown = AccountUuid::from_uuid(uuid::Uuid::from_bytes([9; 16]));
    assert!(matches!(
        quantum_safe_conditions(st.wallet(), &nu8_network(), unknown),
        Err(QuantumSafeConditionsError::UnknownAccount)
    ));
}

/// The conditions of `account_uuid` in the wallet database at `db_path` on the network
/// `network_id` names, read through [`crate::zcashlc_quantum_safe_conditions`], or `None` when it
/// returns null.
fn conditions_through_ffi(
    db_path: &str,
    network_id: u32,
    account_uuid: &[u8; 16],
) -> Option<(bool, bool)> {
    let ptr = unsafe {
        crate::zcashlc_quantum_safe_conditions(
            db_path.as_ptr(),
            db_path.len(),
            network_id,
            account_uuid.as_ptr(),
        )
    };
    if ptr.is_null() {
        return None;
    }
    let conditions = unsafe { &*ptr };
    let read = (conditions.is_seed_account, conditions.is_upgrade_active);
    unsafe { crate::ffi::zcashlc_free_quantum_safe_conditions(ptr) };
    Some(read)
}

#[test]
fn the_ffi_reports_the_conditions_of_an_imported_account_on_a_wallet_below_nu8() {
    let (_dir, db_path, account_uuid) =
        crate::test_support::temp_wallet_db_with_account(crate::NETWORK_ID_TESTNET);
    let account_uuid = uuid::Uuid::parse_str(&account_uuid).unwrap().into_bytes();

    // Imported, not seed derived. The testnet wallet's chain tip is around
    // `SYNTHETIC_SNAPSHOT_HEIGHT` (4,200,000), below testnet's NU8 activation at 4,726,000, so NU8
    // is not active.
    assert_eq!(
        conditions_through_ffi(&db_path, crate::NETWORK_ID_TESTNET, &account_uuid),
        Some((false, false))
    );
}

#[test]
fn the_ffi_returns_null_and_sets_the_last_error_for_an_unknown_account() {
    let (_dir, db_path, _) =
        crate::test_support::temp_wallet_db_with_account(crate::NETWORK_ID_TESTNET);
    crate::zcashlc_clear_last_error();

    assert_eq!(
        conditions_through_ffi(&db_path, crate::NETWORK_ID_TESTNET, &[9; 16]),
        None
    );
    assert!(
        crate::zcashlc_last_error_length() > 0,
        "the error is recorded"
    );
}
