//! Tests for [`super::quantum_safe_address`] and `zcashlc_get_quantum_safe_address`.
//!
//! Most wallets are `zcash_client_backend`'s synthetic test wallets on [`nu8_network`], a regtest
//! network, whose test account is derived from [`TestState::test_seed`]; their receivers are set up
//! with [`provision_pq_receivers`]. The FFI tests use a file-backed testnet wallet database that
//! holds one account created from a chosen seed.

use secrecy::{ExposeSecret, SecretVec};
use zcash_address::unified::Typecode;
use zcash_client_backend::data_api::{
    Account as _, AccountBirthday, AccountPurpose, WalletRead, WalletWrite,
    testing::{TestBuilder, TestState},
};
use zcash_client_sqlite::{
    AccountUuid, WalletDb,
    error::SqliteClientError,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
    util::SystemClock,
};
use zcash_keys::address::Address;
use zcash_primitives::block::BlockHash;
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};

use super::*;
use crate::{
    NETWORK_ID_TESTNET,
    error_report::tests::take_report,
    quantum_safe::provision_pq_receivers,
    test_networks::nu8_network,
    test_support::{SYNTHETIC_SNAPSHOT_HEIGHT, temp_wallet_db_with_seed_account},
};

type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// A wallet on [`nu8_network`] with one seed-derived account that has scanned nothing, so it knows
/// no chain tip.
fn unscanned_wallet() -> TestWallet {
    TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(nu8_network())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

/// A wallet on [`nu8_network`] that has scanned one empty block, so it knows its chain tip.
fn scanned_wallet() -> TestWallet {
    let mut st = unscanned_wallet();
    let (height, _) = st.generate_empty_block();
    st.scan_cached_blocks(height, 1);
    st
}

fn seed_account(st: &TestWallet) -> AccountUuid {
    st.test_account().unwrap().id()
}

/// Sets up the post-quantum receivers of the test account of `st` from the seed it was derived
/// from.
fn provision(st: &mut TestWallet) {
    let account = seed_account(st);
    let seed = SecretVec::new(
        st.test_seed()
            .expect("the test account has a seed")
            .expose_secret()
            .clone(),
    );
    provision_pq_receivers(st.wallet_mut().db_mut(), account, seed)
        .expect("the receivers are stored");
}

fn index(i: u32) -> PqKeyIndex {
    PqKeyIndex::from_u32(i).unwrap()
}

/// Asserts that `address` has a post-quantum P2SH receiver and no other, once encoded for
/// `params` and decoded again.
fn assert_pq_only<P: zcash_protocol::consensus::Parameters>(params: &P, encoded: &str) {
    let Some(Address::Unified(decoded)) = Address::decode(params, encoded) else {
        panic!("{encoded} is not a unified address");
    };
    assert_eq!(decoded.receiver_types(), vec![Typecode::PQ_P2SH]);
    assert!(decoded.has_pq_p2sh());
}

/// Imports into `db` a view-only account from the viewing key of another seed, so that it overlaps
/// no account of the wallet and has no seed that could set up its post-quantum receivers.
fn import_view_only_account<DbT, P>(
    db: &mut DbT,
    params: &P,
    birthday: &AccountBirthday,
) -> <DbT as WalletRead>::AccountId
where
    DbT: WalletWrite,
    <DbT as WalletRead>::Error: std::fmt::Debug,
    P: zcash_protocol::consensus::Parameters,
{
    let ufvk =
        zcash_keys::keys::UnifiedSpendingKey::from_seed(params, &[7u8; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
    db.import_account_ufvk("view-only", &ufvk, birthday, AccountPurpose::ViewOnly, None)
        .unwrap()
        .id()
}

/// An account without post-quantum receivers: librustzcash sets up those of every account created
/// from a seed, so the account is a view-only one.
#[test]
fn the_address_before_setup_is_refused_as_not_provisioned() {
    let mut st = scanned_wallet();
    let birthday = st.test_account().unwrap().birthday().clone();
    let account = import_view_only_account(st.wallet_mut(), &nu8_network(), &birthday);

    let refused = quantum_safe_address(st.wallet_mut(), account);

    assert!(
        matches!(refused, Err(QuantumSafeAddressError::NotProvisioned(_))),
        "{refused:?}"
    );
}

#[test]
fn the_address_is_issued_once_and_then_returned_again() {
    let mut st = scanned_wallet();
    let account = seed_account(&st);
    provision(&mut st);

    let first = quantum_safe_address(st.wallet_mut(), account).unwrap();
    let again = quantum_safe_address(st.wallet_mut(), account).unwrap();

    let network = nu8_network();
    assert_pq_only(&network, &first.encode(&network));
    assert_eq!(
        again.encode(&network),
        first.encode(&network),
        "the second call returns the address the first one issued"
    );
    let issued = st
        .wallet()
        .get_last_generated_address_matching(account, UnifiedAddressRequest::PQ_P2SH_ONLY)
        .unwrap()
        .expect("the first call issued an address");
    assert_eq!(issued.encode(&network), first.encode(&network));
}

#[test]
fn the_address_before_the_first_scan_is_refused_as_chain_tip_unknown() {
    let mut st = unscanned_wallet();
    let account = seed_account(&st);
    provision(&mut st);
    assert_eq!(st.wallet().chain_height().unwrap(), None);

    let refused = quantum_safe_address(st.wallet_mut(), account);

    assert!(
        matches!(refused, Err(QuantumSafeAddressError::ChainTipUnknown)),
        "{refused:?}"
    );
}

#[test]
fn an_unknown_account_is_refused() {
    let mut st = scanned_wallet();
    provision(&mut st);
    let unknown = AccountUuid::from_uuid(uuid::Uuid::from_bytes([9; 16]));

    let refused = quantum_safe_address(st.wallet_mut(), unknown);

    assert!(
        matches!(refused, Err(QuantumSafeAddressError::UnknownAccount)),
        "{refused:?}"
    );
}

/// The wallet's refusals map to their own cases, whichever wallet call raised them, and any other
/// wallet failure stays a wallet failure.
#[test]
fn each_wallet_refusal_maps_to_its_case() {
    let window = index(0)..=index(2);

    assert!(matches!(
        QuantumSafeAddressError::from(SqliteClientError::AccountUnknown),
        QuantumSafeAddressError::UnknownAccount
    ));
    assert!(matches!(
        QuantumSafeAddressError::from(SqliteClientError::ChainHeightUnknown),
        QuantumSafeAddressError::ChainTipUnknown
    ));
    assert!(matches!(
        QuantumSafeAddressError::from(SqliteClientError::PqReceiversNotProvisioned(window.clone())),
        QuantumSafeAddressError::NotProvisioned(missing) if missing == window
    ));
    assert!(matches!(
        QuantumSafeAddressError::from(SqliteClientError::PqWindowFull(window.clone())),
        QuantumSafeAddressError::WindowFull(full) if full == window
    ));
    assert!(matches!(
        QuantumSafeAddressError::from(SqliteClientError::PqReceiverMismatch(index(0))),
        QuantumSafeAddressError::Wallet(SqliteClientError::PqReceiverMismatch(_))
    ));
}

/// The error kinds are part of the FFI contract the Swift layer reads.
#[test]
fn each_refusal_crosses_the_ffi_with_its_kind() {
    assert_eq!(ErrorKind::QuantumSafeReceiversNotProvisioned as u32, 28);
    assert_eq!(ErrorKind::QuantumSafeAddressWindowFull as u32, 29);

    let window = index(0)..=index(2);
    let cases: [(QuantumSafeAddressError<SqliteClientError>, ErrorKind); 4] = [
        (
            QuantumSafeAddressError::UnknownAccount,
            ErrorKind::AccountNotFound,
        ),
        (
            QuantumSafeAddressError::ChainTipUnknown,
            ErrorKind::ScanRequired,
        ),
        (
            QuantumSafeAddressError::NotProvisioned(window.clone()),
            ErrorKind::QuantumSafeReceiversNotProvisioned,
        ),
        (
            QuantumSafeAddressError::WindowFull(window),
            ErrorKind::QuantumSafeAddressWindowFull,
        ),
    ];
    for (error, kind) in cases {
        let crossing = error.into_ffi_error();
        let classified = crossing
            .downcast_ref::<ClassifiedError>()
            .expect("the refusal is classified");
        assert_eq!(classified.kind(), kind);
    }

    let wallet = QuantumSafeAddressError::Wallet(SqliteClientError::PqReceiverMismatch(index(0)))
        .into_ffi_error();
    assert!(
        wallet.downcast_ref::<ClassifiedError>().is_none(),
        "a wallet failure is unclassified"
    );
}

/// A testnet wallet database with one account derived from a fixed seed and a chain tip just above
/// the account's birthday, returning the directory guard, the database path, the account and the
/// seed.
fn testnet_wallet_with_chain_tip() -> (tempfile::TempDir, String, AccountUuid, SecretVec<u8>) {
    let seed = SecretVec::new(vec![0xA5; 32]);
    let (dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    let network = crate::parse_network(NETWORK_ID_TESTNET).unwrap();
    let mut db = WalletDb::for_path(&path, network, SystemClock, crate::system_rng()).unwrap();
    let tip = BlockHeight::from_u32(u32::try_from(SYNTHETIC_SNAPSHOT_HEIGHT).unwrap() + 10);
    db.update_chain_tip(tip).unwrap();
    assert_eq!(db.chain_height().unwrap(), Some(tip));
    (dir, path, account, seed)
}

/// Calls `zcashlc_get_quantum_safe_address` on the testnet wallet at `db_path`, returning the
/// address, or `None` when it returns null.
fn address_through_ffi(db_path: &str, account: AccountUuid) -> Option<String> {
    let account_uuid = account.expose_uuid().into_bytes();
    let ptr = unsafe {
        crate::zcashlc_get_quantum_safe_address(
            db_path.as_ptr(),
            db_path.len(),
            NETWORK_ID_TESTNET,
            account_uuid.as_ptr(),
        )
    };
    if ptr.is_null() {
        return None;
    }
    let address = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { crate::zcashlc_string_free(ptr) };
    Some(address)
}

/// An account without post-quantum receivers: librustzcash sets up those of every account created
/// from a seed, so the account is a view-only one.
#[test]
fn the_ffi_refuses_an_account_before_setup_with_its_kind() {
    let (_dir, path, _, _) = testnet_wallet_with_chain_tip();
    let network = crate::parse_network(NETWORK_ID_TESTNET).unwrap();
    let mut db = WalletDb::for_path(&path, network, SystemClock, crate::system_rng()).unwrap();
    let birthday = AccountBirthday::from_sapling_activation(&network, BlockHash([0; 32]));
    let account = import_view_only_account(&mut db, &network, &birthday);
    crate::zcashlc_clear_last_error();

    assert_eq!(address_through_ffi(&path, account), None);

    let (kind, _, _, _) = take_report().expect("the refusal is recorded");
    assert_eq!(kind, ErrorKind::QuantumSafeReceiversNotProvisioned as u32);
}

#[test]
fn the_ffi_returns_the_same_post_quantum_address_after_setup() {
    let (_dir, path, account, seed) = testnet_wallet_with_chain_tip();
    let account_uuid = account.expose_uuid().into_bytes();
    let stored = unsafe {
        crate::zcashlc_provision_pq_receivers(
            path.as_ptr(),
            path.len(),
            NETWORK_ID_TESTNET,
            account_uuid.as_ptr(),
            seed.expose_secret().as_ptr(),
            seed.expose_secret().len(),
        )
    };
    assert!(stored, "the receivers are stored");

    let first = address_through_ffi(&path, account).expect("an address");
    let again = address_through_ffi(&path, account).expect("an address");

    assert_pq_only(&crate::parse_network(NETWORK_ID_TESTNET).unwrap(), &first);
    assert_eq!(again, first);
}
