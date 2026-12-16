//! Tests for [`super::provision_pq_receivers`] and `zcashlc_provision_pq_receivers`.
//!
//! Most wallets are `zcash_client_backend`'s synthetic test wallets on [`nu8_network`], a regtest
//! network, whose test account is derived from [`TestState::test_seed`]. The mainnet and FFI tests
//! use a file-backed wallet database that holds one account created from a chosen seed.

use std::num::NonZeroU32;
use std::ops::RangeInclusive;

use secrecy::{ExposeSecret, SecretVec};
use transparent::bundle::{
    OutPoint,
    pq::{self, Scheme, bonsai::KeyMode},
};
use zcash_address::unified::PqP2shReceiver;
use zcash_client_backend::{
    data_api::{
        Account, AccountBirthday, AccountPurpose, AccountSource, InputSource, WalletRead,
        WalletWrite,
        testing::{TestBuilder, TestState},
    },
    wallet::WalletTransparentOutput,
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
use zcash_keys::keys::transparent::{
    gap_limits::GapLimits,
    pq::{PqDerivationError, PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver},
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::{BlockHeight, NetworkType, Parameters},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

use super::*;
use crate::{
    NETWORK_ID_MAINNET, NETWORK_ID_TESTNET, error_report::tests::take_report,
    test_networks::nu8_network, test_support::temp_wallet_db_with_seed_account,
};

type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// A wallet on [`nu8_network`] with one seed-derived account, whose post-quantum watch window has
/// `pq_window` key indices.
fn wallet_with_pq_window(pq_window: NonZeroU32) -> TestWallet {
    let defaults = GapLimits::default();
    TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(nu8_network())
        .with_gap_limits(GapLimits::new(
            defaults.external(),
            defaults.internal(),
            defaults.ephemeral(),
            pq_window,
        ))
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

/// A wallet on [`nu8_network`] with one seed-derived account and the default gap limits.
fn wallet() -> TestWallet {
    TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(nu8_network())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

fn seed_account(st: &TestWallet) -> AccountUuid {
    st.test_account().unwrap().id()
}

/// The seed the test account was derived from, as the one `SecretVec` a provisioning call takes.
fn account_seed(st: &TestWallet) -> SecretVec<u8> {
    SecretVec::new(
        st.test_seed()
            .expect("the test account has a seed")
            .expose_secret()
            .clone(),
    )
}

/// A ZIP 32 seed that derived no account of any wallet here.
fn another_seed() -> SecretVec<u8> {
    SecretVec::new(vec![0xC3; 32])
}

/// The key indices whose receivers the wallet requests for `account`, or `None`.
fn requested<DbT>(db: &DbT, account: DbT::AccountId) -> Option<RangeInclusive<PqKeyIndex>>
where
    DbT: WalletRead,
    DbT::Error: std::fmt::Debug,
{
    db.pq_p2sh_receiver_request(account)
        .unwrap()
        .map(|request| request.indices().clone())
}

fn index(i: u32) -> PqKeyIndex {
    PqKeyIndex::from_u32(i).unwrap()
}

/// The receiver ZIP 333 gives the external key at `index` of the test account of `st`, derived
/// independently of the code under test.
fn expected_receiver(st: &TestWallet, account: AccountUuid, index: PqKeyIndex) -> PqP2shReceiver {
    let stored = st.wallet().get_account(account).unwrap().unwrap();
    let AccountSource::Derived { derivation, .. } = stored.source() else {
        panic!("the test account is seed derived");
    };
    let signer = SeedPqSigner::new(account_seed(st)).unwrap();
    let public_key = signer
        .public_key(&PqKeyOrigin::zip333(
            NetworkType::Regtest,
            derivation.account_index(),
            zip32::Scope::External,
            index,
            Scheme::BONSAI,
            KeyMode::default(),
        ))
        .unwrap();
    pq_receiver(&public_key)
}

#[test]
fn provisioning_stores_the_receivers_the_wallet_requests() {
    let mut st = wallet();
    let account = seed_account(&st);
    let seed = account_seed(&st);
    let before = requested(st.wallet(), account).expect("a fresh account lacks its receivers");

    let outcome = provision_pq_receivers(st.wallet_mut(), &nu8_network(), account, seed).unwrap();

    assert_eq!(
        outcome.stored(),
        &StoredReceivers::Stored(key_indices(before.clone()))
    );
    assert_eq!(
        outcome.registered(),
        &RegisteredKeys::Registered(key_indices(before.clone())),
        "the key of every stored receiver is registered"
    );
    assert_eq!(requested(st.wallet(), account), None);

    // The wallet ignores a receiver equal to the one stored at its key index and refuses any other,
    // so the stored receivers are the ones ZIP 333 derives for this account.
    let first = *before.start();
    let expected = expected_receiver(&st, account, first);
    st.wallet_mut()
        .store_pq_p2sh_receivers(account, first, &[expected])
        .expect("the stored receiver is the one ZIP 333 derives");
}

#[test]
fn provisioning_twice_stores_nothing_the_second_time() {
    let mut st = wallet();
    let account = seed_account(&st);
    let seed = account_seed(&st);
    provision_pq_receivers(st.wallet_mut(), &nu8_network(), account, seed).unwrap();

    let seed = account_seed(&st);
    let again = provision_pq_receivers(st.wallet_mut(), &nu8_network(), account, seed).unwrap();

    assert_eq!(again.stored(), &StoredReceivers::NothingMissing);
    assert_eq!(requested(st.wallet(), account), None);
}

/// An account whose receivers an earlier version stored, without registering their keys, holds a
/// post-quantum coin the wallet cannot spend. Provisioning again registers the key of every stored
/// receiver, and so makes the coin spendable; a second call registers the same keys again,
/// harmlessly. The coin uses the receiver at index 0, so the wallet's window of three receivers
/// moves on by one, and the first call stores the receiver at index 3 too.
#[test]
fn provisioning_twice_registers_keys_for_existing_receivers() {
    let mut st = wallet_with_pq_window(NonZeroU32::new(3).unwrap());
    let account = seed_account(&st);
    let (height, _) = st.generate_empty_block();
    st.scan_cached_blocks(height, 1);
    // What an earlier version's provisioning left behind: the receivers, and no registered key.
    let receivers = [0, 1, 2].map(|i| expected_receiver(&st, account, index(i)));
    st.wallet_mut()
        .store_pq_p2sh_receivers(account, index(0), &receivers)
        .unwrap();
    assert_eq!(requested(st.wallet(), account), None);
    let outpoint = store_pq_coin(&mut st, receivers[0], height);
    assert!(
        unspent(&st, &outpoint).is_none(),
        "a coin whose key is not registered is not spendable"
    );

    for (call, stored) in [
        (
            "first",
            StoredReceivers::Stored(key_indices(index(3)..=index(3))),
        ),
        ("second", StoredReceivers::NothingMissing),
    ] {
        let seed = account_seed(&st);
        let outcome =
            provision_pq_receivers(st.wallet_mut(), &nu8_network(), account, seed).unwrap();

        assert_eq!(outcome.stored(), &stored, "{call}");
        assert_eq!(
            outcome.registered(),
            &RegisteredKeys::Registered(key_indices(index(0)..=index(3))),
            "{call}"
        );
        let coin = unspent(&st, &outpoint).expect("the coin's key is registered");
        assert_eq!(coin.recipient_account(), Some(&account), "{call}");
    }
}

/// The outpoint of the fixture post-quantum coin.
const PQ_COIN_TXID: [u8; 32] = [9; 32];

/// Stores a coin of 100,000 zatoshis, mined at `height`, that pays `receiver`, and returns its
/// outpoint.
fn store_pq_coin(st: &mut TestWallet, receiver: PqP2shReceiver, height: BlockHeight) -> OutPoint {
    let outpoint = OutPoint::new(PQ_COIN_TXID, 0);
    let coin = pq::Output::new(
        Zatoshis::const_from_u64(100_000),
        pq::Scheme::from_byte(receiver.scheme().to_u8()),
        pq::Commitment::from_bytes(*receiver.commitment()),
    );
    let output = WalletTransparentOutput::from_pq_parts(
        outpoint.clone(),
        coin,
        receiver,
        Some(height),
        None,
        None,
        None,
    )
    .expect("the coin pays its receiver");
    st.wallet_mut()
        .put_received_transparent_utxo(&output)
        .unwrap();
    outpoint
}

/// The coin at `outpoint`, if the wallet can spend it in the block after its chain tip.
fn unspent(st: &TestWallet, outpoint: &OutPoint) -> Option<WalletTransparentOutput<AccountUuid>> {
    let target = crate::transparent_target_height(st.wallet()).unwrap();
    st.wallet()
        .get_unspent_transparent_output(outpoint, target)
        .unwrap()
}

fn key_indices(range: RangeInclusive<PqKeyIndex>) -> KeyIndices {
    KeyIndices { range }
}

#[test]
fn provisioning_after_a_partial_store_stores_only_the_rest() {
    let mut st = wallet_with_pq_window(NonZeroU32::new(3).unwrap());
    let account = seed_account(&st);
    assert_eq!(requested(st.wallet(), account), Some(index(0)..=index(2)));
    let first = expected_receiver(&st, account, index(0));
    st.wallet_mut()
        .store_pq_p2sh_receivers(account, index(0), &[first])
        .unwrap();
    assert_eq!(requested(st.wallet(), account), Some(index(1)..=index(2)));

    let seed = account_seed(&st);
    let outcome = provision_pq_receivers(st.wallet_mut(), &nu8_network(), account, seed).unwrap();

    assert_eq!(
        outcome.stored(),
        &StoredReceivers::Stored(key_indices(index(1)..=index(2)))
    );
    assert_eq!(
        outcome.registered(),
        &RegisteredKeys::Registered(key_indices(index(0)..=index(2))),
        "the receiver stored before is registered too"
    );
    assert_eq!(requested(st.wallet(), account), None);
}

#[test]
fn provisioning_with_another_seed_is_refused_before_deriving() {
    let mut st = wallet();
    let account = seed_account(&st);
    let before = requested(st.wallet(), account);
    assert!(before.is_some());

    let refused = provision_pq_receivers(st.wallet_mut(), &nu8_network(), account, another_seed());

    assert!(
        matches!(refused, Err(ProvisionReceiversError::SeedMismatch)),
        "{refused:?}"
    );
    assert_eq!(
        requested(st.wallet(), account),
        before,
        "nothing was stored"
    );
}

/// A seed `SeedPqSigner` would refuse as `InvalidSeed` is refused as a mismatch: the seed is checked
/// against the account before a signer is built from it.
#[test]
fn a_seed_of_invalid_length_is_a_mismatch_not_a_derivation_failure() {
    let mut st = wallet();
    let account = seed_account(&st);
    let before = requested(st.wallet(), account);

    let short = SecretVec::new(vec![0xC3; 16]);
    let refused = provision_pq_receivers(st.wallet_mut(), &nu8_network(), account, short);

    assert!(
        matches!(refused, Err(ProvisionReceiversError::SeedMismatch)),
        "{refused:?}"
    );
    assert_eq!(requested(st.wallet(), account), before);
}

#[test]
fn provisioning_an_imported_account_is_refused() {
    let mut st = wallet();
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
        .unwrap()
        .id();

    let refused = provision_pq_receivers(
        st.wallet_mut(),
        &nu8_network(),
        imported,
        SecretVec::new(vec![7u8; 32]),
    );

    assert!(
        matches!(refused, Err(ProvisionReceiversError::NotSeedDerived)),
        "{refused:?}"
    );
}

#[test]
fn provisioning_an_unknown_account_is_refused() {
    let mut st = wallet();
    let unknown = AccountUuid::from_uuid(uuid::Uuid::from_bytes([9; 16]));
    let seed = account_seed(&st);

    let refused = provision_pq_receivers(st.wallet_mut(), &nu8_network(), unknown, seed);

    assert!(
        matches!(refused, Err(ProvisionReceiversError::UnknownAccount)),
        "{refused:?}"
    );
}

/// On mainnet, for an account derived under mainnet parameters from the seed given, setup stores
/// the receivers the wallet requests, as it does on testnet.
#[test]
fn provisioning_on_mainnet_stores_the_receivers() {
    let seed = SecretVec::new(vec![0xA5; 32]);
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_MAINNET, &seed);
    let network = crate::parse_network(NETWORK_ID_MAINNET).unwrap();
    assert_eq!(network.network_type(), NetworkType::Main);
    let mut db =
        WalletDb::for_path(&path, network, SystemClock, crate::system_rng()).expect("open");
    let before = requested(&db, account).expect("a fresh account lacks its receivers");

    let outcome = provision_pq_receivers(&mut db, &network, account, seed).unwrap();

    assert_eq!(
        outcome.stored(),
        &StoredReceivers::Stored(key_indices(before.clone()))
    );
    assert_eq!(
        outcome.registered(),
        &RegisteredKeys::Registered(key_indices(before))
    );
    assert_eq!(requested(&db, account), None, "the request is satisfied");
}

/// The error kinds are part of the FFI contract the Swift layer reads.
#[test]
fn each_refusal_crosses_the_ffi_with_its_kind() {
    assert_eq!(ErrorKind::QuantumSafeAccountNotSeedDerived as u32, 25);
    assert_eq!(ErrorKind::QuantumSafeSeedMismatch as u32, 26);
    assert_eq!(ErrorKind::QuantumSafeDerivationRefused as u32, 27);

    let cases: [(ProvisionReceiversError<SqliteClientError>, ErrorKind); 4] = [
        (
            ProvisionReceiversError::UnknownAccount,
            ErrorKind::AccountNotFound,
        ),
        (
            ProvisionReceiversError::NotSeedDerived,
            ErrorKind::QuantumSafeAccountNotSeedDerived,
        ),
        (
            ProvisionReceiversError::SeedMismatch,
            ErrorKind::QuantumSafeSeedMismatch,
        ),
        (
            ProvisionReceiversError::Derivation(PqDerivationError::InternalScope),
            ErrorKind::QuantumSafeDerivationRefused,
        ),
    ];
    for (error, kind) in cases {
        let crossing = error.into_ffi_error();
        let classified = crossing
            .downcast_ref::<ClassifiedError>()
            .expect("the refusal is classified");
        assert_eq!(classified.kind(), kind);
    }

    let storage = ProvisionReceiversError::Store(SqliteClientError::PqReceiverMismatch(index(0)))
        .into_ffi_error();
    assert!(
        storage.downcast_ref::<ClassifiedError>().is_none(),
        "a storage failure is unclassified"
    );
}

/// Calls `zcashlc_provision_pq_receivers` on the testnet wallet at `db_path`.
fn provision_through_ffi(db_path: &str, account: AccountUuid, seed: &[u8]) -> bool {
    let account_uuid = account.expose_uuid().into_bytes();
    unsafe {
        crate::zcashlc_provision_pq_receivers(
            db_path.as_ptr(),
            db_path.len(),
            NETWORK_ID_TESTNET,
            account_uuid.as_ptr(),
            seed.as_ptr(),
            seed.len(),
        )
    }
}

fn testnet_requested(db_path: &str, account: AccountUuid) -> Option<RangeInclusive<PqKeyIndex>> {
    let network = crate::parse_network(NETWORK_ID_TESTNET).unwrap();
    let db = WalletDb::for_path(db_path, network, SystemClock, crate::system_rng()).expect("open");
    requested(&db, account)
}

#[test]
fn the_ffi_stores_the_receivers_with_the_accounts_seed() {
    let seed = SecretVec::new(vec![0xA5; 32]);
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    assert!(testnet_requested(&path, account).is_some());

    assert!(provision_through_ffi(&path, account, seed.expose_secret()));

    assert_eq!(testnet_requested(&path, account), None);
}

#[test]
fn the_ffi_refuses_another_seed_with_its_kind_and_no_seed_in_the_message() {
    let seed = SecretVec::new(vec![0xA5; 32]);
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    let before = testnet_requested(&path, account);
    let wrong: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(37) ^ 0x5C).collect();
    crate::zcashlc_clear_last_error();

    assert!(!provision_through_ffi(&path, account, &wrong));

    let (kind, message, _, _) = take_report().expect("the refusal is recorded");
    assert_eq!(kind, ErrorKind::QuantumSafeSeedMismatch as u32);
    for given in [wrong.as_slice(), seed.expose_secret().as_slice()] {
        let hex_encoded = hex::encode(given);
        let listed = format!("{given:?}");
        let raw = String::from_utf8_lossy(given);
        for rendering in [hex_encoded.as_str(), listed.as_str(), raw.as_ref()] {
            assert!(!message.contains(rendering), "{message} renders a seed");
        }
    }
    assert_eq!(
        testnet_requested(&path, account),
        before,
        "nothing was stored"
    );
}
