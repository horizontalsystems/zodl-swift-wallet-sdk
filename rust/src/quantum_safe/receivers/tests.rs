//! Tests for [`super::provision_pq_receivers`] and `zcashlc_provision_pq_receivers`.
//!
//! Every wallet is a file-backed wallet database, set up by the migrator the SDK opens its wallets
//! with, that holds one account created from a chosen seed. librustzcash stores that account's
//! post-quantum receiver when it creates the account, so a test that needs a wallet set up before
//! it did removes the receivers, as librustzcash's own provisioning tests do.

use rusqlite::named_params;
use schemerz::MigratorError;
use secrecy::{ExposeSecret, SecretVec};
use transparent::bundle::pq::{Scheme, bonsai::KeyMode, bonsai::PublicKey};
use zcash_address::unified::PqP2shReceiver;
use zcash_client_backend::data_api::{
    Account, AccountBirthday, AccountPurpose, WalletRead, WalletWrite,
};
use zcash_client_sqlite::{
    AccountUuid, WalletDb, error::SqliteClientError, util::SystemClock,
    wallet::init::WalletMigrationError,
};
use zcash_keys::keys::transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver};
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{NetworkType, Parameters};

use super::*;
use crate::{
    NETWORK_ID_MAINNET, NETWORK_ID_TESTNET, NetworkParams, SystemRng,
    error_report::tests::take_report,
    test_support::{add_seed_account, temp_wallet_db_with_seed_account},
};

type TestDb = WalletDb<rusqlite::Connection, NetworkParams, SystemClock, SystemRng>;

/// The `key_scope` of a post-quantum receiver's row in librustzcash's `addresses` table.
const PQ_EXTERNAL_KEY_SCOPE: i64 = -2;

/// The seed the wallet's account is created from.
fn wallet_seed() -> SecretVec<u8> {
    SecretVec::new(vec![0xA5; 32])
}

/// A ZIP 32 seed that derived no account of any wallet here.
fn another_seed() -> SecretVec<u8> {
    SecretVec::new(vec![0xC3; 32])
}

fn open(path: &str, network_id: u32) -> TestDb {
    let network = crate::parse_network(network_id).unwrap();
    WalletDb::for_path(path, network, SystemClock, crate::system_rng()).expect("open")
}

/// Removes every post-quantum receiver from the wallet database at `path`, so that its accounts
/// lack them as the accounts of a wallet created before librustzcash stored them do.
fn remove_pq_receivers(path: &str) {
    let removed = rusqlite::Connection::open(path)
        .unwrap()
        .execute(
            "DELETE FROM addresses WHERE key_scope = :key_scope",
            named_params![":key_scope": PQ_EXTERNAL_KEY_SCOPE],
        )
        .unwrap();
    // A delete that matched nothing would leave the receivers in place and let a test that relies
    // on their absence pass for the wrong reason.
    assert!(
        removed > 0,
        "the wallet had no post-quantum receiver to remove"
    );
}

/// The registered post-quantum keys of `account`, with their origins.
fn origins(db: &TestDb, account: AccountUuid) -> Vec<(PublicKey, PqKeyOrigin)> {
    db.get_pq_spending_key_origins(account).unwrap()
}

/// The origin ZIP 333 gives the external key at `index` of the account at ZIP 32 index 0 on
/// `network`.
fn zip333_origin_at(network: NetworkType, index: u32) -> PqKeyOrigin {
    PqKeyOrigin::zip333(
        network,
        zip32::AccountId::ZERO,
        zip32::Scope::External,
        PqKeyIndex::from_u32(index).unwrap(),
        Scheme::BONSAI,
        KeyMode::default(),
    )
}

/// The key and origin ZIP 333 gives the external key at index 0 of the account `seed` derives at
/// ZIP 32 index 0 on `network`, derived independently of the code under test.
fn expected_first_key(seed: &SecretVec<u8>, network: NetworkType) -> (PublicKey, PqKeyOrigin) {
    let origin = zip333_origin_at(network, 0);
    let signer = SeedPqSigner::new(SecretVec::new(seed.expose_secret().clone())).unwrap();
    (signer.public_key(&origin).unwrap(), origin)
}

/// The receiver the wallet stores for `account` at key index 0, if any.
fn first_receiver(db: &TestDb, account: AccountUuid) -> Option<PqP2shReceiver> {
    db.get_pq_receiver_for_index(account, PqKeyIndex::ZERO)
        .unwrap()
}

/// `create_account` with the seed stores the account's receiver at key index 0 and registers its
/// public key, so a new account needs no provisioning call.
#[test]
fn a_new_account_holds_its_receiver_and_key_without_provisioning() {
    let seed = wallet_seed();
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    let db = open(&path, NETWORK_ID_TESTNET);
    let expected = expected_first_key(&seed, NetworkType::Test);

    assert_eq!(origins(&db, account), vec![expected]);
    assert_eq!(first_receiver(&db, account), Some(pq_receiver(&expected.0)));
}

/// An account that lacks its receiver, as the accounts of a wallet set up before librustzcash
/// stored them do, gets it, with its key registered, from provisioning. A second call succeeds
/// and changes nothing.
#[test]
fn older_wallet_without_receiver_is_set_up_by_provisioning() {
    let seed = wallet_seed();
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    remove_pq_receivers(&path);
    let mut db = open(&path, NETWORK_ID_TESTNET);
    assert_eq!(origins(&db, account), vec![]);
    assert_eq!(first_receiver(&db, account), None);
    let expected = expected_first_key(&seed, NetworkType::Test);

    provision_pq_receivers(&mut db, account, wallet_seed()).unwrap();

    assert_eq!(origins(&db, account), vec![expected]);
    assert_eq!(first_receiver(&db, account), Some(pq_receiver(&expected.0)));

    provision_pq_receivers(&mut db, account, wallet_seed()).unwrap();

    assert_eq!(origins(&db, account), vec![expected], "the second call");
    assert_eq!(
        first_receiver(&db, account),
        Some(pq_receiver(&expected.0)),
        "the second call"
    );
}

/// On mainnet, as on testnet, provisioning sets up the receiver of an account that lacks it.
#[test]
fn provisioning_on_mainnet_sets_up_the_receiver() {
    let seed = wallet_seed();
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_MAINNET, &seed);
    remove_pq_receivers(&path);
    let mut db = open(&path, NETWORK_ID_MAINNET);
    assert_eq!(db.params().network_type(), NetworkType::Main);

    provision_pq_receivers(&mut db, account, wallet_seed()).unwrap();

    assert_eq!(
        origins(&db, account),
        vec![expected_first_key(&seed, NetworkType::Main)]
    );
}

/// The seed of another account of the wallet is refused before librustzcash is asked to set up
/// anything: not even the account that seed derives gets its receiver.
#[test]
fn provisioning_refuses_a_seed_of_another_account() {
    let seed = wallet_seed();
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    let other = add_seed_account(&path, NETWORK_ID_TESTNET, &another_seed());
    remove_pq_receivers(&path);
    let mut db = open(&path, NETWORK_ID_TESTNET);

    let refused = provision_pq_receivers(&mut db, account, another_seed());

    assert!(
        matches!(refused, Err(ProvisionReceiversError::SeedMismatch)),
        "{refused:?}"
    );
    assert_eq!(origins(&db, account), vec![]);
    assert_eq!(origins(&db, other), vec![]);
}

/// A seed that is not a ZIP 32 seed at all is refused as a mismatch, before librustzcash is asked
/// to set up anything.
#[test]
fn a_seed_of_invalid_length_is_a_mismatch() {
    let (_dir, path, account) =
        temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &wallet_seed());
    remove_pq_receivers(&path);
    let mut db = open(&path, NETWORK_ID_TESTNET);

    let refused = provision_pq_receivers(&mut db, account, SecretVec::new(vec![0xA5; 16]));

    assert!(
        matches!(refused, Err(ProvisionReceiversError::SeedMismatch)),
        "{refused:?}"
    );
    assert_eq!(origins(&db, account), vec![]);
}

#[test]
fn provisioning_refuses_an_account_not_derived_from_a_seed() {
    let (_dir, path, _) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &wallet_seed());
    let mut db = open(&path, NETWORK_ID_TESTNET);
    // A key from another seed, so that it overlaps no account of the wallet.
    let ufvk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
        db.params(),
        another_seed().expose_secret(),
        zip32::AccountId::ZERO,
    )
    .unwrap()
    .to_unified_full_viewing_key();
    let birthday = AccountBirthday::from_sapling_activation(db.params(), BlockHash([0; 32]));
    let imported = db
        .import_account_ufvk("imported", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
        .unwrap()
        .id();

    let refused = provision_pq_receivers(&mut db, imported, another_seed());

    assert!(
        matches!(refused, Err(ProvisionReceiversError::NotSeedDerived)),
        "{refused:?}"
    );
}

#[test]
fn provisioning_an_unknown_account_is_refused() {
    let (_dir, path, _) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &wallet_seed());
    let mut db = open(&path, NETWORK_ID_TESTNET);
    let unknown = AccountUuid::from_uuid(uuid::Uuid::from_bytes([9; 16]));

    let refused = provision_pq_receivers(&mut db, unknown, wallet_seed());

    assert!(
        matches!(refused, Err(ProvisionReceiversError::UnknownAccount)),
        "{refused:?}"
    );
}

/// The check after librustzcash's setup: an account whose registered keys include none at key
/// index 0 is not set up.
#[test]
fn provisioning_reports_an_account_left_without_its_receiver() {
    let signer = SeedPqSigner::new(wallet_seed()).unwrap();
    let key_at = |index| {
        let origin = zip333_origin_at(NetworkType::Test, index);
        (signer.public_key(&origin).unwrap(), origin)
    };

    assert_eq!(
        first_receiver_set_up(&[]),
        Err(FirstReceiverError::NotSetUp)
    );
    assert_eq!(
        first_receiver_set_up(&[key_at(1)]),
        Err(FirstReceiverError::NotSetUp)
    );
    assert_eq!(first_receiver_set_up(&[key_at(0)]), Ok(()));
    assert_eq!(first_receiver_set_up(&[key_at(0), key_at(1)]), Ok(()));
}

/// An account whose receiver is stored without its key is set up by provisioning: librustzcash
/// registers the key the seed derives for a stored receiver that lacks one.
#[test]
fn an_account_whose_receiver_has_no_key_gets_its_key_registered() {
    let seed = wallet_seed();
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE addresses SET pq_public_key = NULL, pq_key_mode = NULL
             WHERE key_scope = :key_scope",
            named_params![":key_scope": PQ_EXTERNAL_KEY_SCOPE],
        )
        .unwrap();
    let mut db = open(&path, NETWORK_ID_TESTNET);
    assert!(origins(&db, account).is_empty(), "the key is removed");

    provision_pq_receivers(&mut db, account, wallet_seed()).expect("the account is set up");

    assert_eq!(
        origins(&db, account),
        vec![expected_first_key(&seed, NetworkType::Test)]
    );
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
            ProvisionReceiversError::NotSetUp,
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

    let unclassified: [ProvisionReceiversError<SqliteClientError>; 3] = [
        ProvisionReceiversError::AccountRead(SqliteClientError::AccountUnknown),
        ProvisionReceiversError::Setup(MigratorError::Adapter(WalletMigrationError::SeedRequired)),
        ProvisionReceiversError::OriginsRead(SqliteClientError::AccountUnknown),
    ];
    for error in unclassified {
        let crossing = error.into_ffi_error();
        assert!(
            crossing.downcast_ref::<ClassifiedError>().is_none(),
            "a wallet failure is unclassified: {crossing}"
        );
    }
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

#[test]
fn the_ffi_sets_up_the_receiver_with_the_accounts_seed() {
    let seed = wallet_seed();
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    remove_pq_receivers(&path);

    assert!(provision_through_ffi(&path, account, seed.expose_secret()));

    assert_eq!(
        origins(&open(&path, NETWORK_ID_TESTNET), account),
        vec![expected_first_key(&seed, NetworkType::Test)]
    );
}

#[test]
fn the_ffi_refuses_another_seed_with_its_kind_and_no_seed_in_the_message() {
    let seed = wallet_seed();
    let (_dir, path, account) = temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    remove_pq_receivers(&path);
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
        origins(&open(&path, NETWORK_ID_TESTNET), account),
        vec![],
        "nothing was set up"
    );
}
