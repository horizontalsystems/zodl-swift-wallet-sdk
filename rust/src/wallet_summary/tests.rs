//! The Quantum Safe balance under the SDK's default confirmation policy.

use rusqlite::named_params;
use zcash_client_backend::data_api::{WalletRead as _, wallet};
use zcash_client_sqlite::{WalletDb, util::SystemClock};
use zcash_protocol::value::Zatoshis;

use super::{payment_policy, read_wallet_summary};
use crate::{
    NETWORK_ID_TESTNET,
    ffi::{
        ConfirmationsPolicy,
        quantum_safe_balance_tests::{
            CHAIN_TIP, DUST_PQ_VALUE, LEGACY_VALUE, PQ_VALUE, Reported, Wallet,
        },
    },
    parse_network, system_rng,
};

/// The `key_scope` of a post-quantum receiver's row in librustzcash's `addresses` table.
const PQ_EXTERNAL_KEY_SCOPE: i64 = -2;
/// A post-quantum coin that is mined but not yet spendable.
const PENDING_VALUE: Zatoshis = Zatoshis::const_from_u64(81_000);
/// A post-quantum coin that a lock holds.
const LOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(92_000);

/// The coin's confirmations at the chain tip when it is mined at `confirmations - 1` below it.
fn mined_with(confirmations: u32) -> u32 {
    CHAIN_TIP + 1 - confirmations
}

fn zat(value: Zatoshis) -> i64 {
    i64::try_from(value.into_u64()).expect("a value below the maximum amount of money")
}

#[test]
fn a_quantum_safe_coin_is_pending_until_its_tenth_confirmation() {
    let default = ConfirmationsPolicy::default();
    let young = Wallet::new();
    young.store_pq_coin_mined_at(young.account, PQ_VALUE, 0, mined_with(1));
    let ripe = Wallet::new();
    ripe.store_pq_coin_mined_at(ripe.account, PQ_VALUE, 0, mined_with(10));
    let nine = Wallet::new();
    nine.store_pq_coin_mined_at(nine.account, PQ_VALUE, 0, mined_with(9));

    let young = young.reported_under(young.account, default);
    let nine = nine.reported_under(nine.account, ConfirmationsPolicy::default());
    let ripe = ripe.reported_under(ripe.account, ConfirmationsPolicy::default());

    assert_eq!(
        young.quantum_safe,
        [0, 0, zat(PQ_VALUE), 0],
        "pending, not spendable, at 1 confirmation"
    );
    assert_eq!(nine.quantum_safe, [0, 0, zat(PQ_VALUE), 0]);
    assert_eq!(ripe, Reported::spendable_pq(PQ_VALUE));
}

#[test]
fn other_balances_keep_the_callers_policy() {
    let wallet = Wallet::new();
    wallet.store_legacy_utxo_mined_at(wallet.account, LEGACY_VALUE, mined_with(1));

    let reported = wallet.reported_under(wallet.account, ConfirmationsPolicy::default());

    assert_eq!(
        reported,
        Reported {
            unshielded: zat(LEGACY_VALUE),
            quantum_safe: [0; 4],
        },
        "zero-conf shielding still counts the one-confirmation legacy coin"
    );
}

/// Moves the coin of `value` to a transaction of its own, mined at `height`.
///
/// The fixture stores every coin in one transaction, so the coins share a mined height.
fn mine_coin_at(path: &str, value: Zatoshis, height: u32) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let params = named_params![":height": height, ":value": value.into_u64()];
    conn.execute(
        "INSERT INTO transactions (
             txid, created, mined_height, tx_index, expiry_height, raw, fee, target_height,
             min_observed_height, trust_status, zip318_kind)
         SELECT randomblob(32), created, :height, tx_index, expiry_height, raw, fee,
             target_height, min(min_observed_height, :height), trust_status, zip318_kind
         FROM transactions
         WHERE id_tx = (
             SELECT transaction_id FROM transparent_received_outputs WHERE value_zat = :value)",
        params,
    )
    .unwrap();
    let moved = conn
        .execute(
            "UPDATE transparent_received_outputs SET transaction_id = last_insert_rowid()
             WHERE value_zat = :value",
            named_params![":value": value.into_u64()],
        )
        .unwrap();
    assert_eq!(moved, 1, "exactly the one coin moved");
}

/// Asserts that the reader's Quantum Safe balance for `wallet`'s account is the one librustzcash
/// reports under the payment policy, and returns that balance.
fn assert_quantum_safe_balance_matches_upstream(
    wallet: &Wallet,
) -> zcash_client_backend::data_api::Balance {
    let network = parse_network(NETWORK_ID_TESTNET).unwrap();
    let db = WalletDb::for_path(wallet.path(), network, SystemClock, system_rng()).unwrap();
    let policy = wallet::ConfirmationsPolicy::default();
    let read = read_wallet_summary(&db, policy).unwrap().unwrap();
    let upstream = db
        .get_wallet_summary(payment_policy(policy).unwrap())
        .unwrap()
        .unwrap();
    let expected = *upstream.account_balances()[&wallet.account].pq_balance();
    assert_eq!(*read.pq_balance(&wallet.account).unwrap(), expected);
    expected
}

#[test]
fn the_quantum_safe_balance_matches_librustzcash_under_the_payment_policy() {
    let a = Wallet::new();
    a.store_pq_coin_mined_at(a.account, PQ_VALUE, 0, mined_with(10));
    a.store_pq_coin_mined_at(a.account, PENDING_VALUE, 1, mined_with(10));
    a.store_pq_coin_mined_at(a.account, DUST_PQ_VALUE, 2, mined_with(10));
    a.store_pq_coin_mined_at(a.account, LOCKED_VALUE, 3, mined_with(10));
    mine_coin_at(a.path(), PENDING_VALUE, mined_with(1));
    let locked = rusqlite::Connection::open(a.path())
        .unwrap()
        .execute(
            "UPDATE transparent_received_outputs SET lock_expiry_height = :height
             WHERE value_zat = :value",
            named_params![":height": CHAIN_TIP + 1000, ":value": LOCKED_VALUE.into_u64()],
        )
        .unwrap();
    assert_eq!(locked, 1, "exactly the locked coin is locked");

    let balance = assert_quantum_safe_balance_matches_upstream(&a);
    assert_eq!(balance.spendable_value(), PQ_VALUE);
    assert_eq!(balance.value_pending_spendability(), PENDING_VALUE);
    assert_eq!(balance.locked_value(), LOCKED_VALUE);
    assert_eq!(balance.uneconomic_value(), DUST_PQ_VALUE);

    let b = Wallet::new();
    b.store_pq_coin_mined_at(b.account, PQ_VALUE, 0, mined_with(10));
    rusqlite::Connection::open(b.path())
        .unwrap()
        .execute(
            "UPDATE addresses SET pq_public_key = NULL, pq_key_mode = NULL
             WHERE key_scope = :key_scope",
            named_params![":key_scope": PQ_EXTERNAL_KEY_SCOPE],
        )
        .unwrap();

    let balance = assert_quantum_safe_balance_matches_upstream(&b);
    assert_eq!(balance.spendable_value(), Zatoshis::ZERO);
    assert_eq!(balance.value_pending_spendability(), PQ_VALUE);
}
