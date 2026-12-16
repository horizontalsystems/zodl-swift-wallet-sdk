//! The Quantum Safe balance under the SDK's default confirmation policy.

use zcash_protocol::value::Zatoshis;

use crate::ffi::{
    ConfirmationsPolicy,
    quantum_safe_balance_tests::{CHAIN_TIP, LEGACY_VALUE, PQ_VALUE, Reported, Wallet},
};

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
