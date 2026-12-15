use std::convert::Infallible;

use transparent::address::TransparentAddress;
use zcash_address::unified::{PqP2shReceiver, PqScheme};
use zcash_client_backend::{
    address::TransparentReceiver,
    data_api::{Balance, TransparentBalances, TransparentKeyOrigin},
    keys::transparent::TransparentKeyScope,
};
use zcash_protocol::value::{MAX_MONEY, Zatoshis};

use super::{PqBalanceError, pq_total, without_pq};

fn zat(value: u64) -> Zatoshis {
    Zatoshis::from_u64(value).expect("a valid amount")
}

fn legacy_receiver() -> TransparentReceiver {
    TransparentReceiver::from(TransparentAddress::PublicKeyHash([7; 20]))
}

fn pq_receiver(commitment: u8) -> TransparentReceiver {
    TransparentReceiver::from(PqP2shReceiver::from_parts(
        PqScheme::BONSAI,
        [commitment; 32],
    ))
}

fn legacy_origin() -> TransparentKeyOrigin {
    TransparentKeyOrigin::Derived {
        scope: TransparentKeyScope::EXTERNAL,
    }
}

fn pq_origin() -> TransparentKeyOrigin {
    TransparentKeyOrigin::Pq {
        scope: zip32::Scope::External,
    }
}

/// A balance of `spendable` plus `pending` zatoshis.
fn balance(spendable: u64, pending: u64) -> Balance {
    let mut balance = Balance::ZERO;
    balance
        .add_spendable_value(zat(spendable))
        .expect("no overflow");
    balance
        .add_pending_spendable_value(zat(pending))
        .expect("no overflow");
    balance
}

/// The total counts every part of a post-quantum receiver's balance, and nothing of a legacy one.
#[test]
fn pq_total_counts_only_pq_receivers() {
    let balances = TransparentBalances::from([
        (legacy_receiver(), (legacy_origin(), balance(50_000, 0))),
        (pq_receiver(1), (pq_origin(), balance(60_000, 10_000))),
    ]);

    let total: Result<Zatoshis, PqBalanceError> = pq_total(&balances);

    assert_eq!(total.expect("no overflow"), zat(70_000));
}

#[test]
fn pq_total_reports_a_typed_error_on_overflow() {
    let balances = TransparentBalances::from([
        (pq_receiver(1), (pq_origin(), balance(MAX_MONEY, 0))),
        (pq_receiver(2), (pq_origin(), balance(1, 0))),
    ]);

    let total: Result<Zatoshis, PqBalanceError> = pq_total(&balances);

    assert!(matches!(total, Err(PqBalanceError::Overflow)));
}

#[test]
fn pq_split_reports_a_typed_error_when_pq_exceeds_unshielded() {
    assert!(matches!(
        without_pq::<Infallible>(zat(10_000), zat(20_000)),
        Err(PqBalanceError::ExceedsUnshielded)
    ));
    assert_eq!(
        without_pq::<Infallible>(zat(120_000), zat(70_000)).expect("no underflow"),
        zat(50_000)
    );
}
