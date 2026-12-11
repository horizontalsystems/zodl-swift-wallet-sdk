//! Tests for the ZIP 317 constants this library exposes.

use super::*;

use zcash_client_backend::fees::StandardFeeRule;
use zcash_primitives::transaction::fees::{FeeRule, transparent::InputSize, zip317};
use zcash_protocol::consensus::{BlockHeight, MAIN_NETWORK};

/// The fee [`StandardFeeRule::Zip317`], the rule every proposal in this library is built with,
/// requires for a transaction of `orchard_actions` Orchard actions and nothing else.
fn standard_fee_for_orchard_actions(orchard_actions: usize) -> u64 {
    StandardFeeRule::Zip317
        .fee_required(
            &MAIN_NETWORK,
            BlockHeight::from_u32(3_000_000),
            std::iter::empty::<InputSize>(),
            std::iter::empty::<usize>(),
            0,
            0,
            orchard_actions,
            0,
        )
        .expect("the fee is computable")
        .into_u64()
}

/// The constant crosses the FFI as the 5000 zatoshis ZIP 317 specifies.
#[test]
fn the_marginal_fee_is_5000_zatoshis() {
    assert_eq!(zcashlc_zip317_marginal_fee(), 5_000);
}

/// The value exposed to Swift is what the proposals' fee rule actually charges per logical
/// action beyond the grace actions, not merely a constant that happens to share its name.
#[test]
fn the_marginal_fee_is_what_the_standard_fee_rule_charges_per_action() {
    for actions in 2..6 {
        assert_eq!(
            standard_fee_for_orchard_actions(actions + 1)
                - standard_fee_for_orchard_actions(actions),
            zcashlc_zip317_marginal_fee(),
            "between {actions} and {} actions",
            actions + 1
        );
    }
}

/// The grace actions are charged as if they were used: a transaction of up to two logical actions
/// costs two marginal fees (the ZIP 317 minimum), and the fee only grows with the third.
#[test]
fn the_grace_actions_cost_two_marginal_fees() {
    let marginal = zcashlc_zip317_marginal_fee();
    assert_eq!(zip317::GRACE_ACTIONS as u64 * marginal, 2 * marginal);
    assert_eq!(zip317::MINIMUM_FEE.into_u64(), 2 * marginal);
    for actions in 0..=2 {
        assert_eq!(
            standard_fee_for_orchard_actions(actions),
            2 * marginal,
            "{actions} actions"
        );
    }
    assert_eq!(standard_fee_for_orchard_actions(3), 3 * marginal);
}

/// The network ids of the FFI, with the height from which ZIP 2009 applies on each network.
const REDUCTION_HEIGHTS: [(u32, u32); 2] = [
    (crate::NETWORK_ID_MAINNET, 3_590_000),
    (crate::NETWORK_ID_TESTNET, 4_465_026),
];

#[test]
fn the_marginal_fee_at_a_height_is_5000_before_zip_2009_and_1000_from_it() {
    for (network_id, reduction) in REDUCTION_HEIGHTS {
        assert_eq!(
            zcashlc_zip317_marginal_fee_at(network_id, reduction - 1),
            5_000
        );
        assert_eq!(zcashlc_zip317_marginal_fee_at(network_id, reduction), 1_000);
    }
}

/// The minimum fee is the marginal fee times the grace actions, at the same height.
#[test]
fn the_minimum_fee_at_a_height_is_the_marginal_fee_times_the_grace_actions() {
    for (network_id, reduction) in REDUCTION_HEIGHTS {
        for height in [reduction - 1, reduction] {
            assert_eq!(
                zcashlc_zip317_minimum_fee_at(network_id, height),
                zip317::GRACE_ACTIONS as i64 * zcashlc_zip317_marginal_fee_at(network_id, height)
            );
        }
    }
}

/// The fee at a height is what the proposals' fee rule charges per logical action at that height.
#[test]
fn the_marginal_fee_at_a_height_is_what_the_standard_fee_rule_charges_per_action() {
    let fee_for = |height: u32, actions: usize| {
        StandardFeeRule::Zip317
            .fee_required(
                &MAIN_NETWORK,
                BlockHeight::from_u32(height),
                std::iter::empty::<InputSize>(),
                std::iter::empty::<usize>(),
                0,
                0,
                actions,
                0,
            )
            .expect("the fee is computable")
            .into_u64() as i64
    };
    for height in [3_590_000 - 1, 3_590_000] {
        assert_eq!(
            fee_for(height, 4) - fee_for(height, 3),
            zcashlc_zip317_marginal_fee_at(crate::NETWORK_ID_MAINNET, height)
        );
        assert_eq!(
            fee_for(height, 2),
            zcashlc_zip317_minimum_fee_at(crate::NETWORK_ID_MAINNET, height)
        );
    }
}

#[test]
fn the_fee_at_a_height_of_an_unknown_network_is_refused() {
    assert_eq!(zcashlc_zip317_marginal_fee_at(u32::MAX, 3_590_000), -1);
    assert_eq!(zcashlc_zip317_minimum_fee_at(u32::MAX, 3_590_000), -1);
}
