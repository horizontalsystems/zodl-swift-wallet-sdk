//! Tests for the ZIP 317 constants this library exposes.

use super::*;

use zcash_client_backend::fees::StandardFeeRule;
use zcash_primitives::transaction::fees::{FeeRule, transparent::InputSize, zip317};
use zcash_protocol::consensus::{BlockHeight, MAIN_NETWORK, NetworkUpgrade};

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
    assert_eq!(
        zip317::minimum_fee(&MAIN_NETWORK, BlockHeight::from_u32(3_000_000)).into_u64(),
        2 * marginal
    );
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

/// Before NU8, one single-key PQ coin spent in full to one transparent address costs ZIP 273's 53
/// logical actions: 265,000 zatoshis before ZIP 2009 and 53,000 from it. Both heights are below
/// NU8 on each network.
#[test]
fn the_pq_coin_spend_fee_is_53_logical_actions() {
    for (network_id, reduction) in REDUCTION_HEIGHTS {
        assert_eq!(
            zcashlc_zip317_pq_coin_spend_fee_at(network_id, reduction - 1),
            265_000
        );
        assert_eq!(
            zcashlc_zip317_pq_coin_spend_fee_at(network_id, reduction),
            53_000
        );
        for height in [reduction - 1, reduction] {
            assert_eq!(
                zcashlc_zip317_pq_coin_spend_fee_at(network_id, height),
                53 * zcashlc_zip317_marginal_fee_at(network_id, height)
            );
        }
    }
}

/// One single-key (Bonsai) post-quantum input, built here rather than taken from the library's
/// placeholder.
fn pq_input() -> PqInputInfo<Zatoshis> {
    let key = bonsai::PublicKey::from_array([2; bonsai::PUBLIC_KEY_BYTES]);
    let body = script::Code(key.single_key_body().to_vec());
    let coin = pq::Output::new(
        Zatoshis::ZERO,
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&body.0),
    );
    PqInputInfo::from_parts(OutPoint::new([2; 32], 1), coin, body)
        .expect("the input is well formed")
}

/// From NU8, ZIP 317 Revision 3 counts a post-quantum input's bytes at a fifth of a legacy
/// input's, so the fee to spend one post-quantum coin is the standard rule's fee for one such
/// input, sized for the transaction version NU8 takes, and one standard P2PKH output, and it is
/// lower than the fee for the same spend before NU8 on the same network.
#[test]
fn the_pq_coin_spend_fee_from_nu8_follows_zip_317_revision_3() {
    for network_id in [crate::NETWORK_ID_TESTNET, crate::NETWORK_ID_MAINNET] {
        let params = crate::parse_network(network_id).unwrap();
        let nu8 = params
            .activation_height(NetworkUpgrade::Nu8)
            .expect("the network activates NU8");
        let input_size =
            InputView::serialized_size(&pq_input(), TxVersion::suggested_for_height(&params, nu8));
        let expected = zip317::FeeRule::standard()
            .fee_required(
                &params,
                nu8,
                [input_size],
                [zip317::P2PKH_STANDARD_OUTPUT_SIZE],
                0,
                0,
                0,
                0,
            )
            .expect("the fee is computable");

        let at_nu8 = zcashlc_zip317_pq_coin_spend_fee_at(network_id, u32::from(nu8));
        assert_eq!(
            at_nu8,
            i64::try_from(expected.into_u64()).unwrap(),
            "network {network_id}"
        );
        assert!(
            at_nu8 < zcashlc_zip317_pq_coin_spend_fee_at(network_id, u32::from(nu8) - 1),
            "network {network_id}: the fee from NU8 is lower than before it"
        );
    }
}

/// An unknown network is refused with the documented `-1`, and the last error says why.
#[test]
fn the_fee_at_a_height_of_an_unknown_network_is_refused() {
    assert_eq!(FEE_UNAVAILABLE, -1);
    for fee_at in [
        zcashlc_zip317_marginal_fee_at,
        zcashlc_zip317_minimum_fee_at,
        zcashlc_zip317_pq_coin_spend_fee_at,
    ] {
        crate::zcashlc_clear_last_error();
        assert_eq!(fee_at(u32::MAX, 3_590_000), FEE_UNAVAILABLE);
        assert!(crate::zcashlc_last_error_length() > 0);
    }
}

/// A custom network takes the fee reduction height of its base network: mainnet's or testnet's,
/// or its own NU7 activation height when its base is regtest.
#[test]
fn a_custom_network_takes_the_reduction_height_of_its_base_network() {
    let _custom_network = crate::lock_custom_network();
    // NU7 activates at 300 whatever the base, so only a regtest base takes the reduction from it.
    for (base_network_id, reduction) in [
        (crate::NETWORK_ID_MAINNET, 3_590_000),
        (crate::NETWORK_ID_TESTNET, 4_465_026),
        (crate::NETWORK_ID_REGTEST, 300),
    ] {
        crate::zcashlc_set_custom_network(base_network_id, 1, 1, 1, 1, 1, 1, 1, 1, 1, 100, 300, -1);
        for (height, fee) in [(reduction - 1, 5_000), (reduction, 1_000)] {
            assert_eq!(
                zcashlc_zip317_marginal_fee_at(crate::NETWORK_ID_REGTEST, height),
                fee,
                "base {base_network_id}, height {height}"
            );
        }
    }
}

/// A regtest network on which NU7 never activates never takes the reduction.
#[test]
fn a_regtest_network_without_nu7_keeps_the_fee_before_the_reduction() {
    let _custom_network = crate::lock_custom_network();
    crate::zcashlc_set_custom_network(
        crate::NETWORK_ID_REGTEST,
        1,
        1,
        1,
        1,
        1,
        1,
        1,
        1,
        1,
        100,
        -1,
        -1,
    );
    assert_eq!(
        zcashlc_zip317_marginal_fee_at(crate::NETWORK_ID_REGTEST, u32::MAX),
        5_000
    );
}
