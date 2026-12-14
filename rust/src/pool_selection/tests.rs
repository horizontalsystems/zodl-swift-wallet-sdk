//! Tests for transfer proposals.
//!
//! The proposals run against `zcash_client_backend`'s synthetic test wallet.

use zcash_address::unified::{self, Encoding as _};
use zcash_client_backend::{
    data_api::{
        Account as _,
        testing::{AddressType, TestBuilder, TestState},
    },
    zip321::Payment,
};
use zcash_client_sqlite::{
    ReceivedNoteId,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_primitives::{
    block::BlockHash, transaction::fees::transparent::PQ_OUTPUT_DUST_THRESHOLD,
};
use zcash_protocol::local_consensus::LocalNetwork;

use super::*;
use crate::error_report::ErrorKind;
use crate::size_bound::TransactionSizeBound;

/// A synthetic wallet with one account, as `zcash_client_backend`'s test harness builds it.
type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// A proposal over a [`TestWallet`].
type TestProposal = TransferProposal<ReceivedNoteId>;

/// The `context` the tests classify under.
const CONTEXT: &str = "propose_transfer";

/// Received funds need ten confirmations under the default confirmations policy.
const CONFIRMATIONS: usize = 10;

/// The Sapling notes [`mixed_wallet`] receives: 130,000 zatoshis together.
const SAPLING_NOTES: [u64; 2] = [60_000, 70_000];

/// The Orchard notes [`mixed_wallet`] receives: 500,000 zatoshis together, enough to pay
/// anything the Sapling notes cannot.
const ORCHARD_NOTES: [u64; 2] = [200_000, 300_000];

/// What a transfer that either pool can cover pays.
const SMALL_PAYMENT: u64 = 50_000;

fn sapling_dfvk(st: &TestWallet) -> sapling::zip32::DiversifiableFullViewingKey {
    st.test_account()
        .unwrap()
        .usk()
        .sapling()
        .expect("a seed-derived key holds Sapling")
        .to_diversifiable_full_viewing_key()
}

fn orchard_fvk(st: &TestWallet) -> orchard::keys::FullViewingKey {
    orchard::keys::FullViewingKey::from(
        st.test_account()
            .unwrap()
            .usk()
            .orchard()
            .expect("a seed-derived key holds Orchard"),
    )
}

/// A wallet that has scanned nothing.
fn unscanned_wallet() -> TestWallet {
    TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
}

/// A wallet on [`nu8_network`](crate::test_networks::nu8_network), where a post-quantum receiver
/// is payable, holding one spendable Orchard note of the larger of [`ORCHARD_NOTES`].
fn nu8_wallet() -> TestWallet {
    let mut st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(crate::test_networks::nu8_network())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let orchard = orchard_fvk(&st);
    let (first, _, _) = st.generate_next_block(
        &orchard,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(ORCHARD_NOTES[1]),
    );
    for _ in 0..CONFIRMATIONS {
        st.generate_empty_block();
    }
    let tip = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(
        first,
        usize::try_from(u32::from(tip) - u32::from(first) + 1).unwrap(),
    );
    st
}

/// A wallet holding spendable Sapling notes of [`SAPLING_NOTES`] and Orchard notes of
/// [`ORCHARD_NOTES`].
fn mixed_wallet() -> TestWallet {
    let mut st = unscanned_wallet();
    let sapling = sapling_dfvk(&st);
    let orchard = orchard_fvk(&st);
    let mut heights = vec![];
    for value in SAPLING_NOTES {
        let (height, _, _) = st.generate_next_block(
            &sapling,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(value),
        );
        heights.push(height);
    }
    for value in ORCHARD_NOTES {
        let (height, _, _) = st.generate_next_block(
            &orchard,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(value),
        );
        heights.push(height);
    }
    for _ in 0..CONFIRMATIONS {
        st.generate_empty_block();
    }
    let first = heights[0];
    let tip = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(
        first,
        usize::try_from(u32::from(tip) - u32::from(first) + 1).unwrap(),
    );
    st
}

/// A revision 2 unified address whose only receiver is a post-quantum P2SH receiver (ZIP 273),
/// decoded from its encoding as the FFI decodes a recipient.
fn post_quantum_only_recipient(st: &TestWallet) -> ZcashAddress {
    let ua = unified::Address::try_from_items(
        unified::Revision::R2,
        vec![unified::Uitem::Data(unified::Receiver::PqP2sh(
            unified::PqP2shReceiver::from_parts(unified::PqScheme::BONSAI, [0x5A; 32]),
        ))],
    )
    .expect("a post-quantum P2SH receiver alone is valid at revision 2");
    let encoded = ua.encode(&st.network().network_type());
    recipient(&encoded, CONTEXT).expect("the address decodes")
}

/// A transfer of `value` to `recipient` under the default [`SpendPolicy`], as the FFI proposes it
/// for an account that is not on a Ledger device.
fn transfer(recipient: ZcashAddress, value: u64) -> TransferRequest {
    let payment = Payment::without_memo(recipient, Zatoshis::const_from_u64(value));
    TransferRequest {
        payments: TransactionRequest::new(vec![payment]).unwrap(),
        spend_policy: SpendPolicy::default(),
        split_policy: crate::change_split_policy(None),
        confirmations_policy: ConfirmationsPolicy::default(),
        size_bound: TransactionSizeBound::CONSENSUS,
    }
}

/// [`propose_transfer`] against the test wallet's account.
fn propose(st: &mut TestWallet, request: TransferRequest) -> Result<TestProposal, ClassifiedError> {
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    propose_transfer(st.wallet_mut(), &network, account, request, CONTEXT)
}

// Transfers

/// Before NU8 a post-quantum receiver cannot be paid, so a transfer to a unified address with no
/// other receiver is refused as having no receiver this wallet can pay, as
/// `zcashlc_propose_send_max_transfer` refuses it. The wallet can pay from its funds.
#[test]
fn a_transfer_to_a_post_quantum_only_address_is_unsupported_before_nu8() {
    let mut st = mixed_wallet();
    let recipient = post_quantum_only_recipient(&st);
    let encoded = recipient.encode();

    let e = propose(&mut st, transfer(recipient, SMALL_PAYMENT))
        .expect_err("a post-quantum receiver cannot be paid before NU8");

    assert_eq!(e.kind(), ErrorKind::NoSupportedReceivers);
    let rendered = e.to_string();
    assert_eq!(rendered, format!("{CONTEXT}: {}", e.message()));
    assert!(!rendered.contains(&encoded), "{rendered}");
}

/// Once NU8 is active a post-quantum receiver is payable, but not below the smallest amount a
/// post-quantum output may carry. Upstream refuses such a payment only while the change strategy
/// rejects dust, which the SDK's strategy does (`zip317_helper`), so this pins that choice. The
/// refusal is an invalid amount whose message names neither the amount nor the address.
#[test]
fn a_transfer_below_the_post_quantum_dust_threshold_is_an_invalid_amount_after_nu8() {
    let mut st = nu8_wallet();
    let recipient = post_quantum_only_recipient(&st);
    let encoded = recipient.encode();
    let threshold = PQ_OUTPUT_DUST_THRESHOLD.into_u64();
    let below = threshold - 1;

    let e = propose(&mut st, transfer(recipient.clone(), below))
        .expect_err("a post-quantum output below the dust threshold is refused");

    assert_eq!(e.kind(), ErrorKind::InvalidAmount);
    let rendered = e.to_string();
    assert_eq!(rendered, format!("{CONTEXT}: {}", e.message()));
    assert!(!rendered.contains(&encoded), "{rendered}");
    assert!(!rendered.contains(&below.to_string()), "{rendered}");

    propose(&mut st, transfer(recipient, threshold))
        .expect("a post-quantum output of the dust threshold itself is proposed");
}
