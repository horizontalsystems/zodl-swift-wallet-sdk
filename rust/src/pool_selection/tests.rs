//! Tests for proposals from chosen pools.
//!
//! The proposals run against `zcash_client_backend`'s synthetic test wallet, funded in more than
//! one pool, so each test shows that the pools it chose are the only ones drawn on, including
//! when another pool could have paid. The FFI entry points are exercised only where a choice of
//! pools is refused, before any wallet is read.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::ptr;

use transparent::bundle::{OutPoint, TxOut};
use zcash_address::unified::{self, Encoding as _};
use zcash_client_backend::{
    data_api::{
        Account as _, WalletRead, WalletWrite,
        testing::{AddressType, TestBuilder, TestState},
    },
    keys::{UnifiedAddressRequest, transparent::TransparentKeyScope},
    wallet::WalletTransparentOutput,
    zip321::Payment,
};
use zcash_client_sqlite::{
    ReceivedNoteId,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_keys::address::{Address, TransparentReceiver, UnifiedAddress};
use zcash_primitives::{
    block::BlockHash, transaction::fees::transparent::PQ_OUTPUT_DUST_THRESHOLD,
};
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};

use super::*;
use crate::error_report::{ErrorKind, Shortfall};
use crate::send_max::{self, SendMaxRequest};
use crate::size_bound::TransactionSizeBound;

/// A synthetic wallet with one account, as `zcash_client_backend`'s test harness builds it.
type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// A proposal over a [`TestWallet`].
type TestProposal = TransferProposal<ReceivedNoteId>;

/// The `context` the tests classify under.
const CONTEXT: &str = "propose_transfer_from_pools";

/// Received funds need ten confirmations under the default confirmations policy.
const CONFIRMATIONS: usize = 10;

/// The Sapling notes [`mixed_wallet`] receives: 130,000 zatoshis together.
const SAPLING_NOTES: [u64; 2] = [60_000, 70_000];

/// The Orchard notes [`mixed_wallet`] receives: 500,000 zatoshis together, enough to pay
/// anything the Sapling notes cannot.
const ORCHARD_NOTES: [u64; 2] = [200_000, 300_000];

/// What a transfer that either pool can cover pays.
const SMALL_PAYMENT: u64 = 50_000;

/// What a transfer that only the Orchard notes can cover pays: more than the Sapling notes hold.
const LARGE_PAYMENT: u64 = 150_000;

/// The value of the transparent output [`transparent_wallet`] receives.
const UTXO_VALUE: u64 = 150_000;

/// The ZIP 317 fee of a single-transaction send-max whose inputs and output fit in the grace
/// actions, as `send_max::tests` computes it.
fn minimum_fee() -> u64 {
    zcash_primitives::transaction::fees::zip317::MINIMUM_FEE.into_u64()
}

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
/// [`ORCHARD_NOTES`]. Returns the height of the first block it received a note in.
fn mixed_wallet() -> (TestWallet, BlockHeight) {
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
    (st, first)
}

/// [`mixed_wallet`] that has also received one transparent output of [`UTXO_VALUE`] at its
/// default transparent receiver, mined as long ago as its first note. Returns the output's
/// outpoint.
fn transparent_wallet() -> (TestWallet, OutPoint) {
    let (mut st, first) = mixed_wallet();
    let account = st.test_account().unwrap().id();
    let address = st
        .wallet()
        .get_last_generated_address_matching(account, UnifiedAddressRequest::AllAvailableKeys)
        .unwrap()
        .expect("the account has an address");
    let receiver = *address
        .transparent()
        .and_then(TransparentReceiver::legacy)
        .expect("a transparent receiver");
    let outpoint = OutPoint::new([1; 32], 0);
    let utxo = WalletTransparentOutput::from_parts(
        outpoint.clone(),
        TxOut::new(
            Zatoshis::const_from_u64(UTXO_VALUE),
            receiver.script().into(),
        ),
        Some(first),
        Some(account),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .expect("a transparent recipient");
    st.wallet_mut()
        .put_received_transparent_utxo(&utxo)
        .unwrap();
    (st, outpoint)
}

/// An Orchard-only unified address that belongs to nobody in the test wallet.
fn orchard_recipient(st: &TestWallet) -> ZcashAddress {
    let key = orchard::keys::SpendingKey::from_bytes([9; 32]).unwrap();
    let address =
        orchard::keys::FullViewingKey::from(&key).address_at(0u32, orchard::keys::Scope::External);
    let ua = UnifiedAddress::from_receivers(Some(address), None, None, None, None)
        .expect("an Orchard receiver");
    Address::from(ua).to_zcash_address(st.network())
}

/// A Sapling address that belongs to nobody in the test wallet.
fn sapling_recipient(st: &TestWallet) -> ZcashAddress {
    let (_, address) = sapling::zip32::ExtendedSpendingKey::master(&[9; 32])
        .expect("the seed is long enough")
        .to_diversifiable_full_viewing_key()
        .default_address();
    Address::from(address).to_zcash_address(st.network())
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

/// A transfer of `value` to `recipient` under `spend_policy`, as the FFI proposes it for an
/// account that is not on a Ledger device.
fn transfer(recipient: ZcashAddress, value: u64, spend_policy: SpendPolicy) -> TransferRequest {
    let payment = Payment::without_memo(recipient, Zatoshis::const_from_u64(value));
    TransferRequest {
        payments: TransactionRequest::new(vec![payment]).unwrap(),
        spend_policy,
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

/// The pools of the notes a proposal spends, across all of its steps.
fn spent_pools(proposal: &TestProposal) -> BTreeSet<ShieldedPool> {
    proposal
        .steps()
        .iter()
        .filter_map(|step| step.shielded_inputs())
        .flat_map(|inputs| inputs.notes().iter().map(|note| note.note().pool()))
        .collect()
}

/// The number of notes a proposal spends, across all of its steps.
fn spent_note_count(proposal: &TestProposal) -> usize {
    proposal
        .steps()
        .iter()
        .filter_map(|step| step.shielded_inputs())
        .map(|inputs| inputs.notes().len())
        .sum()
}

/// The transparent outputs a proposal spends, across all of its steps.
fn spent_outpoints(proposal: &TestProposal) -> Vec<OutPoint> {
    proposal
        .steps()
        .iter()
        .flat_map(|step| {
            step.transparent_inputs()
                .iter()
                .map(|input| input.outpoint().clone())
        })
        .collect()
}

/// The fee of all of a proposal's transactions together.
fn total_fee(proposal: &TestProposal) -> u64 {
    proposal
        .steps()
        .iter()
        .map(|step| step.balance().fee_required())
        .sum::<Option<Zatoshis>>()
        .expect("fees are in range")
        .into_u64()
}

/// The total a proposal pays to its recipients, across all of its steps.
fn payment_total(proposal: &TestProposal) -> u64 {
    proposal
        .steps()
        .iter()
        .map(|step| {
            step.transaction_request()
                .total()
                .expect("payments are in range")
                .unwrap_or(Zatoshis::ZERO)
        })
        .sum::<Option<Zatoshis>>()
        .expect("payments are in range")
        .into_u64()
}

// The pool bit set

#[test]
fn every_pool_set_holds_exactly_the_pools_its_bits_name() {
    for bits in 1..=(SAPLING | ORCHARD | IRONWOOD) {
        let pools = shielded_pools(bits, CONTEXT).expect("a known, non-empty pool set");
        let expected: Vec<ShieldedPool> = [
            (SAPLING, ShieldedPool::Sapling),
            (ORCHARD, ShieldedPool::Orchard),
            (IRONWOOD, ShieldedPool::Ironwood),
        ]
        .into_iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, pool)| pool)
        .collect();
        assert_eq!(pools, expected.as_slice(), "bits {bits:#b}");
    }
}

#[test]
fn no_pool_selected_is_refused() {
    let e = shielded_pools(0, CONTEXT).expect_err("an empty pool set is refused");

    assert_eq!(e.kind(), ErrorKind::NoteSelectionFailed);
    assert_eq!(e.message(), "no shielded pool selected");
}

#[test]
fn an_unknown_pool_bit_is_refused() {
    for bits in [1 << 3, ORCHARD | (1 << 3), SAPLING | (1 << 31), u32::MAX] {
        let e = shielded_pools(bits, CONTEXT).expect_err("an unknown pool is refused");

        assert_eq!(e.kind(), ErrorKind::NoteSelectionFailed, "bits {bits:#b}");
        assert_eq!(e.message(), "unknown pool", "bits {bits:#b}");
    }
}

// Transfers

/// The recipient is a Sapling address, which the Sapling notes could pay without crossing
/// pools, so only the chosen pool keeps them out of the proposal.
#[test]
fn a_transfer_from_orchard_spends_only_orchard_notes() {
    let (mut st, _) = mixed_wallet();
    let pools = shielded_pools(ORCHARD, CONTEXT).unwrap();
    let request = transfer(
        sapling_recipient(&st),
        SMALL_PAYMENT,
        shielded_spend_policy(pools),
    );

    let proposal = propose(&mut st, request).expect("proposes the transfer");

    assert_eq!(
        spent_pools(&proposal),
        BTreeSet::from([ShieldedPool::Orchard])
    );
    assert!(spent_outpoints(&proposal).is_empty());
}

/// The recipient is an Orchard address, which the Orchard notes could pay without crossing
/// pools, so only the chosen pool keeps them out of the proposal.
#[test]
fn a_transfer_from_sapling_spends_only_sapling_notes() {
    let (mut st, _) = mixed_wallet();
    let pools = shielded_pools(SAPLING, CONTEXT).unwrap();
    let request = transfer(
        orchard_recipient(&st),
        SMALL_PAYMENT,
        shielded_spend_policy(pools),
    );

    let proposal = propose(&mut st, request).expect("proposes the transfer");

    assert_eq!(
        spent_pools(&proposal),
        BTreeSet::from([ShieldedPool::Sapling])
    );
    assert!(spent_outpoints(&proposal).is_empty());
}

/// The Orchard notes could pay what the Sapling notes cannot, as the unrestricted proposal
/// shows, but a transfer from Sapling alone counts only the Sapling notes.
#[test]
fn a_transfer_beyond_the_chosen_pool_is_insufficient_funds() {
    let (mut st, _) = mixed_wallet();
    let recipient = orchard_recipient(&st);
    let unrestricted = transfer(recipient.clone(), LARGE_PAYMENT, SpendPolicy::default());
    propose(&mut st, unrestricted).expect("the wallet as a whole can pay");
    let pools = shielded_pools(SAPLING, CONTEXT).unwrap();

    let e = propose(
        &mut st,
        transfer(recipient, LARGE_PAYMENT, shielded_spend_policy(pools)),
    )
    .expect_err("the Sapling notes cannot pay");

    assert_eq!(e.kind(), ErrorKind::InsufficientFunds);
    let Shortfall { available, .. } = e.amounts().expect("a shortfall");
    assert_eq!(available.into_u64(), SAPLING_NOTES.iter().sum::<u64>());
}

/// Before NU8 a post-quantum receiver cannot be paid, so a transfer to a unified address with no
/// other receiver is refused as having no receiver this wallet can pay, as the send-max is,
/// whichever funds it spends: every pool (`zcashlc_propose_transfer` and
/// `zcashlc_propose_transfer_from_uri`), chosen pools (`zcashlc_propose_transfer_from_pools`) or
/// transparent funds (`zcashlc_propose_transparent_transfer`). The wallet can pay from each.
#[test]
fn a_transfer_to_a_post_quantum_only_address_is_unsupported_before_nu8() {
    let (mut st, _) = transparent_wallet();
    let recipient = post_quantum_only_recipient(&st);
    let encoded = recipient.encode();
    let policies = [
        ("every pool", SpendPolicy::default()),
        (
            "Orchard",
            shielded_spend_policy(shielded_pools(ORCHARD, CONTEXT).unwrap()),
        ),
        ("transparent funds", transparent_spend_policy()),
    ];

    for (funds, spend_policy) in policies {
        let e = propose(
            &mut st,
            transfer(recipient.clone(), SMALL_PAYMENT, spend_policy),
        )
        .expect_err("a post-quantum receiver cannot be paid before NU8");

        assert_eq!(e.kind(), ErrorKind::NoSupportedReceivers, "{funds}");
        let rendered = e.to_string();
        assert_eq!(rendered, format!("{CONTEXT}: {}", e.message()), "{funds}");
        assert!(!rendered.contains(&encoded), "{funds}: {rendered}");
    }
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

    let e = propose(
        &mut st,
        transfer(recipient.clone(), below, SpendPolicy::default()),
    )
    .expect_err("a post-quantum output below the dust threshold is refused");

    assert_eq!(e.kind(), ErrorKind::InvalidAmount);
    let rendered = e.to_string();
    assert_eq!(rendered, format!("{CONTEXT}: {}", e.message()));
    assert!(!rendered.contains(&encoded), "{rendered}");
    assert!(!rendered.contains(&below.to_string()), "{rendered}");

    propose(
        &mut st,
        transfer(recipient, threshold, SpendPolicy::default()),
    )
    .expect("a post-quantum output of the dust threshold itself is proposed");
}

// Send-max

#[test]
fn a_send_max_from_sapling_spends_every_sapling_note_and_no_orchard_note() {
    let (mut st, _) = mixed_wallet();
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let request = SendMaxRequest {
        pools: shielded_pools(SAPLING, CONTEXT).unwrap(),
        mode: MaxSpendMode::MaxSpendable,
        recipient: orchard_recipient(&st),
        memo: None,
        confirmations_policy: ConfirmationsPolicy::default(),
        size_bound: TransactionSizeBound::CONSENSUS,
    };

    let proposal = send_max::propose(st.wallet_mut(), &network, account, request, CONTEXT)
        .expect("proposes the send-max");

    assert_eq!(
        spent_pools(&proposal),
        BTreeSet::from([ShieldedPool::Sapling])
    );
    assert_eq!(spent_note_count(&proposal), SAPLING_NOTES.len());
    assert_eq!(
        payment_total(&proposal) + total_fee(&proposal),
        SAPLING_NOTES.iter().sum::<u64>()
    );
    assert!(total_fee(&proposal) >= minimum_fee());
}

// Transparent transfers

#[test]
fn a_transparent_transfer_spends_only_the_transparent_output() {
    let (mut st, outpoint) = transparent_wallet();
    let request = transfer(
        orchard_recipient(&st),
        SMALL_PAYMENT,
        transparent_spend_policy(),
    );

    let proposal = propose(&mut st, request).expect("proposes the transfer");

    assert_eq!(spent_outpoints(&proposal), vec![outpoint]);
    assert!(spent_pools(&proposal).is_empty());
}

/// The shielded notes could pay, but a transparent transfer never spends them.
#[test]
fn a_transparent_transfer_without_transparent_funds_is_insufficient_funds() {
    let (mut st, _) = mixed_wallet();
    let request = transfer(
        orchard_recipient(&st),
        SMALL_PAYMENT,
        transparent_spend_policy(),
    );

    let e = propose(&mut st, request).expect_err("there is nothing transparent to spend");

    assert_eq!(e.kind(), ErrorKind::InsufficientFunds);
}

// The FFI entry points refuse a pool set before reading the wallet.

/// The classification of the last error set on this thread, read through the C entry point.
fn take_last_error() -> (u32, String) {
    let (kind, message, _, _) =
        crate::error_report::tests::take_report().expect("a last error must be set");
    (kind, message)
}

fn no_confirmations_override() -> ffi::ConfirmationsPolicy {
    ffi::ConfirmationsPolicy {
        trusted: 0,
        untrusted: 0,
        allow_zero_conf_shielding: false,
    }
}

#[test]
fn the_ffi_refuses_an_empty_or_unknown_pool_set() {
    let (_dir, path) = crate::test_support::temp_wallet_db(crate::NETWORK_ID_TESTNET);
    let account = [0u8; 16];
    let to = CString::new("ztestsapling1invalid").unwrap();
    for (bits, message) in [(0, "no shielded pool selected"), (1 << 3, "unknown pool")] {
        let transfer = unsafe {
            crate::zcashlc_propose_transfer_from_pools(
                path.as_ptr(),
                path.len(),
                account.as_ptr(),
                to.as_ptr(),
                i64::try_from(SMALL_PAYMENT).unwrap(),
                ptr::null(),
                crate::NETWORK_ID_TESTNET,
                no_confirmations_override(),
                bits,
                ffi::FfiTransactionSizeBound::CONSENSUS,
            )
        };
        assert!(transfer.is_null());
        assert_eq!(
            take_last_error(),
            (ErrorKind::NoteSelectionFailed as u32, message.to_owned())
        );

        let send_max = unsafe {
            crate::zcashlc_propose_send_max_from_pools(
                path.as_ptr(),
                path.len(),
                crate::NETWORK_ID_TESTNET,
                account.as_ptr(),
                to.as_ptr(),
                ptr::null(),
                ffi::MaxSpendMode::MaxSpendable,
                no_confirmations_override(),
                bits,
                ffi::FfiTransactionSizeBound::CONSENSUS,
            )
        };
        assert!(send_max.is_null());
        assert_eq!(
            take_last_error(),
            (ErrorKind::NoteSelectionFailed as u32, message.to_owned())
        );
    }
}
