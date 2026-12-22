//! Tests for [`super::propose`] and its failure classification.
//!
//! The wallet tests run against `zcash_client_backend`'s synthetic test wallet, so every
//! category a real wallet can reach is produced by a real proposal: insufficient funds, a memo
//! for a transparent or TEX recipient, a wallet that has not scanned, and a send-max of more
//! notes than one transaction can relay. A unified address whose only receiver is post-quantum is proposed
//! as a version 7 transaction on a network where NU8 is active, and refused as having no
//! receiver this wallet can pay before it. Upstream's own refusal of a recipient with no payable
//! receiver cannot be produced for any other unified address (with the `orchard` feature enabled
//! it can pay all of them), so that form, and the alternative forms the other categories can
//! take, are covered with constructed errors.

use std::collections::BTreeSet;
use std::convert::Infallible;

use transparent::address::TransparentAddress;
use zcash_address::unified::{self, Encoding as _};
use zcash_client_backend::data_api::{
    Account as _,
    error::Error as DataApiError,
    testing::{AddressType, FakeCompactOutput, TestBuilder, TestState},
    wallet::input_selection::GreedyInputSelectorError,
};
use zcash_client_sqlite::{
    ReceivedNoteId,
    testing::{
        BlockCache,
        db::{TestDb, TestDbFactory},
    },
};
use zcash_keys::address::{Address, UnifiedAddress};
use zcash_primitives::block::BlockHash;
use zcash_primitives::transaction::TxVersion;
use zcash_protocol::{
    PoolType, consensus::BlockHeight, local_consensus::LocalNetwork, value::Zatoshis,
};

use super::*;
use crate::error_report::Shortfall;
use crate::test_networks::nu8_network;

mod bounded;
pub(crate) mod migration_lanes;

/// A synthetic wallet with one account, as `zcash_client_backend`'s test harness builds it.
pub(crate) type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// A send-max proposal over a [`TestWallet`].
type TestProposal = SendMaxProposal<ReceivedNoteId>;

/// The `context` the tests classify under.
const CONTEXT: &str = "propose_send_max_transfer";

/// The value of each note [`funded_wallet`] receives.
const NOTE_VALUE: u64 = 100_000;

/// The ZIP 317 fee of a single-transaction send-max whose inputs and output all fit in the
/// grace actions' minimum of one Orchard bundle: librustzcash's `minimum_fee`, the marginal fee
/// times the grace actions, so no fee literal is restated here. It is taken on mainnet below the
/// ZIP 2009 fee reduction, where the marginal fee is the one the test networks charge.
fn minimum_fee() -> u64 {
    zcash_primitives::transaction::fees::zip317::minimum_fee(
        &zcash_protocol::consensus::MAIN_NETWORK,
        zcash_protocol::consensus::BlockHeight::from_u32(3_000_000),
    )
    .into_u64()
}

/// Received funds need ten confirmations under the default confirmations policy.
const CONFIRMATIONS: usize = 10;

/// A wallet on the default test network that has scanned nothing.
fn unscanned_wallet() -> TestWallet {
    unscanned_wallet_on(TestBuilder::<(), ()>::DEFAULT_NETWORK)
}

/// A wallet on `network` that has scanned nothing.
fn unscanned_wallet_on(network: LocalNetwork) -> TestWallet {
    TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(network)
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build()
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

/// Mines `count` empty blocks.
fn mine_empty_blocks(st: &mut TestWallet, count: usize) {
    for _ in 0..count {
        st.generate_empty_block();
    }
}

/// Scans every cached block from `from` to the tip.
fn scan_from(st: &mut TestWallet, from: BlockHeight) {
    let tip = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(
        from,
        usize::try_from(u32::from(tip) - u32::from(from) + 1).unwrap(),
    );
}

/// A wallet holding one spendable Orchard note of each value in `values`. With no values, the
/// wallet has scanned one empty block, so it knows the chain tip.
fn wallet_with_orchard_notes(values: &[u64]) -> TestWallet {
    wallet_with_orchard_notes_on(TestBuilder::<(), ()>::DEFAULT_NETWORK, values)
}

/// [`wallet_with_orchard_notes`] on `network`.
fn wallet_with_orchard_notes_on(network: LocalNetwork, values: &[u64]) -> TestWallet {
    let mut st = unscanned_wallet_on(network);
    let fvk = orchard_fvk(&st);
    let heights: Vec<BlockHeight> = values
        .iter()
        .map(|value| {
            st.generate_next_block(
                &fvk,
                AddressType::DefaultExternal,
                Zatoshis::const_from_u64(*value),
            )
            .0
        })
        .collect();
    let first = match heights.first() {
        Some(height) => *height,
        None => st.generate_empty_block().0,
    };
    mine_empty_blocks(&mut st, CONFIRMATIONS);
    scan_from(&mut st, first);
    st
}

/// A wallet whose only funds are one spendable Orchard note of [`NOTE_VALUE`].
fn funded_wallet() -> TestWallet {
    wallet_with_orchard_notes(&[NOTE_VALUE])
}

/// The transparent receiver of an account outside the test wallet.
const OUTSIDE_TRANSPARENT: [u8; 20] = [7; 20];

/// An Orchard-only unified address that belongs to nobody in the test wallet.
fn external_recipient(st: &TestWallet) -> ZcashAddress {
    let key = orchard::keys::SpendingKey::from_bytes([9; 32]).unwrap();
    let address =
        orchard::keys::FullViewingKey::from(&key).address_at(0u32, orchard::keys::Scope::External);
    let ua = UnifiedAddress::from_receivers(Some(address), None, None, None, None)
        .expect("an Orchard receiver");
    Address::from(ua).to_zcash_address(st.network())
}

/// A transparent P2PKH address that belongs to nobody in the test wallet.
fn transparent_recipient(st: &TestWallet) -> ZcashAddress {
    Address::Transparent(TransparentAddress::PublicKeyHash(OUTSIDE_TRANSPARENT))
        .to_zcash_address(st.network())
}

/// A ZIP 320 (TEX) address that belongs to nobody in the test wallet.
fn tex_recipient(st: &TestWallet) -> ZcashAddress {
    Address::Tex(OUTSIDE_TRANSPARENT).to_zcash_address(st.network())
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
    crate::pool_selection::recipient(&encoded, CONTEXT).expect("the address decodes")
}

fn memo() -> Option<MemoBytes> {
    Some(MemoBytes::from_bytes(b"gift").unwrap())
}

/// The user's Send Max: every shielded pool, only what is spendable now.
fn user_send_max(recipient: ZcashAddress, memo: Option<MemoBytes>) -> SendMaxRequest {
    SendMaxRequest {
        pools: &SEND_MAX_POOLS,
        mode: MaxSpendMode::MaxSpendable,
        recipient,
        memo,
        confirmations_policy: ConfirmationsPolicy::default(),
        size_bound: TransactionSizeBound::CONSENSUS,
    }
}

/// [`propose`] against the test wallet's account.
fn propose_max(
    st: &mut TestWallet,
    request: SendMaxRequest,
) -> Result<TestProposal, ClassifiedError> {
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    propose(st.wallet_mut(), &network, account, request, CONTEXT)
}

/// The classification of a send-max the wallet refuses.
fn refusal(st: &mut TestWallet, request: SendMaxRequest) -> ClassifiedError {
    propose_max(st, request).expect_err("the send-max is refused")
}

/// The fee of all of a proposal's transactions together.
fn total_fee(proposal: &TestProposal) -> Zatoshis {
    proposal
        .steps()
        .iter()
        .map(|step| step.balance().fee_required())
        .sum::<Option<Zatoshis>>()
        .expect("fees are in range")
}

/// The total a proposal pays to its recipients, across all of its steps.
fn payment_total(proposal: &TestProposal) -> Zatoshis {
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
}

/// The number of notes a proposal spends, across all of its steps.
fn spent_note_count(proposal: &TestProposal) -> usize {
    proposal
        .steps()
        .iter()
        .filter_map(|step| step.shielded_inputs())
        .flat_map(|inputs| inputs.notes().iter().map(|note| *note.internal_note_id()))
        .collect::<BTreeSet<_>>()
        .len()
}

/// Every message names the call site and carries none of the values involved.
fn assert_redacted(e: &ClassifiedError, values: &[&str]) {
    let rendered = e.to_string();
    assert!(
        rendered.starts_with("propose_send_max_transfer: "),
        "{rendered}"
    );
    for value in values {
        assert!(!rendered.contains(value), "{rendered} contains {value}");
    }
}

// Proposals

#[test]
fn send_max_pays_the_whole_balance_less_the_fee() {
    let mut st = funded_wallet();
    let recipient = external_recipient(&st);

    let max = propose_max(&mut st, user_send_max(recipient, None)).expect("proposes the send-max");

    assert_eq!(u64::from(total_fee(&max)), minimum_fee());
    assert_eq!(u64::from(payment_total(&max)), NOTE_VALUE - minimum_fee());
    assert_eq!(spent_note_count(&max), 1);
}

// Error classification, against a wallet

#[test]
fn a_wallet_with_nothing_spendable_is_insufficient_funds() {
    let mut st = wallet_with_orchard_notes(&[]);
    let recipient = external_recipient(&st);

    let e = refusal(&mut st, user_send_max(recipient, None));

    assert_eq!(e.kind(), ErrorKind::InsufficientFunds);
    assert_eq!(e.amounts().map(|s| s.available), Some(Zatoshis::ZERO));
}

/// A balance the fee would consume entirely is refused by input selection with
/// `InsufficientFunds`, carrying the balance and the fee plus one zatoshi.
#[test]
fn a_balance_that_does_not_exceed_the_fee_is_insufficient_funds() {
    const BELOW_FEE: u64 = 9_000;
    let mut st = wallet_with_orchard_notes(&[BELOW_FEE]);
    let recipient = external_recipient(&st);

    let e = refusal(&mut st, user_send_max(recipient, None));

    assert_eq!(e.kind(), ErrorKind::InsufficientFunds);
    assert_eq!(
        e.amounts(),
        Some(Shortfall {
            available: Zatoshis::const_from_u64(BELOW_FEE),
            required: Zatoshis::const_from_u64(minimum_fee() + 1),
        })
    );
    assert_redacted(&e, &["9000", &(minimum_fee() + 1).to_string()]);
}

#[test]
fn a_memo_to_a_transparent_recipient_is_rejected() {
    let mut st = funded_wallet();
    let recipient = transparent_recipient(&st);
    let encoded = recipient.encode();

    let e = refusal(&mut st, user_send_max(recipient, memo()));

    assert_eq!(e.kind(), ErrorKind::TransparentMemo);
    assert_redacted(&e, &[&encoded, "gift"]);
}

#[test]
fn a_memo_to_a_tex_recipient_is_rejected() {
    let mut st = funded_wallet();
    let recipient = tex_recipient(&st);
    let encoded = recipient.encode();

    let e = refusal(&mut st, user_send_max(recipient, memo()));

    assert_eq!(e.kind(), ErrorKind::TransparentMemo);
    assert_redacted(&e, &[&encoded, "gift"]);
}

/// After NU8 a unified address whose only receiver is post-quantum is paid by a version 7
/// transaction: one post-quantum output, and the fee is the rest of the balance.
#[test]
fn a_post_quantum_only_recipient_gets_a_version_7_send_max_after_nu8() {
    let mut st = wallet_with_orchard_notes_on(nu8_network(), &[NOTE_VALUE]);
    let recipient = post_quantum_only_recipient(&st);

    let max = propose_max(&mut st, user_send_max(recipient, None)).expect("proposes the send-max");

    assert_eq!(max.proposed_version(), Some(TxVersion::V7));
    assert_eq!(max.steps().len(), 1);
    let step = max.steps().first();
    assert_eq!(step.transaction_request().payments().len(), 1);
    assert_eq!(
        step.payment_pools().values().collect::<Vec<_>>(),
        vec![&PoolType::TRANSPARENT]
    );
    assert_eq!(
        payment_total(&max) + total_fee(&max),
        Some(Zatoshis::const_from_u64(NOTE_VALUE))
    );
    assert_eq!(spent_note_count(&max), 1);
}

/// Before NU8 the same recipient is refused when the send-max is proposed, as any recipient with
/// no receiver this wallet can pay, whichever pools the send-max spends from.
#[test]
fn a_post_quantum_only_recipient_is_unsupported_before_nu8() {
    let mut st = funded_wallet();
    let recipient = post_quantum_only_recipient(&st);
    let encoded = recipient.encode();

    let all_pools = user_send_max(recipient.clone(), None);
    let orchard_only = SendMaxRequest {
        pools: &[ShieldedPool::Orchard],
        ..user_send_max(recipient, None)
    };
    for request in [all_pools, orchard_only] {
        let pools = request.pools;
        let e = refusal(&mut st, request);

        assert_eq!(e.kind(), ErrorKind::NoSupportedReceivers, "{pools:?}");
        assert_redacted(&e, &[&encoded]);
    }
}

#[test]
fn a_wallet_that_has_not_scanned_requires_sync() {
    let mut st = unscanned_wallet();
    let recipient = external_recipient(&st);

    let e = refusal(&mut st, user_send_max(recipient, None));

    assert_eq!(e.kind(), ErrorKind::ScanRequired);
}

/// Far more Orchard notes than one transaction can spend within the relay limit of ZIP 273 (an
/// Orchard action with its signature and its share of the proof is a little over 3 kB, so the
/// limit of 320,000 bytes holds about 100 of them), and more than a 2 MB block holds.
const TOO_MANY_NOTES: usize = 700;

/// Notes per block when receiving [`TOO_MANY_NOTES`], to keep the chain short.
const NOTES_PER_BLOCK: usize = 50;

/// Receives `count` Orchard notes, each worth more than the marginal fee it costs to spend, at
/// most [`NOTES_PER_BLOCK`] to a block, and returns the height of the first block.
fn receive_many_orchard_notes(st: &mut TestWallet, count: usize) -> BlockHeight {
    let output = FakeCompactOutput::new(
        orchard_fvk(st),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(minimum_fee()),
    );
    let mut remaining = count;
    let mut first = None;
    while remaining > 0 {
        let in_block = remaining.min(NOTES_PER_BLOCK);
        let height = st
            .generate_next_block_multi(&vec![output.clone(); in_block])
            .0;
        first.get_or_insert(height);
        remaining -= in_block;
    }
    first.expect("at least one note")
}

/// A wallet holding `count` spendable Orchard notes, as [`receive_many_orchard_notes`] receives
/// them.
fn wallet_with_note_count(count: usize) -> TestWallet {
    let mut st = unscanned_wallet();
    let first = receive_many_orchard_notes(&mut st, count);
    mine_empty_blocks(&mut st, CONFIRMATIONS);
    scan_from(&mut st, first);
    st
}

/// A wallet holding [`TOO_MANY_NOTES`] spendable Orchard notes.
fn wallet_with_too_many_notes() -> TestWallet {
    wallet_with_note_count(TOO_MANY_NOTES)
}

/// A send-max that would spend more notes than one transaction can relay is refused when it is
/// proposed.
#[test]
fn a_send_max_of_too_many_notes_is_too_large() {
    let mut st = wallet_with_too_many_notes();
    let recipient = external_recipient(&st);

    let e = refusal(&mut st, user_send_max(recipient, None));

    assert_eq!(e.kind(), ErrorKind::TransactionTooLarge);
    assert_eq!(e.amounts(), None);
    assert_redacted(&e, &["700"]);
}

/// The Sapling notes it takes to exceed ZIP 218's limit on the spends and outputs of one
/// transaction, with the payment's own output. Sapling is the pool whose limit a transaction
/// reaches before the relay limit of ZIP 273: that many spends are about a third of the relay
/// limit, where Orchard's actions reach it first.
const SAPLING_NOTES_OVER_ZIP_218: usize = zcash_protocol::zip218::SAPLING_BLOCK_IO_LIMIT + 1;

/// A wallet on `network` holding `count` spendable Sapling notes, at most [`NOTES_PER_BLOCK`] to
/// a block.
fn wallet_with_sapling_notes_on(network: LocalNetwork, count: usize) -> TestWallet {
    let mut st = unscanned_wallet_on(network);
    let output = FakeCompactOutput::new(
        st.test_account_sapling().unwrap().clone(),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(NOTE_VALUE),
    );
    let mut remaining = count;
    let mut first = None;
    while remaining > 0 {
        let in_block = remaining.min(NOTES_PER_BLOCK);
        let height = st
            .generate_next_block_multi(&vec![output.clone(); in_block])
            .0;
        first.get_or_insert(height);
        remaining -= in_block;
    }
    mine_empty_blocks(&mut st, CONFIRMATIONS);
    scan_from(&mut st, first.expect("at least one note"));
    st
}

/// A send-max that spends more Sapling notes than ZIP 218 lets one transaction hold is refused
/// when it is proposed, where NU7 is active, though the transaction is within the relay limit.
#[test]
fn a_send_max_over_a_zip_218_limit_is_refused_when_proposed() {
    let mut st = wallet_with_sapling_notes_on(nu8_network(), SAPLING_NOTES_OVER_ZIP_218);
    let recipient = external_recipient(&st);

    let e = refusal(&mut st, user_send_max(recipient, None));

    assert_eq!(e.kind(), ErrorKind::ShieldedActionLimitExceeded);
    assert_eq!(e.kind() as u32, 39);
    assert_eq!(e.amounts(), None);
    assert_redacted(&e, &[&SAPLING_NOTES_OVER_ZIP_218.to_string()]);
}

/// The same wallet on a network where NU7 is not active is not held to ZIP 218's limits.
#[test]
fn a_send_max_is_not_held_to_zip_218_before_nu7() {
    let mut st = wallet_with_sapling_notes_on(
        TestBuilder::<(), ()>::DEFAULT_NETWORK,
        SAPLING_NOTES_OVER_ZIP_218,
    );
    let recipient = external_recipient(&st);

    let proposal = propose_max(&mut st, user_send_max(recipient, None))
        .expect("the limits of ZIP 218 do not apply before NU7");

    assert_eq!(spent_note_count(&proposal), SAPLING_NOTES_OVER_ZIP_218);
}

// Error classification, of constructed `zcash_client_backend` errors, by the classifier every
// proposing path shares, `ClassifiedError::classify_greedy_proposing`. The categories it takes
// from `ClassifiedError::classify_proposing` are tested in `error_report::tests`; an oversized
// proposal is covered end to end above.

/// A `zcash_client_backend` send-max failure with display-only type parameters.
type BackendError =
    DataApiError<String, Infallible, GreedyInputSelectorError, String, String, String>;

#[test]
fn an_unpayable_recipient_is_classified_as_unsupported() {
    let st = funded_wallet();
    let Address::Unified(ua) =
        Address::try_from_zcash_address(st.network(), external_recipient(&st))
            .expect("decodes the test address")
    else {
        unreachable!("the test recipient is a unified address");
    };

    let errors: [BackendError; 3] = [
        DataApiError::NoteSelection(GreedyInputSelectorError::UnsupportedAddress(ua.clone())),
        DataApiError::NoteSelection(GreedyInputSelectorError::UnsupportedTexAddress),
        DataApiError::NoSupportedReceivers(ua),
    ];

    for error in &errors {
        let e = ClassifiedError::classify_greedy_proposing(CONTEXT, error);
        assert_eq!(e.kind(), ErrorKind::NoSupportedReceivers, "{error:?}");
        assert_redacted(&e, &[&external_recipient(&st).encode()]);
    }
}

#[test]
fn sync_required_is_classified_as_scan_required() {
    let error: BackendError = DataApiError::ScanRequired;

    assert_eq!(
        ClassifiedError::classify_greedy_proposing(CONTEXT, &error).kind(),
        ErrorKind::ScanRequired
    );
}

/// Anything outside the send-max categories is classified as any other wallet error is, and
/// keeps no part of the backend's description.
#[test]
fn any_other_failure_is_classified_generally_and_redacted() {
    let error: BackendError = DataApiError::DataSource("the database is locked".to_owned());

    let e = ClassifiedError::classify_greedy_proposing(CONTEXT, &error);

    assert_eq!(e.kind(), ErrorKind::DataSourceFailed);
    assert_redacted(&e, &["locked"]);
}
