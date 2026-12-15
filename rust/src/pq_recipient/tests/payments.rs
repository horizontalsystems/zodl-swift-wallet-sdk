//! The payment [`recipient_route`] predicts is the payment the wallet builds: a post-quantum-only
//! address is paid through a post-quantum output of a version 7 transaction, and an address that
//! also carries an Orchard receiver is paid through that receiver.

use std::convert::Infallible;

use prost::Message as _;
use zcash_address::unified;
use zcash_client_backend::{
    data_api::{
        Account as _, WalletRead as _,
        testing::{AddressType, IronwoodFvk, TestBuilder, TestState},
        wallet::{ConfirmationsPolicy, input_selection::SpendPolicy},
    },
    proto::proposal::Proposal,
    wallet::OvkPolicy,
};
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{Transaction, TxVersion, fees::transparent::PQ_OUTPUT_DUST_THRESHOLD},
};
use zcash_protocol::{
    consensus::{NetworkUpgrade, Parameters as _},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

use super::{post_quantum_only, pq_receiver};
use crate::{
    pool_selection::{self, TransferRequest},
    pq_recipient::{RecipientRoute, recipient_route},
    size_bound::TransactionSizeBound,
    test_networks::nu8_network,
};

type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

const NOTE_VALUE: u64 = 100_000;
const CONTEXT: &str = "test_propose_transfer";

/// The pool a funded note is received in.
#[derive(Clone, Copy)]
enum Note {
    Orchard,
    Ironwood,
}

/// A wallet on [`nu8_network`] holding one spendable note of [`NOTE_VALUE`] in `note`'s pool.
fn wallet_with(note: Note) -> TestWallet {
    let mut st: TestWallet = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(nu8_network())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    assert!(
        st.network().is_nu_active(
            NetworkUpgrade::Nu6_3,
            st.network().activation_height(NetworkUpgrade::Nu8).unwrap()
        ),
        "precondition: Ironwood is active wherever NU8 is"
    );
    let fvk = orchard::keys::FullViewingKey::from(
        st.test_account()
            .unwrap()
            .usk()
            .orchard()
            .expect("a seed-derived key holds Orchard"),
    );
    let value = Zatoshis::const_from_u64(NOTE_VALUE);
    let (first, _, _) = match note {
        Note::Orchard => st.generate_next_block(&fvk, AddressType::DefaultExternal, value),
        Note::Ironwood => {
            st.generate_next_block(&IronwoodFvk(fvk), AddressType::DefaultExternal, value)
        }
    };
    for _ in 0..10 {
        st.generate_empty_block();
    }
    let tip = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(
        first,
        usize::try_from(u32::from(tip) - u32::from(first) + 1).unwrap(),
    );
    st
}

/// The Orchard full viewing key of the recipient, which is not the wallet's.
fn recipient_fvk() -> orchard::keys::FullViewingKey {
    let sk = orchard::keys::SpendingKey::from_bytes([9; 32])
        .expect("the bytes are a valid spending key");
    orchard::keys::FullViewingKey::from(&sk)
}

/// The recipient's Orchard address.
fn recipient_orchard() -> orchard::Address {
    recipient_fvk().address_at(0u32, orchard::keys::Scope::External)
}

/// A unified address with the recipient's Orchard receiver and the post-quantum one.
fn orchard_and_post_quantum(st: &TestWallet) -> String {
    let orchard = unified::Uitem::Data(unified::Receiver::Orchard(
        recipient_orchard().to_raw_address_bytes(),
    ));
    super::encode(st.network().network_type(), vec![orchard, pq_receiver()])
}

/// Proposes paying `amount` to `to` from the test account as `zcashlc_propose_transfer` does,
/// returns the proposal after a round trip through its protobuf encoding, and builds it.
fn pay(st: &mut TestWallet, to: &str, amount: Zatoshis) -> Transaction {
    let account = st.test_account().unwrap().id();
    let network = *st.network();
    let value = i64::try_from(amount.into_u64()).expect("the amount fits");
    let payments = unsafe { pool_selection::payment_request(to, value, std::ptr::null(), CONTEXT) }
        .unwrap_or_else(|e| panic!("the payment request is valid: {e}"));
    let request = TransferRequest {
        payments,
        spend_policy: SpendPolicy::default(),
        split_policy: crate::change_split_policy(None),
        confirmations_policy: ConfirmationsPolicy::MIN,
        size_bound: TransactionSizeBound::CONSENSUS,
    };
    let proposal =
        pool_selection::propose_transfer(st.wallet_mut(), &network, account, request, CONTEXT)
            .unwrap_or_else(|e| panic!("the payment proposes: {e}"));

    let encoded = Proposal::from_standard_proposal(&proposal).encode_to_vec();
    let proposal = Proposal::decode(encoded.as_slice())
        .expect("the proposal decodes")
        .try_into_standard_proposal(&network, st.wallet().db())
        .expect("the proposal is one the wallet can build");

    let usk = st.test_account().unwrap().usk().clone();
    let txids = st
        .create_proposed_transactions::<Infallible, _, Infallible, _>(
            &usk,
            OvkPolicy::Sender,
            &proposal,
        )
        .unwrap_or_else(|e| panic!("the payment builds: {e}"));
    assert_eq!(txids.len(), 1, "one transaction");
    st.wallet()
        .get_transaction(*txids.first())
        .unwrap()
        .expect("the wallet stored the transaction it built")
}

fn assert_builds_a_version_7_post_quantum_payment(note: Note) {
    let mut st = wallet_with(note);
    let to = post_quantum_only(st.network().network_type());
    assert_eq!(
        recipient_route(st.network(), &to),
        RecipientRoute::PostQuantum
    );
    let amount = Zatoshis::const_from_u64(NOTE_VALUE / 2);

    let tx = pay(&mut st, &to, amount);

    assert_eq!(tx.version(), TxVersion::V7);
    let bundle = tx
        .transparent_bundle()
        .expect("a post-quantum output is in the transparent bundle");
    assert!(bundle.vout().is_empty(), "no legacy transparent output");
    let outputs = bundle.pq_outputs();
    assert_eq!(outputs.len(), 1, "exactly one post-quantum output");
    assert_eq!(outputs[0].commitment().as_bytes(), &[0x5A; 32]);
    assert_eq!(outputs[0].value(), amount);
    match note {
        Note::Orchard => {
            assert!(tx.orchard_bundle().is_some(), "the spend is an Orchard one");
            assert!(tx.ironwood_bundle().is_none(), "no Ironwood bundle");
        }
        Note::Ironwood => {
            assert!(tx.orchard_bundle().is_none(), "no Orchard bundle");
            assert!(
                tx.ironwood_bundle().is_some(),
                "the spend is an Ironwood one"
            );
        }
    }
}

#[test]
fn a_payment_from_an_orchard_note_to_a_post_quantum_only_address_builds_a_version_7_transaction() {
    assert_builds_a_version_7_post_quantum_payment(Note::Orchard);
}

#[test]
fn a_payment_from_an_ironwood_note_to_a_post_quantum_only_address_builds_a_version_7_transaction() {
    assert_builds_a_version_7_post_quantum_payment(Note::Ironwood);
}

#[test]
fn a_payment_to_an_orchard_and_post_quantum_address_builds_no_post_quantum_output() {
    let mut st = wallet_with(Note::Orchard);
    let to = orchard_and_post_quantum(&st);
    assert_eq!(recipient_route(st.network(), &to), RecipientRoute::Other);
    let amount = Zatoshis::const_from_u64(NOTE_VALUE / 2);

    let tx = pay(&mut st, &to, amount);

    if let Some(bundle) = tx.transparent_bundle() {
        assert!(bundle.pq_outputs().is_empty(), "no post-quantum output");
        assert!(bundle.vout().is_empty(), "no legacy transparent output");
    }
    let ivk = recipient_fvk().to_ivk(orchard::keys::Scope::External);
    let received = [tx.orchard_bundle(), tx.ironwood_bundle()]
        .into_iter()
        .flatten()
        .flat_map(|bundle| bundle.decrypt_outputs_with_keys(std::slice::from_ref(&ivk)))
        .collect::<Vec<_>>();
    assert_eq!(
        received.len(),
        1,
        "exactly one Orchard or Ironwood output to the recipient"
    );
    let (_, _, note, address, _) = &received[0];
    assert_eq!(*address, recipient_orchard());
    assert_eq!(note.value().inner(), amount.into_u64());
}

#[test]
fn a_payment_of_the_post_quantum_dust_threshold_builds() {
    let mut st = wallet_with(Note::Orchard);
    let to = post_quantum_only(st.network().network_type());
    assert_eq!(
        recipient_route(st.network(), &to),
        RecipientRoute::PostQuantum
    );

    let tx = pay(&mut st, &to, PQ_OUTPUT_DUST_THRESHOLD);

    assert_eq!(tx.version(), TxVersion::V7);
    let bundle = tx
        .transparent_bundle()
        .expect("a post-quantum output is in the transparent bundle");
    assert!(bundle.vout().is_empty(), "no legacy transparent output");
    let outputs = bundle.pq_outputs();
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].value(), PQ_OUTPUT_DUST_THRESHOLD);
}
