//! Tests for the move to Quantum Safe: the conversion of the caller's sources, and the pricing and
//! proposing of the move.
//!
//! The wallets are `zcash_client_backend`'s synthetic test wallets on [`nu8_network`], a regtest
//! network, whose test account is derived from [`TestState::test_seed`].

use secrecy::{ExposeSecret, SecretVec};
use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
use zcash_client_backend::data_api::{
    Account as _, AccountPurpose, AccountSource, WalletRead, WalletWrite,
    testing::{AddressType, FakeCompactOutput, TestBuilder, TestState},
};
use zcash_client_sqlite::testing::{
    BlockCache,
    db::{TestDb, TestDbFactory},
};
use zcash_keys::{
    address::Receiver,
    keys::transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver},
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    consensus::{NetworkType, NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
};

use super::*;
use crate::{
    custom_network::local_network_from_heights,
    error_report::ErrorKind,
    ffi::{
        QUANTUM_SAFE_SOURCE_EXACT, QUANTUM_SAFE_SOURCE_MAX, QUANTUM_SAFE_SOURCE_NONE,
        QuantumSafeMoveSources,
    },
    quantum_safe::provision_pq_receivers,
    test_networks::nu8_network,
};

type TestWallet = TestState<BlockCache, TestDb, LocalNetwork>;

/// The value of the one Orchard note [`funded_wallet`] receives.
const ORCHARD_VALUE: u64 = 500_000;

/// Received funds need ten confirmations under the default confirmations policy.
const CONFIRMATIONS: usize = 10;

fn orchard_fvk(st: &TestWallet) -> orchard::keys::FullViewingKey {
    orchard::keys::FullViewingKey::from(
        st.test_account()
            .unwrap()
            .usk()
            .orchard()
            .expect("a seed-derived key holds Orchard"),
    )
}

/// A wallet on [`nu8_network`] holding one spendable Orchard note of [`ORCHARD_VALUE`], whose
/// account's post-quantum receivers are not provisioned.
fn funded_wallet() -> TestWallet {
    let mut st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(nu8_network())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let orchard = orchard_fvk(&st);
    let (first, _, _) = st.generate_next_block(
        &orchard,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(ORCHARD_VALUE),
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

fn account_seed(st: &TestWallet) -> SecretVec<u8> {
    SecretVec::new(
        st.test_seed()
            .expect("the test account has a seed")
            .expose_secret()
            .clone(),
    )
}

fn provision(st: &mut TestWallet) {
    let account = st.test_account().unwrap().id();
    let seed = account_seed(st);
    provision_pq_receivers(st.wallet_mut().db_mut(), account, seed).unwrap();
}

/// Every Orchard note of the account, and nothing else.
fn orchard_max() -> PqTransferSources {
    PqTransferSources::new(
        None,
        None,
        Some(PqTransferAmount::All(MaxSpendMode::MaxSpendable)),
        None,
    )
}

fn none_sources() -> QuantumSafeMoveSources {
    QuantumSafeMoveSources {
        sapling_kind: QUANTUM_SAFE_SOURCE_NONE,
        sapling_value: 0,
        orchard_kind: QUANTUM_SAFE_SOURCE_NONE,
        orchard_value: 0,
        ironwood_kind: QUANTUM_SAFE_SOURCE_NONE,
        ironwood_value: 0,
        transparent: false,
    }
}

#[test]
fn move_sources_maps_each_kind() {
    let sources = QuantumSafeMoveSources {
        sapling_kind: QUANTUM_SAFE_SOURCE_EXACT,
        sapling_value: 12_345,
        orchard_kind: QUANTUM_SAFE_SOURCE_MAX,
        orchard_value: 0,
        ironwood_kind: QUANTUM_SAFE_SOURCE_NONE,
        ironwood_value: 99,
        transparent: true,
    };

    let converted = move_sources(&sources).unwrap();

    let expected = PqTransferSources::new(
        Some(PqTransferAmount::All(MaxSpendMode::Everything)),
        Some(PqTransferAmount::Exact(Zatoshis::const_from_u64(12_345))),
        Some(PqTransferAmount::All(MaxSpendMode::MaxSpendable)),
        None,
    );
    assert_eq!(format!("{converted:?}"), format!("{expected:?}"));

    let nothing = move_sources(&none_sources()).unwrap();
    assert_eq!(
        format!("{nothing:?}"),
        format!("{:?}", PqTransferSources::new(None, None, None, None))
    );
}

#[test]
fn move_sources_refuses_unknown_kind() {
    let unknown_kind = QuantumSafeMoveSources {
        orchard_kind: 3,
        ..none_sources()
    };
    assert!(matches!(
        move_sources(&unknown_kind),
        Err(MoveSourcesError::UnknownKind(MoveSourcePool::Orchard))
    ));

    let out_of_range = QuantumSafeMoveSources {
        ironwood_kind: QUANTUM_SAFE_SOURCE_EXACT,
        ironwood_value: u64::MAX,
        ..none_sources()
    };
    assert!(matches!(
        move_sources(&out_of_range),
        Err(MoveSourcesError::ValueOutOfRange(MoveSourcePool::Ironwood))
    ));
}

/// An account without post-quantum receivers: librustzcash sets up those of every account created
/// from a seed, so the account is a view-only one, imported from the viewing key of another seed.
#[test]
fn quote_without_provisioned_receiver_is_no_receiver() {
    let mut st = funded_wallet();
    let ufvk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
        &nu8_network(),
        &[7u8; 32],
        zip32::AccountId::ZERO,
    )
    .unwrap()
    .to_unified_full_viewing_key();
    let birthday = st.test_account().unwrap().birthday().clone();
    let account = st
        .wallet_mut()
        .import_account_ufvk(
            "view-only",
            &ufvk,
            &birthday,
            AccountPurpose::ViewOnly,
            None,
        )
        .unwrap()
        .id();
    // The import asks for the blocks from its birthday to be scanned again.
    let from = birthday.height();
    let tip = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(
        from,
        usize::try_from(u32::from(tip) - u32::from(from) + 1).unwrap(),
    );

    let refused = quote_move(
        st.wallet(),
        &nu8_network(),
        account,
        orchard_max(),
        ConfirmationsPolicy::default(),
    )
    .unwrap_err();

    assert_eq!(refused.kind(), ErrorKind::PqTransferNoReceiver);
}

#[test]
fn quote_before_nu8_is_upgrade_inactive() {
    let st = funded_wallet();
    let account = st.test_account().unwrap().id();
    let base = nu8_network();
    let without_nu8 = local_network_from_heights(&[
        (
            NetworkUpgrade::Overwinter,
            base.activation_height(NetworkUpgrade::Overwinter),
        ),
        (
            NetworkUpgrade::Sapling,
            base.activation_height(NetworkUpgrade::Sapling),
        ),
        (NetworkUpgrade::Nu8, None),
    ])
    .expect("NU8 is never below Sapling here");

    let refused = quote_move(
        st.wallet(),
        &without_nu8,
        account,
        orchard_max(),
        ConfirmationsPolicy::default(),
    )
    .unwrap_err();

    assert_eq!(refused.kind(), ErrorKind::IncompatibleTxVersion);
}

#[test]
fn propose_max_orchard_pays_the_index_zero_receiver() {
    let mut st = funded_wallet();
    provision(&mut st);
    let account = st.test_account().unwrap().id();

    let proposal = propose_move(
        st.wallet(),
        &nu8_network(),
        account,
        orchard_max(),
        ConfirmationsPolicy::default(),
    )
    .unwrap();
    let quoted = quote_move(
        st.wallet(),
        &nu8_network(),
        account,
        orchard_max(),
        ConfirmationsPolicy::default(),
    )
    .unwrap();

    assert_eq!(proposal.steps().len(), 1);
    let step = proposal.steps().first();
    let payments = step.transaction_request().payments();
    assert_eq!(payments.len(), 1);
    let payment = payments.values().next().unwrap();

    // The index-zero receiver of the account, derived independently of the code under test.
    let stored = st.wallet().get_account(account).unwrap().unwrap();
    let AccountSource::Derived { derivation, .. } = stored.source() else {
        panic!("the test account is seed derived");
    };
    let public_key = SeedPqSigner::new(account_seed(&st))
        .unwrap()
        .public_key(&PqKeyOrigin::zip333(
            NetworkType::Regtest,
            derivation.account_index(),
            zip32::Scope::External,
            PqKeyIndex::from_u32(0).unwrap(),
            Scheme::BONSAI,
            KeyMode::default(),
        ))
        .unwrap();
    let expected =
        Receiver::PqP2sh(pq_receiver(&public_key)).to_zcash_address(NetworkType::Regtest);
    assert_eq!(payment.recipient_address(), &expected);

    let fee = step.balance().fee_required();
    assert_eq!(fee, quoted, "the quote is the proposal's fee");
    assert_eq!(
        (payment.amount().unwrap() + fee).unwrap(),
        Zatoshis::const_from_u64(ORCHARD_VALUE),
        "the fee and the payment make up the spent value"
    );
    assert!(step.balance().proposed_change().is_empty());
}

/// The Sapling notes it takes to exceed ZIP 218's limit on the spends and outputs of one
/// transaction, with the move's change output.
const SAPLING_NOTES_OVER_ZIP_218: usize = zcash_protocol::zip218::SAPLING_BLOCK_IO_LIMIT + 1;

/// Notes per block when receiving [`SAPLING_NOTES_OVER_ZIP_218`], to keep the chain short.
const NOTES_PER_BLOCK: usize = 50;

/// A wallet on [`nu8_network`] holding [`SAPLING_NOTES_OVER_ZIP_218`] spendable Sapling notes,
/// whose account's post-quantum receivers are provisioned.
fn wallet_with_sapling_notes_over_zip_218() -> TestWallet {
    let mut st = TestBuilder::new()
        .with_data_store_factory(TestDbFactory::default())
        .with_block_cache(BlockCache::new())
        .with_network(nu8_network())
        .with_account_from_sapling_activation(BlockHash([0; 32]))
        .build();
    let output = FakeCompactOutput::new(
        st.test_account_sapling().unwrap().clone(),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(ORCHARD_VALUE),
    );
    let mut remaining = SAPLING_NOTES_OVER_ZIP_218;
    let mut first = None;
    while remaining > 0 {
        let in_block = remaining.min(NOTES_PER_BLOCK);
        let height = st
            .generate_next_block_multi(&vec![output.clone(); in_block])
            .0;
        first.get_or_insert(height);
        remaining -= in_block;
    }
    for _ in 0..CONFIRMATIONS {
        st.generate_empty_block();
    }
    let first = first.expect("at least one note");
    let tip = st.latest_cached_block().unwrap().height();
    st.scan_cached_blocks(
        first,
        usize::try_from(u32::from(tip) - u32::from(first) + 1).unwrap(),
    );
    provision(&mut st);
    st
}

/// Every Sapling note of the account, and nothing else.
fn sapling_max() -> PqTransferSources {
    PqTransferSources::new(
        None,
        Some(PqTransferAmount::All(MaxSpendMode::MaxSpendable)),
        None,
        None,
    )
}

/// A move of more Sapling notes than ZIP 218 lets one transaction hold is refused when it is
/// proposed or quoted, where NU7 is active, as the kind a wallet acts on by splitting the move.
#[test]
fn a_move_over_a_zip_218_limit_is_refused_when_proposed_or_quoted() {
    let st = wallet_with_sapling_notes_over_zip_218();
    let account = st.test_account().unwrap().id();

    let proposed = propose_move(
        st.wallet(),
        &nu8_network(),
        account,
        sapling_max(),
        ConfirmationsPolicy::default(),
    )
    .unwrap_err();
    let quoted = quote_move(
        st.wallet(),
        &nu8_network(),
        account,
        sapling_max(),
        ConfirmationsPolicy::default(),
    )
    .unwrap_err();

    for refused in [proposed, quoted] {
        assert_eq!(refused.kind(), ErrorKind::ShieldedActionLimitExceeded);
        assert_eq!(refused.kind() as u32, 39);
        let rendered = refused.to_string();
        assert!(
            !rendered.contains(&SAPLING_NOTES_OVER_ZIP_218.to_string()),
            "{rendered}"
        );
    }
}
