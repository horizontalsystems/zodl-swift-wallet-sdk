//! The refresh of post-quantum coins: the query it plans, and how it checks and stores a server's
//! reply, through the pure core and through `zcashlc_pq_utxo_query` and `zcashlc_put_pq_utxo`.
//!
//! No test prints an address, a key or a transaction id: assertions compare them and print only
//! the test's own message.

use std::collections::BTreeSet;

use prost::Message as _;
use secrecy::SecretVec;
use transparent::{
    address::TransparentAddress,
    bundle::pq::{Scheme, bonsai::KeyMode},
};
use zcash_address::unified::{PqP2shReceiver, PqScheme};
use zcash_client_backend::{
    address::{Address, TransparentReceiver},
    data_api::{
        Account as _, AccountSource, WalletCommitmentTrees as _, WalletRead as _,
        chain::CommitmentTreeRoot,
    },
    proto::service::{GetAddressUtxosArg, GetAddressUtxosReply, PqOutputData},
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock};
use zcash_keys::keys::transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver};
use zcash_primitives::merkle_tree::HashSer as _;
use zcash_protocol::{
    consensus::{BlockHeight, Network, NetworkUpgrade, Parameters as _},
    value::Zatoshis,
};

use super::{NoQuery, PqCoinPlan, PqCoinQuery, Rejection, decode, plan};
use crate::{
    CUSTOM_NETWORK_REGISTERED, NETWORK_ID_REGTEST, NETWORK_ID_TESTNET,
    PQ_UTXO_REJECTED_ADDRESS_MISMATCH, PQ_UTXO_REJECTED_BELOW_START_HEIGHT,
    PQ_UTXO_REJECTED_MALFORMED, PQ_UTXO_REJECTED_SCRIPT, PQ_UTXO_REJECTED_UNKNOWN_FORMAT,
    PQ_UTXO_REJECTED_UNREQUESTED_RECIPIENT, PQ_UTXO_STORED, ffi, lock_custom_network,
    parse_network, system_rng,
    test_support::{add_seed_account_born_after, provision_pq_receivers, temp_wallet_db},
    zcashlc_get_wallet_summary, zcashlc_pq_utxo_query, zcashlc_put_pq_utxo,
    zcashlc_set_custom_network, zcashlc_update_chain_tip,
};

const SEED: [u8; 32] = [0xA5; 32];

/// NU8's activation height on testnet.
const TESTNET_NU8: u32 = 4_726_000;

/// A birthday 1,000 blocks before NU8 on testnet.
const BORN_BEFORE_NU8: u32 = TESTNET_NU8 - 1_000;

/// A birthday 50 blocks after NU8 on testnet.
const BORN_AFTER_NU8: u32 = TESTNET_NU8 + 50;

/// A chain tip a little after NU8 on testnet.
const TIP: u32 = TESTNET_NU8 + 200;

/// Where the fixture coins are mined: after NU8 and both birthdays, below the tip.
const MINED: u32 = TESTNET_NU8 + 100;

/// Where the one Sapling subtree the fixture wallets know ends, below every birthday.
const SUBTREE_END: u32 = 4_000_000;

/// The value of the fixture coin.
const COIN_VALUE: Zatoshis = Zatoshis::const_from_u64(70_000);

/// The transaction id of the fixture coin.
const TXID: [u8; 32] = [0x3C; 32];

// Pure core: the plan

fn pq(commitment: u8) -> TransparentReceiver {
    TransparentReceiver::PqP2sh(PqP2shReceiver::from_parts(
        PqScheme::BONSAI,
        [commitment; 32],
    ))
}

fn legacy(hash: u8) -> TransparentReceiver {
    TransparentReceiver::Legacy(TransparentAddress::PublicKeyHash([hash; 20]))
}

fn query_of(plan: PqCoinPlan) -> PqCoinQuery {
    match plan {
        PqCoinPlan::Query(query) => query,
        PqCoinPlan::NoQuery(reason) => panic!("a query is planned, not {reason:?}"),
    }
}

#[test]
fn plan_for_an_account_born_before_nu8_starts_at_nu8() {
    let query = query_of(plan(
        BlockHeight::from_u32(100),
        Some(BlockHeight::from_u32(200)),
        [pq(1)],
    ));
    assert_eq!(query.start, BlockHeight::from_u32(200));
}

#[test]
fn plan_for_an_account_born_after_nu8_starts_at_its_birthday() {
    let query = query_of(plan(
        BlockHeight::from_u32(300),
        Some(BlockHeight::from_u32(200)),
        [pq(1)],
    ));
    assert_eq!(query.start, BlockHeight::from_u32(300));
}

#[test]
fn plan_asks_nothing_where_nu8_does_not_activate() {
    assert_eq!(
        plan(BlockHeight::from_u32(100), None, [pq(1), legacy(2)]),
        PqCoinPlan::NoQuery(NoQuery::NoNu8)
    );
}

#[test]
fn plan_asks_about_every_post_quantum_receiver_and_no_legacy_one() {
    let query = query_of(plan(
        BlockHeight::from_u32(100),
        Some(BlockHeight::from_u32(200)),
        [legacy(9), pq(1), pq(2), legacy(8)],
    ));
    assert_eq!(query.receivers, BTreeSet::from([pq(1), pq(2)]));
}

#[test]
fn plan_asks_nothing_when_no_post_quantum_receiver_is_watched() {
    assert_eq!(
        plan(
            BlockHeight::from_u32(100),
            Some(BlockHeight::from_u32(200)),
            [legacy(9)]
        ),
        PqCoinPlan::NoQuery(NoQuery::NothingWatched)
    );
}

#[test]
fn a_query_round_trips_through_its_request() {
    let network = Network::TestNetwork;
    let query = query_of(plan(
        BlockHeight::from_u32(100),
        Some(BlockHeight::from_u32(200)),
        [pq(1), pq(2)],
    ));
    let request = query.to_request(&network);
    assert_eq!(request.start_height, 200);
    assert_eq!(request.max_entries, 0);
    assert_eq!(
        PqCoinQuery::from_request(&network, &request).expect("the request names a query"),
        query
    );
}

#[test]
fn a_request_with_a_legacy_address_names_no_query() {
    let network = Network::TestNetwork;
    let mut request = query_of(plan(
        BlockHeight::from_u32(100),
        Some(BlockHeight::from_u32(200)),
        [pq(1)],
    ))
    .to_request(&network);
    request
        .addresses
        .push(Address::from(legacy(9)).encode(&network));
    assert!(PqCoinQuery::from_request(&network, &request).is_err());
}

#[test]
fn a_request_without_addresses_names_no_query() {
    let request = GetAddressUtxosArg {
        addresses: vec![],
        start_height: 200,
        max_entries: 0,
    };
    assert!(PqCoinQuery::from_request(&Network::TestNetwork, &request).is_err());
}

// Pure core: the decoder

/// A reply that answers `query` correctly: a coin of format 0, without a script, paying
/// `receiver` and naming its lookup address, mined at the query's start.
fn valid_reply(
    network: &Network,
    receiver: TransparentReceiver,
    at: BlockHeight,
) -> GetAddressUtxosReply {
    let TransparentReceiver::PqP2sh(pq_receiver) = receiver else {
        panic!("a post-quantum receiver");
    };
    GetAddressUtxosReply {
        address: Address::from(receiver).encode(network),
        txid: TXID.to_vec(),
        index: 1,
        script: vec![],
        value_zat: i64::try_from(COIN_VALUE.into_u64()).expect("a value the reply can carry"),
        height: u64::from(at),
        pq: Some(PqOutputData {
            format: 0,
            scheme: u32::from(pq_receiver.scheme().to_u8()),
            commitment: pq_receiver.commitment().to_vec(),
        }),
    }
}

fn decoder_query() -> PqCoinQuery {
    query_of(plan(
        BlockHeight::from_u32(100),
        Some(BlockHeight::from_u32(200)),
        [pq(1), pq(2)],
    ))
}

fn decoded(reply: GetAddressUtxosReply) -> Result<TransparentReceiver, Rejection> {
    decode(&Network::TestNetwork, (), &decoder_query(), reply).map(|output| output.recipient())
}

#[test]
fn decoder_accepts_a_valid_reply() {
    let reply = valid_reply(&Network::TestNetwork, pq(2), BlockHeight::from_u32(200));
    assert_eq!(decoded(reply), Ok(pq(2)));
}

#[test]
fn decoder_rejects_a_coin_below_the_start_of_the_query() {
    let reply = valid_reply(&Network::TestNetwork, pq(1), BlockHeight::from_u32(199));
    assert_eq!(decoded(reply), Err(Rejection::BelowStartHeight));
}

#[test]
fn decoder_rejects_a_post_quantum_coin_with_a_script() {
    let mut reply = valid_reply(&Network::TestNetwork, pq(1), BlockHeight::from_u32(200));
    reply.script = vec![0x51];
    assert_eq!(decoded(reply), Err(Rejection::PqCoinWithScript));
}

#[test]
fn decoder_rejects_an_unknown_format() {
    let mut reply = valid_reply(&Network::TestNetwork, pq(1), BlockHeight::from_u32(200));
    reply.pq.as_mut().expect("post-quantum data").format = 1;
    assert_eq!(decoded(reply), Err(Rejection::UnknownFormat));
}

#[test]
fn decoder_rejects_a_coin_paying_a_receiver_the_query_did_not_ask_about() {
    let reply = valid_reply(&Network::TestNetwork, pq(3), BlockHeight::from_u32(200));
    assert_eq!(decoded(reply), Err(Rejection::UnrequestedRecipient));
}

#[test]
fn decoder_rejects_a_coin_without_post_quantum_data() {
    let mut reply = valid_reply(&Network::TestNetwork, pq(1), BlockHeight::from_u32(200));
    reply.pq = None;
    assert_eq!(decoded(reply), Err(Rejection::UnrequestedRecipient));
}

#[test]
fn decoder_rejects_an_address_other_than_the_lookup_address() {
    let network = Network::TestNetwork;
    let mut reply = valid_reply(&network, pq(1), BlockHeight::from_u32(200));
    // The lookup address of the other requested receiver.
    reply.address = Address::from(pq(2)).encode(&network);
    assert_eq!(decoded(reply.clone()), Err(Rejection::AddressMismatch));
    reply.address = String::new();
    assert_eq!(decoded(reply), Err(Rejection::AddressMismatch));
}

#[test]
fn decoder_rejects_malformed_fields() {
    let network = Network::TestNetwork;
    let valid = || valid_reply(&network, pq(1), BlockHeight::from_u32(200));
    let mut short_txid = valid();
    short_txid.txid.pop();
    let mut negative_index = valid();
    negative_index.index = -1;
    let mut negative_value = valid();
    negative_value.value_zat = -1;
    let mut height_out_of_range = valid();
    height_out_of_range.height = u64::from(u32::MAX) + 1;
    let mut scheme_out_of_range = valid();
    scheme_out_of_range
        .pq
        .as_mut()
        .expect("post-quantum data")
        .scheme = 256;
    let mut short_commitment = valid();
    short_commitment
        .pq
        .as_mut()
        .expect("post-quantum data")
        .commitment
        .pop();
    for reply in [
        short_txid,
        negative_index,
        negative_value,
        height_out_of_range,
        scheme_out_of_range,
        short_commitment,
    ] {
        assert_eq!(decoded(reply), Err(Rejection::Malformed));
    }
}

// Through the FFI

/// A testnet wallet with one account derived from [`SEED`], born at the block after
/// `prior_height`, whose post-quantum receivers are provisioned and whose chain tip is [`TIP`].
struct Wallet {
    _dir: tempfile::TempDir,
    path: String,
    network_id: u32,
    account: AccountUuid,
}

impl Wallet {
    fn born_at(network_id: u32, birthday: u32) -> Self {
        let (dir, path) = temp_wallet_db(network_id);
        let seed = SecretVec::new(SEED.to_vec());
        // The birthday is the block after the tree state's.
        let account =
            add_seed_account_born_after(&path, network_id, &seed, u64::from(birthday - 1));
        provision_pq_receivers(&path, network_id, account, &SEED);
        let wallet = Self {
            _dir: dir,
            path,
            network_id,
            account,
        };
        // librustzcash has a summary only once it can estimate scan progress, which it does from a
        // completed subtree when nothing is scanned yet.
        let root = sapling::Node::read(&[0u8; 32][..]).expect("a valid Sapling node");
        wallet
            .db()
            .put_sapling_subtree_roots(
                0,
                &[CommitmentTreeRoot::from_parts(
                    BlockHeight::from_u32(SUBTREE_END),
                    root,
                )],
            )
            .expect("the subtree root is stored");
        let tip = i32::try_from(TIP).expect("a height the FFI can carry");
        // SAFETY: the path is valid for its length for the duration of the call.
        let updated = unsafe {
            zcashlc_update_chain_tip(wallet.path.as_ptr(), wallet.path.len(), tip, network_id)
        };
        assert!(updated, "the chain tip is updated");
        wallet
    }

    fn db(
        &self,
    ) -> WalletDb<rusqlite::Connection, crate::NetworkParams, SystemClock, crate::SystemRng> {
        let network = parse_network(self.network_id).expect("network");
        WalletDb::for_path(&self.path, network, SystemClock, system_rng()).expect("open")
    }

    /// The first external post-quantum receiver of the account.
    fn first_pq_receiver(&self) -> TransparentReceiver {
        let network = parse_network(self.network_id).expect("network");
        let stored = self
            .db()
            .get_account(self.account)
            .expect("account lookup")
            .expect("the account exists");
        let AccountSource::Derived { derivation, .. } = stored.source() else {
            panic!("the account is seed derived");
        };
        let public_key = SeedPqSigner::new(SecretVec::new(SEED.to_vec()))
            .expect("a ZIP 32 seed")
            .public_key(&PqKeyOrigin::zip333(
                network.network_type(),
                derivation.account_index(),
                zip32::Scope::External,
                PqKeyIndex::from_u32(0).expect("a key index"),
                Scheme::BONSAI,
                KeyMode::default(),
            ))
            .expect("a derivable key");
        TransparentReceiver::PqP2sh(pq_receiver(&public_key))
    }

    /// Every receiver the wallet watches for the account, change and standalone ones included.
    fn watched(&self) -> Vec<TransparentReceiver> {
        self.db()
            .get_transparent_receivers(self.account, true, true)
            .expect("receivers")
            .into_keys()
            .collect()
    }

    /// The query `zcashlc_pq_utxo_query` returns, or `None` when it returns no query.
    fn query(&self) -> Option<GetAddressUtxosArg> {
        let account = self.account.expose_uuid().into_bytes();
        // SAFETY: each pointer is valid for its length for the duration of the call.
        let query = unsafe {
            zcashlc_pq_utxo_query(
                self.path.as_ptr(),
                self.path.len(),
                self.network_id,
                account.as_ptr(),
            )
        };
        assert!(!query.is_null(), "the query is planned");
        // SAFETY: non-null and just built by the FFI; borrowed only for this read, then freed.
        let bytes = unsafe { (*query).as_slice() }.to_vec();
        unsafe { ffi::zcashlc_free_boxed_slice(query) };
        (!bytes.is_empty())
            .then(|| GetAddressUtxosArg::decode(bytes.as_slice()).expect("an encoded query"))
    }

    /// Passes `reply` to `zcashlc_put_pq_utxo` as an answer to `query`, and returns its result.
    fn put(&self, query: &GetAddressUtxosArg, reply: &GetAddressUtxosReply) -> i32 {
        let account = self.account.expose_uuid().into_bytes();
        let query = query.encode_to_vec();
        let reply = reply.encode_to_vec();
        // SAFETY: each pointer is valid for its length for the duration of the call.
        unsafe {
            zcashlc_put_pq_utxo(
                self.path.as_ptr(),
                self.path.len(),
                self.network_id,
                account.as_ptr(),
                query.as_ptr(),
                query.len(),
                reply.as_ptr(),
                reply.len(),
            )
        }
    }

    /// The total of the account's Quantum Safe balance in the wallet summary.
    fn quantum_safe_total(&self) -> i64 {
        // SAFETY: the path is valid for its length for the duration of the call.
        let summary = unsafe {
            zcashlc_get_wallet_summary(
                self.path.as_ptr(),
                self.path.len(),
                self.network_id,
                ffi::ConfirmationsPolicy::default(),
            )
        };
        ffi::quantum_safe_balance_tests::reported(summary)
            .remove(&self.account)
            .expect("the account is in the summary")
            .quantum_safe
            .iter()
            .sum()
    }
}

/// The lookup addresses of the post-quantum receivers in `receivers`, in the order a query names
/// them.
fn lookup_addresses(network_id: u32, receivers: &[TransparentReceiver]) -> Vec<String> {
    let network = parse_network(network_id).expect("network");
    receivers
        .iter()
        .filter(|receiver| !receiver.is_legacy())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|receiver| Address::from(*receiver).encode(&network))
        .collect()
}

#[test]
fn query_of_an_account_born_before_nu8_starts_at_nu8() {
    let wallet = Wallet::born_at(NETWORK_ID_TESTNET, BORN_BEFORE_NU8);
    let query = wallet.query().expect("a query");

    assert_eq!(query.start_height, u64::from(TESTNET_NU8));
    assert_eq!(query.max_entries, 0);
    let watched = wallet.watched();
    assert!(
        watched.iter().any(TransparentReceiver::is_legacy),
        "the wallet also watches a legacy receiver, which the query leaves out"
    );
    assert_eq!(
        query.addresses,
        lookup_addresses(NETWORK_ID_TESTNET, &watched)
    );
    let network = parse_network(NETWORK_ID_TESTNET).expect("network");
    assert!(
        query
            .addresses
            .contains(&Address::from(wallet.first_pq_receiver()).encode(&network)),
        "the query asks about the account's first post-quantum receiver"
    );
}

#[test]
fn query_of_an_account_born_after_nu8_starts_at_its_birthday() {
    let wallet = Wallet::born_at(NETWORK_ID_TESTNET, BORN_AFTER_NU8);
    let query = wallet.query().expect("a query");

    assert_eq!(query.start_height, u64::from(BORN_AFTER_NU8));
    assert_eq!(
        query.addresses,
        lookup_addresses(NETWORK_ID_TESTNET, &wallet.watched())
    );
}

#[test]
fn no_query_where_nu8_does_not_activate() {
    let _custom_network = lock_custom_network();
    assert_eq!(
        zcashlc_set_custom_network(NETWORK_ID_TESTNET, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1),
        CUSTOM_NETWORK_REGISTERED
    );
    let network = parse_network(NETWORK_ID_REGTEST).expect("network");
    assert_eq!(network.activation_height(NetworkUpgrade::Nu8), None);
    let wallet = Wallet::born_at(NETWORK_ID_REGTEST, BORN_BEFORE_NU8);
    assert!(
        wallet
            .watched()
            .iter()
            .any(|receiver| !receiver.is_legacy()),
        "the wallet watches a post-quantum receiver, so no query is the missing NU8's doing"
    );

    assert_eq!(wallet.query(), None);
}

/// A reply that answers `query` with a coin paying the wallet's first post-quantum receiver.
fn wallet_reply(wallet: &Wallet) -> GetAddressUtxosReply {
    let network = parse_network(wallet.network_id).expect("network");
    let receiver = wallet.first_pq_receiver();
    let TransparentReceiver::PqP2sh(pq_receiver) = receiver else {
        panic!("a post-quantum receiver");
    };
    GetAddressUtxosReply {
        address: Address::from(receiver).encode(&network),
        txid: TXID.to_vec(),
        index: 0,
        script: vec![],
        value_zat: i64::try_from(COIN_VALUE.into_u64()).expect("a value the reply can carry"),
        height: u64::from(MINED),
        pq: Some(PqOutputData {
            format: 0,
            scheme: u32::from(pq_receiver.scheme().to_u8()),
            commitment: pq_receiver.commitment().to_vec(),
        }),
    }
}

#[test]
fn a_valid_reply_is_stored_in_the_quantum_safe_balance() {
    let wallet = Wallet::born_at(NETWORK_ID_TESTNET, BORN_BEFORE_NU8);
    let query = wallet.query().expect("a query");
    assert_eq!(
        wallet.quantum_safe_total(),
        0,
        "the account holds nothing yet"
    );

    assert_eq!(wallet.put(&query, &wallet_reply(&wallet)), PQ_UTXO_STORED);

    assert_eq!(
        wallet.quantum_safe_total(),
        i64::try_from(COIN_VALUE.into_u64()).expect("a value the summary can carry")
    );
}

#[test]
fn refused_replies_are_reported_by_their_code_and_store_nothing() {
    let wallet = Wallet::born_at(NETWORK_ID_TESTNET, BORN_BEFORE_NU8);
    let query = wallet.query().expect("a query");
    let network = parse_network(NETWORK_ID_TESTNET).expect("network");

    let mut below_start = wallet_reply(&wallet);
    below_start.height = u64::from(TESTNET_NU8 - 1);
    let mut with_script = wallet_reply(&wallet);
    with_script.script = vec![0x51];
    let mut unknown_format = wallet_reply(&wallet);
    unknown_format
        .pq
        .as_mut()
        .expect("post-quantum data")
        .format = 1;
    let mut unrequested = wallet_reply(&wallet);
    unrequested
        .pq
        .as_mut()
        .expect("post-quantum data")
        .commitment = vec![0x42; 32];
    unrequested.address = Address::from(TransparentReceiver::PqP2sh(PqP2shReceiver::from_parts(
        PqScheme::BONSAI,
        [0x42; 32],
    )))
    .encode(&network);
    let mut mismatched_address = wallet_reply(&wallet);
    mismatched_address.address = String::new();
    let mut malformed = wallet_reply(&wallet);
    malformed.txid.pop();

    for (reply, code) in [
        (below_start, PQ_UTXO_REJECTED_BELOW_START_HEIGHT),
        (with_script, PQ_UTXO_REJECTED_SCRIPT),
        (unknown_format, PQ_UTXO_REJECTED_UNKNOWN_FORMAT),
        (unrequested, PQ_UTXO_REJECTED_UNREQUESTED_RECIPIENT),
        (mismatched_address, PQ_UTXO_REJECTED_ADDRESS_MISMATCH),
        (malformed, PQ_UTXO_REJECTED_MALFORMED),
    ] {
        assert_eq!(wallet.put(&query, &reply), code);
    }

    assert_eq!(wallet.quantum_safe_total(), 0, "nothing is stored");
}

#[test]
fn a_reply_is_checked_against_the_query_as_sent() {
    let wallet = Wallet::born_at(NETWORK_ID_TESTNET, BORN_BEFORE_NU8);
    let mut query = wallet.query().expect("a query");
    let network = parse_network(NETWORK_ID_TESTNET).expect("network");
    // The caller sent a query without the wallet's receivers, as it does for receivers it already
    // asked about in this pass: here, only a receiver of someone else.
    query.addresses = vec![
        Address::from(TransparentReceiver::PqP2sh(PqP2shReceiver::from_parts(
            PqScheme::BONSAI,
            [0x42; 32],
        )))
        .encode(&network),
    ];

    assert_eq!(
        wallet.put(&query, &wallet_reply(&wallet)),
        PQ_UTXO_REJECTED_UNREQUESTED_RECIPIENT
    );
    assert_eq!(wallet.quantum_safe_total(), 0, "nothing is stored");
}
