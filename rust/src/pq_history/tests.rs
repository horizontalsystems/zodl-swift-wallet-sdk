use std::ffi::{CStr, CString};

use secrecy::SecretVec;
use transparent::{
    address::{Script, TransparentAddress},
    bundle::{
        Authorized as TransparentAuthorized, Bundle as TransparentBundle, OutPoint, TxIn, TxOut,
        pq::{Scheme, bonsai::KeyMode},
    },
};
use zcash_client_backend::{
    address::{Address, TransparentReceiver},
    data_api::{
        Account as _, AccountSource, InputSource as _, OutputStatusFilter, TransactionStatusFilter,
        WalletRead as _, wallet::TargetHeight,
    },
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock};
use zcash_keys::{
    address::UnifiedAddress,
    keys::transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver},
};
use zcash_primitives::transaction::{Authorized, Transaction, TransactionData, TxId, TxVersion};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters as _},
    constants::MAX_BLOCK_BYTES,
    value::Zatoshis,
};

use super::{Nu8Height, Placement, ReplyError, ReplyTransaction, empty_through, in_storage_order};
use crate::{
    CUSTOM_NETWORK_REGISTERED, NETWORK_ID_REGTEST, NETWORK_ID_TESTNET,
    PQ_HISTORY_NU8_HEIGHT_UNKNOWN, PQ_HISTORY_PRE_UPGRADE_COMPLETED,
    error_report::{ErrorKind, tests::take_report},
    ffi, lock_custom_network, parse_network, system_rng,
    test_support::{add_seed_account_born_after, provision_pq_receivers, temp_wallet_db},
    zcashlc_complete_pre_upgrade_pq_history, zcashlc_notify_address_checked,
    zcashlc_set_custom_network, zcashlc_store_pq_history, zcashlc_transaction_data_requests,
    zcashlc_update_chain_tip,
};

const SEED: [u8; 32] = [0xA5; 32];

/// NU8's activation height on testnet.
const TESTNET_NU8: u32 = 4_726_000;

/// A birthday 20,000 blocks before NU8 on testnet.
const BIRTHDAY: u32 = TESTNET_NU8 - 20_000;

/// A chain tip a little after NU8 on testnet.
const TIP: u32 = TESTNET_NU8 + 200;

/// A wallet on `network_id` with one account derived from [`SEED`], born at [`BIRTHDAY`], its
/// post-quantum receivers provisioned, and its chain tip at [`TIP`].
struct Wallet {
    _dir: tempfile::TempDir,
    path: String,
    network_id: u32,
    account: AccountUuid,
}

impl Wallet {
    fn new(network_id: u32) -> Self {
        let (dir, path) = temp_wallet_db(network_id);
        let seed = SecretVec::new(SEED.to_vec());
        // The birthday is the block after the tree state's.
        let account =
            add_seed_account_born_after(&path, network_id, &seed, u64::from(BIRTHDAY - 1));
        provision_pq_receivers(&path, network_id, account, &SEED);
        let wallet = Self {
            _dir: dir,
            path,
            network_id,
            account,
        };
        wallet.set_chain_tip(TIP);
        wallet
    }

    /// Moves the wallet's chain tip to `tip`, through `zcashlc_update_chain_tip`.
    fn set_chain_tip(&self, tip: u32) {
        let tip = i32::try_from(tip).expect("a height the FFI can carry");
        let updated = unsafe {
            zcashlc_update_chain_tip(self.path.as_ptr(), self.path.len(), tip, self.network_id)
        };
        assert!(updated, "the chain tip is updated");
    }

    /// The `TransactionsInvolvingAddress` requests, as `zcashlc_transaction_data_requests`
    /// returns them.
    fn address_requests(&self) -> Vec<ListedRequest> {
        let listed = unsafe {
            zcashlc_transaction_data_requests(self.path.as_ptr(), self.path.len(), self.network_id)
        };
        assert!(!listed.is_null(), "the requests are listed");
        let requests = unsafe { (*listed).as_slice() }
            .iter()
            .filter_map(|request| match request {
                ffi::TransactionDataRequest::TransactionsInvolvingAddress {
                    address,
                    receiver_kind,
                    block_range_start,
                    block_range_end,
                    request_at,
                    tx_status_filter,
                    output_status_filter,
                } => Some(ListedRequest {
                    address: unsafe { CStr::from_ptr(*address) }.to_owned(),
                    receiver_kind: *receiver_kind,
                    block_range_start: *block_range_start,
                    block_range_end: *block_range_end,
                    request_at: *request_at,
                    tx_status_filter: *tx_status_filter,
                    output_status_filter: *output_status_filter,
                }),
                ffi::TransactionDataRequest::GetStatus(_)
                | ffi::TransactionDataRequest::Enhancement(_) => None,
            })
            .collect();
        unsafe { ffi::zcashlc_free_transaction_data_requests(listed) };
        requests
    }

    fn pq_requests(&self) -> Vec<ListedRequest> {
        self.address_requests()
            .into_iter()
            .filter(|request| request.receiver_kind == ffi::TransparentReceiverKind::PostQuantum)
            .collect()
    }

    fn complete_pre_upgrade_history(&self) -> i32 {
        unsafe {
            zcashlc_complete_pre_upgrade_pq_history(
                self.path.as_ptr(),
                self.path.len(),
                self.network_id,
            )
        }
    }

    fn notify_address_checked(&self, request: &ListedRequest, as_of_height: u32) -> bool {
        unsafe {
            zcashlc_notify_address_checked(
                self.path.as_ptr(),
                self.path.len(),
                self.network_id,
                request.address.as_ptr(),
                request.block_range_start,
                request.block_range_end,
                request.request_at,
                request.tx_status_filter,
                request.output_status_filter,
                as_of_height,
            )
        }
    }

    /// Stores `reply`, each transaction with its mined height or `0` for none, through
    /// `zcashlc_store_pq_history`.
    fn store_history(&self, reply: &[(Vec<u8>, i64)]) -> bool {
        let tx_bytes: Vec<u8> = reply.iter().flat_map(|(bytes, _)| bytes.clone()).collect();
        let txs: Vec<ffi::PqHistoryTransaction> = reply
            .iter()
            .map(|(bytes, mined_height)| ffi::PqHistoryTransaction {
                tx_len: bytes.len(),
                mined_height: *mined_height,
            })
            .collect();
        unsafe {
            zcashlc_store_pq_history(
                self.path.as_ptr(),
                self.path.len(),
                self.network_id,
                tx_bytes.as_ptr(),
                tx_bytes.len(),
                txs.as_ptr(),
                txs.len(),
            )
        }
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

    /// A legacy transparent address of the account.
    fn legacy_address(&self) -> TransparentAddress {
        *self
            .db()
            .get_transparent_receivers(self.account, true, false)
            .expect("receivers")
            .keys()
            .find_map(|receiver| receiver.legacy())
            .expect("a legacy transparent receiver")
    }
}

/// A `TransactionsInvolvingAddress` request as `zcashlc_transaction_data_requests` returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ListedRequest {
    address: CString,
    receiver_kind: ffi::TransparentReceiverKind,
    block_range_start: u32,
    block_range_end: i64,
    request_at: i64,
    tx_status_filter: ffi::TransactionStatusFilter,
    output_status_filter: ffi::OutputStatusFilter,
}

/// A version 5 transaction with one transparent output of `value` to `to`, encoded. It spends an
/// output of a transaction the wallet does not know, so the wallet cannot compute its fee.
fn payment(to: TransparentAddress, value: u64, expiry_height: u32) -> (TxId, Vec<u8>) {
    payment_from(OutPoint::new([3; 32], 0), to, value, expiry_height)
}

/// A version 5 transaction that spends `coin` and has one transparent output of `value` to `to`,
/// encoded.
fn payment_from(
    coin: OutPoint,
    to: TransparentAddress,
    value: u64,
    expiry_height: u32,
) -> (TxId, Vec<u8>) {
    let bundle = TransparentBundle::<TransparentAuthorized, Zatoshis>::from_parts(
        vec![TxIn::from_parts(
            coin,
            Script(zcash_script::script::Code(vec![])),
            u32::MAX,
        )],
        vec![TxOut::new(
            Zatoshis::const_from_u64(value),
            to.script().into(),
        )],
        vec![],
        vec![],
        TransparentAuthorized,
    );
    let tx: Transaction = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        BlockHeight::from_u32(expiry_height),
        Some(bundle),
        None,
        None,
        None,
    )
    .expect("a balanced transaction")
    .freeze()
    .expect("a valid transaction");
    let mut bytes = vec![];
    tx.write(&mut bytes).expect("the transaction encodes");
    (tx.txid(), bytes)
}

// Local completion before NU8

/// The pre-NU8 part of a post-quantum receiver's history is completed in one step, with no
/// server call: afterwards the wallet's next request for the receiver starts at NU8.
#[test]
fn pre_upgrade_history_is_completed_in_one_step() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    let before = wallet.pq_requests();
    assert!(
        !before.is_empty(),
        "the wallet asks for post-quantum history"
    );
    for request in &before {
        assert_eq!(request.block_range_start, BIRTHDAY);
    }

    assert_eq!(
        wallet.complete_pre_upgrade_history(),
        PQ_HISTORY_PRE_UPGRADE_COMPLETED
    );

    let after = wallet.pq_requests();
    assert_eq!(after.len(), before.len(), "every receiver is still watched");
    for request in &after {
        assert_eq!(request.block_range_start, TESTNET_NU8);
    }
}

/// Completing again once the history before NU8 is recorded changes nothing.
#[test]
fn completing_pre_upgrade_history_twice_changes_nothing() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    assert_eq!(
        wallet.complete_pre_upgrade_history(),
        PQ_HISTORY_PRE_UPGRADE_COMPLETED
    );
    let once = wallet.pq_requests();

    assert_eq!(
        wallet.complete_pre_upgrade_history(),
        PQ_HISTORY_PRE_UPGRADE_COMPLETED
    );

    assert_eq!(wallet.pq_requests(), once);
}

/// Where NU8's height is unknown, as on a custom network registered without one, nothing is
/// recorded as checked, and the caller learns that it must skip post-quantum history.
#[test]
fn nothing_is_completed_where_the_nu8_height_is_unknown() {
    let _custom_network = lock_custom_network();
    assert_eq!(
        zcashlc_set_custom_network(NETWORK_ID_TESTNET, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1),
        CUSTOM_NETWORK_REGISTERED
    );
    let network = parse_network(NETWORK_ID_REGTEST).expect("network");
    assert_eq!(network.activation_height(NetworkUpgrade::Nu8), None);
    let wallet = Wallet::new(NETWORK_ID_REGTEST);
    let before = wallet.pq_requests();
    assert!(
        !before.is_empty(),
        "the wallet asks for post-quantum history"
    );

    assert_eq!(
        wallet.complete_pre_upgrade_history(),
        PQ_HISTORY_NU8_HEIGHT_UNKNOWN
    );

    assert_eq!(wallet.pq_requests(), before);
}

#[test]
fn history_before_nu8_is_empty_through_the_block_before_it() {
    let nu8 = BlockHeight::from_u32(TESTNET_NU8);
    let known = Nu8Height::Known(nu8);

    assert_eq!(
        empty_through(BlockHeight::from_u32(BIRTHDAY), known),
        Some(nu8 - 1)
    );
    assert_eq!(empty_through(nu8 - 1, known), Some(nu8 - 1));
    assert_eq!(empty_through(nu8, known), None);
    assert_eq!(empty_through(nu8 + 1, known), None);
    assert_eq!(
        empty_through(BlockHeight::from_u32(BIRTHDAY), Nu8Height::Unknown),
        None
    );
}

// Requests

/// A request for a post-quantum receiver names the receiver's lookup address, a Unified Address
/// whose only receiver is that receiver, and says it is post-quantum. A request for a legacy
/// receiver still names its transparent address.
#[test]
fn pq_request_is_returned_with_its_lookup_address() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    let network = parse_network(NETWORK_ID_TESTNET).expect("network");
    let receiver = wallet.first_pq_receiver();

    let requests = wallet.address_requests();

    let pq: Vec<&ListedRequest> = requests
        .iter()
        .filter(|request| request.receiver_kind == ffi::TransparentReceiverKind::PostQuantum)
        .collect();
    let named: Vec<UnifiedAddress> = pq
        .iter()
        .map(|request| {
            let encoded = request.address.to_str().expect("UTF-8");
            match Address::decode(&network, encoded) {
                Some(Address::Unified(address)) => *address,
                _ => panic!("a post-quantum request names a Unified Address"),
            }
        })
        .collect();
    let first = named
        .iter()
        .find(|address| address.transparent() == Some(&receiver))
        .expect("the first receiver is asked about");
    assert!(!first.has_orchard() && !first.has_sapling() && first.unknown().is_empty());
    for request in &pq {
        assert_eq!(
            request.tx_status_filter,
            ffi::TransactionStatusFilter::Mined
        );
        assert_eq!(request.output_status_filter, ffi::OutputStatusFilter::All);
    }
    for request in requests
        .iter()
        .filter(|request| request.receiver_kind == ffi::TransparentReceiverKind::Legacy)
    {
        let encoded = request.address.to_str().expect("UTF-8");
        assert!(matches!(
            Address::decode(&network, encoded),
            Some(Address::Transparent(_))
        ));
    }
}

// Recording fetched history

/// The wallet asks for a receiver's history through the chain tip, inclusive. After a fetch, the
/// request is recorded as checked through the last height of its range, the tip, exactly as
/// issued: nothing more is asked for the receiver until the tip moves, and then the next request
/// starts after the recorded range. Any other height is refused.
#[test]
fn fetched_history_is_recorded_through_the_end_of_the_issued_request() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    assert_eq!(
        wallet.complete_pre_upgrade_history(),
        PQ_HISTORY_PRE_UPGRADE_COMPLETED
    );
    let request = wallet.pq_requests().remove(0);
    let end = u32::try_from(request.block_range_end).expect("a bounded range");
    assert_eq!(request.block_range_start, TESTNET_NU8);
    assert_eq!(end, TIP + 1, "the request runs through the chain tip");

    for other in [end - 2, end] {
        assert!(
            !wallet.notify_address_checked(&request, other),
            "a height other than the last of the range is refused"
        );
    }
    assert!(
        wallet.pq_requests().iter().any(|listed| listed == &request),
        "a refused notification records nothing"
    );

    assert!(wallet.notify_address_checked(&request, end - 1));
    assert!(
        wallet
            .pq_requests()
            .iter()
            .all(|listed| listed.address != request.address),
        "nothing more is asked for the receiver until the tip moves"
    );

    wallet.set_chain_tip(TIP + 1);
    let next = wallet
        .pq_requests()
        .into_iter()
        .find(|listed| listed.address == request.address)
        .expect("the receiver is still watched");
    assert_eq!(next.block_range_start, end);
}

/// A request narrowed to the first part of its range, as the SDK does when a busy reply is split,
/// is recorded through the end of that part, and the wallet's next request for the receiver starts
/// there. The end of the whole window, or a height other than the last of the narrowed range, is
/// refused.
#[test]
fn a_narrowed_request_is_recorded_through_the_end_of_its_piece() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    assert_eq!(
        wallet.complete_pre_upgrade_history(),
        PQ_HISTORY_PRE_UPGRADE_COMPLETED
    );
    let listed = wallet.pq_requests().remove(0);
    let start = listed.block_range_start;
    let piece_end = start + 45;
    assert!(
        u32::try_from(listed.block_range_end).expect("a bounded range") > piece_end,
        "the window is longer than the piece"
    );
    let narrowed = ListedRequest {
        block_range_end: i64::from(piece_end),
        ..listed.clone()
    };

    assert!(
        !wallet.notify_address_checked(&narrowed, piece_end),
        "the first height after the piece is refused"
    );
    assert!(
        !wallet.notify_address_checked(&listed, piece_end - 1),
        "the unnarrowed request with the piece's last height is refused"
    );
    assert!(
        wallet
            .pq_requests()
            .iter()
            .any(|request| request == &listed),
        "refused notifications record nothing"
    );

    assert!(wallet.notify_address_checked(&narrowed, piece_end - 1));

    let next = wallet
        .pq_requests()
        .into_iter()
        .find(|request| request.address == listed.address)
        .expect("the receiver is still watched");
    assert_eq!(next.block_range_start, piece_end);
}

/// A notification naming an address that is not the lookup address of a receiver is refused.
#[test]
fn a_notification_for_another_address_is_refused() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    let mut request = wallet.pq_requests().remove(0);
    request.address = CString::new("not an address").expect("no nul");
    let end = u32::try_from(request.block_range_end).expect("a bounded range");

    assert!(!wallet.notify_address_checked(&request, end - 1));
}

// Storing a reply

/// A reply is stored as a whole: a transaction that cannot be parsed fails it with its own kind,
/// and none of the reply's transactions is stored, not even those before it.
#[test]
fn a_reply_with_a_malformed_transaction_stores_nothing() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    let (txid, payment) = payment(wallet.legacy_address(), 40_000, TIP + 40);
    let mined = i64::from(TIP - 10);

    assert!(!wallet.store_history(&[(payment.clone(), mined), (vec![0xFF; 12], mined)]));

    let (kind, _, _, _) = take_report().expect("the failure is recorded");
    assert_eq!(kind, ErrorKind::PqHistoryTransactionInvalid as u32);
    assert!(
        wallet.db().get_transaction(txid).expect("lookup").is_none(),
        "nothing is stored"
    );

    // The same transaction alone is stored, so the failure is what kept it out.
    assert!(wallet.store_history(&[(payment, mined)]));
    assert!(wallet.db().get_transaction(txid).expect("lookup").is_some());
}

/// Makes storing the transaction `txid` in `wallet` fail, as a failing database would, until
/// [`allow_storing`] is called.
fn refuse_to_store(wallet: &Wallet, txid: TxId) {
    rusqlite::Connection::open(&wallet.path)
        .expect("open")
        .execute_batch(&format!(
            "CREATE TRIGGER refuse_to_store BEFORE INSERT ON transactions
             WHEN NEW.txid = X'{}'
             BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
            hex::encode(txid.as_ref())
        ))
        .expect("the refusal is installed");
}

/// Undoes [`refuse_to_store`].
fn allow_storing(wallet: &Wallet) {
    rusqlite::Connection::open(&wallet.path)
        .expect("open")
        .execute_batch("DROP TRIGGER refuse_to_store;")
        .expect("the refusal is removed");
}

/// A reply is stored in one database transaction: when storing a later transaction of it fails,
/// the transactions stored before it are rolled back, so none of the reply is stored.
#[test]
fn a_reply_whose_later_transaction_fails_to_store_stores_none_of_it() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    let (first, first_payment) = payment(wallet.legacy_address(), 40_000, TIP + 40);
    let (later, later_payment) = payment(wallet.legacy_address(), 50_000, TIP + 40);
    // Stored by increasing mined height, so `later` is stored after `first`.
    let reply = [
        (later_payment, i64::from(TIP - 5)),
        (first_payment, i64::from(TIP - 10)),
    ];
    refuse_to_store(&wallet, later);

    assert!(!wallet.store_history(&reply));

    assert!(
        wallet
            .db()
            .get_transaction(first)
            .expect("lookup")
            .is_none(),
        "the transaction stored before the failure is rolled back"
    );
    assert!(
        wallet
            .db()
            .get_transaction(later)
            .expect("lookup")
            .is_none()
    );

    // Without the refusal the same reply is stored whole, so the refusal is what kept it out.
    allow_storing(&wallet);
    assert!(wallet.store_history(&reply));
    assert!(
        wallet
            .db()
            .get_transaction(first)
            .expect("lookup")
            .is_some()
    );
    assert!(
        wallet
            .db()
            .get_transaction(later)
            .expect("lookup")
            .is_some()
    );
}

/// A coin funded and spent in one block, the spend sent first, is stored as spent: its funding is
/// stored before the spend, within the reply's one database transaction. Another coin of that
/// block, left unspent, reads as unspent, so the lookup is not empty for every coin.
#[test]
fn a_coin_funded_and_spent_in_one_block_is_stored_as_spent() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    let (funding, funding_payment) = payment(wallet.legacy_address(), 40_000, TIP + 40);
    let (unspent, unspent_payment) = payment(wallet.legacy_address(), 50_000, TIP + 40);
    let (_, spend) = payment_from(
        OutPoint::new(*funding.as_ref(), 0),
        TransparentAddress::PublicKeyHash([1; 20]),
        30_000,
        TIP + 40,
    );
    let mined = i64::from(TIP - 10);

    assert!(wallet.store_history(&[
        (spend, mined),
        (funding_payment, mined),
        (unspent_payment, mined),
    ]));

    let db = wallet.db();
    let target = TargetHeight::from(BlockHeight::from_u32(TIP + 1));
    assert!(db.get_transaction(funding).expect("lookup").is_some());
    assert!(
        db.get_unspent_transparent_output(&OutPoint::new(*funding.as_ref(), 0), target)
            .expect("lookup")
            .is_none(),
        "the coin is spent"
    );
    assert!(
        db.get_unspent_transparent_output(&OutPoint::new(*unspent.as_ref(), 0), target)
            .expect("lookup")
            .is_some(),
        "the coin left unspent reads as unspent"
    );
}

/// An empty reply stores nothing and succeeds.
#[test]
fn an_empty_reply_is_stored() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);

    assert!(wallet.store_history(&[]));
}

/// The error kind is part of the FFI contract the Swift layer reads.
#[test]
fn the_malformed_reply_kind_is_38() {
    assert_eq!(ErrorKind::PqHistoryTransactionInvalid as u32, 38);
}

/// The lengths of a reply's transactions must cover its buffer exactly: a length past its end, or
/// bytes after the last transaction, fail the reply, and a length that cuts a transaction short
/// leaves it unparseable.
#[test]
fn a_reply_whose_lengths_do_not_add_up_is_refused() {
    let (_, payment) = payment(
        TransparentAddress::PublicKeyHash([1; 20]),
        1_000,
        TESTNET_NU8,
    );
    let length = payment.len();
    let mut trailing = payment.clone();
    trailing.push(0);

    assert!(matches!(
        super::read_reply(&payment, &[(length + 1, None)]),
        Err(ReplyError::LengthMismatch)
    ));
    assert!(matches!(
        super::read_reply(&trailing, &[(length, None)]),
        Err(ReplyError::LengthMismatch)
    ));
    assert!(matches!(
        super::read_reply(&payment, &[(length - 1, None)]),
        Err(ReplyError::InvalidTransaction(_))
    ));
    assert!(matches!(
        super::read_reply(&payment, &[(length, None)]),
        Ok(reply) if reply.len() == 1
    ));
}

/// `encoding` followed by zeros, to `length` bytes in all. A transaction is read from the start of
/// its encoding, so the padded encoding still parses as the same transaction.
fn padded(encoding: &[u8], length: usize) -> Vec<u8> {
    let mut padded = encoding.to_vec();
    padded.resize(length, 0);
    padded
}

/// A transaction must fit in a block, so a reply's transaction longer than the largest block is
/// refused before it is parsed, even one that would parse. One of exactly that length is parsed.
#[test]
fn a_transaction_longer_than_a_block_is_refused_before_it_is_parsed() {
    let (_, payment) = payment(
        TransparentAddress::PublicKeyHash([1; 20]),
        1_000,
        TESTNET_NU8,
    );
    let oversized = padded(&payment, MAX_BLOCK_BYTES + 1);
    let largest = padded(&payment, MAX_BLOCK_BYTES);

    assert!(matches!(
        super::read_reply(&oversized, &[(oversized.len(), None)]),
        Err(ReplyError::TransactionTooLarge)
    ));
    assert!(matches!(
        super::read_reply(&largest, &[(largest.len(), None)]),
        Ok(reply) if reply.len() == 1
    ));
}

/// A reply with a transaction longer than the largest block fails as a malformed one does: with
/// the same kind, and with nothing of it stored, although that transaction would parse.
#[test]
fn a_reply_with_a_transaction_longer_than_a_block_stores_nothing() {
    let wallet = Wallet::new(NETWORK_ID_TESTNET);
    let (txid, payment) = payment(wallet.legacy_address(), 40_000, TIP + 40);
    let mined = i64::from(TIP - 10);

    assert!(!wallet.store_history(&[(padded(&payment, MAX_BLOCK_BYTES + 1), mined)]));

    let (kind, _, _, _) = take_report().expect("the failure is recorded");
    assert_eq!(kind, ErrorKind::PqHistoryTransactionInvalid as u32);
    assert!(
        wallet.db().get_transaction(txid).expect("lookup").is_none(),
        "nothing is stored"
    );
}

// Storage order

fn txid(n: u32) -> TxId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    TxId::from_bytes(bytes)
}

fn reply_tx(placement: Placement, n: u32, spends: &[u32]) -> ReplyTransaction<u32> {
    ReplyTransaction {
        placement,
        txid: txid(n),
        spends: spends.iter().copied().map(txid).collect(),
        tx: n,
    }
}

fn mined(height: u32) -> Placement {
    Placement::Mined(BlockHeight::from_u32(height))
}

fn order(reply: Vec<ReplyTransaction<u32>>) -> Vec<u32> {
    in_storage_order(reply)
        .into_iter()
        .map(|transaction| transaction.tx)
        .collect()
}

#[test]
fn storage_order_puts_funding_before_spends() {
    let reply = vec![
        reply_tx(Placement::Unmined, 5, &[4]),
        reply_tx(mined(20), 4, &[3]),
        reply_tx(mined(10), 3, &[2]),
        reply_tx(mined(10), 2, &[1]),
        reply_tx(mined(10), 1, &[9]),
    ];

    assert_eq!(order(reply), [1, 2, 3, 4, 5]);
}

/// A long chain in one block, received spender first, is ordered funding first, in time that
/// does not grow with the square of its length.
#[test]
fn storage_order_handles_a_long_spender_first_chain() {
    const LENGTH: u32 = 20_000;
    let reply = (1..=LENGTH)
        .rev()
        .map(|n| reply_tx(mined(10), n, &[n - 1]))
        .collect();

    assert_eq!(order(reply), (1..=LENGTH).collect::<Vec<_>>());
}

/// Transactions in a spend cycle, which chain data cannot hold, follow the rest in the order
/// received.
#[test]
fn storage_order_keeps_a_spend_cycle_in_order() {
    let reply = vec![
        reply_tx(mined(10), 1, &[2]),
        reply_tx(mined(10), 2, &[1]),
        reply_tx(mined(10), 3, &[]),
    ];

    assert_eq!(order(reply), [3, 1, 2]);
}

/// A transaction that spends several outputs of one transaction counts it once.
#[test]
fn storage_order_counts_a_funding_transaction_once() {
    let reply = vec![
        reply_tx(mined(10), 2, &[1, 1, 1]),
        reply_tx(mined(10), 1, &[]),
        reply_tx(mined(10), 3, &[2, 1]),
    ];

    assert_eq!(order(reply), [1, 2, 3]);
}

/// A reply that needs no reordering keeps its order.
#[test]
fn storage_order_keeps_an_ordered_reply() {
    let reply = vec![
        reply_tx(mined(10), 7, &[]),
        reply_tx(mined(10), 3, &[]),
        reply_tx(mined(11), 5, &[7]),
        reply_tx(Placement::Unmined, 1, &[]),
    ];

    assert_eq!(order(reply), [7, 3, 5, 1]);
}

/// The filters of a request, passed back through the FFI, convert to those librustzcash issued.
#[test]
fn ffi_filters_convert_back_to_those_issued() {
    for filter in [
        TransactionStatusFilter::Mined,
        TransactionStatusFilter::Mempool,
        TransactionStatusFilter::All,
    ] {
        assert_eq!(
            ffi::TransactionStatusFilter::from_rust(filter.clone()).into_rust(),
            filter
        );
    }
    for filter in [OutputStatusFilter::Unspent, OutputStatusFilter::All] {
        assert_eq!(
            ffi::OutputStatusFilter::from_rust(filter.clone()).into_rust(),
            filter
        );
    }
}
