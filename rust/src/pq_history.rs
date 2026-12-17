//! The history of the wallet's post-quantum transparent receivers, which librustzcash leaves to
//! the caller to fetch.
//!
//! librustzcash asks for a post-quantum receiver's history through `TransactionsInvolvingAddress`
//! requests, one per receiver, each from the first height not yet checked through the chain tip,
//! inclusive. No post-quantum transparent output can exist before NU8, so
//! [`complete_pre_upgrade_history`] records the part of a request before NU8 as checked without
//! asking a server (through the chain tip while the tip is before NU8, and through the block before
//! NU8 from NU8 on). A reply a server sends is stored with [`store_history`], in the order
//! librustzcash requires, and then recorded as checked through the request [`address_request`]
//! rebuilds from the fields the caller was given.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::debug;
use zcash_client_backend::{
    address::{Address, TransparentReceiver},
    data_api::{
        OutputStatusFilter, TransactionDataRequest, TransactionStatusFilter,
        TransactionsInvolvingAddress, WalletRead, WalletWrite,
        wallet::decrypt_and_store_transaction,
    },
};
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
    constants::MAX_BLOCK_BYTES,
};

use crate::error_report::{ClassifiedError, ErrorKind};

#[cfg(test)]
mod tests;

/// The `context` that the failures of storing a post-quantum history reply are classified under.
const STORE_CONTEXT: &str = "store_pq_history";

/// The FFI value of an absent `block_range_end` or `request_at`, as
/// `zcashlc_transaction_data_requests` returns it.
const ABSENT: i64 = -1;

/// When NU8 activates on the wallet's network, as far as the SDK knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Nu8Height {
    /// NU8 activates at this height.
    Known(BlockHeight),
    /// The network's parameters give no NU8 height. Only a custom network registered without one
    /// gives none, and there the missing height is a placeholder rather than a statement that the
    /// chain never activates NU8.
    Unknown,
}

impl Nu8Height {
    /// NU8's activation height on `network`.
    pub(crate) fn of(network: &impl Parameters) -> Self {
        network
            .activation_height(NetworkUpgrade::Nu8)
            .map_or(Self::Unknown, Self::Known)
    }
}

/// The height through which the history of a post-quantum receiver from `range_start` on is
/// empty without asking a server, if any: the block before NU8, when `range_start` is before it.
///
/// No post-quantum transparent output can exist before NU8. Where NU8's height is unknown
/// ([`Nu8Height::Unknown`]), nothing is: recording history as checked is permanent, and the chain
/// may activate NU8 at a height the SDK is not told.
pub(crate) fn empty_through(range_start: BlockHeight, nu8: Nu8Height) -> Option<BlockHeight> {
    match nu8 {
        // `range_start < nu8`, so `nu8` is at least 1 and `nu8 - 1` does not saturate.
        Nu8Height::Known(nu8) if range_start < nu8 => Some(nu8 - 1),
        Nu8Height::Known(_) | Nu8Height::Unknown => None,
    }
}

/// What [`complete_pre_upgrade_history`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PreUpgradeHistory {
    /// Every post-quantum history request that started before NU8, if there was any, was recorded
    /// as checked through the block before NU8, or through the chain tip while the tip is before
    /// NU8. The wallet's next request then starts after that height.
    Completed,
    /// NU8's height on the network is unknown ([`Nu8Height::Unknown`]), so nothing was recorded.
    /// No server may be asked for the history either: it could not be recorded as checked.
    Nu8HeightUnknown,
}

/// Why [`complete_pre_upgrade_history`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum CompletionError<DbE> {
    /// Reading the wallet's transaction data requests failed.
    #[error("reading the wallet's transaction data requests failed: {0}")]
    Read(DbE),
    /// The request that records a window as checked could not be built.
    #[error("the request completing post-quantum history could not be built: {0}")]
    Rebuild(RebuildError),
    /// Recording a window as checked failed.
    #[error("recording post-quantum history as checked failed: {0}")]
    Notify(DbE),
}

/// Records, with no server call, the history of every post-quantum receiver that the wallet asks
/// about from a height before NU8 as checked through the block before NU8, in one step per
/// receiver.
///
/// The wallet accepts a notification only for the last height of the request it names, so each
/// request is rebuilt to end right after the block before NU8: the same receiver, start, request
/// time and filters. The request time does not matter here, as no server is asked. While the
/// chain tip is before NU8 the wallet records the history through the tip instead, so the next
/// request starts after the tip; from NU8 on it records through the block before NU8, and the
/// next request starts at NU8.
pub(crate) fn complete_pre_upgrade_history<W>(
    db: &mut W,
    nu8: Nu8Height,
) -> Result<PreUpgradeHistory, CompletionError<<W as WalletRead>::Error>>
where
    W: WalletRead + WalletWrite,
{
    if nu8 == Nu8Height::Unknown {
        return Ok(PreUpgradeHistory::Nu8HeightUnknown);
    }
    let requests = db
        .transaction_data_requests()
        .map_err(CompletionError::Read)?;
    let mut completed: usize = 0;
    for request in requests {
        let TransactionDataRequest::TransactionsInvolvingAddress(request) = request else {
            continue;
        };
        if request.address().pq_p2sh().is_none() {
            continue;
        }
        let Some(through) = empty_through(request.block_range_start(), nu8) else {
            continue;
        };
        let completion = completion_request(&request, through).map_err(CompletionError::Rebuild)?;
        db.notify_address_checked(completion, through)
            .map_err(CompletionError::Notify)?;
        completed += 1;
    }
    debug!("post-quantum history before NU8 completed locally for {completed} requests");
    Ok(PreUpgradeHistory::Completed)
}

/// `request` rebuilt to end right after `through`: the same receiver, start, request time and
/// filters.
fn completion_request(
    request: &TransactionsInvolvingAddress,
    through: BlockHeight,
) -> Result<TransactionsInvolvingAddress, RebuildError> {
    let end = u32::from(through)
        .checked_add(1)
        .map(BlockHeight::from_u32)
        .ok_or(RebuildError::NoHeightAfter(through))?;
    address_request_of(TransactionDataRequest::transactions_involving_address(
        request.address(),
        request.block_range_start(),
        Some(end),
        request.request_at(),
        request.tx_status_filter().clone(),
        request.output_status_filter().clone(),
    ))
}

/// The payload of `request`, which `TransactionDataRequest::transactions_involving_address` built.
fn address_request_of(
    request: TransactionDataRequest,
) -> Result<TransactionsInvolvingAddress, RebuildError> {
    match request {
        TransactionDataRequest::TransactionsInvolvingAddress(request) => Ok(request),
        // `transactions_involving_address` builds no other variant.
        TransactionDataRequest::GetStatus(_) | TransactionDataRequest::Enhancement(_) => {
            Err(RebuildError::NotAnAddressRequest)
        }
    }
}

/// Why a `TransactionsInvolvingAddress` request could not be built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum RebuildError {
    /// The request would end right after this height, the last one a block can have.
    #[error("no block height follows {0}")]
    NoHeightAfter(BlockHeight),
    /// The address is not the lookup address of a transparent receiver on the wallet's network.
    #[error("the address is not the lookup address of a transparent receiver")]
    NotALookupAddress,
    /// The end of the range is neither absent nor a block height.
    #[error("the end of the range is not a block height")]
    InvalidRangeEnd,
    /// The request time is neither absent nor a time after the epoch.
    #[error("the request time is not a time after the epoch")]
    InvalidRequestAt,
    /// librustzcash built a request of another kind.
    #[error("librustzcash built a request that names no address")]
    NotAnAddressRequest,
}

/// The fields of a `TransactionsInvolvingAddress` request as the FFI passes them, converted to
/// their domain types, apart from the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestFields {
    block_range_start: BlockHeight,
    block_range_end: Option<BlockHeight>,
    request_at: Option<SystemTime>,
    tx_status_filter: TransactionStatusFilter,
    output_status_filter: OutputStatusFilter,
}

impl RequestFields {
    /// The fields from their FFI values: `block_range_end` and `request_at` (seconds since the
    /// epoch) are [`ABSENT`] when absent, as `zcashlc_transaction_data_requests` returns them.
    pub(crate) fn from_ffi(
        block_range_start: u32,
        block_range_end: i64,
        request_at: i64,
        tx_status_filter: TransactionStatusFilter,
        output_status_filter: OutputStatusFilter,
    ) -> Result<Self, RebuildError> {
        let block_range_end = match block_range_end {
            ABSENT => None,
            end => Some(BlockHeight::from_u32(
                u32::try_from(end).map_err(|_| RebuildError::InvalidRangeEnd)?,
            )),
        };
        let request_at = match request_at {
            ABSENT => None,
            seconds => Some(
                u64::try_from(seconds)
                    .ok()
                    .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
                    .ok_or(RebuildError::InvalidRequestAt)?,
            ),
        };
        Ok(Self {
            block_range_start: BlockHeight::from_u32(block_range_start),
            block_range_end,
            request_at,
            tx_status_filter,
            output_status_filter,
        })
    }
}

/// The request whose lookup address is `lookup_address`, on `network`, with `fields`: the request
/// the wallet issued, which the caller answered.
///
/// `lookup_address` must be the encoding of the request's
/// [`TransactionsInvolvingAddress::lookup_address`], exactly as `zcashlc_transaction_data_requests`
/// returned it.
pub(crate) fn address_request<P: Parameters>(
    network: &P,
    lookup_address: &str,
    fields: RequestFields,
) -> Result<TransactionsInvolvingAddress, RebuildError> {
    let receiver = match Address::decode(network, lookup_address) {
        Some(Address::Transparent(address)) => TransparentReceiver::Legacy(address),
        Some(Address::Unified(address)) => *address
            .transparent()
            .ok_or(RebuildError::NotALookupAddress)?,
        Some(_) | None => return Err(RebuildError::NotALookupAddress),
    };
    let request = address_request_of(TransactionDataRequest::transactions_involving_address(
        receiver,
        fields.block_range_start,
        fields.block_range_end,
        fields.request_at,
        fields.tx_status_filter,
        fields.output_status_filter,
    ))?;
    // A Unified Address with other receivers or metadata is not a lookup address, and the
    // request it names is not one the wallet issued.
    if request.lookup_address(network).encode() == lookup_address {
        Ok(request)
    } else {
        Err(RebuildError::NotALookupAddress)
    }
}

/// Where a transaction of a post-quantum history reply sits in the chain: mined transactions in
/// increasing height, then unmined ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Placement {
    Mined(BlockHeight),
    Unmined,
}

impl Placement {
    fn of(mined_height: Option<BlockHeight>) -> Self {
        mined_height.map_or(Self::Unmined, Self::Mined)
    }

    fn mined_height(self) -> Option<BlockHeight> {
        match self {
            Self::Mined(height) => Some(height),
            Self::Unmined => None,
        }
    }
}

/// A transaction `tx` of a post-quantum history reply, with what [`in_storage_order`] needs to
/// know of it.
pub(crate) struct ReplyTransaction<T> {
    placement: Placement,
    txid: TxId,
    /// The transactions whose outputs it spends.
    spends: Vec<TxId>,
    tx: T,
}

impl ReplyTransaction<Transaction> {
    fn new(mined_height: Option<BlockHeight>, tx: Transaction) -> Self {
        let spends = tx
            .transparent_bundle()
            .map(|bundle| {
                bundle
                    .prevouts()
                    .map(|prevout| TxId::from_bytes(*prevout.hash()))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            placement: Placement::of(mined_height),
            txid: tx.txid(),
            spends,
            tx,
        }
    }
}

/// Why the reply to a post-quantum history request could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum ReplyError {
    /// The lengths of the reply's transactions do not add up to the length of the buffer that
    /// holds their encodings.
    #[error("the transaction lengths do not add up to the length of the reply")]
    LengthMismatch,
    /// A mined height is above the largest block height.
    #[error("a mined height is not a block height")]
    InvalidMinedHeight,
    /// A transaction cannot be parsed.
    #[error("a transaction of the reply cannot be parsed: {0}")]
    InvalidTransaction(std::io::Error),
    /// A transaction is longer than the largest block, which no valid transaction is.
    #[error("a transaction of the reply is longer than the largest block")]
    TransactionTooLarge,
}

impl ReplyError {
    /// The error `zcashlc_store_pq_history` reports: a transaction that cannot be parsed, or that
    /// is longer than the largest block, as [`ErrorKind::PqHistoryTransactionInvalid`], which a
    /// server's malformed reply causes, and every other failure, which only a caller's mistake
    /// causes, unclassified.
    pub(crate) fn into_ffi_error(self) -> anyhow::Error {
        match self {
            ReplyError::InvalidTransaction(e) => {
                // The classified message drops the parse error, so it is logged on the device.
                debug!("{STORE_CONTEXT}: a transaction of the reply cannot be parsed: {e}");
                anyhow::Error::from(ClassifiedError::new(
                    STORE_CONTEXT,
                    ErrorKind::PqHistoryTransactionInvalid,
                    "a transaction of the post-quantum history reply cannot be parsed; nothing was stored",
                ))
            }
            ReplyError::TransactionTooLarge => anyhow::Error::from(ClassifiedError::new(
                STORE_CONTEXT,
                ErrorKind::PqHistoryTransactionInvalid,
                "a transaction of the post-quantum history reply is longer than the largest block; nothing was stored",
            )),
            other => anyhow::Error::from(other),
        }
    }
}

/// The mined height of a transaction from its FFI value: unknown for zero or a negative value,
/// as `zcashlc_decrypt_and_store_transaction` reads it.
pub(crate) fn mined_height_from_ffi(mined_height: i64) -> Result<Option<BlockHeight>, ReplyError> {
    if mined_height > 0 {
        u32::try_from(mined_height)
            .map(|height| Some(BlockHeight::from_u32(height)))
            .map_err(|_| ReplyError::InvalidMinedHeight)
    } else {
        Ok(None)
    }
}

/// The transactions of a post-quantum history reply: `encodings` holds their encodings one after
/// the other, and `transactions` the length of each encoding, in the same order, with where the
/// transaction was mined.
///
/// Every transaction is parsed before any is returned, so a reply with one that cannot be parsed
/// yields none. A transaction longer than the largest block is refused before it is parsed: the
/// consensus rules admit no such transaction, since every transaction must fit in a block. The
/// caller bounds the reply first; this refusal holds whatever it passes.
pub(crate) fn read_reply(
    encodings: &[u8],
    transactions: &[(usize, Option<BlockHeight>)],
) -> Result<Vec<ReplyTransaction<Transaction>>, ReplyError> {
    let mut rest = encodings;
    let mut reply = Vec::with_capacity(transactions.len());
    for (length, mined_height) in transactions {
        if *length > MAX_BLOCK_BYTES {
            return Err(ReplyError::TransactionTooLarge);
        }
        let (encoding, after) = rest
            .split_at_checked(*length)
            .ok_or(ReplyError::LengthMismatch)?;
        // The consensus branch ID does not matter, as `zcashlc_decrypt_and_store_transaction`
        // explains: what is done with the transaction does not use it, and version 5 and later
        // encodings carry their own.
        let tx = Transaction::read(encoding, BranchId::Sapling)
            .map_err(ReplyError::InvalidTransaction)?;
        reply.push(ReplyTransaction::new(*mined_height, tx));
        rest = after;
    }
    if rest.is_empty() {
        Ok(reply)
    } else {
        Err(ReplyError::LengthMismatch)
    }
}

/// Stores the transactions of a server's reply to a post-quantum history request, each the way
/// `zcashlc_decrypt_and_store_transaction` stores one, in the order librustzcash requires for
/// post-quantum history ([`in_storage_order`]).
///
/// Nothing is recorded as checked: the caller records the request as checked once this succeeds.
/// When storing a transaction fails, this returns at once, leaving the transactions before it in
/// that order written, so a caller that must store all of `reply` or none of it passes a handle
/// on one database transaction, as `zcashlc_store_pq_history` does.
pub(crate) fn store_history<P, W>(
    network: &P,
    db: &mut W,
    reply: Vec<ReplyTransaction<Transaction>>,
) -> Result<(), <W as WalletRead>::Error>
where
    P: Parameters,
    W: WalletWrite,
{
    for transaction in in_storage_order(reply) {
        decrypt_and_store_transaction(
            network,
            db,
            &transaction.tx,
            transaction.placement.mined_height(),
        )?;
    }
    Ok(())
}

/// `reply` in the order librustzcash requires for storing post-quantum history, as Slipstream
/// stores it: increasing mined height, unmined transactions last, and within one block each
/// transaction after the transactions of `reply` whose outputs it spends. Otherwise the order is
/// kept.
///
/// A server chooses its reply, so this runs in O((n + s) log(n + s)) time for `n` transactions
/// spending `s` outputs in all, whatever their order (see [`block_in_storage_order`]).
pub(crate) fn in_storage_order<T>(mut reply: Vec<ReplyTransaction<T>>) -> Vec<ReplyTransaction<T>> {
    // Stable: within one placement the order received is kept.
    reply.sort_by_key(|transaction| transaction.placement);
    let mut ordered = Vec::with_capacity(reply.len());
    let mut rest = reply.into_iter().peekable();
    while let Some(first) = rest.next() {
        let placement = first.placement;
        let mut block = vec![first];
        while let Some(next) = rest.next_if(|transaction| transaction.placement == placement) {
            block.push(next);
        }
        ordered.extend(block_in_storage_order(block));
    }
    ordered
}

/// The transactions of one block (one placement) with each after the transactions of `block`
/// whose outputs it spends, by Kahn's algorithm. Of the transactions whose funding is already
/// placed, the one received first goes next, so a block that needs no reordering keeps its
/// order. Transactions in a spend cycle, which chain data cannot hold, follow in the order
/// received.
fn block_in_storage_order<T>(block: Vec<ReplyTransaction<T>>) -> Vec<ReplyTransaction<T>> {
    // The first position of each txid in `block`.
    let mut position: HashMap<TxId, usize> = HashMap::with_capacity(block.len());
    for (index, transaction) in block.iter().enumerate() {
        position.entry(transaction.txid).or_insert(index);
    }
    // For each transaction, the positions of the transactions of `block` it funds, and the
    // number of transactions of `block` funding it that are not placed yet (each counted once).
    let mut funded: Vec<Vec<usize>> = vec![Vec::new(); block.len()];
    let mut unplaced_funding: Vec<usize> = Vec::with_capacity(block.len());
    for (index, transaction) in block.iter().enumerate() {
        let mut funding: Vec<usize> = transaction
            .spends
            .iter()
            .filter_map(|spent| position.get(spent).copied())
            .filter(|funder| *funder != index)
            .collect();
        funding.sort_unstable();
        funding.dedup();
        for funder in &funding {
            if let Some(spenders) = funded.get_mut(*funder) {
                spenders.push(index);
            }
        }
        unplaced_funding.push(funding.len());
    }

    let mut ready: BTreeSet<usize> = unplaced_funding
        .iter()
        .enumerate()
        .filter(|(_, unplaced)| **unplaced == 0)
        .map(|(index, _)| index)
        .collect();
    let mut slots: Vec<Option<ReplyTransaction<T>>> = block.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(slots.len());
    while let Some(index) = ready.pop_first() {
        if let Some(transaction) = slots.get_mut(index).and_then(Option::take) {
            ordered.push(transaction);
        }
        for spender in funded.get(index).map(Vec::as_slice).unwrap_or_default() {
            if let Some(unplaced) = unplaced_funding.get_mut(*spender) {
                *unplaced = unplaced.saturating_sub(1);
                if *unplaced == 0 {
                    ready.insert(*spender);
                }
            }
        }
    }
    // What is left is in a spend cycle: it follows in the order received.
    ordered.extend(slots.into_iter().flatten());
    ordered
}
