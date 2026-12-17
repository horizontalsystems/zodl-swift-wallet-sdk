//! The refresh of the unspent coins of the wallet's post-quantum transparent receivers, which the
//! SDK's own sync drives through the FFI.
//!
//! `zcash_client_backend` 0.26.0 refreshes these coins in its own sync (`sync::refresh_utxo_queries`
//! and `sync::decode_utxo`): it asks a server that advertises post-quantum transparent support for
//! the unspent coins of every post-quantum receiver the account watches, checks each reply, stores
//! the coins with `put_received_transparent_utxo`, and asks again about the receivers that storing
//! made the wallet watch, until none is new. This module makes the same decisions for a caller
//! that does the asking: [`plan`] chooses the query, and [`decode`] checks a reply against it.
//!
//! It differs from upstream in one rule: a query starts at the later of the account's birthday and
//! NU8 activation, and nothing is asked on a network where NU8 does not activate, since no
//! post-quantum coin can exist before NU8.

use std::collections::BTreeSet;

use prost::Message as _;
use transparent::bundle::{OutPoint, pq};
use zcash_client_backend::{
    address::{Address, TransparentReceiver},
    data_api::{WalletRead, WalletWrite},
    proto::service::{GetAddressUtxosArg, GetAddressUtxosReply},
    wallet::WalletTransparentOutput,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

#[cfg(test)]
mod tests;

/// The `max_entries` of a query, which asks for every coin: zero means unlimited in the
/// lightwalletd protocol, and upstream asks the same.
const ALL_ENTRIES: u32 = 0;

/// A query for the unspent coins of some of an account's post-quantum receivers.
///
/// It names at least one receiver, and only post-quantum ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PqCoinQuery {
    /// The first height at which a requested coin may be mined.
    start: BlockHeight,
    /// The post-quantum receivers whose coins are requested.
    receivers: BTreeSet<TransparentReceiver>,
}

impl PqCoinQuery {
    /// The request that asks a server for these coins: the lookup address of each receiver, in
    /// the receivers' order, and the start height.
    pub(crate) fn to_request<P: Parameters>(&self, network: &P) -> GetAddressUtxosArg {
        GetAddressUtxosArg {
            addresses: self
                .receivers
                .iter()
                .map(|receiver| Address::from(*receiver).encode(network))
                .collect(),
            start_height: u64::from(self.start),
            max_entries: ALL_ENTRIES,
        }
    }

    /// The query that `request`, a request the caller sent, asks.
    ///
    /// Every address of the request must be the canonical lookup address, on `network`, of a
    /// post-quantum receiver: a Unified Address whose only item is that receiver, as
    /// [`Self::to_request`] names it.
    pub(crate) fn from_request<P: Parameters>(
        network: &P,
        request: &GetAddressUtxosArg,
    ) -> Result<Self, QueryError> {
        let start = BlockHeight::try_from(request.start_height)
            .map_err(|_| QueryError::StartHeightOutOfRange)?;
        let mut receivers = BTreeSet::new();
        for address in &request.addresses {
            receivers.insert(lookup_receiver(network, address)?);
        }
        if receivers.is_empty() {
            return Err(QueryError::NoAddress);
        }
        Ok(Self { start, receivers })
    }
}

/// The post-quantum receiver whose canonical lookup address on `network` is `address`.
pub(crate) fn lookup_receiver<P: Parameters>(
    network: &P,
    address: &str,
) -> Result<TransparentReceiver, QueryError> {
    let Some(Address::Unified(unified)) = Address::decode(network, address) else {
        return Err(QueryError::NotALookupAddress);
    };
    match unified.transparent() {
        Some(receiver)
            if !receiver.is_legacy() && Address::from(*receiver).encode(network) == address =>
        {
            Ok(*receiver)
        }
        _ => Err(QueryError::NotALookupAddress),
    }
}

/// Why no query is planned for an account's post-quantum receivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoQuery {
    /// NU8 does not activate on the network, so no post-quantum coin exists.
    NoNu8,
    /// The account watches no post-quantum receiver.
    NothingWatched,
}

/// What to ask a server about an account's post-quantum receivers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PqCoinPlan {
    /// Ask for these coins.
    Query(PqCoinQuery),
    /// Ask nothing, for this reason.
    NoQuery(NoQuery),
}

/// The query for the unspent coins of the post-quantum receivers in `watched`, the receivers the
/// wallet watches for an account born at `birthday`, on a network where NU8 activates at `nu8`
/// (`None` where it does not).
///
/// It asks about every post-quantum receiver of `watched`, and none of its legacy receivers, from
/// the later of the birthday and NU8 activation.
pub(crate) fn plan(
    birthday: BlockHeight,
    nu8: Option<BlockHeight>,
    watched: impl IntoIterator<Item = TransparentReceiver>,
) -> PqCoinPlan {
    let Some(nu8) = nu8 else {
        return PqCoinPlan::NoQuery(NoQuery::NoNu8);
    };
    let receivers = watched
        .into_iter()
        .filter(|receiver| !receiver.is_legacy())
        .collect::<BTreeSet<_>>();
    if receivers.is_empty() {
        return PqCoinPlan::NoQuery(NoQuery::NothingWatched);
    }
    PqCoinPlan::Query(PqCoinQuery {
        start: birthday.max(nu8),
        receivers,
    })
}

/// The [`plan`] for `account`, from its birthday and the receivers `db` watches for it, change and
/// standalone receivers included, as upstream's sync reads them.
pub(crate) fn plan_for_account<P, W>(
    network: &P,
    db: &W,
    account: W::AccountId,
) -> Result<PqCoinPlan, W::Error>
where
    P: Parameters,
    W: WalletRead,
{
    let birthday = db.get_account_birthday(account)?;
    let watched = db.get_transparent_receivers(account, true, true)?;
    Ok(plan(
        birthday,
        network.activation_height(NetworkUpgrade::Nu8),
        watched.into_keys(),
    ))
}

/// Why a server's reply to a [`PqCoinQuery`] was refused. Each is a server that misbehaves, and
/// nothing of the reply is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum Rejection {
    /// The coin is mined below the height the query starts at.
    #[error("the coin is mined below the start of the query")]
    BelowStartHeight,
    /// The coin carries post-quantum output data and also a legacy script.
    #[error("the post-quantum coin carries a script")]
    PqCoinWithScript,
    /// The coin's post-quantum output is not of format 0, the only format the wallet knows.
    #[error("the post-quantum coin is not of format 0")]
    UnknownFormat,
    /// The coin pays a receiver that the query did not ask about, a legacy one included: a coin
    /// without post-quantum output data pays a legacy receiver, which no query asks about.
    #[error("the coin pays a receiver the query did not ask about")]
    UnrequestedRecipient,
    /// The reply does not name the canonical lookup address of the receiver the coin pays.
    #[error("the reply does not name the lookup address of the coin's receiver")]
    AddressMismatch,
    /// A field of the reply holds no valid value: a height, transaction id, output index, value,
    /// scheme or commitment out of range.
    #[error("a field of the reply is out of range")]
    Malformed,
}

/// The wallet output that `reply` reports, if it is a post-quantum coin that answers `query` for
/// `account`, built as `zcash_client_backend` 0.26.0 `sync::decode_utxo` builds it.
///
/// The coin must be mined at or above the query's start, carry post-quantum output data of format
/// 0 and no script, pay one of the query's receivers, and the reply must name that receiver's
/// canonical lookup address.
pub(crate) fn decode<P, AccountId>(
    network: &P,
    account: AccountId,
    query: &PqCoinQuery,
    reply: GetAddressUtxosReply,
) -> Result<WalletTransparentOutput<AccountId>, Rejection>
where
    P: Parameters,
{
    let height = BlockHeight::try_from(reply.height).map_err(|_| Rejection::Malformed)?;
    if height < query.start {
        return Err(Rejection::BelowStartHeight);
    }
    // The transaction id's length is the one `OutPoint::new` takes.
    let outpoint = OutPoint::new(
        reply.txid.try_into().map_err(|_| Rejection::Malformed)?,
        u32::try_from(reply.index).map_err(|_| Rejection::Malformed)?,
    );
    let value =
        Zatoshis::from_nonnegative_i64(reply.value_zat).map_err(|_| Rejection::Malformed)?;
    // A coin without post-quantum output data pays a legacy receiver, which no query asks about.
    let data = reply.pq.ok_or(Rejection::UnrequestedRecipient)?;
    if !reply.script.is_empty() {
        return Err(Rejection::PqCoinWithScript);
    }
    if data.format != u32::from(pq::Format::V0.to_byte()) {
        return Err(Rejection::UnknownFormat);
    }
    let scheme = u8::try_from(data.scheme).map_err(|_| Rejection::Malformed)?;
    let commitment = <[u8; pq::COMMITMENT_BYTES]>::try_from(data.commitment)
        .map_err(|_| Rejection::Malformed)?;
    let coin = pq::Output::new(
        value,
        pq::Scheme::from_byte(scheme),
        pq::Commitment::from_bytes(commitment),
    );
    let output = WalletTransparentOutput::from_pq_coin(
        outpoint,
        coin,
        Some(height),
        Some(account),
        None,
        None,
    );

    let recipient = output.recipient();
    if !query.receivers.contains(&recipient) {
        return Err(Rejection::UnrequestedRecipient);
    }
    if reply.address != Address::from(recipient).encode(network) {
        return Err(Rejection::AddressMismatch);
    }
    Ok(output)
}

/// Why [`store`] did not store a coin.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum StoreError<DbE> {
    /// The reply was refused, and nothing was written.
    #[error("the server's reply was refused: {0}")]
    Rejected(Rejection),
    /// The wallet failed to store the coin.
    #[error("the wallet failed to store the coin: {0}")]
    Wallet(DbE),
}

/// Checks `reply` against `query` with [`decode`] and stores the coin it reports for `account` in
/// `db`, as upstream's sync stores it.
pub(crate) fn store<P, W>(
    network: &P,
    db: &mut W,
    account: <W as WalletRead>::AccountId,
    query: &PqCoinQuery,
    reply: GetAddressUtxosReply,
) -> Result<(), StoreError<<W as WalletRead>::Error>>
where
    P: Parameters,
    W: WalletWrite,
{
    let output = decode(network, account, query, reply).map_err(StoreError::Rejected)?;
    db.put_received_transparent_utxo(&output)
        .map_err(StoreError::Wallet)?;
    Ok(())
}

/// Why the encoded query or reply that the caller passes does not describe one.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum QueryError {
    /// The query is not an encoded `GetAddressUtxosArg`.
    #[error("the query is not an encoded GetAddressUtxosArg")]
    QueryEncoding(#[source] prost::DecodeError),
    /// The reply is not an encoded `GetAddressUtxosReply`.
    #[error("the reply is not an encoded GetAddressUtxosReply")]
    ReplyEncoding(#[source] prost::DecodeError),
    /// The query's start height is above the largest block height.
    #[error("the start of the query is not a block height")]
    StartHeightOutOfRange,
    /// An address of the query is not the canonical lookup address of a post-quantum receiver on
    /// the wallet's network.
    #[error("an address of the query is not the lookup address of a post-quantum receiver")]
    NotALookupAddress,
    /// The query names no address.
    #[error("the query names no address")]
    NoAddress,
}

/// The query that `query`, an encoded `GetAddressUtxosArg` the caller sent, asks; see
/// [`PqCoinQuery::from_request`].
pub(crate) fn read_query<P: Parameters>(
    network: &P,
    query: &[u8],
) -> Result<PqCoinQuery, QueryError> {
    let request = GetAddressUtxosArg::decode(query).map_err(QueryError::QueryEncoding)?;
    PqCoinQuery::from_request(network, &request)
}

/// The reply that `reply`, an encoded `GetAddressUtxosReply`, holds.
pub(crate) fn read_reply(reply: &[u8]) -> Result<GetAddressUtxosReply, QueryError> {
    GetAddressUtxosReply::decode(reply).map_err(QueryError::ReplyEncoding)
}
