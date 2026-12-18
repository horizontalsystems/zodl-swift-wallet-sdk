//! The reading of a server's reply to a post-quantum history request over the direct Tor
//! connection.
//!
//! The SDK's sync reads a reply to a post-quantum history request as it streams in, and stops at
//! the first transaction that passes one of its limits: the most transactions of a request over
//! more than one block, the longest transaction, and the most bytes the blocks of the request can
//! hold, each transaction charged its length but no less than a minimum. Over the direct Tor
//! connection the reply is read in one FFI call instead, so [`read_bounded`] reads it as far as the
//! sync would and no further: it stops at the first transaction that passes a limit, and keeps it.
//! The sync then reads what it returns as it reads a stream, meets the same transactions, and
//! decides on them as it does on any reply. Nothing here decides the outcome of a request, and
//! every transaction is kept as the server sent it, its height included.

use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};
use std::ops::ControlFlow;

use zcash_client_backend::{
    address::{Address, TransparentReceiver},
    proto::service::{BlockId, BlockRange, TransparentAddressBlockFilter},
};
use zcash_protocol::consensus::{BlockHeight, Parameters};

use crate::pq_utxo;

#[cfg(test)]
mod tests;

/// A number of bytes of transaction encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ByteCount(u64);

impl ByteCount {
    /// `bytes` bytes.
    pub(crate) const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    /// The length of `encoding`.
    fn of(encoding: &[u8]) -> Self {
        // A length that does not fit in a `u64` is longer than every limit, which is what the
        // saturated value is too, so the reading decides the same.
        Self(u64::try_from(encoding.len()).unwrap_or(u64::MAX))
    }

    /// `self` and `other` together. A total that does not fit in a `u64` passes every budget,
    /// which is what the saturated value does too.
    fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

/// The limits the sync applies to a reply to a post-quantum history request as it reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReplyLimits {
    /// The most transactions the reply holds, where the sync limits their number: for a request
    /// over more than one block.
    max_transactions: Option<NonZeroU32>,
    /// The most bytes charged for the reply's transactions in all.
    byte_budget: ByteCount,
    /// The longest transaction of the reply.
    max_transaction_bytes: ByteCount,
    /// The fewest bytes charged for each transaction, whatever its length.
    min_transaction_bytes: NonZeroU64,
}

impl ReplyLimits {
    /// The limits the sync applies, or [`RequestError::NoMinimumCharge`] when
    /// `min_transaction_bytes` is zero: a minimum charge bounds how many transactions a reply
    /// holds within its byte budget, and with no count limit nothing else does.
    pub(crate) fn new(
        max_transactions: Option<NonZeroU32>,
        byte_budget: ByteCount,
        max_transaction_bytes: ByteCount,
        min_transaction_bytes: ByteCount,
    ) -> Result<Self, RequestError> {
        let min_transaction_bytes =
            NonZeroU64::new(min_transaction_bytes.0).ok_or(RequestError::NoMinimumCharge)?;
        Ok(Self {
            max_transactions,
            byte_budget,
            max_transaction_bytes,
            min_transaction_bytes,
        })
    }

    /// The bytes charged for a transaction whose encoding is `length` long.
    fn charge(&self, length: ByteCount) -> ByteCount {
        length.max(ByteCount(self.min_transaction_bytes.get()))
    }
}

/// The height a server reports for a transaction of its reply, as the server reports it.
///
/// lightwalletd reports 0 for a transaction in the mempool and `u64::MAX` for one mined in a fork
/// of the chain, and a server may report any other value. It is passed on unread: the caller reads
/// it as it reads the height of a transaction in any reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReportedHeight(u64);

impl ReportedHeight {
    /// The height a server reported as `height`.
    pub(crate) const fn from_server(height: u64) -> Self {
        Self(height)
    }

    /// The value the server reported.
    pub(crate) const fn to_server(self) -> u64 {
        self.0
    }
}

/// A transaction of a server's reply, as the server sent it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ServerTransaction {
    encoding: Vec<u8>,
    height: ReportedHeight,
}

impl fmt::Debug for ServerTransaction {
    /// Names the length of the encoding, not its bytes, which can be as long as a block.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTransaction")
            .field("encoding_len", &self.encoding.len())
            .field("height", &self.height)
            .finish()
    }
}

impl ServerTransaction {
    /// The transaction the server sent as `encoding`, with the height it reported for it.
    pub(crate) fn from_parts(encoding: Vec<u8>, height: ReportedHeight) -> Self {
        Self { encoding, height }
    }

    /// The transaction's encoding and the height the server reported for it.
    pub(crate) fn into_parts(self) -> (Vec<u8>, ReportedHeight) {
        (self.encoding, self.height)
    }
}

/// Why a post-quantum history request cannot be asked as the caller gave it. No case names the
/// address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum RequestError {
    /// The address is not the canonical lookup address of a post-quantum receiver on the wallet's
    /// network. A legacy transparent address is not one.
    #[error("the address is not the lookup address of a post-quantum receiver")]
    NotALookupAddress,
    /// The range ends below its start.
    #[error("the range of the request ends below its start")]
    EmptyRange,
    /// The minimum charge for a transaction is zero, which bounds nothing.
    #[error("the minimum charge for a transaction is zero")]
    NoMinimumCharge,
}

/// A post-quantum history request as a server is asked it: a post-quantum receiver and an
/// inclusive range of block heights.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HistoryRequest {
    receiver: TransparentReceiver,
    start: BlockHeight,
    end: BlockHeight,
}

impl fmt::Debug for HistoryRequest {
    /// Shows the range, not the receiver, so that a failed assertion that prints a request names
    /// no address.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryRequest")
            .field("receiver", &"<redacted>")
            .field("start", &self.start)
            .field("end", &self.end)
            .finish()
    }
}

impl HistoryRequest {
    /// The request for the post-quantum receiver whose canonical lookup address on `network` is
    /// `lookup_address`, from `start` through `end`.
    pub(crate) fn new<P: Parameters>(
        network: &P,
        lookup_address: &str,
        start: BlockHeight,
        end: BlockHeight,
    ) -> Result<Self, RequestError> {
        let receiver = pq_utxo::lookup_receiver(network, lookup_address)
            .map_err(|_| RequestError::NotALookupAddress)?;
        if end < start {
            return Err(RequestError::EmptyRange);
        }
        Ok(Self {
            receiver,
            start,
            end,
        })
    }

    /// The filter of the `GetTaddressTransactions` call that asks this request on `network`, as
    /// the SDK's sync asks it over plain gRPC: the receiver's lookup address, and the range with
    /// its end included.
    pub(crate) fn to_filter<P: Parameters>(&self, network: &P) -> TransparentAddressBlockFilter {
        let block = |height: BlockHeight| BlockId {
            height: u64::from(u32::from(height)),
            ..Default::default()
        };
        TransparentAddressBlockFilter {
            address: Address::from(self.receiver).encode(network),
            range: Some(BlockRange {
                start: Some(block(self.start)),
                end: Some(block(self.end)),
                pool_types: vec![],
            }),
        }
    }
}

/// A light wallet server's `GetTaddressTransactions` call.
pub(crate) trait AddressTransactions {
    /// Why the server's reply could not be read.
    type Error;

    /// Asks the server for the transactions of `request` on `network`, and calls `f` with each in
    /// the order the server sends them, until the reply ends or `f` breaks. The rest of a reply
    /// that `f` breaks is not read.
    fn read_address_transactions<P: Parameters>(
        &mut self,
        network: &P,
        request: &HistoryRequest,
        f: impl FnMut(ServerTransaction) -> ControlFlow<()>,
    ) -> Result<(), Self::Error>;
}

/// The limit a transaction of a reply passes, after which the reply is read no further.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PassedLimit {
    /// The transaction is one more than the count limit allows.
    TransactionCount,
    /// The transaction is longer than the longest allowed.
    TransactionBytes,
    /// The transaction takes the bytes charged for the reply past its budget.
    ByteBudget,
}

/// A reply as read so far: its transactions, and what they cost.
#[derive(Debug)]
pub(crate) struct BoundedReply {
    limits: ReplyLimits,
    /// How many transactions the reply has delivered.
    received: u64,
    /// The bytes charged for them.
    charged: ByteCount,
    transactions: Vec<ServerTransaction>,
}

impl BoundedReply {
    /// A reply read under `limits` that has delivered nothing yet.
    pub(crate) fn new(limits: ReplyLimits) -> Self {
        Self {
            limits,
            received: 0,
            charged: ByteCount(0),
            transactions: Vec::new(),
        }
    }

    /// Keeps `transaction`, the next one the reply delivers, and says whether to read further.
    ///
    /// Reading stops at a transaction that passes a limit, which is kept. When it passes several,
    /// the one returned is the first the sync checks: the count limit, then the longest
    /// transaction, then the byte budget. Every transaction is charged, whatever its length.
    pub(crate) fn keep(&mut self, transaction: ServerTransaction) -> ControlFlow<PassedLimit> {
        self.received = self.received.saturating_add(1);
        let length = ByteCount::of(&transaction.encoding);
        self.charged = self.charged.saturating_add(self.limits.charge(length));
        self.transactions.push(transaction);

        let past_count = self
            .limits
            .max_transactions
            .is_some_and(|max| self.received > u64::from(max.get()));
        if past_count {
            ControlFlow::Break(PassedLimit::TransactionCount)
        } else if length > self.limits.max_transaction_bytes {
            ControlFlow::Break(PassedLimit::TransactionBytes)
        } else if self.charged > self.limits.byte_budget {
            ControlFlow::Break(PassedLimit::ByteBudget)
        } else {
            ControlFlow::Continue(())
        }
    }

    /// The transactions read, in the order the reply delivered them.
    pub(crate) fn into_transactions(self) -> Vec<ServerTransaction> {
        self.transactions
    }
}

/// The reply of `server` to `request` on `network`, read no further than its first transaction
/// that passes one of `limits`, which is kept: see [`BoundedReply::keep`]. A failure of `server`
/// is returned as the [`FetchError`] it converts into, which keeps no server message.
pub(crate) fn read_bounded<S, P>(
    server: &mut S,
    network: &P,
    request: &HistoryRequest,
    limits: ReplyLimits,
) -> Result<Vec<ServerTransaction>, FetchError>
where
    S: AddressTransactions,
    P: Parameters,
    FetchError: From<S::Error>,
{
    let mut reply = BoundedReply::new(limits);
    server.read_address_transactions(network, request, |transaction| {
        match reply.keep(transaction) {
            ControlFlow::Continue(()) => ControlFlow::Continue(()),
            ControlFlow::Break(_) => ControlFlow::Break(()),
        }
    })?;
    Ok(reply.into_transactions())
}

/// Why a post-quantum history request over the Tor connection failed. No case names the address
/// or repeats the server's message, which may.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum FetchError {
    /// The caller passed no connection.
    #[error("a Tor lightwalletd connection is required")]
    NoConnection,
    /// The request cannot be asked as the caller gave it.
    #[error("the post-quantum history request is invalid: {0}")]
    Request(#[from] RequestError),
    /// The server failed the request, or its reply could not be read.
    #[error("the server failed the post-quantum history request: {0}")]
    Server(tonic::Code),
    /// The connection's own deadline, which a submission connection has, passed before the reply
    /// was read.
    #[error("the Tor connection's deadline passed before the post-quantum history was read")]
    DeadlinePassed,
}

impl From<tonic::Status> for FetchError {
    /// Keeps the status code alone: the server's message may repeat the address it was asked
    /// about.
    fn from(status: tonic::Status) -> Self {
        Self::Server(status.code())
    }
}
