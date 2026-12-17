//! The reading of a reply to a post-quantum history request over the direct Tor connection: where
//! it stops, what it keeps, what it asks, and what `zcashlc_tor_lwd_conn_fetch_pq_history` refuses
//! before it asks anything.
//!
//! No test prints an address: assertions compare them and print only the test's own message.

use std::ffi::CString;
use std::num::NonZeroU32;
use std::ops::ControlFlow;
use std::ptr;

use transparent::address::TransparentAddress;
use zcash_address::unified::{PqP2shReceiver, PqScheme};
use zcash_client_backend::address::{Address, TransparentReceiver};
use zcash_protocol::consensus::{BlockHeight, Network};

use super::{
    AddressTransactions, BoundedReply, ByteCount, FetchError, HistoryRequest, PassedLimit,
    ReplyLimits, ReportedHeight, RequestError, ServerTransaction, read_bounded,
};
use crate::{
    NETWORK_ID_TESTNET, PQ_HISTORY_NO_COUNT_LIMIT, ffi, zcashlc_tor_lwd_conn_fetch_pq_history,
};

const NETWORK: Network = Network::TestNetwork;

/// NU8's activation height on testnet.
const TESTNET_NU8: u32 = 4_726_000;

/// The limits the SDK's sync applies to a request over the widest range it asks, 121 blocks.
const SYNC_MAX_TRANSACTIONS: u32 = 12_100;
const SYNC_BYTE_BUDGET: u64 = 242_000_000;
const SYNC_MAX_TRANSACTION_BYTES: u64 = 2_000_000;
const SYNC_MIN_TRANSACTION_BYTES: u64 = 20;

fn pq_receiver(commitment: u8) -> TransparentReceiver {
    TransparentReceiver::PqP2sh(PqP2shReceiver::from_parts(
        PqScheme::BONSAI,
        [commitment; 32],
    ))
}

fn lookup_address(receiver: TransparentReceiver) -> String {
    Address::from(receiver).encode(&NETWORK)
}

fn request() -> HistoryRequest {
    HistoryRequest::new(
        &NETWORK,
        &lookup_address(pq_receiver(0x11)),
        BlockHeight::from_u32(TESTNET_NU8),
        BlockHeight::from_u32(TESTNET_NU8 + 120),
    )
    .expect("a lookup address over a range is a request")
}

fn limits(
    max_transactions: Option<u32>,
    byte_budget: u64,
    max_transaction_bytes: u64,
    min_transaction_bytes: u64,
) -> ReplyLimits {
    ReplyLimits::new(
        max_transactions.map(|max| NonZeroU32::new(max).expect("a count limit is not zero")),
        ByteCount::new(byte_budget),
        ByteCount::new(max_transaction_bytes),
        ByteCount::new(min_transaction_bytes),
    )
    .expect("a minimum charge that is not zero bounds the reply")
}

/// The limits of the sync for a request over more than one block.
fn sync_limits() -> ReplyLimits {
    limits(
        Some(SYNC_MAX_TRANSACTIONS),
        SYNC_BYTE_BUDGET,
        SYNC_MAX_TRANSACTION_BYTES,
        SYNC_MIN_TRANSACTION_BYTES,
    )
}

fn transaction(length: usize, height: u64) -> ServerTransaction {
    ServerTransaction::from_parts(vec![0x5A; length], ReportedHeight::from_server(height))
}

fn mined(length: usize) -> ServerTransaction {
    transaction(length, u64::from(TESTNET_NU8 + 5))
}

/// A server whose reply is `reply`, which counts how much of it was read.
struct FakeServer {
    reply: Vec<ServerTransaction>,
    failure: Option<tonic::Status>,
    /// How many transactions of the reply were handed to the reader.
    read: usize,
    /// The filters the server was asked with.
    asked: Vec<zcash_client_backend::proto::service::TransparentAddressBlockFilter>,
}

impl FakeServer {
    fn replying(reply: Vec<ServerTransaction>) -> Self {
        Self {
            reply,
            failure: None,
            read: 0,
            asked: vec![],
        }
    }

    /// A server that sends `reply`, then fails with `status`.
    fn failing_after(reply: Vec<ServerTransaction>, status: tonic::Status) -> Self {
        Self {
            failure: Some(status),
            ..Self::replying(reply)
        }
    }
}

impl AddressTransactions for FakeServer {
    type Error = tonic::Status;

    fn read_address_transactions<P: zcash_protocol::consensus::Parameters>(
        &mut self,
        network: &P,
        request: &HistoryRequest,
        mut f: impl FnMut(ServerTransaction) -> ControlFlow<()>,
    ) -> Result<(), tonic::Status> {
        self.asked.push(request.to_filter(network));
        for transaction in self.reply.clone() {
            self.read += 1;
            if f(transaction).is_break() {
                return Ok(());
            }
        }
        match self.failure.take() {
            Some(status) => Err(status),
            None => Ok(()),
        }
    }
}

fn read(server: &mut FakeServer, limits: ReplyLimits) -> Vec<ServerTransaction> {
    read_bounded(server, &NETWORK, &request(), limits).expect("the reply is read")
}

// The bounded reading

/// A reply within every limit is read to its end and kept whole, in the order the server sent it.
#[test]
fn a_reply_within_every_limit_is_read_whole() {
    let reply = vec![mined(100), transaction(0, 0), mined(300)];
    let mut server = FakeServer::replying(reply.clone());

    assert_eq!(read(&mut server, sync_limits()), reply);
    assert_eq!(server.read, 3);
}

/// Reading stops at the first transaction past the count limit, which is kept, so the caller sees
/// the transaction that passes the limit; the rest of the reply is not read.
#[test]
fn reading_stops_at_the_first_transaction_past_the_count_limit_and_keeps_it() {
    let reply = (0..10).map(|_| mined(100)).collect::<Vec<_>>();
    let mut server = FakeServer::replying(reply.clone());

    let read = read(&mut server, limits(Some(3), 1_000_000, 1_000, 20));

    assert_eq!(read, reply[..4].to_vec());
    assert_eq!(server.read, 4);
}

/// A reply of exactly the count limit passes no limit, and is read whole.
#[test]
fn a_reply_of_exactly_the_count_limit_is_read_whole() {
    let reply = (0..3).map(|_| mined(100)).collect::<Vec<_>>();
    let mut server = FakeServer::replying(reply.clone());

    assert_eq!(
        read(&mut server, limits(Some(3), 1_000_000, 1_000, 20)),
        reply
    );
    assert_eq!(server.read, 3);
}

/// The sync's own count limit: a reply of 12,100 transactions is read whole, and one longer is read
/// through its 12,101st transaction only.
#[test]
fn the_sync_count_limit_stops_reading_at_the_12101st_transaction() {
    let mut at_the_limit = FakeServer::replying(vec![mined(25); 12_100]);
    assert_eq!(read(&mut at_the_limit, sync_limits()).len(), 12_100);

    let mut past_the_limit = FakeServer::replying(vec![mined(25); 13_000]);
    assert_eq!(read(&mut past_the_limit, sync_limits()).len(), 12_101);
    assert_eq!(past_the_limit.read, 12_101);
}

/// Reading stops at the first transaction that takes the bytes charged past the budget, which is
/// kept.
#[test]
fn reading_stops_at_the_first_transaction_past_the_byte_budget_and_keeps_it() {
    let reply = vec![mined(40), mined(40), mined(40), mined(40)];
    let mut server = FakeServer::replying(reply.clone());

    let read = read(&mut server, limits(Some(100), 100, 1_000, 20));

    assert_eq!(read, reply[..3].to_vec());
    assert_eq!(server.read, 3);
}

/// A reply whose transactions cost exactly the budget passes no limit, and is read whole.
#[test]
fn a_reply_of_exactly_the_byte_budget_is_read_whole() {
    let reply = vec![mined(50), mined(50)];
    let mut server = FakeServer::replying(reply.clone());

    assert_eq!(read(&mut server, limits(Some(100), 100, 1_000, 20)), reply);
}

/// Without a count limit, as for a request over one block, every transaction is still charged at
/// least the minimum, so a reply of empty transactions stops past the budget's worth of them.
#[test]
fn without_a_count_limit_empty_transactions_are_charged_the_minimum() {
    let mut at_the_budget = FakeServer::replying(vec![mined(0); 5]);
    assert_eq!(
        read(&mut at_the_budget, limits(None, 100, 1_000, 20)).len(),
        5
    );

    let mut past_the_budget = FakeServer::replying(vec![mined(0); 50]);
    assert_eq!(
        read(&mut past_the_budget, limits(None, 100, 1_000, 20)).len(),
        6
    );
    assert_eq!(past_the_budget.read, 6);
}

/// The sync's limits for a request over one block: no count limit, and a budget of one block,
/// which 100,000 empty transactions fill and the next one passes.
#[test]
fn the_sync_one_block_budget_stops_reading_past_100000_empty_transactions() {
    let one_block = limits(
        None,
        SYNC_MAX_TRANSACTION_BYTES,
        SYNC_MAX_TRANSACTION_BYTES,
        SYNC_MIN_TRANSACTION_BYTES,
    );
    let mut server = FakeServer::replying(vec![transaction(0, 0); 100_050]);

    assert_eq!(read(&mut server, one_block).len(), 100_001);
}

/// Reading stops at a transaction longer than the longest allowed, which is kept; a transaction of
/// exactly that length does not stop it.
#[test]
fn reading_stops_at_an_oversized_transaction_and_keeps_it() {
    let reply = vec![mined(10), mined(50), mined(51), mined(10)];
    let mut server = FakeServer::replying(reply.clone());

    let read = read(&mut server, limits(Some(100), 1_000_000, 50, 20));

    assert_eq!(read, reply[..3].to_vec());
    assert_eq!(server.read, 3);
}

/// The sync's longest transaction, 2,000,000 bytes, is kept and read past; one byte more stops the
/// reading.
#[test]
fn the_sync_longest_transaction_stops_reading_one_byte_past_a_block() {
    let reply = vec![mined(2_000_000), mined(10), mined(2_000_001), mined(10)];
    let mut server = FakeServer::replying(reply.clone());

    let read = read(&mut server, sync_limits());

    assert_eq!(read, reply[..3].to_vec());
}

/// A transaction that passes several limits is reported by the first the sync checks: the count,
/// then the length, then the budget.
#[test]
fn a_transaction_past_several_limits_reports_the_first_the_sync_checks() {
    let limits = limits(Some(1), 100, 50, 20);
    let mut reply = BoundedReply::new(limits);
    assert_eq!(reply.keep(mined(10)), ControlFlow::Continue(()));
    assert_eq!(
        reply.keep(mined(200)),
        ControlFlow::Break(PassedLimit::TransactionCount)
    );

    let mut reply = BoundedReply::new(limits);
    assert_eq!(
        reply.keep(mined(200)),
        ControlFlow::Break(PassedLimit::TransactionBytes)
    );

    let mut reply = BoundedReply::new(self::limits(Some(10), 100, 80, 20));
    assert_eq!(reply.keep(mined(60)), ControlFlow::Continue(()));
    assert_eq!(
        reply.keep(mined(60)),
        ControlFlow::Break(PassedLimit::ByteBudget)
    );
}

/// The heights a server reports are passed on as it reports them, whether inside the asked range or
/// not, in the mempool, on a fork, or past the largest block height: the caller reads them, so none
/// stops the reading or is changed.
#[test]
fn heights_are_passed_on_as_the_server_reports_them() {
    let reply = vec![
        transaction(30, u64::from(TESTNET_NU8 + 5)),
        transaction(30, u64::from(TESTNET_NU8 - 1)),
        transaction(30, u64::from(TESTNET_NU8 + 10_000)),
        transaction(30, 0),
        transaction(30, u64::MAX),
        transaction(30, u64::from(u32::MAX) + 1),
    ];
    let mut server = FakeServer::replying(reply.clone());

    let read = read(&mut server, sync_limits());

    assert_eq!(read, reply);
    assert_eq!(server.read, reply.len());
}

/// A server that fails the request fails the reading, and nothing of the reply is returned.
#[test]
fn a_server_failure_fails_the_reading() {
    let mut server = FakeServer::failing_after(vec![mined(10)], tonic::Status::unavailable("gone"));

    let error = read_bounded(&mut server, &NETWORK, &request(), sync_limits())
        .expect_err("a failed reply is not read");

    assert_eq!(error, FetchError::Server(tonic::Code::Unavailable));
}

// The request

/// The server is asked for the lookup address it was given, over the range given, its end
/// included, as the sync asks over plain gRPC.
#[test]
fn the_server_is_asked_the_lookup_address_over_the_range() {
    let address = lookup_address(pq_receiver(0x11));
    let mut server = FakeServer::replying(vec![]);

    read(&mut server, sync_limits());

    assert_eq!(server.asked.len(), 1);
    let filter = &server.asked[0];
    assert!(filter.address == address, "the lookup address is asked");
    let range = filter.range.as_ref().expect("a range is asked");
    assert_eq!(
        range.start.as_ref().map(|b| b.height),
        Some(u64::from(TESTNET_NU8))
    );
    assert_eq!(
        range.end.as_ref().map(|b| b.height),
        Some(u64::from(TESTNET_NU8 + 120))
    );
    assert!(range.pool_types.is_empty());
}

/// A legacy transparent address is no lookup address of a post-quantum receiver, and is refused.
#[test]
fn a_legacy_address_is_refused() {
    let legacy = TransparentAddress::PublicKeyHash([0x22; 20]);
    for address in [
        lookup_address(TransparentReceiver::Legacy(legacy)),
        Address::from(legacy).encode(&NETWORK),
    ] {
        assert_eq!(
            HistoryRequest::new(
                &NETWORK,
                &address,
                BlockHeight::from_u32(TESTNET_NU8),
                BlockHeight::from_u32(TESTNET_NU8 + 120),
            ),
            Err(RequestError::NotALookupAddress)
        );
    }
}

/// A lookup address of another network is refused.
#[test]
fn a_lookup_address_of_another_network_is_refused() {
    let mainnet = Address::from(pq_receiver(0x11)).encode(&Network::MainNetwork);

    assert_eq!(
        HistoryRequest::new(
            &NETWORK,
            &mainnet,
            BlockHeight::from_u32(TESTNET_NU8),
            BlockHeight::from_u32(TESTNET_NU8 + 120),
        ),
        Err(RequestError::NotALookupAddress)
    );
}

/// A range that ends below its start is refused; a range of one block is not.
#[test]
fn a_range_ending_below_its_start_is_refused() {
    let address = lookup_address(pq_receiver(0x11));
    let at = |start: u32, end: u32| {
        HistoryRequest::new(
            &NETWORK,
            &address,
            BlockHeight::from_u32(start),
            BlockHeight::from_u32(end),
        )
    };

    assert_eq!(
        at(TESTNET_NU8 + 1, TESTNET_NU8),
        Err(RequestError::EmptyRange)
    );
    assert!(at(TESTNET_NU8, TESTNET_NU8).is_ok());
}

/// A minimum charge of zero bounds nothing, and is refused.
#[test]
fn a_zero_minimum_charge_is_refused() {
    assert_eq!(
        ReplyLimits::new(
            None,
            ByteCount::new(100),
            ByteCount::new(100),
            ByteCount::new(0)
        ),
        Err(RequestError::NoMinimumCharge)
    );
}

// The FFI

/// What `zcashlc_tor_lwd_conn_fetch_pq_history` returns without a connection for `address`, and the
/// last error it sets.
fn fetch_without_a_connection(
    address: &str,
    start: u32,
    end: u32,
    min_transaction_bytes: u64,
) -> (bool, String) {
    let address = CString::new(address).expect("no nul in an address");
    let reply = unsafe {
        zcashlc_tor_lwd_conn_fetch_pq_history(
            ptr::null_mut(),
            NETWORK_ID_TESTNET,
            address.as_ptr(),
            start,
            end,
            PQ_HISTORY_NO_COUNT_LIMIT,
            SYNC_BYTE_BUDGET,
            SYNC_MAX_TRANSACTION_BYTES,
            min_transaction_bytes,
        )
    };
    let returned = !reply.is_null();
    unsafe { ffi::zcashlc_free_pq_history_raw_transactions(reply) };
    let message = ffi_helpers::error_handling::take_last_error()
        .map(|error| error.to_string())
        .unwrap_or_default();
    (returned, message)
}

/// The FFI refuses a legacy address before it asks anything, and its error names no address.
#[test]
fn the_ffi_refuses_a_legacy_address_without_naming_it() {
    let legacy = Address::from(TransparentAddress::PublicKeyHash([0x22; 20])).encode(&NETWORK);

    let (returned, message) =
        fetch_without_a_connection(&legacy, TESTNET_NU8, TESTNET_NU8 + 120, 20);

    assert!(!returned, "a legacy address is refused");
    assert!(
        message.contains("not the lookup address of a post-quantum receiver"),
        "the refusal names the reason"
    );
    assert!(!message.contains(&legacy), "the error names no address");
}

/// The FFI refuses an empty range and a zero minimum charge before it asks anything.
#[test]
fn the_ffi_refuses_an_empty_range_and_a_zero_minimum_charge() {
    let address = lookup_address(pq_receiver(0x11));

    let (returned, message) =
        fetch_without_a_connection(&address, TESTNET_NU8 + 1, TESTNET_NU8, 20);
    assert!(!returned);
    assert!(message.contains("ends below its start"), "{message}");

    let (returned, message) =
        fetch_without_a_connection(&address, TESTNET_NU8, TESTNET_NU8 + 120, 0);
    assert!(!returned);
    assert!(message.contains("minimum charge"), "{message}");
}

/// With a valid request and no connection, the FFI fails for the missing connection, and its error
/// names no address.
#[test]
fn the_ffi_needs_a_connection() {
    let address = lookup_address(pq_receiver(0x11));

    let (returned, message) =
        fetch_without_a_connection(&address, TESTNET_NU8, TESTNET_NU8 + 120, 20);

    assert!(!returned);
    assert!(message.contains("connection is required"), "{message}");
    assert!(!message.contains(&address), "the error names no address");
}

/// A server failure is reported by its code alone, as the FFI reports the failure `read_bounded`
/// returns: the server's message may repeat the address it was asked about.
#[test]
fn a_server_failure_is_reported_without_the_server_message() {
    let address = lookup_address(pq_receiver(0x11));
    let message = format!("{address} is not a valid address");
    let mut server = FakeServer::failing_after(vec![], tonic::Status::invalid_argument(message));

    let error = read_bounded(&mut server, &NETWORK, &request(), sync_limits())
        .expect_err("a failed reply is not read");

    assert!(
        error == FetchError::Server(tonic::Code::InvalidArgument),
        "the server's code is kept"
    );
    assert!(
        !error.to_string().contains(&address),
        "the error names no address"
    );
    assert!(
        !format!("{error:?}").contains(&address),
        "the error's debug output names no address"
    );
}

/// A request's debug output shows its range, but neither the receiver nor its lookup address, so
/// that a failed assertion that prints a request names no address.
#[test]
fn a_request_is_debugged_without_its_receiver() {
    let receiver = pq_receiver(0x11);
    let address = lookup_address(receiver);

    let debug = format!("{:?}", request());

    assert!(
        debug.contains(&TESTNET_NU8.to_string()),
        "the range is shown"
    );
    assert!(
        debug.contains(&(TESTNET_NU8 + 120).to_string()),
        "the range is shown"
    );
    assert!(!debug.contains(&address), "the lookup address is not shown");
    assert!(
        !debug.contains(&format!("{receiver:?}")),
        "the receiver is not shown"
    );
}

/// The FFI returns each transaction as the server sent it, with its reported height, in order.
#[test]
fn the_ffi_returns_each_transaction_as_the_server_sent_it() {
    let reply = vec![
        transaction(3, u64::from(TESTNET_NU8 + 5)),
        transaction(0, 0),
        transaction(2, u64::MAX),
    ];

    let returned = ffi::PqHistoryRawTransactions::ptr_from_vec(reply);
    let parts = unsafe { (*returned).as_slice() }
        .iter()
        .map(|transaction| unsafe { transaction.to_parts() })
        .collect::<Vec<_>>();
    unsafe { ffi::zcashlc_free_pq_history_raw_transactions(returned) };

    assert_eq!(
        parts,
        vec![
            (vec![0x5A; 3], u64::from(TESTNET_NU8 + 5)),
            (vec![], 0),
            (vec![0x5A; 2], u64::MAX),
        ]
    );
}
