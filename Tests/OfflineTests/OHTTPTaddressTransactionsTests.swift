//
//  OHTTPTaddressTransactionsTests.swift
//  OfflineTests
//
//  The transactions of a transparent address, asked of a gateway endpoint, reach the reader as the gateway's reply is
//  decoded, and a reader that reads no further stops the reply. The sealing is the core's; the decoder is replaced by
//  one that passes bytes through, since no test gateway seals answers.
//

import os
import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// A gateway's reply to one GetTaddressTxids call over OHTTP, sent to the relay reader one gRPC frame at a time. The reply
/// either ends after its last frame or, as a long reply still on its way would, sends nothing more and stays open, so that
/// a test sees whether the reader stopped it and how much of it had been sent by then.
final class PacedTaddressReply: @unchecked Sendable {
    enum Ending {
        /// The reply ends with grpc-status 0 after its last frame.
        case afterTheLastFrame
        /// The reply sends nothing after its last frame, and does not end.
        case never
    }

    private struct State {
        var sent = 0
        var sentWhenStopped: Int?
    }

    /// The pause before each frame, which leaves a reader that stops reading the time to stop the reply before all of it
    /// is sent.
    private static let pauseNanoseconds: UInt64 = 2_000_000

    let transactions: [RawTransaction]
    let ending: Ending
    /// Fulfilled when the reply is read no further before it ended.
    let stopped = XCTestExpectation(description: "The reply is read no further before it ended")
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(transactions: [RawTransaction], ending: Ending) {
        self.transactions = transactions
        self.ending = ending
    }

    /// How many frames had been sent when the reply was read no further, nil while it is still read or once it ended.
    var sentWhenStopped: Int? {
        state.withLock { $0.sentWhenStopped }
    }

    /// The gRPC frame of `transaction`: an uncompressed flag, the message's length, then the message.
    static func frame(_ transaction: RawTransaction) throws -> Data {
        let message = try transaction.serializedData()
        var frame = Data([0])
        withUnsafeBytes(of: UInt32(message.count).bigEndian) { frame.append(contentsOf: $0) }
        frame.append(message)
        return frame
    }

    /// The relay's answer: an empty first chunk, which carries the head, then one chunk per frame.
    func outer() throws -> OHTTPOuterStream {
        let frames = try transactions.map(Self.frame)
        let (body, continuation) = AsyncThrowingStream.makeStream(of: Data.self, throwing: Error.self)
        let producer = Task { [state, ending] in
            continuation.yield(Data())
            for frame in frames {
                do {
                    try await Task.sleep(nanoseconds: Self.pauseNanoseconds)
                } catch {
                    return
                }
                continuation.yield(frame)
                state.withLock { $0.sent += 1 }
            }
            if case .afterTheLastFrame = ending {
                continuation.finish()
            }
        }
        continuation.onTermination = { [state, stopped] termination in
            producer.cancel()
            if case .cancelled = termination {
                state.withLock { $0.sentWhenStopped = $0.sent }
                stopped.fulfill()
            }
        }
        return OHTTPOuterStream(status: 200, contentType: "message/ohttp-chunked-res", retryAfter: nil, body: body)
    }

    /// A service on the testnet gateway, Tor off, whose relay answers the key GET, answers every streamed POST with this
    /// reply, and refuses any other POST with 503.
    func service() -> LightWalletOHTTPService {
        let service = LightWalletOHTTPService(
            endpoint: LightWalletEndpoint(address: OHTTPTestSupport.testnetHost, port: 443, secure: true),
            singleCallTimeout: 5000,
            streamingCallTimeout: 5000,
            tor: TorClient(torDir: FileManager.default.temporaryDirectory),
            sdkFlags: SDKFlags(torEnabled: false, exchangeRateEnabled: false)
        )
        service.walletNetwork = .testnet
        service.testKeyVerifier = OHTTPTestSupport.makeKeyVerifier()
        service.testClearnetSender = { request, _ in
            if request.httpMethod == "GET" {
                return (OHTTPTestSupport.stubEnvelope, OHTTPTestSupport.response(for: request.url, status: 200))
            }
            return (Data(), OHTTPTestSupport.response(for: request.url, status: 503))
        }
        service.testClearnetStreamSender = { _, _ in
            try self.outer()
        }
        service.testStreamDecoderFactory = { _ in
            PassThroughStreamDecoder(headers: [("content-type", "application/grpc")], trailers: [("grpc-status", "0")])
        }
        return service
    }
}

final class OHTTPTaddressTransactionsTests: XCTestCase {
    /// A transaction the wallet was asked to store, with the height it was stored at.
    private struct Stored: Equatable, Sendable {
        let bytes: [UInt8]
        let minedHeight: UInt32?
    }

    override func setUp() {
        super.setUp()
        OHTTPTestSupport.installExampleConfiguration()
    }

    private static let filter: TransparentAddressBlockFilter = {
        var filter = TransparentAddressBlockFilter()
        filter.address = "tmExampleTransparentAddress"
        filter.range = BlockRange(startHeight: 663_000, endHeight: 663_999)
        return filter
    }()

    private static func transaction(at height: UInt64) -> RawTransaction {
        var transaction = RawTransaction()
        transaction.data = Data([0x04, 0x00, 0x00, 0x80, UInt8(truncatingIfNeeded: height)])
        transaction.height = height
        return transaction
    }

    /// Reads at most `count` transactions of `service`'s reply, then reads no further. The stream is released when this
    /// returns, which is when a reader that stops reading lets go of it.
    private static func read(_ count: Int, from service: LightWalletOHTTPService) async throws -> [RawTransaction] {
        var received: [RawTransaction] = []
        for try await transaction in try service.getTaddressTransactions(filter, mode: .direct) {
            received.append(transaction)
            if received.count == count {
                break
            }
        }
        return received
    }

    /// Each transaction reaches the reader as soon as it is decoded, before the reply ends.
    func testTransactionsReachTheReaderBeforeTheReplyEnds() async throws {
        let sent = [Self.transaction(at: 663_188), Self.transaction(at: 663_189)]
        let reply = PacedTaddressReply(transactions: sent, ending: .never)

        let received = try await Self.read(sent.count, from: reply.service())

        XCTAssertEqual(received, sent)
        await fulfillment(of: [reply.stopped], timeout: 5)
    }

    /// A reader that reads no further stops the reply: the rest of it is not read.
    func testReaderThatReadsNoFurtherStopsTheReply() async throws {
        let sent = (0 ..< 500).map { Self.transaction(at: 663_000 + UInt64($0)) }
        let reply = PacedTaddressReply(transactions: sent, ending: .afterTheLastFrame)

        let received = try await Self.read(1, from: reply.service())

        XCTAssertEqual(received, [sent[0]])
        await fulfillment(of: [reply.stopped], timeout: 5)
        XCTAssertLessThan(try XCTUnwrap(reply.sentWhenStopped), sent.count)
    }

    /// A whole reply reaches the reader in the order the gateway sent it, and the stream then ends, as it did when the
    /// reply was read whole before any of it was passed on.
    func testWholeReplyReachesTheReaderInOrder() async throws {
        let sent = [Self.transaction(at: 663_190), Self.transaction(at: 663_188), Self.transaction(at: 663_189)]
        let reply = PacedTaddressReply(transactions: sent, ending: .afterTheLastFrame)

        let received = try await Self.read(Int.max, from: reply.service())

        XCTAssertEqual(received, sent)
    }

    /// A reply without transactions ends the stream without any.
    func testEmptyReplyEndsTheStream() async throws {
        let reply = PacedTaddressReply(transactions: [], ending: .afterTheLastFrame)

        let received = try await Self.read(Int.max, from: reply.service())

        XCTAssertTrue(received.isEmpty)
    }

    /// A call the relay refuses fails with the same error as when the reply was read whole before any of it was passed on.
    func testRefusedCallFailsWithTheSameServiceError() async throws {
        let service = PacedTaddressReply(transactions: [], ending: .never).service()
        service.testClearnetStreamSender = { _, _ in
            OHTTPOuterStream(
                status: 503,
                contentType: "text/plain",
                retryAfter: nil,
                body: AsyncThrowingStream { continuation in
                    continuation.yield(Data("unavailable".utf8))
                    continuation.finish()
                }
            )
        }

        do {
            _ = try await Self.read(Int.max, from: service)
            XCTFail("A refused call must fail")
        } catch {
            guard
                case ZcashError.serviceGetTaddressTxidsFailed(let serviceError) = error,
                case LightWalletServiceError.failed(let statusCode, _) = serviceError
            else {
                return XCTFail("Unexpected error \(error)")
            }
            XCTAssertEqual(statusCode, OHTTPGRPCStatus.unavailable)
        }
    }

    /// The transparent history that is not post-quantum shares this call: every transaction of a reply over OHTTP is
    /// stored, in order, with the height the gateway reports for it.
    func testTransparentHistoryStoresEveryTransactionOfTheReply() async throws {
        let sent = [Self.transaction(at: 663_188), Self.transaction(at: 663_189), Self.transaction(at: 0)]
        let ohttp = PacedTaddressReply(transactions: sent, ending: .afterTheLastFrame).service()
        let service = LightWalletServiceMock()
        service.getTaddressTransactionsModeClosure = { filter, mode in
            try ohttp.getTaddressTransactions(filter, mode: mode)
        }
        let rustBackend = ZcashRustBackendWeldingMock()
        rustBackend.transactionDataRequestsReturnValue = [
            .transactionsInvolvingAddress(
                TransactionsInvolvingAddress(
                    address: "tmExampleTransparentAddress",
                    isPostQuantum: false,
                    blockRangeStart: 663_000,
                    blockRangeEnd: 664_000,
                    requestAt: nil,
                    txStatusFilter: .all,
                    outputStatusFilter: .all
                )
            )
        ]
        let stored = OSAllocatedUnfairLock<[Stored]>(initialState: [])
        rustBackend.decryptAndStoreTransactionTxBytesMinedHeightClosure = { bytes, minedHeight in
            stored.withLock { $0.append(Stored(bytes: bytes, minedHeight: minedHeight)) }
            return Data()
        }
        let repository = TransactionRepositoryMock()
        repository.findInLimitKindReturnValue = []
        let enhancer = BlockEnhancerImpl(
            blockDownloaderService: BlockDownloaderServiceMock(),
            rustBackend: rustBackend,
            transactionRepository: repository,
            metrics: SDKMetricsImpl(),
            service: service,
            logger: OSLogger(logLevel: .debug),
            sdkFlags: SDKFlags(torEnabled: false, exchangeRateEnabled: false),
            networkType: .testnet
        )

        _ = try await enhancer.enhance(at: 663_100...663_200) { _ in }

        XCTAssertEqual(
            stored.withLock { $0 },
            [
                Stored(bytes: sent[0].data.bytes, minedHeight: 663_188),
                Stored(bytes: sent[1].data.bytes, minedHeight: 663_189),
                Stored(bytes: sent[2].data.bytes, minedHeight: nil)
            ]
        )
    }
}
