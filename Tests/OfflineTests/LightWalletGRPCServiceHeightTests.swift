//
//  LightWalletGRPCServiceHeightTests.swift
//  OfflineTests
//

import GRPC
import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// The gRPC service turns what a lightwalletd server sends into SDK types. A height the SDK can't use
/// (above `Int32.max`) can only come from a broken or hostile server, and has to fail the call with the
/// call's own `ZcashError` instead of reaching a trapping conversion. These tests run the real service
/// against a lightwalletd stand-in on the loopback interface.
final class LightWalletGRPCServiceHeightTests: ZcashTestCase {
    private let fetchedTxId = Data(repeating: 0xAB, count: 32)

    private func makeServer() throws -> HeightReportingLightwalletd {
        let server = try HeightReportingLightwalletd()
        addTeardownBlock { try? server.stop() }
        return server
    }

    private func makeService(for server: HeightReportingLightwalletd) -> LightWalletGRPCService {
        let service = LightWalletGRPCService(endpoint: server.endpoint)
        addTeardownBlock { service.stop() }
        return service
    }

    // MARK: - latestBlockHeight

    func testLatestBlockHeightAtInt32MaxIsReturned() async throws {
        let server = try makeServer()
        server.latestBlockHeight = UInt64(Int32.max)

        let height = try await makeService(for: server).latestBlockHeight(mode: .direct)

        XCTAssertEqual(height, BlockHeight(Int32.max))
    }

    func testLatestBlockHeightAboveInt32MaxFailsWithServiceLatestBlockHeightFailed() async throws {
        for reported in [UInt64(Int32.max) + 1, UInt64(UInt32.max), UInt64(Int64.max), UInt64.max] {
            let server = try makeServer()
            server.latestBlockHeight = reported

            do {
                let height = try await makeService(for: server).latestBlockHeight(mode: .direct)
                XCTFail("Expected the latest block height \(reported) to fail but got \(height).")
            } catch ZcashError.serviceLatestBlockHeightFailed(let underlying) {
                XCTAssertFalse("\(underlying)".contains(String(reported)), "The error must not carry the height: \(underlying)")
            } catch {
                XCTFail("Expected ZcashError.serviceLatestBlockHeightFailed for \(reported) but got \(error).")
            }
        }
    }

    // MARK: - blockRange and blockStream

    func testBlockRangeFailsWithServiceBlockRangeFailedOnABlockAboveInt32Max() async throws {
        for reported in [UInt64(Int32.max) + 1, UInt64.max] {
            let server = try makeServer()
            server.compactBlockHeights = [1, reported]

            let stream = try makeService(for: server).blockRange(1...2, mode: .direct)

            var received: [BlockHeight] = []
            do {
                for try await block in stream {
                    received.append(block.height)
                }
                XCTFail("Expected the stream to fail on the block at \(reported).")
            } catch ZcashError.serviceBlockRangeFailed {
            } catch {
                XCTFail("Expected ZcashError.serviceBlockRangeFailed for \(reported) but got \(error).")
            }
            XCTAssertEqual(received, [1], "The block before the unusable one is delivered.")
        }
    }

    func testBlockStreamFailsWithServiceBlockStreamFailedOnABlockAboveInt32Max() async throws {
        for reported in [UInt64(Int32.max) + 1, UInt64.max] {
            let server = try makeServer()
            server.compactBlockHeights = [1, reported]

            let stream = try makeService(for: server).blockStream(startHeight: 1, endHeight: 2, mode: .direct)

            var received: [BlockHeight] = []
            do {
                for try await block in stream {
                    received.append(block.height)
                }
                XCTFail("Expected the stream to fail on the block at \(reported).")
            } catch ZcashError.serviceBlockStreamFailed {
            } catch {
                XCTFail("Expected ZcashError.serviceBlockStreamFailed for \(reported) but got \(error).")
            }
            XCTAssertEqual(received, [1], "The block before the unusable one is delivered.")
        }
    }

    func testBlockStreamDeliversABlockAtInt32Max() async throws {
        let server = try makeServer()
        server.compactBlockHeights = [UInt64(Int32.max)]

        let stream = try makeService(for: server).blockStream(startHeight: 1, endHeight: 2, mode: .direct)

        var received: [BlockHeight] = []
        for try await block in stream {
            received.append(block.height)
        }
        XCTAssertEqual(received, [BlockHeight(Int32.max)])
    }

    // MARK: - fetchTransaction

    // A transaction a server returns at a height the SDK can't use is not mined as far as the SDK is concerned,
    // exactly like one in the mempool (height 0) or one mined on a fork (`UInt64.max`).

    func testFetchTransactionAtInt32MaxIsMined() async throws {
        let server = try makeServer()
        server.transactionHeight = UInt64(Int32.max)

        let fetched = try await makeService(for: server).fetchTransaction(txId: fetchedTxId, mode: .direct)

        XCTAssertEqual(fetched.status, .mined(BlockHeight(Int32.max)))
        XCTAssertEqual(fetched.tx?.minedHeight, UInt32(Int32.max))
    }

    func testFetchTransactionInTheMempoolIsNotInMainChain() async throws {
        let server = try makeServer()
        server.transactionHeight = 0

        let fetched = try await makeService(for: server).fetchTransaction(txId: fetchedTxId, mode: .direct)

        XCTAssertEqual(fetched.status, .notInMainChain)
        XCTAssertNotNil(fetched.tx)
        XCTAssertNil(fetched.tx?.minedHeight)
    }

    func testFetchTransactionAboveInt32MaxIsNotInMainChain() async throws {
        for reported in [UInt64(Int32.max) + 1, UInt64(UInt32.max), UInt64(UInt32.max) + 1, UInt64(Int64.max) + 1, UInt64.max] {
            let server = try makeServer()
            server.transactionHeight = reported

            let fetched = try await makeService(for: server).fetchTransaction(txId: fetchedTxId, mode: .direct)

            XCTAssertEqual(fetched.status, .notInMainChain, "\(reported)")
            XCTAssertNotNil(fetched.tx, "The transaction itself is still returned for \(reported).")
            XCTAssertNil(fetched.tx?.minedHeight, "\(reported)")
        }
    }

    // MARK: - fetchUTXOs

    func testFetchUTXOsFailsWithServiceFetchUTXOsFailedOnAHeightAboveInt32Max() async throws {
        for reported in [UInt64(Int32.max) + 1, UInt64.max] {
            let server = try makeServer()
            server.utxoHeights = [10, reported]

            let stream = try makeService(for: server).fetchUTXOs(for: "tmExampleTransparentAddress", height: 0, mode: .direct)

            var received: [BlockHeight] = []
            do {
                for try await utxo in stream {
                    received.append(utxo.height)
                }
                XCTFail("Expected the stream to fail on the UTXO at \(reported).")
            } catch ZcashError.serviceFetchUTXOsFailed {
            } catch {
                XCTFail("Expected ZcashError.serviceFetchUTXOsFailed for \(reported) but got \(error).")
            }
            XCTAssertEqual(received, [10], "The UTXO before the unusable one is delivered.")
        }
    }

    func testFetchUTXOsDeliversAUTXOAtInt32Max() async throws {
        let server = try makeServer()
        server.utxoHeights = [UInt64(Int32.max)]

        let stream = try makeService(for: server).fetchUTXOs(for: "tmExampleTransparentAddress", height: 0, mode: .direct)

        var received: [BlockHeight] = []
        for try await utxo in stream {
            received.append(utxo.height)
        }
        XCTAssertEqual(received, [BlockHeight(Int32.max)])
    }

    // MARK: - getTaddressTransactions

    /// A reader that stops reading a busy reply, as the post-quantum history does when it splits its window, must stop
    /// the call too. Dropping the response stream alone leaves the server sending until it is done.
    func testStoppingTheReaderCancelsTheTaddressTransactionsCall() async throws {
        let server = try makeServer()
        server.taddressReply = HeightReportingLightwalletd.TaddressReply(
            count: 10_000,
            interval: .milliseconds(5),
            failure: nil
        )

        var received = 0
        // The stream goes out of scope when the reader is done, as it does in the enhancer.
        do {
            let stream = try makeService(for: server).getTaddressTransactions(TransparentAddressBlockFilter(), mode: .direct)
            for try await _ in stream {
                received += 1
                if received == 3 {
                    break
                }
            }
        }
        XCTAssertEqual(received, 3)

        let deadline = Date().addingTimeInterval(5)
        while server.taddressEnding == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(server.taddressEnding, .cancelledByClient, "The server must see the call cancelled. Sent \(server.taddressSent).")
        XCTAssertLessThan(server.taddressSent, 1_000, "The server must stop long before it has sent everything.")
    }

    func testAFullTaddressTransactionsReplyIsReadToTheEnd() async throws {
        let server = try makeServer()
        server.taddressReply = HeightReportingLightwalletd.TaddressReply(count: 25, interval: .milliseconds(1), failure: nil)

        let stream = try makeService(for: server).getTaddressTransactions(TransparentAddressBlockFilter(), mode: .direct)

        var heights: [UInt64] = []
        for try await transaction in stream {
            heights.append(transaction.height)
        }
        XCTAssertEqual(heights, Array(1...25))
        XCTAssertEqual(server.taddressEnding, .completed)
    }

    func testAServerErrorOnTheTaddressTransactionsCallFailsWithServiceGetTaddressTxidsFailed() async throws {
        let server = try makeServer()
        server.taddressReply = HeightReportingLightwalletd.TaddressReply(
            count: 2,
            interval: .milliseconds(1),
            failure: GRPCStatus(code: .internalError, message: "the server cannot serve this")
        )

        let stream = try makeService(for: server).getTaddressTransactions(TransparentAddressBlockFilter(), mode: .direct)

        var received = 0
        do {
            for try await _ in stream {
                received += 1
            }
            XCTFail("Expected the stream to fail.")
        } catch ZcashError.serviceGetTaddressTxidsFailed {
        } catch {
            XCTFail("Expected ZcashError.serviceGetTaddressTxidsFailed but got \(error).")
        }
        XCTAssertEqual(received, 2, "The transactions before the failure are delivered.")
    }

    /// A reader whose task is cancelled while it waits for the next transaction gets `CancellationError` at once, not a
    /// normal end, so that it cannot mistake a cut-short reply for a whole one. The server sees the call cancelled.
    func testCancellingTheReaderOfATaddressTransactionsCallThrowsCancellationError() async throws {
        let server = try makeServer()
        server.taddressReply = HeightReportingLightwalletd.TaddressReply(count: 2, interval: .seconds(10), failure: nil)
        let stream = try makeService(for: server).getTaddressTransactions(TransparentAddressBlockFilter(), mode: .direct)

        let firstReceived = expectation(description: "The reader received the first transaction.")
        firstReceived.assertForOverFulfill = false
        let reader = Task {
            var received = 0
            for try await _ in stream {
                received += 1
                firstReceived.fulfill()
            }
            return received
        }

        await fulfillment(of: [firstReceived], timeout: 5)
        // The sleep lets the reader go back into its next read and wait on the server's 10 s gap. A task cancelled
        // between two reads sees the stream end without an error, which is not the case under test.
        try await Task.sleep(nanoseconds: 200_000_000)

        let cancelledAt = Date()
        reader.cancel()
        do {
            let received = try await reader.value
            XCTFail("Expected CancellationError but the stream ended normally after \(received) transactions.")
        } catch is CancellationError {
        } catch {
            XCTFail("Expected CancellationError but got \(error).")
        }
        XCTAssertLessThan(Date().timeIntervalSince(cancelledAt), 5, "The cancelled reader must not wait for the server.")

        let deadline = Date().addingTimeInterval(5)
        while server.taddressEnding == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(server.taddressEnding, .cancelledByClient, "The server must see the call cancelled.")
    }

    /// A failure that comes with the reader's task cancelled is a stop, whatever grpc-swift reported for it. Any other
    /// failure stays `serviceGetTaddressTxidsFailed`, including a cancelled status that a server or proxy sent with no
    /// stop on our side.
    func testATaddressTransactionsFailureIsAStopOnlyWhenTheReaderIsCancelled() throws {
        XCTAssertTrue(
            LightWalletGRPCService.taddressTransactionsStreamError(GRPCStatus(code: .cancelled), readerCancelled: true) is CancellationError
        )
        XCTAssertTrue(
            LightWalletGRPCService.taddressTransactionsStreamError(CancellationError(), readerCancelled: false) is CancellationError
        )

        let failure = LightWalletGRPCService.taddressTransactionsStreamError(
            GRPCStatus(code: .internalError, message: "the server cannot serve this"),
            readerCancelled: false
        )
        guard case ZcashError.serviceGetTaddressTxidsFailed = failure else {
            XCTFail("Expected ZcashError.serviceGetTaddressTxidsFailed but got \(failure).")
            return
        }

        let cancelledByServer = LightWalletGRPCService.taddressTransactionsStreamError(
            GRPCStatus(code: .cancelled),
            readerCancelled: false
        )
        guard case ZcashError.serviceGetTaddressTxidsFailed = cancelledByServer else {
            XCTFail("Expected ZcashError.serviceGetTaddressTxidsFailed but got \(cancelledByServer).")
            return
        }
    }
}
