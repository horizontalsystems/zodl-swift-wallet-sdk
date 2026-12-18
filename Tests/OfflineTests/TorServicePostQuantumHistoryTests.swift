//
//  TorServicePostQuantumHistoryTests.swift
//  OfflineTests
//

import os
import XCTest
import libzcashlc
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// How `LightWalletGRPCServiceOverTor` routes a post-quantum history request, and what it checks before it connects.
///
/// No test reaches a server. The plain gRPC history call is stubbed, and a request that goes to the direct Tor connection
/// is given a range or a limit the Rust layer can't take, which fails it before a connection is asked for. So the outcome
/// says which way a request went: the stub's transaction for plain gRPC, the error of a failed history request for Tor.
final class TorServicePostQuantumHistoryTests: ZcashTestCase {
    /// Answers the plain gRPC history call itself, with one transaction, and records the mode it was asked with.
    private final class TaddressTransactionsStub: LightWalletGRPCServiceOverTor {
        let asked = OSAllocatedUnfairLock<[ServiceMode]>(initialState: [])

        override func getTaddressTransactions(
            _ request: TransparentAddressBlockFilter,
            mode: ServiceMode
        ) throws -> AsyncThrowingStream<RawTransaction, Error> {
            asked.withLock { $0.append(mode) }
            var remaining = [TorServicePostQuantumHistoryTests.plainAnswer].makeIterator()
            return AsyncThrowingStream { remaining.next() }
        }
    }

    /// NU8's activation height on testnet.
    private static let nu8: UInt64 = 4_726_000

    /// The one transaction the stubbed plain gRPC call answers with.
    private static let plainAnswer: RawTransaction = {
        var transaction = RawTransaction()
        transaction.data = Data([0x07, 0x00, 0x00, 0x80])
        transaction.height = nu8 + 5
        return transaction
    }()

    /// Stands for a lookup address; no request in these tests reaches the Rust layer.
    private static let lookupAddress = "utest1lookupaddress"

    /// The limits the sync reads a reply over 121 blocks within.
    private static let syncLimits = BlockEnhancerImpl.postQuantumHistoryLimits(blocks: 121)

    private static let bound: TimeInterval = 5

    private func makeService(torEnabled: Bool?) -> TaddressTransactionsStub {
        let service = TaddressTransactionsStub(
            endpoint: LightWalletEndpointBuilder.default,
            tor: TorClient(torDir: testTempDirectory.appendingPathComponent("tor", isDirectory: true))
        )
        service.sdkFlags = torEnabled.map { SDKFlags(torEnabled: $0, exchangeRateEnabled: false) }
        return service
    }

    private static func filter(start: UInt64, end: UInt64) -> TransparentAddressBlockFilter {
        var filter = TransparentAddressBlockFilter()
        filter.address = lookupAddress
        filter.range = BlockRange(startHeight: 0, endHeight: 0)
        filter.range.start.height = start
        filter.range.end.height = end
        return filter
    }

    /// A range past `UInt32.max`, which the direct Tor connection refuses before it connects.
    private static let rangeTorRefuses = filter(start: UInt64(UInt32.max) + 1, end: UInt64(UInt32.max) + 2)

    /// The first 121-block window after NU8.
    private static let window = filter(start: nu8, end: nu8 + 120)

    // MARK: - Routing

    /// With Tor mode off, or unknown, a `.direct` request is the plain gRPC history call, as the sync asked before the
    /// direct Tor connection could answer it: the stub answers it, although its range is one the Tor connection refuses.
    func testDirectWithTorOffAsksThePlainTransparentAddressHistory() async throws {
        for torEnabled in [false, nil] {
            let service = makeService(torEnabled: torEnabled)

            let outcome = await outcome(of: service, filter: Self.rangeTorRefuses, limits: Self.syncLimits, mode: .direct)

            switch outcome {
            case .success(let transactions)?:
                XCTAssertEqual(transactions, [Self.plainAnswer], "Tor mode \(String(describing: torEnabled))")
            case .failure(let error)?:
                XCTFail("Expected the plain gRPC call with Tor mode \(String(describing: torEnabled)) but got \(error).")
            case nil:
                XCTFail("The request with Tor mode \(String(describing: torEnabled)) did not finish within \(Self.bound) s.")
            }
            XCTAssertEqual(service.asked.withLock { $0 }, [ServiceMode.direct])
        }
    }

    /// A Tor mode, and `.direct` while Tor mode is on, go to the direct Tor connection, never to the plain gRPC call: the
    /// request fails as the Tor connection fails it, for a range it refuses before it connects.
    func testATorModeAsksThroughTheTorConnection() async throws {
        let cases: [(torEnabled: Bool, mode: ServiceMode)] = [
            (true, .uniqueTor),
            (true, .defaultTor),
            (true, .torInGroup("history")),
            (true, .direct),
            (false, .uniqueTor)
        ]
        for (torEnabled, mode) in cases {
            let service = makeService(torEnabled: torEnabled)

            let outcome = await outcome(of: service, filter: Self.rangeTorRefuses, limits: Self.syncLimits, mode: mode)

            assertFailedBeforeConnecting(outcome, "\(mode) with Tor mode \(torEnabled)")
            XCTAssertEqual(service.asked.withLock { $0 }, [], "\(mode) with Tor mode \(torEnabled)")
        }
    }

    // MARK: - Limits

    /// Over Tor, a request with a limit the Rust layer can't take fails before a connection is asked for, as a range it
    /// can't take does, with the error of a failed history request.
    func testALimitTheRustLayerCannotTakeFailsBeforeConnecting() async throws {
        let limits = Self.syncLimits
        let unusable = [
            PostQuantumHistoryLimits(
                maxTransactions: 0,
                byteBudget: limits.byteBudget,
                maxTransactionBytes: limits.maxTransactionBytes,
                minTransactionBytes: limits.minTransactionBytes
            ),
            PostQuantumHistoryLimits(
                maxTransactions: Int(UInt32.max) + 1,
                byteBudget: limits.byteBudget,
                maxTransactionBytes: limits.maxTransactionBytes,
                minTransactionBytes: limits.minTransactionBytes
            ),
            PostQuantumHistoryLimits(
                maxTransactions: limits.maxTransactions,
                byteBudget: -1,
                maxTransactionBytes: limits.maxTransactionBytes,
                minTransactionBytes: limits.minTransactionBytes
            ),
            PostQuantumHistoryLimits(
                maxTransactions: limits.maxTransactions,
                byteBudget: limits.byteBudget,
                maxTransactionBytes: -1,
                minTransactionBytes: limits.minTransactionBytes
            ),
            PostQuantumHistoryLimits(
                maxTransactions: limits.maxTransactions,
                byteBudget: limits.byteBudget,
                maxTransactionBytes: limits.maxTransactionBytes,
                minTransactionBytes: -1
            ),
            PostQuantumHistoryLimits(
                maxTransactions: limits.maxTransactions,
                byteBudget: limits.byteBudget,
                maxTransactionBytes: limits.maxTransactionBytes,
                minTransactionBytes: 0
            )
        ]
        for limits in unusable {
            let service = makeService(torEnabled: true)

            let outcome = await outcome(of: service, filter: Self.window, limits: limits, mode: .uniqueTor)

            assertFailedBeforeConnecting(outcome, "\(limits)")
            XCTAssertEqual(service.asked.withLock { $0 }, [])
        }
    }

    /// The sync's limits reach the Rust layer as they are: a count limit over more than one block, none over one block.
    func testTheSyncLimitsReachTheRustLayerAsTheyAre() throws {
        let window = try XCTUnwrap(TorPostQuantumHistoryLimits(Self.syncLimits))
        XCTAssertEqual(window.maxTransactions, 12_100)
        XCTAssertEqual(window.byteBudget, 242_000_000)
        XCTAssertEqual(window.maxTransactionBytes, 2_000_000)
        XCTAssertEqual(window.minTransactionBytes, 20)

        let oneBlock = try XCTUnwrap(TorPostQuantumHistoryLimits(BlockEnhancerImpl.postQuantumHistoryLimits(blocks: 1)))
        XCTAssertEqual(oneBlock.maxTransactions, UInt32(PQ_HISTORY_NO_COUNT_LIMIT))
        XCTAssertEqual(oneBlock.byteBudget, 2_000_000)
    }

    /// No count limit is passed as `PQ_HISTORY_NO_COUNT_LIMIT`. A count limit of 0, which would read as none, and one past
    /// `UInt32.max` are refused; any other is passed as it is.
    func testTheCountLimitArgument() {
        XCTAssertEqual(TorPostQuantumHistoryLimits.maxTransactionsArgument(nil), UInt32(PQ_HISTORY_NO_COUNT_LIMIT))
        XCTAssertEqual(PQ_HISTORY_NO_COUNT_LIMIT, 0)
        XCTAssertNil(TorPostQuantumHistoryLimits.maxTransactionsArgument(0))
        XCTAssertNil(TorPostQuantumHistoryLimits.maxTransactionsArgument(-1))
        XCTAssertNil(TorPostQuantumHistoryLimits.maxTransactionsArgument(Int(UInt32.max) + 1))
        XCTAssertEqual(TorPostQuantumHistoryLimits.maxTransactionsArgument(1), 1)
        XCTAssertEqual(TorPostQuantumHistoryLimits.maxTransactionsArgument(12_100), 12_100)
        XCTAssertEqual(TorPostQuantumHistoryLimits.maxTransactionsArgument(Int(UInt32.max)), UInt32.max)
    }

    // MARK: - Helpers

    private func assertFailedBeforeConnecting(
        _ outcome: Result<[RawTransaction], Error>?,
        _ label: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        switch outcome {
        case nil:
            XCTFail("\(label) did not fail within \(Self.bound) s: it must not wait for a Tor connection.", file: file, line: line)
        case .success?:
            XCTFail("Expected \(label) to fail.", file: file, line: line)
        case .failure(ZcashError.serviceGetTaddressTxidsFailed(LightWalletServiceError.generalError(let message)))?:
            XCTAssertFalse(message.contains(Self.lookupAddress), "The message must not carry the address.", file: file, line: line)
        case .failure(let error)?:
            XCTFail("Expected ZcashError.serviceGetTaddressTxidsFailed for \(label) but got \(error).", file: file, line: line)
        }
    }

    /// The outcome of reading the reply to a post-quantum history request, or `nil` when it has not finished within
    /// `bound` seconds. A request that wrongly reaches for a Tor connection blocks in a call that cancellation can't
    /// interrupt, so the request runs in a task of its own that is left behind when the bound passes.
    private func outcome(
        of service: LightWalletGRPCServiceOverTor,
        filter: TransparentAddressBlockFilter,
        limits: PostQuantumHistoryLimits,
        mode: ServiceMode
    ) async -> Result<[RawTransaction], Error>? {
        let finished = expectation(description: "getPostQuantumHistory finished")
        let outcome = OSAllocatedUnfairLock<Result<[RawTransaction], Error>?>(initialState: nil)

        let task = Task {
            let result: Result<[RawTransaction], Error>
            do {
                var transactions: [RawTransaction] = []
                for try await transaction in try service.getPostQuantumHistory(filter, limits: limits, networkType: .testnet, mode: mode) {
                    transactions.append(transaction)
                }
                result = .success(transactions)
            } catch {
                result = .failure(error)
            }
            outcome.withLock { $0 = result }
            finished.fulfill()
        }

        await fulfillment(of: [finished], timeout: Self.bound)
        task.cancel()
        return outcome.withLock { $0 }
    }
}
