//
//  PostQuantumHistoryFFITests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// The post-quantum history calls through the real rust backend. A mismatch between the generated header and the Swift
/// call site, such as a field of a request read from the wrong place, compiles on both sides and shows only at run
/// time, so these tests pass each value across the boundary and back. The rust tests cover the history itself.
final class PostQuantumHistoryFFITests: XCTestCase {
    /// NU8's activation height on testnet.
    private let nu8: UInt32 = 4_726_000

    private var directory: URL!
    private var dbData: URL!
    private var rustBackend: ZcashRustBackendWelding!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = Environment.uniqueTestTempDirectory
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        dbData = directory.appendingPathComponent("data.db", isDirectory: false)
        rustBackend = ZcashRustBackend.makeForTests(
            dbData: dbData,
            fsBlockDbRoot: directory.appendingPathComponent("fs", isDirectory: true),
            networkType: .testnet
        )
    }

    override func tearDownWithError() throws {
        rustBackend = nil
        try? FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    /// A testnet wallet born at the latest bundled checkpoint before NU8, with its post-quantum receivers provisioned
    /// and its chain tip after NU8. The birthday is looked up below NU8 rather than taken from the newest checkpoint,
    /// which the bundle moves past NU8 as checkpoints are added.
    private func prepareWallet() async throws {
        guard case .success = try await rustBackend.initDataDb(seed: nil) else {
            return XCTFail("initDataDb did not succeed")
        }
        let treeState = CheckpointSourceFactory.fromBundle(for: .testnet).birthday(for: BlockHeight(nu8) - 1).treeState()
        _ = try await rustBackend.createAccount(
            seed: Environment.seedBytes,
            treeState: treeState,
            recoverUntil: nil,
            name: "seed",
            keySource: nil
        )
        let accounts = try await rustBackend.listAccounts()
        let account = try XCTUnwrap(accounts.first?.id)
        try await rustBackend.provisionQuantumSafeReceivers(accountUUID: account, seed: WalletSeed(bytes: Environment.seedBytes))
        try await rustBackend.updateChainTip(height: Int32(nu8 + 300))
    }

    private func postQuantumRequests() async throws -> [TransactionsInvolvingAddress] {
        try await rustBackend.transactionDataRequests().compactMap { request in
            guard case let .transactionsInvolvingAddress(tia) = request, tia.isPostQuantum else {
                return nil
            }
            return tia
        }
    }

    /// The wallet asks for no history before NU8, a request answered with an empty reply is recorded as checked
    /// through the last height of its range, and the wallet's next request for the receiver starts after it.
    func testPostQuantumHistoryCrossesTheBoundaryAndAdvances() async throws {
        try await prepareWallet()
        let before = try await postQuantumRequests()
        XCTAssertFalse(before.isEmpty, "the wallet asks for post-quantum history")
        for request in before {
            XCTAssertEqual(request.blockRangeStart, nu8)
            XCTAssertEqual(request.txStatusFilter, .mined)
            XCTAssertEqual(request.outputStatusFilter, .all)
        }

        let request = try XCTUnwrap(before.first)
        let end = try XCTUnwrap(request.blockRangeEnd)

        try await rustBackend.storePostQuantumHistory([])
        do {
            try await rustBackend.notifyAddressChecked(request, asOf: BlockHeight(end) - 2)
            XCTFail("Expected ZRUST0204")
        } catch {
            guard case .rustNotifyAddressChecked = error as? ZcashError else {
                return XCTFail("Expected ZRUST0204, got \(String(describing: type(of: error)))")
            }
        }
        try await rustBackend.notifyAddressChecked(request, asOf: BlockHeight(end) - 1)

        // The wallet asks for nothing more about the receiver until the chain tip moves past the recorded range.
        try await rustBackend.updateChainTip(height: Int32(nu8 + 301))
        let advanced = try await postQuantumRequests()
        let next = try XCTUnwrap(advanced.first { $0.address == request.address })
        XCTAssertEqual(next.blockRangeStart, end)
    }

    /// A reply with a transaction that cannot be parsed fails with its own case.
    func testAMalformedReplyHasItsOwnCase() async throws {
        try await prepareWallet()

        do {
            try await rustBackend.storePostQuantumHistory(
                [PostQuantumHistoryTransaction(rawTransaction: [0xFF, 0xFF, 0xFF], minedHeight: nu8 + 5)]
            )
            XCTFail("Expected ZRUST0206")
        } catch {
            XCTAssertEqual(error as? ZcashError, .rustPostQuantumHistoryTransactionInvalid)
        }
    }

    func testTheRustKindDecodes() {
        XCTAssertEqual(RustErrorKind(ffiValue: 38), .pqHistoryTransactionInvalid)
    }
}
