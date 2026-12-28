//
//  SlipstreamBroadcastGuardTests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// The guard that holds back the engine's late transaction lookups, over the real FFI. What the
/// synchronizer does with it is in `SlipstreamSynchronizerMigrationTests`.
final class SlipstreamBroadcastGuardTests: ZcashTestCase {
    private func makeOpenEngine(beforeBlockingFFI: @escaping @Sendable () -> Void = {}) async throws -> SlipstreamEngine {
        let dbURL = testTempDirectory.appendingPathComponent("broadcast-guard.db")
        let backend = ZcashRustBackend.makeForTests(dbData: dbURL, fsBlockDbRoot: testTempDirectory, networkType: .testnet)
        _ = try await backend.initDataDb(seed: nil)
        let engine = SlipstreamEngine(dbURL: dbURL, server: LightWalletEndpointBuilder.default, beforeBlockingFFI: beforeBlockingFFI)
        try await engine.open(network: ZcashNetworkBuilder.network(for: .testnet))
        return engine
    }

    /// Migration members work before `prepare()`, when there is no handle and nothing to hold back.
    func testAnEngineThatIsNotOpenHasNothingToHoldBack() async throws {
        let engine = SlipstreamEngine(
            dbURL: testTempDirectory.appendingPathComponent("broadcast-guard.db"),
            server: LightWalletEndpointBuilder.default
        )

        let broadcastGuard = try await engine.broadcastGuard()

        XCTAssertNil(broadcastGuard)
    }

    /// The guard outlives the handle, and a second release must not free it again.
    func testAGuardCanBeReleasedTwiceAndAfterTheEngineIsClosed() async throws {
        let engine = try await makeOpenEngine()
        let broadcastGuard = try await engine.broadcastGuard()
        XCTAssertNotNil(broadcastGuard)

        await engine.close()

        broadcastGuard?.release()
        broadcastGuard?.release()
    }

    /// The wait can last as long as a batch of lookups over Tor. The poll loop's snapshot, and the
    /// stop that ends the wait, must get through meanwhile.
    func testTheWaitDoesNotBlockOtherCallsOnTheHandle() async throws {
        let waiting = expectation(description: "the wait has begun")
        let finishWait = DispatchSemaphore(value: 0)
        let engine = try await makeOpenEngine(beforeBlockingFFI: {
            waiting.fulfill()
            _ = finishWait.wait(timeout: .now() + 5)
        })
        let pending = Task { try await engine.broadcastGuard() }
        await fulfillment(of: [waiting], timeout: 2)

        let answered = expectation(description: "a snapshot is answered during the wait")
        let snapshot = Task {
            let result = await engine.snapshot()
            answered.fulfill()
            return result
        }
        await fulfillment(of: [answered], timeout: 2)
        let snapshotDuringWait = await snapshot.value
        XCTAssertNotNil(snapshotDuringWait)

        finishWait.signal()
        let broadcastGuard = try await pending.value
        XCTAssertNotNil(broadcastGuard)
        broadcastGuard?.release()
        await engine.close()
    }
}
