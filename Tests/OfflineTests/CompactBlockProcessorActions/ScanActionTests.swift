//
//  ScanActionTests.swift
//
//
//  Created by Lukáš Korba on 18.05.2023.
//

import os
import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

final class ScanActionTests: ZcashTestCase {
    func testScanAction_NextAction() async throws {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()

        loggerMock.debugFileFunctionLineClosure = { _, _, _, _ in }
        loggerMock.syncFileFunctionLineClosure = { _, _, _, _ in }

        let scanAction = setupAction(blockScannerMock, loggerMock)

        let syncContext = ActionContextMock.default()
        syncContext.lastScannedHeight = 1500
        syncContext.underlyingSyncControlData = SyncControlData(
            latestBlockHeight: 2000,
            latestScannedHeight: 1000,
            firstUnenhancedHeight: nil
        )
        blockScannerMock.scanBlocksAtDidScanReturnValue = 1

        do {
            let nextContext = try await scanAction.run(with: syncContext) { event in
                guard case .syncProgress = event else {
                    XCTFail("event is expected to be .syncProgress() but received \(event)")
                    return
                }
            }
            XCTAssertTrue(loggerMock.debugFileFunctionLineCalled, "logger.debug(...) is expected to be called.")

            let acResult = nextContext.checkStateIs(.clearAlreadyScannedBlocks)
            XCTAssertTrue(acResult == .true, "Check of state failed with '\(acResult)'")
        } catch {
            XCTFail("testScanAction_NextAction is not expected to fail. \(error)")
        }
    }

    func testScanAction_EarlyOutForNoDownloadAndScanRangeSet() async throws {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()

        let scanAction = setupAction(blockScannerMock, loggerMock)
        let syncContext = ActionContextMock.default()

        do {
            _ = try await scanAction.run(with: syncContext) { _ in }
            XCTAssertFalse(loggerMock.debugFileFunctionLineCalled, "logger.debug(...) is not expected to be called.")
        } catch {
            XCTFail("testScanAction_EarlyOutForNoDownloadAndScanRangeSet is not expected to fail. \(error)")
        }
    }

    func testScanAction_StartRangeHigherThanEndRange() async throws {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()

        let scanAction = setupAction(blockScannerMock, loggerMock)
        let syncContext = ActionContextMock.default()
        syncContext.lastScannedHeight = 2001
        syncContext.underlyingSyncControlData = SyncControlData(
            latestBlockHeight: 2000,
            latestScannedHeight: 1000,
            firstUnenhancedHeight: nil
        )
        blockScannerMock.scanBlocksAtDidScanReturnValue = 1

        do {
            _ = try await scanAction.run(with: syncContext) { _ in }
            XCTAssertFalse(loggerMock.debugFileFunctionLineCalled, "logger.debug(...) is not expected to be called.")
        } catch {
            XCTFail("testScanAction_StartRangeHigherThanEndRange is not expected to fail. \(error)")
        }
    }

    func testScanAction_EndRangeProperlySetLowerThanBatchSize() async throws {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()

        loggerMock.debugFileFunctionLineClosure = { _, _, _, _ in }
        loggerMock.syncFileFunctionLineClosure = { _, _, _, _ in }

        let scanAction = setupAction(blockScannerMock, loggerMock)
        let syncContext = ActionContextMock.default()
        syncContext.lastScannedHeight = 1001
        syncContext.underlyingSyncControlData = SyncControlData(
            latestBlockHeight: 1078,
            latestScannedHeight: 1000,
            firstUnenhancedHeight: nil
        )
        blockScannerMock.scanBlocksAtDidScanReturnValue = 1

        do {
            _ = try await scanAction.run(with: syncContext) { _ in }
            XCTAssertTrue(loggerMock.debugFileFunctionLineCalled, "logger.debug(...) is expected to be called.")
        } catch {
            XCTFail("testScanAction_EndRangeProperlySetLowerThanBatchSize is not expected to fail. \(error)")
        }
    }

    func testScanAction_EndRangeProperlySetBatchSize() async throws {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()

        loggerMock.debugFileFunctionLineClosure = { _, _, _, _ in }
        loggerMock.syncFileFunctionLineClosure = { _, _, _, _ in }

        let scanAction = setupAction(blockScannerMock, loggerMock)
        let syncContext = ActionContextMock.default()
        syncContext.lastScannedHeight = 1001
        syncContext.underlyingSyncControlData = SyncControlData(
            latestBlockHeight: 1978,
            latestScannedHeight: 1000,
            firstUnenhancedHeight: nil
        )
        blockScannerMock.scanBlocksAtDidScanReturnValue = 1

        do {
            _ = try await scanAction.run(with: syncContext) { _ in }
            XCTAssertTrue(loggerMock.debugFileFunctionLineCalled, "logger.debug(...) is expected to be called.")
        } catch {
            XCTFail("testScanAction_EndRangeProperlySetBatchSize is not expected to fail. \(error)")
        }
    }

    func testScanAction_RewindsOnAContinuityError() async throws {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()

        loggerMock.debugFileFunctionLineClosure = { _, _, _, _ in }
        loggerMock.syncFileFunctionLineClosure = { _, _, _, _ in }

        let scanAction = setupAction(blockScannerMock, loggerMock)
        let syncContext = ActionContextMock.default()
        syncContext.lastScannedHeight = 1500
        syncContext.underlyingSyncControlData = SyncControlData(
            latestBlockHeight: 2000,
            latestScannedHeight: 1000,
            firstUnenhancedHeight: nil
        )
        syncContext.updateRequestedRewindHeightClosure = { _ in }
        blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(
            "SCAN_CONTINUITY: Error while scanning blocks: The block at height 20 has hash 0102 but the wallet recorded 0304"
        )

        let nextContext = try await scanAction.run(with: syncContext) { _ in }

        let acResult = nextContext.checkStateIs(.rewind)
        XCTAssertTrue(acResult == .true, "Check of state failed with '\(acResult)'")
        XCTAssertEqual(syncContext.updateRequestedRewindHeightReceivedRequestedRewindHeight, 1490)
    }

    func testScanAction_RethrowsANonContinuityScanError() async throws {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()

        loggerMock.debugFileFunctionLineClosure = { _, _, _, _ in }
        loggerMock.syncFileFunctionLineClosure = { _, _, _, _ in }

        let scanAction = setupAction(blockScannerMock, loggerMock)
        let syncContext = ActionContextMock.default()
        syncContext.lastScannedHeight = 1500
        syncContext.underlyingSyncControlData = SyncControlData(
            latestBlockHeight: 2000,
            latestScannedHeight: 1000,
            firstUnenhancedHeight: nil
        )
        let message = "Error while scanning blocks: Unable to determine Orchard note commitment tree size at height 20"
        blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(message)

        do {
            _ = try await scanAction.run(with: syncContext) { _ in }
            XCTFail("A non-continuity scan error is expected to be rethrown.")
        } catch ZcashError.rustScanBlocks(let thrownMessage) {
            XCTAssertEqual(thrownMessage, message)
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    // MARK: - Continuity rewind pause

    private static let continuityMessage = "SCAN_CONTINUITY: Error while scanning blocks: The block at height 20 has hash 0102 but the wallet recorded 0304"

    func testContinuityRewindCounter_PausesFromTheEleventhRewind() {
        XCTAssertEqual(ContinuityRewindCounter.immediateRewinds, 10)
        for count in 0...9 {
            XCTAssertFalse(ContinuityRewindCounter.shouldPause(afterConsecutiveRewinds: count), "count \(count)")
        }
        for count in [10, 11, 1000] {
            XCTAssertTrue(ContinuityRewindCounter.shouldPause(afterConsecutiveRewinds: count), "count \(count)")
        }
    }

    func testScanAction_FirstTenContinuityRewindsDoNotPause() async throws {
        let harness = ContinuityHarness()
        let scanAction = harness.makeAction(self)
        harness.blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(Self.continuityMessage)

        for _ in 0..<10 {
            let nextContext = try await scanAction.run(with: harness.makeContext()) { _ in }
            XCTAssertTrue(nextContext.checkStateIs(.rewind) == .true)
        }

        XCTAssertEqual(harness.calls.snapshot, [String](repeating: "rewind:1490", count: 10))
        XCTAssertEqual(harness.counter.count, 10)
    }

    func testScanAction_EleventhContinuityRewindPausesFirst() async throws {
        let harness = ContinuityHarness(seed: 10)
        let scanAction = harness.makeAction(self)
        let context = harness.makeContext()
        harness.blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(Self.continuityMessage)

        let nextContext = try await scanAction.run(with: context) { _ in }

        XCTAssertTrue(nextContext.checkStateIs(.rewind) == .true)
        XCTAssertEqual(harness.calls.snapshot, ["pause", "rewind:1490"])
        XCTAssertEqual(harness.counter.count, 11)
    }

    func testScanAction_CleanBatchResetsContinuityRewinds() async throws {
        let harness = ContinuityHarness(seed: 10)
        let scanAction = harness.makeAction(self)
        let context = harness.makeContext()
        harness.blockScannerMock.scanBlocksAtDidScanReturnValue = 1

        _ = try await scanAction.run(with: context) { _ in }
        XCTAssertEqual(harness.counter.count, 0)

        harness.blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(Self.continuityMessage)
        _ = try await scanAction.run(with: context) { _ in }

        XCTAssertEqual(harness.calls.snapshot, ["rewind:1490"])
        XCTAssertEqual(harness.counter.count, 1)
    }

    func testScanAction_NonContinuityErrorKeepsTheCount() async throws {
        let harness = ContinuityHarness(seed: 10)
        let scanAction = harness.makeAction(self)
        let context = harness.makeContext()
        let message = "Error while scanning blocks: Unable to determine Orchard note commitment tree size at height 20"
        harness.blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(message)

        do {
            _ = try await scanAction.run(with: context) { _ in }
            XCTFail("A non-continuity scan error is expected to be rethrown.")
        } catch ZcashError.rustScanBlocks(let thrownMessage) {
            XCTAssertEqual(thrownMessage, message)
        }

        XCTAssertEqual(harness.counter.count, 10)
        XCTAssertTrue(harness.calls.snapshot.isEmpty)
    }

    func testScanAction_StopAndFreshContextKeepTheCount() async throws {
        let harness = ContinuityHarness()
        let scanAction = harness.makeAction(self)
        harness.blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(Self.continuityMessage)

        let firstContext = harness.makeContext()
        for _ in 0..<10 {
            _ = try await scanAction.run(with: firstContext) { _ in }
        }
        XCTAssertFalse(harness.calls.snapshot.contains("pause"))

        await scanAction.stop()
        _ = try await scanAction.run(with: harness.makeContext()) { _ in }

        XCTAssertEqual(harness.calls.snapshot.filter { $0 == "pause" }.count, 1)
        XCTAssertEqual(harness.counter.count, 11)
    }

    func testScanAction_CancelledPauseRequestsNoRewind() async throws {
        let harness = ContinuityHarness(seed: 10, pauseError: CancellationError())
        let scanAction = harness.makeAction(self)
        let context = harness.makeContext()
        harness.blockScannerMock.scanBlocksAtDidScanThrowableError = ZcashError.rustScanBlocks(Self.continuityMessage)

        do {
            _ = try await scanAction.run(with: context) { _ in }
            XCTFail("A cancelled pause is expected to end the run with an error.")
        } catch {
            XCTAssertTrue(error is CancellationError, "Unexpected error \(error)")
        }

        XCTAssertFalse(context.updateRequestedRewindHeightCalled)
        XCTAssertFalse(context.updateStateCalled)
        XCTAssertEqual(harness.calls.snapshot, ["pause"])
        XCTAssertEqual(harness.counter.count, 10)
    }

    private final class CallLog: Sendable {
        private let storage = OSAllocatedUnfairLock<[String]>(initialState: [])
        var snapshot: [String] { storage.withLock { $0 } }
        func append(_ call: String) { storage.withLock { $0.append(call) } }
    }

    private final class ContinuityHarness {
        let blockScannerMock = BlockScannerMock()
        let loggerMock = LoggerMock()
        let counter = ContinuityRewindCounter()
        let calls = CallLog()
        let pauseError: Error?

        init(seed: Int = 0, pauseError: Error? = nil) {
            self.pauseError = pauseError
            for _ in 0..<seed { counter.recordRewind() }
            loggerMock.debugFileFunctionLineClosure = { _, _, _, _ in }
            loggerMock.syncFileFunctionLineClosure = { _, _, _, _ in }
            loggerMock.infoFileFunctionLineClosure = { _, _, _, _ in }
        }

        func makeAction(_ test: ScanActionTests) -> ScanAction {
            let calls = calls
            let pauseError = pauseError
            return test.setupAction(
                blockScannerMock,
                loggerMock,
                continuityRewinds: counter,
                pause: {
                    calls.append("pause")
                    if let pauseError { throw pauseError }
                }
            )
        }

        func makeContext() -> ActionContextMock {
            let calls = calls
            let context = ActionContextMock.default()
            context.lastScannedHeight = 1500
            context.underlyingSyncControlData = SyncControlData(
                latestBlockHeight: 2000,
                latestScannedHeight: 1000,
                firstUnenhancedHeight: nil
            )
            context.updateRequestedRewindHeightClosure = { height in calls.append("rewind:\(height)") }
            return context
        }
    }

    private func setupAction(
        _ blockScannerMock: BlockScannerMock,
        _ loggerMock: LoggerMock,
        _ latestBlocksDataProvider: LatestBlocksDataProvider = LatestBlocksDataProviderMock(),
        continuityRewinds: ContinuityRewindCounter = ContinuityRewindCounter(),
        pause: @escaping ContinuityRewindPause = {}
    ) -> ScanAction {
        let rustBackendMock = ZcashRustBackendWeldingMock()

        rustBackendMock.consensusBranchIdForHeightClosure = { height in
            XCTAssertEqual(height, 2, "")
            return -1026109260
        }

        mockContainer.mock(type: ZcashRustBackendWelding.self, isSingleton: true) { _ in rustBackendMock }
        mockContainer.mock(type: BlockScanner.self, isSingleton: true) { _ in blockScannerMock }
        mockContainer.mock(type: Logger.self, isSingleton: true) { _ in loggerMock }
        mockContainer.mock(type: LatestBlocksDataProvider.self, isSingleton: true) { _ in latestBlocksDataProvider }

        let config: CompactBlockProcessor.Configuration = .standard(
            for: ZcashNetworkBuilder.network(for: .testnet), walletBirthday: 0
        )

        return ScanAction(
            container: mockContainer,
            configProvider: CompactBlockProcessor.ConfigProvider(config: config),
            continuityRewinds: continuityRewinds,
            pause: pause
        )
    }
}
