import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

final class CompactBlockProcessorContinuityRewindTests: ZcashTestCase {
    func testRunStartResetsContinuityRewinds() async throws {
        let fixture = try await ClassicProcessorCleanupFixture.make(storageDirectory: testTempDirectory)
        let processor = fixture.synchronizer.blockProcessor
        let actionGate = GiftCardOperationGate()
        addTeardownBlock {
            await actionGate.open()
            await processor.stopAndWait()
            try await fixture.cleanup()
        }

        // A previous run that ended by a stop can leave the count above the immediate rewinds.
        let continuityRewinds = await processor.continuityRewinds
        for _ in 0..<12 { continuityRewinds.recordRewind() }
        XCTAssertEqual(continuityRewinds.count, 12)

        fixture.repository.findForResubmissionUpToClosure = { _ in
            await actionGate.wait()
            return []
        }
        let started = XCTestExpectation(description: "run reported startedSyncing")
        await processor.updateEventClosure(identifier: "continuity-rewind-reset") { event in
            if case .startedSyncing = event {
                // Keep the run on the resubmission action, which the gate holds, so no scan is attempted.
                await processor.context.update(state: .txResubmission)
                started.fulfill()
            }
        }

        try await fixture.synchronizer.start()
        await fulfillment(of: [started], timeout: 5)

        XCTAssertEqual(continuityRewinds.count, 0)
    }
}
