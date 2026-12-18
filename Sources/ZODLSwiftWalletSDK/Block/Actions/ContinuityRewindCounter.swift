//
//  ContinuityRewindCounter.swift
//
//

import Foundation
import os

/// A pause that `ScanAction` waits out before it requests another rewind. It throws when the waiting task is cancelled.
typealias ContinuityRewindPause = @Sendable () async throws -> Void

/// Counts the scan continuity rewinds that follow each other without a clean scanned batch between them.
///
/// The first `immediateRewinds` of them rewind at once. Each further one waits first, so a continuity failure that the rewind cannot
/// repair does not turn the sync loop into a tight loop.
final class ContinuityRewindCounter: Sendable {
    /// How many consecutive rewinds stay immediate: a full reorg window made of default rewind distances.
    static let immediateRewinds = ZcashSDK.maxReorgSize / ZcashSDK.defaultRewindDistance

    static let defaultPause: ContinuityRewindPause = {
        try await Task.sleep(for: .seconds(5))
    }

    static func shouldPause(afterConsecutiveRewinds count: Int) -> Bool {
        count >= immediateRewinds
    }

    private let state = OSAllocatedUnfairLock<Int>(initialState: 0)

    var count: Int {
        state.withLock { $0 }
    }

    func recordRewind() {
        state.withLock { $0 += 1 }
    }

    func reset() {
        state.withLock { $0 = 0 }
    }
}
