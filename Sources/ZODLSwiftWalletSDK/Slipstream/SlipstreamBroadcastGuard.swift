//
//  SlipstreamBroadcastGuard.swift
//  ZODLSwiftWalletSDK
//

import Foundation
import libzcashlc
import os

/// Holds back the engine's late transaction lookups while a migration broadcast is sent.
///
/// With Tor on, the engine fetches the details of the wallet's own transactions by transaction id
/// after it has reported a sync done. A migration broadcast sent meanwhile reaches the same server
/// at the same time, which lets the server link the new transaction to the wallet's earlier ones.
/// No such lookup runs from the moment `SlipstreamEngineControlling.broadcastGuard()` returns a
/// guard until `release()`.
protocol SlipstreamBroadcastGuarding: Sendable {
    /// Lets the engine resume its lookups, a few seconds later. Calling it again does nothing.
    func release()
}

/// Owns the native guard and frees it exactly once: at `release()`, or with the last reference.
final class SlipstreamBroadcastGuard: @unchecked Sendable, SlipstreamBroadcastGuarding {
    private let pointer: OSAllocatedUnfairLock<OpaquePointer?>

    /// Takes over `pointer`, which `zcashlc_slipstream_broadcast_guard_wait` returned.
    init(pointer: OpaquePointer) {
        self.pointer = OSAllocatedUnfairLock(uncheckedState: pointer)
    }

    func release() {
        let owned = pointer.withLockUnchecked { pointer in
            defer { pointer = nil }
            return pointer
        }
        guard let owned else { return }
        zcashlc_slipstream_broadcast_guard_free(owned)
    }

    deinit { release() }
}
