//
//  ShieldedPool.swift
//

import Foundation

/// A shielded value pool a proposal can be told to spend from.
///
/// Used by `Synchronizer.proposeTransfer(accountUUID:recipient:amount:memo:fromShieldedPools:)` and
/// `Synchronizer.proposeSendMax(accountUUID:recipient:memo:mode:fromShieldedPools:)`, which spend
/// notes of the chosen pools only.
@_spi(QuantumSafe)
public enum ShieldedPool: CaseIterable, Hashable, Sendable {
    case sapling
    case orchard
    case ironwood
}

extension ShieldedPool {
    /// The bit `libzcashlc` reads for this pool in the `pools` argument of
    /// `zcashlc_propose_transfer_from_pools` and `zcashlc_propose_send_max_from_pools`.
    var ffiPoolBit: UInt32 {
        switch self {
        case .sapling: return 1 << 0
        case .orchard: return 1 << 1
        case .ironwood: return 1 << 2
        }
    }
}

extension Set where Element == ShieldedPool {
    /// The pool bit set `libzcashlc` reads, one bit per chosen pool.
    ///
    /// - Throws: `ZcashError.synchronizerNoShieldedPoolSelected` when no pool is chosen, so an
    ///   empty choice never reaches the rust layer.
    func ffiPoolBits() throws -> UInt32 {
        guard !isEmpty else {
            throw ZcashError.synchronizerNoShieldedPoolSelected
        }
        return reduce(0) { bits, pool in bits | pool.ffiPoolBit }
    }
}

/// Thrown by the default implementations of the proposals from chosen pools when a conformer
/// does not override them: it refuses rather than propose from pools the caller did not choose.
struct PoolSelectionUnimplemented: LocalizedError {
    /// The member that has no implementation.
    let member: String

    var errorDescription: String? {
        """
        \(member) has no default implementation. \
        Override it in your conformer to propose from chosen pools.
        """
    }
}
