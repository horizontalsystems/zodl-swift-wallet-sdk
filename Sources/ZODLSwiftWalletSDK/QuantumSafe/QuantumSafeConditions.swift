//
//  QuantumSafeConditions.swift
//

import Foundation

/// The three conditions for Move to Quantum Safe to be available for an account, as the wallet reports them.
@_spi(QuantumSafe)
public struct QuantumSafeConditions: Equatable, Sendable {
    /// The account is derived from the wallet's seed, not imported from a viewing key.
    public let isSeedAccount: Bool
    /// NU8 is active at the block after the wallet's chain tip. Never, for a wallet that has not scanned.
    public let isUpgradeActive: Bool
    /// The network is not mainnet.
    public let isNetworkSupported: Bool

    /// Creates conditions from their three values, for tests and app-side simulators. The SDK's own values
    /// come from the wallet through `quantumSafeConditions(accountUUID:)`.
    public init(isSeedAccount: Bool, isUpgradeActive: Bool, isNetworkSupported: Bool) {
        self.isSeedAccount = isSeedAccount
        self.isUpgradeActive = isUpgradeActive
        self.isNetworkSupported = isNetworkSupported
    }

    /// Whether all three conditions hold.
    public var allHold: Bool {
        isSeedAccount && isUpgradeActive && isNetworkSupported
    }
}

/// The one switch between the conditions and the availability the synchronizers report.
enum QuantumSafeGate {
    // UPSTREAM(lrz): account post-quantum address in the wallet (COR-3357) and the move (COR-3362)
    /// Whether librustzcash can give the account's post-quantum address and build the move. Until it can,
    /// availability stays `.notSupported` however the conditions stand.
    static let isMoveBuildable = false

    /// `.available` only when the move is buildable and every condition holds. A missing answer, such as an
    /// unknown account or a failed read, is `.notSupported`.
    static func availability(
        conditions: QuantumSafeConditions?,
        isMoveBuildable: Bool
    ) -> QuantumSafeAvailability {
        guard isMoveBuildable, let conditions, conditions.allHold else {
            return .notSupported
        }
        return .available
    }
}
