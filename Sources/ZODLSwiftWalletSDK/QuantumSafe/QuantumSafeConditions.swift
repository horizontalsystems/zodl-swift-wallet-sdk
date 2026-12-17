//
//  QuantumSafeConditions.swift
//

import Foundation

/// The two conditions for Move to Quantum Safe to be available for an account, as the wallet reports them.
///
/// The network is not a condition: on mainnet, Quantum Safe is offered once NU8 activates there.
@_spi(QuantumSafe)
public struct QuantumSafeConditions: Equatable, Sendable {
    /// The account is derived from the wallet's seed, not imported from a viewing key.
    public let isSeedAccount: Bool
    /// NU8 is active at the block after the wallet's chain tip. Never, for a wallet that has not scanned.
    public let isUpgradeActive: Bool

    /// Creates conditions from their two values, for tests and app-side simulators. The SDK's own values
    /// come from the wallet through `quantumSafeConditions(accountUUID:)`.
    public init(isSeedAccount: Bool, isUpgradeActive: Bool) {
        self.isSeedAccount = isSeedAccount
        self.isUpgradeActive = isUpgradeActive
    }

    /// Whether both conditions hold.
    public var allHold: Bool {
        isSeedAccount && isUpgradeActive
    }
}

/// The one place the conditions become the availability the synchronizers report.
enum QuantumSafeGate {
    /// `.available` only when every condition holds. A missing answer, such as an unknown account or a failed
    /// read, is `.notSupported`.
    static func availability(conditions: QuantumSafeConditions?) -> QuantumSafeAvailability {
        guard let conditions, conditions.allHold else {
            return .notSupported
        }
        return .available
    }
}
