//
//  ShieldedPool.swift
//

import Foundation

/// A shielded value pool of an account.
@_spi(QuantumSafe)
public enum ShieldedPool: CaseIterable, Hashable, Sendable {
    case sapling
    case orchard
    case ironwood
}
