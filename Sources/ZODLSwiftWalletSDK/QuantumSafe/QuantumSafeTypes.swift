//
//  QuantumSafeTypes.swift
//

import Foundation

/// Whether an account can hold funds under the post-quantum protections.
///
/// `.available` needs three conditions to hold: the account is derived from the wallet's seed, NU8 is active
/// at the block after the chain tip, and the network is not mainnet. Today every account reports
/// `.notSupported` even then: the librustzcash revision this SDK builds against cannot give the account's
/// post-quantum address or build the move yet.
@_spi(QuantumSafe)
public enum QuantumSafeAvailability: Equatable, Sendable {
    case available
    case notSupported
}

/// An account's post-quantum transparent address, where a Quantum Safe move delivers its funds.
@_spi(QuantumSafe)
public struct QuantumSafeAddress: Equatable, Sendable, StringEncoded {
    let encoding: String

    public var stringEncoded: String { encoding }

    init(encoding: String) {
        self.encoding = encoding
    }
}

/// How much of a source a Quantum Safe move takes.
@_spi(QuantumSafe)
public enum QuantumSafeMoveAmount: Hashable, Sendable {
    /// A fixed amount.
    case amount(Zatoshi)
    /// Everything the source can spend.
    case max

    public func hash(into hasher: inout Hasher) {
        switch self {
        case let .amount(zatoshi):
            hasher.combine(0)
            hasher.combine(zatoshi.amount)
        case .max:
            hasher.combine(1)
        }
    }
}

/// Where a Quantum Safe move takes funds from.
@_spi(QuantumSafe)
public enum QuantumSafeMoveSource: Hashable, Sendable {
    /// Funds of a shielded pool.
    case shielded(ShieldedPool, QuantumSafeMoveAmount)
    /// The account's transparent funds, never its post-quantum transparent funds.
    case transparent
}

/// What a Quantum Safe move would do, as proposed for the user to confirm.
@_spi(QuantumSafe)
public struct QuantumSafeMoveProposal: Equatable, Sendable {
    /// The amount taken from each source.
    public let amountsBySource: [QuantumSafeMoveSource: Zatoshi]
    /// The network fee of the move.
    public let networkFee: Zatoshi
    /// The amount that arrives at the account's post-quantum transparent address.
    public let amountReceived: Zatoshi

    public init(
        amountsBySource: [QuantumSafeMoveSource: Zatoshi],
        networkFee: Zatoshi,
        amountReceived: Zatoshi
    ) {
        self.amountsBySource = amountsBySource
        self.networkFee = networkFee
        self.amountReceived = amountReceived
    }
}

/// The funds a Quantum Safe move can take, by source.
@_spi(QuantumSafe)
public struct QuantumSafeMovableFunds: Equatable, Sendable {
    /// The spendable value of each shielded pool whose funds can be moved. A pool is absent when it
    /// holds nothing that can be moved.
    public let shieldedPools: [ShieldedPool: Zatoshi]
    /// The transparent value a move takes in full, or `nil` when the transparent funds are too small
    /// to move.
    public let transparent: Zatoshi?

    public init(shieldedPools: [ShieldedPool: Zatoshi], transparent: Zatoshi?) {
        self.shieldedPools = shieldedPools
        self.transparent = transparent
    }
}

extension QuantumSafeMovableFunds {
    /// The funds of `balance` a move can take: each shielded pool's spendable value and the transparent
    /// value, each only when it is not zero. Value that is pending, change awaiting confirmation or
    /// locked is not spendable and so is not movable. A missing balance holds nothing.
    static func spendable(in balance: AccountBalance?) -> QuantumSafeMovableFunds {
        guard let balance else {
            return QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil)
        }
        let pools: [ShieldedPool: Zatoshi] = [
            .sapling: balance.saplingBalance.spendableValue,
            .orchard: balance.orchardBalance.spendableValue,
            .ironwood: balance.ironwoodBalance.spendableValue
        ]
        return QuantumSafeMovableFunds(
            shieldedPools: pools.filter { $0.value > .zero },
            transparent: balance.unshielded > .zero ? balance.unshielded : nil
        )
    }
}
