//
//  QuantumSafeTypes.swift
//

import Foundation

/// Whether an account can hold funds under the post-quantum protections.
///
/// Today every account reports `.notSupported`: the librustzcash revision this SDK builds against
/// does not ship the post-quantum wallet layer yet.
@_spi(QuantumSafe)
public enum QuantumSafeAvailability: Equatable, Sendable {
    case available
    case notSupported
}

/// An address that receives funds under the post-quantum protections.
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
    /// The account's transparent funds.
    case transparent
}

/// What a Quantum Safe move would do, as proposed for the user to confirm.
@_spi(QuantumSafe)
public struct QuantumSafeMoveProposal: Equatable, Sendable {
    /// The amount taken from each source.
    public let amountsBySource: [QuantumSafeMoveSource: Zatoshi]
    /// The total network fee of the move's transactions.
    public let networkFee: Zatoshi
    /// How many transactions the move takes.
    public let transactionCount: Int
    /// The amount that arrives at the account's Quantum Safe address.
    public let amountReceived: Zatoshi

    public init(
        amountsBySource: [QuantumSafeMoveSource: Zatoshi],
        networkFee: Zatoshi,
        transactionCount: Int,
        amountReceived: Zatoshi
    ) {
        self.amountsBySource = amountsBySource
        self.networkFee = networkFee
        self.transactionCount = transactionCount
        self.amountReceived = amountReceived
    }
}

/// How far a Quantum Safe move has got.
@_spi(QuantumSafe)
public enum QuantumSafeMoveProgress: Equatable, Sendable {
    /// `confirmed` of the move's `total` transactions are confirmed.
    case inProgress(confirmed: Int, total: Int)
    case finished
}
