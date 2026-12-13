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
    /// The spendable value of each shielded pool whose funds can be moved. A pool is absent when its
    /// spendable value is zero.
    public let shieldedPools: [ShieldedPool: Zatoshi]
    /// The spendable value of the account's transparent funds (never its post-quantum transparent funds):
    /// the outputs that shielding could spend now, under the confirmations `proposeShielding` requires.
    /// `nil` when that value is zero. How much of it a move takes is decided by librustzcash's coin
    /// selection when the move is proposed, and `QuantumSafeMoveProposal.amountsBySource` reports it.
    public let transparent: Zatoshi?

    public init(shieldedPools: [ShieldedPool: Zatoshi], transparent: Zatoshi?) {
        self.shieldedPools = shieldedPools
        self.transparent = transparent
    }
}

extension QuantumSafeMovableFunds {
    /// The funds a move can take: each shielded pool's spendable value in `balance`, and `transparent`,
    /// each only when it is not zero. Shielded value that is pending, change awaiting confirmation or
    /// locked is not spendable and so is not movable. A missing balance holds no funds.
    ///
    /// `transparent` is the account's spendable transparent value, as `getVerifiedTransparentBalance`
    /// reads it under the shielding confirmations policy. It is not taken from `balance`, because
    /// `AccountBalance.unshielded` counts transparent outputs at any confirmation depth, but it never
    /// exceeds `balance.unshielded`. Until the wallet has refreshed its chain tip, the balances report
    /// every spendable value as zero, transparent included, and the direct read is not held back that
    /// way; the cap keeps the transparent value as current as the balances, so nothing is listed then.
    static func spendable(in balance: AccountBalance?, transparent: Zatoshi) -> QuantumSafeMovableFunds {
        let pools: [ShieldedPool: Zatoshi] = [
            .sapling: balance?.saplingBalance.spendableValue ?? .zero,
            .orchard: balance?.orchardBalance.spendableValue ?? .zero,
            .ironwood: balance?.ironwoodBalance.spendableValue ?? .zero
        ]
        let movableTransparent = min(transparent, balance?.unshielded ?? .zero)
        return QuantumSafeMovableFunds(
            shieldedPools: pools.filter { $0.value > .zero },
            transparent: movableTransparent > .zero ? movableTransparent : nil
        )
    }
}
