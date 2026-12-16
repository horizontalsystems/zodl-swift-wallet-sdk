//
//  QuantumSafeTypes.swift
//

import Foundation

/// Whether an account can hold funds under the post-quantum protections.
///
/// `.available` needs three conditions to hold: the account is derived from the wallet's seed, NU8 is active
/// at the block after the chain tip, and the network is not mainnet.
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
    /// The proposal `submitQuantumSafeMove(_:spendingKey:)` creates the transaction from. It is `nil` for a
    /// proposal built with the public initializer, which the SDK cannot submit.
    let proposal: Proposal?

    /// Creates a proposal for tests and app-side simulators. The SDK cannot submit it: only
    /// `proposeQuantumSafeMove(accountUUID:sources:)` returns a proposal that
    /// `submitQuantumSafeMove(_:spendingKey:)` accepts.
    public init(
        amountsBySource: [QuantumSafeMoveSource: Zatoshi],
        networkFee: Zatoshi,
        amountReceived: Zatoshi
    ) {
        self.init(
            amountsBySource: amountsBySource,
            networkFee: networkFee,
            amountReceived: amountReceived,
            proposal: nil
        )
    }

    init(
        amountsBySource: [QuantumSafeMoveSource: Zatoshi],
        networkFee: Zatoshi,
        amountReceived: Zatoshi,
        proposal: Proposal?
    ) {
        self.amountsBySource = amountsBySource
        self.networkFee = networkFee
        self.amountReceived = amountReceived
        self.proposal = proposal
    }

    /// Reads what the move does from the proposal the wallet built for `sources`. Each requested source is
    /// reported under the key it was requested with, with the value of the notes or coins the move spends
    /// from its pool, change included. What arrives is what those inputs hold less the fee and the
    /// change that returns to the wallet.
    init(proposal: Proposal, sources: Set<QuantumSafeMoveSource>) {
        var spent: [FfiValuePool: Int64] = [:]
        var fee: Int64 = 0
        var change: Int64 = 0
        for step in proposal.inner.steps {
            for input in step.inputs {
                guard case let .receivedOutput(output) = input.value else {
                    continue
                }
                spent[output.valuePool, default: 0] += Int64(clamping: output.value)
            }
            fee += Int64(clamping: step.balance.feeRequired)
            for output in step.balance.proposedChange where !output.isEphemeral {
                change += Int64(clamping: output.value)
            }
        }

        var amounts: [QuantumSafeMoveSource: Zatoshi] = [:]
        for source in sources {
            switch source {
            case let .shielded(pool, _):
                amounts[source] = Zatoshi(spent[pool.ffiValuePool, default: 0])

            case .transparent:
                amounts[source] = Zatoshi(spent[.transparent, default: 0])
            }
        }
        let total = amounts.values.reduce(Int64(0)) { $0 + $1.amount }

        self.init(
            amountsBySource: amounts,
            networkFee: Zatoshi(fee),
            amountReceived: Zatoshi(total - fee - change),
            proposal: proposal
        )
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
    /// `transparent` is the account's spendable transparent value, as `getTransferVerifiedTransparentBalance`
    /// reads it under the transfer confirmations policy, the one a move selects its inputs under. It is not taken from `balance`, because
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

extension ShieldedPool {
    /// The value pool of a proposal's inputs and change that this pool is.
    var ffiValuePool: FfiValuePool {
        switch self {
        case .sapling: return FfiValuePool.sapling
        case .orchard: return FfiValuePool.orchard
        case .ironwood: return FfiValuePool.ironwood
        }
    }
}
