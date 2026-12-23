//
//  WalletSummary.swift
//
//
//  Created by Jack Grigg on 06/09/2023.
//

import Foundation

public struct PoolBalance: Equatable {
    public let spendableValue: Zatoshi
    public let changePendingConfirmation: Zatoshi
    public let valuePendingSpendability: Zatoshi
    /// The value currently locked by an explicit output lock (e.g. the Orchard or Sapling migration
    /// leftover locked via the "Lock balance" choice) and therefore excluded from `spendableValue`. A
    /// locked note counts here once it is confirmed; while still confirming it stays in
    /// `changePendingConfirmation` or `valuePendingSpendability`. Locked value still belongs to the
    /// account — it is part of `total()` — it just cannot be selected for spending until it is unlocked.
    public let lockedValue: Zatoshi

    static let zero = PoolBalance(
        spendableValue: .zero,
        changePendingConfirmation: .zero,
        valuePendingSpendability: .zero,
        lockedValue: .zero
    )

    init(
        spendableValue: Zatoshi,
        changePendingConfirmation: Zatoshi,
        valuePendingSpendability: Zatoshi,
        lockedValue: Zatoshi = .zero
    ) {
        self.spendableValue = spendableValue
        self.changePendingConfirmation = changePendingConfirmation
        self.valuePendingSpendability = valuePendingSpendability
        self.lockedValue = lockedValue
    }

    public func total() -> Zatoshi {
        self.spendableValue + self.changePendingConfirmation + self.valuePendingSpendability + self.lockedValue
    }
}

public struct AccountBalance: Equatable {
    public let saplingBalance: PoolBalance
    public let orchardBalance: PoolBalance
    /// The Ironwood (Orchard note-version V3 / NU6.3) balance. Ironwood is received at the account's
    /// Orchard receiver. Non-zero only on NU6.3-active networks served by an Ironwood-aware
    /// lightwalletd (live on the public Ironwood testnet).
    public let ironwoodBalance: PoolBalance
    /// The account's post-quantum transparent balance: the value of the post-quantum coins the wallet
    /// holds for the account, split into spendable and pending values the way a payment selects coins.
    ///
    /// A coin whose receiver key the wallet holds is in `spendableValue` from its 10th confirmation (the
    /// confirmation policy's untrusted confirmations, which a payment needs before it spends a
    /// transparent coin) and in `valuePendingSpendability` before that, even under a policy that
    /// allows zero-confirmation shielding. A coin the wallet paid itself, as a Quantum Safe move's coin
    /// is, counts as change: it is in `spendableValue` from its 3rd confirmation (the trusted
    /// confirmations) and in `changePendingConfirmation` before that. A coin whose receiver key the
    /// wallet does not hold stays in `valuePendingSpendability`.
    ///
    /// A transfer or a payment URI proposal spends these coins after the account's shielded funds, once
    /// librustzcash has registered the keys of the receivers that hold them, which it does when the
    /// wallet is prepared with its seed (`prepare(with:…)`) or creates the account, and creating its
    /// transactions takes the wallet's seed. `proposeSendMax` and shielding never spend them.
    ///
    /// The sync finds post-quantum coins only from a light wallet server that supports post-quantum
    /// transparent addresses, the server then seeing each receiver's lookup address. Through a server
    /// reached directly over Tor it finds them through the history of their payments; only its UTXO
    /// refresh asks nothing there. Coins it has not found are not in the value.
    ///
    /// The coins are not part of `unshielded`. A post-quantum coin worth no more than the ZIP 317
    /// marginal fee (1,000 zatoshis, as post-quantum coins exist only from NU8) is in neither this
    /// balance nor `unshielded`. A Quantum Safe move counts here as `changePendingConfirmation` from the
    /// moment `Synchronizer.submitQuantumSafeMove(_:spendingKey:)` returns until its coin has 3
    /// confirmations, so the moved value never leaves the account's total. It is librustzcash's
    /// post-quantum balance from the same summary as the other balances: a coin is spendable when a
    /// payment may spend it under the confirmation policy's per-coin confirmations, as above. While
    /// `SlipstreamSynchronizer` restores a wallet, it reports each account's whole balance in one
    /// shielded pool, post-quantum coins included, and this balance is zero.
    @_spi(QuantumSafe)
    public let quantumSafeBalance: PoolBalance
    /// The account's transparent balance. It leaves out every post-quantum transparent coin:
    /// `quantumSafeBalance` reports them, except a coin worth no more than the ZIP 317 marginal fee
    /// (1,000 zatoshis), which neither reports.
    public let unshielded: Zatoshi

    /// This field is reserved for special operations.
    /// Its current use relates to the time period when the chain tip has not yet been updated, and an attempt would otherwise be made to shield transparent funds.
    /// Such a scenario would result in failure, so the funds are moved to `awaitingResolution` until the chain tip is updated.
    /// The goal is to report the total amount along with the expected value.
    public let awaitingResolution: Zatoshi

    static let zero = AccountBalance(
        saplingBalance: .zero,
        orchardBalance: .zero,
        ironwoodBalance: .zero,
        quantumSafeBalance: .zero,
        unshielded: .zero,
        awaitingResolution: .zero
    )

    init(
        saplingBalance: PoolBalance,
        orchardBalance: PoolBalance,
        ironwoodBalance: PoolBalance = .zero,
        quantumSafeBalance: PoolBalance = .zero,
        unshielded: Zatoshi,
        awaitingResolution: Zatoshi = .zero
    ) {
        self.saplingBalance = saplingBalance
        self.orchardBalance = orchardBalance
        self.ironwoodBalance = ironwoodBalance
        self.quantumSafeBalance = quantumSafeBalance
        self.unshielded = unshielded
        self.awaitingResolution = awaitingResolution
    }

    /// The spendable value summed across every shielded pool (Sapling, Orchard,
    /// Ironwood). Prefer this over summing pools at call sites — a new shielded
    /// pool then flows through automatically.
    public var shieldedSpendableValue: Zatoshi {
        saplingBalance.spendableValue + orchardBalance.spendableValue + ironwoodBalance.spendableValue
    }

    /// The total value (spendable + pending change + pending spendability + locked) summed
    /// across every shielded pool.
    public func shieldedTotal() -> Zatoshi {
        saplingBalance.total() + orchardBalance.total() + ironwoodBalance.total()
    }

    /// The change pending confirmation, summed across every shielded pool.
    public var shieldedChangePendingConfirmation: Zatoshi {
        saplingBalance.changePendingConfirmation + orchardBalance.changePendingConfirmation
            + ironwoodBalance.changePendingConfirmation
    }

    /// The value pending spendability, summed across every shielded pool.
    public var shieldedValuePendingSpendability: Zatoshi {
        saplingBalance.valuePendingSpendability + orchardBalance.valuePendingSpendability
            + ironwoodBalance.valuePendingSpendability
    }
}

struct ScanProgress: Equatable {
    let numerator: UInt64
    let denominator: UInt64

    var isComplete: Bool {
        numerator == denominator
    }

    func progress() throws -> Float {
        guard denominator != 0 else {
            return 1.0
        }

        let value = Float(numerator) / Float(denominator)

        // this shouldn't happen but if it does, we need to get notified by clients and work on a fix
        if value > 1.0 {
            throw ZcashError.rustScanProgressOutOfRange("\(value)")
        }

        return value
    }
}

struct WalletSummary: Equatable {
    let accountBalances: [AccountUUID: AccountBalance]
    let chainTipHeight: BlockHeight
    let fullyScannedHeight: BlockHeight
    let recoveryProgress: ScanProgress?
    let scanProgress: ScanProgress?
    let nextSaplingSubtreeIndex: UInt32
    let nextOrchardSubtreeIndex: UInt32
    let nextIronwoodSubtreeIndex: UInt32
}
