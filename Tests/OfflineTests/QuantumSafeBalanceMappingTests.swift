//
//  QuantumSafeBalanceMappingTests.swift
//  OfflineTests
//

import XCTest
import libzcashlc
@testable import TestUtils
@_spi(QuantumSafe)
@testable import ZODLSwiftWalletSDK

/// The Rust layer reports an account's post-quantum coins in `quantum_safe_balance`, all of it pending
/// spendability, and leaves them out of `unshielded`, apart from a coin worth no more than the fee
/// needed to spend it. These tests check that the Swift balance carries that value through the
/// mapping and the stale-tip mask.
final class QuantumSafeBalanceMappingTests: XCTestCase {
    private let legacyTransparent: Int64 = 50_000
    private let postQuantum: Int64 = 70_000

    private let emptyPool = FfiBalance(
        spendable_value: 0,
        change_pending_confirmation: 0,
        value_pending_spendability: 0,
        locked_value: 0
    )

    /// An account balance as the Rust layer reports it: a spendable Orchard balance, a legacy
    /// transparent balance, and post-quantum coins pending spendability.
    private var ffiAccountBalance: FfiAccountBalance {
        FfiAccountBalance(
            account_uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            sapling_balance: emptyPool,
            orchard_balance: FfiBalance(
                spendable_value: 30_000,
                change_pending_confirmation: 0,
                value_pending_spendability: 0,
                locked_value: 0
            ),
            ironwood_balance: emptyPool,
            quantum_safe_balance: FfiBalance(
                spendable_value: 0,
                change_pending_confirmation: 0,
                value_pending_spendability: postQuantum,
                locked_value: 0
            ),
            unshielded: legacyTransparent
        )
    }

    func testToAccountBalanceMapsQuantumSafeBalance() {
        let balance = ffiAccountBalance.toAccountBalance()

        XCTAssertEqual(balance.quantumSafeBalance.valuePendingSpendability, Zatoshi(postQuantum))
        XCTAssertEqual(balance.quantumSafeBalance.total(), Zatoshi(postQuantum))
        XCTAssertEqual(balance.unshielded, Zatoshi(legacyTransparent))
    }

    /// Until the wallet refreshes its chain tip, the summary reports nothing as spendable. The
    /// post-quantum value stays reported, pending, and stays out of `unshielded`.
    func testMaskedSummaryKeepsQuantumSafeBalanceAsPending() throws {
        var balances = [ffiAccountBalance]
        let accountUUID = AccountUUID(id: ffiAccountBalance.uuidArray)

        let summary = balances.withUnsafeMutableBufferPointer { buffer in
            var ffiSummary = FfiWalletSummary(
                account_balances: buffer.baseAddress,
                account_balances_len: UInt(buffer.count),
                chain_tip_height: 3_000_000,
                fully_scanned_height: 3_000_000,
                scan_progress: nil,
                recovery_progress: nil,
                next_sapling_subtree_index: 0,
                next_orchard_subtree_index: 0,
                next_ironwood_subtree_index: 0
            )
            return withUnsafeMutablePointer(to: &ffiSummary) { WalletSummary.fromFFI($0) }
        }
        let masked = try XCTUnwrap(summary?.withSpendableMasked().accountBalances[accountUUID])

        XCTAssertEqual(masked.quantumSafeBalance.spendableValue, .zero)
        XCTAssertEqual(masked.quantumSafeBalance.valuePendingSpendability, Zatoshi(postQuantum))
        XCTAssertEqual(masked.quantumSafeBalance.total(), Zatoshi(postQuantum))
        XCTAssertEqual(masked.unshielded, .zero)
        XCTAssertEqual(masked.awaitingResolution, Zatoshi(legacyTransparent))
    }
}
