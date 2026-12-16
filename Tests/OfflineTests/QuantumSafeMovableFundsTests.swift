//
//  QuantumSafeMovableFundsTests.swift
//  OfflineTests
//

import XCTest
import libzcashlc
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// Movable funds is the one Quantum Safe call that needs nothing from librustzcash: it reads the
/// spendable balances the SDK already has, once the availability conditions hold.
final class QuantumSafeMovableFundsTests: ZcashTestCase {
    private let accountUUID = TestsData.mockedAccountUUID

    private let allHold = QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: true, isNetworkSupported: true)

    private let failingConditions = [
        QuantumSafeConditions(isSeedAccount: false, isUpgradeActive: true, isNetworkSupported: true),
        QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: false, isNetworkSupported: true),
        QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: true, isNetworkSupported: false)
    ]

    private func poolBalance(_ spendable: Int64, pending: Int64 = 0) -> PoolBalance {
        PoolBalance(
            spendableValue: Zatoshi(spendable),
            changePendingConfirmation: Zatoshi(pending),
            valuePendingSpendability: Zatoshi(pending),
            lockedValue: Zatoshi(pending)
        )
    }

    /// The account's transparent outputs at any confirmation depth, as `AccountBalance.unshielded` reports them.
    private let totalTransparent: Int64 = 300_000

    /// The part of `totalTransparent` that the wallet's shielding confirmations policy lets it spend.
    private let verifiedTransparent: Int64 = 200_000

    private var balance: AccountBalance {
        AccountBalance(
            saplingBalance: poolBalance(500_000, pending: 9),
            orchardBalance: .zero,
            ironwoodBalance: poolBalance(700_000),
            unshielded: Zatoshi(totalTransparent)
        )
    }

    private var expectedFunds: QuantumSafeMovableFunds {
        QuantumSafeMovableFunds(
            shieldedPools: [.sapling: Zatoshi(500_000), .ironwood: Zatoshi(700_000)],
            transparent: Zatoshi(verifiedTransparent)
        )
    }

    private func walletSummary(_ balances: [AccountUUID: AccountBalance]) -> WalletSummary {
        WalletSummary(
            accountBalances: balances,
            chainTipHeight: 3_000_000,
            fullyScannedHeight: 3_000_000,
            recoveryProgress: nil,
            scanProgress: nil,
            nextSaplingSubtreeIndex: 0,
            nextOrchardSubtreeIndex: 0,
            nextIronwoodSubtreeIndex: 0
        )
    }

    // MARK: - spendable(in:transparent:)

    func testEveryNonZeroSpendablePoolIsListedWithItsSpendableValue() {
        let all = AccountBalance(
            saplingBalance: poolBalance(1, pending: 50),
            orchardBalance: poolBalance(2, pending: 50),
            ironwoodBalance: poolBalance(3, pending: 50),
            unshielded: Zatoshi(40)
        )
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: all, transparent: Zatoshi(4)),
            QuantumSafeMovableFunds(
                shieldedPools: [.sapling: Zatoshi(1), .orchard: Zatoshi(2), .ironwood: Zatoshi(3)],
                transparent: Zatoshi(4)
            )
        )
    }

    func testAPoolWithNothingSpendableIsLeftOutEvenWhenItHoldsPendingValue() {
        let pending = AccountBalance(
            saplingBalance: poolBalance(0, pending: 100),
            orchardBalance: poolBalance(2),
            unshielded: .zero
        )
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: pending, transparent: .zero),
            QuantumSafeMovableFunds(shieldedPools: [.orchard: Zatoshi(2)], transparent: nil)
        )
    }

    /// `AccountBalance.unshielded` counts transparent outputs at any confirmation depth, so the transparent
    /// value is the one given, which the transfer confirmations policy, the one a move spends under, lets the wallet spend.
    func testTheTransparentValueIsTheSpendableOneNotTheBalancesTotal() {
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: balance, transparent: Zatoshi(verifiedTransparent)).transparent,
            Zatoshi(verifiedTransparent)
        )
        XCTAssertNil(QuantumSafeMovableFunds.spendable(in: balance, transparent: .zero).transparent)
    }

    /// Without a balance the wallet cannot vouch for any funds, so the transparent value is not listed either.
    func testNoBalanceHasNoFundsToMove() {
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: nil, transparent: .zero),
            QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil)
        )
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: nil, transparent: Zatoshi(5)),
            QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil)
        )
    }

    /// Until the wallet has refreshed its chain tip, the balances hide every spendable value, transparent
    /// included, so the transparent value is not listed either, however much the wallet could spend.
    func testNothingIsListedWhileTheBalancesAreMasked() {
        let masked = walletSummary([accountUUID: balance]).withSpendableMasked().accountBalances[accountUUID]
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: masked, transparent: Zatoshi(verifiedTransparent)),
            QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil)
        )
    }

    /// The stale-tip mask treats the Quantum Safe balance like every shielded pool: the spendable value
    /// moves into `valuePendingSpendability`, so the account's total does not change.
    func testTheStaleTipMaskHidesTheQuantumSafeSpendableValue() {
        let quantumSafe = PoolBalance(
            spendableValue: Zatoshi(5_000),
            changePendingConfirmation: Zatoshi(7),
            valuePendingSpendability: Zatoshi(11),
            lockedValue: Zatoshi(13)
        )
        let unmasked = AccountBalance(
            saplingBalance: .zero,
            orchardBalance: .zero,
            quantumSafeBalance: quantumSafe,
            unshielded: .zero
        )
        let masked = walletSummary([accountUUID: unmasked]).withSpendableMasked().accountBalances[accountUUID]?.quantumSafeBalance
        XCTAssertEqual(masked?.spendableValue, .zero)
        XCTAssertEqual(masked?.changePendingConfirmation, Zatoshi(7))
        XCTAssertEqual(masked?.valuePendingSpendability, Zatoshi(5_011))
        XCTAssertEqual(masked?.lockedValue, Zatoshi(13))
        XCTAssertEqual(masked?.total(), quantumSafe.total())
    }

    /// A balance read from the wallet carries the post-quantum balance the Rust layer reports, field
    /// for field, apart from `unshielded`.
    func testAnAccountBalanceFromTheWalletCarriesItsQuantumSafeBalance() {
        let pool = FfiBalance(
            spendable_value: 1,
            change_pending_confirmation: 2,
            value_pending_spendability: 3,
            locked_value: 4
        )
        let ffi = FfiAccountBalance(
            account_uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
            sapling_balance: pool,
            orchard_balance: pool,
            ironwood_balance: pool,
            quantum_safe_balance: pool,
            unshielded: 9
        )
        XCTAssertEqual(ffi.toAccountBalance().quantumSafeBalance, pool.toPoolBalance())
        XCTAssertEqual(ffi.toAccountBalance().unshielded, Zatoshi(9))
    }

    func testTheTransparentValueNeverExceedsTheBalancesTransparentTotal() {
        let small = AccountBalance(saplingBalance: .zero, orchardBalance: .zero, unshielded: Zatoshi(40))
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: small, transparent: Zatoshi(50)).transparent,
            Zatoshi(40)
        )
    }

    func testAZeroBalanceHasNothingToMove() {
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: .zero, transparent: .zero),
            QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil)
        )
    }

    // MARK: - SDKSynchronizer

    func testSDKSynchronizerThrowsNotSupportedWhenAnyConditionFails() async throws {
        for conditions in failingConditions {
            let backend = ZcashRustBackendWeldingMock()
            backend.quantumSafeConditionsAccountUUIDReturnValue = conditions
            backend.getWalletSummaryReturnValue = walletSummary([accountUUID: balance])
            let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

            await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
        }
    }

    /// The transparent value is what the transfer confirmations policy lets the wallet spend, not
    /// `AccountBalance.unshielded`, which counts outputs at any confirmation depth.
    func testSDKSynchronizerReportsTheSpendableFundsWhenAllConditionsHold() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryReturnValue = walletSummary([accountUUID: balance])
        backend.getTransferVerifiedTransparentBalanceAccountUUIDReturnValue = verifiedTransparent
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertEqual(funds, expectedFunds)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
        XCTAssertEqual(backend.getTransferVerifiedTransparentBalanceAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSDKSynchronizerReportsNothingForAnAccountWithoutABalance() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryReturnValue = walletSummary([:])
        backend.getTransferVerifiedTransparentBalanceAccountUUIDReturnValue = 0
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertEqual(funds, QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil))
    }

    func testSDKSynchronizerListsNothingWhileTheBalancesAreMasked() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryReturnValue = walletSummary([accountUUID: balance]).withSpendableMasked()
        backend.getTransferVerifiedTransparentBalanceAccountUUIDReturnValue = verifiedTransparent
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertEqual(funds, QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil))
    }

    func testSDKSynchronizerPropagatesAConditionsFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        let failure = ZcashError.rustQuantumSafeConditions("unknown account")
        backend.quantumSafeConditionsAccountUUIDThrowableError = failure
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        await assertThrows(failure) { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
    }

    func testSDKSynchronizerPropagatesABalanceReadFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        let failure = ZcashError.rustQuantumSafeConditions("database failure")
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryThrowableError = failure
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        await assertThrows(failure) { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
    }

    func testSDKSynchronizerPropagatesATransparentBalanceReadFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        let failure = ZcashError.rustGetVerifiedTransparentBalance(accountUUID, "database failure")
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryReturnValue = walletSummary([accountUUID: balance])
        backend.getTransferVerifiedTransparentBalanceAccountUUIDThrowableError = failure
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        await assertThrows(failure) { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
    }

    // MARK: - SlipstreamSynchronizer

    func testSlipstreamSynchronizerThrowsNotSupportedWhenAnyConditionFails() async throws {
        for conditions in failingConditions {
            let backend = ZcashRustBackendWeldingMock()
            backend.quantumSafeConditionsAccountUUIDReturnValue = conditions
            let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

            await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
        }
    }

    /// As on `SDKSynchronizer`, the transparent value is the one the transfer confirmations policy lets the
    /// wallet spend.
    func testSlipstreamSynchronizerReportsTheSpendableFundsWhenAllConditionsHold() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getTransferVerifiedTransparentBalanceAccountUUIDReturnValue = verifiedTransparent
        let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertEqual(funds, expectedFunds)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
        XCTAssertEqual(backend.getTransferVerifiedTransparentBalanceAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSlipstreamSynchronizerListsNothingWhileTheTipIsStale() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getTransferVerifiedTransparentBalanceAccountUUIDReturnValue = verifiedTransparent
        let synchronizer = try await makeSlipstreamSynchronizer(backend: backend, tipFresh: 0)

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertEqual(funds, QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil))
    }

    func testSlipstreamSynchronizerPropagatesATransparentBalanceReadFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        let failure = ZcashError.rustGetVerifiedTransparentBalance(accountUUID, "database failure")
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getTransferVerifiedTransparentBalanceAccountUUIDThrowableError = failure
        let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

        await assertThrows(failure) { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
    }

    func testSlipstreamSynchronizerPropagatesAConditionsFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        let failure = ZcashError.rustQuantumSafeConditions("unknown account")
        backend.quantumSafeConditionsAccountUUIDThrowableError = failure
        let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

        await assertThrows(failure) { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
    }

    // MARK: - One confirmations policy

    /// A transparent coin that meets the shielding confirmations policy but not the transfer policy is not
    /// movable: the move spends under the transfer policy, so listing it would offer an amount the move
    /// cannot take. The shielding-policy read reports the coin, the transfer-policy read does not.
    func testSDKSynchronizerDoesNotListACoinThatOnlyMeetsTheShieldingPolicy() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryReturnValue = walletSummary([accountUUID: balance])
        backend.getVerifiedTransparentBalanceAccountUUIDReturnValue = verifiedTransparent
        backend.getTransferVerifiedTransparentBalanceAccountUUIDReturnValue = 0
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertNil(funds.transparent)
        XCTAssertEqual(backend.getVerifiedTransparentBalanceAccountUUIDCallsCount, 0)
    }

    func testSlipstreamSynchronizerDoesNotListACoinThatOnlyMeetsTheShieldingPolicy() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getVerifiedTransparentBalanceAccountUUIDReturnValue = verifiedTransparent
        backend.getTransferVerifiedTransparentBalanceAccountUUIDReturnValue = 0
        let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertNil(funds.transparent)
        XCTAssertEqual(backend.getVerifiedTransparentBalanceAccountUUIDCallsCount, 0)
    }

    // MARK: - Helpers

    private func assertThrowsNotSupported(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        await assertThrows(ZcashError.quantumSafeNotSupported, file: file, line: line, body)
    }

    private func assertThrows(
        _ expected: ZcashError,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("Expected \(expected.code.rawValue)", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? ZcashError, expected, file: file, line: line)
        }
    }

    /// A fresh tip (`tipFresh == 1`) keeps the engine's summary unmasked, so the spendable values arrive as
    /// they are; a stale one (`0`) masks them.
    private func makeSlipstreamSynchronizer(
        backend: ZcashRustBackendWeldingMock,
        tipFresh: UInt8 = 1
    ) async throws -> SlipstreamSynchronizer {
        let engine = GatedFakeSlipstreamEngine()
        await engine.setNextWalletSummary(walletSummary([accountUUID: balance]))
        await engine.setNextSnapshot(SlipstreamSnapshot.testSyncing(progressPermille: 100, tipFresh: tipFresh))
        return try makeSlipstreamSynchronizer(engine: engine, welding: backend)
    }

    private func makeInitializer(backend: ZcashRustBackendWeldingMock) throws -> Initializer {
        mockContainer.mock(type: ZcashRustBackendWelding.self, isSingleton: true) { _ in backend }
        mockContainer.mock(type: LightWalletService.self, isSingleton: true) { _ in LightWalletServiceMock() }
        mockContainer.mock(type: TransactionRepository.self, isSingleton: true) { _ in TransactionRepositoryMock() }
        mockContainer.mock(type: Logger.self, isSingleton: true) { _ in submissionLifecycleLogger() }

        return Initializer(
            container: mockContainer,
            cacheDbURL: nil,
            fsBlockDbRoot: testTempDirectory,
            generalStorageURL: testGeneralStorageDirectory,
            dataDbURL: try __dataDbURL(),
            torDirURL: try __torDirURL(),
            endpoint: LightWalletEndpointBuilder.default,
            network: ZcashNetworkBuilder.network(for: .testnet),
            spendParamsURL: try __spendParamsURL(),
            outputParamsURL: try __outputParamsURL(),
            saplingParamsSourceURL: SaplingParamsSourceURL.tests,
            isTorEnabled: false,
            isExchangeRateEnabled: false
        )
    }
}
