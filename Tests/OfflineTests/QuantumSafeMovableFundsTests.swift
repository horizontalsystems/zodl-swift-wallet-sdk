//
//  QuantumSafeMovableFundsTests.swift
//  OfflineTests
//

import XCTest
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

    private var balance: AccountBalance {
        AccountBalance(
            saplingBalance: poolBalance(500_000, pending: 9),
            orchardBalance: .zero,
            ironwoodBalance: poolBalance(700_000),
            unshielded: Zatoshi(300_000)
        )
    }

    private var expectedFunds: QuantumSafeMovableFunds {
        QuantumSafeMovableFunds(
            shieldedPools: [.sapling: Zatoshi(500_000), .ironwood: Zatoshi(700_000)],
            transparent: Zatoshi(300_000)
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

    // MARK: - spendable(in:)

    func testEveryNonZeroSpendablePoolIsListedWithItsSpendableValue() {
        let all = AccountBalance(
            saplingBalance: poolBalance(1, pending: 50),
            orchardBalance: poolBalance(2, pending: 50),
            ironwoodBalance: poolBalance(3, pending: 50),
            unshielded: Zatoshi(4)
        )
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: all),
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
            QuantumSafeMovableFunds.spendable(in: pending),
            QuantumSafeMovableFunds(shieldedPools: [.orchard: Zatoshi(2)], transparent: nil)
        )
    }

    func testNoBalanceHasNothingToMove() {
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: nil),
            QuantumSafeMovableFunds(shieldedPools: [:], transparent: nil)
        )
    }

    func testAZeroBalanceHasNothingToMove() {
        XCTAssertEqual(
            QuantumSafeMovableFunds.spendable(in: .zero),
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

    func testSDKSynchronizerReportsTheSpendableFundsWhenAllConditionsHold() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryReturnValue = walletSummary([accountUUID: balance])
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertEqual(funds, expectedFunds)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSDKSynchronizerReportsNothingForAnAccountWithoutABalance() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        backend.getWalletSummaryReturnValue = walletSummary([:])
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

    // MARK: - SlipstreamSynchronizer

    func testSlipstreamSynchronizerThrowsNotSupportedWhenAnyConditionFails() async throws {
        for conditions in failingConditions {
            let backend = ZcashRustBackendWeldingMock()
            backend.quantumSafeConditionsAccountUUIDReturnValue = conditions
            let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

            await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
        }
    }

    func testSlipstreamSynchronizerReportsTheSpendableFundsWhenAllConditionsHold() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

        let funds = try await synchronizer.quantumSafeMovableFunds(accountUUID: accountUUID)

        XCTAssertEqual(funds, expectedFunds)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSlipstreamSynchronizerPropagatesAConditionsFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        let failure = ZcashError.rustQuantumSafeConditions("unknown account")
        backend.quantumSafeConditionsAccountUUIDThrowableError = failure
        let synchronizer = try await makeSlipstreamSynchronizer(backend: backend)

        await assertThrows(failure) { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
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

    private func makeSlipstreamSynchronizer(backend: ZcashRustBackendWeldingMock) async throws -> SlipstreamSynchronizer {
        let engine = GatedFakeSlipstreamEngine()
        await engine.setNextWalletSummary(walletSummary([accountUUID: balance]))
        // A fresh tip keeps the engine's summary unmasked, so the spendable values arrive as they are.
        await engine.setNextSnapshot(SlipstreamSnapshot.testSyncing(progressPermille: 100, tipFresh: 1))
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
