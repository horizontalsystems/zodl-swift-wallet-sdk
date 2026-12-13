//
//  QuantumSafeAvailabilityTests.swift
//  OfflineTests
//

import Combine
import os
import XCTest
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// Quantum Safe availability is `.available` only when the move is buildable and the three conditions hold.
/// While librustzcash cannot give the post-quantum address and build the move, the switch is off and the
/// answer is `.notSupported` whatever the wallet reports.
final class QuantumSafeAvailabilityTests: ZcashTestCase {
    private let accountUUID = TestsData.mockedAccountUUID

    private let allHold = QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: true, isNetworkSupported: true)

    // MARK: - The gate

    func testAllConditionsAndABuildableMoveAreAvailable() {
        XCTAssertEqual(QuantumSafeGate.availability(conditions: allHold, isMoveBuildable: true), .available)
    }

    func testAllConditionsWithoutABuildableMoveAreNotSupported() {
        XCTAssertEqual(QuantumSafeGate.availability(conditions: allHold, isMoveBuildable: false), .notSupported)
    }

    func testAnyConditionThatFailsIsNotSupported() {
        let failing = [
            QuantumSafeConditions(isSeedAccount: false, isUpgradeActive: true, isNetworkSupported: true),
            QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: false, isNetworkSupported: true),
            QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: true, isNetworkSupported: false)
        ]
        for conditions in failing {
            XCTAssertFalse(conditions.allHold)
            XCTAssertEqual(QuantumSafeGate.availability(conditions: conditions, isMoveBuildable: true), .notSupported)
            XCTAssertEqual(QuantumSafeGate.availability(conditions: conditions, isMoveBuildable: false), .notSupported)
        }
        XCTAssertTrue(allHold.allHold)
    }

    func testNoConditionsAreNotSupported() {
        XCTAssertEqual(QuantumSafeGate.availability(conditions: nil, isMoveBuildable: true), .notSupported)
        XCTAssertEqual(QuantumSafeGate.availability(conditions: nil, isMoveBuildable: false), .notSupported)
    }

    func testTheMoveIsNotBuildableYet() {
        XCTAssertFalse(QuantumSafeGate.isMoveBuildable)
    }

    // MARK: - The synchronizers

    func testSDKSynchronizerStaysNotSupportedWhenAllConditionsHold() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)

        XCTAssertEqual(availability, .notSupported)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSlipstreamSynchronizerStaysNotSupportedWhenAllConditionsHold() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = allHold
        let synchronizer = SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))

        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)

        XCTAssertEqual(availability, .notSupported)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSDKSynchronizerIsNotSupportedWhenTheBackendThrows() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDThrowableError = ZcashError.rustQuantumSafeConditions("unknown account")
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)

        XCTAssertEqual(availability, .notSupported)
    }

    func testSlipstreamSynchronizerIsNotSupportedWhenTheBackendThrows() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDThrowableError = ZcashError.rustQuantumSafeConditions("unknown account")
        let synchronizer = SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))

        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)

        XCTAssertEqual(availability, .notSupported)
    }

    func testTheBackendErrorHasItsCode() {
        XCTAssertEqual(ZcashError.rustQuantumSafeConditions("failed").code.rawValue, "ZRUST0181")
    }

    // MARK: - The conditions

    func testSDKSynchronizerReportsTheBackendConditions() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = mixed
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let conditions = try await synchronizer.quantumSafeConditions(accountUUID: accountUUID)

        XCTAssertEqual(conditions, mixed)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSlipstreamSynchronizerReportsTheBackendConditions() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = mixed
        let synchronizer = SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))

        let conditions = try await synchronizer.quantumSafeConditions(accountUUID: accountUUID)

        XCTAssertEqual(conditions, mixed)
        XCTAssertEqual(backend.quantumSafeConditionsAccountUUIDReceivedAccountUUID, accountUUID)
    }

    func testSDKSynchronizerPropagatesAConditionsFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDThrowableError = ZcashError.rustQuantumSafeConditions("unknown account")
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        do {
            _ = try await synchronizer.quantumSafeConditions(accountUUID: accountUUID)
            XCTFail("Expected the backend error")
        } catch {
            XCTAssertEqual(error as? ZcashError, ZcashError.rustQuantumSafeConditions("unknown account"))
        }
    }

    func testSlipstreamSynchronizerPropagatesAConditionsFailure() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDThrowableError = ZcashError.rustQuantumSafeConditions("unknown account")
        let synchronizer = SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))

        do {
            _ = try await synchronizer.quantumSafeConditions(accountUUID: accountUUID)
            XCTFail("Expected the backend error")
        } catch {
            XCTAssertEqual(error as? ZcashError, ZcashError.rustQuantumSafeConditions("unknown account"))
        }
    }

    func testTheAdaptersReportTheConditions() async throws {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = mixed
        let underlying = SDKSynchronizer(initializer: try makeInitializer(backend: backend))

        let closureResult = await withCheckedContinuation { continuation in
            ClosureSDKSynchronizer(synchronizer: underlying).quantumSafeConditions(accountUUID: accountUUID) {
                continuation.resume(returning: $0)
            }
        }
        XCTAssertEqual(try closureResult.get(), mixed)

        // The Combine adapter publishes through a hot subject, so the mocked synchronizer holds its
        // answer until the publisher is subscribed.
        let gate = ConditionsSubscriptionGate()
        let mock = SynchronizerMock()
        mock.quantumSafeConditionsAccountUUIDClosure = { uuid in
            await gate.wait()
            return try await underlying.quantumSafeConditions(accountUUID: uuid)
        }
        let received = expectation(description: "conditions")
        let values = OSAllocatedUnfairLock(initialState: [QuantumSafeConditions]())
        let cancellable = CombineSDKSynchronizer(synchronizer: mock)
            .quantumSafeConditions(accountUUID: accountUUID)
            .sink(
                receiveCompletion: { _ in received.fulfill() },
                receiveValue: { value in values.withLock { $0.append(value) } }
            )

        await gate.open()
        await fulfillment(of: [received], timeout: 3)
        withExtendedLifetime(cancellable) {}

        XCTAssertEqual(values.withLock { $0 }, [mixed])
    }

    // MARK: - Helpers

    private let mixed = QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: false, isNetworkSupported: true)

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

/// Holds the mocked synchronizer's answer until the publisher under test is subscribed.
private actor ConditionsSubscriptionGate {
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        if isOpen {
            return
        }
        await withCheckedContinuation { waiters.append($0) }
    }

    func open() {
        isOpen = true
        for waiter in waiters {
            waiter.resume()
        }
        waiters = []
    }
}
