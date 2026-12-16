//
//  QuantumSafeDraftAPITests.swift
//  OfflineTests
//

import Combine
import os
import XCTest
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// The Quantum Safe API on both shipped synchronizers hands availability, receiver provisioning, the
/// post-quantum address, the move fee and the move proposal to the rust backend, mocked here, and the
/// protocol defaults still throw `ZcashError.quantumSafeNotSupported`. Submitting a proposal the SDK did not
/// build throws `ZcashError.quantumSafeMoveProposalNotSubmittable`. The move itself is covered by
/// `QuantumSafeMoveTests` and movable funds by `QuantumSafeMovableFundsTests`. Checked on both shipped
/// synchronizers, on the closure and Combine adapters over a real synchronizer, and on the protocol defaults.
final class QuantumSafeDraftAPITests: ZcashTestCase {
    private let accountUUID = TestsData.mockedAccountUUID
    private let sources: Set<QuantumSafeMoveSource> = [
        .shielded(.orchard, .max),
        .shielded(.sapling, .amount(Zatoshi(5_000))),
        .transparent
    ]

    private var spendingKey: UnifiedSpendingKey {
        UnifiedSpendingKey(network: .testnet, bytes: [UInt8](repeating: 0x01, count: 32))
    }

    private let seed = WalletSeed(bytes: Array(repeating: 0, count: 32))

    /// The address the mocked backend issues.
    private static let backendAddress = QuantumSafeAddress(encoding: "backend-issued-address")

    private var proposal: QuantumSafeMoveProposal {
        QuantumSafeMoveProposal(
            amountsBySource: [.transparent: Zatoshi(10_000)],
            networkFee: Zatoshi(10_000),
            amountReceived: Zatoshi(0)
        )
    }

    // MARK: - Types

    func testTheErrorHasItsCodeAndMessage() {
        XCTAssertEqual(ZcashError.quantumSafeNotSupported.code.rawValue, "ZQSAFE0001")
        XCTAssertEqual(
            ZcashError.quantumSafeNotSupported.message,
            "Quantum Safe is not available for this account or network: the account is not derived from the wallet's seed, the network is mainnet, or NU8 is not active yet."
        )
    }

    func testMoveSourcesAreHashableKeys() {
        let keyed: [QuantumSafeMoveSource: Zatoshi] = [
            .shielded(.orchard, .amount(Zatoshi(1))): Zatoshi(1),
            .shielded(.orchard, .max): Zatoshi(2),
            .transparent: Zatoshi(3)
        ]
        XCTAssertEqual(keyed[.shielded(.orchard, .amount(Zatoshi(1)))], Zatoshi(1))
        XCTAssertEqual(keyed[.shielded(.orchard, .max)], Zatoshi(2))
        XCTAssertNil(keyed[.shielded(.sapling, .max)])
        XCTAssertEqual(keyed[.transparent], Zatoshi(3))
    }

    func testTheAddressIsStringEncoded() {
        let address = QuantumSafeAddress(encoding: "encoded")
        XCTAssertEqual(address.stringEncoded, "encoded")
        XCTAssertEqual(address, QuantumSafeAddress(encoding: "encoded"))
    }

    func testMovableFundsHoldWhatTheyWereGiven() {
        let funds = QuantumSafeMovableFunds(shieldedPools: [.orchard: Zatoshi(3_100_000)], transparent: nil)
        XCTAssertEqual(funds.shieldedPools, [.orchard: Zatoshi(3_100_000)])
        XCTAssertNil(funds.transparent)
        XCTAssertEqual(funds, QuantumSafeMovableFunds(shieldedPools: [.orchard: Zatoshi(3_100_000)], transparent: nil))
    }

    func testNoTransactionIsAQuantumSafeMoveYet() {
        let data = TestsData(networkType: .testnet)
        XCTAssertNil(data.pendingTransactionEntity.quantumSafeMoveValue)
    }

    // MARK: - SDKSynchronizer

    func testSDKSynchronizerReportsAvailable() async throws {
        let synchronizer = try makeSDKSynchronizer()
        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)
        XCTAssertEqual(availability, .available)
    }

    func testSlipstreamSynchronizerReportsAvailable() async throws {
        let synchronizer = try makeSlipstreamSynchronizer()
        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)
        XCTAssertEqual(availability, .available)
    }

    // MARK: - Receiver provisioning

    func testSDKSynchronizerProvisionsReceiversThroughTheBackend() async throws {
        let backend = Self.makeBackend()
        try await assertProvisionsThroughTheBackend(try makeSDKSynchronizer(backend: backend), backend: backend)
    }

    func testSlipstreamSynchronizerProvisionsReceiversThroughTheBackend() async throws {
        let backend = Self.makeBackend()
        try await assertProvisionsThroughTheBackend(try makeSlipstreamSynchronizer(backend: backend), backend: backend)
    }

    func testSDKSynchronizerThrowsTheBackendsRefusalAsItIs() async throws {
        let backend = Self.makeBackend()
        await assertThrowsTheBackendsRefusal(try makeSDKSynchronizer(backend: backend), backend: backend)
    }

    func testSlipstreamSynchronizerThrowsTheBackendsRefusalAsItIs() async throws {
        let backend = Self.makeBackend()
        await assertThrowsTheBackendsRefusal(try makeSlipstreamSynchronizer(backend: backend), backend: backend)
    }

    // MARK: - Post-quantum address

    func testSDKSynchronizerReturnsTheBackendsAddress() async throws {
        let backend = Self.makeBackend()
        try await assertReturnsTheBackendsAddress(try makeSDKSynchronizer(backend: backend), backend: backend)
    }

    func testSlipstreamSynchronizerReturnsTheBackendsAddress() async throws {
        let backend = Self.makeBackend()
        try await assertReturnsTheBackendsAddress(try makeSlipstreamSynchronizer(backend: backend), backend: backend)
    }

    func testSDKSynchronizerThrowsTheBackendsAddressRefusalAsItIs() async throws {
        let backend = Self.makeBackend()
        await assertThrowsTheBackendsAddressRefusal(try makeSDKSynchronizer(backend: backend), backend: backend)
    }

    func testSlipstreamSynchronizerThrowsTheBackendsAddressRefusalAsItIs() async throws {
        let backend = Self.makeBackend()
        await assertThrowsTheBackendsAddressRefusal(try makeSlipstreamSynchronizer(backend: backend), backend: backend)
    }

    // MARK: - Closure and Combine adapters

    func testTheClosureAdapterForwardsTheMove() async throws {
        let synchronizer = ClosureSDKSynchronizer(synchronizer: try makeSDKSynchronizer())

        let availability = await withCheckedContinuation { continuation in
            synchronizer.quantumSafeAvailability(accountUUID: accountUUID) { continuation.resume(returning: $0) }
        }
        XCTAssertEqual(availability, .available)

        let address = await withCheckedContinuation { continuation in
            synchronizer.quantumSafeAddress(accountUUID: accountUUID) { continuation.resume(returning: $0) }
        }
        XCTAssertEqual(try? address.get(), Self.backendAddress, "the mocked backend issues the address")

        let fee = await withCheckedContinuation { continuation in
            synchronizer.quantumSafeMoveFee(accountUUID: accountUUID, sources: [.transparent]) { continuation.resume(returning: $0) }
        }
        XCTAssertEqual(try? fee.get(), Zatoshi(10_000), "the mocked backend prices the move")

        let provisioning = await withCheckedContinuation { continuation in
            synchronizer.provisionQuantumSafeReceivers(accountUUID: accountUUID, seed: seed) {
                continuation.resume(returning: $0)
            }
        }
        XCTAssertNil(provisioning, "the mocked backend stores the receivers")

        let move = await withCheckedContinuation { continuation in
            synchronizer.proposeQuantumSafeMove(accountUUID: accountUUID, sources: sources) { continuation.resume(returning: $0) }
        }
        XCTAssertEqual(try? move.get().networkFee, Zatoshi(10_000), "the mocked backend proposes the move")

        let submission = await withCheckedContinuation { continuation in
            synchronizer.submitQuantumSafeMove(proposal, spendingKey: spendingKey) { continuation.resume(returning: $0) }
        }
        assertFailure(submission)
    }

    /// The Combine adapter publishes through a hot subject, so each publisher is subscribed before
    /// the synchronizer underneath answers. That synchronizer is a real `SDKSynchronizer`, behind a
    /// mock that holds its answers until the gate opens. Receiver provisioning completes and the
    /// address is published, because the mocked backend stores the receivers and issues the address.
    func testTheCombineAdapterForwardsTheMove() async throws {
        let underlying = try makeSDKSynchronizer()
        let gate = SubscriptionGate()
        let mock = SynchronizerMock()
        let accountUUID = self.accountUUID
        mock.quantumSafeAvailabilityAccountUUIDClosure = { uuid in
            await gate.wait()
            return await underlying.quantumSafeAvailability(accountUUID: uuid)
        }
        mock.quantumSafeAddressAccountUUIDClosure = { uuid in
            await gate.wait()
            return try await underlying.quantumSafeAddress(accountUUID: uuid)
        }
        mock.quantumSafeMoveFeeAccountUUIDSourcesClosure = { uuid, sources in
            await gate.wait()
            return try await underlying.quantumSafeMoveFee(accountUUID: uuid, sources: sources)
        }
        mock.provisionQuantumSafeReceiversAccountUUIDSeedClosure = { uuid, seed in
            await gate.wait()
            try await underlying.provisionQuantumSafeReceivers(accountUUID: uuid, seed: seed)
        }
        mock.proposeQuantumSafeMoveAccountUUIDSourcesClosure = { uuid, sources in
            await gate.wait()
            return try await underlying.proposeQuantumSafeMove(accountUUID: uuid, sources: sources)
        }
        mock.submitQuantumSafeMoveSpendingKeyClosure = { proposal, key in
            await gate.wait()
            return try await underlying.submitQuantumSafeMove(proposal, spendingKey: key)
        }
        let synchronizer = CombineSDKSynchronizer(synchronizer: mock)

        let availability = expectation(description: "availability")
        let availabilities = OSAllocatedUnfairLock(initialState: [QuantumSafeAvailability]())
        let failures = expectation(description: "the hand-built proposal is refused")
        let fee = expectation(description: "the fee is published")
        let fees = OSAllocatedUnfairLock(initialState: [Zatoshi]())
        let move = expectation(description: "the proposal is published")
        let moves = OSAllocatedUnfairLock(initialState: [Zatoshi]())
        let errors = OSAllocatedUnfairLock(uncheckedState: [Error]())
        let address = expectation(description: "the address is published")
        let addresses = OSAllocatedUnfairLock(initialState: [QuantumSafeAddress]())
        let addressErrors = OSAllocatedUnfairLock(uncheckedState: [Error]())
        let provisioning = expectation(description: "provisioning completes")
        let provisioningErrors = OSAllocatedUnfairLock(uncheckedState: [Error]())
        var cancellables: [AnyCancellable] = []

        cancellables.append(
            synchronizer.quantumSafeAvailability(accountUUID: accountUUID)
                .sink(receiveCompletion: { _ in availability.fulfill() }, receiveValue: { value in availabilities.withLock { $0.append(value) } })
        )
        func record<Value>(_ publisher: AnyPublisher<Value, Error>) {
            cancellables.append(
                publisher.sink(
                    receiveCompletion: { completion in
                        if case let .failure(error) = completion {
                            errors.withLockUnchecked { $0.append(error) }
                        }
                        failures.fulfill()
                    },
                    receiveValue: { _ in XCTFail("Expected ZQSAFE0002") }
                )
            )
        }
        cancellables.append(
            synchronizer.quantumSafeAddress(accountUUID: accountUUID)
                .sink(
                    receiveCompletion: { completion in
                        if case let .failure(error) = completion {
                            addressErrors.withLockUnchecked { $0.append(error) }
                        }
                        address.fulfill()
                    },
                    receiveValue: { value in addresses.withLock { $0.append(value) } }
                )
        )
        cancellables.append(
            synchronizer.quantumSafeMoveFee(accountUUID: accountUUID, sources: [.transparent])
                .sink(
                    receiveCompletion: { _ in fee.fulfill() },
                    receiveValue: { value in fees.withLock { $0.append(value) } }
                )
        )
        cancellables.append(
            synchronizer.provisionQuantumSafeReceivers(accountUUID: accountUUID, seed: seed)
                .sink(
                    receiveCompletion: { completion in
                        if case let .failure(error) = completion {
                            provisioningErrors.withLockUnchecked { $0.append(error) }
                        }
                        provisioning.fulfill()
                    },
                    receiveValue: { _ in }
                )
        )
        cancellables.append(
            synchronizer.proposeQuantumSafeMove(accountUUID: accountUUID, sources: sources)
                .sink(
                    receiveCompletion: { _ in move.fulfill() },
                    receiveValue: { value in moves.withLock { $0.append(value.networkFee) } }
                )
        )
        record(synchronizer.submitQuantumSafeMove(proposal, spendingKey: spendingKey))

        await gate.open()
        await fulfillment(of: [availability, failures, provisioning, address, fee, move], timeout: 3)
        withExtendedLifetime(cancellables) {}

        XCTAssertEqual(availabilities.withLock { $0 }, [.available])
        XCTAssertEqual(fees.withLock { $0 }, [Zatoshi(10_000)])
        XCTAssertEqual(moves.withLock { $0 }, [Zatoshi(10_000)])
        XCTAssertEqual(addresses.withLock { $0 }, [Self.backendAddress])
        XCTAssertTrue(addressErrors.withLockUnchecked { $0 }.isEmpty, "the address is published without an error")
        let received = errors.withLockUnchecked { $0 }
        XCTAssertEqual(received.count, 1)
        XCTAssertTrue(received.allSatisfy { ($0 as? ZcashError) == .quantumSafeMoveProposalNotSubmittable })
        XCTAssertTrue(provisioningErrors.withLockUnchecked { $0 }.isEmpty, "provisioning finishes without an error")
    }

    // MARK: - Protocol defaults

    /// The shipped synchronizers report movable funds, the conditions and the address, and set up receivers, but the
    /// protocol defaults still throw, so a conformer that implements none of the API reports none of it as supported.
    func testAConformerThatImplementsNoneOfItInheritsNotSupported() async {
        let synchronizer = SynchronizerUsingDefaults()
        await assertReportsNotSupported(synchronizer)
        await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeAddress(accountUUID: self.accountUUID) }
        await assertThrowsNotSupported {
            try await synchronizer.provisionQuantumSafeReceivers(accountUUID: self.accountUUID, seed: self.seed)
        }
        await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
        await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeConditions(accountUUID: self.accountUUID) }
    }

    // MARK: - Helpers

    private func assertReportsNotSupported(_ synchronizer: Synchronizer) async {
        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)
        XCTAssertEqual(availability, .notSupported)

        await assertThrowsNotSupported {
            _ = try await synchronizer.quantumSafeMoveFee(accountUUID: self.accountUUID, sources: [.transparent])
        }
        await assertThrowsNotSupported {
            _ = try await synchronizer.proposeQuantumSafeMove(accountUUID: self.accountUUID, sources: self.sources)
        }
        await assertThrowsNotSupported {
            _ = try await synchronizer.submitQuantumSafeMove(self.proposal, spendingKey: self.spendingKey)
        }
    }

    private func assertProvisionsThroughTheBackend(
        _ synchronizer: Synchronizer,
        backend: ZcashRustBackendWeldingMock,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async throws {
        try await synchronizer.provisionQuantumSafeReceivers(accountUUID: accountUUID, seed: seed)

        XCTAssertEqual(backend.provisionQuantumSafeReceiversAccountUUIDSeedCallsCount, 1, file: file, line: line)
        let received = backend.provisionQuantumSafeReceiversAccountUUIDSeedReceivedArguments
        XCTAssertEqual(received?.accountUUID, accountUUID, file: file, line: line)
        XCTAssertTrue(received?.seed === seed, "the seed is handed on, not copied", file: file, line: line)
    }

    private func assertThrowsTheBackendsRefusal(
        _ synchronizer: Synchronizer,
        backend: ZcashRustBackendWeldingMock,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        backend.provisionQuantumSafeReceiversAccountUUIDSeedThrowableError = ZcashError.rustProvisionQuantumSafeReceiversSeedMismatch
        do {
            try await synchronizer.provisionQuantumSafeReceivers(accountUUID: accountUUID, seed: seed)
            XCTFail("Expected ZRUST0184", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? ZcashError, .rustProvisionQuantumSafeReceiversSeedMismatch, file: file, line: line)
        }
    }

    private func assertReturnsTheBackendsAddress(
        _ synchronizer: Synchronizer,
        backend: ZcashRustBackendWeldingMock,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async throws {
        let address = try await synchronizer.quantumSafeAddress(accountUUID: accountUUID)

        XCTAssertEqual(address, Self.backendAddress, file: file, line: line)
        XCTAssertEqual(backend.quantumSafeAddressAccountUUIDCallsCount, 1, file: file, line: line)
        XCTAssertEqual(backend.quantumSafeAddressAccountUUIDReceivedAccountUUID, accountUUID, file: file, line: line)
    }

    private func assertThrowsTheBackendsAddressRefusal(
        _ synchronizer: Synchronizer,
        backend: ZcashRustBackendWeldingMock,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        backend.quantumSafeAddressAccountUUIDThrowableError = ZcashError.rustQuantumSafeAddressReceiversNotProvisioned
        do {
            _ = try await synchronizer.quantumSafeAddress(accountUUID: accountUUID)
            XCTFail("Expected ZRUST0189", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? ZcashError, .rustQuantumSafeAddressReceiversNotProvisioned, file: file, line: line)
        }
    }

    private func assertThrowsNotSupported(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("Expected ZQSAFE0001", file: file, line: line)
        } catch {
            XCTAssertEqual(error as? ZcashError, .quantumSafeNotSupported, file: file, line: line)
        }
    }

    private func assertFailure<Value>(_ result: Result<Value, Error>, file: StaticString = #filePath, line: UInt = #line) {
        switch result {
        case .success:
            XCTFail("Expected ZQSAFE0002", file: file, line: line)
        case let .failure(error):
            XCTAssertEqual(error as? ZcashError, .quantumSafeMoveProposalNotSubmittable, file: file, line: line)
        }
    }

    /// A rust backend on which every condition holds, on which receiver provisioning succeeds, which issues
    /// `backendAddress`, and which prices the move at 10 000 zatoshis and proposes one that pays that fee.
    private static func makeBackend() -> ZcashRustBackendWeldingMock {
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = QuantumSafeConditions(
            isSeedAccount: true,
            isUpgradeActive: true,
            isNetworkSupported: true
        )
        backend.provisionQuantumSafeReceiversAccountUUIDSeedClosure = { _, _ in }
        backend.quantumSafeAddressAccountUUIDReturnValue = backendAddress
        backend.quantumSafeMoveFeeAccountUUIDSourcesReturnValue = Zatoshi(10_000)
        var proposal = FfiProposal()
        var step = FfiProposalStep()
        step.balance.feeRequired = 10_000
        proposal.steps = [step]
        backend.proposeQuantumSafeMoveAccountUUIDSourcesReturnValue = proposal
        return backend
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

    private func makeSDKSynchronizer(backend: ZcashRustBackendWeldingMock = QuantumSafeDraftAPITests.makeBackend()) throws -> SDKSynchronizer {
        SDKSynchronizer(initializer: try makeInitializer(backend: backend))
    }

    private func makeSlipstreamSynchronizer(backend: ZcashRustBackendWeldingMock = QuantumSafeDraftAPITests.makeBackend()) throws -> SlipstreamSynchronizer {
        SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))
    }
}

/// Holds the mocked synchronizer's answers until every publisher under test is subscribed.
private actor SubscriptionGate {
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
