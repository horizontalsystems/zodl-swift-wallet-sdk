//
//  QuantumSafeDraftAPITests.swift
//  OfflineTests
//

import Combine
import os
import XCTest
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// The draft Quantum Safe API reports not supported until librustzcash can give the account's
/// post-quantum address and the move: availability is `.notSupported` and the address, move fee,
/// receiver provisioning, propose and submit calls throw `ZcashError.quantumSafeNotSupported`.
/// Movable funds is real and is covered by `QuantumSafeMovableFundsTests`. Checked on both shipped
/// synchronizers, on the closure and Combine adapters over a real synchronizer, and on the protocol
/// defaults.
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
            "Quantum Safe is not supported by this librustzcash revision."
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

    func testSDKSynchronizerReportsNotSupported() async throws {
        let synchronizer = try makeSDKSynchronizer()
        await assertReportsNotSupported(synchronizer)
    }

    func testSlipstreamSynchronizerReportsNotSupported() async throws {
        let synchronizer = try makeSlipstreamSynchronizer()
        await assertReportsNotSupported(synchronizer)
    }

    // MARK: - Closure and Combine adapters

    func testTheClosureAdapterReportsNotSupported() async throws {
        let synchronizer = ClosureSDKSynchronizer(synchronizer: try makeSDKSynchronizer())

        let availability = await withCheckedContinuation { continuation in
            synchronizer.quantumSafeAvailability(accountUUID: accountUUID) { continuation.resume(returning: $0) }
        }
        XCTAssertEqual(availability, .notSupported)

        let address = await withCheckedContinuation { continuation in
            synchronizer.quantumSafeAddress(accountUUID: accountUUID) { continuation.resume(returning: $0) }
        }
        assertFailure(address)

        let fee = await withCheckedContinuation { continuation in
            synchronizer.quantumSafeMoveFee(accountUUID: accountUUID, sources: [.transparent]) { continuation.resume(returning: $0) }
        }
        assertFailure(fee)

        let provisioning = await withCheckedContinuation { continuation in
            synchronizer.provisionQuantumSafeReceivers(accountUUID: accountUUID, seed: WalletSeed(bytes: Array(repeating: 0, count: 32))) {
                continuation.resume(returning: $0)
            }
        }
        XCTAssertNotNil(provisioning)
        XCTAssertEqual(provisioning as? ZcashError, .quantumSafeNotSupported)

        let move = await withCheckedContinuation { continuation in
            synchronizer.proposeQuantumSafeMove(accountUUID: accountUUID, sources: sources) { continuation.resume(returning: $0) }
        }
        assertFailure(move)

        let submission = await withCheckedContinuation { continuation in
            synchronizer.submitQuantumSafeMove(proposal, spendingKey: spendingKey) { continuation.resume(returning: $0) }
        }
        assertFailure(submission)
    }

    /// The Combine adapter publishes through a hot subject, so each publisher is subscribed before
    /// the synchronizer underneath answers. That synchronizer is a real `SDKSynchronizer`, behind a
    /// mock that holds its answers until the gate opens.
    func testTheCombineAdapterReportsNotSupported() async throws {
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
        let failures = expectation(description: "the other five calls fail")
        failures.expectedFulfillmentCount = 5
        let errors = OSAllocatedUnfairLock(uncheckedState: [Error]())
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
                    receiveValue: { _ in XCTFail("Expected ZQSAFE0001") }
                )
            )
        }
        record(synchronizer.quantumSafeAddress(accountUUID: accountUUID))
        record(synchronizer.quantumSafeMoveFee(accountUUID: accountUUID, sources: [.transparent]))
        record(synchronizer.provisionQuantumSafeReceivers(accountUUID: accountUUID, seed: WalletSeed(bytes: Array(repeating: 0, count: 32))))
        record(synchronizer.proposeQuantumSafeMove(accountUUID: accountUUID, sources: sources))
        record(synchronizer.submitQuantumSafeMove(proposal, spendingKey: spendingKey))

        await gate.open()
        await fulfillment(of: [availability, failures], timeout: 3)
        withExtendedLifetime(cancellables) {}

        XCTAssertEqual(availabilities.withLock { $0 }, [.notSupported])
        let received = errors.withLockUnchecked { $0 }
        XCTAssertEqual(received.count, 5)
        XCTAssertTrue(received.allSatisfy { ($0 as? ZcashError) == .quantumSafeNotSupported })
    }

    // MARK: - Protocol defaults

    /// The shipped synchronizers report movable funds, but the protocol default still throws, so a conformer
    /// that implements none of the API reports none of it as supported.
    func testAConformerThatImplementsNoneOfItInheritsNotSupported() async {
        let synchronizer = SynchronizerUsingDefaults()
        await assertReportsNotSupported(synchronizer)
        await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeMovableFunds(accountUUID: self.accountUUID) }
        await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeConditions(accountUUID: self.accountUUID) }
    }

    // MARK: - Helpers

    private func assertReportsNotSupported(_ synchronizer: Synchronizer) async {
        let availability = await synchronizer.quantumSafeAvailability(accountUUID: accountUUID)
        XCTAssertEqual(availability, .notSupported)

        await assertThrowsNotSupported { _ = try await synchronizer.quantumSafeAddress(accountUUID: self.accountUUID) }
        await assertThrowsNotSupported {
            _ = try await synchronizer.quantumSafeMoveFee(accountUUID: self.accountUUID, sources: [.transparent])
        }
        await assertThrowsNotSupported {
            try await synchronizer.provisionQuantumSafeReceivers(accountUUID: self.accountUUID, seed: WalletSeed(bytes: Array(repeating: 0, count: 32)))
        }
        await assertThrowsNotSupported {
            _ = try await synchronizer.proposeQuantumSafeMove(accountUUID: self.accountUUID, sources: self.sources)
        }
        await assertThrowsNotSupported {
            _ = try await synchronizer.submitQuantumSafeMove(self.proposal, spendingKey: self.spendingKey)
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
            XCTFail("Expected ZQSAFE0001", file: file, line: line)
        case let .failure(error):
            XCTAssertEqual(error as? ZcashError, .quantumSafeNotSupported, file: file, line: line)
        }
    }

    private func makeInitializer() throws -> Initializer {
        // The synchronizers read the wallet's conditions; every condition holds, so only the switch keeps the answer `.notSupported`.
        let backend = ZcashRustBackendWeldingMock()
        backend.quantumSafeConditionsAccountUUIDReturnValue = QuantumSafeConditions(
            isSeedAccount: true,
            isUpgradeActive: true,
            isNetworkSupported: true
        )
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

    private func makeSDKSynchronizer() throws -> SDKSynchronizer {
        SDKSynchronizer(initializer: try makeInitializer())
    }

    private func makeSlipstreamSynchronizer() throws -> SlipstreamSynchronizer {
        SlipstreamSynchronizer(initializer: try makeInitializer())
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
