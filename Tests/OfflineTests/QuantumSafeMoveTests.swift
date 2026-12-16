//
//  QuantumSafeMoveTests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// Building and submitting the move to Quantum Safe: the synchronizers forward the sources to the backend, build
/// the proposal the user confirms from what the backend proposed, and submit only a proposal the SDK built.
final class QuantumSafeMoveTests: ZcashTestCase {
    private let accountUUID = TestsData.mockedAccountUUID
    private let sources: Set<QuantumSafeMoveSource> = [
        .shielded(.orchard, .max),
        .shielded(.sapling, .amount(Zatoshi(5_000))),
        .transparent
    ]
    private var spendingKey: UnifiedSpendingKey {
        UnifiedSpendingKey(network: .testnet, bytes: [UInt8](repeating: 0x01, count: 32))
    }

    // MARK: - Forwarding

    func testSDKSynchronizerForwardsTheSourcesOfTheFee() async throws {
        let backend = Self.makeBackend()
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))
        try await assertFeeForwardsSources(synchronizer, backend: backend)
    }

    func testSlipstreamSynchronizerForwardsTheSourcesOfTheFee() async throws {
        let backend = Self.makeBackend()
        let synchronizer = SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))
        try await assertFeeForwardsSources(synchronizer, backend: backend)
    }

    func testSDKSynchronizerForwardsTheSourcesOfTheProposal() async throws {
        let backend = Self.makeBackend()
        let synchronizer = SDKSynchronizer(initializer: try makeInitializer(backend: backend))
        try await assertProposeForwardsSources(synchronizer, backend: backend)
    }

    func testSlipstreamSynchronizerForwardsTheSourcesOfTheProposal() async throws {
        let backend = Self.makeBackend()
        let synchronizer = SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))
        try await assertProposeForwardsSources(synchronizer, backend: backend)
    }

    // MARK: - Submitting

    func testSubmittingAHandBuiltMoveProposalThrows() async throws {
        let backend = Self.makeBackend()
        let handBuilt = QuantumSafeMoveProposal(
            amountsBySource: [.transparent: Zatoshi(20_000)],
            networkFee: Zatoshi(10_000),
            amountReceived: Zatoshi(10_000)
        )
        let sdk = SDKSynchronizer(initializer: try makeInitializer(backend: backend))
        let slipstream = SlipstreamSynchronizer(initializer: try makeInitializer(backend: backend))

        for synchronizer in [sdk as Synchronizer, slipstream as Synchronizer] {
            do {
                _ = try await synchronizer.submitQuantumSafeMove(handBuilt, spendingKey: spendingKey)
                XCTFail("Expected ZQSAFE0002")
            } catch {
                XCTAssertEqual(error as? ZcashError, .quantumSafeMoveProposalNotSubmittable)
            }
        }
        XCTAssertEqual(backend.createProposedTransactionsProposalUskOvkPolicySizeBoundSeedCallsCount, 0)
    }

    func testTheNotSubmittableErrorHasItsCodeAndMessage() {
        XCTAssertEqual(ZcashError.quantumSafeMoveProposalNotSubmittable.code.rawValue, "ZQSAFE0002")
        XCTAssertEqual(ZcashError.quantumSafeMoveDuplicateSource.code.rawValue, "ZQSAFE0003")
        XCTAssertEqual(ZcashError.quantumSafeMoveInvalidAmount.code.rawValue, "ZQSAFE0004")
    }

    // MARK: - The proposal

    func testTheProposalIsReadFromTheStepOfTheBackendsProposal() throws {
        let ffi = Self.moveProposal(
            inputs: [(.orchard, 30_000), (.orchard, 20_000), (.sapling, 7_000), (.transparent, 4_000)],
            fee: 11_000,
            change: [(.ironwood, 2_000)]
        )

        let move = QuantumSafeMoveProposal(proposal: Proposal(inner: ffi), sources: sources)

        XCTAssertEqual(move.amountsBySource[.shielded(.orchard, .max)], Zatoshi(50_000))
        XCTAssertEqual(move.amountsBySource[.shielded(.sapling, .amount(Zatoshi(5_000)))], Zatoshi(7_000))
        XCTAssertEqual(move.amountsBySource[.transparent], Zatoshi(4_000))
        XCTAssertEqual(move.amountsBySource.count, 3)
        XCTAssertEqual(move.networkFee, Zatoshi(11_000))
        XCTAssertEqual(move.amountReceived, Zatoshi(48_000))
        XCTAssertNotNil(move.proposal)
    }

    func testAProposalIsPartOfTheEquality() {
        let first = Proposal(inner: Self.moveProposal(inputs: [(.orchard, 30_000)], fee: 10_000, change: []))
        let second = Proposal(inner: Self.moveProposal(inputs: [(.orchard, 31_000)], fee: 10_000, change: []))
        let amounts: [QuantumSafeMoveSource: Zatoshi] = [.transparent: Zatoshi(1)]
        func move(_ proposal: Proposal?) -> QuantumSafeMoveProposal {
            QuantumSafeMoveProposal(
                amountsBySource: amounts,
                networkFee: Zatoshi(1),
                amountReceived: Zatoshi(0),
                proposal: proposal
            )
        }

        XCTAssertEqual(move(first), move(first))
        XCTAssertNotEqual(move(first), move(second))
        XCTAssertNotEqual(move(first), move(nil))
        XCTAssertEqual(
            move(nil),
            QuantumSafeMoveProposal(amountsBySource: amounts, networkFee: Zatoshi(1), amountReceived: Zatoshi(0))
        )
    }

    // MARK: - The sources at the FFI boundary

    func testTheSourcesAreMappedToTheFFIStruct() throws {
        let ffi = try quantumSafeMoveFFISources(from: sources)

        XCTAssertEqual(ffi.sapling_kind, QuantumSafeSourceKind.exact)
        XCTAssertEqual(ffi.sapling_value, 5_000)
        XCTAssertEqual(ffi.orchard_kind, QuantumSafeSourceKind.max)
        XCTAssertEqual(ffi.ironwood_kind, QuantumSafeSourceKind.none)
        XCTAssertTrue(ffi.transparent)

        let none = try quantumSafeMoveFFISources(from: [.shielded(.ironwood, .amount(Zatoshi(9)))])
        XCTAssertEqual(none.sapling_kind, QuantumSafeSourceKind.none)
        XCTAssertEqual(none.orchard_kind, QuantumSafeSourceKind.none)
        XCTAssertEqual(none.ironwood_kind, QuantumSafeSourceKind.exact)
        XCTAssertEqual(none.ironwood_value, 9)
        XCTAssertFalse(none.transparent)
    }

    func testTwoSourcesOfOnePoolAreRefused() {
        XCTAssertThrowsError(
            try quantumSafeMoveFFISources(from: [.shielded(.orchard, .max), .shielded(.orchard, .amount(Zatoshi(1)))])
        ) { error in
            XCTAssertEqual(error as? ZcashError, .quantumSafeMoveDuplicateSource)
        }
    }

    func testANegativeExactAmountIsRefused() {
        XCTAssertThrowsError(try quantumSafeMoveFFISources(from: [.shielded(.orchard, .amount(Zatoshi(-1)))])) { error in
            XCTAssertEqual(error as? ZcashError, .quantumSafeMoveInvalidAmount)
        }
    }

    // MARK: - The errors

    func testEachNewKindIsItsOwnError() {
        let cases: [(kind: RustErrorKind, error: ZcashError, code: String)] = [
            (.pqTransferNoReceiver, .rustQuantumSafeMoveNoReceiver, "ZRUST0194"),
            (.pqTransferNoIronwoodReceiver, .rustQuantumSafeMoveNoIronwoodReceiver, "ZRUST0195"),
            (.pqPaymentBelowDustThreshold, .rustQuantumSafeMovePaymentBelowDustThreshold, "ZRUST0196"),
            (.pqTransferInsufficientSource, .rustQuantumSafeMoveInsufficientSource, "ZRUST0197"),
            (.pqTransferExactLegacyUnsupported, .rustQuantumSafeMoveExactLegacyUnsupported, "ZRUST0198"),
            (.shieldingIncomplete, .rustQuantumSafeMoveShieldingIncomplete, "ZRUST0199"),
            (.incompatibleTxVersion, .rustQuantumSafeMoveIncompatibleTxVersion, "ZRUST0200")
        ]
        for (kind, expected, code) in cases {
            let error = quantumSafeMoveError(for: RedactedRustError(kind: kind, message: "m"))
            XCTAssertEqual(error, expected, "kind \(kind.rawValue)")
            XCTAssertEqual(error.code.rawValue, code)
        }
    }

    func testTheKindsHaveTheirFFIValues() {
        XCTAssertEqual(RustErrorKind(ffiValue: 30), .pqTransferNoReceiver)
        XCTAssertEqual(RustErrorKind(ffiValue: 31), .pqTransferNoIronwoodReceiver)
        XCTAssertEqual(RustErrorKind(ffiValue: 32), .pqPaymentBelowDustThreshold)
        XCTAssertEqual(RustErrorKind(ffiValue: 33), .pqTransferInsufficientSource)
        XCTAssertEqual(RustErrorKind(ffiValue: 34), .pqTransferExactLegacyUnsupported)
        XCTAssertEqual(RustErrorKind(ffiValue: 35), .shieldingIncomplete)
        XCTAssertEqual(RustErrorKind(ffiValue: 36), .incompatibleTxVersion)
    }

    func testTheCommonProposalFailuresKeepTheirCases() {
        XCTAssertEqual(
            quantumSafeMoveError(for: RedactedRustError(kind: .scanRequired, message: "m")),
            .rustProposalScanRequired
        )
        XCTAssertEqual(
            quantumSafeMoveError(
                for: RedactedRustError(kind: .insufficientFunds, message: "m", available: Zatoshi(1), required: Zatoshi(2))
            ),
            .rustProposalInsufficientFunds(Zatoshi(1), Zatoshi(2))
        )
    }

    func testAnyOtherFailureKeepsItsRedactedMessage() {
        let error = quantumSafeMoveError(for: RedactedRustError(kind: .unclassified, message: "m"))
        XCTAssertEqual(error, .rustQuantumSafeMove("m"))
        XCTAssertEqual(error.code.rawValue, "ZRUST0201")
    }

    // MARK: - Helpers

    private func assertFeeForwardsSources(_ synchronizer: Synchronizer, backend: ZcashRustBackendWeldingMock) async throws {
        backend.quantumSafeMoveFeeAccountUUIDSourcesReturnValue = Zatoshi(15_000)

        let fee = try await synchronizer.quantumSafeMoveFee(accountUUID: accountUUID, sources: sources)

        XCTAssertEqual(fee, Zatoshi(15_000))
        XCTAssertEqual(backend.quantumSafeMoveFeeAccountUUIDSourcesCallsCount, 1)
        XCTAssertEqual(backend.quantumSafeMoveFeeAccountUUIDSourcesReceivedArguments?.accountUUID, accountUUID)
        XCTAssertEqual(backend.quantumSafeMoveFeeAccountUUIDSourcesReceivedArguments?.sources, sources)
    }

    private func assertProposeForwardsSources(_ synchronizer: Synchronizer, backend: ZcashRustBackendWeldingMock) async throws {
        backend.proposeQuantumSafeMoveAccountUUIDSourcesReturnValue = Self.moveProposal(
            inputs: [(.orchard, 30_000)],
            fee: 10_000,
            change: []
        )

        let move = try await synchronizer.proposeQuantumSafeMove(accountUUID: accountUUID, sources: sources)

        XCTAssertEqual(backend.proposeQuantumSafeMoveAccountUUIDSourcesCallsCount, 1)
        XCTAssertEqual(backend.proposeQuantumSafeMoveAccountUUIDSourcesReceivedArguments?.accountUUID, accountUUID)
        XCTAssertEqual(backend.proposeQuantumSafeMoveAccountUUIDSourcesReceivedArguments?.sources, sources)
        XCTAssertEqual(move.networkFee, Zatoshi(10_000))
        XCTAssertEqual(move.amountReceived, Zatoshi(20_000))
        XCTAssertNotNil(move.proposal)
    }

    private static func moveProposal(
        inputs: [(pool: FfiValuePool, value: UInt64)],
        fee: UInt64,
        change: [(pool: FfiValuePool, value: UInt64)]
    ) -> FfiProposal {
        var step = FfiProposalStep()
        step.inputs = inputs.enumerated().map { index, input in
            var output = FfiReceivedOutput()
            output.txid = Data(repeating: 0, count: TxId.byteLength)
            output.valuePool = input.pool
            output.index = UInt32(index)
            output.value = input.value
            var proposed = FfiProposedInput()
            proposed.value = FfiProposedInput.OneOf_Value.receivedOutput(output)
            return proposed
        }
        step.balance.feeRequired = fee
        step.balance.proposedChange = change.map { entry in
            var value = FfiChangeValue()
            value.valuePool = entry.pool
            value.value = entry.value
            return value
        }
        var proposal = FfiProposal()
        proposal.steps = [step]
        return proposal
    }

    private static func makeBackend() -> ZcashRustBackendWeldingMock {
        ZcashRustBackendWeldingMock()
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
