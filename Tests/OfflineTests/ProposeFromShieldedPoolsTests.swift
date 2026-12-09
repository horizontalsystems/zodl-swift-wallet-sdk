//
//  ProposeFromShieldedPoolsTests.swift
//  OfflineTests
//

import Combine
import XCTest
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// The proposals from chosen pools: `proposeTransfer(...fromShieldedPools:)`,
/// `proposeSendMax(...fromShieldedPools:)` and `proposeTransparentTransfer(...)`.
///
/// Both shipped synchronizers are built over a mocked rust backend, so each test reads exactly what
/// reached the FFI layer: the account, the recipient, the amount or mode, the memo, and the pool
/// bit set the chosen pools name. The closure and Combine adapters are checked against a mocked
/// synchronizer, and the protocol defaults through a conformer that implements none of them.
final class ProposeFromShieldedPoolsTests: ZcashTestCase {
    private let saplingAddress = "zs1vp7kvlqr4n9gpehztr76lcn6skkss9p8keqs3nv8avkdtjrcctrvmk9a7u494kluv756jeee5k0"
    private let transparentAddress = "t1dRJRY7GmyeykJnMH38mdQoaZtFhn1QmGz"

    private var recipient: Recipient {
        Recipient.sapling(SaplingAddress(validatedEncoding: saplingAddress))
    }

    private var transparentRecipient: Recipient {
        Recipient.transparent(TransparentAddress(validatedEncoding: transparentAddress))
    }

    // MARK: - The pool bit set

    func testEachPoolHasTheBitTheRustLayerReads() throws {
        XCTAssertEqual(try Set<ShieldedPool>([.sapling]).ffiPoolBits(), 1 << 0)
        XCTAssertEqual(try Set<ShieldedPool>([.orchard]).ffiPoolBits(), 1 << 1)
        XCTAssertEqual(try Set<ShieldedPool>([.ironwood]).ffiPoolBits(), 1 << 2)
        XCTAssertEqual(try Set(ShieldedPool.allCases).ffiPoolBits(), 0b111)
    }

    func testAnEmptyPoolSetHasNoBitSet() {
        XCTAssertThrowsError(try Set<ShieldedPool>().ffiPoolBits()) { error in
            XCTAssertEqual(error as? ZcashError, .synchronizerNoShieldedPoolSelected)
        }
    }

    // MARK: - Error mapping

    func testASendMaxFromPoolsFailureKeepsTheSendMaxCasesAndOtherwiseItsOwnCase() {
        let wrap = ZcashError.rustProposeSendMaxFromPools
        let unclassified = RedactedRustError(kind: .unclassified, message: "redacted")

        XCTAssertEqual(sendMaxProposalError(for: unclassified, wrap: wrap), .rustProposeSendMaxFromPools(unclassified))
        XCTAssertEqual(
            sendMaxProposalError(for: RedactedRustError(kind: .transparentMemo, message: "redacted"), wrap: wrap),
            .rustProposalTransparentMemo
        )
        XCTAssertEqual(
            sendMaxProposalError(for: RedactedRustError(kind: .noSupportedReceivers, message: "redacted"), wrap: wrap),
            .rustProposalUnsupportedAddress
        )
        XCTAssertEqual(sendMaxProposalError(for: unclassified), .rustProposeSendMaxTransfer(unclassified))
    }

    func testTheNewErrorCodes() {
        let report = RedactedRustError(kind: .builderFailed, message: "redacted")

        XCTAssertEqual(ZcashError.rustProposeTransferFromPools(report).code.rawValue, "ZRUST0177")
        XCTAssertEqual(ZcashError.rustProposeSendMaxFromPools(report).code.rawValue, "ZRUST0178")
        XCTAssertEqual(ZcashError.rustProposeTransparentTransfer(report).code.rawValue, "ZRUST0179")
        XCTAssertEqual(ZcashError.synchronizerNoShieldedPoolSelected.code.rawValue, "ZSYNCO0011")
        XCTAssertNil(ZcashError.synchronizerNoShieldedPoolSelected.detail)
    }

    // MARK: - SDKSynchronizer

    func testProposeTransferFromShieldedPoolsForwardsThePoolBitsAndTheAmount() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let ffiProposal = FfiProposalFixtures.makeFfiProposal(feeRequired: 10_000)
        rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundReturnValue = ffiProposal
        let synchronizer = try makeSDKSynchronizer(rustBackend: rustBackend)
        await synchronizer.updateStatus(.stopped)
        let memo = try Memo(string: "from Orchard and Ironwood")

        let proposal = try await synchronizer.proposeTransfer(
            accountUUID: TestsData.mockedAccountUUID,
            recipient: recipient,
            amount: Zatoshi(12_345),
            memo: memo,
            fromShieldedPools: [.orchard, .ironwood]
        )

        XCTAssertEqual(proposal, Proposal(inner: ffiProposal))
        XCTAssertEqual(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundCallsCount, 1)
        let arguments = try XCTUnwrap(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundReceivedArguments)
        XCTAssertEqual(arguments.accountUUID, TestsData.mockedAccountUUID)
        XCTAssertEqual(arguments.address, recipient.stringEncoded)
        XCTAssertEqual(arguments.value, 12_345)
        XCTAssertEqual(arguments.memo, try memo.asMemoBytes())
        XCTAssertEqual(arguments.pools, 0b110)
        XCTAssertEqual(arguments.sizeBound, .consensus)
    }

    func testProposeSendMaxFromShieldedPoolsForwardsThePoolBitsAndTheMode() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let ffiProposal = FfiProposalFixtures.makeFfiProposal(feeRequired: 10_000)
        rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundReturnValue = ffiProposal
        let synchronizer = try makeSDKSynchronizer(rustBackend: rustBackend)
        await synchronizer.updateStatus(.stopped)

        let proposal = try await synchronizer.proposeSendMax(
            accountUUID: TestsData.mockedAccountUUID,
            recipient: recipient,
            memo: nil,
            mode: .everything,
            fromShieldedPools: [.sapling]
        )

        XCTAssertEqual(proposal, Proposal(inner: ffiProposal))
        XCTAssertEqual(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundCallsCount, 1)
        let arguments = try XCTUnwrap(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundReceivedArguments)
        XCTAssertEqual(arguments.accountUUID, TestsData.mockedAccountUUID)
        XCTAssertEqual(arguments.address, recipient.stringEncoded)
        XCTAssertNil(arguments.memo)
        XCTAssertEqual(arguments.mode, .everything)
        XCTAssertEqual(arguments.pools, 0b001)
        XCTAssertEqual(arguments.sizeBound, .consensus)
    }

    func testProposeTransparentTransferForwardsTheAmount() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let ffiProposal = FfiProposalFixtures.makeFfiProposal(feeRequired: 10_000)
        rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundReturnValue = ffiProposal
        let synchronizer = try makeSDKSynchronizer(rustBackend: rustBackend)
        await synchronizer.updateStatus(.stopped)

        let proposal = try await synchronizer.proposeTransparentTransfer(
            accountUUID: TestsData.mockedAccountUUID,
            recipient: transparentRecipient,
            amount: Zatoshi(54_321),
            memo: nil
        )

        XCTAssertEqual(proposal, Proposal(inner: ffiProposal))
        XCTAssertEqual(rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundCallsCount, 1)
        let arguments = try XCTUnwrap(rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundReceivedArguments)
        XCTAssertEqual(arguments.accountUUID, TestsData.mockedAccountUUID)
        XCTAssertEqual(arguments.address, transparentRecipient.stringEncoded)
        XCTAssertEqual(arguments.value, 54_321)
        XCTAssertNil(arguments.memo)
        XCTAssertEqual(arguments.sizeBound, .consensus)
    }

    func testAnEmptyPoolSetThrowsBeforeReachingTheBackend() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let ffiProposal = FfiProposalFixtures.makeFfiProposal(feeRequired: 10_000)
        rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundReturnValue = ffiProposal
        rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundReturnValue = ffiProposal
        let synchronizer = try makeSDKSynchronizer(rustBackend: rustBackend)
        await synchronizer.updateStatus(.stopped)

        await assertThrowsNoShieldedPoolSelected {
            _ = try await synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil,
                fromShieldedPools: []
            )
        }
        await assertThrowsNoShieldedPoolSelected {
            _ = try await synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                memo: nil,
                mode: .maxSpendable,
                fromShieldedPools: []
            )
        }

        XCTAssertEqual(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundCallsCount, 0)
    }

    func testAMemoToATransparentRecipientThrowsBeforeReachingTheBackend() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let synchronizer = try makeSDKSynchronizer(rustBackend: rustBackend)
        await synchronizer.updateStatus(.stopped)
        let memo = try Memo(string: "not allowed")

        await assertThrows(.synchronizerSendMemoToTransparentAddress) {
            _ = try await synchronizer.proposeTransparentTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.transparentRecipient,
                amount: Zatoshi(1_000),
                memo: memo
            )
        }
        await assertThrows(.synchronizerSendMemoToTransparentAddress) {
            _ = try await synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.transparentRecipient,
                amount: Zatoshi(1_000),
                memo: memo,
                fromShieldedPools: [.orchard]
            )
        }
        await assertThrows(.synchronizerSendMemoToTransparentAddress) {
            _ = try await synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.transparentRecipient,
                memo: memo,
                mode: .maxSpendable,
                fromShieldedPools: [.orchard]
            )
        }

        XCTAssertEqual(rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundCallsCount, 0)
    }

    func testAnUnpreparedSynchronizerThrowsBeforeReachingTheBackend() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let synchronizer = try makeSDKSynchronizer(rustBackend: rustBackend)
        // The status is left at its initial `.unprepared`.

        await assertThrows(.synchronizerNotPrepared) {
            _ = try await synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil,
                fromShieldedPools: [.orchard]
            )
        }
        await assertThrows(.synchronizerNotPrepared) {
            _ = try await synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                memo: nil,
                mode: .maxSpendable,
                fromShieldedPools: [.orchard]
            )
        }
        await assertThrows(.synchronizerNotPrepared) {
            _ = try await synchronizer.proposeTransparentTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil
            )
        }

        XCTAssertEqual(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundCallsCount, 0)
    }

    // MARK: - SlipstreamSynchronizer

    func testSlipstreamForwardsThePoolBitsAndTheAmount() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let ffiProposal = FfiProposalFixtures.makeFfiProposal(feeRequired: 10_000)
        rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundReturnValue = ffiProposal
        rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundReturnValue = ffiProposal
        rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundReturnValue = ffiProposal
        let synchronizer = try makeSlipstreamSynchronizer(rustBackend: rustBackend)
        await synchronizer.setInternalSyncStatusForTesting(.disconnected)

        let transfer = try await synchronizer.proposeTransfer(
            accountUUID: TestsData.mockedAccountUUID,
            recipient: recipient,
            amount: Zatoshi(2_000),
            memo: nil,
            fromShieldedPools: [.sapling, .ironwood]
        )
        let sendMax = try await synchronizer.proposeSendMax(
            accountUUID: TestsData.mockedAccountUUID,
            recipient: recipient,
            memo: nil,
            mode: .maxSpendable,
            fromShieldedPools: [.orchard]
        )
        let transparent = try await synchronizer.proposeTransparentTransfer(
            accountUUID: TestsData.mockedAccountUUID,
            recipient: recipient,
            amount: Zatoshi(3_000),
            memo: nil
        )

        XCTAssertEqual(transfer, Proposal(inner: ffiProposal))
        XCTAssertEqual(sendMax, Proposal(inner: ffiProposal))
        XCTAssertEqual(transparent, Proposal(inner: ffiProposal))
        let transferArguments = try XCTUnwrap(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundReceivedArguments)
        XCTAssertEqual(transferArguments.value, 2_000)
        XCTAssertEqual(transferArguments.pools, 0b101)
        let sendMaxArguments = try XCTUnwrap(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundReceivedArguments)
        XCTAssertEqual(sendMaxArguments.mode, .maxSpendable)
        XCTAssertEqual(sendMaxArguments.pools, 0b010)
        let transparentArguments = try XCTUnwrap(rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundReceivedArguments)
        XCTAssertEqual(transparentArguments.value, 3_000)
    }

    func testSlipstreamThrowsForAnEmptyPoolSetBeforeReachingTheBackend() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let synchronizer = try makeSlipstreamSynchronizer(rustBackend: rustBackend)
        await synchronizer.setInternalSyncStatusForTesting(.disconnected)

        await assertThrowsNoShieldedPoolSelected {
            _ = try await synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil,
                fromShieldedPools: []
            )
        }
        await assertThrowsNoShieldedPoolSelected {
            _ = try await synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                memo: nil,
                mode: .maxSpendable,
                fromShieldedPools: []
            )
        }

        XCTAssertEqual(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundCallsCount, 0)
    }

    func testAnUnpreparedSlipstreamSynchronizerThrowsBeforeReachingTheBackend() async throws {
        let rustBackend = ZcashRustBackendWeldingMock()
        let synchronizer = try makeSlipstreamSynchronizer(rustBackend: rustBackend)

        await assertThrows(.synchronizerNotPrepared) {
            _ = try await synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil,
                fromShieldedPools: [.orchard]
            )
        }
        await assertThrows(.synchronizerNotPrepared) {
            _ = try await synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                memo: nil,
                mode: .maxSpendable,
                fromShieldedPools: [.orchard]
            )
        }
        await assertThrows(.synchronizerNotPrepared) {
            _ = try await synchronizer.proposeTransparentTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil
            )
        }

        XCTAssertEqual(rustBackend.proposeTransferFromPoolsAccountUUIDToValueMemoPoolsSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeSendMaxFromPoolsAccountUUIDToMemoModePoolsSizeBoundCallsCount, 0)
        XCTAssertEqual(rustBackend.proposeTransparentTransferAccountUUIDToValueMemoSizeBoundCallsCount, 0)
    }

    // MARK: - Through the real rust backend

    /// The pool bit set reaches `libzcashlc` in its own argument: an unknown bit comes back as
    /// "unknown pool", which the rust layer decides before it opens the wallet. Were the bits and
    /// the network id swapped at the call site, the rust layer would read the testnet id, 0, as the
    /// pool set and answer "no shielded pool selected" instead.
    func testTheRustLayerRefusesAnUnknownPoolBit() async throws {
        let rustBackend = ZcashRustBackend.makeForTests(
            dbData: testTempDirectory.appendingPathComponent("pool-selection-data.db"),
            fsBlockDbRoot: testTempDirectory,
            networkType: .testnet
        )
        let unknownPoolBit: UInt32 = 1 << 3
        let unknownPool = RedactedRustError(kind: .noteSelectionFailed, message: "unknown pool")

        await assertThrows(.rustProposeTransferFromPools(unknownPool)) {
            _ = try await rustBackend.proposeTransferFromPools(
                accountUUID: TestsData.mockedAccountUUID,
                to: self.saplingAddress,
                value: 1_000,
                memo: nil,
                pools: unknownPoolBit,
                sizeBound: .consensus
            )
        }
        await assertThrows(.rustProposeSendMaxFromPools(unknownPool)) {
            _ = try await rustBackend.proposeSendMaxFromPools(
                accountUUID: TestsData.mockedAccountUUID,
                to: self.saplingAddress,
                memo: nil,
                mode: .maxSpendable,
                pools: unknownPoolBit,
                sizeBound: .consensus
            )
        }
    }

    /// `proposeTransparentTransfer` calls its own C function and reports through its own case: a
    /// negative amount is refused by the rust layer before any funds are selected.
    func testTheRustLayerRefusesANegativeTransparentTransfer() async throws {
        let rustBackend = ZcashRustBackend.makeForTests(
            dbData: testTempDirectory.appendingPathComponent("pool-selection-data.db"),
            fsBlockDbRoot: testTempDirectory,
            networkType: .testnet
        )
        _ = try await rustBackend.initDataDb(seed: nil)
        let invalidAmount = RedactedRustError(
            kind: .invalidAmount,
            message: "the requested amount is negative or out of range"
        )

        await assertThrows(.rustProposeTransparentTransfer(invalidAmount)) {
            _ = try await rustBackend.proposeTransparentTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                to: self.transparentAddress,
                value: -1,
                memo: nil,
                sizeBound: .consensus
            )
        }
    }

    // MARK: - Closure and Combine adapters

    func testTheClosureAdapterForwardsThePools() async throws {
        let synchronizerMock = SynchronizerMock()
        let proposal = Proposal(inner: FfiProposalFixtures.makeFfiProposal(feeRequired: 10_000))
        synchronizerMock.proposeTransferAccountUUIDRecipientAmountMemoFromShieldedPoolsReturnValue = proposal
        synchronizerMock.proposeSendMaxAccountUUIDRecipientMemoModeFromShieldedPoolsReturnValue = proposal
        synchronizerMock.proposeTransparentTransferAccountUUIDRecipientAmountMemoReturnValue = proposal
        let synchronizer = ClosureSDKSynchronizer(synchronizer: synchronizerMock)

        let transfer = await withCheckedContinuation { continuation in
            synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: recipient,
                amount: Zatoshi(1_000),
                memo: nil,
                fromShieldedPools: [.orchard]
            ) { continuation.resume(returning: $0) }
        }
        let sendMax = await withCheckedContinuation { continuation in
            synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: recipient,
                memo: nil,
                mode: .everything,
                fromShieldedPools: [.sapling, .ironwood]
            ) { continuation.resume(returning: $0) }
        }
        let transparent = await withCheckedContinuation { continuation in
            synchronizer.proposeTransparentTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: recipient,
                amount: Zatoshi(2_000),
                memo: nil
            ) { continuation.resume(returning: $0) }
        }

        XCTAssertEqual(try transfer.get(), proposal)
        XCTAssertEqual(try sendMax.get(), proposal)
        XCTAssertEqual(try transparent.get(), proposal)
        XCTAssertEqual(synchronizerMock.proposeTransferAccountUUIDRecipientAmountMemoFromShieldedPoolsReceivedArguments?.pools, [.orchard])
        XCTAssertEqual(synchronizerMock.proposeSendMaxAccountUUIDRecipientMemoModeFromShieldedPoolsReceivedArguments?.pools, [.sapling, .ironwood])
        XCTAssertEqual(synchronizerMock.proposeTransparentTransferAccountUUIDRecipientAmountMemoReceivedArguments?.amount, Zatoshi(2_000))
    }

    func testTheCombineAdapterForwardsThePools() async throws {
        let synchronizerMock = SynchronizerMock()
        let proposal = Proposal(inner: FfiProposalFixtures.makeFfiProposal(feeRequired: 10_000))
        // The adapter emits from a task, so each answer waits for the gate until all three
        // publishers are subscribed; otherwise a value could be sent before its subscriber exists.
        let gate = SubscriptionGate()
        synchronizerMock.proposeTransferAccountUUIDRecipientAmountMemoFromShieldedPoolsClosure = { _, _, _, _, _ in
            await gate.wait()
            return proposal
        }
        synchronizerMock.proposeSendMaxAccountUUIDRecipientMemoModeFromShieldedPoolsClosure = { _, _, _, _, _ in
            await gate.wait()
            return proposal
        }
        synchronizerMock.proposeTransparentTransferAccountUUIDRecipientAmountMemoClosure = { _, _, _, _ in
            await gate.wait()
            return proposal
        }
        let synchronizer = CombineSDKSynchronizer(synchronizer: synchronizerMock)
        let received = expectation(description: "each proposal is forwarded")
        received.expectedFulfillmentCount = 3
        let completion: (Subscribers.Completion<Error>) -> Void = { completion in
            if case let .failure(error) = completion {
                XCTFail("Unexpected failure: \(error)")
            }
        }
        let value: (Proposal) -> Void = { value in
            XCTAssertEqual(value, proposal)
            received.fulfill()
        }

        let publishers = [
            synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: recipient,
                amount: Zatoshi(1_000),
                memo: nil,
                fromShieldedPools: [.ironwood]
            ),
            synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: recipient,
                memo: nil,
                mode: .maxSpendable,
                fromShieldedPools: [.orchard, .sapling]
            ),
            synchronizer.proposeTransparentTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: recipient,
                amount: Zatoshi(3_000),
                memo: nil
            )
        ]
        let subscriptions = publishers.map { $0.sink(receiveCompletion: completion, receiveValue: value) }
        await gate.open()
        await fulfillment(of: [received], timeout: 3)
        withExtendedLifetime(subscriptions) {}

        XCTAssertEqual(synchronizerMock.proposeTransferAccountUUIDRecipientAmountMemoFromShieldedPoolsReceivedArguments?.pools, [.ironwood])
        XCTAssertEqual(synchronizerMock.proposeSendMaxAccountUUIDRecipientMemoModeFromShieldedPoolsReceivedArguments?.pools, [.orchard, .sapling])
        XCTAssertEqual(synchronizerMock.proposeTransparentTransferAccountUUIDRecipientAmountMemoReceivedArguments?.amount, Zatoshi(3_000))
    }

    // MARK: - Protocol defaults

    /// A conformer that implements none of the three proposals refuses them rather than proposing
    /// from pools the caller did not choose.
    func testAConformerWithoutTheProposalsRefusesThem() async throws {
        let synchronizer = SynchronizerUsingDefaults()

        await assertThrowsUnimplemented {
            _ = try await synchronizer.proposeTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil,
                fromShieldedPools: [.orchard]
            )
        }
        await assertThrowsUnimplemented {
            _ = try await synchronizer.proposeSendMax(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                memo: nil,
                mode: .maxSpendable,
                fromShieldedPools: [.orchard]
            )
        }
        await assertThrowsUnimplemented {
            _ = try await synchronizer.proposeTransparentTransfer(
                accountUUID: TestsData.mockedAccountUUID,
                recipient: self.recipient,
                amount: Zatoshi(1_000),
                memo: nil
            )
        }
    }

    // MARK: - Helpers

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

    private func assertThrowsNoShieldedPoolSelected(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        await assertThrows(.synchronizerNoShieldedPoolSelected, file: file, line: line, body)
    }

    private func assertThrowsUnimplemented(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("Expected the default implementation to throw", file: file, line: line)
        } catch {
            XCTAssertTrue(error is PoolSelectionUnimplemented, "\(type(of: error))", file: file, line: line)
        }
    }

    private func makeInitializer(rustBackend: ZcashRustBackendWelding) throws -> Initializer {
        mockContainer.mock(type: ZcashRustBackendWelding.self, isSingleton: true) { _ in rustBackend }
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

    private func makeSDKSynchronizer(rustBackend: ZcashRustBackendWelding) throws -> SDKSynchronizer {
        SDKSynchronizer(initializer: try makeInitializer(rustBackend: rustBackend))
    }

    private func makeSlipstreamSynchronizer(rustBackend: ZcashRustBackendWelding) throws -> SlipstreamSynchronizer {
        SlipstreamSynchronizer(initializer: try makeInitializer(rustBackend: rustBackend))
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
