//
//  ProposalStepDetailsTests.swift
//

import XCTest
@_spi(QuantumSafe)
@testable import ZODLSwiftWalletSDK

final class ProposalStepDetailsTests: XCTestCase {
    private func receivedInput(pool: FfiValuePool, value: UInt64, index: UInt32 = 0) -> FfiProposedInput {
        var output = FfiReceivedOutput()
        output.txid = Data(repeating: 1, count: TxId.byteLength)
        output.valuePool = pool
        output.index = index
        output.value = value

        var input = FfiProposedInput()
        input.value = FfiProposedInput.OneOf_Value.receivedOutput(output)
        return input
    }

    private func priorOutputInput(step: UInt32, payment: UInt32) -> FfiProposedInput {
        var reference = FfiPriorStepOutput()
        reference.stepIndex = step
        reference.paymentIndex = payment

        var input = FfiProposedInput()
        input.value = FfiProposedInput.OneOf_Value.priorStepOutput(reference)
        return input
    }

    private func priorChangeInput(step: UInt32, change: UInt32) -> FfiProposedInput {
        var reference = FfiPriorStepChange()
        reference.stepIndex = step
        reference.changeIndex = change

        var input = FfiProposedInput()
        input.value = FfiProposedInput.OneOf_Value.priorStepChange(reference)
        return input
    }

    private func changeValue(_ value: UInt64, pool: FfiValuePool, ephemeral: Bool = false) -> FfiChangeValue {
        var change = FfiChangeValue()
        change.value = value
        change.valuePool = pool
        change.isEphemeral = ephemeral
        return change
    }

    private func step(
        inputs: [FfiProposedInput],
        fee: UInt64,
        change: [FfiChangeValue],
        payments: Int = 1,
        request: String = ""
    ) -> FfiProposalStep {
        var balance = FfiTransactionBalance()
        balance.feeRequired = fee
        balance.proposedChange = change

        var step = FfiProposalStep()
        step.inputs = inputs
        step.balance = balance
        step.transactionRequest = request
        step.paymentOutputPools = (0..<payments).map { index in
            var pool = FfiPaymentOutputPool()
            pool.paymentIndex = UInt32(index)
            pool.valuePool = .orchard
            return pool
        }
        return step
    }

    private func proposal(_ steps: [FfiProposalStep]) -> Proposal {
        var ffiProposal = FfiProposal()
        ffiProposal.steps = steps
        return Proposal(inner: ffiProposal)
    }

    func testSingleStepTotalsByPoolFeeChangeAndPayment() {
        let details = proposal([
            step(
                inputs: [
                    receivedInput(pool: .orchard, value: 70_000),
                    receivedInput(pool: .sapling, value: 30_000, index: 1)
                ],
                fee: 15_000,
                change: [changeValue(5_000, pool: .orchard)]
            )
        ]).stepDetails

        XCTAssertEqual(details.count, 1)
        XCTAssertEqual(
            details[0].inputTotalsByPool,
            [ProposalStepDetails.Pool.orchard: Zatoshi(70_000), ProposalStepDetails.Pool.sapling: Zatoshi(30_000)]
        )
        XCTAssertEqual(details[0].fee, Zatoshi(15_000))
        XCTAssertEqual(details[0].change, Zatoshi(5_000))
        XCTAssertEqual(details[0].paymentAmount, Zatoshi(80_000))
    }

    func testTransparentAndIronwoodPoolsAreMapped() {
        let details = proposal([
            step(
                inputs: [
                    receivedInput(pool: .transparent, value: 40_000),
                    receivedInput(pool: .ironwood, value: 60_000, index: 1)
                ],
                fee: 10_000,
                change: []
            )
        ]).stepDetails

        XCTAssertEqual(
            details[0].inputTotalsByPool,
            [ProposalStepDetails.Pool.transparent: Zatoshi(40_000), ProposalStepDetails.Pool.ironwood: Zatoshi(60_000)]
        )
        XCTAssertEqual(details[0].paymentAmount, Zatoshi(90_000))
    }

    func testSecondStepSpendingPriorStepOutputHasNoPoolEntryForIt() {
        let proposal = proposal([
            step(inputs: [receivedInput(pool: .orchard, value: 100_000)], fee: 10_000, change: []),
            step(
                inputs: [priorOutputInput(step: 0, payment: 0)],
                fee: 10_000,
                change: [changeValue(5_000, pool: .orchard)]
            )
        ])
        let details = proposal.stepDetails

        XCTAssertEqual(details.count, proposal.transactionCount())
        XCTAssertEqual(details[0].paymentAmount, Zatoshi(90_000))
        XCTAssertEqual(details[1].inputTotalsByPool, [:])
        XCTAssertEqual(details[1].fee, Zatoshi(10_000))
        XCTAssertEqual(details[1].change, Zatoshi(5_000))
        XCTAssertEqual(details[1].paymentAmount, Zatoshi(75_000))
    }

    func testEphemeralChangeIsChangeOfItsStepAndFeedsNextStep() {
        let proposal = proposal([
            step(
                inputs: [receivedInput(pool: .orchard, value: 100_000)],
                fee: 10_000,
                change: [changeValue(30_000, pool: .transparent, ephemeral: true)]
            ),
            step(inputs: [priorChangeInput(step: 0, change: 0)], fee: 10_000, change: [])
        ])
        let details = proposal.stepDetails

        XCTAssertEqual(details[0].change, Zatoshi(30_000))
        XCTAssertEqual(details[0].paymentAmount, Zatoshi(60_000))
        XCTAssertEqual(details[1].inputTotalsByPool, [:])
        XCTAssertEqual(details[1].paymentAmount, Zatoshi(20_000))
    }

    func testStepDetailsCountMatchesTransactionCount() {
        let proposal = proposal([
            step(inputs: [receivedInput(pool: .orchard, value: 50_000)], fee: 10_000, change: []),
            step(inputs: [receivedInput(pool: .sapling, value: 50_000)], fee: 10_000, change: []),
            step(inputs: [receivedInput(pool: .sapling, value: 50_000)], fee: 10_000, change: [])
        ])
        XCTAssertEqual(proposal.stepDetails.count, proposal.transactionCount())
    }

    func testPriorStepOutputIsValuedFromItsPaymentIndexInTheRequest() {
        let details = proposal([
            step(
                inputs: [receivedInput(pool: .orchard, value: 100_000)],
                fee: 10_000,
                change: [],
                payments: 2,
                request: "zcash:?address=u1first&amount=0.0003&address.1=u1second&amount.1=0.0002"
            ),
            step(inputs: [priorOutputInput(step: 0, payment: 1)], fee: 10_000, change: [])
        ]).stepDetails

        XCTAssertEqual(details[0].paymentAmount, Zatoshi(90_000))
        XCTAssertEqual(details[1].paymentAmount, Zatoshi(10_000))
    }

    func testUnreadableRequestFallsBackToSinglePaymentStepAmount() {
        let details = proposal([
            step(inputs: [receivedInput(pool: .orchard, value: 100_000)], fee: 10_000, change: [], request: "not a request"),
            step(inputs: [priorOutputInput(step: 0, payment: 0)], fee: 10_000, change: [])
        ]).stepDetails

        XCTAssertEqual(details[1].paymentAmount, Zatoshi(80_000))
    }

    func testUnreadableRequestOfMultiPaymentStepAddsNothing() {
        let details = proposal([
            step(inputs: [receivedInput(pool: .orchard, value: 100_000)], fee: 10_000, change: [], payments: 2),
            step(inputs: [priorOutputInput(step: 0, payment: 1)], fee: 0, change: [])
        ]).stepDetails

        XCTAssertEqual(details[1].paymentAmount, Zatoshi(0))
    }

    func testAmountReaderValues() {
        let valid: [(String, Int64)] = [
            ("1", 100_000_000),
            ("0.5", 50_000_000),
            ("1.00000001", 100_000_001),
            ("21000000", 2_100_000_000_000_000),
            ("0.00000001", 1)
        ]
        for (text, expected) in valid {
            XCTAssertEqual(ZIP321AmountReader.zatoshi(fromDecimal: text), Zatoshi(expected), text)
        }
        for text in ["1.000000001", "-1", "+1", "", "abc", "1.", ".5", "1e3", "1.2.3", "99999999999999"] {
            XCTAssertNil(ZIP321AmountReader.zatoshi(fromDecimal: text), text)
        }
        let request = "zcash:u1a?amount=0.3&amount.1=0.2&memo=abc"
        XCTAssertEqual(ZIP321AmountReader.amount(inRequest: request, paymentIndex: 0), Zatoshi(30_000_000))
        XCTAssertEqual(ZIP321AmountReader.amount(inRequest: request, paymentIndex: 1), Zatoshi(20_000_000))
        XCTAssertNil(ZIP321AmountReader.amount(inRequest: request, paymentIndex: 2))
    }
}
