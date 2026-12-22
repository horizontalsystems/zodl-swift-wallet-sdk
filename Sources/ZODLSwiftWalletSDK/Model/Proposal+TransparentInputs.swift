//
//  Proposal+TransparentInputs.swift
//  ZODLSwiftWalletSDK
//

import Foundation

public extension Proposal {
    /// Whether any transaction in this proposal spends a transparent output the wallet received.
    ///
    /// A shielding proposal always does. A proposal made by `proposeTransfer` or
    /// `proposefulfillingPaymentURI` does only when the account's shielded funds do not cover the
    /// payment and it spends Quantum Safe funds, which are transparent and public on chain: its
    /// transactions are then created only with the wallet's seed.
    ///
    /// Only wallet outputs (`receivedOutput` inputs) are considered, as in `spendsLegacyOrchardFunds`.
    var spendsTransparentFunds: Bool {
        inner.steps.contains { step in
            step.inputs.contains { input in
                guard case .receivedOutput(let output) = input.value else {
                    return false
                }
                return output.valuePool == .transparent
            }
        }
    }

    /// IMPORTANT: for testing only, as `testOnlyFakeProposal(totalFee:spendsLegacyOrchardFunds:)`.
    /// Produces a fake proposal with one transparent input.
    static func testOnlyFakeProposalSpendingTransparent(totalFee: UInt64) -> Self {
        var receivedOutput = FfiReceivedOutput()
        receivedOutput.txid = Data(repeating: 0, count: TxId.byteLength)
        receivedOutput.valuePool = .transparent
        receivedOutput.index = 0
        receivedOutput.value = 0

        var input = FfiProposedInput()
        input.value = FfiProposedInput.OneOf_Value.receivedOutput(receivedOutput)

        var balance = FfiTransactionBalance()
        balance.feeRequired = totalFee

        var step = FfiProposalStep()
        step.inputs = [input]
        step.balance = balance

        var ffiProposal = FfiProposal()
        ffiProposal.steps = [step]
        return Self(inner: ffiProposal)
    }
}
