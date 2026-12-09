//
//  ProposalStepDetails.swift
//

import Foundation

/// What one transaction of a `Proposal` takes in, pays, and keeps.
@_spi(QuantumSafe)
public struct ProposalStepDetails: Equatable, Sendable {
    /// The value pools a step can draw wallet funds from.
    public enum Pool: Hashable, Sendable {
        case transparent
        case sapling
        case orchard
        case ironwood
    }

    /// The wallet funds the step spends, by pool. Inputs that are an earlier step's own output or
    /// change have no entry: they were counted when the earlier step took them from the wallet.
    public let inputTotalsByPool: [Pool: Zatoshi]
    /// What the step pays to its recipients.
    public let paymentAmount: Zatoshi
    /// The fee the step pays.
    public let fee: Zatoshi
    /// The value the step returns to the wallet as change, ephemeral change included.
    public let change: Zatoshi
}

@_spi(QuantumSafe)
public extension Proposal {
    /// One entry per transaction of the proposal, in step order: `stepDetails.count` equals
    /// `transactionCount()`.
    ///
    /// A step's `paymentAmount` follows from the balance identity: everything the step spends
    /// (wallet inputs plus the value of earlier-step outputs it re-spends) minus its fee and all
    /// of its change. An input that re-spends an earlier step's payment is valued like
    /// librustzcash values it: at the amount of that payment in the earlier step's ZIP 321
    /// request (`amount` for payment index 0, `amount.<n>` for index n). If that amount cannot be
    /// read, the earlier step's whole `paymentAmount` is used when that step has exactly one
    /// payment output (then it is exact); otherwise the input adds nothing. An input that
    /// re-spends an earlier step's change is valued at that change output.
    var stepDetails: [ProposalStepDetails] {
        var details: [ProposalStepDetails] = []
        for step in inner.steps {
            var totals: [ProposalStepDetails.Pool: Int64] = [:]
            var spent: Int64 = 0
            for input in step.inputs {
                switch input.value {
                case .receivedOutput(let output):
                    let value = Int64(output.value)
                    if let pool = ProposalStepDetails.Pool(output.valuePool) {
                        totals[pool, default: 0] += value
                    }
                    spent += value
                case .priorStepOutput(let reference):
                    let stepIndex = Int(reference.stepIndex)
                    if inner.steps.indices.contains(stepIndex) {
                        let priorStep = inner.steps[stepIndex]
                        if let amount = ZIP321AmountReader.amount(
                            inRequest: priorStep.transactionRequest,
                            paymentIndex: Int(reference.paymentIndex)
                        ) {
                            spent += amount.amount
                        } else if priorStep.paymentOutputPools.count == 1, let prior = details[safe: stepIndex] {
                            spent += prior.paymentAmount.amount
                        }
                    }
                case .priorStepChange(let reference):
                    if inner.steps.indices.contains(Int(reference.stepIndex)) {
                        let changes = inner.steps[Int(reference.stepIndex)].balance.proposedChange
                        if changes.indices.contains(Int(reference.changeIndex)) {
                            spent += Int64(changes[Int(reference.changeIndex)].value)
                        }
                    }
                case nil:
                    break
                }
            }
            let fee = Int64(step.balance.feeRequired)
            let change = step.balance.proposedChange.reduce(Int64(0)) { total, output in
                total + Int64(output.value)
            }
            details.append(
                ProposalStepDetails(
                    inputTotalsByPool: totals.mapValues { Zatoshi($0) },
                    paymentAmount: Zatoshi(spent - fee - change),
                    fee: Zatoshi(fee),
                    change: Zatoshi(change)
                )
            )
        }
        return details
    }
}

private extension ProposalStepDetails.Pool {
    init?(_ pool: FfiValuePool) {
        switch pool {
        case .transparent: self = .transparent
        case .sapling: self = .sapling
        case .orchard: self = .orchard
        case .ironwood: self = .ironwood
        default: return nil
        }
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}

/// Reads a payment amount out of a ZIP 321 request URI: `amount` for payment index 0 and
/// `amount.<n>` for index n. The decimal ZEC value is converted to zatoshi with integer arithmetic.
enum ZIP321AmountReader {
    private static let zatoshiPerZec: Int64 = 100_000_000
    private static let maxFractionDigits = 8

    static func amount(inRequest request: String, paymentIndex: Int) -> Zatoshi? {
        guard let queryStart = request.firstIndex(of: "?") else {
            return nil
        }
        let key = paymentIndex == 0 ? "amount" : "amount.\(paymentIndex)"
        let query = request[request.index(after: queryStart)...]
        for pair in query.split(separator: "&", omittingEmptySubsequences: true) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, parts[0] == key else {
                continue
            }
            return zatoshi(fromDecimal: String(parts[1]))
        }
        return nil
    }

    static func zatoshi(fromDecimal text: String) -> Zatoshi? {
        let sections = text.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        guard let wholeText = sections.first, !wholeText.isEmpty else {
            return nil
        }
        let fractionText = sections.count == 2 ? sections[1] : ""
        guard sections.count == 1 || !fractionText.isEmpty,
              fractionText.count <= maxFractionDigits,
              wholeText.allSatisfy({ $0.isASCII && $0.isNumber }),
              fractionText.allSatisfy({ $0.isASCII && $0.isNumber }),
              let whole = Int64(wholeText) else {
            return nil
        }
        let padded = fractionText + String(repeating: "0", count: maxFractionDigits - fractionText.count)
        let fraction = Int64(padded) ?? 0
        let (scaled, overflow) = whole.multipliedReportingOverflow(by: zatoshiPerZec)
        guard !overflow else {
            return nil
        }
        let (total, addOverflow) = scaled.addingReportingOverflow(fraction)
        guard !addOverflow else {
            return nil
        }
        return Zatoshi(total)
    }
}
