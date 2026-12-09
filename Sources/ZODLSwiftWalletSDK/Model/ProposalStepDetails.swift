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
    /// The proposal records no per-payment amounts outside its ZIP 321 request text, so a step's
    /// `paymentAmount` follows from the balance identity: everything the step spends (wallet
    /// inputs plus the value of earlier-step outputs it re-spends) minus its fee and its change.
    /// An earlier step's payment that a later step re-spends is valued as that step's whole
    /// `paymentAmount`, which is exact when the earlier step has a single payment.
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
                    if let prior = details[safe: Int(reference.stepIndex)] {
                        spent += prior.paymentAmount.amount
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
