//
//  TorPostQuantumHistoryLimits.swift
//  ZODLSwiftWalletSDK
//

import Foundation
import libzcashlc

/// The limits of a post-quantum history request as `zcashlc_tor_lwd_conn_fetch_pq_history` takes them. They are
/// converted before a Tor connection is asked for, so that a limit the Rust layer can't take fails the request without
/// building a circuit or dropping a healthy connection.
struct TorPostQuantumHistoryLimits: Equatable {
    /// The count limit, or `PQ_HISTORY_NO_COUNT_LIMIT` for none.
    let maxTransactions: UInt32
    let byteBudget: UInt64
    let maxTransactionBytes: UInt64
    let minTransactionBytes: UInt64

    /// `limits` as the Rust layer takes them, or nil when it can't take one of them: a count limit that is 0, which
    /// stands for none, or past `UInt32.max`; a negative byte limit; or a minimum charge of 0, which bounds nothing.
    init?(_ limits: PostQuantumHistoryLimits) {
        guard
            let maxTransactions = Self.maxTransactionsArgument(limits.maxTransactions),
            let byteBudget = UInt64(exactly: limits.byteBudget),
            let maxTransactionBytes = UInt64(exactly: limits.maxTransactionBytes),
            let minTransactionBytes = UInt64(exactly: limits.minTransactionBytes),
            minTransactionBytes > 0
        else {
            return nil
        }
        self.maxTransactions = maxTransactions
        self.byteBudget = byteBudget
        self.maxTransactionBytes = maxTransactionBytes
        self.minTransactionBytes = minTransactionBytes
    }

    /// The `max_transactions` argument of `zcashlc_tor_lwd_conn_fetch_pq_history` for the count limit
    /// `maxTransactions`, or nil when the Rust layer can't take it.
    static func maxTransactionsArgument(_ maxTransactions: Int?) -> UInt32? {
        let noCountLimit = UInt32(PQ_HISTORY_NO_COUNT_LIMIT)
        guard let maxTransactions else {
            return noCountLimit
        }
        // The value that stands for no count limit can't be a count limit.
        guard let limit = UInt32(exactly: maxTransactions), limit != noCountLimit else {
            return nil
        }
        return limit
    }
}
