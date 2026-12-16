//
//  QuantumSafeMoveHistoryTests.swift
//  ZODLSwiftWalletSDK
//
//  `ZcashTransaction.Overview.quantumSafeMoveValue` reads the `pq_spent` and `pq_received` columns
//  of `v_transactions`. A same-shaped in-memory table stands in for the view.
//

import XCTest
import SQLite
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

final class QuantumSafeMoveHistoryTests: XCTestCase {
    /// An overview read from a `v_transactions` row with the given values.
    private func overview(
        delta: Int64,
        fee: Int64,
        sentNoteCount: Int,
        pqSpent: Int64,
        pqReceived: Int64
    ) throws -> ZcashTransaction.Overview {
        let db = try Connection(.inMemory)
        try db.run(
            """
            CREATE TABLE v_transactions (
                account_uuid BLOB, mined_height INTEGER, tx_index INTEGER, txid BLOB, expiry_height INTEGER,
                raw BLOB, account_balance_delta INTEGER, fee_paid INTEGER, has_change INTEGER,
                sent_note_count INTEGER, received_note_count INTEGER, is_shielding INTEGER, memo_count INTEGER,
                block_time INTEGER, expired_unmined INTEGER, total_spent INTEGER, total_received INTEGER,
                spent_note_count INTEGER, pool_crossing_value INTEGER, trust_status INTEGER, zip318_kind INTEGER,
                pq_spent INTEGER, pq_received INTEGER
            )
            """
        )
        try db.run(
            """
            INSERT INTO v_transactions VALUES (?, NULL, NULL, ?, 100, NULL, ?, ?, 0,
                                               ?, 1, 0, 0, NULL, 0, NULL, NULL, 1, NULL, NULL, 0, ?, ?)
            """,
            Blob(bytes: [UInt8](Data(repeating: 0xAA, count: 16))),
            Blob(bytes: [UInt8](Data(repeating: 0x01, count: 32))),
            delta,
            fee,
            sentNoteCount,
            pqSpent,
            pqReceived
        )
        let row = try XCTUnwrap(try db.prepare(Table("v_transactions")).makeIterator().next())
        return try ZcashTransaction.Overview(row: row)
    }

    /// What librustzcash stores for a move: the one output is a sent note to the account itself, so
    /// `sent_note_count` is 1, and only the fee leaves the account.
    func testOverviewReportsOwnMoveValue() throws {
        let move = try overview(delta: -4_000, fee: 4_000, sentNoteCount: 1, pqSpent: 0, pqReceived: 496_000)

        XCTAssertEqual(move.quantumSafeMoveValue, Zatoshi(496_000))
    }

    func testOverviewIgnoresSendThatSpentPostQuantumCoins() throws {
        let send = try overview(delta: -100_000, fee: 4_000, sentNoteCount: 1, pqSpent: 150_000, pqReceived: 54_000)

        XCTAssertNil(send.quantumSafeMoveValue)
    }

    func testOverviewIgnoresPaymentToOthers() throws {
        let payment = try overview(delta: -54_000, fee: 4_000, sentNoteCount: 1, pqSpent: 0, pqReceived: 0)
        XCTAssertNil(payment.quantumSafeMoveValue)

        // A transaction that pays someone else and also pays the account's own post-quantum address.
        let mixed = try overview(delta: -54_000, fee: 4_000, sentNoteCount: 2, pqSpent: 0, pqReceived: 20_000)
        XCTAssertNil(mixed.quantumSafeMoveValue)
    }

    func testOverviewIgnoresPaymentReceivedAtPostQuantumAddress() throws {
        let incoming = try overview(delta: 50_000, fee: 0, sentNoteCount: 0, pqSpent: 0, pqReceived: 50_000)

        XCTAssertNil(incoming.quantumSafeMoveValue)
    }
}
