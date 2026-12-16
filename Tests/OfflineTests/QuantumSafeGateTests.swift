//
//  QuantumSafeGateTests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// The gate between the wallet's conditions and the availability the synchronizers report. The move is
/// buildable, so the conditions alone decide.
final class QuantumSafeGateTests: XCTestCase {
    func testAvailableWhenConditionsHold() {
        let conditions = QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: true)
        XCTAssertEqual(QuantumSafeGate.availability(conditions: conditions), .available)
    }

    /// The network is no condition of its own: on mainnet the move is offered once NU8 activates there, so a seed
    /// account with NU8 active is available whatever the network.
    func testConditionsHoldWithoutNetworkRule() {
        let conditions = QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: true)
        XCTAssertTrue(conditions.allHold)
        XCTAssertEqual(QuantumSafeGate.availability(conditions: conditions), .available)
    }
}
