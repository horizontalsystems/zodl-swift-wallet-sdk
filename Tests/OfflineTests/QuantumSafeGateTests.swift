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
        let conditions = QuantumSafeConditions(isSeedAccount: true, isUpgradeActive: true, isNetworkSupported: true)
        XCTAssertEqual(QuantumSafeGate.availability(conditions: conditions), .available)
    }
}
