//
//  QuantumSafeReceiversErrorTests.swift
//  OfflineTests
//

import XCTest
@testable import ZODLSwiftWalletSDK

/// The mapping from a classified rust failure to the `ZcashError` that
/// `provisionQuantumSafeReceivers` throws.
final class QuantumSafeReceiversErrorTests: XCTestCase {
    func testEachRefusalIsItsOwnError() {
        let cases: [(kind: RustErrorKind, error: ZcashError)] = [
            (.accountNotFound, .rustProvisionQuantumSafeReceiversAccountNotFound),
            (.quantumSafeAccountNotSeedDerived, .rustProvisionQuantumSafeReceiversNotSeedAccount),
            (.quantumSafeSeedMismatch, .rustProvisionQuantumSafeReceiversSeedMismatch),
            (.quantumSafeDerivationRefused, .rustProvisionQuantumSafeReceiversDerivationRefused)
        ]

        for (kind, expected) in cases {
            let error = quantumSafeReceiversError(for: RedactedRustError(kind: kind, message: "m"))

            XCTAssertEqual(error, expected, "kind \(kind.rawValue)")
        }
    }

    func testAnyOtherFailureKeepsItsCaseAndRedactedMessage() {
        for kind in [RustErrorKind.unclassified, .dataSourceFailed, .gapLimitReached] {
            let error = quantumSafeReceiversError(for: RedactedRustError(kind: kind, message: "m"))

            XCTAssertEqual(error, .rustProvisionQuantumSafeReceivers("m"), "kind \(kind.rawValue)")
        }
    }

    func testTheKindsHaveTheirFFIValues() {
        XCTAssertEqual(RustErrorKind(ffiValue: 25), .quantumSafeAccountNotSeedDerived)
        XCTAssertEqual(RustErrorKind(ffiValue: 26), .quantumSafeSeedMismatch)
        XCTAssertEqual(RustErrorKind(ffiValue: 27), .quantumSafeDerivationRefused)
    }

    func testTheErrorCodes() {
        XCTAssertEqual(ZcashError.rustProvisionQuantumSafeReceiversAccountNotFound.code.rawValue, "ZRUST0182")
        XCTAssertEqual(ZcashError.rustProvisionQuantumSafeReceiversNotSeedAccount.code.rawValue, "ZRUST0183")
        XCTAssertEqual(ZcashError.rustProvisionQuantumSafeReceiversSeedMismatch.code.rawValue, "ZRUST0184")
        XCTAssertEqual(ZcashError.rustProvisionQuantumSafeReceiversDerivationRefused.code.rawValue, "ZRUST0185")
        XCTAssertEqual(ZcashError.rustProvisionQuantumSafeReceivers("m").code.rawValue, "ZRUST0186")
    }
}
