//
//  QuantumSafeAddressErrorTests.swift
//  OfflineTests
//

import XCTest
@testable import ZODLSwiftWalletSDK

/// The mapping from a classified rust failure to the `ZcashError` that `quantumSafeAddress` throws.
final class QuantumSafeAddressErrorTests: XCTestCase {
    func testEachRefusalIsItsOwnError() {
        let cases: [(kind: RustErrorKind, error: ZcashError)] = [
            (.accountNotFound, .rustQuantumSafeAddressAccountNotFound),
            (.scanRequired, .rustQuantumSafeAddressScanRequired),
            (.quantumSafeReceiversNotProvisioned, .rustQuantumSafeAddressReceiversNotProvisioned),
            (.quantumSafeAddressWindowFull, .rustQuantumSafeAddressWindowFull)
        ]

        for (kind, expected) in cases {
            let error = quantumSafeAddressError(for: RedactedRustError(kind: kind, message: "m"))

            XCTAssertEqual(error, expected, "kind \(kind.rawValue)")
            XCTAssertNil(error.detail, "kind \(kind.rawValue)")
        }
    }

    func testAnyOtherFailureKeepsItsCaseAndRedactedMessage() {
        for kind in [RustErrorKind.unclassified, .dataSourceFailed, .quantumSafeSeedMismatch] {
            let error = quantumSafeAddressError(for: RedactedRustError(kind: kind, message: "m"))

            XCTAssertEqual(error, .rustQuantumSafeAddress("m"), "kind \(kind.rawValue)")
        }
    }

    func testTheKindsHaveTheirFFIValues() {
        XCTAssertEqual(RustErrorKind(ffiValue: 28), .quantumSafeReceiversNotProvisioned)
        XCTAssertEqual(RustErrorKind(ffiValue: 29), .quantumSafeAddressWindowFull)
    }

    func testTheErrorCodes() {
        XCTAssertEqual(ZcashError.rustQuantumSafeAddressAccountNotFound.code.rawValue, "ZRUST0187")
        XCTAssertEqual(ZcashError.rustQuantumSafeAddressScanRequired.code.rawValue, "ZRUST0188")
        XCTAssertEqual(ZcashError.rustQuantumSafeAddressReceiversNotProvisioned.code.rawValue, "ZRUST0189")
        XCTAssertEqual(ZcashError.rustQuantumSafeAddressWindowFull.code.rawValue, "ZRUST0190")
        XCTAssertEqual(ZcashError.rustQuantumSafeAddress("m").code.rawValue, "ZRUST0191")
    }
}
