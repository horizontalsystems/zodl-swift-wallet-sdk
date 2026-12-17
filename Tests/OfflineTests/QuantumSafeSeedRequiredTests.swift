//
//  QuantumSafeSeedRequiredTests.swift
//  OfflineTests
//

import XCTest
@testable import ZODLSwiftWalletSDK

/// A transaction that spends post-quantum coins is signed with keys derived from the wallet's seed, so a
/// call that passes no seed fails with a case of its own.
final class QuantumSafeSeedRequiredTests: XCTestCase {
    private func report(_ kind: RustErrorKind) -> RedactedRustError {
        RedactedRustError(kind: kind, message: "redacted", available: nil, required: nil)
    }

    func testTheRustKindDecodes() {
        XCTAssertEqual(RustErrorKind(ffiValue: 37), .quantumSafeSeedRequired)
    }

    func testASeedlessCallThatSpendsPostQuantumCoinsMapsToItsOwnCase() {
        XCTAssertEqual(
            proposalError(for: report(.quantumSafeSeedRequired), wrap: ZcashError.rustCreateToAddress),
            .rustCreateToAddressQuantumSafeSeedRequired
        )
    }

    func testTheErrorHasItsOwnCodeAndNoDetail() {
        let error = ZcashError.rustCreateToAddressQuantumSafeSeedRequired

        XCTAssertEqual(error.code.rawValue, "ZRUST0202")
        XCTAssertNil(error.detail)
        XCTAssertTrue(error.localizedDescription.hasPrefix("ZRUST0202: "))
    }

    func testAnyOtherKindKeepsTheCreateToAddressCase() {
        let failure = report(.unclassified)

        XCTAssertEqual(proposalError(for: failure, wrap: ZcashError.rustCreateToAddress), .rustCreateToAddress(failure))
    }
}
