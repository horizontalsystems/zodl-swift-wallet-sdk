//
//  SingleUseAddressErrorTests.swift
//  OfflineTests
//

import XCTest
@testable import ZODLSwiftWalletSDK

/// The mapping from a classified rust failure to the `ZcashError` that
/// `getSingleUseTransparentAddress` throws.
final class SingleUseAddressErrorTests: XCTestCase {
    func testAReachedGapLimitIsItsOwnError() {
        let error = singleUseAddressError(for: RedactedRustError(kind: .gapLimitReached, message: "m"))

        XCTAssertEqual(error, .rustGetSingleUseTransparentAddressGapLimitReached)
    }

    func testAnyOtherFailureKeepsItsCaseAndRedactedMessage() {
        for kind in [RustErrorKind.unclassified, .accountNotFound] {
            let error = singleUseAddressError(for: RedactedRustError(kind: kind, message: "m"))

            XCTAssertEqual(error, .rustGetSingleUseTransparentAddress("m"))
        }
    }

    func testTheGapLimitKindIsValue24() {
        XCTAssertEqual(RustErrorKind(ffiValue: 24), .gapLimitReached)
    }

    func testTheGapLimitErrorCode() {
        XCTAssertEqual(ZcashError.rustGetSingleUseTransparentAddressGapLimitReached.code, .rustGetSingleUseTransparentAddressGapLimitReached)
        XCTAssertEqual(ZcashError.rustGetSingleUseTransparentAddressGapLimitReached.code.rawValue, "ZRUST0180")
    }
}
