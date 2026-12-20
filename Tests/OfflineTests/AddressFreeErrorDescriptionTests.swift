//
//  AddressFreeErrorDescriptionTests.swift
//  OfflineTests
//

import XCTest
@testable import ZODLSwiftWalletSDK

/// An error whose own text repeats the address it was given, as a server's or a library's may.
private struct EchoingError: Error, CustomStringConvertible {
    var description: String {
        "no coins for utest1echoedlookupaddress"
    }
}

/// `Error.addressFreeDescription`, the one description that the post-quantum history and the post-quantum coin refresh
/// log, names no address, whatever the error's own text says.
final class AddressFreeErrorDescriptionTests: XCTestCase {
    func testZcashErrorIsDescribedByItsCodeAndFixedMessage() {
        let zcashError = ZcashError.rustImportAccountUfvk("utest1echoedlookupaddress is not a valid ufvk encoding")
        let error: Error = zcashError

        XCTAssertEqual(error.addressFreeDescription, "\(zcashError.code.rawValue) \(zcashError.message)")
        XCTAssertFalse(error.addressFreeDescription.contains("utest1"), "the associated value is not described")
    }

    func testPostQuantumUTXOErrorIsDescribedByItsOwnText() {
        let error: Error = PostQuantumUTXOError.storeFailed("an unclassified error occurred")

        XCTAssertEqual(error.addressFreeDescription, "the reply could not be stored: an unclassified error occurred")
    }

    func testAnyOtherErrorIsDescribedByItsTypeOnly() {
        let error: Error = EchoingError()

        XCTAssertEqual(error.addressFreeDescription, "error_type=EchoingError")
    }
}
