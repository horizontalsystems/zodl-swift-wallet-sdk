//
//  TorLwdConnInfoTests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// Over the direct Tor connection the server's info reaches the SDK as bytes the Rust layer encoded with librustzcash's
/// copy of the lightwalletd protocol. `lightd_info_tests.rs` checks that the Rust layer keeps the server's post-quantum
/// transparent support (field 19) in those bytes; these tests check that the SDK reads it from them, so that the sync asks
/// a supporting server for post-quantum history over Tor.
final class TorLwdConnInfoTests: XCTestCase {
    /// The info of a server that supports post-quantum history, as the Rust layer encodes it: field 19 set to true, and
    /// nothing else.
    func testTheServerInfoKeepsItsPostQuantumTransparentSupport() throws {
        let info = try TorLwdConn.lightdInfo(from: Data([0x98, 0x01, 0x01]))

        XCTAssertTrue(info.pqTransparentSupport)
    }

    /// The flag is read beside the other fields of a v0.7.0 server's info, and is false when the server does not send it.
    func testTheFlagIsReadBesideTheOtherFields() throws {
        var supporting = LightdInfo()
        supporting.version = "v0.7.0"
        supporting.chainName = "test"
        supporting.blockHeight = 4_726_100
        supporting.lightwalletProtocolVersion = "v0.7.0"
        supporting.pqTransparentSupport = true

        let read = try TorLwdConn.lightdInfo(from: supporting.serializedData())
        XCTAssertTrue(read.pqTransparentSupport)
        XCTAssertEqual(read.blockHeight, 4_726_100)
        XCTAssertEqual(read.version, "v0.7.0")

        var unsupporting = supporting
        unsupporting.pqTransparentSupport = false
        XCTAssertFalse(try TorLwdConn.lightdInfo(from: unsupporting.serializedData()).pqTransparentSupport)
        XCTAssertFalse(try TorLwdConn.lightdInfo(from: Data()).pqTransparentSupport)
    }

    /// Bytes that are not a server's info fail with the error of a failed Tor info request.
    func testBytesThatAreNotAServerInfoFail() {
        XCTAssertThrowsError(try TorLwdConn.lightdInfo(from: Data([0xFF, 0xFF, 0xFF]))) { error in
            guard case ZcashError.rustTorLwdGetInfo = error else {
                return XCTFail("Expected ZcashError.rustTorLwdGetInfo")
            }
        }
    }
}
