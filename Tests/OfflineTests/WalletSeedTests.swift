//
//  WalletSeedTests.swift
//  OfflineTests
//

import XCTest
@testable import ZODLSwiftWalletSDK

final class WalletSeedTests: XCTestCase {
    private let bytes: [UInt8] = Array(0..<64)

    func testTheSeedLendsExactlyItsBytes() async {
        let seed = WalletSeed(bytes: bytes)

        XCTAssertEqual(seed.count, 64)
        XCTAssertEqual(seed.withBytes { $0 }, bytes)
        let lent = await seed.withBytesAsync { $0 }
        XCTAssertEqual(lent, bytes)
    }

    func testTheSeedIsRedactedEverywhere() {
        let seed = WalletSeed(bytes: bytes)

        XCTAssertEqual(String(describing: seed), "--redacted--")
        XCTAssertEqual("\(seed)", "--redacted--")
        XCTAssertEqual(String(reflecting: seed), "--redacted--")

        var stream = ""
        dump(seed, to: &stream)
        // `dump` tags a class instance with its object identifier, which carries no seed data.
        XCTAssertEqual(stream, "- --redacted-- #0\n")

        let marker = bytes.map(String.init).joined(separator: ", ")
        for child in Mirror(reflecting: seed).children {
            XCTAssertFalse(String(describing: child.value).contains(marker))
            XCTAssertFalse(String(describing: child.value).contains("63"))
        }
    }

    func testAnEmptySeedIsAcceptedAndLendsNothing() {
        do {
            let seed = WalletSeed(bytes: [])

            XCTAssertEqual(seed.count, 0)
            XCTAssertEqual(seed.withBytes { $0 }, [])
        }
        // Reaching this line means releasing the last reference to the empty seed did not crash.
    }
}
