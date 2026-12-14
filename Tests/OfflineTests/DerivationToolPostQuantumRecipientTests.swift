//
//  DerivationToolPostQuantumRecipientTests.swift
//  ZODLSwiftWalletSDK
//

import XCTest
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// `DerivationTool.isPostQuantumTransparentAddress(_:)` against the real Rust layer. The two
/// post-quantum-only encodings are pinned by `the_swift_fixtures_are_post_quantum_only` in
/// `rust/src/pq_recipient/tests.rs`.
final class DerivationToolPostQuantumRecipientTests: XCTestCase {
    private let testnetPostQuantumOnly = "tutest1tl5hjynp4f4xnuu46qrg6mk5vd8n9aq2ghusycfzasxpp3eztuqllnanlm8nqquga6ezyd0j7vly0d0cjchsr4qy"
    private let mainnetPostQuantumOnly = "tu1uqdefjld3tddgknxqtey0q9mgy5wssn0gfhmd669wuwcejr8ne04xfm3a9upkvgfgp9tpaq6n2rys0wd7su3q5n6"
    private let testnetOrdinaryUnified = """
    utest1uqmec4a2njqz2z2rwppchsd06qe7a0jh4jmsqr0yy99m9er9646zlxunf3v8qr0hncgv86e8a62vxy0qa32qzetmj8s57yudmyx9zav6f52nurclsqjkqtjtpz6vg679p6wkcz\
    pl2wu
    """
    private let testnetTransparent = "tmBsTi2xWTjUdEXnuTceL7fecEQKeWaPDJd"
    private let testnetTex = "tex1s2rt77ggv6q689lzd6c34zmc3jvgzn9skq6nzv"
    private let testnetSapling = "ztestsapling1475xtm56czrzmleqzzlu4cxvjjfsy2p6rv78q07232cpsx5ee52k0mn5jyndq09mampkgvrxnwg"

    private let testnet = DerivationTool(networkType: .testnet)
    private let mainnet = DerivationTool(networkType: .mainnet)

    func testPostQuantumOnlyAddressIsDetectedOnItsOwnNetworkOnly() {
        XCTAssertTrue(testnet.isPostQuantumTransparentAddress(testnetPostQuantumOnly))
        XCTAssertFalse(mainnet.isPostQuantumTransparentAddress(testnetPostQuantumOnly))
        XCTAssertTrue(mainnet.isPostQuantumTransparentAddress(mainnetPostQuantumOnly))
        XCTAssertFalse(testnet.isPostQuantumTransparentAddress(mainnetPostQuantumOnly))
    }

    func testOtherAddressesAreNotPostQuantumOnly() {
        for address in [testnetOrdinaryUnified, testnetTransparent, testnetTex, testnetSapling] {
            XCTAssertFalse(testnet.isPostQuantumTransparentAddress(address))
        }
    }

    func testTextThatIsNotAnAddressIsNotPostQuantumOnly() {
        let withNull = String(testnetPostQuantumOnly.prefix(10)) + "\0" + String(testnetPostQuantumOnly.dropFirst(10))
        for text in [
            "",
            "garbage",
            withNull
        ] {
            XCTAssertFalse(testnet.isPostQuantumTransparentAddress(text))
        }
    }

    /// The payment path ignores whitespace around an address, so the check does too.
    func testWhitespaceAroundAPostQuantumOnlyAddressIsIgnored() {
        XCTAssertTrue(testnet.isPostQuantumTransparentAddress(" \t\(testnetPostQuantumOnly)\n "))
    }
}
