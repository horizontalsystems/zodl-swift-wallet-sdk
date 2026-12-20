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
    private let testnetTex = "textest1z754rp9kk9vdewx4wm7pstvm0u2rwlgyl53e9c"
    private let testnetSapling = "ztestsapling1475xtm56czrzmleqzzlu4cxvjjfsy2p6rv78q07232cpsx5ee52k0mn5jyndq09mampkgvrxnwg"

    private let testnet = DerivationTool(networkType: .testnet)
    private let mainnet = DerivationTool(networkType: .mainnet)

    func testPostQuantumOnlyAddressBuildsAUnifiedRecipient() throws {
        guard case .unified = try Recipient(testnetPostQuantumOnly, network: .testnet) else {
            return XCTFail("a post-quantum-only address must build a unified recipient")
        }
    }

    func testPostQuantumOnlyRecipientIsDetectedOnItsOwnNetworkOnly() throws {
        let testnetRecipient = try Recipient(testnetPostQuantumOnly, network: .testnet)
        let mainnetRecipient = try Recipient(mainnetPostQuantumOnly, network: .mainnet)
        XCTAssertTrue(testnet.isPostQuantumTransparentAddress(testnetRecipient))
        XCTAssertFalse(mainnet.isPostQuantumTransparentAddress(testnetRecipient))
        XCTAssertTrue(mainnet.isPostQuantumTransparentAddress(mainnetRecipient))
        XCTAssertFalse(testnet.isPostQuantumTransparentAddress(mainnetRecipient))
    }

    func testOtherRecipientsAreNotPostQuantumOnly() throws {
        let unified = try Recipient(testnetOrdinaryUnified, network: .testnet)
        guard case .unified = unified else {
            return XCTFail("an ordinary unified address must build a unified recipient")
        }
        let transparent = try Recipient(testnetTransparent, network: .testnet)
        guard case .transparent = transparent else {
            return XCTFail("a transparent address must build a transparent recipient")
        }
        let tex = try Recipient(testnetTex, network: .testnet)
        guard case .tex = tex else {
            return XCTFail("a TEX address must build a tex recipient")
        }
        let sapling = try Recipient(testnetSapling, network: .testnet)
        guard case .sapling = sapling else {
            return XCTFail("a Sapling address must build a sapling recipient")
        }

        for recipient in [unified, transparent, tex, sapling] {
            XCTAssertFalse(testnet.isPostQuantumTransparentAddress(recipient))
        }
    }

    // Without the guard the C side would read only the valid prefix and answer `true`.
    func testUnifiedAddressWithANullByteIsNotPostQuantumOnly() throws {
        let address = UnifiedAddress(validatedEncoding: "\(testnetPostQuantumOnly)\0x", networkType: .testnet)
        XCTAssertFalse(testnet.isPostQuantumTransparentAddress(Recipient.unified(address)))
    }
}
