//
//  Zip317Tests.swift
//  OfflineTests
//

import XCTest
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

final class Zip317Tests: XCTestCase {
    /// The height from which ZIP 2009 applies on each network.
    private let reductionHeights: [(NetworkType, BlockHeight)] = [
        (.mainnet, 3_590_000),
        (.testnet, 4_465_026)
    ]

    func testMarginalFeeIsFiveThousandBeforeZip2009AndOneThousandFromIt() throws {
        for (network, reduction) in reductionHeights {
            XCTAssertEqual(try Zip317.marginalFee(networkType: network, targetHeight: reduction - 1), Zatoshi(5_000))
            XCTAssertEqual(try Zip317.marginalFee(networkType: network, targetHeight: reduction), Zatoshi(1_000))
        }
    }

    func testMinimumFeeIsTwoMarginalFees() throws {
        for (network, reduction) in reductionHeights {
            for height in [reduction - 1, reduction] {
                let marginal = try Zip317.marginalFee(networkType: network, targetHeight: height)
                XCTAssertEqual(try Zip317.minimumFee(networkType: network, targetHeight: height), Zatoshi(2 * marginal.amount))
            }
        }
    }

    /// Before NU8, one post-quantum coin spent in full to one transparent address costs 53 logical
    /// actions, with no synchronizer and no post-quantum wallet layer. Both heights are below NU8 on
    /// each network.
    func testQuantumSafeCoinSpendFeeIsFiftyThreeLogicalActions() throws {
        for (network, reduction) in reductionHeights {
            XCTAssertEqual(try Zip317.quantumSafeCoinSpendFee(networkType: network, targetHeight: reduction - 1), Zatoshi(265_000))
            XCTAssertEqual(try Zip317.quantumSafeCoinSpendFee(networkType: network, targetHeight: reduction), Zatoshi(53_000))
        }
    }

    /// A height that no block can have, below zero or above `UInt32.max`, is refused with the
    /// documented error, never by trapping the process.
    func testAHeightOutsideTheBlockHeightRangeThrows() {
        for height in [BlockHeight(-1), BlockHeight(UInt32.max) + 1] {
            XCTAssertThrowsError(try Zip317.marginalFee(networkType: .mainnet, targetHeight: height)) { error in
                XCTAssertEqual((error as? ZcashError)?.code, ZcashErrorCode.rustZip317Fee)
            }
            XCTAssertThrowsError(try Zip317.minimumFee(networkType: .mainnet, targetHeight: height)) { error in
                XCTAssertEqual((error as? ZcashError)?.code, ZcashErrorCode.rustZip317Fee)
            }
            XCTAssertThrowsError(try Zip317.quantumSafeCoinSpendFee(networkType: .mainnet, targetHeight: height)) { error in
                XCTAssertEqual((error as? ZcashError)?.code, ZcashErrorCode.rustZip317Fee)
            }
        }
    }

    /// The deprecated values keep what they always returned: the fees before ZIP 2009.
    @available(*, deprecated)
    func testDeprecatedValuesAreTheFeesBeforeZip2009() {
        XCTAssertEqual(Zip317.marginalFee, Zatoshi(5_000))
        XCTAssertEqual(ZcashSDKMainnetConstants.defaultFee(), Zatoshi(10_000))
    }
}
