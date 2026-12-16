//
//  QuantumSafeMoveFFITests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@_spi(QuantumSafe) @testable import ZODLSwiftWalletSDK

/// The move's fee and proposal through the real rust backend, so that the Swift calls are checked against
/// `zcashlc_quote_quantum_safe_move`, `zcashlc_propose_quantum_safe_move` and their error reports. The rust
/// tests cover the move itself.
final class QuantumSafeMoveFFITests: XCTestCase {
    private var directory: URL!
    private var rustBackend: ZcashRustBackendWelding!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = Environment.uniqueTestTempDirectory
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        rustBackend = ZcashRustBackend.makeForTests(
            dbData: directory.appendingPathComponent("data.db", isDirectory: false),
            fsBlockDbRoot: directory.appendingPathComponent("fs", isDirectory: true),
            networkType: .testnet
        )
    }

    override func tearDownWithError() throws {
        rustBackend = nil
        try? FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    func testTheFeeOfAnUnknownAccountFailsWithARedactedError() async throws {
        _ = try await rustBackend.initDataDb(seed: nil)

        do {
            _ = try await rustBackend.quantumSafeMoveFee(
                accountUUID: TestsData.mockedAccountUUID,
                sources: [.shielded(.orchard, .max)]
            )
            XCTFail("Expected a failure")
        } catch {
            XCTAssertNotNil(error as? ZcashError)
            XCTAssertNotEqual(error as? ZcashError, .quantumSafeMoveDuplicateSource)
        }
    }

    func testTheProposalOfAnUnknownAccountFailsWithARedactedError() async throws {
        _ = try await rustBackend.initDataDb(seed: nil)

        do {
            _ = try await rustBackend.proposeQuantumSafeMove(
                accountUUID: TestsData.mockedAccountUUID,
                sources: [.transparent]
            )
            XCTFail("Expected a failure")
        } catch {
            XCTAssertNotNil(error as? ZcashError)
        }
    }

    func testSourcesTheFFICannotExpressAreRefusedBeforeTheCall() async {
        do {
            _ = try await rustBackend.quantumSafeMoveFee(
                accountUUID: TestsData.mockedAccountUUID,
                sources: [.shielded(.sapling, .max), .shielded(.sapling, .amount(Zatoshi(1)))]
            )
            XCTFail("Expected ZQSAFE0003")
        } catch {
            XCTAssertEqual(error as? ZcashError, .quantumSafeMoveDuplicateSource)
        }
    }
}
