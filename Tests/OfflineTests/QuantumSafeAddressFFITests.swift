//
//  QuantumSafeAddressFFITests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// `quantumSafeAddress` through the real rust backend, so that the Swift call is checked against
/// `zcashlc_get_quantum_safe_address` and its error report. The rust tests cover the address itself.
final class QuantumSafeAddressFFITests: XCTestCase {
    private var directory: URL!
    private var dbData: URL!
    private var rustBackend: ZcashRustBackendWelding!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = Environment.uniqueTestTempDirectory
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        dbData = directory.appendingPathComponent("data.db", isDirectory: false)
        rustBackend = ZcashRustBackend.makeForTests(
            dbData: dbData,
            fsBlockDbRoot: directory.appendingPathComponent("fs", isDirectory: true),
            networkType: .testnet
        )
    }

    override func tearDownWithError() throws {
        rustBackend = nil
        try? FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    func testAnUnknownAccountIsRefusedWithItsOwnError() async throws {
        _ = try await rustBackend.initDataDb(seed: nil)

        do {
            _ = try await rustBackend.quantumSafeAddress(accountUUID: TestsData.mockedAccountUUID)
            XCTFail("Expected ZRUST0187")
        } catch {
            XCTAssertEqual(error as? ZcashError, .rustQuantumSafeAddressAccountNotFound)
        }
    }

    func testAMissingWalletDatabaseIsRefusedAndNotCreated() async {
        do {
            _ = try await rustBackend.quantumSafeAddress(accountUUID: TestsData.mockedAccountUUID)
            XCTFail("Expected ZRUST0191")
        } catch {
            guard case .rustQuantumSafeAddress = error as? ZcashError else {
                return XCTFail("Expected ZRUST0191, got \((error as? ZcashError)?.code.rawValue ?? "another error")")
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: dbData.path), "no wallet database is created")
    }
}
